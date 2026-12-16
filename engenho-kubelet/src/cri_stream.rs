//! A client for a CRI runtime's streaming server.
//!
//! CRI `Exec` and `Attach` answer with a URL on the runtime's own streaming
//! server. Every runtime's server speaks upstream's remotecommand protocol
//! over SPDY/3.1 (`v4.channel.k8s.io`), one stream per channel, so stdin
//! closes on its own while output still flows: [`connect`]. Some also speak
//! it over WebSocket, where only `v5` can close stdin (containerd's copy
//! offers `v4` at most): [`connect_websocket`]. Either reduces the
//! connection to a [`StreamSession`], so the kubelet's pump proxies a CRI
//! container's stream as it proxies any other backend's.

use futures_util::{SinkExt as _, StreamExt as _};
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::http::HeaderValue;

use crate::error::KubeletError;
use crate::exec_channel::{
    self, Channel, FrameError, SUBPROTOCOL_V4, SUBPROTOCOL_V5, Subprotocol, TerminalSize,
};
use crate::stream::{ExitWait, StreamExit, StreamRequest, StreamSession};

/// The WebSocket URL for a streaming-server URL a runtime returned.
///
/// # Errors
///
/// [`KubeletError::Backend`] for a URL that is neither `http` nor `https`.
pub fn ws_url(url: &str) -> Result<String, KubeletError> {
    if let Some(rest) = url.strip_prefix("http://") {
        Ok(format!("ws://{rest}"))
    } else if let Some(rest) = url.strip_prefix("https://") {
        Ok(format!("wss://{rest}"))
    } else if url.starts_with("ws://") || url.starts_with("wss://") {
        Ok(url.to_string())
    } else {
        Err(KubeletError::Backend(format!(
            "the runtime's streaming URL {url:?} is not http(s)"
        )))
    }
}

/// How a session ended, from what the server wrote on the error channel.
///
/// Nothing on the error channel is [`StreamExit::Ended`]: an attach that
/// detached, or a server that closed without a status.
///
/// # Errors
///
/// [`KubeletError::Backend`] for a status that carries no exit code: the
/// command could not be run at all.
pub fn exit_of(error_channel: &[u8]) -> Result<StreamExit, KubeletError> {
    if error_channel.is_empty() {
        return Ok(StreamExit::Ended);
    }
    let status: serde_json::Value = serde_json::from_slice(error_channel).map_err(|e| {
        KubeletError::Backend(format!(
            "the streaming server's status is not JSON ({e}): {}",
            String::from_utf8_lossy(error_channel)
        ))
    })?;
    exec_channel::exit_code_of(&status)
        .map(StreamExit::Code)
        .ok_or_else(|| {
            KubeletError::Backend(format!(
                "the streaming server reported no exit: {}",
                status
                    .get("message")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("no message")
            ))
        })
}

fn resize_frame(size: TerminalSize) -> Vec<u8> {
    exec_channel::encode(
        Channel::Resize,
        format!("{{\"Width\":{},\"Height\":{}}}", size.width, size.height).as_bytes(),
    )
}

/// Open the stream at `url` and reduce it to a [`StreamSession`] carrying
/// what `req` asked for.
///
/// # Errors
///
/// [`KubeletError::Backend`] when the streaming server cannot be reached or
/// refuses the upgrade.
pub async fn connect_websocket(
    url: &str,
    req: &StreamRequest,
) -> Result<StreamSession, KubeletError> {
    let mut request = ws_url(url)?
        .into_client_request()
        .map_err(|e| KubeletError::Backend(format!("streaming URL {url:?}: {e}")))?;
    let offer = HeaderValue::from_str(&format!("{SUBPROTOCOL_V5},{SUBPROTOCOL_V4}"))
        .map_err(|e| KubeletError::Backend(format!("subprotocol header: {e}")))?;
    request
        .headers_mut()
        .insert("Sec-WebSocket-Protocol", offer);
    let (ws, response) = tokio_tungstenite::connect_async(request)
        .await
        .map_err(|e| KubeletError::Backend(format!("streaming server {url:?}: {e}")))?;
    let protocol = response
        .headers()
        .get("Sec-WebSocket-Protocol")
        .and_then(|v| v.to_str().ok())
        .and_then(exec_channel::negotiate)
        .unwrap_or(Subprotocol::V4);
    let (mut sink, mut source) = ws.split();

    let (stdout_tx, stdout_rx) = mpsc::channel::<Vec<u8>>(64);
    let (stderr_tx, stderr_rx) = mpsc::channel::<Vec<u8>>(64);
    let (stdin_tx, mut stdin_rx) = mpsc::channel::<Vec<u8>>(64);
    let (resize_tx, mut resize_rx) = mpsc::channel::<TerminalSize>(8);
    let (ended_tx, mut ended_rx) = oneshot::channel::<()>();
    let (exit_tx, exit_rx) = oneshot::channel::<Result<StreamExit, KubeletError>>();

    let wants_stdin = req.stdin;
    tokio::spawn(async move {
        let mut stdin_open = wants_stdin;
        let mut resizes_open = true;
        loop {
            tokio::select! {
                _ = &mut ended_rx => break,
                chunk = stdin_rx.recv(), if stdin_open => match chunk {
                    Some(bytes) => {
                        if sink.send(Message::Binary(exec_channel::encode(Channel::Stdin, &bytes))).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        stdin_open = false;
                        if protocol == Subprotocol::V5 {
                            let close = exec_channel::encode(Channel::Close, &[Channel::Stdin.as_byte()]);
                            if sink.send(Message::Binary(close)).await.is_err() {
                                break;
                            }
                        }
                    }
                },
                size = resize_rx.recv(), if resizes_open => match size {
                    Some(size) => {
                        if sink.send(Message::Binary(resize_frame(size))).await.is_err() {
                            break;
                        }
                    }
                    None => resizes_open = false,
                },
            }
        }
    });

    tokio::spawn(async move {
        let mut error_channel = Vec::new();
        let mut broken = None;
        while let Some(message) = source.next().await {
            let bytes = match message {
                Ok(Message::Binary(b)) => b,
                Ok(Message::Text(t)) => t.into_bytes(),
                Ok(Message::Close(_)) => break,
                Ok(_) => continue,
                Err(e) => {
                    broken = Some(e.to_string());
                    break;
                }
            };
            match exec_channel::decode_from_server(&bytes) {
                Ok(frame) if frame.payload.is_empty() => {}
                Ok(frame) => match frame.channel {
                    Channel::Stdout => {
                        let _ = stdout_tx.send(frame.payload).await;
                    }
                    Channel::Stderr => {
                        let _ = stderr_tx.send(frame.payload).await;
                    }
                    Channel::Error => error_channel.extend(frame.payload),
                    Channel::Stdin | Channel::Resize | Channel::Close => {}
                },
                Err(FrameError::Empty) => {}
                Err(e) => {
                    broken = Some(e.to_string());
                    break;
                }
            }
        }
        drop(stdout_tx);
        drop(stderr_tx);
        let _ = ended_tx.send(());
        let exit = match broken {
            Some(why) if error_channel.is_empty() => Err(KubeletError::Backend(format!(
                "the streaming server's connection broke: {why}"
            ))),
            _ => exit_of(&error_channel),
        };
        let _ = exit_tx.send(exit);
    });

    let exit: ExitWait = Box::pin(async move {
        exit_rx.await.unwrap_or_else(|_| {
            Err(KubeletError::Backend(
                "the streaming session ended without an exit".into(),
            ))
        })
    });
    Ok(StreamSession {
        stdin: req.stdin.then_some(stdin_tx),
        stdout: req.stdout.then_some(stdout_rx),
        stderr: (req.stderr && !req.tty).then_some(stderr_rx),
        resize: req.tty.then_some(resize_tx),
        exit,
    })
}

/// The `(host:port, path)` of a streaming server's `http` URL.
///
/// # Errors
///
/// [`KubeletError::Backend`] for a URL that is not `http`.
pub fn http_target(url: &str) -> Result<(String, String), KubeletError> {
    let rest = url.strip_prefix("http://").ok_or_else(|| {
        KubeletError::Backend(format!("the runtime's streaming URL {url:?} is not http"))
    })?;
    Ok(match rest.find('/') {
        Some(i) => (rest[..i].to_string(), rest[i..].to_string()),
        None => (rest.to_string(), "/".to_string()),
    })
}

fn spdy_failure(url: &str) -> impl Fn(crate::spdy::SpdyError) -> KubeletError + '_ {
    move |e| KubeletError::Backend(format!("streaming server {url:?}: {e}"))
}

/// The streams of one remotecommand session, as client-go opens them.
#[derive(Debug, Clone, Copy)]
struct Streams {
    error: crate::spdy::StreamId,
    stdin: Option<crate::spdy::StreamId>,
    stdout: Option<crate::spdy::StreamId>,
    stderr: Option<crate::spdy::StreamId>,
    resize: Option<crate::spdy::StreamId>,
}

/// Open the stream at `url` over SPDY/3.1 and reduce it to a
/// [`StreamSession`] carrying what `req` asked for.
///
/// # Errors
///
/// [`KubeletError::Backend`] when the streaming server cannot be reached,
/// refuses the upgrade or resets a stream.
pub async fn connect(url: &str, req: &StreamRequest) -> Result<StreamSession, KubeletError> {
    use crate::port_forward_spdy::client::Client;
    use crate::spdy::{Frame, Headers};
    let failed = spdy_failure(url);
    let (host, path) = http_target(url)?;
    let tcp = tokio::net::TcpStream::connect(&host)
        .await
        .map_err(|e| KubeletError::Backend(format!("streaming server {url:?}: {e}")))?;
    let (mut client, _) = Client::upgrade(tcp, &path, SUBPROTOCOL_V4)
        .await
        .map_err(&failed)?;
    let kind = |k: &str| Headers::new().with("streamType", k);
    let error = client.open_with(kind("error")).await.map_err(&failed)?;
    client
        .send(&Frame::Data {
            stream: error,
            fin: true,
            data: Vec::new(),
        })
        .await
        .map_err(&failed)?;
    let wanted = [
        (req.stdin, "stdin"),
        (req.stdout, "stdout"),
        (req.stderr && !req.tty, "stderr"),
        (req.tty, "resize"),
    ];
    let mut ids = [None; 4];
    for (slot, (want, k)) in ids.iter_mut().zip(wanted) {
        if want {
            *slot = Some(client.open_with(kind(k)).await.map_err(&failed)?);
        }
    }
    let streams = Streams {
        error,
        stdin: ids[0],
        stdout: ids[1],
        stderr: ids[2],
        resize: ids[3],
    };

    let (stdout_tx, stdout_rx) = mpsc::channel::<Vec<u8>>(64);
    let (stderr_tx, stderr_rx) = mpsc::channel::<Vec<u8>>(64);
    let (stdin_tx, stdin_rx) = mpsc::channel::<Vec<u8>>(64);
    let (resize_tx, resize_rx) = mpsc::channel::<TerminalSize>(8);
    let (exit_tx, exit_rx) = oneshot::channel::<Result<StreamExit, KubeletError>>();
    tokio::spawn(run_spdy(
        client,
        streams,
        stdin_rx,
        resize_rx,
        streams.stdout.map(|_| stdout_tx),
        streams.stderr.map(|_| stderr_tx),
        exit_tx,
    ));
    let exit: ExitWait = Box::pin(async move {
        exit_rx.await.unwrap_or_else(|_| {
            Err(KubeletError::Backend(
                "the streaming session ended without an exit".into(),
            ))
        })
    });
    Ok(StreamSession {
        stdin: streams.stdin.map(|_| stdin_tx),
        stdout: streams.stdout.map(|_| stdout_rx),
        stderr: streams.stderr.map(|_| stderr_rx),
        resize: streams.resize.map(|_| resize_tx),
        exit,
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_spdy(
    mut client: crate::port_forward_spdy::client::Client,
    streams: Streams,
    mut stdin_rx: mpsc::Receiver<Vec<u8>>,
    mut resize_rx: mpsc::Receiver<TerminalSize>,
    mut stdout_tx: Option<mpsc::Sender<Vec<u8>>>,
    mut stderr_tx: Option<mpsc::Sender<Vec<u8>>>,
    exit_tx: oneshot::Sender<Result<StreamExit, KubeletError>>,
) {
    use crate::spdy::Frame;
    let mut error_channel = Vec::new();
    let mut error_done = false;
    let mut stdin_open = streams.stdin.is_some();
    let mut resizes_open = streams.resize.is_some();
    let mut broken = None;
    while !(error_done && stdout_tx.is_none() && stderr_tx.is_none()) {
        tokio::select! {
            frame = client.recv() => match frame {
                Ok(Some(Frame::Data { stream, fin, data })) => {
                    if !data.is_empty() {
                        let delta = u32::try_from(data.len()).unwrap_or(u32::MAX);
                        let _ = client.send(&Frame::WindowUpdate { stream, delta }).await;
                    }
                    if Some(stream) == streams.stdout {
                        if let (Some(tx), false) = (&stdout_tx, data.is_empty()) {
                            let _ = tx.send(data).await;
                        }
                        if fin {
                            stdout_tx = None;
                        }
                    } else if Some(stream) == streams.stderr {
                        if let (Some(tx), false) = (&stderr_tx, data.is_empty()) {
                            let _ = tx.send(data).await;
                        }
                        if fin {
                            stderr_tx = None;
                        }
                    } else if stream == streams.error {
                        error_channel.extend(data);
                        error_done |= fin;
                    }
                }
                Ok(Some(Frame::RstStream { stream, .. })) => {
                    if Some(stream) == streams.stdout {
                        stdout_tx = None;
                    } else if Some(stream) == streams.stderr {
                        stderr_tx = None;
                    } else if stream == streams.error {
                        error_done = true;
                    }
                }
                Ok(Some(Frame::Ping { id })) => {
                    let _ = client.send(&Frame::Ping { id }).await;
                }
                Ok(Some(Frame::GoAway { .. }) | None) => break,
                Ok(Some(_)) => {}
                Err(e) => {
                    broken = Some(e.to_string());
                    break;
                }
            },
            chunk = stdin_rx.recv(), if stdin_open => {
                let stream = streams.stdin.unwrap_or_default();
                let frame = match chunk {
                    Some(data) => Frame::Data { stream, fin: false, data },
                    None => {
                        stdin_open = false;
                        Frame::Data { stream, fin: true, data: Vec::new() }
                    }
                };
                if client.send(&frame).await.is_err() {
                    break;
                }
            },
            size = resize_rx.recv(), if resizes_open => match size {
                Some(size) => {
                    let stream = streams.resize.unwrap_or_default();
                    let data = format!("{{\"Width\":{},\"Height\":{}}}", size.width, size.height).into_bytes();
                    if client.send(&Frame::Data { stream, fin: false, data }).await.is_err() {
                        break;
                    }
                }
                None => resizes_open = false,
            },
        }
    }
    drop(stdout_tx);
    drop(stderr_tx);
    let exit = match broken {
        Some(why) if error_channel.is_empty() => Err(KubeletError::Backend(format!(
            "the streaming server's connection broke: {why}"
        ))),
        _ => exit_of(&error_channel),
    };
    let _ = exit_tx.send(exit);
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

    async fn server<F, Fut>(protocol: &'static str, body: F) -> String
    where
        F: FnOnce(tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>) -> Fut
            + Send
            + 'static,
        Fut: std::future::Future<Output = ()> + Send,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let ws = tokio_tungstenite::accept_hdr_async(tcp, |_: &Request, mut resp: Response| {
                resp.headers_mut()
                    .insert("Sec-WebSocket-Protocol", HeaderValue::from_static(protocol));
                Ok(resp)
            })
            .await
            .expect("upgrade");
            body(ws).await;
        });
        format!("http://{addr}/exec/token")
    }

    struct SpdyPeer {
        io: tokio::net::TcpStream,
        reader: crate::spdy::FrameReader,
        writer: crate::spdy::FrameWriter,
        streams: std::collections::BTreeMap<String, crate::spdy::StreamId>,
    }

    impl SpdyPeer {
        async fn recv(&mut self) -> Option<crate::spdy::Frame> {
            use tokio::io::AsyncReadExt as _;
            loop {
                if let Some(f) = self.reader.next_frame().expect("frame") {
                    return Some(f);
                }
                let mut buf = [0u8; 4096];
                let n = self.io.read(&mut buf).await.ok()?;
                if n == 0 {
                    return None;
                }
                self.reader.push(&buf[..n]);
            }
        }

        async fn send(&mut self, f: crate::spdy::Frame) {
            use tokio::io::AsyncWriteExt as _;
            let bytes = self.writer.encode(&f);
            self.io.write_all(&bytes).await.expect("write");
        }

        async fn next_data(&mut self) -> Option<(String, bool, Vec<u8>)> {
            use crate::spdy::{Frame, Headers};
            loop {
                match self.recv().await? {
                    Frame::SynStream {
                        stream, headers, ..
                    } => {
                        let kind = headers.get("streamtype").unwrap_or_default().to_string();
                        self.streams.insert(kind, stream);
                        self.send(Frame::SynReply {
                            stream,
                            fin: false,
                            headers: Headers::new(),
                        })
                        .await;
                    }
                    Frame::Data { stream, fin, data } => {
                        let kind = self
                            .streams
                            .iter()
                            .find(|(_, id)| **id == stream)
                            .map(|(k, _)| k.clone())
                            .unwrap_or_default();
                        return Some((kind, fin, data));
                    }
                    _ => {}
                }
            }
        }

        async fn write(&mut self, kind: &str, fin: bool, data: &[u8]) {
            let stream = self.streams[kind];
            self.send(crate::spdy::Frame::Data {
                stream,
                fin,
                data: data.to_vec(),
            })
            .await;
        }
    }

    async fn spdy_server<F, Fut>(body: F) -> String
    where
        F: FnOnce(SpdyPeer) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send,
    {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (mut io, _) = listener.accept().await.expect("accept");
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                io.read_exact(&mut byte).await.expect("head");
                head.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
            assert!(head.contains("upgrade: spdy/3.1"), "{head}");
            assert!(
                head.contains("x-stream-protocol-version: v4.channel.k8s.io"),
                "{head}"
            );
            io.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\nX-Stream-Protocol-Version: v4.channel.k8s.io\r\n\r\n",
            )
            .await
            .expect("101");
            body(SpdyPeer {
                io,
                reader: crate::spdy::FrameReader::default(),
                writer: crate::spdy::FrameWriter::default(),
                streams: std::collections::BTreeMap::new(),
            })
            .await;
        });
        format!("http://{addr}/exec/token")
    }

    fn status(code: i32) -> Vec<u8> {
        serde_json::to_vec(&exec_channel::exit_status(code)).expect("status")
    }

    #[tokio::test]
    async fn over_spdy_stdin_closes_alone_and_the_output_and_exit_still_arrive() {
        let url = spdy_server(|mut peer| async move {
            let mut got = Vec::new();
            while let Some((kind, fin, data)) = peer.next_data().await {
                if kind == "stdin" {
                    got.extend(data);
                    if fin {
                        break;
                    }
                }
            }
            let mut out = b"echo:".to_vec();
            out.extend(&got);
            peer.write("stdout", true, &out).await;
            peer.write("stderr", true, b"warn").await;
            peer.write("error", true, &status(3)).await;
        })
        .await;
        let req = StreamRequest {
            argv: vec!["cat".into()],
            stdin: true,
            stdout: true,
            stderr: true,
            tty: false,
        };
        let mut session = connect(&url, &req).await.expect("session");
        let stdin = session.stdin.take().expect("stdin");
        stdin.send(b"ping".to_vec()).await.unwrap();
        drop(stdin);
        let mut stdout = session.stdout.take().expect("stdout");
        let mut stderr = session.stderr.take().expect("stderr");
        assert_eq!(stdout.recv().await.as_deref(), Some(&b"echo:ping"[..]));
        assert_eq!(stderr.recv().await.as_deref(), Some(&b"warn"[..]));
        assert_eq!(session.exit.await.unwrap(), StreamExit::Code(3));
    }

    #[tokio::test]
    async fn over_spdy_a_terminal_sends_resizes_on_their_own_stream() {
        let url = spdy_server(|mut peer| async move {
            while let Some((kind, _, data)) = peer.next_data().await {
                if kind == "resize" {
                    let size = exec_channel::parse_resize(&data).expect("resize");
                    let line = format!("{}x{}", size.width, size.height);
                    peer.write("stdout", true, line.as_bytes()).await;
                    peer.write("error", true, &status(0)).await;
                    break;
                }
            }
        })
        .await;
        let req = StreamRequest {
            argv: vec!["sh".into()],
            stdin: false,
            stdout: true,
            stderr: true,
            tty: true,
        };
        let mut session = connect(&url, &req).await.expect("session");
        assert!(session.stderr.is_none());
        session
            .resize
            .as_ref()
            .expect("resize")
            .send(TerminalSize {
                width: 80,
                height: 24,
            })
            .await
            .unwrap();
        let mut stdout = session.stdout.take().expect("stdout");
        assert_eq!(stdout.recv().await.as_deref(), Some(&b"80x24"[..]));
        assert_eq!(session.exit.await.unwrap(), StreamExit::Code(0));
    }

    #[test]
    fn a_streaming_url_names_its_host_and_path() {
        assert_eq!(
            http_target("http://127.0.0.1:41/exec/t0k").unwrap(),
            ("127.0.0.1:41".to_string(), "/exec/t0k".to_string())
        );
        assert!(http_target("https://h/x").is_err());
    }

    #[test]
    fn a_runtime_url_becomes_a_websocket_url() {
        assert_eq!(
            ws_url("http://127.0.0.1:1/exec/t").unwrap(),
            "ws://127.0.0.1:1/exec/t"
        );
        assert_eq!(ws_url("https://h/attach/t").unwrap(), "wss://h/attach/t");
        assert!(ws_url("unix:///run/x").is_err());
    }

    #[test]
    fn the_exit_is_read_from_the_error_channel() {
        let status = |c| serde_json::to_vec(&exec_channel::exit_status(c)).unwrap();
        assert_eq!(exit_of(&status(0)).unwrap(), StreamExit::Code(0));
        assert_eq!(exit_of(&status(7)).unwrap(), StreamExit::Code(7));
        assert_eq!(exit_of(&[]).unwrap(), StreamExit::Ended);
        assert!(exit_of(br#"{"status":"Failure","message":"no such container"}"#).is_err());
    }

    #[tokio::test]
    async fn stdin_reaches_the_runtime_and_its_output_and_exit_come_back() {
        let url = server(SUBPROTOCOL_V5, |mut ws| async move {
            let mut got = Vec::new();
            while let Some(Ok(Message::Binary(b))) = ws.next().await {
                let frame =
                    exec_channel::decode_from_client(&b, Subprotocol::V5).expect("client frame");
                match frame.channel {
                    Channel::Stdin => got.extend(frame.payload),
                    Channel::Close => break,
                    _ => {}
                }
            }
            let mut out = b"echo:".to_vec();
            out.extend(&got);
            ws.send(Message::Binary(exec_channel::encode(Channel::Stdout, &out)))
                .await
                .unwrap();
            ws.send(Message::Binary(exec_channel::encode(
                Channel::Stderr,
                b"warn",
            )))
            .await
            .unwrap();
            let status = serde_json::to_vec(&exec_channel::exit_status(3)).unwrap();
            ws.send(Message::Binary(exec_channel::encode(
                Channel::Error,
                &status,
            )))
            .await
            .unwrap();
            let _ = ws.close(None).await;
        })
        .await;
        let req = StreamRequest {
            argv: vec!["cat".into()],
            stdin: true,
            stdout: true,
            stderr: true,
            tty: false,
        };
        let mut session = connect_websocket(&url, &req).await.expect("session");
        let stdin = session.stdin.take().expect("stdin");
        stdin.send(b"ping".to_vec()).await.unwrap();
        drop(stdin);
        let mut stdout = session.stdout.take().expect("stdout");
        let mut stderr = session.stderr.take().expect("stderr");
        assert_eq!(stdout.recv().await.as_deref(), Some(&b"echo:ping"[..]));
        assert_eq!(stderr.recv().await.as_deref(), Some(&b"warn"[..]));
        assert_eq!(session.exit.await.unwrap(), StreamExit::Code(3));
    }

    #[tokio::test]
    async fn a_terminal_session_sends_resizes_and_carries_no_stderr() {
        let url = server(SUBPROTOCOL_V4, |mut ws| async move {
            while let Some(Ok(Message::Binary(b))) = ws.next().await {
                let frame =
                    exec_channel::decode_from_client(&b, Subprotocol::V4).expect("client frame");
                if frame.channel == Channel::Resize {
                    let size = exec_channel::parse_resize(&frame.payload).expect("resize");
                    let line = format!("{}x{}", size.width, size.height);
                    ws.send(Message::Binary(exec_channel::encode(
                        Channel::Stdout,
                        line.as_bytes(),
                    )))
                    .await
                    .unwrap();
                    let status = serde_json::to_vec(&exec_channel::exit_status(0)).unwrap();
                    ws.send(Message::Binary(exec_channel::encode(
                        Channel::Error,
                        &status,
                    )))
                    .await
                    .unwrap();
                    let _ = ws.close(None).await;
                    break;
                }
            }
        })
        .await;
        let req = StreamRequest {
            argv: vec!["sh".into()],
            stdin: false,
            stdout: true,
            stderr: true,
            tty: true,
        };
        let mut session = connect_websocket(&url, &req).await.expect("session");
        assert!(session.stderr.is_none());
        session
            .resize
            .as_ref()
            .expect("resize")
            .send(TerminalSize {
                width: 80,
                height: 24,
            })
            .await
            .unwrap();
        let mut stdout = session.stdout.take().expect("stdout");
        assert_eq!(stdout.recv().await.as_deref(), Some(&b"80x24"[..]));
        assert_eq!(session.exit.await.unwrap(), StreamExit::Code(0));
    }

    #[tokio::test]
    async fn an_attach_that_closes_without_a_status_has_ended() {
        let url = server(SUBPROTOCOL_V5, |mut ws| async move {
            ws.send(Message::Binary(exec_channel::encode(
                Channel::Stdout,
                b"line",
            )))
            .await
            .unwrap();
            let _ = ws.close(None).await;
        })
        .await;
        let req = StreamRequest {
            argv: Vec::new(),
            stdin: false,
            stdout: true,
            stderr: false,
            tty: false,
        };
        let mut session = connect_websocket(&url, &req).await.expect("session");
        let mut stdout = session.stdout.take().expect("stdout");
        assert_eq!(stdout.recv().await.as_deref(), Some(&b"line"[..]));
        assert_eq!(session.exit.await.unwrap(), StreamExit::Ended);
    }
}

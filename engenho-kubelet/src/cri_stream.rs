//! A client for a CRI runtime's streaming server.
//!
//! CRI `Exec` and `Attach` answer with a URL on the runtime's own streaming
//! server. containerd and CRI-O both embed upstream's, which serves the same
//! `v5`/`v4.channel.k8s.io` WebSocket protocol the kubelet API serves kubectl
//! ([`crate::exec_channel`]). This module speaks the client side of it and
//! reduces the connection to a [`StreamSession`], so the kubelet's WebSocket
//! pump proxies a CRI container's stream as it proxies any other backend's.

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
pub async fn connect(url: &str, req: &StreamRequest) -> Result<StreamSession, KubeletError> {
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
        let mut session = connect(&url, &req).await.expect("session");
        let mut stdout = session.stdout.take().expect("stdout");
        assert_eq!(stdout.recv().await.as_deref(), Some(&b"line"[..]));
        assert_eq!(session.exit.await.unwrap(), StreamExit::Ended);
    }
}

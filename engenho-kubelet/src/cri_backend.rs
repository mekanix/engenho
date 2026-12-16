//! `CriBackend` — the kubelet driving a container runtime over CRI.
//!
//! ★ WHY THIS EXISTS AND `podman_api` DOES NOT SUFFICE. Upstream's kubelet
//! speaks CRI and nothing else; containerd, CRI-O and youki all implement it
//! and none of them speaks podman's libpod API. A Kubernetes distribution
//! whose kubelet can only drive one runtime is not a distribution, and the
//! seam being a typed protobuf rather than an HTTP shape nobody versions is
//! what converts a class of silent breakage into a compile error.
//!
//! ── ★ THE SANDBOX IS THE WHOLE DIFFICULTY ─────────────────────────────────
//! CRI is POD-oriented: `RunPodSandbox` → `CreateContainer(sandbox_id)` →
//! `StartContainer`. [`ContainerRuntime`] is CONTAINER-oriented — seven
//! methods, every one keyed by an opaque container id, with no per-pod hook
//! anywhere. The gap is bridged HERE rather than by reshaping the trait,
//! because the trait's other two implementors have no sandbox concept and
//! giving them one would be a large change to serve a single caller.
//!
//! The bridge is honest about its cost: this backend keeps its own
//! `(pod → sandbox)` map and creates a sandbox on the first container of a
//! pod. That is correct *because* [`PodIdentity`] now travels on the spec —
//! before it did, the only pod key available was `format!("{ns}_{pod}_{c}")`,
//! a join the kubelet explicitly forbids reversing, and any grouping built on
//! parsing it would have been wrong for a name containing `_`.
//!
//! ★ WHAT IS DEFERRED, NAMED RATHER THAN HIDDEN — see `sandbox_for`:
//! sandbox teardown is driven by container removal, so a pod whose containers
//! are all removed leaves its sandbox until [`CriBackend::reap_sandboxes`] is
//! called. There is no per-pod delete hook on the trait to do better.

use std::collections::BTreeMap;
use std::path::PathBuf;

use async_trait::async_trait;
use tokio::sync::{Mutex, OnceCell};
use tonic::transport::Channel;

use crate::backend::{
    ContainerRuntime, ContainerSpec, ContainerStatus, ExecOutcome, LogOptions, PodIdentity,
};
use crate::cri::{Endpoint, RunState, v1};
use crate::error::KubeletError;

/// Where CRI runtimes are told to write container logs, and where this
/// backend reads them back from.
///
/// ★ CRI HAS NO READ-LOG RPC. The complete `RuntimeService` contains
/// `ReopenContainerLog` and nothing else log-shaped: the kubelet CHOOSES the
/// path, hands it down at create time, and parses the file itself. So
/// `log_directory` is load-bearing — a backend that leaves it empty produces a
/// runtime writing logs wherever it likes, and `kubectl logs` then returns 200
/// with an empty body rather than an error.
pub const POD_LOG_ROOT: &str = "/var/log/pods";

/// A capability every Pod depends on that this backend does not provide yet.
///
/// ★ EACH ONE IS A SILENT DROP. The container starts and runs; what the Pod
/// declared is simply not there, and nothing on the Pod says so. That is why
/// [`crate::config_bridge`] refuses to construct this backend while any entry
/// of [`UNSUPPORTED`] remains, rather than let a node run pods on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CriGap {
    /// `ContainerSpec::mounts` is never lowered onto `ContainerConfig.mounts`:
    /// every configMap, secret and emptyDir, and the service-account token,
    /// is absent inside the container.
    Mounts,
    /// No pod IP is ever read back — it lives on the sandbox
    /// (`PodSandboxStatus`), which nothing here reads — so `status.podIP`
    /// stays empty and no Endpoints object ever lists the Pod.
    PodIp,
    /// `ContainerSpec::confinement` is never lowered onto the container's
    /// `LinuxContainerSecurityContext`: `runAsUser`, dropped capabilities and
    /// a read-only root filesystem are replaced by the runtime's defaults.
    Confinement,
    /// `workingDir` is never sent: the container runs in the image's own.
    WorkingDir,
    /// `stdin`, `stdinOnce` and `tty` are never sent: a container that asked
    /// for a terminal runs without one.
    Stdio,
    /// Every container is stopped with a fixed 30 s window, whatever the pod's
    /// `terminationGracePeriodSeconds`.
    TerminationGrace,
    /// The log file the runtime writes is never read: `kubectl logs` is
    /// refused.
    Logs,
    /// `hostNetwork`, `hostPID` and `hostIPC` are never sent, and neither is
    /// the per-container PID namespace upstream asks for: the runtime's
    /// defaults decide which namespaces a pod shares.
    HostNamespaces,
    /// `hostPort` is never sent as a sandbox port mapping: nothing listens on
    /// the host port.
    HostPorts,
    /// `dnsPolicy`, `dnsConfig` and `hostname` are never sent: every pod
    /// gets the host's resolver and its own name as hostname.
    Dns,
    /// The pod's `sysctls` are never sent.
    Sysctls,
    /// Images are pulled with no credential, whatever the pod's
    /// `imagePullSecrets` name.
    PullAuth,
}

impl std::fmt::Display for CriGap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Mounts => "drops every volume mount",
            Self::PodIp => "never reports a pod IP",
            Self::Confinement => "drops the pod's securityContext",
            Self::WorkingDir => "drops the container's workingDir",
            Self::Stdio => "drops stdin and tty",
            Self::TerminationGrace => "ignores terminationGracePeriodSeconds",
            Self::Logs => "serves no container log",
            Self::HostNamespaces => "drops hostNetwork, hostPID and hostIPC",
            Self::HostPorts => "drops every hostPort",
            Self::Dns => "drops dnsPolicy, dnsConfig and hostname",
            Self::Sysctls => "drops the pod's sysctls",
            Self::PullAuth => "pulls without imagePullSecrets",
        })
    }
}

/// The gaps this backend has at this commit.
///
/// Closing one is: implement it, delete its entry here, and once the list is
/// empty the construction refusal lifts with no other change. The
/// `*_gap_is_declared_iff_*` tests hold this list to the code in both
/// directions — an entry cannot outlive its gap, nor go before the gap
/// closes. That is a CI-caught gate, not a type.
///
/// These are the drops that change what a Pod declared, audited field by
/// field against `ContainerConfig` and `PodSandboxConfig`. `network_aliases`
/// and `host_add` are podman-network concepts CRI has no field for.
pub const UNSUPPORTED: &[CriGap] = &[];

/// A NON-EMPTY set of [`CriGap`]s — what a construction refusal carries.
///
/// The field is private and [`Self::outstanding`] is the only public
/// constructor, so a refusal that names no reason cannot be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CriGaps(&'static [CriGap]);

impl CriGaps {
    /// The gaps in [`UNSUPPORTED`], or `None` once every one is closed.
    #[must_use]
    pub fn outstanding() -> Option<Self> {
        Self::nonempty(UNSUPPORTED)
    }

    fn nonempty(gaps: &'static [CriGap]) -> Option<Self> {
        (!gaps.is_empty()).then_some(Self(gaps))
    }

    /// Whether `gap` is among these.
    #[must_use]
    pub fn contains(self, gap: CriGap) -> bool {
        self.0.contains(&gap)
    }

    /// Every gap, in declaration order.
    #[must_use]
    pub fn as_slice(self) -> &'static [CriGap] {
        self.0
    }
}

impl std::fmt::Display for CriGaps {
    /// One clause per gap, `"; "`-separated.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, gap) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str("; ")?;
            }
            std::fmt::Display::fmt(gap, f)?;
        }
        Ok(())
    }
}

/// The key a sandbox is tracked under. `uid` is included because it is what
/// distinguishes a Pod from its own replacement after a delete/recreate — two
/// Pods with the same namespace/name are a normal occurrence, and keying
/// without the uid would hand the new Pod the dead one's sandbox.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PodKey {
    namespace: String,
    name: String,
    uid: String,
}

impl PodKey {
    fn of(id: &PodIdentity) -> Self {
        Self {
            namespace: id.namespace.clone(),
            name: id.name.clone(),
            uid: id.uid.clone(),
        }
    }

    /// `/var/log/pods/<ns>_<name>_<uid>/` — upstream's own layout, reproduced
    /// so anything else reading this node's logs (a log shipper, a human) finds
    /// them where every other Kubernetes node puts them.
    fn log_directory(&self) -> String {
        let mut p = String::from(POD_LOG_ROOT);
        p.push('/');
        p.push_str(&self.namespace);
        p.push('_');
        p.push_str(&self.name);
        p.push('_');
        p.push_str(&self.uid);
        p
    }
}

/// A sandbox this backend created, and the pod IP its runtime reported.
#[derive(Clone, Debug)]
struct Sandbox {
    id: String,
    /// Read once, from `PodSandboxStatus`, right after `RunPodSandbox`: the
    /// address belongs to the sandbox and is stable across its containers'
    /// restarts.
    ip: Option<String>,
    /// What `RunPodSandbox` was sent. `CreateContainer` and `PullImage` carry
    /// it again, as upstream's kubelet does: containerd refuses a container
    /// without it and CRI-O answers "sandbox config is nil".
    config: v1::PodSandboxConfig,
}

/// Create the directory a container's log file lands in, as upstream's
/// kubelet does before `CreateContainer`: `<log_directory>/<container>/`.
///
/// containerd creates it itself; CRI-O hands the path to conmon, which opens
/// the file without creating its parent and fails the container.
fn ensure_log_dir(
    sandbox: &v1::PodSandboxConfig,
    container: &v1::ContainerConfig,
) -> std::io::Result<std::path::PathBuf> {
    let file = std::path::Path::new(&sandbox.log_directory).join(&container.log_path);
    let dir = file.parent().map_or_else(
        || std::path::PathBuf::from(&sandbox.log_directory),
        std::path::Path::to_path_buf,
    );
    std::fs::create_dir_all(&dir)?;
    Ok(file)
}

/// The `RunPodSandboxRequest` for `config` under `handler`.
fn run_sandbox_request(config: &v1::PodSandboxConfig, handler: &str) -> v1::RunPodSandboxRequest {
    v1::RunPodSandboxRequest {
        config: Some(config.clone()),
        runtime_handler: handler.to_string(),
    }
}

/// The `ExecRequest` for a streamed exec; a terminal carries no stderr.
fn exec_request(container_id: &str, req: &crate::stream::StreamRequest) -> v1::ExecRequest {
    v1::ExecRequest {
        container_id: container_id.to_string(),
        cmd: req.argv.clone(),
        tty: req.tty,
        stdin: req.stdin,
        stdout: req.stdout,
        stderr: req.stderr && !req.tty,
    }
}

/// The `AttachRequest` for an attach; a terminal carries no stderr.
fn attach_request(container_id: &str, req: &crate::stream::StreamRequest) -> v1::AttachRequest {
    v1::AttachRequest {
        container_id: container_id.to_string(),
        stdin: req.stdin,
        tty: req.tty,
        stdout: req.stdout,
        stderr: req.stderr && !req.tty,
    }
}

/// The `CreateContainerRequest` for a container in `sandbox`.
fn create_request(sandbox: &Sandbox, config: v1::ContainerConfig) -> v1::CreateContainerRequest {
    v1::CreateContainerRequest {
        pod_sandbox_id: sandbox.id.clone(),
        config: Some(config),
        sandbox_config: Some(sandbox.config.clone()),
    }
}

/// The kubelet's CRI client.
pub struct CriBackend {
    endpoint: Endpoint,
    /// Dialed on first use, not in the constructor.
    ///
    /// ★ [`crate::config_bridge::make_container_runtime`] is SYNCHRONOUS; a
    /// gRPC dial is async. Connecting lazily keeps construction free of I/O
    /// and mirrors `PodmanApiBackend::discover`, which likewise decides the
    /// endpoint synchronously by stat-ing it and does its I/O later.
    channel: OnceCell<Channel>,
    sandboxes: Mutex<BTreeMap<PodKey, Sandbox>>,
    /// Which sandbox each container id belongs to, so `remove` can drop a
    /// sandbox whose last container is gone.
    container_pod: Mutex<BTreeMap<String, PodKey>>,
    /// Each started container's `terminationGracePeriodSeconds`, which
    /// `StopContainer` is sent as its timeout.
    grace: Mutex<BTreeMap<String, crate::backend::TerminationGrace>>,
    /// `(host, port)` injected into every container as the
    /// `KUBERNETES_SERVICE_*` block.
    ///
    /// Carried here for the same reason both podman backends carry it: an
    /// in-cluster client with no service env reports "no kubeconfig", which is
    /// correct-but-useless and is exactly what pangea-operator hit.
    kubernetes_service: Option<(String, u16)>,
    /// The runtime handler every sandbox is run under: the name of an OCI
    /// runtime the CRI runtime is configured with (youki, crun, runc). Empty
    /// is the runtime's default.
    runtime_handler: String,
}

/// The label naming the pod a sandbox or container belongs to, upstream's.
pub const POD_UID_LABEL: &str = "io.kubernetes.pod.uid";
/// The label naming a container within its pod, upstream's.
pub const CONTAINER_NAME_LABEL: &str = "io.kubernetes.container.name";
/// The label marking a sandbox this backend created, so a restarted kubelet
/// releases only its own.
pub const MANAGED_LABEL: &str = "engenho.pleme.io/managed";

/// The labels a sandbox for `key` carries.
fn sandbox_labels(key: &PodKey) -> std::collections::HashMap<String, String> {
    [
        (POD_UID_LABEL, key.uid.as_str()),
        ("io.kubernetes.pod.name", key.name.as_str()),
        ("io.kubernetes.pod.namespace", key.namespace.as_str()),
        (MANAGED_LABEL, "true"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

/// The labels a container started for `spec` carries: its pod and its name,
/// which is how a restarted kubelet finds it again.
fn container_labels(spec: &ContainerSpec) -> std::collections::HashMap<String, String> {
    [
        (POD_UID_LABEL, spec.pod.uid.as_str()),
        (CONTAINER_NAME_LABEL, spec.pod.container_name.as_str()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

/// The container a previous kubelet left that `start` adopts: a RUNNING one.
/// A stopped container is replaced, not adopted (`Readoption::AdoptsRunning`).
fn adoptable(containers: &[v1::Container]) -> Option<&v1::Container> {
    containers
        .iter()
        .find(|c| c.state == v1::ContainerState::ContainerRunning as i32)
}

/// The sandboxes this backend made whose pod is not among `bound_pods`: what
/// a restarted kubelet releases.
fn unclaimed<'a>(
    sandboxes: &'a [v1::PodSandbox],
    bound_pods: &std::collections::BTreeSet<String>,
) -> Vec<&'a str> {
    sandboxes
        .iter()
        .filter(|s| s.labels.get(MANAGED_LABEL).map(String::as_str) == Some("true"))
        .filter(|s| {
            s.labels
                .get(POD_UID_LABEL)
                .is_none_or(|uid| !bound_pods.contains(uid))
        })
        .map(|s| s.id.as_str())
        .collect()
}

/// A container's cumulative CPU and working set, from the runtime's stats.
fn cumulative_of(stats: &v1::ContainerStats) -> Option<crate::usage::Cumulative> {
    Some(crate::usage::Cumulative {
        cpu_ns: stats.cpu.as_ref()?.usage_core_nano_seconds.as_ref()?.value,
        memory_working_set_bytes: stats.memory.as_ref()?.working_set_bytes.as_ref()?.value,
    })
}

impl CriBackend {
    /// Select an endpoint without connecting to it.
    ///
    /// Probes `endpoint` if given, else the upstream default order, and takes
    /// the first socket that EXISTS ([`crate::cri::find_endpoint`]).
    /// Existence is not reachability: the dial happens on first use and its
    /// failure is a typed error there.
    #[must_use]
    pub fn discover(endpoint: Option<&str>) -> Option<Self> {
        crate::cri::find_endpoint(endpoint).map(Self::over)
    }

    /// A backend for exactly `endpoint`, whether or not its socket exists
    /// yet: a runtime class bound to one runtime's socket is never served by
    /// another, and a socket that is not up answers each call with the dial
    /// error that names it.
    #[must_use]
    pub fn at(endpoint: &str) -> Option<Self> {
        Endpoint::parse(endpoint).map(Self::over)
    }

    fn over(endpoint: Endpoint) -> Self {
        Self {
            endpoint,
            channel: OnceCell::new(),
            sandboxes: Mutex::new(BTreeMap::new()),
            container_pod: Mutex::new(BTreeMap::new()),
            grace: Mutex::new(BTreeMap::new()),
            kubernetes_service: None,
            runtime_handler: String::new(),
        }
    }

    /// Builder: run every sandbox under the runtime handler `handler`.
    #[must_use]
    pub fn with_runtime_handler(mut self, handler: impl Into<String>) -> Self {
        self.runtime_handler = handler.into();
        self
    }

    /// The runtime handler this backend runs sandboxes under; empty is the
    /// runtime's default.
    #[must_use]
    pub fn runtime_handler(&self) -> &str {
        &self.runtime_handler
    }

    /// The endpoint this backend will dial.
    #[must_use]
    pub fn endpoint_path(&self) -> &str {
        self.endpoint.path()
    }

    /// Builder: the API-server coordinates injected into every container.
    #[must_use]
    pub fn with_kubernetes_service(mut self, host: impl Into<String>, port: u16) -> Self {
        self.kubernetes_service = Some((host.into(), port));
        self
    }

    async fn conn(&self) -> Result<Channel, KubeletError> {
        self.channel
            .get_or_try_init(|| async {
                let path = PathBuf::from(self.endpoint.path());
                // The URI is ignored by the connector but tonic requires a
                // syntactically valid one. Same shape engenho-csi already uses
                // to dial a CSI driver's unix socket.
                tonic::transport::Endpoint::try_from("http://cri.local")
                    .map_err(|e| KubeletError::Backend(e.to_string()))?
                    .connect_timeout(std::time::Duration::from_secs(10))
                    .connect_with_connector(tower::service_fn(move |_| {
                        let p = path.clone();
                        async move {
                            let s = tokio::net::UnixStream::connect(p).await?;
                            Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(s))
                        }
                    }))
                    .await
                    .map_err(|e| {
                        KubeletError::Backend(format!(
                            "CRI dial failed at {}: {e}",
                            self.endpoint.path()
                        ))
                    })
            })
            .await
            .cloned()
    }

    async fn runtime(
        &self,
    ) -> Result<v1::runtime_service_client::RuntimeServiceClient<Channel>, KubeletError> {
        Ok(v1::runtime_service_client::RuntimeServiceClient::new(
            self.conn().await?,
        ))
    }

    async fn images(
        &self,
    ) -> Result<v1::image_service_client::ImageServiceClient<Channel>, KubeletError> {
        Ok(v1::image_service_client::ImageServiceClient::new(
            self.conn().await?,
        ))
    }

    /// The sandbox for this container's pod, creating it if absent.
    async fn sandbox_for(&self, spec: &ContainerSpec) -> Result<(PodKey, Sandbox), KubeletError> {
        if !spec.pod.is_present() {
            // Refused rather than guessed. Inventing an identity would key a
            // sandbox on "" and silently put unrelated containers in one pod.
            return Err(KubeletError::Backend(format!(
                "CRI needs a pod identity and this spec carries none (container {:?}); \
                 a spec built outside the Pod path cannot be run on CRI",
                spec.name
            )));
        }
        let key = PodKey::of(&spec.pod);
        if let Some(sandbox) = self.sandboxes.lock().await.get(&key) {
            return Ok((key, sandbox.clone()));
        }
        let host_resolv = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
        let cfg = sandbox_config(&key, spec, &host_resolv);
        let mut rt = self.runtime().await?;
        let ready = rt
            .list_pod_sandbox(v1::ListPodSandboxRequest {
                filter: Some(v1::PodSandboxFilter {
                    state: Some(v1::PodSandboxStateValue {
                        state: v1::PodSandboxState::SandboxReady as i32,
                    }),
                    label_selector: [(POD_UID_LABEL.to_string(), key.uid.clone())]
                        .into_iter()
                        .collect(),
                    ..Default::default()
                }),
            })
            .await
            .map_err(|e| KubeletError::Backend(format!("ListPodSandbox: {e}")))?
            .into_inner()
            .items
            .into_iter()
            .next()
            .map(|s| s.id);
        let sandbox_id = match ready {
            Some(id) => id,
            None => {
                rt.run_pod_sandbox(run_sandbox_request(&cfg, &self.runtime_handler))
                    .await
                    .map_err(|e| KubeletError::Backend(format!("RunPodSandbox: {e}")))?
                    .into_inner()
                    .pod_sandbox_id
            }
        };
        let resp = v1::RunPodSandboxResponse {
            pod_sandbox_id: sandbox_id,
        };
        let status = rt
            .pod_sandbox_status(v1::PodSandboxStatusRequest {
                pod_sandbox_id: resp.pod_sandbox_id.clone(),
                verbose: false,
            })
            .await
            .map_err(|e| KubeletError::Backend(format!("PodSandboxStatus: {e}")))?
            .into_inner();
        let sandbox = Sandbox {
            id: resp.pod_sandbox_id,
            ip: status.status.as_ref().and_then(sandbox_ip),
            config: cfg,
        };
        self.sandboxes
            .lock()
            .await
            .insert(key.clone(), sandbox.clone());
        Ok((key, sandbox))
    }

    /// A RUNNING container a previous kubelet left for `spec`'s pod and
    /// container, adopted: tracked as if this process had started it. A
    /// stopped one is removed so the create that follows takes its name.
    async fn adopt(&self, spec: &ContainerSpec) -> Result<Option<ContainerStatus>, KubeletError> {
        if !spec.pod.is_present() {
            return Ok(None);
        }
        let mut rt = self.runtime().await?;
        let found = rt
            .list_containers(v1::ListContainersRequest {
                filter: Some(v1::ContainerFilter {
                    label_selector: container_labels(spec),
                    ..Default::default()
                }),
            })
            .await
            .map_err(|e| KubeletError::Backend(format!("ListContainers: {e}")))?
            .into_inner()
            .containers;
        let adopted = adoptable(&found).map(|c| c.id.clone());
        for stale in found.iter().filter(|c| Some(&c.id) != adopted.as_ref()) {
            rt.remove_container(v1::RemoveContainerRequest {
                container_id: stale.id.clone(),
            })
            .await
            .map_err(|e| KubeletError::Backend(format!("RemoveContainer {}: {e}", stale.id)))?;
        }
        let Some(id) = adopted else {
            return Ok(None);
        };
        let (key, _) = self.sandbox_for(spec).await?;
        self.track(&id, key, spec).await;
        self.status(&id).await
    }

    /// Record a started container against its pod.
    async fn track(&self, container_id: &str, key: PodKey, spec: &ContainerSpec) {
        self.container_pod
            .lock()
            .await
            .insert(container_id.to_string(), key);
        self.grace
            .lock()
            .await
            .insert(container_id.to_string(), spec.termination_grace);
    }

    /// The `StopContainer` timeout for a container, in seconds: the pod's
    /// grace, or upstream's default for a container this backend did not
    /// start.
    async fn stop_timeout(&self, container_id: &str) -> i64 {
        let grace = self
            .grace
            .lock()
            .await
            .get(container_id)
            .copied()
            .unwrap_or_default();
        i64::try_from(grace.duration().as_secs()).unwrap_or(i64::MAX)
    }

    /// Stop and remove every sandbox that no longer has a tracked container.
    ///
    /// ★ NOT AUTOMATIC, and that is the deferral this module's header names.
    /// [`ContainerRuntime`] has no per-pod delete hook, so the last container's
    /// removal is the only signal available and it does not distinguish "pod
    /// deleted" from "container being recreated". Reaping on container removal
    /// would tear the sandbox down on a restart — and a restart that changes
    /// the pod IP is precisely the defect a sandbox exists to prevent.
    ///
    /// # Errors
    /// Propagates the first teardown failure.
    pub async fn reap_sandboxes(&self) -> Result<usize, KubeletError> {
        let live: std::collections::BTreeSet<PodKey> =
            self.container_pod.lock().await.values().cloned().collect();
        let doomed: Vec<(PodKey, String)> = self
            .sandboxes
            .lock()
            .await
            .iter()
            .filter(|(k, _)| !live.contains(*k))
            .map(|(k, v)| (k.clone(), v.id.clone()))
            .collect();
        let mut rt = self.runtime().await?;
        let mut n = 0;
        for (key, id) in doomed {
            rt.stop_pod_sandbox(v1::StopPodSandboxRequest {
                pod_sandbox_id: id.clone(),
            })
            .await
            .map_err(|e| KubeletError::Backend(format!("StopPodSandbox: {e}")))?;
            rt.remove_pod_sandbox(v1::RemovePodSandboxRequest { pod_sandbox_id: id })
                .await
                .map_err(|e| KubeletError::Backend(format!("RemovePodSandbox: {e}")))?;
            self.sandboxes.lock().await.remove(&key);
            n += 1;
        }
        Ok(n)
    }

    /// Ensure the image is present per policy, returning the ref to create with.
    ///
    /// ★ `IfNotPresent` IS OURS TO DECIDE, NOT THE RUNTIME'S. Unlike podman's
    /// create endpoint, CRI's `CreateContainer` takes no pull policy —
    /// `PullImage` is an unconditional registry contact on a separate service.
    /// So "just call `PullImage` and let it decide" silently turns every
    /// `IfNotPresent` container into `Always`: no error, no manifest diff.
    async fn ensure_image(
        &self,
        spec: &ContainerSpec,
        sandbox: &Sandbox,
    ) -> Result<(String, Option<v1::Image>), KubeletError> {
        use crate::backend::PullPolicy;
        let policy = spec.pull_policy.unwrap_or(PullPolicy::IfNotPresent);
        let image_spec = v1::ImageSpec {
            image: spec.image.clone(),
            user_specified_image: spec.image.clone(),
            ..Default::default()
        };
        let mut ic = self.images().await?;
        // ★ ABSENCE IS A SUCCESSFUL RPC WITH A NIL IMAGE, not an error.
        // Mapping it onto Err would report a policy decision as a failure.
        let present = ic
            .image_status(v1::ImageStatusRequest {
                image: Some(image_spec.clone()),
                verbose: false,
            })
            .await
            .map_err(|e| KubeletError::Backend(format!("ImageStatus: {e}")))?
            .into_inner()
            .image;

        match (policy, present) {
            (PullPolicy::Never, None) => Err(KubeletError::Backend(format!(
                "ErrImageNeverPull: {} is absent and imagePullPolicy is Never",
                spec.image
            ))),
            (PullPolicy::Never | PullPolicy::IfNotPresent | PullPolicy::Missing, Some(img)) => {
                Ok((img.id.clone(), Some(img)))
            }
            (PullPolicy::Always, _) | (PullPolicy::IfNotPresent | PullPolicy::Missing, None) => {
                let resp = ic
                    .pull_image(pull_request(spec, image_spec, Some(&sandbox.config)))
                    .await
                    .map_err(|e| KubeletError::Backend(format!("PullImage {}: {e}", spec.image)))?
                    .into_inner();
                // ★ Create with the RETURNED ref, never the user's tag. That is
                // what closes the mutable-tag race where `:latest` resolves to
                // one digest at pull and another at create.
                let pulled = ic
                    .image_status(v1::ImageStatusRequest {
                        image: Some(v1::ImageSpec {
                            image: resp.image_ref.clone(),
                            ..Default::default()
                        }),
                        verbose: false,
                    })
                    .await
                    .map_err(|e| KubeletError::Backend(format!("ImageStatus: {e}")))?
                    .into_inner()
                    .image;
                Ok((resp.image_ref, pulled))
            }
        }
    }

    /// The `ContainerConfig` that `CreateContainer` is sent for `spec`.
    ///
    /// Pure — no RPC — so what this backend asks the runtime for is readable
    /// in a test. The [`CriGap`] truth tests read it.
    fn container_config(
        &self,
        spec: &ContainerSpec,
        image_ref: String,
    ) -> Result<v1::ContainerConfig, KubeletError> {
        let mut envs: Vec<v1::KeyValue> = spec
            .env
            .iter()
            .map(|(k, v)| v1::KeyValue {
                key: k.clone(),
                // CRI declares `bytes value = 2` — an env value is not required
                // to be UTF-8 on the wire even though ours always is.
                value: v.clone().into_bytes(),
            })
            .collect();
        if let Some((host, port)) = &self.kubernetes_service {
            let mut merged = spec.env.clone();
            crate::backend::inject_kubernetes_service_env(&mut merged, host, *port);
            envs = merged
                .into_iter()
                .map(|(key, value)| v1::KeyValue {
                    key,
                    value: value.into_bytes(),
                })
                .collect();
        }

        let cname = spec.pod.container_name.clone();
        let mut log_path = cname.clone();
        log_path.push_str("/0.log");

        Ok(v1::ContainerConfig {
            metadata: Some(v1::ContainerMetadata {
                name: cname,
                attempt: 0,
            }),
            image: Some(v1::ImageSpec {
                image: image_ref,
                user_specified_image: spec.image.clone(),
                ..Default::default()
            }),
            command: spec.entrypoint.clone().unwrap_or_default(),
            args: spec.command.clone(),
            envs,
            // Relative to the sandbox's log_directory — the contract that makes
            // `logs()` able to find anything at all.
            log_path,
            working_dir: spec.working_dir.clone().unwrap_or_default(),
            stdin: spec.stdio.stdin,
            stdin_once: spec.stdio.stdin_once,
            tty: spec.stdio.tty,
            linux: Some(v1::LinuxContainerConfig {
                resources: linux_resources(&spec.resources),
                security_context: Some(lower_confinement(&spec.confinement)?),
            }),
            mounts: lower_mounts(&spec.mounts)?,
            labels: container_labels(spec),
            ..Default::default()
        })
    }
}

/// Lower the kubelet's resolved mounts onto CRI's `Mount`.
///
/// Every source is a host path the runtime binds, read through the same
/// [`crate::pod_volume::ResolvedMount::bound_source`] the podman backends
/// read, so a `subPath` binds the same file on every backend.
///
/// # Errors
/// A runtime-managed named volume: CRI has no volume store and binds host
/// paths only, so the pod is refused rather than started without it.
pub fn lower_mounts(
    mounts: &[crate::pod_volume::ResolvedMount],
) -> Result<Vec<v1::Mount>, KubeletError> {
    use crate::pod_volume::BoundSource;
    mounts
        .iter()
        .map(|m| match m.bound_source() {
            BoundSource::Path(host_path) => Ok(v1::Mount {
                container_path: m.mount_path.clone(),
                host_path,
                readonly: m.read_only,
                propagation: v1::MountPropagation::PropagationPrivate as i32,
                ..Default::default()
            }),
            BoundSource::Volume(name) => Err(KubeletError::Backend(format!(
                "the mount at {} is the named volume {name}, and a CRI runtime binds host \
                 paths only; this node materializes no host path for it",
                m.mount_path
            ))),
        })
        .collect()
}

/// The `/proc` and `/sys` paths upstream's kubelet masks in every
/// unprivileged container. A CRI runtime masks what it is sent and nothing
/// else, so an empty list is a container that can read `/proc/kcore`.
pub const DEFAULT_MASKED_PATHS: &[&str] = &[
    "/proc/asound",
    "/proc/acpi",
    "/proc/kcore",
    "/proc/keys",
    "/proc/latency_stats",
    "/proc/timer_list",
    "/proc/timer_stats",
    "/proc/sched_debug",
    "/proc/scsi",
    "/sys/firmware",
    "/sys/devices/virtual/powercap",
];

/// The paths upstream's kubelet mounts read-only in every unprivileged
/// container, by the same rule as [`DEFAULT_MASKED_PATHS`].
pub const DEFAULT_READONLY_PATHS: &[&str] = &[
    "/proc/bus",
    "/proc/fs",
    "/proc/irq",
    "/proc/sys",
    "/proc/sysrq-trigger",
];

/// Lower a container's [`crate::backend::Confinement`] onto CRI's
/// `LinuxContainerSecurityContext`.
///
/// A seccomp profile the pod leaves unset is sent as `Unconfined`, which is
/// what upstream's kubelet sends with `seccompDefault` off; the proto's zero
/// value is `RuntimeDefault`, so leaving the field to its default would
/// change the profile a pod runs under.
///
/// # Errors
/// A `Localhost` seccomp profile: the node does not carry its
/// `localhostProfile` path, so the pod is refused rather than run under
/// another profile. Any other unknown profile type likewise.
pub fn lower_confinement(
    c: &crate::backend::Confinement,
) -> Result<v1::LinuxContainerSecurityContext, KubeletError> {
    use v1::security_profile::ProfileType;
    let seccomp = match c.seccomp_profile.as_deref() {
        None | Some("Unconfined") => ProfileType::Unconfined,
        Some("RuntimeDefault") => ProfileType::RuntimeDefault,
        Some(other) => {
            return Err(KubeletError::Backend(format!(
                "seccompProfile type {other:?} is not applied by the CRI backend: a \
                 Localhost profile's path is not carried to the runtime"
            )));
        }
    };
    let paths = |list: &[&str]| -> Vec<String> {
        if c.privileged {
            Vec::new()
        } else {
            list.iter().map(|p| (*p).to_string()).collect()
        }
    };
    Ok(v1::LinuxContainerSecurityContext {
        capabilities: Some(v1::Capability {
            add_capabilities: c.cap_add.clone(),
            drop_capabilities: c.cap_drop.clone(),
            add_ambient_capabilities: Vec::new(),
        }),
        privileged: c.privileged,
        namespace_options: Some(namespace_options(c)),
        run_as_user: c.run_as_user.map(|value| v1::Int64Value { value }),
        run_as_group: c.run_as_group.map(|value| v1::Int64Value { value }),
        readonly_rootfs: c.read_only_root_fs,
        no_new_privs: c.no_new_privileges,
        masked_paths: paths(DEFAULT_MASKED_PATHS),
        readonly_paths: paths(DEFAULT_READONLY_PATHS),
        seccomp: Some(v1::SecurityProfile {
            profile_type: seccomp as i32,
            localhost_ref: String::new(),
        }),
        ..Default::default()
    })
}

/// Hold `runAsNonRoot` against the user the container will run as.
///
/// A CRI runtime runs whatever user it is given and never reads
/// `runAsNonRoot`, so the kubelet checks it, as upstream's does: the
/// container's `runAsUser`, else the image's numeric user, else the image's
/// default of root.
///
/// # Errors
/// The container would run as uid 0, or as a named image user that cannot be
/// shown to be non-root.
pub fn verify_non_root(
    c: &crate::backend::Confinement,
    image: Option<&v1::Image>,
) -> Result<(), KubeletError> {
    if c.run_as_non_root != Some(true) {
        return Ok(());
    }
    let uid = c
        .run_as_user
        .or_else(|| image.and_then(|i| i.uid.as_ref()).map(|u| u.value));
    match uid {
        Some(0) => Err(KubeletError::Backend(
            "CreateContainerConfigError: container has runAsNonRoot and image will run as root"
                .into(),
        )),
        Some(_) => Ok(()),
        None => match image.map(|i| i.username.as_str()).filter(|u| !u.is_empty()) {
            Some(name) => Err(KubeletError::Backend(format!(
                "CreateContainerConfigError: container has runAsNonRoot and image has \
                 non-numeric user ({name}), cannot verify user is non-root"
            ))),
            None => Err(KubeletError::Backend(
                "CreateContainerConfigError: container has runAsNonRoot and image will run as \
                 root"
                    .into(),
            )),
        },
    }
}

/// The namespaces a pod shares with the node, and the rest as upstream's
/// kubelet asks for them: its own network and IPC, and a PID namespace per
/// container (`shareProcessNamespace` is not applied).
fn namespace_options(c: &crate::backend::Confinement) -> v1::NamespaceOption {
    let mode = |host: bool, own: v1::NamespaceMode| {
        (if host { v1::NamespaceMode::Node } else { own }) as i32
    };
    v1::NamespaceOption {
        network: mode(c.host_network, v1::NamespaceMode::Pod),
        pid: mode(c.host_pid, v1::NamespaceMode::Container),
        ipc: mode(c.host_ipc, v1::NamespaceMode::Pod),
        ..Default::default()
    }
}

/// The resolver a pod is given, as upstream's kubelet builds it.
///
/// `None` lets the runtime copy the node's resolv.conf, which is what a pod
/// that states nothing gets: `Default`, and `ClusterFirst` on a node with no
/// cluster DNS server (upstream's fallback). A pod's `dnsConfig` is appended
/// to the node's; under `dnsPolicy: None` it is the whole resolver.
fn dns_config(spec: &ContainerSpec, host_resolv: &str) -> Option<v1::DnsConfig> {
    let pod = &spec.sandbox.dns;
    let mut out = match spec.sandbox.dns_policy.as_str() {
        "None" => crate::pod_sandbox::PodDnsConfig::default(),
        _ if pod.is_empty() => return None,
        _ => crate::pod_sandbox::PodDnsConfig::from_resolv_conf(host_resolv),
    };
    out.nameservers.extend(pod.nameservers.iter().cloned());
    out.searches.extend(pod.searches.iter().cloned());
    out.options.extend(pod.options.iter().cloned());
    Some(v1::DnsConfig {
        servers: out.nameservers,
        searches: out.searches,
        options: out.options,
    })
}

/// The `PodSandboxConfig` `RunPodSandbox` is sent for the pod `key`, read
/// from its first container's `spec`. Pure, so what this backend asks the
/// runtime for is readable in a test; `host_resolv` is the node's
/// resolv.conf text.
fn sandbox_config(key: &PodKey, spec: &ContainerSpec, host_resolv: &str) -> v1::PodSandboxConfig {
    v1::PodSandboxConfig {
        metadata: Some(v1::PodSandboxMetadata {
            name: key.name.clone(),
            uid: key.uid.clone(),
            namespace: key.namespace.clone(),
            attempt: 0,
        }),
        hostname: spec
            .sandbox
            .hostname
            .clone()
            .unwrap_or_else(|| key.name.clone()),
        dns_config: dns_config(spec, host_resolv),
        log_directory: key.log_directory(),
        labels: sandbox_labels(key),
        port_mappings: spec
            .sandbox
            .host_ports
            .iter()
            .map(|p| v1::PortMapping {
                protocol: match p.protocol.as_str() {
                    "UDP" => v1::Protocol::Udp,
                    "SCTP" => v1::Protocol::Sctp,
                    _ => v1::Protocol::Tcp,
                } as i32,
                container_port: p.container_port,
                host_port: p.host_port,
                host_ip: p.host_ip.clone(),
            })
            .collect(),
        linux: Some(v1::LinuxPodSandboxConfig {
            security_context: Some(v1::LinuxSandboxSecurityContext {
                namespace_options: Some(namespace_options(&spec.confinement)),
                ..Default::default()
            }),
            sysctls: spec
                .sandbox
                .sysctls
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// The `PullImageRequest` for `spec`'s image.
///
/// Carries the credential the pod's `imagePullSecrets` name for the image's
/// registry, the one the kubelet resolved when it read the pod.
fn pull_request(
    spec: &ContainerSpec,
    image: v1::ImageSpec,
    sandbox: Option<&v1::PodSandboxConfig>,
) -> v1::PullImageRequest {
    v1::PullImageRequest {
        image: Some(image),
        auth: spec.pull_auth.as_ref().map(|a| v1::AuthConfig {
            username: a.username.clone(),
            password: a.password.clone(),
            auth: a.auth.clone(),
            server_address: a.server.clone(),
            ..Default::default()
        }),
        sandbox_config: sandbox.cloned(),
    }
}

/// Read a container's log file, as the runtime wrote it, into the text
/// `kubectl logs` prints.
///
/// The runtime writes CRI records, the format [`crate::cri_log`] renders,
/// so the cursor a follow resumes from is a byte offset into the file and
/// always a record boundary.
fn read_log_file(
    path: &std::path::Path,
    opts: &LogOptions,
    ended: bool,
) -> Result<crate::backend::LogRead, KubeletError> {
    let from = opts.from_byte.unwrap_or(0);
    let bytes = crate::cri_log::read_from(path, from)
        .map_err(|e| KubeletError::Backend(format!("read {}: {e}", path.display())))?;
    let rendered = crate::cri_log::render(&bytes, opts.render(), ended);
    Ok(crate::backend::LogRead {
        text: rendered.text,
        cursor: from + u64::try_from(rendered.consumed).unwrap_or(u64::MAX),
    })
}

/// Lower CRI's `ContainerStatus` onto the trait's.
///
/// A pod IP lives on the SANDBOX, not the container, so it is passed in from
/// [`sandbox_ip`].
fn lower_status(st: v1::ContainerStatus, pod_ip: Option<String>) -> ContainerStatus {
    ContainerStatus {
        container_id: st.id,
        state: RunState::from_cri(st.state, st.exit_code),
        pod_ip,
    }
}

/// The pod IP a runtime reports on a sandbox (`PodSandboxStatus.network.ip`).
///
/// An empty string is the proto's absence and reads as `None`: a sandbox on
/// the node's network namespace carries no address of its own.
fn sandbox_ip(st: &v1::PodSandboxStatus) -> Option<String> {
    st.network
        .as_ref()
        .map(|n| n.ip.clone())
        .filter(|ip| !ip.is_empty())
}

/// Lower typed resources onto CRI's `LinuxContainerResources`.
///
/// `cpu_period` is fixed at the same 100ms every kubelet uses, so a quota
/// computed here means the same fraction of a core it does on any other node.
#[must_use]
pub fn linux_resources(r: &crate::backend::Resources) -> Option<v1::LinuxContainerResources> {
    if r.is_unset() {
        return None;
    }
    let period = i64::try_from(crate::backend::CFS_PERIOD_US).unwrap_or(100_000);
    let quota = r.cpu_quota_us();
    Some(v1::LinuxContainerResources {
        cpu_period: if quota.is_some() { period } else { 0 },
        cpu_quota: quota.unwrap_or(0),
        cpu_shares: r
            .cpu_weight()
            .map_or(0, |w| (2 + ((i128::from(w) - 1) * 262_142) / 9999) as i64),
        memory_limit_in_bytes: r.memory_limit_bytes.value().unwrap_or(0),
        ..Default::default()
    })
}

#[async_trait]
impl ContainerRuntime for CriBackend {
    fn name(&self) -> &'static str {
        "cri"
    }

    /// The runtime keeps its sandboxes and containers across a kubelet
    /// restart. `start` finds a RUNNING container a previous kubelet left for
    /// the same pod and container (by upstream's labels) and adopts it, and a
    /// pod's READY sandbox is reused rather than run again.
    fn readoption(&self) -> crate::backend::Readoption {
        crate::backend::Readoption::AdoptsRunning
    }

    /// Stop and remove every sandbox this backend made whose pod no longer
    /// runs here.
    async fn release_unclaimed(
        &self,
        bound_pods: &std::collections::BTreeSet<String>,
    ) -> Result<(), KubeletError> {
        let mut rt = self.runtime().await?;
        let sandboxes = rt
            .list_pod_sandbox(v1::ListPodSandboxRequest {
                filter: Some(v1::PodSandboxFilter {
                    label_selector: [(MANAGED_LABEL.to_string(), "true".to_string())]
                        .into_iter()
                        .collect(),
                    ..Default::default()
                }),
            })
            .await
            .map_err(|e| KubeletError::Backend(format!("ListPodSandbox: {e}")))?
            .into_inner()
            .items;
        for id in unclaimed(&sandboxes, bound_pods) {
            rt.stop_pod_sandbox(v1::StopPodSandboxRequest {
                pod_sandbox_id: id.to_string(),
            })
            .await
            .map_err(|e| KubeletError::Backend(format!("StopPodSandbox {id}: {e}")))?;
            rt.remove_pod_sandbox(v1::RemovePodSandboxRequest {
                pod_sandbox_id: id.to_string(),
            })
            .await
            .map_err(|e| KubeletError::Backend(format!("RemovePodSandbox {id}: {e}")))?;
        }
        Ok(())
    }

    async fn usage(&self, container_id: &str) -> Result<crate::usage::Reading, KubeletError> {
        match self
            .runtime()
            .await?
            .container_stats(v1::ContainerStatsRequest {
                container_id: container_id.to_string(),
            })
            .await
        {
            Ok(r) => Ok(
                match r.into_inner().stats.as_ref().and_then(cumulative_of) {
                    Some(c) => crate::usage::Reading::Measured(c),
                    None => crate::usage::Reading::Unmeasurable(format!(
                        "the CRI runtime reported no CPU or memory counters for {container_id}"
                    )),
                },
            ),
            Err(s) if s.code() == tonic::Code::NotFound => Err(KubeletError::Backend(format!(
                "no such container for stats: {container_id}"
            ))),
            Err(e) => Ok(crate::usage::Reading::Unmeasurable(format!(
                "ContainerStats: {e}"
            ))),
        }
    }

    fn resource_enforcement(&self) -> crate::cgroup::ResourceEnforcement {
        crate::cgroup::ResourceEnforcement::Enforced
    }

    async fn exec(&self, container_id: &str, argv: &[String]) -> Result<ExecOutcome, KubeletError> {
        // `ExecSync`, not the streaming `Exec`: the trait returns a completed
        // outcome, which is what a probe reads.
        let resp = self
            .runtime()
            .await?
            .exec_sync(v1::ExecSyncRequest {
                container_id: container_id.to_string(),
                cmd: argv.to_vec(),
                timeout: 0,
            })
            .await
            .map_err(|e| KubeletError::Backend(format!("ExecSync: {e}")))?
            .into_inner();
        Ok(crate::cri::exec_outcome(
            resp.exit_code,
            &resp.stdout,
            &resp.stderr,
        ))
    }

    /// CRI's `Exec` answers with a URL on the runtime's streaming server;
    /// [`crate::cri_stream`] connects to it and the kubelet's WebSocket pump
    /// proxies the client's session through, as upstream's kubelet does.
    async fn exec_stream(
        &self,
        container_id: &str,
        req: &crate::stream::StreamRequest,
    ) -> Result<crate::stream::StreamSession, KubeletError> {
        let url = self
            .runtime()
            .await?
            .exec(exec_request(container_id, req))
            .await
            .map_err(|e| KubeletError::Backend(format!("Exec: {e}")))?
            .into_inner()
            .url;
        crate::cri_stream::connect(&url, req).await
    }

    /// CRI's `Attach`, through the runtime's streaming server as
    /// [`Self::exec_stream`].
    async fn attach(
        &self,
        container_id: &str,
        req: &crate::stream::StreamRequest,
    ) -> Result<crate::stream::StreamSession, KubeletError> {
        let url = self
            .runtime()
            .await?
            .attach(attach_request(container_id, req))
            .await
            .map_err(|e| KubeletError::Backend(format!("Attach: {e}")))?
            .into_inner()
            .url;
        crate::cri_stream::connect(&url, req).await
    }

    async fn start(&self, spec: &ContainerSpec) -> Result<ContainerStatus, KubeletError> {
        if let Some(adopted) = self.adopt(spec).await? {
            return Ok(adopted);
        }
        let (key, sandbox) = self.sandbox_for(spec).await?;
        let (image_ref, image) = self.ensure_image(spec, &sandbox).await?;
        verify_non_root(&spec.confinement, image.as_ref())?;
        let cfg = self.container_config(spec, image_ref)?;
        ensure_log_dir(&sandbox.config, &cfg).map_err(|e| {
            KubeletError::Backend(format!(
                "cannot create the log directory under {}: {e}",
                sandbox.config.log_directory
            ))
        })?;

        let mut rt = self.runtime().await?;
        let created = rt
            .create_container(create_request(&sandbox, cfg))
            .await
            .map_err(|e| KubeletError::Backend(format!("CreateContainer: {e}")))?
            .into_inner();
        rt.start_container(v1::StartContainerRequest {
            container_id: created.container_id.clone(),
        })
        .await
        .map_err(|e| KubeletError::Backend(format!("StartContainer: {e}")))?;

        self.track(&created.container_id, key, spec).await;

        // Read back rather than assume — the same rule podman_api follows.
        self.status(&created.container_id).await?.ok_or_else(|| {
            KubeletError::Backend("container vanished between start and status".into())
        })
    }

    async fn status(&self, container_id: &str) -> Result<Option<ContainerStatus>, KubeletError> {
        let resp = match self
            .runtime()
            .await?
            .container_status(v1::ContainerStatusRequest {
                container_id: container_id.to_string(),
                verbose: false,
            })
            .await
        {
            Ok(r) => r.into_inner(),
            Err(s) if s.code() == tonic::Code::NotFound => return Ok(None),
            Err(e) => return Err(KubeletError::Backend(format!("ContainerStatus: {e}"))),
        };
        let Some(st) = resp.status else {
            return Ok(None);
        };
        let pod_ip = match self.container_pod.lock().await.get(container_id) {
            Some(key) => self
                .sandboxes
                .lock()
                .await
                .get(key)
                .and_then(|s| s.ip.clone()),
            None => None,
        };
        Ok(Some(lower_status(st, pod_ip)))
    }

    async fn stop(&self, container_id: &str) -> Result<(), KubeletError> {
        match self
            .runtime()
            .await?
            .stop_container(v1::StopContainerRequest {
                container_id: container_id.to_string(),
                timeout: self.stop_timeout(container_id).await,
            })
            .await
        {
            Ok(_) => Ok(()),
            // A container the runtime no longer has is already stopped — the
            // trait's contract, and the same reading `status` gives NotFound.
            // Without it the kubelet, which reads every stop's result, could
            // never restart a container that vanished.
            Err(s) if s.code() == tonic::Code::NotFound => Ok(()),
            Err(e) => Err(KubeletError::Backend(format!("StopContainer: {e}"))),
        }
    }

    async fn remove(&self, container_id: &str) -> Result<(), KubeletError> {
        self.runtime()
            .await?
            .remove_container(v1::RemoveContainerRequest {
                container_id: container_id.to_string(),
            })
            .await
            .map_err(|e| KubeletError::Backend(format!("RemoveContainer: {e}")))?;
        self.container_pod.lock().await.remove(container_id);
        self.grace.lock().await.remove(container_id);
        Ok(())
    }

    async fn logs(&self, container_id: &str, opts: &LogOptions) -> Result<String, KubeletError> {
        Ok(self.read_log(container_id, opts).await?.text)
    }

    async fn read_log(
        &self,
        container_id: &str,
        opts: &LogOptions,
    ) -> Result<crate::backend::LogRead, KubeletError> {
        let st = self
            .runtime()
            .await?
            .container_status(v1::ContainerStatusRequest {
                container_id: container_id.to_string(),
                verbose: false,
            })
            .await
            .map_err(|e| KubeletError::Backend(format!("ContainerStatus: {e}")))?
            .into_inner()
            .status
            .ok_or_else(|| KubeletError::Backend(format!("no such container {container_id}")))?;
        let ended = RunState::from_cri(st.state, st.exit_code).is_terminal();
        read_log_file(std::path::Path::new(&st.log_path), opts, ended)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ident() -> PodIdentity {
        PodIdentity {
            namespace: "ns".into(),
            name: "p".into(),
            uid: "u-1".into(),
            container_name: "c".into(),
            init: false,
        }
    }

    #[test]
    fn the_log_directory_is_upstreams_layout() {
        // Reproduced, not invented: anything else reading this node's logs
        // expects `/var/log/pods/<ns>_<name>_<uid>/`.
        assert_eq!(
            PodKey::of(&ident()).log_directory(),
            "/var/log/pods/ns_p_u-1"
        );
    }

    #[test]
    fn the_uid_is_part_of_the_sandbox_key() {
        // Two Pods with one name across a delete/recreate are normal. Keying
        // without the uid would hand the new Pod the dead one's sandbox.
        let a = PodKey::of(&ident());
        let mut second = ident();
        second.uid = "u-2".into();
        assert_ne!(a, PodKey::of(&second));
    }

    #[test]
    fn resources_lower_to_the_values_the_kernel_read_back() {
        use crate::backend::Resources;
        let c: serde_json::Value = serde_json::from_str(
            r#"{"name":"c","image":"i","resources":{"limits":{"cpu":"500m","memory":"256Mi"}}}"#,
        )
        .unwrap();
        let r = linux_resources(&Resources::from_container_json(&c)).expect("declared");
        // Same numbers the H1 spike read off a real kernel on rio.
        assert_eq!(r.cpu_quota, 50_000);
        assert_eq!(r.cpu_period, 100_000);
        assert_eq!(r.memory_limit_in_bytes, 268_435_456);
    }

    #[test]
    fn an_undeclared_pod_gets_no_resource_block() {
        assert!(linux_resources(&crate::backend::Resources::default()).is_none());
    }

    /// A backend that has never dialled, for the pure paths.
    fn unconnected() -> CriBackend {
        CriBackend::at("/nonexistent.sock").expect("an absolute path parses")
    }

    /// A Pod container that declares what every [`CriGap`] is about: a volume
    /// mount and a non-default securityContext.
    fn declaring_spec() -> ContainerSpec {
        use crate::backend::Confinement;
        use crate::pod_volume::{MountSource, ResolvedMount};
        ContainerSpec {
            name: "ns_p_c".into(),
            image: "i".into(),
            pod: ident(),
            mounts: vec![ResolvedMount {
                source: MountSource::EmptyDirHostDir("/var/lib/engenho/ed/data".into()),
                mount_path: "/data".into(),
                read_only: false,
                sub_path: None,
            }],
            confinement: Confinement {
                read_only_root_fs: true,
                cap_drop: vec!["ALL".into()],
                run_as_user: Some(1000),
                ..Confinement::default()
            },
            ..Default::default()
        }
    }

    // ── T5.9: the declared gaps are the real ones ─────────────────────────
    // Each test below compares what this backend actually sends or reports
    // with whether UNSUPPORTED lists the gap. It fails if a gap is closed
    // while still listed (the refusal would outlive its reason) and if an
    // entry is deleted while the gap is open (the refusal would lift while
    // pods still lose part of their spec).

    #[test]
    fn the_mounts_gap_is_declared_iff_mounts_are_dropped() {
        let sent = unconnected()
            .container_config(&declaring_spec(), "sha256:i".into())
            .expect("lowers");
        assert_eq!(
            sent.mounts.is_empty(),
            UNSUPPORTED.contains(&CriGap::Mounts),
            "the pod declares one mount and CreateContainer carries {}; \
             UNSUPPORTED must list CriGap::Mounts exactly when none is carried",
            sent.mounts.len()
        );
    }

    #[tokio::test]
    async fn every_pod_volume_kind_reaches_create_container_at_its_path() {
        use crate::pod_volume::{
            FakeVolumeMaterializer, MountSource, ResolvedMount, VolumeMaterializer,
        };
        let files = BTreeMap::from([("k".to_string(), b"v".to_vec())]);
        let fake = FakeVolumeMaterializer::new();
        let mut materialized = Vec::new();
        for volume in ["cfg", "sec", "kube-api-access"] {
            materialized.push(
                fake.materialize_files("ns", "p", "u-1", volume, &files)
                    .await
                    .expect("materializes"),
            );
        }
        let [cfg, sec, token] = <[MountSource; 3]>::try_from(materialized).expect("three");
        let mount = |source, path: &str, read_only, sub_path: Option<&str>| ResolvedMount {
            source,
            mount_path: path.into(),
            read_only,
            sub_path: sub_path.map(str::to_string),
        };
        let spec = ContainerSpec {
            mounts: vec![
                mount(cfg, "/etc/app/config.yaml", true, Some("/config.yaml")),
                mount(sec, "/etc/secret", true, None),
                mount(
                    MountSource::EmptyDirHostDir("/var/lib/engenho/ed/scratch".into()),
                    "/scratch",
                    false,
                    None,
                ),
                mount(
                    token,
                    "/var/run/secrets/kubernetes.io/serviceaccount",
                    true,
                    None,
                ),
            ],
            ..declaring_spec()
        };
        let sent = unconnected()
            .container_config(&spec, "sha256:i".into())
            .expect("lowers");
        let got: Vec<(&str, &str, bool)> = sent
            .mounts
            .iter()
            .map(|m| (m.container_path.as_str(), m.host_path.as_str(), m.readonly))
            .collect();
        assert_eq!(
            got,
            [
                ("/etc/app/config.yaml", "/fake/cfg/config.yaml", true),
                ("/etc/secret", "/fake/sec", true),
                ("/scratch", "/var/lib/engenho/ed/scratch", false),
                (
                    "/var/run/secrets/kubernetes.io/serviceaccount",
                    "/fake/kube-api-access",
                    true
                ),
            ]
        );
        assert!(
            sent.mounts
                .iter()
                .all(|m| m.propagation == v1::MountPropagation::PropagationPrivate as i32)
        );
    }

    #[test]
    fn a_named_volume_refuses_the_container_rather_than_dropping_the_mount() {
        let spec = ContainerSpec {
            mounts: vec![crate::pod_volume::ResolvedMount {
                source: crate::pod_volume::MountSource::NamedVolume("pgdata".into()),
                mount_path: "/var/lib/postgresql".into(),
                read_only: false,
                sub_path: None,
            }],
            ..declaring_spec()
        };
        let err = unconnected()
            .container_config(&spec, "sha256:i".into())
            .expect_err("a named volume has no host path to bind");
        assert!(err.to_string().contains("pgdata"), "{err}");
    }

    #[test]
    fn the_security_context_reaches_create_container_field_for_field() {
        use crate::backend::Confinement;
        let c = Confinement {
            read_only_root_fs: true,
            no_new_privileges: true,
            cap_drop: vec!["ALL".into()],
            cap_add: vec!["NET_BIND_SERVICE".into()],
            run_as_user: Some(1000),
            run_as_group: Some(2000),
            seccomp_profile: Some("RuntimeDefault".into()),
            ..Confinement::default()
        };
        let sc = lower_confinement(&c).expect("lowers");
        let caps = sc.capabilities.as_ref().expect("capabilities");
        assert_eq!(caps.drop_capabilities, ["ALL"]);
        assert_eq!(caps.add_capabilities, ["NET_BIND_SERVICE"]);
        assert_eq!(sc.run_as_user, Some(v1::Int64Value { value: 1000 }));
        assert_eq!(sc.run_as_group, Some(v1::Int64Value { value: 2000 }));
        assert!(sc.readonly_rootfs && sc.no_new_privs && !sc.privileged);
        assert_eq!(
            sc.seccomp.as_ref().map(|p| p.profile_type),
            Some(v1::security_profile::ProfileType::RuntimeDefault as i32)
        );
        assert_eq!(sc.masked_paths.len(), DEFAULT_MASKED_PATHS.len());
        assert_eq!(sc.readonly_paths.len(), DEFAULT_READONLY_PATHS.len());
    }

    #[test]
    fn an_unset_seccomp_profile_is_sent_as_unconfined_not_the_proto_zero() {
        let sc = lower_confinement(&crate::backend::Confinement::default()).expect("lowers");
        assert_eq!(
            sc.seccomp.map(|p| p.profile_type),
            Some(v1::security_profile::ProfileType::Unconfined as i32)
        );
        assert_eq!(sc.run_as_user, None);
    }

    #[test]
    fn a_privileged_container_gets_no_masked_paths() {
        let sc = lower_confinement(&crate::backend::Confinement {
            privileged: true,
            ..crate::backend::Confinement::default()
        })
        .expect("lowers");
        assert!(sc.privileged && sc.masked_paths.is_empty() && sc.readonly_paths.is_empty());
    }

    #[test]
    fn a_localhost_seccomp_profile_refuses_the_container() {
        let err = lower_confinement(&crate::backend::Confinement {
            seccomp_profile: Some("Localhost".into()),
            ..crate::backend::Confinement::default()
        })
        .expect_err("its path is not carried");
        assert!(err.to_string().contains("Localhost"), "{err}");
    }

    #[test]
    fn run_as_non_root_is_held_against_the_user_the_container_runs_as() {
        use crate::backend::Confinement;
        let non_root = |run_as_user| Confinement {
            run_as_non_root: Some(true),
            run_as_user,
            ..Confinement::default()
        };
        let image = |uid: Option<i64>, username: &str| v1::Image {
            uid: uid.map(|value| v1::Int64Value { value }),
            username: username.into(),
            ..Default::default()
        };
        assert!(verify_non_root(&non_root(Some(0)), None).is_err());
        assert!(verify_non_root(&non_root(Some(1000)), Some(&image(Some(0), ""))).is_ok());
        assert!(verify_non_root(&non_root(None), Some(&image(Some(65532), ""))).is_ok());
        assert!(verify_non_root(&non_root(None), Some(&image(Some(0), ""))).is_err());
        assert!(verify_non_root(&non_root(None), Some(&image(None, "app"))).is_err());
        assert!(verify_non_root(&non_root(None), Some(&image(None, ""))).is_err());
        assert!(verify_non_root(&Confinement::default(), Some(&image(Some(0), ""))).is_ok());
    }

    #[test]
    fn the_confinement_gap_is_declared_iff_the_security_context_is_dropped() {
        let sent = unconnected()
            .container_config(&declaring_spec(), "sha256:i".into())
            .expect("lowers");
        let lowered = sent
            .linux
            .as_ref()
            .and_then(|l| l.security_context.as_ref())
            .is_some();
        assert_eq!(
            !lowered,
            UNSUPPORTED.contains(&CriGap::Confinement),
            "the pod declares runAsUser/capDrop/readOnlyRootFilesystem; \
             UNSUPPORTED must list CriGap::Confinement exactly when none of it is sent"
        );
    }

    #[test]
    fn the_pod_ip_gap_is_declared_iff_no_pod_ip_is_reported() {
        let sandbox = v1::PodSandboxStatus {
            network: Some(v1::PodSandboxNetworkStatus {
                ip: "10.88.0.7".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let st = lower_status(
            v1::ContainerStatus {
                id: "c1".into(),
                state: 1,
                ..Default::default()
            },
            sandbox_ip(&sandbox),
        );
        assert_eq!(
            st.pod_ip.is_none(),
            UNSUPPORTED.contains(&CriGap::PodIp),
            "a running container reported pod_ip {:?}",
            st.pod_ip
        );
    }

    #[test]
    fn a_sandbox_on_the_node_network_reports_no_address_of_its_own() {
        assert_eq!(sandbox_ip(&v1::PodSandboxStatus::default()), None);
        let empty = v1::PodSandboxStatus {
            network: Some(v1::PodSandboxNetworkStatus::default()),
            ..Default::default()
        };
        assert_eq!(sandbox_ip(&empty), None);
    }

    const FIXTURE_WORD: &str = "SYNTHETIC-FIXTURE";

    fn audit_spec() -> ContainerSpec {
        let pod = serde_json::json!({"spec": {
            "hostNetwork": true,
            "hostname": "web-0",
            "dnsPolicy": "None",
            "dnsConfig": {"nameservers": ["1.1.1.1"]},
            "securityContext": {"sysctls": [{"name": "kernel.shm_rmid_forced", "value": "1"}]},
            "containers": [{"name": "c", "ports": [{"containerPort": 80, "hostPort": 8080}]}]
        }});
        ContainerSpec {
            working_dir: Some("/srv".into()),
            stdio: crate::backend::ContainerStdio {
                stdin: true,
                stdin_once: false,
                tty: true,
            },
            termination_grace: crate::backend::TerminationGrace::from_seconds(5),
            sandbox: crate::pod_sandbox::PodSandboxSpec::of_pod(&pod),
            confinement: crate::backend::Confinement {
                host_network: true,
                ..crate::backend::Confinement::default()
            },
            pull_auth: Some(crate::pod_sandbox::RegistryAuth {
                server: "ghcr.io".into(),
                username: "u".into(),
                password: FIXTURE_WORD.into(),
                auth: String::new(),
            }),
            ..declaring_spec()
        }
    }

    fn audited_sandbox() -> v1::PodSandboxConfig {
        sandbox_config(
            &PodKey::of(&ident()),
            &audit_spec(),
            "nameserver 10.0.0.2\n",
        )
    }

    #[test]
    fn the_working_dir_gap_is_declared_iff_the_working_dir_is_dropped() {
        let sent = unconnected()
            .container_config(&audit_spec(), "sha256:i".into())
            .expect("lowers");
        assert_eq!(
            sent.working_dir.is_empty(),
            UNSUPPORTED.contains(&CriGap::WorkingDir)
        );
    }

    #[test]
    fn the_stdio_gap_is_declared_iff_tty_and_stdin_are_dropped() {
        let sent = unconnected()
            .container_config(&audit_spec(), "sha256:i".into())
            .expect("lowers");
        assert_eq!(
            !(sent.tty && sent.stdin),
            UNSUPPORTED.contains(&CriGap::Stdio)
        );
    }

    #[tokio::test]
    async fn the_termination_grace_gap_is_declared_iff_stop_ignores_the_pods_window() {
        let b = unconnected();
        b.track("c1", PodKey::of(&ident()), &audit_spec()).await;
        assert_eq!(
            b.stop_timeout("c1").await != 5,
            UNSUPPORTED.contains(&CriGap::TerminationGrace)
        );
    }

    #[test]
    fn the_logs_gap_is_declared_iff_the_runtimes_log_file_is_not_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("0.log");
        std::fs::write(
            &path,
            "2026-12-16T00:00:00.000000000Z stdout F hello\n2026-12-16T00:00:01.000000000Z stderr F world\n",
        )
        .expect("write");
        let read = read_log_file(&path, &LogOptions::default(), true);
        assert_eq!(
            read.as_ref().map(|r| r.text.as_str()).ok() != Some("hello\nworld\n"),
            UNSUPPORTED.contains(&CriGap::Logs),
            "{read:?}"
        );
    }

    #[test]
    fn the_host_namespaces_gap_is_declared_iff_host_network_is_dropped() {
        let node = audited_sandbox()
            .linux
            .and_then(|l| l.security_context)
            .and_then(|s| s.namespace_options)
            .is_some_and(|n| n.network == v1::NamespaceMode::Node as i32);
        assert_eq!(!node, UNSUPPORTED.contains(&CriGap::HostNamespaces));
    }

    #[test]
    fn the_host_ports_gap_is_declared_iff_host_ports_are_dropped() {
        assert_eq!(
            audited_sandbox().port_mappings.is_empty(),
            UNSUPPORTED.contains(&CriGap::HostPorts)
        );
    }

    #[test]
    fn the_dns_gap_is_declared_iff_the_pods_dns_config_is_dropped() {
        let sent = audited_sandbox();
        let carried =
            sent.dns_config.is_some_and(|d| d.servers == ["1.1.1.1"]) && sent.hostname == "web-0";
        assert_eq!(!carried, UNSUPPORTED.contains(&CriGap::Dns));
    }

    #[test]
    fn the_sysctls_gap_is_declared_iff_sysctls_are_dropped() {
        let sent = audited_sandbox()
            .linux
            .map(|l| l.sysctls)
            .unwrap_or_default();
        assert_eq!(
            sent.get("kernel.shm_rmid_forced").map(String::as_str) != Some("1"),
            UNSUPPORTED.contains(&CriGap::Sysctls)
        );
    }

    #[test]
    fn the_pull_auth_gap_is_declared_iff_the_credential_is_dropped() {
        let req = pull_request(&audit_spec(), v1::ImageSpec::default(), None);
        assert_eq!(req.auth.is_none(), UNSUPPORTED.contains(&CriGap::PullAuth));
    }

    #[test]
    fn the_container_log_file_can_be_opened_once_its_directory_is_ensured() {
        let root = std::env::temp_dir().join(format!("engenho-cri-logdir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let sandbox = v1::PodSandboxConfig {
            log_directory: root.join("default_conf_uid").to_string_lossy().into_owned(),
            ..Default::default()
        };
        let container = v1::ContainerConfig {
            log_path: "conf/0.log".into(),
            ..Default::default()
        };
        let file = ensure_log_dir(&sandbox, &container).expect("the log directory is created");
        assert_eq!(file, root.join("default_conf_uid").join("conf/0.log"));
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&file)
            .expect("conmon opens the file without creating its parent");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_sandbox_runs_under_the_backends_runtime_handler() {
        let spec = audit_spec();
        let cfg = sandbox_config(&PodKey::of(&spec.pod), &spec, "");
        assert_eq!(run_sandbox_request(&cfg, "").runtime_handler, "");
        assert_eq!(run_sandbox_request(&cfg, "youki").runtime_handler, "youki");
        let b = CriBackend::at("/nonexistent.sock")
            .expect("endpoint")
            .with_runtime_handler("youki");
        assert_eq!(b.runtime_handler(), "youki");
    }

    #[test]
    fn sandboxes_and_containers_carry_the_labels_a_restarted_kubelet_finds_them_by() {
        let spec = audit_spec();
        let key = PodKey::of(&spec.pod);
        let cfg = sandbox_config(&key, &spec, "");
        assert_eq!(cfg.labels.get(POD_UID_LABEL), Some(&key.uid));
        assert_eq!(
            cfg.labels.get(MANAGED_LABEL).map(String::as_str),
            Some("true")
        );
        let labels = container_labels(&spec);
        assert_eq!(labels.get(POD_UID_LABEL), Some(&spec.pod.uid));
        assert_eq!(
            labels.get(CONTAINER_NAME_LABEL),
            Some(&spec.pod.container_name)
        );
    }

    #[test]
    fn a_running_container_is_adopted_and_a_stopped_one_is_not() {
        let c = |id: &str, state: v1::ContainerState| v1::Container {
            id: id.into(),
            state: state as i32,
            ..Default::default()
        };
        let found = [
            c("exited", v1::ContainerState::ContainerExited),
            c("running", v1::ContainerState::ContainerRunning),
        ];
        assert_eq!(adoptable(&found).map(|c| c.id.as_str()), Some("running"));
        assert!(adoptable(&found[..1]).is_none());
        assert_eq!(
            CriBackend::at("/nonexistent.sock")
                .expect("endpoint")
                .readoption(),
            crate::backend::Readoption::AdoptsRunning
        );
    }

    #[test]
    fn only_this_backends_sandboxes_for_pods_gone_from_the_node_are_released() {
        let sb = |id: &str, uid: &str, managed: bool| v1::PodSandbox {
            id: id.into(),
            labels: [(POD_UID_LABEL, uid)]
                .into_iter()
                .chain(managed.then_some((MANAGED_LABEL, "true")))
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            ..Default::default()
        };
        let sandboxes = [
            sb("kept", "u1", true),
            sb("gone", "u2", true),
            sb("foreign", "u3", false),
        ];
        let bound = ["u1".to_string()].into_iter().collect();
        assert_eq!(unclaimed(&sandboxes, &bound), vec!["gone"]);
    }

    #[test]
    fn usage_is_read_from_the_runtimes_container_stats() {
        let stats = v1::ContainerStats {
            cpu: Some(v1::CpuUsage {
                usage_core_nano_seconds: Some(v1::UInt64Value { value: 5_000 }),
                ..Default::default()
            }),
            memory: Some(v1::MemoryUsage {
                working_set_bytes: Some(v1::UInt64Value { value: 4096 }),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            cumulative_of(&stats),
            Some(crate::usage::Cumulative {
                cpu_ns: 5_000,
                memory_working_set_bytes: 4096
            })
        );
        assert_eq!(cumulative_of(&v1::ContainerStats::default()), None);
    }

    #[test]
    fn a_streamed_exec_and_attach_ask_the_runtime_for_what_the_client_asked() {
        let req = crate::stream::StreamRequest {
            argv: vec!["sh".into()],
            stdin: true,
            stdout: true,
            stderr: true,
            tty: true,
        };
        let exec = exec_request("c1", &req);
        assert_eq!(
            (exec.cmd.as_slice(), exec.tty, exec.stdin, exec.stderr),
            (&["sh".to_string()][..], true, true, false)
        );
        let attach = attach_request("c1", &crate::stream::StreamRequest { tty: false, ..req });
        assert_eq!(
            (attach.stdin, attach.stdout, attach.stderr),
            (true, true, true)
        );
    }

    #[test]
    fn create_container_and_pull_image_carry_the_config_run_pod_sandbox_got() {
        let spec = audit_spec();
        let key = PodKey::of(&spec.pod);
        let sandbox = Sandbox {
            id: "sb".into(),
            ip: None,
            config: sandbox_config(&key, &spec, ""),
        };
        let create = create_request(&sandbox, v1::ContainerConfig::default());
        assert_eq!(create.pod_sandbox_id, "sb");
        assert_eq!(create.sandbox_config.as_ref(), Some(&sandbox.config));
        let pull = pull_request(&spec, v1::ImageSpec::default(), Some(&sandbox.config));
        assert_eq!(pull.sandbox_config.as_ref(), Some(&sandbox.config));
    }

    #[test]
    fn an_empty_gap_set_is_no_refusal() {
        // Once every gap closes there is nothing to refuse with, so the
        // refusal lifts rather than carrying an empty reason.
        assert_eq!(CriGaps::nonempty(&[]), None);
        let one = CriGaps::nonempty(&[CriGap::PodIp]).expect("one gap is a refusal");
        assert!(one.contains(CriGap::PodIp));
        assert!(!one.contains(CriGap::Mounts));
    }

    #[tokio::test]
    async fn a_spec_without_pod_identity_is_refused_not_guessed() {
        // The alternative — inventing an identity — keys a sandbox on "" and
        // silently puts unrelated containers into one pod.
        let b = unconnected();
        let spec = ContainerSpec {
            name: "ns_p_c".into(),
            image: "i".into(),
            ..Default::default()
        };
        let err = b.sandbox_for(&spec).await.unwrap_err();
        assert!(
            format!("{err}").contains("pod identity"),
            "must name the cause: {err}"
        );
    }

    #[test]
    fn a_refusal_names_every_outstanding_gap_and_a_backend_that_works() {
        let missing = CriGaps::nonempty(&[CriGap::Logs, CriGap::Dns]).expect("two gaps");
        let shown = crate::config_bridge::BackendRefused::CriIncomplete { missing }.to_string();
        for gap in missing.as_slice() {
            assert!(shown.contains(&gap.to_string()), "names {gap:?}: {shown}");
        }
        assert!(
            shown.contains("`cri`") && shown.contains("podman_api"),
            "{shown}"
        );
    }

    #[test]
    fn a_bound_endpoint_is_kept_whether_or_not_its_socket_exists() {
        assert_eq!(
            CriBackend::at("unix:///run/crio/crio.sock").map(|b| b.endpoint_path().to_string()),
            Some("/run/crio/crio.sock".to_string())
        );
        assert!(CriBackend::at("tcp://10.0.0.1:1234").is_none());
    }

    #[test]
    fn discover_returns_none_when_no_socket_exists() {
        assert!(CriBackend::discover(Some("/definitely/not/here.sock")).is_none());
        // And a tcp endpoint is refused by the parser before any probe.
        assert!(CriBackend::discover(Some("tcp://10.0.0.1:1234")).is_none());
    }
}

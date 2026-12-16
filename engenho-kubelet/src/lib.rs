//! # engenho-kubelet
//!
//! The per-node controller that closes the gap between "Pod object
//! exists in the store" and "container is executing on host." Until
//! R10, the substrate had a complete control plane + typed catalog
//! + watch streams + scheduler — but nothing actually ran a
//! container. R10 ships that.
//!
//! ## Surface
//!
//!   * [`ContainerRuntime`] — pluggable backend trait
//!   * [`Kubelet`] — per-node reconcile loop, impl `Controller`
//!   * Backends:
//!       * [`backend::FakeBackend`] — in-memory, deterministic, for tests
//!       * [`backend::PodmanBackend`] — shell-out to `podman` for local Mac/Linux
//!       * [`cri_backend::CriBackend`] — CRI over gRPC; refused at
//!         construction while [`cri_backend::UNSUPPORTED`] is non-empty
//!       * [`podman_api::PodmanApiBackend`] — podman over its API socket
//!       * [`native_backend::NativeBackend`] — host processes out of nix closures
//!       * [`wasm_backend::WasmBackend`] — WASI preview 2 components on
//!         `tatara-wasm`, for pods whose `runtimeClassName` is `wasm`;
//!         [`runtime_class::RuntimeClassRouter`] routes each pod by its class
//!
//! ## Reconcile loop
//!
//! 1. List all Pods whose `spec.nodeName == self.node_name`.
//! 2. For each Pod:
//!    - If not already running locally, start a container via the
//!      backend and capture `container_id`.
//!    - If running, ensure backend reports healthy + update
//!      `status.podIP` + `status.conditions[Ready]=True` via patch.
//!    - If Pod is missing from the store (cleanup), kill the
//!      container.
//!
//! ## Container intent translation
//!
//! Reuses `engenho_types::translator::WorkloadIntent` so an
//! operator can express a Pod, `ReplicaSet`, or full Deployment
//! through any face and the kubelet's container spec is derived
//! consistently. Per-pod the kubelet reads `spec.containers[0]`
//! directly (Pod is the lowest-level unit; no further translation).

#![warn(clippy::pedantic)]
#![warn(missing_docs)]
#![allow(clippy::module_name_repetitions)]

pub mod backend;
pub mod backoff;
pub mod blue_worker;
pub mod cgroup;
pub mod closure_store;
pub mod closure_trust;
pub mod config_bridge;
pub mod cri;
pub mod cri_backend;
pub mod cri_log;
pub mod cri_stream;
pub mod csi_materializer;
mod env_ref;
pub mod error;
pub mod exec_channel;
pub mod exec_session;
pub mod image_source;
pub mod kubelet;
pub mod lifecycle;
pub mod native_backend;
pub mod native_survival;
pub mod node_info;
/// Publishing the node `Ready` condition with a precondition (T1.3b).
/// Node lease + readiness derivation.
///
/// ── ★ MOVED TO `engenho-controllers` 2026-09-14, RE-EXPORTED HERE ─────────
/// It lived in this crate because the kubelet was its only consumer. The
/// apiserver now DERIVES a Node's `Ready` condition from the lease at READ
/// time, and `engenho-apiserver` does not — and should not — depend on
/// `engenho-kubelet`. Both depend on `engenho-controllers`, so the derivation
/// moved there rather than being copied, which would have left two definitions
/// of `GRACE_PERIOD` free to disagree about when a node is stale.
///
/// Re-exported so every existing `engenho_kubelet::node_lease::…` path still
/// resolves (★★ MODULARIZE, DON'T DELETE).
pub use engenho_controllers::node_lease;
pub mod enclosure_gate;
pub mod kakoi;
pub mod pod_sandbox;
pub mod pod_volume;
pub mod podman_api;
pub mod port_forward;
pub mod port_forward_spdy;
pub mod private_mounts;
pub mod probe;
pub mod pty;
pub mod runtime_class;
pub mod server;
pub mod spdy;
pub mod stream;
pub mod usage;
pub mod volume;
pub mod wasm_backend;

pub use backend::{
    ContainerRuntime, ContainerStatus, ExecOutcome, FakeBackend, FakeExecFault, FakeNetProber,
    HttpProbeTarget, LogOptions, NetProber, PodmanBackend, ProbeIoError, ProbeSetupStage, ProbeUrl,
    PullPolicy, Readoption, TcpProbeTarget, TerminationGrace, TokioNetProber,
};
pub use closure_store::{
    ClosureState, ClosureStore, NixClosureStore, RootName, UnmanagedClosures, pod_closures,
};
pub use config_bridge::{
    BackendRefused, make_container_runtime, make_container_runtime_on_node,
    make_container_runtime_with_apiserver,
};
pub use csi_materializer::{
    CsiRegistrarController, CsiVolumeMaterializer, DriverCsiProvisioner, DriverTable,
    RegisteredDriver,
};
pub use error::KubeletError;
pub use kubelet::{ContainerUsage, Kubelet, PodUsage, SaRefreshReport, TestClock};
pub use lifecycle::{
    ContainerObservation, ContainerState, ContainerStatusOut, DownAction, RestartPolicy,
    RunningAction, down_action, reconcile_pod_phase, running_action, starts_fresh,
};
pub use pod_volume::{
    BindSource, EmptyDirBacking, FakeVolumeMaterializer, MaterializedDir, MountSource,
    NoServiceAccountProjection, PodVolumeSource, PodmanVolumeMaterializer, ResolvedMount,
    SA_MOUNT_PATH, ServiceAccountProjector, VolumeMaterializer, VolumeResolveError, VolumeTeardown,
    resolve_pod_volumes, teardown_obligation,
};
pub use probe::{
    BlindCause, BlindNotice, BlindStreak, ContainerProbes, HttpScheme, PodLifecycle, ProbeHandler,
    ProbeKind, ProbeObservation, ProbeParseError, ProbePort, ProbeRuntime, ProbeSpec, ProbeTarget,
    ProbeTick, ProbeTiming, ProbeTrip, ProbeVerdict, TripKind, UnresolvablePort,
    aggregate_container_readiness, container_started, fold_probe_observation,
    http_status_observation, run_handler,
};
pub use volume::{
    AccessMode, FakeVolumeBackend, FakeVolumeEvent, HostPathVolumeBackend, MountedVolume,
    VolumeError, VolumeRuntime, VolumeSpec,
};

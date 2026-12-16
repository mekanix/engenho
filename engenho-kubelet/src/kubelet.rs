//! `Kubelet` — the per-node reconcile loop.
//!
//! Watches Pods bound to this node (`spec.nodeName == self.node_name`),
//! materializes containers via the [`ContainerRuntime`] backend, and
//! reconciles `status` (phase / conditions / podIP / containerStatuses)
//! through the shared item-5 CAS write primitive.
//!
//! ## Reconcile-diff (M0.1 item 9)
//!
//! The tick is a full diff over `(live bound set)` vs `(local
//! bookkeeping)`, plus a running-status poll:
//!
//!   * **Delete-cleanup** — a Pod we started locally that is no longer in
//!     the freshly-listed bound set (hard-deleted, or its `spec.nodeName`
//!     moved away) is orphaned on this node: `stop` THEN `remove` on the
//!     backend, then drop the local entry. (The store key is already
//!     gone for a delete; there is nothing to patch.)
//!   * **Start** — a bound Pod not yet in `local` (and not terminal) gets
//!     a container started + an initial `Running` status written via CAS.
//!   * **Running-status reconciliation** — a bound Pod already in `local`
//!     is polled via `backend.status`; still-running stays `Running`,
//!     terminated maps its [`Termination`] → `Succeeded | Failed` (only an
//!     observed exit 0 succeeds; a signal or an unobserved exit fails). A
//!     vanished container (no backend record) is an unobserved exit: restarted
//!     under a restarting policy, latched `Failed` under `Never`. A poll that
//!     FAILS withholds the pod's status write rather than inventing a state.
//!   * **Re-adoption** — a bound Pod with no local record whose stored status
//!     shows a container up, on a runtime that cannot re-adopt
//!     ([`crate::backend::Readoption::Cannot`]), is an unobserved exit too:
//!     `Failed` under `Never`, otherwise restarted with the restart counted.
//!
//! Every status write goes through [`write_status_cas`] (item-5
//! optimistic concurrency); the kubelet issues NO unconditional
//! (`expected: None`) status writes. A still-running Pod produces a
//! `NoChange` (idempotent-skip) → zero store writes → no watch storm.
//! A Pod's container is started exactly ONCE across its lifetime —
//! membership in `local` is the guard, never `phase == Running`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use engenho_controllers::{
    Controller, ControllerError, Effect, ObjectOutcome, ReconcileOutcome, ReconcileReport,
    ReconcileResult, Sweep,
    dns::DEFAULT_CLUSTER_DOMAIN,
    selector::{matches_labels, service_selector},
    status::{resource_version_of, write_status_cas},
};
use engenho_store::{StoreMesh, resource::ResourceKey};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use crate::backend::{ContainerRuntime, ContainerSpec, LogOptions, NetProber, TokioNetProber};
use crate::error::KubeletError;
use crate::lifecycle::{
    ContainerObservation, ContainerState, ContainerStatusOut, LostPod, RestartPolicy, StartedAs,
    StoredContainer, StoredRun, Termination, reconcile_pod_phase,
};
use crate::lifecycle::{DownAction, DownOutcome, RunningAction};
use crate::pod_volume::{
    MountSource, PodVolumeSource, PodmanVolumeMaterializer, VolumeMaterializer, VolumeResolveError,
    VolumeTeardown, container_mounts, pod_volumes, prepare_sub_paths, teardown_obligation,
    teardowns_of,
};
use crate::probe::{
    BlindCause, BlindNotice, ContainerProbes, PodLifecycle, ProbeHandler, ProbeKind, ProbeRuntime,
    ProbeSpec, ProbeTarget, ProbeTick,
};

/// The pod condition the kubelet raises while a probe has been BLIND — unable
/// to observe the workload at all — for as many consecutive runs as it would
/// have taken a failing probe to trip. Upstream has no equivalent because
/// upstream never has a pod IP to lack; engenho's native backend did, and the
/// result was a healthy operator restarted every 150s with nothing on the pod
/// to say why.
///
/// Not in [`KUBELET_OWNED_CONDITIONS`]: the status builder preserves it like a
/// foreign condition, so render paths that ran no probes (Pending, init)
/// leave it as last observed rather than clearing a fact they did not check.
/// Only [`Kubelet::render_probe_blind_condition`], on the path that ran the
/// probes, sets or resolves it.
const PROBE_BLIND_CONDITION: &str = "ProbeBlind";

/// The pod conditions the kubelet renders from scratch on every status write —
/// upstream's own list, `kubetypes.PodConditionsByKubelet`. Everything else in
/// `status.conditions` is preserved in its existing order.
const KUBELET_OWNED_CONDITIONS: [&str; 4] =
    ["PodScheduled", "Initialized", "Ready", "ContainersReady"];

/// A probe that has been blind long enough to say so on the pod.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ProbeBlindCondition {
    container: String,
    kind: ProbeKind,
    cause: BlindCause,
}

/// The lowest period the kubelet will requeue at — a 1s floor so a
/// `periodSeconds: 1` probe does not spin the loop faster than the runtime can
/// service it. Mirrors the K8s min period.
const MIN_PROBE_REQUEUE: Duration = Duration::from_secs(1);

/// The name this kubelet signs its Events with (upstream's
/// `source.component`), shared by [`Kubelet::emit`] and the per-pod
/// [`Sweep`] so a pod's events never come from two spellings of one source.
const KUBELET_COMPONENT: &str = "kubelet";

/// One status poll of a container the kubelet started, split the only two
/// ways the kubelet acts on it.
///
/// ── ★ `Down` ALWAYS CARRIES HOW ───────────────────────────────────────────
/// Every poll site used to test `s.running` and then read the exit as
/// `s.exit_code.unwrap_or(0)` — three sites, one default, and the default
/// was success. Here the split and the [`Termination`] come from ONE
/// [`Termination::from_run_state`], so a stopped container cannot reach a
/// caller without its exit, and there is no `Option` left to default.
///
/// ── ★ A VANISHED CONTAINER IS DOWN, NOT GONE ──────────────────────────────
/// The runtime no longer knowing a container the kubelet started is not a
/// third case: it is a container that is not up, whose end nobody saw —
/// [`Termination::Unknown`], handled by the same restart-or-latch decision as
/// any other exit. It used to clear the pod's whole local record so the next
/// tick "re-created" it, which re-ran a `restartPolicy: Never` pod in place
/// and reset every sibling's restart count.
enum Polled {
    /// Up right now.
    Running(crate::backend::ContainerStatus),
    /// Down: how it ended, and the address it last had (K8s keeps it).
    Down {
        pod_ip: Option<String>,
        exit: Termination,
    },
}

impl Polled {
    /// `None` is a container the runtime no longer knows.
    fn of(status: Option<crate::backend::ContainerStatus>) -> Self {
        let Some(status) = status else {
            return Self::Down {
                pod_ip: None,
                exit: Termination::Unknown,
            };
        };
        match Termination::from_run_state(status.state) {
            None => Self::Running(status),
            Some(exit) => Self::Down {
                pod_ip: status.pod_ip,
                exit,
            },
        }
    }
}

/// The logical name of `spec.<key>[i]`: its `name`, else the positional
/// fallback every path agrees on ([`PositionalName`]), so a status name, a
/// record key and a manifest lookup name the same container.
fn logical_container_name(i: usize, c: &Value) -> String {
    match c.get("name").and_then(Value::as_str) {
        Some(name) => name.to_string(),
        None => PositionalName(i).to_string(),
    }
}

/// The name of an unnamed container: `main` first, `container-<i>` after.
struct PositionalName(usize);

impl std::fmt::Display for PositionalName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            0 => f.write_str("main"),
            i => write!(f, "container-{i}"),
        }
    }
}

/// What [`Kubelet::readopt`] decided for a pod with no local record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Readopted {
    /// Hand it to the start path (a first start, a counted restart, or an
    /// adoption — the start path tells them apart).
    Start,
    /// Settled without starting anything: a lost `Never` pod, published
    /// `Failed`.
    Settled,
    /// A run the previous process left could not be torn down, or even seen,
    /// this tick ([`Unreaped`]). Nothing is started beside it and no status
    /// claims it ended; the next tick tries again.
    Held,
}

/// A run a previous kubelet process left that this tick could not tear down.
///
/// ── ★ A LOST RUN IS REAPED BEFORE ANYTHING IS DECIDED ABOUT IT ─────────────
/// On podman (CLI) and CRI the containers outlive the kubelet. Publishing a
/// lost `Never` pod `terminated` while its container still runs is a false
/// status, and the replacement `JobController` creates would run BESIDE it —
/// the double run the lost-pod rule exists to prevent, made concurrent. So
/// the lost run is stopped and removed first, and when that fails nothing is
/// written and nothing started.
struct Unreaped {
    container: String,
    container_id: String,
    cause: KubeletError,
}

impl std::fmt::Display for Unreaped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "could not tear down container {} ({}) left by a previous kubelet process ({}); \
             pod held: nothing started, no status written this tick",
            self.container, self.container_id, self.cause
        )
    }
}

/// The event text for a lost run the kubelet found still running and killed.
struct KilledLostRun<'a> {
    container: &'a str,
}

impl std::fmt::Display for KilledLostRun<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Stopping container {}: a previous kubelet process left it running and this runtime \
             cannot re-adopt it",
            self.container
        )
    }
}

/// A container whose status poll FAILED this tick — the runtime could not be
/// asked, which says nothing about the container.
///
/// ── ★ A POLL THAT FAILED WRITES NOTHING ───────────────────────────────────
/// Every render path used to push `Waiting{ContainerCreating}` for it, "so the
/// pod doesn't flip terminal on a transient inspect error" — and so a running
/// pod was published `Pending` with a container that had never started, on
/// every podman hiccup. A tick that could not see a container withholds the
/// pod's status write; the last published status stands until a poll answers.
struct Unseen {
    container: String,
    cause: KubeletError,
}

impl std::fmt::Display for Unseen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "status poll of container {} failed ({}); pod status withheld this tick",
            self.container, self.cause
        )
    }
}

/// Upstream's held-start message: `back-off 10s restarting failed
/// container=app pod=home_default(<uid>)`.
struct BackOffMessage<'a> {
    remaining: Duration,
    container: &'a str,
    key: &'a ResourceKey,
    value: &'a Value,
}

impl std::fmt::Display for BackOffMessage<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let secs = self.remaining.as_secs() + u64::from(self.remaining.subsec_nanos() > 0);
        let uid = self
            .value
            .pointer("/metadata/uid")
            .and_then(Value::as_str)
            .unwrap_or_default();
        write!(
            f,
            "back-off {secs}s restarting failed container={} pod={}_{}({uid})",
            self.container,
            self.key.name,
            self.key.namespace.as_deref().unwrap_or("default"),
        )
    }
}

/// The pod `status.reason` (and container waiting reason) of a native pod
/// whose closure is not in the store and could not be realised.
pub const IMAGE_UNAVAILABLE: &str = "ImageUnavailable";

/// The pod `status.reason` of a native pod whose closure the node does not
/// trust ([`crate::closure_trust`]).
pub const CLOSURE_UNTRUSTED: &str = "ClosureUntrusted";

/// Why a pod's image cannot exist on this node.
struct ImageUnavailable<'a> {
    path: &'a std::path::Path,
    detail: &'a str,
}

impl std::fmt::Display for ImageUnavailable<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "closure {} is not in the node's store and could not be realised from its \
             substituters: {}",
            self.path.display(),
            self.detail
        )
    }
}

/// The key a pod's backoff state is filed under: its name AND its uid.
///
/// ── ★ A POD RECREATED UNDER THE SAME NAME IS A NEW POD ──────────────────
/// The start curve and the volume-pending streak were keyed by
/// `namespace/name`, so a pod deleted and recreated under the same name —
/// what a `DaemonSet` (`{ds}-{node}`) or `StatefulSet` (`{sts}-{n}`) does —
/// inherited the dead pod's streak. Measured on a native node: two new pods
/// sat `ContainerCreating` for ~4.5 min with no log line, waiting out the
/// cap their predecessors' thousands of failures had earned. Upstream keys
/// container backoff by pod UID. A pod with no uid (only in tests) falls
/// back to its name.
fn pod_uid(value: &Value) -> &str {
    value
        .pointer("/metadata/uid")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn pod_instance(key: &ResourceKey, value: &Value) -> String {
    let label = key.label();
    match value.pointer("/metadata/uid").and_then(Value::as_str) {
        Some(uid) if !uid.is_empty() => format!("{label}#{uid}"),
        _ => label,
    }
}

/// A start the runtime refused, and what it cost on that container's start
/// curve ([`crate::backoff::StartLedger`]).
struct LaunchFailed {
    cause: KubeletError,
    cost: crate::backoff::StartFailed,
}

impl std::fmt::Display for LaunchFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} (failed start {} in a row; next attempt in {}s)",
            self.cause,
            self.cost.consecutive_failures,
            self.cost.next_attempt_in.as_secs()
        )
    }
}

/// What one attempt to replace a container came to ([`Kubelet::restart_container`]).
enum Relaunch {
    /// The replacement is up.
    Started(crate::backend::ContainerStatus),
    /// The container's start curve still owes a wait after a failed start.
    /// Nothing was touched: the old container was neither stopped nor
    /// removed, and no start was attempted.
    Held(crate::backoff::StartHeld),
    /// The runtime refused the replacement. The old container was already
    /// stopped and removed to free its name.
    Failed(LaunchFailed),
    /// The old container is not out of the way yet: its stop or remove was
    /// refused, or — [`KubeletError::NotReaped`] — its process is still
    /// inside its grace period. No replacement was started, because one
    /// started now would run beside it (native) or collide with its name
    /// (podman). The permit went unused, so the start curve is not charged.
    OldNotCleared(KubeletError),
}

impl Relaunch {
    /// Stop THEN remove the container a restart replaces, reading both
    /// results. Either refusal is the reason no replacement starts.
    async fn clear_old(backend: &dyn ContainerRuntime, old: &str) -> Result<(), KubeletError> {
        backend.stop(old).await?;
        backend.remove(old).await
    }
}

/// How a restart that could not clear its old container is logged: a stop
/// still in flight is progress (debug), anything else is a runtime failing
/// (warn). One place, so the two restart paths cannot drift.
fn log_old_not_cleared(pod: &ResourceKey, container: &str, cause: &KubeletError) {
    if matches!(cause, KubeletError::NotReaped { .. }) {
        debug!(
            pod = %pod.label(),
            container,
            error = %cause,
            "restart waiting on the old container's stop"
        );
    } else {
        warn!(
            pod = %pod.label(),
            container,
            error = %cause,
            "old container could not be cleared; replacement not started"
        );
    }
}

/// The event text for a container that could not be started.
///
/// The runtime's error goes in verbatim: the reason a container did not
/// start IS the diagnostic.
struct FailedToStart<'a> {
    container: &'a str,
    cause: &'a KubeletError,
}

impl std::fmt::Display for FailedToStart<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Failed to start container {}: {}",
            self.container, self.cause
        )
    }
}

struct ResourcesNotEnforced<'a> {
    container: &'a str,
    why: crate::cgroup::NotEnforced,
}

impl std::fmt::Display for ResourcesNotEnforced<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Resources declared by container {} are not enforced: {}",
            self.container, self.why
        )
    }
}

/// The event text for a container held off before its next start.
struct BackOffRestarting<'a> {
    container: &'a str,
    remaining: Duration,
    prior_restarts: u32,
}

impl std::fmt::Display for BackOffRestarting<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Back-off restarting failed container {} ({}s remaining, {} prior restarts)",
            self.container,
            self.remaining.as_secs(),
            self.prior_restarts
        )
    }
}

/// The event text for a running container stopped because its liveness or
/// startup probe failed, and that will not be started again.
struct KilledOnProbe<'a> {
    container: &'a str,
    trip: crate::probe::ProbeTrip,
}

impl std::fmt::Display for KilledOnProbe<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Stopping container {}: {}; it will not be restarted",
            self.container, self.trip
        )
    }
}

/// The event text for a container the start path brought up, by how it
/// relates to the run the stored status recorded ([`StartedAs`]).
struct StartedEvent<'a> {
    container: &'a str,
    started: StartedAs,
}

impl std::fmt::Display for StartedEvent<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.started {
            StartedAs::Fresh => write!(f, "Started container {}", self.container),
            StartedAs::Adopted { .. } => {
                write!(f, "Adopted running container {}", self.container)
            }
            StartedAs::Restarted { restart_count } => write!(
                f,
                "Restarted container {}: its previous run ended unobserved (restart #{restart_count})",
                self.container
            ),
        }
    }
}

/// The event text for a container a lost `restartPolicy: Never` pod had
/// running: why the pod is `Failed` rather than re-run.
struct LostUnderNever<'a> {
    container: &'a str,
}

impl std::fmt::Display for LostUnderNever<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Container {} was running when this kubelet lost its record of it; the runtime \
             cannot re-adopt it and restartPolicy Never forbids running it again",
            self.container
        )
    }
}

/// What the kubelet remembers about ONE container of a Pod it started.
#[derive(Clone, Debug, Default)]
struct ContainerRecord {
    /// Opaque backend handle returned by `backend.start` for this container.
    /// Re-assigned on a restart (the backend mints a new id).
    container_id: String,
    /// How many times this container has been (re)started. `0` on the first
    /// start; bumped on each restart-policy-driven re-`start`.
    restart_count: u32,
    /// Per-container probe specs + runtime counters (liveness/readiness/
    /// startup). Default = all-None = no probes = behavior-preserving.
    probes: ContainerProbes,
    /// The container's crash-loop penalty: `None` until its first restart
    /// after an exit, then upstream's backoff entry, advanced by each
    /// exit-driven restart and wiped by a run longer than
    /// [`crate::backoff::RESET_AFTER`]. It is NOT derived from
    /// `restart_count`, which never goes down — see
    /// [`crate::backoff::CrashBackoff`].
    crash_backoff: Option<crate::backoff::CrashBackoff>,
    /// The resolved volume mounts this container was STARTED with.
    ///
    /// ── ★ WHY THE RECORD REMEMBERS THEM ──────────────────────────────
    /// Mounts are resolved on the create path only: it holds the
    /// `volName → MountSource` map and the projected `ServiceAccount`, and
    /// stamps them onto the spec. The restart path rebuilds its specs from
    /// `pod_to_container_specs`, a pure function of the Pod value, which
    /// emits `mounts: vec![]` because resolution needs `&self` and an
    /// await. So a restart re-ran `podman run` with NO `-v` flags at all
    /// and the replacement container came up with every volume missing.
    ///
    /// This is the same defect the `kubernetes_service` field records one
    /// field over — an input written at ONE of the three `backend.start`
    /// call sites, missing from the restart path. Measured 2026-08-31: a
    /// controller lost its projected `ServiceAccount` token on its first
    /// restart and then `CrashLooped` on `Config::incluster()`, which reads
    /// as an auth bug and is really a lost mount.
    ///
    /// Remembering is correct rather than re-resolving: mounts are
    /// materialized once at pod-start (see `ContainerSpec::mounts`), the
    /// backing directories outlive the container, and re-projecting here
    /// would change that documented semantic.
    mounts: Vec<crate::pod_volume::ResolvedMount>,
    /// What the kubelet has seen of this run being down. `None` while it
    /// is running. See [`SeenDown`].
    down: Option<SeenDown>,
}

/// A run the kubelet has polled down: when it first saw that, and how the
/// run ended as far as any poll of it has said.
#[derive(Clone, Copy, Debug)]
struct SeenDown {
    /// The FIRST tick that saw it down.
    ///
    /// ★ FIRST observation, not most recent: the backoff clock must run from
    /// the exit, and re-stamping it every tick would reset the wait on every
    /// poll — a hold that never elapses, which is a hang wearing a
    /// `CrashLoopBackOff` label.
    at: Instant,
    /// How it ended, folded across every poll of this run by
    /// [`Termination::known_after`]: an exit once observed is not turned into
    /// an unobserved one by a later poll that can no longer say (the runtime
    /// removed the container, or reports it UNKNOWN).
    exit: Termination,
}

impl SeenDown {
    /// Fold this tick's poll into what the record already knew.
    fn fold(earlier: Option<Self>, polled: Termination, now: Instant) -> Self {
        match earlier {
            None => Self {
                at: now,
                exit: polled,
            },
            Some(seen) => Self {
                at: seen.at,
                exit: Termination::known_after(Some(seen.exit), polled),
            },
        }
    }
}

/// What the kubelet remembers about a Pod it started on this node.
/// Keyed in [`Kubelet::local`] by the Pod's typed [`ResourceKey`] so
/// delete-cleanup can reconstruct the Pod identity unambiguously (the
/// `format!("{ns}_{name}")` container name is a lossy join — a `_` in
/// either part can't be split back, so it MUST NOT be used as a key).
///
/// MULTI-CONTAINER: a Pod runs every `spec.containers[i]`, so the
/// bookkeeping is a map keyed by CONTAINER NAME (`spec.containers[i].name`)
/// → its [`ContainerRecord`]. The deterministic backend name per container is
/// `<ns>_<pod>_<containerName>`.
/// What one projected-token refresh pass looked at and rewrote.
///
/// Carries its own denominator (`examined`) on purpose: a pass that refreshed
/// 0 of 0 pods and a pass that refreshed 0 of 12 are completely different
/// events, and a bare "refreshed" count renders them identically. A discovery
/// regression shows up here as `examined: 0`, not as a quiet success.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SaRefreshReport {
    /// Started pods carrying a namespace that this pass considered.
    pub examined: usize,
    /// Tokens successfully re-minted AND rewritten.
    pub refreshed: usize,
    /// Pods whose token could not be re-minted or could not be written.
    pub failed: usize,
    /// The cadence gate declined to run this tick. Distinct from
    /// `examined: 0`, which means the pass RAN and found nothing.
    pub skipped_not_due: bool,
}

#[derive(Clone, Debug, Default)]
struct LocalPod {
    uid: String,
    /// Per-container records keyed by the container's logical name. These are
    /// the APP containers (`spec.containers[i]`); they are started only AFTER
    /// every init container has Succeeded (`init_complete == true`).
    containers: BTreeMap<String, ContainerRecord>,
    /// Per-INIT-container records keyed by the init container's logical name
    /// (`spec.initContainers[i].name`). Init containers run ONE AT A TIME, in
    /// order; this map holds only those the kubelet has started so far (one,
    /// then the next once the prior Succeeds). Empty for a pod with no init
    /// containers (the common case) — that pod's `init_complete` is true from
    /// the first reconcile and the app-start path runs identically to before
    /// the init-container brick. Init containers carry no probes here, so
    /// each [`ContainerRecord::probes`] stays default (all-None). Upstream
    /// runs none on a classic init container, but does probe a native sidecar
    /// (`restartPolicy: Always`); engenho does not yet — a gap, not a design.
    init_containers: BTreeMap<String, ContainerRecord>,
    /// `true` once every init container has Succeeded (or the pod declares no
    /// init containers). Latched: once the init sequence is `Complete`, app
    /// containers may start + the pod proceeds to the app reconcile. A pod with
    /// no init containers reaches `init_complete = true` on its first start.
    init_complete: bool,
    /// What tearing this pod's volumes down owes, as VALUES: recorded when a
    /// container that mounts them starts, discharged by
    /// [`Kubelet::cleanup_pod_containers`] once every container is gone.
    ///
    /// Filled only through [`teardown_obligation`], which is exhaustive over
    /// [`MountSource`], so a new volume source cannot be mounted without
    /// deciding what removing it means. This replaced a list of emptyDir
    /// names beside a comment promising that configMap/secret files were
    /// "reaped by the pod-dir GC" — no such GC existed, so every secret a pod
    /// ever mounted stayed on the node's disk after the pod was gone.
    volume_teardowns: BTreeSet<VolumeTeardown>,
}

impl LocalPod {
    fn of(uid: &str) -> Self {
        Self {
            uid: uid.to_owned(),
            ..Self::default()
        }
    }

    fn belongs_to(&self, value: &Value) -> bool {
        let live = pod_uid(value);
        self.uid.is_empty() || live.is_empty() || self.uid == live
    }

    /// The app-container records.
    fn apps(&mut self) -> &mut BTreeMap<String, ContainerRecord> {
        &mut self.containers
    }

    /// The init-container records.
    fn inits(&mut self) -> &mut BTreeMap<String, ContainerRecord> {
        &mut self.init_containers
    }

    /// The record a `?container=<name>` selector addresses: an app container,
    /// else an init container. Every by-name reader (logs, the kubelet API's
    /// exec/attach) resolves through here, so an init container is addressable
    /// everywhere upstream makes it addressable — k9s fans a pod's Logs view
    /// out over its init containers too, and a 404 for one of them sent it
    /// into a twenty-attempt retry loop.
    fn container_named(&self, name: &str) -> Option<&ContainerRecord> {
        self.containers
            .get(name)
            .or_else(|| self.init_containers.get(name))
    }
}

/// The volume name the kubelet materializes a pod's `ServiceAccount`
/// projection under — one name at the start path, the token refresh and the
/// teardown, so the three cannot disagree about which directory is whose.
const SA_PROJECTION_VOLUME: &str = "kube-api-access";

/// Why a pod could not be given its `ServiceAccount` credentials.
///
/// The pod is held `Pending` with every container `Waiting` on
/// [`pending_reason`](Self::pending_reason), and the Display is the Warning
/// Event on the pod — worded as upstream words the same failure of its
/// projected `kube-api-access-*` volume, since that is the volume this is.
#[derive(Debug)]
enum SaProjectionFailed {
    /// The projector could not mint the token.
    Mint {
        service_account: String,
        cause: String,
    },
    /// The minted credentials could not be written where the pod mounts
    /// them.
    Write {
        service_account: String,
        cause: VolumeResolveError,
    },
}

impl SaProjectionFailed {
    /// The `waiting.reason` every container of the held pod carries.
    fn pending_reason(&self) -> &'static str {
        match self {
            Self::Mint { .. } => "ServiceAccountTokenUnavailable",
            Self::Write { cause, .. } => cause.pending_reason(),
        }
    }
}

impl std::fmt::Display for SaProjectionFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Mint {
                service_account,
                cause,
            } => write!(
                f,
                "MountVolume.SetUp failed for volume \"{SA_PROJECTION_VOLUME}\" : failed to \
                 fetch token for ServiceAccount \"{service_account}\": {cause}"
            ),
            Self::Write {
                service_account,
                cause,
            } => write!(
                f,
                "MountVolume.SetUp failed for volume \"{SA_PROJECTION_VOLUME}\" : could not \
                 write the credentials of ServiceAccount \"{service_account}\": {cause}"
            ),
        }
    }
}

/// The kubelet's clock — a `now()` source. Defaults to [`Instant::now`];
/// tests inject a controllable clock so probe `period` / `initialDelay`
/// cadence is exercised deterministically without sleeping (the Environment
/// trait discipline applied to time — the prober's period logic is testable
/// WITHOUT wall-clock waits).
type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// A controllable test clock: a shared [`Instant`] the test advances. Wrap in a
/// [`Clock`] via [`TestClock::as_clock`].
#[derive(Clone)]
pub struct TestClock {
    inner: Arc<std::sync::Mutex<Instant>>,
}

impl TestClock {
    /// New test clock anchored at the current instant.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(std::sync::Mutex::new(Instant::now())),
        }
    }

    /// Advance the clock by `delta`.
    ///
    /// # Panics
    ///
    /// Panics if the internal mutex is poisoned (a prior panic while held) —
    /// test-only, so a poisoned clock is a test bug to surface, not absorb.
    pub fn advance(&self, delta: Duration) {
        let mut g = self.inner.lock().unwrap();
        *g += delta;
    }

    /// A [`Clock`] reading this test clock. The returned closure panics if the
    /// internal mutex is poisoned (test-only).
    #[must_use]
    pub fn as_clock(&self) -> Clock {
        let inner = self.inner.clone();
        Arc::new(move || *inner.lock().unwrap())
    }
}

impl Default for TestClock {
    fn default() -> Self {
        Self::new()
    }
}

/// Per-node kubelet. Implements [`Controller`] so it slots into the
/// standard [`engenho_controllers::ControllerRuntime`] + benefits from
/// `WatchDriver` event-driven wakeup.
pub struct Kubelet {
    store: Arc<StoreMesh>,
    backend: Arc<dyn ContainerRuntime>,
    /// The network-probe seam (httpGet + tcpSocket against the pod IP).
    /// Defaults to [`TokioNetProber`]; tests inject a `FakeNetProber` via
    /// [`Kubelet::with_net_prober`]. Held separately from `backend` because
    /// http/tcp target a routable IP (no container-namespace dependency) — see
    /// the [`NetProber`] doc.
    net_prober: Arc<dyn NetProber>,
    /// The volume-materializer seam (configMap/secret → host files;
    /// emptyDir → podman named volume). Defaults to
    /// [`PodmanVolumeMaterializer`]; tests inject a `FakeVolumeMaterializer`
    /// via [`Kubelet::with_volume_materializer`]. Held as a THIRD trait
    /// object (alongside `backend` + `net_prober`) per the M0.7 kubelet-
    /// volumes brick — the trait IS the testability contract, so volume
    /// resolution is unit-testable WITHOUT real podman.
    volume_materializer: Arc<dyn VolumeMaterializer>,
    /// Which host paths a pod may mount directly. Deny-all unless a node opts
    /// in, so the default stays exactly what it was.
    host_path_policy: crate::pod_volume::HostPathPolicy,
    /// Supplies a pod's `ServiceAccount` credentials. Defaults to
    /// [`NoServiceAccountProjection`] so a kubelet with no signing key
    /// projects nothing rather than an empty token.
    sa_projector: Arc<dyn crate::pod_volume::ServiceAccountProjector>,
    /// The `now()` source (defaults to [`Instant::now`]; overridable for
    /// deterministic probe-cadence tests via [`Kubelet::with_clock`]).
    clock: Clock,
    /// Consecutive FAILED start attempts per (pod label, container name), with
    /// the instant of the last attempt: the gate every start attempt goes
    /// through ([`Kubelet::start_permit`] then [`Kubelet::launch`]).
    ///
    /// A `ContainerRecord` only exists once a start SUCCEEDED, so it cannot
    /// carry this: the whole point is a container that has never started, or
    /// whose replacement has not. An entry is cleared on success, and a pod
    /// no longer bound here is dropped at the top of every tick.
    start_ledger: Mutex<crate::backoff::StartLedger>,
    /// Per pod, the run of volume-resolution misses on
    /// [`crate::backoff::VOLUME_PENDING`]: how soon the kubelet asks to come
    /// back for a pod whose volumes did not resolve. Cleared when they
    /// resolve; a pod no longer bound here is dropped at the top of every
    /// tick, beside the start ledger.
    volume_pending: Mutex<crate::backoff::VolumePendingLedger>,
    /// The node's Nix store: fetch a pod's closures before its first start,
    /// and root every closure a pod bound here names
    /// ([`crate::closure_store`]). Defaults to [`UnmanagedClosures`], which
    /// checks, fetches and roots nothing — the behaviour before it existed.
    closures: Arc<dyn crate::closure_store::ClosureStore>,
    /// The check on a closure before its pod's first start; `None` checks
    /// nothing, as on a backend that runs no closure.
    closure_trust: Option<Arc<crate::closure_trust::ClosureTrust>>,
    /// Where lifecycle events go. Defaults to the null sink so emission is
    /// safe to add to a code path before the plumbing exists — the
    /// alternative being an `Option` check at every call site.
    events: Arc<dyn engenho_controllers::event_recorder::EventSink>,
    /// Runs the per-pod start/observe pass so one pod's failure costs only
    /// that pod (see [`Kubelet::reconcile_pod`]). Announces through the same
    /// sink as `events`.
    sweep: Sweep,
    /// When this kubelet last wrote its node lease.
    ///
    /// ★ THE CADENCE IS LOAD-BEARING, not a nicety. A heartbeat written on
    /// every tick makes every idle reconcile a STORE WRITE, which advances
    /// the revision forever and defeats the idempotent-skip defense the
    /// rest of this controller is built around — caught by
    /// `deployment_status_converges_then_reconcile_is_bounded`, which is
    /// exactly the hot-loop tripwire it exists to be. Upstream renews on
    /// `RENEW_INTERVAL`, not per sync loop, for the same reason.
    last_lease_renewal: Mutex<Option<Instant>>,
    /// When this kubelet last rewrote its pods' projected `ServiceAccount`
    /// tokens. Same cadence discipline as `last_lease_renewal` and for the
    /// same reason — re-minting on every tick would make every idle reconcile
    /// a filesystem write.
    last_sa_refresh: Mutex<Option<Instant>>,
    node_name: String,
    /// Bookkeeping for every Pod we started, keyed by its typed
    /// [`ResourceKey`]. Persists for the kubelet's process lifetime; on
    /// restart we re-derive by re-creating (a managed bound Pod with no
    /// live container converges back to running).
    local: Mutex<BTreeMap<ResourceKey, LocalPod>>,
    /// The last cumulative usage reading per container (and the node), from
    /// which `metrics.k8s.io` rates are taken.
    usage: crate::usage::Sampler,
}

/// One container's usage, or why it has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerUsage {
    /// The container's name in the pod spec.
    pub name: String,
    /// Its usage, or the reason it is unmeasurable.
    pub usage: Result<crate::usage::Usage, String>,
}

/// One pod's containers' usage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodUsage {
    /// The pod's namespace.
    pub namespace: String,
    /// The pod's name.
    pub name: String,
    /// Its running app containers.
    pub containers: Vec<ContainerUsage>,
}

/// The [`crate::usage::Sampler`] key of the node's own reading.
const NODE_USAGE_KEY: &str = "\u{0}node";

/// One container's reading against the sampler.
enum Sampled {
    Rate(crate::usage::Usage),
    First,
    Unmeasurable(String),
}

/// How long the first rate of a container is measured over, when no earlier
/// reading exists: metrics-server's shortest resolution.
const FIRST_USAGE_WINDOW: Duration = Duration::from_secs(1);

impl Kubelet {
    /// Construct a kubelet for `node_name` with the real [`TokioNetProber`].
    #[must_use]
    pub fn new(
        store: Arc<StoreMesh>,
        backend: Arc<dyn ContainerRuntime>,
        node_name: impl Into<String>,
    ) -> Self {
        Self {
            store,
            backend,
            net_prober: Arc::new(TokioNetProber::new()),
            volume_materializer: Arc::new(PodmanVolumeMaterializer::new()),
            host_path_policy: crate::pod_volume::HostPathPolicy::deny_all(),
            clock: Arc::new(Instant::now),
            start_ledger: Mutex::new(crate::backoff::StartLedger::default()),
            volume_pending: Mutex::new(crate::backoff::VolumePendingLedger::default()),
            events: Arc::new(engenho_controllers::event_recorder::NullEventSink),
            closures: Arc::new(crate::closure_store::UnmanagedClosures),
            closure_trust: None,
            sweep: Sweep::new(
                KUBELET_COMPONENT,
                engenho_controllers::event_recorder::Reason::Failed,
            ),
            sa_projector: Arc::new(crate::pod_volume::NoServiceAccountProjection),
            last_lease_renewal: Mutex::new(None),
            last_sa_refresh: Mutex::new(None),
            node_name: node_name.into(),
            local: Mutex::new(BTreeMap::new()),
            usage: crate::usage::Sampler::default(),
        }
    }

    /// Builder: override the [`VolumeMaterializer`] (configMap/secret/emptyDir
    /// host-effecting seam). Tests pass a `FakeVolumeMaterializer` so volume
    /// resolution is exercised without real podman / a real filesystem;
    /// production keeps the default [`PodmanVolumeMaterializer`].
    #[must_use]
    /// Permit `hostPath` volumes under the given prefixes.
    ///
    /// Absent this, the kubelet denies every hostPath — the behaviour before
    /// the policy existed. A node opts IN by naming prefixes; it never
    /// inherits the permission.

    pub fn with_host_path_policy(mut self, policy: crate::pod_volume::HostPathPolicy) -> Self {
        self.host_path_policy = policy;
        self
    }

    pub fn with_volume_materializer(mut self, m: Arc<dyn VolumeMaterializer>) -> Self {
        self.volume_materializer = m;
        self
    }

    /// Builder: override the [`NetProber`] (httpGet/tcpSocket seam). Tests pass
    /// a `FakeNetProber` so http/tcp probe logic is exercised without a real
    /// socket; production keeps the default [`TokioNetProber`].
    #[must_use]
    pub fn with_net_prober(mut self, net_prober: Arc<dyn NetProber>) -> Self {
        self.net_prober = net_prober;
        self
    }

    /// Builder: override the clock (defaults to [`Instant::now`]). Tests inject
    /// a [`TestClock`] so probe-cadence (`period` / `initialDelay`) is exercised
    /// deterministically without sleeping.
    #[must_use]
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Builder: override the event sink (defaults to the null sink).
    #[must_use]
    pub fn with_event_sink(
        mut self,
        events: Arc<dyn engenho_controllers::event_recorder::EventSink>,
    ) -> Self {
        self.sweep = self.sweep.with_event_sink(events.clone());
        self.events = events;
        self
    }

    /// Builder: the node's closure store (see [`crate::closure_store`]).
    #[must_use]
    pub fn with_closure_store(
        mut self,
        closures: Arc<dyn crate::closure_store::ClosureStore>,
    ) -> Self {
        self.closures = closures;
        self
    }

    /// Builder: the check on a closure before its pod's first start.
    #[must_use]
    pub fn with_closure_trust(mut self, trust: Arc<crate::closure_trust::ClosureTrust>) -> Self {
        self.closure_trust = Some(trust);
        self
    }

    /// Builder: supply the pod `ServiceAccount` projector.
    #[must_use]
    pub fn with_sa_projector(
        mut self,
        projector: Arc<dyn crate::pod_volume::ServiceAccountProjector>,
    ) -> Self {
        self.sa_projector = projector;
        self
    }

    /// Emit one Pod lifecycle event.
    ///
    /// The timestamp is wall-clock rather than this kubelet's injected
    /// `Instant` clock: an `Instant` has no calendar meaning, and an event a
    /// human reads needs a time they can compare against their own logs.
    /// That is why the test clock does not reach here — deliberately.
    async fn emit(
        &self,
        key: &ResourceKey,
        reason: engenho_controllers::event_recorder::Reason,
        message: impl Into<String>,
    ) {
        engenho_controllers::event_recorder::record_pod_event(
            self.events.as_ref(),
            key.namespace.as_deref().unwrap_or("default"),
            &key.name,
            None,
            reason,
            message,
            KUBELET_COMPONENT,
            &engenho_types::time::now_rfc3339_utc(),
        )
        .await;
    }

    /// How often to rewrite a projected token, DERIVED from its lifetime.
    ///
    /// A third of the lifetime, so a pod gets three chances to be rewritten
    /// before its credential expires and two consecutive failures are still
    /// survivable. A fraction rather than a constant is the whole point: the
    /// lifetime is owned by whoever mints (the runtime), and any absolute
    /// number here would be a second declaration of the same fact, free to
    /// drift the moment the lifetime changes.
    ///
    /// Floored, because a pathologically short lifetime must degrade into a
    /// busy kubelet rather than a hot loop that rewrites files continuously.
    /// A floor above the lifetime means the token expires — that is a
    /// misconfiguration and the floor makes it survivable, not correct.
    fn sa_refresh_interval(lifetime: std::time::Duration) -> std::time::Duration {
        (lifetime / 3).max(std::time::Duration::from_secs(10))
    }

    /// Rewrite every started pod's projected `ServiceAccount` token before it
    /// expires.
    ///
    /// ── ★ WHAT ITS ABSENCE BROKE, AND WHY IT LOOKED LIKE SOMETHING ELSE ───
    /// The projection ran exactly ONCE, on the path that starts a pod's
    /// containers. Tokens are bound and therefore carry an `exp`, so every
    /// API-calling workload worked perfectly and then began failing at a
    /// fixed age — one hour by default. Nothing in the kubelet's own state
    /// looked wrong at that moment: the pod was Running, its containers were
    /// healthy, the signing key was fine, and the apiserver was correctly
    /// rejecting a genuinely expired credential. The symptom (an operator
    /// that works after a restart and dies an hour later) points at the
    /// workload, which is the most expensive place for it to point.
    ///
    /// ── ★ WHY REWRITING IN PLACE IS SOUND, AND NOT A RESTART ─────────────
    /// `materialize_files` derives a STABLE directory from
    /// `(namespace, pod, uid, volume)` and that directory is bind-mounted into the
    /// container, so a rewrite on the host is visible inside the container
    /// immediately — no restart, no remount, no container churn. And it
    /// writes through `write_atomic`, so a client reading the token
    /// concurrently gets either the old token or the new one and never a
    /// truncated one. A torn token would surface as a signature failure,
    /// i.e. as a key-rotation incident that never happened.
    ///
    /// ── ★ SCOPED TO PODS WE STARTED, DELIBERATELY ────────────────────────
    /// A bound pod with no local entry has not reached the start path, and
    /// that path projects afresh every time it runs — so a pod still waiting
    /// on an image gets a fresh token when it finally starts, and refreshing
    /// it here would write files nothing has mounted.
    ///
    /// Failure is logged, never fatal, and never stops pod work: a pod whose
    /// refresh failed keeps the token it has until that token expires, which
    /// is strictly better than a kubelet that stopped reconciling.
    async fn refresh_service_account_projections(
        &self,
        bound: &BTreeMap<ResourceKey, Value>,
    ) -> SaRefreshReport {
        let mut report = SaRefreshReport::default();

        // No lifetime ⇒ this projector mints nothing ⇒ there is nothing to
        // keep alive. The honest no-op, not a silent skip.
        let Some(lifetime) = self.sa_projector.token_lifetime() else {
            return report;
        };
        let interval = Self::sa_refresh_interval(lifetime);

        // Due yet? Read against the injected clock so the cadence is testable
        // without sleeping — the same discipline `renew_node_lease` uses.
        {
            let now = self.now();
            let mut last = self.last_sa_refresh.lock().await;
            if let Some(prev) = *last
                && now.saturating_duration_since(prev) < interval
            {
                report.skipped_not_due = true;
                return report;
            }
            *last = Some(now);
        }

        let started: BTreeSet<ResourceKey> = self.local.lock().await.keys().cloned().collect();

        for (key, pod) in bound {
            if !started.contains(key) {
                continue;
            }
            let Some(namespace) = key.namespace.as_deref() else {
                continue;
            };
            report.examined += 1;

            let sa_name = pod
                .pointer("/spec/serviceAccountName")
                .and_then(Value::as_str)
                .unwrap_or("default");
            let pod_uid = pod
                .pointer("/metadata/uid")
                .and_then(Value::as_str)
                .unwrap_or_default();

            match self
                .project_service_account(namespace, sa_name, &key.name, pod_uid)
                .await
            {
                Ok(Some(_)) => report.refreshed += 1,
                // Nothing to project for this pod — not a failure.
                Ok(None) => {}
                Err(e) => {
                    report.failed += 1;
                    warn!(
                        pod = %key.label(),
                        error = %e,
                        "ServiceAccount token refresh failed; the pod keeps its current token \
                         until that token expires"
                    );
                }
            }
        }

        report
    }

    /// Write this node's heartbeat into `kube-node-lease`.
    ///
    /// ★ THIS IS THE PRODUCER `node_lease` WAS MISSING. The module defined
    /// the key, the object shape, the renew interval, the grace period and
    /// the readiness derivation — and nothing ever wrote a lease, so the
    /// derivation had no input and every node's readiness stayed whatever
    /// it was first set to. A `Ready` condition that cannot become
    /// `Unknown` is not a health signal, it is a constant.
    ///
    /// `transitions` is left at 0: it counts LEADER transitions, which is
    /// meaningful for a lock-style Lease and not for a heartbeat one. A
    /// number incremented for its own sake is worse than a stable zero.
    async fn renew_node_lease(&self) {
        // Due yet? First call always is; after that, only every
        // RENEW_INTERVAL. Read against this kubelet's injected clock so the
        // cadence is testable without sleeping.
        {
            let now = self.now();
            let mut last = self.last_lease_renewal.lock().await;
            if let Some(prev) = *last
                && now.saturating_duration_since(prev) < crate::node_lease::RENEW_INTERVAL
            {
                return;
            }
            *last = Some(now);
        }

        let key = crate::node_lease::lease_key(&self.node_name);
        let value = crate::node_lease::lease_value(
            &self.node_name,
            // MicroTime, as upstream: a renewal is a distinct write even
            // when two land inside one second.
            &engenho_types::time::now_micro_time_utc(),
            0,
        );
        if let Err(e) = self
            .store
            .propose(engenho_store::command::ResourceCommand::Put {
                key,
                value,
                // No precondition: a heartbeat is last-writer-wins by
                // definition. A CAS would make a lost race look like a dead
                // node, which is the exact misreading this lease exists to
                // prevent.
                expected: None,
                reason: engenho_store::command::Reason::Controller,
            })
            .await
        {
            warn!(
                node = %self.node_name,
                error = %e,
                "node lease renewal failed; the node may be reported NotReady"
            );
        }
    }

    /// Derive this node's `Ready` condition from its Lease and publish it.
    ///
    /// ── ★ THE CONSUMER `node_lease` WAS MISSING ───────────────────────────
    /// `readiness()` and `ready_condition()` were written, documented and
    /// tested, and had **zero non-test callers**. The producer above writes a
    /// heartbeat every 10s and nothing ever read it, so the Node's condition
    /// stayed the literal `{"type":"Ready","status":"True"}` that
    /// `register_node` stamps once at boot — for the life of the process, on
    /// every node. The scheduler consumed that value, so it was a constant
    /// standing in for a health signal, not an unused field. (The scheduler's
    /// `FilterPlugin::NodeReady`, `engenho-scheduler/src/filter.rs`, now
    /// derives `Ready` from the Lease itself.)
    ///
    /// ── ★ WHY IT DERIVES FROM THE LEASE AS READ BACK, NOT FROM `now()` ────
    /// Judging our own liveness from our own clock is circular: this code only
    /// runs when the kubelet is alive, so it could only ever conclude "alive".
    /// Reading the Lease back out of the store makes one real failure
    /// observable — **the store being unreachable**. If `propose` above failed,
    /// or the mesh is partitioned, the lease we read is stale (or absent) and
    /// the condition honestly degrades, even though this process is running.
    ///
    /// ── ★ WHAT IT STILL CANNOT DO, NAMED RATHER THAN IMPLIED ──────────────
    /// A node whose engenho process is DEAD writes neither the lease nor the
    /// condition. The node-lifecycle controller
    /// ([`engenho_controllers::node_lifecycle`]) reads every Node's Lease and
    /// writes `Unknown` once it is stale: on this node when only the kubelet
    /// wedged, on a peer when the whole process died. A single-node engenho
    /// whose process is dead serves no reads, so nobody is told otherwise.
    ///
    /// ── ★ WHY THE WRITE CARRIES A PRECONDITION (T1.3b) ────────────────────
    /// The publish rewrites the WHOLE Node. Written unconditionally, it
    /// reverted anything that committed between its read and its write — a
    /// cordon, a taint, a label. [`engenho_controllers::node_readiness`]
    /// writes at the revision it read and, on a lost race, re-reads and
    /// re-derives once. An unchanged condition is written again every
    /// [`engenho_controllers::node_readiness::REPORT_FREQUENCY`], so the
    /// heartbeat moves only with a new revision.
    async fn publish_node_readiness(&self) {
        use engenho_controllers::node_readiness::{
            REPORT_FREQUENCY, ReadinessPublish, publish_ready,
        };

        // The heartbeat AS THE STORE HAS IT — absent when never written or lost.
        let lease = self
            .store
            .get(&crate::node_lease::lease_key(&self.node_name))
            .await;
        let node_key = ResourceKey::cluster_scoped("", "v1", "Node", &self.node_name);

        match publish_ready(
            &self.store,
            &node_key,
            lease.as_ref(),
            &engenho_types::time::now_rfc3339_utc(),
            Some(REPORT_FREQUENCY),
        )
        .await
        {
            ReadinessPublish::Published {
                retried, condition, ..
            } => {
                let field = |name: &str| condition.get(name).and_then(Value::as_str);
                info!(
                    node = %self.node_name,
                    status = field("status"),
                    reason = field("reason"),
                    retried,
                    "node Ready condition published"
                );
            }
            // Unchanged: nothing an operator acts on changed (see
            // `ReadinessPublish`). NoNode: registration has not landed. Not an
            // error — the next tick finds it, and a readiness publish never
            // creates a Node.
            ReadinessPublish::Unchanged | ReadinessPublish::NoNode => {}
            ReadinessPublish::Contended => debug!(
                node = %self.node_name,
                "node Ready condition lost two writes in a row to concurrent Node \
                 updates; the next tick re-derives from the current Node"
            ),
            ReadinessPublish::Unversioned => warn!(
                node = %self.node_name,
                "the stored Node carries no resourceVersion, so the Ready condition \
                 cannot be written with a precondition and was not written"
            ),
            ReadinessPublish::Malformed => warn!(
                node = %self.node_name,
                "the stored Node is not a JSON object; the Ready condition was not written"
            ),
            ReadinessPublish::Store(e) => warn!(
                node = %self.node_name,
                error = %e,
                "could not publish the node Ready condition"
            ),
        }
    }

    /// The current instant per this kubelet's clock.
    fn now(&self) -> Instant {
        (self.clock)()
    }

    /// This kubelet's node name (telemetry helper).
    #[must_use]
    pub fn node_name(&self) -> &str {
        &self.node_name
    }

    /// Backend name (telemetry helper).
    #[must_use]
    pub fn backend_name(&self) -> &'static str {
        self.backend.name()
    }

    /// Extract a [`ContainerSpec`] for EVERY `spec.containers[i]` of a Pod
    /// manifest, paired with that container's logical name (the local
    /// bookkeeping key). The returned `(container_name, spec)` pairs preserve
    /// `spec.containers` order.
    ///
    /// MULTI-CONTAINER: the kubelet runs one [`ContainerSpec`] per
    /// `spec.containers[i]`. INIT CONTAINERS are extracted separately by
    /// [`Self::pod_to_init_container_specs`] (which consumes the pure
    /// sequencing interpreter [`crate::lifecycle::next_init_action`]).
    /// Ephemeral containers remain a documented no-op. The backend container
    /// name is the deterministic `<ns>_<pod>_<containerName>` join so
    /// status/stop/remove by-name is possible per container.
    ///
    /// Env + command + args are read per container: `command` →
    ///
    /// `spec.containers` is REQUIRED (a pod with no app containers is invalid):
    /// a missing / empty array is a typed [`KubeletError::InvalidPod`].
    fn pod_to_container_specs(
        namespace: &str,
        name: &str,
        pod: &Value,
        sources: &BTreeMap<(String, String), Value>,
    ) -> Result<Vec<(String, ContainerSpec)>, KubeletError> {
        Self::extract_container_specs(namespace, name, pod, "containers", false, sources)
    }

    /// Extract a [`ContainerSpec`] for EVERY `spec.initContainers[i]`, in
    /// `spec.initContainers` order — the I/O-side companion to the pure
    /// [`crate::lifecycle::next_init_action`] sequencer.
    ///
    /// INIT-CONTAINER NAME DISAMBIGUATION: the backend `--name` for an init
    /// container is `<ns>_<pod>_init-<cname>` (the `init-` prefix on the
    /// container segment), NOT the app-container `<ns>_<pod>_<cname>`. K8s
    /// permits an init container and an app container of a pod to share a
    /// logical name; without the prefix their deterministic podman names would
    /// collide ("name already in use"). The logical name returned in the
    /// `(cname, spec)` pair is the RAW `spec.initContainers[i].name` (no
    /// prefix) — it is the bookkeeping key under `LocalPod::init_containers`
    /// and the `status.initContainerStatuses[].name`, matching the manifest.
    ///
    /// EMPTY / ABSENT `spec.initContainers` ⇒ `Ok(vec![])` WITHOUT error — the
    /// common case (every pre-init-brick pod has zero init containers). This is
    /// the behavior-preserving guarantee: no init containers → empty Vec → the
    /// init sequencer returns `Complete` immediately → the app-start path runs
    /// byte-identically to before this brick.
    fn pod_to_init_container_specs(
        namespace: &str,
        name: &str,
        pod: &Value,
        sources: &BTreeMap<(String, String), Value>,
    ) -> Result<Vec<(String, ContainerSpec)>, KubeletError> {
        Self::extract_container_specs(namespace, name, pod, "initContainers", true, sources)
    }

    /// Shared container-extraction core, parameterized by the `spec` key
    /// (`"containers"` | `"initContainers"`) and whether an absent / empty
    /// array is allowed (`true` for init containers — the common no-init case;
    /// `false` for app containers — a pod with no app containers is invalid).
    ///
    /// `optional` ALSO selects the backend `--name` shape: init containers
    /// (`optional == true`) get the `<ns>_<pod>_init-<cname>` disambiguating
    /// prefix so they never collide with a same-named app container's
    /// `<ns>_<pod>_<cname>`. The RETURNED logical name is always the raw
    /// `spec.<key>[i].name` (the bookkeeping key + status name).
    /// Resolve one `spec.containers[].env[]` entry to a `(name, value)` pair.
    ///
    /// ## The defect this replaces
    ///
    /// The previous extractor was a `filter_map` requiring a literal
    /// `value` key:
    ///
    /// ```ignore
    /// let v = e.get("value")?.as_str()?.to_string();
    /// ```
    ///
    /// Any entry carrying `valueFrom` has no `value` key, so `?` yielded
    /// `None` and the variable **vanished** — no error, no Pending reason,
    /// no log line. The container started, looked healthy, and was simply
    /// missing the variable. Measured casualties in the reference pangea
    /// render were the downward-API `POD_NAME` / `POD_NAMESPACE` /
    /// `NODE_NAME`, and `leader.rs` resolves pod identity from `POD_NAME`,
    /// so leader election degraded **silently**.
    ///
    /// ## What this does instead
    ///
    /// * a literal `value` is used as-is;
    /// * a bare `{name}` with neither `value` nor `valueFrom` is the empty
    ///   string, which is upstream's semantics, not a guess;
    /// * `valueFrom.fieldRef` is RESOLVED — every supported path is
    ///   answerable from the pod object already in hand, needing no store
    ///   access;
    /// * every other `valueFrom` source is a typed `InvalidPod` naming the
    ///   variable AND the source kind.
    ///
    /// That last arm is the point. `secretKeyRef` and `configMapKeyRef`
    /// need store access the kubelet does not have here, so they are not
    /// supported yet — but an unsupported source now **fails loudly at
    /// admission** instead of producing a container that runs without its
    /// credentials. A pod that cannot get its environment must not reach
    /// Running, because "started successfully, silently misconfigured" is
    /// the single hardest state to debug from outside.
    fn literal_env_value(entry: &Value) -> Option<&Value> {
        entry.get("value").filter(|v| !v.is_null())
    }

    fn resolve_env_entry(
        namespace: &str,
        pod_name: &str,
        pod: &Value,
        // The container this env entry belongs to. Needed because
        // `resourceFieldRef.containerName` is OPTIONAL and defaults to the
        // enclosing container — without it, an omitted name has no referent.
        container_name: &str,
        entry: &Value,
        sources: &BTreeMap<(String, String), Value>,
    ) -> Result<(String, String), KubeletError> {
        let invalid = |reason: String| KubeletError::InvalidPod {
            pod: format!("{namespace}/{pod_name}"),
            reason,
        };

        let key = entry
            .get("name")
            .and_then(|n| n.as_str())
            .ok_or_else(|| invalid("env entry has no name".to_string()))?
            .to_string();

        if let Some(v) = Self::literal_env_value(entry) {
            let v = v
                .as_str()
                .ok_or_else(|| invalid(format!("env {key}: value is not a string")))?;
            return Ok((key, v.to_string()));
        }

        let Some(from) = entry.get("valueFrom") else {
            // `{name: FOO}` with neither value nor valueFrom is the empty
            // string upstream, not an error and not an omission.
            return Ok((key, String::new()));
        };

        if let Some(field_ref) = from.get("fieldRef") {
            let path = field_ref
                .get("fieldPath")
                .and_then(|p| p.as_str())
                .ok_or_else(|| invalid(format!("env {key}: fieldRef has no fieldPath")))?;

            let resolved = match path {
                "metadata.name" => Some(pod_name.to_string()),
                "metadata.namespace" => Some(namespace.to_string()),
                "metadata.uid" => pod
                    .pointer("/metadata/uid")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                "spec.nodeName" => pod
                    .pointer("/spec/nodeName")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                "spec.serviceAccountName" => pod
                    .pointer("/spec/serviceAccountName")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                "status.podIP" => pod
                    .pointer("/status/podIP")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                "status.hostIP" => pod
                    .pointer("/status/hostIP")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                other => {
                    return Err(invalid(format!(
                        "env {key}: unsupported fieldRef path {other:?} \
                         (supported: metadata.name, metadata.namespace, metadata.uid, \
                         spec.nodeName, spec.serviceAccountName, status.podIP, status.hostIP)"
                    )));
                }
            };

            // A KNOWN path whose value is not yet populated (status.podIP
            // before the sandbox exists) resolves to empty rather than
            // failing — upstream does the same, and refusing here would
            // make a legal pod permanently unadmittable on a timing detail.
            return Ok((key, resolved.unwrap_or_default()));
        }

        // Secret / ConfigMap lookups — the source object was pre-fetched by
        // the caller into `sources`; here it's purely a keyed read + decoding.
        for (kind, kubekind) in [("secretKeyRef", "Secret"), ("configMapKeyRef", "ConfigMap")] {
            let Some(krf) = from.get(kind) else {
                continue;
            };
            let ref_name = krf
                .get("name")
                .and_then(|n| n.as_str())
                .ok_or_else(|| invalid(format!("env {key}: valueFrom.{kind}.name missing")))?;
            let ref_key = krf
                .get("key")
                .and_then(|n| n.as_str())
                .ok_or_else(|| invalid(format!("env {key}: valueFrom.{kind}.key missing")))?;
            let optional = krf
                .get("optional")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);

            let Some(obj) = sources.get(&(kubekind.to_string(), ref_name.to_string())) else {
                if optional {
                    return Ok((key, String::new()));
                }
                return Err(invalid(format!(
                    "env {key}: {kubekind} {namespace}/{ref_name} not found"
                )));
            };

            let val = if kubekind == "Secret" {
                let enc = obj
                    .pointer(&format!("/data/{ref_key}"))
                    .and_then(|v| v.as_str());
                let Some(enc) = enc else {
                    if optional {
                        return Ok((key, String::new()));
                    }
                    return Err(invalid(format!(
                        "env {key}: Secret {namespace}/{ref_name} has no key {ref_key}"
                    )));
                };
                use base64::Engine as _;
                match base64::engine::general_purpose::STANDARD.decode(enc) {
                    Ok(bytes) => String::from_utf8(bytes).map_err(|e| {
                        invalid(format!(
                            "env {key}: Secret {namespace}/{ref_name}/{ref_key} not utf-8: {e}"
                        ))
                    })?,
                    Err(e) => {
                        return Err(invalid(format!(
                            "env {key}: Secret {namespace}/{ref_name}/{ref_key} not base64: {e}"
                        )));
                    }
                }
            } else {
                let Some(s) = obj
                    .pointer(&format!("/data/{ref_key}"))
                    .and_then(|v| v.as_str())
                else {
                    if optional {
                        return Ok((key, String::new()));
                    }
                    return Err(invalid(format!(
                        "env {key}: ConfigMap {namespace}/{ref_name} has no key {ref_key}"
                    )));
                };
                s.to_string()
            };
            return Ok((key, val));
        }

        // ── valueFrom.resourceFieldRef — the DOWNWARD API for resources ────
        //
        // ★ WHY THIS HAD TO EXIST BEFORE FLUX COULD RUN AT ALL. Flux's three
        // controllers each set `GOMEMLIMIT` from `resourceFieldRef`
        // (limits.memory). Refusing it is the right call — a Go runtime told
        // the wrong memory limit misbehaves silently — but it meant every Flux
        // pod was rejected at admission, and the kubelet retried each one
        // EVERY TICK. Measured on rio 2026-09-15: 273 `invalid manifest` warns
        // in 3 minutes, engenho pinned at ~126% CPU, node readiness flapping to
        // Unknown, and a single Secret write taking 70s — all downstream of
        // three pods that could never be admitted.
        //
        // Semantics follow upstream exactly:
        //   * `containerName` omitted ⇒ THIS container (hence `container`).
        //   * `divisor` defaults to 1; the value is the resource quantity
        //     divided by it, rounded UP (upstream uses ceiling), rendered as a
        //     bare integer.
        //   * A `limits.*` reference with no limit set falls back to the
        //     NODE's allocatable in upstream. We do not have that here, so we
        //     refuse by name rather than substituting 0 — a Go runtime handed
        //     `GOMEMLIMIT=0` would thrash immediately, which is precisely the
        //     silent-misconfiguration this function exists to prevent.
        if let Some(rref) = from.get("resourceFieldRef") {
            let resource = rref
                .get("resource")
                .and_then(|r| r.as_str())
                .ok_or_else(|| invalid(format!("env {key}: resourceFieldRef has no resource")))?;

            // Which container's resources? Default is the enclosing one.
            let target = rref
                .get("containerName")
                .and_then(|c| c.as_str())
                .unwrap_or(container_name);
            let cspec = Self::find_container_spec(pod, target).ok_or_else(|| {
                invalid(format!(
                    "env {key}: resourceFieldRef names container {target}, which this pod \
                     does not declare"
                ))
            })?;

            // "limits.memory" → ("limits", "memory")
            let (bucket, field) = resource.split_once('.').ok_or_else(|| {
                invalid(format!(
                    "env {key}: resourceFieldRef resource {resource:?} is not \
                     <limits|requests>.<resource>"
                ))
            })?;
            if bucket != "limits" && bucket != "requests" {
                return Err(invalid(format!(
                    "env {key}: resourceFieldRef resource {resource:?} must start with \
                     limits. or requests."
                )));
            }

            // ★ THE UNIT IS WHAT MAKES THE DIVISOR DEFAULT CORRECT. Upstream
            // reports cpu in CORES and memory in BYTES, with `divisor`
            // defaulting to the quantity "1". Reading BOTH the resource and
            // the divisor in the same canonical unit makes that fall out:
            // "1" as MilliCores is 1000 (one core), "1" as Bytes is 1. So
            // 500m cpu / default → ceil(500/1000) = 1 core, and 1Gi memory /
            // default → 1073741824 bytes, both matching upstream without a
            // special case per resource.
            let unit = if field == "cpu" {
                crate::backend::QuantityUnit::MilliCores
            } else {
                crate::backend::QuantityUnit::Bytes
            };

            let bucket_map = cspec.pointer(&format!("/resources/{bucket}"));
            let amount = match crate::backend::ResourceBound::read(bucket_map, field, unit) {
                crate::backend::ResourceBound::Set(n) => n,
                crate::backend::ResourceBound::Unset => {
                    return Err(invalid(format!(
                        "env {key}: resourceFieldRef wants {resource} of container {target}, \
                         but it declares none — refusing rather than substituting a value the \
                         workload would act on"
                    )));
                }
                crate::backend::ResourceBound::Unparseable(s) => {
                    return Err(invalid(format!(
                        "env {key}: {resource} of container {target} is {s:?}, which is not a \
                         quantity this kubelet can parse"
                    )));
                }
            };

            let divisor_raw = rref
                .get("divisor")
                .and_then(|d| match d {
                    Value::String(s) if !s.is_empty() => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                })
                .unwrap_or_else(|| "1".to_string());
            let divisor = match crate::backend::ResourceBound::read(
                Some(&serde_json::json!({ "d": divisor_raw })),
                "d",
                unit,
            ) {
                crate::backend::ResourceBound::Set(n) if n > 0 => n,
                _ => {
                    return Err(invalid(format!(
                        "env {key}: resourceFieldRef divisor {divisor_raw:?} is not a positive \
                         quantity"
                    )));
                }
            };

            // Upstream rounds UP, so a quantity smaller than the divisor
            // reports 1 rather than 0 — a workload dividing by this must never
            // see a zero it did not ask for.
            let scaled = amount.div_euclid(divisor) + i64::from(amount.rem_euclid(divisor) != 0);
            return Ok((key, scaled.to_string()));
        }

        // Any remaining unknown source class stays unsupported, loudly.
        Err(invalid(format!(
            "env {key}: valueFrom.unknown source is not supported yet — refusing rather than \
             starting the container without it"
        )))
    }

    /// The container object named `want` within `pod`, searched across
    /// `containers` and `initContainers` — `resourceFieldRef.containerName`
    /// may legally name either.
    fn find_container_spec<'p>(pod: &'p Value, want: &str) -> Option<&'p Value> {
        for key in ["containers", "initContainers"] {
            if let Some(arr) = pod
                .pointer(&format!("/spec/{key}"))
                .and_then(|c| c.as_array())
            {
                for c in arr {
                    if c.get("name").and_then(|n| n.as_str()) == Some(want) {
                        return Some(c);
                    }
                }
            }
        }
        None
    }

    fn extract_container_specs(
        namespace: &str,
        name: &str,
        pod: &Value,
        spec_key: &str,
        optional: bool,
        sources: &BTreeMap<(String, String), Value>,
    ) -> Result<Vec<(String, ContainerSpec)>, KubeletError> {
        let containers = match pod
            .get("spec")
            .and_then(|s| s.get(spec_key))
            .and_then(|c| c.as_array())
        {
            Some(c) => c,
            None if optional => return Ok(Vec::new()),
            None => {
                return Err(KubeletError::InvalidPod {
                    pod: format!("{namespace}/{name}"),
                    reason: format!("spec.{spec_key} missing"),
                });
            }
        };
        if containers.is_empty() {
            if optional {
                return Ok(Vec::new());
            }
            return Err(KubeletError::InvalidPod {
                pod: format!("{namespace}/{name}"),
                reason: format!("spec.{spec_key} is empty"),
            });
        }
        let mut out = Vec::with_capacity(containers.len());
        for (i, c) in containers.iter().enumerate() {
            // Container logical name: spec.<key>[i].name, else a positional
            // fallback (matches the "main"/index shape so status names
            // round-trip).
            let cname = logical_container_name(i, c);
            let image = c
                .get("image")
                .and_then(|im| im.as_str())
                .ok_or_else(|| KubeletError::InvalidPod {
                    pod: format!("{namespace}/{name}"),
                    reason: format!("spec.{spec_key}[{i}].image missing"),
                })?
                .to_string();
            // Read the container's OWN imagePullPolicy. Nothing in the tree
            // read this field before, so every container inherited the
            // backend-wide `Never` and any uncached image failed as
            // "image not known".
            let pull_policy = crate::backend::PullPolicy::resolve(
                c.get("imagePullPolicy").and_then(|p| p.as_str()),
                &image,
            );
            let env = match c.get("env").and_then(|e| e.as_array()) {
                Some(arr) => {
                    let mut map = BTreeMap::new();
                    for entry in arr {
                        let (k, v) =
                            Self::resolve_env_entry(namespace, name, pod, &cname, entry, sources)?;
                        // `$(VAR)` expansion applies to a literal `value` only.
                        // A `valueFrom` result is the value of another object
                        // and upstream does NOT re-scan it — expanding there
                        // would let a ConfigMap's contents reach into the
                        // container's environment, which is a different and
                        // much larger promise than the one Kubernetes makes.
                        let v = if Self::literal_env_value(entry).is_some() {
                            crate::env_ref::expand_env_refs(&v, &map)
                        } else {
                            v
                        };
                        map.insert(k, v);
                    }
                    map
                }
                None => BTreeMap::new(),
            };
            //
            // `$(VAR)` is expanded here too, against the container's FULLY
            // resolved environment — upstream applies the same substitution to
            // argv as to env values, and a manifest that writes
            // `--webhook-addr=$(POD_IP):9443` is relying on it. Unlike env,
            // every variable is visible: argv is processed after the whole
            // environment exists, so there is no ordering rule to honour.
            let str_array = |key: &str| -> Vec<String> {
                c.get(key)
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str())
                            .map(|x| crate::env_ref::expand_env_refs(x, &env))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            };
            let entrypoint = Some(str_array("command")).filter(|c| !c.is_empty());
            let pull_secrets: Vec<&Value> = crate::pod_sandbox::pull_secret_names(pod)
                .into_iter()
                .filter_map(|n| sources.get(&("Secret".to_string(), n)))
                .collect();
            let pull_auth = crate::pod_sandbox::pull_auth_for(&image, &pull_secrets);
            let command = str_array("args");
            // Backend (podman --name) handle. App containers: <ns>_<pod>_<cname>.
            // Init containers: <ns>_<pod>_init-<cname> (the disambiguating
            // prefix — see pod_to_init_container_specs).
            let backend_name = if optional {
                format!("{namespace}_{name}_init-{cname}")
            } else {
                format!("{namespace}_{name}_{cname}")
            };
            out.push((
                cname.clone(),
                ContainerSpec {
                    name: backend_name,
                    image,
                    env,
                    entrypoint,
                    command,
                    pull_policy: Some(pull_policy),
                    // Service-name DNS aliases are computed once per pod in
                    // `start_bound_pod` and assigned onto each spec there.
                    network_aliases: Vec::new(),
                    // Volume mounts are resolved once per pod in
                    // `start_bound_pod` (after alias compute, before the start
                    // loop) and stamped onto each spec there. Empty here →
                    // a no-volume pod produces `mounts: vec![]` → identical
                    // argv to before the kubelet-volumes brick.
                    mounts: Vec::new(),
                    // ★ READ, not defaulted. Until 2026-09-06 this field did
                    // not exist and `securityContext` was never consulted, so a
                    // Pod asking for runAsNonRoot / cap-drop-ALL /
                    // readOnlyRootFilesystem got none of it and nothing said so.
                    confinement: crate::backend::Confinement::from_pod_json(
                        c.get("securityContext"),
                        &format!("{namespace}/{name}"),
                        &cname,
                    )?
                    .inheriting_pod(pod)
                    .reading_container(c),
                    // Extra /etc/hosts entries; the backend fills in
                    // host.containers.internal on Linux native when needed.
                    host_add: Vec::new(),
                    // ★ READ, not defaulted — the same class of miss as
                    // `confinement` above, and measured on 2026-09-14: nothing
                    // in the tree consulted `resources` at all, so every
                    // container engenho has ever run was unlimited, while
                    // engenho-scheduler packed nodes by `allocatable − Σ
                    // requests`. The scheduler did arithmetic about a bound the
                    // node declined to enforce.
                    resources: crate::backend::Resources::from_container_json(c),
                    // Pod-level, carried per container so a stop can honour
                    // it without looking the pod up again.
                    termination_grace: crate::backend::TerminationGrace::of_pod(pod),
                    stdio: crate::backend::ContainerStdio::from_container_json(c),
                    // ★ The identity, carried rather than fused. The four
                    // components are all in scope right here and were being
                    // thrown away into `backend_name`'s lossy join — which the
                    // note at the top of this file forbids reversing, and which
                    // is exactly what a CRI `PodSandboxMetadata` needs.
                    // ★ Read for INIT containers only. A present
                    // `restartPolicy` on an APP container is rejected — upstream
                    // forbids it, and accepting it would silently imply a
                    // semantic engenho does not implement.
                    init_kind: {
                        let raw = c.get("restartPolicy").and_then(Value::as_str);
                        if optional {
                            crate::lifecycle::InitKind::from_spec_str(raw).map_err(|e| {
                                KubeletError::InvalidPod {
                                    pod: format!("{namespace}/{name}"),
                                    reason: format!("initContainers[{cname}]: {e}"),
                                }
                            })?
                        } else {
                            if raw.is_some() {
                                return Err(KubeletError::InvalidPod {
                                    pod: format!("{namespace}/{name}"),
                                    reason: format!(
                                        "containers[{cname}]: restartPolicy is not \
                                         permitted on an app container"
                                    ),
                                });
                            }
                            crate::lifecycle::InitKind::Regular
                        }
                    },
                    pod: crate::backend::PodIdentity {
                        namespace: namespace.to_string(),
                        name: name.to_string(),
                        uid: pod
                            .pointer("/metadata/uid")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                        container_name: cname.clone(),
                        init: optional,
                    },
                    runtime_class: crate::backend::RuntimeClassRequest::of_pod(pod, c),
                    working_dir: c
                        .get("workingDir")
                        .and_then(Value::as_str)
                        .filter(|d| !d.is_empty())
                        .map(str::to_string),
                    sandbox: crate::pod_sandbox::PodSandboxSpec::of_pod(pod),
                    pull_auth,
                },
            ));
        }
        Ok(out)
    }

    /// Parse the three probes (`livenessProbe`/`readinessProbe`/
    /// `startupProbe`) of a single `spec.containers[i]` JSON object into a
    /// [`ContainerProbes`] through [`ProbeSpec::from_container`] (which
    /// resolves named ports against the container's own `ports[]` and
    /// expands an exec probe's `$(VAR)` references). The probe specs are
    /// parsed; their [`ProbeRuntime`] counters are stamped from `now` (the
    /// container's start instant).
    ///
    /// A port that does not resolve is NOT an error here: the container runs
    /// and the probe stays at its initial value, blind on every run (see
    /// [`crate::probe::UnresolvablePort`]). It is logged once, at parse, with
    /// the name it could not find.
    ///
    /// # Errors
    ///
    /// [`KubeletError::InvalidProbe`], carrying the
    /// [`ProbeParseError`](crate::probe::ProbeParseError), for a no-handler /
    /// empty-exec / grpc probe — the pod is skipped, NEVER a fake pass.
    fn parse_container_probes(
        container: &Value,
        pod_label: &str,
        now: Instant,
    ) -> Result<ContainerProbes, KubeletError> {
        let parse_one =
            |kind: ProbeKind| -> Result<Option<(ProbeSpec, ProbeRuntime)>, KubeletError> {
                let Some(spec) = ProbeSpec::from_container(kind, container).map_err(|source| {
                    KubeletError::InvalidProbe {
                        pod: pod_label.to_string(),
                        kind,
                        source,
                    }
                })?
                else {
                    return Ok(None);
                };
                if let ProbeHandler::HttpGet { port: Err(why), .. }
                | ProbeHandler::TcpSocket { port: Err(why), .. } = &spec.handler
                {
                    warn!(
                        pod = %pod_label,
                        probe = %kind,
                        reason = %why,
                        "probe port does not resolve; the probe stays at its initial value"
                    );
                }
                Ok(Some((spec, ProbeRuntime::new(now))))
            };

        Ok(ContainerProbes {
            liveness: parse_one(ProbeKind::Liveness)?,
            readiness: parse_one(ProbeKind::Readiness)?,
            startup: parse_one(ProbeKind::Startup)?,
        })
    }

    /// Look up a single `spec.containers[i]` JSON object by its logical name
    /// (`spec.containers[i].name`, with the same positional fallback
    /// `pod_to_container_specs` uses). Returns the raw `Value` so probe parsing
    /// reads from the same JSON-driven source as the rest of the kubelet.
    fn container_json<'a>(pod: &'a Value, cname: &str) -> Option<&'a Value> {
        Self::container_json_in(pod, "containers", cname)
    }

    /// Whether a pod this kubelet has a record of declares an app container
    /// the record lacks — one that has not started, or whose start failed —
    /// and so needs the start path rather than observation alone.
    ///
    /// A terminal pod never does: its containers are not started again.
    fn awaits_app_start(pod: &Value, lp: &LocalPod) -> bool {
        // A terminal pod, or one being deleted, starts no missing container:
        // it is observed as it is.
        if Self::pod_already_terminal(pod) || !crate::lifecycle::starts_fresh(PodLifecycle::of(pod))
        {
            return false;
        }
        pod.pointer("/spec/containers")
            .and_then(Value::as_array)
            .is_some_and(|containers| {
                containers
                    .iter()
                    .enumerate()
                    .any(|(i, c)| !lp.containers.contains_key(&logical_container_name(i, c)))
            })
    }

    /// Read the Pod's `spec.restartPolicy` into the typed [`RestartPolicy`].
    /// Absent → the K8s default [`RestartPolicy::Always`].
    fn pod_restart_policy(pod: &Value) -> RestartPolicy {
        RestartPolicy::from_spec_str(
            pod.get("spec")
                .and_then(|s| s.get("restartPolicy"))
                .and_then(|p| p.as_str()),
        )
    }

    /// Compute the Service-name DNS aliases a Pod earns by matching
    /// Services' selectors (M0.3 cluster-DNS brick).
    ///
    /// For each `(svc_key, svc_value)` in `services`, if the Service has a
    /// non-empty `spec.selector` AND the Pod's `metadata.labels` satisfy it
    /// (using the EXACT same predicate the [`EndpointsController`] uses —
    /// [`service_selector`] + [`matches_labels`], reused not reimplemented),
    /// the Pod earns three aliases for that Service's name:
    ///
    ///   * `<service>`
    ///   * `<service>.<namespace>`
    ///   * `<service>.<namespace>.svc.<cluster_domain>`
    ///
    /// These are the three Service-name forms aardvark-dns resolves on a
    /// user-defined network, mirroring K8s headless-Service DNS. The
    /// `namespace` is the POD's namespace (NOT hard-coded `default`); the
    /// `cluster_domain` is the cluster's DNS suffix (default
    /// [`DEFAULT_CLUSTER_DOMAIN`] = `cluster.local`).
    ///
    /// The result is sorted + deduped for determinism (multiple matching
    /// Services contribute their own three aliases; aardvark-dns accepts an
    /// alias appearing once per container). A Pod matching zero Services
    /// (no labels, or no selector matched) earns zero aliases — it still
    /// runs, just unaddressable by Service name (preserving today's
    /// behavior). A Service with an empty/absent selector contributes
    /// nothing ([`matches_labels`] returns false on an empty selector, per
    /// K8s convention).
    ///
    /// Pure: takes the already-listed Services (no store, no podman) so it
    /// is unit-testable. The store-using LIST lives in `start_bound_pod`.
    ///
    /// [`EndpointsController`]: engenho_controllers::EndpointsController
    #[must_use]
    /// `/etc/hosts` entries mapping every Service's DNS names to its
    /// **`ClusterIP`**, in podman's `"name:ip"` `--add-host` shape.
    ///
    /// ## Why this exists alongside `service_aliases_for_pod`
    ///
    /// The alias path registers a pod's OWN Service names with aardvark-dns,
    /// so a name resolves to the backing **pod IP**. That is correct only
    /// while `port == targetPort`. Measured on rio 2026-09-15: Flux's
    /// source-controller Service is `port: 80` → `targetPort: http` (9090),
    /// so a client resolving the name got `10.89.0.33` and connected to
    /// **:80**, where nothing listens — the pod answered 200 on 9090 the
    /// whole time. kustomize-controller could not fetch a single artifact.
    ///
    /// `/etc/hosts` is consulted BEFORE DNS, so mapping the same names to the
    /// `ClusterIP` puts the request back on the Service VIP, where the iptables
    /// datapath performs the port translation the Service declares. That is
    /// what makes a `port != targetPort` Service work at all.
    ///
    /// Headless Services (no `ClusterIP`, or the literal `"None"`) are
    /// deliberately SKIPPED — their contract is "resolve to the pod IPs",
    /// which is exactly what the alias path already provides. Overriding them
    /// here would break the one case the aliases get right.
    ///
    /// Resolution follows Kubernetes' search shape: a Service in the pod's own
    /// namespace is reachable by all three forms, one in another namespace
    /// only by its qualified forms.
    ///
    /// ## Start-time only — the same accepted limitation as the aliases
    ///
    /// `--add-host` is a `podman run` flag, so a Service created after a pod
    /// starts is not visible to it until the pod is recreated. The named
    /// destination is unchanged and is the real fix: the `engenho-dns`
    /// authority (`engenho-controllers/src/dns.rs` already computes exactly
    /// these `fqdn → clusterIP` records and is not yet served to pods).
    /// Everything a container needs to resolve Service names, computed in ONE
    /// place: the aardvark aliases for the Services that select this pod, and
    /// the `ClusterIP` `/etc/hosts` map for the Services it consumes.
    ///
    /// ★ Why this is a single function. The two halves used to be computed
    /// separately at each start path, and there are THREE start paths — first
    /// start, init containers, and restart-after-exit. The `ClusterIP` map was
    /// wired into two of them. Measured on rio 2026-09-15: kustomize-controller
    /// exited once while waiting on its leader lease, came back through the
    /// RESTART path with an empty `host_add`, resolved source-controller to
    /// its pod IP on :80 and got `connection refused` — while
    /// notification-controller, started through the normal path, had the map
    /// and worked. A partial guard that read as a complete one. Returning both
    /// halves together means a path that sets one cannot forget the other.
    async fn service_name_resolution(
        &self,
        value: &Value,
        namespace: &str,
    ) -> (Vec<String>, Vec<String>) {
        let own_ns = self.store.list("", "v1", "Service", Some(namespace)).await;
        let aliases =
            Self::service_aliases_for_pod(value, namespace, &own_ns, DEFAULT_CLUSTER_DOMAIN);
        // Listed across ALL namespaces: a pod resolves Services it CONSUMES,
        // which are frequently not its own, whereas the aliases are about
        // Services that SELECT this pod. Two questions, two lists.
        let all = self.store.list("", "v1", "Service", None).await;
        let hosts = Self::service_cluster_ip_hosts(namespace, &all, DEFAULT_CLUSTER_DOMAIN);
        (aliases, hosts)
    }

    fn service_cluster_ip_hosts(
        namespace: &str,
        services: &[(ResourceKey, Value)],
        cluster_domain: &str,
    ) -> Vec<String> {
        let mut hosts: Vec<String> = Vec::new();
        for (svc_key, svc_value) in services {
            let Some(cluster_ip) = svc_value
                .get("spec")
                .and_then(|s| s.get("clusterIP"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            // "None" is how a headless Service spells "I have no VIP".
            if cluster_ip.is_empty() || cluster_ip == "None" {
                continue;
            }
            let Some(svc_name) = svc_value
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            let svc_ns = svc_key.namespace.as_deref().unwrap_or("default");

            // Qualified forms are reachable from any namespace.
            hosts.push([svc_name, ".", svc_ns, ":", cluster_ip].concat());
            hosts.push(
                [
                    svc_name,
                    ".",
                    svc_ns,
                    ".svc.",
                    cluster_domain,
                    ":",
                    cluster_ip,
                ]
                .concat(),
            );
            // The bare name resolves only within the Service's own namespace.
            if svc_ns == namespace {
                hosts.push([svc_name, ":", cluster_ip].concat());
            }
        }
        hosts.sort();
        hosts.dedup();
        hosts
    }

    fn service_aliases_for_pod(
        pod: &Value,
        namespace: &str,
        services: &[(ResourceKey, Value)],
        cluster_domain: &str,
    ) -> Vec<String> {
        let mut aliases: Vec<String> = Vec::new();
        for (_svc_key, svc_value) in services {
            // Same selector semantics as EndpointsController::tick: a
            // present selector that the pod's labels satisfy. An empty /
            // absent selector → matches_labels false → no alias (correct
            // K8s behavior — empty selector matches nothing here).
            let Some(selector) = service_selector(svc_value) else {
                continue;
            };
            if !matches_labels(pod, selector) {
                continue;
            }
            let Some(svc_name) = svc_value
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(|n| n.as_str())
            else {
                continue;
            };
            aliases.push(svc_name.to_string());
            aliases.push(format!("{svc_name}.{namespace}"));
            aliases.push(format!("{svc_name}.{namespace}.svc.{cluster_domain}"));
        }
        aliases.sort();
        aliases.dedup();
        aliases
    }

    /// `true` iff the Pod has already reached a terminal phase
    /// (`Succeeded` or `Failed`). A terminal Pod is never (re)started in
    /// the start phase, and a terminal Pod we've forgotten locally (after
    /// a process restart) is not blindly restarted. Per item-9 scope
    /// (restartPolicy:Never), terminal Pods stay terminal.
    fn pod_already_terminal(pod: &Value) -> bool {
        use engenho_types::curated_enums::PodPhase;
        matches!(
            Self::published_phase(pod),
            Some(PodPhase::Succeeded | PodPhase::Failed)
        )
    }

    /// The phase the pod's stored status shows, read by the one typed
    /// reader. A phase outside the closed set, or none, is `None`.
    fn published_phase(pod: &Value) -> Option<engenho_types::curated_enums::PodPhase> {
        use serde::Deserialize;
        pod.pointer("/status/phase")
            .and_then(|p| engenho_types::curated_enums::PodPhase::deserialize(p).ok())
    }

    /// Read `status.<field>` (`containerStatuses` / `initContainerStatuses`)
    /// back into what each entry says ran — the only witness a kubelet with
    /// no local record of the pod has left. An entry without a name is
    /// skipped: it describes nothing this kubelet can match.
    fn stored_containers(pod: &Value, field: &str) -> Vec<StoredContainer> {
        pod.get("status")
            .and_then(|s| s.get(field))
            .and_then(Value::as_array)
            .map(|entries| entries.iter().filter_map(Self::stored_container).collect())
            .unwrap_or_default()
    }

    /// One `containerStatuses[]` entry → [`StoredContainer`]. `terminated` is
    /// an observed end; `running`, or an id with no termination (a container
    /// held between restarts), is a run nobody has seen end; anything else
    /// never started.
    fn stored_container(entry: &Value) -> Option<StoredContainer> {
        let name = entry.get("name")?.as_str()?.to_string();
        let run = StoredRun {
            container_id: entry
                .get("containerID")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
                .map(str::to_string),
            restart_count: entry
                .get("restartCount")
                .and_then(Value::as_u64)
                .map_or(0, |n| u32::try_from(n).unwrap_or(u32::MAX)),
        };
        let state = entry.get("state");
        if let Some(t) = state.and_then(|s| s.get("terminated")) {
            let exit = Termination::from_wire(
                t.get("exitCode").and_then(Value::as_i64),
                t.get("reason").and_then(Value::as_str),
            );
            return Some(StoredContainer::Ended { name, run, exit });
        }
        if state.and_then(|s| s.get("running")).is_some() || run.container_id.is_some() {
            return Some(StoredContainer::Up { name, run });
        }
        Some(StoredContainer::NotStarted { name })
    }

    /// Decide what a bound pod with NO local record is, before the start path
    /// treats it as new.
    ///
    /// ── ★ NO RECORD IS NOT "NEVER STARTED" ────────────────────────────────
    /// After a kubelet restart every pod arrives here. On a runtime that
    /// cannot hand back what the previous process started, a pod whose
    /// stored status shows a container up is an exit nobody observed: under
    /// `Never` it is published `Failed` here and not run a second time in
    /// place. Under a restarting policy it goes on to the start path, which
    /// counts the restart ([`StartedAs`]). A runtime that adopts running
    /// containers goes straight to the start path, which adopts them.
    ///
    /// Before either, every run the stored status names is torn down
    /// ([`Self::reap_lost_runs`]): a runtime that cannot hand a container
    /// back may still be RUNNING it, and neither a `Failed` status nor a
    /// fresh start may go out beside it.
    async fn readopt(
        &self,
        key: &ResourceKey,
        value: &Value,
        report: &mut ReconcileReport,
    ) -> Result<Readopted, ControllerError> {
        let class = value
            .pointer("/spec/runtimeClassName")
            .and_then(Value::as_str);
        if self.backend.readoption_of(class) != crate::backend::Readoption::Cannot {
            return Ok(Readopted::Start);
        }
        if let Err(unreaped) = self.reap_lost_runs(key, value).await {
            warn!(pod = %key.label(), %unreaped, "lost run not torn down");
            report.objects_skipped += 1;
            return Ok(Readopted::Held);
        }
        let stored = Self::stored_containers(value, "containerStatuses");
        match crate::lifecycle::reconcile_lost_pod(Self::pod_restart_policy(value), &stored) {
            LostPod::Failed(statuses) => {
                self.fail_lost_pod(key, value, &stored, &statuses, report)
                    .await?;
                Ok(Readopted::Settled)
            }
            LostPod::Restart => {
                info!(
                    pod = %key.label(),
                    backend = self.backend.name(),
                    "no record of a pod the runtime cannot re-adopt; restarting it, restarts counted"
                );
                Ok(Readopted::Start)
            }
            LostPod::NothingLost => Ok(Readopted::Start),
        }
    }

    /// Stop THEN remove every container the pod's stored status names — app
    /// containers first, then init containers (sidecars outlive the app, as
    /// upstream orders termination) — on a runtime that cannot re-adopt them.
    ///
    /// The runtime is ASKED first, so "already gone" is an answer rather than
    /// a guess read out of an error string: `Ok(None)` is done; a container
    /// it still has is torn down (a running one gets a `Killing` event); a
    /// poll or a teardown that fails is [`Unreaped`], and the caller holds
    /// the pod. A run published with no container id cannot be asked about
    /// and is passed over.
    ///
    /// Tier: this reaches what the RUNTIME can see. The native backend's
    /// table starts empty in a new process, so a native workload that
    /// outlived the old one is invisible here — only launchd killing the
    /// job's process group stops it (plan edge 12, `pending-native-orphan`).
    async fn reap_lost_runs(&self, key: &ResourceKey, value: &Value) -> Result<(), Unreaped> {
        for field in ["containerStatuses", "initContainerStatuses"] {
            for lost in Self::stored_containers(value, field) {
                let Some(id) = lost.run().and_then(|r| r.container_id.as_deref()) else {
                    continue;
                };
                let unreaped = |cause| Unreaped {
                    container: lost.name().to_string(),
                    container_id: id.to_string(),
                    cause,
                };
                let still_running = match self.backend.status(id).await {
                    Ok(None) => continue,
                    Ok(Some(held)) => held.is_running(),
                    Err(cause) => return Err(unreaped(cause)),
                };
                if still_running {
                    let why = KilledLostRun {
                        container: lost.name(),
                    };
                    info!(pod = %key.label(), container_id = id, %why, "reaping lost run");
                    self.emit(
                        key,
                        engenho_controllers::event_recorder::Reason::Killing,
                        why.to_string(),
                    )
                    .await;
                }
                self.cleanup_container(id).await.map_err(unreaped)?;
            }
        }
        Ok(())
    }

    /// Publish a lost `restartPolicy: Never` pod `Failed` (see
    /// [`LostPod::Failed`]) without starting anything. The pod keeps its last
    /// address, and a pod with init containers keeps them as published — they
    /// had completed, or its app containers could not have run.
    async fn fail_lost_pod(
        &self,
        key: &ResourceKey,
        value: &Value,
        stored: &[StoredContainer],
        statuses: &[ContainerStatusOut],
        report: &mut ReconcileReport,
    ) -> Result<(), ControllerError> {
        use engenho_types::curated_enums::PodPhase;
        let pod_ip = value.pointer("/status/podIP").and_then(Value::as_str);
        let has_init = value
            .pointer("/spec/initContainers")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());
        let desired = if has_init {
            let init_statuses: Vec<ContainerStatusOut> =
                Self::stored_containers(value, "initContainerStatuses")
                    .iter()
                    .map(StoredContainer::lost_status)
                    .collect();
            Self::build_pod_status_with_init(
                value,
                PodPhase::Failed,
                &init_statuses,
                statuses,
                pod_ip,
                /* initialized */ true,
                /* has_init */ true,
            )
        } else {
            Self::build_pod_status(value, PodPhase::Failed, statuses, pod_ip)
        };
        for lost in stored
            .iter()
            .filter(|c| matches!(c, StoredContainer::Up { .. }))
        {
            let why = LostUnderNever {
                container: lost.name(),
            };
            warn!(pod = %key.label(), %why, "lost pod published Failed");
            self.emit(
                key,
                engenho_controllers::event_recorder::Reason::Failed,
                why.to_string(),
            )
            .await;
        }
        self.write_pod_status(key, value, &desired, report).await
    }

    fn pod_is_bound_to(pod_value: &Value, node_name: &str) -> bool {
        pod_value
            .get("spec")
            .and_then(|s| s.get("nodeName"))
            .and_then(|n| n.as_str())
            .is_some_and(|n| n == node_name)
    }

    /// Build the desired Pod `status` from the typed
    /// `(PodPhase, Vec<ContainerStatusOut>)` fold output + the pod's IP.
    ///
    /// The pod-level conditions are the standard K8s pair:
    ///   * `ContainersReady = phase==Running AND all containerStatuses[].ready`
    ///     — the readiness AND across containers. With the probe brick,
    ///     `containerStatuses[].ready` sources from the readiness-probe verdict
    ///     (or `is_running` when there is no readiness probe — behavior-
    ///     preserving).
    ///   * `Ready = ContainersReady AND all readinessGates`. No readinessGates
    ///     today ⇒ `Ready == ContainersReady` whenever Running. Both are
    ///     `False` while the phase is not `Running`.
    ///
    /// Emitting BOTH conditions (deterministically ordered: `ContainersReady`
    /// then `Ready`) on EVERY write keeps the Running↔Running steady state
    /// byte-identical → `write_status_cas` yields `NoChange` → no watch storm.
    /// A probe that legitimately flips ready True→False→True produces a changed
    /// status (the signal kubectl shows); steady-passing produces `NoChange`.
    ///
    /// `pod_ip` is retained for a terminated Pod too (K8s keeps the last IP),
    /// which ALSO keeps the field set stable across Running→terminal so the
    /// idempotent-skip in [`write_status_cas`] yields `NoChange` at steady
    /// state (no hot loop, no watch storm).
    ///
    /// NO-INIT path: this 3-arg form is the behavior-preserving entry for a pod
    /// with zero init containers — it delegates to
    /// [`Self::build_pod_status_with_init`] with `has_init = false`, which emits
    /// NO `Initialized` condition + NO `initContainerStatuses`, so the rendered
    /// status is byte-identical to before the init-container brick. The init
    /// path uses the with-init form directly.
    fn build_pod_status(
        live: &Value,
        phase: engenho_types::curated_enums::PodPhase,
        statuses: &[ContainerStatusOut],
        pod_ip: Option<&str>,
    ) -> Value {
        Self::build_pod_status_with_init(live, phase, &[], statuses, pod_ip, true, false)
    }

    /// Build the desired Pod `status`, optionally carrying init-container state.
    ///
    /// When `has_init == false` the output is byte-identical to the pre-init
    /// render (no `Initialized` condition, no `initContainerStatuses`) — the
    /// no-init behavior-preserving guarantee. When `has_init == true` the
    /// `Initialized` condition (`True`/`False` from `initialized`) is APPENDED
    /// as the THIRD condition (after `ContainersReady`, `Ready`) and an
    /// `initContainerStatuses` array (rendered like `containerStatuses`) is
    /// added. Appending (not prepending) `Initialized` keeps the existing
    /// `conditions[0] = ContainersReady` / `conditions[1] = Ready` indices
    /// stable.
    ///
    /// `ContainersReady`/`Ready` fold over the APP `statuses` exactly as before
    /// — while init runs (phase Pending) both are `False`; once init completes
    /// and the app containers are up they become `True`. Init containers do NOT
    /// contribute to `ContainersReady` (K8s excludes them).
    fn build_pod_status_with_init(
        live: &Value,
        phase: engenho_types::curated_enums::PodPhase,
        init_statuses: &[ContainerStatusOut],
        statuses: &[ContainerStatusOut],
        pod_ip: Option<&str>,
        initialized: bool,
        has_init: bool,
    ) -> Value {
        use engenho_types::curated_enums::PodPhase;
        let phase = crate::lifecycle::phase_to_publish(Self::published_phase(live), phase);
        let phase_str = match phase {
            PodPhase::Pending => "Pending",
            PodPhase::Running => "Running",
            PodPhase::Succeeded => "Succeeded",
            PodPhase::Failed => "Failed",
            PodPhase::Unknown => "Unknown",
        };
        // ContainersReady = phase Running AND all (app) containers ready. A
        // non-running phase (Pending / terminal) is never ready. Init
        // containers are excluded (K8s does not count them toward readiness).
        let containers_ready =
            matches!(phase, PodPhase::Running) && statuses.iter().all(|c| c.ready);
        // Ready = ContainersReady AND all readinessGates (none today ⇒ mirrors
        // ContainersReady).
        let ready = containers_ready;
        let status_str = |b: bool| if b { "True" } else { "False" };
        let container_statuses: Vec<Value> =
            statuses.iter().map(ContainerStatusOut::to_wire).collect();
        // ── ★ CONDITIONS ARE MERGED BY TYPE, NOT REPLACED ────────────────
        // This array is shipped through an RFC 7396 JSON Merge Patch, whose
        // defined semantics are "arrays replace whole". So rendering a fresh
        // 2-3 element array DELETED every condition the kubelet does not
        // author — and engenho's scheduler writes exactly one:
        // `PodScheduled=False/Unschedulable`. The first kubelet status write
        // silently removed it, turning "this pod could not be placed, here is
        // why" into no condition at all.
        //
        // The fix is read-modify-write HERE rather than strategic-merge in the
        // store, for a reason that is not stylistic: `write_status_cas`
        // compares the rendered `desired` against the stored `live` for exact
        // whole-JSON equality to decide `NoChange`. Under a store-side merge
        // the STORE would decide the merged array, `desired` would never equal
        // `live`, `NoChange` would never fire, and the kubelet would write on
        // every tick — waking every Pod-subscribed controller forever. Computed
        // FROM `live`, equality holds by construction.
        //
        // Upstream's own list, `kubetypes.PodConditionsByKubelet`
        // (KUBELET_OWNED_CONDITIONS).
        // (a) Everything we do NOT own, in its existing order — readiness
        // gates, DisruptionTarget, anything a future controller adds.
        let mut conditions: Vec<Value> = live
            .pointer("/status/conditions")
            .and_then(Value::as_array)
            .map(|cs| {
                cs.iter()
                    .filter(|c| {
                        !c.get("type")
                            .and_then(Value::as_str)
                            .is_some_and(|t| KUBELET_OWNED_CONDITIONS.contains(&t))
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        // (b) Ours, in a fixed order so the render is stable across writes
        // (stable render ⇒ NoChange at steady state ⇒ no watch storm).
        conditions.push(json!({
            "type": "ContainersReady",
            "status": status_str(containers_ready),
        }));
        conditions.push(json!({
            "type": "Ready",
            "status": status_str(ready),
        }));
        // Initialized ONLY for a pod with init containers. A no-init pod omits
        // it entirely (byte-identical pre-init render).
        if has_init {
            conditions.push(json!({
                "type": "Initialized",
                "status": status_str(initialized),
            }));
        }
        // ★ PodScheduled=True, ALWAYS. The kubelet only reconciles pods whose
        // `spec.nodeName` is this node, so by the time this renders, being
        // scheduled is a tautology — which is exactly upstream's reasoning for
        // the kubelet owning this condition. Before this, `PodScheduled=True`
        // appeared NOWHERE in engenho: the scheduler writes the condition only
        // on the failure path, so a successfully-placed pod simply never had
        // one. Asserting it here is also what TRANSITIONS a stale
        // `False/Unschedulable` rather than deleting it.
        conditions.push(json!({
            "type": "PodScheduled",
            "status": "True",
        }));
        let mut status = json!({
            "phase": phase_str,
            "conditions": conditions,
            "containerStatuses": container_statuses,
        });
        // initContainerStatuses ONLY for an init-bearing pod.
        if has_init {
            let init_container_statuses: Vec<Value> = init_statuses
                .iter()
                .map(ContainerStatusOut::to_wire)
                .collect();
            status["initContainerStatuses"] = Value::Array(init_container_statuses);
        }
        if let Some(ip) = pod_ip {
            status["podIP"] = Value::String(ip.to_string());
            // `podIPs` is the plural upstream added for dual-stack and it is
            // what modern clients read; `podIP` is retained as the first entry.
            // Derived from the same value so `podIP == podIPs[0]` holds by
            // construction rather than by two writers agreeing.
            status["podIPs"] = json!([{ "ip": ip }]);
        }
        // ★ `startTime` is LATCHED, never minted per render. It records when
        // the kubelet first accepted the pod; re-stamping it every tick would
        // make "how long has this been running" always read zero — the same
        // defect as the Node condition's lastTransitionTime. It also breaks
        // `NoChange`: a value that differs on every render writes on every
        // tick.
        let start_time = live
            .pointer("/status/startTime")
            .and_then(Value::as_str)
            .map_or_else(engenho_types::time::now_rfc3339_utc, str::to_string);
        status["startTime"] = Value::String(start_time);
        status
    }

    /// Set or resolve the [`PROBE_BLIND_CONDITION`] on a rendered `status`.
    ///
    /// Called only on the render path that ran the probes this tick, AFTER
    /// the builder copied `live`'s conditions into `status`:
    ///
    ///   * `Some` → `ProbeBlind=True` with the cause as `reason` and a
    ///     [`BlindNotice`] as `message` — neither carries a count, so the
    ///     condition is byte-identical on every tick the cause holds and the
    ///     status write stays `NoChange`.
    ///   * `None` and the pod carries the condition → `ProbeBlind=False`. It
    ///     resolves rather than vanishing, so `kubectl describe` shows the
    ///     blindness cleared instead of silently forgetting it happened.
    ///   * `None` and no condition → nothing: a pod that never went blind
    ///     renders exactly as before.
    ///
    /// A new condition is inserted where the NEXT render will put it: the
    /// builder keeps every condition it does not own ahead of its own, in
    /// live order. Appending instead would reorder the array on the next
    /// tick, and a status that differs on every tick writes on every tick.
    fn render_probe_blind_condition(status: &mut Value, blind: Option<&ProbeBlindCondition>) {
        let Some(conditions) = status.get_mut("conditions").and_then(Value::as_array_mut) else {
            return;
        };
        let is_type = |c: &Value, ty: &str| c.get("type").and_then(Value::as_str) == Some(ty);
        let existing = conditions
            .iter()
            .position(|c| is_type(c, PROBE_BLIND_CONDITION));
        let rendered = match (blind, existing) {
            (Some(b), _) => json!({
                "type": PROBE_BLIND_CONDITION,
                "status": "True",
                "reason": b.cause.reason(),
                "message": BlindNotice {
                    container: &b.container,
                    kind: b.kind,
                    cause: b.cause,
                }
                .to_string(),
            }),
            (None, Some(_)) => json!({
                "type": PROBE_BLIND_CONDITION,
                "status": "False",
            }),
            (None, None) => return,
        };
        if let Some(i) = existing {
            conditions[i] = rendered;
        } else {
            let at = conditions
                .iter()
                .position(|c| {
                    KUBELET_OWNED_CONDITIONS
                        .iter()
                        .any(|owned| is_type(c, owned))
                })
                .unwrap_or(conditions.len());
            conditions.insert(at, rendered);
        }
    }
}

#[async_trait]
impl Controller for Kubelet {
    fn name(&self) -> &'static str {
        KUBELET_COMPONENT
    }

    async fn tick(&self) -> Result<ReconcileOutcome, ControllerError> {
        // ── NODE LEASE. Renewed FIRST, before any pod work, and this
        // ordering is the point: the lease says "this kubelet is alive",
        // and a kubelet that renews only after a slow reconcile reports
        // itself unhealthy precisely when it is busiest. Upstream renews on
        // its own cadence for the same reason.
        //
        // Renewal failure is logged, never fatal — a kubelet that stops
        // managing containers because it could not write a heartbeat has
        // turned an observability problem into an outage.
        self.renew_node_lease().await;
        // Read that heartbeat back and turn it into the Node's Ready
        // condition. Deliberately AFTER the renew and on EVERY tick, not on
        // the renew's 10s cadence: the interesting case is the one where the
        // renew above FAILED, and a consumer that only runs when the producer
        // succeeded can never observe that.
        self.publish_node_readiness().await;

        let pods = self.store.list("", "v1", "Pod", None).await;
        let mut report = ReconcileReport::default();

        // Bound set = Pods whose spec.nodeName == this node, keyed by the
        // typed ResourceKey (the unambiguous identity).
        let bound: BTreeMap<ResourceKey, Value> = pods
            .into_iter()
            .filter(|(_, p)| Self::pod_is_bound_to(p, &self.node_name))
            .collect();
        report.objects_examined = bound.len();

        // A pod no longer bound here takes its start penalties and its
        // volume-pending streak with it — the one place they are dropped, and
        // it covers a pod that never started (no local record, so the cleanup
        // below never visits it) as well as one that did.
        {
            let live: BTreeSet<String> = bound.iter().map(|(k, v)| pod_instance(k, v)).collect();
            self.start_ledger
                .lock()
                .await
                .retain_pods(|pod| live.contains(pod));
            self.volume_pending
                .lock()
                .await
                .retain_pods(|pod| live.contains(pod));
        }

        // ── (A) Delete-cleanup: local entries no longer in the bound set ──
        // The soonest this tick asks to be re-run. Declared before the
        // cleanup, which can ask too: a container whose stop is in flight is
        // come back to soon, not on the next coarse sweep.
        let mut soonest_requeue: Option<Duration> = None;
        self.cleanup_orphans(&bound, &mut report, &mut soonest_requeue)
            .await;
        if !bound.is_empty() {
            let claimants: BTreeSet<String> = bound
                .values()
                .filter(|p| {
                    !Self::pod_already_terminal(p)
                        && crate::lifecycle::starts_fresh(PodLifecycle::of(p))
                })
                .filter_map(|p| p.pointer("/metadata/uid").and_then(Value::as_str))
                .map(str::to_owned)
                .collect();
            if let Err(e) = self.backend.release_unclaimed(&claimants).await {
                warn!(error = %e, "adopted containers no pod claims were not released");
            }
        }

        // ── CLOSURE ROOTS. Level-triggered from the pods bound here, so a
        // daemon restart neither loses a root nor leaks one.
        self.sync_closure_roots(&bound).await;

        // ── PROJECTED-TOKEN REFRESH. After cleanup so a pod on its way out
        // is not re-minted, and before the start/status work so a long-lived
        // pod's credential is renewed on the same tick that keeps it running.
        // Its own cadence gate, like the lease above; failures are logged
        // there and never reach this outcome.
        let sa = self.refresh_service_account_projections(&bound).await;
        if sa.refreshed > 0 || sa.failed > 0 {
            debug!(
                examined = sa.examined,
                refreshed = sa.refreshed,
                failed = sa.failed,
                "kubelet refreshed projected ServiceAccount tokens"
            );
        }

        // ── (B)+(C) Start + running-status reconciliation over bound set ──
        // `soonest_requeue` accumulates the soonest thing this tick found
        // coming due: a probe's next period, the end of a start or
        // crash-loop hold, a volume or init retry, an orphan's stop still
        // inside its grace period. The tick returns it as
        // `Requeue(soonest)`, and the WatchDriver's one requeue slot
        // re-ticks the kubelet then, so probes run on their own clock rather
        // than only on Pod-watch events or the coarse fallback. The kubelet
        // arms no timer of its own. None = nothing due = `Done`: a node with
        // no probes wakes on events and the fallback alone.
        //
        // ── ★ ONE POD'S FAILURE COSTS ONLY THAT POD ──────────────────────
        // This was a hand loop whose every step ended in `?`, so one pod's
        // error left the whole tick: every pod after it in key order was
        // neither started nor observed, on that tick and every tick after,
        // for as long as the one pod kept failing. The sweep settles each
        // pod's result by the error's SCOPE: an Item error is that pod's
        // failure (logged, retried on its own curve, or announced on it as
        // an Event) and the sweep moves on; only a store error, which the
        // next pod's write would meet too, still ends the tick.
        //
        // The tick's report and requeue are shared across pods through a
        // lock held for one pod's pass. Pods are reconciled one at a time
        // (`Sweep::run` awaits each before the next), so it is never
        // contended; it exists because each pod's future must own its
        // borrows.
        let pods: Vec<(ResourceKey, Value)> = bound.into_iter().collect();
        let tally = Mutex::new(TickTally {
            report,
            soonest_requeue,
        });
        let swept = self
            .sweep
            .run(&pods, |key, value| {
                let tally = &tally;
                async move {
                    let mut tally = tally.lock().await;
                    let TickTally {
                        report,
                        soonest_requeue,
                    } = &mut *tally;
                    ObjectOutcome::settle(
                        self.reconcile_pod(key, value, report, soonest_requeue)
                            .await,
                    )
                }
            })
            .await?;
        let TickTally {
            report,
            mut soonest_requeue,
        } = tally.into_inner();
        // A pod whose failure was Transient is owed a retry on its own
        // curve; fold it into the one requeue the tick asks for, so an
        // isolated failure is come back to as soon as the curve says rather
        // than on the coarse fallback.
        if let Some(after) = swept.retry_after() {
            Self::accumulate_requeue(&mut soonest_requeue, after);
        }

        if report.objects_changed > 0 {
            info!(
                node = %self.node_name,
                changed = report.objects_changed,
                examined = report.objects_examined,
                "kubelet tick"
            );
        }
        // Return `Requeue(soonest due)`, clamped to the 1 s floor, and the
        // WatchDriver's one requeue slot re-ticks the kubelet then, so probes
        // run on `periodSeconds`. The kubelet schedules nothing itself: the
        // driver clears its slot when any tick starts and re-arms it from
        // that tick's outcome, so there is one pending re-tick per driver,
        // never a chain. Nothing due (no probe, no hold, no retry) → `Done`,
        // and the next Pod-watch event or the fallback wakes it. Pinned by
        // m0_6_kubelet_probes: `a_probe_due_sooner_than_the_floor_requeues_at_the_floor`
        // and `the_requeue_is_the_soonest_probe_due_across_pods`.
        let result = match soonest_requeue {
            Some(after) => ReconcileResult::Requeue(after.max(MIN_PROBE_REQUEUE)),
            None => ReconcileResult::Done,
        };
        let mut outcome = ReconcileOutcome::new(report, result);
        // The per-pod tally, beside the per-write counts: it is the one
        // that can say a pod FAILED while the rest were reconciled.
        outcome.sweep = Some(swept);
        Ok(outcome)
    }
}

/// What the per-pod pass accumulates across one tick: the legacy per-write
/// counts and the soonest wake any pod asked for. See the sweep in
/// [`Kubelet::tick`](Controller::tick).
struct TickTally {
    report: ReconcileReport,
    soonest_requeue: Option<Duration>,
}

/// How the sweep counts one pod's pass, read off what the pass counted.
///
/// A pass that counted a landed write is `Changed`; one that only held
/// something back (a start on its curve, a volume not resolved, an invalid
/// manifest) is `Skipped`; one that did neither is `Unchanged`.
///
/// Tier-honest: `landed` is derived from the legacy `objects_changed`
/// counter, whose every kubelet increment follows a store answer
/// (`write_status_cas(..).changed()`) or a runtime `Ok`. That the counter
/// is bumped ONLY there is CI-caught (T1.8's `NOT_YET_MIGRATED` ceiling),
/// not a type; when those sites move to `Effect`, this reads the `Effect`.
fn pod_outcome(landed: bool, held: bool) -> ObjectOutcome {
    if landed {
        ObjectOutcome::from(Effect::answered(true))
    } else if held {
        ObjectOutcome::SKIPPED
    } else {
        ObjectOutcome::Unchanged
    }
}

impl Kubelet {
    /// One bound pod's start/observe pass, as the tick's sweep runs it.
    ///
    /// Errors are written with ordinary `?` and leave only this pod: the
    /// sweep settles them by scope ([`ObjectOutcome::settle`]), so a pod
    /// cannot end the tick for the pods after it unless the store itself
    /// failed. The outcome is read off what the pass counted
    /// ([`pod_outcome`]).
    async fn reconcile_pod(
        &self,
        key: &ResourceKey,
        value: &Value,
        report: &mut ReconcileReport,
        soonest_requeue: &mut Option<Duration>,
    ) -> Result<ObjectOutcome, ControllerError> {
        let (changed, skipped) = (report.objects_changed, report.objects_skipped);
        self.drive_pod(key, value, report, soonest_requeue).await?;
        Ok(pod_outcome(
            report.objects_changed > changed,
            report.objects_skipped > skipped,
        ))
    }

    /// (B) start or (C) observe one bound pod, by whether this kubelet
    /// holds a record of it.
    async fn drive_pod(
        &self,
        key: &ResourceKey,
        value: &Value,
        report: &mut ReconcileReport,
        soonest_requeue: &mut Option<Duration>,
    ) -> Result<(), ControllerError> {
        // Membership decides start (B) vs poll (C); compute it under a
        // short lock to avoid holding it across the backend await.
        let local_entry = self.local.lock().await.get(key).cloned();

        if local_entry.as_ref().is_some_and(|lp| !lp.belongs_to(value)) {
            debug!(pod = %key.label(), "a deleted pod under this name is still stopping; the new pod waits");
            report.objects_skipped += 1;
            Self::accumulate_requeue(soonest_requeue, MIN_PROBE_REQUEUE);
            return Ok(());
        }

        match local_entry {
            None => {
                // (B) Not started locally. Skip if already terminal
                // (don't restart a Succeeded/Failed pod we've
                // forgotten — restartPolicy:Never, item-9 scope).
                if Self::pod_already_terminal(value) {
                    return Ok(());
                }
                // ── ★ NO RECORD IS NOT "NEVER STARTED" — see `readopt`.
                match self.readopt(key, value, report).await? {
                    Readopted::Start => {}
                    Readopted::Settled | Readopted::Held => return Ok(()),
                }
                // A pod being deleted starts nothing (upstream's first check,
                // before the policy is read).
                if !crate::lifecycle::starts_fresh(PodLifecycle::of(value)) {
                    debug!(pod = %key.label(), "pod is being deleted; not starting it");
                    return Ok(());
                }
                // ── ★ FETCH BEFORE SPAWN; A CLOSURE THAT CANNOT EXIST IS TERMINAL
                if let Some((path, detail)) = self.ensure_pod_closures(key, value).await {
                    return self
                        .fail_image_unavailable(key, value, &path, &detail, report)
                        .await;
                }
                if let Some(why) = self.check_pod_closures(key, value).await {
                    return self
                        .fail_pod_image(key, value, CLOSURE_UNTRUSTED, why, report)
                        .await;
                }
                self.start_bound_pod(key, value, report, soonest_requeue)
                    .await
            }
            Some(lp) if Self::awaits_app_start(value, &lp) => {
                // ── ★ START THE MISSING, THEN OBSERVE ─────────────────────
                // A pod with a record used to be observed only, and
                // observing never starts anything: a container whose first
                // start failed after a sibling had started was rendered
                // Waiting forever and never retried. The start path starts
                // only what the record lacks, each attempt through that
                // container's start curve, then observes the whole pod the
                // same as below.
                self.start_bound_pod(key, value, report, soonest_requeue)
                    .await
            }
            Some(lp) => {
                // (C) Every declared container started → poll + reconcile
                // running status.
                self.reconcile_running(key, value, &lp, report, soonest_requeue)
                    .await
            }
        }
    }

    /// The GC root a pod's container is filed under.
    fn closure_root(
        key: &ResourceKey,
        value: &Value,
        container: &str,
    ) -> crate::closure_store::RootName {
        let identity = value
            .pointer("/metadata/uid")
            .and_then(Value::as_str)
            .filter(|u| !u.is_empty())
            .map_or_else(|| key.label(), String::from);
        crate::closure_store::RootName::new(&identity, container)
    }

    /// Reconcile the node's closure roots with the pods bound here: release
    /// every root no non-terminal pod names, and root every named closure
    /// that is present but not yet rooted (a pod a previous daemon started).
    /// A missing closure is left to the pod's own start path, which fetches.
    async fn sync_closure_roots(&self, bound: &BTreeMap<ResourceKey, Value>) {
        let mut desired: BTreeMap<crate::closure_store::RootName, std::path::PathBuf> =
            BTreeMap::new();
        for (key, value) in bound {
            if Self::pod_already_terminal(value) {
                continue;
            }
            for (cname, path) in crate::closure_store::pod_closures(value) {
                desired.insert(Self::closure_root(key, value, &cname), path);
            }
        }
        let held = match self.closures.roots() {
            Ok(held) => held,
            Err(e) => {
                warn!(store = self.closures.name(), error = %e, "cannot list closure roots");
                return;
            }
        };
        for root in held.keys().filter(|r| !desired.contains_key(*r)) {
            match self.closures.release(root) {
                Ok(()) => info!(
                    root = root.as_str(),
                    "released closure root: no pod here names it"
                ),
                Err(e) => warn!(root = root.as_str(), error = %e, "cannot release closure root"),
            }
        }
        for (root, path) in &desired {
            if held.get(root) == Some(path) || !self.closures.is_present(path) {
                continue;
            }
            match self.closures.ensure(root, path).await {
                crate::closure_store::ClosureState::PresentUnrooted { detail } => {
                    warn!(root = root.as_str(), closure = %path.display(), %detail,
                          "closure in use but NOT rooted; garbage collection could remove it");
                }
                state => debug!(root = root.as_str(), ?state, "closure root reconciled"),
            }
        }
    }

    /// Fetch (when missing) and root every closure `value` names before its
    /// first start. `Some((path, why))` for the first that cannot exist.
    async fn ensure_pod_closures(
        &self,
        key: &ResourceKey,
        value: &Value,
    ) -> Option<(std::path::PathBuf, String)> {
        for (cname, path) in crate::closure_store::pod_closures(value) {
            let root = Self::closure_root(key, value, &cname);
            match self.closures.ensure(&root, &path).await {
                crate::closure_store::ClosureState::Unavailable { path, detail } => {
                    return Some((path, detail));
                }
                crate::closure_store::ClosureState::PresentUnrooted { detail } => warn!(
                    pod = %key.label(), closure = %path.display(), %detail,
                    "starting with a closure that could not be rooted"
                ),
                crate::closure_store::ClosureState::Rooted
                | crate::closure_store::ClosureState::Unmanaged => {}
            }
        }
        None
    }

    /// Ask whether each closure `value` names may run. Warnings become events;
    /// `Some(why)` is the first refusal.
    async fn check_pod_closures(&self, key: &ResourceKey, value: &Value) -> Option<String> {
        let trust = self.closure_trust.as_ref()?;
        let closures: BTreeSet<std::path::PathBuf> = crate::closure_store::pod_closures(value)
            .into_iter()
            .map(|(_, path)| path)
            .collect();
        for closure in closures {
            let verdict = trust.check(&closure).await;
            for warning in verdict.warnings {
                warn!(pod = %key.label(), %warning, "closure check");
                self.emit(
                    key,
                    engenho_controllers::event_recorder::Reason::ConfinementNotEnforced,
                    warning,
                )
                .await;
            }
            if verdict.refused.is_some() {
                return verdict.refused;
            }
        }
        None
    }

    /// Publish a pod whose image cannot exist `Failed` with reason
    /// `ImageUnavailable`, every container `Waiting{ImageUnavailable}` naming
    /// the path. Terminal: a controller that keeps one pod per slot replaces
    /// it from its current template, and nothing here retries a spawn of a
    /// program that is not on the node.
    async fn fail_image_unavailable(
        &self,
        key: &ResourceKey,
        value: &Value,
        path: &std::path::Path,
        detail: &str,
        report: &mut ReconcileReport,
    ) -> Result<(), ControllerError> {
        let message = ImageUnavailable { path, detail }.to_string();
        self.fail_pod_image(key, value, IMAGE_UNAVAILABLE, message, report)
            .await
    }

    /// Publish a pod whose image may not start `Failed` with `reason`.
    async fn fail_pod_image(
        &self,
        key: &ResourceKey,
        value: &Value,
        reason: &str,
        message: String,
        report: &mut ReconcileReport,
    ) -> Result<(), ControllerError> {
        use engenho_types::curated_enums::PodPhase;
        let statuses: Vec<ContainerStatusOut> = value
            .pointer("/spec/containers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|c| c.get("name").and_then(Value::as_str))
            .map(|name| ContainerStatusOut {
                name: name.to_string(),
                ready: false,
                state: ContainerState::Waiting {
                    reason: reason.to_string(),
                    message: Some(message.clone()),
                },
                container_id: None,
                restart_count: 0,
            })
            .collect();
        let mut desired = Self::build_pod_status(value, PodPhase::Failed, &statuses, None);
        if let Some(status) = desired.as_object_mut() {
            status.insert("reason".into(), Value::from(reason));
            status.insert("message".into(), Value::from(message.clone()));
        }
        warn!(pod = %key.label(), reason, %message, "pod image may not start; published Failed");
        self.emit(
            key,
            engenho_controllers::event_recorder::Reason::Failed,
            message,
        )
        .await;
        self.write_pod_status(key, value, &desired, report).await
    }

    /// (A) Delete-cleanup: local entries no longer in the bound set.
    ///
    /// A Pod we started that's absent from the freshly-listed bound set was
    /// hard-deleted or its spec.nodeName moved away → orphaned on this node.
    /// stop THEN remove, then drop the local entry. The store key is already
    /// gone for a delete; nothing to patch.
    async fn cleanup_orphans(
        &self,
        bound: &BTreeMap<ResourceKey, Value>,
        report: &mut ReconcileReport,
        soonest_requeue: &mut Option<Duration>,
    ) {
        let orphaned: Vec<(ResourceKey, LocalPod)> = {
            let local = self.local.lock().await;
            local
                .iter()
                .filter(|(key, lp)| bound.get(*key).is_none_or(|live| !lp.belongs_to(live)))
                .map(|(key, lp)| (key.clone(), lp.clone()))
                .collect()
        };
        for (key, lp) in orphaned {
            // MULTI-CONTAINER: stop THEN remove EVERY container of the pod.
            // All-or-nothing: only drop the local entry if every container
            // cleaned up; otherwise retain it so the next tick retries the
            // stragglers (no silent leak).
            match self.cleanup_pod_containers(&key, &lp).await {
                Ok(()) => {
                    self.local.lock().await.remove(&key);
                    report.objects_changed += 1;
                    debug!(
                        pod = %key.label(),
                        containers = lp.containers.len(),
                        "kubelet cleaned up orphaned pod containers"
                    );
                }
                Err(KubeletError::NotReaped { container_id }) => {
                    // A stop still in flight — the process is inside its
                    // grace period. Not a failure: the entry stays, nothing
                    // after the container is torn down yet, and the kubelet
                    // comes back soon to finish.
                    debug!(
                        pod = %key.label(),
                        container_id = %container_id,
                        "kubelet cleanup waiting on a container's stop"
                    );
                    Self::accumulate_requeue(soonest_requeue, MIN_PROBE_REQUEUE);
                    report.objects_skipped += 1;
                }
                Err(e) => {
                    // Leave the local entry so the next tick retries — no
                    // silent leak.
                    warn!(
                        pod = %key.label(),
                        error = %e,
                        "kubelet cleanup failed; will retry next tick"
                    );
                    report.objects_skipped += 1;
                }
            }
        }
    }

    /// stop THEN remove a container; idempotent on the backend (already
    /// stopped / not found are success). Stop-before-remove ordering is
    /// the invariant.
    async fn cleanup_container(&self, container_id: &str) -> Result<(), KubeletError> {
        self.backend.stop(container_id).await?;
        self.backend.remove(container_id).await?;
        Ok(())
    }

    /// MULTI-CONTAINER cleanup: stop THEN remove EVERY container of the pod,
    /// THEN discharge every volume teardown the pod owes. Returns `Ok(())`
    /// only when all of it is done; otherwise the FIRST failure, and the
    /// caller keeps the local entry and retries. Every step is idempotent
    /// (already stopped / already gone / already removed is success), so a
    /// retry after a partial pass converges.
    ///
    /// Volumes go last: a volume a live container still mounts cannot be
    /// taken out from under it. A container whose stop is still in flight
    /// ([`KubeletError::NotReaped`]) holds everything after it.
    async fn cleanup_pod_containers(
        &self,
        key: &ResourceKey,
        lp: &LocalPod,
    ) -> Result<(), KubeletError> {
        // ── ★ APP CONTAINERS FIRST, INIT/SIDECARS SECOND ─────────────────
        // This order was REVERSED until 2026-09-14, and with native sidecars
        // that is a live defect rather than a cosmetic one: a sidecar is a
        // proxy or an agent the app container is actively talking to, so
        // stopping it first tears the proxy out from under in-flight traffic.
        // It surfaces as connection-refused noise in the app's final log lines
        // and reads as an application bug.
        //
        // Upstream's rule (KEP-753 R8): stop the regular app containers, and
        // only once they are gone stop the sidecars.
        self.cleanup_group(lp.containers.values()).await?;
        // Then the init containers. A pod deleted mid-init, or after a
        // completed init sequence, still has them recorded — an exited init
        // container retains its podman name until removed. stop is a no-op on
        // an already-exited container; remove frees the
        // `<ns>_<pod>_init-<cname>` name. Idempotent (already-gone is success).
        //
        // ★ `pending-sidecar-reverse-order`: upstream stops sidecars in REVERSE
        // `spec.initContainers` order, and that is not expressible here —
        // `LocalPod::init_containers` is a `BTreeMap<String, _>`, i.e.
        // ALPHABETICAL, so "reverse the iteration" would yield
        // reverse-alphabetical, which is a different sequence that happens to
        // look right whenever containers are declared alphabetically. Fixing it
        // means making the map ordered, which is a wider change than this one;
        // recorded rather than approximated, because an ordering that is wrong
        // in a way tests can pass is worse than one that is openly absent.
        self.cleanup_group(lp.init_containers.values()).await?;
        // Every container is stopped and removed: discharge what the pod's
        // volumes owe.
        let namespace = key.namespace.as_deref().unwrap_or("default");
        for teardown in &lp.volume_teardowns {
            self.discharge(namespace, &key.name, teardown)
                .await
                .map_err(KubeletError::VolumeTeardown)?;
        }
        Ok(())
    }

    /// Stop EVERY container in `records`, then remove every one.
    ///
    /// All stops go out before any remove, so containers whose runtime stops
    /// them asynchronously (the native backend's `SIGTERM` → grace →
    /// `SIGKILL`) spend their grace periods side by side rather than one
    /// after another. A remove that is refused does not skip the rest; the
    /// first failure is returned once every container has been tried.
    async fn cleanup_group<'a>(
        &self,
        records: impl Iterator<Item = &'a ContainerRecord> + Clone,
    ) -> Result<(), KubeletError> {
        for record in records.clone() {
            self.backend.stop(&record.container_id).await?;
        }
        let mut first_failure = None;
        for record in records {
            if let Err(e) = self.backend.remove(&record.container_id).await {
                first_failure.get_or_insert(e);
            }
        }
        first_failure.map_or(Ok(()), Err)
    }

    /// Discharge one volume teardown through the materializer that owns it.
    async fn discharge(
        &self,
        namespace: &str,
        pod: &str,
        teardown: &VolumeTeardown,
    ) -> Result<(), VolumeResolveError> {
        match teardown {
            VolumeTeardown::RemoveMaterialized(dir) => {
                self.volume_materializer.remove_materialized(dir).await
            }
            VolumeTeardown::RemoveEmptyDir { volume, pod_uid } => {
                self.volume_materializer
                    .remove_empty_dir(namespace, pod, pod_uid, volume)
                    .await
            }
            VolumeTeardown::ReleaseClaim { volume, pod_uid } => {
                self.volume_materializer
                    .unpublish_csi(namespace, pod, pod_uid, volume)
                    .await
            }
        }
    }

    /// Pre-fetch every `Secret` / `ConfigMap` referenced by `env[].valueFrom`
    /// (across both `spec.containers` and `spec.initContainers`) into a
    /// `(kind, name) → Value` lookup, so [`Self::resolve_env_entry`] can stay
    /// pure. Same pattern as [`Self::resolve_pod_volume_mounts`].
    ///
    /// A missing source object stays out of the map: the pure resolver treats
    /// `optional: true` refs as empty and non-optional refs as a typed
    /// [`KubeletError::InvalidPod`], so the pod stays Pending until the
    /// object appears (and the store watch will requeue on that create).
    async fn resolve_pod_env_sources(
        &self,
        namespace: &str,
        pod: &Value,
    ) -> BTreeMap<(String, String), Value> {
        let mut refs: BTreeMap<(String, String), ()> = BTreeMap::new();
        for spec_key in ["containers", "initContainers"] {
            let Some(cs) = pod
                .get("spec")
                .and_then(|s| s.get(spec_key))
                .and_then(|c| c.as_array())
            else {
                continue;
            };
            for c in cs {
                let Some(env) = c.get("env").and_then(|e| e.as_array()) else {
                    continue;
                };
                for e in env {
                    let Some(vf) = e.get("valueFrom") else {
                        continue;
                    };
                    for (field, kind) in
                        [("secretKeyRef", "Secret"), ("configMapKeyRef", "ConfigMap")]
                    {
                        if let Some(name) = vf
                            .get(field)
                            .and_then(|r| r.get("name"))
                            .and_then(|n| n.as_str())
                        {
                            refs.insert((kind.to_string(), name.to_string()), ());
                        }
                    }
                }
            }
        }
        for name in crate::pod_sandbox::pull_secret_names(pod) {
            refs.insert(("Secret".to_string(), name), ());
        }
        let mut out: BTreeMap<(String, String), Value> = BTreeMap::new();
        for (kind, name) in refs.into_keys() {
            let key = ResourceKey::namespaced("", "v1", &kind, namespace, &name);
            if let Some(val) = self.store.get(&key).await {
                out.insert((kind, name), val);
            }
        }
        out
    }

    /// Resolve the Pod's `spec.volumes[]` into a `volName → MountSource` map
    /// (the M0.7 kubelet-volumes brick), reusing the SAME in-process store
    /// read the kubelet already does for Services.
    ///
    /// Pre-fetches every referenced ConfigMap/Secret ASYNC from the store
    /// (`self.store.get(ResourceKey::namespaced("","v1","ConfigMap"|"Secret",ns,name))`)
    /// into a lookup map, then drives the PURE [`crate::pod_volume::resolve_pod_volumes`]
    /// interpreter with a sync closure over that map + this kubelet's
    /// [`VolumeMaterializer`]. The split keeps the resolver pure (mockable
    /// without the store) while the store reads stay where the async lives.
    ///
    /// Empty / absent `spec.volumes` ⇒ `Ok(empty map)` (no store reads, no
    /// materialization) — the no-volume fast path.
    ///
    /// # Errors
    ///
    /// Any [`VolumeResolveError`] (missing non-optional source, missing key,
    /// multi/no/unsupported source, materializer failure). The caller maps
    /// [`VolumeResolveError::pending_reason`] onto every container's
    /// `waiting.reason` + keeps the pod Pending.
    async fn resolve_pod_volume_mounts(
        &self,
        namespace: &str,
        pod_name: &str,
        pod: &Value,
    ) -> Result<BTreeMap<String, MountSource>, VolumeResolveError> {
        // No-volume fast path: skip ALL store reads + materialization.
        let volumes = pod_volumes(pod)?;
        if volumes.is_empty() {
            return Ok(BTreeMap::new());
        }

        // Pre-fetch every referenced source object ASYNC, keyed by (kind,
        // name). ConfigMap/Secret are namespaced; a persistentVolumeClaim
        // fetches the namespaced PVC AND — when the PVC is Bound — its
        // cluster-scoped bound PV, so the pure resolver can map PVC → PV →
        // node-local hostPath without a store read. Deferred arms
        // (hostPath/projected/downwardAPI) surface their typed error in the
        // pure resolver without a fetch.
        let mut fetched: BTreeMap<(String, String), Value> = BTreeMap::new();
        for vol in &volumes {
            // from_volume errors (multi/no source) are re-detected by the pure
            // resolver below; here we only need the (kind, name) to pre-fetch.
            let source = match PodVolumeSource::from_volume(vol) {
                Ok(s) => s,
                Err(_) => continue,
            };
            match source {
                PodVolumeSource::ConfigMap { name, .. } | PodVolumeSource::Secret { name, .. }
                    if name.is_empty() =>
                {
                    let _ = name;
                }
                PodVolumeSource::ConfigMap { name, .. } => {
                    let key = ResourceKey::namespaced("", "v1", "ConfigMap", namespace, &name);
                    if let Some(val) = self.store.get(&key).await {
                        fetched.insert(("ConfigMap".to_string(), name), val);
                    }
                }
                PodVolumeSource::Secret { name, .. } => {
                    let key = ResourceKey::namespaced("", "v1", "Secret", namespace, &name);
                    if let Some(val) = self.store.get(&key).await {
                        fetched.insert(("Secret".to_string(), name), val);
                    }
                }
                PodVolumeSource::Pvc { claim_name, .. } => {
                    if claim_name.is_empty() {
                        continue;
                    }
                    // The PVC lives in the pod's namespace.
                    let pvc_key = ResourceKey::namespaced(
                        "",
                        "v1",
                        "PersistentVolumeClaim",
                        namespace,
                        &claim_name,
                    );
                    let Some(pvc_val) = self.store.get(&pvc_key).await else {
                        continue; // resolver emits PvcNotBound
                    };
                    // If Bound, pre-fetch the cluster-scoped bound PV too.
                    if let Some(pv_name) = pvc_val
                        .get("spec")
                        .and_then(|s| s.get("volumeName"))
                        .and_then(Value::as_str)
                        .filter(|n| !n.is_empty())
                    {
                        let pv_key =
                            ResourceKey::cluster_scoped("", "v1", "PersistentVolume", pv_name);
                        if let Some(pv_val) = self.store.get(&pv_key).await {
                            fetched.insert(
                                ("PersistentVolume".to_string(), pv_name.to_string()),
                                pv_val,
                            );
                        }
                    }
                    fetched.insert(("PersistentVolumeClaim".to_string(), claim_name), pvc_val);
                }
                _ => {}
            }
        }

        // Drive the PURE interpreter with a sync closure over the pre-fetched
        // map + this kubelet's materializer.
        let fetch = |kind: &str, name: &str| -> Option<Value> {
            fetched.get(&(kind.to_string(), name.to_string())).cloned()
        };
        crate::pod_volume::resolve_pod_volumes_with_policy(
            pod,
            namespace,
            pod_name,
            fetch,
            self.volume_materializer.as_ref(),
            &self.host_path_policy,
        )
        .await
    }

    /// Build + write a Pod `status` with EVERY container `Waiting{reason}` —
    /// the no-silent-wrong-answer path for a volume-resolution failure. The
    /// pod stays `Pending` with `containerStatuses[].state.waiting.reason`
    /// set to the typed [`VolumeResolveError::pending_reason`] (e.g.
    /// `ConfigMapNotFound`); NO container is started. The caller arms a
    /// requeue so a later-created source converges the pod to Running.
    async fn write_pod_volume_pending(
        &self,
        key: &ResourceKey,
        value: &Value,
        container_names: &[String],
        reason: &str,
        report: &mut ReconcileReport,
    ) -> Result<(), ControllerError> {
        let statuses: Vec<ContainerStatusOut> = container_names
            .iter()
            .map(|name| ContainerStatusOut {
                name: name.clone(),
                ready: false,
                state: ContainerState::Waiting {
                    reason: reason.to_string(),
                    message: None,
                },
                container_id: None,
                restart_count: 0,
            })
            .collect();
        let desired = Self::build_pod_status(
            value,
            engenho_types::curated_enums::PodPhase::Pending,
            &statuses,
            None,
        );
        self.write_pod_status(key, value, &desired, report).await
    }

    /// Resolve `spec.volumes[]`, OR write the pod Pending with a typed
    /// `waiting.reason` on failure. Returns `Ok(Some(map))` on success (the
    /// `volName → MountSource` map to stamp onto specs); `Ok(None)` when a
    /// resolution error already wrote the pod Pending + armed a requeue (the
    /// caller returns without starting any container — the no-silent-wrong-
    /// answer path).
    ///
    /// ── ★ THE REQUEUE GROWS PER POD ─────────────────────────────────────
    /// It was a flat 1 s, forever: a pod naming a `ConfigMap` that never
    /// appears kept an otherwise idle kubelet ticking once a second for the
    /// pod's whole life, each tick a warning line. The requeue is now read
    /// off the pod's streak on [`crate::backoff::VOLUME_PENDING`] (500 ms
    /// doubling to 2m2s, upstream's volume-retry curve), and the streak is
    /// cleared the moment the volumes resolve. Resolution itself is never
    /// held back: a write to a `ConfigMap`, `Secret` or claim wakes the kubelet
    /// and the pod re-resolves at once.
    async fn resolve_or_pending(
        &self,
        key: &ResourceKey,
        value: &Value,
        namespace: &str,
        container_names: &[String],
        report: &mut ReconcileReport,
        soonest_requeue: &mut Option<Duration>,
    ) -> Result<Option<BTreeMap<String, MountSource>>, ControllerError> {
        match self
            .resolve_pod_volume_mounts(namespace, &key.name, value)
            .await
        {
            Ok(map) => {
                self.volume_pending
                    .lock()
                    .await
                    .resolved(&pod_instance(key, value));
                Ok(Some(map))
            }
            Err(e) => {
                self.hold_unmounted(
                    key,
                    value,
                    container_names,
                    e.pending_reason(),
                    &e,
                    report,
                    soonest_requeue,
                )
                .await?;
                Ok(None)
            }
        }
    }

    /// Hold a pod whose volumes — its `ServiceAccount` projection among them —
    /// could not all be set up: every container `Waiting{reason}`, the pod
    /// `Pending`, nothing started, and a requeue at the pod's next due miss
    /// on [`crate::backoff::VOLUME_PENDING`].
    ///
    /// Returns the retry, so a caller that announces the failure does it on
    /// a counted miss — at the curve's cadence, not the loop's.
    #[allow(clippy::too_many_arguments)]
    async fn hold_unmounted(
        &self,
        key: &ResourceKey,
        value: &Value,
        container_names: &[String],
        reason: &'static str,
        cause: &(dyn std::fmt::Display + Sync),
        report: &mut ReconcileReport,
        soonest_requeue: &mut Option<Duration>,
    ) -> Result<crate::backoff::VolumeRetry, ControllerError> {
        let retry = self
            .volume_pending
            .lock()
            .await
            .unresolved(&pod_instance(key, value), self.now());
        match retry {
            // Logged at the curve's cadence, not the loop's.
            crate::backoff::VolumeRetry::Missed {
                consecutive,
                next_attempt_in,
            } => warn!(
                pod = %key.label(),
                error = %cause,
                reason = reason,
                consecutive,
                retry_in_ms = next_attempt_in.as_millis(),
                "pod volumes could not be set up; pod stays Pending (no container started)"
            ),
            crate::backoff::VolumeRetry::Early {
                consecutive,
                remaining,
            } => debug!(
                pod = %key.label(),
                error = %cause,
                reason = reason,
                consecutive,
                retry_in_ms = remaining.as_millis(),
                "pod volumes still cannot be set up; pod stays Pending"
            ),
        }
        self.write_pod_volume_pending(key, value, container_names, reason, report)
            .await?;
        // Come back when the pod's streak says, so a source that appears
        // without a write this kubelet sees is still found.
        Self::accumulate_requeue(soonest_requeue, retry.next_attempt_in());
        report.objects_skipped += 1;
        Ok(retry)
    }

    /// Mint `pod`'s `ServiceAccount` credentials and write them where its
    /// containers mount them. `Ok(None)` when the projector mints nothing.
    ///
    /// One path for the start and the refresh, so the two cannot disagree
    /// about which directory a token lives in or what a failure is.
    async fn project_service_account(
        &self,
        namespace: &str,
        service_account: &str,
        pod: &str,
        pod_uid: &str,
    ) -> Result<Option<crate::pod_volume::ResolvedMount>, SaProjectionFailed> {
        let files = match self
            .sa_projector
            .project(namespace, service_account, pod, pod_uid)
            .await
        {
            Ok(Some(files)) => files,
            Ok(None) => return Ok(None),
            Err(cause) => {
                return Err(SaProjectionFailed::Mint {
                    service_account: service_account.to_string(),
                    cause,
                });
            }
        };
        let source = self
            .volume_materializer
            .materialize_files(namespace, pod, pod_uid, SA_PROJECTION_VOLUME, &files)
            .await
            .map_err(|cause| SaProjectionFailed::Write {
                service_account: service_account.to_string(),
                cause,
            })?;
        Ok(Some(crate::pod_volume::ResolvedMount {
            source,
            mount_path: crate::pod_volume::SA_MOUNT_PATH.to_string(),
            // Read-only, as upstream projects it. A writable credential
            // directory lets a compromised container rewrite its own
            // identity.
            read_only: true,
            sub_path: None,
        }))
    }

    /// (B) Start a bound Pod's containers (one per `spec.containers[i]`) +
    /// write its initial status via CAS, inserting the local bookkeeping on
    /// success.
    ///
    /// MULTI-CONTAINER: computes the Service-name aliases ONCE for the pod,
    /// applies them to every container's spec, then starts each container
    /// with the deterministic backend name `<ns>_<pod>_<cname>`. A container
    /// that fails to start leaves the pod Pending (the started siblings stay
    /// in the record + the next tick re-attempts the missing one — the pod
    /// converges).
    async fn start_bound_pod(
        &self,
        key: &ResourceKey,
        value: &Value,
        report: &mut ReconcileReport,
        soonest_requeue: &mut Option<Duration>,
    ) -> Result<(), ControllerError> {
        let namespace = key.namespace.as_deref().unwrap_or("default");

        // Pre-fetch env valueFrom sources (Secret/ConfigMap) once for the
        // pod, keeping the spec extraction pure.
        let env_sources = self.resolve_pod_env_sources(namespace, value).await;

        // INIT CONTAINERS: if the pod declares any init containers and they
        // haven't all Succeeded yet, the kubelet runs the init sequence FIRST —
        // one init container at a time, in order — and does NOT start any app
        // container this pass. `reconcile_init` drives the sequence + renders
        // status (Pending + initContainerStatuses + Initialized=False). Only
        // once init is Complete does the app-start path below run. A pod with
        // NO init containers returns an empty Vec here, so this whole block is
        // skipped and the app-start path runs BYTE-IDENTICALLY to before the
        // init-container brick (the behavior-preserving guarantee).
        let init_specs =
            match Self::pod_to_init_container_specs(namespace, &key.name, value, &env_sources) {
                Ok(s) => s,
                Err(e) => {
                    warn!(
                        pod = %key.label(),
                        error = %e,
                        "skipping pod with invalid init-container manifest"
                    );
                    report.objects_skipped += 1;
                    return Ok(());
                }
            };
        if !init_specs.is_empty() {
            let init_complete = self
                .local
                .lock()
                .await
                .get(key)
                .is_some_and(|lp| lp.init_complete);
            if !init_complete {
                // Drive the init sequence (starts init[0] on the first pass).
                return self
                    .reconcile_init(key, value, &init_specs, report, soonest_requeue)
                    .await;
            }
        }

        let specs = match Self::pod_to_container_specs(namespace, &key.name, value, &env_sources) {
            Ok(s) => s,
            Err(e) => {
                warn!(
                    pod = %key.label(),
                    error = %e,
                    "skipping pod with invalid manifest"
                );
                report.objects_skipped += 1;
                return Ok(());
            }
        };

        // ── ★ WHAT MAY START THIS TICK, DECIDED BEFORE ANY PREPARATION ──────
        // Only a container the record lacks is started here, and only with a
        // permit from its start curve. One whose last start failed and is
        // still owed a wait is not attempted, and the kubelet asks to be
        // re-ticked when the wait ends instead of hoping the next sweep lands
        // on time. When nothing may start, the aliases, the volumes and the
        // ServiceAccount projection below are not rebuilt just to be thrown
        // away: the pod is observed and that is the tick.
        let recorded: BTreeSet<String> = self
            .local
            .lock()
            .await
            .get(key)
            .map(|lp| lp.containers.keys().cloned().collect())
            .unwrap_or_default();
        let mut permits: BTreeMap<String, crate::backoff::StartPermit> = BTreeMap::new();
        for (cname, _) in &specs {
            if recorded.contains(cname) {
                continue;
            }
            match self.start_permit(key, value, cname).await {
                Ok(permit) => {
                    permits.insert(cname.clone(), permit);
                }
                Err(held) => {
                    // Said out loud, at debug: a skipped attempt that logs
                    // nothing is indistinguishable from one never reached.
                    debug!(
                        pod = %key.label(),
                        container = %cname,
                        remaining_s = held.remaining.as_secs(),
                        consecutive_failures = held.consecutive_failures,
                        "container start backing off; not retrying yet"
                    );
                    Self::accumulate_requeue(soonest_requeue, held.remaining);
                    report.objects_skipped += 1;
                }
            }
        }
        if permits.is_empty() {
            return self.observe_pod(key, value, report, soonest_requeue).await;
        }

        // Parse the per-container probes BEFORE starting anything: a parse
        // error (no-handler / empty exec / grpc) skips the whole pod (NEVER a
        // fake pass); a port that does not resolve is not one — that pod runs
        // with the probe frozen, as upstream's does. Parsing here (not after
        // start) means a bad probe
        // never even starts a container. The ProbeRuntimes are stamped at the
        // container's start instant below, but the spec parse is what can fail.
        let now = self.now();
        let pod_label = key.label().clone();
        let mut probe_state_by_cname: BTreeMap<String, ContainerProbes> = BTreeMap::new();
        for (cname, _spec) in &specs {
            let Some(cjson) = Self::container_json(value, cname) else {
                continue;
            };
            match Self::parse_container_probes(cjson, &pod_label, now) {
                Ok(ps) => {
                    probe_state_by_cname.insert(cname.clone(), ps);
                }
                Err(e) => {
                    warn!(
                        pod = %key.label(),
                        container = %cname,
                        error = %e,
                        "skipping pod with invalid probe (never a fake pass)"
                    );
                    report.objects_skipped += 1;
                    return Ok(());
                }
            }
        }

        // (M0.3 cluster-DNS) Compute the Service-name aliases this Pod earns
        // ONCE (they're pod-level, not per-container) BEFORE building any run
        // argv — `--network-alias` is a `podman run` flag and cannot be added
        // to a running container. LIST Services in the pod's namespace + reuse
        // the EndpointsController selector predicate. aardvark-dns resolves
        // these names to the pod's IP.
        let (aliases, cluster_ip_hosts) = self.service_name_resolution(value, namespace).await;

        // (M0.7 kubelet-volumes) Resolve + materialize `spec.volumes[]` ONCE
        // for the pod (configMap/secret → host files; emptyDir → a shared
        // podman named volume) BEFORE building any run argv — `-v` is a
        // `podman run` flag. The resolved `volName → MountSource` map is then
        // mapped per-container via `volumeMounts[]` onto each spec's `mounts`.
        //
        // NO SILENT WRONG ANSWER: a missing non-optional source (or an
        // unsupported source class) does NOT start any container + does NOT
        // skip silently — it writes the pod Pending with EVERY container
        // `Waiting{ reason: <typed> }` (e.g. ConfigMapNotFound) + arms a
        // requeue on the pod's volume-pending streak so a later-created
        // source converges the pod to Running on a future tick. A no-volume
        // pod returns an empty map (no store reads, no materialization) →
        // every spec keeps `mounts: vec![]` → identical behavior to before
        // this brick.
        // Project the pod's ServiceAccount credentials ONCE for the pod, the
        // way upstream's admission injects a `kube-api-access-*` volume into
        // every pod that has a service account. Without these three files an
        // in-cluster client finds the service env, tries
        // `Config::incluster()`, and dies on a missing `namespace` file.
        //
        // A projection FAILURE is not swallowed: a pod that cannot get its
        // identity must not reach Running and then fail every API call it
        // makes. It stays Pending with the reason visible.
        // ── ★ `automountServiceAccountToken: false` MEANS IT ─────────────
        // Upstream defaults this to true and injects the projection; a pod
        // that sets it false is saying it does not use the API and does not
        // want a credential. engenho projected unconditionally, so the field
        // was accepted by the apiserver and then ignored by the kubelet —
        // exactly the "inheriting a promise nobody writes down" failure this
        // repo's CLAUDE.md names.
        //
        // It is load-bearing beyond tidiness: the projection mounts at a FIXED
        // path from a source directory under engenho's state dir, and a native
        // (no-mount-namespace) backend cannot reconcile the two. A workload
        // that correctly declines the token was still refused for it.
        // Upstream precedence: the POD field wins when set; otherwise the
        // ServiceAccount's own `automountServiceAccountToken` applies; only if
        // BOTH are unset does it default to true. engenho read the pod field
        // alone, so a chart that declines the token on the ServiceAccount --
        // which is where pleme-lib declares it -- was ignored.
        let sa_name_for_automount = value
            .pointer("/spec/serviceAccountName")
            .and_then(Value::as_str)
            .unwrap_or("default");
        let automount = value
            .pointer("/spec/automountServiceAccountToken")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let automount = if value
            .pointer("/spec/automountServiceAccountToken")
            .is_some()
        {
            automount
        } else {
            let sa_key = ResourceKey::namespaced(
                "",
                "v1",
                "ServiceAccount",
                namespace,
                sa_name_for_automount,
            );
            self.store
                .get(&sa_key)
                .await
                .as_ref()
                .and_then(|sa| sa.pointer("/automountServiceAccountToken"))
                .and_then(Value::as_bool)
                .unwrap_or(true)
        };

        let sa_name = value
            .pointer("/spec/serviceAccountName")
            .and_then(Value::as_str)
            .unwrap_or("default");
        let pod_uid = value
            .pointer("/metadata/uid")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let cnames: Vec<String> = specs.iter().map(|(c, _)| c.clone()).collect();
        let sa_mount = if automount {
            match self
                .project_service_account(namespace, sa_name, &key.name, pod_uid)
                .await
            {
                Ok(mount) => mount,
                // ── ★ HELD, SAID, AND SKIPPED — NEVER THE TICK'S ERROR ────
                // A write failure here was `?`-ed as `Internal`, which ended
                // the whole tick: every pod after this one went unstarted
                // and unobserved for as long as this one directory failed.
                // A mint failure was the opposite and as bad — a skip with
                // no status and no Event, so the pod showed a nodeName and
                // nothing else. Both are now what a volume that cannot be
                // set up is: the pod Pending with the reason on every
                // container, a Warning on the pod at the retry curve's
                // cadence, and a requeue on that curve.
                Err(failed) => {
                    let retry = self
                        .hold_unmounted(
                            key,
                            value,
                            &cnames,
                            failed.pending_reason(),
                            &failed,
                            report,
                            soonest_requeue,
                        )
                        .await?;
                    if matches!(retry, crate::backoff::VolumeRetry::Missed { .. }) {
                        self.emit(
                            key,
                            engenho_controllers::event_recorder::Reason::Failed,
                            failed.to_string(),
                        )
                        .await;
                    }
                    return Ok(());
                }
            }
        } else {
            // No projection, no materialization, no mount. The pod asked for
            // no credential and gets none.
            None
        };

        let Some(resolved) = self
            .resolve_or_pending(key, value, namespace, &cnames, report, soonest_requeue)
            .await?
        else {
            // A resolution error already wrote the pod Pending + armed a
            // requeue; nothing else to do this tick.
            return Ok(());
        };
        // What removing these volumes will owe — the resolved ones and the
        // ServiceAccount projection, which is materialized outside `resolved`.
        let mut teardowns = teardowns_of(pod_uid, &resolved);
        teardowns.extend(
            sa_mount
                .as_ref()
                .and_then(|m| teardown_obligation(pod_uid, SA_PROJECTION_VOLUME, &m.source)),
        );

        // Ensure a fresh local record exists, then start each container not
        // yet recorded. (On a partial prior start the record already holds
        // some containers; this is start-only-the-missing.)
        let mut started_any = false;
        // What the stored status says ran before — the only witness left when
        // this kubelet has no record of the pod (see `StoredContainer`). A
        // container started over a published run is an adoption or a counted
        // restart, never a restart count silently reset to 0.
        let prior_runs = Self::stored_containers(value, "containerStatuses");
        for (cname, mut spec) in specs {
            // Only a container holding a permit starts: one already recorded
            // never gets one (never a spurious restart), and one its curve is
            // holding was not given one above.
            let Some(permit) = permits.remove(&cname) else {
                continue;
            };
            spec.network_aliases = aliases.clone();
            spec.host_add = cluster_ip_hosts.clone();
            // (M0.7 kubelet-volumes) Map this container's `volumeMounts[]`
            // against the resolved `volName → MountSource` map onto its
            // `spec.mounts`. A volumeMount naming an unknown volume is an
            // invalid pod (NoSource) — skip the WHOLE pod (never a fake
            // start). A container with no volumeMounts gets `mounts: vec![]`
            // → identical argv to before this brick.
            if let Some(cjson) = Self::container_json(value, &cname) {
                match container_mounts(cjson, &resolved)
                    .and_then(|mounts| prepare_sub_paths(&mounts).map(|()| mounts))
                {
                    Ok(mut mounts) => {
                        // Append the projected ServiceAccount credentials.
                        // Upstream's admission injects a `kube-api-access-*`
                        // projected volume into every pod with a service
                        // account; engenho materializes the same three files
                        // directly, reaching the same place by the route a
                        // single-binary runtime has available.
                        if let Some(m) = &sa_mount {
                            mounts.push(m.clone());
                        }
                        spec.mounts = mounts;
                    }
                    Err(e) => {
                        warn!(
                            pod = %key.label(),
                            container = %cname,
                            error = %e,
                            "skipping pod: a container's volume mounts cannot be prepared"
                        );
                        report.objects_skipped += 1;
                        return Ok(());
                    }
                }
            }
            debug!(
                pod = %key.label(),
                container = %cname,
                image = %spec.image,
                backend = self.backend.name(),
                aliases = spec.network_aliases.len(),
                mounts = spec.mounts.len(),
                "kubelet starting container"
            );
            // ── CrashLoopBackOff for a container that has NEVER started ──
            //
            // A start that cannot succeed must not be retried at the sync
            // loop's speed. `pitr-lab/mysql-0` declares an OCI image the
            // native backend cannot run at all, and this retried it twice a
            // second, forever, writing a log line and a status patch each
            // time. The permit above is the curve's say-so; `launch` records
            // how the attempt went on the same curve.
            match self.launch(permit, &spec).await {
                Ok(status) => {
                    let started = StartedAs::of(
                        prior_runs
                            .iter()
                            .find(|c| c.name() == cname)
                            .and_then(StoredContainer::run),
                        &status.container_id,
                        self.backend
                            .readoption_of(spec.runtime_class.as_ref().map(|r| r.name.as_str())),
                    );
                    let mut local = self.local.lock().await;
                    let entry = local
                        .entry(key.clone())
                        .or_insert_with(|| LocalPod::of(&spec.pod.uid));
                    // A started container mounts these, so the pod now owes
                    // their removal. A set: a later start re-resolving the
                    // same volumes owes nothing twice.
                    entry.volume_teardowns.extend(teardowns.iter().cloned());
                    entry.containers.insert(
                        cname.clone(),
                        ContainerRecord {
                            container_id: status.container_id.clone(),
                            restart_count: started.restart_count(),
                            // Attach the parsed probe state (its runtimes are
                            // stamped at `now`, the start instant). Default
                            // (all-None) for a container with no probes.
                            probes: probe_state_by_cname
                                .get(&cname)
                                .cloned()
                                .unwrap_or_default(),
                            // A first start owes nothing: the penalty starts
                            // at the first exit-driven restart.
                            crash_backoff: None,
                            down: None,
                            // Remember what this container was started with,
                            // so a restart can be given the same mounts.
                            mounts: spec.mounts.clone(),
                        },
                    );
                    started_any = true;
                    self.emit(
                        key,
                        engenho_controllers::event_recorder::Reason::Started,
                        StartedEvent {
                            container: &cname,
                            started,
                        }
                        .to_string(),
                    )
                    .await;
                }
                Err(failed) => {
                    // Wake when the next attempt is due, not on whatever
                    // sweep happens to come after it.
                    Self::accumulate_requeue(soonest_requeue, failed.cost.next_attempt_in);
                    warn!(
                        pod = %key.label(),
                        container = %cname,
                        error = %failed.cause,
                        consecutive_failures = failed.cost.consecutive_failures,
                        next_attempt_in_s = failed.cost.next_attempt_in.as_secs(),
                        "container start failed; pod remains pending"
                    );
                    // Tell the CLUSTER, not just the log.
                    //
                    // `Reason::Failed` sat in the closed vocabulary with no
                    // emitting site, under a doc comment promising that
                    // "only reasons engenho can actually emit today are
                    // listed" — so a container that could not start was
                    // visible ONLY to whoever could read the daemon's
                    // stdout. Measured 2026-08-30: a pod wedged at
                    // ContainerCreating for two minutes showed `kubectl get
                    // events` empty, `status.containerStatuses[].state.
                    // waiting` with no message, and the real cause
                    // ("image not known") in the log alone. An operator has
                    // no way in to that.
                    //
                    // The error text goes in the message verbatim. A
                    // generic "failed to start" would preserve the silence
                    // that made this worth fixing: the reason a container
                    // did not start IS the diagnostic.
                    self.emit(
                        key,
                        engenho_controllers::event_recorder::Reason::Failed,
                        FailedToStart {
                            container: &cname,
                            cause: &failed.cause,
                        }
                        .to_string(),
                    )
                    .await;
                    report.objects_skipped += 1;
                }
            }
        }

        // Reconcile the status UNCONDITIONALLY — including when NOTHING
        // started.
        //
        // This used to be guarded on `started_any`, which meant a pod whose
        // containers ALL failed to start had no status written at all: no
        // `phase`, no conditions, no containerStatuses. Measured 2026-08-28 on
        // the live daemon, where every container start was failing with
        // `podman … spawn: No such file or directory` (the launchd agent has
        // no podman on PATH) — the API showed pods with a `nodeName` and
        // literally nothing else, so a total, permanent failure was
        // indistinguishable from "not yet processed" to every client. The
        // operator saw an empty k9s screen and no error anywhere.
        //
        // Upstream ALWAYS reports such a pod as `Pending` with each container
        // `Waiting{reason}`, plus an Event. `reconcile_running` already
        // renders exactly that for a container with no local record (see its
        // `ContainerObservation::waiting` arm — "partial start. Waiting → pod
        // Pending"), so the zero-started case needs no special handling; the
        // guard was pure loss of signal.
        //
        // `started_any` is retained for the log line below: "nothing started"
        // is worth saying once per tick at debug, and it keeps the variable
        // meaningful rather than deleting information.
        if !started_any {
            debug!(
                pod = %key.label(),
                "no container started this tick; rendering Pending/Waiting status"
            );
        }
        self.observe_pod(key, value, report, soonest_requeue).await
    }

    /// Observe a pod after the start path: read back what is recorded now
    /// (including what this tick started) and reconcile its status. A pod
    /// with nothing recorded is observed as all-Waiting, i.e. `Pending`.
    async fn observe_pod(
        &self,
        key: &ResourceKey,
        value: &Value,
        report: &mut ReconcileReport,
        soonest_requeue: &mut Option<Duration>,
    ) -> Result<(), ControllerError> {
        let lp = self
            .local
            .lock()
            .await
            .get(key)
            .cloned()
            .unwrap_or_default();
        self.reconcile_running(key, value, &lp, report, soonest_requeue)
            .await
    }

    /// Run the DUE probes of one running container through
    /// [`ContainerProbes::tick`], persist the advanced runtimes back into
    /// `self.local`, and fold the soonest next-probe-due into
    /// `soonest_requeue`. `pod` is the pod's lifecycle: on a Terminating pod
    /// liveness and startup no longer run ([`ProbeKind::retired`]).
    ///
    /// A container with NO probes short-circuits inside `tick`: ready (it is
    /// running), no trip, nothing blind, no requeue contributed — the
    /// behavior-preserving common case.
    async fn run_container_probes(
        &self,
        record: &ContainerRecord,
        pod_ip: Option<&str>,
        pod: PodLifecycle,
        now: Instant,
        soonest_requeue: &mut Option<Duration>,
    ) -> ProbeTick {
        // Work on a clone of the probe state so we drive the I/O without
        // holding the lock, then persist the advanced runtimes back.
        let mut probes = record.probes.clone();
        let target = ProbeTarget {
            runtime: &*self.backend,
            net_prober: &*self.net_prober,
            container_id: &record.container_id,
            pod_ip,
        };
        let tick = probes.tick(&target, pod, now).await;
        if probes.is_empty() {
            // Nothing ran and nothing advanced: no requeue, nothing to keep.
            return tick;
        }
        if let Some(due) = tick.next_due_in {
            Self::accumulate_requeue(soonest_requeue, due);
        }

        // Persist the advanced probe runtimes back into the local record,
        // found by container_id (stable for this tick; the cname is not
        // threaded here).
        {
            let mut local = self.local.lock().await;
            for pod in local.values_mut() {
                if let Some(rec) = pod
                    .containers
                    .values_mut()
                    .find(|r| r.container_id == record.container_id)
                {
                    rec.probes = probes;
                    break;
                }
            }
        }
        tick
    }

    /// A probe that cannot see the workload says so, and restarts nothing —
    /// only a [`ProbeTrip`] does. One `Unhealthy` Warning per probe that went
    /// blind this tick (once per streak, not once per period), and the first
    /// sustained blindness (manifest order) is kept for the pod condition.
    async fn report_blindness(
        &self,
        key: &ResourceKey,
        cname: &str,
        outcome: &ProbeTick,
        pod_blind: &mut Option<ProbeBlindCondition>,
    ) {
        for &(kind, cause) in &outcome.entered_blind {
            let notice = BlindNotice {
                container: cname,
                kind,
                cause,
            };
            self.emit(
                key,
                engenho_controllers::event_recorder::Reason::Unhealthy,
                notice.to_string(),
            )
            .await;
        }
        if let Some((kind, cause)) = outcome.sustained_blind {
            pod_blind.get_or_insert_with(|| ProbeBlindCondition {
                container: cname.to_string(),
                kind,
                cause,
            });
        }
    }

    /// Fold a candidate next-due `delay` into the running soonest minimum.
    fn accumulate_requeue(soonest: &mut Option<Duration>, delay: Duration) {
        *soonest = Some(match *soonest {
            Some(cur) => cur.min(delay),
            None => delay,
        });
    }

    /// Leave from `cname`'s start curve to attempt a start now.
    ///
    /// # Errors
    ///
    /// [`crate::backoff::StartHeld`] while a failed start is still owed a
    /// wait.
    async fn start_permit(
        &self,
        key: &ResourceKey,
        value: &Value,
        cname: &str,
    ) -> Result<crate::backoff::StartPermit, crate::backoff::StartHeld> {
        self.start_ledger
            .lock()
            .await
            .permit(&pod_instance(key, value), cname, self.now())
    }

    /// ★ THE ONE PLACE A CONTAINER IS STARTED. It takes a permit, so the
    /// curve was asked first, and it records the outcome on that same curve:
    /// a success clears the container's penalty, a failure lengthens it.
    ///
    /// The first start of a pod's containers, a restart after an exit or a
    /// probe failure, and every init container all come through here. A start
    /// that reaches the runtime some other way skips the curve; the crate's
    /// `clippy.toml` disallows `ContainerRuntime::start` everywhere else,
    /// which makes such a call a lint warning, not a compile error.
    ///
    /// # Errors
    ///
    /// [`LaunchFailed`]: the runtime's error and what it cost on the curve.
    async fn report_unenforced_confinement(&self, spec: &ContainerSpec) {
        for why in self.backend.confinement_warnings(spec).await {
            engenho_controllers::event_recorder::record_pod_event(
                self.events.as_ref(),
                &spec.pod.namespace,
                &spec.pod.name,
                None,
                engenho_controllers::event_recorder::Reason::ConfinementNotEnforced,
                format!("container {}: {why}", spec.pod.container_name),
                KUBELET_COMPONENT,
                &engenho_types::time::now_rfc3339_utc(),
            )
            .await;
        }
    }

    async fn report_unenforced_resources(&self, spec: &ContainerSpec) {
        let crate::cgroup::ResourceEnforcement::NotEnforced(why) =
            self.backend.resource_enforcement()
        else {
            return;
        };
        if spec.resources.is_unset() {
            return;
        }
        engenho_controllers::event_recorder::record_pod_event(
            self.events.as_ref(),
            &spec.pod.namespace,
            &spec.pod.name,
            None,
            engenho_controllers::event_recorder::Reason::ResourcesNotEnforced,
            ResourcesNotEnforced {
                container: &spec.pod.container_name,
                why,
            }
            .to_string(),
            KUBELET_COMPONENT,
            &engenho_types::time::now_rfc3339_utc(),
        )
        .await;
    }

    #[allow(
        clippy::disallowed_methods,
        reason = "the one sanctioned call: it holds a permit and records the outcome"
    )]
    async fn launch(
        &self,
        permit: crate::backoff::StartPermit,
        spec: &ContainerSpec,
    ) -> Result<crate::backend::ContainerStatus, LaunchFailed> {
        match self.backend.start(spec).await {
            Ok(status) => {
                self.start_ledger.lock().await.succeeded(permit);
                self.report_unenforced_resources(spec).await;
                self.report_unenforced_confinement(spec).await;
                Ok(status)
            }
            Err(cause) => {
                let cost = self.start_ledger.lock().await.failed(permit);
                Err(LaunchFailed { cause, cost })
            }
        }
    }

    /// Restart ONE container (the existing stop→remove→start→record-update
    /// sequence used by BOTH the exit-code restart path and the liveness/
    /// startup probe restart path). Re-applies the pod-level Service aliases,
    /// starts a fresh container, removes the old one (best-effort), bumps
    /// `restart_count`, RESETS the container's probe runtimes (fresh startup
    /// window), and returns the new container's status. The caller owns the
    /// `ContainerObservation` it builds from the result.
    ///
    /// A refused start is [`Relaunch::Failed`], so the caller reports it and
    /// retries when the container's start curve allows (never silent, never
    /// at the sync loop's speed).
    ///
    /// ── ★ THE CURVE IS ASKED BEFORE THE OLD CONTAINER IS TOUCHED ─────────
    /// A replacement whose start failed used to be retried on the very next
    /// tick, and every tick after: the exit it replaces had long since served
    /// its crash backoff, so nothing held the retry. Now a failed replacement
    /// start holds the container on its start curve, and a held restart
    /// leaves the old container exactly as it was ([`Relaunch::Held`]).
    ///
    /// ORDERING: stop THEN remove the OLD container BEFORE starting the
    /// replacement. The new container reuses the deterministic `--name`
    /// `<ns>_<pod>_<cname>`, so the old one (running for a liveness restart,
    /// or exited-but-still-named for an exit-code restart) MUST be removed
    /// first or `podman run --name` fails with "name already in use". (The
    /// M0.2 exit-code path's start-then-remove only worked under `FakeBackend`,
    /// which doesn't enforce name uniqueness — surfaced live by the liveness
    /// restart bar.)
    ///
    /// `crash_backoff` is the penalty the replacement carries, recorded only
    /// once it has started: the entry the crash gate advanced for an
    /// exit-driven restart, the record's own for a probe-driven one. A restart
    /// that never started leaves the penalty where it was, so a replacement
    /// held on its start curve or waiting on the old container's stop is not
    /// charged a crash each tick it waits.
    // The args are the precise restart inputs (key/value/namespace/cname/spec +
    // old id + old restart count + the penalty to record); threading them as
    // one struct would add a single-use type for no clarity gain.
    #[allow(clippy::too_many_arguments)]
    async fn restart_container(
        &self,
        key: &ResourceKey,
        value: &Value,
        namespace: &str,
        cname: &str,
        spec: &ContainerSpec,
        old_container_id: &str,
        old_restart_count: u32,
        crash_backoff: Option<crate::backoff::CrashBackoff>,
    ) -> Relaunch {
        let permit = match self.start_permit(key, value, cname).await {
            Ok(permit) => permit,
            Err(held) => return Relaunch::Held(held),
        };
        let mut restart_spec = spec.clone();
        // BOTH halves — this path used to set only the aliases, which is the
        // defect `service_name_resolution` documents.
        let (aliases, cluster_ip_hosts) = self.service_name_resolution(value, namespace).await;
        restart_spec.network_aliases = aliases;
        restart_spec.host_add = cluster_ip_hosts;
        // ── ★ RESTORE THE MOUNTS THE CONTAINER STARTED WITH ──────────────
        // `spec` here came from `pod_to_container_specs`, a pure function of
        // the Pod value, so its `mounts` is ALWAYS empty — resolution lives on
        // the create path, which alone holds the volume map and the projected
        // ServiceAccount. Without this the replacement container is started
        // with no `-v` flags and comes up missing every volume, including
        // `/var/run/secrets/kubernetes.io/serviceaccount`. Measured
        // 2026-08-31: a controller restarted once and then CrashLooped on
        // `Config::incluster()` for the rest of the pod's life.
        //
        // Same shape as the `kubernetes_service` note on `PodmanBackend`: an
        // input stamped at one of three `backend.start` call sites, missed by
        // the restart path.
        restart_spec.mounts = {
            let local = self.local.lock().await;
            local
                .get(key)
                .and_then(|p| p.containers.get(cname))
                .map(|rec| rec.mounts.clone())
                .unwrap_or_default()
        };
        // Free the deterministic name first: stop THEN remove the old
        // container. Both results are read — they were `let _` until T2.10,
        // which started a replacement beside an old container the runtime
        // had refused to stop (and, on the native backend, beside a process
        // still inside its grace period). An exited container's stop is a
        // no-op, so the common exit-restart clears at once.
        if let Err(cause) = Relaunch::clear_old(self.backend.as_ref(), old_container_id).await {
            return Relaunch::OldNotCleared(cause);
        }
        let new_status = match self.launch(permit, &restart_spec).await {
            Ok(status) => status,
            Err(failed) => return Relaunch::Failed(failed),
        };
        let new_count = old_restart_count + 1;
        let now = self.now();
        {
            let mut local = self.local.lock().await;
            if let Some(rec) = local.get_mut(key).and_then(|p| p.containers.get_mut(cname)) {
                // The replacement was started with these; keep them so the
                // NEXT restart is given them too.
                rec.mounts.clone_from(&restart_spec.mounts);
                rec.container_id.clone_from(&new_status.container_id);
                rec.restart_count = new_count;
                rec.crash_backoff = crash_backoff;
                rec.down = None;
                // Fresh startup window + zeroed probe counters on restart.
                rec.probes.reset(now);
            }
        }
        Relaunch::Started(new_status)
    }

    /// Stop a running container whose liveness or startup probe failed, and
    /// that will not be started again ([`RunningAction::Kill`]). `true` once
    /// the runtime took the stop.
    ///
    /// ── ★ A FAILED PROBE STOPS THE CONTAINER UNDER EVERY POLICY ─────────────
    /// Upstream kills it and, under `Never`, does not start it again: the next
    /// poll finds it down, the policy latches the exit, and the pod ends
    /// terminal. This used to skip the trip under `Never`, leaving a container
    /// that had failed its liveness probe running — and the pod Running — for
    /// as long as it lived. The stop is idempotent, so a tick that finds it
    /// still stopping asks again.
    async fn stop_for_probe(
        &self,
        key: &ResourceKey,
        cname: &str,
        container_id: &str,
        trip: crate::probe::ProbeTrip,
    ) -> bool {
        match self.backend.stop(container_id).await {
            Ok(()) => {
                self.emit(
                    key,
                    engenho_controllers::event_recorder::Reason::Killing,
                    KilledOnProbe {
                        container: cname,
                        trip,
                    }
                    .to_string(),
                )
                .await;
                true
            }
            Err(cause) => {
                warn!(
                    pod = %key.label(),
                    container = %cname,
                    %trip,
                    error = %cause,
                    "a container that failed its probe could not be stopped"
                );
                false
            }
        }
    }

    /// Poll one container, split into [`Polled::Running`] / [`Polled::Down`]
    /// (a container the backend no longer knows is `Down` / Unknown). `Err`
    /// is a poll that could not be made — see [`Unseen`].
    async fn poll(&self, container_id: &str) -> Result<Polled, KubeletError> {
        Ok(Polled::of(self.backend.status(container_id).await?))
    }

    /// Stamp what this tick's poll saw of a container that is down onto its
    /// record, and return what the record now knows of the run with the
    /// container's crash entry. `pick` chooses the records
    /// ([`LocalPod::apps`] or [`LocalPod::inits`]). A record gone from under
    /// the tick is answered from `snapshot`, the tick's copy of it.
    async fn note_down(
        &self,
        key: &ResourceKey,
        cname: &str,
        pick: fn(&mut LocalPod) -> &mut BTreeMap<String, ContainerRecord>,
        snapshot: &ContainerRecord,
        polled: Termination,
        now: Instant,
    ) -> (SeenDown, Option<crate::backoff::CrashBackoff>) {
        let mut local = self.local.lock().await;
        match local.get_mut(key).and_then(|p| pick(p).get_mut(cname)) {
            Some(rec) => {
                let seen = SeenDown::fold(rec.down, polled, now);
                rec.down = Some(seen);
                (seen, rec.crash_backoff)
            }
            None => (
                SeenDown::fold(snapshot.down, polled, now),
                snapshot.crash_backoff,
            ),
        }
    }

    /// (C) Poll the backend for EVERY container of a started Pod, fold the
    /// observed states into the pod phase via [`reconcile_pod_phase`], apply
    /// restartPolicy + probe verdicts (restart an exited / liveness-failing /
    /// startup-failing container under the policy; source each container's
    /// readiness from the readiness-probe verdict), and write the
    /// multi-container status. The `soonest_requeue` accumulator collects the
    /// smallest next-probe-due (and the end of any restart hold), which
    /// `tick` returns as `Requeue` for the `WatchDriver`'s one requeue slot.
    async fn reconcile_running(
        &self,
        key: &ResourceKey,
        value: &Value,
        lp: &LocalPod,
        report: &mut ReconcileReport,
        soonest_requeue: &mut Option<Duration>,
    ) -> Result<(), ControllerError> {
        let restart_policy = Self::pod_restart_policy(value);
        let namespace = key.namespace.as_deref().unwrap_or("default");
        let env_sources = self.resolve_pod_env_sources(namespace, value).await;

        // INIT CONTAINERS: if the pod has init containers and they haven't all
        // Succeeded yet (`!init_complete`), route to the init reconcile —
        // poll/advance the init sequence + render Pending + initContainerStatuses
        // + Initialized=False, NEVER touching the app containers. A pod with no
        // init containers (or one already init_complete) falls through to the
        // app reconcile below, which itself renders initContainerStatuses +
        // Initialized=True alongside the app status once init_complete.
        let init_specs =
            match Self::pod_to_init_container_specs(namespace, &key.name, value, &env_sources) {
                Ok(s) => s,
                Err(e) => {
                    warn!(pod = %key.label(), error = %e, "invalid init manifest during reconcile");
                    report.objects_skipped += 1;
                    return Ok(());
                }
            };
        let has_init = !init_specs.is_empty();
        if has_init && !lp.init_complete {
            return self
                .reconcile_init(key, value, &init_specs, report, soonest_requeue)
                .await;
        }

        // Re-derive the expected container set from the manifest so a
        // not-yet-started container shows up as Waiting (the pod is Pending
        // until every container has started at least once).
        let specs = match Self::pod_to_container_specs(namespace, &key.name, value, &env_sources) {
            Ok(s) => s,
            Err(e) => {
                warn!(pod = %key.label(), error = %e, "invalid manifest during reconcile");
                report.objects_skipped += 1;
                return Ok(());
            }
        };

        let now = self.now();
        // Read once per tick: a pod being deleted keeps its readiness probe
        // and loses liveness and startup (see `ProbeKind::retired`).
        let lifecycle = PodLifecycle::of(value);
        let mut observations: Vec<ContainerObservation> = Vec::with_capacity(specs.len());
        let mut pod_ip: Option<String> = None;
        // The first container this tick could not poll. Anything in it
        // withholds the status write below — see `Unseen`.
        let mut unseen: Option<Unseen> = None;
        // The first container (manifest order) whose probe has been blind long
        // enough to raise ProbeBlind on the pod.
        let mut pod_blind: Option<ProbeBlindCondition> = None;
        // Per-container poll. Collect the typed observations + handle restart.
        for (cname, spec) in &specs {
            let record = lp.containers.get(cname);
            let Some(record) = record else {
                // Recorded by neither start nor record → the container hasn't
                // been started yet (partial start). Waiting → pod Pending —
                // and when its start curve is holding it, it says so and for
                // how long, as upstream's `CrashLoopBackOff` does, rather
                // than a bare `ContainerCreating` nobody can tell from "not
                // reached yet".
                let held =
                    self.start_ledger
                        .lock()
                        .await
                        .permit(&pod_instance(key, value), cname, now);
                observations.push(match held {
                    Err(held) => ContainerObservation::held(
                        cname,
                        crate::backoff::CRASH_LOOP_BACK_OFF,
                        BackOffMessage {
                            remaining: held.remaining,
                            container: cname,
                            key,
                            value,
                        }
                        .to_string(),
                    ),
                    Ok(_) => ContainerObservation::waiting(cname),
                });
                continue;
            };
            match self.poll(&record.container_id).await {
                Ok(Polled::Running(s)) => {
                    if let Some(ip) = &s.pod_ip {
                        pod_ip.get_or_insert_with(|| ip.clone());
                    }
                    // ── PROBE TICK: run due probes, fold verdicts, decide the
                    // container's effective readiness + whether liveness/startup
                    // requests a restart. A container with NO probes short-
                    // circuits to ready = is_running (behavior-preserving) +
                    // contributes no requeue.
                    let outcome = self
                        .run_container_probes(
                            record,
                            s.pod_ip.as_deref().or(pod_ip.as_deref()),
                            lifecycle,
                            now,
                            soonest_requeue,
                        )
                        .await;

                    self.report_blindness(key, cname, &outcome, &mut pod_blind)
                        .await;

                    match crate::lifecycle::running_action(restart_policy, lifecycle, outcome.trip)
                    {
                        RunningAction::Restart(trip) => {
                            // Liveness/startup OBSERVED failures past threshold →
                            // restart THIS container via the existing restart
                            // machinery. A probe-driven restart carries the
                            // container's crash penalty over unchanged.
                            debug!(pod = %key.label(), container = %cname, %trip, "probe tripped");
                            match self
                                .restart_container(
                                    key,
                                    value,
                                    namespace,
                                    cname,
                                    spec,
                                    &record.container_id,
                                    record.restart_count,
                                    record.crash_backoff,
                                )
                                .await
                            {
                                Relaunch::Started(new_status) => {
                                    if let Some(ip) = &new_status.pod_ip {
                                        pod_ip.get_or_insert_with(|| ip.clone());
                                    }
                                    // A freshly-restarted container is not-ready
                                    // until its probes re-pass (startup gate / first
                                    // readiness success).
                                    observations.push(ContainerObservation {
                                        name: cname.clone(),
                                        state: ContainerState::Running,
                                        container_id: Some(new_status.container_id.clone()),
                                        restart_count: record.restart_count + 1,
                                        ready: false,
                                        // App container: the init-kind field is
                                        // meaningless here and stays Regular.
                                        kind: crate::lifecycle::InitKind::Regular,
                                        ever_started: true,
                                    });
                                    report.objects_changed += 1;
                                    self.emit(
                                    key,
                                    engenho_controllers::event_recorder::Reason::Unhealthy,
                                    format!(
                                        "Container {cname} failed its liveness/startup probe and was restarted (restart #{})",
                                        record.restart_count + 1
                                    ),
                                )
                                .await;
                                    debug!(
                                        pod = %key.label(),
                                        container = %cname,
                                        restart_count = record.restart_count + 1,
                                        "kubelet restarted container (probe verdict)"
                                    );
                                }
                                Relaunch::Held(held) => {
                                    // The replacement's last start failed and its
                                    // curve still owes a wait; the running
                                    // container was left alone.
                                    debug!(
                                        pod = %key.label(),
                                        container = %cname,
                                        remaining_s = held.remaining.as_secs(),
                                        "probe-driven restart backing off"
                                    );
                                    Self::accumulate_requeue(soonest_requeue, held.remaining);
                                    observations.push(ContainerObservation {
                                        name: cname.clone(),
                                        state: ContainerState::Running,
                                        container_id: Some(record.container_id.clone()),
                                        restart_count: record.restart_count,
                                        ready: outcome.ready,
                                        kind: crate::lifecycle::InitKind::Regular,
                                        ever_started: true,
                                    });
                                    report.objects_skipped += 1;
                                }
                                Relaunch::Failed(failed) => {
                                    Self::accumulate_requeue(
                                        soonest_requeue,
                                        failed.cost.next_attempt_in,
                                    );
                                    warn!(
                                        pod = %key.label(),
                                        container = %cname,
                                        error = %failed,
                                        "probe-driven restart failed; retrying on the start curve"
                                    );
                                    observations.push(ContainerObservation {
                                        name: cname.clone(),
                                        state: ContainerState::Running,
                                        container_id: Some(record.container_id.clone()),
                                        restart_count: record.restart_count,
                                        ready: outcome.ready,
                                        kind: crate::lifecycle::InitKind::Regular,
                                        ever_started: true,
                                    });
                                    report.objects_skipped += 1;
                                }
                                Relaunch::OldNotCleared(cause) => {
                                    log_old_not_cleared(key, cname, &cause);
                                    if matches!(cause, KubeletError::NotReaped { .. }) {
                                        // Its stop is in flight; the replacement
                                        // follows as soon as it is reaped.
                                        Self::accumulate_requeue(
                                            soonest_requeue,
                                            MIN_PROBE_REQUEUE,
                                        );
                                    }
                                    // Still up, and being stopped for the probe it
                                    // failed: not ready.
                                    observations.push(ContainerObservation {
                                        name: cname.clone(),
                                        state: ContainerState::Running,
                                        container_id: Some(record.container_id.clone()),
                                        restart_count: record.restart_count,
                                        ready: false,
                                        kind: crate::lifecycle::InitKind::Regular,
                                        ever_started: true,
                                    });
                                    report.objects_skipped += 1;
                                }
                            }
                        }
                        RunningAction::Kill(trip) => {
                            if self
                                .stop_for_probe(key, cname, &record.container_id, trip)
                                .await
                            {
                                report.objects_changed += 1;
                            } else {
                                report.objects_skipped += 1;
                            }
                            // Up this instant and being stopped: not ready.
                            observations.push(ContainerObservation {
                                name: cname.clone(),
                                state: ContainerState::Running,
                                container_id: Some(record.container_id.clone()),
                                restart_count: record.restart_count,
                                ready: false,
                                kind: crate::lifecycle::InitKind::Regular,
                                ever_started: true,
                            });
                        }
                        RunningAction::Keep => {
                            // No restart this tick → readiness sources from the
                            // probe verdict (REPLACING the hard-`true`). A no-probe
                            // container's outcome.ready == is_running (true here).
                            observations.push(ContainerObservation {
                                name: cname.clone(),
                                state: ContainerState::Running,
                                container_id: Some(record.container_id.clone()),
                                restart_count: record.restart_count,
                                ready: outcome.ready,
                                kind: crate::lifecycle::InitKind::Regular,
                                ever_started: true,
                            });
                        }
                    }
                }
                Ok(Polled::Down {
                    pod_ip: last_ip,
                    exit: polled,
                }) => {
                    // Terminated — or vanished, which is Terminated with an
                    // exit nobody saw. Retain the last pod_ip (K8s keeps it).
                    if let Some(ip) = last_ip {
                        pod_ip.get_or_insert(ip);
                    }
                    // restartPolicy: restart THIS one container if the policy
                    // says so (Always, or OnFailure + anything but an observed
                    // exit 0 — a signal or an unobserved exit included). The pod stays
                    // Running across the restart (reconcile_pod_phase folds a
                    // restartable-terminated container to Running). Uses the
                    // shared restart_container helper (same stop→remove→start→
                    // record-update + probe-reset as the liveness path).
                    // ── CRASHLOOP BACKOFF. Without this the kubelet
                    // restarts a failing container on EVERY tick, which is
                    // the hot loop that produced a pod at 149 restarts with
                    // nothing in the cluster able to explain it.
                    //
                    // The stamp is taken here, on the FIRST tick that sees
                    // the exit, so the delay is measured from the exit and
                    // not from whenever the operator happened to look.
                    //
                    // ★ THE PENALTY IS THE RECORD'S ENTRY, NOT ITS RESTART
                    // COUNT: see `CrashBackoff`. A Terminating pod restarts
                    // nothing (`down_action`), so it is never held either.
                    //
                    // ★ THE EXIT ACTED ON IS THE RUN'S, NOT THIS POLL'S: an
                    // exit an earlier tick observed survives the runtime
                    // losing the container (`SeenDown`).
                    let (seen, entry) = self
                        .note_down(key, cname, LocalPod::apps, record, polled, now)
                        .await;
                    let exit = seen.exit;
                    // What is published once the decision below is carried
                    // out: one rule for every arm (`after_down`).
                    let after = |outcome: DownOutcome<'_>| {
                        ContainerObservation::after_down(
                            cname,
                            &record.container_id,
                            exit,
                            record.restart_count,
                            outcome,
                        )
                    };
                    let gate = match crate::lifecycle::down_action(restart_policy, lifecycle, exit)
                    {
                        DownAction::Latch => None,
                        DownAction::Restart => {
                            Some(crate::backoff::crash_gate(entry, seen.at, now))
                        }
                    };

                    match gate {
                        Some(held @ crate::backoff::CrashGate::Hold { remaining }) => {
                            // Ask to be re-ticked when the hold expires rather
                            // than relying on the next periodic sweep: a 5-minute
                            // cap with a 30-second sweep would restart up to
                            // 4m30s late, and the lateness grows with the delay.
                            let soon = soonest_requeue.get_or_insert(remaining);
                            *soon = (*soon).min(remaining);
                            debug!(
                                pod = %key.label(),
                                container = %cname,
                                restart_count = record.restart_count,
                                remaining_secs = remaining.as_secs(),
                                "container held in CrashLoopBackOff"
                            );
                            // ★ THE EVENT THAT WAS MISSING. A pod at 149
                            // restarts said nothing; this is the line that
                            // would have explained it without reading podman.
                            self.emit(
                                key,
                                engenho_controllers::event_recorder::Reason::BackOff,
                                BackOffRestarting {
                                    container: cname,
                                    remaining,
                                    prior_restarts: record.restart_count,
                                }
                                .to_string(),
                            )
                            .await;
                            observations.push(after(DownOutcome::Held {
                                reason: held
                                    .waiting_reason()
                                    .unwrap_or(crate::backoff::CRASH_LOOP_BACK_OFF),
                            }));
                        }
                        Some(crate::backoff::CrashGate::Go(penalty)) => {
                            match self
                                .restart_container(
                                    key,
                                    value,
                                    namespace,
                                    cname,
                                    spec,
                                    &record.container_id,
                                    record.restart_count,
                                    Some(penalty),
                                )
                                .await
                            {
                                Relaunch::Started(new_status) => {
                                    if let Some(ip) = &new_status.pod_ip {
                                        pod_ip.get_or_insert_with(|| ip.clone());
                                    }
                                    observations.push(after(DownOutcome::Replaced {
                                        container_id: &new_status.container_id,
                                    }));
                                    report.objects_changed += 1;
                                    self.emit(
                                    key,
                                    engenho_controllers::event_recorder::Reason::Started,
                                    format!(
                                        "Restarted container {cname} (exit {exit}, restart #{})",
                                        record.restart_count + 1
                                    ),
                                )
                                .await;
                                    debug!(
                                        pod = %key.label(),
                                        container = %cname,
                                        restart_count = record.restart_count + 1,
                                        "kubelet restarted exited container (restartPolicy)"
                                    );
                                }
                                Relaunch::Held(held) => {
                                    // The exit has served its crash backoff, but
                                    // the replacement's last START failed and its
                                    // start curve still owes a wait. Same render
                                    // and the same event as the crash hold above.
                                    Self::accumulate_requeue(soonest_requeue, held.remaining);
                                    debug!(
                                        pod = %key.label(),
                                        container = %cname,
                                        remaining_s = held.remaining.as_secs(),
                                        consecutive_failures = held.consecutive_failures,
                                        "replacement start backing off"
                                    );
                                    self.emit(
                                        key,
                                        engenho_controllers::event_recorder::Reason::BackOff,
                                        BackOffRestarting {
                                            container: cname,
                                            remaining: held.remaining,
                                            prior_restarts: record.restart_count,
                                        }
                                        .to_string(),
                                    )
                                    .await;
                                    observations.push(after(DownOutcome::Held {
                                        reason: crate::backoff::CRASH_LOOP_BACK_OFF,
                                    }));
                                }
                                Relaunch::Failed(failed) => {
                                    // Restart failed — report the terminated state
                                    // this tick; the retry waits on the start
                                    // curve. Never silent.
                                    Self::accumulate_requeue(
                                        soonest_requeue,
                                        failed.cost.next_attempt_in,
                                    );
                                    warn!(
                                        pod = %key.label(),
                                        container = %cname,
                                        error = %failed,
                                        "container restart failed; retrying on the start curve"
                                    );
                                    observations.push(after(DownOutcome::NotReplaced));
                                    report.objects_skipped += 1;
                                }
                                Relaunch::OldNotCleared(cause) => {
                                    // The exit stands as observed; the restart
                                    // waits until the old container is gone.
                                    log_old_not_cleared(key, cname, &cause);
                                    if matches!(cause, KubeletError::NotReaped { .. }) {
                                        Self::accumulate_requeue(
                                            soonest_requeue,
                                            MIN_PROBE_REQUEUE,
                                        );
                                    }
                                    observations.push(after(DownOutcome::NotReplaced));
                                    report.objects_skipped += 1;
                                }
                            }
                        }
                        None => {
                            // restartPolicy:Never (or OnFailure+zero), or a pod
                            // being deleted → terminal latch. Leave the local
                            // entry; later ticks keep reporting the terminal phase
                            // (idempotent-skip).
                            observations.push(after(DownOutcome::Latched));
                        }
                    }
                }
                Err(cause) => {
                    // No observation: there is nothing true to push. The
                    // other containers still get their restart decisions;
                    // only the write is withheld.
                    unseen.get_or_insert(Unseen {
                        container: cname.clone(),
                        cause,
                    });
                }
            }
        }

        if let Some(unseen) = unseen {
            warn!(pod = %key.label(), %unseen, "pod status withheld");
            report.objects_skipped += 1;
            return Ok(());
        }

        // ── ★ `ever_started` IS LATCHED FROM THE RECORD, AS ON THE INIT PATH ──
        // A record exists exactly when this kubelet started the container, and
        // that — not the container's state this instant — is what the fold's
        // Pending decision reads.
        let observations: Vec<ContainerObservation> = observations
            .into_iter()
            .map(|o| {
                let started = lp.containers.contains_key(&o.name);
                o.with_ever_started(started)
            })
            .collect();

        // Fold the observations → pod phase + per-container statuses, render,
        // and CAS-write. The pure reconcile_pod_phase is the interpreter; this
        // is the I/O shell.
        let (phase, statuses) = reconcile_pod_phase(restart_policy, &observations);
        let mut desired = if has_init {
            // init_complete pod (we only reach here past the init route once
            // init_complete): render initContainerStatuses (every init
            // container Terminated exit 0) + Initialized=True alongside the app
            // status. The init records hold the succeeded init containers; we
            // build their typed statuses from the manifest order so a kubectl
            // describe shows the completed init sequence.
            let init_statuses = self.init_statuses_terminated(key, &init_specs).await;
            Self::build_pod_status_with_init(
                value,
                phase,
                &init_statuses,
                &statuses,
                pod_ip.as_deref(),
                /* initialized */ true,
                /* has_init */ true,
            )
        } else {
            Self::build_pod_status(value, phase, &statuses, pod_ip.as_deref())
        };
        // This is the render path that ran the probes, so it is the one that
        // may set or resolve ProbeBlind.
        Self::render_probe_blind_condition(&mut desired, pod_blind.as_ref());
        self.write_pod_status(key, value, &desired, report).await
    }

    /// Build the `initContainerStatuses` array for an init-complete pod — every
    /// init container reported `Terminated{ exit 0 }` (Succeeded), in
    /// `spec.initContainers` order. Reads the recorded init [`ContainerRecord`]
    /// for each container's id + restart count; an init container missing from
    /// the local record (shouldn't happen once `init_complete`, but defensively
    /// handled) is rendered Terminated exit 0 with no id rather than dropped.
    async fn init_statuses_terminated(
        &self,
        key: &ResourceKey,
        init_specs: &[(String, ContainerSpec)],
    ) -> Vec<ContainerStatusOut> {
        let local = self.local.lock().await;
        let init_recs = local.get(key).map(|lp| &lp.init_containers);
        init_specs
            .iter()
            .map(|(cname, _)| {
                let rec = init_recs.and_then(|m| m.get(cname));
                ContainerStatusOut {
                    name: cname.clone(),
                    ready: false,
                    // `init_complete` is latched only after every init
                    // container was OBSERVED to exit 0, so this is that
                    // observation replayed, not a default.
                    state: ContainerState::terminated(crate::cri::ExitDisposition::Code(0)),
                    container_id: rec.map(|r| r.container_id.clone()),
                    restart_count: rec.map_or(0, |r| r.restart_count),
                }
            })
            .collect()
    }

    /// Build a single init container's [`ContainerSpec`] ready to start:
    /// stamps the pod-level Service aliases + the resolved volume mounts (init
    /// containers may mount volumes exactly like app containers). The base spec
    /// already carries the disambiguating `<ns>_<pod>_init-<cname>` backend
    /// name from [`Self::pod_to_init_container_specs`].
    ///
    /// Returns the populated spec, or a typed error if the container's
    /// `volumeMounts[]` reference an undeclared volume (`NoSource`) — the caller
    /// surfaces it (never a fake start).
    fn build_init_spec(
        value: &Value,
        cname: &str,
        base: &ContainerSpec,
        aliases: &[String],
        cluster_ip_hosts: &[String],
        resolved: &BTreeMap<String, MountSource>,
    ) -> Result<ContainerSpec, KubeletError> {
        let mut spec = base.clone();
        spec.network_aliases = aliases.to_vec();
        // An init container resolves Service names too — a migration job that
        // waits on its database is the common shape — so it gets the same
        // ClusterIP map as the app containers.
        spec.host_add = cluster_ip_hosts.to_vec();
        if let Some(cjson) = Self::container_json_in(value, "initContainers", cname) {
            spec.mounts = container_mounts(cjson, resolved)
                .and_then(|mounts| prepare_sub_paths(&mounts).map(|()| mounts))
                .map_err(|e| KubeletError::InvalidPod {
                    pod: cname.to_string(),
                    reason: format!("init container volume: {e}"),
                })?;
        }
        Ok(spec)
    }

    /// Start ONE init container (the spec already carries its name/aliases/
    /// mounts) and record it under [`LocalPod::init_containers`] with a fresh
    /// (zero) restart count + default (empty) probe state — no init container
    /// carries probes here, sidecars included (see [`LocalPod`]). Returns the
    /// new container's status.
    ///
    /// Started through [`Self::launch`], so it needs a permit from the init
    /// container's start curve like any other start.
    ///
    /// # Errors
    ///
    /// [`LaunchFailed`]: the runtime refused the start.
    async fn start_init_container(
        &self,
        key: &ResourceKey,
        cname: &str,
        spec: &ContainerSpec,
        restart_count: u32,
        permit: crate::backoff::StartPermit,
        resolved: &BTreeMap<String, MountSource>,
    ) -> Result<crate::backend::ContainerStatus, LaunchFailed> {
        let status = self.launch(permit, spec).await?;
        let mut local = self.local.lock().await;
        let entry = local
            .entry(key.clone())
            .or_insert_with(|| LocalPod::of(&spec.pod.uid));
        // The pod's volumes were materialized for this container too; a pod
        // deleted mid-init owes their removal as much as a running one.
        entry
            .volume_teardowns
            .extend(teardowns_of(&spec.pod.uid, resolved));
        entry.init_containers.insert(
            cname.to_string(),
            ContainerRecord {
                container_id: status.container_id.clone(),
                restart_count,
                // No init container carries probes here. Upstream probes a
                // native sidecar; engenho does not yet (see `LocalPod`).
                probes: ContainerProbes::default(),
                // Init containers are not subject to CrashLoopBackOff here:
                // the init sequence has its own ordering, and an entry it does
                // not read would be a field nobody consults.
                crash_backoff: None,
                down: None,
                mounts: spec.mounts.clone(),
            },
        );
        Ok(status)
    }

    /// Look up a single `spec.<key>[i]` JSON object (generalized
    /// [`Self::container_json`] over the spec key so init containers resolve
    /// their `volumeMounts[]` from `spec.initContainers[i]`).
    fn container_json_in<'a>(pod: &'a Value, spec_key: &str, cname: &str) -> Option<&'a Value> {
        let containers = pod.get("spec")?.get(spec_key)?.as_array()?;
        containers
            .iter()
            .enumerate()
            .find(|(i, c)| logical_container_name(*i, c) == cname)
            .map(|(_, c)| c)
    }

    /// INIT reconcile — the I/O driver over the pure
    /// [`crate::lifecycle::next_init_action`] sequencer. NO probes (none on a
    /// classic init container upstream either; a native sidecar's are a gap
    /// here, see [`LocalPod`]). Polls each init container's recorded
    /// state, builds the ORDERED `Vec<ContainerObservation>` (Waiting if not
    /// yet recorded, Running if up, Terminated{exit} if exited), asks the pure
    /// sequencer for the next [`InitAction`], and acts:
    ///
    ///   * `AwaitInit{index}` — ensure init[index] is started (start it if not
    ///     in the record) or restarted (if it Terminated with a restartable
    ///     exit under the policy: stop+remove the old, start fresh, bump the
    ///     restart count). Status = Pending + initContainerStatuses +
    ///     Initialized=False; arm a near requeue so the next tick advances.
    ///   * `AwaitInit{blocked_on: None}` — every regular init container has
    ///     succeeded and only sidecars were (re)started. Once each of them has
    ///     started at least once, initialization is over: exactly as
    ///     `Complete`. A sidecar that has never started holds the pod in the
    ///     Pending render above.
    ///   * `InitFailed` — phase Failed + initContainerStatuses +
    ///     Initialized=False; latch (do NOT start app containers).
    ///   * `Complete` — [`Self::finish_init`]: latch `init_complete`, then
    ///     start the app containers via the normal start path (which now
    ///     routes past init) and render the full status.
    async fn reconcile_init(
        &self,
        key: &ResourceKey,
        value: &Value,
        init_specs: &[(String, ContainerSpec)],
        report: &mut ReconcileReport,
        soonest_requeue: &mut Option<Duration>,
    ) -> Result<(), ControllerError> {
        let restart_policy = Self::pod_restart_policy(value);
        let namespace = key.namespace.as_deref().unwrap_or("default");

        // Compute pod-level Service aliases + resolve volume mounts ONCE (init
        // containers earn the same aliases + may mount the pod's volumes). A
        // volume-resolution error writes the pod Pending with the typed reason
        // + arms a requeue (the no-silent-wrong-answer path), exactly like the
        // app-start path.
        let (aliases, cluster_ip_hosts) = self.service_name_resolution(value, namespace).await;
        let cnames: Vec<String> = init_specs.iter().map(|(c, _)| c.clone()).collect();
        let Some(resolved) = self
            .resolve_or_pending(key, value, namespace, &cnames, report, soonest_requeue)
            .await?
        else {
            return Ok(());
        };

        // Build the ORDERED observations from the recorded init state + a poll.
        let lp = self
            .local
            .lock()
            .await
            .get(key)
            .cloned()
            .unwrap_or_default();
        let mut observations: Vec<ContainerObservation> = Vec::with_capacity(init_specs.len());
        for (cname, spec) in init_specs {
            // Every observation carries the kind so the fold can tell a
            // sidecar from a regular init container — without it the fold is
            // correct code reading uniformly-Regular input, i.e. the old
            // behaviour with extra steps.
            let mark = |o: ContainerObservation| {
                let o = if spec.init_kind.is_sidecar() {
                    o.as_sidecar()
                } else {
                    o
                };
                // A RECORD existing means this container has been started
                // before, which `state` alone cannot say.
                o.with_ever_started(lp.init_containers.contains_key(cname))
            };
            match lp.init_containers.get(cname) {
                None => observations.push(mark(ContainerObservation::waiting(cname))),
                Some(record) => match self.poll(&record.container_id).await {
                    Ok(Polled::Running(_)) => {
                        observations.push(mark(ContainerObservation::running(
                            cname,
                            &record.container_id,
                            record.restart_count,
                        )));
                    }
                    // Exited, or lost by the backend (an Unknown exit): the
                    // sequencer restarts it under the policy or fails the pod
                    // — a lost init container is not re-run under `Never`.
                    Ok(Polled::Down { exit: polled, .. }) => {
                        // An init container that exited 0 and is then lost by
                        // the runtime has still succeeded (`SeenDown`).
                        let (seen, _) = self
                            .note_down(key, cname, LocalPod::inits, record, polled, self.now())
                            .await;
                        observations.push(mark(ContainerObservation::terminated(
                            cname,
                            &record.container_id,
                            seen.exit,
                            record.restart_count,
                        )));
                    }
                    Err(cause) => {
                        // The sequence cannot be advanced on a guess: acting
                        // on a fabricated Waiting would (re)start a container
                        // that may be running. Nothing moves, nothing is
                        // written; the next tick polls again.
                        let unseen = Unseen {
                            container: cname.clone(),
                            cause,
                        };
                        warn!(pod = %key.label(), %unseen, "init sequence held");
                        report.objects_skipped += 1;
                        return Ok(());
                    }
                },
            }
        }

        match crate::lifecycle::next_init_action(restart_policy, &observations) {
            crate::lifecycle::InitAction::Complete => {
                // Every regular init container Succeeded and every sidecar
                // has started and is not down.
                self.finish_init(key, value, init_specs.len(), report, soonest_requeue)
                    .await
            }
            crate::lifecycle::InitAction::InitFailed { index, exit } => {
                // Terminal init failure (an unsuccessful exit under
                // restartPolicy:Never) → pod Failed; app containers never
                // start. Render the init statuses (the failed one Terminated
                // with its exit) + Initialized False. Latch (no app start,
                // init_complete stays false).
                warn!(
                    pod = %key.label(),
                    index,
                    %exit,
                    "init container failed terminally; pod Failed (app never starts)"
                );
                let init_statuses = self.init_statuses_observed(&observations);
                let desired = Self::build_pod_status_with_init(
                    value,
                    engenho_types::curated_enums::PodPhase::Failed,
                    &init_statuses,
                    &[],
                    None,
                    /* initialized */ false,
                    /* has_init */ true,
                );
                self.write_pod_status(key, value, &desired, report).await
            }
            crate::lifecycle::InitAction::AwaitInit { start, blocked_on } => {
                // ── ★ `start` IS A SET NOW, NOT ONE INDEX ────────────────────
                // Before native sidecars, `AwaitInit { index }` meant both
                // "ensure index is started" and "start nothing after it" —
                // with sidecars those separate. `start` carries every index
                // that must be running this tick (the sidecars cleared so far,
                // plus whichever container the sequence is gated on), and
                // `blocked_on` says whether anything still blocks at all.
                let mut pod_ip = None;
                for &index in &start {
                    let (cname, base_spec) = &init_specs[index];
                    let ip = self
                        .advance_active_init(
                            key,
                            value,
                            index,
                            cname,
                            base_spec,
                            &aliases,
                            &cluster_ip_hosts,
                            &resolved,
                            &lp,
                            report,
                        )
                        .await?;
                    pod_ip = pod_ip.or(ip);
                }
                // ── ★ NOTHING BLOCKS: INITIALIZATION ENDS HERE TOO ─────────
                // `blocked_on: None` means every REGULAR init container has
                // succeeded and only sidecars were (re)started. This arm used
                // to latch `init_complete` and return. Every later tick then
                // took the running-pod path, which observes app containers
                // but never starts one, so a pod whose last init container
                // was a sidecar sat Pending forever with its app containers
                // never started. It ends initialization the same way
                // `Complete` does, through the one function that does it.
                //
                // Gated on each of those sidecars having STARTED (KEP-753):
                // one whose start failed has no record, so it holds the pod
                // Pending below and is retried next tick. Latching over it
                // would report Initialized=True for a sidecar that never ran
                // and would never retry it, since init is not revisited once
                // latched.
                if blocked_on.is_none() {
                    match self.first_never_started(key, init_specs, &start).await {
                        None => {
                            return self
                                .finish_init(key, value, init_specs.len(), report, soonest_requeue)
                                .await;
                        }
                        Some(cname) => debug!(
                            pod = %key.label(),
                            container = %cname,
                            "sidecar has not started; app containers wait"
                        ),
                    }
                }

                // Re-read the (possibly just-updated) init records so the
                // rendered initContainerStatuses reflect the freshly-started /
                // restarted container.
                let init_statuses = match self.init_statuses_current(key, init_specs).await {
                    Ok(statuses) => statuses,
                    Err(unseen) => {
                        warn!(pod = %key.label(), %unseen, "pod status withheld");
                        report.objects_skipped += 1;
                        let next =
                            soonest_requeue.map_or(MIN_PROBE_REQUEUE, |d| d.min(MIN_PROBE_REQUEUE));
                        *soonest_requeue = Some(next);
                        return Ok(());
                    }
                };
                let desired = Self::build_pod_status_with_init(
                    value,
                    engenho_types::curated_enums::PodPhase::Pending,
                    &init_statuses,
                    &[],
                    pod_ip.as_deref(),
                    /* initialized */ false,
                    /* has_init */ true,
                );
                self.write_pod_status(key, value, &desired, report).await?;

                // Arm a near requeue so the next tick advances the sequence
                // (the probe-cadence requeue floor).
                let next = soonest_requeue.map_or(MIN_PROBE_REQUEUE, |d| d.min(MIN_PROBE_REQUEUE));
                *soonest_requeue = Some(next);
                Ok(())
            }
        }
    }

    /// ★ THE ONE PLACE INITIALIZATION ENDS. Latch `init_complete`, then run
    /// the start path, which now routes past init, so the app containers
    /// start and the full status (initContainerStatuses + Initialized=True)
    /// renders in this same tick.
    ///
    /// Every sequencer outcome that means "initialized" comes through here.
    /// Latching without starting strands the pod: no later tick starts an app
    /// container, because a pod with a record takes the running-pod path,
    /// which observes containers and never starts one.
    async fn finish_init(
        &self,
        key: &ResourceKey,
        value: &Value,
        init_containers: usize,
        report: &mut ReconcileReport,
        soonest_requeue: &mut Option<Duration>,
    ) -> Result<(), ControllerError> {
        self.local
            .lock()
            .await
            .entry(key.clone())
            .or_insert_with(|| LocalPod::of(pod_uid(value)))
            .init_complete = true;
        report.objects_changed += 1;
        debug!(
            pod = %key.label(),
            init_containers,
            "kubelet init sequence complete; starting app containers"
        );
        // Box the recursive call: reconcile_init → finish_init →
        // start_bound_pod → (init_complete now true) → app path. Boxing breaks
        // the infinitely-sized async future (E0733).
        Box::pin(self.start_bound_pod(key, value, report, soonest_requeue)).await
    }

    /// The first of the init containers at `indices` that has never started,
    /// or `None` when every one has run at least once. A record in
    /// [`LocalPod::init_containers`] is written only by a start that
    /// succeeded, so its presence is exactly "started at least once".
    async fn first_never_started(
        &self,
        key: &ResourceKey,
        init_specs: &[(String, ContainerSpec)],
        indices: &[usize],
    ) -> Option<String> {
        let local = self.local.lock().await;
        let started = local.get(key).map(|lp| &lp.init_containers);
        indices
            .iter()
            .filter_map(|&index| init_specs.get(index))
            .map(|(cname, _)| cname)
            .find(|cname| !started.is_some_and(|records| records.contains_key(*cname)))
            .cloned()
    }

    /// Leave to (re)start init container `cname` now, or `None` — said at
    /// debug and counted as skipped — while its start curve still owes a wait.
    /// The init sequence re-ticks every second while it is pending, so without
    /// this a start that keeps failing is retried every second.
    async fn init_start_permit(
        &self,
        key: &ResourceKey,
        value: &Value,
        cname: &str,
        report: &mut ReconcileReport,
    ) -> Option<crate::backoff::StartPermit> {
        match self.start_permit(key, value, cname).await {
            Ok(permit) => Some(permit),
            Err(held) => {
                debug!(
                    pod = %key.label(),
                    container = %cname,
                    remaining_s = held.remaining.as_secs(),
                    consecutive_failures = held.consecutive_failures,
                    "init container start backing off; not retrying yet"
                );
                report.objects_skipped += 1;
                None
            }
        }
    }

    /// Ensure the active init container (`index`) is started or restarted.
    ///
    ///   * Not yet recorded → start it fresh (`restart_count` 0).
    ///   * Recorded + Terminated with a restartable exit (the sequencer only
    ///     returns `AwaitInit` for a Terminated init container when the policy
    ///     restarts it) → stop+remove the old, start fresh, bump `restart_count`.
    ///   * Recorded + Running → in flight: nothing to do (await its exit).
    ///
    /// Returns the active init container's pod IP when freshly started/restarted
    /// (so the Pending status carries it), else `None`.
    #[allow(clippy::too_many_arguments)]
    async fn advance_active_init(
        &self,
        key: &ResourceKey,
        value: &Value,
        index: usize,
        cname: &str,
        base_spec: &ContainerSpec,
        aliases: &[String],
        cluster_ip_hosts: &[String],
        resolved: &BTreeMap<String, MountSource>,
        lp: &LocalPod,
        report: &mut ReconcileReport,
    ) -> Result<Option<String>, ControllerError> {
        let spec = match Self::build_init_spec(
            value,
            cname,
            base_spec,
            aliases,
            cluster_ip_hosts,
            resolved,
        ) {
            Ok(s) => s,
            Err(e) => {
                warn!(pod = %key.label(), container = %cname, error = %e,
                    "skipping pod: init container references an undeclared volume");
                report.objects_skipped += 1;
                return Ok(None);
            }
        };

        match lp.init_containers.get(cname) {
            None => {
                // Not yet started → start init[index] fresh, when its start
                // curve allows. An init container whose start keeps failing
                // was retried on every tick, and this path re-ticks every
                // second while init is pending.
                let Some(permit) = self.init_start_permit(key, value, cname, report).await else {
                    return Ok(None);
                };
                debug!(
                    pod = %key.label(),
                    container = %cname,
                    index,
                    image = %spec.image,
                    "kubelet starting init container"
                );
                match self
                    .start_init_container(key, cname, &spec, 0, permit, resolved)
                    .await
                {
                    Ok(status) => {
                        report.objects_changed += 1;
                        Ok(status.pod_ip)
                    }
                    Err(e) => {
                        warn!(pod = %key.label(), container = %cname, error = %e,
                            "init container start failed; pod remains Pending");
                        report.objects_skipped += 1;
                        Ok(None)
                    }
                }
            }
            Some(record) => {
                // Recorded. Poll once: a Terminated-but-restartable init
                // container is restarted (stop+remove old, start fresh, bump
                // count); a Running one is awaited (no-op).
                match self.backend.status(&record.container_id).await {
                    Ok(Some(s)) if s.is_running() => Ok(s.pod_ip),
                    Ok(Some(_) | None) => {
                        // Terminated (restartable — the sequencer said
                        // AwaitInit for it) OR vanished → (re)start fresh,
                        // when its start curve allows. Asked BEFORE the old
                        // container is touched: a held restart leaves it.
                        let Some(permit) = self.init_start_permit(key, value, cname, report).await
                        else {
                            return Ok(None);
                        };
                        let new_count = record.restart_count + 1;
                        // Read, not discarded: a replacement must not start
                        // beside an old container that is not gone.
                        if let Err(cause) =
                            Relaunch::clear_old(self.backend.as_ref(), &record.container_id).await
                        {
                            log_old_not_cleared(key, cname, &cause);
                            report.objects_skipped += 1;
                            return Ok(None);
                        }
                        match self
                            .start_init_container(key, cname, &spec, new_count, permit, resolved)
                            .await
                        {
                            Ok(status) => {
                                report.objects_changed += 1;
                                debug!(
                                    pod = %key.label(),
                                    container = %cname,
                                    restart_count = new_count,
                                    "kubelet restarted failed init container (restartPolicy)"
                                );
                                Ok(status.pod_ip)
                            }
                            Err(e) => {
                                warn!(pod = %key.label(), container = %cname, error = %e,
                                    "init container restart failed; retrying next tick");
                                report.objects_skipped += 1;
                                Ok(None)
                            }
                        }
                    }
                    Err(e) => {
                        warn!(pod = %key.label(), container = %cname, error = %e,
                            "init container status poll failed; retrying next tick");
                        report.objects_skipped += 1;
                        Ok(None)
                    }
                }
            }
        }
    }

    /// Render `initContainerStatuses` from the freshly-built observations (used
    /// on the `InitFailed` path so the failed container's exact non-zero exit is
    /// reported).
    fn init_statuses_observed(
        &self,
        observations: &[ContainerObservation],
    ) -> Vec<ContainerStatusOut> {
        observations
            .iter()
            .map(|o| ContainerStatusOut {
                name: o.name.clone(),
                ready: o.ready,
                state: o.state.clone(),
                container_id: o.container_id.clone(),
                restart_count: o.restart_count,
            })
            .collect()
    }

    /// Render `initContainerStatuses` by re-reading the CURRENT init records +
    /// polling each (used on the `AwaitInit` path so the just-started/restarted
    /// active container shows Running, prior ones Terminated exit 0, later ones
    /// Waiting). Order follows `init_specs`.
    ///
    /// # Errors
    /// [`Unseen`] for the first container whose poll failed: there is no
    /// truthful state to render for it, so the caller writes nothing.
    async fn init_statuses_current(
        &self,
        key: &ResourceKey,
        init_specs: &[(String, ContainerSpec)],
    ) -> Result<Vec<ContainerStatusOut>, Unseen> {
        let lp = self
            .local
            .lock()
            .await
            .get(key)
            .cloned()
            .unwrap_or_default();
        let mut out = Vec::with_capacity(init_specs.len());
        for (cname, _spec) in init_specs {
            let status_out = match lp.init_containers.get(cname) {
                None => ContainerStatusOut {
                    name: cname.clone(),
                    ready: false,
                    state: ContainerState::creating(),
                    container_id: None,
                    restart_count: 0,
                },
                Some(record) => {
                    let state = match self.poll(&record.container_id).await {
                        Ok(Polled::Running(_)) => ContainerState::Running,
                        // Exited, or vanished (an Unknown exit) — read with
                        // what this run's record already observed (`SeenDown`).
                        Ok(Polled::Down { exit, .. }) => ContainerState::terminated(
                            Termination::known_after(record.down.map(|seen| seen.exit), exit),
                        ),
                        Err(cause) => {
                            return Err(Unseen {
                                container: cname.clone(),
                                cause,
                            });
                        }
                    };
                    ContainerStatusOut {
                        name: cname.clone(),
                        ready: false,
                        state,
                        container_id: Some(record.container_id.clone()),
                        restart_count: record.restart_count,
                    }
                }
            };
            out.push(status_out);
        }
        Ok(out)
    }

    /// Stream a container's logs. The apiserver's Pod `/log` subresource calls
    /// this in-process (single-node) with the pod's namespace/name + optional
    /// `-c <container>` selector.
    ///
    /// Resolves the container's backend id from the local bookkeeping, then
    /// asks the backend. `container` selects an app or init container (see
    /// [`LocalPod::container_named`]); `None` defaults as
    /// [`Self::container_log_read`] says.
    ///
    /// # Errors
    ///
    /// [`KubeletError::InvalidPod`] when the pod isn't tracked locally (not
    /// running on this node) or the named container doesn't exist;
    /// [`KubeletError::Backend`] on a backend log-read failure. NEVER an
    /// empty-Ok for a missing container.
    pub async fn container_logs(
        &self,
        namespace: &str,
        name: &str,
        container: Option<&str>,
        opts: &LogOptions,
    ) -> Result<String, KubeletError> {
        Ok(self
            .container_log_read(namespace, name, container, opts)
            .await?
            .text)
    }

    /// [`Self::container_logs`], plus the cursor a follow resumes from
    /// ([`crate::backend::LogRead`]).
    ///
    /// With no `container`, the pod's
    /// [`engenho_types::pod::DEFAULT_CONTAINER_ANNOTATION`] names it, else
    /// the first app container in spec order.
    ///
    /// # Errors
    ///
    /// [`KubeletError::InvalidPod`] when the pod is not on this node or the
    /// container is not one of its containers; the backend's error when the
    /// log cannot be read.
    pub async fn container_log_read(
        &self,
        namespace: &str,
        name: &str,
        container: Option<&str>,
        opts: &LogOptions,
    ) -> Result<crate::backend::LogRead, KubeletError> {
        let key = ResourceKey::namespaced("", "v1", "Pod", namespace, name);
        let defaulted = match container {
            Some(c) => Some(c.to_owned()),
            None => self
                .store
                .get(&key)
                .await
                .and_then(|pod| engenho_types::pod::default_container(&pod).map(str::to_owned)),
        };
        let local = self.local.lock().await;
        let lp = local.get(&key).ok_or_else(|| KubeletError::InvalidPod {
            pod: format!("{namespace}/{name}"),
            reason: "pod is not running on this node (no local container record)".into(),
        })?;
        let record = match defaulted.as_deref() {
            Some(c) => lp
                .container_named(c)
                .ok_or_else(|| KubeletError::InvalidPod {
                    pod: format!("{namespace}/{name}"),
                    reason: format!("container {c:?} not found in pod"),
                })?,
            None => match lp.containers.values().collect::<Vec<_>>().as_slice() {
                [only] => *only,
                _ => {
                    return Err(KubeletError::InvalidPod {
                        pod: format!("{namespace}/{name}"),
                        reason: "the pod's spec is unreadable and it has no single container; \
                                 name the container"
                            .into(),
                    });
                }
            },
        };
        let container_id = record.container_id.clone();
        // Drop the lock before the backend await (no lock held across I/O).
        drop(local);
        self.backend.read_log(&container_id, opts).await
    }

    /// The usage of every running app container on this node, as
    /// `PodMetrics` carries it. A container whose backend cannot measure it
    /// carries the reason instead. The first call for a container measures
    /// over [`FIRST_USAGE_WINDOW`]; later calls over the time since the last.
    pub async fn pod_usage(&self) -> Vec<PodUsage> {
        let targets: Vec<(String, String, String, String)> = {
            let local = self.local.lock().await;
            local
                .iter()
                .flat_map(|(key, lp)| {
                    let ns = key.namespace.clone().unwrap_or_default();
                    let pod = key.name.clone();
                    lp.containers
                        .iter()
                        .filter(|(_, r)| !r.container_id.is_empty())
                        .map(move |(c, r)| {
                            (ns.clone(), pod.clone(), c.clone(), r.container_id.clone())
                        })
                })
                .collect()
        };
        let mut rates: BTreeMap<String, Result<crate::usage::Usage, String>> = BTreeMap::new();
        let mut first = Vec::new();
        for (_, _, _, id) in &targets {
            match self.sample(id).await {
                Sampled::Rate(u) => {
                    rates.insert(id.clone(), Ok(u));
                }
                Sampled::First => first.push(id.clone()),
                Sampled::Unmeasurable(why) => {
                    rates.insert(id.clone(), Err(why));
                }
            }
        }
        if !first.is_empty() {
            tokio::time::sleep(FIRST_USAGE_WINDOW).await;
            for id in first {
                let r = match self.sample(&id).await {
                    Sampled::Rate(u) => Ok(u),
                    Sampled::First => Err("the container restarted while it was measured".into()),
                    Sampled::Unmeasurable(why) => Err(why),
                };
                rates.insert(id, r);
            }
        }
        let live: std::collections::HashSet<String> = targets
            .iter()
            .map(|t| t.3.clone())
            .chain([NODE_USAGE_KEY.to_owned()])
            .collect();
        self.usage.retain(&live);
        let mut pods: BTreeMap<(String, String), Vec<ContainerUsage>> = BTreeMap::new();
        for (ns, pod, name, id) in targets {
            let usage = rates
                .remove(&id)
                .unwrap_or_else(|| Err("no reading was taken".into()));
            pods.entry((ns, pod))
                .or_default()
                .push(ContainerUsage { name, usage });
        }
        pods.into_iter()
            .map(|((namespace, name), containers)| PodUsage {
                namespace,
                name,
                containers,
            })
            .collect()
    }

    /// This node's usage, or why it is unmeasurable.
    ///
    /// # Errors
    ///
    /// The reason the node cannot be measured.
    pub async fn node_usage(&self) -> Result<crate::usage::Usage, String> {
        let take = || match crate::usage::node_reading() {
            crate::usage::Reading::Measured(c) => Ok(self.usage.observe(
                NODE_USAGE_KEY,
                Instant::now(),
                std::time::SystemTime::now(),
                c,
            )),
            crate::usage::Reading::Unmeasurable(why) => Err(why),
        };
        if let Some(u) = take()? {
            return Ok(u);
        }
        tokio::time::sleep(FIRST_USAGE_WINDOW).await;
        take()?.ok_or_else(|| "the node's CPU counter went backwards".to_owned())
    }

    async fn sample(&self, container_id: &str) -> Sampled {
        match self.backend.usage(container_id).await {
            Ok(crate::usage::Reading::Measured(c)) => match self.usage.observe(
                container_id,
                Instant::now(),
                std::time::SystemTime::now(),
                c,
            ) {
                Some(u) => Sampled::Rate(u),
                None => Sampled::First,
            },
            Ok(crate::usage::Reading::Unmeasurable(why)) => Sampled::Unmeasurable(why),
            Err(e) => Sampled::Unmeasurable(e.to_string()),
        }
    }

    /// Write a computed Pod `status` via the shared item-5 CAS primitive.
    /// A `Conflict` is benign (the operator raced a spec change) — dropped;
    /// the next wake recomputes. Only a committed write bumps
    /// `objects_changed`.
    ///
    /// When the parent has no parseable `resourceVersion` yet (freshly
    /// minted, not re-listed), `write_status_cas` skips the CAS write
    /// rather than issuing an unconditional one — that `NoChange` is a
    /// genuine no-op here too (the next watch-wake re-reads fresh state).
    async fn write_pod_status(
        &self,
        key: &ResourceKey,
        parent: &Value,
        desired: &Value,
        report: &mut ReconcileReport,
    ) -> Result<(), ControllerError> {
        // Defensive symmetry with the rest of the controller suite: if the
        // parent carries no resourceVersion this tick, write_status_cas
        // already skips — but logging here keeps the gap observable.
        if resource_version_of(parent).is_none() {
            debug!(
                pod = %key.label(),
                "pod has no resourceVersion this tick; status write deferred"
            );
        }
        if write_status_cas(&self.store, key, parent, desired)
            .await?
            .changed()
        {
            report.objects_changed += 1;
        }
        Ok(())
    }
}

#[cfg(test)]
mod env_resolution_tests {
    use super::Kubelet;
    use serde_json::json;
    use std::collections::BTreeMap;

    fn pod() -> serde_json::Value {
        json!({
            "metadata": { "name": "pangea-operator-abc", "namespace": "pangea-system",
                          "uid": "11111111-2222-3333-4444-555555555555" },
            "spec": { "nodeName": "cid", "serviceAccountName": "pangea-operator" },
            "status": { "podIP": "10.42.0.7", "hostIP": "192.168.1.10" }
        })
    }

    /// The exact value that stopped Flux: an unexpanded `$(RUNTIME_NAMESPACE)`
    /// reached the container as literal text, so kustomize-controller asked
    /// for a hostname containing `$(…)` and fetched nothing.
    #[test]
    fn a_dollar_paren_reference_expands_from_an_earlier_variable() {
        let mut defined = BTreeMap::new();
        defined.insert("RUNTIME_NAMESPACE".to_string(), "flux-system".to_string());
        assert_eq!(
            crate::env_ref::expand_env_refs(
                "http://source-controller.$(RUNTIME_NAMESPACE).svc.cluster.local.",
                &defined
            ),
            "http://source-controller.flux-system.svc.cluster.local."
        );
    }

    /// `$$` is the escape for a literal `$`. Without it, a password or a shell
    /// snippet carrying `$$` would be silently rewritten.
    #[test]
    fn a_doubled_dollar_is_an_escape_not_a_reference() {
        let defined = BTreeMap::new();
        assert_eq!(
            crate::env_ref::expand_env_refs("cost is $$5", &defined),
            "cost is $5"
        );
        assert_eq!(
            crate::env_ref::expand_env_refs("$$(NOT_A_REF)", &defined),
            "$(NOT_A_REF)"
        );
    }

    /// An unresolvable reference is left EXACTLY as written. Blanking it would
    /// turn a typo into a silently-empty hostname, which is strictly harder to
    /// debug than seeing the text that was asked for.
    #[test]
    fn an_unresolvable_reference_is_left_verbatim_never_blanked() {
        let defined = BTreeMap::new();
        assert_eq!(
            crate::env_ref::expand_env_refs("host.$(MISSING).local", &defined),
            "host.$(MISSING).local"
        );
    }

    /// A bare `$` and an unclosed `$(` are not references and must survive.
    #[test]
    fn a_bare_dollar_is_not_a_reference() {
        let defined = BTreeMap::new();
        assert_eq!(crate::env_ref::expand_env_refs("100$", &defined), "100$");
        assert_eq!(
            crate::env_ref::expand_env_refs("$(unclosed", &defined),
            "$(unclosed"
        );
        assert_eq!(crate::env_ref::expand_env_refs("a $ b", &defined), "a $ b");
    }

    /// Multi-byte text must survive byte-wise scanning — emitting bytes rather
    /// than characters would split a codepoint and produce invalid UTF-8.
    #[test]
    fn multibyte_text_is_not_corrupted() {
        let mut defined = BTreeMap::new();
        defined.insert("NS".to_string(), "café".to_string());
        assert_eq!(
            crate::env_ref::expand_env_refs("日本語-$(NS)-日本語", &defined),
            "日本語-café-日本語"
        );
    }

    /// Several references in one value, and a reference whose value itself
    /// contains `$(` — which must NOT be re-expanded (upstream substitutes
    /// once, so a value carrying a reference is data, not a further lookup).
    #[test]
    fn expansion_is_single_pass() {
        let mut defined = BTreeMap::new();
        defined.insert("A".to_string(), "$(B)".to_string());
        defined.insert("B".to_string(), "final".to_string());
        assert_eq!(crate::env_ref::expand_env_refs("$(A)", &defined), "$(B)");
        assert_eq!(
            crate::env_ref::expand_env_refs("$(A)/$(B)", &defined),
            "$(B)/final"
        );
    }

    fn resolve(entry: serde_json::Value) -> Result<(String, String), super::KubeletError> {
        let sources: BTreeMap<(String, String), serde_json::Value> = BTreeMap::new();
        Kubelet::resolve_env_entry(
            "pangea-system",
            "pangea-operator-abc",
            &pod(),
            "main",
            &entry,
            &sources,
        )
    }

    /// A pod shaped like Flux's controllers: one container declaring both
    /// limits, which is what `resourceFieldRef` reads.
    fn pod_with_resources() -> serde_json::Value {
        json!({
            "metadata": { "name": "helm-controller-1", "namespace": "flux-system" },
            "spec": { "containers": [ {
                "name": "manager",
                "image": "ghcr.io/fluxcd/helm-controller:v1.4.5",
                "resources": {
                    "limits": { "cpu": "1", "memory": "1Gi" },
                    "requests": { "cpu": "500m", "memory": "64Mi" }
                }
            } ] }
        })
    }

    fn resolve_in(
        pod: &serde_json::Value,
        container: &str,
        entry: serde_json::Value,
    ) -> Result<(String, String), super::KubeletError> {
        let sources: BTreeMap<(String, String), serde_json::Value> = BTreeMap::new();
        Kubelet::resolve_env_entry(
            "flux-system",
            "helm-controller-1",
            pod,
            container,
            &entry,
            &sources,
        )
    }

    /// THE ONE FLUX NEEDS. Every Flux controller sets GOMEMLIMIT from
    /// `limits.memory` via the downward API. Until this resolved, all three
    /// were refused at admission and the kubelet retried them EVERY TICK —
    /// measured on rio 2026-09-15: 273 `invalid manifest` warnings in three
    /// minutes, engenho pinned near 126% CPU, node readiness flapping to
    /// Unknown, and a single Secret write taking 70s. Three unadmittable pods
    /// degraded the whole apiserver.
    #[test]
    fn gomemlimit_from_limits_memory_resolves_in_bytes() {
        assert_eq!(
            resolve_in(
                &pod_with_resources(),
                "manager",
                json!({
                    "name": "GOMEMLIMIT",
                    "valueFrom": { "resourceFieldRef": {
                        "containerName": "manager", "resource": "limits.memory"
                    } }
                })
            )
            .unwrap(),
            ("GOMEMLIMIT".to_string(), "1073741824".to_string()),
            "1Gi must render as BYTES — a Go runtime acts on this number"
        );
    }

    /// `containerName` is OPTIONAL and defaults to the enclosing container.
    /// Flux omits it, so an implementation that required it would still
    /// refuse every Flux pod while looking correct against an explicit test.
    #[test]
    fn an_omitted_container_name_means_the_enclosing_container() {
        assert_eq!(
            resolve_in(
                &pod_with_resources(),
                "manager",
                json!({
                    "name": "GOMEMLIMIT",
                    "valueFrom": { "resourceFieldRef": { "resource": "limits.memory" } }
                })
            )
            .unwrap()
            .1,
            "1073741824"
        );
    }

    /// Upstream reports cpu in CORES and rounds UP, so `500m` with the
    /// default divisor is 1, not 0. A zero here would be acted on.
    #[test]
    fn cpu_is_reported_in_whole_cores_rounded_up() {
        assert_eq!(
            resolve_in(
                &pod_with_resources(),
                "manager",
                json!({
                    "name": "GOMAXPROCS",
                    "valueFrom": { "resourceFieldRef": { "resource": "requests.cpu" } }
                })
            )
            .unwrap()
            .1,
            "1",
            "500m must round UP to 1 core, never down to 0"
        );
    }

    /// An explicit divisor scales in the resource's own unit.
    #[test]
    fn a_divisor_scales_in_the_resources_unit() {
        assert_eq!(
            resolve_in(
                &pod_with_resources(),
                "manager",
                json!({
                    "name": "MEM_MI",
                    "valueFrom": { "resourceFieldRef": {
                        "resource": "limits.memory", "divisor": "1Mi"
                    } }
                })
            )
            .unwrap()
            .1,
            "1024"
        );
    }

    /// A reference to a resource the container does not declare REFUSES.
    /// Upstream falls back to the node's allocatable; we do not have that
    /// here, and substituting 0 would hand a Go runtime a GOMEMLIMIT it would
    /// thrash on. Refusing by name is the honest answer.
    #[test]
    fn an_undeclared_resource_refuses_rather_than_substituting() {
        let err = resolve_in(
            &pod_with_resources(),
            "manager",
            json!({
                "name": "EPH",
                "valueFrom": { "resourceFieldRef": {
                    "resource": "limits.ephemeral-storage"
                } }
            }),
        )
        .expect_err("must not invent a value");
        assert!(err.to_string().contains("declares none"), "{err}");
    }

    /// THE REGRESSION. Every one of these used to VANISH — the extractor
    /// required a literal `value` key, so `valueFrom` entries were dropped
    /// with no error and no Pending reason. `leader.rs` reads `POD_NAME`, so
    /// leader election degraded silently on a healthy-looking pod.
    #[test]
    fn downward_api_entries_no_longer_vanish() {
        for (path, expected) in [
            ("metadata.name", "pangea-operator-abc"),
            ("metadata.namespace", "pangea-system"),
            ("metadata.uid", "11111111-2222-3333-4444-555555555555"),
            ("spec.nodeName", "cid"),
            ("spec.serviceAccountName", "pangea-operator"),
            ("status.podIP", "10.42.0.7"),
            ("status.hostIP", "192.168.1.10"),
        ] {
            let (k, v) = resolve(json!({
                "name": "VAR", "valueFrom": { "fieldRef": { "fieldPath": path } }
            }))
            .unwrap_or_else(|e| panic!("{path} must resolve, got {e}"));
            assert_eq!(k, "VAR");
            assert_eq!(v, expected, "wrong value for {path}");
        }
    }

    /// A literal value still wins and is unchanged.
    #[test]
    fn a_literal_value_is_passed_through() {
        assert_eq!(
            resolve(json!({ "name": "LOG_LEVEL", "value": "debug" })).unwrap(),
            ("LOG_LEVEL".to_string(), "debug".to_string())
        );
    }

    /// Upstream treats `{name: FOO}` with no value as the empty string.
    /// This is semantics, not a fallback — do not "fix" it into an error.
    #[test]
    fn a_bare_name_is_the_empty_string_not_an_omission() {
        assert_eq!(
            resolve(json!({ "name": "EMPTY" })).unwrap(),
            ("EMPTY".to_string(), String::new())
        );
    }

    /// An unsupported SOURCE must fail loudly and name itself. Starting a
    /// container without its credentials is the failure mode this whole
    /// function exists to prevent.
    ///
    /// ★ CHANGED 2026-09-15: this used to assert that `resourceFieldRef` was
    /// unsupported. It is now IMPLEMENTED (Flux needs it for GOMEMLIMIT), so
    /// asserting its refusal would pin the very gap that broke the cluster.
    /// The invariant under test is unchanged — an unknown source still
    /// refuses and still names the variable — only the example moved to a
    /// source that genuinely remains unsupported.
    #[test]
    fn an_unsupported_source_refuses_and_names_itself() {
        let err = resolve(json!({
            "name": "CPU_LIMIT",
            "valueFrom": { "someFutureRef": { "resource": "limits.cpu" } }
        }))
        .expect_err("an unresolvable source must not be silently dropped");
        let msg = err.to_string();
        assert!(
            msg.contains("not supported yet"),
            "error must say the source is unsupported: {msg}"
        );
        assert!(
            msg.contains("CPU_LIMIT"),
            "error must name the variable: {msg}"
        );
    }

    /// A `secretKeyRef` resolves when the caller pre-fetched the Secret.
    /// The Secret's `data` values are base64; the kubelet decodes into utf-8.
    #[test]
    fn a_secret_key_ref_resolves_when_prefetched() {
        use base64::Engine as _;
        let enc = base64::engine::general_purpose::STANDARD.encode("hunter2");
        let mut sources: BTreeMap<(String, String), serde_json::Value> = BTreeMap::new();
        sources.insert(
            ("Secret".to_string(), "pg-app".to_string()),
            json!({ "data": { "password": enc } }),
        );
        let (k, v) = Kubelet::resolve_env_entry(
            "pangea-system",
            "pangea-operator-abc",
            &pod(),
            "main",
            &json!({
                "name": "PGPASSWORD",
                "valueFrom": { "secretKeyRef": { "name": "pg-app", "key": "password" } }
            }),
            &sources,
        )
        .unwrap();
        assert_eq!(k, "PGPASSWORD");
        assert_eq!(v, "hunter2");
    }

    /// A `configMapKeyRef` resolves plaintext from `data`.
    #[test]
    fn a_config_map_key_ref_resolves_when_prefetched() {
        let mut sources: BTreeMap<(String, String), serde_json::Value> = BTreeMap::new();
        sources.insert(
            ("ConfigMap".to_string(), "app-cfg".to_string()),
            json!({ "data": { "level": "debug" } }),
        );
        let (k, v) = Kubelet::resolve_env_entry(
            "pangea-system",
            "pangea-operator-abc",
            &pod(),
            "main",
            &json!({
                "name": "LOG_LEVEL",
                "valueFrom": { "configMapKeyRef": { "name": "app-cfg", "key": "level" } }
            }),
            &sources,
        )
        .unwrap();
        assert_eq!(k, "LOG_LEVEL");
        assert_eq!(v, "debug");
    }

    /// A missing non-optional Secret is a typed `InvalidPod` naming the object.
    #[test]
    fn a_missing_secret_is_a_typed_invalid_pod() {
        let err = resolve(json!({
            "name": "PGPASSWORD",
            "valueFrom": { "secretKeyRef": { "name": "pg-app", "key": "password" } }
        }))
        .expect_err("a missing non-optional Secret must fail loudly");
        let msg = err.to_string();
        assert!(msg.contains("Secret"), "error must name the kind: {msg}");
        assert!(msg.contains("pg-app"), "error must name the object: {msg}");
    }

    /// An optional missing Secret resolves to empty — upstream semantics.
    #[test]
    fn an_optional_missing_secret_resolves_empty() {
        let (k, v) = resolve(json!({
            "name": "PGPASSWORD",
            "valueFrom": { "secretKeyRef": {
                "name": "pg-app",
                "key": "password",
                "optional": true
            } }
        }))
        .expect("an optional missing Secret is not an error");
        assert_eq!(k, "PGPASSWORD");
        assert_eq!(v, "");
    }

    /// An unknown fieldRef path fails and lists what IS supported, rather
    /// than resolving to empty — which would be indistinguishable from a
    /// legitimately-empty value.
    #[test]
    fn an_unknown_fieldref_path_refuses_and_lists_the_supported_set() {
        let err = resolve(json!({
            "name": "WAT", "valueFrom": { "fieldRef": { "fieldPath": "spec.hostNetwork" } }
        }))
        .expect_err("an unknown fieldPath must not resolve to empty");
        let msg = err.to_string();
        assert!(
            msg.contains("spec.hostNetwork"),
            "must name the bad path: {msg}"
        );
        assert!(
            msg.contains("metadata.name"),
            "must list the supported set: {msg}"
        );
    }

    /// A KNOWN path that is not yet populated resolves to empty rather
    /// than failing. status.podIP is absent before the sandbox exists, and
    /// refusing there would make a legal pod permanently unadmittable on a
    /// timing detail.
    #[test]
    fn a_known_but_unpopulated_path_resolves_empty() {
        let bare = json!({ "metadata": { "name": "p", "namespace": "n" } });
        let sources: BTreeMap<(String, String), serde_json::Value> = BTreeMap::new();
        let (_, v) = Kubelet::resolve_env_entry(
            "n",
            "p",
            &bare,
            "main",
            &json!({ "name": "POD_IP", "valueFrom": { "fieldRef": { "fieldPath": "status.podIP" } } }),
            &sources,
        )
        .expect("a known-but-unset path is not an error");
        assert_eq!(v, "");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn discord_provider_pod(args: Option<Vec<&str>>) -> Value {
        let mut c = json!({
            "name": "run",
            "image": "ghcr.io/pleme-io/lava-discord-provider:v2.7.0",
            "command": ["/bin/terraform-provider-discord"]
        });
        if let Some(a) = args {
            c["args"] = json!(a);
        }
        json!({"spec": {"containers": [c]}})
    }

    #[test]
    fn a_k8s_command_replaces_the_image_entrypoint_on_the_libpod_wire() {
        let specs = Kubelet::pod_to_container_specs(
            "lava-operator",
            "dprovtest-637ef1df01-0",
            &discord_provider_pod(None),
            &BTreeMap::new(),
        )
        .unwrap();
        let body =
            serde_json::to_value(crate::podman_api::create_request(&specs[0].1, None)).unwrap();
        assert_eq!(
            body.get("entrypoint"),
            Some(&json!(["/bin/terraform-provider-discord"])),
            "{body}"
        );
        assert_eq!(body.get("command"), None, "{body}");
    }

    #[test]
    fn a_k8s_command_replaces_the_image_entrypoint_on_the_podman_cli() {
        let specs = Kubelet::pod_to_container_specs(
            "lava-operator",
            "dprovtest-637ef1df01-0",
            &discord_provider_pod(Some(vec!["-debug"])),
            &BTreeMap::new(),
        )
        .unwrap();
        let argv = crate::backend::PodmanBackend::new().run_argv(&specs[0].1);
        let ep = argv
            .iter()
            .position(|a| a == "--entrypoint")
            .expect("--entrypoint");
        assert_eq!(argv[ep + 1], r#"["/bin/terraform-provider-discord"]"#);
        let img = argv
            .iter()
            .position(|a| a == "ghcr.io/pleme-io/lava-discord-provider:v2.7.0")
            .unwrap();
        assert_eq!(&argv[img + 1..], ["-debug"]);
    }

    #[test]
    fn k8s_args_alone_keep_the_image_entrypoint() {
        let pod = json!({"spec": {"containers": [
            {"name": "c", "image": "i", "args": ["--serve"]}
        ]}});
        let specs = Kubelet::pod_to_container_specs("ns", "p", &pod, &BTreeMap::new()).unwrap();
        let body =
            serde_json::to_value(crate::podman_api::create_request(&specs[0].1, None)).unwrap();
        assert_eq!(body.get("entrypoint"), None, "{body}");
        assert_eq!(body.get("command"), Some(&json!(["--serve"])), "{body}");
    }

    #[test]
    fn pod_identity_survives_the_pod_path_unfused() {
        // A present-but-empty identity would be WORSE than none: a consumer
        // would read `is_present()` as a contract and get a sandbox keyed on
        // "". So assert the values, not the field.
        //
        // The names are chosen to contain the separator on purpose. Joined,
        // "my_ns_my_pod_my_container" cannot be split back — which pod is it,
        // `my/ns_my/pod_my/container` or `my/ns_my_pod/my/container`? The point
        // of carrying identity is that nobody has to answer that.
        let pod = json!({
            "metadata": {"uid": "0e1f-CAFE"},
            "spec": {"containers": [{"name": "my_container", "image": "i"}]}
        });
        let specs =
            Kubelet::pod_to_container_specs("my_ns", "my_pod", &pod, &BTreeMap::new()).unwrap();
        let (_, spec) = &specs[0];
        assert_eq!(spec.name, "my_ns_my_pod_my_container", "the lossy join");
        assert_eq!(spec.name.split('_').count(), 6, "6 pieces, 3 fields");
        assert!(spec.pod.is_present());
        assert_eq!(spec.pod.namespace, "my_ns");
        assert_eq!(spec.pod.name, "my_pod");
        assert_eq!(spec.pod.uid, "0e1f-CAFE");
        assert_eq!(spec.pod.container_name, "my_container");
        assert!(!spec.pod.init);
    }

    #[test]
    fn an_init_container_is_marked_as_one() {
        let pod = json!({
            "metadata": {"uid": "u1"},
            "spec": {
                "initContainers": [{"name": "setup", "image": "i"}],
                "containers": [{"name": "app", "image": "i"}]
            }
        });
        let init = Kubelet::pod_to_init_container_specs("ns", "p", &pod, &BTreeMap::new()).unwrap();
        assert!(
            init[0].1.pod.init,
            "init containers must be distinguishable"
        );
        assert_eq!(init[0].1.pod.container_name, "setup");
        let app = Kubelet::pod_to_container_specs("ns", "p", &pod, &BTreeMap::new()).unwrap();
        assert!(!app[0].1.pod.init);
    }

    #[test]
    fn pod_to_container_specs_extracts_image_and_env() {
        let pod = json!({
            "spec": {
                "containers": [{
                    "name": "main",
                    "image": "nginx:1.27",
                    "env": [
                        {"name": "FOO", "value": "bar"}
                    ]
                }]
            }
        });
        let specs =
            Kubelet::pod_to_container_specs("default", "p1", &pod, &BTreeMap::new()).unwrap();
        assert_eq!(specs.len(), 1);
        let (cname, spec) = &specs[0];
        assert_eq!(cname, "main");
        // Backend name is <ns>_<pod>_<cname>.
        assert_eq!(spec.name, "default_p1_main");
        assert_eq!(spec.image, "nginx:1.27");
        assert_eq!(spec.env.get("FOO").map(String::as_str), Some("bar"));
        assert!(spec.command.is_empty());
    }

    #[test]
    fn a_null_or_absent_env_value_is_the_empty_string() {
        let pod = json!({
            "spec": {
                "containers": [{
                    "name": "main",
                    "image": "nginx:1.27",
                    "env": [
                        {"name": "AKEYLESS_BUCKET", "value": null},
                        {"name": "NO_VALUE_KEY"},
                        {"name": "FOO", "value": "bar"}
                    ]
                }]
            }
        });
        let specs = Kubelet::pod_to_container_specs("default", "p1", &pod, &BTreeMap::new())
            .expect("a null or absent env value admits the pod");
        let env = &specs[0].1.env;
        assert_eq!(env.get("AKEYLESS_BUCKET").map(String::as_str), Some(""));
        assert_eq!(env.get("NO_VALUE_KEY").map(String::as_str), Some(""));
        assert_eq!(env.get("FOO").map(String::as_str), Some("bar"));
    }

    #[test]
    fn pod_to_container_specs_extracts_command_and_args() {
        let pod = json!({
            "spec": {
                "containers": [{
                    "name": "c",
                    "image": "alpine",
                    "command": ["sh", "-c"],
                    "args": ["echo hi; sleep 3600"]
                }]
            }
        });
        let specs = Kubelet::pod_to_container_specs("ns", "x", &pod, &BTreeMap::new()).unwrap();
        assert_eq!(specs[0].1.entrypoint, Some(vec!["sh".into(), "-c".into()]));
        assert_eq!(specs[0].1.command, vec!["echo hi; sleep 3600"]);
        assert_eq!(specs[0].1.argv(), vec!["sh", "-c", "echo hi; sleep 3600"]);
    }

    #[test]
    fn pod_to_container_specs_multi_container() {
        let pod = json!({
            "spec": {
                "containers": [
                    {"name": "web", "image": "nginx"},
                    {"name": "sidecar", "image": "busybox", "command": ["sleep", "300"]}
                ]
            }
        });
        let specs =
            Kubelet::pod_to_container_specs("default", "p", &pod, &BTreeMap::new()).unwrap();
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[0].0, "web");
        assert_eq!(specs[0].1.name, "default_p_web");
        assert_eq!(specs[1].0, "sidecar");
        assert_eq!(specs[1].1.name, "default_p_sidecar");
        assert_eq!(specs[1].1.argv(), vec!["sleep", "300"]);
        assert!(specs[1].1.command.is_empty());
    }

    #[test]
    fn pod_to_container_specs_rejects_missing_image() {
        let pod = json!({"spec": {"containers": [{"name": "c"}]}});
        let err = Kubelet::pod_to_container_specs("ns", "p", &pod, &BTreeMap::new()).unwrap_err();
        assert_eq!(err.kind(), "invalid_pod");
    }

    #[test]
    fn pod_to_container_specs_rejects_empty_containers() {
        let pod = json!({"spec": {"containers": []}});
        assert!(Kubelet::pod_to_container_specs("n", "p", &pod, &BTreeMap::new()).is_err());
    }

    #[test]
    fn pod_to_container_specs_rejects_no_spec() {
        let pod = json!({"metadata": {"name": "p"}});
        assert!(Kubelet::pod_to_container_specs("n", "p", &pod, &BTreeMap::new()).is_err());
    }

    #[test]
    fn pod_restart_policy_reads_spec_with_always_default() {
        assert_eq!(
            Kubelet::pod_restart_policy(&json!({"spec": {"restartPolicy": "Never"}})),
            RestartPolicy::Never
        );
        assert_eq!(
            Kubelet::pod_restart_policy(&json!({"spec": {"restartPolicy": "OnFailure"}})),
            RestartPolicy::OnFailure
        );
        // Absent → Always (K8s default).
        assert_eq!(
            Kubelet::pod_restart_policy(&json!({"spec": {}})),
            RestartPolicy::Always
        );
    }

    #[test]
    fn pod_is_bound_to_matches_node_name() {
        let pod = json!({"spec": {"nodeName": "node-1"}});
        assert!(Kubelet::pod_is_bound_to(&pod, "node-1"));
        assert!(!Kubelet::pod_is_bound_to(&pod, "other-node"));
    }

    #[test]
    fn pod_is_bound_to_false_when_unbound() {
        let pod = json!({"spec": {}});
        assert!(!Kubelet::pod_is_bound_to(&pod, "node-1"));
    }

    #[test]
    fn pod_to_container_specs_names_default_main_then_index() {
        // Unnamed first container → "main"; unnamed second → "container-1".
        let pod = json!({"spec": {"containers": [{"image": "a"}, {"image": "b"}]}});
        let specs = Kubelet::pod_to_container_specs("ns", "p", &pod, &BTreeMap::new()).unwrap();
        assert_eq!(specs[0].0, "main");
        assert_eq!(specs[1].0, "container-1");
    }

    #[test]
    fn pod_already_terminal_detects_terminal_phases() {
        assert!(Kubelet::pod_already_terminal(
            &json!({"status": {"phase": "Succeeded"}})
        ));
        assert!(Kubelet::pod_already_terminal(
            &json!({"status": {"phase": "Failed"}})
        ));
        assert!(!Kubelet::pod_already_terminal(
            &json!({"status": {"phase": "Running"}})
        ));
        assert!(!Kubelet::pod_already_terminal(
            &json!({"status": {"phase": "Pending"}})
        ));
        assert!(!Kubelet::pod_already_terminal(&json!({"spec": {}})));
    }

    fn one_running_status() -> Vec<ContainerStatusOut> {
        vec![ContainerStatusOut {
            name: "c".into(),
            ready: true,
            state: ContainerState::Running,
            container_id: Some("fake-1".into()),
            restart_count: 0,
        }]
    }

    fn type_of<'a>(status: &'a Value, ty: &str) -> Option<&'a Value> {
        status["conditions"]
            .as_array()?
            .iter()
            .find(|c| c["type"] == ty)
    }

    #[test]
    fn a_condition_the_kubelet_does_not_own_survives_the_render() {
        use engenho_types::curated_enums::PodPhase;
        // THE BUG. The rendered array ships through an RFC 7396 merge patch,
        // where arrays REPLACE. So a fresh 2-3 element render deleted every
        // condition the kubelet does not author. engenho's scheduler writes
        // exactly one — PodScheduled=False/Unschedulable — and the first
        // kubelet status write removed it, turning "could not be placed, here
        // is why" into no condition at all.
        let live = json!({"status": {"conditions": [
            {"type": "PodScheduled", "status": "False", "reason": "Unschedulable"},
            {"type": "DisruptionTarget", "status": "True", "reason": "EvictionByEvictionAPI"}
        ]}});
        let status =
            Kubelet::build_pod_status(&live, PodPhase::Running, &one_running_status(), None);

        // The foreign condition is preserved verbatim, reason included.
        let foreign = type_of(&status, "DisruptionTarget").expect("preserved");
        assert_eq!(foreign["reason"], "EvictionByEvictionAPI");

        // NEGATIVE CONTROL: rendering against an EMPTY live pod must NOT
        // produce it. Without this, the assertion above would also pass if the
        // renderer simply invented a DisruptionTarget, and would pass on a
        // renderer that ignored `live` entirely and got lucky.
        let fresh =
            Kubelet::build_pod_status(&json!({}), PodPhase::Running, &one_running_status(), None);
        assert!(
            type_of(&fresh, "DisruptionTarget").is_none(),
            "the renderer must PRESERVE, never invent: {fresh}"
        );
    }

    #[test]
    fn a_stale_unschedulable_is_transitioned_not_deleted() {
        use engenho_types::curated_enums::PodPhase;
        // The kubelet only reconciles pods already bound to this node, so
        // PodScheduled is a tautology by the time this renders — which is why
        // the kubelet owns it upstream. Before this it appeared NOWHERE in
        // engenho: the scheduler writes it only on the failure path, so a
        // successfully-placed pod simply never had one.
        let live = json!({"status": {"conditions": [
            {"type": "PodScheduled", "status": "False", "reason": "Unschedulable"}
        ]}});
        let status =
            Kubelet::build_pod_status(&live, PodPhase::Running, &one_running_status(), None);
        let sched =
            type_of(&status, "PodScheduled").expect("PodScheduled is owned and always emitted");
        assert_eq!(
            sched["status"], "True",
            "transitioned, not deleted: {status}"
        );
        // Exactly one — the stale False was replaced, not appended beside.
        let n = status["conditions"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["type"] == "PodScheduled")
            .count();
        assert_eq!(n, 1, "no duplicate PodScheduled: {status}");
    }

    // ── ProbeBlind: a probe that cannot see says so on the pod ──────────

    fn blind_on_c() -> ProbeBlindCondition {
        ProbeBlindCondition {
            container: "c".into(),
            kind: ProbeKind::Startup,
            cause: BlindCause::NoTargetAddress,
        }
    }

    /// The render the probe path produces for `live` — builder, then the
    /// `ProbeBlind` step — and the pod as it stands after that write lands.
    fn probe_path_render(live: &Value, blind: Option<&ProbeBlindCondition>) -> (Value, Value) {
        use engenho_types::curated_enums::PodPhase;
        let mut status =
            Kubelet::build_pod_status(live, PodPhase::Running, &one_running_status(), None);
        Kubelet::render_probe_blind_condition(&mut status, blind);
        let next_live = json!({ "status": status.clone() });
        (status, next_live)
    }

    #[test]
    fn a_pod_that_never_went_blind_renders_exactly_as_before() {
        use engenho_types::curated_enums::PodPhase;
        let live = json!({"status": {"conditions": [
            {"type": "DisruptionTarget", "status": "True"}
        ]}});
        let before =
            Kubelet::build_pod_status(&live, PodPhase::Running, &one_running_status(), None);
        let (after, _) = probe_path_render(&live, None);
        assert_eq!(after, before, "no ProbeBlind unless a probe went blind");
    }

    #[test]
    fn a_sustained_blind_probe_raises_probe_blind_and_the_render_is_stable() {
        let (first, live) = probe_path_render(&json!({}), Some(&blind_on_c()));
        let cond = type_of(&first, PROBE_BLIND_CONDITION).expect("raised");
        assert_eq!(cond["status"], "True");
        assert_eq!(cond["reason"], "NoTargetAddress");
        assert!(
            cond["message"]
                .as_str()
                .is_some_and(|m| m.contains("startup probe of container c")),
            "the message names the probe and container: {cond}"
        );

        // The next tick, same cause: byte-identical, so the CAS write is
        // NoChange rather than a write (and a watch event) every period.
        let (second, _) = probe_path_render(&live, Some(&blind_on_c()));
        assert_eq!(second, first, "a steady blind pod must not rewrite status");
    }

    #[test]
    fn probe_blind_resolves_to_false_instead_of_vanishing() {
        let (_, live) = probe_path_render(&json!({}), Some(&blind_on_c()));

        let (resolved, live) = probe_path_render(&live, None);
        let cond = type_of(&resolved, PROBE_BLIND_CONDITION).expect("kept, not deleted");
        assert_eq!(cond["status"], "False");

        let (steady, _) = probe_path_render(&live, None);
        assert_eq!(steady, resolved, "the resolved condition is stable too");
    }

    #[test]
    fn probe_blind_sits_with_the_foreign_conditions_so_the_order_holds() {
        // A readiness gate the kubelet does not own. The builder keeps foreign
        // conditions ahead of its own; ProbeBlind must land where the NEXT
        // render will put it, or the array reorders — and rewrites — forever.
        let live = json!({"status": {"conditions": [
            {"type": "example.com/gate", "status": "True"}
        ]}});
        let (first, live) = probe_path_render(&live, Some(&blind_on_c()));
        let types: Vec<&str> = first["conditions"]
            .as_array()
            .map(|cs| cs.iter().filter_map(|c| c["type"].as_str()).collect())
            .unwrap_or_default();
        assert_eq!(
            types,
            [
                "example.com/gate",
                PROBE_BLIND_CONDITION,
                "ContainersReady",
                "Ready",
                "PodScheduled"
            ]
        );
        let (second, _) = probe_path_render(&live, Some(&blind_on_c()));
        assert_eq!(second, first);
    }

    #[test]
    fn render_paths_that_ran_no_probes_leave_probe_blind_as_observed() {
        use engenho_types::curated_enums::PodPhase;
        // The Pending / init renders call only the builder. A blindness they
        // did not re-check is preserved, never cleared on their say-so.
        let (_, live) = probe_path_render(&json!({}), Some(&blind_on_c()));
        let pending =
            Kubelet::build_pod_status(&live, PodPhase::Pending, &one_running_status(), None);
        assert_eq!(
            type_of(&pending, PROBE_BLIND_CONDITION).map(|c| &c["status"]),
            Some(&json!("True"))
        );
    }

    #[test]
    fn start_time_is_latched_not_reminted_on_every_render() {
        use engenho_types::curated_enums::PodPhase;
        // Re-stamping per render makes "how long has this been running" always
        // read zero, and — worse — makes `desired` differ on every tick, so
        // write_status_cas never yields NoChange and the kubelet writes
        // forever, waking every Pod-subscribed controller.
        let live = json!({"status": {"startTime": "2026-01-01T00:00:00Z"}});
        let a = Kubelet::build_pod_status(&live, PodPhase::Running, &one_running_status(), None);
        assert_eq!(a["startTime"], "2026-01-01T00:00:00Z");
        // Two renders of the same live pod are byte-identical — the property
        // NoChange depends on.
        let b = Kubelet::build_pod_status(&live, PodPhase::Running, &one_running_status(), None);
        assert_eq!(a, b, "the render must be stable at steady state");
        // NEGATIVE CONTROL: with no previous startTime one is minted, so the
        // field is genuinely produced rather than merely echoed.
        let fresh =
            Kubelet::build_pod_status(&json!({}), PodPhase::Running, &one_running_status(), None);
        assert!(fresh["startTime"].as_str().is_some_and(|t| !t.is_empty()));
    }

    #[test]
    fn pod_ips_is_derived_from_pod_ip_not_written_twice() {
        use engenho_types::curated_enums::PodPhase;
        let status = Kubelet::build_pod_status(
            &json!({}),
            PodPhase::Running,
            &one_running_status(),
            Some("10.42.0.7"),
        );
        assert_eq!(status["podIP"], "10.42.0.7");
        // Derived, so `podIP == podIPs[0]` holds by construction rather than
        // by two writers agreeing.
        assert_eq!(status["podIPs"][0]["ip"], "10.42.0.7");
        // No IP ⇒ neither field, rather than an empty array a client must
        // distinguish from "no address yet".
        let none =
            Kubelet::build_pod_status(&json!({}), PodPhase::Pending, &one_running_status(), None);
        assert!(none.get("podIPs").is_none(), "{none}");
    }

    #[test]
    fn build_pod_status_running_carries_ready_and_pod_ip() {
        use engenho_types::curated_enums::PodPhase;
        let statuses = vec![ContainerStatusOut {
            name: "web".into(),
            ready: true,
            state: ContainerState::Running,
            container_id: Some("fake-1".into()),
            restart_count: 0,
        }];
        let status =
            Kubelet::build_pod_status(&json!({}), PodPhase::Running, &statuses, Some("10.42.0.5"));
        assert_eq!(status["phase"], "Running");
        assert_eq!(status["podIP"], "10.42.0.5");
        // Deterministic pair: ContainersReady then Ready, both True when Running
        // + all containers ready.
        assert_eq!(status["conditions"][0]["type"], "ContainersReady");
        assert_eq!(status["conditions"][0]["status"], "True");
        assert_eq!(status["conditions"][1]["type"], "Ready");
        assert_eq!(status["conditions"][1]["status"], "True");
        assert_eq!(status["containerStatuses"][0]["name"], "web");
        assert_eq!(status["containerStatuses"][0]["ready"], true);
        assert!(status["containerStatuses"][0]["state"]["running"].is_object());
        assert_eq!(status["containerStatuses"][0]["containerID"], "fake-1");
        assert_eq!(status["containerStatuses"][0]["restartCount"], 0);
    }

    #[test]
    fn build_pod_status_succeeded_retains_pod_ip() {
        use engenho_types::curated_enums::PodPhase;
        let statuses = vec![ContainerStatusOut {
            name: "web".into(),
            ready: false,
            state: ContainerState::terminated(crate::cri::ExitDisposition::Code(0)),
            container_id: Some("fake-2".into()),
            restart_count: 0,
        }];
        let status = Kubelet::build_pod_status(
            &json!({}),
            PodPhase::Succeeded,
            &statuses,
            Some("10.42.0.9"),
        );
        assert_eq!(status["phase"], "Succeeded");
        // Both conditions False for a terminal pod.
        assert_eq!(status["conditions"][0]["type"], "ContainersReady");
        assert_eq!(status["conditions"][0]["status"], "False");
        assert_eq!(status["conditions"][1]["type"], "Ready");
        assert_eq!(status["conditions"][1]["status"], "False");
        let term = &status["containerStatuses"][0]["state"]["terminated"];
        assert_eq!(term["exitCode"], 0);
        assert_eq!(term["reason"], "Completed");
        // Terminated pods retain their last IP (keeps the field set stable
        // across Running→terminal → no hot loop).
        assert_eq!(status["podIP"], "10.42.0.9");
    }

    #[test]
    fn build_pod_status_failed_nonzero() {
        use engenho_types::curated_enums::PodPhase;
        let statuses = vec![ContainerStatusOut {
            name: "web".into(),
            ready: false,
            state: ContainerState::terminated(crate::cri::ExitDisposition::Code(137)),
            container_id: Some("fake-3".into()),
            restart_count: 0,
        }];
        let status = Kubelet::build_pod_status(&json!({}), PodPhase::Failed, &statuses, None);
        assert_eq!(status["phase"], "Failed");
        let term = &status["containerStatuses"][0]["state"]["terminated"];
        assert_eq!(term["exitCode"], 137);
        assert_eq!(term["reason"], "Error");
        assert!(status.get("podIP").is_none());
    }

    /// ★ T1.2 c2: what a stored `containerStatuses[]` entry says ran. A
    /// terminated entry is an observed end (read back from the wire), a
    /// running entry — or one holding an id between restarts — is a run
    /// nobody has seen end, and only an entry with neither never started.
    #[test]
    fn a_stored_status_entry_reads_back_as_what_it_published() {
        let pod = json!({"status": {"containerStatuses": [
            {"name": "up", "containerID": "c1", "restartCount": 2,
             "state": {"running": {}}},
            {"name": "held", "containerID": "c2", "restartCount": 5,
             "state": {"waiting": {"reason": "CrashLoopBackOff"}}},
            {"name": "done", "containerID": "c3", "restartCount": 0,
             "state": {"terminated": {"exitCode": 0, "reason": "Completed"}}},
            {"name": "lost", "containerID": "c4", "restartCount": 0,
             "state": {"terminated": {"exitCode": 137, "reason": "ContainerStatusUnknown"}}},
            {"name": "never", "restartCount": 0,
             "state": {"waiting": {"reason": "ContainerCreating"}}},
            {"state": {"running": {}}}
        ]}});
        let stored = Kubelet::stored_containers(&pod, "containerStatuses");
        let run = |id: &str, restart_count| StoredRun {
            container_id: Some(id.into()),
            restart_count,
        };
        assert_eq!(
            stored,
            vec![
                StoredContainer::Up {
                    name: "up".into(),
                    run: run("c1", 2)
                },
                StoredContainer::Up {
                    name: "held".into(),
                    run: run("c2", 5)
                },
                StoredContainer::Ended {
                    name: "done".into(),
                    run: run("c3", 0),
                    exit: crate::cri::ExitDisposition::Code(0).into(),
                },
                StoredContainer::Ended {
                    name: "lost".into(),
                    run: run("c4", 0),
                    exit: Termination::Unknown,
                },
                StoredContainer::NotStarted {
                    name: "never".into()
                },
            ],
            "an entry with no name describes nothing and is skipped"
        );
        assert!(Kubelet::stored_containers(&json!({}), "containerStatuses").is_empty());
    }

    /// ★ T1.2 wire shape: a signal death and an unobserved exit each render
    /// the way upstream publishes them — 128+n / `Error`, and 137 /
    /// `ContainerStatusUnknown` — while staying distinct internally.
    #[test]
    fn a_signal_death_and_an_unobserved_exit_render_upstreams_wire_shape() {
        use engenho_types::curated_enums::PodPhase;
        let statuses = vec![
            ContainerStatusOut {
                name: "killed".into(),
                ready: false,
                state: ContainerState::terminated(crate::cri::ExitDisposition::Signal(9)),
                container_id: Some("fake-4".into()),
                restart_count: 0,
            },
            ContainerStatusOut {
                name: "lost".into(),
                ready: false,
                state: ContainerState::terminated(Termination::Unknown),
                container_id: Some("fake-5".into()),
                restart_count: 0,
            },
        ];
        let status = Kubelet::build_pod_status(&json!({}), PodPhase::Failed, &statuses, None);
        let killed = &status["containerStatuses"][0]["state"]["terminated"];
        assert_eq!(killed["exitCode"], 137);
        assert_eq!(killed["reason"], "Error");
        let lost = &status["containerStatuses"][1]["state"]["terminated"];
        assert_eq!(lost["exitCode"], 137);
        assert_eq!(lost["reason"], "ContainerStatusUnknown");
    }

    #[test]
    fn build_pod_status_multi_container_array() {
        use engenho_types::curated_enums::PodPhase;
        let statuses = vec![
            ContainerStatusOut {
                name: "web".into(),
                ready: true,
                state: ContainerState::Running,
                container_id: Some("id-web".into()),
                restart_count: 0,
            },
            ContainerStatusOut {
                name: "sidecar".into(),
                ready: true,
                state: ContainerState::Running,
                container_id: Some("id-sc".into()),
                restart_count: 2,
            },
        ];
        let status =
            Kubelet::build_pod_status(&json!({}), PodPhase::Running, &statuses, Some("10.0.0.1"));
        let arr = status["containerStatuses"].as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["name"], "web");
        assert_eq!(arr[1]["name"], "sidecar");
        assert_eq!(arr[1]["restartCount"], 2);
        assert!(arr.iter().all(|c| c["state"]["running"].is_object()));
    }

    #[test]
    fn build_pod_status_pending_with_waiting_container() {
        use engenho_types::curated_enums::PodPhase;
        let statuses = vec![
            ContainerStatusOut {
                name: "web".into(),
                ready: true,
                state: ContainerState::Running,
                container_id: Some("id-web".into()),
                restart_count: 0,
            },
            ContainerStatusOut {
                name: "sidecar".into(),
                ready: false,
                state: ContainerState::creating(),
                container_id: None,
                restart_count: 0,
            },
        ];
        let status = Kubelet::build_pod_status(&json!({}), PodPhase::Pending, &statuses, None);
        assert_eq!(status["phase"], "Pending");
        // Pod not Ready / ContainersReady while a container is Waiting.
        assert_eq!(status["conditions"][0]["type"], "ContainersReady");
        assert_eq!(status["conditions"][0]["status"], "False");
        assert_eq!(status["conditions"][1]["type"], "Ready");
        assert_eq!(status["conditions"][1]["status"], "False");
        let arr = status["containerStatuses"].as_array().unwrap();
        assert_eq!(arr[1]["state"]["waiting"]["reason"], "ContainerCreating");
        // Waiting container has no containerID.
        assert!(arr[1].get("containerID").is_none());
    }

    // ── M0.3 cluster-DNS: service_aliases_for_pod (pure, no podman/store) ─

    /// Build a `(ResourceKey, Value)` Service entry for the alias tests.
    fn svc(name: &str, namespace: &str, selector: Value) -> (ResourceKey, Value) {
        let key = ResourceKey::namespaced("", "v1", "Service", namespace, name);
        let value = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": name },
            "spec": { "selector": selector },
        });
        (key, value)
    }

    /// The exact Service that stopped Flux: `port: 80` -> `targetPort: http`
    /// (9090). The alias path resolves the name to the POD IP, so a client
    /// using the service port connects to a port nothing listens on. The
    /// `ClusterIP` entry puts it back on the VIP, where the datapath translates.
    #[test]
    fn a_service_maps_to_its_cluster_ip_not_its_pod() {
        let services = vec![(
            ResourceKey::namespaced("", "v1", "Service", "flux-system", "source-controller"),
            serde_json::json!({
                "metadata": {"name": "source-controller", "namespace": "flux-system"},
                "spec": {"clusterIP": "10.97.0.5",
                         "ports": [{"name":"http","port":80,"targetPort":"http"}]}
            }),
        )];
        let hosts = Kubelet::service_cluster_ip_hosts("flux-system", &services, "cluster.local");
        assert!(
            hosts
                .contains(&"source-controller.flux-system.svc.cluster.local:10.97.0.5".to_string()),
            "got: {hosts:?}"
        );
        // Same-namespace pods reach it by the bare name too.
        assert!(
            hosts.contains(&"source-controller:10.97.0.5".to_string()),
            "got: {hosts:?}"
        );
    }

    /// A headless Service must NOT be overridden — its contract is "resolve to
    /// the pod IPs", which is exactly what the alias path already provides.
    /// Writing a hosts entry here would break the one case aliases get right.
    #[test]
    fn a_headless_service_is_left_to_the_alias_path() {
        let services = vec![(
            ResourceKey::namespaced("", "v1", "Service", "default", "headless"),
            serde_json::json!({
                "metadata": {"name": "headless", "namespace": "default"},
                "spec": {"clusterIP": "None"}
            }),
        )];
        assert!(
            Kubelet::service_cluster_ip_hosts("default", &services, "cluster.local").is_empty()
        );
    }

    /// A Service in ANOTHER namespace is reachable by its qualified forms and
    /// NOT by the bare name — the bare form belongs to the pod's own namespace,
    /// and claiming it cluster-wide would shadow a local Service of the same
    /// name with a foreign address.
    #[test]
    fn a_foreign_namespace_service_does_not_claim_the_bare_name() {
        let services = vec![(
            ResourceKey::namespaced("", "v1", "Service", "other", "api"),
            serde_json::json!({
                "metadata": {"name": "api", "namespace": "other"},
                "spec": {"clusterIP": "10.97.0.9"}
            }),
        )];
        let hosts = Kubelet::service_cluster_ip_hosts("default", &services, "cluster.local");
        assert!(
            hosts.contains(&"api.other:10.97.0.9".to_string()),
            "got: {hosts:?}"
        );
        assert!(hosts.contains(&"api.other.svc.cluster.local:10.97.0.9".to_string()));
        assert!(
            !hosts.contains(&"api:10.97.0.9".to_string()),
            "a foreign Service must not claim the bare name: {hosts:?}"
        );
    }

    #[test]
    fn service_aliases_single_match_emits_three_forms_in_order() {
        let pod = json!({"metadata": {"labels": {"app": "web"}}});
        let services = vec![svc("web", "default", json!({"app": "web"}))];
        let aliases = Kubelet::service_aliases_for_pod(&pod, "default", &services, "cluster.local");
        // Exactly the three forms, sorted+deduped.
        assert_eq!(
            aliases,
            vec![
                "web".to_string(),
                "web.default".to_string(),
                "web.default.svc.cluster.local".to_string(),
            ]
        );
    }

    #[test]
    fn service_aliases_excludes_non_matching_selector() {
        // Core "excluding non-matching selectors" assertion: a pod labeled
        // app=web with two Services (web→app=web, db→app=db) earns ONLY
        // web's three aliases, none from db.
        let pod = json!({"metadata": {"labels": {"app": "web"}}});
        let services = vec![
            svc("web", "default", json!({"app": "web"})),
            svc("db", "default", json!({"app": "db"})),
        ];
        let aliases = Kubelet::service_aliases_for_pod(&pod, "default", &services, "cluster.local");
        assert_eq!(
            aliases,
            vec![
                "web".to_string(),
                "web.default".to_string(),
                "web.default.svc.cluster.local".to_string(),
            ]
        );
        assert!(
            !aliases.iter().any(|a| a.starts_with("db")),
            "db's aliases must be excluded: {aliases:?}"
        );
    }

    #[test]
    fn service_aliases_multiple_matches_union_sorted_deduped() {
        // A pod matching BOTH `web` (app=web) and `frontend` (tier=web)
        // earns the union of each Service's three aliases, sorted+deduped.
        let pod = json!({"metadata": {"labels": {"app": "web", "tier": "web"}}});
        let services = vec![
            svc("web", "default", json!({"app": "web"})),
            svc("frontend", "default", json!({"tier": "web"})),
        ];
        let aliases = Kubelet::service_aliases_for_pod(&pod, "default", &services, "cluster.local");
        assert_eq!(
            aliases,
            vec![
                "frontend".to_string(),
                "frontend.default".to_string(),
                "frontend.default.svc.cluster.local".to_string(),
                "web".to_string(),
                "web.default".to_string(),
                "web.default.svc.cluster.local".to_string(),
            ]
        );
    }

    #[test]
    fn service_aliases_empty_selector_contributes_nothing() {
        // A Service with an empty selector → matches_labels false → zero
        // aliases (K8s empty-selector-matches-nothing convention).
        let pod = json!({"metadata": {"labels": {"app": "web"}}});
        let services = vec![svc("web", "default", json!({}))];
        let aliases = Kubelet::service_aliases_for_pod(&pod, "default", &services, "cluster.local");
        assert!(
            aliases.is_empty(),
            "empty selector → no aliases: {aliases:?}"
        );
    }

    #[test]
    fn service_aliases_absent_selector_contributes_nothing() {
        // A Service with no spec.selector at all → service_selector None →
        // skipped → zero aliases.
        let pod = json!({"metadata": {"labels": {"app": "web"}}});
        let key = ResourceKey::namespaced("", "v1", "Service", "default", "web");
        let value = json!({
            "apiVersion": "v1", "kind": "Service",
            "metadata": { "name": "web" }, "spec": { "ports": [{ "port": 80 }] }
        });
        let services = vec![(key, value)];
        let aliases = Kubelet::service_aliases_for_pod(&pod, "default", &services, "cluster.local");
        assert!(
            aliases.is_empty(),
            "absent selector → no aliases: {aliases:?}"
        );
    }

    #[test]
    fn service_aliases_pod_without_labels_gets_none() {
        let pod = json!({"metadata": {"name": "p"}});
        let services = vec![svc("web", "default", json!({"app": "web"}))];
        let aliases = Kubelet::service_aliases_for_pod(&pod, "default", &services, "cluster.local");
        assert!(
            aliases.is_empty(),
            "no labels → no Service matches: {aliases:?}"
        );
    }

    #[test]
    fn service_aliases_threads_pod_namespace() {
        // The <ns> segment uses the POD's namespace, not a hard-coded
        // default. A pod in `prod` earns web.prod + web.prod.svc.*.
        let pod = json!({"metadata": {"labels": {"app": "web"}}});
        let services = vec![svc("web", "prod", json!({"app": "web"}))];
        let aliases = Kubelet::service_aliases_for_pod(&pod, "prod", &services, "cluster.local");
        assert_eq!(
            aliases,
            vec![
                "web".to_string(),
                "web.prod".to_string(),
                "web.prod.svc.cluster.local".to_string(),
            ]
        );
    }

    #[test]
    fn service_aliases_threads_custom_cluster_domain() {
        let pod = json!({"metadata": {"labels": {"app": "web"}}});
        let services = vec![svc("web", "default", json!({"app": "web"}))];
        let aliases =
            Kubelet::service_aliases_for_pod(&pod, "default", &services, "engenho.internal");
        assert_eq!(
            aliases,
            vec![
                "web".to_string(),
                "web.default".to_string(),
                "web.default.svc.engenho.internal".to_string(),
            ]
        );
    }

    #[test]
    fn service_aliases_default_cluster_domain_is_cluster_local() {
        // Wiring sanity: the production call uses DEFAULT_CLUSTER_DOMAIN.
        let pod = json!({"metadata": {"labels": {"app": "web"}}});
        let services = vec![svc("web", "default", json!({"app": "web"}))];
        let aliases =
            Kubelet::service_aliases_for_pod(&pod, "default", &services, DEFAULT_CLUSTER_DOMAIN);
        assert!(aliases.contains(&"web.default.svc.cluster.local".to_string()));
    }
}

// =====================================================================
// THE HTTP SURFACE'S PRODUCER
// =====================================================================

/// The real kubelet behind [`crate::server::KubeletServer`].
///
/// ★ THIS IMPL IS THE POINT. `KubeletApi` shipped with a trait, a router
/// and a `FakeApi` in its own test module, and NO production implementor —
/// so :10250 existed as a type and not as a port. That shape (a type, a
/// backend, and no producer) has now been the root of four separate gaps
/// in this codebase; it defeats grep, because every symbol it names is
/// present and every test is green.
#[async_trait::async_trait]
impl crate::server::KubeletApi for Kubelet {
    async fn container_logs(
        &self,
        namespace: &str,
        pod: &str,
        container: &str,
        opts: &crate::backend::LogOptions,
    ) -> Result<String, String> {
        let id = self
            .container_id_of(namespace, pod, container)
            .await
            .ok_or_else(|| Self::no_such_container(namespace, pod, container))?;
        self.backend
            .logs(&id, opts)
            .await
            .map_err(|e| e.to_string())
    }

    async fn pods(&self) -> Value {
        self.pod_list(false).await
    }

    async fn running_pods(&self) -> Value {
        self.pod_list(true).await
    }

    async fn exec(
        &self,
        namespace: &str,
        pod: &str,
        container: &str,
        argv: &[String],
    ) -> Result<crate::backend::ExecOutcome, String> {
        let id = self
            .container_id_of(namespace, pod, container)
            .await
            .ok_or_else(|| Self::no_such_container(namespace, pod, container))?;
        self.backend
            .exec(&id, argv)
            .await
            .map_err(|e| e.to_string())
    }

    async fn exec_stream(
        &self,
        namespace: &str,
        pod: &str,
        container: &str,
        req: &crate::stream::StreamRequest,
    ) -> Result<crate::stream::StreamSession, String> {
        let id = self
            .container_id_of(namespace, pod, container)
            .await
            .ok_or_else(|| Self::no_such_container(namespace, pod, container))?;
        match self.backend.exec_stream(&id, req).await {
            // A runtime with no streaming seam still serves the batch exec
            // that sends no input: for that request the captured result IS
            // the whole session.
            Err(KubeletError::StreamUnsupported { .. }) if !req.stdin && !req.tty => self
                .backend
                .exec(&id, &req.argv)
                .await
                .map(|outcome| crate::stream::StreamSession::completed(&outcome, req))
                .map_err(|e| e.to_string()),
            other => other.map_err(|e| e.to_string()),
        }
    }

    async fn attach(
        &self,
        namespace: &str,
        pod: &str,
        container: &str,
        req: &crate::stream::StreamRequest,
    ) -> Result<crate::stream::StreamSession, String> {
        let id = self
            .container_id_of(namespace, pod, container)
            .await
            .ok_or_else(|| Self::no_such_container(namespace, pod, container))?;
        self.backend
            .attach(&id, req)
            .await
            .map_err(|e| e.to_string())
    }

    /// The pod's IP as its runtime reports it; the loopback for a runtime
    /// that reports none, which is a native pod's address (it shares the
    /// host's network).
    async fn pod_address(&self, namespace: &str, pod: &str) -> Result<std::net::IpAddr, String> {
        let ids: Vec<String> = {
            let key = ResourceKey::namespaced("", "v1", "Pod", namespace, pod);
            let local = self.local.lock().await;
            let entry = local
                .get(&key)
                .ok_or_else(|| format!("pod {namespace}/{pod} is not running on this node"))?;
            entry
                .containers
                .values()
                .map(|r| r.container_id.clone())
                .collect()
        };
        for id in ids {
            if let Ok(Some(status)) = self.backend.status(&id).await {
                if let Some(ip) = status.pod_ip.and_then(|ip| ip.parse().ok()) {
                    return Ok(ip);
                }
            }
        }
        Ok(std::net::IpAddr::from([127, 0, 0, 1]))
    }
}

impl Kubelet {
    /// The message for a container this kubelet is not running.
    ///
    /// Names all three parts: on a multi-node cluster the overwhelmingly
    /// common cause is asking the WRONG kubelet, and a bare "not found"
    /// sends the operator to look for a deleted pod instead.
    fn no_such_container(namespace: &str, pod: &str, container: &str) -> String {
        format!("no container {container:?} of pod {namespace}/{pod} is running on this node")
    }

    /// Resolve (namespace, pod, container) → the backend container id.
    ///
    /// Looks in app containers first, then init containers: an init
    /// container's logs are exactly what an operator wants while a pod is
    /// stuck Pending, and that is the moment the app container has no id.
    async fn container_id_of(&self, namespace: &str, pod: &str, container: &str) -> Option<String> {
        let key = ResourceKey::namespaced("", "v1", "Pod", namespace, pod);
        let local = self.local.lock().await;
        local
            .get(&key)?
            .container_named(container)
            .map(|r| r.container_id.clone())
    }

    /// The `v1.PodList` this kubelet is managing.
    ///
    /// `running_only` filters to pods with at least one running container —
    /// upstream's `/runningpods/` — which is a DIFFERENT question from
    /// `/pods` and is why both endpoints exist.
    ///
    /// The pod bodies come from the store rather than being reconstructed
    /// here: a second renderer of a Pod is a second thing to drift.
    async fn pod_list(&self, running_only: bool) -> Value {
        let keys: Vec<ResourceKey> = {
            let local = self.local.lock().await;
            local
                .iter()
                .filter(|(_, p)| {
                    !running_only || p.containers.values().any(|c| !c.container_id.is_empty())
                })
                .map(|(k, _)| k.clone())
                .collect()
        };

        let mut items = Vec::new();
        for key in keys {
            if let Some(v) = self.store.get(&key).await {
                if running_only {
                    let running = v
                        .get("status")
                        .and_then(|s| s.get("containerStatuses"))
                        .and_then(Value::as_array)
                        .is_some_and(|cs| {
                            cs.iter()
                                .any(|c| c.get("state").and_then(|st| st.get("running")).is_some())
                        });
                    if !running {
                        continue;
                    }
                }
                items.push(v);
            }
        }
        json!({ "kind": "PodList", "apiVersion": "v1", "items": items })
    }
}

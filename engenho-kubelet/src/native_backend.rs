//! `NativeBackend` — run a workload as a native host process, from a Nix closure.
//!
//! ## What this is for
//!
//! Every other backend in this crate ends at a Linux runtime. On macOS that
//! means a VM: measured on ryn 2026-09-17, `podman info` reports
//! `linux/arm64 kernel=6.17.7-300.fc43.aarch64` — so a "baremetal" control
//! plane was running every one of its pods inside a Fedora guest.
//!
//! This backend has no runtime under it. A container is a **process**, its
//! image is a **realised Nix closure**, and nothing is unpacked, layered or
//! virtualised. Proven before it was written: `postgresql_16` from nixpkgs is
//! `Mach-O 64-bit executable arm64`, `initdb` succeeds, and the server answers
//! `select version()` as an ordinary host process.
//!
//! ## What it deliberately does NOT do yet
//!
//! [`Isolation`] has one variant, [`Isolation::HostProcess`], and the caller
//! must name it. That is not ceremony — it is the honest tier. A workload
//! started here shares the host's filesystem and network: no Seatbelt profile,
//! no namespaces. On Linux three things do bind it: its identity and what it
//! keeps, decided by the embedded `kakoi` program ([`crate::kakoi`]), and its
//! declared `resources`, enforced in a cgroup v2 leaf under the daemon's
//! delegated cgroup ([`crate::cgroup`]). On macOS neither does, and the kubelet
//! says so with `ConfinementNotEnforced` and `ResourcesNotEnforced` events.
//! Filesystem confinement lives in
//! `pleme-io/nawabari` (`shimenawa` renders the profile, `kakoi::enter` drops
//! the principal and applies it) and arrives here as a second `Isolation`
//! variant once that crate is a dependency.
//!
//! Naming it as a variant rather than a TODO is the point: a future
//! `Isolation::Confined` is an additive change, and until it exists no call
//! site can accidentally believe it got confinement. A backend that silently
//! ran workloads unconfined while reporting success is the exact failure shape
//! this crate keeps finding.
//!
//! ## Where a volume appears
//!
//! By default a container sees the host's paths, so a volume is honoured only
//! when its host path IS its `mountPath` ([`NativeError::UnmappableMount`]
//! otherwise). With `runtime.native_mounts` on ([`NativeMounts`]: `per_pod` for
//! a pod annotated `engenho.pleme.io/mounts: private`, or `every_pod`), the
//! container gets a mount namespace of its own and each volume is bound at its
//! `mountPath` there, seen by no other pod and not by the host
//! ([`crate::private_mounts`]). That is how two pods read one fixed path, such
//! as `/etc/app/conf/app.conf`, with two configurations. It needs a root
//! daemon on Linux; a node that cannot mount refuses the pods that ask, by
//! name.
//!
//! ## ★ Why a restart cannot run a workload twice
//!
//! Two lifetimes, chosen by `runtime.native_workloads`
//! ([`WorkloadLifetime`]). Under `outlive` (Linux) a workload survives the
//! daemon: it is recorded on disk by its pid, start time and boot
//! ([`crate::native_survival`]), the daemon's unit stops only the daemon
//! (`KillMode=process`, asserted by `flake.nix`), and the next backend adopts
//! the same process ([`Readoption::AdoptsRunning`]); one process per id still
//! holds, because an adopted record occupies its id until it is claimed,
//! replaced or stopped. What follows is the `bound` lifetime
//! ([`Readoption::Cannot`]).
//!
//! A workload is a child of THIS process, tracked in an in-memory table. A
//! new backend — a new daemon process, or a new runtime booted inside the same
//! one — starts with an empty table and no way to find what the old one
//! spawned, so it would start every pod a second time beside the first. For a
//! stateful workload (two Postgres on one data directory) that is corruption,
//! not waste. Three things, one per way a backend can end, keep the old copy
//! from surviving:
//!
//! * **The daemon process stops, on Linux.** The engenho daemon runs as the
//!   systemd unit `engenho-daemon`, rendered by substrate's `mkNixOSService`
//!   with `KillMode=control-group`: stopping (or restarting) the unit kills
//!   every process in its cgroup and the cgroups below it, and every native
//!   workload is there: it is spawned as the daemon's child, into the
//!   daemon's own cgroup or into a leaf under the unit's. That is what makes
//!   a daemon restart safe, and it is load-bearing — so the NixOS arm in
//!   `flake.nix` ASSERTS it, and an evaluation that sets `KillMode` to
//!   anything else (`process`, `mixed`, `none`) fails instead of silently
//!   doubling every pod. A daemon
//!   that CRASHES is the same case: systemd stops the unit's remaining cgroup
//!   before `Restart=on-failure` starts it again.
//! * **The daemon process stops, on macOS.** The workload stays in the
//!   daemon's process group (see [`Termination::spawn`]), and launchd kills
//!   the job's group when it stops the job.
//! * **The backend is dropped inside a running process.** The supervisor can
//!   shut a runtime down and boot a new one without the process exiting, and
//!   the new boot builds a new backend. Every workload is spawned with
//!   `kill_on_drop`, so dropping the backend's table SIGKILLs every live
//!   process it still owns. `SIGKILL` and not a graceful stop because a
//!   `Drop` cannot wait out a grace period; a graceful drain belongs to the
//!   kubelet stopping its pods before shutdown, and this is the floor under
//!   it. A process already handed to its termination task is reaped by that
//!   task, which owns it, and is unaffected.
//!
//! Tier-honest: the first is eval-rejected (a Nix assertion), the third is
//! pinned by a test here, the second is launchd's documented behaviour and is
//! not tested in this crate. A workload's OWN children are covered by the
//! cgroup kill on Linux and by none of the others.

use crate::backend::{
    Confinement, ContainerRuntime, ContainerSpec, ContainerStatus, ExecOutcome, LogOptions,
    LogRead, Readoption, Resources,
};
use crate::cgroup::{
    CgroupPlan, CgroupTree, Cgroups, ResourceEnforcement, SliceName, Unenforceable,
    UnparseableResources,
};
use crate::cri::{ExitDisposition, RunState};
use crate::error::KubeletError;
use crate::image_source::ImageSource;
use crate::kakoi::{Asked, DefaultLimits, Kakoi, NativeSecurity, Node, Verdict};
use crate::native_survival::{Handle, Projection, Record, Store, WorkloadLifetime};
use crate::pod_volume::BindSource;
use crate::private_mounts::NativeMounts;
use engenho_config::{NativeFsGroup, NativeSlices};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::oneshot;

/// What the native backend refused, and why.
///
/// ★ TYPED FIELDS, rendered ONCE in `Display` through `write!`.
///
/// The first version of this module built every message with a chain of
/// `push_str` calls. That dodged the `format!()` ban while reproducing exactly
/// what the ban exists to prevent: prose assembled at the call site, where a
/// path or a reason can be dropped, reordered or silently mangled — and it was
/// mangled, reaching the daemon log with 22-space gaps mid-sentence.
///
/// `KubeletError::Backend(String)` is what pushes callers into assembling
/// strings. This type absorbs that: every call site constructs a VALUE with
/// fields, and exactly one `Display` impl decides how it reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeError {
    /// An OCI reference, which this backend structurally cannot run.
    OciImage { reference: String },
    /// The image reference itself was malformed.
    Image(crate::image_source::ImageSourceError),
    /// The closure is not in the store. The kubelet's closure store fetches
    /// before the first start and fails the pod `ImageUnavailable` when it
    /// cannot; this is the floor for a kubelet with no store, so the error
    /// names the missing closure rather than a missing entrypoint inside it.
    ClosureMissing { closure: PathBuf },
    /// No command, and the closure's `bin/` holds no executable to infer one
    /// from.
    NoEntrypoint { closure: PathBuf },
    /// No command, and the closure's `bin/` holds SEVERAL executables, so
    /// there is nothing to infer. Names them: the remedy is to pick one.
    AmbiguousEntrypoint {
        closure: PathBuf,
        candidates: Vec<String>,
    },
    /// The resolved program is outside the Nix store, so the closure would not
    /// be what actually ran.
    CommandEscapesStore { program: PathBuf },
    /// A runtime-managed named volume, which has no host path.
    NamedVolume { volume: String },
    /// A volume whose host path and mountPath differ, on a container with no
    /// mount namespace of its own to reconcile them in.
    UnmappableMount { host: PathBuf, mount_path: String },
    /// The container's own mount namespace was refused, for this pod alone.
    PrivateMounts(crate::private_mounts::Refusal),
    /// A volume path that could not be created.
    VolumePath { path: PathBuf, detail: String },
    /// No such container is tracked.
    NoSuchContainer { id: String },
    /// The backend's own state lock was poisoned.
    StatePoisoned,
    /// The workload could not be spawned.
    Spawn { program: PathBuf, detail: String },
    /// A container's log could not be read.
    Log { path: PathBuf, detail: String },
    /// `exec` was called with no command.
    ExecNoCommand,
    /// A tracked program has no closure root to resolve an exec against.
    NoClosureRoot { program: PathBuf },
    /// Asking the kernel whether a container's process exited failed.
    Wait {
        /// The container asked about.
        id: String,
        /// What the kernel said.
        detail: String,
    },
    /// The container's process has not been reaped, so its record cannot be
    /// dropped and its id cannot be reused.
    NotReaped {
        /// The container still owed a wait.
        id: String,
    },
    /// The task terminating a container ended without saying how the process
    /// did. Its calls cannot panic, so this is a runtime shutting down under
    /// it; the process may still be alive, and nothing escalated.
    TerminationLost {
        /// The container whose termination was lost.
        id: String,
    },
    #[allow(missing_docs)]
    ResourcesUnparseable(UnparseableResources),
    #[allow(missing_docs)]
    ResourcesUnenforceable(Unenforceable),
    /// `kakoi` refused this container, naming why.
    Refused(String),
    /// The `kakoi` program did not answer; nothing was started.
    Kakoi(String),
    /// The record of an outliving workload could not be kept.
    Survival {
        /// The state directory or record concerned.
        path: PathBuf,
        /// What the filesystem said.
        detail: String,
    },
}

impl std::fmt::Display for NativeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OciImage { reference } => write!(
                f,
                "cannot run OCI image {reference} — this backend has no Linux \
                 runtime under it. Declare the image as a realised closure \
                 (nix:/nix/store/...) or schedule the pod onto a node running \
                 the podman or CRI backend."
            ),
            Self::Image(e) => write!(f, "{e}"),
            Self::ClosureMissing { closure } => write!(
                f,
                "closure {} is not in the store (ImageUnavailable)",
                closure.display()
            ),
            Self::NoEntrypoint { closure } => write!(
                f,
                "the container declares no command and {}/bin holds no \
                 executable, so there is no entrypoint to infer",
                closure.display()
            ),
            Self::AmbiguousEntrypoint {
                closure,
                candidates,
            } => write!(
                f,
                "the container declares no command and {}/bin holds {} \
                 executables ({}), so the entrypoint is ambiguous. Declare \
                 `command` naming the one to run.",
                closure.display(),
                candidates.len(),
                candidates.join(", ")
            ),
            Self::CommandEscapesStore { program } => write!(
                f,
                "the resolved command {} escapes the Nix store, so the closure \
                 would not be what actually ran",
                program.display()
            ),
            Self::NamedVolume { volume } => write!(
                f,
                "volume {volume:?} is a runtime-managed named volume, which \
                 has no host path a native process could read. Declare a \
                 hostPath volume instead."
            ),
            Self::UnmappableMount { host, mount_path } => write!(
                f,
                "cannot mount {} at {mount_path} — a native process with no \
                 mount namespace of its own sees the host's paths, so a volume \
                 is only honourable when its host path and its mountPath are \
                 the SAME path. Declare the volume at the path the workload \
                 already expects, or give the pod its own mount namespace \
                 (runtime.native_mounts, annotation {}: {}).",
                host.display(),
                crate::private_mounts::MOUNTS_ANNOTATION,
                crate::private_mounts::PRIVATE,
            ),
            Self::PrivateMounts(e) => write!(f, "{e}"),
            Self::VolumePath { path, detail } => {
                write!(f, "cannot create volume path {}: {detail}", path.display())
            }
            Self::NoSuchContainer { id } => write!(f, "no such container {id}"),
            Self::StatePoisoned => write!(f, "state lock poisoned"),
            Self::Spawn { program, detail } => {
                write!(f, "cannot spawn {}: {detail}", program.display())
            }
            Self::Log { path, detail } => {
                write!(f, "cannot read log {}: {detail}", path.display())
            }
            Self::ExecNoCommand => write!(f, "exec requires a command"),
            Self::NoClosureRoot { program } => write!(
                f,
                "container program {} has no closure root to resolve an exec \
                 against",
                program.display()
            ),
            Self::Wait { id, detail } => {
                write!(f, "cannot read the exit of container {id}: {detail}")
            }
            Self::NotReaped { id } => write!(
                f,
                "container {id} has not been reaped; its record stays until \
                 its process is waited on"
            ),
            Self::TerminationLost { id } => write!(
                f,
                "the task terminating container {id} ended without reaping \
                 it; the process may still be running"
            ),
            Self::ResourcesUnparseable(e) => write!(f, "{e}"),
            Self::ResourcesUnenforceable(e) => write!(f, "{e}"),
            Self::Refused(why) => f.write_str(why),
            Self::Kakoi(why) => write!(f, "the kakoi program did not answer: {why}"),
            Self::Survival { path, detail } => write!(
                f,
                "cannot keep the record of an outliving workload at {}: {detail}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for NativeError {}

impl From<NativeError> for KubeletError {
    /// The ONE place a native-backend failure becomes a string, and it goes
    /// through `Display`. A process still owed a wait keeps its type: the
    /// kubelet retries it quietly rather than reporting a broken runtime.
    fn from(e: NativeError) -> Self {
        if let NativeError::NotReaped { id } = e {
            return Self::NotReaped { container_id: id };
        }
        let mut rendered = String::from("native backend: ");
        std::fmt::Write::write_fmt(&mut rendered, format_args!("{e}"))
            .expect("writing to a String cannot fail");
        Self::Backend(rendered)
    }
}

/// How much isolation a native container actually gets.
///
/// One variant today, and the caller must choose it explicitly. See the module
/// docs for why this is a type rather than a default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Isolation {
    /// No namespaces: the workload shares the host's filesystem and network.
    /// Its identity and what it keeps are [`crate::kakoi`]'s (Linux only).
    ///
    /// Honest about what it is. Appropriate for a single-operator node where
    /// the alternative is a whole Linux VM; NOT a substitute for a sandbox.
    HostProcess,
}

/// A container's identity on this node: `<namespace>_<pod>_<container>`.
///
/// A type with a `Display` rather than three `push_str` calls, for the same
/// reason [`NativeError`] is: the separator and the field ORDER are part of
/// the format, and assembling them at the call site is how a second call site
/// comes to disagree with the first.
struct ContainerId<'a> {
    namespace: &'a str,
    pod: &'a str,
    container: &'a str,
}

impl std::fmt::Display for ContainerId<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}_{}_{}", self.namespace, self.pod, self.container)
    }
}

/// A container this backend started.
#[derive(Debug)]
struct NativeContainer {
    log_path: PathBuf,
    /// Kept so `status` can report the closure a container came from without
    /// re-parsing the spec.
    program: PathBuf,
    /// The pod's `SIGTERM` → `SIGKILL` window, from the spec it started with.
    grace: Duration,
    /// What it was enclosed under; a command run in it enters the same.
    verdict: Verdict,
    /// Its declared environment; a command run in it gets this, not the daemon's.
    env: std::collections::BTreeMap<String, String>,
    /// Whether it runs in a mount namespace of its own, which a command run in
    /// it joins.
    private_mounts: bool,
    /// Where the process is in its life, and who holds it.
    process: Process,
    leaf: Option<Leaf>,
    /// The process's stdio as attachers reach it. Its output fan-outs also
    /// say when the log has received the last byte.
    stdio: crate::stream::AttachPoint,
    /// One per stream framer: `true` once its last record is on disk.
    log_written: Vec<tokio::sync::watch::Receiver<bool>>,
    pumps: Vec<tokio::task::AbortHandle>,
    recorded: Option<Arc<Store>>,
    unclaimed: Option<Box<Record>>,
}

#[derive(Debug)]
struct Leaf {
    tree: Arc<CgroupTree>,
    name: String,
}

impl Leaf {
    fn release(self) {
        if let Err(e) = self.tree.release(&self.name) {
            tracing::warn!(
                leaf = %self.tree.leaf(&self.name).display(),
                error = %e,
                "a reaped container's cgroup leaf was not removed; the next adopt or start sweeps it"
            );
        }
    }
}

#[derive(Debug)]
enum Admission {
    Unbounded,
    Bounded(Arc<CgroupTree>, CgroupPlan, Option<SliceName>),
}

fn chown_tree(path: &Path, uid: u32, gid: u32) -> std::io::Result<()> {
    #[allow(unsafe_code)]
    let (owner, group) = unsafe {
        (
            rustix::fs::Uid::from_raw(uid),
            rustix::fs::Gid::from_raw(gid),
        )
    };
    rustix::fs::chown(path, Some(owner), Some(group))?;
    if path.is_dir() && !path.is_symlink() {
        for entry in std::fs::read_dir(path)? {
            chown_tree(&entry?.path(), uid, gid)?;
        }
    }
    Ok(())
}

fn give_to_group(path: &Path, gid: u32, read_only: bool) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    rustix::fs::chown(path, None, Some(rustix::fs::Gid::from_raw(gid)))?;
    let mut mask = if read_only { 0o440 } else { 0o660 };
    if meta.is_dir() {
        mask |= 0o2110;
    }
    let mode = meta.permissions().mode() & 0o7777;
    if lacks_bits(mode, mask) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode | mask))?;
    }
    if meta.is_dir() {
        for entry in std::fs::read_dir(path)? {
            give_to_group(&entry?.path(), gid, read_only)?;
        }
    }
    Ok(())
}

fn lacks_bits(mode: u32, mask: u32) -> bool {
    mode & mask != mask
}

fn group_matches(path: &Path, gid: u32, read_only: bool) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    let mask = if read_only { 0o2550 } else { 0o2770 };
    meta.is_dir() && meta.gid() == gid && meta.mode() & mask == mask
}

fn join_on_exec(cmd: &mut tokio::process::Command, procs: std::fs::File) {
    use std::io::Write as _;
    #[allow(unsafe_code)]
    unsafe {
        cmd.pre_exec(move || (&procs).write_all(b"0"));
    }
}

/// ★ WHO HOLDS THE PROCESS IS A VALUE, NOT A HOPE.
///
/// `stop` used to send `SIGTERM` to a pid and return, and `remove` dropped
/// the record whatever the process was doing. A workload that ignored
/// `SIGTERM` kept running with no record left to find it by, and the next
/// start under the same id ran a second copy beside it. Every stage is an arm
/// now, and only [`Process::Reaped`] lets a record go.
#[derive(Debug)]
enum Process {
    /// Running, or exited and not yet waited on. The backend holds the only
    /// handle. Kept rather than dropped so the process is REAPED and its real
    /// exit is readable: a dropped `Child` leaves a zombie and makes every
    /// exit look like `None`, which a kubelet reads as "still running"
    /// forever.
    Live(tokio::process::Child),
    /// Started by an earlier backend and adopted by this one through a
    /// pidfd. Its parent is not this process, so it is never reaped here and
    /// its exit status cannot be read.
    Adopted(Handle),
    /// Handed to its termination task, which holds the `Child` until it has
    /// reaped it. Still alive as far as anyone may assume.
    Terminating(Termination),
    /// Waited on: the pid is released and nothing of the process remains.
    Reaped(Reaped),
}

/// A process being stopped: `SIGTERM`, then `SIGKILL` once the grace period
/// runs out, then reaped — in a task of its own, so no caller waits out a
/// grace period inline.
#[derive(Debug)]
struct Termination {
    /// The task's verdict, sent exactly once, when the process is reaped.
    verdict: oneshot::Receiver<Reaped>,
    /// The task. Held so the record owns it; never aborted — dropping the
    /// handle detaches the task, which still escalates and reaps, so a
    /// backend going away mid-stop does not strand a process that ignored
    /// `SIGTERM`.
    _task: tokio::task::JoinHandle<()>,
}

/// How a reaped process ended.
#[derive(Debug, Clone, Copy)]
enum Reaped {
    /// The kernel's wait status.
    Status(std::process::ExitStatus),
    /// The wait itself failed, which leaves nothing to wait on: the pid is no
    /// longer this process's child to reap. Gone, and how is not known.
    Unobservable,
    /// An adopted process exited and its own parent reaped it. Gone, and how
    /// is not known.
    Elsewhere,
}

impl Reaped {
    fn run_state(self) -> RunState {
        match self {
            Self::Status(status) => run_state_of(Some(status)),
            Self::Unobservable | Self::Elsewhere => RunState::Unknown,
        }
    }
}

impl Termination {
    /// Hand `child` to a new termination task.
    ///
    /// ── ★ THE PID, NEVER ITS PROCESS GROUP ─────────────────────────────────
    /// Signals go to exactly the child's pid, and the workload is spawned
    /// WITHOUT `process_group(0)`: it stays in the daemon's process group. On
    /// ryn that group is launchd's job, and when launchd stops the job it
    /// kills the group — today's only guard against a daemon restart leaving
    /// a second copy of every native workload running, since a new process
    /// cannot re-adopt the old one's children (plan edge 12). The cost is
    /// stated rather than hidden: a workload's own children are not
    /// signalled here. A `SIGKILL`ed shell's children are orphaned and reaped
    /// by launchd, not by this backend.
    fn spawn(child: tokio::process::Child, grace: Duration) -> Self {
        let (tx, verdict) = oneshot::channel();
        let task = tokio::spawn(async move {
            let reaped = terminate(child, grace).await;
            if tx.send(reaped).is_err() {
                // The record, and the backend with it, went away first;
                // there is nobody left to tell. The process is reaped anyway.
                tracing::debug!("native container reaped after its record was dropped");
            }
        });
        Self {
            verdict,
            _task: task,
        }
    }

    fn adopted(handle: Handle, grace: Duration) -> Self {
        let (tx, verdict) = oneshot::channel();
        let task = tokio::spawn(async move {
            crate::native_survival::terminate(handle, grace).await;
            let _ = tx.send(Reaped::Elsewhere);
        });
        Self {
            verdict,
            _task: task,
        }
    }
}

/// The command a workload is spawned from: `program` with `args`, the declared
/// `env` and nothing else, stdin closed, and killed if its handle is dropped.
///
/// * `env_clear`, so a container inherits the DAEMON's environment only by
///   declaration. Inheriting it implicitly is how a workload ends up
///   depending on something no manifest records.
/// * `kill_on_drop`, so a backend that is dropped while its workloads run —
///   a runtime shut down and booted again inside one process — takes them
///   with it rather than leaving them for the next backend to start twice.
///   See the module header, "Why a restart cannot run a workload twice".
fn workload_command<'a>(
    program: &Path,
    args: impl IntoIterator<Item = &'a String>,
    env: &std::collections::BTreeMap<String, String>,
    kill_on_drop: bool,
) -> tokio::process::Command {
    #[allow(
        clippy::disallowed_methods,
        reason = "the door: every caller passes this through kakoi::enter_on_exec"
    )]
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args);
    cmd.env_clear();
    cmd.envs(env);
    cmd.stdin(std::process::Stdio::null());
    cmd.kill_on_drop(kill_on_drop);
    cmd
}

/// Route a started workload's stdio: every output byte to the container log
/// FIRST and then to whoever is attached, stdin kept for attachers when the
/// spec declares one, the terminal's master when it declares `tty`.
///
/// The process never writes the log itself any more: a pipe the kubelet
/// reads is the only way to hand the same bytes to `kubectl attach` without
/// re-reading a file that interleaves stdout and stderr.
fn wire_stdio(
    child: &mut tokio::process::Child,
    pty: Option<crate::pty::Pty>,
    declared: crate::backend::ContainerStdio,
    log: crate::cri_log::FramedLog,
    log_err: crate::cri_log::FramedLog,
) -> std::io::Result<Wired> {
    use crate::stream::{AttachPoint, fanout, pump_resizes, pump_writer, tee};
    let (out_feed, stdout) = fanout();
    if let Some(pty) = pty {
        let master = pty.into_master()?;
        let pump = tee(tokio::fs::File::from_std(master.reader), log, out_feed);
        drop(log_err);
        let stdin = declared
            .stdin
            .then(|| pump_writer(tokio::fs::File::from_std(master.writer)));
        return Ok(Wired {
            point: AttachPoint {
                stdout,
                stderr: None,
                stdin: Arc::new(tokio::sync::Mutex::new(stdin)),
                stdin_once: declared.stdin_once,
                resize: Some(pump_resizes(master.resizer)),
            },
            pumps: vec![pump],
        });
    }
    let (err_feed, stderr) = fanout();
    let mut pumps = Vec::new();
    match child.stdout.take() {
        Some(r) => pumps.push(tee(r, log, out_feed)),
        None => drop((log, out_feed)),
    }
    match child.stderr.take() {
        Some(r) => pumps.push(tee(r, log_err, err_feed)),
        None => drop((log_err, err_feed)),
    }
    let stdin = child.stdin.take().map(pump_writer);
    Ok(Wired {
        point: AttachPoint {
            stdout,
            stderr: Some(stderr),
            stdin: Arc::new(tokio::sync::Mutex::new(stdin)),
            stdin_once: declared.stdin_once,
            resize: None,
        },
        pumps,
    })
}

fn wire_fifos(
    fifos: crate::native_survival::Fifos,
    declared: crate::backend::ContainerStdio,
    log: crate::cri_log::FramedLog,
    log_err: crate::cri_log::FramedLog,
) -> std::io::Result<Wired> {
    use crate::stream::{AttachPoint, fanout, tee};
    use tokio::net::unix::pipe::Receiver;
    let out = Receiver::from_file(fifos.stdout)?;
    let err = Receiver::from_file(fifos.stderr)?;
    let (out_feed, stdout) = fanout();
    let (err_feed, stderr) = fanout();
    Ok(Wired {
        point: AttachPoint {
            stdout,
            stderr: Some(stderr),
            stdin: Arc::new(tokio::sync::Mutex::new(None)),
            stdin_once: declared.stdin_once,
            resize: None,
        },
        pumps: vec![tee(out, log, out_feed), tee(err, log_err, err_feed)],
    })
}

struct Wired {
    point: crate::stream::AttachPoint,
    pumps: Vec<tokio::task::AbortHandle>,
}

fn retire_unclaimed(state: &mut HashMap<String, NativeContainer>, id: &str) {
    if let Some(mut adopted) = state.remove(id) {
        adopted.unclaimed = None;
        state.insert(id.to_string(), adopted.stopping());
    }
}

fn claim(
    state: &mut HashMap<String, NativeContainer>,
    id: &str,
    spec: &ContainerSpec,
    verdict: &Verdict,
) -> Result<Option<ContainerStatus>, NativeError> {
    let Some(previous) = state.get_mut(id) else {
        return Ok(None);
    };
    previous.settle(id)?;
    if previous.is_reaped() {
        return Ok(None);
    }
    if let Some(record) = previous.unclaimed.take() {
        if record.runs(spec) && record.verdict.encloses_as(verdict) {
            previous.env.clone_from(&spec.env);
            tracing::info!(container = %id, pid = record.pid, "a running native workload is claimed by its pod");
            return Ok(Some(ContainerStatus {
                container_id: id.to_string(),
                state: RunState::Running,
                pod_ip: Some(HOST_NETWORK_POD_IP.to_string()),
            }));
        }
        tracing::info!(container = %id, pid = record.pid, "an adopted native workload runs another spec, pod or enclosure; it is replaced");
        retire_unclaimed(state, id);
    }
    Err(NativeError::NotReaped { id: id.to_string() })
}

fn abandon(
    store: &Store,
    id: &str,
    mut child: tokio::process::Child,
    wired: &Wired,
    leaf: Option<Leaf>,
) {
    for pump in &wired.pumps {
        pump.abort();
    }
    if let Err(kill) = child.start_kill() {
        tracing::warn!(container = %id, error = %kill, "a workload whose record could not be kept was not killed");
    }
    tokio::spawn(async move {
        let _ = child.wait().await;
    });
    if let Some(leaf) = leaf {
        leaf.release();
    }
    store.forget(id);
}

fn detached_stdio() -> crate::stream::AttachPoint {
    let (feed, stdout) = crate::stream::fanout();
    drop(feed);
    crate::stream::AttachPoint {
        stdout,
        stderr: None,
        stdin: Arc::new(tokio::sync::Mutex::new(None)),
        stdin_once: false,
        resize: None,
    }
}

type OpenedLog = (
    crate::cri_log::FramedLog,
    crate::cri_log::FramedLog,
    Vec<tokio::sync::watch::Receiver<bool>>,
);

fn append_log(path: &Path) -> std::io::Result<OpenedLog> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    let shared = Arc::new(std::sync::Mutex::new(file));
    let (log, out_written) =
        crate::cri_log::framed_sink(Arc::clone(&shared), crate::cri_log::LogStream::Stdout);

    let (log_err, err_written) =
        crate::cri_log::framed_sink(shared, crate::cri_log::LogStream::Stderr);
    Ok((log, log_err, vec![out_written, err_written]))
}

/// Stop `child`: `SIGTERM`, `SIGKILL` once `grace` has passed, then reap.
async fn terminate(mut child: tokio::process::Child, grace: Duration) -> Reaped {
    // `id()` is `Some` exactly while the child is unreaped, so the pid cannot
    // have been recycled to a stranger.
    if let Some(pid) = child.id()
        && !signal_process(pid, SIGTERM)
    {
        tracing::debug!(
            pid,
            "SIGTERM not delivered; the grace period still bounds the wait"
        );
    }
    let waited = match tokio::time::timeout(grace, child.wait()).await {
        Ok(waited) => waited,
        Err(_grace_elapsed) => {
            // The workload ignored SIGTERM, or is still shutting down with
            // the grace spent. SIGKILL cannot be ignored.
            if let Err(e) = child.start_kill() {
                tracing::warn!(error = %e, "SIGKILL after the grace period failed");
            }
            child.wait().await
        }
    };
    match waited {
        Ok(status) => Reaped::Status(status),
        Err(e) => {
            tracing::warn!(error = %e, "waiting on a stopped native container failed");
            Reaped::Unobservable
        }
    }
}

impl Process {
    /// The pid of a process still held live, whose namespaces can be joined.
    fn live_pid(&self) -> Option<u32> {
        match self {
            Self::Live(child) => child.id(),
            Self::Adopted(handle) => Some(handle.pid()),
            Self::Terminating(_) | Self::Reaped(_) => None,
        }
    }
}

impl NativeContainer {
    /// Advance the record to what the kernel says now: a live process that
    /// has exited is reaped, and a termination that has finished is read.
    fn settle(&mut self, id: &str) -> Result<(), NativeError> {
        let reaped = match &mut self.process {
            Process::Live(child) => child
                .try_wait()
                .map_err(|e| NativeError::Wait {
                    id: id.to_string(),
                    detail: e.to_string(),
                })?
                .map(Reaped::Status),
            Process::Adopted(handle) => handle.exited().then_some(Reaped::Elsewhere),
            Process::Terminating(t) => match t.verdict.try_recv() {
                Ok(reaped) => Some(reaped),
                Err(oneshot::error::TryRecvError::Empty) => None,
                Err(oneshot::error::TryRecvError::Closed) => {
                    return Err(NativeError::TerminationLost { id: id.to_string() });
                }
            },
            Process::Reaped(_) => None,
        };
        if let Some(reaped) = reaped {
            self.process = Process::Reaped(reaped);
            if let Some(leaf) = self.leaf.take() {
                leaf.release();
            }
            if let Some(store) = self.recorded.take() {
                store.forget(id);
            }
        }
        Ok(())
    }

    /// What the process is doing, as last settled. A process being
    /// terminated is still running: nothing has reaped it.
    fn run_state(&self) -> RunState {
        match &self.process {
            Process::Live(_) | Process::Adopted(_) | Process::Terminating(_) => RunState::Running,
            Process::Reaped(reaped) => reaped.run_state(),
        }
    }

    const fn is_reaped(&self) -> bool {
        matches!(self.process, Process::Reaped(_))
    }

    /// Begin stopping: a live process goes to its termination task. One
    /// already terminating or reaped is left as it is — stop is idempotent.
    fn stopping(self) -> Self {
        let process = match self.process {
            Process::Live(child) => Process::Terminating(Termination::spawn(child, self.grace)),
            Process::Adopted(handle) => {
                Process::Terminating(Termination::adopted(handle, self.grace))
            }
            other => other,
        };
        Self { process, ..self }
    }
}

/// Runs containers as native host processes out of Nix closures.
pub struct NativeBackend {
    security: NativeSecurity,
    slices: NativeSlices,
    mounts: NativeMounts,
    fs_group: NativeFsGroup,
    isolation: Isolation,
    log_dir: PathBuf,
    cgroups: Cgroups,
    state: Arc<Mutex<HashMap<String, NativeContainer>>>,
    survival: Option<Arc<Store>>,
}

impl Drop for NativeBackend {
    fn drop(&mut self) {
        if self.survival.is_none() {
            return;
        }
        let Ok(state) = self.state.lock() else {
            return;
        };
        for container in state.values() {
            for pump in &container.pumps {
                pump.abort();
            }
        }
    }
}

/// The address a native container answers on.
///
/// A native container is a host PROCESS: it shares the host's network
/// namespace, so its listening ports ARE the host's ports. There is no
/// per-pod IP — and this used to report `None` on that basis, with a comment
/// arguing that "inventing one would be worse than reporting none."
///
/// ★ `None` is not the neutral answer. `probe.rs` read it as
/// `ProbeObservation::Failure` unconditionally (`let Some(ip) = pod_ip else
/// { return Failure }`), so EVERY httpGet and tcpSocket probe against a
/// native pod failed forever, whatever the workload was doing.
///
/// Since T1.1 it reads as `Blind(NoTargetAddress)`: no restart, a Warning and
/// a `ProbeBlind` pod condition instead. That stops the kill loop below but
/// not the cause — a probe with nothing to dial still never PASSES, so the
/// pod stays unready. Reporting the real address is still the fix.
///
/// Measured on ryn 2026-09-18: pangea-operator's `startupProbe`
/// (failureThreshold 30 x periodSeconds 5 = 150s) could never pass, so the
/// kubelet killed a perfectly healthy operator every 2.5 minutes —
/// `restartCount: 14`, `ready: false` — while `curl 127.0.0.1:8080/healthz`
/// answered **HTTP 200 in 0.4ms** from the same host. The pod was reported
/// unready precisely because nothing could ask it.
///
/// The loopback is not invented, it is MEASURED: it is the address the
/// process is bound to and the one a probe reaches it on. Upstream has the
/// same case and the same answer — a `hostNetwork: true` pod takes
/// `status.podIP = status.hostIP`, and the prober dials that. A native
/// container is a host-network container.
const HOST_NETWORK_POD_IP: &str = "127.0.0.1";

impl NativeBackend {
    /// Choose how this node treats a container's security. The default is
    /// [`NativeSecurity::Enforce`].
    #[must_use]
    pub fn with_security(mut self, security: NativeSecurity) -> Self {
        self.security = security;
        self
    }

    /// Choose whether a container gets a mount namespace of its own. The
    /// default is [`NativeMounts::Off`]: every container sees the host's paths.
    #[must_use]
    pub fn with_mounts(mut self, mounts: NativeMounts) -> Self {
        self.mounts = mounts;
        self
    }

    #[must_use]
    pub fn with_slices(mut self, slices: NativeSlices) -> Self {
        self.slices = slices;
        self
    }

    fn placement(&self, asked: Option<&str>) -> Result<Option<SliceName>, NativeError> {
        let Some(asked) = asked else {
            return Ok(None);
        };
        if self.slices == NativeSlices::Ignored {
            tracing::warn!(slice = %asked, "runtime.native_slices is ignored: the workload runs in the daemon's own subtree");
            return Ok(None);
        }
        let slice = SliceName::parse(asked).map_err(|e| NativeError::Refused(e.to_string()))?;
        if self.survival.is_some() {
            return Err(NativeError::Refused(
                [
                    "the pod asks for the slice ",
                    slice.name(),
                    ", and a workload that outlives the daemon is adopted from the daemon's own subtree only; \
                     set runtime.native_workloads: bound or drop the annotation",
                ]
                .concat(),
            ));
        }
        if !matches!(self.cgroups, Cgroups::Delegated(_)) {
            return Err(NativeError::Refused(
                [
                    "the pod asks for the slice ",
                    slice.name(),
                    " and this node does not run its workloads in a delegated cgroup subtree; \
                     set runtime.native_slices: ignored to run it in place",
                ]
                .concat(),
            ));
        }
        Ok(Some(slice))
    }

    /// Choose whether a pod's `fsGroup` is applied. The default is
    /// [`NativeFsGroup::Applied`].
    #[must_use]
    pub fn with_fs_group(mut self, fs_group: NativeFsGroup) -> Self {
        self.fs_group = fs_group;
        self
    }

    fn confinement_of<'a>(&self, spec: &'a ContainerSpec) -> std::borrow::Cow<'a, Confinement> {
        let c = &spec.confinement;
        match (self.fs_group, c.fs_group) {
            (_, None) => std::borrow::Cow::Borrowed(c),
            (NativeFsGroup::Off, Some(_)) => std::borrow::Cow::Owned(Confinement {
                fs_group: None,
                fs_group_change_policy: None,
                ..c.clone()
            }),
            (NativeFsGroup::Applied, Some(_)) => std::borrow::Cow::Owned(Confinement {
                not_applied: c
                    .not_applied
                    .iter()
                    .filter(|field| *field != "fsGroup")
                    .cloned()
                    .collect(),
                ..c.clone()
            }),
        }
    }

    /// The container's own mount namespace, ready for its child, when the node
    /// and its pod say it gets one; `None` keeps the host's paths.
    fn private_mounts_for(
        &self,
        spec: &ContainerSpec,
    ) -> Result<Option<crate::private_mounts::Prepared>, NativeError> {
        use crate::private_mounts as pm;
        if !pm::wanted(self.mounts, spec.confinement.mounts.as_deref())
            .map_err(NativeError::PrivateMounts)?
        {
            return Ok(None);
        }
        let binds = pm::plan(&spec.mounts).map_err(NativeError::PrivateMounts)?;
        pm::can_mount().map_err(NativeError::PrivateMounts)?;
        pm::prepare(&binds)
            .map(Some)
            .map_err(NativeError::PrivateMounts)
    }

    fn volumes_of(spec: &ContainerSpec) -> Vec<crate::kakoi::Volume> {
        spec.mounts
            .iter()
            .map(|m| crate::kakoi::Volume {
                path: m.mount_path.clone(),
                read_only: m.read_only,
            })
            .collect()
    }

    async fn verdict_for(&self, spec: &ContainerSpec) -> Result<Verdict, NativeError> {
        static KAKOI: OnceLock<Result<Kakoi, String>> = OnceLock::new();
        let kakoi = KAKOI
            .get_or_init(Kakoi::start)
            .clone()
            .map_err(NativeError::Kakoi)?;
        let confinement = self.confinement_of(spec);
        let all = Self::volumes_of(spec);
        let volumes: Vec<String> = all.iter().map(|v| v.path.clone()).collect();
        let read_only: Vec<String> = all
            .into_iter()
            .filter(|v| v.read_only)
            .map(|v| v.path)
            .collect();
        kakoi
            .enclose(
                Asked {
                    confinement: &confinement,
                    namespace: &spec.pod.namespace,
                    volumes: &volumes,
                    read_only_volumes: &read_only,
                    resources: &spec.resources,
                },
                &Node::measured(self.security, self.cgroups.default_bounds()),
            )
            .await
            .map_err(NativeError::Kakoi)
    }

    /// Give a container the storage made for it, so an account that is not the
    /// daemon's can read and write it, and give its pod's `fsGroup` each of its
    /// volumes upstream's kubelet gives it: emptyDir, the materialized ones and
    /// a persistentVolumeClaim's. A host path is left alone: it belongs to
    /// whoever declared it.
    fn hand_over_volumes(
        &self,
        spec: &ContainerSpec,
        verdict: &Verdict,
    ) -> Result<(), NativeError> {
        use crate::pod_volume::MountSource;
        let failed = |path: &Path| {
            let path = path.to_path_buf();
            move |e: std::io::Error| NativeError::VolumePath {
                path,
                detail: e.to_string(),
            }
        };
        let confinement = self.confinement_of(spec);
        let fs_group = confinement.fs_group.and_then(|gid| u32::try_from(gid).ok());
        let on_mismatch = confinement.fs_group_change_policy.as_deref() == Some("OnRootMismatch");
        for m in &spec.mounts {
            let (path, made, forced_read_only) = match &m.source {
                MountSource::EmptyDirHostDir(p) => (p.as_path(), true, false),
                MountSource::Materialized(dir) => (dir.path(), true, false),
                MountSource::PvcHostDir { path, read_only } => (path.as_path(), false, *read_only),
                _ => continue,
            };
            if made && let Some(uid) = verdict.uid {
                chown_tree(path, uid, verdict.gid.unwrap_or(uid)).map_err(failed(path))?;
            }
            if let Some(gid) = fs_group {
                let read_only = m.read_only || forced_read_only;
                if !(on_mismatch && group_matches(path, gid, read_only)) {
                    give_to_group(path, gid, read_only).map_err(failed(path))?;
                }
            }
        }
        Ok(())
    }

    /// Build a backend that writes container logs under `log_dir`.
    #[must_use]
    pub fn new(isolation: Isolation, log_dir: impl Into<PathBuf>, cgroups: Cgroups) -> Self {
        Self {
            security: NativeSecurity::default(),
            slices: NativeSlices::default(),
            mounts: NativeMounts::default(),
            fs_group: NativeFsGroup::default(),
            isolation,
            log_dir: log_dir.into(),
            cgroups,
            state: Arc::new(Mutex::new(HashMap::new())),
            survival: None,
        }
    }

    /// This backend with `lifetime`. Under [`WorkloadLifetime::Outlive`] it
    /// takes back, before it returns, every workload an earlier backend
    /// recorded in `state` whose process is still the one that backend
    /// started; ends every recorded process it cannot serve (a terminal or
    /// stdin it held); and kills what runs in a cgroup leaf no record names.
    /// It must be called inside a tokio runtime.
    ///
    /// # Errors
    /// [`NativeError::Survival`] when the state directory cannot be created
    /// or read.
    pub fn with_lifetime(mut self, lifetime: WorkloadLifetime) -> Result<Self, NativeError> {
        let WorkloadLifetime::Outlive { state } = lifetime else {
            self.survival = None;
            return Ok(self);
        };
        let store = Store::open(state.clone()).map_err(|e| NativeError::Survival {
            path: state.clone(),
            detail: e.to_string(),
        })?;
        let store = Arc::new(store);
        self.survival = Some(Arc::clone(&store));
        let records = store.records().map_err(|e| NativeError::Survival {
            path: state,
            detail: e.to_string(),
        })?;
        let mut adopted = HashMap::new();
        for (path, read) in records {
            match read {
                Ok(record) => {
                    if let Some(container) = self.readopt(&store, record.clone()) {
                        adopted.insert(record.id, container);
                    }
                }
                Err(detail) => {
                    tracing::warn!(path = %path.display(), %detail, "an unreadable native workload record is discarded");
                    Store::discard(&path);
                }
            }
        }
        self.kill_unrecorded(&adopted);
        tracing::info!(
            adopted = adopted.len(),
            "native workloads outlive the daemon; those still running are adopted"
        );
        self.state
            .lock()
            .map_err(|_| NativeError::StatePoisoned)?
            .extend(adopted);
        Ok(self)
    }

    fn readopt(&self, store: &Arc<Store>, record: Record) -> Option<NativeContainer> {
        let Some(handle) = Handle::of(&record) else {
            tracing::info!(container = %record.id, pid = record.pid, "a recorded native workload is no longer running; its record is dropped");
            store.forget(&record.id);
            return None;
        };
        let leaf = record.leaf.clone().and_then(|name| match &self.cgroups {
            Cgroups::Delegated(tree) => Some(Leaf {
                tree: Arc::clone(tree),
                name,
            }),
            _ => None,
        });
        let grace = record.grace();
        let stopped = |handle: Handle, leaf: Option<Leaf>| NativeContainer {
            log_path: record.log_path.clone(),
            program: record.program.clone(),
            grace,
            verdict: record.verdict.clone(),
            env: std::collections::BTreeMap::new(),
            process: Process::Terminating(Termination::adopted(handle, grace)),
            leaf,
            stdio: detached_stdio(),
            log_written: Vec::new(),
            pumps: Vec::new(),
            recorded: Some(Arc::clone(store)),
            unclaimed: None,
            private_mounts: false,
        };
        if !record.adoptable {
            tracing::warn!(container = %record.id, pid = record.pid, "a native workload with a terminal, stdin or a mount namespace of its own outlived its daemon and cannot be served; it is stopped");
            return Some(stopped(handle, leaf));
        }
        let wired = store.readers(&record.id).and_then(|fifos| {
            let (log, log_err, written) = append_log(&record.log_path)?;
            Ok((
                wire_fifos(
                    fifos,
                    crate::backend::ContainerStdio::default(),
                    log,
                    log_err,
                )?,
                written,
            ))
        });
        let (wired, log_written) = match wired {
            Ok(found) => found,
            Err(e) => {
                tracing::warn!(container = %record.id, error = %e, "an outliving native workload's output cannot be reopened; it is stopped");
                return Some(stopped(handle, leaf));
            }
        };
        tracing::info!(container = %record.id, pid = record.pid, "adopted a native workload a previous daemon started");
        Some(NativeContainer {
            log_path: record.log_path.clone(),
            program: record.program.clone(),
            grace,
            verdict: record.verdict.clone(),
            env: std::collections::BTreeMap::new(),
            process: Process::Adopted(handle),
            leaf,
            stdio: wired.point,
            log_written,
            pumps: wired.pumps,
            recorded: Some(Arc::clone(store)),
            unclaimed: Some(Box::new(record)),
            private_mounts: false,
        })
    }

    fn record(
        store: &Store,
        spec: &ContainerSpec,
        id: &str,
        pid: u32,
        program: &Path,
        log_path: &Path,
        leaf: Option<&Leaf>,
        verdict: &Verdict,
        adoptable: bool,
    ) -> Result<(), NativeError> {
        let kept = |e: std::io::Error| NativeError::Survival {
            path: log_path.to_path_buf(),
            detail: e.to_string(),
        };
        let seen = crate::native_survival::identity(pid).map_err(kept)?;
        store
            .write(&Record {
                id: id.to_string(),
                pod_uid: spec.pod.uid.clone(),
                spec: Projection::of(spec)
                    .digest()
                    .map_err(|e| kept(std::io::Error::other(e)))?,
                verdict: verdict.clone(),
                pid,
                start_ticks: seen.start_ticks,
                boot_id: seen.boot_id,
                program: program.to_path_buf(),
                log_path: log_path.to_path_buf(),
                grace_ms: u64::try_from(spec.termination_grace.duration().as_millis())
                    .unwrap_or(u64::MAX),
                leaf: leaf.map(|l| l.name.clone()),
                adoptable,
            })
            .map_err(kept)?;
        Ok(())
    }

    fn kill_unrecorded(&self, adopted: &HashMap<String, NativeContainer>) {
        let Cgroups::Delegated(tree) = &self.cgroups else {
            return;
        };
        let leaves = match tree.leaves() {
            Ok(leaves) => leaves,
            Err(e) => {
                tracing::warn!(error = %e, "the workload leaves cannot be listed; an unrecorded survivor would go unnoticed");
                return;
            }
        };
        let claimed: std::collections::HashSet<&str> = adopted
            .values()
            .filter_map(|c| c.leaf.as_ref().map(|l| l.name.as_str()))
            .collect();
        for name in leaves {
            if claimed.contains(name.as_str()) {
                continue;
            }
            match tree.occupants(&name) {
                Ok(pids) if pids.is_empty() => {}
                Ok(pids) => {
                    tracing::warn!(leaf = %name, ?pids, "processes no record names run in a workload leaf; they are killed before anything starts");
                    if let Err(e) = tree.kill(&name) {
                        tracing::warn!(leaf = %name, error = %e, "an unrecorded workload leaf could not be killed");
                    }
                }
                Err(e) => {
                    tracing::warn!(leaf = %name, error = %e, "a workload leaf's processes cannot be read");
                }
            }
        }
    }

    /// The isolation this backend provides, so a caller can report it rather
    /// than assume it.
    #[must_use]
    pub const fn isolation(&self) -> Isolation {
        self.isolation
    }

    #[allow(missing_docs)]
    #[must_use]
    pub const fn cgroups(&self) -> &Cgroups {
        &self.cgroups
    }

    fn admit(
        &self,
        resources: &Resources,
        limits: &DefaultLimits,
        slice: Option<&str>,
    ) -> Result<Admission, NativeError> {
        let placement = self.placement(slice)?;
        let (Cgroups::Delegated(_) | Cgroups::NotDelegated(_)) = &self.cgroups else {
            return Ok(Admission::Unbounded);
        };
        let plan = CgroupPlan::try_from(resources).map_err(NativeError::ResourcesUnparseable)?;
        // A delegated tree gives every container a leaf, bounded or not: the
        // leaf is also what its CPU and memory are read from.
        if let Cgroups::Delegated(tree) = &self.cgroups {
            return Ok(Admission::Bounded(
                Arc::clone(tree),
                plan.with_defaults(limits),
                placement,
            ));
        }
        if plan.is_empty() {
            return Ok(Admission::Unbounded);
        }
        match &self.cgroups {
            Cgroups::Delegated(tree) => Ok(Admission::Bounded(Arc::clone(tree), plan, placement)),
            Cgroups::NotDelegated(e) if plan.bounds() => Err(NativeError::ResourcesUnenforceable(
                Unenforceable::NotDelegated(e.clone()),
            )),
            Cgroups::NotDelegated(_) | Cgroups::Off | Cgroups::Unsupported => {
                Ok(Admission::Unbounded)
            }
        }
    }

    /// The deterministic container id, matching the scheme the podman backend
    /// uses so a node's containers are identifiable across backends.
    fn container_id(spec: &ContainerSpec) -> String {
        ContainerId {
            namespace: &spec.pod.namespace,
            pod: &spec.pod.name,
            container: &spec.name,
        }
        .to_string()
    }

    /// Resolve the program to execute inside `closure`.
    ///
    /// An absolute `command[0]` is honoured as-is (a pod may name
    /// `/nix/store/.../bin/postgres` directly); a bare name is resolved against
    /// the closure's `bin/`. A command that resolves outside the closure is
    /// refused — the closure is the thing being promised, and executing
    /// something else silently would make that promise false.
    fn resolve_program(closure: &Path, command: &[String]) -> Result<PathBuf, NativeError> {
        let Some(first) = command.first() else {
            // ── ★ A CLOSURE WITH EXACTLY ONE EXECUTABLE IS UNAMBIGUOUS ─────
            // An OCI image carries an ENTRYPOINT; a Nix closure does not. But
            // when `bin/` holds exactly one executable there is nothing to
            // choose, so inferring it is a DERIVATION, not a default: with
            // zero or several the backend refuses and names what it found,
            // rather than picking one.
            //
            // This is what lets a well-formed single-binary closure run from a
            // pod spec that declares no command — the common shape for a
            // pleme-io service, and the reason pangea-operator needs no chart
            // change to run natively.
            return Self::sole_executable(closure);
        };
        let candidate = if first.starts_with('/') {
            PathBuf::from(first)
        } else {
            closure.join("bin").join(first)
        };
        if !candidate.starts_with("/nix/store/") {
            return Err(NativeError::CommandEscapesStore { program: candidate });
        }
        Ok(candidate)
    }

    fn program_and_args(
        closure: &Path,
        spec: &ContainerSpec,
    ) -> Result<(PathBuf, Vec<String>), NativeError> {
        match spec.entrypoint.as_deref() {
            Some(entrypoint) if !entrypoint.is_empty() => {
                let argv = spec.argv();
                Ok((
                    Self::resolve_program(closure, &argv)?,
                    argv.into_iter().skip(1).collect(),
                ))
            }
            _ => {
                let named = spec.command.first().is_some_and(|first| {
                    first.starts_with('/') || closure.join("bin").join(first).is_file()
                });
                match (named, Self::sole_executable(closure)) {
                    (false, Ok(sole)) => Ok((sole, spec.command.clone())),
                    _ => {
                        let argv = spec.argv();
                        Ok((
                            Self::resolve_program(closure, &argv)?,
                            argv.into_iter().skip(1).collect(),
                        ))
                    }
                }
            }
        }
    }

    /// The closure's single executable, or a typed refusal naming what it
    /// found instead.
    fn sole_executable(closure: &Path) -> Result<PathBuf, NativeError> {
        let bin = closure.join("bin");
        let mut names: Vec<String> = std::fs::read_dir(&bin)
            .map_err(|_| NativeError::NoEntrypoint {
                closure: closure.to_path_buf(),
            })?
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        match names.len() {
            1 => Ok(bin.join(&names[0])),
            0 => Err(NativeError::NoEntrypoint {
                closure: closure.to_path_buf(),
            }),
            _ => Err(NativeError::AmbiguousEntrypoint {
                closure: closure.to_path_buf(),
                candidates: names,
            }),
        }
    }

    /// Check every mount can actually be honoured, and say precisely which
    /// cannot. Read for a container with no mount namespace of its own;
    /// [`crate::private_mounts`] plans the binds of one that has.
    ///
    /// ★ Such a process sees the host's paths. There is no remapping
    /// available: whatever path the host has is the path the workload sees. So
    /// a mount is satisfiable only when the source host path IS the declared
    /// `mountPath`, and anything else is refused here rather than discovered
    /// later as an empty directory.
    ///
    /// That distinction matters most for exactly the workload this backend
    /// exists to run. A Postgres started with its data directory silently
    /// absent does not fail loudly — it can initdb into the wrong place, or
    /// come up empty, and report success either way.
    fn verify_mounts(spec: &ContainerSpec) -> Result<(), NativeError> {
        for m in &spec.mounts {
            let host = match m.source.bind_source() {
                BindSource::Path(p) => p.to_path_buf(),
                BindSource::Volume(name) => {
                    return Err(NativeError::NamedVolume {
                        volume: name.to_string(),
                    });
                }
            };
            if host != Path::new(&m.mount_path) {
                return Err(NativeError::UnmappableMount {
                    host,
                    mount_path: m.mount_path.clone(),
                });
            }
            // The path must exist before the workload looks for it. Creating it
            // here rather than assuming the kubelet did keeps the failure at
            // start, where it is attributable.
            std::fs::create_dir_all(&host).map_err(|e| NativeError::VolumePath {
                path: host.clone(),
                detail: e.to_string(),
            })?;
        }
        Ok(())
    }

    /// Reject an image this backend structurally cannot run.
    ///
    /// The error NAMES the reason and the remedy. A backend that returned a
    /// generic failure here would look identical to a crashed workload, and the
    /// operator would debug the wrong thing.
    fn closure_of(spec: &ContainerSpec) -> Result<PathBuf, NativeError> {
        match ImageSource::parse(&spec.image).map_err(NativeError::Image)? {
            ImageSource::NixClosure(p) if !p.exists() => {
                Err(NativeError::ClosureMissing { closure: p })
            }
            ImageSource::NixClosure(p) => Ok(p),
            ImageSource::Oci(reference) => Err(NativeError::OciImage { reference }),
        }
    }
}

#[async_trait::async_trait]
impl ContainerRuntime for NativeBackend {
    fn name(&self) -> &'static str {
        "native"
    }

    fn version(&self) -> Option<String> {
        Some(env!("CARGO_PKG_VERSION").to_owned())
    }

    /// A native workload is a child process tracked in this backend's
    /// in-memory table; a new kubelet process starts with an empty table and
    /// no handle on what the old one spawned.
    fn readoption(&self) -> Readoption {
        if self.survival.is_some() {
            Readoption::AdoptsRunning
        } else {
            Readoption::Cannot
        }
    }

    async fn release_unclaimed(
        &self,
        bound_pods: &std::collections::BTreeSet<String>,
    ) -> Result<(), KubeletError> {
        let mut guard = self.state.lock().map_err(|_| NativeError::StatePoisoned)?;
        let unbound: Vec<String> = guard
            .iter()
            .filter(|(_, c)| {
                c.unclaimed
                    .as_ref()
                    .is_some_and(|r| !bound_pods.contains(&r.pod_uid))
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in unbound {
            tracing::info!(container = %id, "an adopted native workload belongs to no pod bound here; it is stopped");
            retire_unclaimed(&mut guard, &id);
        }
        Ok(())
    }

    async fn confinement_warnings(&self, spec: &ContainerSpec) -> Vec<String> {
        match self.verdict_for(spec).await {
            Ok(verdict) => verdict.warnings,
            Err(e) => vec![e.to_string()],
        }
    }

    fn resource_enforcement(&self) -> ResourceEnforcement {
        self.cgroups.enforcement()
    }

    async fn start(&self, spec: &ContainerSpec) -> Result<ContainerStatus, KubeletError> {
        let verdict = self.verdict_for(spec).await?;
        if let Some(why) = verdict.refused.clone() {
            let id = Self::container_id(spec);
            let mut state = self.state.lock().map_err(|_| NativeError::StatePoisoned)?;
            if state.get(&id).is_some_and(|c| c.unclaimed.is_some()) {
                tracing::warn!(container = %id, %why, "kakoi refuses what an adopted native workload runs; it is stopped");
                retire_unclaimed(&mut state, &id);
            }
            return Err(NativeError::Refused(why).into());
        }
        let admission = self.admit(
            &spec.resources,
            &verdict.limits,
            spec.confinement.slice.as_deref(),
        )?;
        let closure = Self::closure_of(spec)?;
        let (program, args) = Self::program_and_args(&closure, spec)?;
        let private = self.private_mounts_for(spec)?;
        if private.is_none() {
            Self::verify_mounts(spec)?;
        }
        let private_mounts = private.is_some();
        self.hand_over_volumes(spec, &verdict)?;

        let id = Self::container_id(spec);
        // ── ★ ONE PROCESS PER ID ───────────────────────────────────────────
        // Held from the check to the insert, so nothing can slip a second
        // start in between. A previous run under this id that has not been
        // reaped is still — as far as anyone may assume — running, and a
        // start beside it is two copies of the workload. Checked before the
        // log is opened, because opening it truncates that run's log.
        let mut state = self.state.lock().map_err(|_| NativeError::StatePoisoned)?;
        if let Some(claimed) = claim(&mut state, &id, spec, &verdict)? {
            return Ok(claimed);
        }
        let outliving = self
            .survival
            .as_ref()
            .filter(|_| !spec.stdio.tty && !spec.stdio.stdin && !private_mounts);
        std::fs::create_dir_all(&self.log_dir).map_err(|e| NativeError::VolumePath {
            path: self.log_dir.clone(),
            detail: e.to_string(),
        })?;
        let log_path = self.log_dir.join(&id);
        let file = std::fs::File::create(&log_path).map_err(|e| NativeError::Log {
            path: log_path.clone(),
            detail: e.to_string(),
        })?;
        // The log is CRI records, stamped as each line arrives: what
        // `timestamps`, `sinceSeconds` and `sinceTime` read.
        let shared = Arc::new(std::sync::Mutex::new(file));
        let (log, out_written) =
            crate::cri_log::framed_sink(Arc::clone(&shared), crate::cri_log::LogStream::Stdout);
        let (log_err, err_written) =
            crate::cri_log::framed_sink(shared, crate::cri_log::LogStream::Stderr);

        let mut cmd = workload_command(
            &program,
            args.iter(),
            &spec.env,
            self.survival.is_none() || outliving.is_none(),
        );
        let mut fifos = None;
        let pty = if let Some(store) = outliving {
            let writers = store.writers(&id).map_err(|e| NativeError::Survival {
                path: log_path.clone(),
                detail: e.to_string(),
            })?;
            fifos = Some(store.readers(&id).map_err(|e| NativeError::Survival {
                path: log_path.clone(),
                detail: e.to_string(),
            })?);
            cmd.stdout(writers.stdout);
            cmd.stderr(writers.stderr);
            None
        } else if spec.stdio.tty {
            let pty = crate::pty::Pty::open().map_err(|e| NativeError::Spawn {
                program: program.clone(),
                detail: e.to_string(),
            })?;
            pty.wire(&mut cmd).map_err(|e| NativeError::Spawn {
                program: program.clone(),
                detail: e.to_string(),
            })?;
            Some(pty)
        } else {
            cmd.stdout(std::process::Stdio::piped());
            cmd.stderr(std::process::Stdio::piped());
            if spec.stdio.stdin {
                cmd.stdin(std::process::Stdio::piped());
            }
            None
        };

        let leaf = match admission {
            Admission::Unbounded => None,
            Admission::Bounded(tree, plan, placement) => {
                let prepared = match &placement {
                    Some(slice) => tree.prepare_in(slice, &id, &plan),
                    None => tree.prepare(&id, &plan),
                }
                .map_err(|e| NativeError::ResourcesUnenforceable(Unenforceable::Leaf(e)))?;
                join_on_exec(&mut cmd, prepared.procs);
                Some(Leaf {
                    tree,
                    name: prepared.name,
                })
            }
        };

        crate::kakoi::enter_on_exec(&mut cmd, &verdict, &Self::volumes_of(spec), private).map_err(
            |e| NativeError::Spawn {
                program: program.clone(),
                detail: e.to_string(),
            },
        )?;
        let spawned = cmd.spawn();
        drop(cmd);
        let child = match spawned {
            Ok(child) => child,
            Err(e) => {
                if let Some(leaf) = leaf {
                    leaf.release();
                }
                return Err(NativeError::Spawn {
                    program,
                    detail: e.to_string(),
                }
                .into());
            }
        };
        let pid = child.id();
        let mut child = child;
        let wired = match fifos {
            Some(fifos) => wire_fifos(fifos, spec.stdio, log, log_err),
            None => wire_stdio(&mut child, pty, spec.stdio, log, log_err),
        };
        let wired = match wired {
            Ok(wired) => wired,
            Err(e) => {
                if let Err(kill) = child.start_kill() {
                    tracing::warn!(container = %id, error = %kill, "a workload whose output could not be wired was not killed");
                }
                drop(child);
                if let Some(leaf) = leaf {
                    leaf.release();
                }
                return Err(NativeError::Spawn {
                    program,
                    detail: e.to_string(),
                }
                .into());
            }
        };

        let recorded = match (&self.survival, pid) {
            (Some(store), Some(pid)) => {
                let kept = Self::record(
                    store,
                    spec,
                    &id,
                    pid,
                    &program,
                    &log_path,
                    leaf.as_ref(),
                    &verdict,
                    outliving.is_some(),
                );
                if let Err(e) = kept {
                    abandon(store, &id, child, &wired, leaf);
                    return Err(e.into());
                }
                Some(Arc::clone(store))
            }
            _ => None,
        };
        state.insert(
            id.clone(),
            NativeContainer {
                log_path,
                program,
                grace: spec.termination_grace.duration(),
                verdict,
                env: spec.env.clone(),
                private_mounts,
                process: Process::Live(child),
                leaf,
                stdio: wired.point,
                log_written: vec![out_written, err_written],
                pumps: wired.pumps,
                recorded,
                unclaimed: None,
            },
        );
        drop(state);

        Ok(ContainerStatus {
            container_id: id,
            // No pid means the child was already reaped — gone, cause not
            // seen here. The next `status` poll owns the answer.
            state: if pid.is_some() {
                RunState::Running
            } else {
                RunState::Unknown
            },
            pod_ip: Some(HOST_NETWORK_POD_IP.to_string()),
        })
    }

    async fn status(&self, container_id: &str) -> Result<Option<ContainerStatus>, KubeletError> {
        let mut guard = self.state.lock().map_err(|_| NativeError::StatePoisoned)?;
        let Some(c) = guard.get_mut(container_id) else {
            return Ok(None);
        };
        // try_wait REAPS an exited child and yields its real status. Asking the
        // kernel beats trusting a cached flag: a container that died a second
        // ago must not still read as running.
        c.settle(container_id)?;
        Ok(Some(ContainerStatus {
            container_id: container_id.to_string(),
            state: c.run_state(),
            pod_ip: Some(HOST_NETWORK_POD_IP.to_string()),
        }))
    }

    /// `SIGTERM` now; `SIGKILL` once the pod's grace period has passed; then
    /// reap — all in the container's termination task, so this returns at
    /// once and the kubelet's tick never waits out a grace period.
    ///
    /// SIGTERM first, so a workload that handles it gets to shut down
    /// cleanly. Postgres in particular treats SIGTERM as "smart shutdown" and
    /// SIGKILL as a crash it must recover from on next start — which is why
    /// the grace period is the pod's own, not a constant.
    async fn stop(&self, container_id: &str) -> Result<(), KubeletError> {
        let mut guard = self.state.lock().map_err(|_| NativeError::StatePoisoned)?;
        let Some(c) = guard.remove(container_id) else {
            // Not tracked. A typed no-op beats an error: stopping something
            // already gone is the normal end of a pod, not a failure.
            return Ok(());
        };
        guard.insert(container_id.to_string(), c.stopping());
        Ok(())
    }

    /// Drop the record — only once its process has been reaped. Before that
    /// the refusal is [`KubeletError::NotReaped`], and the record (with its
    /// id) stays, so no replacement can be started beside a live process.
    async fn remove(&self, container_id: &str) -> Result<(), KubeletError> {
        let mut guard = self.state.lock().map_err(|_| NativeError::StatePoisoned)?;
        let Some(c) = guard.get_mut(container_id) else {
            return Ok(());
        };
        c.settle(container_id)?;
        if !c.is_reaped() {
            return Err(NativeError::NotReaped {
                id: container_id.to_string(),
            }
            .into());
        }
        guard.remove(container_id);
        Ok(())
    }

    async fn logs(&self, container_id: &str, opts: &LogOptions) -> Result<String, KubeletError> {
        Ok(self.read_log(container_id, opts).await?.text)
    }

    /// Read from the container's cgroup leaf. A container with no leaf
    /// (cgroups off, not delegated, or a host with none) is unmeasurable,
    /// with the reason the node gives for not bounding it.
    async fn usage(&self, container_id: &str) -> Result<crate::usage::Reading, KubeletError> {
        let leaf = {
            let guard = self.state.lock().map_err(|_| NativeError::StatePoisoned)?;
            let c = guard
                .get(container_id)
                .ok_or_else(|| NativeError::NoSuchContainer {
                    id: container_id.to_string(),
                })?;
            c.leaf
                .as_ref()
                .map(|l| (Arc::clone(&l.tree), l.name.clone()))
        };
        let Some((tree, name)) = leaf else {
            let why = match self.cgroups.enforcement() {
                ResourceEnforcement::NotEnforced(reason) => reason.to_string(),
                ResourceEnforcement::Enforced => {
                    "the container has no cgroup leaf to read".to_owned()
                }
            };
            return Ok(crate::usage::Reading::Unmeasurable(why));
        };
        Ok(match tree.usage(&name) {
            Ok(c) => crate::usage::Reading::Measured(c),
            Err(e) => crate::usage::Reading::Unmeasurable(e.to_string()),
        })
    }

    /// The log is CRI records ([`crate::cri_log`]); the cursor is a byte
    /// offset into them, always on a record boundary.
    async fn read_log(
        &self,
        container_id: &str,
        opts: &LogOptions,
    ) -> Result<LogRead, KubeletError> {
        let found = {
            let mut guard = self.state.lock().map_err(|_| NativeError::StatePoisoned)?;
            match guard.get_mut(container_id) {
                Some(c) => {
                    c.settle(container_id)?;
                    let exited = !c.run_state().is_running();
                    Some((
                        c.log_path.clone(),
                        exited.then(|| (c.stdio.clone(), c.log_written.clone())),
                    ))
                }
                None => None,
            }
        };
        let Some((path, exited)) = found else {
            // A typed error, never a silently-empty success — the same rule the
            // trait states for podman.
            return Err(NativeError::NoSuchContainer {
                id: container_id.to_string(),
            }
            .into());
        };
        let mut ended = false;
        if let Some((stdio, written)) = exited {
            // The process is gone but its pumps and framers may still hold
            // its last bytes; a log read right after exit must include them.
            let drained = async {
                stdio.stdout.ended().await;
                if let Some(err) = &stdio.stderr {
                    err.ended().await;
                }
                for mut w in written {
                    let _ = w.wait_for(|done| *done).await;
                }
            };
            ended = tokio::time::timeout(Duration::from_secs(2), drained)
                .await
                .is_ok();
        }
        let from = opts.from_byte.unwrap_or(0);
        let bytes = crate::cri_log::read_from(&path, from).map_err(|e| NativeError::Log {
            path: path.clone(),
            detail: e.to_string(),
        })?;
        let rendered = crate::cri_log::render(&bytes, opts.render(), ended);
        Ok(LogRead {
            text: rendered.text,
            cursor: from + u64::try_from(rendered.consumed).unwrap_or(u64::MAX),
        })
    }

    async fn exec(&self, container_id: &str, argv: &[String]) -> Result<ExecOutcome, KubeletError> {
        let (mut cmd, target) = self.exec_command(container_id, argv)?;
        let out = cmd.output().await.map_err(|e| NativeError::Spawn {
            program: target,
            detail: e.to_string(),
        })?;
        Ok(ExecOutcome {
            exit_code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    async fn exec_stream(
        &self,
        container_id: &str,
        req: &crate::stream::StreamRequest,
    ) -> Result<crate::stream::StreamSession, KubeletError> {
        let (cmd, _) = self.exec_command(container_id, &req.argv)?;
        crate::stream::spawn_local(cmd, req)
    }

    async fn attach(
        &self,
        container_id: &str,
        req: &crate::stream::StreamRequest,
    ) -> Result<crate::stream::StreamSession, KubeletError> {
        let point = {
            let guard = self.state.lock().map_err(|_| NativeError::StatePoisoned)?;
            guard.get(container_id).map(|c| c.stdio.clone())
        };
        let point = point.ok_or_else(|| NativeError::NoSuchContainer {
            id: container_id.to_string(),
        })?;
        Ok(point.attach(req))
    }
}

impl NativeBackend {
    /// A command for `argv` that runs inside the container's own enclosure.
    fn exec_command(
        &self,
        container_id: &str,
        argv: &[String],
    ) -> Result<(tokio::process::Command, PathBuf), NativeError> {
        let target = self.exec_target(container_id, argv)?;
        let (verdict, pid, env, private_mounts) = {
            let guard = self.state.lock().map_err(|_| NativeError::StatePoisoned)?;
            let container =
                guard
                    .get(container_id)
                    .ok_or_else(|| NativeError::NoSuchContainer {
                        id: container_id.to_string(),
                    })?;
            (
                container.verdict.clone(),
                container.process.live_pid(),
                container.env.clone(),
                container.private_mounts,
            )
        };
        let spawn_error = |e: std::io::Error| NativeError::Spawn {
            program: target.clone(),
            detail: e.to_string(),
        };
        let private = if private_mounts {
            let pid = pid.ok_or_else(|| {
                spawn_error(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "the container's process is gone, so its mount namespace cannot be joined",
                ))
            })?;
            Some(crate::private_mounts::namespace_of(pid).map_err(spawn_error)?)
        } else {
            None
        };
        let mut cmd = workload_command(&target, argv.iter().skip(1), &env, true);
        crate::kakoi::join_on_exec(&mut cmd, &verdict, pid, private).map_err(spawn_error)?;
        Ok((cmd, target))
    }

    /// The program an exec of `argv` runs: `argv[0]` resolved against the
    /// SAME closure the container runs from, so an exec cannot accidentally
    /// run a binary from the host's PATH instead of the one in the image.
    fn exec_target(&self, container_id: &str, argv: &[String]) -> Result<PathBuf, NativeError> {
        let program = {
            let guard = self.state.lock().map_err(|_| NativeError::StatePoisoned)?;
            guard.get(container_id).map(|c| c.program.clone())
        };
        let Some(program) = program else {
            return Err(NativeError::NoSuchContainer {
                id: container_id.to_string(),
            });
        };
        let Some(first) = argv.first() else {
            return Err(NativeError::ExecNoCommand);
        };
        let closure =
            program
                .parent()
                .and_then(Path::parent)
                .ok_or_else(|| NativeError::NoClosureRoot {
                    program: program.clone(),
                })?;
        Self::resolve_program(closure, std::slice::from_ref(first))
    }
}

const SIGTERM: i32 = 15;

/// What a `try_wait` result says about a native container.
///
/// ★ THE KERNEL'S TWO ANSWERS, KEPT APART. A process either exits with a code
/// or is killed by a signal, and a killed process has NO code:
/// `ExitStatus::code()` is `None`. This backend used to report exactly
/// `code()`, so every SIGKILL — the OOM killer, `kill -9`, a node agent
/// reaping it — reached the kubelet as "no exit code", which read it as 0 and
/// published a `restartPolicy: Never` pod as `Succeeded`.
///
/// A status that is neither (a stopped or continued process, which `wait`
/// without `WUNTRACED` does not report) is `Unknown`, never a guess.
fn run_state_of(exited: Option<std::process::ExitStatus>) -> RunState {
    use std::os::unix::process::ExitStatusExt;
    let Some(status) = exited else {
        return RunState::Running;
    };
    match (status.code(), status.signal()) {
        (Some(code), _) => RunState::Exited(ExitDisposition::Code(code)),
        (None, Some(signal)) => RunState::Exited(ExitDisposition::Signal(signal)),
        (None, None) => RunState::Unknown,
    }
}

/// Is `pid` still alive? `kill(pid, 0)` performs the permission/existence
/// check without delivering anything.
fn process_is_alive(pid: u32) -> bool {
    signal_process(pid, 0)
}

/// Send `sig` to exactly `pid`. Never a negative pid: a process-group or
/// broadcast signal from here would reach far more than this container.
fn signal_process(pid: u32, sig: i32) -> bool {
    let Ok(pid) = i32::try_from(pid) else {
        return false;
    };
    if pid <= 0 {
        // Defensive and load-bearing: `kill(0, …)` signals the caller's whole
        // process group and `kill(-1, …)` everything it may reach. Neither is
        // ever what stopping one container means.
        return false;
    }
    // SAFETY: `kill` with a positive pid is a plain syscall with no memory
    // effects; the pid is validated positive above.
    #[allow(unsafe_code)]
    let rc = unsafe { libc_kill(pid, sig) };
    rc == 0
}

unsafe extern "C" {
    #[link_name = "kill"]
    fn libc_kill(pid: i32, sig: i32) -> i32;
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "tests of the runtime itself call its start directly"
)]
mod tests {

    #[test]
    fn a_mode_lacks_bits_only_when_some_mask_bit_is_unset() {
        assert!(!super::lacks_bits(0o660, 0o440));
        assert!(!super::lacks_bits(0o2770, 0o2110));
        assert!(super::lacks_bits(0o600, 0o660));
        assert!(super::lacks_bits(0o000, 0o440));
        assert!(!super::lacks_bits(0o7777, 0o2770));
        assert!(super::lacks_bits(0o0770, 0o2770));
    }

    use super::*;
    use crate::backend::PodIdentity;

    #[test]
    fn a_log_read_from_an_offset_returns_only_what_follows_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.log");
        std::fs::write(&path, "one\ntwo\n").unwrap();
        assert_eq!(crate::cri_log::read_from(&path, 0).unwrap(), b"one\ntwo\n");
        assert_eq!(crate::cri_log::read_from(&path, 4).unwrap(), b"two\n");
        assert_eq!(crate::cri_log::read_from(&path, 8).unwrap(), b"");
        assert_eq!(crate::cri_log::read_from(&path, 99).unwrap(), b"");
    }

    fn spec(image: &str, command: &[&str]) -> ContainerSpec {
        ContainerSpec {
            name: "postgres".to_string(),
            image: image.to_string(),
            command: command.iter().map(|s| (*s).to_string()).collect(),
            pod: PodIdentity {
                namespace: "pangea-system".to_string(),
                name: "pangea-postgres-0".to_string(),
                container_name: "postgres".to_string(),
                ..PodIdentity::default()
            },
            ..ContainerSpec::default()
        }
    }

    /// ★ The defining refusal. ryn runs this exact image today; a native
    /// backend must refuse it with a reason an operator can act on, not accept
    /// the pod and fail somewhere later.
    #[tokio::test]
    async fn an_oci_image_is_refused_with_the_reason_and_the_remedy() {
        let b = NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", Cgroups::Off);
        let err = b
            .start(&spec("docker.io/library/postgres:16-alpine", &["postgres"]))
            .await
            .expect_err("an OCI image must be refused");
        let msg = err.to_string();
        assert!(
            msg.contains("docker.io/library/postgres:16-alpine"),
            "{msg}"
        );
        assert!(
            msg.contains("no Linux runtime"),
            "the refusal must say WHY, or it reads like a crashed workload: {msg}"
        );
        assert!(
            msg.contains("nix:/nix/store/"),
            "the refusal must name the remedy: {msg}"
        );
    }

    /// A command resolving outside the closure would mean the thing that ran
    /// is not the thing that was promised.
    #[test]
    fn a_command_escaping_the_closure_is_refused() {
        let closure = Path::new("/nix/store/aaa-pkg");
        let err = NativeBackend::resolve_program(closure, &["/bin/sh".to_string()])
            .expect_err("must refuse");
        assert!(err.to_string().contains("escapes the Nix store"));
    }

    #[test]
    fn a_bare_command_resolves_into_the_closure_bin() {
        let closure = Path::new("/nix/store/aaa-pkg");
        let p = NativeBackend::resolve_program(closure, &["postgres".to_string()])
            .expect("must resolve");
        assert_eq!(p, Path::new("/nix/store/aaa-pkg/bin/postgres"));
    }

    /// ★ A closure whose `bin/` holds exactly ONE executable has an
    /// unambiguous entrypoint, so a pod spec need not repeat it. This is what
    /// lets a single-binary pleme-io service run from a chart that cannot
    /// express `command`.
    #[test]
    fn a_closure_with_one_executable_needs_no_command() {
        let dir = std::env::temp_dir().join("engenho-entrypoint-one/bin");
        let _ = std::fs::remove_dir_all(dir.parent().expect("parent"));
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("only-binary"), b"x").expect("write");
        let closure = dir.parent().expect("closure");
        assert_eq!(
            NativeBackend::sole_executable(closure).expect("one binary is unambiguous"),
            dir.join("only-binary")
        );
    }

    /// Several executables is NOT a default-to-the-first: it is a refusal that
    /// names them, because picking one would run something nobody declared.
    #[test]
    fn several_executables_are_refused_and_named() {
        let dir = std::env::temp_dir().join("engenho-entrypoint-many/bin");
        let _ = std::fs::remove_dir_all(dir.parent().expect("parent"));
        std::fs::create_dir_all(&dir).expect("mkdir");
        for n in ["initdb", "postgres", "psql"] {
            std::fs::write(dir.join(n), b"x").expect("write");
        }
        let err = NativeBackend::sole_executable(dir.parent().expect("closure"))
            .expect_err("ambiguous must refuse");
        let msg = err.to_string();
        assert!(msg.contains("ambiguous"), "{msg}");
        for n in ["initdb", "postgres", "psql"] {
            assert!(msg.contains(n), "the candidates must be named: {msg}");
        }
    }

    #[test]
    fn args_without_a_command_run_the_sole_executable_as_kubernetes_does() {
        let dir = std::env::temp_dir().join(format!("engenho-args-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        std::fs::write(dir.join("bin").join("kensa"), "").unwrap();
        let spec = ContainerSpec {
            entrypoint: None,
            command: vec!["daemon".to_string()],
            ..ContainerSpec::default()
        };
        let (program, args) = NativeBackend::program_and_args(&dir, &spec).unwrap();
        assert_eq!(program, dir.join("bin").join("kensa"));
        assert_eq!(args, vec!["daemon".to_string()]);
        let empty_entrypoint = ContainerSpec {
            entrypoint: Some(Vec::new()),
            command: vec!["daemon".to_string()],
            ..ContainerSpec::default()
        };
        let (program, args) = NativeBackend::program_and_args(&dir, &empty_entrypoint).unwrap();
        assert_eq!(program, dir.join("bin").join("kensa"));
        assert_eq!(args, vec!["daemon".to_string()]);
        let named = ContainerSpec {
            entrypoint: Some(vec!["/nix/store/x-p/bin/p".to_string()]),
            command: vec!["--flag".to_string()],
            ..ContainerSpec::default()
        };
        let (program, args) = NativeBackend::program_and_args(&dir, &named).unwrap();
        assert_eq!(program, PathBuf::from("/nix/store/x-p/bin/p"));
        assert_eq!(args, vec!["--flag".to_string()]);
        let named_in_args = ContainerSpec {
            entrypoint: None,
            command: vec!["kensa".to_string(), "check".to_string()],
            ..ContainerSpec::default()
        };
        assert!(matches!(
            NativeBackend::program_and_args(&dir, &named_in_args),
            Err(NativeError::CommandEscapesStore { .. })
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// An empty `bin/` infers nothing, and says so distinctly from ambiguous.
    #[test]
    fn a_closure_with_no_executable_has_no_entrypoint() {
        let dir = std::env::temp_dir().join("engenho-entrypoint-none/bin");
        let _ = std::fs::remove_dir_all(dir.parent().expect("parent"));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let err = NativeBackend::sole_executable(dir.parent().expect("closure"))
            .expect_err("must refuse");
        assert!(err.to_string().contains("no entrypoint to infer"), "{err}");
    }

    /// ★ The guard that keeps `stop` from becoming a broadcast. `kill(0, sig)`
    /// hits the caller's whole process group and `kill(-1, sig)` everything it
    /// can reach; either would take out the daemon itself.
    #[test]
    fn a_non_positive_pid_is_never_signalled() {
        assert!(!signal_process(0, SIGTERM), "pid 0 is the process GROUP");
        assert!(
            !process_is_alive(0),
            "pid 0 must never be probed as if it were a container"
        );
    }

    /// Liveness is measured, not assumed: this process is alive, and a pid
    /// that cannot exist is not. Without the second half the check would pass
    /// while always returning true.
    #[test]
    fn liveness_distinguishes_a_live_process_from_a_dead_one() {
        let me = std::process::id();
        assert!(process_is_alive(me), "this test's own process is alive");
        assert!(
            !process_is_alive(u32::MAX - 1),
            "an impossible pid must not report as alive, or the check is vacuous"
        );
    }

    #[test]
    fn the_container_id_is_deterministic_and_namespaced() {
        assert_eq!(
            NativeBackend::container_id(&spec("nix:/nix/store/a-b", &["x"])),
            "pangea-system_pangea-postgres-0_postgres"
        );
    }

    /// ★ A volume that cannot be honoured is refused AT START, naming both
    /// paths. The alternative is the shape this backend exists to avoid: a
    /// Postgres whose data directory is silently absent comes up, reports
    /// success, and is wrong.
    #[test]
    fn a_volume_that_cannot_be_remapped_is_refused_naming_both_paths() {
        let mut s = spec("nix:/nix/store/a-pkg", &["postgres"]);
        s.mounts = vec![crate::pod_volume::ResolvedMount {
            source: crate::pod_volume::MountSource::UserHostPath("/Users/luis.d/pgdata".into()),
            mount_path: "/var/lib/postgresql/data".to_string(),
            read_only: false,
            sub_path: None,
        }];
        let err = NativeBackend::verify_mounts(&s).expect_err("must refuse");
        let msg = err.to_string();
        assert!(msg.contains("/Users/luis.d/pgdata"), "{msg}");
        assert!(msg.contains("/var/lib/postgresql/data"), "{msg}");
        assert!(msg.contains("no mount namespace"), "{msg}");
        // ★ A rendered run of spaces means a `\`-continued literal lost its
        // continuations and fmt baked the source indentation into the string.
        // It happened: this message reached the daemon log with 22-space gaps
        // mid-sentence. The guard is cheap and the defect is invisible in
        // review.
        assert!(
            !msg.contains("  "),
            "the message must not carry source indentation: {msg}"
        );
    }

    /// The positive control: identical paths ARE honourable, so the check is
    /// not simply refusing every volume.
    #[test]
    fn a_volume_whose_host_path_equals_its_mount_path_is_accepted() {
        let dir = std::env::temp_dir().join("engenho-native-mount-ok");
        let mut s = spec("nix:/nix/store/a-pkg", &["postgres"]);
        s.mounts = vec![crate::pod_volume::ResolvedMount {
            source: crate::pod_volume::MountSource::UserHostPath(dir.clone()),
            mount_path: dir.to_string_lossy().into_owned(),
            read_only: false,
            sub_path: None,
        }];
        NativeBackend::verify_mounts(&s).expect("identical paths must be honourable");
        assert!(dir.exists(), "the volume path must be created before start");
    }

    /// A runtime-managed named volume has no host path at all, so it is a
    /// different refusal with a different remedy.
    #[test]
    fn a_named_volume_is_refused_because_it_has_no_host_path() {
        let mut s = spec("nix:/nix/store/a-pkg", &["postgres"]);
        s.mounts = vec![crate::pod_volume::ResolvedMount {
            source: crate::pod_volume::MountSource::NamedVolume("pgdata".to_string()),
            mount_path: "/var/lib/postgresql/data".to_string(),
            read_only: false,
            sub_path: None,
        }];
        let msg = NativeBackend::verify_mounts(&s)
            .expect_err("must refuse")
            .to_string();
        assert!(msg.contains("named volume"), "{msg}");
        assert!(msg.contains("hostPath"), "the remedy must be named: {msg}");
    }

    fn mounted_at(mount_path: &str) -> ContainerSpec {
        let mut s = spec("nix:/nix/store/a-pkg", &["app"]);
        s.mounts = vec![crate::pod_volume::ResolvedMount {
            source: crate::pod_volume::MountSource::UserHostPath(
                std::env::temp_dir().join("engenho-private-mounts-src"),
            ),
            mount_path: mount_path.to_string(),
            read_only: false,
            sub_path: None,
        }];
        s
    }

    fn asking(mut s: ContainerSpec, value: &str) -> ContainerSpec {
        s.confinement.mounts = Some(value.to_string());
        s
    }

    fn on(mounts: NativeMounts) -> NativeBackend {
        NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", Cgroups::Off)
            .with_mounts(mounts)
    }

    fn refusal(b: &NativeBackend, s: &ContainerSpec) -> crate::private_mounts::Refusal {
        match b.private_mounts_for(s) {
            Err(NativeError::PrivateMounts(r)) => r,
            Err(other) => panic!("expected a private-mounts refusal, got {other}"),
            Ok(p) => panic!("expected a refusal, got {p:?}"),
        }
    }

    /// ★ Off is the default and changes nothing: no plan is read, so even a
    /// mountPath a namespace would refuse goes to the host-path check as before.
    #[test]
    fn a_backend_built_without_a_choice_keeps_every_pod_on_the_host_paths() {
        let b = NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", Cgroups::Off);
        assert!(
            b.private_mounts_for(&mounted_at("relative"))
                .unwrap()
                .is_none()
        );
        assert!(
            on(NativeMounts::PerPod)
                .private_mounts_for(&mounted_at("relative"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_pod_asking_on_a_node_with_it_off_is_refused_by_name() {
        let r = refusal(
            &on(NativeMounts::Off),
            &asking(mounted_at("/etc/app/conf"), crate::private_mounts::PRIVATE),
        );
        assert_eq!(r, crate::private_mounts::Refusal::NodeOff);
        let shown = NativeError::PrivateMounts(r).to_string();
        assert!(shown.contains("runtime.native_mounts: off"), "{shown}");
    }

    /// The pod's own fault is named before the node's: a bad mountPath is
    /// refused the same way on a node that could mount and on one that could
    /// not.
    #[test]
    fn a_mount_path_fault_refuses_the_pod_whatever_the_node_can_do() {
        for (b, s) in [
            (on(NativeMounts::EveryPod), mounted_at("etc/app")),
            (
                on(NativeMounts::PerPod),
                asking(mounted_at("etc/app"), crate::private_mounts::PRIVATE),
            ),
        ] {
            assert!(
                matches!(
                    refusal(&b, &s),
                    crate::private_mounts::Refusal::MountPath {
                        fault: crate::private_mounts::MountPathFault::Relative,
                        ..
                    }
                ),
                "a relative mountPath must be refused"
            );
        }
        assert!(matches!(
            refusal(
                &on(NativeMounts::EveryPod),
                &mounted_at("/nix/store/x-app/etc")
            ),
            crate::private_mounts::Refusal::MountPath {
                fault: crate::private_mounts::MountPathFault::InStore,
                ..
            }
        ));
    }

    /// A namespace is given exactly where this process may mount, and refused
    /// with the typed reason where it may not, never a panic.
    #[test]
    fn a_namespace_is_given_where_the_node_can_mount_and_refused_where_it_cannot() {
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().join("etc/app/conf");
        let got = on(NativeMounts::EveryPod).private_mounts_for(&mounted_at(&at.to_string_lossy()));
        match crate::private_mounts::can_mount() {
            Ok(()) => assert!(got.unwrap().is_some()),
            Err(why) => assert_eq!(got.unwrap_err(), NativeError::PrivateMounts(why)),
        }
    }

    /// Logs for an unknown container are a typed error, never an empty string
    /// that reads as "the workload printed nothing".
    #[tokio::test]
    async fn logs_for_an_unknown_container_are_an_error_not_an_empty_success() {
        let b = NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", Cgroups::Off);
        let err = b
            .logs("nope", &LogOptions::default())
            .await
            .expect_err("must be a typed error");
        assert!(err.to_string().contains("no such container"));
    }

    /// Pins the address itself. The two construction sites are covered by
    /// `tests/native_runs_a_real_closure.rs`, which starts a real closure and
    /// reads the address back off both `start()` and `status()`. The RULE this
    /// constant serves — a missing address is read as a FAILED probe, not as
    /// "no opinion" — is pinned in `probe.rs::probe_address`.
    #[test]
    fn a_native_container_answers_on_the_loopback() {
        assert_eq!(
            HOST_NETWORK_POD_IP, "127.0.0.1",
            "a host process is reachable at the host's loopback; reporting no \
             address at all makes every network probe fail forever"
        );
    }

    /// ★ The T1.2 defect, against a REAL kernel wait status: a `SIGKILL`ed
    /// process has no exit code, and this backend reported exactly that
    /// absence — which the kubelet read as a clean exit.
    #[test]
    fn a_sigkilled_process_is_signal_9_and_never_success() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        // std's `Child::kill` delivers SIGKILL on unix.
        child.kill().expect("deliver SIGKILL");
        let status = child.wait().expect("reap");
        let state = run_state_of(Some(status));
        assert_eq!(state, RunState::Exited(ExitDisposition::Signal(9)));
        assert!(
            !state.exit().is_some_and(ExitDisposition::is_success),
            "a killed process must never read as a success"
        );
    }

    /// Spawn `/bin/sh` running `script` with stdout piped, and wait until it
    /// prints `ready` — so a test signals it only after its traps are set.
    async fn shell_ready(script: &str) -> tokio::process::Child {
        use tokio::io::AsyncBufReadExt;
        let mut child = tokio::process::Command::new("/bin/sh")
            .args(["-c", script])
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn /bin/sh");
        let stdout = child.stdout.take().expect("stdout is piped");
        let mut lines = tokio::io::BufReader::new(stdout).lines();
        let first = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
            .await
            .expect("the script reports ready within 5s")
            .expect("read stdout");
        assert_eq!(first.as_deref(), Some("ready"));
        child
    }

    /// ★ A workload whose handle is dropped is killed, so a backend dropped
    /// inside a running process (a runtime shut down and booted again) leaves
    /// nothing running for the next backend to start a second copy of.
    ///
    /// Observed through the workload's stdout: the pipe reaches EOF only when
    /// the process has exited, and the script would otherwise hold it open
    /// for 30s. It ignores SIGTERM, so only a SIGKILL ends it this fast.
    #[tokio::test]
    async fn a_dropped_workload_handle_kills_the_workload() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt};
        let args = [
            "-c".to_string(),
            "trap '' TERM; echo ready; exec sleep 30".to_string(),
        ];
        let mut cmd = workload_command(
            Path::new("/bin/sh"),
            args.iter(),
            &std::collections::BTreeMap::new(),
            true,
        );
        cmd.stdout(std::process::Stdio::piped());
        let mut child = cmd.spawn().expect("spawn /bin/sh");
        let mut stdout = tokio::io::BufReader::new(child.stdout.take().expect("stdout is piped"));
        let mut first = String::new();
        tokio::time::timeout(Duration::from_secs(5), stdout.read_line(&mut first))
            .await
            .expect("the script reports ready within 5s")
            .expect("read stdout");
        assert_eq!(first.trim(), "ready");

        drop(child);

        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), stdout.read_to_end(&mut rest))
            .await
            .expect("dropping the handle must end the workload, not leave it running")
            .expect("read to EOF");
    }

    #[test]
    fn a_bound_backend_cannot_readopt() {
        let b = NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", Cgroups::Off);
        assert_eq!(b.readoption(), Readoption::Cannot);
    }

    #[tokio::test]
    async fn a_bound_backend_makes_no_record_and_releases_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("native");
        let b = NativeBackend::new(Isolation::HostProcess, dir.path(), Cgroups::Off)
            .with_lifetime(crate::native_survival::WorkloadLifetime::Bound)
            .expect("a bound backend has no state to open");
        assert_eq!(b.readoption(), Readoption::Cannot);
        assert!(!state.exists());
        let child = shell_ready("echo ready; exec sleep 30").await;
        let pid = child.id().expect("running");
        b.state.lock().unwrap().insert(
            "ns_pod_c".to_string(),
            NativeContainer {
                log_path: dir.path().join("log"),
                program: PathBuf::from("/bin/sh"),
                grace: Duration::from_secs(1),
                verdict: Verdict::default(),
                env: std::collections::BTreeMap::new(),
                process: Process::Live(child),
                leaf: None,
                stdio: detached_stdio(),
                log_written: Vec::new(),
                pumps: Vec::new(),
                recorded: None,
                unclaimed: None,
                private_mounts: false,
            },
        );
        for bound in [
            std::collections::BTreeSet::new(),
            std::collections::BTreeSet::from(["uid-of-another-pod".to_string()]),
        ] {
            b.release_unclaimed(&bound).await.expect("a no-op");
            let guard = b.state.lock().unwrap();
            assert!(matches!(guard["ns_pod_c"].process, Process::Live(_)));
        }
        assert!(process_is_alive(pid));
        assert_eq!(
            b.status("ns_pod_c").await.unwrap().map(|s| s.state),
            Some(RunState::Running)
        );
        drop(b);
        tokio::time::timeout(Duration::from_secs(5), async {
            while process_is_alive(pid) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("a bound backend's drop still kills what it holds");
    }

    #[test]
    fn a_verdict_encloses_alike_whatever_it_warns() {
        let v = Verdict {
            uid: Some(65532),
            no_new_privs: true,
            warnings: vec!["a warning".to_string()],
            ..Verdict::default()
        };
        assert!(v.encloses_as(&Verdict {
            warnings: Vec::new(),
            ..v.clone()
        }));
        for other in [
            Verdict {
                uid: Some(0),
                ..v.clone()
            },
            Verdict {
                no_new_privs: false,
                ..v.clone()
            },
            Verdict {
                deny: vec![1],
                ..v.clone()
            },
            Verdict {
                limits: DefaultLimits {
                    pids_max: Some(1),
                    memory_max: None,
                },
                ..v.clone()
            },
        ] {
            assert!(!v.encloses_as(&other), "{other:?}");
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_outliving_backend_adopts_running_workloads() {
        let dir = tempfile::tempdir().unwrap();
        let b = NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", Cgroups::Off)
            .with_lifetime(WorkloadLifetime::Outlive {
                state: dir.path().join("native"),
            })
            .expect("a writable state directory");
        assert_eq!(b.readoption(), Readoption::AdoptsRunning);
    }

    #[test]
    fn a_native_runtime_states_engenhos_release_as_its_version() {
        let b = NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", Cgroups::Off);
        assert_eq!(b.version(), Some(env!("CARGO_PKG_VERSION").to_owned()));
    }

    /// ★ The floor under the kubelet's closure store: a closure that is not
    /// in the store is named as missing, not reported as a closure with no
    /// entrypoint.
    #[tokio::test]
    async fn a_missing_closure_is_named_not_mistaken_for_a_missing_entrypoint() {
        let b = NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", Cgroups::Off);
        let gone = "/nix/store/00000000000000000000000000000000-gone";
        let err = b
            .start(&spec(&format!("nix:{gone}"), &[]))
            .await
            .expect_err("a missing closure cannot start")
            .to_string();
        assert!(
            err.contains(gone) && err.contains("ImageUnavailable"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn a_live_process_names_its_pid_for_an_exec_to_join() {
        let args = ["-c".to_string(), "sleep 5".to_string()];
        let mut cmd = workload_command(
            Path::new("/bin/sh"),
            args.iter(),
            &std::collections::BTreeMap::new(),
            true,
        );
        let child = cmd.spawn().expect("spawn /bin/sh");
        let pid = child.id();
        assert!(pid.is_some());
        assert_eq!(Process::Live(child).live_pid(), pid);
    }

    /// ★ T2.10: a workload that ignores SIGTERM is killed with SIGKILL once its grace
    /// period has passed — not before — and REAPED: nothing of it remains,
    /// not even a zombie (which `kill(pid, 0)` would still find).
    ///
    /// The stop this replaced sent SIGTERM and returned; a workload that
    /// ignored it ran on with nothing left to find it by.
    #[tokio::test]
    async fn a_process_ignoring_sigterm_is_sigkilled_after_its_grace_and_reaped() {
        let child = shell_ready("trap '' TERM; echo ready; exec sleep 30").await;
        let pid = child.id().expect("running");
        let grace = Duration::from_millis(400);

        let begun = std::time::Instant::now();
        let reaped = terminate(child, grace).await;
        let took = begun.elapsed();

        let Reaped::Status(status) = reaped else {
            panic!("the wait must succeed: {reaped:?}");
        };
        assert_eq!(
            run_state_of(Some(status)),
            RunState::Exited(ExitDisposition::Signal(9)),
            "SIGTERM was ignored, so only SIGKILL could end it"
        );
        assert!(
            took >= grace,
            "SIGKILL came before the grace period ran out: {took:?} < {grace:?}"
        );
        assert!(
            took < grace + Duration::from_secs(3),
            "the escalation must follow the grace period promptly: {took:?}"
        );
        assert!(
            !process_is_alive(pid),
            "the process must be reaped, not left a zombie"
        );
    }

    /// The positive control for the escalation: a workload that honours
    /// SIGTERM ends on SIGTERM, well inside its grace period. A stop that
    /// sent SIGKILL first would pass the test above and fail this one.
    #[tokio::test]
    async fn a_process_honouring_sigterm_ends_on_sigterm_inside_its_grace() {
        let child = shell_ready("echo ready; exec sleep 30").await;
        let pid = child.id().expect("running");

        let begun = std::time::Instant::now();
        let reaped = terminate(child, Duration::from_secs(20)).await;

        let Reaped::Status(status) = reaped else {
            panic!("the wait must succeed: {reaped:?}");
        };
        assert_eq!(
            run_state_of(Some(status)),
            RunState::Exited(ExitDisposition::Signal(15))
        );
        assert!(
            begun.elapsed() < Duration::from_secs(5),
            "a SIGTERM-honouring process must not wait out its grace period"
        );
        assert!(!process_is_alive(pid), "reaped");
    }

    const GONE: &str = "nix:/nix/store/00000000000000000000000000000000-gone";

    fn declaring(resources: &serde_json::Value) -> ContainerSpec {
        let mut s = spec(GONE, &["x"]);
        s.resources =
            Resources::from_container_json(&serde_json::json!({ "resources": resources }));
        s
    }

    fn undelegated() -> Cgroups {
        Cgroups::NotDelegated(crate::cgroup::CgroupError::NotDelegated {
            cgroup: PathBuf::from("/sys/fs/cgroup/system.slice/engenho-daemon.service"),
            why: crate::cgroup::Undelegated::Unmarked,
        })
    }

    #[tokio::test]
    async fn a_limit_on_an_undelegated_node_is_refused_with_the_typed_reason() {
        let b = NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", undelegated());
        let limited = declaring(&serde_json::json!({ "limits": { "memory": "64Mi" } }));
        let Err(NativeError::ResourcesUnenforceable(Unenforceable::NotDelegated(
            crate::cgroup::CgroupError::NotDelegated { why, .. },
        ))) = b.admit(&limited.resources, &DefaultLimits::default(), None)
        else {
            panic!("a limit this node cannot enforce is refused as NotDelegated");
        };
        assert_eq!(why, crate::cgroup::Undelegated::Unmarked);
        let shown = b.start(&limited).await.expect_err("refused").to_string();
        assert!(shown.contains("cannot enforce"), "{shown}");
        assert!(shown.contains("Delegate=yes"), "names the remedy: {shown}");
        assert!(
            !shown.contains("ImageUnavailable"),
            "refused before the image: {shown}"
        );
        assert!(!shown.contains("  "), "{shown}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn default_limits_join_the_plan_on_a_delegated_node_and_are_never_a_refusal_elsewhere() {
        let limits = DefaultLimits {
            pids_max: Some(4096),
            memory_max: Some(1 << 30),
        };
        let root = tempfile::tempdir().unwrap();
        let unit = root.path().join("sys/fs/cgroup/test.slice/engenho.service");
        std::fs::create_dir_all(&unit).unwrap();
        std::fs::create_dir_all(root.path().join("proc/self")).unwrap();
        std::fs::write(
            root.path().join("proc/self/cgroup"),
            "0::/test.slice/engenho.service\n",
        )
        .unwrap();
        std::fs::write(unit.join("cgroup.controllers"), "cpu io memory pids").unwrap();
        std::fs::write(unit.join("cgroup.subtree_control"), "").unwrap();
        std::fs::write(unit.join("cgroup.procs"), std::process::id().to_string()).unwrap();
        rustix::fs::setxattr(
            unit.as_path(),
            "user.delegate",
            b"1",
            rustix::fs::XattrFlags::empty(),
        )
        .unwrap();
        let cgroups = Cgroups::adopt(Box::new(crate::cgroup::HostFs::at(
            engenho_substrate::HostRoot::at(root.path()),
        )));
        assert!(matches!(cgroups, Cgroups::Delegated(_)), "{cgroups:?}");
        let delegated = NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", cgroups);
        let Ok(Admission::Bounded(_, plan, None)) =
            delegated.admit(&Resources::default(), &limits, None)
        else {
            panic!("a delegated node gives every container a leaf");
        };
        assert_eq!(plan.pids_max, Some(4096));
        assert_eq!(plan.memory_max, Some(1 << 30));

        let undelegated =
            NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", undelegated());
        assert!(matches!(
            undelegated.admit(&Resources::default(), &limits, None),
            Ok(Admission::Unbounded)
        ));
        let off = NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", Cgroups::Off);
        assert!(matches!(
            off.admit(&Resources::default(), &limits, None),
            Ok(Admission::Unbounded)
        ));
    }

    #[tokio::test]
    async fn requests_alone_on_an_undelegated_node_are_not_a_refusal() {
        let b = NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", undelegated());
        let weighted =
            declaring(&serde_json::json!({ "requests": { "cpu": "1", "memory": "1Mi" } }));
        assert!(matches!(
            b.admit(&weighted.resources, &DefaultLimits::default(), None),
            Ok(Admission::Unbounded)
        ));
        let shown = b
            .start(&weighted)
            .await
            .expect_err("the closure is gone")
            .to_string();
        assert!(shown.contains("ImageUnavailable"), "{shown}");
    }

    #[tokio::test]
    async fn an_unparseable_bound_is_refused_before_the_image_is_resolved() {
        let b = NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", undelegated());
        let shown = b
            .start(&declaring(
                &serde_json::json!({ "limits": { "memory": "512Quatloos" } }),
            ))
            .await
            .expect_err("refused")
            .to_string();
        assert!(shown.contains("limits.memory=\"512Quatloos\""), "{shown}");
        assert!(!shown.contains("ImageUnavailable"), "{shown}");
    }

    #[tokio::test]
    async fn off_and_unsupported_leave_declared_resources_exactly_as_before() {
        for cgroups in [Cgroups::Off, Cgroups::Unsupported] {
            let b = NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", cgroups);
            let declared = declaring(&serde_json::json!({
                "limits": { "memory": "64Mi", "cpu": "512Quatloos" }
            }));
            assert!(matches!(
                b.admit(&declared.resources, &DefaultLimits::default(), None),
                Ok(Admission::Unbounded)
            ));
            let shown = b
                .start(&declared)
                .await
                .expect_err("the closure is gone")
                .to_string();
            assert!(shown.contains("ImageUnavailable"), "{shown}");
        }
    }

    #[test]
    fn the_backend_reports_the_enforcement_of_its_cgroups() {
        let b = NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", Cgroups::Off);
        assert_eq!(b.resource_enforcement(), Cgroups::Off.enforcement());
        let b = NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", undelegated());
        assert_eq!(b.resource_enforcement(), undelegated().enforcement());
    }

    #[tokio::test]
    async fn the_join_hook_writes_zero_from_the_child_before_it_execs() {
        let dir = tempfile::tempdir().unwrap();
        let procs = dir.path().join("cgroup.procs");
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&procs)
            .unwrap();
        let args = ["-c".to_string(), "exit 0".to_string()];
        let mut cmd = workload_command(
            Path::new("/bin/sh"),
            args.iter(),
            &std::collections::BTreeMap::new(),
            true,
        );
        join_on_exec(&mut cmd, file);
        let status = cmd.spawn().unwrap().wait().await.unwrap();
        assert!(status.success());
        assert_eq!(std::fs::read_to_string(&procs).unwrap(), "0");
    }

    #[test]
    fn the_wait_status_decodes_into_code_signal_running_or_unknown() {
        use std::os::unix::process::ExitStatusExt;
        // Not reaped yet: still up.
        assert_eq!(run_state_of(None), RunState::Running);
        // exit(0) and exit(3): raw status carries the code in bits 8..16.
        assert_eq!(
            run_state_of(Some(std::process::ExitStatus::from_raw(0))),
            RunState::Exited(ExitDisposition::Code(0))
        );
        assert_eq!(
            run_state_of(Some(std::process::ExitStatus::from_raw(3 << 8))),
            RunState::Exited(ExitDisposition::Code(3))
        );
        // Terminated by SIGTERM: the signal lives in the low 7 bits.
        assert_eq!(
            run_state_of(Some(std::process::ExitStatus::from_raw(15))),
            RunState::Exited(ExitDisposition::Signal(15))
        );
        // A STOPPED status (0x7f low byte) is neither an exit nor a kill.
        // It must not be guessed into either.
        assert_eq!(
            run_state_of(Some(std::process::ExitStatus::from_raw((19 << 8) | 0x7f))),
            RunState::Unknown
        );
    }

    fn another_group_than(gid: u32) -> u32 {
        rustix::process::getgroups()
            .expect("getgroups")
            .into_iter()
            .map(rustix::fs::Gid::as_raw)
            .find(|g| *g != gid)
            .expect("the test account belongs to a second group")
    }

    fn gid_of(path: &Path) -> u32 {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(path).expect("stat").gid()
    }

    #[test]
    fn chown_tree_reaches_every_entry_below_and_never_through_a_symlink() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let tree = root.path().join("tree");
        std::fs::create_dir_all(tree.join("nested")).unwrap();
        std::fs::write(tree.join("nested/file"), "x").unwrap();
        std::fs::write(outside.path().join("kept"), "x").unwrap();
        std::os::unix::fs::symlink(outside.path(), tree.join("link")).unwrap();
        let before = gid_of(&outside.path().join("kept"));
        let target = another_group_than(gid_of(&tree));
        chown_tree(&tree, rustix::process::getuid().as_raw(), target).expect("chown");
        for path in [tree.clone(), tree.join("nested"), tree.join("nested/file")] {
            assert_eq!(gid_of(&path), target, "{}", path.display());
        }
        assert_eq!(gid_of(&outside.path().join("kept")), before);
        assert!(chown_tree(&root.path().join("absent"), 0, 0).is_err());
    }

    #[tokio::test]
    async fn a_containers_own_storage_is_handed_to_its_account_and_a_host_path_is_not() {
        use crate::pod_volume::{MountSource, ResolvedMount, VolumeMaterializer};
        let root = tempfile::tempdir().unwrap();
        let empty_dir = root.path().join("empty");
        let host = root.path().join("host");
        std::fs::create_dir_all(&empty_dir).unwrap();
        std::fs::create_dir_all(&host).unwrap();
        let files = std::collections::BTreeMap::from([("k".to_string(), b"v".to_vec())]);
        let materialized = crate::pod_volume::PodmanVolumeMaterializer::new()
            .with_data_root(root.path().join("volumes"))
            .materialize_files("ns", "pod", "u1", "cfg", &files)
            .await
            .expect("materializes");
        let MountSource::Materialized(dir) = &materialized else {
            panic!("a configMap materializes into a directory");
        };
        let config = dir.path().to_path_buf();
        let mount = |source, mount_path: &str, read_only| ResolvedMount {
            source,
            mount_path: mount_path.to_string(),
            read_only,
            sub_path: None,
        };
        let mut s = spec("nix:/nix/store/aaa-pkg", &[]);
        s.mounts = vec![
            mount(
                MountSource::EmptyDirHostDir(empty_dir.clone()),
                "/scratch",
                false,
            ),
            mount(materialized, "/etc/cfg", true),
            mount(MountSource::UserHostPath(host.clone()), "/host", false),
        ];
        assert_eq!(
            NativeBackend::volumes_of(&s),
            vec![
                crate::kakoi::Volume {
                    path: "/scratch".into(),
                    read_only: false,
                },
                crate::kakoi::Volume {
                    path: "/etc/cfg".into(),
                    read_only: true,
                },
                crate::kakoi::Volume {
                    path: "/host".into(),
                    read_only: false,
                },
            ]
        );
        let host_gid = gid_of(&host);
        let target = another_group_than(host_gid);
        let verdict = Verdict {
            uid: Some(rustix::process::getuid().as_raw()),
            gid: Some(target),
            ..Verdict::default()
        };
        let b = NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", Cgroups::Off);
        b.hand_over_volumes(&s, &verdict).expect("hands over");
        assert_eq!(gid_of(&empty_dir), target);
        assert_eq!(gid_of(&config), target);
        assert_eq!(gid_of(&config.join("k")), target);
        assert_eq!(gid_of(&host), host_gid, "a host path is left alone");

        std::fs::remove_dir_all(&empty_dir).unwrap();
        let err = b.hand_over_volumes(&s, &verdict).expect_err("gone");
        assert!(err.to_string().contains("empty"), "{err}");
    }

    #[tokio::test]
    async fn the_confinement_warnings_are_the_verdicts_and_a_field_not_applied_is_one() {
        let b = NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", Cgroups::Off);
        let mut s = spec("nix:/nix/store/aaa-pkg", &[]);
        s.confinement.not_applied = vec!["fsGroup".into()];
        let warnings = b.confinement_warnings(&s).await;
        let said = match b.verdict_for(&s).await {
            Ok(verdict) => verdict.warnings,
            Err(e) => vec![e.to_string()],
        };
        assert_eq!(warnings, said);
        assert!(!warnings.is_empty());
        assert!(warnings.iter().all(|w| w.len() > 10), "{warnings:?}");
    }

    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(path)
            .expect("stat")
            .permissions()
            .mode()
            & 0o7777
    }

    fn fs_group_pvc(fs_group: Option<u32>) -> (tempfile::TempDir, ContainerSpec, Verdict) {
        use crate::pod_volume::{MountSource, ResolvedMount};
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let pv = root.path().join("pvc");
        std::fs::create_dir_all(pv.join("nested")).unwrap();
        std::fs::write(pv.join("nested/file"), "x").unwrap();
        for (path, mode) in [(pv.clone(), 0o755), (pv.join("nested"), 0o755)] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        std::fs::set_permissions(
            pv.join("nested/file"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let mut s = spec("nix:/nix/store/aaa-pkg", &[]);
        s.confinement.fs_group = fs_group.map(i64::from);
        s.mounts = vec![ResolvedMount {
            source: MountSource::PvcHostDir {
                path: pv,
                read_only: false,
            },
            mount_path: "/data".to_string(),
            read_only: false,
            sub_path: None,
        }];
        let verdict = Verdict {
            uid: Some(rustix::process::getuid().as_raw()),
            gid: Some(rustix::process::getgid().as_raw()),
            ..Verdict::default()
        };
        (root, s, verdict)
    }

    #[test]
    fn a_pvc_volume_is_handed_to_the_pods_fs_group_and_untouched_without_one() {
        let (root, s, verdict) = fs_group_pvc(None);
        let pv = root.path().join("pvc");
        let gid = gid_of(&pv);
        let fs_group = another_group_than(gid);
        let b = NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", Cgroups::Off);
        b.hand_over_volumes(&s, &verdict).expect("hands over");
        for path in [pv.clone(), pv.join("nested"), pv.join("nested/file")] {
            assert_eq!(gid_of(&path), gid, "{}", path.display());
        }
        assert_eq!(mode_of(&pv), 0o755);
        assert_eq!(mode_of(&pv.join("nested/file")), 0o644);

        let (root, s, verdict) = fs_group_pvc(Some(fs_group));
        let pv = root.path().join("pvc");
        b.hand_over_volumes(&s, &verdict).expect("hands over");
        for path in [pv.clone(), pv.join("nested"), pv.join("nested/file")] {
            assert_eq!(gid_of(&path), fs_group, "{}", path.display());
        }
        assert_eq!(mode_of(&pv), 0o2775);
        assert_eq!(mode_of(&pv.join("nested")), 0o2775);
        assert_eq!(mode_of(&pv.join("nested/file")), 0o664);
    }

    #[test]
    fn the_off_switch_and_a_host_path_keep_their_group_and_on_root_mismatch_skips_a_matching_root()
    {
        use crate::pod_volume::{MountSource, ResolvedMount};
        let (root, mut s, verdict) = fs_group_pvc(None);
        let pv = root.path().join("pvc");
        let gid = gid_of(&pv);
        let fs_group = another_group_than(gid);
        s.confinement.fs_group = Some(i64::from(fs_group));
        let host = root.path().join("host");
        std::fs::create_dir_all(&host).unwrap();
        s.mounts.push(ResolvedMount {
            source: MountSource::UserHostPath(host.clone()),
            mount_path: "/host".to_string(),
            read_only: false,
            sub_path: None,
        });
        let off = NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", Cgroups::Off)
            .with_fs_group(NativeFsGroup::Off);
        off.hand_over_volumes(&s, &verdict).expect("hands over");
        assert_eq!(gid_of(&pv), gid, "the off switch leaves a pvc alone");
        assert_eq!(mode_of(&pv), 0o755);

        let on = NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", Cgroups::Off);
        on.hand_over_volumes(&s, &verdict).expect("hands over");
        assert_eq!(gid_of(&pv), fs_group);
        assert_eq!(
            gid_of(&host),
            gid_of(root.path()),
            "a host path is left alone"
        );

        let later = pv.join("later");
        std::fs::write(&later, "x").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&later, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        s.confinement.fs_group_change_policy = Some("OnRootMismatch".to_string());
        on.hand_over_volumes(&s, &verdict).expect("hands over");
        assert_eq!(mode_of(&later), 0o644, "a matching root is skipped");
        s.confinement.fs_group_change_policy = Some("Always".to_string());
        on.hand_over_volumes(&s, &verdict).expect("hands over");
        assert_eq!(mode_of(&later), 0o664);
    }

    #[test]
    fn the_off_switch_reads_fs_group_as_not_applied_and_applied_drops_the_warning() {
        let mut s = spec("nix:/nix/store/aaa-pkg", &[]);
        s.confinement.fs_group = Some(65532);
        s.confinement.not_applied = vec!["fsGroup".into(), "procMount".into()];
        let on = NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", Cgroups::Off);
        let applied = on.confinement_of(&s);
        assert_eq!(applied.fs_group, Some(65532));
        assert_eq!(applied.not_applied, vec!["procMount".to_string()]);
        let off = on.with_fs_group(NativeFsGroup::Off);
        let refused = off.confinement_of(&s);
        assert_eq!(refused.fs_group, None);
        assert_eq!(refused.not_applied, s.confinement.not_applied);
    }

    #[test]
    fn the_off_switch_drops_the_change_policy_with_the_fs_group() {
        let mut s = spec("nix:/nix/store/aaa-pkg", &[]);
        s.confinement.fs_group = Some(65532);
        s.confinement.fs_group_change_policy = Some("OnRootMismatch".to_string());
        let on = NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", Cgroups::Off);
        assert_eq!(
            on.confinement_of(&s).fs_group_change_policy.as_deref(),
            Some("OnRootMismatch")
        );
        let off = on.with_fs_group(NativeFsGroup::Off);
        assert_eq!(off.confinement_of(&s).fs_group_change_policy, None);
    }

    #[test]
    fn a_matching_root_is_a_directory_in_the_group_with_every_bit_of_the_mask() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("dir");
        let file = root.path().join("file");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(&file, "x").unwrap();
        for path in [&dir, &file] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o2770)).unwrap();
            assert_eq!(mode_of(path), 0o2770, "{}", path.display());
        }
        let gid = gid_of(&dir);
        assert!(group_matches(&dir, gid, false));
        assert!(group_matches(&dir, gid, true));
        assert!(
            !group_matches(&file, gid_of(&file), false),
            "a file is never a matching root"
        );
        assert!(
            !group_matches(&dir, another_group_than(gid), false),
            "a root in another group does not match"
        );
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o0770)).unwrap();
        assert!(
            !group_matches(&dir, gid, false),
            "a root without setgid does not match"
        );
        assert!(!group_matches(&root.path().join("absent"), gid, false));
    }

    #[test]
    fn a_read_only_mount_or_a_read_only_claim_gives_the_fs_group_read_and_never_write() {
        use crate::pod_volume::MountSource;
        let b = NativeBackend::new(Isolation::HostProcess, "/tmp/nb-test-logs", Cgroups::Off);
        for (claim_read_only, mount_read_only) in [(true, false), (false, true)] {
            let (root, mut s, verdict) = fs_group_pvc(None);
            let pv = root.path().join("pvc");
            let fs_group = another_group_than(gid_of(&pv));
            s.confinement.fs_group = Some(i64::from(fs_group));
            s.mounts[0].read_only = mount_read_only;
            if let MountSource::PvcHostDir { read_only, .. } = &mut s.mounts[0].source {
                *read_only = claim_read_only;
            }
            b.hand_over_volumes(&s, &verdict).expect("hands over");
            let case = format!("claim {claim_read_only} mount {mount_read_only}");
            assert_eq!(gid_of(&pv), fs_group, "{case}");
            assert_eq!(mode_of(&pv), 0o2755, "{case}");
            assert_eq!(mode_of(&pv.join("nested")), 0o2755, "{case}");
            assert_eq!(mode_of(&pv.join("nested/file")), 0o644, "{case}");
        }
    }
}

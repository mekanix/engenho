//! Pluggable container runtime backends.
//!
//! The substrate's `ContainerRuntime` trait is THE seam between
//! kubelet (substrate-side) + the host's actual container runner
//! (podman, containerd via CRI, host processes, wasm components on
//! tatara-wasm). Backend impls
//! receive a typed `ContainerSpec` + return a typed
//! `ContainerStatus`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::error::KubeletError;
use crate::probe::HttpScheme;

/// Spec describing what the kubelet wants the backend to run.
/// Distilled from `engenho_types::core_v1::Pod.spec.containers[0]`.
/// What confinement a container runs under.
///
/// ── ★ UNCONFINED BY OMISSION IS THE DEFECT THIS TYPE EXISTS TO KILL ────────
/// Until 2026-09-06 `ContainerSpec` carried NO security fields at all and
/// `pod_to_container_specs` never read `container.securityContext`. So a Pod
/// declaring `runAsNonRoot: true`, `capabilities.drop: [ALL]` or
/// `readOnlyRootFilesystem: true` got NONE of it — the manifest stated a
/// posture, the runtime applied podman's defaults, and nothing anywhere said
/// the two disagreed. Exactly the shape of the dropped-mounts defect, one layer
/// more dangerous.
///
/// Every field here is NON-`Option` on purpose. An `Option<bool>` for
/// `privileged` has three states — true, false, and *nobody decided* — and the
/// third silently becomes whatever the runtime happens to do. With a plain
/// `bool` and a `Default` that encodes KUBERNETES' defaults rather than
/// podman's, "unconfined because nobody said" has no representation: a spec
/// always carries a disposition, and the only question is whose.
///
/// Tier: **parse-time-rejected**, not truly-unrepresentable. The type forces a
/// disposition to EXIST; it cannot force it to be the RIGHT one, and it does
/// not stop a caller writing `privileged: true`. The ceiling is C2 — whether
/// the runtime actually honours what we send is an observation about the world,
/// discharged by the differential against the CLI backend.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Confinement {
    /// Full host privileges. Kubernetes defaults this to false and so do we.
    pub privileged: bool,
    /// Mount the container's root filesystem read-only.
    pub read_only_root_fs: bool,
    /// Set `no_new_privs`, so `execve` cannot gain privileges via setuid.
    ///
    /// The POLARITY IS INVERTED relative to Kubernetes, deliberately.
    /// `allowPrivilegeEscalation: false` means "set `no_new_privs`", and carrying
    /// the negative through two layers is how a double negative eventually gets
    /// read backwards. Converted once, at the boundary, in
    /// [`Self::from_security_context`].
    pub no_new_privileges: bool,
    /// Capabilities to drop. `["ALL"]` is the hardened posture.
    pub cap_drop: Vec<String>,
    /// Capabilities to add back after the drops.
    pub cap_add: Vec<String>,
    /// uid to run as, when the Pod says so.
    pub run_as_user: Option<i64>,
    /// gid to run as, when the Pod says so.
    pub run_as_group: Option<i64>,
    /// `runAsNonRoot`, when the Pod says so.
    #[serde(default)]
    pub run_as_non_root: Option<bool>,
    /// `allowPrivilegeEscalation` as stated. `no_new_privileges` is Kubernetes'
    /// reading of it; a backend whose own default is stricter needs to tell
    /// "said true" from "said nothing".
    #[serde(default)]
    pub allow_escalation: Option<bool>,
    /// The reason a pod states for running with root, from its annotation.
    #[serde(default)]
    pub root_grant: Option<String>,
    /// The blue `access` value a pod carries, as its annotation states it.
    #[serde(default)]
    pub access: Option<String>,
    /// What a native pod asks of its mounts, as its annotation
    /// [`crate::private_mounts::MOUNTS_ANNOTATION`] states it.
    #[serde(default)]
    pub mounts: Option<String>,
    #[serde(default)]
    pub slice: Option<String>,
    /// `hostPID`, from the pod.
    #[serde(default)]
    pub host_pid: bool,
    /// `hostIPC`, from the pod.
    #[serde(default)]
    pub host_ipc: bool,
    /// `hostNetwork`, from the pod.
    #[serde(default)]
    pub host_network: bool,
    /// `seccompProfile.type`: the container's, else its pod's.
    #[serde(default)]
    pub seccomp_profile: Option<String>,
    /// The names in the pod's `securityContext.sysctls`.
    #[serde(default)]
    pub sysctls: Vec<String>,
    /// The paths of the pod's `hostPath` volumes typed as a device.
    #[serde(default)]
    pub devices: Vec<String>,
    /// The `devicePath`s of the container's `volumeDevices`.
    #[serde(default)]
    pub volume_devices: Vec<String>,
    /// What the pod sets that this node reads and does not apply, by field name.
    #[serde(default)]
    pub not_applied: Vec<String>,
    /// The pod's `securityContext.fsGroup`.
    #[serde(default)]
    pub fs_group: Option<i64>,
    /// The pod's `securityContext.fsGroupChangePolicy`.
    #[serde(default)]
    pub fs_group_change_policy: Option<String>,
}

impl Default for Confinement {
    /// KUBERNETES' defaults, not podman's.
    ///
    /// The distinction is the point: a container whose Pod said nothing must
    /// behave as Kubernetes specifies, not as whichever runtime happens to be
    /// underneath. `privileged: false` and `read_only_root_fs: false` are
    /// upstream's documented defaults; `no_new_privileges: false` matches
    /// `allowPrivilegeEscalation` defaulting to true.
    fn default() -> Self {
        Self {
            privileged: false,
            read_only_root_fs: false,
            no_new_privileges: false,
            cap_drop: Vec::new(),
            cap_add: Vec::new(),
            run_as_user: None,
            run_as_group: None,
            run_as_non_root: None,
            allow_escalation: None,
            root_grant: None,
            access: None,
            mounts: None,
            slice: None,
            host_pid: false,
            host_ipc: false,
            host_network: false,
            seccomp_profile: None,
            sysctls: Vec::new(),
            devices: Vec::new(),
            volume_devices: Vec::new(),
            not_applied: Vec::new(),
            fs_group: None,
            fs_group_change_policy: None,
        }
    }
}

impl Confinement {
    /// Read a Kubernetes `SecurityContext` into a disposition.
    ///
    /// `None` yields [`Self::default`] — the Kubernetes defaults — rather than
    /// "whatever the runtime does", which is the whole point of the type.
    #[must_use]
    pub fn from_security_context(
        sc: Option<&engenho_types::generated_v1_34::types::SecurityContext>,
    ) -> Self {
        let Some(sc) = sc else {
            return Self::default();
        };
        let caps = sc.capabilities.as_ref();
        let not_applied = [
            sc.proc_mount
                .as_deref()
                .is_some_and(|mount| mount != "Default")
                .then_some("procMount"),
            sc.app_armor_profile.is_some().then_some("appArmorProfile"),
            sc.se_linux_options.is_some().then_some("seLinuxOptions"),
        ]
        .into_iter()
        .flatten()
        .map(str::to_string)
        .collect();
        Self {
            privileged: sc.privileged.unwrap_or(false),
            read_only_root_fs: sc.read_only_root_filesystem.unwrap_or(false),
            // ★ The inversion, done ONCE. `allowPrivilegeEscalation` defaults to
            // true in Kubernetes, so an absent field must NOT set no_new_privs.
            no_new_privileges: !sc.allow_privilege_escalation.unwrap_or(true),
            cap_drop: caps.map(|c| c.drop.clone()).unwrap_or_default(),
            cap_add: caps.map(|c| c.add.clone()).unwrap_or_default(),
            run_as_user: sc.run_as_user,
            run_as_group: sc.run_as_group,
            run_as_non_root: sc.run_as_non_root,
            allow_escalation: sc.allow_privilege_escalation,
            root_grant: None,
            access: None,
            seccomp_profile: sc.seccomp_profile.as_ref().map(|p| p.r#type.clone()),
            not_applied,
            ..Self::default()
        }
    }

    /// Fill what the container left unset from its pod, as Kubernetes does: a
    /// container's own field wins. Read at this one place because a backend that
    /// reads only the container silently drops the pod's, and the workload runs
    /// as whoever the daemon is. The pod's own security fields are read here too,
    /// so none is ignored without a word.
    #[must_use]
    pub fn inheriting_pod(mut self, pod: &serde_json::Value) -> Self {
        let sc = pod.get("spec").and_then(|s| s.get("securityContext"));
        let int = |k: &str| {
            sc.and_then(|s| s.get(k))
                .and_then(serde_json::Value::as_i64)
        };
        self.run_as_user = self.run_as_user.or_else(|| int("runAsUser"));
        self.run_as_group = self.run_as_group.or_else(|| int("runAsGroup"));
        self.run_as_non_root = self.run_as_non_root.or_else(|| {
            sc.and_then(|s| s.get("runAsNonRoot"))
                .and_then(serde_json::Value::as_bool)
        });
        let annotation = |key: &str| {
            pod.get("metadata")
                .and_then(|m| m.get("annotations"))
                .and_then(|a| a.get(key))
                .and_then(serde_json::Value::as_str)
        };
        self.root_grant = annotation(crate::kakoi::GRANT_ANNOTATION)
            .filter(|reason| !reason.trim().is_empty())
            .map(str::to_string);
        self.access = annotation(crate::kakoi::ACCESS_ANNOTATION).map(str::to_string);
        self.mounts = annotation(crate::private_mounts::MOUNTS_ANNOTATION).map(str::to_string);
        self.slice = annotation(crate::cgroup::SLICE_ANNOTATION).map(str::to_string);
        let spec = pod.get("spec");
        let flag = |k: &str| {
            spec.and_then(|s| s.get(k))
                .and_then(serde_json::Value::as_bool)
        };
        self.host_pid = flag("hostPID").unwrap_or(false);
        self.host_ipc = flag("hostIPC").unwrap_or(false);
        self.host_network = flag("hostNetwork").unwrap_or(false);
        self.seccomp_profile = self.seccomp_profile.or_else(|| {
            sc.and_then(|s| s.get("seccompProfile"))
                .and_then(|p| p.get("type"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        });
        self.sysctls = strings_at(sc.and_then(|s| s.get("sysctls")), "name");
        self.fs_group = int("fsGroup");
        self.fs_group_change_policy = sc
            .and_then(|s| s.get("fsGroupChangePolicy"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        self.devices = host_path_devices(spec.and_then(|s| s.get("volumes")));
        let set = |k: &str| {
            sc.and_then(|s| s.get(k))
                .is_some_and(|v| !v.is_null() && v != &serde_json::json!([]))
        };
        for (field, present) in [
            ("fsGroup", set("fsGroup")),
            ("supplementalGroups", set("supplementalGroups")),
            ("appArmorProfile", set("appArmorProfile")),
            ("seLinuxOptions", set("seLinuxOptions")),
            (
                "shareProcessNamespace",
                flag("shareProcessNamespace") == Some(true),
            ),
            ("hostUsers", flag("hostUsers") == Some(false)),
        ] {
            if present && !self.not_applied.iter().any(|name| name == field) {
                self.not_applied.push(field.to_string());
            }
        }
        self
    }

    /// Read what only the container's own entry in the pod states.
    #[must_use]
    pub fn reading_container(mut self, container: &serde_json::Value) -> Self {
        self.volume_devices = strings_at(container.get("volumeDevices"), "devicePath");
        self
    }

    /// Read a container's `securityContext` out of the Pod JSON.
    ///
    /// # Errors
    ///
    /// [`KubeletError::InvalidPod`] when the subtree is present but cannot be
    /// parsed. That is deliberate and is the whole discipline of this type: a
    /// securityContext we cannot understand must NOT quietly become "no
    /// confinement". The Pod asked for something; if we cannot tell what, the
    /// only honest answers are to refuse or to apply the strictest reading, and
    /// refusing is the one that reaches a human.
    pub fn from_pod_json(
        sc: Option<&serde_json::Value>,
        pod: &str,
        container: &str,
    ) -> Result<Self, KubeletError> {
        let Some(sc) = sc else {
            return Ok(Self::default());
        };
        if sc.is_null() {
            return Ok(Self::default());
        }
        let parsed: engenho_types::generated_v1_34::types::SecurityContext =
            serde_json::from_value(sc.clone()).map_err(|e| KubeletError::InvalidPod {
                pod: pod.to_string(),
                reason: format!(
                    "container {container}: securityContext is present but unparseable ({e});                      refusing rather than running it unconfined"
                ),
            })?;
        Ok(Self::from_security_context(Some(&parsed)))
    }

    /// Whether this disposition asks for anything beyond the defaults.
    ///
    /// Used only to keep a rendered request minimal; it must never gate whether
    /// confinement is APPLIED, because "looks default" is not "is absent".
    #[must_use]
    pub fn is_kubernetes_default(&self) -> bool {
        self == &Self::default()
    }
}

fn strings_at(list: Option<&serde_json::Value>, key: &str) -> Vec<String> {
    list.and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get(key).and_then(serde_json::Value::as_str))
        .map(str::to_string)
        .collect()
}

fn host_path_devices(volumes: Option<&serde_json::Value>) -> Vec<String> {
    volumes
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|volume| volume.get("hostPath"))
        .filter(|path| {
            matches!(
                path.get("type").and_then(serde_json::Value::as_str),
                Some("CharDevice" | "BlockDevice")
            )
        })
        .filter_map(|path| path.get("path").and_then(serde_json::Value::as_str))
        .map(str::to_string)
        .collect()
}

// =================================================================
// Resources — what the Pod asked the kernel to enforce
// =================================================================

/// One declared resource bound.
///
/// ── ★ `Option` CONFLATES THE TWO STATES THAT MATTER ───────────────────────
/// `None` cannot distinguish *"the Pod declared no limit"* — a legitimate,
/// common Kubernetes state — from *"the Pod declared `512Mi` and we could not
/// parse it"*. Those demand opposite behaviour: the first runs unlimited
/// correctly, the second must NOT, because running unlimited is precisely the
/// silent failure where a manifest states a bound, the kernel enforces nothing,
/// and no line anywhere says the two disagree. Same argument that made
/// [`Confinement`] non-`Option`.
///
/// So the unparseable case is its OWN variant and carries the original text. A
/// backend cannot reach [`Self::Set`]'s value without matching, and the match
/// is non-exhaustive without handling [`Self::Unparseable`] — the compiler,
/// not a convention, is what stops the drop.
///
/// Tier: **parse-time-rejected**. The type forces the case to be HANDLED; it
/// cannot force the handling to be correct, and whether the kernel then applies
/// what we sent is an observation about the world (C2), discharged by reading
/// the cgroup back.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResourceBound {
    /// The Pod declared nothing. Kubernetes' own default: unlimited.
    #[default]
    Unset,
    /// A parsed bound, in this field's canonical unit (see [`Resources`]).
    Set(i64),
    /// Declared, and NOT parseable. Carries the original text so an error
    /// names what the manifest actually said.
    Unparseable(String),
}

impl ResourceBound {
    /// Read one quantity out of a `requests`/`limits` map.
    ///
    /// Absent key → [`Self::Unset`]. Present but unparseable →
    /// [`Self::Unparseable`], never `Unset`.
    #[must_use]
    pub fn read(map: Option<&serde_json::Value>, key: &str, unit: QuantityUnit) -> Self {
        let Some(raw) = map.and_then(|m| m.get(key)) else {
            return Self::Unset;
        };
        // A non-string (a bare JSON number) is legal in some manifests.
        let text = match raw {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Number(n) => n.to_string(),
            other => return Self::Unparseable(other.to_string()),
        };
        match text.parse::<engenho_types::primitives::Quantity>() {
            Ok(q) => match unit.extract(&q) {
                Some(v) => Self::Set(v),
                None => Self::Unparseable(text),
            },
            Err(_) => Self::Unparseable(text),
        }
    }

    /// The parsed value, if any. `None` for BOTH `Unset` and `Unparseable` —
    /// use only where the two genuinely behave alike (they rarely do).
    #[must_use]
    pub fn value(&self) -> Option<i64> {
        match self {
            Self::Set(v) => Some(*v),
            Self::Unset | Self::Unparseable(_) => None,
        }
    }

    /// The original text of a bound we could not parse.
    #[must_use]
    pub fn unparseable(&self) -> Option<&str> {
        match self {
            Self::Unparseable(s) => Some(s),
            Self::Unset | Self::Set(_) => None,
        }
    }
}

/// Which canonical unit a [`ResourceBound`] is read in.
///
/// cpu is milli-cores because that is Kubernetes' own quantum (`100m`);
/// memory is whole bytes because a milli-byte is meaningless and cgroup
/// `memory.max` takes bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuantityUnit {
    /// Milli-cores: `"1"` → 1000, `"100m"` → 100.
    MilliCores,
    /// Whole bytes: `"1Gi"` → `1_073_741_824`.
    Bytes,
}

impl QuantityUnit {
    fn extract(self, q: &engenho_types::primitives::Quantity) -> Option<i64> {
        let raw = match self {
            Self::MilliCores => q.milli_value()?,
            Self::Bytes => q.integer_value()?,
        };
        // A negative bound is not a thing the kernel accepts, and i64 is what
        // every downstream cgroup/argv surface takes.
        if raw < 0 {
            return None;
        }
        i64::try_from(raw).ok()
    }
}

/// What the Pod asked the kernel to enforce for one container.
///
/// ── ★ NOTHING READ THIS UNTIL 2026-09-14 ──────────────────────────────────
/// `ContainerSpec` carried no resources field at all, and no backend set a
/// single cgroup value, so **every container engenho has ever run was
/// unlimited** — while `engenho-scheduler`'s `fit.rs` packed nodes by
/// `allocatable − Σ requests`, i.e. the scheduler did arithmetic about a bound
/// the node then declined to enforce. A Pod could request 100m, burn 32 cores,
/// and both the manifest and the scheduler would still read correct.
///
/// `requests` and `limits` are BOTH carried because they lower to different
/// kernel knobs and conflating them is a real bug: a limit is a ceiling
/// (`cpu.max`, `memory.max`), a request is a weight under contention
/// (`cpu.weight`) and the scheduler's currency. Dropping requests would make
/// every pod equally important under CPU pressure.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resources {
    /// `resources.limits.cpu`, milli-cores. Lowers to `cpu.max`.
    pub cpu_limit_milli: ResourceBound,
    /// `resources.limits.memory`, bytes. Lowers to `memory.max`.
    pub memory_limit_bytes: ResourceBound,
    /// `resources.requests.cpu`, milli-cores. Lowers to `cpu.weight`.
    pub cpu_request_milli: ResourceBound,
    /// `resources.requests.memory`, bytes. Not a kernel ceiling — the
    /// scheduler's currency, and the floor for a future `memory.low`.
    pub memory_request_bytes: ResourceBound,
}

impl Resources {
    /// Read `resources.{limits,requests}.{cpu,memory}` off one entry of
    /// `spec.containers[]`.
    #[must_use]
    pub fn from_container_json(container: &serde_json::Value) -> Self {
        let resources = container.get("resources");
        let limits = resources.and_then(|r| r.get("limits"));
        let requests = resources.and_then(|r| r.get("requests"));
        Self {
            cpu_limit_milli: ResourceBound::read(limits, "cpu", QuantityUnit::MilliCores),
            memory_limit_bytes: ResourceBound::read(limits, "memory", QuantityUnit::Bytes),
            cpu_request_milli: ResourceBound::read(requests, "cpu", QuantityUnit::MilliCores),
            memory_request_bytes: ResourceBound::read(requests, "memory", QuantityUnit::Bytes),
        }
    }

    /// Every bound the manifest declared and we could not parse, in a stable
    /// order, as `(field, text)`. A backend refuses to start on a non-empty
    /// result rather than running the container unbounded.
    #[must_use]
    pub fn unparseable(&self) -> Vec<(&'static str, &str)> {
        [
            ("limits.cpu", &self.cpu_limit_milli),
            ("limits.memory", &self.memory_limit_bytes),
            ("requests.cpu", &self.cpu_request_milli),
            ("requests.memory", &self.memory_request_bytes),
        ]
        .into_iter()
        .filter_map(|(name, b)| b.unparseable().map(|t| (name, t)))
        .collect()
    }

    /// Whether anything at all was declared. `false` ⇒ byte-identical
    /// behaviour to before this type existed.
    #[must_use]
    pub fn is_unset(&self) -> bool {
        self == &Self::default()
    }

    /// `cpu.weight` for this container's cpu request, in cgroup v2's 1..=10000
    /// range.
    ///
    /// Upstream computes cgroup v1 `cpu.shares = max(2, milli * 1024 / 1000)`
    /// and the v2 conversion is `weight = 1 + ((shares - 2) * 9999) / 262142`.
    /// Both are reproduced rather than approximated, because a weight that is
    /// merely *plausible* silently redistributes CPU under contention.
    #[must_use]
    pub fn cpu_weight(&self) -> Option<u64> {
        let milli = self.cpu_request_milli.value()?;
        let shares = (i128::from(milli) * 1024 / 1000).max(2);
        let weight = 1 + ((shares - 2) * 9999) / 262_142;
        Some(weight.clamp(1, 10_000) as u64)
    }

    pub(crate) fn cpu_quota_us(&self) -> Option<i64> {
        let milli = self.cpu_limit_milli.value().filter(|m| *m > 0)?;
        let quota = i128::from(milli) * i128::from(CFS_PERIOD_US) / 1000;
        Some(i64::try_from(quota.max(i128::from(MIN_CFS_QUOTA_US))).unwrap_or(i64::MAX))
    }
}

/// The CFS period every Kubernetes kubelet uses. Not a tunable here: a
/// different period would make the same `cpu.max` numerator mean a different
/// fraction of a core than it does on every other cluster.
pub const CFS_PERIOD_US: u64 = 100_000;

pub(crate) const MIN_CFS_QUOTA_US: i64 = 1_000;

/// How long a container gets between `SIGTERM` and `SIGKILL` when it is
/// stopped — the pod's `spec.terminationGracePeriodSeconds`.
///
/// ── ★ READ FROM THE POD, FLOORED THE WAY UPSTREAM FLOORS IT ─────────────
/// Upstream defaults an absent field to 30 s
/// (`DefaultTerminationGracePeriodSeconds`) and its kubelet never gives a
/// container less than 2 s (`minimumGracePeriodInSeconds` in
/// `kuberuntime_container.go`, "always give containers a minimal shutdown
/// window to avoid unnecessary SIGKILLs"). A negative value is clamped the
/// same way: since v1.27 upstream reads it as 1 s, which the floor lifts to 2.
///
/// The only constructors apply that floor, so a zero-length window — a stop
/// that is really a `SIGKILL` — cannot be built. A value that is not an
/// integer is read as the default: the longer window is the conservative
/// guess for a field whose job is to protect a shutdown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminationGrace(Duration);

impl TerminationGrace {
    /// Upstream's default for a pod that declares none.
    pub const DEFAULT: Self = Self(Duration::from_secs(30));
    /// Upstream kubelet's floor: no container gets less.
    pub const MINIMUM: Duration = Duration::from_secs(2);

    /// A grace of `seconds`, floored at [`Self::MINIMUM`]. Negative seconds
    /// floor too.
    #[must_use]
    pub fn from_seconds(seconds: i64) -> Self {
        let declared = Duration::from_secs(u64::try_from(seconds).unwrap_or(0));
        Self(declared.max(Self::MINIMUM))
    }

    /// The grace a Pod declares in `spec.terminationGracePeriodSeconds`, or
    /// [`Self::DEFAULT`] when it declares none.
    #[must_use]
    pub fn of_pod(pod: &serde_json::Value) -> Self {
        pod.pointer("/spec/terminationGracePeriodSeconds")
            .and_then(serde_json::Value::as_i64)
            .map_or(Self::DEFAULT, Self::from_seconds)
    }

    /// The window itself.
    #[must_use]
    pub const fn duration(self) -> Duration {
        self.0
    }
}

impl Default for TerminationGrace {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Which Pod this container belongs to, as separate typed fields.
///
/// ── ★ THE JOIN IS LOSSY AND THE CODE SAYS SO ──────────────────────────────
/// [`ContainerSpec::name`] is `format!("{ns}_{pod}_{cname}")`, and
/// `kubelet.rs`'s own note forbids reversing it: an `_` in any part cannot be
/// split back, so two different Pods can produce the same backend name and a
/// parser cannot tell which it holds. That is fine while the only consumer is
/// podman, which just needs *a* unique string — and it is the blocker the
/// moment anything needs the Pod's IDENTITY rather than a handle.
///
/// CRI needs exactly that: `RunPodSandbox` takes a `PodSandboxMetadata` of
/// name + uid + namespace + attempt, and the runtime is required to key on it.
/// So the identity is carried as DATA rather than recovered by parsing — the
/// kubelet has all of it at construction and was already throwing it away.
///
/// Empty strings mean "constructed outside the Pod path" (a test, a direct
/// backend call). A backend that requires identity must check rather than
/// assume, which is why these are plain fields and not a newtype that would
/// imply validity nobody enforces.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodIdentity {
    /// `metadata.namespace`.
    pub namespace: String,
    /// `metadata.name`.
    pub name: String,
    /// `metadata.uid` — the field that actually distinguishes two Pods with
    /// the same name across a delete/recreate, and the one CRI keys on.
    pub uid: String,
    /// This container's own `name`, unfused from the pod's.
    pub container_name: String,
    /// Whether this is an init container (`spec.initContainers[]`).
    pub init: bool,
}

impl ContainerSpec {
    #[must_use]
    pub fn argv(&self) -> Vec<String> {
        let mut argv = self.entrypoint.clone().unwrap_or_default();
        argv.extend(self.command.iter().cloned());
        argv
    }
}

impl PodIdentity {
    /// Whether this carries a usable Pod identity. `false` for the default,
    /// which is what a non-Pod construction path produces.
    #[must_use]
    pub fn is_present(&self) -> bool {
        !self.namespace.is_empty() && !self.name.is_empty() && !self.container_name.is_empty()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerSpec {
    /// Logical container name (namespace/podname/container).
    pub name: String,
    /// Container image (e.g. "stefanprodan/podinfo:6.5.4").
    pub image: String,
    /// Environment variables.
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub entrypoint: Option<Vec<String>>,
    pub command: Vec<String>,
    /// This container's effective image-pull policy, resolved from its
    /// `imagePullPolicy` and image reference by [`PullPolicy::resolve`].
    ///
    /// Per-container because Kubernetes is: two containers in one pod may
    /// legitimately differ. Before this existed nothing read
    /// `imagePullPolicy` anywhere in the tree, so every container used the
    /// backend-wide `Never` default and any image not already in local
    /// storage failed with podman's "image not known" — a registry-shaped
    /// error for what was actually a policy that forbade the pull.
    pub pull_policy: Option<PullPolicy>,
    /// Per-pod DNS aliases (`--network-alias`) the kubelet computed from
    /// the Services whose selector matches this Pod's labels (M0.3
    /// cluster-DNS brick). Each alias is a Service-name form — `<svc>`,
    /// `<svc>.<ns>`, `<svc>.<ns>.svc.<cluster_domain>` — fed to podman's
    /// aardvark-dns so a pod on the shared user-defined network resolves
    /// Service names to backend pod IPs (headless multi-A, no `ClusterIP`).
    ///
    /// Empty = the Pod matched no Service (or the backend is on the
    /// ambient network, where aliases are meaningless). Carried on
    /// `ContainerSpec` (not a separate `start` arg) so the
    /// [`ContainerRuntime::start`] signature is unchanged and
    /// [`FakeBackend`] needs no new method — aliases are just data.
    ///
    /// ## Start-time only (accepted M0.3 limitation)
    ///
    /// Aliases are computed once, at pod-start, because `--network-alias`
    /// is a `podman run` flag that cannot be added to a running container
    /// without recreate. A Service created AFTER a pod starts does NOT
    /// retroactively alias that pod until it is recreated. The
    /// `EndpointsController` (reconciled) keeps Service→Endpoints current
    /// for any consumer reading Endpoints; this alias path is the
    /// convenience DNS layer. The M0.4 `engenho-dns` authority (hickory +
    /// `KubernetesAuthority` owning `ClusterIP` A-records + SRV) removes the
    /// limitation entirely — named here so this interim is a conscious
    /// shortest-correct step toward that destination, not the easy path.
    pub network_aliases: Vec<String>,
    /// Already-resolved volume mounts the kubelet computed from the Pod's
    /// `spec.volumes[]` + this container's `volumeMounts[]` (the M0.7
    /// kubelet-volumes brick). Each [`crate::pod_volume::ResolvedMount`]
    /// becomes a `-v <src>:<mountPath>[:ro]` argv entry in [`PodmanBackend::run_argv`].
    ///
    /// Carried as a plain DATA field on [`ContainerSpec`] (NOT a new `start`
    /// argument) — MIRRORING `network_aliases` — precisely so the
    /// [`ContainerRuntime::start`] signature stays unchanged and [`FakeBackend`]
    /// needs no new method: the Fake records the spec (mounts included), and a
    /// test reads them back via [`FakeBackend::spec_of`] with ZERO new plumbing.
    ///
    /// Empty `Vec` (the default) ⇒ behavior-preserving: a pod with no volumes
    /// produces `mounts: vec![]` ⇒ byte-identical `run_argv` to before this
    /// brick.
    ///
    /// ## Start-time only (accepted M0.7 limitation)
    ///
    /// Like `network_aliases`, mounts are materialized + bound once at
    /// pod-start (`-v` is a `podman run` flag). A configMap edited after a pod
    /// starts does NOT re-project into the running container until the pod is
    /// recreated — mirroring K8s' eventual re-projection is a named
    /// typed-deferred follow-up, not a silent miss.
    pub mounts: Vec<crate::pod_volume::ResolvedMount>,
    /// What confinement this container runs under.
    ///
    /// NOT `Option`. See [`Confinement`] — an absent disposition is how a Pod's
    /// declared securityContext gets silently replaced by the runtime's
    /// defaults, which is the defect this field exists to make unrepresentable.
    pub confinement: Confinement,
    /// Extra `/etc/hosts` entries in `"hostname:ip"` shape (`"host-gateway"`
    /// as the RHS resolves to the container-host gateway on Linux podman —
    /// what `--add-host <name>:host-gateway` does on the CLI). Used by the
    /// runtime to inject `host.containers.internal` on Linux native, where
    /// podman does NOT synthesize that hostname automatically (unlike
    /// podman-machine on macOS).
    pub host_add: Vec<String>,
    /// Which Pod this container belongs to, carried as typed fields because
    /// [`Self::name`]'s join cannot be reversed. See [`PodIdentity`].
    pub pod: PodIdentity,
    /// For an init container, whether it is a regular one or a native sidecar
    /// (`initContainers[i].restartPolicy: Always`, KEP-753). Always
    /// [`crate::lifecycle::InitKind::Regular`] for an app container.
    pub init_kind: crate::lifecycle::InitKind,
    /// What the Pod asked the kernel to enforce for this container.
    ///
    /// Default (all [`ResourceBound::Unset`]) ⇒ behaviour-preserving: a Pod
    /// declaring no resources produces the same argv / create-body as before
    /// this field existed. See [`Resources`] for why an unparseable bound is a
    /// distinct state rather than an absent one.
    pub resources: Resources,
    /// The pod's `SIGTERM` → `SIGKILL` window, carried to the runtime at
    /// start so a stop can honour it without a second lookup. A backend that
    /// stops with its own fixed timeout ignores it today; the native backend
    /// escalates on it.
    pub termination_grace: TerminationGrace,
    /// The container's `stdin`, `stdinOnce` and `tty`: what `kubectl attach`
    /// reaches. Default (all off) is the common case and changes nothing.
    pub stdio: ContainerStdio,
    /// The pod's `runtimeClassName` and the pod facts a class runtime decides
    /// on. `None` for a pod that names no class: it runs on the node's
    /// default runtime exactly as before.
    #[serde(default)]
    pub runtime_class: Option<RuntimeClassRequest>,
    /// The container's `workingDir`; `None` runs in the image's own.
    #[serde(default)]
    pub working_dir: Option<String>,
    /// What the Pod declares for its sandbox: hostname, DNS, host ports,
    /// sysctls. The same value on every container of one Pod.
    #[serde(default)]
    pub sandbox: crate::pod_sandbox::PodSandboxSpec,
    /// The registry credential this container's image is pulled with, from
    /// the Pod's `imagePullSecrets`.
    #[serde(skip)]
    pub pull_auth: Option<crate::pod_sandbox::RegistryAuth>,
}

/// A pod's `spec.runtimeClassName`, with the facts a class runtime reads that
/// [`ContainerSpec`] does not otherwise carry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeClassRequest {
    /// `spec.runtimeClassName`.
    pub name: String,
    /// `spec.restartPolicy`, `Always` when absent.
    pub restart_policy: String,
    /// `metadata.annotations`.
    pub annotations: BTreeMap<String, String>,
    /// This container's declared `ports[].containerPort`.
    pub ports: Vec<u16>,
    /// `spec.activeDeadlineSeconds`.
    pub active_deadline_seconds: Option<i64>,
}

impl RuntimeClassRequest {
    /// Read the request off a pod and one of its containers; `None` when the
    /// pod names no runtime class.
    #[must_use]
    pub fn of_pod(pod: &serde_json::Value, container: &serde_json::Value) -> Option<Self> {
        let name = pod.pointer("/spec/runtimeClassName")?.as_str()?.to_string();
        let annotations = pod
            .pointer("/metadata/annotations")
            .and_then(serde_json::Value::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
                    .collect()
            })
            .unwrap_or_default();
        let ports = container
            .get("ports")
            .and_then(serde_json::Value::as_array)
            .map(|ps| {
                ps.iter()
                    .filter_map(|p| p.get("containerPort")?.as_u64())
                    .filter_map(|p| u16::try_from(p).ok())
                    .collect()
            })
            .unwrap_or_default();
        Some(Self {
            name,
            restart_policy: pod
                .pointer("/spec/restartPolicy")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("Always")
                .to_string(),
            annotations,
            ports,
            active_deadline_seconds: pod
                .pointer("/spec/activeDeadlineSeconds")
                .and_then(serde_json::Value::as_i64),
        })
    }
}

/// A container's declared stdio: `spec.containers[i].{stdin,stdinOnce,tty}`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerStdio {
    /// Keep a stdin open for attachers.
    pub stdin: bool,
    /// Close that stdin after the first attacher detaches.
    pub stdin_once: bool,
    /// Run the main process on a terminal.
    pub tty: bool,
}

impl ContainerStdio {
    /// Read the three fields off a container's JSON; absent means false.
    #[must_use]
    pub fn from_container_json(c: &serde_json::Value) -> Self {
        let flag = |k: &str| c.get(k).and_then(serde_json::Value::as_bool) == Some(true);
        Self {
            stdin: flag("stdin"),
            stdin_once: flag("stdinOnce"),
            tty: flag("tty"),
        }
    }
}

/// Status the backend reports back.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerStatus {
    /// Opaque backend handle identifying the running container.
    pub container_id: String,
    /// What the runtime says the container's process is doing.
    ///
    /// ── ★ ONE FIELD, NOT `running: bool` + `exit_code: Option<i32>` ────────
    /// The pair admitted `running: false, exit_code: None` — stopped, with no
    /// word on how — and every reader resolved that with `unwrap_or(0)`, i.e.
    /// as a clean exit. A container killed by `SIGKILL` has exactly that shape (a
    /// signal has no exit code), so it was published as `Succeeded`. In
    /// [`RunState`] a stopped container either carries its
    /// [`ExitDisposition`](crate::cri::ExitDisposition) or is explicitly
    /// `Unknown`; there is no third, defaultable spelling.
    pub state: crate::cri::RunState,
    /// Pod-network IP assigned to the container (None until network setup).
    pub pod_ip: Option<String>,
}

impl ContainerStatus {
    /// Convenience constructor for tests / fakes.
    #[must_use]
    pub fn running(container_id: impl Into<String>, pod_ip: impl Into<String>) -> Self {
        Self {
            container_id: container_id.into(),
            state: crate::cri::RunState::Running,
            pod_ip: Some(pod_ip.into()),
        }
    }

    /// Whether the container is up right now.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.state.is_running()
    }
}

/// Typed options for [`ContainerRuntime::logs`] — the `kubectl logs` knobs.
///
/// Typed (NOT a bare bool / string bag) so each option is a named field the
/// podman `logs_argv` builder maps deterministically. M0.3 ships `tail`
/// (kubectl `--tail`); `timestamps` / `since` are forward-compat fields the
/// builder honors when set (off by default) so adding the kubectl flags later
/// is a one-line argv addition, not a new method.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogOptions {
    /// `--tail N` — return only the last `N` lines. `None` = all lines.
    pub tail: Option<u32>,
    /// `--timestamps` — prefix each line with an RFC3339 timestamp. Default
    /// `false`. Forward-compat (kubectl `--timestamps`).
    pub timestamps: bool,
    /// Resume a follow: the [`LogRead::cursor`] a previous read returned.
    /// Opaque to the caller; each backend says what it counts.
    #[serde(default)]
    pub from_byte: Option<u64>,
    /// `sinceSeconds` / `sinceTime`, resolved to an instant: only lines
    /// written at or after it.
    #[serde(default)]
    pub since: Option<std::time::SystemTime>,
}

impl LogOptions {
    /// The [`crate::cri_log::RenderOptions`] these options ask for.
    #[must_use]
    pub const fn render(&self) -> crate::cri_log::RenderOptions {
        crate::cri_log::RenderOptions {
            timestamps: self.timestamps,
            since: self.since,
            tail: self.tail,
        }
    }
}

/// A log read: the text, and where the next read of a follow resumes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogRead {
    /// The log text as `kubectl logs` prints it.
    pub text: String,
    /// Pass back as [`LogOptions::from_byte`] to read only what follows.
    pub cursor: u64,
}

/// Render a runtime's `--timestamps` output (`<RFC3339Nano> <message>` per
/// line, the shape podman and docker print) under `opts`, resuming after the
/// first `from_line` complete lines.
///
/// The cursor counts complete lines, not bytes: the bytes a caller sees
/// depend on `timestamps`, and a cursor that counted them would land
/// mid-line the moment the two disagreed. A last line with no newline yet is
/// not consumed. `since` and `timestamps` read the runtime's own stamp, so a
/// line's time is when the runtime saw it, never when it was read.
#[must_use]
pub fn render_timestamped(text: &str, opts: &LogOptions) -> LogRead {
    let from = usize::try_from(opts.from_byte.unwrap_or(0)).unwrap_or(usize::MAX);
    let complete: Vec<&str> = text
        .split_inclusive('\n')
        .filter(|l| l.ends_with('\n'))
        .collect();
    let fresh = complete.get(from..).unwrap_or_default();
    let mut records = Vec::new();
    for line in fresh {
        let body = line.strip_suffix('\n').unwrap_or(line);
        match body.split_once(' ') {
            Some((stamp, msg))
                if engenho_types::time::parse_rfc3339_system_time(stamp).is_some() =>
            {
                records.extend_from_slice(stamp.as_bytes());
                records.extend_from_slice(b" stdout F ");
                records.extend_from_slice(msg.as_bytes());
            }
            _ => records.extend_from_slice(body.as_bytes()),
        }
        records.push(b'\n');
    }
    let rendered = crate::cri_log::render(&records, opts.render(), false);
    LogRead {
        text: rendered.text,
        cursor: u64::try_from(from.min(complete.len()) + fresh.len()).unwrap_or(u64::MAX),
    }
}

/// Merge two `--timestamps` outputs (stdout, stderr) into one, ordered by
/// each line's stamp; a line without a parseable stamp keeps its place.
#[must_use]
pub fn merge_timestamped(stdout: &str, stderr: &str) -> String {
    let key = |l: &str| {
        l.split_once(' ')
            .and_then(|(s, _)| engenho_types::time::parse_rfc3339_system_time(s))
    };
    let mut out = stdout.split_inclusive('\n').peekable();
    let mut err = stderr.split_inclusive('\n').peekable();
    let mut merged = String::with_capacity(stdout.len() + stderr.len());
    loop {
        let take_err = match (out.peek(), err.peek()) {
            (Some(o), Some(e)) => match (key(o), key(e)) {
                (Some(a), Some(b)) => b < a,
                _ => false,
            },
            (None, Some(_)) => true,
            (_, None) => false,
        };
        let next = if take_err { err.next() } else { out.next() };
        match next {
            Some(l) => merged.push_str(l),
            None => break,
        }
    }
    merged
}

impl LogOptions {
    /// Options requesting all lines (the default).
    #[must_use]
    pub fn all() -> Self {
        Self::default()
    }

    /// Options requesting only the last `n` lines.
    #[must_use]
    pub fn tail(n: u32) -> Self {
        Self {
            tail: Some(n),
            ..Self::default()
        }
    }
}

/// The outcome of an `exec`-probe run inside a container — `podman exec
/// <id> <argv...>` reduced to the typed result the prober consumes. Per K8s,
/// `exit_code == 0` is the only success; the prober ignores stdout/stderr but
/// they are captured for diagnostics. Serde-derived per TYPED EMISSION.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecOutcome {
    /// Process exit code (`0` = success / healthy).
    pub exit_code: i32,
    /// Captured stdout (diagnostics).
    pub stdout: String,
    /// Captured stderr (diagnostics).
    pub stderr: String,
}

impl ExecOutcome {
    /// Convenience constructor for a clean exit (code 0, no output).
    #[must_use]
    pub fn success() -> Self {
        Self {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        }
    }

    /// Convenience constructor for a failed exit with `code`.
    #[must_use]
    pub fn failure(code: i32) -> Self {
        Self {
            exit_code: code,
            stdout: String::new(),
            stderr: String::new(),
        }
    }
}

/// Whether a container a PREVIOUS kubelet process started is still within
/// this runtime's reach.
///
/// ── ★ THE KUBELET'S RECORD OF WHAT IT STARTED IS IN-PROCESS ─────────────
/// A kubelet restart forgets every pod it was running. What happens next is a
/// property of the RUNTIME, not of the kubelet: podman keeps the containers
/// and can hand a running one back by name; a native backend's workloads were
/// children of the process that just went away. Reading a container the
/// kubelet can no longer reach as "never started" is how a
/// `restartPolicy: Never` Job pod was re-run in place on every ryn restart —
/// so the kubelet asks, and each backend has to answer (no default).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Readoption {
    /// `start` finds a RUNNING container a previous process left under the
    /// pod's deterministic name and adopts it instead of starting a second
    /// copy. A container that STOPPED while no kubelet watched is replaced,
    /// not adopted — its exit is not recovered (`pending-readopt-exited`).
    AdoptsRunning,
    /// A container a previous process started cannot be adopted, and how it
    /// ended cannot be learned. A pod whose stored status shows such a
    /// container is an exit nobody observed.
    ///
    /// It is NOT necessarily gone: podman (CLI) and CRI keep running it. The
    /// kubelet tears down whatever the runtime still holds under the stored
    /// id before it publishes the pod or starts it again; a native workload
    /// is out of the runtime's sight entirely (its table is per-process).
    ///
    /// The conservative arm, hence the `Default` — it can only make the
    /// kubelet refuse to re-run something, never re-run something twice.
    #[default]
    Cannot,
}

/// The pluggable container runtime trait. Pure runtime —
/// host-effecting; no I/O in trait shape, but every method
/// performs side-effecting work on the host.
#[async_trait]
pub trait ContainerRuntime: Send + Sync {
    /// Stable identifier for telemetry.
    fn name(&self) -> &'static str;

    /// This runtime's own version, when it can state one without asking a
    /// daemon.
    fn version(&self) -> Option<String> {
        None
    }

    /// Whether this runtime can hand back a container a previous kubelet
    /// process started. See [`Readoption`]. Required, not defaulted: a new
    /// backend must say which it is.
    fn readoption(&self) -> Readoption;

    /// [`Self::readoption`] for a pod naming `runtime_class` (`None` when it
    /// names none). A runtime that hands pods of a class to another runtime
    /// answers for the runtime that runs the pod; every other runtime
    /// answers as [`Self::readoption`].
    fn readoption_of(&self, runtime_class: Option<&str>) -> Readoption {
        let _ = runtime_class;
        self.readoption()
    }

    /// Stop every container this runtime adopted from an earlier process
    /// that no pod in `bound_pods` has claimed by starting it. `bound_pods` is
    /// the uids of the pods here that may still start: one already terminal or
    /// being deleted never will. A runtime that adopts nothing has nothing to
    /// release.
    async fn release_unclaimed(
        &self,
        bound_pods: &std::collections::BTreeSet<String>,
    ) -> Result<(), KubeletError> {
        let _ = bound_pods;
        Ok(())
    }

    #[allow(missing_docs)]
    /// What this backend would not enforce for `spec`, for an event a reader
    /// sees. Empty for a backend that has its own confinement.
    async fn confinement_warnings(&self, _spec: &ContainerSpec) -> Vec<String> {
        Vec::new()
    }

    fn resource_enforcement(&self) -> crate::cgroup::ResourceEnforcement;

    /// Run `argv` inside a previously-started container (`podman exec <id>
    /// <argv...>`). The SOLE runtime capability the exec-probe path needs —
    /// exec MUST go through the runtime because it requires the container's
    /// namespace (unlike httpGet/tcpSocket, which target the routable pod IP
    /// and go through the separate [`NetProber`] seam).
    ///
    /// Returns a typed [`ExecOutcome`] (`exit_code == 0` = healthy). A spawn /
    /// I/O failure that prevents the exec from RUNNING is a typed
    /// [`KubeletError::Backend`]; a process that ran and exited non-zero is a
    /// successful call returning a non-zero `exit_code` (the prober maps that
    /// to a probe failure, NOT a backend error).
    ///
    /// # Errors
    ///
    /// [`KubeletError::Backend`] if the runtime could not run the exec at all
    /// (no such container, spawn failure).
    async fn exec(&self, container_id: &str, argv: &[String]) -> Result<ExecOutcome, KubeletError>;

    /// Run `req.argv` inside a started container as a LIVE session: stdin
    /// wired while it runs, a pty when `req.tty`, and the exit observed
    /// through [`crate::stream::StreamSession::exit`]. The seam behind
    /// `kubectl exec -i`, `-t` and `cp`; [`Self::exec`] stays the batch seam
    /// probes use.
    ///
    /// # Errors
    ///
    /// [`KubeletError::StreamUnsupported`] from a runtime that cannot stream
    /// (the default), [`KubeletError::Backend`] when the session cannot start.
    async fn exec_stream(
        &self,
        container_id: &str,
        req: &crate::stream::StreamRequest,
    ) -> Result<crate::stream::StreamSession, KubeletError> {
        let _ = (container_id, req);
        Err(KubeletError::StreamUnsupported {
            runtime: self.name(),
            verb: crate::stream::StreamVerb::Exec,
            reason: "this runtime implements no streaming exec",
        })
    }

    /// Attach to a started container's main process: its output from now
    /// on, and its stdin when the container was started with `stdin: true`.
    ///
    /// # Errors
    ///
    /// [`KubeletError::StreamUnsupported`] from a runtime that cannot attach
    /// (the default), [`KubeletError::Backend`] for no such container.
    async fn attach(
        &self,
        container_id: &str,
        req: &crate::stream::StreamRequest,
    ) -> Result<crate::stream::StreamSession, KubeletError> {
        let _ = (container_id, req);
        Err(KubeletError::StreamUnsupported {
            runtime: self.name(),
            verb: crate::stream::StreamVerb::Attach,
            reason: "this runtime implements no attach",
        })
    }

    /// Start a container matching `spec`. Returns the new
    /// container's status (post-start; `pod_ip` may take a moment
    /// to materialize, callers should poll via `status` if None).
    ///
    /// # Errors
    ///
    /// Returns [`KubeletError::Backend`] if the runtime refused
    /// to start (image not found, OOM, etc).
    async fn start(&self, spec: &ContainerSpec) -> Result<ContainerStatus, KubeletError>;

    /// Look up status of a previously-started container. Returns
    /// `None` if not tracked.
    ///
    /// # Errors
    ///
    /// Returns [`KubeletError::Backend`] on backend inspection failure.
    async fn status(&self, container_id: &str) -> Result<Option<ContainerStatus>, KubeletError>;

    /// Stop a running container.
    ///
    /// Idempotent: stopping a container that already exited, or one the
    /// runtime no longer has, is success. The kubelet reads every stop's
    /// result, so a runtime that reported "already gone" as an error would
    /// wedge the restart of a container that vanished.
    ///
    /// A stop may return before the process is gone: the native backend
    /// hands the process to a termination task (`SIGTERM`, then `SIGKILL`
    /// after [`ContainerSpec::termination_grace`], then reap) so the caller's
    /// tick never waits out a grace period.
    ///
    /// # Errors
    ///
    /// Returns [`KubeletError::Backend`] if the backend cannot stop.
    async fn stop(&self, container_id: &str) -> Result<(), KubeletError>;

    /// Drop the container's record; equivalent to `docker rm`. Removing a
    /// container the runtime no longer has is success.
    ///
    /// # Errors
    ///
    /// [`KubeletError::NotReaped`] while the container's process has not been
    /// reaped — its stop is still in flight. The record stays, and so does
    /// the name, so a replacement cannot be started beside it.
    /// [`KubeletError::Backend`] on any other failure.
    async fn remove(&self, container_id: &str) -> Result<(), KubeletError>;

    /// Stream a container's stdout/stderr log. The `kubectl logs <pod>
    /// [-c <container>]` surface — the apiserver's Pod `/log` subresource
    /// asks the kubelet which asks this method.
    ///
    /// [`FakeBackend`] returns a per-container in-memory buffer (seeded at
    /// `start`) so tests assert exact stdout; [`PodmanBackend`] runs
    /// `podman logs [--tail N] <id>` via the pure [`PodmanBackend::logs_argv`]
    /// builder.
    ///
    /// # Errors
    ///
    /// [`KubeletError::Backend`] if the backend cannot read the log (no such
    /// container, podman spawn failure). A not-found container surfaces a
    /// typed error — never a silently-empty success.
    async fn logs(&self, container_id: &str, opts: &LogOptions) -> Result<String, KubeletError>;

    /// The container's cumulative CPU and working-set reading, for
    /// `metrics.k8s.io`. The default is unmeasurable, naming the backend: a
    /// backend that can read usage overrides it, and one that cannot never
    /// answers with zeros.
    ///
    /// # Errors
    ///
    /// [`KubeletError::Backend`] when the container is unknown.
    async fn usage(&self, _container_id: &str) -> Result<crate::usage::Reading, KubeletError> {
        Ok(crate::usage::Reading::Unmeasurable(format!(
            "the {} backend reports no resource usage",
            self.name()
        )))
    }

    /// [`Self::logs`], plus the cursor a follow resumes from.
    ///
    /// The default suits a backend whose log text is its raw stored bytes
    /// and whose `from_byte` is a byte offset into them: the cursor is the
    /// offset plus what was read. A backend whose printed text differs from
    /// what it stores (timestamps added, records parsed) overrides this.
    ///
    /// # Errors
    ///
    /// As [`Self::logs`].
    async fn read_log(
        &self,
        container_id: &str,
        opts: &LogOptions,
    ) -> Result<LogRead, KubeletError> {
        let text = self.logs(container_id, opts).await?;
        let cursor = opts.from_byte.unwrap_or(0) + u64::try_from(text.len()).unwrap_or(u64::MAX);
        Ok(LogRead { text, cursor })
    }
}

// =================================================================
// FakeBackend — in-memory, deterministic, for tests
// =================================================================

/// Deterministic fake runtime for integration tests. Records every
/// (start / stop / remove) call + lets tests inspect state.
#[derive(Default, Clone)]
pub struct FakeBackend {
    inner: Arc<Mutex<FakeState>>,
    /// What this fake says about containers a previous kubelet started.
    /// [`Readoption::Cannot`] unless [`FakeBackend::with_readoption`] says
    /// otherwise — the native backend's answer, and the case the kubelet has
    /// to be careful about.
    readoption: Readoption,
    /// Mint a container's id from its spec name, the way the native backend
    /// derives `namespace/pod/container` — so a fresh start after a kubelet
    /// restart carries the same id as the run the old kubelet lost. Set by
    /// [`FakeBackend::with_ids_from_names`].
    ids_from_names: bool,
    resource_enforcement: crate::cgroup::ResourceEnforcement,
}

#[derive(Default)]
struct FakeState {
    next_id: u64,
    containers: BTreeMap<String, ContainerStatus>,
    /// Last seen spec per `container_id`, kept for assertions.
    specs: BTreeMap<String, ContainerSpec>,
    /// Operations log so tests can assert backend invocations.
    pub events: Vec<FakeEvent>,
    /// Per-container stdout buffer keyed by `container_id`. Seeded at `start`
    /// from the spec name (deterministic) so [`ContainerRuntime::logs`]
    /// returns a known string a test can assert exactly; overridable per
    /// container name via [`FakeBackend::seed_log`].
    logs: BTreeMap<String, String>,
    /// Pre-seeded log content keyed by CONTAINER NAME (the `spec.name`). When
    /// `start` runs for a spec whose name has a seeded entry, that content is
    /// copied into `logs[container_id]`; otherwise a default
    /// `"<name> log line\n"` is used. Lets a test pin exact stdout (e.g.
    /// `hello-engenho`) before the container starts.
    seeded_logs_by_name: BTreeMap<String, String>,
    /// Programmable exec results keyed by CONTAINER NAME (the `spec.name`):
    /// each `exec` call pops the FRONT of the queue. An empty / absent queue
    /// for a container yields the default [`FakeBackend::default_exec`]
    /// outcome so a probe with no seeding still gets a deterministic answer.
    /// Seeded via [`FakeBackend::seed_exec`]. The exec call resolves the
    /// container NAME from the started spec (so a test seeds by the
    /// `<ns>_<pod>_<cname>` backend name, matching `seed_log`).
    seeded_exec_by_name: BTreeMap<String, VecDeque<ExecOutcome>>,
    /// The default exec outcome (used when a container has no seeded queue or
    /// the queue is drained). Defaults to success (exit 0) so a probe with no
    /// explicit seeding passes — tests opt into failure via `seed_exec` or
    /// `set_default_exec`.
    default_exec: Option<ExecOutcome>,
    /// Maps a backend `container_id` → the spec NAME it was started under, so
    /// `exec(container_id, ...)` can look up the name-keyed seeded queue.
    id_to_name: BTreeMap<String, String>,
    /// Container NAMES whose `start` must FAIL, with the backend message to
    /// fail with. Seeded via [`FakeBackend::seed_start_failure`].
    ///
    /// Without this seam the "the container runtime will not start anything"
    /// class was UNTESTABLE — which is exactly how a kubelet that wrote no pod
    /// status at all on a total start failure shipped. A fake that can only
    /// succeed cannot prove what happens when reality refuses.
    seeded_start_failures: BTreeMap<String, String>,
    /// Every `start` call per CONTAINER NAME, failed ones included. The
    /// operations log records only starts that happened, so without this a
    /// start retried in a hot loop against a seeded failure left no trace.
    start_attempts: BTreeMap<String, usize>,
    /// Container NAMES whose every `exec` misbehaves at the RUNTIME level
    /// rather than answering with an exit code. Seeded via
    /// [`FakeBackend::seed_exec_fault`]. Takes precedence over the exec queue.
    exec_faults: BTreeMap<String, FakeExecFault>,
    /// Container IDS whose `status` poll fails with this backend message, as
    /// an unreachable podman socket would. Seeded via
    /// [`FakeBackend::seed_status_fault`]. A poll that cannot answer is not a
    /// container that has not started, and without this seam nothing could
    /// tell the two apart.
    status_faults: BTreeMap<String, String>,
    /// Container IDS whose `stop` fails with this backend message, leaving
    /// the container as it was. Seeded via [`FakeBackend::seed_stop_fault`].
    /// A teardown that did not happen must not be reported as one that did.
    stop_faults: BTreeMap<String, String>,
    /// Container IDs whose `remove` is refused as
    /// [`KubeletError::NotReaped`], leaving the record — the native backend's
    /// answer while a stopped process is inside its grace period. Seeded via
    /// [`FakeBackend::hold_unreaped`].
    unreaped: BTreeSet<String>,
    /// The bound pod uids of every [`ContainerRuntime::release_unclaimed`]
    /// call, in order.
    releases: Vec<BTreeSet<String>>,
}

/// How a [`FakeBackend`] exec fails without the command ever answering.
///
/// The two cases a prober must tell apart from a non-zero exit: the runtime
/// returned an error (the command never ran — a probe is Blind), and the
/// runtime never returned at all (the probe times out — a Failure).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FakeExecFault {
    /// `exec` returns `Err(KubeletError::Backend(message))`, as a podman
    /// socket that refuses the connection would.
    Unavailable(String),
    /// `exec` never completes.
    Hang,
}

/// Operation log entry for `FakeBackend`. Tests assert this shape
/// to prove the kubelet drove the backend correctly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FakeEvent {
    /// `start(spec)` was invoked; spec name captured.
    Start(String),
    /// `stop(container_id)`.
    Stop(String),
    /// `remove(container_id)`.
    Remove(String),
    /// `start(spec)` found a running container already holding the spec's
    /// name and handed it back instead of starting a second copy (only under
    /// [`Readoption::AdoptsRunning`]); spec name captured.
    Adopt(String),
}

impl FakeBackend {
    /// Fresh empty backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// This backend, answering [`ContainerRuntime::readoption`] with
    /// `readoption`. Under [`Readoption::AdoptsRunning`] `start` adopts a
    /// running container that already holds the spec's name, as the podman
    /// API backend does.
    #[must_use]
    pub fn with_readoption(mut self, readoption: Readoption) -> Self {
        self.readoption = readoption;
        self
    }

    /// This backend, minting each container's id from its spec name instead
    /// of a counter — the native backend's deterministic ids.
    #[must_use]
    pub fn with_ids_from_names(mut self) -> Self {
        self.ids_from_names = true;
        self
    }

    #[allow(missing_docs)]
    #[must_use]
    pub fn with_resource_enforcement(
        mut self,
        enforcement: crate::cgroup::ResourceEnforcement,
    ) -> Self {
        self.resource_enforcement = enforcement;
        self
    }

    /// Make every `status` poll of `container_id` fail with `message` until
    /// [`FakeBackend::clear_status_fault`].
    pub async fn seed_status_fault(&self, container_id: &str, message: impl Into<String>) {
        self.inner
            .lock()
            .await
            .status_faults
            .insert(container_id.to_string(), message.into());
    }

    /// The runtime answers `status` for `container_id` again.
    pub async fn clear_status_fault(&self, container_id: &str) {
        self.inner.lock().await.status_faults.remove(container_id);
    }

    /// Make every `stop` of `container_id` fail with `message` until
    /// [`FakeBackend::clear_stop_fault`]. The container keeps running.
    pub async fn seed_stop_fault(&self, container_id: &str, message: impl Into<String>) {
        self.inner
            .lock()
            .await
            .stop_faults
            .insert(container_id.to_string(), message.into());
    }

    /// The runtime stops `container_id` again.
    pub async fn clear_stop_fault(&self, container_id: &str) {
        self.inner.lock().await.stop_faults.remove(container_id);
    }

    /// Refuse every `remove` of `container_id` as
    /// [`KubeletError::NotReaped`] until [`FakeBackend::reap`] — a stop whose
    /// process is still inside its grace period.
    pub async fn hold_unreaped(&self, container_id: &str) {
        self.inner
            .lock()
            .await
            .unreaped
            .insert(container_id.to_string());
    }

    /// The held process has been reaped; `remove` succeeds again.
    pub async fn reap(&self, container_id: &str) {
        self.inner.lock().await.unreaped.remove(container_id);
    }

    /// Snapshot of all containers currently tracked.
    pub async fn containers(&self) -> Vec<(String, ContainerStatus)> {
        let state = self.inner.lock().await;
        state
            .containers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// Snapshot of the operations log (for test assertions).
    pub async fn events(&self) -> Vec<FakeEvent> {
        self.inner.lock().await.events.clone()
    }

    /// The bound pod uids of every `release_unclaimed` call, in order.
    pub async fn releases(&self) -> Vec<BTreeSet<String>> {
        self.inner.lock().await.releases.clone()
    }

    /// Count of currently-running containers.
    pub async fn running_count(&self) -> usize {
        self.inner
            .lock()
            .await
            .containers
            .values()
            .filter(|s| s.is_running())
            .count()
    }

    /// Test hook: simulate a container exiting ON ITS OWN with
    /// `exit_code` (distinct from an operator-initiated [`stop`]). Flips
    /// the tracked container to [`RunState::Exited`](crate::cri::RunState)
    /// with that code, WITHOUT emitting a [`FakeEvent::Stop`] — modeling a
    /// process that terminated by itself rather than being told to. The
    /// kubelet's running-status poll then observes the terminated container
    /// on its next tick.
    ///
    /// No-op (silently) if `container_id` isn't tracked — mirrors a
    /// best-effort host observation.
    ///
    /// [`stop`]: ContainerRuntime::stop
    pub async fn set_exit(&self, container_id: &str, exit_code: i32) {
        self.set_run_state(
            container_id,
            crate::cri::RunState::Exited(crate::cri::ExitDisposition::Code(exit_code)),
        )
        .await;
    }

    /// Test hook: set what the runtime reports for `container_id` to any
    /// [`RunState`](crate::cri::RunState) — a signal death
    /// (`Exited(Signal(9))`), or a container the runtime has lost track of
    /// (`Unknown`), which [`Self::set_exit`] cannot express. Same no-op rule
    /// for an untracked id, and likewise emits no [`FakeEvent`].
    pub async fn set_run_state(&self, container_id: &str, run_state: crate::cri::RunState) {
        let mut state = self.inner.lock().await;
        if let Some(s) = state.containers.get_mut(container_id) {
            s.state = run_state;
        }
    }

    /// Test hook: pre-seed the exact log content a container of name
    /// `container_name` (the `spec.name`) will report. Must be called BEFORE
    /// the container starts; at `start` the content is copied into the
    /// container's log buffer keyed by its assigned `container_id`. Lets a
    /// test assert `kubectl logs` returns a known string (e.g.
    /// `"hello-engenho\n"`).
    /// Make `start` FAIL for `container_name` with `message`, as a podman
    /// spawn failure would.
    ///
    /// Models the real, measured failure: the launchd agent had no `podman` on
    /// PATH, so every start returned `spawn: No such file or directory` — for
    /// hours, on every tick, with no pod status ever written.
    pub async fn seed_start_failure(&self, container_name: &str, message: impl Into<String>) {
        self.inner
            .lock()
            .await
            .seeded_start_failures
            .insert(container_name.to_string(), message.into());
    }

    /// How many times `start` was called for `container_name`, whether it
    /// succeeded or not.
    pub async fn start_attempts(&self, container_name: &str) -> usize {
        self.inner
            .lock()
            .await
            .start_attempts
            .get(container_name)
            .copied()
            .unwrap_or(0)
    }

    /// `start` succeeds for `container_name` again — the cause of a
    /// [`FakeBackend::seed_start_failure`] was fixed.
    pub async fn clear_start_failure(&self, container_name: &str) {
        self.inner
            .lock()
            .await
            .seeded_start_failures
            .remove(container_name);
    }

    pub async fn seed_log(&self, container_name: &str, content: impl Into<String>) {
        let mut state = self.inner.lock().await;
        state
            .seeded_logs_by_name
            .insert(container_name.to_string(), content.into());
    }

    /// The current log buffer for a `container_id` (test inspection helper).
    pub async fn log_of(&self, container_id: &str) -> Option<String> {
        self.inner.lock().await.logs.get(container_id).cloned()
    }

    /// The [`ContainerSpec`] a container was started under (test inspection
    /// helper, mirrors [`FakeBackend::log_of`]). Because `mounts` lives ON
    /// `ContainerSpec`, this surfaces the resolved volume mounts the kubelet
    /// stamped — a test asserts `fake.spec_of(id).unwrap().mounts == expected`
    /// with ZERO new Fake plumbing.
    pub async fn spec_of(&self, container_id: &str) -> Option<ContainerSpec> {
        self.inner.lock().await.specs.get(container_id).cloned()
    }

    /// Test hook: program a SEQUENCE of [`ExecOutcome`]s that successive
    /// `exec` calls against the container of name `container_name` (the
    /// `spec.name`, i.e. `<ns>_<pod>_<cname>`) will return, FRONT first. Each
    /// `exec` pops one; when the queue drains, the default exec outcome
    /// applies (success unless [`FakeBackend::set_default_exec`] overrode it).
    ///
    /// This is the testability contract for the prober: seed
    /// `[failure, failure, success]` and a readiness probe flips ready at the
    /// right tick; seed all-failure and a liveness probe restarts — WITHOUT a
    /// real container.
    pub async fn seed_exec(
        &self,
        container_name: &str,
        outcomes: impl IntoIterator<Item = ExecOutcome>,
    ) {
        let mut state = self.inner.lock().await;
        state
            .seeded_exec_by_name
            .entry(container_name.to_string())
            .or_default()
            .extend(outcomes);
    }

    /// Test hook: set the DEFAULT exec outcome used when a container has no
    /// seeded queue (or it has drained). Lets a test make EVERY exec fail
    /// (e.g. always-failing liveness) with one call instead of seeding an
    /// unbounded queue.
    pub async fn set_default_exec(&self, outcome: ExecOutcome) {
        self.inner.lock().await.default_exec = Some(outcome);
    }

    /// Test hook: make every `exec` against the container of name
    /// `container_name` fail in the RUNTIME with `fault` instead of answering
    /// with an exit code. Applies until [`FakeBackend::clear_exec_fault`].
    pub async fn seed_exec_fault(&self, container_name: &str, fault: FakeExecFault) {
        self.inner
            .lock()
            .await
            .exec_faults
            .insert(container_name.to_string(), fault);
    }

    /// Test hook: the runtime recovers — `exec` against `container_name`
    /// answers with exit codes again (the seeded queue, then the default).
    pub async fn clear_exec_fault(&self, container_name: &str) {
        self.inner.lock().await.exec_faults.remove(container_name);
    }
}

#[async_trait]
impl ContainerRuntime for FakeBackend {
    fn name(&self) -> &'static str {
        "fake"
    }

    fn readoption(&self) -> Readoption {
        self.readoption
    }

    fn resource_enforcement(&self) -> crate::cgroup::ResourceEnforcement {
        self.resource_enforcement
    }

    async fn release_unclaimed(&self, bound_pods: &BTreeSet<String>) -> Result<(), KubeletError> {
        self.inner.lock().await.releases.push(bound_pods.clone());
        Ok(())
    }

    async fn exec(
        &self,
        container_id: &str,
        _argv: &[String],
    ) -> Result<ExecOutcome, KubeletError> {
        let mut state = self.inner.lock().await;
        // A not-tracked container is a typed backend error (never a fake pass).
        if !state.containers.contains_key(container_id) {
            return Err(KubeletError::Backend(format!(
                "no such container for exec: {container_id}"
            )));
        }
        // Resolve the spec NAME this id was started under, then pop the front
        // of its seeded queue; fall back to the configured default (success).
        let name = state.id_to_name.get(container_id).cloned();
        match name
            .as_deref()
            .and_then(|n| state.exec_faults.get(n))
            .cloned()
        {
            Some(FakeExecFault::Unavailable(message)) => {
                return Err(KubeletError::Backend(message));
            }
            Some(FakeExecFault::Hang) => {
                // Release the lock first: a hung exec must not also wedge
                // every other call into the fake.
                drop(state);
                return std::future::pending().await;
            }
            None => {}
        }
        let popped = name
            .as_deref()
            .and_then(|n| state.seeded_exec_by_name.get_mut(n))
            .and_then(VecDeque::pop_front);
        let outcome = popped
            .or_else(|| state.default_exec.clone())
            .unwrap_or_else(ExecOutcome::success);
        Ok(outcome)
    }

    async fn start(&self, spec: &ContainerSpec) -> Result<ContainerStatus, KubeletError> {
        let mut state = self.inner.lock().await;
        *state.start_attempts.entry(spec.name.clone()).or_default() += 1;
        // A seeded start failure short-circuits BEFORE any state mutation, so
        // a failed start leaves no container, no id, and no log — exactly as a
        // real spawn failure does.
        if let Some(msg) = state.seeded_start_failures.get(&spec.name) {
            return Err(KubeletError::Backend(msg.clone()));
        }
        if self.readoption == Readoption::AdoptsRunning {
            // The podman API backend's adopt-or-replace, in miniature: a
            // running container under this name is handed back; a stopped one
            // is dropped so the create below takes the name.
            let holders: Vec<String> = state
                .id_to_name
                .iter()
                .filter(|(_, name)| **name == spec.name)
                .map(|(id, _)| id.clone())
                .collect();
            for id in holders {
                match state.containers.get(&id) {
                    Some(held) if held.is_running() => {
                        let adopted = held.clone();
                        state.events.push(FakeEvent::Adopt(spec.name.clone()));
                        return Ok(adopted);
                    }
                    _ => {
                        state.containers.remove(&id);
                        state.id_to_name.remove(&id);
                    }
                }
            }
        }
        state.next_id += 1;
        let container_id = if self.ids_from_names {
            spec.name.clone()
        } else {
            format!("fake-{:08x}", state.next_id)
        };
        let pod_ip = format!("10.42.0.{}", state.next_id % 250);
        let status = ContainerStatus::running(container_id.clone(), pod_ip);
        state
            .containers
            .insert(container_id.clone(), status.clone());
        // Seed the log buffer: pre-seeded content for this container NAME if a
        // test set it (FakeBackend::seed_log), else a deterministic default
        // derived from the name so logs() always returns a non-empty,
        // assertable string.
        let log_content = state
            .seeded_logs_by_name
            .get(&spec.name)
            .cloned()
            .unwrap_or_else(|| format!("{} log line\n", spec.name));
        state.logs.insert(container_id.clone(), log_content);
        // Record id → spec-name so a later exec(container_id, ...) can resolve
        // the name-keyed seeded exec queue.
        state
            .id_to_name
            .insert(container_id.clone(), spec.name.clone());
        state.specs.insert(container_id, spec.clone());
        state.events.push(FakeEvent::Start(spec.name.clone()));
        Ok(status)
    }

    async fn status(&self, container_id: &str) -> Result<Option<ContainerStatus>, KubeletError> {
        let state = self.inner.lock().await;
        if let Some(message) = state.status_faults.get(container_id) {
            return Err(KubeletError::Backend(message.clone()));
        }
        Ok(state.containers.get(container_id).cloned())
    }

    async fn stop(&self, container_id: &str) -> Result<(), KubeletError> {
        let mut state = self.inner.lock().await;
        if let Some(message) = state.stop_faults.get(container_id) {
            return Err(KubeletError::Backend(message.clone()));
        }
        if let Some(s) = state.containers.get_mut(container_id) {
            s.state = crate::cri::RunState::Exited(crate::cri::ExitDisposition::Code(0));
        }
        state.events.push(FakeEvent::Stop(container_id.to_string()));
        Ok(())
    }

    async fn remove(&self, container_id: &str) -> Result<(), KubeletError> {
        let mut state = self.inner.lock().await;
        if state.unreaped.contains(container_id) {
            return Err(KubeletError::NotReaped {
                container_id: container_id.to_string(),
            });
        }
        state.containers.remove(container_id);
        state.specs.remove(container_id);
        state.logs.remove(container_id);
        state.id_to_name.remove(container_id);
        state
            .events
            .push(FakeEvent::Remove(container_id.to_string()));
        Ok(())
    }

    async fn logs(&self, container_id: &str, opts: &LogOptions) -> Result<String, KubeletError> {
        let state = self.inner.lock().await;
        let buf = state.logs.get(container_id).ok_or_else(|| {
            // No buffer → no such container. Typed error, never an empty Ok.
            KubeletError::Backend(format!("no such container for logs: {container_id}"))
        })?;
        if let Some(offset) = opts.from_byte {
            let start = usize::try_from(offset).unwrap_or(usize::MAX).min(buf.len());
            return Ok(String::from_utf8_lossy(&buf.as_bytes()[start..]).into_owned());
        }
        // Honor --tail by returning only the last N lines (mirrors podman's
        // `--tail` line semantics) so the fake's behavior matches the real
        // backend for the test assertions.
        match opts.tail {
            Some(n) if n > 0 => {
                let lines: Vec<&str> = buf.lines().collect();
                let start = lines.len().saturating_sub(n as usize);
                let tail = lines[start..].join("\n");
                // Preserve a trailing newline if the buffer had one.
                if buf.ends_with('\n') && !tail.is_empty() {
                    Ok(format!("{tail}\n"))
                } else {
                    Ok(tail)
                }
            }
            // tail=0 returns nothing (podman --tail 0); None returns all.
            Some(_) => Ok(String::new()),
            None => Ok(buf.clone()),
        }
    }
}

// =================================================================
// PodmanBackend — shells out to `podman` for local Mac/Linux
// =================================================================

/// Inject the Kubernetes service-discovery environment every container
/// gets from upstream's kubelet.
///
/// `kube-rs`, client-go and every other in-cluster client find the API
/// server by reading `KUBERNETES_SERVICE_HOST` and
/// `KUBERNETES_SERVICE_PORT`. Nothing in engenho set them, so
/// `Client::try_default()` fell through in-cluster detection to a
/// kubeconfig lookup and died. Measured 2026-08-30 with the real
/// pangea-operator, which started, logged its version, and exited 1:
///
/// ```text
/// Error: Kube(InferConfig(InferConfigError {
///     in_cluster: ReadEnvironmentVariable(NotPresent),
///     kubeconfig: ReadConfig(NotFound, "/app/.kube/config") }))
/// ```
///
/// The legacy Docker-link-style variables are emitted too. They are
/// deprecated and still read by older clients, and their absence is a
/// silent misconfiguration rather than an error.
///
/// A user-declared value WINS: upstream injects the service block
/// first and lets the pod's own `env` override it, which is how an
/// operator points a workload at a different API server.
///
/// NOT SUFFICIENT ON ITS OWN. `Config::incluster()` also needs the
/// projected `ServiceAccount` token and CA at
/// `/var/run/secrets/kubernetes.io/serviceaccount/`, which is the
/// separate SA-token brick. This closes the half that is cheap and
/// leaves the half that is not.
pub fn inject_kubernetes_service_env(env: &mut BTreeMap<String, String>, host: &str, port: u16) {
    let port_s = port.to_string();
    let tcp = format!("tcp://{host}:{port}");
    for (k, v) in [
        ("KUBERNETES_SERVICE_HOST", host.to_string()),
        ("KUBERNETES_SERVICE_PORT", port_s.clone()),
        ("KUBERNETES_SERVICE_PORT_HTTPS", port_s.clone()),
        ("KUBERNETES_PORT", tcp.clone()),
        (&format!("KUBERNETES_PORT_{port}_TCP"), tcp),
        (
            &format!("KUBERNETES_PORT_{port}_TCP_PROTO"),
            "tcp".to_string(),
        ),
        (&format!("KUBERNETES_PORT_{port}_TCP_PORT"), port_s),
        (
            &format!("KUBERNETES_PORT_{port}_TCP_ADDR"),
            host.to_string(),
        ),
    ] {
        // A pod that declares the variable itself keeps its value.
        env.entry(k.to_string()).or_insert(v);
    }
}

/// Does this `podman run` stderr mean the container NAME is taken?
///
/// ★ THE NEEDLE MUST MATCH WHAT PODMAN ACTUALLY PRINTS. This guard read
/// `.contains("already in use")` for its whole life, and podman says:
///
/// ```text
/// Error: name "ns_pod_container" is in use: container already exists
/// ```
///
/// which contains `is in use` and `already exists` and **never the literal
/// `already in use`**. So the reclaim path below it — correct, commented,
/// and exactly right — was unreachable, and a leftover container from a
/// crashed daemon wedged its pod FOREVER: the kubelet retried every 30s and
/// the name never came free. Measured 2026-08-30 against a real pangea
/// deployment.
///
/// Both spellings are accepted because the wording has changed across podman
/// releases and a missed match costs a permanently stuck pod, while a false
/// match costs one wasted `rm` of a name this kubelet already owns.
#[must_use]
fn is_name_conflict(stderr: &str) -> bool {
    stderr.contains("is in use")
        || stderr.contains("already in use")
        || stderr.contains("container already exists")
}

/// Does this `podman inspect` stderr mean no container has this id or name?
///
/// ★ `podman inspect` IS NOT `podman container inspect`. [`PodmanBackend::inspect_argv`]
/// runs the untyped form, which looks the name up as a container, then an
/// image, a volume, a network, a pod and an artifact, and only when every one
/// misses does it fail — with the generic word, not the container one. From
/// podman 5.7.0's source (`cmd/podman/inspect/inspect.go:254`, printed by
/// `formatError` in `cmd/podman/root.go`):
///
/// ```text
/// Error: no such object: "ns_pod_container"
/// ```
///
/// This predicate used to test only `no such container` and `not found`, so a
/// container the runtime no longer had came back as `Err("podman inspect
/// failed")` rather than `None`: the trait's "not tracked" answer turned into
/// a broken runtime, and the kubelet withholds a pod's status write on a
/// failed poll. The backend conformance matrix's `unknown id is absent` and
/// `remove` clauses are where that shows.
///
/// A podman that cannot answer at all is NOT an absent container, and must
/// stay an error — see the negative cases in its test.
#[must_use]
fn is_no_such_container(stderr: &str) -> bool {
    stderr.contains("no such object")
        || stderr.contains("no such container")
        || stderr.contains("not found")
}

/// `--pull` policy passed to `podman run`. Typed so the backend has ONE
/// extensible knob for image-pull behavior instead of a hard-coded flag.
///
/// M0.2 defaults to [`PullPolicy::Never`] because the only image the
/// real-container path uses (`busybox`) is pre-cached, and the host's
/// container credential helper is broken (a registry contact would fail).
/// The other variants keep the backend forward-compatible without a
/// second code path: when a cached miss is acceptable, the operator
/// selects [`PullPolicy::Missing`] / [`PullPolicy::IfNotPresent`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PullPolicy {
    /// Never contact a registry; the image MUST already be in local
    /// storage. Maps to `--pull never`. The M0.2 default.
    #[default]
    Never,
    /// Pull only when the image is absent from local storage. Maps to
    /// `--pull missing` (podman's "pull if not in store" mode).
    Missing,
    /// Kubernetes' `IfNotPresent`: use the local copy when present and do
    /// NOT contact the registry otherwise. Maps to `--pull missing`.
    ///
    /// CORRECTED 2026-08-30 — this mapped to `--pull newer`, which is a
    /// registry round-trip on every start to see whether a newer layer
    /// exists. That is close to `Always` and is the opposite of what the
    /// K8s name promises; the old doc comment said so itself ("so a stale
    /// cached layer is refreshed"). A policy named after an upstream
    /// concept must mean the upstream thing.
    IfNotPresent,
    /// Kubernetes' `Always`: contact the registry every start. Maps to
    /// `--pull always`.
    Always,
}

impl PullPolicy {
    /// Resolve a container's effective policy from its `imagePullPolicy`
    /// and its image reference, exactly as upstream does.
    ///
    /// Upstream's defaulting rule is not "IfNotPresent": an image with the
    /// `:latest` tag, or with no tag at all, defaults to `Always`, and
    /// everything else to `IfNotPresent`. Getting this wrong is invisible
    /// until a `:latest` deployment silently keeps running a stale image.
    ///
    /// An unrecognised spelling falls back to the default rule rather than
    /// to `Never`. `Never` would turn a typo into "image not known" — a
    /// message that blames the registry for a manifest mistake.
    #[must_use]
    pub fn resolve(declared: Option<&str>, image: &str) -> Self {
        match declared {
            Some("Always") => PullPolicy::Always,
            Some("Never") => PullPolicy::Never,
            Some("IfNotPresent") => PullPolicy::IfNotPresent,
            _ => {
                // Tag-bearing only if the last path segment has a colon —
                // a registry port (`host:5000/img`) is not a tag.
                let last = image.rsplit('/').next().unwrap_or(image);
                match last.split_once(':') {
                    Some((_, tag)) if tag != "latest" => PullPolicy::IfNotPresent,
                    _ => PullPolicy::Always,
                }
            }
        }
    }

    /// The `--pull` argument value this policy maps to.
    #[must_use]
    pub fn flag_value(self) -> &'static str {
        match self {
            PullPolicy::Never => "never",
            PullPolicy::Missing => "missing",
            PullPolicy::IfNotPresent => "missing",
            PullPolicy::Always => "always",
        }
    }
}

/// Podman network the backend attaches every container to. Typed so
/// the network-membership knob is a closed enum (mirroring [`PullPolicy`])
/// rather than a bare string threaded through the run path.
///
/// M0.3 defaults to [`PodmanNetwork::Named`]`("engenho-net")`: a single
/// shared user-defined network every engenho pod joins so containers
/// reach each other by IP (pod-to-pod L3 connectivity). On podman 5.x /
/// netavark a user-defined network is reachable container-to-container
/// AND surfaces a per-network IP under
/// `NetworkSettings.Networks.<net>.IPAddress` — which is what the
/// kubelet records as `status.podIP`. The legacy top-level
/// `NetworkSettings.IPAddress` field is empty on modern netavark, so a
/// shared named network is load-bearing for the podIP→Endpoints path.
///
/// [`PodmanNetwork::Default`] keeps the backend forward-compatible: an
/// operator who wants podman's ambient default network (no `--network`
/// flag) selects it. No `format!()` for the flag value — the typed
/// method returns the network name directly (per ★★ TYPED EMISSION).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "name")]
pub enum PodmanNetwork {
    /// Attach every container to a named user-defined network. The
    /// M0.3 default (`"engenho-net"`); [`PodmanBackend::ensure_network`]
    /// idempotently creates it before the first `start`.
    Named(String),
    /// Use podman's ambient default network — emit NO `--network` flag.
    /// Forward-compat escape hatch; the per-network IP extraction still
    /// works because the inspect template ranges over ALL networks.
    Default,
}

impl Default for PodmanNetwork {
    fn default() -> Self {
        Self::Named("engenho-net".to_string())
    }
}

impl PodmanNetwork {
    /// The network NAME this variant attaches to, or `None` for
    /// [`PodmanNetwork::Default`] (no explicit network). Used to decide
    /// whether `run_argv` emits a `--network <name>` flag and whether
    /// `ensure_network` has work to do. Typed accessor — no `format!()`.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        match self {
            PodmanNetwork::Named(n) => Some(n.as_str()),
            PodmanNetwork::Default => None,
        }
    }
}

/// Real podman backend. Shells out to the `podman` CLI on the host.
/// Designed for local engenho-managed clusters running on Darwin
/// (podman machine) + Linux nodes. Per the org's NO SHELL rule,
/// this is the ONE acceptable shell-out site — invoking `podman`
/// is the *integration boundary*, not orchestration glue.
///
/// ## Reliability invariants (M0.2)
///
///   * **Pull policy** — every `podman run` carries an explicit
///     `--pull <policy>` flag (default [`PullPolicy::Never`]) so the
///     backend never falls back to podman's ambient policy, which would
///     contact a registry through a possibly-broken credential helper.
///   * **`REGISTRY_AUTH_FILE`** — the backend NEVER hardcodes an auth
///     path. By default it inherits the spawned process env (tokio
///     `Command` inherits the parent env), so an operator/test that
///     exports `REGISTRY_AUTH_FILE` pointing at a valid (possibly empty
///     `{"auths":{}}`) authfile bypasses the broken machine credential
///     helper. [`registry_auth_file`] is an optional typed override that
///     sets the env var explicitly (deterministic for tests).
///   * **Deterministic naming** — the container name is built
///     deterministically by the kubelet (`<namespace>_<pod>`), so
///     status/stop/remove by-name is possible in a future item. `start`
///     surfaces a podman name-conflict as a recognizable typed error
///     (stderr contains "already in use") rather than a generic failure.
///
/// ## Networking invariants (M0.3)
///
///   * **Shared network membership** — every `podman run` carries
///     `--network <name>` (default `engenho-net`) so all engenho pods
///     join ONE user-defined network + reach each other by IP.
///     [`ensure_network`] idempotently creates it (exists-then-create)
///     before the first `start`.
///   * **Per-network IP extraction** — `inspect` reads the per-network
///     `NetworkSettings.Networks.<net>.IPAddress` (ranged over all
///     networks), NOT the empty legacy top-level `NetworkSettings.IPAddress`
///     field, so the kubelet records a real `status.podIP` → the
///     `EndpointsController` populates Service Endpoints with real IPs.
///   * **Prompt IP surfacing** — after a successful `run`, `start`
///     re-inspects so it can return `pod_ip: Some(..)` immediately,
///     closing the one-tick empty-Endpoints window.
///
/// [`registry_auth_file`]: PodmanBackend::registry_auth_file
/// [`ensure_network`]: PodmanBackend::ensure_network
pub struct PodmanBackend {
    /// Binary name or absolute path of the podman CLI (default `podman`).
    pub binary: String,
    /// `--pull` policy for `podman run` (default [`PullPolicy::Never`]).
    pub pull_policy: PullPolicy,
    /// The API server's `(host, port)`, injected into EVERY container as the
    /// `KUBERNETES_SERVICE_*` block.
    ///
    /// A node-level fact, like `network` and `pull_policy`, which is why it
    /// lives here rather than being stamped per pod. It was first written at
    /// ONE of the kubelet's three `backend.start` call sites and therefore
    /// missed the restart path — a crash-looping pod came back without the
    /// variables it crashed for lacking. Injecting at the single point every
    /// start converges on is the fix, not three stamps.
    pub kubernetes_service: Option<(String, u16)>,
    /// Optional explicit `REGISTRY_AUTH_FILE` value. `None` (the default)
    /// inherits the spawned process env — production reads the operator's
    /// ambient `REGISTRY_AUTH_FILE`. `Some(path)` forces it explicitly so
    /// a test is deterministic without depending on ambient env.
    pub registry_auth_file: Option<PathBuf>,
    /// Shared podman network every container joins (default
    /// [`PodmanNetwork::Named`]`("engenho-net")`). Makes pod-to-pod
    /// L3 connectivity + per-network IP extraction work.
    pub network: PodmanNetwork,
}

impl Default for PodmanBackend {
    fn default() -> Self {
        Self {
            binary: "podman".to_string(),
            pull_policy: PullPolicy::Never,
            kubernetes_service: None,
            registry_auth_file: None,
            network: PodmanNetwork::default(),
        }
    }
}

impl PodmanBackend {
    /// New backend using the host's `podman` from `$PATH`, pull policy
    /// [`PullPolicy::Never`], and `REGISTRY_AUTH_FILE` inherited from the
    /// process env.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// New backend with an explicit podman binary path. Other fields keep
    /// their defaults (pull Never + inherit auth env).
    #[must_use]
    pub fn with_binary(binary: impl Into<String>) -> Self {
        Self {
            binary: binary.into(),
            ..Self::default()
        }
    }

    /// Builder: set the API-server coordinates injected into every container.
    #[must_use]
    pub fn with_kubernetes_service(mut self, host: impl Into<String>, port: u16) -> Self {
        self.kubernetes_service = Some((host.into(), port));
        self
    }

    /// Builder: set the `--pull` policy.
    #[must_use]
    pub fn with_pull_policy(mut self, pull_policy: PullPolicy) -> Self {
        self.pull_policy = pull_policy;
        self
    }

    /// Builder: set an explicit `REGISTRY_AUTH_FILE` override. `None`
    /// inherits the process env (the default).
    #[must_use]
    pub fn with_registry_auth_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.registry_auth_file = Some(path.into());
        self
    }

    /// Builder: set the shared [`PodmanNetwork`] every container joins.
    /// Defaults to `Named("engenho-net")`; pass [`PodmanNetwork::Default`]
    /// to use podman's ambient network (no `--network` flag).
    #[must_use]
    pub fn with_network(mut self, network: PodmanNetwork) -> Self {
        self.network = network;
        self
    }

    // ── Pure typed argv builders (unit-testable without podman) ─────────
    //
    // Each builder emits the argv AFTER the binary, so a test can assert
    // the exact ContainerSpec → podman mapping without spawning a process.
    // The async methods below construct their `Command` from these vecs.

    /// `podman run` argv for `spec`, honoring `pull_policy` + `network` +
    /// per-pod `network_aliases`:
    /// `["run","-d", ("--network",<net>)?, ("--network-alias",<alias>)*, "--pull",<policy>,"--name",<name>, (-e k=v)*, <image>, (cmd)*]`.
    ///
    /// The `--network <name>` flag is emitted immediately after `-d` when
    /// the backend's [`PodmanNetwork`] names a network (the M0.3 default
    /// `engenho-net`); [`PodmanNetwork::Default`] omits it (ambient
    /// network).
    ///
    /// Each entry of `spec.network_aliases` becomes a `--network-alias
    /// <alias>` pair, emitted immediately AFTER the `--network <net>` pair
    /// and BEFORE `--pull` (deterministic, unit-assertable position).
    /// aardvark-dns (which already runs for a user-defined network) then
    /// resolves those alias names to this container's IP, so a pod resolves
    /// a Service name to the backend pod IPs (headless multi-A). Aliases
    /// are emitted ONLY when [`PodmanNetwork::name`] is `Some(_)`: on the
    /// ambient [`PodmanNetwork::Default`] network there is no aardvark-dns
    /// alias resolution, so aliases would be silently meaningless — we omit
    /// them entirely rather than emit a flag that does nothing.
    #[must_use]
    pub fn run_argv(&self, spec: &ContainerSpec) -> Vec<String> {
        let mut argv = vec!["run".to_string(), "-d".to_string()];
        // Shared-network membership: pod-to-pod L3 connectivity + a
        // per-network IP the kubelet records as status.podIP.
        if let Some(net) = self.network.name() {
            argv.push("--network".to_string());
            argv.push(net.to_string());
            // Service-name DNS aliases for aardvark-dns. ONLY on a named
            // user network (aardvark-dns resolves --network-alias names
            // there); on the ambient network they're meaningless, so the
            // `if let Some` guard already gates this block.
            for alias in &spec.network_aliases {
                argv.push("--network-alias".to_string());
                argv.push(alias.clone());
            }
        }
        argv.push("--pull".to_string());
        // The CONTAINER's own policy wins — that is Kubernetes' rule, and
        // two containers in one pod may legitimately differ. `None` means
        // the spec came from a non-pod path and falls back to the
        // backend-wide setting, which keeps every existing caller intact.
        argv.push(
            spec.pull_policy
                .unwrap_or(self.pull_policy)
                .flag_value()
                .to_string(),
        );
        argv.push("--name".to_string());
        argv.push(spec.name.clone());
        // (M0.7 kubelet-volumes) Already-resolved volume mounts → `-v` pairs,
        // emitted AFTER `--name` and BEFORE the `-e` env pairs (deterministic,
        // unit-assertable position; preserved in `spec.mounts` order). A
        // host-path source uses the absolute host path; a NamedVolume uses the
        // volume name. `:ro` is appended when the mount is read-only
        // (configMap/secret default; emptyDir read-write). Empty `spec.mounts`
        // (a pod with no volumes) emits nothing → byte-identical argv to before
        // this brick.
        for m in &spec.mounts {
            let src = match m.source.bind_source() {
                crate::pod_volume::BindSource::Path(p) => p.display().to_string(),
                crate::pod_volume::BindSource::Volume(n) => n.to_string(),
            };
            let spec_str = if m.read_only {
                format!("{src}:{}:ro", m.mount_path)
            } else {
                format!("{src}:{}", m.mount_path)
            };
            argv.push("-v".to_string());
            argv.push(spec_str);
        }
        // ── Confinement, rendered to argv ─────────────────────────────────
        // The two backends MUST apply the same disposition. A container that is
        // read-only under the API backend and writable under the CLI one is a
        // workload whose security posture depends on how the kubelet was
        // configured — and a differential test between them is only meaningful
        // if both actually render it.
        {
            let c = &spec.confinement;
            if c.privileged {
                argv.push("--privileged".to_string());
            }
            if c.read_only_root_fs {
                argv.push("--read-only".to_string());
            }
            if c.no_new_privileges {
                argv.push("--security-opt".to_string());
                argv.push("no-new-privileges".to_string());
            }
            for cap in &c.cap_drop {
                argv.push("--cap-drop".to_string());
                argv.push(cap.clone());
            }
            for cap in &c.cap_add {
                argv.push("--cap-add".to_string());
                argv.push(cap.clone());
            }
            // Same uid:gid rule as the API backend, and the same refusal: a gid
            // with no uid cannot be expressed, and inventing uid 0 would run
            // the container as root.
            if let Some(u) = c.run_as_user {
                argv.push("--user".to_string());
                argv.push(match c.run_as_group {
                    Some(g) => format!("{u}:{g}"),
                    None => u.to_string(),
                });
            }
        }
        // ── Resources, rendered to argv ───────────────────────────────────
        // Emitted AFTER confinement and BEFORE env, so the position is
        // deterministic and unit-assertable. An all-`Unset` `Resources` (a Pod
        // that declared nothing) pushes nothing → byte-identical argv to before
        // this brick, which is what makes the existing run_argv tests still
        // hold without edits.
        //
        // NOTE the asymmetry with `--cpus`: podman takes a FRACTIONAL core
        // count, Kubernetes states milli-cores, and integer division would turn
        // `500m` into `0` — i.e. a limit of zero cores, which podman rejects,
        // rather than the half core the manifest asked for. Rendered through a
        // decimal to keep the quantum.
        {
            let r = &spec.resources;
            if let Some(milli) = r.cpu_limit_milli.value() {
                argv.push("--cpus".to_string());
                argv.push(format!("{}.{:03}", milli / 1000, milli % 1000));
            }
            if let Some(bytes) = r.memory_limit_bytes.value() {
                argv.push("--memory".to_string());
                argv.push(format!("{bytes}b"));
            }
            if let Some(weight) = r.cpu_weight() {
                // podman speaks cgroup-v1 shares on the CLI and converts; the
                // v2 weight is what the kernel finally stores, so convert back
                // rather than re-deriving shares from milli a second time and
                // risking the two paths disagreeing.
                let shares = 2 + ((i128::from(weight) - 1) * 262_142) / 9999;
                argv.push("--cpu-shares".to_string());
                argv.push(shares.to_string());
            }
            if let Some(bytes) = r.memory_request_bytes.value() {
                argv.push("--memory-reservation".to_string());
                argv.push(format!("{bytes}b"));
            }
        }
        // The API-server coordinates every in-cluster client reads, merged
        // into a COPY so the pod's own declarations still win and the stored
        // spec is never mutated by rendering it.
        let env = match &self.kubernetes_service {
            Some((host, port)) => {
                let mut merged = spec.env.clone();
                inject_kubernetes_service_env(&mut merged, host, *port);
                merged
            }
            None => spec.env.clone(),
        };
        // BTreeMap iteration is sorted → deterministic env ordering.
        for (k, v) in &env {
            argv.push("-e".to_string());
            argv.push(format!("{k}={v}"));
        }
        if let Some(ep) = &spec.entrypoint {
            argv.push("--entrypoint".to_string());
            argv.push(serde_json::to_string(ep).unwrap_or_default());
        }
        argv.push(spec.image.clone());
        for arg in &spec.command {
            argv.push(arg.clone());
        }
        argv
    }

    /// `podman inspect` argv for `id` — the exact pipe template the
    /// status parser ([`parse_inspect`]) consumes.
    ///
    /// The third field reads the **per-network** IP by ranging over
    /// `NetworkSettings.Networks` — NOT the legacy top-level
    /// `NetworkSettings.IPAddress`, which is EMPTY on modern netavark
    /// (podman 5.x) when the container is on a user-defined network. Each
    /// engenho container is attached to exactly one network (`engenho-net`),
    /// so the range yields exactly that network's `IPAddress`. Ranging
    /// (rather than hard-coding the network name) keeps the template robust
    /// if [`PodmanNetwork`] is reconfigured. Empty (no networks / unbound)
    /// → `parse_inspect` yields `pod_ip = None`.
    ///
    /// [`parse_inspect`]: PodmanBackend::parse_inspect
    #[must_use]
    pub fn inspect_argv(id: &str) -> Vec<String> {
        vec![
            "inspect".to_string(),
            "--format".to_string(),
            "{{.State.Running}}|{{.State.ExitCode}}|{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}".to_string(),
            id.to_string(),
        ]
    }

    /// `podman network exists <name>` argv — exits 0 iff the network is
    /// already present. Used by [`ensure_network`] to make creation
    /// idempotent.
    ///
    /// [`ensure_network`]: PodmanBackend::ensure_network
    #[must_use]
    pub fn network_exists_argv(name: &str) -> Vec<String> {
        vec![
            "network".to_string(),
            "exists".to_string(),
            name.to_string(),
        ]
    }

    /// `podman network create <name>` argv — creates the shared
    /// user-defined network. A name-conflict (race / leftover) is treated
    /// as success by [`ensure_network`] (idempotent), mirroring the
    /// run-path "already in use" handling.
    #[must_use]
    pub fn network_create_argv(name: &str) -> Vec<String> {
        vec![
            "network".to_string(),
            "create".to_string(),
            name.to_string(),
        ]
    }

    /// `podman exec <id> <argv...>` for an exec-probe run. Pure (no podman) so
    /// the argv is unit-testable. The probe `command` is an argv (no shell) —
    /// each element is a separate token (TYPED EMISSION: `Command::arg` per
    /// element, never a `format!()`-joined shell string).
    #[must_use]
    pub fn exec_argv(id: &str, argv: &[String]) -> Vec<String> {
        let mut out = vec!["exec".to_string(), id.to_string()];
        out.extend(argv.iter().cloned());
        out
    }

    /// `podman exec [-i] [-t] <id> <argv...>` for a streaming session. `-t`
    /// only with a tty: the kubelet then runs podman on its own pty, so
    /// podman's terminal handling (and its resize forwarding) is the one
    /// the client drives.
    #[must_use]
    pub fn exec_stream_argv(id: &str, req: &crate::stream::StreamRequest) -> Vec<String> {
        let mut out = vec!["exec".to_string()];
        if req.stdin {
            out.push("-i".to_string());
        }
        if req.tty {
            out.push("-t".to_string());
        }
        out.push(id.to_string());
        out.extend(req.argv.iter().cloned());
        out
    }

    /// `podman attach --sig-proxy=false [--no-stdin] <id>`. Signals are not
    /// proxied: a client's `^C` on a detached terminal must not kill the
    /// container's main process.
    #[must_use]
    pub fn attach_argv(id: &str, req: &crate::stream::StreamRequest) -> Vec<String> {
        let mut out = vec!["attach".to_string(), "--sig-proxy=false".to_string()];
        if !req.stdin {
            out.push("--no-stdin".to_string());
        }
        out.push(id.to_string());
        out
    }

    /// `podman stop` argv for `id`.
    #[must_use]
    pub fn stop_argv(id: &str) -> Vec<String> {
        // `--ignore`: a container podman no longer has is already stopped.
        // Without it `podman stop` exits non-zero on a missing container, and
        // the kubelet — which reads every stop's result — could never restart
        // a container that vanished.
        vec!["stop".to_string(), "--ignore".to_string(), id.to_string()]
    }

    /// `podman rm -f` argv for `id`. `-f` force-stops then removes;
    /// the kubelet already does stop-then-remove so `-f` is redundant
    /// but harmless (and makes remove idempotent on a still-running id).
    #[must_use]
    pub fn rm_argv(id: &str) -> Vec<String> {
        vec!["rm".to_string(), "-f".to_string(), id.to_string()]
    }

    /// `podman logs [--tail N] [--timestamps] <id>` argv for a container's
    /// stdout/stderr. Pure (no podman) so the argv is unit-testable.
    ///
    /// `--tail N` is emitted only when [`LogOptions::tail`] is `Some(n)`;
    /// `--timestamps` only when [`LogOptions::timestamps`] is set. The order is
    /// deterministic (flags before the container id) so the argv is
    /// assertable.
    #[must_use]
    pub fn logs_argv(id: &str, opts: &LogOptions) -> Vec<String> {
        let mut argv = vec!["logs".to_string()];
        if let Some(n) = opts.tail {
            argv.push("--tail".to_string());
            argv.push(n.to_string());
        }
        if opts.timestamps {
            argv.push("--timestamps".to_string());
        }
        argv.push(id.to_string());
        argv
    }

    /// Parse the pipe-delimited `podman inspect --format` output into a
    /// typed [`ContainerStatus`]. Pure (no podman) so the parse is
    /// unit-testable. Expects `Running|ExitCode|IPAddress`.
    ///
    /// # Errors
    ///
    /// [`KubeletError::Backend`] when the output has fewer than 3
    /// pipe-separated fields (an unexpected podman shape — surfaced, never
    /// silently mis-parsed).
    pub fn parse_inspect(container_id: &str, text: &str) -> Result<ContainerStatus, KubeletError> {
        let text = text.trim();
        let parts: Vec<&str> = text.split('|').collect();
        if parts.len() < 3 {
            return Err(KubeletError::Backend(format!(
                "podman inspect output unexpected shape: {text}"
            )));
        }
        let state = if parts[0] == "true" {
            crate::cri::RunState::Running
        } else {
            // Stopped. An unreadable code is NOT a zero: it is a stop nobody
            // observed the cause of, and it stays `Unknown` so the kubelet
            // cannot report it as a clean exit.
            parts[1]
                .parse::<i32>()
                .map_or(crate::cri::RunState::Unknown, |code| {
                    crate::cri::RunState::Exited(crate::cri::ExitDisposition::Code(code))
                })
        };
        let pod_ip = if parts[2].is_empty() {
            None
        } else {
            Some(parts[2].to_string())
        };
        Ok(ContainerStatus {
            container_id: container_id.to_string(),
            state,
            pod_ip,
        })
    }

    /// Build a `podman` command from a pre-built argv, forwarding the
    /// `REGISTRY_AUTH_FILE` override when one is configured. When
    /// `registry_auth_file` is `None` the command inherits the parent
    /// process env (tokio `Command` inherits by default — we never call
    /// `env_clear`), so an ambient `REGISTRY_AUTH_FILE` flows through
    /// unchanged. podman reads the variable natively.
    #[allow(
        clippy::disallowed_methods,
        reason = "the podman CLI is a node tool; podman makes the pod's process"
    )]
    fn command(&self, argv: &[String]) -> tokio::process::Command {
        let mut cmd = tokio::process::Command::new(&self.binary);
        cmd.args(argv);
        if let Some(path) = &self.registry_auth_file {
            cmd.env("REGISTRY_AUTH_FILE", path);
        }
        cmd
    }

    /// Idempotently ensure the shared engenho podman network exists.
    ///
    /// Runs `podman network exists <name>` first; if that exits 0 the
    /// network is already present and we're done. Otherwise we run
    /// `podman network create <name>` and treat a name-conflict
    /// ("already exists" / "already used" — a race or a leftover) as
    /// success, mirroring the run-path name-conflict handling. A
    /// [`PodmanNetwork::Default`] backend has no named network to ensure,
    /// so this is a no-op.
    ///
    /// The kubelet/Runtime calls this once before the first `start`
    /// (or eagerly at construction) so every subsequent `podman run
    /// --network <name>` finds the network present.
    ///
    /// # Errors
    ///
    /// [`KubeletError::Backend`] if `podman network create` fails for a
    /// reason OTHER than the network already existing (spawn failure,
    /// permission denied, etc.) — surfaced, never silently swallowed.
    pub async fn ensure_network(&self) -> Result<(), KubeletError> {
        let Some(name) = self.network.name() else {
            // PodmanNetwork::Default — nothing to ensure.
            return Ok(());
        };

        // (1) exists? — `podman network exists <name>` exits 0 iff present.
        let exists = self
            .command(&Self::network_exists_argv(name))
            .output()
            .await
            .map_err(|e| KubeletError::Backend(format!("podman network exists spawn: {e}")))?;
        if exists.status.success() {
            return Ok(());
        }

        // (2) create — idempotent: a concurrent creator / leftover that
        // wins the race surfaces an "already exists" stderr we treat as
        // success (mirrors the run-path "already in use" handling).
        let created = self
            .command(&Self::network_create_argv(name))
            .output()
            .await
            .map_err(|e| KubeletError::Backend(format!("podman network create spawn: {e}")))?;
        if created.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&created.stderr);
        if stderr.contains("already exists") || stderr.contains("already used") {
            return Ok(());
        }
        Err(KubeletError::Backend(format!(
            "podman network create {name:?} failed (status {:?}): {stderr}",
            created.status.code(),
        )))
    }
}

#[async_trait]
impl ContainerRuntime for PodmanBackend {
    fn name(&self) -> &'static str {
        "podman"
    }

    /// The CLI's `start` answers a name collision with `rm -f` + re-run, so
    /// what a previous process left is replaced, never handed back
    /// (`pending-adopt-parity`, below).
    fn readoption(&self) -> Readoption {
        Readoption::Cannot
    }

    fn resource_enforcement(&self) -> crate::cgroup::ResourceEnforcement {
        crate::cgroup::ResourceEnforcement::Enforced
    }

    async fn exec(&self, container_id: &str, argv: &[String]) -> Result<ExecOutcome, KubeletError> {
        let cmd_argv = Self::exec_argv(container_id, argv);
        let out = self
            .command(&cmd_argv)
            .output()
            .await
            .map_err(|e| KubeletError::Backend(format!("podman exec spawn: {e}")))?;
        // A process that RAN and exited non-zero is a valid ExecOutcome (the
        // prober maps non-zero → probe failure); only a missing exit status
        // (signal-killed with no code) is treated as a non-zero failure here.
        let exit_code = out.status.code().unwrap_or(-1);
        Ok(ExecOutcome {
            exit_code,
            stdout: String::from_utf8_lossy(&out.stdout).to_string(),
            stderr: String::from_utf8_lossy(&out.stderr).to_string(),
        })
    }

    async fn exec_stream(
        &self,
        container_id: &str,
        req: &crate::stream::StreamRequest,
    ) -> Result<crate::stream::StreamSession, KubeletError> {
        crate::stream::spawn_local(
            self.command(&Self::exec_stream_argv(container_id, req)),
            req,
        )
    }

    async fn attach(
        &self,
        container_id: &str,
        req: &crate::stream::StreamRequest,
    ) -> Result<crate::stream::StreamSession, KubeletError> {
        crate::stream::spawn_local(self.command(&Self::attach_argv(container_id, req)), req)
    }

    async fn start(&self, spec: &ContainerSpec) -> Result<ContainerStatus, KubeletError> {
        // (M0.3 item a) Ensure the shared engenho network exists before the
        // first run so `--network <name>` resolves. Idempotent + cheap
        // (exists-check short-circuits after the first creation); a
        // PodmanNetwork::Default backend makes this a no-op.
        self.ensure_network().await?;

        let argv = self.run_argv(spec);
        let mut out = self
            .command(&argv)
            .output()
            .await
            .map_err(|e| KubeletError::Backend(format!("podman run spawn: {e}")))?;
        // What the remove said, kept for the retry-failure message below. podman
        // EXITS 0 while refusing to remove a container whose record is missing
        // from the store, so the exit code cannot be the signal — only the text.
        let mut rm_report = String::new();
        if !out.status.success() && is_name_conflict(&String::from_utf8_lossy(&out.stderr)) {
            // Idempotent start: a name conflict means a leftover container from
            // a crashed/killed prior daemon still holds this pod's deterministic
            // name (`<namespace>_<pod>_<container>`). Because the kubelet is
            // (re)starting this container, the apiserver pod spec is the source
            // of truth and no live container is tracked under that name — so the
            // leftover is safe to force-remove and recreate. Remove by name
            // (`rm -f` accepts a name or id) and retry the run exactly ONCE; a
            // second conflict is a genuine error surfaced below. This makes pod
            // start survive daemon restarts without manual `podman rm`.
            //
            // ── ★ DIVERGENCE FROM `PodmanApiBackend`, AND THIS SIDE IS THE
            // WEAKER ONE. `pending-adopt-parity`.
            //
            // The premise above — "no live container is tracked under that
            // name" — is FALSE, measured on rio 2026-09-14. After a daemon
            // restart lost the in-memory `LocalPod` map, a container was found
            // `Up 2 hours`, serving, and untracked by the kubelet that started
            // it. This branch would have `rm -f`'d it: a healthy container
            // killed and its pod IP changed, for a name collision the kubelet
            // caused itself.
            //
            // `PodmanApiBackend::start` now ADOPTS a running container and only
            // removes a stopped one. That is the correct disposition and this
            // path should acquire it — an inspect-before-remove, gated on
            // `State.Running` — rather than the two backends disagreeing about
            // whether a restart kills live workloads. Not done in the same
            // change because this retry path carries two hard-won corrections
            // (the stderr-wording match above, and the discarded-rm-output
            // lesson below) and is worth touching with its own test pass.
            let rm_out = self
                .command(&Self::rm_argv(&spec.name))
                .output()
                .await
                .map_err(|e| KubeletError::Backend(format!("podman rm (stale name) spawn: {e}")))?;
            // ★ The remove's own complaint used to be DISCARDED, and that cost a
            // real debugging session (2026-09-01). A leftover container sat in
            // `Created` with its store record missing, so `podman rm` printed
            // `getting container from store "<id>": container not known`, changed
            // nothing, AND EXITED 0. The retry then hit the same conflict and the
            // operator saw a bare `podman run failed (status 125)` with no hint
            // that a remove had been attempted, let alone why it did nothing.
            //
            // Measured cause: the REMOTE podman client (mac talking to the
            // machine VM over the socket) cannot reclaim that container, while
            // `podman machine ssh podman rm -f <name>` — the LOCAL client inside
            // the VM — removes it instantly. engenho's backend is the remote
            // client, so this is not reachable from here; the only useful thing
            // this code can do is say exactly what podman said.
            if !rm_out.stderr.is_empty() || !rm_out.status.success() {
                rm_report = String::from_utf8_lossy(&rm_out.stderr).trim().to_string();
            }
            out = self
                .command(&argv)
                .output()
                .await
                .map_err(|e| KubeletError::Backend(format!("podman run respawn: {e}")))?;
        }
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            // A name conflict that survived the remove+retry above is a real
            // failure (e.g. a live container we don't own) — surface the
            // specific class so the kubelet/test sees it rather than an opaque
            // failure.
            //
            // ★ THIS CALLS `is_name_conflict` NOW. It was `stderr.contains("already
            // in use")` — a second, drifted copy of that predicate which does NOT
            // match what podman actually emits (`name "..." is in use: container
            // already exists`). So the specific diagnostic never fired: every
            // surviving conflict fell through to the generic `podman run failed`
            // below, which is precisely the message that made a reclaim failure
            // look like a plain start failure. One predicate, one place.
            if is_name_conflict(&stderr) {
                let mut msg = format!(
                    "podman run name conflict for {:?}: a container with this name already exists \
                     and could not be reclaimed by remove+retry; stderr: {stderr}",
                    spec.name
                );
                if !rm_report.is_empty() {
                    msg.push_str(" | podman rm said: ");
                    msg.push_str(&rm_report);
                }
                return Err(KubeletError::Backend(msg));
            }
            return Err(KubeletError::Backend(format!(
                "podman run failed (status {:?}): {stderr}",
                out.status.code(),
            )));
        }
        let container_id = String::from_utf8_lossy(&out.stdout).trim().to_string();

        // (M0.3 item c) Re-inspect immediately so `start` can return a real
        // per-network `pod_ip` instead of always `None`, closing the
        // one-tick empty-Endpoints window. The IP is usually assigned by
        // the time `run` returns the container id; if it isn't yet (rare
        // race) we fall back to `RunState::Running, pod_ip: None` — the
        // kubelet's reconcile_running poll converges it on the next tick,
        // so this is a latency optimization, not a correctness dependency.
        // An inspect error here is non-fatal for the same reason: the
        // container DID start (run succeeded); we just couldn't read its IP
        // yet, so we return the started status and let the poll path retry.
        match self.status(&container_id).await {
            Ok(Some(observed)) if observed.is_running() => Ok(observed),
            _ => Ok(ContainerStatus {
                container_id,
                state: crate::cri::RunState::Running,
                pod_ip: None, // not yet readable; status() poll converges it
            }),
        }
    }

    async fn status(&self, container_id: &str) -> Result<Option<ContainerStatus>, KubeletError> {
        let argv = Self::inspect_argv(container_id);
        let out = self
            .command(&argv)
            .output()
            .await
            .map_err(|e| KubeletError::Backend(format!("podman inspect spawn: {e}")))?;
        if !out.status.success() {
            // Not found is a normal case; return None.
            let stderr = String::from_utf8_lossy(&out.stderr);
            if is_no_such_container(&stderr) {
                return Ok(None);
            }
            return Err(KubeletError::Backend(format!(
                "podman inspect failed: {stderr}"
            )));
        }
        let text = String::from_utf8_lossy(&out.stdout);
        Ok(Some(Self::parse_inspect(container_id, &text)?))
    }

    async fn stop(&self, container_id: &str) -> Result<(), KubeletError> {
        let argv = Self::stop_argv(container_id);
        let out = self
            .command(&argv)
            .output()
            .await
            .map_err(|e| KubeletError::Backend(format!("podman stop spawn: {e}")))?;
        if !out.status.success() {
            return Err(KubeletError::Backend(format!(
                "podman stop failed: {}",
                String::from_utf8_lossy(&out.stderr)
            )));
        }
        Ok(())
    }

    async fn remove(&self, container_id: &str) -> Result<(), KubeletError> {
        let argv = Self::rm_argv(container_id);
        let out = self
            .command(&argv)
            .output()
            .await
            .map_err(|e| KubeletError::Backend(format!("podman rm spawn: {e}")))?;
        if !out.status.success() {
            return Err(KubeletError::Backend(format!(
                "podman rm failed: {}",
                String::from_utf8_lossy(&out.stderr)
            )));
        }
        Ok(())
    }

    async fn logs(&self, container_id: &str, opts: &LogOptions) -> Result<String, KubeletError> {
        Ok(self.read_log(container_id, opts).await?.text)
    }

    /// `podman logs --timestamps`, always: the stamps are what `since`
    /// filters on and what a follow's line cursor stays aligned with
    /// whether or not the caller asked to see them.
    async fn read_log(
        &self,
        container_id: &str,
        opts: &LogOptions,
    ) -> Result<LogRead, KubeletError> {
        let stamped = LogOptions {
            timestamps: true,
            ..LogOptions::default()
        };
        let argv = Self::logs_argv(container_id, &stamped);
        let out = self
            .command(&argv)
            .output()
            .await
            .map_err(|e| KubeletError::Backend(format!("podman logs spawn: {e}")))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            // A not-found container is a typed error (the kubelet maps it to a
            // 404 / empty response upstream), NOT a silently-empty Ok.
            return Err(KubeletError::Backend(format!(
                "podman logs failed for {container_id}: {stderr}"
            )));
        }
        // The CLI writes the container's stdout to its stdout and the
        // container's stderr to its stderr; both are the log.
        let merged = merge_timestamped(
            &String::from_utf8_lossy(&out.stdout),
            &String::from_utf8_lossy(&out.stderr),
        );
        Ok(render_timestamped(&merged, opts))
    }
}

// =================================================================
// NetProber — the SECOND injectable seam (httpGet + tcpSocket)
// =================================================================
//
// exec goes through the ContainerRuntime (it needs the container namespace);
// httpGet/tcpSocket target the routable pod IP and have NO container-namespace
// dependency on a single node, so a separate NetProber keeps the runtime trait
// minimal AND keeps http/tcp unit-testable without a real socket (the trait IS
// the testability contract — FakeNetProber seeds verdicts).

/// Target for an `httpGet` probe — where to dial and what to ask.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpProbeTarget {
    /// The host dialled: the probe's `httpGet.host` when it sets one, else the
    /// pod IP (upstream probe/http/request.go:46-49). A hostname or an IP
    /// literal, IPv6 included.
    pub host: String,
    /// The resolved TCP port.
    pub port: u16,
    /// The request path.
    pub path: String,
    /// HTTP/HTTPS.
    pub scheme: HttpScheme,
    /// `httpHeaders`, in manifest order. A `Host` entry sets the Host header;
    /// a `User-Agent` or `Accept` entry replaces that default, and an empty
    /// one removes it (upstream request.go:63-92).
    pub headers: Vec<(String, String)>,
    /// The per-run timeout (`timeoutSeconds`).
    pub timeout: Duration,
}

/// Target for a `tcpSocket` probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpProbeTarget {
    /// The host dialled: the probe's `tcpSocket.host` when it sets one, else
    /// the pod IP (upstream prober.go:180-183).
    pub host: String,
    /// The resolved TCP port.
    pub port: u16,
    /// The per-run timeout (`timeoutSeconds`).
    pub timeout: Duration,
}

/// `host:port`, with an IPv6 literal bracketed — upstream's
/// `net.JoinHostPort`. The one rendering of a probe's authority, used for the
/// URL, the dial, and the error label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostPort<'a> {
    /// A hostname or an IP literal.
    pub host: &'a str,
    /// The port.
    pub port: u16,
}

impl std::fmt::Display for HostPort<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.host.parse::<std::net::Ipv6Addr>().is_ok() {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

/// The URL an `httpGet` probe requests — upstream's `formatURL`
/// (probe/http/request.go:95-109): the lower-case scheme, the dialled host
/// joined with the port, then the path, with a `/` put in front of a path
/// that lacks one. The port is always written, `:80` included.
#[derive(Clone, Copy, Debug)]
pub struct ProbeUrl<'a>(pub &'a HttpProbeTarget);

impl std::fmt::Display for ProbeUrl<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let t = self.0;
        let authority = HostPort {
            host: &t.host,
            port: t.port,
        };
        let slash = if t.path.starts_with('/') { "" } else { "/" };
        write!(f, "{}://{authority}{slash}{}", t.scheme.as_str(), t.path)
    }
}

/// Typed I/O failure for a network probe. It never escapes the prober and never
/// aborts the tick; `run_handler` classifies each variant exhaustively. A
/// request that went out and was answered badly is a probe `Failure`
/// (`Connect`, `Timeout`, `Io`). A request that was never sent (`Setup`) is
/// `Blind`: it says nothing about the workload and can never restart it.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProbeIoError {
    /// The connection was refused / reset / unreachable.
    #[error("connect failed to {target}: {reason}")]
    Connect {
        /// `ip:port` label.
        target: String,
        /// Underlying reason.
        reason: String,
    },
    /// The request timed out.
    #[error("probe timed out to {target}")]
    Timeout {
        /// `ip:port` label.
        target: String,
    },
    /// Any other I/O error on a SENT request (DNS, TLS, malformed response).
    #[error("probe io error: {0}")]
    Io(String),
    /// The prober could not form the request, so nothing was sent.
    #[error("probe could not be set up ({stage}): {reason}")]
    Setup {
        /// Which step of forming the request failed.
        stage: ProbeSetupStage,
        /// Underlying reason.
        reason: String,
    },
}

/// Which step of forming a network probe request failed — before anything
/// reached the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeSetupStage {
    /// The probe URL did not parse.
    Url,
    /// The HTTP client could not be built.
    Client,
    /// The request could not be assembled (for example an invalid header).
    Request,
}

impl std::fmt::Display for ProbeSetupStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ProbeSetupStage::Url => "url",
            ProbeSetupStage::Client => "client",
            ProbeSetupStage::Request => "request",
        })
    }
}

/// The network-probe seam: httpGet + tcpSocket against the routable pod IP.
/// Held by the [`Kubelet`](crate::Kubelet) as `Arc<dyn NetProber>`, defaulting
/// to [`TokioNetProber`], overridable for tests with [`FakeNetProber`].
#[async_trait]
pub trait NetProber: Send + Sync {
    /// Issue an HTTP GET against `target`; return the HTTP status code. The
    /// prober treats 2xx/3xx as success.
    ///
    /// # Errors
    ///
    /// [`ProbeIoError`] on connect-refused / timeout / I/O error (the prober
    /// maps any of these to a probe failure).
    async fn http_get(&self, target: &HttpProbeTarget) -> Result<u16, ProbeIoError>;

    /// Open a TCP connection to `target` (and immediately close it — proving
    /// only that the port is listening).
    ///
    /// # Errors
    ///
    /// [`ProbeIoError`] on connect-refused / timeout.
    async fn tcp_connect(&self, target: &TcpProbeTarget) -> Result<(), ProbeIoError>;
}

/// Real network prober. `tcpSocket` uses [`tokio::net::TcpStream::connect`];
/// `httpGet` uses a `reqwest` client configured the way upstream's prober
/// configures its `http.Client` (probe/http/http.go:41-60, prober.go:60):
///
/// * the URL is [`ProbeUrl`] — a typed rendering, never a `format!()` of URL
///   syntax;
/// * a redirect to another HOSTNAME is not followed: its 3xx is the answer,
///   which passes. A redirect to the same hostname is followed, whatever its
///   port, up to ten requests;
/// * no proxy, whatever the environment says, and TLS certificates are not
///   verified;
/// * `User-Agent: kube-probe/<major>.<minor>` and `Accept: */*` unless the
///   probe's `httpHeaders` set them, `Connection: close`.
#[derive(Default)]
pub struct TokioNetProber {
    face: engenho_types::ApiFace,
}

impl TokioNetProber {
    /// New real net prober.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl From<engenho_types::ApiFace> for TokioNetProber {
    fn from(face: engenho_types::ApiFace) -> Self {
        Self { face }
    }
}

/// The most requests one probe makes following redirects (upstream's
/// `RedirectChecker`: `len(via) >= 10` stops the chain).
const MAX_PROBE_REQUESTS: usize = 10;

/// A redirect chain that reached [`MAX_PROBE_REQUESTS`]. The workload was
/// asked and kept redirecting, so it is a failure, not a blind run.
#[derive(Debug, thiserror::Error)]
#[error("stopped after 10 redirects")]
struct RedirectLimit;

/// Upstream's probe redirect rule with `followNonLocalRedirects = false`
/// (probe/http/http.go:126-141): a redirect whose HOSTNAME differs from the
/// first request's is not followed (the port is not part of the comparison),
/// so the 3xx itself is the response; a same-host chain errors once it has
/// made [`MAX_PROBE_REQUESTS`] requests.
fn local_redirects_only() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        let first_host = attempt.previous().first().map(reqwest::Url::host_str);
        let same_host = first_host.is_none_or(|first| first == attempt.url().host_str());
        let exhausted = attempt.previous().len() >= MAX_PROBE_REQUESTS;
        if !same_host {
            attempt.stop()
        } else if exhausted {
            attempt.error(RedirectLimit)
        } else {
            attempt.follow()
        }
    })
}

/// The request headers of one probe: the probe's own `httpHeaders` (each
/// appended, so a repeated name keeps every value), then upstream's defaults
/// (probe/http/request.go:63-92) — `User-Agent: kube-probe/<major>.<minor>`
/// and `Accept: */*` when the probe does not set them, neither when it sets
/// them EMPTY — and `Connection: close` (upstream disables keep-alives).
///
/// One gap on the wire, not in this map: reqwest adds `Accept: */*` to any
/// request without an Accept, so an emptied Accept still reaches the workload
/// as `*/*` where upstream sends none. The two mean the same (RFC 9110
/// 12.5.1: no Accept is any media type); `tests/oracle_prober.rs` declares it.
///
/// # Errors
///
/// [`ProbeIoError::Setup`] at [`ProbeSetupStage::Request`] for a name or
/// value that cannot be a header. Nothing is sent.
fn probe_request_headers(
    user: &[(String, String)],
    face: engenho_types::ApiFace,
) -> Result<reqwest::header::HeaderMap, ProbeIoError> {
    use reqwest::header::{ACCEPT, CONNECTION, HeaderMap, HeaderName, HeaderValue, USER_AGENT};
    let setup = |reason: String| ProbeIoError::Setup {
        stage: ProbeSetupStage::Request,
        reason,
    };
    let mut headers = HeaderMap::new();
    for (name, value) in user {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|e| setup(e.to_string()))?;
        let value = HeaderValue::from_str(value).map_err(|e| setup(e.to_string()))?;
        headers.append(name, value);
    }
    let user_agent = [
        "kube-probe/",
        face.version().major(),
        ".",
        face.version().minor(),
    ]
    .concat();
    for (name, default) in [
        (USER_AGENT, HeaderValue::from_str(&user_agent)),
        (ACCEPT, Ok(HeaderValue::from_static("*/*"))),
    ] {
        match headers.get(&name).map(HeaderValue::is_empty) {
            None => {
                headers.insert(name, default.map_err(|e| setup(e.to_string()))?);
            }
            Some(true) => {
                headers.remove(&name);
            }
            Some(false) => {}
        }
    }
    headers.insert(CONNECTION, HeaderValue::from_static("close"));
    Ok(headers)
}

#[async_trait]
impl NetProber for TokioNetProber {
    async fn http_get(&self, target: &HttpProbeTarget) -> Result<u16, ProbeIoError> {
        let authority = HostPort {
            host: &target.host,
            port: target.port,
        };
        let url = reqwest::Url::parse(&ProbeUrl(target).to_string()).map_err(|e| {
            ProbeIoError::Setup {
                stage: ProbeSetupStage::Url,
                reason: e.to_string(),
            }
        })?;
        let headers = probe_request_headers(&target.headers, self.face)?;
        let client = reqwest::Client::builder()
            .timeout(target.timeout)
            // Probes accept self-signed certs (K8s does not verify probe TLS).
            .danger_accept_invalid_certs(true)
            .redirect(local_redirects_only())
            // Upstream's probe transport sets `Proxy: http.ProxyURL(nil)`: a
            // probe asks the workload, never a proxy in front of it.
            .no_proxy()
            .build()
            .map_err(|e| ProbeIoError::Setup {
                stage: ProbeSetupStage::Client,
                reason: e.to_string(),
            })?;
        match client.get(url).headers(headers).send().await {
            Ok(resp) => Ok(resp.status().as_u16()),
            // reqwest defers an invalid header to `send`; it never reached the
            // wire, so it is a setup error, not an answer from the workload.
            Err(e) if e.is_builder() => Err(ProbeIoError::Setup {
                stage: ProbeSetupStage::Request,
                reason: e.to_string(),
            }),
            Err(e) if e.is_timeout() => Err(ProbeIoError::Timeout {
                target: authority.to_string(),
            }),
            Err(e) if e.is_connect() => Err(ProbeIoError::Connect {
                target: authority.to_string(),
                reason: e.to_string(),
            }),
            Err(e) => Err(ProbeIoError::Io(e.to_string())),
        }
    }

    async fn tcp_connect(&self, target: &TcpProbeTarget) -> Result<(), ProbeIoError> {
        let authority = HostPort {
            host: &target.host,
            port: target.port,
        };
        let connect = tokio::net::TcpStream::connect((target.host.as_str(), target.port));
        match tokio::time::timeout(target.timeout, connect).await {
            Ok(Ok(_stream)) => Ok(()), // drop closes the stream immediately
            Ok(Err(e)) => Err(ProbeIoError::Connect {
                target: authority.to_string(),
                reason: e.to_string(),
            }),
            Err(_elapsed) => Err(ProbeIoError::Timeout {
                target: authority.to_string(),
            }),
        }
    }
}

/// Mock network prober for tests — seeds per-`(host,port,path)` verdicts so
/// http/tcp probe logic is unit-testable WITHOUT a real socket. The trait IS
/// the testability contract.
#[derive(Default, Clone)]
pub struct FakeNetProber {
    inner: Arc<Mutex<FakeNetState>>,
}

#[derive(Default)]
struct FakeNetState {
    /// Programmed HTTP status codes keyed by `(host, port, path)` — the host
    /// dialled, which is the pod IP unless the probe names one — popped FRONT
    /// first; an absent / drained queue falls back to `default_http`.
    http: BTreeMap<(String, u16, String), VecDeque<u16>>,
    /// Programmed TCP connect verdicts keyed by `(host, port)`, popped FRONT
    /// first (`true` = connect ok); falls back to `default_tcp`.
    tcp: BTreeMap<(String, u16), VecDeque<bool>>,
    /// Default HTTP status when no queue applies (defaults to 503 = fail, so a
    /// probe with no seeding does NOT spuriously pass).
    default_http: u16,
    /// Default TCP verdict when no queue applies (defaults to false = refused).
    default_tcp: bool,
}

impl FakeNetProber {
    /// Fresh prober: default HTTP 503 + default TCP refused (a probe with no
    /// seeding fails, never a spurious pass).
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(FakeNetState {
                default_http: 503,
                default_tcp: false,
                ..Default::default()
            })),
        }
    }

    /// Seed a SEQUENCE of HTTP status codes for `(ip, port, path)`, FRONT
    /// first.
    pub async fn seed_http(
        &self,
        ip: &str,
        port: u16,
        path: &str,
        statuses: impl IntoIterator<Item = u16>,
    ) {
        let mut state = self.inner.lock().await;
        state
            .http
            .entry((ip.to_string(), port, path.to_string()))
            .or_default()
            .extend(statuses);
    }

    /// Seed a SEQUENCE of TCP connect verdicts for `(ip, port)`, FRONT first
    /// (`true` = connect ok).
    pub async fn seed_tcp(&self, ip: &str, port: u16, verdicts: impl IntoIterator<Item = bool>) {
        let mut state = self.inner.lock().await;
        state
            .tcp
            .entry((ip.to_string(), port))
            .or_default()
            .extend(verdicts);
    }

    /// Set the default HTTP status (used when a target has no seeded queue).
    pub async fn set_default_http(&self, status: u16) {
        self.inner.lock().await.default_http = status;
    }

    /// Set the default TCP verdict (used when a target has no seeded queue).
    pub async fn set_default_tcp(&self, ok: bool) {
        self.inner.lock().await.default_tcp = ok;
    }
}

#[async_trait]
impl NetProber for FakeNetProber {
    async fn http_get(&self, target: &HttpProbeTarget) -> Result<u16, ProbeIoError> {
        let mut state = self.inner.lock().await;
        let key = (target.host.clone(), target.port, target.path.clone());
        let status = state
            .http
            .get_mut(&key)
            .and_then(VecDeque::pop_front)
            .unwrap_or(state.default_http);
        Ok(status)
    }

    async fn tcp_connect(&self, target: &TcpProbeTarget) -> Result<(), ProbeIoError> {
        let mut state = self.inner.lock().await;
        let key = (target.host.clone(), target.port);
        let ok = state
            .tcp
            .get_mut(&key)
            .and_then(VecDeque::pop_front)
            .unwrap_or(state.default_tcp);
        if ok {
            Ok(())
        } else {
            Err(ProbeIoError::Connect {
                target: HostPort {
                    host: &target.host,
                    port: target.port,
                }
                .to_string(),
                reason: "fake refused".to_string(),
            })
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "tests of the runtime itself call its start directly"
)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fake_backend_starts_assigns_id_and_ip() {
        let backend = FakeBackend::new();
        let spec = ContainerSpec {
            name: "podinfo".into(),
            image: "stefanprodan/podinfo:6".into(),
            env: BTreeMap::new(),
            command: vec![],
            ..Default::default()
        };
        let status = backend.start(&spec).await.unwrap();
        assert!(status.is_running());
        assert!(status.pod_ip.is_some());
        assert!(status.container_id.starts_with("fake-"));
        assert_eq!(backend.running_count().await, 1);
    }

    #[tokio::test]
    async fn fake_backend_stop_marks_not_running() {
        let backend = FakeBackend::new();
        let spec = ContainerSpec {
            name: "p".into(),
            image: "i".into(),
            env: BTreeMap::new(),
            command: vec![],
            ..Default::default()
        };
        let s = backend.start(&spec).await.unwrap();
        backend.stop(&s.container_id).await.unwrap();
        let after = backend.status(&s.container_id).await.unwrap().unwrap();
        assert_eq!(
            after.state,
            crate::cri::RunState::Exited(crate::cri::ExitDisposition::Code(0))
        );
    }

    #[tokio::test]
    async fn fake_backend_remove_clears_state() {
        let backend = FakeBackend::new();
        let spec = ContainerSpec {
            name: "p".into(),
            image: "i".into(),
            env: BTreeMap::new(),
            command: vec![],
            ..Default::default()
        };
        let s = backend.start(&spec).await.unwrap();
        backend.remove(&s.container_id).await.unwrap();
        assert!(backend.status(&s.container_id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn fake_backend_events_record_in_order() {
        let backend = FakeBackend::new();
        let spec = ContainerSpec {
            name: "a".into(),
            image: "i".into(),
            env: BTreeMap::new(),
            command: vec![],
            ..Default::default()
        };
        let s = backend.start(&spec).await.unwrap();
        backend.stop(&s.container_id).await.unwrap();
        backend.remove(&s.container_id).await.unwrap();
        let events = backend.events().await;
        assert_eq!(events.len(), 3);
        assert_eq!(events[0], FakeEvent::Start("a".into()));
        assert_eq!(events[1], FakeEvent::Stop(s.container_id.clone()));
        assert_eq!(events[2], FakeEvent::Remove(s.container_id));
    }

    #[tokio::test]
    async fn fake_backend_set_exit_marks_terminated_without_stop_event() {
        let backend = FakeBackend::new();
        let spec = ContainerSpec {
            name: "p".into(),
            image: "i".into(),
            env: BTreeMap::new(),
            command: vec![],
            ..Default::default()
        };
        let s = backend.start(&spec).await.unwrap();
        backend.set_exit(&s.container_id, 137).await;
        let after = backend.status(&s.container_id).await.unwrap().unwrap();
        assert_eq!(
            after.state,
            crate::cri::RunState::Exited(crate::cri::ExitDisposition::Code(137))
        );
        // set_exit models a self-exit, NOT an operator stop — only the
        // Start event was recorded.
        let events = backend.events().await;
        assert_eq!(events, vec![FakeEvent::Start("p".into())]);
    }

    #[tokio::test]
    async fn fake_backend_set_exit_zero_is_distinct_from_running() {
        let backend = FakeBackend::new();
        let spec = ContainerSpec {
            name: "q".into(),
            image: "i".into(),
            env: BTreeMap::new(),
            command: vec![],
            ..Default::default()
        };
        let s = backend.start(&spec).await.unwrap();
        assert_eq!(backend.running_count().await, 1);
        backend.set_exit(&s.container_id, 0).await;
        assert_eq!(backend.running_count().await, 0);
        let after = backend.status(&s.container_id).await.unwrap().unwrap();
        assert_eq!(
            after.state,
            crate::cri::RunState::Exited(crate::cri::ExitDisposition::Code(0))
        );
    }

    #[test]
    fn fake_backend_name_is_stable() {
        assert_eq!(FakeBackend::new().name(), "fake");
    }

    #[test]
    fn podman_backend_name_is_stable() {
        assert_eq!(PodmanBackend::new().name(), "podman");
    }

    #[test]
    fn podman_backend_accepts_custom_binary_path() {
        let backend = PodmanBackend::with_binary("/usr/local/bin/podman");
        assert_eq!(backend.binary, "/usr/local/bin/podman");
        // with_binary keeps the safe M0.2 defaults.
        assert_eq!(backend.pull_policy, PullPolicy::Never);
        assert!(backend.registry_auth_file.is_none());
    }

    // ── PullPolicy mapping ──────────────────────────────────────────────

    #[test]
    fn pull_policy_default_is_never() {
        assert_eq!(PullPolicy::default(), PullPolicy::Never);
        assert_eq!(PodmanBackend::new().pull_policy, PullPolicy::Never);
    }

    #[test]
    fn pull_policy_flag_values() {
        assert_eq!(PullPolicy::Never.flag_value(), "never");
        assert_eq!(PullPolicy::Missing.flag_value(), "missing");
        // CORRECTED 2026-08-30: was "newer", which is a registry
        // round-trip on every start — nearly `Always`, and the opposite of
        // what the Kubernetes name promises.
        assert_eq!(PullPolicy::IfNotPresent.flag_value(), "missing");
        assert_eq!(PullPolicy::Always.flag_value(), "always");
    }

    /// Upstream's defaulting rule, which is NOT "IfNotPresent": an image
    /// tagged `:latest`, or carrying no tag at all, defaults to `Always`.
    #[test]
    fn resolve_follows_upstreams_defaulting_rule() {
        use PullPolicy::{Always, IfNotPresent, Never};
        // Explicit declarations win outright.
        assert_eq!(PullPolicy::resolve(Some("Always"), "img:1.0"), Always);
        assert_eq!(PullPolicy::resolve(Some("Never"), "img:latest"), Never);
        assert_eq!(
            PullPolicy::resolve(Some("IfNotPresent"), "img:latest"),
            IfNotPresent
        );
        // Absent → tag decides.
        assert_eq!(PullPolicy::resolve(None, "alpine:3.20"), IfNotPresent);
        assert_eq!(PullPolicy::resolve(None, "alpine:latest"), Always);
        assert_eq!(PullPolicy::resolve(None, "alpine"), Always);
        // A registry PORT is not a tag — `host:5000/img` is untagged.
        assert_eq!(PullPolicy::resolve(None, "reg.local:5000/img"), Always);
        assert_eq!(
            PullPolicy::resolve(None, "reg.local:5000/img:2.1"),
            IfNotPresent
        );
        // An unrecognised spelling falls back to the rule, never to Never:
        // Never would turn a typo into "image not known", blaming the
        // registry for a manifest mistake.
        assert_eq!(
            PullPolicy::resolve(Some("ifnotpresent"), "img:1.0"),
            IfNotPresent
        );
        assert_eq!(PullPolicy::resolve(Some("garbage"), "img:latest"), Always);
    }

    /// A container's own policy overrides the backend-wide default, which
    /// is Kubernetes' rule: two containers in one pod may differ.
    #[test]
    fn a_containers_own_policy_overrides_the_backend_default() {
        let backend = PodmanBackend::new().with_pull_policy(PullPolicy::Never);
        let mut s = spec("c", "img", &[], &[]);
        s.pull_policy = Some(PullPolicy::Always);
        let argv = backend.run_argv(&s);
        let i = argv.iter().position(|a| a == "--pull").unwrap();
        assert_eq!(argv[i + 1], "always", "the container's policy must win");

        // And None still defers to the backend.
        let s2 = spec("c", "img", &[], &[]);
        let argv2 = backend.run_argv(&s2);
        let j = argv2.iter().position(|a| a == "--pull").unwrap();
        assert_eq!(argv2[j + 1], "never");
    }

    #[test]
    fn pull_policy_serializes_snake_case() {
        assert_eq!(
            serde_json::to_string(&PullPolicy::Never).unwrap(),
            "\"never\""
        );
        assert_eq!(
            serde_json::to_string(&PullPolicy::IfNotPresent).unwrap(),
            "\"if_not_present\""
        );
    }

    // ── run_argv mapping (the load-bearing ContainerSpec → podman map) ──

    fn spec(name: &str, image: &str, env: &[(&str, &str)], command: &[&str]) -> ContainerSpec {
        ContainerSpec {
            name: name.into(),
            image: image.into(),
            env: env
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            command: command.iter().map(|c| (*c).to_string()).collect(),
            ..Default::default()
        }
    }

    /// Like [`spec`] but with explicit `network_aliases` — used by the
    /// M0.3 `--network-alias` emission tests.
    fn spec_with_aliases(
        name: &str,
        image: &str,
        command: &[&str],
        aliases: &[&str],
    ) -> ContainerSpec {
        ContainerSpec {
            name: name.into(),
            image: image.into(),
            env: BTreeMap::new(),
            entrypoint: None,
            command: command.iter().map(|c| (*c).to_string()).collect(),
            // None = defer to the backend-wide policy, which is what these
            // argv tests are asserting on.
            pull_policy: None,
            network_aliases: aliases.iter().map(|a| (*a).to_string()).collect(),
            mounts: Vec::new(),
            // No extra /etc/hosts entries: these argv tests assert the shape of
            // an UNADORNED container, so host_add stays empty for the same
            // reason confinement stays default.
            host_add: Vec::new(),
            // The Kubernetes defaults: these argv tests assert the shape of an
            // UNADORNED container, and a default disposition must not change it.
            confinement: Confinement::default(),
            // Likewise unset: a Pod that declared no resources must render the
            // same argv it did before the field existed, which is exactly what
            // these tests pin.
            resources: Resources::default(),
            // Stop-time only; no argv carries it.
            termination_grace: TerminationGrace::default(),
            stdio: ContainerStdio::default(),
            runtime_class: None,
            // No Pod identity: these argv tests construct a spec directly, not
            // through the Pod path, and a backend that needs identity must
            // check `is_present()` rather than assume it.
            pod: PodIdentity::default(),
            init_kind: crate::lifecycle::InitKind::Regular,
            working_dir: None,
            sandbox: crate::pod_sandbox::PodSandboxSpec::default(),
            pull_auth: None,
        }
    }

    // ── Resources ────────────────────────────────────────────────────────

    fn res_json(limits: &str, requests: &str) -> serde_json::Value {
        serde_json::from_str(&format!(
            r#"{{"name":"c","image":"i","resources":{{"limits":{limits},"requests":{requests}}}}}"#
        ))
        .unwrap()
    }

    #[test]
    fn an_unparseable_bound_is_its_own_state_not_unset() {
        // THE invariant this type exists for. `Option` would collapse these two
        // into `None`, and the container would then run UNLIMITED while the
        // manifest said 512Quatloos — the silent failure, not a loud one.
        let c = res_json(r#"{"memory":"512Quatloos"}"#, "{}");
        let r = Resources::from_container_json(&c);
        assert_eq!(
            r.memory_limit_bytes,
            ResourceBound::Unparseable("512Quatloos".into())
        );
        assert_ne!(r.memory_limit_bytes, ResourceBound::Unset);
        assert_eq!(r.memory_limit_bytes.value(), None);
        assert_eq!(r.unparseable(), vec![("limits.memory", "512Quatloos")]);
        // And an absent key is genuinely Unset — the contrast that makes the
        // distinction load-bearing rather than decorative.
        assert_eq!(r.cpu_limit_milli, ResourceBound::Unset);
        assert!(r.cpu_limit_milli.unparseable().is_none());
    }

    #[test]
    fn quantities_read_in_their_canonical_units() {
        let c = res_json(
            r#"{"cpu":"500m","memory":"256Mi"}"#,
            r#"{"cpu":"1","memory":"1Gi"}"#,
        );
        let r = Resources::from_container_json(&c);
        assert_eq!(r.cpu_limit_milli, ResourceBound::Set(500));
        // 256Mi — the exact byte count the H1 spike read back as memory.max.
        assert_eq!(r.memory_limit_bytes, ResourceBound::Set(268_435_456));
        assert_eq!(r.cpu_request_milli, ResourceBound::Set(1000));
        assert_eq!(r.memory_request_bytes, ResourceBound::Set(1_073_741_824));
        assert!(r.unparseable().is_empty());
        assert!(!r.is_unset());
    }

    #[test]
    fn a_pod_declaring_nothing_is_unset_and_renders_nothing() {
        // The behaviour-preservation claim, asserted rather than assumed: this
        // is why every pre-existing run_argv test still passes unedited.
        let c: serde_json::Value = serde_json::from_str(r#"{"name":"c","image":"i"}"#).unwrap();
        let r = Resources::from_container_json(&c);
        assert!(r.is_unset());

        let b = PodmanBackend::new();
        let mut spec = ContainerSpec {
            name: "n".into(),
            image: "img".into(),
            ..Default::default()
        };
        let before = b.run_argv(&spec);
        spec.resources = r;
        assert_eq!(
            b.run_argv(&spec),
            before,
            "unset resources must add no argv"
        );
        assert!(!before.iter().any(|a| a == "--cpus" || a == "--memory"));
    }

    #[test]
    fn run_argv_emits_the_declared_bounds() {
        let b = PodmanBackend::new();
        let spec = ContainerSpec {
            name: "n".into(),
            image: "img".into(),
            resources: Resources::from_container_json(&res_json(
                r#"{"cpu":"500m","memory":"256Mi"}"#,
                r#"{"cpu":"250m","memory":"64Mi"}"#,
            )),
            ..Default::default()
        };
        let argv = b.run_argv(&spec);
        let at = |flag: &str| {
            argv.iter()
                .position(|a| a == flag)
                .map(|i| argv[i + 1].clone())
        };
        // 500m must NOT integer-divide to 0 cores — podman rejects `--cpus 0`,
        // and that is how a half-core limit becomes a startup failure.
        assert_eq!(at("--cpus").as_deref(), Some("0.500"));
        assert_eq!(at("--memory").as_deref(), Some("268435456b"));
        assert_eq!(at("--memory-reservation").as_deref(), Some("67108864b"));
        assert!(at("--cpu-shares").is_some());
        // Position is deterministic: resources land after confinement, before env.
        let cpus = argv.iter().position(|a| a == "--cpus").unwrap();
        let image = argv.iter().position(|a| a == "img").unwrap();
        assert!(cpus < image, "resources must precede the image argument");
    }

    #[test]
    fn cpu_quota_follows_upstreams_floor_and_zero_rule() {
        let quota = |cpu: &str| {
            Resources::from_container_json(&res_json(&format!(r#"{{"cpu":"{cpu}"}}"#), "{}"))
                .cpu_quota_us()
        };
        assert_eq!(quota("500m"), Some(50_000));
        assert_eq!(quota("2"), Some(200_000));
        assert_eq!(quota("1m"), Some(1_000));
        assert_eq!(quota("0"), None);
        assert_eq!(
            Resources::from_container_json(&res_json("{}", "{}")).cpu_quota_us(),
            None
        );
    }

    #[test]
    fn cpu_weight_reproduces_upstreams_conversion() {
        // shares = max(2, milli*1024/1000); weight = 1 + (shares-2)*9999/262142.
        // Reproduced, not approximated — a merely plausible weight silently
        // redistributes CPU under contention, which nothing would report.
        let r = Resources::from_container_json(&res_json("{}", r#"{"cpu":"1"}"#));
        assert_eq!(r.cpu_request_milli, ResourceBound::Set(1000));
        let shares = 1024i128;
        let expect = (1 + ((shares - 2) * 9999) / 262_142) as u64;
        assert_eq!(r.cpu_weight(), Some(expect));
        // No request ⇒ no weight, rather than a default that would make every
        // unweighted pod equally important.
        let none = Resources::from_container_json(&res_json("{}", "{}"));
        assert_eq!(none.cpu_weight(), None);
    }

    #[test]
    fn a_negative_or_absurd_bound_is_refused_not_silently_clamped() {
        let r = Resources::from_container_json(&res_json(r#"{"cpu":"-1"}"#, "{}"));
        // Negative is not something the kernel accepts; it must surface as
        // unparseable rather than reaching a backend as Set(-1000).
        assert!(r.cpu_limit_milli.unparseable().is_some());
        assert_eq!(r.cpu_limit_milli.value(), None);
    }

    fn run_argv_full_mapping_in_order() {
        let backend = PodmanBackend::new();
        let s = spec(
            "default_p1",
            "docker.io/library/busybox",
            &[("FOO", "bar")],
            &["sleep", "300"],
        );
        assert_eq!(
            backend.run_argv(&s),
            vec![
                "run",
                "-d",
                // M0.3: shared-network membership, right after -d.
                "--network",
                "engenho-net",
                "--pull",
                "never",
                "--name",
                "default_p1",
                "-e",
                "FOO=bar",
                "docker.io/library/busybox",
                "sleep",
                "300",
            ]
        );
    }

    #[test]
    fn run_argv_empty_env_emits_no_dash_e() {
        let backend = PodmanBackend::new();
        let s = spec("c", "img", &[], &["echo", "hi"]);
        let argv = backend.run_argv(&s);
        assert!(
            !argv.iter().any(|a| a == "-e"),
            "no -e for empty env: {argv:?}"
        );
        assert_eq!(
            argv,
            vec![
                "run",
                "-d",
                "--network",
                "engenho-net",
                "--pull",
                "never",
                "--name",
                "c",
                "img",
                "echo",
                "hi"
            ]
        );
    }

    #[test]
    fn run_argv_empty_command_emits_no_trailing_args() {
        let backend = PodmanBackend::new();
        let s = spec("c", "img", &[], &[]);
        assert_eq!(
            backend.run_argv(&s),
            vec![
                "run",
                "-d",
                "--network",
                "engenho-net",
                "--pull",
                "never",
                "--name",
                "c",
                "img"
            ]
        );
    }

    #[test]
    fn run_argv_multi_env_is_sorted_deterministically() {
        // ContainerSpec.env is a BTreeMap → iteration is sorted, so the
        // -e pairs are emitted in deterministic key order regardless of
        // insertion order.
        let backend = PodmanBackend::new();
        let s = spec(
            "c",
            "img",
            &[("ZED", "9"), ("ALPHA", "1"), ("MID", "5")],
            &[],
        );
        assert_eq!(
            backend.run_argv(&s),
            vec![
                "run",
                "-d",
                "--network",
                "engenho-net",
                "--pull",
                "never",
                "--name",
                "c", //
                "-e",
                "ALPHA=1",
                "-e",
                "MID=5",
                "-e",
                "ZED=9", //
                "img",
            ]
        );
    }

    #[test]
    fn run_argv_honors_custom_pull_policy() {
        let backend = PodmanBackend::new().with_pull_policy(PullPolicy::IfNotPresent);
        let s = spec("c", "img", &[], &[]);
        let argv = backend.run_argv(&s);
        // The --pull flag value reflects the configured policy.
        let pull_idx = argv.iter().position(|a| a == "--pull").unwrap();
        assert_eq!(argv[pull_idx + 1], "missing");
    }

    // ── M0.3 shared-network membership ──────────────────────────────────

    #[test]
    fn run_argv_includes_shared_network_right_after_d() {
        let backend = PodmanBackend::new();
        let s = spec("c", "img", &[], &[]);
        let argv = backend.run_argv(&s);
        // --network engenho-net is emitted immediately after -d.
        let d_idx = argv.iter().position(|a| a == "-d").unwrap();
        assert_eq!(argv[d_idx + 1], "--network");
        assert_eq!(argv[d_idx + 2], "engenho-net");
    }

    #[test]
    fn run_argv_with_custom_named_network_overrides() {
        let backend = PodmanBackend::new().with_network(PodmanNetwork::Named("custom-net".into()));
        let s = spec("c", "img", &[], &[]);
        let argv = backend.run_argv(&s);
        let net_idx = argv.iter().position(|a| a == "--network").unwrap();
        assert_eq!(argv[net_idx + 1], "custom-net");
    }

    #[test]
    fn run_argv_default_network_emits_no_network_flag() {
        // PodmanNetwork::Default → ambient network → NO --network flag.
        let backend = PodmanBackend::new().with_network(PodmanNetwork::Default);
        let s = spec("c", "img", &[], &[]);
        let argv = backend.run_argv(&s);
        assert!(
            !argv.iter().any(|a| a == "--network"),
            "Default network must not emit --network: {argv:?}"
        );
        assert_eq!(
            argv,
            vec!["run", "-d", "--pull", "never", "--name", "c", "img"]
        );
    }

    #[test]
    fn podman_network_default_is_engenho_net() {
        assert_eq!(
            PodmanNetwork::default(),
            PodmanNetwork::Named("engenho-net".into())
        );
        assert_eq!(PodmanBackend::new().network.name(), Some("engenho-net"));
    }

    #[test]
    fn podman_network_name_accessor() {
        assert_eq!(PodmanNetwork::Named("x".into()).name(), Some("x"));
        assert_eq!(PodmanNetwork::Default.name(), None);
    }

    #[test]
    fn network_exists_argv_shape() {
        assert_eq!(
            PodmanBackend::network_exists_argv("engenho-net"),
            vec!["network", "exists", "engenho-net"]
        );
    }

    #[test]
    fn network_create_argv_shape() {
        assert_eq!(
            PodmanBackend::network_create_argv("engenho-net"),
            vec!["network", "create", "engenho-net"]
        );
    }

    #[test]
    fn with_network_keeps_other_defaults() {
        let backend = PodmanBackend::new().with_network(PodmanNetwork::Named("n".into()));
        assert_eq!(backend.network, PodmanNetwork::Named("n".into()));
        assert_eq!(backend.pull_policy, PullPolicy::Never);
        assert!(backend.registry_auth_file.is_none());
    }

    // ── M0.3 cluster-DNS: --network-alias emission ──────────────────────
    //
    // The kubelet computes Service-name aliases (in kubelet.rs) + stores
    // them on ContainerSpec.network_aliases; run_argv emits one
    // `--network-alias <alias>` pair per entry, AFTER `--network <net>`
    // and BEFORE `--pull`, ONLY on a named user network (aardvark-dns
    // resolves --network-alias names only there).

    #[test]
    fn run_argv_emits_network_alias_after_network_before_pull() {
        let backend = PodmanBackend::new();
        let s = spec_with_aliases(
            "default_web-abc",
            "img",
            &[],
            &["web", "web.default", "web.default.svc.cluster.local"],
        );
        let argv = backend.run_argv(&s);
        assert_eq!(
            argv,
            vec![
                "run",
                "-d",
                "--network",
                "engenho-net",
                "--network-alias",
                "web",
                "--network-alias",
                "web.default",
                "--network-alias",
                "web.default.svc.cluster.local",
                "--pull",
                "never",
                "--name",
                "default_web-abc",
                "img",
            ]
        );
        // Position guard (mirrors run_argv_includes_shared_network_right_after_d):
        // every alias flag sits after the --network pair and before --pull.
        let net_idx = argv.iter().position(|a| a == "--network").unwrap();
        let pull_idx = argv.iter().position(|a| a == "--pull").unwrap();
        let first_alias = argv.iter().position(|a| a == "--network-alias").unwrap();
        let last_alias = argv.iter().rposition(|a| a == "--network-alias").unwrap();
        assert!(net_idx < first_alias, "alias flags must follow --network");
        assert!(last_alias < pull_idx, "alias flags must precede --pull");
    }

    #[test]
    fn run_argv_empty_aliases_emit_no_network_alias() {
        // No aliases → NO --network-alias token (mirrors
        // run_argv_empty_env_emits_no_dash_e).
        let backend = PodmanBackend::new();
        let s = spec_with_aliases("c", "img", &[], &[]);
        let argv = backend.run_argv(&s);
        assert!(
            !argv.iter().any(|a| a == "--network-alias"),
            "no --network-alias for empty aliases: {argv:?}"
        );
        // The base shape is unchanged from the no-alias case.
        assert_eq!(
            argv,
            vec![
                "run",
                "-d",
                "--network",
                "engenho-net",
                "--pull",
                "never",
                "--name",
                "c",
                "img"
            ]
        );
    }

    #[test]
    fn run_argv_default_network_omits_aliases_even_when_present() {
        // PodmanNetwork::Default → ambient network → aardvark-dns does NOT
        // resolve --network-alias names → omit them entirely. Regression
        // guards the "ambient network can't resolve aliases" rule: aliases
        // are present on the spec but MUST NOT appear in argv.
        let backend = PodmanBackend::new().with_network(PodmanNetwork::Default);
        let s = spec_with_aliases("c", "img", &[], &["web", "web.default"]);
        let argv = backend.run_argv(&s);
        assert!(
            !argv.iter().any(|a| a == "--network-alias"),
            "Default network must not emit --network-alias even with aliases set: {argv:?}"
        );
        assert!(
            !argv.iter().any(|a| a == "--network"),
            "Default network must not emit --network: {argv:?}"
        );
        assert_eq!(
            argv,
            vec!["run", "-d", "--pull", "never", "--name", "c", "img"]
        );
    }

    #[test]
    fn run_argv_full_mapping_with_aliases_in_order() {
        // Golden: env + aliases + command together pin the complete argv
        // shape (extends run_argv_full_mapping_in_order with the alias
        // block). Ordering: run -d, --network, --network-alias*, --pull,
        // --name, -e*, image, cmd*.
        let backend = PodmanBackend::new();
        let mut s = spec(
            "default_p1",
            "docker.io/library/busybox",
            &[("FOO", "bar")],
            &["sleep", "300"],
        );
        s.network_aliases = vec!["web".into(), "web.default".into()];
        assert_eq!(
            backend.run_argv(&s),
            vec![
                "run",
                "-d",
                "--network",
                "engenho-net",
                "--network-alias",
                "web",
                "--network-alias",
                "web.default",
                "--pull",
                "never",
                "--name",
                "default_p1",
                "-e",
                "FOO=bar",
                "docker.io/library/busybox",
                "sleep",
                "300",
            ]
        );
    }

    // ── inspect / stop / rm argv ────────────────────────────────────────

    #[test]
    fn inspect_argv_reads_per_network_ip() {
        let argv = PodmanBackend::inspect_argv("abc123");
        assert_eq!(
            argv,
            vec![
                "inspect",
                "--format",
                "{{.State.Running}}|{{.State.ExitCode}}|{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                "abc123",
            ]
        );
        // Regression guard: the template MUST read the per-network IP,
        // NOT the empty legacy top-level NetworkSettings.IPAddress field.
        let template = &argv[2];
        assert!(
            template.contains(".NetworkSettings.Networks"),
            "inspect template must range over .NetworkSettings.Networks: {template}"
        );
        assert!(
            !template.contains("{{.NetworkSettings.IPAddress}}"),
            "inspect template must NOT read the empty legacy top-level field: {template}"
        );
    }

    #[test]
    fn stop_argv_maps_id() {
        assert_eq!(
            PodmanBackend::stop_argv("abc123"),
            vec!["stop", "--ignore", "abc123"]
        );
    }

    #[test]
    /// ★ podman's VERBATIM wording, captured from podman 5.7.0 on 2026-09-01.
    ///
    /// This exists because a paraphrase shipped and was wrong. A second copy of
    /// this predicate was written inline as `stderr.contains("already in use")`,
    /// which does not match the string below — so a name conflict that survived
    /// remove+retry was reported as a generic `podman run failed (status 125)`
    /// and the reclaim attempt was invisible. Our reading of a foreign tool's
    /// message is not evidence; the tool's actual bytes are.
    ///
    /// Keep the literal. If podman rewords it, this test is where that is meant
    /// to be discovered.
    #[test]
    fn the_name_conflict_classifier_matches_what_podman_actually_prints() {
        let measured = "Error: name \"pangea-system_pangea-pangea-operator-d759413ffb-0_pangea-operator\" \
                        is in use: container already exists";
        assert!(
            is_name_conflict(measured),
            "podman 5.7.0's real conflict message must classify as a name conflict"
        );
        // ★ AND HERE IS THE EXACT REASON THE DRIFTED COPY FAILED, pinned so it
        // cannot be reintroduced by someone "simplifying" the classifier.
        //
        // The real message says `... is in use: container already exists`. It
        // contains "is in use" and "container already exists" — but NOT
        // "already in use", which is what the inline paraphrase tested. Two
        // near-identical English phrases, one of which podman never emits.
        assert!(
            !measured.contains("already in use"),
            "the paraphrase that shipped must stay falsified: podman writes \
             'is in use' and 'already exists', never 'already in use'"
        );
        // Note for anyone red-running this: the predicate's clauses OVERLAP on
        // the real message (two of three match), so breaking a single clause
        // does NOT turn this red. Falsify it by breaking all three.

        // The other two forms this predicate has seen, kept so narrowing it is
        // caught rather than silently accepted.
        assert!(is_name_conflict("Error: container already exists"));
        assert!(is_name_conflict("that name is already in use"));
        // And it must not fire on unrelated failures, or a real error gets
        // reported as a reclaimable conflict and retried forever.
        assert!(!is_name_conflict(
            "Error: short-name resolution enforced but cannot prompt without a TTY"
        ));
        assert!(!is_name_conflict(
            "Error: getting container from store \"cea832b7\": container not known"
        ));
    }

    /// ★ What `podman inspect` prints for a name nothing has, read from podman
    /// 5.7.0's SOURCE (`cmd/podman/inspect/inspect.go:254`,
    /// `fmt.Errorf("no such object: %q", name)`, rendered `Error: %v` by
    /// `cmd/podman/root.go` `formatError`) — not captured from a live podman,
    /// which this was written without. A container the runtime no longer has
    /// is `None`, never a failed poll.
    #[test]
    fn a_container_podman_no_longer_has_is_absent_not_a_failed_inspect() {
        let untyped_inspect =
            "Error: no such object: \"engenho-conformance_conformance-1_podman-long\"";
        assert!(
            is_no_such_container(untyped_inspect),
            "`podman inspect` of a missing container must read as absent"
        );
        // The forms the predicate already accepted stay accepted.
        assert!(is_no_such_container(
            "Error: no such container engenho-conformance_x"
        ));
        assert!(is_no_such_container("Error: container not found"));

        // ★ A podman that cannot answer is not a container that is gone.
        // Captured 2026-09-19 from podman 5.7.0 on a macOS host with no
        // machine running (home directory replaced): reading it as absent
        // would publish every pod on the node as never started.
        let unreachable = "Cannot connect to Podman. Please verify your connection to the Linux \
            system using `podman system connection list`, or try `podman machine init` and \
            `podman machine start` to manage a new Linux VM\nError: unable to connect to Podman \
            socket: failed to read identity \
            \"/Users/op/.local/share/containers/podman/machine/machine\": open \
            /Users/op/.local/share/containers/podman/machine/machine: no such file or \
            directory";
        assert!(!is_no_such_container(unreachable));
    }

    #[test]
    fn rm_argv_force_removes_id() {
        assert_eq!(PodmanBackend::rm_argv("abc123"), vec!["rm", "-f", "abc123"]);
    }

    #[test]
    fn rm_argv_reclaims_a_stale_container_by_deterministic_name() {
        // The idempotent-start path removes a leftover container by its
        // deterministic pod name (`<namespace>_<pod>_<container>`), not by id —
        // `podman rm -f` accepts either. This is the argv that reclaims a name
        // held by a crashed/killed prior daemon before the run is retried.
        assert_eq!(
            PodmanBackend::rm_argv("hello_busybox-ae425b811a-0_app"),
            vec!["rm", "-f", "hello_busybox-ae425b811a-0_app"]
        );
    }

    // ── logs_argv (kubectl logs builder) ────────────────────────────────

    #[test]
    fn logs_argv_no_options_is_bare() {
        assert_eq!(
            PodmanBackend::logs_argv("abc123", &LogOptions::all()),
            vec!["logs", "abc123"]
        );
    }

    #[test]
    fn logs_argv_tail_emits_flag() {
        assert_eq!(
            PodmanBackend::logs_argv("abc123", &LogOptions::tail(50)),
            vec!["logs", "--tail", "50", "abc123"]
        );
    }

    #[test]
    fn logs_argv_timestamps_emits_flag() {
        let opts = LogOptions {
            tail: Some(10),
            timestamps: true,
            ..LogOptions::default()
        };
        assert_eq!(
            PodmanBackend::logs_argv("cid", &opts),
            vec!["logs", "--tail", "10", "--timestamps", "cid"]
        );
    }

    #[test]
    fn log_options_default_is_all_lines() {
        assert_eq!(LogOptions::default(), LogOptions::all());
        assert!(LogOptions::all().tail.is_none());
        assert_eq!(LogOptions::tail(5).tail, Some(5));
    }

    // ── FakeBackend logs buffer ─────────────────────────────────────────

    #[tokio::test]
    async fn fake_backend_logs_returns_seeded_content() {
        let backend = FakeBackend::new();
        backend.seed_log("default_p", "hello-engenho\n").await;
        let spec = ContainerSpec {
            name: "default_p".into(),
            image: "i".into(),
            ..Default::default()
        };
        let s = backend.start(&spec).await.unwrap();
        let logs = backend
            .logs(&s.container_id, &LogOptions::all())
            .await
            .unwrap();
        assert_eq!(logs, "hello-engenho\n");
    }

    #[tokio::test]
    async fn fake_backend_logs_default_buffer_is_name_derived() {
        let backend = FakeBackend::new();
        let spec = ContainerSpec {
            name: "web".into(),
            image: "i".into(),
            ..Default::default()
        };
        let s = backend.start(&spec).await.unwrap();
        let logs = backend
            .logs(&s.container_id, &LogOptions::all())
            .await
            .unwrap();
        assert!(
            logs.contains("web"),
            "default log derives from name: {logs:?}"
        );
    }

    #[tokio::test]
    async fn fake_backend_logs_tail_trims_lines() {
        let backend = FakeBackend::new();
        backend.seed_log("c", "a\nb\nc\n").await;
        let spec = ContainerSpec {
            name: "c".into(),
            image: "i".into(),
            ..Default::default()
        };
        let s = backend.start(&spec).await.unwrap();
        let last = backend
            .logs(&s.container_id, &LogOptions::tail(1))
            .await
            .unwrap();
        assert_eq!(last, "c\n");
    }

    #[tokio::test]
    async fn fake_backend_logs_missing_container_is_typed_error() {
        let backend = FakeBackend::new();
        let err = backend
            .logs("nonexistent", &LogOptions::all())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), "backend");
    }

    #[tokio::test]
    async fn fake_backend_logs_cleared_on_remove() {
        let backend = FakeBackend::new();
        let spec = ContainerSpec {
            name: "c".into(),
            image: "i".into(),
            ..Default::default()
        };
        let s = backend.start(&spec).await.unwrap();
        backend.remove(&s.container_id).await.unwrap();
        assert!(
            backend
                .logs(&s.container_id, &LogOptions::all())
                .await
                .is_err()
        );
    }

    // ── parse_inspect (pure status parser) ──────────────────────────────

    #[test]
    fn parse_inspect_running_with_ip() {
        let s = PodmanBackend::parse_inspect("cid", "true|0|10.88.0.4").unwrap();
        // podman prints ExitCode 0 for a running container; it is not an
        // exit and must not be read as one.
        assert_eq!(s.state, crate::cri::RunState::Running);
        assert_eq!(s.pod_ip.as_deref(), Some("10.88.0.4"));
        assert_eq!(s.container_id, "cid");
    }

    #[test]
    fn parse_inspect_terminated_no_ip() {
        let s = PodmanBackend::parse_inspect("cid", "false|137|").unwrap();
        assert_eq!(
            s.state,
            crate::cri::RunState::Exited(crate::cri::ExitDisposition::Code(137))
        );
        assert!(s.pod_ip.is_none());
    }

    #[test]
    fn parse_inspect_unreadable_exit_code_is_unknown_not_zero() {
        // A stopped container whose code cannot be read was a clean exit
        // under `unwrap_or(0)`. It is a stop nobody observed the cause of.
        let s = PodmanBackend::parse_inspect("cid", "false|<no value>|").unwrap();
        assert_eq!(s.state, crate::cri::RunState::Unknown);
    }

    #[test]
    fn parse_inspect_trims_trailing_newline() {
        let s = PodmanBackend::parse_inspect("cid", "true|0|10.88.0.4\n").unwrap();
        assert!(s.is_running());
        assert_eq!(s.pod_ip.as_deref(), Some("10.88.0.4"));
    }

    #[test]
    fn parse_inspect_rejects_short_shape() {
        let err = PodmanBackend::parse_inspect("cid", "true|0").unwrap_err();
        assert_eq!(err.kind(), "backend");
    }

    // ── M0.3 per-network IP regression guards ──────────────────────────
    //
    // The new inspect template ranges over .NetworkSettings.Networks and
    // emits each network's IPAddress (no separator) as the third pipe
    // field. With exactly one engenho-net membership, that's a single
    // dotted-quad. parse_inspect's split('|') + parts[2] logic is
    // unchanged; these tests pin the two ends of the fix.

    #[test]
    fn parse_inspect_per_network_ip_is_surfaced() {
        // The fixed behavior: a non-empty per-network IP → pod_ip Some.
        let s = PodmanBackend::parse_inspect("cid", "true|0|10.89.0.4").unwrap();
        assert_eq!(s.state, crate::cri::RunState::Running);
        assert_eq!(s.pod_ip.as_deref(), Some("10.89.0.4"));
    }

    #[test]
    fn parse_inspect_empty_per_network_ip_is_none() {
        // Documents the OLD broken behavior that GAP A produced: the
        // legacy top-level field was empty → third field empty → None →
        // status.podIP never written → Endpoints stayed empty. With the
        // fixed template a netavark container yields a real IP (test
        // above); this proves an empty third field still maps to None so
        // an unbound / not-yet-networked container is honestly reported.
        let s = PodmanBackend::parse_inspect("cid", "true|0|").unwrap();
        assert!(s.is_running());
        assert!(
            s.pod_ip.is_none(),
            "empty per-network IP must yield pod_ip None"
        );
    }
}

#[cfg(test)]
mod kubernetes_service_env_tests {
    use super::inject_kubernetes_service_env;
    use std::collections::BTreeMap;

    /// Every in-cluster client finds the API server through these. Nothing
    /// set them, so the real pangea-operator started, logged its version and
    /// exited 1 on `InferConfigError { in_cluster: NotPresent }`.
    #[test]
    fn the_service_coordinates_are_injected() {
        let mut env = BTreeMap::new();
        inject_kubernetes_service_env(&mut env, "10.96.0.1", 443);
        assert_eq!(
            env.get("KUBERNETES_SERVICE_HOST").map(String::as_str),
            Some("10.96.0.1")
        );
        assert_eq!(
            env.get("KUBERNETES_SERVICE_PORT").map(String::as_str),
            Some("443")
        );
        assert_eq!(
            env.get("KUBERNETES_SERVICE_PORT_HTTPS").map(String::as_str),
            Some("443")
        );
    }

    /// The deprecated Docker-link variables are emitted too — older clients
    /// still read them, and their absence is a silent misconfiguration.
    #[test]
    fn the_legacy_link_variables_are_emitted() {
        let mut env = BTreeMap::new();
        inject_kubernetes_service_env(&mut env, "10.96.0.1", 443);
        assert_eq!(
            env.get("KUBERNETES_PORT").map(String::as_str),
            Some("tcp://10.96.0.1:443")
        );
        assert_eq!(
            env.get("KUBERNETES_PORT_443_TCP").map(String::as_str),
            Some("tcp://10.96.0.1:443")
        );
        assert_eq!(
            env.get("KUBERNETES_PORT_443_TCP_PROTO").map(String::as_str),
            Some("tcp")
        );
        assert_eq!(
            env.get("KUBERNETES_PORT_443_TCP_PORT").map(String::as_str),
            Some("443")
        );
        assert_eq!(
            env.get("KUBERNETES_PORT_443_TCP_ADDR").map(String::as_str),
            Some("10.96.0.1")
        );
    }

    /// A pod that declares the variable itself KEEPS its own value —
    /// upstream injects first and lets the pod override, which is how an
    /// operator points a workload at a different API server.
    #[test]
    fn a_pod_declared_value_is_never_overwritten() {
        let mut env = BTreeMap::new();
        env.insert(
            "KUBERNETES_SERVICE_HOST".to_string(),
            "my-proxy".to_string(),
        );
        inject_kubernetes_service_env(&mut env, "10.96.0.1", 443);
        assert_eq!(
            env.get("KUBERNETES_SERVICE_HOST").map(String::as_str),
            Some("my-proxy"),
            "injection must not clobber a pod's own declaration"
        );
        // ...while everything it did NOT declare is still injected.
        assert_eq!(
            env.get("KUBERNETES_SERVICE_PORT").map(String::as_str),
            Some("443")
        );
    }

    /// The port is carried into the variable NAMES, not just the values, so
    /// a non-443 API server produces the right legacy keys.
    #[test]
    fn a_non_default_port_reaches_the_variable_names() {
        let mut env = BTreeMap::new();
        inject_kubernetes_service_env(&mut env, "10.0.0.5", 6443);
        assert!(env.contains_key("KUBERNETES_PORT_6443_TCP"));
        assert!(!env.contains_key("KUBERNETES_PORT_443_TCP"));
    }
}

#[cfg(test)]
mod probe_setup_tests {
    //! A request the prober could not FORM never reached the workload, so it
    //! must come back as `ProbeIoError::Setup` — which the prober reads as
    //! Blind — and never as a transport error, which it reads as Failure.
    //! These run the real `TokioNetProber`; neither case opens a socket.
    use super::*;

    fn target(host: &str, headers: Vec<(String, String)>) -> HttpProbeTarget {
        HttpProbeTarget {
            host: host.to_string(),
            port: 8080,
            path: "/healthz".to_string(),
            scheme: HttpScheme::Http,
            headers,
            timeout: Duration::from_secs(1),
        }
    }

    #[tokio::test]
    async fn a_header_that_cannot_be_encoded_is_a_setup_error() {
        let bad = vec![("bad header\n".to_string(), "v".to_string())];
        let got = TokioNetProber::new()
            .http_get(&target("127.0.0.1", bad))
            .await;
        assert!(
            matches!(
                got,
                Err(ProbeIoError::Setup {
                    stage: ProbeSetupStage::Request,
                    ..
                })
            ),
            "an unencodable header is a setup error, got {got:?}"
        );
    }

    #[tokio::test]
    async fn an_address_that_cannot_form_a_url_is_a_setup_error() {
        let got = TokioNetProber::new()
            .http_get(&target("not an address", Vec::new()))
            .await;
        assert!(
            matches!(
                got,
                Err(ProbeIoError::Setup {
                    stage: ProbeSetupStage::Url,
                    ..
                })
            ),
            "an unparsable URL is a setup error, got {got:?}"
        );
    }
}

#[cfg(test)]
mod probe_request_tests {
    //! What the real prober asks for, against upstream's request builder
    //! (probe/http/request.go). Pure: no socket. The same rules over the
    //! wire, redirects included, are rows of `tests/oracle_prober.rs`.
    use super::*;
    use reqwest::header::{ACCEPT, CONNECTION, HeaderMap, USER_AGENT};

    fn url(host: &str, port: u16, path: &str, scheme: HttpScheme) -> String {
        ProbeUrl(&HttpProbeTarget {
            host: host.to_string(),
            port,
            path: path.to_string(),
            scheme,
            headers: Vec::new(),
            timeout: Duration::from_secs(1),
        })
        .to_string()
    }

    fn headers(user: &[(&str, &str)]) -> HeaderMap {
        let user: Vec<(String, String)> = user
            .iter()
            .map(|(n, v)| ((*n).to_string(), (*v).to_string()))
            .collect();
        probe_request_headers(&user, TokioNetProber::new().face)
            .unwrap_or_else(|e| panic!("headers: {e}"))
    }

    fn values(h: &HeaderMap, name: &reqwest::header::HeaderName) -> Vec<String> {
        h.get_all(name)
            .iter()
            .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
            .collect()
    }

    #[test]
    fn the_url_joins_host_and_port_and_brackets_an_ipv6_literal() {
        assert_eq!(
            url("10.0.0.5", 8080, "/healthz", HttpScheme::Http),
            "http://10.0.0.5:8080/healthz"
        );
        assert_eq!(
            url("10.0.0.5", 8443, "/ready", HttpScheme::Https),
            "https://10.0.0.5:8443/ready"
        );
        assert_eq!(
            url("fd00::5", 8080, "/healthz", HttpScheme::Http),
            "http://[fd00::5]:8080/healthz"
        );
        // A path without its slash gets one; the default port is still written.
        assert_eq!(
            url("example.internal", 80, "path", HttpScheme::Http),
            "http://example.internal:80/path"
        );
    }

    #[test]
    fn an_ipv6_pod_address_forms_a_url_the_client_accepts() {
        let text = url("fd00::5", 8080, "/healthz?x=1", HttpScheme::Http);
        let parsed = reqwest::Url::parse(&text).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(parsed.host_str(), Some("[fd00::5]"));
        assert_eq!(parsed.port(), Some(8080));
        assert_eq!(parsed.query(), Some("x=1"));
    }

    #[test]
    fn a_probe_sends_upstreams_default_headers() {
        let h = headers(&[]);
        let agent = [
            "kube-probe/",
            engenho_types::KUBE_VERSION_MAJOR,
            ".",
            engenho_types::KUBE_VERSION_MINOR,
        ]
        .concat();
        assert_eq!(agent, "kube-probe/1.34");
        assert_eq!(values(&h, &USER_AGENT), [agent]);
        assert_eq!(values(&h, &ACCEPT), ["*/*"]);
        assert_eq!(values(&h, &CONNECTION), ["close"]);
        assert_eq!(h.len(), 3, "nothing else: {h:?}");
    }

    #[test]
    fn a_prober_built_from_the_vendored_face_is_the_default_prober() {
        let from_face = TokioNetProber::from(engenho_types::ApiFace::VENDORED);
        assert_eq!(from_face.face, TokioNetProber::new().face);
        assert_eq!(from_face.face, TokioNetProber::default().face);
    }

    #[test]
    fn a_probe_header_replaces_a_default_and_an_empty_one_removes_it() {
        let h = headers(&[("user-agent", "foo/1.0"), ("Accept", "text/html")]);
        assert_eq!(values(&h, &USER_AGENT), ["foo/1.0"]);
        assert_eq!(values(&h, &ACCEPT), ["text/html"]);

        let h = headers(&[("User-Agent", ""), ("Accept", "")]);
        assert!(!h.contains_key(USER_AGENT), "{h:?}");
        assert!(!h.contains_key(ACCEPT), "{h:?}");

        // An empty header that has no default is sent as written.
        let h = headers(&[("Accept-Encoding", "")]);
        assert_eq!(values(&h, &reqwest::header::ACCEPT_ENCODING), [""]);
    }

    #[test]
    fn a_repeated_probe_header_keeps_every_value() {
        let h = headers(&[("X-Probe", "a"), ("X-Probe", "b")]);
        assert_eq!(
            values(&h, &reqwest::header::HeaderName::from_static("x-probe")),
            ["a", "b"]
        );
    }
}

#[cfg(test)]
mod name_conflict_tests {
    use super::is_name_conflict;

    /// The REAL podman message, pasted verbatim from a live failure. The
    /// previous needle (`"already in use"`) does not appear in it, which is
    /// why the reclaim path never ran.
    #[test]
    fn the_real_podman_message_is_recognised() {
        let real = r#"Error: name "pangea-system_pangea-operator-5bd094d3e6-0_pangea-operator" is in use: container already exists"#;
        assert!(
            is_name_conflict(real),
            "must match what podman actually prints"
        );
        assert!(
            !real.contains("already in use"),
            "the OLD needle must not appear — that is the whole defect"
        );
    }

    /// Older and alternative wordings still match; the cost of a false match
    /// is one wasted `rm`, the cost of a miss is a permanently stuck pod.
    #[test]
    fn alternative_wordings_match() {
        for msg in [
            r#"Error: name "x" is already in use by container abc"#,
            "container already exists",
        ] {
            assert!(is_name_conflict(msg), "{msg}");
        }
    }

    /// An UNRELATED failure must NOT trigger a destructive reclaim — a
    /// pull failure or an OOM must surface, not silently `rm` a container.
    #[test]
    fn unrelated_failures_do_not_trigger_a_reclaim() {
        for msg in [
            "Error: short-name resolution enforced but cannot prompt without a TTY",
            r"Error: unable to copy from source docker://ghcr.io/x:1: manifest unknown",
            "Error: OCI runtime error: crun: cannot set memory limit",
        ] {
            assert!(!is_name_conflict(msg), "must NOT reclaim on: {msg}");
        }
    }
}

#[cfg(test)]
mod termination_grace_tests {
    use super::TerminationGrace;
    use serde_json::json;
    use std::time::Duration;

    fn of(spec: &serde_json::Value) -> Duration {
        TerminationGrace::of_pod(&json!({ "spec": spec })).duration()
    }

    /// The pod's own grace is honoured, and the two upstream rules around
    /// it hold: absent means 30 s, and nothing gets less than 2 s — a
    /// zero-length window would make every stop a SIGKILL.
    #[test]
    fn the_pods_grace_is_read_defaulted_and_floored_as_upstream_does() {
        assert_eq!(
            of(&json!({ "terminationGracePeriodSeconds": 45 })),
            Duration::from_secs(45)
        );
        assert_eq!(of(&json!({})), Duration::from_secs(30), "absent → 30 s");
        assert_eq!(
            of(&json!({ "terminationGracePeriodSeconds": 0 })),
            Duration::from_secs(2),
            "0 → the 2 s floor, never an immediate SIGKILL"
        );
        assert_eq!(
            of(&json!({ "terminationGracePeriodSeconds": -5 })),
            Duration::from_secs(2),
            "negative → the floor"
        );
        assert_eq!(
            of(&json!({ "terminationGracePeriodSeconds": "soon" })),
            Duration::from_secs(30),
            "not an integer → the default, the longer window"
        );
    }
}

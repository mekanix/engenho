//! Runtime config — the single-process assembly knobs.
//!
//! The other sub-structs ([`crate::SchedulerConfig`],
//! [`crate::ControllersConfig`], …) tune individual subsystems. This
//! section models the **process-level** decisions the assembly layer
//! (`engenho-runtime`) needs to boot every subsystem over ONE
//! [`engenho_store::StoreMesh`]:
//!
//!   * where the apiserver binds (`listen_addr`)
//!   * where the durable store keeps its fjall keyspace (`data_dir`)
//!   * whether the store is durable (restart-safe) or ephemeral (tests)
//!   * this node's name — the kubelet binds Pods whose
//!     `spec.nodeName` matches it, and the Runtime self-registers a
//!     schedulable Node object under this name at boot
//!   * which container backend the kubelet drives (`kubelet_backend`)
//!   * how long to wait for raft leadership before giving up
//!
//! [`KubeletBackendKind`] is the ONE backend-choice type. `engenho-kubelet`
//! depends on this crate and re-exports it rather than mirroring it, so a
//! parsed config's choice reaches the kubelet as-is, with no second enum to
//! convert to and no mapping to drift (I39).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use shikumi::TieredConfig;

use crate::error::ConfigError;
use crate::node_local::{LoopbackAddr, NodeLocalListener};
use crate::tls::TlsConfig;

/// Operator-facing kubelet backend choice — the only one.
///
/// It lives here, not in `engenho-kubelet`, because the kubelet depends on
/// this crate and not the reverse. The kubelet re-exports this type
/// (`engenho_kubelet::config_bridge::KubeletBackendKind`) and builds its
/// runtime straight from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KubeletBackendKind {
    /// A CRI runtime over gRPC — containerd, CRI-O, youki.
    ///
    /// ★ WHAT UPSTREAM'S KUBELET SPEAKS, AND THE ONLY BACKEND THAT MAKES THE
    /// RUNTIME SUBSTITUTABLE. containerd, CRI-O and youki all implement CRI;
    /// none of them speaks podman's libpod API, so a kubelet that can only
    /// drive podman is locked to one runtime.
    ///
    /// Admitted (T5.9 closed): the kubelet's CRI backend carries every part
    /// of a Pod it was audited against. Were a gap to reopen, the kubelet's
    /// refusal and [`Self::selection_refusal`] are held to one answer by a
    /// test, and both turn back on together.
    ///
    /// As the node's backend it dials the first well-known CRI socket that
    /// exists; a runtime class bound to `cri` may name its own socket
    /// ([`RuntimeClassBinding::endpoint`]).
    Cri,
    /// podman over its libpod REST API on the unix socket — **the default**.
    ///
    /// No subprocess: typed JSON requests, status codes instead of parsed
    /// error prose, and a versioned contract instead of a command line. This
    /// is the naturalized seam, and it is the default because the alternative
    /// below is a NO SHELL violation that happened to be the only option.
    ///
    /// Requires `podman.socket` to be served — `systemctl enable --now
    /// podman.socket` (or the `--user` form for rootless). engenho reports the
    /// socket it chose at startup so an operator can see WHICH container store
    /// is being driven.
    ///
    /// Implements the FULL trait including `exec` and `logs` — libpod frames
    /// both Docker-style (kind byte, big-endian length) and the backend
    /// demultiplexes them. Verified against podman's actual bytes on the wire,
    /// not against a reading of the spec.
    PodmanApi,
    /// Real podman SHELL-OUT — argv, subprocess, stdout parsing.
    ///
    /// Retained, not deleted (★★ MODULARIZE, DON'T DELETE). It is no longer
    /// needed for any capability — the API backend now serves the whole trait —
    /// so it is kept as the fallback when no podman socket is being served, and
    /// as the differential oracle: the two backends must place the same bytes
    /// at the same container path, and a divergence between them is a bug in
    /// one of the two.
    ///
    /// Its failure modes are the reason it is no longer the default. A CLI
    /// error is prose with no schema; `podman rm` can exit 0 while removing
    /// nothing (measured 2026-09-01, invisible from the exit code); and a
    /// renamed flag in a podman release is a silent behaviour change.
    Podman,
    /// In-memory deterministic fake (tests + dev environments).
    Fake,
    /// Native host processes out of Nix closures — no runtime underneath.
    ///
    /// The only backend that runs a workload without a Linux runtime, so the
    /// only one that runs a pod on macOS outside a VM. Accepts `nix:` closure
    /// images and refuses OCI references: a node set to this backend will not
    /// silently fall back to a VM.
    #[serde(rename = "native")]
    Native,
}

impl KubeletBackendKind {
    /// Why a config may not select this backend, or `None` when it may.
    ///
    /// Decided from the kind alone, so [`RuntimeConfig::validate`] refuses a
    /// node's config before anything boots, whatever sockets the host serves.
    ///
    /// ★ A POLICY HELD TO EVIDENCE BY A TEST, NOT A TYPE. The kubelet answers
    /// the same question from evidence (its list of what the CRI backend still
    /// drops), which this crate cannot see. `engenho-kubelet`'s `config_bridge`
    /// tests fail when the two answers differ for any kind, in either
    /// direction: closing the last CRI gap turns them red until this arm is
    /// lifted as well.
    #[must_use]
    pub const fn selection_refusal(self) -> Option<KubeletBackendRefusal> {
        match self {
            Self::Cri | Self::PodmanApi | Self::Podman | Self::Fake | Self::Native => None,
        }
    }
}

#[allow(missing_docs)]
pub const RESERVED_RUNTIME_CLASSES: &[&str] = &["wasm"];

#[allow(missing_docs)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeClassBinding {
    pub name: String,
    pub backend: KubeletBackendKind,
    /// For a `cri` class, the runtime socket that serves it
    /// (`unix:///run/containerd/containerd.sock`); absent takes the first
    /// well-known socket that exists. Refused for any other backend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// For a `cri` class, the runtime handler its sandboxes run under: the
    /// name of an OCI runtime the CRI runtime is configured with (`youki`,
    /// `crun`). Absent is the runtime's default. Refused for any other
    /// backend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler: Option<String>,
}

fn runtime_class_refusal(class: &str, kind: KubeletBackendKind) -> Option<String> {
    let label = !class.is_empty()
        && class.len() <= 63
        && class
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !class.starts_with('-')
        && !class.ends_with('-');
    if !label {
        return Some(format!(
            "`{class}` is not a RuntimeClass name: a DNS-1123 label (lowercase letters, digits, '-', at most 63)"
        ));
    }
    if RESERVED_RUNTIME_CLASSES.contains(&class) {
        return Some(format!(
            "`{class}` is served by the kubelet itself and cannot be remapped"
        ));
    }
    kind.selection_refusal().map(|refusal| refusal.to_string())
}

fn handler_refusal(binding: &RuntimeClassBinding) -> Option<String> {
    let handler = binding.handler.as_deref()?;
    if binding.backend != KubeletBackendKind::Cri {
        return Some(format!(
            "`{}` names a runtime handler, which only a `cri` class passes on",
            binding.name
        ));
    }
    let name = !handler.is_empty()
        && handler
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
    (!name).then(|| {
        format!(
            "`{}`'s runtime handler {handler:?} is not a handler name (letters, digits, '-', '_', '.')",
            binding.name
        )
    })
}

fn endpoint_refusal(binding: &RuntimeClassBinding) -> Option<String> {
    let endpoint = binding.endpoint.as_deref()?;
    if binding.backend != KubeletBackendKind::Cri {
        return Some(format!(
            "`{}` names an endpoint, which only a `cri` class dials",
            binding.name
        ));
    }
    let path = endpoint.strip_prefix("unix://").unwrap_or(endpoint);
    (!path.starts_with('/')).then(|| {
        format!(
            "`{}`'s endpoint {endpoint:?} is not a unix socket path (`unix:///path`)",
            binding.name
        )
    })
}

/// Why a config may not select a kubelet backend.
///
/// Carried by [`ConfigError::KubeletBackendRefused`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KubeletBackendRefusal {
    /// `cri`, were the kubelet's CRI backend to drop part of a Pod again: not
    /// produced while its gap list is empty.
    #[error(
        "`cri` is refused until the CRI backend carries every part of a Pod \
         (pending-cri; the kubelet's own refusal names each missing part); \
         select `podman_api` or `native`"
    )]
    CriIncomplete,
}

#[allow(missing_docs)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeCgroups {
    #[default]
    Delegated,
    Off,
}

/// Whether the kubelet API needs its bearer token. `Required` is the default:
/// workloads share the host's loopback, so a bind alone protects nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum KubeletAuth {
    #[default]
    Required,
    Off,
}

/// Whether the apiserver records who did what. `Record` is the default: JSON
/// lines of `audit.k8s.io/v1` Events under `data_dir/audit`, mode 0600, bounded
/// by rotation. `Off` records nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum ApiAudit {
    #[default]
    Record,
    Off,
}

/// How a node treats the security of a native container.
///
/// `Enforce` is the default: a pod that says nothing runs as a non-root
/// account with no new privileges and no capabilities, and root takes a grant.
/// `Audit` applies what a pod declares and records what `Enforce` would
/// refuse, for bringing an existing node across. `Off` applies what a pod
/// declares and says nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum NativeSecurity {
    #[default]
    Enforce,
    Audit,
    Off,
}

/// Whether a native pod gets a mount namespace of its own for its volumes.
///
/// `Off` is the default and is today's behaviour: a native process sees the
/// host's filesystem, so a volume is honoured only when its host path is its
/// `mountPath`. `PerPod` gives a private namespace to a pod annotated
/// `engenho.pleme.io/mounts: private`; `EveryPod` gives one to every native
/// pod. In a private namespace each `volumeMount` is bind-mounted at its
/// `mountPath`, seen by that pod alone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum NativeMounts {
    #[default]
    Off,
    PerPod,
    EveryPod,
}

/// Whether a native pod's `securityContext.fsGroup` is applied, as upstream's
/// kubelet applies it: the container joins the group, and each of its
/// emptyDir, configMap, secret, projected and persistentVolumeClaim volumes is
/// given to the group (group-owned, group read-write, setgid on directories;
/// `fsGroupChangePolicy: OnRootMismatch` skips a volume whose root already
/// matches). A `hostPath` volume is never changed, and a pod without `fsGroup`
/// sees no change.
///
/// `Applied` is the default and is upstream's behaviour. `Off` reads
/// `fsGroup` as a field this node does not apply, with a warning.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum NativeFsGroup {
    #[default]
    Applied,
    Off,
}

/// Whether a node renews its leaf certificates.
///
/// `Renew` is the default: each leaf has a bounded span and is renewed while
/// the node serves. `Off` issues leaves valid to 2100 and never renews them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum CertRotation {
    #[default]
    Renew,
    Off,
}

/// Whether a closure built on this node stands with no signature.
///
/// `Trust` is the default: a local build has no signature to offer, and it runs
/// with a warning. `Refuse` holds it to the signature any other path needs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum ClosureLocalBuilds {
    #[default]
    Trust,
    Refuse,
}

/// Whether a node's store encrypts Secrets at rest.
///
/// `Encrypt` is the default: Secrets are written encrypted under a key the node
/// generates once under its data directory. `Off` writes plaintext and converts
/// sealed values back when next written. A store reads both forms either way.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum SecretsAtRest {
    #[default]
    Encrypt,
    Off,
}

/// Whether a `native` workload's process outlives the daemon that started it.
///
/// `Bound`: a workload ends with the daemon (its unit's `KillMode=control-group`
/// on Linux, launchd's process group on macOS), and the next daemon starts it
/// again. `Outlive`: the daemon's unit stops only the daemon
/// (`KillMode=process`), each workload is recorded on disk with the identity
/// of its process, and the next daemon adopts every recorded workload whose
/// process is still the one it started. Linux only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeWorkloads {
    /// A workload ends with the daemon.
    #[default]
    Bound,
    /// A workload outlives the daemon and is adopted by the next one.
    Outlive,
}

/// Whether `batch/v1` (`Job`, `CronJob`) is served as protobuf. `Served`, the
/// default: client-go creates a Job as protobuf and treats a 415 as terminal.
/// `Refused`: a protobuf body under `/apis/batch/` is 415, and a read is JSON
/// when the client takes JSON, else 406.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum BatchProtobuf {
    #[default]
    Served,
    Refused,
}

/// What a delete that leaves an object Terminating does to its
/// `metadata.generation`. `Bumped`, the default: a generation above zero is
/// raised by one, as upstream's `markAsDeleting` does, so a controller that
/// filters on a generation change sees the delete. `Kept`: the generation is
/// left as it was. A node writes its choice into each delete it proposes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum DeletionGeneration {
    #[default]
    Bumped,
    Kept,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum NativeSlices {
    #[default]
    Placed,
    Ignored,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum CustomResourceSchema {
    #[default]
    Structural,
    TypesOnly,
    Off,
}

/// When a booting node serves the CRDs already in its store. `BeforeBind`,
/// the default: every served version is registered before the apiserver
/// accepts its first request. `ByController`: the CRD controller registers
/// them on its first tick, and until then a request for one is `unknown kind`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum StoredCrds {
    #[default]
    BeforeBind,
    ByController,
}

#[allow(missing_docs)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthReasons {
    #[default]
    Named,
    Withheld,
}

/// Where a node's declared manifests live unless its config says otherwise
/// (`runtime.node_manifests_dir`).
pub const DEFAULT_NODE_MANIFESTS_DIR: &str = "/etc/engenho/manifests.d";

/// Process-level assembly config.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfig {
    /// Where the apiserver binds. `0.0.0.0:6443` in production;
    /// tests pass `127.0.0.1:0` to get an OS-assigned ephemeral port.
    pub listen_addr: String,
    /// Durable-store keyspace root. The Runtime opens the fjall store
    /// at `data_dir.join("store")`. Tests pass a tempdir.
    pub data_dir: PathBuf,
    /// `true` → durable [`engenho_store::StoreMesh::start_or_resume`]
    /// (restart-safe). `false` → ephemeral in-memory store (tests,
    /// dev). Production is always durable.
    pub durable: bool,
    /// This node's name. The kubelet binds Pods whose
    /// `spec.nodeName == node_name`; the Runtime self-registers a
    /// schedulable `Node/<node_name>` at boot so the scheduler has a
    /// target.
    pub node_name: String,
    /// Where the boot kubeconfig is ALSO published, so ordinary tooling
    /// finds it without being told.
    ///
    /// ── ★ WHY A SECOND PATH AND NOT JUST `data_dir/kubeconfig` ───────
    /// The daemon has always written `data_dir/kubeconfig`, and nothing
    /// reads it: kubectl, k9s and flux resolve through `$KUBECONFIG`,
    /// which the fleet composes from `~/.kube/configs/*` (nix:
    /// `modules/shared/kubeconfig-paths.nix`, the typed
    /// `pleme.kubeconfigs` list). A kubeconfig nobody looks at is a
    /// kubeconfig that does not exist.
    ///
    /// ── ★ WHY THE PATH IS STABLE AND THE *NAME* CARRIES THE NODE ─────
    /// The cluster NAME is per-node and hashed
    /// ([`crate::cluster::default_cluster_name`]), but the PATH is not —
    /// and that asymmetry is deliberate. Nix has to declare this file in
    /// `pleme.kubeconfigs` at BUILD time, and `builtins.hashString`
    /// offers md5/sha1/sha256/sha512 — **no blake3**. Nix therefore
    /// cannot reproduce `engenho-<node>-<hash>` to name the file it
    /// declares. A stable path removes the need: nix declares one
    /// literal, and the per-node identity lives in the cluster/context
    /// name INSIDE the file, where kubectl shows it. Each node runs one
    /// engenho, so the path needs no hash to disambiguate.
    ///
    /// Empty string disables the publish (the `data_dir` copy is always
    /// written), which is what tests use to stay out of `$HOME`.
    pub kubeconfig_publish_path: String,
    /// WHO may read the published kubeconfigs.
    ///
    /// ── ★ WHY THIS LIVES IN ENGENHO AND NOT IN A CHMOD AFTERWARDS ─────
    /// engenho is the LAST WRITER of these files. Measured on plo
    /// 2026-09-07: a systemd oneshot existed specifically to widen the
    /// published kubeconfig to 0640, it reported `ExecMainStatus=0`, the
    /// operator was in the owning group — and the file was still 0600, with
    /// ctime and mtime bit-identical to engenho's own last write. The unit
    /// was ordered `After=engenho-daemon.service`, which orders on unit
    /// START, not on kubeconfig PUBLISH, so its wait loop
    /// (`[ -s <path> ] && break`) was satisfied by the file left over from
    /// the PREVIOUS boot and the chmod landed before engenho rewrote it.
    ///
    /// That guard was vacuous — its condition was already true the instant
    /// it ran. No ordering fixes it, because the daemon republishes on every
    /// start: anything that adjusts the mode from outside is racing a writer
    /// that runs again. The only place the race has no subject is here.
    ///
    /// ── ★ WHY AN INTENT AND NOT A MODE INTEGER ────────────────────────
    /// These files embed a CA and an admin client certificate. A `u32` mode
    /// lets an operator write `0o777` on that, and a YAML config has no
    /// natural octal literal either — so the knob would be both dangerous
    /// and awkward. The question an operator actually has is "may other
    /// local users read this?", and these two arms are the whole answer.
    /// World-readable has no representation.
    ///
    /// The GROUP is not set here. engenho's publish is an in-place
    /// truncating write (`std::fs::write` then `set_permissions`), so it
    /// preserves the file's existing owner and group — which means the
    /// declarative layer can own the group once (nix: `systemd.tmpfiles`)
    /// and engenho will never clobber it. Only the mode needed to move.
    pub kubeconfig_publish_visibility: KubeconfigVisibility,
    /// Where a POD-FACING kubeconfig is published, or empty for none.
    ///
    /// ── ★ WHY A SECOND KUBECONFIG EXISTS ──────────────────────────────
    /// `kubeconfig_publish_path`'s file points at LOOPBACK, which is right
    /// for the operator's kubectl and useless from inside a pod: on darwin
    /// the apiserver binds the host while containers live in a VM.
    ///
    /// ★ CORRECTED 2026-09-13 — the SA-token half of this reasoning is no
    /// longer true, and the conclusion survives anyway for a different
    /// reason.
    ///
    /// This used to read: "In-cluster config is not the answer today. engenho
    /// projects a real `ServiceAccount` token, and its own authenticator
    /// rejects it — `service account token authentication is not yet
    /// supported`, HTTP 401 (measured 2026-09-01)." That was accurate when
    /// written and is now false: the authenticator has since been wired to the
    /// cluster's `pki/sa.key`, and `POST serviceaccounts/<n>/token` mints a
    /// token it accepts. Measured — a minted token takes a 403 (authenticated,
    /// RBAC declined) and a 200 once bound, never a 401.
    ///
    /// What still holds is the ADDRESS, which is the durable half:
    /// `kubeconfig_publish_path`'s file points at LOOPBACK, and on darwin the
    /// apiserver binds the host while containers live in a VM. A pod therefore
    /// still needs a kubeconfig naming a reachable address — but now for
    /// routing, not because its own identity is refused.
    ///
    /// The correction matters because the old sentence justified handing pods
    /// ADMIN client-key material: if a pod's own identity cannot work, the
    /// admin kubeconfig looks unavoidable. It is not, any more.
    ///
    /// This file therefore exists so a consumer can create a Secret from it
    /// rather than hand-assembling one from the admin cert — which is what
    /// the pangea stack was doing, with the address pasted in by hand.
    ///
    /// Empty by default: it embeds admin credentials, and a file that
    /// appears without being asked for is one nobody decided to create.
    pub pod_kubeconfig_publish_path: String,
    /// The address REMOTE clients dial to reach this apiserver — a hostname or
    /// IP, optionally with `:port`.
    ///
    /// ── ★ THE ADDRESS AND THE CERTIFICATE ARE ONE FACT ────────────────────
    /// Setting this does two things that must never be done separately: it is
    /// the `server:` of the remote kubeconfig, AND it is added to the serving
    /// certificate's SANs. engenho already learned this once — after the
    /// runtime began advertising `host.containers.internal` to pods, in-cluster
    /// clients still failed, because the name now ROUTED but the certificate did
    /// not NAME it. Two layers, one symptom, and the second invisible from the
    /// first. A test pins that pair; this field makes the same pair
    /// unconstructible for the remote case, rather than pinned after the fact.
    ///
    /// Empty means this apiserver is node-local: no remote kubeconfig is
    /// published and no extra SAN is derived.
    ///
    /// The port is optional and defaults to the one in `listen_addr`. Giving a
    /// different one is legitimate and expected — a reverse proxy, a tailnet
    /// forward, a NAT — and only the HOST reaches the certificate, since a
    /// certificate names hosts, not ports.
    pub advertise_address: String,
    /// Where to publish a kubeconfig whose `server:` is [`Self::advertise_address`].
    ///
    /// The third audience, and the one that had no path. `kubeconfig_publish_path`
    /// writes a LOOPBACK url — correct on the node, useless anywhere else — and
    /// `pod_kubeconfig_publish_path` writes the address CONTAINERS reach. Neither
    /// serves the operator on another machine, so distributing access meant
    /// hand-editing a copied kubeconfig's `server:` line, which is the shape that
    /// silently disagrees with the certificate.
    ///
    /// Empty by default: like the pod-facing file it embeds admin credentials,
    /// and a file carrying those should never appear unasked.
    pub remote_kubeconfig_publish_path: String,
    /// Which container runtime the kubelet drives.
    /// Where the KUBELET's own HTTP surface binds (`/containerLogs`,
    /// `/pods`, `/exec`, `/healthz`) — upstream's :10250.
    ///
    /// ★ THE DEFAULT IS LOOPBACK, NOT `0.0.0.0`, and that is a decision.
    /// This surface serves container logs and runs commands inside
    /// containers, and it has NO authentication of its own — upstream gates
    /// :10250 behind webhook authn/authz, which engenho does not have yet.
    /// Binding every interface by default would publish unauthenticated
    /// exec on the node. Loopback keeps it usable for the apiserver on the
    /// same host (the single-binary layout today).
    ///
    /// ★ LOOPBACK IS ALSO THE ONLY THING [`Self::validate`] ACCEPTS (T4.9).
    /// An operator decision cannot widen it either: `0.0.0.0`, a LAN or
    /// tailnet address, and a hostname are all refused with
    /// [`ConfigError::NodeLocalListener`]. The refusal lifts when :10250 has
    /// authentication, not before. See [`crate::NodeLocalListener`].
    pub kubelet_listen_addr: String,

    /// Where the etcd v3 FAÇADE binds — upstream's :2379.
    ///
    /// ★ WHAT THIS BUYS, since engenho runs no etcd and its own apiserver
    /// never speaks it. Nothing in the ecosystem asks "do you have etcd?";
    /// it asks to `Range` a keyspace, to `snapshot save`, to be pointed at
    /// `--etcd-servers`. Those verbs are the contract every backup tool,
    /// runbook and dashboard drives. Serving them makes engenho
    /// substitutable for k3s to that whole class of software — and it is
    /// the door through which upstream's REAL kube-apiserver can one day be
    /// pointed at engenho-store, turning every Kubernetes conformance suite
    /// into a test of our storage layer against the genuine article.
    ///
    /// ★ LOOPBACK BY DEFAULT, for the same reason as :10250 above: the
    /// façade has no authentication of its own. Upstream etcd gates :2379
    /// behind mutual TLS; engenho does not yet. It is READ-ONLY today,
    /// which bounds the exposure to disclosure rather than mutation — but
    /// the whole cluster state, Secrets included, is a disclosure worth
    /// keeping on the loopback interface until the TLS gate exists.
    /// [`Self::validate`] refuses any other address (T4.9), the same way it
    /// refuses one for :10250.
    ///
    /// Empty string DISABLES the listener, which is what tests use.
    pub etcd_listen_addr: String,

    /// Which container backend the kubelet drives.
    ///
    /// Defaults to [`KubeletBackendKind::PodmanApi`] — podman over its libpod
    /// socket, no subprocess. See that enum for why the shell-out backend is
    /// retained but no longer the default.
    pub kubelet_backend: KubeletBackendKind,
    #[allow(missing_docs)]
    #[serde(default)]
    pub runtime_classes: Vec<RuntimeClassBinding>,
    #[allow(missing_docs)]
    #[serde(default)]
    pub native_cgroups: NativeCgroups,
    #[allow(missing_docs)]
    #[serde(default)]
    pub native_security: NativeSecurity,
    #[allow(missing_docs)]
    #[serde(default)]
    pub native_mounts: NativeMounts,
    #[allow(missing_docs)]
    #[serde(default)]
    pub native_fs_group: NativeFsGroup,
    /// The mode of the closure check; absent follows `native_security`.
    #[serde(default)]
    pub closure_signatures: Option<NativeSecurity>,
    /// The keys a closure's signature counts under, each `name:base64`; empty
    /// trusts what the node's Nix store trusts.
    #[serde(default)]
    pub closure_trusted_keys: Vec<String>,
    #[allow(missing_docs)]
    #[serde(default)]
    pub closure_local_builds: ClosureLocalBuilds,
    #[allow(missing_docs)]
    #[serde(default)]
    pub secrets_at_rest: SecretsAtRest,
    #[allow(missing_docs)]
    #[serde(default)]
    pub kubelet_auth: KubeletAuth,
    #[allow(missing_docs)]
    #[serde(default)]
    pub api_audit: ApiAudit,
    #[allow(missing_docs)]
    #[serde(default)]
    pub cert_rotation: CertRotation,
    #[allow(missing_docs)]
    #[serde(default)]
    pub native_workloads: NativeWorkloads,
    #[allow(missing_docs)]
    #[serde(default)]
    pub health_reasons: HealthReasons,
    #[allow(missing_docs)]
    #[serde(default)]
    pub stored_crds: StoredCrds,
    #[allow(missing_docs)]
    #[serde(default)]
    pub batch_protobuf: BatchProtobuf,
    #[allow(missing_docs)]
    #[serde(default)]
    pub deletion_generation: DeletionGeneration,
    #[allow(missing_docs)]
    #[serde(default)]
    pub custom_resource_schema: CustomResourceSchema,
    #[allow(missing_docs)]
    #[serde(default)]
    pub native_slices: NativeSlices,
    /// Optional explicit podman binary path.
    ///
    /// Used by the shell-out backend, and by the `PodmanApi` backend ONLY on
    /// its fallback path (when no podman socket is available). `None` = resolve
    /// `podman` from `$PATH`, which is the case that fails silently under a
    /// launchd agent — prefer setting it from a package.
    pub podman_binary: Option<String>,
    /// Host path prefixes a pod may mount directly with a `hostPath` volume.
    ///
    /// EMPTY BY DEFAULT, which denies every hostPath — the behaviour before
    /// this option existed. engenho defers hostPath because a pod that can
    /// name any host path can name `/`; a node opts IN by naming prefixes and
    /// never inherits the permission.
    ///
    /// Load-bearing for the `native` backend with `native_mounts: off`: a
    /// native process then sees the host's paths, so a volume is only
    /// honourable when its host path equals its mountPath, and a hostPath is
    /// the only volume source that can express that. With `native_mounts` on,
    /// a pod's own mount namespace binds any volume at its mountPath.
    #[serde(default)]
    pub host_path_allowlist: Vec<String>,
    /// The directory of NODE-DECLARED manifests: every `*.yaml` / `*.yml`
    /// in it (multi-document files included) is server-side applied through
    /// this node's own apiserver by the `node-manifests` driver, and every
    /// object that driver applied which is no longer declared is pruned.
    ///
    /// ── ★ WHY A DIRECTORY AND NOT A GITOPS SOURCE ─────────────────────
    /// It is the one input a node's own configuration management (NixOS
    /// `environment.etc`, a darwin activation) can write without a running
    /// cluster to talk to: the node declares its workloads the same way it
    /// declares this file. A directory that does not exist declares
    /// nothing — which, like an empty one, prunes what it once declared.
    ///
    /// Empty means "not set here": the tier below supplies it
    /// (`/etc/engenho/manifests.d` at the prescribed tier).
    #[serde(default)]
    pub node_manifests_dir: PathBuf,
    /// How long to wait for raft leadership before the Runtime gives
    /// up at boot. Must be > 0.
    pub leadership_timeout_seconds: u32,
    /// Apiserver TLS posture (HTTPS + self-generated cluster CA). The
    /// load-bearing half of local-kubectl compatibility — real kubectl
    /// refuses a `server: https://…` cluster over plaintext.
    pub tls: TlsConfig,
}

impl TieredConfig for RuntimeConfig {
    fn bare() -> Self {
        Self {
            listen_addr: String::new(),
            data_dir: PathBuf::new(),
            durable: false,
            node_name: String::new(),
            kubeconfig_publish_path: String::new(),
            // The safe arm at every tier. Widening is an explicit act.
            kubeconfig_publish_visibility: KubeconfigVisibility::Private,
            pod_kubeconfig_publish_path: String::new(),
            advertise_address: String::new(),
            remote_kubeconfig_publish_path: String::new(),
            kubelet_listen_addr: String::new(),
            etcd_listen_addr: String::new(),
            kubelet_backend: KubeletBackendKind::Fake,
            runtime_classes: Vec::new(),
            native_cgroups: NativeCgroups::Off,
            native_security: NativeSecurity::Enforce,
            native_mounts: NativeMounts::Off,
            native_fs_group: NativeFsGroup::Applied,
            closure_signatures: None,
            closure_trusted_keys: Vec::new(),
            closure_local_builds: ClosureLocalBuilds::Trust,
            secrets_at_rest: SecretsAtRest::Encrypt,
            kubelet_auth: KubeletAuth::Required,
            api_audit: ApiAudit::Record,
            cert_rotation: CertRotation::Renew,
            native_workloads: NativeWorkloads::Bound,
            health_reasons: HealthReasons::Withheld,
            stored_crds: StoredCrds::BeforeBind,
            batch_protobuf: BatchProtobuf::Served,
            deletion_generation: DeletionGeneration::Bumped,
            custom_resource_schema: CustomResourceSchema::Structural,
            native_slices: NativeSlices::Placed,
            podman_binary: None,
            host_path_allowlist: Vec::new(),
            node_manifests_dir: PathBuf::new(),
            leadership_timeout_seconds: 0,
            tls: TlsConfig::bare(),
        }
    }

    /// Tier 1 — environment auto-detect wired through the shikumi
    /// [`shikumi::DiscoveryLayer`] seam (never a hand-rolled struct literal).
    /// The only genuinely-detected process-level field is `node_name` (this
    /// host's name via [`crate::discovery::HostnameLayer`]); every other field
    /// stays at its `bare()` floor here so the curated
    /// [`Self::prescribed_default`] shows through in the progressive fold.
    ///
    /// An undetectable host (`$HOSTNAME` unset) makes the layer contribute an
    /// empty dict, so `node_name` degenerates cleanly to the `bare()` empty
    /// string and `prescribed_default()` supplies the fallback.
    fn discovered() -> Self {
        let hostname = crate::discovery::HostnameLayer::from_env();
        Self::discovered_from_layers(&[&hostname])
    }

    fn prescribed_default() -> Self {
        // `node_name` is built ON the discovered() tier: when the environment
        // detected a hostname we re-emit it here, so the change-aware
        // progressive fold credits that leaf to the *Discovered* tier (it sees
        // the same value at Default and skips re-attribution). When discovery
        // couldn't answer (empty), we supply the documented axis fallback. The
        // effective value — detected hostname, else "engenho-node" — is
        // byte-identical to the pre-seam `discovered_hostname()` behavior.
        let discovered_node = Self::discovered().node_name;
        let node_name = if discovered_node.is_empty() {
            crate::discovery::NODE_NAME_FALLBACK.to_string()
        } else {
            discovered_node
        };
        Self {
            listen_addr: "0.0.0.0:6443".into(),
            data_dir: PathBuf::from("/var/lib/engenho"),
            durable: true,
            node_name,
            // The fleet convention (`~/.kube/configs/<name>`), which
            // `modules/shared/kubeconfig-paths.nix` folds into KUBECONFIG.
            // `$HOME` is resolved at write time, not here, so the default
            // stays a pure value.
            kubeconfig_publish_path: "~/.kube/configs/engenho".into(),
            // Private is right for the PRESCRIBED shape: it publishes into
            // `$HOME`, where the process that writes the file and the human
            // who reads it are the same user. `Group` is for the system-daemon
            // shape, where they are not — and that is a per-node decision.
            kubeconfig_publish_visibility: KubeconfigVisibility::Private,
            // Empty: publishing admin credentials is opt-in.
            pod_kubeconfig_publish_path: String::new(),
            advertise_address: String::new(),
            remote_kubeconfig_publish_path: String::new(),
            kubelet_listen_addr: "127.0.0.1:10250".into(),
            etcd_listen_addr: String::new(),
            // ★ The API backend, not the shell-out one. A default that
            // violates the fleet's NO SHELL law is a default that has to be
            // overridden on every node to be correct.
            kubelet_backend: KubeletBackendKind::PodmanApi,
            runtime_classes: Vec::new(),
            native_cgroups: NativeCgroups::Delegated,
            native_security: NativeSecurity::Enforce,
            native_mounts: NativeMounts::Off,
            native_fs_group: NativeFsGroup::Applied,
            closure_signatures: None,
            closure_trusted_keys: Vec::new(),
            closure_local_builds: ClosureLocalBuilds::Trust,
            secrets_at_rest: SecretsAtRest::Encrypt,
            kubelet_auth: KubeletAuth::Required,
            api_audit: ApiAudit::Record,
            cert_rotation: CertRotation::Renew,
            native_workloads: NativeWorkloads::Bound,
            health_reasons: HealthReasons::Named,
            stored_crds: StoredCrds::BeforeBind,
            batch_protobuf: BatchProtobuf::Served,
            deletion_generation: DeletionGeneration::Bumped,
            custom_resource_schema: CustomResourceSchema::Structural,
            native_slices: NativeSlices::Placed,
            podman_binary: None,
            host_path_allowlist: Vec::new(),
            node_manifests_dir: PathBuf::from(DEFAULT_NODE_MANIFESTS_DIR),
            leadership_timeout_seconds: 10,
            tls: TlsConfig::prescribed_default(),
        }
    }

    fn extend(self, base: &Self) -> Self {
        Self {
            listen_addr: if self.listen_addr.is_empty() {
                base.listen_addr.clone()
            } else {
                self.listen_addr
            },
            data_dir: if self.data_dir.as_os_str().is_empty() {
                base.data_dir.clone()
            } else {
                self.data_dir
            },
            // `durable` is a plain bool with no "unset" sentinel — the
            // overlay's value wins (operator opting into ephemeral is
            // explicit).
            durable: self.durable,
            node_name: if self.node_name.is_empty() {
                base.node_name.clone()
            } else {
                self.node_name
            },
            kubeconfig_publish_path: if self.kubeconfig_publish_path.is_empty() {
                base.kubeconfig_publish_path.clone()
            } else {
                self.kubeconfig_publish_path
            },
            pod_kubeconfig_publish_path: if self.pod_kubeconfig_publish_path.is_empty() {
                base.pod_kubeconfig_publish_path.clone()
            } else {
                self.pod_kubeconfig_publish_path.clone()
            },
            advertise_address: if self.advertise_address.is_empty() {
                base.advertise_address.clone()
            } else {
                self.advertise_address.clone()
            },
            remote_kubeconfig_publish_path: if self.remote_kubeconfig_publish_path.is_empty() {
                base.remote_kubeconfig_publish_path.clone()
            } else {
                self.remote_kubeconfig_publish_path.clone()
            },
            kubelet_listen_addr: if self.kubelet_listen_addr.is_empty() {
                base.kubelet_listen_addr.clone()
            } else {
                self.kubelet_listen_addr
            },
            etcd_listen_addr: if self.etcd_listen_addr.is_empty() {
                base.etcd_listen_addr.clone()
            } else {
                self.etcd_listen_addr
            },
            kubelet_backend: self.kubelet_backend,
            runtime_classes: self.runtime_classes.clone(),
            native_cgroups: self.native_cgroups,
            native_security: self.native_security,
            native_mounts: self.native_mounts,
            native_fs_group: self.native_fs_group,
            closure_signatures: self.closure_signatures,
            closure_trusted_keys: self.closure_trusted_keys.clone(),
            closure_local_builds: self.closure_local_builds,
            secrets_at_rest: self.secrets_at_rest,
            kubelet_auth: self.kubelet_auth,
            api_audit: self.api_audit,
            cert_rotation: self.cert_rotation,
            native_workloads: self.native_workloads,
            health_reasons: self.health_reasons,
            stored_crds: self.stored_crds,
            batch_protobuf: self.batch_protobuf,
            deletion_generation: self.deletion_generation,
            custom_resource_schema: self.custom_resource_schema,
            native_slices: self.native_slices,
            // No "unset" sentinel on an enum whose safe arm is also a
            // meaningful value, so the overlay's value wins — same rule as
            // `durable` and `kubelet_backend` above. A node asking for
            // `Group` is being explicit; there is no way to ask for
            // "whatever the base said" and no reason to want one.
            kubeconfig_publish_visibility: self.kubeconfig_publish_visibility,
            podman_binary: self.podman_binary.or_else(|| base.podman_binary.clone()),
            host_path_allowlist: Vec::new(),
            node_manifests_dir: if self.node_manifests_dir.as_os_str().is_empty() {
                base.node_manifests_dir.clone()
            } else {
                self.node_manifests_dir
            },
            leadership_timeout_seconds: if self.leadership_timeout_seconds == 0 {
                base.leadership_timeout_seconds
            } else {
                self.leadership_timeout_seconds
            },
            tls: self.tls.extend(&base.tls),
        }
    }
}

impl RuntimeConfig {
    /// Validate the runtime config.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidField`] when:
    ///
    ///   * `node_name` is empty (the kubelet + Node registration both
    ///     key on it)
    ///   * `listen_addr` is empty (the apiserver has nowhere to bind)
    ///   * `leadership_timeout_seconds` is zero (boot would never wait
    ///     for raft leadership and the first `propose` would fail)
    ///
    /// Returns [`ConfigError::KubeletBackendRefused`] when `kubelet_backend`
    /// names a backend the kubelet refuses to construct (`cri`, T5.9; see
    /// [`KubeletBackendKind::selection_refusal`]).
    ///
    /// Returns [`ConfigError::NodeLocalListener`] when `kubelet_listen_addr`
    /// or `etcd_listen_addr` holds anything but a loopback `IP:port` literal
    /// (see [`Self::node_local_addr`]).
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.node_name.is_empty() {
            return Err(ConfigError::InvalidField {
                field: "runtime.node_name".into(),
                reason: "node name cannot be empty (kubelet + Node registration key on it)".into(),
            });
        }
        if self.listen_addr.is_empty() {
            return Err(ConfigError::InvalidField {
                field: "runtime.listen_addr".into(),
                reason: "listen addr cannot be empty (apiserver has nowhere to bind)".into(),
            });
        }
        if self.leadership_timeout_seconds == 0 {
            return Err(ConfigError::InvalidField {
                field: "runtime.leadership_timeout_seconds".into(),
                reason: "leadership timeout must be > 0".into(),
            });
        }
        if let Some(refusal) = self.kubelet_backend.selection_refusal() {
            return Err(ConfigError::KubeletBackendRefused(refusal));
        }
        for (i, binding) in self.runtime_classes.iter().enumerate() {
            let refusal = if self.runtime_classes[..i]
                .iter()
                .any(|earlier| earlier.name == binding.name)
            {
                Some(format!("`{}` is bound twice", binding.name))
            } else {
                runtime_class_refusal(&binding.name, binding.backend)
                    .or_else(|| endpoint_refusal(binding))
                    .or_else(|| handler_refusal(binding))
            };
            if let Some(reason) = refusal {
                return Err(ConfigError::InvalidField {
                    field: "runtime.runtime_classes".into(),
                    reason,
                });
            }
        }
        for listener in NodeLocalListener::ALL {
            self.node_local_addr(listener)?;
        }
        self.tls.validate()?;
        Ok(())
    }

    /// The address `listener` binds, proven loopback, or `None` when its field
    /// is empty and nothing binds.
    ///
    /// This is the value a listener should bind: a [`LoopbackAddr`] cannot
    /// hold any other address.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::NodeLocalListener`] when the field holds an
    /// address that is not on loopback, or that is not an `IP:port` literal
    /// and so cannot be proven to be.
    pub fn node_local_addr(
        &self,
        listener: NodeLocalListener,
    ) -> Result<Option<LoopbackAddr>, ConfigError> {
        let raw = match listener {
            NodeLocalListener::Kubelet => &self.kubelet_listen_addr,
            NodeLocalListener::EtcdFacade => &self.etcd_listen_addr,
        };
        if raw.is_empty() {
            return Ok(None);
        }
        raw.parse::<LoopbackAddr>()
            .map(Some)
            .map_err(|rejection| ConfigError::NodeLocalListener {
                listener,
                rejection,
            })
    }

    /// The effective CA cert path: explicit `tls.ca_cert_path` or the
    /// derived `data_dir/pki/ca.crt`.
    #[must_use]
    pub fn ca_cert_path(&self) -> PathBuf {
        self.tls
            .ca_cert_path
            .clone()
            .unwrap_or_else(|| self.data_dir.join("pki").join("ca.crt"))
    }

    /// The effective CA key path: explicit `tls.ca_key_path` or the
    /// derived `data_dir/pki/ca.key`.
    #[must_use]
    pub fn ca_key_path(&self) -> PathBuf {
        self.tls
            .ca_key_path
            .clone()
            .unwrap_or_else(|| self.data_dir.join("pki").join("ca.key"))
    }
}

#[cfg(test)]
mod backend_kind_wire {
    use super::KubeletBackendKind;
    use shikumi::TieredConfig;

    /// The Nix enum and the serde name must agree, or a declared value produces
    /// a config engenho refuses to parse.
    ///
    /// These strings live in two places — `nix/typed-config.nix`'s
    /// `types.enum [ "podman_api" "podman" "fake" "native" ]` and this enum's
    /// `rename_all = "snake_case"`. Nothing but this test connects them, and the
    /// failure is at DAEMON START on the node, long after the nix build went
    /// green.
    ///
    /// `cri` is offered by the nix enum too, now that the kubelet admits it.
    #[test]
    fn the_wire_names_are_exactly_what_the_nix_enum_offers() {
        let cases = [
            (KubeletBackendKind::Cri, "\"cri\""),
            (KubeletBackendKind::PodmanApi, "\"podman_api\""),
            (KubeletBackendKind::Podman, "\"podman\""),
            (KubeletBackendKind::Fake, "\"fake\""),
            (KubeletBackendKind::Native, "\"native\""),
        ];
        for (kind, want) in cases {
            assert_eq!(
                serde_json::to_string(&kind).unwrap(),
                want,
                "nix/typed-config.nix offers {want} for {kind:?}"
            );
        }
    }

    /// The naturalized backend is what a node gets without asking.
    ///
    /// A default that violates the fleet's NO SHELL law is a default that must
    /// be overridden on every node to be correct, which is not a default.
    #[test]
    fn the_prescribed_default_is_the_api_backend_not_the_shell_out_one() {
        assert_eq!(
            super::RuntimeConfig::prescribed_default().kubelet_backend,
            KubeletBackendKind::PodmanApi
        );
    }

    /// The shell-out backend is still SELECTABLE.
    ///
    /// ★★ MODULARIZE, DON'T DELETE — retained as fallback and oracle, formerly the only backend serving `exec` and
    /// `logs`, so removing it would take exec-based probes and `kubectl logs`
    /// with it. Retirement here is a changed default, not a deletion.
    #[test]
    fn the_shell_out_backend_remains_reachable() {
        assert_eq!(
            serde_json::from_str::<KubeletBackendKind>("\"podman\"").unwrap(),
            KubeletBackendKind::Podman
        );
    }
}

#[cfg(test)]
mod tests {

    /// The pod-facing kubeconfig is OPT-IN: it embeds admin credentials, so a
    /// file appearing without being asked for is one nobody decided to create.
    #[test]
    fn the_pod_kubeconfig_is_not_published_unless_asked() {
        let prescribed = RuntimeConfig::prescribed_default();
        assert_eq!(
            prescribed.pod_kubeconfig_publish_path, "",
            "prescribed defaults must not publish admin credentials"
        );
        assert_eq!(
            prescribed.kubeconfig_publish_path, "~/.kube/configs/engenho",
            "the loopback publish IS a default — it is what makes kubectl work"
        );
    }

    /// An operator's value must survive the progressive fold, or the option is
    /// declared and inert.
    #[test]
    fn an_operator_pod_kubeconfig_path_wins_the_fold() {
        let mut file = RuntimeConfig::bare();
        file.pod_kubeconfig_publish_path = "~/.kube/configs/engenho-pod".into();
        let folded = file.extend(&RuntimeConfig::prescribed_default());
        assert_eq!(
            folded.pod_kubeconfig_publish_path, "~/.kube/configs/engenho-pod",
            "the file tier must beat the empty prescribed default"
        );
    }
    use super::*;
    use crate::discovery::{HostnameLayer, NODE_NAME_FALLBACK};

    #[test]
    fn prescribed_default_validates() {
        RuntimeConfig::prescribed_default().validate().unwrap();
    }

    #[test]
    fn discovered_tier_picks_up_hostname_via_the_seam() {
        // The discovered() tier resolves node_name through the DiscoveryLayer
        // seam (kanchi-shaped), NOT the old hand-rolled `discovered_hostname`
        // fn: a layer that reports a host name lands it on `node_name`.
        let cfg = RuntimeConfig::discovered_from_layers(&[&HostnameLayer::from_raw(Some(
            "node-Z".into(),
        ))]);
        assert_eq!(cfg.node_name, "node-Z");
    }

    #[test]
    fn discovered_tier_is_bare_when_hostname_undetectable() {
        // Discovery totality: an undetectable host leaves node_name at the
        // bare() floor (empty) — prescribed_default() then supplies the
        // documented fallback.
        let cfg = RuntimeConfig::discovered_from_layers(&[&HostnameLayer::from_raw(None)]);
        assert!(cfg.node_name.is_empty());
        // And the fallback the prescribed tier applies is the axis fallback.
        assert_eq!(NODE_NAME_FALLBACK, "engenho-node");
    }

    #[test]
    fn bare_fails_validation() {
        assert!(RuntimeConfig::bare().validate().is_err());
    }

    #[test]
    fn empty_node_name_rejected() {
        let mut cfg = RuntimeConfig::prescribed_default();
        cfg.node_name = String::new();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn empty_listen_addr_rejected() {
        let mut cfg = RuntimeConfig::prescribed_default();
        cfg.listen_addr = String::new();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn zero_leadership_timeout_rejected() {
        let mut cfg = RuntimeConfig::prescribed_default();
        cfg.leadership_timeout_seconds = 0;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn extend_fills_empty_fields_from_base() {
        let overlay = RuntimeConfig {
            listen_addr: "127.0.0.1:0".into(),
            data_dir: PathBuf::new(),
            durable: false,
            node_name: "node-A".into(),
            // Empty ⇒ `extend` must fill it from the base, which is
            // precisely what this test asserts for every other field.
            kubeconfig_publish_path: String::new(),
            // `Group` here on purpose: it is NOT the default, so asserting it
            // survives the merge proves the overlay wins for a field with no
            // "unset" sentinel — the same rule as `durable` and
            // `kubelet_backend`. A `Private` value would be indistinguishable
            // from the base's and the assertion would prove nothing.
            kubeconfig_publish_visibility: KubeconfigVisibility::Group,
            pod_kubeconfig_publish_path: String::new(),
            advertise_address: String::new(),
            remote_kubeconfig_publish_path: String::new(),
            kubelet_listen_addr: String::new(),
            etcd_listen_addr: String::new(),
            kubelet_backend: KubeletBackendKind::Fake,
            runtime_classes: Vec::new(),
            native_cgroups: NativeCgroups::Off,
            native_security: NativeSecurity::Enforce,
            native_mounts: NativeMounts::Off,
            native_fs_group: NativeFsGroup::Applied,
            closure_signatures: None,
            closure_trusted_keys: Vec::new(),
            closure_local_builds: ClosureLocalBuilds::Trust,
            secrets_at_rest: SecretsAtRest::Encrypt,
            kubelet_auth: KubeletAuth::Required,
            api_audit: ApiAudit::Record,
            cert_rotation: CertRotation::Renew,
            native_workloads: NativeWorkloads::Bound,
            health_reasons: HealthReasons::Withheld,
            stored_crds: StoredCrds::BeforeBind,
            batch_protobuf: BatchProtobuf::Served,
            deletion_generation: DeletionGeneration::Bumped,
            custom_resource_schema: CustomResourceSchema::Structural,
            native_slices: NativeSlices::Placed,
            podman_binary: None,
            host_path_allowlist: Vec::new(),
            node_manifests_dir: PathBuf::new(),
            leadership_timeout_seconds: 0,
            tls: TlsConfig::bare(),
        };
        let base = RuntimeConfig::prescribed_default();
        let merged = overlay.extend(&base);
        assert_eq!(merged.listen_addr, "127.0.0.1:0");
        // node_manifests_dir empty in overlay → falls back to base, which
        // is the prescribed `/etc/engenho/manifests.d`.
        assert_eq!(merged.node_manifests_dir, base.node_manifests_dir);
        assert_eq!(
            base.node_manifests_dir,
            PathBuf::from(crate::DEFAULT_NODE_MANIFESTS_DIR)
        );
        assert_eq!(merged.node_name, "node-A");
        // data_dir empty in overlay → falls back to base.
        assert_eq!(merged.data_dir, base.data_dir);
        // leadership timeout 0 in overlay → falls back to base.
        assert_eq!(
            merged.leadership_timeout_seconds,
            base.leadership_timeout_seconds
        );
        // No "unset" sentinel ⇒ the overlay's value wins outright. Anchored
        // against the base being DIFFERENT, so the assertion cannot pass by
        // coincidence.
        assert_eq!(
            base.kubeconfig_publish_visibility,
            KubeconfigVisibility::Private
        );
        assert_eq!(
            merged.kubeconfig_publish_visibility,
            KubeconfigVisibility::Group,
            "a node asking for Group must not have it merged away"
        );
    }

    #[test]
    fn backend_kind_serializes_snake_case() {
        let json = serde_json::to_string(&KubeletBackendKind::Fake).unwrap();
        assert_eq!(json, "\"fake\"");
    }

    #[test]
    fn prescribed_default_enables_tls() {
        let cfg = RuntimeConfig::prescribed_default();
        assert!(cfg.tls.enabled);
        assert!(cfg.tls.auto_generate);
    }

    #[test]
    fn ca_paths_derive_from_data_dir_when_unset() {
        let mut cfg = RuntimeConfig::prescribed_default();
        cfg.data_dir = PathBuf::from("/srv/engenho");
        assert_eq!(cfg.ca_cert_path(), PathBuf::from("/srv/engenho/pki/ca.crt"));
        assert_eq!(cfg.ca_key_path(), PathBuf::from("/srv/engenho/pki/ca.key"));
    }

    #[test]
    fn explicit_ca_paths_override_derived() {
        let mut cfg = RuntimeConfig::prescribed_default();
        cfg.data_dir = PathBuf::from("/srv/engenho");
        cfg.tls.ca_cert_path = Some(PathBuf::from("/custom/ca.crt"));
        assert_eq!(cfg.ca_cert_path(), PathBuf::from("/custom/ca.crt"));
        // ca_key still derives (only ca_cert was overridden).
        assert_eq!(cfg.ca_key_path(), PathBuf::from("/srv/engenho/pki/ca.key"));
    }
}

/// Who may read a published kubeconfig.
///
/// Deliberately two arms and no third. These files carry a CA plus an admin
/// client certificate, so "world" is not a state anyone should be able to ask
/// for — it is absent rather than discouraged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum KubeconfigVisibility {
    /// Owner only — `0600`. The default, and correct for a node where the
    /// only consumer is the same user that runs engenho.
    #[default]
    Private,
    /// Owner and group — `0640`. For a SYSTEM daemon whose kubeconfig an
    /// operator account must read: engenho runs as root, the operator does
    /// not, and a copy into `$HOME` would go stale on the next republish.
    ///
    /// Pair it with a group the operator is in. engenho does not set the
    /// group (see `kubeconfig_publish_visibility`) — it preserves whatever
    /// the file already has, so the declarative layer owns that once.
    Group,
}

impl KubeconfigVisibility {
    /// The unix mode this intent renders to.
    #[must_use]
    pub const fn mode(self) -> u32 {
        match self {
            Self::Private => 0o600,
            Self::Group => 0o640,
        }
    }
}

// ── Node-local listeners (T4.9) ───────────────────────────────────────────
// The kubelet (:10250) and the etcd facade (:2379) cannot authenticate their
// callers yet, so `validate()` accepts loopback for both and nothing else.
#[cfg(test)]
mod node_local_listener_tests {
    use std::net::SocketAddr;

    use super::RuntimeConfig;
    use crate::error::ConfigError;
    use crate::node_local::{ListenerAddrRejection, LoopbackAddr, NodeLocalListener};
    use shikumi::TieredConfig;

    fn with_addr(listener: NodeLocalListener, raw: &str) -> RuntimeConfig {
        let mut cfg = RuntimeConfig::prescribed_default();
        match listener {
            NodeLocalListener::Kubelet => cfg.kubelet_listen_addr = raw.into(),
            NodeLocalListener::EtcdFacade => cfg.etcd_listen_addr = raw.into(),
        }
        cfg
    }

    #[test]
    fn the_prescribed_defaults_bind_loopback() {
        let cfg = RuntimeConfig::prescribed_default();
        let kubelet = cfg
            .node_local_addr(NodeLocalListener::Kubelet)
            .expect("kubelet address")
            .expect("the kubelet binds by default");
        assert!(kubelet.socket_addr().ip().is_loopback(), "{kubelet}");
    }

    #[test]
    fn the_etcd_facade_serves_every_secret_so_it_binds_only_when_asked() {
        let cfg = RuntimeConfig::prescribed_default();
        assert!(
            cfg.node_local_addr(NodeLocalListener::EtcdFacade)
                .expect("etcd address")
                .is_none()
        );
    }

    #[test]
    fn loopback_v4_is_accepted_for_every_listener() {
        for listener in NodeLocalListener::ALL {
            // rio's real kubelet override is 127.0.0.1:10251.
            for raw in ["127.0.0.1:10251", "127.0.0.1:0", "127.0.0.2:2379"] {
                let cfg = with_addr(listener, raw);
                cfg.validate()
                    .unwrap_or_else(|e| panic!("{listener} {raw}: {e}"));
                let want: SocketAddr = raw.parse().unwrap();
                assert_eq!(
                    cfg.node_local_addr(listener)
                        .unwrap()
                        .map(LoopbackAddr::socket_addr),
                    Some(want)
                );
            }
        }
    }

    #[test]
    fn loopback_v6_is_accepted_for_every_listener() {
        for listener in NodeLocalListener::ALL {
            for raw in ["[::1]:10250", "[::1]:2379", "[::ffff:127.0.0.1]:10250"] {
                let cfg = with_addr(listener, raw);
                cfg.validate()
                    .unwrap_or_else(|e| panic!("{listener} {raw}: {e}"));
                let want: SocketAddr = raw.parse().unwrap();
                assert_eq!(
                    cfg.node_local_addr(listener)
                        .unwrap()
                        .map(LoopbackAddr::socket_addr),
                    Some(want)
                );
            }
        }
    }

    #[test]
    fn non_loopback_is_refused_for_every_listener_naming_the_listener() {
        for listener in NodeLocalListener::ALL {
            for raw in [
                "0.0.0.0:10250",
                "[::]:2379",
                "192.168.1.10:10250",
                "100.64.0.1:2379",
                "[fe80::1]:10250",
            ] {
                let want: SocketAddr = raw.parse().unwrap();
                match with_addr(listener, raw).validate() {
                    Err(ConfigError::NodeLocalListener {
                        listener: got,
                        rejection: ListenerAddrRejection::NotLoopback(addr),
                    }) => {
                        assert_eq!(got, listener, "{raw} blamed the wrong listener");
                        assert_eq!(addr, want);
                    }
                    other => panic!("{listener} {raw}: expected NotLoopback, got {other:?}"),
                }
            }
        }
    }

    #[test]
    fn a_hostname_is_refused_because_it_cannot_be_proven_loopback() {
        for listener in NodeLocalListener::ALL {
            for raw in ["localhost:10250", "rio.tailnet:2379", "127.0.0.1"] {
                match with_addr(listener, raw).validate() {
                    Err(ConfigError::NodeLocalListener {
                        listener: got,
                        rejection: ListenerAddrRejection::NotALiteral(addr),
                    }) => {
                        assert_eq!(got, listener);
                        assert_eq!(addr, raw);
                    }
                    other => panic!("{listener} {raw}: expected NotALiteral, got {other:?}"),
                }
            }
        }
    }

    #[test]
    fn an_empty_address_binds_nothing_and_is_accepted() {
        for listener in NodeLocalListener::ALL {
            let cfg = with_addr(listener, "");
            cfg.validate().unwrap_or_else(|e| panic!("{listener}: {e}"));
            assert_eq!(cfg.node_local_addr(listener).unwrap(), None);
        }
    }

    #[test]
    fn the_refusal_names_a_field_the_operator_can_actually_set() {
        // The error tells the operator which key to fix. If a field is renamed
        // and `NodeLocalListener::field` is not, the message points at nothing.
        let serialized = serde_norway::to_value(RuntimeConfig::prescribed_default()).unwrap();
        for listener in NodeLocalListener::ALL {
            let key = listener
                .field()
                .strip_prefix("runtime.")
                .unwrap_or_else(|| panic!("{listener}: field is not under runtime."));
            assert!(
                serialized.get(key).is_some(),
                "{listener}: `{key}` is not a RuntimeConfig key"
            );
            let err = with_addr(listener, "0.0.0.0:1").validate().unwrap_err();
            assert!(
                err.to_string().contains(listener.field()),
                "{listener}: the refusal must name {}, got {err}",
                listener.field()
            );
        }
    }
}

// ── KubeconfigVisibility ──────────────────────────────────────────────────
// Its own module rather than appended to the file's existing one: the first
// attempt inserted these at the file's LAST closing brace, which belonged to
// the `impl` block above rather than to a test module, and `#[test]` on a
// non-function is a hard error. A separate module has no ambiguous insertion
// point.
#[cfg(test)]
mod visibility_tests {
    use super::KubeconfigVisibility;

    // The mode mapping IS the contract — everything else about this type is
    // documentation. These pin it so a later edit cannot quietly widen a
    // file that carries a CA and an admin client certificate.

    #[test]
    fn visibility_renders_the_intended_modes() {
        assert_eq!(KubeconfigVisibility::Private.mode(), 0o600);
        assert_eq!(KubeconfigVisibility::Group.mode(), 0o640);
    }

    #[test]
    fn no_arm_is_world_readable_or_writable() {
        // The reason this is an intent rather than a `u32`: world access must
        // be unrepresentable, not merely discouraged. Iterating both arms
        // means a THIRD arm added later fails here unless it is also safe.
        for v in [KubeconfigVisibility::Private, KubeconfigVisibility::Group] {
            let m = v.mode();
            assert_eq!(m & 0o007, 0, "{v:?} grants world bits: {m:o}");
            assert_eq!(m & 0o020, 0, "{v:?} grants group WRITE: {m:o}");
        }
    }

    #[test]
    fn the_default_is_the_private_arm() {
        // A default that widened access would make every unconfigured node
        // publish an admin credential to its whole group.
        assert_eq!(
            KubeconfigVisibility::default(),
            KubeconfigVisibility::Private
        );
    }

    #[test]
    fn visibility_round_trips_through_serde_as_snake_case() {
        // nix renders this config to YAML, so the wire spelling is load-bearing:
        // a rename would silently fall back to the default rather than error.
        let y = serde_norway::to_string(&KubeconfigVisibility::Group).expect("serializes");
        assert!(
            y.contains("group"),
            "expected snake_case `group`, got {y:?}"
        );
        let back: KubeconfigVisibility = serde_norway::from_str("private").expect("parses");
        assert_eq!(back, KubeconfigVisibility::Private);
    }

    #[test]
    fn an_unknown_visibility_is_refused_not_defaulted() {
        // A typo must not be indistinguishable from silence — the same rule
        // engenho's `Dialect` records about not copying `spec.executor`.
        assert!(serde_norway::from_str::<KubeconfigVisibility>("groups").is_err());
        assert!(serde_norway::from_str::<KubeconfigVisibility>("Group").is_err());
    }
}

/// T5.9 at the parse boundary: every backend parses, `cri` included, and the
/// refusal a reopened gap would bring back still reads as it must.
#[cfg(test)]
mod backend_refusal {
    use super::{KubeletBackendKind, KubeletBackendRefusal};
    use crate::{ConfigError, EngenhoConfig};
    use shikumi::TieredConfig;

    #[test]
    fn a_config_built_in_code_with_cri_validates() {
        let mut cfg = EngenhoConfig::prescribed_default();
        cfg.runtime.kubelet_backend = KubeletBackendKind::Cri;
        cfg.validate().expect("cri is admitted");
    }

    #[test]
    fn every_backend_parses() {
        let cases = [
            ("cri", KubeletBackendKind::Cri),
            ("podman_api", KubeletBackendKind::PodmanApi),
            ("podman", KubeletBackendKind::Podman),
            ("fake", KubeletBackendKind::Fake),
            ("native", KubeletBackendKind::Native),
        ];
        for (wire, want) in cases {
            let yaml = format!("runtime:\n  kubelet_backend: {wire}\n");
            let cfg = EngenhoConfig::from_yaml_with_defaults(&yaml)
                .unwrap_or_else(|e| panic!("`{wire}` must parse: {e}"));
            assert_eq!(cfg.runtime.kubelet_backend, want);
            assert_eq!(
                want.selection_refusal(),
                None,
                "{want:?} must be selectable"
            );
        }
    }

    /// An operator reading the boot failure learns the field, the backend,
    /// and a backend that works.
    #[test]
    fn the_refusal_names_the_field_the_backend_and_what_to_select() {
        let shown =
            ConfigError::KubeletBackendRefused(KubeletBackendRefusal::CriIncomplete).to_string();
        assert!(
            shown.contains("runtime.kubelet_backend"),
            "names the field: {shown}"
        );
        assert!(shown.contains("`cri`"), "names the backend: {shown}");
        assert!(
            shown.contains("podman_api"),
            "names a backend that works: {shown}"
        );
    }
}

#[cfg(test)]
mod native_cgroups_tests {
    use super::NativeCgroups;
    use crate::EngenhoConfig;
    use shikumi::TieredConfig;

    #[test]
    fn a_config_that_does_not_name_it_delegates() {
        let cfg = EngenhoConfig::from_yaml_with_defaults("runtime:\n  kubelet_backend: native\n")
            .expect("parses");
        assert_eq!(cfg.runtime.native_cgroups, NativeCgroups::Delegated);
        assert_eq!(
            super::RuntimeConfig::prescribed_default().native_cgroups,
            NativeCgroups::Delegated
        );
    }

    #[test]
    fn each_wire_name_reads_back_as_its_variant() {
        for (wire, want) in [
            ("delegated", NativeCgroups::Delegated),
            ("off", NativeCgroups::Off),
        ] {
            let yaml = format!("runtime:\n  kubelet_backend: native\n  native_cgroups: {wire}\n");
            let cfg = EngenhoConfig::from_yaml_with_defaults(&yaml)
                .unwrap_or_else(|e| panic!("`{wire}` must parse: {e}"));
            assert_eq!(cfg.runtime.native_cgroups, want);
            assert_eq!(
                serde_json::to_string(&want).unwrap(),
                format!("\"{wire}\""),
                "nix/typed-config.nix renders exactly these names"
            );
        }
    }

    #[test]
    fn a_value_outside_the_two_is_refused_at_parse() {
        assert!(
            EngenhoConfig::from_yaml_with_defaults("runtime:\n  native_cgroups: on\n").is_err(),
            "an unknown arm must not fall back to a default"
        );
    }
}

#[cfg(test)]
mod api_audit_tests {
    use super::ApiAudit;
    use crate::EngenhoConfig;
    use shikumi::TieredConfig;

    #[test]
    fn a_config_that_does_not_name_it_records() {
        let cfg = EngenhoConfig::from_yaml_with_defaults("runtime: {}\n").expect("parses");
        assert_eq!(cfg.runtime.api_audit, ApiAudit::Record);
        assert_eq!(
            super::RuntimeConfig::prescribed_default().api_audit,
            ApiAudit::Record
        );
    }

    #[test]
    fn each_wire_name_reads_back_as_its_variant() {
        for (wire, want) in [("record", ApiAudit::Record), ("off", ApiAudit::Off)] {
            let cfg =
                EngenhoConfig::from_yaml_with_defaults(&format!("runtime:\n  api_audit: {wire}\n"))
                    .unwrap_or_else(|e| panic!("`{wire}` must parse: {e}"));
            assert_eq!(cfg.runtime.api_audit, want);
        }
        assert!(EngenhoConfig::from_yaml_with_defaults("runtime:\n  api_audit: loud\n").is_err());
    }
}

#[cfg(test)]
mod native_workloads_tests {
    use super::NativeWorkloads;
    use crate::EngenhoConfig;
    use shikumi::TieredConfig;

    #[test]
    fn a_config_that_does_not_name_it_binds_workloads_to_the_daemon() {
        let cfg = EngenhoConfig::from_yaml_with_defaults("runtime:\n  kubelet_backend: native\n")
            .expect("parses");
        assert_eq!(cfg.runtime.native_workloads, NativeWorkloads::Bound);
        assert_eq!(
            super::RuntimeConfig::prescribed_default().native_workloads,
            NativeWorkloads::Bound
        );
    }

    #[test]
    fn each_wire_name_reads_back_as_its_variant() {
        for (wire, want) in [
            ("bound", NativeWorkloads::Bound),
            ("outlive", NativeWorkloads::Outlive),
        ] {
            let yaml = format!("runtime:\n  kubelet_backend: native\n  native_workloads: {wire}\n");
            let cfg = EngenhoConfig::from_yaml_with_defaults(&yaml)
                .unwrap_or_else(|e| panic!("`{wire}` must parse: {e}"));
            assert_eq!(cfg.runtime.native_workloads, want);
            assert_eq!(
                serde_json::to_string(&want).unwrap(),
                format!("\"{wire}\""),
                "nix/typed-config.nix renders exactly these names"
            );
        }
    }

    #[test]
    fn a_value_outside_the_two_is_refused_at_parse() {
        assert!(
            EngenhoConfig::from_yaml_with_defaults("runtime:\n  native_workloads: detached\n")
                .is_err()
        );
    }
}

#[cfg(test)]
mod health_reasons_tests {
    use super::HealthReasons;
    use crate::EngenhoConfig;
    use shikumi::TieredConfig;

    #[test]
    fn a_config_that_does_not_name_it_names_the_reasons() {
        let cfg = EngenhoConfig::from_yaml_with_defaults("runtime: {}\n").expect("parses");
        assert_eq!(cfg.runtime.health_reasons, HealthReasons::Named);
        assert_eq!(
            super::RuntimeConfig::prescribed_default().health_reasons,
            HealthReasons::Named
        );
    }

    #[test]
    fn each_wire_name_reads_back_as_its_variant() {
        for (wire, want) in [
            ("named", HealthReasons::Named),
            ("withheld", HealthReasons::Withheld),
        ] {
            let cfg = EngenhoConfig::from_yaml_with_defaults(&format!(
                "runtime:\n  health_reasons: {wire}\n"
            ))
            .unwrap_or_else(|e| panic!("`{wire}` must parse: {e}"));
            assert_eq!(cfg.runtime.health_reasons, want);
            assert_eq!(serde_json::to_string(&want).unwrap(), format!("\"{wire}\""));
        }
        assert!(
            EngenhoConfig::from_yaml_with_defaults("runtime:\n  health_reasons: loud\n").is_err()
        );
    }
}

#[cfg(test)]
mod native_mounts_tests {
    use super::NativeMounts;
    use crate::EngenhoConfig;
    use shikumi::TieredConfig;

    #[test]
    fn a_config_that_does_not_name_it_keeps_the_host_filesystem() {
        let cfg = EngenhoConfig::from_yaml_with_defaults("runtime: {}\n").expect("parses");
        assert_eq!(cfg.runtime.native_mounts, NativeMounts::Off);
        assert_eq!(
            super::RuntimeConfig::prescribed_default().native_mounts,
            NativeMounts::Off
        );
    }

    #[test]
    fn each_wire_name_reads_back_as_its_variant() {
        for (wire, want) in [
            ("off", NativeMounts::Off),
            ("per_pod", NativeMounts::PerPod),
            ("every_pod", NativeMounts::EveryPod),
        ] {
            let cfg = EngenhoConfig::from_yaml_with_defaults(&format!(
                "runtime:\n  native_mounts: {wire}\n"
            ))
            .unwrap_or_else(|e| panic!("`{wire}` must parse: {e}"));
            assert_eq!(cfg.runtime.native_mounts, want);
            assert_eq!(serde_json::to_string(&want).unwrap(), format!("\"{wire}\""));
        }
        assert!(
            EngenhoConfig::from_yaml_with_defaults("runtime:\n  native_mounts: private\n").is_err()
        );
    }
}

#[cfg(test)]
mod closure_trust_tests {
    use super::{ClosureLocalBuilds, NativeSecurity};
    use crate::EngenhoConfig;

    #[test]
    fn the_check_follows_native_security_and_trusts_the_store_by_default() {
        let cfg = EngenhoConfig::from_yaml_with_defaults("{}").unwrap();
        assert_eq!(cfg.runtime.closure_signatures, None);
        assert!(cfg.runtime.closure_trusted_keys.is_empty());
        assert_eq!(cfg.runtime.closure_local_builds, ClosureLocalBuilds::Trust);
    }

    #[test]
    fn it_can_be_configured_off_alone_and_its_keys_declared() {
        let cfg = EngenhoConfig::from_yaml_with_defaults(
            "runtime:\n  closure_signatures: off\n  closure_trusted_keys: [\"k:1\"]\n  closure_local_builds: refuse\n",
        )
        .unwrap();
        assert_eq!(cfg.runtime.closure_signatures, Some(NativeSecurity::Off));
        assert_eq!(cfg.runtime.closure_trusted_keys, ["k:1"]);
        assert_eq!(cfg.runtime.closure_local_builds, ClosureLocalBuilds::Refuse);
        assert!(
            EngenhoConfig::from_yaml_with_defaults("runtime:\n  closure_local_builds: maybe\n")
                .is_err()
        );
    }
}

#[cfg(test)]
mod runtime_classes {
    use super::{KubeletBackendKind, RuntimeClassBinding};
    use crate::{ConfigError, EngenhoConfig};

    fn refused(yaml: &str) -> String {
        match EngenhoConfig::from_yaml_with_defaults(yaml) {
            Err(ConfigError::InvalidField { field, reason }) => {
                assert_eq!(field, "runtime.runtime_classes");
                reason
            }
            other => panic!("{yaml}: expected a refused runtime class, got {other:?}"),
        }
    }

    fn one(name: &str, backend: &str) -> String {
        format!("runtime:\n  runtime_classes:\n    - name: {name}\n      backend: {backend}\n")
    }

    #[test]
    fn a_node_serves_no_extra_class_unless_it_names_one() {
        let cfg = EngenhoConfig::from_yaml_with_defaults("{}").unwrap();
        let none: Vec<RuntimeClassBinding> = Vec::new();
        assert_eq!(cfg.runtime.runtime_classes, none);
        assert_eq!(
            <super::RuntimeConfig as shikumi::TieredConfig>::prescribed_default().runtime_classes,
            none
        );
    }

    #[test]
    fn a_class_names_the_backend_that_runs_its_pods() {
        let cfg = EngenhoConfig::from_yaml_with_defaults(&format!(
            "{}  kubelet_backend: native\n",
            one("oci", "podman_api")
        ))
        .unwrap();
        assert_eq!(cfg.runtime.kubelet_backend, KubeletBackendKind::Native);
        assert_eq!(
            cfg.runtime.runtime_classes,
            [RuntimeClassBinding {
                name: "oci".into(),
                backend: KubeletBackendKind::PodmanApi,
                endpoint: None,
                handler: None,
            }]
        );
    }

    #[test]
    fn two_cri_classes_name_two_runtime_sockets() {
        let cfg = EngenhoConfig::from_yaml_with_defaults(
            "runtime:\n  runtime_classes:\n    - name: containerd\n      backend: cri\n      endpoint: unix:///run/containerd/containerd.sock\n    - name: crio\n      backend: cri\n      endpoint: /run/crio/crio.sock\n",
        )
        .expect("parses");
        let endpoints: Vec<_> = cfg
            .runtime
            .runtime_classes
            .iter()
            .map(|b| (b.name.as_str(), b.backend, b.endpoint.as_deref()))
            .collect();
        assert_eq!(
            endpoints,
            [
                (
                    "containerd",
                    KubeletBackendKind::Cri,
                    Some("unix:///run/containerd/containerd.sock")
                ),
                ("crio", KubeletBackendKind::Cri, Some("/run/crio/crio.sock")),
            ]
        );
    }

    #[test]
    fn an_endpoint_is_refused_off_cri_and_off_a_unix_socket() {
        let with = |backend: &str, endpoint: &str| {
            format!("{}      endpoint: {endpoint}\n", one("oci", backend))
        };
        assert!(refused(&with("podman_api", "/run/podman/podman.sock")).contains("only a `cri`"));
        assert!(refused(&with("cri", "tcp://10.0.0.1:1234")).contains("unix socket"));
    }

    #[test]
    fn a_cri_class_takes_a_runtime_handler_and_no_other_class_does() {
        let with = |backend: &str, handler: &str| {
            format!("{}      handler: {handler}\n", one("youki", backend))
        };
        let cfg = EngenhoConfig::from_yaml_with_defaults(&with("cri", "youki")).unwrap();
        assert_eq!(
            cfg.runtime.runtime_classes[0].handler.as_deref(),
            Some("youki")
        );
        assert!(refused(&with("podman_api", "youki")).contains("only a `cri`"));
        assert!(refused(&with("cri", "\"you ki\"")).contains("handler name"));
    }

    #[test]
    fn a_class_is_refused_for_a_reserved_name_a_bad_label_or_a_second_binding() {
        assert!(EngenhoConfig::from_yaml_with_defaults(&one("oci", "cri")).is_ok());
        assert!(refused(&one("wasm", "podman_api")).contains("wasm"));
        assert!(refused(&one("Oci_1", "podman_api")).contains("Oci_1"));
        assert!(
            refused(&format!(
                "{}    - name: oci\n      backend: podman\n",
                one("oci", "podman_api")
            ))
            .contains("twice")
        );
        assert!(EngenhoConfig::from_yaml_with_defaults(&one("oci", "kata")).is_err());
    }
}

#[cfg(test)]
mod cert_rotation_tests {
    use super::CertRotation;
    use crate::EngenhoConfig;

    #[test]
    fn it_renews_by_default_and_can_be_configured_off() {
        let cfg = EngenhoConfig::from_yaml_with_defaults("{}").unwrap();
        assert_eq!(cfg.runtime.cert_rotation, CertRotation::Renew);
        let cfg =
            EngenhoConfig::from_yaml_with_defaults("runtime:\n  cert_rotation: off\n").unwrap();
        assert_eq!(cfg.runtime.cert_rotation, CertRotation::Off);
        assert!(EngenhoConfig::from_yaml_with_defaults("runtime:\n  cert_rotation: x\n").is_err());
    }
}

#[cfg(test)]
mod native_fs_group_tests {
    use super::NativeFsGroup;
    use crate::EngenhoConfig;
    use shikumi::TieredConfig;

    #[test]
    fn a_config_that_does_not_name_it_applies_fs_group() {
        let cfg = EngenhoConfig::from_yaml_with_defaults("runtime: {}\n").expect("parses");
        assert_eq!(cfg.runtime.native_fs_group, NativeFsGroup::Applied);
        assert_eq!(
            super::RuntimeConfig::prescribed_default().native_fs_group,
            NativeFsGroup::Applied
        );
        assert_eq!(
            super::RuntimeConfig::bare().native_fs_group,
            NativeFsGroup::Applied
        );
    }

    #[test]
    fn each_wire_name_reads_back_as_its_variant() {
        for (wire, want) in [
            ("applied", NativeFsGroup::Applied),
            ("off", NativeFsGroup::Off),
        ] {
            let cfg = EngenhoConfig::from_yaml_with_defaults(&format!(
                "runtime:\n  native_fs_group: {wire}\n"
            ))
            .unwrap_or_else(|e| panic!("`{wire}` must parse: {e}"));
            assert_eq!(cfg.runtime.native_fs_group, want);
        }
        assert!(
            EngenhoConfig::from_yaml_with_defaults("runtime:\n  native_fs_group: chown\n").is_err()
        );
    }
}

#[cfg(test)]
mod batch_protobuf_tests {
    use super::BatchProtobuf;
    use crate::EngenhoConfig;
    use shikumi::TieredConfig;

    #[test]
    fn a_config_that_does_not_name_it_is_served() {
        let cfg = EngenhoConfig::from_yaml_with_defaults("runtime: {}\n").expect("parses");
        assert_eq!(cfg.runtime.batch_protobuf, BatchProtobuf::Served);
        assert_eq!(
            super::RuntimeConfig::prescribed_default().batch_protobuf,
            BatchProtobuf::Served
        );
        assert_eq!(
            super::RuntimeConfig::bare().batch_protobuf,
            BatchProtobuf::Served
        );
    }

    #[test]
    fn each_wire_name_reads_back_as_its_variant() {
        for (wire, want) in [
            ("served", BatchProtobuf::Served),
            ("refused", BatchProtobuf::Refused),
        ] {
            let cfg = EngenhoConfig::from_yaml_with_defaults(&format!(
                "runtime:\n  batch_protobuf: {wire}\n"
            ))
            .unwrap_or_else(|e| panic!("`{wire}` must parse: {e}"));
            assert_eq!(cfg.runtime.batch_protobuf, want);
        }
        assert!(
            EngenhoConfig::from_yaml_with_defaults("runtime:\n  batch_protobuf: maybe\n").is_err()
        );
    }
}

#[cfg(test)]
mod stored_crds_tests {
    use super::StoredCrds;
    use crate::EngenhoConfig;
    use shikumi::TieredConfig;

    #[test]
    fn a_config_that_does_not_name_it_is_beforebind() {
        let cfg = EngenhoConfig::from_yaml_with_defaults("runtime: {}\n").expect("parses");
        assert_eq!(cfg.runtime.stored_crds, StoredCrds::BeforeBind);
        assert_eq!(
            super::RuntimeConfig::prescribed_default().stored_crds,
            StoredCrds::BeforeBind
        );
        assert_eq!(
            super::RuntimeConfig::bare().stored_crds,
            StoredCrds::BeforeBind
        );
    }

    #[test]
    fn each_wire_name_reads_back_as_its_variant() {
        for (wire, want) in [
            ("before_bind", StoredCrds::BeforeBind),
            ("by_controller", StoredCrds::ByController),
        ] {
            let cfg = EngenhoConfig::from_yaml_with_defaults(&format!(
                "runtime:\n  stored_crds: {wire}\n"
            ))
            .unwrap_or_else(|e| panic!("`{wire}` must parse: {e}"));
            assert_eq!(cfg.runtime.stored_crds, want);
        }
        assert!(
            EngenhoConfig::from_yaml_with_defaults("runtime:\n  stored_crds: maybe\n").is_err()
        );
    }
}

#[cfg(test)]
mod native_slices_tests {
    use super::NativeSlices;
    use crate::EngenhoConfig;
    use shikumi::TieredConfig;

    #[test]
    fn a_config_that_does_not_name_it_places_and_ignored_reads_back() {
        let cfg = EngenhoConfig::from_yaml_with_defaults("runtime: {}\n").expect("parses");
        assert_eq!(cfg.runtime.native_slices, NativeSlices::Placed);
        assert_eq!(
            super::RuntimeConfig::prescribed_default().native_slices,
            NativeSlices::Placed
        );
        assert_eq!(
            super::RuntimeConfig::bare().native_slices,
            NativeSlices::Placed
        );
        let off = EngenhoConfig::from_yaml_with_defaults("runtime:\n  native_slices: ignored\n")
            .expect("parses");
        assert_eq!(off.runtime.native_slices, NativeSlices::Ignored);
        assert!(
            EngenhoConfig::from_yaml_with_defaults("runtime:\n  native_slices: maybe\n").is_err()
        );
    }
}

#[cfg(test)]
mod custom_resource_schema_tests {
    use super::CustomResourceSchema;
    use crate::EngenhoConfig;
    use shikumi::TieredConfig;

    #[test]
    fn a_config_that_does_not_name_it_is_structural() {
        let cfg = EngenhoConfig::from_yaml_with_defaults("runtime: {}\n").expect("parses");
        assert_eq!(
            cfg.runtime.custom_resource_schema,
            CustomResourceSchema::Structural
        );
        assert_eq!(
            super::RuntimeConfig::prescribed_default().custom_resource_schema,
            CustomResourceSchema::Structural
        );
        assert_eq!(
            super::RuntimeConfig::bare().custom_resource_schema,
            CustomResourceSchema::Structural
        );
    }

    #[test]
    fn each_wire_name_reads_back_as_its_variant() {
        for (wire, want) in [
            ("structural", CustomResourceSchema::Structural),
            ("types_only", CustomResourceSchema::TypesOnly),
            ("off", CustomResourceSchema::Off),
        ] {
            let cfg = EngenhoConfig::from_yaml_with_defaults(&format!(
                "runtime:\n  custom_resource_schema: {wire}\n"
            ))
            .unwrap_or_else(|e| panic!("`{wire}` must parse: {e}"));
            assert_eq!(cfg.runtime.custom_resource_schema, want);
        }
        assert!(
            EngenhoConfig::from_yaml_with_defaults("runtime:\n  custom_resource_schema: loose\n")
                .is_err()
        );
    }
}

#[cfg(test)]
mod deletion_generation_tests {
    use super::DeletionGeneration;
    use crate::EngenhoConfig;
    use shikumi::TieredConfig;

    #[test]
    fn a_config_that_does_not_name_it_is_bumped() {
        let cfg = EngenhoConfig::from_yaml_with_defaults("runtime: {}\n").expect("parses");
        assert_eq!(cfg.runtime.deletion_generation, DeletionGeneration::Bumped);
        assert_eq!(
            super::RuntimeConfig::prescribed_default().deletion_generation,
            DeletionGeneration::Bumped
        );
        assert_eq!(
            super::RuntimeConfig::bare().deletion_generation,
            DeletionGeneration::Bumped
        );
    }

    #[test]
    fn each_wire_name_reads_back_as_its_variant() {
        for (wire, want) in [
            ("bumped", DeletionGeneration::Bumped),
            ("kept", DeletionGeneration::Kept),
        ] {
            let cfg = EngenhoConfig::from_yaml_with_defaults(&format!(
                "runtime:\n  deletion_generation: {wire}\n"
            ))
            .unwrap_or_else(|e| panic!("`{wire}` must parse: {e}"));
            assert_eq!(cfg.runtime.deletion_generation, want);
        }
        assert!(
            EngenhoConfig::from_yaml_with_defaults("runtime:\n  deletion_generation: maybe\n")
                .is_err()
        );
    }
}

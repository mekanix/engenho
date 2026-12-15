//! Node-declared workloads: the `node-manifests` driver.
//!
//! Every `*.yaml` / `*.yml` file in `runtime.node_manifests_dir` (default
//! `/etc/engenho/manifests.d`) is SERVER-SIDE APPLIED through this node's own
//! apiserver, and every object this driver applied that no file declares any
//! more is DELETED. The node's configuration management (NixOS
//! `environment.etc`, a darwin activation) writes the directory; engenho
//! converges the cluster onto it.
//!
//! ## ★ THROUGH THE APISERVER, NOT AROUND IT
//!
//! Each object goes through the apiserver's own router
//! ([`engenho_apiserver::build`]) — the same authn → authz → admission →
//! defaulting → SSA write pipeline `kubectl apply --server-side` reaches over
//! the wire, driven in-process with `tower::ServiceExt::oneshot`:
//!
//! * `PATCH <item path>?fieldManager=engenho-node-manifests&force=true`,
//!   `Content-Type: application/apply-patch+yaml`;
//! * authenticated as the bootstrap admin: the bearer is read from
//!   `data_dir/pki/admin.token` on every pass, so a rotated token is followed
//!   rather than captured.
//!
//! A write straight into the store would skip admission and defaulting —
//! the unkept-promise class the repo CLAUDE.md measures (a `Secret` with no
//! `type`, a Service with no `ClusterIP`).
//!
//! ## What an applied object carries
//!
//! * label `engenho.pleme.io/declared-by: node-manifests` — what prune
//!   selects on. An object without it is never pruned by this driver;
//! * annotation `engenho.pleme.io/declared-in: <file name>` — which file
//!   declared it, so a file that cannot be read HOLDS its objects (below).
//!
//! ## Prune semantics
//!
//! After the applies, every served kind is listed with the label selector
//! above. A labelled object is deleted when no file declares it
//! (`(group, kind, namespace, name)` — version-insensitive), EXCEPT:
//!
//! * its `declared-in` file exists but failed to read or parse this pass —
//!   a typo in one file must not delete that file's workloads. It is held
//!   until the file parses again;
//! * the directory itself could not be listed (anything but "not found") —
//!   no apply and no prune at all that pass;
//! * the kind's list failed — nothing of that kind is deleted.
//!
//! A directory that does not exist declares nothing, like an empty one:
//! removing it prunes everything it once declared.
//!
//! ## When it runs
//!
//! No store event wakes it ([`Reads::nothing`](engenho_controllers::Reads)):
//! the directory is a filesystem input, polled by the driver's fallback tick
//! ([`POLL_INTERVAL`]). A pass is skipped when the directory's fingerprint
//! (BLAKE3 over every file name and byte) is unchanged, the last pass was
//! clean, and it ran less than [`RESYNC_INTERVAL`] ago — so an object deleted
//! by hand comes back within the resync window, and an apply that failed is
//! retried on the next tick. The memory is only that skip cache: a panic that
//! loses it costs one full pass, which is why the driver is Stateless.
//!
//! ## Tier-honest
//!
//! * Typed per-file failure ([`NodeManifestError`]); one bad file never stops
//!   the others — a test.
//! * Object ordering within a pass: `Namespace`s first, then
//!   `CustomResourceDefinition`s, then declaration order. A custom resource
//!   whose CRD is applied in the same pass is served only once the CRD
//!   controller registers it; until then its apply fails with
//!   [`NodeManifestError::UnservedKind`] and is retried next tick.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use engenho_apiserver::RouterState;
use engenho_controllers::{
    Controller, ControllerError, DeclaresReads, Effect, Reads, ReconcileOutcome, ReconcileReport,
};
use engenho_gitops::Reconciler;
use serde_json::Value;
use tracing::{debug, info, warn};

use crate::apply_router::{Applier, Ownership, Query, message_of, split_api_version, stamp_owner};

/// The field manager every apply names.
pub(crate) const FIELD_MANAGER: &str = Reconciler::Nix.field_manager();
/// The label every applied object carries, and the one prune selects on.
pub(crate) const DECLARED_BY_LABEL: &str = engenho_gitops::owner::OWNER_LABEL;
/// [`DECLARED_BY_LABEL`]'s value.
pub(crate) const DECLARED_BY_VALUE: &str = Reconciler::Nix.label_value();
/// The annotation naming the file that declared an object.
pub(crate) const DECLARED_IN_ANNOTATION: &str = "engenho.pleme.io/declared-in";

/// How often the directory is looked at: the driver's fallback tick.
pub(crate) const POLL_INTERVAL: Duration = Duration::from_secs(10);
/// How long an unchanged, cleanly applied directory goes without being
/// re-applied and re-pruned.
pub(crate) const RESYNC_INTERVAL: Duration = Duration::from_secs(300);

/// What one pass could not do, per file or per object. Rendered once, here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeManifestError {
    /// The directory exists and could not be listed.
    ReadDir { dir: PathBuf, detail: String },
    /// A manifest file could not be read.
    ReadFile { file: String, detail: String },
    /// A document in a file is not YAML.
    Parse {
        file: String,
        document: usize,
        detail: String,
    },
    /// A document is not an object with `apiVersion`, `kind` and
    /// `metadata.name` strings.
    Shape {
        file: String,
        document: usize,
        missing: &'static str,
    },
    /// Two documents declare the same object; the first wins.
    Duplicate {
        key: Box<ObjectKey>,
        file: String,
        first: String,
    },
    /// No handler serves the declared `apiVersion` + `kind`.
    UnservedKind {
        file: String,
        api_version: String,
        kind: String,
    },
    /// The admin bearer could not be read.
    Token { path: PathBuf, detail: String },
    /// The apiserver answered an apply with an error.
    Apply {
        key: Box<ObjectKey>,
        status: u16,
        message: String,
    },
    /// The apiserver answered a prune delete with an error.
    Delete {
        key: Box<ObjectKey>,
        status: u16,
        message: String,
    },
    Owned {
        key: Box<ObjectKey>,
        file: String,
        by: Reconciler,
    },
}

impl fmt::Display for NodeManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadDir { dir, detail } => write!(
                f,
                "cannot list node manifests directory {}: {detail} (nothing applied or pruned)",
                dir.display()
            ),
            Self::ReadFile { file, detail } => {
                write!(f, "cannot read node manifest {file}: {detail}")
            }
            Self::Parse {
                file,
                document,
                detail,
            } => write!(
                f,
                "node manifest {file} document {document} is not YAML: {detail} \
                 (the file's objects are held, not pruned)"
            ),
            Self::Shape {
                file,
                document,
                missing,
            } => write!(
                f,
                "node manifest {file} document {document} has no string {missing} \
                 (the file's objects are held, not pruned)"
            ),
            Self::Duplicate { key, file, first } => {
                write!(f, "{file} declares {key} again; {first} declared it first")
            }
            Self::UnservedKind {
                file,
                api_version,
                kind,
            } => write!(
                f,
                "{file} declares {api_version} {kind}, which this apiserver does not \
                 serve (yet — retried next tick)"
            ),
            Self::Token { path, detail } => write!(
                f,
                "cannot read the admin bearer at {}: {detail}",
                path.display()
            ),
            Self::Apply {
                key,
                status,
                message,
            } => write!(f, "apply of {key} answered {status}: {message}"),
            Self::Delete {
                key,
                status,
                message,
            } => write!(f, "prune of {key} answered {status}: {message}"),
            Self::Owned { key, file, by } => write!(
                f,
                "{file} declares {key}, which the {by} reconciler applied first and owns; \
                 left to it (an OwnershipConflict event is on the object)"
            ),
        }
    }
}

impl std::error::Error for NodeManifestError {}

/// Which object a declaration names, for prune: version-insensitive, since
/// one object is served under every version of its kind.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectKey {
    pub group: String,
    pub kind: String,
    pub namespace: Option<String>,
    pub name: String,
}

impl fmt::Display for ObjectKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let group = if self.group.is_empty() {
            "core"
        } else {
            &self.group
        };
        match &self.namespace {
            Some(ns) => write!(f, "{group}/{} {ns}/{}", self.kind, self.name),
            None => write!(f, "{group}/{} {}", self.kind, self.name),
        }
    }
}

/// One declared document, parsed.
#[derive(Debug, Clone, PartialEq)]
pub struct RawObject {
    pub api_version: String,
    pub kind: String,
    pub namespace: Option<String>,
    pub name: String,
    pub body: Value,
}

/// Split one file into its objects. Empty documents (a trailing `---`, a
/// comment-only document) declare nothing and are skipped.
///
/// # Errors
///
/// The first document that is not YAML or not an object shape.
pub fn parse_file(file: &str, text: &str) -> Result<Vec<RawObject>, NodeManifestError> {
    let mut objects = Vec::new();
    for (document, de) in serde_norway::Deserializer::from_str(text).enumerate() {
        let parse = |detail: String| NodeManifestError::Parse {
            file: file.to_owned(),
            document,
            detail,
        };
        let yaml = <serde_norway::Value as serde::Deserialize>::deserialize(de)
            .map_err(|e| parse(e.to_string()))?;
        if yaml.is_null() {
            continue;
        }
        let body: Value = serde_json::to_value(yaml).map_err(|e| parse(e.to_string()))?;
        let shape = |missing| NodeManifestError::Shape {
            file: file.to_owned(),
            document,
            missing,
        };
        let text_at = |path: &[&str]| {
            path.iter()
                .try_fold(&body, |v, k| v.get(k))
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        let api_version = text_at(&["apiVersion"]).ok_or_else(|| shape("apiVersion"))?;
        let kind = text_at(&["kind"]).ok_or_else(|| shape("kind"))?;
        let name = text_at(&["metadata", "name"]).ok_or_else(|| shape("metadata.name"))?;
        let namespace = text_at(&["metadata", "namespace"]).filter(|ns| !ns.is_empty());
        objects.push(RawObject {
            api_version,
            kind,
            namespace,
            name,
            body,
        });
    }
    Ok(objects)
}

/// One file's result.
#[derive(Debug, Clone, PartialEq)]
pub struct FileScan {
    pub name: String,
    pub outcome: Result<Vec<RawObject>, NodeManifestError>,
}

/// What the directory declares, and its fingerprint.
#[derive(Debug, Clone, PartialEq)]
pub struct Scan {
    pub fingerprint: blake3::Hash,
    pub files: Vec<FileScan>,
}

/// Whether `path` names a manifest by its extension.
fn is_manifest(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("yaml" | "yml")
    )
}

/// Read every manifest in `dir`, sorted by file name. A directory that does
/// not exist is an empty scan.
///
/// # Errors
///
/// [`NodeManifestError::ReadDir`] when the directory exists and cannot be
/// listed. A file that cannot be read is that file's outcome, not an error.
pub fn scan_dir(dir: &Path) -> Result<Scan, NodeManifestError> {
    let read_dir = |detail: String| NodeManifestError::ReadDir {
        dir: dir.to_owned(),
        detail,
    };
    let mut paths: Vec<PathBuf> = match std::fs::read_dir(dir) {
        Ok(entries) => entries
            .map(|e| e.map(|e| e.path()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| read_dir(e.to_string()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(read_dir(e.to_string())),
    };
    // `is_file` follows symlinks: NixOS `environment.etc` installs links
    // into the store.
    paths.retain(|p| is_manifest(p) && p.is_file());
    paths.sort();
    let mut hasher = blake3::Hasher::new();
    let mut files = Vec::with_capacity(paths.len());
    for path in paths {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        hasher.update(name.as_bytes());
        hasher.update(&[0]);
        let outcome = match std::fs::read(&path) {
            Ok(bytes) => {
                hasher.update(&(bytes.len() as u64).to_le_bytes());
                hasher.update(&bytes);
                String::from_utf8(bytes)
                    .map_err(|e| NodeManifestError::ReadFile {
                        file: name.clone(),
                        detail: e.to_string(),
                    })
                    .and_then(|text| parse_file(&name, &text))
            }
            Err(e) => {
                hasher.update(b"unreadable");
                Err(NodeManifestError::ReadFile {
                    file: name.clone(),
                    detail: e.to_string(),
                })
            }
        };
        files.push(FileScan { name, outcome });
    }
    Ok(Scan {
        fingerprint: hasher.finalize(),
        files,
    })
}

/// What one pass did.
#[derive(Debug, Default)]
pub(crate) struct PassReport {
    pub(crate) applied: Vec<ObjectKey>,
    pub(crate) pruned: Vec<ObjectKey>,
    pub(crate) held: Vec<ObjectKey>,
    pub(crate) errors: Vec<NodeManifestError>,
}

impl PassReport {
    fn clean(&self) -> bool {
        self.errors.is_empty()
    }
}

/// The skip cache: see the module docs.
struct Memory {
    fingerprint: blake3::Hash,
    clean: bool,
    at: Instant,
}

/// The `node-manifests` controller.
pub struct NodeManifestsController {
    dir: PathBuf,
    applier: Applier,
    withdrawn: bool,
    memory: Mutex<Option<Memory>>,
}

impl NodeManifestsController {
    /// Apply `dir` through `state`'s router, as the admin whose bearer is at
    /// `data_dir`'s `pki/admin.token`.
    #[must_use]
    pub fn new(dir: PathBuf, data_dir: &Path, state: RouterState) -> Self {
        Self {
            dir,
            applier: Applier::new(data_dir, state),
            withdrawn: false,
            memory: Mutex::new(None),
        }
    }

    #[must_use]
    pub(crate) fn withdrawn(mut self) -> Self {
        self.withdrawn = true;
        self
    }

    pub(crate) fn scan(&self) -> Result<Scan, NodeManifestError> {
        if self.withdrawn {
            Ok(Scan {
                fingerprint: blake3::hash(b"withdrawn"),
                files: Vec::new(),
            })
        } else {
            scan_dir(&self.dir)
        }
    }

    /// One full pass over `scan`: apply, then prune.
    pub(crate) async fn pass(&self, scan: &Scan) -> PassReport {
        let mut report = PassReport::default();
        let token = match self.applier.token() {
            Ok(token) => token,
            Err(e) => {
                report.errors.push(NodeManifestError::Token {
                    path: self.applier.token_path().to_owned(),
                    detail: e.to_string(),
                });
                return report;
            }
        };

        // Collect every declaration, in apply order; files that failed hold.
        let mut declared: BTreeMap<ObjectKey, String> = BTreeMap::new();
        let mut failed_files: BTreeSet<&str> = BTreeSet::new();
        let mut to_apply: Vec<(&str, &RawObject, ObjectKey)> = Vec::new();
        for file in &scan.files {
            match &file.outcome {
                Ok(objects) => {
                    for object in objects {
                        let (group, _) = split_api_version(&object.api_version);
                        let key = ObjectKey {
                            group: group.to_owned(),
                            kind: object.kind.clone(),
                            namespace: object.namespace.clone(),
                            name: object.name.clone(),
                        };
                        to_apply.push((&file.name, object, key));
                    }
                }
                Err(e) => {
                    failed_files.insert(&file.name);
                    report.errors.push(e.clone());
                }
            }
        }
        to_apply.sort_by_key(|(_, object, _)| match object.kind.as_str() {
            "Namespace" => 0u8,
            "CustomResourceDefinition" => 1,
            _ => 2,
        });

        for (file, object, mut key) in to_apply {
            let Some(handler) = self.applier.handler(&object.api_version, &object.kind) else {
                report.errors.push(NodeManifestError::UnservedKind {
                    file: file.to_owned(),
                    api_version: object.api_version.clone(),
                    kind: object.kind.clone(),
                });
                // Held: an unserved kind is not a withdrawn declaration.
                declared.entry(key).or_insert_with(|| file.to_owned());
                continue;
            };
            // kubectl's defaulting: a namespaced object with no namespace is
            // in `default`; a cluster-scoped one has none.
            key.namespace = if handler.namespaced() {
                Some(key.namespace.unwrap_or_else(|| "default".to_owned()))
            } else {
                None
            };
            if let Some(first) = declared.get(&key) {
                report.errors.push(NodeManifestError::Duplicate {
                    key: Box::new(key),
                    file: file.to_owned(),
                    first: first.clone(),
                });
                continue;
            }
            declared.insert(key.clone(), file.to_owned());
            match self
                .applier
                .ownership(
                    &token,
                    Reconciler::Nix,
                    handler.as_ref(),
                    key.namespace.as_deref(),
                    &key.name,
                )
                .await
            {
                Ok(Ownership::Take(_)) => {}
                Ok(Ownership::Refuse { by, object }) => {
                    let error = NodeManifestError::Owned {
                        key: Box::new(key),
                        file: file.to_owned(),
                        by,
                    };
                    self.applier
                        .event(
                            &token,
                            &object,
                            true,
                            engenho_gitops::Reason::OwnershipConflict.as_str(),
                            &error.to_string(),
                            "node-manifests",
                            &crate::apply_router::now(),
                        )
                        .await;
                    report.errors.push(error);
                    continue;
                }
                Err((status, message)) => {
                    report.errors.push(NodeManifestError::Apply {
                        key: Box::new(key),
                        status: status.as_u16(),
                        message,
                    });
                    continue;
                }
            }
            let body = stamped(&object.body, key.namespace.as_deref(), file);
            let (status, answer) = self
                .applier
                .apply(
                    &token,
                    Reconciler::Nix,
                    handler.as_ref(),
                    key.namespace.as_deref(),
                    &key.name,
                    &body,
                )
                .await;
            if status.is_success() {
                report.applied.push(key);
            } else {
                report.errors.push(NodeManifestError::Apply {
                    key: Box::new(key),
                    status: status.as_u16(),
                    message: message_of(&answer),
                });
            }
        }

        self.prune(&token, &declared, &failed_files, &mut report)
            .await;
        report
    }

    /// Delete every labelled object no file declares, except those held.
    async fn prune(
        &self,
        token: &str,
        declared: &BTreeMap<ObjectKey, String>,
        failed_files: &BTreeSet<&str>,
        report: &mut PassReport,
    ) {
        let mut seen: BTreeSet<ObjectKey> = BTreeSet::new();
        // A read-only kind (`metrics.k8s.io`) holds nothing a file can
        // declare and serves no delete, so it has nothing to prune. Listing
        // it is not free either: the first NodeMetrics read samples the
        // node's CPU over a one-second window, which made every pass a
        // second longer on Linux.
        for handler in self.applier.writable_handlers() {
            let items = match self
                .applier
                .list(token, handler.as_ref(), Query::Owned(Reconciler::Nix))
                .await
            {
                Ok(items) => items,
                Err(status) => {
                    // A kind that cannot be listed (create-only, a virtual kind)
                    // has nothing to prune; nothing of it is deleted.
                    debug!(kind = handler.kind(), %status, "node-manifests: kind not listable");
                    continue;
                }
            };
            for item in &items {
                let meta = item.get("metadata");
                let text = |k: &str| meta.and_then(|m| m.get(k)).and_then(Value::as_str);
                let labelled = meta
                    .and_then(|m| m.get("labels"))
                    .and_then(|l| l.get(DECLARED_BY_LABEL))
                    .and_then(Value::as_str)
                    == Some(DECLARED_BY_VALUE);
                let Some(name) = text("name").filter(|_| labelled) else {
                    continue;
                };
                let key = ObjectKey {
                    group: handler.group().to_owned(),
                    kind: handler.kind().to_owned(),
                    namespace: text("namespace").map(str::to_owned),
                    name: name.to_owned(),
                };
                if declared.contains_key(&key) || !seen.insert(key.clone()) {
                    continue;
                }
                let source = meta
                    .and_then(|m| m.get("annotations"))
                    .and_then(|a| a.get(DECLARED_IN_ANNOTATION))
                    .and_then(Value::as_str);
                if source.is_some_and(|file| failed_files.contains(file)) {
                    report.held.push(key);
                    continue;
                }
                let (status, answer) = self
                    .applier
                    .delete(token, handler.as_ref(), key.namespace.as_deref(), &key.name)
                    .await;
                if status.is_success() || status == StatusCode::NOT_FOUND {
                    report.pruned.push(key);
                } else {
                    report.errors.push(NodeManifestError::Delete {
                        key: Box::new(key),
                        status: status.as_u16(),
                        message: message_of(&answer),
                    });
                }
            }
        }
    }
}

/// `body` with the driver's label and annotation, and the namespace the
/// apply lands in (none for a cluster-scoped kind).
fn stamped(body: &Value, namespace: Option<&str>, file: &str) -> Value {
    let mut body = body.clone();
    if let Some(meta) = body.get_mut("metadata").and_then(Value::as_object_mut) {
        match namespace {
            Some(ns) => {
                meta.insert("namespace".to_owned(), Value::String(ns.to_owned()));
            }
            None => {
                meta.remove("namespace");
            }
        }
    }
    stamp_owner(
        &mut body,
        Reconciler::Nix,
        &[("annotations", DECLARED_IN_ANNOTATION, file)],
    );
    body
}

/// It reads nothing from the store: its input is the directory, and what it
/// lists for prune it lists through the apiserver. No store event wakes it.
impl DeclaresReads for NodeManifestsController {
    fn reads(&self) -> Reads {
        Reads::nothing()
    }
}

#[async_trait::async_trait]
impl Controller for NodeManifestsController {
    fn name(&self) -> &'static str {
        "node-manifests"
    }

    async fn tick(&self) -> Result<ReconcileOutcome, ControllerError> {
        let mut report = ReconcileReport::default();
        let scan = match self.scan() {
            Ok(scan) => scan,
            Err(e) => {
                warn!(error = %e, "node-manifests");
                return Ok(ReconcileOutcome::from(report));
            }
        };
        let unchanged = {
            let memory = self
                .memory
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            memory.as_ref().is_some_and(|m| {
                m.fingerprint == scan.fingerprint && m.clean && m.at.elapsed() < RESYNC_INTERVAL
            })
        };
        if unchanged {
            return Ok(ReconcileOutcome::from(report));
        }
        let pass = self.pass(&scan).await;
        for error in &pass.errors {
            warn!(error = %error, "node-manifests");
        }
        if !pass.pruned.is_empty() || !pass.held.is_empty() {
            info!(
                pruned = ?pass.pruned.iter().map(ToString::to_string).collect::<Vec<_>>(),
                held = ?pass.held.iter().map(ToString::to_string).collect::<Vec<_>>(),
                "node-manifests prune"
            );
        }
        report.objects_examined =
            pass.applied.len() + pass.pruned.len() + pass.held.len() + pass.errors.len();
        // Every count goes through an [`Effect`] (T1.8). The answer read is
        // the apiserver's status: a 2xx apply or delete landed. It does NOT
        // say whether the object's content moved, so an apply that wrote the
        // same bytes still counts as a change — which is bounded rather than
        // churning, because a pass only runs when the directory's
        // fingerprint moved or the resync window elapsed.
        for _ in pass.applied.iter().chain(&pass.pruned) {
            report.record(Effect::answered(true));
        }
        // A held object is a SKIP with no write behind it at all: nothing was
        // sent, because its file did not parse. `Effect::Rejected` names a
        // refusal by the STORE ([`Refusal`] has an arm per store answer), so
        // there is no effect to record here and the count is written
        // directly — the one field the T1.8 gate covers is `objects_changed`,
        // which is recorded above.
        report.objects_skipped = pass.held.len();
        *self
            .memory
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Memory {
            fingerprint: scan.fingerprint,
            clean: pass.clean(),
            at: Instant::now(),
        });
        Ok(ReconcileOutcome::from(report))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use axum::http::Method;
    use engenho_apiserver::PkiFile;
    use engenho_store::StoreMesh;

    use crate::apply_router::Payload;

    const TOKEN: &str = "node-manifests-test-admin-token";

    #[test]
    fn a_multi_document_file_splits_and_skips_empty_documents() {
        let text = "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\n---\n# only a comment\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: b\n  namespace: web\n---\n";
        let objects = parse_file("f.yaml", text).unwrap();
        assert_eq!(objects.len(), 2);
        assert_eq!(
            (objects[0].kind.as_str(), objects[0].namespace.as_deref()),
            ("ConfigMap", None)
        );
        assert_eq!(objects[1].api_version, "apps/v1");
        assert_eq!(objects[1].namespace.as_deref(), Some("web"));
    }

    #[test]
    fn a_document_without_a_name_is_a_typed_shape_error() {
        let err =
            parse_file("f.yaml", "apiVersion: v1\nkind: ConfigMap\nmetadata: {}\n").unwrap_err();
        assert_eq!(
            err,
            NodeManifestError::Shape {
                file: "f.yaml".into(),
                document: 0,
                missing: "metadata.name",
            }
        );
        assert!(err.to_string().contains("held, not pruned"));
    }

    #[test]
    fn bad_yaml_is_a_parse_error_naming_the_document() {
        let err = parse_file("f.yaml", "apiVersion: v1\n---\nkind: [unclosed\n").unwrap_err();
        assert!(matches!(err, NodeManifestError::Shape { document: 0, .. }));
        let err = parse_file("f.yaml", "kind: [unclosed\n").unwrap_err();
        assert!(matches!(err, NodeManifestError::Parse { document: 0, .. }));
    }

    #[test]
    fn one_bad_file_does_not_stop_the_others() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.yaml"), "kind: [broken\n").unwrap();
        std::fs::write(
            dir.path().join("b.yml"),
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: b\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("c.txt"), "not a manifest").unwrap();
        let scan = scan_dir(dir.path()).unwrap();
        let names: Vec<_> = scan.files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["a.yaml", "b.yml"]);
        assert!(scan.files[0].outcome.is_err());
        assert_eq!(scan.files[1].outcome.as_ref().unwrap().len(), 1);
    }

    #[test]
    fn the_fingerprint_moves_with_content_and_names_only() {
        let dir = tempfile::tempdir().unwrap();
        let empty = scan_dir(dir.path()).unwrap().fingerprint;
        let absent = scan_dir(&dir.path().join("absent")).unwrap();
        assert!(absent.files.is_empty());
        assert_eq!(
            absent.fingerprint, empty,
            "absent declares what empty declares"
        );
        std::fs::write(dir.path().join("a.yaml"), "x: 1\n").unwrap();
        let one = scan_dir(dir.path()).unwrap().fingerprint;
        assert_eq!(one, scan_dir(dir.path()).unwrap().fingerprint, "stable");
        std::fs::write(dir.path().join("a.yaml"), "x: 2\n").unwrap();
        let two = scan_dir(dir.path()).unwrap().fingerprint;
        std::fs::rename(dir.path().join("a.yaml"), dir.path().join("b.yaml")).unwrap();
        let renamed = scan_dir(dir.path()).unwrap().fingerprint;
        assert!(empty != one && one != two && two != renamed);
    }

    async fn harness() -> (Arc<StoreMesh>, RouterState, tempfile::TempDir) {
        crate::apply_router::harness::router("node-manifests", TOKEN).await
    }

    fn cm(name: &str, value: &str) -> String {
        [
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ",
            name,
            "\ndata:\n  v: \"",
            value,
            "\"\n",
        ]
        .concat()
    }

    async fn get(c: &NodeManifestsController, name: &str) -> (StatusCode, Value) {
        c.applier
            .send(
                TOKEN,
                Method::GET,
                ["/api/v1/namespaces/default/configmaps/", name].concat(),
                None,
            )
            .await
    }

    /// Apply, change, prune — and a broken file holds its objects.
    #[tokio::test]
    async fn apply_change_prune_and_hold_through_the_apiserver() {
        let (_store, state, data_dir) = harness().await;
        let dir = tempfile::tempdir().unwrap();
        let c = NodeManifestsController::new(dir.path().to_owned(), data_dir.path(), state);

        // 1. Apply: two objects from one multi-document file, one from another.
        std::fs::write(
            dir.path().join("a.yaml"),
            [cm("one", "1"), "---\n".into(), cm("two", "2")].concat(),
        )
        .unwrap();
        std::fs::write(dir.path().join("b.yaml"), cm("three", "3")).unwrap();
        let pass = c.pass(&scan_dir(dir.path()).unwrap()).await;
        assert!(pass.clean(), "{:?}", pass.errors);
        assert_eq!(pass.applied.len(), 3);
        let (status, one) = get(&c, "one").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(one["data"]["v"], "1");
        assert_eq!(
            one["metadata"]["labels"][DECLARED_BY_LABEL],
            DECLARED_BY_VALUE
        );
        assert_eq!(
            one["metadata"]["annotations"][DECLARED_IN_ANNOTATION],
            "a.yaml"
        );
        assert!(
            one["metadata"]["managedFields"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["manager"] == FIELD_MANAGER && m["operation"] == "Apply"),
            "server-side applied under the driver's field manager"
        );

        // 2. Change: one's value moves, two is withdrawn → pruned.
        std::fs::write(dir.path().join("a.yaml"), cm("one", "9")).unwrap();
        let pass = c.pass(&scan_dir(dir.path()).unwrap()).await;
        assert!(pass.clean(), "{:?}", pass.errors);
        assert_eq!(get(&c, "one").await.1["data"]["v"], "9");
        assert_eq!(get(&c, "two").await.0, StatusCode::NOT_FOUND);
        assert_eq!(pass.pruned.len(), 1);

        // 3. Hold: b.yaml breaks — three is held, not pruned; a.yaml still
        //    applies beside it.
        std::fs::write(dir.path().join("b.yaml"), "kind: [broken\n").unwrap();
        let pass = c.pass(&scan_dir(dir.path()).unwrap()).await;
        assert_eq!(pass.errors.len(), 1);
        assert_eq!(pass.held.len(), 1);
        assert_eq!(get(&c, "three").await.0, StatusCode::OK);
        assert_eq!(get(&c, "one").await.0, StatusCode::OK);

        // 4. An object nobody labelled is never touched.
        let foreign = c
            .applier
            .send(
                TOKEN,
                Method::PATCH,
                "/api/v1/namespaces/default/configmaps/foreign?fieldManager=op".into(),
                Some(Payload::Apply(
                    br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"foreign"}}"#
                        .to_vec(),
                )),
            )
            .await;
        assert!(foreign.0.is_success(), "{foreign:?}");

        // 5. The whole directory goes: everything declared is pruned.
        std::fs::remove_file(dir.path().join("a.yaml")).unwrap();
        std::fs::remove_file(dir.path().join("b.yaml")).unwrap();
        let pass = c.pass(&scan_dir(dir.path()).unwrap()).await;
        assert!(pass.clean(), "{:?}", pass.errors);
        assert_eq!(get(&c, "one").await.0, StatusCode::NOT_FOUND);
        assert_eq!(get(&c, "three").await.0, StatusCode::NOT_FOUND);
        assert_eq!(get(&c, "foreign").await.0, StatusCode::OK);
    }

    /// Red run of the credential: without the admin bearer the same pass is
    /// refused by RBAC, never applied — the driver is not a back door.
    #[tokio::test]
    async fn a_wrong_bearer_is_refused_by_authz() {
        let (_store, state, data_dir) = harness().await;
        std::fs::write(PkiFile::AdminToken.path(data_dir.path()), "not-the-token").unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.yaml"), cm("one", "1")).unwrap();
        let c = NodeManifestsController::new(dir.path().to_owned(), data_dir.path(), state);
        let pass = c.pass(&scan_dir(dir.path()).unwrap()).await;
        assert!(pass.applied.is_empty());
        assert!(
            pass.errors
                .iter()
                .any(|e| matches!(e, NodeManifestError::Apply { status, .. } if *status == 401 || *status == 403)),
            "{:?}",
            pass.errors
        );
    }

    #[tokio::test]
    async fn an_unserved_kind_is_typed_and_held() {
        let (_store, state, data_dir) = harness().await;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("a.yaml"),
            "apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: w\n",
        )
        .unwrap();
        let c = NodeManifestsController::new(dir.path().to_owned(), data_dir.path(), state);
        let pass = c.pass(&scan_dir(dir.path()).unwrap()).await;
        assert!(matches!(
            pass.errors.as_slice(),
            [NodeManifestError::UnservedKind { kind, .. }] if kind == "Widget"
        ));
    }
}

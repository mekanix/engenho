use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use base64::Engine;
use engenho_apiserver::{ResourceHandler, RouterState};
use engenho_config::{FluxReconciler, Orphan};
use engenho_controllers::{
    Controller, ControllerError, DeclaresReads, Effect, Reads, ReconcileOutcome, ReconcileReport,
};
use engenho_gitops::conditions;
use engenho_gitops::git::{self, Credentials};
use engenho_gitops::{
    ArtifactStore, FluxKind, ObjectRef, Reason, Reconciler, Support, Verdict, crds, duration,
    inventory, kustomize,
};
use serde_json::{Map, Value, json};
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::apply_router::{Applier, Ownership, Query, message_of, now, stamp_owner};

pub(crate) const POLL_INTERVAL: Duration = Duration::from_secs(5);
const CRD_RESYNC: Duration = Duration::from_secs(300);
pub(crate) const BOOTSTRAP_NAMESPACE: &str = "flux-system";
pub(crate) const BOOTSTRAP_NAME: &str = "flux-system";
const NAME_LABEL: &str = "kustomize.toolkit.fluxcd.io/name";
const NAMESPACE_LABEL: &str = "kustomize.toolkit.fluxcd.io/namespace";
const COMPONENT: &str = "engenho-flux";
const CRD_API_VERSION: &str = "apiextensions.k8s.io/v1";

const REFUSED_KUSTOMIZATION_FIELDS: [&str; 14] = [
    "postBuild",
    "decryption",
    "kubeConfig",
    "serviceAccountName",
    "patches",
    "images",
    "components",
    "namePrefix",
    "nameSuffix",
    "commonMetadata",
    "healthChecks",
    "healthCheckExprs",
    "wait",
    "force",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ApplyFailure {
    Unserved { api_version: String, kind: String },
    Owned { by: Reconciler },
    Answer { status: u16, message: String },
    Shape,
}

impl std::fmt::Display for ApplyFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unserved { api_version, kind } => {
                write!(f, "{api_version} {kind} is not served (yet)")
            }
            Self::Owned { by } => write!(
                f,
                "the {by} reconciler applied it first and owns it; left to it"
            ),
            Self::Answer { status, message } => write!(f, "answered {status}: {message}"),
            Self::Shape => f.write_str("has no apiVersion, kind or metadata.name"),
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct Pass {
    pub(crate) applied: Vec<ObjectRef>,
    pub(crate) pruned: Vec<ObjectRef>,
    pub(crate) conflicts: Vec<ObjectRef>,
    pub(crate) statuses: Vec<(FluxKind, String, String, bool)>,
    pub(crate) errors: Vec<String>,
}

#[derive(Default)]
struct Memory {
    due: BTreeMap<(FluxKind, String, String), Instant>,
    noticed: BTreeSet<(FluxKind, String, String, i64)>,
    crds_at: Option<Instant>,
}

pub(crate) struct FluxController {
    applier: Applier,
    artifacts: ArtifactStore,
    scratch: PathBuf,
    config: FluxReconciler,
    memory: Mutex<Memory>,
    nonce: AtomicU64,
}

fn meta_str<'a>(object: &'a Value, key: &str) -> Option<&'a str> {
    object.get("metadata")?.get(key)?.as_str()
}

fn generation(object: &Value) -> i64 {
    object["metadata"]["generation"].as_i64().unwrap_or(1)
}

fn observed(object: &Value) -> Option<i64> {
    object["status"]["observedGeneration"].as_i64()
}

fn condition_reason<'a>(object: &'a Value, kind: &str) -> Option<&'a str> {
    object["status"]["conditions"]
        .as_array()?
        .iter()
        .find(|c| c["type"] == kind)?["reason"]
        .as_str()
}

fn kind_rank(kind: &str) -> u8 {
    match kind {
        "Namespace" => 0,
        "CustomResourceDefinition" => 1,
        _ => 2,
    }
}

impl FluxController {
    #[must_use]
    pub(crate) fn new(data_dir: &Path, state: RouterState, config: FluxReconciler) -> Self {
        let root = data_dir.join("gitops");
        Self {
            applier: Applier::new(data_dir, state),
            artifacts: ArtifactStore::new(root.join("artifacts")),
            scratch: root.join("scratch"),
            config,
            memory: Mutex::new(Memory::default()),
            nonce: AtomicU64::new(0),
        }
    }

    fn handler_of(&self, kind: FluxKind) -> Option<Arc<dyn ResourceHandler>> {
        self.applier.handler(&kind.api_version(), kind.kind())
    }

    pub(crate) async fn apply_owned(
        &self,
        token: &str,
        object: &Value,
        extra: &[(&str, &str, &str)],
        target_namespace: Option<&str>,
    ) -> Result<ObjectRef, ApplyFailure> {
        let api_version = object["apiVersion"].as_str().ok_or(ApplyFailure::Shape)?;
        let kind = object["kind"].as_str().ok_or(ApplyFailure::Shape)?;
        let name = meta_str(object, "name").ok_or(ApplyFailure::Shape)?;
        let handler =
            self.applier
                .handler(api_version, kind)
                .ok_or_else(|| ApplyFailure::Unserved {
                    api_version: api_version.to_owned(),
                    kind: kind.to_owned(),
                })?;
        let namespace = handler.namespaced().then(|| {
            target_namespace
                .or_else(|| meta_str(object, "namespace"))
                .unwrap_or("default")
                .to_owned()
        });
        let mut body = object.clone();
        if let Some(meta) = body.get_mut("metadata").and_then(Value::as_object_mut) {
            match &namespace {
                Some(ns) => meta.insert("namespace".to_owned(), json!(ns)),
                None => meta.remove("namespace"),
            };
        }
        match self
            .applier
            .ownership(
                token,
                Reconciler::Flux,
                handler.as_ref(),
                namespace.as_deref(),
                name,
            )
            .await
        {
            Ok(Ownership::Take(_)) => {}
            Ok(Ownership::Refuse { by, object: held }) => {
                let failure = ApplyFailure::Owned { by };
                self.applier
                    .event(
                        token,
                        &held,
                        true,
                        Reason::OwnershipConflict.as_str(),
                        &["flux also declares this object: ", &failure.to_string()].concat(),
                        COMPONENT,
                        &now(),
                    )
                    .await;
                return Err(failure);
            }
            Err((status, message)) => {
                return Err(ApplyFailure::Answer {
                    status: status.as_u16(),
                    message,
                });
            }
        }
        stamp_owner(&mut body, Reconciler::Flux, extra);
        let (status, answer) = self
            .applier
            .apply(
                token,
                Reconciler::Flux,
                handler.as_ref(),
                namespace.as_deref(),
                name,
                &body,
            )
            .await;
        if !status.is_success() {
            return Err(ApplyFailure::Answer {
                status: status.as_u16(),
                message: message_of(&answer),
            });
        }
        let (group, version) = crate::apply_router::split_api_version(api_version);
        Ok(ObjectRef {
            group: group.to_owned(),
            kind: kind.to_owned(),
            namespace: namespace.unwrap_or_default(),
            name: name.to_owned(),
            version: version.to_owned(),
        })
    }

    async fn install_crds(&self, token: &str, pass: &mut Pass) -> bool {
        let mut memory = self.memory.lock().await;
        let fresh = memory.crds_at.is_some_and(|at| at.elapsed() < CRD_RESYNC);
        if !fresh {
            let mut clean = true;
            let namespace = json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": BOOTSTRAP_NAMESPACE}});
            for crd in std::iter::once(namespace).chain(crds::documents()) {
                if let Err(e) = self.apply_owned(token, &crd, &[], None).await {
                    clean = false;
                    pass.errors.push(
                        [
                            "flux CRD ",
                            meta_str(&crd, "name").unwrap_or_default(),
                            ": ",
                            &e.to_string(),
                        ]
                        .concat(),
                    );
                }
            }
            if clean {
                memory.crds_at = Some(Instant::now());
            }
        }
        FluxKind::ALL.iter().all(|k| self.handler_of(*k).is_some())
    }

    async fn bootstrap(&self, token: &str, pass: &mut Pass) {
        let b = &self.config.bootstrap;
        if !b.declared() {
            return;
        }
        let interval = [b.interval_seconds().to_string().as_str(), "s"].concat();
        let mut source = json!({
            "apiVersion": FluxKind::GitRepository.api_version(),
            "kind": "GitRepository",
            "metadata": {"name": BOOTSTRAP_NAME, "namespace": BOOTSTRAP_NAMESPACE},
            "spec": {"url": b.url, "ref": {"branch": b.branch()}, "interval": interval},
        });
        if !b.secret_ref.is_empty() {
            source["spec"]["secretRef"] = json!({"name": b.secret_ref});
        }
        let documents = [
            source,
            json!({
                "apiVersion": FluxKind::Kustomization.api_version(),
                "kind": "Kustomization",
                "metadata": {"name": BOOTSTRAP_NAME, "namespace": BOOTSTRAP_NAMESPACE},
                "spec": {
                    "interval": interval,
                    "path": b.path(),
                    "prune": true,
                    "sourceRef": {"kind": "GitRepository", "name": BOOTSTRAP_NAME},
                },
            }),
        ];
        for document in &documents {
            if let Err(e) = self.apply_owned(token, document, &[], None).await {
                pass.errors
                    .push(["flux bootstrap: ", &e.to_string()].concat());
            }
        }
    }

    async fn due(&self, kind: FluxKind, object: &Value) -> bool {
        let key = (
            kind,
            meta_str(object, "namespace").unwrap_or_default().to_owned(),
            meta_str(object, "name").unwrap_or_default().to_owned(),
        );
        let memory = self.memory.lock().await;
        observed(object) != Some(generation(object))
            || conditions::reconcile_requested(object)
            || memory.due.get(&key).is_none_or(|at| Instant::now() >= *at)
    }

    async fn schedule(&self, kind: FluxKind, namespace: &str, name: &str, after: Duration) {
        self.memory.lock().await.due.insert(
            (kind, namespace.to_owned(), name.to_owned()),
            Instant::now() + after,
        );
    }

    async fn write_status(
        &self,
        token: &str,
        kind: FluxKind,
        object: &Value,
        verdict: &Verdict,
        extra: Map<String, Value>,
        pass: &mut Pass,
    ) {
        let Some(handler) = self.handler_of(kind) else {
            return;
        };
        let namespace = meta_str(object, "namespace").unwrap_or_default();
        let name = meta_str(object, "name").unwrap_or_default();
        let at = now();
        let status = conditions::status(
            &object["status"],
            verdict,
            generation(object),
            &at,
            conditions::requested_at(object),
            extra,
        );
        let (code, answer) = self
            .applier
            .patch_status(token, handler.as_ref(), Some(namespace), name, &status)
            .await;
        if code.is_success() {
            pass.statuses.push((
                kind,
                namespace.to_owned(),
                name.to_owned(),
                verdict.is_ready(),
            ));
        } else {
            pass.errors.push(
                [
                    kind.kind(),
                    " ",
                    namespace,
                    "/",
                    name,
                    " status: ",
                    &message_of(&answer),
                ]
                .concat(),
            );
        }
        if let Verdict::Failed { reason, message } | Verdict::Stalled { reason, message } = verdict
        {
            let mut involved = object.clone();
            involved["apiVersion"] = json!(kind.api_version());
            involved["kind"] = json!(kind.kind());
            self.applier
                .event(
                    token,
                    &involved,
                    true,
                    reason.as_str(),
                    message,
                    COMPONENT,
                    &at,
                )
                .await;
        }
    }

    async fn credentials(
        &self,
        token: &str,
        namespace: &str,
        spec: &Value,
    ) -> Result<Option<Credentials>, String> {
        let Some(secret) = spec["secretRef"]["name"].as_str().filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        let handler = self
            .applier
            .handler("v1", "Secret")
            .ok_or_else(|| "Secrets are not served".to_owned())?;
        let object = self
            .applier
            .get(token, handler.as_ref(), Some(namespace), secret)
            .await
            .map_err(|(_, m)| m)?
            .ok_or_else(|| ["secret ", namespace, "/", secret, " not found"].concat())?;
        let field = |key: &str| -> Result<String, String> {
            let encoded = object["data"][key]
                .as_str()
                .ok_or_else(|| ["secret ", secret, " has no ", key].concat())?;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_err(|e| e.to_string())?;
            String::from_utf8(bytes).map_err(|e| e.to_string())
        };
        let (username, password) = (field("username")?, field("password")?);
        Ok(Some(Credentials { username, password }))
    }

    async fn sources(&self, token: &str, pass: &mut Pass) -> BTreeSet<String> {
        let mut live_digests = BTreeSet::new();
        let Some(handler) = self.handler_of(FluxKind::GitRepository) else {
            return live_digests;
        };
        let Ok(items) = self
            .applier
            .list(token, handler.as_ref(), Query::Bare)
            .await
        else {
            return live_digests;
        };
        for item in &items {
            if let Some(d) = item["status"]["artifact"]["digest"].as_str() {
                live_digests.insert(d.to_owned());
            }
            if item["spec"]["suspend"] == json!(true)
                || !self.due(FluxKind::GitRepository, item).await
            {
                continue;
            }
            let namespace = meta_str(item, "namespace").unwrap_or_default().to_owned();
            let name = meta_str(item, "name").unwrap_or_default().to_owned();
            let (verdict, extra, retry) = self.source(token, item, &namespace, &name).await;
            if let Some(d) = extra.get("artifact").and_then(|a| a["digest"].as_str()) {
                live_digests.insert(d.to_owned());
            }
            self.schedule(FluxKind::GitRepository, &namespace, &name, retry)
                .await;
            self.write_status(token, FluxKind::GitRepository, item, &verdict, extra, pass)
                .await;
        }
        live_digests
    }

    async fn source(
        &self,
        token: &str,
        item: &Value,
        namespace: &str,
        name: &str,
    ) -> (Verdict, Map<String, Value>, Duration) {
        let mut extra = Map::new();
        if let Some(prior) = item["status"].get("artifact") {
            extra.insert("artifact".to_owned(), prior.clone());
        }
        let stalled = |reason, message: String| Verdict::Stalled { reason, message };
        let interval = match duration::parse(item["spec"]["interval"].as_str().unwrap_or_default())
        {
            Ok(d) => d,
            Err(e) => {
                return (
                    stalled(Reason::InvalidSpec, e.to_string()),
                    extra,
                    CRD_RESYNC,
                );
            }
        };
        let spec = match git::spec_of(&item["spec"]) {
            Ok(spec) => spec,
            Err(refusal) => return (stalled(refusal.reason, refusal.message), extra, interval),
        };
        let credentials = match self.credentials(token, namespace, &item["spec"]).await {
            Ok(c) => c,
            Err(message) => {
                return (
                    Verdict::Failed {
                        reason: Reason::AuthenticationFailed,
                        message,
                    },
                    extra,
                    interval,
                );
            }
        };
        let scratch = self.scratch.join(
            [
                namespace,
                "-",
                name,
                "-",
                &self.nonce.fetch_add(1, Ordering::Relaxed).to_string(),
            ]
            .concat(),
        );
        let artifacts = self.artifacts.clone();
        let fetched = tokio::task::spawn_blocking(move || {
            let _ = std::fs::remove_dir_all(&scratch);
            let result = git::fetch(&spec, credentials, &scratch).and_then(|(repo, commit)| {
                let files = git::tree_files(&repo, commit)?;
                Ok((git::revision(&spec.branch, &commit), files))
            });
            let _ = std::fs::remove_dir_all(&scratch);
            result
                .map_err(|e| (e.reason(), e.to_string()))
                .and_then(|(revision, files)| {
                    artifacts
                        .store(&revision, &files)
                        .map_err(|e| (Reason::StorageOperationFailed, e.to_string()))
                })
        })
        .await;
        match fetched {
            Ok(Ok(artifact)) => {
                extra.insert(
                    "artifact".to_owned(),
                    artifact.to_status("gitrepository", namespace, name, &now()),
                );
                (
                    Verdict::Ready {
                        reason: Reason::Succeeded,
                        message: ["stored artifact for revision '", &artifact.revision, "'"]
                            .concat(),
                    },
                    extra,
                    interval,
                )
            }
            Ok(Err((reason, message))) => (Verdict::Failed { reason, message }, extra, interval),
            Err(join) => (
                Verdict::Failed {
                    reason: Reason::GitOperationFailed,
                    message: join.to_string(),
                },
                extra,
                interval,
            ),
        }
    }

    async fn kustomizations(&self, token: &str, pass: &mut Pass) {
        let Some(handler) = self.handler_of(FluxKind::Kustomization) else {
            return;
        };
        let Ok(items) = self
            .applier
            .list(token, handler.as_ref(), Query::Bare)
            .await
        else {
            return;
        };
        for item in &items {
            if item["spec"]["suspend"] == json!(true)
                || !self.due(FluxKind::Kustomization, item).await
            {
                continue;
            }
            let namespace = meta_str(item, "namespace").unwrap_or_default().to_owned();
            let name = meta_str(item, "name").unwrap_or_default().to_owned();
            let (verdict, extra, retry) = self
                .kustomization(token, item, &namespace, &name, pass)
                .await;
            self.schedule(FluxKind::Kustomization, &namespace, &name, retry)
                .await;
            self.write_status(token, FluxKind::Kustomization, item, &verdict, extra, pass)
                .await;
        }
    }

    async fn ready_dependency(
        &self,
        token: &str,
        kind: FluxKind,
        namespace: &str,
        name: &str,
    ) -> Result<Value, String> {
        let handler = self
            .handler_of(kind)
            .ok_or_else(|| [kind.kind(), " is not served"].concat())?;
        let object = self
            .applier
            .get(token, handler.as_ref(), Some(namespace), name)
            .await
            .map_err(|(_, m)| m)?
            .ok_or_else(|| [kind.kind(), " ", namespace, "/", name, " not found"].concat())?;
        if conditions::ready_status(&object) == Some(true)
            && observed(&object) == Some(generation(&object))
        {
            Ok(object)
        } else {
            Err([kind.kind(), " ", namespace, "/", name, " is not ready"].concat())
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "one Flux Kustomization reconcile, step by step"
    )]
    async fn kustomization(
        &self,
        token: &str,
        item: &Value,
        namespace: &str,
        name: &str,
        pass: &mut Pass,
    ) -> (Verdict, Map<String, Value>, Duration) {
        let spec = &item["spec"];
        let prior = &item["status"];
        let mut extra = Map::new();
        for key in ["inventory", "lastAppliedRevision", "lastAttemptedRevision"] {
            if let Some(v) = prior.get(key) {
                extra.insert(key.to_owned(), v.clone());
            }
        }
        let stalled = |reason, message: String| Verdict::Stalled { reason, message };
        let interval = match duration::parse(spec["interval"].as_str().unwrap_or_default()) {
            Ok(d) => d,
            Err(e) => {
                return (
                    stalled(Reason::InvalidSpec, e.to_string()),
                    extra,
                    CRD_RESYNC,
                );
            }
        };
        if let Some(field) = REFUSED_KUSTOMIZATION_FIELDS.iter().find(|f| {
            spec.get(**f).is_some_and(|v| {
                !(v.is_null() || *v == json!(false) || *v == json!([]) || *v == json!(""))
            })
        }) {
            return (
                stalled(
                    Reason::UnsupportedKustomize,
                    ["spec.", field, " is not reconciled by engenho yet"].concat(),
                ),
                extra,
                interval,
            );
        }
        let source_kind = spec["sourceRef"]["kind"].as_str().unwrap_or_default();
        if source_kind != "GitRepository" {
            return (
                stalled(
                    Reason::NotImplemented,
                    [
                        "spec.sourceRef.kind ",
                        source_kind,
                        " is not reconciled by engenho yet",
                    ]
                    .concat(),
                ),
                extra,
                interval,
            );
        }
        let not_ready = |message: String| Verdict::Failed {
            reason: Reason::DependencyNotReady,
            message,
        };
        for dependency in spec["dependsOn"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            let dep_name = dependency["name"].as_str().unwrap_or_default();
            let dep_ns = dependency["namespace"].as_str().unwrap_or(namespace);
            if let Err(message) = self
                .ready_dependency(token, FluxKind::Kustomization, dep_ns, dep_name)
                .await
            {
                return (not_ready(message), extra, POLL_INTERVAL * 2);
            }
        }
        let source_name = spec["sourceRef"]["name"].as_str().unwrap_or_default();
        let source_ns = spec["sourceRef"]["namespace"].as_str().unwrap_or(namespace);
        let source = match self
            .ready_dependency(token, FluxKind::GitRepository, source_ns, source_name)
            .await
        {
            Ok(source) => source,
            Err(message) => return (not_ready(message), extra, POLL_INTERVAL * 2),
        };
        let artifact = &source["status"]["artifact"];
        let revision = artifact["revision"].as_str().unwrap_or_default().to_owned();
        let digest = artifact["digest"].as_str().unwrap_or_default();
        let Some(stored) = self.artifacts.existing(digest, &revision) else {
            self.schedule(
                FluxKind::GitRepository,
                source_ns,
                source_name,
                Duration::ZERO,
            )
            .await;
            return (
                not_ready(
                    [
                        "the artifact ",
                        digest,
                        " of the source is not on this node",
                    ]
                    .concat(),
                ),
                extra,
                POLL_INTERVAL * 2,
            );
        };
        extra.insert("lastAttemptedRevision".to_owned(), json!(revision));
        let path = spec["path"]
            .as_str()
            .filter(|p| !p.is_empty())
            .unwrap_or("./")
            .to_owned();
        let root = stored.path.clone();
        let built = tokio::task::spawn_blocking(move || kustomize::build(&root, &path)).await;
        let mut objects = match built {
            Ok(Ok(objects)) => objects,
            Ok(Err(e)) => {
                let verdict = if e.reason() == Reason::UnsupportedKustomize {
                    stalled(e.reason(), e.to_string())
                } else {
                    Verdict::Failed {
                        reason: e.reason(),
                        message: e.to_string(),
                    }
                };
                return (verdict, extra, interval);
            }
            Err(join) => {
                return (
                    Verdict::Failed {
                        reason: Reason::BuildFailed,
                        message: join.to_string(),
                    },
                    extra,
                    interval,
                );
            }
        };
        objects.sort_by_key(|o| kind_rank(o["kind"].as_str().unwrap_or_default()));
        let target = spec["targetNamespace"].as_str().filter(|t| !t.is_empty());
        let labels = [
            ("labels", NAME_LABEL, name),
            ("labels", NAMESPACE_LABEL, namespace),
        ];
        let mut applied = Vec::new();
        let mut conflicts = Vec::new();
        let mut failures = Vec::new();
        for object in &objects {
            match self.apply_owned(token, object, &labels, target).await {
                Ok(r) => applied.push(r),
                Err(ApplyFailure::Owned { by }) => {
                    if let Some(r) = ObjectRef::of(object) {
                        conflicts.push([r.to_string().as_str(), " (", by.name(), ")"].concat());
                        pass.conflicts.push(r);
                    }
                }
                Err(e) => failures.push(
                    [
                        ObjectRef::of(object)
                            .map(|r| r.to_string())
                            .unwrap_or_default()
                            .as_str(),
                        ": ",
                        &e.to_string(),
                    ]
                    .concat(),
                ),
            }
        }
        pass.applied.extend(applied.iter().cloned());
        if !failures.is_empty() {
            return (
                Verdict::Failed {
                    reason: Reason::ReconciliationFailed,
                    message: failures.join("; "),
                },
                extra,
                POLL_INTERVAL * 2,
            );
        }
        let previous = inventory::from_status(prior);
        if spec["prune"] == json!(true) {
            for stale in inventory::stale(&previous, &applied) {
                match self.prune_one(token, &stale, namespace, name).await {
                    Ok(true) => pass.pruned.push(stale),
                    Ok(false) => {}
                    Err(message) => {
                        extra.insert(
                            "inventory".to_owned(),
                            inventory::to_status(&[previous.clone(), applied.clone()].concat()),
                        );
                        return (
                            Verdict::Failed {
                                reason: Reason::PruneFailed,
                                message,
                            },
                            extra,
                            POLL_INTERVAL * 2,
                        );
                    }
                }
            }
        }
        extra.insert("inventory".to_owned(), inventory::to_status(&applied));
        if !conflicts.is_empty() {
            return (
                Verdict::Failed {
                    reason: Reason::OwnershipConflict,
                    message: [
                        "applied ",
                        &applied.len().to_string(),
                        " objects; left to their owner: ",
                        &conflicts.join(", "),
                    ]
                    .concat(),
                },
                extra,
                interval,
            );
        }
        extra.insert("lastAppliedRevision".to_owned(), json!(revision));
        (
            Verdict::Ready {
                reason: Reason::ReconciliationSucceeded,
                message: ["Applied revision: ", &revision].concat(),
            },
            extra,
            interval,
        )
    }

    async fn prune_one(
        &self,
        token: &str,
        stale: &ObjectRef,
        namespace: &str,
        name: &str,
    ) -> Result<bool, String> {
        let Some(handler) = self.applier.handler(&stale.api_version(), &stale.kind) else {
            return Ok(false);
        };
        let ns = (!stale.namespace.is_empty()).then_some(stale.namespace.as_str());
        let Some(live) = self
            .applier
            .get(token, handler.as_ref(), ns, &stale.name)
            .await
            .map_err(|(_, m)| m)?
        else {
            return Ok(false);
        };
        let labels = &live["metadata"]["labels"];
        let ours = Reconciler::Flux.owns(&live)
            && labels[NAME_LABEL] == json!(name)
            && labels[NAMESPACE_LABEL] == json!(namespace);
        if !ours {
            return Ok(false);
        }
        let (status, answer) = self
            .applier
            .delete(token, handler.as_ref(), ns, &stale.name)
            .await;
        if status.is_success() || status == axum::http::StatusCode::NOT_FOUND {
            Ok(true)
        } else {
            Err([stale.to_string().as_str(), ": ", &message_of(&answer)].concat())
        }
    }

    async fn refused(&self, token: &str, pass: &mut Pass) {
        for kind in FluxKind::ALL
            .into_iter()
            .filter(|k| k.support() == Support::Refused)
        {
            let Some(handler) = self.handler_of(kind) else {
                continue;
            };
            let Ok(items) = self
                .applier
                .list(token, handler.as_ref(), Query::Bare)
                .await
            else {
                continue;
            };
            for item in &items {
                let verdict = Verdict::Stalled {
                    reason: Reason::NotImplemented,
                    message: [
                        "engenho does not reconcile ",
                        kind.kind(),
                        " yet; served so it is never silently ignored (docs/NATIVE-GITOPS.md)",
                    ]
                    .concat(),
                };
                if kind.has_status() {
                    let marked = observed(item) == Some(generation(item))
                        && condition_reason(item, "Stalled")
                            == Some(Reason::NotImplemented.as_str());
                    if marked && !conditions::reconcile_requested(item) {
                        continue;
                    }
                    self.write_status(token, kind, item, &verdict, Map::new(), pass)
                        .await;
                } else {
                    let key = (
                        kind,
                        meta_str(item, "namespace").unwrap_or_default().to_owned(),
                        meta_str(item, "name").unwrap_or_default().to_owned(),
                        generation(item),
                    );
                    if !self.memory.lock().await.noticed.insert(key) {
                        continue;
                    }
                    let mut involved = item.clone();
                    involved["apiVersion"] = json!(kind.api_version());
                    involved["kind"] = json!(kind.kind());
                    if let Verdict::Stalled { reason, message } = &verdict {
                        self.applier
                            .event(
                                token,
                                &involved,
                                true,
                                reason.as_str(),
                                message,
                                COMPONENT,
                                &now(),
                            )
                            .await;
                    }
                }
            }
        }
    }

    async fn orphan_delete(&self, token: &str, pass: &mut Pass) {
        let mut handlers = self.applier.writable_handlers();
        handlers.sort_by_key(|h| std::cmp::Reverse(kind_rank(h.kind())));
        for handler in handlers {
            let Ok(items) = self
                .applier
                .list(token, handler.as_ref(), Query::Owned(Reconciler::Flux))
                .await
            else {
                continue;
            };
            for item in items.iter().filter(|i| Reconciler::Flux.owns(i)) {
                let Some(name) = meta_str(item, "name") else {
                    continue;
                };
                let ns = meta_str(item, "namespace");
                let (status, answer) = self.applier.delete(token, handler.as_ref(), ns, name).await;
                if let Some(mut r) = ObjectRef::of(item) {
                    r.kind = handler.kind().to_owned();
                    if status.is_success() || status == axum::http::StatusCode::NOT_FOUND {
                        pass.pruned.push(r);
                    } else {
                        pass.errors
                            .push([r.to_string().as_str(), ": ", &message_of(&answer)].concat());
                    }
                }
            }
        }
    }

    pub(crate) async fn pass(&self) -> Pass {
        let mut pass = Pass::default();
        let token = match self.applier.token() {
            Ok(token) => token,
            Err(e) => {
                pass.errors.push(
                    [
                        "admin bearer at ",
                        &self.applier.token_path().display().to_string(),
                        ": ",
                        &e.to_string(),
                    ]
                    .concat(),
                );
                return pass;
            }
        };
        if !self.config.enabled {
            if self.config.orphan == Orphan::Delete {
                self.orphan_delete(&token, &mut pass).await;
            }
            return pass;
        }
        if !self.install_crds(&token, &mut pass).await {
            return pass;
        }
        self.bootstrap(&token, &mut pass).await;
        let live = self.sources(&token, &mut pass).await;
        self.kustomizations(&token, &mut pass).await;
        self.refused(&token, &mut pass).await;
        if !live.is_empty() {
            if let Err(e) = self.artifacts.retain(&live) {
                pass.errors.push(e.to_string());
            }
        }
        pass
    }
}

impl DeclaresReads for FluxController {
    fn reads(&self) -> Reads {
        Reads::nothing()
    }
}

#[async_trait::async_trait]
impl Controller for FluxController {
    fn name(&self) -> &'static str {
        "flux"
    }

    async fn tick(&self) -> Result<ReconcileOutcome, ControllerError> {
        let mut report = ReconcileReport::default();
        let pass = self.pass().await;
        for error in &pass.errors {
            warn!(%error, "flux");
        }
        if !pass.pruned.is_empty() || !pass.conflicts.is_empty() {
            info!(
                pruned = ?pass.pruned.iter().map(ToString::to_string).collect::<Vec<_>>(),
                conflicts = ?pass.conflicts.iter().map(ToString::to_string).collect::<Vec<_>>(),
                "flux"
            );
        }
        report.objects_examined =
            pass.applied.len() + pass.pruned.len() + pass.conflicts.len() + pass.statuses.len();
        for _ in pass.applied.iter().chain(&pass.pruned) {
            report.record(Effect::answered(true));
        }
        for _ in &pass.statuses {
            report.record(Effect::answered(true));
        }
        report.objects_skipped = pass.conflicts.len();
        Ok(ReconcileOutcome::from(report))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::http::{Method, StatusCode};
    use engenho_apiserver::RouterHandlerSink;
    use engenho_config::FluxReconciler;
    use engenho_controllers::admission::{AdmissionChain, AdmissionMode};
    use engenho_gitops::artifact::TreeFile;
    use engenho_store::StoreMesh;
    use serde_json::{Value, json};

    use super::*;
    use crate::node_manifests::{NodeManifestsController, scan_dir};

    const TOKEN: &str = "flux-test-admin-token";

    struct World {
        store: Arc<StoreMesh>,
        state: RouterState,
        data: tempfile::TempDir,
        flux: FluxController,
    }

    fn on() -> FluxReconciler {
        FluxReconciler {
            enabled: true,
            ..FluxReconciler::default()
        }
    }

    async fn world(config: FluxReconciler) -> World {
        let (store, state, data) = crate::apply_router::harness::router("flux", TOKEN).await;
        let flux = FluxController::new(data.path(), state.clone(), config);
        World {
            store,
            state,
            data,
            flux,
        }
    }

    impl World {
        async fn serve_crds(&self) {
            let sink = RouterHandlerSink::new(
                self.store.clone(),
                Arc::new(AdmissionChain::new(vec![], AdmissionMode::FailClosed)),
                self.state.clone(),
            );
            engenho_controllers::serve_stored_crds(&self.store, &sink).await;
        }

        async fn up(&self) {
            let first = self.flux.pass().await;
            assert!(first.errors.is_empty(), "{:?}", first.errors);
            self.serve_crds().await;
            assert!(
                FluxKind::ALL
                    .iter()
                    .all(|k| self.flux.handler_of(*k).is_some()),
                "every Flux kind is served once its CRD is"
            );
        }

        async fn send(
            &self,
            method: Method,
            uri: &str,
            body: Option<Value>,
        ) -> (StatusCode, Value) {
            let payload =
                body.map(|b| crate::apply_router::Payload::Apply(b.to_string().into_bytes()));
            self.flux
                .applier
                .send(TOKEN, method, uri.to_owned(), payload)
                .await
        }

        async fn put(&self, uri: &str, body: Value) {
            let (status, answer) = self
                .send(
                    Method::PATCH,
                    &[uri, "?fieldManager=test&force=true"].concat(),
                    Some(body),
                )
                .await;
            assert!(status.is_success(), "{uri}: {status} {answer}");
        }

        async fn get(&self, uri: &str) -> Value {
            let (status, answer) = self.send(Method::GET, uri, None).await;
            assert!(status.is_success(), "{uri}: {status} {answer}");
            answer
        }

        async fn absent(&self, uri: &str) -> bool {
            self.send(Method::GET, uri, None).await.0 == StatusCode::NOT_FOUND
        }

        async fn source(&self, files: &[(&str, &str)], revision: &str) {
            let files: Vec<TreeFile> = files
                .iter()
                .map(|(p, b)| TreeFile {
                    path: (*p).to_owned(),
                    bytes: b.as_bytes().to_vec(),
                })
                .collect();
            let artifact = self.flux.artifacts.store(revision, &files).unwrap();
            let uri =
                "/apis/source.toolkit.fluxcd.io/v1/namespaces/flux-system/gitrepositories/repo";
            self.put(
                uri,
                json!({
                    "apiVersion": "source.toolkit.fluxcd.io/v1",
                    "kind": "GitRepository",
                    "metadata": {"name": "repo", "namespace": "flux-system"},
                    "spec": {"url": "https://example.invalid/repo", "interval": "1m", "suspend": true},
                }),
            )
            .await;
            let live = self.get(uri).await;
            let status = conditions::status(
                &Value::Null,
                &Verdict::Ready {
                    reason: Reason::Succeeded,
                    message: "test".into(),
                },
                generation(&live),
                &now(),
                None,
                Map::from_iter([(
                    "artifact".to_owned(),
                    artifact.to_status("gitrepository", "flux-system", "repo", &now()),
                )]),
            );
            let handler = self.flux.handler_of(FluxKind::GitRepository).unwrap();
            let (code, answer) = self
                .flux
                .applier
                .patch_status(
                    TOKEN,
                    handler.as_ref(),
                    Some("flux-system"),
                    "repo",
                    &status,
                )
                .await;
            assert!(code.is_success(), "{answer}");
        }

        async fn kustomization(&self, name: &str, extra: Value) {
            let mut spec = json!({
                "interval": "10m",
                "path": "./",
                "prune": true,
                "sourceRef": {"kind": "GitRepository", "name": "repo"},
            });
            if let (Some(spec), Some(extra)) = (spec.as_object_mut(), extra.as_object()) {
                spec.extend(extra.clone());
            }
            self.put(
                &[
                    "/apis/kustomize.toolkit.fluxcd.io/v1/namespaces/flux-system/kustomizations/",
                    name,
                ]
                .concat(),
                json!({
                    "apiVersion": "kustomize.toolkit.fluxcd.io/v1",
                    "kind": "Kustomization",
                    "metadata": {"name": name, "namespace": "flux-system"},
                    "spec": spec,
                }),
            )
            .await;
        }

        async fn ks(&self, name: &str) -> Value {
            self.get(
                &[
                    "/apis/kustomize.toolkit.fluxcd.io/v1/namespaces/flux-system/kustomizations/",
                    name,
                ]
                .concat(),
            )
            .await
        }

        async fn force(&self) {
            self.flux.memory.lock().await.due.clear();
        }

        fn nix(&self, dir: &Path) -> NodeManifestsController {
            NodeManifestsController::new(dir.to_owned(), self.data.path(), self.state.clone())
        }
    }

    fn cm(name: &str) -> String {
        [
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ",
            name,
            "\ndata:\n  v: x\n",
        ]
        .concat()
    }

    fn condition<'a>(object: &'a Value, kind: &str) -> &'a Value {
        object["status"]["conditions"]
            .as_array()
            .and_then(|cs| cs.iter().find(|c| c["type"] == kind))
            .unwrap_or(&Value::Null)
    }

    fn owner(object: &Value) -> &str {
        object["metadata"]["labels"][engenho_gitops::owner::OWNER_LABEL]
            .as_str()
            .unwrap_or_default()
    }

    fn cm_uri(name: &str) -> String {
        ["/api/v1/namespaces/default/configmaps/", name].concat()
    }

    #[tokio::test]
    async fn off_by_default_it_serves_and_writes_nothing() {
        let w = world(FluxReconciler::default()).await;
        let pass = w.flux.pass().await;
        assert!(pass.errors.is_empty() && pass.applied.is_empty() && pass.statuses.is_empty());
        w.serve_crds().await;
        assert!(w.flux.handler_of(FluxKind::GitRepository).is_none());
    }

    #[tokio::test]
    async fn on_it_serves_every_flux_kind_from_the_vendored_crds() {
        let w = world(on()).await;
        assert!(w.flux.handler_of(FluxKind::Kustomization).is_none());
        w.up().await;
        let crd = w
            .get("/apis/apiextensions.k8s.io/v1/customresourcedefinitions/kustomizations.kustomize.toolkit.fluxcd.io")
            .await;
        assert_eq!(owner(&crd), "flux");
        assert_eq!(
            crd["metadata"]["labels"]["app.kubernetes.io/version"],
            crds::FLUX_VERSION
        );
    }

    #[tokio::test]
    async fn a_kustomization_applies_reports_ready_and_prunes_what_git_withdrew() {
        let w = world(on()).await;
        w.up().await;
        w.source(
            &[
                ("kustomization.yaml", "resources:\n- a.yaml\n- b.yaml\n"),
                ("a.yaml", &cm("a")),
                ("b.yaml", &cm("b")),
            ],
            "master@sha1:1111111111111111111111111111111111111111",
        )
        .await;
        w.kustomization("apps", json!({})).await;
        let pass = w.flux.pass().await;
        assert!(pass.errors.is_empty(), "{:?}", pass.errors);
        let a = w.get(&cm_uri("a")).await;
        assert_eq!(owner(&a), "flux");
        assert_eq!(a["metadata"]["labels"][NAME_LABEL], "apps");
        assert_eq!(a["metadata"]["labels"][NAMESPACE_LABEL], "flux-system");
        assert!(
            a["metadata"]["managedFields"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["manager"] == "kustomize-controller" && m["operation"] == "Apply")
        );
        let ks = w.ks("apps").await;
        assert_eq!(condition(&ks, "Ready")["status"], "True", "{ks}");
        assert_eq!(condition(&ks, "Ready")["reason"], "ReconciliationSucceeded");
        assert_eq!(
            ks["status"]["observedGeneration"],
            ks["metadata"]["generation"]
        );
        assert_eq!(
            ks["status"]["lastAppliedRevision"],
            "master@sha1:1111111111111111111111111111111111111111"
        );
        assert_eq!(
            ks["status"]["inventory"]["entries"],
            json!([{"id": "default_a__ConfigMap", "v": "v1"}, {"id": "default_b__ConfigMap", "v": "v1"}])
        );

        w.source(
            &[
                ("kustomization.yaml", "resources:\n- a.yaml\n"),
                ("a.yaml", &cm("a")),
            ],
            "master@sha1:2222222222222222222222222222222222222222",
        )
        .await;
        w.force().await;
        let pass = w.flux.pass().await;
        assert!(pass.errors.is_empty(), "{:?}", pass.errors);
        assert!(w.absent(&cm_uri("b")).await, "b left git, so it is pruned");
        assert!(!w.absent(&cm_uri("a")).await);
        let ks = w.ks("apps").await;
        assert_eq!(
            ks["status"]["inventory"]["entries"],
            json!([{"id": "default_a__ConfigMap", "v": "v1"}])
        );
    }

    #[tokio::test]
    async fn the_requested_at_annotation_reconciles_now_and_is_handled() {
        let w = world(on()).await;
        w.up().await;
        w.source(
            &[("a.yaml", &cm("a"))],
            "master@sha1:1111111111111111111111111111111111111111",
        )
        .await;
        w.kustomization("apps", json!({})).await;
        w.flux.pass().await;
        let pass = w.flux.pass().await;
        assert!(pass.statuses.is_empty(), "not due inside its interval");
        let uri = "/apis/kustomize.toolkit.fluxcd.io/v1/namespaces/flux-system/kustomizations/apps";
        let (code, answer) = w
            .flux
            .applier
            .send(
                TOKEN,
                Method::PATCH,
                uri.to_owned(),
                Some(crate::apply_router::Payload::Merge(
                    json!({"metadata": {"annotations": {"reconcile.fluxcd.io/requestedAt": "2026-12-15T00:00:00Z"}}})
                        .to_string()
                        .into_bytes(),
                )),
            )
            .await;
        assert!(code.is_success(), "{answer}");
        let pass = w.flux.pass().await;
        assert_eq!(pass.statuses.len(), 1);
        assert_eq!(
            w.ks("apps").await["status"]["lastHandledReconcileAt"],
            "2026-12-15T00:00:00Z"
        );
    }

    #[tokio::test]
    async fn depends_on_waits_for_a_ready_dependency() {
        let w = world(on()).await;
        w.up().await;
        w.source(
            &[("a.yaml", &cm("a"))],
            "master@sha1:1111111111111111111111111111111111111111",
        )
        .await;
        w.kustomization("late", json!({"dependsOn": [{"name": "infra"}]}))
            .await;
        w.flux.pass().await;
        let late = w.ks("late").await;
        assert_eq!(condition(&late, "Ready")["reason"], "DependencyNotReady");
        assert!(w.absent(&cm_uri("a")).await);
        w.kustomization("infra", json!({"prune": false})).await;
        w.flux.pass().await;
        w.force().await;
        w.flux.pass().await;
        assert_eq!(condition(&w.ks("late").await, "Ready")["status"], "True");
    }

    #[tokio::test]
    async fn what_engenho_cannot_honour_is_stalled_never_silently_ignored() {
        let w = world(on()).await;
        w.up().await;
        w.put(
            "/apis/helm.toolkit.fluxcd.io/v2/namespaces/flux-system/helmreleases/web",
            json!({
                "apiVersion": "helm.toolkit.fluxcd.io/v2",
                "kind": "HelmRelease",
                "metadata": {"name": "web", "namespace": "flux-system"},
                "spec": {"interval": "5m", "chart": {"spec": {"chart": "web", "sourceRef": {"kind": "HelmRepository", "name": "r"}}}},
            }),
        )
        .await;
        w.put(
            "/apis/source.toolkit.fluxcd.io/v1/namespaces/flux-system/gitrepositories/ssh",
            json!({
                "apiVersion": "source.toolkit.fluxcd.io/v1",
                "kind": "GitRepository",
                "metadata": {"name": "ssh", "namespace": "flux-system"},
                "spec": {"url": "ssh://git@github.com/pleme-io/k8s", "interval": "1m"},
            }),
        )
        .await;
        w.source(
            &[("a.yaml", &cm("a"))],
            "master@sha1:1111111111111111111111111111111111111111",
        )
        .await;
        w.kustomization("subst", json!({"postBuild": {"substitute": {"x": "y"}}}))
            .await;
        w.flux.pass().await;
        let hr = w
            .get("/apis/helm.toolkit.fluxcd.io/v2/namespaces/flux-system/helmreleases/web")
            .await;
        assert_eq!(
            condition(&hr, "Stalled")["reason"],
            "NotImplemented",
            "{hr}"
        );
        assert_eq!(condition(&hr, "Ready")["status"], "False");
        let ssh = w
            .get("/apis/source.toolkit.fluxcd.io/v1/namespaces/flux-system/gitrepositories/ssh")
            .await;
        assert_eq!(
            condition(&ssh, "Stalled")["reason"],
            "UnsupportedTransport",
            "{ssh}"
        );
        let subst = w.ks("subst").await;
        assert_eq!(
            condition(&subst, "Stalled")["reason"],
            "UnsupportedKustomize"
        );
        assert!(
            w.absent(&cm_uri("a")).await,
            "a refused Kustomization applies nothing"
        );
        let events = w.get("/api/v1/namespaces/flux-system/events").await;
        assert!(
            events["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["reason"] == "NotImplemented" && e["involvedObject"]["name"] == "web")
        );
    }

    #[tokio::test]
    async fn a_kind_with_no_status_gets_one_event_per_generation() {
        let w = world(on()).await;
        w.up().await;
        w.put(
            "/apis/notification.toolkit.fluxcd.io/v1beta3/namespaces/flux-system/providers/slack",
            json!({
                "apiVersion": "notification.toolkit.fluxcd.io/v1beta3",
                "kind": "Provider",
                "metadata": {"name": "slack", "namespace": "flux-system"},
                "spec": {"type": "slack"},
            }),
        )
        .await;
        w.flux.pass().await;
        w.flux.pass().await;
        let events = w.get("/api/v1/namespaces/flux-system/events").await;
        let notices = events["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["reason"] == "NotImplemented" && e["involvedObject"]["name"] == "slack")
            .count();
        assert_eq!(notices, 1, "{events}");
    }

    #[tokio::test]
    async fn both_reconcilers_on_disjoint_sets_each_reconcile_and_prune_only_their_own() {
        let w = world(on()).await;
        w.up().await;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("n.yaml"), cm("nix-only")).unwrap();
        let nix = w.nix(dir.path());
        assert!(
            nix.pass(&scan_dir(dir.path()).unwrap())
                .await
                .errors
                .is_empty()
        );
        w.source(
            &[("f.yaml", &cm("flux-only"))],
            "master@sha1:1111111111111111111111111111111111111111",
        )
        .await;
        w.kustomization("apps", json!({})).await;
        assert!(w.flux.pass().await.errors.is_empty());
        assert_eq!(owner(&w.get(&cm_uri("nix-only")).await), "node-manifests");
        assert_eq!(owner(&w.get(&cm_uri("flux-only")).await), "flux");

        std::fs::remove_file(dir.path().join("n.yaml")).unwrap();
        let pass = nix.pass(&scan_dir(dir.path()).unwrap()).await;
        assert_eq!(pass.pruned.len(), 1, "nix prunes only what it owns");
        assert!(w.absent(&cm_uri("nix-only")).await);
        assert!(!w.absent(&cm_uri("flux-only")).await);
    }

    #[tokio::test]
    async fn one_shared_object_has_one_owner_one_conflict_and_siblings_proceed() {
        let w = world(on()).await;
        w.up().await;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("n.yaml"),
            [cm("shared"), "---\n".into(), cm("nix-only")].concat(),
        )
        .unwrap();
        let nix = w.nix(dir.path());
        assert!(
            nix.pass(&scan_dir(dir.path()).unwrap())
                .await
                .errors
                .is_empty()
        );
        w.source(
            &[
                ("kustomization.yaml", "resources:\n- f.yaml\n"),
                (
                    "f.yaml",
                    &[cm("shared"), "---\n".into(), cm("flux-only")].concat(),
                ),
            ],
            "master@sha1:1111111111111111111111111111111111111111",
        )
        .await;
        w.kustomization("apps", json!({})).await;
        let pass = w.flux.pass().await;
        assert_eq!(pass.conflicts.len(), 1);
        let shared = w.get(&cm_uri("shared")).await;
        assert_eq!(
            owner(&shared),
            "node-manifests",
            "the first applier keeps it"
        );
        assert!(
            !shared["metadata"]["managedFields"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["manager"] == "kustomize-controller"),
            "flux never wrote to it"
        );
        assert_eq!(owner(&w.get(&cm_uri("flux-only")).await), "flux");
        assert_eq!(owner(&w.get(&cm_uri("nix-only")).await), "node-manifests");
        let ks = w.ks("apps").await;
        assert_eq!(
            condition(&ks, "Ready")["reason"],
            "OwnershipConflict",
            "{ks}"
        );
        assert_eq!(
            ks["status"]["inventory"]["entries"],
            json!([{"id": "default_flux-only__ConfigMap", "v": "v1"}])
        );
        let events = w.get("/api/v1/namespaces/default/events").await;
        let on_shared: Vec<_> = events["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["reason"] == "OwnershipConflict")
            .collect();
        assert_eq!(on_shared.len(), 1, "{events}");
        assert_eq!(on_shared[0]["involvedObject"]["name"], "shared");

        let again = nix.pass(&scan_dir(dir.path()).unwrap()).await;
        assert!(
            again.errors.is_empty(),
            "nix still owns it: {:?}",
            again.errors
        );
    }

    #[tokio::test]
    async fn nix_reaches_a_flux_object_and_is_refused_the_same_way() {
        let w = world(on()).await;
        w.up().await;
        w.source(
            &[("f.yaml", &cm("shared"))],
            "master@sha1:1111111111111111111111111111111111111111",
        )
        .await;
        w.kustomization("apps", json!({})).await;
        assert!(w.flux.pass().await.errors.is_empty());
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("n.yaml"),
            [cm("shared"), "---\n".into(), cm("nix-only")].concat(),
        )
        .unwrap();
        let pass = w.nix(dir.path()).pass(&scan_dir(dir.path()).unwrap()).await;
        assert!(
            matches!(
                pass.errors.as_slice(),
                [crate::node_manifests::NodeManifestError::Owned {
                    by: Reconciler::Flux,
                    ..
                }]
            ),
            "{:?}",
            pass.errors
        );
        assert_eq!(pass.applied.len(), 1);
        assert_eq!(owner(&w.get(&cm_uri("shared")).await), "flux");
    }

    #[tokio::test]
    async fn nix_off_keeps_its_objects_unless_orphan_delete_is_written() {
        let w = world(on()).await;
        w.up().await;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("n.yaml"), cm("nix-only")).unwrap();
        assert!(
            w.nix(dir.path())
                .pass(&scan_dir(dir.path()).unwrap())
                .await
                .errors
                .is_empty()
        );
        w.source(
            &[("f.yaml", &cm("flux-only"))],
            "master@sha1:1111111111111111111111111111111111111111",
        )
        .await;
        w.kustomization("apps", json!({})).await;
        assert!(w.flux.pass().await.errors.is_empty());

        let withdrawn = w.nix(dir.path()).withdrawn();
        let scan = withdrawn.scan().unwrap();
        let pass = withdrawn.pass(&scan).await;
        assert_eq!(pass.pruned.len(), 1);
        assert!(
            w.absent(&cm_uri("nix-only")).await,
            "orphan: delete prunes what nix owned"
        );
        assert!(
            !w.absent(&cm_uri("flux-only")).await,
            "and nothing flux owns"
        );
    }

    #[tokio::test]
    async fn flux_off_with_orphan_delete_removes_only_what_flux_owns() {
        let w = world(on()).await;
        w.up().await;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("n.yaml"), cm("nix-only")).unwrap();
        assert!(
            w.nix(dir.path())
                .pass(&scan_dir(dir.path()).unwrap())
                .await
                .errors
                .is_empty()
        );
        w.source(
            &[("f.yaml", &cm("flux-only"))],
            "master@sha1:1111111111111111111111111111111111111111",
        )
        .await;
        w.kustomization("apps", json!({})).await;
        assert!(w.flux.pass().await.errors.is_empty());

        let off = FluxController::new(
            w.data.path(),
            w.state.clone(),
            FluxReconciler {
                enabled: false,
                orphan: Orphan::Delete,
                ..FluxReconciler::default()
            },
        );
        let pass = off.pass().await;
        assert!(pass.errors.is_empty(), "{:?}", pass.errors);
        assert!(w.absent(&cm_uri("flux-only")).await);
        assert!(!w.absent(&cm_uri("nix-only")).await);

        let keep = FluxController::new(w.data.path(), w.state.clone(), FluxReconciler::default());
        assert!(keep.pass().await.pruned.is_empty());
    }

    #[tokio::test]
    async fn the_bootstrap_declares_the_root_source_and_kustomization() {
        let w = world(FluxReconciler {
            enabled: true,
            bootstrap: engenho_config::FluxBootstrap {
                url: "https://example.invalid/k8s".into(),
                path: "clusters/plo".into(),
                ..Default::default()
            },
            ..FluxReconciler::default()
        })
        .await;
        w.up().await;
        w.flux.pass().await;
        let source = w
            .get("/apis/source.toolkit.fluxcd.io/v1/namespaces/flux-system/gitrepositories/flux-system")
            .await;
        assert_eq!(source["spec"]["url"], "https://example.invalid/k8s");
        assert_eq!(source["spec"]["ref"]["branch"], "master");
        assert_eq!(source["spec"]["interval"], "600s");
        let ks = w.ks("flux-system").await;
        assert_eq!(ks["spec"]["path"], "clusters/plo");
        assert_eq!(ks["spec"]["sourceRef"]["name"], "flux-system");
        assert_eq!(owner(&ks), "flux");
    }
}

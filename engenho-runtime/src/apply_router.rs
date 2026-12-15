use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use engenho_apiserver::{PkiFile, ResourceHandler, RouterState};
use engenho_gitops::{Claim, Reconciler, owner::OWNER_LABEL};
use serde_json::{Value, json};
use tower::ServiceExt;

const RESPONSE_LIMIT: usize = 64 * 1024 * 1024;

pub(crate) fn split_api_version(api_version: &str) -> (&str, &str) {
    match api_version.split_once('/') {
        Some((group, version)) => (group, version),
        None => ("", api_version),
    }
}

pub(crate) struct ApiPath<'a> {
    pub(crate) group: &'a str,
    pub(crate) version: &'a str,
    pub(crate) plural: &'a str,
    pub(crate) namespace: Option<&'a str>,
    pub(crate) name: Option<&'a str>,
}

impl<'a> ApiPath<'a> {
    pub(crate) fn of(
        handler: &'a dyn ResourceHandler,
        namespace: Option<&'a str>,
        name: Option<&'a str>,
    ) -> Self {
        Self {
            group: handler.group(),
            version: handler.version(),
            plural: handler.plural(),
            namespace,
            name,
        }
    }
}

impl fmt::Display for ApiPath<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.group.is_empty() {
            write!(f, "/api/{}", self.version)?;
        } else {
            write!(f, "/apis/{}/{}", self.group, self.version)?;
        }
        if let Some(ns) = self.namespace {
            write!(f, "/namespaces/{ns}")?;
        }
        write!(f, "/{}", self.plural)?;
        if let Some(name) = self.name {
            write!(f, "/{name}")?;
        }
        Ok(())
    }
}

pub(crate) enum Query {
    Apply(Reconciler),
    Owned(Reconciler),
    Bare,
}

impl fmt::Display for Query {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Apply(r) => write!(f, "?fieldManager={}&force=true", r.field_manager()),
            Self::Owned(r) => write!(f, "?labelSelector={OWNER_LABEL}%3D{}", r.label_value()),
            Self::Bare => Ok(()),
        }
    }
}

pub(crate) enum Payload {
    Apply(Vec<u8>),
    Merge(Vec<u8>),
    Create(Vec<u8>),
}

impl Payload {
    const fn content_type(&self) -> &'static str {
        match self {
            Self::Apply(_) => "application/apply-patch+yaml",
            Self::Merge(_) => "application/merge-patch+json",
            Self::Create(_) => "application/json",
        }
    }

    fn into_bytes(self) -> Vec<u8> {
        match self {
            Self::Apply(b) | Self::Merge(b) | Self::Create(b) => b,
        }
    }
}

pub(crate) fn message_of(answer: &Value) -> String {
    answer
        .get("message")
        .and_then(Value::as_str)
        .map_or_else(|| answer.to_string(), str::to_owned)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ownership {
    Take(Option<Value>),
    Refuse { by: Reconciler, object: Value },
}

pub(crate) struct Applier {
    token_path: PathBuf,
    state: RouterState,
    router: axum::Router,
}

impl Applier {
    pub(crate) fn new(data_dir: &Path, state: RouterState) -> Self {
        Self {
            token_path: PkiFile::AdminToken.path(data_dir),
            router: engenho_apiserver::build(state.clone()),
            state,
        }
    }

    pub(crate) fn token_path(&self) -> &Path {
        &self.token_path
    }

    pub(crate) fn token(&self) -> std::io::Result<String> {
        std::fs::read_to_string(&self.token_path).map(|t| t.trim().to_owned())
    }

    pub(crate) fn handler(
        &self,
        api_version: &str,
        kind: &str,
    ) -> Option<Arc<dyn ResourceHandler>> {
        let (group, version) = split_api_version(api_version);
        self.state
            .handler_set()
            .into_iter()
            .find(|h| h.group() == group && h.version() == version && h.kind() == kind)
    }

    pub(crate) fn writable_handlers(&self) -> Vec<Arc<dyn ResourceHandler>> {
        let mut handlers: Vec<_> = self
            .state
            .handler_set()
            .into_iter()
            .filter(|h| !h.read_only())
            .collect();
        handlers.sort_by(|a, b| {
            (a.group(), a.version(), a.plural()).cmp(&(b.group(), b.version(), b.plural()))
        });
        handlers
    }

    pub(crate) async fn send(
        &self,
        token: &str,
        method: Method,
        uri: String,
        payload: Option<Payload>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, ["Bearer ", token].concat());
        if let Some(p) = &payload {
            request = request.header(header::CONTENT_TYPE, p.content_type());
        }
        let body = payload.map_or_else(Body::empty, |p| Body::from(p.into_bytes()));
        let request = match request.body(body) {
            Ok(request) => request,
            Err(e) => return (StatusCode::BAD_REQUEST, Value::String(e.to_string())),
        };
        let response = match self.router.clone().oneshot(request).await {
            Ok(response) => response,
            Err(never) => match never {},
        };
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), RESPONSE_LIMIT)
            .await
            .unwrap_or_default();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    pub(crate) async fn get(
        &self,
        token: &str,
        handler: &dyn ResourceHandler,
        namespace: Option<&str>,
        name: &str,
    ) -> Result<Option<Value>, (StatusCode, String)> {
        let path = ApiPath::of(handler, namespace, Some(name));
        let (status, answer) = self.send(token, Method::GET, path.to_string(), None).await;
        if status.is_success() {
            Ok(Some(answer))
        } else if status == StatusCode::NOT_FOUND {
            Ok(None)
        } else {
            Err((status, message_of(&answer)))
        }
    }

    pub(crate) async fn ownership(
        &self,
        token: &str,
        reconciler: Reconciler,
        handler: &dyn ResourceHandler,
        namespace: Option<&str>,
        name: &str,
    ) -> Result<Ownership, (StatusCode, String)> {
        let existing = self.get(token, handler, namespace, name).await?;
        Ok(match reconciler.claim(existing.as_ref()) {
            Claim::Free | Claim::Own => Ownership::Take(existing),
            Claim::HeldBy(by) => Ownership::Refuse {
                by,
                object: existing.unwrap_or(Value::Null),
            },
        })
    }

    pub(crate) async fn apply(
        &self,
        token: &str,
        reconciler: Reconciler,
        handler: &dyn ResourceHandler,
        namespace: Option<&str>,
        name: &str,
        body: &Value,
    ) -> (StatusCode, Value) {
        let path = ApiPath::of(handler, namespace, Some(name));
        self.send(
            token,
            Method::PATCH,
            [path.to_string(), Query::Apply(reconciler).to_string()].concat(),
            Some(Payload::Apply(body.to_string().into_bytes())),
        )
        .await
    }

    pub(crate) async fn delete(
        &self,
        token: &str,
        handler: &dyn ResourceHandler,
        namespace: Option<&str>,
        name: &str,
    ) -> (StatusCode, Value) {
        let path = ApiPath::of(handler, namespace, Some(name));
        self.send(token, Method::DELETE, path.to_string(), None)
            .await
    }

    pub(crate) async fn list(
        &self,
        token: &str,
        handler: &dyn ResourceHandler,
        query: Query,
    ) -> Result<Vec<Value>, StatusCode> {
        let path = ApiPath::of(handler, None, None);
        let (status, answer) = self
            .send(
                token,
                Method::GET,
                [path.to_string(), query.to_string()].concat(),
                None,
            )
            .await;
        if !status.is_success() {
            return Err(status);
        }
        Ok(answer
            .get("items")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }

    pub(crate) async fn patch_status(
        &self,
        token: &str,
        handler: &dyn ResourceHandler,
        namespace: Option<&str>,
        name: &str,
        status: &Value,
    ) -> (StatusCode, Value) {
        let path = ApiPath::of(handler, namespace, Some(name));
        self.send(
            token,
            Method::PATCH,
            [path.to_string(), "/status".to_owned()].concat(),
            Some(Payload::Merge(
                json!({ "status": status }).to_string().into_bytes(),
            )),
        )
        .await
    }

    pub(crate) async fn event(
        &self,
        token: &str,
        involved: &Value,
        warning: bool,
        reason: &str,
        message: &str,
        component: &str,
        now: &str,
    ) -> StatusCode {
        let meta = &involved["metadata"];
        let name = meta["name"].as_str().unwrap_or_default();
        let namespace = meta["namespace"].as_str().unwrap_or("default");
        let event = json!({
            "apiVersion": "v1",
            "kind": "Event",
            "metadata": {
                "name": event_name(name, reason, now),
                "namespace": namespace,
            },
            "involvedObject": {
                "apiVersion": involved["apiVersion"],
                "kind": involved["kind"],
                "name": name,
                "namespace": meta["namespace"],
                "uid": meta["uid"],
                "resourceVersion": meta["resourceVersion"],
            },
            "reason": reason,
            "message": message,
            "type": if warning { "Warning" } else { "Normal" },
            "source": { "component": component },
            "reportingComponent": component,
            "firstTimestamp": now,
            "lastTimestamp": now,
            "count": 1,
        });
        let uri = ["/api/v1/namespaces/", namespace, "/events"].concat();
        self.send(
            token,
            Method::POST,
            uri,
            Some(Payload::Create(event.to_string().into_bytes())),
        )
        .await
        .0
    }
}

fn event_name(name: &str, reason: &str, now: &str) -> String {
    let stamp: String = now.chars().filter(char::is_ascii_alphanumeric).collect();
    [
        name,
        ".",
        &reason.to_ascii_lowercase(),
        ".",
        &stamp.to_ascii_lowercase(),
    ]
    .concat()
}

pub(crate) fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

pub(crate) fn stamp_owner(body: &mut Value, reconciler: Reconciler, extra: &[(&str, &str, &str)]) {
    let Some(meta) = body.get_mut("metadata").and_then(Value::as_object_mut) else {
        return;
    };
    let owner = [("labels", OWNER_LABEL, reconciler.label_value())];
    for &(field, key, value) in owner.iter().chain(extra) {
        let map = meta
            .entry(field)
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if !map.is_object() {
            *map = Value::Object(serde_json::Map::new());
        }
        if let Some(map) = map.as_object_mut() {
            map.insert(key.to_owned(), Value::String(value.to_owned()));
        }
    }
}

#[cfg(test)]
pub(crate) mod harness {
    use std::sync::Arc;
    use std::time::Duration;

    use engenho_apiserver::{
        ChainAuthenticator, PkiFile, RbacAuthorizer, RouterState, StoreRbacEnv,
        handlers_from_catalog,
    };
    use engenho_store::{InProcessRouter, StoreMesh, default_config};

    pub(crate) async fn router(
        name: &str,
        token: &str,
    ) -> (Arc<StoreMesh>, RouterState, tempfile::TempDir) {
        let cfg = default_config(name).unwrap();
        let store = Arc::new(
            StoreMesh::start(1, "in-process://1".into(), InProcessRouter::new(), cfg)
                .await
                .unwrap(),
        );
        store.initialize_singleton().await.unwrap();
        assert!(store.wait_for_leadership(Duration::from_secs(3)).await);
        let state = RouterState::new(handlers_from_catalog(store.clone()))
            .with_authenticator(Arc::new(ChainAuthenticator::bootstrap(Some(token.into()))))
            .with_authorizer(Arc::new(RbacAuthorizer::new(StoreRbacEnv::new(
                store.clone(),
            ))));
        let data_dir = tempfile::tempdir().unwrap();
        let path = PkiFile::AdminToken.path(data_dir.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, token).unwrap();
        (store, state, data_dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_and_queries_render_once() {
        let core = ApiPath {
            group: "",
            version: "v1",
            plural: "configmaps",
            namespace: Some("default"),
            name: Some("x"),
        };
        assert_eq!(core.to_string(), "/api/v1/namespaces/default/configmaps/x");
        let grouped = ApiPath {
            group: "apps",
            version: "v1",
            plural: "deployments",
            namespace: None,
            name: None,
        };
        assert_eq!(grouped.to_string(), "/apis/apps/v1/deployments");
        assert_eq!(
            Query::Apply(Reconciler::Nix).to_string(),
            "?fieldManager=engenho-node-manifests&force=true"
        );
        assert_eq!(
            Query::Owned(Reconciler::Flux).to_string(),
            "?labelSelector=engenho.pleme.io/declared-by%3Dflux"
        );
    }

    #[test]
    fn the_owner_stamp_replaces_a_non_map_and_keeps_other_labels() {
        let mut body =
            json!({"metadata": {"name": "a", "labels": {"app": "x"}, "annotations": "junk"}});
        stamp_owner(&mut body, Reconciler::Flux, &[("annotations", "k", "v")]);
        assert_eq!(
            body["metadata"]["labels"],
            json!({"app": "x", OWNER_LABEL: "flux"})
        );
        assert_eq!(body["metadata"]["annotations"], json!({"k": "v"}));
    }
}

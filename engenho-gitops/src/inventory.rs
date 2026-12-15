use std::collections::BTreeSet;
use std::fmt;

use serde_json::{Value, json};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectRef {
    pub group: String,
    pub kind: String,
    pub namespace: String,
    pub name: String,
    pub version: String,
}

impl ObjectRef {
    #[must_use]
    pub fn of(object: &Value) -> Option<Self> {
        let text = |path: &[&str]| {
            path.iter()
                .try_fold(object, |v, k| v.get(*k))
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        let api_version = text(&["apiVersion"])?;
        let (group, version) = api_version
            .rsplit_once('/')
            .map_or((String::new(), api_version.clone()), |(g, v)| {
                (g.to_owned(), v.to_owned())
            });
        Some(Self {
            group,
            kind: text(&["kind"])?,
            namespace: text(&["metadata", "namespace"]).unwrap_or_default(),
            name: text(&["metadata", "name"])?,
            version,
        })
    }

    #[must_use]
    pub fn id(&self) -> String {
        [
            self.namespace.as_str(),
            "_",
            &self.name,
            "_",
            &self.group,
            "_",
            &self.kind,
        ]
        .concat()
    }

    #[must_use]
    pub fn api_version(&self) -> String {
        if self.group.is_empty() {
            self.version.clone()
        } else {
            [self.group.as_str(), "/", &self.version].concat()
        }
    }

    #[must_use]
    pub fn parse_entry(entry: &Value) -> Option<Self> {
        let id = entry.get("id")?.as_str()?;
        let version = entry.get("v")?.as_str()?.to_owned();
        let mut parts = id.splitn(4, '_');
        let namespace = parts.next()?.to_owned();
        let name = parts.next()?.to_owned();
        let group = parts.next()?.to_owned();
        let kind = parts.next()?.to_owned();
        if name.is_empty() || kind.is_empty() {
            return None;
        }
        Some(Self {
            group,
            kind,
            namespace,
            name,
            version,
        })
    }

    #[must_use]
    pub fn same_object(&self, other: &Self) -> bool {
        self.group == other.group
            && self.kind == other.kind
            && self.namespace == other.namespace
            && self.name == other.name
    }
}

impl fmt::Display for ObjectRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let group = if self.group.is_empty() {
            "core"
        } else {
            &self.group
        };
        if self.namespace.is_empty() {
            write!(f, "{group}/{} {}", self.kind, self.name)
        } else {
            write!(f, "{group}/{} {}/{}", self.kind, self.namespace, self.name)
        }
    }
}

#[must_use]
pub fn to_status(entries: &[ObjectRef]) -> Value {
    let mut sorted: Vec<&ObjectRef> = entries.iter().collect();
    sorted.sort_by_key(|e| e.id());
    sorted.dedup_by_key(|e| e.id());
    json!({
        "entries": sorted
            .into_iter()
            .map(|e| json!({"id": e.id(), "v": e.version}))
            .collect::<Vec<_>>()
    })
}

#[must_use]
pub fn from_status(status: &Value) -> Vec<ObjectRef> {
    status
        .get("inventory")
        .and_then(|i| i.get("entries"))
        .and_then(Value::as_array)
        .map(|entries| entries.iter().filter_map(ObjectRef::parse_entry).collect())
        .unwrap_or_default()
}

#[must_use]
pub fn stale(previous: &[ObjectRef], current: &[ObjectRef]) -> Vec<ObjectRef> {
    let keep: BTreeSet<String> = current.iter().map(ObjectRef::id).collect();
    let mut out: Vec<ObjectRef> = previous
        .iter()
        .filter(|p| !keep.contains(&p.id()))
        .cloned()
        .collect();
    out.sort_by_key(|o| (prune_rank(&o.kind), o.id()));
    out.dedup_by_key(|o| o.id());
    out
}

fn prune_rank(kind: &str) -> u8 {
    match kind {
        "CustomResourceDefinition" => 2,
        "Namespace" => 1,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(ns: &str, name: &str, group: &str, kind: &str) -> ObjectRef {
        ObjectRef {
            group: group.into(),
            kind: kind.into(),
            namespace: ns.into(),
            name: name.into(),
            version: "v1".into(),
        }
    }

    #[test]
    fn ids_are_fluxs_object_metadata_strings() {
        assert_eq!(
            r("default", "a", "", "ConfigMap").id(),
            "default_a__ConfigMap"
        );
        assert_eq!(r("", "web", "", "Namespace").id(), "_web__Namespace");
        assert_eq!(
            r("x", "d", "apps", "Deployment").id(),
            "x_d_apps_Deployment"
        );
        let status = json!({"inventory": to_status(&[r("x", "d", "apps", "Deployment")])});
        assert_eq!(
            status,
            json!({"inventory": {"entries": [{"id": "x_d_apps_Deployment", "v": "v1"}]}})
        );
        assert_eq!(from_status(&status), [r("x", "d", "apps", "Deployment")]);
    }

    #[test]
    fn stale_is_the_set_difference_with_namespaces_and_crds_last() {
        let prev = [
            r("", "web", "", "Namespace"),
            r("web", "a", "", "ConfigMap"),
            r("web", "b", "", "ConfigMap"),
            r(
                "",
                "w.example.com",
                "apiextensions.k8s.io",
                "CustomResourceDefinition",
            ),
        ];
        let now = [r("web", "a", "", "ConfigMap")];
        let gone: Vec<_> = stale(&prev, &now).iter().map(ObjectRef::id).collect();
        assert_eq!(
            gone,
            [
                "web_b__ConfigMap",
                "_web__Namespace",
                "_w.example.com_apiextensions.k8s.io_CustomResourceDefinition"
            ]
        );
        assert!(stale(&now, &prev).is_empty());
    }

    #[test]
    fn an_object_is_read_from_its_manifest() {
        let o = ObjectRef::of(&json!({
            "apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": "d", "namespace": "x"}
        }))
        .unwrap();
        assert_eq!(o, r("x", "d", "apps", "Deployment"));
        assert_eq!(o.api_version(), "apps/v1");
        let core = ObjectRef::of(
            &json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "c"}}),
        )
        .unwrap();
        assert_eq!(core.api_version(), "v1");
        assert!(ObjectRef::of(&json!({"kind": "ConfigMap"})).is_none());
    }
}

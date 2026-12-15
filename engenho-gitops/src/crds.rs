use serde_json::Value;

use crate::kinds::FluxKind;

pub const FLUX_VERSION: &str = "v2.8.8";

const BUNDLE: &str = include_str!("../crds/flux-v2.8.8.yaml");

#[must_use]
pub fn bundle() -> &'static str {
    BUNDLE
}

#[must_use]
pub fn documents() -> Vec<Value> {
    serde_norway::Deserializer::from_str(BUNDLE)
        .filter_map(|de| <serde_norway::Value as serde::Deserialize>::deserialize(de).ok())
        .filter(|doc| !doc.is_null())
        .filter_map(|doc| serde_json::to_value(doc).ok())
        .collect()
}

#[must_use]
pub fn document_for(kind: FluxKind) -> Option<Value> {
    let name = kind.crd_name();
    documents()
        .into_iter()
        .find(|doc| doc["metadata"]["name"].as_str() == Some(name.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bundle_is_exactly_one_crd_per_flux_kind() {
        let docs = documents();
        assert_eq!(docs.len(), FluxKind::ALL.len());
        for doc in &docs {
            assert_eq!(doc["kind"], "CustomResourceDefinition");
            assert_eq!(doc["apiVersion"], "apiextensions.k8s.io/v1");
        }
        for kind in FluxKind::ALL {
            let doc = document_for(kind).unwrap_or_else(|| panic!("no CRD for {kind}"));
            let spec = &doc["spec"];
            assert_eq!(spec["group"], kind.group(), "{kind}");
            assert_eq!(spec["names"]["kind"], kind.kind(), "{kind}");
            assert_eq!(spec["names"]["plural"], kind.plural(), "{kind}");
            assert_eq!(spec["scope"], "Namespaced", "{kind}");
            let storage: Vec<_> = spec["versions"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|v| v["storage"] == true)
                .map(|v| v["name"].as_str().unwrap().to_owned())
                .collect();
            assert_eq!(storage, [kind.version()], "{kind}");
            let served = spec["versions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["name"] == kind.version())
                .unwrap();
            assert_eq!(served["served"], true, "{kind}");
            assert_eq!(
                served["subresources"]["status"].is_object(),
                kind.has_status(),
                "{kind}"
            );
        }
    }

    #[test]
    fn the_bundle_names_the_flux_release_it_was_cut_from() {
        let labels = documents()
            .into_iter()
            .map(|d| d["metadata"]["labels"]["app.kubernetes.io/version"].clone())
            .collect::<Vec<_>>();
        assert!(labels.iter().all(|v| v == FLUX_VERSION), "{labels:?}");
    }
}

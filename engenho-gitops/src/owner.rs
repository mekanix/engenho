use std::fmt;

use serde_json::Value;

pub const OWNER_LABEL: &str = "engenho.pleme.io/declared-by";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reconciler {
    Nix,
    Flux,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    Free,
    Own,
    HeldBy(Reconciler),
}

impl Reconciler {
    pub const ALL: [Self; 2] = [Self::Nix, Self::Flux];

    #[must_use]
    pub const fn label_value(self) -> &'static str {
        match self {
            Self::Nix => "node-manifests",
            Self::Flux => "flux",
        }
    }

    #[must_use]
    pub const fn field_manager(self) -> &'static str {
        match self {
            Self::Nix => "engenho-node-manifests",
            Self::Flux => "kustomize-controller",
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Nix => "nix",
            Self::Flux => "flux",
        }
    }

    #[must_use]
    pub fn of_label(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.label_value() == value)
    }

    #[must_use]
    pub fn claim(self, existing: Option<&Value>) -> Claim {
        let label = existing
            .and_then(|o| o.get("metadata"))
            .and_then(|m| m.get("labels"))
            .and_then(|l| l.get(OWNER_LABEL))
            .and_then(Value::as_str);
        match label.and_then(Self::of_label) {
            None => Claim::Free,
            Some(owner) if owner == self => Claim::Own,
            Some(owner) => Claim::HeldBy(owner),
        }
    }

    #[must_use]
    pub fn owns(self, object: &Value) -> bool {
        self.claim(Some(object)) == Claim::Own
    }
}

impl fmt::Display for Reconciler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn labelled(value: &str) -> Value {
        json!({"metadata": {"labels": {OWNER_LABEL: value}}})
    }

    #[test]
    fn the_first_applier_owns_and_the_other_reconciler_meets_a_conflict() {
        let nixs = labelled("node-manifests");
        assert_eq!(Reconciler::Nix.claim(Some(&nixs)), Claim::Own);
        assert_eq!(
            Reconciler::Flux.claim(Some(&nixs)),
            Claim::HeldBy(Reconciler::Nix)
        );
        let fluxs = labelled("flux");
        assert_eq!(
            Reconciler::Nix.claim(Some(&fluxs)),
            Claim::HeldBy(Reconciler::Flux)
        );
    }

    #[test]
    fn an_absent_or_unlabelled_or_foreign_object_is_free() {
        assert_eq!(Reconciler::Flux.claim(None), Claim::Free);
        assert_eq!(Reconciler::Flux.claim(Some(&json!({}))), Claim::Free);
        assert_eq!(
            Reconciler::Flux.claim(Some(&labelled("someone-else"))),
            Claim::Free
        );
    }

    #[test]
    fn the_nix_label_value_is_the_one_node_manifests_already_writes() {
        assert_eq!(Reconciler::Nix.label_value(), "node-manifests");
        assert_eq!(Reconciler::Nix.field_manager(), "engenho-node-manifests");
    }
}

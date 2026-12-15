use serde_json::{Map, Value, json};

pub const RECONCILE_REQUESTED_AT: &str = "reconcile.fluxcd.io/requestedAt";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Succeeded,
    ReconciliationSucceeded,
    GitOperationFailed,
    StorageOperationFailed,
    AuthenticationFailed,
    ArtifactFailed,
    BuildFailed,
    ReconciliationFailed,
    PruneFailed,
    DependencyNotReady,
    InvalidSpec,
    UnsupportedRef,
    UnsupportedTransport,
    UnsupportedKustomize,
    NotImplemented,
    OwnershipConflict,
}

impl Reason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "Succeeded",
            Self::ReconciliationSucceeded => "ReconciliationSucceeded",
            Self::GitOperationFailed => "GitOperationFailed",
            Self::StorageOperationFailed => "StorageOperationFailed",
            Self::AuthenticationFailed => "AuthenticationFailed",
            Self::ArtifactFailed => "ArtifactFailed",
            Self::BuildFailed => "BuildFailed",
            Self::ReconciliationFailed => "ReconciliationFailed",
            Self::PruneFailed => "PruneFailed",
            Self::DependencyNotReady => "DependencyNotReady",
            Self::InvalidSpec => "InvalidSpec",
            Self::UnsupportedRef => "UnsupportedRef",
            Self::UnsupportedTransport => "UnsupportedTransport",
            Self::UnsupportedKustomize => "UnsupportedKustomize",
            Self::NotImplemented => "NotImplemented",
            Self::OwnershipConflict => "OwnershipConflict",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Ready { reason: Reason, message: String },
    Failed { reason: Reason, message: String },
    Stalled { reason: Reason, message: String },
}

impl Verdict {
    #[must_use]
    pub fn is_ready(&self) -> bool {
        matches!(self, Self::Ready { .. })
    }

    fn parts(&self) -> (&'static str, Reason, &str) {
        match self {
            Self::Ready { reason, message } => ("True", *reason, message),
            Self::Failed { reason, message } | Self::Stalled { reason, message } => {
                ("False", *reason, message)
            }
        }
    }
}

fn condition(
    prior: &[Value],
    kind: &str,
    status: &str,
    reason: Reason,
    message: &str,
    generation: i64,
    now: &str,
) -> Value {
    let unchanged = prior
        .iter()
        .find(|c| c["type"] == kind)
        .filter(|c| c["status"] == status);
    let since = unchanged
        .and_then(|c| c["lastTransitionTime"].as_str())
        .unwrap_or(now);
    json!({
        "type": kind,
        "status": status,
        "observedGeneration": generation,
        "lastTransitionTime": since,
        "reason": reason.as_str(),
        "message": message,
    })
}

#[must_use]
pub fn conditions(
    prior_status: &Value,
    verdict: &Verdict,
    generation: i64,
    now: &str,
) -> Vec<Value> {
    let prior: Vec<Value> = prior_status
        .get("conditions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let (status, reason, message) = verdict.parts();
    let mut out = vec![condition(
        &prior, "Ready", status, reason, message, generation, now,
    )];
    if matches!(verdict, Verdict::Stalled { .. }) {
        out.push(condition(
            &prior, "Stalled", "True", reason, message, generation, now,
        ));
    }
    out
}

#[must_use]
pub fn status(
    prior_status: &Value,
    verdict: &Verdict,
    generation: i64,
    now: &str,
    requested_at: Option<&str>,
    extra: Map<String, Value>,
) -> Value {
    let mut status = Map::new();
    status.insert(
        "conditions".to_owned(),
        Value::Array(conditions(prior_status, verdict, generation, now)),
    );
    status.insert("observedGeneration".to_owned(), json!(generation));
    if let Some(at) = requested_at {
        status.insert("lastHandledReconcileAt".to_owned(), json!(at));
    } else if let Some(at) = prior_status.get("lastHandledReconcileAt") {
        status.insert("lastHandledReconcileAt".to_owned(), at.clone());
    }
    for (k, v) in extra {
        status.insert(k, v);
    }
    Value::Object(status)
}

#[must_use]
pub fn requested_at(object: &Value) -> Option<&str> {
    object
        .get("metadata")
        .and_then(|m| m.get("annotations"))
        .and_then(|a| a.get(RECONCILE_REQUESTED_AT))
        .and_then(Value::as_str)
}

#[must_use]
pub fn reconcile_requested(object: &Value) -> bool {
    let handled = object
        .get("status")
        .and_then(|s| s.get("lastHandledReconcileAt"))
        .and_then(Value::as_str);
    requested_at(object).is_some_and(|asked| Some(asked) != handled)
}

#[must_use]
pub fn ready_status(object: &Value) -> Option<bool> {
    object
        .get("status")
        .and_then(|s| s.get("conditions"))
        .and_then(Value::as_array)
        .and_then(|cs| cs.iter().find(|c| c["type"] == "Ready"))
        .map(|c| c["status"] == "True")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ready_verdict_writes_ready_true_and_the_generation_kstatus_compares() {
        let v = Verdict::Ready {
            reason: Reason::ReconciliationSucceeded,
            message: "Applied revision: main@sha1:abc".into(),
        };
        let s = status(&json!({}), &v, 3, "2026-12-15T00:00:00Z", None, Map::new());
        assert_eq!(s["observedGeneration"], 3);
        assert_eq!(s["conditions"].as_array().unwrap().len(), 1);
        assert_eq!(s["conditions"][0]["type"], "Ready");
        assert_eq!(s["conditions"][0]["status"], "True");
        assert_eq!(s["conditions"][0]["reason"], "ReconciliationSucceeded");
        assert_eq!(s["conditions"][0]["observedGeneration"], 3);
    }

    #[test]
    fn a_stalled_verdict_adds_stalled_true_which_kstatus_reads_as_failed() {
        let v = Verdict::Stalled {
            reason: Reason::NotImplemented,
            message: "x".into(),
        };
        let s = status(&json!({}), &v, 1, "t", None, Map::new());
        let types: Vec<_> = s["conditions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| (c["type"].as_str().unwrap(), c["status"].as_str().unwrap()))
            .collect();
        assert_eq!(types, [("Ready", "False"), ("Stalled", "True")]);
    }

    #[test]
    fn the_transition_time_holds_while_the_status_holds() {
        let v = Verdict::Ready {
            reason: Reason::Succeeded,
            message: "m".into(),
        };
        let first = status(&json!({}), &v, 1, "t1", None, Map::new());
        let again = status(&first, &v, 2, "t2", None, Map::new());
        assert_eq!(again["conditions"][0]["lastTransitionTime"], "t1");
        let failed = Verdict::Failed {
            reason: Reason::GitOperationFailed,
            message: "m".into(),
        };
        let moved = status(&again, &failed, 2, "t3", None, Map::new());
        assert_eq!(moved["conditions"][0]["lastTransitionTime"], "t3");
    }

    #[test]
    fn a_requested_reconcile_is_pending_until_handled() {
        let mut o =
            json!({"metadata": {"annotations": {RECONCILE_REQUESTED_AT: "r1"}}, "status": {}});
        assert!(reconcile_requested(&o));
        let v = Verdict::Ready {
            reason: Reason::Succeeded,
            message: "m".into(),
        };
        o["status"] = status(&o["status"], &v, 1, "t", requested_at(&o), Map::new());
        assert_eq!(o["status"]["lastHandledReconcileAt"], "r1");
        assert!(!reconcile_requested(&o));
        let next = status(&o["status"], &v, 1, "t", None, Map::new());
        assert_eq!(next["lastHandledReconcileAt"], "r1");
        assert_eq!(ready_status(&o), Some(true));
    }
}

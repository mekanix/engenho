use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

pub const DEFAULT_BOOTSTRAP_BRANCH: &str = "master";
pub const DEFAULT_BOOTSTRAP_PATH: &str = "./";
pub const DEFAULT_BOOTSTRAP_INTERVAL_SECONDS: u32 = 600;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconcilersConfig {
    #[serde(default)]
    pub nix: NixReconciler,
    #[serde(default)]
    pub flux: FluxReconciler,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NixReconciler {
    #[serde(default = "on")]
    pub enabled: bool,
    #[serde(default)]
    pub orphan: Orphan,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FluxReconciler {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub orphan: Orphan,
    #[serde(default)]
    pub bootstrap: FluxBootstrap,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FluxBootstrap {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub branch: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub interval_seconds: u32,
    #[serde(default)]
    pub secret_ref: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Orphan {
    #[default]
    Keep,
    Delete,
}

fn on() -> bool {
    true
}

impl Default for NixReconciler {
    fn default() -> Self {
        Self {
            enabled: true,
            orphan: Orphan::Keep,
        }
    }
}

impl Default for ReconcilersConfig {
    fn default() -> Self {
        Self::prescribed_default()
    }
}

impl ReconcilersConfig {
    #[must_use]
    pub fn prescribed_default() -> Self {
        Self {
            nix: NixReconciler::default(),
            flux: FluxReconciler::default(),
        }
    }

    #[must_use]
    pub fn bare() -> Self {
        Self {
            nix: NixReconciler {
                enabled: false,
                orphan: Orphan::Keep,
            },
            flux: FluxReconciler::default(),
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        self.flux.bootstrap.validate()
    }
}

impl FluxBootstrap {
    #[must_use]
    pub fn declared(&self) -> bool {
        !self.url.is_empty()
    }

    #[must_use]
    pub fn branch(&self) -> &str {
        if self.branch.is_empty() {
            DEFAULT_BOOTSTRAP_BRANCH
        } else {
            &self.branch
        }
    }

    #[must_use]
    pub fn path(&self) -> &str {
        if self.path.is_empty() {
            DEFAULT_BOOTSTRAP_PATH
        } else {
            &self.path
        }
    }

    #[must_use]
    pub fn interval_seconds(&self) -> u32 {
        if self.interval_seconds == 0 {
            DEFAULT_BOOTSTRAP_INTERVAL_SECONDS
        } else {
            self.interval_seconds
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let invalid = |field: &str, reason: &str| ConfigError::InvalidField {
            field: ["controllers.reconcilers.flux.bootstrap.", field].concat(),
            reason: reason.to_owned(),
        };
        if !self.declared() {
            let rest_set = !self.branch.is_empty()
                || !self.path.is_empty()
                || self.interval_seconds != 0
                || !self.secret_ref.is_empty();
            return if rest_set {
                Err(invalid("url", "a bootstrap without a url declares nothing"))
            } else {
                Ok(())
            };
        }
        if !(self.url.starts_with("https://") || self.url.starts_with("http://")) {
            return Err(invalid("url", "must be an http(s) git URL"));
        }
        if self.path.starts_with('/') || self.path.split('/').any(|s| s == "..") {
            return Err(invalid("path", "must stay inside the repository"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn today_is_the_default_nix_on_flux_off_and_no_bootstrap() {
        let d = ReconcilersConfig::prescribed_default();
        assert!(d.nix.enabled);
        assert_eq!(d.nix.orphan, Orphan::Keep);
        assert!(!d.flux.enabled);
        assert!(!d.flux.bootstrap.declared());
        d.validate().unwrap();
        let absent: ReconcilersConfig = serde_norway::from_str("{}").unwrap();
        assert_eq!(absent, d);
        let partial: ReconcilersConfig = serde_norway::from_str("flux: {enabled: true}").unwrap();
        assert!(partial.nix.enabled && partial.flux.enabled);
    }

    #[test]
    fn a_bootstrap_resolves_fluxs_defaults_and_refuses_what_it_cannot_fetch() {
        let b: FluxBootstrap =
            serde_norway::from_str("url: https://github.com/pleme-io/k8s\npath: clusters/plo\n")
                .unwrap();
        b.validate().unwrap();
        assert_eq!(b.branch(), "master");
        assert_eq!(b.path(), "clusters/plo");
        assert_eq!(b.interval_seconds(), 600);
        for bad in [
            "url: git@github.com:pleme-io/k8s\n",
            "url: https://h/r\npath: ../x\n",
            "url: https://h/r\npath: /abs\n",
            "path: clusters/plo\n",
        ] {
            let b: FluxBootstrap = serde_norway::from_str(bad).unwrap();
            assert!(b.validate().is_err(), "{bad}");
        }
        assert!(serde_norway::from_str::<FluxBootstrap>("urll: x\n").is_err());
    }

    #[test]
    fn orphan_is_keep_unless_delete_is_written() {
        let n: NixReconciler = serde_norway::from_str("enabled: false\n").unwrap();
        assert_eq!(n.orphan, Orphan::Keep);
        let n: NixReconciler = serde_norway::from_str("enabled: false\norphan: delete\n").unwrap();
        assert_eq!(n.orphan, Orphan::Delete);
        assert!(serde_norway::from_str::<NixReconciler>("orphan: prune\n").is_err());
    }
}

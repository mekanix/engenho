use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FluxKind {
    GitRepository,
    OciRepository,
    HelmRepository,
    HelmChart,
    Bucket,
    ExternalArtifact,
    Kustomization,
    HelmRelease,
    Provider,
    Alert,
    Receiver,
    ImageRepository,
    ImagePolicy,
    ImageUpdateAutomation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Support {
    Reconciled,
    Refused,
}

pub const SOURCE_GROUP: &str = "source.toolkit.fluxcd.io";
pub const KUSTOMIZE_GROUP: &str = "kustomize.toolkit.fluxcd.io";
pub const HELM_GROUP: &str = "helm.toolkit.fluxcd.io";
pub const NOTIFICATION_GROUP: &str = "notification.toolkit.fluxcd.io";
pub const IMAGE_GROUP: &str = "image.toolkit.fluxcd.io";

impl FluxKind {
    pub const ALL: [Self; 14] = [
        Self::GitRepository,
        Self::OciRepository,
        Self::HelmRepository,
        Self::HelmChart,
        Self::Bucket,
        Self::ExternalArtifact,
        Self::Kustomization,
        Self::HelmRelease,
        Self::Provider,
        Self::Alert,
        Self::Receiver,
        Self::ImageRepository,
        Self::ImagePolicy,
        Self::ImageUpdateAutomation,
    ];

    #[must_use]
    pub const fn group(self) -> &'static str {
        match self {
            Self::GitRepository
            | Self::OciRepository
            | Self::HelmRepository
            | Self::HelmChart
            | Self::Bucket
            | Self::ExternalArtifact => SOURCE_GROUP,
            Self::Kustomization => KUSTOMIZE_GROUP,
            Self::HelmRelease => HELM_GROUP,
            Self::Provider | Self::Alert | Self::Receiver => NOTIFICATION_GROUP,
            Self::ImageRepository | Self::ImagePolicy | Self::ImageUpdateAutomation => IMAGE_GROUP,
        }
    }

    #[must_use]
    pub const fn version(self) -> &'static str {
        match self {
            Self::HelmRelease => "v2",
            Self::Provider | Self::Alert => "v1beta3",
            _ => "v1",
        }
    }

    #[must_use]
    pub const fn kind(self) -> &'static str {
        match self {
            Self::GitRepository => "GitRepository",
            Self::OciRepository => "OCIRepository",
            Self::HelmRepository => "HelmRepository",
            Self::HelmChart => "HelmChart",
            Self::Bucket => "Bucket",
            Self::ExternalArtifact => "ExternalArtifact",
            Self::Kustomization => "Kustomization",
            Self::HelmRelease => "HelmRelease",
            Self::Provider => "Provider",
            Self::Alert => "Alert",
            Self::Receiver => "Receiver",
            Self::ImageRepository => "ImageRepository",
            Self::ImagePolicy => "ImagePolicy",
            Self::ImageUpdateAutomation => "ImageUpdateAutomation",
        }
    }

    #[must_use]
    pub const fn plural(self) -> &'static str {
        match self {
            Self::GitRepository => "gitrepositories",
            Self::OciRepository => "ocirepositories",
            Self::HelmRepository => "helmrepositories",
            Self::HelmChart => "helmcharts",
            Self::Bucket => "buckets",
            Self::ExternalArtifact => "externalartifacts",
            Self::Kustomization => "kustomizations",
            Self::HelmRelease => "helmreleases",
            Self::Provider => "providers",
            Self::Alert => "alerts",
            Self::Receiver => "receivers",
            Self::ImageRepository => "imagerepositories",
            Self::ImagePolicy => "imagepolicies",
            Self::ImageUpdateAutomation => "imageupdateautomations",
        }
    }

    #[must_use]
    pub const fn support(self) -> Support {
        match self {
            Self::GitRepository | Self::Kustomization => Support::Reconciled,
            Self::OciRepository
            | Self::HelmRepository
            | Self::HelmChart
            | Self::Bucket
            | Self::ExternalArtifact
            | Self::HelmRelease
            | Self::Provider
            | Self::Alert
            | Self::Receiver
            | Self::ImageRepository
            | Self::ImagePolicy
            | Self::ImageUpdateAutomation => Support::Refused,
        }
    }

    #[must_use]
    pub const fn has_status(self) -> bool {
        !matches!(self, Self::Provider | Self::Alert)
    }

    #[must_use]
    pub fn api_version(self) -> String {
        [self.group(), "/", self.version()].concat()
    }

    #[must_use]
    pub fn of(group: &str, kind: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|k| k.group() == group && k.kind() == kind)
    }

    #[must_use]
    pub fn crd_name(self) -> String {
        [self.plural(), ".", self.group()].concat()
    }
}

impl fmt::Display for FluxKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.kind())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_is_found_by_its_group_and_kind_and_nothing_else_is() {
        for kind in FluxKind::ALL {
            assert_eq!(FluxKind::of(kind.group(), kind.kind()), Some(kind));
        }
        assert_eq!(FluxKind::of(KUSTOMIZE_GROUP, "GitRepository"), None);
        assert_eq!(
            FluxKind::of("kustomize.config.k8s.io", "Kustomization"),
            None
        );
    }

    #[test]
    fn only_git_repositories_and_kustomizations_are_reconciled_today() {
        let reconciled: Vec<_> = FluxKind::ALL
            .into_iter()
            .filter(|k| k.support() == Support::Reconciled)
            .collect();
        assert_eq!(
            reconciled,
            [FluxKind::GitRepository, FluxKind::Kustomization]
        );
    }
}

use std::num::NonZeroU32;
use std::path::Path;
use std::sync::atomic::AtomicBool;

use gix::bstr::ByteSlice;
use serde_json::Value;

use crate::artifact::TreeFile;
use crate::conditions::Reason;

pub const DEFAULT_BRANCH: &str = "master";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitSpec {
    pub url: String,
    pub branch: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub reason: Reason,
    pub message: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum GitError {
    #[error("fetching {url} at branch {branch}: {detail}")]
    Fetch {
        url: String,
        branch: String,
        detail: String,
    },
    #[error("{url} has no branch {branch}")]
    NoSuchBranch { url: String, branch: String },
    #[error("reading the tree of commit {commit}: {detail}")]
    Tree { commit: String, detail: String },
}

impl GitError {
    #[must_use]
    pub fn reason(&self) -> Reason {
        match self {
            Self::Fetch { detail, .. }
                if detail.contains("401")
                    || detail.contains("403")
                    || detail.to_lowercase().contains("authentic") =>
            {
                Reason::AuthenticationFailed
            }
            Self::Fetch { .. } | Self::NoSuchBranch { .. } => Reason::GitOperationFailed,
            Self::Tree { .. } => Reason::StorageOperationFailed,
        }
    }
}

pub fn spec_of(spec: &Value) -> Result<GitSpec, Refusal> {
    let refuse = |reason, message: String| Refusal { reason, message };
    let url = spec
        .get("url")
        .and_then(Value::as_str)
        .filter(|u| !u.is_empty())
        .ok_or_else(|| refuse(Reason::InvalidSpec, "spec.url is required".to_owned()))?;
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err(refuse(
            Reason::UnsupportedTransport,
            [
                "engenho fetches git over http(s) only; ",
                url,
                " is not an http(s) URL",
            ]
            .concat(),
        ));
    }
    let git_ref = spec.get("ref").cloned().unwrap_or(Value::Null);
    for unsupported in ["tag", "semver", "name", "commit"] {
        if git_ref
            .get(unsupported)
            .and_then(Value::as_str)
            .is_some_and(|v| !v.is_empty())
        {
            return Err(refuse(
                Reason::UnsupportedRef,
                [
                    "spec.ref.",
                    unsupported,
                    " is not reconciled by engenho yet; only spec.ref.branch is",
                ]
                .concat(),
            ));
        }
    }
    for unsupported in ["verify", "include", "recurseSubmodules", "sparseCheckout"] {
        if spec
            .get(unsupported)
            .is_some_and(|v| !v.is_null() && *v != Value::Bool(false))
        {
            return Err(refuse(
                Reason::UnsupportedRef,
                ["spec.", unsupported, " is not reconciled by engenho yet"].concat(),
            ));
        }
    }
    let branch = git_ref
        .get("branch")
        .and_then(Value::as_str)
        .filter(|b| !b.is_empty())
        .unwrap_or(DEFAULT_BRANCH)
        .to_owned();
    Ok(GitSpec {
        url: url.to_owned(),
        branch,
    })
}

#[must_use]
pub fn revision(branch: &str, commit: &gix::oid) -> String {
    [branch, "@sha1:", &commit.to_hex().to_string()].concat()
}

pub fn fetch(
    spec: &GitSpec,
    credentials: Option<Credentials>,
    scratch: &Path,
) -> Result<(gix::Repository, gix::ObjectId), GitError> {
    let fail = |detail: String| GitError::Fetch {
        url: spec.url.clone(),
        branch: spec.branch.clone(),
        detail,
    };
    let mut prepare = gix::clone::PrepareFetch::new(
        spec.url.as_str(),
        scratch,
        gix::create::Kind::Bare,
        gix::create::Options::default(),
        gix::open::Options::isolated(),
    )
    .map_err(|e| fail(e.to_string()))?
    .with_shallow(gix::remote::fetch::Shallow::DepthAtRemote(NonZeroU32::MIN))
    .with_ref_name(Some(spec.branch.as_str()))
    .map_err(|e| fail(e.to_string()))?;
    if let Some(credentials) = credentials {
        prepare = prepare.configure_connection(move |connection| {
            let credentials = credentials.clone();
            connection.set_credentials(move |action| match action {
                gix::credentials::helper::Action::Get(context) => {
                    let Credentials { username, password } = credentials.clone();
                    Ok(Some(gix::credentials::protocol::Outcome {
                        identity: gix::sec::identity::Account {
                            username,
                            password,
                            oauth_refresh_token: None,
                        },
                        next: context.into(),
                    }))
                }
                gix::credentials::helper::Action::Store(_)
                | gix::credentials::helper::Action::Erase(_) => Ok(None),
            });
            Ok(())
        });
    }
    let interrupt = AtomicBool::new(false);
    let (repo, outcome) = prepare
        .fetch_only(gix::progress::Discard, &interrupt)
        .map_err(|e| fail(e.to_string()))?;
    let wanted = ["refs/heads/", spec.branch.as_str()].concat();
    let commit = outcome
        .ref_map
        .mappings
        .iter()
        .find(|m| m.remote.as_name().is_some_and(|n| n == wanted.as_bytes()))
        .and_then(|m| m.remote.as_id())
        .map(ToOwned::to_owned)
        .ok_or_else(|| GitError::NoSuchBranch {
            url: spec.url.clone(),
            branch: spec.branch.clone(),
        })?;
    Ok((repo, commit))
}

pub fn branch_head(repo: &gix::Repository, branch: &str) -> Result<gix::ObjectId, GitError> {
    let name = ["refs/heads/", branch].concat();
    repo.find_reference(name.as_str())
        .ok()
        .and_then(|mut r| r.peel_to_id().ok())
        .map(gix::Id::detach)
        .ok_or_else(|| GitError::NoSuchBranch {
            url: repo.path().display().to_string(),
            branch: branch.to_owned(),
        })
}

pub fn tree_files(
    repo: &gix::Repository,
    commit: gix::ObjectId,
) -> Result<Vec<TreeFile>, GitError> {
    let fail = |detail: String| GitError::Tree {
        commit: commit.to_hex().to_string(),
        detail,
    };
    let tree = repo
        .find_commit(commit)
        .map_err(|e| fail(e.to_string()))?
        .tree()
        .map_err(|e| fail(e.to_string()))?;
    let mut recorder = gix::traverse::tree::Recorder::default();
    tree.traverse()
        .breadthfirst(&mut recorder)
        .map_err(|e| fail(e.to_string()))?;
    let mut files = Vec::new();
    for entry in recorder.records {
        if !entry.mode.is_blob() {
            continue;
        }
        let path = entry
            .filepath
            .to_str()
            .map_err(|e| fail(e.to_string()))?
            .to_owned();
        if path == ".git" || path.starts_with(".git/") {
            continue;
        }
        let blob = repo.find_blob(entry.oid).map_err(|e| fail(e.to_string()))?;
        files.push(TreeFile {
            path,
            bytes: blob.data.clone(),
        });
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

#[cfg(test)]
pub(crate) mod fixture {
    use std::path::Path;

    use gix::bstr::BStr;

    pub(crate) struct Repo {
        pub(crate) repo: gix::Repository,
    }

    fn signature() -> gix::actor::SignatureRef<'static> {
        gix::actor::SignatureRef {
            name: BStr::new("engenho"),
            email: BStr::new("engenho@example.invalid"),
            time: "1700000000 +0000",
        }
    }

    impl Repo {
        pub(crate) fn init(dir: &Path) -> Self {
            Self {
                repo: gix::init_bare(dir).unwrap(),
            }
        }

        fn tree(&self, files: &[(&str, &str)]) -> gix::ObjectId {
            let mut dirs: std::collections::BTreeMap<&str, Vec<(&str, &str)>> =
                std::collections::BTreeMap::new();
            let mut entries = Vec::new();
            for (path, body) in files {
                match path.split_once('/') {
                    Some((dir, rest)) => dirs.entry(dir).or_default().push((rest, *body)),
                    None => {
                        let oid = self.repo.write_blob(body.as_bytes()).unwrap().detach();
                        entries.push(gix::objs::tree::Entry {
                            mode: gix::objs::tree::EntryKind::Blob.into(),
                            filename: (*path).into(),
                            oid,
                        });
                    }
                }
            }
            for (dir, inner) in dirs {
                let oid = self.tree(&inner);
                entries.push(gix::objs::tree::Entry {
                    mode: gix::objs::tree::EntryKind::Tree.into(),
                    filename: dir.into(),
                    oid,
                });
            }
            entries.sort();
            self.repo
                .write_object(gix::objs::Tree { entries })
                .unwrap()
                .detach()
        }

        pub(crate) fn commit(&self, branch: &str, files: &[(&str, &str)]) -> gix::ObjectId {
            let tree = self.tree(files);
            let reference = ["refs/heads/", branch].concat();
            let parents: Vec<gix::ObjectId> = super::branch_head(&self.repo, branch)
                .ok()
                .into_iter()
                .collect();
            self.repo
                .commit_as(
                    signature(),
                    signature(),
                    reference.as_str(),
                    "commit",
                    tree,
                    parents,
                )
                .unwrap()
                .detach()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_spec_names_its_branch_or_fluxs_default() {
        assert_eq!(
            spec_of(&json!({"url": "https://github.com/pleme-io/k8s", "ref": {"branch": "main"}})),
            Ok(GitSpec {
                url: "https://github.com/pleme-io/k8s".into(),
                branch: "main".into()
            })
        );
        assert_eq!(
            spec_of(&json!({"url": "https://h/r"})).unwrap().branch,
            "master"
        );
    }

    #[test]
    fn what_engenho_does_not_reconcile_is_a_typed_refusal() {
        let reason = |spec| spec_of(&spec).unwrap_err().reason;
        assert_eq!(reason(json!({})), Reason::InvalidSpec);
        assert_eq!(
            reason(json!({"url": "ssh://git@github.com/pleme-io/k8s"})),
            Reason::UnsupportedTransport
        );
        assert_eq!(
            reason(json!({"url": "https://h/r", "ref": {"tag": "v1"}})),
            Reason::UnsupportedRef
        );
        assert_eq!(
            reason(json!({"url": "https://h/r", "ref": {"semver": ">=1"}})),
            Reason::UnsupportedRef
        );
        assert_eq!(
            reason(json!({"url": "https://h/r", "verify": {"mode": "HEAD"}})),
            Reason::UnsupportedRef
        );
    }

    #[test]
    fn a_commits_tree_is_read_whole_and_its_revision_is_fluxs() {
        let dir = tempfile::tempdir().unwrap();
        let repo = fixture::Repo::init(dir.path());
        let first = repo.commit(
            "main",
            &[
                ("clusters/plo/kustomization.yaml", "resources: []\n"),
                ("README.md", "x"),
            ],
        );
        let files = tree_files(&repo.repo, first).unwrap();
        let paths: Vec<_> = files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, ["README.md", "clusters/plo/kustomization.yaml"]);
        assert_eq!(files[1].bytes, b"resources: []\n");
        assert_eq!(branch_head(&repo.repo, "main").unwrap(), first);
        let second = repo.commit("main", &[("a.yaml", "a")]);
        assert_ne!(first, second);
        assert_eq!(branch_head(&repo.repo, "main").unwrap(), second);
        let rev = revision("main", &second);
        assert_eq!(rev.len(), "main@sha1:".len() + 40);
        assert!(rev.starts_with("main@sha1:"));
        assert!(matches!(
            branch_head(&repo.repo, "absent"),
            Err(GitError::NoSuchBranch { .. })
        ));
    }
}

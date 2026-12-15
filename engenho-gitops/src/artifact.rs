use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use serde_json::{Value, json};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Artifact {
    pub digest: String,
    pub revision: String,
    pub path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeFile {
    pub path: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum ArtifactError {
    #[error("artifact path {0:?} leaves the artifact")]
    Escapes(String),
    #[error("artifact storage at {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
}

#[derive(Debug, Clone)]
pub struct ArtifactStore {
    root: PathBuf,
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> ArtifactError + '_ {
    move |source| ArtifactError::Io {
        path: path.to_owned(),
        source,
    }
}

fn safe(rel: &str) -> Result<PathBuf, ArtifactError> {
    let path = Path::new(rel);
    if rel.is_empty()
        || path
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(ArtifactError::Escapes(rel.to_owned()));
    }
    Ok(path.to_owned())
}

#[must_use]
pub fn digest(files: &[TreeFile]) -> String {
    let mut sorted: Vec<&TreeFile> = files.iter().collect();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    let mut hasher = blake3::Hasher::new();
    for file in sorted {
        hasher.update(&(file.path.len() as u64).to_le_bytes());
        hasher.update(file.path.as_bytes());
        hasher.update(&(file.bytes.len() as u64).to_le_bytes());
        hasher.update(&file.bytes);
    }
    ["blake3:", hasher.finalize().to_hex().as_str()].concat()
}

impl ArtifactStore {
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn dir_of(&self, digest: &str) -> PathBuf {
        self.root
            .join(digest.strip_prefix("blake3:").unwrap_or(digest))
    }

    #[must_use]
    pub fn existing(&self, digest: &str, revision: &str) -> Option<Artifact> {
        let path = self.dir_of(digest);
        path.is_dir().then(|| Artifact {
            digest: digest.to_owned(),
            revision: revision.to_owned(),
            path,
        })
    }

    pub fn store(&self, revision: &str, files: &[TreeFile]) -> Result<Artifact, ArtifactError> {
        let digest = digest(files);
        let path = self.dir_of(&digest);
        if path.is_dir() {
            return Ok(Artifact {
                digest,
                revision: revision.to_owned(),
                path,
            });
        }
        std::fs::create_dir_all(&self.root).map_err(io(&self.root))?;
        let staging = self.root.join([".staging-", &digest[7..]].concat());
        if staging.exists() {
            std::fs::remove_dir_all(&staging).map_err(io(&staging))?;
        }
        for file in files {
            let target = staging.join(safe(&file.path)?);
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).map_err(io(parent))?;
            }
            std::fs::write(&target, &file.bytes).map_err(io(&target))?;
        }
        std::fs::create_dir_all(&staging).map_err(io(&staging))?;
        match std::fs::rename(&staging, &path) {
            Ok(()) => {}
            Err(_) if path.is_dir() => {
                let _ = std::fs::remove_dir_all(&staging);
            }
            Err(e) => return Err(io(&path)(e)),
        }
        Ok(Artifact {
            digest,
            revision: revision.to_owned(),
            path,
        })
    }

    pub fn retain(&self, keep: &BTreeSet<String>) -> Result<usize, ArtifactError> {
        let entries = match std::fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(io(&self.root)(e)),
        };
        let keep: BTreeSet<&str> = keep
            .iter()
            .map(|d| d.strip_prefix("blake3:").unwrap_or(d))
            .collect();
        let mut removed = 0;
        for entry in entries {
            let entry = entry.map_err(io(&self.root))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if keep.contains(name.as_str()) {
                continue;
            }
            std::fs::remove_dir_all(entry.path()).map_err(io(&entry.path()))?;
            removed += 1;
        }
        Ok(removed)
    }
}

impl Artifact {
    #[must_use]
    pub fn to_status(&self, kind_plural: &str, namespace: &str, name: &str, now: &str) -> Value {
        let file = [
            self.digest.strip_prefix("blake3:").unwrap_or(&self.digest),
            ".tar.gz",
        ]
        .concat();
        json!({
            "path": ([kind_plural, "/", namespace, "/", name, "/", &file].concat()),
            "url": (["file://", &self.path.to_string_lossy()].concat()),
            "revision": self.revision,
            "digest": self.digest,
            "lastUpdateTime": now,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(path: &str, bytes: &str) -> TreeFile {
        TreeFile {
            path: path.into(),
            bytes: bytes.as_bytes().to_vec(),
        }
    }

    #[test]
    fn the_digest_is_the_content_not_the_order() {
        let a = [f("x/a.yaml", "1"), f("b.yaml", "2")];
        let b = [f("b.yaml", "2"), f("x/a.yaml", "1")];
        assert_eq!(digest(&a), digest(&b));
        assert_ne!(digest(&a), digest(&[f("x/a.yaml", "1"), f("b.yaml", "3")]));
        assert_ne!(digest(&[f("ab", "")]), digest(&[f("a", "b")]));
        assert!(digest(&a).starts_with("blake3:"));
    }

    #[test]
    fn storing_twice_is_one_directory_and_retain_removes_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let store = ArtifactStore::new(dir.path().join("artifacts"));
        let one = store
            .store("main@sha1:1", &[f("k/a.yaml", "a: 1\n")])
            .unwrap();
        let again = store
            .store("main@sha1:1", &[f("k/a.yaml", "a: 1\n")])
            .unwrap();
        assert_eq!(one.path, again.path);
        assert_eq!(
            std::fs::read_to_string(one.path.join("k/a.yaml")).unwrap(),
            "a: 1\n"
        );
        let two = store.store("main@sha1:2", &[f("b.yaml", "b")]).unwrap();
        assert_eq!(store.existing(&two.digest, "r").unwrap().path, two.path);
        let removed = store.retain(&BTreeSet::from([two.digest.clone()])).unwrap();
        assert_eq!(removed, 1);
        assert!(!one.path.exists());
        assert!(two.path.exists());
    }

    #[test]
    fn a_path_that_leaves_the_artifact_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let store = ArtifactStore::new(dir.path().to_owned());
        for bad in ["../x", "/etc/passwd", "a/../../b", ""] {
            assert!(
                matches!(
                    store.store("r", &[f(bad, "x")]),
                    Err(ArtifactError::Escapes(_))
                ),
                "{bad}"
            );
        }
    }
}

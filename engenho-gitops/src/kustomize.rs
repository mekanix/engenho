use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use base64::Engine as _;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::Digest as _;

use crate::conditions::Reason;

const KUSTOMIZATION_FILES: [&str; 3] = ["kustomization.yaml", "kustomization.yml", "Kustomization"];

const CLUSTER_SCOPED: [&str; 18] = [
    "Namespace",
    "Node",
    "PersistentVolume",
    "ClusterRole",
    "ClusterRoleBinding",
    "CustomResourceDefinition",
    "StorageClass",
    "PriorityClass",
    "IngressClass",
    "RuntimeClass",
    "CSIDriver",
    "CSINode",
    "VolumeSnapshotClass",
    "APIService",
    "MutatingWebhookConfiguration",
    "ValidatingWebhookConfiguration",
    "ValidatingAdmissionPolicy",
    "ValidatingAdmissionPolicyBinding",
];

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    #[error("{path}: {detail}")]
    Read { path: String, detail: String },
    #[error("{path}: {detail}")]
    Parse { path: String, detail: String },
    #[error("{path}: {feature} is not in engenho's kustomize subset")]
    Unsupported { path: String, feature: String },
    #[error("{path}: {detail}")]
    Invalid { path: String, detail: String },
}

impl BuildError {
    #[must_use]
    pub fn reason(&self) -> Reason {
        match self {
            Self::Unsupported { .. } => Reason::UnsupportedKustomize,
            Self::Read { .. } | Self::Parse { .. } | Self::Invalid { .. } => Reason::BuildFailed,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct File {
    #[serde(default)]
    api_version: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    metadata: Option<Value>,
    #[serde(default)]
    resources: Vec<String>,
    #[serde(default)]
    components: Vec<String>,
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    name_prefix: Option<String>,
    #[serde(default)]
    name_suffix: Option<String>,
    #[serde(default)]
    common_labels: BTreeMap<String, String>,
    #[serde(default)]
    labels: Vec<LabelSet>,
    #[serde(default)]
    common_annotations: BTreeMap<String, String>,
    #[serde(default)]
    patches: Vec<Patch>,
    #[serde(default)]
    patches_strategic_merge: Vec<String>,
    #[serde(default)]
    patches_json6902: Vec<Patch>,
    #[serde(default)]
    images: Vec<Image>,
    #[serde(default)]
    config_map_generator: Vec<Generator>,
    #[serde(default)]
    secret_generator: Vec<Generator>,
    #[serde(default)]
    generator_options: Option<GeneratorOptions>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct LabelSet {
    #[serde(default)]
    pairs: BTreeMap<String, String>,
    #[serde(default)]
    include_selectors: bool,
    #[serde(default)]
    include_templates: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Patch {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    patch: Option<String>,
    #[serde(default)]
    target: Option<Target>,
    #[serde(default)]
    options: Option<Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Target {
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    label_selector: Option<String>,
    #[serde(default)]
    annotation_selector: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Image {
    name: String,
    #[serde(default)]
    new_name: Option<String>,
    #[serde(default)]
    new_tag: Option<String>,
    #[serde(default)]
    digest: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Generator {
    name: String,
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    behavior: Option<String>,
    #[serde(default)]
    literals: Vec<String>,
    #[serde(default)]
    files: Vec<String>,
    #[serde(default)]
    envs: Vec<String>,
    #[serde(default, rename = "type")]
    secret_type: Option<String>,
    #[serde(default)]
    options: Option<GeneratorOptions>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct GeneratorOptions {
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
    #[serde(default)]
    disable_name_suffix_hash: Option<bool>,
}

struct Ctx<'a> {
    root: &'a Path,
}

fn rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

fn contained(root: &Path, base: &Path, entry: &str) -> Result<PathBuf, BuildError> {
    let mut out = base.to_owned();
    for component in Path::new(entry).components() {
        match component {
            Component::Normal(c) => out.push(c),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(BuildError::Invalid {
                    path: rel(root, base),
                    detail: [entry, " is an absolute path"].concat(),
                });
            }
        }
    }
    if !out.starts_with(root) {
        return Err(BuildError::Invalid {
            path: rel(root, base),
            detail: [entry, " leaves the source artifact"].concat(),
        });
    }
    Ok(out)
}

fn kustomization_file(dir: &Path) -> Option<PathBuf> {
    KUSTOMIZATION_FILES
        .iter()
        .map(|f| dir.join(f))
        .find(|p| p.is_file())
}

fn read(root: &Path, path: &Path) -> Result<String, BuildError> {
    std::fs::read_to_string(path).map_err(|e| BuildError::Read {
        path: rel(root, path),
        detail: e.to_string(),
    })
}

fn yaml_documents(root: &Path, path: &Path, text: &str) -> Result<Vec<Value>, BuildError> {
    let mut out = Vec::new();
    for de in serde_norway::Deserializer::from_str(text) {
        let yaml = <serde_norway::Value as serde::Deserialize>::deserialize(de).map_err(|e| {
            BuildError::Parse {
                path: rel(root, path),
                detail: e.to_string(),
            }
        })?;
        if yaml.is_null() {
            continue;
        }
        let value = serde_json::to_value(yaml).map_err(|e| BuildError::Parse {
            path: rel(root, path),
            detail: e.to_string(),
        })?;
        out.push(value);
    }
    Ok(out)
}

fn is_manifest(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("yaml" | "yml")
    )
}

fn looks_like_object(v: &Value) -> bool {
    v.get("apiVersion").and_then(Value::as_str).is_some()
        && v.get("kind").and_then(Value::as_str).is_some()
}

fn expand_lists(objects: Vec<Value>) -> Vec<Value> {
    let mut out = Vec::new();
    for object in objects {
        let is_list = object
            .get("kind")
            .and_then(Value::as_str)
            .is_some_and(|k| k.ends_with("List"))
            && object.get("items").is_some_and(Value::is_array);
        if is_list {
            if let Some(items) = object.get("items").and_then(Value::as_array) {
                out.extend(items.iter().cloned());
            }
        } else {
            out.push(object);
        }
    }
    out
}

pub fn build(root: &Path, path: &str) -> Result<Vec<Value>, BuildError> {
    let ctx = Ctx { root };
    let start = contained(root, root, path)?;
    if !start.is_dir() {
        return Err(BuildError::Read {
            path: path.to_owned(),
            detail: "kustomization path not found".to_owned(),
        });
    }
    ctx.dir(&start)
}

impl Ctx<'_> {
    fn dir(&self, dir: &Path) -> Result<Vec<Value>, BuildError> {
        match kustomization_file(dir) {
            Some(file) => self.kustomization(dir, &file),
            None => self.plain(dir),
        }
    }

    fn plain(&self, dir: &Path) -> Result<Vec<Value>, BuildError> {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
            .map_err(|e| BuildError::Read {
                path: rel(self.root, dir),
                detail: e.to_string(),
            })?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .collect();
        entries.sort();
        let mut out = Vec::new();
        for entry in entries {
            if entry.is_dir() {
                out.extend(self.dir(&entry)?);
            } else if is_manifest(&entry) {
                let text = read(self.root, &entry)?;
                out.extend(
                    yaml_documents(self.root, &entry, &text)?
                        .into_iter()
                        .filter(looks_like_object),
                );
            }
        }
        Ok(expand_lists(out))
    }

    fn unsupported(&self, file: &Path, feature: &str) -> BuildError {
        BuildError::Unsupported {
            path: rel(self.root, file),
            feature: feature.to_owned(),
        }
    }

    fn kustomization(&self, dir: &Path, file_path: &Path) -> Result<Vec<Value>, BuildError> {
        let text = read(self.root, file_path)?;
        let raw: Value = yaml_documents(self.root, file_path, &text)?
            .into_iter()
            .next()
            .unwrap_or_else(|| json!({}));
        let file: File = serde_json::from_value(raw).map_err(|e| {
            let detail = e.to_string();
            if detail.starts_with("unknown field") {
                let field = detail
                    .split('`')
                    .nth(1)
                    .unwrap_or("an unknown field")
                    .to_owned();
                self.unsupported(file_path, &field)
            } else {
                BuildError::Parse {
                    path: rel(self.root, file_path),
                    detail,
                }
            }
        })?;
        let _ = (&file.api_version, &file.metadata);
        if file.kind.as_deref() == Some("Component") {
            return Err(self.unsupported(file_path, "kind: Component"));
        }
        if !file.components.is_empty() {
            return Err(self.unsupported(file_path, "components"));
        }
        if file.name_prefix.as_deref().is_some_and(|p| !p.is_empty())
            || file.name_suffix.as_deref().is_some_and(|s| !s.is_empty())
        {
            return Err(self.unsupported(file_path, "namePrefix/nameSuffix"));
        }

        let mut objects = Vec::new();
        for resource in &file.resources {
            if resource.contains("://") || resource.starts_with("github.com/") {
                return Err(self.unsupported(file_path, "a remote resource"));
            }
            let target = contained(self.root, dir, resource)?;
            if target.is_dir() {
                match kustomization_file(&target) {
                    Some(nested) => objects.extend(self.kustomization(&target, &nested)?),
                    None => {
                        return Err(BuildError::Invalid {
                            path: rel(self.root, file_path),
                            detail: [resource.as_str(), " is a directory with no kustomization"]
                                .concat(),
                        });
                    }
                }
            } else {
                let text = read(self.root, &target)?;
                objects.extend(expand_lists(yaml_documents(self.root, &target, &text)?));
            }
        }

        let options = file.generator_options.clone().unwrap_or_default();
        let mut renames: Vec<(&'static str, String, String)> = Vec::new();
        for (kind, generators) in [
            ("ConfigMap", &file.config_map_generator),
            ("Secret", &file.secret_generator),
        ] {
            for generator in generators {
                let (object, original, renamed) = self.generate(
                    dir,
                    file_path,
                    kind,
                    generator,
                    &options,
                    file.namespace.as_deref(),
                )?;
                if original != renamed {
                    renames.push((kind, original, renamed));
                }
                objects.push(object);
            }
        }

        for patch in &file.patches_strategic_merge {
            let body = if patch.contains('\n')
                || (patch.contains(':') && !is_manifest(Path::new(patch)))
            {
                patch.clone()
            } else {
                read(self.root, &contained(self.root, dir, patch)?)?
            };
            for doc in yaml_documents(self.root, file_path, &body)? {
                self.strategic_by_identity(file_path, &mut objects, &doc)?;
            }
        }
        for patch in file.patches.iter().chain(&file.patches_json6902) {
            self.patch(dir, file_path, &mut objects, patch)?;
        }

        if let Some(namespace) = file.namespace.as_deref().filter(|n| !n.is_empty()) {
            let accounts: BTreeSet<(String, String)> = objects
                .iter()
                .filter(|o| kind_of(o) == "ServiceAccount")
                .map(|o| {
                    let text = |k: &str| o["metadata"][k].as_str().unwrap_or_default().to_owned();
                    (text("name"), text("namespace"))
                })
                .collect();
            for object in &mut objects {
                set_namespace(object, namespace, &accounts);
            }
        }

        for (key, value) in &file.common_labels {
            for object in &mut objects {
                add_label(object, key, value, true, true);
            }
        }
        for set in &file.labels {
            for (key, value) in &set.pairs {
                for object in &mut objects {
                    add_label(
                        object,
                        key,
                        value,
                        set.include_selectors,
                        set.include_selectors || set.include_templates,
                    );
                }
            }
        }
        for (key, value) in &file.common_annotations {
            for object in &mut objects {
                add_annotation(object, key, value);
            }
        }
        for image in &file.images {
            for object in &mut objects {
                set_image(object, image);
            }
        }
        for (kind, original, renamed) in &renames {
            for object in &mut objects {
                rename_reference(object, kind, original, renamed);
            }
        }
        Ok(objects)
    }

    fn generate(
        &self,
        dir: &Path,
        file_path: &Path,
        kind: &'static str,
        generator: &Generator,
        options: &GeneratorOptions,
        namespace: Option<&str>,
    ) -> Result<(Value, String, String), BuildError> {
        if generator.behavior.as_deref().is_some_and(|b| b != "create") {
            return Err(self.unsupported(file_path, "generator behavior other than create"));
        }
        let mut data: BTreeMap<String, String> = BTreeMap::new();
        for literal in &generator.literals {
            let (k, v) = literal.split_once('=').ok_or_else(|| BuildError::Invalid {
                path: rel(self.root, file_path),
                detail: ["literal ", literal.as_str(), " has no '='"].concat(),
            })?;
            data.insert(k.to_owned(), unquote(v).to_owned());
        }
        for entry in &generator.files {
            let (key, source) = match entry.split_once('=') {
                Some((k, s)) => (k.to_owned(), s),
                None => (
                    Path::new(entry)
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    entry.as_str(),
                ),
            };
            data.insert(key, read(self.root, &contained(self.root, dir, source)?)?);
        }
        for env in &generator.envs {
            let text = read(self.root, &contained(self.root, dir, env)?)?;
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                match line.split_once('=') {
                    Some((k, v)) => {
                        data.insert(k.trim().to_owned(), v.to_owned());
                    }
                    None => {
                        return Err(self.unsupported(file_path, "an env file line with no '='"));
                    }
                }
            }
        }
        let own = generator.options.clone().unwrap_or_default();
        let mut labels = options.labels.clone();
        labels.extend(own.labels.clone());
        let mut annotations = options.annotations.clone();
        annotations.extend(own.annotations.clone());
        let disable = own
            .disable_name_suffix_hash
            .or(options.disable_name_suffix_hash)
            .unwrap_or(false);

        let mut metadata = Map::new();
        metadata.insert("name".to_owned(), json!(generator.name));
        if let Some(ns) = generator.namespace.as_deref().or(namespace) {
            metadata.insert("namespace".to_owned(), json!(ns));
        }
        if !labels.is_empty() {
            metadata.insert("labels".to_owned(), json!(labels));
        }
        if !annotations.is_empty() {
            metadata.insert("annotations".to_owned(), json!(annotations));
        }
        let (mut object, hash_input) = if kind == "ConfigMap" {
            let object = json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": metadata, "data": data});
            let input = json!({"kind": "ConfigMap", "name": "", "data": data});
            (object, input)
        } else {
            let encoded: BTreeMap<String, String> = data
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        base64::engine::general_purpose::STANDARD.encode(v),
                    )
                })
                .collect();
            let secret_type = generator
                .secret_type
                .clone()
                .unwrap_or_else(|| "Opaque".to_owned());
            let object = json!({"apiVersion": "v1", "kind": "Secret", "type": secret_type, "metadata": metadata, "data": encoded});
            let input = json!({"kind": "Secret", "type": secret_type, "name": "", "data": encoded});
            (object, input)
        };
        let renamed = if disable {
            generator.name.clone()
        } else {
            [generator.name.as_str(), "-", &name_hash(&hash_input)].concat()
        };
        object["metadata"]["name"] = json!(renamed);
        Ok((object, generator.name.clone(), renamed))
    }

    fn strategic_by_identity(
        &self,
        file_path: &Path,
        objects: &mut [Value],
        patch: &Value,
    ) -> Result<(), BuildError> {
        let kind = patch.get("kind").and_then(Value::as_str);
        let name = patch.pointer("/metadata/name").and_then(Value::as_str);
        let namespace = patch.pointer("/metadata/namespace").and_then(Value::as_str);
        let (Some(kind), Some(name)) = (kind, name) else {
            return Err(BuildError::Invalid {
                path: rel(self.root, file_path),
                detail: "a strategic-merge patch names no kind and metadata.name".to_owned(),
            });
        };
        let mut hit = false;
        for object in objects.iter_mut() {
            let same = object.get("kind").and_then(Value::as_str) == Some(kind)
                && object.pointer("/metadata/name").and_then(Value::as_str) == Some(name)
                && namespace.is_none_or(|ns| {
                    object
                        .pointer("/metadata/namespace")
                        .and_then(Value::as_str)
                        == Some(ns)
                });
            if same {
                strategic_merge(object, patch)
                    .map_err(|feature| self.unsupported(file_path, feature))?;
                hit = true;
            }
        }
        if hit {
            Ok(())
        } else {
            Err(BuildError::Invalid {
                path: rel(self.root, file_path),
                detail: ["no resource matches the patch for ", kind, " ", name].concat(),
            })
        }
    }

    fn patch(
        &self,
        dir: &Path,
        file_path: &Path,
        objects: &mut [Value],
        patch: &Patch,
    ) -> Result<(), BuildError> {
        if patch.options.as_ref().is_some_and(|o| !o.is_null()) {
            return Err(self.unsupported(file_path, "patches[].options"));
        }
        let body = match (&patch.patch, &patch.path) {
            (Some(inline), None) => inline.clone(),
            (None, Some(path)) => read(self.root, &contained(self.root, dir, path)?)?,
            _ => {
                return Err(BuildError::Invalid {
                    path: rel(self.root, file_path),
                    detail: "a patch needs exactly one of patch and path".to_owned(),
                });
            }
        };
        let docs = yaml_documents(self.root, file_path, &body)?;
        let json_patch = docs.len() == 1 && docs[0].is_array();
        let Some(target) = &patch.target else {
            if json_patch {
                return Err(BuildError::Invalid {
                    path: rel(self.root, file_path),
                    detail: "a JSON 6902 patch needs a target".to_owned(),
                });
            }
            for doc in &docs {
                self.strategic_by_identity(file_path, objects, doc)?;
            }
            return Ok(());
        };
        if target.annotation_selector.is_some() {
            return Err(self.unsupported(file_path, "patches[].target.annotationSelector"));
        }
        let matcher = TargetMatcher::new(target).map_err(|detail| BuildError::Invalid {
            path: rel(self.root, file_path),
            detail,
        })?;
        for object in objects.iter_mut().filter(|o| matcher.matches(o)) {
            if json_patch {
                json6902(object, &docs[0]).map_err(|detail| BuildError::Invalid {
                    path: rel(self.root, file_path),
                    detail,
                })?;
            } else {
                for doc in &docs {
                    strategic_merge(object, doc)
                        .map_err(|feature| self.unsupported(file_path, feature))?;
                }
            }
        }
        Ok(())
    }
}

struct TargetMatcher<'a> {
    target: &'a Target,
    name: Option<regex::Regex>,
    namespace: Option<regex::Regex>,
    labels: Vec<(String, String)>,
}

fn anchored(pattern: &str) -> Result<regex::Regex, String> {
    regex::Regex::new(&["^(?:", pattern, ")$"].concat()).map_err(|e| e.to_string())
}

impl<'a> TargetMatcher<'a> {
    fn new(target: &'a Target) -> Result<Self, String> {
        let labels = match target.label_selector.as_deref() {
            None | Some("") => Vec::new(),
            Some(selector) => selector
                .split(',')
                .map(|term| {
                    term.split_once('=')
                        .map(|(k, v)| {
                            (
                                k.trim().to_owned(),
                                v.trim_start_matches('=').trim().to_owned(),
                            )
                        })
                        .ok_or_else(|| ["label selector term ", term, " is not k=v"].concat())
                })
                .collect::<Result<_, _>>()?,
        };
        Ok(Self {
            target,
            name: target.name.as_deref().map(anchored).transpose()?,
            namespace: target.namespace.as_deref().map(anchored).transpose()?,
            labels,
        })
    }

    fn matches(&self, object: &Value) -> bool {
        let text = |p: &str| object.pointer(p).and_then(Value::as_str).unwrap_or("");
        let api_version = text("/apiVersion");
        let (group, version) = api_version.rsplit_once('/').unwrap_or(("", api_version));
        self.target
            .kind
            .as_deref()
            .is_none_or(|k| k == text("/kind"))
            && self.target.group.as_deref().is_none_or(|g| g == group)
            && self.target.version.as_deref().is_none_or(|v| v == version)
            && self
                .name
                .as_ref()
                .is_none_or(|r| r.is_match(text("/metadata/name")))
            && self
                .namespace
                .as_ref()
                .is_none_or(|r| r.is_match(text("/metadata/namespace")))
            && self.labels.iter().all(|(k, v)| {
                object
                    .pointer("/metadata/labels")
                    .and_then(|l| l.get(k))
                    .and_then(Value::as_str)
                    == Some(v.as_str())
            })
    }
}

fn unquote(v: &str) -> &str {
    if v.len() >= 2
        && (v.starts_with('"') && v.ends_with('"') || v.starts_with('\'') && v.ends_with('\''))
    {
        &v[1..v.len() - 1]
    } else {
        v
    }
}

fn go_json(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            out.push('{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                go_string(k, out);
                out.push(':');
                go_json(&map[k], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                go_json(item, out);
            }
            out.push(']');
        }
        Value::String(s) => go_string(s, out),
        other => out.push_str(&other.to_string()),
    }
}

fn go_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                out.push_str(&format!("\\u{:04x}", u32::from(c)));
            }
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn name_hash(input: &Value) -> String {
    let mut encoded = String::new();
    go_json(input, &mut encoded);
    let digest = sha2::Sha256::digest(encoded.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    hex[..10]
        .chars()
        .map(|c| match c {
            '0' => 'g',
            '1' => 'h',
            '3' => 'k',
            'a' => 'm',
            'e' => 't',
            other => other,
        })
        .collect()
}

fn kind_of(object: &Value) -> &str {
    object.get("kind").and_then(Value::as_str).unwrap_or("")
}

fn set_namespace(object: &mut Value, namespace: &str, accounts: &BTreeSet<(String, String)>) {
    let kind = kind_of(object).to_owned();
    if matches!(kind.as_str(), "RoleBinding" | "ClusterRoleBinding")
        && let Some(subjects) = object.get_mut("subjects").and_then(Value::as_array_mut)
    {
        for subject in subjects {
            let text = |k: &str| subject.get(k).and_then(Value::as_str).map(str::to_owned);
            let (Some(name), Some(current)) = (text("name"), text("namespace")) else {
                continue;
            };
            let declared_here = accounts.contains(&(name.clone(), current));
            if text("kind").as_deref() == Some("ServiceAccount")
                && (name == "default" || declared_here)
            {
                subject["namespace"] = json!(namespace);
            }
        }
    }
    if CLUSTER_SCOPED.contains(&kind.as_str()) {
        return;
    }
    if let Some(meta) = object.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.insert("namespace".to_owned(), json!(namespace));
    }
}

fn map_at<'v>(object: &'v mut Value, path: &[&str]) -> Option<&'v mut Map<String, Value>> {
    let mut cursor = object;
    for key in path {
        let map = cursor.as_object_mut()?;
        cursor = map.entry((*key).to_owned()).or_insert_with(|| json!({}));
        if cursor.is_null() {
            *cursor = json!({});
        }
    }
    cursor.as_object_mut()
}

fn exists(object: &Value, path: &[&str]) -> bool {
    path.iter().try_fold(object, |v, k| v.get(*k)).is_some()
}

const WORKLOADS: [&str; 4] = ["Deployment", "ReplicaSet", "DaemonSet", "StatefulSet"];

fn add_label(object: &mut Value, key: &str, value: &str, selectors: bool, templates: bool) {
    let kind = kind_of(object).to_owned();
    if let Some(labels) = map_at(object, &["metadata", "labels"]) {
        labels.insert(key.to_owned(), json!(value));
    }
    let workload = WORKLOADS.contains(&kind.as_str());
    if selectors {
        if workload {
            if let Some(m) = map_at(object, &["spec", "selector", "matchLabels"]) {
                m.insert(key.to_owned(), json!(value));
            }
        } else if matches!(kind.as_str(), "Service" | "ReplicationController")
            && let Some(m) = map_at(object, &["spec", "selector"])
        {
            m.insert(key.to_owned(), json!(value));
        }
    }
    if templates {
        let paths: &[&[&str]] = match kind.as_str() {
            "Deployment"
            | "ReplicaSet"
            | "DaemonSet"
            | "StatefulSet"
            | "Job"
            | "ReplicationController" => &[&["spec", "template", "metadata", "labels"]],
            "CronJob" => &[
                &["spec", "jobTemplate", "metadata", "labels"],
                &[
                    "spec",
                    "jobTemplate",
                    "spec",
                    "template",
                    "metadata",
                    "labels",
                ],
            ],
            _ => &[],
        };
        for path in paths {
            if exists(object, &path[..path.len() - 2])
                && let Some(m) = map_at(object, path)
            {
                m.insert(key.to_owned(), json!(value));
            }
        }
    }
}

fn add_annotation(object: &mut Value, key: &str, value: &str) {
    let kind = kind_of(object).to_owned();
    if let Some(m) = map_at(object, &["metadata", "annotations"]) {
        m.insert(key.to_owned(), json!(value));
    }
    let paths: &[&[&str]] = match kind.as_str() {
        "Deployment"
        | "ReplicaSet"
        | "DaemonSet"
        | "StatefulSet"
        | "Job"
        | "ReplicationController" => &[&["spec", "template", "metadata", "annotations"]],
        "CronJob" => &[
            &["spec", "jobTemplate", "metadata", "annotations"],
            &[
                "spec",
                "jobTemplate",
                "spec",
                "template",
                "metadata",
                "annotations",
            ],
        ],
        _ => &[],
    };
    for path in paths {
        if exists(object, &path[..path.len() - 2])
            && let Some(m) = map_at(object, path)
        {
            m.insert(key.to_owned(), json!(value));
        }
    }
}

fn image_name(image: &str) -> &str {
    let without_digest = image.split('@').next().unwrap_or(image);
    match without_digest.rfind(':') {
        Some(i) if !without_digest[i..].contains('/') => &without_digest[..i],
        _ => without_digest,
    }
}

fn image_tag(image: &str) -> Option<&str> {
    let without_digest = image.split('@').next().unwrap_or(image);
    without_digest
        .rfind(':')
        .filter(|i| !without_digest[*i..].contains('/'))
        .map(|i| &without_digest[i + 1..])
}

fn set_image(object: &mut Value, image: &Image) {
    match object {
        Value::Object(map) => {
            for (key, value) in map.iter_mut() {
                if matches!(
                    key.as_str(),
                    "containers" | "initContainers" | "ephemeralContainers"
                ) && let Some(list) = value.as_array_mut()
                {
                    for container in list {
                        let Some(current) = container.get("image").and_then(Value::as_str) else {
                            continue;
                        };
                        if image_name(current) != image.name {
                            continue;
                        }
                        let name = image.new_name.as_deref().unwrap_or(&image.name);
                        let next = if let Some(digest) = &image.digest {
                            [name, "@", digest].concat()
                        } else if let Some(tag) = &image.new_tag {
                            [name, ":", tag].concat()
                        } else if let Some(tag) = image_tag(current) {
                            [name, ":", tag].concat()
                        } else {
                            name.to_owned()
                        };
                        container["image"] = json!(next);
                    }
                } else {
                    set_image(value, image);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                set_image(item, image);
            }
        }
        _ => {}
    }
}

fn rename_reference(object: &mut Value, kind: &str, from: &str, to: &str) {
    let rename = |v: &mut Value, key: &str| {
        if v.get(key).and_then(Value::as_str) == Some(from) {
            v[key] = json!(to);
        }
    };
    match object {
        Value::Object(map) => {
            for (key, value) in map.iter_mut() {
                match (kind, key.as_str()) {
                    ("ConfigMap", "configMap" | "configMapRef" | "configMapKeyRef")
                    | ("Secret", "secretRef" | "secretKeyRef") => rename(value, "name"),
                    ("Secret", "secret") => rename(value, "secretName"),
                    ("Secret", "imagePullSecrets") => {
                        if let Some(list) = value.as_array_mut() {
                            for item in list {
                                rename(item, "name");
                            }
                        }
                    }
                    _ => {}
                }
                rename_reference(value, kind, from, to);
            }
        }
        Value::Array(items) => {
            for item in items {
                rename_reference(item, kind, from, to);
            }
        }
        _ => {}
    }
}

fn merge_key(field: &str, items: &[Value]) -> Option<&'static str> {
    let has = |k: &str| items.iter().all(|i| i.get(k).is_some());
    match field {
        "containers"
        | "initContainers"
        | "ephemeralContainers"
        | "env"
        | "volumes"
        | "imagePullSecrets" => has("name").then_some("name"),
        "volumeMounts" => has("mountPath").then_some("mountPath"),
        "ports" if has("containerPort") => Some("containerPort"),
        "ports" if has("port") => Some("port"),
        _ => None,
    }
}

fn strategic_merge(target: &mut Value, patch: &Value) -> Result<(), &'static str> {
    merge_into(target, patch, "")
}

fn merge_into(target: &mut Value, patch: &Value, field: &str) -> Result<(), &'static str> {
    match (target, patch) {
        (Value::Object(t), Value::Object(p)) => {
            for (key, value) in p {
                if key.starts_with('$') {
                    return Err(
                        "strategic-merge directives ($patch, $setElementOrder, $retainKeys)",
                    );
                }
                if value.is_null() {
                    t.remove(key);
                    continue;
                }
                match t.get_mut(key) {
                    Some(existing) => merge_into(existing, value, key)?,
                    None => {
                        t.insert(key.clone(), value.clone());
                    }
                }
            }
            Ok(())
        }
        (Value::Array(t), Value::Array(p)) => {
            if p.iter().any(|i| i.get("$patch").is_some()) {
                return Err("strategic-merge directives ($patch, $setElementOrder, $retainKeys)");
            }
            let key = merge_key(field, p).filter(|k| t.iter().all(|i| i.get(*k).is_some()));
            match key {
                Some(key) => {
                    for item in p {
                        match t.iter_mut().find(|e| e.get(key) == item.get(key)) {
                            Some(existing) => merge_into(existing, item, "")?,
                            None => t.push(item.clone()),
                        }
                    }
                }
                None => *t = p.clone(),
            }
            Ok(())
        }
        (t, p) => {
            *t = p.clone();
            Ok(())
        }
    }
}

fn pointer_tokens(path: &str) -> Result<Vec<String>, String> {
    if path.is_empty() {
        return Ok(Vec::new());
    }
    let rest = path
        .strip_prefix('/')
        .ok_or_else(|| ["json patch path ", path, " does not start with /"].concat())?;
    Ok(rest
        .split('/')
        .map(|t| t.replace("~1", "/").replace("~0", "~"))
        .collect())
}

fn parent_of<'v>(doc: &'v mut Value, tokens: &[String]) -> Result<&'v mut Value, String> {
    let mut cursor = doc;
    for token in tokens {
        cursor = match cursor {
            Value::Object(m) => m
                .get_mut(token)
                .ok_or_else(|| ["json patch: no ", token.as_str()].concat())?,
            Value::Array(a) => {
                let i: usize = token
                    .parse()
                    .map_err(|_| ["json patch: bad index ", token.as_str()].concat())?;
                a.get_mut(i)
                    .ok_or_else(|| ["json patch: no index ", token.as_str()].concat())?
            }
            _ => return Err(["json patch: cannot descend into ", token.as_str()].concat()),
        };
    }
    Ok(cursor)
}

fn remove_at(doc: &mut Value, path: &str) -> Result<Value, String> {
    let tokens = pointer_tokens(path)?;
    let (last, parents) = tokens
        .split_last()
        .ok_or_else(|| "json patch: cannot remove the whole document".to_owned())?;
    match parent_of(doc, parents)? {
        Value::Object(m) => m
            .remove(last)
            .ok_or_else(|| ["json patch: no ", last.as_str()].concat()),
        Value::Array(a) => {
            let i: usize = last
                .parse()
                .map_err(|_| ["json patch: bad index ", last.as_str()].concat())?;
            if i < a.len() {
                Ok(a.remove(i))
            } else {
                Err(["json patch: no index ", last.as_str()].concat())
            }
        }
        _ => Err("json patch: parent is not a container".to_owned()),
    }
}

fn add_at(doc: &mut Value, path: &str, value: Value, replace: bool) -> Result<(), String> {
    let tokens = pointer_tokens(path)?;
    let Some((last, parents)) = tokens.split_last() else {
        *doc = value;
        return Ok(());
    };
    match parent_of(doc, parents)? {
        Value::Object(m) => {
            m.insert(last.clone(), value);
            Ok(())
        }
        Value::Array(a) => {
            if last == "-" {
                a.push(value);
                return Ok(());
            }
            let i: usize = last
                .parse()
                .map_err(|_| ["json patch: bad index ", last.as_str()].concat())?;
            if replace {
                let slot = a
                    .get_mut(i)
                    .ok_or_else(|| ["json patch: no index ", last.as_str()].concat())?;
                *slot = value;
            } else if i <= a.len() {
                a.insert(i, value);
            } else {
                return Err(["json patch: index ", last.as_str(), " is past the end"].concat());
            }
            Ok(())
        }
        _ => Err("json patch: parent is not a container".to_owned()),
    }
}

fn json6902(doc: &mut Value, ops: &Value) -> Result<(), String> {
    let ops = ops.as_array().ok_or("json patch is not a list")?;
    for op in ops {
        let name = op.get("op").and_then(Value::as_str).unwrap_or("");
        let path = op.get("path").and_then(Value::as_str).unwrap_or("");
        let value = || {
            op.get("value")
                .cloned()
                .ok_or_else(|| ["json patch: ", name, " needs a value"].concat())
        };
        let from = || {
            op.get("from")
                .and_then(Value::as_str)
                .ok_or_else(|| ["json patch: ", name, " needs from"].concat())
        };
        match name {
            "add" => add_at(doc, path, value()?, false)?,
            "replace" => {
                let tokens = pointer_tokens(path)?;
                if let Some((last, parents)) = tokens.split_last()
                    && let Value::Object(m) = parent_of(doc, parents)?
                    && !m.contains_key(last)
                {
                    return Err(["json patch: replace of absent ", path].concat());
                }
                add_at(doc, path, value()?, true)?;
            }
            "remove" => {
                remove_at(doc, path)?;
            }
            "move" => {
                let moved = remove_at(doc, from()?)?;
                add_at(doc, path, moved, false)?;
            }
            "copy" => {
                let copied = doc
                    .pointer(from()?)
                    .cloned()
                    .ok_or_else(|| "json patch: copy from an absent path".to_owned())?;
                add_at(doc, path, copied, false)?;
            }
            "test" => {
                if doc.pointer(path) != Some(&value()?) {
                    return Err(["json patch: test failed at ", path].concat());
                }
            }
            other => return Err(["json patch: unknown op ", other].concat()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (path, body) in files {
            let p = dir.path().join(path);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        }
        dir
    }

    fn names(objects: &[Value]) -> Vec<String> {
        objects
            .iter()
            .map(|o| {
                [
                    o["kind"].as_str().unwrap(),
                    "/",
                    o["metadata"]["namespace"].as_str().unwrap_or(""),
                    "/",
                    o["metadata"]["name"].as_str().unwrap(),
                ]
                .concat()
            })
            .collect()
    }

    const CM: &str = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\ndata:\n  k: v\n";
    const DEPLOY: &str = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  selector:\n    matchLabels:\n      app: web\n  template:\n    metadata:\n      labels:\n        app: web\n    spec:\n      containers:\n      - name: web\n        image: nginx:1.25\n        env:\n        - name: A\n          value: \"1\"\n";

    #[test]
    fn a_directory_without_a_kustomization_is_every_manifest_in_it() {
        let dir = tree(&[
            ("c/a.yaml", CM),
            (
                "c/sub/b.yml",
                "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: n\n",
            ),
            ("c/README.md", "x"),
            ("c/values.yaml", "replicas: 3\n"),
        ]);
        let objects = build(dir.path(), "./c").unwrap();
        assert_eq!(names(&objects), ["ConfigMap//a", "Namespace//n"]);
    }

    #[test]
    fn an_empty_kustomization_builds_nothing() {
        let dir = tree(&[(
            "clusters/plo/kustomization.yaml",
            "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources: []\n",
        )]);
        assert!(build(dir.path(), "clusters/plo").unwrap().is_empty());
    }

    #[test]
    fn resources_nest_and_namespace_labels_annotations_and_images_apply() {
        let dir = tree(&[
            (
                "app/kustomization.yaml",
                "resources:\n- deploy.yaml\n- base\nnamespace: shop\ncommonLabels:\n  team: a\nlabels:\n- pairs:\n    tier: front\ncommonAnnotations:\n  owner: me\nimages:\n- name: nginx\n  newTag: \"1.27\"\n",
            ),
            ("app/deploy.yaml", DEPLOY),
            ("app/base/kustomization.yaml", "resources:\n- cm.yaml\n"),
            ("app/base/cm.yaml", CM),
        ]);
        let objects = build(dir.path(), "app").unwrap();
        assert_eq!(names(&objects), ["Deployment/shop/web", "ConfigMap/shop/a"]);
        let d = &objects[0];
        assert_eq!(d["metadata"]["labels"]["team"], "a");
        assert_eq!(d["metadata"]["labels"]["tier"], "front");
        assert_eq!(d["spec"]["selector"]["matchLabels"]["team"], "a");
        assert!(d["spec"]["selector"]["matchLabels"].get("tier").is_none());
        assert_eq!(d["spec"]["template"]["metadata"]["labels"]["team"], "a");
        assert!(
            d["spec"]["template"]["metadata"]["labels"]
                .get("tier")
                .is_none()
        );
        assert_eq!(d["metadata"]["annotations"]["owner"], "me");
        assert_eq!(
            d["spec"]["template"]["metadata"]["annotations"]["owner"],
            "me"
        );
        assert_eq!(
            d["spec"]["template"]["spec"]["containers"][0]["image"],
            "nginx:1.27"
        );
        assert_eq!(objects[1]["metadata"]["labels"]["team"], "a");
    }

    #[test]
    fn patches_merge_by_name_and_json_patches_apply_to_their_target() {
        let dir = tree(&[
            (
                "k/kustomization.yaml",
                "resources:\n- deploy.yaml\npatches:\n- patch: |-\n    apiVersion: apps/v1\n    kind: Deployment\n    metadata:\n      name: web\n    spec:\n      template:\n        spec:\n          containers:\n          - name: web\n            env:\n            - name: B\n              value: \"2\"\n- target:\n    kind: Deployment\n    name: w.*\n  patch: |-\n    - op: replace\n      path: /spec/replicas\n      value: 2\n    - op: add\n      path: /metadata/labels\n      value: {x: y}\n",
            ),
            (
                "k/deploy.yaml",
                &DEPLOY.replace("spec:\n  selector", "spec:\n  replicas: 1\n  selector"),
            ),
        ]);
        let objects = build(dir.path(), "k").unwrap();
        let d = &objects[0];
        let env = d["spec"]["template"]["spec"]["containers"][0]["env"]
            .as_array()
            .unwrap();
        assert_eq!(env.len(), 2);
        assert_eq!(env[1]["name"], "B");
        assert_eq!(
            d["spec"]["template"]["spec"]["containers"][0]["image"],
            "nginx:1.25"
        );
        assert_eq!(d["spec"]["replicas"], 2);
        assert_eq!(d["metadata"]["labels"]["x"], "y");
    }

    #[test]
    fn a_generated_config_map_gets_kustomizes_hash_and_its_references_follow() {
        let dir = tree(&[
            ("g/kustomization.yaml", "resources:\n- deploy.yaml\nconfigMapGenerator:\n- name: conf\n  literals:\n  - a=b\n"),
            ("g/deploy.yaml", &DEPLOY.replace("        env:\n", "        envFrom:\n        - configMapRef:\n            name: conf\n        env:\n")),
        ]);
        let objects = build(dir.path(), "g").unwrap();
        let cm = objects.iter().find(|o| o["kind"] == "ConfigMap").unwrap();
        assert_eq!(cm["metadata"]["name"], "conf-4h2mbtbbt6");
        assert_eq!(cm["data"]["a"], "b");
        let d = objects.iter().find(|o| o["kind"] == "Deployment").unwrap();
        assert_eq!(
            d["spec"]["template"]["spec"]["containers"][0]["envFrom"][0]["configMapRef"]["name"],
            "conf-4h2mbtbbt6"
        );
    }

    #[test]
    fn generator_hashes_match_kubectl_kustomize_including_gos_html_escaping() {
        let dir = tree(&[(
            "g/kustomization.yaml",
            "configMapGenerator:\n- name: c2\n  literals:\n  - x=<a>&b\n  - y=1\nsecretGenerator:\n- name: sec\n  literals:\n  - p=<x>&\n",
        )]);
        let objects = build(dir.path(), "g").unwrap();
        assert_eq!(
            names(&objects),
            ["ConfigMap//c2-dtfbktf2db", "Secret//sec-gkm7kkcd4t"]
        );
        assert_eq!(objects[1]["data"]["p"], "PHg+Jg==");
        assert_eq!(objects[1]["type"], "Opaque");
    }

    #[test]
    fn what_is_outside_the_subset_is_a_typed_refusal_not_a_partial_build() {
        for (body, feature) in [
            ("resources: []\nhelmCharts:\n- name: x\n", "helmCharts"),
            ("resources: []\nreplacements: []\n", "replacements"),
            ("resources: []\ncomponents:\n- ../c\n", "components"),
            ("resources: []\nnamePrefix: p-\n", "namePrefix/nameSuffix"),
            (
                "resources:\n- https://example.com/x.yaml\n",
                "a remote resource",
            ),
        ] {
            let dir = tree(&[("k/kustomization.yaml", body)]);
            let err = build(dir.path(), "k").unwrap_err();
            assert_eq!(err.reason(), Reason::UnsupportedKustomize, "{body}");
            assert!(
                matches!(&err, BuildError::Unsupported { feature: f, .. } if f == feature),
                "{err}"
            );
        }
    }

    #[test]
    fn a_path_that_leaves_the_artifact_is_refused() {
        let dir = tree(&[(
            "k/kustomization.yaml",
            "resources:\n- ../../../etc/passwd\n",
        )]);
        assert!(matches!(
            build(dir.path(), "k"),
            Err(BuildError::Invalid { .. })
        ));
        assert!(matches!(
            build(dir.path(), "../.."),
            Err(BuildError::Invalid { .. })
        ));
        assert!(matches!(
            build(dir.path(), "absent"),
            Err(BuildError::Read { .. })
        ));
    }

    #[test]
    fn cluster_scoped_kinds_keep_no_namespace() {
        let dir = tree(&[
            (
                "k/kustomization.yaml",
                "namespace: x\nresources:\n- r.yaml\n",
            ),
            (
                "k/r.yaml",
                "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: x\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: b\nsubjects:\n- kind: ServiceAccount\n  name: s\n  namespace: other\nroleRef:\n  kind: ClusterRole\n  name: r\n  apiGroup: rbac.authorization.k8s.io\n",
            ),
        ]);
        let objects = build(dir.path(), "k").unwrap();
        assert_eq!(names(&objects), ["Namespace//x", "ClusterRoleBinding//b"]);
        assert_eq!(objects[1]["subjects"][0]["namespace"], "other");
    }

    #[test]
    fn subjects_follow_the_namespace_as_kubectl_kustomize_moves_them() {
        let dir = tree(&[
            (
                "k/kustomization.yaml",
                "namespace: x\nresources:\n- r.yaml\n",
            ),
            (
                "k/r.yaml",
                "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: s\n  namespace: other\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: b\nsubjects:\n- kind: ServiceAccount\n  name: s\n  namespace: other\n- kind: ServiceAccount\n  name: default\n  namespace: zzz\n- kind: ServiceAccount\n  name: t\n  namespace: other\n- kind: ServiceAccount\n  name: n\nroleRef:\n  kind: ClusterRole\n  name: r\n  apiGroup: rbac.authorization.k8s.io\n",
            ),
        ]);
        let objects = build(dir.path(), "k").unwrap();
        let subjects = &objects[1]["subjects"];
        assert_eq!(subjects[0]["namespace"], "x");
        assert_eq!(subjects[1]["namespace"], "x");
        assert_eq!(subjects[2]["namespace"], "other");
        assert!(subjects[3].get("namespace").is_none());
    }
}

//! What a Pod declares for its sandbox rather than for any one container, and
//! the registry credential a container's image is pulled with.
//!
//! Read once from the Pod by the kubelet and carried on every
//! [`crate::backend::ContainerSpec`] as data, so a backend that builds a
//! sandbox (CRI's `RunPodSandbox`) has the whole pod's answer at the first
//! container, and a backend that has no sandbox reads none of it.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// One `containers[].ports[]` entry that declares a `hostPort`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostPort {
    /// `containerPort`.
    pub container_port: i32,
    /// `hostPort`.
    pub host_port: i32,
    /// `protocol`, upper case; `TCP` when absent.
    pub protocol: String,
    /// `hostIP`; empty binds every host address.
    pub host_ip: String,
}

/// `spec.dnsConfig`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodDnsConfig {
    /// `nameservers`.
    pub nameservers: Vec<String>,
    /// `searches`.
    pub searches: Vec<String>,
    /// `options`, each as `name` or `name:value`, the form resolv.conf takes.
    pub options: Vec<String>,
}

impl PodDnsConfig {
    /// Whether the pod states any DNS setting of its own.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nameservers.is_empty() && self.searches.is_empty() && self.options.is_empty()
    }

    /// The servers, searches and options a resolv.conf names.
    #[must_use]
    pub fn from_resolv_conf(text: &str) -> Self {
        let mut out = Self::default();
        for line in text.lines() {
            let line = line.split(['#', ';']).next().unwrap_or("");
            let mut words = line.split_whitespace();
            match words.next() {
                Some("nameserver") => out.nameservers.extend(words.next().map(str::to_string)),
                Some("search" | "domain") => {
                    out.searches = words.map(str::to_string).collect();
                }
                Some("options") => out.options.extend(words.map(str::to_string)),
                _ => {}
            }
        }
        out
    }
}

/// The pod-level facts a sandbox is built from.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodSandboxSpec {
    /// `spec.hostname`.
    pub hostname: Option<String>,
    /// `spec.dnsPolicy`; `ClusterFirst` when absent.
    pub dns_policy: String,
    /// `spec.dnsConfig`.
    pub dns: PodDnsConfig,
    /// Every container's `ports[]` entries that declare a `hostPort`.
    pub host_ports: Vec<HostPort>,
    /// `spec.securityContext.sysctls`, name to value.
    pub sysctls: BTreeMap<String, String>,
}

impl PodSandboxSpec {
    /// Read a Pod's sandbox-level declarations.
    #[must_use]
    pub fn of_pod(pod: &Value) -> Self {
        let spec = pod.get("spec");
        let text = |v: Option<&Value>| v.and_then(Value::as_str).map(str::to_string);
        let strings = |v: Option<&Value>| -> Vec<String> {
            v.and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        };
        let dns_config = spec.and_then(|s| s.get("dnsConfig"));
        let options = dns_config
            .and_then(|d| d.get("options"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|o| {
                let name = o.get("name").and_then(Value::as_str)?;
                Some(match o.get("value").and_then(Value::as_str) {
                    Some(value) => format!("{name}:{value}"),
                    None => name.to_string(),
                })
            })
            .collect();
        let mut host_ports = Vec::new();
        for key in ["initContainers", "containers"] {
            for c in spec
                .and_then(|s| s.get(key))
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                for p in c
                    .get("ports")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let port = |k: &str| {
                        p.get(k)
                            .and_then(Value::as_i64)
                            .and_then(|n| i32::try_from(n).ok())
                    };
                    let (Some(container_port), Some(host_port)) =
                        (port("containerPort"), port("hostPort"))
                    else {
                        continue;
                    };
                    if host_port <= 0 {
                        continue;
                    }
                    host_ports.push(HostPort {
                        container_port,
                        host_port,
                        protocol: text(p.get("protocol"))
                            .map_or_else(|| "TCP".to_string(), |s| s.to_ascii_uppercase()),
                        host_ip: text(p.get("hostIP")).unwrap_or_default(),
                    });
                }
            }
        }
        let sysctls = spec
            .and_then(|s| s.get("securityContext"))
            .and_then(|s| s.get("sysctls"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|e| {
                Some((
                    e.get("name")?.as_str()?.to_string(),
                    e.get("value")?.as_str()?.to_string(),
                ))
            })
            .collect();
        Self {
            hostname: text(spec.and_then(|s| s.get("hostname"))).filter(|h| !h.is_empty()),
            dns_policy: text(spec.and_then(|s| s.get("dnsPolicy")))
                .unwrap_or_else(|| "ClusterFirst".to_string()),
            dns: PodDnsConfig {
                nameservers: strings(dns_config.and_then(|d| d.get("nameservers"))),
                searches: strings(dns_config.and_then(|d| d.get("searches"))),
                options,
            },
            host_ports,
            sysctls,
        }
    }
}

/// The registry credential an image is pulled with, from a pod's
/// `imagePullSecrets`.
///
/// Never serialized and never printed: a spec is logged and persisted, and a
/// credential in either is a leak.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct RegistryAuth {
    /// The registry the credential was declared for.
    pub server: String,
    /// `username`.
    pub username: String,
    /// `password`.
    pub password: String,
    /// `auth`: base64 of `username:password`, as the docker config states it.
    pub auth: String,
}

impl std::fmt::Debug for RegistryAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistryAuth")
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

/// The registry host an image reference is pulled from: the first path
/// component when it names a host (has a `.` or `:`, or is `localhost`),
/// else Docker Hub.
#[must_use]
pub fn registry_of(image: &str) -> String {
    match image.split_once('/') {
        Some((first, _)) if first.contains('.') || first.contains(':') || first == "localhost" => {
            first.to_string()
        }
        _ => "docker.io".to_string(),
    }
}

fn normalize_registry(key: &str) -> String {
    let key = key
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let host = key.split('/').next().unwrap_or(key);
    match host {
        "index.docker.io" | "registry-1.docker.io" => "docker.io".to_string(),
        other => other.to_string(),
    }
}

/// The credential for `image` among the pod's pull secrets, in
/// `imagePullSecrets` order; the first secret that names the image's
/// registry wins, as upstream's keyring does.
///
/// `secrets` are the Secret objects as stored, `data` base64-encoded; both
/// `kubernetes.io/dockerconfigjson` (`.dockerconfigjson`, an `auths` map)
/// and the legacy `kubernetes.io/dockercfg` (`.dockercfg`, the map itself)
/// are read.
#[must_use]
pub fn pull_auth_for(image: &str, secrets: &[&Value]) -> Option<RegistryAuth> {
    use base64::Engine as _;
    let want = registry_of(image);
    for secret in secrets {
        let data = secret.get("data");
        for (key, nested) in [(".dockerconfigjson", true), (".dockercfg", false)] {
            let Some(raw) = data.and_then(|d| d.get(key)).and_then(Value::as_str) else {
                continue;
            };
            let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(raw) else {
                continue;
            };
            let Ok(doc) = serde_json::from_slice::<Value>(&bytes) else {
                continue;
            };
            let auths = if nested { doc.get("auths") } else { Some(&doc) };
            let Some(auths) = auths.and_then(Value::as_object) else {
                continue;
            };
            for (server, entry) in auths {
                if normalize_registry(server) != want {
                    continue;
                }
                let field = |k: &str| {
                    entry
                        .get(k)
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string()
                };
                let mut auth = RegistryAuth {
                    server: server.clone(),
                    username: field("username"),
                    password: field("password"),
                    auth: field("auth"),
                };
                if auth.username.is_empty() && !auth.auth.is_empty() {
                    if let Some((user, pass)) = base64::engine::general_purpose::STANDARD
                        .decode(&auth.auth)
                        .ok()
                        .and_then(|b| String::from_utf8(b).ok())
                        .and_then(|s| {
                            s.split_once(':')
                                .map(|(u, p)| (u.to_string(), p.to_string()))
                        })
                    {
                        auth.username = user;
                        auth.password = pass;
                    }
                }
                return Some(auth);
            }
        }
    }
    None
}

/// The names in a pod's `spec.imagePullSecrets`, in order.
#[must_use]
pub fn pull_secret_names(pod: &Value) -> Vec<String> {
    pod.pointer("/spec/imagePullSecrets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|r| r.get("name").and_then(Value::as_str))
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    const WORD: &str = "SYNTHETIC-FIXTURE";

    fn b64(s: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(s)
    }

    #[test]
    fn a_pod_reads_into_its_sandbox_declarations() {
        let pod = serde_json::json!({"spec": {
            "hostname": "web-0",
            "dnsPolicy": "None",
            "dnsConfig": {"nameservers": ["1.1.1.1"], "searches": ["svc.local"],
                          "options": [{"name": "ndots", "value": "2"}, {"name": "edns0"}]},
            "securityContext": {"sysctls": [{"name": "net.ipv4.ip_unprivileged_port_start", "value": "0"}]},
            "containers": [{"name": "c", "ports": [
                {"containerPort": 80, "hostPort": 8080},
                {"containerPort": 53, "hostPort": 5353, "protocol": "udp", "hostIP": "127.0.0.1"},
                {"containerPort": 9090}
            ]}]
        }});
        let s = PodSandboxSpec::of_pod(&pod);
        assert_eq!(s.hostname.as_deref(), Some("web-0"));
        assert_eq!(s.dns_policy, "None");
        assert_eq!(s.dns.nameservers, ["1.1.1.1"]);
        assert_eq!(s.dns.searches, ["svc.local"]);
        assert_eq!(s.dns.options, ["ndots:2", "edns0"]);
        assert_eq!(
            s.sysctls
                .get("net.ipv4.ip_unprivileged_port_start")
                .map(String::as_str),
            Some("0")
        );
        assert_eq!(s.host_ports.len(), 2);
        assert_eq!(s.host_ports[1].protocol, "UDP");
        assert_eq!(s.host_ports[1].host_ip, "127.0.0.1");
    }

    #[test]
    fn a_pod_that_says_nothing_is_cluster_first_with_nothing_else() {
        let s = PodSandboxSpec::of_pod(&serde_json::json!({"spec": {"containers": []}}));
        assert_eq!(s.dns_policy, "ClusterFirst");
        assert!(s.dns.is_empty() && s.host_ports.is_empty() && s.sysctls.is_empty());
        assert_eq!(s.hostname, None);
    }

    #[test]
    fn resolv_conf_reads_servers_searches_and_options() {
        let d = PodDnsConfig::from_resolv_conf(
            "# managed\nnameserver 10.0.0.2\nnameserver 10.0.0.3 # second\nsearch a.local b.local\noptions edns0 trust-ad\n",
        );
        assert_eq!(d.nameservers, ["10.0.0.2", "10.0.0.3"]);
        assert_eq!(d.searches, ["a.local", "b.local"]);
        assert_eq!(d.options, ["edns0", "trust-ad"]);
    }

    #[test]
    fn the_registry_of_an_image_is_its_host_else_docker_hub() {
        assert_eq!(registry_of("ghcr.io/pleme-io/x:1"), "ghcr.io");
        assert_eq!(registry_of("localhost:5000/x"), "localhost:5000");
        assert_eq!(registry_of("library/busybox"), "docker.io");
        assert_eq!(registry_of("busybox"), "docker.io");
    }

    #[test]
    fn a_pull_secret_for_the_images_registry_is_found_and_no_other() {
        let config = serde_json::json!({"auths": {
            "https://index.docker.io/v1/": {"auth": b64("hub:hubpass")},
            "ghcr.io": {"username": "u", "password": WORD}
        }});
        let secret = serde_json::json!({"data": {".dockerconfigjson": b64(&config.to_string())}});
        let hub = pull_auth_for("busybox:1", &[&secret]).expect("hub");
        assert_eq!(
            (hub.username.as_str(), hub.password.as_str()),
            ("hub", "hubpass")
        );
        let gh = pull_auth_for("ghcr.io/o/i", &[&secret]).expect("ghcr");
        assert_eq!((gh.username.as_str(), gh.password.as_str()), ("u", WORD));
        assert!(pull_auth_for("quay.io/o/i", &[&secret]).is_none());
    }

    #[test]
    fn the_legacy_dockercfg_shape_is_read_too() {
        let config = serde_json::json!({"quay.io": {"username": "q", "password": WORD}});
        let secret = serde_json::json!({"data": {".dockercfg": b64(&config.to_string())}});
        assert_eq!(
            pull_auth_for("quay.io/o/i", &[&secret]).map(|a| a.username),
            Some("q".to_string())
        );
    }

    #[test]
    fn a_credential_never_prints_its_secret() {
        let a = RegistryAuth {
            server: "r".into(),
            username: "user".into(),
            password: WORD.into(),
            auth: "aGVsbG8=".into(),
        };
        let shown = format!("{a:?}");
        assert!(!shown.contains(WORD) && !shown.contains("user") && !shown.contains("aGVsbG8"));
    }
}

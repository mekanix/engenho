//! I38 / node T5.9: a node configured `kubelet_backend: cri` with no CRI
//! runtime socket fails `Runtime::start` naming CRI, before anything boots.
//!
//! | configured | CRI socket | podman on the host | what `Runtime::start` returns |
//! |---|---|---|---|
//! | `cri` | absent | unusable | `ContainerRuntimeUnavailable { backend: "cri" }` |
//!
//! Before I38 the preflight probed podman for `cri`, and the error named a
//! runtime the node was configured not to use. The data directory is a path
//! that does not exist yet, and it still does not exist afterwards: the
//! preflight lands before the store, the PKI or any listener is created.

mod support;

use engenho_config::{EngenhoConfig, KubeletBackendKind};
use engenho_runtime::{Runtime, RuntimeError};
use shikumi::TieredConfig;

#[tokio::test]
async fn a_cri_node_with_no_cri_socket_fails_start_naming_cri_not_podman() {
    if engenho_kubelet::cri::find_endpoint(None).is_some() {
        return;
    }
    let scratch = tempfile::tempdir().expect("a scratch directory");
    let data_dir = scratch.path().join("never-created");

    let mut cfg = EngenhoConfig::prescribed_default();
    cfg.runtime.listen_addr = "127.0.0.1:0".into();
    cfg.runtime.kubelet_listen_addr = "127.0.0.1:0".into();
    cfg.runtime.etcd_listen_addr = "127.0.0.1:0".into();
    support::place(&mut cfg, &data_dir);
    cfg.runtime.tls.enabled = false;
    cfg.runtime.kubelet_backend = KubeletBackendKind::Cri;
    cfg.runtime.podman_binary = Some("/nonexistent/definitely-not-podman".into());

    match Runtime::start(cfg).await {
        Err(RuntimeError::ContainerRuntimeUnavailable { backend, .. }) => {
            assert_eq!(
                backend, "cri",
                "the node names the runtime it was configured to use"
            );
        }
        Err(other) => panic!("a cri node with no socket must fail naming cri, got: {other}"),
        Ok(_) => panic!("a cri node booted with no CRI socket"),
    }
    assert!(
        !data_dir.exists(),
        "the preflight must land before anything is written under data_dir"
    );
}

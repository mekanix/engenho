# Testing a container runtime

engenho drives containerd and CRI-O through its CRI backend. Each layer below proves a different part, and one command runs each.

```mermaid
flowchart LR
  U[unit tests<br/>checks.cri] --> V[VM oracle<br/>checks.cri-vm / cri-vm-crio]
  V --> C[critest on the node<br/>engenho-critest-RUNTIME]
  C --> L[live pod on the node<br/>nix run .#cri-live]
  V -. one command .- K[nix run .#cri-conformance]
  C -. reads .- K
  L -. runs .- K
```

## TL;DR

| Question | Command | Proves |
|---|---|---|
| Does every pod field reach the runtime? | `nix build .#checks.<system>.cri` | the lowering to CRI, offline |
| Does a real runtime honour it? | `nix run .#cri-conformance -- all --builder plo` | engenho against containerd and CRI-O, in a VM |
| Is the node's runtime itself conformant? | `nix run .#cri -- critest plo all` | upstream `critest` against the sockets engenho uses |
| Does a pod run on the live node? | `nix run .#cri-live -- plo containerd` | a pod per runtime class, cleaned up after |

## The layers

| Layer | Where | What it proves | What it cannot prove |
|---|---|---|---|
| Unit (`checks.cri`) | any system | each `CriGap` iff test, the stream client against a local server, stats lowering, adoption and handler | a real runtime's answer |
| VM oracle (`checks.cri-vm`, `checks.cri-vm-crio`) | `x86_64-linux` (plo) | from inside a pod: configMap, secret, emptyDir, SA token, uid/gid, caps, no_new_privs, read-only root, workingDir; podIP = sandbox IP = Endpoints; `exec` (uid, `-i`, exit code), `attach`, `kubectl top`, a youki pod under its handler, and an engenho restart that keeps the same container | registry pulls (the VM is offline) |
| critest (`engenho-critest-<runtime>`) | the node, as root | the runtime's own CRI conformance, on the node's config | engenho: critest is a CRI client that tests the server |
| Live (`cri-live`) | the node's engenho | a real pod per runtime class reaches Running with a pod IP, and its namespace is deleted after | anything beyond one pod |

## Run it

```bash
nix run .#cri-conformance -- all --builder plo --node plo --receipt /tmp/cri.json
nix run .#cri-conformance -- crio --builder plo
nix run .#cri -- critest plo all --run yes
nix run .#cri-live -- plo crio --image docker.io/library/busybox:1.37
```

- `--builder HOST` archives the flake to `HOST` and builds the VM checks there, bounded to `--max-jobs 1 --cores 4`.
- `--node HOST` adds the critest results and a live pod on that node.
- `--run yes` starts the critest unit before it reads the results. The operator may start that unit; a polkit rule allows it and nothing else.

## Read the receipt

Every command prints one line per result, then `verdict:`, then the JSON receipt. `--receipt FILE` also writes the JSON.

| Exit | Verdict | Meaning |
|---|---|---|
| 0 | `pass` | every result passed |
| 1 | `fail` | at least one result failed: read its `reason` |
| 2 | `blind` | nothing failed, but at least one result could not be measured (no results file, the builder unreachable, a timeout) |

Each result names its `layer`, `runtime`, `node` and `reason`. A live result also carries `phase`, `pod_ip`, `namespace` and `cleaned`. A critest result carries `passed`, `failed`, `skipped` and every failing test by name in `failures`.

## Prerequisites

Every fix this function depends on lives in code or declarative config, and a test fails without it. Required: needed before the first pod on a runtime class. Feature: needed only for that feature.

| Fix | Where it lives | Test that fails without it | What breaks without it | Needed |
|---|---|---|---|---|
| `CreateContainer` and `PullImage` carry the sandbox config | engenho `engenho-kubelet/src/cri_backend.rs`, c321438 | `create_container_and_pull_image_carry_the_config_run_pod_sandbox_got`; VM oracle | containerd and CRI-O refuse every container | Required |
| The container log directory exists before `CreateContainer` | engenho `cri_backend.rs`, f2d1666 | `the_container_log_file_can_be_opened_once_its_directory_is_ensured`; `cri-vm-crio` | CRI-O's conmon fails every container | Required (CRI-O) |
| `cri` admitted: every `CriGap` closed, the refusal lifted | engenho `cri_backend.rs`, `config_bridge.rs`, `engenho-config/src/runtime.rs`, 1abd771 | the `the_*_gap_is_declared_iff_*` tests; `cri_is_admitted_once_no_gap_remains` | the daemon refuses `cri` when it parses its config | Required |
| A class names its own socket (`endpoint`) | `engenho-config/src/runtime.rs`, `config_bridge.rs`, 1abd771 | `two_cri_classes_name_two_runtime_sockets`; `a_cri_class_is_served_by_its_own_socket_and_never_by_podman` | a class could run on the wrong runtime | Required |
| A `cri` node is preflighted on its CRI socket | `engenho-runtime/src/runtime.rs`, 1abd771 | `a_cri_node_is_preflighted_on_its_cri_socket_never_on_podman` | a `cri` node probes podman and fails or runs the wrong runtime | Required (`kubelet_backend: cri`) |
| `emptyDir` is a host directory on a `cri` node | `engenho-runtime/src/runtime.rs`, 1d82500 | `a_cri_node_backs_empty_dir_with_a_host_directory_not_a_podman_volume` | an `emptyDir` pod resolves through podman | Required (`kubelet_backend: cri`) |
| The daemon starts after containerd and CRI-O | engenho `flake.nix` (NixOS module), 1abd771; nix `modules/pleme/nixos/engenho-node.nix`, b305d1f68 | nix regression `engenhoStartsAfterItsRuntimes` | a boot race: the preflight finds no socket and the daemon refuses to start | Required |
| `criRuntimes` serves the runtimes and their classes | nix `engenho-node.nix`, b305d1f68 | nix regression `classes` | no runtime class | Required |
| One CNI bridge (`cri0`) on `criPodCidr` | nix `engenho-node.nix`, b305d1f68 | nix regression `cniBridgeOnCriPodCidr` | `RunPodSandbox` has no network | Required |
| CNI veths keep their MAC (`05-cri-veth.link`) | nix `engenho-node.nix`, 70c5d4543 | nix regression `vethKeepsItsMac` | CRI-O pods stay Pending where udev sets `MACAddressPolicy=persistent` | Required (CRI-O) |
| The engenho input carries the `cri` backend | nix `flake.lock` (`nix flake update engenho`), 46d0a878f | the node module's own assertion fails evaluation | the node does not build | Required |
| Adoption across an engenho restart (labels, `AdoptsRunning`) | engenho `cri_backend.rs`, 83001ad | `a_running_container_is_adopted_and_a_stopped_one_is_not`; the conformance matrix's `cri` row; VM restart step | a restart runs a second copy of every pod | Required in production |
| A stream ends with a Normal (1000) close | engenho `engenho-kubelet/src/server.rs`, dba8a64 | `a_session_ends_with_a_normal_close_the_v5_client_reads_as_end_of_stream` | kubectl fails every `exec`, `attach` and port-forward after the output arrives, on every backend | Required for exec |
| Streamed exec and attach through the runtime's streaming server | engenho `engenho-kubelet/src/cri_stream.rs`, 83001ad | the `cri_stream` tests; VM exec and attach steps | `kubectl exec` and `attach` fail on CRI pods | Feature |
| The streaming client speaks SPDY, so stdin closes on its own | engenho `cri_stream.rs`, `port_forward_spdy.rs`, 62b033b | `over_spdy_stdin_closes_alone_and_the_output_and_exit_still_arrive`; VM `exec -i` step | an interactive exec with piped input hangs on containerd (its WebSocket server offers v4 at most) | Feature (exec -i) |
| Usage from `ContainerStats` | engenho `cri_backend.rs`, 83001ad | `usage_is_read_from_the_runtimes_container_stats`; VM `kubectl top` step | `kubectl top` has no CRI pods | Feature |
| A class runs under a runtime handler | engenho `cri_backend.rs`, `engenho-config/src/runtime.rs`, 83001ad; nix `criHandlerClasses` | `a_sandbox_runs_under_the_backends_runtime_handler`; `a_cri_class_takes_a_runtime_handler_and_no_other_class_does`; VM youki step; nix regression `youkiIsAContainerdRuntime` | a youki class runs on the default OCI runtime | Feature |
| critest units, their timer and the operator's start permission | nix `engenho-node.nix`, `lib/polkit-start-units.nix`, 70c5d4543 | nix regression (slice, root, socket, timer, `operatorMayStart`) | no runtime conformance results on the node | Testing |
| The critest results directory exists before the unit opens its log, and critest runs without `-parallel` | nix `engenho-node.nix`, 1123b6070 and the next nix push | nix regression `resultsDirExistsBeforeTheUnitOpensItsLog`, `noGoTestParallelFlag` | the unit fails at start (status 209) or critest exits 1 at once | Testing |

## Known environment limits

| Limit | Where | Effect |
|---|---|---|
| No registry in the VM | VM oracle | images and the pause image are preloaded; nothing is pulled |
| udev rewrites a new veth's MAC | a node with `MACAddressPolicy=persistent` | CRI-O's CNI CHECK fails and the pod stays Pending; the node module sets `MACAddressPolicy=none` for veths |
| critest needs registry images | critest | it runs on the node, which has network |
| `/stats/summary` | engenho, every backend | absent; `metrics.k8s.io` (`kubectl top`) is served |

## Related

- [README](../README.md): the contract ledger rows for CRI.
- [IMPROVEMENT-PLAN.md](IMPROVEMENT-PLAN.md): T5.9, where CRI was refused until its gaps closed.
- The nix node module (`pleme.nixos.engenhoNode.criRuntimes`, `.critest.enable`) in pleme-io/nix serves the runtimes and the critest units.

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

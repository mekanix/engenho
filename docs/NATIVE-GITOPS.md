# Native GitOps — engenho serves and reconciles the Flux API, in the binary

> **Operator decision, 2026-12-15.** engenho mimics FluxCD and its **full API**
> without installing Flux. One typed config switch turns it on wherever the
> engenho binary runs; it is a base, elemental part of engenho. Upstream Flux is
> not installed on plo. A kind engenho does not reconcile yet is still served,
> and every object of it gets a typed `Stalled` condition: never silently ignored.
>
> Earlier decision, 2026-09-22: engenho reconciles git natively, "not actual
> fluxcd but the fact that it can do what fluxcd does". First consumer: `plo`,
> whose base state is **no applications**.

```mermaid
flowchart LR
  cfg["controllers.reconcilers<br/>nix: {enabled, orphan}<br/>flux: {enabled, orphan, bootstrap}"] -->|live, no restart| rt[engenho runtime]
  rt --> nix["nix reconciler<br/>(node-manifests driver)"]
  rt --> flux["flux reconciler<br/>(flux driver)"]
  dir["/etc/engenho/manifests.d"] --> nix
  git["git (gix, https)"] --> src[GitRepository] --> art["BLAKE3 artifact<br/>data_dir/gitops/artifacts"]
  art --> ks[Kustomization] --> flux
  nix -->|SSA, owner label| api[apiserver router, in-process]
  flux -->|SSA, owner label| api
  api --> store[(store)]
```

| TL;DR | |
|---|---|
| Switch | `controllers.reconcilers.flux.enabled` (default `false`), live |
| Served | all 14 Flux v2.8.8 kinds, upstream CRD schemas |
| Reconciled | GitRepository (branch refs, https), Kustomization (§2.3 subset) |
| Refused, typed | every other kind: `Stalled=True`, reason `NotImplemented` |
| One owner | the reconciler that applied an object first; the other gets an `OwnershipConflict` Event on that object only |

## 0. The destination

A node runs engenho and nothing else. One declaration — a git URL, a branch, a
path — and engenho keeps the cluster equal to that path: fetch, build, apply,
prune what left the repo, correct drift on the interval, report typed status.
No Flux controllers, no `helm` or `kustomize` binary, no second process.

It speaks the Flux API (same groups, kinds, fields, conditions and annotations)
because `pleme-io/k8s` is written against it and every operator knows it. The
conformance target is upstream Flux itself: the same manifests give the same
objects and the same status, and the `flux` CLI works against engenho.

## 1. Reconcilers: configured together and apart (operator rule, 2026-12-15)

```yaml
controllers:
  reconcilers:
    nix:  { enabled: true,  orphan: keep }
    flux: { enabled: false, orphan: keep,
            bootstrap: { url: "", branch: master, path: ./, interval_seconds: 600, secret_ref: "" } }
```

| Rule | How it holds |
|---|---|
| A closed set: `nix`, `flux` | `ReconcilersConfig` (`deny_unknown_fields`), `engenho_gitops::Reconciler` |
| Default = today | nix on, flux off: a node with no `reconcilers` key renders and runs unchanged |
| Live | every leaf is `Respawn { set: reconcilers }`: `engenho ctl config` override → the driver stops, starts or is rebuilt; engenho-daemon does not restart |
| One owner | label `engenho.pleme.io/declared-by` = `node-manifests` or `flux`; before each apply the reconciler reads the live object; held by the other → no write |
| Scoped conflict | a `Warning` Event, reason `OwnershipConflict`, on THAT object; siblings apply; a Kustomization with a conflict reads `Ready=False` reason `OwnershipConflict` and lists it |
| Prune only own | prune lists by the reconciler's own label value; Flux also checks the `kustomize.toolkit.fluxcd.io/name,namespace` labels |
| Off | `orphan: keep` (default): the driver does not run; its objects stay. `orphan: delete`: the driver runs withdrawn and deletes everything it owns |

Field managers: nix applies as `engenho-node-manifests`, flux as
`kustomize-controller` (upstream's own), so objects upstream Flux applied are
taken over without a field conflict.

## 2. What is served and what is reconciled

CRDs are the upstream `flux install --export` documents, vendored byte-for-byte
at `engenho-gitops/crds/flux-v2.8.8.yaml` and applied through the router when
flux is on. The CRD controller serves them like any CRD: schema, defaults,
`/status`, printer columns. This replaces the 2026-09-22 plan of built-in kinds:
the upstream schema is what makes the `flux` CLI and kstatus read engenho.

| Group | Kind | State |
|---|---|---|
| source | GitRepository | ✅ reconciled: `spec.ref.branch`, http(s), `secretRef` basic auth, `interval`, `suspend` |
| source | OCIRepository, HelmRepository, HelmChart, Bucket, ExternalArtifact | ➖ served, `Stalled NotImplemented` |
| kustomize | Kustomization | ✅ reconciled: §2.3 |
| helm | HelmRelease | ➖ served, `Stalled NotImplemented` (N2) |
| notification | Provider, Alert, Receiver | ➖ served, `Stalled NotImplemented` |
| image | ImageRepository, ImagePolicy, ImageUpdateAutomation | ➖ served, `Stalled NotImplemented` |

### 2.1 The applier: the apiserver's own pipeline, in-process

Manifests never touch the store directly. `engenho-runtime/src/apply_router.rs`
drives the apiserver router with `tower::ServiceExt::oneshot`: authn, RBAC,
admission, defaulting, schema validation, server-side apply. Both reconcilers
share it. It authenticates as the bootstrap admin (`data_dir/pki/admin.token`,
read on every pass).

### 2.2 Git, in Rust

`gix` 0.83 (pure Rust, no libgit2, no `git` subprocess): a shallow bare clone of
the one branch, the tree exported into a BLAKE3-addressed artifact under
`data_dir/gitops/artifacts`. Revision string is upstream's `<branch>@sha1:<hex>`.
Refused with a typed reason: `ssh://` and other transports
(`UnsupportedTransport`); `ref.tag|semver|name|commit`, `verify`, `include`,
`recurseSubmodules`, `sparseCheckout` (`UnsupportedRef`).

### 2.3 Kustomize, in Rust

`engenho-gitops/src/kustomize.rs`. A directory with no `kustomization.yaml` is
every manifest in it, recursively (Flux's rule).

| Supported | Refused (`UnsupportedKustomize`, nothing applied) |
|---|---|
| `resources` (files, nested dirs), `namespace`, `commonLabels`, `labels`, `commonAnnotations`, `images`, `patches` / `patchesJson6902` / `patchesStrategicMerge`, `configMapGenerator` / `secretGenerator` with kustomize's own hash suffix | remote resources, `components`, `namePrefix`/`nameSuffix`, `replacements`, `helmCharts`, any other key |

On the Kustomization itself: `sourceRef` (GitRepository), `path`, `prune`,
`interval`, `targetNamespace`, `dependsOn`, `suspend` and
`reconcile.fluxcd.io/requestedAt` are honoured. `postBuild`, `decryption`,
`kubeConfig`, `serviceAccountName`, `patches`, `images`, `components`,
`namePrefix`, `nameSuffix`, `commonMetadata`, `healthChecks`,
`healthCheckExprs`, `wait` and `force` stall it with `UnsupportedKustomize`:
applying without them would apply something else than the author wrote.

### 2.4 Status kstatus reads

`Ready` (and `Stalled=True` when no retry can help), `observedGeneration`,
`lastHandledReconcileAt`, `status.artifact`, `status.inventory.entries[{id,v}]`
in upstream's `<ns>_<name>_<group>_<Kind>` form, `lastAppliedRevision`,
`lastAttemptedRevision`. Reasons are upstream's (`Succeeded`,
`ReconciliationSucceeded`, `DependencyNotReady`, `BuildFailed`…) plus engenho's
typed refusals (`NotImplemented`, `UnsupportedRef`, `UnsupportedTransport`,
`UnsupportedKustomize`, `OwnershipConflict`). Failures also post a `Warning`
Event on the object.

### 2.5 Bootstrap: one declaration

`controllers.reconcilers.flux.bootstrap.url` set → engenho upserts
`flux-system/GitRepository/flux-system` and `flux-system/Kustomization/flux-system`
(upstream's names) on every pass, owned by flux, `prune: true`.

### 2.6 Helm, in Rust (N2, not started)

Go `text/template` + sprig + Helm's functions, in-process, with a conformance
corpus against `helm template` for every helmworks chart. No in-process engine
exists in the fleet yet (helmworks' check shells out to `helm`; magma-converge's
helm is a mock trait).

## 3. Runtime interaction

The kubelet already realises a pod's `nix:` closure itself: substitutes from the
node's caches, GC-roots it per pod container under `data_dir/pods/gcroots/`,
releases the root with the pod, and fails the pod `ImageUnavailable` with an
Event when it cannot (QUALIFICATION rows 11, 12, 14). A git change therefore
reaches a native node with no nix rebuild and no engenho restart. Open: row 30
(a closure named only by a Job/CronJob template).

## 4. Invariants and their tiers

| Invariant | Tier |
|---|---|
| a manifest reaches the store without admission/defaulting/validation | truly-unrep: the applier has only the router |
| prune removes something the reconciler does not own | truly-unrep at the list: only objects carrying its own label value are candidates |
| a kustomize feature outside the subset applies partially | parse-time-rejected: typed `Unsupported`, no apply |
| an unimplemented Flux kind is silently ignored | test-caught: every refused kind's objects get `Stalled NotImplemented` |
| both reconcilers write one object | only-mitigated: read-then-apply; the window between the read and the apply is a stated limit |
| Helm output diverges from `helm template` | CI-caught, once N2 exists |

Stated limits: a deleted Kustomization leaves its objects (no finalizer yet);
health checks are not run; the flux driver runs on the leader only.

## 5. Milestones

| | Delivers | State |
|---|---|---|
| **N0** | Flux CRDs served; bootstrap; shared applier; reconcilers config, live | ✅ |
| **N1** | GitRepository + Kustomization + prune + drift (interval) + dependsOn + requestedAt; typed refusal for the rest | ✅ |
| **N2** | HelmRepository/HelmChart/OCIRepository + HelmRelease + the in-process template engine | ⬜ not started |
| **N3** | notification: Provider, Alert, Receiver | ⬜ not started |
| **N4** | image automation | ⬜ not started |
| **N5** | rio drops upstream Flux | ⬜ not started (touches a live node) |
| conformance | the same manifests on rio's upstream Flux and on engenho give the same objects and status | ⬜ not started |

## 6. Where it plugs into the fleet

- engenho nix module: `services.engenho.config.controllers.reconcilers.{nix,flux}.*`
  (null-omitted, so an unset node renders unchanged).
- `nix`: `pleme.nixos.engenhoNode.gitops.{url,ref,path,interval}` maps onto
  `controllers.reconcilers.flux.{enabled = true, bootstrap.{url,branch,path,interval_seconds}}`.
  Not wired yet; no node enables it.
- `pleme-io/k8s`: `clusters/plo/` (dormant: every resource commented out).

## 7. Ledger

| Item | State |
|---|---|
| design | 2026-09-22; re-scoped to the full Flux API 2026-12-15 |
| N0 + N1 | ✅ shipped off by default; tests in `engenho-gitops` and `engenho-runtime/src/flux.rs` |
| reconcilers config + ownership | ✅ shipped; tests in `engenho-runtime/src/flux.rs` (disjoint, shared, orphan) |
| network fetch | ⚠️ the gix fetch path has no in-repo test against a live smart-HTTP server; refusal and failure paths are tested |
| N2–N5, conformance | ⬜ not started |
| enabled on a node | ⬜ none |

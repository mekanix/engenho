# engenho — the TYPE-STRICT configuration surface.
#
# ── WHY THIS EXISTS ALONGSIDE THE TRIO ────────────────────────────────────
# `substrate/lib/module-trio.nix` gives engenho its delivery: package install,
# launchd/systemd units, and a `settings` option deployed as YAML. But that
# option is `types.attrs` — a FREEFORM attrset. A typo in it (`data_dr`, or
# `kubelet_backend = "docker"`) evaluates perfectly, renders perfectly, and
# fails at engenho's own config parse on the node, at boot, in a log nobody is
# watching.
#
# This module makes those illegal states unrepresentable at EVAL time instead:
# every leaf engenho reads is a typed option, and the rendered YAML is a
# projection of them. `nixos-rebuild` refuses a bad value; the node never sees
# one.
#
# ── ONE MODULE, ALL THREE ARMS ────────────────────────────────────────────
# The trio is instantiated with `hmNamespace = "services"`, so the option path
# is `services.engenho.*` on NixOS, Darwin AND home-manager. That is what lets
# this single typed module serve all three rather than being written out three
# times with three chances to drift.
#
# ── WHAT IS DELIBERATELY NOT AN ENUM ──────────────────────────────────────
# `revoada.topology.strategy` is `types.str`, not `types.enum`, and that is a
# measured decision rather than laziness. Its Rust enum contains `Quorum3M` and
# `Cluster3MNW`; serde's `rename_all = "snake_case"` encoding of variants that
# mix digits and consecutive capitals is not obvious (`quorum3_m`?
# `cluster3_m_n_w`? `cluster3_mnw`?), and an attempt to verify it empirically
# produced a VACUOUS result — the probe returned the default for a deliberately
# bogus value too, so it could not distinguish right from wrong.
#
# Listing guessed variants in a `types.enum` would be worse than a plain
# string: it would REJECT the two spellings that are actually correct while
# looking authoritative. The four unambiguous ones are named in the
# description; when the wire encoding is measured, this becomes an enum.
{ lib, config, pkgs, ... }:
let
  inherit (lib) mkOption mkEnableOption types;

  # A leaf whose value is only emitted when the operator sets it. Absent
  # options must not appear in the YAML at all — engenho's own tiered fold
  # supplies its prescribed defaults, and a null written into the file would
  # OVERRIDE that fold with an explicit null rather than deferring to it.
  optional = type: description: mkOption {
    inherit description;
    type = types.nullOr type;
    default = null;
  };

  controllerToggles = {
    replicaset = true; deployment = true; statefulset = true; daemonset = true;
    job = true; cronjob = true; endpoints = true; service_routing = true;
    gc = true; crd = true; namespace = true; pv_binder = true; pdb = true;
    hpa = false;
  };
in
{
  options.services.engenho.config = {
    cluster = {
      name = optional types.str ''
        Cluster identity. Defaults, in engenho itself, to a DERIVED per-node
        name (`engenho-<node>-<hash8>`) so every node has its own cluster
        without configuration and two nodes never collide.

        Leave unset unless you specifically want a shared name — setting it
        pins every node that imports this module to ONE identity, which is the
        collision the derivation exists to prevent.
      '';
      region = optional types.str "Cloud region / homelab location identifier.";
    };

    runtime = {
      listenAddr = optional types.str
        "apiserver bind address. `127.0.0.1:6443` keeps it node-local.";
      kubeletListenAddr = optional types.str
        "kubelet HTTP surface bind address (default `127.0.0.1:10250`). Override when another kubelet on the same host — notably k3s, which binds `0.0.0.0:10250` — would collide.";
      # ── NOT `optional`: an unprivileged agent CANNOT use the default ──
      # engenho's own prescribed default is `/var/lib/engenho`, which is
      # right for a system daemon and impossible for a per-user launchd
      # agent. Leaving it unset does not fail at eval or at activation --
      # the daemon starts, loads a config that looks entirely correct,
      # then dies on the store open:
      #
      #   raft fatal: fjall open /var/lib/engenho/store:
      #     Io(Os { code: 13, kind: PermissionDenied })
      #
      # and `KeepAlive` restarts it every 10s forever. Measured on cid:
      # a green rebuild, a loaded agent, and 2.1 MB of identical errors.
      #
      # So on the home-manager arm the default is derived from the user's
      # own home directory, making the unprivileged case correct by
      # construction rather than by every consumer remembering. On the
      # NixOS/darwin SYSTEM arms `config.home` does not exist, the default
      # stays null, and engenho's `/var/lib` default -- correct there --
      # is preserved.
      dataDir = mkOption {
        type = types.nullOr types.path;
        default =
          if config ? home && config.home ? homeDirectory
          then "${config.home.homeDirectory}/.local/share/engenho"
          else null;
        defaultText = lib.literalExpression
          "\"\${config.home.homeDirectory}/.local/share/engenho\" on home-manager, null (engenho's /var/lib default) on system arms";
        description = ''
          Durable store root. The fjall store lives at `<dataDir>/store`.

          Defaults under `$HOME` on the home-manager arm because a user
          agent cannot write `/var/lib`; unset on the system arms, where
          engenho's own `/var/lib/engenho` is correct.
        '';
      };
      durable = optional types.bool
        "`false` uses an ephemeral in-memory store — tests and dev only.";
      nodeName = optional types.str ''
        This node's name. The kubelet binds Pods whose `spec.nodeName` matches,
        and the Runtime self-registers a schedulable `Node/<nodeName>`.
        Defaults to the detected hostname.
      '';
      kubeconfigPublishPath = optional types.str ''
        Where the boot kubeconfig is published so kubectl / k9s / flux find it
        without being told. Defaults to `~/.kube/configs/engenho`, which the
        fleet's `pleme.kubeconfigs` list folds into `$KUBECONFIG`.

        Empty string disables publishing. `~/` is expanded by engenho at write
        time, not here, so a rendered config stays valid for any user.
      '';

      kubeconfigPublishVisibility = optional
        (types.enum [ "private" "group" ])
        ''
          WHO may read the published kubeconfigs. `private` = 0600 (owner only,
          the default); `group` = 0640 (owner + the file's existing group).

          ── ★ WHY THE MODE IS ENGENHO'S AND NOT A FOLLOW-UP CHMOD ─────────
          engenho is the LAST WRITER of these files. Measured on plo
          2026-09-07: a systemd oneshot existed to widen the published
          kubeconfig to 0640, reported success, the operator WAS in the owning
          group — and the file was still 0600, with ctime and mtime identical
          to engenho's own write. The unit was ordered
          `After=engenho-daemon.service`, which orders on unit START rather
          than on kubeconfig PUBLISH, so its wait loop was satisfied by the
          file left from the previous boot and the chmod landed before engenho
          rewrote it. No ordering fixes that, because the daemon republishes on
          every start.

          ── ★ THE GROUP IS NOT SET HERE ───────────────────────────────────
          engenho's publish is an in-place truncating write, so it PRESERVES
          the file's owner and group. Own the group once declaratively
          (`systemd.tmpfiles`) and engenho will never clobber it — only the
          mode ever needed to move. That is also why plo's live file was
          already `root:engenho-readers` while still being unreadable.

          An enum rather than a mode integer because these files carry a CA and
          an admin client certificate: world access is absent rather than
          discouraged.
        '';

      podKubeconfigPublishPath = optional types.str ''
        Where a POD-FACING kubeconfig is published (empty = none).

        Same credentials as `kubeconfigPublishPath`, different server address:
        the one containers can reach. In-cluster config does not work on this
        runtime yet — engenho projects a valid ServiceAccount token and its own
        authenticator returns `service account token authentication is not yet
        supported` (401, measured 2026-09-01) — so a workload that needs the
        API needs a kubeconfig, and engenho is the only thing holding both the
        admin cert and the routable address.

        Opt-in because the file embeds admin credentials.
      '';
      advertiseAddress = optional types.str ''
        The address REMOTE clients dial to reach this apiserver — a hostname or
        IP, optionally with `:port`. Empty means node-local.

        ★ Setting this does TWO things that must never be done separately: it
        becomes the `server:` of `remoteKubeconfigPublishPath`, AND its host
        half is added to the serving certificate's SANs.

        engenho already paid for the split version of this once. After the
        runtime began advertising `host.containers.internal` to pods,
        in-cluster clients still failed: the name now ROUTED, and TLS
        verification rejected it because the serving cert did not NAME it —
        two layers, one symptom, the second invisible from the first. Here
        there is one field and two readers, so a kubeconfig naming an address
        the certificate does not is unconstructible rather than merely tested
        for.

        The port is optional and defaults to the one in `listenAddr`. A
        different one is expected and fine — a reverse proxy, a tailnet
        forward, a NAT — and only the HOST reaches the certificate, because a
        certificate names hosts, not ports.
      '';

      remoteKubeconfigPublishPath = optional types.str ''
        Where to publish a kubeconfig whose `server:` is `advertiseAddress`
        (empty = none).

        The third audience, and the one that had no path.
        `kubeconfigPublishPath` writes a LOOPBACK url — correct on the node,
        useless from any other — and `podKubeconfigPublishPath` writes the
        address CONTAINERS reach. Neither serves an operator on a different
        machine, so distributing access meant copying a kubeconfig and
        hand-editing its `server:` line, which is exactly the edit that
        silently disagrees with the serving certificate.

        Opt-in because, like the pod-facing file, it embeds admin client-key
        material.
      '';

      hostPathAllowlist = optional (types.listOf types.str) ''
        Host path prefixes a pod may mount directly with a `hostPath` volume.

        EMPTY BY DEFAULT, which denies every hostPath. engenho defers hostPath
        because a pod that can name any host path can name `/`; a node opts IN
        by naming prefixes and never inherits the permission.

        Required by the `native` backend for any stateful workload: a native
        process has no mount namespace, so a volume is only honourable when its
        host path equals its mountPath, and `hostPath` is the only source that
        expresses that.

        Matching is COMPONENT-WISE, so `/Users/x/data` does not permit
        `/Users/x/data-evil`, and a path containing `..` is refused.
      '';

      nodeManifestsDir = optional types.str ''
        Directory of NODE-DECLARED manifests. Every `*.yaml` / `*.yml` in it
        (multi-document files included) is server-side applied through this
        node's own apiserver by the `node-manifests` driver, and every object
        that driver applied which no file declares any more is DELETED.

        Default, in engenho itself: `/etc/engenho/manifests.d` — so a NixOS
        node declares its workloads with `environment.etc."engenho/manifests.d/
        <name>.yaml"` and needs nothing here. Set it to point the driver
        somewhere else (a per-user agent, a test node).

        A directory that does not exist declares nothing, exactly like an
        empty one: the objects it once declared are pruned. A file that fails
        to parse HOLDS its own objects instead — a typo never deletes a
        workload.
      '';

      kubeletBackend = optional (types.enum [ "cri" "podman_api" "podman" "fake" "native" ]) ''
        Container runtime the kubelet drives.

        `native` runs each container as a NATIVE HOST PROCESS out of a realised
        Nix closure, with no container runtime underneath it at all. It is the
        only backend that runs a workload on darwin without a Linux VM -- both
        podman arms end at a Linux runtime, which on macOS means
        podman-machine. It accepts `nix:/nix/store/...` images and REFUSES OCI
        references rather than falling back, so a node set to `native` cannot
        silently end up running its pods in a VM.

        Tier-honest: it sandboxes nothing yet. A container runs with the
        daemon's own privileges -- no Seatbelt profile, no mount or network
        namespace, no uid-scoped reaper. Choose it where the alternative is a
        whole Linux VM, not where you need a sandbox. What it does bound: on
        Linux, each container's `resources` are enforced in a cgroup v2 leaf
        under the daemon's delegated cgroup (see `nativeCgroups`), and
        `runAsUser` / `runAsGroup` are applied. On macOS neither is: a
        container that declares resources runs, and its pod gets a
        `ResourcesNotEnforced` Warning event.

        `podman_api` (the DEFAULT) speaks podman's libpod REST API over its unix
        socket — no subprocess, typed JSON, status codes instead of parsed error
        prose, and a versioned contract instead of a command line. Requires
        `podman.socket` to be served (`systemctl enable --now podman.socket`, or
        the `--user` form for rootless); engenho logs which socket it chose so
        an operator can see WHICH container store is being driven.

        `podman` is the original SHELL-OUT backend: argv, subprocess, stdout
        parsing. It no longer serves any capability the API backend lacks — as of
        2026-09-06 `podman_api` implements the full trait including `exec` and
        `logs`. It is retained (★★ MODULARIZE, DON'T DELETE) as the fallback when
        no podman socket is served, and as a differential oracle: both backends
        must place the same bytes at the same container path.

        `fake` runs NOTHING — the mock backend, correct for a
        control-plane-only node and wrong anywhere pods must actually run.

        `cri` drives a CRI runtime (containerd, CRI-O) over its gRPC socket,
        the interface upstream's kubelet speaks. engenho dials the first
        well-known socket that exists (`/run/containerd/containerd.sock`, then
        `/run/crio/crio.sock`) and refuses to start when none does. The
        runtime attaches each pod to its own CNI network and reports the pod
        IP; serve its CNI configuration with the runtime.

        ★ Both podman arms drive the SAME container store; the difference is
        entirely client-side. Switching between them does not migrate, restart
        or orphan anything.
      '';
      batchProtobuf = optional (types.enum [ "served" "refused" ]) ''
        Whether `batch/v1` (Job, CronJob) is served as protobuf. `served`
        (engenho's default): client-go creates a Job as protobuf. `refused`: a
        protobuf body is 415 and a read falls back to JSON.
      '';
      deletionGeneration = optional (types.enum [ "bumped" "kept" ]) ''
        What a delete that leaves an object Terminating does to its
        `metadata.generation`. `bumped` (engenho's default): a generation above
        zero is raised by one, as upstream does, so a controller filtering on a
        generation change sees the delete. `kept`: it is left as it was.
      '';
      nativeSlices = optional (types.enum [ "placed" "ignored" ]) ''
        Whether a native pod's `engenho.pleme.io/slice` annotation places its
        cgroup leaf under that systemd slice (`placed`, engenho's default: the
        slice's memory and CPU walls bound it, beside its own limits) or is
        ignored, the leaf staying in the daemon's own subtree (`ignored`).
      '';
      customResourceSchema = optional (types.enum [ "structural" "types_only" "off" ]) ''
        How a custom resource is checked against its CRD's structural schema on
        every write. `structural` (engenho's default): unknown fields pruned,
        non-nullable nulls dropped, defaults applied, then type, required, enum,
        pattern, bounds and lengths checked, unchanged fields ratcheted on update,
        a violation answered 422 Invalid with its causes. `types_only`: the
        earlier check (type, properties, items, required, defaults). `off`: no
        schema check.
      '';
      storedCrds = optional (types.enum [ "before_bind" "by_controller" ]) ''
        When a booting node serves the CRDs already in its store.
        `before_bind` (engenho's default): before the apiserver accepts its
        first request. `by_controller`: on the CRD controller's first tick, so a
        request in between is answered `unknown kind`.
      '';
      healthReasons = optional (types.enum [ "named" "withheld" ]) ''
        What a failing `/livez`, `/healthz` or `/readyz` check says in the
        body. `named` (engenho's default): `[-]<check> failed: <reason>`.
        `withheld`: upstream's `[-]<check> failed: reason withheld`, with
        the reason only in the daemon's log.
      '';
      nativeMounts = optional (types.enum [ "off" "per_pod" "every_pod" ]) ''
        Whether a native pod gets a mount namespace of its own, where each
        `volumeMount` is bind-mounted at its `mountPath` and seen by that pod
        alone. `off` (engenho's default): a native process sees the host's
        filesystem, so a volume is honoured only at its own host path.
        `per_pod`: a pod annotated `engenho.pleme.io/mounts: private` gets one.
        `every_pod`: every native pod gets one. Needs a root daemon on Linux.
      '';
      nativeFsGroup = optional (types.enum [ "applied" "off" ]) ''
        Whether a native pod's `securityContext.fsGroup` is applied as
        upstream's kubelet applies it: the container joins the group, and its
        emptyDir, configMap, secret, projected and persistentVolumeClaim
        volumes are given to the group (group read-write, setgid on
        directories). `applied` (engenho's default) is upstream's behaviour; a
        hostPath volume is never changed and a pod without `fsGroup` sees no
        change. `off` warns that `fsGroup` is not applied.
      '';
      nativeSecurity = optional (types.enum [ "enforce" "audit" "off" ]) ''
        How this node treats a native container's security. `enforce`, engenho's
        default: a pod that says nothing runs as its namespace's account,
        enclosed, and root takes the annotation `kakoi.pleme.io/root`. `audit`
        applies what a pod declares and records what `enforce` would refuse.
      '';

      runtimeClasses = optional (types.listOf (types.submodule {
        options = {
          name = mkOption { type = types.str; };
          backend = mkOption { type = types.enum [ "cri" "podman_api" "podman" "fake" "native" ]; };
          endpoint = mkOption {
            type = types.nullOr types.str;
            default = null;
            description = ''
              For a `cri` class, the runtime socket that serves it, e.g.
              `unix:///run/crio/crio.sock`. Null takes the first well-known
              socket that exists. Refused for any other backend.
            '';
          };
          handler = mkOption {
            type = types.nullOr types.str;
            default = null;
            description = ''
              For a `cri` class, the runtime handler its sandboxes run under:
              an OCI runtime the CRI runtime is configured with, e.g. `youki`.
              Null is the runtime's default. Refused for any other backend.
            '';
          };
        };
      })) ''
        Runtime classes this node serves beside `kubeletBackend`, each a
        `runtimeClassName` (`name`) bound to the backend that runs the pods naming it.
        A pod naming no class keeps running on `kubeletBackend`; a pod naming a
        class this node does not serve is refused. `wasm` is served by the
        kubelet itself and cannot be named. Absent or empty serves no extra
        class.
      '';

      closureSignatures = optional (types.enum [ "enforce" "audit" "off" ]) ''
        The mode of the check on the Nix closure a pod names. Absent follows
        `nativeSecurity`.
      '';

      closureTrustedKeys = optional (types.listOf types.str) ''
        The keys a closure's signature counts under, each `name:base64`. Empty
        or absent trusts what the node's Nix store trusts.
      '';

      closureLocalBuilds = optional (types.enum [ "trust" "refuse" ]) ''
        Whether a closure built on this node stands with no signature. `trust`,
        engenho's default, runs it with a warning.
      '';

      secretsAtRest = optional (types.enum [ "encrypt" "off" ]) ''
        Whether this node's store encrypts Secrets at rest. `encrypt`, engenho's
        default: Secrets, in the state machine, the log and snapshots, are
        written under a key generated once at `<dataDir>/store.keys/secrets-at-rest.key`.
        Back that file up: nothing else can open them. `off` writes plaintext
        and converts sealed values back when next written. A store reads both
        forms either way.
      '';

      kubeletAuth = optional (types.enum [ "required" "off" ]) ''
        Whether the kubelet API needs its in-memory bearer token. Workloads
        share the host's loopback, so a bind alone protects nothing.
      '';

      certRotation = optional (types.enum [ "renew" "off" ]) ''
        Whether this node renews its leaf certificates while it serves. `renew`,
        engenho's default: the server leaf lasts 90 days and the admin client
        leaf a year, each renewed well before it ends, and the CA is kept. `off`
        issues leaves valid to 2100.
      '';

      apiAudit = optional (types.enum [ "record" "off" ]) ''
        Whether the apiserver records who did what. `record`, engenho's default:
        JSON lines of `audit.k8s.io/v1` Events under `dataDir/audit`, mode 0600,
        bounded by rotation. `off` records nothing.
      '';

      nativeCgroups = optional (types.enum [ "delegated" "off" ]) ''
        How the `native` backend enforces a container's `resources` on Linux.

        `delegated` (engenho's default): the daemon's systemd unit runs with
        `Delegate=yes` (this module sets it and asserts it), the daemon moves
        itself into `<unit>/supervisor`, and each container that declares
        resources runs in `<unit>/workloads/<namespace>_<pod>_<container>`
        with `memory.max`, `memory.swap.max = 0`, `memory.oom.group = 1`,
        `cpu.max`, `cpu.weight` and `memory.min` written and read back. A pod
        whose limits cannot be enforced (the cgroup is not delegated) is
        refused with the reason; a pod that declares nothing runs exactly as
        before.

        `off`: no cgroup is touched and no pod is refused for its resources,
        which is the behaviour before enforcement existed. Each pod that
        declares resources still gets a `ResourcesNotEnforced` Warning event.

        Has no effect on macOS, where nothing is enforced.
      '';
      nativeWorkloads = optional (types.enum [ "bound" "outlive" ]) ''
        Whether a `native` workload's process outlives the daemon that
        started it.

        `bound` (engenho's default): the daemon's unit keeps
        `KillMode=control-group`, so stopping or restarting it ends every
        workload, and the next daemon starts each one again.

        `outlive` (Linux only): this module sets `KillMode=process` (and
        `DelegateSubgroup=supervisor` with delegated cgroups), so a stop,
        restart or crash of the daemon ends only the daemon. Each workload is
        recorded under `<dataDir>/pods/native` with its pid, the kernel's start
        time for it and the boot it ran in; the next daemon adopts every
        recorded workload whose process is still that one, claims it for its
        pod when the spec is unchanged, replaces it when the spec changed,
        and stops it when no pod bound to the node is its own. A process in
        a workload cgroup leaf that no record names is killed before anything
        starts. Only a terminal or a stdin the daemon held is not carried
        across: such a workload is stopped and started again.
      '';
      podmanPackage = mkOption {
        type = types.nullOr types.package;
        default = pkgs.podman or null;
        defaultText = lib.literalExpression "pkgs.podman";
        description = ''
          The podman package the kubelet drives. `podmanBinary` is DERIVED
          from it, so the store path is a projection of a package rather than
          a hand-copied string.

          Defaulted rather than left null because the failure it prevents is
          SILENT, and was measured in the field (2026-08-28): engenho's Rust
          `prescribed_default` selects the Podman backend, an unset
          `podmanBinary` means "resolve `podman` from $PATH", and a launchd
          agent's PATH is `/usr/bin:/bin:/usr/sbin:/sbin` — which has no
          podman. The daemon logged `spawn: No such file or directory` once
          per reconcile tick, forever, while every pod sat with no status at
          all. Nothing failed loudly; the operator just saw an empty k9s.

          Set to `null` only on a node that genuinely has no podman — e.g. a
          control-plane-only node running `kubeletBackend = "fake"`.
        '';
      };
      podmanBinary = optional types.path ''
        Explicit podman path, OVERRIDING the one derived from
        `podmanPackage`. With both this and `podmanPackage` null, engenho
        falls back to resolving `podman` from `$PATH` — precisely the case
        that fails silently under launchd. Prefer `podmanPackage`.
      '';
      leadershipTimeoutSeconds = optional types.ints.unsigned
        "Leadership lease timeout.";
      tls = {
        enabled = optional types.bool "Serve the apiserver over TLS.";
        autoGenerate = optional types.bool
          "Generate and persist a cluster CA at boot when absent.";
        extraSans = optional (types.listOf types.str) ''
          Additional Subject Alternative Names for the serving certificate, as
          plain host strings — no scheme, no port.

          engenho derives the SANs it can KNOW: `localhost`, `kubernetes`,
          `kubernetes.default`, the container host gateway, this node's name,
          and the concrete listen IP. That set answers for the NODE. It cannot
          answer for the names the cluster is REACHED BY — a tailnet address, a
          LAN alias, a `*.quero.cloud` record, a VIP in front of several
          apiservers — because those are facts about the deployment, and this is
          where the deployment states them.

          Two properties worth knowing before leaving it unset. Binding
          `0.0.0.0` yields NO listen-IP SAN at all (an unspecified address is not
          a valid SAN), so on a node reached by address rather than by name this
          list is the only thing naming it. And the PKI is generated once and
          reloaded thereafter, so adding a name later means deleting
          `<dataDir>/pki/` — the cheap moment to get this right is the first
          boot.

          Anything parsing as an IP address becomes an IP SAN; everything else
          becomes a DNS SAN, the rule `kubeadm`'s `certSANs` uses. Entries that
          duplicate a derived SAN collapse rather than erroring, so listing a
          name without first checking whether it is automatic is safe. A
          malformed entry — a URL, a `host:port`, embedded whitespace — fails the
          daemon at start with the offending value named, rather than producing a
          certificate that serves happily and verifies for nobody.
        '';
      };
    };

    scheduler = {
      strategy = optional (types.enum [ "round_robin" "bin_pack" "affinity" ])
        "Pod placement strategy.";
      namespace = optional types.str
        "Restrict scheduling to one namespace. Empty = all.";
      tickIntervalSeconds = optional types.ints.unsigned "Scheduler tick period.";
    };

    controllers = {
      enable = mkOption {
        type = types.attrsOf types.bool;
        default = { };
        example = { gc = false; pdb = false; };
        description = ''
          Per-controller on/off. Only the keys you set are emitted; the rest
          keep engenho's defaults (all on but hpa).

          Known controllers: ${lib.concatStringsSep ", "
            (lib.attrNames controllerToggles)}.
        '';
      };
      namespace = optional types.str
        "Restrict controllers to one namespace. Empty = all.";
      fallbackIntervalSeconds = optional types.ints.unsigned
        "Resync period when no watch event arrives.";
      debounceMilliseconds = optional types.ints.unsigned
        "Watch-event debounce window.";
      jobSelector = optional (types.enum [ "generated" "off" ]) ''
        Whether a Job without `manualSelector: true` gets upstream's generated
        selector and its pods upstream's `job-name`, `controller-uid` and
        `batch.kubernetes.io/` labels. `generated` (engenho's default) is
        upstream's behaviour; `off` leaves them with their template's labels.
      '';
      reconcilers = {
        nix = {
          enabled = optional types.bool ''
            The nix reconciler: the node-manifests driver that applies `runtime.node_manifests_dir`.
            Unset keeps engenho's default, on. Taken live: no daemon restart.
          '';
          orphan = optional (types.enum [ "keep" "delete" ]) ''
            What happens to the objects the nix reconciler owns when it is turned off. `keep` (the default)
            leaves them in place; `delete` prunes them.
          '';
        };
        flux = {
          enabled = optional types.bool ''
            The flux reconciler: engenho serves the Flux API and reconciles it in-process
            (docs/NATIVE-GITOPS.md). Unset keeps engenho's default, off. Taken live: no daemon restart.
          '';
          orphan = optional (types.enum [ "keep" "delete" ]) ''
            What happens to the objects the flux reconciler owns when it is turned off.
          '';
          bootstrap = {
            url = optional types.str "The http(s) git URL of the root GitRepository engenho upserts into flux-system.";
            branch = optional types.str "Its branch (Flux's default, master, when unset).";
            path = optional types.str "The path of the root Kustomization inside the repository.";
            intervalSeconds = optional types.ints.positive "How often the root source and Kustomization reconcile.";
            secretRef = optional types.str "A Secret in flux-system holding `username` and `password` for the URL.";
          };
        };
      };
    };

    consistency.defaultTier = optional
      (types.enum [ "strong" "eventual_gossip" "durable_stream" "content" ])
      "Default consistency tier for store reads.";

    networking = {
      serviceCidr = optional types.str "ClusterIP allocation range.";
      datapathMode = optional
        (types.enum [ "auto" "iptables" "ipvs" "compute_only" ])
        "Service routing datapath. `compute_only` disables service routing.";
    };

    revoada.topology = {
      strategy = optional types.str ''
        Multi-node topology strategy. Unambiguous values: `solo`, `pair`,
        `mesh_all_peers`, `phalanx`. Two further Rust variants (`Quorum3M`,
        `Cluster3MNW`) exist whose snake_case wire spelling is unverified —
        see this file's header for why they are not enumerated.
      '';
      minNodes = optional types.ints.unsigned "Minimum nodes before scheduling.";
      gracePeriodSeconds = optional types.ints.unsigned
        "Grace period before topology reacts to a membership change.";
    };

    # The daemon's own control plane (`engenho ctl`), read by its supervisor
    # before any boot. There is deliberately no `control.enable`: the local
    # socket is the recovery path — the one way in when the rest of this
    # config is broken — so it is always on.
    control.socket = {
      path = optional
        (types.addCheck types.str (s: lib.hasPrefix "/" s && lib.stringLength s <= 103))
        ''
          Where the daemon's control socket is. `engenho ctl` finds it the same
          way (this key, read from the same file). Unset: the daemon's user's
          default — `/run/engenho/control.sock` (Linux, root),
          `/var/run/engenho/control.sock` (macOS, root), else
          `$XDG_STATE_HOME/engenho/control.sock` or
          `~/.local/state/engenho/control.sock`. Absolute, and at most 103
          bytes: the longest socket address macOS holds.
        '';
      access = optional (types.enum [ "owner" "group" ]) ''
        Who may connect: `owner` (the daemon's user and root; the socket is
        0600 in a 0700 directory — engenho's default) or `group` (also the
        members of the socket directory's group, at `groupTier`; the socket
        is 0660 and the deployment owns the directory's group).
      '';
      groupTier = optional (types.enum [ "observe" "mutate" ]) ''
        The most a group member may do with `access = "group"`: `observe`
        (engenho's default) or `mutate`. Destructive operations always need
        the daemon's user or root.
      '';
    };

    # Remote control (`engenho ctl --remote`): TLS 1.3, each client admitted by
    # the pin of its key, the daemon known to clients by the pin of its own
    # (`data_dir/control/identity/`, printed by `engenho ctl control show`).
    # Never engenho's cluster CA. Off unless enabled.
    control.remote = {
      enable = optional types.bool ''
        Listen for remote control. engenho's default is off; the local socket
        is always on.
      '';
      listenAddr = optional types.str ''
        `address:port` to listen on (engenho's default `0.0.0.0:7443`). The
        pins are what admit a client; a deployment still restricts the port to
        its tailnet with the firewall.
      '';
      authorizedClients = mkOption {
        default = [ ];
        description = ''
          Who may connect, and what each may do. The pin is the SHA-256 of the
          client key's DER SubjectPublicKeyInfo — `engenho remote fingerprint
          <name>` prints it on the client. Revoking a client is removing it
          here: the daemon follows this file without a restart.
        '';
        type = types.listOf (types.submodule {
          options = {
            name = mkOption {
              type = types.strMatching "[^[:space:]]+";
              description = "The client's name: recorded as who acted.";
            };
            spkiSha256 = mkOption {
              type = types.strMatching "sha256:[0-9a-f]{64}";
              description = "The client key's pin: `sha256:<64 lowercase hex>`.";
            };
            tier = mkOption {
              type = types.enum [ "observe" "mutate" "destructive" ];
              description = ''
                What it may do. Declared here, on the daemon: a client's
                certificate never carries a tier.
              '';
            };
          };
        });
      };
    };

    fabric = optional (types.enum [ "in_binary" ]) ''
      How engenho's parts reach one another. `in_binary` is the only value and
      engenho's own default, so leaving this unset is equivalent. There is no
      NATS value: NATS is not engenho's fabric (docs/IMPROVEMENT-PLAN.md §5.1).
    '';

    # ── DEPRECATED, KEPT (MODULARIZE, DON'T DELETE) ─────────────────────────
    # engenho no longer reads a `teia` section: `fabric: in_binary` replaced it
    # (§5.1). The options stay declared because removing them would break
    # evaluation for any consumer that still sets them. Setting any of them
    # renders NOTHING and raises a `warnings` entry instead; see `config.warnings`
    # below.
    teia = {
      servers = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "nats://127.0.0.1:4222" ];
        description = ''
          DEPRECATED and ignored: engenho does not read a `teia` section
          (NATS is not engenho's fabric). Setting it raises a warning.
        '';
      };
      cluster = optional types.str
        "DEPRECATED and ignored (teia subject namespace). Setting it raises a warning.";
      credentialsPath = optional types.path
        "DEPRECATED and ignored (NATS credentials file). Setting it raises a warning.";
      connectTimeoutSeconds = optional types.ints.unsigned
        "DEPRECATED and ignored (NATS connect timeout). Setting it raises a warning.";
    };
  };

  # A deprecated `teia` option that is set is an operator who believes it does
  # something. It does not, so say so at eval, once, naming what replaced it.
  # "Set" is exactly "the old render would have emitted a `teia` section":
  # `prune` below dropped `[ ]` and `null`, so those are the unset values.
  config.warnings =
    let t = config.services.engenho.config.teia;
    in lib.optional
      (t.servers != [ ] || t.cluster != null || t.credentialsPath != null
        || t.connectTimeoutSeconds != null)
      "services.engenho.config.teia is deprecated and ignored: NATS is not engenho's fabric, and engenho no longer reads a `teia` section. Its replacement is `services.engenho.config.fabric = \"in_binary\"`, which is also the default. Remove the teia settings.";

  # Remote control with nobody pinned is a listener nobody can use, and two
  # clients sharing a name or a pin make the audit's "who acted" ambiguous.
  # engenho refuses both at boot too; here they are eval errors.
  config.assertions =
    let
      remote = config.services.engenho.config.control.remote;
      unique = f: let xs = map f remote.authorizedClients; in lib.length (lib.unique xs) == lib.length xs;
    in
    [
      {
        assertion = remote.enable != true || remote.authorizedClients != [ ];
        message = "services.engenho.config.control.remote.enable needs authorizedClients: with none pinned, no client could connect.";
      }
      {
        assertion = unique (c: c.name) && unique (c: c.spkiSha256);
        message = "services.engenho.config.control.remote.authorizedClients: every client needs its own name and its own pin.";
      }
    ];

  # ── The projection: typed options → the trio's YAML `settings` ──────────
  #
  # `mkDefault` so an operator can still drop to raw `services.engenho.settings`
  # for a key this surface does not model yet, without being blocked by a
  # conflict. Typed values win over engenho's internal defaults; raw settings
  # win over both.
  config.services.engenho.settings =
    let
      cfg = config.services.engenho.config;
      # Drop every unset leaf. An emitted `null` is NOT the same as absence:
      # engenho's progressive fold treats a present key as an explicit
      # operator opinion and stops deferring to its own prescribed default.
      prune = attrs:
        lib.filterAttrs (_: v: v != null && v != { } && v != [ ])
          (lib.mapAttrs (_: v: if lib.isAttrs v && !lib.isDerivation v then prune v else v) attrs);
    in
    lib.mkDefault (prune {
      cluster = { inherit (cfg.cluster) name region; };
      runtime = {
        listen_addr = cfg.runtime.listenAddr;
        kubelet_listen_addr = cfg.runtime.kubeletListenAddr;
        data_dir = cfg.runtime.dataDir;
        durable = cfg.runtime.durable;
        node_name = cfg.runtime.nodeName;
        kubeconfig_publish_path = cfg.runtime.kubeconfigPublishPath;
      kubeconfig_publish_visibility = cfg.runtime.kubeconfigPublishVisibility;
      pod_kubeconfig_publish_path = cfg.runtime.podKubeconfigPublishPath;
      advertise_address = cfg.runtime.advertiseAddress;
      remote_kubeconfig_publish_path = cfg.runtime.remoteKubeconfigPublishPath;
        kubelet_backend = cfg.runtime.kubeletBackend;
        runtime_classes = cfg.runtime.runtimeClasses;
        native_cgroups = cfg.runtime.nativeCgroups;
        native_security = cfg.runtime.nativeSecurity;
        native_mounts = cfg.runtime.nativeMounts;
        native_fs_group = cfg.runtime.nativeFsGroup;
        closure_signatures = cfg.runtime.closureSignatures;
        closure_trusted_keys = cfg.runtime.closureTrustedKeys;
        closure_local_builds = cfg.runtime.closureLocalBuilds;
        secrets_at_rest = cfg.runtime.secretsAtRest;
        kubelet_auth = cfg.runtime.kubeletAuth;
        api_audit = cfg.runtime.apiAudit;
        cert_rotation = cfg.runtime.certRotation;
        native_workloads = cfg.runtime.nativeWorkloads;
        health_reasons = cfg.runtime.healthReasons;
        stored_crds = cfg.runtime.storedCrds;
        batch_protobuf = cfg.runtime.batchProtobuf;
        deletion_generation = cfg.runtime.deletionGeneration;
        custom_resource_schema = cfg.runtime.customResourceSchema;
        native_slices = cfg.runtime.nativeSlices;
        host_path_allowlist = cfg.runtime.hostPathAllowlist;
        node_manifests_dir = cfg.runtime.nodeManifestsDir;
        # DERIVED, never a second hand-list: an explicit `podmanBinary` wins,
        # else the package's own bin path. So "kubelet drives podman, with no
        # resolvable podman" is not constructible by default — reaching it now
        # takes deliberately setting `podmanPackage = null` AND leaving
        # `podmanBinary` unset, which is the honest way to say "this node has
        # no podman".
        #
        # DELIBERATE EXCEPTION to this module's "an unset leaf is ABSENT"
        # rule, and the only one. Everywhere else, absence defers to engenho's
        # own tiered fold. Here the fold's answer is *wrong by construction*:
        # it resolves `podman` from `$PATH`, and nix knows something engenho
        # cannot — the store path, and that the launchd agent it generates has
        # no podman on PATH at all. So this leaf is emitted rather than
        # deferred. The `fake` arm still emits nothing, because a node that
        # drives no containers has no business naming a container runtime.
        podman_binary =
          if cfg.runtime.kubeletBackend == "fake" then
            null
          else if cfg.runtime.podmanBinary != null then
            cfg.runtime.podmanBinary
          else if cfg.runtime.podmanPackage != null then
            "${cfg.runtime.podmanPackage}/bin/podman"
          else
            null;
        leadership_timeout_seconds = cfg.runtime.leadershipTimeoutSeconds;
        tls = {
          enabled = cfg.runtime.tls.enabled;
          auto_generate = cfg.runtime.tls.autoGenerate;
          extra_sans = cfg.runtime.tls.extraSans;
        };
      };
      scheduler = {
        strategy = cfg.scheduler.strategy;
        namespace = cfg.scheduler.namespace;
        tick_interval_seconds = cfg.scheduler.tickIntervalSeconds;
      };
      controllers = {
        enable = cfg.controllers.enable;
        namespace = cfg.controllers.namespace;
        fallback_interval_seconds = cfg.controllers.fallbackIntervalSeconds;
        debounce_milliseconds = cfg.controllers.debounceMilliseconds;
        job_selector = cfg.controllers.jobSelector;
        reconcilers = {
          nix = { inherit (cfg.controllers.reconcilers.nix) enabled orphan; };
          flux = {
            inherit (cfg.controllers.reconcilers.flux) enabled orphan;
            bootstrap = {
              inherit (cfg.controllers.reconcilers.flux.bootstrap) url branch path;
              interval_seconds = cfg.controllers.reconcilers.flux.bootstrap.intervalSeconds;
              secret_ref = cfg.controllers.reconcilers.flux.bootstrap.secretRef;
            };
          };
        };
      };
      consistency.default_tier = cfg.consistency.defaultTier;
      networking = {
        service_cidr = cfg.networking.serviceCidr;
        datapath_mode = cfg.networking.datapathMode;
      };
      revoada.topology = {
        strategy = cfg.revoada.topology.strategy;
        min_nodes = cfg.revoada.topology.minNodes;
        grace_period_seconds = cfg.revoada.topology.gracePeriodSeconds;
      };
      fabric = cfg.fabric;
      control.socket = {
        inherit (cfg.control.socket) path access;
        group_tier = cfg.control.socket.groupTier;
      };
      control.remote = {
        inherit (cfg.control.remote) enable;
        listen_addr = cfg.control.remote.listenAddr;
        authorized_clients = map
          (c: { inherit (c) name tier; spki_sha256 = c.spkiSha256; })
          cfg.control.remote.authorizedClients;
      };
      # No `teia`: engenho does not read it (§5.1). The deprecated options
      # above warn instead of rendering.
    });
}

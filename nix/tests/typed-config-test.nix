# Eval-time proof that the typed surface behaves, without building engenho.
#
# Runs the option machinery over `typed-config.nix` alone (the trio's own
# `settings` option is stubbed) so the test stays IFD-free and pins the three
# properties that make the module worth having:
#
#   1. an unset leaf is ABSENT from the rendered YAML, not `null`
#   2. a set leaf lands at its snake_case wire key
#   3. a bad enum value FAILS EVAL rather than reaching the node
#   4. the deprecated `teia` options render nothing and warn (§5.1)
{ pkgs ? import <nixpkgs> { } }:
let
  inherit (pkgs) lib;

  # Stand-in for the top-level `warnings` option that NixOS, nix-darwin and
  # home-manager each declare; typed-config.nix writes to it.
  warningsStub = { lib, ... }: {
    options.warnings = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
    };
    # Likewise `assertions`.
    options.assertions = lib.mkOption {
      type = lib.types.listOf lib.types.attrs;
      default = [ ];
    };
  };

  # Evaluate typed-config.nix with a stub for the option the trio owns.
  evalConfig = userConfig:
    (lib.evalModules {
      modules = [
        ../typed-config.nix
        # Stand-in for `mkModuleTrio`'s `settings` (types.attrs).
        ({ lib, ... }: {
          options.services.engenho.settings = lib.mkOption {
            type = lib.types.attrs;
            default = { };
          };
        })
        warningsStub
        userConfig
      ];
      specialArgs = { inherit pkgs; };
    }).config;
  evalWith = userConfig: (evalConfig userConfig).services.engenho.settings;
  warningsOf = userConfig: (evalConfig userConfig).warnings;
  # The messages of the assertions that do not hold.
  failingAssertions = userConfig:
    map (a: a.message) (builtins.filter (a: !a.assertion) (evalConfig userConfig).assertions);

  pinA = "sha256:${lib.fixedWidthString 64 "a" ""}";
  pinB = "sha256:${lib.fixedWidthString 64 "b" ""}";

  # Same, but with a home-manager-shaped context: `config.home.homeDirectory`
  # exists. This is what `dataDir`'s default keys off to tell a per-user agent
  # from a system daemon.
  evalAsHomeManager = userConfig:
    (lib.evalModules {
      modules = [
        ../typed-config.nix
        ({ lib, ... }: {
          options.services.engenho.settings = lib.mkOption {
            type = lib.types.attrs;
            default = { };
          };
          options.home.homeDirectory = lib.mkOption { type = lib.types.str; };
          config.home.homeDirectory = "/Users/probe";
        })
        warningsStub
        userConfig
      ];
      specialArgs = { inherit pkgs; };
    }).config.services.engenho.settings;

  # ── 1. Absence, not null ────────────────────────────────────────────────
  # THE property this module exists for. engenho's tiered fold supplies its
  # own prescribed defaults — including the DERIVED per-node cluster name. A
  # key written as `null` is read as an explicit operator opinion and
  # SUPPRESSES that fold, so an "empty" config would silently un-derive every
  # node's identity. Absence is the only correct encoding of "unset".
  empty = evalWith { };

  # ── 2. Set leaves reach their wire keys ─────────────────────────────────
  populated = evalWith {
    services.engenho.config = {
      runtime = {
        listenAddr = "0.0.0.0:6443";
        kubeletBackend = "fake";
        tls.enabled = false;
      };
      scheduler.strategy = "bin_pack";
      controllers.enable = { gc = false; };
      networking.datapathMode = "compute_only";
      teia.servers = [ "nats://10.0.0.1:4222" ];
    };
  };

  # ── teia is deprecated: kept as options, never rendered (§5.1) ──────────
  # Every teia leaf set, as a consumer that predates the deprecation would.
  legacyTeia = {
    services.engenho.config.teia = {
      servers = [ "nats://10.0.0.1:4222" ];
      cluster = "rio";
      credentialsPath = "/etc/nats/engenho.creds";
      connectTimeoutSeconds = 15;
    };
  };
  teiaDeprecated = w: lib.any (lib.hasInfix "services.engenho.config.teia is deprecated") w;

  checks = [
    # An empty config renders EXACTLY ONE key, and that exception is
    # deliberate. `podman_binary` is derived rather than deferred because
    # engenho's own fold resolves `podman` from `$PATH`, and the launchd agent
    # this module generates has no podman on its PATH — measured 2026-08-28,
    # where every pod sat with no status for hours and the only symptom was an
    # empty k9s screen. nix knows the store path; the running daemon does not.
    #
    # Asserted as an EXACT equality rather than a "contains" so the exception
    # cannot quietly grow a second member: any other leaf that starts leaking
    # into an empty config still fails this check.
    { name = "unset-config-renders-only-the-derived-podman-binary";
      ok = empty == { runtime.podman_binary = "${pkgs.podman}/bin/podman"; };
      got = builtins.toJSON empty; }

    # And the exception is SCOPED: a node that drives no containers names no
    # container runtime, so the `fake` backend renders empty after all.
    { name = "fake-backend-renders-no-podman-binary";
      ok = !((evalWith {
               services.engenho.config.runtime.kubeletBackend = "fake";
             }).runtime ? podman_binary);
      got = builtins.toJSON (evalWith {
              services.engenho.config.runtime.kubeletBackend = "fake";
            }); }

    { name = "no-null-leaks-into-yaml";
      ok = !(lib.hasInfix "null" (builtins.toJSON populated));
      got = builtins.toJSON populated; }

    { name = "camelCase-option-becomes-snake_case-key";
      ok = populated.runtime.listen_addr == "0.0.0.0:6443";
      got = builtins.toJSON (populated.runtime or { }); }

    # The node-manifests directory: absent unless the operator names one,
    # so engenho's own `/etc/engenho/manifests.d` default shows through.
    { name = "node-manifests-dir-absent-unless-set";
      ok = !(empty.runtime ? node_manifests_dir)
        && (evalWith {
             services.engenho.config.runtime.nodeManifestsDir = "/etc/engenho/manifests.d";
           }).runtime.node_manifests_dir == "/etc/engenho/manifests.d";
      got = builtins.toJSON (evalWith {
              services.engenho.config.runtime.nodeManifestsDir = "/etc/engenho/manifests.d";
            }); }

    { name = "nested-tls-is-projected";
      ok = populated.runtime.tls.enabled == false;
      got = builtins.toJSON (populated.runtime.tls or { }); }

    { name = "enum-value-passes-through";
      ok = populated.scheduler.strategy == "bin_pack"
        && populated.networking.datapath_mode == "compute_only";
      got = builtins.toJSON { s = populated.scheduler; n = populated.networking; }; }

    { name = "unset-sections-absent-when-others-set";
      # `consistency` and `revoada` were never touched above — they must not
      # appear at all, or they would suppress engenho's own defaults.
      ok = !(populated ? consistency) && !(populated ? revoada);
      got = builtins.toJSON (lib.attrNames populated); }

    # ── 4. teia: evaluates, renders nothing, warns ───────────────────────
    # `populated` above sets `teia.servers` among real settings: the section
    # must not reach the YAML, because engenho no longer reads it.
    { name = "deprecated-teia-is-not-rendered";
      ok = !(populated ? teia) && !((evalWith legacyTeia) ? teia);
      got = builtins.toJSON { populated = lib.attrNames populated;
                              legacy = evalWith legacyTeia; }; }

    { name = "setting-any-teia-option-warns";
      ok = lib.all (u: teiaDeprecated (warningsOf u)) [
        legacyTeia
        { services.engenho.config.teia.servers = [ "nats://10.0.0.1:4222" ]; }
        { services.engenho.config.teia.cluster = "rio"; }
      ];
      got = builtins.toJSON (warningsOf legacyTeia); }

    { name = "unset-teia-does-not-warn";
      ok = warningsOf { } == [ ];
      got = builtins.toJSON (warningsOf { }); }

    { name = "fabric-in_binary-renders-at-its-wire-key";
      ok = (evalWith { services.engenho.config.fabric = "in_binary"; }).fabric or null
        == "in_binary";
      got = builtins.toJSON (evalWith { services.engenho.config.fabric = "in_binary"; }); }

    { name = "a-nats-fabric-is-rejected-at-eval";
      ok = !(builtins.tryEval
        (evalWith { services.engenho.config.fabric = "nats"; })
      ).success;
      got = "expected eval failure for fabric=nats"; }

    { name = "partial-controller-toggle-emits-only-what-was-set";
      ok = populated.controllers.enable == { gc = false; };
      got = builtins.toJSON (populated.controllers or { }); }

    # ── 3. A bad enum must FAIL EVAL ────────────────────────────────────
    # The whole point: `kubelet_backend = "docker"` in a freeform attrset
    # evaluates fine, renders fine, and dies on the node at boot. Typed, it
    # cannot get that far.
    { name = "bad-enum-is-rejected-at-eval";
      ok = !(builtins.tryEval
        (evalWith { services.engenho.config.runtime.kubeletBackend = "docker"; })
      ).success;
      got = "expected eval failure for kubeletBackend=docker"; }

    { name = "cri-backend-renders-at-its-wire-key";
      ok = ((evalWith { services.engenho.config.runtime.kubeletBackend = "cri"; }).runtime or { }).kubelet_backend or null == "cri";
      got = builtins.toJSON (evalWith { services.engenho.config.runtime.kubeletBackend = "cri"; }); }

    { name = "a-cri-runtime-class-carries-its-handler";
      ok = (lib.head ((evalWith {
             services.engenho.config.runtime.runtimeClasses = [
               { name = "youki"; backend = "cri"; handler = "youki"; }
             ];
           }).runtime.runtime_classes)).handler or null == "youki";
      got = builtins.toJSON (evalWith {
              services.engenho.config.runtime.runtimeClasses = [
                { name = "youki"; backend = "cri"; handler = "youki"; }
              ];
            }); }

    { name = "a-cri-runtime-class-carries-its-endpoint";
      ok = (lib.head ((evalWith {
             services.engenho.config.runtime.runtimeClasses = [
               { name = "crio"; backend = "cri"; endpoint = "unix:///run/crio/crio.sock"; }
             ];
           }).runtime.runtime_classes)).endpoint or null == "unix:///run/crio/crio.sock";
      got = builtins.toJSON (evalWith {
              services.engenho.config.runtime.runtimeClasses = [
                { name = "crio"; backend = "cri"; endpoint = "unix:///run/crio/crio.sock"; }
              ];
            }); }

    { name = "native-cgroups-renders-at-its-wire-key";
      ok = lib.all (mode: ((evalWith {
             services.engenho.config.runtime = { kubeletBackend = "native"; nativeCgroups = mode; };
           }).runtime or { }).native_cgroups or null == mode) [ "delegated" "off" ];
      got = builtins.toJSON (evalWith {
              services.engenho.config.runtime.nativeCgroups = "off";
            }); }

    { name = "native-cgroups-outside-its-enum-fails-eval";
      ok = !(builtins.tryEval (builtins.toJSON (evalWith {
             services.engenho.config.runtime.nativeCgroups = "on";
           }))).success;
      got = "nativeCgroups = on evaluated"; }

    { name = "native-workloads-renders-at-its-wire-key";
      ok = lib.all (mode: ((evalWith {
             services.engenho.config.runtime = { kubeletBackend = "native"; nativeWorkloads = mode; };
           }).runtime or { }).native_workloads or null == mode) [ "bound" "outlive" ];
      got = builtins.toJSON (evalWith {
              services.engenho.config.runtime.nativeWorkloads = "outlive";
            }); }

    { name = "native-workloads-outside-its-enum-fails-eval";
      ok = !(builtins.tryEval (builtins.toJSON (evalWith {
             services.engenho.config.runtime.nativeWorkloads = "detached";
           }))).success;
      got = "nativeWorkloads = detached evaluated"; }

    { name = "bad-scheduler-strategy-is-rejected";
      ok = !(builtins.tryEval
        (evalWith { services.engenho.config.scheduler.strategy = "random"; })
      ).success;
      got = "expected eval failure for scheduler.strategy=random"; }

    # ── 4. data_dir is user-appropriate ON THE HM ARM ONLY ──────────────
    # The defect this pins: `/var/lib/engenho` is engenho's own prescribed
    # default and is RIGHT for a system daemon, but an unprivileged user
    # launchd agent cannot write it. Nothing catches that at eval or at
    # activation -- the daemon boots, logs a correct-looking config, and
    # dies on `fjall open ... PermissionDenied`, restarting every 10s.
    { name = "system-arm-leaves-data_dir-to-engenho";
      # No `config.home` => system arm => stay out of the way, so engenho's
      # own /var/lib default still applies.
      #
      # Asserts the ABSENCE OF data_dir specifically, not the absence of the
      # whole `runtime` block. It used the coarser proxy until `podman_binary`
      # became a derived leaf (see the exception above) and put a legitimate
      # key in `runtime` — at which point the proxy failed while the property
      # it stood for still held. Testing the actual claim is both correct now
      # and more honest about what this check is for.
      ok = !(((evalWith { }).runtime or { }) ? data_dir);
      got = builtins.toJSON (evalWith { }); }

    { name = "home-manager-arm-derives-data_dir-under-HOME";
      # `or null` deliberately: without it a regression that drops the key
      # throws `attribute 'runtime' missing` from inside builtins.filter,
      # which fails the build but never names the row. A gate should say
      # WHICH invariant broke.
      ok = ((evalAsHomeManager { }).runtime or { }).data_dir or null
        == "/Users/probe/.local/share/engenho";
      got = builtins.toJSON ((evalAsHomeManager { }).runtime or { }); }

    { name = "control-socket-renders-at-its-wire-keys";
      ok = (evalWith {
             services.engenho.config.control.socket = {
               path = "/run/engenho/control.sock";
               access = "group";
               groupTier = "mutate";
             };
           }).control or null == {
             socket = {
               path = "/run/engenho/control.sock";
               access = "group";
               group_tier = "mutate";
             };
           };
      got = builtins.toJSON ((evalWith {
             services.engenho.config.control.socket.access = "group";
           }).control or null); }

    { name = "an-unset-control-section-is-absent";
      ok = !((evalWith { }) ? control);
      got = builtins.toJSON (evalWith { }); }

    { name = "a-relative-or-overlong-socket-path-fails-eval";
      ok = !(builtins.tryEval (builtins.toJSON (evalWith {
             services.engenho.config.control.socket.path = "control.sock";
           }))).success
        && !(builtins.tryEval (builtins.toJSON (evalWith {
             services.engenho.config.control.socket.path = "/${lib.fixedWidthString 110 "d" ""}";
           }))).success;
      got = "a relative path or a 111-byte path evaluated"; }

    { name = "a-group-tier-above-mutate-fails-eval";
      ok = !(builtins.tryEval (builtins.toJSON (evalWith {
             services.engenho.config.control.socket.groupTier = "destructive";
           }))).success;
      got = "groupTier = destructive evaluated"; }

    { name = "control-remote-renders-at-its-wire-keys";
      ok = ((evalWith {
             services.engenho.config.control.remote = {
               enable = true;
               listenAddr = "100.64.0.1:7443";
               authorizedClients = [ { name = "ryn"; spkiSha256 = pinA; tier = "destructive"; } ];
             };
           }).control or { }).remote or null == {
             enable = true;
             listen_addr = "100.64.0.1:7443";
             authorized_clients = [ { name = "ryn"; spki_sha256 = pinA; tier = "destructive"; } ];
           };
      got = builtins.toJSON ((evalWith {
             services.engenho.config.control.remote.enable = true;
           }).control or null); }

    { name = "a-malformed-pin-fails-eval";
      ok = !(builtins.tryEval (builtins.toJSON (evalWith {
             services.engenho.config.control.remote.authorizedClients =
               [ { name = "ryn"; spkiSha256 = "sha256:ABC"; tier = "observe"; } ];
           }))).success;
      got = "a malformed pin evaluated"; }

    { name = "remote-control-with-nobody-pinned-is-an-assertion";
      ok = lib.any (lib.hasInfix "needs authorizedClients")
             (failingAssertions { services.engenho.config.control.remote.enable = true; })
        && failingAssertions { } == [ ];
      got = builtins.toJSON (failingAssertions { services.engenho.config.control.remote.enable = true; }); }

    { name = "two-clients-with-one-name-or-one-pin-is-an-assertion";
      ok = lib.all (clients: lib.any (lib.hasInfix "its own name and its own pin")
             (failingAssertions { services.engenho.config.control.remote.authorizedClients = clients; }))
           [
             [ { name = "a"; spkiSha256 = pinA; tier = "observe"; } { name = "a"; spkiSha256 = pinB; tier = "observe"; } ]
             [ { name = "a"; spkiSha256 = pinA; tier = "observe"; } { name = "b"; spkiSha256 = pinA; tier = "observe"; } ]
           ];
      got = "duplicates passed"; }

    { name = "reconcilers-render-nothing-until-set";
      ok = !((empty.controllers or { }) ? reconcilers);
      got = builtins.toJSON empty; }

    { name = "flux-reconciler-renders-its-wire-keys";
      ok = (evalWith {
             services.engenho.config.controllers.reconcilers = {
               nix.enabled = false;
               flux = {
                 enabled = true;
                 bootstrap = { url = "https://github.com/pleme-io/k8s"; path = "clusters/plo"; intervalSeconds = 60; };
               };
             };
           }).controllers.reconcilers == {
             nix.enabled = false;
             flux = {
               enabled = true;
               bootstrap = { url = "https://github.com/pleme-io/k8s"; path = "clusters/plo"; interval_seconds = 60; };
             };
           };
      got = builtins.toJSON ((evalWith {
             services.engenho.config.controllers.reconcilers.flux.enabled = true;
           }).controllers or { }); }

    { name = "an-unknown-orphan-policy-fails-eval";
      ok = !(builtins.tryEval (builtins.toJSON (evalWith {
             services.engenho.config.controllers.reconcilers.nix.orphan = "prune";
           }))).success;
      got = "orphan = prune evaluated"; }

    { name = "explicit-data_dir-still-wins-on-the-hm-arm";
      ok = ((evalAsHomeManager {
             services.engenho.config.runtime.dataDir = "/tmp/elsewhere";
           }).runtime or { }).data_dir or null == "/tmp/elsewhere";
      got = builtins.toJSON ((evalAsHomeManager {
             services.engenho.config.runtime.dataDir = "/tmp/elsewhere";
           }).runtime or { }); }
  ];

  failed = builtins.filter (c: !c.ok) checks;
in
if failed == [ ]
then pkgs.runCommand "engenho-typed-config-test" { } ''
  echo "engenho typed-config: ${toString (builtins.length checks)} checks passed" > $out
''
else throw ''
  engenho typed-config test FAILED:
  ${lib.concatMapStringsSep "\n" (c: "  ✗ ${c.name}\n      got: ${c.got}") failed}
''

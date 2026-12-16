{
  description = "engenho — typed, attested, Rust-native Kubernetes runtime. One single-binary distribution wire-compatible with kubectl/CRI/CNI/etcd-v3; generation-driven typed resource registry from upstream OpenAPI v3; Pillar 7 runtime half; sibling to magma.";

  # substrate.rust.workspace dispatches over Cargo.gen.lock (the slim gen delta,
  # reconstructed to the full BuildSpec in pure Nix) — no crate2nix, no Cargo.nix.
  inputs = {
    substrate.url = "github:pleme-io/substrate";
    # For lib.genAttrs in the engenho-mcp secondary-package graft below.
    nixpkgs.follows = "substrate/nixpkgs";
    blue = {
      url = "github:pleme-io/blue";
      inputs.substrate.follows = "substrate";
    };
  };

  outputs = { self, substrate, nixpkgs, blue, ... }:
    let
      inherit (nixpkgs) lib;

      # ── checks.<system>.tests: `cargo test` over the workspace ─────────
      # Substrate 83bab67's opt-in runner (lib/build/rust/workspace-tests.nix):
      # `cargo test --frozen` over a vendor dir built from Cargo.lock, reading
      # this repo's [profile.*] itself. The two runs are test.yml's gate: every
      # target with every feature (engenho gates real code behind with-tameshi,
      # with-sui-eval, openapi-roundtrip, mock, …), then the doctests, which
      # `--all-targets` leaves out. Both runs share one build tree. Both pass
      # `--no-fail-fast`, as test.yml does: a red build then reports every
      # failing test binary, not the first, so one ~17 GB build is enough to
      # count what is red.
      #
      # System libraries. Of the -sys crates in Cargo.lock only openssl-sys
      # needs one from nixpkgs (pkg-config + openssl; sui-store turns reqwest's
      # `default-tls` on, see the OCI comment below). aws-lc-sys 0.41 (cc
      # builder, no cmake unless asked), libsqlite3-sys (sqlx's `bundled`),
      # lzma-sys and zstd-sys compile their vendored C with stdenv's cc, and
      # the darwin ones (core-foundation, security-framework,
      # system-configuration, fsevent, kqueue) link frameworks from stdenv's
      # SDK, so they need nothing here.
      #
      # Tests the build sandbox cannot run, skipped by exact name (libtest
      # `--exact --skip`), each for a fact about the sandbox:
      #   * the live-oracle binaries. They diff engenho against a live
      #     Kubernetes cluster, and the sandbox has none. The names are read
      #     from .config/nextest.toml's default filter, the one list every
      #     nextest gate uses, so they are not restated here. Each binary holds
      #     one test named after it, which is what lets a binary name serve as
      #     a test name.
      #   * Cargo.toml's metadata.substrate.tests.skip, the list substrate's
      #     per-crate release gate reads too.
      # A skip that stops matching (a renamed test, a second test in an oracle
      # binary) lets the test run and fail on the missing oracle or daemon, so
      # drift turns this check red rather than quietly skipping more.
      nextestDefaultFilter =
        (builtins.fromTOML (builtins.readFile ./.config/nextest.toml)).profile.default.default-filter;
      oracleBinaries = lib.concatLists (builtins.filter builtins.isList
        (builtins.split "binary\\(=([A-Za-z0-9_]+)\\)" nextestDefaultFilter));
      cargoTestSkips = (lib.importTOML ./Cargo.toml).workspace.metadata.substrate.tests.skip;
      crateSkips = lib.concatLists (lib.attrValues (builtins.removeAttrs cargoTestSkips [ "engenho-diff" ]));
      sandboxSkips =
        if oracleBinaries == [ ]
        then throw ''
          engenho flake: .config/nextest.toml's profile.default.default-filter
          names no `binary(=…)`, so checks.tests would run the live-oracle
          binaries in a sandbox with no oracle. Name them there, one binary each.
        ''
        else if cargoTestSkips.engenho-diff or [ ] != lib.filter (n: builtins.pathExists (./engenho-diff/tests + "/${n}.rs")) oracleBinaries
        then throw "engenho flake: Cargo.toml metadata.substrate.tests.skip.engenho-diff must name the oracle binaries .config/nextest.toml filters out"
        else oracleBinaries ++ crateSkips;
      testsCargo = {
        runs = [
          {
            args = [ "--workspace" "--all-features" "--all-targets" "--no-fail-fast" ];
            harnessArgs = [ "--exact" ] ++ lib.concatMap (name: [ "--skip" name ]) sandboxSkips;
          }
          { args = [ "--workspace" "--all-features" "--doc" "--no-fail-fast" ]; }
        ];
        nativeBuildInputs = [ "pkg-config" ];
        buildInputs = [ "openssl" ];
      };

      # The build reads code, not prose: a documentation edit must not rebuild
      # (and on a consumer's rebuild, restart) the daemon. substrate's
      # source-policy drops top-level docs/ and *.md; no crate embeds them, and
      # ci/doc-sources reads docs/ from the checkout, not from the build. The
      # cargo test check still gets the whole tree (substrate `testSrc`), since
      # engenho-revoada's retracted_safety_claims reads docs/*.md.
      prose = "excluded";

      base = substrate.rust.workspace {
        src = ./.;
        inherit prose;
        member = "engenho";
        tests.cargo = testsCargo;
      };

      blueGreeterComponent = system:
        import ./engenho-kubelet/tests/blue_greeter_component.nix { inherit system blue; };
      blueComponentSystems = [ "x86_64-linux" "aarch64-linux" ];
      blueComponentTests = system: (substrate.rust.workspace {
        src = ./.;
        inherit prose;
        member = "engenho";
        tests.cargo = {
          runs = [{ args = [ "-p" "engenho-kubelet" "--all-features" "--test" "wasm_backend_blue_component" "--no-fail-fast" ]; }];
          env.ENGENHO_BLUE_GREETER_COMPONENT = "${blueGreeterComponent system}";
          inherit (testsCargo) nativeBuildInputs buildInputs;
        };
      }).checks.${system}.tests;
      crdSchemaOracleTests = system: (substrate.rust.workspace {
        src = ./.;
        inherit prose;
        member = "engenho";
        tests.cargo = {
          runs = [{ args = [ "-p" "engenho-apiserver" "--test" "crd_schema_upstream_parity" "--no-fail-fast" "--" "--nocapture" ]; }];
          env.ENGENHO_KUBE_APISERVER = "${(pkgsFor system).kubernetes}/bin/kube-apiserver";
          env.ENGENHO_ETCD = "${(pkgsFor system).etcd}/bin/etcd";
          inherit (testsCargo) nativeBuildInputs buildInputs;
        };
      }).checks.${system}.tests;
      gitopsTests = system: (substrate.rust.workspace {
        src = ./.;
        inherit prose;
        member = "engenho";
        tests.cargo = {
          runs = [
            { args = [ "-p" "engenho-config" "--no-fail-fast" ]; }
            { args = [ "-p" "engenho-gitops" "--all-features" "--no-fail-fast" ]; }
            { args = [ "-p" "engenho-runtime" "--lib" "--no-fail-fast" ]; }
          ];
          inherit (testsCargo) nativeBuildInputs buildInputs;
        };
      }).checks.${system}.tests;
      criTests = system: (substrate.rust.workspace {
        src = ./.;
        inherit prose;
        member = "engenho";
        tests.cargo = {
          runs = [
            {
              args = [ "-p" "engenho-kubelet" "--lib" "--no-fail-fast" ];
              harnessArgs = [ "cri" "config_bridge::" "pod_volume::" "pod_sandbox::" "podman_api::" "kubelet::" "exec_channel::" ];
            }
            { args = [ "-p" "engenho-kubelet" "--test" "backend_conformance" "--no-fail-fast" ]; }
            { args = [ "-p" "engenho-kubelet" "--test" "exec_over_a_real_socket" "--no-fail-fast" ]; }
          ];
          inherit (testsCargo) nativeBuildInputs buildInputs;
        };
      }).checks.${system}.tests;
      propertyStressTests = system: (substrate.rust.workspace {
        src = ./.;
        inherit prose;
        member = "engenho";
        tests.cargo = testsCargo // {
          runs = [ ((builtins.head testsCargo.runs) // { args = (builtins.head testsCargo.runs).args ++ [ "--profile" "stress" ]; }) ];
          env.PROPTEST_CASES = "4096";
        };
      }).checks.${system}.tests;

      # `engenho-mcp` — the MCP surface for engenho-managed clusters (crate
      # engenho-mcp). The fleet's claude MCP overlay consumes
      # `engenho.packages.<system>.engenho-mcp`, but the bare `member = "engenho"`
      # build dropped it. Restore as a second member build grafted per-system.
      mcpBase = substrate.rust.workspace {
        src = ./.;
        inherit prose;
        member = "engenho-mcp";
      };
      # `engenho-cluster-config-render` — the SAME graft, for the same
      # reason, and it was missing.
      #
      # ── ★ WHY THIS IS A BUG FIX, NOT A NEW FEATURE ──────────────────
      # `kindling-profiles`' `profiles/nixos-k3s-vm/default.nix:37` reads
      # `inputs.engenho.packages.${system}.engenho-cluster-config-render`
      # to render a cluster's config into the VM image. That attribute did
      # not exist: `member = "engenho"` builds one member, and the only
      # `engenho-cluster-config-render` outputs here were the two OCI
      # IMAGES (`-image-amd64`/`-image-arm64`) — an image cannot be a
      # NixOS `environment.etc` input.
      #
      # Measured 2026-08-27: every `kikai up --cluster engenho-local`
      # failed in PREFLIGHT with `attribute
      # 'engenho-cluster-config-render' missing`, so the local k3s VM
      # could not be built at all. The images built fine, which is why
      # nothing else flagged it.
      renderBase = substrate.rust.workspace {
        src = ./.;
        inherit prose;
        member = "engenho-cluster-config-render";
      };
      mcpSystems = [ "aarch64-darwin" "x86_64-darwin" "x86_64-linux" "aarch64-linux" ];
      # The secondary members only; `mergeOutputs` below lays them over
      # base's packages per system.
      memberPackages = lib.genAttrs mcpSystems (system: {
        engenho-mcp = mcpBase.packages.${system}.default;
        engenho-cluster-config-render = renderBase.packages.${system}.default;
      });

      # ============================================================
      # OCI images — Nix-native, Pillar 8 (no Dockerfiles). Restores
      # `packages.<system>.<toolName>-image-<arch>`, the attrs
      # `.github/workflows/release.yml`'s `image-push.yml` calls
      # expect (`nix build .#engenho-mcp-image-amd64` etc.) and which
      # every release since v0.7.1 has failed to find (the
      # crate2nix → gen-pattern flake migrations dropped them).
      #
      # Root cause of the CVEs a trivy scan found in the last
      # successfully-published tag (ghcr.io/pleme-io/engenho-mcp:0.7.0,
      # commit 3c1432e): that image was built from a Dockerfile
      # (`FROM gcr.io/distroless/cc-debian12`, deleted in 78be81e) —
      # the libssl3 CVEs were the Debian base image's package. This
      # dockerTools image carries no distro base and no dpkg package
      # database, so that package is gone.
      #
      # OpenSSL itself is NOT gone (measured 2026-09-19). `cargo tree -p
      # engenho-mcp` shows no openssl-sys because cargo resolves features
      # per package, but this image is built by lockfile-builder from
      # Cargo.gen.lock's ONE workspace-wide resolve. There, sui-store
      # 0.1.153 (engenho-fonte-cli -> with-sui-eval -> sui-eval) asks
      # reqwest for its default features, so reqwest carries
      # `default-tls`. The x86_64-linux engenho-mcp derivation depends
      # on rust_openssl-sys 0.9.116, built against
      # openssl-static-x86_64-unknown-linux-musl-3.6.2, so the binary
      # links OpenSSL statically, where no package database lists it.
      # The fix is sui 66a289f, which is in no sui release yet.
      # ci/no-c-tls.tlisp records sui-store as the one known source and
      # fails on any other.
      #
      # `genBuild = true` drives substrate's lockfile-builder (the
      # same gen-based engine `base`/`mcpBase` already use above) —
      # no crate2nix, no Cargo.nix, consistent with the workspace's
      # 2026-07-17 migration off crate2nix (Cargo.nix regen was
      # failing in the auto-release bump job).
      mkToolImage = import "${substrate}/lib/build/rust/tool-image.nix" {
        inherit nixpkgs;
        # Only gates the native-binary/devShell side of tool-image.nix
        # (unused here — we only read `.packages.dockerImage-{amd64,arm64}`
        # below); `mkImage` always targets x86_64-linux/aarch64-linux
        # for the actual container regardless of this value.
        system = "x86_64-linux";
      };

      mkToolImages = toolName: (mkToolImage {
        inherit toolName;
        packageName = toolName;
        src = ./.;
        inherit prose;
        repo = "pleme-io/engenho";
        genBuild = true;
        architectures = [ "amd64" "arm64" ];
      }).packages;

      mcpImages = mkToolImages "engenho-mcp";
      renderImages = mkToolImages "engenho-cluster-config-render";

      imageAttrs = {
        engenho-mcp-image-amd64 = mcpImages.dockerImage-amd64;
        engenho-mcp-image-arm64 = mcpImages.dockerImage-arm64;
        engenho-cluster-config-render-image-amd64 = renderImages.dockerImage-amd64;
        engenho-cluster-config-render-image-arm64 = renderImages.dockerImage-arm64;
      };
      # Linux-only — dockerTools images have no meaning on darwin systems.
      imageSystems = [ "x86_64-linux" "aarch64-linux" ];

      # ── The module trio ────────────────────────────────────────────────
      # engenho's `main.rs` has documented this integration since it was
      # written ("the verb the substrate `mkModuleTrio` factory invokes"),
      # but no module existed: the whole repo contained ONE .nix file, and
      # `nixosModules` / `darwinModules` / `homeManagerModules` were all
      # absent. So "every node runs its own engenho by default" had no way
      # to actually start one.
      #
      # `hmNamespace = "services"` (not the "programs" default) is
      # deliberate: it puts the option path at `services.engenho.*` on ALL
      # THREE arms, which is what lets one typed-config module serve them
      # all instead of three copies with three chances to drift.
      trio = (import "${substrate}/lib/module-trio.nix" {
        inherit lib;
      }).mkModuleTrio {
        name = "engenho";
        description = "engenho — typed, attested, Rust-native Kubernetes runtime";
        binaryName = "engenho";
        packageAttr = "engenho";
        hmNamespace = "services";

        # Both arms, because engenho is legitimately either: a per-user
        # local cluster on a workstation (HM user agent), or the node
        # runtime on a server (system daemon). `daemonSubcommand` matches
        # engenho's actual CLI verb — the bare form boots the daemon too,
        # but naming it keeps the generated unit self-describing.
        withSystemDaemon = true;
        withUserDaemon = true;
        daemonSubcommand = "daemon";

        # The daemon ends on purpose: `engenho ctl runtime exit` with a halt
        # intent exits 0 and means "stay down", a relaunch intent exits 75
        # and means "bring me back" (docs/CONTROL-PLANE.md). Under the
        # service managers' `always` a halt is relaunched like a crash, so
        # both arms restart on failure only.
        daemonRestartPolicy = "on-failure";

        # engenho reads shikumi TieredConfig, so the YAML the trio deploys
        # IS its file tier. Defaults stay EMPTY on purpose: engenho's own
        # progressive fold already supplies prescribed defaults, and a key
        # written here would be read as an explicit operator opinion that
        # SUPPRESSES that fold — including the derived per-node cluster
        # name. See nix/typed-config.nix's `prune`.
        withShikumiConfig = true;
        shikumiDefaults = { };

        extraNixosConfigFn = { cfg, lib, config, ... }:
          let
            runtime = cfg.config.runtime;
            native = runtime.kubeletBackend == "native";
            nativeDelegated = native && runtime.nativeCgroups != "off";
            outlive = native && runtime.nativeWorkloads == "outlive";
            cri = runtime.kubeletBackend == "cri"
              || lib.any (c: c.backend == "cri") (if runtime.runtimeClasses == null then [ ] else runtime.runtimeClasses);
            killMode = if outlive then "process" else "control-group";
            serviceConfig = config.systemd.services.engenho-daemon.serviceConfig;
          in
          lib.mkIf (cfg.daemon.enable or false) {
            systemd.services.engenho-daemon.after = lib.mkIf cri [ "containerd.service" "crio.service" ];
            systemd.services.engenho-daemon.serviceConfig = {
              Delegate = lib.mkIf nativeDelegated "yes";
              KillMode = lib.mkIf outlive (lib.mkOverride 90 "process");
              DelegateSubgroup = lib.mkIf (outlive && nativeDelegated) "supervisor";
            };
            assertions = [
              {
                assertion = (serviceConfig.KillMode or null) == killMode;
                message = ''
                  services.engenho: systemd.services.engenho-daemon must keep
                  KillMode=${killMode} while services.engenho.config.runtime.nativeWorkloads
                  is ${if outlive then "outlive" else "bound"}. Under `bound` only the
                  cgroup kill on stop keeps a restart from running every native pod
                  twice; under `outlive` the workloads must survive the daemon's stop.
                '';
              }
              {
                assertion = !nativeDelegated || builtins.elem (serviceConfig.Delegate or null) [ "yes" true ];
                message = ''
                  services.engenho: the native backend with nativeCgroups = "delegated"
                  needs systemd.services.engenho-daemon.serviceConfig.Delegate=yes.
                  Without it the daemon refuses every pod that declares a resource
                  limit. Set services.engenho.config.runtime.nativeCgroups = "off"
                  to run limits unenforced instead.
                '';
              }
            ];
          };
      };
      # The typed surface rides with every arm, so a consumer gets one
      # import and gets eval-time type checking with it.
      withTyped = m: { imports = [ m ./nix/typed-config.nix ]; };

      pkgsFor = system: nixpkgs.legacyPackages.${system};
      bluePkgsFor = system: import nixpkgs { inherit system; overlays = [ blue.overlays.default ]; };
      criEntryPoints = { cri = ""; cri-live = "live"; cri-conformance = "conformance"; };
      criApp = system: name: command: (bluePkgsFor system).blueApp {
        inherit name;
        program = ./tools/cri.b;
        tools = with (pkgsFor system); [ openssh nix ];
        env = { ENGENHO_CRI_COMMAND = command; };
      };

      # ── One merge for every output layer ───────────────────────────────
      # The layers used to be joined with a plain `//`, which replaces an
      # output that both sides declare. The module-trio layer declared
      # `checks` for typed-config, and so `checks.<system>` lost base's
      # `build` and `gen-confirm`: `nix flake check` built typed-config
      # alone (integration item I36).
      #
      # Per-system outputs now merge per system, and a name that two layers
      # both declare is an evaluation error: an output such as
      # `nixosModules`, or an attribute inside a per-system output such as
      # `checks.x86_64-linux.build`. No layer can replace another's output
      # without the flake failing to evaluate.
      perSystemOutputs = [ "packages" "checks" "apps" "devShells" ];
      disjointUnion = where: lhs: rhs:
        let clash = builtins.attrNames (builtins.intersectAttrs lhs rhs);
        in
          if clash == [ ] then lhs // rhs
          else throw ''
            engenho flake: ${where} declares ${lib.concatStringsSep ", " clash} in two
            layers. mergeOutputs never lets one layer replace another's output;
            declare it in one layer.
          '';
      mergeOutputs = lhs: rhs:
        let
          mergeShared = name:
            if builtins.elem name perSystemOutputs
            then lib.zipAttrsWith
              (system: sets: lib.foldl' (disjointUnion "${name}.${system}") { } sets)
              [ lhs.${name} rhs.${name} ]
            else disjointUnion "the flake" { ${name} = lhs.${name}; } { ${name} = rhs.${name}; };
        in
          lhs // rhs // lib.genAttrs (builtins.attrNames (builtins.intersectAttrs lhs rhs)) mergeShared;

      # ── checks.<system>.flake-surface ──────────────────────────────────
      # An evaluation-time check (it builds nothing) of what `nix flake check`
      # is given:
      #   1. mergeOutputs keeps both layers' checks for a system, and throws
      #      when two layers declare the same check.
      #   2. The flake's OWN output (`self`, so the real merge, not a copy of
      #      it) carries every check below on this system.
      # Put a plain `//` back between the layers and (2) fails evaluation,
      # naming the checks that went missing.
      requiredChecks = [ "build" "gen-confirm" "tests" "typed-config" ];
      mergeKeepsBoth =
        (mergeOutputs { checks.s = { a = 1; }; } { checks.s = { b = 2; }; }).checks.s == { a = 1; b = 2; };
      mergeRefusesClash =
        !(builtins.tryEval (builtins.deepSeq
          (mergeOutputs { checks.s = { a = 1; }; } { checks.s = { a = 2; }; }) true)).success;
      flakeSurface = system:
        let missing = lib.subtractLists (builtins.attrNames self.checks.${system}) requiredChecks;
        in
          if !mergeKeepsBoth
          then throw "engenho flake: mergeOutputs dropped a layer's checks for a system."
          else if !mergeRefusesClash
          then throw "engenho flake: mergeOutputs let one layer replace another's check."
          else if missing != [ ]
          then throw ''
            engenho flake: checks.${system} is missing ${lib.concatStringsSep ", " missing}.
            `nix flake check` would not build them. A layer merged with a plain
            `//` replaces every check the layers before it declared.
          ''
          else (pkgsFor system).runCommand "engenho-flake-surface" { } "touch $out";
    in
    lib.foldl' mergeOutputs { } [
      base

      {
        apps = lib.genAttrs mcpSystems (system: lib.mapAttrs (name: command: {
          type = "app";
          program = "${criApp system name command}/bin/${name}";
        }) criEntryPoints);
        checks = lib.genAttrs mcpSystems (system: {
          cri-tool = (pkgsFor system).runCommand "engenho-cri-tool-tests" { } ''
            ${(bluePkgsFor system).blue-with-bidamas}/bin/blue test ${./tools/cri.b} > $out
          '';
        });
      }

      {
        packages = lib.genAttrs mcpSystems (system:
          memberPackages.${system}
          // lib.optionalAttrs (builtins.elem system imageSystems) imageAttrs
          // lib.optionalAttrs (builtins.elem system blueComponentSystems) {
            blue-greeter-component = blueGreeterComponent system;
          });
      }

      {
        checks = lib.genAttrs mcpSystems (system: {
          # Eval-time proof for the typed surface (IFD-free — it stubs the
          # trio's `settings` option rather than building engenho, so it runs
          # anywhere `nix flake check` does). Red-run verified: weakening the
          # kubeletBackend enum, and disabling the null-prune, each turn it red.
          typed-config = import ./nix/tests/typed-config-test.nix {
            pkgs = pkgsFor system;
          };
          flake-surface = flakeSurface system;
          property-stress = propertyStressTests system;
          gitops = gitopsTests system;
          cri = criTests system;
        } // lib.optionalAttrs (lib.hasSuffix "-linux" system) {
          crd-schema-oracle = crdSchemaOracleTests system;
        } // lib.optionalAttrs (builtins.elem system blueComponentSystems) {
          blue-component = blueComponentTests system;
        } // lib.optionalAttrs (lib.hasSuffix "-linux" system) {
          native-delegation = import ./nix/tests/native-delegation-test.nix {
            inherit nixpkgs system;
            module = self.nixosModules.engenho;
            package = self.packages.${system}.default;
          };
        } // lib.optionalAttrs (system == "x86_64-linux") {
          native-cgroups-vm = import ./nix/tests/native-cgroups-vm.nix {
            pkgs = pkgsFor system;
            module = self.nixosModules.engenho;
            package = self.packages.${system}.default;
          };
          cri-vm = import ./nix/tests/cri-vm.nix {
            pkgs = pkgsFor system;
            module = self.nixosModules.engenho;
            package = self.packages.${system}.default;
            runtime = "containerd";
          };
          cri-vm-crio = import ./nix/tests/cri-vm.nix {
            pkgs = pkgsFor system;
            module = self.nixosModules.engenho;
            package = self.packages.${system}.default;
            runtime = "crio";
          };
          native-outlive-vm = import ./nix/tests/native-outlive-vm.nix {
            pkgs = pkgsFor system;
            module = self.nixosModules.engenho;
            package = self.packages.${system}.default;
          };
        });
      }

      {
        nixosModules.default = withTyped trio.nixosModule;
        nixosModules.engenho = withTyped trio.nixosModule;
        darwinModules.default = withTyped trio.darwinModule;
        darwinModules.engenho = withTyped trio.darwinModule;
        homeManagerModules.default = withTyped trio.homeManagerModule;
        homeManagerModules.engenho = withTyped trio.homeManagerModule;
      }
    ];
}

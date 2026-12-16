{ pkgs, module, package, runtime }:
let
  inherit (pkgs) lib;

  image = pkgs.dockerTools.buildImage {
    name = "docker.io/library/conformance";
    tag = "1";
    copyToRoot = pkgs.buildEnv { name = "conformance-root"; paths = [ pkgs.busybox ]; pathsToLink = [ "/bin" ]; };
    config = {
      Cmd = [ "/bin/sh" ];
      Env = [ "PATH=/bin" ];
    };
  };

  pauseRef = "registry.k8s.io/pause:3.10.2";

  pause = pkgs.dockerTools.buildImage {
    name = "registry.k8s.io/pause";
    tag = "3.10.2";
    copyToRoot = pkgs.buildEnv {
      name = "pause-root";
      paths = [
        pkgs.pkgsStatic.busybox
        (pkgs.writeTextFile { name = "pause"; destination = "/bin/pause"; executable = true; text = "#!/bin/sh\nexec sleep 2147483647\n"; })
      ];
      pathsToLink = [ "/bin" ];
    };
    config.Entrypoint = [ "/bin/pause" ];
  };

  probe = lib.concatStringsSep "; " [
    "echo cfg=$(cat /cfg/key)"
    "echo sec=$(cat /sec/key)"
    "echo written > /scratch/w && echo scratch=$(cat /scratch/w)"
    "echo uid=$(id -u) gid=$(id -g)"
    "grep -E '^(CapEff|NoNewPrivs):' /proc/self/status"
    "if touch /rootfs-probe 2>/dev/null; then echo rootfs=rw; else echo rootfs=ro; fi"
    "if test -s /var/run/secrets/kubernetes.io/serviceaccount/token; then echo token=present; fi"
    "echo wd=$(pwd)"
    "echo done"
    "exec sleep 3600"
  ];

  manifests = node: lib.concatMapStringsSep "\n---\n" builtins.toJSON [
    { apiVersion = "v1"; kind = "ConfigMap"; metadata = { name = "conf"; namespace = "default"; }; data.key = "from-configmap"; }
    { apiVersion = "v1"; kind = "Secret"; metadata = { name = "conf"; namespace = "default"; }; type = "Opaque"; data.key = "ZnJvbS1zZWNyZXQ="; }
    {
      apiVersion = "v1";
      kind = "Service";
      metadata = { name = "conf"; namespace = "default"; };
      spec = { selector.app = "conf"; ports = [ { port = 80; targetPort = 8080; } ]; };
    }
    {
      apiVersion = "v1";
      kind = "Pod";
      metadata = { name = "conf"; namespace = "default"; labels.app = "conf"; };
      spec = {
        nodeName = node;
        restartPolicy = "Always";
        terminationGracePeriodSeconds = 3;
        securityContext = { runAsUser = 1000; runAsGroup = 3000; runAsNonRoot = true; };
        containers = [
          {
            name = "conf";
            image = "docker.io/library/conformance:1";
            imagePullPolicy = "Never";
            command = [ "/bin/sh" "-c" probe ];
            workingDir = "/scratch";
            ports = [ { containerPort = 8080; } ];
            securityContext = {
              readOnlyRootFilesystem = true;
              allowPrivilegeEscalation = false;
              capabilities.drop = [ "ALL" ];
            };
            volumeMounts = [
              { name = "cfg"; mountPath = "/cfg"; }
              { name = "sec"; mountPath = "/sec"; }
              { name = "scratch"; mountPath = "/scratch"; }
            ];
          }
        ];
        volumes = [
          { name = "cfg"; configMap.name = "conf"; }
          { name = "sec"; secret.secretName = "conf"; }
          { name = "scratch"; emptyDir = { }; }
        ];
      };
    }
  ];

  bridge = builtins.toJSON {
    cniVersion = "1.0.0";
    name = "engenho-cri";
    plugins = [
      {
        type = "bridge";
        bridge = "cni0";
        isGateway = true;
        ipMasq = true;
        ipam = { type = "host-local"; ranges = [ [ { subnet = "10.88.0.0/16"; } ] ]; routes = [ { dst = "0.0.0.0/0"; } ]; };
      }
      { type = "portmap"; capabilities.portMappings = true; }
    ];
  };

  node = name: runtime: {
    imports = [ module runtime ];
    networking.hostName = name;
    virtualisation = { memorySize = 3072; cores = 2; diskSize = 4096; };
    environment.systemPackages = [ pkgs.kubectl pkgs.jq pkgs.cri-tools ];
    environment.etc."engenho/manifests.d/conformance.yaml".text = manifests name;
    services.engenho = {
      enable = true;
      inherit package;
      daemon.enable = true;
      config.runtime = { kubeletBackend = "cri"; nodeName = name; };
    };
  };

  containerd = {
    virtualisation.containerd.enable = true;
    environment.etc."cni/net.d/10-engenho-cri.conflist".text = bridge;
    systemd.services.conformance-image = {
      wantedBy = [ "multi-user.target" ];
      after = [ "containerd.service" ];
      requires = [ "containerd.service" ];
      before = [ "engenho-daemon.service" ];
      requiredBy = [ "engenho-daemon.service" ];
      serviceConfig = { Type = "oneshot"; RemainAfterExit = true; };
      script = lib.concatMapStringsSep "\n" (i: "${pkgs.containerd}/bin/ctr -n k8s.io images import ${i}") [ image pause ];
    };
  };

  crio = {
    virtualisation.cri-o = {
      enable = true;
      settings.crio.runtime.log_level = lib.mkForce "debug";
      pauseImage = pauseRef;
      pauseCommand = "/bin/pause";
    };
    systemd.services.conformance-image = {
      wantedBy = [ "multi-user.target" ];
      after = [ "crio.service" ];
      requires = [ "crio.service" ];
      before = [ "engenho-daemon.service" ];
      requiredBy = [ "engenho-daemon.service" ];
      serviceConfig = { Type = "oneshot"; RemainAfterExit = true; };
      script = lib.concatStringsSep "\n" [
        "${pkgs.skopeo}/bin/skopeo --insecure-policy copy docker-archive:${image} containers-storage:docker.io/library/conformance:1"
        "${pkgs.skopeo}/bin/skopeo --insecure-policy copy docker-archive:${pause} containers-storage:${pauseRef}"
      ];
    };
  };
in
pkgs.testers.runNixOSTest {
  name = "engenho-cri-${runtime}";

  nodes.${runtime} = node runtime { inherit containerd crio; }.${runtime};

  testScript = ''
    import json

    def kubectl(machine, args):
        return machine.succeed(f"KUBECONFIG=/var/lib/engenho/kubeconfig kubectl {args}")

    def conform(machine, socket):
        machine.wait_for_unit("engenho-daemon.service")
        machine.wait_until_succeeds(
            "KUBECONFIG=/var/lib/engenho/kubeconfig kubectl logs conf | grep -qx done",
            timeout=600,
        )
        logs = kubectl(machine, "logs conf")
        print(logs)
        for line in [
            "cfg=from-configmap",
            "sec=from-secret",
            "scratch=written",
            "uid=1000 gid=3000",
            "CapEff:\t0000000000000000",
            "NoNewPrivs:\t1",
            "rootfs=ro",
            "token=present",
            "wd=/scratch",
        ]:
            assert line in logs.splitlines(), f"{line!r} missing from the pod's own report"

        crictl = f"crictl --runtime-endpoint unix://{socket}"
        sandbox = machine.succeed(f"{crictl} pods --name conf -q").split()[0]
        runtime_ip = json.loads(machine.succeed(f"{crictl} inspectp {sandbox}"))["status"]["network"]["ip"]
        pod = json.loads(kubectl(machine, "get pod conf -o json"))
        ip = pod["status"].get("podIP", "")
        assert ip and ip == runtime_ip, f"podIP {ip!r}, the runtime gave the sandbox {runtime_ip!r}"
        assert not ip.startswith("127."), f"podIP {ip!r} is loopback"
        machine.wait_until_succeeds(
            "KUBECONFIG=/var/lib/engenho/kubeconfig kubectl get endpoints conf "
            f"-o jsonpath='{{.subsets[0].addresses[0].ip}}' | grep -qx {ip}",
            timeout=300,
        )
        streamed = machine.execute("KUBECONFIG=/var/lib/engenho/kubeconfig kubectl " + "exec conf -- id -u")
        assert streamed[0] != 0, f"a CRI pod served a stream it declares refused: {streamed[1]!r}"

        ps = json.loads(machine.succeed(f"{crictl} ps -o json"))["containers"]
        conf = [c for c in ps if c["metadata"]["name"] == "conf"]
        assert conf, f"the runtime does not list the pod's container: {ps}"
        spec = json.loads(machine.succeed(f"{crictl} inspect {conf[0]['id']}"))["info"]["runtimeSpec"]
        assert spec["process"]["user"]["uid"] == 1000, spec["process"]["user"]
        assert spec["root"].get("readonly") is True, spec["root"]
        assert spec["process"]["capabilities"].get("effective", []) == [], spec["process"]["capabilities"]

    start_all()
    conform(${runtime}, "${{ containerd = "/run/containerd/containerd.sock"; crio = "/run/crio/crio.sock"; }.${runtime}}")
  '';
}

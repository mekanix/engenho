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
    (plain node "chatter" null [ "/bin/sh" "-c" "while true; do echo tick; sleep 1; done" ])
    (plain node "onyouki" "youki" [ "/bin/sleep" "3600" ])
    (plain node "oncrun" "crun" [ "/bin/sleep" "3600" ])
  ];

  plain = node: name: class: command: {
    apiVersion = "v1";
    kind = "Pod";
    metadata = { inherit name; namespace = "default"; };
    spec = {
      nodeName = node;
      restartPolicy = "Always";
      terminationGracePeriodSeconds = 1;
      automountServiceAccountToken = false;
      securityContext = { runAsUser = 1000; runAsGroup = 1000; runAsNonRoot = true; };
      containers = [
        {
          inherit name command;
          image = "docker.io/library/conformance:1";
          imagePullPolicy = "Never";
          securityContext = { allowPrivilegeEscalation = false; capabilities.drop = [ "ALL" ]; };
        }
      ];
    } // lib.optionalAttrs (class != null) { runtimeClassName = class; };
  };

  youki = pkgs.writeShellScript "youki" "exec ${pkgs.youki}/bin/youki --debug \"$@\" 2>>/var/log/youki.log";

  handlers = {
    youki = youki;
    crun = "${pkgs.crun}/bin/crun";
  };

  sockets = {
    containerd = "/run/containerd/containerd.sock";
    crio = "/run/crio/crio.sock";
  };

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

  node = name: runtimeModule: {
    imports = [ module runtimeModule ];
    networking.hostName = name;
    virtualisation = { memorySize = 3072; cores = 2; diskSize = 4096; };
    environment.systemPackages = [ pkgs.kubectl pkgs.jq pkgs.cri-tools ];
    environment.etc."engenho/manifests.d/conformance.yaml".text = manifests name;
    services.engenho = {
      enable = true;
      inherit package;
      daemon.enable = true;
      config.runtime = {
        kubeletBackend = "cri";
        nodeName = name;
        runtimeClasses = lib.mapAttrsToList (h: _: { name = h; backend = "cri"; endpoint = "unix://${sockets.${name}}"; handler = h; }) handlers;
      };
    };
  };

  containerd = {
    virtualisation.containerd = {
      enable = true;
      settings.plugins."io.containerd.grpc.v1.cri".containerd.runtimes = lib.mapAttrs (_: bin: {
        runtime_type = "io.containerd.runc.v2";
        options.BinaryName = "${bin}";
      }) handlers;
    };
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
      settings.crio.runtime.runtimes = lib.mapAttrs (h: bin: {
        runtime_path = "${bin}";
        runtime_type = "oci";
        runtime_root = "/run/${h}";
      }) handlers;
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

    K = "KUBECONFIG=/var/lib/engenho/kubeconfig kubectl "

    def kubectl(machine, args):
        return machine.succeed(K + args)

    def running(machine, pod):
        machine.wait_until_succeeds(
            K + f"get pod {pod} -o jsonpath='{{.status.phase}}' | grep -qx Running", timeout=600
        )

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
        stream = K + "exec"
        assert machine.succeed(stream + " conf -- id -u").strip() == "1000"
        assert machine.succeed("echo ping | " + stream + " -i conf -- cat").strip() == "ping"
        status, _ = machine.execute(stream + " conf -- sh -c 'exit 3'")
        assert status == 3, f"a streamed exec's exit {status}, the command exited 3"

        running(machine, "chatter")
        attached = machine.execute("timeout 10 env " + K + "attach chatter")[1]
        assert "tick" in attached.splitlines(), f"attach carried no output: {attached!r}"

        machine.wait_until_succeeds(K + "top pod conf --no-headers", timeout=180)
        metrics = json.loads(kubectl(machine, "get --raw /apis/metrics.k8s.io/v1beta1/namespaces/default/pods/conf"))
        memory = metrics["containers"][0]["usage"]["memory"]
        assert memory.rstrip("KMGi").isdigit() and int(memory.rstrip("KMGi")) > 0, f"the pod's working set reads {memory!r}"

        ps = json.loads(machine.succeed(f"{crictl} ps -o json"))["containers"]
        conf = [c for c in ps if c["metadata"]["name"] == "conf"]
        assert conf, f"the runtime does not list the pod's container: {ps}"
        spec = json.loads(machine.succeed(f"{crictl} inspect {conf[0]['id']}"))["info"]["runtimeSpec"]
        assert spec["process"]["user"]["uid"] == 1000, spec["process"]["user"]
        assert spec["root"].get("readonly") is True, spec["root"]
        assert spec["process"]["capabilities"].get("effective", []) == [], spec["process"]["capabilities"]

        for pod, want in [("oncrun", "crun"), ("onyouki", "youki")]:
            try:
                running(machine, pod)
            except Exception:
                print(machine.execute("cat /var/log/youki.log; journalctl -u ${runtime} --no-pager | grep -iE 'youki|crun' | tail -n 30")[1])
                raise
            sb = machine.succeed(f"{crictl} pods --name {pod} -q").split()[0]
            handler = json.loads(machine.succeed(f"{crictl} inspectp {sb}"))["status"].get("runtimeHandler")
            assert handler == want, f"{pod}'s sandbox runs under {handler!r}, its class names {want!r}"

        before = conf[0]["id"]
        restarts = kubectl(machine, "get pod conf -o jsonpath='{.status.containerStatuses[0].restartCount}'").strip()
        machine.succeed("systemctl restart engenho-daemon.service")
        machine.wait_for_unit("engenho-daemon.service")
        machine.wait_until_succeeds(K + "get pod conf", timeout=300)
        running(machine, "conf")
        machine.sleep(20)
        after = [c["id"] for c in json.loads(machine.succeed(f"{crictl} ps -o json"))["containers"] if c["metadata"]["name"] == "conf"]
        assert after == [before], f"after an engenho restart the runtime runs {after}, it ran {before}"
        assert kubectl(machine, "get pod conf -o jsonpath='{.status.containerStatuses[0].restartCount}'").strip() == restarts
        assert machine.succeed(stream + " conf -- id -u").strip() == "1000"

    start_all()
    conform(${runtime}, "${sockets.${runtime}}")
  '';
}

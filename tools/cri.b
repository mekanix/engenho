#!/usr/bin/env -S blue --allow process --allow filesystem --allow environment --allow clock
use("moji", [:trim])
use("retsu", %i[first last])
use("shisutemu", %i[status_of stderr_of stdout_of])

@doc """
The checks that prove engenho's CRI backend against one runtime: the VM oracle per runtime.
"""
def checks_of(target)
  pairs = [%w[containerd cri-vm], %w[crio cri-vm-crio]]
  if target == "all"
    pairs
  else
    filter((p) -> first(p) == target, pairs)
  end
end

@doc """
The flags of an argument list: [positional, [[name, value], ...]], each `--name value` a pair.
"""
def options(args)
  reduce(option_step, [[], [], nil], args)
end

def option_step(acc, a)
  pos = first(acc)
  flags = acc[1]
  pending = acc[2]
  if not pending.nil?
    [pos, append(flags, [[pending, a]]), nil]
  elsif starts_with?(a, "--")
    [pos, flags, replace(a, "--", "")]
  else
    [append(pos, [a]), flags, nil]
  end
end

@doc """
The value of flag `name`, or `fallback` when it was not given.
"""
def flag(opts, name, fallback)
  hits = filter((f) -> first(f) == name, opts[1])
  if length(hits) == 0
    fallback
  else
    first(hits)[1]
  end
end

@doc """
The verdict of a set of results: :fail if any failed, :blind if any could not be measured, else :pass.
"""
def verdict_of(results)
  kinds = map((r) -> r[:verdict], results)
  if member?(:fail, kinds)
    :fail
  elsif member?(:blind, kinds) or length(kinds) == 0
    :blind
  else
    :pass
  end
end

@doc """
The exit status a verdict leaves with: 0 pass, 1 fail, 2 blind.
"""
def exit_of(verdict)
  if verdict == :pass
    0
  elsif verdict == :fail
    1
  else
    2
  end
end

@doc """
The counts on ginkgo's summary line (`FAIL! -- 80 Passed | 4 Failed | 0 Pending | 12 Skipped`), and every `[FAIL]` test name.
"""
def critest_summary(text)
  rows = split(text, line_break)
  summary = filter(
    (l) -> contains?(l, " Passed | ") and contains?(l, " Failed"),
    rows
  )
  failed = filter((l) -> starts_with?(trim(l), "[FAIL]"), rows)
  {
    passed: summary_count(summary, "Passed"),
    failed: summary_count(summary, "Failed"),
    pending: summary_count(summary, "Pending"),
    skipped: summary_count(summary, "Skipped"),
    failures: map((l) -> trim(replace(trim(l), "[FAIL]", "")), failed)
  }
end

def summary_count(summary, word)
  if length(summary) == 0
    nil
  else
    counts = split(last(summary), " -- ")[1]
    cells = filter((c) -> ends_with?(trim(c), word), split(to_s(counts), "|"))
    if length(cells) == 0
      nil
    else
      to_int(first(split(trim(first(cells)), " ")))
    end
  end
end

@doc """
A disposable namespace and one pod in it that names `runtime` as its runtime class.
"""
def live_manifest(ns, runtime, image)
  json_stringify(
    {
      apiVersion: "v1",
      kind: "List",
      items: [
        {apiVersion: "v1", kind: "Namespace", metadata: {name: ns}},
        {
          apiVersion: "v1",
          kind: "Pod",
          metadata: {name: "smoke", namespace: ns},
          spec: {
            runtimeClassName: runtime,
            restartPolicy: "Never",
            automountServiceAccountToken: false,
            securityContext: {
              runAsUser: 1000,
              runAsGroup: 1000,
              runAsNonRoot: true,
              seccompProfile: {type: "RuntimeDefault"}
            },
            containers: [
              {
                name: "smoke",
                image:,
                command: %w[sleep 3600],
                securityContext: {
                  allowPrivilegeEscalation: false,
                  readOnlyRootFilesystem: true,
                  capabilities: {drop: ["ALL"]}
                }
              }
            ]
          }
        }
      ]
    }
  )
end

def kube_args(node, opts, rest)
  append(
    [
      "ssh",
      node,
      "kubectl",
      "--kubeconfig",
      flag(opts, "kubeconfig", ".kube/configs/engenho"),
      "--context",
      flag(opts, "context", "engenho-#{node}"),
      "--request-timeout=60s"
    ],
    rest
  )
end

def run_bounded(ms, argv)
  exec_within(ms, *argv)
end

def pod_state(node, opts, ns)
  cap = run_bounded(
    90000,
    kube_args(node, opts, ["-n", ns, "get", "pod", "smoke", "-o", "json"])
  )
  if status_of(cap) == 0
    phase_of(stdout_of(cap))
  else
    {phase: nil, ip: nil, why: trim(stderr_of(cap))}
  end
end

@doc """
The phase and pod IP of a pod read as JSON.
"""
def phase_of(text)
  st = json_get(json_parse(text), :status)
  if st.nil?
    {phase: nil, ip: nil}
  else
    {phase: json_get(st, :phase), ip: json_get(st, :podIP)}
  end
end

def await_running(node, opts, ns, tries)
  state = pod_state(node, opts, ns)
  if state[:phase] == "Running" or tries <= 0
    state
  else
    sleep(5)
    await_running(node, opts, ns, tries - 1)
  end
end

@doc """
One live pod per runtime class on a node's engenho, in a disposable namespace that is deleted after; the result names the phase, the pod IP and whether the cleanup was proven.
"""
def live(node, runtime, opts)
  ns = "cri-live-#{runtime}-#{to_s(now_ms)}"
  image = flag(opts, "image", "docker.io/library/busybox:1.37")
  applied = exec_with_stdin(
    live_manifest(ns, runtime, image),
    *kube_args(node, opts, %w[apply -f -])
  )
  if status_of(applied) != 0
    {
      layer: "live",
      node:,
      runtime:,
      namespace: ns,
      verdict: :blind,
      reason: "apply: #{trim(stderr_of(applied))}"
    }
  else
    state = await_running(node, opts, ns, to_int(flag(opts, "tries", "36")))
    deleted = run_bounded(
      180_000,
      kube_args(node, opts, ["delete", "namespace", ns, "--wait=true"])
    )
    gone = run_bounded(60000, kube_args(node, opts, ["get", "namespace", ns]))
    cleaned = status_of(deleted) == 0 and status_of(gone) != 0
    running = state[:phase] == "Running" and not state[:ip].nil?
    {
      layer: "live",
      node:,
      runtime:,
      namespace: ns,
      phase: state[:phase],
      pod_ip: state[:ip],
      cleaned:,
      verdict: live_verdict(running, cleaned),
      reason: live_reason(running, cleaned, state)
    }
  end
end

def live_verdict(running, cleaned)
  if running and cleaned
    :pass
  else
    :fail
  end
end

def live_reason(running, cleaned, state)
  if running and cleaned
    "running, cleaned up"
  elsif running
    "running, cleanup not proven"
  else
    "phase #{to_s(state[:phase])} #{to_s(state[:why])}"
  end
end

def flake_ref(opts)
  builder = flag(opts, "builder", nil)
  source = flag(opts, "flake", ".")
  if builder.nil?
    source
  else
    cap = exec_capture(
      "nix",
      "flake",
      "archive",
      "--to",
      "ssh-ng://#{builder}",
      "--json",
      source
    )
    if status_of(cap) == 0
      json_get(json_parse(stdout_of(cap)), :path)
    end
  end
end

def build_argv(opts, ref, check)
  attr = "#{ref}#checks.x86_64-linux.#{check}"
  base = [
    "nix",
    "build",
    "--no-link",
    "-L",
    "--max-jobs",
    "1",
    "--cores",
    "4",
    attr
  ]
  builder = flag(opts, "builder", nil)
  if builder.nil?
    base
  else
    append(["ssh", builder], base)
  end
end

@doc """
The VM oracle for one runtime: a nix check that boots the runtime and engenho and proves every CRI clause from inside a pod.
"""
def vm(runtime, check, opts, ref)
  if ref.nil?
    {
      layer: "vm",
      runtime:,
      check:,
      verdict: :blind,
      reason: "the flake could not be archived to the builder"
    }
  else
    cap = run_bounded(
      to_int(flag(opts, "vm-timeout-ms", "10800000")),
      build_argv(opts, ref, check)
    )
    tail = join(
      take(25, reverse(split(stderr_of(cap), line_break))),
      line_break
    )
    {
      layer: "vm",
      runtime:,
      check:,
      verdict: vm_verdict(status_of(cap), cap[:timed_out]),
      reason: vm_reason(status_of(cap), tail)
    }
  end
end

def vm_verdict(status, timed_out)
  if status == 0
    :pass
  elsif timed_out
    :blind
  else
    :fail
  end
end

def vm_reason(status, tail)
  if status == 0
    "green"
  else
    tail
  end
end

@doc """
critest's last run against `runtime` on `node`, read from the unit's results; `--run` starts it first.
"""
def critest(node, runtime, opts)
  unit = "engenho-critest-#{runtime}.service"
  if flag(opts, "run", "no") == "yes"
    run_bounded(
      to_int(flag(opts, "critest-timeout-ms", "3700000")),
      ["ssh", node, "systemctl", "start", unit]
    )
  end
  log = run_bounded(
    60000,
    ["ssh", node, "cat", "/var/lib/engenho-critest/#{runtime}/critest.log"]
  )
  if status_of(log) != 0
    {
      layer: "critest",
      node:,
      runtime:,
      verdict: :blind,
      reason: "no results: #{trim(stderr_of(log))}"
    }
  else
    s = critest_summary(stdout_of(log))
    {
      layer: "critest",
      node:,
      runtime:,
      passed: s[:passed],
      failed: s[:failed],
      skipped: s[:skipped],
      failures: s[:failures],
      verdict: critest_verdict(s[:failed]),
      reason: critest_reason(s)
    }
  end
end

def critest_verdict(failed)
  if failed.nil?
    :blind
  elsif failed == 0
    :pass
  else
    :fail
  end
end

def critest_reason(s)
  if s[:failed].nil?
    "no summary line in critest.log"
  else
    "#{to_s(s[:passed])} passed, #{to_s(s[:failed])} failed"
  end
end

def conformance_of(pair, opts, ref, node)
  vm_result = vm(first(pair), pair[1], opts, ref)
  if node.nil?
    [vm_result]
  else
    [vm_result, critest(node, first(pair), opts), live(node, first(pair), opts)]
  end
end

def line_of(r)
  mark = upcase(to_s(r[:verdict]))
  "#{mark} #{r[:layer]} #{to_s(r[:runtime])} #{to_s(r[:node])}: #{to_s(r[:reason])}"
end

def finish(command, results, opts)
  v = verdict_of(results)
  receipt = json_stringify(
    {
      tool: "engenho-cri",
      command:,
      verdict: v,
      exit: exit_of(v),
      at_ms: now_ms,
      results:
    }
  )
  out = flag(opts, "receipt", nil)
  if not out.nil?
    write_file(out, receipt)
  end
  write_stdout(
    unlines(append(map(line_of, results), ["verdict: #{v}", receipt]))
  )
  exit_with(exit_of(v))
end

def usage()
  write_stderr(
    unlines(
      [
        "cri live <node> <runtime> [--kubeconfig PATH] [--context CTX] [--image REF] [--receipt FILE]",
        "cri critest <node> <runtime|all> [--run yes] [--receipt FILE]",
        "cri conformance <containerd|crio|all> [--builder HOST] [--node HOST] [--flake REF] [--receipt FILE]"
      ]
    )
  )
  exit_with(2)
end

@doc """
The arguments with an entry point's command first: `cri-live` and
`cri-conformance` are this program with ENGENHO_CRI_COMMAND set.
"""
def with_command(args, command)
  if command.nil? or command == ""
    args
  else
    append([command], args)
  end
end

def main()
  opts = options(with_command(argv, getenv("ENGENHO_CRI_COMMAND")))
  pos = first(opts)
  command = pos[0]
  if command == "live" and length(pos) == 3
    finish("live", [live(pos[1], pos[2], opts)], opts)
  elsif command == "critest" and length(pos) == 3
    runtimes = map(first, checks_of(pos[2]))
    finish("critest", map((rt) -> critest(pos[1], rt, opts), runtimes), opts)
  elsif command == "conformance" and
      length(pos) == 2 and
      length(checks_of(pos[1])) > 0
    ref = flake_ref(opts)
    node = flag(opts, "node", nil)
    results = flatten(
      map((p) -> conformance_of(p, opts, ref, node), checks_of(pos[1]))
    )
    finish("conformance", results, opts)
  else
    usage
  end
end

test "an entry point's command leads the arguments, and none leaves them as typed"
  assert with_command(%w[plo crio], "live") == %w[live plo crio]
  assert with_command(%w[live plo], nil) == %w[live plo]
  assert with_command([], "") == []
end

test "a target names its runtimes' checks, all names both, an unknown names none"
  assert checks_of("crio") == [%w[crio cri-vm-crio]]
  assert map(first, checks_of("all")) == %w[containerd crio]
  assert checks_of("docker") == []
end

test "flags pair with their values and the rest stay positional"
  opts = options(%w[live plo --image x:1 crio])
  assert first(opts) == %w[live plo crio]
  assert flag(opts, "image", "d") == "x:1"
  assert flag(opts, "context", "d") == "d"
  assert first(options([])) == []
end

test "any failure fails the run, a blind result with no failure is blind, nothing at all is blind"
  assert verdict_of([{verdict: :pass}, {verdict: :pass}]) == :pass
  assert verdict_of([{verdict: :pass}, {verdict: :blind}]) == :blind
  assert verdict_of([{verdict: :blind}, {verdict: :fail}]) == :fail
  assert verdict_of([]) == :blind
  assert map(exit_of, %i[pass fail blind]) == [0, 1, 2]
end

test "ginkgo's summary gives the counts and every failing test by name"
  text = unlines(
    [
      "Ran 84 of 96 Specs in 312.512 seconds",
      "FAIL! -- 80 Passed | 4 Failed | 0 Pending | 12 Skipped",
      "  [FAIL] [k8s.io] Security Context runtime should support seccomp localhost/profile",
      "--- FAIL: TestCRISuite (312.51s)"
    ]
  )
  s = critest_summary(text)
  assert [s[:passed], s[:failed], s[:pending], s[:skipped]] == [80, 4, 0, 12]
  assert s[:failures] ==
    ["[k8s.io] Security Context runtime should support seccomp localhost/profile"]
  assert critest_summary("")[:failed].nil?
end

test "a pod's phase and IP are read from its JSON, and a pod with no status has neither"
  assert phase_of("{\"status\":{\"phase\":\"Running\",\"podIP\":\"10.85.0.2\"}}") ==
    {phase: "Running", ip: "10.85.0.2"}
  assert phase_of("{\"metadata\":{}}") == {phase: nil, ip: nil}
end

test "the live manifest is a namespace and a pod naming the runtime class"
  doc = json_parse(live_manifest("ns1", "crio", "busybox:1"))
  assert contains?(
    live_manifest("ns1", "crio", "busybox:1"),
    "\"runtimeClassName\":\"crio\""
  )
  assert contains?(
    live_manifest("ns1", "crio", "busybox:1"),
    "\"name\":\"ns1\""
  )
  assert not doc.nil?
end

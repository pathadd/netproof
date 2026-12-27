#!/usr/bin/env python3
"""Root integration harness for NetProof.

Run with: sudo -A python3 scripts/run_integration.py [--binary PATH]

The harness runs NetProof as root and launches the test traffic generators as the
invoking ordinary user (SUDO_USER). Every scenario writes a real schema-v4 report.
"""
import argparse
import json
import os
import pwd
import shutil
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET_SCRIPT = str(ROOT / "scripts" / "integration_target.py")
PROXY_SCRIPT = str(ROOT / "scripts" / "integration_proxy.py")


def die(message: str) -> None:
    print(f"FAIL: {message}", flush=True)
    raise SystemExit(1)


def check(condition: bool, message: str) -> None:
    if not condition:
        die(message)
    print(f"  ok: {message}", flush=True)


def wait_for_file(path: str, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(path):
            return
        time.sleep(0.03)
    die(f"timed out waiting for {path}")


def wait_for_text(path: str, timeout: float = 10.0) -> str:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(path):
            value = Path(path).read_text().strip()
            if value:
                return value
        time.sleep(0.03)
    die(f"timed out waiting for content in {path}")


class Harness:
    def __init__(self, binary: str, keep: bool = False):
        if os.geteuid() != 0:
            die("Run this harness as root: sudo -A python3 scripts/run_integration.py")
        self.binary = str(Path(binary).resolve())
        if not os.access(self.binary, os.X_OK):
            die(f"NetProof binary is not executable: {self.binary}")
        user = pwd.getpwnam(os.environ.get("SUDO_USER", "apple"))
        self.user = user
        self.workdir = Path(tempfile.mkdtemp(prefix="netproof-int-"))
        os.chown(self.workdir, user.pw_uid, user.pw_gid)
        os.chmod(self.workdir, 0o755)
        self.keep = keep
        self.processes = []
        self.reports = {}
        self.counter = 0

    def drop_privileges(self):
        user = self.user

        def preexec():
            os.initgroups(user.pw_name, user.pw_gid)
            os.setgid(user.pw_gid)
            os.setuid(user.pw_uid)
            os.setsid()

        return preexec

    def user_env(self):
        env = dict(os.environ)
        env["HOME"] = self.user.pw_dir
        env["USER"] = self.user.pw_name
        env.pop("SUDO_USER", None)
        return env

    def spawn_user(self, args, capture=False):
        return subprocess.Popen(args, preexec_fn=self.drop_privileges(), env=self.user_env(),
                                stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, text=True)

    def spawn_target(self, args):
        # Keep the audited root as /bin/sh in a system directory so the test target is only
        # the shell's Python descendant. Running Python.app directly would make every Python
        # process on the machine a "same bundle" helper of the shared framework app.
        # The trailing status command prevents /bin/sh from exec-optimizing the final Python command
        # into the root PID, which would otherwise make the audited root run inside Xcode.app.
        command = " ".join(shlex.quote(item) for item in args) + "; status=$?; exit $status"
        return self.spawn_user(["/bin/sh", "-c", command])

    def spawn_root(self, args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL):
        return subprocess.Popen(args, stdout=stdout, stderr=stderr, text=True)

    def stop(self, proc):
        if proc.poll() is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            except (ProcessLookupError, PermissionError, OSError):
                proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except OSError:
                    proc.kill()
                proc.wait(timeout=3)

    def path(self, name: str) -> Path:
        return self.workdir / name

    def run_monitor(self, pid: int, duration: float, name: str, extra=None, go_file: Path = None,
                    settle: float = 0.7):
        out = self.path(f"{name}.json")
        log = self.path(f"{name}.stderr.log")
        extra = extra or []
        command = [self.binary, "monitor", "--pid", str(pid), "--duration", str(duration),
                   "--output", str(out)] + extra
        with open(log, "w") as err:
            proc = self.spawn_root(command, stdout=subprocess.DEVNULL, stderr=err)
            time.sleep(settle)
            if go_file is not None:
                go_file.write_text("go")
            try:
                rc = proc.wait(timeout=duration + 20)
            except subprocess.TimeoutExpired:
                self.stop(proc)
                die(f"monitor timed out for {name}")
        if rc != 0:
            die(f"monitor exited {rc} for {name}: {log.read_text()[-2000:]}")
        report = json.loads(out.read_text())
        self.reports[name] = report
        return report

    def scenario_loopback(self):
        print("scenario: loopback TCP/UDP", flush=True)
        name = "loopback"
        ready = self.path(f"{name}.ready")
        go = self.path(f"{name}.go")
        target = self.spawn_target([sys.executable, TARGET_SCRIPT, "loopback", "--duration", "8",
                                    "--ready-file", str(ready), "--go-file", str(go)])
        self.processes.append(target)
        wait_for_file(str(ready))
        report = self.run_monitor(target.pid, 3.0, name, go_file=go)
        s = report["summary"]
        print("  summary:", {k: s[k] for k in ("outboundTcpAttempts", "outboundTcpSends", "outboundUdpDatagrams",
                                              "loopbackEvents", "loopbackTcpAttempts", "loopbackTcpSends",
                                              "loopbackUdpDatagrams", "totalObservedRequests", "eventsLost")}, flush=True)
        check(report["verdict"]["code"] == "NETWORK_REQUESTS_OBSERVED", "loopback yields NETWORK_REQUESTS_OBSERVED")
        check(s["loopbackTcpAttempts"] >= 1, "loopback TCP connect counted")
        check(s["loopbackTcpSends"] >= 1, "loopback TCP data send counted")
        check(s["loopbackUdpDatagrams"] >= 1, "loopback UDP datagram counted")
        check(s["loopbackEvents"] == s["loopbackTcpAttempts"] + s["loopbackTcpSends"] + s["loopbackUdpDatagrams"],
              "loopbackEvents equals its components")
        kinds = {e["kind"] for e in report["events"]}
        check("tcpConnect" in kinds and "tcpDataSent" in kinds and "udpDatagram" in kinds,
              "tcpConnect, tcpDataSent and udpDatagram events recorded")
        check(report["target"]["rootExecutableSha256"] and len(report["target"]["rootExecutableSha256"]) == 64,
              "root executable SHA-256 recorded")
        self.stop(target)

    def scenario_dns(self):
        print("scenario: DNS query", flush=True)
        name = "dns"
        ready = self.path(f"{name}.ready")
        go = self.path(f"{name}.go")
        target = self.spawn_target([sys.executable, TARGET_SCRIPT, "dns", "--ready-file", str(ready),
                                    "--go-file", str(go)])
        self.processes.append(target)
        wait_for_file(str(ready))
        report = self.run_monitor(target.pid, 3.0, name, go_file=go)
        s = report["summary"]
        print("  summary:", {k: s[k] for k in ("outboundUdpDatagrams", "dnsQueryRequests", "loopbackUdpDatagrams",
                                              "totalObservedRequests", "eventsLost")}, flush=True)
        check(report["verdict"]["code"] == "NETWORK_REQUESTS_OBSERVED", "DNS query yields NETWORK_REQUESTS_OBSERVED")
        check(s["loopbackUdpDatagrams"] >= 1, "DNS UDP loopback datagram counted")
        check(s["outboundUdpDatagrams"] >= 1, "DNS UDP datagram counted in top-level UDP activity")
        dns_events = [e for e in report["events"] if e["kind"] == "dnsQuery"]
        if dns_events:
            check(s["dnsQueryRequests"] >= 1, "dnsQueryRequests incremented for attributed DNS query")
            check(dns_events[0].get("domainName") == "privacy.example", "DNS query domain decoded")
            check(dns_events[0].get("dnsQueryType") == "A", "DNS query type decoded")
            print("  dnsQuery event:", dns_events[0], flush=True)
        else:
            check(s["dnsQueryRequests"] == 0, "DNS attribution unavailable is disclosed, transport still counted")
            check(any("DNS queries are decoded" in item or "DNS" in item for item in report["limitations"]),
                  "DNS limitation disclosed")
            print("  WARNING: DNS query was counted as UDP transport but not decoded with process attribution", flush=True)
        self.stop(target)

    def scenario_existing(self):
        print("scenario: pre-existing long-lived TCP connection", flush=True)
        name = "existing"
        server_ready = self.path("existing-server.ready")
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        server = self.spawn_user([sys.executable, PROXY_SCRIPT, "echo", "--port", str(port),
                                  "--ready-file", str(server_ready)])
        self.processes.append(server)
        wait_for_file(str(server_ready))
        ready = self.path(f"{name}.ready")
        target = self.spawn_target([sys.executable, TARGET_SCRIPT, "existing", "--port", str(port),
                                    "--duration", "8", "--ready-file", str(ready)])
        self.processes.append(target)
        wait_for_file(str(ready))
        report = self.run_monitor(target.pid, 1.5, name, settle=0.2)
        s = report["summary"]
        print("  summary:", {k: s[k] for k in ("preExistingTcpConnections", "totalObservedRequests",
                                              "outboundTcpAttempts", "eventsLost")}, flush=True)
        check(report["verdict"]["code"] == "NETWORK_REQUESTS_OBSERVED", "baseline connection alone yields NETWORK_REQUESTS_OBSERVED")
        check(s["preExistingTcpConnections"] >= 1, "pre-existing TCP connection counted in baseline")
        check(s["totalObservedRequests"] >= 1, "pre-existing connection included in totalObservedRequests")
        check(len(report["existingConnections"]) >= 1, "existingConnections array populated")
        existing = report["existingConnections"][0]
        check(existing["destinationPort"] == port, "baseline connection destination port matches listener")
        check(report["target"]["rootProcessId"] == target.pid, "report root PID matches audited target shell")
        tracked_pids = {p["processId"] for p in report["target"]["processes"]}
        check(existing["processId"] in tracked_pids and existing["processId"] != server.pid,
              "baseline connection attributed to a tracked target process, not the server")
        included = [(root["processId"], root["reason"]) for root in report["target"]["includedRoots"]]
        check(any(pid == server.pid and reason == "loopbackForwarder" for pid, reason in included),
              "existing loopback TCP connection triggers local forwarder follow")
        self.stop(target)
        self.stop(server)

    def scenario_proxy(self):
        print("scenario: local loopback TCP proxy follow", flush=True)
        name = "proxy"
        sink_port_file = self.path("proxy-sink.port")
        sink_ready = self.path("proxy-sink.ready")
        sink = self.spawn_user([sys.executable, PROXY_SCRIPT, "sink", "--port-file", str(sink_port_file),
                                "--ready-file", str(sink_ready)])
        self.processes.append(sink)
        wait_for_file(str(sink_ready))
        upstream_port = int(wait_for_text(str(sink_port_file)))
        proxy_port_file = self.path("proxy.port")
        proxy_ready = self.path("proxy.ready")
        proxy = self.spawn_user([sys.executable, PROXY_SCRIPT, "proxy", "--port-file", str(proxy_port_file),
                                 "--upstream-port", str(upstream_port), "--ready-file", str(proxy_ready)])
        self.processes.append(proxy)
        wait_for_file(str(proxy_ready))
        proxy_port = int(wait_for_text(str(proxy_port_file)))
        ready = self.path(f"{name}.ready")
        go = self.path(f"{name}.go")
        target = self.spawn_target([sys.executable, TARGET_SCRIPT, "proxy", "--port", str(proxy_port),
                                    "--ready-file", str(ready), "--go-file", str(go)])
        self.processes.append(target)
        wait_for_file(str(ready))
        report = self.run_monitor(target.pid, 3.5, name, go_file=go)
        s = report["summary"]
        included = [(root["processId"], root["reason"]) for root in report["target"]["includedRoots"]]
        print("  summary:", {k: s[k] for k in ("loopbackTcpAttempts", "loopbackTcpSends", "totalObservedRequests",
                                              "eventsLost", "parseFailures")}, flush=True)
        print("  includedRoots:", included, flush=True)
        check(report["verdict"]["code"] == "NETWORK_REQUESTS_OBSERVED", "proxy traffic detected")
        check(s["loopbackTcpAttempts"] >= 1, "target loopback TCP attempt counted")
        check(s["loopbackTcpSends"] >= 1, "target loopback TCP sends counted")
        check(any(pid == proxy.pid and reason == "loopbackForwarder" for pid, reason in included),
              "proxy listener process dynamically included as loopbackForwarder")
        proxy_events = [e for e in report["events"] if e["processId"] == proxy.pid]
        check(len(proxy_events) >= 1, "proxy process traffic observed and counted")
        check(any(p["processId"] == proxy.pid for p in report["target"]["processes"]),
              "proxy processes listed in target.processes")
        self.stop(target)
        self.stop(proxy)
        self.stop(sink)

    def scenario_spawn(self):
        print("scenario: child process spawn", flush=True)
        name = "spawn"
        ready = self.path(f"{name}.ready")
        go = self.path(f"{name}.go")
        target = self.spawn_target([sys.executable, TARGET_SCRIPT, "spawn", "--ready-file", str(ready),
                                    "--go-file", str(go)])
        self.processes.append(target)
        wait_for_file(str(ready))
        report = self.run_monitor(target.pid, 3.0, name, go_file=go)
        s = report["summary"]
        print("  summary:", {k: s[k] for k in ("loopbackUdpDatagrams", "outboundUdpDatagrams",
                                              "totalObservedRequests", "eventsLost")}, flush=True)
        check(report["verdict"]["code"] == "NETWORK_REQUESTS_OBSERVED", "child traffic detected")
        check(s["loopbackUdpDatagrams"] >= 1, "child UDP loopback datagram counted")
        child_events = [e for e in report["events"] if e["kind"] == "udpDatagram" and e["processId"] != target.pid]
        check(len(child_events) >= 1, "event attributed to child PID rather than parent")
        child_pids = {e["processId"] for e in child_events}
        check(any(p["processId"] in child_pids for p in report["target"]["processes"]),
              "child process recorded in target.processes")
        print("  child events:", [(e["processId"], e["processName"], e["kind"]) for e in child_events], flush=True)
        self.stop(target)

    def scenario_mixed_cap(self):
        print("scenario: mixed activity with detailed event cap", flush=True)
        name = "mixed"
        ready = self.path(f"{name}.ready")
        go = self.path(f"{name}.go")
        target = self.spawn_target([sys.executable, TARGET_SCRIPT, "mixed", "--ready-file", str(ready),
                                    "--go-file", str(go)])
        self.processes.append(target)
        wait_for_file(str(ready))
        report = self.run_monitor(target.pid, 3.0, name, extra=["--max-events", "4"], go_file=go)
        s = report["summary"]
        print("  summary:", {k: s[k] for k in ("outboundTcpAttempts", "outboundTcpSends", "outboundUdpDatagrams",
                                              "dnsQueryRequests", "loopbackEvents", "totalObservedRequests",
                                              "detailedEventsRecorded", "detailedEventsDropped",
                                              "eventsLost", "parseFailures")}, flush=True)
        check(report["verdict"]["code"] == "NETWORK_REQUESTS_OBSERVED", "mixed activity yields NETWORK_REQUESTS_OBSERVED")
        check(s["detailedEventsRecorded"] == 4, "detailedEventsRecorded capped at max-events")
        check(s["detailedEventsDropped"] >= 1, "detailedEventsDropped counts events beyond cap")
        check(len(report["events"]) == 4, "report events array respects cap")
        check(s["outboundTcpAttempts"] >= 1, "TCP attempt counted in mixed scenario")
        check(s["outboundTcpSends"] >= 1, "TCP data sends counted in mixed scenario")
        check(s["outboundUdpDatagrams"] >= 1, "UDP datagrams counted in mixed scenario")
        self.stop(target)

    def scenario_flood(self):
        print("scenario: high-rate UDP (BPF drop accounting)", flush=True)
        name = "flood"
        ready = self.path(f"{name}.ready")
        go = self.path(f"{name}.go")
        target = self.spawn_target([sys.executable, TARGET_SCRIPT, "flood", "--duration", "1.5",
                                    "--ready-file", str(ready), "--go-file", str(go)])
        self.processes.append(target)
        wait_for_file(str(ready))
        report = self.run_monitor(target.pid, 2.5, name, extra=["--max-events", "200"], go_file=go)
        s = report["summary"]
        print("  summary:", {k: s[k] for k in ("outboundUdpDatagrams", "loopbackUdpDatagrams",
                                              "totalObservedRequests", "detailedEventsRecorded",
                                              "detailedEventsDropped", "eventsLost")}, flush=True)
        check(s["outboundUdpDatagrams"] > 0, "flood datagrams counted")
        if s["eventsLost"] > 0 or s["unattributedEventsDropped"] > 0:
            check(report["verdict"]["code"] == "INCOMPLETE_EVENTS_LOST",
                  "lost events force INCOMPLETE_EVENTS_LOST instead of a clean verdict")
        else:
            check(report["verdict"]["code"] == "NETWORK_REQUESTS_OBSERVED",
                  "flood without drops yields NETWORK_REQUESTS_OBSERVED")
            print("  note: kernel BPF did not report drops on this run; injected-drop scenario covers the verdict path", flush=True)
        self.stop(target)

    def scenario_non_root(self):
        print("scenario: non-root refusal", flush=True)
        out = self.path("nonroot.out")
        result = subprocess.run([self.binary, "list"], preexec_fn=self.drop_privileges(), env=self.user_env(),
                                capture_output=True, text=True, timeout=10)
        print(f"  exit={result.returncode} stderr={result.stderr.strip()}", flush=True)
        check(result.returncode != 0, "non-root CLI exits non-zero")
        check("must run as root" in result.stderr, "non-root CLI explains root requirement")
        check(not out.exists(), "non-root produces no report")

    def scenario_strict(self):
        print("scenario: reserved strict backend fails closed", flush=True)
        name = "strict"
        ready = self.path(f"{name}.ready")
        target = self.spawn_target([sys.executable, TARGET_SCRIPT, "idle", "--duration", "3",
                                    "--ready-file", str(ready)])
        self.processes.append(target)
        wait_for_file(str(ready))
        out = self.path(f"{name}.json")
        result = subprocess.run([self.binary, "monitor", "--pid", str(target.pid), "--duration", "1",
                                 "--output", str(out), "--engine", "system-extension-strict"],
                                capture_output=True, text=True, timeout=15)
        check(result.returncode == 0, "strict backend request completes with an explicit report")
        report = json.loads(out.read_text())
        self.reports[name] = report
        print(f"  verdict={report['verdict']['code']} engine={report['tool']['engine']}", flush=True)
        check(report["verdict"]["code"] == "INCOMPLETE_MONITOR_ERROR",
              "reserved strict backend yields INCOMPLETE_MONITOR_ERROR")
        check("reserved" in report["tool"]["engine"], "report identifies the reserved strict engine")
        check("reserved" in (report["monitoring"]["error"] or ""),
              "strict backend unavailability is recorded in monitoring.error")
        check(report["summary"]["totalObservedRequests"] == 0, "strict backend does not fabricate observations")
        self.stop(target)

    def scenario_faults(self):
        print("scenario: injected baseline failure and lost events", flush=True)
        name = "fault-baseline"
        ready = self.path(f"{name}.ready")
        target = self.spawn_target([sys.executable, TARGET_SCRIPT, "idle", "--duration", "3",
                                    "--ready-file", str(ready)])
        self.processes.append(target)
        wait_for_file(str(ready))
        env = dict(os.environ)
        env["NETPROOF_TEST_FAULT"] = "baseline"
        out = self.path(f"{name}.json")
        result = subprocess.run([self.binary, "monitor", "--pid", str(target.pid), "--duration", "1",
                                 "--output", str(out)], env=env, capture_output=True, text=True, timeout=15)
        check(result.returncode == 0, "baseline-fault run completes and writes report")
        report = json.loads(out.read_text())
        check(report["verdict"]["code"] == "INCOMPLETE_MONITOR_ERROR", "baseline failure yields INCOMPLETE_MONITOR_ERROR")
        check(bool(report["monitoring"]["error"]), "baseline failure recorded in monitoring.error")
        self.reports[name] = report
        self.stop(target)

        name = "fault-drop"
        ready = self.path(f"{name}.ready")
        target = self.spawn_target([sys.executable, TARGET_SCRIPT, "idle", "--duration", "3",
                                    "--ready-file", str(ready)])
        self.processes.append(target)
        wait_for_file(str(ready))
        env = dict(os.environ)
        env["NETPROOF_TEST_FAULT"] = "drop"
        out = self.path(f"{name}.json")
        result = subprocess.run([self.binary, "monitor", "--pid", str(target.pid), "--duration", "1",
                                 "--output", str(out)], env=env, capture_output=True, text=True, timeout=15)
        check(result.returncode == 0, "drop-fault run completes and writes report")
        report = json.loads(out.read_text())
        check(report["verdict"]["code"] == "INCOMPLETE_EVENTS_LOST", "lost events yield INCOMPLETE_EVENTS_LOST")
        check(report["monitoring"]["eventsLost"] > 0, "eventsLost recorded in monitoring")
        self.reports[name] = report
        self.stop(target)

    def run(self, only=None):
        scenarios = [
            ("loopback", self.scenario_loopback),
            ("dns", self.scenario_dns),
            ("existing", self.scenario_existing),
            ("proxy", self.scenario_proxy),
            ("spawn", self.scenario_spawn),
            ("mixed", self.scenario_mixed_cap),
            ("flood", self.scenario_flood),
            ("strict", self.scenario_strict),
            ("nonroot", self.scenario_non_root),
            ("faults", self.scenario_faults),
        ]
        try:
            for name, fn in scenarios:
                if only and name not in only:
                    continue
                fn()
            summary = {}
            for name, report in self.reports.items():
                summary[name] = {
                    "verdict": report["verdict"]["code"],
                    "summary": report["summary"],
                    "events": len(report["events"]),
                    "existing": len(report["existingConnections"]),
                    "includedRoots": report["target"]["includedRoots"],
                }
            print("\nALL SCENARIOS PASSED", flush=True)
            print(json.dumps(summary, indent=2)[:12000], flush=True)
            return 0
        finally:
            for proc in self.processes:
                try:
                    self.stop(proc)
                except Exception:
                    pass
            if self.keep:
                print(f"artifacts kept at {self.workdir}", flush=True)
            elif not os.environ.get("NETPROOF_KEEP_ARTIFACTS"):
                shutil.rmtree(self.workdir, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default=str(ROOT / ".build" / "debug" / "netproof"))
    parser.add_argument("--only", default="")
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args()
    only = [item for item in args.only.split(",") if item] or None
    harness = Harness(args.binary, keep=args.keep)
    raise SystemExit(harness.run(only))


if __name__ == "__main__":
    main()

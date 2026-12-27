# Integration Tests (Real macOS Host)

The live harness audits real ordinary-user processes with a real root `netproof` observer. It requires a macOS host with `/dev/bpf*`, root privileges for `netproof`, and an ordinary user account (taken from `SUDO_USER`) for the traffic generators.

```sh
swift build                                  # debug binary includes test-only fault hooks
sudo -A python3 scripts/run_integration.py --binary .build/debug/netproof --keep
```

The harness must run as root. It launches NetProof as root, drops privileges for every target/helper process, writes each scenario to a real schema-v4 JSON report, asserts the report contents, and exits non-zero if any assertion fails. `--only loopback,proxy` filters scenarios; `--keep` keeps the generated reports and logs under `/tmp/netproof-int-*`.

The test target is launched under `/bin/sh` with a trailing status command so the audited root executable is a system file in `/bin`, not the shared Python.app bundle used by the harness itself. This keeps `sameBundle` auto-discovery from absorbing unrelated Python helper processes; helper/service discovery and PID reuse are covered by unit tests with explicit bundle paths.

## Scenarios and final observed results

Final run on macOS 27.2.1 (build 26B131), arm64, Swift 6.4.4 / Xcode 27.3:

| Scenario | Observed result | Checks |
| --- | --- | --- |
| Loopback TCP/UDP from one target process | `outboundTcpAttempts=1`, `outboundTcpSends=2`, `outboundUdpDatagrams=1`, `loopbackEvents=4`, `totalObservedRequests=4`, `eventsLost=0`; `tcpConnect`, `tcpDataSent`, `udpDatagram` events present; verdict `NETWORK_REQUESTS_OBSERVED`. | Real loopback TCP connect, payload sends, and UDP datagram are counted; root executable SHA-256 is recorded. |
| DNS query | `outboundUdpDatagrams=1`, `dnsQueryRequests=1`, `loopbackUdpDatagrams=1`, `eventsLost=0`; decoded `dnsQuery` event has `domainName="privacy.example"`, `dnsQueryType="A"`. | DNS query decoded and counted; transport counter includes it; verdict observed. |
| Pre-existing long-lived TCP connection | Target connects and holds idle before monitor start; `preExistingTcpConnections=1`, `totalObservedRequests=1`, `outboundTcpAttempts=0`, `eventsLost=0`; verdict `NETWORK_REQUESTS_OBSERVED`. Baseline connection attributed to the tracked target process, not the server; baseline loopback connection triggers follow of the listening echo process as `loopbackForwarder`. | Baseline connection alone produces observed verdict with zero new packets, and baseline loopback triggers local follow. |
| Loopback TCP proxy follow | Ordinary-user sink and ordinary-user proxy listeners; target connects to proxy after monitor start; `loopbackTcpAttempts=2`, `loopbackTcpSends=6`, `totalObservedRequests=8`, `parseFailures=0`; `includedRoots` has root plus two dynamic `loopbackForwarder` roots (proxy and sink reached through the proxy). | Traffic through local loopback forwarder is counted; forwarder processes appear in `includedRoots` and `target.processes`. |
| Child process spawn | Parent spawns a Python child that sends a loopback UDP datagram; `loopbackUdpDatagrams=1`, `totalObservedRequests=1`; event `processId` belongs to the child and the child is present in `target.processes`. | Descendant discovery and attribution to child PID. |
| Mixed activity with `--max-events 4` | `outboundTcpAttempts=1`, `outboundTcpSends=2`, `outboundUdpDatagrams=2`, `dnsQueryRequests=1`, `loopbackEvents=5`, `totalObservedRequests=5`, `detailedEventsRecorded=4`, `detailedEventsDropped=1`, `eventsLost=0`. | Detailed cap honored; dropped detail count reported while summary counters still include all activity. This report is saved as [examples/sample-report.json](../examples/sample-report.json). |
| High-rate UDP flood with `--max-events 200` | `outboundUdpDatagrams=204000`, `detailedEventsRecorded=200`, `detailedEventsDropped=203800`, `eventsLost=0`; verdict `NETWORK_REQUESTS_OBSERVED`. | High-rate counting and detailed cap under load. Hosted BPF did not report kernel drops on this run; the drop-verdict path is covered by the debug fault scenario below. `eventsLost` reads libpcap `ps_drop` when the host does drop. |
| Reserved strict backend | `--engine system-extension-strict` writes `INCOMPLETE_MONITOR_ERROR`, `tool.engine` identifies the reserved strict engine, `monitoring.error` explains unavailability, `totalObservedRequests=0`, limitations present. | Strict mode fails closed rather than silently degrading. |
| Non-root CLI | `list` as ordinary user exits non-zero, stderr says NetProof must run as root and unprivileged polling is not supported, no report written. | No unprivileged fallback. |
| Debug fault: baseline failure | With `NETPROOF_TEST_FAULT=baseline` (debug binary only), report verdict is `INCOMPLETE_MONITOR_ERROR` and `monitoring.error` contains `Injected baseline capture failure (debug test hook).` | Baseline/setup error cannot masquerade as zero. |
| Debug fault: lost events | With `NETPROOF_TEST_FAULT=drop` (debug binary only), report verdict is `INCOMPLETE_EVENTS_LOST`, `monitoring.eventsLost=3`, `summary.eventsLost=3`, `totalObservedRequests=0`. | Lost events force incomplete verdict even when no activity was observed. |

All scenarios passed (`ALL SCENARIOS PASSED`). The flood scenario produced a ~20 MB stderr event log at debug verbosity; the final `--keep` artifacts are temporary and not part of the repository. Only the compact mixed report is included as the sample.

## WebKit Networking attribution (WKWebView)

iPad/iPhone-style in-process WebView is not how macOS works: WKWebView delegates networking to Apple's per-app `com.apple.WebKit.Networking` XPC service, launched outside the app bundle with PPID 1. The live host check:

- PathAdd Desk (`/Users/apple/Desktop/PathAdd Desk.app/Contents/MacOS/PathAddDesk.bin`, bundle id `com.pathadd.desk.mac`) was running as PID `30523`.
- Two `com.apple.WebKit.Networking` processes were running. Libproc open-path matching against `/Library/WebKit/com.pathadd.desk.mac/` matched PID `29877` (`.../Library/WebKit/com.pathadd.desk.mac/WebsiteData/ResourceLoadStatistics/observations.db`) and did not match PID `31272` (Clash Verge's WebKit data).
- `netproof monitor --pid 30523 --duration 3` produced a report whose `target.includedRoots` contained:
  - PID `30523` `PathAddDesk.bin` reason `root`
  - PID `29877` `com.apple.WebKit.Networking` reason `webkitNetworking`
- `target.processes` contained both processes and `limitations` contained the WebKit mapping disclosure.
- The three-second sample was idle (no TCP/UDP sent), so the verdict was `NO_NETWORK_REQUESTS_OBSERVED` with all counters zero. When WKWebView sends data, its sockets belong to PID `29877`, which is now in the tracked scope and attributed/counted as the target app's network behavior (including baseline capture if the WebKit process already exists at start).

The unit tests cover bundle-id extraction, the libproc open-path matching seam with a mock provider, and inclusion of only the matching WebKit Networking process in `includedRoots`/`target.processes`.

## Root helper XPC smoke check

The install script and root helper were also verified on the host in a single root invocation that installed the launch daemon, ran an ordinary-user XPC client, and uninstalled everything at the end:

- `scripts/install-helper.sh` installed `/usr/local/bin/netproof`, `/usr/local/libexec/netproofd`, and `/Library/LaunchDaemons/com.netproof.helper.plist`; `launchctl print system/com.netproof.helper` reported `state = running` and `program = /usr/local/libexec/netproofd`.
- The XPC client (ordinary user) received `ping=NetProof helper 0.4.0`, listed `processes=724`, got `start=started`, `stop=stopping`, and observed `phase=finished verdict=NO_NETWORK_REQUESTS_OBSERVED total=0` from an idle target with no network activity.
- `scripts/uninstall-helper.sh --remove-cli` booted out the daemon and removed the installed files. The install test caught and fixed a real issue: `/usr/local/bin` does not exist on a clean Mac by default, so the install script now creates both `/usr/local/bin` and `/usr/local/libexec` before copying binaries.

## Debug-only fault hooks

`NetworkMonitor` reads `NETPROOF_TEST_FAULT` only inside `#if DEBUG` compiled code:

- `baseline`: records an injected baseline failure in `monitoring.error`.
- `drop`: adds 3 to `eventsLost` at finalization.

Both hooks can only make a report more conservative (`INCOMPLETE_*`); they cannot hide observed activity, clear counters, or produce `NO_NETWORK_REQUESTS_OBSERVED`. They are absent from release builds. The harness itself is not shipped inside the app bundle.

## Known live-observation boundary

The open-buildable backend still depends on sampled libproc socket snapshots. The integration targets hold TCP connections open for a brief realistic interval (hundreds of milliseconds) and the monitor runs a ~4 ms tracked-socket sampler plus a short-lived-flow history. A sub-millisecond flow that opens and closes entirely between samples can still be missed; this is disclosed in every report's `limitations`. Use the strict System Extension backend (not implemented here) for per-flow kernel attribution without this race.

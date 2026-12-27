# NetProof for macOS

![NetProof for macOS GUI](netproof.png)

NetProof is an independent, pure open-source, local-only process network audit tool for macOS. It is written in native Swift (with a small C shim for libproc and libpcap) and is licensed under the MIT License.

It answers a narrow question: during a monitoring window, did the selected process tree perform network activity that was not counted? It records TCP connect attempts and data sends, UDP datagrams, DNS queries, loopback traffic, pre-existing TCP connections, and (when a backend can observe them) RPC/XPC calls. It never kills processes, blocks or modifies traffic, deletes files, or executes target content. It has no telemetry and makes no network requests of its own; reports are written only to a local path chosen by the user.

## Status and delivery layers

**Distribution is source-only.** No prebuilt binaries, unsigned app bundles, or DMGs are published. Users build locally from source; no Developer ID certificate, notarization, or Apple entitlement is required for the open-buildable backend. The `.gitignore` excludes `.build/` and `dist/` so local build outputs are not committed. (`scripts/build-gui-app.sh` ad-hoc signs the locally built app only for personal use on the builder's Mac.)

The shipped layer is the **open-buildable root CLI/daemon + SwiftUI GUI**:

- `netproof` - root Swift CLI (`list`, `monitor`).
- `netproofd` - optional root launchd helper exposing a small controlled XPC protocol to the GUI.
- `NetProofGUI` - compact single-window SwiftUI GUI for live observation.
- `CNetProof` / `NetProofCore` - libpcap/BPF capture, libproc/sysctl attribution, process-tree tracking, packet/DNS decoding, verdict engine, schema v4 report writer.

A strict layer is reserved behind `ObservationBackendDescriptor` (`Sources/NetProofCore/ObservationBackend.swift`): a System Extension + Network Extension + Endpoint Security backend. In this build `--engine system-extension-strict` fails closed with `INCOMPLETE_MONITOR_ERROR` and an explicit explanation; it never silently falls back to the weaker backend. Building that layer requires Apple-granted entitlements, signing, notarization, and manual user approval (see [Strict mode](#strict-mode-reserved)).

## Threat model and what a verdict means

Trust assumptions:

- The machine is not compromised at the kernel or hardware level. Kernel compromise, hardware side channels, and behavior outside the monitoring window are out of scope.
- NetProof runs as root (or as a root helper) and the audited process runs as an ordinary user. A target already running as root can tamper with the observer or its output.
- The audit covers only the monitoring window and the disclosed scope: the selected root process, all of its descendants (including newly forked/executed children), automatically discovered same-bundle or same-product-directory helpers/services/launch agents, baseline existing TCP connections, and loopback TCP forwarders followed dynamically (at most 8 roots).

The goal is that a black-box ordinary-user process cannot send a large amount of data without being counted inside that window and scope. NetProof does not claim that escape is physically impossible. Every report carries `limitations`, and no report with lost events, decode failures, or a monitor error can masquerade as zero activity.

## macOS backend: how observation works

The open-buildable backend is built for local reproducibility without special Apple entitlements:

1. **Capture**: root opens BPF capture handles through libpcap (`pcap_open_live`) on selected active interfaces (`lo*`, `en*`, `utun*`, excluding `awdl`, `llw`, `anpi`, `ap`, `bridge`, `gif`, `stf`, `nan`), installs a `tcp or udp` filter, and reads packets non-blockingly on dedicated threads. Link-layer types handled: Ethernet, BSD loopback (`DLT_NULL`/`DLT_LOOP`), and raw IP. IPv4, IPv6 extension headers, TCP, UDP, and outgoing DNS queries on UDP 53/5353 are decoded.
2. **Attribution**: socket-to-process ownership comes from libproc (`PROC_PIDLISTFDS` + `PROC_PIDFDSOCKETINFO`). A high-frequency tracker samples sockets of tracked PIDs (about every 4 ms) into a short-lived-flow history so a recently closed loopback flow can still be attributed. A separate listener cache discovers TCP listeners by port for forwarder follow. Packets are matched by source port, transport, address, and remote endpoint.
3. **Process scope**: libproc process listing provides PID, PPID, UID, executable path, and process start time. `ProcessTracker` tracks the root process identity by start token (PID reuse protection), descendants, same-bundle (`*.app`) or non-system product-directory helpers, and dynamically added forwarders.
4. **Baseline**: at start, existing non-listening TCP connections of the initial target scope are recorded in `existingConnections` and `summary.preExistingTcpConnections`. Baseline loopback connections trigger listener discovery. Proxy historical connections are not added to the target baseline.
5. **Loopback forwarders**: when tracked traffic is observed going to a local TCP listener not already in scope, the listener process and its descendants are added as an `includedRoots` entry with reason `loopbackForwarder` (maximum 8 dynamic roots). When the limit is reached, a limitation is added to the report.
6. **WebKit Networking (WKWebView)**: macOS runs WKWebView networking in Apple's separate `com.apple.WebKit.Networking` XPC service, outside the app bundle and process tree. NetProof reads the target app's `CFBundleIdentifier` from `Contents/Info.plist`, checks open paths of same-UID WebKit Networking processes via libproc for `/Library/WebKit/<bundle-id>/`, and adds matching processes to scope as `includedRoots` with reason `webkitNetworking`. It is added before baseline capture (so its existing TCP connections enter the baseline) and re-scanned during monitoring so a network process launched on first WebView use is also followed. Its traffic is counted as the target app's network behavior. The mapping is re-evaluated dynamically and disclosed in `limitations`.
7. **RPC/XPC/UNIX sockets**: not observable in the open-buildable backend. `rpcClientCalls` stays zero and the report explains why. The strict backend seam is where Endpoint Security UIPC/XPC support belongs. Mach ports, shared memory, and other non-RPC IPC are also explicitly listed as unobserved limitations.

## Counting rules and verdicts

- `outboundTcpAttempts`: unique outbound SYN attempts from tracked processes (immediate SYN retransmissions are de-duplicated; the same 4-tuple after a 3-second window counts as a new attempt). Includes loopback.
- `outboundTcpSends`: TCP segments with payload from tracked processes. Includes loopback.
- `outboundUdpDatagrams`: UDP datagrams from tracked processes. Includes DNS and loopback.
- `dnsQueryRequests`: decoded outgoing DNS query subset of `outboundUdpDatagrams`.
- `loopbackTcpAttempts`, `loopbackTcpSends`, `loopbackUdpDatagrams`: loopback subsets. `loopbackEvents` is their sum.
- `preExistingTcpConnections`: baseline existing TCP connections.
- `rpcClientCalls`: RPC/XPC client calls (zero in this backend).
- `totalObservedRequests = outboundTcpAttempts + outboundTcpSends + outboundUdpDatagrams + preExistingTcpConnections + rpcClientCalls` (DNS is a UDP subset and is not added twice).
- Detailed events are stored up to `--max-events` (default 100000); excess events are still counted and increase `detailedEventsDropped`.

Verdict precedence:

1. `INCOMPLETE_MONITOR_ERROR`: a capture/setup/baseline/monitor error is recorded, or `parseFailures > 0`.
2. `INCOMPLETE_EVENTS_LOST`: capture statistics report lost events (`eventsLost > 0`) or `unattributedEventsDropped > 0`.
3. `NETWORK_REQUESTS_OBSERVED`: any activity counter or baseline existing connection is non-zero, even if only loopback or only baseline connections exist and no new packets arrived during the window.
4. `NO_NETWORK_REQUESTS_OBSERVED`: only when all counters are zero and there are no losses, parse failures, or monitor errors.

The full field-by-field report contract is in [docs/REPORT_SCHEMA_V4.md](docs/REPORT_SCHEMA_V4.md).

## Build

Requirements: macOS 14 or later, Xcode Command Line Tools or Xcode with Swift 5.9 or later, and the macOS SDK with libpcap headers (`pcap.h` and `libpcap`). No Apple Developer account or entitlement is needed for the open-buildable backend.

```sh
swift build -c release
# or
bash scripts/build.sh
```

Products:

- `.build/release/netproof`
- `.build/release/netproofd`
- `.build/release/NetProofGUI`
- `scripts/build-gui-app.sh` packages `dist/NetProof.app` and ad-hoc signs it for local use.

The package has no third-party dependencies. `Package.swift` links the system `pcap` library and uses a small C target (`Sources/CNetProof`) to bridge libproc and libpcap.

## CLI usage

Root is mandatory for `list` and `monitor`. Non-root invocations print a clear error and exit non-zero; there is no unprivileged polling fallback.

```sh
sudo .build/release/netproof list            # installed apps (.app in /Applications or user folders)
sudo .build/release/netproof list --all      # all root-visible processes, including system daemons

sudo .build/release/netproof monitor --pid <pid>
sudo .build/release/netproof monitor --pid <pid> --duration 30 --output ./report.json
sudo .build/release/netproof monitor --pid <pid> --output ./report.json --max-events 20000
sudo .build/release/netproof monitor --pid <pid> --engine system-extension-strict --output ./strict.json
```

- `--duration <seconds>` stops after the given time. Without it, stop with Ctrl-C or SIGTERM; the report is still finalized.
- `--output <path>` atomically writes the schema-v4 report. Without `--output`, the JSON report is printed to stdout.
- Live event lines are printed to stderr while monitoring, including `TCP connect`, `TCP data send`, `UDP send`, `DNS query`, and loopback markers.
- Exit code is 0 when a report is successfully finalized (including incomplete verdicts, which are explicit in the JSON); non-zero is returned for usage errors, missing root, or report-write failure.

## GUI usage

The GUI is a compact single window with process selection, Start/Stop, live status, counters, included roots, and a real-time event list. The target picker lists installed apps: main executables of top-level `.app` bundles in `/Applications` or a user folder (for example Desktop). System processes and nested helper apps are excluded. The picker has a live search field (app name, PID, or path) and shows how many of the total apps match. The app list refreshes automatically every 3 seconds (and when the picker opens), so apps launched or quit after NetProof starts appear or disappear without restarting NetProof; a selected app that quits is deselected automatically. `monitor --pid` can still target any PID explicitly. The window shows Duration, Active/Tracked process count, TCP ACTIVITY, UDP SENDS, DNS QUERIES, PRE-EXISTING TCP, LOOPBACK, RPC CALLS, and DROPPED / LOST / PARSE FAILURES. It shows existing baseline connections as `Existing TCP` rows alongside `TCP connect`, `TCP data send`, `UDP send`, `DNS query`, and `RPC call` rows. After stopping, the results are frozen and `Save report` writes the JSON report atomically to a chosen local path.

The GUI never opens BPF itself. It talks to the root `netproofd` helper over a controlled Mach XPC protocol (`NetProofHelperProtocol`) installed as a launch daemon:

```sh
bash scripts/build.sh           # as your normal user
bash scripts/build-gui-app.sh   # optional app bundle in dist/NetProof.app
sudo bash scripts/install-helper.sh   # installs /usr/local/bin/netproof, /usr/local/libexec/netproofd, launch daemon
open dist/NetProof.app
```

`netproofd` refuses to run unless effective UID is 0. To remove it:

```sh
sudo bash scripts/uninstall-helper.sh
```

The helper exports only ping, process listing, monitor start/stop, and snapshot retrieval. It does not accept shell commands or arbitrary file paths. The open-buildable helper is intended for trusted local single-user workstations; see [SECURITY.md](../SECURITY.md) for the local-client trust caveat and hardening advice.

## Limitations (disclosed in every report)

- BPF/libpcap + libproc attribution has a race for very short-lived sockets that open and close between samples; such flows can be missed. The high-frequency sampler narrows this race for loopback flows, but the disclosed race is not eliminated. This is not a kernel-level completeness guarantee.
- Process discovery is polled (default every 80 ms), so a process that forks and exits entirely between polls may be missed.
- RPC/XPC/UNIX-domain socket calls are not observed in the open-buildable backend; `rpcClientCalls` is zero and no `rpcCall` events are emitted. Mach ports, shared memory, and other non-RPC IPC are also unobserved. These are explicit `limitations`, never silent omissions.
- Embedded WKWebView traffic is issued by Apple's out-of-process `com.apple.WebKit.Networking` service rather than the app process. NetProof maps the service to the target by bundle identifier and open WebKit data paths and marks it `webkitNetworking`; if the bundle identifier or data path mapping is unavailable (ephemeral WebKit store, process not yet created, or it exits during mapping), WKWebView traffic may be missed. This is disclosed in every report.
- DNS is decoded best-effort from outgoing UDP port 53/5353 payloads. DNS over TCP, DoH/DoT, DNS responses, unsupported extensions, or malformed payloads are not decoded as `dnsQuery`; transport datagrams are still counted and malformed DNS increases `parseFailures` (making the verdict incomplete).
- A loopback forwarder added to scope has all subsequent traffic counted, including flows serving other clients, because per-client isolation is unavailable here. Historical connections of the proxy are not part of the target baseline.
- Only enumerated active interfaces (`lo*`, `en*`, `utun*` minus excluded virtual families) are captured. Packets that cannot be attributed to a tracked process are ignored and the attribution limitation is disclosed.
- Captured payloads are inspected in memory only for lengths/addresses/ports/flags/DNS question names and are never written to reports.
- The audit covers only the selected monitoring window and disclosed scope; it does not prove behavior before start, after stop, or against kernel/hardware compromise.

## Testing

Unit tests (pure logic, no root needed):

```sh
swift test
```

The 20 tests cover report schema/serialization/UTF-8 atomic write, verdict precedence, event caps and dropped counters, baseline-only verdicts, loopback counters and listener ownership, UDP matching, process tree/PID reuse/helper scope/forwarder limit, application-layer picker filtering, WebKit bundle-id/data-path mapping and inclusion in target scope, packet + DNS parsing (Ethernet/loopback/IPv4/IPv6, malformed DNS, truncation), RPC semantics, SYN retransmission dedupe, short-lived socket history, listener cache, fail-closed reserved strict backend, and missing-root monitor errors.

Root live integration harness (real BPF capture, ordinary-user traffic generators, real schema-v4 reports):

```sh
sudo -A python3 scripts/run_integration.py --binary .build/debug/netproof --keep
```

See [docs/INTEGRATION_TESTS.md](docs/INTEGRATION_TESTS.md) for the scenario list, observed results, and debug-only fault injection notes.

CI: [.github/workflows/macos-ci.yml](../.github/workflows/macos-ci.yml) builds and runs unit tests on a macOS runner, and syntax-checks helper scripts. Root live integration is intentionally a host-level manual/harness check because it requires a real BPF device and an actual ordinary-user target; run it on a macOS machine you control.

## Strict mode (reserved)

The strict route is a System Extension + Network Extension (per-flow attribution) + Endpoint Security (process lifecycle and UIPC/XPC) implementation. It would live behind the same report schema and `ObservationBackendDescriptor`. It is NOT implemented in this open-buildable release; `SystemExtensionStrictBackend` reports unavailable and the CLI `--engine system-extension-strict` produces `INCOMPLETE_MONITOR_ERROR` with a clear statement rather than pretending to monitor.

To build and deploy a strict backend you would need, at minimum:

1. Apple Developer Program membership and Apple-granted entitlements for Network Extension and Endpoint Security (UIPC/XPC observation requires Apple approval; plan for a request and justification).
2. A signed and notarized app/system extension and a Developer ID team identifier; hardened runtime and required entitlements on both the container app and extension.
3. A system extension bundle embedded in an app, installed by the user; the user must approve the system extension and network filter in System Settings / System Extension Security, then reboot or re-approve as required.
4. A root or privileged helper/daemon with controlled XPC; never an unprivileged polling downgrade.
5. Re-run the same schema/v4 unit tests plus entitlement-gated integration tests on a clean machine; update limitations to remove only channels that are actually observed and keep the rest disclosed.

Signing and notarization for the open-buildable GUI/helper if you distribute binaries outside your machine: use a Developer ID Application certificate, sign the helper/CLI/GUI with hardened runtime as appropriate, sign and notarize the containing app or installer, staple the ticket, and verify with `codesign`, `spctl`, and `stapler`. The repository intentionally contains no private keys, Apple credentials, or prebuilt binaries.

## Privacy

NetProof is designed for local privacy auditing: no telemetry, no analytics, no crash upload, no update check, no network requests by the tool itself, no third-party dependencies, and report output only where the user requests. The GUI exchanges only local XPC messages with the root helper. Reports contain process names, paths, addresses, ports, and DNS names, so store them accordingly.

## License

MIT. See [LICENSE](../LICENSE).

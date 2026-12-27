# NetProof for Windows

**Independent, local-only, passive process network auditor for Windows.**

NetProof lets a user select the process tree behind a visible application window and produces locally verifiable evidence about that tree's observed TCP, UDP, DNS, and loopback activity during a chosen monitoring window.

It is a standalone open-source tool. It is not a plugin, component, or bundled feature of any other application. It has no telemetry, no auto-update, and no network functionality of its own.

NetProof reports what it observes; it does not decide whether an application is trustworthy or whether observed traffic is malicious. See [How to read a result fairly](#how-to-read-a-result-fairly) before interpreting a verdict.

## What it does

1. Lists visible application windows, and optionally background processes and Windows services, then lets the user choose one as the root of the audited process tree.
2. Tracks the root process and every descendant, including children spawned after monitoring begins. By default it also discovers a running Windows service installed inside the selected application's product folder (for example a proxy GUI whose networking runs in a separate service-managed core process), and includes that service's process tree as a disclosed additional root. When the audited tree sends loopback TCP traffic to a local listening port owned by another process (for example a local HTTP/SOCKS proxy on `127.0.0.1:7897`), that forwarder process tree is added dynamically as a disclosed root so its external egress can be observed.
3. Passively observes Windows ETW events for the audited scope:
   - outbound TCP connection attempts and TCP data sends from `Microsoft-Windows-Kernel-Network`, so long-lived established connections are not invisible;
   - outbound UDP datagrams from `Microsoft-Windows-Kernel-Network`;
   - DNS query requests from `Microsoft-Windows-DNS-Client`;
   - child process creation and exit from NT Kernel Process events.
4. Snapshots TCP connections that already exist when monitoring starts, before any packet is sent. Silent pre-existing connections are shown as `Existing TCP` baseline rows, counted in `preExistingTcpConnections` and the TCP activity total, and produce `NETWORK_REQUESTS_OBSERVED` even when the window has zero packets. A pre-existing loopback connection to a local proxy also triggers proxy-tree inclusion at start.
5. Reports every observed TCP/UDP/DNS/loopback record as observed activity, including loopback connections and data sends. Loopback traffic is broken out in counters but is included in the TCP/UDP activity totals and yields `NETWORK_REQUESTS_OBSERVED`; it is not silently ignored. That verdict is a neutral observation label, not a claim that loopback traffic left the machine or was harmful.
6. Deliberately does not report application-internal IPC/RPC transports (COM, ALPC, named pipes, shared memory, OS service RPC, child-process RPC) as network activity; those are normal single-application behavior outside the TCP/UDP/DNS network-traffic scope. TCP/UDP/DNS/loopback activity from descendant child processes remains in scope and is attributed to the audited tree (the event's process name shows which child owns it), including helpers and embedded components.
7. Exports a self-contained JSON report with the target's executable SHA-256, the full tracked process list, counters, baseline connections, event details, methodology, and limitations.

The report explicitly states what was observed, where each record came from, and what the tool cannot establish. It never claims that a process is "always offline" or that activity outside the monitored interval is impossible.

### How to read a result fairly

- **`NETWORK_REQUESTS_OBSERVED` is neutral.** It means at least one in-scope record was observed during the window. Read the counters, endpoints, and owning process names rather than treating the verdict as a judgment about the application.
- **Loopback has two common explanations.** Local TCP/UDP traffic may be ordinary IPC between components of one application, or delegation to a local proxy/service. NetProof reports the endpoints and process names so the reader can distinguish them; it does not label loopback as external egress. Internal IPC transports outside TCP/UDP/DNS (COM, ALPC, named pipes, shared memory, RPC) are not reported as network activity.
- **Descendants are part of the audited tree.** Network activity by a child process or helper is real network activity of the selected application tree and is reported, not hidden because it is a child. If an embedded browser/helper child opens an external connection, that connection remains in scope and is reported. Conversely, networking performed by an unrelated process outside the disclosed scope is not attributed to the target.
- **Separate programs remain distinguishable.** NetProof itself is an independent program, not part of any audited application. A linked Windows service in the same product folder or a local TCP forwarder owned by another process is also a separate program, not the root executable. NetProof discloses each automatically included root and why it was included in `target.includedRoots`, shows the owning process ID/name for every event, and aggregates all in-scope roots in the totals so delegated traffic is not missed. Counts are attributable to the process that owns each record, not automatically to the root executable. Pass `--no-linked-services` or clear **Auto-include linked services / local proxies** to audit only the selected process tree.
- **A clean verdict is bounded.** `NO_NETWORK_REQUESTS_OBSERVED` means nothing in the disclosed scope was observed during the recorded interval. It is evidence for that interval and scope, not a warranty about other times.

## What it does not prove

NetProof is designed to produce honest, bounded evidence:

- It covers the selected root process, its descendants, and any additional roots listed in `target.includedRoots` during the monitoring window. Unrelated processes remain out of scope.
- Some applications delegate networking to a pre-existing service or helper installed outside the selected application's product folder and not reachable through an observed loopback TCP listener. That activity is not attributed automatically. Enable **Show background processes / services** and select the service executable (or select the worker process directly) when auditing that component.
- Loopback TCP listeners owned by another process are followed automatically when observed, up to eight dynamically discovered forwarder roots per session. UDP loopback forwarders, named pipes, ALPC, COM, shared memory, RPC, and a port with no resolvable single owner are not followed or reported as network activity.
- It observes TCP, UDP, DNS, and process events only. It does not capture ICMP/raw IP traffic, inspect packet payload contents, or capture inbound traffic.
- The pre-existing TCP baseline is a snapshot at monitoring start: it shows connections that were already present, not when they were created. UDP has no equivalent established-connection baseline.
- It is an auditing tool, not a containment boundary or tamper-proof attestation system. A process with administrator/kernel privileges could interfere with ETW or alter a local report, so the result assumes the monitored machine and tool are trusted during the session.
- If Windows reports lost ETW events, or a matching event cannot be decoded, the verdict becomes `INCOMPLETE_EVENTS_LOST` or `INCOMPLETE_MONITOR_ERROR` instead of reporting a false clean result.
- A clean result is evidence for the recorded interval, not a warranty about other times.

## Requirements

Runtime:

- Windows 10 version 1903 or later, or Windows 11, x64, with .NET Framework 4.8. .NET Framework 4.8 is included with current Windows 10 and Windows 11 installations; on older Windows 10 builds install the .NET Framework 4.8 runtime first.
- The application targets .NET Framework 4.8 instead of bundling a modern .NET runtime, which keeps the complete release package small (about 9 MB extracted and about 3.2 MB zipped).
- Administrator privileges. Windows ETW event tracing is unavailable to standard user tokens; the GUI manifest requests elevation and the CLI exits with a clear error when not elevated.
- Elevation is intentional and first-class: NetProof does not ship an unelevated polling fallback, because polling can miss short-lived connections and produce a false clean verdict.

Build:

- .NET 10 SDK (build tool only; the target machine does not need the .NET 10 runtime).
- The `Microsoft.NETFramework.ReferenceAssemblies.net48` package is restored automatically for builds so a separate targeting pack is not required.

## Usage

### Desktop application

Run `NetProof.exe` and approve the UAC prompt. Then:

1. Select an application window in the left list. The list refreshes automatically every 3 seconds: processes that exit disappear, and newly started processes become selectable without restarting NetProof or pressing **Refresh**; the current selection is kept while that target is still running. **Auto-include linked services / local proxies** is enabled by default: if a running Windows service is installed in the same product folder (for example a desktop GUI whose networking runs in a service-managed core process), its process tree is added to the audited scope; if the selected tree contacts a loopback TCP listener owned by another process (for example a local HTTP/SOCKS proxy on `127.0.0.1:7897`), that forwarder tree is added dynamically. Included roots are shown in the selection/status area and the report's `target.includedRoots`. For services installed elsewhere, tick **Show background processes / services** and select that executable instead; the background list updates automatically too.
2. Press **Start monitoring**.
3. Exercise the sensitive workflow in the target application. Pre-existing TCP connections appear immediately as `Existing TCP` rows in Observed activity and are included in the TCP ACTIVITY total and status line before any new packet is observed.
4. Press **Stop monitoring**.
5. Review the verdict and observed events, then optionally press **Save report...** to save the JSON report locally.

The GUI is passive: it does not block, modify, or initiate network traffic.

### Command line

```powershell
# List visible application windows and their process IDs
dotnet run --project src/NetProof.Cli -- list

# List every running process with its parent PID
dotnet run --project src/NetProof.Cli -- list --all

# Monitor a process tree for 30 seconds from an elevated terminal
# (linked Windows services in the same product folder are included automatically)
dotnet run --project src/NetProof.Cli -- monitor --pid 1234 --duration 30 --output report.json

# Monitor only the selected process tree (disable linked-service and loopback-forwarder discovery)
dotnet run --project src/NetProof.Cli -- monitor --pid 1234 --no-linked-services

# Monitor until Ctrl+C
dotnet run --project src/NetProof.Cli -- monitor --pid 1234
```

## Report

Reports are UTF-8 JSON (schema version 3) written atomically to the path chosen by the user. No report is uploaded or transmitted anywhere.

Important fields:

- `target.rootProcessId`, `target.rootExecutablePath`, `target.rootExecutableSha256` - the user-selected root.
- `target.includedRoots` - additional roots included automatically (process ID, name, executable path, and reason: a linked Windows service, or a local TCP forwarder dynamically discovered from loopback traffic). Empty when only the selected root tree was audited.
- `target.processes` - every tracked process, including included service trees, with first-seen and exit timestamps.
- `monitoring.startedAtUtc`, `monitoring.stoppedAtUtc`, `monitoring.durationMilliseconds` - the exact evidence window.
- `summary.outboundTcpAttempts`, `summary.outboundTcpSends`, `summary.outboundUdpDatagrams`, `summary.dnsQueryRequests` - external/outbound counters for every observed event, even when the detailed event list is capped. `outboundTcpSends` counts outbound TCP data-send events, including traffic over established connections that produced no new `connect` event.
- `summary.loopbackEvents`, `summary.loopbackTcpAttempts`, `summary.loopbackTcpSends`, `summary.loopbackUdpDatagrams` - loopback event counters. Loopback events are included in `totalObservedRequests` and in the GUI's TCP/UDP activity tiles, and any observed loopback event produces `NETWORK_REQUESTS_OBSERVED` so the user can analyze local IPC or proxy delegation.
- `summary.preExistingTcpConnections` and `existingConnections` - TCP connections already established or connecting in the audited scope when monitoring started (process, local/remote endpoint, state, loopback flag). Baseline connections are included in `totalObservedRequests` and the TCP ACTIVITY tile; they were not necessarily created during the window.
- `summary.totalObservedRequests` - sum of external TCP/UDP/DNS counters, loopback events, and pre-existing TCP baseline connections.
- `summary.eventsLost`, `summary.unattributedEventsDropped`, `summary.parseFailures`, `summary.detailedEventsDropped` - coverage diagnostics. Lost events or unattributed pending events force an incomplete verdict.
- `events` - detailed observations, capped at 10,000 items per session to bound memory use.
- `verdict.code` and `verdict.statement` - one of:
  - `NO_NETWORK_REQUESTS_OBSERVED` (no external, DNS, or loopback events and no pre-existing TCP connections)
  - `NETWORK_REQUESTS_OBSERVED` (any external, DNS, or loopback event, or any pre-existing TCP connection; the statement includes the breakdown)
  - `INCOMPLETE_EVENTS_LOST`
  - `INCOMPLETE_MONITOR_ERROR`
- `limitations` - the scope and coverage limits that apply to the report.

## Privacy and trust model

- NetProof is an independent executable with a neutral name and no dependency on any other product.
- It makes no outbound network calls: no telemetry, no update checks, no remote logging, no crash upload, and no online verification.
- Reports and settings stay on the local machine.
- The source is public and the GUI/CLI can be built from source with the .NET SDK.
- The tool is passive by design. It does not install a kernel driver, change firewall rules, or modify the target process.

## Build and test

```powershell
dotnet restore NetProof.sln
dotnet build NetProof.sln -c Release
.\tests\NetProof.Tests\bin\Release\net48\NetProof.Tests.exe
```

To produce the lightweight distributable folder and zip (`<version>` comes from `Directory.Build.props`):

```powershell
dotnet publish src/NetProof.App/NetProof.App.csproj -c Release -p:DebugType=None -p:DebugSymbols=false -o dist/NetProof-net48-<version>
Compress-Archive -Path dist/NetProof-net48-<version>/* -DestinationPath dist/NetProof-net48-<version>-win-x64.zip -Force
```

The normal test suite covers process-tree resolution, live child tracking, late attribution and PID reuse, ETW payload decoding including wire-order ports, evidence bounds, verdict logic, JSON report writing, Win32 process enumeration, linked-service discovery, loopback TCP listener owner resolution, the pre-existing TCP connection baseline snapshot, and the native ETW session counter query.

An opt-in live ETW integration test is also available. Run it from an elevated terminal:

```powershell
.\tests\NetProof.Tests\bin\Release\net48\NetProof.Tests.exe --etw-integration
```

It starts a real ETW monitoring session for the test process, opens a loopback TCP connection, and verifies that the kernel network event is decoded into the report. When the process is not elevated the integration test prints `SKIP`; regular unit tests always run.

## Project layout

```text
src/NetProof.Core   ETW monitoring session, process tree tracking, decoding, verdicts, report writer
src/NetProof.App    WPF desktop application
src/NetProof.Cli    Command-line interface for listing and scripted monitoring
tests/NetProof.Tests Self-contained test runner (no test framework packages required)
```

The ETW engine uses [Microsoft.Diagnostics.Tracing.TraceEvent](https://www.nuget.org/packages/Microsoft.Diagnostics.Tracing.TraceEvent) from Microsoft. No other third-party dependencies are used.

## License

MIT. See [LICENSE](LICENSE).

# NetProof

**Open-source, local-only process network auditor for Windows and macOS.**

![NetProof for Windows GUI](windows/netproof_pic.png)

NetProof produces local, independently reviewable evidence about the TCP, UDP, DNS, and loopback activity of a selected process tree and any disclosed, automatically included service or local proxy roots during a chosen monitoring window. It is a standalone, passive tool with no telemetry, no auto-update, and no network functionality of its own.

- **Windows:** passive ETW implementation with a WPF desktop app, CLI, and self-contained test runner under [`windows/`](windows/README.md).
- **macOS:** independent open-buildable implementation under [`macos/`](macos/README.md) — a root Swift CLI/daemon plus SwiftUI GUI using BPF/libpcap capture and libproc/sysctl attribution. Distributed as source code only; no prebuilt, signed, or notarized macOS binary is published here.

## How to read a NetProof result fairly

- **NetProof is a separate, independent program.** It is not a component of, or an excuse for, any audited application. If the target process tree opens an external connection, that is real observed activity and NetProof reports it; neutrality of the tool does not soften the finding.
- **The verdict is a neutral observation, not an accusation.** `NETWORK_REQUESTS_OBSERVED` means that at least one in-scope record (external TCP/UDP/DNS, loopback activity, or a pre-existing TCP connection) was observed during the window. It does not mean the traffic left the machine, that it was harmful, or that the application is untrustworthy.
- **Scope and process ownership are part of the result.** The audited scope is the selected root process, all of its descendants, and any additional roots disclosed in `target.includedRoots`. Descendant activity is attributed to the tree and the owning process ID/name is shown, even when the child is a helper or embedded component. If a child or helper opens an external connection, that is real network activity and is reported, not hidden. Activity delegated to an unrelated process outside that scope is not attributed.
- **Loopback is reported transparently, not treated as external egress.** Loopback TCP/UDP can be ordinary local IPC or delegation to a local proxy, so it is included in observed activity and listed with endpoints and process names for the reader to judge. Application-internal RPC/IPC transports that the platform backend cannot observe are disclosed in `limitations`.
- **Separate programs remain distinguishable.** A linked Windows service in the same product folder or a local TCP forwarder owned by another process is a separate program, not part of the root executable. NetProof discloses each automatically included root and the reason in `target.includedRoots`, identifies the owning process for every record, and aggregates all in-scope roots in the totals so traffic cannot disappear through delegation.
- **Platform-specific routing is disclosed.** On macOS, WKWebView networking runs in Apple's out-of-process `com.apple.WebKit.Networking` service. NetProof maps that service to the target app by bundle identifier and open WebKit data paths, adds it to `includedRoots` with reason `webkitNetworking`, and counts its traffic as the target's network behavior; if the mapping is unavailable, the limitation is disclosed.
- **A clean result is bounded evidence.** `NO_NETWORK_REQUESTS_OBSERVED` applies only to the disclosed scope and recorded interval. It is not proof that an application never uses the network, and NetProof is not a containment boundary or tamper-proof attestation system.
- **Incomplete evidence is never presented as clean.** Lost or undecodable events, baseline/setup failures, or monitor errors produce an incomplete verdict and should be treated as inconclusive.

## Repository layout

- `windows/` - complete Windows implementation: .NET Framework 4.8 ETW monitoring core, WPF desktop application, CLI, and self-contained test runner. Details: [windows/README.md](windows/README.md).
- `macos/` - complete macOS source tree: Swift package (`NetProofCore`, `netproof` CLI, `netproofd` root helper, `NetProofGUI`), C libproc/libpcap shim, unit tests, live integration harness, build/install scripts, docs, and sample schema-v4 report. Source only; details: [macos/README.md](macos/README.md).
- `release/` - local staging directory for downloadable Windows release assets. It is ignored by git; published binaries belong in GitHub Releases.

## Windows: download and run

1. Download `NetProof-net48-0.5.5-win-x64.zip` from the repository's **Releases** page.
2. Verify SHA-256: `22197713402CCC3617303C11DCD556A0C778D926531084B1FDAEEFD49FA7E202`.
3. Extract the ZIP and run `NetProof.exe`.

Version 0.5.5 refreshes the process list automatically every 3 seconds: closed processes disappear, newly started processes become selectable without restarting NetProof, and the current selection is preserved while that process is still running.

Requirements:

- Windows 10 version 1903 or later, or Windows 11, x64.
- .NET Framework 4.8 (included with current Windows 10/11 installations).
- Administrator privileges. NetProof uses Windows ETW; standard user tokens cannot create or enable ETW sessions. The application manifest requests elevation.

The Windows release package is about 3.08 MB zipped and 8.23 MB extracted. It is a portable ZIP; no installer or Microsoft Store submission is required.

## macOS: source-only

The macOS implementation lives in [`macos/`](macos/README.md).

![NetProof for macOS GUI](macos/netproof.png)

- Distributed as source code only; build it locally on macOS with the native Swift toolchain. No prebuilt, signed, or notarized macOS binary is published in this repository.
- Schema v4 reports, open-buildable BPF/libpcap + libproc/sysctl backend, root Swift CLI/daemon, compact SwiftUI GUI, controlled XPC root helper, and a reserved fail-closed System Extension strict-mode seam.
- The GUI app picker lists installed `.app` processes in `/Applications` or user folders, excludes system/kernel/helper processes, supports search, and refreshes the app list automatically every 3 seconds without restarting NetProof.
- No telemetry, no update check, no third-party dependencies, and reports are written only to the user's chosen local path.
- macOS 14 or later and Swift 5.9 or later (Xcode Command Line Tools or Xcode with the macOS SDK and libpcap headers). No Apple Developer account or entitlement is required for the open-buildable backend.

```sh
cd macos
swift build -c release
swift test
bash scripts/build.sh
bash scripts/build-gui-app.sh
```

The GUI requires the root helper:

```sh
sudo bash scripts/install-helper.sh
open dist/NetProof.app
# remove it when finished
sudo bash scripts/uninstall-helper.sh
```

The CLI must run as root; non-root invocations fail with a clear error and there is no unprivileged fallback:

```sh
sudo .build/release/netproof list
sudo .build/release/netproof monitor --pid <pid> --duration 30 --output ./report.json
```

Live integration harness (real BPF capture with ordinary-user traffic generators, including loopback TCP/UDP, DNS, pre-existing connections, local proxy follow, child processes, event caps, WebKit Networking attribution, non-root refusal, and fail-closed fault checks):

```sh
swift build
sudo -A python3 scripts/run_integration.py --binary .build/debug/netproof --keep
```

See [macos/README.md](macos/README.md) for architecture, threat model, report schema, strict-mode entitlement/signing/notarization requirements, and limitations.

## Build Windows from source

Requires the .NET 10 SDK as a build tool; the built application runs on .NET Framework 4.8.

```powershell
cd windows
dotnet restore NetProof.sln
dotnet build NetProof.sln -c Release
.\tests\NetProof.Tests\bin\Release\net48\NetProof.Tests.exe
```

## Documentation

- [Windows implementation and design notes](windows/README.md)
- [macOS implementation, build, and verification](macos/README.md)
- [macOS report schema v4](macos/docs/REPORT_SCHEMA_V4.md)
- [macOS integration tests](macos/docs/INTEGRATION_TESTS.md)
- [Security and trust model](SECURITY.md)
- [License (MIT)](LICENSE)

## License

MIT. See [LICENSE](LICENSE).

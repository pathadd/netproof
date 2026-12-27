# NetProof

**Open-source, local-only process network auditor. The Windows implementation is available here; the separate macOS version is source-only and its directory is reserved for import.**

NetProof produces local, independently reviewable evidence about the external and local TCP, UDP, DNS, and loopback activity of a selected process tree and any disclosed, automatically included service or local proxy roots during a chosen monitoring window. It is a standalone, passive tool with no telemetry, no auto-update, and no network functionality of its own.

## How to read a NetProof result fairly

- **NetProof is a separate, independent program.** It is not a component of, or an excuse for, any audited application. If the target process tree opens an external connection, that is real observed activity and NetProof reports it; neutrality of the tool does not soften the finding.
- **The verdict is a neutral observation, not an accusation.** `NETWORK_REQUESTS_OBSERVED` means that at least one in-scope record (external TCP/UDP/DNS, loopback activity, or a pre-existing TCP connection) was observed during the window. It does not mean the traffic left the machine, that it was harmful, or that the application is untrustworthy.
- **Scope and process ownership are part of the result.** The audited scope is the selected root process, all of its descendants, and any additional roots disclosed in `target.includedRoots`. Descendant activity is attributed to the tree and the owning process ID/name is shown, even when the child is a helper or embedded component. If a child or helper opens an external connection, that is real network activity and is reported, not hidden. Activity delegated to an unrelated process outside that scope is not attributed.
- **Loopback is reported transparently, not treated as external egress.** Loopback TCP/UDP can be ordinary local IPC or delegation to a local proxy, so it is included in observed activity and listed with endpoints and process names for the reader to judge. Application-internal RPC/IPC transports such as COM, ALPC, named pipes, and shared memory are not reported as network activity.
- **Separate programs remain distinguishable.** A linked Windows service in the same product folder or a local TCP forwarder owned by another process is a separate program, not part of the root executable. NetProof discloses each automatically included root and the reason in `target.includedRoots`, identifies the owning process for every record, and aggregates all in-scope roots in the totals so traffic cannot disappear through delegation. Its observations are attributable to the process that owns them; they are not a claim that the root executable itself generated another program's traffic.
- **A clean result is bounded evidence.** `NO_NETWORK_REQUESTS_OBSERVED` applies only to the disclosed scope and recorded interval. It is not proof that an application never uses the network, and NetProof is not a containment boundary or tamper-proof attestation system.
- **Incomplete evidence is never presented as clean.** Lost or undecodable ETW events produce an incomplete verdict and should be treated as inconclusive.

## Repository layout

- `windows/` - complete Windows implementation: .NET Framework 4.8 ETW monitoring core, WPF desktop application, CLI, and self-contained test runner. Details: [windows/README.md](windows/README.md).
- `macos/` - source-only directory reserved for the separate macOS version. The macOS source tree has not been imported into this repository yet; only a status note is present here. Details: [macos/README.md](macos/README.md).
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

## macOS: source-only directory reserved

A separate macOS version exists and is distributed as source code only. Its source tree has not been imported into this repository yet; `macos/` is reserved for it so the Windows and macOS distributions stay separated. When available here, it is to be built on macOS with the native toolchain. No prebuilt, signed, or notarized macOS binary is published in this repository. See [macos/README.md](macos/README.md).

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
- [Security and trust model](SECURITY.md)
- [License (MIT)](LICENSE)

## License

MIT. See [LICENSE](LICENSE).

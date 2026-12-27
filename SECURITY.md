# Security Policy

## Reporting a vulnerability

Please report potential vulnerabilities privately through GitHub's security advisory feature for this repository rather than opening a public issue.

Include the affected version or commit, a concise description, reproduction steps, and any relevant logs or reports. Please do not attach personal data, captured credentials, or unrelated system traces.

## Security scope

NetProof is a local, passive observer. Security reports of particular interest include:

- any unintended network activity by NetProof itself;
- false clean verdicts caused by incorrect capture, provider, or event handling;
- event attribution errors across process trees, socket ownership, or macOS WebKit Networking mapping;
- report integrity problems or unsafe file handling;
- privilege, input validation, or client-authorization issues in Win32 interop, the macOS root helper (`netproofd`), or root capture/attribution code.

## Design guarantees

### Windows

- The application requests administrator privileges only because Windows ETW event tracing requires elevation.
- It does not install drivers, alter firewall configuration, or inject code into target processes.
- It has no telemetry, update service, or remote logging.
- Reports are written only to a path explicitly chosen by the user.

### macOS

- The observer (`netproof` CLI or `netproofd` launchd helper) must run as root because BPF capture and root-owned attribution require it. Non-root CLI invocations fail with a clear error; there is no unprivileged fallback.
- The open-buildable backend uses libpcap/BPF capture and libproc/sysctl socket attribution. Attribution relies on polling and has a disclosed race for very short-lived sockets. RPC/XPC/UNIX sockets, Mach ports, shared memory, and other non-RPC IPC are not observable in this backend and are listed in every report's `limitations`.
- The reserved System Extension strict backend fails closed with `INCOMPLETE_MONITOR_ERROR` until an entitled implementation is supplied. Building it requires Apple-granted Network Extension and Endpoint Security entitlements, Developer ID signing/notarization, and manual user approval.
- WKWebView traffic is issued by Apple's out-of-process `com.apple.WebKit.Networking` service. NetProof maps it to the target by bundle identifier and open WebKit data paths and counts it as `webkitNetworking`; if mapping is unavailable, the limitation is disclosed. This is not a guarantee that web content made no requests.
- `netproofd` exports only a small controlled XPC protocol (ping, installed-app/process listing, start/stop monitoring, snapshot). It accepts no shell commands, arbitrary file paths, or code. It is intended for a single-user workstation with trusted local users; add a code-signing requirement or equivalent client authorization check before multi-user deployment. Install it only from source you built yourself and remove it with `sudo bash scripts/uninstall-helper.sh`.
- The macOS GUI source is distributed source-only; no prebuilt, signed, or notarized binary is published. Any binary built locally is for the builder's own use unless properly signed and notarized following [macos/README.md](macos/README.md).
- The open-buildable backend has no telemetry, update service, or remote logging; NetProof itself does not initiate network requests.
- Reports are UTF-8 JSON without BOM, written atomically only to the path chosen by the user. They may contain process names, executable paths, addresses, ports, and DNS names; treat them as sensitive local artifacts.
- Captured packet payloads are parsed in memory only for lengths, addresses, ports, TCP flags, and DNS question names; payload contents are not written to reports or sent anywhere.

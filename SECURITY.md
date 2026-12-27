# Security Policy

## Reporting a vulnerability

Please report potential vulnerabilities privately through GitHub's security advisory feature for this repository rather than opening a public issue.

Include the affected version or commit, a concise description, reproduction steps, and any relevant logs or reports. Please do not attach personal data, captured credentials, or unrelated system traces.

## Security scope

NetProof is a local, passive observer. Security reports of particular interest include:

- any unintended network activity by NetProof itself;
- false clean verdicts caused by incorrect ETW provider or event handling;
- event attribution errors across process trees;
- report integrity problems or unsafe file handling;
- privilege or input validation issues in the Win32 interop code.

## Design guarantees

- The application requests administrator privileges only because Windows ETW event tracing requires elevation.
- It does not install drivers, alter firewall configuration, or inject code into target processes.
- It has no telemetry, update service, or remote logging.
- Reports are written only to a path explicitly chosen by the user.

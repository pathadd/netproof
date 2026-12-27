# NetProof Report Schema v4

Reports are UTF-8 JSON without BOM, written atomically to the path selected by the user. All timestamps are ISO-8601 UTC strings with fractional seconds (`2026-12-27T05:20:13.771Z`). The top-level `schemaVersion` is `4`; `tool.reportSchemaVersion` is `"4.0"`.

## Top level

| Field | Type | Meaning |
| --- | --- | --- |
| `schemaVersion` | integer | Always `4`. |
| `tool` | object | `name` (`"NetProof"`), `version`, `engine`, `reportSchemaVersion` (`"4.0"`). |
| `generatedAtUtc` | string | Time the report was finalized. |
| `monitoring` | object | `startedAtUtc`, `stoppedAtUtc`, `durationMilliseconds`, `eventsLost`, `rootExitedBeforeStop`, `error` (string or null). |
| `target` | object | `rootProcessId`, `rootProcessName`, `rootExecutablePath`, `rootExecutableSha256`, `processes[]`, `includedRoots[]`. |
| `summary` | object | Counters listed below. |
| `existingConnections` | array | TCP connections already open in the initial target scope when monitoring began. |
| `events` | array | Detailed events, capped by `--max-events` (default 100000). |
| `verdict` | object | `code` and human-readable `statement`. |
| `limitations` | array of strings | Disclosed capability boundaries. |

`target.rootExecutableSha256` is the SHA-256 of the root executable file. `target.processes[]` records audited processes (`processId`, `processName`, `executablePath`, `parentProcessId`, `uid`, `isRoot`, `firstSeenAtUtc`). `target.includedRoots[]` records each scope entry (`processId`, `processName`, `executablePath`, `reason`): `root`, `sameBundle`, `sameProductDirectory`, `loopbackForwarder`, or `webkitNetworking` (the `com.apple.WebKit.Networking` service mapped to the target app by bundle identifier and open WebKit data paths).

## Summary counters

| Field | Meaning |
| --- | --- |
| `outboundTcpAttempts` | Unique outbound TCP SYN attempts from tracked processes. SYN retransmissions for the same 4-tuple within 3 seconds are counted once. Includes loopback. |
| `outboundTcpSends` | Captured TCP segments carrying a payload from tracked processes. Includes loopback. |
| `outboundUdpDatagrams` | Outbound UDP datagrams from tracked processes. Includes DNS and loopback. |
| `dnsQueryRequests` | Subset of `outboundUdpDatagrams`: decoded DNS queries to UDP port 53 or 5353. |
| `loopbackEvents` | Sum of `loopbackTcpAttempts`, `loopbackTcpSends`, and `loopbackUdpDatagrams`. |
| `loopbackTcpAttempts` | Loopback subset of `outboundTcpAttempts`. |
| `loopbackTcpSends` | Loopback subset of `outboundTcpSends`. |
| `loopbackUdpDatagrams` | Loopback subset of `outboundUdpDatagrams`. |
| `preExistingTcpConnections` | Unique non-listening, non-closed TCP connections in the initial target baseline. |
| `rpcClientCalls` | RPC/XPC client calls. Always zero in the open-buildable backend; reserved for the strict backend. |
| `totalObservedRequests` | `outboundTcpAttempts + outboundTcpSends + outboundUdpDatagrams + preExistingTcpConnections + rpcClientCalls`. DNS queries are a subset of UDP datagrams and are not added twice. |
| `detailedEventsRecorded` | Number of entries in `events`. |
| `detailedEventsDropped` | Events counted in summary counters but omitted from `events` because the detailed cap was reached. |
| `parseFailures` | Malformed/unsupported packets or malformed DNS queries that could not be decoded. A non-zero value makes the verdict incomplete. |
| `eventsLost` | Events reported lost by capture statistics (for example libpcap `ps_drop`). |
| `unattributedEventsDropped` | Events that could not be attributed safely. A non-zero value makes the verdict incomplete. |

## Existing connection

`capturedAtUtc`, `processId`, `processName`, `processExecutablePath`, `localAddress`, `localPort`, `destinationAddress`, `destinationPort`, `ipVersion`, `isLoopback`, `tcpState` (for example `ESTABLISHED`).

Only connections belonging to the initial target scope are added to the baseline. Historical connections of a proxy or of another application are not mixed into it. An existing loopback TCP connection triggers loopback-forwarder discovery for its destination port.

## Event kinds and fields

Event kinds: `tcpConnect`, `tcpDataSent`, `udpDatagram`, `dnsQuery`, `rpcCall`.

Event fields: `timestampUtc`, `kind`, `processId`, `processName`, `destinationAddress`, `destinationPort`, `sourcePort`, `ipVersion`, `domainName`, `dnsQueryType`, `payloadBytes`, `rpcInterfaceUuid`, `rpcOpNumber`, `rpcProtocol`, `rpcEndpoint`, `rpcNetworkAddress`, `isLoopback`. Fields that do not apply to a kind are encoded as `null`.

- `tcpConnect`: outgoing SYN, `payloadBytes` is `0`.
- `tcpDataSent`: TCP segment with payload; `payloadBytes` is the payload length.
- `udpDatagram`: UDP payload that is not a decoded DNS query.
- `dnsQuery`: decoded outgoing DNS query; `domainName` and `dnsQueryType` are populated.
- `rpcCall`: reserved; populated only by a backend that can observe RPC/XPC. Not emitted by the open-buildable backend.

## Verdict precedence

1. `INCOMPLETE_MONITOR_ERROR`: `monitoring.error` is non-empty or `parseFailures > 0`.
2. `INCOMPLETE_EVENTS_LOST`: `eventsLost > 0` or `unattributedEventsDropped > 0`.
3. `NETWORK_REQUESTS_OBSERVED`: any TCP/UDP/DNS/loopback/RPC count is non-zero, including a baseline connection alone with zero new packets.
4. `NO_NETWORK_REQUESTS_OBSERVED`: only when every activity counter and baseline counter is zero and no loss, parse failure, or monitor error exists.

The statement always scopes the conclusion to the disclosed monitoring window, target scope, and limitations. See [examples/sample-report.json](../examples/sample-report.json) for a complete report produced by the integration harness.

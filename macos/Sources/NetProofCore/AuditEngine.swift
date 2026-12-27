import Foundation

public struct MonitorProgress: Codable, Equatable, Sendable {
    public var summary: Summary
    public var target: TargetInfo
    public var existingConnections: [ExistingConnection]
    public var events: [NetworkEvent]
    public var rootExitedBeforeStop: Bool
    public var monitoringError: String?
    public var startedAtUtc: String
    public var stopRequested: Bool
    public var reportReady: Bool

    public init(summary: Summary, target: TargetInfo, existingConnections: [ExistingConnection],
                events: [NetworkEvent], rootExitedBeforeStop: Bool, monitoringError: String?,
                startedAtUtc: String, stopRequested: Bool, reportReady: Bool) {
        self.summary = summary
        self.target = target
        self.existingConnections = existingConnections
        self.events = events
        self.rootExitedBeforeStop = rootExitedBeforeStop
        self.monitoringError = monitoringError
        self.startedAtUtc = startedAtUtc
        self.stopRequested = stopRequested
        self.reportReady = reportReady
    }
}

public final class AuditEngine {
    public private(set) var summary = Summary()
    public private(set) var events: [NetworkEvent] = []
    public private(set) var existingConnections: [ExistingConnection] = []
    public private(set) var processes: [Int32: TargetProcess] = [:]
    public private(set) var includedRoots: [IncludedRoot] = []
    public private(set) var limitations: [String] = []
    public let maxDetailedEvents: Int
    public let root: ProcessRecord
    public let rootExecutableSha256: String
    public let engineDescription: String
    public var rootExitedBeforeStop = false
    public var monitoringError: String?

    private var processNames: [Int32: String] = [:]
    private var synSeen: [String: Date] = [:]
    private let synRetransmitWindow: TimeInterval = 3.0
    private var baselineKeys: Set<String> = []
    private var includedRootKeys: Set<String> = []
    private var limitationSet: Set<String> = []

    public init(root: ProcessRecord, rootExecutableSha256: String,
                maxDetailedEvents: Int = NetProofConstants.defaultMaxDetailedEvents,
                engineDescription: String = "macOS open-buildable BPF/libpcap + libproc/sysctl") {
        self.root = root
        self.rootExecutableSha256 = rootExecutableSha256
        self.maxDetailedEvents = max(0, maxDetailedEvents)
        self.engineDescription = engineDescription
        registerProcess(root, isRoot: true)
        addIncludedRoot(root, reason: "root")
        addDefaultLimitations()
    }

    private func addDefaultLimitations() {
        addLimitation("Open-buildable macOS mode observes traffic with libpcap/BPF and attributes sockets with libproc/sysctl. A short-lived socket can close before it is attributed; this race is disclosed and is not a claim of kernel-level completeness.")
        addLimitation("Child process discovery and socket attribution use periodic polling, so very short-lived processes or sockets may be missed between polls.")
        addLimitation("RPC/XPC/UNIX-domain socket calls are not observable in open-buildable BPF mode. Endpoint Security UIPC/XPC requires Apple-granted entitlements; rpcClientCalls remains zero and no rpcCall events are emitted.")
        addLimitation("Mach ports, shared memory, and other non-RPC local IPC are not observed.")
        addLimitation("Embedded WKWebView traffic is issued by Apple's out-of-process com.apple.WebKit.Networking service, not by the app process itself. NetProof maps that service to the target app via open WebKit data paths for the app's bundle identifier and includes it in includedRoots with reason webkitNetworking, counting its traffic as the target's network behavior. If the mapping is unavailable (for example a missing bundle identifier, an ephemeral WebKit data store, or a process that exits before mapping), WKWebView traffic may be missed.")
        addLimitation("DNS queries are decoded on a best-effort basis from outbound UDP port 53/5353 payloads after socket attribution. UDP datagrams from tracked processes to DNS ports remain counted as transport activity even when the DNS payload is not decoded or is malformed; DNS over TCP/HTTPS/TLS and DNS responses are not decoded as dnsQuery events, and unattributed DNS datagrams are ignored with other unattributed packets.")
        addLimitation("A loopback forwarder admitted to the audit scope has all of its subsequent traffic counted, including traffic serving unrelated clients, because per-client flow isolation is unavailable in this mode. Historical connections belonging to the proxy are not added to the target baseline.")
        addLimitation("Only interfaces enumerated by the open-buildable capture provider are observed. Packets that cannot be attributed to a tracked process are ignored; encrypted or tunneled payloads are not decoded beyond their outer transport.")
        addLimitation("The audit covers only the monitoring window and the disclosed target scope. Kernel compromise, hardware side channels, and behavior outside that scope are out of scope.")
    }

    public func addLimitation(_ text: String) {
        if limitationSet.insert(text).inserted { limitations.append(text) }
    }

    public func registerProcess(_ record: ProcessRecord, isRoot: Bool = false) {
        processNames[record.pid] = record.name
        if var existing = processes[record.pid] {
            existing.processName = record.name
            existing.executablePath = record.executablePath
            existing.parentProcessId = record.ppid
            existing.uid = record.uid
            existing.isRoot = existing.isRoot || isRoot
            processes[record.pid] = existing
        } else {
            processes[record.pid] = TargetProcess(processId: record.pid, processName: record.name,
                                                  executablePath: record.executablePath,
                                                  parentProcessId: record.ppid, uid: record.uid,
                                                  isRoot: isRoot,
                                                  firstSeenAtUtc: NetProofTime.string(from: Date()))
        }
    }

    public func addIncludedRoot(_ record: ProcessRecord, reason: String) {
        registerProcess(record, isRoot: reason == "root")
        let key = "\(record.pid)|\(reason)"
        guard includedRootKeys.insert(key).inserted else { return }
        includedRoots.append(IncludedRoot(processId: record.pid, processName: record.name,
                                          executablePath: record.executablePath, reason: reason))
    }

    public func processName(for pid: Int32) -> String {
        processNames[pid] ?? "pid-\(pid)"
    }

    public func addExistingConnection(socket: SocketRecord, process: ProcessRecord, now: Date = Date()) {
        let key = "\(socket.pid)|\(socket.localAddress)|\(socket.localPort)|\(socket.remoteAddress)|\(socket.remotePort)"
        guard baselineKeys.insert(key).inserted else { return }
        registerProcess(process)
        let connection = ExistingConnection(capturedAtUtc: NetProofTime.string(from: now),
                                            processId: process.pid, processName: process.name,
                                            processExecutablePath: process.executablePath,
                                            localAddress: socket.localAddress, localPort: socket.localPort,
                                            destinationAddress: socket.remoteAddress,
                                            destinationPort: socket.remotePort,
                                            ipVersion: socket.ipVersion,
                                            isLoopback: NetProofAddress.isLoopback(socket.remoteAddress),
                                            tcpState: socket.tcpStateName)
        existingConnections.append(connection)
        summary.preExistingTcpConnections += 1
        summary.recomputeDerived()
    }

    public func recordParseFailure() {
        summary.parseFailures += 1
    }

    public func recordUnattributedDrop() {
        summary.unattributedEventsDropped += 1
    }

    public func setEventsLost(_ count: Int) {
        summary.eventsLost = max(summary.eventsLost, count)
    }

    public func recordRPC(process: ProcessRecord, timestamp: Date = Date(),
                          interfaceUUID: String? = nil, opNumber: UInt32? = nil,
                          rpcProtocol: String? = nil, endpoint: String? = nil,
                          networkAddress: String? = nil) {
        registerProcess(process)
        summary.rpcClientCalls += 1
        let event = NetworkEvent(timestampUtc: NetProofTime.string(from: timestamp), kind: .rpcCall,
                                 processId: process.pid, processName: process.name,
                                 destinationAddress: networkAddress, destinationPort: nil,
                                 sourcePort: nil, ipVersion: nil, domainName: nil,
                                 dnsQueryType: nil, payloadBytes: nil,
                                 rpcInterfaceUuid: interfaceUUID, rpcOpNumber: opNumber,
                                 rpcProtocol: rpcProtocol, rpcEndpoint: endpoint,
                                 rpcNetworkAddress: networkAddress, isLoopback: true)
        append(event)
        summary.recomputeDerived()
    }

    @discardableResult
    public func recordPacket(_ packet: ParsedNetworkPacket, process: ProcessRecord) -> NetworkEvent? {
        registerProcess(process)
        var event: NetworkEvent?
        if packet.transport == .tcp {
            let isSyn = (packet.tcpFlags & 0x02) != 0 && (packet.tcpFlags & 0x10) == 0
            if isSyn {
                let key = "\(process.pid)|\(packet.sourcePort)|\(packet.destinationAddress)|\(packet.destinationPort)"
                let isRetransmit: Bool
                if let last = synSeen[key], packet.timestamp.timeIntervalSince(last) < synRetransmitWindow {
                    isRetransmit = true
                } else {
                    isRetransmit = false
                }
                if !isRetransmit {
                    if synSeen.count > 20_000 {
                        let cutoff = packet.timestamp.addingTimeInterval(-synRetransmitWindow)
                        synSeen = synSeen.filter { $0.value >= cutoff }
                    }
                    synSeen[key] = packet.timestamp
                    summary.outboundTcpAttempts += 1
                    if packet.isLoopback { summary.loopbackTcpAttempts += 1 }
                    event = makeEvent(kind: .tcpConnect, packet: packet, process: process, payloadBytes: 0)
                }
            } else if packet.payloadLength > 0 {
                summary.outboundTcpSends += 1
                if packet.isLoopback { summary.loopbackTcpSends += 1 }
                event = makeEvent(kind: .tcpDataSent, packet: packet, process: process, payloadBytes: packet.payloadLength)
            }
        } else if packet.transport == .udp {
            summary.outboundUdpDatagrams += 1
            if packet.isLoopback { summary.loopbackUdpDatagrams += 1 }
            if packet.dnsQuestion != nil {
                summary.dnsQueryRequests += 1
                event = makeEvent(kind: .dnsQuery, packet: packet, process: process,
                                  payloadBytes: packet.payloadLength,
                                  domainName: packet.dnsQuestion?.domainName,
                                  dnsQueryType: packet.dnsQuestion?.queryType)
            } else {
                if packet.dnsDecodeFailed { summary.parseFailures += 1 }
                event = makeEvent(kind: .udpDatagram, packet: packet, process: process,
                                  payloadBytes: packet.payloadLength)
            }
        }
        if let event {
            append(event)
        }
        summary.recomputeDerived()
        return event
    }

    private func makeEvent(kind: EventKind, packet: ParsedNetworkPacket, process: ProcessRecord,
                           payloadBytes: Int?, domainName: String? = nil, dnsQueryType: String? = nil) -> NetworkEvent {
        NetworkEvent(timestampUtc: NetProofTime.string(from: packet.timestamp), kind: kind,
                     processId: process.pid, processName: process.name,
                     destinationAddress: packet.destinationAddress,
                     destinationPort: packet.destinationPort, sourcePort: packet.sourcePort,
                     ipVersion: packet.ipVersion, domainName: domainName, dnsQueryType: dnsQueryType,
                     payloadBytes: payloadBytes, isLoopback: packet.isLoopback)
    }

    private func append(_ event: NetworkEvent) {
        if events.count < maxDetailedEvents {
            events.append(event)
            summary.detailedEventsRecorded = events.count
        } else {
            summary.detailedEventsDropped += 1
        }
    }

    public func targetInfo() -> TargetInfo {
        let orderedProcesses = processes.values.sorted { lhs, rhs in
            if lhs.isRoot != rhs.isRoot { return lhs.isRoot }
            return lhs.processId < rhs.processId
        }
        return TargetInfo(rootProcessId: root.pid, rootProcessName: root.name,
                          rootExecutablePath: root.executablePath ?? "",
                          rootExecutableSha256: rootExecutableSha256,
                          processes: orderedProcesses, includedRoots: includedRoots)
    }

    public func progress(startedAtUtc: String, stopRequested: Bool, reportReady: Bool) -> MonitorProgress {
        MonitorProgress(summary: summary, target: targetInfo(), existingConnections: existingConnections,
                        events: events, rootExitedBeforeStop: rootExitedBeforeStop,
                        monitoringError: monitoringError, startedAtUtc: startedAtUtc,
                        stopRequested: stopRequested, reportReady: reportReady)
    }

    public static func evaluateVerdict(summary: Summary, monitoringError: String?,
                                       existingConnections: [ExistingConnection]) -> Verdict {
        if let error = monitoringError, !error.isEmpty {
            return Verdict(code: .incompleteMonitorError,
                           statement: "The audit encountered a capture, decoding, baseline, or monitor error (\(error)). This report must not be interpreted as complete or as zero activity.")
        }
        if summary.parseFailures > 0 {
            return Verdict(code: .incompleteMonitorError,
                           statement: "The audit recorded \(summary.parseFailures) packet parsing or decoding failure(s). This report must not be interpreted as complete or as zero activity.")
        }
        if summary.eventsLost > 0 || summary.unattributedEventsDropped > 0 {
            return Verdict(code: .incompleteEventsLost,
                           statement: "The audit could not account for all observed events (eventsLost=\(summary.eventsLost), unattributedEventsDropped=\(summary.unattributedEventsDropped)). This report must not be interpreted as complete or as zero activity.")
        }
        if summary.hasObservedActivity || !existingConnections.isEmpty || summary.preExistingTcpConnections > 0 {
            return Verdict(code: .networkRequests,
                           statement: "Network requests were observed from the audited process scope during the monitoring window: TCP attempts \(summary.outboundTcpAttempts), TCP data sends \(summary.outboundTcpSends), UDP datagrams \(summary.outboundUdpDatagrams), DNS queries \(summary.dnsQueryRequests), pre-existing TCP connections \(summary.preExistingTcpConnections), loopback events \(summary.loopbackEvents), RPC calls \(summary.rpcClientCalls), total observed requests \(summary.totalObservedRequests).")
        }
        return Verdict(code: .noNetworkRequests,
                       statement: "No network requests were observed from the audited process scope during the monitoring window, with no event loss, parse failure, or monitor error reported. This conclusion is limited to the disclosed monitoring scope and limitations.")
    }

    public func finalize(startedAt: Date, stoppedAt: Date, eventsLost: Int = 0,
                         rootExitedBeforeStop: Bool? = nil, monitoringError: String? = nil) -> NetProofReport {
        summary.eventsLost = max(summary.eventsLost, eventsLost)
        summary.recomputeDerived()
        let error = monitoringError ?? self.monitoringError
        let exited = rootExitedBeforeStop ?? self.rootExitedBeforeStop
        if exited { self.rootExitedBeforeStop = true }
        let verdict = AuditEngine.evaluateVerdict(summary: summary, monitoringError: error,
                                                  existingConnections: existingConnections)
        let tool = ToolInfo(engine: engineDescription)
        let monitoring = MonitoringInfo(startedAtUtc: NetProofTime.string(from: startedAt),
                                        stoppedAtUtc: NetProofTime.string(from: stoppedAt),
                                        durationMilliseconds: Int64(max(0, stoppedAt.timeIntervalSince(startedAt) * 1000)),
                                        eventsLost: summary.eventsLost,
                                        rootExitedBeforeStop: exited, error: error)
        return NetProofReport(tool: tool, generatedAtUtc: NetProofTime.string(from: Date()),
                              monitoring: monitoring, target: targetInfo(), summary: summary,
                              existingConnections: existingConnections, events: events,
                              verdict: verdict, limitations: limitations)
    }
}

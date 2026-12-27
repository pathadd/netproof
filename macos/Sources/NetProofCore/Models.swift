import Foundation
import Darwin

public enum NetProofConstants {
    public static let schemaVersion = 4
    public static let reportSchemaVersion = "4.0"
    public static let toolName = "NetProof"
    public static let toolVersion = "0.4.0"
    public static let defaultMaxDetailedEvents = 100_000
    public static let maxForwarderRoots = 8
    public static let processPollIntervalMilliseconds = 80
    public static let socketRefreshIntervalMilliseconds = 120
}

public enum EventKind: String, Codable, CaseIterable, Sendable {
    case tcpConnect = "tcpConnect"
    case tcpDataSent = "tcpDataSent"
    case udpDatagram = "udpDatagram"
    case dnsQuery = "dnsQuery"
    case rpcCall = "rpcCall"
}

public enum VerdictCode: String, Codable, Sendable {
    case noNetworkRequests = "NO_NETWORK_REQUESTS_OBSERVED"
    case networkRequests = "NETWORK_REQUESTS_OBSERVED"
    case incompleteEventsLost = "INCOMPLETE_EVENTS_LOST"
    case incompleteMonitorError = "INCOMPLETE_MONITOR_ERROR"
}

public struct ToolInfo: Codable, Equatable, Sendable {
    public var name: String
    public var version: String
    public var engine: String
    public var reportSchemaVersion: String

    public init(name: String = NetProofConstants.toolName,
                version: String = NetProofConstants.toolVersion,
                engine: String,
                reportSchemaVersion: String = NetProofConstants.reportSchemaVersion) {
        self.name = name
        self.version = version
        self.engine = engine
        self.reportSchemaVersion = reportSchemaVersion
    }
}

public struct MonitoringInfo: Codable, Equatable, Sendable {
    public var startedAtUtc: String
    public var stoppedAtUtc: String
    public var durationMilliseconds: Int64
    public var eventsLost: Int
    public var rootExitedBeforeStop: Bool
    public var error: String?

    enum CodingKeys: String, CodingKey {
        case startedAtUtc, stoppedAtUtc, durationMilliseconds, eventsLost, rootExitedBeforeStop, error
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(startedAtUtc, forKey: .startedAtUtc)
        try c.encode(stoppedAtUtc, forKey: .stoppedAtUtc)
        try c.encode(durationMilliseconds, forKey: .durationMilliseconds)
        try c.encode(eventsLost, forKey: .eventsLost)
        try c.encode(rootExitedBeforeStop, forKey: .rootExitedBeforeStop)
        try c.encode(error, forKey: .error)
    }
}

public struct TargetProcess: Codable, Equatable, Sendable {
    public var processId: Int32
    public var processName: String
    public var executablePath: String?
    public var parentProcessId: Int32?
    public var uid: UInt32?
    public var isRoot: Bool
    public var firstSeenAtUtc: String?

    public init(processId: Int32, processName: String, executablePath: String?,
                parentProcessId: Int32? = nil, uid: UInt32? = nil, isRoot: Bool = false,
                firstSeenAtUtc: String? = nil) {
        self.processId = processId
        self.processName = processName
        self.executablePath = executablePath
        self.parentProcessId = parentProcessId
        self.uid = uid
        self.isRoot = isRoot
        self.firstSeenAtUtc = firstSeenAtUtc
    }
}

public struct IncludedRoot: Codable, Equatable, Sendable {
    public var processId: Int32
    public var processName: String
    public var executablePath: String?
    public var reason: String

    public init(processId: Int32, processName: String, executablePath: String?, reason: String) {
        self.processId = processId
        self.processName = processName
        self.executablePath = executablePath
        self.reason = reason
    }
}

public struct TargetInfo: Codable, Equatable, Sendable {
    public var rootProcessId: Int32
    public var rootProcessName: String
    public var rootExecutablePath: String
    public var rootExecutableSha256: String
    public var processes: [TargetProcess]
    public var includedRoots: [IncludedRoot]

    public init(rootProcessId: Int32, rootProcessName: String, rootExecutablePath: String,
                rootExecutableSha256: String, processes: [TargetProcess], includedRoots: [IncludedRoot]) {
        self.rootProcessId = rootProcessId
        self.rootProcessName = rootProcessName
        self.rootExecutablePath = rootExecutablePath
        self.rootExecutableSha256 = rootExecutableSha256
        self.processes = processes
        self.includedRoots = includedRoots
    }
}

public struct Summary: Codable, Equatable, Sendable {
    public var outboundTcpAttempts: Int = 0
    public var outboundTcpSends: Int = 0
    public var outboundUdpDatagrams: Int = 0
    public var dnsQueryRequests: Int = 0
    public var loopbackEvents: Int = 0
    public var loopbackTcpAttempts: Int = 0
    public var loopbackTcpSends: Int = 0
    public var loopbackUdpDatagrams: Int = 0
    public var preExistingTcpConnections: Int = 0
    public var rpcClientCalls: Int = 0
    public var totalObservedRequests: Int = 0
    public var detailedEventsRecorded: Int = 0
    public var detailedEventsDropped: Int = 0
    public var parseFailures: Int = 0
    public var eventsLost: Int = 0
    public var unattributedEventsDropped: Int = 0

    public init() {}

    public mutating func recomputeDerived() {
        loopbackEvents = loopbackTcpAttempts + loopbackTcpSends + loopbackUdpDatagrams
        totalObservedRequests = outboundTcpAttempts + outboundTcpSends + outboundUdpDatagrams
            + preExistingTcpConnections + rpcClientCalls
    }

    public var hasObservedActivity: Bool {
        outboundTcpAttempts > 0 || outboundTcpSends > 0 || outboundUdpDatagrams > 0
            || dnsQueryRequests > 0 || loopbackEvents > 0 || preExistingTcpConnections > 0
            || rpcClientCalls > 0 || totalObservedRequests > 0
    }
}

public struct ExistingConnection: Codable, Equatable, Sendable {
    public var capturedAtUtc: String
    public var processId: Int32
    public var processName: String
    public var processExecutablePath: String?
    public var localAddress: String
    public var localPort: UInt16
    public var destinationAddress: String
    public var destinationPort: UInt16
    public var ipVersion: Int
    public var isLoopback: Bool
    public var tcpState: String

    public init(capturedAtUtc: String, processId: Int32, processName: String,
                processExecutablePath: String?, localAddress: String, localPort: UInt16,
                destinationAddress: String, destinationPort: UInt16, ipVersion: Int,
                isLoopback: Bool, tcpState: String) {
        self.capturedAtUtc = capturedAtUtc
        self.processId = processId
        self.processName = processName
        self.processExecutablePath = processExecutablePath
        self.localAddress = localAddress
        self.localPort = localPort
        self.destinationAddress = destinationAddress
        self.destinationPort = destinationPort
        self.ipVersion = ipVersion
        self.isLoopback = isLoopback
        self.tcpState = tcpState
    }
}

public struct NetworkEvent: Codable, Equatable, Sendable {
    public var timestampUtc: String
    public var kind: EventKind
    public var processId: Int32
    public var processName: String
    public var destinationAddress: String?
    public var destinationPort: UInt16?
    public var sourcePort: UInt16?
    public var ipVersion: Int?
    public var domainName: String?
    public var dnsQueryType: String?
    public var payloadBytes: Int?
    public var rpcInterfaceUuid: String?
    public var rpcOpNumber: UInt32?
    public var rpcProtocol: String?
    public var rpcEndpoint: String?
    public var rpcNetworkAddress: String?
    public var isLoopback: Bool

    public init(timestampUtc: String, kind: EventKind, processId: Int32, processName: String,
                destinationAddress: String? = nil, destinationPort: UInt16? = nil,
                sourcePort: UInt16? = nil, ipVersion: Int? = nil, domainName: String? = nil,
                dnsQueryType: String? = nil, payloadBytes: Int? = nil,
                rpcInterfaceUuid: String? = nil, rpcOpNumber: UInt32? = nil,
                rpcProtocol: String? = nil, rpcEndpoint: String? = nil,
                rpcNetworkAddress: String? = nil, isLoopback: Bool = false) {
        self.timestampUtc = timestampUtc
        self.kind = kind
        self.processId = processId
        self.processName = processName
        self.destinationAddress = destinationAddress
        self.destinationPort = destinationPort
        self.sourcePort = sourcePort
        self.ipVersion = ipVersion
        self.domainName = domainName
        self.dnsQueryType = dnsQueryType
        self.payloadBytes = payloadBytes
        self.rpcInterfaceUuid = rpcInterfaceUuid
        self.rpcOpNumber = rpcOpNumber
        self.rpcProtocol = rpcProtocol
        self.rpcEndpoint = rpcEndpoint
        self.rpcNetworkAddress = rpcNetworkAddress
        self.isLoopback = isLoopback
    }

    enum CodingKeys: String, CodingKey {
        case timestampUtc, kind, processId, processName, destinationAddress, destinationPort
        case sourcePort, ipVersion, domainName, dnsQueryType, payloadBytes, rpcInterfaceUuid
        case rpcOpNumber, rpcProtocol, rpcEndpoint, rpcNetworkAddress, isLoopback
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(timestampUtc, forKey: .timestampUtc)
        try c.encode(kind, forKey: .kind)
        try c.encode(processId, forKey: .processId)
        try c.encode(processName, forKey: .processName)
        try c.encode(destinationAddress, forKey: .destinationAddress)
        try c.encode(destinationPort, forKey: .destinationPort)
        try c.encode(sourcePort, forKey: .sourcePort)
        try c.encode(ipVersion, forKey: .ipVersion)
        try c.encode(domainName, forKey: .domainName)
        try c.encode(dnsQueryType, forKey: .dnsQueryType)
        try c.encode(payloadBytes, forKey: .payloadBytes)
        try c.encode(rpcInterfaceUuid, forKey: .rpcInterfaceUuid)
        try c.encode(rpcOpNumber, forKey: .rpcOpNumber)
        try c.encode(rpcProtocol, forKey: .rpcProtocol)
        try c.encode(rpcEndpoint, forKey: .rpcEndpoint)
        try c.encode(rpcNetworkAddress, forKey: .rpcNetworkAddress)
        try c.encode(isLoopback, forKey: .isLoopback)
    }
}

public struct Verdict: Codable, Equatable, Sendable {
    public var code: VerdictCode
    public var statement: String

    public init(code: VerdictCode, statement: String) {
        self.code = code
        self.statement = statement
    }
}

public struct NetProofReport: Codable, Equatable, Sendable {
    public var schemaVersion: Int
    public var tool: ToolInfo
    public var generatedAtUtc: String
    public var monitoring: MonitoringInfo
    public var target: TargetInfo
    public var summary: Summary
    public var existingConnections: [ExistingConnection]
    public var events: [NetworkEvent]
    public var verdict: Verdict
    public var limitations: [String]

    public init(schemaVersion: Int = NetProofConstants.schemaVersion,
                tool: ToolInfo, generatedAtUtc: String, monitoring: MonitoringInfo,
                target: TargetInfo, summary: Summary, existingConnections: [ExistingConnection],
                events: [NetworkEvent], verdict: Verdict, limitations: [String]) {
        self.schemaVersion = schemaVersion
        self.tool = tool
        self.generatedAtUtc = generatedAtUtc
        self.monitoring = monitoring
        self.target = target
        self.summary = summary
        self.existingConnections = existingConnections
        self.events = events
        self.verdict = verdict
        self.limitations = limitations
    }
}

public enum NetProofTime {
    private static let lock = NSLock()
    private static let formatter: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        f.timeZone = TimeZone(secondsFromGMT: 0)
        return f
    }()

    public static func string(from date: Date) -> String {
        lock.lock()
        defer { lock.unlock() }
        return formatter.string(from: date)
    }

    public static func date(from string: String) -> Date? {
        lock.lock()
        defer { lock.unlock() }
        return formatter.date(from: string)
    }
}

public enum ReportEncoder {
    public static func encode(_ report: NetProofReport) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(report)
    }

    public static func write(_ report: NetProofReport, to url: URL) throws {
        let data = try encode(report)
        try AtomicFileWriter.write(data, to: url)
    }
}

public enum AtomicFileWriter {
    public static func write(_ data: Data, to url: URL) throws {
        let directory = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let temp = directory.appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString).tmp")
        let fd = Darwin.open(temp.path, O_WRONLY | O_CREAT | O_EXCL, 0o644)
        guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        var succeeded = false
        defer {
            Darwin.close(fd)
            if !succeeded { Darwin.unlink(temp.path) }
        }
        try data.withUnsafeBytes { (buffer: UnsafeRawBufferPointer) in
            guard let base = buffer.baseAddress else { return }
            var remaining = buffer.count
            var offset = 0
            while remaining > 0 {
                let written = Darwin.write(fd, base.advanced(by: offset), remaining)
                if written < 0 {
                    if errno == EINTR { continue }
                    throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
                }
                remaining -= written
                offset += written
            }
        }
        guard Darwin.fsync(fd) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        guard Darwin.rename(temp.path, url.path) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        succeeded = true
    }
}

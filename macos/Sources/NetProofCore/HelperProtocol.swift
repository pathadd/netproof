import Foundation

@objc(NetProofHelperProtocol) public protocol NetProofHelperProtocol {
    func ping(reply: @escaping (String) -> Void)
    func listProcesses(reply: @escaping (Data) -> Void)
    func startMonitor(pid: Int32, maxEvents: Int32, reply: @escaping (String) -> Void)
    func stopMonitor(reply: @escaping (String) -> Void)
    func snapshot(reply: @escaping (Data) -> Void)
}

public struct HelperProcessRow: Codable, Sendable, Identifiable {
    public var processId: Int32
    public var processName: String
    public var executablePath: String?
    public var uid: UInt32

    public var id: Int32 { processId }

    public init(processId: Int32, processName: String, executablePath: String?, uid: UInt32) {
        self.processId = processId
        self.processName = processName
        self.executablePath = executablePath
        self.uid = uid
    }
}

public enum HelperPhase: String, Codable, Sendable {
    case idle
    case running
    case finished
}

public struct HelperState: Codable, Sendable {
    public var phase: HelperPhase
    public var progress: MonitorProgress?
    public var report: NetProofReport?
    public var error: String?
    public var rootPid: Int32?
    public var startedAtUtc: String?

    public init(phase: HelperPhase, progress: MonitorProgress? = nil, report: NetProofReport? = nil,
                error: String? = nil, rootPid: Int32? = nil, startedAtUtc: String? = nil) {
        self.phase = phase
        self.progress = progress
        self.report = report
        self.error = error
        self.rootPid = rootPid
        self.startedAtUtc = startedAtUtc
    }
}

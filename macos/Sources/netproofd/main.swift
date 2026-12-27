import Foundation
import Darwin
import NetProofCore

// Root helper for the optional SwiftUI front end. Only the controlled NetProofHelperProtocol
// is exported over the mach service. The CLI remains the primary interface.
private final class HelperService: NSObject, NetProofHelperProtocol, NSXPCListenerDelegate {
    private let stateLock = NSLock()
    private var monitor: NetworkMonitor?
    private var activePid: Int32?

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        newConnection.exportedInterface = NSXPCInterface(with: NetProofHelperProtocol.self)
        newConnection.exportedObject = self
        newConnection.resume()
        return true
    }

    func ping(reply: @escaping (String) -> Void) {
        reply("NetProof helper \(NetProofConstants.toolVersion)")
    }

    func listProcesses(reply: @escaping (Data) -> Void) {
        let rows = SystemProcessProvider().listProcesses().filter { $0.isApplicationLayer }.map {
            HelperProcessRow(processId: $0.pid, processName: $0.name, executablePath: $0.executablePath, uid: $0.uid)
        }.sorted { lhs, rhs in
            if lhs.processName != rhs.processName { return lhs.processName < rhs.processName }
            return lhs.processId < rhs.processId
        }
        reply((try? JSONEncoder().encode(rows)) ?? Data())
    }

    func startMonitor(pid: Int32, maxEvents: Int32, reply: @escaping (String) -> Void) {
        stateLock.lock()
        defer { stateLock.unlock() }
        if let existing = monitor, !existing.isFinished {
            reply("already running")
            return
        }
        let limit = maxEvents > 0 ? Int(maxEvents) : NetProofConstants.defaultMaxDetailedEvents
        let options = MonitorOptions(rootPid: pid, maxDetailedEvents: min(limit, 1_000_000))
        let newMonitor = NetworkMonitor(options: options)
        monitor = newMonitor
        activePid = pid
        newMonitor.startAsync()
        reply("started")
    }

    func stopMonitor(reply: @escaping (String) -> Void) {
        stateLock.lock()
        let current = monitor
        stateLock.unlock()
        current?.requestStop()
        reply(current == nil ? "idle" : "stopping")
    }

    func snapshot(reply: @escaping (Data) -> Void) {
        stateLock.lock()
        let current = monitor
        let rootPid = activePid
        stateLock.unlock()
        let state: HelperState
        if let current {
            if let report = current.completedReport {
                state = HelperState(phase: .finished, report: report, error: report.monitoring.error,
                                    rootPid: report.target.rootProcessId,
                                    startedAtUtc: report.monitoring.startedAtUtc)
            } else if let progress = current.currentProgress() {
                state = HelperState(phase: .running, progress: progress, error: progress.monitoringError,
                                    rootPid: progress.target.rootProcessId,
                                    startedAtUtc: progress.startedAtUtc)
            } else {
                state = HelperState(phase: .running, rootPid: rootPid)
            }
        } else {
            state = HelperState(phase: .idle)
        }
        reply((try? JSONEncoder().encode(state)) ?? Data())
    }
}

guard geteuid() == 0 else {
    FileHandle.standardError.write(Data("netproofd must run as root (install it as a launchd daemon).\n".utf8))
    exit(1)
}
private let service = HelperService()
let listener = NSXPCListener(machServiceName: "com.netproof.helper")
listener.delegate = service
listener.resume()
RunLoop.current.run()

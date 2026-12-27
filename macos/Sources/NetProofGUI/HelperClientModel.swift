import Foundation
import AppKit
import UniformTypeIdentifiers
import NetProofCore

struct DisplayEventRow: Identifiable {
    let id: String
    let timestamp: String
    let type: String
    let process: String
    let target: String
}

final class HelperClientModel: ObservableObject {
    @Published var processes: [HelperProcessRow] = []
    @Published var processSearch = ""
    @Published var selectedPid: Int32?
    @Published private(set) var phase: HelperPhase = .idle
    @Published private(set) var state: HelperState?
    @Published private(set) var helperAvailable = false
    @Published private(set) var helperMessage = "Connecting to the NetProof root helper..."
    @Published private(set) var savedMessage: String?

    private var connection: NSXPCConnection?
    private var proxy: NetProofHelperProtocol?
    private var timer: Timer?
    private var startedAt: Date?
    private var processRefreshInFlight = false
    private var lastProcessRefresh = Date.distantPast
    private let processRefreshInterval: TimeInterval = 3.0

    deinit {
        timer?.invalidate()
        connection?.invalidate()
    }

    func connect() {
        guard connection == nil else { return }
        let newConnection = NSXPCConnection(machServiceName: "com.netproof.helper", options: .privileged)
        newConnection.remoteObjectInterface = NSXPCInterface(with: NetProofHelperProtocol.self)
        newConnection.interruptionHandler = { [weak self] in
            DispatchQueue.main.async { self?.handleDisconnect("connection interrupted") }
        }
        newConnection.invalidationHandler = { [weak self] in
            DispatchQueue.main.async { self?.handleDisconnect("connection invalidated") }
        }
        newConnection.resume()
        connection = newConnection
        proxy = newConnection.remoteObjectProxyWithErrorHandler { [weak self] error in
            DispatchQueue.main.async { self?.handleDisconnect(error.localizedDescription) }
        } as? NetProofHelperProtocol

        let pollTimer = Timer(timeInterval: 0.25, repeats: true) { [weak self] _ in
            self?.tick()
        }
        RunLoop.main.add(pollTimer, forMode: .common)
        timer = pollTimer
        ping()
    }

    func disconnect() {
        timer?.invalidate()
        timer = nil
        connection?.invalidate()
        connection = nil
        proxy = nil
        helperAvailable = false
        processRefreshInFlight = false
    }

    private func handleDisconnect(_ reason: String) {
        helperAvailable = false
        processRefreshInFlight = false
        helperMessage = "Helper unavailable (\(reason)). Install and start netproofd as a root launch daemon."
        connection?.invalidate()
        connection = nil
        proxy = nil
    }

    private func tick() {
        poll()
        if helperAvailable, Date().timeIntervalSince(lastProcessRefresh) >= processRefreshInterval {
            refreshProcesses()
        }
    }

    private func ping() {
        proxy?.ping { [weak self] reply in
            DispatchQueue.main.async {
                self?.helperAvailable = true
                self?.helperMessage = "Connected: \(reply)"
                self?.refreshProcesses()
                self?.poll()
            }
        }
    }

    func refreshProcesses() {
        guard !processRefreshInFlight, let proxy else { return }
        processRefreshInFlight = true
        lastProcessRefresh = Date()
        proxy.listProcesses { [weak self] data in
            let decoded = try? JSONDecoder().decode([HelperProcessRow].self, from: data)
            DispatchQueue.main.async {
                guard let self else { return }
                self.processRefreshInFlight = false
                guard let decoded else { return }
                self.processes = decoded.sorted { lhs, rhs in
                    if lhs.processName != rhs.processName { return lhs.processName < rhs.processName }
                    return lhs.processId < rhs.processId
                }
                self.helperAvailable = true
                if let selected = self.selectedPid, !decoded.contains(where: { $0.processId == selected }) {
                    self.selectedPid = nil
                }
            }
        }
    }

    private func poll() {
        proxy?.snapshot { [weak self] data in
            guard !data.isEmpty else { return }
            do {
                let decoded = try JSONDecoder().decode(HelperState.self, from: data)
                DispatchQueue.main.async {
                    guard let self else { return }
                    self.state = decoded
                    self.phase = decoded.phase
                    self.helperAvailable = true
                }
            } catch {
                DispatchQueue.main.async {
                    self?.helperMessage = "Invalid helper snapshot: \(error.localizedDescription)"
                }
            }
        }
    }

    func start() {
        guard let pid = selectedPid else { return }
        savedMessage = nil
        proxy?.startMonitor(pid: pid, maxEvents: 5000) { [weak self] reply in
            DispatchQueue.main.async {
                guard let self else { return }
                if reply == "started" {
                    self.phase = .running
                    self.startedAt = Date()
                    self.state = nil
                    self.poll()
                } else if reply == "already running" {
                    self.helperMessage = "A monitor is already running. Stop it before starting another."
                } else {
                    self.helperMessage = "Helper response: \(reply)"
                }
            }
        }
    }

    func stop() {
        proxy?.stopMonitor { [weak self] _ in
            DispatchQueue.main.async { self?.poll() }
        }
    }

    func saveReport() {
        guard let report = state?.report else { return }
        let panel = NSSavePanel()
        panel.title = "Save NetProof Report"
        panel.nameFieldStringValue = "netproof-report.json"
        panel.allowedContentTypes = [.json]
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try ReportEncoder.write(report, to: url)
            savedMessage = "Report saved: \(url.path)"
        } catch {
            savedMessage = "Could not save report: \(error.localizedDescription)"
        }
    }

    var filteredProcesses: [HelperProcessRow] {
        let query = processSearch.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !query.isEmpty else { return processes }
        return processes.filter { process in
            process.processName.lowercased().contains(query)
                || String(process.processId).contains(query)
                || (process.executablePath ?? "").lowercased().contains(query)
        }
    }

    var selectedProcessLabel: String {
        guard let selectedPid, let process = processes.first(where: { $0.processId == selectedPid }) else {
            return "Select an application..."
        }
        return "\(process.processName)  -  pid \(process.processId)"
    }

    var currentSummary: Summary {
        if let report = state?.report { return report.summary }
        if let progress = state?.progress { return progress.summary }
        return Summary()
    }

    var currentExistingConnections: [ExistingConnection] {
        if let report = state?.report { return report.existingConnections }
        return state?.progress?.existingConnections ?? []
    }

    var currentEvents: [NetworkEvent] {
        if let report = state?.report { return report.events }
        return state?.progress?.events ?? []
    }

    var currentTarget: TargetInfo? {
        state?.report?.target ?? state?.progress?.target
    }

    var trackedProcessCount: Int {
        currentTarget?.processes.count ?? 0
    }

    var includedScopeText: String {
        guard let roots = currentTarget?.includedRoots, !roots.isEmpty else { return "none" }
        return roots.map { root in
            "\(root.processName)(\(root.processId)) [\(root.reason)]"
        }.joined(separator: "  |  ")
    }

    var statusText: String {
        if !helperAvailable { return "HELPER UNAVAILABLE" }
        switch phase {
        case .idle:
            return "READY"
        case .running:
            return currentSummary.hasObservedActivity ? "REQUESTS OBSERVED" : "OBSERVING"
        case .finished:
            return state?.report?.verdict.code.rawValue ?? "STOPPED"
        }
    }

    var statusDetail: String {
        if !helperAvailable { return helperMessage }
        if let report = state?.report { return report.verdict.statement }
        if let error = state?.error, !error.isEmpty { return error }
        return helperMessage
    }

    var durationSeconds: TimeInterval {
        if let report = state?.report {
            return TimeInterval(report.monitoring.durationMilliseconds) / 1000.0
        }
        if phase == .running {
            if let startedAt { return max(0, Date().timeIntervalSince(startedAt)) }
            if let text = state?.startedAtUtc ?? state?.progress?.startedAtUtc, let date = NetProofTime.date(from: text) {
                return max(0, Date().timeIntervalSince(date))
            }
        }
        return 0
    }

    func displayRows(limit: Int = 500) -> [DisplayEventRow] {
        var rows: [DisplayEventRow] = []
        let existing = currentExistingConnections
        for (index, connection) in existing.enumerated() {
            let loop = connection.isLoopback ? " loopback" : ""
            rows.append(DisplayEventRow(
                id: "existing-\(index)",
                timestamp: connection.capturedAtUtc,
                type: "Existing TCP",
                process: "\(connection.processName) [\(connection.processId)]",
                target: "\(connection.destinationAddress):\(connection.destinationPort) [\(connection.tcpState)\(loop)]"))
        }
        let events = currentEvents
        for (index, event) in events.enumerated() {
            rows.append(DisplayEventRow(
                id: "event-\(index)",
                timestamp: event.timestampUtc,
                type: HelperClientModel.typeLabel(event.kind),
                process: "\(event.processName) [\(event.processId)]",
                target: HelperClientModel.targetLabel(event)))
        }
        if rows.count > limit {
            rows = Array(rows.suffix(limit))
        }
        return rows
    }

    private static func typeLabel(_ kind: EventKind) -> String {
        switch kind {
        case .tcpConnect: return "TCP connect"
        case .tcpDataSent: return "TCP data send"
        case .udpDatagram: return "UDP send"
        case .dnsQuery: return "DNS query"
        case .rpcCall: return "RPC call"
        }
    }

    private static func targetLabel(_ event: NetworkEvent) -> String {
        var parts: [String] = []
        if let domain = event.domainName {
            parts.append("\(domain) (\(event.dnsQueryType ?? "?"))")
        } else if let address = event.destinationAddress, let port = event.destinationPort {
            parts.append("\(address):\(port)")
        } else if let endpoint = event.rpcEndpoint {
            parts.append(endpoint)
        } else if let network = event.rpcNetworkAddress {
            parts.append(network)
        } else {
            parts.append("-")
        }
        if let bytes = event.payloadBytes,
           event.kind == .tcpDataSent || event.kind == .udpDatagram || event.kind == .dnsQuery {
            parts.append("\(bytes) B")
        }
        if event.isLoopback { parts.append("loopback") }
        if let sourcePort = event.sourcePort { parts.append("from :\(sourcePort)") }
        return parts.joined(separator: "  ")
    }
}

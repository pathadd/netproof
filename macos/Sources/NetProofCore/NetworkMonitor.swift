import Foundation
import Darwin
import CryptoKit
import CNetProof

public struct MonitorOptions: Sendable {
    public var rootPid: Int32
    public var durationSeconds: TimeInterval?
    public var maxDetailedEvents: Int
    public var processPollMilliseconds: Int
    public var socketRefreshMilliseconds: Int
    public var captureFilter: String

    public init(rootPid: Int32, durationSeconds: TimeInterval? = nil,
                maxDetailedEvents: Int = NetProofConstants.defaultMaxDetailedEvents,
                processPollMilliseconds: Int = NetProofConstants.processPollIntervalMilliseconds,
                socketRefreshMilliseconds: Int = NetProofConstants.socketRefreshIntervalMilliseconds,
                captureFilter: String = "tcp or udp") {
        self.rootPid = rootPid
        self.durationSeconds = durationSeconds
        self.maxDetailedEvents = maxDetailedEvents
        self.processPollMilliseconds = processPollMilliseconds
        self.socketRefreshMilliseconds = socketRefreshMilliseconds
        self.captureFilter = captureFilter
    }
}

struct SocketEntry: Sendable {
    let socket: SocketRecord
    let process: ProcessRecord
}

struct SocketSnapshot: Sendable {
    var entriesByPort: [UInt16: [SocketEntry]] = [:]
    var listenersByPort: [UInt16: [SocketEntry]] = [:]
    var processByPid: [Int32: ProcessRecord] = [:]

    func owner(for packet: ParsedNetworkPacket) -> ProcessRecord? {
        guard let candidates = entriesByPort[packet.sourcePort] else { return nil }
        for entry in candidates where entry.socket.matchesOutbound(packet) {
            return entry.process
        }
        return nil
    }

    func listener(for port: UInt16) -> ProcessRecord? {
        let candidates = listenersByPort[port] ?? []
        for entry in candidates {
            let socket = entry.socket
            if !socket.isTCP || !socket.isListener { continue }
            if NetProofAddress.isLoopback(socket.localAddress) || NetProofAddress.isWildcard(socket.localAddress) {
                return entry.process
            }
        }
        return candidates.first?.process
    }
}

private struct CapturedEnvelope {
    let datalink: Int32
    let packet: CapturedPacket
}

private final class PacketQueue: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [CapturedEnvelope] = []

    func append(_ item: CapturedEnvelope) {
        lock.lock()
        items.append(item)
        lock.unlock()
    }

    func drain() -> [CapturedEnvelope] {
        lock.lock()
        let copy = items
        items.removeAll(keepingCapacity: true)
        lock.unlock()
        return copy
    }
}

private final class ErrorBox: @unchecked Sendable {
    private let lock = NSLock()
    private var messages: [String] = []

    func append(_ message: String) {
        lock.lock()
        if messages.count < 16 && !messages.contains(message) { messages.append(message) }
        lock.unlock()
    }

    func snapshot() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return messages
    }
}

private final class TrackedProcessBox: @unchecked Sendable {
    private let lock = NSLock()
    private var processes: [Int32: ProcessRecord] = [:]

    func update(_ tracked: [Int32: ProcessRecord]) {
        lock.lock()
        processes = tracked
        lock.unlock()
    }

    func snapshot() -> [Int32: ProcessRecord] {
        lock.lock()
        defer { lock.unlock() }
        return processes
    }
}

public final class NetworkMonitor: @unchecked Sendable {
    private let options: MonitorOptions
    private let provider: ProcessDataProviding
    private let backend: any ObservationBackendDescriptor
    private let stateLock = NSLock()
    private let stopLock = NSLock()
    private var stopRequestedFlag = false
    private var engine: AuditEngine?
    private var startedAt: Date?
    private var startedAtUtc: String = ""
    private var latestProgress: MonitorProgress?
    private var finalReport: NetProofReport?
    private var running = false
    private var finished = false
    public var onEvent: ((NetworkEvent) -> Void)?

    public init(options: MonitorOptions, provider: ProcessDataProviding = SystemProcessProvider(),
                backend: any ObservationBackendDescriptor = OpenBuildableBPFBackend()) {
        self.options = options
        self.provider = provider
        self.backend = backend
    }

    public func requestStop() {
        stopLock.lock()
        stopRequestedFlag = true
        stopLock.unlock()
    }

    private var isStopRequested: Bool {
        stopLock.lock()
        defer { stopLock.unlock() }
        return stopRequestedFlag
    }

    public func currentProgress() -> MonitorProgress? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return latestProgress
    }

    public var completedReport: NetProofReport? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return finalReport
    }

    public var isFinished: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return finished
    }

    private func publish(_ engine: AuditEngine, stopRequested: Bool, reportReady: Bool) {
        let progress = engine.progress(startedAtUtc: startedAtUtc, stopRequested: stopRequested, reportReady: reportReady)
        stateLock.lock()
        latestProgress = progress
        stateLock.unlock()
    }

    public func startAsync() {
        stateLock.lock()
        if running || finished {
            stateLock.unlock()
            return
        }
        running = true
        stateLock.unlock()
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            _ = self?.run(duration: self?.options.durationSeconds)
        }
    }

    public func run(duration: TimeInterval? = nil) -> NetProofReport {
        let start = Date()
        let startUTC = NetProofTime.string(from: start)
        stateLock.lock()
        startedAt = start
        startedAtUtc = startUTC
        running = true
        finished = false
        stateLock.unlock()

        if case .unavailable(let reason) = backend.availability {
            let placeholder = ProcessRecord(pid: options.rootPid, ppid: 0, uid: 0,
                                            name: "pid-\(options.rootPid)", executablePath: nil,
                                            startTimeSec: 0, startTimeUsec: 0)
            let unavailableEngine = AuditEngine(root: placeholder, rootExecutableSha256: "",
                                                maxDetailedEvents: options.maxDetailedEvents,
                                                engineDescription: backend.engineDescription)
            unavailableEngine.monitoringError = reason
            let report = unavailableEngine.finalize(startedAt: start, stoppedAt: Date(), eventsLost: 0,
                                                    rootExitedBeforeStop: false, monitoringError: reason)
            finish(report: report, engine: unavailableEngine)
            return report
        }
        let initialProcesses = provider.listProcesses()
        guard let root = initialProcesses.first(where: { $0.pid == options.rootPid }) else {
            let missingRoot = ProcessRecord(pid: options.rootPid, ppid: 0, uid: 0,
                                            name: "pid-\(options.rootPid)", executablePath: nil,
                                            startTimeSec: 0, startTimeUsec: 0)
            let error = "Target process \(options.rootPid) was not found when monitoring started."
            let missingEngine = AuditEngine(root: missingRoot, rootExecutableSha256: "",
                                            maxDetailedEvents: options.maxDetailedEvents)
            missingEngine.monitoringError = error
            let report = missingEngine.finalize(startedAt: start, stoppedAt: Date(), eventsLost: 0,
                                                rootExitedBeforeStop: false, monitoringError: error)
            finish(report: report, engine: missingEngine)
            return report
        }

        let rootHash = NetworkMonitor.sha256File(root.executablePath)
        let engine = AuditEngine(root: root, rootExecutableSha256: rootHash ?? "",
                                 maxDetailedEvents: options.maxDetailedEvents,
                                 engineDescription: backend.engineDescription)
        #if DEBUG
        // Test-only fault injection used by scripts/run_integration.py. These hooks can
        // only make a report more conservative (incomplete), never hide observed activity.
        let injectedFault = ProcessInfo.processInfo.environment["NETPROOF_TEST_FAULT"]
        if injectedFault == "baseline" {
            engine.monitoringError = "Injected baseline capture failure (debug test hook)."
        }
        #endif
        if rootHash == nil {
            engine.addLimitation("The root executable could not be read for SHA-256 hashing.")
        }
        engine.registerProcess(root, isRoot: true)
        self.stateLock.lock()
        self.engine = engine
        self.stateLock.unlock()
        publish(engine, stopRequested: false, reportReady: false)

        let tracker = ProcessTracker(root: root)
        var allProcesses = initialProcesses
        let refreshResult = tracker.refresh(all: initialProcesses)
        for added in refreshResult.added { engine.registerProcess(added, isRoot: added.pid == root.pid) }
        for helper in refreshResult.helperRoots {
            engine.addIncludedRoot(helper, reason: refreshResult.helperReason ?? "sameBundle")
        }
        if refreshResult.rootExited { engine.rootExitedBeforeStop = true }

        let trackedBox = TrackedProcessBox()
        trackedBox.update(tracker.tracked)
        let socketHistory = SocketHistory()
        let listenerCache = ListenerCache(provider: provider)
        listenerCache.rebuild()
        var socketSnapshot = SocketSnapshot()
        func refreshTrackedSnapshot() {
            var byPort: [UInt16: [SocketEntry]] = [:]
            let tracked = tracker.tracked
            for (pid, process) in tracked {
                for socket in provider.listSockets(pid: pid) {
                    guard socket.family == Int32(AF_INET) || socket.family == Int32(AF_INET6),
                          socket.isTCP || socket.isUDP else { continue }
                    byPort[socket.localPort, default: []].append(SocketEntry(socket: socket, process: process))
                }
            }
            socketSnapshot = SocketSnapshot(entriesByPort: byPort,
                                            listenersByPort: listenerCache.snapshot(),
                                            processByPid: tracked)
        }
        let webKitPathFragment = WebKitNetworkingMatcher.bundleIdentifier(forExecutablePath: root.executablePath)
            .map(WebKitNetworkingMatcher.webKitDataPathFragment)
        func followWebKitNetworking(processes: [ProcessRecord]) {
            guard let fragment = webKitPathFragment else { return }
            for process in processes {
                guard process.uid == root.uid,
                      WebKitNetworkingMatcher.isWebKitNetworkingProcess(process),
                      !tracker.isTracked(pid: process.pid, token: process.startToken) else { continue }
                guard provider.findOpenPath(pid: process.pid, containing: fragment) != nil else { continue }
                if tracker.addAuxiliaryRoot(process, reason: "webkitNetworking") {
                    engine.addIncludedRoot(process, reason: "webkitNetworking")
                    let updated = tracker.refresh(all: processes)
                    for added in updated.added { engine.registerProcess(added) }
                    trackedBox.update(tracker.tracked)
                    refreshTrackedSnapshot()
                }
            }
        }
        followWebKitNetworking(processes: initialProcesses)
        refreshTrackedSnapshot()

        // Baseline is captured for the initial target tree, bundle/product helpers, and mapped WebKit service only.
        let baselinePids = Set(tracker.tracked.keys)
        var baselineLoopbackPorts: Set<UInt16> = []
        for entries in socketSnapshot.entriesByPort.values {
            for entry in entries where baselinePids.contains(entry.process.pid) {
                let socket = entry.socket
                guard socket.isTCP, !socket.isListener, socket.tcpState != 0, socket.tcpState != 1, socket.remotePort != 0 else { continue }
                if let process = tracker.currentRecord(for: socket.pid) {
                    engine.addExistingConnection(socket: socket, process: process, now: start)
                    if NetProofAddress.isLoopback(socket.remoteAddress) { baselineLoopbackPorts.insert(socket.remotePort) }
                }
            }
        }

        func followForwarder(port: UInt16) {
            var listener = listenerCache.listener(for: port)
            if listener == nil {
                listenerCache.rebuildIfStale(maxAge: 0.25)
                listener = listenerCache.listener(for: port)
            }
            guard let listener else { return }
            if tracker.isTracked(pid: listener.pid, token: listener.startToken) { return }
            if tracker.hasReachedForwarderLimit() {
                engine.addLimitation("Loopback forwarder limit of \(NetProofConstants.maxForwarderRoots) was reached; listener \(listener.name) (pid \(listener.pid)) on port \(port) was not included in the audit scope.")
                return
            }
            if tracker.addForwarderRoot(listener) {
                engine.addIncludedRoot(listener, reason: "loopbackForwarder")
                let updated = tracker.refresh(all: allProcesses)
                for added in updated.added { engine.registerProcess(added) }
                trackedBox.update(tracker.tracked)
                refreshTrackedSnapshot()
            }
        }

        for port in baselineLoopbackPorts { followForwarder(port: port) }

        let interfaceNames = provider.interfaceNames()
        let selected = CaptureInterfaceSelector.select(from: interfaceNames)
        var captures: [CaptureDevice] = []
        var captureErrors: [String] = []
        for name in selected {
            do {
                let device = try CaptureDevice(device: name)
                try device.installFilter(options.captureFilter)
                try device.setNonBlocking()
                captures.append(device)
            } catch {
                captureErrors.append("\(name): \(error.localizedDescription)")
            }
        }
        if selected.isEmpty { captureErrors.append("no capture interfaces were enumerated") }
        if !captureErrors.isEmpty {
            let message = "Capture setup error(s): " + captureErrors.joined(separator: "; ")
            engine.monitoringError = message
        }

        let queue = PacketQueue()
        let errorBox = ErrorBox()
        let group = DispatchGroup()
        let samplerGroup = DispatchGroup()
        var captureThreads: [Thread] = []
        if !captures.isEmpty && captureErrors.isEmpty {
            for device in captures {
                group.enter()
                let thread = Thread { [weak self] in
                    defer { group.leave() }
                    while self?.isStopRequested == false {
                        do {
                            if let packet = try device.nextPacket() {
                                queue.append(CapturedEnvelope(datalink: device.datalink, packet: packet))
                            } else {
                                usleep(1500)
                            }
                        } catch {
                            errorBox.append("\(device.device): \(error.localizedDescription)")
                            self?.requestStop()
                            break
                        }
                    }
                }
                captureThreads.append(thread)
                thread.start()
            }
            // High-frequency socket sampler for tracked PIDs. It bridges the race where a short loopback flow
            // is already closed when a captured packet is attributed.
            samplerGroup.enter()
            let sampler = Thread { [weak self] in
                defer { samplerGroup.leave() }
                while self?.isStopRequested == false {
                    let tracked = trackedBox.snapshot()
                    let now = Date()
                    for (pid, process) in tracked {
                        for socket in self?.provider.listSockets(pid: pid) ?? [] {
                            socketHistory.record(socket, process: process, at: now)
                        }
                    }
                    usleep(4000)
                }
            }
            sampler.start()
            samplerGroup.enter()
            let listenerThread = Thread { [weak self] in
                defer { samplerGroup.leave() }
                while self?.isStopRequested == false {
                    for _ in 0..<250 {
                        if self?.isStopRequested != false { break }
                        usleep(4000)
                    }
                    if self?.isStopRequested == false { listenerCache.rebuild() }
                }
            }
            listenerThread.start()
        }

        func registerNewProcesses(_ result: ProcessRefreshResult) {
            for added in result.added { engine.registerProcess(added, isRoot: added.pid == root.pid) }
            for helper in result.helperRoots {
                engine.addIncludedRoot(helper, reason: result.helperReason ?? "sameBundle")
            }
            if result.rootExited { engine.rootExitedBeforeStop = true }
            trackedBox.update(tracker.tracked)
        }

        func processCapturedPackets() {
            let batch = queue.drain()
            if batch.isEmpty { return }
            for envelope in batch {
                switch PacketParser.parse(envelope.packet, datalink: envelope.datalink) {
                case .ignored:
                    continue
                case .malformed:
                    engine.recordParseFailure()
                case .packet(let packet):
                    var owner = socketSnapshot.owner(for: packet) ?? socketHistory.owner(for: packet)
                    if owner == nil {
                        refreshTrackedSnapshot()
                        owner = socketSnapshot.owner(for: packet) ?? socketHistory.owner(for: packet)
                    }
                    guard let owner else { continue }
                    guard tracker.isTracked(pid: owner.pid, token: owner.startToken),
                          let process = tracker.currentRecord(for: owner.pid) else { continue }
                    if packet.transport == .tcp && packet.isLoopback {
                        followForwarder(port: packet.destinationPort)
                    }
                    if let event = engine.recordPacket(packet, process: process) {
                        onEvent?(event)
                    }
                }
            }
        }

        var lastProcessRefresh = Date()
        var lastTrackedRefresh = Date()
        var lastWebKitScan = Date()
        let pollIntervalMs = max(10, options.processPollMilliseconds)
        while !isStopRequested && !captures.isEmpty && captureErrors.isEmpty {
            if let duration, Date().timeIntervalSince(start) >= duration { break }
            let now = Date()
            if now.timeIntervalSince(lastProcessRefresh) * 1000 >= Double(pollIntervalMs) {
                allProcesses = provider.listProcesses()
                let result = tracker.refresh(all: allProcesses)
                registerNewProcesses(result)
                lastProcessRefresh = now
            }
            if now.timeIntervalSince(lastWebKitScan) * 1000 >= 400 {
                followWebKitNetworking(processes: allProcesses)
                lastWebKitScan = now
            }
            if now.timeIntervalSince(lastTrackedRefresh) * 1000 >= Double(min(options.socketRefreshMilliseconds, 40)) {
                refreshTrackedSnapshot()
                lastTrackedRefresh = now
            }
            processCapturedPackets()
            if let error = errorBox.snapshot().first {
                engine.monitoringError = error
                break
            }
            publish(engine, stopRequested: false, reportReady: false)
            usleep(4000)
        }

        requestStop()
        _ = group.wait(timeout: .now() + .seconds(3))
        _ = samplerGroup.wait(timeout: .now() + .seconds(3))
        // Drain packets captured before the readers stopped.
        refreshTrackedSnapshot()
        processCapturedPackets()
        var totalDropped: UInt64 = 0
        for device in captures {
            let stats = device.stats()
            totalDropped &+= stats.dropped
            device.close()
        }
        let errors = captureErrors + errorBox.snapshot()
        let finalError = errors.isEmpty ? engine.monitoringError : (errors.joined(separator: "; "))
        var eventsLost = Int(min(totalDropped, UInt64(Int.max)))
        #if DEBUG
        if ProcessInfo.processInfo.environment["NETPROOF_TEST_FAULT"] == "drop" {
            eventsLost += 3
        }
        #endif
        let stoppedAt = Date()
        let report = engine.finalize(startedAt: start, stoppedAt: stoppedAt,
                                     eventsLost: eventsLost,
                                     rootExitedBeforeStop: tracker.rootExited,
                                     monitoringError: finalError)
        _ = captureThreads
        finish(report: report, engine: engine)
        return report
    }

    private func finish(report: NetProofReport, engine: AuditEngine) {
        stateLock.lock()
        finalReport = report
        latestProgress = MonitorProgress(summary: report.summary, target: report.target,
                                         existingConnections: report.existingConnections,
                                         events: report.events, rootExitedBeforeStop: report.monitoring.rootExitedBeforeStop,
                                         monitoringError: report.monitoring.error,
                                         startedAtUtc: report.monitoring.startedAtUtc,
                                         stopRequested: true, reportReady: true)
        running = false
        finished = true
        stateLock.unlock()
    }

    public static func sha256File(_ path: String?) -> String? {
        guard let path, let handle = FileHandle(forReadingAtPath: path) else { return nil }
        defer { try? handle.close() }
        var hasher = SHA256()
        while true {
            let data: Data?
            do { data = try handle.read(upToCount: 1 << 20) } catch { return nil }
            guard let data, !data.isEmpty else { break }
            hasher.update(data: data)
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
}

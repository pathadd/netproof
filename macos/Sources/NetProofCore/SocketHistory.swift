import Foundation
import Darwin

extension SocketRecord {
    func matchesOutbound(_ packet: ParsedNetworkPacket) -> Bool {
        guard family == Int32(AF_INET) || family == Int32(AF_INET6) else { return false }
        if packet.transport == .tcp {
            guard isTCP, !isListener, tcpState != 0 else { return false }
        } else {
            guard isUDP else { return false }
        }
        if ipVersion != 0, ipVersion != packet.ipVersion { return false }
        if !NetProofAddress.isWildcard(localAddress), localAddress != packet.sourceAddress { return false }
        if remotePort != 0 {
            if remotePort != packet.destinationPort { return false }
            if !NetProofAddress.isWildcard(remoteAddress), remoteAddress != packet.destinationAddress { return false }
        }
        return true
    }
}

struct SocketHistoryEntry {
    var socket: SocketRecord
    var process: ProcessRecord
    var firstSeen: Date
    var lastSeen: Date
}

/// Short-lived socket memory filled by a high-frequency sampler. It covers the race
/// where a loopback connection has already closed before a packet is attributed.
final class SocketHistory: @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [UInt16: [SocketHistoryEntry]] = [:]
    private let retention: TimeInterval

    init(retention: TimeInterval = 3.0) {
        self.retention = retention
    }

    func record(_ socket: SocketRecord, process: ProcessRecord, at date: Date) {
        guard socket.family == Int32(AF_INET) || socket.family == Int32(AF_INET6),
              socket.isTCP || socket.isUDP else { return }
        if socket.isTCP && (socket.isListener || socket.tcpState == 0) { return }
        lock.lock()
        defer { lock.unlock() }
        var list = entries[socket.localPort] ?? []
        list.removeAll { $0.lastSeen < date.addingTimeInterval(-retention) }
        let sameFlow = { (entry: SocketHistoryEntry) -> Bool in
            entry.process.pid == process.pid && entry.process.startToken == process.startToken
                && entry.socket.protocolNumber == socket.protocolNumber
                && entry.socket.localAddress == socket.localAddress
                && entry.socket.remoteAddress == socket.remoteAddress
                && entry.socket.remotePort == socket.remotePort
        }
        if let index = list.firstIndex(where: sameFlow) {
            list[index].socket = socket
            list[index].lastSeen = date
        } else {
            list.append(SocketHistoryEntry(socket: socket, process: process, firstSeen: date, lastSeen: date))
        }
        entries[socket.localPort] = list
    }

    func owner(for packet: ParsedNetworkPacket) -> ProcessRecord? {
        lock.lock()
        let candidates = entries[packet.sourcePort] ?? []
        lock.unlock()
        guard !candidates.isEmpty else { return nil }
        let timestamp = packet.timestamp
        var best: (process: ProcessRecord, distance: TimeInterval)?
        for entry in candidates where entry.socket.matchesOutbound(packet) {
            guard timestamp >= entry.firstSeen.addingTimeInterval(-0.25),
                  timestamp <= entry.lastSeen.addingTimeInterval(0.75) else { continue }
            let distance = abs(entry.lastSeen.timeIntervalSince(timestamp))
            if let current = best, current.distance <= distance { continue }
            best = (entry.process, distance)
        }
        return best?.process
    }
}

/// Background-discovered TCP listening sockets used to follow loopback forwarders.
final class ListenerCache: @unchecked Sendable {
    private let provider: ProcessDataProviding
    private let lock = NSLock()
    private let refreshLock = NSLock()
    private var listeners: [UInt16: [SocketEntry]] = [:]
    private var lastRebuild = Date.distantPast

    init(provider: ProcessDataProviding) {
        self.provider = provider
    }

    func rebuild() {
        refreshLock.lock()
        defer { refreshLock.unlock() }
        var next: [UInt16: [SocketEntry]] = [:]
        let processes = provider.listProcesses()
        for process in processes {
            for socket in provider.listSockets(pid: process.pid) {
                guard socket.isTCP, socket.isListener,
                      socket.family == Int32(AF_INET) || socket.family == Int32(AF_INET6) else { continue }
                next[socket.localPort, default: []].append(SocketEntry(socket: socket, process: process))
            }
        }
        lock.lock()
        listeners = next
        lastRebuild = Date()
        lock.unlock()
    }

    func rebuildIfStale(maxAge: TimeInterval) {
        lock.lock()
        let stale = Date().timeIntervalSince(lastRebuild) >= maxAge
        lock.unlock()
        if stale { rebuild() }
    }

    func snapshot() -> [UInt16: [SocketEntry]] {
        lock.lock()
        defer { lock.unlock() }
        return listeners
    }

    func listener(for port: UInt16) -> ProcessRecord? {
        lock.lock()
        let candidates = listeners[port] ?? []
        lock.unlock()
        for entry in candidates {
            if NetProofAddress.isLoopback(entry.socket.localAddress)
                || NetProofAddress.isWildcard(entry.socket.localAddress) {
                return entry.process
            }
        }
        return candidates.first?.process
    }
}

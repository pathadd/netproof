import Foundation
import Darwin
import CNetProof

public struct ProcessRecord: Equatable, Sendable {
    public var pid: Int32
    public var ppid: Int32
    public var uid: UInt32
    public var name: String
    public var executablePath: String?
    public var startTimeSec: UInt64
    public var startTimeUsec: UInt64

    public var startToken: String { "\(startTimeSec).\(startTimeUsec)" }

    /// Short app-picker rule: main executable of an app installed in /Applications or a user
    /// folder. System processes and nested helper apps are naturally excluded.
    public var isApplicationLayer: Bool {
        guard let path = executablePath,
              path.hasPrefix("/Applications/") || path.hasPrefix("/Users/") else { return false }
        guard let appRange = path.range(of: ".app/") else { return false }
        let suffixParts = path[appRange.upperBound...].split(separator: "/", omittingEmptySubsequences: false)
        return suffixParts.count == 3 && suffixParts[0] == "Contents" && suffixParts[1] == "MacOS"
    }

    public init(pid: Int32, ppid: Int32, uid: UInt32, name: String, executablePath: String?,
                startTimeSec: UInt64, startTimeUsec: UInt64) {
        self.pid = pid
        self.ppid = ppid
        self.uid = uid
        self.name = name
        self.executablePath = executablePath
        self.startTimeSec = startTimeSec
        self.startTimeUsec = startTimeUsec
    }
}

public struct SocketRecord: Equatable, Sendable {
    public var pid: Int32
    public var family: Int32
    public var type: Int32
    public var protocolNumber: Int32
    public var tcpState: Int32
    public var ipVersion: Int
    public var localAddress: String
    public var remoteAddress: String
    public var localPort: UInt16
    public var remotePort: UInt16
    public var isListener: Bool

    public var isTCP: Bool { protocolNumber == Int32(IPPROTO_TCP) }
    public var isUDP: Bool { protocolNumber == Int32(IPPROTO_UDP) }

    public init(pid: Int32, family: Int32, type: Int32, protocolNumber: Int32, tcpState: Int32,
                ipVersion: Int, localAddress: String, remoteAddress: String,
                localPort: UInt16, remotePort: UInt16, isListener: Bool) {
        self.pid = pid
        self.family = family
        self.type = type
        self.protocolNumber = protocolNumber
        self.tcpState = tcpState
        self.ipVersion = ipVersion
        self.localAddress = localAddress
        self.remoteAddress = remoteAddress
        self.localPort = localPort
        self.remotePort = remotePort
        self.isListener = isListener
    }

    public var tcpStateName: String {
        switch tcpState {
        case 0: return "CLOSED"
        case 1: return "LISTEN"
        case 2: return "SYN_SENT"
        case 3: return "SYN_RECEIVED"
        case 4: return "ESTABLISHED"
        case 5: return "CLOSE_WAIT"
        case 6: return "FIN_WAIT_1"
        case 7: return "CLOSING"
        case 8: return "LAST_ACK"
        case 9: return "FIN_WAIT_2"
        case 10: return "TIME_WAIT"
        default: return "UNKNOWN_\(tcpState)"
        }
    }
}

public protocol ProcessDataProviding: AnyObject {
    func listProcesses() -> [ProcessRecord]
    func listSockets(pid: Int32) -> [SocketRecord]
    func interfaceNames() -> [String]
    func findOpenPath(pid: Int32, containing substring: String) -> String?
}

public extension ProcessDataProviding {
    func findOpenPath(pid: Int32, containing substring: String) -> String? { nil }
}

public enum NetProofAddress {
    public static func isLoopback(_ address: String) -> Bool {
        let value = address.lowercased()
        if value == "::1" || value == "0:0:0:0:0:0:0:1" { return true }
        if value.hasPrefix("127.") { return true }
        if value.hasPrefix("::ffff:127.") { return true }
        return false
    }

    public static func isWildcard(_ address: String) -> Bool {
        address.isEmpty || address == "0.0.0.0" || address == "::" || address == "0:0:0:0:0:0:0:0"
    }
}

public final class SystemProcessProvider: ProcessDataProviding {
    public init() {}

    public func listProcesses() -> [ProcessRecord] {
        let capacity = 8192
        var pids = [pid_t](repeating: 0, count: capacity)
        let count = pids.withUnsafeMutableBufferPointer { buffer -> Int in
            Int(np_list_pids(buffer.baseAddress, Int32(capacity)))
        }
        guard count > 0 else { return [] }
        var records: [ProcessRecord] = []
        records.reserveCapacity(count)
        for index in 0..<min(count, capacity) {
            let pid = pids[index]
            if pid <= 0 { continue }
            var ppid: UInt32 = 0
            var uid: UInt32 = 0
            var startSec: UInt64 = 0
            var startUsec: UInt64 = 0
            var nameBuffer = [CChar](repeating: 0, count: 256)
            let infoResult = nameBuffer.withUnsafeMutableBufferPointer { buffer -> Int32 in
                np_get_process_info(pid, &ppid, &uid, buffer.baseAddress, buffer.count,
                                    &startSec, &startUsec)
            }
            if infoResult != 0 { continue }
            var pathBuffer = [CChar](repeating: 0, count: Int(4096))
            let pathResult = pathBuffer.withUnsafeMutableBufferPointer { buffer -> Int32 in
                np_get_process_path(pid, buffer.baseAddress, buffer.count)
            }
            let path: String? = pathResult == 0 ? String(cString: pathBuffer) : nil
            let name = String(cString: nameBuffer)
            records.append(ProcessRecord(pid: pid, ppid: Int32(ppid), uid: uid,
                                         name: name.isEmpty ? (path.map { URL(fileURLWithPath: $0).lastPathComponent } ?? "pid-\(pid)") : name,
                                         executablePath: path, startTimeSec: startSec, startTimeUsec: startUsec))
        }
        return records
    }

    public func listSockets(pid: Int32) -> [SocketRecord] {
        var pointer: UnsafeMutablePointer<np_socket_info>?
        var count: Int32 = 0
        let result = np_copy_sockets(pid, &pointer, &count)
        guard result >= 0, let pointer else { return [] }
        defer { np_free(pointer) }
        var records: [SocketRecord] = []
        records.reserveCapacity(Int(count))
        for index in 0..<Int(count) {
            let row = pointer[index]
            let localAddress = withUnsafeBytes(of: row.local_address) { raw -> String in
                let bytes = raw.bindMemory(to: CChar.self)
                return bytes.baseAddress.map { String(cString: $0) } ?? ""
            }
            let remoteAddress = withUnsafeBytes(of: row.remote_address) { raw -> String in
                let bytes = raw.bindMemory(to: CChar.self)
                return bytes.baseAddress.map { String(cString: $0) } ?? ""
            }
            records.append(SocketRecord(pid: pid, family: row.family, type: row.type,
                                        protocolNumber: row.protocol, tcpState: row.tcp_state,
                                        ipVersion: Int(row.ip_version), localAddress: localAddress,
                                        remoteAddress: remoteAddress, localPort: row.local_port,
                                        remotePort: row.remote_port, isListener: row.is_listener != 0))
        }
        return records
    }

    public func interfaceNames() -> [String] {
        guard let pointer = np_copy_interface_names() else { return [] }
        defer { np_free(pointer) }
        let text = String(cString: pointer)
        return text.split(separator: "\n").map(String.init)
    }

    public func findOpenPath(pid: Int32, containing substring: String) -> String? {
        var buffer = [CChar](repeating: 0, count: 4096)
        let found = buffer.withUnsafeMutableBufferPointer { pathBuffer -> Int32 in
            substring.withCString { needle in
                np_process_open_path_contains(pid, needle, pathBuffer.baseAddress, pathBuffer.count)
            }
        }
        guard found == 1 else { return nil }
        return String(cString: buffer)
    }
}

import Foundation
import CNetProof

public enum CaptureError: Error, LocalizedError {
    case openFailed(String)
    case filterFailed(String)
    case nonBlockFailed(String)
    case readFailed(String)

    public var errorDescription: String? {
        switch self {
        case .openFailed(let message): return "Could not open capture device: \(message)"
        case .filterFailed(let message): return "Could not install BPF filter: \(message)"
        case .nonBlockFailed(let message): return "Could not set non-blocking capture: \(message)"
        case .readFailed(let message): return "Capture read failed: \(message)"
        }
    }
}

public final class CaptureDevice {
    private var handle: OpaquePointer?
    public let device: String
    public let datalink: Int32

    public init(device: String, timeoutMilliseconds: Int32 = 50) throws {
        self.device = device
        var errbuf = [CChar](repeating: 0, count: Int(256) + 1)
        var link: Int32 = -1
        let opened = errbuf.withUnsafeMutableBufferPointer { buffer -> OpaquePointer? in
            np_capture_open(device, timeoutMilliseconds, &link, buffer.baseAddress, buffer.count)
        }
        guard let opened else {
            throw CaptureError.openFailed(errbuf.withUnsafeBufferPointer { String(cString: $0.baseAddress!) })
        }
        self.handle = opened
        self.datalink = link
    }

    deinit { close() }

    public func installFilter(_ expression: String) throws {
        guard let handle else { throw CaptureError.filterFailed("capture is closed") }
        var errbuf = [CChar](repeating: 0, count: Int(256) + 1)
        let result = errbuf.withUnsafeMutableBufferPointer { buffer in
            np_capture_set_filter(handle, expression, buffer.baseAddress, buffer.count)
        }
        if result != 0 {
            throw CaptureError.filterFailed(errbuf.withUnsafeBufferPointer { String(cString: $0.baseAddress!) })
        }
    }

    public func setNonBlocking() throws {
        guard let handle else { throw CaptureError.nonBlockFailed("capture is closed") }
        var errbuf = [CChar](repeating: 0, count: Int(256) + 1)
        let result = errbuf.withUnsafeMutableBufferPointer { buffer in
            np_capture_set_nonblock(handle, buffer.baseAddress, buffer.count)
        }
        if result != 0 {
            throw CaptureError.nonBlockFailed(errbuf.withUnsafeBufferPointer { String(cString: $0.baseAddress!) })
        }
    }

    public func nextPacket() throws -> CapturedPacket? {
        guard let handle else { return nil }
        var header = np_packet_header()
        var dataPointer: UnsafePointer<UInt8>?
        let result = np_capture_next(handle, &header, &dataPointer)
        if result == 0 { return nil }
        if result < 0 {
            let message = np_capture_error(handle).map { String(cString: $0) } ?? "unknown error"
            throw CaptureError.readFailed(message)
        }
        guard let dataPointer else { return nil }
        let data = Data(bytes: dataPointer, count: Int(header.captured_length))
        let timestamp = Date(timeIntervalSince1970: TimeInterval(header.seconds) + TimeInterval(header.microseconds) / 1_000_000.0)
        return CapturedPacket(timestamp: timestamp, data: data, originalLength: Int(header.original_length))
    }

    public func stats() -> (received: UInt64, dropped: UInt64) {
        guard let handle else { return (0, 0) }
        var received: UInt64 = 0
        var dropped: UInt64 = 0
        _ = np_capture_stats(handle, &received, &dropped)
        return (received, dropped)
    }

    public func close() {
        if let handle {
            np_capture_close(handle)
            self.handle = nil
        }
    }
}

public enum CaptureInterfaceSelector {
    private static let excludedPrefixes = ["awdl", "llw", "anpi", "ap", "bridge", "gif", "stf", "nan"]
    private static let includedPrefixes = ["lo", "en", "utun"]

    public static func select(from names: [String]) -> [String] {
        var result: [String] = []
        var seen: Set<String> = []
        for name in names where !name.isEmpty {
            if !includedPrefixes.contains(where: { name.hasPrefix($0) }) { continue }
            if excludedPrefixes.contains(where: { name.hasPrefix($0) }) { continue }
            if seen.insert(name).inserted { result.append(name) }
        }
        // Always keep loopback first if present.
        result.sort { lhs, rhs in
            if lhs.hasPrefix("lo") != rhs.hasPrefix("lo") { return lhs.hasPrefix("lo") }
            return lhs < rhs
        }
        return result
    }
}

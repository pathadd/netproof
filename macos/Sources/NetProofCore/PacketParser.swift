import Foundation
import Darwin

public struct CapturedPacket: Sendable {
    public var timestamp: Date
    public var data: Data
    public var originalLength: Int

    public init(timestamp: Date, data: Data, originalLength: Int) {
        self.timestamp = timestamp
        self.data = data
        self.originalLength = originalLength
    }
}

public struct DnsQuestion: Equatable, Sendable {
    public var domainName: String
    public var queryType: String

    public init(domainName: String, queryType: String) {
        self.domainName = domainName
        self.queryType = queryType
    }
}

public enum TransportProtocol: String, Sendable {
    case tcp
    case udp
}

public struct ParsedNetworkPacket: Equatable, Sendable {
    public var timestamp: Date
    public var ipVersion: Int
    public var sourceAddress: String
    public var destinationAddress: String
    public var sourcePort: UInt16
    public var destinationPort: UInt16
    public var transport: TransportProtocol
    public var tcpFlags: UInt8
    public var payloadLength: Int
    public var dnsQuestion: DnsQuestion?
    public var isLoopback: Bool
    public var capturedTruncated: Bool
    public var dnsDecodeFailed: Bool
}

public enum PacketParseOutcome: Equatable, Sendable {
    case packet(ParsedNetworkPacket)
    case ignored
    case malformed
}

public enum PacketParser {
    public static let dltNull = 0
    public static let dltEthernet = 1
    public static let dltRaw = 12
    public static let dltLoop = 108

    public static func parse(_ captured: CapturedPacket, datalink: Int32) -> PacketParseOutcome {
        let bytes = [UInt8](captured.data)
        guard !bytes.isEmpty else { return .malformed }
        switch Int(datalink) {
        case dltEthernet:
            return parseEthernet(bytes, captured: captured)
        case dltNull, dltLoop:
            return parseLoopback(bytes, captured: captured, networkByteOrder: Int(datalink) == dltLoop)
        case dltRaw:
            return parseIP(bytes, offset: 0, captured: captured)
        default:
            return .ignored
        }
    }

    private static func parseEthernet(_ bytes: [UInt8], captured: CapturedPacket) -> PacketParseOutcome {
        guard bytes.count >= 14 else { return .malformed }
        var offset = 14
        var etherType = UInt16(bytes[12]) << 8 | UInt16(bytes[13])
        if etherType == 0x8100 || etherType == 0x88A8 || etherType == 0x9100 {
            guard bytes.count >= 18 else { return .malformed }
            etherType = UInt16(bytes[16]) << 8 | UInt16(bytes[17])
            offset = 18
        }
        switch etherType {
        case 0x0800, 0x86DD:
            return parseIP(bytes, offset: offset, captured: captured)
        default:
            return .ignored
        }
    }

    private static func parseLoopback(_ bytes: [UInt8], captured: CapturedPacket, networkByteOrder: Bool) -> PacketParseOutcome {
        guard bytes.count >= 4 else { return .malformed }
        let raw = networkByteOrder
            ? (UInt32(bytes[0]) << 24 | UInt32(bytes[1]) << 16 | UInt32(bytes[2]) << 8 | UInt32(bytes[3]))
            : (UInt32(bytes[3]) << 24 | UInt32(bytes[2]) << 16 | UInt32(bytes[1]) << 8 | UInt32(bytes[0]))
        let family = Int32(truncatingIfNeeded: raw)
        switch family {
        case AF_INET, AF_INET6:
            return parseIP(bytes, offset: 4, captured: captured)
        default:
            return .ignored
        }
    }

    private static func parseIP(_ bytes: [UInt8], offset: Int, captured: CapturedPacket) -> PacketParseOutcome {
        guard offset < bytes.count else { return .malformed }
        let version = bytes[offset] >> 4
        if version == 4 { return parseIPv4(bytes, offset: offset, captured: captured) }
        if version == 6 { return parseIPv6(bytes, offset: offset, captured: captured) }
        return .malformed
    }

    private static func parseIPv4(_ bytes: [UInt8], offset: Int, captured: CapturedPacket) -> PacketParseOutcome {
        guard offset + 20 <= bytes.count else { return .malformed }
        let ihl = Int(bytes[offset] & 0x0F) * 4
        guard ihl >= 20, offset + ihl <= bytes.count else { return .malformed }
        let totalLength = Int(UInt16(bytes[offset + 2]) << 8 | UInt16(bytes[offset + 3]))
        guard totalLength >= ihl else { return .malformed }
        let flagsAndOffset = UInt16(bytes[offset + 6]) << 8 | UInt16(bytes[offset + 7])
        let fragmentOffset = flagsAndOffset & 0x1FFF
        if fragmentOffset != 0 { return .ignored }
        let proto = bytes[offset + 9]
        let source = ipv4String(bytes, start: offset + 12)
        let destination = ipv4String(bytes, start: offset + 16)
        let available = min(bytes.count - offset, totalLength)
        let transportLength = totalLength - ihl
        let tail = Array(bytes[(offset + ihl)..<(offset + available)])
        let truncated = totalLength > available
        return parseTransport(proto: proto, tail: tail, transportLength: transportLength,
                              source: source, destination: destination, ipVersion: 4,
                              captured: captured, truncated: truncated, bytes: bytes, transportOffset: offset + ihl)
    }

    private static func parseIPv6(_ bytes: [UInt8], offset: Int, captured: CapturedPacket) -> PacketParseOutcome {
        guard offset + 40 <= bytes.count else { return .malformed }
        let payloadLength = Int(UInt16(bytes[offset + 4]) << 8 | UInt16(bytes[offset + 5]))
        var nextHeader = bytes[offset + 6]
        let source = ipv6String(bytes, start: offset + 8)
        let destination = ipv6String(bytes, start: offset + 24)
        var cursor = offset + 40
        var remaining = payloadLength
        // Walk common IPv6 extension headers; unsupported extension chains are ignored rather than mis-decoded.
        var guardCount = 0
        while nextHeader == 0 || nextHeader == 43 || nextHeader == 44 || nextHeader == 60 {
            guard guardCount < 8, cursor + 8 <= bytes.count else { return .ignored }
            guardCount += 1
            if nextHeader == 44 {
                let fragment = UInt16(bytes[cursor + 2]) << 8 | UInt16(bytes[cursor + 3])
                if (fragment & 0xFFF8) != 0 { return .ignored }
                nextHeader = bytes[cursor]
                cursor += 8
                remaining -= 8
            } else {
                let extLen = (Int(bytes[cursor + 1]) + 1) * 8
                guard cursor + extLen <= bytes.count, remaining >= extLen else { return .ignored }
                nextHeader = bytes[cursor]
                cursor += extLen
                remaining -= extLen
            }
            if remaining < 0 { return .malformed }
        }
        guard remaining >= 0 else { return .malformed }
        let available = min(bytes.count - cursor, remaining)
        let tail = cursor + available > cursor ? Array(bytes[cursor..<(cursor + available)]) : []
        return parseTransport(proto: nextHeader, tail: tail, transportLength: remaining,
                              source: source, destination: destination, ipVersion: 6,
                              captured: captured, truncated: remaining > available, bytes: bytes, transportOffset: cursor)
    }

    private static func parseTransport(proto: UInt8, tail: [UInt8], transportLength: Int,
                                       source: String, destination: String, ipVersion: Int,
                                       captured: CapturedPacket, truncated: Bool,
                                       bytes: [UInt8], transportOffset: Int) -> PacketParseOutcome {
        switch proto {
        case 6:
            guard tail.count >= 20 else { return truncated ? .malformed : .malformed }
            let dataOffset = Int((tail[12] >> 4) & 0x0F) * 4
            guard dataOffset >= 20, dataOffset <= tail.count else { return .malformed }
            let flags = tail[13]
            let sourcePort = UInt16(tail[0]) << 8 | UInt16(tail[1])
            let destinationPort = UInt16(tail[2]) << 8 | UInt16(tail[3])
            let payload = max(0, transportLength - dataOffset)
            return .packet(ParsedNetworkPacket(timestamp: captured.timestamp, ipVersion: ipVersion,
                                               sourceAddress: source, destinationAddress: destination,
                                               sourcePort: sourcePort, destinationPort: destinationPort,
                                               transport: .tcp, tcpFlags: flags, payloadLength: payload,
                                               dnsQuestion: nil,
                                               isLoopback: NetProofAddress.isLoopback(source) || NetProofAddress.isLoopback(destination),
                                               capturedTruncated: truncated, dnsDecodeFailed: false))
        case 17:
            guard tail.count >= 8 else { return .malformed }
            let sourcePort = UInt16(tail[0]) << 8 | UInt16(tail[1])
            let destinationPort = UInt16(tail[2]) << 8 | UInt16(tail[3])
            let udpLength = Int(UInt16(tail[4]) << 8 | UInt16(tail[5]))
            guard udpLength >= 8 else { return .malformed }
            let payloadBytes = max(0, min(udpLength - 8, tail.count - 8, transportLength - 8))
            var dnsQuestion: DnsQuestion?
            var dnsDecodeFailed = false
            if destinationPort == 53 || destinationPort == 5353 {
                let dnsStart = transportOffset + 8
                if dnsStart + 12 <= bytes.count {
                    let dnsBytes = Array(bytes[dnsStart..<min(bytes.count, dnsStart + max(12, udpLength - 8))])
                    switch parseDNSQuery(dnsBytes) {
                    case .question(let question): dnsQuestion = question
                    case .notQuery: dnsQuestion = nil
                    case .malformed: dnsDecodeFailed = true
                    }
                } else {
                    dnsDecodeFailed = true
                }
            }
            return .packet(ParsedNetworkPacket(timestamp: captured.timestamp, ipVersion: ipVersion,
                                               sourceAddress: source, destinationAddress: destination,
                                               sourcePort: sourcePort, destinationPort: destinationPort,
                                               transport: .udp, tcpFlags: 0, payloadLength: payloadBytes,
                                               dnsQuestion: dnsQuestion,
                                               isLoopback: NetProofAddress.isLoopback(source) || NetProofAddress.isLoopback(destination),
                                               capturedTruncated: truncated, dnsDecodeFailed: dnsDecodeFailed))
        default:
            return .ignored
        }
    }

    private enum DnsParseResult {
        case question(DnsQuestion)
        case notQuery
        case malformed
    }

    private static func parseDNSQuery(_ bytes: [UInt8]) -> DnsParseResult {
        guard bytes.count >= 12 else { return .malformed }
        let flags = UInt16(bytes[2]) << 8 | UInt16(bytes[3])
        if (flags & 0x8000) != 0 { return .notQuery }
        let questionCount = Int(UInt16(bytes[4]) << 8 | UInt16(bytes[5]))
        if questionCount == 0 { return .notQuery }
        var cursor = 12
        var labels: [String] = []
        var totalLength = 0
        while cursor < bytes.count {
            let length = Int(bytes[cursor])
            cursor += 1
            if length == 0 { break }
            if length & 0xC0 != 0 { return .malformed }
            if cursor + length > bytes.count { return .malformed }
            totalLength += length + 1
            if totalLength > 255 { return .malformed }
            guard let label = String(bytes: bytes[cursor..<(cursor + length)], encoding: .utf8) else { return .malformed }
            labels.append(label)
            cursor += length
        }
        guard cursor + 4 <= bytes.count else { return .malformed }
        let qtype = UInt16(bytes[cursor]) << 8 | UInt16(bytes[cursor + 1])
        let domain = labels.isEmpty ? "." : labels.joined(separator: ".")
        return .question(DnsQuestion(domainName: domain, queryType: dnsQueryTypeName(qtype)))
    }

    private static func dnsQueryTypeName(_ type: UInt16) -> String {
        switch type {
        case 1: return "A"
        case 2: return "NS"
        case 5: return "CNAME"
        case 6: return "SOA"
        case 12: return "PTR"
        case 15: return "MX"
        case 16: return "TXT"
        case 28: return "AAAA"
        case 33: return "SRV"
        case 35: return "NAPTR"
        case 43: return "DS"
        case 46: return "RRSIG"
        case 47: return "NSEC"
        case 48: return "DNSKEY"
        case 64: return "SVCB"
        case 65: return "HTTPS"
        case 255: return "ANY"
        default: return "TYPE\(type)"
        }
    }

    private static func ipv4String(_ bytes: [UInt8], start: Int) -> String {
        "\(bytes[start]).\(bytes[start + 1]).\(bytes[start + 2]).\(bytes[start + 3])"
    }

    private static func ipv6String(_ bytes: [UInt8], start: Int) -> String {
        var address = in6_addr()
        withUnsafeMutableBytes(of: &address) { destination in
            for index in 0..<16 { destination[index] = bytes[start + index] }
        }
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        let result = withUnsafePointer(to: &address) { pointer in
            inet_ntop(AF_INET6, pointer, &buffer, socklen_t(buffer.count))
        }
        return result == nil ? "::" : String(cString: buffer)
    }
}

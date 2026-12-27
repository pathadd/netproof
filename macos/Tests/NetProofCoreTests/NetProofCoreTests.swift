import XCTest
import Darwin
@testable import NetProofCore

final class NetProofCoreTests: XCTestCase {
    private func process(_ pid: Int32, _ ppid: Int32 = 0, _ name: String = "target",
                         path: String? = "/tmp/product/target", start: UInt64 = 1) -> ProcessRecord {
        ProcessRecord(pid: pid, ppid: ppid, uid: 501, name: name, executablePath: path,
                      startTimeSec: start, startTimeUsec: 0)
    }
    private func process(_ pid: Int32, name: String, path: String? = "/tmp/product/target",
                         start: UInt64 = 1) -> ProcessRecord {
        process(pid, 0, name, path: path, start: start)
    }

    private func socket(pid: Int32, proto: Int32, local: String = "127.0.0.1",
                        lport: UInt16, remote: String = "0.0.0.0", rport: UInt16 = 0,
                        state: Int32 = 4, listener: Bool = false, ipVersion: Int = 4) -> SocketRecord {
        SocketRecord(pid: pid, family: Int32(AF_INET), type: 1, protocolNumber: proto,
                     tcpState: state, ipVersion: ipVersion, localAddress: local,
                     remoteAddress: remote, localPort: lport, remotePort: rport,
                     isListener: listener)
    }

    private func packet(transport: TransportProtocol = .tcp, source: String = "127.0.0.1",
                        destination: String = "127.0.0.1", sourcePort: UInt16 = 50000,
                        destinationPort: UInt16 = 8080, tcpFlags: UInt8 = 0x02,
                        payload: Int = 0, dns: DnsQuestion? = nil,
                        dnsFailed: Bool = false, timestamp: Date = Date()) -> ParsedNetworkPacket {
        let loopback = NetProofAddress.isLoopback(source) || NetProofAddress.isLoopback(destination)
        return ParsedNetworkPacket(timestamp: timestamp, ipVersion: 4, sourceAddress: source,
                                   destinationAddress: destination, sourcePort: sourcePort,
                                   destinationPort: destinationPort, transport: transport,
                                   tcpFlags: tcpFlags, payloadLength: payload,
                                   dnsQuestion: dns, isLoopback: loopback,
                                   capturedTruncated: false, dnsDecodeFailed: dnsFailed)
    }

    func testReportSchemaSerializationAndAtomicWrite() throws {
        let root = process(100, name: "audit-target")
        let engine = AuditEngine(root: root, rootExecutableSha256: String(repeating: "a", count: 64),
                                 maxDetailedEvents: 100)
        _ = engine.recordPacket(packet(tcpFlags: 0x02), process: root)
        _ = engine.recordPacket(packet(sourcePort: 50000, destinationPort: 8080, tcpFlags: 0x18, payload: 128),
                                process: root)
        let report = engine.finalize(startedAt: Date().addingTimeInterval(-1), stoppedAt: Date())

        XCTAssertEqual(report.schemaVersion, 4)
        XCTAssertEqual(report.tool.name, "NetProof")
        XCTAssertEqual(report.tool.reportSchemaVersion, "4.0")
        XCTAssertEqual(report.target.rootExecutableSha256, String(repeating: "a", count: 64))
        XCTAssertEqual(report.verdict.code, .networkRequests)
        XCTAssertEqual(report.summary.outboundTcpAttempts, 1)
        XCTAssertEqual(report.summary.outboundTcpSends, 1)
        XCTAssertEqual(report.summary.totalObservedRequests, 2)
        XCTAssertEqual(report.events.map(\.kind), [.tcpConnect, .tcpDataSent])
        XCTAssertFalse(report.limitations.isEmpty)
        XCTAssertTrue(report.limitations.contains { $0.contains("RPC/XPC") })
        XCTAssertTrue(report.limitations.contains { $0.contains("BPF") })

        let data = try ReportEncoder.encode(report)
        XCTAssertFalse(data.starts(with: [0xEF, 0xBB, 0xBF]), "Report must be UTF-8 without BOM")
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        for key in ["schemaVersion", "tool", "generatedAtUtc", "monitoring", "target", "summary",
                    "existingConnections", "events", "verdict", "limitations"] {
            XCTAssertNotNil(object[key], "Missing top-level key \(key)")
        }
        let summary = try XCTUnwrap(object["summary"] as? [String: Any])
        for key in ["outboundTcpAttempts", "outboundTcpSends", "outboundUdpDatagrams", "dnsQueryRequests",
                    "loopbackEvents", "loopbackTcpAttempts", "loopbackTcpSends", "loopbackUdpDatagrams",
                    "preExistingTcpConnections", "rpcClientCalls", "totalObservedRequests",
                    "detailedEventsRecorded", "detailedEventsDropped", "parseFailures", "eventsLost",
                    "unattributedEventsDropped"] {
            XCTAssertNotNil(summary[key], "Missing summary key \(key)")
        }
        let event = try XCTUnwrap((object["events"] as? [[String: Any]])?.first)
        for key in ["timestampUtc", "kind", "processId", "processName"] {
            XCTAssertNotNil(event[key], "Missing event key \(key)")
        }

        let url = FileManager.default.temporaryDirectory.appendingPathComponent("netproof-test-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: url) }
        try ReportEncoder.write(report, to: url)
        let written = try Data(contentsOf: url)
        XCTAssertEqual(written, data)
        XCTAssertFalse(written.starts(with: [0xEF, 0xBB, 0xBF]))
    }

    func testVerdictRulesAndFailureModes() {
        var summary = Summary()
        let no = AuditEngine.evaluateVerdict(summary: summary, monitoringError: nil, existingConnections: [])
        XCTAssertEqual(no.code, .noNetworkRequests)

        summary.outboundUdpDatagrams = 1
        summary.recomputeDerived()
        XCTAssertEqual(AuditEngine.evaluateVerdict(summary: summary, monitoringError: nil, existingConnections: []).code,
                       .networkRequests)

        summary.eventsLost = 2
        XCTAssertEqual(AuditEngine.evaluateVerdict(summary: summary, monitoringError: nil, existingConnections: []).code,
                       .incompleteEventsLost)

        var clean = Summary()
        XCTAssertEqual(AuditEngine.evaluateVerdict(summary: clean, monitoringError: "capture failed",
                                                   existingConnections: []).code, .incompleteMonitorError)
        clean.parseFailures = 1
        XCTAssertEqual(AuditEngine.evaluateVerdict(summary: clean, monitoringError: nil,
                                                   existingConnections: []).code, .incompleteMonitorError)
        clean = Summary()
        clean.unattributedEventsDropped = 1
        XCTAssertEqual(AuditEngine.evaluateVerdict(summary: clean, monitoringError: nil,
                                                   existingConnections: []).code, .incompleteEventsLost)

        let engine = AuditEngine(root: process(1), rootExecutableSha256: "hash")
        engine.setEventsLost(3)
        let report = engine.finalize(startedAt: Date(), stoppedAt: Date())
        XCTAssertEqual(report.verdict.code, .incompleteEventsLost)
        XCTAssertEqual(report.monitoring.eventsLost, 3)
        XCTAssertEqual(report.summary.eventsLost, 3)
    }

    func testDetailedEventCapCountsDropped() {
        let root = process(1)
        let engine = AuditEngine(root: root, rootExecutableSha256: "hash", maxDetailedEvents: 2)
        for _ in 0..<5 {
            engine.recordPacket(packet(transport: .udp, destination: "192.0.2.10", destinationPort: 9999),
                                process: root)
        }
        XCTAssertEqual(engine.events.count, 2)
        XCTAssertEqual(engine.summary.detailedEventsRecorded, 2)
        XCTAssertEqual(engine.summary.detailedEventsDropped, 3)
        XCTAssertEqual(engine.summary.outboundUdpDatagrams, 5)
        XCTAssertEqual(engine.summary.totalObservedRequests, 5)
        XCTAssertEqual(engine.finalize(startedAt: Date(), stoppedAt: Date()).verdict.code, .networkRequests)
    }

    func testBaselineConnectionAloneYieldsNetworkRequestsObserved() {
        let root = process(1)
        let engine = AuditEngine(root: root, rootExecutableSha256: "hash")
        let established = socket(pid: 1, proto: Int32(IPPROTO_TCP), local: "192.168.1.5",
                                 lport: 55000, remote: "203.0.113.8", rport: 443, state: 4)
        engine.addExistingConnection(socket: established, process: root)
        engine.addExistingConnection(socket: established, process: root)
        XCTAssertEqual(engine.summary.preExistingTcpConnections, 1)
        XCTAssertEqual(engine.summary.totalObservedRequests, 1)
        XCTAssertEqual(engine.existingConnections.count, 1)
        XCTAssertEqual(engine.existingConnections[0].destinationAddress, "203.0.113.8")
        XCTAssertFalse(engine.existingConnections[0].isLoopback)
        let report = engine.finalize(startedAt: Date(), stoppedAt: Date())
        XCTAssertEqual(report.verdict.code, .networkRequests)
        XCTAssertTrue(report.verdict.statement.contains("pre-existing"))
    }

    func testLoopbackCountersAndListenerOwnership() {
        let root = process(10, name: "client")
        let forwarder = process(20, name: "forwarder")
        let engine = AuditEngine(root: root, rootExecutableSha256: "hash")

        let syn = packet(sourcePort: 50000, destinationPort: 9000, tcpFlags: 0x02)
        let synAck = packet(source: "127.0.0.1", destination: "127.0.0.1", sourcePort: 9000,
                            destinationPort: 50000, tcpFlags: 0x12)
        let data = packet(sourcePort: 50000, destinationPort: 9000, tcpFlags: 0x18, payload: 64)
        engine.recordPacket(syn, process: root)
        engine.recordPacket(synAck, process: forwarder)
        engine.recordPacket(data, process: root)
        let dns = DnsQuestion(domainName: "example.test", queryType: "A")
        engine.recordPacket(packet(transport: .udp, sourcePort: 53000, destinationPort: 53,
                                   dns: dns), process: root)
        XCTAssertEqual(engine.summary.loopbackTcpAttempts, 1)
        XCTAssertEqual(engine.summary.loopbackTcpSends, 1)
        XCTAssertEqual(engine.summary.loopbackUdpDatagrams, 1)
        XCTAssertEqual(engine.summary.loopbackEvents, 3)
        XCTAssertEqual(engine.summary.outboundTcpAttempts, 1)
        XCTAssertEqual(engine.summary.outboundTcpSends, 1)
        XCTAssertEqual(engine.summary.outboundUdpDatagrams, 1)
        XCTAssertEqual(engine.summary.dnsQueryRequests, 1)
        XCTAssertEqual(engine.summary.totalObservedRequests, 3)
        XCTAssertEqual(engine.events.map(\.kind), [.tcpConnect, .tcpDataSent, .dnsQuery])
        XCTAssertTrue(engine.events.allSatisfy(\.isLoopback))

        let snapshot = SocketSnapshot(
            entriesByPort: [
                50000: [SocketEntry(socket: socket(pid: 10, proto: Int32(IPPROTO_TCP),
                                                   local: "127.0.0.1", lport: 50000,
                                                   remote: "127.0.0.1", rport: 9000),
                                    process: root)],
                9000: [SocketEntry(socket: socket(pid: 20, proto: Int32(IPPROTO_TCP),
                                                  local: "127.0.0.1", lport: 9000,
                                                  state: 1, listener: true),
                                   process: forwarder)]
            ],
            listenersByPort: [
                9000: [SocketEntry(socket: socket(pid: 20, proto: Int32(IPPROTO_TCP),
                                                  local: "127.0.0.1", lport: 9000,
                                                  state: 1, listener: true),
                                   process: forwarder)]
            ],
            processByPid: [10: root, 20: forwarder])
        XCTAssertEqual(snapshot.owner(for: syn)?.pid, 10)
        XCTAssertEqual(snapshot.listener(for: 9000)?.pid, 20)
    }

    func testUDPAddressMatchingAndNoOwner() {
        let client = process(30, name: "udp-client")
        let listening = SocketRecord(pid: 30, family: Int32(AF_INET), type: 2,
                                     protocolNumber: Int32(IPPROTO_UDP), tcpState: -1, ipVersion: 4,
                                     localAddress: "0.0.0.0", remoteAddress: "0.0.0.0",
                                     localPort: 40000, remotePort: 0, isListener: false)
        let snapshot = SocketSnapshot(entriesByPort: [40000: [SocketEntry(socket: listening, process: client)]],
                                      listenersByPort: [:], processByPid: [30: client])
        let outbound = packet(transport: .udp, source: "192.168.1.20", destination: "198.51.100.7",
                              sourcePort: 40000, destinationPort: 5353)
        XCTAssertEqual(snapshot.owner(for: outbound)?.pid, 30)
        let differentPort = packet(transport: .udp, sourcePort: 40001, destinationPort: 5353)
        XCTAssertNil(snapshot.owner(for: differentPort))
    }

    func testProcessTreeHelperAndPIDReuse() {
        let root = process(100, name: "app", path: "/Users/test/MyApp.app/Contents/MacOS/app", start: 10)
        let tracker = ProcessTracker(root: root)
        let child = process(101, 100, "child", path: "/Users/test/MyApp.app/Contents/MacOS/child", start: 11)
        let grandchild = process(102, 101, "grandchild", path: "/usr/bin/grandchild", start: 12)
        let helper = process(200, 1, "helper", path: "/Users/test/MyApp.app/Contents/Library/LaunchServices/helper", start: 13)
        var result = tracker.refresh(all: [root, child, grandchild, helper])
        XCTAssertEqual(Set(result.added.map(\.pid)), Set([100, 101, 102, 200]))
        XCTAssertEqual(result.helperRoots.map(\.pid), [200])
        XCTAssertEqual(result.helperReason, "sameBundle")
        XCTAssertFalse(result.rootExited)

        // The child exits and its PID is reused by an unrelated image.
        let reused = process(101, 1, "unrelated", path: "/usr/bin/true", start: 99)
        result = tracker.refresh(all: [root, reused, helper])
        XCTAssertFalse(tracker.isTracked(pid: 101, token: reused.startToken))
        XCTAssertTrue(result.removedPids.contains(101))

        let replacementRoot = process(100, 1, "replacement", path: "/usr/bin/true", start: 500)
        result = tracker.refresh(all: [replacementRoot, helper])
        XCTAssertTrue(result.rootExited)
        XCTAssertFalse(tracker.isTracked(pid: 100, token: replacementRoot.startToken))
    }

    func testForwarderLimitAndChildExpansion() {
        let root = process(100, name: "app", path: "/tmp/product/app", start: 1)
        let tracker = ProcessTracker(root: root)
        _ = tracker.refresh(all: [root])
        var forwarders: [ProcessRecord] = []
        for index in 0..<9 {
            let f = process(Int32(300 + index), 1, "proxy\(index)", path: "/usr/bin/proxy\(index)", start: UInt64(20 + index))
            forwarders.append(f)
            let accepted = tracker.addForwarderRoot(f)
            XCTAssertEqual(accepted, index < NetProofConstants.maxForwarderRoots)
        }
        XCTAssertTrue(tracker.hasReachedForwarderLimit())
        XCTAssertEqual(tracker.forwarderRootCount, 8)
        XCTAssertTrue(tracker.isTracked(pid: 307, token: forwarders[7].startToken))
        XCTAssertFalse(tracker.isTracked(pid: 308, token: forwarders[8].startToken))
        let proxyChild = process(999, 300, "proxy-child", path: "/usr/bin/proxy-child", start: 77)
        let result = tracker.refresh(all: [root] + forwarders + [proxyChild])
        XCTAssertTrue(tracker.isTracked(pid: 999, token: proxyChild.startToken))
        XCTAssertTrue(result.added.contains { $0.pid == 999 })
    }

    private func ipv4Packet(proto: UInt8, source: [UInt8], destination: [UInt8], payload: [UInt8]) -> [UInt8] {
        let total = 20 + payload.count
        var header: [UInt8] = [0x45, 0x00, UInt8(total >> 8), UInt8(total & 0xFF), 0, 0, 0, 0, 64, proto, 0, 0]
        header += source + destination + payload
        return header
    }

    private func tcpSegment(sourcePort: UInt16, destinationPort: UInt16, flags: UInt8, payload: [UInt8]) -> [UInt8] {
        var segment: [UInt8] = [UInt8(sourcePort >> 8), UInt8(sourcePort & 0xFF),
                                UInt8(destinationPort >> 8), UInt8(destinationPort & 0xFF)]
        segment += [0, 0, 0, 0, 0, 0, 0, 0, 0x50, flags, 0xFF, 0xFF, 0, 0, 0, 0]
        segment += payload
        return segment
    }

    private func dnsQuery(_ domain: String) -> [UInt8] {
        var dns: [UInt8] = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
        for label in domain.split(separator: ".") {
            dns.append(UInt8(label.utf8.count))
            dns += Array(label.utf8)
        }
        dns += [0, 0, 1, 0, 1]
        return dns
    }

    private func udpSegment(sourcePort: UInt16, destinationPort: UInt16, payload: [UInt8]) -> [UInt8] {
        let length = 8 + payload.count
        return [UInt8(sourcePort >> 8), UInt8(sourcePort & 0xFF),
                UInt8(destinationPort >> 8), UInt8(destinationPort & 0xFF),
                UInt8(length >> 8), UInt8(length & 0xFF), 0, 0] + payload
    }

    func testPacketParserEthernetTCPAndUDPDNS() {
        var tcp = tcpSegment(sourcePort: 50000, destinationPort: 443, flags: 0x18, payload: Array(repeating: 0x41, count: 10))
        tcp[12] = 0x60 // 24-byte TCP header
        tcp = [UInt8](tcp.prefix(20)) + [0, 0, 0, 0] + Array(tcp.dropFirst(20))
        let ip = ipv4Packet(proto: 6, source: [192, 0, 2, 1], destination: [198, 51, 100, 2], payload: tcp)
        let ethernet = [UInt8](repeating: 0, count: 12) + [0x08, 0x00] + ip
        let captured = CapturedPacket(timestamp: Date(), data: Data(ethernet), originalLength: ethernet.count)
        guard case .packet(let parsed) = PacketParser.parse(captured, datalink: Int32(PacketParser.dltEthernet)) else {
            return XCTFail("Ethernet TCP packet was not parsed")
        }
        XCTAssertEqual(parsed.transport, .tcp)
        XCTAssertEqual(parsed.sourceAddress, "192.0.2.1")
        XCTAssertEqual(parsed.destinationAddress, "198.51.100.2")
        XCTAssertEqual(parsed.sourcePort, 50000)
        XCTAssertEqual(parsed.destinationPort, 443)
        XCTAssertEqual(parsed.payloadLength, 10)
        XCTAssertFalse(parsed.isLoopback)

        let dns = dnsQuery("privacy.example")
        let udp = udpSegment(sourcePort: 53535, destinationPort: 53, payload: dns)
        let loopIP = ipv4Packet(proto: 17, source: [127, 0, 0, 1], destination: [127, 0, 0, 1], payload: udp)
        let nullHeader: [UInt8] = [2, 0, 0, 0]
        let loopCaptured = CapturedPacket(timestamp: Date(), data: Data(nullHeader + loopIP),
                                          originalLength: nullHeader.count + loopIP.count)
        guard case .packet(let dnsPacket) = PacketParser.parse(loopCaptured, datalink: Int32(PacketParser.dltNull)) else {
            return XCTFail("Loopback DNS packet was not parsed")
        }
        XCTAssertEqual(dnsPacket.transport, .udp)
        XCTAssertTrue(dnsPacket.isLoopback)
        XCTAssertEqual(dnsPacket.dnsQuestion, DnsQuestion(domainName: "privacy.example", queryType: "A"))
        XCTAssertFalse(dnsPacket.dnsDecodeFailed)
        XCTAssertEqual(dnsPacket.payloadLength, dns.count)

        // A malformed DNS payload is flagged instead of silently becoming an ordinary UDP datagram.
        let badDNS: [UInt8] = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0x3F, 0x01]
        let badUDP = udpSegment(sourcePort: 53535, destinationPort: 53, payload: badDNS)
        let badIP = ipv4Packet(proto: 17, source: [127, 0, 0, 1], destination: [127, 0, 0, 1], payload: badUDP)
        let badCaptured = CapturedPacket(timestamp: Date(), data: Data([2, 0, 0, 0] + badIP), originalLength: 4 + badIP.count)
        guard case .packet(let badPacket) = PacketParser.parse(badCaptured, datalink: Int32(PacketParser.dltNull)) else {
            return XCTFail("Malformed DNS packet should still be a parsed UDP packet")
        }
        XCTAssertTrue(badPacket.dnsDecodeFailed)

        let tooShort = CapturedPacket(timestamp: Date(), data: Data([0, 1]), originalLength: 2)
        XCTAssertEqual(PacketParser.parse(tooShort, datalink: Int32(PacketParser.dltNull)), .malformed)
        let unknownLink = CapturedPacket(timestamp: Date(), data: Data([0, 1, 2, 3]), originalLength: 4)
        XCTAssertEqual(PacketParser.parse(unknownLink, datalink: 999), .ignored)
    }

    func testIPv6UDPAndTruncatedTCPPayload() {
        let dns = dnsQuery("v6.example")
        let udp = udpSegment(sourcePort: 52000, destinationPort: 53, payload: dns)
        var ipv6: [UInt8] = [0x60, 0, 0, 0, UInt8(udp.count >> 8), UInt8(udp.count & 0xFF), 17, 64]
        ipv6 += [UInt8](repeating: 0, count: 15) + [1] // ::1
        ipv6 += [UInt8](repeating: 0, count: 15) + [1]
        ipv6 += udp
        let captured = CapturedPacket(timestamp: Date(), data: Data([2, 0, 0, 0] + ipv6), originalLength: 4 + ipv6.count)
        guard case .packet(let parsed) = PacketParser.parse(captured, datalink: Int32(PacketParser.dltNull)) else {
            return XCTFail("IPv6 UDP packet was not parsed")
        }
        XCTAssertEqual(parsed.ipVersion, 6)
        XCTAssertTrue(parsed.isLoopback)
        XCTAssertEqual(parsed.dnsQuestion?.domainName, "v6.example")
        XCTAssertEqual(parsed.dnsQuestion?.queryType, "A")

        let tcp = tcpSegment(sourcePort: 50000, destinationPort: 80, flags: 0x18, payload: [])
        let ip = ipv4Packet(proto: 6, source: [192, 0, 2, 1], destination: [198, 51, 100, 2], payload: tcp)
        let truncated = CapturedPacket(timestamp: Date(), data: Data(ip.prefix(20)), originalLength: ip.count + 100)
        XCTAssertEqual(PacketParser.parse(truncated, datalink: Int32(PacketParser.dltRaw)), .malformed)
    }

    func testRPCSemanticsAndUnattributedDrop() {
        let root = process(50, name: "rpc-client")
        let engine = AuditEngine(root: root, rootExecutableSha256: "hash")
        engine.recordRPC(process: root, interfaceUUID: "00000000-0000-0000-0000-000000000001",
                         opNumber: 7, rpcProtocol: "xpc", endpoint: "com.example.service", networkAddress: nil)
        XCTAssertEqual(engine.summary.rpcClientCalls, 1)
        XCTAssertEqual(engine.summary.totalObservedRequests, 1)
        XCTAssertEqual(engine.events.first?.kind, .rpcCall)
        XCTAssertEqual(engine.events.first?.rpcOpNumber, 7)
        XCTAssertEqual(engine.finalize(startedAt: Date(), stoppedAt: Date()).verdict.code, .networkRequests)

        engine.recordUnattributedDrop()
        XCTAssertEqual(engine.summary.unattributedEventsDropped, 1)
        XCTAssertEqual(engine.finalize(startedAt: Date(), stoppedAt: Date()).verdict.code, .incompleteEventsLost)
    }

    func testSynRetransmissionDeduplicatedButLaterPortReuseCounted() {
        let root = process(1)
        let engine = AuditEngine(root: root, rootExecutableSha256: "hash")
        let t0 = Date()
        let syn = packet(source: "192.168.1.10", destination: "203.0.113.9", sourcePort: 51000,
                         destinationPort: 443, tcpFlags: 0x02, timestamp: t0)
        XCTAssertNotNil(engine.recordPacket(syn, process: root))
        XCTAssertNil(engine.recordPacket(syn, process: root), "Immediate SYN retransmission is not a new connect")
        var laterSyn = syn
        laterSyn.timestamp = t0.addingTimeInterval(4)
        XCTAssertNotNil(engine.recordPacket(laterSyn, process: root), "Same 4-tuple after the retransmit window is a new connect")
        XCTAssertEqual(engine.summary.outboundTcpAttempts, 2)
    }

    func testApplicationLayerFilterListsInstalledAppsOnly() {
        let slack = process(102, name: "Slack", path: "/Applications/Slack.app/Contents/MacOS/Slack")
        let desktopApp = process(103, name: "Demo", path: "/Users/alice/Desktop/Demo.app/Contents/MacOS/Demo")
        XCTAssertTrue(slack.isApplicationLayer)
        XCTAssertTrue(desktopApp.isApplicationLayer)

        let kernelThread = process(1, name: "kernel_task", path: nil)
        let systemDaemon = process(2, name: "endpointsecurityd", path: "/usr/libexec/endpointsecurityd")
        let finder = process(100, name: "Finder", path: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder")
        let notes = process(101, name: "Notes", path: "/System/Applications/Notes.app/Contents/MacOS/Notes")
        let codeHelper = process(5, name: "Code Helper",
                                 path: "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper")
        let wechatSubprocess = process(7, name: "WeChatAppEx",
                                       path: "/Users/alice/Desktop/WeChat.app/Contents/MacOS/WeChatAppEx.app/Contents/MacOS/WeChatAppEx")
        for excluded in [kernelThread, systemDaemon, finder, notes, codeHelper, wechatSubprocess] {
            XCTAssertFalse(excluded.isApplicationLayer, "\(excluded.name) should not be listed in the app picker")
        }

        let mock = MockProvider(processes: [slack, desktopApp, kernelThread, systemDaemon,
                                            finder, notes, codeHelper, wechatSubprocess],
                                sockets: [:], interfaces: [])
        XCTAssertEqual(mock.listProcesses().filter(\.isApplicationLayer).map(\.pid), [102, 103])
    }

    private func makeTemporaryDemoApp() throws -> (rootPath: String, cleanup: () -> Void) {
        let temp = FileManager.default.temporaryDirectory.appendingPathComponent("netproof-webkit-\(UUID().uuidString)")
        let contents = temp.appendingPathComponent("Demo.app/Contents")
        try FileManager.default.createDirectory(at: contents.appendingPathComponent("MacOS"), withIntermediateDirectories: true)
        let plist: [String: Any] = ["CFBundleIdentifier": "com.example.demo", "CFBundleExecutable": "Demo"]
        let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        try data.write(to: contents.appendingPathComponent("Info.plist"))
        let executable = contents.appendingPathComponent("MacOS/Demo")
        FileManager.default.createFile(atPath: executable.path, contents: Data("demo".utf8),
                                       attributes: [.posixPermissions: 0o755])
        return (executable.path, { try? FileManager.default.removeItem(at: temp) })
    }

    func testWebKitNetworkingMatcherUsesBundleIdentifierAndPaths() throws {
        let demo = try makeTemporaryDemoApp()
        defer { demo.cleanup() }
        XCTAssertEqual(WebKitNetworkingMatcher.bundleIdentifier(forExecutablePath: demo.rootPath), "com.example.demo")
        XCTAssertTrue(WebKitNetworkingMatcher.appBundlePath(forExecutablePath: demo.rootPath)?.hasSuffix("/Demo.app") == true)
        XCTAssertEqual(WebKitNetworkingMatcher.webKitDataPathFragment(bundleIdentifier: "com.example.demo"),
                       "/Library/WebKit/com.example.demo/")
        let webkitPath = "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking"
        let webkit = ProcessRecord(pid: 333, ppid: 1, uid: 501, name: "com.apple.WebKit.Networking",
                                   executablePath: webkitPath, startTimeSec: 5, startTimeUsec: 0)
        XCTAssertTrue(WebKitNetworkingMatcher.isWebKitNetworkingProcess(webkit))
        XCTAssertFalse(WebKitNetworkingMatcher.isWebKitNetworkingProcess(process(334, name: "Demo", path: demo.rootPath)))
        XCTAssertNil(WebKitNetworkingMatcher.bundleIdentifier(forExecutablePath: "/usr/bin/python3"))
    }

    func testMonitorIncludesMappedWebKitNetworkingProcessInTargetScope() throws {
        let demo = try makeTemporaryDemoApp()
        defer { demo.cleanup() }
        let root = process(100, name: "Demo", path: demo.rootPath, start: 10)
        let webkitPath = "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking"
        let webkit = ProcessRecord(pid: 333, ppid: 1, uid: 501, name: "com.apple.WebKit.Networking",
                                   executablePath: webkitPath, startTimeSec: 5, startTimeUsec: 0)
        let unrelatedWebKit = ProcessRecord(pid: 334, ppid: 1, uid: 501, name: "com.apple.WebKit.Networking",
                                            executablePath: webkitPath, startTimeSec: 6, startTimeUsec: 0)
        let mock = MockProvider(
            processes: [root, webkit, unrelatedWebKit], sockets: [:], interfaces: [],
            openPaths: [
                333: ["/Users/alice/Library/WebKit/com.example.demo/WebsiteData/Default/LocalStorage/localstorage.sqlite3"],
                334: ["/Users/alice/Library/WebKit/com.other.app/WebsiteData/Default/LocalStorage/localstorage.sqlite3"]
            ])
        let monitor = NetworkMonitor(options: MonitorOptions(rootPid: 100, durationSeconds: 0.1), provider: mock)
        let report = monitor.run()
        let included = report.target.includedRoots
        XCTAssertTrue(included.contains { $0.processId == 333 && $0.reason == "webkitNetworking" })
        XCTAssertFalse(included.contains { $0.processId == 334 })
        XCTAssertTrue(report.target.processes.contains { $0.processId == 333 && !$0.isRoot })
        XCTAssertTrue(report.limitations.contains { $0.contains("webkitNetworking") && $0.contains("WKWebView") })
        // The mock has no interfaces, so capture setup fails closed; the mapped scope is still recorded.
        XCTAssertEqual(report.verdict.code, .incompleteMonitorError)
    }

    func testReservedStrictBackendFailsClosedAsIncomplete() {
        let monitor = NetworkMonitor(options: MonitorOptions(rootPid: 123),
                                     provider: EmptyProvider(),
                                     backend: SystemExtensionStrictBackend())
        let report = monitor.run(duration: 0.1)
        XCTAssertEqual(report.verdict.code, .incompleteMonitorError)
        XCTAssertEqual(report.tool.engine.contains("strict mode"), true)
        XCTAssertEqual(report.monitoring.error?.contains("reserved"), true)
        XCTAssertTrue(report.limitations.contains { $0.contains("RPC/XPC") })
    }

    func testNestedFrameworkBundleUsesInnermostAppBundle() {
        let root = process(100, name: "Python",
                           path: "/Applications/Example.app/Contents/Frameworks/Python.framework/Versions/3.9/Resources/Python.app/Contents/MacOS/Python")
        let tracker = ProcessTracker(root: root)
        XCTAssertEqual(tracker.bundleRoot,
                       "/Applications/Example.app/Contents/Frameworks/Python.framework/Versions/3.9/Resources/Python.app")
        let nestedHelper = process(101, 1, "PythonHelper",
                                   path: "/Applications/Example.app/Contents/Frameworks/Python.framework/Versions/3.9/Resources/Python.app/Contents/Resources/helper")
        let unrelated = process(102, 1, "Other",
                                path: "/Applications/Example.app/Contents/MacOS/Other")
        let result = tracker.refresh(all: [root, nestedHelper, unrelated])
        XCTAssertTrue(result.added.contains { $0.pid == 101 })
        XCTAssertFalse(result.added.contains { $0.pid == 102 })
    }

    func testSocketHistoryAttributesShortLivedFlowAfterClose() {
        let client = process(77, name: "short-client", path: "/tmp/product/client", start: 5)
        let now = Date()
        let flow = SocketRecord(pid: 77, family: Int32(AF_INET), type: 1,
                                protocolNumber: Int32(IPPROTO_TCP), tcpState: 4, ipVersion: 4,
                                localAddress: "127.0.0.1", remoteAddress: "127.0.0.1",
                                localPort: 50123, remotePort: 8080, isListener: false)
        let history = SocketHistory()
        history.record(flow, process: client, at: now)
        // The packet timestamp can be slightly before the first sampler observation.
        let early = packet(sourcePort: 50123, destinationPort: 8080, tcpFlags: 0x18, payload: 10,
                           timestamp: now.addingTimeInterval(-0.01))
        XCTAssertEqual(history.owner(for: early)?.pid, 77)
        // A different flow with the same source port must not reuse the old owner.
        let otherDestination = packet(sourcePort: 50123, destinationPort: 9090, tcpFlags: 0x02,
                                      timestamp: now)
        XCTAssertNil(history.owner(for: otherDestination))
        // Entries expire so an ephemeral port reused much later is not misattributed.
        let stale = packet(sourcePort: 50123, destinationPort: 8080, tcpFlags: 0x18, payload: 1,
                           timestamp: now.addingTimeInterval(10))
        XCTAssertNil(history.owner(for: stale))
        // A TCP listener must never be recorded as an outbound owner.
        var listener = flow
        listener.isListener = true
        listener.tcpState = 1
        let listenerHistory = SocketHistory()
        listenerHistory.record(listener, process: client, at: now)
        XCTAssertNil(listenerHistory.owner(for: packet(sourcePort: 50123, destinationPort: 8080,
                                                       tcpFlags: 0x02, timestamp: now)))
    }

    func testListenerCacheDiscoversForwarder() {
        let root = process(100, name: "app")
        let forwarder = process(200, name: "local-proxy", path: "/usr/bin/local-proxy")
        let listenerSocket = SocketRecord(pid: 200, family: Int32(AF_INET), type: 1,
                                          protocolNumber: Int32(IPPROTO_TCP), tcpState: 1,
                                          ipVersion: 4, localAddress: "127.0.0.1",
                                          remoteAddress: "0.0.0.0", localPort: 18080,
                                          remotePort: 0, isListener: true)
        let mock = MockProvider(processes: [root, forwarder],
                                sockets: [100: [], 200: [listenerSocket]], interfaces: ["lo0"])
        let cache = ListenerCache(provider: mock)
        cache.rebuild()
        XCTAssertEqual(cache.listener(for: 18080)?.pid, 200)
        XCTAssertEqual(cache.listener(for: 18081)?.pid, nil)
        XCTAssertEqual(cache.snapshot()[18080]?.count, 1)
        mock.processes = [root]
        mock.sockets = [100: []]
        cache.rebuildIfStale(maxAge: 0)
        XCTAssertNil(cache.listener(for: 18080))
    }

    func testMissingRootProcessProducesIncompleteMonitorError() {
        let monitor = NetworkMonitor(options: MonitorOptions(rootPid: 999_999_999),
                                     provider: EmptyProvider())
        let report = monitor.run(duration: 0.1)
        XCTAssertEqual(report.verdict.code, .incompleteMonitorError)
        XCTAssertEqual(report.monitoring.error?.contains("was not found"), true)
        XCTAssertEqual(report.summary.totalObservedRequests, 0)
        XCTAssertFalse(report.limitations.isEmpty)
        XCTAssertTrue(monitor.isFinished)
    }
}

private final class EmptyProvider: ProcessDataProviding {
    func listProcesses() -> [ProcessRecord] { [] }
    func listSockets(pid: Int32) -> [SocketRecord] { [] }
    func interfaceNames() -> [String] { [] }
}

private final class MockProvider: ProcessDataProviding {
    var processes: [ProcessRecord]
    var sockets: [Int32: [SocketRecord]]
    var interfaces: [String]
    var openPaths: [Int32: [String]]

    init(processes: [ProcessRecord], sockets: [Int32: [SocketRecord]], interfaces: [String],
         openPaths: [Int32: [String]] = [:]) {
        self.processes = processes
        self.sockets = sockets
        self.interfaces = interfaces
        self.openPaths = openPaths
    }

    func listProcesses() -> [ProcessRecord] { processes }
    func listSockets(pid: Int32) -> [SocketRecord] { sockets[pid] ?? [] }
    func interfaceNames() -> [String] { interfaces }

    func findOpenPath(pid: Int32, containing substring: String) -> String? {
        (openPaths[pid] ?? []).first { $0.contains(substring) }
    }
}

import Foundation
import Darwin
import NetProofCore

private func printError(_ message: String) {
    FileHandle.standardError.write(Data((message + "\n").utf8))
}

private func printUsage() {
    print("""
    NetProof \(NetProofConstants.toolVersion) - local process network audit for macOS

    USAGE:
      sudo netproof list [--all]
      sudo netproof monitor --pid <pid> [--duration <seconds>] [--output <report.json>] [--max-events <count>] [--engine open-bpf|system-extension-strict]

    COMMANDS:
      list       List installed apps (.app in /Applications or user folders); --all includes system daemons.
      monitor    Audit a process and its descendants; prints live events to stderr.

    ENGINES:
      open-bpf                   Shipped open-buildable BPF/libpcap + libproc/sysctl backend.
      system-extension-strict    Reserved strict backend; reports INCOMPLETE_MONITOR_ERROR in this build.

    REQUIREMENTS:
      Must run as root. NetProof never falls back to unprivileged polling.
    """)
}

private func requireRoot() {
    if geteuid() != 0 {
        printError("NetProof must run as root. Re-run with sudo; unprivileged polling is not supported.")
        exit(1)
    }
}

private func runList(includeAll: Bool) {
    let provider = SystemProcessProvider()
    let processes = provider.listProcesses()
        .filter { includeAll || $0.isApplicationLayer }
        .sorted { lhs, rhs in
            if lhs.name != rhs.name { return lhs.name < rhs.name }
            return lhs.pid < rhs.pid
        }
    print("PID\tPPID\tUID\tNAME\tPATH")
    for process in processes {
        print("\(process.pid)\t\(process.ppid)\t\(process.uid)\t\(process.name)\t\(process.executablePath ?? "")")
    }
}

private func formatEvent(_ event: NetworkEvent) -> String {
    let target: String
    if let domain = event.domainName {
        target = "\(domain) (\(event.dnsQueryType ?? "?"))"
    } else if let address = event.destinationAddress, let port = event.destinationPort {
        target = "\(address):\(port)"
    } else if let endpoint = event.rpcEndpoint {
        target = endpoint
    } else {
        target = "-"
    }
    let bytes = event.payloadBytes.map { " bytes=\($0)" } ?? ""
    let loop = event.isLoopback ? " loopback=true" : ""
    return "[\(event.timestampUtc)] \(event.kind.rawValue) pid=\(event.processId) \(event.processName) -> \(target)\(bytes)\(loop)"
}

private func runMonitor(arguments: ArraySlice<String>) {
    var pid: Int32?
    var duration: TimeInterval?
    var output: String?
    var maxEvents = NetProofConstants.defaultMaxDetailedEvents
    var backend: any ObservationBackendDescriptor = OpenBuildableBPFBackend()
    var index = arguments.startIndex
    while index < arguments.endIndex {
        let argument = arguments[index]
        func nextValue() -> String? {
            let next = arguments.index(after: index)
            guard next < arguments.endIndex else { return nil }
            index = next
            return arguments[next]
        }
        switch argument {
        case "--pid":
            guard let value = nextValue(), let parsed = Int32(value), parsed > 0 else {
                printError("Invalid --pid value.")
                exit(2)
            }
            pid = parsed
        case "--duration":
            guard let value = nextValue(), let parsed = TimeInterval(value), parsed > 0 else {
                printError("Invalid --duration value.")
                exit(2)
            }
            duration = parsed
        case "--output":
            output = nextValue()
        case "--max-events":
            guard let value = nextValue(), let parsed = Int(value), parsed >= 0 else {
                printError("Invalid --max-events value.")
                exit(2)
            }
            maxEvents = parsed
        case "--engine":
            guard let value = nextValue() else {
                printError("--engine requires a value: open-bpf or system-extension-strict.")
                exit(2)
            }
            switch value {
            case "open-bpf":
                backend = OpenBuildableBPFBackend()
            case "system-extension-strict":
                backend = SystemExtensionStrictBackend()
            default:
                printError("Unknown engine: \(value). Use open-bpf or system-extension-strict.")
                exit(2)
            }
        case "--help", "-h":
            printUsage()
            exit(0)
        default:
            printError("Unknown monitor argument: \(argument)")
            exit(2)
        }
        index = arguments.index(after: index)
    }
    guard let pid else {
        printError("monitor requires --pid <pid>")
        exit(2)
    }

    let options = MonitorOptions(rootPid: pid, durationSeconds: duration, maxDetailedEvents: maxEvents)
    let monitor = NetworkMonitor(options: options, backend: backend)
    monitor.onEvent = { event in
        printError(formatEvent(event))
    }
    var signalSources: [DispatchSourceSignal] = []
    for signalNumber in [SIGINT, SIGTERM] {
        signal(signalNumber, SIG_IGN)
        let source = DispatchSource.makeSignalSource(signal: signalNumber, queue: .global())
        source.setEventHandler { monitor.requestStop() }
        source.resume()
        signalSources.append(source)
    }
    let report = monitor.run(duration: duration)
    if let output, !output.isEmpty {
        do {
            try ReportEncoder.write(report, to: URL(fileURLWithPath: output))
            printError("Report saved: \(output)")
            printError("Verdict: \(report.verdict.code.rawValue)")
            printError(report.verdict.statement)
        } catch {
            printError("Could not write report: \(error.localizedDescription)")
            exit(1)
        }
    } else {
        do {
            let data = try ReportEncoder.encode(report)
            FileHandle.standardOutput.write(data)
            FileHandle.standardOutput.write(Data("\n".utf8))
        } catch {
            printError("Could not encode report: \(error.localizedDescription)")
            exit(1)
        }
    }
}

private let arguments = Array(CommandLine.arguments.dropFirst())
if arguments.isEmpty || arguments.first == "--help" || arguments.first == "-h" {
    printUsage()
    exit(arguments.isEmpty ? 2 : 0)
}
if arguments.first == "--version" {
    print("NetProof \(NetProofConstants.toolVersion)")
    exit(0)
}
requireRoot()
switch arguments.first {
case "list":
    let unknown = arguments.dropFirst().filter { $0 != "--all" }
    if !unknown.isEmpty {
        printError("Unknown list argument: \(unknown[0]). Only --all is supported.")
        exit(2)
    }
    runList(includeAll: arguments.contains("--all"))
case "monitor":
    runMonitor(arguments: arguments.dropFirst())
default:
    printError("Unknown command: \(arguments.first ?? "")")
    printUsage()
    exit(2)
}

import Foundation

public enum ObservationBackendKind: String, Codable, Sendable {
    case openBuildableBPF = "open-bpf"
    case systemExtensionStrict = "system-extension-strict"
}

public enum ObservationBackendAvailability: Equatable, Sendable {
    case available
    case unavailable(String)
}

/// Seam for the layered implementation. The open-buildable BPF backend is shipped here;
/// the System Extension backend is reserved for a separately entitled and notarized build.
public protocol ObservationBackendDescriptor: Sendable {
    var kind: ObservationBackendKind { get }
    var engineDescription: String { get }
    var availability: ObservationBackendAvailability { get }
}

public struct OpenBuildableBPFBackend: ObservationBackendDescriptor {
    public let kind: ObservationBackendKind = .openBuildableBPF
    public let engineDescription = "macOS open-buildable BPF/libpcap + libproc/sysctl"
    public let availability: ObservationBackendAvailability = .available

    public init() {}
}

public struct SystemExtensionStrictBackend: ObservationBackendDescriptor {
    public let kind: ObservationBackendKind = .systemExtensionStrict
    public let engineDescription = "macOS System Extension + Network Extension + Endpoint Security strict mode (reserved)"
    public let availability: ObservationBackendAvailability

    public init() {
        self.availability = .unavailable("System Extension strict mode is reserved but not included in this open-buildable release. It requires Apple-granted Network Extension and Endpoint Security entitlements, Developer ID signing and notarization, and manual user approval. No silent fallback to the weaker backend is performed.")
    }
}

// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "NetProof",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "NetProofCore", targets: ["NetProofCore"]),
        .executable(name: "netproof", targets: ["netproof"]),
        .executable(name: "netproofd", targets: ["netproofd"]),
        .executable(name: "NetProofGUI", targets: ["NetProofGUI"])
    ],
    targets: [
        .target(
            name: "CNetProof",
            path: "Sources/CNetProof",
            publicHeadersPath: "include",
            linkerSettings: [.linkedLibrary("pcap")]
        ),
        .target(
            name: "NetProofCore",
            dependencies: ["CNetProof"],
            path: "Sources/NetProofCore"
        ),
        .executableTarget(
            name: "netproof",
            dependencies: ["NetProofCore"],
            path: "Sources/netproof"
        ),
        .executableTarget(
            name: "netproofd",
            dependencies: ["NetProofCore"],
            path: "Sources/netproofd"
        ),
        .executableTarget(
            name: "NetProofGUI",
            dependencies: ["NetProofCore"],
            path: "Sources/NetProofGUI"
        ),
        .testTarget(
            name: "NetProofCoreTests",
            dependencies: ["NetProofCore"],
            path: "Tests/NetProofCoreTests"
        )
    ]
)

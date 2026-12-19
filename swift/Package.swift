// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "OxigenAuth",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [.library(name: "OxigenAuth", targets: ["OxigenAuth"])],
    targets: [
        .target(name: "OxigenAuth"),
        // Conformance scenario run by tests/security/mobile-sdks.test.ts against a mock issuer.
        .executableTarget(name: "Scenario", dependencies: ["OxigenAuth"]),
    ]
)

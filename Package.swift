// swift-tools-version:5.8
// BIDLogin — native BID (id.broberg.ai) login for iOS. Spec: broberg-id F084.269.
// No third-party dependencies: CryptoKit, AuthenticationServices, Security, Foundation only.
import PackageDescription

let package = Package(
    name: "BIDLogin",
    platforms: [.iOS(.v15), .macOS(.v12)],
    products: [.library(name: "BIDLogin", targets: ["BIDLogin"])],
    dependencies: [],
    targets: [
        .target(name: "BIDLogin"),
        .testTarget(name: "BIDLoginTests", dependencies: ["BIDLogin"]),
    ]
)

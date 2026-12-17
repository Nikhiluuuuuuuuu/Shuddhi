// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "ShuddhiKit",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "ShuddhiKit",
            targets: ["ShuddhiKit"]
        ),
    ],
    targets: [
        .binaryTarget(
            name: "shuddhi_ffiFFI",
            path: "ShuddhiFFI.xcframework"
        ),
        .target(
            name: "ShuddhiKit",
            dependencies: ["shuddhi_ffiFFI"],
            path: "Generated",
            exclude: ["shuddhi_ffiFFI.h", "shuddhi_ffiFFI.modulemap"],
            sources: ["shuddhi_ffi.swift"]
        ),
    ]
)

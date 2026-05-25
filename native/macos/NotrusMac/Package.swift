// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "NotrusMac",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .executable(name: "NotrusMac", targets: ["NotrusMac"])
    ],
    dependencies: [
        .package(url: "https://github.com/stasel/WebRTC.git", exact: "141.0.0")
    ],
    targets: [
        .executableTarget(
            name: "NotrusMac",
            dependencies: [
                .product(name: "WebRTC", package: "WebRTC")
            ],
            path: "Sources",
            resources: [
                .process("Resources")
            ]
        ),
        .testTarget(
            name: "NotrusMacTests",
            dependencies: ["NotrusMac"],
            path: "Tests"
        )
    ]
)

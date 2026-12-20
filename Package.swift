// swift-tools-version: 6.2

import PackageDescription

let package = Package(
    name: "Certificates",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        // an authority of one's own: validated names, requests, issuing and chains
        .library(
            name: "Certificates",
            targets: ["Certificates"]
        ),
    ],
    dependencies: [
        .package(url: "https://github.com/swift-lco/Primitives.git", branch: "master"),
        .package(url: "https://github.com/apple/swift-certificates.git", from: "1.9.0"),
    ],
    targets: [
        .target(
            name: "Certificates",
            dependencies: [
                .product(name: "Primitives", package: "Primitives"),
                .product(name: "X509", package: "swift-certificates"),
            ]
        ),
    ]
)

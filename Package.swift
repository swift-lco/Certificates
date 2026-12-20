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
        // certificates.frame, what servers present, and when to warn about it
        .library(
            name: "CertificateWatch",
            targets: ["CertificateWatch"]
        ),
    ],
    dependencies: [
        .package(url: "https://github.com/swift-lco/Primitives.git", branch: "master"),
        .package(url: "https://github.com/lco-langs/Frame.git", branch: "master"),
        .package(url: "https://github.com/swift-lco/IO.git", branch: "master"),
        .package(url: "https://github.com/swift-lco/Processes.git", branch: "master"),
        .package(url: "https://github.com/swift-lco/Readers.git", branch: "master"),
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
        .target(
            name: "CertificateWatch",
            dependencies: [
                "Certificates",
                .product(name: "Primitives", package: "Primitives"),
                .product(name: "Frame", package: "Frame"),
                .product(name: "Roots", package: "Frame"),
                .product(name: "IO", package: "IO"),
                .product(name: "Processes", package: "Processes"),
                .product(name: "Readers", package: "Readers"),
            ]
        ),
    ]
)

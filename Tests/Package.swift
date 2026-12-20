// swift-tools-version: 6.2

import PackageDescription

let package = Package(
    name: "CertificatesTests",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .executable(name: "t_certificates", targets: ["CertificatesTests"]),
    ],
    dependencies: [
        .package(url: "https://github.com/swift-tooling/TestFlows.git", branch: "master"),
        .package(url: "https://github.com/swift-lco/Processes.git", branch: "master"),
        .package(url: "https://github.com/swift-lco/IO.git", branch: "master"),
        .package(url: "https://github.com/swift-lco/Writers.git", branch: "master"),
        .package(url: "https://github.com/swift-lco/Readers.git", branch: "master"),
        .package(url: "https://github.com/apple/swift-certificates.git", from: "1.9.0"),
        .package(path: ".."),
    ],
    targets: [
        .executableTarget(
            name: "CertificatesTests",
            dependencies: [
                .product(name: "Certificates", package: "Certificates"),
                .product(name: "CertificateWatch", package: "Certificates"),
                .product(name: "TestFlows", package: "TestFlows"),
                .product(name: "Processes", package: "Processes"),
                .product(name: "IO", package: "IO"),
                .product(name: "Writers", package: "Writers"),
                .product(name: "Readers", package: "Readers"),
                .product(name: "X509", package: "swift-certificates"),
            ]
        ),
    ]
)

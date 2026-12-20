import Certificates
import CryptoKit
import Foundation
import Processes
import Readers
import TestFlows
import Writers
import X509

let internalDomain = "internal.example"
let day: TimeInterval = 86_400

func name(_ text: String) throws -> CertificateName { try CertificateName(text) }

/// Starts an hour back, as a real one would, so a slightly slow clock accepts it.
func validity(days: Double) -> Range<Date> {
    let start = Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down) - 3600)
    return start..<start.addingTimeInterval(days * day)
}

/// A root and an issuing authority whose key is in the Secure Enclave where there is one.
struct SampleAuthority {
    let root: CertificateAuthority
    let issuing: CertificateAuthority
    let issuingKey: Certificate.PrivateKey
    let usesSecureEnclave: Bool

    init() throws {
        root = try .root(name: "Sample Root", key: .init(P256.Signing.PrivateKey()), validity: validity(days: 3650))
        usesSecureEnclave = SecureEnclave.isAvailable
        issuingKey = usesSecureEnclave
            ? .init(try SecureEnclave.P256.Signing.PrivateKey())
            : .init(P256.Signing.PrivateKey())
        issuing = try root.issuing(
            name: "Sample Issuing",
            key: issuingKey,
            domains: [CertificateDomain(internalDomain)],
            validity: validity(days: 1825)
        )
    }

    /// Signed with the issuing key directly, past every check in the library: what someone who
    /// got hold of the key could make.
    func forged(
        names: [GeneralName],
        key: Certificate.PublicKey,
        authority: Bool = false,
        issuer: Certificate? = nil,
        signer: Certificate.PrivateKey? = nil
    ) throws -> Certificate {
        let window = validity(days: 30)
        return try Certificate(
            version: .v3,
            serialNumber: .init(),
            publicKey: key,
            notValidBefore: window.lowerBound,
            notValidAfter: window.upperBound,
            issuer: (issuer ?? issuing.certificate).subject,
            subject: DistinguishedName { CommonName(authority ? "Forged Authority" : "forged") },
            extensions: Certificate.Extensions {
                if authority {
                    Critical(BasicConstraints.isCertificateAuthority(maxPathLength: nil))
                    Critical(KeyUsage(keyCertSign: true))
                } else {
                    Critical(BasicConstraints.notCertificateAuthority)
                    Critical(KeyUsage(digitalSignature: true))
                }
                try ExtendedKeyUsage([.serverAuth])
                SubjectAlternativeNames(names)
            },
            issuerPrivateKey: signer ?? issuingKey
        )
    }
}

/// An `openssl` on this machine: the system's LibreSSL and any Homebrew version.
struct OpenSSL: Sendable {
    let path: String
    let version: String

    static func installed() async throws -> [OpenSSL] {
        let paths = ["/usr/bin/openssl"] + ["openssl@3", "openssl@3.5", "openssl@4"].map { "/opt/homebrew/opt/\($0)/bin/openssl" }
        var found: [OpenSSL] = []
        for path in paths where FileManager.default.isExecutableFile(atPath: path) {
            let result = try await ProcessRunner().run(.init(executable: .path(path), arguments: ["version"]))
            found.append(.init(path: path, version: result.stdoutText.trimmingCharacters(in: .whitespacesAndNewlines)))
        }
        return found
    }

    func run(_ arguments: [String]) async throws -> ProcessResult {
        try await ProcessRunner().run(.init(executable: .path(path), arguments: arguments, timeout: .seconds(20)))
    }

    /// Whether a chain to `root` holds, and what openssl said.
    func accepts(_ certificate: URL, through intermediates: URL, root: URL) async throws -> (Bool, String) {
        let result = try await run(["verify", "-CAfile", root.path, "-untrusted", intermediates.path, certificate.path])
        return (result.isSuccess, result.stdoutText + result.stderrText)
    }
}

/// A folder for one test's files.
struct Workspace {
    let folder: URL

    init(_ name: String) {
        folder = FileManager.default.temporaryDirectory
            .appendingPathComponent("t_certificates-\(name)-\(UUID().uuidString)", isDirectory: true)
    }

    func file(_ name: String) -> URL { folder.appendingPathComponent(name) }

    @discardableResult
    func write(_ text: String, to name: String) throws -> URL {
        try FileWriter(file(name)).write(text, options: .overwriteWithoutBackup)
        return file(name)
    }

    @discardableResult
    func write(_ certificates: [Certificate], to name: String) throws -> URL {
        try write(certificates.map { try $0.serializeAsPEM().pemString }.joined(separator: "\n") + "\n", to: name)
    }

    func read(_ name: String) throws -> String { try TextFileReader(file(name)).read().text }

    /// A key and request made by `openssl`, as a server would.
    func request(_ name: String, with openssl: OpenSSL, configuration: String) async throws -> CertificateRequest {
        try write(configuration, to: "\(name).cnf")
        let result = try await openssl.run([
            "req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-config", file("\(name).cnf").path, "-keyout", file("\(name).key").path, "-out", file("\(name).csr").path,
        ])
        try Expect.true(result.isSuccess, "\(openssl.version) makes a request: \(result.stderrText)")
        return try CertificateRequest(pem: read("\(name).csr"))
    }
}

/// Asks for far more than it should get: an authority's powers and names of others.
let greedyRequest = """
[req]
distinguished_name = subject
req_extensions = wishes
prompt = no
[subject]
CN = greedy
[wishes]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign
subjectAltName = DNS:other.internal.example,DNS:bank.example
"""

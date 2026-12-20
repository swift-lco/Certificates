import Certificates
import Foundation
import Frame
import IO
import Primitives
import Readers
import Roots

/// What a server expects to hear before it starts TLS, as `openssl s_client -starttls` names it.
public enum StartTLS: String, Codable, Sendable, Hashable, CaseIterable {
    case postgres
    case smtp
    case imap
}

/// One certificate to look after, as certificates.frame declares it.
public struct DeclaredCertificate: CodableInvariant, Sendable, Hashable {
    public struct Raw: Sendable, Hashable, Codable {
        /// What we call it.
        public var name: String
        /// The machine the file is on, as ssh knows it; this machine without one.
        public var host: String?
        /// The certificate file there. Left out when it can't be read without root.
        public var file: String?
        /// Where it is served, `name:port` or `address:port`.
        public var address: String?
        /// For a server that doesn't start with TLS: `.postgres`, `.smtp` or `.imap`.
        public var starttls: StartTLS?
        /// Names it has to be valid for; the first is the one asked for at `address`.
        public var names: [CertificateName]
        /// Without one it is only looked at, never renewed.
        public var renewal: CertificateRenewal?

        public init(
            name: String,
            host: String? = nil,
            file: String? = nil,
            address: String? = nil,
            starttls: StartTLS? = nil,
            names: [CertificateName],
            renewal: CertificateRenewal? = nil
        ) {
            self.name = name
            self.host = host
            self.file = file
            self.address = address
            self.starttls = starttls
            self.names = names
            self.renewal = renewal
        }
    }

    public typealias Error = DeclaredCertificateError

    public let raw: Raw

    public init(
        _ raw: Raw
    ) throws(DeclaredCertificateError) {
        guard !raw.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw .unnamed
        }
        guard !raw.names.isEmpty else {
            throw .withoutNames(raw.name)
        }
        guard raw.file != nil || raw.address != nil else {
            throw .nowhere(raw.name)
        }
        if let file = raw.file, !file.hasPrefix("/") {
            throw .relativeFile(raw.name, file)
        }
        if let address = raw.address {
            let parts = address.split(separator: ":", omittingEmptySubsequences: false)
            guard parts.count == 2, !parts[0].isEmpty, !parts[0].hasPrefix("-"), let port = UInt16(parts[1]), port > 0 else {
                throw .invalidAddress(raw.name, address)
            }
        }
        if let renewal = raw.renewal {
            guard renewal.isValid else {
                throw .invalidFolder(raw.name, renewal.folder)
            }
            // a renewal is only done once the server is seen to serve it
            guard raw.address != nil else {
                throw .renewalWithoutAddress(raw.name)
            }
        }
        self.raw = raw
    }

    public var name: String { raw.name }
    public var host: String? { raw.host }
    public var file: String? { raw.file }
    public var address: String? { raw.address }
    public var starttls: StartTLS? { raw.starttls }
    public var names: [CertificateName] { raw.names }
    public var renewal: CertificateRenewal? { raw.renewal }

    /// The name to ask for when connecting: a server picks its certificate by it.
    public var serverName: String {
        names.first { !$0.isWildcard }?.raw ?? "any" + names[0].raw.dropFirst()
    }
}

public enum DeclaredCertificateError: Error, LocalizedError, CustomStringConvertible, Sendable, Equatable {
    case unnamed
    case withoutNames(String)
    case nowhere(String)
    case relativeFile(String, String)
    case invalidAddress(String, String)
    case invalidFolder(String, String)
    case renewalWithoutAddress(String)

    public var description: String {
        switch self {
        case .unnamed: "A certificate needs a .name"
        case .withoutNames(let name): "\(name): .names must hold at least one name"
        case .nowhere(let name): "\(name): needs a .file, an .address or both"
        case .relativeFile(let name, let file): "\(name): .file must be a full path, got \(file)"
        case .invalidAddress(let name, let address): "\(name): .address is host:port, got \(address)"
        case .invalidFolder(let name, let folder): "\(name): .folder has only a-z, 0-9 and -, got \(folder)"
        case .renewalWithoutAddress(let name): "\(name): needs an .address to be renewed, to see that the new one is served"
        }
    }

    public var errorDescription: String? { description }
}

/// `.config/certificates/certificates.frame`:
///
///     import Certificates;
///
///     let certificates: Certificates = .{
///         .due = 45,
///         .certificates = [
///             .{
///                 .name = "web",
///                 .host = "server",
///                 .file = "/etc/ssl/web.crt",
///                 .address = "web.example.internal:443",
///                 .names = ["web.example.internal"],
///             },
///         ],
///     };
public struct CertificatesFile: CodableInvariant, Sendable, Hashable {
    public struct Raw: Sendable, Hashable, Codable {
        /// A certificate needs attention this many days before it ends.
        public var due: Int
        /// How many days a renewed certificate lasts; without it 90, or twice `due` when that is more.
        public var lifetime: Int?
        public var certificates: [DeclaredCertificate]

        public init(due: Int, lifetime: Int? = nil, certificates: [DeclaredCertificate]) {
            self.due = due
            self.lifetime = lifetime
            self.certificates = certificates
        }
    }

    public typealias Error = CertificatesFileError

    public static let location = RootLocation.config("certificates")
    public static let fileName = "certificates.frame"
    public static let environment = Frame.Environment([
        Frame.Module("Certificates", types: [.decodable(CertificatesFile.self, named: "Certificates")]),
    ])

    public let raw: Raw

    public init(
        _ raw: Raw
    ) throws(CertificatesFileError) {
        guard raw.due >= 0 else {
            throw .negativeDue(raw.due)
        }
        for days in [raw.lifetime] + raw.certificates.map({ $0.renewal?.days }) {
            guard let days else { continue }
            guard days > raw.due else { throw .shortLifetime(days, due: raw.due) }
            guard days <= CertificateRenewal.longest else { throw .longLifetime(days) }
        }
        var seen: Set<String> = []
        for certificate in raw.certificates where !seen.insert(certificate.name).inserted {
            throw .duplicate(certificate.name)
        }
        self.raw = raw
    }

    public static let standardLifetime = 90

    public var due: Int { raw.due }
    public var lifetime: Int { raw.lifetime ?? max(Self.standardLifetime, raw.due * 2) }
    public var certificates: [DeclaredCertificate] { raw.certificates }

    /// The file in the first root that has one, home first.
    public static func load(
        roots: RootSet = Roots.load()
    ) throws -> CertificatesFile {
        for (_, directory) in roots.existing(location) {
            let file = directory.appendingPathComponent(fileName)
            if FileSystem.default.exists(file) {
                return try parse(TextFileReader(file).read().text, file: file)
            }
        }
        throw CertificatesFileError.missing(roots.privateRoot.url(location).appendingPathComponent(fileName).path)
    }

    public static func parse(
        _ source: String,
        file: URL
    ) throws -> CertificatesFile {
        let document = try Frame.parse(source, filePath: file.path)
        let problems = Frame.problems(in: document, environment: environment)
        guard problems.isEmpty else {
            throw CertificatesFileError.invalid(problems.map { "\(file.path):\($0.located(in: source).description)" })
        }
        guard document.binding(named: "certificates")?.type?.components.last == "Certificates" else {
            throw CertificatesFileError.missingBinding(file.path)
        }
        return try document.decode(CertificatesFile.self, binding: "certificates")
    }
}

// MARK: - only watching

public extension CertificatesFile {
    /// The certificates with an `.address`, for a program that only looks at what is served.
    ///
    /// It reads just the names and addresses. How a certificate is renewed is nothing to it, so a
    /// list that says something new about that is still watched by an older program.
    static func watched(
        roots: RootSet = Roots.load()
    ) throws -> [DeclaredCertificate] {
        for (_, directory) in roots.existing(location) {
            let file = directory.appendingPathComponent(fileName)
            if FileSystem.default.exists(file) {
                return try watched(in: TextFileReader(file).read().text, file: file)
            }
        }
        throw CertificatesFileError.missing(roots.privateRoot.url(location).appendingPathComponent(fileName).path)
    }

    static func watched(
        in source: String,
        file: URL
    ) throws -> [DeclaredCertificate] {
        let document = try Frame.parse(source, filePath: file.path)
        guard document.binding(named: "certificates")?.type?.components.last == "Certificates" else {
            throw CertificatesFileError.missingBinding(file.path)
        }
        let seen = try document.decode(Watched.self, binding: "certificates", using: .init(unknownFields: .ignore))
        return try seen.certificates.filter { $0.address != nil }.map {
            try DeclaredCertificate(.init(name: $0.name, address: $0.address, starttls: $0.starttls, names: $0.names))
        }
    }

    private struct Watched: Decodable {
        struct Entry: Decodable {
            let name: String
            let address: String?
            let starttls: StartTLS?
            let names: [CertificateName]
        }

        let certificates: [Entry]
    }
}

public enum CertificatesFileError: Error, LocalizedError, CustomStringConvertible, Sendable, Equatable {
    case missing(String)
    case missingBinding(String)
    case invalid([String])
    case negativeDue(Int)
    case shortLifetime(Int, due: Int)
    case longLifetime(Int)
    case duplicate(String)

    public var description: String {
        switch self {
        case .missing(let path): "There is no \(path) yet; it declares the certificates to look after"
        case .missingBinding(let path): "\(path) must declare `let certificates: Certificates`"
        case .invalid(let problems): problems.joined(separator: "\n")
        case .negativeDue(let days): ".due is a number of days before the end, got \(days)"
        case .shortLifetime(let days, let due): "A lifetime of \(days) days must be longer than .due (\(due)), or every certificate is due at once"
        case .longLifetime(let days): "A certificate of \(days) days is refused by Apple's devices; the longest is \(CertificateRenewal.longest)"
        case .duplicate(let name): "More than one certificate is called '\(name)'"
        }
    }

    public var errorDescription: String? { description }
}

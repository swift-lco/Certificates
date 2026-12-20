import Foundation

/// How a certificate is renewed: `.renewal = .{ .folder = "web", .service = .nginx }`.
public struct CertificateRenewal: Sendable, Hashable, Codable {
    /// What has to read the new certificate.
    public enum Service: String, Sendable, Hashable, Codable, CaseIterable {
        case nginx
        case postgresql
        /// A device that can't run `certs-install`: the key and certificate are made on the
        /// machine that issues, and someone puts them in place.
        case by_hand
        /// Nothing is checked or reloaded.
        case none
    }

    /// Its folder on the machine, under `/etc/certs`: `a-z`, `0-9` and `-`, at most 64.
    public let folder: String
    public let service: Service
    /// How many days it lasts, when that isn't what `.lifetime` says for all.
    public let days: Int?

    public init(folder: String, service: Service, days: Int? = nil) {
        self.folder = folder
        self.service = service
        self.days = days
    }

    /// Apple's devices refuse a server's certificate that lasts longer.
    public static let longest = 825

    var isValid: Bool {
        (1...64).contains(folder.utf8.count) && !folder.hasPrefix("-")
            && folder.unicodeScalars.allSatisfy { ("a"..."z").contains($0) || ("0"..."9").contains($0) || $0 == "-" }
    }
}

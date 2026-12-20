import Foundation

/// How a certificate is renewed: `.renewal = .{ .folder = "web", .service = .nginx }`.
public struct CertificateRenewal: Sendable, Hashable, Codable {
    /// What has to read the new certificate.
    public enum Service: String, Sendable, Hashable, Codable, CaseIterable {
        case nginx
        case postgresql
        /// Nothing is checked or reloaded.
        case none
    }

    /// Its folder on the machine, under `/etc/certs`: `a-z`, `0-9` and `-`, at most 64.
    public let folder: String
    public let service: Service

    public init(folder: String, service: Service) {
        self.folder = folder
        self.service = service
    }

    var isValid: Bool {
        (1...64).contains(folder.utf8.count) && !folder.hasPrefix("-")
            && folder.unicodeScalars.allSatisfy { ("a"..."z").contains($0) || ("0"..."9").contains($0) || $0 == "-" }
    }
}

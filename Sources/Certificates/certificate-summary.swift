import Foundation
import SwiftASN1
import X509

/// What matters about an existing certificate, whoever issued it: the names it is for, when it
/// ends and which one it is.
public struct CertificateSummary: Codable, Sendable, Hashable {
    /// The DNS names it is valid for, as written; empty for an old certificate that only has a
    /// common name, which browsers and most clients no longer look at.
    public let names: [String]
    public let subject: String
    /// The subject's common name, lowercase. Clients that still look at it do so only when there
    /// are no `names`.
    public let commonName: String?
    public let issuer: String
    /// Lowercase hexadecimal; together with the issuer it identifies the certificate.
    public let serial: String
    public let begins: Date
    public let ends: Date

    /// The first certificate in `text`, such as a server's own in a chain. Other text around
    /// it, as `openssl s_client` prints, is skipped.
    public init(
        pem text: String
    ) throws(CertificateSummaryError) {
        guard let start = text.range(of: "-----BEGIN CERTIFICATE-----"),
              let end = text.range(of: "-----END CERTIFICATE-----", range: start.upperBound..<text.endIndex)
        else {
            throw .absent
        }
        do {
            self.init(try Certificate(pemEncoded: String(text[start.lowerBound..<end.upperBound])))
        } catch {
            throw .unreadable("\(error)")
        }
    }

    public init(
        _ certificate: Certificate
    ) {
        let alternatives = (try? certificate.extensions.subjectAlternativeNames) ?? nil
        names = (alternatives ?? .init()).compactMap { name in
            if case .dnsName(let text) = name { return text.lowercased() }
            return nil
        }
        subject = certificate.subject.description
        commonName = certificate.subject.lazy.joined()
            .first { $0.type == .RDNAttributeType.commonName }
            .map { String(describing: $0.value).lowercased() }
        issuer = certificate.issuer.description
        serial = certificate.serialNumber.bytes.map { String(format: "%02x", $0) }.joined()
        begins = certificate.notValidBefore
        ends = certificate.notValidAfter
    }

    /// Whole days until it ends; negative once it has.
    public func days(
        from now: Date
    ) -> Int {
        Int((ends.timeIntervalSince(now) / 86_400).rounded(.down))
    }

    /// Whether it is valid for `name`. A wildcard in it stands for exactly one label; a wildcard
    /// asked for is covered only by the same wildcard.
    public func covers(
        _ name: CertificateName
    ) -> Bool {
        if names.contains(name.raw) {
            return true
        }
        guard !name.isWildcard, let dot = name.raw.firstIndex(of: ".") else {
            return false
        }
        return names.contains("*" + name.raw[dot...])
    }
}

public enum CertificateSummaryError: Error, LocalizedError, Sendable, Equatable {
    case absent
    case unreadable(String)

    public var errorDescription: String? {
        switch self {
        case .absent:
            return "There is no certificate in it"
        case .unreadable(let reason):
            return "The certificate can't be read: \(reason)"
        }
    }
}

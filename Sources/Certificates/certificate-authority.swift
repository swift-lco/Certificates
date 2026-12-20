import Foundation
import SwiftASN1
import X509

/// A certificate with the key that signs for it: a root, or an issuing authority under one.
///
/// The root is used rarely and kept offline; it signs an issuing authority, which signs the
/// certificates machines serve. An issuing authority can't create further authorities and can
/// only issue for its domains: both are in its certificate, so whoever checks a chain enforces
/// them too, not only this code.
public struct CertificateAuthority: Sendable {
    public let certificate: Certificate
    /// The authorities between this one and its root, nearest first, the root left out.
    public let intermediates: [Certificate]
    /// What it may issue for; nil for a root, which only signs authorities.
    public let domains: [CertificateDomain]?

    private let key: Certificate.PrivateKey

    private init(
        certificate: Certificate,
        intermediates: [Certificate],
        domains: [CertificateDomain]?,
        key: Certificate.PrivateKey
    ) {
        self.certificate = certificate
        self.intermediates = intermediates
        self.domains = domains
        self.key = key
    }

    /// An authority made earlier, from its saved certificate and key.
    ///
    /// What it may issue for is read from the certificate, never given here.
    public init(
        certificate: Certificate,
        key: Certificate.PrivateKey
    ) throws {
        guard certificate.publicKey == key.publicKey else {
            throw CertificateAuthorityError.otherKey
        }
        guard case .isCertificateAuthority = try certificate.extensions.basicConstraints else {
            throw CertificateAuthorityError.notAuthority
        }
        if certificate.issuer == certificate.subject,
           certificate.publicKey.isValidSignature(certificate.signature, for: certificate) {
            self.init(certificate: certificate, intermediates: [], domains: nil, key: key)
            return
        }
        let domains = try (certificate.extensions.nameConstraints?.permittedSubtrees ?? []).compactMap { name in
            if case .dnsName(let domain) = name { return try CertificateDomain(domain) }
            return nil
        }
        guard !domains.isEmpty else {
            throw CertificateAuthorityError.noDomains
        }
        self.init(certificate: certificate, intermediates: [certificate], domains: domains, key: key)
    }

    /// A self-signed root.
    public static func root(
        name: String,
        key: Certificate.PrivateKey,
        validity: Range<Date>
    ) throws -> CertificateAuthority {
        let subject = try DistinguishedName { CommonName(name) }
        let identifier = SubjectKeyIdentifier(hash: key.publicKey)
        let certificate = try Certificate(
            version: .v3,
            serialNumber: .init(),
            publicKey: key.publicKey,
            notValidBefore: validity.lowerBound,
            notValidAfter: validity.upperBound,
            issuer: subject,
            subject: subject,
            extensions: Certificate.Extensions {
                Critical(BasicConstraints.isCertificateAuthority(maxPathLength: 1))
                Critical(KeyUsage(keyCertSign: true, cRLSign: true))
                identifier
            },
            issuerPrivateKey: key
        )
        return CertificateAuthority(certificate: certificate, intermediates: [], domains: nil, key: key)
    }

    /// An authority under this root that issues for `domains` and nothing else.
    public func issuing(
        name: String,
        key issuingKey: Certificate.PrivateKey,
        domains: [CertificateDomain],
        validity: Range<Date>
    ) throws -> CertificateAuthority {
        guard self.domains == nil else {
            throw CertificateAuthorityError.notRoot
        }
        guard !domains.isEmpty else {
            throw CertificateAuthorityError.noDomains
        }
        try requireWithin(validity)
        let identifier = SubjectKeyIdentifier(hash: issuingKey.publicKey)
        let issued = try Certificate(
            version: .v3,
            serialNumber: .init(),
            publicKey: issuingKey.publicKey,
            notValidBefore: validity.lowerBound,
            notValidAfter: validity.upperBound,
            issuer: certificate.subject,
            subject: DistinguishedName { CommonName(name) },
            extensions: Certificate.Extensions {
                Critical(BasicConstraints.isCertificateAuthority(maxPathLength: 0))
                Critical(KeyUsage(keyCertSign: true, cRLSign: true))
                Critical(
                    // names only: every address is excluded, or an address would go unchecked
                    NameConstraints(
                        permittedDNSDomains: domains.map(\.raw),
                        excludedIPRanges: [
                            ASN1OctetString(contentBytes: ArraySlice(repeating: 0, count: 8)),
                            ASN1OctetString(contentBytes: ArraySlice(repeating: 0, count: 32)),
                        ]
                    )
                )
                identifier
                AuthorityKeyIdentifier(keyIdentifier: SubjectKeyIdentifier(hash: key.publicKey).keyIdentifier)
            },
            issuerPrivateKey: key
        )
        return CertificateAuthority(
            certificate: issued,
            intermediates: [issued],
            domains: domains,
            key: issuingKey
        )
    }

    /// A certificate for the request's key, for exactly `names`, to serve with and to identify
    /// itself with as a client.
    public func issue(
        for request: CertificateRequest,
        names: [CertificateName],
        validity: Range<Date>
    ) throws -> IssuedCertificate {
        guard let domains else {
            throw CertificateAuthorityError.rootDoesNotIssue
        }
        guard let first = names.first else {
            throw CertificateAuthorityError.noNames
        }
        if let outside = names.first(where: { name in !domains.contains { $0.contains(name) } }) {
            throw CertificateAuthorityError.outsideDomains(outside, domains: domains)
        }
        try requireWithin(validity)
        let issued = try Certificate(
            version: .v3,
            serialNumber: .init(),
            publicKey: request.publicKey,
            notValidBefore: validity.lowerBound,
            notValidAfter: validity.upperBound,
            issuer: certificate.subject,
            // a common name holds at most 64 characters; the names that count are below
            subject: DistinguishedName { CommonName(String(first.raw.prefix(64))) },
            extensions: Certificate.Extensions {
                Critical(BasicConstraints.notCertificateAuthority)
                Critical(KeyUsage(digitalSignature: true))
                try ExtendedKeyUsage([.serverAuth, .clientAuth])
                SubjectAlternativeNames(names.map { .dnsName($0.raw) })
                SubjectKeyIdentifier(hash: request.publicKey)
                AuthorityKeyIdentifier(keyIdentifier: SubjectKeyIdentifier(hash: key.publicKey).keyIdentifier)
            },
            issuerPrivateKey: key
        )
        return IssuedCertificate(certificate: issued, intermediates: intermediates)
    }

    /// Nothing outlives what signed it: a chain is only valid while every part is.
    private func requireWithin(
        _ validity: Range<Date>
    ) throws {
        // in whole seconds: a certificate drops the rest, so two equal ends could seem to differ
        func seconds(_ date: Date) -> Double { date.timeIntervalSince1970.rounded(.down) }
        guard !validity.isEmpty,
              seconds(validity.lowerBound) >= seconds(certificate.notValidBefore),
              seconds(validity.upperBound) <= seconds(certificate.notValidAfter)
        else {
            throw CertificateAuthorityError.outlivesAuthority(until: certificate.notValidAfter)
        }
    }
}

/// A machine's certificate and the authorities a server sends along with it.
public struct IssuedCertificate: Sendable {
    public let certificate: Certificate
    public let intermediates: [Certificate]

    /// What a server serves: its certificate first, then each issuing authority. The root isn't
    /// in it, because whoever connects must already trust that one.
    public func chain() throws -> String {
        try ([certificate] + intermediates)
            .map { try $0.serializeAsPEM().pemString }
            .joined(separator: "\n") + "\n"
    }
}

public enum CertificateAuthorityError: Error, LocalizedError, Sendable, Equatable {
    case notRoot
    case notAuthority
    case otherKey
    case rootDoesNotIssue
    case noDomains
    case noNames
    case outsideDomains(CertificateName, domains: [CertificateDomain])
    case outlivesAuthority(until: Date)

    public var errorDescription: String? {
        switch self {
        case .notRoot:
            return "Only a root can sign an issuing authority"
        case .notAuthority:
            return "That certificate isn't an authority's"
        case .otherKey:
            return "The key doesn't belong to that certificate"
        case .rootDoesNotIssue:
            return "A root only signs issuing authorities; issue certificates with one of those"
        case .noDomains:
            return "An issuing authority needs at least one domain"
        case .noNames:
            return "A certificate needs at least one name"
        case .outsideDomains(let name, let domains):
            return "\(name) is outside what this authority issues for: \(domains.map(\.raw).joined(separator: ", "))"
        case .outlivesAuthority(let until):
            return "The certificate must fall within its authority's own validity, which ends \(until.formatted(.iso8601))"
        }
    }
}

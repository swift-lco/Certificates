import Foundation
import Primitives

/// A DNS name a certificate is valid for: `web.example.internal`, or `*.example.internal` for
/// every name one label deeper. Stored lowercase; a wildcard is only ever the whole first label.
public struct CertificateName: CodableInvariant, Sendable, Hashable, Comparable, CustomStringConvertible {
    public let raw: String

    public init(_ raw: String) throws(InvarianceFailure) {
        let lowered = raw.lowercased()
        try Invariance([
            .length.min(1),
            .length.max(253),
            .predicate(
                where: { value in
                    var labels = value.split(separator: ".", omittingEmptySubsequences: false)
                    if labels.count > 2, labels.first == "*" { labels.removeFirst() }
                    return labels.allSatisfy(CertificateCharacters.label)
                },
                on_failure: { _ in InvarianceViolation(CertificateNameViolation.name) }
            ),
        ]).require(lowered)
        self.raw = lowered
    }

    public var isWildcard: Bool { raw.hasPrefix("*.") }

    public var description: String { raw }

    public static func < (lhs: Self, rhs: Self) -> Bool { lhs.raw < rhs.raw }
}

/// A domain an authority may issue for: the domain itself and everything below it.
public struct CertificateDomain: CodableInvariant, Sendable, Hashable, Comparable, CustomStringConvertible {
    public let raw: String

    public init(_ raw: String) throws(InvarianceFailure) {
        let lowered = raw.lowercased()
        try Invariance([
            .length.min(1),
            .length.max(253),
            .predicate(
                where: { value in
                    value.split(separator: ".", omittingEmptySubsequences: false).allSatisfy(CertificateCharacters.label)
                },
                on_failure: { _ in InvarianceViolation(CertificateNameViolation.domain) }
            ),
        ]).require(lowered)
        self.raw = lowered
    }

    public func contains(_ name: CertificateName) -> Bool {
        let host = name.isWildcard ? String(name.raw.dropFirst(2)) : name.raw
        return host == raw || host.hasSuffix("." + raw)
    }

    public var description: String { raw }

    public static func < (lhs: Self, rhs: Self) -> Bool { lhs.raw < rhs.raw }
}

enum CertificateCharacters {
    /// One DNS label: 1 to 63 of `a-z`, `0-9` and `-`, no `-` at either end.
    static func label(_ label: Substring) -> Bool {
        guard (1...63).contains(label.utf8.count), label.first != "-", label.last != "-" else { return false }
        return label.unicodeScalars.allSatisfy {
            ("a"..."z").contains($0) || ("0"..."9").contains($0) || $0 == "-"
        }
    }
}

enum CertificateNameViolation: InvarianceReason {
    case name
    case domain

    var code: InvarianceCode {
        switch self {
        case .name: .custom("certificates.name")
        case .domain: .custom("certificates.domain")
        }
    }

    var message: String {
        switch self {
        case .name:
            "A certificate name is a DNS name of letters, digits and -, optionally with * as its whole first label."
        case .domain:
            "A domain is a DNS name of letters, digits and -, without a wildcard."
        }
    }
}

import Certificates
import CryptoKit
import Foundation
import TestFlows
import X509

extension CertificatesFlowSuite {
    static var namesFlow: TestFlow {
        TestFlow("names", tags: ["names"]) {
            Step("names are lowercased; a wildcard is only the whole first label") {
                try Expect.equal(try name("Web.Internal.Example").raw, "web.internal.example", "lowercase")
                try Expect.true(try name("*.internal.example").isWildcard, "wildcard")
                for bad in ["", "*", "*.example", "a.*.example", "w*.internal.example", "-a.example", "a..example", "a.example.", "a b.example", "1.2.3.4/8"] {
                    try Expect.throwsError("rejects '\(bad)'") { _ = try name(bad) }
                }
            }

            Step("a domain holds itself and what is below it, not what only ends alike") {
                let domain = try CertificateDomain(internalDomain)
                for inside in ["internal.example", "web.internal.example", "a.b.internal.example", "*.internal.example"] {
                    try Expect.true(domain.contains(try name(inside)), inside)
                }
                for outside in ["example.com", "notinternal.example", "internal.example.com"] {
                    try Expect.true(!domain.contains(try name(outside)), outside)
                }
                try Expect.throwsError("no wildcard domain") { _ = try CertificateDomain("*.internal.example") }
            }
        }
    }

    static var requestFlow: TestFlow {
        TestFlow("request", tags: ["request"]) {
            Step("a request signed by another key is refused") {
                let key = Certificate.PrivateKey(P256.Signing.PrivateKey())
                let other = Certificate.PrivateKey(P256.Signing.PrivateKey())
                let subject = try DistinguishedName { CommonName("node") }
                let honest = try CertificateSigningRequest(
                    version: .v1, subject: subject, privateKey: key, attributes: .init(), signatureAlgorithm: .ecdsaWithSHA256
                )
                try Expect.equal(try CertificateRequest(pem: honest.serializeAsPEM().pemString).publicKey, key.publicKey, "own key")

                let swapped = try CertificateSigningRequest(
                    version: .v1, subject: subject, publicKey: other.publicKey, attributes: .init(),
                    signatureAlgorithm: honest.signatureAlgorithm, signature: honest.signature
                )
                do {
                    _ = try CertificateRequest(pem: swapped.serializeAsPEM().pemString)
                    try Expect.true(false, "a swapped key is refused")
                } catch let error as CertificateRequestError {
                    try Expect.equal(error, .unproven, "unproven")
                }
                try Expect.throwsError("not a request") { _ = try CertificateRequest(pem: "hello") }
            }
        }
    }

    static var policyFlow: TestFlow {
        TestFlow("policy", tags: ["policy"]) {
            Step("an authority refuses what it may not issue") {
                let sample = try SampleAuthority()
                let key = Certificate.PrivateKey(P256.Signing.PrivateKey())
                let request = try CertificateRequest(
                    pem: CertificateSigningRequest(
                        version: .v1, subject: DistinguishedName { CommonName("node") }, privateKey: key,
                        attributes: .init(), signatureAlgorithm: .ecdsaWithSHA256
                    ).serializeAsPEM().pemString
                )
                let web = try name("web.internal.example")
                try Expect.throwsError("outside name") {
                    _ = try sample.issuing.issue(for: request, names: [web, name("bank.example")], validity: validity(days: 90))
                }
                try Expect.throwsError("no names") { _ = try sample.issuing.issue(for: request, names: [], validity: validity(days: 90)) }
                try Expect.throwsError("outlives the authority") {
                    _ = try sample.issuing.issue(for: request, names: [web], validity: validity(days: 2000))
                }
                try Expect.throwsError("a root doesn't issue") {
                    _ = try sample.root.issue(for: request, names: [web], validity: validity(days: 90))
                }
                try Expect.throwsError("an issuing authority makes no authorities") {
                    _ = try sample.issuing.issuing(name: "Next", key: key, domains: [CertificateDomain(internalDomain)], validity: validity(days: 90))
                }
                // made again from what was saved, it has the same powers and no more
                let restored = try CertificateAuthority(certificate: sample.issuing.certificate, key: sample.issuingKey)
                try Expect.equal(restored.domains, sample.issuing.domains, "its domains come from its certificate")
                try Expect.equal(
                    try restored.issue(for: request, names: [web], validity: validity(days: 90)).intermediates, [sample.issuing.certificate],
                    "it sends itself along"
                )
                try Expect.throwsError("restored, still not outside its domain") {
                    _ = try restored.issue(for: request, names: [name("bank.example")], validity: validity(days: 90))
                }
                try Expect.throwsError("another key") { _ = try CertificateAuthority(certificate: sample.issuing.certificate, key: key) }
                let leaf = try sample.issuing.issue(for: request, names: [web], validity: validity(days: 90)).certificate
                try Expect.throwsError("a server's certificate is no authority") { _ = try CertificateAuthority(certificate: leaf, key: key) }
                for tenth in 0..<10 {
                    let start = Date(timeIntervalSince1970: 1_800_000_000 + Double(tenth) / 10)
                    let part = start..<start.addingTimeInterval(86_400)
                    let short = try CertificateAuthority.root(name: "Short", key: key, validity: part)
                    _ = try short.issuing(name: "Same", key: sample.issuingKey, domains: [CertificateDomain(internalDomain)], validity: part)
                    try Expect.throwsError("a second longer, from .\(tenth)") {
                        _ = try short.issuing(
                            name: "Longer", key: sample.issuingKey, domains: [CertificateDomain(internalDomain)],
                            validity: start..<part.upperBound.addingTimeInterval(1)
                        )
                    }
                }

                let issued = try sample.issuing.issue(for: request, names: [web], validity: validity(days: 90))
                try Expect.equal(issued.chain().components(separatedBy: "BEGIN CERTIFICATE").count, 3, "own certificate and the issuing one")
            }
        }
    }
}

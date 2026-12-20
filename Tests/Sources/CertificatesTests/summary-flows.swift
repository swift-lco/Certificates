import Certificates
import CryptoKit
import Foundation
import TestFlows
import X509

extension CertificatesFlowSuite {
    static var summaryFlow: TestFlow {
        TestFlow("summary", tags: ["summary"]) {
            Step("the first certificate of a chain is read, with text around it") {
                let sample = try SampleAuthority()
                let key = Certificate.PrivateKey(P256.Signing.PrivateKey())
                let request = try CertificateRequest(
                    pem: CertificateSigningRequest(
                        version: .v1, subject: DistinguishedName { CommonName("node") }, privateKey: key,
                        attributes: .init(), signatureAlgorithm: .ecdsaWithSHA256
                    ).serializeAsPEM().pemString
                )
                let window = validity(days: 90)
                let issued = try sample.issuing.issue(
                    for: request, names: [name("web.internal.example"), name("*.sites.internal.example")], validity: window
                )
                let summary = try CertificateSummary(pem: "CONNECTED(00000005)\n---\n" + issued.chain() + "---\nDONE\n")
                try Expect.equal(summary.names, ["web.internal.example", "*.sites.internal.example"], "names")
                try Expect.equal(summary, CertificateSummary(issued.certificate), "the first one")
                try Expect.true(summary.issuer.contains("Sample Issuing"), "issuer")
                try Expect.equal(summary.ends, window.upperBound, "ends")

                try Expect.true(summary.covers(try name("web.internal.example")), "its own name")
                try Expect.true(summary.covers(try name("a.sites.internal.example")), "one label under the wildcard")
                try Expect.true(summary.covers(try name("*.sites.internal.example")), "the same wildcard")
                for other in ["a.b.sites.internal.example", "sites.internal.example", "mail.internal.example", "*.internal.example"] {
                    try Expect.true(try !summary.covers(name(other)), "not \(other)")
                }
            }

            Step("days count down whole days and go below zero") {
                let window = validity(days: 10)
                let root = try CertificateAuthority.root(name: "Short", key: .init(P256.Signing.PrivateKey()), validity: window)
                let summary = CertificateSummary(root.certificate)
                try Expect.equal(summary.days(from: window.upperBound.addingTimeInterval(-day)), 1, "one day")
                try Expect.equal(summary.days(from: window.upperBound.addingTimeInterval(-3600)), 0, "the last hour")
                try Expect.equal(summary.days(from: window.upperBound.addingTimeInterval(3600)), -1, "ended")
                try Expect.equal(summary.names, [], "no names")
                try Expect.equal(summary.commonName, "short", "only a common name")
            }

            Step("text without a certificate says so") {
                do {
                    _ = try CertificateSummary(pem: "connect: Connection refused")
                    try Expect.true(false, "nothing to read")
                } catch let error as CertificateSummaryError {
                    try Expect.equal(error, .absent, "absent")
                }
            }
        }
    }
}

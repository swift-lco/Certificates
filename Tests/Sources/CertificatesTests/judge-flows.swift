import Certificates
import CryptoKit
import Foundation
import IO
import Security
import SwiftASN1
import TestFlows
import X509

/// Other software decides whether a certificate is good, so other software judges these.
extension CertificatesFlowSuite {
    static var judgesFlow: TestFlow {
        TestFlow("openssl", tags: ["openssl", "interoperability"]) {
            Step("every openssl here accepts what is issued and refuses what the issuing key could forge") {
                let sample = try SampleAuthority()
                print("    issuing key in the Secure Enclave: \(sample.usesSecureEnclave)")
                let judges = try await OpenSSL.installed()
                try Expect.true(!judges.isEmpty, "there is an openssl to ask")

                for judge in judges {
                    print("    \(judge.version)")
                    let space = Workspace("openssl")
                    defer { try? FileSystem.default.remove(space.folder) }
                    let root = try space.write([sample.root.certificate], to: "root.pem")
                    let issuing = try space.write([sample.issuing.certificate], to: "issuing.pem")

                    let request = try await space.request("node", with: judge, configuration: greedyRequest)
                    let issued = try sample.issuing.issue(
                        for: request,
                        names: [name("web.internal.example"), name("*.sites.internal.example")],
                        validity: validity(days: 90)
                    )
                    let good = try space.write([issued.certificate], to: "good.pem")
                    let (accepted, said) = try await judge.accepts(good, through: issuing, root: root)
                    try Expect.true(accepted, "\(judge.version) accepts it: \(said)")

                    let text = try await judge.run(["x509", "-in", good.path, "-noout", "-text"]).stdoutText
                    try Expect.true(text.contains("DNS:web.internal.example") && text.contains("DNS:*.sites.internal.example"), "the given names")
                    try Expect.true(!text.contains("bank.example") && !text.contains("other.internal"), "none of the requested names")
                    try Expect.true(text.contains("CA:FALSE") && !text.contains("CA:TRUE"), "not an authority, though it asked")

                    // the control: made the same way as the forgeries below, only with an allowed name,
                    // so what is refused there is refused for its name and not for how it was made
                    let key = request.publicKey
                    let control = try space.write([sample.forged(names: [.dnsName("web.internal.example")], key: key)], to: "control.pem")
                    let (tookControl, controlSaid) = try await judge.accepts(control, through: issuing, root: root)
                    try Expect.true(tookControl, "\(judge.version) accepts the control: \(controlSaid)")

                    let outside = try space.write([sample.forged(names: [.dnsName("bank.example")], key: key)], to: "outside.pem")
                    let (tookOutside, outsideSaid) = try await judge.accepts(outside, through: issuing, root: root)
                    try Expect.true(!tookOutside, "\(judge.version) refuses a name outside the domain: \(outsideSaid)")
                    try Expect.true(outsideSaid.contains("permitted subtree violation"), "because of the domain: \(outsideSaid)")

                    let address = try space.write(
                        [sample.forged(names: [.ipAddress(ASN1OctetString(contentBytes: [10, 0, 0, 1]))], key: key)], to: "address.pem"
                    )
                    let (tookAddress, addressSaid) = try await judge.accepts(address, through: issuing, root: root)
                    try Expect.true(!tookAddress, "\(judge.version) refuses an address: \(addressSaid)")
                    try Expect.true(addressSaid.contains("excluded subtree violation"), "because it is an address: \(addressSaid)")

                    let nextKey = Certificate.PrivateKey(P256.Signing.PrivateKey())
                    let next = try sample.forged(names: [.dnsName("next.internal.example")], key: nextKey.publicKey, authority: true)
                    let below = try sample.forged(
                        names: [.dnsName("web.internal.example")], key: key, issuer: next, signer: nextKey
                    )
                    let chain = try space.write([next, sample.issuing.certificate], to: "next.pem")
                    let leaf = try space.write([below], to: "below.pem")
                    let (tookBelow, belowSaid) = try await judge.accepts(leaf, through: chain, root: root)
                    try Expect.true(!tookBelow, "\(judge.version) refuses a further authority: \(belowSaid)")
                    try Expect.true(belowSaid.contains("path length constraint exceeded"), "because the chain is too long: \(belowSaid)")
                }
            }
        }
    }

    static var appleTrustFlow: TestFlow {
        TestFlow("apple-trust", tags: ["apple", "interoperability"]) {
            Step("Apple's TLS check agrees, also while an old and a new root are both trusted") {
                let sample = try SampleAuthority()
                let other = try SampleAuthority()
                let key = Certificate.PrivateKey(P256.Signing.PrivateKey())
                let request = try CertificateRequest(
                    pem: CertificateSigningRequest(
                        version: .v1, subject: DistinguishedName { CommonName("node") }, privateKey: key,
                        attributes: .init(), signatureAlgorithm: .ecdsaWithSHA256
                    ).serializeAsPEM().pemString
                )
                let issued = try sample.issuing.issue(for: request, names: [name("web.internal.example")], validity: validity(days: 90))
                let chain = [issued.certificate] + issued.intermediates

                func trusts(_ chain: [Certificate], host: String, roots: [CertificateAuthority]) throws -> Bool {
                    var trust: SecTrust?
                    let certificates = try chain.map(SecCertificate.makeWithCertificate)
                    let made = SecTrustCreateWithCertificates(certificates as CFArray, SecPolicyCreateSSL(true, host as CFString), &trust)
                    try Expect.equal(made, errSecSuccess, "trust object")
                    let checked = try Expect.notNil(trust, "trust object")
                    SecTrustSetAnchorCertificates(checked, try roots.map { try SecCertificate.makeWithCertificate($0.certificate) } as CFArray)
                    SecTrustSetAnchorCertificatesOnly(checked, true)
                    SecTrustSetNetworkFetchAllowed(checked, false)
                    return SecTrustEvaluateWithError(checked, nil)
                }

                try Expect.true(try trusts(chain, host: "web.internal.example", roots: [sample.root]), "accepted")
                try Expect.true(try trusts(chain, host: "web.internal.example", roots: [other.root, sample.root]), "accepted with two roots")
                try Expect.true(try !trusts(chain, host: "mail.internal.example", roots: [sample.root]), "another host is refused")
                try Expect.true(try !trusts(chain, host: "web.internal.example", roots: [other.root]), "another root is refused")

                let control = try sample.forged(names: [.dnsName("web.internal.example")], key: key.publicKey)
                try Expect.true(
                    try trusts([control, sample.issuing.certificate], host: "web.internal.example", roots: [sample.root]),
                    "the control is accepted"
                )
                let outside = try sample.forged(names: [.dnsName("bank.example")], key: key.publicKey)
                try Expect.true(
                    try !trusts([outside, sample.issuing.certificate], host: "bank.example", roots: [sample.root]),
                    "a name outside the domain is refused"
                )
            }
        }
    }
}

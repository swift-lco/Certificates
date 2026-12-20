import CertificateWatch
import Certificates
import CryptoKit
import Foundation
import IO
import Processes
import TestFlows
import X509

private let source = """
import Certificates;

let certificates: Certificates = .{
    .due = 45,
    .certificates = [
        .{ .name = "web", .host = "server", .file = "/etc/ssl/web.crt", .address = "10.0.0.1:443", .names = ["web.internal.example"] },
        .{ .name = "sites", .address = "sites.internal.example:443", .names = ["*.sites.internal.example"] },
    ],
};
"""

private let now = Date(timeIntervalSince1970: 1_800_000_000)

/// Ends `days` after `now`, half a day past it so whole days count cleanly.
private func ending(in days: Double) throws -> Sighting {
    let end = now.addingTimeInterval((days + 0.5) * day)
    let root = try CertificateAuthority.root(
        name: "Sample", key: .init(P256.Signing.PrivateKey()), validity: end.addingTimeInterval(-400 * day)..<end
    )
    return .found(CertificateSummary(root.certificate))
}

extension CertificatesFlowSuite {
    static var fileFlow: TestFlow {
        TestFlow("file", tags: ["configuration"]) {
            Step("certificates.frame reads; mistakes say where and what") {
                let path = URL(fileURLWithPath: "/sample/certificates.frame")
                let file = try CertificatesFile.parse(source, file: path)
                try Expect.equal(file.certificates.map(\.name), ["web", "sites"], "names")
                try Expect.equal(file.certificates[0].serverName, "web.internal.example", "asks for its first name")
                try Expect.equal(file.certificates[1].serverName, "any.sites.internal.example", "asks for a name under the wildcard")

                for service in CertificateRenewal.Service.allCases {
                    let text = source.replacingOccurrences(
                        of: ".host = \"server\"", with: ".host = \"server\", .renewal = .{ .folder = \"web\", .service = .\(service.rawValue) }"
                    )
                    try Expect.equal(try CertificatesFile.parse(text, file: path).certificates[0].renewal?.service, service, "\(service)")
                }

                for (from, to, says) in [
                    ("10.0.0.1:443", "10.0.0.1", "host:port"),
                    ("/etc/ssl/web.crt", "web.crt", "full path"),
                    ("\"sites\"", "\"web\"", "More than one"),
                    ("[\"web.internal.example\"]", "[]", "at least one name"),
                    (".address = \"sites.internal.example:443\", ", "", "needs a .file"),
                    (".due = 45", ".due = -1", "number of days"),
                    (".due = 45", ".due = 45, .lifetime = 45", "must be longer"),
                    (".due = 45", ".due = 45, .lifetime = 826", "Apple"),
                    (".host = \"server\"", ".host = \"server\", .renewal = .{ .folder = \"web\", .service = .nginx, .days = 40 }", "must be longer"),
                    (".host = \"server\"", ".host = \"server\", .renewal = .{ .folder = \"../x\", .service = .nginx }", "only a-z"),
                    (".host = \"server\"", ".host = \"server\", .renewal = .{ .folder = \"web\", .service = .apache }", "apache"),
                    (".host = ", ".hots = ", "hots"),
                ] {
                    do {
                        _ = try CertificatesFile.parse(source.replacingOccurrences(of: from, with: to), file: path)
                        try Expect.true(false, "\(to) is refused")
                    } catch let error as CertificatesFileError {
                        let text = error.localizedDescription
                        try Expect.true(text.contains(says) && text.hasPrefix("/sample/certificates.frame:"), "\(to): \(text)")
                    }
                }
            }
        }
    }

    static var watchedFlow: TestFlow {
        TestFlow("watched", tags: ["configuration", "watch"]) {
            Step("a watcher reads names and addresses, whatever a newer list says about renewing") {
                let path = URL(fileURLWithPath: "/sample/certificates.frame")
                let newer = source
                    .replacingOccurrences(of: ".due = 45", with: ".due = 45, .something_new = .{ .a = 1 }")
                    .replacingOccurrences(of: ".host = \"server\"", with: ".host = \"server\", .renewal = .{ .folder = \"web\", .service = .apache, .by = .magic }")
                try Expect.throwsError("certs itself is strict") { _ = try CertificatesFile.parse(newer, file: path) }
                let watched = try CertificatesFile.watched(in: newer, file: path)
                try Expect.equal(watched.map(\.name), ["web", "sites"], "both")
                try Expect.equal(watched.map(\.address), ["10.0.0.1:443", "sites.internal.example:443"], "where they are served")
                try Expect.equal(watched[1].names.map(\.raw), ["*.sites.internal.example"], "their names")

                let unserved = source.replacingOccurrences(of: ".address = \"10.0.0.1:443\", ", with: "")
                try Expect.equal(try CertificatesFile.watched(in: unserved, file: path).map(\.name), ["sites"], "only what is served somewhere")
                for (from, to) in [("10.0.0.1:443", "10.0.0.1"), (".names = [\"web", ".nmes = [\"web"), ("let certificates", "let others")] {
                    try Expect.throwsError("\(to) is still a mistake") {
                        _ = try CertificatesFile.watched(in: source.replacingOccurrences(of: from, with: to), file: path)
                    }
                }
            }
        }
    }

    static var expiryFlow: TestFlow {
        TestFlow("expiry", tags: ["watch"]) {
            Step("each stage is said once, and a renewal after it") {
                var watch = ExpiryWatch(patience: 2)
                let certificate = try ending(in: 40)
                var said: [Int] = []
                // twice a day, from 40 days before to 2 days after the end
                for half in 0...84 {
                    for event in watch.observe("web", certificate, now: now.addingTimeInterval(Double(half) * day / 2)) {
                        guard case .ending(_, let days, _) = event else { return try Expect.true(false, "only warnings, got \(event)") }
                        said.append(days)
                    }
                }
                try Expect.equal(said, [30, 14, 7, -1], "30, 14 and 7 days and once it has ended")

                let next = now.addingTimeInterval(42 * day)
                let renewed = try ending(in: 130)
                try Expect.equal(watch.observe("web", renewed, now: next), [.renewed(name: "web", ends: renewed.summary!.ends)], "renewed")
                try Expect.equal(watch.observe("web", renewed, now: next), [], "said once")
            }

            Step("a first look within a stage warns at once; a new one that also ends soon warns again") {
                var watch = ExpiryWatch(patience: 2)
                let first = watch.observe("web", try ending(in: 10), now: now)
                try Expect.equal(first.count, 1, "first look")
                try Expect.equal(watch.observe("web", try ending(in: 12), now: now).count, 1, "replaced by another short one")
                try Expect.equal(watch.observe("fine", try ending(in: 80), now: now), [], "nothing to say")
            }

            Step("what was said survives being saved") {
                var watch = ExpiryWatch(patience: 2)
                let certificate = try ending(in: 10)
                _ = watch.observe("web", certificate, now: now)
                var restored = try JSONDecoder().decode(ExpiryWatch.self, from: JSONEncoder().encode(watch))
                try Expect.equal(restored, watch, "the same")
                try Expect.equal(restored.observe("web", certificate, now: now), [], "not repeated after a restart")
            }

            Step("unreadable is said after a few checks, once, and when it is back") {
                var watch = ExpiryWatch(patience: 3)
                let good = try ending(in: 80)
                try Expect.equal(watch.observe("web", .failed("refused"), now: now), [], "one")
                try Expect.equal(watch.observe("web", good, now: now), [], "back before anyone was told")
                for _ in 0..<2 { try Expect.equal(watch.observe("web", .failed("refused"), now: now), [], "counts from the start again") }
                try Expect.equal(watch.observe("web", .failed("refused"), now: now), [.unseen(name: "web", checks: 3, reason: "refused")], "three in a row")
                try Expect.equal(watch.observe("web", .failed("refused"), now: now), [], "once")
                try Expect.equal(watch.observe("web", good, now: now), [.seenAgain(name: "web")], "back")
                try Expect.equal(watch.keep(only: []), ["web"], "no longer declared")
                try Expect.equal(watch.keep(only: []), [], "forgotten")
            }
        }
    }

    static var servedFlow: TestFlow {
        TestFlow("served", tags: ["watch", "openssl"]) {
            Step("what a real server presents is read; a closed port is a reason") {
                let sample = try SampleAuthority()
                let space = Workspace("served")
                defer { try? FileSystem.default.remove(space.folder) }
                guard let openssl = try await OpenSSL.installed().last else { return try Expect.true(false, "an openssl to serve with") }
                let issued = try sample.issuing.issue(
                    for: try await space.request("node", with: openssl, configuration: greedyRequest),
                    names: [name("web.internal.example")],
                    validity: validity(days: 90)
                )
                let chain = try space.write(issued.chain(), to: "chain.pem")
                let port = Int.random(in: 20_000..<40_000)
                let names = [try name("web.internal.example")]
                let declared = try DeclaredCertificate(.init(name: "web", address: "127.0.0.1:\(port)", names: names))

                let server = Task {
                    try await ProcessRunner().run(
                        .init(
                            executable: .path(openssl.path),
                            arguments: ["s_server", "-accept", "\(port)", "-cert", chain.path, "-key", space.file("node.key").path, "-quiet"],
                            timeout: .seconds(20)
                        )
                    )
                }
                defer { server.cancel() }
                var seen: Sighting?
                for _ in 0..<50 {
                    seen = await ServedCertificate.sighting(of: declared)
                    if seen?.summary != nil { break }
                    try await Task.sleep(for: .milliseconds(100))
                }
                try Expect.equal(seen, .found(CertificateSummary(issued.certificate)), "the certificate it serves")

                let closed = try DeclaredCertificate(.init(name: "closed", address: "127.0.0.1:1", names: names))
                guard case .failed(let reason) = await ServedCertificate.sighting(of: closed) else {
                    return try Expect.true(false, "nothing listens on port 1")
                }
                try Expect.true(!reason.isEmpty, "a reason: \(reason)")
                let fileOnly = try DeclaredCertificate(.init(name: "file", file: "/a.crt", names: names))
                try Expect.true(await ServedCertificate.sighting(of: fileOnly) == nil, "no address, nothing to look at")
            }
        }
    }
}

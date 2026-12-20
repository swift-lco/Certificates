import Certificates
import Foundation
import IO
import Processes

/// What was found in one place: a certificate, or why there is none.
public enum Sighting: Sendable, Hashable {
    case found(CertificateSummary)
    case failed(String)

    public var summary: CertificateSummary? {
        if case .found(let summary) = self { return summary }
        return nil
    }
}

/// The certificate a server presents, seen from here. Whether it is trusted isn't the question:
/// an expired or unknown one is read just the same.
public enum ServedCertificate {
    /// nil when the declaration names no address.
    public static func sighting(
        of declared: DeclaredCertificate
    ) async -> Sighting? {
        guard let address = declared.address else { return nil }
        var arguments = ["s_client", "-connect", address, "-servername", declared.serverName]
        if let protocolName = declared.starttls {
            arguments += ["-starttls", protocolName.rawValue]
        }
        do {
            let result = try await ProcessRunner().run(
                .init(executable: openssl(), arguments: arguments, input: .data(Data()), timeout: .seconds(10))
            )
            guard result.stdoutText.contains("-----BEGIN CERTIFICATE-----") else {
                let reason = result.stderrText.split(whereSeparator: \.isNewline).first.map(String.init)
                return .failed(reason ?? "no certificate from \(address)")
            }
            return .found(try CertificateSummary(pem: result.stdoutText))
        } catch {
            return .failed(error.localizedDescription)
        }
    }

    /// Homebrew's OpenSSL where there is one: macOS's own LibreSSL can't ask PostgreSQL.
    static func openssl() -> ProcessExecutable {
        for folder in ["/opt/homebrew/opt", "/usr/local/opt"] {
            let path = "\(folder)/openssl@3/bin/openssl"
            if FileSystem.default.exists(URL(fileURLWithPath: path)) { return .path(path) }
        }
        return .name("openssl")
    }
}

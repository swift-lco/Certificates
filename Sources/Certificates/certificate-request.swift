import Foundation
import X509

/// What a machine sends to get a certificate: its public key, and proof it holds the private one.
///
/// A request can also ask for names, a certificate authority's powers and more. None of that is
/// readable here: the authority decides it, so nothing a requester writes can end up in a
/// certificate.
public struct CertificateRequest: Sendable {
    public let publicKey: Certificate.PublicKey

    public init(
        pem: String
    ) throws(CertificateRequestError) {
        let request: CertificateSigningRequest
        do {
            request = try CertificateSigningRequest(pemEncoded: pem)
        } catch {
            throw .unreadable("\(error)")
        }
        guard request.publicKey.isValidSignature(request.signature, for: request) else {
            throw .unproven
        }
        self.publicKey = request.publicKey
    }
}

public enum CertificateRequestError: Error, LocalizedError, Sendable, Equatable {
    case unreadable(String)
    /// The request isn't signed by the key it names.
    case unproven

    public var errorDescription: String? {
        switch self {
        case .unreadable(let reason):
            return "The certificate request can't be read: \(reason)"
        case .unproven:
            return "The certificate request isn't signed by its own key"
        }
    }
}

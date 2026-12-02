import AuthenticationServices
import Foundation

/// The browser seam: opens a URL and returns the callback URL. Production = ASWebAuthenticationSession.
public protocol WebAuthenticator: Sendable {
    @MainActor func authenticate(url: URL, callbackScheme: String, ephemeral: Bool) async throws -> URL
}

/// ASWebAuthenticationSession-backed authenticator. The package draws no UI of its own — the system sheet is the UI.
public final class ASWebAuthenticator: NSObject, WebAuthenticator, ASWebAuthenticationPresentationContextProviding,
    @unchecked Sendable {
    private let anchor: ASPresentationAnchor
    private var session: ASWebAuthenticationSession?

    @MainActor public init(anchor: ASPresentationAnchor) { self.anchor = anchor }

    /// Builds (does not start) the session. Exposed so tests can prove the type and the ephemeral flag.
    @MainActor public func makeSession(url: URL, callbackScheme: String, ephemeral: Bool,
                                       completion: @escaping (URL?, Error?) -> Void) -> ASWebAuthenticationSession {
        let s: ASWebAuthenticationSession
        if #available(iOS 17.4, macOS 14.4, *) {
            s = ASWebAuthenticationSession(url: url, callback: .customScheme(callbackScheme), completionHandler: completion)
        } else {
            s = ASWebAuthenticationSession(url: url, callbackURLScheme: callbackScheme, completionHandler: completion)
        }
        s.presentationContextProvider = self
        s.prefersEphemeralWebBrowserSession = ephemeral
        return s
    }

    @MainActor public func authenticate(url: URL, callbackScheme: String, ephemeral: Bool) async throws -> URL {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<URL, Error>) in
            let s = makeSession(url: url, callbackScheme: callbackScheme, ephemeral: ephemeral) { [weak self] callback, error in
                self?.session = nil
                if let e = error as? ASWebAuthenticationSessionError, e.code == .canceledLogin {
                    cont.resume(throwing: BIDError.cancelled)
                } else if let error {
                    cont.resume(throwing: error)
                } else if let callback {
                    cont.resume(returning: callback)
                } else {
                    cont.resume(throwing: BIDError.missingCode)
                }
            }
            session = s
            if !s.start() {
                session = nil
                cont.resume(throwing: BIDError.authorizationError("web authentication session could not start"))
            }
        }
    }

    public func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor { anchor }
}

import AuthenticationServices
import Foundation

/// The browser seam: opens a URL and returns the callback URL. Production = ASWebAuthenticationSession.
/// `redirectURI` is the app's registered redirect: a custom scheme (`com.example.app://callback`) or a claimed
/// https URL (Associated Domains, iOS 17.4+ / macOS 14.4+).
public protocol WebAuthenticator: Sendable {
    @MainActor func authenticate(url: URL, redirectURI: URL, ephemeral: Bool) async throws -> URL
}

/// ASWebAuthenticationSession-backed authenticator. The package draws no UI of its own — the system sheet is the UI.
public final class ASWebAuthenticator: NSObject, WebAuthenticator, ASWebAuthenticationPresentationContextProviding,
    @unchecked Sendable {
    private let anchor: ASPresentationAnchor
    private var session: ASWebAuthenticationSession?

    @MainActor public init(anchor: ASPresentationAnchor) { self.anchor = anchor }

    /// Builds (does not start) the session. Exposed so tests can prove the type and the ephemeral flag.
    @MainActor public func makeSession(url: URL, redirectURI: URL, ephemeral: Bool,
                                       completion: @escaping (URL?, Error?) -> Void) throws -> ASWebAuthenticationSession {
        guard let scheme = redirectURI.scheme?.lowercased() else { throw BIDError.unsupportedRedirect("no scheme") }
        let s: ASWebAuthenticationSession
        if #available(iOS 17.4, macOS 14.4, *) {
            let callback: ASWebAuthenticationSession.Callback
            if scheme == "https" {
                guard let host = redirectURI.host else { throw BIDError.unsupportedRedirect("https redirect without host") }
                callback = .https(host: host, path: redirectURI.path.isEmpty ? "/" : redirectURI.path)
            } else {
                callback = .customScheme(scheme)
            }
            s = ASWebAuthenticationSession(url: url, callback: callback, completionHandler: completion)
        } else {
            // Before iOS 17.4 the session can only catch a custom scheme.
            guard scheme != "https", scheme != "http" else {
                throw BIDError.unsupportedRedirect("an https redirect needs iOS 17.4+; use a custom scheme")
            }
            s = ASWebAuthenticationSession(url: url, callbackURLScheme: scheme, completionHandler: completion)
        }
        s.presentationContextProvider = self
        s.prefersEphemeralWebBrowserSession = ephemeral
        return s
    }

    @MainActor public func authenticate(url: URL, redirectURI: URL, ephemeral: Bool) async throws -> URL {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<URL, Error>) in
            let s: ASWebAuthenticationSession
            do {
                s = try makeSession(url: url, redirectURI: redirectURI, ephemeral: ephemeral) { [weak self] callback, error in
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
            } catch {
                cont.resume(throwing: error)
                return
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

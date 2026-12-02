import Foundation

public struct BIDConfig: Sendable {
    public var issuer: URL
    public var clientId: String
    public var redirectURI: URL
    public var scopes: [String]
    /// Keychain access group shared with app extensions (e.g. "7NAG4UJCT9.com.cardmem.mobile.shared"); nil = app only.
    public var keychainAccessGroup: String?
    public var prefersEphemeralWebBrowserSession: Bool

    public init(issuer: URL = URL(string: "https://id.broberg.ai")!, clientId: String, redirectURI: URL,
                scopes: [String] = ["openid", "profile", "offline_access"], keychainAccessGroup: String? = nil,
                prefersEphemeralWebBrowserSession: Bool = false) {
        self.issuer = issuer; self.clientId = clientId; self.redirectURI = redirectURI; self.scopes = scopes
        self.keychainAccessGroup = keychainAccessGroup; self.prefersEphemeralWebBrowserSession = prefersEphemeralWebBrowserSession
    }

    var authorizeURL: URL { issuer.appendingPathComponent("oauth2/authorize") }
    var tokenURL: URL { issuer.appendingPathComponent("oauth2/token") }
    var revokeURL: URL { issuer.appendingPathComponent("oauth2/revoke") }
    var endSessionURL: URL { issuer.appendingPathComponent("oauth2/end-session") }
    var jwksURL: URL { issuer.appendingPathComponent("jwks") }
}

public enum BIDError: Error, Equatable {
    case stateMismatch, issMismatch, nonceMismatch
    case missingCode, authorizationError(String)
    case badIdToken(String), signatureInvalid, unknownKey(String)
    case http(Int), invalidGrant, notSignedIn, cancelled
    case keychain(Int32), tokenResponse(String), unsupportedRedirect(String)
}

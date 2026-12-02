import AuthenticationServices
import Foundation

/// The signed-in person, read from BID's verified id_token (no userinfo call needed).
public struct BIDUser: Equatable, Sendable {
    public let sub: String
    public let name: String?
    public let givenName: String?
    public let familyName: String?
    public let picture: String?
    /// given_name ?? name.
    public var greetingName: String? { givenName ?? name }

    init(_ c: IdTokenClaims) {
        sub = c.sub; name = c.name; givenName = c.givenName; familyName = c.familyName; picture = c.picture
    }
}

public struct SignOutResult: Equatable, Sendable {
    /// BID accepted the revocation of the refresh token.
    public let revoked: Bool
    /// Why revocation did not happen, if it did not. Local sign-out has happened regardless.
    public let revokeError: String?
    /// The BID browser session was ended (end-session opened and returned).
    public let browserSessionEnded: Bool
}

/// Native BID login. No UI of its own: `signIn(presentationAnchor:)` opens the system sheet and returns the user.
public final class BIDLogin: Sendable {
    public let config: BIDConfig
    private let transport: HTTPTransport
    private let storage: TokenStorage
    private let verifier: IdTokenVerifier
    private let tokens: TokenManager
    private let now: @Sendable () -> Date

    public init(config: BIDConfig, transport: HTTPTransport = URLSessionTransport(), storage: TokenStorage? = nil,
                jwks: JWKSSource? = nil, now: @escaping @Sendable () -> Date = { Date() }) {
        self.config = config
        self.transport = transport
        self.storage = storage ?? KeychainStore(clientId: config.clientId, accessGroup: config.keychainAccessGroup)
        self.verifier = IdTokenVerifier(source: jwks ?? HTTPJWKSSource(url: config.jwksURL, transport: transport))
        self.now = now
        self.tokens = TokenManager(config: config, transport: transport, storage: self.storage, verifier: verifier, now: now)
    }

    // MARK: Sign in

    @MainActor public func signIn(presentationAnchor: ASPresentationAnchor) async throws -> BIDUser {
        try await signIn(using: ASWebAuthenticator(anchor: presentationAnchor))
    }

    /// Sign in through any `WebAuthenticator` (tests inject one; apps use `signIn(presentationAnchor:)`).
    public func signIn(using authenticator: WebAuthenticator) async throws -> BIDUser {
        let pkce = PKCE()
        let state = BIDRandom.token()
        let nonce = BIDRandom.token()
        let callback = try await authenticator.authenticate(
            url: authorizeURL(pkce: pkce, state: state, nonce: nonce),
            callbackScheme: config.redirectURI.scheme ?? "",
            ephemeral: config.prefersEphemeralWebBrowserSession)
        let code = try parseCallback(callback, expectedState: state)

        let (data, response) = try await transport.send(Form.post(config.tokenURL, [
            ("grant_type", "authorization_code"), ("code", code), ("redirect_uri", config.redirectURI.absoluteString),
            ("client_id", config.clientId), ("code_verifier", pkce.verifier),
        ]))
        guard response.statusCode == 200 else { throw BIDError.http(response.statusCode) }
        let (set, verified) = try await TokenManager.tokenSet(from: data, previous: nil, config: config,
                                                              verifier: verifier, nonce: nonce, now: now())
        guard let claims = verified else { throw BIDError.badIdToken("no id_token (scope openid missing?)") }
        try await tokens.save(set)
        return BIDUser(claims)
    }

    func authorizeURL(pkce: PKCE, state: String, nonce: String) -> URL {
        var c = URLComponents(url: config.authorizeURL, resolvingAgainstBaseURL: false)!
        c.queryItems = [
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "client_id", value: config.clientId),
            URLQueryItem(name: "redirect_uri", value: config.redirectURI.absoluteString),
            URLQueryItem(name: "scope", value: config.scopes.joined(separator: " ")),
            URLQueryItem(name: "state", value: state),
            URLQueryItem(name: "nonce", value: nonce),
            URLQueryItem(name: "code_challenge", value: pkce.challenge),
            URLQueryItem(name: "code_challenge_method", value: pkce.method),
        ]
        return c.url!
    }

    /// Checks state and iss (RFC 9207 — BID always sends iss) before the code is used.
    func parseCallback(_ url: URL, expectedState: String) throws -> String {
        let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
        func value(_ n: String) -> String? { items.first { $0.name == n }?.value }
        guard value("state") == expectedState else { throw BIDError.stateMismatch }
        guard value("iss") == config.issuer.absoluteString else { throw BIDError.issMismatch }
        if let error = value("error") { throw BIDError.authorizationError(error) }
        guard let code = value("code"), !code.isEmpty else { throw BIDError.missingCode }
        return code
    }

    // MARK: Signed-in state

    /// The stored user, or nil when signed out. The id_token was verified when it was stored.
    public func currentUser() async throws -> BIDUser? {
        guard let idToken = try await tokens.stored()?.idToken else { return nil }
        return try IdTokenClaims.decodeStored(idToken).map(BIDUser.init)
    }

    /// A valid access token, refreshed if needed. Throws `.invalidGrant` / `.notSignedIn` → show «Log ind».
    public func accessToken() async throws -> String { try await tokens.validTokens().accessToken }

    /// Adds `Authorization: Bearer <access_token>` to a request for the app's API. Never the id_token.
    public func authorize(_ request: URLRequest) async throws -> URLRequest {
        var r = request
        r.setValue("Bearer \(try await accessToken())", forHTTPHeaderField: "Authorization")
        return r
    }

    /// Forces a refresh — call after the app's API answers 401.
    public func refresh() async throws { _ = try await tokens.forceRefresh() }

    // MARK: Sign out

    @MainActor public func signOut(presentationAnchor: ASPresentationAnchor?) async throws -> SignOutResult {
        try await signOut(using: presentationAnchor.map { ASWebAuthenticator(anchor: $0) })
    }

    /// Clears the Keychain first (always signed out locally), revokes the refresh token, then — when a browser session
    /// can exist (not ephemeral) and an authenticator is given — opens end-session. No id_token_hint in the URL.
    public func signOut(using authenticator: WebAuthenticator?) async throws -> SignOutResult {
        let stored = try await tokens.stored()
        try await tokens.clear()

        var revoked = false
        var revokeError: String?
        if let rt = stored?.refreshToken {
            do {
                let (_, response) = try await transport.send(Form.post(config.revokeURL, [
                    ("token", rt), ("token_type_hint", "refresh_token"), ("client_id", config.clientId),
                ]))
                revoked = response.statusCode == 200
                if !revoked { revokeError = "HTTP \(response.statusCode)" }
            } catch {
                revokeError = String(describing: error)
            }
        } else {
            revokeError = "no refresh token stored"
        }

        var ended = false
        if let authenticator, !config.prefersEphemeralWebBrowserSession {
            var c = URLComponents(url: config.endSessionURL, resolvingAgainstBaseURL: false)!
            c.queryItems = [URLQueryItem(name: "client_id", value: config.clientId),
                            URLQueryItem(name: "post_logout_redirect_uri", value: config.redirectURI.absoluteString)]
            do {
                _ = try await authenticator.authenticate(url: c.url!, callbackScheme: config.redirectURI.scheme ?? "",
                                                         ephemeral: false)
                ended = true
            } catch BIDError.cancelled {
                ended = false // the person closed the sheet; local sign-out already happened
            }
        }
        return SignOutResult(revoked: revoked, revokeError: revokeError, browserSessionEnded: ended)
    }
}

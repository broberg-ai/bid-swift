import Foundation

struct TokenResponse: Decodable {
    let access_token: String
    let refresh_token: String?
    let id_token: String?
    let expires_in: Double?
}

/// Owns the stored tokens and the refresh. One refresh at a time: concurrent callers await the same request,
/// because BID rotates refresh tokens and re-using an old one revokes the whole family.
actor TokenManager {
    private let config: BIDConfig
    private let transport: HTTPTransport
    private let storage: TokenStorage
    private let verifier: IdTokenVerifier
    private let now: @Sendable () -> Date
    private var inFlight: Task<TokenSet, Error>?

    /// Refresh this long before the access token expires.
    static let refreshMargin: TimeInterval = 60

    init(config: BIDConfig, transport: HTTPTransport, storage: TokenStorage, verifier: IdTokenVerifier,
         now: @escaping @Sendable () -> Date) {
        self.config = config; self.transport = transport; self.storage = storage; self.verifier = verifier; self.now = now
    }

    func stored() throws -> TokenSet? { try storage.load() }
    func save(_ t: TokenSet) throws { try storage.save(t) }

    func clear() throws {
        inFlight?.cancel()
        inFlight = nil
        try storage.delete()
    }

    /// Tokens with a fresh access token, refreshing first if it expires within `refreshMargin`.
    func validTokens() async throws -> TokenSet {
        if let inFlight { return try await inFlight.value }
        guard let current = try storage.load() else { throw BIDError.notSignedIn }
        if current.expiresAt > now().addingTimeInterval(Self.refreshMargin) { return current }
        return try await refresh(current)
    }

    /// Forces a refresh (e.g. after a 401 from the app's API). Serialized with any refresh already running.
    func forceRefresh() async throws -> TokenSet {
        if let inFlight { return try await inFlight.value }
        guard let current = try storage.load() else { throw BIDError.notSignedIn }
        return try await refresh(current)
    }

    private func refresh(_ current: TokenSet) async throws -> TokenSet {
        guard let refreshToken = current.refreshToken else {
            try storage.delete()
            throw BIDError.notSignedIn
        }
        // No suspension point between the inFlight check in the callers and this assignment: the actor keeps it atomic.
        let task = Task { try await self.performRefresh(refreshToken, previous: current) }
        inFlight = task
        defer { inFlight = nil }
        return try await task.value
    }

    private func performRefresh(_ refreshToken: String, previous: TokenSet) async throws -> TokenSet {
        let request = Form.post(config.tokenURL, [
            ("grant_type", "refresh_token"), ("refresh_token", refreshToken), ("client_id", config.clientId),
        ])
        let (data, response) = try await transport.send(request)
        if response.statusCode == 400 || response.statusCode == 401,
           let err = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           err["error"] as? String == "invalid_grant" {
            // The family is dead. Sign out locally; the app shows «log ind igen». No retry, no loop.
            try storage.delete()
            throw BIDError.invalidGrant
        }
        guard response.statusCode == 200 else { throw BIDError.http(response.statusCode) }
        let (next, _) = try await Self.tokenSet(from: data, previous: previous, config: config, verifier: verifier,
                                                nonce: nil, now: now())
        // The new set (with the NEW refresh token) replaces the old in one Keychain write. If it fails, the old stays.
        try storage.save(next)
        return next
    }

    /// Parses a token-endpoint response; verifies any id_token it carries.
    static func tokenSet(from data: Data, previous: TokenSet?, config: BIDConfig, verifier: IdTokenVerifier,
                         nonce: String?, now: Date) async throws -> (TokenSet, IdTokenClaims?) {
        guard let r = try? JSONDecoder().decode(TokenResponse.self, from: data) else {
            throw BIDError.tokenResponse("not a token response")
        }
        var claims: IdTokenClaims?
        if let idToken = r.id_token {
            claims = try await verifier.verify(idToken, issuer: config.issuer.absoluteString, clientId: config.clientId,
                                               nonce: nonce, now: now)
        }
        let set = TokenSet(accessToken: r.access_token,
                        refreshToken: r.refresh_token ?? previous?.refreshToken,
                        idToken: r.id_token ?? previous?.idToken,
                           expiresAt: now.addingTimeInterval(r.expires_in ?? 300))
        return (set, claims)
    }
}

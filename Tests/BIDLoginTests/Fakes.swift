import CryptoKit
import Foundation
@testable import BIDLogin

let issuer = "http://localhost:50947"
let clientId = "bid-swift-test"
let config = BIDConfig(issuer: URL(string: issuer)!, clientId: clientId,
                       redirectURI: URL(string: "com.cardmem.mobile://callback")!)

/// Signs EdDSA id_tokens the way BID does, and serves the matching JWKS.
final class TestSigner: JWKSSource, @unchecked Sendable {
    let key = Curve25519.Signing.PrivateKey()
    let kid: String
    private let lock = NSLock()
    private var _fetches = 0
    var fetches: Int { lock.withLock { _fetches } }
    /// Extra keys the JWKS serves (kid → raw key).
    var extraKeys: [String: Data] = [:]

    init(kid: String = "k1") { self.kid = kid }

    func fetchKeys() async throws -> [String: Data] {
        lock.withLock { _fetches += 1 }
        return extraKeys.merging([kid: key.publicKey.rawRepresentation]) { $1 }
    }

    func idToken(nonce: String?, kid: String? = nil, claims: [String: Any] = [:], now: Date = Date()) -> String {
        var p: [String: Any] = ["iss": issuer, "sub": "user-1", "aud": clientId,
                                "iat": now.timeIntervalSince1970, "exp": now.timeIntervalSince1970 + 3600]
        if let nonce { p["nonce"] = nonce }
        p.merge(claims) { $1 }
        let h = try! JSONSerialization.data(withJSONObject: ["alg": "EdDSA", "typ": "JWT", "kid": kid ?? self.kid])
        let b = try! JSONSerialization.data(withJSONObject: p)
        let input = h.base64URLEncodedString() + "." + b.base64URLEncodedString()
        let sig = try! key.signature(for: Data(input.utf8))
        return input + "." + sig.base64URLEncodedString()
    }
}

/// Records every request; answers by endpoint path.
actor FakeTransport: HTTPTransport {
    typealias Handler = @Sendable (URLRequest) async throws -> (Int, Data)
    private(set) var requests: [URLRequest] = []
    private var handlers: [String: Handler] = [:]

    func on(_ path: String, _ h: @escaping Handler) { handlers[path] = h }
    func requests(to path: String) -> [URLRequest] { requests.filter { $0.url?.path == path } }

    nonisolated func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        try await record(request)
    }

    private func record(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        requests.append(request)
        guard let h = handlers[request.url?.path ?? ""] else { throw URLError(.cannotConnectToHost) }
        let (status, data) = try await h(request)
        return (data, HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!)
    }
}

func json(_ obj: [String: Any]) -> Data { try! JSONSerialization.data(withJSONObject: obj) }

func form(_ r: URLRequest) -> [String: String] {
    let s = String(data: r.httpBody ?? Data(), encoding: .utf8) ?? ""
    var out: [String: String] = [:]
    for pair in s.split(separator: "&") {
        let kv = pair.split(separator: "=", maxSplits: 1).map { String($0).removingPercentEncoding ?? "" }
        if kv.count == 2 { out[kv[0]] = kv[1] }
    }
    return out
}

func query(_ url: URL) -> [String: String] {
    Dictionary((URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []).map { ($0.name, $0.value ?? "") },
               uniquingKeysWith: { $1 })
}

/// In-memory storage that records every write, so tests can prove there was never a moment without a refresh token.
final class MemoryStore: TokenStorage, @unchecked Sendable {
    private let lock = NSLock()
    private var value: TokenSet?
    private(set) var history: [String] = []
    var failNextSave = false

    init(_ initial: TokenSet? = nil) { value = initial }

    var current: TokenSet? { lock.withLock { value } }
    var log: [String] { lock.withLock { history } }

    func load() throws -> TokenSet? { lock.withLock { value } }
    func save(_ tokens: TokenSet) throws {
        try lock.withLock {
            if failNextSave { failNextSave = false; throw BIDError.keychain(-1) }
            value = tokens
            history.append("save:\(tokens.refreshToken ?? "nil")")
        }
    }
    func delete() throws { lock.withLock { value = nil; history.append("delete") } }
}

/// Plays the browser: returns whatever callback the test builds from the authorize URL.
final class FakeAuthenticator: WebAuthenticator, @unchecked Sendable {
    let respond: (URL) throws -> URL
    private(set) var opened: [(url: URL, scheme: String, ephemeral: Bool)] = []
    init(_ respond: @escaping (URL) throws -> URL) { self.respond = respond }

    @MainActor func authenticate(url: URL, callbackScheme: String, ephemeral: Bool) async throws -> URL {
        opened.append((url, callbackScheme, ephemeral))
        return try respond(url)
    }

    /// The happy-path browser: echoes state, sends iss and a code.
    static func ok(code: String = "the-code", iss: String = issuer, state: ((String) -> String)? = nil) -> FakeAuthenticator {
        FakeAuthenticator { url in
            let q = query(url)
            let s = state?(q["state"] ?? "") ?? q["state"] ?? ""
            var c = URLComponents(string: "com.cardmem.mobile://callback")!
            c.queryItems = [URLQueryItem(name: "code", value: code), URLQueryItem(name: "state", value: s),
                            URLQueryItem(name: "iss", value: iss)]
            return c.url!
        }
    }
}

/// Wires a token endpoint that issues a signed id_token carrying the nonce from the authorize URL.
func tokenEndpointEchoingNonce(_ t: FakeTransport, signer: TestSigner, auth: FakeAuthenticator,
                               nonceOverride: String? = nil, claims: [String: Any] = [:]) async {
    await t.on("/oauth2/token") { _ in
        let nonce = await MainActor.run { auth.opened.last.map { query($0.url)["nonce"] ?? "" } }
        return (200, json(["access_token": "at-1", "refresh_token": "rt-1", "token_type": "Bearer", "expires_in": 3600,
                           "id_token": signer.idToken(nonce: nonceOverride ?? nonce, claims: claims)]))
    }
}

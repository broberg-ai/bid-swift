import AuthenticationServices
import CryptoKit
import Security
import XCTest
#if canImport(UIKit)
import UIKit
#endif
@testable import BIDLogin

/// The named tests from BID's spec (broberg-id docs/features/F084.269-swift-login-pakke.md), one per requirement.
final class BIDLoginTests: XCTestCase {

    // MARK: Login

    @MainActor
    func testLoginUsesWebAuthSession() async throws {
        #if os(macOS)
        let anchor = NSWindow()
        #else
        let anchor = UIWindow()
        #endif
        let real = ASWebAuthenticator(anchor: anchor)
        let url = URL(string: "\(issuer)/oauth2/authorize")!
        let scheme = URL(string: "com.cardmem.mobile://callback")!
        let ephemeral = try real.makeSession(url: url, redirectURI: scheme, ephemeral: true) { _, _ in }
        XCTAssertTrue(ephemeral.prefersEphemeralWebBrowserSession)
        let shared = try real.makeSession(url: url, redirectURI: scheme, ephemeral: false) { _, _ in }
        XCTAssertFalse(shared.prefersEphemeralWebBrowserSession)
        XCTAssertTrue(shared.presentationContextProvider === real)
        // A claimed https redirect (Associated Domains) is accepted where the OS supports it (iOS 17.4+ / macOS 14.4+).
        if #available(iOS 17.4, macOS 14.4, *) {
            _ = try real.makeSession(url: url, redirectURI: URL(string: "https://cardmem-talk.fly.dev/auth/callback")!,
                                     ephemeral: false) { _, _ in }
        }

        // The flow goes through the authenticator with the authorize URL, the redirect scheme and the config's flag.
        let signer = TestSigner(), t = FakeTransport(), auth = FakeAuthenticator.ok()
        await tokenEndpointEchoingNonce(t, signer: signer, auth: auth)
        var cfg = config
        cfg.prefersEphemeralWebBrowserSession = true
        _ = try await BIDLogin(config: cfg, transport: t, storage: MemoryStore(), jwks: signer).signIn(using: auth)
        XCTAssertEqual(auth.opened.count, 1)
        XCTAssertEqual(auth.opened[0].url.path, "/oauth2/authorize")
        XCTAssertEqual(auth.opened[0].redirect, config.redirectURI)
        XCTAssertTrue(auth.opened[0].ephemeral)
    }

    @MainActor
    func testPkceIsS256() async throws {
        let p = PKCE(randomBytes: { Data(repeating: 7, count: $0) })
        XCTAssertEqual(Data(base64URL: p.verifier)?.count, 32)
        XCTAssertEqual(p.challenge, Data(SHA256.hash(data: Data(p.verifier.utf8))).base64URLEncodedString())
        XCTAssertEqual(p.method, "S256")

        let signer = TestSigner(), t = FakeTransport(), auth = FakeAuthenticator.ok()
        await tokenEndpointEchoingNonce(t, signer: signer, auth: auth)
        _ = try await BIDLogin(config: config, transport: t, storage: MemoryStore(), jwks: signer).signIn(using: auth)
        let q = query(auth.opened[0].url)
        XCTAssertEqual(q["code_challenge_method"], "S256")
        let tokenRequests = await t.requests(to: "/oauth2/token")
        let verifier = try XCTUnwrap(form(tokenRequests[0])["code_verifier"])
        XCTAssertEqual(Data(base64URL: verifier)?.count, 32)
        XCTAssertEqual(q["code_challenge"], Data(SHA256.hash(data: Data(verifier.utf8))).base64URLEncodedString())
        XCTAssertNotEqual(q["code_challenge"], verifier, "never plain")
    }

    @MainActor
    func testStateMismatchRejected() async throws {
        let signer = TestSigner(), t = FakeTransport(), auth = FakeAuthenticator.ok(state: { _ in "forged" })
        await tokenEndpointEchoingNonce(t, signer: signer, auth: auth)
        let store = MemoryStore()
        await assertThrows(BIDError.stateMismatch) {
            _ = try await BIDLogin(config: config, transport: t, storage: store, jwks: signer).signIn(using: auth)
        }
        let tokenCalls = await t.requests(to: "/oauth2/token").count
        XCTAssertEqual(tokenCalls, 0, "the code is never exchanged")
        XCTAssertNil(store.current)

        // state is random per login
        let a = FakeAuthenticator.ok(), b = FakeAuthenticator.ok()
        await tokenEndpointEchoingNonce(t, signer: signer, auth: a)
        _ = try await BIDLogin(config: config, transport: t, storage: MemoryStore(), jwks: signer).signIn(using: a)
        await tokenEndpointEchoingNonce(t, signer: signer, auth: b)
        _ = try await BIDLogin(config: config, transport: t, storage: MemoryStore(), jwks: signer).signIn(using: b)
        XCTAssertNotEqual(query(a.opened[0].url)["state"], query(b.opened[0].url)["state"])
    }

    @MainActor
    func testIssMismatchRejected() async throws {
        let signer = TestSigner(), t = FakeTransport(), auth = FakeAuthenticator.ok(iss: "https://evil.example")
        await tokenEndpointEchoingNonce(t, signer: signer, auth: auth)
        await assertThrows(BIDError.issMismatch) {
            _ = try await BIDLogin(config: config, transport: t, storage: MemoryStore(), jwks: signer).signIn(using: auth)
        }
        // A missing iss is rejected too: BID always sends it.
        let noIss = FakeAuthenticator { url in
            URL(string: "com.cardmem.mobile://callback?code=c&state=\(query(url)["state"]!)")!
        }
        await assertThrows(BIDError.issMismatch) {
            _ = try await BIDLogin(config: config, transport: t, storage: MemoryStore(), jwks: signer).signIn(using: noIss)
        }
        let tokenCalls = await t.requests(to: "/oauth2/token").count
        XCTAssertEqual(tokenCalls, 0)
    }

    @MainActor
    func testNonceMismatchRejected() async throws {
        let signer = TestSigner(), t = FakeTransport(), auth = FakeAuthenticator.ok()
        await tokenEndpointEchoingNonce(t, signer: signer, auth: auth, nonceOverride: "replayed-nonce")
        let store = MemoryStore()
        await assertThrows(BIDError.nonceMismatch) {
            _ = try await BIDLogin(config: config, transport: t, storage: store, jwks: signer).signIn(using: auth)
        }
        XCTAssertNil(store.current, "nothing is stored from a rejected login")
        XCTAssertFalse((query(auth.opened[0].url)["nonce"] ?? "").isEmpty, "nonce is sent")
    }

    // MARK: id_token

    func testIdTokenSignatureRejectedWhenTampered() async throws {
        let signer = TestSigner()
        let v = IdTokenVerifier(source: signer)
        let good = signer.idToken(nonce: "n")
        _ = try await v.verify(good, issuer: issuer, clientId: clientId, nonce: "n")

        // Swap the payload for one claiming another subject, keep the signature.
        let parts = good.split(separator: ".").map(String.init)
        var p = try JSONSerialization.jsonObject(with: Data(base64URL: parts[1])!) as! [String: Any]
        p["sub"] = "admin"
        let forged = parts[0] + "." + json(p).base64URLEncodedString() + "." + parts[2]
        await assertThrows(BIDError.signatureInvalid) {
            _ = try await v.verify(forged, issuer: issuer, clientId: clientId, nonce: "n")
        }
        // Signed by another key under the same kid.
        let other = TestSigner(kid: signer.kid).idToken(nonce: "n")
        await assertThrows(BIDError.signatureInvalid) {
            _ = try await v.verify(other, issuer: issuer, clientId: clientId, nonce: "n")
        }
        // Wrong aud, expired, wrong iss.
        await assertThrows(BIDError.badIdToken("aud")) {
            _ = try await v.verify(signer.idToken(nonce: "n", claims: ["aud": "someone-else"]), issuer: issuer,
                                   clientId: clientId, nonce: "n")
        }
        await assertThrows(BIDError.badIdToken("expired")) {
            _ = try await v.verify(good, issuer: issuer, clientId: clientId, nonce: "n", now: Date().addingTimeInterval(7200))
        }
        await assertThrows(BIDError.issMismatch) {
            _ = try await v.verify(good, issuer: "https://id.broberg.ai", clientId: clientId, nonce: "n")
        }
    }

    func testUnknownKidRefetchesOnce() async throws {
        let signer = TestSigner(kid: "old")
        let v = IdTokenVerifier(source: signer)
        _ = try await v.verify(signer.idToken(nonce: nil), issuer: issuer, clientId: clientId, nonce: nil)
        _ = try await v.verify(signer.idToken(nonce: nil), issuer: issuer, clientId: clientId, nonce: nil)
        XCTAssertEqual(signer.fetches, 1, "a known kid is served from cache")

        // BID rotates: a new kid appears in the JWKS → exactly one refetch, then it verifies.
        let rotated = TestSigner(kid: "new")
        signer.extraKeys = ["new": rotated.key.publicKey.rawRepresentation]
        _ = try await v.verify(rotated.idToken(nonce: nil), issuer: issuer, clientId: clientId, nonce: nil)
        XCTAssertEqual(signer.fetches, 2)

        // A kid nobody publishes → one refetch, then fail. No loop.
        await assertThrows(BIDError.unknownKey("ghost")) {
            _ = try await v.verify(signer.idToken(nonce: nil, kid: "ghost"), issuer: issuer, clientId: clientId, nonce: nil)
        }
        XCTAssertEqual(signer.fetches, 3)
    }

    @MainActor
    func testGreetingNameFromIdToken() async throws {
        let signer = TestSigner(), t = FakeTransport(), auth = FakeAuthenticator.ok()
        await tokenEndpointEchoingNonce(t, signer: signer, auth: auth,
                                        claims: ["name": "Christian Broberg", "given_name": "Christian"])
        let login = BIDLogin(config: config, transport: t, storage: MemoryStore(), jwks: signer)
        let user = try await login.signIn(using: auth)
        XCTAssertEqual(user.greetingName, "Christian")
        let stored = try await login.currentUser()
        XCTAssertEqual(stored?.greetingName, "Christian")
        let userinfoCalls = await t.requests.filter { $0.url?.path.contains("userinfo") == true }.count
        XCTAssertEqual(userinfoCalls, 0, "no userinfo call")

        let fallback = IdTokenClaims(payload: ["name": "Christian Broberg"])
        XCTAssertEqual(fallback.greetingName, "Christian Broberg")
    }

    // MARK: Storage

    func testTokensStoredThisDeviceOnly() throws {
        let store = KeychainStore(clientId: clientId, accessGroup: "7NAG4UJCT9.com.cardmem.mobile.shared")
        let attrs = store.writeAttributes(Data("x".utf8))
        XCTAssertEqual(attrs[kSecAttrAccessible as String] as! CFString, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly)
        let q = store.baseQuery()
        XCTAssertEqual(q[kSecAttrSynchronizable as String] as? Bool, false, "never iCloud-synced")
        XCTAssertEqual(q[kSecAttrAccessGroup as String] as? String, "7NAG4UJCT9.com.cardmem.mobile.shared")
        XCTAssertEqual(q[kSecClass as String] as! CFString, kSecClassGenericPassword)
        XCTAssertNil(KeychainStore(clientId: clientId, accessGroup: nil).baseQuery()[kSecAttrAccessGroup as String])

        // The default storage is the Keychain — never UserDefaults.
        let before = UserDefaults.standard.dictionaryRepresentation().keys.filter { $0.contains("bid") }
        let login = BIDLogin(config: config)
        XCTAssertTrue(Mirror(reflecting: login).children.contains { $0.value is KeychainStore })
        XCTAssertEqual(UserDefaults.standard.dictionaryRepresentation().keys.filter { $0.contains("bid") }, before)
    }

    // MARK: Refresh

    func testRefreshRotationAtomic() async throws {
        let signer = TestSigner(), t = FakeTransport()
        let store = MemoryStore(TokenSet(accessToken: "at-old", refreshToken: "rt-old", idToken: nil,
                                         expiresAt: Date().addingTimeInterval(-10)))
        await t.on("/oauth2/token") { r in
            XCTAssertEqual(form(r)["grant_type"], "refresh_token")
            XCTAssertEqual(form(r)["refresh_token"], "rt-old")
            return (200, json(["access_token": "at-new", "refresh_token": "rt-new", "expires_in": 3600]))
        }
        let login = BIDLogin(config: config, transport: t, storage: store, jwks: signer)

        // A failed write keeps the OLD set intact — never a moment with no usable refresh token.
        store.failNextSave = true
        await assertThrows(BIDError.keychain(-1)) { _ = try await login.accessToken() }
        XCTAssertEqual(store.current?.refreshToken, "rt-old")

        // A successful rotation replaces the whole set in one write; nothing was deleted on the way.
        await t.on("/oauth2/token") { _ in (200, json(["access_token": "at-new", "refresh_token": "rt-new", "expires_in": 3600])) }
        let at = try await login.accessToken()
        XCTAssertEqual(at, "at-new")
        XCTAssertEqual(store.current?.refreshToken, "rt-new")
        XCTAssertEqual(store.log, ["save:rt-new"])
    }

    func testConcurrentRefreshSerialized() async throws {
        let signer = TestSigner(), t = FakeTransport()
        let store = MemoryStore(TokenSet(accessToken: "at-old", refreshToken: "rt-old", idToken: nil,
                                         expiresAt: Date().addingTimeInterval(-10)))
        await t.on("/oauth2/token") { _ in
            try await Task.sleep(nanoseconds: 100_000_000)
            return (200, json(["access_token": "at-new", "refresh_token": "rt-new", "expires_in": 3600]))
        }
        let login = BIDLogin(config: config, transport: t, storage: store, jwks: signer)
        let tokens = try await withThrowingTaskGroup(of: String.self) { g in
            for _ in 0..<20 { g.addTask { try await login.accessToken() } }
            return try await g.reduce(into: []) { $0.append($1) }
        }
        XCTAssertEqual(Set(tokens), ["at-new"])
        let refreshCalls = await t.requests(to: "/oauth2/token").count
        XCTAssertEqual(refreshCalls, 1, "one refresh for twenty callers — the rotated token is never reused")
    }

    func testInvalidGrantSignsOut() async throws {
        let signer = TestSigner(), t = FakeTransport()
        let store = MemoryStore(TokenSet(accessToken: "at", refreshToken: "rt-revoked", idToken: nil,
                                         expiresAt: Date().addingTimeInterval(-10)))
        await t.on("/oauth2/token") { _ in (400, json(["error": "invalid_grant"])) }
        let login = BIDLogin(config: config, transport: t, storage: store, jwks: signer)
        await assertThrows(BIDError.invalidGrant) { _ = try await login.accessToken() }
        XCTAssertNil(store.current, "tokens deleted")
        // The next call says «log ind igen» without another request — no loop.
        await assertThrows(BIDError.notSignedIn) { _ = try await login.accessToken() }
        let calls = await t.requests(to: "/oauth2/token").count
        XCTAssertEqual(calls, 1)
    }

    // MARK: Logout

    func testLogoutRevokesAndClears() async throws {
        let signer = TestSigner(), t = FakeTransport()
        let store = MemoryStore(TokenSet(accessToken: "at", refreshToken: "rt-1", idToken: signer.idToken(nonce: nil),
                                         expiresAt: Date().addingTimeInterval(3600)))
        await t.on("/oauth2/revoke") { _ in (200, Data()) }
        let result = try await BIDLogin(config: config, transport: t, storage: store, jwks: signer).signOut()

        XCTAssertEqual(result, SignOutResult(revoked: true, revokeError: nil))
        XCTAssertNil(store.current)
        let revokes = await t.requests(to: "/oauth2/revoke")
        let revoke = try XCTUnwrap(revokes.first)
        XCTAssertEqual(form(revoke)["token"], "rt-1")
        XCTAssertEqual(form(revoke)["token_type_hint"], "refresh_token")
        XCTAssertEqual(form(revoke)["client_id"], clientId)
        // Signs out of the APP, not of BID (D-376ffa): no end-session call.
        let all = await t.requests
        XCTAssertFalse(all.contains { $0.url?.path == "/oauth2/end-session" })

        // Revoke failing (offline) still signs out locally and says why.
        let store2 = MemoryStore(TokenSet(accessToken: "at", refreshToken: "rt-2", idToken: nil, expiresAt: Date()))
        let r2 = try await BIDLogin(config: config, transport: FakeTransport(), storage: store2, jwks: signer).signOut()
        XCTAssertNil(store2.current)
        XCTAssertFalse(r2.revoked)
        XCTAssertNotNil(r2.revokeError)

        // The next sign-in can ask BID to show its dialog.
        let auth = FakeAuthenticator.ok()
        await tokenEndpointEchoingNonce(t, signer: signer, auth: auth)
        _ = try await BIDLogin(config: config, transport: t, storage: MemoryStore(), jwks: signer)
            .signIn(using: auth, prompt: "login")
        let q = await MainActor.run { query(auth.opened[0].url) }
        XCTAssertEqual(q["prompt"], "login")
    }

    // MARK: API use

    func testNoIdTokenAsBearerHelper() async throws {
        let signer = TestSigner()
        let idToken = signer.idToken(nonce: nil)
        let store = MemoryStore(TokenSet(accessToken: "the-access-token", refreshToken: "rt", idToken: idToken,
                                         expiresAt: Date().addingTimeInterval(3600)))
        let login = BIDLogin(config: config, transport: FakeTransport(), storage: store, jwks: signer)
        let r = try await login.authorize(URLRequest(url: URL(string: "https://api.example/x")!))
        XCTAssertEqual(r.value(forHTTPHeaderField: "Authorization"), "Bearer the-access-token")
        XCTAssertFalse(r.allHTTPHeaderFields!.values.contains { $0.contains(idToken) })

        // The README shows the access_token path and never the id_token as a bearer.
        let readme = try String(contentsOf: URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("README.md"))
        XCTAssertTrue(readme.contains("authorize("))
        XCTAssertFalse(readme.range(of: #"Bearer[^\n]*idToken"#, options: .regularExpression) != nil)
    }
}

func assertThrows<E: Error & Equatable>(_ expected: E, file: StaticString = #filePath, line: UInt = #line,
                                        _ body: () async throws -> Void) async {
    do {
        try await body()
        XCTFail("expected \(expected), nothing was thrown", file: file, line: line)
    } catch let e as E {
        XCTAssertEqual(e, expected, file: file, line: line)
    } catch {
        XCTFail("expected \(expected), got \(error)", file: file, line: line)
    }
}

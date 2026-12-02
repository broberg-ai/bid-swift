import Foundation
import XCTest
@testable import BIDLogin

/// Integration tests against BID's local copy (broberg-id `bun run scripts/fikstur.ts 50947`), never production.
/// Run with BID_FIXTURE_ISSUER=http://localhost:50947; skipped when unset. CI sets it (.github/workflows/test.yml).
final class FixtureTests: XCTestCase {
    private var issuerURL: URL!
    private var cfg: BIDConfig!
    private let transport = NoProductionTransport()

    override func setUpWithError() throws {
        guard let s = ProcessInfo.processInfo.environment["BID_FIXTURE_ISSUER"], let u = URL(string: s) else {
            throw XCTSkip("BID_FIXTURE_ISSUER not set — BID's fixture is not running")
        }
        issuerURL = u
        cfg = BIDConfig(issuer: u, clientId: "bid-swift-test", redirectURI: URL(string: "com.cardmem.mobile://callback")!)
    }

    func testFixtureIsNotProduction() async throws {
        XCTAssertNotEqual(issuerURL.host, "id.broberg.ai")
        await assertThrows(NoProductionTransport.Refused.production) {
            _ = try await self.transport.send(URLRequest(url: URL(string: "https://id.broberg.ai/jwks")!))
        }
    }

    func testFixtureDiscoveryMatchesPackage() async throws {
        let (data, r) = try await transport.send(URLRequest(url: issuerURL.appendingPathComponent(".well-known/openid-configuration")))
        XCTAssertEqual(r.statusCode, 200)
        let d = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(d["issuer"] as? String, cfg.issuer.absoluteString)
        XCTAssertEqual(d["authorization_endpoint"] as? String, cfg.authorizeURL.absoluteString)
        XCTAssertEqual(d["token_endpoint"] as? String, cfg.tokenURL.absoluteString)
        XCTAssertEqual(d["jwks_uri"] as? String, cfg.jwksURL.absoluteString)
        XCTAssertEqual(d["revocation_endpoint"] as? String, cfg.revokeURL.absoluteString)
        XCTAssertTrue((d["id_token_signing_alg_values_supported"] as? [String] ?? []).contains("EdDSA"))
        XCTAssertEqual(d["code_challenge_methods_supported"] as? [String], ["S256"])
        XCTAssertEqual(d["authorization_response_iss_parameter_supported"] as? Bool, true)
    }

    func testFixtureJwksIsEd25519() async throws {
        let keys = try await HTTPJWKSSource(url: cfg.jwksURL, transport: transport).fetchKeys()
        XCTAssertFalse(keys.isEmpty)
        XCTAssertTrue(keys.values.allSatisfy { $0.count == 32 })
    }

    func testFixtureAcceptsAuthorizeRequest() async throws {
        let login = BIDLogin(config: cfg, transport: transport, storage: MemoryStore())
        let url = login.authorizeURL(pkce: PKCE(), state: "s", nonce: "n")
        let (_, r) = try await transport.send(URLRequest(url: url))
        let location = r.value(forHTTPHeaderField: "Location") ?? ""
        XCTAssertTrue((200..<400).contains(r.statusCode), "authorize answered \(r.statusCode)")
        XCTAssertFalse(location.contains("error="), "BID refused the request: \(location)")
    }

    func testFixtureInvalidGrantSignsOut() async throws {
        let store = MemoryStore(TokenSet(accessToken: "at", refreshToken: "not-a-real-refresh-token", idToken: nil,
                                         expiresAt: Date().addingTimeInterval(-10)))
        let login = BIDLogin(config: cfg, transport: transport, storage: store)
        await assertThrows(BIDError.invalidGrant) { _ = try await login.accessToken() }
        XCTAssertNil(store.current)
    }

    /// BID answers an unknown refresh token with 400 invalid_token (measured 2/12; RFC 7009 would say 200). Sign-out
    /// must still clear locally and report why revocation did not happen. A real revocation is proven on device.
    func testFixtureRevokeUnknownTokenStillSignsOut() async throws {
        let store = MemoryStore(TokenSet(accessToken: "at", refreshToken: "not-a-real-refresh-token", idToken: nil,
                                         expiresAt: Date()))
        let result = try await BIDLogin(config: cfg, transport: transport, storage: store).signOut()
        XCTAssertNil(store.current)
        XCTAssertEqual(result, SignOutResult(revoked: false, revokeError: "HTTP 400"))
        let revokes = await transportRequests(to: "/oauth2/revoke")
        XCTAssertEqual(revokes, 1, "the package did call BID's revoke endpoint")
    }

    private func transportRequests(to path: String) async -> Int { transport.paths.filter { $0 == path }.count }
}

/// Real HTTP, but refuses production and never follows redirects (so a test sees BID's own answer).
final class NoProductionTransport: NSObject, HTTPTransport, URLSessionTaskDelegate, @unchecked Sendable {
    enum Refused: Error, Equatable { case production }
    private lazy var session = URLSession(configuration: .ephemeral, delegate: self, delegateQueue: nil)
    private let lock = NSLock()
    private var _paths: [String] = []
    var paths: [String] { lock.withLock { _paths } }

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        guard request.url?.host != "id.broberg.ai" else { throw Refused.production }
        lock.withLock { _paths.append(request.url?.path ?? "") }
        let (data, response) = try await session.data(for: request)
        return (data, response as! HTTPURLResponse)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest) async -> URLRequest? { nil }
}

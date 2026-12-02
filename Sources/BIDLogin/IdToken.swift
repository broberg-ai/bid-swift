import CryptoKit
import Foundation

/// The claims BIDLogin reads from BID's id_token (EdDSA / Ed25519).
public struct IdTokenClaims: Equatable, Sendable {
    public let iss: String, sub: String, aud: [String], exp: Date, iat: Date
    public let nonce: String?, name: String?, givenName: String?, familyName: String?, picture: String?
    /// The name to greet the user with: given_name ?? name (spec F084.269).
    public var greetingName: String? { givenName ?? name }
}

/// Fetches BID's JWKS. Injected so tests never touch the network.
public protocol JWKSSource: Sendable { func fetchKeys() async throws -> [String: Data] } // kid -> raw Ed25519 x

public actor IdTokenVerifier {
    private let source: JWKSSource
    private var keys: [String: Data] = [:]
    public private(set) var fetchCount = 0
    public init(source: JWKSSource) { self.source = source }

    /// Verifies signature (EdDSA), iss, aud = clientId, exp, iat and nonce. An unknown kid refetches the JWKS ONCE.
    public func verify(_ token: String, issuer: String, clientId: String, nonce: String?, now: Date = Date(),
                       leeway: TimeInterval = 60) async throws -> IdTokenClaims {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3, let hData = Data(base64URL: parts[0]), let pData = Data(base64URL: parts[1]),
              let sig = Data(base64URL: parts[2]),
              let header = try? JSONSerialization.jsonObject(with: hData) as? [String: Any],
              let p = try? JSONSerialization.jsonObject(with: pData) as? [String: Any]
        else { throw BIDError.badIdToken("not a JWS") }
        guard header["alg"] as? String == "EdDSA" else { throw BIDError.badIdToken("alg must be EdDSA") }
        let kid = header["kid"] as? String ?? ""
        if keys[kid] == nil { keys = try await source.fetchKeys(); fetchCount += 1 }
        guard let raw = keys[kid] else { throw BIDError.unknownKey(kid) }
        let pub = try Curve25519.Signing.PublicKey(rawRepresentation: raw)
        guard pub.isValidSignature(sig, for: Data((parts[0] + "." + parts[1]).utf8)) else { throw BIDError.signatureInvalid }

        guard p["iss"] as? String == issuer else { throw BIDError.issMismatch }
        let aud: [String] = (p["aud"] as? [String]) ?? ((p["aud"] as? String).map { [$0] } ?? [])
        guard aud.contains(clientId) else { throw BIDError.badIdToken("aud") }
        guard let exp = p["exp"] as? Double, let iat = p["iat"] as? Double else { throw BIDError.badIdToken("exp/iat") }
        guard Date(timeIntervalSince1970: exp) > now.addingTimeInterval(-leeway) else { throw BIDError.badIdToken("expired") }
        guard Date(timeIntervalSince1970: iat) < now.addingTimeInterval(leeway) else { throw BIDError.badIdToken("iat in future") }
        if let nonce, p["nonce"] as? String != nonce { throw BIDError.nonceMismatch }
        return IdTokenClaims(payload: p)
    }
}

extension IdTokenClaims {
    init(payload p: [String: Any]) {
        let aud: [String] = (p["aud"] as? [String]) ?? ((p["aud"] as? String).map { [$0] } ?? [])
        self.init(iss: p["iss"] as? String ?? "", sub: p["sub"] as? String ?? "", aud: aud,
                  exp: Date(timeIntervalSince1970: p["exp"] as? Double ?? 0),
                  iat: Date(timeIntervalSince1970: p["iat"] as? Double ?? 0), nonce: p["nonce"] as? String,
                  name: p["name"] as? String, givenName: p["given_name"] as? String,
                  familyName: p["family_name"] as? String, picture: p["picture"] as? String)
    }

    /// Reads the claims of an id_token that was VERIFIED when it was stored in the Keychain. Never use on a token
    /// that has not passed `IdTokenVerifier.verify`.
    static func decodeStored(_ token: String) throws -> IdTokenClaims? {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, let data = Data(base64URL: String(parts[1])),
              let p = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
        return IdTokenClaims(payload: p)
    }
}

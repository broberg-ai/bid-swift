import CryptoKit
import Foundation

/// PKCE S256 only (BID refuses `plain`). 32 random bytes → base64url verifier.
public struct PKCE: Equatable {
    public let verifier: String
    public let challenge: String
    public let method = "S256"

    public init(randomBytes: (Int) -> Data = BIDRandom.bytes) {
        let v = randomBytes(32).base64URLEncodedString()
        self.verifier = v
        self.challenge = Data(SHA256.hash(data: Data(v.utf8))).base64URLEncodedString()
    }
}

public enum BIDRandom {
    /// Cryptographically secure random bytes (SecRandomCopyBytes). Fails closed.
    public static func bytes(_ count: Int) -> Data {
        var d = Data(count: count)
        let status = d.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, count, $0.baseAddress!) }
        precondition(status == errSecSuccess, "SecRandomCopyBytes failed")
        return d
    }
    public static func token() -> String { bytes(32).base64URLEncodedString() }
}

extension Data {
    func base64URLEncodedString() -> String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
    init?(base64URL s: String) {
        var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b += "=" }
        self.init(base64Encoded: b)
    }
}

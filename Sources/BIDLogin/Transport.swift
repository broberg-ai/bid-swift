import Foundation

/// The HTTP seam. Production uses URLSession; tests inject a fake so no test ever touches the network.
public protocol HTTPTransport: Sendable {
    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse)
}

public struct URLSessionTransport: HTTPTransport {
    private let session: URLSession
    public init(session: URLSession = .shared) { self.session = session }

    public func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw BIDError.http(-1) }
        return (data, http)
    }
}

enum Form {
    /// RFC 6749 application/x-www-form-urlencoded: only unreserved characters stay literal.
    private static let unreserved = CharacterSet(charactersIn:
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")

    static func encode(_ fields: [(String, String)]) -> Data {
        let body = fields.map { k, v in
            "\(k.addingPercentEncoding(withAllowedCharacters: unreserved)!)=\(v.addingPercentEncoding(withAllowedCharacters: unreserved)!)"
        }.joined(separator: "&")
        return Data(body.utf8)
    }

    static func post(_ url: URL, _ fields: [(String, String)]) -> URLRequest {
        var r = URLRequest(url: url)
        r.httpMethod = "POST"
        r.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        r.setValue("application/json", forHTTPHeaderField: "Accept")
        r.httpBody = encode(fields)
        return r
    }
}

/// BID's JWKS over HTTP: OKP / Ed25519 keys only, kid → raw 32-byte public key.
public struct HTTPJWKSSource: JWKSSource {
    private let url: URL
    private let transport: HTTPTransport
    public init(url: URL, transport: HTTPTransport) { self.url = url; self.transport = transport }

    public func fetchKeys() async throws -> [String: Data] {
        var r = URLRequest(url: url)
        r.setValue("application/json", forHTTPHeaderField: "Accept")
        let (data, response) = try await transport.send(r)
        guard response.statusCode == 200 else { throw BIDError.http(response.statusCode) }
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let keys = obj["keys"] as? [[String: Any]] else { throw BIDError.badIdToken("jwks not a key set") }
        var out: [String: Data] = [:]
        for k in keys where k["kty"] as? String == "OKP" && k["crv"] as? String == "Ed25519" {
            if let kid = k["kid"] as? String, let x = k["x"] as? String, let raw = Data(base64URL: x) { out[kid] = raw }
        }
        return out
    }
}

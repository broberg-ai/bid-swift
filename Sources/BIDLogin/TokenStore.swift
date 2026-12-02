import Foundation
import Security

/// The full token set, stored as ONE Keychain item so a rotation is a single atomic replace.
public struct TokenSet: Codable, Equatable, Sendable {
    public var accessToken: String
    public var refreshToken: String?
    public var idToken: String?
    public var expiresAt: Date
    public init(accessToken: String, refreshToken: String?, idToken: String?, expiresAt: Date) {
        self.accessToken = accessToken; self.refreshToken = refreshToken; self.idToken = idToken; self.expiresAt = expiresAt
    }
}

public protocol TokenStorage: Sendable {
    func load() throws -> TokenSet?
    /// Replaces the stored set in one operation — the old set is gone only once the new one is written.
    func save(_ tokens: TokenSet) throws
    func delete() throws
}

/// Keychain storage: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, never synchronized, never UserDefaults.
public struct KeychainStore: TokenStorage {
    public let service: String
    public let account = "tokens"
    public let accessGroup: String?

    public init(clientId: String, accessGroup: String?) {
        self.service = "ai.broberg.bid.\(clientId)"
        self.accessGroup = accessGroup
    }

    /// Identifies the item. Exposed for tests.
    public func baseQuery() -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let accessGroup { q[kSecAttrAccessGroup as String] = accessGroup }
        return q
    }

    /// The attributes written with the value. Exposed for tests.
    public func writeAttributes(_ data: Data) -> [String: Any] {
        [kSecValueData as String: data,
         kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
    }

    public func load() throws -> TokenSet? {
        var q = baseQuery()
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = out as? Data else { throw BIDError.keychain(status) }
        return try JSONDecoder().decode(TokenSet.self, from: data)
    }

    public func save(_ tokens: TokenSet) throws {
        let data = try JSONEncoder().encode(tokens)
        let attrs = writeAttributes(data)
        var status = SecItemUpdate(baseQuery() as CFDictionary, attrs as CFDictionary)
        if status == errSecItemNotFound {
            status = SecItemAdd(baseQuery().merging(attrs) { $1 } as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw BIDError.keychain(status) }
    }

    public func delete() throws {
        let status = SecItemDelete(baseQuery() as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw BIDError.keychain(status) }
    }
}

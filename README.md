# bid-swift — BIDLogin

Native BID (id.broberg.ai) login for iOS apps as a Swift Package: `ASWebAuthenticationSession` + PKCE S256,
local EdDSA id_token verification (CryptoKit), Keychain storage (this device only), atomic refresh-token rotation.
No third-party dependencies. The package draws no UI — the system sign-in sheet is the only screen.

Spec and named tests: broberg-id `docs/features/F084.269-swift-login-pakke.md`.

## Install

Xcode → File → Add Package Dependencies → `https://github.com/broberg-ai/bid-swift`, or in `Package.swift`:

```swift
.package(url: "https://github.com/broberg-ai/bid-swift", from: "0.1.0")
```

## Use

```swift
import BIDLogin

let bid = BIDLogin(config: BIDConfig(
    clientId: "your-client-id",                                   // registered in BID, public, PKCE
    redirectURI: URL(string: "com.example.app://callback")!,      // exact match against BID's list
    keychainAccessGroup: "TEAMID.com.example.app.shared"))        // optional: share with app extensions

let user = try await bid.signIn(presentationAnchor: window)       // opens BID, returns the person
greeting.text = "Hej \(user.greetingName ?? "")"                  // given_name ?? name, from the id_token

let request = try await bid.authorize(URLRequest(url: apiURL))    // Authorization: Bearer <access_token>
```

- `redirectURI` may be a custom scheme (`com.example.app://callback`, every iOS 15+) or a claimed https URL
  (Associated Domains, iOS 17.4+; earlier systems get `BIDError.unsupportedRedirect`). It must match BID's
  registration exactly.
- `bid.currentUser()` — the stored person after a relaunch, or `nil` when signed out.
- `bid.accessToken()` — refreshes when needed. Concurrent calls share one refresh.
- `BIDError.invalidGrant` / `BIDError.notSignedIn` → show «Log ind». The tokens are already gone; nothing retries.
- `bid.signOut()` — signs out of THIS APP, not of BID: clears the Keychain and revokes the refresh token.
  `SignOutResult.revoked` tells whether BID accepted the revocation; local sign-out happens regardless. The next
  `signIn(presentationAnchor:prompt: "login")` shows BID's dialog so the person can pick an account.

## API calls: access_token, never id_token

Send the **access_token** (via `authorize(_:)`) to your API, or exchange it once for your own session. The id_token
proves who signed in *to this app*; it is not an API key and the package offers no helper that sends it.

## Security properties

| Property | How |
|---|---|
| PKCE | S256 only, 32 random bytes (`SecRandomCopyBytes`) |
| Callback | `state` random per login and checked; `iss` must equal the issuer (RFC 9207) |
| id_token | EdDSA/Ed25519 against `/jwks` by `kid`, `iss`, `aud`, `exp`, `iat`, `nonce`; unknown `kid` → one JWKS refetch |
| Storage | one Keychain item, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, not synchronizable, never UserDefaults |
| Refresh | the new set (new refresh token) replaces the old in one Keychain write; refreshes are serialized |

## Develop

`swift test` on macOS with Xcode. Unit tests never touch the network.

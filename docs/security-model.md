# 🛡️ Security Model & Cryptography Specification

This document defines the cryptographic architecture, threat mitigation strategies, and token lifecycle management within **GoAuth**.

---

## 1. Asymmetric Cryptography & Key Management

### RSA 2048-bit Signing Architecture
- **Algorithm**: `RS256` (RSA Signature with SHA-256).
- **Key Storage**:
  - `private.pem`: Stored securely with read-only permissions (`0400`) within the Provider container.
  - `public.pem`: Transformed dynamically into **JSON Web Key Set (JWKS)** format defined in RFC 7517.
- **Key Identifier (`kid`)**: Tokens are stamped with `kid: "key-2026-01"` in their header to enable seamless key rollover without downtime.

```
                    +---------------------------+
                    | RSA Private Key (2048-bit)|
                    | (Provider Only)           |
                    +-------------+-------------+
                                  |
               Signs              v
          +--------------------------------------------+
          | Access Token (JWT)   |   ID Token (JWT)    |
          +--------------------------------------------+
                                  |
                                  | Verifies with
                                  v
                    +---------------------------+
                    | JWKS Endpoint (Public)    |
                    | /.well-known/jwks.json    |
                    +-------------+-------------+
                                  |
                         Fetched by Consumers
                                  v
                    +---------------------------+
                    | Resource Server (:8081)   |
                    | & External Relying Parties|
                    +---------------------------+
```

---

## 2. Threat Modeling & Defenses

| Threat Scenario | Vector / Description | GoAuth Mitigation |
| :--- | :--- | :--- |
| **Auth Code Interception** | Malicious apps intercept auth code via OS-level custom URI schemes. | **Enforced PKCE (`S256`)**: The attacker cannot exchange the code without the original unhashed `code_verifier`. |
| **Timing Attacks** | Attackers infer string equality or hash matches by measuring response latency. | **Constant-Time Comparison**: `crypto/subtle.ConstantTimeCompare` is used for PKCE hashes, tokens, and secret checks. |
| **CSRF / State Replay** | Attacker tricks user into completing an auth request initiated by the attacker. | **Mandatory `state` & `nonce`**: Verified on callback and embedded inside signed ID Tokens. |
| **Token Replay (Refresh)** | An intercepted refresh token is reused by an attacker. | **Refresh Token Rotation (RTR)**: Tokens are single-use; presentation of a revoked token triggers token invalidation. |
| **Credential Leakage** | Database compromise exposes client secrets and passwords. | **Adaptive Password Hashing**: Passwords and client secrets are hashed using `bcrypt` (cost 12). |
| **Redirect URI Hijacking** | Attacker registers a wildcard or partial redirect URI to steal codes. | **Exact String Matching**: No wildcards; redirect URIs must match pre-registered URI lists verbatim. |

---

## 3. JWT Token Claims & Specifications

### Access Token Claims (Audience: Resource Server)
```json
{
  "iss": "http://localhost:8080",
  "sub": "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11",
  "aud": ["api://resource-server", "nextjs-client"],
  "exp": 1771146000,
  "iat": 1771142400,
  "client_id": "nextjs-client",
  "scope": "openid profile email offline_access"
}
```

### ID Token Claims (Audience: Client Application)
```json
{
  "iss": "http://localhost:8080",
  "sub": "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11",
  "aud": ["nextjs-client"],
  "exp": 1771146000,
  "iat": 1771142400,
  "nonce": "nonce_123",
  "email": "developer@example.com",
  "name": "John Developer",
  "picture": "https://avatars.githubusercontent.com/u/9919?v=4"
}
```

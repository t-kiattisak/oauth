# 🔄 OAuth 2.0 + PKCE & OpenID Connect Flow

This document details the complete end-to-end authentication and token issuance workflow implemented across the **GoAuth** Identity Provider, Next.js Web Client, and Protected Resource Server.

---

## 1. Complete Sequence Diagram (RFC 6749 + RFC 7636 + OIDC)

```mermaid
sequenceDiagram
    autonumber
    actor User as End User (Browser)
    participant Client as Web Client (Next.js :3000)
    participant Provider as GoAuth Provider (:8080)
    participant DB as PostgreSQL Database
    participant RS as Resource Server (:8081)

    Note over Client: Step 1: Initiate Auth Flow with PKCE
    Client->>Client: Generate random `code_verifier`<br/>Compute `code_challenge = BASE64URL(SHA256(code_verifier))`
    Client->>User: Redirect to Authorization Endpoint
    User->>Provider: GET /oauth/authorize?client_id=nextjs-client&response_type=code<br/>&scope=openid profile email offline_access<br/>&redirect_uri=http://localhost:3000/api/auth/callback/custom-oidc<br/>&code_challenge=xyz...&code_challenge_method=S256&state=state_abc&nonce=nonce_123

    Note over Provider: Step 2: Authentication & Consent
    Provider->>Provider: Validate `client_id`, `redirect_uri`, `scope`
    Provider-->>User: 302 Redirect to /oauth/login with parameters preserved
    User->>Provider: GET /oauth/login (Render Login Screen)
    User->>Provider: POST /oauth/login (Email + Password)
    Provider->>DB: Verify bcrypt password hash
    Provider-->>User: Render Consent Screen (Request scopes)
    User->>Provider: POST /oauth/consent (User approves)

    Note over Provider: Step 3: Issue Ephemeral Authorization Code
    Provider->>Provider: Generate 32-byte secure random `code` (TTL: 5 min)
    Provider->>DB: Save `code`, `user_id`, `code_challenge`, `nonce`
    Provider-->>User: 302 Redirect to client redirect_uri?code=auth_code_123&state=state_abc
    User->>Client: GET /api/auth/callback/custom-oidc?code=auth_code_123&state=state_abc

    Note over Client: Step 4: Token Exchange with Code Verifier
    Client->>Provider: POST /oauth/token<br/>grant_type=authorization_code<br/>&code=auth_code_123<br/>&code_verifier=original_verifier<br/>&client_id=nextjs-client&client_secret=...
    Provider->>DB: Fetch & atomically mark `code` as used
    Provider->>Provider: Verify PKCE: SHA256(code_verifier) == stored code_challenge
    Provider->>Provider: Sign Access Token (RS256, 1 hr)
    Provider->>Provider: Sign ID Token (RS256, 1 hr with user claims & nonce)
    Provider->>DB: Store Refresh Token (if offline_access granted)
    Provider-->>Client: 200 OK: { access_token, id_token, refresh_token, token_type: "Bearer", expires_in: 3600 }

    Note over Client: Step 5: Consume Protected Resource
    Client->>RS: GET /api/v1/userinfo (Header: "Authorization: Bearer <access_token>")
    RS->>RS: Verify JWT RS256 signature using Provider's JWKS
    RS->>DB: Fetch User details by claims `sub`
    RS-->>Client: 200 OK: { sub, name, email, picture, email_verified }
```

---

## 2. PKCE (RFC 7636) Cryptographic Mechanism

Proof Key for Code Exchange prevents authorization code injection and interception attacks:

```
+-------------------+                          +-------------------+
|                   |  code_challenge =        |                   |
|                   |  BASE64URL(SHA256(V))    |                   |
|   Client App      | -----------------------> | Identity Provider |
|  (Stores V        |                          | (Stores challenge)|
|   in memory)      |                          |                   |
|                   |  code_verifier = V       |                   |
|                   | -----------------------> | (Validates hash)  |
+-------------------+                          +-------------------+
```

1. **Generation**:
   - `code_verifier`: Cryptographically random string of 43 to 128 characters `[A-Z, a-z, 0-9, -, ., _, ~]`.
   - `code_challenge`: `BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))` (without `=` padding).
   - `code_challenge_method`: `S256` (enforced).

2. **Validation**:
   - During the `/oauth/token` exchange, the server hashes the received `code_verifier` with SHA-256 and validates it against the stored `code_challenge` using constant-time byte comparison (`subtle.ConstantTimeCompare`).

---

## 3. Refresh Token Rotation (RTR) Flow

```mermaid
sequenceDiagram
    autonumber
    participant Client as Client Application
    participant Provider as Identity Provider
    participant DB as PostgreSQL Database

    Client->>Provider: POST /oauth/token (grant_type=refresh_token, refresh_token=RT_1)
    Provider->>DB: Find RT_1 in refresh_tokens table
    alt Token already revoked or expired
        Provider-->>Client: 400 Bad Request ("invalid_grant")
    else Token valid
        Provider->>DB: Mark RT_1 as revoked = TRUE
        Provider->>DB: Insert new RT_2 (New 30-day TTL)
        Provider->>Provider: Mint new Access Token & ID Token
        Provider-->>Client: 200 OK { access_token, refresh_token: RT_2, expires_in: 3600 }
    end
```

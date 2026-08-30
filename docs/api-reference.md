# 📡 API Reference Specification

This document provides endpoint contracts, query parameters, request headers, and response payloads for the **GoAuth Identity Provider** (`:8080`) and **Protected Resource Server** (`:8081`).

---

## 1. OpenID Connect Discovery

### `GET /.well-known/openid-configuration`
Returns OpenID Connect configuration and metadata.

#### Response `200 OK`
```json
{
  "issuer": "http://localhost:8080",
  "authorization_endpoint": "http://localhost:8080/oauth/authorize",
  "token_endpoint": "http://localhost:8080/oauth/token",
  "userinfo_endpoint": "http://localhost:8081/api/v1/userinfo",
  "jwks_uri": "http://localhost:8080/.well-known/jwks.json",
  "response_types_supported": ["code"],
  "subject_types_supported": ["public"],
  "id_token_signing_alg_values_supported": ["RS256"],
  "scopes_supported": ["openid", "profile", "email", "offline_access"],
  "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
  "code_challenge_methods_supported": ["S256", "plain"]
}
```

---

## 2. JSON Web Key Set (JWKS)

### `GET /.well-known/jwks.json`
Returns public keys used to verify tokens signed by the Identity Provider.

#### Response `200 OK`
```json
{
  "keys": [
    {
      "kty": "RSA",
      "use": "sig",
      "alg": "RS256",
      "kid": "key-2026-01",
      "n": "u1w8...modulus...",
      "e": "AQAB"
    }
  ]
}
```

---

## 3. Authorization Endpoint

### `GET /oauth/authorize`
Initiates the interactive login and user consent flow.

#### Query Parameters
| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `client_id` | String | **Yes** | Registered OAuth client identifier |
| `redirect_uri` | String | **Yes** | Must match one of the registered URIs |
| `response_type`| String | **Yes** | Must be `code` |
| `scope` | String | **Yes** | Space-separated list of scopes (`openid profile email offline_access`) |
| `state` | String | **Yes** | Opaque value used to prevent CSRF attacks |
| `code_challenge`| String | **Yes** | Base64URL-encoded SHA-256 hash of the code verifier |
| `code_challenge_method` | String | **Yes** | Must be `S256` |
| `nonce` | String | No | Cryptographic nonce embedded into the issued ID token |

#### Response
- `302 Found`: Redirects to `/oauth/login` with preserved parameters, followed by consent, and ultimately redirects to the client's `redirect_uri?code={code}&state={state}`.

---

## 4. Token Endpoint

### `POST /oauth/token`
Exchanges authorization code for JWT tokens or performs token refresh.

#### Request Headers
- `Content-Type: application/x-www-form-urlencoded`
- `Authorization: Basic <base64(client_id:client_secret)>` *(Optional if supplied in body)*

#### Grant Type: `authorization_code`
| Form Parameter | Required | Description |
| :--- | :--- | :--- |
| `grant_type` | **Yes** | Value: `authorization_code` |
| `code` | **Yes** | Single-use authorization code |
| `redirect_uri` | **Yes** | Must match the URI from the authorize step |
| `code_verifier`| **Yes** | Unhashed code verifier matching the `code_challenge` |
| `client_id` | Optional | Client ID if not passed via HTTP Basic Auth |
| `client_secret`| Optional | Client Secret if not passed via HTTP Basic Auth |

#### Response `200 OK`
```json
{
  "access_token": "eyJhbGciOiJSUzI1NiIs...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "refresh_token": "a1f9e...",
  "id_token": "eyJhbGciOiJSUzI1NiIs...",
  "scope": "openid profile email offline_access"
}
```

---

## 5. Protected Resource Server: UserInfo

### `GET /api/v1/userinfo`
Returns user identity details for an authorized Access Token.

#### Request Headers
- `Authorization: Bearer <access_token>`

#### Response `200 OK`
```json
{
  "sub": "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11",
  "name": "John Developer",
  "email": "developer@example.com",
  "email_verified": true,
  "picture": "https://avatars.githubusercontent.com/u/9919?v=4"
}
```

---

## 6. Token Revocation (RFC 7009)

### `POST /oauth/revoke`
Revokes an active Refresh Token or Access Token.

#### Request Headers
- `Content-Type: application/x-www-form-urlencoded`
- `Authorization: Basic <base64(client_id:client_secret)>` *(Optional if supplied in body)*

#### Form Parameters
| Parameter | Required | Description |
| :--- | :--- | :--- |
| `token` | **Yes** | The token string to revoke |
| `token_type_hint` | Optional | Hint: `refresh_token` or `access_token` |
| `client_id` | Optional | Client ID if not passed via HTTP Basic Auth |
| `client_secret` | Optional | Client Secret if not passed via HTTP Basic Auth |

#### Response `200 OK`
```json
{}
```
*(Note: per RFC 7009 Section 2.2, HTTP 200 is always returned even if the token was already revoked or does not exist).*

---

## 7. Token Introspection (RFC 7662)

### `POST /oauth/introspect`
Inspects an Access Token or Refresh Token and returns its active status and metadata claims.

#### Request Headers
- `Content-Type: application/x-www-form-urlencoded`
- `Authorization: Basic <base64(client_id:client_secret)>` *(Optional if supplied in body)*

#### Form Parameters
| Parameter | Required | Description |
| :--- | :--- | :--- |
| `token` | **Yes** | The token string to introspect |
| `token_type_hint` | Optional | Hint: `access_token` or `refresh_token` |
| `client_id` | Optional | Client ID if not passed via HTTP Basic Auth |
| `client_secret` | Optional | Client Secret if not passed via HTTP Basic Auth |

#### Response `200 OK` (Active Token)
```json
{
  "active": true,
  "scope": "openid profile email",
  "client_id": "nextjs-client",
  "sub": "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11",
  "exp": 1712345678,
  "iat": 1712342078,
  "iss": "http://localhost:8080",
  "token_type": "Bearer"
}
```

#### Response `200 OK` (Inactive / Expired / Revoked Token)
```json
{
  "active": false
}
```

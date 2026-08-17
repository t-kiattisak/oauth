# 💾 Database Schema & Data Model

This document outlines the relational data architecture, entity relationships, constraints, and indexing strategy for the **GoAuth** PostgreSQL database (`goauth_db`).

---

## 1. Entity Relationship (ER) Diagram

```mermaid
erDiagram
    USERS ||--o{ AUTHORIZATION_CODES : "issues"
    USERS ||--o{ REFRESH_TOKENS : "owns"
    OAUTH_CLIENTS ||--o{ AUTHORIZATION_CODES : "authorizes"
    OAUTH_CLIENTS ||--o{ REFRESH_TOKENS : "issues to"

    USERS {
        uuid id PK "DEFAULT uuid_generate_v4()"
        varchar email UK "Indexed, Not Null"
        varchar password_hash "Bcrypt (cost 12)"
        varchar name "Full Name"
        varchar picture "URL"
        boolean email_verified "Default true"
        timestamptz created_at
        timestamptz updated_at
    }

    OAUTH_CLIENTS {
        uuid id PK
        varchar client_id UK "Indexed, Not Null"
        varchar client_secret_hash "Bcrypt hash"
        varchar client_name "Display Name"
        text_array redirect_uris "Allowed exact URIs"
        text_array allowed_grant_types "e.g. auth_code, refresh_token"
        text_array allowed_scopes "e.g. openid, profile, email"
        boolean is_public "Default false"
        timestamptz created_at
    }

    AUTHORIZATION_CODES {
        varchar code PK "32-byte secure hex"
        varchar client_id FK "References oauth_clients(client_id)"
        uuid user_id FK "References users(id)"
        text redirect_uri "Validated redirect URI"
        text scope "Authorized scopes"
        varchar code_challenge "RFC 7636 PKCE"
        varchar code_challenge_method "Default 'S256'"
        varchar nonce "OIDC Nonce"
        timestamptz expires_at "5 minute TTL"
        boolean used "Default false"
        timestamptz created_at
    }

    REFRESH_TOKENS {
        varchar token PK "40-byte secure hex"
        varchar client_id FK "References oauth_clients(client_id)"
        uuid user_id FK "References users(id)"
        text scope "Granted scopes"
        boolean revoked "Default false"
        timestamptz expires_at "30 day TTL"
        timestamptz created_at
    }
```

---

## 2. Table Specifications & Indexes

### 1. `users`
Represents the primary user identity accounts.
- **Indexes**: `UNIQUE (email)` for $O(1)$ lookup during authentication.

### 2. `oauth_clients`
Represents registered client applications (SPAs, mobile apps, or backend web apps).
- **Indexes**: `UNIQUE (client_id)` for client verification.
- **Fields**:
  - `redirect_uris`: PostgreSQL `TEXT[]` array to store whitelist of exact match URIs.
  - `is_public`: Flag to allow PKCE-only authorization without requiring a client secret.

### 3. `authorization_codes`
Stores short-lived ephemeral authorization codes.
- **Composite Index**: `idx_auth_codes_lookup (code, used, expires_at)` to support fast atomic exchange queries.
- **Lifecycle / TTL**: 5 minutes. Cleaned up automatically or during queries.

### 4. `refresh_tokens`
Stores rotatable long-lived session refresh tokens.
- **Composite Index**: `idx_refresh_tokens_lookup (token, revoked, expires_at)`.
- **Lifecycle / TTL**: 30 days. Soft-revoked upon rotation for audit trail and replay attack detection.

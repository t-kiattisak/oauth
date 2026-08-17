# 🏗️ System Architecture & Component Design

This document details the architectural layout, service boundaries, communication protocols, and design principles of the **GoAuth** OAuth 2.0 & OpenID Connect (OIDC) Identity Provider ecosystem.

---

## 1. High-Level Architecture Overview

The system is structured into four decoupled subsystems operating within defined network and trust boundaries:

```mermaid
flowchart TB
    subgraph ClientLayer["🖥️ Client Layer"]
        Browser["User Agent / Web Browser"]
        NextClient["Next.js Web Client\n(App Router + NextAuth)\n:3000"]
    end

    subgraph IdentityLayer["🛡️ Identity & Authorization Layer"]
        Provider["GoAuth OIDC Provider\n(Go / Chi Router)\n:8080"]
        JWKS["JWKS Public Endpoint\n/.well-known/jwks.json"]
        AuthCodes["Ephemeral Auth Codes"]
    end

    subgraph ResourceLayer["📦 Resource Layer"]
        ResourceServer["Protected Resource Server\n(Go / Chi Router)\n:8081"]
        UserInfoAPI["/api/v1/userinfo"]
    end

    subgraph DataLayer["💾 Persistence Layer"]
        Postgres[("PostgreSQL 16\n(goauth_db)\n:5432")]
    end

    Browser <-->|1. Interactive Login & Consent| Provider
    Browser <-->|2. User Navigation & App UI| NextClient
    NextClient <-->|3. Token Exchange / Refresh (PKCE)| Provider
    NextClient <-->|4. Bearer API Requests| ResourceServer
    ResourceServer -.->|5. Fetch Public Key for Verification| JWKS
    Provider <-->|SQL Queries (pgx)| Postgres
    ResourceServer <-->|Fetch User Data| Postgres

    classDef client fill:#3b82f6,stroke:#1d4ed8,color:#ffffff,stroke-width:2px;
    classDef provider fill:#8b5cf6,stroke:#6d28d9,color:#ffffff,stroke-width:2px;
    classDef resource fill:#10b981,stroke:#047857,color:#ffffff,stroke-width:2px;
    classDef storage fill:#64748b,stroke:#334155,color:#ffffff,stroke-width:2px;

    class Browser,NextClient client;
    class Provider,JWKS,AuthCodes provider;
    class ResourceServer,UserInfoAPI resource;
    class Postgres storage;
```

---

## 2. Component Responsibilities

| Component | Port | Primary Responsibilities | Dependencies |
| :--- | :--- | :--- | :--- |
| **Identity Provider (`apps/provider`)** | `:8080` | • OpenID Configuration Discovery (`/.well-known/*`)<br>• User Authentication & Consent UI (`/oauth/login`, `/oauth/consent`)<br>• Short-lived Auth Code issuance<br>• Token Issuance (`RS256` signed Access & ID Tokens)<br>• Refresh Token rotation & revocation<br>• Public JWKS key distribution | PostgreSQL, RSA Private Key |
| **Resource Server (`apps/resource-server`)** | `:8081` | • Exposes protected domain APIs (`/api/v1/userinfo`)<br>• Decoupled Bearer Token verification using Provider's JWKS<br>• Stateless request authentication | Provider JWKS, PostgreSQL |
| **Web Client (`apps/web-client`)** | `:3000` | • Next.js 14+ frontend with NextAuth/Auth.js<br>• Initiates Authorization Code Flow with PKCE<br>• Secure token storage & session handling<br>• Invokes Resource Server with Bearer JWT | Provider (`:8080`), Resource Server (`:8081`) |
| **PostgreSQL Database** | `:5432` | • Persistence of Users, Registered OAuth Clients, Ephemeral Auth Codes, and Refresh Tokens | None |

---

## 3. Trust Boundaries & Security Enclaves

### A. Asymmetric Signing & Zero-Trust Token Verification
- **Private Key Isolation**: The RSA 2048-bit private key is stored exclusively in the Provider environment (`certs/private.pem` or secure vault). It is never shared with any other service.
- **Stateless Resource Server Validation**: The Resource Server **never communicates directly with the database for token validation**; instead, it parses incoming JWTs, extracts the Key ID (`kid`) from the header, and verifies the cryptographic signature using the Provider's public key fetched from `/.well-known/jwks.json`.

```mermaid
sequenceDiagram
    autonumber
    participant RS as Resource Server
    participant Provider as Identity Provider (JWKS)
    participant Client as Web Client / API Consumer

    Client->>RS: Request with Bearer JWT (kid: "key-2026-01")
    alt JWKS not in cache or key rotated
        RS->>Provider: GET /.well-known/jwks.json
        Provider-->>RS: Return Public Key (RS256 modulus & exponent)
    end
    Note over RS: Verify JWT signature locally using Public Key
    Note over RS: Validate Claims (iss, aud, exp, nbf)
    RS-->>Client: 200 OK (Protected Data)
```

---

## 4. Key Architectural Decisions (ADR)

### 1. Proof Key for Code Exchange (PKCE - RFC 7636) as Standard
* **Decision**: Enforce PKCE (`S256` method) across all clients, including confidential clients.
* **Rationale**: Eliminates authorization code interception attacks and prevents malicious apps from exchanging stolen codes.

### 2. Ephemeral Authorization Codes
* **Decision**: Auth codes are single-use, cryptographically random 32-byte tokens with a strict 5-minute Time-to-Live (TTL).
* **Rationale**: Minimizes the window of exposure. Once exchanged, the code is marked `used = true` immediately in an atomic database transaction.

### 3. Refresh Token Rotation (RTR)
* **Decision**: Issuing a new refresh token whenever an existing one is used, while revoking the previous one.
* **Rationale**: Detects token replay attacks. If an already-used refresh token is presented, the system flags the breach and revokes all tokens in the family.

### 4. Separation of Identity Provider & Resource Server
* **Decision**: Physical separation of Provider and Resource Server into distinct microservices.
* **Rationale**: Follows the principle of least privilege. The Resource Server only requires read access to public keys (JWKS) and domain data, without needing access to user credentials or signing keys.

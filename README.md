<div align="center">

# 🛡️ GoAuth
### Production-Grade OAuth 2.0 & OpenID Connect (OIDC) Identity Provider

[![Go Version](https://img.shields.io/badge/Go-1.22+-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://golang.org)
[![OAuth 2.0](https://img.shields.io/badge/OAuth_2.0-RFC_6749-3B82F6?style=for-the-badge&logo=auth0&logoColor=white)](https://datatracker.ietf.org/doc/html/rfc6749)
[![PKCE](https://img.shields.io/badge/PKCE-RFC_7636-10B981?style=for-the-badge&logo=security&logoColor=white)](https://datatracker.ietf.org/doc/html/rfc7636)
[![Next.js](https://img.shields.io/badge/Next.js_14/15-App_Router-000000?style=for-the-badge&logo=next.js&logoColor=white)](https://nextjs.org)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?style=for-the-badge&logo=postgresql&logoColor=white)](https://www.postgresql.org)
[![Docker](https://img.shields.io/badge/Docker-Compose_Ready-2496ED?style=for-the-badge&logo=docker&logoColor=white)](https://www.docker.com)
[![License](https://img.shields.io/badge/License-MIT-F59E0B?style=for-the-badge)](LICENSE)

<p align="center">
  <b>A zero-compromise, enterprise-grade Identity Provider ecosystem built with Golang, featuring RS256 token signing, dynamic JWKS discovery, PKCE S256 code exchange, and Next.js Auth.js client integration.</b>
</p>

[✨ Features](#-key-features) •
[🏗️ Architecture](#-system-architecture) •
[🔄 Auth Flow](#-authentication-flow-pkce--oidc) •
[🚀 Quick Start](#-quick-start) •
[📚 Documentation Index](#-documentation-index)

---

</div>

## 🌟 Key Features

| Capability | Standard / Technology | Description |
| :--- | :--- | :--- |
| **Identity Core** | OpenID Connect Core 1.0 | Full Discovery endpoint (`/.well-known/openid-configuration`), UserInfo endpoint, and ID Token claims. |
| **Auth Protocol** | RFC 6749 & RFC 7636 | Authorization Code Grant with mandatory **PKCE (Proof Key for Code Exchange)** via `S256`. |
| **Cryptographic Engine** | Asymmetric `RS256` & RFC 7517 | 2048-bit RSA key rotation with auto-published **JWKS** (`/.well-known/jwks.json`). |
| **Zero-Trust Validation** | Stateless Bearer Verification | Protected Resource Servers verify tokens independently via JWKS without hitting the central DB. |
| **Token Security** | RTR & Constant-Time Crypto | **Refresh Token Rotation (RTR)** with replay detection and `subtle.ConstantTimeCompare` timing defense. |
| **Client Ecosystem** | Next.js 14/15 (App Router) | Production-ready NextAuth/Auth.js client with session management & automatic PKCE handshake. |

---

## 🏗️ System Architecture

GoAuth is architected around strict service boundaries and the principle of least privilege:

```mermaid
flowchart TB
    %% Styling
    classDef client fill:#2563eb,stroke:#1d4ed8,color:#ffffff,stroke-width:2px;
    classDef provider fill:#7c3aed,stroke:#6d28d9,color:#ffffff,stroke-width:2px;
    classDef resource fill:#059669,stroke:#047857,color:#ffffff,stroke-width:2px;
    classDef storage fill:#475569,stroke:#334155,color:#ffffff,stroke-width:2px;

    subgraph ClientZone["🖥️ CLIENT ZONE"]
        Browser["👤 User Agent (Browser)"]
        NextClient["⚡ Next.js Client App\n(App Router + NextAuth)\nPort :3000"]
    end

    subgraph IdentityZone["🛡️ IDENTITY & AUTHORIZATION ZONE"]
        Provider["🔑 GoAuth Identity Provider\n(go-chi/chi/v5)\nPort :8080"]
        JWKS["🌐 JWKS Discovery\n/.well-known/jwks.json"]
        AuthCodes["⏳ Ephemeral Auth Codes\n(5-min TTL)"]
    end

    subgraph ResourceZone["📦 RESOURCE ZONE"]
        ResourceServer["🔒 Protected Resource Server\n(go-chi/chi/v5)\nPort :8081"]
        UserInfo["👤 UserInfo API\n/api/v1/userinfo"]
    end

    subgraph PersistenceZone["💾 PERSISTENCE ZONE"]
        Postgres[("🐘 PostgreSQL 16\n(Database: goauth_db)\nPort :5432")]
    end

    Browser <-->|1. Interactive Login & Consent| Provider
    Browser <-->|2. User Navigation| NextClient
    NextClient <-->|3. PKCE Token Exchange & Refresh| Provider
    NextClient <-->|4. Bearer JWT API Calls| ResourceServer
    ResourceServer -.->|5. Fetch Public Key for Verification| JWKS
    Provider <-->|pgx/v5 Queries| Postgres
    ResourceServer <-->|Fetch User Details| Postgres

    class Browser,NextClient client;
    class Provider,JWKS,AuthCodes provider;
    class ResourceServer,UserInfo resource;
    class Postgres storage;
```

---

## 🔄 Authentication Flow (PKCE + OIDC)

The following diagram illustrates the complete authorization flow with **RFC 7636 PKCE S256** and **OpenID Connect**:

```mermaid
sequenceDiagram
    autonumber
    actor User as 👤 End User
    participant Client as ⚡ Next.js App (:3000)
    participant Provider as 🛡️ GoAuth Provider (:8080)
    participant RS as 📦 Resource Server (:8081)

    Note over Client: 1. Generate PKCE Secrets
    Client->>Client: Generate random `code_verifier`<br/>Compute `code_challenge = Base64URL(SHA256(verifier))`
    Client->>User: Redirect to Authorization Endpoint

    Note over User,Provider: 2. Authentication & Consent
    User->>Provider: GET /oauth/authorize?response_type=code&client_id=...&code_challenge=...&scope=openid profile email
    Provider-->>User: 302 Redirect to /oauth/login
    User->>Provider: POST Credentials (Email & Password)
    Provider-->>User: Render Consent Screen
    User->>Provider: Submit Consent Approval

    Note over Provider,Client: 3. Code Issuance & Direct Exchange
    Provider-->>User: 302 Redirect to callback with ?code=AUTH_CODE
    User->>Client: GET /api/auth/callback/custom-oidc?code=AUTH_CODE
    Client->>Provider: POST /oauth/token (code + unhashed code_verifier)
    Note over Provider: Verify PKCE: SHA256(verifier) == stored code_challenge
    Provider-->>Client: 200 OK: { access_token, id_token, refresh_token }

    Note over Client,RS: 4. Stateless Resource Access
    Client->>RS: GET /api/v1/userinfo (Bearer <access_token>)
    Note over RS: Validate JWT RS256 signature using JWKS
    RS-->>Client: 200 OK (User Profile Data)
```

---

## 📂 Repository Structure

```text
oauth/
├── docs/                                   # 📚 Comprehensive Architecture & Spec Docs
│   ├── architecture.md                     # Deep dive into system design & trust boundaries
│   ├── oauth-pkce-flow.md                  # Detailed RFC 7636 & OIDC sequence diagrams
│   ├── security-model.md                   # Cryptography, RS256/JWKS, and threat mitigations
│   ├── database-schema.md                  # ER diagram, table specs, and index strategy
│   └── api-reference.md                    # Discovery, Token, and UserInfo API specifications
│
├── certs/                                  # 🔐 2048-bit RSA Keypair for JWT signing
│   ├── private.pem
│   └── public.pem
│
├── migrations/                             # 🐘 Database Schemas & Seed Data
│   ├── 000001_init_schema.up.sql
│   └── 000002_seed_data.sql
│
├── apps/
│   ├── provider/                           # 🛡️ OIDC & OAuth 2.0 Server (Port :8080)
│   ├── resource-server/                    # 📦 Protected Domain API (Port :8081)
│   └── web-client/                         # ⚡ Next.js 14/15 Client Application (Port :3000)
│
├── docker-compose.yml                      # 🐳 Multi-container orchestration
└── Makefile                                # 🛠️ Developer automation scripts
```

---

## 🚀 Quick Start

### 📋 Prerequisites
- [Docker](https://www.docker.com/) & Docker Compose
- [OpenSSL](https://www.openssl.org/) (for local key generation)
- [Make](https://www.gnu.org/software/make/)

### ⚡ 1-Minute Launch
```bash
# Clone the repository
git clone https://github.com/your-username/oauth.git
cd oauth

# Generate RSA Keys & launch all containers (Postgres, Provider, RS, Client)
make dev
```

> [!TIP]
> The `make dev` command automatically generates a 2048-bit RSA key pair in `./certs` and initializes the Postgres database with schema migrations and seed accounts.

---

## 🧪 Live Verification Guide

<details>
<summary><b>1️⃣ Discover OpenID Configuration</b></summary>

```bash
curl -s http://localhost:8080/.well-known/openid-configuration | jq .
```
</details>

<details>
<summary><b>2️⃣ Inspect JWKS Public Key Set</b></summary>

```bash
curl -s http://localhost:8080/.well-known/jwks.json | jq .
```
</details>

<details>
<summary><b>3️⃣ Test Next.js Client Login</b></summary>

1. Open **[http://localhost:3000](http://localhost:3000)** in your browser.
2. Click **"Sign in with Go Identity Provider (PKCE)"**.
3. Log in with the pre-seeded credentials:
   - **Email:** `developer@example.com`
   - **Password:** `password123`
4. Approve the requested scopes (`openid`, `profile`, `email`, `offline_access`).
5. View the returned Access Token, ID Token claims, and user profile session on the dashboard.
</details>

<details>
<summary><b>4️⃣ Call Protected Resource Server</b></summary>

```bash
curl -H "Authorization: Bearer <YOUR_ACCESS_TOKEN>" http://localhost:8081/api/v1/userinfo
```
</details>

---

## 📚 Documentation Index

Explore in-depth technical documentation in the [`/docs`](./docs) directory:

| Document | Topic | Description |
| :--- | :--- | :--- |
| 🏗️ [System Architecture](./docs/architecture.md) | **System Design** | Component boundaries, ADRs, and zero-trust verification. |
| 🔄 [OAuth 2.0 & PKCE Flow](./docs/oauth-pkce-flow.md) | **Protocol Specs** | Step-by-step RFC 7636 PKCE calculation, OIDC tokens, and RTR. |
| 🛡️ [Security Model](./docs/security-model.md) | **Cryptography** | RS256 signing, JWKS rotation, constant-time checks, and threat model. |
| 💾 [Database Schema](./docs/database-schema.md) | **Data Architecture** | Mermaid ER diagram, table schemas, and indexing strategies. |
| 📡 [API Reference](./docs/api-reference.md) | **Endpoint Specs** | Complete request/response contracts for all endpoints. |

---

<div align="center">

Developed with ❤️ using **Golang**, **Next.js**, and **PostgreSQL**.

[⬆ Back to Top](#-goauth)

</div>

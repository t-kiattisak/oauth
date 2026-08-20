"use client";

import { useSession, signIn, signOut } from "next-auth/react";
import { useState } from "react";

export default function Dashboard() {
  const { data: session, status } = useSession();
  const [resourceResponse, setResourceResponse] = useState<string | null>(null);
  const [loadingResource, setLoadingResource] = useState(false);

  const fetchProtectedData = async () => {
    if (!session?.accessToken) return;
    setLoadingResource(true);
    setResourceResponse(null);

    try {
      const res = await fetch("http://localhost:8081/api/v1/userinfo", {
        headers: {
          Authorization: `Bearer ${session.accessToken}`,
        },
      });

      const data = await res.json();
      setResourceResponse(JSON.stringify(data, null, 2));
    } catch (err: any) {
      setResourceResponse(`Error fetching resource: ${err.message}`);
    } finally {
      setLoadingResource(false);
    }
  };

  if (status === "loading") {
    return (
      <div style={{ display: "flex", justifyContent: "center", alignItems: "center", minHeight: "100vh" }}>
        <p style={{ color: "#94a3b8" }}>Loading authentication status...</p>
      </div>
    );
  }

  return (
    <div style={{ maxWidth: 880, margin: "0 auto", padding: "40px 20px" }}>
      <header style={{ marginBottom: 32, textAlign: "center" }}>
        <h1 style={{ fontSize: 28, fontWeight: 700, color: "#38bdf8", marginBottom: 8 }}>
          🛡️ OAuth 2.0 & OIDC Web Client
        </h1>
        <p style={{ color: "#94a3b8", fontSize: 15 }}>
          Next.js App Router with PKCE (RFC 7636) & Authorization Code Flow
        </p>
      </header>

      {!session ? (
        <div
          style={{
            background: "#1e293b",
            border: "1px solid #334155",
            borderRadius: 12,
            padding: 40,
            textAlign: "center",
            boxShadow: "0 10px 25px rgba(0,0,0,0.3)",
          }}
        >
          <h2 style={{ fontSize: 20, marginBottom: 12 }}>You are currently signed out</h2>
          <p style={{ color: "#94a3b8", marginBottom: 24, fontSize: 14 }}>
            Click below to initiate the OAuth 2.0 Authorization Code Flow with PKCE against the Go Provider.
          </p>
          <button
            onClick={() => signIn("custom-oidc")}
            style={{
              background: "#0284c7",
              color: "#fff",
              border: "none",
              padding: "14px 28px",
              borderRadius: 8,
              fontSize: 16,
              fontWeight: 600,
              cursor: "pointer",
              transition: "background 0.2s",
            }}
          >
            🔑 Sign in with Go Identity Provider
          </button>
        </div>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 24 }}>
          {/* User Profile Card */}
          <div
            style={{
              background: "#1e293b",
              border: "1px solid #334155",
              borderRadius: 12,
              padding: 24,
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 16 }}>
              {session.user?.image ? (
                <img
                  src={session.user.image}
                  alt={session.user.name || "Avatar"}
                  style={{ width: 56, height: 56, borderRadius: "50%", border: "2px solid #38bdf8" }}
                />
              ) : (
                <div
                  style={{
                    width: 56,
                    height: 56,
                    borderRadius: "50%",
                    background: "#0284c7",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "center",
                    fontSize: 24,
                  }}
                >
                  👤
                </div>
              )}
              <div>
                <h3 style={{ fontSize: 18, fontWeight: 600 }}>{session.user?.name}</h3>
                <p style={{ color: "#94a3b8", fontSize: 14 }}>{session.user?.email}</p>
                <span
                  style={{
                    display: "inline-block",
                    marginTop: 4,
                    padding: "2px 8px",
                    background: "rgba(34, 197, 94, 0.2)",
                    color: "#4ade80",
                    borderRadius: 4,
                    fontSize: 12,
                    fontWeight: 500,
                  }}
                >
                  ✓ Authenticated via OIDC
                </span>
              </div>
            </div>

            <button
              onClick={() => signOut()}
              style={{
                background: "#ef4444",
                color: "#fff",
                border: "none",
                padding: "8px 16px",
                borderRadius: 6,
                fontSize: 14,
                fontWeight: 600,
                cursor: "pointer",
              }}
            >
              Sign Out
            </button>
          </div>

          {/* Tokens Section */}
          <div style={{ background: "#1e293b", border: "1px solid #334155", borderRadius: 12, padding: 24 }}>
            <h3 style={{ fontSize: 16, marginBottom: 12, color: "#38bdf8" }}>🎟️ Issued Tokens</h3>

            <div style={{ marginBottom: 16 }}>
              <label style={{ display: "block", fontSize: 13, color: "#94a3b8", marginBottom: 6 }}>
                Access Token (Bearer JWT):
              </label>
              <textarea
                readOnly
                value={session.accessToken || ""}
                style={{
                  width: "100%",
                  height: 90,
                  background: "#0f172a",
                  border: "1px solid #334155",
                  borderRadius: 6,
                  color: "#cbd5e1",
                  padding: 10,
                  fontSize: 12,
                  fontFamily: "monospace",
                  resize: "vertical",
                }}
              />
            </div>

            {session.idToken && (
              <div>
                <label style={{ display: "block", fontSize: 13, color: "#94a3b8", marginBottom: 6 }}>
                  ID Token (OpenID Connect Claims):
                </label>
                <textarea
                  readOnly
                  value={session.idToken}
                  style={{
                    width: "100%",
                    height: 90,
                    background: "#0f172a",
                    border: "1px solid #334155",
                    borderRadius: 6,
                    color: "#cbd5e1",
                    padding: 10,
                    fontSize: 12,
                    fontFamily: "monospace",
                    resize: "vertical",
                  }}
                />
              </div>
            )}
          </div>

          {/* Test Protected Resource Server */}
          <div style={{ background: "#1e293b", border: "1px solid #334155", borderRadius: 12, padding: 24 }}>
            <h3 style={{ fontSize: 16, marginBottom: 8, color: "#38bdf8" }}>
              🔒 Protected Resource Server API Test
            </h3>
            <p style={{ color: "#94a3b8", fontSize: 13, marginBottom: 16 }}>
              Send a <code>GET http://localhost:8081/api/v1/userinfo</code> request with the Bearer Access Token.
            </p>

            <button
              onClick={fetchProtectedData}
              disabled={loadingResource}
              style={{
                background: "#059669",
                color: "#fff",
                border: "none",
                padding: "10px 20px",
                borderRadius: 6,
                fontSize: 14,
                fontWeight: 600,
                cursor: loadingResource ? "not-allowed" : "pointer",
                marginBottom: 16,
              }}
            >
              {loadingResource ? "Querying..." : "⚡ Call Protected Resource API"}
            </button>

            {resourceResponse && (
              <div>
                <label style={{ display: "block", fontSize: 13, color: "#94a3b8", marginBottom: 6 }}>
                  Resource Server Response:
                </label>
                <pre
                  style={{
                    background: "#0f172a",
                    border: "1px solid #334155",
                    borderRadius: 6,
                    padding: 12,
                    color: "#4ade80",
                    fontSize: 13,
                    overflowX: "auto",
                  }}
                >
                  {resourceResponse}
                </pre>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

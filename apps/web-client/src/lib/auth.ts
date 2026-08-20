import { NextAuthOptions } from "next-auth";

const providerInternal = process.env.PROVIDER_INTERNAL_URL || "http://provider:8080";
const resourceServerInternal = process.env.RESOURCE_SERVER_INTERNAL_URL || "http://resource-server:8081";

export const authOptions: NextAuthOptions = {
  providers: [
    {
      id: "custom-oidc",
      name: "GoAuth Identity Provider",
      type: "oauth",
      issuer: "http://localhost:8080",
      authorization: {
        url: "http://localhost:8080/oauth/authorize",
        params: {
          scope: "openid profile email offline_access",
          response_type: "code",
        },
      },
      token: `${providerInternal}/oauth/token`,
      userinfo: `${resourceServerInternal}/api/v1/userinfo`,
      jwks_endpoint: `${providerInternal}/.well-known/jwks.json`,
      checks: ["pkce", "state"],
      clientId: process.env.OAUTH_CLIENT_ID || "nextjs-client",
      clientSecret: process.env.OAUTH_CLIENT_SECRET || "super-secret-client-key",
      idToken: true,
      profile(profile) {
        return {
          id: profile.sub,
          name: profile.name,
          email: profile.email,
          image: profile.picture,
        };
      },
    },
  ],
  callbacks: {
    async jwt({ token, account, user }) {
      if (account) {
        token.accessToken = account.access_token;
        token.refreshToken = account.refresh_token;
        token.idToken = account.id_token;
      }
      if (user) {
        token.sub = user.id;
      }
      return token;
    },
    async session({ session, token }) {
      session.accessToken = token.accessToken;
      session.idToken = token.idToken;
      session.refreshToken = token.refreshToken;
      if (session.user) {
        session.user.id = token.sub;
      }
      return session;
    },
  },
  secret: process.env.NEXTAUTH_SECRET || "development-secret-32-chars-long!!",
};

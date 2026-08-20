import "./globals.css";
import Providers from "../components/Providers";

export const metadata = {
  title: "OAuth 2.0 / OIDC Client - Next.js",
  description: "Next.js OpenID Connect & PKCE Client Application",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body>
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}

import "./globals.css";
import Providers from "../components/Providers";

export const metadata = {
  title: "GoAuth Client | Next.js & Chakra UI",
  description: "Production-grade OAuth 2.0 & OIDC Web Client with PKCE",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" suppressHydrationWarning>
      <body>
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}

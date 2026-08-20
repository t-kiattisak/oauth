"use client";

import { SessionProvider } from "next-auth/react";
import { ChakraClientProvider } from "./ui/provider";
import React from "react";

export default function Providers({ children }: { children: React.ReactNode }) {
  return (
    <SessionProvider>
      <ChakraClientProvider>{children}</ChakraClientProvider>
    </SessionProvider>
  );
}

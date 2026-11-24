import type { Metadata } from "next";
import { GeistMono } from "geist/font/mono";
import { GeistSans } from "geist/font/sans";
import { connection } from "next/server";
import { Providers } from "@/components/Providers";
import "./globals.css";

export const metadata: Metadata = {
  title: "ClearSOC",
  description:
    "Plateforme SOC cloud-native pour petites équipes tech : l'IA trie les alertes, vous recevez ce qui compte.",
};

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  // Rendu à chaque requête : la CSP porte un nonce neuf, que Next pose sur ses scripts.
  await connection();
  return (
    <html lang="fr" className={`${GeistSans.variable} ${GeistMono.variable}`}>
      <body>
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}

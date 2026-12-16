import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "MOTOR-RCS // Painel Risograph",
  description: "Motor de Mensageria RCS e Fallback SMS em Rust — Observabilidade e Celulares Virtuais",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="pt-BR">
      <body className="min-h-screen antialiased selection:bg-[#FFD12A] selection:text-[#1A1917]">
        {children}
      </body>
    </html>
  );
}

import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Motor RCS & SMS — Observabilidade e Celulares Virtuais",
  description: "Demonstração em tempo real do Motor de Mensageria RCS e Fallback SMS em Rust",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="pt-BR">
      <body className="bg-slate-950 text-slate-100 antialiased">{children}</body>
    </html>
  );
}

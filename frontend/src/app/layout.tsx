import type { Metadata } from "next";
import Link from "next/link";
import { ShieldAlert } from "lucide-react";
import "./globals.css";

export const metadata: Metadata = {
  title: "CekLokerAman — Verifikator Risiko Penipuan Lowongan Kerja",
  description:
    "Deteksi instan indikasi loker palsu melalui pemeriksaan DNS MX/SPF/DMARC, typosquatting, dan pola penipuan rekrutmen Indonesia.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="id">
      <body className="flex min-h-screen flex-col antialiased">
        <header className="sticky top-0 z-40 border-b border-slate-200 bg-white/90 backdrop-blur">
          <div className="mx-auto flex max-w-5xl items-center justify-between px-4 py-3 sm:px-6">
            <Link href="/" className="flex items-center gap-2 font-bold text-slate-900">
              <span className="flex h-9 w-9 items-center justify-center rounded-xl bg-amber-600 text-white shadow-sm">
                <ShieldAlert className="h-5 w-5" aria-hidden="true" />
              </span>
              <span className="text-base tracking-tight">CekLokerAman</span>
            </Link>
            <nav className="flex items-center gap-3 text-sm font-medium text-slate-600">
              <Link href="/" className="hover:text-amber-700">
                Cek Loker
              </Link>
              <Link href="/kebijakan-privasi/" className="hover:text-amber-700">
                Privasi
              </Link>
            </nav>
          </div>
        </header>
        <main className="flex-1">{children}</main>
        <footer className="mt-16 border-t border-slate-200 bg-white">
          <div className="mx-auto flex max-w-5xl flex-col justify-between gap-2 px-4 py-6 text-xs text-slate-600 sm:flex-row sm:px-6">
            <span>CekLokerAman — Proteksi Pencari Kerja Indonesia • Hash-Only Community Report</span>
            <a
              href="https://github.com/farrelalghani/CekLokerAman"
              target="_blank"
              rel="noopener noreferrer"
              className="hover:text-amber-700 hover:underline"
            >
              Open Source (GitHub)
            </a>
          </div>
        </footer>
      </body>
    </html>
  );
}

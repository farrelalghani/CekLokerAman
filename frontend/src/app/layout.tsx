import type { Metadata } from "next";
import Link from "next/link";
import "./globals.css";

export const metadata: Metadata = {
  title: "CekLokerAman — Verifikator Risiko Penipuan Lowongan Kerja",
  description:
    "Deteksi instan indikasi loker palsu melalui pemeriksaan DNS MX/SPF/DMARC, typosquatting, dan pola penipuan rekrutmen Indonesia.",
  icons: {
    icon: "/favicon.svg",
  },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="id">
      <body className="flex min-h-screen flex-col antialiased">
        <header className="sticky top-0 z-40 border-b border-slate-200 bg-white/90 backdrop-blur">
          <div className="mx-auto flex max-w-5xl items-center justify-between px-4 py-3 sm:px-6">
            <Link href="/" className="flex items-center gap-2 font-bold text-slate-900">
              <span className="flex h-9 w-9 items-center justify-center rounded-xl shadow-sm">
                <svg viewBox="0 0 32 32" fill="none" className="h-9 w-9" aria-hidden="true">
                  <rect width="32" height="32" rx="8" fill="#D97706" />
                  <circle cx="14.5" cy="14.5" r="7" stroke="#FFFFFF" strokeWidth="2.4" />
                  <path d="M19.8 19.8L25 25" stroke="#FFFFFF" strokeWidth="2.8" strokeLinecap="round" />
                  <path
                    d="M11.6 14.6L13.7 16.7L17.6 12.6"
                    stroke="#FEF3C7"
                    strokeWidth="2.2"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  />
                </svg>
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

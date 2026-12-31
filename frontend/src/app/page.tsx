"use client";

import { useState, type FormEvent } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Flag,
  Loader2,
  MessageCircle,
  ShieldCheck,
  XCircle,
} from "lucide-react";

interface RedFlag {
  code: string;
  severity: "HIGH" | "MEDIUM" | "LOW";
  score: number;
  title: string;
  explanation: string;
}

interface AnalyzeResult {
  risk_score: number;
  risk_label: "AMAN" | "WASPADA" | "BAHAYA";
  dns_checks: {
    domain: string;
    has_mx: boolean;
    has_spf: boolean;
    has_dmarc: boolean;
    is_free_email: boolean;
    typosquat_of?: string;
  };
  red_flags: RedFlag[];
  community_flags: number;
  guidance: string[];
  complaint_links: string[];
  disclaimer: string;
}

const API_BASE = (process.env.NEXT_PUBLIC_API_BASE_URL || "http://127.0.0.1:8080").replace(
  /\/+$/,
  "",
);

export default function HomePage() {
  const [text, setText] = useState("");
  const [email, setEmail] = useState("");
  const [url, setUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AnalyzeResult | null>(null);
  const [reported, setReported] = useState(false);

  const runCheck = async (e?: FormEvent) => {
    e?.preventDefault();
    if (!text.trim() && !email.trim() && !url.trim()) {
      setError("Isi minimal salah satu: teks undangan, email HRD, atau URL lowongan.");
      return;
    }
    setLoading(true);
    setError(null);
    setReported(false);
    try {
      const resp = await fetch(`${API_BASE}/api/v1/analyze`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text, email, url, source_channel: "WEB" }),
      });
      if (!resp.ok) {
        const body = (await resp.json().catch(() => ({}))) as { detail?: string };
        throw new Error(body.detail || "Gagal menganalisis lowongan.");
      }
      setResult((await resp.json()) as AnalyzeResult);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Gagal menghubungi server CekLokerAman.");
    } finally {
      setLoading(false);
    }
  };

  const handleReport = async () => {
    const entity = result?.dns_checks.domain || email.trim() || url.trim();
    if (!entity) return;
    try {
      await fetch(`${API_BASE}/api/v1/report`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          entity,
          entity_type: email.trim() ? "EMAIL" : "DOMAIN",
        }),
      });
      setReported(true);
    } catch {
      setError("Gagal mengirim laporan anonim.");
    }
  };

  const labelStyle =
    result?.risk_label === "BAHAYA"
      ? "bg-rose-50 text-rose-800 border-rose-200"
      : result?.risk_label === "WASPADA"
        ? "bg-amber-50 text-amber-800 border-amber-200"
        : "bg-teal-50 text-teal-800 border-teal-200";

  return (
    <div className="mx-auto max-w-5xl px-4 py-10 sm:px-6">
      <div className="mx-auto max-w-3xl text-center">
        <div className="inline-flex items-center gap-2 rounded-full border border-amber-200 bg-amber-50 px-3.5 py-1 text-xs font-semibold text-amber-900">
          <ShieldCheck className="h-4 w-4" aria-hidden="true" />
          DNS MX/SPF/DMARC • Anti-Typosquatting • Bot Telegram Gratis
        </div>
        <h1 className="mt-4 text-3xl font-extrabold tracking-tight text-slate-900 sm:text-5xl">
          Cek Risiko <span className="text-amber-600">Penipuan Lowongan Kerja</span> Sebelum Kirim
          CV atau Transfer Biaya
        </h1>
        <p className="mt-3 text-base text-slate-600">
          Tempel isi undangan interview, email pengirim HRD, atau tautan pendaftaran untuk analisis
          keamanan cepat.
        </p>

        <div className="mt-5 flex flex-wrap justify-center gap-2">
          <button
            type="button"
            onClick={() => {
              setText(
                "Selamat! Anda lolos seleksi Pertamina BUMN tanpa interview. Wajib transfer biaya administrasi dan pesan tiket travel resmi hari ini juga.",
              );
              setEmail("hrd.pertamina.rekrut@gmail.com");
              setUrl("https://bit.ly/undangan-seleksi-apk");
            }}
            className="rounded-full border border-rose-200 bg-rose-50 px-3 py-1 text-xs font-semibold text-rose-800 hover:bg-rose-100"
          >
            Contoh Loker Palsu BUMN
          </button>
          <button
            type="button"
            onClick={() => {
              setText("Undangan wawancara daring posisi Software Engineer melalui Zoom resmi perusahaan.");
              setEmail("recruitment@telkom.co.id");
              setUrl("https://careers.telkom.co.id");
            }}
            className="rounded-full border border-teal-200 bg-teal-50 px-3 py-1 text-xs font-semibold text-teal-800 hover:bg-teal-100"
          >
            Contoh Loker Resmi
          </button>
        </div>
      </div>

      <form
        onSubmit={(e) => void runCheck(e)}
        className="mx-auto mt-8 max-w-3xl space-y-4 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm"
      >
        <div>
          <label htmlFor="loker-text" className="block text-sm font-semibold text-slate-800">
            Teks Pengumuman / Undangan Interview
          </label>
          <textarea
            id="loker-text"
            rows={4}
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder="Tempel teks WhatsApp/email undangan wawancara di sini..."
            className="mt-1.5 w-full rounded-xl border border-slate-300 px-3.5 py-2.5 text-sm outline-none focus:border-amber-600"
          />
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label htmlFor="loker-email" className="block text-sm font-semibold text-slate-800">
              Email Pengirim HRD (Opsional)
            </label>
            <input
              id="loker-email"
              type="text"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="hrd@perusahaan.co.id"
              className="mt-1.5 w-full rounded-xl border border-slate-300 px-3.5 py-2.5 text-sm outline-none focus:border-amber-600"
            />
          </div>
          <div>
            <label htmlFor="loker-url" className="block text-sm font-semibold text-slate-800">
              Tautan Pendaftaran (Opsional)
            </label>
            <input
              id="loker-url"
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://careers.perusahaan.co.id"
              className="mt-1.5 w-full rounded-xl border border-slate-300 px-3.5 py-2.5 text-sm outline-none focus:border-amber-600"
            />
          </div>
        </div>

        {error && (
          <div className="flex items-center gap-2 rounded-xl border border-rose-200 bg-rose-50 p-3 text-sm text-rose-800">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <button
          type="submit"
          disabled={loading}
          className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-amber-600 px-6 py-3 text-sm font-semibold text-white shadow-sm hover:bg-amber-700 disabled:opacity-60"
        >
          {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : null}
          Verifikasi Lowongan Sekarang
        </button>
      </form>

      {result && (
        <section
          className="mx-auto mt-8 max-w-4xl rounded-2xl border border-slate-200 bg-white p-6 shadow-sm"
          data-testid="analyze-result"
        >
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 pb-5">
            <div>
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                Skor Risiko Penipuan
              </div>
              <div className="mt-1 flex items-center gap-3">
                <span className="text-4xl font-extrabold text-slate-900" data-testid="risk-score">
                  {result.risk_score}/100
                </span>
                <span
                  className={`rounded-full border px-3 py-1 text-xs font-bold ${labelStyle}`}
                  data-testid="risk-label"
                >
                  {result.risk_label}
                </span>
              </div>
            </div>

            <button
              type="button"
              disabled={reported || (!result.dns_checks.domain && !email.trim())}
              onClick={() => void handleReport()}
              className="inline-flex items-center gap-1.5 rounded-xl border border-rose-300 bg-rose-50 px-4 py-2 text-xs font-semibold text-rose-800 hover:bg-rose-100 disabled:opacity-50"
            >
              <Flag className="h-3.5 w-3.5" />
              {reported ? "Laporan Anonim Tersimpan" : "Laporkan Loker Mencurigakan"}
            </button>
          </div>

          {result.dns_checks.domain && (
            <div className="mt-5 grid gap-3 sm:grid-cols-4">
              {[
                ["MX Record", result.dns_checks.has_mx],
                ["SPF Record", result.dns_checks.has_spf],
                ["DMARC Record", result.dns_checks.has_dmarc],
                ["Domain Korporasi", !result.dns_checks.is_free_email],
              ].map(([name, ok]) => (
                <div
                  key={String(name)}
                  className="flex items-center justify-between rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-xs font-semibold"
                >
                  <span>{name}</span>
                  {ok ? (
                    <CheckCircle2 className="h-4 w-4 text-teal-600" />
                  ) : (
                    <XCircle className="h-4 w-4 text-rose-600" />
                  )}
                </div>
              ))}
            </div>
          )}

          {result.red_flags.length > 0 && (
            <div className="mt-6">
              <h2 className="text-base font-bold text-slate-900">Indikator Risiko Terdeteksi</h2>
              <ul className="mt-2.5 space-y-2">
                {result.red_flags.map((flag) => (
                  <li
                    key={flag.code}
                    className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-sm"
                  >
                    <div className="flex items-center justify-between font-semibold text-slate-900">
                      <span>{flag.title}</span>
                      <span className="text-xs text-rose-700">+{flag.score} poin</span>
                    </div>
                    <p className="mt-1 text-xs text-slate-600">{flag.explanation}</p>
                  </li>
                ))}
              </ul>
            </div>
          )}

          <div className="mt-6">
            <h2 className="text-base font-bold text-slate-900">Langkah Pengamanan</h2>
            <ul className="mt-2 list-disc space-y-1 pl-5 text-sm text-slate-700">
              {result.guidance.map((g, i) => (
                <li key={i}>{g}</li>
              ))}
            </ul>
          </div>

          <div className="mt-5 flex flex-wrap gap-2 text-xs">
            {result.complaint_links.map((link) => (
              <span key={link} className="rounded-lg bg-slate-100 px-2.5 py-1 text-slate-700">
                {link}
              </span>
            ))}
          </div>
          <p className="mt-4 text-xs text-slate-500">{result.disclaimer}</p>
        </section>
      )}

      <div className="mx-auto mt-10 flex max-w-3xl items-center gap-4 rounded-2xl border border-sky-200 bg-sky-50/70 p-5 text-sm text-sky-950">
        <MessageCircle className="h-8 w-8 shrink-0 text-sky-600" aria-hidden="true" />
        <div>
          <div className="font-bold">Gunakan via Bot Telegram Gratis (@CekLokerAmanBot)</div>
          <p className="text-xs text-sky-900">
            Cukup kirim <code>/cek &lt;teks / email / URL&gt;</code> — backend Go memproses secara
            konkuren dengan <em>token-bucket rate limiter</em> 25 pesan/detik tanpa biaya Meta API.
          </p>
        </div>
      </div>
    </div>
  );
}

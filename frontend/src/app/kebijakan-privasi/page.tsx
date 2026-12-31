import { ShieldCheck } from "lucide-react";

export default function KebijakanPrivasiPage() {
  return (
    <article className="mx-auto max-w-3xl px-4 py-10 sm:px-6">
      <div className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm sm:p-10">
        <div className="inline-flex items-center gap-2 rounded-full border border-amber-200 bg-amber-50 px-3 py-1 text-xs font-semibold text-amber-900">
          <ShieldCheck className="h-4 w-4" />
          Zero PII • SHA-256 Hash-Only Reports
        </div>
        <h1 className="mt-4 text-3xl font-extrabold text-slate-900">
          Kebijakan Privasi CekLokerAman
        </h1>
        <p className="mt-4 text-sm leading-relaxed text-slate-700">
          CekLokerAman tidak menyimpan isi teks undangan wawancara maupun data pelamar. Laporan
          komunitas atas domain/email/nomor mencurigakan disimpan strictly sebagai{" "}
          <strong>SHA-256 hash</strong> untuk melindungi privasi sesuai UU PDP.
        </p>
      </div>
    </article>
  );
}

interface PagesContext {
  request: Request;
  env: Record<string, string | undefined>;
  params: { path?: string | string[] };
}

interface DNSChecks {
  domain: string;
  has_mx: boolean;
  has_spf: boolean;
  has_dmarc: boolean;
  is_free_email: boolean;
  typosquat_of?: string;
  lookup_error?: string;
}

interface RedFlag {
  code: string;
  severity: "HIGH" | "MEDIUM" | "LOW";
  score: number;
  title: string;
  explanation: string;
}

const FREE_EMAILS = new Set([
  "gmail.com", "yahoo.com", "yahoo.co.id", "hotmail.com", "outlook.com", "ymail.com", "proton.me", "protonmail.com",
]);
const URL_SHORTENERS = ["bit.ly", "tinyurl.com", "s.id", "shorturl.at", "rb.gy", "cutt.ly", "t.ly", "goo.gl"];
const OFFICIAL_DOMAINS = [
  "pertamina.com", "telkom.co.id", "bri.co.id", "bca.co.id", "bankmandiri.co.id",
  "bni.co.id", "pln.co.id", "kai.id", "astra.co.id", "gojek.com", "tokopedia.com",
];
const BRAND_KEYWORDS = [
  "pertamina", "telkom", "bank bri", "bank bca", "mandiri", "bank bni",
  "pln", "kereta api", "kai", "astra", "bumn", "angkasapura", "garuda indonesia",
];

const dnsCache = new Map<string, { expiresAt: number; data: DNSChecks }>();
const flaggedEntities = new Map<string, { count: number; verified: boolean }>();
const stats = { totalChecks: 0, dangerDetected: 0 };

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
  });
}

async function sha256Hex(raw: string): Promise<string> {
  const bytes = new TextEncoder().encode(raw.trim().toLowerCase());
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function extractDomain(email: string, rawUrl: string): string {
  const cleanEmail = email.trim();
  const atIdx = cleanEmail.lastIndexOf("@");
  if (atIdx >= 0 && atIdx < cleanEmail.length - 1) {
    return cleanEmail.slice(atIdx + 1).toLowerCase().replace(/[ .,;>]+$/g, "");
  }
  const cleanUrl = rawUrl.trim();
  if (!cleanUrl) return "";
  try {
    const parsed = new URL(cleanUrl.includes("://") ? cleanUrl : `https://${cleanUrl}`);
    return parsed.hostname.toLowerCase().replace(/\.+$/, "");
  } catch {
    return "";
  }
}

function levenshtein(a: string, b: string): number {
  const s = a.toLowerCase();
  const t = b.toLowerCase();
  const dp = Array.from({ length: t.length + 1 }, (_, j) => j);
  for (let i = 1; i <= s.length; i += 1) {
    let prev = dp[0];
    dp[0] = i;
    for (let j = 1; j <= t.length; j += 1) {
      const temp = dp[j];
      const cost = s[i - 1] === t[j - 1] ? 0 : 1;
      dp[j] = Math.min(dp[j] + 1, dp[j - 1] + 1, prev + cost);
      prev = temp;
    }
  }
  return dp[t.length];
}

function detectTyposquatting(domain: string): string | undefined {
  const clean = domain.toLowerCase().trim();
  if (!clean) return undefined;
  if (OFFICIAL_DOMAINS.some((o) => clean === o || clean.endsWith(`.${o}`))) return undefined;
  const base = clean.split(".")[0];
  for (const official of OFFICIAL_DOMAINS) {
    const officialBase = official.split(".")[0];
    if (officialBase.length < 4) continue;
    const dist = levenshtein(base, officialBase);
    if ((dist > 0 && dist <= 2) || (base.includes(officialBase) && base !== officialBase)) {
      return official;
    }
  }
  return undefined;
}

async function queryDoH(name: string, type: "MX" | "TXT"): Promise<string[]> {
  const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, {
    headers: { Accept: "application/dns-json" },
    signal: AbortSignal.timeout(3000),
  });
  if (!res.ok) return [];
  const data = (await res.json()) as { Answer?: Array<{ data?: string }> };
  return (data.Answer || []).map((a) => String(a.data || ""));
}

async function checkDomainDns(domain: string): Promise<DNSChecks> {
  const clean = domain.toLowerCase().trim();
  if (!clean) {
    return { domain: "", has_mx: false, has_spf: false, has_dmarc: false, is_free_email: false };
  }
  const cached = dnsCache.get(clean);
  if (cached && Date.now() < cached.expiresAt) return cached.data;

  const isFree = FREE_EMAILS.has(clean);
  const typosquat = detectTyposquatting(clean);
  let hasMx = false;
  let hasSpf = false;
  let hasDmarc = false;
  let lookupError: string | undefined;

  try {
    const [mx, txt, dmarc] = await Promise.all([
      queryDoH(clean, "MX"),
      queryDoH(clean, "TXT"),
      queryDoH(`_dmarc.${clean}`, "TXT"),
    ]);
    hasMx = mx.length > 0;
    hasSpf = txt.some((r) => r.toLowerCase().includes("v=spf1"));
    hasDmarc = dmarc.some((r) => r.toLowerCase().includes("v=dmarc1"));
  } catch {
    lookupError = "DNS DoH timeout atau domain tidak aktif";
  }

  const result: DNSChecks = {
    domain: clean,
    has_mx: hasMx,
    has_spf: hasSpf,
    has_dmarc: hasDmarc,
    is_free_email: isFree,
    ...(typosquat ? { typosquat_of: typosquat } : {}),
    ...(lookupError ? { lookup_error: lookupError } : {}),
  };
  dnsCache.set(clean, { expiresAt: Date.now() + 15 * 60_000, data: result });
  return result;
}

async function analyzeJob(input: { text?: string; email?: string; url?: string }) {
  const text = String(input.text || "").trim();
  const email = String(input.email || "").trim();
  const rawUrl = String(input.url || "").trim();
  const lowerText = text.toLowerCase();
  const lowerUrl = rawUrl.toLowerCase();
  const domain = extractDomain(email, rawUrl);
  const dns = await checkDomainDns(domain);

  const flags: RedFlag[] = [];
  const hasAny = (list: string[]) => list.some((k) => lowerText.includes(k));

  if (hasAny(["biaya administrasi", "transfer biaya", "biaya tes", "uang jaminan", "bayar pendaftaran", "deposit"])) {
    flags.push({
      code: "FEE_REQUEST",
      severity: "HIGH",
      score: 35,
      title: "Permintaan Biaya / Transfer",
      explanation: "Perusahaan resmi tidak memungut biaya administrasi, tes, atau jaminan saat rekrutmen.",
    });
  }
  if (hasAny(["tiket travel", "agen travel", "reimbursement tiket", "akomodasi hotel", "biaya transportasi"])) {
    flags.push({
      code: "TRAVEL_SCAM",
      severity: "HIGH",
      score: 35,
      title: "Modus Akomodasi / Agen Travel Fiktif",
      explanation: "Pola umum penipuan meminta pelamar membeli tiket lewat agen travel tertentu dengan janji reimburse.",
    });
  }
  if (hasAny(["rekening pribadi", "e-wallet pribadi", "transfer ke dana", "transfer ke ovo", "transfer ke gopay"])) {
    flags.push({
      code: "PERSONAL_PAYMENT",
      severity: "HIGH",
      score: 25,
      title: "Tujuan Transfer ke Rekening/E-Wallet Pribadi",
      explanation: "Transaksi rekrutmen ke rekening pribadi adalah indikator kuat penipuan.",
    });
  }
  if (domain && dns.is_free_email) {
    if (hasAny(BRAND_KEYWORDS)) {
      flags.push({
        code: "FREE_EMAIL_IMPERSONATION",
        severity: "HIGH",
        score: 30,
        title: "Email Gratisan Mengatasnamakan BUMN / Perusahaan Besar",
        explanation: `Menggunakan domain publik (${domain}) padahal menyebut institusi besar.`,
      });
    } else {
      flags.push({
        code: "FREE_EMAIL",
        severity: "MEDIUM",
        score: 15,
        title: "Menggunakan Domain Email Gratisan",
        explanation: `Domain (${domain}) bukan domain korporasi; verifikasi sebelum mengirim data pribadi.`,
      });
    }
  }
  if (lowerUrl.includes(".apk") || lowerText.includes(".apk")) {
    flags.push({
      code: "APK_LINK",
      severity: "HIGH",
      score: 40,
      title: "Indikasi Tautan Aplikasi Berbahaya (.apk)",
      explanation: "Jangan memasang file .apk dari undangan wawancara.",
    });
  }
  const foundShort = URL_SHORTENERS.find((s) => lowerUrl.includes(s) || lowerText.includes(s));
  if (foundShort) {
    flags.push({
      code: "URL_SHORTENER",
      severity: "MEDIUM",
      score: 12,
      title: `Tautan Pemendek URL (${foundShort})`,
      explanation: "Pemendek URL menyembunyikan tujuan asli. Pastikan mengarah ke portal karier resmi.",
    });
  }
  if (hasAny(["diterima langsung", "tanpa interview", "wajib hadir sabtu", "wajib hadir minggu", "hari ini juga"])) {
    flags.push({
      code: "URGENCY_PRESSURE",
      severity: "MEDIUM",
      score: 15,
      title: "Tekanan Urgensi / Undangan Mendadak",
      explanation: "Penipu menciptakan kepanikan agar korban tidak sempat memverifikasi.",
    });
  }
  if (hasAny(["foto ktp", "kirim nik", "kode otp", "cvv", "nomor kartu"])) {
    flags.push({
      code: "SENSITIVE_DATA_REQUEST",
      severity: "HIGH",
      score: 25,
      title: "Permintaan Data Sensitif Terlalu Dini",
      explanation: "Hindari mengirim foto KTP, NIK, atau OTP sebelum kontrak resmi.",
    });
  }

  let score = flags.reduce((s, f) => s + f.score, 0);
  if (dns.typosquat_of) {
    score += 40;
    flags.push({
      code: "TYPOSQUATTING",
      severity: "HIGH",
      score: 40,
      title: `Domain Mirip Perusahaan Resmi (${dns.typosquat_of})`,
      explanation: `Domain '${dns.domain}' sangat mirip dengan domain resmi '${dns.typosquat_of}'.`,
    });
  }
  if (domain && !dns.is_free_email) {
    if (!dns.has_mx) {
      score += 20;
      flags.push({
        code: "NO_MX_RECORD",
        severity: "MEDIUM",
        score: 20,
        title: "Domain Tidak Memiliki Mail Server (MX)",
        explanation: "Domain pengirim tidak memiliki konfigurasi email perusahaan yang valid.",
      });
    }
    if (!dns.has_spf) score += 10;
    if (!dns.has_dmarc) score += 5;
  }

  let communityFlags = 0;
  if (domain) communityFlags += flaggedEntities.get(await sha256Hex(domain))?.count || 0;
  if (email) communityFlags += flaggedEntities.get(await sha256Hex(email))?.count || 0;
  if (communityFlags > 0) {
    const boost = Math.min(40, communityFlags * 15);
    score += boost;
    flags.push({
      code: "COMMUNITY_REPORTED",
      severity: "HIGH",
      score: boost,
      title: "Pernah Dilaporkan Komunitas",
      explanation: "Cocok dengan hash laporan penipuan anonim pencari kerja lain.",
    });
  }

  score = Math.min(100, score);
  const label = score >= 65 ? "BAHAYA" : score >= 30 ? "WASPADA" : "AMAN";
  stats.totalChecks += 1;
  if (label === "BAHAYA") stats.dangerDetected += 1;

  const guidance =
    label === "BAHAYA"
      ? [
          "Hentikan komunikasi dan JANGAN mentransfer biaya apa pun atau membeli tiket travel.",
          "Jangan mengirimkan foto KTP, KK, NPWP, atau kode OTP.",
          "Laporkan entitas ini secara anonim agar pencari kerja lain terlindungi.",
        ]
      : label === "WASPADA"
        ? [
            "Konfirmasi lowongan melalui situs karier resmi atau LinkedIn terverifikasi.",
            "Hubungi nomor telepon kantor resmi (bukan nomor dari pesan undangan).",
          ]
        : [
            "Tidak ditemukan indikator penipuan kuat pada analisis awal ini.",
            "Tetap pastikan tidak ada pungutan biaya selama proses seleksi.",
          ];

  return {
    risk_score: score,
    risk_label: label,
    dns_checks: dns,
    red_flags: flags,
    community_flags: communityFlags,
    guidance,
    complaint_links: [
      "OJK Kontak 157: https://kontak157.ojk.go.id",
      "Aduan Kemnaker: https://kemnaker.go.id",
      "Cek Rekening Komdigi: https://cekrekening.id",
    ],
    disclaimer: "Hasil ini adalah indikator risiko awal berbasis aturan teknis & DNS DoH, bukan putusan hukum resmi.",
  };
}

export async function onRequest(context: PagesContext): Promise<Response> {
  const { request, env, params } = context;
  const segments = Array.isArray(params.path) ? params.path : params.path ? [params.path] : [];
  const route = `/${segments.join("/")}`;
  const method = request.method.toUpperCase();

  if (method === "GET" && route === "/v1/health") {
    return jsonResponse({ status: "ok", version: "1.0.0", runtime: "cloudflare-pages-functions" });
  }

  if (method === "GET" && route === "/v1/stats") {
    return jsonResponse({
      total_checks: stats.totalChecks,
      total_flagged: flaggedEntities.size,
      danger_detected: stats.dangerDetected,
    });
  }

  if (method === "POST" && route === "/v1/analyze") {
    const body = (await request.json().catch(() => ({}))) as { text?: string; email?: string; url?: string };
    if (!String(body.text || "").trim() && !String(body.email || "").trim() && !String(body.url || "").trim()) {
      return jsonResponse({ detail: "Isi minimal salah satu dari teks lowongan, email HRD, atau tautan." }, 422);
    }
    return jsonResponse(await analyzeJob(body));
  }

  if (method === "POST" && route === "/v1/report") {
    const body = (await request.json().catch(() => ({}))) as { entity?: string; entity_type?: string };
    if (!body.entity || !body.entity.trim()) {
      return jsonResponse({ detail: "Entitas laporan wajib diisi." }, 422);
    }
    const hash = await sha256Hex(body.entity);
    const current = flaggedEntities.get(hash) || { count: 0, verified: false };
    current.count += 1;
    current.verified = current.count >= 3;
    flaggedEntities.set(hash, current);
    return jsonResponse(
      { status: "recorded", entity_hash: hash, report_count: current.count, verified: current.verified },
      201,
    );
  }

  if (method === "POST" && route === "/v1/webhook/telegram") {
    const expected = env.TELEGRAM_WEBHOOK_SECRET || "";
    const provided = request.headers.get("X-Telegram-Bot-Api-Secret-Token") || "";
    if (expected && expected !== provided) {
      return jsonResponse({ detail: "Invalid webhook secret." }, 401);
    }
    const upd = (await request.json().catch(() => ({}))) as { message?: { text?: string } };
    const text = String(upd.message?.text || "").trim();
    if (!text.startsWith("/cek")) {
      return jsonResponse({ ok: true, reply: "Gunakan format: /cek <teks/email/URL lowongan kerja>" });
    }
    const query = text.replace(/^\/cek\s*/i, "").trim();
    const emailMatch = query.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/);
    const res = await analyzeJob({ text: query, email: emailMatch ? emailMatch[0] : "" });
    return jsonResponse({
      ok: true,
      reply: `Hasil CekLokerAman: ${res.risk_label} (Skor Risiko: ${res.risk_score}/100)`,
    });
  }

  return jsonResponse({ detail: "Endpoint tidak ditemukan." }, 404);
}

package analyzer

import (
	"net/url"
	"regexp"
	"strings"
)

// RedFlag represents a single detected scam indicator and its score contribution.
type RedFlag struct {
	Code        string `json:"code"`
	Severity    string `json:"severity"` // HIGH, MEDIUM, LOW
	Score       int    `json:"score"`
	Title       string `json:"title"`
	Explanation string `json:"explanation"`
}

var (
	emailRE = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	phoneRE = regexp.MustCompile(`(?:\+62|62|0)8[1-9][0-9\-\s]{6,13}`)
	nikRE   = regexp.MustCompile(`\b\d{16}\b`)

	freeEmailDomains = map[string]bool{
		"gmail.com":      true,
		"yahoo.com":      true,
		"yahoo.co.id":    true,
		"hotmail.com":    true,
		"outlook.com":    true,
		"ymail.com":      true,
		"proton.me":      true,
		"protonmail.com": true,
	}

	urlShorteners = []string{
		"bit.ly", "tinyurl.com", "s.id", "shorturl.at", "rb.gy", "cutt.ly", "t.ly", "goo.gl",
	}

	officialBrandDomains = []string{
		"pertamina.com",
		"telkom.co.id",
		"bri.co.id",
		"bca.co.id",
		"bankmandiri.co.id",
		"bni.co.id",
		"pln.co.id",
		"kai.id",
		"astra.co.id",
		"gojek.com",
		"tokopedia.com",
	}

	majorBrandKeywords = []string{
		"pertamina", "telkom", "bank bri", "bank bca", "mandiri", "bank bni",
		"pln", "kereta api", "kai", "astra", "bumn", "angkasapura", "garuda indonesia",
	}
)

// RedactPII strips emails, Indonesian mobile numbers, and 16-digit NIK sequences.
func RedactPII(input string) string {
	out := emailRE.ReplaceAllString(input, "[EMAIL_REDACTED]")
	out = phoneRE.ReplaceAllString(out, "[PHONE_REDACTED]")
	out = nikRE.ReplaceAllString(out, "[NIK_REDACTED]")
	return out
}

// IsFreeEmailDomain returns true if the domain belongs to a public free email provider.
func IsFreeEmailDomain(domain string) bool {
	return freeEmailDomains[strings.ToLower(strings.TrimSpace(domain))]
}

// ExtractDomain extracts a lowercased hostname from an email address or URL.
func ExtractDomain(email, rawURL string) string {
	trimmedEmail := strings.TrimSpace(email)
	if idx := strings.LastIndex(trimmedEmail, "@"); idx >= 0 && idx < len(trimmedEmail)-1 {
		return strings.ToLower(strings.Trim(trimmedEmail[idx+1:], " .,;>"))
	}
	trimmedURL := strings.TrimSpace(rawURL)
	if trimmedURL == "" {
		return ""
	}
	if !strings.Contains(trimmedURL, "://") {
		trimmedURL = "https://" + trimmedURL
	}
	parsed, err := url.Parse(trimmedURL)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
}

// Levenshtein computes the edit distance between two ASCII/UTF-8 strings.
func Levenshtein(a, b string) int {
	ra := []rune(strings.ToLower(a))
	rb := []rune(strings.ToLower(b))
	if len(ra) == 0 {
		return len(rb)
	}
	if len(rb) == 0 {
		return len(ra)
	}
	prev := make([]int, len(rb)+1)
	curr := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		curr[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			del := prev[j] + 1
			ins := curr[j-1] + 1
			sub := prev[j-1] + cost
			minVal := del
			if ins < minVal {
				minVal = ins
			}
			if sub < minVal {
				minVal = sub
			}
			curr[j] = minVal
		}
		copy(prev, curr)
	}
	return prev[len(rb)]
}

// DetectTyposquatting checks whether domain closely imitates a major Indonesian brand domain.
func DetectTyposquatting(domain string) (string, bool) {
	clean := strings.ToLower(strings.TrimSpace(domain))
	if clean == "" {
		return "", false
	}
	for _, official := range officialBrandDomains {
		if clean == official || strings.HasSuffix(clean, "."+official) {
			return "", false
		}
	}
	domainBase := strings.Split(clean, ".")[0]
	for _, official := range officialBrandDomains {
		officialBase := strings.Split(official, ".")[0]
		if len(officialBase) < 4 {
			continue
		}
		dist := Levenshtein(domainBase, officialBase)
		if dist > 0 && dist <= 2 {
			return official, true
		}
		if strings.Contains(domainBase, officialBase) && domainBase != officialBase {
			return official, true
		}
	}
	return "", false
}

// DetectRedFlags applies deterministic Indonesian job-scam heuristic rules.
func DetectRedFlags(text, email, rawURL string, domain string) []RedFlag {
	lowerText := strings.ToLower(text)
	lowerURL := strings.ToLower(rawURL)
	var flags []RedFlag

	if containsAny(lowerText, "biaya administrasi", "transfer biaya", "biaya tes", "uang jaminan", "bayar pendaftaran", "deposit") {
		flags = append(flags, RedFlag{
			Code:        "FEE_REQUEST",
			Severity:    "HIGH",
			Score:       35,
			Title:       "Permintaan Biaya / Transfer",
			Explanation: "Perusahaan resmi tidak memungut biaya administrasi, tes, atau jaminan dalam proses rekrutmen.",
		})
	}

	if containsAny(lowerText, "tiket travel", "agen travel", "reimbursement tiket", "akomodasi hotel", "biaya transportasi", "penggantian biaya") {
		flags = append(flags, RedFlag{
			Code:        "TRAVEL_SCAM",
			Severity:    "HIGH",
			Score:       35,
			Title:       "Modus Akomodasi / Agen Travel Fiktif",
			Explanation: "Pola umum penipuan rekrutmen meminta pelamar membeli tiket melalui agen travel tertentu dengan janji diganti (reimburse).",
		})
	}

	if containsAny(lowerText, "rekening pribadi", "e-wallet pribadi", "transfer ke dana", "transfer ke ovo", "transfer ke gopay") {
		flags = append(flags, RedFlag{
			Code:        "PERSONAL_PAYMENT",
			Severity:    "HIGH",
			Score:       25,
			Title:       "Tujuan Transfer ke Rekening/E-Wallet Pribadi",
			Explanation: "Transaksi rekrutmen ke rekening atau dompet digital pribadi adalah indikator kuat penipuan.",
		})
	}

	if domain != "" && IsFreeEmailDomain(domain) {
		if containsAny(lowerText, majorBrandKeywords...) {
			flags = append(flags, RedFlag{
				Code:        "FREE_EMAIL_IMPERSONATION",
				Severity:    "HIGH",
				Score:       30,
				Title:       "Email Gratisan Mengatasnamakan BUMN / Perusahaan Besar",
				Explanation: "Menggunakan domain publik (" + domain + ") padahal menyebut institusi besar yang umumnya memakai domain resmi perusahaan.",
			})
		} else {
			flags = append(flags, RedFlag{
				Code:        "FREE_EMAIL",
				Severity:    "MEDIUM",
				Score:       15,
				Title:       "Menggunakan Domain Email Gratisan",
				Explanation: "Domain email HRD (" + domain + ") bukan domain korporasi; verifikasi ulang identitas perusahaan sebelum mengirim KTP/data pribadi.",
			})
		}
	}

	if strings.Contains(lowerURL, ".apk") || strings.Contains(lowerText, ".apk") {
		flags = append(flags, RedFlag{
			Code:        "APK_LINK",
			Severity:    "HIGH",
			Score:       40,
			Title:       "Indikasi Tautan Aplikasi Berbahaya (.apk)",
			Explanation: "Jangan pernah memasang file .apk dari undangan wawancara karena berisiko mencuri OTP/data perbankan.",
		})
	}

	for _, short := range urlShorteners {
		if strings.Contains(lowerURL, short) || strings.Contains(lowerText, short) {
			flags = append(flags, RedFlag{
				Code:        "URL_SHORTENER",
				Severity:    "MEDIUM",
				Score:       12,
				Title:       "Tautan Pemendek URL Mencurigakan (" + short + ")",
				Explanation: "Pemendek URL menyembunyikan alamat tujuan asli. Pastikan tautan mengarah ke portal karier resmi.",
			})
			break
		}
	}

	if containsAny(lowerText, "diterima langsung", "tanpa interview", "wajib hadir sabtu", "wajib hadir minggu", "konfirmasi hari ini juga", "kuota terbatas segera") {
		flags = append(flags, RedFlag{
			Code:        "URGENCY_PRESSURE",
			Severity:    "MEDIUM",
			Score:       15,
			Title:       "Tekanan Urgensi / Undangan Mendadak",
			Explanation: "Penipu sering menciptakan kepanikan atau menjanjikan diterima langsung agar korban tidak sempat memverifikasi.",
		})
	}

	if containsAny(lowerText, "foto ktp", "kirim nik", "pin", "kode otp", "cvv", "nomor kartu") {
		flags = append(flags, RedFlag{
			Code:        "SENSITIVE_DATA_REQUEST",
			Severity:    "HIGH",
			Score:       25,
			Title:       "Permintaan Data Pribadi Sensitif Terlalu Dini",
			Explanation: "Hindari mengirim foto KTP, NIK, OTP, atau detail kartu bank sebelum kontrak kerja resmi ditandatangani.",
		})
	}

	_ = email
	return flags
}

func containsAny(haystack string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(haystack, needle) {
			return true
		}
	}
	return false
}

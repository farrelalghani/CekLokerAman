package analyzer

import (
	"context"
	"strings"
	"time"

	"github.com/farrelalghani/ceklokeraman/internal/cache"
	"github.com/farrelalghani/ceklokeraman/internal/store"
)

// AnalyzeInput represents a verification request from Web or Telegram.
type AnalyzeInput struct {
	Text          string `json:"text"`
	Email         string `json:"email"`
	URL           string `json:"url"`
	SourceChannel string `json:"source_channel"`
}

// AnalyzeResult is the full structured scam risk assessment.
type AnalyzeResult struct {
	RiskScore      int       `json:"risk_score"`
	RiskLabel      string    `json:"risk_label"` // AMAN, WASPADA, BAHAYA
	DNSChecks      DNSChecks `json:"dns_checks"`
	RedFlags       []RedFlag `json:"red_flags"`
	CommunityFlags int       `json:"community_flags"`
	Guidance       []string  `json:"guidance"`
	ComplaintLinks []string  `json:"complaint_links"`
	Disclaimer     string    `json:"disclaimer"`
}

// Engine coordinates DNS verification (cached), heuristic scoring, and community lookups.
type Engine struct {
	resolver DNSResolver
	store    store.Store
	dnsCache *cache.TTLCache[string, DNSChecks]
}

// NewEngine creates an Engine with a 15-minute DNS cache.
func NewEngine(resolver DNSResolver, st store.Store) *Engine {
	if resolver == nil {
		resolver = NewStdDNSResolver()
	}
	return &Engine{
		resolver: resolver,
		store:    st,
		dnsCache: cache.NewTTL[string, DNSChecks](15 * time.Minute),
	}
}

// Analyze evaluates text, email, and URL and returns a deterministic 0-100 risk score.
func (e *Engine) Analyze(ctx context.Context, input AnalyzeInput) AnalyzeResult {
	text := strings.TrimSpace(input.Text)
	email := strings.TrimSpace(input.Email)
	rawURL := strings.TrimSpace(input.URL)
	domain := ExtractDomain(email, rawURL)

	var dnsRes DNSChecks
	if domain != "" {
		if cached, ok := e.dnsCache.Get(domain); ok {
			dnsRes = cached
		} else {
			dnsRes = CheckDomainDNS(ctx, e.resolver, domain)
			e.dnsCache.Set(domain, dnsRes)
		}
	}

	flags := DetectRedFlags(text, email, rawURL, domain)
	score := 0
	for _, f := range flags {
		score += f.Score
	}

	if dnsRes.TyposquatOf != "" {
		score += 40
		flags = append(flags, RedFlag{
			Code:        "TYPOSQUATTING",
			Severity:    "HIGH",
			Score:       40,
			Title:       "Domain Mirip Perusahaan Resmi (" + dnsRes.TyposquatOf + ")",
			Explanation: "Domain '" + dnsRes.Domain + "' sangat mirip dengan domain resmi '" + dnsRes.TyposquatOf + "' (indikasi pemalsuan/typosquatting).",
		})
	}

	if domain != "" && !dnsRes.IsFreeEmail {
		if !dnsRes.HasMX {
			score += 20
			flags = append(flags, RedFlag{
				Code:        "NO_MX_RECORD",
				Severity:    "MEDIUM",
				Score:       20,
				Title:       "Domain Tidak Memiliki Mail Server (MX)",
				Explanation: "Domain pengirim tidak dikonfigurasi untuk menerima email perusahaan yang valid.",
			})
		}
		if !dnsRes.HasSPF {
			score += 10
		}
		if !dnsRes.HasDMARC {
			score += 5
		}
	}

	communityFlags := 0
	if e.store != nil {
		if domain != "" {
			communityFlags += e.store.GetFlagCount(domain)
		}
		if email != "" {
			communityFlags += e.store.GetFlagCount(email)
		}
	}
	if communityFlags > 0 {
		boost := communityFlags * 15
		if boost > 40 {
			boost = 40
		}
		score += boost
		flags = append(flags, RedFlag{
			Code:        "COMMUNITY_REPORTED",
			Severity:    "HIGH",
			Score:       boost,
			Title:       "Pernah Dilaporkan Komunitas",
			Explanation: "Domain atau kontak ini cocok dengan hash laporan penipuan anonim dari pencari kerja lain.",
		})
	}

	if score > 100 {
		score = 100
	}

	label := "AMAN"
	switch {
	case score >= 65:
		label = "BAHAYA"
	case score >= 30:
		label = "WASPADA"
	}

	inputType := "TEXT"
	if email != "" {
		inputType = "EMAIL"
	} else if rawURL != "" {
		inputType = "URL"
	}
	channel := strings.ToUpper(strings.TrimSpace(input.SourceChannel))
	if channel == "" {
		channel = "WEB"
	}
	if e.store != nil {
		e.store.RecordCheck(channel, inputType, score, label)
	}

	guidance := buildGuidance(label)
	return AnalyzeResult{
		RiskScore:      score,
		RiskLabel:      label,
		DNSChecks:      dnsRes,
		RedFlags:       flags,
		CommunityFlags: communityFlags,
		Guidance:       guidance,
		ComplaintLinks: []string{
			"OJK Kontak 157: https://kontak157.ojk.go.id",
			"Aduan Kemnaker: https://kemnaker.go.id",
			"Cek Rekening Komdigi: https://cekrekening.id",
		},
		Disclaimer: "Hasil ini adalah indikator risiko awal berbasis aturan teknis & DNS, bukan putusan hukum resmi.",
	}
}

func buildGuidance(label string) []string {
	switch label {
	case "BAHAYA":
		return []string{
			"Hentikan komunikasi dan JANGAN mentransfer biaya apa pun atau membeli tiket melalui agen travel.",
			"Jangan mengirimkan foto KTP, KK, NPWP, atau kode OTP.",
			"Laporkan entitas ini secara anonim agar pencari kerja lain terlindungi.",
		}
	case "WASPADA":
		return []string{
			"Konfirmasi lowongan melalui situs karier resmi atau akun LinkedIn terverifikasi perusahaan.",
			"Hubungi nomor telepon kantor resmi (bukan nomor dari pesan undangan).",
			"Waspadai permintaan biaya atau data sensitif pada tahap lanjutan.",
		}
	default:
		return []string{
			"Tidak ditemukan indikator penipuan kuat pada analisis awal ini.",
			"Tetap jaga keamanan data pribadi dan pastikan tidak ada pungutan biaya selama proses seleksi.",
		}
	}
}

package analyzer

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/farrelalghani/ceklokeraman/internal/store"
)

type mockDNSResolver struct {
	mx  map[string][]*net.MX
	txt map[string][]string
}

func (m *mockDNSResolver) LookupMX(_ context.Context, domain string) ([]*net.MX, error) {
	return m.mx[domain], nil
}

func (m *mockDNSResolver) LookupTXT(_ context.Context, domain string) ([]string, error) {
	return m.txt[domain], nil
}

func TestScamBUMNTravelEmailScoresDanger(t *testing.T) {
	st := store.NewMemoryStore()
	eng := NewEngine(&mockDNSResolver{}, st)
	res := eng.Analyze(context.Background(), AnalyzeInput{
		Text:  "Selamat! Undangan interview Pertamina BUMN. Wajib transfer biaya transportasi dan pesan tiket di agen travel resmi, diterima langsung!",
		Email: "hrd.pertamina.rekrut@gmail.com",
		URL:   "https://bit.ly/daftar-kerja-apk",
	})
	if res.RiskLabel != "BAHAYA" {
		t.Fatalf("expected BAHAYA, got %s (score=%d)", res.RiskLabel, res.RiskScore)
	}
	if !res.DNSChecks.IsFreeEmail {
		t.Fatal("expected free email flag to be true")
	}
}

func TestLegitimateCorporateDomainScoresSafe(t *testing.T) {
	resolver := &mockDNSResolver{
		mx: map[string][]*net.MX{
			"telkom.co.id": {{Host: "mail.telkom.co.id.", Pref: 10}},
		},
		txt: map[string][]string{
			"telkom.co.id":        {"v=spf1 include:_spf.telkom.co.id -all"},
			"_dmarc.telkom.co.id": {"v=DMARC1; p=reject"},
		},
	}
	st := store.NewMemoryStore()
	eng := NewEngine(resolver, st)
	res := eng.Analyze(context.Background(), AnalyzeInput{
		Text:  "Undangan wawancara daring posisi Software Engineer melalui Zoom resmi.",
		Email: "recruitment@telkom.co.id",
	})
	if res.RiskLabel != "AMAN" {
		t.Fatalf("expected AMAN, got %s (score=%d)", res.RiskLabel, res.RiskScore)
	}
	if !res.DNSChecks.HasMX || !res.DNSChecks.HasSPF || !res.DNSChecks.HasDMARC {
		t.Fatalf("expected full MX/SPF/DMARC pass, got %+v", res.DNSChecks)
	}
}

func TestTyposquattingAndCommunityBoost(t *testing.T) {
	st := store.NewMemoryStore()
	st.FlagEntity("pertam1na.com", "DOMAIN")
	eng := NewEngine(&mockDNSResolver{}, st)
	res := eng.Analyze(context.Background(), AnalyzeInput{
		Email: "hr@pertam1na.com",
	})
	if res.DNSChecks.TyposquatOf != "pertamina.com" {
		t.Fatalf("expected typosquat of pertamina.com, got %q", res.DNSChecks.TyposquatOf)
	}
	if res.CommunityFlags != 1 {
		t.Fatalf("expected 1 community flag, got %d", res.CommunityFlags)
	}
	if res.RiskScore < 65 {
		t.Fatalf("expected high risk score >= 65, got %d", res.RiskScore)
	}
}

func TestRedactPII(t *testing.T) {
	raw := "Kirim ke budi@gmail.com atau 081234567890 NIK 3273012345678901"
	clean := RedactPII(raw)
	if strings.Contains(clean, "budi@gmail.com") || strings.Contains(clean, "081234567890") || strings.Contains(clean, "3273012345678901") {
		t.Fatalf("PII leaked in redacted output: %s", clean)
	}
}

package analyzer

import (
	"context"
	"net"
	"strings"
	"time"
)

// DNSChecks summarizes technical domain authenticity results.
type DNSChecks struct {
	Domain      string `json:"domain"`
	HasMX       bool   `json:"has_mx"`
	HasSPF      bool   `json:"has_spf"`
	HasDMARC    bool   `json:"has_dmarc"`
	IsFreeEmail bool   `json:"is_free_email"`
	TyposquatOf string `json:"typosquat_of,omitempty"`
	LookupError string `json:"lookup_error,omitempty"`
}

// DNSResolver abstracts DNS lookups so unit tests stay fast and offline.
type DNSResolver interface {
	LookupMX(ctx context.Context, domain string) ([]*net.MX, error)
	LookupTXT(ctx context.Context, domain string) ([]string, error)
}

// StdDNSResolver queries DNS using net.DefaultResolver with strict per-lookup timeouts.
type StdDNSResolver struct {
	Timeout time.Duration
}

// NewStdDNSResolver constructs a resolver defaulting to 3 seconds timeout per lookup.
func NewStdDNSResolver() *StdDNSResolver {
	return &StdDNSResolver{Timeout: 3 * time.Second}
}

func (r *StdDNSResolver) LookupMX(ctx context.Context, domain string) ([]*net.MX, error) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	lookupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return net.DefaultResolver.LookupMX(lookupCtx, domain)
}

func (r *StdDNSResolver) LookupTXT(ctx context.Context, domain string) ([]string, error) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	lookupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return net.DefaultResolver.LookupTXT(lookupCtx, domain)
}

// CheckDomainDNS verifies MX, SPF, DMARC, free-email status, and typosquatting.
func CheckDomainDNS(ctx context.Context, resolver DNSResolver, domain string) DNSChecks {
	clean := strings.ToLower(strings.TrimSpace(domain))
	result := DNSChecks{
		Domain:      clean,
		IsFreeEmail: IsFreeEmailDomain(clean),
	}
	if clean == "" {
		return result
	}

	if target, isTypo := DetectTyposquatting(clean); isTypo {
		result.TyposquatOf = target
	}

	mxRecords, err := resolver.LookupMX(ctx, clean)
	if err == nil && len(mxRecords) > 0 {
		result.HasMX = true
	} else if err != nil {
		result.LookupError = "MX lookup gagal atau domain tidak aktif"
	}

	txtRecords, err := resolver.LookupTXT(ctx, clean)
	if err == nil {
		for _, txt := range txtRecords {
			if strings.Contains(strings.ToLower(txt), "v=spf1") {
				result.HasSPF = true
				break
			}
		}
	}

	dmarcRecords, err := resolver.LookupTXT(ctx, "_dmarc."+clean)
	if err == nil {
		for _, txt := range dmarcRecords {
			if strings.Contains(strings.ToLower(txt), "v=dmarc1") {
				result.HasDMARC = true
				break
			}
		}
	}

	return result
}

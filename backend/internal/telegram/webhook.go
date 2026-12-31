package telegram

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/farrelalghani/ceklokeraman/internal/analyzer"
	"github.com/farrelalghani/ceklokeraman/internal/ratelimit"
)

var inlineEmailRE = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)

// Update models the subset of Telegram Bot API Update JSON we handle.
type Update struct {
	UpdateID int64 `json:"update_id"`
	Message  *struct {
		Chat struct {
			ID int64 `json:"id"`
		} `json:"chat"`
		Text string `json:"text"`
	} `json:"message"`
}

// Handler validates Telegram webhooks, parses /cek commands, and sends rate-limited replies.
type Handler struct {
	engine      *analyzer.Engine
	botToken    string
	secretToken string
	limiter     *ratelimit.TokenBucket
	httpClient  *http.Client
}

// NewHandler creates a Telegram webhook handler with a 25 msg/s token bucket.
func NewHandler(engine *analyzer.Engine, botToken, secretToken string) *Handler {
	return &Handler{
		engine:      engine,
		botToken:    strings.TrimSpace(botToken),
		secretToken: strings.TrimSpace(secretToken),
		limiter:     ratelimit.NewTokenBucket(25, 25),
		httpClient:  &http.Client{Timeout: 5 * time.Second},
	}
}

// VerifySecret validates X-Telegram-Bot-Api-Secret-Token in constant time.
func (h *Handler) VerifySecret(headerVal string) bool {
	if h.secretToken == "" {
		return true
	}
	return subtle.ConstantTimeCompare([]byte(headerVal), []byte(h.secretToken)) == 1
}

// HandleUpdate processes a Telegram command and returns the reply text.
func (h *Handler) HandleUpdate(ctx context.Context, upd Update) string {
	if upd.Message == nil {
		return ""
	}
	raw := strings.TrimSpace(upd.Message.Text)
	if strings.HasPrefix(raw, "/start") || strings.HasPrefix(raw, "/help") {
		return "Halo! Kirim /cek <teks lowongan, email HRD, atau tautan> untuk mengecek indikasi penipuan loker secara instan."
	}
	if !strings.HasPrefix(raw, "/cek") {
		return "Gunakan format: /cek <teks/email/URL lowongan kerja>"
	}
	query := strings.TrimSpace(strings.TrimPrefix(raw, "/cek"))
	if query == "" {
		return "Silakan sertakan teks, email HRD, atau tautan setelah perintah /cek."
	}

	input := analyzer.AnalyzeInput{
		Text:          query,
		SourceChannel: "TELEGRAM",
	}
	if strings.Contains(query, "@") && !strings.Contains(query, " ") {
		input.Email = query
	} else if strings.HasPrefix(query, "http") && !strings.Contains(query, " ") {
		input.URL = query
	} else if found := inlineEmailRE.FindString(query); found != "" {
		input.Email = found
	}

	res := h.engine.Analyze(ctx, input)
	reply := FormatReply(res)

	if h.botToken != "" && h.limiter.Allow() {
		go h.sendReply(upd.Message.Chat.ID, reply)
	}
	return reply
}

// FormatReply formats an AnalyzeResult cleanly for Telegram chat messages.
func FormatReply(res analyzer.AnalyzeResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Hasil CekLokerAman: *%s* (Skor Risiko: %d/100)\n", res.RiskLabel, res.RiskScore)
	if res.DNSChecks.Domain != "" {
		fmt.Fprintf(&b, "Domain: %s | MX:%v SPF:%v DMARC:%v\n",
			res.DNSChecks.Domain, res.DNSChecks.HasMX, res.DNSChecks.HasSPF, res.DNSChecks.HasDMARC)
	}
	if len(res.RedFlags) > 0 {
		b.WriteString("\nIndikator ditemukan:\n")
		for _, flag := range res.RedFlags {
			fmt.Fprintf(&b, "- [%s] %s\n", flag.Severity, flag.Title)
		}
	}
	if len(res.Guidance) > 0 {
		fmt.Fprintf(&b, "\nSaran: %s", res.Guidance[0])
	}
	return b.String()
}

func (h *Handler) sendReply(chatID int64, text string) {
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", h.botToken)
	body, err := json.Marshal(map[string]any{
		"chat_id": chatID,
		"text":    text,
	})
	if err != nil {
		return
	}
	resp, err := h.httpClient.Post(endpoint, "application/json", bytes.NewReader(body))
	if err != nil {
		return
	}
	_ = resp.Body.Close()
}

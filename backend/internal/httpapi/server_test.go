package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/farrelalghani/ceklokeraman/internal/analyzer"
	"github.com/farrelalghani/ceklokeraman/internal/store"
	"github.com/farrelalghani/ceklokeraman/internal/telegram"
)

type stubDNS struct{}

func (stubDNS) LookupMX(_ context.Context, _ string) ([]*net.MX, error) { return nil, nil }
func (stubDNS) LookupTXT(_ context.Context, _ string) ([]string, error) { return nil, nil }

func newTestServer() *Server {
	st := store.NewMemoryStore()
	eng := analyzer.NewEngine(stubDNS{}, st)
	tg := telegram.NewHandler(eng, "", "secret-token-123")
	return NewServer(eng, st, tg, []string{"http://localhost:3000"})
}

func TestHealthAndAnalyzeAndReport(t *testing.T) {
	srv := newTestServer()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	analyzeBody := bytes.NewBufferString(`{"text":"Wajib transfer biaya administrasi dan tiket travel","email":"hr@gmail.com"}`)
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/analyze", analyzeBody)
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 on analyze, got %d", rec2.Code)
	}
	var out analyzer.AnalyzeResult
	if err := json.Unmarshal(rec2.Body.Bytes(), &out); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if out.RiskLabel != "BAHAYA" {
		t.Fatalf("expected BAHAYA, got %s", out.RiskLabel)
	}

	reportBody := bytes.NewBufferString(`{"entity":"penipu-loker.example","entity_type":"DOMAIN"}`)
	req3 := httptest.NewRequest(http.MethodPost, "/api/v1/report", reportBody)
	rec3 := httptest.NewRecorder()
	srv.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusCreated {
		t.Fatalf("expected 201 on report, got %d", rec3.Code)
	}
}

func TestTelegramWebhookAuthAndCommand(t *testing.T) {
	srv := newTestServer()

	body := `{"update_id":1,"message":{"chat":{"id":99},"text":"/cek transfer biaya tes BUMN hrd@gmail.com"}}`
	unauthReq := httptest.NewRequest(http.MethodPost, "/api/v1/webhook/telegram", strings.NewReader(body))
	unauthRec := httptest.NewRecorder()
	srv.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing secret, got %d", unauthRec.Code)
	}

	okReq := httptest.NewRequest(http.MethodPost, "/api/v1/webhook/telegram", strings.NewReader(body))
	okReq.Header.Set("X-Telegram-Bot-Api-Secret-Token", "secret-token-123")
	okRec := httptest.NewRecorder()
	srv.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid webhook, got %d", okRec.Code)
	}
	if !strings.Contains(okRec.Body.String(), "BAHAYA") {
		t.Fatalf("expected BAHAYA in reply, got %s", okRec.Body.String())
	}
}

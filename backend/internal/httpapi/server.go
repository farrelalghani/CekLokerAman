package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/farrelalghani/ceklokeraman/internal/analyzer"
	"github.com/farrelalghani/ceklokeraman/internal/store"
	"github.com/farrelalghani/ceklokeraman/internal/telegram"
)

// Server wires HTTP routes with CORS and JSON helpers.
type Server struct {
	engine      *analyzer.Engine
	store       store.Store
	tgHandler   *telegram.Handler
	corsOrigins map[string]bool
	mux         *http.ServeMux
}

// NewServer initializes all API v1 endpoints.
func NewServer(
	engine *analyzer.Engine,
	st store.Store,
	tgHandler *telegram.Handler,
	allowedOrigins []string,
) *Server {
	origins := make(map[string]bool, len(allowedOrigins))
	for _, o := range allowedOrigins {
		clean := strings.TrimSpace(o)
		if clean != "" {
			origins[clean] = true
		}
	}
	s := &Server{
		engine:      engine,
		store:       st,
		tgHandler:   tgHandler,
		corsOrigins: origins,
		mux:         http.NewServeMux(),
	}
	s.routes()
	return s
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/v1/stats", s.handleStats)
	s.mux.HandleFunc("POST /api/v1/analyze", s.handleAnalyze)
	s.mux.HandleFunc("POST /api/v1/report", s.handleReport)
	s.mux.HandleFunc("POST /api/v1/webhook/telegram", s.handleTelegramWebhook)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin != "" && (s.corsOrigins["*"] || s.corsOrigins[origin]) {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept")
	}
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s.mux.ServeHTTP(w, r)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"version": "1.0.0",
	})
}

func (s *Server) handleStats(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.store.GetStats())
}

func (s *Server) handleAnalyze(w http.ResponseWriter, r *http.Request) {
	var input analyzer.AnalyzeInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"detail": "Payload JSON tidak valid."})
		return
	}
	if strings.TrimSpace(input.Text) == "" && strings.TrimSpace(input.Email) == "" && strings.TrimSpace(input.URL) == "" {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{
			"detail": "Isi minimal salah satu dari teks lowongan, email HRD, atau tautan.",
		})
		return
	}
	result := s.engine.Analyze(r.Context(), input)
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Entity     string `json:"entity"`
		EntityType string `json:"entity_type"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"detail": "Payload laporan tidak valid."})
		return
	}
	if strings.TrimSpace(body.Entity) == "" {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"detail": "Entitas laporan wajib diisi."})
		return
	}
	entityType := strings.ToUpper(strings.TrimSpace(body.EntityType))
	if entityType != "DOMAIN" && entityType != "EMAIL" && entityType != "PHONE" {
		entityType = "DOMAIN"
	}
	flagged := s.store.FlagEntity(body.Entity, entityType)
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":       "recorded",
		"entity_hash":  flagged.EntityHash,
		"report_count": flagged.ReportCount,
		"verified":     flagged.VerifiedScam,
	})
}

func (s *Server) handleTelegramWebhook(w http.ResponseWriter, r *http.Request) {
	if !s.tgHandler.VerifySecret(r.Header.Get("X-Telegram-Bot-Api-Secret-Token")) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"detail": "Invalid webhook secret."})
		return
	}
	var upd telegram.Update
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&upd); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"detail": "Invalid Telegram update."})
		return
	}
	reply := s.tgHandler.HandleUpdate(r.Context(), upd)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"reply": reply,
	})
}

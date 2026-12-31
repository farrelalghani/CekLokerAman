package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/farrelalghani/ceklokeraman/internal/analyzer"
	"github.com/farrelalghani/ceklokeraman/internal/httpapi"
	"github.com/farrelalghani/ceklokeraman/internal/store"
	"github.com/farrelalghani/ceklokeraman/internal/telegram"
)

func main() {
	port := strings.TrimSpace(os.Getenv("PORT"))
	if port == "" {
		port = "8080"
	}

	corsEnv := os.Getenv("CORS_ORIGINS")
	if corsEnv == "" {
		corsEnv = "http://localhost:3000,http://127.0.0.1:3000"
	}
	origins := strings.Split(corsEnv, ",")

	st := store.NewMemoryStore()
	eng := analyzer.NewEngine(analyzer.NewStdDNSResolver(), st)
	tg := telegram.NewHandler(eng, os.Getenv("TELEGRAM_BOT_TOKEN"), os.Getenv("TELEGRAM_WEBHOOK_SECRET"))
	handler := httpapi.NewServer(eng, st, tg, origins)

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("CekLokerAman Go API listening on :%s", port)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
}

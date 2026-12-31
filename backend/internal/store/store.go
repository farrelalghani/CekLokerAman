package store

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"time"
)

// Stats holds anonymous aggregate usage metrics.
type Stats struct {
	TotalChecks    int `json:"total_checks"`
	TotalFlagged   int `json:"total_flagged"`
	DangerDetected int `json:"danger_detected"`
}

// FlaggedEntity stores only a SHA-256 hash of a reported scam entity (Zero PII).
type FlaggedEntity struct {
	EntityHash   string    `json:"entity_hash"`
	EntityType   string    `json:"entity_type"`
	ReportCount  int       `json:"report_count"`
	VerifiedScam bool      `json:"verified_scam"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// Store defines storage operations for anonymous logs and hashed community reports.
type Store interface {
	RecordCheck(channel, inputType string, riskScore int, riskLabel string)
	FlagEntity(rawEntity, entityType string) FlaggedEntity
	GetFlagCount(rawEntity string) int
	GetStats() Stats
}

// HashEntity produces a deterministic SHA-256 hex hash of a normalized entity string.
func HashEntity(raw string) string {
	normalized := strings.ToLower(strings.TrimSpace(raw))
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:])
}

// MemoryStore is a concurrency-safe in-memory Store suitable for local dev and zero-config runs.
type MemoryStore struct {
	mu             sync.RWMutex
	totalChecks    int
	dangerDetected int
	flagged        map[string]FlaggedEntity
}

// NewMemoryStore creates an initialized MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		flagged: make(map[string]FlaggedEntity),
	}
}

func (m *MemoryStore) RecordCheck(_, _ string, _ int, riskLabel string) {
	m.mu.Lock()
	m.totalChecks++
	if riskLabel == "BAHAYA" {
		m.dangerDetected++
	}
	m.mu.Unlock()
}

func (m *MemoryStore) FlagEntity(rawEntity, entityType string) FlaggedEntity {
	hash := HashEntity(rawEntity)
	m.mu.Lock()
	defer m.mu.Unlock()

	existing, ok := m.flagged[hash]
	if ok {
		existing.ReportCount++
		existing.UpdatedAt = time.Now().UTC()
		if existing.ReportCount >= 3 {
			existing.VerifiedScam = true
		}
		m.flagged[hash] = existing
		return existing
	}

	created := FlaggedEntity{
		EntityHash:   hash,
		EntityType:   strings.ToUpper(strings.TrimSpace(entityType)),
		ReportCount:  1,
		VerifiedScam: false,
		UpdatedAt:    time.Now().UTC(),
	}
	m.flagged[hash] = created
	return created
}

func (m *MemoryStore) GetFlagCount(rawEntity string) int {
	hash := HashEntity(rawEntity)
	m.mu.RLock()
	item, ok := m.flagged[hash]
	m.mu.RUnlock()
	if !ok {
		return 0
	}
	return item.ReportCount
}

func (m *MemoryStore) GetStats() Stats {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return Stats{
		TotalChecks:    m.totalChecks,
		TotalFlagged:   len(m.flagged),
		DangerDetected: m.dangerDetected,
	}
}

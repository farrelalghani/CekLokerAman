package ratelimit

import (
	"sync"
	"time"
)

// TokenBucket enforces a smooth steady-state request rate (e.g. 25 msg/s for Telegram safety).
type TokenBucket struct {
	mu         sync.Mutex
	rate       float64
	capacity   float64
	tokens     float64
	lastRefill time.Time
}

// NewTokenBucket creates a token-bucket limiter allowing ratePerSec tokens up to burst.
func NewTokenBucket(ratePerSec float64, burst int) *TokenBucket {
	if ratePerSec <= 0 {
		ratePerSec = 25
	}
	if burst <= 0 {
		burst = int(ratePerSec)
		if burst < 1 {
			burst = 1
		}
	}
	capFloat := float64(burst)
	return &TokenBucket{
		rate:       ratePerSec,
		capacity:   capFloat,
		tokens:     capFloat,
		lastRefill: time.Now(),
	}
}

// Allow reports whether a single request can proceed immediately.
func (tb *TokenBucket) Allow() bool {
	tb.mu.Lock()
	defer tb.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(tb.lastRefill).Seconds()
	tb.lastRefill = now

	tb.tokens += elapsed * tb.rate
	if tb.tokens > tb.capacity {
		tb.tokens = tb.capacity
	}
	if tb.tokens >= 1 {
		tb.tokens -= 1
		return true
	}
	return false
}

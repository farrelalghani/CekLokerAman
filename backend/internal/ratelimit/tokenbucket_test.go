package ratelimit

import (
	"testing"
	"time"
)

func TestTokenBucketAllowAndRefill(t *testing.T) {
	tb := NewTokenBucket(20, 2)
	if !tb.Allow() {
		t.Fatal("expected first request to be allowed")
	}
	if !tb.Allow() {
		t.Fatal("expected second burst request to be allowed")
	}
	if tb.Allow() {
		t.Fatal("expected third immediate request to be rejected")
	}
	time.Sleep(60 * time.Millisecond)
	if !tb.Allow() {
		t.Fatal("expected token to refill after 60ms at 20 req/s")
	}
}

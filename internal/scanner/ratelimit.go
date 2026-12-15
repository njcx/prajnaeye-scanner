package scanner

import (
	"context"
	"math/rand"
	"sync"
	"time"
)

// rateLimiter enforces a minimum interval between requests to the same
// host, with random jitter to avoid lockstep traffic patterns.
type rateLimiter struct {
	mu       sync.Mutex
	interval time.Duration
	jitter   time.Duration
	next     map[string]time.Time
}

func newRateLimiter(interval time.Duration) *rateLimiter {
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	return &rateLimiter{
		interval: interval,
		jitter:   150 * time.Millisecond,
		next:     map[string]time.Time{},
	}
}

// Wait blocks until the next request to host is permitted.
func (l *rateLimiter) Wait(ctx context.Context, host string) error {
	l.mu.Lock()
	now := time.Now()
	at := l.next[host]
	if at.Before(now) {
		at = now
	}
	if l.jitter > 0 {
		at = at.Add(time.Duration(rand.Int63n(int64(l.jitter))))
	}
	l.next[host] = at.Add(l.interval)
	l.mu.Unlock()

	if wait := time.Until(at); wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-timer.C:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

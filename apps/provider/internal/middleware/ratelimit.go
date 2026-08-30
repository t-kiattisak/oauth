package middleware

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type clientRecord struct {
	tokens     float64
	lastUpdate time.Time
}

type IPRateLimiter struct {
	mu           sync.Mutex
	clients      map[string]*clientRecord
	rate         float64 // tokens added per second
	burst        float64 // max token capacity
	cleanupTimer *time.Ticker
}

// NewIPRateLimiter creates a thread-safe token bucket rate limiter per IP address
// rate: requests per second allowed
// burst: maximum burst capacity
func NewIPRateLimiter(rate float64, burst int) *IPRateLimiter {
	limiter := &IPRateLimiter{
		clients: make(map[string]*clientRecord),
		rate:    rate,
		burst:   float64(burst),
	}

	// Periodic cleanup of idle records (older than 10 minutes)
	limiter.cleanupTimer = time.NewTicker(5 * time.Minute)
	go func() {
		for range limiter.cleanupTimer.C {
			limiter.cleanup(10 * time.Minute)
		}
	}()

	return limiter
}

func (l *IPRateLimiter) cleanup(idleTTL time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	for ip, record := range l.clients {
		if now.Sub(record.lastUpdate) > idleTTL {
			delete(l.clients, ip)
		}
	}
}

func (l *IPRateLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	record, exists := l.clients[ip]
	if !exists {
		l.clients[ip] = &clientRecord{
			tokens:     l.burst - 1,
			lastUpdate: now,
		}
		return true
	}

	// Replenish tokens based on elapsed time
	elapsed := now.Sub(record.lastUpdate).Seconds()
	record.tokens += elapsed * l.rate
	if record.tokens > l.burst {
		record.tokens = l.burst
	}
	record.lastUpdate = now

	if record.tokens >= 1.0 {
		record.tokens -= 1.0
		return true
	}

	return false
}

// RateLimit returns an HTTP middleware handler enforcing the rate limit
func (l *IPRateLimiter) RateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := extractClientIP(r)

		if !l.allow(ip) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, `{"error":"rate_limit_exceeded","error_description":"Too many requests. Please retry shortly."}`)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func extractClientIP(r *http.Request) string {
	// 1. Check X-Forwarded-For
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		if len(parts) > 0 {
			return strings.TrimSpace(parts[0])
		}
	}

	// 2. Check X-Real-IP
	if xri := r.Header.Get("X-Real-IP"); xri != "" {
		return strings.TrimSpace(xri)
	}

	// 3. Fallback to RemoteAddr
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

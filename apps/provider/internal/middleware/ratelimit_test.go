package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestIPRateLimiter_Enforcement(t *testing.T) {
	// Allow 5 requests per second, burst 3
	limiter := NewIPRateLimiter(5.0, 3)

	handler := limiter.RateLimit(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	}))

	// 1st request -> PASS
	req1 := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
	req1.RemoteAddr = "192.168.1.100:1234"
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Errorf("expected request 1 to pass, got %d", rec1.Code)
	}

	// 2nd request -> PASS
	req2 := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
	req2.RemoteAddr = "192.168.1.100:1234"
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Errorf("expected request 2 to pass, got %d", rec2.Code)
	}

	// 3rd request -> PASS
	req3 := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
	req3.RemoteAddr = "192.168.1.100:1234"
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Errorf("expected request 3 to pass, got %d", rec3.Code)
	}

	// 4th burst request immediately -> MUST BE RATE LIMITED (429)
	req4 := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
	req4.RemoteAddr = "192.168.1.100:1234"
	rec4 := httptest.NewRecorder()
	handler.ServeHTTP(rec4, req4)
	if rec4.Code != http.StatusTooManyRequests {
		t.Errorf("expected request 4 to be 429 Too Many Requests, got %d", rec4.Code)
	}

	if rec4.Header().Get("Retry-After") == "" {
		t.Error("expected Retry-After header in 429 response")
	}

	// Different IP -> MUST PASS
	reqDiffIP := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
	reqDiffIP.RemoteAddr = "10.0.0.1:5678"
	recDiffIP := httptest.NewRecorder()
	handler.ServeHTTP(recDiffIP, reqDiffIP)
	if recDiffIP.Code != http.StatusOK {
		t.Errorf("expected different IP to pass, got %d", recDiffIP.Code)
	}
}

func TestIPRateLimiter_Replenishment(t *testing.T) {
	// 10 tokens per second, burst 1
	limiter := NewIPRateLimiter(10.0, 1)
	handler := limiter.RateLimit(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
	req.RemoteAddr = "172.16.0.1:4000"

	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req)
	if rec1.Code != http.StatusOK {
		t.Errorf("expected first request to pass, got %d", rec1.Code)
	}

	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusTooManyRequests {
		t.Errorf("expected immediate second request to be 429, got %d", rec2.Code)
	}

	// Wait 150ms for token replenishment (> 100ms needed for 1 token at 10 rps)
	time.Sleep(150 * time.Millisecond)

	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, req)
	if rec3.Code != http.StatusOK {
		t.Errorf("expected request after replenishment to pass, got %d", rec3.Code)
	}
}

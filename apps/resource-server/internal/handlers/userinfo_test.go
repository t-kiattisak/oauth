package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHandleUserInfo_MissingContextUser(t *testing.T) {
	handler := HandleUserInfo(nil)

	// Context with no user_id
	req := httptest.NewRequest(http.MethodGet, "/api/v1/userinfo", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 Unauthorized when context user_id is missing, got %d", rec.Code)
	}

	// Context with empty string user_id
	reqWithEmpty := httptest.NewRequest(http.MethodGet, "/api/v1/userinfo", nil)
	ctx := context.WithValue(reqWithEmpty.Context(), "user_id", "")
	recWithEmpty := httptest.NewRecorder()

	handler.ServeHTTP(recWithEmpty, reqWithEmpty.WithContext(ctx))

	if recWithEmpty.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 Unauthorized when context user_id is empty, got %d", recWithEmpty.Code)
	}
}

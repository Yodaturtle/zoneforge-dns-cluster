package app

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

var errorIDPattern = regexp.MustCompile(`^ZF-\d{6}-\d{6}-[A-HJ-NP-Z2-9]{5}$`)

func TestErrorIDFormat(t *testing.T) {
	at := time.Date(2026, 11, 24, 1, 42, 12, 0, time.UTC)
	id := newErrorID(at)
	if !errorIDPattern.MatchString(id) || !strings.HasPrefix(id, "ZF-261124-014212-") {
		t.Fatalf("unexpected error ID %q", id)
	}
	if newErrorID(at) == id {
		t.Fatal("two error IDs in the same second are equal")
	}
}

func TestInternalErrorCarriesTheSameIDInResponseAndLog(t *testing.T) {
	var logged bytes.Buffer
	s := &Server{log: slog.New(slog.NewJSONHandler(&logged, nil))}
	handler := s.recoverPanics(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("database connection lost: password=hunter2")
	}))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil))

	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("status %d", recorder.Code)
	}
	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
			ErrorID string `json:"error_id"`
		} `json:"error"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Error.Code != "internal_error" || !errorIDPattern.MatchString(body.Error.ErrorID) {
		t.Fatalf("unexpected answer %s", recorder.Body.String())
	}
	if strings.Contains(recorder.Body.String(), "hunter2") || strings.Contains(recorder.Body.String(), "database") {
		t.Fatal("technical details reached the response")
	}
	if !strings.Contains(logged.String(), body.Error.ErrorID) {
		t.Fatalf("error ID %s missing in the log:\n%s", body.Error.ErrorID, logged.String())
	}
}

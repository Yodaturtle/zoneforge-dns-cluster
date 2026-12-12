package app

import (
	"crypto/rand"
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"
	"time"

	"zoneforge/internal/i18n"
)

// errorIDAlphabet leaves out characters that are easily confused when an ID
// is read out or typed from a screenshot.
const errorIDAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// newErrorID returns an identifier for one internal error, such as
// ZF-261124-014212-A7F3K. The same ID is written to the log and shown to the
// user, so a report can be matched to its log entry.
func newErrorID(now time.Time) string {
	suffix := make([]byte, 5)
	random := make([]byte, len(suffix))
	if _, err := rand.Read(random); err != nil {
		for i := range random {
			random[i] = byte(now.UnixNano() >> (i * 8))
		}
	}
	for i, b := range random {
		suffix[i] = errorIDAlphabet[int(b)%len(errorIDAlphabet)]
	}
	return fmt.Sprintf("ZF-%s-%s", now.Format("060102-150405"), suffix)
}

// serverError logs an internal error under a new error ID and answers with
// a general message and that ID. Technical details stay in the log.
func (s *Server) serverError(w http.ResponseWriter, r *http.Request, what string, err error, message string) {
	id := newErrorID(time.Now())
	detail := ""
	if err != nil {
		detail = err.Error()
	}
	s.log.Error(what,
		slog.String("error_id", id),
		slog.String("request_id", RequestIDFrom(r.Context())),
		slog.String("error", detail))
	writeJSON(w, http.StatusInternalServerError, map[string]any{
		"error": map[string]string{
			"code":       "internal_error",
			"message":    message,
			"request_id": RequestIDFrom(r.Context()),
			"error_id":   id,
		},
	})
}

// recoverPanics turns a panic in a handler into a logged internal error with
// an error ID instead of a dropped connection.
func (s *Server) recoverPanics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if value := recover(); value != nil {
				if value == http.ErrAbortHandler {
					panic(value)
				}
				s.log.Error("handler panic", slog.String("stack", string(debug.Stack())))
				s.serverError(w, r, "handler panic", fmt.Errorf("%v", value), i18n.TC(r.Context(), "api.error.internal"))
			}
		}()
		next.ServeHTTP(w, r)
	})
}

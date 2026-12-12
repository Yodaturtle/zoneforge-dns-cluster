package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"zoneforge/internal/db"
	"zoneforge/internal/i18n"
	"zoneforge/internal/ids"
)

// IdempotencyHeader lets a client retry a request safely.
const IdempotencyHeader = "Idempotency-Key"

// withIdempotency makes a state-changing endpoint safe to retry.
//
// This matters more here than in most applications: a timed-out request to
// create a zone may well have succeeded on the nodes. Without this, a retry
// creates a second zone or fails confusingly; with it, the retry returns the
// original answer.
func (s *Server) withIdempotency(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get(IdempotencyHeader)
		if key == "" || s.deps.DB == nil {
			next(w, r)
			return
		}

		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))

		endpoint := r.Method + " " + r.URL.Path
		hash := hashBody(body)

		stored, state, statusCode, storedHash, err := s.lookupIdempotency(r.Context(), key, endpoint)
		switch {
		case err != nil:
			s.internal(w, r, "reading idempotency record", err)
			return

		case state == "completed":
			// The same key with different content is a client bug, not a
			// retry. Returning the old answer would hide it.
			if storedHash != hash {
				writeError(w, r, http.StatusConflict, "idempotency_conflict",
					i18n.TC(r.Context(), "api.error.idempotency_conflict"))
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Idempotency-Replayed", "true")
			w.WriteHeader(statusCode)
			_, _ = w.Write([]byte(stored))
			return

		case state == "in_progress":
			writeError(w, r, http.StatusConflict, "idempotency_in_progress",
				i18n.TC(r.Context(), "api.error.idempotency_running"))
			return
		}

		if err := s.beginIdempotency(r.Context(), key, endpoint, hash); err != nil {
			// Losing the race means someone else just started the same
			// request; treating that as in progress is the honest answer.
			writeError(w, r, http.StatusConflict, "idempotency_in_progress",
				i18n.TC(r.Context(), "api.error.idempotency_in_progress"))
			return
		}

		recorder := &capturingWriter{ResponseWriter: w, status: http.StatusOK}
		next(recorder, r)

		if err := s.completeIdempotency(r.Context(), key, endpoint,
			recorder.status, recorder.body.String()); err != nil {
			s.log.Error("storing idempotency result", "error", err.Error())
		}
	}
}

type capturingWriter struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

func (c *capturingWriter) WriteHeader(code int) {
	c.status = code
	c.ResponseWriter.WriteHeader(code)
}

func (c *capturingWriter) Write(b []byte) (int, error) {
	// Capped: a replayed response is a convenience, not a reason to hold an
	// unbounded amount of data.
	if c.body.Len() < 256*1024 {
		c.body.Write(b)
	}
	return c.ResponseWriter.Write(b)
}

func (s *Server) lookupIdempotency(ctx context.Context, key, endpoint string) (response, state string, status int, hash string, err error) {
	err = s.deps.DB.QueryRowContext(ctx, `
		SELECT response, state, status_code, request_hash
		  FROM idempotency_keys WHERE idem_key = ? AND endpoint = ?`, key, endpoint).
		Scan(&response, &state, &status, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", 0, "", nil
	}
	return response, state, status, hash, err
}

func (s *Server) beginIdempotency(ctx context.Context, key, endpoint, hash string) error {
	_, err := s.deps.DB.ExecContext(ctx, `
		INSERT INTO idempotency_keys (id, idem_key, endpoint, request_hash, state, created_at)
		VALUES (?, ?, ?, ?, 'in_progress', ?)`,
		ids.New(), key, endpoint, hash, db.Now())
	return err
}

func (s *Server) completeIdempotency(ctx context.Context, key, endpoint string, status int, response string) error {
	_, err := s.deps.DB.ExecContext(ctx, `
		UPDATE idempotency_keys
		   SET state = 'completed', status_code = ?, response = ?, completed_at = ?
		 WHERE idem_key = ? AND endpoint = ?`,
		status, response, db.Now(), key, endpoint)
	return err
}

func hashBody(body []byte) string {
	// Normalised through JSON where possible, so whitespace differences in a
	// retry do not look like different content.
	var parsed any
	if err := json.Unmarshal(body, &parsed); err == nil {
		if normalised, err := json.Marshal(parsed); err == nil {
			body = normalised
		}
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

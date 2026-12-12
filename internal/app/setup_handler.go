package app

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"

	"zoneforge/internal/i18n"
	"zoneforge/internal/setup"
	"zoneforge/internal/users"
)

type setupRequest struct {
	InstanceName string `json:"instance_name"`
	Username     string `json:"username"`
	DisplayName  string `json:"display_name"`
	Email        string `json:"email"`
	Password     string `json:"password"`
	Language     string `json:"language"`
}

// handleSetup creates the first global administrator.
//
// Unauthenticated by necessity - there is nobody to authenticate as yet. What
// protects it is that it works exactly once; every attempt is logged, because
// a request arriving here after setup is complete is worth noticing.
func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	if s.deps.Setup == nil {
		writeError(w, r, http.StatusServiceUnavailable, "not_ready",
			i18n.TC(r.Context(), "api.error.not_ready"))
		return
	}

	// Small limit: this payload is a handful of short strings, and an
	// unauthenticated endpoint should not read megabytes into memory.
	var req setupRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8*1024)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body",
			i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	if _, ok := i18n.Parse(req.Language); !ok && req.Language != "" {
		writeError(w, r, http.StatusUnprocessableEntity, "unknown_language",
			i18n.TC(r.Context(), "language.error.unknown", i18n.P{"value": req.Language}))
		return
	}

	user, err := s.deps.Setup.Complete(r.Context(), setup.CompleteInput{
		Language:     req.Language,
		InstanceName: req.InstanceName,
		Username:     req.Username,
		DisplayName:  req.DisplayName,
		Email:        req.Email,
		Password:     req.Password,
		RequestID:    RequestIDFrom(r.Context()),
		ClientIP:     clientIP(r, s.cfg.TrustedProxies),
	})

	switch {
	case err == nil:
		s.applySettings(r.Context())
		s.log.Info("first-run setup completed",
			slog.String("request_id", RequestIDFrom(r.Context())),
			slog.String("username", user.Username))

		writeJSON(w, http.StatusCreated, map[string]any{
			"username":     user.Username,
			"display_name": user.DisplayName,
		})

	case errors.Is(err, setup.ErrAlreadyCompleted):
		s.log.Warn("setup attempted on an already configured instance",
			slog.String("request_id", RequestIDFrom(r.Context())),
			slog.String("client_ip", clientIP(r, s.cfg.TrustedProxies)))
		writeError(w, r, http.StatusConflict, "setup_completed",
			i18n.TC(r.Context(), "api.error.setup_completed"))

	case errors.Is(err, users.ErrWeakPassword):
		writeError(w, r, http.StatusUnprocessableEntity, "weak_password",
			i18n.TC(r.Context(), "api.error.weak_password"))

	case errors.Is(err, users.ErrUsernameTaken):
		writeError(w, r, http.StatusConflict, "username_taken",
			i18n.TC(r.Context(), "api.error.username_taken"))

	default:
		s.log.Error("setup failed",
			slog.String("request_id", RequestIDFrom(r.Context())),
			slog.String("error", err.Error()))
		writeError(w, r, http.StatusBadRequest, "setup_failed", err.Error())
	}
}

// clientIP resolves the caller address, honouring forwarded headers only from
// proxies that were explicitly configured. Without that restriction any client
// could fake its origin by setting the header itself.
func clientIP(r *http.Request, trustedProxies []string) string {
	remote, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remote = r.RemoteAddr
	}

	if !isTrusted(remote, trustedProxies) {
		return remote
	}

	// From right to left: every proxy appends the address it received the
	// request from. The first entry from the right that is not one of our own
	// proxies is the address actually seen. Everything to the left was sent
	// by the caller and can be made up freely.
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop := strings.TrimSpace(hops[i])
		if hop == "" {
			continue
		}
		if host, _, err := net.SplitHostPort(hop); err == nil {
			hop = host
		}
		hop = strings.Trim(hop, "[]")
		if net.ParseIP(hop) == nil {
			// No usable entry: better name the proxy address than write freely
			// chosen text into the log.
			return remote
		}
		if !isTrusted(hop, trustedProxies) {
			return hop
		}
	}
	return remote
}

func isTrusted(remote string, trustedProxies []string) bool {
	ip := net.ParseIP(remote)
	if ip == nil {
		return false
	}

	for _, entry := range trustedProxies {
		if strings.Contains(entry, "/") {
			if _, network, err := net.ParseCIDR(entry); err == nil && network.Contains(ip) {
				return true
			}
			continue
		}
		if candidate := net.ParseIP(entry); candidate != nil && candidate.Equal(ip) {
			return true
		}
	}
	return false
}

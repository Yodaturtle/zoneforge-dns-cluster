package app

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"zoneforge/internal/audit"
	"zoneforge/internal/authlog"
	"zoneforge/internal/i18n"
	"zoneforge/internal/mail"
	"zoneforge/internal/users"
)

type passwordResetRequest struct {
	Username string `json:"username"`
}

type passwordResetCompleteRequest struct {
	Token    string `json:"token"`
	Password string `json:"password"`
}

// handleRequestPasswordReset never reveals whether a username exists, has an
// e-mail address, or is disabled. Account-specific work runs after the public
// response path has completed so request timing does not become an account-
// enumeration side channel.
func (s *Server) handleRequestPasswordReset(w http.ResponseWriter, r *http.Request) {
	if !s.passwordResetAvailable(r) {
		writeError(w, r, http.StatusNotFound, "password_reset_unavailable", i18n.TC(r.Context(), "api.error.password_reset_unavailable"))
		return
	}

	var req passwordResetRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	username := strings.TrimSpace(req.Username)
	writeJSON(w, http.StatusAccepted, map[string]string{
		"status":  "accepted",
		"message": i18n.TC(r.Context(), "password_reset.requested"),
	})
	if username == "" {
		return
	}

	go s.issuePasswordReset(username)
}

// issuePasswordReset deliberately runs after the response: the public
// response time must not reveal whether the account exists.
//
// The call is detached from the request. A panic in such a goroutine ends the
// whole process in Go - for an unauthenticated endpoint that would be a crash
// on demand. It therefore recovers on its own.
func (s *Server) issuePasswordReset(username string) {
	defer func() {
		if recovered := recover(); recovered != nil {
			s.log.Error("password reset worker panicked", slog.Any("panic", recovered))
		}
	}()
	if s.deps.Users == nil {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	user, err := s.deps.Users.ByUsername(ctx, username)
	if err != nil || !user.Active() || strings.TrimSpace(user.Email) == "" {
		return
	}
	// A reset link for an account that may not sign in locally would create
	// exactly the password the rule is meant to keep away.
	if s.deps.SSO != nil && !s.deps.SSO.LocalLoginAllowed(ctx, user) {
		return
	}
	if _, err := users.ValidateEmail(user.Email); err != nil {
		return
	}

	token, err := s.deps.Users.CreatePasswordResetToken(ctx, user.ID, 30*time.Minute)
	if err != nil {
		s.log.Error("creating password reset token", slog.String("error", err.Error()))
		return
	}
	if token == "" {
		return // rate-limited for this account
	}

	// The message is written in the language of its recipient.
	if lang, ok := i18n.Parse(user.Language); ok {
		ctx = i18n.WithLanguage(ctx, lang)
	}

	resetURL := strings.TrimRight(s.cfg.PublicURL, "/") + "/reset-password?token=" + token
	name := strings.TrimSpace(user.DisplayName)
	if name == "" {
		name = user.Username
	}
	if _, err := s.deps.Mail.Send(ctx, mail.Message{
		To:      []string{user.Email},
		Subject: i18n.TC(ctx, "password_reset.mail.subject"),
		Body:    i18n.TC(ctx, "password_reset.mail.body", i18n.P{"name": name, "url": resetURL, "minutes": 30}),
	}, mail.Context{Trigger: "auth.password_reset", ActorUserID: user.ID, ActorName: user.Username}); err != nil {
		s.log.Error("handing password reset mail to the mail module", slog.String("user_id", user.ID), slog.String("error", err.Error()))
	}
}

func (s *Server) handleCompletePasswordReset(w http.ResponseWriter, r *http.Request) {
	var req passwordResetCompleteRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	userID, err := s.deps.Users.ResetPasswordWithToken(r.Context(), req.Token, req.Password)
	if err != nil {
		switch {
		case errors.Is(err, users.ErrWeakPassword):
			writeError(w, r, http.StatusUnprocessableEntity, "weak_password", i18n.TC(r.Context(), "password_reset.error.too_short"))
		case errors.Is(err, users.ErrPasswordResetInvalid):
			s.authLog(r, authlog.ResetTokenInvalid, "", "invalid_or_expired")
			writeError(w, r, http.StatusUnprocessableEntity, "password_reset_invalid", i18n.TC(r.Context(), "api.error.password_reset_invalid"))
		default:
			s.internal(w, r, "resetting password", err)
		}
		return
	}

	s.audit(r, audit.Event{
		Action: "user.password_reset_completed", ObjectType: "user", ObjectID: userID,
		Message: "password reset completed through one-time e-mail link; sessions were ended",
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "changed"})
}

// passwordResetAvailable is true when reset links would actually be
// delivered: the mail module is set up and sends for real.
func (s *Server) passwordResetAvailable(r *http.Request) bool {
	if s.deps.Mail == nil {
		return false
	}
	settings, err := s.deps.Mail.Settings(r.Context())
	return err == nil && settings.Configured && settings.Mode == mail.ModeLive
}

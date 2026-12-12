package app

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"zoneforge/internal/auth"
	"zoneforge/internal/i18n"
)

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	// Code is the TOTP or recovery code, only needed for accounts that have
	// the second factor enabled.
	Code string `json:"code"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if s.deps.Auth == nil {
		writeError(w, r, http.StatusServiceUnavailable, "not_ready",
			i18n.TC(r.Context(), "api.error.not_ready"))
		return
	}

	var req loginRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8*1024)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body",
			i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	ip := clientIP(r, s.cfg.TrustedProxies)

	session, token, err := s.deps.Auth.Login(r.Context(), auth.LoginInput{
		Username:  req.Username,
		Password:  req.Password,
		Code:      req.Code,
		ClientIP:  ip,
		UserAgent: r.UserAgent(),
	})

	switch {
	case err == nil:
		s.deps.Auth.SetCookie(w, token, session.ExpiresAt)
		s.log.Info("login succeeded",
			slog.String("request_id", RequestIDFrom(r.Context())),
			slog.String("username", req.Username),
			slog.String("client_ip", ip))

		// The CSRF token travels in the body, not in a cookie: the client has
		// to store it in memory and send it back in a header, which is exactly
		// what a cross-site request cannot do.
		writeJSON(w, http.StatusOK, map[string]any{
			"csrf_token": session.CSRFToken,
			"expires_at": session.ExpiresAt.Format("2006-01-02T15:04:05Z"),
		})

	case errors.Is(err, auth.ErrTOTPRequired):
		// Not an error state for the user - the form simply needs one more
		// field now.
		writeError(w, r, http.StatusUnauthorized, "totp_required",
			i18n.TC(r.Context(), "auth.error.totp_code_required"))

	case errors.Is(err, auth.ErrLockedOut):
		s.log.Warn("login blocked by lockout",
			slog.String("username", req.Username), slog.String("client_ip", ip))
		writeError(w, r, http.StatusTooManyRequests, "locked_out",
			i18n.TC(r.Context(), "api.error.locked_out"))

	case errors.Is(err, auth.ErrAccountDisabled):
		writeError(w, r, http.StatusForbidden, "account_disabled",
			i18n.TC(r.Context(), "api.error.account_disabled"))

	case errors.Is(err, auth.ErrInvalidCredentials):
		s.log.Info("login failed",
			slog.String("username", req.Username), slog.String("client_ip", ip))
		// Same wording for wrong password and unknown user: anything else
		// turns the login form into a username directory.
		writeError(w, r, http.StatusUnauthorized, "invalid_credentials",
			i18n.TC(r.Context(), "auth.error.invalid_credentials"))

	default:
		s.serverError(w, r, "login error", err, i18n.TC(r.Context(), "auth.error.login_failed"))
	}
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	body := map[string]string{"status": "signed_out"}

	if session := SessionFrom(r.Context()); session != nil {
		// Asked before the session is gone: the address needs what is stored
		// with it. Empty unless the session came from the identity provider
		// and signing out there is wanted.
		if s.deps.SSO != nil {
			if target := s.deps.SSO.LogoutURL(r.Context(), session); target != "" {
				body["provider_logout_url"] = target
			}
		}
		if err := s.deps.Auth.Destroy(r.Context(), session.ID); err != nil {
			s.log.Error("destroying session", slog.String("error", err.Error()))
		}
	}
	s.deps.Auth.ClearCookie(w)
	writeJSON(w, http.StatusOK, body)
}

// handleMe lets the interface restore its state after a reload without
// keeping anything sensitive in browser storage.
func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	user := UserFrom(r.Context())
	session := SessionFrom(r.Context())

	// A machine token has no session and therefore no CSRF token; it does not
	// need one, because nothing is sent automatically on its behalf.
	csrfToken := ""
	expiresAt := ""
	if session != nil {
		csrfToken = session.CSRFToken
		expiresAt = session.ExpiresAt.Format("2006-01-02T15:04:05Z")
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"id":                 user.ID,
		"username":           user.Username,
		"display_name":       user.DisplayName,
		"email":              user.Email,
		"is_global_admin":    user.SystemAdmin, // compatibility alias
		"system_admin":       user.SystemAdmin,
		"global_zone_access": user.GlobalZoneAccess,
		"role":               user.Role, // compatibility for older clients
		"totp_enabled":       user.TOTPEnabled,
		"language":           user.Language,

		// A passkey is a second factor - and a stronger one than TOTP, because
		// it cannot be phished on an imitated domain. The hint "no second
		// factor" would be wrong next to it.
		"passkey_count": s.passkeyCount(r.Context(), user.ID),

		"csrf_token": csrfToken,
		"expires_at": expiresAt,

		// Who owns the identity of this account and how this session was
		// created. The interface uses this to decide which fields can be
		// changed and how a confirmation works.
		"auth_source":              user.AuthSource,
		"auth_method":              sessionMethod(session),
		"profile_managed":          s.externalProfileLocked(r, user),
		"local_credentials":        s.localCredentialsAllowed(r, user),
		"identity_provider_name":   s.providerName(r),
		"identity_provider_stepup": session != nil && session.AuthMethod == auth.MethodSSO,
	})
}

func sessionMethod(session *auth.Session) string {
	if session == nil {
		return ""
	}
	return session.AuthMethod
}

// passkeyCount reports how many passkeys the account has.
//
// Zero when passkeys are disabled: then there are none, and the number says
// something about the instance, not about the account.
func (s *Server) passkeyCount(ctx context.Context, userID string) int {
	if s.deps.Passkeys == nil {
		return 0
	}

	credentials, err := s.deps.Passkeys.List(ctx, userID)
	if err != nil {
		return 0
	}
	return len(credentials)
}

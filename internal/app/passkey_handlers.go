package app

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"zoneforge/internal/audit"
	"zoneforge/internal/auth"
	"zoneforge/internal/authlog"
	"zoneforge/internal/i18n"
)

// --- Registration ---------------------------------------------------------

func (s *Server) handlePasskeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	if s.deps.Passkeys == nil {
		writeError(w, r, http.StatusServiceUnavailable, "passkeys_unavailable",
			i18n.TC(r.Context(), "api.error.passkeys_unavailable"))
		return
	}

	user := UserFrom(r.Context())
	options, err := s.deps.Passkeys.BeginRegistration(r.Context(), user.ID)
	if err != nil {
		s.internal(w, r, "beginning passkey registration", err)
		return
	}

	// The options object goes to the browser unchanged; it contains the
	// challenge and the parameters the authenticator needs.
	writeJSON(w, http.StatusOK, options)
}

func (s *Server) handlePasskeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	user := UserFrom(r.Context())
	name := r.URL.Query().Get("name")

	if err := s.deps.Passkeys.FinishRegistration(r.Context(), user.ID, name, r); err != nil {
		if errors.Is(err, auth.ErrChallengeGone) {
			writeError(w, r, http.StatusConflict, "challenge_expired", err.Error())
			return
		}
		s.log.Warn("passkey registration failed",
			slog.String("username", user.Username), slog.String("error", err.Error()))
		writeError(w, r, http.StatusUnprocessableEntity, "passkey_failed",
			i18n.TC(r.Context(), "api.error.passkey_failed", i18n.P{"reason": err.Error()}))
		return
	}

	s.audit(r, audit.Event{
		Action: "user.passkey_added", ObjectType: "user", ObjectID: user.ID,
		ObjectLabel: user.Username, After: map[string]any{"name": name},
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "registered"})
}

// --- Login ----------------------------------------------------------------

// handlePasskeyLoginBegin starts a discoverable login: the browser offers the
// keys it holds for this site, so no username has to be typed first.
func (s *Server) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	if s.deps.Passkeys == nil {
		writeError(w, r, http.StatusServiceUnavailable, "passkeys_unavailable",
			i18n.TC(r.Context(), "api.error.passkeys_unavailable"))
		return
	}

	options, binding, err := s.deps.Passkeys.BeginLogin(r.Context())
	if err != nil {
		s.internal(w, r, "beginning passkey login", err)
		return
	}

	// The challenge belongs to the browser that requested it. The cookie is
	// readable only for completing the same sign-in and lives as long as the
	// challenge.
	http.SetCookie(w, &http.Cookie{
		Name: passkeyLoginCookie, Value: binding, Path: "/api/v1/auth/passkey",
		MaxAge: 300, HttpOnly: true, Secure: s.secureCookies(),
		SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, options)
}

const passkeyLoginCookie = "zf_passkey_login"

// secureCookies follows the configured public address. Behind a proxy every
// request looks like http; the address says what the browser really speaks.
func (s *Server) secureCookies() bool {
	return strings.HasPrefix(s.cfg.PublicURL, "https://")
}

func (s *Server) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	if s.deps.Passkeys == nil {
		writeError(w, r, http.StatusServiceUnavailable, "passkeys_unavailable",
			i18n.TC(r.Context(), "api.error.passkeys_unavailable"))
		return
	}

	ip := clientIP(r, s.cfg.TrustedProxies)

	binding := ""
	if cookie, cookieErr := r.Cookie(passkeyLoginCookie); cookieErr == nil {
		binding = cookie.Value
	}
	http.SetCookie(w, &http.Cookie{
		Name: passkeyLoginCookie, Value: "", Path: "/api/v1/auth/passkey",
		MaxAge: -1, HttpOnly: true, Secure: s.secureCookies(),
		SameSite: http.SameSiteStrictMode,
	})

	userID, err := s.deps.Passkeys.FinishLogin(r.Context(), binding, r)
	if err != nil {
		s.log.Info("passkey login failed",
			slog.String("client_ip", ip), slog.String("error", err.Error()))
		if errors.Is(err, auth.ErrChallengeGone) {
			s.authLog(r, authlog.PasskeyFailed, "", "challenge_expired")
		} else {
			s.authLog(r, authlog.PasskeyFailed, "", "rejected")
		}

		if errors.Is(err, auth.ErrChallengeGone) {
			writeError(w, r, http.StatusConflict, "challenge_expired", err.Error())
			return
		}
		writeError(w, r, http.StatusUnauthorized, "passkey_rejected",
			i18n.TC(r.Context(), "api.error.passkey_rejected"))
		return
	}

	session, token, err := s.deps.Auth.LoginWithPasskey(r.Context(), userID, auth.LoginInput{
		ClientIP: ip, UserAgent: r.UserAgent(),
	})
	if err != nil {
		if errors.Is(err, auth.ErrAccountDisabled) {
			writeError(w, r, http.StatusForbidden, "account_disabled", i18n.TC(r.Context(), "api.error.account_disabled"))
			return
		}
		if errors.Is(err, auth.ErrLocalLoginDenied) {
			writeError(w, r, http.StatusForbidden, "sso_required",
				i18n.TC(r.Context(), "api.error.sso_required"))
			return
		}
		s.internal(w, r, "creating session after passkey login", err)
		return
	}

	s.deps.Auth.SetCookie(w, token, session.ExpiresAt)
	s.log.Info("passkey login succeeded", slog.String("client_ip", ip))

	writeJSON(w, http.StatusOK, map[string]any{
		"csrf_token": session.CSRFToken,
		"expires_at": session.ExpiresAt.Format("2006-01-02T15:04:05Z"),
	})
}

// --- Step-up ---------------------------------------------------------------

func (s *Server) handlePasskeyStepUpBegin(w http.ResponseWriter, r *http.Request) {
	if s.deps.Passkeys == nil {
		writeError(w, r, http.StatusServiceUnavailable, "passkeys_unavailable",
			i18n.TC(r.Context(), "api.error.passkeys_unavailable"))
		return
	}
	user := UserFrom(r.Context())
	options, err := s.deps.Passkeys.BeginStepUp(r.Context(), user.ID)
	if err != nil {
		if errors.Is(err, auth.ErrNoPasskeys) {
			writeError(w, r, http.StatusUnprocessableEntity, "no_passkeys", err.Error())
			return
		}
		s.internal(w, r, "beginning passkey step-up", err)
		return
	}
	writeJSON(w, http.StatusOK, options)
}

func (s *Server) handlePasskeyStepUpFinish(w http.ResponseWriter, r *http.Request) {
	if s.deps.Passkeys == nil {
		writeError(w, r, http.StatusServiceUnavailable, "passkeys_unavailable",
			i18n.TC(r.Context(), "api.error.passkeys_unavailable"))
		return
	}
	user := UserFrom(r.Context())
	session := SessionFrom(r.Context())
	if user == nil || session == nil {
		unauthorized(w, r)
		return
	}
	if err := s.deps.Passkeys.FinishStepUp(r.Context(), user.ID, r); err != nil {
		s.authLog(r, authlog.PasskeyFailed, user.Username, "step_up_rejected")
		if errors.Is(err, auth.ErrChallengeGone) {
			writeError(w, r, http.StatusConflict, "challenge_expired", err.Error())
			return
		}
		writeError(w, r, http.StatusUnauthorized, "passkey_rejected",
			i18n.TC(r.Context(), "api.error.passkey_rejected"))
		return
	}
	if err := s.deps.Auth.MarkStepUp(r.Context(), session.ID, user.ID); err != nil {
		s.internal(w, r, "marking passkey step-up", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"stepped_up_for_minutes": int(auth.StepUpWindow.Minutes()),
	})
}

// --- Management -----------------------------------------------------------

func (s *Server) handleListPasskeys(w http.ResponseWriter, r *http.Request) {
	if s.deps.Passkeys == nil {
		writeJSON(w, http.StatusOK, map[string]any{"passkeys": []any{}, "available": false})
		return
	}

	user := UserFrom(r.Context())
	list, err := s.deps.Passkeys.List(r.Context(), user.ID)
	if err != nil {
		s.internal(w, r, "listing passkeys", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"passkeys": list, "available": true})
}

func (s *Server) handleDeletePasskey(w http.ResponseWriter, r *http.Request) {
	user := UserFrom(r.Context())

	if err := s.deps.Passkeys.Delete(r.Context(), user.ID, r.PathValue("id")); err != nil {
		writeError(w, r, http.StatusNotFound, "passkey_not_found", i18n.TC(r.Context(), "api.error.passkey_not_found"))
		return
	}

	// Removing the last passkey is allowed: the password fallback still
	// exists, and refusing would strand somebody with a broken authenticator.
	s.audit(r, audit.Event{
		Action: "user.passkey_removed", ObjectType: "user", ObjectID: user.ID,
		ObjectLabel: user.Username,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// handlePasskeyStatus exposes whether passkeys are usable and, if not, why.
// WebAuthn is origin-bound, so the browser URL must match the public origin
// Zoneforge used when it initialized the relying party.
func (s *Server) handlePasskeyStatus(w http.ResponseWriter, r *http.Request) {
	publicURL := strings.TrimSpace(s.cfg.PublicURL)
	origin, rpID, originErr := auth.PasskeyOrigin(publicURL)
	if originErr != nil {
		origin = ""
		rpID = ""
	}

	available := s.deps.Passkeys != nil
	reason := strings.TrimSpace(s.deps.PasskeyProblem)
	if reason == "" && originErr != nil {
		reason = originErr.Error()
	}
	if reason == "" && !available {
		reason = i18n.TC(r.Context(), "passkeys.error.init_failed")
	}

	if origin != "" {
		parsed, _ := url.Parse(origin)
		host := strings.ToLower(parsed.Hostname())
		isLocalhost := host == "localhost" || host == "127.0.0.1" || host == "::1"
		if parsed.Scheme != "https" && !isLocalhost {
			available = false
			reason = i18n.TC(r.Context(), "passkeys.error.no_https")
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"available":  available,
		"reason":     reason,
		"public_url": publicURL,
		"origin":     origin,
		"rp_id":      rpID,
	})
}

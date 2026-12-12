package app

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"

	"zoneforge/internal/auth"
	"zoneforge/internal/authlog"
	"zoneforge/internal/i18n"
	"zoneforge/internal/integrations"
	"zoneforge/internal/permissions"
	"zoneforge/internal/users"
)

type authCtxKey int

const (
	ctxUser authCtxKey = iota
	ctxSession
	ctxTokenPermissions
	ctxAPIKey
)

// UserFrom returns the authenticated user, or nil for anonymous requests.
func UserFrom(ctx context.Context) *users.User {
	if u, ok := ctx.Value(ctxUser).(*users.User); ok {
		return u
	}
	return nil
}

// SessionFrom returns the active session, or nil.
func SessionFrom(ctx context.Context) *auth.Session {
	if s, ok := ctx.Value(ctxSession).(*auth.Session); ok {
		return s
	}
	return nil
}

// APIKeyFrom returns the generic machine credential used for this request.
// Browser sessions never populate this value.
func APIKeyFrom(ctx context.Context) *integrations.APIKey {
	if key, ok := ctx.Value(ctxAPIKey).(*integrations.APIKey); ok {
		return key
	}
	return nil
}

// requireAuth wraps handlers that must not be reachable anonymously.
//
// It also enforces CSRF on state-changing methods: the session cookie alone is
// not enough, the caller has to echo back the token it was handed at login.
// A cross-site form cannot read that token.

// authLog writes one entry of the separate sign-in log for this request.
func (s *Server) authLog(r *http.Request, event, user, reason string) {
	if s.deps.Auth == nil {
		return
	}
	s.deps.Auth.WriteAuthLog(authlog.Entry{
		Event: event, IP: clientIP(r, s.cfg.TrustedProxies), User: user, Reason: reason,
	})
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Generic API keys are deliberately separate from browser sessions and
		// federation credentials. A Bearer header opts into this path; CSRF does
		// not apply because browsers do not attach Authorization automatically.
		if header := strings.TrimSpace(r.Header.Get("Authorization")); header != "" {
			const bearer = "Bearer "
			if len(header) < len(bearer) || !strings.EqualFold(header[:len(bearer)], bearer) || s.deps.APIKeys == nil {
				s.authLog(r, authlog.APIKeyInvalid, "", "malformed_header")
				unauthorized(w, r)
				return
			}
			presented := strings.TrimSpace(header[len(bearer):])
			key, set, err := s.deps.APIKeys.Authenticate(r.Context(), presented)
			if err != nil {
				s.authLog(r, authlog.APIKeyInvalid, "", "unknown_key")
				unauthorized(w, r)
				return
			}
			// Existing handlers expect an actor for audit labels. This synthetic
			// account is never stored and never participates in human/group ACLs;
			// authorization is exclusively the explicit token scope set below.
			actor := &users.User{
				ID: "api:" + key.ID, Username: "api:" + key.Name,
				DisplayName: key.Name, Role: "api-key",
				GlobalZoneAccess: set.HasAny(permissions.ZoneRead, permissions.ZoneWrite, permissions.ZoneCreate, permissions.ZoneDelete, permissions.RecordWrite, permissions.DNSSECManage),
			}
			ctx := context.WithValue(r.Context(), ctxUser, actor)
			ctx = context.WithValue(ctx, ctxTokenPermissions, set)
			ctx = context.WithValue(ctx, ctxAPIKey, key)
			next(w, r.WithContext(ctx))
			return
		}

		if s.deps.Auth == nil {
			writeError(w, r, http.StatusServiceUnavailable, "not_ready",
				i18n.TC(r.Context(), "api.error.not_ready"))
			return
		}

		cookie, err := r.Cookie(auth.SessionCookie)
		if err != nil {
			unauthorized(w, r)
			return
		}

		session, user, err := s.deps.Auth.Authenticate(r.Context(), cookie.Value)
		if err != nil {
			if errors.Is(err, auth.ErrNoSession) || errors.Is(err, auth.ErrAccountDisabled) {
				s.deps.Auth.ClearCookie(w)
				unauthorized(w, r)
				return
			}
			s.serverError(w, r, "checking session", err, i18n.TC(r.Context(), "auth.error.session_check_failed"))
			return
		}

		if isStateChanging(r.Method) {
			supplied := r.Header.Get(auth.CSRFHeader)
			if subtle.ConstantTimeCompare([]byte(supplied), []byte(session.CSRFToken)) != 1 {
				writeError(w, r, http.StatusForbidden, "csrf_failed",
					i18n.TC(r.Context(), "api.error.csrf_failed"))
				return
			}
		}

		scope, scopeErr := s.deps.Users.EffectiveScope(r.Context(), user.ID)
		if scopeErr != nil {
			s.serverError(w, r, "evaluating scope", scopeErr, i18n.TC(r.Context(), "auth.error.permission_check_failed"))
			return
		}
		user.SystemAdmin = scope.SystemAdmin
		user.GlobalZoneAccess = scope.GlobalZoneAccess
		user.IsGlobalAdmin = scope.SystemAdmin

		ctx := context.WithValue(r.Context(), ctxUser, user)
		ctx = context.WithValue(ctx, ctxSession, session)
		// The language an account chose outranks the one the browser asked for.
		if lang, ok := i18n.Parse(user.Language); ok {
			ctx = i18n.WithLanguage(ctx, lang)
		}
		next(w, r.WithContext(ctx))
	}
}

// LanguageHeader carries the language the interface is shown in. It decides
// the language of answers as long as no account with a language of its own is
// signed in.
const LanguageHeader = "X-Zoneforge-Language"

// requestLanguage resolves the language of a request before anybody is
// authenticated: the one the interface names, otherwise the language of the
// installation.
func requestLanguage(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if lang, ok := i18n.Parse(r.Header.Get(LanguageHeader)); ok {
			r = r.WithContext(i18n.WithLanguage(r.Context(), lang))
		}
		next.ServeHTTP(w, r)
	})
}

// requireAdmin additionally demands the global administrator flag. Granular
// permissions arrive with the role model; until then every write is admin
// territory.
func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		user := UserFrom(r.Context())
		if user == nil || !user.SystemAdmin {
			writeError(w, r, http.StatusForbidden, "forbidden",
				i18n.TC(r.Context(), "auth.error.forbidden"))
			return
		}
		next(w, r)
	})
}

func isStateChanging(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	default:
		return true
	}
}

func unauthorized(w http.ResponseWriter, r *http.Request) {
	writeError(w, r, http.StatusUnauthorized, "unauthenticated",
		i18n.TC(r.Context(), "auth.error.not_signed_in"))
}

// requireInteractiveSession accepts only a real browser/user session. Generic
// API keys deliberately cannot use account, dashboard or UI-configuration
// endpoints merely because they authenticated successfully.
func (s *Server) requireInteractiveSession(next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if APIKeyFrom(r.Context()) != nil {
			writeError(w, r, http.StatusForbidden, "interactive_session_required",
				i18n.TC(r.Context(), "api.error.interactive_session_required"))
			return
		}
		next(w, r)
	})
}

// requireSessionOrAPIKeyPermission keeps per-zone human authorization in the
// handler while requiring an explicit scope from generic machine credentials.
// This is used by cross-zone read views where a human may have only selected
// zone grants rather than an instance-wide permission.
func (s *Server) requireSessionOrAPIKeyPermission(permission string, next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if APIKeyFrom(r.Context()) != nil {
			set, ok := r.Context().Value(ctxTokenPermissions).(permissions.Set)
			if !ok || !set.Has(permission) {
				writeError(w, r, http.StatusForbidden, "forbidden",
					i18n.TC(r.Context(), "auth.error.scope_missing", i18n.P{"permission": permission}))
				return
			}
		}
		next(w, r)
	})
}

// requireAdminOrAPIKeyPermission exposes an administrative read API either to
// a system administrator or to an explicitly scoped machine credential. It
// never turns an API scope into a browser administrator session.
func (s *Server) requireAdminOrAPIKeyPermission(permission string, next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if APIKeyFrom(r.Context()) != nil {
			set, ok := r.Context().Value(ctxTokenPermissions).(permissions.Set)
			if ok && set.Has(permission) {
				next(w, r)
				return
			}
			writeError(w, r, http.StatusForbidden, "forbidden",
				i18n.TC(r.Context(), "auth.error.scope_missing", i18n.P{"permission": permission}))
			return
		}
		user := UserFrom(r.Context())
		if user == nil || !user.SystemAdmin {
			writeError(w, r, http.StatusForbidden, "forbidden", i18n.TC(r.Context(), "auth.error.forbidden"))
			return
		}
		next(w, r)
	})
}

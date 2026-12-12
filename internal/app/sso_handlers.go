package app

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"zoneforge/internal/audit"
	"zoneforge/internal/auth"
	"zoneforge/internal/i18n"
	"zoneforge/internal/sso"
	"zoneforge/internal/users"
)

// ssoBindingCookie ties a sign-in at the identity provider to the browser
// that started it. Lax, not Strict: the provider sends the browser back with
// a cross-site navigation, and a Strict cookie would be missing exactly then.
const ssoBindingCookie = "zf_sso"

func (s *Server) setSSOBinding(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		// The callback exists under two addresses: the current one and the one
		// earlier versions registered at the provider.
		Name: ssoBindingCookie, Value: value, Path: "/",
		MaxAge: maxAge, HttpOnly: true, Secure: s.secureCookies(),
		SameSite: http.SameSiteLaxMode,
	})
}

// ssoInfo is the part of the configuration the login page may see.
func (s *Server) ssoInfo(r *http.Request) sso.PublicInfo {
	if s.deps.SSO == nil {
		return sso.PublicInfo{Mode: sso.ModeDisabled}
	}
	return s.deps.SSO.Public(r.Context())
}

// redirectWithError sends the browser to a page of the interface with the
// reason attached. Only the stable code travels; details stay in the log.
func redirectWithError(w http.ResponseWriter, r *http.Request, target, code string) {
	separator := "?"
	if strings.Contains(target, "?") {
		separator = "&"
	}
	http.Redirect(w, r, target+separator+"sso_error="+url.QueryEscape(code), http.StatusFound)
}

// handleSSOStart sends the browser to the identity provider.
//
// A plain GET on purpose: it is reached by navigation, not by a script, and it
// changes nothing but a short-lived record of the attempt.
func (s *Server) handleSSOStart(w http.ResponseWriter, r *http.Request) {
	if s.deps.SSO == nil {
		redirectWithError(w, r, "/", sso.CodeDisabled)
		return
	}

	input := sso.StartInput{
		Purpose:  sso.PurposeLogin,
		ReturnTo: r.URL.Query().Get("return"),
	}
	failTarget := "/"

	if r.URL.Query().Get("purpose") == sso.PurposeTest {
		// A trial sign-in from the settings. Only an administrator may start
		// one, and it may be started while the sign-in is still switched off.
		failTarget = sso.ConfirmedPath + "?test=1"
		cookie, err := r.Cookie(auth.SessionCookie)
		if err != nil {
			redirectWithError(w, r, failTarget, sso.CodeStateInvalid)
			return
		}
		session, user, err := s.deps.Auth.Authenticate(r.Context(), cookie.Value)
		if err != nil || user == nil || !user.SystemAdmin {
			redirectWithError(w, r, failTarget, sso.CodeStateInvalid)
			return
		}
		s.deps.SSO.ClearLoginTest(r.Context(), session.ID)
		input.Purpose = sso.PurposeTest
		input.SessionID = session.ID
		input.ReturnTo = failTarget
	} else if r.URL.Query().Get("purpose") == sso.PurposeStepUp {
		failTarget = sso.ConfirmedPath
		// A confirmation belongs to an existing session. The cookie is enough
		// here: nothing is changed until the provider has answered.
		cookie, err := r.Cookie(auth.SessionCookie)
		if err != nil {
			redirectWithError(w, r, failTarget, sso.CodeStateInvalid)
			return
		}
		session, _, err := s.deps.Auth.Authenticate(r.Context(), cookie.Value)
		if err != nil {
			redirectWithError(w, r, failTarget, sso.CodeStateInvalid)
			return
		}
		input.Purpose = sso.PurposeStepUp
		input.SessionID = session.ID
		input.ReturnTo = sso.ConfirmedPath
	}

	target, binding, err := s.deps.SSO.Start(r.Context(), input)
	if err != nil {
		code := sso.CodeUnreachable
		var flow *sso.FlowError
		if errors.As(err, &flow) {
			code = flow.Code
		}
		s.log.Warn("single sign-on could not be started",
			slog.String("request_id", RequestIDFrom(r.Context())), slog.String("error", err.Error()))
		redirectWithError(w, r, failTarget, code)
		return
	}

	s.setSSOBinding(w, binding, 600)
	// The address contains the state of this attempt; it must not be kept by
	// a cache or a proxy.
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, http.StatusFound)
}

// handleSSOCallback is where the identity provider sends the browser back to.
func (s *Server) handleSSOCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.deps.SSO == nil {
		redirectWithError(w, r, "/", sso.CodeDisabled)
		return
	}

	query := r.URL.Query()
	state := query.Get("state")
	// Known before the state is consumed, so a failure lands on the right page.
	failTarget := "/"
	switch s.deps.SSO.PurposeOfState(r.Context(), state) {
	case sso.PurposeStepUp:
		failTarget = sso.ConfirmedPath
	case sso.PurposeTest:
		failTarget = sso.ConfirmedPath + "?test=1"
	}

	binding := ""
	if cookie, err := r.Cookie(ssoBindingCookie); err == nil {
		binding = cookie.Value
	}
	s.setSSOBinding(w, "", -1)

	ip := clientIP(r, s.cfg.TrustedProxies)
	result, err := s.deps.SSO.Complete(r.Context(), sso.CompleteInput{
		State: state, Code: query.Get("code"), Binding: binding,
		ProviderError: query.Get("error"), ClientIP: ip, UserAgent: r.UserAgent(),
	})
	if err != nil {
		code := "sso_failed"
		var flow *sso.FlowError
		if errors.As(err, &flow) {
			code = flow.Code
			s.log.Warn("single sign-on rejected",
				slog.String("request_id", RequestIDFrom(r.Context())),
				slog.String("code", flow.Code), slog.String("detail", flow.Detail),
				slog.String("client_ip", ip))
		} else {
			s.log.Error("single sign-on failed",
				slog.String("request_id", RequestIDFrom(r.Context())),
				slog.String("error", err.Error()))
		}
		redirectWithError(w, r, failTarget, code)
		return
	}

	if result.Purpose == sso.PurposeTest {
		http.Redirect(w, r, sso.ConfirmedPath+"?test=1", http.StatusFound)
		return
	}
	if result.Purpose == sso.PurposeStepUp {
		s.auditAs(r, result.User, audit.Event{
			Action: "auth.step_up_sso", ObjectType: "user", ObjectID: result.User.ID,
			ObjectLabel: result.User.Username,
			Message:     "session confirmed through the identity provider",
		})
		http.Redirect(w, r, sso.ConfirmedPath, http.StatusFound)
		return
	}

	s.deps.Auth.SetCookie(w, result.Token, result.Session.ExpiresAt)
	s.log.Info("single sign-on succeeded",
		slog.String("request_id", RequestIDFrom(r.Context())),
		slog.String("username", result.User.Username), slog.String("client_ip", ip),
		slog.Bool("created", result.Created), slog.Bool("linked", result.Linked))

	switch {
	case result.Created:
		s.auditAs(r, result.User, audit.Event{
			Action: "user.created_sso", ObjectType: "user", ObjectID: result.User.ID,
			ObjectLabel: result.User.Username,
			Message:     "account created at the first sign-in through the identity provider",
		})
		s.triggerFederationIdentitySync()
	case result.Linked:
		s.auditAs(r, result.User, audit.Event{
			Action: "user.linked_sso", ObjectType: "user", ObjectID: result.User.ID,
			ObjectLabel: result.User.Username,
			Message:     "existing local account linked to the identity provider",
		})
		s.triggerFederationIdentitySync()
	}

	http.Redirect(w, r, sso.SafeReturnPath(result.ReturnTo), http.StatusFound)
}

// handleSSOBackchannelLogout lets the identity provider end sessions.
//
// Unauthenticated by nature - the provider has no session here. What it sends
// is a signed token; the signature is the authentication.
func (s *Server) handleSSOBackchannelLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.deps.SSO == nil {
		writeError(w, r, http.StatusNotFound, "sso_disabled", i18n.TC(r.Context(), "api.error.sso_disabled"))
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64*1024))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	form, err := url.ParseQuery(string(body))
	if err != nil || form.Get("logout_token") == "" {
		writeError(w, r, http.StatusBadRequest, "invalid_request", i18n.TC(r.Context(), "sso.error.logout_token_missing"))
		return
	}

	ended, err := s.deps.SSO.BackchannelLogout(r.Context(), form.Get("logout_token"))
	if err != nil {
		var flow *sso.FlowError
		if errors.As(err, &flow) {
			s.log.Warn("back-channel logout rejected",
				slog.String("code", flow.Code), slog.String("detail", flow.Detail))
			writeError(w, r, http.StatusBadRequest, "invalid_request", i18n.TC(r.Context(), "api.error.invalid_request"))
			return
		}
		s.internal(w, r, "handling back-channel logout", err)
		return
	}

	s.log.Info("back-channel logout handled", slog.Int64("sessions_ended", ended))
	w.WriteHeader(http.StatusOK)
}

// handleSSOFrontchannelLogout ends the sessions of a provider session when the
// provider has the browser say so. The provider loads this address in a
// hidden frame of its own sign-out page, so for this one answer framing by the
// provider is allowed; the answer itself is an empty page.
func (s *Server) handleSSOFrontchannelLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.deps.SSO == nil {
		w.WriteHeader(http.StatusOK)
		return
	}
	query := r.URL.Query()
	ended, err := s.deps.SSO.FrontchannelLogout(r.Context(), query.Get("iss"), query.Get("sid"))
	if err != nil {
		s.log.Warn("front-channel logout failed", slog.String("error", err.Error()))
	} else if ended > 0 {
		s.log.Info("front-channel logout handled", slog.Int64("sessions_ended", ended))
	}

	ancestors := "'none'"
	if cfg, cfgErr := s.deps.SSO.Config(r.Context()); cfgErr == nil {
		if issuer, parseErr := url.Parse(cfg.Issuer); parseErr == nil && issuer.Scheme != "" && issuer.Host != "" {
			ancestors = issuer.Scheme + "://" + issuer.Host
		}
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors "+ancestors)
	w.Header().Del("X-Frame-Options")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "<!doctype html><title></title>")
}

// handleStepUpStatus tells the confirmation dialog whether the session has
// been confirmed in the meantime. The dialog asks while the provider's window
// is open; it cannot be told directly, because the two windows are isolated
// from each other on purpose.
func (s *Server) handleStepUpStatus(w http.ResponseWriter, r *http.Request) {
	session := SessionFrom(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"stepped_up": session != nil && session.SteppedUp(),
	})
}

// --- Administration -------------------------------------------------------

func (s *Server) ssoUnavailable(w http.ResponseWriter, r *http.Request) bool {
	if s.deps.SSO != nil {
		return false
	}
	writeError(w, r, http.StatusServiceUnavailable, "sso_unavailable",
		i18n.TC(r.Context(), "api.error.sso_unavailable"))
	return true
}

// auditAs records an event for somebody who has just been identified but has
// no session in this request yet - the callback from the identity provider.
func (s *Server) auditAs(r *http.Request, user *users.User, event audit.Event) {
	if s.deps.DB == nil || user == nil {
		return
	}
	event.ActorUserID = user.ID
	event.ActorName = user.Username
	event.RequestID = RequestIDFrom(r.Context())
	event.ClientIP = clientIP(r, s.cfg.TrustedProxies)
	if err := audit.Record(r.Context(), s.deps.DB, event); err != nil {
		s.log.Error("writing audit event",
			slog.String("action", event.Action), slog.String("error", err.Error()))
	}
}

type groupExternalRequest struct {
	Links []users.ExternalLink `json:"links"`
}

// handleSetGroupExternal replaces what a group follows at the identity
// provider. An empty list releases the group.
func (s *Server) handleSetGroupExternal(w http.ResponseWriter, r *http.Request) {
	var req groupExternalRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	groupID := r.PathValue("id")
	before, _ := s.deps.Users.GroupExternalLinks(r.Context(), groupID)
	links, err := s.deps.Users.SetGroupExternalLinks(r.Context(), groupID, s.prepareExternalLinks(r, req.Links))
	if err != nil {
		switch {
		case errors.Is(err, users.ErrExternalLinkInvalid):
			writeError(w, r, http.StatusUnprocessableEntity, "group_external_invalid", externalLinkMessage(r.Context(), err))
		case errors.Is(err, users.ErrNotFound):
			writeError(w, r, http.StatusNotFound, "group_not_found", i18n.TC(r.Context(), "groups.error.not_found"))
		case errors.Is(err, users.ErrLastAdmin):
			s.userError(w, r, err)
		default:
			writeError(w, r, http.StatusUnprocessableEntity, "group_failed", err.Error())
		}
		return
	}

	s.audit(r, audit.Event{
		Action: "group.external_changed", ObjectType: "group", ObjectID: groupID,
		Before: map[string]any{"external_links": externalLinksAudit(before)},
		After:  map[string]any{"external_links": externalLinksAudit(links)},
	})

	// Who belongs to the group is decided anew at each person's next check.
	// Without this, somebody signed in right now would keep what the old
	// assignments gave them until their interval elapses.
	if s.deps.SSO != nil {
		s.deps.SSO.RecheckAll(r.Context())
	}
	s.triggerFederationIdentitySync()
	writeJSON(w, http.StatusOK, map[string]any{"status": "updated", "links": links})
}

// handleUnlinkUser turns an account of the identity provider back into a
// local one.
func (s *Server) handleUnlinkUser(w http.ResponseWriter, r *http.Request) {
	targetID := r.PathValue("id")
	if err := s.deps.Users.UnlinkExternal(r.Context(), targetID); err != nil {
		s.userError(w, r, err)
		return
	}
	s.audit(r, audit.Event{
		Action: "user.unlinked_sso", ObjectType: "user", ObjectID: targetID,
		Message: "account released from the identity provider; provider group memberships removed; sessions were ended",
	})
	s.triggerFederationIdentitySync()
	writeJSON(w, http.StatusOK, map[string]string{"status": "unlinked"})
}

// externalProfileLocked reports whether the identity fields of an account are
// owned by the provider right now.
func (s *Server) externalProfileLocked(r *http.Request, user *users.User) bool {
	if user == nil || !user.External() || s.deps.SSO == nil {
		return false
	}
	cfg, err := s.deps.SSO.Config(r.Context())
	// While the feature is off nothing would ever update the fields again, so
	// an administrator has to be able to.
	return err != nil || cfg.Enabled()
}

// localCredentialsAllowed reports whether an account may have and use a local
// password.
func (s *Server) localCredentialsAllowed(r *http.Request, user *users.User) bool {
	if user == nil || s.deps.SSO == nil {
		return true
	}
	return s.deps.SSO.LocalLoginAllowed(r.Context(), user)
}

func (s *Server) providerName(r *http.Request) string {
	if s.deps.SSO == nil {
		return ""
	}
	cfg, err := s.deps.SSO.Config(r.Context())
	if err != nil {
		return ""
	}
	return cfg.DisplayName()
}

package app

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"zoneforge/internal/audit"
	"zoneforge/internal/auth"
	"zoneforge/internal/i18n"
	"zoneforge/internal/mail"
	"zoneforge/internal/users"
)

// mailBindingCookie ties a Microsoft sign-in window to the browser of the
// administrator who opened it.
const mailBindingCookie = "zf_mail_connect"

func (s *Server) mailAvailable(w http.ResponseWriter, r *http.Request) bool {
	if s.deps.Mail == nil {
		writeError(w, r, http.StatusServiceUnavailable, "not_ready", i18n.TC(r.Context(), "api.error.not_ready"))
		return false
	}
	return true
}

func actorName(r *http.Request) string {
	if user := UserFrom(r.Context()); user != nil {
		return user.Username
	}
	return ""
}

func mailContext(r *http.Request, trigger string) mail.Context {
	ctx := mail.Context{Trigger: trigger}
	if user := UserFrom(r.Context()); user != nil {
		ctx.ActorUserID, ctx.ActorName = user.ID, user.Username
	}
	return ctx
}

func (s *Server) handleGetMailSettings(w http.ResponseWriter, r *http.Request) {
	if !s.mailAvailable(w, r) {
		return
	}
	settings, err := s.deps.Mail.Settings(r.Context())
	if err != nil {
		s.internal(w, r, "loading mail settings", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": settings})
}

func (s *Server) handleUpdateMailSettings(w http.ResponseWriter, r *http.Request) {
	if !s.mailAvailable(w, r) {
		return
	}
	var in mail.Input
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	result, err := s.deps.Mail.Save(r.Context(), in, actorName(r))
	if err != nil {
		s.internal(w, r, "saving mail settings", err)
		return
	}
	body := map[string]any{
		"settings": result.Settings, "changed_areas": result.ChangedAreas,
		"reconnect_needed": result.ReconnectNeeded,
	}
	if len(result.ChangedAreas) > 0 {
		s.audit(r, audit.Event{
			Action: "mail.settings_changed", ObjectType: "settings", ObjectID: "mail",
			ObjectLabel: "mail", Message: "mail settings changed: " + strings.Join(result.ChangedAreas, ", "),
			After: map[string]any{"areas": result.ChangedAreas},
		})
	}
	// A running connection whose values changed is checked right away. If
	// the check fails, the interface asks whether to keep it running.
	if result.ConnectionChanged && result.Settings.Mode == mail.ModeLive {
		check := s.deps.Mail.Check(r.Context(), actorName(r))
		body["check"] = check
		if settings, err := s.deps.Mail.Settings(r.Context()); err == nil {
			body["settings"] = settings
		}
	}
	writeJSON(w, http.StatusOK, body)
}

type mailModeRequest struct {
	Mode string `json:"mode"`
}

func (s *Server) handleSetMailMode(w http.ResponseWriter, r *http.Request) {
	if !s.mailAvailable(w, r) {
		return
	}
	var req mailModeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	switch req.Mode {
	case mail.ModeOff, mail.ModeSimulation, mail.ModeLive:
	default:
		writeError(w, r, http.StatusUnprocessableEntity, "invalid_mode", i18n.TC(r.Context(), "mail.error.invalid_mode"))
		return
	}
	settings, check, err := s.deps.Mail.SetMode(r.Context(), req.Mode, actorName(r))
	if errors.Is(err, mail.ErrCheckFailed) {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error": map[string]string{
				"code": "mail_check_failed", "message": i18n.TC(r.Context(), "mail.error.live_needs_check"),
				"request_id": RequestIDFrom(r.Context()),
			},
			"check": check, "settings": settings,
		})
		return
	}
	if err != nil {
		s.internal(w, r, "setting mail mode", err)
		return
	}
	s.audit(r, audit.Event{
		Action: "mail.mode_changed", ObjectType: "settings", ObjectID: "mail", ObjectLabel: "mail",
		Message: "mail operating mode set to " + req.Mode, After: map[string]any{"mode": req.Mode},
	})
	writeJSON(w, http.StatusOK, map[string]any{"settings": settings, "check": check})
}

func (s *Server) handleGetMailMode(w http.ResponseWriter, r *http.Request) {
	if !s.mailAvailable(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"mode": s.deps.Mail.Mode(r.Context())})
}

func (s *Server) handleCheckMail(w http.ResponseWriter, r *http.Request) {
	if !s.mailAvailable(w, r) {
		return
	}
	check := s.deps.Mail.Check(r.Context(), actorName(r))
	settings, err := s.deps.Mail.Settings(r.Context())
	if err != nil {
		s.internal(w, r, "loading mail settings", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"check": check, "settings": settings})
}

type mailTestRequest struct {
	Recipient string `json:"recipient"`
}

func (s *Server) handleSendTestMail(w http.ResponseWriter, r *http.Request) {
	if !s.mailAvailable(w, r) {
		return
	}
	var req mailTestRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	recipient := strings.TrimSpace(req.Recipient)
	result, err := s.deps.Mail.SendTest(r.Context(), recipient, mailContext(r, "mail.test"),
		i18n.TC(r.Context(), "mail.test.subject", i18n.P{"instance": s.instanceName(r)}),
		i18n.TC(r.Context(), "mail.test.body", i18n.P{"instance": s.instanceName(r)}))
	s.audit(r, audit.Event{
		Action: "mail.test_sent", ObjectType: "settings", ObjectID: "mail", ObjectLabel: "mail",
		Message: "test mail sent: " + result.Status, After: map[string]any{"status": result.Status},
	})
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error": map[string]string{
				"code": "mail_test_failed", "message": i18n.TC(r.Context(), "mail.error.test_failed", i18n.P{"reason": err.Error()}),
				"request_id": RequestIDFrom(r.Context()),
			},
			"result": result,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": result})
}

func (s *Server) handleListMailLog(w http.ResponseWriter, r *http.Request) {
	if !s.mailAvailable(w, r) {
		return
	}
	query := r.URL.Query()
	entries, err := s.deps.Mail.Log(r.Context(), mail.LogFilter{
		Status: query.Get("status"), Since: query.Get("since"), Until: query.Get("until"),
	})
	if err != nil {
		s.internal(w, r, "reading mail log", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

func (s *Server) handleGetMailLogEntry(w http.ResponseWriter, r *http.Request) {
	if !s.mailAvailable(w, r) {
		return
	}
	entry, err := s.deps.Mail.LogEntryByID(r.Context(), r.PathValue("id"))
	if errors.Is(err, mail.ErrNotFound) {
		writeError(w, r, http.StatusNotFound, "not_found", i18n.TC(r.Context(), "mail.error.log_entry_not_found"))
		return
	}
	if err != nil {
		s.internal(w, r, "reading mail log entry", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entry": entry})
}

// handleConnectMailAccount returns the address of the Microsoft sign-in.
func (s *Server) handleConnectMailAccount(w http.ResponseWriter, r *http.Request) {
	if !s.mailAvailable(w, r) {
		return
	}
	binding, err := mail.NewBinding()
	if err != nil {
		s.internal(w, r, "creating mail connect binding", err)
		return
	}
	target, err := s.deps.Mail.BeginConnect(r.Context(), binding)
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "mail_connect_failed",
			i18n.TC(r.Context(), "mail.error.connect_failed", i18n.P{"reason": err.Error()}))
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: mailBindingCookie, Value: binding, Path: "/mail/oauth/callback",
		MaxAge: 600, HttpOnly: true, Secure: s.secureCookies(), SameSite: http.SameSiteLaxMode,
	})
	writeJSON(w, http.StatusOK, map[string]string{"url": target})
}

// handleMailOAuthCallback completes connecting a Microsoft account. It is a
// browser navigation, so it answers with a redirect back to the settings.
func (s *Server) handleMailOAuthCallback(w http.ResponseWriter, r *http.Request) {
	back := func(param, value string) {
		http.SetCookie(w, &http.Cookie{
			Name: mailBindingCookie, Value: "", Path: "/mail/oauth/callback",
			MaxAge: -1, HttpOnly: true, Secure: s.secureCookies(), SameSite: http.SameSiteLaxMode,
		})
		http.Redirect(w, r, "/settings/mail?"+param+"="+url.QueryEscape(value), http.StatusSeeOther)
	}
	if s.deps.Mail == nil || s.deps.Auth == nil {
		back("account_error", "unavailable")
		return
	}
	// Only the administrator who opened the window, in the same browser.
	user := s.sessionAdmin(r)
	if user == nil {
		back("account_error", "not_signed_in")
		return
	}
	query := r.URL.Query()
	if query.Get("error") != "" {
		back("account_error", "denied")
		return
	}
	cookie, err := r.Cookie(mailBindingCookie)
	if err != nil {
		back("account_error", "binding")
		return
	}
	account, err := s.deps.Mail.CompleteConnect(r.Context(), query.Get("state"), query.Get("code"), cookie.Value, user.Username)
	if err != nil {
		s.log.Warn("connecting the Microsoft account for mail failed", "error", err.Error())
		back("account_error", "failed")
		return
	}
	r = r.WithContext(context.WithValue(r.Context(), ctxUser, user))
	s.audit(r, audit.Event{
		Action: "mail.account_connected", ObjectType: "settings", ObjectID: "mail", ObjectLabel: "mail",
		Message: "Microsoft account connected for mail: " + account,
	})
	back("account", "connected")
}

// sessionAdmin returns the signed-in administrator of a plain browser
// navigation, which does not pass the API middleware.
func (s *Server) sessionAdmin(r *http.Request) *users.User {
	cookie, err := r.Cookie(auth.SessionCookie)
	if err != nil || cookie.Value == "" {
		return nil
	}
	_, user, err := s.deps.Auth.Authenticate(r.Context(), cookie.Value)
	if err != nil || user == nil {
		return nil
	}
	scope, err := s.deps.Users.EffectiveScope(r.Context(), user.ID)
	if err != nil || !scope.SystemAdmin {
		return nil
	}
	user.SystemAdmin = true
	return user
}

// instanceName is the configured name of this instance.
func (s *Server) instanceName(r *http.Request) string {
	if s.deps.Setup != nil {
		if state, err := s.deps.Setup.State(r.Context()); err == nil && state.InstanceName != "" {
			return state.InstanceName
		}
	}
	return "Zoneforge"
}

func (s *Server) handleDisconnectMailAccount(w http.ResponseWriter, r *http.Request) {
	if !s.mailAvailable(w, r) {
		return
	}
	if err := s.deps.Mail.Disconnect(r.Context(), actorName(r)); err != nil {
		s.internal(w, r, "disconnecting mail account", err)
		return
	}
	s.audit(r, audit.Event{
		Action: "mail.account_disconnected", ObjectType: "settings", ObjectID: "mail", ObjectLabel: "mail",
		Message: "Microsoft account for mail disconnected",
	})
	settings, err := s.deps.Mail.Settings(r.Context())
	if err != nil {
		s.internal(w, r, "loading mail settings", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": settings})
}

package app

import (
	"errors"
	"net/http"

	"zoneforge/internal/audit"
	"zoneforge/internal/i18n"
	"zoneforge/internal/mail"
	"zoneforge/internal/notify"
)

type emailNotificationRequest struct {
	Name       string   `json:"name"`
	Recipients []string `json:"recipients"`
	Events     []string `json:"events"`
}

func (s *Server) handleListEmailNotifications(w http.ResponseWriter, r *http.Request) {
	targets, err := s.deps.Notify.ListEmailTargets(r.Context())
	if err != nil {
		s.internal(w, r, "listing e-mail notification targets", err)
		return
	}
	mailMode, mailConfigured := mail.ModeOff, false
	if s.deps.Mail != nil {
		if settings, err := s.deps.Mail.Settings(r.Context()); err == nil {
			mailMode, mailConfigured = settings.Mode, settings.Configured
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"targets":         targets,
		"events":          notify.EventKinds(),
		"mail_mode":       mailMode,
		"mail_configured": mailConfigured,
	})
}

func (s *Server) handleCreateEmailNotification(w http.ResponseWriter, r *http.Request) {
	var req emailNotificationRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	target, err := s.deps.Notify.CreateEmailTarget(r.Context(), notify.CreateEmailInput{
		Name: req.Name, Recipients: req.Recipients, Events: req.Events,
	})
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "email_notification_failed", err.Error())
		return
	}

	s.audit(r, audit.Event{
		Action: "notification.email_created", ObjectType: "notification",
		ObjectID: target.ID, ObjectLabel: target.Name,
		After: map[string]any{"recipients": target.Recipients, "events": target.Events},
	})
	writeJSON(w, http.StatusCreated, map[string]any{"target": target})
}

func (s *Server) handleUpdateEmailNotification(w http.ResponseWriter, r *http.Request) {
	var req emailNotificationRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	target, err := s.deps.Notify.UpdateEmailTarget(r.Context(), r.PathValue("id"), notify.CreateEmailInput{
		Name: req.Name, Recipients: req.Recipients, Events: req.Events,
	})
	if err != nil {
		status := http.StatusUnprocessableEntity
		code := "email_notification_failed"
		if errors.Is(err, notify.ErrNotFound) {
			status = http.StatusNotFound
			code = "notification_not_found"
		}
		writeError(w, r, status, code, err.Error())
		return
	}

	s.audit(r, audit.Event{
		Action: "notification.email_changed", ObjectType: "notification",
		ObjectID: target.ID, ObjectLabel: target.Name,
		After: map[string]any{"recipients": target.Recipients, "events": target.Events},
	})
	writeJSON(w, http.StatusOK, map[string]any{"target": target})
}

func (s *Server) handleTestEmailNotification(w http.ResponseWriter, r *http.Request) {
	status, err := s.deps.Notify.TestEmailTarget(r.Context(), r.PathValue("id"), mailContext(r, "notification.test"))
	if err != nil {
		status := http.StatusUnprocessableEntity
		code := "email_test_failed"
		if errors.Is(err, notify.ErrNotFound) {
			status = http.StatusNotFound
			code = "notification_not_found"
		}
		writeError(w, r, status, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status": status,
		"note":   i18n.TC(r.Context(), "notifications.email.test_handed_over"),
	})
}

func (s *Server) handleDeleteEmailNotification(w http.ResponseWriter, r *http.Request) {
	if err := s.deps.Notify.DeleteEmailTarget(r.Context(), r.PathValue("id")); err != nil {
		writeError(w, r, http.StatusNotFound, "notification_not_found", i18n.TC(r.Context(), "notifications.email.not_found"))
		return
	}

	s.audit(r, audit.Event{
		Action: "notification.email_deleted", ObjectType: "notification",
		ObjectID: r.PathValue("id"),
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

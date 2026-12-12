package app

import (
	"errors"
	"net/http"

	"zoneforge/internal/audit"
	"zoneforge/internal/dns/dnssec"
	"zoneforge/internal/i18n"
	"zoneforge/internal/notify"
)

// --- DNSSEC rollover ------------------------------------------------------

func (s *Server) handleRolloverStatus(w http.ResponseWriter, r *http.Request) {
	zone, primary, ok := s.clientForZonePrimary(w, r)
	if !ok {
		return
	}

	rollover, err := s.deps.Rollover.Check(r.Context(), zone.ID, zone.Name)
	if errors.Is(err, dnssec.ErrRolloverNotFound) {
		writeJSON(w, http.StatusOK, map[string]any{"rollover": nil})
		return
	}
	if err != nil {
		s.internal(w, r, "checking rollover", err)
		return
	}
	_ = primary

	writeJSON(w, http.StatusOK, map[string]any{
		"rollover":    rollover,
		"next_action": rollover.NextAction(r.Context()),
	})
}

type rolloverRequest struct {
	Algorithm string `json:"algorithm"`
	Force     bool   `json:"force"`
}

func (s *Server) handleBeginRollover(w http.ResponseWriter, r *http.Request) {
	zone, primary, ok := s.clientForZonePrimary(w, r)
	if !ok {
		return
	}

	var req rolloverRequest
	_ = decodeJSON(w, r, &req)

	actor := ""
	if user := UserFrom(r.Context()); user != nil {
		actor = user.Username
	}

	rollover, err := s.deps.Rollover.Begin(r.Context(), primary.client,
		zone.ID, zone.Name, req.Algorithm, actor)
	if err != nil {
		if errors.Is(err, dnssec.ErrRolloverActive) {
			writeError(w, r, http.StatusConflict, "rollover_active",
				i18n.TC(r.Context(), "api.error.rollover_active"))
			return
		}
		writeError(w, r, http.StatusUnprocessableEntity, "rollover_failed", err.Error())
		return
	}

	s.audit(r, audit.Event{
		Action: "dnssec.rollover_started", ObjectType: "zone", ObjectID: zone.ID,
		ObjectLabel: zone.Display(),
		After:       map[string]any{"new_key_id": rollover.NewKeyID},
		Message:     "new key published alongside the old one; both sign during the overlap",
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"rollover":    rollover,
		"ds":          rollover.NewKeyDS,
		"next_action": rollover.NextAction(r.Context()),
	})
}

func (s *Server) handleRolloverDSSubmitted(w http.ResponseWriter, r *http.Request) {
	zone, err := s.deps.Zones.ByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.zoneError(w, r, err)
		return
	}

	rollover, err := s.deps.Rollover.MarkDSSubmitted(r.Context(), zone.ID)
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "rollover_step_failed", err.Error())
		return
	}

	s.audit(r, audit.Event{
		Action: "dnssec.rollover_ds_submitted", ObjectType: "zone", ObjectID: zone.ID,
		ObjectLabel: zone.Display(),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"rollover": rollover, "next_action": rollover.NextAction(r.Context()),
	})
}

func (s *Server) handleCompleteRollover(w http.ResponseWriter, r *http.Request) {
	zone, primary, ok := s.clientForZonePrimary(w, r)
	if !ok {
		return
	}

	var req rolloverRequest
	_ = decodeJSON(w, r, &req)

	rollover, err := s.deps.Rollover.Complete(r.Context(), primary.client,
		zone.ID, zone.Name, req.Force)
	if err != nil {
		if errors.Is(err, dnssec.ErrNotReady) {
			// The wait is the safeguard, so skipping it has to be explicit.
			writeError(w, r, http.StatusConflict, "rollover_not_ready",
				i18n.TC(r.Context(), "api.error.rollover_not_ready", i18n.P{"reason": err.Error()}))
			return
		}
		writeError(w, r, http.StatusUnprocessableEntity, "rollover_failed", err.Error())
		return
	}

	s.audit(r, audit.Event{
		Action: "dnssec.rollover_completed", ObjectType: "zone", ObjectID: zone.ID,
		ObjectLabel: zone.Display(),
		Message:     rollover.Message,
	})
	writeJSON(w, http.StatusOK, map[string]any{"rollover": rollover})
}

func (s *Server) handleCancelRollover(w http.ResponseWriter, r *http.Request) {
	zone, primary, ok := s.clientForZonePrimary(w, r)
	if !ok {
		return
	}

	if err := s.deps.Rollover.Cancel(r.Context(), primary.client, zone.ID, zone.Name); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "rollover_cancel_failed", err.Error())
		return
	}

	s.audit(r, audit.Event{
		Action: "dnssec.rollover_cancelled", ObjectType: "zone", ObjectID: zone.ID,
		ObjectLabel: zone.Display(),
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "cancelled"})
}

// --- Notifications --------------------------------------------------------

func (s *Server) handleListNotifications(w http.ResponseWriter, r *http.Request) {
	targets, err := s.deps.Notify.List(r.Context())
	if err != nil {
		s.internal(w, r, "listing notification targets", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"targets": targets,
		"events":  notify.EventKinds(),
	})
}

type notificationRequest struct {
	Name   string   `json:"name"`
	URL    string   `json:"url"`
	Events []string `json:"events"`
	Secret string   `json:"secret"`
}

func (s *Server) handleCreateNotification(w http.ResponseWriter, r *http.Request) {
	var req notificationRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	target, err := s.deps.Notify.Create(r.Context(), notify.CreateInput{
		Name: req.Name, URL: req.URL, Events: req.Events, Secret: req.Secret,
	})
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "notification_failed", err.Error())
		return
	}

	s.audit(r, audit.Event{
		Action: "notification.created", ObjectType: "notification",
		ObjectID: target.ID, ObjectLabel: target.Name,
		After: map[string]any{"url": target.URL, "events": target.Events},
	})
	writeJSON(w, http.StatusCreated, map[string]any{"target": target})
}

type notificationUpdateRequest struct {
	notificationRequest
	ClearSecret bool `json:"clear_secret"`
}

func (s *Server) handleUpdateNotification(w http.ResponseWriter, r *http.Request) {
	var req notificationUpdateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	target, err := s.deps.Notify.Update(r.Context(), r.PathValue("id"), notify.UpdateInput{
		CreateInput: notify.CreateInput{Name: req.Name, URL: req.URL, Events: req.Events, Secret: req.Secret},
		ClearSecret: req.ClearSecret,
	})
	if errors.Is(err, notify.ErrNotFound) {
		writeError(w, r, http.StatusNotFound, "notification_not_found",
			i18n.TC(r.Context(), "notifications.error.target_not_found"))
		return
	}
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "notification_failed", err.Error())
		return
	}

	s.audit(r, audit.Event{
		Action: "notification.updated", ObjectType: "notification",
		ObjectID: target.ID, ObjectLabel: target.Name,
		After: map[string]any{"url": target.URL, "events": target.Events,
			"secret_changed": req.Secret != "" || req.ClearSecret},
	})
	writeJSON(w, http.StatusOK, map[string]any{"target": target})
}

func (s *Server) handleTestNotification(w http.ResponseWriter, r *http.Request) {
	if err := s.deps.Notify.Test(r.Context(), r.PathValue("id")); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "test_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "sent",
		"note":   i18n.TC(r.Context(), "notifications.note.delivery_background"),
	})
}

func (s *Server) handleDeleteNotification(w http.ResponseWriter, r *http.Request) {
	if err := s.deps.Notify.Delete(r.Context(), r.PathValue("id")); err != nil {
		writeError(w, r, http.StatusNotFound, "notification_not_found",
			i18n.TC(r.Context(), "notifications.error.target_not_found"))
		return
	}

	s.audit(r, audit.Event{
		Action: "notification.deleted", ObjectType: "notification",
		ObjectID: r.PathValue("id"),
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// --- Instance backup ------------------------------------------------------

// handleInstanceExport dumps everything Zoneforge knows in a form that stays
// useful without Zoneforge. Part of the exit strategy, not a convenience:
// secrets are excluded, so this is safe to keep alongside normal backups.
func (s *Server) handleInstanceExport(w http.ResponseWriter, r *http.Request) {
	nodeList, err := s.deps.Nodes.List(r.Context())
	if err != nil {
		s.internal(w, r, "exporting instance", err)
		return
	}
	clusterList, err := s.deps.Clusters.List(r.Context())
	if err != nil {
		s.internal(w, r, "exporting instance", err)
		return
	}
	zoneList, err := s.deps.Zones.List(r.Context())
	if err != nil {
		s.internal(w, r, "exporting instance", err)
		return
	}

	exportedNodes := make([]map[string]any, 0, len(nodeList))
	for _, node := range nodeList {
		// API keys are deliberately absent: an export that leaks credentials
		// cannot be stored next to ordinary backups.
		exportedNodes = append(exportedNodes, map[string]any{
			"name": node.Name, "api_url": node.APIURL, "server_id": node.ServerID,
			"transfer_address": node.TransferAddress, "description": node.Description,
		})
	}

	exportedZones := make([]map[string]any, 0, len(zoneList))
	for _, zone := range zoneList {
		placements := make([]map[string]string, 0, len(zone.Placements))
		for _, placement := range zone.Placements {
			placements = append(placements, map[string]string{
				"node": placement.NodeName, "role": placement.Role,
			})
		}
		exportedZones = append(exportedZones, map[string]any{
			"name": zone.Display(), "cluster_id": zone.ClusterID,
			"management_mode": zone.ManagementMode, "placements": placements,
		})
	}

	w.Header().Set("Content-Disposition", `attachment; filename="zoneforge-export.json"`)
	writeJSON(w, http.StatusOK, map[string]any{
		"version":  s.build.Version,
		"exported": s.deps.DB != nil,
		"note":     i18n.TC(r.Context(), "backup.note.no_secrets"),
		"nodes":    exportedNodes,
		"clusters": clusterList,
		"zones":    exportedZones,
	})
}

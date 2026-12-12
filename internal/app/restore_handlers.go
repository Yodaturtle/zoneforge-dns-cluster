package app

import (
	"context"
	"net/http"

	"zoneforge/internal/audit"
	"zoneforge/internal/i18n"
	"zoneforge/internal/operations"
)

// handleConfirmDeletion carries out a deletion that happened outside
// Zoneforge: the zone goes from every secondary and then from the records.
func (s *Server) handleConfirmDeletion(w http.ResponseWriter, r *http.Request) {
	zone, err := s.deps.Zones.ByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.zoneError(w, r, err)
		return
	}

	operation, err := s.deps.Orchestrator.ConfirmDeletion(r.Context(), s.actor(r), zone.ID)
	if err != nil {
		message := i18n.TC(r.Context(), "restore.delete_failed")
		if operation != nil {
			message = operation.Message
		}
		writeError(w, r, http.StatusUnprocessableEntity, "deletion_failed", message)
		return
	}

	s.audit(r, audit.Event{
		Action: "zone.deletion_confirmed", ObjectType: "zone", ObjectID: zone.ID,
		ObjectLabel: zone.Display(),
		Message:     "deletion carried out on every secondary; last snapshot kept",
	})
	writeJSON(w, http.StatusOK, map[string]any{"operation": operation})
}

func (s *Server) handleRestoreZone(w http.ResponseWriter, r *http.Request) {
	operation, err := s.deps.Orchestrator.Restore(r.Context(), s.actor(r), r.PathValue("id"))
	if err != nil {
		message := i18n.TC(r.Context(), "restore.failed")
		if operation != nil {
			message = operation.Message
		}
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error": map[string]string{
				"code": "restore_failed", "message": message,
				"request_id": RequestIDFrom(r.Context()),
			},
			"operation": operation,
		})
		return
	}

	s.audit(r, audit.Event{
		Action: "zone.restored", ObjectType: "zone", ObjectID: r.PathValue("id"),
		ObjectLabel: operation.ObjectLabel, Message: operation.Message,
	})
	writeJSON(w, http.StatusOK, map[string]any{"operation": operation})
}

// handleRestoreAll rebuilds every zone that is missing from its primary.
//
// Runs in the background: with twenty zones on three nodes it takes minutes,
// and a browser waiting that long gives no feedback and cannot be told apart
// from a hanging node. The response contains the operation ID; the interface
// shows the progress through /api/v1/operations.
func (s *Server) handleRestoreAll(w http.ResponseWriter, r *http.Request) {
	actor := s.actor(r)

	operation, err := s.deps.Runner.Go(r.Context(), operations.StartInput{
		Type: "zone.restore_all", ObjectType: "instance", ObjectID: "default",
		ObjectLabel: i18n.TC(r.Context(), "restore.all_missing_zones"), ActorUserID: actor.UserID,
		ActorName: actor.Name, RequestID: actor.RequestID,
	}, func(ctx context.Context, rec *operations.Recorder) {
		missing, err := s.deps.Zones.ListMissing(ctx)
		if err != nil {
			rec.Step(ctx, i18n.TC(ctx, "restore.step.find_missing"), "", "", err)
			rec.Finish(ctx, i18n.TC(ctx, "restore.error.list_unreadable"))
			return
		}

		restored := 0
		for _, zone := range missing {
			result, err := s.deps.Orchestrator.Restore(ctx, actor, zone.ID)
			if err != nil || (result != nil && result.Status != operations.StatusSucceeded) {
				message := i18n.TC(ctx, "common.state.failed_lower")
				if result != nil {
					message = result.Message
				}
				rec.Note(ctx, zone.Display(), message)
				continue
			}
			rec.Step(ctx, zone.Display(), "", "", nil)
			restored++
		}

		rec.Finish(ctx, i18n.TC(ctx, "restore.result.restored", i18n.P{"done": restored, "total": len(missing)}))
	})
	if err != nil {
		s.internal(w, r, "starting restore", err)
		return
	}

	s.audit(r, audit.Event{
		Action: "zone.restore_all", ObjectType: "instance", ObjectID: "default",
		Message: "restore of all missing zones started in the background",
	})

	// 202: accepted, still running. A 200 would claim it is finished.
	writeJSON(w, http.StatusAccepted, map[string]any{
		"operation": operation,
		"note":      i18n.TC(r.Context(), "operations.note.background"),
	})
}

// handleRepairMasters corrects the master address on all secondaries.
func (s *Server) handleRepairMasters(w http.ResponseWriter, r *http.Request) {
	operation, err := s.deps.Orchestrator.RepairMasters(r.Context(), s.actor(r), r.PathValue("id"))
	if err != nil {
		message := i18n.TC(r.Context(), "restore.error.masters_not_fixed")
		if operation != nil {
			message = operation.Message
		}
		writeError(w, r, http.StatusUnprocessableEntity, "repair_failed", message)
		return
	}

	s.audit(r, audit.Event{
		Action: "zone.masters_repaired", ObjectType: "zone", ObjectID: r.PathValue("id"),
		Message: operation.Message,
	})
	writeJSON(w, http.StatusOK, map[string]any{"operation": operation})
}

func (s *Server) handleListSnapshots(w http.ResponseWriter, r *http.Request) {
	list, err := s.deps.Zones.Snapshots(r.Context(), r.PathValue("id"))
	if err != nil {
		s.internal(w, r, "listing snapshots", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"snapshots": list})
}

// handleTakeSnapshot stores the current state on demand, for the moment before
// a change somebody is not sure about.
func (s *Server) handleTakeSnapshot(w http.ResponseWriter, r *http.Request) {
	zone, err := s.deps.Zones.ByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.zoneError(w, r, err)
		return
	}

	snapshot, err := s.deps.Orchestrator.TakeSnapshot(r.Context(), zone, true)
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "snapshot_failed", err.Error())
		return
	}

	s.audit(r, audit.Event{
		Action: "zone.snapshot_taken", ObjectType: "zone", ObjectID: zone.ID,
		ObjectLabel: zone.Display(),
		After:       map[string]any{"serial": snapshot.Serial, "rrsets": snapshot.RRsetCount},
	})
	writeJSON(w, http.StatusOK, map[string]any{"snapshot": snapshot})
}

// handleDownloadSnapshot serves a stored state as a zone file. Part of the
// exit strategy: a snapshot is only worth something if it can leave.
func (s *Server) handleDownloadSnapshot(w http.ResponseWriter, r *http.Request) {
	snapshot, err := s.deps.Zones.SnapshotContent(r.Context(), r.PathValue("snapshotId"))
	if err != nil {
		writeError(w, r, http.StatusNotFound, "snapshot_not_found", i18n.TC(r.Context(), "api.error.snapshot_not_found"))
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition",
		`attachment; filename="`+snapshot.ZoneName+`-`+snapshot.CreatedAt[:10]+`.zone"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(snapshot.Content))
}

// handleSyncZones reconciles the record of managed zones with what the nodes
// actually hold.
//
// PowerDNS stays the truth; this is what makes Zoneforge notice that somebody
// worked past it. Called when the zone list is opened and by the scheduler.
func (s *Server) handleSyncZones(w http.ResponseWriter, r *http.Request) {
	list, err := s.deps.Zones.List(r.Context())
	if err != nil {
		s.internal(w, r, "listing zones", err)
		return
	}

	checked := 0
	for _, zone := range list {
		if err := s.deps.Orchestrator.Refresh(r.Context(), zone); err == nil {
			checked++
		}
	}

	discovered, problems, err := s.deps.Orchestrator.Discover(r.Context())
	if err != nil {
		discovered = nil
	}

	missing, err := s.deps.Zones.ListMissing(r.Context())
	if err != nil {
		missing = nil
	}

	views := make([]map[string]any, 0, len(missing))
	for _, zone := range missing {
		views = append(views, zoneView(zone))
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"checked":    checked,
		"missing":    views,
		"discovered": discovered,
		"problems":   problems,
	})
}

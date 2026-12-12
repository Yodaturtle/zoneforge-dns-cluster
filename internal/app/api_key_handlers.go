package app

import (
	"errors"
	"net/http"

	"zoneforge/internal/audit"
	"zoneforge/internal/i18n"
	"zoneforge/internal/integrations"
)

type createAPIKeyRequest struct {
	Name   string   `json:"name"`
	Scopes []string `json:"scopes"`
}

func (s *Server) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	items, err := s.deps.APIKeys.List(r.Context())
	if err != nil {
		s.internal(w, r, "listing API keys", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"keys":             items,
		"available_scopes": integrations.APIKeyScopes,
	})
}

func (s *Server) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	var req createAPIKeyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	createdBy := ""
	if actor := UserFrom(r.Context()); actor != nil {
		createdBy = actor.Username
	}
	item, secret, err := s.deps.APIKeys.Create(r.Context(), req.Name, createdBy, req.Scopes)
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "api_key_create_failed", err.Error())
		return
	}
	s.audit(r, audit.Event{
		Action: "api_key.created", ObjectType: "api_key", ObjectID: item.ID,
		ObjectLabel: item.Name, After: map[string]any{"scopes": item.Scopes},
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"key": item, "secret": secret,
		"note": i18n.TC(r.Context(), "api_keys.note.shown_once"),
	})
}

func (s *Server) handleRevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.deps.APIKeys.Revoke(r.Context(), id); err != nil {
		if errors.Is(err, integrations.ErrAPIKeyNotFound) {
			writeError(w, r, http.StatusNotFound, "api_key_not_found", i18n.TC(r.Context(), "api.error.api_key_not_found"))
			return
		}
		s.internal(w, r, "revoking API key", err)
		return
	}
	s.audit(r, audit.Event{Action: "api_key.revoked", ObjectType: "api_key", ObjectID: id})
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

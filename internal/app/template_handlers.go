package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"zoneforge/internal/audit"
	"zoneforge/internal/federation"
	"zoneforge/internal/i18n"
	"zoneforge/internal/templates"
)

type templateValueView struct {
	templates.RecordValue
	Source   string `json:"source"`
	ReadOnly bool   `json:"read_only"`
}

type templateSetView struct {
	templates.RecordSet
	Source    string   `json:"source"`
	ReadOnly  bool     `json:"read_only"`
	Variables []string `json:"variables"`
}

type templateCatalog struct {
	Values []templateValueView `json:"values"`
	Sets   []templateSetView   `json:"sets"`
}

func (s *Server) localTemplateCatalog(ctx context.Context, source string, readOnly bool) (templateCatalog, error) {
	values, err := s.deps.Templates.ListValues(ctx)
	if err != nil {
		return templateCatalog{}, err
	}
	sets, err := s.deps.Templates.ListSets(ctx)
	if err != nil {
		return templateCatalog{}, err
	}

	result := templateCatalog{
		Values: make([]templateValueView, 0, len(values)),
		Sets:   make([]templateSetView, 0, len(sets)),
	}
	for _, item := range values {
		result.Values = append(result.Values, templateValueView{
			RecordValue: item, Source: source, ReadOnly: readOnly,
		})
	}
	for _, item := range sets {
		result.Sets = append(result.Sets, templateSetView{
			RecordSet: item, Source: source, ReadOnly: readOnly,
			Variables: templates.Variables(item),
		})
	}
	return result, nil
}

func (s *Server) handleListTemplates(w http.ResponseWriter, r *http.Request) {
	catalog, err := s.localTemplateCatalog(r.Context(), i18n.TC(r.Context(), "templates.source.this_instance"), false)
	if err != nil {
		s.internal(w, r, "listing record templates", err)
		return
	}
	writeJSON(w, http.StatusOK, catalog)
}

type recordValueTemplateRequest struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

func (s *Server) handleCreateRecordValueTemplate(w http.ResponseWriter, r *http.Request) {
	var req recordValueTemplateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "templates.error.unreadable"))
		return
	}
	item, err := s.deps.Templates.CreateValue(r.Context(), req.Name, req.Type, req.Value)
	if err != nil {
		s.templateError(w, r, err)
		return
	}
	s.audit(r, audit.Event{
		Action: "record_template_value.created", ObjectType: "record_template_value",
		ObjectID: item.ID, ObjectLabel: item.Name,
		After: map[string]any{"type": item.Type, "value": item.Value},
	})
	writeJSON(w, http.StatusCreated, map[string]any{"value": item})
}

func (s *Server) handleUpdateRecordValueTemplate(w http.ResponseWriter, r *http.Request) {
	var req recordValueTemplateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "templates.error.unreadable"))
		return
	}
	item, err := s.deps.Templates.UpdateValue(r.Context(), r.PathValue("id"), req.Name, req.Type, req.Value)
	if err != nil {
		s.templateError(w, r, err)
		return
	}
	s.audit(r, audit.Event{
		Action: "record_template_value.updated", ObjectType: "record_template_value",
		ObjectID: item.ID, ObjectLabel: item.Name,
		After: map[string]any{"type": item.Type, "value": item.Value},
	})
	writeJSON(w, http.StatusOK, map[string]any{"value": item})
}

func (s *Server) handleDeleteRecordValueTemplate(w http.ResponseWriter, r *http.Request) {
	if err := s.deps.Templates.DeleteValue(r.Context(), r.PathValue("id")); err != nil {
		s.templateError(w, r, err)
		return
	}
	s.audit(r, audit.Event{
		Action: "record_template_value.deleted", ObjectType: "record_template_value",
		ObjectID: r.PathValue("id"),
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

type recordSetTemplateRequest struct {
	Name        string                    `json:"name"`
	Description string                    `json:"description"`
	Items       []templates.RecordSetItem `json:"items"`
}

func (s *Server) handleCreateRecordSetTemplate(w http.ResponseWriter, r *http.Request) {
	var req recordSetTemplateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "templates.error.unreadable"))
		return
	}
	item, err := s.deps.Templates.CreateSet(r.Context(), req.Name, req.Description, req.Items)
	if err != nil {
		s.templateError(w, r, err)
		return
	}
	s.audit(r, audit.Event{
		Action: "record_template_set.created", ObjectType: "record_template_set",
		ObjectID: item.ID, ObjectLabel: item.Name,
		After: map[string]any{"records": len(item.Items)},
	})
	writeJSON(w, http.StatusCreated, map[string]any{"set": item})
}

func (s *Server) handleUpdateRecordSetTemplate(w http.ResponseWriter, r *http.Request) {
	var req recordSetTemplateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "templates.error.unreadable"))
		return
	}
	item, err := s.deps.Templates.UpdateSet(r.Context(), r.PathValue("id"), req.Name, req.Description, req.Items)
	if err != nil {
		s.templateError(w, r, err)
		return
	}
	s.audit(r, audit.Event{
		Action: "record_template_set.updated", ObjectType: "record_template_set",
		ObjectID: item.ID, ObjectLabel: item.Name,
		After: map[string]any{"records": len(item.Items)},
	})
	writeJSON(w, http.StatusOK, map[string]any{"set": item})
}

func (s *Server) handleDeleteRecordSetTemplate(w http.ResponseWriter, r *http.Request) {
	if err := s.deps.Templates.DeleteSet(r.Context(), r.PathValue("id")); err != nil {
		s.templateError(w, r, err)
		return
	}
	s.audit(r, audit.Event{
		Action: "record_template_set.deleted", ObjectType: "record_template_set",
		ObjectID: r.PathValue("id"),
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) templateError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, templates.ErrNotFound):
		writeError(w, r, http.StatusNotFound, "template_not_found", i18n.TC(r.Context(), "api.error.template_not_found"))
	case errors.Is(err, templates.ErrNameTaken):
		writeError(w, r, http.StatusConflict, "template_name_taken", i18n.TC(r.Context(), "api.error.template_name_taken"))
	default:
		writeError(w, r, http.StatusUnprocessableEntity, "template_invalid", err.Error())
	}
}

func (s *Server) handleZoneTemplates(w http.ResponseWriter, r *http.Request) {
	catalog, err := s.localTemplateCatalog(r.Context(), i18n.TC(r.Context(), "templates.source.this_instance"), false)
	if err != nil {
		s.internal(w, r, "listing local record templates", err)
		return
	}

	ref, remote, err := federation.DecodeRemoteRef(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_remote_reference", err.Error())
		return
	}
	if !remote {
		writeJSON(w, http.StatusOK, map[string]any{
			"values": catalog.Values, "sets": catalog.Sets,
			"remote_available": false,
		})
		return
	}
	if ref.Type != "zone" {
		writeError(w, r, http.StatusBadRequest, "invalid_remote_reference", i18n.TC(r.Context(), "registration.error.not_a_zone"))
		return
	}

	actor, err := s.federationActorForRequest(r)
	if err != nil {
		s.internal(w, r, "building federation actor", err)
		return
	}
	connection, err := s.deps.Federation.ConnectionByID(r.Context(), ref.ConnectionID)
	if err != nil {
		s.internal(w, r, "loading federation connection", err)
		return
	}
	if connection.Status != "connected" {
		writeJSON(w, http.StatusOK, map[string]any{
			"values": catalog.Values, "sets": catalog.Sets,
			"remote_available": false, "remote_error": i18n.TC(r.Context(), "remote.error.unreachable"),
		})
		return
	}

	var response federation.ResourceResponse
	err = s.deps.Federation.DoRemote(r.Context(), ref.ConnectionID, http.MethodPost,
		"/api/federation/v1/templates", federation.ResourceRequest{
			Actor: actor, Route: ref.Route, ObjectID: ref.ObjectID,
		}, &response)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"values": catalog.Values, "sets": catalog.Sets,
			"remote_available": false, "remote_error": err.Error(),
		})
		return
	}

	var remoteCatalog templateCatalog
	if err := json.Unmarshal(response.Resource.Payload, &remoteCatalog); err != nil {
		s.internal(w, r, "reading remote template catalog", err)
		return
	}
	source := strings.TrimSpace(connection.DisplayName)
	if source == "" {
		source = strings.TrimSpace(connection.RemoteName)
	}
	if source == "" {
		source = i18n.TC(r.Context(), "templates.source.remote_instance")
	}
	for i := range remoteCatalog.Values {
		remoteCatalog.Values[i].Source = source
		remoteCatalog.Values[i].ReadOnly = true
	}
	for i := range remoteCatalog.Sets {
		remoteCatalog.Sets[i].Source = source
		remoteCatalog.Sets[i].ReadOnly = true
	}
	catalog.Values = append(catalog.Values, remoteCatalog.Values...)
	catalog.Sets = append(catalog.Sets, remoteCatalog.Sets...)

	writeJSON(w, http.StatusOK, map[string]any{
		"values": catalog.Values, "sets": catalog.Sets,
		"remote_available": true,
	})
}

func (s *Server) handleFederationTemplates(w http.ResponseWriter, r *http.Request) {
	var req federation.ResourceRequest
	credential, _, ok := s.federationRequest(w, r, &req)
	if !ok {
		return
	}
	if err := s.validateFederatedActor(credential, req.Actor); err != nil {
		writeError(w, r, http.StatusForbidden, "federation_actor_invalid", i18n.TC(r.Context(), "api.error.federation_actor_invalid"))
		return
	}
	conn, actor, route, err := s.federationRelay(r.Context(), req.Actor, req.Route)
	if err != nil {
		writeError(w, r, http.StatusConflict, "federation_route_invalid", err.Error())
		return
	}
	if conn != nil {
		req.Actor, req.Route = actor, route
		var response federation.ResourceResponse
		if err := s.deps.Federation.DoRemote(r.Context(), conn.ID, http.MethodPost,
			"/api/federation/v1/templates", req, &response); err != nil {
			writeRemoteFederationError(w, r, err)
			return
		}
		local, _ := s.deps.Federation.Meta(r.Context())
		response.Resource.Route = append([]string{local.InstanceUUID}, response.Resource.Route...)
		writeJSON(w, http.StatusOK, response)
		return
	}

	if _, err := s.deps.Federation.Authorize(r.Context(), credential.ID, req.Actor, req.ObjectID, federation.AccessWrite); err != nil {
		writeError(w, r, http.StatusForbidden, "federation_access_denied", i18n.TC(r.Context(), "federation.error.no_write_access"))
		return
	}
	catalog, err := s.localTemplateCatalog(r.Context(), i18n.TC(r.Context(), "templates.source.this_instance"), true)
	if err != nil {
		s.internal(w, r, "listing federation templates", err)
		return
	}
	raw, _ := json.Marshal(catalog)
	local, _ := s.deps.Federation.Meta(r.Context())
	writeJSON(w, http.StatusOK, federation.ResourceResponse{Resource: federation.Resource{
		Type: "template_catalog", ID: "default", OriginInstanceUUID: local.InstanceUUID,
		Route: []string{local.InstanceUUID}, Revision: resourceHash(catalog), Payload: raw,
	}})
}

package app

import (
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"zoneforge/internal/audit"
	"zoneforge/internal/i18n"
	"zoneforge/internal/sso"
	"zoneforge/internal/users"
)

// Administration of the sign-in through an identity provider.

type ssoConfigView struct {
	sso.Config
	// Status is not_configured | saved | active | active_check_failed.
	Status string `json:"status"`
	// The connection in the form the profile asks for.
	ServerURL string `json:"server_url"`
	Realm     string `json:"realm"`
	Tenant    string `json:"tenant"`
	// DefaultName is what the provider is called while no name is entered.
	DefaultName string `json:"default_name"`
	PublicURL   string `json:"public_url"`
	// Addresses are the values to register at the provider; LegacyAddresses
	// those of earlier versions, which are in use while legacy_paths is set.
	Addresses       sso.Addresses `json:"addresses"`
	LegacyAddresses sso.Addresses `json:"legacy_addresses"`
	// SecretExpiryWarning is the day the client secret runs out, once that is
	// thirty days away or less.
	SecretExpiryWarning string `json:"secret_expiry_warning"`
	// LocalAdministrator says whether somebody can still administer the
	// instance when the provider is unreachable.
	LocalAdministrator bool `json:"local_administrator_available"`
	// LinkedGroups is how many groups follow the provider. Without one, and
	// without "every account", nobody gets in.
	LinkedGroups int `json:"linked_groups"`
	// DirectorySupported says whether groups and roles of this provider can
	// be listed at all.
	DirectorySupported bool `json:"directory_supported"`

	// The addresses under their earlier names, for clients written for an
	// earlier version.
	RedirectURL          string `json:"redirect_url"`
	BackchannelLogoutURL string `json:"backchannel_logout_url"`
	PostLogoutURL        string `json:"post_logout_url"`
	LocalLoginURL        string `json:"local_login_url"`
}

func (s *Server) ssoConfigView(r *http.Request, cfg sso.Config) ssoConfigView {
	view := ssoConfigView{
		Config: cfg, Status: cfg.Status(),
		DefaultName:         sso.ProviderTypeName(cfg.Provider),
		PublicURL:           s.deps.SSO.PublicURL(),
		Addresses:           s.deps.SSO.Addresses(),
		LegacyAddresses:     s.deps.SSO.LegacyAddresses(),
		SecretExpiryWarning: cfg.SecretExpiryWarning(time.Now()),
		DirectorySupported:  sso.DirectorySupported(cfg),
	}
	switch cfg.Provider {
	case sso.ProviderKeycloak:
		view.ServerURL, view.Realm = sso.KeycloakParts(cfg.Issuer)
	case sso.ProviderEntra:
		view.Tenant = sso.EntraTenant(cfg.Issuer)
	}
	if view.Managed == nil {
		view.Managed = []string{}
	}

	current := view.Addresses
	if cfg.LegacyPaths {
		current = view.LegacyAddresses
	}
	view.RedirectURL, view.PostLogoutURL = current.Redirect, current.PostLogout
	view.BackchannelLogoutURL, view.LocalLoginURL = current.BackchannelLogout, view.Addresses.LocalLogin

	if available, err := s.deps.Users.LocalAdministratorAvailable(r.Context()); err == nil {
		view.LocalAdministrator = available
	}
	if count, err := s.deps.Users.LinkedGroupCount(r.Context()); err == nil {
		view.LinkedGroups = count
	}
	return view
}

func (s *Server) handleGetSSOConfig(w http.ResponseWriter, r *http.Request) {
	if s.ssoUnavailable(w, r) {
		return
	}
	cfg, err := s.deps.SSO.Config(r.Context())
	if err != nil {
		s.internal(w, r, "loading single sign-on configuration", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"config": s.ssoConfigView(r, cfg)})
}

// ssoActivationError answers a refusal to switch the sign-in on.
func (s *Server) ssoActivationError(w http.ResponseWriter, r *http.Request, cfg sso.Config, err error) bool {
	var activation *sso.ActivationError
	if !errors.As(err, &activation) {
		return false
	}
	writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
		"error": map[string]any{
			"code": "sso_not_activated", "message": activation.Message,
			"request_id": RequestIDFrom(r.Context()),
		},
		"needs_login_test": activation.NeedsLoginTest,
		"check":            activation.Result,
		"config":           s.ssoConfigView(r, cfg),
	})
	return true
}

// handleUpdateSSOConfig stores the settings. Storing does not try the
// connection and does not switch anything on - with two exceptions that both
// follow from what the request is:
//
//   - A client of an earlier version asks for the state in the same request
//     (field "mode"). The state is then changed under the usual rule.
//   - If the connection data of a sign-in that is switched on were changed,
//     the connection is checked afterwards and the outcome reported, so the
//     administrator can decide whether it stays on.
func (s *Server) handleUpdateSSOConfig(w http.ResponseWriter, r *http.Request) {
	if s.ssoUnavailable(w, r) {
		return
	}
	var req sso.SaveInput
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	if actor := UserFrom(r.Context()); actor != nil {
		req.UpdatedBy = actor.Username
	}

	before, _ := s.deps.SSO.Config(r.Context())
	cfg, err := s.deps.SSO.Save(r.Context(), req)

	// The secret itself never reaches the audit trail, only that it changed.
	record := func(after sso.Config) {
		s.audit(r, audit.Event{
			Action: "sso.config_changed", ObjectType: "instance", ObjectID: "default",
			ObjectLabel: i18n.TC(r.Context(), "sso.audit_object"),
			Before:      ssoAuditView(before),
			After:       ssoAuditView(after),
			Message:     secretChangeNote(req.ClientSecret != nil),
		})
	}
	if err != nil {
		var validation *sso.ValidationError
		if errors.As(err, &validation) {
			writeError(w, r, http.StatusUnprocessableEntity, "sso_config_invalid", validation.Message)
			return
		}
		if stored, loadErr := s.deps.SSO.Config(r.Context()); loadErr == nil {
			// Saved, but not switched on.
			record(stored)
			if s.ssoActivationError(w, r, stored, err) {
				return
			}
		}
		s.internal(w, r, "saving single sign-on configuration", err)
		return
	}
	record(cfg)

	response := map[string]any{}
	if cfg.Enabled() && before.Enabled() && !cfg.CheckCurrent {
		checked, result, checkErr := s.deps.SSO.Check(r.Context())
		if checkErr == nil {
			cfg = checked
			response["check"] = result
			response["check_failed"] = !result.OK
		}
	}
	response["config"] = s.ssoConfigView(r, cfg)
	writeJSON(w, http.StatusOK, response)
}

func secretChangeNote(changed bool) string {
	if changed {
		return "client secret replaced"
	}
	return ""
}

func ssoAuditView(cfg sso.Config) map[string]any {
	return map[string]any{
		"mode": cfg.Mode, "provider": cfg.Provider, "behavior": cfg.Behavior,
		"issuer": cfg.Issuer, "client_id": cfg.ClientID,
		"scopes": cfg.Scopes, "groups_claim": cfg.GroupsClaim, "groups_base": cfg.GroupsBase,
		"roles_claim": cfg.RolesClaim, "client_roles_claim": cfg.ClientRolesClaim,
		"username_claim": cfg.UsernameClaim, "name_claim": cfg.NameClaim, "email_claim": cfg.EmailClaim,
		"membership_sources": cfg.MembershipSources, "directory_enabled": cfg.DirectoryEnabled,
		"directory_sync_minutes": cfg.DirectorySyncMinutes,
		"access_policy":          cfg.AccessPolicy, "link_policy": cfg.LinkPolicy,
		"auto_create": cfg.AutoCreate, "orphan_auto_delete": cfg.OrphanAutoDelete, "orphan_days": cfg.OrphanDays,
		"local_login_linked": cfg.LocalLoginLinked, "keep_manual_rights": cfg.KeepManualRights,
		"legacy_paths": cfg.LegacyPaths, "recheck_minutes": cfg.RecheckMinutes,
		"max_session_hours": cfg.MaxSessionHours, "clock_skew_seconds": cfg.ClockSkewSeconds,
		"provider_logout": cfg.ProviderLogout, "client_secret_set": cfg.ClientSecretSet,
		"secret_expires_on": cfg.SecretExpiresOn,
	}
}

// handleCheckSSO tries the stored connection ("check connection").
func (s *Server) handleCheckSSO(w http.ResponseWriter, r *http.Request) {
	if s.ssoUnavailable(w, r) {
		return
	}
	cfg, result, err := s.deps.SSO.Check(r.Context())
	if err != nil {
		s.internal(w, r, "checking the identity provider", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"check": result, "config": s.ssoConfigView(r, cfg)})
}

type ssoActiveRequest struct {
	Active bool `json:"active"`
}

// handleSetSSOActive switches the sign-in on or off. Switching on checks the
// connection first.
func (s *Server) handleSetSSOActive(w http.ResponseWriter, r *http.Request) {
	if s.ssoUnavailable(w, r) {
		return
	}
	var req ssoActiveRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	actor := ""
	if user := UserFrom(r.Context()); user != nil {
		actor = user.Username
	}

	before, _ := s.deps.SSO.Config(r.Context())
	cfg, err := s.deps.SSO.SetActive(r.Context(), req.Active, actor)
	if err != nil {
		if s.ssoActivationError(w, r, cfg, err) {
			return
		}
		s.internal(w, r, "switching single sign-on", err)
		return
	}
	if before.Enabled() != cfg.Enabled() {
		message := "sign-in through the identity provider switched off"
		if cfg.Enabled() {
			message = "sign-in through the identity provider switched on after a successful check"
		}
		s.audit(r, audit.Event{
			Action: "sso.active_changed", ObjectType: "instance", ObjectID: "default",
			ObjectLabel: i18n.TC(r.Context(), "sso.audit_object"),
			Before:      map[string]any{"mode": before.Mode}, After: map[string]any{"mode": cfg.Mode},
			Message: message,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"config": s.ssoConfigView(r, cfg)})
}

// handleSSOLoginTest returns the outcome of the trial sign-in started from
// this session, or nothing while the window is still open.
func (s *Server) handleSSOLoginTest(w http.ResponseWriter, r *http.Request) {
	if s.ssoUnavailable(w, r) {
		return
	}
	session := SessionFrom(r.Context())
	if session == nil {
		writeJSON(w, http.StatusOK, map[string]any{"result": nil})
		return
	}
	result, err := s.deps.SSO.LoginTest(r.Context(), session.ID)
	if err != nil {
		s.internal(w, r, "reading the trial sign-in", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": result})
}

type ssoTestRequest struct {
	Issuer string `json:"issuer"`
}

// handleTestSSO loads the discovery document of an address without saving
// anything. Kept for clients written for an earlier version.
func (s *Server) handleTestSSO(w http.ResponseWriter, r *http.Request) {
	if s.ssoUnavailable(w, r) {
		return
	}
	var req ssoTestRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	result, err := s.deps.SSO.Test(r.Context(), req.Issuer)
	if err != nil {
		var validation *sso.ValidationError
		if errors.As(err, &validation) {
			writeError(w, r, http.StatusUnprocessableEntity, "sso_test_failed", validation.Message)
			return
		}
		s.internal(w, r, "testing the identity provider", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": result})
}

// handleSSODirectory lists the groups and roles an assignment can name.
// ?refresh=1 asks the provider again instead of using the last reading.
func (s *Server) handleSSODirectory(w http.ResponseWriter, r *http.Request) {
	if s.ssoUnavailable(w, r) {
		return
	}
	directory, err := s.deps.SSO.Directory(r.Context(), r.URL.Query().Get("refresh") == "1")
	if err != nil {
		s.internal(w, r, "listing provider groups and roles", err)
		return
	}
	writeJSON(w, http.StatusOK, directory)
}

// handleSSOSync reads the directory now and looks at every account of the
// provider (the comparison with the directory).
func (s *Server) handleSSOSync(w http.ResponseWriter, r *http.Request) {
	if s.ssoUnavailable(w, r) {
		return
	}
	result := s.deps.SSO.Sync(r.Context(), true)
	writeJSON(w, http.StatusOK, map[string]any{"result": result})
}

// prepareExternalLinks completes assignments with what only the configuration
// knows: whose roles a client role belongs to, and whether the provider's
// groups have paths at all.
func (s *Server) prepareExternalLinks(r *http.Request, links []users.ExternalLink) []users.ExternalLink {
	if s.deps.SSO == nil {
		return links
	}
	cfg, err := s.deps.SSO.Config(r.Context())
	if err != nil {
		return links
	}
	prepared := make([]users.ExternalLink, len(links))
	for i, link := range links {
		if link.Kind == users.LinkClientRole {
			link.ClientID = cfg.ClientID
		}
		link.Flat = cfg.Provider == sso.ProviderEntra && link.Kind == users.LinkGroup
		prepared[i] = link
	}
	return prepared
}

// --- Assignments ------------------------------------------------------------

// ssoAssignment is one entry of the provider with the groups that follow it.
type ssoAssignment struct {
	Kind            string `json:"kind"`
	Value           string `json:"value"`
	IncludeChildren bool   `json:"include_children"`
	ExternalID      string `json:"external_id"`
	Missing         bool   `json:"missing"`
	Source          string `json:"source"`
	ClientID        string `json:"client_id"`
	// Status is linked | name | orphaned.
	Status   string   `json:"status"`
	GroupIDs []string `json:"group_ids"`
	Groups   []string `json:"groups"`
}

func assignmentKey(link users.ExternalLink) string {
	if link.Kind == users.LinkGroup {
		if link.ExternalID != "" {
			return link.Kind + "\x00id\x00" + strings.ToLower(link.ExternalID)
		}
		return link.Kind + "\x00" + strings.ToLower(link.Value)
	}
	return link.Kind + "\x00" + link.Value
}

func assignmentStatus(link users.ExternalLink) string {
	switch {
	case link.Missing:
		return "orphaned"
	case link.ExternalID != "":
		return "linked"
	}
	return "name"
}

// handleSSOAssignments lists what is assigned: every entry of the provider
// once, with the groups it leads to.
func (s *Server) handleSSOAssignments(w http.ResponseWriter, r *http.Request) {
	links, err := s.deps.Users.ExternalLinks(r.Context())
	if err != nil {
		s.internal(w, r, "listing assignments", err)
		return
	}
	groups, err := s.deps.Users.ListGroups(r.Context())
	if err != nil {
		s.internal(w, r, "listing groups", err)
		return
	}
	names := map[string]string{}
	for _, group := range groups {
		names[group.ID] = group.Name
	}

	byKey := map[string]*ssoAssignment{}
	order := []string{}
	for _, link := range links {
		key := assignmentKey(link)
		entry, ok := byKey[key]
		if !ok {
			entry = &ssoAssignment{
				Kind: link.Kind, Value: link.Value, IncludeChildren: link.IncludeChildren,
				ExternalID: link.ExternalID, Missing: link.Missing, Source: link.Source,
				ClientID: link.ClientID, Status: assignmentStatus(link),
				GroupIDs: []string{}, Groups: []string{},
			}
			byKey[key] = entry
			order = append(order, key)
		}
		entry.GroupIDs = append(entry.GroupIDs, link.GroupID)
		entry.Groups = append(entry.Groups, names[link.GroupID])
	}

	result := make([]ssoAssignment, 0, len(order))
	for _, key := range order {
		sort.Strings(byKey[key].Groups)
		result = append(result, *byKey[key])
	}
	sort.SliceStable(result, func(i, j int) bool {
		if result[i].Kind != result[j].Kind {
			return result[i].Kind < result[j].Kind
		}
		return strings.ToLower(result[i].Value) < strings.ToLower(result[j].Value)
	})
	writeJSON(w, http.StatusOK, map[string]any{"assignments": result})
}

type ssoAssignmentRequest struct {
	users.ExternalLink
	// Original identifies the entry that is being changed, when its own
	// value changes (a path typed anew).
	Original *users.ExternalLink `json:"original"`
	GroupIDs []string            `json:"group_ids"`
}

// handleSetSSOAssignment says which groups follow one entry of the provider.
// An empty list removes the assignment.
func (s *Server) handleSetSSOAssignment(w http.ResponseWriter, r *http.Request) {
	var req ssoAssignmentRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	prepared := s.prepareExternalLinks(r, []users.ExternalLink{req.ExternalLink})[0]
	wanted, err := users.NormalizeExternalLink(r.Context(), prepared)
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "group_external_invalid", externalLinkMessage(r.Context(), err))
		return
	}
	wanted.Flat = prepared.Flat
	previousKey := assignmentKey(wanted)
	if req.Original != nil {
		if original, err := users.NormalizeExternalLink(r.Context(), s.prepareExternalLinks(r, []users.ExternalLink{*req.Original})[0]); err == nil {
			previousKey = assignmentKey(original)
		}
	}

	groups, err := s.deps.Users.ListGroups(r.Context())
	if err != nil {
		s.internal(w, r, "listing groups", err)
		return
	}
	chosen := map[string]bool{}
	for _, id := range req.GroupIDs {
		chosen[id] = true
	}
	known := 0
	for _, group := range groups {
		if chosen[group.ID] {
			known++
		}
	}
	if known != len(chosen) {
		writeError(w, r, http.StatusUnprocessableEntity, "group_not_found", i18n.TC(r.Context(), "groups.error.some_not_found"))
		return
	}

	changed := 0
	for _, group := range groups {
		next := []users.ExternalLink{}
		had := false
		for _, link := range group.ExternalLinks {
			if key := assignmentKey(link); key == previousKey || key == assignmentKey(wanted) {
				had = true
				continue
			}
			link.Flat = prepared.Flat && link.Kind == users.LinkGroup
			next = append(next, link)
		}
		if chosen[group.ID] {
			next = append(next, wanted)
		} else if !had {
			continue
		}

		before := group.ExternalLinks
		after, err := s.deps.Users.SetGroupExternalLinks(r.Context(), group.ID, next)
		if err != nil {
			switch {
			case errors.Is(err, users.ErrExternalLinkInvalid):
				writeError(w, r, http.StatusUnprocessableEntity, "group_external_invalid", externalLinkMessage(r.Context(), err))
			case errors.Is(err, users.ErrLastAdmin):
				s.userError(w, r, err)
			default:
				writeError(w, r, http.StatusUnprocessableEntity, "group_failed", err.Error())
			}
			return
		}
		changed++
		s.audit(r, audit.Event{
			Action: "group.external_changed", ObjectType: "group", ObjectID: group.ID, ObjectLabel: group.Name,
			Before: map[string]any{"external_links": externalLinksAudit(before)},
			After:  map[string]any{"external_links": externalLinksAudit(after)},
		})
	}

	if changed > 0 {
		if s.deps.SSO != nil {
			s.deps.SSO.RecheckAll(r.Context())
		}
		s.triggerFederationIdentitySync()
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "updated", "groups_changed": changed})
}

// --- Accounts without access -------------------------------------------------

// handleSSOOrphans lists the accounts of the provider that have no access.
// ?refresh=1 asks the provider first.
func (s *Server) handleSSOOrphans(w http.ResponseWriter, r *http.Request) {
	if s.ssoUnavailable(w, r) {
		return
	}
	accounts, err := s.deps.SSO.LostAccounts(r.Context(), r.URL.Query().Get("refresh") == "1")
	if err != nil {
		s.internal(w, r, "listing accounts without access", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"accounts": accounts})
}

type ssoOrphanDeleteRequest struct {
	IDs []string `json:"ids"`
}

func (s *Server) handleDeleteSSOOrphans(w http.ResponseWriter, r *http.Request) {
	if s.ssoUnavailable(w, r) {
		return
	}
	var req ssoOrphanDeleteRequest
	if err := decodeJSON(w, r, &req); err != nil || len(req.IDs) == 0 || len(req.IDs) > 5000 {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	removed, err := s.deps.SSO.DeleteLostAccounts(r.Context(), req.IDs)
	for _, account := range removed {
		s.audit(r, audit.Event{
			Action: "user.deleted", ObjectType: "user", ObjectID: account.ID, ObjectLabel: account.Username,
			Message: "account without access removed (" + account.AccessLostReason + ")",
		})
	}
	if len(removed) > 0 {
		s.triggerFederationIdentitySync()
	}
	if err != nil {
		s.userError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"removed": len(removed)})
}

// --- Accounts ahead of the first sign-in -------------------------------------

type ssoProvisionRequest struct {
	// Links limits the search to these assignments; empty means all.
	Links    []string `json:"links"`
	Subjects []string `json:"subjects"`
}

func (s *Server) ssoProvisionError(w http.ResponseWriter, r *http.Request, err error) {
	var validation *sso.ValidationError
	if errors.As(err, &validation) {
		writeError(w, r, http.StatusUnprocessableEntity, "sso_provision_failed", validation.Message)
		return
	}
	s.internal(w, r, "reading the members of the assignments", err)
}

func (s *Server) handleSSOProvisionPreview(w http.ResponseWriter, r *http.Request) {
	if s.ssoUnavailable(w, r) {
		return
	}
	var req ssoProvisionRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	candidates, err := s.deps.SSO.ProvisionPreview(r.Context(), req.Links)
	if err != nil {
		s.ssoProvisionError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"people": candidates})
}

func (s *Server) handleSSOProvision(w http.ResponseWriter, r *http.Request) {
	if s.ssoUnavailable(w, r) {
		return
	}
	var req ssoProvisionRequest
	if err := decodeJSON(w, r, &req); err != nil || len(req.Subjects) == 0 {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	result, err := s.deps.SSO.Provision(r.Context(), req.Links, req.Subjects)
	if err != nil {
		s.ssoProvisionError(w, r, err)
		return
	}
	for _, name := range result.Created {
		s.audit(r, audit.Event{
			Action: "user.created_sso", ObjectType: "user", ObjectLabel: name,
			Message: "account created ahead of the first sign-in",
		})
	}
	for _, name := range result.Linked {
		s.audit(r, audit.Event{
			Action: "user.linked_sso", ObjectType: "user", ObjectLabel: name,
			Message: "existing local account linked ahead of the first sign-in",
		})
	}
	if len(result.Created)+len(result.Linked) > 0 {
		s.triggerFederationIdentitySync()
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": result})
}

// manualRightsLocked reports whether rights of an account come from
// assignments only: an account of the provider, on an instance where rights
// given by hand are not kept.
func (s *Server) manualRightsLocked(r *http.Request, userID string) bool {
	if s.deps.SSO == nil {
		return false
	}
	cfg, err := s.deps.SSO.Config(r.Context())
	if err != nil || !cfg.Enabled() || cfg.KeepManualRights {
		return false
	}
	user, err := s.deps.Users.ByID(r.Context(), userID)
	return err == nil && user.External()
}

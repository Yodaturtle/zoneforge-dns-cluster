package app

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"zoneforge/internal/acme"
	"zoneforge/internal/audit"
	"zoneforge/internal/authlog"
	"zoneforge/internal/dns/normalize"
	"zoneforge/internal/dns/powerdns"
	"zoneforge/internal/i18n"
	"zoneforge/internal/records"
	"zoneforge/internal/zones"
)

// ACMEEndpointPath is the base address certificate clients enter as the
// httpreq endpoint. The clients append /present and /cleanup.
const ACMEEndpointPath = "/api/v1/acme/httpreq"

const (
	acmeChallengeTTL     = 60
	acmePropagationLimit = 15 * time.Second
	acmeBodyLimit        = 4 * 1024
	// acmeMaxValues caps the values one challenge name can collect. Parallel
	// clients need a handful; the cap stops a client that never cleans up.
	acmeMaxValues = 20
)

// acmeWrites serialises challenge writes. A wildcard and its base name share
// one TXT record set, and both values are usually set within milliseconds;
// two parallel read-modify-write cycles would lose one of them.
var acmeWrites sync.Mutex

// acmePropagationPoll is the interval for the secondary check. Tests shorten it.
var acmePropagationPoll = 500 * time.Millisecond

type acmeAccessRequest struct {
	Name    string   `json:"name"`
	ZoneIDs []string `json:"zone_ids"`
}

type acmeZoneOption struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Managed bool   `json:"managed"`
}

func (s *Server) acmeEndpoint() string {
	return strings.TrimRight(s.cfg.PublicURL, "/") + ACMEEndpointPath
}

func (s *Server) acmeZoneOptions(ctx context.Context) ([]acmeZoneOption, error) {
	list, err := s.deps.Zones.List(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]acmeZoneOption, 0, len(list))
	for _, zone := range list {
		result = append(result, acmeZoneOption{
			ID: zone.ID, Name: zone.Display(), Managed: zone.ManagementMode == zones.ModeManaged,
		})
	}
	return result, nil
}

func (s *Server) handleListACMEAccess(w http.ResponseWriter, r *http.Request) {
	items, err := s.deps.ACME.List(r.Context())
	if err != nil {
		s.internal(w, r, "listing ACME accesses", err)
		return
	}
	options, err := s.acmeZoneOptions(r.Context())
	if err != nil {
		s.internal(w, r, "listing zones for ACME accesses", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"accesses": items,
		"zones":    options,
		"endpoint": s.acmeEndpoint(),
	})
}

// validateACMEZones accepts only zone identifiers of zones this instance
// manages. Observed zones and federated zones cannot be written here.
func (s *Server) validateACMEZones(ctx context.Context, zoneIDs []string) error {
	for _, id := range zoneIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		zone, err := s.deps.Zones.ByID(ctx, id)
		if err != nil {
			return errors.New(i18n.TC(ctx, "acme.error.zone_unknown"))
		}
		if zone.ManagementMode != zones.ModeManaged {
			return errors.New(i18n.TC(ctx, "acme.error.zone_not_managed", i18n.P{"zone": zone.Display()}))
		}
	}
	return nil
}

func (s *Server) handleCreateACMEAccess(w http.ResponseWriter, r *http.Request) {
	var req acmeAccessRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	if err := s.validateACMEZones(r.Context(), req.ZoneIDs); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "acme_access_invalid", err.Error())
		return
	}
	createdBy := ""
	if actor := UserFrom(r.Context()); actor != nil {
		createdBy = actor.Username
	}
	item, secret, err := s.deps.ACME.Create(r.Context(), req.Name, createdBy, req.ZoneIDs)
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "acme_access_invalid", err.Error())
		return
	}
	s.audit(r, audit.Event{
		Action: "acme_access.created", ObjectType: "acme_access", ObjectID: item.ID,
		ObjectLabel: item.Name, After: map[string]any{"username": item.Username, "zone_ids": item.ZoneIDs},
	})
	s.writeACMECredentials(w, item, secret, http.StatusCreated)
}

func (s *Server) handleUpdateACMEAccess(w http.ResponseWriter, r *http.Request) {
	var req acmeAccessRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	before, err := s.deps.ACME.ByID(r.Context(), r.PathValue("id"))
	if err != nil || before.Revoked {
		writeError(w, r, http.StatusNotFound, "acme_access_not_found", i18n.TC(r.Context(), "acme.error.not_found"))
		return
	}
	if err := s.validateACMEZones(r.Context(), req.ZoneIDs); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "acme_access_invalid", err.Error())
		return
	}
	item, err := s.deps.ACME.Update(r.Context(), before.ID, req.Name, req.ZoneIDs)
	if err != nil {
		if errors.Is(err, acme.ErrNotFound) {
			writeError(w, r, http.StatusNotFound, "acme_access_not_found", i18n.TC(r.Context(), "acme.error.not_found"))
			return
		}
		writeError(w, r, http.StatusUnprocessableEntity, "acme_access_invalid", err.Error())
		return
	}
	s.audit(r, audit.Event{
		Action: "acme_access.updated", ObjectType: "acme_access", ObjectID: item.ID, ObjectLabel: item.Name,
		Before: map[string]any{"name": before.Name, "zone_ids": before.ZoneIDs},
		After:  map[string]any{"name": item.Name, "zone_ids": item.ZoneIDs},
	})
	writeJSON(w, http.StatusOK, map[string]any{"access": item})
}

func (s *Server) handleRevokeACMEAccess(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	item, _ := s.deps.ACME.ByID(r.Context(), id)
	if err := s.deps.ACME.Revoke(r.Context(), id); err != nil {
		if errors.Is(err, acme.ErrNotFound) {
			writeError(w, r, http.StatusNotFound, "acme_access_not_found", i18n.TC(r.Context(), "acme.error.not_found"))
			return
		}
		s.internal(w, r, "revoking ACME access", err)
		return
	}
	label := ""
	if item != nil {
		label = item.Name
	}
	s.audit(r, audit.Event{Action: "acme_access.revoked", ObjectType: "acme_access", ObjectID: id, ObjectLabel: label})
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (s *Server) writeACMECredentials(w http.ResponseWriter, item *acme.Access, password string, status int) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]any{
		"access": item, "password": password, "endpoint": s.acmeEndpoint(),
	})
}

// handleShowACMEPassword returns the stored password of an access. Every
// call is audited.
func (s *Server) handleShowACMEPassword(w http.ResponseWriter, r *http.Request) {
	item, err := s.deps.ACME.ByID(r.Context(), r.PathValue("id"))
	if err != nil || item.Revoked {
		writeError(w, r, http.StatusNotFound, "acme_access_not_found", i18n.TC(r.Context(), "acme.error.not_found"))
		return
	}
	password, err := s.deps.ACME.Password(r.Context(), item.ID)
	switch {
	case errors.Is(err, acme.ErrNotStored):
		writeError(w, r, http.StatusConflict, "acme_password_not_stored", i18n.TC(r.Context(), "acme.error.password_not_stored"))
		return
	case errors.Is(err, acme.ErrNotFound):
		writeError(w, r, http.StatusNotFound, "acme_access_not_found", i18n.TC(r.Context(), "acme.error.not_found"))
		return
	case err != nil:
		s.internal(w, r, "reading ACME password", err)
		return
	}
	s.audit(r, audit.Event{Action: "acme_access.password_shown", ObjectType: "acme_access", ObjectID: item.ID, ObjectLabel: item.Name})
	s.writeACMECredentials(w, item, password, http.StatusOK)
}

// handleRenewACMEPassword replaces the password. The old one stops working
// at once.
func (s *Server) handleRenewACMEPassword(w http.ResponseWriter, r *http.Request) {
	item, err := s.deps.ACME.ByID(r.Context(), r.PathValue("id"))
	if err != nil || item.Revoked {
		writeError(w, r, http.StatusNotFound, "acme_access_not_found", i18n.TC(r.Context(), "acme.error.not_found"))
		return
	}
	password, err := s.deps.ACME.RenewPassword(r.Context(), item.ID)
	if err != nil {
		if errors.Is(err, acme.ErrNotFound) {
			writeError(w, r, http.StatusNotFound, "acme_access_not_found", i18n.TC(r.Context(), "acme.error.not_found"))
			return
		}
		s.internal(w, r, "renewing ACME password", err)
		return
	}
	item.PasswordStored = true
	s.audit(r, audit.Event{Action: "acme_access.password_renewed", ObjectType: "acme_access", ObjectID: item.ID, ObjectLabel: item.Name})
	s.writeACMECredentials(w, item, password, http.StatusOK)
}

// authenticateACME checks HTTP basic authentication. Every failure is
// answered identically and written to the sign-in log.
func (s *Server) authenticateACME(w http.ResponseWriter, r *http.Request) (*acme.Access, bool) {
	username, password, ok := r.BasicAuth()
	if !ok || s.deps.ACME == nil {
		s.authLog(r, authlog.ACMEInvalid, "", "missing_credentials")
		acmeUnauthorized(w, r)
		return nil, false
	}
	access, err := s.deps.ACME.Authenticate(r.Context(), username, password)
	if err != nil {
		reason := "unknown_credentials"
		if errors.Is(err, acme.ErrRevoked) {
			reason = "revoked"
		} else if !errors.Is(err, acme.ErrInvalid) {
			s.internal(w, r, "checking ACME credentials", err)
			return nil, false
		}
		s.authLog(r, authlog.ACMEInvalid, username, reason)
		acmeUnauthorized(w, r)
		return nil, false
	}
	return access, true
}

func acmeUnauthorized(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("WWW-Authenticate", `Basic realm="zoneforge-acme", charset="UTF-8"`)
	writeError(w, r, http.StatusUnauthorized, "unauthenticated", i18n.TC(r.Context(), "auth.error.not_signed_in"))
}

// acmeTarget resolves the zone a challenge belongs to and checks that the
// access lists it. The most specific zone on this instance decides, so a
// challenge below a delegated child zone never lands in the parent.
func (s *Server) acmeTarget(ctx context.Context, access *acme.Access, challenge acme.Challenge) (*zones.Zone, int, string) {
	list, err := s.deps.Zones.List(ctx)
	if err != nil {
		return nil, http.StatusServiceUnavailable, "zones_unavailable"
	}
	names := make([]string, 0, len(list))
	byName := make(map[string]*zones.Zone, len(list))
	for _, zone := range list {
		name := normalize.FQDN(zone.Name)
		names = append(names, name)
		byName[name] = zone
	}
	match, found := acme.MatchZone(challenge.FQDN, names)
	if !found {
		return nil, http.StatusForbidden, "acme_zone_not_allowed"
	}
	zone := byName[match]
	if !access.Allows(zone.ID) {
		return nil, http.StatusForbidden, "acme_zone_not_allowed"
	}
	if zone.ManagementMode != zones.ModeManaged {
		return nil, http.StatusForbidden, "acme_zone_not_allowed"
	}
	return zone, 0, ""
}

func (s *Server) readACMEChallenge(w http.ResponseWriter, r *http.Request) (*acme.Access, *zones.Zone, acme.Challenge, bool) {
	// A JSON content type cannot be sent cross-site without a preflight, so a
	// browser that remembers the basic credentials cannot be used to plant a
	// challenge from another page.
	if mediaType := strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]); !strings.EqualFold(mediaType, "application/json") {
		writeError(w, r, http.StatusUnsupportedMediaType, "unsupported_media_type", i18n.TC(r.Context(), "acme.error.bad_request"))
		return nil, nil, acme.Challenge{}, false
	}
	access, ok := s.authenticateACME(w, r)
	if !ok {
		return nil, nil, acme.Challenge{}, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, acmeBodyLimit))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return nil, nil, acme.Challenge{}, false
	}
	challenge, err := acme.ParseRequest(body)
	if err != nil {
		if errors.Is(err, acme.ErrNotAllowed) {
			writeError(w, r, http.StatusForbidden, "acme_name_not_allowed", i18n.TC(r.Context(), "acme.error.name_not_allowed"))
		} else {
			writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "acme.error.bad_request"))
		}
		return nil, nil, acme.Challenge{}, false
	}
	zone, status, code := s.acmeTarget(r.Context(), access, challenge)
	if zone == nil {
		if status == http.StatusServiceUnavailable {
			writeError(w, r, status, code, i18n.TC(r.Context(), "api.error.not_ready"))
		} else {
			writeError(w, r, status, code, i18n.TC(r.Context(), "acme.error.zone_not_allowed"))
		}
		return nil, nil, acme.Challenge{}, false
	}
	return access, zone, challenge, true
}

func (s *Server) auditACME(r *http.Request, access *acme.Access, event audit.Event) {
	if s.deps.DB == nil {
		return
	}
	event.ActorType = audit.ActorToken
	event.ActorUserID = "acme:" + access.ID
	event.ActorName = "acme:" + access.Name
	event.RequestID = RequestIDFrom(r.Context())
	event.ClientIP = clientIP(r, s.cfg.TrustedProxies)
	if err := audit.Record(r.Context(), s.deps.DB, event); err != nil {
		s.log.Error("writing audit event", slog.String("action", event.Action), slog.String("error", err.Error()))
	}
}

// handleACMEPresent adds the challenge value to the TXT record set. Values
// that are already there stay, so a wildcard and its base name can be
// validated together and several certificate clients can work in parallel.
func (s *Server) handleACMEPresent(w http.ResponseWriter, r *http.Request) {
	access, zone, challenge, ok := s.readACMEChallenge(w, r)
	if !ok {
		return
	}
	acmeWrites.Lock()
	present, count, err := s.acmeValueState(r.Context(), zone, challenge)
	if err == nil && !present && count >= acmeMaxValues {
		acmeWrites.Unlock()
		writeError(w, r, http.StatusConflict, "acme_too_many_values", i18n.TC(r.Context(), "acme.error.too_many_values"))
		return
	}
	if err == nil && !present {
		_, err = s.replaceManagedZoneRRset(r.Context(), zone.ID, rrsetRequest{
			Name: challenge.FQDN, Type: "TXT", TTL: acmeChallengeTTL,
			Contents: []string{challenge.Value}, Append: true,
		})
	}
	acmeWrites.Unlock()
	if err != nil {
		s.log.Warn("ACME challenge could not be written",
			slog.String("zone", zone.Display()), slog.String("error", err.Error()))
		writeError(w, r, http.StatusUnprocessableEntity, "record_write_failed", err.Error())
		return
	}
	if !present {
		s.auditACME(r, access, audit.Event{
			Action: "acme.challenge_set", ObjectType: "zone", ObjectID: zone.ID,
			ObjectLabel: normalize.Display(challenge.FQDN),
		})
	}
	s.waitForACMEPropagation(r.Context(), zone, challenge, true)
	writeJSON(w, http.StatusOK, map[string]string{"status": "present"})
}

// handleACMECleanup removes exactly the challenge value. Other values at the
// same name stay; the record set disappears with its last value. A value
// that is already gone is not an error.
func (s *Server) handleACMECleanup(w http.ResponseWriter, r *http.Request) {
	access, zone, challenge, ok := s.readACMEChallenge(w, r)
	if !ok {
		return
	}
	acmeWrites.Lock()
	present, _, err := s.acmeValueState(r.Context(), zone, challenge)
	if err == nil && present {
		value := challenge.Value
		_, err = s.replaceManagedZoneRRset(r.Context(), zone.ID, rrsetRequest{
			Name: challenge.FQDN, Type: "TXT", OriginalContent: &value,
		})
	}
	acmeWrites.Unlock()
	if err != nil {
		s.log.Warn("ACME challenge could not be removed",
			slog.String("zone", zone.Display()), slog.String("error", err.Error()))
		writeError(w, r, http.StatusUnprocessableEntity, "record_write_failed", err.Error())
		return
	}
	if present {
		s.auditACME(r, access, audit.Event{
			Action: "acme.challenge_removed", ObjectType: "zone", ObjectID: zone.ID,
			ObjectLabel: normalize.Display(challenge.FQDN),
		})
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "removed"})
}

// acmeValueState reads the TXT record set at the challenge name from the
// primary: whether the value is there and how many values the set holds.
func (s *Server) acmeValueState(ctx context.Context, zone *zones.Zone, challenge acme.Challenge) (bool, int, error) {
	primary, err := s.deps.Zones.PrimaryPlacement(ctx, zone.ID)
	if err != nil {
		return false, 0, err
	}
	node, err := s.deps.Nodes.ByID(ctx, primary.NodeID)
	if err != nil {
		return false, 0, err
	}
	client, err := s.deps.Nodes.Client(node)
	if err != nil {
		return false, 0, err
	}
	return acmeNodeValueState(ctx, client, zone.Name, challenge)
}

// acmeZoneClient is the part of the PowerDNS client the challenge check uses.
type acmeZoneClient interface {
	Zone(ctx context.Context, zoneName string) (*powerdns.Zone, error)
}

// waitForACMEPropagation gives the secondaries a moment to transfer the
// change, so the certificate authority finds the value on every name server.
// It never fails the request: a secondary that is slow or unreachable only
// shortens the margin the client's own propagation delay provides.
func (s *Server) waitForACMEPropagation(ctx context.Context, zone *zones.Zone, challenge acme.Challenge, want bool) {
	placements, err := s.deps.Zones.Placements(ctx, zone.ID)
	if err != nil {
		return
	}
	deadline := time.Now().Add(acmePropagationLimit)
	for _, placement := range placements {
		if placement.Role != zones.RoleSecondary || !placement.Desired {
			continue
		}
		node, err := s.deps.Nodes.ByID(ctx, placement.NodeID)
		if err != nil || !node.Active {
			continue
		}
		client, err := s.deps.Nodes.Client(node)
		if err != nil {
			continue
		}
		for {
			has, err := acmeNodeHasValue(ctx, client, zone.Name, challenge)
			if err == nil && has == want {
				break
			}
			if time.Now().After(deadline) || ctx.Err() != nil {
				s.log.Info("ACME challenge not yet visible on secondary",
					slog.String("zone", zone.Display()), slog.String("node", node.Name))
				return
			}
			time.Sleep(acmePropagationPoll)
		}
	}
}

func acmeNodeHasValue(ctx context.Context, client acmeZoneClient, zoneName string, challenge acme.Challenge) (bool, error) {
	has, _, err := acmeNodeValueState(ctx, client, zoneName, challenge)
	return has, err
}

func acmeNodeValueState(ctx context.Context, client acmeZoneClient, zoneName string, challenge acme.Challenge) (bool, int, error) {
	current, err := client.Zone(ctx, zoneName)
	if err != nil {
		return false, 0, err
	}
	for _, rrset := range current.RRsets {
		if normalize.FQDN(rrset.Name) != challenge.FQDN || normalize.RecordType(rrset.Type) != "TXT" {
			continue
		}
		has := false
		for _, record := range rrset.Records {
			if records.ContentFromPowerDNS("TXT", record.Content) == challenge.Value {
				has = true
			}
		}
		return has, len(rrset.Records), nil
	}
	return false, 0, nil
}

package app

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"zoneforge/internal/federation"
	"zoneforge/internal/i18n"
	"zoneforge/internal/registration"
)

// handleZoneRegistration returns public registration data for an authorized zone.
// Supported TLDs use RDAP. .de is intentionally not queried by Zoneforge; the
// frontend links authorized users to DENIC's public domain query instead.
func (s *Server) handleZoneRegistration(w http.ResponseWriter, r *http.Request) {
	if s.deps.Registration == nil {
		writeError(w, r, http.StatusServiceUnavailable, "registration_lookup_unavailable",
			i18n.TC(r.Context(), "api.error.registration_lookup_unavailable"))
		return
	}

	zoneID := r.PathValue("id")
	ref, remote, err := federation.DecodeRemoteRef(zoneID)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_remote_reference", err.Error())
		return
	}

	var zoneName string
	if !remote {
		zone, zoneErr := s.deps.Zones.ByID(r.Context(), zoneID)
		if zoneErr != nil {
			s.zoneError(w, r, zoneErr)
			return
		}
		zoneName = zone.Name
	} else {
		if ref.Type != "zone" {
			writeError(w, r, http.StatusBadRequest, "invalid_remote_reference", i18n.TC(r.Context(), "registration.error.not_a_zone"))
			return
		}
		actor, actorErr := s.federationActorForRequest(r)
		if actorErr != nil {
			s.internal(w, r, "building federation actor for registration lookup", actorErr)
			return
		}
		view, viewErr := s.getRemoteZone(r.Context(), UserFrom(r.Context()).ID, actor, ref, false)
		if viewErr != nil {
			if errors.Is(viewErr, federation.ErrAccessDenied) {
				writeError(w, r, http.StatusForbidden, "zone_access_denied",
					i18n.TC(r.Context(), "registration.error.remote_access_denied"))
				return
			}
			writeError(w, r, http.StatusBadGateway, "remote_zone_unavailable", viewErr.Error())
			return
		}
		zoneName, _ = view["name"].(string)
	}

	if strings.TrimSpace(zoneName) == "" {
		writeError(w, r, http.StatusUnprocessableEntity, "registration_domain_missing",
			i18n.TC(r.Context(), "api.error.registration_domain_missing"))
		return
	}

	if registration.IsDEDomain(zoneName) {
		writeError(w, r, http.StatusNotImplemented, "registration_lookup_disabled_de",
			i18n.TC(r.Context(), "api.error.registration_lookup_disabled_de"))
		return
	}

	lookupCtx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	var info registration.Result
	var lookupErr error
	if r.URL.Query().Get("refresh") == "1" {
		info, lookupErr = s.deps.Registration.LookupFresh(lookupCtx, zoneName)
	} else {
		info, lookupErr = s.deps.Registration.Lookup(lookupCtx, zoneName)
	}
	err = lookupErr
	if err != nil {
		switch {
		case errors.Is(err, registration.ErrNoService):
			writeError(w, r, http.StatusNotImplemented, "rdap_service_missing",
				i18n.TC(r.Context(), "api.error.rdap_service_missing"))
		case errors.Is(err, registration.ErrNotFound):
			writeError(w, r, http.StatusNotFound, "registration_not_found",
				i18n.TC(r.Context(), "api.error.registration_not_found"))
		default:
			// The cause (network, proxy, registry) belongs in the log; the
			// interface shows one plain sentence.
			s.log.Warn("registration lookup failed", slog.String("zone", zoneName), slog.String("error", err.Error()))
			writeError(w, r, http.StatusBadGateway, "registration_lookup_failed",
				i18n.TC(r.Context(), "registration.error.load_failed_long"))
		}
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"registration": info})
}

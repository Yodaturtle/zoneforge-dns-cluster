package app

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"zoneforge/internal/audit"
	"zoneforge/internal/dns/normalize"
	"zoneforge/internal/dns/powerdns"
	"zoneforge/internal/i18n"
	"zoneforge/internal/records"
)

// --- Import and export ----------------------------------------------------

// handleExportZone renders the zone as a zone file, straight from the primary.
func (s *Server) handleExportZone(w http.ResponseWriter, r *http.Request) {
	zone, primary, ok := s.clientForZonePrimary(w, r)
	if !ok {
		return
	}

	remote, err := primary.client.Zone(r.Context(), zone.Name)
	if err != nil {
		s.nodeError(w, r, primary.nodeName, err)
		return
	}

	sets := make([]records.RRset, 0, len(remote.RRsets))
	ttl := 3600
	for _, rrset := range remote.RRsets {
		contents := make([]string, 0, len(rrset.Records))
		for _, record := range rrset.Records {
			if record.Disabled {
				continue
			}
			contents = append(contents, records.ContentFromPowerDNS(rrset.Type, record.Content))
		}
		if len(contents) == 0 {
			continue
		}
		sets = append(sets, records.RRset{
			Name: rrset.Name, Type: rrset.Type, TTL: rrset.TTL, Contents: contents,
		})
		if rrset.Type == "SOA" && rrset.TTL > 0 {
			ttl = rrset.TTL
		}
	}

	rendered := records.WriteZoneFile(zone.Name, ttl, sets)

	// Served as a download rather than JSON: this is a file an operator keeps.
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition",
		`attachment; filename="`+normalize.Display(zone.Name)+`.zone"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(rendered))
}

const (
	maxImportFileBytes    = 8 * 1024 * 1024
	maxImportRequestBytes = 24 * 1024 * 1024
)

type importRequest struct {
	Content string `json:"content"`
	// DryRun is the default. Importing a zone file overwrites record sets, and
	// seeing the list first is worth one extra click.
	Apply bool `json:"apply"`
	// ReplaceAll deletes record sets that the file does not mention. Off by
	// default, because a partial file would then silently delete the rest.
	ReplaceAll bool `json:"replace_all"`
	// PreviewToken binds apply to the exact file, options and primary state that
	// the operator reviewed. A changed zone must be previewed again.
	PreviewToken string `json:"preview_token"`
}

type importDiffItem struct {
	Action   string   `json:"action"`
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	TTL      int      `json:"ttl"`
	Contents []string `json:"contents"`
}

type importCounts struct {
	ParsedRRsets    int `json:"parsed_rrsets"`
	ParsedRecords   int `json:"parsed_records"`
	ImportableRRset int `json:"importable_rrsets"`
	Create          int `json:"create"`
	Update          int `json:"update"`
	Unchanged       int `json:"unchanged"`
	Delete          int `json:"delete"`
	Skipped         int `json:"skipped"`
}

func decodeImportRequest(w http.ResponseWriter, r *http.Request, out *importRequest) error {
	// Zone exports can be substantially larger than ordinary JSON forms. Keep
	// this limit local to the import endpoint instead of weakening every API.
	return json.NewDecoder(http.MaxBytesReader(w, r.Body, maxImportRequestBytes)).Decode(out)
}

func (s *Server) handleImportZone(w http.ResponseWriter, r *http.Request) {
	zone, primary, ok := s.clientForZonePrimary(w, r)
	if !ok {
		return
	}
	requestStarted := time.Now()

	var req importRequest
	if err := decodeImportRequest(w, r, &req); err != nil {
		var maxBytesError *http.MaxBytesError
		if errors.As(err, &maxBytesError) {
			writeError(w, r, http.StatusRequestEntityTooLarge, "import_too_large", i18n.TC(r.Context(), "import.error.too_large"))
			return
		}
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	if strings.TrimSpace(req.Content) == "" {
		writeError(w, r, http.StatusUnprocessableEntity, "empty_import", i18n.TC(r.Context(), "api.error.empty_import"))
		return
	}
	if len([]byte(req.Content)) > maxImportFileBytes {
		writeError(w, r, http.StatusRequestEntityTooLarge, "import_too_large", i18n.TC(r.Context(), "import.error.larger_than_limit"))
		return
	}

	defaultTTL, err := strconv.Atoi(strings.TrimSpace(s.SettingValue(r.Context(), "ui.default_ttl")))
	if err != nil || defaultTTL < 1 {
		defaultTTL = 300
	}

	parseStarted := time.Now()
	parsed := records.ParseZoneFileWithOptions(r.Context(), req.Content, records.ZoneFileOptions{
		DefaultOrigin: zone.Name,
		DefaultTTL:    defaultTTL,
	})
	parseMilliseconds := time.Since(parseStarted).Milliseconds()

	planned := make([]records.RRset, 0, len(parsed.RRsets))
	skipped := make([]string, 0)
	for _, set := range parsed.RRsets {
		if reason := importSkipReason(r.Context(), set, zone.Name); reason != "" {
			skipped = append(skipped, reason)
			continue
		}
		planned = append(planned, set)
	}

	counts := importCounts{
		ParsedRRsets:    len(parsed.RRsets),
		ParsedRecords:   recordValueCount(parsed.RRsets),
		ImportableRRset: len(planned),
		Skipped:         len(skipped),
	}
	warnings := append([]string(nil), parsed.Warnings...)
	if parsed.Origin != "" && normalize.FQDN(parsed.Origin) != normalize.FQDN(zone.Name) {
		warnings = append(warnings, i18n.TC(r.Context(), "import.warning.origin_differs", i18n.P{"origin": normalize.Display(parsed.Origin), "zone": zone.Display()}))
	}
	errorsFound := append([]string(nil), parsed.Errors...)
	for _, set := range planned {
		if err := records.ValidateRRset(r.Context(), set.Type, set.Name, zone.Name, set.Contents); err != nil {
			errorsFound = append(errorsFound, fmt.Sprintf("%s %s: %s", normalize.Display(set.Name), set.Type, err.Error()))
		}
	}

	if req.ReplaceAll && parsed.Omitted {
		errorsFound = append(errorsFound,
			i18n.TC(r.Context(), "import.warning.directives_partial"))
	}
	if req.ReplaceAll && len(planned) == 0 {
		errorsFound = append(errorsFound,
			i18n.TC(r.Context(), "import.warning.nothing_importable_replace"))
	}

	if req.Apply && len(errorsFound) > 0 {
		writeError(w, r, http.StatusUnprocessableEntity, "import_has_errors",
			i18n.TC(r.Context(), "import.error.has_errors"))
		return
	}

	response := map[string]any{
		"zone":                 zone.Display(),
		"origin":               normalize.Display(parsed.Origin),
		"parsed":               len(parsed.RRsets),
		"planned":              planned,
		"skipped":              skipped,
		"warnings":             warnings,
		"errors":               errorsFound,
		"normalizations":       parsed.Normalizations,
		"source_format":        parsed.SourceFormat,
		"source_label":         parsed.SourceLabel,
		"default_ttl":          parsed.TTL,
		"input_bytes":          len([]byte(req.Content)),
		"input_lines":          importLineCount(req.Content),
		"parse_ms":             parseMilliseconds,
		"primary_compare_ms":   int64(0),
		"total_ms":             int64(0),
		"replace_all_safe":     !parsed.Omitted && len(planned) > 0,
		"comparison_available": false,
		"can_apply":            false,
		"blocking_reasons":     importBlockingReasons(r.Context(), false, errorsFound, len(planned)),
		"preview_token":        "",
		"diff":                 []importDiffItem{},
		"counts":               counts,
		"applied":              false,
	}

	compareStarted := time.Now()
	current, currentErr := primary.client.Zone(r.Context(), zone.Name)
	response["primary_compare_ms"] = time.Since(compareStarted).Milliseconds()
	if currentErr != nil {
		if req.Apply {
			s.nodeError(w, r, primary.nodeName, currentErr)
			return
		}
		warnings = append(warnings,
			i18n.TC(r.Context(), "import.warning.primary_unavailable"))
		response["warnings"] = warnings
		response["blocking_reasons"] = importBlockingReasons(r.Context(), false, errorsFound, len(planned))
		response["diff"] = writeOnlyDiff(planned)
		response["note"] = i18n.TC(r.Context(), "import.preview.parser_only_note")
		response["total_ms"] = time.Since(requestStarted).Milliseconds()
		writeJSON(w, http.StatusOK, response)
		return
	}

	errorsFound = append(errorsFound, importCNAMEConflictErrors(r.Context(), current, zone.Name, planned, req.ReplaceAll)...)
	response["errors"] = errorsFound
	if req.Apply && len(errorsFound) > 0 {
		writeError(w, r, http.StatusUnprocessableEntity, "import_has_errors",
			i18n.TC(r.Context(), "import.error.dns_conflicts"))
		return
	}

	diff, counts := buildImportDiff(current, zone.Name, planned, req.ReplaceAll, counts)
	previewToken := importPreviewToken(req.Content, req.ReplaceAll, current)
	canApply := len(errorsFound) == 0 && len(planned) > 0
	response["comparison_available"] = true
	response["can_apply"] = canApply
	response["blocking_reasons"] = importBlockingReasons(r.Context(), true, errorsFound, len(planned))
	response["preview_token"] = previewToken
	response["diff"] = diff
	response["counts"] = counts

	if !req.Apply {
		response["note"] = i18n.TC(r.Context(), "import.preview.created")
		response["total_ms"] = time.Since(requestStarted).Milliseconds()
		writeJSON(w, http.StatusOK, response)
		return
	}

	if !canApply {
		writeError(w, r, http.StatusUnprocessableEntity, "import_nothing_to_apply",
			i18n.TC(r.Context(), "api.error.import_nothing_to_apply"))
		return
	}
	if strings.TrimSpace(req.PreviewToken) == "" {
		writeError(w, r, http.StatusConflict, "import_preview_required",
			i18n.TC(r.Context(), "api.error.import_preview_required"))
		return
	}
	if req.PreviewToken != previewToken {
		writeError(w, r, http.StatusConflict, "import_preview_stale",
			i18n.TC(r.Context(), "api.error.import_preview_stale"))
		return
	}

	changes := importChanges(diff)
	if len(changes) > 0 {
		if err := primary.client.PatchRRsets(r.Context(), zone.Name, changes); err != nil {
			s.nodeError(w, r, primary.nodeName, err)
			return
		}

		// Match the normal record-edit path: push a NOTIFY immediately instead
		// of waiting for PowerDNS' communicator cycle.
		if err := primary.client.Notify(r.Context(), zone.Name); err != nil {
			s.log.Debug("notify after zone import failed",
				slog.String("zone", zone.Name), slog.String("error", err.Error()))
			warnings = append(warnings,
				i18n.TC(r.Context(), "import.warning.notify_failed"))
			response["warnings"] = warnings
		}
	}

	s.audit(r, audit.Event{
		Action: "zone.imported", ObjectType: "zone", ObjectID: zone.ID,
		ObjectLabel: zone.Display(),
		After: map[string]any{
			"rrsets_changed": len(changes), "replace_all": req.ReplaceAll,
			"source_format": parsed.SourceFormat, "counts": counts,
		},
		Message: "zone file imported on the primary after preview validation",
	})

	response["applied"] = true
	if len(changes) == 0 {
		response["note"] = i18n.TC(r.Context(), "import.result.already_applied")
	} else {
		response["note"] = i18n.TC(r.Context(), "import.result.applied")
	}
	response["total_ms"] = time.Since(requestStarted).Milliseconds()
	writeJSON(w, http.StatusOK, response)
}

func importLineCount(content string) int {
	if content == "" {
		return 0
	}
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	return strings.Count(normalized, "\n") + 1
}

func importBlockingReasons(ctx context.Context, comparisonAvailable bool, errorsFound []string, planned int) []string {
	reasons := make([]string, 0, 3)
	if len(errorsFound) > 0 {
		reasons = append(reasons, i18n.TC(ctx, "import.error.preview_errors", i18n.P{"count": len(errorsFound)}))
	}
	if planned == 0 {
		reasons = append(reasons, i18n.TC(ctx, "import.warning.nothing_importable"))
	}
	if !comparisonAvailable {
		reasons = append(reasons, i18n.TC(ctx, "import.warning.primary_not_compared"))
	}
	return reasons
}

func importSkipReason(ctx context.Context, set records.RRset, zoneName string) string {
	setType := normalize.RecordType(set.Type)
	setName := normalize.FQDN(set.Name)
	zoneName = normalize.FQDN(zoneName)

	switch {
	case setType == "SOA":
		return i18n.TC(ctx, "import.skip.soa")
	case setType == "NS" && setName == zoneName:
		return i18n.TC(ctx, "import.skip.apex_ns")
	case setType == "DS" && setName == zoneName:
		return i18n.TC(ctx, "import.skip.apex_ds")
	case isDNSSECManagedImportType(setType):
		return i18n.TC(ctx, "import.skip.signer_managed", i18n.P{"type": setType})
	case !normalize.InZone(setName, zoneName):
		return i18n.TC(ctx, "import.skip.outside_zone", i18n.P{"name": setName})
	default:
		return ""
	}
}

func isDNSSECManagedImportType(recordType string) bool {
	switch normalize.RecordType(recordType) {
	case "RRSIG", "NSEC", "NSEC3", "NSEC3PARAM", "DNSKEY", "CDS", "CDNSKEY":
		return true
	default:
		return false
	}
}

func protectedFromImportDelete(name, recordType, zoneName string) bool {
	recordType = normalize.RecordType(recordType)
	if recordType == "SOA" || isDNSSECManagedImportType(recordType) {
		return true
	}
	atApex := normalize.FQDN(name) == normalize.FQDN(zoneName)
	return atApex && (recordType == "NS" || recordType == "DS")
}

func recordValueCount(sets []records.RRset) int {
	total := 0
	for _, set := range sets {
		total += len(set.Contents)
	}
	return total
}

func writeOnlyDiff(planned []records.RRset) []importDiffItem {
	diff := make([]importDiffItem, 0, len(planned))
	for _, set := range planned {
		diff = append(diff, importDiffItem{
			Action: "write", Name: set.Name, Type: set.Type, TTL: set.TTL,
			Contents: append([]string(nil), set.Contents...),
		})
	}
	return diff
}

func buildImportDiff(current *powerdns.Zone, zoneName string, planned []records.RRset, replaceAll bool, counts importCounts) ([]importDiffItem, importCounts) {
	existing := map[string]records.RRset{}
	for _, rrset := range current.RRsets {
		if protectedFromImportDelete(rrset.Name, rrset.Type, zoneName) {
			continue
		}
		contents := make([]string, 0, len(rrset.Records))
		for _, record := range rrset.Records {
			if record.Disabled {
				continue
			}
			contents = append(contents, records.ContentFromPowerDNS(rrset.Type, record.Content))
		}
		existing[importRRsetKey(rrset.Name, rrset.Type)] = records.RRset{
			Name: normalize.FQDN(rrset.Name), Type: normalize.RecordType(rrset.Type),
			TTL: rrset.TTL, Contents: contents,
		}
	}

	plannedKeys := map[string]bool{}
	diff := make([]importDiffItem, 0, len(planned)+len(existing))
	for _, set := range planned {
		key := importRRsetKey(set.Name, set.Type)
		plannedKeys[key] = true
		action := "create"
		if old, ok := existing[key]; ok {
			if importRRsetsEqual(old, set) {
				action = "unchanged"
				counts.Unchanged++
			} else {
				action = "update"
				counts.Update++
			}
		} else {
			counts.Create++
		}
		diff = append(diff, importDiffItem{
			Action: action, Name: set.Name, Type: set.Type, TTL: set.TTL,
			Contents: append([]string(nil), set.Contents...),
		})
	}

	if replaceAll {
		keys := make([]string, 0, len(existing))
		for key := range existing {
			if !plannedKeys[key] {
				keys = append(keys, key)
			}
		}
		sort.Strings(keys)
		for _, key := range keys {
			set := existing[key]
			counts.Delete++
			diff = append(diff, importDiffItem{
				Action: "delete", Name: set.Name, Type: set.Type, TTL: set.TTL,
				Contents: append([]string(nil), set.Contents...),
			})
		}
	}

	return diff, counts
}

func importCNAMEConflictErrors(ctx context.Context, current *powerdns.Zone, zoneName string, planned []records.RRset, replaceAll bool) []string {
	typesByName := map[string]map[string]bool{}
	addType := func(name, recordType string) {
		name = normalize.FQDN(name)
		recordType = normalize.RecordType(recordType)
		if recordType == "SOA" || isDNSSECManagedImportType(recordType) {
			return
		}
		if typesByName[name] == nil {
			typesByName[name] = map[string]bool{}
		}
		typesByName[name][recordType] = true
	}

	for _, rrset := range current.RRsets {
		if replaceAll && !protectedFromImportDelete(rrset.Name, rrset.Type, zoneName) {
			continue
		}
		addType(rrset.Name, rrset.Type)
	}
	for _, set := range planned {
		addType(set.Name, set.Type)
	}

	var names []string
	for name, types := range typesByName {
		if types["CNAME"] && len(types) > 1 {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	errorsFound := make([]string, 0, len(names))
	for _, name := range names {
		var others []string
		for recordType := range typesByName[name] {
			if recordType != "CNAME" {
				others = append(others, recordType)
			}
		}
		sort.Strings(others)
		errorsFound = append(errorsFound,
			i18n.TC(ctx, "import.error.cname_conflict", i18n.P{"name": normalize.Display(name), "others": strings.Join(others, ", ")}))
	}
	return errorsFound
}

func importRRsetKey(name, recordType string) string {
	return normalize.FQDN(name) + "/" + normalize.RecordType(recordType)
}

func importRRsetsEqual(existing, planned records.RRset) bool {
	if existing.TTL != planned.TTL {
		return false
	}
	return equalStringSets(importCanonicalContents(existing.Type, existing.Contents),
		importCanonicalContents(planned.Type, planned.Contents))
}

func importCanonicalContents(recordType string, contents []string) []string {
	out := make([]string, 0, len(contents))
	for _, raw := range contents {
		content := raw
		if normalize.RecordType(recordType) != "TXT" {
			content = strings.TrimSpace(content)
		}
		out = append(out, content)
	}
	sort.Strings(out)
	return out
}

func equalStringSets(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func importPreviewToken(content string, replaceAll bool, current *powerdns.Zone) string {
	parts := make([]string, 0, len(current.RRsets))
	for _, rrset := range current.RRsets {
		recordsForSet := make([]string, 0, len(rrset.Records))
		for _, record := range rrset.Records {
			recordsForSet = append(recordsForSet,
				fmt.Sprintf("%t:%s", record.Disabled, record.Content))
		}
		sort.Strings(recordsForSet)
		parts = append(parts, fmt.Sprintf("%s|%s|%d|%s",
			normalize.FQDN(rrset.Name), normalize.RecordType(rrset.Type), rrset.TTL,
			strings.Join(recordsForSet, "\x1e")))
	}
	sort.Strings(parts)

	hash := sha256.New()
	_, _ = hash.Write([]byte(content))
	if replaceAll {
		_, _ = hash.Write([]byte("\x00replace-all\x00"))
	} else {
		_, _ = hash.Write([]byte("\x00merge\x00"))
	}
	_, _ = hash.Write([]byte(strings.Join(parts, "\x1f")))
	return fmt.Sprintf("%x", hash.Sum(nil))
}

func importChanges(diff []importDiffItem) []powerdns.RRset {
	changes := make([]powerdns.RRset, 0, len(diff))
	for _, item := range diff {
		switch item.Action {
		case "create", "update":
			contents := append([]string(nil), item.Contents...)
			pdnsRecords := make([]powerdns.Record, 0, len(contents))
			for _, content := range contents {
				content = records.ContentForPowerDNS(item.Type, content)
				pdnsRecords = append(pdnsRecords, powerdns.Record{Content: content})
			}
			changes = append(changes, powerdns.RRset{
				Name: item.Name, Type: item.Type, TTL: normalize.TTL(item.TTL, 300),
				ChangeType: "REPLACE", Records: pdnsRecords,
			})
		case "delete":
			changes = append(changes, powerdns.RRset{
				Name: item.Name, Type: item.Type, ChangeType: "DELETE",
			})
		}
	}
	return changes
}

// --- TSIG -----------------------------------------------------------------

func (s *Server) handleListTSIGKeys(w http.ResponseWriter, r *http.Request) {
	list, err := s.deps.TSIG.List(r.Context())
	if err != nil {
		s.internal(w, r, "listing tsig keys", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": list})
}

type tsigCreateRequest struct {
	Name        string `json:"name"`
	Algorithm   string `json:"algorithm"`
	Description string `json:"description"`
	NodeID      string `json:"node_id"`
}

func (s *Server) handleCreateTSIGKey(w http.ResponseWriter, r *http.Request) {
	var req tsigCreateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	key, err := s.deps.TSIG.Create(r.Context(), req.Name, req.Algorithm, req.Description, req.NodeID)
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "tsig_create_failed", err.Error())
		return
	}

	// The secret itself is never returned: it lives encrypted in the database
	// and on the nodes, and there is no reason for it to pass through a
	// browser.
	s.audit(r, audit.Event{
		Action: "tsig.created", ObjectType: "tsig_key", ObjectID: key.ID,
		ObjectLabel: key.Name,
		After:       map[string]any{"algorithm": key.Algorithm},
	})
	writeJSON(w, http.StatusCreated, map[string]any{"key": key})
}

type tsigInstallRequest struct {
	NodeID string `json:"node_id"`
}

func (s *Server) handleInstallTSIGKey(w http.ResponseWriter, r *http.Request) {
	var req tsigInstallRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	if err := s.deps.TSIG.InstallOn(r.Context(), r.PathValue("id"), req.NodeID); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "tsig_install_failed", err.Error())
		return
	}

	s.audit(r, audit.Event{
		Action: "tsig.installed", ObjectType: "tsig_key", ObjectID: r.PathValue("id"),
		After: map[string]any{"node_id": req.NodeID},
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "installed"})
}

func (s *Server) handleDeleteTSIGKey(w http.ResponseWriter, r *http.Request) {
	problems, err := s.deps.TSIG.Delete(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "tsig_delete_failed", err.Error())
		return
	}

	s.audit(r, audit.Event{
		Action: "tsig.deleted", ObjectType: "tsig_key", ObjectID: r.PathValue("id"),
		Message: "key removed from Zoneforge and from the nodes that carried it",
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "deleted", "problems": problems,
	})
}

type tsigAssignRequest struct {
	KeyID string `json:"key_id"`
}

// handleAssignTSIG binds a key to one zone's transfer relationship.
func (s *Server) handleAssignTSIG(w http.ResponseWriter, r *http.Request) {
	zone, err := s.deps.Zones.ByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.zoneError(w, r, err)
		return
	}

	var req tsigAssignRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	primary, err := s.deps.Zones.PrimaryPlacement(r.Context(), zone.ID)
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "no_primary",
			i18n.TC(r.Context(), "zones.error.no_primary"))
		return
	}

	var secondaries []string
	for _, placement := range zone.Placements {
		if placement.NodeID != primary.NodeID {
			secondaries = append(secondaries, placement.NodeID)
		}
	}

	problems, err := s.deps.TSIG.AssignToZone(r.Context(), req.KeyID, zone.Name,
		primary.NodeID, secondaries)
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "tsig_assign_failed", err.Error())
		return
	}

	s.audit(r, audit.Event{
		Action: "zone.tsig_assigned", ObjectType: "zone", ObjectID: zone.ID,
		ObjectLabel: zone.Display(), After: map[string]any{"key_id": req.KeyID},
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "assigned", "problems": problems,
	})
}

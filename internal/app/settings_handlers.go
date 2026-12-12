package app

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"zoneforge/internal/audit"
	"zoneforge/internal/db"
	"zoneforge/internal/health"
	"zoneforge/internal/hostmap"
	"zoneforge/internal/i18n"
	"zoneforge/internal/logbuffer"
	"zoneforge/internal/mail"
	"zoneforge/internal/maintenance"
	"zoneforge/internal/netguard"
)

// setting describes one instance-wide knob, including what it is for. The
// description lives here rather than only in the interface so the API is
// self-explaining.
type setting struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Description string `json:"description"`
	Kind        string `json:"kind"`
	Value       string `json:"value"`
	Default     string `json:"default"`
	Unit        string `json:"unit,omitempty"`
}

// settingPasskeyPrompt makes the sign-in page ask for a passkey as soon as it
// opens. It is the one setting the public status reports, because the page
// needs it before anyone is signed in.
const settingPasskeyPrompt = "auth.passkey_prompt"

// settingMailLogDays is the retention of the mail log. It is shown and set
// with the other periods, but stored by the mail module.
const settingMailLogDays = "retention.mail_log_days"

// settingPrivateTargets lists the hosts, addresses and networks in private
// networks that webhooks, instance connections and the identity provider may
// reach. One entry per line.
const settingPrivateTargets = "network.private_targets"

// settingLanguage is the language of the installation: the one texts are in
// where neither an account nor the browser chose another.
const settingLanguage = "ui.language"

// settingDefinitions is the full list. Adding a knob means adding a line here.
// Label, Description and Unit hold keys of the language pack.
var settingDefinitions = []setting{
	{
		Key: "instance.name", Label: "settings.instance_name.label", Kind: "text", Default: "Zoneforge",
		Description: "settings.instance_name.description",
	},
	{
		Key: settingLanguage, Label: "settings.language.label", Kind: "language", Default: string(i18n.Source),
		Description: "settings.language.description",
	},
	{
		Key: settingPasskeyPrompt, Label: "settings.passkey_prompt.label", Kind: "bool", Default: "false",
		Description: "settings.passkey_prompt.description",
	},
	{
		Key: "dns.resolver", Label: "settings.external_resolver.label", Kind: "text", Default: "9.9.9.9",
		Description: "settings.external_resolver.description",
	},
	{
		Key: "network.host_overrides", Label: "settings.host_map.label", Kind: "hosts", Default: "[]",
		Description: "settings.host_map.description",
	},
	{
		Key: settingPrivateTargets, Label: "settings.private_targets.label", Kind: "targets", Default: "",
		Description: "settings.private_targets.description",
	},
	{
		Key: "probe.node_interval", Label: "settings.node_check.label", Kind: "number", Default: "60", Unit: "common.unit.seconds",
		Description: "settings.node_check.description",
	},
	{
		Key: "health.node_failure_threshold", Label: "settings.node_alarm_threshold.label", Kind: "number", Default: "3", Unit: "common.unit.checks",
		Description: "settings.node_alarm_threshold.description",
	},
	{
		Key: "probe.zone_interval", Label: "settings.zone_check.label", Kind: "number", Default: "60", Unit: "common.unit.seconds",
		Description: "settings.zone_check.description",
	},
	{
		Key: "retention.audit_days", Label: "settings.audit_retention.label", Kind: "number", Default: "365", Unit: "common.unit.days",
		Description: "settings.audit_retention.description",
	},
	{
		Key: "retention.login_days", Label: "settings.login_retention.label", Kind: "number", Default: "90", Unit: "common.unit.days",
		Description: "settings.login_retention.description",
	},
	{
		Key: "retention.metrics_days", Label: "settings.metrics_retention.label", Kind: "number", Default: "30", Unit: "common.unit.days",
		Description: "settings.metrics_retention.description",
	},
	{
		Key: "retention.operations_days", Label: "settings.operations_retention.label", Kind: "number", Default: "90", Unit: "common.unit.days",
		Description: "settings.operations_retention.description",
	},
	{
		Key: "retention.snapshot_days", Label: "settings.snapshot_retention.label", Kind: "number", Default: "90", Unit: "common.unit.days",
		Description: "settings.snapshot_retention.description",
	},
	{
		Key: "retention.registration_days", Label: "settings.registration_retention.label", Kind: "number", Default: "30", Unit: "common.unit.days",
		Description: "settings.registration_retention.description",
	},
	{
		Key: "retention.idempotency_days", Label: "settings.idempotency_retention.label", Kind: "number", Default: "7", Unit: "common.unit.days",
		Description: "settings.idempotency_retention.description",
	},
	{
		Key: settingMailLogDays, Label: "settings.mail_retention.label", Kind: "number", Default: "90", Unit: "common.unit.days",
		Description: "settings.mail_retention.description",
	},
	{
		Key: "registration.cache_hours", Label: "settings.rdap_cache.label", Kind: "number", Default: "24", Unit: "common.unit.hours",
		Description: "settings.rdap_cache.description",
	},
	{
		Key: "maintenance.timezone", Label: "settings.maintenance_timezone.label", Kind: "timezone", Default: "UTC",
		Description: "settings.maintenance_timezone.description",
	},
	{
		Key: "maintenance.windows", Label: "settings.maintenance_windows.label", Kind: "maintenance_windows", Default: "[]",
		Description: "settings.maintenance_windows.description",
	},
	{
		Key: "maintenance.manual_until", Label: "maintenance.adhoc.name", Kind: "datetime", Default: "",
		Description: "settings.adhoc_maintenance.description",
	},
	{
		Key: "ui.default_ttl", Label: "settings.default_ttl.label", Kind: "number", Default: "300", Unit: "common.unit.seconds",
		Description: "settings.default_ttl.description",
	},
	{
		Key: "soa.ttl", Label: "settings.soa_ttl.label", Kind: "number", Default: "3600", Unit: "common.unit.seconds",
		Description: "settings.soa_ttl.description",
	},
	{
		Key: "soa.refresh", Label: "settings.soa_refresh.label", Kind: "number", Default: "3600", Unit: "common.unit.seconds",
		Description: "settings.soa_refresh.description",
	},
	{
		Key: "soa.retry", Label: "settings.soa_retry.label", Kind: "number", Default: "900", Unit: "common.unit.seconds",
		Description: "settings.soa_retry.description",
	},
	{
		Key: "soa.expire", Label: "settings.soa_expire.label", Kind: "number", Default: "1209600", Unit: "common.unit.seconds",
		Description: "settings.soa_expire.description",
	},
	{
		Key: "soa.negative_ttl", Label: "settings.soa_minimum.label", Kind: "number", Default: "600", Unit: "common.unit.seconds",
		Description: "settings.soa_minimum.description",
	},
}

// localizedSettings returns the definitions with label, description and unit
// resolved in the language of ctx.
func localizedSettings(ctx context.Context) []setting {
	result := make([]setting, 0, len(settingDefinitions))
	for _, definition := range settingDefinitions {
		definition.Label = i18n.TC(ctx, definition.Label)
		definition.Description = i18n.TC(ctx, definition.Description)
		if definition.Unit != "" {
			definition.Unit = i18n.TC(ctx, definition.Unit)
		}
		result = append(result, definition)
	}
	return result
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	stored, err := s.loadSettings(r.Context())
	if err != nil {
		s.internal(w, r, "loading settings", err)
		return
	}
	if s.deps.Mail != nil {
		if settings, err := s.deps.Mail.Settings(r.Context()); err == nil {
			stored[settingMailLogDays] = strconv.Itoa(settings.LogRetentionDays)
		}
	}

	result := localizedSettings(r.Context())
	for i := range result {
		result[i].Value = result[i].Default
		if value, ok := stored[result[i].Key]; ok {
			result[i].Value = value
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"settings": result,
		// What the environment adds to a setting is shown next to it.
		"environment": map[string]any{"private_targets": append([]string{}, s.cfg.PrivateTargets...)},
	})
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	// Number inputs are serialized as JSON numbers by browsers/Svelte, while
	// text inputs arrive as strings. Accept both representations here and
	// normalize them to the string form used by the settings table. This keeps
	// the API robust even if a frontend control changes its binding semantics.
	var rawReq map[string]json.RawMessage
	if err := decodeJSON(w, r, &rawReq); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	known := map[string]setting{}
	for _, definition := range localizedSettings(r.Context()) {
		known[definition.Key] = definition
	}

	req := make(map[string]string, len(rawReq))
	for key, raw := range rawReq {
		// A switch arrives as true or false. Only switches take that form;
		// for every other setting a boolean stays an invalid value.
		if known[key].Kind == "bool" {
			value, ok := boolSettingValue(raw)
			if !ok {
				writeError(w, r, http.StatusUnprocessableEntity, "invalid_setting",
					i18n.TC(r.Context(), "settings.error.on_off_only", i18n.P{"label": known[key].Label}))
				return
			}
			req[key] = value
			continue
		}
		value, err := settingJSONValue(raw)
		if err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "invalid_setting",
				i18n.TC(r.Context(), "settings.error.invalid_value", i18n.P{"key": key}))
			return
		}
		req[key] = value
	}

	actor := ""
	if user := UserFrom(r.Context()); user != nil {
		actor = user.Username
	}

	changed := map[string]any{}
	for key, value := range req {
		definition, ok := known[key]
		if !ok {
			writeError(w, r, http.StatusUnprocessableEntity, "unknown_setting",
				i18n.TC(r.Context(), "settings.error.unknown_setting", i18n.P{"key": key}))
			return
		}

		value = strings.TrimSpace(value)
		if key == "instance.name" && value == "" {
			writeError(w, r, http.StatusUnprocessableEntity, "invalid_setting",
				i18n.TC(r.Context(), "settings.error.instance_name_empty"))
			return
		}
		if definition.Kind == "hosts" {
			entries, err := hostmap.Parse(r.Context(), value)
			if err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "invalid_setting", err.Error())
				return
			}
			canonical, _, err := hostmap.Encode(r.Context(), entries)
			if err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "invalid_setting", err.Error())
				return
			}
			value = canonical
		}
		if definition.Kind == "targets" {
			entries, err := netguard.Normalize(strings.FieldsFunc(value, func(r rune) bool { return r == '\n' || r == ',' || r == ';' }))
			if err != nil {
				entry := ""
				var entryErr *netguard.EntryError
				if errors.As(err, &entryErr) {
					entry = entryErr.Entry
				}
				writeError(w, r, http.StatusUnprocessableEntity, "invalid_setting",
					i18n.TC(r.Context(), "settings.private_targets.invalid", i18n.P{"entry": entry}))
				return
			}
			value = strings.Join(entries, "\n")
		}
		if definition.Kind == "language" {
			if _, ok := i18n.Parse(value); !ok {
				writeError(w, r, http.StatusUnprocessableEntity, "invalid_setting",
					i18n.TC(r.Context(), "language.error.unknown", i18n.P{"value": value}))
				return
			}
		}
		if definition.Kind == "timezone" {
			if _, err := maintenance.ParseTimezone(r.Context(), value); err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "invalid_setting", err.Error())
				return
			}
		}
		if definition.Kind == "maintenance_windows" {
			windows, err := maintenance.ParseWindows(r.Context(), value)
			if err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "invalid_setting", err.Error())
				return
			}
			canonical, err := maintenance.EncodeWindows(r.Context(), windows)
			if err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "invalid_setting", err.Error())
				return
			}
			value = canonical
		}
		if definition.Kind == "datetime" {
			if _, err := maintenance.ParseManualUntil(r.Context(), value); err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "invalid_setting", err.Error())
				return
			}
		}
		if definition.Kind == "number" {
			parsed, err := strconv.Atoi(value)
			if err != nil || parsed < 0 {
				writeError(w, r, http.StatusUnprocessableEntity, "invalid_setting",
					i18n.TC(r.Context(), "settings.error.not_a_number", i18n.P{"label": definition.Label}))
				return
			}
			if (key == "ui.default_ttl" || strings.HasPrefix(key, "soa.")) && parsed < 1 {
				writeError(w, r, http.StatusUnprocessableEntity, "invalid_setting",
					i18n.TC(r.Context(), "settings.error.min_1_second", i18n.P{"label": definition.Label}))
				return
			}
			if key == "health.node_failure_threshold" && (parsed < 1 || parsed > 100) {
				writeError(w, r, http.StatusUnprocessableEntity, "invalid_setting",
					i18n.TC(r.Context(), "settings.error.range_1_100", i18n.P{"label": definition.Label}))
				return
			}
			// Probing faster than every ten seconds turns a control plane into
			// a load generator against its own name servers.
			if strings.HasPrefix(key, "probe.") && parsed < 10 {
				writeError(w, r, http.StatusUnprocessableEntity, "invalid_setting",
					i18n.TC(r.Context(), "settings.error.min_10_seconds", i18n.P{"label": definition.Label}))
				return
			}
			if key == "registration.cache_hours" && (parsed < 1 || parsed > 720) {
				writeError(w, r, http.StatusUnprocessableEntity, "invalid_setting",
					i18n.TC(r.Context(), "settings.error.range_1_720_hours", i18n.P{"label": definition.Label}))
				return
			}
		}

		// The mail log belongs to the mail module, which keeps its period
		// with its own settings.
		if key == settingMailLogDays {
			days, _ := strconv.Atoi(value)
			if s.deps.Mail == nil || days > mail.MaxLogRetentionDays {
				writeError(w, r, http.StatusUnprocessableEntity, "invalid_setting",
					i18n.TC(r.Context(), "settings.error.invalid_value", i18n.P{"key": key}))
				return
			}
			if err := s.deps.Mail.SetLogRetention(r.Context(), days, actor); err != nil {
				s.internal(w, r, "saving mail log retention", err)
				return
			}
			changed[key] = value
			continue
		}
		if _, err := s.deps.DB.ExecContext(r.Context(), `
			INSERT INTO settings (key, value, updated_at, updated_by)
			VALUES (?, ?, ?, ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value,
				updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
			key, value, db.Now(), actor); err != nil {
			s.internal(w, r, "saving setting", err)
			return
		}
		changed[key] = value
	}

	if instanceName, ok := changed["instance.name"]; ok {
		if _, err := s.deps.DB.ExecContext(r.Context(),
			"UPDATE instance SET name = ?, updated_at = ? WHERE id = 'default'",
			instanceName, db.Now()); err != nil {
			s.internal(w, r, "updating instance name", err)
			return
		}
	}

	if len(changed) > 0 {
		s.audit(r, audit.Event{
			Action: "settings.changed", ObjectType: "instance", ObjectID: "default",
			After: changed,
		})
	}

	// Apply values that can change at runtime. Scheduler intervals are picked
	// up on the next round; local hostname overrides affect newly created node
	// clients immediately.
	s.applySettings(r.Context())

	note := i18n.TC(r.Context(), "settings.saved")
	if _, ok := changed["network.host_overrides"]; ok {
		note += i18n.TC(r.Context(), "settings.saved_host_map_note")
	}
	if _, nodeChanged := changed["probe.node_interval"]; nodeChanged {
		note += i18n.TC(r.Context(), "settings.saved_intervals_note")
	} else if _, zoneChanged := changed["probe.zone_interval"]; zoneChanged {
		note += i18n.TC(r.Context(), "settings.saved_intervals_note")
	}
	if _, thresholdChanged := changed["health.node_failure_threshold"]; thresholdChanged {
		note += i18n.TC(r.Context(), "settings.saved_threshold_note")
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "saved",
		"changed": len(changed),
		"note":    note,
	})
}

// boolSettingValue reads a switch: the JSON booleans, or the same two words
// as text for clients that send every value as a string.
func boolSettingValue(raw json.RawMessage) (string, bool) {
	switch strings.TrimSpace(string(raw)) {
	case `true`, `"true"`:
		return "true", true
	case `false`, `"false"`:
		return "false", true
	}
	return "", false
}

func settingJSONValue(raw json.RawMessage) (string, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()

	var value any
	if err := decoder.Decode(&value); err != nil {
		return "", err
	}

	switch typed := value.(type) {
	case string:
		return typed, nil
	case json.Number:
		return typed.String(), nil
	default:
		return "", errors.New("setting value must be a string or number")
	}
}

func (s *Server) loadSettings(ctx context.Context) (map[string]string, error) {
	result := map[string]string{}
	if s.deps.DB == nil {
		return result, nil
	}

	rows, err := s.deps.DB.QueryContext(ctx, "SELECT key, value FROM settings")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return nil, err
		}
		result[key] = value
	}
	return result, rows.Err()
}

// passkeyPrompt reports whether the sign-in page should ask for a passkey as
// soon as it opens. Without passkey support on this instance there is nothing
// to ask for, whatever the setting says. A failed read counts as "off": the
// page then behaves as it always has.
func (s *Server) passkeyPrompt(ctx context.Context) bool {
	if s.deps.DB == nil || s.deps.Passkeys == nil {
		return false
	}
	var value string
	err := s.deps.DB.QueryRowContext(ctx,
		"SELECT value FROM settings WHERE key = ?", settingPasskeyPrompt).Scan(&value)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			s.log.Warn("reading passkey prompt setting", slog.String("error", err.Error()))
		}
		return false
	}
	return value == "true"
}

// applySettings pushes the values that can change at runtime into the
// components that use them.
func (s *Server) applySettings(ctx context.Context) {
	stored, err := s.loadSettings(ctx)
	if err != nil {
		return
	}

	if lang, ok := i18n.Parse(settingOrDefault(stored, settingLanguage)); ok {
		i18n.SetDefault(lang)
	}

	// Allowed private targets: the list from the settings plus the one the
	// environment names. An entry that cannot be read opens nothing.
	targets := append(strings.Split(stored[settingPrivateTargets], "\n"), s.cfg.PrivateTargets...)
	if err := netguard.Default.SetAllowed(targets); err != nil {
		s.log.Warn("list of allowed private targets cannot be read", slog.String("error", err.Error()))
		_ = netguard.Default.SetAllowed(nil)
	}

	if s.deps.Notify != nil {
		s.deps.Notify.SetInstance(settingOrDefault(stored, "instance.name"))
	}

	if s.deps.Nodes != nil {
		entries, parseErr := hostmap.Parse(ctx, settingOrDefault(stored, "network.host_overrides"))
		if parseErr == nil {
			s.deps.Nodes.SetHostOverrides(hostmap.AsMap(entries))
		}
	}

	if s.deps.Registration != nil {
		hours, err := strconv.Atoi(settingOrDefault(stored, "registration.cache_hours"))
		if err == nil && hours >= 1 && hours <= 720 {
			s.deps.Registration.SetCacheTTL(time.Duration(hours) * time.Hour)
		}
	}

	if s.deps.Scheduler == nil {
		return
	}
	if value, ok := stored["probe.node_interval"]; ok {
		if seconds, err := strconv.Atoi(value); err == nil && seconds >= 10 {
			s.deps.Scheduler.SetNodeInterval(seconds)
		}
	}
	if threshold, err := strconv.Atoi(settingOrDefault(stored, "health.node_failure_threshold")); err == nil && threshold >= 1 && threshold <= 100 {
		s.deps.Scheduler.SetNodeFailureThreshold(threshold)
	}
	if value, ok := stored["probe.zone_interval"]; ok {
		if seconds, err := strconv.Atoi(value); err == nil && seconds >= 10 {
			s.deps.Scheduler.SetZoneInterval(seconds)
		}
	}

	// Retention.
	s.deps.Scheduler.SetRetention(retentionFrom(stored))

	location, locationErr := maintenance.ParseTimezone(ctx, settingOrDefault(stored, "maintenance.timezone"))
	windows, windowsErr := maintenance.ParseWindows(ctx, settingOrDefault(stored, "maintenance.windows"))
	manualUntil, manualErr := maintenance.ParseManualUntil(ctx, settingOrDefault(stored, "maintenance.manual_until"))
	if locationErr == nil && windowsErr == nil && manualErr == nil {
		s.deps.Scheduler.SetMaintenance(location, windows, manualUntil)
	}
}

// retentionFrom reads every retention period from the settings.
func retentionFrom(stored map[string]string) health.Retention {
	days := func(key string) int {
		value, _ := strconv.Atoi(settingOrDefault(stored, key))
		return value
	}
	return health.Retention{
		LoginDays: days("retention.login_days"), AuditDays: days("retention.audit_days"),
		MetricsDays: days("retention.metrics_days"), OperationsDays: days("retention.operations_days"),
		SnapshotDays: days("retention.snapshot_days"), RegistrationDays: days("retention.registration_days"),
		IdempotencyDays: days("retention.idempotency_days"),
	}
}

func settingOrDefault(stored map[string]string, key string) string {
	if value, ok := stored[key]; ok {
		return value
	}
	for _, definition := range settingDefinitions {
		if definition.Key == key {
			return definition.Default
		}
	}
	return ""
}

// SettingValue reads one setting, falling back to its default.
func (s *Server) SettingValue(ctx context.Context, key string) string {
	var value string
	err := s.deps.DB.QueryRowContext(ctx, "SELECT value FROM settings WHERE key = ?", key).Scan(&value)
	if err == nil {
		return value
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return ""
	}
	for _, definition := range settingDefinitions {
		if definition.Key == key {
			return definition.Default
		}
	}
	return ""
}

// handleMaintenanceStatus reports the server-side maintenance decision using
// the configured timezone. It keeps the UI from having to reimplement DST and
// cross-midnight schedule handling in JavaScript.
func (s *Server) handleMaintenanceStatus(w http.ResponseWriter, r *http.Request) {
	if s.deps.Scheduler == nil {
		writeJSON(w, http.StatusOK, map[string]any{"active": false})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.Scheduler.MaintenanceStatus(r.Context(), time.Now()))
}

// --- Logs -----------------------------------------------------------------

// handleLogs serves the in-memory tail of the runtime log.
func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	if s.deps.Logs == nil {
		writeJSON(w, http.StatusOK, map[string]any{"records": []any{}})
		return
	}

	limit := 300
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 && parsed <= 2000 {
			limit = parsed
		}
	}

	records := s.deps.Logs.Recent(limit,
		logbuffer.ParseLevel(r.URL.Query().Get("level")),
		r.URL.Query().Get("q"))

	writeJSON(w, http.StatusOK, map[string]any{
		"records": records,
		"note":    i18n.TC(r.Context(), "diagnostics.logs_note"),
	})
}

// --- Diagnostics ----------------------------------------------------------

// handleDiagnostics answers the questions an operator asks when something is
// odd: what version, what is scheduled, what is running.
func (s *Server) handleDiagnostics(w http.ResponseWriter, r *http.Request) {
	running := 0
	if s.deps.Runner != nil {
		running = s.deps.Runner.Running()
	}

	dialect := ""
	if s.deps.DB != nil {
		dialect = string(s.deps.DB.Dialect)
	}

	history := i18n.TC(r.Context(), "common.state.not_available_lower")
	if s.deps.Metrics != nil {
		if described, err := s.deps.Metrics.Describe(r.Context()); err == nil {
			history = described
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"history":            history,
		"version":            s.build.Version,
		"build_date":         s.build.BuildDate,
		"database":           dialect,
		"public_url":         s.cfg.PublicURL,
		"trusted_proxies":    s.cfg.TrustedProxies,
		"resolver":           s.cfg.Resolver,
		"last_checks":        s.schedulerState(),
		"running_operations": running,
	})
}

// seedPrivateTargets runs once, when an installation that existed before the
// list of allowed private targets starts with it for the first time. The
// hosts of the webhooks, instance connections and identity provider that are
// already set up and lie in a private network are put on the list, so they
// stay reachable. A new installation starts with an empty list.
func (s *Server) seedPrivateTargets(ctx context.Context) {
	if s.deps.DB == nil {
		return
	}
	var rows, accounts int
	if err := s.deps.DB.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM settings WHERE key = ?", settingPrivateTargets).Scan(&rows); err != nil || rows > 0 {
		return
	}
	if err := s.deps.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&accounts); err != nil || accounts == 0 {
		return
	}

	var addresses []string
	if s.deps.Notify != nil {
		if targets, err := s.deps.Notify.List(ctx); err == nil {
			for _, target := range targets {
				addresses = append(addresses, target.URL)
			}
		}
	}
	if s.deps.Federation != nil {
		if connections, err := s.deps.Federation.ListConnections(ctx); err == nil {
			for _, connection := range connections {
				addresses = append(addresses, connection.BaseURL)
			}
		}
	}
	if s.deps.SSO != nil {
		if cfg, err := s.deps.SSO.Config(ctx); err == nil {
			addresses = append(addresses, cfg.Issuer)
		}
	}

	resolveCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var hosts []string
	for _, address := range addresses {
		parsed, err := url.Parse(strings.TrimSpace(address))
		if err != nil || parsed.Hostname() == "" {
			continue
		}
		host := parsed.Hostname()
		if ip := net.ParseIP(host); ip != nil {
			if netguard.IsPrivate(ip) {
				hosts = append(hosts, host)
			}
			continue
		}
		resolved, err := net.DefaultResolver.LookupIPAddr(resolveCtx, host)
		if err != nil {
			// Unknown right now: keeping it reachable is the lesser risk for
			// a target an administrator has already set up.
			hosts = append(hosts, host)
			continue
		}
		for _, entry := range resolved {
			if netguard.IsPrivate(entry.IP) {
				hosts = append(hosts, host)
				break
			}
		}
	}
	entries, err := netguard.Normalize(hosts)
	if err != nil {
		entries = nil
	}
	if _, err := s.deps.DB.ExecContext(ctx, `
		INSERT INTO settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, '')
		ON CONFLICT(key) DO NOTHING`, settingPrivateTargets, strings.Join(entries, "\n"), db.Now()); err != nil {
		s.log.Warn("storing the list of allowed private targets", slog.String("error", err.Error()))
		return
	}
	if len(entries) > 0 {
		s.log.Info("targets in private networks that were already set up stay allowed",
			slog.String("targets", strings.Join(entries, ", ")))
	}
}

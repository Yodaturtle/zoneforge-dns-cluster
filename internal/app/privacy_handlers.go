package app

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"zoneforge/internal/i18n"
	"zoneforge/internal/privacy"
)

// privacyState collects the current settings the privacy report depends on.
func (s *Server) privacyState(r *http.Request) privacy.State {
	ctx := r.Context()
	state := privacy.State{Language: i18n.Language(r.Context()), AuthLogEnabled: s.cfg.AuthLogFile != ""}

	if stored, err := s.loadSettings(ctx); err == nil {
		number := func(key string) int {
			value, _ := strconv.Atoi(settingOrDefault(stored, key))
			return value
		}
		state.AuditDays = number("retention.audit_days")
		state.LoginDays = number("retention.login_days")
		state.OperationsDays = number("retention.operations_days")
		state.SnapshotDays = number("retention.snapshot_days")
		state.RegistrationDays = number("retention.registration_days")
		state.IdempotencyDays = number("retention.idempotency_days")
		state.RDAPCacheHours = number("registration.cache_hours")
	}
	if s.deps.Mail != nil {
		if settings, err := s.deps.Mail.Settings(ctx); err == nil {
			state.MailRetentionDays = settings.LogRetentionDays
			state.MailMode = settings.Mode
			state.MailTransport = settings.Transport
			state.MailConfigured = settings.Configured
			state.MailRecipient = settings.SMTP.Host
		}
	}
	if s.deps.SSO != nil {
		if cfg, err := s.deps.SSO.Config(ctx); err == nil {
			state.SSOConfigured = cfg.Configured()
			state.SSOEnabled = cfg.Enabled()
			state.SSOProvider = cfg.DisplayName()
			state.SSOOrphanDelete = cfg.OrphanAutoDelete
			state.SSOOrphanDays = cfg.OrphanDays
			state.SSOMaxSessionHours = cfg.MaxSessionHours
		}
	}
	if s.deps.Federation != nil {
		if connections, err := s.deps.Federation.ListConnections(ctx); err == nil {
			state.FederationConnections = len(connections)
		}
	}
	if s.deps.Notify != nil {
		if targets, err := s.deps.Notify.List(ctx); err == nil {
			for _, target := range targets {
				if target.Enabled {
					state.WebhookTargets++
				}
			}
		}
	}
	return state
}

// databaseSchema lists every table with its columns, for the comparison with
// the privacy registry.
func (s *Server) databaseSchema(ctx context.Context) map[string][]string {
	schema := map[string][]string{}
	if s.deps.DB == nil {
		return schema
	}
	rows, err := s.deps.DB.QueryContext(ctx,
		"SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
	if err != nil {
		return schema
	}
	var tables []string
	for rows.Next() {
		var name string
		if rows.Scan(&name) == nil {
			tables = append(tables, name)
		}
	}
	_ = rows.Close()
	for _, table := range tables {
		columns, err := s.deps.DB.QueryContext(ctx, "SELECT name FROM pragma_table_info(?)", table)
		if err != nil {
			continue
		}
		for columns.Next() {
			var name string
			if columns.Scan(&name) == nil {
				schema[table] = append(schema[table], name)
			}
		}
		_ = columns.Close()
	}
	return schema
}

func (s *Server) privacyReport(r *http.Request) privacy.Report {
	application := "Zoneforge"
	if name := s.instanceName(r); name != "" && name != application {
		application += " (" + name + ")"
	}
	head := privacy.Head{
		Application: application, Version: s.build.Version,
		Installation: s.cfg.PublicURL, Created: time.Now(),
	}
	return privacy.Build(s.privacyState(r), head, privacy.Unclassified(s.databaseSchema(r.Context())))
}

func (s *Server) handlePrivacyReport(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"report": s.privacyReport(r)})
}

// handlePrivacyReportMarkdown answers the report as a Markdown file. The name
// of the file does not depend on the language of the interface.
func (s *Server) handlePrivacyReportMarkdown(w http.ResponseWriter, r *http.Request) {
	report := s.privacyReport(r)
	name := "privacy-report-zoneforge-" + time.Now().Format("2006-01-02") + ".md"
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(privacy.Markdown(i18n.Language(r.Context()), report)))
}

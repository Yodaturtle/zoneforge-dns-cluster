// Package privacy describes which kinds of data Zoneforge keeps, why, where
// and for how long. The report in the settings is generated from this
// registry and enriched with the current settings.
//
// The report follows the structure "privacy-report/1": a head, a scope, the
// categories of data with fifteen statements each, and the notices derived
// from their marks. Fixed terms make reports comparable; the texts next to
// them come from the language pack.
//
// Every table and column of the database is either covered by a category or
// listed as not personal. A test compares this with the real schema, so a
// new column without a decision fails the build checks.
package privacy

// Types of categories, in the order of the report.
const (
	TypeContent       = "content"
	TypeAccounts      = "accounts"
	TypeCommunication = "communication"
	TypeFiles         = "files"
	TypeLogs          = "logs"
	TypeSessions      = "sessions"
	TypeTechnical     = "technical"
	TypeEnvironment   = "environment"
)

// Types lists the types in the order categories are sorted by.
var Types = []string{TypeContent, TypeAccounts, TypeCommunication, TypeFiles, TypeLogs, TypeSessions, TypeTechnical, TypeEnvironment}

// Marks of a field or a category.
const (
	FlagForever      = "forever"
	FlagEnvironment  = "environment"
	FlagThirdParty   = "third_party"
	FlagThirdCountry = "third_country"
	FlagDisabled     = "disabled"
	FlagSpecial      = "special"
	FlagMinors       = "minors"
	FlagFreeText     = "free_text"
	FlagIdentifier   = "identifier"
	FlagUnclassified = "unclassified"
)

// NoticeFlags are the marks that are listed again under the notices, in the
// order of that list.
var NoticeFlags = []string{FlagForever, FlagEnvironment, FlagThirdParty, FlagThirdCountry, FlagDisabled, FlagSpecial, FlagMinors, FlagUnclassified}

// Flags lists every mark in the order they are shown at a category.
var Flags = []string{FlagForever, FlagEnvironment, FlagThirdParty, FlagThirdCountry, FlagDisabled, FlagSpecial, FlagMinors, FlagFreeText, FlagIdentifier}

// fieldDef names one data field. Name is the last part of its key in the
// language pack (privacy.field.<name>).
type fieldDef struct {
	name  string
	flags []string
}

// f declares a field with its marks.
func f(name string, flags ...string) fieldDef { return fieldDef{name: name, flags: flags} }

// termDef is a fixed term with an optional explaining text (a key).
type termDef struct {
	term string
	text string
}

// Entry describes one category of data. Titles and texts are keys of the
// language pack; state, retention and transfer may depend on the settings.
type Entry struct {
	ID      string
	Title   string
	Type    string
	Persons []string
	Fields  []fieldDef
	Purpose string
	Origin  []termDef
	Storage []termDef
	// Deletion is the mechanism with an optional sentence.
	Deletion termDef
	Access   []string
	Note     string
	// Tables lists the columns this category covers. "*" means all columns.
	Tables map[string][]string
	// Disabled reports a function that is switched off. Nil means active.
	Disabled  func(State) bool
	Retention func(State) Retention
	// Transfer lists the recipients that are set up. Nil means none.
	Transfer func(State) []Transfer
}

// all marks every column of a table.
var all = []string{"*"}

const (
	personUsers      = "privacy.subjects.users"
	personAdmins     = "privacy.subjects.admins"
	personAttempts   = "privacy.subjects.attempts"
	personRecipients = "privacy.subjects.mail_recipients"
	personOperators  = "privacy.subjects.operators"
	personRemote     = "privacy.subjects.remote_users"
	personHolders    = "privacy.subjects.domain_holders"
	personDNS        = "privacy.subjects.dns_contacts"
	personAll        = "privacy.subjects.all"

	accessAdmins    = "privacy.access.admins"
	accessSelf      = "privacy.access.self"
	accessZoneUsers = "privacy.access.zone_users"
	accessNobody    = "privacy.access.nobody"
	accessBrowser   = "privacy.access.browser"
	accessOperator  = "privacy.access.operator"
)

var (
	originSystem = []termDef{{term: "system"}}
	originAdmin  = []termDef{{term: "admin"}}
	inDatabase   = []termDef{{term: "database"}}
)

// Registry is the list of categories. The report sorts them by type and
// keeps this order within a type.
var Registry = []Entry{
	{
		ID: "dns_content", Title: "privacy.dns_content.title", Type: TypeContent,
		Persons: []string{personDNS},
		Fields: []fieldDef{
			f("zone_names"), f("records", FlagFreeText), f("zone_snapshots", FlagFreeText),
			f("record_templates", FlagFreeText), f("descriptions", FlagFreeText),
		},
		Purpose:  "privacy.dns_content.purpose",
		Origin:   []termDef{{term: "admin"}, {term: "external", text: "privacy.dns_content.origin_nameserver"}},
		Storage:  []termDef{{term: "database"}, {term: "external", text: "privacy.dns_content.storage_nameserver"}},
		Deletion: termDef{term: "with_object", text: "privacy.dns_content.deletion"},
		Access:   []string{accessAdmins, accessZoneUsers},
		Note:     "privacy.dns_content.note",
		Tables: map[string][]string{
			"zones":                  {"name", "description"},
			"zone_snapshots":         all,
			"record_set_templates":   all,
			"record_value_templates": all,
			"clusters":               {"description"},
			"nodes":                  {"description"},
			"tsig_keys":              {"description"},
			"groups":                 {"description"},
		},
		Retention: func(s State) Retention {
			r := Retention{Kind: "with_object"}
			r.Text = s.t("privacy.dns_content.retention") + " " + s.daysText(s.SnapshotDays, "privacy.setting.snapshot_retention")
			r.Setting = s.t("privacy.setting.snapshot_retention")
			return r
		},
		Transfer: func(s State) []Transfer {
			list := []Transfer{{
				Recipient: s.t("privacy.dns_content.recipient_nameservers"), Kind: "own_application",
				Data: s.t("privacy.dns_content.transfer_data"), Purpose: s.t("privacy.dns_content.transfer_purpose"),
				Location: "operator", State: "active",
			}}
			if s.WebhookTargets > 0 {
				list = append(list, Transfer{
					Recipient: s.t("privacy.webhooks.recipient", map[string]any{"count": s.WebhookTargets}), Kind: "external_api",
					Data: s.t("privacy.webhooks.data"), Purpose: s.t("privacy.webhooks.purpose"),
					Location: "unknown", State: "active",
				})
			}
			return list
		},
	},
	{
		ID: "accounts", Title: "privacy.accounts.title", Type: TypeAccounts,
		Persons: []string{personUsers, personAdmins},
		Fields: []fieldDef{
			f("username", FlagIdentifier), f("display_name"), f("email"), f("password_hash"), f("language"),
			f("account_rights"), f("group_memberships"), f("zone_rights"), f("account_origin"),
			f("idp_identity", FlagIdentifier), f("account_times"),
		},
		Purpose:  "privacy.accounts.purpose",
		Origin:   []termDef{{term: "admin"}, {term: "self", text: "privacy.accounts.origin_self"}, {term: "identity_provider", text: "privacy.accounts.origin_idp"}},
		Storage:  inDatabase,
		Deletion: termDef{term: "with_object", text: "privacy.accounts.deletion"},
		Access:   []string{accessAdmins, accessSelf},
		Tables: map[string][]string{
			"users": {"id", "username", "display_name", "email", "password_hash", "is_global_admin",
				"disabled_at", "last_login_at", "created_at", "updated_at", "role", "system_admin",
				"global_zone_access", "auth_source", "external_issuer", "external_subject",
				"external_synced_at", "access_lost_at", "access_lost_reason", "provisioned_at", "language"},
			"group_members": all,
			"zone_acl":      all,
		},
		Retention: func(s State) Retention {
			r := Retention{Kind: "with_object", Text: s.t("privacy.accounts.retention")}
			if s.SSOConfigured && s.SSOOrphanDelete {
				r.Setting = s.t("privacy.setting.sso_orphans")
				r.Text += " " + s.t("privacy.accounts.orphans_deleted", map[string]any{"days": s.SSOOrphanDays, "setting": r.Setting})
			} else if s.SSOConfigured {
				r.Setting = s.t("privacy.setting.sso_orphans")
				r.Text += " " + s.t("privacy.accounts.orphans_kept", map[string]any{"setting": r.Setting})
			}
			return r
		},
		Transfer: func(s State) []Transfer {
			if !s.SSOConfigured {
				return nil
			}
			recipient := s.SSOProvider
			if recipient == "" {
				recipient = s.t("privacy.transfer_kind.identity_provider")
			}
			return []Transfer{{
				Recipient: recipient, Kind: "identity_provider",
				Data: s.t("privacy.accounts.transfer_data"), Purpose: s.t("privacy.accounts.transfer_purpose"),
				Location: "unknown", State: activeIf(s.SSOEnabled),
			}}
		},
	},
	{
		ID: "second_factor", Title: "privacy.second_factor.title", Type: TypeAccounts,
		Persons: []string{personUsers},
		Fields: []fieldDef{
			f("totp_secret"), f("totp_setup_time"), f("totp_counter"), f("recovery_code_hashes"),
			f("passkey_public_key", FlagIdentifier), f("passkey_name", FlagFreeText), f("passkey_counter"), f("passkey_last_used"),
		},
		Purpose:  "privacy.second_factor.purpose",
		Origin:   []termDef{{term: "self"}},
		Storage:  inDatabase,
		Deletion: termDef{term: "with_object", text: "privacy.second_factor.deletion"},
		Access:   []string{accessSelf, "privacy.access.admins_reset_only"},
		Tables: map[string][]string{
			"users":                {"totp_secret_ciphertext", "totp_confirmed_at", "totp_last_counter"},
			"recovery_codes":       all,
			"webauthn_credentials": all,
		},
		Retention: func(s State) Retention {
			return Retention{Kind: "with_object", Text: s.t("privacy.second_factor.retention")}
		},
	},
	{
		ID: "federation", Title: "privacy.federation.title", Type: TypeAccounts,
		Persons: []string{personRemote},
		Fields: []fieldDef{
			f("username", FlagIdentifier), f("display_name"), f("email"), f("group_memberships"), f("zone_rights"),
			f("queued_changes"), f("remote_zone_cache", FlagFreeText),
		},
		Purpose:  "privacy.federation.purpose",
		Origin:   []termDef{{term: "external", text: "privacy.federation.origin"}},
		Storage:  inDatabase,
		Deletion: termDef{term: "with_object", text: "privacy.federation.deletion"},
		Access:   []string{accessAdmins},
		Tables: map[string][]string{
			"external_identities":             all,
			"external_identity_group_members": all,
			"external_identity_routes":        all,
			"external_zone_access":            all,
			"remote_local_access":             all,
			"remote_zone_acl":                 all,
			"federation_offline_queue":        all,
			"remote_resource_cache":           all,
		},
		Retention: func(s State) Retention {
			return Retention{Kind: "with_object", Text: s.t("privacy.federation.retention")}
		},
		Transfer: func(s State) []Transfer {
			if s.FederationConnections == 0 {
				return nil
			}
			return []Transfer{{
				Recipient: s.t("privacy.federation.recipient", map[string]any{"count": s.FederationConnections}), Kind: "external_api",
				Data: s.t("privacy.federation.transfer_data"), Purpose: s.t("privacy.federation.transfer_purpose"),
				Location: "unknown", State: "active",
			}}
		},
	},
	{
		ID: "mail_log", Title: "privacy.mail_log.title", Type: TypeCommunication,
		Persons: []string{personRecipients, personUsers},
		Fields: []fieldDef{
			f("time"), f("mail_trigger"), f("triggering_person", FlagIdentifier), f("sender"), f("recipients"),
			f("reply_to"), f("subject", FlagFreeText), f("message_id", FlagIdentifier), f("delivery_method"),
			f("operating_mode"), f("delivery_status"), f("attempts"), f("server_response", FlagFreeText), f("attachment_names"),
		},
		Purpose:  "privacy.mail_log.purpose",
		Origin:   originSystem,
		Storage:  inDatabase,
		Deletion: termDef{term: "automatic"},
		Access:   []string{accessAdmins},
		Note:     "privacy.mail_log.note",
		Tables:   map[string][]string{"mail_log": all, "mail_queue": all},
		Retention: func(s State) Retention {
			r := s.days(s.MailRetentionDays, "created", "privacy.setting.mail_retention")
			r.Text += " " + s.t("privacy.mail_log.queue")
			return r
		},
		Transfer: mailTransfer,
	},
	{
		ID: "mail_sender", Title: "privacy.mail_sender.title", Type: TypeCommunication,
		Persons: []string{personOperators},
		Fields: []fieldDef{
			f("sender"), f("sender_name"), f("reply_to"), f("smtp_username", FlagIdentifier), f("microsoft_account", FlagIdentifier),
		},
		Purpose:  "privacy.mail_sender.purpose",
		Origin:   originAdmin,
		Storage:  inDatabase,
		Deletion: termDef{term: "manual"},
		Access:   []string{accessAdmins},
		Tables: map[string][]string{
			"mail_settings":            {"from_email", "from_name", "reply_to", "smtp_username", "msa_account"},
			"notification_smtp_config": {"username", "from_email", "from_name", "reply_to"},
		},
		Retention: func(s State) Retention {
			return Retention{Kind: "with_object", Text: s.t("privacy.retention.until_changed")}
		},
		Transfer: mailTransfer,
	},
	{
		ID: "notification_recipients", Title: "privacy.notification_recipients.title", Type: TypeCommunication,
		Persons: []string{personRecipients},
		Fields: []fieldDef{
			f("list_name", FlagFreeText), f("recipient_addresses"), f("subscribed_events"), f("last_delivery"),
		},
		Purpose:  "privacy.notification_recipients.purpose",
		Origin:   originAdmin,
		Storage:  inDatabase,
		Deletion: termDef{term: "manual"},
		Access:   []string{accessAdmins},
		Tables:   map[string][]string{"notification_email_targets": all},
		Retention: func(s State) Retention {
			return Retention{Kind: "with_object", Text: s.t("privacy.retention.until_changed")}
		},
		Transfer: mailTransfer,
	},
	{
		ID: "exports", Title: "privacy.exports.title", Type: TypeFiles,
		Persons: []string{personAll},
		Fields: []fieldDef{
			f("instance_export", FlagFreeText), f("zone_files", FlagFreeText), f("certificate_files"), f("privacy_report_file"),
		},
		Purpose:  "privacy.exports.purpose",
		Origin:   originSystem,
		Storage:  []termDef{{term: "other", text: "privacy.exports.storage"}},
		Deletion: termDef{term: "manual", text: "privacy.exports.deletion"},
		Access:   []string{accessAdmins},
		Retention: func(s State) Retention {
			return Retention{Kind: "none", Text: s.t("privacy.exports.retention")}
		},
	},
	{
		ID: "audit", Title: "privacy.audit.title", Type: TypeLogs,
		Persons: []string{personUsers, personAdmins},
		Fields: []fieldDef{
			f("time"), f("acting_person", FlagIdentifier), f("action"), f("affected_object"), f("result"),
			f("request_id", FlagIdentifier), f("ip_address", FlagIdentifier), f("change_values", FlagFreeText),
			f("message", FlagFreeText), f("origin_instance"),
		},
		Purpose:  "privacy.audit.purpose",
		Origin:   originSystem,
		Storage:  inDatabase,
		Deletion: termDef{term: "automatic"},
		Access:   []string{accessAdmins},
		Tables:   map[string][]string{"audit_events": all},
		Retention: func(s State) Retention {
			return s.days(s.AuditDays, "created", "privacy.setting.audit_retention")
		},
	},
	{
		ID: "login_events", Title: "privacy.login_events.title", Type: TypeLogs,
		Persons: []string{personUsers, personAttempts},
		Fields: []fieldDef{
			f("time"), f("username_entered", FlagIdentifier), f("account"), f("result"), f("reason"),
			f("ip_address", FlagIdentifier), f("user_agent", FlagIdentifier),
		},
		Purpose:  "privacy.login_events.purpose",
		Origin:   originSystem,
		Storage:  inDatabase,
		Deletion: termDef{term: "automatic"},
		Access:   []string{accessAdmins},
		Tables:   map[string][]string{"login_events": all},
		Retention: func(s State) Retention {
			return s.days(s.LoginDays, "created", "privacy.setting.login_retention")
		},
	},
	{
		ID: "auth_log", Title: "privacy.auth_log.title", Type: TypeLogs,
		Persons: []string{personUsers, personAttempts},
		Fields: []fieldDef{
			f("time"), f("event"), f("ip_address", FlagIdentifier), f("username", FlagIdentifier), f("sign_in_method"), f("reason"),
		},
		Purpose:  "privacy.auth_log.purpose",
		Origin:   originSystem,
		Storage:  []termDef{{term: "log_file", text: "privacy.auth_log.storage"}},
		Deletion: termDef{term: "environment"},
		Access:   nil,
		Note:     "privacy.auth_log.note",
		Disabled: func(s State) bool { return !s.AuthLogEnabled },
		Retention: func(s State) Retention {
			if !s.AuthLogEnabled {
				return Retention{Kind: "environment", Text: s.t("privacy.auth_log.off")}
			}
			return Retention{Kind: "environment", Text: s.t("privacy.retention.environment")}
		},
	},
	{
		ID: "activities", Title: "privacy.activities.title", Type: TypeLogs,
		Persons: []string{personUsers, personAdmins},
		Fields: []fieldDef{
			f("operation_kind"), f("affected_object"), f("triggering_person", FlagIdentifier),
			f("operation_steps", FlagFreeText), f("time"),
		},
		Purpose:  "privacy.activities.purpose",
		Origin:   originSystem,
		Storage:  inDatabase,
		Deletion: termDef{term: "automatic"},
		Access:   []string{accessAdmins, accessZoneUsers},
		Tables:   map[string][]string{"operations": all, "operation_steps": all},
		Retention: func(s State) Retention {
			return s.days(s.OperationsDays, "created", "privacy.setting.operations_retention")
		},
	},
	{
		ID: "application_logs", Title: "privacy.application_logs.title", Type: TypeLogs,
		Persons: []string{personUsers, personAttempts},
		Fields: []fieldDef{
			f("time"), f("request_path"), f("status_code"), f("duration"), f("ip_address", FlagIdentifier),
			f("request_id", FlagIdentifier), f("log_messages", FlagFreeText),
		},
		Purpose:  "privacy.application_logs.purpose",
		Origin:   originSystem,
		Storage:  []termDef{{term: "stdout"}, {term: "memory", text: "privacy.application_logs.storage_memory"}},
		Deletion: termDef{term: "environment"},
		Access:   []string{"privacy.access.admins_runtime_log"},
		Retention: func(s State) Retention {
			return Retention{Kind: "environment", Text: s.t("privacy.application_logs.retention")}
		},
	},
	{
		ID: "sessions", Title: "privacy.sessions.title", Type: TypeSessions,
		Persons: []string{personUsers},
		Fields: []fieldDef{
			f("session_token_hash"), f("csrf_token"), f("ip_address", FlagIdentifier), f("user_agent", FlagIdentifier),
			f("session_times"), f("sign_in_method"), f("idp_session", FlagIdentifier), f("idp_tokens"),
			f("passkey_requests"), f("sso_states"), f("reset_link_hashes"),
		},
		Purpose:  "privacy.sessions.purpose",
		Origin:   originSystem,
		Storage:  []termDef{{term: "database"}, {term: "cookie", text: "privacy.sessions.storage_cookie"}},
		Deletion: termDef{term: "automatic"},
		Access:   []string{accessNobody},
		Tables: map[string][]string{
			"sessions":              all,
			"webauthn_sessions":     all,
			"sso_login_states":      all,
			"sso_logout_tokens":     all,
			"sso_login_tests":       all,
			"password_reset_tokens": all,
		},
		Retention: func(s State) Retention {
			r := Retention{Kind: "session", Text: s.t("privacy.sessions.retention")}
			if s.SSOEnabled && s.SSOMaxSessionHours > 0 {
				r.Setting = s.t("privacy.setting.sso_session")
				r.Text += " " + s.t("privacy.sessions.retention_sso", map[string]any{"hours": s.SSOMaxSessionHours, "setting": r.Setting})
			}
			return r
		},
	},
	{
		ID: "browser", Title: "privacy.browser.title", Type: TypeSessions,
		Persons: []string{personUsers},
		Fields: []fieldDef{
			f("session_cookie", FlagIdentifier), f("sign_in_cookies"), f("mail_connect_cookie"),
			f("view_settings"), f("last_sign_in_method"),
		},
		Purpose:  "privacy.browser.purpose",
		Origin:   originSystem,
		Storage:  []termDef{{term: "cookie"}, {term: "browser", text: "privacy.browser.storage"}},
		Deletion: termDef{term: "automatic", text: "privacy.browser.deletion"},
		Access:   []string{accessBrowser},
		Retention: func(s State) Retention {
			return Retention{Kind: "session", Text: s.t("privacy.browser.retention")}
		},
	},
	{
		ID: "editor_marks", Title: "privacy.editor_marks.title", Type: TypeTechnical,
		Persons:  []string{personAdmins},
		Fields:   []fieldDef{f("editor_username", FlagIdentifier)},
		Purpose:  "privacy.editor_marks.purpose",
		Origin:   originSystem,
		Storage:  inDatabase,
		Deletion: termDef{term: "with_object"},
		Access:   []string{accessAdmins},
		Tables: map[string][]string{
			"settings":                 {"updated_by"},
			"mail_settings":            {"updated_by"},
			"sso_config":               {"updated_by"},
			"notification_smtp_config": {"updated_by"},
			"certificates":             {"created_by"},
			"dnssec_rollovers":         {"started_by"},
			"api_keys":                 {"created_by"},
			"acme_access":              {"created_by"},
			"integration_tokens":       {"created_by"},
			"federation_credentials":   {"created_by"},
			"federation_connections":   {"created_by"},
		},
		Retention: func(s State) Retention {
			return Retention{Kind: "with_object", Text: s.t("privacy.retention.with_object")}
		},
	},
	{
		ID: "registration", Title: "privacy.registration.title", Type: TypeTechnical,
		Persons: []string{personHolders},
		Fields: []fieldDef{
			f("registrar"), f("registry_nameservers"), f("domain_status"), f("holder_contacts"),
		},
		Purpose:  "privacy.registration.purpose",
		Origin:   []termDef{{term: "external", text: "privacy.registration.origin"}},
		Storage:  inDatabase,
		Deletion: termDef{term: "automatic"},
		Access:   []string{accessAdmins, accessZoneUsers},
		Tables:   map[string][]string{"registration_cache": all},
		Retention: func(s State) Retention {
			r := s.days(s.RegistrationDays, "last_activity", "privacy.setting.registration_retention")
			r.Text += " " + s.t("privacy.registration.refresh", map[string]any{"hours": s.RDAPCacheHours})
			return r
		},
		Transfer: func(s State) []Transfer {
			return []Transfer{{
				Recipient: s.t("privacy.registration.recipient"), Kind: "external_api",
				Data: s.t("privacy.registration.transfer_data"), Purpose: s.t("privacy.registration.transfer_purpose"),
				Location: "unknown", State: "active",
			}}
		},
	},
	{
		ID: "technical_records", Title: "privacy.technical_records.title", Type: TypeTechnical,
		Persons: []string{personUsers},
		Fields: []fieldDef{
			f("request_key", FlagIdentifier), f("request_checksum"), f("stored_response", FlagFreeText),
		},
		Purpose:  "privacy.technical_records.purpose",
		Origin:   originSystem,
		Storage:  inDatabase,
		Deletion: termDef{term: "automatic"},
		Access:   []string{accessNobody},
		Tables:   map[string][]string{"idempotency_keys": all},
		Retention: func(s State) Retention {
			return s.days(s.IdempotencyDays, "created", "privacy.setting.idempotency_retention")
		},
	},
	{
		ID: "environment", Title: "privacy.environment.title", Type: TypeEnvironment,
		Persons:  []string{personAll},
		Fields:   []fieldDef{f("proxy_logs", FlagIdentifier), f("host_logs", FlagIdentifier), f("backups", FlagFreeText)},
		Purpose:  "privacy.environment.purpose",
		Origin:   []termDef{{term: "other", text: "privacy.origin.environment"}},
		Storage:  []termDef{{term: "external", text: "privacy.storage.environment"}},
		Deletion: termDef{term: "environment"},
		Access:   []string{accessOperator},
		Retention: func(s State) Retention {
			return Retention{Kind: "environment", Text: s.t("privacy.retention.environment")}
		},
	},
}

// NotPersonal lists columns that hold no personal data. "*" covers a whole
// table.
var NotPersonal = map[string][]string{
	"acme_access":                {"id", "name", "username", "secret_hash", "secret_enc", "zones_json", "last_used_at", "revoked_at", "created_at", "updated_at"},
	"api_keys":                   {"id", "name", "token_hash", "prefix", "scopes_json", "last_used_at", "revoked_at", "created_at", "updated_at"},
	"certificates":               {"id", "name", "subject", "names", "fingerprint", "not_before", "not_after", "certificate_pem", "key_ciphertext", "created_at"},
	"cluster_nodes":              all,
	"clusters":                   {"id", "name", "color", "created_at", "updated_at", "primary_node_id", "default_nameservers", "tsig_key_id"},
	"dnssec_rollovers":           {"id", "zone_id", "state", "old_key_id", "new_key_id", "new_key_ds", "entered_state_at", "message", "created_at", "finished_at"},
	"external_group_routes":      all,
	"external_group_zone_access": all,
	"external_groups":            all,
	"federation_connections":     {"id", "display_name", "base_url", "credential_ciphertext", "remote_instance_uuid", "remote_name", "remote_version", "protocol_version", "capabilities_json", "status", "last_success_at", "last_error", "allow_cascade", "created_at", "updated_at"},
	"federation_credentials":     {"id", "name", "token_hash", "prefix", "peer_instance_uuid", "peer_name", "peer_version", "protocol_version", "last_used_at", "revoked_at", "created_at", "updated_at"},
	"federation_nonces":          all,
	"group_external_links":       all,
	"groups":                     {"id", "name", "role", "created_at", "updated_at", "system_admin", "global_zone_access"},
	"health_samples":             all,
	"instance":                   all,
	"integration_tokens":         {"id", "name", "token_hash", "prefix", "role", "expires_at", "last_used_at", "revoked_at", "created_at"},
	"mail_settings":              {"id", "mode", "transport", "smtp_host", "smtp_port", "smtp_security", "smtp_auth", "smtp_password_ciphertext", "m365_tenant_id", "m365_client_id", "m365_client_secret_ciphertext", "m365_secret_expires_on", "m365_object_id", "msa_account_type", "msa_client_id", "msa_client_secret_ciphertext", "msa_secret_expires_on", "msa_route", "msa_smtp_host", "msa_refresh_token_ciphertext", "msa_connected_route", "msa_connected_at", "msa_token_refreshed_at", "msa_token_expired", "log_retention_days", "last_check_at", "last_check_ok", "last_check_message", "updated_at"},
	"nodes":                      {"id", "name", "api_url", "server_id", "api_key_ciphertext", "verify_tls", "color", "status", "status_message", "pdns_version", "last_checked_at", "created_at", "updated_at", "transfer_address", "dial_address", "ca_certificate", "cluster_only", "active"},
	"notification_smtp_config":   {"id", "host", "port", "tls_mode", "password_ciphertext", "updated_at"},
	"notification_targets":       all,
	"powerdns_stat_samples":      all,
	"schema_migrations":          all,
	"settings":                   {"key", "value", "updated_at"},
	"sso_config":                 {"id", "mode", "provider_name", "button_label", "issuer", "client_id", "client_secret_ciphertext", "scopes", "groups_claim", "groups_base", "access_policy", "link_policy", "local_login_linked", "recheck_minutes", "provider_logout", "updated_at", "roles_claim", "client_roles_claim", "membership_sources", "directory_enabled", "provider_type", "behavior", "auto_create", "orphan_auto_delete", "orphan_days", "directory_sync_minutes", "max_session_hours", "clock_skew_seconds", "username_claim", "name_claim", "email_claim", "secret_expires_on", "legacy_paths", "keep_manual_rights", "checked_at", "check_ok", "check_fingerprint", "check_result", "login_tested_at", "login_test_fingerprint"},
	"sso_known_values":           all,
	"tsig_key_nodes":             all,
	"tsig_keys":                  {"id", "name", "algorithm", "secret_ciphertext", "created_at", "updated_at"},
	"zone_placements":            all,
	"zones":                      {"id", "cluster_id", "management_mode", "dnssec_state", "created_at", "updated_at", "missing_since"},
}

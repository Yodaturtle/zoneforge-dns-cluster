package privacy

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zoneforge/internal/db"
	"zoneforge/internal/i18n"
	"zoneforge/migrations"
)

// schema returns every table and its columns after all migrations.
func schema(t *testing.T) map[string][]string {
	t.Helper()
	dsn := "file:" + filepath.Join(t.TempDir(), "privacy.db")
	database, err := db.Open(context.Background(), "sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	fsys, err := migrations.For("sqlite")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Migrate(context.Background(), database, fsys); err != nil {
		t.Fatal(err)
	}
	rows, err := database.QueryContext(context.Background(),
		"SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var name string
		_ = rows.Scan(&name)
		tables = append(tables, name)
	}
	rows.Close()
	out := map[string][]string{}
	for _, table := range tables {
		columns, err := database.QueryContext(context.Background(), "SELECT name FROM pragma_table_info(?)", table)
		if err != nil {
			t.Fatal(err)
		}
		for columns.Next() {
			var name string
			_ = columns.Scan(&name)
			out[table] = append(out[table], name)
		}
		columns.Close()
	}
	return out
}

func covers(columns map[string][]string, table, column string) bool {
	for _, candidate := range columns[table] {
		if candidate == "*" || candidate == column {
			return true
		}
	}
	return false
}

func TestEveryColumnIsClassified(t *testing.T) {
	if missing := Unclassified(schema(t)); len(missing) > 0 {
		t.Fatalf("columns without a privacy decision (add them to a category or to NotPersonal):\n%s", strings.Join(missing, "\n"))
	}
}

func TestRegistryNamesOnlyRealColumns(t *testing.T) {
	real := schema(t)
	check := func(source string, columns map[string][]string) {
		for table, names := range columns {
			if _, ok := real[table]; !ok {
				t.Errorf("%s names unknown table %s", source, table)
				continue
			}
			for _, name := range names {
				if name != "*" && !covers(map[string][]string{table: real[table]}, table, name) {
					t.Errorf("%s names unknown column %s.%s", source, table, name)
				}
			}
		}
	}
	check("NotPersonal", NotPersonal)
	for _, entry := range Registry {
		check(entry.ID, entry.Tables)
	}
}

var testHead = Head{Application: "Zoneforge", Version: "0.0.0", Installation: "https://dns.example.org", Created: time.Unix(0, 0).UTC()}

func fullState(lang i18n.Lang) State {
	return State{
		Language: lang, AuditDays: 365, LoginDays: 90, OperationsDays: 90, SnapshotDays: 90, RegistrationDays: 30,
		IdempotencyDays: 7, MailRetentionDays: 90, RDAPCacheHours: 24,
		MailMode: "live", MailTransport: "smtp", MailConfigured: true, MailRecipient: "mail.example.org",
		SSOConfigured: true, SSOEnabled: true, SSOProvider: "Keycloak", SSOOrphanDelete: true, SSOOrphanDays: 30, SSOMaxSessionHours: 10,
		AuthLogEnabled: true, FederationConnections: 2, WebhookTargets: 1,
	}
}

func contains(list []string, value string) bool {
	for _, entry := range list {
		if entry == value {
			return true
		}
	}
	return false
}

func category(t *testing.T, report Report, id string) Category {
	t.Helper()
	for _, entry := range report.Categories {
		if entry.ID == id {
			return entry
		}
	}
	t.Fatalf("category %s is missing", id)
	return Category{}
}

var fixedTerms = map[string][]string{
	"origin":    {"self", "admin", "identity_provider", "import", "system", "external", "other"},
	"storage":   {"database", "files", "log_file", "stdout", "browser", "cookie", "memory", "external", "other"},
	"retention": {"period", "forever", "with_object", "session", "environment", "none"},
	"deletion":  {"automatic", "anonymized", "with_object", "manual", "environment", "none"},
	"transfer":  {"identity_provider", "mail_service", "external_api", "own_application", "payment", "other"},
	"location":  {"eu", "third_country", "operator", "unknown"},
	"state":     {"active", "disabled"},
}

// The head is complete, every category carries all fifteen statements with
// terms from the fixed lists, and no text is left unresolved.
func TestReportFollowsTheStructure(t *testing.T) {
	for _, lang := range i18n.Languages() {
		for _, state := range []State{{Language: lang}, fullState(lang), {Language: lang, MailMode: "simulation", MailTransport: "ms_account", MailConfigured: true, SSOConfigured: true}} {
			report := Build(state, testHead, nil)
			if report.Schema != "privacy-report/1" || report.Kind != "application" || report.Application == "" ||
				report.Version == "" || report.Installation == "" || report.Scope == "" {
				t.Fatalf("head incomplete: %+v", report)
			}
			if _, err := time.Parse(time.RFC3339, report.Created); err != nil {
				t.Fatalf("created is not ISO 8601 with a zone: %q", report.Created)
			}
			if len(report.Categories) != len(Registry) {
				t.Fatalf("categories %d, want %d", len(report.Categories), len(Registry))
			}
			seen := map[string]bool{}
			lastType := -1
			for _, entry := range report.Categories {
				if seen[entry.ID] || entry.ID != strings.ToLower(entry.ID) {
					t.Errorf("identifier %q is not unique or not lower case", entry.ID)
				}
				seen[entry.ID] = true
				position := -1
				for i, name := range Types {
					if name == entry.Type {
						position = i
					}
				}
				if position < lastType {
					t.Errorf("%s: categories are not sorted by type", entry.ID)
				}
				lastType = position
				if position < 0 || !contains(fixedTerms["state"], entry.State) || !contains(fixedTerms["retention"], entry.Retention.Kind) ||
					!contains(fixedTerms["deletion"], entry.Deletion.Term) {
					t.Errorf("%s: a term is not from the fixed lists: %+v", entry.ID, entry)
				}
				if len(entry.Persons) == 0 || len(entry.Fields) == 0 || len(entry.Origin) == 0 || len(entry.Storage) == 0 || len(entry.Access) == 0 {
					t.Errorf("%s: a statement is empty", entry.ID)
				}
				texts := []string{entry.Title, entry.Purpose, entry.Retention.Text, entry.Deletion.Text, entry.Note, entry.Retention.Setting}
				texts = append(texts, entry.Persons...)
				texts = append(texts, entry.Access...)
				for _, field := range entry.Fields {
					texts = append(texts, field.Name)
					for _, flag := range field.Flags {
						if !contains(entry.Flags, flag) {
							t.Errorf("%s: mark %s of field %q is missing at the category", entry.ID, flag, field.Name)
						}
					}
				}
				for _, term := range entry.Origin {
					texts = append(texts, term.Text)
					if !contains(fixedTerms["origin"], term.Term) || term.Term == "other" && term.Text == "" {
						t.Errorf("%s: origin %+v", entry.ID, term)
					}
				}
				for _, term := range entry.Storage {
					texts = append(texts, term.Text)
					if !contains(fixedTerms["storage"], term.Term) || term.Term == "other" && term.Text == "" {
						t.Errorf("%s: storage %+v", entry.ID, term)
					}
				}
				for _, transfer := range entry.Transfer {
					texts = append(texts, transfer.Recipient, transfer.Data, transfer.Purpose)
					if !contains(fixedTerms["transfer"], transfer.Kind) || !contains(fixedTerms["location"], transfer.Location) ||
						!contains(fixedTerms["state"], transfer.State) || transfer.Recipient == "" || transfer.Data == "" || transfer.Purpose == "" {
						t.Errorf("%s: transfer %+v", entry.ID, transfer)
					}
				}
				if (entry.Retention.Kind == "period") != (entry.Retention.Value != nil && entry.Retention.Unit != nil && entry.Retention.From != "") {
					t.Errorf("%s: value, unit and reference point belong to a period only: %+v", entry.ID, entry.Retention)
				}
				if entry.Title == "" || entry.Purpose == "" || entry.Retention.Text == "" {
					t.Errorf("%s: title, purpose or retention text is empty", entry.ID)
				}
				for _, text := range texts {
					if strings.Contains(text, "⟦") || strings.Contains(text, "{") {
						t.Errorf("%s (%s) has an incomplete text: %q", entry.ID, lang, text)
					}
				}
			}
			for _, flag := range NoticeFlags {
				if report.Notices[flag] == nil {
					t.Errorf("notices lack the key %s", flag)
				}
			}
			if len(report.Notices) != len(NoticeFlags) {
				t.Errorf("notices have %d keys, want %d", len(report.Notices), len(NoticeFlags))
			}
		}
	}
}

// Every key of the machine-readable format is present, also when empty.
func TestReportKeepsEveryKey(t *testing.T) {
	raw, err := json.Marshal(Build(State{Language: i18n.English}, testHead, nil))
	if err != nil {
		t.Fatal(err)
	}
	var report map[string]any
	_ = json.Unmarshal(raw, &report)
	for _, key := range []string{"schema", "application", "kind", "version", "installation", "created", "scope", "categories", "notices"} {
		if _, ok := report[key]; !ok {
			t.Errorf("report lacks %s", key)
		}
	}
	for _, entry := range report["categories"].([]any) {
		category := entry.(map[string]any)
		for _, key := range []string{"id", "title", "type", "state", "persons", "fields", "purpose", "origin", "storage", "retention", "deletion", "access", "transfer", "flags", "note"} {
			value, ok := category[key]
			if !ok || value == nil {
				t.Errorf("%v lacks %s", category["id"], key)
			}
		}
		retention := category["retention"].(map[string]any)
		for _, key := range []string{"kind", "value", "unit", "from", "from_text", "setting", "text"} {
			if _, ok := retention[key]; !ok {
				t.Errorf("%v: retention lacks %s", category["id"], key)
			}
		}
	}
}

// Periods come from the settings; a period set to permanent is reported as
// such and listed under the notices.
func TestRetentionFollowsTheSettings(t *testing.T) {
	state := fullState(i18n.English)
	audit := category(t, Build(state, testHead, nil), "audit")
	if audit.Retention.Kind != "period" || audit.Retention.Value == nil || *audit.Retention.Value != 365 ||
		*audit.Retention.Unit != "days" || audit.Retention.From != "created" || audit.Retention.Setting == "" ||
		!strings.Contains(audit.Retention.Text, "365 days") || contains(audit.Flags, FlagForever) {
		t.Fatalf("audit retention does not follow the setting: %+v %v", audit.Retention, audit.Flags)
	}

	state.AuditDays = 0
	report := Build(state, testHead, nil)
	audit = category(t, report, "audit")
	if audit.Retention.Kind != "forever" || audit.Retention.Value != nil || !contains(audit.Flags, FlagForever) ||
		!contains(report.Notices[FlagForever], "audit") {
		t.Fatalf("a permanent period is not reported as such: %+v %v", audit.Retention, report.Notices)
	}
}

// What is switched off stays in the report and says so; a recipient appears
// once it is set up.
func TestStateAndTransfers(t *testing.T) {
	off := Build(State{Language: i18n.English}, testHead, nil)
	authLog := category(t, off, "auth_log")
	if authLog.State != "disabled" || !contains(authLog.Flags, FlagDisabled) || !contains(off.Notices[FlagDisabled], "auth_log") {
		t.Fatalf("the switched-off sign-in log is not reported: %+v", authLog)
	}
	if len(category(t, off, "mail_log").Transfer) != 0 || len(category(t, off, "accounts").Transfer) != 0 ||
		len(category(t, off, "federation").Transfer) != 0 {
		t.Fatal("recipients appear although nothing is set up")
	}

	on := Build(fullState(i18n.English), testHead, nil)
	if category(t, on, "auth_log").State != "active" {
		t.Fatal("the sign-in log is switched on")
	}
	mail := category(t, on, "mail_log").Transfer
	if len(mail) != 1 || mail[0].Recipient != "mail.example.org" || mail[0].Kind != "mail_service" || mail[0].State != "active" {
		t.Fatalf("mail delivery: %+v", mail)
	}
	if !contains(on.Notices[FlagThirdParty], "mail_log") || !contains(on.Notices[FlagThirdParty], "accounts") {
		t.Fatalf("disclosure to third parties is not listed: %v", on.Notices)
	}
	dns := category(t, on, "dns_content")
	if len(dns.Transfer) != 2 || dns.Transfer[0].Location != "operator" || dns.Access[len(dns.Access)-1] != "Operator of the server" {
		t.Fatalf("dns content: %+v", dns)
	}

	state := fullState(i18n.English)
	state.MailMode = "simulation"
	state.SSOEnabled = false
	paused := Build(state, testHead, nil)
	if category(t, paused, "mail_log").Transfer[0].State != "disabled" || category(t, paused, "accounts").Transfer[0].State != "disabled" ||
		contains(paused.Notices[FlagThirdParty], "mail_sender") {
		t.Fatal("a recipient that is set up but switched off must be listed as switched off")
	}

	unclassified := Build(State{Language: i18n.English}, testHead, []string{"users.shoe_size"})
	if !contains(unclassified.Notices[FlagUnclassified], "users.shoe_size") {
		t.Fatal("unclassified columns are not listed")
	}
}

// The Markdown export shows what the structure holds, in the fixed order.
func TestMarkdownMatchesTheStructure(t *testing.T) {
	for _, lang := range i18n.Languages() {
		report := Build(fullState(lang), testHead, nil)
		text := Markdown(lang, report)
		position := 0
		next := func(want string) {
			t.Helper()
			at := strings.Index(text[position:], want)
			if at < 0 {
				t.Fatalf("%s: %q is missing or out of order", lang, want)
			}
			position += at + len(want)
		}
		next("# " + i18n.TL(lang, "privacy.report.title"))
		next(report.Application)
		next(report.Version)
		next(report.Installation)
		next(report.Created)
		next("privacy-report/1")
		next("## " + i18n.TL(lang, "privacy.head.scope"))
		next(report.Scope)
		for _, entry := range report.Categories {
			next("### " + entry.Title)
			for _, person := range entry.Persons {
				next(person)
			}
			for _, field := range entry.Fields {
				next(field.Name)
			}
			next(entry.Purpose)
			next(entry.Retention.Text)
			for _, access := range entry.Access {
				next(access)
			}
			for _, transfer := range entry.Transfer {
				next(transfer.Recipient)
			}
			if entry.Note != "" {
				next(entry.Note)
			}
		}
		next("## " + i18n.TL(lang, "privacy.notices.title"))
		if strings.Contains(text, "⟦") {
			t.Fatalf("%s: the export contains a missing text", lang)
		}
	}

	empty := Markdown(i18n.English, Report{Schema: Schema, Kind: "application", Notices: map[string][]string{}})
	if !strings.HasSuffix(strings.TrimSpace(empty), "None") {
		t.Fatalf("an empty part must say so: %q", empty)
	}
}

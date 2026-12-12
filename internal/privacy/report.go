package privacy

import (
	"sort"
	"strings"
	"time"

	"zoneforge/internal/i18n"
)

// Schema is the version of the structure every report names.
const Schema = "privacy-report/1"

// State carries the current settings the report depends on.
type State struct {
	// Language is the language the report is written in.
	Language i18n.Lang

	AuditDays         int
	LoginDays         int
	OperationsDays    int
	SnapshotDays      int
	RegistrationDays  int
	IdempotencyDays   int
	MailRetentionDays int
	RDAPCacheHours    int

	MailMode       string
	MailTransport  string
	MailConfigured bool
	// MailRecipient names where messages are handed to, as configured.
	MailRecipient string

	SSOConfigured      bool
	SSOEnabled         bool
	SSOProvider        string
	SSOOrphanDelete    bool
	SSOOrphanDays      int
	SSOMaxSessionHours int

	AuthLogEnabled        bool
	FederationConnections int
	WebhookTargets        int
}

// Field is one data field with its marks.
type Field struct {
	Name  string   `json:"name"`
	Flags []string `json:"flags"`
}

// Term is a fixed term with an optional explaining text.
type Term struct {
	Term string `json:"term"`
	Text string `json:"text"`
}

// Retention says how long a category is kept. Value and Unit are set for a
// period only.
type Retention struct {
	Kind     string  `json:"kind"`
	Value    *int    `json:"value"`
	Unit     *string `json:"unit"`
	From     string  `json:"from"`
	FromText string  `json:"from_text"`
	Setting  string  `json:"setting"`
	Text     string  `json:"text"`
}

// Transfer is one recipient data is handed to.
type Transfer struct {
	Recipient string `json:"recipient"`
	Kind      string `json:"kind"`
	Data      string `json:"data"`
	Purpose   string `json:"purpose"`
	Location  string `json:"location"`
	Country   string `json:"country"`
	State     string `json:"state"`
}

// Category is one category of data with its fifteen statements.
type Category struct {
	ID        string     `json:"id"`
	Title     string     `json:"title"`
	Type      string     `json:"type"`
	State     string     `json:"state"`
	Persons   []string   `json:"persons"`
	Fields    []Field    `json:"fields"`
	Purpose   string     `json:"purpose"`
	Origin    []Term     `json:"origin"`
	Storage   []Term     `json:"storage"`
	Retention Retention  `json:"retention"`
	Deletion  Term       `json:"deletion"`
	Access    []string   `json:"access"`
	Transfer  []Transfer `json:"transfer"`
	Flags     []string   `json:"flags"`
	Note      string     `json:"note"`
}

// Report is the privacy report of one instance.
type Report struct {
	Schema       string              `json:"schema"`
	Application  string              `json:"application"`
	Kind         string              `json:"kind"`
	Version      string              `json:"version"`
	Installation string              `json:"installation"`
	Created      string              `json:"created"`
	Scope        string              `json:"scope"`
	Categories   []Category          `json:"categories"`
	Notices      map[string][]string `json:"notices"`
}

// Head names the instance a report is built for.
type Head struct {
	Application  string
	Version      string
	Installation string
	Created      time.Time
}

func (s State) t(key string, params ...map[string]any) string {
	if len(params) == 0 {
		return i18n.TL(s.Language, key)
	}
	return i18n.TL(s.Language, key, i18n.P(params[0]))
}

// daysText describes a retention set in the settings, naming where.
func (s State) daysText(days int, setting string) string {
	if days <= 0 {
		return s.t("privacy.retention.unlimited_setting", map[string]any{"setting": s.t(setting)})
	}
	return s.t("privacy.retention.days_setting", map[string]any{"days": days, "setting": s.t(setting)})
}

// days builds the retention of a period that is set in the settings. Zero
// days keep the data permanently.
func (s State) days(days int, from, setting string) Retention {
	r := Retention{Kind: "forever", Setting: s.t(setting), Text: s.daysText(days, setting)}
	if days > 0 {
		unit := "days"
		r.Kind, r.Value, r.Unit, r.From = "period", &days, &unit, from
	}
	return r
}

func activeIf(active bool) string {
	if active {
		return "active"
	}
	return "disabled"
}

// mailTransfer lists the delivery route of mail once one is set up.
func mailTransfer(s State) []Transfer {
	if !s.MailConfigured {
		return nil
	}
	recipient := s.MailRecipient
	switch s.MailTransport {
	case "m365_app":
		recipient = s.t("privacy.mail.recipient_m365")
	case "ms_account":
		recipient = s.t("privacy.mail.recipient_ms_account")
	}
	if recipient == "" {
		recipient = s.t("privacy.mail.recipient_smtp")
	}
	return []Transfer{{
		Recipient: recipient, Kind: "mail_service",
		Data: s.t("privacy.mail.transfer_data"), Purpose: s.t("privacy.mail.transfer_purpose"),
		Location: "unknown", State: activeIf(s.MailMode == "live"),
	}}
}

// serverSide are the storage terms that give the operator of the server
// technical access.
var serverSide = map[string]bool{"database": true, "files": true, "log_file": true, "stdout": true}

// Build creates the report from the registry and the current state.
// unclassified names tables and columns without a privacy decision; in a
// delivered version it is empty.
func Build(state State, head Head, unclassified []string) Report {
	report := Report{
		Schema:       Schema,
		Application:  head.Application,
		Kind:         "application",
		Version:      head.Version,
		Installation: head.Installation,
		Created:      head.Created.Format(time.RFC3339),
		Scope:        state.t("privacy.report.scope"),
		Categories:   make([]Category, 0, len(Registry)),
		Notices:      map[string][]string{},
	}
	for _, flag := range NoticeFlags {
		report.Notices[flag] = []string{}
	}
	report.Notices[FlagUnclassified] = append(report.Notices[FlagUnclassified], unclassified...)

	for _, entry := range Registry {
		report.Categories = append(report.Categories, buildCategory(state, entry))
	}
	order := map[string]int{}
	for i, name := range Types {
		order[name] = i
	}
	sort.SliceStable(report.Categories, func(a, b int) bool {
		return order[report.Categories[a].Type] < order[report.Categories[b].Type]
	})
	for _, category := range report.Categories {
		for _, flag := range category.Flags {
			if _, notice := report.Notices[flag]; notice {
				report.Notices[flag] = append(report.Notices[flag], category.ID)
			}
		}
	}
	return report
}

func buildCategory(state State, entry Entry) Category {
	category := Category{
		ID: entry.ID, Title: state.t(entry.Title), Type: entry.Type, State: "active",
		Persons: []string{}, Fields: []Field{}, Purpose: state.t(entry.Purpose),
		Origin: []Term{}, Storage: []Term{}, Access: []string{}, Transfer: []Transfer{}, Flags: []string{},
	}
	if entry.Disabled != nil && entry.Disabled(state) {
		category.State = "disabled"
	}
	set := map[string]bool{}
	for _, person := range entry.Persons {
		category.Persons = append(category.Persons, state.t(person))
	}
	for _, field := range entry.Fields {
		flags := append([]string{}, field.flags...)
		category.Fields = append(category.Fields, Field{Name: state.t("privacy.field." + field.name), Flags: flags})
		for _, flag := range flags {
			set[flag] = true
		}
	}
	term := func(def termDef) Term {
		out := Term{Term: def.term}
		if def.text != "" {
			out.Text = state.t(def.text)
		}
		return out
	}
	operator := false
	for _, def := range entry.Origin {
		category.Origin = append(category.Origin, term(def))
	}
	for _, def := range entry.Storage {
		category.Storage = append(category.Storage, term(def))
		operator = operator || serverSide[def.term]
	}
	category.Retention = entry.Retention(state)
	category.Deletion = term(entry.Deletion)
	for _, access := range entry.Access {
		if access == accessOperator {
			operator = true
			continue
		}
		category.Access = append(category.Access, state.t(access))
	}
	// Whoever runs the server can always reach what is stored on it.
	if operator {
		category.Access = append(category.Access, state.t(accessOperator))
	}
	if entry.Transfer != nil {
		category.Transfer = append(category.Transfer, entry.Transfer(state)...)
	}
	if entry.Note != "" {
		category.Note = state.t(entry.Note)
	}

	if category.Retention.Kind == "forever" || category.Deletion.Term == "none" {
		set[FlagForever] = true
	}
	if category.Retention.Kind == "environment" || category.Deletion.Term == "environment" {
		set[FlagEnvironment] = true
	}
	for _, transfer := range category.Transfer {
		if transfer.State != "active" {
			continue
		}
		if transfer.Kind != "own_application" && transfer.Location != "operator" {
			set[FlagThirdParty] = true
		}
		if transfer.Location == "third_country" {
			set[FlagThirdCountry] = true
		}
	}
	if category.State == "disabled" {
		set[FlagDisabled] = true
	}
	for _, flag := range Flags {
		if set[flag] {
			category.Flags = append(category.Flags, flag)
		}
	}
	return category
}

// Markdown renders the report for the export. Structure, order and labels are
// the same in every application, so reports can be merged.
func Markdown(lang i18n.Lang, report Report) string {
	t := func(key string, params ...i18n.P) string { return i18n.TL(lang, key, params...) }
	var b strings.Builder
	line := func(label, value string) {
		b.WriteString("- **" + label + ":** " + oneLine(value) + "\n")
	}

	b.WriteString("# " + t("privacy.report.title") + "\n\n")
	line(t("privacy.head.application"), report.Application)
	line(t("privacy.head.kind"), t("privacy.kind."+report.Kind))
	line(t("privacy.head.version"), report.Version)
	line(t("privacy.head.installation"), report.Installation)
	line(t("privacy.head.created"), report.Created)
	line(t("privacy.head.schema"), report.Schema)
	b.WriteString("\n## " + t("privacy.head.scope") + "\n\n" + oneLine(report.Scope) + "\n")

	titles := map[string]string{}
	for _, name := range Types {
		wrote := false
		for _, category := range report.Categories {
			titles[category.ID] = category.Title
			if category.Type != name {
				continue
			}
			if !wrote {
				b.WriteString("\n## " + t("privacy.type."+name) + "\n")
				wrote = true
			}
			b.WriteString("\n### " + oneLine(category.Title) + "\n\n")
			line(t("privacy.label.flags"), orNone(t, flagLabels(t, category.Flags)))
			line(t("privacy.label.persons"), orNone(t, strings.Join(category.Persons, ", ")))
			line(t("privacy.label.fields"), orNone(t, FieldsText(t, category.Fields)))
			line(t("privacy.label.purpose"), category.Purpose)
			line(t("privacy.label.origin"), orNone(t, TermsText(t, "privacy.origin_term.", category.Origin)))
			line(t("privacy.label.storage"), orNone(t, TermsText(t, "privacy.storage_term.", category.Storage)))
			line(t("privacy.label.retention"), category.Retention.Text)
			line(t("privacy.label.deletion"), TermsText(t, "privacy.deletion_term.", []Term{category.Deletion}))
			line(t("privacy.label.access"), orNone(t, strings.Join(category.Access, ", ")))
			line(t("privacy.label.transfer"), orNone(t, TransfersText(t, category.Transfer)))
			if category.Note != "" {
				line(t("privacy.label.note"), category.Note)
			}
		}
	}

	b.WriteString("\n## " + t("privacy.notices.title") + "\n\n")
	any := false
	for _, flag := range NoticeFlags {
		ids := report.Notices[flag]
		if len(ids) == 0 {
			continue
		}
		names := make([]string, 0, len(ids))
		for _, id := range ids {
			if title, ok := titles[id]; ok && flag != FlagUnclassified {
				names = append(names, title)
			} else {
				names = append(names, id)
			}
		}
		line(t("privacy.flag."+flag), strings.Join(names, ", "))
		any = true
	}
	if !any {
		b.WriteString(t("privacy.none") + "\n")
	}
	return b.String()
}

type translate func(key string, params ...i18n.P) string

func orNone(t translate, value string) string {
	if value == "" {
		return t("privacy.none")
	}
	return value
}

func flagLabels(t translate, flags []string) string {
	labels := make([]string, 0, len(flags))
	for _, flag := range flags {
		labels = append(labels, t("privacy.flag."+flag))
	}
	return strings.Join(labels, ", ")
}

// FieldsText joins data fields with "; " and names their marks in brackets.
func FieldsText(t translate, fields []Field) string {
	parts := make([]string, 0, len(fields))
	for _, field := range fields {
		text := field.Name
		if len(field.Flags) > 0 {
			text += " (" + flagLabels(t, field.Flags) + ")"
		}
		parts = append(parts, text)
	}
	return strings.Join(parts, "; ")
}

// TermsText shows fixed terms by their label, followed by their text.
func TermsText(t translate, prefix string, terms []Term) string {
	parts := make([]string, 0, len(terms))
	for _, term := range terms {
		text := t(prefix + term.Term)
		if term.Text != "" {
			text += " – " + term.Text
		}
		parts = append(parts, text)
	}
	return strings.Join(parts, ", ")
}

// TransfersText shows every recipient as "recipient (kind, location): data –
// purpose".
func TransfersText(t translate, transfers []Transfer) string {
	parts := make([]string, 0, len(transfers))
	for _, transfer := range transfers {
		location := t("privacy.location." + transfer.Location)
		if transfer.Location == "third_country" && transfer.Country != "" {
			location += ": " + transfer.Country
		}
		details := []string{t("privacy.transfer_kind." + transfer.Kind), location}
		if transfer.State == "disabled" {
			details = append(details, t("privacy.state.disabled"))
		}
		parts = append(parts, transfer.Recipient+" ("+strings.Join(details, ", ")+"): "+transfer.Data+" – "+transfer.Purpose)
	}
	return strings.Join(parts, "; ")
}

// oneLine keeps a value on one line of the list.
func oneLine(value string) string {
	return strings.ReplaceAll(strings.ReplaceAll(value, "\r", ""), "\n", " ")
}

// Unclassified compares a database schema with the registry and returns the
// columns that are neither covered by a category nor listed as not personal.
func Unclassified(schema map[string][]string) []string {
	covers := func(columns map[string][]string, table, column string) bool {
		for _, candidate := range columns[table] {
			if candidate == "*" || candidate == column {
				return true
			}
		}
		return false
	}
	var missing []string
	for table, columns := range schema {
		for _, column := range columns {
			classified := covers(NotPersonal, table, column)
			for _, entry := range Registry {
				classified = classified || covers(entry.Tables, table, column)
			}
			if !classified {
				missing = append(missing, table+"."+column)
			}
		}
	}
	sort.Strings(missing)
	return missing
}

package sso

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"zoneforge/internal/i18n"
	"zoneforge/internal/users"
)

// The directory: which groups and roles exist at the identity provider.
//
// Signing in tells Zoneforge only what one person holds. To let an
// administrator pick from everything there is - instead of typing a path and
// hoping it is spelled right - the provider's administration interface has to
// be asked. That needs rights the sign-in does not need, so it is a separate
// switch, and everything else works without it.
//
// It is read with the service account of the client that is configured
// anyway. Nothing is ever written, and no person's data is requested: only
// groups, roles and the client's own roles.
//
// Reading the directory has a second use. It reports the provider's own
// identifier for every group and role. An assignment that carries this
// identifier follows a rename or a move at the provider instead of silently
// matching nobody afterwards.
//
// OpenID Connect itself has no way to list groups or roles, so this is the
// business of the provider profile: Keycloak's administration interface or
// Microsoft Graph. A generic provider has no directory.

const (
	// SourceDirectory marks a value read from the provider's directory.
	SourceDirectory = "directory"
	// SourceSeen marks a value that was reported at somebody's sign-in.
	SourceSeen = "seen"

	// directoryFresh is how long a reading serves the interface.
	directoryFresh = time.Minute
	// directoryStale is how old a reading may be before a sign-in looks again.
	directoryStale = 2 * time.Minute
	// directoryRetry keeps a provider that does not answer from being asked at
	// every sign-in.
	directoryRetry = time.Minute

	directoryPageSize = 200
	directoryMaxItems = 10000
	directoryMaxDepth = 16
	directoryMaxBody  = 8 << 20
)

// DirectoryEntry is one group or role an assignment can name.
type DirectoryEntry struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
	// ID is the provider's identifier; empty for values only seen at sign-ins.
	ID     string `json:"id"`
	Source string `json:"source"`
}

// DirectoryKindStatus says how reading one kind of entry went.
type DirectoryKindStatus struct {
	Read  bool   `json:"read"`
	Count int    `json:"count"`
	Error string `json:"error,omitempty"`
}

// DirectoryStatus is what the settings page shows about the directory.
type DirectoryStatus struct {
	Enabled bool `json:"enabled"`
	// Supported is false for a provider whose directory cannot be read.
	Supported   bool                `json:"supported"`
	FetchedAt   string              `json:"fetched_at,omitempty"`
	Error       string              `json:"error,omitempty"`
	Groups      DirectoryKindStatus `json:"groups"`
	Roles       DirectoryKindStatus `json:"roles"`
	ClientRoles DirectoryKindStatus `json:"client_roles"`
}

// Directory is the list the interface offers, together with where it came
// from.
type Directory struct {
	Entries []DirectoryEntry `json:"entries"`
	Status  DirectoryStatus  `json:"status"`
}

// LinkChange describes what a look at the directory changed about an
// assignment. Used for the audit trail.
type LinkChange struct {
	GroupID  string
	Kind     string
	Previous string
	Current  string
	// Missing is set when the provider no longer knows the assignment's
	// identifier; Restored when it knows it again.
	Missing  bool
	Restored bool
}

type directorySnapshot struct {
	issuer    string
	clientID  string
	entries   []DirectoryEntry
	status    DirectoryStatus
	fetchedAt time.Time
	attemptAt time.Time
	// failed is set when the last attempt got no reading at all.
	failed bool
	// asked holds what people reported that this reading does not contain and
	// that was already looked for once.
	asked map[string]bool
}

func (s *Service) dropDirectory() {
	s.dirMu.Lock()
	s.directory = nil
	s.dirMu.Unlock()
}

func (s *Service) currentDirectory(cfg Config) *directorySnapshot {
	s.dirMu.Lock()
	defer s.dirMu.Unlock()
	if s.directory == nil || s.directory.issuer != cfg.Issuer || s.directory.clientID != cfg.ClientID {
		return nil
	}
	return s.directory
}

// Directory returns what an assignment can name: the provider's directory if
// it is switched on and readable, completed by the values seen at sign-ins.
// Group paths outside the configured stem are left out - they can never match.
func (s *Service) Directory(ctx context.Context, refresh bool) (Directory, error) {
	cfg, err := s.Config(ctx)
	if err != nil {
		return Directory{}, err
	}

	result := Directory{Entries: []DirectoryEntry{}}
	result.Status.Enabled = cfg.DirectoryEnabled
	result.Status.Supported = DirectorySupported(cfg)

	if cfg.DirectoryEnabled {
		maxAge := directoryFresh
		if refresh {
			maxAge = 0
		}
		if snapshot := s.readDirectory(ctx, cfg, maxAge, 20*time.Second); snapshot != nil {
			result.Status = snapshot.status
			result.Entries = append(result.Entries, snapshot.entries...)
		}
	}

	// What was reported at sign-ins fills the gaps: the kinds the directory
	// could not be read for. Where it was read it is the whole truth - a name
	// somebody brought along last month may have been renamed since.
	seen, err := s.knownValues(ctx)
	if err != nil {
		return Directory{}, err
	}
	read := map[string]bool{
		users.LinkGroup:      result.Status.Groups.Read,
		users.LinkRole:       result.Status.Roles.Read,
		users.LinkClientRole: result.Status.ClientRoles.Read,
	}
	known := map[string]bool{}
	for _, entry := range result.Entries {
		known[entryKey(entry.Kind, entry.Value)] = true
	}
	for _, entry := range seen {
		if !read[entry.Kind] && !known[entryKey(entry.Kind, entry.Value)] {
			result.Entries = append(result.Entries, entry)
		}
	}

	filtered := result.Entries[:0]
	for _, entry := range result.Entries {
		if entry.Kind == users.LinkGroup && cfg.Provider != ProviderEntra &&
			!users.GroupPathWithin(entry.Value, cfg.GroupsBase) {
			continue
		}
		filtered = append(filtered, entry)
	}
	result.Entries = filtered

	sort.SliceStable(result.Entries, func(i, j int) bool {
		a, b := result.Entries[i], result.Entries[j]
		if a.Kind != b.Kind {
			return kindOrder(a.Kind) < kindOrder(b.Kind)
		}
		return strings.ToLower(a.Value) < strings.ToLower(b.Value)
	})
	return result, nil
}

func kindOrder(kind string) int {
	switch kind {
	case users.LinkGroup:
		return 0
	case users.LinkRole:
		return 1
	}
	return 2
}

// entryKey mirrors how assignments are compared: group paths without regard
// to case, role names exactly.
func entryKey(kind, value string) string {
	if kind == users.LinkGroup {
		return kind + "\x00" + strings.ToLower(users.NormalizeGroupPath(value))
	}
	return kind + "\x00" + strings.TrimSpace(value)
}

// refreshDirectoryIfStale looks at the directory before an account is brought
// in line with the provider, unless that happened a moment ago. It never
// fails a sign-in: without a fresh reading the assignments are compared as
// they are stored.
func (s *Service) refreshDirectoryIfStale(ctx context.Context, cfg Config) {
	if !cfg.DirectoryEnabled {
		return
	}
	s.readDirectory(ctx, cfg, directoryStale, 6*time.Second)
}

// refreshDirectoryIfUnknown looks again when a person reports a group or role
// that the last reading does not contain. That is the sign of a rename or a
// new entry at the provider since then - exactly the moment an assignment
// with an identifier has to follow, or the person would be turned away.
//
// A value that is still unknown after that look is not asked about again
// until the next regular reading. Otherwise a person holding something the
// service account cannot see would cause a reading at every check.
func (s *Service) refreshDirectoryIfUnknown(ctx context.Context, cfg Config, reported users.ExternalMembership) {
	if !cfg.DirectoryEnabled {
		return
	}
	groups, roles, clientRoles := reported.Groups, reported.Roles, reported.ClientRoles
	current := s.currentDirectory(cfg)
	if current == nil || current.fetchedAt.IsZero() {
		return
	}

	known := map[string]bool{}
	for _, entry := range current.entries {
		known[entryKey(entry.Kind, entry.Value)] = true
	}
	var unknown []string
	collect := func(read bool, kind string, values []string) {
		if !read {
			return
		}
		for _, value := range values {
			if key := entryKey(kind, value); !known[key] && !current.asked[key] {
				unknown = append(unknown, key)
			}
		}
	}
	collect(current.status.Groups.Read, users.LinkGroup, groups)
	if current.status.Groups.Read && len(reported.GroupIDs) > 0 {
		// Groups reported by identifier are looked up by identifier.
		ids := map[string]bool{}
		for _, entry := range current.entries {
			if entry.Kind == users.LinkGroup {
				ids[strings.ToLower(entry.ID)] = true
			}
		}
		for _, id := range reported.GroupIDs {
			if key := "group-id\x00" + strings.ToLower(id); !ids[strings.ToLower(id)] && !current.asked[key] {
				unknown = append(unknown, key)
			}
		}
	}
	collect(current.status.Roles.Read, users.LinkRole, roles)
	collect(current.status.ClientRoles.Read, users.LinkClientRole, clientRoles)
	if len(unknown) == 0 {
		return
	}

	fresh := s.fetchAndStore(ctx, cfg, current, 6*time.Second, false)

	s.dirMu.Lock()
	defer s.dirMu.Unlock()
	if fresh == nil || s.directory != fresh {
		return
	}
	asked := map[string]bool{}
	for key := range current.asked {
		asked[key] = true
	}
	for _, key := range unknown {
		asked[key] = true
	}
	updated := *fresh
	updated.asked = asked
	s.directory = &updated
}

// readDirectory returns a reading no older than maxAge, fetching one if
// needed. maxAge zero is an administrator asking explicitly.
func (s *Service) readDirectory(ctx context.Context, cfg Config, maxAge, timeout time.Duration) *directorySnapshot {
	current := s.currentDirectory(cfg)
	if current != nil && time.Since(current.fetchedAt) < maxAge {
		return current
	}
	return s.fetchAndStore(ctx, cfg, current, timeout, maxAge == 0)
}

// fetchAndStore reads the directory and makes the result the current reading.
// seen is the reading the caller decided on; if another caller replaced it in
// the meantime, that newer one is returned instead of asking twice.
//
// A failed attempt leaves the previous reading in place and reports the
// failure in its status. A provider that just failed to answer is not asked
// again at every sign-in - unless an administrator asks explicitly.
func (s *Service) fetchAndStore(ctx context.Context, cfg Config, seen *directorySnapshot, timeout time.Duration, explicit bool) *directorySnapshot {
	if seen != nil && seen.failed && !explicit && time.Since(seen.attemptAt) < directoryRetry {
		return seen
	}

	s.dirFetch.Lock()
	defer s.dirFetch.Unlock()
	if now := s.currentDirectory(cfg); now != nil && now != seen && !explicit {
		return now
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	fresh := s.fetchDirectory(ctx, cfg)
	fresh.attemptAt = time.Now()
	fresh.failed = fresh.status.Error != ""

	if previous := s.currentDirectory(cfg); fresh.failed && previous != nil {
		// Keep offering what was read before; say that the last try failed.
		kept := *previous
		kept.attemptAt, kept.failed = fresh.attemptAt, true
		kept.status.Error = fresh.status.Error
		fresh = &kept
	}

	s.dirMu.Lock()
	s.directory = fresh
	s.dirMu.Unlock()
	return fresh
}

// DirectorySupported reports whether the groups and roles of this provider
// can be listed.
func DirectorySupported(cfg Config) bool {
	switch cfg.Provider {
	case ProviderKeycloak:
		_, ok := keycloakAdminBase(cfg.Issuer)
		return ok
	case ProviderEntra:
		return EntraTenant(cfg.Issuer) != ""
	}
	return false
}

// keycloakAdminBase derives the address of the administration interface from
// the issuer: …/realms/<realm> becomes …/admin/realms/<realm>.
func keycloakAdminBase(issuer string) (string, bool) {
	issuer = strings.TrimRight(strings.TrimSpace(issuer), "/")
	index := strings.LastIndex(issuer, "/realms/")
	if index < 0 {
		return "", false
	}
	realm := issuer[index+len("/realms/"):]
	if realm == "" || strings.Contains(realm, "/") {
		return "", false
	}
	return issuer[:index] + "/admin/realms/" + realm, true
}

type directoryClient struct {
	http  *http.Client
	token string
	base  string
}

type statusError struct{ code int }

func (e *statusError) Error() string { return fmt.Sprintf("status %d", e.code) }

func (c *directoryClient) get(ctx context.Context, path string, query url.Values, out any) error {
	target := c.base + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, directoryMaxBody+1))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return &statusError{code: resp.StatusCode}
	}
	if len(body) > directoryMaxBody {
		return errors.New("answer too large")
	}
	return json.Unmarshal(body, out)
}

// pages reads a list that the provider hands out in pieces.
func pages[T any](ctx context.Context, c *directoryClient, path string, query url.Values, each func(T) bool) error {
	for first := 0; first < directoryMaxItems; first += directoryPageSize {
		params := url.Values{}
		for key, values := range query {
			params[key] = values
		}
		params.Set("first", fmt.Sprint(first))
		params.Set("max", fmt.Sprint(directoryPageSize))

		var page []T
		if err := c.get(ctx, path, params, &page); err != nil {
			return err
		}
		for _, item := range page {
			if !each(item) {
				return nil
			}
		}
		if len(page) < directoryPageSize {
			return nil
		}
	}
	return nil
}

type directoryGroup struct {
	ID            string           `json:"id"`
	Name          string           `json:"name"`
	Path          string           `json:"path"`
	SubGroupCount int              `json:"subGroupCount"`
	SubGroups     []directoryGroup `json:"subGroups"`
}

type directoryRole struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// directoryBackend is the part of a provider profile that reads its
// directory. Nothing in it writes.
type directoryBackend interface {
	// catalog reads groups and roles into the snapshot, each kind on its own:
	// the rights for them differ, and one that is refused must not hide the
	// others.
	catalog(ctx context.Context, cfg Config, snapshot *directorySnapshot)
	// lookupGroup asks for one group by its identifier. answered is false
	// when the provider gave no definite answer.
	lookupGroup(ctx context.Context, id string) (entry DirectoryEntry, exists, answered bool)
	// personExists asks whether the provider still knows a person.
	personExists(ctx context.Context, subject string) (exists, answered bool)
	// members lists the people who hold an entry of the directory.
	members(ctx context.Context, cfg Config, link users.ExternalLink) ([]DirectoryPerson, error)
}

// DirectoryPerson is a person as the provider's directory lists them.
type DirectoryPerson struct {
	Subject       string `json:"subject"`
	Username      string `json:"username"`
	DisplayName   string `json:"display_name"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Enabled       bool   `json:"enabled"`
}

// backend signs in with the client's own account and returns the reader for
// the provider's directory. message is set when that is not possible.
func (s *Service) backend(ctx context.Context, cfg Config) (backend directoryBackend, message string) {
	if !DirectorySupported(cfg) {
		return nil, i18n.TC(ctx, "sso.directory.unsupported")
	}
	handle, err := s.handle(ctx, cfg)
	if err != nil {
		return nil, discoveryMessage(ctx, err)
	}
	if !cfg.ClientSecretSet {
		return nil, i18n.TC(ctx, "sso.check.client_secret_missing")
	}
	token, err := s.directoryToken(ctx, cfg, handle)
	if err != nil {
		return nil, serviceAccountMessage(ctx, err)
	}

	if cfg.Provider == ProviderEntra {
		return &entraDirectory{
			client: &directoryClient{http: handle.client, token: token.AccessToken, base: s.graph()},
			log:    s.log,
		}, ""
	}
	base, _ := keycloakAdminBase(cfg.Issuer)
	return &keycloakDirectory{
		client: &directoryClient{http: handle.client, token: token.AccessToken, base: base},
		log:    s.log, internalIDs: map[string]string{},
	}, ""
}

// keycloakAdminScope is the client scope that addresses a token to Keycloak's
// administration interface.
const keycloakAdminScope = "kc-admin-api"

// directoryToken signs in with the client's own account for reading the
// directory.
//
// Keycloak is first asked for a token that is addressed to its administration
// interface. Whether that scope exists and is assigned as default, as
// optional, or not at all differs between versions and installations; where
// asking for it is refused, the plain token is used, which is what older
// versions expect.
func (s *Service) directoryToken(ctx context.Context, cfg Config, handle *providerHandle) (*oauth2.Token, error) {
	if cfg.Provider != ProviderKeycloak {
		return s.serviceToken(ctx, cfg, handle, serviceScopes(cfg)...)
	}
	token, err := s.serviceToken(ctx, cfg, handle, keycloakAdminScope)
	var retrieve *oauth2.RetrieveError
	if errors.As(err, &retrieve) && retrieve.ErrorCode == "invalid_scope" {
		return s.serviceToken(ctx, cfg, handle)
	}
	return token, err
}

// fetchDirectory reads the provider's groups and roles and brings the stored
// assignments in line with them.
func (s *Service) fetchDirectory(ctx context.Context, cfg Config) *directorySnapshot {
	snapshot := &directorySnapshot{issuer: cfg.Issuer, clientID: cfg.ClientID, entries: []DirectoryEntry{}}
	snapshot.status.Enabled = true
	snapshot.status.Supported = DirectorySupported(cfg)

	backend, message := s.backend(ctx, cfg)
	if backend == nil {
		snapshot.status.Error = message
		return snapshot
	}

	snapshot.fetchedAt = time.Now()
	snapshot.status.FetchedAt = formatTime(snapshot.fetchedAt)
	backend.catalog(ctx, cfg, snapshot)
	s.reconcileLinks(ctx, cfg, backend, snapshot)
	return snapshot
}

// kindStatus turns the answer to one kind of entry into what the settings
// show. missing is the key of the text saying what the service account lacks
// when it was refused.
func kindStatus(ctx context.Context, count int, err error, missing string) DirectoryKindStatus {
	if err == nil {
		return DirectoryKindStatus{Read: true, Count: count}
	}
	var status *statusError
	if errors.As(err, &status) && status.code == http.StatusUnauthorized {
		// Not a missing right: the provider's directory turns the service
		// account's token away as a whole. Newer Keycloak versions only
		// accept tokens that are addressed to the administration interface,
		// which a client scope of its own adds.
		return DirectoryKindStatus{Error: i18n.TC(ctx, "sso.directory.token_rejected")}
	}
	if errors.As(err, &status) && status.code == http.StatusForbidden {
		return DirectoryKindStatus{Error: i18n.TC(ctx, missing)}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return DirectoryKindStatus{Error: i18n.TC(ctx, "sso.check.timeout")}
	}
	return DirectoryKindStatus{Error: i18n.TC(ctx, "sso.directory.not_readable", i18n.P{"reason": truncate(err.Error(), 160)})}
}

func serviceAccountMessage(ctx context.Context, err error) string {
	var retrieve *oauth2.RetrieveError
	if errors.As(err, &retrieve) {
		switch {
		case clientRefused(retrieve):
			return i18n.TC(ctx, "sso.check.client_rejected")
		case retrieve.ErrorCode == "unauthorized_client":
			return i18n.TC(ctx, "sso.directory.no_service_account")
		}
		return i18n.TC(ctx, "sso.directory.no_token", i18n.P{"reason": truncate(retrieve.ErrorCode, 80)})
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return i18n.TC(ctx, "sso.check.timeout")
	}
	return i18n.TC(ctx, "sso.check.unreachable", i18n.P{"reason": truncate(err.Error(), 160)})
}

// reconcileLinks brings the stored assignments in line with the directory.
//
//   - An assignment without an identifier takes the one of the entry it
//     names, so it follows from now on.
//   - An assignment whose identifier now carries another name is renamed.
//   - An assignment whose identifier is gone takes the identifier of an
//     entry with the same name, if there is one. Otherwise it is marked,
//     never removed.
//
// Only kinds that were read completely are judged. A refused or failed
// reading says nothing about what exists.
func (s *Service) reconcileLinks(ctx context.Context, cfg Config, backend directoryBackend, snapshot *directorySnapshot) {
	links, err := s.users.ExternalLinks(ctx)
	if err != nil || len(links) == 0 {
		return
	}

	read := map[string]bool{
		users.LinkGroup:      snapshot.status.Groups.Read,
		users.LinkRole:       snapshot.status.Roles.Read,
		users.LinkClientRole: snapshot.status.ClientRoles.Read,
	}
	byID := map[string]DirectoryEntry{}
	byValue := map[string]DirectoryEntry{}
	for _, entry := range snapshot.entries {
		byID[entry.Kind+"\x00"+entry.ID] = entry
		byValue[entryKey(entry.Kind, entry.Value)] = entry
	}

	for _, link := range links {
		if !read[link.Kind] {
			continue
		}

		update := users.ExternalLinkUpdate{
			ID: link.ID, Value: link.Value, ExternalID: link.ExternalID, Missing: link.Missing,
		}

		switch {
		case link.ExternalID == "":
			entry, ok := byValue[entryKey(link.Kind, link.Value)]
			if !ok && cfg.Provider == ProviderEntra && link.Kind == users.LinkGroup {
				// Typed in as the identifier itself, before there was a name.
				entry, ok = byID[link.Kind+"\x00"+strings.ToLower(strings.TrimPrefix(link.Value, "/"))]
			}
			if !ok {
				continue
			}
			update.ExternalID, update.Value = entry.ID, entry.Value

		default:
			entry, ok := byID[link.Kind+"\x00"+link.ExternalID]
			if !ok && link.Kind == users.LinkGroup {
				// Groups are read below the stem only. One that is not in the
				// reading may have been moved elsewhere rather than deleted.
				var answered bool
				entry, ok, answered = backend.lookupGroup(ctx, link.ExternalID)
				if !answered {
					continue
				}
			}
			switch replacement, replaced := byValue[entryKey(link.Kind, link.Value)]; {
			case ok:
				update.Value, update.Missing = entry.Value, false
			case replaced:
				// Deleted and created again under the same name, or a
				// directory restored from a backup: the name is what the
				// administrator assigned, so the new identifier takes over.
				update.ExternalID, update.Value, update.Missing = replacement.ID, replacement.Value, false
			default:
				update.Missing = true
			}
		}

		if update.Value == link.Value && update.ExternalID == link.ExternalID && update.Missing == link.Missing {
			continue
		}
		applied, err := s.users.UpdateExternalLink(ctx, update)
		if err != nil {
			s.log.Warn("updating an assignment from the directory failed",
				slog.String("group_id", link.GroupID), slog.String("error", err.Error()))
			continue
		}
		if !applied {
			continue
		}

		renamed := entryKey(link.Kind, update.Value) != entryKey(link.Kind, link.Value)
		if s.OnLinkChanged != nil && (renamed || update.Missing != link.Missing) {
			s.OnLinkChanged(ctx, LinkChange{
				GroupID: link.GroupID, Kind: link.Kind,
				Previous: link.Value, Current: update.Value,
				Missing:  update.Missing && !link.Missing,
				Restored: !update.Missing && link.Missing,
			})
		}
	}
}

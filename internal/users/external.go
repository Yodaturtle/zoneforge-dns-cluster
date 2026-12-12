package users

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"zoneforge/internal/db"
	"zoneforge/internal/i18n"
	"zoneforge/internal/ids"
	"zoneforge/internal/permissions"
)

// Accounts that belong to an external identity provider.
//
// The provider decides who the person is; Zoneforge decides what the person
// may do here. That split is the reason these accounts are ordinary rows in
// the users table: every existing rule about rights, groups, audit and
// federation applies to them without a second code path.

var (
	// ErrExternalManaged is returned when something tries to change a value
	// the identity provider owns.
	ErrExternalManaged = errors.New("this value is managed by the identity provider")
	// ErrExternalConflict means the provider reported an identity that cannot
	// be stored without overwriting somebody else's account.
	ErrExternalConflict = errors.New("an account with this username already exists")
	// ErrExternalLinkInvalid means an assignment names nothing usable.
	ErrExternalLinkInvalid = errors.New("invalid assignment")
)

// ExternalIdentity is what a successful sign-in at the provider yields.
type ExternalIdentity struct {
	Issuer        string
	Subject       string
	Username      string
	DisplayName   string
	Email         string
	EmailVerified bool
}

// ByExternalIdentity finds the account a provider identity is linked to.
func (s *Store) ByExternalIdentity(ctx context.Context, issuer, subject string) (*User, error) {
	if strings.TrimSpace(subject) == "" {
		return nil, ErrNotFound
	}
	return scanUser(s.db.QueryRowContext(ctx,
		"SELECT "+userColumns+" FROM users WHERE external_issuer = ? AND external_subject = ?",
		issuer, subject))
}

// LocalByEmail returns the one local account with this address. Two accounts
// sharing an address is not a match: guessing which one is meant would hand
// one person the other's rights.
func (s *Store) LocalByEmail(ctx context.Context, email string) (*User, error) {
	email = strings.TrimSpace(email)
	if email == "" {
		return nil, ErrNotFound
	}

	rows, err := s.db.QueryContext(ctx,
		"SELECT "+userColumns+" FROM users WHERE LOWER(email) = LOWER(?) AND auth_source = ? LIMIT 2",
		email, SourceLocal)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var found []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		found = append(found, u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(found) != 1 {
		return nil, ErrNotFound
	}
	return found[0], nil
}

// ExternalUsername turns the name a provider reports into one this instance
// accepts. Providers allow characters Zoneforge does not; replacing them is
// better than refusing the sign-in of somebody whose name contains a space.
func ExternalUsername(preferred, email, subject string) string {
	candidate := strings.TrimSpace(preferred)
	if candidate == "" {
		candidate = strings.TrimSpace(email)
	}
	if candidate == "" {
		candidate = "sso-" + subject
	}

	var b strings.Builder
	for _, r := range candidate {
		switch {
		case unicode.IsLetter(r), unicode.IsDigit(r), r == '.', r == '-', r == '_', r == '@':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	name := b.String()
	if len(name) > 64 {
		name = name[:64]
	}
	for len(name) < 2 {
		name += "_"
	}
	return name
}

// CreateExternal adds an account for a person who signed in at the provider
// for the first time. It has no password: the provider is the only way in.
func (s *Store) CreateExternal(ctx context.Context, identity ExternalIdentity) (*User, error) {
	username := ExternalUsername(identity.Username, identity.Email, identity.Subject)
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}
	// A provider may send something that is not an address; an account must
	// not fail to exist because of an optional field.
	email, err := ValidateEmail(identity.Email)
	if err != nil {
		email = ""
	}

	displayName := strings.TrimSpace(identity.DisplayName)
	if displayName == "" {
		displayName = username
	}

	now := db.Now()
	id := ids.New()
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO users (id, username, display_name, email, password_hash,
		                   is_global_admin, role, system_admin, global_zone_access,
		                   auth_source, external_issuer, external_subject, external_synced_at,
		                   created_at, updated_at)
		VALUES (?, ?, ?, ?, '', 0, ?, 0, 0, ?, ?, ?, ?, ?, ?)`,
		id, username, displayName, email, permissions.RoleViewer,
		SourceSSO, identity.Issuer, identity.Subject, now, now, now)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrExternalConflict
		}
		return nil, fmt.Errorf("creating external account: %w", err)
	}
	return s.ByID(ctx, id)
}

// LinkExternal hands an existing local account over to the provider. Its
// rights, group memberships and history stay as they are.
func (s *Store) LinkExternal(ctx context.Context, userID string, identity ExternalIdentity) error {
	result, err := s.db.ExecContext(ctx, `
		UPDATE users
		   SET auth_source = ?, external_issuer = ?, external_subject = ?,
		       external_synced_at = ?, updated_at = ?
		 WHERE id = ? AND auth_source = ?`,
		SourceSSO, identity.Issuer, identity.Subject, db.Now(), db.Now(), userID, SourceLocal)
	if err != nil {
		if isUniqueViolation(err) {
			return ErrExternalConflict
		}
		return err
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		return ErrNotFound
	}
	return nil
}

// UnlinkExternal turns an account back into a local one. It keeps its rights;
// memberships in groups that follow the provider are removed, because nothing
// would ever take them away again. Sessions end: they were granted on the
// provider's word.
//
// The account has no usable password afterwards unless it had one before it
// was linked - an administrator sets one.
func (s *Store) UnlinkExternal(ctx context.Context, userID string) error {
	return s.withSystemAdminInvariant(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `
			UPDATE users
			   SET auth_source = ?, external_issuer = '', external_subject = '',
			       external_synced_at = '', updated_at = ?
			 WHERE id = ? AND auth_source = ?`,
			SourceLocal, db.Now(), userID, SourceSSO)
		if err != nil {
			return err
		}
		if affected, _ := result.RowsAffected(); affected == 0 {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM group_members
			 WHERE user_id = ? AND group_id IN (SELECT group_id FROM group_external_links)`,
			userID); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ?", userID)
		return err
	})
}

// SyncExternalProfile copies what the provider says about the person. It
// reports whether anything changed.
//
// A username that is already taken by another account is not an error that
// should lock the person out: the old name stays and the caller is told.
func (s *Store) SyncExternalProfile(ctx context.Context, user *User, identity ExternalIdentity) (changed bool, usernameKept bool, err error) {
	username := ExternalUsername(identity.Username, identity.Email, identity.Subject)
	if strings.TrimSpace(identity.Username) == "" {
		// Not every provider reports a username on every call. Never replace a
		// real name with a generated one.
		username = user.Username
	}
	email, emailErr := ValidateEmail(identity.Email)
	if emailErr != nil || strings.TrimSpace(identity.Email) == "" {
		email = user.Email
	}
	displayName := strings.TrimSpace(identity.DisplayName)
	if displayName == "" {
		displayName = user.DisplayName
	}

	now := db.Now()
	if username == user.Username && email == user.Email && displayName == user.DisplayName {
		_, err = s.db.ExecContext(ctx,
			"UPDATE users SET external_synced_at = ? WHERE id = ?", now, user.ID)
		return false, false, err
	}

	_, err = s.db.ExecContext(ctx, `
		UPDATE users SET username = ?, display_name = ?, email = ?,
		                 external_synced_at = ?, updated_at = ?
		 WHERE id = ?`, username, displayName, email, now, now, user.ID)
	if err != nil && isUniqueViolation(err) {
		_, err = s.db.ExecContext(ctx, `
			UPDATE users SET display_name = ?, email = ?,
			                 external_synced_at = ?, updated_at = ?
			 WHERE id = ?`, displayName, email, now, now, user.ID)
		return err == nil, true, err
	}
	return err == nil, false, err
}

// The kinds of thing at the identity provider a group can follow.
const (
	// LinkGroup is a group path. Membership in the group at the provider
	// counts, optionally in any group below it.
	LinkGroup = "group"
	// LinkRole is a role the provider reports for the person as a whole.
	LinkRole = "role"
	// LinkClientRole is a role of this instance's own client at the provider.
	LinkClientRole = "client_role"
)

// ExternalLink is one assignment of a group to something at the identity
// provider. A group can have several; one match is enough.
type ExternalLink struct {
	ID      string `json:"id"`
	GroupID string `json:"-"`
	Kind    string `json:"kind"`
	// Value is a group path with a leading slash, or a role name.
	Value           string `json:"value"`
	IncludeChildren bool   `json:"include_children"`
	// ExternalID is the provider's identifier. Empty when the value was not
	// picked from the provider's directory.
	ExternalID string `json:"external_id"`
	// Missing is set when the provider no longer knows the identifier.
	Missing bool `json:"missing"`
	// Source says where the assignment came from: picked from the provider's
	// directory, or typed in.
	Source string `json:"source"`
	// ClientID names the client a client role belongs to.
	ClientID string `json:"client_id"`
	// Flat marks a group that has a name instead of a path - a provider whose
	// groups do not form a tree. Set by the caller, not stored.
	Flat bool `json:"-"`
}

const (
	LinkSourceDirectory = "directory"
	LinkSourceManual    = "manual"
)

const maxLinksPerGroup = 50

// NormalizeExternalLink brings an assignment into the spelling it is stored
// and compared in.
func NormalizeExternalLink(ctx context.Context, link ExternalLink) (ExternalLink, error) {
	link.Kind = strings.TrimSpace(link.Kind)
	link.ExternalID = strings.TrimSpace(link.ExternalID)
	if len(link.ExternalID) > 128 {
		link.ExternalID = ""
	}

	if link.Source != LinkSourceDirectory || link.ExternalID == "" {
		link.Source = LinkSourceManual
	}
	link.ClientID = strings.TrimSpace(link.ClientID)
	if link.Kind != LinkClientRole || len(link.ClientID) > 200 {
		link.ClientID = ""
	}

	switch link.Kind {
	case LinkGroup:
		if link.Flat {
			// A group without a path: the name is only a label, the identifier
			// is what counts. Typed without a name, the identifier is both.
			link.Value = strings.TrimSpace(link.Value)
			link.IncludeChildren = false
			if link.Value == "" {
				link.Value = link.ExternalID
			}
			if link.ExternalID == "" {
				link.ExternalID = strings.TrimPrefix(link.Value, "/")
			}
		} else {
			link.Value = NormalizeGroupPath(link.Value)
		}
		if link.Value == "" {
			return link, fmt.Errorf("%w: %s", ErrExternalLinkInvalid, i18n.TC(ctx, "users.links.error.group_path_missing"))
		}
		if len(link.Value) > 512 {
			return link, fmt.Errorf("%w: %s", ErrExternalLinkInvalid, i18n.TC(ctx, "users.links.error.group_path_too_long"))
		}
	case LinkRole, LinkClientRole:
		// Role names are compared exactly as the provider writes them; only
		// surrounding blanks are an accident of typing.
		link.Value = strings.TrimSpace(link.Value)
		link.IncludeChildren = false
		if link.Value == "" {
			return link, fmt.Errorf("%w: %s", ErrExternalLinkInvalid, i18n.TC(ctx, "users.links.error.role_missing"))
		}
		if len(link.Value) > 255 {
			return link, fmt.Errorf("%w: %s", ErrExternalLinkInvalid, i18n.TC(ctx, "users.links.error.role_too_long"))
		}
	default:
		return link, fmt.Errorf("%w: %s", ErrExternalLinkInvalid, i18n.TC(ctx, "users.links.error.unknown_kind", i18n.P{"kind": link.Kind}))
	}
	return link, nil
}

// linkKey identifies an assignment within one group. Group paths ignore case,
// like the provider's own lookup; role names do not.
func linkKey(link ExternalLink) string {
	if link.Kind == LinkGroup && link.Flat {
		// Names of such groups are labels and need not be unique.
		return link.Kind + "\x00id\x00" + strings.ToLower(link.ExternalID)
	}
	if link.Kind == LinkGroup {
		return link.Kind + "\x00" + strings.ToLower(link.Value)
	}
	return link.Kind + "\x00" + link.Value
}

func scanExternalLinks(rows *sql.Rows) ([]ExternalLink, error) {
	defer rows.Close()

	result := []ExternalLink{}
	for rows.Next() {
		var link ExternalLink
		var include, missing int
		if err := rows.Scan(&link.ID, &link.GroupID, &link.Kind, &link.Value,
			&include, &link.ExternalID, &missing, &link.Source, &link.ClientID); err != nil {
			return nil, err
		}
		link.IncludeChildren = include != 0
		link.Missing = missing != 0
		result = append(result, link)
	}
	return result, rows.Err()
}

const externalLinkColumns = "id, group_id, kind, value, include_children, external_id, missing, source, client_id"

// ExternalLinks lists every assignment of every group.
func (s *Store) ExternalLinks(ctx context.Context) ([]ExternalLink, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT "+externalLinkColumns+" FROM group_external_links ORDER BY group_id, kind, LOWER(value)")
	if err != nil {
		return nil, err
	}
	return scanExternalLinks(rows)
}

// GroupExternalLinks lists the assignments of one group.
func (s *Store) GroupExternalLinks(ctx context.Context, groupID string) ([]ExternalLink, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT "+externalLinkColumns+" FROM group_external_links WHERE group_id = ? ORDER BY kind, LOWER(value)",
		groupID)
	if err != nil {
		return nil, err
	}
	return scanExternalLinks(rows)
}

// LinkedGroupCount is the number of groups that follow the identity provider.
func (s *Store) LinkedGroupCount(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx,
		"SELECT COUNT(DISTINCT group_id) FROM group_external_links").Scan(&count)
	return count, err
}

// GroupFollowsProvider reports whether a group has any assignment. Used to
// decide whether a membership may be edited by hand.
func (s *Store) GroupFollowsProvider(ctx context.Context, groupID string) (bool, error) {
	var exists int
	if err := s.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM groups WHERE id = ?", groupID).Scan(&exists); err != nil {
		return false, err
	}
	if exists == 0 {
		return false, ErrNotFound
	}

	var count int
	err := s.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM group_external_links WHERE group_id = ?", groupID).Scan(&count)
	return count > 0, err
}

// NormalizeGroupPath brings a group path into the one spelling used for
// comparison: a leading slash, no trailing slash, no empty segments. Providers
// differ in whether they send the leading slash.
func NormalizeGroupPath(path string) string {
	parts := []string{}
	for _, part := range strings.Split(strings.TrimSpace(path), "/") {
		if part = strings.TrimSpace(part); part != "" {
			parts = append(parts, part)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "/" + strings.Join(parts, "/")
}

// GroupPathWithin reports whether path is base itself or lies below it. The
// comparison ignores case, like the provider's own group lookup does, and
// respects segment borders: "/Apps/DNS-Test" is not below "/Apps/DNS".
func GroupPathWithin(path, base string) bool {
	path, base = strings.ToLower(NormalizeGroupPath(path)), strings.ToLower(NormalizeGroupPath(base))
	if base == "" {
		return true
	}
	return path == base || strings.HasPrefix(path, base+"/")
}

// ExternalMembership is what the identity provider reported about one person.
type ExternalMembership struct {
	Groups []string
	// GroupIDs are groups the provider reports by identifier instead of by
	// path. They match an assignment with that identifier.
	GroupIDs    []string
	Roles       []string
	ClientRoles []string
	// UseGroups and UseRoles say which kinds of assignment count at all. An
	// instance that has moved to roles can leave its group assignments in
	// place and switch them off here.
	UseGroups bool
	UseRoles  bool
}

// MatchExternalLinks returns the identifiers of the groups a person belongs
// to. One matching assignment is enough for a group.
func MatchExternalLinks(links []ExternalLink, reported ExternalMembership) []string {
	roles := map[string]bool{}
	for _, role := range reported.Roles {
		roles[strings.TrimSpace(role)] = true
	}
	clientRoles := map[string]bool{}
	for _, role := range reported.ClientRoles {
		clientRoles[strings.TrimSpace(role)] = true
	}

	groupIDs := map[string]bool{}
	for _, id := range reported.GroupIDs {
		if id = strings.ToLower(strings.TrimSpace(id)); id != "" {
			groupIDs[id] = true
		}
	}

	matches := func(link ExternalLink) bool {
		switch link.Kind {
		case LinkGroup:
			if !reported.UseGroups {
				return false
			}
			if len(groupIDs) > 0 {
				// An assignment typed in before the directory was ever read
				// carries the identifier as its value.
				if groupIDs[strings.ToLower(link.ExternalID)] ||
					groupIDs[strings.ToLower(strings.TrimPrefix(link.Value, "/"))] {
					return true
				}
			}
			for _, path := range reported.Groups {
				if strings.EqualFold(NormalizeGroupPath(path), NormalizeGroupPath(link.Value)) ||
					(link.IncludeChildren && GroupPathWithin(path, link.Value)) {
					return true
				}
			}
		case LinkRole:
			return reported.UseRoles && roles[link.Value]
		case LinkClientRole:
			return reported.UseRoles && clientRoles[link.Value]
		}
		return false
	}

	seen := map[string]bool{}
	matched := []string{}
	for _, link := range links {
		if seen[link.GroupID] || !matches(link) {
			continue
		}
		seen[link.GroupID] = true
		matched = append(matched, link.GroupID)
	}
	return matched
}

// SetGroupExternalLinks replaces the assignments of a group. An empty list
// releases the group from the identity provider.
func (s *Store) SetGroupExternalLinks(ctx context.Context, groupID string, links []ExternalLink) ([]ExternalLink, error) {
	if len(links) > maxLinksPerGroup {
		return nil, fmt.Errorf("%w: %s", ErrExternalLinkInvalid, i18n.TC(ctx, "users.links.error.too_many", i18n.P{"max": maxLinksPerGroup}))
	}

	wanted := []ExternalLink{}
	seen := map[string]bool{}
	flat := false
	for _, link := range links {
		normalized, err := NormalizeExternalLink(ctx, link)
		if err != nil {
			return nil, err
		}
		flat = flat || normalized.Flat
		if key := linkKey(normalized); !seen[key] {
			seen[key] = true
			wanted = append(wanted, normalized)
		}
	}

	// Releasing a group, or narrowing what it follows, can take rights away
	// from everybody who had them through the provider. The last-administrator
	// rule therefore applies here as well.
	err := s.withSystemAdminInvariant(ctx, func(tx *sql.Tx) error {
		var exists int
		if err := tx.QueryRowContext(ctx,
			"SELECT COUNT(*) FROM groups WHERE id = ?", groupID).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			return ErrNotFound
		}

		rows, err := tx.QueryContext(ctx,
			"SELECT "+externalLinkColumns+" FROM group_external_links WHERE group_id = ?", groupID)
		if err != nil {
			return err
		}
		current, err := scanExternalLinks(rows)
		if err != nil {
			return err
		}
		previous := map[string]ExternalLink{}
		for _, link := range current {
			link.Flat = flat
			previous[linkKey(link)] = link
		}

		if _, err := tx.ExecContext(ctx,
			"DELETE FROM group_external_links WHERE group_id = ?", groupID); err != nil {
			return err
		}

		now := db.Now()
		for i := range wanted {
			link := &wanted[i]
			link.GroupID = groupID
			link.ID = ids.New()
			// What is already known about an assignment that stays is kept:
			// the provider's identifier and whether it went missing.
			if old, ok := previous[linkKey(*link)]; ok {
				link.ID = old.ID
				if link.ExternalID == "" {
					link.ExternalID = old.ExternalID
				}
				if link.ExternalID == old.ExternalID {
					link.Missing = old.Missing
					if old.Source != "" {
						link.Source = old.Source
					}
				}
				if link.ClientID == "" {
					link.ClientID = old.ClientID
				}
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO group_external_links
					(id, group_id, kind, value, include_children, external_id, missing,
					 source, client_id, created_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				link.ID, groupID, link.Kind, link.Value, boolToInt(link.IncludeChildren),
				link.ExternalID, boolToInt(link.Missing), link.Source, link.ClientID, now, now); err != nil {
				return err
			}
		}

		if _, err := tx.ExecContext(ctx,
			"UPDATE groups SET updated_at = ? WHERE id = ?", now, groupID); err != nil {
			return err
		}
		if len(wanted) == 0 {
			// Without an assignment nothing removes provider members any more.
			_, err = tx.ExecContext(ctx, `
				DELETE FROM group_members
				 WHERE group_id = ? AND user_id IN (SELECT id FROM users WHERE auth_source = ?)`,
				groupID, SourceSSO)
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return wanted, nil
}

// ExternalLinkUpdate is what a look at the provider's directory found out
// about one assignment.
type ExternalLinkUpdate struct {
	ID         string
	Value      string
	ExternalID string
	Missing    bool
}

// UpdateExternalLink records what the provider's directory says about an
// assignment: its current name, its identifier, or that it is gone.
//
// A new name that the same group already follows through another assignment
// would be a duplicate; the update is then skipped and reported as such.
func (s *Store) UpdateExternalLink(ctx context.Context, update ExternalLinkUpdate) (applied bool, err error) {
	result, err := s.db.ExecContext(ctx, `
		UPDATE group_external_links
		   SET value = ?, external_id = ?, missing = ?, updated_at = ?
		 WHERE id = ?`,
		update.Value, update.ExternalID, boolToInt(update.Missing), db.Now(), update.ID)
	if err != nil {
		if isUniqueViolation(err) {
			return false, nil
		}
		return false, err
	}
	affected, _ := result.RowsAffected()
	return affected > 0, nil
}

// ReplaceExternalMemberships sets the memberships of one provider account in
// the groups that follow the provider. Memberships in ordinary groups are an
// administrator's decision and are left alone.
//
// Deliberately without the last-administrator check: the provider is the
// authority for these memberships, and refusing to follow it would leave
// rights in place that were withdrawn at the source. A local administrator
// account is what protects against being locked out.
func (s *Store) ReplaceExternalMemberships(ctx context.Context, userID string, groupIDs []string) (added, removed []string, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx, `
		SELECT m.group_id FROM group_members m
		 WHERE m.user_id = ?
		   AND EXISTS (SELECT 1 FROM group_external_links l WHERE l.group_id = m.group_id)`, userID)
	if err != nil {
		return nil, nil, err
	}
	current := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, nil, err
		}
		current[id] = true
	}
	if err := rows.Close(); err != nil {
		return nil, nil, err
	}

	wanted := map[string]bool{}
	for _, id := range groupIDs {
		wanted[id] = true
	}

	for id := range current {
		if wanted[id] {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			"DELETE FROM group_members WHERE group_id = ? AND user_id = ?", id, userID); err != nil {
			return nil, nil, err
		}
		removed = append(removed, id)
	}
	for id := range wanted {
		if current[id] {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			"INSERT INTO group_members (group_id, user_id, added_at) VALUES (?, ?, ?)",
			id, userID, db.Now()); err != nil {
			return nil, nil, err
		}
		added = append(added, id)
	}
	return added, removed, tx.Commit()
}

// LocalAdministratorAvailable reports whether somebody can still administer
// the instance when the identity provider is unreachable: an active local
// account that is a system administrator and can actually sign in.
func (s *Store) LocalAdministratorAvailable(ctx context.Context) (bool, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM users u
		 WHERE u.disabled_at IS NULL AND u.auth_source = ?
		   AND (u.password_hash <> '' OR EXISTS (
		         SELECT 1 FROM webauthn_credentials c WHERE c.user_id = u.id))
		   AND (u.system_admin = 1 OR EXISTS (
		         SELECT 1 FROM group_members m JOIN groups g ON g.id = m.group_id
		          WHERE m.user_id = u.id AND g.system_admin = 1))`, SourceLocal).Scan(&count)
	return count > 0, err
}

// --- Accounts of the provider: keys, marks, removal ------------------------

// RekeyExternal moves an account to another subject of the same provider. Only
// for the one case where the provider's lasting identifier is a different
// claim than the one an earlier version stored.
func (s *Store) RekeyExternal(ctx context.Context, userID, issuer, subject string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE users SET external_subject = ?, updated_at = ?
		 WHERE id = ? AND auth_source = ? AND external_issuer = ?`,
		subject, db.Now(), userID, SourceSSO, issuer)
	if err != nil && isUniqueViolation(err) {
		return ErrExternalConflict
	}
	return err
}

// IsSystemAdministrator reports whether an account administers the instance,
// by its own flag or through a group.
func (s *Store) IsSystemAdministrator(ctx context.Context, userID string) (bool, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM users u
		 WHERE u.id = ?
		   AND (u.system_admin = 1 OR EXISTS (
		         SELECT 1 FROM group_members m JOIN groups g ON g.id = m.group_id
		          WHERE m.user_id = u.id AND g.system_admin = 1))`, userID).Scan(&count)
	return count > 0, err
}

// ClearLocalCredentials removes the local password of an account that was
// handed over to the provider. Its sessions end: they were opened with it.
func (s *Store) ClearLocalCredentials(ctx context.Context, userID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx,
		"UPDATE users SET password_hash = '', updated_at = ? WHERE id = ?", db.Now(), userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ?", userID); err != nil {
		return err
	}
	return tx.Commit()
}

// FreeExternalUsername returns the wanted name, or the wanted name with a
// number appended if another account already carries it.
func (s *Store) FreeExternalUsername(ctx context.Context, wanted string) (string, error) {
	for suffix := 1; suffix < 1000; suffix++ {
		candidate := wanted
		if suffix > 1 {
			tail := fmt.Sprint(suffix)
			if len(candidate)+len(tail) > 64 {
				candidate = candidate[:64-len(tail)]
			}
			candidate += tail
		}
		var count int
		if err := s.db.QueryRowContext(ctx,
			"SELECT COUNT(*) FROM users WHERE LOWER(username) = LOWER(?)", candidate).Scan(&count); err != nil {
			return "", err
		}
		if count == 0 {
			return candidate, nil
		}
	}
	return "", ErrExternalConflict
}

// Reasons an account of the provider has no access.
const (
	// AccessLostDirectory: the provider no longer knows the account.
	AccessLostDirectory = "directory"
	// AccessLostAssignment: no assignment matched at the last evaluation.
	AccessLostAssignment = "assignment"
)

// MarkAccessLost notes that an account of the provider has no access. The
// moment it lost it is kept: a later evaluation with the same outcome does
// not start the period again.
func (s *Store) MarkAccessLost(ctx context.Context, userID, reason string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE users
		   SET access_lost_at = CASE WHEN access_lost_at = '' THEN ? ELSE access_lost_at END,
		       access_lost_reason = ?
		 WHERE id = ? AND auth_source = ?`, db.Now(), reason, userID, SourceSSO)
	return err
}

// ClearAccessLost removes the mark: the account is back.
func (s *Store) ClearAccessLost(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE users SET access_lost_at = '', access_lost_reason = ''
		 WHERE id = ? AND access_lost_at <> ''`, userID)
	return err
}

// ClearAccessLostReason removes the mark only if it was set for this reason.
func (s *Store) ClearAccessLostReason(ctx context.Context, userID, reason string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE users SET access_lost_at = '', access_lost_reason = ''
		 WHERE id = ? AND access_lost_reason = ?`, userID, reason)
	return err
}

// MarkProvisioned notes that an account was created ahead of the person's
// first sign-in.
func (s *Store) MarkProvisioned(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx,
		"UPDATE users SET provisioned_at = ? WHERE id = ?", db.Now(), userID)
	return err
}

// ExternalAccount is an account of the provider as the administration of the
// sign-in sees it.
type ExternalAccount struct {
	ID               string `json:"id"`
	Username         string `json:"username"`
	DisplayName      string `json:"display_name"`
	Email            string `json:"email"`
	Subject          string `json:"-"`
	Issuer           string `json:"-"`
	AccessLostAt     string `json:"access_lost_at"`
	AccessLostReason string `json:"access_lost_reason"`
	LastLoginAt      string `json:"last_login_at"`
	ProvisionedAt    string `json:"provisioned_at"`
}

// ExternalAccounts lists the accounts of the provider; onlyLost limits the
// list to those without access.
func (s *Store) ExternalAccounts(ctx context.Context, onlyLost bool) ([]ExternalAccount, error) {
	query := `
		SELECT id, username, display_name, email, external_subject, external_issuer,
		       access_lost_at, access_lost_reason, COALESCE(last_login_at, ''), provisioned_at
		  FROM users WHERE auth_source = ?`
	if onlyLost {
		query += " AND access_lost_at <> ''"
	}
	rows, err := s.db.QueryContext(ctx, query+" ORDER BY LOWER(username)", SourceSSO)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := []ExternalAccount{}
	for rows.Next() {
		var account ExternalAccount
		if err := rows.Scan(&account.ID, &account.Username, &account.DisplayName, &account.Email,
			&account.Subject, &account.Issuer, &account.AccessLostAt, &account.AccessLostReason,
			&account.LastLoginAt, &account.ProvisionedAt); err != nil {
			return nil, err
		}
		result = append(result, account)
	}
	return result, rows.Err()
}

// AccessMarks returns the mark of every account that has one, by account.
func (s *Store) AccessMarks(ctx context.Context) (map[string]ExternalAccount, error) {
	accounts, err := s.ExternalAccounts(ctx, true)
	if err != nil {
		return nil, err
	}
	result := map[string]ExternalAccount{}
	for _, account := range accounts {
		result[account.ID] = account
	}
	return result, nil
}

// StripManualRights removes what an administrator gave to an account by hand:
// its own flags and its memberships in groups that do not follow the
// provider. For accounts of the provider whose rights come from assignments
// only. What is assigned to the account for a single zone stays - that is a
// responsibility, not a right of the account as such.
func (s *Store) StripManualRights(ctx context.Context, userID string) (changed bool, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	flags, err := tx.ExecContext(ctx, `
		UPDATE users SET system_admin = 0, global_zone_access = 0, is_global_admin = 0, role = ?, updated_at = ?
		 WHERE id = ? AND auth_source = ? AND (system_admin = 1 OR global_zone_access = 1 OR is_global_admin = 1)`,
		permissions.RoleViewer, db.Now(), userID, SourceSSO)
	if err != nil {
		return false, err
	}
	members, err := tx.ExecContext(ctx, `
		DELETE FROM group_members
		 WHERE user_id = ?
		   AND user_id IN (SELECT id FROM users WHERE auth_source = ?)
		   AND group_id NOT IN (SELECT group_id FROM group_external_links)`, userID, SourceSSO)
	if err != nil {
		return false, err
	}
	a, _ := flags.RowsAffected()
	b, _ := members.RowsAffected()
	return a+b > 0, tx.Commit()
}

// LocalByEmailCount returns the local account with this address and how many
// local accounts carry it. Only with exactly one is the account returned.
func (s *Store) LocalByEmailCount(ctx context.Context, email string) (*User, int, error) {
	email = strings.TrimSpace(email)
	if email == "" {
		return nil, 0, nil
	}
	var count int
	if err := s.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM users WHERE LOWER(email) = LOWER(?) AND auth_source = ?",
		email, SourceLocal).Scan(&count); err != nil {
		return nil, 0, err
	}
	if count != 1 {
		return nil, count, nil
	}
	user, err := s.LocalByEmail(ctx, email)
	if errors.Is(err, ErrNotFound) {
		return nil, 0, nil
	}
	return user, 1, err
}

package sso

import (
	"context"
	"errors"
	"log/slog"
	"sort"
	"strings"
	"time"

	"zoneforge/internal/auth"
	"zoneforge/internal/i18n"
	"zoneforge/internal/users"
)

// Accounts of the provider between sign-ins.
//
// A sign-in only ever says something about the person signing in. Two things
// cannot be learned that way: that somebody will come who is not here yet,
// and that somebody is gone for good. Both are answered by the provider's
// directory.
//
//   - Accounts can be created ahead of the first sign-in, so that work can be
//     handed to a person before they have ever opened the application.
//   - An account whose person no longer exists at the provider, or for whom no
//     assignment matched at the last evaluation, has no access. It is marked,
//     keeps nothing it could act with, and is removed only by an
//     administrator - or, if that is switched on, after a period during which
//     it never came back.

const (
	accountsPerPass = 2000
	// purgeInterval is how often accounts past their period are removed when
	// the directory is not read on its own.
	purgeInterval = 24 * time.Hour
)

// SyncResult is what one pass over the directory and the accounts did.
type SyncResult struct {
	Directory DirectoryStatus `json:"directory"`
	Checked   int             `json:"checked"`
	Lost      int             `json:"lost"`
	Restored  int             `json:"restored"`
	Removed   int             `json:"removed"`
}

// syncDue runs the regular pass when its interval has elapsed.
func (s *Service) syncDue(ctx context.Context) {
	defer func() {
		if recovered := recover(); recovered != nil {
			s.log.Error("directory pass panicked", slog.Any("panic", recovered))
		}
	}()

	cfg, err := s.Config(ctx)
	if err != nil || !cfg.Enabled() {
		return
	}
	interval := purgeInterval
	if cfg.DirectoryEnabled && cfg.DirectorySyncMinutes > 0 {
		interval = time.Duration(cfg.DirectorySyncMinutes) * time.Minute
	} else if !cfg.OrphanAutoDelete {
		return
	}

	s.mu.Lock()
	due := time.Since(s.syncAt) >= interval
	if due {
		s.syncAt = time.Now()
	}
	s.mu.Unlock()
	if !due {
		return
	}
	s.Sync(ctx, cfg.DirectoryEnabled && cfg.DirectorySyncMinutes > 0)
}

// Sync reads the directory, looks at every account of the provider and
// removes those whose period ran out. readDirectory false limits the pass to
// the last part.
func (s *Service) Sync(ctx context.Context, readDirectory bool) SyncResult {
	result := SyncResult{}
	cfg, err := s.Config(ctx)
	if err != nil {
		return result
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()

	if readDirectory && cfg.DirectoryEnabled {
		if snapshot := s.fetchAndStore(ctx, cfg, s.currentDirectory(cfg), 40*time.Second, true); snapshot != nil {
			result.Directory = snapshot.status
		}
		result.Checked, result.Lost, result.Restored = s.checkAccounts(ctx, cfg)
		// What running sessions may do follows from the same reading.
		s.RecheckAll(ctx)
	}
	result.Removed = s.purgeLost(ctx, cfg)
	return result
}

// checkAccounts asks the provider about every account it owns here.
//
// Only a definite answer counts. A provider that refuses or does not answer
// has said nothing, and an account is never marked on silence.
func (s *Service) checkAccounts(ctx context.Context, cfg Config) (checked, lost, restored int) {
	backend, message := s.backend(ctx, cfg)
	if backend == nil {
		s.log.Debug("accounts not checked against the directory", slog.String("reason", message))
		return 0, 0, 0
	}
	accounts, err := s.users.ExternalAccounts(ctx, false)
	if err != nil {
		return 0, 0, 0
	}

	var gone, present []users.ExternalAccount
	for _, account := range accounts {
		if account.Issuer != cfg.Issuer || account.Subject == "" {
			continue
		}
		if checked >= accountsPerPass || ctx.Err() != nil {
			break
		}
		exists, answered := backend.personExists(ctx, account.Subject)
		if !answered {
			continue
		}
		checked++
		if exists {
			present = append(present, account)
		} else {
			gone = append(gone, account)
		}
	}

	// Every account gone at once is not what a directory looks like after
	// people left. It is what a wrong realm or a withdrawn right looks like.
	if len(gone) > 1 && len(present) == 0 {
		s.log.Warn("the provider reports every account as unknown; nothing is marked",
			slog.Int("accounts", len(gone)))
		return checked, 0, 0
	}

	for _, account := range gone {
		if account.AccessLostReason == users.AccessLostDirectory {
			continue
		}
		s.withdraw(ctx, cfg, account.ID, users.AccessLostDirectory)
		lost++
	}
	for _, account := range present {
		if account.AccessLostReason == users.AccessLostDirectory {
			if err := s.users.ClearAccessLostReason(ctx, account.ID, users.AccessLostDirectory); err == nil {
				restored++
			}
		}
	}
	return checked, lost, restored
}

// withdraw takes everything from an account that it could act with and marks
// it. The account itself stays.
func (s *Service) withdraw(ctx context.Context, cfg Config, userID, reason string) {
	if _, _, err := s.users.ReplaceExternalMemberships(ctx, userID, nil); err != nil {
		s.log.Error("removing group memberships of an account without access",
			slog.String("user_id", userID), slog.String("error", err.Error()))
	}
	if !cfg.KeepManualRights {
		if _, err := s.users.StripManualRights(ctx, userID); err != nil {
			s.log.Error("removing rights of an account without access",
				slog.String("user_id", userID), slog.String("error", err.Error()))
		}
	}
	if err := s.users.MarkAccessLost(ctx, userID, reason); err != nil {
		s.log.Warn("marking an account without access failed", slog.String("error", err.Error()))
	}
	result, err := s.db.ExecContext(ctx,
		"DELETE FROM sessions WHERE auth_method = ? AND user_id = ?", auth.MethodSSO, userID)
	if err == nil && s.OnSessionsEnded != nil {
		if ended, _ := result.RowsAffected(); ended > 0 {
			s.OnSessionsEnded(ctx, userID, "the account has no access any more ("+reason+")", ended)
		}
	}
}

// LostAccounts lists the accounts without access. refresh asks the provider
// first, so the list is what is true now.
func (s *Service) LostAccounts(ctx context.Context, refresh bool) ([]users.ExternalAccount, error) {
	cfg, err := s.Config(ctx)
	if err != nil {
		return nil, err
	}
	if refresh && cfg.DirectoryEnabled {
		ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		s.fetchAndStore(ctx, cfg, s.currentDirectory(cfg), 30*time.Second, true)
		s.checkAccounts(ctx, cfg)
	}
	return s.users.ExternalAccounts(ctx, true)
}

// DeleteLostAccounts removes accounts without access. An account that has
// access - because it came back in the meantime, or never lost it - is left
// alone whatever the request says.
func (s *Service) DeleteLostAccounts(ctx context.Context, ids []string) (removed []users.ExternalAccount, err error) {
	lost, err := s.users.AccessMarks(ctx)
	if err != nil {
		return nil, err
	}
	removed = []users.ExternalAccount{}
	for _, id := range ids {
		account, ok := lost[id]
		if !ok {
			continue
		}
		if err := s.users.Delete(ctx, id); err != nil {
			if errors.Is(err, users.ErrNotFound) {
				continue
			}
			return removed, err
		}
		removed = append(removed, account)
	}
	return removed, nil
}

// purgeLost removes the accounts that have been without access for longer
// than the configured period, without a break.
func (s *Service) purgeLost(ctx context.Context, cfg Config) int {
	if !cfg.OrphanAutoDelete || cfg.OrphanDays < 1 {
		return 0
	}
	accounts, err := s.users.ExternalAccounts(ctx, true)
	if err != nil {
		return 0
	}
	cutoff := time.Now().Add(-time.Duration(cfg.OrphanDays) * 24 * time.Hour)

	removed := 0
	for _, account := range accounts {
		since := parseTime(account.AccessLostAt)
		if since.IsZero() || since.After(cutoff) {
			continue
		}
		if err := s.users.Delete(ctx, account.ID); err != nil {
			s.log.Warn("removing an account without access failed",
				slog.String("username", account.Username), slog.String("error", err.Error()))
			continue
		}
		removed++
		if s.OnAccountRemoved != nil {
			s.OnAccountRemoved(ctx, account.ID, account.Username, account.AccessLostReason)
		}
	}
	return removed
}

// --- Creating accounts ahead of the first sign-in ---------------------------

// Provisioning states of a person found in the directory.
const (
	ProvisionNew    = "new"
	ProvisionExists = "exists"
	ProvisionLink   = "link"
)

// ProvisionCandidate is a person an account could be created for.
type ProvisionCandidate struct {
	DirectoryPerson
	Status string `json:"status"`
	// Account is the name of the account that exists, would be linked, or
	// would be created.
	Account string `json:"account"`
	groups  []string
	linkTo  string
}

// ProvisionPreview lists the people who hold the given assignments - all
// assignments if none are named - and what creating accounts would do for
// each. Nothing is changed.
func (s *Service) ProvisionPreview(ctx context.Context, linkIDs []string) ([]ProvisionCandidate, error) {
	cfg, err := s.Config(ctx)
	if err != nil {
		return nil, err
	}
	if !cfg.DirectoryEnabled {
		return nil, invalid(i18n.TC(ctx, "sso.directory.not_read_enabled"))
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	backend, message := s.backend(ctx, cfg)
	if backend == nil {
		return nil, invalid(message)
	}
	links, err := s.users.ExternalLinks(ctx)
	if err != nil {
		return nil, err
	}
	wanted := map[string]bool{}
	for _, id := range linkIDs {
		wanted[id] = true
	}

	people := map[string]*ProvisionCandidate{}
	for _, link := range links {
		if link.Missing || (len(wanted) > 0 && !wanted[link.ID]) {
			continue
		}
		if (link.Kind == users.LinkGroup && !cfg.UsesGroups()) || (link.Kind != users.LinkGroup && !cfg.UsesRoles()) {
			continue
		}
		members, err := backend.members(ctx, cfg, link)
		if err != nil {
			var status *statusError
			if errors.As(err, &status) && (status.code == 403 || status.code == 401) {
				return nil, invalid(i18n.TC(ctx, "sso.directory.no_user_read"))
			}
			s.log.Debug("reading the members of an assignment failed",
				slog.String("value", link.Value), slog.String("error", err.Error()))
			continue
		}
		for _, member := range members {
			if !member.Enabled || member.Subject == "" {
				continue
			}
			candidate, ok := people[member.Subject]
			if !ok {
				candidate = &ProvisionCandidate{DirectoryPerson: member}
				people[member.Subject] = candidate
			}
			candidate.groups = append(candidate.groups, link.GroupID)
		}
	}

	result := make([]ProvisionCandidate, 0, len(people))
	for _, candidate := range people {
		existing, err := s.users.ByExternalIdentity(ctx, cfg.Issuer, candidate.Subject)
		switch {
		case err == nil:
			candidate.Status, candidate.Account = ProvisionExists, existing.Username
		case errors.Is(err, users.ErrNotFound):
			claims := &identityClaims{
				Issuer: cfg.Issuer, Subject: candidate.Subject, Username: candidate.Username,
				Email: candidate.Email, EmailVerified: candidate.EmailVerified,
			}
			local, ambiguous, err := s.linkCandidate(ctx, cfg, claims)
			if err != nil {
				return nil, err
			}
			if local != nil && !ambiguous {
				candidate.Status, candidate.Account, candidate.linkTo = ProvisionLink, local.Username, local.ID
			} else {
				candidate.Status = ProvisionNew
				candidate.Account = users.ExternalUsername(candidate.Username, candidate.Email, candidate.Subject)
			}
		default:
			return nil, err
		}
		result = append(result, *candidate)
	}
	sort.Slice(result, func(i, j int) bool {
		return strings.ToLower(result[i].Username) < strings.ToLower(result[j].Username)
	})
	return result, nil
}

// ProvisionResult is what creating accounts ahead of time did.
type ProvisionResult struct {
	Created []string `json:"created"`
	Linked  []string `json:"linked"`
}

// Provision creates or links the accounts of the named people. The list is
// worked out again from the directory: a request can choose among the people
// found there, but cannot add anybody.
func (s *Service) Provision(ctx context.Context, linkIDs, subjects []string) (ProvisionResult, error) {
	result := ProvisionResult{Created: []string{}, Linked: []string{}}
	cfg, err := s.Config(ctx)
	if err != nil {
		return result, err
	}
	candidates, err := s.ProvisionPreview(ctx, linkIDs)
	if err != nil {
		return result, err
	}
	chosen := map[string]bool{}
	for _, subject := range subjects {
		chosen[subject] = true
	}

	for _, candidate := range candidates {
		if !chosen[candidate.Subject] || candidate.Status == ProvisionExists {
			continue
		}
		identity := users.ExternalIdentity{
			Issuer: cfg.Issuer, Subject: candidate.Subject, Username: candidate.Username,
			DisplayName: candidate.DisplayName, Email: candidate.Email, EmailVerified: candidate.EmailVerified,
		}

		var userID string
		switch candidate.Status {
		case ProvisionLink:
			if err := s.users.LinkExternal(ctx, candidate.linkTo, identity); err != nil {
				s.log.Warn("linking an account ahead of the first sign-in failed",
					slog.String("username", candidate.Username), slog.String("error", err.Error()))
				continue
			}
			if !cfg.LocalLoginLinked {
				_ = s.users.ClearLocalCredentials(ctx, candidate.linkTo)
			}
			userID = candidate.linkTo
			result.Linked = append(result.Linked, candidate.Account)

		case ProvisionNew:
			name, err := s.users.FreeExternalUsername(ctx,
				users.ExternalUsername(candidate.Username, candidate.Email, candidate.Subject))
			if err != nil {
				continue
			}
			identity.Username = name
			created, err := s.users.CreateExternal(ctx, identity)
			if err != nil {
				s.log.Warn("creating an account ahead of the first sign-in failed",
					slog.String("username", candidate.Username), slog.String("error", err.Error()))
				continue
			}
			userID = created.ID
			result.Created = append(result.Created, created.Username)
		}

		_ = s.users.MarkProvisioned(ctx, userID)
		// The groups the person was found through. Everything else follows at
		// the first sign-in, when the provider speaks for the person itself.
		if _, _, err := s.users.ReplaceExternalMemberships(ctx, userID, candidate.groups); err != nil {
			s.log.Warn("setting the groups of a new account failed", slog.String("error", err.Error()))
		}
	}
	return result, nil
}

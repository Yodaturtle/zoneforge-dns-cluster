package dnssec

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"zoneforge/internal/db"
	"zoneforge/internal/dns/powerdns"
	"zoneforge/internal/i18n"
	"zoneforge/internal/ids"
)

// Rollover states. The machine exists because a key change cannot be one step:
// between publishing a new key and retiring the old one, the parent DS and
// every resolver cache in between have to catch up. Doing it in one go breaks
// validation for everyone still holding the old chain - and unlike most DNS
// mistakes, that one is invisible from the inside.
const (
	// RolloverPublished: the new key exists and is published, the old one
	// still signs. Nothing has changed for resolvers yet.
	RolloverPublished = "published"
	// RolloverWaitingDS: the new DS has been handed to the registrar. Waiting
	// for it to appear in the parent zone.
	RolloverWaitingDS = "waiting_ds"
	// RolloverWaitingTTL: the parent publishes the new DS. Waiting out the
	// caches that still hold the old one.
	RolloverWaitingTTL = "waiting_ttl"
	// RolloverRetireReady: safe to remove the old key.
	RolloverRetireReady = "retire_ready"
	RolloverDone        = "done"
	RolloverCancelled   = "cancelled"
)

// MinDSWait is how long to wait after the parent DS changed before retiring
// the old key. Conservative: parent zones often publish DS with a TTL of a
// day, and a resolver that cached it just before the change keeps it that long.
const MinDSWait = 26 * time.Hour

var (
	ErrRolloverActive   = i18n.NewError("dnssec.rollover.error.running")
	ErrRolloverNotFound = i18n.NewError("dnssec.rollover.error.none")
	ErrNotReady         = i18n.NewError("dnssec.rollover.error.step_not_possible")
)

type Rollover struct {
	ID             string `json:"id"`
	ZoneID         string `json:"zone_id"`
	State          string `json:"state"`
	OldKeyID       int    `json:"old_key_id"`
	NewKeyID       int    `json:"new_key_id"`
	NewKeyDS       string `json:"new_key_ds"`
	EnteredStateAt string `json:"entered_state_at"`
	Message        string `json:"message"`
	CreatedAt      string `json:"created_at"`
	FinishedAt     string `json:"finished_at"`
}

// NextAction describes what an operator has to do now, in their language.
func (r Rollover) NextAction(ctx context.Context) string {
	switch r.State {
	case RolloverPublished:
		return i18n.TC(ctx, "dnssec.rollover.step.publish_ds")
	case RolloverWaitingDS:
		return i18n.TC(ctx, "dnssec.rollover.step.wait_parent")
	case RolloverWaitingTTL:
		return i18n.TC(ctx, "dnssec.rollover.step.wait_caches")
	case RolloverRetireReady:
		return i18n.TC(ctx, "dnssec.rollover.step.remove_old")
	case RolloverDone:
		return i18n.TC(ctx, "dnssec.rollover.step.done")
	default:
		return ""
	}
}

// RolloverStore persists the machine.
type RolloverStore struct {
	db      *db.DB
	service *Service
}

func NewRolloverStore(database *db.DB, service *Service) *RolloverStore {
	return &RolloverStore{db: database, service: service}
}

// Begin publishes a new key alongside the existing one.
//
// The old key keeps signing throughout. A resolver validating with either the
// old or the new chain succeeds at every point of this process, which is the
// entire reason for doing it in stages.
func (s *RolloverStore) Begin(ctx context.Context, client *powerdns.Client, zoneID, zoneName, algorithm, actor string) (*Rollover, error) {
	if existing, err := s.Active(ctx, zoneID); err == nil && existing != nil {
		return nil, ErrRolloverActive
	}

	keys, err := client.CryptoKeys(ctx, zoneName)
	if err != nil {
		return nil, err
	}

	oldKeyID := 0
	for _, key := range keys {
		if key.Active {
			oldKeyID = key.ID
			break
		}
	}
	if oldKeyID == 0 {
		return nil, errors.New(i18n.TC(ctx, "dnssec.rollover.error.unsigned"))
	}

	if strings.TrimSpace(algorithm) == "" {
		algorithm = "ecdsa256"
	}

	// Published and active: both keys sign during the overlap, so either chain
	// validates.
	newKey, err := client.AddCryptoKey(ctx, zoneName, powerdns.AddCryptoKeyInput{
		KeyType: "csk", Algorithm: algorithm, Active: true,
	})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.TC(ctx, "dnssec.rollover.error.new_key_failed"), err)
	}
	if err := client.Rectify(ctx, zoneName); err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.TC(ctx, "dnssec.rollover.error.rectify_after_create"), err)
	}

	rollover := &Rollover{
		ID: ids.New(), ZoneID: zoneID, State: RolloverPublished,
		OldKeyID: oldKeyID, NewKeyID: newKey.ID,
		NewKeyDS:       strings.Join(newKey.DS, " | "),
		EnteredStateAt: db.Now(), CreatedAt: db.Now(),
		Message: i18n.TC(ctx, "dnssec.rollover.state.published"),
	}

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO dnssec_rollovers (id, zone_id, state, old_key_id, new_key_id,
			new_key_ds, entered_state_at, message, started_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rollover.ID, rollover.ZoneID, rollover.State, rollover.OldKeyID,
		rollover.NewKeyID, rollover.NewKeyDS, rollover.EnteredStateAt,
		rollover.Message, actor, rollover.CreatedAt)
	return rollover, err
}

// MarkDSSubmitted records that the operator handed the new DS to the registrar.
func (s *RolloverStore) MarkDSSubmitted(ctx context.Context, zoneID string) (*Rollover, error) {
	rollover, err := s.Active(ctx, zoneID)
	if err != nil {
		return nil, err
	}
	if rollover.State != RolloverPublished {
		return nil, ErrNotReady
	}
	return s.advance(ctx, rollover, RolloverWaitingDS,
		i18n.TC(ctx, "dnssec.rollover.state.waiting_parent"))
}

// Check looks at the parent zone and moves the machine forward when it can.
//
// Called by the scheduler as well as by the interface: the operator should not
// have to poll a registrar by hand.
func (s *RolloverStore) Check(ctx context.Context, zoneID, zoneName string) (*Rollover, error) {
	rollover, err := s.Active(ctx, zoneID)
	if err != nil {
		return nil, err
	}

	switch rollover.State {
	case RolloverWaitingDS:
		parentDS, _, err := s.service.prober.DSAt(ctx, s.service.resolver, zoneName)
		if err != nil {
			return rollover, nil
		}

		published := map[string]bool{}
		for _, ds := range parentDS {
			published[canonical(ds.String())] = true
		}
		for _, candidate := range strings.Split(rollover.NewKeyDS, "|") {
			if published[canonical(candidate)] {
				return s.advance(ctx, rollover, RolloverWaitingTTL,
					i18n.TC(ctx, "dnssec.rollover.state.ds_visible"))
			}
		}
		return rollover, nil

	case RolloverWaitingTTL:
		entered, err := time.Parse("2006-01-02T15:04:05.000Z", rollover.EnteredStateAt)
		if err != nil {
			return rollover, nil
		}
		if time.Since(entered) < MinDSWait {
			return rollover, nil
		}
		return s.advance(ctx, rollover, RolloverRetireReady,
			i18n.TC(ctx, "dnssec.rollover.state.wait_over"))
	}

	return rollover, nil
}

// Complete removes the old key. Refused before the machine says it is safe -
// that check is the whole point of the staged process.
func (s *RolloverStore) Complete(ctx context.Context, client *powerdns.Client, zoneID, zoneName string, force bool) (*Rollover, error) {
	rollover, err := s.Active(ctx, zoneID)
	if err != nil {
		return nil, err
	}
	if rollover.State != RolloverRetireReady && !force {
		return nil, fmt.Errorf("%w: %s", ErrNotReady, i18n.TC(ctx, "dnssec.rollover.error.current_state", i18n.P{"state": rollover.State}))
	}

	if err := client.DeleteCryptoKey(ctx, zoneName, rollover.OldKeyID); err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.TC(ctx, "dnssec.rollover.error.old_key_remove_failed"), err)
	}
	if err := client.Rectify(ctx, zoneName); err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.TC(ctx, "dnssec.rollover.error.rectify_after_remove"), err)
	}

	message := i18n.TC(ctx, "dnssec.rollover.state.completed")
	if force {
		message = i18n.TC(ctx, "dnssec.rollover.state.forced")
	}

	rollover.State = RolloverDone
	rollover.Message = message
	rollover.FinishedAt = db.Now()

	_, err = s.db.ExecContext(ctx, `
		UPDATE dnssec_rollovers SET state = ?, message = ?, entered_state_at = ?,
			finished_at = ? WHERE id = ?`,
		rollover.State, rollover.Message, db.Now(), rollover.FinishedAt, rollover.ID)
	return rollover, err
}

// Cancel abandons a rollover and removes the new key again.
func (s *RolloverStore) Cancel(ctx context.Context, client *powerdns.Client, zoneID, zoneName string) error {
	rollover, err := s.Active(ctx, zoneID)
	if err != nil {
		return err
	}

	// Only safe while the parent still points at the old key. Past that, the
	// new key is the one resolvers trust.
	if rollover.State == RolloverWaitingTTL || rollover.State == RolloverRetireReady {
		return errors.New(i18n.TC(ctx, "dnssec.rollover.error.ds_already_published"))
	}

	if err := client.DeleteCryptoKey(ctx, zoneName, rollover.NewKeyID); err != nil {
		return err
	}
	if err := client.Rectify(ctx, zoneName); err != nil {
		return err
	}

	_, err = s.db.ExecContext(ctx, `
		UPDATE dnssec_rollovers SET state = ?, message = ?, finished_at = ? WHERE id = ?`,
		RolloverCancelled, i18n.TC(ctx, "dnssec.rollover.state.aborted"), db.Now(), rollover.ID)
	return err
}

// Active returns the rollover in progress for a zone, if any.
func (s *RolloverStore) Active(ctx context.Context, zoneID string) (*Rollover, error) {
	var r Rollover
	var finished sql.NullString

	err := s.db.QueryRowContext(ctx, `
		SELECT id, zone_id, state, old_key_id, new_key_id, new_key_ds,
		       entered_state_at, message, created_at, finished_at
		  FROM dnssec_rollovers
		 WHERE zone_id = ? AND finished_at IS NULL
		 ORDER BY created_at DESC LIMIT 1`, zoneID).
		Scan(&r.ID, &r.ZoneID, &r.State, &r.OldKeyID, &r.NewKeyID, &r.NewKeyDS,
			&r.EnteredStateAt, &r.Message, &r.CreatedAt, &finished)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRolloverNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *RolloverStore) advance(ctx context.Context, rollover *Rollover, state, message string) (*Rollover, error) {
	rollover.State = state
	rollover.Message = message
	rollover.EnteredStateAt = db.Now()

	_, err := s.db.ExecContext(ctx, `
		UPDATE dnssec_rollovers SET state = ?, message = ?, entered_state_at = ?
		 WHERE id = ?`, state, message, rollover.EnteredStateAt, rollover.ID)
	return rollover, err
}

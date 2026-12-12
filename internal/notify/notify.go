// Package notify sends outbound notifications about things an operator should
// not have to discover by looking. Webhooks and e-mail share the same event
// stream so an incident has one definition regardless of its delivery path.
// Delivery failures are recorded but never roll back the DNS operation that
// caused the notification.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"zoneforge/internal/crypto"
	"zoneforge/internal/db"
	"zoneforge/internal/i18n"
	"zoneforge/internal/ids"
	zfmail "zoneforge/internal/mail"
	"zoneforge/internal/netguard"
)

// Event kinds. Kept few on purpose: a notification that fires constantly is
// one nobody reads.
const (
	EventNodeDown         = "node.down"
	EventNodeRecovered    = "node.recovered"
	EventClusterProblem   = "cluster.problem"
	EventClusterRecovered = "cluster.recovered"
	EventZoneOutOfSync    = "zone.out_of_sync"
	EventZoneRecovered    = "zone.recovered"
	EventSplitBrain       = "zone.split_brain"
	EventOperationFailed  = "operation.failed"
	EventDNSSECProblem    = "dnssec.problem"
)

// EventKinds is the canonical list used by both delivery methods and the UI.
func EventKinds() []string {
	return []string{
		EventNodeDown, EventNodeRecovered,
		EventClusterProblem, EventClusterRecovered,
		EventZoneOutOfSync, EventZoneRecovered, EventSplitBrain,
		EventOperationFailed, EventDNSSECProblem,
	}
}

var ErrNotFound = errors.New("notification target not found")

type Target struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	URL        string `json:"url"`
	Events     string `json:"events"`
	Enabled    bool   `json:"enabled"`
	LastStatus string `json:"last_status"`
	LastSentAt string `json:"last_sent_at"`
	CreatedAt  string `json:"created_at"`
	// HasSecret tells whether deliveries are signed; the secret itself never
	// leaves the server.
	HasSecret bool `json:"has_secret"`

	secretCiphertext string
}

// Event is what gets delivered.
type Event struct {
	Kind      string         `json:"kind"`
	Severity  string         `json:"severity"`
	Subject   string         `json:"subject"`
	Message   string         `json:"message"`
	Instance  string         `json:"instance"`
	Timestamp string         `json:"timestamp"`
	Details   map[string]any `json:"details,omitempty"`
}

type Service struct {
	db         *db.DB
	keyring    *crypto.Keyring
	log        *slog.Logger
	instanceMu sync.RWMutex
	instance   string
	client     *http.Client
	mailer     Mailer
}

func NewService(database *db.DB, keyring *crypto.Keyring, instance string, log *slog.Logger) *Service {
	return &Service{
		db: database, keyring: keyring, log: log, instance: instance,
		client: newClient(),
	}
}

// SetInstance keeps notification content in sync when the instance is renamed
// at runtime.
func (s *Service) SetInstance(instance string) {
	value := strings.TrimSpace(instance)
	if value == "" {
		return
	}
	s.instanceMu.Lock()
	s.instance = value
	s.instanceMu.Unlock()
}

// InstanceName is the current name of the instance.
func (s *Service) InstanceName() string { return s.instanceName() }

func (s *Service) instanceName() string {
	s.instanceMu.RLock()
	defer s.instanceMu.RUnlock()
	return s.instance
}

// newClient contacts only what the guard allows. A notification URL is
// entered by an administrator and could otherwise be pointed at something
// internal.
func newClient() *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &http.Client{
		Transport: &http.Transport{DialContext: netguard.Default.DialContext(dialer)},
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type CreateInput struct {
	Name   string
	URL    string
	Events []string
	Secret string
}

func (s *Service) Create(ctx context.Context, in CreateInput) (*Target, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, errors.New(i18n.TC(ctx, "api_keys.error.name_empty"))
	}

	parsed, err := url.Parse(strings.TrimSpace(in.URL))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, errors.New(i18n.TC(ctx, "notifications.error.url_scheme"))
	}
	// Said when the address is entered; the binding check happens at every
	// delivery.
	if err := netguard.Default.CheckHost(ctx, parsed.Hostname()); err != nil {
		return nil, errors.New(i18n.ErrorText(ctx, err))
	}

	events, err := normalizeEvents(ctx, in.Events)
	if err != nil {
		return nil, err
	}

	target := &Target{
		ID: ids.New(), Name: name, Kind: "webhook", URL: parsed.String(),
		Events: strings.Join(events, ","), Enabled: true, CreatedAt: db.Now(),
	}

	if strings.TrimSpace(in.Secret) != "" {
		ciphertext, err := s.keyring.Encrypt([]byte(in.Secret), "notify:"+target.ID+":secret")
		if err != nil {
			return nil, err
		}
		target.secretCiphertext = ciphertext
	}

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO notification_targets (id, name, kind, url, events,
			secret_ciphertext, enabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)`,
		target.ID, target.Name, target.Kind, target.URL, target.Events,
		target.secretCiphertext, target.CreatedAt, target.CreatedAt)
	return target, err
}

// UpdateInput changes a webhook. An empty Secret keeps the stored one unless
// ClearSecret is set.
type UpdateInput struct {
	CreateInput
	ClearSecret bool
}

func (s *Service) Update(ctx context.Context, id string, in UpdateInput) (*Target, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, errors.New(i18n.TC(ctx, "api_keys.error.name_empty"))
	}
	parsed, err := url.Parse(strings.TrimSpace(in.URL))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, errors.New(i18n.TC(ctx, "notifications.error.url_scheme"))
	}
	// Said when the address is entered; the binding check happens at every
	// delivery.
	if err := netguard.Default.CheckHost(ctx, parsed.Hostname()); err != nil {
		return nil, errors.New(i18n.ErrorText(ctx, err))
	}
	events, err := normalizeEvents(ctx, in.Events)
	if err != nil {
		return nil, err
	}

	setSecret := ""
	args := []any{name, parsed.String(), strings.Join(events, ","), db.Now()}
	switch {
	case strings.TrimSpace(in.Secret) != "":
		ciphertext, err := s.keyring.Encrypt([]byte(in.Secret), "notify:"+id+":secret")
		if err != nil {
			return nil, err
		}
		setSecret = ", secret_ciphertext = ?"
		args = append(args, ciphertext)
	case in.ClearSecret:
		setSecret = ", secret_ciphertext = ''"
	}
	args = append(args, id)

	result, err := s.db.ExecContext(ctx, `
		UPDATE notification_targets SET name = ?, url = ?, events = ?, updated_at = ?`+setSecret+`
		 WHERE id = ? AND kind = 'webhook'`, args...)
	if err != nil {
		return nil, err
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		return nil, ErrNotFound
	}
	targets, err := s.List(ctx)
	if err != nil {
		return nil, err
	}
	for i := range targets {
		if targets[i].ID == id {
			return &targets[i], nil
		}
	}
	return nil, ErrNotFound
}

func (s *Service) List(ctx context.Context) ([]Target, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, kind, url, events, secret_ciphertext, enabled,
		       last_status, COALESCE(last_sent_at, ''), created_at
		  FROM notification_targets ORDER BY LOWER(name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := []Target{}
	for rows.Next() {
		var t Target
		var enabled int
		if err := rows.Scan(&t.ID, &t.Name, &t.Kind, &t.URL, &t.Events,
			&t.secretCiphertext, &enabled, &t.LastStatus, &t.LastSentAt,
			&t.CreatedAt); err != nil {
			return nil, err
		}
		t.Enabled = enabled != 0
		t.HasSecret = t.secretCiphertext != ""
		result = append(result, t)
	}
	return result, rows.Err()
}

func (s *Service) Delete(ctx context.Context, id string) error {
	result, err := s.db.ExecContext(ctx, "DELETE FROM notification_targets WHERE id = ?", id)
	if err != nil {
		return err
	}
	affected, _ := result.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// Dispatch sends an event to every target that subscribes to it.
//
// Never returns an error to the caller: a failing webhook must not roll back
// the DNS change it was reporting.
func (s *Service) Dispatch(ctx context.Context, event Event) {
	// Recipients read notifications in the language of the installation,
	// whoever caused the event.
	ctx = i18n.WithLanguage(ctx, i18n.Default())
	event.Instance = s.instanceName()
	event.Timestamp = time.Now().UTC().Format(time.RFC3339)

	targets, err := s.List(ctx)
	if err != nil {
		s.log.Warn("loading webhook notification targets", slog.String("error", err.Error()))
	} else {
		for _, target := range targets {
			if !target.Enabled || !target.subscribes(event.Kind) {
				continue
			}
			go s.deliver(context.WithoutCancel(ctx), target, event)
		}
	}

	// Delivery methods are independent. A broken webhook table or endpoint must
	// never suppress e-mail notifications for the same incident.
	emailTargets, err := s.ListEmailTargets(ctx)
	if err != nil {
		s.log.Warn("loading e-mail notification targets", slog.String("error", err.Error()))
		return
	}
	for _, target := range emailTargets {
		if !target.Enabled || !target.subscribes(event.Kind) {
			continue
		}
		go func(target EmailTarget) {
			deliveryCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			s.deliverEmail(deliveryCtx, target, event, zfmail.Context{Trigger: "notification." + event.Kind})
		}(target)
	}
}

func (t Target) subscribes(kind string) bool {
	if strings.TrimSpace(t.Events) == "" {
		return true
	}
	for _, entry := range strings.Split(t.Events, ",") {
		if strings.TrimSpace(entry) == kind {
			return true
		}
	}
	return false
}

func (s *Service) deliver(ctx context.Context, target Target, event Event) {
	payload, err := json.Marshal(event)
	if err != nil {
		return
	}

	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.URL, bytes.NewReader(payload))
	if err != nil {
		s.recordResult(ctx, target.ID, "invalid url")
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Zoneforge")

	// A signature lets the receiver tell a real notification from anything
	// else that found the URL.
	if target.secretCiphertext != "" {
		secret, err := s.keyring.Decrypt(target.secretCiphertext, "notify:"+target.ID+":secret")
		if err == nil {
			mac := hmac.New(sha256.New, secret)
			mac.Write(payload)
			req.Header.Set("X-Zoneforge-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		}
	}

	resp, err := s.client.Do(req)
	if err != nil {
		s.recordResult(ctx, target.ID, "unreachable")
		s.log.Warn("notification failed",
			slog.String("target", target.Name), slog.String("error", err.Error()))
		return
	}
	defer resp.Body.Close()

	status := fmt.Sprintf("http %d", resp.StatusCode)
	s.recordResult(ctx, target.ID, status)
}

func (s *Service) recordResult(ctx context.Context, targetID, status string) {
	_, _ = s.db.ExecContext(ctx,
		"UPDATE notification_targets SET last_status = ?, last_sent_at = ? WHERE id = ?",
		status, db.Now(), targetID)
}

// Test sends a sample event so an operator can verify a target without waiting
// for something to break.
func (s *Service) Test(ctx context.Context, targetID string) error {
	var target Target
	var enabled int
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, kind, url, events, secret_ciphertext, enabled
		  FROM notification_targets WHERE id = ?`, targetID).
		Scan(&target.ID, &target.Name, &target.Kind, &target.URL, &target.Events,
			&target.secretCiphertext, &enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}

	s.deliver(ctx, target, Event{
		Kind: "test", Severity: "info", Subject: i18n.TC(ctx, "notifications.test_subject"),
		Message:  i18n.TC(ctx, "notifications.test_message"),
		Instance: s.instanceName(), Timestamp: time.Now().UTC().Format(time.RFC3339),
	})
	return nil
}

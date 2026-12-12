package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/mail"
	"strings"
	"time"

	"zoneforge/internal/db"
	"zoneforge/internal/i18n"
	"zoneforge/internal/ids"
	zfmail "zoneforge/internal/mail"
)

// Mailer is the mail module. Every e-mail goes through it.
type Mailer interface {
	Send(ctx context.Context, msg zfmail.Message, mctx zfmail.Context) (zfmail.Result, error)
}

// SetMailer connects the mail module. Without it, e-mail notifications are
// recorded as not sent.
func (s *Service) SetMailer(m Mailer) { s.mailer = m }

type EmailTarget struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Recipients []string `json:"recipients"`
	Events     []string `json:"events"`
	Enabled    bool     `json:"enabled"`
	LastStatus string   `json:"last_status"`
	LastSentAt string   `json:"last_sent_at"`
	CreatedAt  string   `json:"created_at"`
}

type CreateEmailInput struct {
	Name       string
	Recipients []string
	Events     []string
}

func normalizeEmailAddress(ctx context.Context, value string) (string, error) {
	parsed, err := mail.ParseAddress(strings.TrimSpace(value))
	if err != nil || parsed.Address == "" {
		return "", errors.New(i18n.TC(ctx, "notifications.email.error.invalid_address"))
	}
	return parsed.Address, nil
}

func normalizeRecipients(ctx context.Context, values []string) ([]string, error) {
	result := make([]string, 0, len(values))
	seen := map[string]struct{}{}
	for _, value := range values {
		if strings.TrimSpace(value) == "" {
			continue
		}
		address, err := normalizeEmailAddress(ctx, value)
		if err != nil {
			return nil, errors.New(i18n.TC(ctx, "notifications.email.error.invalid_recipient", i18n.P{"value": strings.TrimSpace(value)}))
		}
		key := strings.ToLower(address)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, address)
	}
	if len(result) == 0 {
		return nil, errors.New(i18n.TC(ctx, "notifications.email.error.recipient_required"))
	}
	return result, nil
}

func normalizeEvents(ctx context.Context, events []string) ([]string, error) {
	allowed := map[string]struct{}{}
	for _, event := range EventKinds() {
		allowed[event] = struct{}{}
	}
	result := make([]string, 0, len(events))
	seen := map[string]struct{}{}
	for _, event := range events {
		event = strings.TrimSpace(event)
		if event == "" {
			continue
		}
		if _, ok := allowed[event]; !ok {
			return nil, errors.New(i18n.TC(ctx, "notifications.error.unknown_event", i18n.P{"event": event}))
		}
		if _, exists := seen[event]; exists {
			continue
		}
		seen[event] = struct{}{}
		result = append(result, event)
	}
	return result, nil
}

func (s *Service) CreateEmailTarget(ctx context.Context, in CreateEmailInput) (*EmailTarget, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, errors.New(i18n.TC(ctx, "api_keys.error.name_empty"))
	}
	recipients, err := normalizeRecipients(ctx, in.Recipients)
	if err != nil {
		return nil, err
	}
	events, err := normalizeEvents(ctx, in.Events)
	if err != nil {
		return nil, err
	}
	recipientsJSON, err := json.Marshal(recipients)
	if err != nil {
		return nil, err
	}

	target := &EmailTarget{
		ID: ids.New(), Name: name, Recipients: recipients, Events: events,
		Enabled: true, CreatedAt: db.Now(),
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO notification_email_targets
			(id, name, recipients_json, events, enabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, 1, ?, ?)`,
		target.ID, target.Name, string(recipientsJSON), strings.Join(events, ","),
		target.CreatedAt, target.CreatedAt)
	if err != nil {
		return nil, err
	}
	return target, nil
}

func (s *Service) UpdateEmailTarget(ctx context.Context, id string, in CreateEmailInput) (*EmailTarget, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, errors.New(i18n.TC(ctx, "api_keys.error.name_empty"))
	}
	recipients, err := normalizeRecipients(ctx, in.Recipients)
	if err != nil {
		return nil, err
	}
	events, err := normalizeEvents(ctx, in.Events)
	if err != nil {
		return nil, err
	}
	recipientsJSON, err := json.Marshal(recipients)
	if err != nil {
		return nil, err
	}

	result, err := s.db.ExecContext(ctx, `
		UPDATE notification_email_targets
		   SET name = ?, recipients_json = ?, events = ?, updated_at = ?
		 WHERE id = ?`,
		name, string(recipientsJSON), strings.Join(events, ","), db.Now(), id)
	if err != nil {
		return nil, err
	}
	affected, _ := result.RowsAffected()
	if affected == 0 {
		return nil, ErrNotFound
	}
	target, err := s.emailTarget(ctx, id)
	if err != nil {
		return nil, err
	}
	return &target, nil
}

func (s *Service) ListEmailTargets(ctx context.Context) ([]EmailTarget, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, recipients_json, events, enabled,
		       last_status, COALESCE(last_sent_at, ''), created_at
		  FROM notification_email_targets ORDER BY LOWER(name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := []EmailTarget{}
	for rows.Next() {
		var target EmailTarget
		var recipientsJSON, events string
		var enabled int
		if err := rows.Scan(&target.ID, &target.Name, &recipientsJSON, &events, &enabled,
			&target.LastStatus, &target.LastSentAt, &target.CreatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(recipientsJSON), &target.Recipients); err != nil {
			return nil, err
		}
		target.Events = []string{}
		if strings.TrimSpace(events) != "" {
			target.Events = strings.Split(events, ",")
		}
		target.Enabled = enabled != 0
		result = append(result, target)
	}
	return result, rows.Err()
}

func (s *Service) DeleteEmailTarget(ctx context.Context, id string) error {
	result, err := s.db.ExecContext(ctx, "DELETE FROM notification_email_targets WHERE id = ?", id)
	if err != nil {
		return err
	}
	affected, _ := result.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (t EmailTarget) subscribes(kind string) bool {
	if len(t.Events) == 0 {
		return true
	}
	for _, entry := range t.Events {
		if entry == kind {
			return true
		}
	}
	return false
}

// TestEmailTarget hands a test notification for every recipient of the list
// to the mail module. The operating mode of the module applies.
func (s *Service) TestEmailTarget(ctx context.Context, targetID string, actor zfmail.Context) (string, error) {
	target, err := s.emailTarget(ctx, targetID)
	if err != nil {
		return "", err
	}
	event := Event{
		Kind: "test", Severity: "info", Subject: i18n.TC(ctx, "notifications.test_subject"),
		Message:  i18n.TC(ctx, "notifications.email.test_message"),
		Instance: s.instanceName(), Timestamp: time.Now().UTC().Format(time.RFC3339),
	}
	actor.Trigger = "notification.test"
	status := s.deliverEmail(ctx, target, event, actor)
	return status, nil
}

func (s *Service) emailTarget(ctx context.Context, id string) (EmailTarget, error) {
	var target EmailTarget
	var recipientsJSON, events string
	var enabled int
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, recipients_json, events, enabled,
		       last_status, COALESCE(last_sent_at, ''), created_at
		  FROM notification_email_targets WHERE id = ?`, id).
		Scan(&target.ID, &target.Name, &recipientsJSON, &events, &enabled,
			&target.LastStatus, &target.LastSentAt, &target.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return EmailTarget{}, ErrNotFound
	}
	if err != nil {
		return EmailTarget{}, err
	}
	if err := json.Unmarshal([]byte(recipientsJSON), &target.Recipients); err != nil {
		return EmailTarget{}, err
	}
	target.Events = []string{}
	if strings.TrimSpace(events) != "" {
		target.Events = strings.Split(events, ",")
	}
	target.Enabled = enabled != 0
	return target, nil
}

// deliverEmail sends one message per recipient, so nobody sees the other
// addresses on the list, and records the combined outcome on the list.
func (s *Service) deliverEmail(ctx context.Context, target EmailTarget, event Event, mctx zfmail.Context) string {
	if mctx.Trigger == "" {
		mctx.Trigger = "notification." + event.Kind
	}
	status := zfmail.StatusNotSent
	if s.mailer == nil {
		s.recordEmailResult(ctx, target.ID, status)
		return status
	}
	message := renderEvent(ctx, event)
	results := map[string]bool{}
	for _, recipient := range target.Recipients {
		result, err := s.mailer.Send(ctx, zfmail.Message{
			To: []string{recipient}, Subject: message.subject, Body: message.body,
		}, mctx)
		if err != nil {
			s.log.Warn("handing e-mail notification to the mail module failed",
				slog.String("target", target.Name), slog.String("error", err.Error()))
			results[zfmail.StatusFailed] = true
			continue
		}
		results[result.Status] = true
	}
	status = combinedStatus(results)
	s.recordEmailResult(ctx, target.ID, status)
	return status
}

// combinedStatus names the worst outcome of the messages to one list.
func combinedStatus(results map[string]bool) string {
	for _, status := range []string{zfmail.StatusFailed, zfmail.StatusNotSent, zfmail.StatusSimulated, zfmail.StatusPending, zfmail.StatusSent} {
		if results[status] {
			return status
		}
	}
	return zfmail.StatusNotSent
}

type renderedEvent struct {
	subject string
	body    string
}

// renderEvent turns an event into subject and plain text body.
func renderEvent(ctx context.Context, event Event) renderedEvent {
	var body strings.Builder
	body.WriteString(event.Message)
	body.WriteString("\n\n")
	body.WriteString(i18n.TC(ctx, "notifications.email.field.instance", i18n.P{"value": event.Instance}))
	body.WriteString("\n")
	body.WriteString(i18n.TC(ctx, "notifications.email.field.event", i18n.P{"value": event.Kind}))
	body.WriteString("\n")
	body.WriteString(i18n.TC(ctx, "notifications.email.field.severity", i18n.P{"value": event.Severity}))
	body.WriteString("\n")
	body.WriteString(i18n.TC(ctx, "notifications.email.field.time", i18n.P{"value": event.Timestamp}))
	body.WriteString("\n")
	if len(event.Details) > 0 {
		if details, err := json.MarshalIndent(event.Details, "", "  "); err == nil {
			body.WriteString("\n")
			body.WriteString(i18n.TC(ctx, "notifications.email.field.details"))
			body.WriteString("\n")
			body.Write(details)
			body.WriteString("\n")
		}
	}
	return renderedEvent{
		subject: i18n.TC(ctx, "notifications.email.subject", i18n.P{"instance": event.Instance, "subject": event.Subject}),
		body:    body.String(),
	}
}

func (s *Service) recordEmailResult(ctx context.Context, targetID, status string) {
	_, _ = s.db.ExecContext(ctx, `
		UPDATE notification_email_targets
		   SET last_status = ?, last_sent_at = ?
		 WHERE id = ?`, status, db.Now(), targetID)
}

package mail

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"zoneforge/internal/db"
	"zoneforge/internal/ids"
)

// LogEntry is one line of the mail log. The message content is never kept.
type LogEntry struct {
	ID          string   `json:"id"`
	CreatedAt   string   `json:"created_at"`
	UpdatedAt   string   `json:"updated_at"`
	Kind        string   `json:"kind"`
	Trigger     string   `json:"trigger"`
	ActorUserID string   `json:"actor_user_id"`
	ActorName   string   `json:"actor_name"`
	FromEmail   string   `json:"from_email"`
	FromName    string   `json:"from_name"`
	To          []string `json:"to"`
	Cc          []string `json:"cc"`
	Bcc         []string `json:"bcc"`
	ReplyTo     string   `json:"reply_to"`
	Subject     string   `json:"subject"`
	MessageID   string   `json:"message_id"`
	Transport   string   `json:"transport"`
	Mode        string   `json:"mode"`
	Status      string   `json:"status"`
	Attempts    int      `json:"attempts"`
	Response    string   `json:"response"`
	Attachments []string `json:"attachments"`
}

type logEntry = LogEntry

// ErrNotFound is returned for an unknown log entry.
var ErrNotFound = errors.New("mail log entry not found")

func (s *Service) writeLog(ctx context.Context, e LogEntry) (string, error) {
	id := ids.New()
	now := db.Now()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO mail_log (id, created_at, updated_at, kind, trigger_key, actor_user_id, actor_name,
			from_email, from_name, to_json, cc_json, bcc_json, reply_to, subject, message_id,
			transport, mode, status, attempts, response, attachments_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, now, now, e.Kind, e.Trigger, e.ActorUserID, truncate(e.ActorName, 200),
		e.FromEmail, truncate(e.FromName, 200), jsonList(e.To), jsonList(e.Cc), jsonList(e.Bcc),
		e.ReplyTo, truncate(e.Subject, 500), e.MessageID,
		e.Transport, e.Mode, e.Status, e.Attempts, truncate(e.Response, 1000), jsonList(e.Attachments))
	return id, err
}

func jsonList(values []string) string {
	if values == nil {
		values = []string{}
	}
	raw, _ := json.Marshal(values)
	return string(raw)
}

// LogFilter narrows the log listing.
type LogFilter struct {
	Status string
	Since  string
	Until  string
	Limit  int
}

const logColumns = `id, created_at, updated_at, kind, trigger_key, actor_user_id, actor_name,
	from_email, from_name, to_json, cc_json, bcc_json, reply_to, subject, message_id,
	transport, mode, status, attempts, response, attachments_json`

func scanLog(row interface{ Scan(...any) error }) (LogEntry, error) {
	var e LogEntry
	var to, cc, bcc, attachments string
	err := row.Scan(&e.ID, &e.CreatedAt, &e.UpdatedAt, &e.Kind, &e.Trigger, &e.ActorUserID, &e.ActorName,
		&e.FromEmail, &e.FromName, &to, &cc, &bcc, &e.ReplyTo, &e.Subject, &e.MessageID,
		&e.Transport, &e.Mode, &e.Status, &e.Attempts, &e.Response, &attachments)
	if err != nil {
		return LogEntry{}, err
	}
	_ = json.Unmarshal([]byte(to), &e.To)
	_ = json.Unmarshal([]byte(cc), &e.Cc)
	_ = json.Unmarshal([]byte(bcc), &e.Bcc)
	_ = json.Unmarshal([]byte(attachments), &e.Attachments)
	return e, nil
}

// Log lists entries, newest first.
func (s *Service) Log(ctx context.Context, f LogFilter) ([]LogEntry, error) {
	query := "SELECT " + logColumns + " FROM mail_log WHERE 1 = 1"
	var args []any
	if f.Status != "" {
		query += " AND status = ?"
		args = append(args, f.Status)
	}
	if f.Since != "" {
		query += " AND created_at >= ?"
		args = append(args, f.Since)
	}
	if f.Until != "" {
		query += " AND created_at <= ?"
		args = append(args, f.Until)
	}
	limit := f.Limit
	if limit <= 0 || limit > 5000 {
		limit = 1000
	}
	query += " ORDER BY created_at DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LogEntry{}
	for rows.Next() {
		e, err := scanLog(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// LogEntryByID returns one entry.
func (s *Service) LogEntryByID(ctx context.Context, id string) (LogEntry, error) {
	e, err := scanLog(s.db.QueryRowContext(ctx, "SELECT "+logColumns+" FROM mail_log WHERE id = ?", strings.TrimSpace(id)))
	if errors.Is(err, sql.ErrNoRows) {
		return LogEntry{}, ErrNotFound
	}
	return e, err
}

// CleanupLog removes entries older than the configured retention. Entries
// whose message is still queued stay. A retention of zero keeps everything.
func (s *Service) CleanupLog(ctx context.Context) (int64, error) {
	st, err := s.load(ctx)
	if err != nil {
		return 0, err
	}
	if st.LogRetentionDays == 0 {
		// Kept permanently.
		return 0, nil
	}
	cutoff := s.now().UTC().Add(-time.Duration(st.LogRetentionDays) * 24 * time.Hour).Format("2006-01-02T15:04:05.000Z")
	result, err := s.db.ExecContext(ctx, `
		DELETE FROM mail_log
		 WHERE created_at < ? AND id NOT IN (SELECT log_id FROM mail_queue)`, cutoff)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// Mode returns the operating mode, for the notice in the administration
// area while messages are only simulated.
func (s *Service) Mode(ctx context.Context) string {
	st, err := s.load(ctx)
	if err != nil {
		return ModeOff
	}
	return st.Mode
}

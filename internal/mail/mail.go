// Package mail is the one way messages leave the instance.
//
// Every e-mail goes through Send: the module applies the operating mode,
// writes the mail log, keeps the message in a persistent queue and retries
// failed attempts. Transport and protocol work is done by established
// libraries: go-mail for SMTP, golang.org/x/oauth2 for Microsoft tokens.
// Microsoft Graph receives the message as MIME, so every transport sends the
// same bytes and headers.
package mail

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	gomail "github.com/wneessen/go-mail"

	"zoneforge/internal/crypto"
	"zoneforge/internal/db"
)

// Message is a rendered message. The body is plain text.
type Message struct {
	To      []string
	Cc      []string
	Bcc     []string
	Subject string
	Body    string
}

// Context says why a message is sent. Trigger is a stable key such as
// "auth.password_reset".
type Context struct {
	Trigger     string
	ActorUserID string
	ActorName   string
}

// Result reports what happened to a message.
type Result struct {
	LogID  string `json:"log_id"`
	Status string `json:"status"`
}

// Log statuses.
const (
	StatusSent      = "sent"
	StatusSimulated = "simulated"
	StatusNotSent   = "not_sent"
	StatusPending   = "pending"
	StatusFailed    = "failed"
	StatusChecked   = "checked"
)

// Log kinds.
const (
	KindMessage = "message"
	KindCheck   = "check"
	KindTest    = "test"
)

// retryDelays are the waits before the second, third and fourth attempt.
var retryDelays = []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute}

// Service is the mail module.
type Service struct {
	db        *db.DB
	keyring   *crypto.Keyring
	log       *slog.Logger
	env       EnvSecrets
	publicURL string
	instance  func() string

	httpClient *http.Client
	// Endpoints, replaceable in tests.
	loginBase string
	graphBase string
	rootCAs   *x509.CertPool

	wakeup  chan struct{}
	pending pendingConnects
	now     func() time.Time
}

// NewService builds the module. publicURL is the instance's public address;
// links and the callback address are derived from it alone.
func NewService(database *db.DB, keyring *crypto.Keyring, log *slog.Logger, env EnvSecrets, publicURL string, instance func() string) *Service {
	if instance == nil {
		instance = func() string { return "Zoneforge" }
	}
	return &Service{
		db: database, keyring: keyring, log: log, env: env,
		publicURL:  strings.TrimRight(publicURL, "/"),
		instance:   instance,
		httpClient: &http.Client{Timeout: 30 * time.Second},
		loginBase:  "https://login.microsoftonline.com",
		graphBase:  "https://graph.microsoft.com",
		wakeup:     make(chan struct{}, 1),
		pending:    pendingConnects{entries: map[string]pendingConnect{}},
		now:        time.Now,
	}
}

// CallbackURL is the address Microsoft returns to after connecting an
// account. It has to be registered at the application.
func (s *Service) CallbackURL() string {
	if s.publicURL == "" {
		return ""
	}
	return s.publicURL + "/mail/oauth/callback"
}

// queued is what the queue keeps of a message, encrypted.
type queued struct {
	FromEmail string   `json:"from_email"`
	FromName  string   `json:"from_name"`
	ReplyTo   string   `json:"reply_to"`
	To        []string `json:"to"`
	Cc        []string `json:"cc"`
	Bcc       []string `json:"bcc"`
	Subject   string   `json:"subject"`
	Body      string   `json:"body"`
	MessageID string   `json:"message_id"`
	Date      string   `json:"date"`
}

// Send hands a message to the module. In mode "off" it is only logged, in
// "simulation" it is prepared and logged as simulated, in "live" it is
// queued and sent in the background. The caller does not need to wait.
func (s *Service) Send(ctx context.Context, msg Message, mctx Context) (Result, error) {
	st, err := s.load(ctx)
	if err != nil {
		return Result{}, err
	}
	if len(msg.To)+len(msg.Cc)+len(msg.Bcc) == 0 {
		return Result{}, errors.New("mail: no recipient")
	}
	q := s.prepare(st, msg)

	entry := logEntry{
		Kind: KindMessage, Trigger: mctx.Trigger, ActorUserID: mctx.ActorUserID, ActorName: mctx.ActorName,
		FromEmail: q.FromEmail, FromName: q.FromName, To: q.To, Cc: q.Cc, Bcc: q.Bcc, ReplyTo: q.ReplyTo,
		Subject: q.Subject, MessageID: q.MessageID, Transport: st.Transport, Mode: st.Mode,
	}

	switch st.Mode {
	case ModeLive:
		entry.Status = StatusPending
	case ModeSimulation:
		// Everything up to the hand-over to the transport happens; the
		// message is built so that errors in it show up here as well.
		trial := q
		if trial.FromEmail == "" {
			// Simulation works without a transport; a placeholder sender lets
			// the message be built all the same.
			trial.FromEmail = "noreply@zoneforge.invalid"
		}
		if _, err := s.build(trial); err != nil {
			entry.Status, entry.Response = StatusFailed, err.Error()
		} else {
			entry.Status = StatusSimulated
		}
	default:
		entry.Status = StatusNotSent
	}

	id, err := s.writeLog(ctx, entry)
	if err != nil {
		return Result{}, err
	}
	if entry.Status != StatusPending {
		return Result{LogID: id, Status: entry.Status}, nil
	}

	payload, err := json.Marshal(q)
	if err != nil {
		return Result{}, err
	}
	sealed, err := s.keyring.Encrypt(payload, contextQueuedMessage+id)
	if err != nil {
		return Result{}, err
	}
	recipients, _ := json.Marshal(append(append(append([]string{}, q.To...), q.Cc...), q.Bcc...))
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO mail_queue (log_id, next_attempt_at, message_ciphertext, recipients_json)
		VALUES (?, ?, ?, ?)`, id, timestamp(s.now()), sealed, string(recipients)); err != nil {
		return Result{}, err
	}
	s.wake()
	return Result{LogID: id, Status: StatusPending}, nil
}

// prepare fills sender, headers and the Message-ID.
func (s *Service) prepare(st stored, msg Message) queued {
	fromName := st.FromName
	if fromName == "" {
		fromName = s.instance()
	}
	return queued{
		FromEmail: st.FromEmail, FromName: fromName, ReplyTo: st.ReplyTo,
		To: clean(msg.To), Cc: clean(msg.Cc), Bcc: clean(msg.Bcc),
		Subject: strings.TrimSpace(msg.Subject), Body: msg.Body,
		MessageID: newMessageID(st.FromEmail),
		Date:      s.now().Format(time.RFC1123Z),
	}
}

func clean(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			out = append(out, value)
		}
	}
	return out
}

func newMessageID(from string) string {
	domain := "zoneforge.invalid"
	if at := strings.LastIndex(from, "@"); at >= 0 && at < len(from)-1 {
		domain = from[at+1:]
	}
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	return hex.EncodeToString(raw) + "@" + domain
}

// build turns a queued message into a go-mail message.
func (s *Service) build(q queued) (*gomail.Msg, error) {
	m := gomail.NewMsg(gomail.WithCharset(gomail.CharsetUTF8), gomail.WithEncoding(gomail.EncodingQP))
	if err := m.FromFormat(q.FromName, q.FromEmail); err != nil {
		return nil, err
	}
	if len(q.To) > 0 {
		if err := m.To(q.To...); err != nil {
			return nil, err
		}
	}
	if len(q.Cc) > 0 {
		if err := m.Cc(q.Cc...); err != nil {
			return nil, err
		}
	}
	if len(q.Bcc) > 0 {
		if err := m.Bcc(q.Bcc...); err != nil {
			return nil, err
		}
	}
	if q.ReplyTo != "" {
		if err := m.ReplyTo(q.ReplyTo); err != nil {
			return nil, err
		}
	}
	m.Subject(q.Subject)
	m.SetMessageIDWithValue(q.MessageID)
	if date, err := time.Parse(time.RFC1123Z, q.Date); err == nil {
		m.SetDateWithValue(date)
	} else {
		m.SetDate()
	}
	m.SetGenHeader(gomail.Header("Auto-Submitted"), "auto-generated")
	m.SetGenHeader(gomail.HeaderXAutoResponseSuppress, "All")
	m.SetBodyString(gomail.TypeTextPlain, q.Body)
	return m, nil
}

// mime renders a message as it goes on the wire.
func mime(m *gomail.Msg) ([]byte, error) {
	var buf bytes.Buffer
	if _, err := m.WriteTo(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func timestamp(at time.Time) string { return at.UTC().Format("2006-01-02T15:04:05.000Z") }

func (s *Service) wake() {
	select {
	case s.wakeup <- struct{}{}:
	default:
	}
}

// Run works the queue, removes old log entries once a day and keeps a
// connected Microsoft account's token fresh. It returns when ctx ends.
func (s *Service) Run(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	lastCleanup := time.Time{}
	lastRefresh := time.Time{}
	for {
		s.processQueue(ctx)
		if s.now().Sub(lastCleanup) > 24*time.Hour {
			lastCleanup = s.now()
			if removed, err := s.CleanupLog(ctx); err != nil {
				s.log.Warn("cleaning up mail log", slog.String("error", err.Error()))
			} else if removed > 0 {
				s.log.Info("mail log cleaned up", slog.Int64("removed", removed))
			}
		}
		if s.now().Sub(lastRefresh) > 6*time.Hour {
			lastRefresh = s.now()
			s.RefreshAccountIfDue(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-s.wakeup:
		}
	}
}

// processQueue sends every message that is due.
func (s *Service) processQueue(ctx context.Context) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT q.log_id, q.message_ciphertext, l.attempts
		  FROM mail_queue q JOIN mail_log l ON l.id = q.log_id
		 WHERE q.next_attempt_at <= ? ORDER BY q.next_attempt_at LIMIT 20`, timestamp(s.now()))
	if err != nil {
		s.log.Warn("reading mail queue", slog.String("error", err.Error()))
		return
	}
	type due struct {
		id, sealed string
		attempts   int
	}
	var list []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.id, &d.sealed, &d.attempts); err != nil {
			_ = rows.Close()
			s.log.Warn("reading mail queue", slog.String("error", err.Error()))
			return
		}
		list = append(list, d)
	}
	if err := rows.Err(); err != nil {
		s.log.Warn("reading mail queue", slog.String("error", err.Error()))
	}
	_ = rows.Close()

	for _, d := range list {
		if ctx.Err() != nil {
			return
		}
		s.attempt(ctx, d.id, d.sealed, d.attempts)
	}
}

func (s *Service) attempt(ctx context.Context, id, sealed string, attempts int) {
	st, err := s.load(ctx)
	if err != nil {
		return
	}
	// The mode is decided when the message is sent, not when it was queued:
	// switching the module off stops what is still waiting.
	if st.Mode != ModeLive {
		status := StatusNotSent
		if st.Mode == ModeSimulation {
			status = StatusSimulated
		}
		s.finish(ctx, id, status, attempts, "")
		return
	}

	plain, err := s.keyring.Decrypt(sealed, contextQueuedMessage+id)
	if err != nil {
		s.finish(ctx, id, StatusFailed, attempts, "queued message unreadable")
		return
	}
	var q queued
	if err := json.Unmarshal(plain, &q); err != nil {
		s.finish(ctx, id, StatusFailed, attempts, "queued message unreadable")
		return
	}

	attempts++
	sendCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	response, err := s.deliver(sendCtx, st, q)
	cancel()
	if err == nil {
		s.finish(ctx, id, StatusSent, attempts, response)
		return
	}
	if attempts > len(retryDelays) {
		s.finish(ctx, id, StatusFailed, attempts, err.Error())
		s.log.Warn("mail finally failed", slog.String("log_id", id), slog.String("error", err.Error()))
		return
	}
	next := timestamp(s.now().Add(retryDelays[attempts-1]))
	_, _ = s.db.ExecContext(ctx,
		"UPDATE mail_queue SET next_attempt_at = ? WHERE log_id = ?", next, id)
	_, _ = s.db.ExecContext(ctx,
		"UPDATE mail_log SET attempts = ?, response = ?, updated_at = ? WHERE id = ?",
		attempts, truncate(err.Error(), 1000), db.Now(), id)
}

func (s *Service) finish(ctx context.Context, id, status string, attempts int, response string) {
	_, _ = s.db.ExecContext(ctx, "DELETE FROM mail_queue WHERE log_id = ?", id)
	_, _ = s.db.ExecContext(ctx,
		"UPDATE mail_log SET status = ?, attempts = ?, response = ?, updated_at = ? WHERE id = ?",
		status, attempts, truncate(response, 1000), db.Now(), id)
}

// deliver sends one message over the configured transport.
func (s *Service) deliver(ctx context.Context, st stored, q queued) (string, error) {
	m, err := s.build(q)
	if err != nil {
		return "", err
	}
	switch st.Transport {
	case TransportSMTP:
		password, err := s.smtpPassword(st)
		if err != nil {
			return "", err
		}
		client, err := s.smtpClient(st.SMTP.Host, st.SMTP.Port, st.SMTP.Security, st.SMTP.Auth, st.SMTP.Username, password, false)
		if err != nil {
			return "", err
		}
		if err := client.DialAndSendWithContext(ctx, m); err != nil {
			return "", err
		}
		return "250 OK", nil
	case TransportM365App:
		token, err := s.appToken(ctx, st)
		if err != nil {
			return "", err
		}
		raw, err := mime(m)
		if err != nil {
			return "", err
		}
		return s.graphSendMIME(ctx, token, "/v1.0/users/"+pathEscape(st.FromEmail)+"/sendMail", raw)
	case TransportMSAccount:
		if st.Account.TokenExpired || !st.Account.Connected {
			return "", errors.New("the Microsoft account connection has expired; reconnect it")
		}
		token, err := s.accountToken(ctx, st)
		if err != nil {
			return "", err
		}
		if st.Account.ConnectedRoute == RouteSMTP {
			client, err := s.smtpClient(st.Account.SMTPHost, 587, "starttls", true, st.Account.Account, token, true)
			if err != nil {
				return "", err
			}
			if err := client.DialAndSendWithContext(ctx, m); err != nil {
				return "", err
			}
			return "250 OK", nil
		}
		raw, err := mime(m)
		if err != nil {
			return "", err
		}
		return s.graphSendMIME(ctx, token, "/v1.0/me/sendMail", raw)
	}
	return "", errors.New("no transport configured")
}

// smtpClient builds a client. Certificates are always verified.
func (s *Service) smtpClient(host string, port int, security string, auth bool, username, secret string, xoauth2 bool) (*gomail.Client, error) {
	tlsConfig := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: s.rootCAs}
	options := []gomail.Option{
		gomail.WithPort(port),
		gomail.WithTimeout(30 * time.Second),
		gomail.WithTLSConfig(tlsConfig),
	}
	switch security {
	case "tls":
		options = append(options, gomail.WithSSL())
	case "none":
		if auth {
			return nil, errors.New("signing in without encryption is not allowed")
		}
		options = append(options, gomail.WithTLSPolicy(gomail.NoTLS))
	default:
		options = append(options, gomail.WithTLSPolicy(gomail.TLSMandatory))
	}
	if auth {
		mechanism := gomail.SMTPAuthAutoDiscover
		if xoauth2 {
			mechanism = gomail.SMTPAuthXOAUTH2
		}
		options = append(options, gomail.WithSMTPAuth(mechanism), gomail.WithUsername(username), gomail.WithPassword(secret))
	}
	return gomail.NewClient(host, options...)
}

// SendTest sends a real message to recipient, whatever the mode. It is
// logged as a test.
func (s *Service) SendTest(ctx context.Context, recipient string, mctx Context, subject, body string) (Result, error) {
	st, err := s.load(ctx)
	if err != nil {
		return Result{}, err
	}
	q := s.prepare(st, Message{To: []string{recipient}, Subject: subject, Body: body})
	entry := logEntry{
		Kind: KindTest, Trigger: "mail.test", ActorUserID: mctx.ActorUserID, ActorName: mctx.ActorName,
		FromEmail: q.FromEmail, FromName: q.FromName, To: q.To, ReplyTo: q.ReplyTo,
		Subject: q.Subject, MessageID: q.MessageID, Transport: st.Transport, Mode: st.Mode, Attempts: 1,
	}
	sendCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	var sendErr error
	if !validAddress(recipient) {
		sendErr = errors.New("invalid recipient address")
	} else {
		entry.Response, sendErr = s.deliver(sendCtx, st, q)
	}
	if sendErr != nil {
		entry.Status, entry.Response = StatusFailed, sendErr.Error()
	} else {
		entry.Status = StatusSent
	}
	id, err := s.writeLog(ctx, entry)
	if err != nil {
		return Result{}, err
	}
	return Result{LogID: id, Status: entry.Status}, sendErr
}

package mail

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"zoneforge/internal/crypto"
	"zoneforge/internal/db"
	"zoneforge/migrations"
)

// --- helpers ----------------------------------------------------------------

func openDB(t *testing.T) *db.DB {
	t.Helper()
	dsn := "file:" + filepath.Join(t.TempDir(), "mail.db") +
		"?_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)"
	database, err := db.Open(context.Background(), "sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	return database
}

// migrateUpTo applies the migrations whose version is below limit; an empty
// limit applies all.
func migrateUpTo(t *testing.T, database *db.DB, limit string) {
	t.Helper()
	all, err := migrations.For("sqlite")
	if err != nil {
		t.Fatal(err)
	}
	selected := fstest.MapFS{}
	err = fs.WalkDir(all, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".sql") {
			return err
		}
		if limit != "" && path >= limit {
			return nil
		}
		raw, err := fs.ReadFile(all, path)
		if err != nil {
			return err
		}
		selected[path] = &fstest.MapFile{Data: raw}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Migrate(context.Background(), database, selected); err != nil {
		t.Fatal(err)
	}
}

func newKeyring(t *testing.T) *crypto.Keyring {
	t.Helper()
	keyring, err := crypto.NewKeyring(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return keyring
}

func newTestService(t *testing.T) (*Service, *db.DB) {
	t.Helper()
	database := openDB(t)
	migrateUpTo(t, database, "")
	service := NewService(database, newKeyring(t), slog.New(slog.NewTextHandler(io.Discard, nil)),
		EnvSecrets{}, "https://zoneforge.example.org", func() string { return "Lab" })
	return service, database
}

func setMode(t *testing.T, database *db.DB, mode string) {
	t.Helper()
	if _, err := database.ExecContext(context.Background(), "UPDATE mail_settings SET mode = ? WHERE id = 'default'", mode); err != nil {
		t.Fatal(err)
	}
}

func logEntries(t *testing.T, s *Service) []LogEntry {
	t.Helper()
	entries, err := s.Log(context.Background(), LogFilter{})
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func queueLength(t *testing.T, database *db.DB) int {
	t.Helper()
	var n int
	if err := database.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM mail_queue").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// smtpServer is a plain SMTP server that records the messages it accepts.
type smtpServer struct {
	listener net.Listener
	mu       sync.Mutex
	messages []string
	rcpts    [][]string
}

func startSMTP(t *testing.T) *smtpServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &smtpServer{listener: listener}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go server.serve(conn)
		}
	}()
	return server
}

func (s *smtpServer) port() int { return s.listener.Addr().(*net.TCPAddr).Port }

func (s *smtpServer) serve(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	write := func(line string) { _, _ = conn.Write([]byte(line + "\r\n")) }
	write("220 smtp.example.org ready")
	var rcpts []string
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		command := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(command, "EHLO"), strings.HasPrefix(command, "HELO"):
			write("250-smtp.example.org")
			write("250 8BITMIME")
		case strings.HasPrefix(command, "RCPT TO:"):
			rcpts = append(rcpts, strings.Trim(strings.TrimSpace(line)[8:], "<> "))
			write("250 OK")
		case command == "DATA":
			write("354 go ahead")
			var data strings.Builder
			for {
				part, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				if part == ".\r\n" {
					break
				}
				data.WriteString(part)
			}
			s.mu.Lock()
			s.messages = append(s.messages, data.String())
			s.rcpts = append(s.rcpts, rcpts)
			s.mu.Unlock()
			rcpts = nil
			write("250 queued")
		case command == "QUIT":
			write("221 bye")
			return
		default:
			write("250 OK")
		}
	}
}

func (s *smtpServer) received() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.messages...)
}

func saveSMTP(t *testing.T, s *Service, port int) {
	t.Helper()
	if _, err := s.Save(context.Background(), Input{
		Transport: TransportSMTP, FromEmail: "dns@example.org", FromName: "DNS Lab",
		ReplyTo: "ops@example.org", SMTPHost: "127.0.0.1", SMTPPort: port, SMTPSecurity: "none",
	}, "admin"); err != nil {
		t.Fatal(err)
	}
}

// --- take-over of earlier settings ---------------------------------------

func TestEarlierSMTPSettingsAreTakenOver(t *testing.T) {
	database := openDB(t)
	migrateUpTo(t, database, "0034")
	keyring := newKeyring(t)
	ciphertext, err := keyring.Encrypt([]byte("smtp-secret"), contextSMTPPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(context.Background(), `
		INSERT INTO notification_smtp_config (id, host, port, tls_mode, username, password_ciphertext,
			from_email, from_name, reply_to, updated_at, updated_by)
		VALUES ('default', 'smtp.example.org', 465, 'tls', 'mailer', ?, 'dns@example.org', 'DNS', 'ops@example.org', ?, 'admin')`,
		ciphertext, db.Now()); err != nil {
		t.Fatal(err)
	}
	migrateUpTo(t, database, "")

	service := NewService(database, keyring, slog.New(slog.NewTextHandler(io.Discard, nil)), EnvSecrets{}, "https://zoneforge.example.org", nil)
	st, err := service.load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode != ModeLive || st.Transport != TransportSMTP || st.SMTP.Host != "smtp.example.org" ||
		st.SMTP.Port != 465 || st.SMTP.Security != "tls" || !st.SMTP.Auth || st.SMTP.Username != "mailer" ||
		st.FromEmail != "dns@example.org" || st.FromName != "DNS" || st.ReplyTo != "ops@example.org" {
		t.Fatalf("settings not taken over: %+v", st.Settings)
	}
	if st.LogRetentionDays != 90 {
		t.Fatalf("retention %d, want 90", st.LogRetentionDays)
	}
	password, err := service.smtpPassword(st)
	if err != nil || password != "smtp-secret" {
		t.Fatalf("password not usable after take-over: %q %v", password, err)
	}
}

func TestEmptyEarlierSettingsStartSwitchedOff(t *testing.T) {
	service, _ := newTestService(t)
	settings, err := service.Settings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if settings.Mode != ModeOff || settings.Status != StatusNotConfigured || settings.LogRetentionDays != 90 {
		t.Fatalf("unexpected start: %+v", settings)
	}
}

// --- saving and activating -------------------------------------------------

func TestSavingNeverActivates(t *testing.T) {
	service, _ := newTestService(t)
	ctx := context.Background()

	// Incomplete values can be saved.
	result, err := service.Save(ctx, Input{Transport: TransportM365App, M365TenantID: "contoso"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if result.Settings.Status != StatusNotConfigured || result.Settings.Mode != ModeOff {
		t.Fatalf("incomplete settings: %+v", result.Settings)
	}

	saveSMTP(t, service, 2525)
	settings, _ := service.Settings(ctx)
	if settings.Status != StatusSavedInactive || settings.Mode != ModeOff {
		t.Fatalf("complete settings must stay inactive: %+v", settings)
	}
}

func TestLiveNeedsASuccessfulCheck(t *testing.T) {
	service, _ := newTestService(t)
	ctx := context.Background()

	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	port := closed.Addr().(*net.TCPAddr).Port
	_ = closed.Close()
	saveSMTP(t, service, port)

	settings, check, err := service.SetMode(ctx, ModeLive, "admin")
	if err != ErrCheckFailed || check == nil || check.OK || settings.Mode != ModeOff {
		t.Fatalf("live without a working server: mode %s, check %+v, err %v", settings.Mode, check, err)
	}

	server := startSMTP(t)
	saveSMTP(t, service, server.port())
	settings, check, err = service.SetMode(ctx, ModeLive, "admin")
	if err != nil || !check.OK || settings.Mode != ModeLive || settings.Status != StatusActive {
		t.Fatalf("live with a working server: %+v %+v %v", settings, check, err)
	}
	if len(server.received()) != 0 {
		t.Fatal("the check sent a message")
	}
}

// --- modes -------------------------------------------------------------------

func TestModeOffOnlyLogs(t *testing.T) {
	service, database := newTestService(t)
	result, err := service.Send(context.Background(), Message{To: []string{"user@example.org"}, Subject: "Hello", Body: "secret body"}, Context{Trigger: "test.trigger"})
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != StatusNotSent || queueLength(t, database) != 0 {
		t.Fatalf("mode off: %+v", result)
	}
}

func TestSimulationPreparesEverythingButSendsNothing(t *testing.T) {
	service, database := newTestService(t)
	server := startSMTP(t)
	saveSMTP(t, service, server.port())
	setMode(t, database, ModeSimulation)

	result, err := service.Send(context.Background(), Message{To: []string{"user@example.org"}, Subject: "Hello", Body: "the body text"},
		Context{Trigger: "auth.password_reset", ActorUserID: "u1", ActorName: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	service.processQueue(context.Background())
	if result.Status != StatusSimulated || queueLength(t, database) != 0 || len(server.received()) != 0 {
		t.Fatalf("simulation: %+v, received %d", result, len(server.received()))
	}
	entries := logEntries(t, service)
	if len(entries) != 1 || entries[0].Trigger != "auth.password_reset" || entries[0].ActorName != "alice" ||
		entries[0].MessageID == "" || entries[0].Subject != "Hello" || entries[0].FromName != "DNS Lab" {
		t.Fatalf("log entry: %+v", entries)
	}
	assertNoContentStored(t, database, "the body text")
}

func TestSimulationWorksWithoutTransport(t *testing.T) {
	service, database := newTestService(t)
	setMode(t, database, ModeSimulation)
	result, err := service.Send(context.Background(), Message{To: []string{"user@example.org"}, Subject: "Hi", Body: "x"}, Context{})
	if err != nil || result.Status != StatusSimulated {
		t.Fatalf("simulation without transport: %+v %v", result, err)
	}
}

// --- live sending, queue and retries -----------------------------------------

func TestLiveSendsOverSMTPWithHeaders(t *testing.T) {
	service, database := newTestService(t)
	server := startSMTP(t)
	saveSMTP(t, service, server.port())
	setMode(t, database, ModeLive)

	result, err := service.Send(context.Background(), Message{To: []string{"user@example.org"}, Subject: "Reset password", Body: "Link: https://zoneforge.example.org/reset"}, Context{Trigger: "auth.password_reset"})
	if err != nil || result.Status != StatusPending {
		t.Fatalf("send: %+v %v", result, err)
	}
	service.processQueue(context.Background())

	messages := server.received()
	if len(messages) != 1 {
		t.Fatalf("received %d messages", len(messages))
	}
	raw := messages[0]
	for _, want := range []string{"Auto-Submitted: auto-generated", "X-Auto-Response-Suppress: All", `From: "DNS Lab" <dns@example.org>`, "Reply-To: <ops@example.org>", "To: <user@example.org>"} {
		if !strings.Contains(raw, want) {
			t.Fatalf("message misses %q:\n%s", want, raw)
		}
	}
	entries := logEntries(t, service)
	if entries[0].Status != StatusSent || entries[0].Attempts != 1 || !strings.Contains(raw, "<"+entries[0].MessageID+">") {
		t.Fatalf("log after sending: %+v", entries[0])
	}
	if queueLength(t, database) != 0 {
		t.Fatal("sent message stayed in the queue")
	}
	assertNoContentStored(t, database, "zoneforge.example.org/reset")
}

func TestFailedAttemptsAreRetriedThenGiveUp(t *testing.T) {
	service, database := newTestService(t)
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	port := closed.Addr().(*net.TCPAddr).Port
	_ = closed.Close()
	saveSMTP(t, service, port)
	setMode(t, database, ModeLive)

	now := time.Now()
	service.now = func() time.Time { return now }
	if _, err := service.Send(context.Background(), Message{To: []string{"user@example.org"}, Subject: "S", Body: "B"}, Context{}); err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= 4; attempt++ {
		service.processQueue(context.Background())
		entry := logEntries(t, service)[0]
		if entry.Attempts != attempt {
			t.Fatalf("attempt %d recorded as %d", attempt, entry.Attempts)
		}
		if attempt < 4 && (entry.Status != StatusPending || queueLength(t, database) != 1) {
			t.Fatalf("after attempt %d: %+v", attempt, entry)
		}
		// Nothing happens before the wait is over.
		service.processQueue(context.Background())
		if logEntries(t, service)[0].Attempts != attempt {
			t.Fatal("retried before the wait was over")
		}
		if attempt < 4 {
			now = now.Add(retryDelays[attempt-1] + time.Second)
			if _, err := database.ExecContext(context.Background(),
				"UPDATE mail_queue SET next_attempt_at = ?", now.UTC().Add(-time.Second).Format("2006-01-02T15:04:05.000Z")); err != nil {
				t.Fatal(err)
			}
		}
	}
	entry := logEntries(t, service)[0]
	if entry.Status != StatusFailed || queueLength(t, database) != 0 || entry.Response == "" {
		t.Fatalf("final state: %+v", entry)
	}
}

func TestSwitchingOffStopsWaitingMessages(t *testing.T) {
	service, database := newTestService(t)
	server := startSMTP(t)
	saveSMTP(t, service, server.port())
	setMode(t, database, ModeLive)
	if _, err := service.Send(context.Background(), Message{To: []string{"user@example.org"}, Subject: "S", Body: "B"}, Context{}); err != nil {
		t.Fatal(err)
	}
	setMode(t, database, ModeOff)
	service.processQueue(context.Background())
	if len(server.received()) != 0 || logEntries(t, service)[0].Status != StatusNotSent {
		t.Fatal("a waiting message was sent after switching off")
	}
}

func TestTestMailIsAlwaysReal(t *testing.T) {
	service, database := newTestService(t)
	server := startSMTP(t)
	saveSMTP(t, service, server.port())
	setMode(t, database, ModeSimulation)

	result, err := service.SendTest(context.Background(), "admin@example.org", Context{ActorName: "admin"}, "Test", "Body")
	if err != nil || result.Status != StatusSent || len(server.received()) != 1 {
		t.Fatalf("test mail in simulation: %+v %v %d", result, err, len(server.received()))
	}
	if entry := logEntries(t, service)[0]; entry.Kind != KindTest || entry.ActorName != "admin" {
		t.Fatalf("test mail log: %+v", entry)
	}
}

func TestCheckIsLogged(t *testing.T) {
	service, _ := newTestService(t)
	server := startSMTP(t)
	saveSMTP(t, service, server.port())
	result := service.Check(context.Background(), "admin")
	if !result.OK {
		t.Fatalf("check failed: %+v", result)
	}
	entry := logEntries(t, service)[0]
	if entry.Kind != KindCheck || entry.Status != StatusChecked {
		t.Fatalf("check log: %+v", entry)
	}
	settings, _ := service.Settings(context.Background())
	if !settings.LastCheck.OK || settings.LastCheck.At == "" {
		t.Fatalf("last check not stored: %+v", settings.LastCheck)
	}
}

func TestCleanupKeepsWaitingMessages(t *testing.T) {
	service, database := newTestService(t)
	ctx := context.Background()
	old := time.Now().UTC().Add(-91 * 24 * time.Hour).Format("2006-01-02T15:04:05.000Z")
	if _, err := database.ExecContext(ctx, `INSERT INTO mail_log (id, created_at, updated_at, status) VALUES ('old', ?, ?, 'sent'), ('waiting', ?, ?, 'pending'), ('new', ?, ?, 'sent')`,
		old, old, old, old, db.Now(), db.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx, `INSERT INTO mail_queue (log_id, next_attempt_at, message_ciphertext, recipients_json) VALUES ('waiting', ?, 'x', '[]')`, db.Now()); err != nil {
		t.Fatal(err)
	}
	removed, err := service.CleanupLog(ctx)
	if err != nil || removed != 1 {
		t.Fatalf("removed %d, %v", removed, err)
	}
}

func assertNoContentStored(t *testing.T, database *db.DB, content string) {
	t.Helper()
	rows, err := database.QueryContext(context.Background(), "SELECT * FROM mail_log")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	columns, _ := rows.Columns()
	for rows.Next() {
		values := make([]any, len(columns))
		pointers := make([]any, len(columns))
		for i := range values {
			pointers[i] = &values[i]
		}
		if err := rows.Scan(pointers...); err != nil {
			t.Fatal(err)
		}
		for i, value := range values {
			if text, ok := value.(string); ok && strings.Contains(text, content) {
				t.Fatalf("message content stored in mail_log.%s", columns[i])
			}
		}
	}
}

// --- Microsoft ------------------------------------------------------------

type microsoftFake struct {
	server       *httptest.Server
	mu           sync.Mutex
	mime         []byte
	path         string
	tokenForms   []url.Values
	refreshToken string
	failRefresh  bool
}

func startMicrosoft(t *testing.T) *microsoftFake {
	t.Helper()
	fake := &microsoftFake{refreshToken: "refresh-1"}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
			_ = r.ParseForm()
			fake.mu.Lock()
			fake.tokenForms = append(fake.tokenForms, r.PostForm)
			fail := fake.failRefresh && r.PostForm.Get("grant_type") == "refresh_token"
			fake.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if fail {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"AADSTS700082: expired"}`))
				return
			}
			next := "refresh-" + time.Now().Format("150405.000000000")
			fake.mu.Lock()
			fake.refreshToken = next
			fake.mu.Unlock()
			idClaims := base64.RawURLEncoding.EncodeToString([]byte(`{"email":"sender@example.org"}`))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "access-token", "token_type": "Bearer", "expires_in": 3600,
				"refresh_token": next, "id_token": "e30." + idClaims + ".sig",
			})
		case strings.HasSuffix(r.URL.Path, "/sendMail"):
			if r.Header.Get("Authorization") != "Bearer access-token" || r.Header.Get("Content-Type") != "text/plain" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			raw, _ := io.ReadAll(r.Body)
			decoded, err := base64.StdEncoding.DecodeString(string(raw))
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			fake.mu.Lock()
			fake.mime, fake.path = decoded, r.URL.Path
			fake.mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
		case strings.HasSuffix(r.URL.Path, "/v1.0/me"):
			_ = json.NewEncoder(w).Encode(map[string]string{"mail": "sender@example.org"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	fake.server = httptest.NewServer(mux)
	t.Cleanup(fake.server.Close)
	return fake
}

func (s *Service) useFake(fake *microsoftFake) {
	s.loginBase, s.graphBase = fake.server.URL, fake.server.URL
	s.httpClient = fake.server.Client()
}

func TestM365ApplicationSendsMIMEThroughGraph(t *testing.T) {
	service, database := newTestService(t)
	fake := startMicrosoft(t)
	service.useFake(fake)
	secret := "app-secret"
	if _, err := service.Save(context.Background(), Input{
		Transport: TransportM365App, FromEmail: "dns@example.org", FromName: "DNS Lab",
		M365TenantID: "contoso.example", M365ClientID: "client-1", M365Secret: &secret,
	}, "admin"); err != nil {
		t.Fatal(err)
	}
	setMode(t, database, ModeLive)
	if _, err := service.Send(context.Background(), Message{To: []string{"user@example.org"}, Subject: "S", Body: "B"}, Context{}); err != nil {
		t.Fatal(err)
	}
	service.processQueue(context.Background())

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.path != "/v1.0/users/dns@example.org/sendMail" || !strings.Contains(string(fake.mime), "Auto-Submitted: auto-generated") {
		t.Fatalf("graph request: %s\n%s", fake.path, fake.mime)
	}
	form := fake.tokenForms[0]
	if form.Get("grant_type") != "client_credentials" || form.Get("scope") != "https://graph.microsoft.com/.default" {
		t.Fatalf("token request: %v", form)
	}
	if logEntries(t, service)[0].Status != StatusSent {
		t.Fatal("not marked sent")
	}
}

func TestConnectingAnAccountAndRenewingItsToken(t *testing.T) {
	service, database := newTestService(t)
	fake := startMicrosoft(t)
	service.useFake(fake)
	ctx := context.Background()
	secret := "account-secret"
	if _, err := service.Save(ctx, Input{
		Transport: TransportMSAccount, AccountType: "consumers", AccountClientID: "client-2",
		AccountSecret: &secret, AccountRoute: RouteGraph,
	}, "admin"); err != nil {
		t.Fatal(err)
	}

	target, err := service.BeginConnect(ctx, "binding-1")
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := url.Parse(target)
	query := parsed.Query()
	if !strings.HasSuffix(parsed.Path, "/consumers/oauth2/v2.0/authorize") || query.Get("code_challenge_method") != "S256" ||
		query.Get("redirect_uri") != "https://zoneforge.example.org/mail/oauth/callback" ||
		!strings.Contains(query.Get("scope"), "offline_access") {
		t.Fatalf("authorization address: %s", target)
	}

	if _, err := service.CompleteConnect(ctx, query.Get("state"), "code", "another-browser", "admin"); err == nil {
		t.Fatal("a callback from another browser was accepted")
	}
	target, _ = service.BeginConnect(ctx, "binding-1")
	parsed, _ = url.Parse(target)
	account, err := service.CompleteConnect(ctx, parsed.Query().Get("state"), "code", "binding-1", "admin")
	if err != nil || account != "sender@example.org" {
		t.Fatalf("connect: %q %v", account, err)
	}
	if fake.tokenForms[len(fake.tokenForms)-1].Get("code_verifier") == "" {
		t.Fatal("the code was exchanged without PKCE verifier")
	}

	settings, _ := service.Settings(ctx)
	if !settings.Account.Connected || settings.Account.Account != "sender@example.org" || settings.FromEmail != "sender@example.org" {
		t.Fatalf("after connecting: %+v", settings.Account)
	}
	st, _ := service.load(ctx)
	before := st.refreshTokenCiphertext

	// Renewal keeps the rotated refresh token.
	service.now = func() time.Time { return time.Now().Add(8 * 24 * time.Hour) }
	service.RefreshAccountIfDue(ctx)
	st, _ = service.load(ctx)
	if st.refreshTokenCiphertext == before || st.Account.TokenExpired {
		t.Fatal("token not renewed")
	}

	// A failing renewal marks the connection expired.
	fake.mu.Lock()
	fake.failRefresh = true
	fake.mu.Unlock()
	service.now = func() time.Time { return time.Now().Add(20 * 24 * time.Hour) }
	service.RefreshAccountIfDue(ctx)
	settings, _ = service.Settings(ctx)
	if !settings.Account.TokenExpired {
		t.Fatal("failed renewal not marked")
	}
	setMode(t, database, ModeLive)
	settings, _ = service.Settings(ctx)
	if settings.Status != StatusActiveCheckFail {
		t.Fatalf("expired connection shown as %s", settings.Status)
	}

	// Secrets never appear in what the interface receives.
	raw, _ := json.Marshal(settings)
	for _, secretValue := range []string{"account-secret", "refresh-", "access-token"} {
		if strings.Contains(string(raw), secretValue) {
			t.Fatalf("settings expose %q", secretValue)
		}
	}
}

func TestEnvironmentSecretsTakePrecedence(t *testing.T) {
	service, _ := newTestService(t)
	service.env = EnvSecrets{SMTPPassword: "from-file"}
	stored := "from-interface"
	if _, err := service.Save(context.Background(), Input{
		Transport: TransportSMTP, FromEmail: "dns@example.org", SMTPHost: "smtp.example.org", SMTPPort: 587,
		SMTPSecurity: "starttls", SMTPAuth: true, SMTPUsername: "u", SMTPPassword: &stored,
	}, "admin"); err != nil {
		t.Fatal(err)
	}
	st, _ := service.load(context.Background())
	password, _ := service.smtpPassword(st)
	if password != "from-file" || !st.SMTP.PasswordFromEnv {
		t.Fatalf("environment secret not used: %q", password)
	}
}

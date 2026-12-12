// Command zoneforge is the single runtime artefact: HTTP server, embedded
// user interface and the self-contained health check in one binary.
package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"zoneforge/internal/acme"
	"zoneforge/internal/app"
	"zoneforge/internal/audit"
	"zoneforge/internal/auth"
	"zoneforge/internal/authlog"
	"zoneforge/internal/certtool"
	"zoneforge/internal/clusters"
	"zoneforge/internal/config"
	"zoneforge/internal/crypto"
	"zoneforge/internal/db"
	"zoneforge/internal/dns/dnssec"
	"zoneforge/internal/federation"
	"zoneforge/internal/health"
	"zoneforge/internal/i18n"
	"zoneforge/internal/integrations"
	"zoneforge/internal/logbuffer"
	"zoneforge/internal/mail"
	"zoneforge/internal/metrics"
	"zoneforge/internal/nodes"
	"zoneforge/internal/notify"
	"zoneforge/internal/operations"
	"zoneforge/internal/registration"
	"zoneforge/internal/setup"
	"zoneforge/internal/sso"
	"zoneforge/internal/templates"
	"zoneforge/internal/tsig"
	"zoneforge/internal/users"
	"zoneforge/internal/zones"
	"zoneforge/migrations"
)

// Injected at link time from the VERSION file - the single human-maintained
// version truth. Never hardcode a version string anywhere else.
var (
	version   = "dev"
	buildDate = "unknown"
)

func main() {
	command := "serve"
	if len(os.Args) > 1 {
		command = os.Args[1]
	}

	switch command {
	case "serve":
		if err := runServe(); err != nil {
			fmt.Fprintf(os.Stderr, "zoneforge: startup failed: %v\n", err)
			os.Exit(1)
		}
	case "healthcheck":
		if err := runHealthcheck(); err != nil {
			fmt.Fprintf(os.Stderr, "zoneforge: healthcheck failed: %v\n", err)
			os.Exit(1)
		}
	case "version", "--version", "-v":
		fmt.Printf("zoneforge %s (built %s)\n", version, buildDate)
	case "help", "--help", "-h":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "zoneforge: unknown command %q\n\n", command)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Println(`zoneforge - PowerDNS management

Usage:
  zoneforge serve         start the HTTP server (default)
  zoneforge healthcheck   probe the local instance, used by Docker
  zoneforge version       print version and build date`)
}

func runServe() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	// Everything that goes to stdout is also kept in memory, so the interface
	// can show the recent tail without shell access.
	logs := logbuffer.New(2000)
	log := app.NewLoggerWithBuffer(cfg, logs)
	log.Info("starting zoneforge",
		"version", version,
		"build_date", buildDate,
		"db_driver", cfg.DBDriver)

	ctx := context.Background()

	// The keyring is built before anything touches the database: if the master
	// key is unusable, stopping now is far better than discovering it when the
	// first encrypted value has to be read.
	keyring, err := crypto.NewKeyring(cfg.MasterKey)
	if err != nil {
		return err
	}

	database, err := db.Open(ctx, cfg.DBDriver, cfg.DBDSN)
	if err != nil {
		return err
	}
	defer func() { _ = database.Close() }()

	migrationFS, err := migrations.For(string(database.Dialect))
	if err != nil {
		return err
	}

	applied, err := db.Migrate(ctx, database, migrationFS)
	if err != nil {
		return fmt.Errorf("applying migrations: %w", err)
	}
	if len(applied) > 0 {
		log.Info("migrations applied", "count", len(applied), "versions", applied)
	} else {
		log.Info("database schema is up to date")
	}

	userStore := users.NewStore(database).WithCrypto(keyring)
	setupService := setup.NewService(database, userStore)

	if err := setupService.EnsureInstanceRow(ctx, "Zoneforge", cfg.PublicURL); err != nil {
		return err
	}

	federationService := federation.NewService(database, keyring, version)
	if _, err := federationService.EnsureInstanceUUID(ctx); err != nil {
		return fmt.Errorf("initialising federation instance identity: %w", err)
	}

	state, err := setupService.State(ctx)
	if err != nil {
		return err
	}
	if state.SetupRequired {
		log.Warn("this instance has no administrator yet; the first caller of " +
			"the setup endpoint creates it")
	} else {
		log.Info("instance is set up", "users", state.UserCount)
	}

	if len(cfg.TrustedProxies) == 0 {
		log.Warn("no trusted proxies configured; forwarded headers will be ignored")
	}

	authService := auth.NewService(database, userStore, strings.HasPrefix(cfg.PublicURL, "https://"))
	authLog, err := authlog.Open(cfg.AuthLogFile)
	if err != nil {
		return fmt.Errorf("ZONEFORGE_AUTH_LOG_FILE: %w", err)
	}
	if authLog != nil {
		defer authLog.Close()
		log.Info("sign-in log enabled", "path", cfg.AuthLogFile)
	}
	authService.SetAuthLog(authLog, log)
	nodeStore := nodes.NewStore(database, keyring)
	certStore := certtool.NewStore(database, keyring)

	// Zoneforge trusts every stored certificate without assigning it to a node.
	// Load the trust bundle once at startup; the store keeps it current after
	// certificate changes.
	if err := certStore.Refresh(ctx); err != nil {
		log.Warn("certificates could not be loaded", "error", err)
	}
	nodeStore.SetTrustSource(certStore.TrustBundle)

	// Single sign-on. The service exists even while the feature is switched
	// off: it holds the configuration and answers the question whether an
	// account may sign in locally.
	ssoService := sso.NewService(database, keyring, userStore, authService, cfg.PublicURL, log, certStore.TrustBundle)
	ssoService.SetEnvironment(sso.Environment{
		Issuer: cfg.OIDCIssuer, ClientID: cfg.OIDCClientID, ClientSecret: cfg.OIDCClientSecret,
	})
	authService.SetLocalLoginPolicy(ssoService.LocalLoginAllowed)
	ssoService.OnAccountRemoved = func(ctx context.Context, userID, username, reason string) {
		_ = audit.Record(ctx, database, audit.Event{
			ActorType: audit.ActorSystem, ActorName: "identity provider",
			Action: "user.deleted", ObjectType: "user", ObjectID: userID, ObjectLabel: username,
			Message: "account without access removed after its period ran out (" + reason + ")",
		})
	}
	ssoService.OnSessionsEnded = func(ctx context.Context, userID, reason string, count int64) {
		_ = audit.Record(ctx, database, audit.Event{
			ActorType: audit.ActorSystem, ActorName: "identity provider",
			Action: "auth.sso_sessions_ended", ObjectType: "user", ObjectID: userID,
			Message: fmt.Sprintf("%d session(s) ended: %s", count, reason),
		})
	}
	ssoService.OnLinkChanged = func(ctx context.Context, change sso.LinkChange) {
		action, message := "group.external_followed",
			fmt.Sprintf("%s renamed at the identity provider: %q is now %q", change.Kind, change.Previous, change.Current)
		switch {
		case change.Missing:
			action, message = "group.external_missing",
				fmt.Sprintf("%s %q no longer exists at the identity provider", change.Kind, change.Previous)
		case change.Restored && change.Previous == change.Current:
			action, message = "group.external_restored",
				fmt.Sprintf("%s %q exists at the identity provider again", change.Kind, change.Current)
		}
		_ = audit.Record(ctx, database, audit.Event{
			ActorType: audit.ActorSystem, ActorName: "identity provider",
			Action: action, ObjectType: "group", ObjectID: change.GroupID, Message: message,
		})
	}

	if removed, err := authService.CleanupExpired(ctx); err != nil {
		log.Warn("cleaning up expired sessions", "error", err)
	} else if removed > 0 {
		log.Info("expired sessions removed", "count", removed)
	}

	if !strings.HasPrefix(cfg.PublicURL, "https://") {
		log.Warn("public URL is not https; session cookies will be sent without the Secure flag",
			"public_url", cfg.PublicURL)
	}

	clusterStore := clusters.NewStore(database)
	zoneStore := zones.NewStore(database)
	operationStore := operations.NewStore(database).WithLogger(log)
	orchestrator := zones.NewOrchestrator(zoneStore, nodeStore, clusterStore, operationStore)
	dnssecService := dnssec.NewService(cfg.Resolver)
	tsigStore := tsig.NewStore(database, nodeStore, keyring)
	templateStore := templates.NewStore(database)

	// Cluster synchronisation installs the cluster key itself.
	orchestrator.SetTSIGStore(tsigAdapter{store: tsigStore})
	tokenStore := integrations.NewStore(database)
	apiKeyStore := integrations.NewAPIKeyStore(database)
	acmeStore := acme.NewStore(database, keyring)
	rolloverStore := dnssec.NewRolloverStore(database, dnssecService)
	notifier := notify.NewService(database, keyring, state.InstanceName, log)
	mailer := mail.NewService(database, keyring, log, mail.EnvSecrets{
		SMTPPassword:        cfg.MailSMTPPassword,
		M365ClientSecret:    cfg.MailM365ClientSecret,
		AccountClientSecret: cfg.MailAccountClientSecret,
	}, cfg.PublicURL, notifier.InstanceName)
	notifier.SetMailer(mailer)
	operationStore.WithFinishHook(func(ctx context.Context, operation *operations.Operation) {
		if operation.Status != operations.StatusFailed && operation.Status != operations.StatusPartial {
			return
		}
		notifier.Dispatch(ctx, notify.Event{
			Kind: notify.EventOperationFailed, Severity: "warning",
			Subject: i18n.TC(ctx, "notifications.subject.operation_failed", i18n.P{"name": operation.ObjectLabel}),
			Message: operation.Message,
			Details: map[string]any{
				"operation_id": operation.ID, "type": operation.Type,
				"status": operation.Status, "object_type": operation.ObjectType,
			},
		})
	})
	runner := operations.NewRunner(operationStore)
	metricStore := metrics.NewStore(database)
	registrationClient := registration.NewClientWithDatabase(database)

	// Passkeys need a usable public URL; without one the rest of the product
	// still works, only this login path is unavailable.
	passkeys, err := auth.NewPasskeys(database, userStore, cfg.PublicURL, state.InstanceName)
	passkeyProblem := ""
	if err != nil {
		passkeyProblem = err.Error()
		log.Warn("passkeys unavailable", "error", err)
		passkeys = nil
	}

	scheduler := health.NewScheduler(nodeStore, clusterStore, zoneStore, orchestrator, authService, log)
	scheduler.Notifier = notifier
	scheduler.Cleaner = database
	scheduler.Metrics = metricStore
	if passkeys != nil {
		scheduler.Challenges = passkeys
	}

	server := app.New(cfg, app.BuildInfo{Version: version, BuildDate: buildDate}, log, app.Deps{
		DB:             database,
		Setup:          setupService,
		Keyring:        keyring,
		Auth:           authService,
		Users:          userStore,
		Nodes:          nodeStore,
		Certificates:   certStore,
		Clusters:       clusterStore,
		Zones:          zoneStore,
		Operations:     operationStore,
		Orchestrator:   orchestrator,
		DNSSEC:         dnssecService,
		TSIG:           tsigStore,
		Templates:      templateStore,
		Rollover:       rolloverStore,
		Notify:         notifier,
		Mail:           mailer,
		Runner:         runner,
		Logs:           logs,
		Metrics:        metricStore,
		Passkeys:       passkeys,
		PasskeyProblem: passkeyProblem,
		Tokens:         tokenStore,
		APIKeys:        apiKeyStore,
		ACME:           acmeStore,
		Scheduler:      scheduler,
		Federation:     federationService,
		Registration:   registrationClient,
		SSO:            ssoService,
	})

	// The scheduler stops when the process does. It only reads, so an
	// interrupted round leaves nothing half-written on a name server. Build the
	// HTTP server first because its constructor applies persisted runtime
	// settings, including local hostname overrides, before the first check.
	schedulerCtx, stopScheduler := context.WithCancel(ctx)
	defer stopScheduler()
	scheduler.Run(schedulerCtx)
	go ssoService.Run(schedulerCtx)
	go mailer.Run(schedulerCtx)
	go runFederationHealthChecks(schedulerCtx, federationService, log)
	go runFederationIdentitySync(schedulerCtx, federationService, userStore, log)

	return server.Run()
}

func runFederationHealthChecks(ctx context.Context, service *federation.Service, log interface {
	Warn(string, ...any)
}) {
	run := func() {
		connections, err := service.ListConnections(ctx)
		if err != nil {
			log.Warn("listing connections for federation health check failed", "error", err)
			return
		}
		var wg sync.WaitGroup
		for i := range connections {
			id := connections[i].ID
			wg.Add(1)
			go func() {
				defer wg.Done()
				probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				// RefreshConnection records both successful and failed probes in the
				// connection row. A powered-off remote is an expected operating
				// condition, so do not emit a warning every minute here.
				_, _ = service.RefreshConnection(probeCtx, id)
			}()
		}
		wg.Wait()
	}

	run()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}

func runFederationIdentitySync(ctx context.Context, service *federation.Service, userStore *users.Store, log interface {
	Warn(string, ...any)
}) {
	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()
	run := func() {
		usersList, err := userStore.List(ctx)
		if err != nil {
			log.Warn("listing users for periodic federation sync failed", "error", err)
			return
		}
		for connectionID, syncErr := range service.PushIdentitiesAll(ctx, usersList) {
			log.Warn("periodic federation identity sync failed", "connection_id", connectionID, "error", syncErr)
		}
	}
	run()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}

// runHealthcheck exists so the runtime image needs neither curl nor wget just
// to satisfy Docker. It talks to the loopback address, because the configured
// listen address is usually a wildcard.
func runHealthcheck() error {
	addr := strings.TrimSpace(os.Getenv("ZONEFORGE_LISTEN_ADDR"))
	if addr == "" {
		addr = "0.0.0.0:8080"
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid ZONEFORGE_LISTEN_ADDR %q: %w", addr, err)
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	url := fmt.Sprintf("http://%s/health/live", net.JoinHostPort(host, port))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}

	resp, err := (&http.Client{Timeout: 4 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d from %s", resp.StatusCode, url)
	}
	return nil
}

// tsigAdapter connects the key store with cluster synchronisation.
//
// Needed because internal/zones must not depend on internal/tsig - the
// dependency would be circular. The adapter translates exactly the three
// methods required there.
type tsigAdapter struct {
	store *tsig.Store
}

func (a tsigAdapter) ByID(ctx context.Context, id string) (*zones.TSIGKeyInfo, error) {
	key, err := a.store.ByID(ctx, id)
	if err != nil {
		return nil, err
	}
	return &zones.TSIGKeyInfo{
		ID: key.ID, Name: key.Name, Algorithm: key.Algorithm,
	}, nil
}

func (a tsigAdapter) InstallOn(ctx context.Context, keyID, nodeID string) error {
	return a.store.InstallOn(ctx, keyID, nodeID)
}

func (a tsigAdapter) AssignToZone(ctx context.Context, keyID, zoneName, primaryNodeID string,
	secondaryNodeIDs []string) ([]string, error) {
	return a.store.AssignToZone(ctx, keyID, zoneName, primaryNodeID, secondaryNodeIDs)
}

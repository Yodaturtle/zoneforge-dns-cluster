package sso

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"zoneforge/internal/auth"
	"zoneforge/internal/crypto"
	"zoneforge/internal/db"
	"zoneforge/internal/i18n"
	"zoneforge/internal/netguard"
	"zoneforge/internal/users"
)

// CallbackPath is where the provider sends the browser back to. It is part of
// the client registration at the provider, so it must never change silently.
const (
	LoginPath              = "/auth/oidc/login"
	CallbackPath           = "/auth/oidc/callback"
	BackchannelLogoutPath  = "/auth/oidc/backchannel-logout"
	FrontchannelLogoutPath = "/auth/oidc/frontchannel-logout"
	// SignedOutPath is the page shown after signing out. It must not forward
	// to the provider again, or signing out would sign straight back in.
	SignedOutPath = "/logged-out"
	// LocalLoginPath shows the local form even when the login page forwards
	// to the provider.
	LocalLoginPath = "/login?local=1"
	// ConfirmedPath is where the window used for a confirmation or a trial
	// sign-in ends up.
	ConfirmedPath = "/sso/confirmed"

	// The addresses of earlier versions. They stay reachable, and they keep
	// being sent to a provider that has them registered, until an
	// administrator has registered the new ones there.
	LegacyLoginPath             = "/api/v1/auth/sso/start"
	LegacyCallbackPath          = "/api/v1/auth/sso/callback"
	LegacyBackchannelLogoutPath = "/api/v1/auth/sso/backchannel-logout"
	LegacySignedOutPath         = "/?signed_out=1"
)

// providerTTL is how long the discovery document is trusted. Signing keys are
// refreshed independently by the key set as soon as an unknown key shows up.
const providerTTL = time.Hour

// Service is the single sign-on integration.
type Service struct {
	db        *db.DB
	keyring   *crypto.Keyring
	users     *users.Store
	auth      *auth.Service
	publicURL string
	log       *slog.Logger

	// trust returns additional certificate authorities in PEM form: the same
	// certificates the instance already trusts for its name servers. A
	// provider behind an internal certificate authority then needs no extra
	// configuration.
	trust func() string

	// env holds what the environment of the process prescribes.
	env Environment

	config atomic.Pointer[Config]

	mu       sync.Mutex
	provider *providerHandle

	// recheckMu keeps two passes over the provider sessions from overlapping;
	// kick asks the loop for a pass now instead of at the next tick.
	recheckMu sync.Mutex
	kick      chan struct{}

	// dirMu guards the last reading of the provider's directory; dirFetch
	// keeps two readings from running at once.
	dirMu     sync.Mutex
	directory *directorySnapshot
	dirFetch  sync.Mutex

	// OnSessionsEnded is told when sessions were ended on the provider's word.
	// Optional; used for the audit trail.
	OnSessionsEnded func(ctx context.Context, userID, reason string, count int64)
	// OnLinkChanged is told when an assignment followed a rename at the
	// provider or lost its counterpart there. Optional; for the audit trail.
	OnLinkChanged func(ctx context.Context, change LinkChange)
	// OnAccountRemoved is told when an account without access was deleted
	// after its period ran out. Optional; for the audit trail.
	OnAccountRemoved func(ctx context.Context, userID, username, reason string)

	// graphBase is where Microsoft Graph is reached. Only tests change it.
	graphBase string
	// syncAt is when the directory was last read on the service's own account.
	syncAt time.Time
}

// NewService wires the integration. trust may be nil.
func NewService(database *db.DB, keyring *crypto.Keyring, userStore *users.Store, authService *auth.Service, publicURL string, log *slog.Logger, trust func() string) *Service {
	if log == nil {
		log = slog.Default()
	}
	return &Service{
		db: database, keyring: keyring, users: userStore, auth: authService,
		publicURL: strings.TrimRight(publicURL, "/"), log: log, trust: trust,
		kick: make(chan struct{}, 1),
	}
}

// PublicURL is the address this instance is reached at. Every address handed
// to the provider is built from it, never from what a request claims.
func (s *Service) PublicURL() string { return s.publicURL }

// Addresses are the values to register at the provider.
type Addresses struct {
	Root               string `json:"root"`
	Home               string `json:"home"`
	Redirect           string `json:"redirect"`
	PostLogout         string `json:"post_logout"`
	WebOrigin          string `json:"web_origin"`
	BackchannelLogout  string `json:"backchannel_logout"`
	FrontchannelLogout string `json:"frontchannel_logout"`
	LocalLogin         string `json:"local_login"`
}

// Addresses returns the addresses in their current form.
func (s *Service) Addresses() Addresses {
	return Addresses{
		Root: s.publicURL, Home: s.publicURL + "/", WebOrigin: s.publicURL,
		Redirect:           s.publicURL + CallbackPath,
		PostLogout:         s.publicURL + SignedOutPath,
		BackchannelLogout:  s.publicURL + BackchannelLogoutPath,
		FrontchannelLogout: s.publicURL + FrontchannelLogoutPath,
		LocalLogin:         s.publicURL + LocalLoginPath,
	}
}

// LegacyAddresses returns the addresses earlier versions asked to register.
func (s *Service) LegacyAddresses() Addresses {
	return Addresses{
		Root: s.publicURL, Home: s.publicURL + "/", WebOrigin: s.publicURL,
		Redirect:          s.publicURL + LegacyCallbackPath,
		PostLogout:        s.publicURL + LegacySignedOutPath,
		BackchannelLogout: s.publicURL + LegacyBackchannelLogoutPath,
		LocalLogin:        s.publicURL + "/?local=1",
	}
}

// redirectURL is the address sent to the provider with a sign-in. It has to
// be the one registered there, character by character.
func (s *Service) redirectURL(cfg Config) string {
	if cfg.LegacyPaths {
		return s.publicURL + LegacyCallbackPath
	}
	return s.publicURL + CallbackPath
}

func (s *Service) postLogoutURL(cfg Config) string {
	if cfg.LegacyPaths {
		return s.publicURL + LegacySignedOutPath
	}
	return s.publicURL + SignedOutPath
}

type providerHandle struct {
	issuer   string
	clientID string
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	logout   *oidc.IDTokenVerifier
	// access checks the signature of an access token without expecting this
	// client as its audience.
	access *oidc.IDTokenVerifier
	// skew is how far the clocks of provider and instance may differ.
	skew      time.Duration
	endpoints providerEndpoints
	client    *http.Client
	fetchedAt time.Time
}

// providerEndpoints are the parts of the discovery document the library does
// not expose itself.
type providerEndpoints struct {
	EndSession                string   `json:"end_session_endpoint"`
	BackchannelLogoutSupport  bool     `json:"backchannel_logout_supported"`
	FrontchannelLogoutSupport bool     `json:"frontchannel_logout_supported"`
	ScopesSupported           []string `json:"scopes_supported"`
	TokenAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
}

// httpClient talks to the provider. Timeouts are short: a person is waiting
// in front of a login page while these requests run.
func (s *Service) httpClient() *http.Client {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if s.trust != nil {
		if extra := strings.TrimSpace(s.trust()); extra != "" {
			pool.AppendCertsFromPEM([]byte(extra))
		}
	}

	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			Proxy:                 netguard.Default.Proxy,
			DialContext:           netguard.Default.DialContext(&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}),
			TLSClientConfig:       &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
			MaxIdleConnsPerHost:   4,
			IdleConnTimeout:       60 * time.Second,
		},
		// None of the endpoints used here redirects. Following one would let a
		// response move a request that carries the client secret elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (s *Service) dropProvider() {
	s.mu.Lock()
	s.provider = nil
	s.mu.Unlock()
}

// discover loads the provider's discovery document. Split from handle so the
// settings page can test an address before it is saved.
func (s *Service) discover(ctx context.Context, cfg Config, issuer string) (*providerHandle, error) {
	// Whatever is stored, nothing is sent to an address that is not protected.
	issuer, err := ValidateIssuer(ctx, issuer)
	if err != nil {
		return nil, err
	}
	clientID := cfg.ClientID
	if clientID == "" {
		clientID = "unset"
	}

	client := s.httpClient()
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, client), issuer)
	if err != nil {
		return nil, err
	}

	skew := time.Duration(cfg.ClockSkewSeconds) * time.Second
	if skew < 0 || skew > maxClockSkewSeconds*time.Second {
		skew = 0
	}
	handle := &providerHandle{
		issuer: issuer, clientID: cfg.ClientID, provider: provider, client: client,
		fetchedAt: time.Now(), skew: skew,
		// The lifetime of every token is checked by hand (see checkTimes): the
		// library knows no tolerance for clocks that differ by a few seconds.
		verifier: provider.Verifier(&oidc.Config{ClientID: clientID, SkipExpiryCheck: true}),
		// A logout token carries no nonce and, with some providers, no expiry.
		logout: provider.Verifier(&oidc.Config{ClientID: clientID, SkipExpiryCheck: true}),
		access: provider.Verifier(&oidc.Config{SkipClientIDCheck: true, SkipExpiryCheck: true}),
	}
	if err := provider.Claims(&handle.endpoints); err != nil {
		return nil, fmt.Errorf("reading the discovery document: %w", err)
	}
	return handle, nil
}

// handle returns the provider for the stored configuration, loading it when
// needed. A failed discovery is not remembered: the provider may be back a
// second later, and the next person should not be told it is still down.
func (s *Service) handle(ctx context.Context, cfg Config) (*providerHandle, error) {
	s.mu.Lock()
	cached := s.provider
	s.mu.Unlock()

	if cached != nil && cached.issuer == cfg.Issuer && cached.clientID == cfg.ClientID &&
		time.Since(cached.fetchedAt) < providerTTL {
		return cached, nil
	}

	fresh, err := s.discover(ctx, cfg, cfg.Issuer)
	if err != nil {
		if cached != nil && cached.issuer == cfg.Issuer && cached.clientID == cfg.ClientID {
			// An older document is better than none: endpoints rarely move,
			// and the key set refreshes itself.
			s.log.Warn("identity provider discovery failed, using the previous document",
				slog.String("error", err.Error()))
			return cached, nil
		}
		return nil, err
	}

	s.mu.Lock()
	s.provider = fresh
	s.mu.Unlock()
	return fresh, nil
}

// oauthConfig builds the client for one request.
func (s *Service) oauthConfig(cfg Config, handle *providerHandle) (*oauth2.Config, error) {
	secret, err := s.clientSecret(cfg)
	if err != nil {
		return nil, err
	}
	return &oauth2.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: secret,
		Endpoint:     handle.provider.Endpoint(),
		RedirectURL:  s.redirectURL(cfg),
		Scopes:       strings.Fields(cfg.Scopes),
	}, nil
}

// withClient makes both libraries use the client with the instance's trust
// store and timeouts instead of the process default.
func withClient(ctx context.Context, handle *providerHandle) context.Context {
	return context.WithValue(oidc.ClientContext(ctx, handle.client), oauth2.HTTPClient, handle.client)
}

// TestResult is what the settings page shows after testing an address.
type TestResult struct {
	Issuer                   string   `json:"issuer"`
	AuthorizationEndpoint    string   `json:"authorization_endpoint"`
	TokenEndpoint            string   `json:"token_endpoint"`
	EndSessionEndpoint       string   `json:"end_session_endpoint"`
	BackchannelLogoutSupport bool     `json:"backchannel_logout_supported"`
	ScopesSupported          []string `json:"scopes_supported"`
}

// Test loads the discovery document of an address without saving anything.
func (s *Service) Test(ctx context.Context, issuer string) (TestResult, error) {
	validated, err := ValidateIssuer(ctx, issuer)
	if err != nil {
		return TestResult{}, err
	}

	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	handle, err := s.discover(ctx, Config{ClientID: "zoneforge-test"}, validated)
	if err != nil {
		return TestResult{}, &ValidationError{Message: discoveryMessage(ctx, err)}
	}
	endpoint := handle.provider.Endpoint()
	return TestResult{
		Issuer:                   validated,
		AuthorizationEndpoint:    endpoint.AuthURL,
		TokenEndpoint:            endpoint.TokenURL,
		EndSessionEndpoint:       handle.endpoints.EndSession,
		BackchannelLogoutSupport: handle.endpoints.BackchannelLogoutSupport,
		ScopesSupported:          handle.endpoints.ScopesSupported,
	}, nil
}

// discoveryMessage turns the usual discovery failures into something an
// administrator can act on.
func discoveryMessage(ctx context.Context, err error) string {
	var validation *ValidationError
	if errors.As(err, &validation) {
		return validation.Message
	}
	text := err.Error()
	switch {
	case errors.Is(err, context.DeadlineExceeded) || strings.Contains(text, "Client.Timeout"):
		return i18n.TC(ctx, "sso.check.timeout")
	case strings.Contains(text, "did not match the issuer"):
		return i18n.TC(ctx, "sso.discovery.issuer_mismatch")
	case strings.Contains(text, "certificate"):
		return i18n.TC(ctx, "sso.discovery.certificate_rejected", i18n.P{"reason": text})
	case strings.Contains(text, "404"):
		return i18n.TC(ctx, "sso.discovery.not_found")
	default:
		return i18n.TC(ctx, "sso.check.unreachable", i18n.P{"reason": text})
	}
}

// checkTimes checks the lifetime of a token, allowing for clocks that differ
// by the configured tolerance and no more.
func (h *providerHandle) checkTimes(token *oidc.IDToken) error {
	now := time.Now()
	if !token.Expiry.IsZero() && now.After(token.Expiry.Add(h.skew)) {
		return fmt.Errorf("token expired at %s", token.Expiry.UTC().Format(time.RFC3339))
	}
	if !token.IssuedAt.IsZero() && token.IssuedAt.After(now.Add(h.skew)) {
		return fmt.Errorf("token issued in the future (%s)", token.IssuedAt.UTC().Format(time.RFC3339))
	}
	return nil
}

// checkAuthorizedParty checks the "azp" claim: when the provider names the
// party a token was issued to, it has to be this client. required is set for
// tokens whose audience does not name this client, where azp is the only tie.
func (h *providerHandle) checkAuthorizedParty(claims map[string]any, required bool) error {
	azp, present := claims["azp"].(string)
	if !present || azp == "" {
		if required {
			return errors.New("the token does not name the client it was issued to")
		}
		return nil
	}
	if azp != h.clientID {
		return fmt.Errorf("the token was issued to another client (%s)", truncate(azp, 80))
	}
	return nil
}

// Package registration retrieves public domain registration data.
//
// Supported TLDs use RDAP with IANA bootstrap discovery. .de is deliberately
// excluded from programmatic registration lookups. Zoneforge only links to
// DENIC's public domain query for these zones.
package registration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"zoneforge/internal/db"
	"zoneforge/internal/i18n"
)

const defaultBootstrapURL = "https://data.iana.org/rdap/dns.json"

var (
	ErrNoService     = errors.New("no RDAP service published for this top-level domain")
	ErrNotFound      = errors.New("no public registration object was found for this domain")
	ErrDEUnsupported = errors.New("registration lookup is disabled for .de domains")
)

type Client struct {
	http           *http.Client
	bootstrapURL   string
	overrides      map[string]string
	persistent     *persistentCache
	cacheTTL       time.Duration
	requestTimeout time.Duration

	mu             sync.Mutex
	bootstrap      bootstrapDocument
	bootstrapUntil time.Time
	lookups        map[string]cachedResult
}

type cachedResult struct {
	value       Result
	retrievedAt time.Time
}

type bootstrapDocument struct {
	Services [][][]string `json:"services"`
}

type Result struct {
	RequestedDomain string    `json:"requested_domain"`
	Domain          string    `json:"domain"`
	UnicodeDomain   string    `json:"unicode_domain,omitempty"`
	SourceURL       string    `json:"source_url"`
	SourceKind      string    `json:"source_kind,omitempty"`
	RDAPServer      string    `json:"rdap_server"`
	Status          []string  `json:"status"`
	Nameservers     []string  `json:"nameservers"`
	Events          []Event   `json:"events"`
	Registrar       *Contact  `json:"registrar,omitempty"`
	Contacts        []Contact `json:"contacts"`
	Notices         []string  `json:"notices"`
	DNSSEC          bool      `json:"dnssec"`
	Redacted        bool      `json:"redacted"`
	RetrievedAt     time.Time `json:"retrieved_at"`
	Stale           bool      `json:"stale,omitempty"`
	LookupWarning   string    `json:"lookup_warning,omitempty"`
}

type Event struct {
	Action string `json:"action"`
	Date   string `json:"date"`
}

type Contact struct {
	Roles        []string `json:"roles"`
	Handle       string   `json:"handle,omitempty"`
	RegistrarID  string   `json:"registrar_id,omitempty"`
	Name         string   `json:"name,omitempty"`
	Organization string   `json:"organization,omitempty"`
	Email        string   `json:"email,omitempty"`
	Phone        string   `json:"phone,omitempty"`
	Address      string   `json:"address,omitempty"`
}

type domainResponse struct {
	ObjectClassName string            `json:"objectClassName"`
	LDHName         string            `json:"ldhName"`
	UnicodeName     string            `json:"unicodeName"`
	Status          []string          `json:"status"`
	Nameservers     []nameserver      `json:"nameservers"`
	Events          []rdapEvent       `json:"events"`
	Entities        []entity          `json:"entities"`
	Notices         []notice          `json:"notices"`
	Remarks         []notice          `json:"remarks"`
	Redacted        []json.RawMessage `json:"redacted"`
	SecureDNS       *struct {
		DelegationSigned bool `json:"delegationSigned"`
	} `json:"secureDNS"`
}

type nameserver struct {
	LDHName     string `json:"ldhName"`
	UnicodeName string `json:"unicodeName"`
}

type rdapEvent struct {
	Action string `json:"eventAction"`
	Date   string `json:"eventDate"`
}

type notice struct {
	Title       string   `json:"title"`
	Description []string `json:"description"`
}

type entity struct {
	Handle     string          `json:"handle"`
	Roles      []string        `json:"roles"`
	VCardArray json.RawMessage `json:"vcardArray"`
	PublicIDs  []publicID      `json:"publicIds"`
	Entities   []entity        `json:"entities"`
}

type publicID struct {
	Type       string `json:"type"`
	Identifier string `json:"identifier"`
}

func NewClient() *Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = safeDialContext
	transport.TLSHandshakeTimeout = 5 * time.Second
	transport.ResponseHeaderTimeout = 8 * time.Second
	return &Client{
		http: &http.Client{
			Timeout:   12 * time.Second,
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 4 {
					return errors.New("too many RDAP redirects")
				}
				if req.URL.Scheme != "https" {
					return errors.New("RDAP redirect is not HTTPS")
				}
				return nil
			},
		},
		bootstrapURL:   defaultBootstrapURL,
		cacheTTL:       24 * time.Hour,
		requestTimeout: 12 * time.Second,
		overrides:      make(map[string]string),
		lookups:        make(map[string]cachedResult),
	}
}

// NewClientWithDatabase enables the persistent registration cache. The normal
// constructor remains available for isolated tests.
func NewClientWithDatabase(database *db.DB) *Client {
	client := NewClient()
	client.persistent = newPersistentCache(database)
	return client
}

// SetCacheTTL changes how long successful registry responses are considered
// fresh. Manual refreshes always bypass this interval.
func (c *Client) SetCacheTTL(ttl time.Duration) {
	if ttl < time.Hour {
		ttl = time.Hour
	}
	c.mu.Lock()
	c.cacheTTL = ttl
	c.mu.Unlock()
}

// NewTestClient exists for deterministic unit tests and does not weaken the
// production constructor. Test servers may use HTTP on loopback.
func NewTestClient(client *http.Client, bootstrapURL string) *Client {
	return &Client{
		http: client, bootstrapURL: bootstrapURL,
		cacheTTL: 24 * time.Hour, requestTimeout: 12 * time.Second,
		overrides: make(map[string]string), lookups: make(map[string]cachedResult),
	}
}

// IsDEDomain reports whether a zone belongs to the .de namespace.
func IsDEDomain(domain string) bool {
	normalized := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	return strings.HasSuffix(normalized, ".de")
}

func (c *Client) Lookup(ctx context.Context, domain string) (Result, error) {
	return c.lookup(ctx, domain, false)
}

// LookupFresh bypasses the short-lived domain result cache. The IANA bootstrap
// remains cached because its mapping changes independently of one domain lookup.
func (c *Client) LookupFresh(ctx context.Context, domain string) (Result, error) {
	return c.lookup(ctx, domain, true)
}

func (c *Client) lookup(ctx context.Context, domain string, fresh bool) (Result, error) {
	requested := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if requested == "" || !strings.Contains(requested, ".") {
		return Result{}, errors.New("domain name is invalid")
	}

	// .de is intentionally excluded from all programmatic registration
	// lookups. This guard applies to both normal and forced refresh calls, so
	// no current or future UI path can accidentally contact DENIC here.
	if IsDEDomain(requested) {
		return Result{}, ErrDEUnsupported
	}

	var stale Result
	var staleRetrievedAt time.Time
	var haveStale bool

	c.mu.Lock()
	cacheTTL := c.cacheTTL
	if cacheTTL <= 0 {
		cacheTTL = 24 * time.Hour
	}
	if cached, ok := c.lookups[requested]; ok {
		stale = cached.value
		staleRetrievedAt = cached.retrievedAt
		haveStale = true
		if !fresh && time.Since(cached.retrievedAt) < cacheTTL {
			c.mu.Unlock()
			return cached.value, nil
		}
	}
	c.mu.Unlock()

	if c.persistent != nil {
		cached, retrievedAt, ok, err := c.persistent.load(ctx, requested)
		if err == nil && ok {
			stale = cached
			staleRetrievedAt = retrievedAt
			haveStale = true
			c.mu.Lock()
			c.lookups[requested] = cachedResult{value: cached, retrievedAt: retrievedAt}
			c.mu.Unlock()
			if !fresh && time.Since(retrievedAt) < cacheTTL {
				return cached, nil
			}
		}
	}

	lookupCtx := ctx
	cancel := func() {}
	c.mu.Lock()
	requestTimeout := c.requestTimeout
	c.mu.Unlock()
	if requestTimeout > 0 {
		lookupCtx, cancel = context.WithTimeout(ctx, requestTimeout)
	}
	defer cancel()

	result, err := c.lookupRemote(lookupCtx, requested)
	if err == nil {
		result.RequestedDomain = requested
		result.RetrievedAt = time.Now().UTC()
		result.Stale = false
		result.LookupWarning = ""
		c.mu.Lock()
		c.lookups[requested] = cachedResult{value: result, retrievedAt: result.RetrievedAt}
		c.mu.Unlock()
		if c.persistent != nil {
			cacheCtx, cacheCancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = c.persistent.save(cacheCtx, requested, result)
			cacheCancel()
		}
		return result, nil
	}

	if haveStale {
		stale.Stale = true
		stale.LookupWarning = i18n.TC(ctx, "registration.live_failed")
		if stale.RetrievedAt.IsZero() {
			stale.RetrievedAt = staleRetrievedAt
		}
		return stale, nil
	}
	return Result{}, err
}

func (c *Client) lookupRemote(ctx context.Context, requested string) (Result, error) {
	labels := strings.Split(requested, ".")
	bootstrap := bootstrapDocument{}
	needsBootstrap := c.overrideBaseURL(requested) == ""
	if needsBootstrap {
		loaded, err := c.loadBootstrap(ctx)
		if err != nil {
			return Result{}, fmt.Errorf("loading IANA RDAP bootstrap: %w", err)
		}
		bootstrap = loaded
	}

	var lastErr error
	for start := 0; start <= len(labels)-2; start++ {
		candidate := strings.Join(labels[start:], ".")
		base := c.overrideBaseURL(candidate)
		if base == "" {
			var err error
			base, err = findBaseURL(bootstrap, candidate)
			if err != nil {
				if errors.Is(err, ErrNoService) {
					return Result{}, err
				}
				lastErr = err
				continue
			}
		}
		result, err := c.lookupAt(ctx, candidate, base)
		if err == nil {
			return result, nil
		}
		if errors.Is(err, ErrNotFound) {
			continue
		}
		lastErr = err
	}
	if lastErr != nil {
		return Result{}, lastErr
	}
	return Result{}, ErrNotFound
}

func (c *Client) overrideBaseURL(domain string) string {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" {
		return ""
	}
	labels := strings.Split(domain, ".")
	for start := 0; start < len(labels); start++ {
		suffix := strings.Join(labels[start:], ".")
		if base := strings.TrimSpace(c.overrides[suffix]); base != "" {
			return base
		}
	}
	return ""
}

func (c *Client) lookupAt(ctx context.Context, domain, base string) (Result, error) {
	endpoint, err := url.Parse(base)
	if err != nil {
		return Result{}, fmt.Errorf("invalid RDAP service URL: %w", err)
	}
	if endpoint.Scheme != "https" && !isTestLoopbackURL(endpoint) {
		return Result{}, errors.New("RDAP service is not HTTPS")
	}
	endpoint.Path = strings.TrimSuffix(endpoint.Path, "/") + "/domain/" + url.PathEscape(domain)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return Result{}, err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "Zoneforge RDAP client")

	resp, err := c.http.Do(req)
	if err != nil {
		return Result{}, fmt.Errorf("RDAP lookup failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return Result{}, ErrNotFound
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return Result{}, errors.New("RDAP service rate limit reached; try again later")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return Result{}, fmt.Errorf("RDAP service returned HTTP %d", resp.StatusCode)
	}

	var payload domainResponse
	decoder := json.NewDecoder(io.LimitReader(resp.Body, 2<<20))
	if err := decoder.Decode(&payload); err != nil {
		return Result{}, fmt.Errorf("decoding RDAP response: %w", err)
	}
	if payload.ObjectClassName != "" && payload.ObjectClassName != "domain" {
		return Result{}, errors.New("RDAP response is not a domain object")
	}
	result := parseDomainResponse(domain, base, endpoint.String(), payload)
	if strings.TrimSpace(payload.LDHName) != "" {
		result.Domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(payload.LDHName)), ".")
	}
	return result, nil
}

func (c *Client) loadBootstrap(ctx context.Context) (bootstrapDocument, error) {
	c.mu.Lock()
	if time.Now().Before(c.bootstrapUntil) && len(c.bootstrap.Services) > 0 {
		cached := c.bootstrap
		c.mu.Unlock()
		return cached, nil
	}
	c.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.bootstrapURL, nil)
	if err != nil {
		return bootstrapDocument{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Zoneforge RDAP client")
	resp, err := c.http.Do(req)
	if err != nil {
		return bootstrapDocument{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return bootstrapDocument{}, fmt.Errorf("IANA bootstrap returned HTTP %d", resp.StatusCode)
	}

	var document bootstrapDocument
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&document); err != nil {
		return bootstrapDocument{}, err
	}
	if len(document.Services) == 0 {
		return bootstrapDocument{}, errors.New("IANA bootstrap contains no services")
	}

	c.mu.Lock()
	c.bootstrap = document
	c.bootstrapUntil = time.Now().Add(24 * time.Hour)
	c.mu.Unlock()
	return document, nil
}

func findBaseURL(document bootstrapDocument, domain string) (string, error) {
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	bestLabels := -1
	best := ""
	for _, service := range document.Services {
		if len(service) != 2 {
			continue
		}
		for _, suffix := range service[0] {
			suffix = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(suffix)), ".")
			if suffix == "" || (domain != suffix && !strings.HasSuffix(domain, "."+suffix)) {
				continue
			}
			labels := strings.Count(suffix, ".") + 1
			if labels <= bestLabels {
				continue
			}
			candidate := preferredHTTPS(service[1])
			if candidate == "" {
				continue
			}
			bestLabels = labels
			best = candidate
		}
	}
	if best == "" {
		return "", ErrNoService
	}
	if !strings.HasSuffix(best, "/") {
		best += "/"
	}
	return best, nil
}

func preferredHTTPS(urls []string) string {
	for _, candidate := range urls {
		if strings.HasPrefix(strings.ToLower(candidate), "https://") {
			return candidate
		}
	}
	return ""
}

func parseDomainResponse(domain, base, source string, payload domainResponse) Result {
	displayDomain := strings.TrimSpace(payload.UnicodeName)
	if displayDomain == "" {
		displayDomain = strings.TrimSpace(payload.LDHName)
	}
	if displayDomain == "" {
		displayDomain = domain
	}
	result := Result{
		Domain:        strings.TrimSuffix(strings.TrimSpace(payload.LDHName), "."),
		UnicodeDomain: strings.TrimSuffix(strings.TrimSpace(displayDomain), "."),
		SourceURL:     source, SourceKind: "rdap", RDAPServer: base,
		Status:   append([]string(nil), payload.Status...),
		Redacted: len(payload.Redacted) > 0,
	}
	if result.Domain == "" {
		result.Domain = domain
	}
	if payload.SecureDNS != nil {
		result.DNSSEC = payload.SecureDNS.DelegationSigned
	}
	for _, item := range payload.Nameservers {
		name := strings.TrimSpace(item.UnicodeName)
		if name == "" {
			name = strings.TrimSpace(item.LDHName)
		}
		if name != "" {
			result.Nameservers = append(result.Nameservers, strings.TrimSuffix(name, "."))
		}
	}
	sort.Strings(result.Nameservers)
	for _, item := range payload.Events {
		if item.Action != "" || item.Date != "" {
			result.Events = append(result.Events, Event{Action: item.Action, Date: item.Date})
		}
	}

	contacts := flattenEntities(payload.Entities)
	for i := range contacts {
		contact := contacts[i]
		if hasRole(contact.Roles, "registrar") && result.Registrar == nil {
			copy := contact
			result.Registrar = &copy
			continue
		}
		result.Contacts = append(result.Contacts, contact)
	}
	for _, item := range append(payload.Notices, payload.Remarks...) {
		text := strings.TrimSpace(strings.Join(item.Description, " "))
		lowerNotice := strings.ToLower(item.Title + " " + text)
		if strings.Contains(lowerNotice, "redact") || strings.Contains(lowerNotice, "privacy") {
			result.Redacted = true
		}
		if item.Title != "" && text != "" {
			text = item.Title + ": " + text
		} else if text == "" {
			text = strings.TrimSpace(item.Title)
		}
		if text != "" {
			result.Notices = append(result.Notices, text)
		}
	}
	return result
}

func flattenEntities(items []entity) []Contact {
	var result []Contact
	var walk func([]entity)
	walk = func(entities []entity) {
		for _, item := range entities {
			contact := contactFromEntity(item)
			if len(contact.Roles) > 0 || contact.Name != "" || contact.Organization != "" || contact.Email != "" || contact.Phone != "" || contact.Handle != "" {
				result = append(result, contact)
			}
			walk(item.Entities)
		}
	}
	walk(items)
	return result
}

func contactFromEntity(item entity) Contact {
	contact := Contact{Roles: append([]string(nil), item.Roles...), Handle: item.Handle}
	for _, id := range item.PublicIDs {
		if strings.EqualFold(strings.TrimSpace(id.Type), "IANA Registrar ID") {
			contact.RegistrarID = strings.TrimSpace(id.Identifier)
		}
	}
	parseVCard(item.VCardArray, &contact)
	return contact
}

func parseVCard(raw json.RawMessage, contact *Contact) {
	if len(raw) == 0 || string(raw) == "null" {
		return
	}
	var top []json.RawMessage
	if json.Unmarshal(raw, &top) != nil || len(top) < 2 {
		return
	}
	var properties [][]any
	if json.Unmarshal(top[1], &properties) != nil {
		return
	}
	for _, property := range properties {
		if len(property) < 4 {
			continue
		}
		name, _ := property[0].(string)
		switch strings.ToLower(name) {
		case "fn":
			contact.Name = firstText(property[3])
		case "org":
			contact.Organization = firstText(property[3])
		case "email":
			if contact.Email == "" {
				contact.Email = firstText(property[3])
			}
		case "tel":
			if contact.Phone == "" {
				contact.Phone = firstText(property[3])
			}
		case "adr":
			if contact.Address == "" {
				contact.Address = addressText(property[3])
			}
		}
	}
}

func firstText(value any) string {
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	case []any:
		parts := make([]string, 0, len(typed))
		for _, entry := range typed {
			if text := firstText(entry); text != "" {
				parts = append(parts, text)
			}
		}
		return strings.Join(parts, " · ")
	default:
		return ""
	}
}

func addressText(value any) string {
	parts := []string{}
	var collect func(any)
	collect = func(current any) {
		switch typed := current.(type) {
		case string:
			if text := strings.TrimSpace(typed); text != "" {
				parts = append(parts, text)
			}
		case []any:
			for _, entry := range typed {
				collect(entry)
			}
		}
	}
	collect(value)
	return strings.Join(parts, ", ")
}

func hasRole(roles []string, wanted string) bool {
	for _, role := range roles {
		if strings.EqualFold(role, wanted) {
			return true
		}
	}
	return false
}

func safeDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	var public []net.IPAddr
	for _, resolved := range addresses {
		if isPublicIP(resolved.IP) {
			public = append(public, resolved)
		}
	}
	if len(public) == 0 {
		return nil, errors.New("registration endpoint resolves only to private or non-routable addresses")
	}

	// Do not dial addresses serially. Registries commonly publish IPv4 and IPv6;
	// a host with a broken route for one family must not spend the complete
	// request timeout waiting before the other family gets a chance. The staggered race
	// keeps the SSRF protection above while retaining Happy-Eyeballs-like behaviour.
	type dialResult struct {
		conn net.Conn
		err  error
	}
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan dialResult, len(public))

	for index, resolved := range public {
		resolved := resolved
		delay := time.Duration(index) * 150 * time.Millisecond
		go func() {
			if delay > 0 {
				timer := time.NewTimer(delay)
				defer timer.Stop()
				select {
				case <-dialCtx.Done():
					results <- dialResult{err: dialCtx.Err()}
					return
				case <-timer.C:
				}
			}
			dialer := &net.Dialer{Timeout: 4 * time.Second, KeepAlive: 30 * time.Second}
			conn, err := dialer.DialContext(dialCtx, network, net.JoinHostPort(resolved.IP.String(), port))
			if err == nil && dialCtx.Err() != nil {
				_ = conn.Close()
				results <- dialResult{err: dialCtx.Err()}
				return
			}
			results <- dialResult{conn: conn, err: err}
		}()
	}

	var lastErr error
	for range public {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case result := <-results:
			if result.err == nil && result.conn != nil {
				cancel()
				return result.conn, nil
			}
			if result.err != nil && !errors.Is(result.err, context.Canceled) {
				lastErr = result.err
			}
		}
	}
	if lastErr == nil {
		lastErr = errors.New("registration endpoint could not be reached")
	}
	return nil, lastErr
}

func isPublicIP(ip net.IP) bool {
	return ip != nil && !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() &&
		!ip.IsLinkLocalMulticast() && !ip.IsUnspecified() && !ip.IsMulticast()
}

func isTestLoopbackURL(target *url.URL) bool {
	ip := net.ParseIP(target.Hostname())
	return target.Scheme == "http" && ip != nil && ip.IsLoopback()
}

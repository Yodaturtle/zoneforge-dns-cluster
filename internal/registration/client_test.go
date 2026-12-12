package registration

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"zoneforge/internal/db"
)

func TestFindBaseURLUsesLongestSuffixAndHTTPS(t *testing.T) {
	document := bootstrapDocument{Services: [][][]string{
		{{"com"}, {"http://insecure.example/", "https://registry.example/rdap/"}},
		{{"example.com"}, {"https://special.example/rdap/"}},
	}}
	got, err := findBaseURL(document, "www.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if got != "https://special.example/rdap/" {
		t.Fatalf("unexpected base URL %q", got)
	}
}

func TestLookupParsesPublicContacts(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bootstrap":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"services":[[["test"],["` + server.URL + `/rdap/"]]]}`))
		case "/rdap/domain/example.test":
			w.Header().Set("Content-Type", "application/rdap+json")
			_, _ = w.Write([]byte(`{
				"objectClassName":"domain",
				"ldhName":"example.test",
				"status":["active"],
				"secureDNS":{"delegationSigned":true},
				"redacted":[{"name":{"type":"Registrant Name"}}],
				"nameservers":[{"ldhName":"ns1.example.test."}],
				"events":[{"eventAction":"registration","eventDate":"2026-01-02T03:04:05Z"}],
				"entities":[
				  {"handle":"REG-1","roles":["registrar"],"publicIds":[{"type":"IANA Registrar ID","identifier":"123"}],"vcardArray":["vcard",[["fn",{},"text","Example Registrar"],["email",{},"text","abuse@example.test"]]]},
				  {"handle":"CONTACT-1","roles":["technical"],"vcardArray":["vcard",[["fn",{},"text","Tech Contact"],["org",{},"text","Example Org"],["tel",{},"text","+1-555-0100"]]]}
				],
				"notices":[{"title":"Terms","description":["Public RDAP data"]}]
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := NewTestClient(server.Client(), server.URL+"/bootstrap")
	result, err := client.Lookup(context.Background(), "example.test")
	if err != nil {
		t.Fatal(err)
	}
	if result.Registrar == nil || result.Registrar.Name != "Example Registrar" || result.Registrar.RegistrarID != "123" {
		t.Fatalf("unexpected registrar: %#v", result.Registrar)
	}
	if len(result.Contacts) != 1 || result.Contacts[0].Name != "Tech Contact" {
		t.Fatalf("unexpected contacts: %#v", result.Contacts)
	}
	if len(result.Nameservers) != 1 || result.Nameservers[0] != "ns1.example.test" {
		t.Fatalf("unexpected nameservers: %#v", result.Nameservers)
	}
	if !result.DNSSEC || !result.Redacted || result.RetrievedAt.IsZero() {
		t.Fatalf("expected DNSSEC/redaction/retrieval metadata: %#v", result)
	}
}

func TestLookupFallsBackFromHostedZoneToRegisteredParent(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bootstrap":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"services":[[["test"],["` + server.URL + `/rdap/"]]]}`))
		case "/rdap/domain/sub.example.test":
			http.NotFound(w, r)
		case "/rdap/domain/example.test":
			w.Header().Set("Content-Type", "application/rdap+json")
			_, _ = w.Write([]byte(`{"objectClassName":"domain","ldhName":"example.test"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := NewTestClient(server.Client(), server.URL+"/bootstrap")
	result, err := client.Lookup(context.Background(), "sub.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if result.RequestedDomain != "sub.example.test" || result.Domain != "example.test" {
		t.Fatalf("unexpected fallback result: %#v", result)
	}
}

func TestLookupFreshBypassesDomainCache(t *testing.T) {
	var domainRequests int
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bootstrap":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"services":[[["test"],["` + server.URL + `/rdap/"]]]}`))
		case "/rdap/domain/example.test":
			domainRequests++
			w.Header().Set("Content-Type", "application/rdap+json")
			_, _ = w.Write([]byte(`{"objectClassName":"domain","ldhName":"example.test"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := NewTestClient(server.Client(), server.URL+"/bootstrap")
	if _, err := client.Lookup(context.Background(), "example.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Lookup(context.Background(), "example.test"); err != nil {
		t.Fatal(err)
	}
	if domainRequests != 1 {
		t.Fatalf("cached lookup made %d RDAP requests, want 1", domainRequests)
	}
	if _, err := client.LookupFresh(context.Background(), "example.test"); err != nil {
		t.Fatal(err)
	}
	if domainRequests != 2 {
		t.Fatalf("fresh lookup made %d RDAP requests in total, want 2", domainRequests)
	}
}

func TestDELookupIsDisabledForNormalAndFreshRequests(t *testing.T) {
	var requests int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		http.Error(w, "unexpected request", http.StatusInternalServerError)
	}))
	defer server.Close()

	client := NewTestClient(server.Client(), server.URL+"/bootstrap")
	for _, fresh := range []bool{false, true} {
		var err error
		if fresh {
			_, err = client.LookupFresh(context.Background(), "example.de")
		} else {
			_, err = client.Lookup(context.Background(), "example.de")
		}
		if !errors.Is(err, ErrDEUnsupported) {
			t.Fatalf(".de lookup returned %v, want ErrDEUnsupported", err)
		}
	}
	if requests != 0 {
		t.Fatalf("disabled .de lookup made %d network requests, want 0", requests)
	}
}

func TestPersistentCacheSurvivesClientRestart(t *testing.T) {
	ctx := context.Background()
	database, err := db.Open(ctx, "sqlite", "file:"+t.TempDir()+"/registration-cache.db")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if _, err := database.ExecContext(ctx, `
		CREATE TABLE registration_cache (
			domain TEXT PRIMARY KEY,
			payload_json TEXT NOT NULL,
			retrieved_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		)`); err != nil {
		t.Fatal(err)
	}

	var domainRequests int
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bootstrap":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"services":[[["test"],["` + server.URL + `/rdap/"]]]}`))
		case "/rdap/domain/example.test":
			domainRequests++
			w.Header().Set("Content-Type", "application/rdap+json")
			_, _ = w.Write([]byte(`{"objectClassName":"domain","ldhName":"example.test"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	first := NewTestClient(server.Client(), server.URL+"/bootstrap")
	first.persistent = newPersistentCache(database)
	if _, err := first.Lookup(ctx, "example.test"); err != nil {
		t.Fatal(err)
	}
	if domainRequests != 1 {
		t.Fatalf("first lookup made %d RDAP requests, want 1", domainRequests)
	}

	second := NewTestClient(server.Client(), server.URL+"/bootstrap")
	second.persistent = newPersistentCache(database)
	result, err := second.Lookup(ctx, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	if result.Domain != "example.test" {
		t.Fatalf("unexpected cached domain %q", result.Domain)
	}
	if domainRequests != 1 {
		t.Fatalf("persistent cache did not prevent a second RDAP request: %d", domainRequests)
	}
}

func TestStaleCacheIsReturnedWhenRegistryRefreshFails(t *testing.T) {
	ctx := context.Background()
	database, err := db.Open(ctx, "sqlite", "file:"+t.TempDir()+"/registration-stale.db")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if _, err := database.ExecContext(ctx, `
		CREATE TABLE registration_cache (
			domain TEXT PRIMARY KEY,
			payload_json TEXT NOT NULL,
			retrieved_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		)`); err != nil {
		t.Fatal(err)
	}

	failDomain := false
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bootstrap":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"services":[[["test"],["` + server.URL + `/rdap/"]]]}`))
		case "/rdap/domain/example.test":
			if failDomain {
				http.Error(w, "temporary registry failure", http.StatusBadGateway)
				return
			}
			w.Header().Set("Content-Type", "application/rdap+json")
			_, _ = w.Write([]byte(`{"objectClassName":"domain","ldhName":"example.test"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := NewTestClient(server.Client(), server.URL+"/bootstrap")
	client.persistent = newPersistentCache(database)
	if _, err := client.Lookup(ctx, "example.test"); err != nil {
		t.Fatal(err)
	}

	old := time.Now().Add(-48 * time.Hour).UTC().Format(time.RFC3339Nano)
	if _, err := database.ExecContext(ctx, "UPDATE registration_cache SET retrieved_at = ? WHERE domain = ?", old, "example.test"); err != nil {
		t.Fatal(err)
	}
	client.mu.Lock()
	client.lookups = make(map[string]cachedResult)
	client.mu.Unlock()
	client.SetCacheTTL(24 * time.Hour)
	failDomain = true

	result, err := client.Lookup(ctx, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	if !result.Stale || result.LookupWarning == "" {
		t.Fatalf("expected stale cached result with warning, got %#v", result)
	}
}

package powerdns

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// fakeNode stands in for a PowerDNS instance. Testing against the real thing
// belongs in the integration suite; here the point is that the adapter builds
// the right requests and reads the answers correctly.
func fakeNode(t *testing.T, handler http.HandlerFunc) (*Client, *httptest.Server) {
	t.Helper()

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	client, err := New(Options{
		BaseURL:  server.URL,
		ServerID: "localhost",
		APIKey:   "test-key",
		// httptest listens on loopback, which the dialer blocks by default.
		AllowLoopback: true,
	})
	if err != nil {
		t.Fatalf("building client: %v", err)
	}
	return client, server
}

func TestServerInfoSendsAPIKeyAndReadsVersion(t *testing.T) {
	var gotPath, gotKey string

	client, _ := fakeNode(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotKey = r.Header.Get("X-API-Key")
		_ = json.NewEncoder(w).Encode(Server{
			ID: "localhost", DaemonType: "authoritative", Version: "4.9.3",
		})
	})

	server, err := client.ServerInfo(context.Background())
	if err != nil {
		t.Fatalf("ServerInfo: %v", err)
	}

	if gotPath != "/api/v1/servers/localhost" {
		t.Errorf("unexpected path %q", gotPath)
	}
	if gotKey != "test-key" {
		t.Errorf("API key was not sent, got %q", gotKey)
	}
	if server.Version != "4.9.3" {
		t.Errorf("expected version 4.9.3, got %q", server.Version)
	}
}

func TestDialAddressPreservesHostHeaderAndTLSServerName(t *testing.T) {
	var gotHost, gotServerName string

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		if r.TLS != nil {
			gotServerName = r.TLS.ServerName
		}
		_ = json.NewEncoder(w).Encode(Server{
			ID: "localhost", DaemonType: "authoritative", Version: "4.9.3",
		})
	}))
	t.Cleanup(server.Close)

	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("parsing test server URL: %v", err)
	}
	baseURL := "https://pdns1.internal.example:" + parsed.Port()

	client, err := New(Options{
		BaseURL:       baseURL,
		ServerID:      "localhost",
		APIKey:        "test-key",
		VerifyTLS:     false,
		AllowLoopback: true,
		DialAddress:   "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("building client: %v", err)
	}

	if _, err := client.ServerInfo(context.Background()); err != nil {
		t.Fatalf("ServerInfo: %v", err)
	}

	wantHost := "pdns1.internal.example:" + parsed.Port()
	if gotHost != wantHost {
		t.Errorf("Host header changed while dialing override: got %q, want %q", gotHost, wantHost)
	}
	if gotServerName != "pdns1.internal.example" {
		t.Errorf("TLS SNI changed while dialing override: got %q", gotServerName)
	}
}

func TestZoneRequestEscapesTheZoneName(t *testing.T) {
	var gotPath string

	client, _ := fakeNode(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.EscapedPath()
		_ = json.NewEncoder(w).Encode(Zone{Name: "example.org.", Kind: "Master"})
	})

	if _, err := client.Zone(context.Background(), "EXAMPLE.ORG"); err != nil {
		t.Fatalf("Zone: %v", err)
	}

	// Lower case and one trailing dot, escaped for the URL.
	if !strings.HasSuffix(gotPath, "example.org.") {
		t.Errorf("zone name was not normalised in the path: %s", gotPath)
	}
}

func TestPrimaryRoleTranslatesPowerDNSVocabulary(t *testing.T) {
	cases := map[string]string{
		"Master": "primary", "Slave": "secondary",
		"Primary": "primary", "Secondary": "secondary", "Native": "native",
	}
	for kind, want := range cases {
		if got := (Zone{Kind: kind}).PrimaryRole(); got != want {
			t.Errorf("kind %q became %q, want %q", kind, got, want)
		}
	}
}

func TestPatchRRsetsNormalisesAndDefaultsChangeType(t *testing.T) {
	var body struct {
		RRsets []RRset `json:"rrsets"`
	}

	client, _ := fakeNode(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPatch {
			t.Errorf("expected PATCH, got %s", r.Method)
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(http.StatusNoContent)
	})

	err := client.PatchRRsets(context.Background(), "example.org", []RRset{{
		Name: "WWW.Example.ORG", Type: "a", TTL: 300,
		Records: []Record{{Content: "192.0.2.1"}},
	}})
	if err != nil {
		t.Fatalf("PatchRRsets: %v", err)
	}

	if len(body.RRsets) != 1 {
		t.Fatalf("expected one rrset, got %d", len(body.RRsets))
	}
	set := body.RRsets[0]
	if set.Name != "www.example.org." {
		t.Errorf("name was not normalised: %q", set.Name)
	}
	if set.Type != "A" {
		t.Errorf("type was not upper-cased: %q", set.Type)
	}
	if set.ChangeType != "REPLACE" {
		t.Errorf("expected REPLACE as the default change type, got %q", set.ChangeType)
	}
}

func TestErrorsAreClassified(t *testing.T) {
	cases := map[int]error{
		http.StatusUnauthorized: ErrUnauthorized,
		http.StatusForbidden:    ErrUnauthorized,
		http.StatusNotFound:     ErrNotFound,
		422:                     ErrValidation,
	}

	for status, want := range cases {
		client, _ := fakeNode(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error": "something went wrong"}`))
		})

		_, err := client.ServerInfo(context.Background())
		if !errors.Is(err, want) {
			t.Errorf("status %d produced %v, want %v", status, err, want)
		}
	}
}

// The message from the node is what tells an operator why a record was
// refused, so it has to survive the trip.
func TestValidationMessageIsPassedThrough(t *testing.T) {
	client, _ := fakeNode(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(422)
		_, _ = w.Write([]byte(`{"error": "Record example.org/A: invalid content"}`))
	})

	err := client.PatchRRsets(context.Background(), "example.org", []RRset{{
		Name: "example.org.", Type: "A", Records: []Record{{Content: "nonsense"}},
	}})

	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected an APIError, got %v", err)
	}
	if !strings.Contains(apiErr.Message, "invalid content") {
		t.Errorf("the node's message was lost: %q", apiErr.Message)
	}
}

func TestNewRejectsUnsupportedSchemes(t *testing.T) {
	for _, raw := range []string{"file:///etc/passwd", "gopher://example.org", "ftp://example.org", "not a url at all"} {
		if _, err := New(Options{BaseURL: raw, APIKey: "k"}); err == nil {
			t.Errorf("%q should be rejected", raw)
		}
	}
}

// Link-local covers the cloud metadata endpoint; loopback would let a node
// URL point back at Zoneforge itself.
func TestDialerBlocksLoopbackAndLinkLocalByDefault(t *testing.T) {
	client, err := New(Options{BaseURL: "http://127.0.0.1:65530", APIKey: "k"})
	if err != nil {
		t.Fatalf("building client: %v", err)
	}
	if _, err := client.ServerInfo(context.Background()); !errors.Is(err, ErrUnreachable) {
		t.Errorf("loopback should be refused, got %v", err)
	}

	client, err = New(Options{BaseURL: "http://169.254.169.254", APIKey: "k"})
	if err != nil {
		t.Fatalf("building client: %v", err)
	}
	if _, err := client.ServerInfo(context.Background()); !errors.Is(err, ErrUnreachable) {
		t.Errorf("link-local should be refused, got %v", err)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	client, _ := fakeNode(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	})

	// The redirect response itself is returned, so this surfaces as an
	// unexpected status rather than as a request to the metadata endpoint.
	if _, err := client.ServerInfo(context.Background()); err == nil {
		t.Fatal("a redirect should not be followed silently")
	}
}

func TestSetSOAEditAPIUsesZoneEndpoint(t *testing.T) {
	var gotMethod, gotPath string
	var gotBody map[string]any

	client, _ := fakeNode(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.EscapedPath()
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Fatalf("decoding request body: %v", err)
		}
		w.WriteHeader(http.StatusNoContent)
	})

	if err := client.SetSOAEditAPI(context.Background(), "example.org", "DEFAULT"); err != nil {
		t.Fatalf("SetSOAEditAPI: %v", err)
	}

	if gotMethod != http.MethodPut {
		t.Errorf("method = %q, want PUT", gotMethod)
	}
	if gotPath != "/api/v1/servers/localhost/zones/example.org." {
		t.Errorf("path = %q, want zone endpoint", gotPath)
	}
	if strings.Contains(gotPath, "/metadata/") {
		t.Errorf("SOA-EDIT-API must not use metadata endpoint: %q", gotPath)
	}
	if gotBody["soa_edit_api"] != "DEFAULT" {
		t.Errorf("soa_edit_api = %#v, want DEFAULT", gotBody["soa_edit_api"])
	}
}

// PowerDNS rejects TSIG-ALLOW-AXFR and AXFR-MASTER-TSIG on the metadata
// endpoint ("Unsupported metadata kind"), so bindings go through the zone.
func TestSetZoneTSIGUsesZoneFields(t *testing.T) {
	var gotMethod, gotPath string
	var gotBody map[string]any

	client, _ := fakeNode(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.EscapedPath()
		gotBody = nil
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Fatalf("decoding request body: %v", err)
		}
		w.WriteHeader(http.StatusNoContent)
	})

	if err := client.SetZoneTSIG(context.Background(), "example.org", []string{"transfer-key."}, nil); err != nil {
		t.Fatalf("SetZoneTSIG primary: %v", err)
	}
	if gotMethod != http.MethodPut || gotPath != "/api/v1/servers/localhost/zones/example.org." {
		t.Errorf("request = %s %s, want PUT on the zone", gotMethod, gotPath)
	}
	if ids, ok := gotBody["master_tsig_key_ids"].([]any); !ok || len(ids) != 1 || ids[0] != "transfer-key." {
		t.Errorf("master_tsig_key_ids = %#v", gotBody["master_tsig_key_ids"])
	}
	if _, present := gotBody["slave_tsig_key_ids"]; present {
		t.Errorf("secondary field must stay untouched: %#v", gotBody)
	}

	if err := client.SetZoneTSIG(context.Background(), "example.org", nil, []string{"transfer-key."}); err != nil {
		t.Fatalf("SetZoneTSIG secondary: %v", err)
	}
	if ids, ok := gotBody["slave_tsig_key_ids"].([]any); !ok || len(ids) != 1 {
		t.Errorf("slave_tsig_key_ids = %#v", gotBody["slave_tsig_key_ids"])
	}
	if _, present := gotBody["master_tsig_key_ids"]; present {
		t.Errorf("primary field must stay untouched: %#v", gotBody)
	}
}

func TestStatisticsExcludesRingsAndDecodesScalarItems(t *testing.T) {
	var gotPath, gotIncludeRings string

	client, _ := fakeNode(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotIncludeRings = r.URL.Query().Get("includerings")
		_ = json.NewEncoder(w).Encode([]StatisticItem{
			{Name: "udp-queries", Type: "StatisticItem", Value: "123"},
			{Name: "latency", Type: "StatisticItem", Value: "42"},
		})
	})

	items, err := client.Statistics(context.Background())
	if err != nil {
		t.Fatalf("Statistics: %v", err)
	}
	if gotPath != "/api/v1/servers/localhost/statistics" {
		t.Errorf("unexpected path %q", gotPath)
	}
	if gotIncludeRings != "false" {
		t.Errorf("expected includerings=false, got %q", gotIncludeRings)
	}
	if len(items) != 2 || items[0].Name != "udp-queries" || items[0].Value != "123" {
		t.Fatalf("unexpected statistics response: %#v", items)
	}
}

func TestStatisticsIgnoresStructuredValuesInsteadOfFailing(t *testing.T) {
	client, _ := fakeNode(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"name":"udp-queries","type":"StatisticItem","value":"123"},
			{"name":"unexpected-map","type":"MapStatisticItem","value":[["key","7"]]},
			{"name":"latency","type":"StatisticItem","value":42}
		]`))
	})

	items, err := client.Statistics(context.Background())
	if err != nil {
		t.Fatalf("Statistics: %v", err)
	}
	if len(items) != 3 {
		t.Fatalf("expected 3 statistics items, got %d", len(items))
	}
	if items[0].Value != "123" {
		t.Fatalf("unexpected scalar value %q", items[0].Value)
	}
	if items[1].Value != "" {
		t.Fatalf("structured statistic value must be ignored, got %q", items[1].Value)
	}
	if items[2].Value != "42" {
		t.Fatalf("numeric scalar value was not preserved: %q", items[2].Value)
	}
}

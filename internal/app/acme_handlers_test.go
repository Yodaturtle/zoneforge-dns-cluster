package app

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"zoneforge/internal/acme"
	"zoneforge/internal/config"
	"zoneforge/internal/crypto"
	"zoneforge/internal/dns/powerdns"
	"zoneforge/internal/zones"
)

func acmeTestServer(t *testing.T) (*Server, *zones.Store, *acme.Store) {
	t.Helper()
	database := newTestDB(t)
	zoneStore := zones.NewStore(database)
	keyring, err := crypto.NewKeyring([]byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	acmeStore := acme.NewStore(database, keyring)
	server := &Server{
		cfg:  &config.Config{PublicURL: "https://dns.example.org"},
		log:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		deps: Deps{Zones: zoneStore, ACME: acmeStore},
	}
	return server, zoneStore, acmeStore
}

func acmeRequest(path, username, password, body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if username != "" || password != "" {
		req.SetBasicAuth(username, password)
	}
	return req
}

func TestACMEPresentRejectsMissingAndWrongCredentials(t *testing.T) {
	server, _, store := acmeTestServer(t)
	item, secret, err := store.Create(context.Background(), "proxy", "admin", []string{"Z1"})
	if err != nil {
		t.Fatal(err)
	}
	body := `{"fqdn":"_acme-challenge.example.org.","value":"` + strings.Repeat("a", 43) + `"}`
	for _, req := range []*http.Request{
		acmeRequest(ACMEEndpointPath+"/present", "", "", body),
		acmeRequest(ACMEEndpointPath+"/present", item.Username, secret+"x", body),
		acmeRequest(ACMEEndpointPath+"/present", "acme-unknown", secret, body),
	} {
		rec := httptest.NewRecorder()
		server.handleACMEPresent(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d: %s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Header().Get("WWW-Authenticate"), "Basic") {
			t.Fatal("401 must announce basic authentication")
		}
	}
}

func TestACMEPresentRejectsForeignZoneAndOtherNames(t *testing.T) {
	server, zoneStore, store := acmeTestServer(t)
	ctx := context.Background()
	allowed, err := zoneStore.Create(ctx, zones.CreateInput{Name: "example.org"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zoneStore.Create(ctx, zones.CreateInput{Name: "example.net"}); err != nil {
		t.Fatal(err)
	}
	if _, err := zoneStore.Create(ctx, zones.CreateInput{Name: "lab.example.org"}); err != nil {
		t.Fatal(err)
	}
	item, secret, err := store.Create(ctx, "proxy", "admin", []string{allowed.ID})
	if err != nil {
		t.Fatal(err)
	}
	value := strings.Repeat("a", 43)
	cases := map[string]int{
		// Another zone on this instance.
		`{"fqdn":"_acme-challenge.example.net.","value":"` + value + `"}`: http.StatusForbidden,
		// A child zone that is not listed, even though the parent is.
		`{"fqdn":"_acme-challenge.host.lab.example.org.","value":"` + value + `"}`: http.StatusForbidden,
		// A zone this instance does not know.
		`{"fqdn":"_acme-challenge.example.com.","value":"` + value + `"}`: http.StatusForbidden,
		// Not a challenge name.
		`{"fqdn":"www.example.org.","value":"` + value + `"}`: http.StatusForbidden,
		// Not a challenge value.
		`{"fqdn":"_acme-challenge.example.org.","value":"v=spf1 -all"}`: http.StatusBadRequest,
	}
	for body, want := range cases {
		rec := httptest.NewRecorder()
		server.handleACMEPresent(rec, acmeRequest(ACMEEndpointPath+"/present", item.Username, secret, body))
		if rec.Code != want {
			t.Errorf("%s: expected %d, got %d: %s", body, want, rec.Code, rec.Body.String())
		}
	}
}

func TestACMEPresentRejectsObservedZone(t *testing.T) {
	server, zoneStore, store := acmeTestServer(t)
	ctx := context.Background()
	zone, err := zoneStore.Create(ctx, zones.CreateInput{Name: "example.org", ManagementMode: zones.ModeObserved})
	if err != nil {
		t.Fatal(err)
	}
	// The store itself does not know zone modes; the handler refuses at
	// creation, this checks the second line of defence at write time.
	item, secret, err := store.Create(ctx, "proxy", "admin", []string{zone.ID})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	server.handleACMEPresent(rec, acmeRequest(ACMEEndpointPath+"/present", item.Username, secret,
		`{"fqdn":"_acme-challenge.example.org.","value":"`+strings.Repeat("a", 43)+`"}`))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestACMEAccessCreateRefusesObservedZoneAndShowsEndpoint(t *testing.T) {
	server, zoneStore, _ := acmeTestServer(t)
	ctx := context.Background()
	observed, err := zoneStore.Create(ctx, zones.CreateInput{Name: "observed.example", ManagementMode: zones.ModeObserved})
	if err != nil {
		t.Fatal(err)
	}
	managed, err := zoneStore.Create(ctx, zones.CreateInput{Name: "example.org"})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/acme-access",
		strings.NewReader(`{"name":"proxy","zone_ids":["`+observed.ID+`"]}`))
	rec := httptest.NewRecorder()
	server.handleCreateACMEAccess(rec, req)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("observed zone must be refused, got %d: %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/acme-access",
		strings.NewReader(`{"name":"proxy","zone_ids":["`+managed.ID+`"]}`))
	rec = httptest.NewRecorder()
	server.handleCreateACMEAccess(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Access   acme.Access `json:"access"`
		Password string      `json:"password"`
		Endpoint string      `json:"endpoint"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Endpoint != "https://dns.example.org"+ACMEEndpointPath {
		t.Fatalf("unexpected endpoint %q", payload.Endpoint)
	}
	if !strings.HasPrefix(payload.Password, acme.SecretPrefix) || payload.Access.Username == "" {
		t.Fatalf("credentials missing in response: %+v", payload)
	}

	rec = httptest.NewRecorder()
	server.handleListACMEAccess(rec, httptest.NewRequest(http.MethodGet, "/api/v1/acme-access", nil))
	if strings.Contains(rec.Body.String(), payload.Password) {
		t.Fatal("the password must never be listed")
	}
}

type fakeACMEZoneClient struct{ zone *powerdns.Zone }

func (f fakeACMEZoneClient) Zone(context.Context, string) (*powerdns.Zone, error) { return f.zone, nil }

func TestACMENodeHasValueComparesLogicalTXT(t *testing.T) {
	value := strings.Repeat("c", 43)
	client := fakeACMEZoneClient{zone: &powerdns.Zone{RRsets: []powerdns.RRset{
		{Name: "_acme-challenge.example.org.", Type: "TXT", Records: []powerdns.Record{
			{Content: `"other-value-that-stays-in-place"`}, {Content: `"` + value + `"`},
		}},
		{Name: "example.org.", Type: "TXT", Records: []powerdns.Record{{Content: `"` + strings.Repeat("d", 43) + `"`}}},
	}}}
	challenge := acme.Challenge{FQDN: "_acme-challenge.example.org.", Value: value}
	if has, err := acmeNodeHasValue(context.Background(), client, "example.org.", challenge); err != nil || !has {
		t.Fatalf("value not found: %v %v", has, err)
	}
	challenge.Value = strings.Repeat("d", 43)
	if has, _ := acmeNodeHasValue(context.Background(), client, "example.org.", challenge); has {
		t.Fatal("a value at another name must not count")
	}
}

func TestACMEPresentRequiresJSONContentType(t *testing.T) {
	server, _, store := acmeTestServer(t)
	item, secret, err := store.Create(context.Background(), "proxy", "admin", []string{"Z1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, contentType := range []string{"", "text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x"} {
		req := acmeRequest(ACMEEndpointPath+"/present", item.Username, secret,
			`{"fqdn":"_acme-challenge.example.org.","value":"`+strings.Repeat("a", 43)+`"}`)
		req.Header.Set("Content-Type", contentType)
		rec := httptest.NewRecorder()
		server.handleACMEPresent(rec, req)
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Errorf("%q: expected 415, got %d", contentType, rec.Code)
		}
	}
}

func TestACMENodeValueStateCountsValues(t *testing.T) {
	value := strings.Repeat("e", 43)
	client := fakeACMEZoneClient{zone: &powerdns.Zone{RRsets: []powerdns.RRset{
		{Name: "_acme-challenge.example.org.", Type: "TXT", Records: []powerdns.Record{
			{Content: `"one-value-aaaaaaaaaaaaaaaa"`}, {Content: `"two-value-bbbbbbbbbbbbbbbb"`},
		}},
	}}}
	has, count, err := acmeNodeValueState(context.Background(), client, "example.org.",
		acme.Challenge{FQDN: "_acme-challenge.example.org.", Value: value})
	if err != nil || has || count != 2 {
		t.Fatalf("expected 2 values without the new one, got %v %d %v", has, count, err)
	}
}

func TestACMEShowAndRenewPassword(t *testing.T) {
	server, _, store := acmeTestServer(t)
	item, secret, err := store.Create(context.Background(), "proxy", "admin", []string{"Z1"})
	if err != nil {
		t.Fatal(err)
	}
	show := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/acme-access/"+item.ID+"/password/show", nil)
		req.SetPathValue("id", item.ID)
		rec := httptest.NewRecorder()
		server.handleShowACMEPassword(rec, req)
		return rec
	}
	rec := show()
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("show failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("credentials must not be cached")
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/acme-access/"+item.ID+"/password/renew", nil)
	req.SetPathValue("id", item.ID)
	rec = httptest.NewRecorder()
	server.handleRenewACMEPassword(rec, req)
	var payload struct {
		Password string `json:"password"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil || rec.Code != http.StatusOK || payload.Password == secret {
		t.Fatalf("renew failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := show(); !strings.Contains(rec.Body.String(), payload.Password) {
		t.Fatal("show must return the renewed password")
	}

	if err := store.Revoke(context.Background(), item.ID); err != nil {
		t.Fatal(err)
	}
	if rec := show(); rec.Code != http.StatusNotFound {
		t.Fatalf("revoked access: expected 404, got %d", rec.Code)
	}
}

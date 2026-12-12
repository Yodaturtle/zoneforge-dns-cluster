package netguard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestAlwaysBlockedAddresses(t *testing.T) {
	g := New()
	// Not even an entry in the list opens these.
	if err := g.SetAllowed([]string{"127.0.0.0/8", "169.254.0.0/16", "localhost", "::1", "fe80::/10", "0.0.0.0/0"}); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"127.0.0.1", "127.8.9.10", "::1", "169.254.169.254", "169.254.1.1", "fe80::1", "0.0.0.0", "::", "::ffff:127.0.0.1", "224.0.0.1"} {
		if err := g.Check("target.example.org", net.ParseIP(address)); !errors.Is(err, ErrBlocked) {
			t.Errorf("%s must always be blocked, got %v", address, err)
		}
	}
}

func TestPrivateNetworksNeedAnEntry(t *testing.T) {
	g := New()
	privateAddresses := []string{"10.1.2.3", "172.16.0.1", "172.31.255.254", "192.168.1.10", "100.64.0.1", "fd12:3456::1", "::ffff:10.0.0.1"}
	for _, address := range privateAddresses {
		if err := g.Check("internal.example.org", net.ParseIP(address)); !errors.Is(err, ErrPrivate) {
			t.Errorf("%s must be blocked by default, got %v", address, err)
		}
	}
	for _, address := range []string{"192.0.2.10", "198.51.100.7", "2001:db8::1", "172.32.0.1", "100.128.0.1"} {
		if err := g.Check("public.example.org", net.ParseIP(address)); err != nil {
			t.Errorf("%s is public and must be allowed, got %v", address, err)
		}
	}

	if err := g.SetAllowed([]string{"Hooks.Internal.Example.", "10.20.0.0/16", "192.168.1.10", "fd12:3456::/32"}); err != nil {
		t.Fatal(err)
	}
	allowed := []struct{ host, address string }{
		{"hooks.internal.example", "172.16.5.5"}, // by name, whatever private address it resolves to
		{"other.example.org", "10.20.30.40"},     // by network
		{"other.example.org", "192.168.1.10"},    // by address
		{"other.example.org", "fd12:3456::9"},
	}
	for _, c := range allowed {
		if err := g.Check(c.host, net.ParseIP(c.address)); err != nil {
			t.Errorf("%s at %s is on the list, got %v", c.host, c.address, err)
		}
	}
	blocked := []struct{ host, address string }{
		{"other.example.org", "10.21.0.1"},
		{"other.example.org", "192.168.1.11"},
		{"hooks.internal.example.org", "172.16.5.5"},
	}
	for _, c := range blocked {
		if err := g.Check(c.host, net.ParseIP(c.address)); !errors.Is(err, ErrPrivate) {
			t.Errorf("%s at %s is not on the list, got %v", c.host, c.address, err)
		}
	}
	if got := g.Allowed(); len(got) != 4 || got[0] != "10.20.0.0/16" {
		t.Errorf("list is not normalised and sorted: %v", got)
	}
}

func TestNormalizeRejectsWhatIsNoTarget(t *testing.T) {
	for _, entry := range []string{"https://example.org", "example.org:8443", "10.0.0.0/99", "a b", "-bad.example", "exa$mple.org"} {
		var entryErr *EntryError
		if _, err := Normalize([]string{entry}); !errors.As(err, &entryErr) {
			t.Errorf("%q must be rejected, got %v", entry, err)
		}
	}
	got, err := Normalize([]string{" 10.1.2.3/8 ", "", "Example.ORG", "example.org"})
	if err != nil || len(got) != 2 || got[0] != "10.0.0.0/8" || got[1] != "example.org" {
		t.Errorf("normalised list: %v %v", got, err)
	}
}

// The check applies to the address a connection really goes to: a redirect to
// a blocked target is not followed into it.
func TestDialChecksEveryConnection(t *testing.T) {
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("internal"))
	}))
	defer internal.Close()

	g := New()
	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{DialContext: g.DialContext(&net.Dialer{Timeout: time.Second})},
	}

	// The own machine is refused.
	if _, err := client.Get(internal.URL); !errors.Is(err, ErrBlocked) {
		t.Fatalf("a request to the own machine must be refused, got %v", err)
	}

	// With the ban lifted for the test, a server on this machine redirects to
	// a link-local address: the second connection is checked again.
	g.SetLoopback(true)
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer redirecting.Close()
	_, err := client.Get(redirecting.URL)
	var urlErr *url.Error
	if !errors.As(err, &urlErr) || !errors.Is(err, ErrBlocked) {
		t.Fatalf("a redirect to a blocked target must be refused, got %v", err)
	}

	// The allowed case still works.
	response, err := client.Get(internal.URL)
	if err != nil {
		t.Fatalf("the allowed request failed: %v", err)
	}
	_ = response.Body.Close()

	if err := g.CheckHost(context.Background(), "10.9.8.7"); !errors.Is(err, ErrPrivate) {
		t.Fatalf("CheckHost: %v", err)
	}
}

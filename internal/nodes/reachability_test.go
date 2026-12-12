package nodes

import (
	"context"
	"testing"
)

func TestReachabilityOKNeedsBothProtocols(t *testing.T) {
	// The case from operation: /udp was missing in the Compose file, Docker
	// published TCP only, and the name server answered no normal query at
	// all. The API looked perfect.
	cases := []struct {
		udp, tcp, want bool
	}{
		{true, true, true},
		{true, false, false},
		{false, true, false},
		{false, false, false},
	}

	for _, c := range cases {
		got := Reachability{UDP: c.udp, TCP: c.tcp}.OK()
		if got != c.want {
			t.Errorf("UDP=%v TCP=%v: OK() = %v, want %v", c.udp, c.tcp, got, c.want)
		}
	}
}

func TestReachabilitySummaryNamesTheLikelyCause(t *testing.T) {
	only := Reachability{Address: "203.0.113.7", TCP: true}
	if summary := only.Summary(context.Background()); !contains(summary, "/udp") {
		t.Errorf("Summary() = %q, should point to the missing port suffix", summary)
	}

	none := Reachability{Address: "203.0.113.7"}
	if summary := none.Summary(context.Background()); !contains(summary, "at all") {
		t.Errorf("Summary() = %q, want the unmistakable case", summary)
	}
}

func TestFamilyRecognisesBoth(t *testing.T) {
	if family("203.0.113.7") != "ipv4" {
		t.Error("IPv4 not recognised")
	}
	if family("2001:db8::1") != "ipv6" {
		t.Error("IPv6 not recognised")
	}
	if family("not.an.address") != "" {
		t.Error("a name is not an address family")
	}
}

func TestJoinPortBracketsIPv6(t *testing.T) {
	// Without brackets "2001:db8::1:53" could not be told apart from an
	// address with a further segment.
	if got := joinPort("2001:db8::1"); got != "[2001:db8::1]:53" {
		t.Errorf("joinPort = %q", got)
	}
	if got := joinPort("203.0.113.7"); got != "203.0.113.7:53" {
		t.Errorf("joinPort = %q", got)
	}
}

func TestHostOfHandlesTheUsualForms(t *testing.T) {
	cases := map[string]string{
		"https://pdns.example.org:8443": "pdns.example.org",
		"http://198.51.100.35:8081":     "198.51.100.35",
		"https://[2001:db8::1]:8443":    "2001:db8::1",
		"pdns.example.org":              "pdns.example.org",
		"":                              "",
	}

	for input, want := range cases {
		if got := hostOf(input); got != want {
			t.Errorf("hostOf(%q) = %q, want %q", input, got, want)
		}
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (func() bool {
		for i := 0; i+len(needle) <= len(haystack); i++ {
			if haystack[i:i+len(needle)] == needle {
				return true
			}
		}
		return false
	})()
}

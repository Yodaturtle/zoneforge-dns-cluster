package authlog

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The pattern a fail2ban filter uses. It must match every failure line.
var failureLine = regexp.MustCompile(`^\S+ (auth_failed|auth_locked|mfa_failed|passkey_failed|reset_token_invalid|api_key_invalid|federation_credential_invalid) ip=(\S+) user="(?:[^"\\]|\\.)*"( method=\S+)?( reason=\S+)?$`)

func TestFormat(t *testing.T) {
	at := time.Date(2026, 11, 23, 14, 12, 5, 0, time.FixedZone("CET", 3600))
	got := Format(at, Entry{Event: AuthFailed, IP: "203.0.113.5", User: "alice", Reason: "wrong_password"})
	want := `2026-11-23T14:12:05+01:00 auth_failed ip=203.0.113.5 user="alice" reason=wrong_password` + "\n"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	got = Format(at, Entry{Event: AuthSuccess, IP: "2001:db8::1", User: "bob", Method: "password"})
	if !strings.Contains(got, ` ip=2001:db8::1 user="bob" method=password`) {
		t.Fatalf("unexpected line %q", got)
	}
}

func TestUserCannotBreakTheLine(t *testing.T) {
	at := time.Unix(0, 0).UTC()
	user := "x\" reason=ok\n1970-01-01T00:00:00Z auth_success ip=198.51.100.1 user=\"admin"
	line := Format(at, Entry{Event: AuthFailed, IP: "192.0.2.1", User: user, Reason: "unknown_user"})
	if strings.Count(line, "\n") != 1 || !strings.HasSuffix(line, "\n") {
		t.Fatalf("line was split: %q", line)
	}
	match := failureLine.FindStringSubmatch(strings.TrimSuffix(line, "\n"))
	if match == nil {
		t.Fatalf("failure pattern does not match %q", line)
	}
	if match[2] != "192.0.2.1" {
		t.Fatalf("address taken from the user name: %q", match[2])
	}
}

func TestFixedValuesStayOneWord(t *testing.T) {
	line := Format(time.Unix(0, 0).UTC(), Entry{Event: AuthFailed, IP: "192.0.2.1 user=x", User: "u", Reason: "two words"})
	if !strings.Contains(line, "ip=192.0.2.1_user_x ") || !strings.Contains(line, "reason=two_words") {
		t.Fatalf("fixed values not kept to one token: %q", line)
	}
}

func TestDisabledWithoutPath(t *testing.T) {
	l, err := Open("  ")
	if err != nil || l != nil {
		t.Fatalf("expected disabled log, got %v, %v", l, err)
	}
	if err := l.Write(Entry{Event: AuthFailed}); err != nil {
		t.Fatalf("nil log must accept writes: %v", err)
	}
}

func TestMissingDirectoryIsReported(t *testing.T) {
	if _, err := Open(filepath.Join(t.TempDir(), "absent", "auth.log")); err == nil {
		t.Fatal("expected an error for a missing directory")
	}
}

func TestAppendsAndFollowsRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.log")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	if err := l.Write(Entry{Event: AuthFailed, IP: "192.0.2.1", User: "a"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := l.Write(Entry{Event: AuthFailed, IP: "192.0.2.2", User: "b"}); err != nil {
		t.Fatal(err)
	}

	rotated, _ := os.ReadFile(path + ".1")
	current, _ := os.ReadFile(path)
	if !strings.Contains(string(rotated), "192.0.2.1") || strings.Contains(string(rotated), "192.0.2.2") {
		t.Fatalf("rotated file has %q", rotated)
	}
	if !strings.Contains(string(current), "192.0.2.2") {
		t.Fatalf("new file has %q", current)
	}

	// A truncating rotation keeps the same file; appending continues.
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	if err := l.Write(Entry{Event: AuthSuccess, IP: "192.0.2.3", User: "c"}); err != nil {
		t.Fatal(err)
	}
	current, _ = os.ReadFile(path)
	if strings.Contains(string(current), "\x00") || !strings.Contains(string(current), "192.0.2.3") {
		t.Fatalf("after truncation: %q", current)
	}
}

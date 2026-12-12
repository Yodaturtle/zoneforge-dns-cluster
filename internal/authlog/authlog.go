// Package authlog writes a separate sign-in log to a file, one line per
// event, for external tools such as fail2ban.
//
// The log is off unless a path is configured. Each line has a fixed shape:
//
//	2026-11-23T14:12:05+01:00 auth_failed ip=203.0.113.5 user="alice" reason=wrong_password
//
// The timestamp carries its offset, the event name and the keys are fixed
// words, and the user name is quoted with quotes, backslashes and control
// characters escaped, so a crafted name cannot start a line of its own.
// Secrets never reach this file.
package authlog

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Event names. They are part of the file format and stay stable.
const (
	AuthSuccess       = "auth_success"
	AuthFailed        = "auth_failed"
	AuthLocked        = "auth_locked"
	MFAFailed         = "mfa_failed"
	MFARequired       = "mfa_required"
	PasskeyFailed     = "passkey_failed"
	ResetTokenInvalid = "reset_token_invalid"
	APIKeyInvalid     = "api_key_invalid"
	FederationInvalid = "federation_credential_invalid"
	ACMEInvalid       = "acme_credential_invalid"
)

// Entry is one line of the log. Reason and Method are short fixed words.
type Entry struct {
	Event  string
	IP     string
	User   string
	Method string
	Reason string
}

// Log appends entries to a file. A nil *Log writes nothing, so callers do not
// need to check whether the log is enabled.
type Log struct {
	path string
	now  func() time.Time

	mu   sync.Mutex
	file *os.File
}

// Open prepares the log at path. An empty path disables the log and returns
// nil. The directory must exist; the file is created on the first write.
func Open(path string) (*Log, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	if info, err := os.Stat(filepath.Dir(path)); err != nil || !info.IsDir() {
		return nil, fmt.Errorf("sign-in log: directory of %s does not exist", path)
	}
	l := &Log{path: path, now: time.Now}
	if err := l.reopen(); err != nil {
		return nil, err
	}
	return l, nil
}

// Write appends one entry. Errors are returned so the caller can log them;
// a failed write never blocks a sign-in.
func (l *Log) Write(e Entry) error {
	if l == nil {
		return nil
	}
	line := Format(l.now(), e)

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.rotated() {
		if err := l.reopen(); err != nil {
			return err
		}
	}
	_, err := l.file.WriteString(line)
	return err
}

// Close releases the file.
func (l *Log) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

// rotated reports whether the file at path is no longer the one held open,
// which is the case after an external rotation moved or removed it.
func (l *Log) rotated() bool {
	if l.file == nil {
		return true
	}
	onDisk, err := os.Stat(l.path)
	if err != nil {
		return true
	}
	held, err := l.file.Stat()
	if err != nil {
		return true
	}
	return !os.SameFile(onDisk, held)
}

func (l *Log) reopen() error {
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
	file, err := os.OpenFile(l.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if err != nil {
		return fmt.Errorf("sign-in log: opening %s: %w", l.path, err)
	}
	l.file = file
	return nil
}

// Format renders one line including the trailing newline.
func Format(at time.Time, e Entry) string {
	var b strings.Builder
	b.WriteString(at.Format(time.RFC3339))
	b.WriteByte(' ')
	b.WriteString(word(e.Event))
	b.WriteString(" ip=")
	if e.IP == "" {
		b.WriteString("-")
	} else {
		b.WriteString(word(e.IP))
	}
	b.WriteString(" user=")
	b.WriteString(quote(e.User))
	if e.Method != "" {
		b.WriteString(" method=")
		b.WriteString(word(e.Method))
	}
	if e.Reason != "" {
		b.WriteString(" reason=")
		b.WriteString(word(e.Reason))
	}
	b.WriteByte('\n')
	return b.String()
}

// word keeps a fixed value on one token: anything outside letters, digits and
// the few characters of addresses becomes an underscore.
func word(value string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			return r
		case r == '.', r == ':', r == '-', r == '_':
			return r
		}
		return '_'
	}, value)
}

// quote escapes a free value so it stays inside its quotes and on its line.
func quote(value string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range value {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f || r == 0x2028 || r == 0x2029:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

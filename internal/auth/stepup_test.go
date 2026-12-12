package auth

import (
	"testing"
	"time"
)

func TestSessionSteppedUpWindow(t *testing.T) {
	cases := []struct {
		name string
		at   time.Time
		want bool
	}{
		{"never confirmed", time.Time{}, false},
		{"just now", time.Now(), true},
		{"five minutes ago", time.Now().Add(-5 * time.Minute), true},
		{"an hour ago", time.Now().Add(-time.Hour), false},

		// Exactly at the limit it is no longer valid. That is the safe
		// direction: better ask once too often.
		{"exactly at the limit", time.Now().Add(-StepUpWindow), false},
	}

	for _, c := range cases {
		session := Session{SteppedUpAt: c.at}
		if got := session.SteppedUp(); got != c.want {
			t.Errorf("%s: SteppedUp() = %v, want %v", c.name, got, c.want)
		}
	}
}

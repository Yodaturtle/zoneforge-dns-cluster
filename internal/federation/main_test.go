package federation

import (
	"os"
	"testing"

	"zoneforge/internal/netguard"
)

// The tests run their counterparts on this machine. A released build never
// contacts the own machine; the tests lift that ban for themselves.
func TestMain(m *testing.M) {
	netguard.Default.SetLoopback(true)
	os.Exit(m.Run())
}

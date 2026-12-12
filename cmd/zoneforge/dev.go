//go:build zoneforge_dev

package main

import (
	"os"

	"zoneforge/internal/netguard"
)

// The development build can run every counterpart on one machine: with
// ZONEFORGE_DEV_ALLOW_LOOPBACK=1 webhooks, connected instances and the
// identity provider may be reached on the own machine. A released build is
// made without the build tag and does not contain this file.
func init() {
	if os.Getenv("ZONEFORGE_DEV_ALLOW_LOOPBACK") == "1" {
		netguard.Default.SetLoopback(true)
	}
}

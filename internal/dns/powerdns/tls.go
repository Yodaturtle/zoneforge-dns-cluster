package powerdns

import "crypto/tls"

// insecureTLS is used only when an operator explicitly turns certificate
// verification off for a node. Kept in its own file so the one place that
// weakens TLS is easy to find during a review.
func insecureTLS() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true} //nolint:gosec // operator opt-in per node
}

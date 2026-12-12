package acme

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

// ChallengeLabel is the only owner label an access may write.
const ChallengeLabel = "_acme-challenge"

var (
	ErrBadRequest = errors.New("the request does not describe a DNS-01 challenge")
	ErrNotAllowed = errors.New("only _acme-challenge TXT values can be written")
)

// Challenge is one TXT value at one _acme-challenge name.
type Challenge struct {
	// FQDN is lower case and ends with a dot.
	FQDN  string
	Value string
}

// request covers both httpreq body shapes: the default one with the finished
// TXT value, and the RAW one with the key authorisation the value is derived
// from.
type request struct {
	FQDN    string `json:"fqdn"`
	Value   string `json:"value"`
	Domain  string `json:"domain"`
	Token   string `json:"token"`
	KeyAuth string `json:"keyAuth"`
}

// ParseRequest reads an httpreq body and returns the challenge it describes.
func ParseRequest(body []byte) (Challenge, error) {
	var req request
	if err := json.Unmarshal(body, &req); err != nil {
		return Challenge{}, ErrBadRequest
	}
	var c Challenge
	switch {
	case strings.TrimSpace(req.FQDN) != "" && req.Value != "":
		c.FQDN = req.FQDN
		c.Value = req.Value
	case strings.TrimSpace(req.Domain) != "" && req.KeyAuth != "":
		domain := strings.TrimPrefix(strings.TrimSpace(req.Domain), "*.")
		c.FQDN = ChallengeLabel + "." + domain
		sum := sha256.Sum256([]byte(req.KeyAuth))
		c.Value = base64.RawURLEncoding.EncodeToString(sum[:])
	default:
		return Challenge{}, ErrBadRequest
	}
	fqdn, err := NormaliseChallengeName(c.FQDN)
	if err != nil {
		return Challenge{}, err
	}
	c.FQDN = fqdn
	if !validValue(c.Value) {
		return Challenge{}, ErrBadRequest
	}
	return c, nil
}

// NormaliseChallengeName lower-cases the name, adds the trailing dot and
// checks that it is an _acme-challenge name below at least one more label.
func NormaliseChallengeName(name string) (string, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" || len(name) > 253 {
		return "", ErrBadRequest
	}
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	labels := strings.Split(strings.TrimSuffix(name, "."), ".")
	if len(labels) < 3 || labels[0] != ChallengeLabel {
		return "", ErrNotAllowed
	}
	for _, label := range labels[1:] {
		if !validLabel(label) {
			return "", ErrBadRequest
		}
	}
	return name, nil
}

func validLabel(label string) bool {
	if label == "" || len(label) > 63 {
		return false
	}
	for _, r := range label {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

// validValue accepts the base64url digest a DNS-01 challenge publishes. It
// is 43 characters long; a little room is left for other encodings.
func validValue(value string) bool {
	if len(value) < 16 || len(value) > 255 {
		return false
	}
	for _, r := range value {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

// MatchZone returns the longest zone name the challenge name lies in. Zone
// names are compared lower case with a trailing dot.
func MatchZone(fqdn string, zoneNames []string) (string, bool) {
	best := ""
	for _, raw := range zoneNames {
		zone := strings.ToLower(strings.TrimSpace(raw))
		if zone == "" {
			continue
		}
		if !strings.HasSuffix(zone, ".") {
			zone += "."
		}
		if fqdn != zone && !strings.HasSuffix(fqdn, "."+zone) {
			continue
		}
		if len(zone) > len(best) {
			best = zone
		}
	}
	return best, best != ""
}

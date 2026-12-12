package app

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"zoneforge/internal/dns/powerdns"
	"zoneforge/internal/nodes"
)

func TestZoneErrorNamesTheFailingNode(t *testing.T) {
	s := &Server{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	cases := []struct {
		err    error
		status int
		code   string
	}{
		{&nodeFailure{node: "ns1", err: fmt.Errorf("listing: %w", powerdns.ErrUnauthorized)}, http.StatusBadGateway, "node_unauthorized"},
		{&nodeFailure{node: "ns1", err: powerdns.ErrUnreachable}, http.StatusBadGateway, "node_unreachable"},
		{&nodeFailure{node: "ns1", err: nodes.ErrInactive}, http.StatusConflict, "node_inactive"},
	}
	for _, c := range cases {
		recorder := httptest.NewRecorder()
		s.zoneError(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/zones/x/records", nil), c.err)
		var body struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal(recorder.Body.Bytes(), &body)
		if recorder.Code != c.status || body.Error.Code != c.code {
			t.Fatalf("%v: got %d %q, want %d %q", c.err, recorder.Code, body.Error.Code, c.status, c.code)
		}
		if c.code != "node_inactive" && !strings.Contains(body.Error.Message, "ns1") {
			t.Fatalf("message must name the node: %q", body.Error.Message)
		}
	}
}

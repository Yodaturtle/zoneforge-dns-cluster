package app

import (
	"testing"

	"zoneforge/internal/metrics"
)

func TestApplyCurrentNodeNamesOverridesHistoricalName(t *testing.T) {
	summaries := []metrics.SubjectSummary{{SubjectID: "node-1", SubjectName: "legacy-node"}}

	applyCurrentNodeNames(summaries, map[string]string{"node-1": "ns2.example.test"})

	if summaries[0].SubjectName != "ns2.example.test" {
		t.Fatalf("expected current node name, got %q", summaries[0].SubjectName)
	}
}

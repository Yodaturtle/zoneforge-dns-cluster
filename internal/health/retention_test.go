package health

import "testing"

func TestSetRetentionKeepsEveryPeriod(t *testing.T) {
	scheduler := &Scheduler{}
	scheduler.SetRetention(Retention{LoginDays: 90, AuditDays: 365, MetricsDays: 30, OperationsDays: 91,
		SnapshotDays: 92, RegistrationDays: 31, IdempotencyDays: 7})

	if got := scheduler.loginRetentionDays(); got != 90 {
		t.Fatalf("login retention = %d, want 90", got)
	}
	if got := scheduler.auditRetentionDays(); got != 365 {
		t.Fatalf("audit retention = %d, want 365", got)
	}
	if got := scheduler.metricsRetentionDays(); got != 30 {
		t.Fatalf("metrics retention = %d, want 30", got)
	}
	got := scheduler.currentRetention()
	if got.OperationsDays != 91 || got.SnapshotDays != 92 || got.RegistrationDays != 31 || got.IdempotencyDays != 7 {
		t.Fatalf("retention = %+v", got)
	}
}

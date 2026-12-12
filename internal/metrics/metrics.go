// Package metrics keeps a short history of what the health checks saw.
//
// The point is not observability for its own sake: without a history an
// interface can only ever say "this node is unreachable right now", which does
// not distinguish a blip from a server that has been down since Tuesday.
package metrics

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"strings"
	"time"

	"zoneforge/internal/db"
	"zoneforge/internal/i18n"
	"zoneforge/internal/ids"
)

const (
	KindNode = "node"
	KindZone = "zone"
)

type Store struct{ db *db.DB }

func NewStore(database *db.DB) *Store { return &Store{db: database} }

// PowerDNSTrafficSample is one snapshot of the cumulative query counters
// exposed by a PowerDNS Authoritative process. Deltas are calculated when
// reading a chart so a process restart (counter reset) can be handled cleanly.
type PowerDNSTrafficSample struct {
	NodeID     string
	NodeName   string
	UDPQueries int64
	TCPQueries int64
}

// TrafficBucket is one aggregate point in the UDP/TCP traffic chart. Values
// are the number of queries observed during the bucket, not lifetime totals.
type TrafficBucket struct {
	At         string `json:"at"`
	UDPQueries int64  `json:"udp_queries"`
	TCPQueries int64  `json:"tcp_queries"`
}

// RecordPowerDNSTraffic stores one cumulative counter snapshot. As with health
// samples, losing a statistics point must never disturb the actual health
// check that produced it.
func (s *Store) RecordPowerDNSTraffic(ctx context.Context, sample PowerDNSTrafficSample) {
	_, _ = s.db.ExecContext(ctx, `
		INSERT INTO powerdns_stat_samples
			(id, occurred_at, node_id, node_name, udp_queries, tcp_queries)
		VALUES (?, ?, ?, ?, ?, ?)`,
		ids.New(), db.Now(), sample.NodeID, sample.NodeName,
		sample.UDPQueries, sample.TCPQueries)
}

// TrafficSeries converts cumulative per-process counters into interval deltas
// and aggregates all currently configured nodes into two calm dashboard lines.
// If a counter drops, PowerDNS was restarted and the new value is treated as
// the amount observed since that restart rather than as a negative delta.
func (s *Store) TrafficSeries(ctx context.Context, nodeIDs []string, hours, buckets int) ([]TrafficBucket, error) {
	if hours <= 0 {
		hours = 24
	}
	if buckets <= 0 || buckets > 200 {
		buckets = 48
	}

	now := time.Now().UTC()
	start := now.Add(-time.Duration(hours) * time.Hour)
	width := time.Duration(hours) * time.Hour / time.Duration(buckets)

	result := make([]TrafficBucket, buckets)
	for i := range result {
		at := start.Add(time.Duration(i) * width)
		result[i] = TrafficBucket{At: at.Format(time.RFC3339)}
	}

	allowed := map[string]bool{}
	for _, id := range nodeIDs {
		if strings.TrimSpace(id) != "" {
			allowed[id] = true
		}
	}
	if len(allowed) == 0 {
		return result, nil
	}

	// Read one extra interval before the requested window so the first visible
	// sample can normally be compared with a predecessor. A larger gap simply
	// means the first point has no trustworthy delta and is skipped.
	queryStart := start.Add(-width)
	rows, err := s.db.QueryContext(ctx, `
		SELECT occurred_at, node_id, udp_queries, tcp_queries
		  FROM powerdns_stat_samples
		 WHERE occurred_at >= ?
		 ORDER BY occurred_at, node_id`, format(queryStart))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type counters struct{ udp, tcp int64 }
	previous := map[string]counters{}
	for rows.Next() {
		var occurredAt, nodeID string
		var udp, tcp int64
		if err := rows.Scan(&occurredAt, &nodeID, &udp, &tcp); err != nil {
			return nil, err
		}
		if !allowed[nodeID] {
			continue
		}
		at, err := time.Parse("2006-01-02T15:04:05.000Z", occurredAt)
		if err != nil {
			continue
		}

		prev, ok := previous[nodeID]
		previous[nodeID] = counters{udp: udp, tcp: tcp}
		if !ok || at.Before(start) {
			continue
		}

		udpDelta := udp - prev.udp
		if udpDelta < 0 {
			udpDelta = udp
		}
		tcpDelta := tcp - prev.tcp
		if tcpDelta < 0 {
			tcpDelta = tcp
		}

		index := int(at.Sub(start) / width)
		if index < 0 || index >= len(result) {
			continue
		}
		result[index].UDPQueries += udpDelta
		result[index].TCPQueries += tcpDelta
	}
	return result, rows.Err()
}

// Sample is one measurement.
type Sample struct {
	Kind        string
	SubjectID   string
	SubjectName string
	OK          bool
	Status      string
	// APILatencyMS is set only when one lightweight, authenticated PowerDNS
	// API request completed successfully. Nil means that no successful API
	// latency could be measured for this sample. It is deliberately separate
	// from the historical latency_ms column, which used to contain the runtime
	// of the complete selftest.
	APILatencyMS *int
	Detail       string
}

// Record writes one measurement. Errors are swallowed on purpose: losing a
// data point must never disturb the check that produced it.
func (s *Store) Record(ctx context.Context, sample Sample) {
	ok := 0
	if sample.OK {
		ok = 1
	}

	var apiLatency any
	if sample.APILatencyMS != nil {
		apiLatency = *sample.APILatencyMS
	}

	_, _ = s.db.ExecContext(ctx, `
		INSERT INTO health_samples (id, occurred_at, kind, subject_id,
			subject_name, ok, status, latency_ms, api_latency_ms, detail)
		VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
		ids.New(), db.Now(), sample.Kind, sample.SubjectID, sample.SubjectName,
		ok, sample.Status, apiLatency, truncate(sample.Detail, 300))
}

// Bucket is one point on a chart.
type Bucket struct {
	At string `json:"at"`
	// Ratio of healthy samples, 0 to 1. -1 means no data in this bucket, which
	// a chart has to draw as a gap rather than as zero: an outage and "nobody
	// was measuring" are very different statements.
	Ratio          float64 `json:"ratio"`
	Samples        int     `json:"samples"`
	Failures       int     `json:"failures"`
	LatencyMS      int     `json:"latency_ms"`
	LatencySamples int     `json:"latency_samples"`
}

// Series aggregates samples into evenly spaced buckets.
func (s *Store) Series(ctx context.Context, kind, subjectID string, hours, buckets int) ([]Bucket, error) {
	if hours <= 0 {
		hours = 24
	}
	if buckets <= 0 || buckets > 200 {
		buckets = 48
	}

	now := time.Now().UTC()
	start := now.Add(-time.Duration(hours) * time.Hour)
	width := time.Duration(hours) * time.Hour / time.Duration(buckets)

	query := `
		SELECT occurred_at, ok, api_latency_ms FROM health_samples
		 WHERE kind = ? AND occurred_at >= ?`
	args := []any{kind, format(start)}

	if subjectID != "" {
		query += " AND subject_id = ?"
		args = append(args, subjectID)
	}
	query += " ORDER BY occurred_at"

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := make([]Bucket, buckets)
	latencySum := make([]int, buckets)

	for i := range result {
		at := start.Add(time.Duration(i) * width)
		result[i] = Bucket{At: at.Format(time.RFC3339), Ratio: -1}
	}

	for rows.Next() {
		var at string
		var ok int
		var latency sql.NullInt64
		if err := rows.Scan(&at, &ok, &latency); err != nil {
			return nil, err
		}

		parsed, err := time.Parse("2006-01-02T15:04:05.000Z", at)
		if err != nil {
			continue
		}

		index := int(parsed.Sub(start) / width)
		if index < 0 || index >= buckets {
			continue
		}

		bucket := &result[index]
		if bucket.Ratio < 0 {
			bucket.Ratio = 0
		}
		bucket.Samples++
		if ok == 0 {
			bucket.Failures++
		}
		if latency.Valid {
			bucket.LatencySamples++
			latencySum[index] += int(latency.Int64)
		}
	}

	for i := range result {
		if result[i].Samples > 0 {
			result[i].Ratio = float64(result[i].Samples-result[i].Failures) / float64(result[i].Samples)
		}
		if result[i].LatencySamples > 0 {
			result[i].LatencyMS = latencySum[i] / result[i].LatencySamples
		}
	}

	return result, rows.Err()
}

// SubjectSummary is the per-node or per-zone line in the dashboard.
type SubjectSummary struct {
	SubjectID                  string  `json:"subject_id"`
	SubjectName                string  `json:"subject_name"`
	Availability               float64 `json:"availability"`
	Samples                    int     `json:"samples"`
	Failures                   int     `json:"failures"`
	LatencyMS                  int     `json:"latency_ms"`
	LatencyAt                  string  `json:"latency_at"`
	LatencyAvailable           bool    `json:"latency_available"`
	CurrentDowntimeStartedAt   string  `json:"current_downtime_started_at,omitempty"`
	CurrentDowntimeSeconds     int64   `json:"current_downtime_seconds,omitempty"`
	CurrentDowntimeApproximate bool    `json:"current_downtime_approximate,omitempty"`
	Strip                      []int   `json:"strip,omitempty"`
}

// Summaries reports availability per subject over a window.
func (s *Store) Summaries(ctx context.Context, kind string, hours int) ([]SubjectSummary, error) {
	if hours <= 0 {
		hours = 24
	}
	since := format(time.Now().UTC().Add(-time.Duration(hours) * time.Hour))

	rows, err := s.db.QueryContext(ctx, `
		SELECT hs.subject_id,
		       (SELECT hs2.subject_name
		          FROM health_samples hs2
		         WHERE hs2.kind = hs.kind AND hs2.subject_id = hs.subject_id
		         ORDER BY hs2.occurred_at DESC
		         LIMIT 1) AS subject_name,
		       COUNT(*), SUM(hs.ok)
		  FROM health_samples hs
		 WHERE hs.kind = ? AND hs.occurred_at >= ?
		 GROUP BY hs.kind, hs.subject_id`, kind, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []SubjectSummary
	for rows.Next() {
		var summary SubjectSummary
		var total, okCount int

		if err := rows.Scan(&summary.SubjectID, &summary.SubjectName,
			&total, &okCount); err != nil {
			return nil, err
		}

		summary.Samples = total
		summary.Failures = total - okCount
		if total > 0 {
			summary.Availability = float64(okCount) / float64(total)
		}
		result = append(result, summary)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// The dashboard must show the current API roundtrip, not an average over
	// the selected history window. Read the newest sample for each subject. If
	// that sample has no successful API measurement, latency stays unavailable
	// instead of falling back to an old good value.
	for i := range result {
		var latency sql.NullInt64
		var occurred string
		err := s.db.QueryRowContext(ctx, `
			SELECT api_latency_ms, occurred_at
			  FROM health_samples
			 WHERE kind = ? AND subject_id = ?
			 ORDER BY occurred_at DESC LIMIT 1`, kind, result[i].SubjectID).
			Scan(&latency, &occurred)
		if err == nil && latency.Valid {
			result[i].LatencyMS = int(latency.Int64)
			result[i].LatencyAt = occurred
			result[i].LatencyAvailable = true
		}
	}

	// Expose the beginning of the currently continuous failure run. This is
	// intentionally derived from the same health samples as the chart so the
	// textual status and the graphical history cannot disagree.
	if kind == KindNode {
		for i := range result {
			incident, incidentErr := s.CurrentDowntime(ctx, result[i].SubjectID)
			if incidentErr == nil && incident != nil {
				result[i].CurrentDowntimeStartedAt = incident.StartedAt
				result[i].CurrentDowntimeSeconds = incident.DurationSeconds
				result[i].CurrentDowntimeApproximate = incident.StartApproximate
			}
		}
	}

	// Worst first: the dashboard leads with what needs attention.
	sort.Slice(result, func(i, j int) bool {
		if result[i].Availability != result[j].Availability {
			return result[i].Availability < result[j].Availability
		}
		return strings.ToLower(result[i].SubjectName) < strings.ToLower(result[j].SubjectName)
	})

	return result, nil
}

// RecentStrip returns the last samples of one subject as an ok/not-ok list,
// oldest first, for the small status bars beside a node.
func (s *Store) RecentStrip(ctx context.Context, kind, subjectID string, limit int) ([]int, error) {
	if limit <= 0 || limit > 200 {
		limit = 40
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT ok FROM health_samples
		 WHERE kind = ? AND subject_id = ?
		 ORDER BY occurred_at DESC LIMIT ?`, kind, subjectID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var reversed []int
	for rows.Next() {
		var ok int
		if err := rows.Scan(&ok); err != nil {
			return nil, err
		}
		reversed = append(reversed, ok)
	}

	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	return reversed, rows.Err()
}

// DowntimeIncident is one continuous run of failed node checks. The start is
// approximate when no preceding successful sample is retained anymore; in
// that case Zoneforge can truthfully say "at least since" but must not invent
// an earlier timestamp.
type DowntimeIncident struct {
	StartedAt        string `json:"started_at"`
	EndedAt          string `json:"ended_at,omitempty"`
	DurationSeconds  int64  `json:"duration_seconds"`
	Ongoing          bool   `json:"ongoing"`
	Status           string `json:"status"`
	Message          string `json:"message"`
	StartApproximate bool   `json:"start_approximate,omitempty"`
}

type healthPoint struct {
	At      string
	OK      bool
	Status  string
	Message string
}

// CurrentDowntime returns the currently continuous failed health-check run.
// A healthy newest sample means there is no current downtime.
func (s *Store) CurrentDowntime(ctx context.Context, subjectID string) (*DowntimeIncident, error) {
	var at, status, detail string
	var ok int
	err := s.db.QueryRowContext(ctx, `
		SELECT occurred_at, ok, status, detail
		  FROM health_samples
		 WHERE kind = ? AND subject_id = ?
		 ORDER BY occurred_at DESC LIMIT 1`, KindNode, subjectID).
		Scan(&at, &ok, &status, &detail)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if ok != 0 {
		return nil, nil
	}

	startedAt, approximate, err := s.failureRunStart(ctx, subjectID, at)
	if err != nil {
		return nil, err
	}
	started, err := parseStoredTime(startedAt)
	if err != nil {
		return nil, err
	}

	return &DowntimeIncident{
		StartedAt: startedAt, DurationSeconds: nonNegativeSeconds(time.Since(started)),
		Ongoing: true, Status: status, Message: detail, StartApproximate: approximate,
	}, nil
}

// Downtimes returns continuous failed health-check runs overlapping the chosen
// history window, newest first. The data already exists for the availability
// graph; no second monitoring source is introduced.
func (s *Store) Downtimes(ctx context.Context, subjectID string, hours, limit int) ([]DowntimeIncident, error) {
	if hours <= 0 {
		hours = 24 * 30
	}
	if hours > 24*365 {
		hours = 24 * 365
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}

	now := time.Now().UTC()
	since := format(now.Add(-time.Duration(hours) * time.Hour))

	var active *DowntimeIncident
	var previousAt, previousStatus, previousDetail string
	var previousOK int
	err := s.db.QueryRowContext(ctx, `
		SELECT occurred_at, ok, status, detail
		  FROM health_samples
		 WHERE kind = ? AND subject_id = ? AND occurred_at < ?
		 ORDER BY occurred_at DESC LIMIT 1`, KindNode, subjectID, since).
		Scan(&previousAt, &previousOK, &previousStatus, &previousDetail)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err == nil && previousOK == 0 {
		startedAt, approximate, startErr := s.failureRunStart(ctx, subjectID, previousAt)
		if startErr != nil {
			return nil, startErr
		}
		active = &DowntimeIncident{
			StartedAt: startedAt, Status: previousStatus, Message: previousDetail,
			StartApproximate: approximate,
		}
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT occurred_at, ok, status, detail
		  FROM health_samples
		 WHERE kind = ? AND subject_id = ? AND occurred_at >= ?
		 ORDER BY occurred_at`, KindNode, subjectID, since)
	if err != nil {
		return nil, err
	}

	// SQLite is intentionally configured with one open connection. Read the
	// complete result set before running helper queries, otherwise a helper can
	// wait for the same connection that is still held by this rows iterator.
	points := make([]healthPoint, 0)
	for rows.Next() {
		var point healthPoint
		var ok int
		if err := rows.Scan(&point.At, &ok, &point.Status, &point.Message); err != nil {
			_ = rows.Close()
			return nil, err
		}
		point.OK = ok != 0
		points = append(points, point)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}

	incidents := make([]DowntimeIncident, 0)
	for _, point := range points {
		if !point.OK {
			if active == nil {
				startedAt, approximate, startErr := s.failureRunStart(ctx, subjectID, point.At)
				if startErr != nil {
					return nil, startErr
				}
				active = &DowntimeIncident{StartedAt: startedAt, StartApproximate: approximate}
			}
			active.Status = point.Status
			if strings.TrimSpace(point.Message) != "" {
				active.Message = point.Message
			}
			continue
		}

		if active != nil {
			active.EndedAt = point.At
			active.DurationSeconds = incidentDuration(active.StartedAt, point.At)
			incidents = append(incidents, *active)
			active = nil
		}
	}

	if active != nil {
		active.Ongoing = true
		started, parseErr := parseStoredTime(active.StartedAt)
		if parseErr == nil {
			active.DurationSeconds = nonNegativeSeconds(now.Sub(started))
		}
		incidents = append(incidents, *active)
	}

	// The operator wants the newest incident first, while processing above is
	// chronological because transition detection is much simpler that way.
	for i, j := 0, len(incidents)-1; i < j; i, j = i+1, j-1 {
		incidents[i], incidents[j] = incidents[j], incidents[i]
	}
	if len(incidents) > limit {
		incidents = incidents[:limit]
	}
	return incidents, nil
}

func (s *Store) failureRunStart(ctx context.Context, subjectID, at string) (string, bool, error) {
	var lastSuccess sql.NullString
	if err := s.db.QueryRowContext(ctx, `
		SELECT MAX(occurred_at)
		  FROM health_samples
		 WHERE kind = ? AND subject_id = ? AND ok = 1 AND occurred_at < ?`,
		KindNode, subjectID, at).Scan(&lastSuccess); err != nil {
		return "", false, err
	}

	query := `
		SELECT MIN(occurred_at)
		  FROM health_samples
		 WHERE kind = ? AND subject_id = ? AND ok = 0 AND occurred_at <= ?`
	args := []any{KindNode, subjectID, at}
	approximate := true
	if lastSuccess.Valid && lastSuccess.String != "" {
		query += " AND occurred_at > ?"
		args = append(args, lastSuccess.String)
		approximate = false
	}

	var start sql.NullString
	if err := s.db.QueryRowContext(ctx, query, args...).Scan(&start); err != nil {
		return "", false, err
	}
	if !start.Valid || start.String == "" {
		return at, true, nil
	}
	return start.String, approximate, nil
}

func parseStoredTime(value string) (time.Time, error) {
	return time.Parse("2006-01-02T15:04:05.000Z", value)
}

func incidentDuration(start, end string) int64 {
	started, err := parseStoredTime(start)
	if err != nil {
		return 0
	}
	ended, err := parseStoredTime(end)
	if err != nil {
		return 0
	}
	return nonNegativeSeconds(ended.Sub(started))
}

func nonNegativeSeconds(value time.Duration) int64 {
	if value < 0 {
		return 0
	}
	return int64(value / time.Second)
}

// Cleanup drops samples older than the retention window.
func (s *Store) Cleanup(ctx context.Context, olderThan time.Duration) (int64, error) {
	cutoff := format(time.Now().UTC().Add(-olderThan))
	result, err := s.db.ExecContext(ctx,
		"DELETE FROM health_samples WHERE occurred_at < ?", cutoff)
	if err != nil {
		return 0, err
	}
	healthRows, _ := result.RowsAffected()
	trafficResult, err := s.db.ExecContext(ctx,
		"DELETE FROM powerdns_stat_samples WHERE occurred_at < ?", cutoff)
	if err != nil {
		return healthRows, err
	}
	trafficRows, _ := trafficResult.RowsAffected()
	return healthRows + trafficRows, nil
}

// Describe summarises the stored history for the diagnostics view.
func (s *Store) Describe(ctx context.Context) (string, error) {
	var count int
	var oldest string

	if err := s.db.QueryRowContext(ctx,
		"SELECT COUNT(*), COALESCE(MIN(occurred_at), '') FROM health_samples").
		Scan(&count, &oldest); err != nil {
		return "", err
	}
	if count == 0 {
		return i18n.TC(ctx, "metrics.no_samples"), nil
	}
	since := oldest
	if parsed, err := time.Parse(time.RFC3339Nano, oldest); err == nil {
		since = parsed.UTC().Format("2006-01-02 15:04") + " UTC"
	}
	return i18n.TC(ctx, "metrics.samples_since", i18n.P{"count": count, "since": since}), nil
}

func format(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

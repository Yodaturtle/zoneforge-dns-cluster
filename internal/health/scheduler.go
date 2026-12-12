// Package health runs the periodic checks that keep the interface's picture of
// reality reasonably current.
//
// Two deliberate properties: a failing check never takes the process down, and
// nothing here writes to a name server. Probing is read-only by construction,
// so a scheduler bug cannot damage DNS data.
package health

import (
	"context"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"zoneforge/internal/clusters"
	"zoneforge/internal/i18n"
	"zoneforge/internal/maintenance"
	"zoneforge/internal/metrics"
	"zoneforge/internal/nodes"
	"zoneforge/internal/notify"
	"zoneforge/internal/zones"
)

// Intervals. Conservative on purpose: hundreds of zones must not mean hundreds
// of API calls per second.
const (
	DefaultNodeInterval         = 60 * time.Second
	DefaultNodeFailureThreshold = 3
	// Check zones more often than before.
	//
	// Five minutes was too slow: someone who changes a record and then looks
	// at the state waits up to five minutes for a statement about something
	// done after twenty seconds. The query costs one HTTP call per zone and
	// node; for a usual installation that is a few per minute.
	DefaultZoneInterval    = 60 * time.Second
	DefaultCleanupInterval = time.Hour
)

// Scheduler owns the background loops.
type Scheduler struct {
	nodes        *nodes.Store
	clusters     *clusters.Store
	zones        *zones.Store
	orchestrator *zones.Orchestrator
	sessions     SessionCleaner
	log          *slog.Logger

	NodeInterval    time.Duration
	ZoneInterval    time.Duration
	CleanupInterval time.Duration

	// Notifier is optional. Nil simply means nobody gets told, which is a
	// valid configuration for a single-operator installation.
	Notifier *notify.Service

	// Cleaner removes records that have outlived their usefulness.
	Cleaner Cleaner

	// Challenges prunes expired WebAuthn challenges. Same interface shape as
	// the session cleaner, deliberately optional.
	Challenges SessionCleaner

	// Metrics records what each round saw, so the interface can show a course
	// over time instead of only the current moment.
	Metrics *metrics.Store

	mu                 sync.Mutex
	lastRun            map[string]time.Time
	lastFail           map[string]int
	lastNodeNotifiedOK map[string]bool
	nodeFailureStreak  map[string]int
	lastZoneState      map[string]string
	lastClusterState   map[string]string

	nodeFailureThreshold int

	maintenanceLocation    *time.Location
	maintenanceWindows     []maintenance.Window
	manualMaintenanceUntil time.Time

	// Retention periods in days. 0 means delete nothing.
	retention Retention
}

// Retention holds every configurable retention period in days. Zero keeps
// the data without limit.
type Retention struct {
	LoginDays        int
	AuditDays        int
	MetricsDays      int
	OperationsDays   int
	SnapshotDays     int
	RegistrationDays int
	IdempotencyDays  int
}

// SetRetention applies all configurable retention windows.
func (s *Scheduler) SetRetention(retention Retention) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.retention = retention
}

func (s *Scheduler) currentRetention() Retention {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.retention
}

func (s *Scheduler) loginRetentionDays() int   { return s.currentRetention().LoginDays }
func (s *Scheduler) auditRetentionDays() int   { return s.currentRetention().AuditDays }
func (s *Scheduler) metricsRetentionDays() int { return s.currentRetention().MetricsDays }

func days(n int) time.Duration { return time.Duration(n) * 24 * time.Hour }

// Cleaner prunes bookkeeping tables that would otherwise grow forever.
type Cleaner interface {
	CleanupIdempotency(ctx context.Context, olderThan time.Duration) (int64, error)
	CleanupLoginEvents(ctx context.Context, olderThan time.Duration) (int64, error)
	CleanupAudit(ctx context.Context, olderThan time.Duration) (int64, error)
	CleanupOperations(ctx context.Context, olderThan time.Duration) (int64, error)
	CleanupRegistrationCache(ctx context.Context, olderThan time.Duration) (int64, error)
}

// SessionCleaner is the part of the auth service the scheduler needs, kept as
// an interface so this package does not depend on the whole of it.
type SessionCleaner interface {
	CleanupExpired(ctx context.Context) (int64, error)
}

func NewScheduler(nodeStore *nodes.Store, clusterStore *clusters.Store, zoneStore *zones.Store,
	orchestrator *zones.Orchestrator, sessions SessionCleaner, log *slog.Logger) *Scheduler {
	return &Scheduler{
		nodes: nodeStore, clusters: clusterStore, zones: zoneStore, orchestrator: orchestrator,
		sessions: sessions, log: log,
		NodeInterval:         DefaultNodeInterval,
		ZoneInterval:         DefaultZoneInterval,
		CleanupInterval:      DefaultCleanupInterval,
		lastRun:              map[string]time.Time{},
		lastFail:             map[string]int{},
		lastNodeNotifiedOK:   map[string]bool{},
		nodeFailureStreak:    map[string]int{},
		lastZoneState:        map[string]string{},
		lastClusterState:     map[string]string{},
		nodeFailureThreshold: DefaultNodeFailureThreshold,
		maintenanceLocation:  time.UTC,
	}
}

// Run starts the loops and returns when the context is cancelled.
func (s *Scheduler) Run(ctx context.Context) {
	go s.loop(ctx, "nodes", s.NodeInterval, s.checkNodes)
	go s.loop(ctx, "zones", s.ZoneInterval, s.checkZones)
	go s.loop(ctx, "cleanup", s.CleanupInterval, s.cleanup)

	// The full pass above runs unconditionally over all zones, whether
	// something changed or not. This one is different: it looks only at the
	// zones that are currently out of sync, and more often.
	//
	// While a transfer runs one wants to wait seconds, not a minute. When
	// everything is fine the loop costs nothing - it simply finds no zone to
	// check.
	go s.loop(ctx, "pending", 10*time.Second, s.checkPendingZones)
}

// checkPendingZones checks the zones waiting for a transfer.
//
// Deliberately separate from the full pass: this one may run often because
// it normally does nothing. A zone counts as pending when its nodes report
// different serials or a placement is missing.
func (s *Scheduler) checkPendingZones(ctx context.Context) {
	list, err := s.zones.List(ctx)
	if err != nil {
		return
	}

	for _, zone := range list {
		select {
		case <-ctx.Done():
			return
		default:
		}

		if !zonePending(zone) {
			continue
		}

		checkCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		_ = s.orchestrator.Refresh(checkCtx, zone)
		cancel()
	}
}

// zonePending reports whether a zone is waiting for something.
func zonePending(zone *zones.Zone) bool {
	if len(zone.Placements) < 2 {
		return false
	}

	serials := map[uint32]bool{}
	for _, placement := range zone.Placements {
		if !placement.InSync() {
			return true
		}
		serials[placement.ObservedSerial] = true
	}
	return len(serials) > 1
}

func (s *Scheduler) loop(ctx context.Context, name string, interval time.Duration, work func(context.Context)) {
	// A panic in one check must not take the whole process with it. The DNS
	// data is fine either way; only the observation is missing.
	defer func() {
		if recovered := recover(); recovered != nil {
			s.log.Error("check panicked, loop restarting",
				slog.String("loop", name), slog.Any("panic", recovered))
			time.Sleep(interval)
			go s.loop(ctx, name, interval, work)
		}
	}()

	// Stagger the first run so a restart does not fire every check at once.
	timer := time.NewTimer(time.Duration(len(name)) * time.Second)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			started := time.Now()
			work(ctx)

			s.mu.Lock()
			s.lastRun[name] = time.Now()
			s.mu.Unlock()

			s.log.Debug("check finished",
				slog.String("loop", name),
				slog.Duration("duration", time.Since(started)))

			// Re-read each round so a changed setting takes effect without a
			// restart.
			timer.Reset(s.interval(name))
		}
	}
}

func (s *Scheduler) checkNodes(ctx context.Context) {
	list, err := s.nodes.List(ctx)
	if err != nil {
		s.log.Warn("listing nodes for health check", slog.String("error", err.Error()))
		return
	}

	for _, node := range list {
		select {
		case <-ctx.Done():
			return
		default:
		}
		// A node that is saved but not switched on is not contacted.
		if !node.Active {
			continue
		}

		// Bounded per node, so one hanging server cannot stall the round. Health
		// and latency are separate measurements: Selftest may perform several
		// requests, while the latency value is exactly one ServerInfo roundtrip.
		checkCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		result, err := s.nodes.Selftest(checkCtx, node)
		cancel()

		var apiLatency *int
		latencyCtx, latencyCancel := context.WithTimeout(ctx, 8*time.Second)
		if measured, latencyErr := s.nodes.MeasureAPILatency(latencyCtx, node); latencyErr == nil {
			apiLatency = &measured
		}
		latencyCancel()

		// PowerDNS' UDP/TCP counters are cumulative. Store one lightweight
		// snapshot per node check so the dashboard can later derive interval
		// traffic without making the page itself poll historical values.
		s.samplePowerDNSTraffic(ctx, node)

		if err != nil {
			s.log.Warn("node check failed",
				slog.String("node", node.Name), slog.String("error", err.Error()))
			s.sample(ctx, metrics.Sample{
				Kind: metrics.KindNode, SubjectID: node.ID, SubjectName: node.Name,
				OK: false, Status: "error", APILatencyMS: apiLatency, Detail: err.Error(),
			})
			continue
		}

		s.sample(ctx, metrics.Sample{
			Kind: metrics.KindNode, SubjectID: node.ID, SubjectName: node.Name,
			OK: result.OK, Status: result.Status, APILatencyMS: apiLatency,
			Detail: result.Message,
		})

		// Log only on change, otherwise a permanently unreachable node fills
		// the log with the same line every minute.
		s.mu.Lock()
		previous := s.lastFail[node.ID]
		if result.OK {
			s.lastFail[node.ID] = 0
		} else {
			s.lastFail[node.ID] = previous + 1
		}
		changed := (previous == 0) != result.OK
		s.mu.Unlock()

		if changed {
			if result.OK {
				s.log.Info("node recovered", slog.String("node", node.Name))
			} else {
				s.log.Warn("node degraded",
					slog.String("node", node.Name),
					slog.String("status", result.Status),
					slog.String("message", result.Message))
			}
		}

		// Notification state deliberately advances only outside maintenance.
		// This preserves the last state operators were actually told about: a
		// failure that starts during maintenance is reported after the window if
		// it still exists, while a failure that also recovers during maintenance
		// remains completely silent.
		if event, ok := s.nodeNotification(ctx, node.ID, node.Name, result.OK, result.Message); ok {
			s.notify(ctx, event)
		}
	}

	s.checkClusters(ctx)
}

func (s *Scheduler) samplePowerDNSTraffic(ctx context.Context, node *nodes.Node) {
	if s.Metrics == nil {
		return
	}
	client, err := s.nodes.Client(node)
	if err != nil {
		return
	}
	statsCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	stats, err := client.Statistics(statsCtx)
	if err != nil {
		return
	}
	values := map[string]int64{}
	for _, stat := range stats {
		if value, parseErr := strconv.ParseInt(strings.TrimSpace(stat.Value), 10, 64); parseErr == nil {
			values[stat.Name] = value
		}
	}
	udpQueries, hasUDP := values["udp-queries"]
	tcpQueries, hasTCP := values["tcp-queries"]
	if !hasUDP || !hasTCP {
		return
	}
	s.Metrics.RecordPowerDNSTraffic(ctx, metrics.PowerDNSTrafficSample{
		NodeID: node.ID, NodeName: node.Name,
		UDPQueries: udpQueries, TCPQueries: tcpQueries,
	})
}

func (s *Scheduler) checkZones(ctx context.Context) {
	list, err := s.zones.List(ctx)
	if err != nil {
		s.log.Warn("listing zones for health check", slog.String("error", err.Error()))
		return
	}

	for _, zone := range list {
		select {
		case <-ctx.Done():
			return
		default:
		}

		checkCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := s.orchestrator.Refresh(checkCtx, zone)
		cancel()

		if err != nil {
			s.log.Warn("zone check failed",
				slog.String("zone", zone.Display()), slog.String("error", err.Error()))
			s.sample(ctx, metrics.Sample{
				Kind: metrics.KindZone, SubjectID: zone.ID, SubjectName: zone.Display(),
				OK: false, Status: "error", Detail: err.Error(),
			})
			continue
		}

		// In sync means every placement is where it should be, in the role it
		// should have. Anything else counts as a failed sample.
		fresh, err := s.zones.ByID(ctx, zone.ID)
		if err != nil {
			continue
		}

		inSync := len(fresh.Placements) > 0
		status := "in_sync"
		primaries := 0
		var problems []string
		for _, placement := range fresh.Placements {
			if placement.ObservedRole == "primary" || placement.ObservedRole == "native" {
				primaries++
			}
			if !placement.InSync() {
				inSync = false
				if status == "in_sync" {
					status = placement.ObservedState
				}
				problems = append(problems, placement.NodeName+": "+placement.ObservedState)
			}
		}
		if len(fresh.Placements) == 0 {
			status = "unplaced"
			problems = append(problems, i18n.TC(ctx, "health.zone.no_placement"))
		}

		state := "in_sync"
		if primaries > 1 {
			state = "split_brain"
			inSync = false
			status = "split_brain"
		} else if !inSync {
			state = "out_of_sync"
		}

		s.sample(ctx, metrics.Sample{
			Kind: metrics.KindZone, SubjectID: zone.ID, SubjectName: zone.Display(),
			OK: inSync, Status: status,
		})
		if state != "out_of_sync" || !s.zoneFailureIsOnlyUnconfirmedNodes(fresh) {
			s.notifyZoneTransition(ctx, fresh, state, problems)
		}
	}
}

func (s *Scheduler) notifyZoneTransition(ctx context.Context, zone *zones.Zone, state string, problems []string) {
	if s.maintenanceStatus(ctx, time.Now()).Active {
		return
	}

	s.mu.Lock()
	previous := s.lastZoneState[zone.ID]
	if state == previous {
		s.mu.Unlock()
		return
	}
	if previous == "" && state == "in_sync" {
		s.lastZoneState[zone.ID] = state
		s.mu.Unlock()
		return
	}
	s.lastZoneState[zone.ID] = state
	s.mu.Unlock()

	message := i18n.TC(ctx, "health.zone.ok_again")
	eventKind := notify.EventZoneRecovered
	severity := "info"
	subject := i18n.TC(ctx, "health.zone.in_sync_subject", i18n.P{"zone": zone.Display()})

	switch state {
	case "split_brain":
		eventKind = notify.EventSplitBrain
		severity = "critical"
		subject = i18n.TC(ctx, "health.zone.several_writable_subject", i18n.P{"zone": zone.Display()})
		message = i18n.TC(ctx, "health.zone.several_primaries")
	case "out_of_sync":
		eventKind = notify.EventZoneOutOfSync
		severity = "warning"
		subject = i18n.TC(ctx, "health.zone.out_of_sync_subject", i18n.P{"zone": zone.Display()})
		if len(problems) > 0 {
			message = strings.Join(problems, " · ")
		} else {
			message = i18n.TC(ctx, "health.zone.deviation")
		}
	case "in_sync":
		if previous == "" || previous == "in_sync" {
			return
		}
	default:
		return
	}

	s.notify(ctx, notify.Event{
		Kind: eventKind, Severity: severity, Subject: subject, Message: message,
		Details: map[string]any{"zone_id": zone.ID, "zone": zone.Display()},
	})
}

func (s *Scheduler) checkClusters(ctx context.Context) {
	if s.clusters == nil {
		return
	}
	list, err := s.clusters.List(ctx)
	if err != nil {
		s.log.Warn("listing clusters for health notification", slog.String("error", err.Error()))
		return
	}

	for _, cluster := range list {
		state := "healthy"
		var problems []string
		if len(cluster.NodeIDs) == 0 {
			state = "problem"
			problems = append(problems, i18n.TC(ctx, "health.cluster.no_nodes"))
		}
		if cluster.PrimaryNodeID == "" {
			state = "problem"
			problems = append(problems, i18n.TC(ctx, "health.cluster.no_primary"))
		}
		for _, nodeID := range cluster.NodeIDs {
			node, err := s.nodes.ByID(ctx, nodeID)
			if err != nil {
				state = "problem"
				problems = append(problems, i18n.TC(ctx, "health.cluster.node_state_unreadable"))
				continue
			}
			if !node.Active {
				continue
			}
			if node.Status != nodes.StatusHealthy {
				// Keep the observed node status visible immediately, but do not let a
				// transient node failure bypass the configured notification threshold
				// through an otherwise healthy cluster.
				if !s.nodeFailureConfirmed(node.ID) {
					continue
				}
				state = "problem"
				problems = append(problems, node.Name+": "+node.Status)
			}
		}

		if s.maintenanceStatus(ctx, time.Now()).Active {
			continue
		}

		s.mu.Lock()
		previous := s.lastClusterState[cluster.ID]
		if state == previous {
			s.mu.Unlock()
			continue
		}
		if previous == "" && state == "healthy" {
			s.lastClusterState[cluster.ID] = state
			s.mu.Unlock()
			continue
		}
		s.lastClusterState[cluster.ID] = state
		s.mu.Unlock()
		if state == "problem" {
			s.notify(ctx, notify.Event{
				Kind: notify.EventClusterProblem, Severity: "critical",
				Subject: i18n.TC(ctx, "health.cluster.problem_subject", i18n.P{"cluster": cluster.Name}),
				Message: strings.Join(problems, " · "),
				Details: map[string]any{"cluster_id": cluster.ID, "cluster": cluster.Name},
			})
			continue
		}
		s.notify(ctx, notify.Event{
			Kind: notify.EventClusterRecovered, Severity: "info",
			Subject: i18n.TC(ctx, "health.cluster.healthy_subject", i18n.P{"cluster": cluster.Name}),
			Message: i18n.TC(ctx, "health.cluster.healthy_message"),
			Details: map[string]any{"cluster_id": cluster.ID, "cluster": cluster.Name},
		})
	}
}

func (s *Scheduler) cleanup(ctx context.Context) {
	if s.sessions != nil {
		removed, err := s.sessions.CleanupExpired(ctx)
		if err != nil {
			s.log.Warn("session cleanup failed", slog.String("error", err.Error()))
		} else if removed > 0 {
			s.log.Info("expired sessions removed", slog.Int64("count", removed))
		}
	}

	retention := s.currentRetention()
	if retention.SnapshotDays > 0 {
		if removed, err := s.zones.CleanupSnapshots(ctx, days(retention.SnapshotDays)); err != nil {
			s.log.Warn("snapshot cleanup failed", slog.String("error", err.Error()))
		} else if removed > 0 {
			s.log.Info("old zone snapshots removed", slog.Int64("count", removed))
		}
	}

	if s.Metrics != nil {
		if days := s.metricsRetentionDays(); days > 0 {
			if removed, err := s.Metrics.Cleanup(ctx, time.Duration(days)*24*time.Hour); err != nil {
				s.log.Warn("history cleanup failed", slog.String("error", err.Error()))
			} else if removed > 0 {
				s.log.Debug("old metric samples removed", slog.Int64("count", removed))
			}
		}
	}

	if s.Challenges != nil {
		// Expired WebAuthn challenges: short-lived, but without cleanup every
		// aborted sign-in leaves a row behind.
		if removed, err := s.Challenges.CleanupExpired(ctx); err != nil {
			s.log.Warn("passkey challenge cleanup failed", slog.String("error", err.Error()))
		} else if removed > 0 {
			s.log.Debug("expired passkey challenges removed", slog.Int64("count", removed))
		}
	}

	if s.Cleaner != nil {
		// Idempotency records are only useful while a client might still
		// retry. Keeping them forever would grow the table without bound.
		if retention.IdempotencyDays > 0 {
			if removed, err := s.Cleaner.CleanupIdempotency(ctx, days(retention.IdempotencyDays)); err != nil {
				s.log.Warn("idempotency cleanup failed", slog.String("error", err.Error()))
			} else if removed > 0 {
				s.log.Info("old idempotency records removed", slog.Int64("count", removed))
			}
		}

		// The two retention periods from the settings.
		if days := s.loginRetentionDays(); days > 0 {
			if removed, err := s.Cleaner.CleanupLoginEvents(ctx,
				time.Duration(days)*24*time.Hour); err != nil {
				s.log.Warn("login event cleanup failed", slog.String("error", err.Error()))
			} else if removed > 0 {
				s.log.Info("old login events removed", slog.Int64("count", removed))
			}
		}

		if days := s.auditRetentionDays(); days > 0 {
			if removed, err := s.Cleaner.CleanupAudit(ctx,
				time.Duration(days)*24*time.Hour); err != nil {
				s.log.Warn("audit cleanup failed", slog.String("error", err.Error()))
			} else if removed > 0 {
				s.log.Info("old audit events removed", slog.Int64("count", removed))
			}
		}

		if retention.OperationsDays > 0 {
			if removed, err := s.Cleaner.CleanupOperations(ctx, days(retention.OperationsDays)); err != nil {
				s.log.Warn("operation cleanup failed", slog.String("error", err.Error()))
			} else if removed > 0 {
				s.log.Info("old operations removed", slog.Int64("count", removed))
			}
		}

		if retention.RegistrationDays > 0 {
			if removed, err := s.Cleaner.CleanupRegistrationCache(ctx, days(retention.RegistrationDays)); err != nil {
				s.log.Warn("registration cache cleanup failed", slog.String("error", err.Error()))
			} else if removed > 0 {
				s.log.Info("old registration data removed", slog.Int64("count", removed))
			}
		}
	}
}

func (s *Scheduler) sample(ctx context.Context, sample metrics.Sample) {
	if s.Metrics == nil {
		return
	}
	s.Metrics.Record(ctx, sample)
}

func (s *Scheduler) notify(ctx context.Context, event notify.Event) {
	if s.Notifier == nil {
		return
	}
	s.Notifier.Dispatch(ctx, event)
}

// SetMaintenance configures recurring and temporary maintenance windows.
// Health checks and metrics keep running; only health transition notifications
// are held back while maintenance is active.
func (s *Scheduler) SetMaintenance(location *time.Location, windows []maintenance.Window, manualUntil time.Time) {
	if location == nil {
		location = time.UTC
	}
	copyWindows := append([]maintenance.Window(nil), windows...)

	s.mu.Lock()
	s.maintenanceLocation = location
	s.maintenanceWindows = copyWindows
	s.manualMaintenanceUntil = manualUntil
	s.mu.Unlock()
}

// MaintenanceStatus returns the currently effective maintenance period.
func (s *Scheduler) MaintenanceStatus(ctx context.Context, now time.Time) maintenance.Status {
	return s.maintenanceStatus(ctx, now)
}

func (s *Scheduler) maintenanceStatus(ctx context.Context, now time.Time) maintenance.Status {
	s.mu.Lock()
	location := s.maintenanceLocation
	windows := append([]maintenance.Window(nil), s.maintenanceWindows...)
	manualUntil := s.manualMaintenanceUntil
	s.mu.Unlock()
	return maintenance.StatusAt(ctx, windows, location, manualUntil, now)
}

func (s *Scheduler) nodeFailureConfirmed(nodeID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	threshold := s.nodeFailureThreshold
	if threshold < 1 {
		threshold = 1
	}
	return s.nodeFailureStreak[nodeID] >= threshold
}

func (s *Scheduler) zoneFailureIsOnlyUnconfirmedNodes(zone *zones.Zone) bool {
	hasFailure := false
	for _, placement := range zone.Placements {
		if placement.InSync() {
			continue
		}
		hasFailure = true
		if placement.ObservedState != zones.ObservedUnreachable || s.nodeFailureConfirmed(placement.NodeID) {
			return false
		}
	}
	return hasFailure
}

func (s *Scheduler) nodeNotification(ctx context.Context, nodeID, nodeName string, ok bool, message string) (notify.Event, bool) {
	s.mu.Lock()
	previous, seen := s.lastNodeNotifiedOK[nodeID]
	if !seen {
		previous = true
	}

	if ok {
		s.nodeFailureStreak[nodeID] = 0
	} else {
		s.nodeFailureStreak[nodeID]++
	}
	failureStreak := s.nodeFailureStreak[nodeID]
	threshold := s.nodeFailureThreshold
	if threshold < 1 {
		threshold = 1
	}
	s.mu.Unlock()

	// Maintenance suppresses delivery but still counts failed checks. A node
	// that remains down after maintenance can therefore alert immediately once
	// the configured confirmation threshold has already been reached.
	if s.maintenanceStatus(ctx, time.Now()).Active {
		return notify.Event{}, false
	}

	// A failed check only becomes a notification state transition after the
	// configured number of consecutive failures. Any successful check resets
	// the streak above, so isolated network hiccups never produce a down mail.
	if !ok && failureStreak < threshold {
		return notify.Event{}, false
	}

	s.mu.Lock()
	previous, seen = s.lastNodeNotifiedOK[nodeID]
	if !seen {
		previous = true
	}
	if previous == ok {
		if !seen {
			s.lastNodeNotifiedOK[nodeID] = ok
		}
		s.mu.Unlock()
		return notify.Event{}, false
	}
	s.lastNodeNotifiedOK[nodeID] = ok
	s.mu.Unlock()

	if ok {
		return notify.Event{
			Kind: notify.EventNodeRecovered, Severity: "info",
			Subject: i18n.TC(ctx, "health.node.reachable_subject", i18n.P{"node": nodeName}),
			Message: message,
		}, true
	}
	return notify.Event{
		Kind: notify.EventNodeDown, Severity: "critical",
		Subject: i18n.TC(ctx, "health.node.unreachable_subject", i18n.P{"node": nodeName}),
		Message: message,
	}, true
}

// SetNodeFailureThreshold changes how many consecutive failed node checks are
// required before a node-down notification is emitted. A value below one is
// normalized to one so callers can never disable alerts accidentally.
func (s *Scheduler) SetNodeFailureThreshold(checks int) {
	if checks < 1 {
		checks = 1
	}
	s.mu.Lock()
	s.nodeFailureThreshold = checks
	s.mu.Unlock()
}

// SetNodeInterval changes the node check cadence at runtime. The running loop
// picks it up on its next iteration rather than being restarted.
func (s *Scheduler) SetNodeInterval(seconds int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.NodeInterval = time.Duration(seconds) * time.Second
}

func (s *Scheduler) SetZoneInterval(seconds int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ZoneInterval = time.Duration(seconds) * time.Second
}

func (s *Scheduler) interval(name string) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch name {
	case "nodes":
		return s.NodeInterval
	case "zones":
		return s.ZoneInterval
	case "pending":
		// Fixed: it only costs something when something is actually pending.
		return 10 * time.Second
	default:
		return s.CleanupInterval
	}
}

// LastRun reports when each loop last completed, for the diagnostics view.
func (s *Scheduler) LastRun() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()

	result := map[string]string{}
	for name, at := range s.lastRun {
		result[name] = at.UTC().Format(time.RFC3339)
	}
	return result
}

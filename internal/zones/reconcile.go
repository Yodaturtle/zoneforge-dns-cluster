package zones

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"zoneforge/internal/dns/powerdns"
	"zoneforge/internal/i18n"
	"zoneforge/internal/operations"
)

// PromotePrimary moves the writable copy of a zone to another node.
//
// There is deliberately no automatic failover. An unreachable primary and a
// partitioned network look identical from here, and promoting automatically in
// the second case produces two writable copies - the failure mode that is
// hardest to repair. A person decides; Zoneforge performs the steps.
func (o *Orchestrator) PromotePrimary(ctx context.Context, actor Actor, zoneID, newPrimaryID string, force bool) (*operations.Operation, error) {
	zone, err := o.zones.ByID(ctx, zoneID)
	if err != nil {
		return nil, err
	}
	target, err := o.nodes.ByID(ctx, newPrimaryID)
	if err != nil {
		return nil, err
	}

	rec, err := o.ops.Start(ctx, operations.StartInput{
		Type: "zone.promote_primary", ObjectType: "zone", ObjectID: zone.ID,
		ObjectLabel: zone.Display(), ActorUserID: actor.UserID,
		ActorName: actor.Name, RequestID: actor.RequestID,
	})
	if err != nil {
		return nil, err
	}

	current, err := o.zones.PrimaryPlacement(ctx, zone.ID)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.primary_change.step_current"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.secondary.no_primary")), err
	}
	if current.NodeID == target.ID {
		err := errors.New(i18n.TC(ctx, "zones.primary_change.error.already_primary"))
		rec.Step(ctx, i18n.TC(ctx, "zones.primary_change.step_role"), target.ID, target.Name, err)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.primary_change.already_primary")), err
	}

	if strings.TrimSpace(target.TransferAddress) == "" {
		err := errors.New(i18n.TC(ctx, "zones.primary_change.error.no_transfer_address", i18n.P{"node": target.Name}))
		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_transfer_address"), target.ID, target.Name, err)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.primary_change.no_transfer_address")), err
	}

	// --- Preflight: is the candidate actually up to date? -------------------
	targetClient, err := o.nodes.Client(target)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.primary_change.step_contact"), target.ID, target.Name, err)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.primary_change.unreachable")), err
	}

	targetZone, err := targetClient.Zone(ctx, zone.Name)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.primary_change.step_check_zone"), target.ID, target.Name, err)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.primary_change.zone_unreadable")), err
	}

	oldNode, oldErr := o.nodes.ByID(ctx, current.NodeID)
	var oldSerial uint32
	oldReachable := false

	if oldErr == nil {
		if oldClient, err := o.nodes.Client(oldNode); err == nil {
			if oldZone, err := oldClient.Zone(ctx, zone.Name); err == nil {
				oldSerial = oldZone.Serial
				oldReachable = true
			}
		}
	}

	switch {
	case oldReachable && targetZone.Serial < oldSerial && !force:
		// Promoting a node that is behind silently discards the changes it has
		// not received yet. Refusing unless forced is the whole safeguard.
		err := errors.New(i18n.TC(ctx, "zones.primary_change.error.serial_behind", i18n.P{"serial": targetZone.Serial, "previous": oldSerial}))
		rec.Step(ctx, i18n.TC(ctx, "zones.state.serial_compare"), target.ID, target.Name, err)
		return rec.Finish(ctx,
			i18n.TC(ctx, "zones.primary_change.candidate_behind")), err

	case oldReachable && targetZone.Serial < oldSerial:
		rec.Note(ctx, i18n.TC(ctx, "zones.state.serial_compare"), i18n.TC(ctx, "zones.primary_change.forced", i18n.P{"serial": targetZone.Serial, "previous": oldSerial}))

	case !oldReachable:
		rec.Note(ctx, i18n.TC(ctx, "zones.primary_change.previous"), i18n.TC(ctx, "zones.primary_change.old_unreachable"))

	default:
		rec.Note(ctx, i18n.TC(ctx, "zones.state.serial_compare"), i18n.TC(ctx, "zones.primary_change.new_serial", i18n.P{"serial": targetZone.Serial}))
	}

	// --- Promote ------------------------------------------------------------
	// Empty masters list: a primary pulls from nobody.
	err = targetClient.SetZoneKind(ctx, zone.Name, "Master", []string{})
	rec.Step(ctx, i18n.TC(ctx, "zones.primary_change.step_new_master"), target.ID, target.Name, err)
	if err != nil {
		return rec.Finish(ctx, i18n.TC(ctx, "zones.primary_change.new_failed")), err
	}

	// --- Demote the old one, if it answers ---------------------------------
	if oldReachable {
		if oldClient, err := o.nodes.Client(oldNode); err == nil {
			err = oldClient.SetZoneKind(ctx, zone.Name, "Slave", []string{target.TransferAddress})
			rec.Step(ctx, i18n.TC(ctx, "zones.primary_change.step_old_secondary"), oldNode.ID, oldNode.Name, err)
		}
	} else {
		// Leaving a writable copy behind is exactly how a split brain starts,
		// so this is recorded as an open task rather than quietly skipped.
		rec.Skip(ctx, i18n.TC(ctx, "zones.primary_change.step_old_secondary"), current.NodeID, current.NodeName,
			i18n.TC(ctx, "zones.primary_change.old_unreachable_skip"))
	}

	// --- Repoint the remaining secondaries ---------------------------------
	placements, _ := o.zones.Placements(ctx, zone.ID)
	for _, placement := range placements {
		if placement.NodeID == target.ID || placement.NodeID == current.NodeID {
			continue
		}

		node, err := o.nodes.ByID(ctx, placement.NodeID)
		if err != nil {
			continue
		}
		client, err := o.nodes.Client(node)
		if err != nil {
			rec.Step(ctx, i18n.TC(ctx, "zones.primary_change.step_rehome"), node.ID, node.Name, err)
			continue
		}

		err = client.SetZoneKind(ctx, zone.Name, "Slave", []string{target.TransferAddress})
		rec.Step(ctx, i18n.TC(ctx, "zones.primary_change.step_rehome"), node.ID, node.Name, err)
	}

	// --- Record the new intent ---------------------------------------------
	if _, err := o.zones.AddPlacement(ctx, zone.ID, current.NodeID, RoleSecondary); err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.primary_change.step_old_placement"), current.NodeID, current.NodeName, err)
	}
	if _, err := o.zones.AddPlacement(ctx, zone.ID, target.ID, RolePrimary); err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.primary_change.step_new_placement"), target.ID, target.Name, err)
	}

	rec.Step(ctx, i18n.TC(ctx, "zones.primary_change.step_notify"), target.ID, target.Name,
		targetClient.Notify(ctx, zone.Name))

	o.observe(ctx, rec, zone)

	return rec.Finish(ctx, i18n.TC(ctx, "zones.primary_change.done", i18n.P{"node": target.Name, "zone": zone.Display()})), nil
}

// --- Split brain ----------------------------------------------------------

// Finding is one detected inconsistency.
type Finding struct {
	Severity string `json:"severity"`
	Kind     string `json:"kind"`
	Message  string `json:"message"`
	// Repairable says whether Zoneforge could fix this without touching zone
	// content. Anything involving actual record data is never repairable
	// automatically.
	Repairable bool   `json:"repairable"`
	NodeID     string `json:"node_id"`
	NodeName   string `json:"node_name"`
}

const (
	SeverityCritical = "critical"
	SeverityWarning  = "warning"
	SeverityInfo     = "info"
)

// Analyse compares intent against observation and reports what is wrong.
//
// It changes nothing. Detection and repair are separate on purpose: an
// operator should be able to look before anything moves.
func (o *Orchestrator) Analyse(ctx context.Context, zone *Zone) ([]Finding, error) {
	if err := o.Refresh(ctx, zone); err != nil {
		return nil, err
	}

	fresh, err := o.zones.ByID(ctx, zone.ID)
	if err != nil {
		return nil, err
	}

	var findings []Finding
	primaries := 0
	serials := map[uint32][]string{}

	for _, placement := range fresh.Placements {
		switch placement.ObservedState {
		case ObservedMissing:
			findings = append(findings, Finding{
				Severity: SeverityCritical, Kind: "zone_missing",
				Message: i18n.TC(ctx, "zones.finding.missing", i18n.P{"node": placement.NodeName}),
				// Recreating a secondary is safe: it pulls its content from
				// the primary and carries no data of its own.
				Repairable: placement.Role == RoleSecondary,
				NodeID:     placement.NodeID, NodeName: placement.NodeName,
			})

		case ObservedUnreachable:
			findings = append(findings, Finding{
				Severity: SeverityWarning, Kind: "node_unreachable",
				Message:    i18n.TC(ctx, "zones.finding.unreachable", i18n.P{"node": placement.NodeName}),
				Repairable: false,
				NodeID:     placement.NodeID, NodeName: placement.NodeName,
			})

		case ObservedPresent:
			if placement.ObservedRole == "primary" || placement.ObservedRole == "native" {
				primaries++
			}
			if placement.ObservedRole != placement.Role {
				findings = append(findings, Finding{
					Severity: SeverityWarning, Kind: "role_mismatch",
					Message:    i18n.TC(ctx, "zones.finding.role_mismatch", i18n.P{"node": placement.NodeName, "observed": placement.ObservedRole, "expected": placement.Role}),
					Repairable: true,
					NodeID:     placement.NodeID, NodeName: placement.NodeName,
				})
			}
			if placement.ObservedSerial > 0 {
				serials[placement.ObservedSerial] = append(serials[placement.ObservedSerial], placement.NodeName)
			}
		}
	}

	// Two writable copies is the one condition Zoneforge must never repair by
	// itself: deciding which side's changes survive is a content question.
	if primaries > 1 {
		findings = append(findings, Finding{
			Severity: SeverityCritical, Kind: "split_brain",
			Message:    i18n.TC(ctx, "zones.finding.several_primaries", i18n.P{"count": primaries}),
			Repairable: false,
		})
	}

	if len(serials) > 1 {
		var parts []string
		for serial, names := range serials {
			parts = append(parts, i18n.TC(ctx, "clusters.check.zone_on_node", i18n.P{"zone": serial, "node": strings.Join(names, ", ")}))
		}
		severity := SeverityInfo
		if primaries > 1 {
			severity = SeverityCritical
		}
		findings = append(findings, Finding{
			Severity: severity, Kind: "serial_divergence",
			Message:    i18n.TC(ctx, "zones.finding.serials_differ", i18n.P{"serials": strings.Join(parts, " · ")}),
			Repairable: false,
		})
	}

	if primaries == 0 && len(fresh.Placements) > 0 {
		findings = append(findings, Finding{
			Severity: SeverityCritical, Kind: "no_primary",
			Message:    i18n.TC(ctx, "zones.finding.no_primary"),
			Repairable: false,
		})
	}

	return findings, nil
}

// Repair fixes the findings that can be fixed without touching record data.
//
// The rule is narrow on purpose: recreate a missing secondary, correct a role.
// Anything that would decide between two versions of the content is left to a
// person.
func (o *Orchestrator) Repair(ctx context.Context, actor Actor, zoneID string) (*operations.Operation, error) {
	zone, err := o.zones.ByID(ctx, zoneID)
	if err != nil {
		return nil, err
	}

	rec, err := o.ops.Start(ctx, operations.StartInput{
		Type: "zone.repair", ObjectType: "zone", ObjectID: zone.ID,
		ObjectLabel: zone.Display(), ActorUserID: actor.UserID,
		ActorName: actor.Name, RequestID: actor.RequestID,
	})
	if err != nil {
		return nil, err
	}

	findings, err := o.Analyse(ctx, zone)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.repair.step_analyse"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.repair.state_unknown")), err
	}

	primary, err := o.zones.PrimaryPlacement(ctx, zone.ID)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.secondary.step_find_primary"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.repair.no_primary")), err
	}
	primaryNode, err := o.nodes.ByID(ctx, primary.NodeID)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_load_primary"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.masters.primary_missing")), err
	}

	repaired := 0
	for _, finding := range findings {
		if !finding.Repairable {
			rec.Skip(ctx, finding.Kind, finding.NodeID, finding.NodeName,
				i18n.TC(ctx, "zones.repair.not_repairable", i18n.P{"reason": finding.Message}))
			continue
		}

		node, err := o.nodes.ByID(ctx, finding.NodeID)
		if err != nil {
			continue
		}
		client, err := o.nodes.Client(node)
		if err != nil {
			rec.Step(ctx, finding.Kind, node.ID, node.Name, err)
			continue
		}

		switch finding.Kind {
		case "zone_missing":
			_, err = client.CreateZone(ctx, powerdns.CreateZoneInput{
				Name: zone.Name, Kind: "Slave",
				Masters: []string{primaryNode.TransferAddress},
			})
			rec.Step(ctx, i18n.TC(ctx, "zones.repair.step_recreate_secondary"), node.ID, node.Name, err)
			if err == nil {
				repaired++
				rec.Step(ctx, i18n.TC(ctx, "zones.repair.step_transfer"), node.ID, node.Name,
					client.Retrieve(ctx, zone.Name))
			}

		case "role_mismatch":
			kind, masters := roleToKind(finding.NodeID, primary.NodeID, primaryNode.TransferAddress)
			err = client.SetZoneKind(ctx, zone.Name, kind, masters)
			rec.Step(ctx, i18n.TC(ctx, "zones.repair.step_role"), node.ID, node.Name, err)
			if err == nil {
				repaired++
			}
		}
	}

	o.observe(ctx, rec, zone)

	message := i18n.TC(ctx, "zones.repair.done", i18n.P{"done": repaired, "total": len(findings)})
	if len(findings) == 0 {
		message = i18n.TC(ctx, "zones.repair.nothing_found")
	}
	return rec.Finish(ctx, message), nil
}

func roleToKind(nodeID, primaryNodeID, primaryAddress string) (string, []string) {
	if nodeID == primaryNodeID {
		return "Master", []string{}
	}
	return "Slave", []string{primaryAddress}
}

// MoveToCluster changes the cluster assignment without deleting DNS data.
// The target cluster must use the zone's current primary. Changing the primary
// as a side effect of a grouping action would be too surprising and can create
// two writable copies when a node is unreachable.
func (o *Orchestrator) MoveToCluster(ctx context.Context, actor Actor, zoneID, clusterID string) error {
	zone, err := o.zones.ByID(ctx, zoneID)
	if err != nil {
		return err
	}
	cluster, err := o.clusters.ByID(ctx, clusterID)
	if err != nil {
		return err
	}
	if cluster.PrimaryNodeID == "" {
		return errors.New(i18n.TC(ctx, "zones.move.error.target_no_primary"))
	}

	primary, err := o.zones.PrimaryPlacement(ctx, zone.ID)
	if err != nil {
		return fmt.Errorf("%s: %w", i18n.TC(ctx, "zones.move.error.no_unique_primary"), err)
	}
	if primary.NodeID != cluster.PrimaryNodeID {
		return errors.New(i18n.TC(ctx, "zones.move.error.primary_mismatch"))
	}

	memberSet := make(map[string]bool, len(cluster.NodeIDs))
	for _, nodeID := range cluster.NodeIDs {
		memberSet[nodeID] = true
	}
	if !memberSet[primary.NodeID] {
		return errors.New(i18n.TC(ctx, "zones.move.error.primary_not_member"))
	}

	placed := make(map[string]bool, len(zone.Placements))
	for _, placement := range zone.Placements {
		placed[placement.NodeID] = true
	}

	// Provision every missing target member before changing the assignment.
	// A failed provision therefore leaves the old cluster relationship intact.
	for _, nodeID := range cluster.NodeIDs {
		if nodeID == primary.NodeID || placed[nodeID] {
			continue
		}
		op, addErr := o.AddSecondary(ctx, actor, zone.ID, nodeID)
		if addErr != nil {
			return addErr
		}
		if op != nil && op.Status != operations.StatusSucceeded {
			return errors.New(i18n.TC(ctx, "zones.move.error.target_incomplete", i18n.P{"reason": op.Message}))
		}
		placed[nodeID] = true
	}

	if _, err := o.zones.SetCluster(ctx, zone.ID, cluster.ID); err != nil {
		return err
	}

	// Placements outside the target cluster are no longer managed by this zone.
	// Their DNS data is intentionally left untouched; deleting a copy requires
	// an explicit destructive action.
	for _, placement := range zone.Placements {
		if memberSet[placement.NodeID] {
			continue
		}
		if err := o.zones.RemovePlacement(ctx, zone.ID, placement.NodeID); err != nil {
			return err
		}
	}

	if op, _, repairErr := o.repairMastersWithCount(ctx, actor, zone.ID); repairErr != nil {
		return repairErr
	} else if op != nil && op.Status != operations.StatusSucceeded {
		return errors.New(i18n.TC(ctx, "zones.move.error.transfer_incomplete", i18n.P{"reason": op.Message}))
	}

	return nil
}

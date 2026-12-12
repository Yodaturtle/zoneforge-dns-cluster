package zones

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"zoneforge/internal/clusters"
	"zoneforge/internal/dns/normalize"
	"zoneforge/internal/dns/powerdns"
	"zoneforge/internal/i18n"
	"zoneforge/internal/nodes"
	"zoneforge/internal/operations"
	"zoneforge/internal/records"
)

// Orchestrator performs the work that spans several name servers.
//
// Every flow here follows the same shape: check first, then act, then verify -
// and write down each step as it happens. Nothing rolls back automatically.
// Undoing a zone creation halfway through would mean deleting DNS data, and
// that decision belongs to a person, not to a retry loop.
type Orchestrator struct {
	zones    *Store
	nodes    *nodes.Store
	clusters *clusters.Store

	// tsig is optional: without a key store everything except transfer
	// protection keeps working.
	tsig TSIGStore
	ops  *operations.Store
}

func NewOrchestrator(z *Store, n *nodes.Store, c *clusters.Store, o *operations.Store) *Orchestrator {
	return &Orchestrator{zones: z, nodes: n, clusters: c, ops: o}
}

// TSIGStore is the part of the key store cluster synchronisation needs.
//
// An interface rather than a concrete type, so internal/zones does not depend
// on internal/tsig - the dependency would otherwise be circular.
type TSIGStore interface {
	ByID(ctx context.Context, id string) (*TSIGKeyInfo, error)
	InstallOn(ctx context.Context, keyID, nodeID string) error
	AssignToZone(ctx context.Context, keyID, zoneName, primaryNodeID string,
		secondaryNodeIDs []string) ([]string, error)
}

// TSIGKeyInfo is what is needed here from a key.
type TSIGKeyInfo struct {
	ID        string
	Name      string
	Algorithm string
}

// SetTSIGStore sets the key store.
func (o *Orchestrator) SetTSIGStore(store TSIGStore) {
	o.tsig = store
}

// Actor identifies who triggered an operation, for the operation log.
type Actor struct {
	UserID    string
	Name      string
	RequestID string
}

type CreateZoneInput struct {
	Name          string
	Description   string
	ClusterID     string
	PrimaryNodeID string
	// Nameservers are the NS records the zone gets. Without them PowerDNS
	// invents its own, which is almost never what the operator wants.
	Nameservers []string
	SOA         records.SOADefaults
}

// CreateInCluster creates a zone on the primary and provisions every other
// cluster member as a secondary.
func (o *Orchestrator) CreateInCluster(ctx context.Context, actor Actor, in CreateZoneInput) (*operations.Operation, *Zone, error) {
	zoneName, nameErr := normalize.CanonicalZoneName(in.Name)
	if nameErr != nil {
		return nil, nil, nameErr
	}

	rec, err := o.ops.Start(ctx, operations.StartInput{
		Type: "zone.create", ObjectType: "zone", ObjectLabel: normalize.Display(zoneName),
		ActorUserID: actor.UserID, ActorName: actor.Name, RequestID: actor.RequestID,
	})
	if err != nil {
		return nil, nil, err
	}

	// --- Phase 1: preflight ------------------------------------------------
	if err := normalize.ValidateName(zoneName); err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_name"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "api.error.invalid_zone_name")), nil, err
	}
	if len(in.Nameservers) == 0 {
		err := errors.New(i18n.TC(ctx, "zones.create.error.nameserver_required"))
		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_nameservers"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.create.nameservers_missing")), nil, err
	}

	// Checked before anything is created: an IP address here passes as a name
	// and produces a zone that looks correct but never notifies anybody.
	for _, nameserver := range in.Nameservers {
		if err := records.ValidateNameserver(ctx, nameserver); err != nil {
			rec.Step(ctx, i18n.TC(ctx, "zones.create.step_nameservers"), "", "", err)
			return rec.Finish(ctx, err.Error()), nil, err
		}
	}
	rec.Step(ctx, i18n.TC(ctx, "zones.create.step_nameservers"), "", "", nil)

	if _, err := o.zones.ByName(ctx, zoneName); err == nil {
		err := ErrNameTaken
		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_exists_in_zoneforge"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "api.error.already_managed")), nil, err
	}

	cluster, err := o.clusters.ByID(ctx, in.ClusterID)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_load_cluster"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.create.cluster_not_found")), nil, err
	}

	primary, err := o.nodes.ByID(ctx, in.PrimaryNodeID)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_load_primary"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.create.primary_not_found")), nil, err
	}
	if !contains(cluster.NodeIDs, primary.ID) {
		err := errors.New(i18n.TC(ctx, "zones.create.error.node_not_in_cluster", i18n.P{"node": primary.Name, "cluster": cluster.Name}))
		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_membership"), primary.ID, primary.Name, err)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.create.primary_not_member")), nil, err
	}

	var secondaries []*nodes.Node
	for _, id := range cluster.NodeIDs {
		if id == primary.ID {
			continue
		}
		node, err := o.nodes.ByID(ctx, id)
		if err != nil {
			continue
		}
		secondaries = append(secondaries, node)
	}

	// Secondaries need an address to pull from. Discovering this only at
	// transfer time would leave a zone that exists but never syncs.
	for _, secondary := range secondaries {
		if err := reachableFrom(ctx, primary.TransferAddress, secondary, o.nodes.EndpointAddress(secondary)); err != nil {
			rec.Step(ctx, i18n.TC(ctx, "zones.create.step_transfer_address"), primary.ID, primary.Name, err)
			return rec.Finish(ctx, err.Error()), nil, err
		}
	}
	if len(secondaries) > 0 {
		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_transfer_address"), primary.ID, primary.Name, nil)
	}

	// The zone must not already exist anywhere in the cluster. Creating it on
	// top of existing data is how two divergent copies are born.
	for _, node := range append([]*nodes.Node{primary}, secondaries...) {
		client, err := o.nodes.Client(node)
		if err != nil {
			rec.Step(ctx, i18n.TC(ctx, "zones.create.step_node_reachable"), node.ID, node.Name, err)
			return rec.Finish(ctx, i18n.TC(ctx, "zones.create.node_unreachable")), nil, err
		}

		_, err = client.Zone(ctx, zoneName)
		switch {
		case err == nil:
			err := errors.New(i18n.TC(ctx, "zones.create.error.exists_on", i18n.P{"node": node.Name}))
			rec.Step(ctx, i18n.TC(ctx, "zones.create.step_not_existing"), node.ID, node.Name, err)
			return rec.Finish(ctx, i18n.TC(ctx, "zones.create.exists_on_node")), nil, err
		case errors.Is(err, powerdns.ErrNotFound):
			rec.Step(ctx, i18n.TC(ctx, "zones.create.step_not_existing"), node.ID, node.Name, nil)
		default:
			rec.Step(ctx, i18n.TC(ctx, "zones.create.step_not_existing"), node.ID, node.Name, err)
			return rec.Finish(ctx, i18n.TC(ctx, "zones.create.node_unchecked")), nil, err
		}
	}

	// --- Phase 2: primary --------------------------------------------------
	zone, err := o.zones.Create(ctx, CreateInput{
		Name: zoneName, Description: in.Description,
		ClusterID: cluster.ID, ManagementMode: ModeManaged,
	})
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_store"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.create.store_failed")), nil, err
	}

	primaryClient, _ := o.nodes.Client(primary)

	// The SOA is supplied explicitly. Without it PowerDNS writes
	// a.misconfigured.dns.server.invalid as the primary nameserver, which every
	// external zone check flags - and picking that name is Zoneforge's job.
	soaDefaults := in.SOA
	if soaDefaults.TTL < 1 {
		soaDefaults = records.RecommendedSOADefaults()
	}
	soa := powerdns.RRset{
		Name: zoneName, Type: "SOA", TTL: soaDefaults.TTL,
		Records: []powerdns.Record{{
			Content: records.DefaultSOAWithTimings(zoneName, in.Nameservers[0], soaDefaults),
		}},
	}

	_, err = primaryClient.CreateZone(ctx, powerdns.CreateZoneInput{
		Name:        zoneName,
		Kind:        "Master",
		Nameservers: in.Nameservers,
		RRsets:      []powerdns.RRset{soa},
		// Without this value the serial stays the same after a record change,
		// and no secondary fetches anything.
		SOAEditAPI: "DEFAULT",
	})
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_create_primary"), primary.ID, primary.Name, err)
		// The bookkeeping row is removed again: a zone record without any
		// actual zone would be a lie the operator has to clean up by hand.
		_ = o.zones.Delete(ctx, zone.ID)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.create.primary_create_failed")), nil, err
	}
	rec.Step(ctx, i18n.TC(ctx, "zones.create.step_create_primary"), primary.ID, primary.Name, nil)

	if _, err := o.zones.AddPlacement(ctx, zone.ID, primary.ID, RolePrimary); err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_store_placement"), primary.ID, primary.Name, err)
	}

	// --- Phase 3: secondaries ---------------------------------------------
	for _, node := range secondaries {
		client, err := o.nodes.Client(node)
		if err != nil {
			rec.Step(ctx, i18n.TC(ctx, "zones.create.step_secondary"), node.ID, node.Name, err)
			continue
		}

		_, err = client.CreateZone(ctx, powerdns.CreateZoneInput{
			Name:    zoneName,
			Kind:    "Slave",
			Masters: []string{primary.TransferAddress},
		})
		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_secondary"), node.ID, node.Name, err)
		if err != nil {
			continue
		}

		if _, err := o.zones.AddPlacement(ctx, zone.ID, node.ID, RoleSecondary); err != nil {
			rec.Step(ctx, i18n.TC(ctx, "zones.create.step_store_placement"), node.ID, node.Name, err)
		}
	}

	o.bindClusterTSIG(ctx, rec, zone.ID)

	// --- Phase 4: notify and transfer -------------------------------------
	if len(secondaries) > 0 {
		if fresh, err := o.zones.ByID(ctx, zone.ID); err == nil {
			rec.Step(ctx, i18n.TC(ctx, "zones.create.step_notify_targets"), primary.ID, primary.Name,
				o.syncNotifyTargets(ctx, fresh))
		}

		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_notify"), primary.ID, primary.Name,
			primaryClient.Notify(ctx, zoneName))

		for _, node := range secondaries {
			client, err := o.nodes.Client(node)
			if err != nil {
				continue
			}
			// Asking explicitly rather than waiting for NOTIFY to arrive makes
			// the first transfer immediate and, more importantly, visible.
			rec.Step(ctx, i18n.TC(ctx, "zones.create.step_trigger_transfer"), node.ID, node.Name,
				client.Retrieve(ctx, zoneName))
		}

		// Wait briefly instead of judging immediately.
		//
		// axfr-retrieve only queues the transfer and returns at once. Looking
		// right afterwards finds serial 0 - and a two-second-old zone would
		// look broken. The wait is short: it covers the normal case, not an
		// outage.
		o.awaitTransfer(ctx, rec, zone, secondaries)
	}

	// --- Phase 5: verify ---------------------------------------------------
	o.observe(ctx, rec, zone)

	fresh, err := o.zones.ByID(ctx, zone.ID)
	if err != nil {
		fresh = zone
	}

	message := i18n.TC(ctx, "zones.create.done", i18n.P{"zone": normalize.Display(zoneName), "cluster": cluster.Name})
	if rec.Failed() {
		message = i18n.TC(ctx, "zones.create.partial", i18n.P{"zone": normalize.Display(zoneName)})
	}
	return rec.Finish(ctx, message), fresh, nil
}

// reachableFrom checks whether the transfer address of the primary can be
// reachable from another node at all.
//
// The case that makes this necessary: the primary carries its Docker-internal
// address as transfer address, and a secondary on another host tries to
// reach a network that does not exist there. The transfer times out, and the
// log only says "unable to xfr zone" - a message that hides the real reason.
func reachableFrom(ctx context.Context, primaryAddress string, secondary *nodes.Node, secondaryAddress string) error {
	address := strings.TrimSpace(primaryAddress)
	if address == "" {
		return errors.New(i18n.TC(ctx, "zones.error.primary_no_transfer_address"))
	}

	primaryIP := net.ParseIP(address)
	if primaryIP == nil {
		// A name instead of an address: the secondary can resolve it itself.
		return nil
	}
	if !primaryIP.IsPrivate() && !primaryIP.IsLoopback() {
		return nil
	}

	// A private primary address is valid only when the secondary is reachable
	// on a private address as well. EndpointAddress already accounts for an
	// instance-wide hostname override, so a local alias cannot hide that the
	// secondary actually lives behind a public address.
	host := strings.TrimSpace(secondaryAddress)
	secondaryIP := net.ParseIP(host)
	if secondaryIP == nil || secondaryIP.IsPrivate() || secondaryIP.IsLoopback() {
		return nil
	}

	return errors.New(i18n.TC(ctx, "zones.error.transfer_address_private", i18n.P{"address": address, "node": secondary.Name, "host": host}))
}

// AddSecondary provisions one more node for an existing zone.
func (o *Orchestrator) AddSecondary(ctx context.Context, actor Actor, zoneID, nodeID string) (*operations.Operation, error) {
	zone, err := o.zones.ByID(ctx, zoneID)
	if err != nil {
		return nil, err
	}
	node, err := o.nodes.ByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}

	rec, err := o.ops.Start(ctx, operations.StartInput{
		Type: "zone.add_secondary", ObjectType: "zone", ObjectID: zone.ID,
		ObjectLabel: zone.Display(), ActorUserID: actor.UserID,
		ActorName: actor.Name, RequestID: actor.RequestID,
	})
	if err != nil {
		return nil, err
	}

	primary, err := o.zones.PrimaryPlacement(ctx, zone.ID)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.secondary.step_find_primary"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.secondary.no_primary")), err
	}

	primaryNode, err := o.nodes.ByID(ctx, primary.NodeID)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_load_primary"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "nodes.error.primary_missing")), err
	}
	if err := reachableFrom(ctx, primaryNode.TransferAddress, node, o.nodes.EndpointAddress(node)); err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_transfer_address"), primaryNode.ID, primaryNode.Name, err)
		return rec.Finish(ctx, err.Error()), err
	}
	rec.Note(ctx, i18n.TC(ctx, "zones.create.step_transfer_address"),
		i18n.TC(ctx, "zones.secondary.step_pull", i18n.P{"node": node.Name, "address": primaryNode.TransferAddress}))

	client, err := o.nodes.Client(node)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.secondary.step_contact"), node.ID, node.Name, err)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.secondary.node_unreachable")), err
	}

	if _, err := client.Zone(ctx, zone.Name); err == nil {
		err := errors.New(i18n.TC(ctx, "zones.create.error.exists_on", i18n.P{"node": node.Name}))
		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_not_existing"), node.ID, node.Name, err)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.secondary.already_present")), err
	}

	_, err = client.CreateZone(ctx, powerdns.CreateZoneInput{
		Name: zone.Name, Kind: "Slave", Masters: []string{primaryNode.TransferAddress},
	})
	rec.Step(ctx, i18n.TC(ctx, "zones.create.step_secondary"), node.ID, node.Name, err)
	if err != nil {
		return rec.Finish(ctx, i18n.TC(ctx, "zones.secondary.add_failed")), err
	}

	if _, err := o.zones.AddPlacement(ctx, zone.ID, node.ID, RoleSecondary); err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_store_placement"), node.ID, node.Name, err)
	}

	o.bindClusterTSIG(ctx, rec, zone.ID)

	if fresh, err := o.zones.ByID(ctx, zone.ID); err == nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_notify_targets"), primaryNode.ID, primaryNode.Name,
			o.syncNotifyTargets(ctx, fresh))
	}

	if primaryClient, err := o.nodes.Client(primaryNode); err == nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_notify"), primaryNode.ID, primaryNode.Name,
			primaryClient.Notify(ctx, zone.Name))
	}
	rec.Step(ctx, i18n.TC(ctx, "zones.create.step_trigger_transfer"), node.ID, node.Name, client.Retrieve(ctx, zone.Name))

	o.observe(ctx, rec, zone)

	return rec.Finish(ctx, i18n.TC(ctx, "zones.secondary.done", i18n.P{"node": node.Name, "zone": zone.Display()})), nil
}

// RemoveSecondary takes a node out of a zone. Whether the DNS data on that
// node is deleted as well is an explicit choice: an unreachable node is not a
// reason to destroy a copy of the zone.
func (o *Orchestrator) RemoveSecondary(ctx context.Context, actor Actor, zoneID, nodeID string, deleteData bool) (*operations.Operation, error) {
	zone, err := o.zones.ByID(ctx, zoneID)
	if err != nil {
		return nil, err
	}
	node, err := o.nodes.ByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}

	rec, err := o.ops.Start(ctx, operations.StartInput{
		Type: "zone.remove_secondary", ObjectType: "zone", ObjectID: zone.ID,
		ObjectLabel: zone.Display(), ActorUserID: actor.UserID,
		ActorName: actor.Name, RequestID: actor.RequestID,
	})
	if err != nil {
		return nil, err
	}

	primary, err := o.zones.PrimaryPlacement(ctx, zone.ID)
	if err == nil && primary.NodeID == nodeID {
		err := errors.New(i18n.TC(ctx, "zones.secondary.error.primary_not_removable"))
		rec.Step(ctx, i18n.TC(ctx, "zones.secondary.step_role"), node.ID, node.Name, err)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.secondary.is_primary")), err
	}

	if deleteData {
		client, err := o.nodes.Client(node)
		if err != nil {
			rec.Step(ctx, i18n.TC(ctx, "zones.secondary.step_delete"), node.ID, node.Name, err)
		} else {
			err = client.DeleteZone(ctx, zone.Name)
			if errors.Is(err, powerdns.ErrNotFound) {
				rec.Skip(ctx, i18n.TC(ctx, "zones.secondary.step_delete"), node.ID, node.Name,
					i18n.TC(ctx, "zones.secondary.not_present"))
			} else {
				rec.Step(ctx, i18n.TC(ctx, "zones.secondary.step_delete"), node.ID, node.Name, err)
			}
		}
	} else {
		rec.Skip(ctx, i18n.TC(ctx, "zones.secondary.step_delete"), node.ID, node.Name,
			i18n.TC(ctx, "zones.secondary.kept"))
	}

	if err := o.zones.RemovePlacement(ctx, zone.ID, node.ID); err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.secondary.step_remove_placement"), node.ID, node.Name, err)
	} else {
		rec.Step(ctx, i18n.TC(ctx, "zones.secondary.step_remove_placement"), node.ID, node.Name, nil)
	}

	return rec.Finish(ctx, i18n.TC(ctx, "zones.secondary.removed", i18n.P{"node": node.Name, "zone": zone.Display()})), nil
}

// syncNotifyTargets records the transfer addresses of the secondaries at the
// primary - as ALSO-NOTIFY and as ALLOW-AXFR-FROM.
//
// Without ALSO-NOTIFY PowerDNS resolves the NS records of the zone to know
// whom to notify. While those do not exist or do not resolve, no NOTIFY
// arrives - and the log only says "nameserver does not resolve". Zoneforge
// knows the addresses anyway.
//
// ALLOW-AXFR-FROM answers the same question from the other side: who may
// transfer. Otherwise it lives in the configuration file of every primary and
// has to be edited by hand for every new secondary. PowerDNS allows it per
// zone as metadata, writable through the same API.
//
// It only takes effect when "allow-axfr-ips=" is empty in the primary's
// configuration: as long as something else is there, that list applies in
// addition and the metadata restricts nothing.
func (o *Orchestrator) syncNotifyTargets(ctx context.Context, zone *Zone) error {
	primary, err := o.zones.PrimaryPlacement(ctx, zone.ID)
	if err != nil {
		return err
	}

	primaryNode, err := o.nodes.ByID(ctx, primary.NodeID)
	if err != nil {
		return err
	}

	client, err := o.nodes.Client(primaryNode)
	if err != nil {
		return err
	}

	var targets []string
	for _, placement := range zone.Placements {
		if placement.NodeID == primary.NodeID {
			continue
		}
		node, err := o.nodes.ByID(ctx, placement.NodeID)
		if err != nil || strings.TrimSpace(node.TransferAddress) == "" {
			continue
		}
		targets = append(targets, node.TransferAddress)
	}

	// SOA-EDIT-API is NOT writable domain metadata. PowerDNS keeps the value
	// as a property of the zone and expects it in a PUT on the zone itself. A
	// write through /metadata/... is rejected with HTTP 422 (Unsupported
	// metadata kind).
	//
	// A problem with the serial automation must not block ALSO-NOTIFY and the
	// AXFR ACL. All three settings are therefore attempted and their errors
	// returned together afterwards.
	var syncErrs []error
	if err := client.SetSOAEditAPI(ctx, zone.Name, "DEFAULT"); err != nil {
		syncErrs = append(syncErrs, fmt.Errorf("%s: %w", i18n.TC(ctx, "zones.metadata.set", i18n.P{"name": "SOA-EDIT-API"}), err))
	}

	if err := client.SetZoneMetadata(ctx, zone.Name, "ALSO-NOTIFY", targets); err != nil {
		syncErrs = append(syncErrs, fmt.Errorf("%s: %w", i18n.TC(ctx, "zones.metadata.set", i18n.P{"name": "ALSO-NOTIFY"}), err))
	}

	// The same addresses are the ones allowed to transfer.
	if err := client.SetZoneMetadata(ctx, zone.Name, "ALLOW-AXFR-FROM", axfrACL(targets)); err != nil {
		syncErrs = append(syncErrs, fmt.Errorf("%s: %w", i18n.TC(ctx, "zones.metadata.set", i18n.P{"name": "ALLOW-AXFR-FROM"}), err))
	}

	return errors.Join(syncErrs...)
}

// axfrACL turns transfer addresses into ACL entries.
//
// PowerDNS expects a network in CIDR notation per entry. A bare address is
// read as a single host; the mask is written anyway because it stays visible
// in the database and should leave no question there.
func axfrACL(addresses []string) []string {
	acl := make([]string, 0, len(addresses))

	for _, address := range addresses {
		trimmed := strings.TrimSpace(address)
		if trimmed == "" || strings.Contains(trimmed, "/") {
			// Already a network, take it as is.
			if trimmed != "" {
				acl = append(acl, trimmed)
			}
			continue
		}

		ip := net.ParseIP(trimmed)
		if ip == nil {
			// A name cannot be used here: the ACL compares addresses, not
			// names.
			continue
		}

		if ip.To4() != nil {
			acl = append(acl, trimmed+"/32")
		} else {
			acl = append(acl, trimmed+"/128")
		}
	}

	return acl
}

// Refresh asks every node what it currently has and stores the answer.
//
// Two side effects that belong here rather than in a separate pass: a zone that
// vanished from its primary gets marked, and one whose serial moved gets a
// snapshot. Both need exactly the information this loop already collected.
func (o *Orchestrator) Refresh(ctx context.Context, zone *Zone) error {
	primaryState := ""
	primarySerial := uint32(0)
	hasPrimary := false

	for _, placement := range zone.Placements {
		// A node that is not switched on is not asked; its last observation
		// stays as it was.
		if node, err := o.nodes.ByID(ctx, placement.NodeID); err == nil && !node.Active {
			continue
		}
		state, role, serial, lastCheck := o.probe(ctx, placement.NodeID, zone.Name)
		if err := o.zones.RecordObservation(ctx, zone.ID, placement.NodeID,
			state, role, serial, lastCheck); err != nil {
			return err
		}

		if placement.Role == RolePrimary {
			hasPrimary = true
			primaryState = state
			primarySerial = serial
		}
	}

	if !hasPrimary {
		return nil
	}

	// Only "missing" is marked, not "unreachable": a node that does not
	// answer right now has not lost its zone.
	if primaryState == ObservedPresent {
		if err := o.zones.MarkMissing(ctx, zone.ID, false); err != nil {
			return err
		}

		latest, err := o.zones.LatestSnapshot(ctx, zone.ID)
		if err != nil || latest.Serial != primarySerial {
			// A snapshot only when the serial changed: otherwise one would be
			// created every five minutes without any change.
			_, _ = o.TakeSnapshot(ctx, zone, false)
		}
		return nil
	}

	// The freshly measured state decides, not the one passed in: the given
	// zone may come from an older fetch.
	if primaryState != ObservedMissing {
		return nil
	}

	return o.zones.MarkMissing(ctx, zone.ID, true)
}

// observe is Refresh with the results written into the operation log.
func (o *Orchestrator) observe(ctx context.Context, rec *operations.Recorder, zone *Zone) {
	placements, err := o.zones.Placements(ctx, zone.ID)
	if err != nil {
		return
	}

	serials := map[uint32]int{}
	for _, placement := range placements {
		state, role, serial, lastCheck := o.probe(ctx, placement.NodeID, zone.Name)
		_ = o.zones.RecordObservation(ctx, zone.ID, placement.NodeID,
			state, role, serial, lastCheck)

		switch state {
		case ObservedPresent:
			serials[serial]++
			rec.Note(ctx, i18n.TC(ctx, "zones.state.on_node", i18n.P{"node": placement.NodeName}),
				i18n.TC(ctx, "zones.state.present_as", i18n.P{"role": role, "serial": serial}))
		default:
			rec.Note(ctx, i18n.TC(ctx, "zones.state.on_node", i18n.P{"node": placement.NodeName}), state)
		}
	}

	// Equal serials everywhere is the cheap check for "in sync". It is not
	// proof of identical content, but a difference is always a real problem.
	if len(serials) > 1 {
		rec.Note(ctx, i18n.TC(ctx, "zones.state.serial_compare"),
			i18n.TC(ctx, "zones.state.serials_differ"))
	}
}

func (o *Orchestrator) probe(ctx context.Context, nodeID, zoneName string) (state, role string, serial uint32, lastCheck int64) {
	node, err := o.nodes.ByID(ctx, nodeID)
	if err != nil {
		return ObservedUnreachable, "", 0, 0
	}

	client, err := o.nodes.Client(node)
	if err != nil {
		return ObservedUnreachable, "", 0, 0
	}

	zone, err := client.Zone(ctx, zoneName)
	switch {
	case errors.Is(err, powerdns.ErrNotFound):
		return ObservedMissing, "", 0, 0
	case err != nil:
		return ObservedUnreachable, "", 0, 0
	}

	return ObservedPresent, zone.PrimaryRole(), zone.Serial, zone.LastCheck
}

// Discover lists zones that exist on nodes but are unknown to Zoneforge.
//
// They are never adopted automatically. An operator has to look at a zone and
// decide, because adopting means Zoneforge may start changing it.
type Discovered struct {
	Name     string   `json:"name"`
	NodeIDs  []string `json:"node_ids"`
	NodeName []string `json:"node_names"`
	Roles    []string `json:"roles"`
}

func (o *Orchestrator) Discover(ctx context.Context) ([]Discovered, []string, error) {
	known := map[string]bool{}
	list, err := o.zones.List(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, zone := range list {
		known[strings.ToLower(zone.Name)] = true
	}

	nodeList, err := o.nodes.List(ctx)
	if err != nil {
		return nil, nil, err
	}

	found := map[string]*Discovered{}
	var problems []string

	for _, node := range nodeList {
		client, err := o.nodes.Client(node)
		if err != nil {
			problems = append(problems, node.Name+": "+err.Error())
			continue
		}

		zoneList, err := client.Zones(ctx)
		if err != nil {
			problems = append(problems, i18n.TC(ctx, "zones.state.node_unreachable", i18n.P{"node": node.Name}))
			continue
		}

		for _, z := range zoneList {
			key := strings.ToLower(normalize.FQDN(z.Name))
			if known[key] {
				continue
			}
			entry, ok := found[key]
			if !ok {
				entry = &Discovered{Name: normalize.Display(z.Name)}
				found[key] = entry
			}
			entry.NodeIDs = append(entry.NodeIDs, node.ID)
			entry.NodeName = append(entry.NodeName, node.Name)
			entry.Roles = append(entry.Roles, z.PrimaryRole())
		}
	}

	result := make([]Discovered, 0, len(found))
	for _, entry := range found {
		result = append(result, *entry)
	}
	return result, problems, nil
}

// ErrAdoptPrimaryMismatch means the zone's writable copy is not on the
// primary of the chosen cluster.
var ErrAdoptPrimaryMismatch = errors.New("zone primary is not the cluster primary")

// Adopt takes an existing zone under management without changing any DNS data.
//
// The writable copy must already be on the cluster primary. A zone that lives
// on a server outside the cluster is moved by adding that server to the
// cluster, which copies and verifies its zones first.
func (o *Orchestrator) Adopt(ctx context.Context, actor Actor, zoneName, clusterID string, mode string) (*Zone, error) {
	nodeList, err := o.nodes.List(ctx)
	if err != nil {
		return nil, err
	}

	cluster, err := o.clusters.ByID(ctx, clusterID)
	if err != nil {
		return nil, err
	}
	var primaries []string
	for _, node := range nodeList {
		client, err := o.nodes.Client(node)
		if err != nil {
			continue
		}
		remote, err := client.Zone(ctx, zoneName)
		if err != nil {
			continue
		}
		if role := remote.PrimaryRole(); role == "primary" || role == "native" {
			primaries = append(primaries, node.ID)
		}
	}
	if len(primaries) > 0 && !contains(primaries, cluster.PrimaryNodeID) {
		return nil, ErrAdoptPrimaryMismatch
	}

	zone, err := o.zones.Create(ctx, CreateInput{
		Name: zoneName, ClusterID: clusterID, ManagementMode: mode,
	})
	if err != nil {
		return nil, err
	}

	// Roles are taken from what the nodes report, not guessed: the node that
	// says it is a primary is the primary.
	for _, node := range nodeList {
		state, role, serial, lastCheck := o.probe(ctx, node.ID, zone.Name)
		if state != ObservedPresent {
			continue
		}

		placementRole := RoleSecondary
		if role == "primary" || role == "native" {
			placementRole = RolePrimary
		}
		if _, err := o.zones.AddPlacement(ctx, zone.ID, node.ID, placementRole); err != nil {
			// A second primary is refused by AddPlacement; record the node as
			// a secondary instead so the conflict stays visible.
			_, _ = o.zones.AddPlacement(ctx, zone.ID, node.ID, RoleSecondary)
		}
		_ = o.zones.RecordObservation(ctx, zone.ID, node.ID, state, role, serial, lastCheck)
	}

	return o.zones.ByID(ctx, zone.ID)
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

// RepairMasters corrects the master address on all secondaries.
//
// Needed because the address is copied at setup: if the primary's transfer
// address changes later, existing secondaries keep pointing to the old one.
// The transfer then times out with nothing pointing at the cause.
func (o *Orchestrator) RepairMasters(ctx context.Context, actor Actor, zoneID string) (*operations.Operation, error) {
	op, _, err := o.repairMastersWithCount(ctx, actor, zoneID)
	return op, err
}

func (o *Orchestrator) repairMastersWithCount(ctx context.Context, actor Actor, zoneID string) (*operations.Operation, int, error) {
	zone, err := o.zones.ByID(ctx, zoneID)
	if err != nil {
		return nil, 0, err
	}

	rec, err := o.ops.Start(ctx, operations.StartInput{
		Type: "zone.repair_masters", ObjectType: "zone", ObjectID: zone.ID,
		ObjectLabel: zone.Display(), ActorUserID: actor.UserID,
		ActorName: actor.Name, RequestID: actor.RequestID,
	})
	if err != nil {
		return nil, 0, err
	}

	primary, err := o.zones.PrimaryPlacement(ctx, zone.ID)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.secondary.step_find_primary"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.secondary.no_primary")), 0, err
	}

	primaryNode, err := o.nodes.ByID(ctx, primary.NodeID)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_load_primary"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.masters.primary_missing")), 0, err
	}

	corrected := 0

	o.bindClusterTSIG(ctx, rec, zone.ID)

	for _, placement := range zone.Placements {
		if placement.NodeID == primary.NodeID {
			continue
		}

		node, err := o.nodes.ByID(ctx, placement.NodeID)
		if err != nil {
			continue
		}

		if err := reachableFrom(ctx, primaryNode.TransferAddress, node, o.nodes.EndpointAddress(node)); err != nil {
			rec.Step(ctx, i18n.TC(ctx, "zones.create.step_transfer_address"), node.ID, node.Name, err)
			continue
		}

		client, err := o.nodes.Client(node)
		if err != nil {
			rec.Step(ctx, i18n.TC(ctx, "zones.secondary.step_contact"), node.ID, node.Name, err)
			continue
		}

		remote, err := client.Zone(ctx, zone.Name)
		if err != nil {
			rec.Step(ctx, i18n.TC(ctx, "zones.masters.step_read"), node.ID, node.Name, err)
			continue
		}

		if len(remote.Masters) == 1 && remote.Masters[0] == primaryNode.TransferAddress {
			rec.Skip(ctx, i18n.TC(ctx, "zones.masters.step_check"), node.ID, node.Name, i18n.TC(ctx, "zones.masters.already_correct"))
			continue
		}

		err = client.SetZoneKind(ctx, zone.Name, "Slave", []string{primaryNode.TransferAddress})
		rec.Step(ctx, i18n.TC(ctx, "zones.masters.step_set", i18n.P{"address": primaryNode.TransferAddress, "previous": strings.Join(remote.Masters, ", ")}),
			node.ID, node.Name, err)

		if err == nil {
			corrected++
			rec.Step(ctx, i18n.TC(ctx, "zones.create.step_trigger_transfer"), node.ID, node.Name,
				client.Retrieve(ctx, zone.Name))
		}
	}

	if fresh, err := o.zones.ByID(ctx, zone.ID); err == nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_notify_targets"), primaryNode.ID, primaryNode.Name,
			o.syncNotifyTargets(ctx, fresh))
	}

	o.observe(ctx, rec, zone)

	return rec.Finish(ctx, i18n.TC(ctx, "zones.masters.done", i18n.P{"count": corrected, "address": primaryNode.TransferAddress})), corrected, nil
}

// ProvisionClusterNode sets up a newly added node for all zones of its
// cluster.
//
// A cluster states "these nodes carry the same zones". Adding a node and then
// clicking for every zone would make it a list, not a cluster.
func (o *Orchestrator) ProvisionClusterNode(ctx context.Context, actor Actor, clusterID, nodeID string) (*operations.Operation, error) {
	node, err := o.nodes.ByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}

	zoneList, err := o.zones.ListByCluster(ctx, clusterID)
	if err != nil {
		return nil, err
	}

	rec, err := o.ops.Start(ctx, operations.StartInput{
		Type: "cluster.provision_node", ObjectType: "node", ObjectID: node.ID,
		ObjectLabel: node.Name, ActorUserID: actor.UserID,
		ActorName: actor.Name, RequestID: actor.RequestID,
	})
	if err != nil {
		return nil, err
	}

	if len(zoneList) == 0 {
		rec.Note(ctx, i18n.TC(ctx, "clusters.check.step_zones"), i18n.TC(ctx, "clusters.sync.no_zones_note"))
		return rec.Finish(ctx, i18n.TC(ctx, "clusters.sync.no_zones_finish")), nil
	}

	added := 0
	skipped := 0
	var failed []string

	for _, zone := range zoneList {
		// Zones that are only observed stay untouched: Zoneforge never
		// writes there.
		if zone.ManagementMode == ModeObserved {
			rec.Skip(ctx, i18n.TC(ctx, "clusters.sync.zone", i18n.P{"zone": zone.Display()}), node.ID, node.Name, i18n.TC(ctx, "zones.observed_only"))
			skipped++
			continue
		}

		alreadyThere := false
		for _, placement := range zone.Placements {
			if placement.NodeID == node.ID {
				alreadyThere = true
				break
			}
		}
		if alreadyThere {
			rec.Skip(ctx, i18n.TC(ctx, "clusters.sync.zone", i18n.P{"zone": zone.Display()}), node.ID, node.Name, i18n.TC(ctx, "clusters.sync.already_there"))
			skipped++
			continue
		}

		operation, err := o.AddSecondary(ctx, actor, zone.ID, node.ID)
		if err != nil || (operation != nil && operation.Status != operations.StatusSucceeded) {
			message := i18n.TC(ctx, "common.state.failed_lower")
			if operation != nil {
				message = operation.Message
			}
			rec.Note(ctx, i18n.TC(ctx, "clusters.sync.zone", i18n.P{"zone": zone.Display()}), message)
			failed = append(failed, zone.Display())
			continue
		}

		rec.Step(ctx, i18n.TC(ctx, "clusters.sync.zone", i18n.P{"zone": zone.Display()}), node.ID, node.Name, nil)
		added++
	}

	message := i18n.TC(ctx, "clusters.sync.secondary_done", i18n.P{"node": node.Name, "count": added})
	if skipped > 0 {
		message += i18n.TC(ctx, "clusters.sync.skipped_suffix", i18n.P{"count": skipped})
	}
	if len(failed) > 0 {
		message += " " + i18n.TC(ctx, "clusters.sync.open_suffix", i18n.P{"zones": strings.Join(failed, ", ")})
	}

	return rec.Finish(ctx, message+"."), nil
}

// SynchroniseCluster restores the intended state of a cluster.
//
// The intended state is defined, not guessed: **for a managed cluster zone the
// copy on the cluster primary is authoritative.** Secondaries can therefore be
// brought back to it instead of only reporting differences.
//
// The function separates two classes of findings, and the separation is the
// core:
//
//   - Safe to repair: missing placement, wrong master address, missing NOTIFY
//     targets, missing or wrong TSIG, pending transfer, outdated secondary
//     with an unambiguous primary. These are fixed.
//
//   - Not without a decision: an unknown primary zone on a secondary,
//     contradicting zones with the same name, unclear origin. These are
//     reported and left alone.
//
// Nothing destructive is done on the primary itself. A foreign copy is no
// reason to change the intended state.
func (o *Orchestrator) SynchroniseCluster(ctx context.Context, actor Actor, clusterID string) (*operations.Operation, error) {
	cluster, err := o.clusters.ByID(ctx, clusterID)
	if err != nil {
		return nil, err
	}

	rec, err := o.ops.Start(ctx, operations.StartInput{
		Type: "cluster.synchronise", ObjectType: "cluster", ObjectID: cluster.ID,
		ObjectLabel: cluster.Name, ActorUserID: actor.UserID,
		ActorName: actor.Name, RequestID: actor.RequestID,
	})
	if err != nil {
		return nil, err
	}

	report := &ClusterSyncReport{ClusterID: cluster.ID, ClusterName: cluster.Name}

	// --- 1. Check nodes -------------------------------------------------------

	members, err := o.clusters.Members(ctx, cluster.ID)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "clusters.check.members"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "clusters.check.members_unreadable")), err
	}

	if len(members) == 0 {
		rec.Note(ctx, i18n.TC(ctx, "clusters.sync.members"), i18n.TC(ctx, "clusters.check.no_nodes"))
		return rec.Finish(ctx, i18n.TC(ctx, "clusters.sync.no_nodes")), nil
	}

	// --- 2. Determine the primary ------------------------------------------

	if cluster.PrimaryNodeID == "" {
		err := errors.New(i18n.TC(ctx, "clusters.error.no_primary"))
		rec.Step(ctx, i18n.TC(ctx, "clusters.sync.step_primary"), "", "", err)
		return rec.Finish(ctx, err.Error()), nil
	}

	primaryNode, err := o.nodes.ByID(ctx, cluster.PrimaryNodeID)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_load_primary"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "clusters.sync.primary_missing")), nil
	}
	rec.Step(ctx, "Primary: "+primaryNode.Name, primaryNode.ID, primaryNode.Name, nil)

	reachable := map[string]bool{}
	for _, nodeID := range members {
		node, err := o.nodes.ByID(ctx, nodeID)
		if err != nil {
			continue
		}

		result, err := o.nodes.Selftest(ctx, node)
		switch {
		case err != nil:
			rec.Step(ctx, i18n.TC(ctx, "clusters.check.reachability", i18n.P{"node": node.Name}), node.ID, node.Name, err)
			report.Unreachable = append(report.Unreachable, node.Name)
		case !result.OK:
			rec.Step(ctx, i18n.TC(ctx, "clusters.check.reachability", i18n.P{"node": node.Name}), node.ID, node.Name,
				errors.New(result.Message))
			report.Unreachable = append(report.Unreachable, node.Name)
		default:
			reachable[nodeID] = true
			rec.Step(ctx, i18n.TC(ctx, "clusters.check.reachability", i18n.P{"node": node.Name}), node.ID, node.Name, nil)

			for _, finding := range result.Findings {
				rec.Note(ctx, i18n.TC(ctx, "clusters.sync.configuration", i18n.P{"node": node.Name}), finding)
				report.ConfigFindings = append(report.ConfigFindings,
					node.Name+": "+finding)
			}
		}
	}

	if !reachable[primaryNode.ID] {
		rec.Note(ctx, i18n.TC(ctx, "clusters.check.primary"), i18n.TC(ctx, "clusters.sync.primary_unreachable_note"))
		return rec.Finish(ctx,
			i18n.TC(ctx, "clusters.sync.primary_unreachable", i18n.P{"node": primaryNode.Name})), nil
	}

	// --- 3. Cluster TSIG ---------------------------------------------------

	if cluster.TSIGKeyID != "" {
		o.syncClusterTSIG(ctx, rec, cluster, members, reachable, report)
	}

	// --- 4. Zones ----------------------------------------------------------

	zoneList, err := o.zones.ListByCluster(ctx, cluster.ID)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "clusters.check.step_zones"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "clusters.check.zones_unreadable")), err
	}

	for _, zone := range zoneList {
		// An observed zone is not touched - but not silently skipped either.
		// It belongs to the cluster and probably deviates from the intended
		// model; that is a finding, not a detail. Whoever wants to align it
		// switches it to "managed".
		if zone.ManagementMode == ModeObserved {
			rec.Skip(ctx, i18n.TC(ctx, "clusters.sync.zone", i18n.P{"zone": zone.Display()}), "", "", i18n.TC(ctx, "zones.observed_only"))

			report.NeedsDecision = append(report.NeedsDecision,
				i18n.TC(ctx, "clusters.sync.zone_observed", i18n.P{"zone": zone.Display()}))
			continue
		}
		o.syncClusterZone(ctx, rec, actor, cluster, zone, members, reachable, report)
	}

	// --- 5. Zones foreign to the cluster on secondaries ----------------------

	o.reportForeignZones(ctx, rec, cluster, zoneList, members, reachable, report)

	return rec.Finish(ctx, report.Summary(ctx)), nil
}

// ClusterSyncReport summarises what synchronisation did and what it left
// alone.
type ClusterSyncReport struct {
	ClusterID   string `json:"cluster_id"`
	ClusterName string `json:"cluster_name"`

	PlacementsAdded int `json:"placements_added"`
	MastersFixed    int `json:"masters_fixed"`
	TransfersQueued int `json:"transfers_queued"`
	TSIGInstalled   int `json:"tsig_installed"`
	ZonesChecked    int `json:"zones_checked"`

	Unreachable    []string `json:"unreachable"`
	ConfigFindings []string `json:"config_findings"`

	// NeedsDecision are findings Zoneforge must not resolve on its own.
	NeedsDecision []string `json:"needs_decision"`
}

func (r *ClusterSyncReport) Summary(ctx context.Context) string {
	parts := []string{i18n.TC(ctx, "clusters.check.zones_checked", i18n.P{"count": r.ZonesChecked})}

	if r.PlacementsAdded > 0 {
		parts = append(parts, i18n.TC(ctx, "clusters.sync.secondaries_added", i18n.P{"count": r.PlacementsAdded}))
	}
	if r.MastersFixed > 0 {
		parts = append(parts, i18n.TC(ctx, "clusters.sync.masters_fixed", i18n.P{"count": r.MastersFixed}))
	}
	if r.TSIGInstalled > 0 {
		parts = append(parts, i18n.TC(ctx, "clusters.sync.tsig_installed", i18n.P{"count": r.TSIGInstalled}))
	}
	if r.TransfersQueued > 0 {
		parts = append(parts, i18n.TC(ctx, "clusters.sync.transfers_triggered", i18n.P{"count": r.TransfersQueued}))
	}

	message := strings.Join(parts, ", ") + "."

	if len(r.Unreachable) > 0 {
		message += i18n.TC(ctx, "clusters.sync.unreachable_suffix", i18n.P{"nodes": strings.Join(r.Unreachable, ", ")})
	}
	if len(r.NeedsDecision) > 0 {
		message += i18n.TC(ctx, "clusters.sync.decisions_suffix", i18n.P{"count": len(r.NeedsDecision)})
	}

	return message
}

// awaitTransfer waits briefly for the secondaries to reach the serial of the
// primary.
//
// PowerDNS answers axfr-retrieve immediately and runs the transfer in the
// background. Without this wait Zoneforge would report every newly created
// zone as out of sync, because it looks faster than the transfer can run.
//
// Deliberately with a tight upper bound: an operation waiting a minute for a
// failed node helps nobody. If the transfer does not happen, that is a
// finding, not a matter of patience.
func (o *Orchestrator) awaitTransfer(ctx context.Context, rec *operations.Recorder, zone *Zone, secondaries []*nodes.Node) {
	const (
		interval = 400 * time.Millisecond
		limit    = 6 * time.Second
	)

	primaryClient, primarySerial := o.primarySerial(ctx, zone)
	if primaryClient == nil || primarySerial == 0 {
		return
	}

	deadline := time.Now().Add(limit)
	pending := map[string]*nodes.Node{}
	for _, node := range secondaries {
		pending[node.ID] = node
	}

	for len(pending) > 0 && time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}

		for id, node := range pending {
			client, err := o.nodes.Client(node)
			if err != nil {
				delete(pending, id)
				continue
			}

			remote, err := client.Zone(ctx, zone.Name)
			if err != nil || remote.Serial != primarySerial {
				continue
			}

			rec.Step(ctx, i18n.TC(ctx, "zones.transfer.done", i18n.P{"serial": remote.Serial}),
				node.ID, node.Name, nil)
			delete(pending, id)
		}
	}

	for _, node := range pending {
		rec.Note(ctx, "Transfer "+node.Name,
			i18n.TC(ctx, "zones.transfer.pending", i18n.P{"limit": limit, "serial": primarySerial}))
	}
}

// primarySerial reads the serial at the primary of the zone.
func (o *Orchestrator) primarySerial(ctx context.Context, zone *Zone) (*powerdns.Client, uint32) {
	fresh, err := o.zones.ByID(ctx, zone.ID)
	if err != nil {
		return nil, 0
	}

	for _, placement := range fresh.Placements {
		if placement.Role != RolePrimary {
			continue
		}

		node, err := o.nodes.ByID(ctx, placement.NodeID)
		if err != nil {
			return nil, 0
		}

		client, err := o.nodes.Client(node)
		if err != nil {
			return nil, 0
		}

		remote, err := client.Zone(ctx, fresh.Name)
		if err != nil {
			return nil, 0
		}
		return client, remote.Serial
	}
	return nil, 0
}

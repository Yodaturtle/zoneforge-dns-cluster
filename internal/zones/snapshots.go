package zones

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"zoneforge/internal/db"
	"zoneforge/internal/dns/normalize"
	"zoneforge/internal/dns/powerdns"
	"zoneforge/internal/i18n"
	"zoneforge/internal/ids"
	"zoneforge/internal/records"
)

// Snapshot is a stored copy of a zone's contents at one point in time.
//
// Kept as a zone file rather than a private format: what lies here has to be
// usable without Zoneforge, and it is the same text the export produces.
type Snapshot struct {
	ID         string `json:"id"`
	ZoneID     string `json:"zone_id"`
	ZoneName   string `json:"zone_name"`
	Serial     uint32 `json:"serial"`
	RRsetCount int    `json:"rrset_count"`
	SourceNode string `json:"source_node"`
	CreatedAt  string `json:"created_at"`
	Content    string `json:"content,omitempty"`
}

// SnapshotsPerZone is how many states are kept per zone. Ten is enough to
// undo a mistake that was noticed late; their age is limited by a setting.
const SnapshotsPerZone = 10

var ErrNoSnapshot = i18n.NewError("zones.snapshots.none")

// TakeSnapshot stores the current contents of a zone, but only when the serial
// has actually moved.
//
// Tying it to the serial rather than to the check interval is the difference
// between a handful of states per zone and one every five minutes forever.
func (o *Orchestrator) TakeSnapshot(ctx context.Context, zone *Zone, force bool) (*Snapshot, error) {
	placement, err := o.zones.PrimaryPlacement(ctx, zone.ID)
	if err != nil {
		return nil, err
	}

	node, err := o.nodes.ByID(ctx, placement.NodeID)
	if err != nil {
		return nil, err
	}

	client, err := o.nodes.Client(node)
	if err != nil {
		return nil, err
	}

	remote, err := client.Zone(ctx, zone.Name)
	if err != nil {
		return nil, err
	}

	if !force {
		latest, err := o.zones.LatestSnapshot(ctx, zone.ID)
		if err == nil && latest.Serial == remote.Serial {
			return latest, nil
		}
	}

	sets, ttl := toRecordSets(remote)
	content := records.WriteZoneFile(zone.Name, ttl, sets)

	snapshot := &Snapshot{
		ID: ids.New(), ZoneID: zone.ID, ZoneName: zone.Display(),
		Serial: remote.Serial, RRsetCount: len(sets),
		SourceNode: node.Name, CreatedAt: db.Now(), Content: content,
	}

	if _, err := o.zones.db.ExecContext(ctx, `
		INSERT INTO zone_snapshots (id, zone_id, zone_name, serial, rrset_count,
			content, source_node, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		snapshot.ID, snapshot.ZoneID, snapshot.ZoneName, snapshot.Serial,
		snapshot.RRsetCount, snapshot.Content, snapshot.SourceNode,
		snapshot.CreatedAt); err != nil {
		return nil, err
	}

	if err := o.zones.PruneSnapshots(ctx, zone.ID); err != nil {
		return snapshot, err
	}
	return snapshot, nil
}

// toRecordSets converts what the node reported into the form the zone file
// writer expects, dropping disabled records and what the server manages itself.
func toRecordSets(remote *powerdns.Zone) ([]records.RRset, int) {
	sets := make([]records.RRset, 0, len(remote.RRsets))
	ttl := 3600

	for _, rrset := range remote.RRsets {
		switch rrset.Type {
		case "RRSIG", "NSEC", "NSEC3", "NSEC3PARAM", "DNSKEY", "CDS", "CDNSKEY":
			// Signature material belongs to the signing key, not to the zone
			// content; restoring it would produce invalid signatures.
			continue
		}

		contents := make([]string, 0, len(rrset.Records))
		for _, record := range rrset.Records {
			if record.Disabled {
				continue
			}
			contents = append(contents, records.ContentFromPowerDNS(rrset.Type, record.Content))
		}
		if len(contents) == 0 {
			continue
		}

		sets = append(sets, records.RRset{
			Name: rrset.Name, Type: rrset.Type, TTL: rrset.TTL, Contents: contents,
		})
		if rrset.Type == "SOA" && rrset.TTL > 0 {
			ttl = rrset.TTL
		}
	}
	return sets, ttl
}

// LatestSnapshot returns the most recent stored state, without its content.
func (s *Store) LatestSnapshot(ctx context.Context, zoneID string) (*Snapshot, error) {
	var snapshot Snapshot

	err := s.db.QueryRowContext(ctx, `
		SELECT id, zone_id, zone_name, serial, rrset_count, source_node, created_at
		  FROM zone_snapshots WHERE zone_id = ?
		 ORDER BY created_at DESC LIMIT 1`, zoneID).
		Scan(&snapshot.ID, &snapshot.ZoneID, &snapshot.ZoneName, &snapshot.Serial,
			&snapshot.RRsetCount, &snapshot.SourceNode, &snapshot.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoSnapshot
	}
	return &snapshot, err
}

// SnapshotContent loads one stored zone file.
func (s *Store) SnapshotContent(ctx context.Context, snapshotID string) (*Snapshot, error) {
	var snapshot Snapshot

	err := s.db.QueryRowContext(ctx, `
		SELECT id, zone_id, zone_name, serial, rrset_count, source_node,
		       created_at, content
		  FROM zone_snapshots WHERE id = ?`, snapshotID).
		Scan(&snapshot.ID, &snapshot.ZoneID, &snapshot.ZoneName, &snapshot.Serial,
			&snapshot.RRsetCount, &snapshot.SourceNode, &snapshot.CreatedAt,
			&snapshot.Content)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoSnapshot
	}
	return &snapshot, err
}

// Snapshots lists the stored states of a zone, newest first.
func (s *Store) Snapshots(ctx context.Context, zoneID string) ([]Snapshot, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, zone_id, zone_name, serial, rrset_count, source_node, created_at
		  FROM zone_snapshots WHERE zone_id = ? ORDER BY created_at DESC`, zoneID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := []Snapshot{}
	for rows.Next() {
		var snapshot Snapshot
		if err := rows.Scan(&snapshot.ID, &snapshot.ZoneID, &snapshot.ZoneName,
			&snapshot.Serial, &snapshot.RRsetCount, &snapshot.SourceNode,
			&snapshot.CreatedAt); err != nil {
			return nil, err
		}
		result = append(result, snapshot)
	}
	return result, rows.Err()
}

// PruneSnapshots keeps the newest states and drops the rest.
func (s *Store) PruneSnapshots(ctx context.Context, zoneID string) error {
	_, err := s.db.ExecContext(ctx, `
		DELETE FROM zone_snapshots
		 WHERE zone_id = ?
		   AND id NOT IN (
		     SELECT id FROM zone_snapshots WHERE zone_id = ?
		      ORDER BY created_at DESC LIMIT ?)`,
		zoneID, zoneID, SnapshotsPerZone)
	return err
}

// CleanupSnapshots drops states that are older than the retention window.
func (s *Store) CleanupSnapshots(ctx context.Context, olderThan time.Duration) (int64, error) {
	cutoff := time.Now().UTC().Add(-olderThan).Format("2006-01-02T15:04:05.000Z")

	result, err := s.db.ExecContext(ctx,
		"DELETE FROM zone_snapshots WHERE created_at < ?", cutoff)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// --- Missing state --------------------------------------------------------

// MarkMissing records when a zone stopped being present on its primary.
//
// A missing zone is never deleted automatically: from here, "somebody removed
// it on purpose" and "the node was rebuilt and its database is empty" look
// identical, and the second case is exactly when the placement information is
// most valuable.
func (s *Store) MarkMissing(ctx context.Context, zoneID string, missing bool) error {
	if !missing {
		_, err := s.db.ExecContext(ctx,
			"UPDATE zones SET missing_since = NULL, updated_at = ? WHERE id = ? AND missing_since IS NOT NULL",
			db.Now(), zoneID)
		return err
	}

	_, err := s.db.ExecContext(ctx,
		"UPDATE zones SET missing_since = ?, updated_at = ? WHERE id = ? AND missing_since IS NULL",
		db.Now(), db.Now(), zoneID)
	return err
}

// MissingSince returns when the zone went missing, or an empty string.
func (s *Store) MissingSince(ctx context.Context, zoneID string) (string, error) {
	var value sql.NullString
	err := s.db.QueryRowContext(ctx,
		"SELECT missing_since FROM zones WHERE id = ?", zoneID).Scan(&value)
	if err != nil {
		return "", err
	}
	return value.String, nil
}

// ListMissing returns the zones that are gone from their primary.
func (s *Store) ListMissing(ctx context.Context) ([]*Zone, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT "+zoneColumns+" FROM zones z WHERE z.missing_since IS NOT NULL ORDER BY LOWER(z.name)")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []*Zone
	for rows.Next() {
		zone, err := scanZone(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, zone)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for _, zone := range result {
		placements, err := s.Placements(ctx, zone.ID)
		if err != nil {
			return nil, err
		}
		zone.Placements = placements
	}
	return result, nil
}

// rrsetsFromZoneFile turns a stored zone file back into what the API needs.
func rrsetsFromZoneFile(ctx context.Context, content, zoneName string) ([]powerdns.RRset, []string, error) {
	parsed := records.ParseZoneFile(ctx, content, zoneName)
	if len(parsed.Errors) > 0 {
		return nil, nil, errors.New(i18n.TC(ctx, "zones.snapshots.unreadable", i18n.P{"reason": parsed.Errors[0]}))
	}

	var sets []powerdns.RRset
	var nameservers []string

	for _, set := range parsed.RRsets {
		// The SOA is rebuilt on creation: restoring an old serial would make
		// secondaries that still hold a newer copy refuse the transfer.
		if set.Type == "SOA" {
			continue
		}

		if set.Type == "NS" && normalize.FQDN(set.Name) == normalize.FQDN(zoneName) {
			nameservers = append(nameservers, set.Contents...)
			continue
		}

		pdnsRecords := make([]powerdns.Record, 0, len(set.Contents))
		for _, content := range set.Contents {
			pdnsRecords = append(pdnsRecords, powerdns.Record{Content: records.ContentForPowerDNS(set.Type, content)})
		}

		sets = append(sets, powerdns.RRset{
			Name: set.Name, Type: set.Type, TTL: normalize.TTL(set.TTL, 3600),
			ChangeType: "REPLACE", Records: pdnsRecords,
		})
	}

	return sets, nameservers, nil
}

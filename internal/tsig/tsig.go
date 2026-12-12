// Package tsig manages the shared secrets that authenticate NOTIFY and zone
// transfers between name servers.
//
// The awkward part TSIG has by nature: the same secret must exist on every
// node of a transfer relationship, but PowerDNS hands a generated key out only
// once. So Zoneforge keeps an encrypted copy - not to own the key, but to be
// able to install it on the next node that joins.
package tsig

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"zoneforge/internal/crypto"
	"zoneforge/internal/db"
	"zoneforge/internal/dns/normalize"
	"zoneforge/internal/i18n"
	"zoneforge/internal/ids"
	"zoneforge/internal/nodes"
)

var (
	ErrNotFound  = errors.New("tsig key not found")
	ErrNameTaken = errors.New("a key with this name already exists")
)

type Key struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Algorithm   string   `json:"algorithm"`
	Description string   `json:"description"`
	NodeIDs     []string `json:"node_ids"`
	CreatedAt   string   `json:"created_at"`

	secretCiphertext string
}

type Store struct {
	db      *db.DB
	nodes   *nodes.Store
	keyring *crypto.Keyring
}

func NewStore(database *db.DB, nodeStore *nodes.Store, keyring *crypto.Keyring) *Store {
	return &Store{db: database, nodes: nodeStore, keyring: keyring}
}

func encryptionContext(keyID string) string { return "tsig:" + keyID + ":secret" }

// Create generates the key on one node and stores the secret encrypted, so it
// can be installed on further nodes later.
func (s *Store) Create(ctx context.Context, name, algorithm, description, originNodeID string) (*Key, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New(i18n.TC(ctx, "tsig.error.name_empty"))
	}
	if strings.TrimSpace(algorithm) == "" {
		algorithm = "hmac-sha256"
	}

	node, err := s.nodes.ByID(ctx, originNodeID)
	if err != nil {
		return nil, err
	}
	client, err := s.nodes.Client(node)
	if err != nil {
		return nil, err
	}

	generated, err := client.CreateTSIGKey(ctx, name, algorithm)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.TC(ctx, "tsig.error.create_failed_on", i18n.P{"node": node.Name}), err)
	}
	if generated.Key == "" {
		return nil, errors.New(i18n.TC(ctx, "tsig.error.no_material"))
	}

	key := &Key{
		ID: ids.New(), Name: generated.Name, Algorithm: generated.Algorithm,
		Description: strings.TrimSpace(description), CreatedAt: db.Now(),
	}
	if key.Algorithm == "" {
		key.Algorithm = algorithm
	}

	ciphertext, err := s.keyring.Encrypt([]byte(generated.Key), encryptionContext(key.ID))
	if err != nil {
		return nil, err
	}

	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO tsig_keys (id, name, algorithm, secret_ciphertext, description,
		                       created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		key.ID, key.Name, key.Algorithm, ciphertext, key.Description,
		key.CreatedAt, key.CreatedAt); err != nil {
		if isUnique(err) {
			return nil, ErrNameTaken
		}
		return nil, err
	}

	if err := s.markInstalled(ctx, key.ID, node.ID); err != nil {
		return nil, err
	}
	key.NodeIDs = []string{node.ID}
	return key, nil
}

// InstallOn puts an existing key onto another node, which is what makes a
// transfer relationship work in both directions.
func (s *Store) InstallOn(ctx context.Context, keyID, nodeID string) error {
	key, err := s.ByID(ctx, keyID)
	if err != nil {
		return err
	}
	node, err := s.nodes.ByID(ctx, nodeID)
	if err != nil {
		return err
	}
	client, err := s.nodes.Client(node)
	if err != nil {
		return err
	}

	secret, err := s.keyring.Decrypt(key.secretCiphertext, encryptionContext(key.ID))
	if err != nil {
		return fmt.Errorf("%s: %w", i18n.TC(ctx, "tsig.error.decrypt_failed"), err)
	}

	// Installing is idempotent: a key of the same name with the same secret
	// counts as installed. A different secret under that name is refused
	// instead of overwritten, because other zones may rely on it.
	existing, err := client.FindTSIGKey(ctx, key.Name)
	if err != nil {
		return fmt.Errorf("%s: %w", i18n.TC(ctx, "tsig.error.install_failed_on", i18n.P{"node": node.Name}), err)
	}
	if existing != nil {
		full, err := client.TSIGKeySecret(ctx, existing.ID)
		if err != nil {
			return fmt.Errorf("%s: %w", i18n.TC(ctx, "tsig.error.install_failed_on", i18n.P{"node": node.Name}), err)
		}
		if full.Key != string(secret) || !strings.EqualFold(full.Algorithm, key.Algorithm) {
			return errors.New(i18n.TC(ctx, "tsig.error.name_taken_on", i18n.P{"node": node.Name, "name": key.Name}))
		}
		return s.markInstalled(ctx, key.ID, node.ID)
	}

	if _, err := client.ImportTSIGKey(ctx, key.Name, key.Algorithm, string(secret)); err != nil {
		return fmt.Errorf("%s: %w", i18n.TC(ctx, "tsig.error.install_failed_on", i18n.P{"node": node.Name}), err)
	}
	return s.markInstalled(ctx, key.ID, node.ID)
}

func (s *Store) markInstalled(ctx context.Context, keyID, nodeID string) error {
	_, err := s.db.ExecContext(ctx,
		"INSERT INTO tsig_key_nodes (tsig_key_id, node_id, installed_at) VALUES (?, ?, ?)",
		keyID, nodeID, db.Now())
	if err != nil && isUnique(err) {
		return nil
	}
	return err
}

func (s *Store) List(ctx context.Context) ([]*Key, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, algorithm, secret_ciphertext, description, created_at
		  FROM tsig_keys ORDER BY LOWER(name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []*Key
	for rows.Next() {
		var k Key
		if err := rows.Scan(&k.ID, &k.Name, &k.Algorithm, &k.secretCiphertext,
			&k.Description, &k.CreatedAt); err != nil {
			return nil, err
		}
		result = append(result, &k)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for _, key := range result {
		key.NodeIDs, err = s.installedOn(ctx, key.ID)
		if err != nil {
			return nil, err
		}
	}
	return result, nil
}

func (s *Store) ByID(ctx context.Context, id string) (*Key, error) {
	var k Key
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, algorithm, secret_ciphertext, description, created_at
		  FROM tsig_keys WHERE id = ?`, id).
		Scan(&k.ID, &k.Name, &k.Algorithm, &k.secretCiphertext, &k.Description, &k.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	k.NodeIDs, err = s.installedOn(ctx, k.ID)
	return &k, err
}

func (s *Store) installedOn(ctx context.Context, keyID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT node_id FROM tsig_key_nodes WHERE tsig_key_id = ?", keyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		result = append(result, id)
	}
	return result, rows.Err()
}

// Delete removes the key from Zoneforge and from every node that carries it.
//
// Order matters: the nodes first. A key that disappears from Zoneforge while
// still being required by a zone leaves transfers broken with no way to
// reinstall the secret.
func (s *Store) Delete(ctx context.Context, keyID string) ([]string, error) {
	key, err := s.ByID(ctx, keyID)
	if err != nil {
		return nil, err
	}

	var problems []string
	for _, nodeID := range key.NodeIDs {
		node, err := s.nodes.ByID(ctx, nodeID)
		if err != nil {
			continue
		}
		client, err := s.nodes.Client(node)
		if err != nil {
			problems = append(problems, node.Name+": "+err.Error())
			continue
		}
		if err := client.DeleteTSIGKey(ctx, key.Name); err != nil {
			problems = append(problems, node.Name+": "+err.Error())
		}
	}

	_, err = s.db.ExecContext(ctx, "DELETE FROM tsig_keys WHERE id = ?", keyID)
	return problems, err
}

// AssignToZone binds a key to a transfer relationship: the primary accepts it
// for AXFR, every secondary uses it when pulling.
func (s *Store) AssignToZone(ctx context.Context, keyID, zoneName, primaryNodeID string, secondaryNodeIDs []string) ([]string, error) {
	key, err := s.ByID(ctx, keyID)
	if err != nil {
		return nil, err
	}

	var problems []string
	zoneName = normalize.FQDN(zoneName)

	bind := func(node *nodes.Node, primary bool) {
		client, err := s.nodes.Client(node)
		if err != nil {
			problems = append(problems, node.Name+": "+err.Error())
			return
		}
		present, err := client.FindTSIGKey(ctx, key.Name)
		if err != nil {
			problems = append(problems, node.Name+": "+err.Error())
			return
		}
		if present == nil {
			problems = append(problems, node.Name+": "+i18n.TC(ctx, "tsig.error.not_installed_on", i18n.P{"name": key.Name}))
			return
		}
		if primary {
			err = client.SetZoneTSIG(ctx, zoneName, []string{present.ID}, nil)
		} else {
			err = client.SetZoneTSIG(ctx, zoneName, nil, []string{present.ID})
		}
		if err != nil {
			problems = append(problems, node.Name+": "+err.Error())
		}
	}

	if primary, err := s.nodes.ByID(ctx, primaryNodeID); err == nil {
		bind(primary, true)
	}
	for _, nodeID := range secondaryNodeIDs {
		node, err := s.nodes.ByID(ctx, nodeID)
		if err != nil {
			continue
		}
		bind(node, false)
	}

	return problems, nil
}

// ClearZone removes the TSIG bindings of a zone on the given nodes. The keys
// themselves stay installed.
func (s *Store) ClearZone(ctx context.Context, zoneName string, nodeIDs []string) []string {
	var problems []string
	zoneName = normalize.FQDN(zoneName)
	for _, nodeID := range nodeIDs {
		node, err := s.nodes.ByID(ctx, nodeID)
		if err != nil {
			continue
		}
		client, err := s.nodes.Client(node)
		if err != nil {
			problems = append(problems, node.Name+": "+err.Error())
			continue
		}
		if err := client.SetZoneTSIG(ctx, zoneName, []string{}, []string{}); err != nil {
			problems = append(problems, node.Name+": "+err.Error())
		}
	}
	return problems
}

func isUnique(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique") || strings.Contains(msg, "duplicate") ||
		strings.Contains(msg, "primary key")
}

// Package permissions evaluates instance-wide capabilities and zone scopes.
//
// Human accounts no longer use role presets. A person may independently be a
// system administrator and/or have global DNS-zone access. Explicit per-zone
// grants are handled by the users store. Role presets remain only for API
// tokens so existing machine integrations keep a compact permission model.
package permissions

import (
	"sort"
	"strings"
)

const (
	ZoneRead     = "zone.read"
	ZoneWrite    = "zone.write"
	ZoneCreate   = "zone.create"
	ZoneDelete   = "zone.delete"
	RecordWrite  = "record.write"
	DNSSECManage = "dnssec.manage"

	NodeRead      = "node.read"
	NodeManage    = "node.manage"
	ClusterRead   = "cluster.read"
	ClusterManage = "cluster.manage"

	UserManage    = "user.manage"
	AuditRead     = "audit.read"
	OperationRead = "operation.read"
)

// Legacy role presets are retained for API tokens only.
const (
	RoleAdmin    = "admin"
	RoleOperator = "operator"
	RoleViewer   = "viewer"
)

var rolePermissions = map[string][]string{
	RoleViewer: {
		ZoneRead, NodeRead, ClusterRead, OperationRead,
	},
	RoleOperator: {
		ZoneRead, ZoneWrite, ZoneCreate, ZoneDelete, RecordWrite, DNSSECManage,
		NodeRead, ClusterRead, OperationRead,
	},
	RoleAdmin: {
		ZoneRead, ZoneWrite, ZoneCreate, ZoneDelete, RecordWrite, DNSSECManage,
		NodeRead, NodeManage, ClusterRead, ClusterManage,
		UserManage, AuditRead, OperationRead,
	},
}

type Set map[string]bool

func (s Set) Has(permission string) bool { return s[permission] }

func (s Set) HasAny(candidates ...string) bool {
	for _, candidate := range candidates {
		if s[candidate] {
			return true
		}
	}
	return false
}

func (s Set) List() []string {
	result := make([]string, 0, len(s))
	for permission, granted := range s {
		if granted {
			result = append(result, permission)
		}
	}
	sort.Strings(result)
	return result
}

func ForRoles(roles ...string) Set {
	set := Set{}
	for _, role := range roles {
		for _, permission := range rolePermissions[normalise(role)] {
			set[permission] = true
		}
	}
	return set
}

// ForHumanScope expands the two independent account flags into capabilities.
// System administration deliberately does not imply DNS-zone access.
func ForHumanScope(systemAdmin, globalZoneAccess bool) Set {
	set := Set{}
	if systemAdmin {
		for _, permission := range []string{
			NodeRead, NodeManage, ClusterRead, ClusterManage,
			UserManage, AuditRead, OperationRead,
		} {
			set[permission] = true
		}
	}
	if globalZoneAccess {
		for _, permission := range []string{
			ZoneRead, ZoneWrite, ZoneCreate, ZoneDelete, RecordWrite, DNSSECManage,
		} {
			set[permission] = true
		}
	}
	return set
}

func KnownRole(role string) bool {
	_, ok := rolePermissions[normalise(role)]
	return ok
}

func Roles() []string { return []string{RoleViewer, RoleOperator, RoleAdmin} }

// ZoneAccess has one human level. Read/write constants remain accepted by
// protocol adapters and API-token code, but human ACLs resolve to manage.
const (
	AccessNone   = ""
	AccessRead   = "read"
	AccessWrite  = "write"
	AccessManage = "manage"
)

func HasZoneAccess(access string) bool {
	switch strings.ToLower(strings.TrimSpace(access)) {
	case AccessManage, AccessWrite, AccessRead:
		return true
	default:
		return false
	}
}

func normalise(role string) string {
	return strings.ToLower(strings.TrimSpace(role))
}

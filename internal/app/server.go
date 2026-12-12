// Package app wires configuration, storage and HTTP routing together. It is
// deliberately the only place that knows the full route table.
package app

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"zoneforge/internal/acme"
	"zoneforge/internal/auth"
	"zoneforge/internal/certtool"
	"zoneforge/internal/clusters"
	"zoneforge/internal/config"
	"zoneforge/internal/crypto"
	"zoneforge/internal/db"
	"zoneforge/internal/dns/dnssec"
	"zoneforge/internal/dns/powerdns"
	"zoneforge/internal/federation"
	"zoneforge/internal/health"
	"zoneforge/internal/i18n"
	"zoneforge/internal/integrations"
	"zoneforge/internal/logbuffer"
	"zoneforge/internal/mail"
	"zoneforge/internal/metrics"
	"zoneforge/internal/nodes"
	"zoneforge/internal/notify"
	"zoneforge/internal/operations"
	"zoneforge/internal/permissions"
	"zoneforge/internal/registration"
	"zoneforge/internal/setup"
	"zoneforge/internal/sso"
	"zoneforge/internal/templates"
	"zoneforge/internal/tsig"
	"zoneforge/internal/ui"
	"zoneforge/internal/users"
	"zoneforge/internal/zones"
)

// BuildInfo carries the values injected at link time from the VERSION file.
type BuildInfo struct {
	Version   string `json:"version"`
	BuildDate string `json:"build_date"`
}

// Deps are the collaborators built during startup. Passing them in rather
// than constructing them here keeps the server testable without a database.
type Deps struct {
	DB             *db.DB
	Setup          *setup.Service
	Keyring        *crypto.Keyring
	Auth           *auth.Service
	Nodes          *nodes.Store
	Certificates   *certtool.Store
	Clusters       *clusters.Store
	Zones          *zones.Store
	Users          *users.Store
	Operations     *operations.Store
	Orchestrator   *zones.Orchestrator
	DNSSEC         *dnssec.Service
	TSIG           *tsig.Store
	Templates      *templates.Store
	Rollover       *dnssec.RolloverStore
	Notify         *notify.Service
	Mail           *mail.Service
	Runner         *operations.Runner
	Logs           *logbuffer.Buffer
	Metrics        *metrics.Store
	Passkeys       *auth.Passkeys
	PasskeyProblem string
	Tokens         *integrations.Store
	APIKeys        *integrations.APIKeyStore
	ACME           *acme.Store
	Scheduler      *health.Scheduler
	Federation     *federation.Service
	Registration   *registration.Client
	SSO            *sso.Service
}

// pdnsClient pairs an adapter with the node name it belongs to, so error
// messages can name the machine that refused.
type pdnsClient struct {
	client   *powerdns.Client
	nodeName string
}

type Server struct {
	cfg   *config.Config
	build BuildInfo
	log   *slog.Logger
	deps  Deps
	http  *http.Server
}

func New(cfg *config.Config, build BuildInfo, log *slog.Logger, deps Deps) *Server {
	s := &Server{cfg: cfg, build: build, log: log, deps: deps}

	// Apply persisted runtime settings before any request is handled. The
	// scheduler is normally started immediately after this constructor returns,
	// so host overrides and custom intervals are already effective for its first
	// round.
	s.seedPrivateTargets(context.Background())
	s.applySettings(context.Background())

	mux := http.NewServeMux()

	// Health first: these must stay cheap and must not depend on any remote
	// PowerDNS node being reachable.
	mux.HandleFunc("GET /health/live", s.handleLive)
	mux.HandleFunc("GET /health/ready", s.handleReady)

	// Public: needed before anyone can be authenticated.
	mux.HandleFunc("GET /api/v1/version", s.handleVersion)
	mux.HandleFunc("GET /api/v1/status", s.handleStatus)
	mux.HandleFunc("POST /api/v1/setup", s.handleSetup)
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/password-reset/request", s.handleRequestPasswordReset)
	mux.HandleFunc("POST /api/v1/auth/password-reset/complete", s.handleCompletePasswordReset)

	// Federation protocol endpoints authenticate with a dedicated signed
	// instance credential, never with a browser session.
	// DNS-01 challenges in the httpreq format. Own credentials, checked in the
	// handlers; no session, no API key.
	mux.HandleFunc("POST "+ACMEEndpointPath+"/present", s.handleACMEPresent)
	mux.HandleFunc("POST "+ACMEEndpointPath+"/cleanup", s.handleACMECleanup)

	mux.HandleFunc("POST /api/federation/v1/handshake", s.handleFederationHandshake)
	mux.HandleFunc("PUT /api/federation/v1/identities", s.handleFederationIdentitySync)
	mux.HandleFunc("DELETE /api/federation/v1/link", s.handleFederationLinkDelete)
	mux.HandleFunc("POST /api/federation/v1/resources/snapshot", s.handleFederationResourceSnapshot)
	mux.HandleFunc("POST /api/federation/v1/zones/create", s.handleFederationZoneCreate)
	mux.HandleFunc("POST /api/federation/v1/zones/records", s.handleFederationZoneRecords)
	mux.HandleFunc("PUT /api/federation/v1/zones/rrset", s.handleFederationZoneRRset)
	mux.HandleFunc("PUT /api/federation/v1/zones/soa", s.handleFederationZoneSOA)
	mux.HandleFunc("POST /api/federation/v1/zones/push", s.handleFederationZonePush)
	mux.HandleFunc("POST /api/federation/v1/templates", s.handleFederationTemplates)

	// Single sign-on through an external identity provider. Start and callback
	// are reached by browser navigation; the back-channel endpoint is called
	// by the provider itself and authenticates through the signed token.
	// The sign-in through an identity provider. The addresses under /auth/oidc
	// are the ones to register there; those under /api/v1/auth/sso are what
	// earlier versions used and stay reachable for providers that still have
	// them registered.
	mux.HandleFunc("GET "+sso.LoginPath, s.handleSSOStart)
	mux.HandleFunc("GET "+sso.CallbackPath, s.handleSSOCallback)
	mux.HandleFunc("POST "+sso.BackchannelLogoutPath, s.handleSSOBackchannelLogout)
	mux.HandleFunc("GET "+sso.FrontchannelLogoutPath, s.handleSSOFrontchannelLogout)
	mux.HandleFunc("GET "+sso.LegacyLoginPath, s.handleSSOStart)
	mux.HandleFunc("GET "+sso.LegacyCallbackPath, s.handleSSOCallback)
	mux.HandleFunc("POST "+sso.LegacyBackchannelLogoutPath, s.handleSSOBackchannelLogout)

	// Passkeys: the preferred login. Both endpoints are public by necessity -
	// the authenticator proves who the caller is.
	mux.HandleFunc("POST /api/v1/auth/passkey/login/begin", s.handlePasskeyLoginBegin)
	mux.HandleFunc("POST /api/v1/auth/passkey/login/finish", s.handlePasskeyLoginFinish)

	// Authenticated.
	mux.HandleFunc("POST /api/v1/auth/step-up", s.requireInteractiveSession(s.handleStepUp))
	mux.HandleFunc("GET /api/v1/auth/step-up/status", s.requireInteractiveSession(s.handleStepUpStatus))
	mux.HandleFunc("POST /api/v1/auth/step-up/passkey/begin", s.requireInteractiveSession(s.handlePasskeyStepUpBegin))
	mux.HandleFunc("POST /api/v1/auth/step-up/passkey/finish", s.requireInteractiveSession(s.handlePasskeyStepUpFinish))
	mux.HandleFunc("POST /api/v1/auth/logout", s.requireInteractiveSession(s.handleLogout))
	mux.HandleFunc("GET /api/v1/auth/me", s.requireInteractiveSession(s.handleMe))

	mux.HandleFunc("GET /api/v1/nodes", s.requirePermission(permissions.NodeRead, s.handleListNodes))
	mux.HandleFunc("GET /api/v1/nodes/{id}", s.requirePermission(permissions.NodeRead, s.handleGetNode))
	mux.HandleFunc("GET /api/v1/nodes/{id}/downtimes", s.requirePermission(permissions.NodeRead, s.handleNodeDowntimes))
	mux.HandleFunc("GET /api/v1/nodes/{id}/zones", s.requirePermission(permissions.NodeRead, s.handleListZones))
	mux.HandleFunc("GET /api/v1/nodes/{id}/contents", s.requirePermission(permissions.NodeRead, s.handleNodeContents))
	mux.HandleFunc("GET /api/v1/nodes/{id}/zones/{zone}", s.requirePermission(permissions.NodeRead, s.handleGetZone))

	// Administrative: everything that changes a name server.
	mux.HandleFunc("POST /api/v1/nodes", s.requirePermission(permissions.NodeManage, s.handleCreateNode))
	mux.HandleFunc("GET /api/v1/certificates", s.requirePermission(permissions.NodeRead, s.handleListCertificates))
	mux.HandleFunc("POST /api/v1/certificates", s.requirePermission(permissions.NodeManage, s.handleCreateCertificate))
	mux.HandleFunc("GET /api/v1/certificates/{id}/download", s.requirePermission(permissions.NodeManage, s.requireStepUp(s.handleDownloadCertificate)))
	mux.HandleFunc("DELETE /api/v1/certificates/{id}", s.requirePermission(permissions.NodeManage, s.handleDeleteCertificate))
	mux.HandleFunc("PATCH /api/v1/nodes/{id}", s.requirePermission(permissions.NodeManage, s.handleUpdateNode))
	mux.HandleFunc("DELETE /api/v1/nodes/{id}", s.requirePermission(permissions.NodeManage, s.requireStepUp(s.handleDeleteNode)))
	mux.HandleFunc("POST /api/v1/nodes/{id}/selftest", s.requirePermission(permissions.NodeRead, s.handleSelftestNode))
	mux.HandleFunc("POST /api/v1/nodes/{id}/active", s.requirePermission(permissions.NodeManage, s.handleSetNodeActive))
	mux.HandleFunc("PUT /api/v1/nodes/{id}/zones/{zone}/rrset", s.requirePermission(permissions.NodeManage, s.handleReplaceRRset))
	mux.HandleFunc("POST /api/v1/nodes/{id}/zones/{zone}/notify", s.requirePermission(permissions.NodeManage, s.handleNotifyZone))

	// Clusters.
	mux.HandleFunc("GET /api/v1/clusters", s.requirePermission(permissions.ClusterRead, s.handleListClusters))
	mux.HandleFunc("GET /api/v1/clusters/{id}", s.requirePermission(permissions.ClusterRead, s.handleGetCluster))
	mux.HandleFunc("POST /api/v1/clusters", s.requirePermission(permissions.ClusterManage, s.handleCreateCluster))
	mux.HandleFunc("PATCH /api/v1/clusters/{id}", s.requirePermission(permissions.ClusterManage, s.handleUpdateCluster))
	mux.HandleFunc("DELETE /api/v1/clusters/{id}", s.requirePermission(permissions.ClusterManage, s.handleDeleteCluster))
	mux.HandleFunc("POST /api/v1/nodes/{id}/leave-cluster/preview", s.requirePermission(permissions.ClusterManage, s.handlePreviewLeave))
	mux.HandleFunc("POST /api/v1/nodes/{id}/leave-cluster", s.requirePermission(permissions.ClusterManage, s.requireStepUp(s.handleLeaveCluster)))
	mux.HandleFunc("POST /api/v1/nodes/{id}/promote-to-cluster", s.requirePermission(permissions.ClusterManage, s.handlePromoteToCluster))
	mux.HandleFunc("POST /api/v1/clusters/{id}/tsig", s.requirePermission(permissions.ClusterManage, s.handleClusterTSIG))
	mux.HandleFunc("POST /api/v1/clusters/{id}/join/preview", s.requirePermission(permissions.ClusterManage, s.handlePreviewJoin))
	mux.HandleFunc("POST /api/v1/clusters/{id}/join", s.requirePermission(permissions.ClusterManage, s.requireStepUp(s.handleJoinCluster)))
	mux.HandleFunc("POST /api/v1/clusters/{id}/synchronise", s.requirePermission(permissions.ClusterManage, s.handleSynchroniseCluster))
	// Old path, so a running interface does not break.
	mux.HandleFunc("POST /api/v1/clusters/{id}/check", s.requirePermission(permissions.ClusterRead, s.handleCheckCluster))
	mux.HandleFunc("POST /api/v1/clusters/{id}/nodes", s.requirePermission(permissions.ClusterManage, s.handleAddClusterNode))
	mux.HandleFunc("DELETE /api/v1/clusters/{id}/nodes/{nodeId}", s.requirePermission(permissions.ClusterManage, s.handleRemoveClusterNode))

	// Managed zones and their placements.
	mux.HandleFunc("GET /api/v1/zones", s.requireSessionOrAPIKeyPermission(permissions.ZoneRead, s.handleListAllZones))
	mux.HandleFunc("GET /api/v1/zones/placement-targets", s.requirePermission(permissions.ClusterRead, s.handleZonePlacementTargets))
	mux.HandleFunc("GET /api/v1/zones/{id}", s.requireZoneAccess(permissions.AccessRead, s.handleGetAnyZone))
	mux.HandleFunc("POST /api/v1/zones", s.requireAdminOrAPIKeyPermission(permissions.ZoneCreate, s.withIdempotency(s.handleCreateManagedZone)))
	mux.HandleFunc("POST /api/v1/zones/{id}/refresh", s.requireZoneAccess(permissions.AccessRead, s.handleRefreshAnyZone))
	mux.HandleFunc("GET /api/v1/zones/{id}/records", s.requireZoneAccess(permissions.AccessRead, s.handleManagedZoneRecords))
	mux.HandleFunc("GET /api/v1/zones/{id}/registration", s.requireZoneAccess(permissions.AccessRead, s.handleZoneRegistration))
	mux.HandleFunc("PUT /api/v1/zones/{id}/rrset", s.requireZoneCapability(permissions.AccessWrite, permissions.RecordWrite, s.handleManagedZoneRRset))
	mux.HandleFunc("PUT /api/v1/zones/{id}/soa", s.requireZoneAccess(permissions.AccessWrite, s.handleManagedZoneSOA))
	mux.HandleFunc("POST /api/v1/zones/{id}/push", s.requireZoneAccess(permissions.AccessWrite, s.handleManagedZonePush))
	mux.HandleFunc("POST /api/v1/zones/{id}/secondaries", s.requireZoneTopology(s.withIdempotency(s.handleAddSecondary)))
	mux.HandleFunc("DELETE /api/v1/zones/{id}/secondaries/{nodeId}", s.requireZoneTopology(s.handleRemoveSecondary))
	mux.HandleFunc("DELETE /api/v1/zones/{id}", s.requireZoneCapability(permissions.AccessWrite, permissions.ZoneDelete, s.requireStepUp(s.handleDeleteManagedZone)))
	mux.HandleFunc("GET /api/v1/zones/{id}/analyse", s.requireZoneAccess(permissions.AccessRead, s.handleAnalyseZone))
	mux.HandleFunc("POST /api/v1/zones/{id}/repair", s.requireZoneAccess(permissions.AccessWrite, s.handleRepairZone))
	mux.HandleFunc("POST /api/v1/zones/{id}/promote", s.requireZoneTopology(s.withIdempotency(s.requireStepUp(s.handlePromotePrimary))))
	mux.HandleFunc("POST /api/v1/zones/{id}/cluster", s.requireAdmin(s.handleMoveZoneToCluster))
	mux.HandleFunc("POST /api/v1/zones/{id}/mode", s.requireZoneTopology(s.handleSetManagementMode))
	mux.HandleFunc("GET /api/v1/record-types", s.requireSessionOrAPIKeyPermission(permissions.ZoneRead, s.handleRecordTypes))
	mux.HandleFunc("GET /api/v1/zones/{id}/templates", s.requireZoneAccess(permissions.AccessWrite, s.handleZoneTemplates))

	// Comparison with the nodes: PowerDNS stays the truth, this shows when
	// someone worked around Zoneforge.
	mux.HandleFunc("POST /api/v1/zones/sync", s.requireAdmin(s.handleSyncZones))
	mux.HandleFunc("GET /api/v1/search", s.requireSessionOrAPIKeyPermission(permissions.ZoneRead, s.handleSearch))
	mux.HandleFunc("GET /api/v1/records", s.requireSessionOrAPIKeyPermission(permissions.ZoneRead, s.handleGlobalRecords))
	mux.HandleFunc("POST /api/v1/zones/bulk", s.requirePermission(permissions.ZoneWrite, s.handleBulkZones))
	mux.HandleFunc("POST /api/v1/zones/restore-all", s.requirePermission(permissions.ZoneWrite, s.handleRestoreAll))
	mux.HandleFunc("POST /api/v1/zones/{id}/confirm-deletion", s.requireZoneAccess(permissions.AccessWrite, s.handleConfirmDeletion))
	mux.HandleFunc("POST /api/v1/zones/{id}/restore", s.requireZoneAccess(permissions.AccessWrite, s.handleRestoreZone))
	mux.HandleFunc("POST /api/v1/zones/{id}/repair-masters", s.requireZoneAccess(permissions.AccessWrite, s.handleRepairMasters))
	mux.HandleFunc("GET /api/v1/zones/{id}/snapshots", s.requireZoneAccess(permissions.AccessRead, s.handleListSnapshots))
	mux.HandleFunc("POST /api/v1/zones/{id}/snapshots", s.requireZoneAccess(permissions.AccessWrite, s.handleTakeSnapshot))
	mux.HandleFunc("GET /api/v1/zones/{id}/snapshots/{snapshotId}", s.requireZoneAccess(permissions.AccessRead, s.handleDownloadSnapshot))

	// Zone file import and export.
	mux.HandleFunc("GET /api/v1/zones/{id}/export", s.requireZoneAccess(permissions.AccessRead, s.handleExportZone))
	mux.HandleFunc("POST /api/v1/zones/{id}/import", s.requireZoneAccess(permissions.AccessWrite, s.handleImportZone))

	// TSIG.
	mux.HandleFunc("GET /api/v1/tsig-keys", s.requireAdmin(s.handleListTSIGKeys))
	mux.HandleFunc("POST /api/v1/tsig-keys", s.requireAdmin(s.handleCreateTSIGKey))
	mux.HandleFunc("POST /api/v1/tsig-keys/{id}/install", s.requireAdmin(s.handleInstallTSIGKey))
	mux.HandleFunc("DELETE /api/v1/tsig-keys/{id}", s.requireAdmin(s.requireStepUp(s.handleDeleteTSIGKey)))
	mux.HandleFunc("POST /api/v1/zones/{id}/tsig", s.requireZoneTopology(s.handleAssignTSIG))

	// DNSSEC key rollover, staged so validation never breaks in between.
	mux.HandleFunc("GET /api/v1/zones/{id}/rollover", s.requireZoneAccess(permissions.AccessRead, s.handleRolloverStatus))
	mux.HandleFunc("POST /api/v1/zones/{id}/rollover", s.requireZoneCapability(permissions.AccessWrite, permissions.DNSSECManage, s.handleBeginRollover))
	mux.HandleFunc("POST /api/v1/zones/{id}/rollover/ds-submitted", s.requireZoneCapability(permissions.AccessWrite, permissions.DNSSECManage, s.handleRolloverDSSubmitted))
	mux.HandleFunc("POST /api/v1/zones/{id}/rollover/complete", s.requireZoneCapability(permissions.AccessWrite, permissions.DNSSECManage, s.handleCompleteRollover))
	mux.HandleFunc("DELETE /api/v1/zones/{id}/rollover", s.requireZoneCapability(permissions.AccessWrite, permissions.DNSSECManage, s.handleCancelRollover))

	// Reusable DNS templates. Reading is available to signed-in users because
	// zone-scoped editors consume them; editing is instance administration.
	mux.HandleFunc("GET /api/v1/templates", s.requireAdmin(s.handleListTemplates))
	mux.HandleFunc("POST /api/v1/templates/values", s.requireAdmin(s.handleCreateRecordValueTemplate))
	mux.HandleFunc("PUT /api/v1/templates/values/{id}", s.requireAdmin(s.handleUpdateRecordValueTemplate))
	mux.HandleFunc("DELETE /api/v1/templates/values/{id}", s.requireAdmin(s.handleDeleteRecordValueTemplate))
	mux.HandleFunc("POST /api/v1/templates/sets", s.requireAdmin(s.handleCreateRecordSetTemplate))
	mux.HandleFunc("PUT /api/v1/templates/sets/{id}", s.requireAdmin(s.handleUpdateRecordSetTemplate))
	mux.HandleFunc("DELETE /api/v1/templates/sets/{id}", s.requireAdmin(s.handleDeleteRecordSetTemplate))

	// Notifications.
	mux.HandleFunc("GET /api/v1/notifications", s.requireAdmin(s.handleListNotifications))
	mux.HandleFunc("POST /api/v1/notifications", s.requireAdmin(s.handleCreateNotification))
	mux.HandleFunc("PUT /api/v1/notifications/{id}", s.requireAdmin(s.handleUpdateNotification))
	mux.HandleFunc("POST /api/v1/notifications/{id}/test", s.requireAdmin(s.handleTestNotification))
	mux.HandleFunc("DELETE /api/v1/notifications/{id}", s.requireAdmin(s.handleDeleteNotification))
	mux.HandleFunc("GET /api/v1/notifications/email", s.requireAdmin(s.handleListEmailNotifications))
	mux.HandleFunc("POST /api/v1/notifications/email", s.requireAdmin(s.handleCreateEmailNotification))
	mux.HandleFunc("PUT /api/v1/notifications/email/{id}", s.requireAdmin(s.handleUpdateEmailNotification))
	mux.HandleFunc("POST /api/v1/notifications/email/{id}/test", s.requireAdmin(s.handleTestEmailNotification))
	mux.HandleFunc("DELETE /api/v1/notifications/email/{id}", s.requireAdmin(s.handleDeleteEmailNotification))
	mux.HandleFunc("GET /api/v1/privacy/report", s.requireAdmin(s.handlePrivacyReport))
	mux.HandleFunc("GET /api/v1/privacy/report.md", s.requireAdmin(s.handlePrivacyReportMarkdown))
	mux.HandleFunc("GET /api/v1/mail/settings", s.requireAdmin(s.handleGetMailSettings))
	mux.HandleFunc("PUT /api/v1/mail/settings", s.requireAdmin(s.requireStepUp(s.handleUpdateMailSettings)))
	mux.HandleFunc("GET /api/v1/mail/mode", s.requireAdmin(s.handleGetMailMode))
	mux.HandleFunc("POST /api/v1/mail/mode", s.requireAdmin(s.requireStepUp(s.handleSetMailMode)))
	mux.HandleFunc("POST /api/v1/mail/check", s.requireAdmin(s.handleCheckMail))
	mux.HandleFunc("POST /api/v1/mail/test", s.requireAdmin(s.handleSendTestMail))
	mux.HandleFunc("GET /api/v1/mail/log", s.requireAdmin(s.handleListMailLog))
	mux.HandleFunc("GET /api/v1/mail/log/{id}", s.requireAdmin(s.handleGetMailLogEntry))
	mux.HandleFunc("POST /api/v1/mail/account/connect", s.requireAdmin(s.requireStepUp(s.handleConnectMailAccount)))
	mux.HandleFunc("POST /api/v1/mail/account/disconnect", s.requireAdmin(s.requireStepUp(s.handleDisconnectMailAccount)))
	mux.HandleFunc("GET /mail/oauth/callback", s.handleMailOAuthCallback)

	// Single sign-on configuration. Changing who may vouch for an identity is
	// the most far-reaching setting there is, hence the fresh confirmation.
	mux.HandleFunc("GET /api/v1/sso/config", s.requireAdmin(s.handleGetSSOConfig))
	mux.HandleFunc("PUT /api/v1/sso/config", s.requireAdmin(s.requireStepUp(s.handleUpdateSSOConfig)))
	mux.HandleFunc("POST /api/v1/sso/test", s.requireAdmin(s.handleTestSSO))
	mux.HandleFunc("GET /api/v1/sso/directory", s.requireAdmin(s.handleSSODirectory))
	mux.HandleFunc("POST /api/v1/sso/check", s.requireAdmin(s.handleCheckSSO))
	mux.HandleFunc("POST /api/v1/sso/active", s.requireAdmin(s.requireStepUp(s.handleSetSSOActive)))
	mux.HandleFunc("GET /api/v1/sso/login-test", s.requireAdmin(s.handleSSOLoginTest))
	mux.HandleFunc("POST /api/v1/sso/sync", s.requireAdmin(s.handleSSOSync))
	mux.HandleFunc("GET /api/v1/sso/assignments", s.requirePermission(permissions.UserManage, s.handleSSOAssignments))
	mux.HandleFunc("PUT /api/v1/sso/assignments", s.requirePermission(permissions.UserManage, s.handleSetSSOAssignment))
	mux.HandleFunc("GET /api/v1/sso/orphans", s.requireAdmin(s.handleSSOOrphans))
	mux.HandleFunc("POST /api/v1/sso/orphans/delete", s.requireAdmin(s.requireStepUp(s.handleDeleteSSOOrphans)))
	mux.HandleFunc("POST /api/v1/sso/provision/preview", s.requireAdmin(s.handleSSOProvisionPreview))
	mux.HandleFunc("POST /api/v1/sso/provision", s.requireAdmin(s.requireStepUp(s.handleSSOProvision)))

	// Settings, logs and diagnostics.
	mux.HandleFunc("GET /api/v1/settings", s.requireAdmin(s.handleGetSettings))
	mux.HandleFunc("PUT /api/v1/settings", s.requireAdmin(s.handleUpdateSettings))
	mux.HandleFunc("GET /api/v1/maintenance/status", s.requireAdmin(s.handleMaintenanceStatus))
	mux.HandleFunc("GET /api/v1/logs", s.requireAdmin(s.handleLogs))
	mux.HandleFunc("GET /api/v1/diagnostics", s.requireAdmin(s.handleDiagnostics))
	mux.HandleFunc("GET /api/v1/metrics", s.requireInteractiveSession(s.handleMetrics))

	// Exit strategy: everything Zoneforge knows, without secrets.
	mux.HandleFunc("GET /api/v1/export", s.requireAdmin(s.handleInstanceExport))

	// Discovery: zones that exist on nodes but are unknown here.
	mux.HandleFunc("GET /api/v1/discovery/zones", s.requireAdmin(s.handleDiscoverZones))
	mux.HandleFunc("POST /api/v1/discovery/adopt", s.requireAdminOrAPIKeyPermission(permissions.ZoneCreate, s.handleAdoptZone))

	// Operation log and audit trail.
	mux.HandleFunc("GET /api/v1/operations", s.requireAdminOrAPIKeyPermission(permissions.OperationRead, s.handleListOperations))
	mux.HandleFunc("GET /api/v1/operations/{id}", s.requireSessionOrAPIKeyPermission(permissions.OperationRead, s.handleGetOperation))
	mux.HandleFunc("POST /api/v1/operations/{id}/cancel", s.requireAdmin(s.handleCancelOperation))
	mux.HandleFunc("GET /api/v1/audit", s.requirePermission(permissions.AuditRead, s.handleListAudit))

	// Dashboard.
	mux.HandleFunc("GET /api/v1/dashboard", s.requireInteractiveSession(s.handleDashboard))

	// User administration.
	mux.HandleFunc("GET /api/v1/users", s.requirePermission(permissions.UserManage, s.handleListUsers))
	mux.HandleFunc("POST /api/v1/users", s.requirePermission(permissions.UserManage, s.handleCreateUser))
	mux.HandleFunc("PATCH /api/v1/users/{id}", s.requirePermission(permissions.UserManage, s.handleUpdateUser))
	mux.HandleFunc("POST /api/v1/users/{id}/password", s.requirePermission(permissions.UserManage, s.requireStepUp(s.handleAdminSetUserPassword)))
	mux.HandleFunc("DELETE /api/v1/users/{id}/mfa", s.requirePermission(permissions.UserManage, s.requireStepUp(s.handleAdminResetUserMFA)))
	mux.HandleFunc("DELETE /api/v1/users/{id}", s.requirePermission(permissions.UserManage, s.requireStepUp(s.handleDeleteUser)))
	mux.HandleFunc("DELETE /api/v1/users/{id}/external", s.requirePermission(permissions.UserManage, s.requireStepUp(s.handleUnlinkUser)))
	mux.HandleFunc("GET /api/v1/users/{id}/access", s.requirePermission(permissions.UserManage, s.handleGetUserAccess))
	mux.HandleFunc("PUT /api/v1/users/{id}/access", s.requirePermission(permissions.UserManage, s.handleUpdateUserAccess))
	mux.HandleFunc("GET /api/v1/access/zones", s.requirePermission(permissions.UserManage, s.handleAccessZones))

	// Groups and per-zone grants. Both can only widen access.
	mux.HandleFunc("GET /api/v1/groups", s.requirePermission(permissions.UserManage, s.handleListGroups))
	mux.HandleFunc("POST /api/v1/groups", s.requirePermission(permissions.UserManage, s.handleCreateGroup))
	mux.HandleFunc("DELETE /api/v1/groups/{id}", s.requirePermission(permissions.UserManage, s.handleDeleteGroup))
	mux.HandleFunc("PUT /api/v1/groups/{id}/external", s.requirePermission(permissions.UserManage, s.handleSetGroupExternal))
	mux.HandleFunc("GET /api/v1/groups/{id}/access", s.requirePermission(permissions.UserManage, s.handleGetGroupAccess))
	mux.HandleFunc("PUT /api/v1/groups/{id}/access", s.requirePermission(permissions.UserManage, s.handleUpdateGroupAccess))
	mux.HandleFunc("POST /api/v1/groups/{id}/members", s.requirePermission(permissions.UserManage, s.handleAddGroupMember))
	mux.HandleFunc("DELETE /api/v1/groups/{id}/members/{userId}", s.requirePermission(permissions.UserManage, s.handleRemoveGroupMember))

	mux.HandleFunc("GET /api/v1/zones/{id}/acl", s.requirePermission(permissions.UserManage, s.handleListZoneACL))
	mux.HandleFunc("POST /api/v1/zones/{id}/acl", s.requirePermission(permissions.UserManage, s.handleGrantZoneAccess))
	mux.HandleFunc("DELETE /api/v1/zones/{id}/acl/{aclId}", s.requirePermission(permissions.UserManage, s.handleRevokeZoneAccess))

	mux.HandleFunc("GET /api/v1/login-events", s.requirePermission(permissions.AuditRead, s.handleLoginEvents))

	// Federation administration is deliberately separate from general API
	// tokens. Incoming credentials and outgoing connections are different
	// trust objects and have their own lifecycle.
	mux.HandleFunc("GET /api/v1/federation/meta", s.federationAdmin(s.handleFederationMeta))
	mux.HandleFunc("GET /api/v1/federation/credentials", s.federationAdmin(s.handleListFederationCredentials))
	mux.HandleFunc("POST /api/v1/federation/credentials", s.federationAdmin(s.handleCreateFederationCredential))
	mux.HandleFunc("DELETE /api/v1/federation/credentials/{id}", s.federationAdmin(s.requireStepUp(s.handleRevokeFederationCredential)))
	mux.HandleFunc("GET /api/v1/federation/connections", s.federationAdmin(s.handleListFederationConnections))
	mux.HandleFunc("POST /api/v1/federation/connections/probe", s.federationAdmin(s.handleProbeFederationConnections))
	mux.HandleFunc("POST /api/v1/federation/connections", s.federationAdmin(s.handleCreateFederationConnection))
	mux.HandleFunc("POST /api/v1/federation/connections/{id}/refresh", s.federationAdmin(s.handleRefreshFederationConnection))
	mux.HandleFunc("PATCH /api/v1/federation/connections/{id}/cascade", s.federationAdmin(s.handleSetFederationCascade))
	mux.HandleFunc("DELETE /api/v1/federation/connections/{id}", s.federationAdmin(s.requireStepUp(s.handleDeleteFederationConnection)))
	mux.HandleFunc("GET /api/v1/federation/external-identities", s.federationAdmin(s.handleListExternalIdentities))
	mux.HandleFunc("GET /api/v1/federation/external-groups", s.federationAdmin(s.handleListExternalGroups))
	mux.HandleFunc("GET /api/v1/federation/queue", s.federationAdmin(s.handleFederationQueue))
	mux.HandleFunc("GET /api/v1/api-keys", s.federationAdmin(s.handleListAPIKeys))
	mux.HandleFunc("POST /api/v1/api-keys", s.federationAdmin(s.handleCreateAPIKey))
	mux.HandleFunc("DELETE /api/v1/api-keys/{id}", s.federationAdmin(s.requireStepUp(s.handleRevokeAPIKey)))
	mux.HandleFunc("GET /api/v1/acme-access", s.federationAdmin(s.handleListACMEAccess))
	mux.HandleFunc("POST /api/v1/acme-access", s.federationAdmin(s.handleCreateACMEAccess))
	mux.HandleFunc("PUT /api/v1/acme-access/{id}", s.federationAdmin(s.handleUpdateACMEAccess))
	mux.HandleFunc("DELETE /api/v1/acme-access/{id}", s.federationAdmin(s.requireStepUp(s.handleRevokeACMEAccess)))
	mux.HandleFunc("POST /api/v1/acme-access/{id}/password/show", s.federationAdmin(s.requireStepUp(s.handleShowACMEPassword)))
	mux.HandleFunc("POST /api/v1/acme-access/{id}/password/renew", s.federationAdmin(s.requireStepUp(s.handleRenewACMEPassword)))
	mux.HandleFunc("PATCH /api/v1/federation/external-identities/{id}/access", s.federationAdmin(s.handleSetExternalGlobalAccess))
	mux.HandleFunc("PUT /api/v1/federation/external-identities/{id}/zones/{zone}", s.federationAdmin(s.handleSetExternalZoneAccess))
	mux.HandleFunc("PATCH /api/v1/federation/external-groups/{id}/access", s.federationAdmin(s.handleSetExternalGroupGlobalAccess))
	mux.HandleFunc("PUT /api/v1/federation/external-groups/{id}/zones/{zone}", s.federationAdmin(s.handleSetExternalGroupZoneAccess))

	// Own account: never permission gated, everyone manages their own login.
	mux.HandleFunc("GET /api/v1/account", s.requireInteractiveSession(s.handleAccount))
	mux.HandleFunc("PUT /api/v1/account/language", s.requireInteractiveSession(s.handleAccountLanguage))
	mux.HandleFunc("POST /api/v1/account/password", s.requireInteractiveSession(s.handleChangePassword))
	mux.HandleFunc("POST /api/v1/account/totp", s.requireInteractiveSession(s.handleBeginTOTP))
	mux.HandleFunc("POST /api/v1/account/totp/confirm", s.requireInteractiveSession(s.handleConfirmTOTP))
	mux.HandleFunc("DELETE /api/v1/account/totp", s.requireInteractiveSession(s.handleDisableTOTP))
	mux.HandleFunc("POST /api/v1/account/recovery-codes", s.requireInteractiveSession(s.handleRegenerateRecoveryCodes))
	mux.HandleFunc("GET /api/v1/account/passkeys/status", s.requireInteractiveSession(s.handlePasskeyStatus))
	mux.HandleFunc("GET /api/v1/account/passkeys", s.requireInteractiveSession(s.handleListPasskeys))
	mux.HandleFunc("POST /api/v1/account/passkeys/begin", s.requireInteractiveSession(s.handlePasskeyRegisterBegin))
	mux.HandleFunc("POST /api/v1/account/passkeys/finish", s.requireInteractiveSession(s.handlePasskeyRegisterFinish))
	mux.HandleFunc("DELETE /api/v1/account/passkeys/{id}", s.requireInteractiveSession(s.handleDeletePasskey))

	// DNSSEC and live DNS checks.
	mux.HandleFunc("GET /api/v1/zones/{id}/dnssec", s.requireZoneAccess(permissions.AccessRead, s.handleZoneDNSSEC))
	mux.HandleFunc("POST /api/v1/zones/{id}/dnssec", s.requireZoneCapability(permissions.AccessWrite, permissions.DNSSECManage, s.handleEnableDNSSEC))
	mux.HandleFunc("DELETE /api/v1/zones/{id}/dnssec", s.requireZoneCapability(permissions.AccessWrite, permissions.DNSSECManage, s.requireStepUp(s.handleDisableDNSSEC)))
	mux.HandleFunc("GET /api/v1/zones/{id}/livecheck", s.requireZoneAccess(permissions.AccessRead, s.handleZoneLiveCheck))
	mux.HandleFunc("GET /api/v1/zones/{id}/delegation", s.requireZoneAccess(permissions.AccessRead, s.handleZoneDelegation))

	// An unknown API address is an error, not the start page.
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, http.StatusNotFound, "not_found", i18n.TC(r.Context(), "api.error.unknown_endpoint"))
	})

	// Everything else is the embedded single page application.
	mux.Handle("/", ui.Handler())

	s.http = &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           chain(mux, requestID, securityHeaders, accessLog(log), s.recoverPanics, requestLanguage),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	return s
}

// Run blocks until the process is asked to stop and then drains in-flight
// requests. A hard kill would show up as half-finished operations, so the
// graceful path exists from the first version.
func (s *Server) Run() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		s.log.Info("http server listening",
			slog.String("addr", s.cfg.ListenAddr),
			slog.String("public_url", s.cfg.PublicURL))
		if err := s.http.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		s.log.Info("shutdown signal received")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return s.http.Shutdown(shutdownCtx)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// writeError follows the shape the API contract fixes for every endpoint, so
// clients never have to special-case a handler.
func writeError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{
			"code":       code,
			"message":    message,
			"request_id": RequestIDFrom(r.Context()),
		},
	})
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.build)
}

// handleStatus tells the interface whether to show the setup wizard or the
// login screen. It is the only unauthenticated endpoint that reads state.
func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	body := map[string]any{
		"version":                  s.build.Version,
		"public_url":               s.cfg.PublicURL,
		"setup_required":           false,
		"instance_name":            "Zoneforge",
		"password_reset_available": false,
		"language":                 string(i18n.Default()),
		"languages":                languageCodes(),
	}
	if s.deps.Notify != nil {
		if s.deps.Mail != nil {
			body["password_reset_available"] = s.passwordResetAvailable(r)
		}
	}
	// What the login page needs to decide between the local form, a button
	// for the identity provider, or forwarding straight to it.
	body["sso"] = s.ssoInfo(r)
	// Without passkey support the page offers neither the button nor the
	// suggestions, instead of asking for a challenge that cannot be had.
	body["passkeys_available"] = s.deps.Passkeys != nil
	body["passkey_prompt"] = s.passkeyPrompt(r.Context())

	if s.deps.Setup != nil {
		state, err := s.deps.Setup.State(r.Context())
		if err != nil {
			s.serverError(w, r, "reading instance state", err, i18n.TC(r.Context(), "api.error.instance_status"))
			return
		}
		body["setup_required"] = state.SetupRequired
		body["instance_name"] = state.InstanceName
	}

	writeJSON(w, http.StatusOK, body)
}

// languageCodes lists the language packs for the interface.
func languageCodes() []string {
	codes := make([]string, 0, len(i18n.Languages()))
	for _, lang := range i18n.Languages() {
		codes = append(codes, string(lang))
	}
	return codes
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	switch level {
	case "debug":
		l = slog.LevelDebug
	case "warn":
		l = slog.LevelWarn
	case "error":
		l = slog.LevelError
	default:
		l = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: l}))
}

// NewLogger builds the structured logger used across the process. Logs go to
// stdout, so the container needs no host-side log directory.
func NewLogger(cfg *config.Config) *slog.Logger { return newLogger(cfg.LogLevel) }

// NewLoggerWithBuffer additionally keeps the recent tail in memory for the log
// view. Output to stdout is unaffected - the buffer only observes.
func NewLoggerWithBuffer(cfg *config.Config, buffer *logbuffer.Buffer) *slog.Logger {
	var level slog.Level
	switch cfg.LogLevel {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}

	base := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level})
	return slog.New(logbuffer.NewHandler(base, buffer))
}

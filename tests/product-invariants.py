#!/usr/bin/env python3
"""Guard product decisions that are easy to lose during large refactors.

These checks are intentionally narrow. They do not prove functionality; they
make explicit decisions fail loudly if a later sprint accidentally removes or
relocates them.
"""

from pathlib import Path
import json
import sys

root = Path(__file__).resolve().parent.parent
problems: list[str] = []

# Visible texts live in the language pack. A required text is also found when
# the file uses a key whose text contains it.
catalog: dict[str, str] = {}


def _flatten(prefix: str, node: dict) -> None:
    for name, value in node.items():
        key = f"{prefix}.{name}" if prefix else name
        if isinstance(value, str):
            catalog[key] = value
        elif set(value) <= {"one", "other"}:
            catalog[key] = " ".join(value.values())
        else:
            _flatten(key, value)


_flatten("", json.loads((root / "locales/en.json").read_text()))


def _uses_text(text: str, needle: str) -> bool:
    return any(needle in value and f'"{key}"' in text for key, value in catalog.items())


def require(path: str, needle: str, message: str) -> None:
    text = (root / path).read_text()
    if needle not in text and not _uses_text(text, needle):
        problems.append(message)


def forbid(path: str, needle: str, message: str) -> None:
    text = (root / path).read_text()
    if needle in text:
        problems.append(message)



# Administrative pages are both hidden and route-guarded. The API remains the
# authoritative boundary, but a manually entered SPA URL must never mount an
# administrator component for a non-administrator.
require("web/src/App.svelte", "blockedAdminRoute", "Central SPA administrator route guard disappeared")
require("web/src/App.svelte", "{#if blockedAdminRoute}", "Restricted administrator pages can render before redirect")
for route_fragment in (
    r'{ name: "users", pattern: /^\/users$/, keys: [], adminOnly: true }',
    r'{ name: "logs", pattern: /^\/logs$/, keys: [], adminOnly: true }',
    r'{ name: "connections", pattern: /^\/connections$/, keys: [], adminOnly: true }',
    r'{ name: "settings", pattern: /^\/settings$/, keys: [], adminOnly: true }',
):
    require("web/src/lib/navigation/routes.ts", route_fragment, f"Administrator route lost its guard: {route_fragment}")
require("internal/app/server.go", 'GET /api/v1/users", s.requirePermission(permissions.UserManage', "User API lost server-side permission enforcement")

# The dashboard intentionally exposes only neutral node operating information
# to zone-scoped users, never the full node/cluster administration APIs.
require("internal/app/operations_handlers.go", '"nodes":             nodeOverview', "Sanitized node overview disappeared from dashboard")
require("internal/app/server.go", 'GET /api/v1/nodes", s.requirePermission(permissions.NodeRead', "Node administration API lost permission enforcement")
require("web/src/features/dashboard/DashboardPage.svelte", "DNS queries over UDP and TCP", "PowerDNS traffic chart disappeared from dashboard")
require("web/src/features/infrastructure/InfrastructurePage.svelte", "onMount(() =>", "InfrastructurePage initial load no longer uses onMount")
forbid("web/src/features/infrastructure/InfrastructurePage.svelte", "$effect(() => {\n    void load(true);", "InfrastructurePage request-loop effect returned")
require("web/src/features/dashboard/DashboardPage.svelte", "onMount(() =>", "Dashboard initial load no longer uses onMount")
forbid("web/src/features/dashboard/DashboardPage.svelte", "$effect(() => {\n    restartLoad(true);", "Dashboard request-loop effect returned")
forbid("web/src/features/dashboard/DashboardPage.svelte", "PowerDNS API response time per node", "Removed API latency chart returned")

# Single sign-on. The provider says who somebody is; nothing here may turn
# that into a way around the local rules.
require("internal/app/server.go", 'PUT /api/v1/sso/config", s.requireAdmin(s.requireStepUp(', "Changing the identity provider no longer needs a fresh confirmation")
require("internal/sso/provider.go", 'LegacyCallbackPath          = "/api/v1/auth/sso/callback"', "The callback address of earlier versions changed (it is registered at providers)")
require("internal/app/server.go", 'mux.HandleFunc("GET "+sso.LegacyCallbackPath, s.handleSSOCallback)', "The callback address of earlier versions is no longer served (it is registered at providers)")
require("internal/app/server.go", 'mux.HandleFunc("GET "+sso.CallbackPath, s.handleSSOCallback)', "Single sign-on callback route disappeared (it is registered at the provider)")
require("internal/sso/provider.go", 'CallbackPath           = "/auth/oidc/callback"', "The callback address changed (it is registered at the provider)")
require("cmd/zoneforge/main.go", "authService.SetLocalLoginPolicy(ssoService.LocalLoginAllowed)", "Local sign-in of provider accounts is no longer restricted")
require("internal/sso/flow.go", "oauth2.S256ChallengeOption(verifier)", "Single sign-on lost PKCE")
require("internal/sso/flow.go", "hashValue(binding)", "Single sign-on state is no longer bound to the browser")
require("internal/app/server.go", 'GET /api/v1/sso/directory", s.requireAdmin(', "The identity provider's groups and roles are listed for non-administrators")
require("internal/app/server.go", 'PUT /api/v1/groups/{id}/external", s.requirePermission(permissions.UserManage,', "Group assignments can be changed without the right to manage users")
require("internal/sso/flow.go", "token.Subject != subject", "Roles are read from an access token that names another person")
require("internal/sso/directory.go", "if !read[link.Kind]", "Assignments are judged by a directory reading that failed")
require("web/src/features/auth/LoginPage.svelte", 'query.get("local") === "1"', "The local login link stopped working")
require("web/src/features/auth/LoginPage.svelte", "!ssoErrorCode && !signedOut", "Enforced single sign-on can loop after an error or a sign-out")
forbid("internal/app/server.go", '"client_secret"', "Server may be exposing the single sign-on client secret")
# The directory of the identity provider is only ever read.
for method in ("http.MethodPost", "http.MethodPut", "http.MethodPatch", "http.MethodDelete"):
    forbid("internal/sso/directory.go", method, "Zoneforge writes to the identity provider's administration interface")
    forbid("internal/sso/directory_keycloak.go", method, "Zoneforge writes to Keycloak's administration interface")
for method in ("http.MethodPut", "http.MethodPatch", "http.MethodDelete"):
    forbid("internal/sso/directory_entra.go", method, "Zoneforge writes to Microsoft Graph")
# Graph answers one read only to a POST: the groups of a person.
if (root / "internal/sso/directory_entra.go").read_text().count("http.MethodPost") != 1:
    problems.append("Microsoft Graph is called with POST for something else than reading a person's groups")
require("internal/sso/directory_entra.go", "/getMemberObjects", "The one POST to Microsoft Graph is no longer the read of a person's groups")

# The sign-in follows one common layout. What an instance had
# configured before must keep working after the update.
require("migrations/sqlite/0033_identity_guideline.up.sql", "UPDATE sso_config SET legacy_paths = 1 WHERE issuer <> '';", "An updated instance would send a redirect address its provider does not know")
require("migrations/sqlite/0033_identity_guideline.up.sql", "UPDATE sso_config SET keep_manual_rights = 1;", "An updated instance would take away rights that were given by hand")
require("migrations/sqlite/0033_identity_guideline.up.sql", "orphan_auto_delete     INTEGER NOT NULL DEFAULT 0", "Accounts without access would be deleted without anybody having switched that on")
require("internal/sso/provider.go", "if cfg.LegacyPaths {", "The addresses of earlier versions are no longer sent to providers that have them registered")
# Saving is not switching on, and switching on needs a successful check.
require("internal/app/server.go", 'POST /api/v1/sso/active", s.requireAdmin(s.requireStepUp(', "Switching the sign-in on or off no longer needs a fresh confirmation")
require("internal/sso/check.go", "checked, result, err := s.Check(ctx)", "The sign-in can be switched on without checking the connection")
require("internal/sso/check.go", "case result.Client.Skipped && !cfg.LoginTested:", "A client that cannot prove its secret is switched on without a trial sign-in")
require("internal/sso/check.go", "func clientRefused(", "A wrong client secret may pass as 'cannot be checked'")
require("internal/sso/config.go", "return s.SetActive(ctx, wanted, cfg.UpdatedBy)", "A client of an earlier version switches the sign-in on without the check")
# The trial sign-in changes nothing and belongs to administrators.
forbid("internal/sso/logintest.go", "LoginExternal", "A trial sign-in opens a session")
forbid("internal/sso/logintest.go", "CreateExternal", "A trial sign-in creates an account")
require("internal/app/sso_handlers.go", "err != nil || user == nil || !user.SystemAdmin", "A trial sign-in can be started by somebody who is not an administrator")
require("internal/sso/logintest.go", '"nonce": true', "The outcome of a trial sign-in shows values that belong to the token")
# Tokens.
require("internal/sso/flow.go", "handle.checkAuthorizedParty(all, cfg.Provider == ProviderKeycloak)", "Roles are read from an access token issued to another client")
require("internal/sso/flow.go", "handle.checkAuthorizedParty(all, false)", "An identity token issued to another client is accepted")
require("internal/sso/sessions.go", "logout token was already used", "A logout token can be replayed")
require("internal/sso/provider.go", "issuer, err := ValidateIssuer(ctx, issuer)", "A stored address that is not protected is contacted")
# Accounts.
require("internal/sso/flow.go", "s.users.IsSystemAdministrator(ctx, found.ID)", "A local administrator can be linked to the identity provider")
require("internal/sso/accounts.go", "if !answered {", "Accounts are marked without a definite answer of the provider")
require("internal/sso/accounts.go", "len(gone) > 1 && len(present) == 0", "A directory that reports everybody as unknown marks every account")
require("internal/sso/accounts.go", "account, ok := lost[id]", "Accounts that have access can be removed as accounts without access")
require("internal/sso/accounts.go", "if !chosen[candidate.Subject] || candidate.Status == ProvisionExists", "Accounts can be created for people the directory did not list")
# The checklist never recommends the right that reads every client.
forbid("web/src/features/settings/sso/sso-admin.ts", 'value: "view-clients', "The setup checklist recommends view-clients for the service account")
require("web/src/features/settings/sso/SsoSettings.svelte", 'api.post<{ config: SsoConfig }>("/api/v1/sso/active"', "The settings no longer switch the sign-in through its own request")

# Zone placement is infrastructure. The interface only offers it to system
# administrators; the API has to agree.
for placement_route in ("secondaries", "promote", "mode", "tsig"):
    require("internal/app/server.go", f'/api/v1/zones/{{id}}/{placement_route}", s.requireZoneTopology(',
            f"Zone placement route {placement_route} is open to zone managers again")

# Remote identities remain in the normal user administration on the target
# instance. Connections may explain this behavior, but must not own the ACL UI.
require("web/src/features/users/UsersPage.svelte", "Remote users ·", "Remote users disappeared from UsersPage")
require("web/src/features/users/UsersPage.svelte", "Remote groups ·", "Remote groups disappeared from UsersPage")
require("web/src/features/users/UsersPage.svelte", "openRemoteAccess", "Remote ACL editing disappeared from UsersPage")
forbid("web/src/features/federation/FederationPage.svelte", "setGlobalAccess(", "Remote user ACLs moved into Connections & API")
forbid("web/src/features/federation/FederationPage.svelte", "setZoneAccess(", "Remote zone ACLs moved into Connections & API")
require("web/src/features/users/UsersPage.svelte", "class=\"zone-picker\"", "Compact zone permission list disappeared")
forbid("web/src/features/users/UsersPage.svelte", "<small>This instance</small>", "Redundant local-instance label returned to remote zone permissions")

# Remote infrastructure must stay visibly separate from local infrastructure,
# and remote outages must not masquerade as a healthy zone state.
require("web/src/features/infrastructure/InfrastructurePage.svelte", "Remote nodes", "Remote nodes table disappeared from infrastructure")
require("web/src/features/infrastructure/InfrastructurePage.svelte", "remote cluster", "Remote clusters table disappeared from infrastructure")
require("web/src/lib/formatting/status.ts", "Status unknown", "Remote outage no longer maps to an unknown zone status")
require("web/src/features/zones/ZonesPage.svelte", "remote-unavailable", "Unavailable remote zones became clickable again")
require("web/src/features/zones/ZoneDetailPage.svelte", "All changes and remote actions are disabled", "Remote zone detail no longer becomes read-only while unavailable")
require("web/src/features/dashboard/DashboardPage.svelte", "remoteZonesClusterImpaired", "Remote zone dashboard status no longer reflects impaired remote clusters")
require("web/src/features/dashboard/DashboardPage.svelte", "impaired by remote cluster", "Remote zone cluster impairment count disappeared from dashboard")

# Explicitly retained UX and diagnostics.
require("web/src/features/zones/ZonesPage.svelte", "Remote ", "Remote zones are no longer integrated into the zone list")
require("web/src/features/zones/RecordModal.svelte", "Add another value", "RRset multi-value editing was removed")
require("web/src/features/infrastructure/NodeDetailPage.svelte", "Server ID", "PowerDNS Server-ID disappeared from node details")
require("web/src/features/infrastructure/NodeModal.svelte", "PowerDNS server ID", "PowerDNS Server-ID disappeared from node editing")


# Zone-scoped users must be able to use the same record editor as system
# administrators. Infrastructure placements are intentionally redacted for
# these users, so the modal must be gated by the zone capability itself.
require("web/src/features/zones/ZoneDetailPage.svelte", "{#if canManageZone}\n    <RecordModal", "Record editor is no longer mounted for zone-scoped managers")
require("web/src/features/zones/RecordTable.svelte", "Record types", "Per-zone record type filtering disappeared")
require("web/src/features/zones/RecordSearchPage.svelte", "All zones", "Global record zone filtering disappeared")
require("web/src/features/zones/RecordSearchPage.svelte", "RecordBulkEditModal", "Global record bulk editing disappeared")
require("web/src/features/zones/RecordTable.svelte", "Delete selection", "Per-zone record bulk delete action disappeared")
require("web/src/features/zones/RecordSearchPage.svelte", "Delete selection", "Global record bulk delete action disappeared")
require("web/src/features/zones/RecordBulkDeleteDialog.svelte", "deleteRecord(target.zoneId, target.name, target.type)", "Record bulk deletion no longer uses the existing record delete API")
require("web/src/features/zones/RecordTable.svelte", 'class="record-row"', "Record table hover targeting disappeared")
require("web/src/app.css", "tbody tr.record-row:hover td", "Record row hover styling disappeared")
require("internal/federation/federation.go", '"records.rename"', "Federation capability guard for record rename/type changes disappeared")
require("internal/app/server.go", 'PUT /api/v1/zones/{id}/soa", s.requireZoneAccess', "Per-zone SOA edit API disappeared")
require("internal/app/server.go", 'PUT /api/federation/v1/zones/soa", s.handleFederationZoneSOA', "Federated SOA edit endpoint disappeared")
require("internal/federation/federation.go", '"soa.update"', "Federation capability for SOA editing disappeared")
require("web/src/features/zones/ZoneSummary.svelte", "Edit SOA", "SOA edit action disappeared from zone summary")
require("web/src/features/zones/SOAEditModal.svelte", "Use recommended values", "Recommended SOA preset disappeared")
require("web/src/features/zones/soa.ts", "DENIC recommends 900 to 28,800 seconds for retry", "DENIC Retry guidance disappeared")

# Registration data is queried only in the context of an already authorized
# zone. Supported TLDs use RDAP; .de is never queried by Zoneforge and only
# links to DENIC's public domain query.
require("internal/app/server.go", 'GET /api/v1/zones/{id}/registration", s.requireZoneAccess', "Zone-scoped registration lookup lost its access check")
require("web/src/features/zones/ZoneDetailPage.svelte", '{ id: "registration", label: t("registration.title") }', "Registration data tab disappeared from zone details")
require("internal/registration/client.go", "ErrDEUnsupported", ".de registration lookup can no longer be rejected centrally")
require("internal/registration/client.go", "if IsDEDomain(requested)", ".de no longer has its no-network registration guard")
require("internal/app/registration_handlers.go", "registration_lookup_disabled_de", ".de API endpoint no longer rejects registration lookups before external access")
require("web/src/features/zones/ZoneRegistrationTab.svelte", "Zoneforge does not query registration data for .de domains", ".de no-query guidance disappeared")
forbid("web/src/features/zones/ZoneRegistrationTab.svelte", "Update DENIC", ".de update action returned to the registration tab")
require("web/src/features/zones/ZoneDetailPage.svelte", "ZoneRegistrationSummary", "Compact registration summary disappeared from zone details")
require("web/src/features/zones/ZoneDetailPage.svelte", 'class="zone-overview-grid"', "Registration summary is no longer placed beside zone information")
require("web/src/features/zones/ZoneRegistrationSummary.svelte", "Expires", "Registration expiry disappeared from the zone overview")
for registration_field in ("Role", "Name / organisation", "Email", "Phone", "Address"):
    require("web/src/features/zones/ZoneRegistrationSummary.svelte", registration_field, f"Registration contact field disappeared from zone overview: {registration_field}")
require("web/src/features/zones/ZoneRegistrationSummary.svelte", ".slice(0, 2)", "Zone overview no longer limits public contacts to the first two")
require("web/src/features/zones/ZoneRegistrationTab.svelte", "DENIC domain lookup", "Official DENIC domain-query link disappeared")
require("migrations/sqlite/0029_registration_cache.up.sql", "CREATE TABLE registration_cache", "Persistent registration cache migration disappeared")
require("cmd/zoneforge/main.go", "registration.NewClientWithDatabase(database)", "Registration client lost its persistent database cache")
require("internal/app/settings_handlers.go", 'Key: "registration.cache_hours"', "Registration cache interval setting disappeared")
require("locales/en.json", ".de domains are not queried", "Settings no longer explain that .de registration lookup is disabled")
require("internal/registration/client.go", "staggered race", "RDAP dual-stack dial protection disappeared")
require("internal/registration/client.go", "LookupWarning", "Stale registration cache fallback disappeared")

# Expired browser sessions are handled centrally. Only the backend's explicit
# unauthenticated error invalidates the UI session, so invalid login/step-up
# credentials do not cause a redirect loop.
require("web/src/lib/api/client.ts", 'code === "unauthenticated"', "Central expired-session detection disappeared")
require("web/src/lib/api/client.ts", "sessionExpiredHandler?.()", "Expired sessions no longer notify the auth store")
require("web/src/lib/auth/auth.store.svelte.ts", 'router.go("/", { replace: true })', "Expired sessions no longer redirect to the login view")
require("web/src/features/auth/LoginPage.svelte", "Your session has expired", "Expired-session login notice disappeared")

# Node outage timing stays visible numerically in addition to the graphical
# health strip. Historical incidents are derived from the existing health
# samples so there is still one monitoring truth.
require("internal/metrics/metrics.go", "type DowntimeIncident struct", "Node downtime incident model disappeared")
require("internal/metrics/metrics.go", "func (s *Store) Downtimes", "Node downtime history derivation disappeared")
require("internal/app/server.go", 'GET /api/v1/nodes/{id}/downtimes', "Node downtime history API route disappeared")
require("web/src/features/dashboard/DashboardPage.svelte", "Incident since", "Dashboard no longer shows when a node outage began")
require("web/src/features/infrastructure/NodeDetailPage.svelte", "Downtime history", "Node downtime history disappeared from node details")
require("web/src/features/infrastructure/NodeDetailPage.svelte", "at least since", "Approximate outage starts are no longer labelled honestly")

# A node detail must not be able to strand the SPA in a permanent loading
# state. Core node data renders independently; expensive PowerDNS inventory
# requests are cancellable when the user leaves the page.
require("web/src/features/infrastructure/NodeDetailPage.svelte", "AbortController", "Node detail requests are no longer cancelled on navigation")
require("web/src/features/infrastructure/NodeDetailPage.svelte", "loadError", "Node detail lost its explicit initial-load error state")
require("web/src/features/infrastructure/NodeDetailPage.svelte", "node = await getNode(id, signal)", "Node detail no longer loads core node data independently")
forbid("web/src/features/infrastructure/NodeDetailPage.svelte", "Promise.all([getNode(nodeId), listNodes(), listClusters()])", "Node detail again blocks its complete page on unrelated list requests")
require("web/src/features/infrastructure/infrastructure.api.ts", "timeoutMs: 30_000, signal", "Node content inventory lost its bounded/cancellable request")
require("web/src/lib/api/client.ts", "signal?: AbortSignal", "API client lost caller-owned cancellation support")
require("web/src/features/dashboard/DashboardPage.svelte", 'api.get<DashboardData>("/api/v1/dashboard", { timeoutMs: 10_000, signal })', "Dashboard initial data lost its bounded/cancellable request")
require("web/src/features/dashboard/DashboardPage.svelte", "if (!signal.aborted) loading = false", "Dashboard loading state can again remain stuck after a failed request")
require("web/src/features/dashboard/DashboardPage.svelte", "The overview could not be loaded.", "Dashboard initial-load failure no longer has a retryable error state")
require("web/src/features/infrastructure/InfrastructurePage.svelte", "listNodes(controller.signal)", "Infrastructure overview requests are no longer cancellable")
require("web/src/features/infrastructure/InfrastructurePage.svelte", "The infrastructure could not be loaded.", "Infrastructure overview can again strand users in an endless loader")

# Record presentation keeps DNS canonicalisation out of normal text fields,
# while SRV remains structured in the editor and compact in the overview.
require("web/src/features/zones/RecordTable.svelte", "`${fields[1]} ${fields[2]} ${withoutRootDot(fields[3])}`", "SRV overview returned to verbose weight/port labels")
require("web/src/features/zones/RecordModal.svelte", "stripTrailingRootDot(removeTrailingLineEndings(value))", "Canonical trailing root dots became visible again in MX/SRV editor fields")
require("web/src/features/zones/RecordConflictDialog.svelte", "Record already exists", "Existing-RRset creation warning disappeared")
require("web/src/features/zones/RecordConflictDialog.svelte", "Append", "Existing-RRset dialog lost its append action")
require("web/src/features/zones/RecordConflictDialog.svelte", "Overwrite", "Existing-RRset dialog lost its replace action")
require("web/src/features/zones/RecordConflictDialog.svelte", "data-confirm", "Append is no longer the default keyboard action in the RRset conflict dialog")
require("web/src/lib/components/Modal.svelte", 'querySelector<HTMLElement>("[data-confirm]")', "Normal modals no longer prioritize the confirmation action for keyboard focus")

# TXT handling stays semantic in Zoneforge. PowerDNS receives one logical
# value and performs its own DNS wire-format splitting; presentation quotes
# are decoded before values reach the UI.
require("internal/records/canonical.go", "return normalize.TXTToPowerDNS(content)", "TXT writes no longer use the PowerDNS-aware logical-content path")
require("internal/records/canonical.go", "return normalize.TXTFromPowerDNS(content)", "TXT values returned by PowerDNS are no longer decoded for the UI")
require("internal/records/zonefile.go", "normalize.TXTFromZoneFile(data)", "Zone-file TXT imports no longer parse character-string syntax")
require("internal/records/zonefile.go", "normalize.TXTToZoneFile(content)", "Zone-file TXT exports no longer render valid TXT presentation syntax")
forbid("internal/app/nodes_handlers.go", "normalize.TXTContent", "Legacy manual TXT chunking returned to local record writes")
forbid("internal/app/federation_resources.go", "normalize.TXTContent", "Legacy manual TXT chunking returned to federated record writes")
forbid("internal/app/import_handlers.go", "normalize.TXTContent", "Legacy manual TXT chunking returned to zone imports")
require("internal/app/txt_append.go", "return mergeTXTValues(existing, added), ttl, nil", "TXT append no longer preserves existing RRset values")
require("internal/federation/federation.go", '"records.txt_append"', "Federation capability for safe TXT append disappeared")
require("internal/app/remote_zones.go", 'SupportsCapability(connection.Capabilities, "records.txt_append")', "Remote TXT append can again be sent to an incompatible Zoneforge instance")
require("web/src/features/zones/RecordModal.svelte", '{ append: true }', "Creating a TXT record no longer requests safe append semantics")
require("web/src/features/zones/RecordTemplateInsertModal.svelte", '{ append: true }', "TXT template insertion can overwrite an existing TXT RRset again")

# Zone imports must remain preview-first, provider-aware and unable to replace
# cluster authority data from a foreign provider export.
require("web/src/features/zones/ImportModal.svelte", 'type="file"', "Zone import file picker disappeared")
require("web/src/features/zones/ImportModal.svelte", '"previewing"', "Zone import lost its previewing state")
require("web/src/features/zones/ImportModal.svelte", 'class="message progress-message"', "Zone import no longer exposes a visible progress message")
require("web/src/features/zones/ImportModal.svelte", "Parser and primary comparison running", "Zone import no longer explains preview progress")
require("web/src/features/zones/ImportModal.svelte", "Create preview", "Zone import lost its explicit preview action")
require("web/src/features/zones/ImportModal.svelte", "Apply changes", "Zone import preview and apply actions are no longer clearly separated")
require("web/src/features/zones/ImportModal.svelte", "blocking_reasons", "Zone import no longer explains why apply is blocked")
require("web/src/features/zones/ImportModal.svelte", "preview.preview_token", "Zone import apply is no longer bound to the reviewed preview")
require("internal/app/import_handlers.go", 'setType == "NS" && setName == zoneName', "Foreign apex NS records are no longer protected during import")
require("internal/app/import_handlers.go", 'setType == "DS" && setName == zoneName', "Foreign apex DS records are no longer protected during import")
require("internal/app/import_handlers.go", "protectedFromImportDelete", "Replace-all import lost its protected RRset guard")
require("internal/app/import_handlers.go", "primary.client.Notify", "Zone import no longer sends immediate NOTIFY after changes")
require("internal/records/zonefile.go", "ZoneFileSourceCloudflare", "Cloudflare export detection disappeared from the zone parser")
require("internal/records/zonefile.go", "ZoneFileSourceAzure", "Azure DNS export detection disappeared from the zone parser")
require("internal/records/zonefile.go", "cloudflareAutoTTL", "Cloudflare automatic TTL normalization disappeared")
require("internal/records/zonefile_structured.go", "ZoneFileSourceRoute53", "Route 53 JSON compatibility disappeared from the zone parser")
require("internal/records/zonefile_structured.go", "ZoneFileSourceGoogleCloud", "Google Cloud DNS YAML compatibility disappeared from the zone parser")

# DNSSEC stays available while its live behavior is validated separately.
server = (root / "internal/app/server.go").read_text()
for route in (
    'GET /api/v1/zones/{id}/dnssec',
    'POST /api/v1/zones/{id}/dnssec',
    'DELETE /api/v1/zones/{id}/dnssec',
):
    if route not in server:
        problems.append(f"DNSSEC route missing: {route}")

# Template federation remains read-only and direct record copy/move must not be
# invented without a separate product decision.
require("internal/app/server.go", 'POST /api/federation/v1/templates', "Remote template API route disappeared")
for path in (root / "web/src").rglob("*"):
    if path.suffix not in {".svelte", ".ts"}:
        continue
    if "Transfer record" in path.read_text():
        problems.append(f"{path.relative_to(root)}: unspecced direct record-transfer workflow was added")


require("internal/federation/federation.go", '"records.txt_value_edit"', "Federation capability for safe single TXT value edits disappeared")
require("internal/app/remote_zones.go", 'SupportsCapability(connection.Capabilities, "records.txt_value_edit")', "Remote single TXT value edits can again be sent to an incompatible Zoneforge instance")
require("internal/app/txt_value.go", "replaceTXTValueInRecords", "Server-side preservation of sibling TXT values disappeared")
require("web/src/features/zones/RecordTable.svelte", "oneditvalue", "Separate TXT value editing disappeared from the record table")
require("web/src/features/zones/RecordTable.svelte", "txt-value-list", "Multiple TXT values are no longer presented as one coherent value group")
require("web/src/features/zones/RecordTable.svelte", "Edit set", "The shared TXT RRset action disappeared from the record table")
forbid("web/src/features/zones/RecordTable.svelte", "record-value-continuation", "The old dashed split-row TXT presentation returned")
require("web/src/features/zones/TXTRecordValueModal.svelte", "TemplateValueInput", "Single TXT value editing no longer uses the standard record value control")
require("web/src/features/zones/TXTRecordValueModal.svelte", "Time to live (TTL)", "Single TXT value editing lost the standard record metadata layout")
require("web/src/features/zones/zones.api.ts", "original_content", "Single TXT value writes no longer identify the original value")

# Passkey sign-in. The page never names an account, so a registered key has to
# be one the authenticator can find on its own; the unasked prompt must not
# sign someone back in who just signed out; and a pending suggestion request
# must not turn into a loop when the server keeps rejecting what answers it.
require("internal/auth/passkeys.go", "ResidentKeyRequirementRequired", "Passkeys are registered again without being discoverable; such a key can never sign in")
require("internal/app/server.go", 'body["passkeys_available"]', "The status no longer says whether passkeys are available; the sign-in page would ask for challenges that cannot be had")
require("web/src/features/auth/LoginPage.svelte", 'autocomplete="username webauthn"', "The user name field no longer offers passkeys")
require("web/src/features/auth/LoginPage.svelte", "shouldPromptForPasskey", "The unasked passkey prompt bypasses its conditions")
require("web/src/features/auth/passkey-login.ts", "situation.signedOut", "The sign-in page asks for a passkey right after signing out")
require("web/src/features/auth/LoginPage.svelte", "SUGGESTION_ATTEMPTS", "Rejected passkey suggestions are retried without a limit")

# The content security policy allows no inline styles (style-src 'self').
# A style attribute is silently dropped by the browser; use classes or the
# style: directive, which sets the property through the CSSOM.
import re as _re
for _path in sorted((root / "web" / "src").rglob("*.svelte")):
    for _number, _line in enumerate(_path.read_text(encoding="utf-8").splitlines(), 1):
        if _re.search(r'\sstyle=["{]', _line):
            problems.append(f"{_path.relative_to(root)}:{_number}: inline style attribute is blocked by the CSP")

if problems:
    for problem in problems:
        print(f"ERROR: {problem}")
    sys.exit(1)

print("0 product invariant problems found.")

import { api, withStepUp } from "$lib/api/client";

export interface FederationMeta {
  instance_uuid: string;
  instance_name: string;
  version: string;
  protocol_version: number;
  capabilities: string[];
}

export interface FederationCredential {
  id: string;
  name: string;
  visible: string;
  peer_instance_uuid: string;
  peer_name: string;
  peer_version: string;
  protocol_version: number;
  created_by: string;
  last_used_at: string;
  revoked: boolean;
  created_at: string;
}

export interface FederationConnection {
  id: string;
  display_name: string;
  base_url: string;
  remote_instance_uuid: string;
  remote_name: string;
  remote_version: string;
  protocol_version: number;
  capabilities: string[];
  status: string;
  last_success_at: string;
  last_error: string;
  allow_cascade: boolean;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface ExternalIdentityRoute {
  credential_id: string;
  credential_name: string;
  peer_name: string;
  path: string[];
  last_sync_at: string;
}

export interface ExternalIdentity {
  id: string;
  origin_instance_uuid: string;
  origin_user_id: string;
  username: string;
  display_name: string;
  email: string;
  active: boolean;
  global_access: string;
  last_sync_at: string;
  routes: ExternalIdentityRoute[];
  zone_access: Record<string, string>;
  group_ids: string[];
  group_ids_by_credential: Record<string, string[]>;
}


export interface ExternalGroup {
  id: string;
  origin_instance_uuid: string;
  origin_group_id: string;
  name: string;
  description: string;
  active: boolean;
  global_access: string;
  last_sync_at: string;
  routes: ExternalIdentityRoute[];
  zone_access: Record<string, string>;
  member_identity_ids: string[];
  member_identity_ids_by_credential: Record<string, string[]>;
}


export interface APIKey {
  id: string;
  name: string;
  visible: string;
  scopes: string[];
  created_by: string;
  last_used_at: string;
  revoked: boolean;
  created_at: string;
}

export interface APIKeyList {
  keys: APIKey[];
  available_scopes: string[];
}

export interface FederationQueueEntry {
  id: string;
  connection_id: string;
  actor: { display_name?: string; username?: string };
  route: string[];
  object_type: string;
  remote_object_id: string;
  operation: string;
  base_revision: string;
  status: string;
  attempts: number;
  result: string;
  created_at: string;
  updated_at: string;
}

export interface ACMEAccess {
  id: string;
  name: string;
  username: string;
  zone_ids: string[];
  created_by: string;
  last_used_at: string;
  revoked: boolean;
  password_stored: boolean;
  created_at: string;
  updated_at: string;
}

export interface ACMECredentialsResponse {
  access: ACMEAccess;
  password: string;
  endpoint: string;
}

export interface ACMEZoneOption {
  id: string;
  name: string;
  managed: boolean;
}

export interface ACMEAccessList {
  accesses: ACMEAccess[];
  zones: ACMEZoneOption[];
  endpoint: string;
}

export const federationApi = {
  meta: () => api.get<FederationMeta>("/api/v1/federation/meta"),
  credentials: async () => (await api.get<{ credentials: FederationCredential[] }>("/api/v1/federation/credentials")).credentials ?? [],
  createCredential: (name: string) => api.post<{ credential: FederationCredential; secret: string; note: string }>("/api/v1/federation/credentials", { name }),
  revokeCredential: (id: string) => withStepUp(() => api.delete<{ status: string }>(`/api/v1/federation/credentials/${id}`)),
  connections: async () => (await api.get<{ connections: FederationConnection[] }>("/api/v1/federation/connections")).connections ?? [],
  probeConnections: async () => (await api.post<{ connections: FederationConnection[] }>("/api/v1/federation/connections/probe")).connections ?? [],
  createConnection: (displayName: string, baseUrl: string, credential: string) => api.post<{ connection: FederationConnection; warning: string }>("/api/v1/federation/connections", {
    display_name: displayName,
    base_url: baseUrl,
    credential,
  }),
  refreshConnection: (id: string) => api.post<{ connection: FederationConnection }>(`/api/v1/federation/connections/${id}/refresh`),
  setCascade: (id: string, allow: boolean) => api.patch(`/api/v1/federation/connections/${id}/cascade`, { allow }),
  deleteConnection: (id: string) => withStepUp(() => api.delete<{ status: string }>(`/api/v1/federation/connections/${id}`)),
  identities: async () => (await api.get<{ identities: ExternalIdentity[] }>("/api/v1/federation/external-identities")).identities ?? [],
  setGlobalAccess: (id: string, access: string) => api.patch(`/api/v1/federation/external-identities/${id}/access`, { access }),
  setZoneAccess: (id: string, zoneId: string, access: string) => api.put(`/api/v1/federation/external-identities/${id}/zones/${zoneId}`, { access }),
  groups: async () => (await api.get<{ groups: ExternalGroup[] }>("/api/v1/federation/external-groups")).groups ?? [],
  setGroupGlobalAccess: (id: string, access: string) => api.patch(`/api/v1/federation/external-groups/${id}/access`, { access }),
  setGroupZoneAccess: (id: string, zoneId: string, access: string) => api.put(`/api/v1/federation/external-groups/${id}/zones/${zoneId}`, { access }),
  queue: async () => (await api.get<{ queue: FederationQueueEntry[] }>("/api/v1/federation/queue")).queue ?? [],
  apiKeys: () => api.get<APIKeyList>("/api/v1/api-keys"),
  createAPIKey: (name: string, scopes: string[]) => api.post<{ key: APIKey; secret: string; note: string }>("/api/v1/api-keys", { name, scopes }),
  revokeAPIKey: (id: string) => withStepUp(() => api.delete<{ status: string }>(`/api/v1/api-keys/${id}`)),
  acmeAccess: () => api.get<ACMEAccessList>("/api/v1/acme-access"),
  createACMEAccess: (name: string, zoneIds: string[]) => api.post<ACMECredentialsResponse>("/api/v1/acme-access", { name, zone_ids: zoneIds }),
  showACMEPassword: (id: string) => withStepUp(() => api.post<ACMECredentialsResponse>(`/api/v1/acme-access/${id}/password/show`, {})),
  renewACMEPassword: (id: string) => withStepUp(() => api.post<ACMECredentialsResponse>(`/api/v1/acme-access/${id}/password/renew`, {})),
  updateACMEAccess: (id: string, name: string, zoneIds: string[]) => api.put<{ access: ACMEAccess }>(`/api/v1/acme-access/${id}`, { name, zone_ids: zoneIds }),
  revokeACMEAccess: (id: string) => withStepUp(() => api.delete<{ status: string }>(`/api/v1/acme-access/${id}`)),
};

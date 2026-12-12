// Text block a certificate client takes as its credentials: the provider line
// for certbot-dns-multi (as used by Nginx Proxy Manager under "DNS Multi")
// followed by the httpreq variables lego reads.

export interface ACMECredentials {
  endpoint: string;
  username: string;
  password: string;
}

export function acmeCredentialsBlock(credentials: ACMECredentials): string {
  return [
    "dns_multi_provider = httpreq",
    `HTTPREQ_ENDPOINT=${credentials.endpoint}`,
    `HTTPREQ_USERNAME=${credentials.username}`,
    `HTTPREQ_PASSWORD=${credentials.password}`,
  ].join("\n");
}

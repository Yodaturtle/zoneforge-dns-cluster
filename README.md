<p align="center">
  <img src="internal/ui/assets/logo-192.png" alt="Zoneforge logo" width="96" height="96">
</p>

# Zoneforge – PowerDNS cluster manager

Zoneforge is a self-hosted web application that manages authoritative DNS on
one or more [PowerDNS Authoritative Server](https://www.powerdns.com/powerdns-authoritative-server)
instances. It talks to the HTTP API of unmodified PowerDNS servers and adds
what PowerDNS itself leaves to the operator: treating several servers as one
cluster, setting them up consistently, and noticing when they drift apart.

> **Not the project you were looking for?** There is another, unrelated project
> called *ZoneForge*: [holysoles/zoneforge](https://github.com/holysoles/zoneforge),
> a web UI and REST API for RFC 1035/BIND-style zone files, as served by BIND,
> NSD or CoreDNS. The project in this repository is something else: a cluster
> manager for **PowerDNS** authoritative servers. It does not edit zone files on
> disk and does not work without PowerDNS. The two projects share a name by
> coincidence and are not affiliated.

## What it does

### A native PowerDNS, managed through its API

Zoneforge does not replace or patch PowerDNS and keeps no DNS data of its own.
Zones, records, serials and DNSSEC keys live in PowerDNS and stay there;
PowerDNS remains the source of truth. Zoneforge stores what it *intends* –
which server should carry which zone in which role – and compares that with
what the servers report. You can stop using Zoneforge at any time and your
name servers keep running exactly as they are.

### Cluster functions beyond DNS NOTIFY

PowerDNS replicates zone *content* from a primary to its secondaries with
NOTIFY and AXFR. Everything around that is manual: a new zone has to be
created on the primary and again on every secondary, with the right master
address, notification targets, transfer permissions and TSIG key – and nothing
tells you when one of the servers was missed. Zoneforge automates this part:

- **One operation per zone.** Creating a zone in a cluster creates it on the
  primary, sets it up as a secondary zone on every other member, enters
  notification targets and transfer permissions per zone, triggers the first
  transfer and checks that it arrived. Every step is recorded.
- **Clusters as a unit.** A node that joins a cluster receives all zones of
  that cluster. A standalone server with zones of its own can be adopted:
  its zones are copied to the cluster primary, verified, and only then removed
  from the source.
- **Transfer security in one place.** A TSIG key belongs to the cluster.
  Zoneforge installs it on every member and binds it to every zone.
- **Drift detection.** Serials, roles and placements are checked continuously.
  A secondary that never completed a transfer, a zone missing on one node or
  two servers that both believe they are primary are reported – the last case
  is never "repaired" automatically.
- **Repair and synchronisation.** Missing secondary zones, wrong master
  addresses, missing notification targets and pending transfers can be fixed
  per zone or for a whole cluster. Whatever would decide between two versions
  of zone content is left to a person.
- **Planned change of primary.** The writable copy of a zone can be moved to
  another node in ordered steps. There is deliberately no automatic failover.
- **Snapshots and restore.** Zone content is kept as zone files whenever the
  serial changes, so a zone that disappeared from its primary can be rebuilt
  from a secondary or from the latest snapshot.

### Further functions

- Record editor with validation, reusable record values and record sets,
  search across all zones, bulk changes
- Zone import with preview (BIND zone files, exports from common DNS
  providers) and export
- DNSSEC: signing, DS display, staged key rollover, delegation and live checks
- Public registration data of a domain through RDAP
- Users and groups with per-zone permissions; passkeys, TOTP and recovery
  codes; single sign-on through OpenID Connect (profiles for Keycloak and
  Microsoft Entra ID, plus a generic one)
- API keys with scopes for automation
- DNS-01 endpoint for ACME clients (httpreq format, e.g. lego, Certbot
  "DNS Multi" as used by Nginx Proxy Manager), limited to chosen zones
- Connections between several Zoneforge instances
- Notifications by e-mail and webhook, maintenance windows
- Dashboard with availability and latency history, operation log, audit trail
- Privacy report listing what is stored and for how long; configurable
  retention periods
- English and German interface, dark and light theme

## Connecting to the PowerDNS API: HTTP or HTTPS

The PowerDNS API is a plain HTTP service protected by an API key; PowerDNS
does not offer TLS for it. Zoneforge works with it as it is:

- **Plain HTTP** is fine when Zoneforge and the name server share a host or a
  trusted management network.
- **HTTPS through a reverse proxy** is recommended as soon as the API key
  would otherwise cross a network you do not fully control. Put any reverse
  proxy with TLS (nginx, for example) in front of the PowerDNS API and enter
  the `https://` address in Zoneforge.

Two built-in helpers make the second setup easy to run without public
certificates or public DNS records for management names:

- **Internal certificates as trust anchors.** Zoneforge can create a
  long-lived, self-signed certificate for the proxy in front of a node and
  offers certificate and key for download. Every certificate stored in
  Zoneforge is trusted for connections to nodes. A publicly issued certificate
  would add nothing here: the only client of that proxy is Zoneforge itself.
- **Local API host names.** A host name used in a node's API address can be
  mapped to an IP address inside Zoneforge (Nodes & clusters → API security).
  The connection goes to that address, while the host name stays in the
  request and in the TLS handshake, so proxy routing and certificate keep
  matching. The name does not have to exist in any DNS – which also avoids the
  loop of a name server whose own management name lives in a zone it serves.

This is a recommendation, not a requirement. Zoneforge does not force a
particular layout on you.

## Requirements

- A Linux host with Docker Engine and the Compose plugin (amd64 or arm64),
  about 512 MB of free memory
- One or more PowerDNS Authoritative Servers with a database backend
  (generic SQL backends such as SQLite, MySQL/MariaDB or PostgreSQL) and the
  API enabled (`webserver=yes`, `api=yes`, `api-key=…`). Zoneforge is developed
  and tested against PowerDNS Authoritative Server 4.9.
- For clusters: `primary=yes` on primaries and `secondary=yes` on secondaries,
  port 53 (UDP and TCP) reachable between the name servers, and
  `allow-axfr-ips=` left empty on primaries so that the per-zone transfer
  permissions set by Zoneforge apply
- Network access from Zoneforge to the API and to port 53 of every node
- A reverse proxy with TLS in front of Zoneforge itself. Passkeys require an
  `https://` address with a host name.

## Installation

The container image is published as
`ghcr.io/yodaturtle/zoneforge-dns-cluster`.

1. Create a directory and copy [`compose.example.yml`](compose.example.yml)
   into it as `compose.yml`.
2. Create the master key. It encrypts stored secrets such as PowerDNS API
   keys, TSIG keys and TOTP secrets. The container runs as user 65532 and must
   be able to read the file:

   ```sh
   mkdir secrets
   openssl rand -hex 32 > secrets/zoneforge_master_key
   sudo chown 65532:65532 secrets/zoneforge_master_key
   sudo chmod 400 secrets/zoneforge_master_key
   ```

3. Set `ZONEFORGE_PUBLIC_URL` in `compose.yml` to the address under which the
   interface will be reached, and adjust the port or network to your reverse
   proxy.
4. Start it:

   ```sh
   docker compose up -d
   ```

To build the image from source instead, clone this repository, replace the
`image:` line of the Compose file with `build: .` and run
`docker compose build`. The build needs nothing but Docker.

## First setup

Open the public address. A fresh instance shows a setup wizard that creates
the first administrator and sets the language. The wizard works exactly once
and needs no credentials, so complete it right after the first start – before
the instance is reachable for others.

Then:

1. **Nodes & clusters:** add your PowerDNS servers (API address, API key,
   transfer address) and switch them on. A node is only switched on after a
   successful connection check.
2. Group nodes into a cluster and choose the primary. Zones that already
   exist on the servers can be adopted without changing DNS data.
3. **Zones:** create or import zones.

A user manual with screenshots is published separately. It is linked in the
"About" section of this repository and attached as a PDF to every release.

## Configuration

Settings that an administrator changes during operation (retention periods,
check intervals, mail, single sign-on, allowed private targets and more) are
made in the interface. The container itself is configured through environment
variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `ZONEFORGE_PUBLIC_URL` | – (required) | Address of the interface as users reach it. Links, cookies and passkeys depend on it. |
| `ZONEFORGE_MASTER_KEY_FILE` | `/run/secrets/zoneforge_master_key` | File with the master key (64 hexadecimal characters). |
| `ZONEFORGE_LISTEN_ADDR` | `0.0.0.0:8080` | Address and port inside the container. |
| `ZONEFORGE_DATA_DIR` | `/var/lib/zoneforge` | Data directory (SQLite database). |
| `ZONEFORGE_TRUSTED_PROXIES` | – | Comma-separated addresses of your reverse proxies. Only from these, forwarded client addresses are accepted. |
| `ZONEFORGE_PRIVATE_TARGETS` | – | Comma-separated hosts, addresses or networks in private address ranges that webhooks, instance connections and the identity provider may reach (see below). |
| `ZONEFORGE_RESOLVER` | `9.9.9.9` | Resolver used for the public view of a zone (delegation, DS records). |
| `ZONEFORGE_AUTH_LOG_FILE` | – | Writes a separate sign-in log to this file, one line per event, for tools such as fail2ban. |
| `ZONEFORGE_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`. Logs go to the container output. |
| `ZONEFORGE_OIDC_ISSUER`, `ZONEFORGE_OIDC_CLIENT_ID`, `ZONEFORGE_OIDC_CLIENT_SECRET_FILE` | – | Optional: single sign-on values given from outside. They take precedence over the interface and cannot be changed there. |
| `ZONEFORGE_MAIL_SMTP_PASSWORD_FILE`, `ZONEFORGE_MAIL_M365_CLIENT_SECRET_FILE`, `ZONEFORGE_MAIL_ACCOUNT_CLIENT_SECRET_FILE` | – | Optional: mail secrets as files instead of values stored in the interface. |

### Sign-in log for fail2ban

With `ZONEFORGE_AUTH_LOG_FILE` set, failed sign-ins are written as lines of
this form:

```text
2026-01-01T12:00:00+00:00 auth_failed ip=203.0.113.5 user="alice" reason=wrong_password
```

A matching fail2ban filter:

```ini
[Definition]
failregex = ^\S+ (auth_failed|auth_locked|mfa_failed|passkey_failed|reset_token_invalid|api_key_invalid|acme_credential_invalid|federation_credential_invalid) ip=<HOST> user=
```

## Things to know before you run it

- **Outgoing connections.** Besides your PowerDNS servers (API and port 53),
  Zoneforge contacts: the configured resolver (default: the public resolver
  9.9.9.9) for delegation and DS checks; the IANA RDAP bootstrap service and
  the RDAP service of the respective registry when registration data of a
  zone is shown (`.de` domains are never queried; the interface links to the
  registry's own lookup instead); and whatever you configure yourself –
  identity provider, mail server or Microsoft Graph, webhooks, other Zoneforge
  instances. There is no telemetry and no update check.
- **Private networks are blocked for user-defined targets.** Webhooks,
  connections to other instances and the identity provider cannot reach
  private address ranges unless the target is on the list of allowed private
  targets (Settings, or `ZONEFORGE_PRIVATE_TARGETS`). Loopback and link-local
  addresses are never contacted. PowerDNS nodes are exempt from this rule:
  they are set by the operator and usually live in a private network.
- **Keep the master key.** Without it, stored API keys, TSIG keys, TOTP
  secrets and other encrypted values cannot be read any more. Back up the key
  file together with the data volume.
- **Removing is not deleting.** Removing a node, cluster or zone from
  Zoneforge does not touch DNS data on the name servers unless you explicitly
  choose to delete it there. Zones that exist on a server but do not belong to
  a cluster are reported and left alone.
- **One instance, SQLite.** Zoneforge keeps its own data in a SQLite database
  in the data volume and is meant to run as a single container.
- **Language.** A new installation starts in English; German can be chosen in
  the setup wizard, per installation and per account.

## Updating and backup

```sh
docker compose pull
docker compose up -d
```

Database migrations run at start. Back up the data volume and the master key
before an update; an older version cannot be expected to read a database that
a newer one has migrated. An instance export without secrets is available
through the API (`GET /api/v1/export`) as an additional copy of what Zoneforge
knows.

## Security

Please report vulnerabilities privately – see [SECURITY.md](SECURITY.md).

## License

Zoneforge – Copyright (C) 2026 Nassi

This program is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version. This program is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
FITNESS FOR A PARTICULAR PURPOSE. See [LICENSE](LICENSE) for the full text.

Third-party components and their licences are listed in
[THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES).

Zoneforge is an independent project. It is not affiliated with or endorsed by
the makers of PowerDNS or of any other product named here; product names are
used only to describe compatibility.

## AI notice

This software was developed with the help of AI. Source code, tests,
interface texts and translations were largely generated by AI language models
under human direction and review; the logo and icons are AI-generated as well.
The project is tested automatically but has not been independently audited.
Evaluate it yourself before relying on it.

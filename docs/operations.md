# Operations

Installing, upgrading and running a peephole node, and administering its
place in a cluster. What a node is and whether to run one: the
[overview](overview.md). How the cluster's rules work: the
[protocol](protocol.md). Every config key is annotated in
[`deploy/config.example.toml`](../deploy/config.example.toml).

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/overcuriousity/peephole/master/install.sh | sudo bash
```

- Installs prerequisites (`nmap`, `curl`, `ca-certificates`, `sqlite3`).
- Downloads the build for the machine (x86_64 or aarch64) and verifies its
  checksum. With the GitHub CLI (`gh`) installed it also verifies the build's
  provenance attestation (`PEEPHOLE_VERIFY=1` makes that required, `0` skips
  it); without `gh` it warns that the provenance is not verified. It prints
  the commit the binary was built from.
- Installs the binary to `/usr/local/bin/peephole`; the signature rules are
  built into it.
- On a first install, asks (an upgrade asks nothing), in this order:
  1. what this node runs: a **trap**, the **scanner** (opt-in, default no:
     nmap counter-scans draw abuse reports, and most hosting providers forbid
     them), the **web interface**, in any combination; the web interface
     needs a domain whose DNS points at the machine and HTTPS (WebAuthn), so
     without one answer no: in a cluster the admin area of another node
     shows everything;
  2. with a trap, **what is in front of it** (see below), and for `remote`
     the proxy's addresses;
  3. with a trap or the scanner, public addresses of the machine that no
     interface shows (1:1 NAT, port forwarding);
  4. with the web interface, the public **domain** of the admin area (a
     scheme, a path and a trailing dot are stripped) and whether to **also
     allow signing in with a password** besides passkeys (at least 12
     characters; only its hash is stored, in the database);
  5. whether to **set up nginx** for you (see below);
  6. the **cluster**: this node's name (default: the short host name), the
     **address other members dial** (`host:port`, required; see below) and
     an optional invite token. Every node gets a `[cluster]` section; one
     without an invite runs alone until it joins one later with
     `peephole cluster join <token>` (a running daemon picks the join up,
     no restart needed);
  7. optional **MaxMind GeoLite2** credentials
     (<https://www.maxmind.com/en/accounts/current/license-key>);
  8. optional API keys for **AbuseIPDB** and **Shodan** (over the free
     InternetDB a key adds product and version per port, OS, organisation,
     ISP, ASN, domains, IPv6 and the latest crawl; host lookups need a
     membership or a paid plan), and whether to use **Shodan InternetDB**
     (no key, weekly data, non-commercial use only).
- Checks that every port the new config listens on is free (from
  `/proc/net/tcp`, so it works without `ss`). Interactive installs are
  offered the next free port; unattended ones stop before anything is
  written. Upgrades skip this.
- Writes `/etc/peephole/config.toml` and an nginx example that fits the answers
  to `/etc/peephole/nginx.example.conf`, and installs and starts a systemd
  service.

Unattended installs pass the answers as environment variables:

```sh
curl -fsSL https://raw.githubusercontent.com/overcuriousity/peephole/master/install.sh | \
  sudo MAXMIND_ACCOUNT_ID=123456 MAXMIND_LICENSE_KEY=yourkey \
       PEEPHOLE_DOMAIN=peephole.example.net PEEPHOLE_NGINX=1 bash
```

Every question has a variable (`PEEPHOLE_ROLES`, `PEEPHOLE_FRONT`,
`PEEPHOLE_TRUSTED_PROXIES`, `PEEPHOLE_OWN_ADDRESSES`,
`PEEPHOLE_CLUSTER_NAME`, `PEEPHOLE_CLUSTER_ADVERTISE`, `PEEPHOLE_JOIN_TOKEN`,
`PEEPHOLE_ADMIN_PASSWORD`, `PEEPHOLE_NGINX`, …); the head of `install.sh` lists
them all. Without a terminal a question takes its default, and one without
a default stops the install before anything is written:

- `PEEPHOLE_ROLES` defaults to `listener,web`: the scanner runs only when
  `scanner` is in the list.
- `PEEPHOLE_FRONT=direct|local|remote` answers what is in front of the
  trap; the older `PEEPHOLE_LOCAL_PROXY=1` means local and `0` remote. A
  preset `PEEPHOLE_TRUSTED_PROXIES` no longer means remote: set
  `PEEPHOLE_FRONT=remote` (the proxies are then required). Without either,
  the default above applies (local with the web role or 80/443 taken, else
  direct).
- `PEEPHOLE_OWN_ADDRESSES` overrides the metadata's address (`-` for
  none); `PEEPHOLE_METADATA=0` skips asking the metadata service.
- `PEEPHOLE_CLUSTER_ADVERTISE` is required unless it has a default: the
  admin domain with port 7443 for the web role when the front is not
  `remote` (the domain then points here), else the public address (an
  interface's, the metadata's or `PEEPHOLE_OWN_ADDRESSES`) with port 7443.
  `PEEPHOLE_CLUSTER_NAME` defaults to the short host name and
  `PEEPHOLE_CLUSTER_LISTEN` to `[::]:<advertise port>` (both address
  families; `0.0.0.0:<advertise port>` without IPv6).
  `PEEPHOLE_CLUSTER` is ignored.
- `PEEPHOLE_ADMIN_PASSWORD` reaches peephole on stdin only (never on a
  command line or in a child's environment); `PEEPHOLE_NGINX=1` sets nginx
  up even when a check fails; `PEEPHOLE_ACME_EMAIL` is ignored (the
  certificate is requested without a contact email).

Published binaries are built on Ubuntu 22.04 and run on Debian 12 / Ubuntu
22.04 or newer (glibc ≥ 2.35).

For a machine without internet access: [Airgapped install](../AIRGAP.md).

## In front of the trap

| Answer | Trap listens on | `trusted_proxies` | nginx |
|---|---|---|---|
| `direct`: nothing | `[::]:80`, `[::]:443` (`0.0.0.0` without IPv6 or with `net.ipv6.bindv6only=1`) | `[]` | none |
| `local`: nginx on this machine | `127.0.0.1:8080`, `127.0.0.1:8081` | loopback | example, optional automatic setup |
| `remote`: a proxy elsewhere | `[::]:8080`, `[::]:8081` (`0.0.0.0` without IPv6 or with `net.ipv6.bindv6only=1`) | the proxy's addresses (asked, no default) | none for the trap |

- **direct** takes the public ports itself (the unit allows
  `CAP_NET_BIND_SERVICE`); open 80 and 443 in any firewall in front of the
  machine, and the cluster port. When `ufw` is active,
  the installer prints the `ufw allow` commands (it does not run them). It is
  the default when nothing listens on 80/443 and there is no web role.
- **direct is refused with the web role**: the admin site needs port 443
  too. Use **local** there: the nginx stream config splits 443 by name (the
  admin domain to the admin site, every other name to the trap), which the
  installer writes and can set up. Or run the web interface on another node
  of a cluster. With the web role, or when 80/443 are taken, the default is
  local.
- **remote**: the proxy sends plain HTTP that matches no real site to
  `trap_listen` with `X-Forwarded-For` set to the client, and passes TLS for
  unknown names untouched, with a PROXY protocol v2 header, to
  `trap_tls_listen`; no health checks on the TLS backend (a `LOCAL` header
  is refused). Hosts in `trusted_proxies` are believed about the client
  address, so list only the proxy (a bare address means that one host). A
  `/0` prefix is refused (by the installer and by peephole); a range wider
  than an IPv4 `/8` or an IPv6 `/32` loads with a warning.

**Cloud machines.** On AWS, Google Cloud, Azure, Alibaba Cloud and Oracle
Cloud (recognised from the DMI data or the metadata service) the installer
names the provider before the scanner question: their acceptable use
policies forbid scanning others, and the abuse reports counter-scans draw
risk suspension of the account. Behind 1:1 NAT no interface carries
the public address; with a trap or the scanner, the installer asks the
cloud's metadata service (AWS, Google Cloud, Azure, Hetzner, DigitalOcean;
one-second timeouts, no outside service) and, when it reports an address
no interface shows, offers it for `[scan] own_addresses` (never scanned,
never in the blocklist). It is also a default for the cluster's advertise
address. In a cluster, peers report the address they see this node connect
from; once a sibling or two members agree, it is protected like
`own_addresses` (System › Status shows it as "Public address (seen by
peers)"). That address is kept in memory only: `peephole export` removes
the configured and interface addresses from the scans it writes, not the
peer-observed one, so a node behind NAT should set `scan.own_addresses`;
the admin download and admin export remove the peer-observed addresses
too.

**The cluster address.** Other members dial this node at the advertised
`host:port`, so that port must be reachable from the internet; the
installer does not change the firewall (with `ufw` active, the summary
prints the `ufw allow` command). To change it later, edit `advertise` and
`listen` in `[cluster]` of `/etc/peephole/config.toml` and restart
peephole. If the wizard moves the listener to a free port, the advertised
port follows it. A node that cannot be reached at all can run
outbound-only, by hand (see
[Cluster administration](#cluster-administration)).

## nginx

The generated example has:

- a TLS server block for the admin area (the live scan queue needs
  `proxy_buffering off` on `/admin/api/queue`, which the example sets;
  `/login` and `/enroll` are rate limited);
- a catch-all `default_server` on port 80 that sends everything no real site
  claims to the trap. It sets `X-Forwarded-For` to the real peer address, so a
  client cannot spoof it.

With a trap on the machine, a second file, `nginx-stream.example.conf`,
takes port 443 at the TCP level (nginx's `stream` module, `ssl_preread`):

- the admin domain goes to nginx's own TLS server for the admin area, now on
  `127.0.0.1:8444` with `proxy_protocol` (the client address is restored
  with `real_ip_header proxy_protocol`);
- every other name, and connections without one, go untouched to the trap's
  TLS listener (`trap_tls_listen`, `127.0.0.1:8081`) with a PROXY protocol
  header. peephole terminates TLS itself (a self-signed certificate unless
  `trap_tls_cert`/`trap_tls_key` are set; scanners do not check it), so it
  keeps the raw ClientHello and its JA4 fingerprint, and the admin
  certificate is never shown to scanners.

The stream config belongs in nginx's main context, outside `http {}`: the
installer writes it to `/etc/nginx/peephole-stream.conf` and adds an
`include` line for it to `/etc/nginx/nginx.conf`. It needs the stream module
(Debian/Ubuntu: `libnginx-mod-stream`, installed with the automatic setup).
Without a trap, port 443 stays a plain TLS server that refuses unknown names
(`ssl_reject_handshake`, nginx ≥ 1.19.4).

Other HTTPS sites on the same nginx have to move behind the stream config
as well: one map line per name (`shop.example.net 127.0.0.1:8444;`) and, in
their server blocks, `listen 127.0.0.1:8444 ssl proxy_protocol;` with
`set_real_ip_from 127.0.0.1; real_ip_header proxy_protocol;` in place of
`listen 443 ssl`. The automatic setup does not rewrite other sites: when an
enabled site still listens on 443 it leaves nginx alone and prints the
manual steps. It also takes its changes back if nginx refuses to reload.

Both trap listeners answer one request per HTTP/1 connection and keep the
request head as received (header case and order). Behind nginx on port 80
that head is nginx's rewrite; on port 443 it is the client's.

Installs from before the TLS listener keep their config on upgrade, and so
the old 443 setup. To trap HTTPS there, add `trap_tls_listen =
"127.0.0.1:8081"` to `/etc/peephole/config.toml`, generate the two examples
(`PEEPHOLE_ROLES=… PEEPHOLE_DOMAIN=… bash install.sh --nginx-example` and
`--nginx-stream-example`), put them in place as in the manual steps below and
restart peephole.

**Automatic setup** (answer yes, or `PEEPHOLE_NGINX=1`). Offered for
the web role and for a trap behind a proxy on the same machine. Before the
question the installer checks what the setup would stop at (an existing
peephole site, other sites on port 443, a default site that is not the
stock link, packages it may not install, and whether the admin domain's
DNS points at this machine) and lists what it will change; the default is
yes when every check passes. After
peephole is up, the installer installs nginx (and certbot with the web
role), gets a Let's Encrypt certificate for the admin domain (its DNS must
point at the machine and port 80 must be reachable; no contact email is
given), disables the distribution's default site (only
if it is the stock link), enables `/etc/nginx/sites-available/peephole` and,
with a trap, the stream config, checks it with `nginx -t` and reloads. On a machine without IPv6 the `[::]`
listeners are left out. If a step fails, the installer puts back what it
changed and prints the manual steps; the peephole install itself still
succeeds. An existing `/etc/nginx/sites-available/peephole` or
`/etc/nginx/peephole-stream.conf` is never overwritten. Certificates renew through certbot's systemd timer.

**Manual setup**, in the order that works on a stock Debian/Ubuntu nginx:

```sh
certbot certonly --nginx -d peephole.example.net   # while the default site still serves port 80
rm /etc/nginx/sites-enabled/default                # it also claims default_server
cp /etc/peephole/nginx.example.conf /etc/nginx/sites-available/peephole
ln -s ../sites-available/peephole /etc/nginx/sites-enabled/peephole
apt-get install libnginx-mod-stream                # with a trap: the stream module
cp /etc/peephole/nginx-stream.example.conf /etc/nginx/peephole-stream.conf
echo 'include /etc/nginx/peephole-stream.conf;' >> /etc/nginx/nginx.conf
nginx -t && systemctl reload nginx
```

Behind any other reverse proxy (the installer's **remote** answer): send plain HTTP that matches no real site to
`trap_listen` with `X-Forwarded-For` set to the peer address, forward TLS for
unknown names untouched (TCP) to `trap_tls_listen` with a PROXY protocol
header (v1 or v2), and list the proxy in `trusted_proxies`. A trusted peer
that connects to `trap_tls_listen` without a PROXY header, or with one that
names no client (`UNKNOWN`, `LOCAL`), is dropped. In the
admin site's locations, set `X-Forwarded-For` to the peer address: the
per-client rate limits key on it and are off without it. Each `/api/v1`
token also has its own budget, `[limits] api_per_minute` (default 120) and
`api_burst` (default 30); see [API v1](api-v1.md#rate-limit).

## Upgrades

Re-running the installer upgrades in place. It skips when the installed
version already matches (`PEEPHOLE_FORCE=1` reinstalls), validates the
existing config with the new binary, backs up the database
(`/var/lib/peephole/backup-<time>.db`, the two newest are kept), restarts and
waits for `/healthz` (or for systemd to report the service up). If the new
version does not come up, it rolls back the binary, the unit and — when the
new version changed its schema — the database, then checks the old version
is running again. A node with a `[cluster]` section keeps its database (the
older version reads the newer schema): the backup would rewind its signed
log, and what it signed next would contradict what its peers already hold,
which marks it forked. The installer names the backup it kept instead.

0.1.0 starts the schema afresh: it refuses a database written by an earlier
(pre-release) build, and says so in the journal. Stop peephole, move the
database (`database_path`, with its `-wal` and `-shm` files) aside and start
it again; it creates an empty one. In a cluster, do this on every node and
join them again with fresh invites.

The systemd unit is treated like a conffile: if you edited it, it is kept and
the new upstream version is placed beside it as `peephole.service.new`. Keep your own service settings (sandboxing, limits) in a drop-in
(`systemctl edit peephole`), which upgrades never touch. Your config, the
nginx example and the nginx site are never rewritten.

A versioned release is immutable; install one with the installer from the same
tag:

```sh
curl -fsSL https://raw.githubusercontent.com/overcuriousity/peephole/v2026.11.0/install.sh | \
  sudo PEEPHOLE_VERSION=v2026.11.0 bash
```

## Day to day

```sh
systemctl status peephole                         # service status
journalctl -u peephole -f                         # logs (incl. FIDO2 enrollment instructions)
peephole --version                                # installed build and its commit
peephole --help                                   # commands and arguments
peephole check-config /etc/peephole/config.toml   # validate config and nmap; show the built-in rules
peephole settings show|set|reset                  # runtime settings (scan workers, roles)
peephole admin reset-token                        # new one-time admin setup token
peephole admin password [--stdin]                 # set or change the admin password
peephole admin login-method passkey|password|both # how the admin signs in
peephole export -o data.parquet                   # the dataset (--format, --from, --redistributable, --help)
peephole db vacuum                                # shrink the database file (stop the service first)
peephole store recompute-campaigns                # recompute campaigns now and print the report
peephole store campaigns-eval copy.toml           # compare campaign parameters (run on a copy: it writes to the database)
```

Configuration lives in `/etc/peephole/config.toml`; restart after editing
(`systemctl restart peephole`). A key peephole does not know (misspelled,
or from a newer version) is ignored with a warning in the startup log and in
`check-config`, which names it by its full path (`scan.never_scan_directory`). The number of scan workers and the roles
are runtime settings, changed from **Admin → Investigate → Scans** and **Admin → System**
or `peephole settings` without a restart. The rest of the scan pace is
fixed: a scan times out after 30 minutes (levels 4 and 5 after 2 hours), and an
address is scanned again at the same level after 24 hours at the earliest.

**Probes.** `[probe] enabled` (default `true`) lets this node's scanner run
observational probes that admins request; `max_parallel` (default `2`)
bounds how many run at once. A probe reads the open ports of the address's
latest counter-scan — or the well-known ones (22, 80, 443, 8080, 8443)
when there is none — takes at most two minutes, and obeys the same
protected-address rules as scans.

**Bought scans.** The Actions card also sells a counter-scan of level
1–5: level 1 costs the cluster's cheapest scanner offer, each level above
four times the previous. Level 5 runs the `vuln` scripts (minus the ones
that ask third parties) on the top 1000 ports and is sold only here — the
automatic queue never reaches it. The job goes through the normal queue,
paid like any other; a finished scan of the same level less than 24 hours
old is shown instead of selling a new one.

**Signature rules** are built into the binary from [`rules/`](../rules/) at
build time: there is nothing to install or edit on the node, and changing a
rule means changing `rules/*.toml` and building (CI checks every rule loads).
`check-config` and the startup log show the number of rules and the start of
their fingerprint (SHA-256 over the files), which every classified request
stores. Installs from before this change had the rules in
`/etc/peephole/rules` and `rules_dir` in the config: both are now ignored
(peephole logs a warning, `check-config` a note, and the installer says so
once on upgrade). The installer leaves that directory in place; remove it and
the `rules_dir` line when you like. What the rules flag, and how
severity maps to counter-scans: [Detection](detection.md#classification).

**Admin keys and sessions.** The first FIDO2 key is enrolled at `/enroll` with
a one-time setup token from the service log. It is valid for 24 hours; a
restart with neither a key nor a password set prints a new one once it has
expired. Setting a password or enrolling a key ends that automatic token.
`peephole admin reset-token` issues a new one (and voids the old) if it is
lost, or every key is; a token from the shell works even with a password or
keys set. Further keys are enrolled from **Admin → System → Security keys**. Admin
sessions last at most 12 hours and end after an hour without use, on logout,
on the next sign-in, or when the key they signed in with is deleted.

The sign-in method is `passkey` (the default), `password` or `both`, chosen
under **Admin → System → Security keys** or with `peephole admin login-method`. A method that
would leave no way in is refused: `password` needs a password set,
`passkey` an enrolled key, `both` at least one of them. `peephole admin
password` sets or changes the password from the shell (it also turns
`passkey` into `both`), and is the way back in when the password is lost.
Password sessions end when the password changes or the method becomes
`passkey`.

**Dataset.** `peephole export` writes every request with everything known
about it and its IP as Parquet (default), CSV or Timesketch JSON Lines, to
`-o FILE` or stdout; `--from`, `--to`, `--ip`, `--label` and
`--min-severity` narrow it, `--redistributable` leaves out the GeoIP and
API results whose terms forbid passing them on. It reads the database the
running service writes, so it needs no stop. The web interface has the same
export under **Admin → System → Export**. Columns, weights and the two modes:
[docs/dataset.md](dataset.md).

**Blocklist feed.** A web node serves `GET /api/blocklist` on its public
pages: one address (or prefix) per line, requests of severity 3+ in the
last 24 hours by default, with `?hours=`, `?min_severity=` and
`?networks=1`. Recomputed at most once a minute. Exclusions: Tor exits,
addresses a scanner refused as a verified crawler or research scanner
([exempt scanners](detection.md#scanners-we-do-not-counter-scan)), cluster members'
addresses, this node's own addresses (with `scan.own_addresses`, e.g. its
public address behind 1:1 NAT) and `scan.never_scan`. For nginx:

```sh
curl -fsS https://<your-domain>/api/blocklist | grep -v '^#' | sed 's/.*/deny &;/' > /etc/nginx/blocklist.conf \
  && nginx -t && systemctl reload nginx
```

**Database.** It maintains itself: expired sessions are removed, query
statistics refreshed and freed pages handed back to the file system daily.
Databases created before that feature hand pages back only after a one-time
`systemctl stop peephole && peephole db vacuum && systemctl start peephole`
(needs free disk space of about the database's size). Everything is kept by
default; `retention_days = N` (top level, at least 7) keeps only the last N
days on this node: a standalone node deletes older requests and scan results,
a cluster node drops its old copies and history (see
[Retention windows](protocol.md#retention-windows)).

Never delete rows in the database by hand; delete in the admin area or set
`retention_days`. A cluster node keeps its own requests, fingerprints and
scan results only as rows and serves its log from them, so a row deleted by
hand leaves an entry nobody can serve, and members that join later stop
there. Within an hour the node writes such entries off as deleted (warning
"own log entries had lost their rows"): the cluster then deletes those
records everywhere, and new members sync past them.

**Admin area.** Request search and inspection (with the same IP's and the
same JA4's other requests), a live feed of new requests, analytics (top
paths, user agents, JA4, methods, open ports, products, OS guesses, abuse
scores; every row opens the matching requests or IPs), a search box for
IPs, networks, AS numbers, requests, paths and fingerprints, per-IP pages
with every enrichment result and counter-scan, the scan pace with the live
queue and every finished job, a "needs attention" list on Now, a
Links area (every browser fingerprint, SSH host key, TLS certificate, JA4,
JA4H, HASSH and JA4X, filterable, each with a graph of the IPs it was seen
on and what else links them), canary reuse, the false-positive inbox,
deletion (standalone nodes only) and the dataset export.

The Campaigns area (`/admin/evidence/campaigns`) lists the groups of source IPs the
hourly recompute tied together: by a shared SSH host key, TLS certificate,
browser fingerprint or canary (hard edges), or by near-identical sets of
path shapes (soft edges; a shared JA4 and JA4H only lowers the bar for one,
never forms an edge alone). Since clustering v2 a soft edge also weighs the
order: two IPs that first asked for their shared rare shapes in the same
order count like a JA4 and JA4H match, and an edge's reason then ends in
"order agrees". Two groups of two or more IPs merge only on two soft edges
between them, so one look-alike pair no longer chains two campaigns into
one. Since clustering v3 a stager, SSH key or uploaded file two addresses
name is a claimed edge. Joiners only group IPs with no campaign of their own
and never merge or change a campaign: an edge touching one is listed as "not
merged", and the chain shows the link across campaigns. Filter by country, ASN, minimum size and
period. Below the list are the excluded values (a hard value or a file on more
than 50 IPs is shared infrastructure, not one operator; an address counts for 16
joiner values, those another address names first, then the newest, and one
with more than 16 shared values is listed here too) and when the last pass ran
and how long it took. A campaign's page shows its members, every evidence
edge with the reason, the members' requests per day and the path shapes most
of them asked for, with how many IPs of the whole dataset asked for each.
An IP page shows "member of campaign #N" for a member. The area is
read-only: a campaign is computed from the stored rows on each node, and
`peephole store recompute-campaigns` runs a pass at once. Its report counts
campaigns, members and edges by kind, then one line `withheld soft edges N,
vetoed pairs M, order known for O of C candidate pairs`: the soft edges the
two-edge rule held back, the pairs dropped for a reversed order (none under
the default parameters), and how many candidate pairs had enough shared
shapes for an order to count.

**New paths and exploit waves.** `/admin/evidence/paths` ("New paths") lists the path
shapes this node has seen, newest first: the shape, when it was first and
last seen, how many distinct IPs asked for it, whether a rule matched it,
its wave and the campaigns of the IPs that asked (`?since=24h|7d|30d|all`,
default `7d`; `?unknown=1` keeps only the shapes no rule knows). First seen
means first seen on this node: with `retention_days` set, or on a node that
joined late, it is at best the start of the kept window, and the page says
so. A shape no rule knows that `[waves] min_ips` distinct IPs (default 10)
ask for within `[waves] window_minutes` (default 60) is an exploit wave;
detection runs every 5 minutes on every node and fires once per shape. The
live feed badges a request whose shape is new or part of a wave, and a
campaign's page names the waves its members started. To be told, set
`[notify]`: `url` (https, or http to a loopback or private address), `kind`
(`webhook` for a JSON POST, `ntfy` for a text push) and an optional bearer
`token`. One push per pass carries at most 10 waves, with three attempts
each, no redirects and a 10 s timeout; without `[notify]` peephole makes no
outbound connection for it. The push contains the shape text, which is
request content: send it only to a destination you control. The public
dashboard and `/api/stats` show only the count of new shapes
(`new_shapes`), never a path.

### Public pages are delayed

The public dashboard, the IP directory, IP pages, `/api/stats`, `/api/map` and
`/api/blocklist` show a request only after `[public] delay_minutes` plus
a random 0 to `jitter_minutes` (5 + 0–5 min by default), counted from when
this node stored it. Someone probing an address and watching the dashboard can't
tell from the timing whether it was one of yours. Signed-in admins see
everything at once; the live feed is on the admin Now page. A changed delay
applies to requests stored after the restart. Setting both to 0 publishes
at once (logged as a warning).

### Tarpit and decoy streams

Both hold a connection open and take a place from a pool, in `[trap]`:

| Setting | Default | Meaning |
|---|---|---|
| `tarpit_pool`, `tarpit_per_source`, `tarpit_hold_secs` | 256, 8, 600 | slow 200s for sources that reached severity 4; `tarpit_pool = 0` turns it off |
| `mcp_sse_pool` | 64 | legacy MCP HTTP+SSE streams (`GET /sse`) held at once, in a pool of their own; 0 = none |
| `mcp_sse_per_source` | 2 | ...from one source (IPv6 by /64) |
| `mcp_sse_hold_secs` | 300 | longest a stream is held (it also ends after 120 s without a message) |

A full pool answers with the trap 404. The AI decoy routes (MCP, LLM
gateway) skip the tarpit.

### What your node presents as

The trap presents as one of five products: `wordpress`, `fortinet`,
`gpu-box`, `gitlab`, `exchange-owa`. Nothing to configure: the node key
picks one for the bare IP and every Host that is not a public DNS name,
and each public DNS name the node is reached by gets its own, fixed for
that key and name. Admin → Network → a member shows its IP persona; each
request shows the one it was answered as. A standalone node has no key
and presents as the same persona as every other standalone node. A new
node key (rejoining as a new node) changes the personas; rows keep the
one they were answered as.

A persona changes the banner only. `GET /` answers with a generic page of
that product (a blog front page, a VPN portal logon, a chat UI sign-in, a
code host sign-in, a webmail logon) that carries the page token like the
404 page; every trap response carries its `Server` header (`Apache/2.4.62
(Debian)`, none for `fortinet`, `uvicorn`, `nginx`, `Microsoft-IIS/10.0`
with `X-Powered-By: ASP.NET`); the AI decoys' identity leans toward the
product. Every decoy answers under every persona: a `fortinet` host still
serves `wp-login.php`, so the personas stay comparable.

### A file dropped on the trap

When a bot uploads a file (a `PUT`, a WordPress plugin, theme or media
upload, a script form), the trap tells it where the file landed and keeps
the bytes, once per SHA-256, within the bounds below. To get a webshell's
exact bytes onto your disk:

1. **Admin → Traps → Uploads** (`/admin/traps/uploads`) lists every
   upload, newest first: time, IP, kind, the file name the client sent,
   the type sniffed from the first bytes, size, SHA-256, where it was told
   it landed (*Answered at*), and *Content*. The IP links to the address
   page; its uploads are `/admin/traps/uploads?ip=<ip>`. The hash links
   to every upload of the same content, `/admin/traps/uploads?sha256=<hex>`.
2. The time opens the upload (`/admin/traps/uploads/{uid}`): the same
   fields, a link to the request that carried it, and *Content*.
3. **Download zip** (`zip` in the list) fetches
   `/admin/traps/uploads/{uid}/content.zip`, saved as `<sha256>.zip`. It
   holds one entry, `<sha256>.bin`, never the client's file name. The zip
   password is `infected`. That is a handling convention, as malware is
   usually shared: it keeps antivirus from quarantining the file and stops
   a double-click from running it. It is **not** protection (ZipCrypto is
   weak). Each download is logged with the admin's label, the hash and the
   uid (`admin: upload content exported`).

```sh
unzip -P infected <sha256>.zip && sha256sum <sha256>.bin   # must print <sha256>
```

Handle the `.bin` as live malware: open it in an isolated analysis VM, never
on the node. Text uploads (`sniffed_type` `text` or `php`, and printable) are
parsed statically and shown escaped on their admin page, as the body X-ray;
nothing in them is run, fetched or resolved. Binaries are never parsed,
rendered or unpacked: the zip is their only way out. Nothing is served back on
the trap. The `/api/v1` upload endpoints, the dossiers and the dataset export
carry upload metadata and the pieces found, never the text. Only the upload
store reads the stored bytes (`upload_blobs`).

**Keys in a request body.** The X-ray masks a private key it recognises by
its `BEGIN` marker, in its panes and in the chain and `xray` objects. Two
things it does not cover:

- A request dossier's `body_text` and `body_b64` are the raw body. A key the
  request carried is in them in full, so check a dossier before it leaves
  the node.
- A key written line by line (one `echo` per line, say) has no marker. It is
  not masked anywhere and its lines show as text.

**Sandbox results.** The node never fetches a payload. After you run one in
an external sandbox, open the stager or file page (Evidence, Links) and use
*Add result* with the SHA-256 (64 hex digits), family (64 characters), sandbox
URL and note (2,000 characters each). The result fills the Payload stage of
the whole chain, marked external. The URL is kept and shown as defanged text,
never a link. Results stay on the node that holds them: they are not
replicated or exported, and survive a recompute. A page whose sightings are
gone still shows its results.

**When the bytes are not there.** If there is no button, *Content* reads
`content not held` followed by the reason (on the list, hover over it):

| `content_state` | Why |
|---|---|
| `held` | Stored; the zip is there. |
| `dropped_rate` | The source sent more than `uploads.per_source` content-bearing uploads in the hour. |
| `dropped_budget` | This origin's `uploads.daily_mb` for the UTC day is spent. |
| `dropped_ceiling` | All stored content has reached `uploads.store_max_mb`. |
| `dropped_disk` | Free disk would fall below `uploads.min_free_mb`. |
| `dropped_mismatch` | Replicated bytes did not hash to the signed SHA-256. |
| `too_big` | Replicated bytes larger than 1 MiB (an origin never sends more). |
| `not_received` | Another node held it but did not send it here (it already had the hash, or a relay did not have it). |

A node keeps at most the first 1 MiB of one upload. *Size* is the full size
received; past 1 MiB the upload is marked `truncated` ("the first 1 MiB
kept"), and the SHA-256 and the zip cover the kept bytes only. The row and
its metadata are written whatever the state. If the same content is held
from another upload, the button appears even on a row that says dropped.

The bounds are runtime settings (`peephole settings set KEY VALUE`; the
Status page shows how much is held of the ceiling):

| Key | Default | |
|---|---|---|
| `uploads.enabled` | `true` | The upload sink. When off, uploads are recorded as plain requests and nothing answers as a webshell. |
| `uploads.per_source` | `6` | Content-bearing uploads per source (IPv6 by /64) per hour. |
| `uploads.daily_mb` | `32` | New content per origin per UTC day, in MiB. |
| `uploads.store_max_mb` | `1024` | All stored content, in MiB. |
| `uploads.min_free_mb` | `2048` | No new content below this much free disk, in MiB. |

**What it did next.** The upload page's *Timeline* lists the requests this
node answered at the path the upload was reported at (or under it, for a
folder) after the upload, up to the first 500. Their *Answer* is `webshell`:
the trap replies with a canned answer to a few commands, otherwise an empty
`200`, and never runs or reads the uploaded file. Each request opens on its
own page; a `webshell` request shows the command line it sent (from the
query or a form body), linked to every request that sent the same command.
A path the trap answers itself (`/`, a decoy) keeps its own answer: the
upload is recorded and told it landed, and nothing else changes there.

A file sent to the WP File Manager connector
(`.../wp-file-manager/lib/php/connector.minimal.php`) is answered at
`/wp-content/plugins/wp-file-manager/lib/files/<name>`, where the attack tool
looks for it; other upload scripts answer at `/uploads/<name>`. Requests that
still found nothing (the same address, a path ending in the file's name, a
`404`, within 60 seconds after the upload) are listed by path under
Evidence, Chains, *Dead ends*.

## Cluster administration

The installer writes a `[cluster]` section on every node (see
[`deploy/config.example.toml`](../deploy/config.example.toml)): a name, the
listener and the `advertise` address other members dial, whose port must be
reachable from the internet. A node without an invite runs alone until it
joins; a running node picks a join up without a restart.

```sh
peephole cluster id                       # this node's key
peephole cluster invite --label friends   # on a member: a reusable invite (a week, 10 uses)
peephole cluster invites                  # list them; invite-revoke <id> closes one
peephole cluster join <token>             # on the new node; or Admin → Network → Access
peephole cluster members                  # who is in, and their standing
peephole cluster agreement <node>         # its requests our rules classify differently
peephole cluster block <node>             # this node ignores a peer (unblock undoes it)
peephole cluster block --subtree <node>   # ... and every node it admitted, transitively
peephole cluster purge <node>             # delete a blocked peer's data here, stop relaying it
peephole cluster leave                    # this node leaves; it keeps its data
peephole owner new                        # an ownership key for your nodes; this node keeps it
peephole owner claim                      # on each other node of yours: reads the key from standard input (alias: adopt)
peephole owner show                       # this node's owner and the nodes that share it
peephole owner forget-key [--force]       # this node no longer keeps the key; it stays owned
peephole owner release                    # this node has no owner afterwards
peephole credits                          # this node's credits, by day
peephole credits log [--days N]           # earned, spent, sent, received, sold per day and good (up to 7 days)
peephole credits members                  # every member's balance and whether it earns here
peephole credits uptime                  # members' reported hours up, 7 days
peephole credits send <node> <amount>     # send credits to a member
```

`peephole cluster join <token>` or Admin → Network → Access joins with an invite
from a member. How membership, invites and blocking work:
[Membership and trust](protocol.md#membership-and-trust). What the credits
commands count: [Credits](protocol.md#credits).

**Clocks.** Run NTP on every node: cooldowns and the 30-day prune compare
timestamps written by different nodes, and entries dated more than 5
minutes ahead of a node's clock wait there until it catches up. The Members
table's Issues column flags clock differences.

**Outbound-only.** For a node nobody can reach (no public address, no port
forwarding): delete `advertise` and set `listen` to loopback
(`127.0.0.1:7443`) in `[cluster]`, then restart peephole. What such a node
can and cannot do: [Relays and outbound-only nodes](protocol.md#relays-and-outbound-only-nodes).

**Ownership.** To manage several of your own nodes together:

1. On your first node, create the key: `peephole owner new`, or Cluster ›
   Ownership › "Your first node?". The key is shown once. That node keeps
   it, which makes it a managing node.
2. On each other node of yours, claim it there: `peephole owner claim`
   (reads the key from standard input, so it stays out of the shell
   history), or Network › Ownership › "Already have a key?". A node cannot
   be claimed from another one: whoever claims it needs its admin site or
   shell. Pass `--keep` (or tick "Also manage my other nodes from here") to
   make it a managing node too.
3. From a managing node, change a sibling's scan workers and roles, block,
   unblock and purge peers there, revoke its invites, have it leave, or
   release it. Each node lists the commands it received under Cluster ›
   Ownership.
4. If the key leaks, rotate it on a managing node (Network › Ownership).
   `peephole owner forget-key` makes a node stop keeping the key (it stays
   owned); `peephole owner release` leaves it without an owner.

What the key can and cannot do, rotation in detail and what relaying
members see: [Ownership](protocol.md#ownership).

**Logs.** In the journal (`journalctl -u peephole`), each peer that exchanged
anything gets one `cluster traffic in the last minute` line: sync rounds
(and how many failed), entries received and applied, entries sent, each
by kind (`12 (request 10, scan_job 2)`). Peers becoming reachable or
unreachable are logged as they happen. `RUST_LOG=peephole=debug` (in a
drop-in, `systemctl edit peephole`) adds a line per sync round.

## Building and releases

Requires Rust 1.94 or newer (`rust-version` in `Cargo.toml`):

```sh
cargo test
cargo build --release
```

The world map is a generated asset; see
[`assets/README.md`](../assets/README.md) for provenance and how to regenerate
it.

Every push to `master` runs CI: fmt, clippy, tests, cargo-deny, the MSRV
build, release builds for x86_64 and aarch64, the deploy-file checks and an
installer smoke test in a container. Only when all of it passes are the
binaries attested and published to the rolling
[`latest` prerelease](https://github.com/overcuriousity/peephole/releases/tag/latest),
whose files are replaced in place. Pushing a tag `v<version>` publishes an
immutable release the same way; the tag must equal the `version` in
`Cargo.toml` and the newest release heading in `CHANGELOG.md`
(`v2026.11.0` for `version = "2026.11.0"` and `## [2026.11.0] - <date>`),
which CI checks. Verify a download with
`gh attestation verify <tarball> --repo overcuriousity/peephole`.

### Dependencies

Heavy dependencies are built with only the features the code uses: `arrow`
without its defaults (no arrow-csv or arrow-json; `parquet` does the file
I/O), `sqlx` without `any`, `migrate` and the query macros (the
schema in `src/store/migrations` is applied by our own code), `parquet`,
`rcgen`, `qrcode`, `rustix` and `zip` with an explicit feature list.

**One TLS crypto provider.** rustls, tokio-rustls, reqwest, rcgen and
x509-parser all use aws-lc-rs. `ring` and `quinn` appear in `Cargo.lock`
only because the lockfile records optional dependencies (reqwest's HTTP/3,
quinn-proto's ring backend); neither is compiled:
`cargo tree -i ring --target all` prints nothing. OpenSSL is linked for
webauthn-rs (its signature and attestation checks), not for TLS; removing it means replacing
webauthn-rs.

**Duplicate versions that remain** (`cargo tree -d --target
x86_64-unknown-linux-gnu`), none of them from a dependency we could bump:

| Crate | Versions | Why both |
|---|---|---|
| x509-parser, der-parser, asn1-rs, asn1-rs-derive, oid-registry, synstructure 0.13 | 0.16 / 0.18 and their stacks | webauthn-rs 0.5 (latest stable) pins x509-parser 0.16; rcgen 0.14 and our code use 0.18. |
| thiserror, thiserror-impl | 1 / 2 | 1 from webauthn-rs and x509-parser 0.16. |
| base64 | 0.21 / 0.22 / 0.23 | 0.21 webauthn-rs; 0.22 cookie (axum-extra) and sqlx-core; 0.23 the rest. |
| rand, rand_core, rand_chacha, getrandom | rand 0.8 / 0.9 / 0.10 | 0.8 cookie (signed cookies via axum-extra), 0.9 webauthn-rs, 0.10 ours; getrandom 0.2/0.3 follow rand_core 0.6/0.9 (0.3 also tempfile, ahash). |
| sha2, digest, block-buffer, crypto-common, cpufeatures | 0.10 / 0.11 line | ours (sha2, md-5) are on 0.11; cookie, sqlx-core and argon2 0.5 are on 0.10. Downgrading ours would only move us back a line upstream is leaving; argon2 0.6 is a breaking release on the password path and would not remove 0.10 (cookie, sqlx still use it). |
| hashbrown | 0.16 / 0.17 | 0.16 sqlx-core (hashlink). |
| atoi | 2 / 3 | 2 sqlx-sqlite, 3 arrow-cast. |
| num-bigint | 0.4 / 0.5 | 0.4 der-parser (x509), 0.5 arrow/parquet. |
| untrusted | 0.7 / 0.9 | 0.7 aws-lc-rs, 0.9 rustls-webpki. |
| bitflags | 1 / 2 | 1 webauthn-authenticator-rs (tests only). |
| syn | 2 / 3 | proc-macro crates (build time only) on both majors. |

CI's cargo-deny reports duplicates as warnings (`deny.toml`,
`multiple-versions = "warn"`); recheck this list when bumping webauthn-rs,
axum-extra or sqlx.

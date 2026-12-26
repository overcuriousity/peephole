# Airgapped install

Running a peephole node on a machine with no internet access, as far as
peephole supports it today. A trap on an isolated network sees only that
network's traffic; the intel sources below that live on the internet stay
empty, and everything else works.

Not yet available: `install.sh --archive` (an installer that never uses the
network) and offline bundles with `SHA256SUMS` and vendored source. Until
then, use the steps below.

## What to carry across

From the [release page](https://github.com/overcuriousity/peephole/releases)
(a `vYYYY.M.N` release, or the rolling `latest`), on a connected machine:

| File | Purpose |
|---|---|
| `peephole-x86_64-unknown-linux-gnu.tar.gz` (or `aarch64-…`) | binary, `install.sh`, `deploy/` (systemd unit, example config, nginx examples), `NOTICE`, `THIRD-PARTY-LICENSES`, `VERSION` |
| `….tar.gz.sha256` | its checksum |
| `peephole-provenance.sigstore.json` | build provenance, checked on the connected machine |

Check them before carrying them across:

```sh
sha256sum -c peephole-x86_64-unknown-linux-gnu.tar.gz.sha256
gh attestation verify peephole-x86_64-unknown-linux-gnu.tar.gz --repo overcuriousity/peephole
```

The binary is linked against glibc ≥ 2.35 and OpenSSL 3 (`libssl3`): Debian
12, Ubuntu 22.04 or newer. Packages it needs at run time, from your local
mirror or install media: `nmap` (scanner role), `sqlite3` (installer
backups), `ca-certificates`, `curl` (installer), and `nginx` with
`libnginx-mod-stream` if nginx goes in front.

## Install by hand

As root, with the tarball unpacked to `peephole-<target>/`:

```sh
install -d -m 0750 /etc/peephole
install -d -m 0700 /var/lib/peephole
install -m 0755 peephole-<target>/peephole /usr/local/bin/peephole
install -m 0600 peephole-<target>/deploy/config.example.toml /etc/peephole/config.toml
install -m 0644 peephole-<target>/deploy/peephole.service /etc/systemd/system/peephole.service
$EDITOR /etc/peephole/config.toml          # roles, listeners, [webauthn]; drop [maxmind]
peephole check-config /etc/peephole/config.toml
systemctl daemon-reload && systemctl enable --now peephole
journalctl -u peephole                     # the one-time admin setup token
```

The unit runs peephole as root with a reduced capability set (nmap needs
raw sockets). Every config key is annotated in the example config. Without a
`[cluster]` section the node runs standalone.

Or let the installer do it from a local directory: it downloads with `curl`,
which reads `file://` URLs. Install the packages above first, then:

```sh
mkdir /root/peephole-release && cp peephole-<target>.tar.gz* /root/peephole-release/
sudo BASE_URL=file:///root/peephole-release PEEPHOLE_SKIP_APT=1 PEEPHOLE_VERIFY=0 \
     PEEPHOLE_NGINX=0 bash peephole-<target>/install.sh
```

`PEEPHOLE_SKIP_APT=1` skips `apt-get`, `PEEPHOLE_VERIFY=0` the provenance
check (verify on the connected machine instead), `PEEPHOLE_NGINX=0` the
automatic nginx setup (it asks Let's Encrypt for a certificate). Leave the
MaxMind and API key questions empty.

## TLS behind nginx

peephole's admin site listens on `127.0.0.1:8443` (plain http) and nginx
serves https in front of it. Passkeys (WebAuthn) need https, and
`[webauthn] origin` must be an `https://` URL.

- A certificate from your local CA: best, browsers trust it once the CA is
  installed on each client.
- A self-signed certificate: browsers warn until each client trusts it.

```sh
openssl req -x509 -newkey rsa:3072 -sha256 -days 825 -nodes \
  -keyout /etc/ssl/private/peephole.lan.key -out /etc/ssl/certs/peephole.lan.pem \
  -subj "/CN=peephole.lan" -addext "subjectAltName=DNS:peephole.lan"
```

Generate the site for your roles and domain, point it at the certificate
and enable it:

```sh
PEEPHOLE_ROLES=listener,web PEEPHOLE_DOMAIN=peephole.lan PEEPHOLE_FRONT=local \
  bash peephole-<target>/install.sh --nginx-example > /etc/nginx/sites-available/peephole
# replace the /etc/letsencrypt/live/... paths with your certificate and key
ln -s ../sites-available/peephole /etc/nginx/sites-enabled/peephole
nginx -t && systemctl reload nginx
```

With a trap on the same machine, add the stream config as well
(`--nginx-stream-example`, see [Operations › nginx](docs/operations.md#nginx)).
In `/etc/peephole/config.toml`, `rp_id = "peephole.lan"` and
`origin = "https://peephole.lan"`.

## Plain http

Supported only as a fallback. Set `[webauthn] secure_cookies = false` and
reach the admin site over http (through nginx, or `admin_listen` on a LAN
address). What that implies:

- The session cookie loses its `Secure` flag and `__Host-` prefix, and travels
  in clear text: anyone on the path can take over a signed-in session.
- Browsers offer passkeys only in a secure context (https, or `localhost`):
  sign in with a password (`peephole admin password`, then
  `peephole admin login-method password`).
- `origin` must still be an `https://` URL; the config is refused otherwise.

## Build from source offline

On a connected machine, in a checkout of the release tag:

```sh
cargo vendor > vendor-config.toml           # writes vendor/ and the source replacement
mkdir -p .cargo && mv vendor-config.toml .cargo/config.toml
tar -czf peephole-src-vendored.tar.gz --exclude=target .
```

On the offline machine (Rust ≥ the `rust-version` in `Cargo.toml`, a C
toolchain, `pkg-config`, `libssl-dev`):

```sh
cargo build --release --locked --offline
```

Fonts, the world map, the signature rules and the X4BNet ASN list are in the
source tree and built into the binary. `PEEPHOLE_VERSION` names the build
(`peephole --version`; `dev` when unset).

## Offline data

| Data | Without internet | What to do |
|---|---|---|
| GeoLite2 City and ASN | no download; GeoIP enrichment is off | copy `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb` into `/var/lib/peephole/` and restart; leave `[maxmind]` out so nothing tries to refresh them |
| nmap | none from peephole; it is a system package | install it from your mirror; only the scanner role needs it |
| Signature rules, X4BNet ASN list | built in | nothing (the ASN list's daily refresh fails and the built-in snapshot stays) |

## What reaches the internet by default

Each of these retries with backoff and logs a warning when it fails; the
node keeps running.

| Feature | Destination | When | Offline effect |
|---|---|---|---|
| Tor exit list | `check.torproject.org` | at start, then daily | no Tor exits known; with `[scan] tor_unknown = "defer"` (default) scans of addresses are held `tor_wait_hours`, then refused. Set `tor_unknown = "scan"` on an isolated network |
| Tor relay index | `onionoo.torproject.org` | daily | none beyond the above |
| X4BNet datacenter ASN list | `raw.githubusercontent.com` | at start, then daily | the built-in snapshot is used |
| RDAP bootstrap and lookups | `data.iana.org`, the regional registries | weekly, and per new address | no network owner or abuse contact on IP pages |
| Reverse DNS | the system resolver | per new address (`[enrichment] reverse_dns`, default on) | no host names; set `reverse_dns = false` to stop the lookups |
| GeoLite2 | `download.maxmind.com` | hourly check, only with `[maxmind]` | see Offline data |
| AbuseIPDB, Shodan, InternetDB | their APIs | only when their section is present | leave the sections out |
| Notifications | `[notify] url` | only when configured | point it at a local ntfy or webhook |
| Cluster | other members' `advertise` addresses | only in a cluster | members must reach each other |

There is no switch yet that turns all intel refreshes off at once; on an
isolated network the failing ones above only cost log lines.

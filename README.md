AutoProxy
=========

Auto choose proxy or not by rules.

* TCP connections are automatically proxied or directly connected according to the rules.
* UDP packets are sent directly to the destination address or via a proxy, based on matching rules for the destination address.
* DNS server, according to the rules, directly resolves to the upstream DNS or goes through a proxy to resolve to the upstream DNS.
* Hosts entries can override DNS answers and force TCP domain connections to use a fixed IP directly.

Usage
-----

For a new static-only config:

```bash
./autoproxy --config config/autoproxy.toml
```

The first start creates an empty `data/autoproxy.db` (relative to the config
file unless `admin.data_dir` is set). Dynamic rules, domain sets, hosts and
MMDB references live in that database.

Migrating a v1 config (`rules` / `domain_sets` / `hosts_ipv4` / `mmdb` in TOML
or text files):

```bash
./autoproxy migrate --config config/autoproxy.toml
./autoproxy check   --config config/autoproxy.toml
./autoproxy --config config/autoproxy.toml
```

Backups:

```bash
./autoproxy backup --config config/autoproxy.toml
./autoproxy backup --config config/autoproxy.toml --output backup.db
```

The backup command writes a consistent SQLite copy with `VACUUM INTO`. Copy the
static `autoproxy.toml` and `data/mmdb/` alongside it for a complete backup. To
restore, stop the service, replace `autoproxy.db` and the MMDB directory, then
start it again.

`migrate` writes `autoproxy.db`, copies MMDB files to `data/mmdb/`, and rewrites
the TOML to static-only, keeping `autoproxy.toml.bak`. Do not run it against a
live v1 config until you are ready to switch to the new binary.

Static configuration
--------------------

The TOML file only contains settings that require a restart:

* `listen`: local HTTP/SOCKS5 listeners.
* `proxy` and `proxy_groups`: upstream HTTP/SOCKS5 groups.
* `dns`: listener and upstream DNS servers.
* `admin`: Admin API listener/data directory/CORS settings.
* `otel`: optional OTLP/HTTP metrics.

Dynamic configuration
---------------------

Rules, domain sets, hosts and MMDB references are stored in SQLite and are
managed by the Admin API/Web UI. Text files are import/export and migration
inputs, not runtime configuration.

Admin API
---------

`[admin]` enables an HTTP API with no authentication; keep it on loopback or
put it behind a trusted reverse proxy/firewall.

```text
GET  /healthz
GET  /readyz
GET  /api/v1/meta
GET  /api/v1/status
GET  /api/v1/static-config
GET  /api/v1/state

GET    /api/v1/rules
POST   /api/v1/rules
GET    /api/v1/rules/{id}
PUT    /api/v1/rules/{id}
DELETE /api/v1/rules/{id}
POST   /api/v1/rules/reorder
POST   /api/v1/decide

GET    /api/v1/domain-sets
POST   /api/v1/domain-sets
GET    /api/v1/domain-sets/{name}
PUT    /api/v1/domain-sets/{name}
DELETE /api/v1/domain-sets/{name}
GET    /api/v1/domain-sets/{name}/entries
POST   /api/v1/domain-sets/{name}/entries
DELETE /api/v1/domain-sets/{name}/entries/{domain}
POST   /api/v1/domain-sets/{name}/import?mode=replace|append&strict=true|false
GET    /api/v1/domain-sets/{name}/export

GET    /api/v1/hosts
PUT    /api/v1/hosts
PUT    /api/v1/hosts/{domain}
DELETE /api/v1/hosts/{domain}
POST   /api/v1/hosts/import?mode=replace|append&strict=true|false
GET    /api/v1/hosts/export

GET    /api/v1/mmdb-sets
POST   /api/v1/mmdb-sets/{name}/upload
GET    /api/v1/mmdb-sets/{name}/download
DELETE /api/v1/mmdb-sets/{name}
```

Rule, domain-set, hosts and MMDB writes use `ETag`/`X-Config-Revision` and
accept `If-Match` for optimistic concurrency. Validation failures return `422`
with field `errors`; a stale revision returns `412`. Text imports accept up to
64 MB and default to `strict=true`, rejecting the whole import if any line is
invalid. MMDB uploads use `application/octet-stream` and accept up to 256 MB.
The OpenAPI document is available at `GET /api/v1/openapi.json` and in
[`docs/openapi.json`](docs/openapi.json). Configure `cors_origins` when the Web
page is served from another origin.

Proxy groups
------------

`proxy` is the default group. Additional named groups can be configured with
`[proxy_groups.<name>]`; every group needs both an HTTP and a SOCKS5 address:

```toml
proxy = { http = "127.0.0.1:18080", socks5 = "127.0.0.1:11080" }

[proxy_groups.us]
http = "127.0.0.1:28080"
socks5 = "127.0.0.1:21080"
```

Dynamic rules reference a group by name. A rule without `group` uses the
default group; `group` is only valid with `rule = "Proxy"`. The name `default`
is reserved for the `proxy` section. Keep `[proxy_groups.*]` table headers after
every top-level key, because in TOML the keys that follow a table header belong
to that table.

HTTP and SOCKS5 TCP connections follow the rule's group. DNS queries and
SOCKS5 UDP currently keep using the default group's SOCKS5 address.

Domain sets, hosts and GeoIP
----------------------------

* `DomainSuffixSet` rules reference a named domain set. Entries are plain
  suffixes, one per line; empty lines and lines starting with `#` are ignored.
* Hosts entries are `domain -> IPv4/IPv6` mappings and take precedence over
  rules for DNS answers and TCP connections.
* `GeoIp` rules reference a named MMDB set. Get `Country.mmdb` from
  [P3TERX/GeoLite.mmdb](https://github.com/P3TERX/GeoLite.mmdb).

These are imported from v1 text files by `autoproxy migrate` and are managed
through the Admin API afterwards.

Some well-known domain lists:

* Anti-AD domains: [anti-ad-domains.txt](https://github.com/privacy-protection-tools/anti-AD/blob/master/anti-ad-domains.txt)
* CN domains: [cn-domains.txt](https://gist.github.com/aofei/aa9880b4fb6100448ee9576e3f215054)
* Other domains (apple/google): [dnsmasq-china-list](https://github.com/felixonmars/dnsmasq-china-list), with some conversion required.

Work with stunnel and gatewaysocks
----------------------------------

* [stunnel](https://github.com/airtrack/stunnel)
* [gatewaysocks](https://github.com/airtrack/gatewaysocks)

```
    ----------------                 -------------                        -------------
    |              |                 |           |                        |           |
    | gatewaysocks | --- TCP/UDP --> | autoproxy | ------- TCP/UDP -----> |  stunnel  |
    |              |                 |           |    |                   |           |
    ----------------                 -------------    |                   -------------
           ^                               ^          |
           |                               |          |                   -------------
           |                               |          |                   |           |
           |                               |          |--- TCP/UDP -----> |  direct   |
           |                               |                              |           |
           |                               |                              -------------
    -----------------             ------------------
    |    devices    |             |   set system   |
    |  in the same  |             | proxy settings |
    |    router     |             |  to autoproxy  |
    -----------------             ------------------
```

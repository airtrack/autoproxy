# autoproxy Dynamic Configuration Management Design (v2)

> Status: Implemented.
>
> v2 narrows the scope to: **no auth; hot-reload only `rules` / `domain_sets` / `mmdb` / `hosts`; static configuration stays in TOML; dynamic data lives in SQLite; text files are used only for import/export and migration.**
>
> Bearer auth, hot-reloading of `proxy_groups` / DNS / listeners, JSON state files, and text files as runtime sources from the v1 design are deprecated.

## 1. Scope and Decisions

### 1.1 Goals

Embed an Admin API inside the service so a separate Web project can manage:

- `rules`: rule order and definitions;
- `domain_sets`: domain suffix sets and their entries;
- `mmdb`: GeoIP database files;
- `hosts`: domain-to-IP overrides.

These four categories hot-reload without restarting the process; all other configuration remains static.

### 1.2 Non-Goals

- No auth. The API is intended only for trusted internal networks and binds to loopback by default; binding to a non-loopback address emits a clear warning at startup.
- No API modifications for listen addresses, `proxy_groups`, DNS upstreams, OTel, or logging. Edit `autoproxy.toml` and restart for those.
- No listener hot-rebinding, no static configuration reloading, and no `SIGHUP`.
- No changes to existing routing semantics: `GeoIp` still runs only on the async chain and does not affect DNS; DNS and SOCKS5 UDP continue to use the default proxy group.
- No multi-instance / cluster synchronization.

### 1.3 Target Layout

```text
config/autoproxy.toml      # Static config: human-authored, commented, restart on change
data/autoproxy.db          # Dynamic config: SQLite, single source of truth
data/mmdb/<sha256>.mmdb    # MMDB binary files; DB stores references only
```

Text files are no longer runtime configuration sources and are used only for:

- migrating from legacy configs;
- importing large domain lists;
- exporting small lists for inspection or backup in an editor;
- exchanging data with external scripts.

### 1.4 Why SQLite

Current domain list sizes in practice:

| File | Lines | Size |
| --- | ---: | ---: |
| anti-ad-domains.txt | 112,355 | 2.16 MB |
| cn-domains.txt | 116,845 | 1.47 MB |
| apple-china-domains.txt | 168 | 4.1 KB |
| google-china-domains.txt | 144 | 3.2 KB |
| proxy-domains.txt | 3 | 63 B |
| us-domains.txt | 7 | 169 B |
| **Total** | **229,522** | **3.64 MB** |

The workload is mixed:

- bulk import/replace of two large lists;
- occasional additions/deletions on any list;
- manual maintenance of several small lists in the Web UI.

Comparison:

| Operation | TOML + text files | Single JSON state | SQLite |
| --- | --- | --- | --- |
| Import 112k lines | Write one 2.1 MB file | Rewrite ~5–6 MB JSON | Bulk insert in one transaction |
| Edit a few entries in a large list | Rewrite entire 2.1 MB + `.bak` | Rewrite ~5–6 MB JSON | Row-level `UPDATE`/`DELETE` |
| Edit a few entries in a small list | Rewrite small file | Rewrite entire JSON | Row-level update |
| Search / pagination | In-memory scan | In-memory scan | Indexed query |
| Atomic apply across rules/entries/hosts | Multi-file, weak | Single file, strong | Single transaction, strong |
| Backup | state + multiple text files + mmdb | One JSON + mmdb | One DB + mmdb |
| Direct text editing | Good | Poor | Export/import or edit in Web UI |

SQLite's advantage is not "faster import" (writing a 2 MB text file is already fast), but rather:

- row-level edits, indexed queries, transactions, and revision tracking are handled by the database;
- no custom maintenance of `state.json` + text files + `.bak` + path/permission/GC logic;
- one unified model for both large and small lists;
- backup is a single DB file (plus `mmdb/`).

Trade-offs:

- Adds `rusqlite` and schema/migration code;
- Small lists are no longer edited directly as text files on disk, shifting to Web UI edits or export/import. This is an explicit product choice: **the unified entry point for dynamic configuration is the Web UI.**
- SQLite does not eliminate Aho-Corasick rebuilds; unchanged sets are reused via `domain_sets.version`, and edits should still be saved in batches rather than applying on every keystroke.

## 2. Current State and Required Changes

Relevant locations in the existing codebase:

- Config structs in [`src/bin/autoproxy.rs`](../src/bin/autoproxy.rs#L31-L76) derive only `Deserialize`, without `Serialize`/`Clone`.
- Rules and proxy groups are passed separately ([`src/proxy.rs`](../src/proxy.rs#L142-L154)); rules store `ProxyGroupId(usize)` ([`src/proxy_group.rs`](../src/proxy_group.rs#L23-L31)).
- `DnsHandler` captures upstream, rules, hosts, cache, and socks5 at construction time ([`src/dns.rs`](../src/dns.rs#L126-L159)).
- `DnsPathCache` is global and caches `RuleResult::Proxy(ProxyGroupId)` ([`src/dns_path_cache.rs`](../src/dns_path_cache.rs#L14-L45)).
- Domain sets, hosts, and MMDB files are read from disk only at startup ([`src/rule.rs`](../src/rule.rs#L361-L475), [`src/hosts.rs`](../src/hosts.rs#L17-L34)).
- The `Rule` trait lacks `Send + Sync` ([`src/rule.rs`](../src/rule.rs#L38-L40)), which is required before placing rules in a cross-task snapshot.
- There is no persistent write path, revision tracking, or Admin HTTP server.

Key changes in v2:

1. Split `Config` into **static `StaticConfig`** and **dynamic SQLite store**; static configuration is immutable for the process lifetime.
2. Compile dynamic data into a **`DynamicRuntime` snapshot**, swapped atomically via `ArcSwap`; rules, hosts, sets, MMDBs, and DNS cache come from the same snapshot.
3. Route all dynamic writes through **SQLite transaction + compile + commit + swap**.
4. Update proxy and DNS handlers to read static settings + the current `DynamicRuntime` from `AppState`.
5. Add an Admin API without auth; expose dynamic resources for mutation and static config as read-only.
6. Import legacy TOML/text configs into SQLite via a one-time `migrate` command, after which the runtime never reads legacy dynamic sections or the original text files.

## 3. Architecture

```text
┌──────────────────────────────────────────────┐
│ Static layer: config/autoproxy.toml          │
│ listen | proxy | proxy_groups | dns | otel   │
│ admin | macos_logging                        │
└──────────────────┬───────────────────────────┘
                   │ Parsed once at startup
                   ▼
┌──────────────────────────────────────────────┐
│ AppState                                     │
│  static_config: Arc<StaticConfig>            │
│  proxies: Arc<ProxyGroups>                   │
│  store: Arc<Store> (SQLite)                  │
│  dynamic: ArcSwap<DynamicRuntime>            │
│  apply_lock / status / stats                 │
└──────────────────┬───────────────────────────┘
                   │ load()
                   ▼
┌──────────────────────────────────────────────┐
│ DynamicRuntime (immutable snapshot)          │
│ revision | rules | async_rules | hosts       │
│ compiled_sets | mmdb readers | dns cache     │
└──────────────────┬───────────────────────────┘
                   │
                   ▼
        HTTP/SOCKS accept, DNS query, Admin API
```

Core invariants:

- `ProxyGroups` comes from static config and never changes during the process lifetime; `ProxyGroupId` inside rules is valid only for that static config.
- Rules, hosts, compiled sets, MMDB readers, and DNS cache inside a `DynamicRuntime` must come from the same revision.
- Static config change = restart; dynamic config change = new `DynamicRuntime` snapshot.
- In-flight connections/queries hold the old snapshot and drop it when finished; new requests use the new snapshot.

### 3.1 Core Types

```rust
pub struct AppState {
    pub static_config: Arc<StaticConfig>,
    pub proxies: Arc<ProxyGroups>,
    pub store: Arc<Store>,
    pub data_dir: PathBuf,
    dynamic: ArcSwap<DynamicRuntime>,
    apply_lock: tokio::sync::Mutex<()>,
}

pub struct DynamicRuntime {
    pub revision: u64,
    pub rules: AutoRules,
    pub async_rules: AsyncAutoRules,
    pub hosts: Hosts,
    pub sets: HashMap<String, Arc<CompiledSet>>,
    pub mmdb: HashMap<String, Arc<CompiledMmdb>>,
    pub cache: DnsPathCache,
}

pub struct CompiledSet {
    pub version: i64,
    pub ac: Arc<AhoCorasick>,
    pub count: usize,
}

pub struct CompiledMmdb {
    pub meta: MmdbMeta,
    pub reader: Arc<Reader<Vec<u8>>>,
}

impl AppState {
    pub fn load(&self) -> Arc<DynamicRuntime> {
        self.dynamic.load_full()
    }
}
```

### 3.2 Static Configuration

`src/config.rs`:

```rust
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StaticConfig {
    pub listen: Listen,
    pub proxy: Proxy,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub proxy_groups: BTreeMap<String, Proxy>,
    pub dns: DnsConfig,
    #[serde(default, skip_serializing_if = "AdminConfig::is_default")]
    pub admin: AdminConfig,
    #[serde(default, skip_serializing_if = "OtelConfig::is_default")]
    pub otel: OtelConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos_logging: Option<MacOsLogging>,
}
```

- `proxy_groups` uses `BTreeMap` for deterministic ordering.
- `listen`/`proxy`/`dns` are nested structs; TOML serialization emits `[listen]`/`[proxy]`/`[dns]` tables, which is a formatting detail during generation/migration without semantic impact.
- Static config no longer contains `rules`, `domain_sets`, `mmdb_sets`, `mmdb`, `hosts_ipv4`, or `hosts_ipv6`.
- Legacy dynamic fields in old TOML files are parsed by `LegacyConfig` during migration/startup detection; normal startup fails immediately if those keys are present and instructs the user to run `migrate`, avoiding two sources of truth.

Static example:

```toml
listen = { http = "127.0.0.1:8080", socks5 = "127.0.0.1:1080" }
proxy = { http = "127.0.0.1:18080", socks5 = "127.0.0.1:11080" }
dns = { listen = "127.0.0.1:55353", upstream_direct = "system", upstream_proxy = "8.8.8.8:53" }

[proxy_groups.us]
http = "127.0.0.1:28080"
socks5 = "127.0.0.1:21080"

[admin]
enabled = true
listen = "127.0.0.1:9090"
data_dir = "data"
cors_origins = ["http://192.168.1.20:5173"]

[otel]
# Unchanged, static
```

`[admin]`:

- `enabled`: defaults to `false`; enables the Admin API when `true`.
- `listen`: defaults to `127.0.0.1:9090`; binding to a non-loopback address logs a "no authentication" warning at startup.
- `data_dir`: resolved relative to the config file directory; stores `autoproxy.db` and `mmdb/`.
- `cors_origins`: origins for the separate Web project; an empty array disallows cross-origin browser access.
- No tokens.

## 4. SQLite Dynamic Storage

### 4.1 File Layout

```text
<data_dir>/
  autoproxy.db
  autoproxy.db-wal
  autoproxy.db-shm
  mmdb/
    <sha256>.mmdb
```

`data_dir` defaults to `data/` alongside the config file. DB file mode `0600`, directory mode `0700`.

### 4.2 Schema

```sql
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA synchronous = FULL;
PRAGMA busy_timeout = 5000;
PRAGMA user_version = 1;

CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE rules (
    id         TEXT PRIMARY KEY,
    position   INTEGER NOT NULL,
    config     TEXT NOT NULL,      -- JSON: type/fields/group/description
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE domain_sets (
    name        TEXT PRIMARY KEY,
    description TEXT,
    version     INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE domain_entries (
    set_name TEXT NOT NULL REFERENCES domain_sets(name) ON DELETE CASCADE,
    domain   TEXT NOT NULL,
    note     TEXT,
    PRIMARY KEY (set_name, domain)
) WITHOUT ROWID;

CREATE TABLE hosts (
    domain TEXT PRIMARY KEY,
    ipv4   TEXT,
    ipv6   TEXT,
    CHECK (ipv4 IS NOT NULL OR ipv6 IS NOT NULL)
);

CREATE TABLE mmdb_sets (
    name        TEXT PRIMARY KEY,
    file        TEXT NOT NULL,
    sha256      TEXT NOT NULL,
    size        INTEGER NOT NULL,
    uploaded_at TEXT NOT NULL
);

CREATE INDEX rules_position ON rules(position);
```

`PRAGMA user_version` tracks the schema version; currently `1`.

Design notes:

- `meta.revision` stores the global revision; incremented by `1` on every successful apply.
- `rules.config` stores the rule fields as JSON, while `id` and `position` live in dedicated columns for ordering and routing.
- `domain_sets.version` increments when the set's membership changes (add/remove/replace/import; note-only edits do not bump it); `DynamicRuntime` uses it to reuse unchanged Aho-Corasick matchers.
- `domain_entries` uses `(set_name, domain)` as primary key for deduplication, prefix pagination, and `COUNT(*)`.
- `domain_entries.note` replaces manual inline comments in small lists and is editable via the Web UI.
- `hosts` has one row per domain; `ipv4` and `ipv6` are nullable, with at least one required.
- `mmdb_sets.file` is a path relative to `data_dir`; `sha256` is used for integrity checks and deduplication.

### 4.3 Rule JSON

JSON representation of `rules.config`:

```json
{
  "type": "DomainSuffixSet",
  "set": "anti-ad",
  "rule": "Block",
  "description": "Ad domains"
}
```

Rule types:

| type | Fields | Description |
| --- | --- | --- |
| `Direct` | `rule` | Fixed action |
| `IpNet` | `ipnet`, `rule` | CIDR |
| `DomainKeyword` | `keyword`, `rule` | Substring keyword match |
| `DomainSuffixSet` | `set`, `rule` | References a dynamic domain set |
| `GeoIp` | `mmdb`, `country`, `rule` | References a dynamic MMDB set |

`group` is only allowed with `rule = "Proxy"`, and its value must be a name from static `proxy_groups` (`default` refers to `[proxy]`).

Dynamic rules no longer support the `name` vs `file` alternative or a global `mmdb`:

- `DomainSuffixSet` uses `set`;
- `GeoIp` uses `mmdb`;
- Migration converts legacy `name`/`file` and global `mmdb` references into named resources.

### 4.4 Store and Apply Orchestration

`Store` owns SQLite connections, schema migration, and transactions; **compile + swap orchestration lives in `AppState::apply`**. In-transaction writes go through `StoreTx`:

```rust
impl Store {
    pub fn open(path: impl AsRef<Path>) -> anyhow::Result<Self>; // includes schema migration
    pub fn schema_version(&self) -> anyhow::Result<i64>;
    pub fn revision(&self) -> anyhow::Result<u64>;
    pub fn snapshot(&self, previous: &Snapshot) -> anyhow::Result<Snapshot>;
    pub fn entries(
        &self,
        set: &str,
        prefix: Option<&str>,
        after: Option<&str>,
        limit: usize,
    ) -> anyhow::Result<EntryPage>;
    pub fn write<T>(
        &self,
        f: impl FnOnce(&StoreTx<'_>) -> anyhow::Result<T>,
    ) -> anyhow::Result<T>;
}

impl<'a> StoreTx<'a> {
    pub fn revision(&self) -> anyhow::Result<u64>;
    pub fn bump_revision(&self) -> anyhow::Result<u64>;
    pub fn snapshot(&self, previous: &Snapshot) -> anyhow::Result<Snapshot>;
    pub fn insert_rule(&self, rule: &RuleRecord) -> anyhow::Result<()>;
    pub fn replace_entries(
        &self,
        set: &str,
        entries: &[DomainEntry],
    ) -> anyhow::Result<usize>;
    // ... remaining CRUD for rules / sets / hosts / mmdb
}
```

`Store::write` runs inside a `BEGIN IMMEDIATE` transaction; returning `Err` rolls back and returning `Ok` commits. `AppState::apply` uses it inside `spawn_blocking` as follows:

```text
store.write(|tx| {
  validate expected_revision / If-Match
  execute mutation
  revision = tx.bump_revision()
  snapshot = tx.snapshot(&previous)     // reads uncommitted data within this transaction
  runtime = compile_dynamic(&static, &proxies, &snapshot, &previous)
  Ok((revision, runtime))
})
```

- Compilation fails → `Store::write` returns `Err`, `ROLLBACK`, old runtime stays active.
- Commit fails → no swap.
- Commit succeeds → async side calls `ArcSwap::store(new_runtime)` and updates status.
- Read requests use the read connection + WAL, seeing the previous committed snapshot during apply.

`Snapshot` contains only the data needed for compilation:

```rust
pub struct Snapshot {
    pub revision: u64,
    pub rules: Vec<RuleRecord>,
    pub sets: HashMap<String, DomainSetMeta>,         // name/version/description
    pub set_entries: HashMap<String, Vec<DomainEntry>>, // only sets whose version changed
    pub hosts: Vec<HostEntry>,
    pub mmdb: HashMap<String, MmdbMeta>,              // name/file/sha256
}
```

`load_snapshot` reads `rules` and set metadata first; only for sets whose **`version` changed (or on initial load)** does it load `domain_entries` into `set_entries`. Unchanged sets skip loading entries, and `compile_dynamic` reuses the previous runtime's `CompiledSet`. This is essential for keeping rule-editing latency low.

## 5. Apply and Runtime

### 5.1 Compilation

`src/runtime.rs`:

```rust
pub fn compile_dynamic(
    static_config: &StaticConfig,
    proxies: &ProxyGroups,
    data_dir: &Path,
    snapshot: &Snapshot,
    previous: &DynamicRuntime,
) -> Result<DynamicRuntime, Vec<ConfigError>>;
```

Steps:

1. Validate rules:
   - `id` is unique and URL-safe;
   - `group` exists and is only used with `Proxy`;
   - `DomainSuffixSet.set` exists;
   - `GeoIp.mmdb` exists;
   - `country` is two uppercase ASCII letters;
   - `IpNet`/`keyword`/`set` are valid.
2. Compile domain sets:
   - For each set: if `snapshot.sets[name].version == previous.sets[name].version`, reuse `Arc<CompiledSet>` from the previous runtime;
   - Otherwise take the loaded entries from `snapshot.set_entries[name]` (`load_snapshot` only loads changed sets), build the Aho-Corasick matcher, and create a new `CompiledSet`. Unchanged sets neither read entries nor rebuild AC.
3. Compile MMDBs:
   - For each MMDB: if `sha256` is unchanged, reuse `Arc<CompiledMmdb>` from the previous runtime;
   - Otherwise resolve `file` relative to `data_dir` and call `Reader::open_readfile`.
4. Compile hosts: build `Hosts` from the snapshot.
5. Compile rule chains:
   - Build both the sync chain (DNS) and async chain (TCP/UDP);
   - Attach `RuleId` to each entry for `/decide`.
6. Create a fresh `DnsPathCache`.

Keeping `compile_dynamic` inside `spawn_blocking` avoids blocking the async runtime during SQLite reads and MMDB file loads.

### 5.2 Proxy Pipeline

`src/proxy.rs` changes to:

```rust
let runtime = state.load();
let mut outbound = connect(
    Protocol::Http,
    &state,
    &runtime,
    inbound.host(),
    async |proxy, host| httpproxy::connect(proxy, host).await,
)
.await?;
```

- `connect` delegates to `resolve_connect_target`; `/decide` mirrors it with trace output.
- `ConnectTarget::Proxy(group_id)` looks up `state.proxies.get(group_id)`; static groups are immutable, so indices remain stable.
- Hosts overrides, DNS cache, and rule chains are all read from the same `runtime`.
- Once the outbound connection is established, `runtime` is no longer needed; long-lived connections do not pin old snapshots.

### 5.3 DNS

`src/dns.rs`:

- `DnsHandler` holds `Arc<AppState>`.
- Each query calls `let runtime = self.state.load();`.
- `upstream_direct`/`upstream_proxy`/`socks5` come from static config/`ProxyGroups` and never change at runtime; `Socks5Socket` stays fixed.
- Hosts, rules, and cache are read from `runtime`.
- `cache_response_ips` writes into `in_flight.cache` (the cache from the snapshot active when the query started), preventing in-flight queries from polluting a newer snapshot.
- The cleanup tick cleans `runtime.cache`.
- `DnsPathCache` no longer updates the global gauge directly inside `insert`; `AppState`/status reports the entry count for the active snapshot.

### 5.4 Caching and Consistency

- `DnsPathCache` belongs to `DynamicRuntime`; each apply creates a fresh cache, while in-flight DNS queries hold the old cache and drop it upon completion.
- Rules, proxy groups, and cache come from the same snapshot, so `ProxyGroupId` is never used across mismatched revisions.
- Static proxy groups are immutable so group IDs stay stable within a process, while snapshots preserve consistency across dynamic reloads.
- Editing rules resets the DNS path cache so IP connections re-evaluate against the new rules; this is intentional.

### 5.5 Revision / ETag

- `meta.revision` starts at `0` and increments by `1` on each successful apply.
- `GET` responses return `ETag: "rev-12"` and `X-Config-Revision: 12`.
- Write requests may include `If-Match: "rev-12"`:
  - match → proceed;
  - mismatch → `412` with current revision;
  - omitted → last writer wins (acceptable for single-admin internal use).
- Both resource-level writes and full-resource replacements check revision inside the transaction.

## 6. Admin API

### 6.1 Conventions

- Base path: `/api/v1`; JSON payloads; errors in `application/problem+json`.
- No auth; loopback by default; CORS controlled via `admin.cors_origins`.
- `snake_case` field names; RFC 3339 UTC timestamps.
- Resource IDs: string `id` for rules; `name` for domain sets and MMDB sets.
- All read endpoints return the current revision (in the response body or `X-Config-Revision`).
- All write endpoints accept `If-Match` and return the new revision on success.
- No `401`/`403`; error status codes are `400`/`404`/`409`/`412`/`413`/`415`/`422`/`500`/`503`.

### 6.2 Meta / Status / Health

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/meta` | API version, service version, rule types, limits, static proxy groups, current revision |
| GET | `/api/v1/status` | Runtime status, listeners, DB info, revision, `last_apply`, counts |
| GET | `/healthz` | Liveness |
| GET | `/readyz` | Readiness (runtime loaded and listeners ready) |

`/meta` returns static proxy groups for the Web rule editor:

```json
{
  "api_version": "v1",
  "service_version": "0.2.2 (...)",
  "revision": 12,
  "auth": "none",
  "proxy_groups": [
    {"name": "default", "http": "127.0.0.1:18080", "socks5": "127.0.0.1:11080", "is_default": true},
    {"name": "us", "http": "127.0.0.1:28080", "socks5": "127.0.0.1:21080", "is_default": false}
  ],
  "rule_types": [
    {"type": "Direct", "fields": ["rule"]},
    {"type": "IpNet", "fields": ["ipnet", "rule"]},
    {"type": "DomainKeyword", "fields": ["keyword", "rule"]},
    {"type": "DomainSuffixSet", "fields": ["set", "rule"]},
    {"type": "GeoIp", "fields": ["mmdb", "country", "rule"]}
  ],
  "limits": {
    "max_rules": 10000,
    "max_domain_entries_per_set": 2000000,
    "max_import_bytes": 67108864,
    "max_mmdb_bytes": 268435456
  }
}
```

`/status`:

```json
{
  "service": "autoproxy",
  "started_at": "2026-11-24T02:00:00Z",
  "uptime_secs": 3600,
  "revision": 12,
  "static_config_path": "/etc/autoproxy/autoproxy.toml",
  "data_dir": "/etc/autoproxy/data",
  "db_path": "/etc/autoproxy/data/autoproxy.db",
  "db_size": 12345678,
  "last_apply": {
    "revision": 12,
    "at": "2026-11-24T02:30:00Z",
    "result": "ok",
    "duration_ms": 42
  },
  "listeners": {
    "http": "127.0.0.1:8080",
    "socks5": "127.0.0.1:1080",
    "dns": "127.0.0.1:55353",
    "admin": "127.0.0.1:9090"
  },
  "runtime": {
    "rules": 5,
    "domain_sets": 6,
    "domain_entries": 229522,
    "hosts": 10,
    "mmdb_sets": 1,
    "dns_cache_entries": 123
  },
  "traffic": {
    "active_http_connections": 3,
    "active_socks5_connections": 0,
    "connections_total": 150,
    "dns_queries_total": 1000
  }
}
```

### 6.3 Read-Only Static Configuration

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/static-config` | Read-only static config view; redacts `otel.headers` |

- No `PUT`. Changing static settings requires editing `autoproxy.toml` and restarting.
- Returns `listen`, `proxy`, `proxy_groups`, `dns`, `admin` (without sensitive data), and `otel` summary.
- The Web UI informs the user that these fields require editing the config file and restarting.

### 6.4 Dynamic State Summary

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/state` | Dynamic config overview: rules, domain set metadata, hosts, `mmdb_sets`; excludes domain entries |

`/state` is the compact overview endpoint for the Web UI's initial load:

```json
{
  "revision": 12,
  "rules": [
    {"id": "r-01", "position": 0, "type": "DomainSuffixSet", "set": "anti-ad", "rule": "Block"},
    {"id": "r-02", "position": 1, "type": "Direct", "rule": "Proxy"}
  ],
  "domain_sets": [
    {"name": "anti-ad", "description": "Ad domains", "count": 112355, "updated_at": "2026-11-24T02:00:00Z"},
    {"name": "cn", "description": "CN domains", "count": 116845, "updated_at": "2026-11-24T02:00:00Z"}
  ],
  "hosts": [
    {"domain": "example.com", "ipv4": "1.2.3.4", "ipv6": "2408::1"}
  ],
  "mmdb_sets": [
    {"name": "geo", "sha256": "ab12...", "size": 123456}
  ]
}
```

Domain entries are paginated via `/domain-sets/{name}/entries` instead of shipping 230k entries in `/state`.

There is no `PUT /state`. Multi-resource updates go through individual resource endpoints; a `/batch` endpoint can be added later if cross-resource transactions are needed.

### 6.5 Rules

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/rules` | Ordered list of rules |
| POST | `/api/v1/rules` | Create rule, with optional `position` |
| GET | `/api/v1/rules/{id}` | Get single rule |
| PUT | `/api/v1/rules/{id}` | Replace single rule |
| DELETE | `/api/v1/rules/{id}` | Delete rule |
| POST | `/api/v1/rules/reorder` | Reorder all rules |
| POST | `/api/v1/decide` | Explain routing decision for a target without connecting |

Rule response:

```json
{
  "id": "r-02",
  "position": 1,
  "type": "DomainKeyword",
  "keyword": "google",
  "rule": "Proxy",
  "group": "us",
  "description": "Route Google via US"
}
```

- `id` may be supplied by the client on creation or generated by the server; allowed characters are `[A-Za-z0-9_-]`.
- `position` is managed by the server; use `POST /rules/reorder` to change order.
- `group` must name a static `proxy_groups` entry (`default` refers to `[proxy]`).
- `DomainSuffixSet.set` must exist; `GeoIp.mmdb` must exist.
- When no rule matches, the fallback decision is `Direct`; an empty rule list routes everything directly.

`/decide`:

```json
{
  "target": "www.google.com:443",
  "transport": "tcp",
  "query_type": "A",
  "ignore_cache": false
}
```

```json
{
  "target": "www.google.com:443",
  "transport": "tcp",
  "decision": "proxy",
  "group": "us",
  "matched_rule": {"id": "r-02", "type": "DomainKeyword", "position": 1},
  "hosts_override": null,
  "dns_cache": null,
  "trace": [
    {"rule_id": "r-01", "type": "IpNet", "result": "not_found"},
    {"rule_id": "r-02", "type": "DomainKeyword", "result": "proxy"}
  ],
  "elapsed_ms": 2
}
```

`transport` must be `tcp`, `dns`, or `udp`, as the three paths have distinct semantics:

- `dns`: sync rule chain; `GeoIp` and `IpNet` do not apply; `hosts` resolves according to `query_type`;
- `tcp`: hosts override → DNS cache (IP) → async rule chain (including `GeoIp`);
- `udp`: async rule chain, with the proxy group fixed to `default`.

`/decide` is read-only and does not write to the cache. `GeoIp` in `tcp` mode triggers a system DNS lookup and should be subject to timeouts/rate limits.

### 6.6 Domain sets

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/domain-sets` | List sets with entry counts and rule references |
| POST | `/api/v1/domain-sets` | Create set (with optional initial `entries`) |
| GET | `/api/v1/domain-sets/{name}` | Set metadata |
| PUT | `/api/v1/domain-sets/{name}` | Update `description` (without replacing entries) |
| DELETE | `/api/v1/domain-sets/{name}` | Delete set; returns `409` if referenced by rules |
| GET | `/api/v1/domain-sets/{name}/entries` | Paginated / prefix-filtered entries |
| POST | `/api/v1/domain-sets/{name}/entries` | Bulk add/remove/update note |
| DELETE | `/api/v1/domain-sets/{name}/entries/{domain}` | Delete single entry |
| POST | `/api/v1/domain-sets/{name}/import` | `text/plain` import (`replace`/`append`) |
| GET | `/api/v1/domain-sets/{name}/export` | `text/plain` export |

Entry query:

```text
GET /api/v1/domain-sets/anti-ad/entries?prefix=ads.&after=ads.example.com&limit=200
```

```json
{
  "name": "anti-ad",
  "total": 112355,
  "entries": [
    {"domain": "ads.example.com", "note": null}
  ],
  "next_after": "ads.example.com"
}
```

Bulk add/remove:

```json
{
  "add": [
    {"domain": "new.example.com", "note": "manual"}
  ],
  "remove": ["old.example.com"]
}
```

```json
{
  "revision": 13,
  "added": 1,
  "removed": 1,
  "total": 112355
}
```

Import:

```text
POST /api/v1/domain-sets/anti-ad/import?mode=replace&strict=true
Content-Type: text/plain

ads.example.com
tracker.example.com
```

Response:

```json
{
  "revision": 14,
  "mode": "replace",
  "added": 112355,
  "duplicates": 0,
  "invalid": [],
  "total": 112355
}
```

- `mode=replace` deletes existing entries for the set and inserts the new ones inside a transaction; `append` upserts new entries.
- Inserting 112k lines in a single transaction completes in ~100ms.
- `strict=true` rolls back the entire import if any line is invalid; `strict=false` skips bad lines and reports `invalid: [{line, value, reason}]`.
- Blank lines and `#` comments are ignored; `note` is excluded from text import/export.
- Entry normalization: trim, lowercase, deduplicate, strip leading/trailing `.`, reject empty or whitespace-containing domains; non-ASCII/IDN domains must be converted to punycode or rejected.
- `POST /entries` performs row-level mutations without rewriting files; each apply rebuilds the AC matcher only for the modified set.
- Deleting a set still referenced by rules returns `409` with `used_by: [rule_id]`; update or remove the rules first.
- `DELETE` on a domain set cascades to its entries via `ON DELETE CASCADE` on `domain_entries`.

### 6.7 Hosts

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/hosts` | List entries |
| PUT | `/api/v1/hosts` | Replace all hosts |
| PUT | `/api/v1/hosts/{domain}` | Create or update IPv4/IPv6 for a domain |
| DELETE | `/api/v1/hosts/{domain}` | Delete entry |
| POST | `/api/v1/hosts/import` | `/etc/hosts` format import (`replace`/`append`) |
| GET | `/api/v1/hosts/export` | Text export |

```json
{
  "entry": {
    "domain": "example.com",
    "ipv4": "1.2.3.4",
    "ipv6": "2408::1"
  },
  "revision": 13
}
```

- At most one IPv4 and one IPv6 address per domain.
- Hosts entries take precedence over rules: direct connect for TCP, immediate static reply for DNS.
- Text import accepts `/etc/hosts` syntax, ignoring comments and blank lines; duplicate entries fail or overwrite depending on `strict`.

### 6.8 MMDB

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/mmdb-sets` | List sets with `sha256`, `size`, and rule references |
| POST | `/api/v1/mmdb-sets/{name}/upload` | Upload MMDB (`application/octet-stream`) |
| DELETE | `/api/v1/mmdb-sets/{name}` | Delete set; returns `409` if referenced by `GeoIp` rules |
| GET | `/api/v1/mmdb-sets/{name}/download` | Optional: download the current file |

Upload flow:

1. Write to `data/mmdb/.tmp-<pid>`;
2. Validate opening with `Reader::from_source`;
3. Compute `sha256`;
4. Rename to `data/mmdb/<sha256>.mmdb`;
5. Upsert `mmdb_sets` and increment revision inside the transaction;
6. Compile (reuse unchanged readers, load the new file);
7. Commit + swap.

- Uploading under an existing name replaces the DB reference; old files may be kept or garbage-collected later.
- File size limit is 256 MB; exceeding it returns `413`.
- `GeoIp` rules reference `mmdb: "name"`; there is no global `mmdb`.
- Migration maps a legacy global `mmdb` to an MMDB set named `default`.

### 6.9 Error Format

RFC 9457 `application/problem+json`:

```json
{
  "type": "https://autoproxy.dev/errors/invalid-config",
  "title": "Invalid configuration",
  "status": 422,
  "detail": "proxy group 'us' is not configured",
  "instance": "/api/v1/rules",
  "code": "unknown_proxy_group",
  "request_id": "req-...",
  "revision": 12,
  "errors": [
    {"path": "/rules/r-02/group", "code": "unknown_proxy_group", "message": "proxy group 'us' is not configured"}
  ]
}
```

| Status | Meaning |
| --- | --- |
| 400 | JSON parse failure, invalid parameters |
| 404 | Resource not found |
| 409 | Resource conflict (e.g., referenced by rules, apply in progress) |
| 412 | `If-Match` revision mismatch |
| 413 | Request body exceeds limit |
| 415 | Unsupported `Content-Type` |
| 422 | Semantic validation failure |
| 500 | Internal error |
| 503 | Starting up / shutting down |

Field-level `path` values are important so the Web UI can highlight the exact offending rule or field.

### 6.10 No Auth, CORS, and Deployment

- `admin.listen` defaults to `"127.0.0.1:9090"`; binding to `0.0.0.0` logs a startup warning that the API has no authentication and anyone who can reach the port can modify dynamic configuration.
- No tokens, no `401`/`403`, no user/audit records; `source_ip` is used only for logging (handle separately behind trusted proxies if needed).
- CORS: allow only `cors_origins`; allow `Content-Type`, `If-Match`, and `X-Request-Id`; expose `ETag`, `Content-Disposition`, `X-Config-Revision`, and `X-Request-Id`. `OPTIONS` requires no auth.
- CORS is not a security boundary: non-browser clients ignore it; network isolation (loopback/VLAN/firewall) is the actual boundary.
- Watch out for mixed content if the Web UI uses HTTPS while the Admin API uses HTTP; prefer a same-origin reverse proxy or plain HTTP over an internal network.
- Keep DB/file modes at `0600`/`0700`; avoid logging full configs.

### 6.11 OpenAPI

- Served at `GET /api/v1/openapi.json` (and checked into `docs/openapi.json`).
- Used by the Web project to generate a TypeScript client.
- Covers resources, error schemas, pagination, `transport`, `If-Match`, and no-auth configuration.
- `/api/v1` allows only backwards-compatible additions; breaking changes move to `/api/v2`.

## 7. Startup, Migration, and Backup

### 7.1 Startup

1. Parse `autoproxy.toml` into `StaticConfig`.
2. Check for legacy dynamic keys:
   - legacy keys present and DB missing → fail: run `autoproxy migrate` first;
   - legacy keys present and DB exists → fail: dynamic config is already in DB, remove legacy keys from TOML;
   - no legacy keys and DB missing → initialize an empty DB (schema + revision 0); empty rules = all `Direct`;
   - no legacy keys and DB exists → load normally.
3. Open DB and run schema migration.
4. Read DB and compile `DynamicRuntime`.
5. Bind HTTP/SOCKS5/DNS listeners.
6. Start Admin API.
7. Wait for signals and shut down gracefully.

If any step fails, print a clear error (config path, rule ID, DB path) and exit non-zero. Avoid `unwrap`/panic.

### 7.2 Migration

One-time commands:

```text
autoproxy migrate --config config/autoproxy.toml [--force]
autoproxy check   --config config/autoproxy.toml
```

The database location comes from `admin.data_dir` in the static config (defaults to `data/` next to the config file). `--force` allows replacing an existing `autoproxy.db`.

Steps:

1. Read `rules`, `domain_sets`, `mmdb_sets`, `mmdb`, and `hosts_ipv4`/`hosts_ipv6` from the legacy TOML.
2. Read domain set text files, hosts text files, and MMDB files.
3. Build the database at `data/autoproxy.db.migrate`, validate it, then rename to `autoproxy.db`.
4. Import data:
   - `domain_sets`: preserve names; import `file` contents as entries;
   - `rules`: `DomainSuffixSet { name }` → `set`; `{ file }` → create set from file stem and rewrite rule; `GeoIp { name }` → `mmdb`; `GeoIp` without `name` using global `mmdb` → `default`;
   - hosts: merge IPv4 and IPv6 by domain;
   - mmdb: copy files to `data/mmdb/<sha256>.mmdb`;
   - generate rule IDs;
5. Compile and validate against static proxy groups; do not write the final DB on failure.
6. Write DB; rewrite `autoproxy.toml` to static-only (`toml_edit` preserves comments in the static sections), backing up the original to `.bak`;
7. Print import summary.

After migration:

- Runtime reads only the static `autoproxy.toml`, `data/autoproxy.db`, and `data/mmdb/`;
- Legacy text files are no longer read;
- Original TOML/text files remain in `.bak` or their original paths for manual cleanup.

### 7.3 Check

```text
autoproxy check --config config/autoproxy.toml
```

- Loads static config + DB;
- Compiles rules, domain sets, hosts, and MMDBs;
- Reports errors/warnings without binding ports or starting the Admin API.
- Useful as a preflight check before removing static `proxy_groups` to catch broken rule references.

### 7.4 Backup and Restore

- Back up: `autoproxy.toml` + `data/autoproxy.db` + `data/mmdb/`.
- Online SQLite backup uses `VACUUM INTO 'backup.db'` (consistent and compact), or copy the DB file while stopped; do not copy the main file directly in WAL mode without checkpointing.
- Restore: stop service → restore `autoproxy.db` and `mmdb/` → start service.
- CLI command: `autoproxy backup --output backup.db`.
- `state.json` does not exist; do not follow v1 JSON backup instructions.

### 7.5 Failure and Rollback

- Failed apply neither commits nor swaps; the old runtime continues serving.
- SQLite transactions guarantee DB atomicity.
- If a process crashes after commit but before swap, restarting loads the committed DB state consistently.
- Failed MMDB uploads or deleted references may leave temporary/orphan files; unreferenced `data/mmdb/*.mmdb` files can be cleaned up on startup.
- There is no automatic config history; rollback relies on backups. A `config_history` table can be added later if needed.

## 8. Implementation Inventory

### 8.1 New Modules

| File | Responsibility |
| --- | --- |
| `src/config.rs` | `StaticConfig`, serde, validation, path resolution, legacy key detection |
| `src/store.rs` | SQLite schema/migration, CRUD, transactional apply, `Snapshot` |
| `src/runtime.rs` | `AppState`, `DynamicRuntime`, `compile_dynamic`, status |
| `src/admin/mod.rs` | Axum router, CORS, error mapping, request ID |
| `src/admin/meta.rs` | `/meta`, `/status`, `/static-config`, `/state` |
| `src/admin/rules.rs` | Rules CRUD/reorder, `/decide` |
| `src/admin/domain_sets.rs` | Sets, entries, import/export |
| `src/admin/hosts.rs` | Hosts CRUD/import/export |
| `src/admin/mmdb.rs` | MMDB list/upload/delete |
| `src/migrate.rs` | Legacy TOML/text → SQLite |
| `src/stats.rs` | Atomic counters (optional) |
| `tests/admin_api.rs` | API integration tests |
| `tests/migration.rs` | Migration tests |

### 8.2 Modified Files

| File | Changes |
| --- | --- |
| `Cargo.toml` | `rusqlite` (`bundled`), `axum`, `tower-http` (`cors`/`limit`/`timeout`), `serde_json`, `arc-swap`, `sha2`, `toml_edit`; `tempfile` in dev-dependencies |
| `src/lib.rs` | Export `config`, `store`, `runtime`, `admin`, `migrate` |
| `src/bin/autoproxy.rs` | Static config, `Store`, `AppState`, Admin, CLI `run`/`migrate`/`check`, graceful shutdown |
| `src/rule.rs` | `Rule: Send + Sync`; new `RuleConfig` schema (`set`/`mmdb`); `RuleEntry`; `compile_rules`; `explain`; keep file loading only for migration |
| `src/proxy_group.rs` | Static group validation; `BTreeMap` ordering |
| `src/hosts.rs` | `Hosts::from_entries`; keep file parsing only for migration |
| `src/dns_path_cache.rs` | Entry count/`clear`; remove global gauge side effects |
| `src/dns.rs` | `Arc<AppState>`; load snapshot per query; static upstream/socks5 |
| `src/proxy.rs` | `Arc<AppState>`; static proxies + dynamic rules/hosts/cache; extract `decide` |
| `src/metrics.rs` | Config apply metrics (optional) |
| `src/telemetry.rs` | Serialize `OtelConfig`; still static |
| `config/autoproxy.toml` | Update to static-only example |
| `README.md` | Dynamic config / Web management docs |
| `docs/openapi.json` | API contract |

### 8.3 Rule Compilation

v1's `load_rules` is removed from the runtime path. Rule chains are built by `compile_dynamic()` in [`src/runtime.rs`](../src/runtime.rs):

- Each `RuleRecord.config` is parsed into `DynamicRuleConfig`;
- Sets and MMDBs are compiled or reused from `Snapshot` + previous `DynamicRuntime`;
- Rule chains use `RuleEntry { id, rule }` / `AsyncRuleEntry`;
- `AutoRules::explain` / `AsyncAutoRules::explain` return per-step traces;
- `Rule` trait requires `Send + Sync`;
- Rule actions resolve `group` strictly against static `ProxyGroups`.

### 8.4 Proxy and DNS

Proxy:

```rust
pub async fn run_http_proxy(listen: &str, state: Arc<AppState>) -> io::Result<()> {
    let listener = TcpListener::bind(listen).await?;
    serve_http(listener, state).await
}

loop {
    let (stream, _) = listener.accept().await?;
    let state = state.clone();
    tokio::spawn(async move {
        track_connection(Protocol::Http, run_http_proxy_connection(stream, state))
            .await
            .ok();
    });
}
```

Inside a connection:

```rust
let runtime = state.load();
let target = decide(&state, &runtime, Protocol::Http, inbound.host()).await?;
```

DNS:

```rust
let runtime = self.state.load();
let rules = &runtime.rules;
let hosts = &runtime.hosts;
let cache = &runtime.cache;
// upstream / socks5 come from self.state.static_config / self.state.proxies
```

### 8.5 Startup / Shutdown

- `main` returns `anyhow::Result<()>` with clear config/DB/compile errors.
- Startup order: static config → DB → runtime → listeners → Admin.
- Shutdown: `SIGTERM`/`SIGINT`; stop Admin, stop accept loops, allow grace period for in-flight connections, shut down OTel.
- No `SIGHUP`; static config changes require restart, dynamic changes go through the API.

## 9. Development Plan

Principles:

- Storage and runtime first, HTTP API second;
- Build new modules as testable library code before cutting over `main`, avoiding prolonged breakage;
- Run `cargo fmt`, `cargo clippy --all-targets --all-features`, and `cargo test` at every step;
- Test migration/import on copies of real domain files before touching production configs;
- Split PRs by step, reviewing Step 5 (cutover) independently.

### Step 0: Baseline and Dependencies

- Record baseline `cargo test` / `cargo clippy`;
- Add dependencies: `rusqlite` (`bundled`), `axum`, `tower-http`, `serde_json`, `arc-swap`, `sha2`, `toml_edit`; `tempfile` in dev-dependencies;
- Create the `dynamic-config` branch.

Acceptance: `cargo check` passes with no behavioral changes.

### Step 1: Static Config Module

- Add `src/config.rs`;
- Move `Listen`, `Proxy`, `DnsConfig`, `AdminConfig`, `MacOsLogging`, and `StaticConfig` into it;
- Add `Serialize`/`Clone`/`PartialEq` and validation;
- Use `LegacyConfig` only to detect legacy `rules`/`domain_sets`/`hosts`/`mmdb` keys in old TOML files;
- Resolve relative paths against the config file directory;
- Unit tests: static TOML parsing, legacy key detection, unknown keys, `admin.data_dir`.

Acceptance: new module passes standalone tests; `src/bin/autoproxy.rs` still uses the legacy path unchanged.

### Step 2: SQLite Store

- Add `src/store.rs`;
- Schema, `PRAGMA user_version` migration, WAL/`foreign_keys`/`synchronous`;
- `meta` revision; CRUD for `rules`/`domain_sets`/`domain_entries`/`hosts`/`mmdb_sets`;
- Paginated/prefix entry queries, bulk add/remove, text import;
- `Snapshot` loading (entries loaded only for changed sets);
- Transactional apply skeleton;
- Tests: in-memory/temp DB, schema migration, 1000-row import, pagination, revision, rollback.

Acceptance: Store tests are green; not wired into the server yet.

### Step 3: DynamicRuntime and Compilation

- Add `src/runtime.rs`;
- `AppState`, `DynamicRuntime`, `CompiledSet`, `compile_dynamic`;
- `Rule: Send + Sync`; new `RuleConfig` schema (`set`/`mmdb`); `RuleEntry`; `explain`;
- `Hosts::from_entries`;
- Per-runtime `DnsPathCache` with `clear`/stats and no global gauge side effects;
- Reuse AC/MMDB by version/hash;
- Tests: empty state, rule compilation, reference validation, AC reuse, hosts, MMDB.

Acceptance: runtime module passes standalone tests; not wired into the server yet.

### Step 4: Migration and Check Commands

- Add `src/migrate.rs`;
- Add `migrate` / `check` subcommands (`clap`);
- Legacy TOML + domain text + hosts + MMDB → SQLite;
- Copy MMDBs to `data/mmdb/<sha256>.mmdb`;
- Map rule `file`/`name` and global `mmdb`;
- Rewrite TOML to static-only via `toml_edit`, saving a `.bak` backup;
- Run against config copies first so the legacy service is unaffected;
- Tests: temp legacy config + text files → DB → compile; TOML retains only static keys.

Acceptance: `autoproxy migrate` succeeds on a copy; `autoproxy check` passes; existing service is unaffected.

### Step 5: Cutover (First Switch to v2)

- Update `src/bin/autoproxy.rs`: static config → `Store` → `DynamicRuntime` → listeners;
- Update `src/proxy.rs` to `Arc<AppState>` + `decide`;
- Update `src/dns.rs` to `Arc<AppState>` + per-query snapshot + static upstream/socks5;
- Remove runtime reading of legacy TOML dynamic keys and text files (keep migration code);
- Update `config/autoproxy.toml` to a static-only example;
- Start from a migrated copy on alternate ports and smoke-test HTTP/SOCKS5/DNS;
- Tests: legacy files are no longer read at runtime; DB persists across restarts.

Acceptance: v2 service runs; `cargo test` is green; smoke test passes on a real config copy.

### Step 6: Admin Foundation

- Add `src/admin/`;
- Axum router, CORS, error `IntoResponse`, request ID, body limits;
- `GET /meta`, `/status`, `/static-config`, `/state`, `/healthz`, `/readyz`;
- Controlled by `admin.enabled`; loopback by default;
- Tests: router `oneshot`, CORS preflight, no-auth access.

Acceptance: `curl` retrieves status/overview; write endpoints not exposed yet.

### Step 7: Rules API + decide

- Rules list/create/get/update/delete/reorder;
- Transactional apply, revision, `If-Match`, `422` field errors;
- `/decide` for `tcp`/`dns`/`udp` + trace;
- Tests: CRUD, reorder, conflicts, rules referencing static proxy groups.

Acceptance: Web UI can modify rules; changes take effect for new connections.

### Step 8: Domain sets API

- Set metadata CRUD, rename, `used_by`;
- Entry pagination, prefix search, bulk add/remove, `note`;
- Text import/export;
- Large list import (112k) test; AC rebuilds only the modified set;
- Deleting a referenced set returns `409`.

Acceptance: import real `anti-ad`/`cn` copies; pagination/editing/export work; revision increments properly.

### Step 9: Hosts + MMDB API

- Hosts CRUD/import/export;
- MMDB list/upload/download/delete; validation/hashing/size limits;
- Deleting an MMDB referenced by `GeoIp` rules returns `409`;
- Tests: hosts changes take effect immediately in DNS; MMDB replacement updates `GeoIp`.

Acceptance: all four dynamic resource types are manageable via the API.

### Step 10: Polish and Integration

- OpenAPI (`docs/openapi.json` and `/api/v1/openapi.json`);
- `autoproxy backup` and backup docs;
- Update README and example config;
- End-to-end verification: 112k import, rule edits, hosts, MMDB, CORS, `If-Match`, restart persistence;
- Performance checks: AC reuse on rule edits, import latency, DB size;
- Kick off the separate Web project.

### Step 11: Separate Web Project

- Generate client from OpenAPI;
- Internal deployment with CORS;
- UI: status, rule editing/reordering/testing, domain set search/import/bulk edit, hosts, MMDB, read-only static config view.

Non-goals: auth, listener hot-rebinding, static config hot-reload, multi-instance.

## 10. Testing and Acceptance

### Unit Tests

- Schema migration / `user_version`;
- Rule JSON serialization/deserialization;
- Domain normalization: blank lines, comments, CRLF, casing, duplicates, trailing dots, IDN;
- Rule reference validation: unknown group/set/mmdb, group with non-`Proxy`, invalid country;
- Apply compilation failure rollback with unchanged revision;
- Revision/ETag/`If-Match`;
- AC reuse: reuse on same version, rebuild on changed version;
- Hosts merging/deduplication;
- MMDB upload validation/replacement.

### Integration Tests

- Start with temp DB and ephemeral ports, import 112k lines, verify `GET entries` pagination;
- Add/remove a few entries via `POST entries`, verify revision+1 and AC rebuilds only that set;
- After `PUT /rules`, new connections follow new rules while existing connections are unaffected;
- Hosts changes reflect immediately in DNS;
- Deleting a referenced set or MMDB returns `409`;
- Invalid rules return `422` + field paths while keeping the old runtime active;
- Stale `If-Match` returns `412`;
- DB config persists across restarts;
- `migrate` generates DB from legacy TOML + text files and rewrites TOML to static-only;
- CORS preflight and unauthenticated API access;
- `/decide` behavior differences across `tcp`/`dns`/`udp`.

### Manual Acceptance

- `autoproxy migrate` → `autoproxy check` → start → connect Web UI;
- Import `anti-ad`/`cn`;
- Edit 3 lines of a small list in the Web UI;
- Edit rules, reorder, test `/decide`;
- Restart and verify DB persistence;
- Back up and restore DB.

## 11. Risks and Open Questions

| Issue | Details | Mitigation |
| --- | --- | --- |
| SQLite dependency / schema | Adds `rusqlite` and migration code | Use `bundled` feature and simple `user_version` migrations |
| AC rebuild latency | Applying set edits rebuilds that set's AC | Save edits in batches; reuse unchanged sets via `domain_sets.version` |
| Static group removed | Dynamic rules fail validation | Fail on startup/`check`; update rules before editing TOML |
| No auth | Anyone on the LAN can mutate config | Bind loopback by default; warn on LAN bind; enforce network isolation |
| No direct text edits for small lists | Shifted to Web UI / export-import | Confirmed product decision to standardize on Web UI |
| DB backup / WAL | Direct copy of main DB file can be inconsistent | Use `VACUUM INTO` or copy while stopped |
| Single instance | Two processes sharing one DB | Documented constraint; optional DB lock |
| Large MMDB files | Not stored in SQLite | Store hash/path in DB; back up `data/` directory |
| External text file edits | Original files no longer read at runtime | Use import API/CLI; optionally add file-backed sets later |
| Rules referencing static groups | Static edits require coordination | Preflight with `autoproxy check`; fail fast on startup |

## 12. Appendix

### 12.1 API Summary

```text
GET  /api/v1/meta
GET  /api/v1/status
GET  /healthz
GET  /readyz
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
POST   /api/v1/domain-sets/{name}/import
GET    /api/v1/domain-sets/{name}/export

GET    /api/v1/hosts
PUT    /api/v1/hosts
PUT    /api/v1/hosts/{domain}
DELETE /api/v1/hosts/{domain}
POST   /api/v1/hosts/import
GET    /api/v1/hosts/export

GET    /api/v1/mmdb-sets
POST   /api/v1/mmdb-sets/{name}/upload
GET    /api/v1/mmdb-sets/{name}/download
DELETE /api/v1/mmdb-sets/{name}

GET  /api/v1/openapi.json
```

### 12.2 SQL Schema

See Section 4.2.

### 12.3 Static TOML Example

```toml
listen = { http = "127.0.0.1:8080", socks5 = "127.0.0.1:1080" }
proxy = { http = "127.0.0.1:18080", socks5 = "127.0.0.1:11080" }
dns = { listen = "127.0.0.1:55353", upstream_direct = "system", upstream_proxy = "8.8.8.8:53" }

[proxy_groups.us]
http = "127.0.0.1:28080"
socks5 = "127.0.0.1:21080"

[admin]
enabled = true
listen = "127.0.0.1:9090"
data_dir = "data"
cors_origins = ["http://192.168.1.20:5173"]

[otel]
endpoint = "http://10.0.0.36:4318"
service_name = "autoproxy"
export_interval_secs = 15

# Dynamic configuration lives in data/autoproxy.db and is managed via the Admin API/Web UI;
# this file no longer contains rules/domain_sets/hosts/mmdb.
```

### 12.4 Rule JSON Example

```json
[
  {"id": "r-01", "position": 0, "type": "IpNet", "ipnet": "127.0.0.0/8", "rule": "Direct"},
  {"id": "r-02", "position": 1, "type": "DomainSuffixSet", "set": "anti-ad", "rule": "Block"},
  {"id": "r-03", "position": 2, "type": "DomainSuffixSet", "set": "cn", "rule": "Direct"},
  {"id": "r-04", "position": 3, "type": "DomainKeyword", "keyword": "google", "rule": "Proxy", "group": "us"},
  {"id": "r-05", "position": 4, "type": "Direct", "rule": "Proxy"}
]
```

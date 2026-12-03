use std::{
    collections::{HashMap, HashSet},
    fmt, fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

use aho_corasick::AhoCorasick;
use arc_swap::{ArcSwap, ArcSwapOption};
use maxminddb::Reader;

use crate::{
    config::StaticConfig,
    dns_path_cache::DnsPathCache,
    hosts::Hosts,
    metrics,
    protocol::Protocol,
    proxy_group::ProxyGroups,
    rule::{
        AsyncAutoRules, AsyncRule, AsyncRuleEntry, AutoRules, DirectRule, DomainKeywordRule,
        DomainSuffixSetRule, DynamicRuleConfig, GeoIpRule, IpNetRule, Rule, RuleAction, RuleEntry,
        RuleId, RuleResult,
    },
    store::{MmdbMeta, Snapshot, Store, StoreTx, is_valid_rule_id, is_valid_set_name},
};

pub const MAX_RULES: usize = 10_000;
pub const MAX_DOMAIN_ENTRIES_PER_SET: usize = 2_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub path: String,
    pub code: &'static str,
    pub message: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug)]
pub enum ApplyFailure {
    Revision { expected: u64, current: u64 },
    Config(Vec<ConfigError>),
    Other(anyhow::Error),
}

impl fmt::Display for ApplyFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Revision { expected, current } => {
                write!(
                    f,
                    "revision conflict: expected {expected}, current {current}"
                )
            }
            Self::Config(errors) => {
                let message = errors
                    .iter()
                    .map(|error| error.to_string())
                    .collect::<Vec<_>>()
                    .join("; ");
                f.write_str(&message)
            }
            Self::Other(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ApplyFailure {}

pub struct CompiledSet {
    pub version: i64,
    pub ac: Arc<AhoCorasick>,
    pub count: usize,
}

pub struct CompiledMmdb {
    pub meta: MmdbMeta,
    pub reader: Arc<Reader<Vec<u8>>>,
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

impl DynamicRuntime {
    pub fn empty() -> Self {
        Self {
            revision: 0,
            rules: AutoRules::empty(),
            async_rules: AsyncAutoRules::empty(),
            hosts: Hosts::default(),
            sets: HashMap::new(),
            mmdb: HashMap::new(),
            cache: DnsPathCache::new(),
        }
    }

    pub fn set_versions(&self) -> HashMap<String, i64> {
        self.sets
            .iter()
            .map(|(name, set)| (name.clone(), set.version))
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastApply {
    pub revision: u64,
    pub at: String,
    pub result: &'static str,
    pub duration_ms: u64,
    pub error: Option<String>,
}

#[derive(Default)]
pub struct TrafficStats {
    active_http: AtomicU64,
    active_socks5: AtomicU64,
    connections_total: AtomicU64,
    dns_queries_total: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrafficSnapshot {
    pub active_http_connections: u64,
    pub active_socks5_connections: u64,
    pub connections_total: u64,
    pub dns_queries_total: u64,
}

impl TrafficStats {
    pub fn connection_started(&self, protocol: Protocol) {
        match protocol {
            Protocol::Http => self.active_http.fetch_add(1, Ordering::Relaxed),
            Protocol::Socks5 => self.active_socks5.fetch_add(1, Ordering::Relaxed),
        };
    }

    pub fn connection_finished(&self, protocol: Protocol) {
        match protocol {
            Protocol::Http => self.active_http.fetch_sub(1, Ordering::Relaxed),
            Protocol::Socks5 => self.active_socks5.fetch_sub(1, Ordering::Relaxed),
        };
        self.connections_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_dns_queries(&self) {
        self.dns_queries_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> TrafficSnapshot {
        TrafficSnapshot {
            active_http_connections: self.active_http.load(Ordering::Relaxed),
            active_socks5_connections: self.active_socks5.load(Ordering::Relaxed),
            connections_total: self.connections_total.load(Ordering::Relaxed),
            dns_queries_total: self.dns_queries_total.load(Ordering::Relaxed),
        }
    }
}

pub struct AppState {
    pub static_config: Arc<StaticConfig>,
    pub proxies: Arc<ProxyGroups>,
    pub store: Arc<Store>,
    pub data_dir: PathBuf,
    pub traffic: TrafficStats,
    dynamic: Arc<ArcSwap<DynamicRuntime>>,
    last_apply: Arc<ArcSwapOption<LastApply>>,
    apply_lock: Arc<tokio::sync::Mutex<()>>,
}

impl AppState {
    pub fn new(
        static_config: StaticConfig,
        store: Store,
        data_dir: PathBuf,
    ) -> anyhow::Result<Self> {
        let proxies = Arc::new(static_config.build_proxy_groups()?);
        let static_config = Arc::new(static_config);
        let store = Arc::new(store);

        let snapshot = store.snapshot(&Snapshot::empty())?;
        let runtime = compile_dynamic(
            &static_config,
            &proxies,
            &data_dir,
            &snapshot,
            &DynamicRuntime::empty(),
        )
        .map_err(config_errors_to_anyhow)?;
        cleanup_mmdb_dir(&data_dir, &runtime.mmdb);
        metrics::dns_cache_entries(runtime.cache.len());

        Ok(Self {
            static_config,
            proxies,
            store,
            data_dir,
            traffic: TrafficStats::default(),
            dynamic: Arc::new(ArcSwap::from_pointee(runtime)),
            last_apply: Arc::new(ArcSwapOption::empty()),
            apply_lock: Arc::new(tokio::sync::Mutex::new(())),
        })
    }

    pub fn load(&self) -> Arc<DynamicRuntime> {
        self.dynamic.load_full()
    }

    pub fn revision(&self) -> u64 {
        self.dynamic.load().revision
    }

    pub fn last_apply(&self) -> Option<Arc<LastApply>> {
        self.last_apply.load_full()
    }

    pub fn dns_cache_len(&self) -> usize {
        self.dynamic.load().cache.len()
    }

    /// Report the active snapshot's DNS path cache size to the global gauge so
    /// in-flight queries on superseded snapshots cannot overwrite it.
    pub fn record_dns_cache_metrics(&self) {
        metrics::dns_cache_entries(self.dns_cache_len());
    }

    /// Mutate the SQLite state and compile a replacement runtime in one
    /// transaction. The revision is bumped inside the transaction so it only
    /// becomes visible if compilation succeeds.
    pub async fn apply<F>(
        &self,
        expected_revision: Option<u64>,
        mutate: F,
    ) -> Result<u64, ApplyFailure>
    where
        F: FnOnce(&StoreTx<'_>) -> anyhow::Result<()> + Send + 'static,
    {
        self.apply_with(expected_revision, mutate)
            .await
            .map(|(revision, ())| revision)
    }

    /// Like [`apply`](Self::apply), but returns a value produced by `mutate`
    /// (for example the number of inserted rows) together with the new revision.
    pub async fn apply_with<F, T>(
        &self,
        expected_revision: Option<u64>,
        mutate: F,
    ) -> Result<(u64, T), ApplyFailure>
    where
        F: FnOnce(&StoreTx<'_>) -> anyhow::Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let guard = self.apply_lock.clone().lock_owned().await;
        let started = Instant::now();
        let previous = self.load();
        let previous_versions = previous.set_versions();

        let static_config = self.static_config.clone();
        let proxies = self.proxies.clone();
        let store = self.store.clone();
        let data_dir = self.data_dir.clone();
        let dynamic = self.dynamic.clone();
        let last_apply = self.last_apply.clone();

        let applied = tokio::task::spawn_blocking(move || {
            let _guard = guard;
            let mut compile_attempted = false;
            let result = store.write(|tx| {
                if let Some(expected) = expected_revision {
                    let current = tx.revision()?;
                    if current != expected {
                        return Err(anyhow::Error::new(ApplyFailure::Revision {
                            expected,
                            current,
                        }));
                    }
                }

                let value = mutate(tx)?;
                let revision = tx.bump_revision()?;
                let snapshot = tx.snapshot_since(&previous_versions)?;
                compile_attempted = true;
                let runtime =
                    compile_dynamic(&static_config, &proxies, &data_dir, &snapshot, &previous)
                        .map_err(|errors| anyhow::Error::new(ApplyFailure::Config(errors)))?;
                Ok((revision, runtime, value))
            });

            match result {
                Ok((revision, runtime, value)) => {
                    let cache_len = runtime.cache.len();
                    let runtime = Arc::new(runtime);
                    dynamic.store(runtime.clone());
                    last_apply.store(Some(Arc::new(LastApply {
                        revision,
                        at: jiff::Timestamp::now().to_string(),
                        result: "ok",
                        duration_ms: started.elapsed().as_millis() as u64,
                        error: None,
                    })));
                    metrics::dns_cache_entries(cache_len);
                    cleanup_mmdb_dir(&data_dir, &runtime.mmdb);
                    Ok((revision, value))
                }
                Err(error) => {
                    if compile_attempted {
                        last_apply.store(Some(Arc::new(LastApply {
                            revision: previous.revision,
                            at: jiff::Timestamp::now().to_string(),
                            result: "error",
                            duration_ms: started.elapsed().as_millis() as u64,
                            error: Some(error.to_string()),
                        })));
                    }
                    cleanup_mmdb_dir(&data_dir, &previous.mmdb);
                    Err(error)
                }
            }
        })
        .await;

        match applied {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(error)) => Err(match error.downcast::<ApplyFailure>() {
                Ok(failure) => failure,
                Err(error) => ApplyFailure::Other(error),
            }),
            Err(error) => Err(ApplyFailure::Other(anyhow::Error::new(error))),
        }
    }
}

/// Compile a snapshot into an immutable runtime.
///
/// Sets and MMDBs that have not changed since `previous` are reused; changed
/// sets use the entries loaded by `Store::snapshot_since`, changed MMDBs are
/// opened from `data_dir` (relative `file` values resolve there).
pub fn compile_dynamic(
    _static_config: &StaticConfig,
    proxies: &ProxyGroups,
    data_dir: &Path,
    snapshot: &Snapshot,
    previous: &DynamicRuntime,
) -> Result<DynamicRuntime, Vec<ConfigError>> {
    let mut errors = Vec::new();
    let mut sets = HashMap::new();

    for (name, meta) in &snapshot.sets {
        if !is_valid_set_name(name) {
            errors.push(ConfigError {
                path: format!("/domain_sets/{name}"),
                code: "invalid_domain_set_name",
                message: "domain set name must be 1-128 chars of [A-Za-z0-9._-]".to_string(),
            });
            continue;
        }
        if let Some(previous_set) = previous.sets.get(name)
            && previous_set.version == meta.version
        {
            if previous_set.count > MAX_DOMAIN_ENTRIES_PER_SET {
                errors.push(ConfigError {
                    path: format!("/domain_sets/{name}"),
                    code: "max_domain_entries_exceeded",
                    message: format!(
                        "domain set '{name}' has {} entries, exceeding maximum {}",
                        previous_set.count, MAX_DOMAIN_ENTRIES_PER_SET
                    ),
                });
                continue;
            }
            sets.insert(name.clone(), previous_set.clone());
            continue;
        }

        let Some(entries) = snapshot.set_entries.get(name) else {
            errors.push(ConfigError {
                path: format!("/domain_sets/{name}"),
                code: "missing_entries",
                message: "domain set changed but its entries were not loaded".to_string(),
            });
            continue;
        };

        if entries.len() > MAX_DOMAIN_ENTRIES_PER_SET {
            errors.push(ConfigError {
                path: format!("/domain_sets/{name}"),
                code: "max_domain_entries_exceeded",
                message: format!(
                    "domain set '{name}' has {} entries, exceeding maximum {}",
                    entries.len(),
                    MAX_DOMAIN_ENTRIES_PER_SET
                ),
            });
            continue;
        }

        let patterns = entries.iter().map(|entry| entry.domain.as_str());
        match AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(patterns)
        {
            Ok(ac) => {
                sets.insert(
                    name.clone(),
                    Arc::new(CompiledSet {
                        version: meta.version,
                        ac: Arc::new(ac),
                        count: entries.len(),
                    }),
                );
            }
            Err(error) => errors.push(ConfigError {
                path: format!("/domain_sets/{name}"),
                code: "invalid_domain_set",
                message: error.to_string(),
            }),
        }
    }

    let mut mmdb = HashMap::new();
    for (name, meta) in &snapshot.mmdb {
        if !is_valid_set_name(name) {
            errors.push(ConfigError {
                path: format!("/mmdb_sets/{name}"),
                code: "invalid_mmdb_name",
                message: "MMDB set name must be 1-128 chars of [A-Za-z0-9._-]".to_string(),
            });
            continue;
        }
        if let Some(previous_mmdb) = previous.mmdb.get(name)
            && previous_mmdb.meta.sha256 == meta.sha256
        {
            mmdb.insert(name.clone(), previous_mmdb.clone());
            continue;
        }

        let path = resolve_data_path(data_dir, &meta.file);
        match Reader::open_readfile(&path) {
            Ok(reader) => {
                mmdb.insert(
                    name.clone(),
                    Arc::new(CompiledMmdb {
                        meta: meta.clone(),
                        reader: Arc::new(reader),
                    }),
                );
            }
            Err(error) => errors.push(ConfigError {
                path: format!("/mmdb_sets/{name}/file"),
                code: "invalid_mmdb",
                message: format!("{}: {error}", path.display()),
            }),
        }
    }

    let hosts = match Hosts::from_entries(&snapshot.hosts) {
        Ok(hosts) => hosts,
        Err(error) => {
            errors.push(ConfigError {
                path: "/hosts".to_string(),
                code: "invalid_hosts",
                message: error.to_string(),
            });
            Hosts::default()
        }
    };

    let mut sync_entries = Vec::new();
    let mut async_entries = Vec::new();

    if snapshot.rules.len() > MAX_RULES {
        errors.push(ConfigError {
            path: "/rules".to_string(),
            code: "max_rules_exceeded",
            message: format!(
                "rules count {} exceeds maximum {}",
                snapshot.rules.len(),
                MAX_RULES
            ),
        });
    }

    for record in &snapshot.rules {
        if !is_valid_rule_id(&record.id) {
            errors.push(ConfigError {
                path: format!("/rules/{}", record.id),
                code: "invalid_rule_id",
                message: "rule id must be non-empty [A-Za-z0-9_-] and not 'reorder'".to_string(),
            });
            continue;
        }
        let id = RuleId::new(record.id.clone());
        let config: DynamicRuleConfig = match serde_json::from_str(&record.config) {
            Ok(config) => config,
            Err(error) => {
                errors.push(ConfigError {
                    path: format!("/rules/{id}/config"),
                    code: "invalid_rule",
                    message: error.to_string(),
                });
                continue;
            }
        };

        let position = record.position;
        match config {
            DynamicRuleConfig::Direct { rule, group, .. } => {
                let Some(result) =
                    resolve_dynamic_rule(rule, group.as_deref(), proxies, &id, &mut errors)
                else {
                    continue;
                };
                push_both(
                    &mut sync_entries,
                    &mut async_entries,
                    id,
                    "Direct",
                    position,
                    Arc::new(DirectRule::new(result)),
                );
            }
            DynamicRuleConfig::IpNet {
                ipnet, rule, group, ..
            } => {
                let Some(result) =
                    resolve_dynamic_rule(rule, group.as_deref(), proxies, &id, &mut errors)
                else {
                    continue;
                };
                let rule = match IpNetRule::new(&ipnet, result) {
                    Ok(rule) => Arc::new(rule),
                    Err(error) => {
                        errors.push(ConfigError {
                            path: format!("/rules/{id}/ipnet"),
                            code: "invalid_ipnet",
                            message: error.to_string(),
                        });
                        continue;
                    }
                };
                push_both(
                    &mut sync_entries,
                    &mut async_entries,
                    id,
                    "IpNet",
                    position,
                    rule,
                );
            }
            DynamicRuleConfig::DomainKeyword {
                keyword,
                rule,
                group,
                ..
            } => {
                let Some(result) =
                    resolve_dynamic_rule(rule, group.as_deref(), proxies, &id, &mut errors)
                else {
                    continue;
                };
                if keyword.trim().is_empty() {
                    errors.push(ConfigError {
                        path: format!("/rules/{id}/keyword"),
                        code: "empty_keyword",
                        message: "keyword must not be empty".to_string(),
                    });
                    continue;
                }
                push_both(
                    &mut sync_entries,
                    &mut async_entries,
                    id,
                    "DomainKeyword",
                    position,
                    Arc::new(DomainKeywordRule::new(keyword, result)),
                );
            }
            DynamicRuleConfig::DomainSuffixSet {
                set, rule, group, ..
            } => {
                let Some(result) =
                    resolve_dynamic_rule(rule, group.as_deref(), proxies, &id, &mut errors)
                else {
                    continue;
                };
                let Some(compiled) = sets.get(&set) else {
                    errors.push(ConfigError {
                        path: format!("/rules/{id}/set"),
                        code: "unknown_domain_set",
                        message: format!("domain set '{set}' is not configured"),
                    });
                    continue;
                };
                push_both(
                    &mut sync_entries,
                    &mut async_entries,
                    id,
                    "DomainSuffixSet",
                    position,
                    Arc::new(DomainSuffixSetRule::new(compiled.ac.clone(), result)),
                );
            }
            DynamicRuleConfig::GeoIp {
                mmdb: mmdb_name,
                country,
                rule,
                group,
                ..
            } => {
                let Some(result) =
                    resolve_dynamic_rule(rule, group.as_deref(), proxies, &id, &mut errors)
                else {
                    continue;
                };
                if !valid_country(&country) {
                    errors.push(ConfigError {
                        path: format!("/rules/{id}/country"),
                        code: "invalid_country",
                        message: format!("country must be two uppercase letters, got {country:?}"),
                    });
                    continue;
                }
                let Some(compiled) = mmdb.get(&mmdb_name) else {
                    errors.push(ConfigError {
                        path: format!("/rules/{id}/mmdb"),
                        code: "unknown_mmdb",
                        message: format!("MMDB set '{mmdb_name}' is not configured"),
                    });
                    continue;
                };
                async_entries.push(AsyncRuleEntry {
                    id,
                    rule_type: "GeoIp",
                    position,
                    rule: Arc::new(GeoIpRule::new(compiled.reader.clone(), country, result)),
                });
            }
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    Ok(DynamicRuntime {
        revision: snapshot.revision,
        rules: AutoRules::new(sync_entries),
        async_rules: AsyncAutoRules::new(async_entries),
        hosts,
        sets,
        mmdb,
        cache: DnsPathCache::new(),
    })
}

fn resolve_dynamic_rule(
    action: RuleAction,
    group: Option<&str>,
    proxies: &ProxyGroups,
    id: &RuleId,
    errors: &mut Vec<ConfigError>,
) -> Option<RuleResult> {
    match action {
        RuleAction::Proxy => match proxies.resolve(group) {
            Ok(group) => Some(RuleResult::Proxy(group)),
            Err(error) => {
                errors.push(ConfigError {
                    path: format!("/rules/{id}/group"),
                    code: "unknown_proxy_group",
                    message: error.to_string(),
                });
                None
            }
        },
        RuleAction::Direct | RuleAction::Block | RuleAction::NotFound => {
            if let Some(group) = group {
                errors.push(ConfigError {
                    path: format!("/rules/{id}/group"),
                    code: "group_not_allowed",
                    message: format!("proxy group '{group}' is only valid with rule = \"Proxy\""),
                });
                return None;
            }
            Some(match action {
                RuleAction::Direct => RuleResult::Direct,
                RuleAction::Block => RuleResult::Block,
                RuleAction::NotFound => RuleResult::NotFound,
                RuleAction::Proxy => unreachable!(),
            })
        }
    }
}

fn push_both<T>(
    sync: &mut Vec<RuleEntry>,
    async_rules: &mut Vec<AsyncRuleEntry>,
    id: RuleId,
    rule_type: &'static str,
    position: i64,
    rule: Arc<T>,
) where
    T: Rule + AsyncRule + 'static,
{
    let sync_rule: Arc<dyn Rule> = rule.clone();
    let async_rule: Arc<dyn AsyncRule> = rule;
    sync.push(RuleEntry {
        id: id.clone(),
        rule_type,
        position,
        rule: sync_rule,
    });
    async_rules.push(AsyncRuleEntry {
        id,
        rule_type,
        position,
        rule: async_rule,
    });
}

fn valid_country(country: &str) -> bool {
    country.len() == 2 && country.bytes().all(|byte| byte.is_ascii_uppercase())
}

fn resolve_data_path(data_dir: &Path, file: &str) -> PathBuf {
    let path = Path::new(file);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        data_dir.join(path)
    }
}

fn cleanup_mmdb_dir(data_dir: &Path, active: &HashMap<String, Arc<CompiledMmdb>>) {
    let mmdb_dir = data_dir.join("mmdb");
    let Ok(entries) = fs::read_dir(&mmdb_dir) else {
        return;
    };
    let referenced = active
        .values()
        .map(|compiled| resolve_data_path(data_dir, &compiled.meta.file))
        .collect::<HashSet<_>>();

    for entry in entries.flatten() {
        let path = entry.path();
        if referenced.contains(&path) || !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if name.ends_with(".mmdb") || name.starts_with(".tmp-upload-") {
            let _ = fs::remove_file(&path);
        }
    }
}

fn config_errors_to_anyhow(errors: Vec<ConfigError>) -> anyhow::Error {
    let message = errors
        .iter()
        .map(|error| error.to_string())
        .collect::<Vec<_>>()
        .join("; ");
    anyhow::anyhow!("{message}")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::{
        config::{AdminConfig, DnsConfig, Listen, Proxy},
        store::{DomainEntry, DomainSetMeta, RuleRecord},
        telemetry::OtelConfig,
    };

    fn static_config() -> StaticConfig {
        StaticConfig {
            listen: Listen {
                http: "127.0.0.1:8080".to_string(),
                socks5: "127.0.0.1:1080".to_string(),
            },
            proxy: Proxy {
                http: "127.0.0.1:18080".to_string(),
                socks5: "127.0.0.1:11080".to_string(),
            },
            proxy_groups: BTreeMap::new(),
            dns: DnsConfig {
                listen: "127.0.0.1:55353".to_string(),
                upstream_direct: "system".to_string(),
                upstream_proxy: "8.8.8.8:53".to_string(),
            },
            admin: AdminConfig::default(),
            otel: OtelConfig::default(),
            macos_logging: None,
        }
    }

    fn snapshot_with_rules() -> Snapshot {
        let mut snapshot = Snapshot::empty();
        snapshot.revision = 1;
        snapshot.sets.insert(
            "ads".to_string(),
            DomainSetMeta {
                name: "ads".to_string(),
                description: None,
                version: 1,
                created_at: "0".to_string(),
                updated_at: "0".to_string(),
            },
        );
        snapshot.set_entries.insert(
            "ads".to_string(),
            vec![DomainEntry {
                domain: "ads.example.com".to_string(),
                note: None,
            }],
        );
        snapshot.rules = vec![
            RuleRecord {
                id: "r1".to_string(),
                position: 0,
                config: r#"{"type":"DomainSuffixSet","set":"ads","rule":"Block"}"#.to_string(),
            },
            RuleRecord {
                id: "r2".to_string(),
                position: 1,
                config: r#"{"type":"Direct","rule":"Proxy"}"#.to_string(),
            },
        ];
        snapshot
    }

    #[test]
    fn compiles_dynamic_rules_and_explains_the_match() {
        let config = static_config();
        let proxies = config.build_proxy_groups().unwrap();
        let snapshot = snapshot_with_rules();
        let runtime = compile_dynamic(
            &config,
            &proxies,
            Path::new("/tmp"),
            &snapshot,
            &DynamicRuntime::empty(),
        )
        .unwrap();

        assert_eq!(
            runtime.rules.apply_proxy_rules("sub.ads.example.com"),
            RuleResult::Block
        );

        let (result, trace) = runtime.rules.explain("other.example.com");
        assert_eq!(result, RuleResult::Proxy(proxies.default_id()));
        assert_eq!(trace.len(), 2);
        assert_eq!(trace[0].rule_id.as_str(), "r1");
        assert_eq!(trace[0].result, RuleResult::NotFound);
        assert_eq!(trace[1].rule_id.as_str(), "r2");
    }

    #[test]
    fn empty_domain_set_compiles() {
        let config = static_config();
        let proxies = config.build_proxy_groups().unwrap();
        let mut snapshot = Snapshot::empty();
        snapshot.revision = 1;
        snapshot.sets.insert(
            "empty".to_string(),
            DomainSetMeta {
                name: "empty".to_string(),
                description: None,
                version: 1,
                created_at: "0".to_string(),
                updated_at: "0".to_string(),
            },
        );
        snapshot.set_entries.insert("empty".to_string(), Vec::new());
        snapshot.rules.push(RuleRecord {
            id: "r1".to_string(),
            position: 0,
            config: r#"{"type":"DomainSuffixSet","set":"empty","rule":"Block"}"#.to_string(),
        });

        let runtime = compile_dynamic(
            &config,
            &proxies,
            Path::new("/tmp"),
            &snapshot,
            &DynamicRuntime::empty(),
        )
        .unwrap();
        assert_eq!(
            runtime.rules.apply_proxy_rules("example.com"),
            RuleResult::Direct
        );
    }

    #[test]
    fn unchanged_sets_reuse_the_compiled_matcher() {
        let config = static_config();
        let proxies = config.build_proxy_groups().unwrap();
        let snapshot = snapshot_with_rules();
        let first = compile_dynamic(
            &config,
            &proxies,
            Path::new("/tmp"),
            &snapshot,
            &DynamicRuntime::empty(),
        )
        .unwrap();

        let mut next = snapshot.clone();
        next.revision = 2;
        next.rules[1].config = r#"{"type":"Direct","rule":"Direct"}"#.to_string();

        let second = compile_dynamic(&config, &proxies, Path::new("/tmp"), &next, &first).unwrap();
        assert!(Arc::ptr_eq(&first.sets["ads"], &second.sets["ads"]));
        assert_eq!(
            second.rules.apply_proxy_rules("ads.example.com"),
            RuleResult::Block
        );
        assert_eq!(
            second.rules.apply_proxy_rules("other.example.com"),
            RuleResult::Direct
        );
    }

    #[test]
    fn unknown_group_is_reported_with_a_rule_path() {
        let config = static_config();
        let proxies = config.build_proxy_groups().unwrap();
        let mut snapshot = Snapshot::empty();
        snapshot.rules.push(RuleRecord {
            id: "bad".to_string(),
            position: 0,
            config: r#"{"type":"Direct","rule":"Proxy","group":"missing"}"#.to_string(),
        });

        let errors = match compile_dynamic(
            &config,
            &proxies,
            Path::new("/tmp"),
            &snapshot,
            &DynamicRuntime::empty(),
        ) {
            Ok(_) => panic!("expected compile error"),
            Err(errors) => errors,
        };
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].path, "/rules/bad/group");
        assert_eq!(errors[0].code, "unknown_proxy_group");
    }

    #[test]
    fn rejects_more_than_max_rules() {
        let config = static_config();
        let proxies = config.build_proxy_groups().unwrap();
        let mut snapshot = Snapshot::empty();
        snapshot.rules = (0..=MAX_RULES)
            .map(|index| RuleRecord {
                id: format!("r-{index}"),
                position: index as i64,
                config: r#"{"type":"Direct","rule":"Direct"}"#.to_string(),
            })
            .collect();

        let errors = match compile_dynamic(
            &config,
            &proxies,
            Path::new("/tmp"),
            &snapshot,
            &DynamicRuntime::empty(),
        ) {
            Ok(_) => panic!("expected max_rules_exceeded error"),
            Err(errors) => errors,
        };
        assert!(
            errors
                .iter()
                .any(|error| error.path == "/rules" && error.code == "max_rules_exceeded"),
            "{errors:?}"
        );
    }

    #[tokio::test]
    async fn app_state_applies_reuses_and_rolls_back() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("autoproxy.db")).unwrap();
        let state = AppState::new(static_config(), store, dir.path().to_path_buf()).unwrap();

        let revision = state
            .apply(Some(0), |tx| {
                tx.insert_domain_set("ads", None)?;
                tx.replace_entries(
                    "ads",
                    &[DomainEntry {
                        domain: "ads.example.com".to_string(),
                        note: None,
                    }],
                )?;
                tx.insert_rule(&RuleRecord {
                    id: "r1".to_string(),
                    position: 0,
                    config: r#"{"type":"DomainSuffixSet","set":"ads","rule":"Block"}"#.to_string(),
                })?;
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(revision, 1);
        assert_eq!(state.revision(), 1);

        let first = state.load();
        assert_eq!(
            first.rules.apply_proxy_rules("ads.example.com"),
            RuleResult::Block
        );
        let first_set = first.sets["ads"].clone();

        state
            .apply(Some(1), |tx| {
                tx.upsert_rule(&RuleRecord {
                    id: "r1".to_string(),
                    position: 0,
                    config: r#"{"type":"Direct","rule":"Proxy"}"#.to_string(),
                })?;
                Ok(())
            })
            .await
            .unwrap();

        let second = state.load();
        assert!(Arc::ptr_eq(&first_set, &second.sets["ads"]));
        assert_eq!(
            second.rules.apply_proxy_rules("ads.example.com"),
            RuleResult::Proxy(state.proxies.default_id())
        );

        let before = state.revision();
        let result = state
            .apply(Some(before), |tx| {
                tx.insert_rule(&RuleRecord {
                    id: "bad".to_string(),
                    position: 1,
                    config: r#"{"type":"Direct","rule":"Proxy","group":"missing"}"#.to_string(),
                })?;
                Ok(())
            })
            .await;
        assert!(result.is_err());
        assert_eq!(state.revision(), before);
        let (_, trace) = state.load().rules.explain("bad.example.com");
        assert!(trace.iter().all(|trace| trace.rule_id.as_str() != "bad"));

        // An in-flight DNS reply writing into an older snapshot's cache must
        // not affect the active snapshot's reported cache size.
        first
            .cache
            .insert("1.2.3.4".parse().unwrap(), RuleResult::Direct, 60);
        assert_eq!(first.cache.len(), 1);
        assert_eq!(state.dns_cache_len(), 0);
        state.record_dns_cache_metrics();
    }
}

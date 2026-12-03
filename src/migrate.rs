use std::{
    collections::{BTreeMap, HashMap},
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, anyhow, bail};
use maxminddb::Reader;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{
    config::{ConfigFile, LEGACY_DYNAMIC_KEYS},
    hosts::Hosts,
    rule::{DomainSetConfig, DynamicRuleConfig, MmdbSetConfig, RuleConfig},
    runtime::{ConfigError, DynamicRuntime, compile_dynamic},
    store::{
        DomainEntry, DomainSetMeta, HostEntry, MmdbMeta, RuleRecord, Snapshot, Store,
        create_private_dir, is_valid_set_name, parse_domain_text, set_private_file_permissions,
    },
};

#[derive(Default, Deserialize)]
#[serde(default)]
struct LegacyDynamic {
    rules: Vec<RuleConfig>,
    domain_sets: Vec<DomainSetConfig>,
    mmdb_sets: Vec<MmdbSetConfig>,
    mmdb: Option<String>,
    hosts_ipv4: Option<String>,
    hosts_ipv6: Option<String>,
}

#[derive(Debug, Clone)]
pub struct MigrationSummary {
    pub rules: usize,
    pub domain_sets: usize,
    pub domain_entries: usize,
    pub hosts: usize,
    pub mmdb_sets: usize,
    pub db_path: PathBuf,
    pub backup_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckSummary {
    pub revision: u64,
    pub rules: usize,
    pub domain_sets: usize,
    pub hosts: usize,
    pub mmdb_sets: usize,
}

struct MigratedData {
    rules: Vec<RuleRecord>,
    sets: BTreeMap<String, Vec<DomainEntry>>,
    hosts: Vec<HostEntry>,
    mmdb: BTreeMap<String, MmdbMeta>,
}

/// One-time migration from the v1 TOML + text files to SQLite.
///
/// The database is built at a temporary path, validated by compiling it, and
/// only then renamed into place. The TOML rewrite happens last and keeps a
/// `.bak` of the original file.
pub fn run(config_path: &Path, force: bool) -> anyhow::Result<MigrationSummary> {
    let config_file = ConfigFile::load(config_path)?;
    if config_file.legacy_keys.is_empty() {
        bail!(
            "{} has no legacy dynamic config (rules/domain_sets/hosts/mmdb); nothing to migrate",
            config_file.path.display()
        );
    }

    let original = fs::read_to_string(&config_file.path)
        .with_context(|| format!("read {}", config_file.path.display()))?;
    let legacy: LegacyDynamic = toml::from_str(&original).context("parse legacy dynamic config")?;

    let data_dir = config_file.data_dir();
    let db_path = data_dir.join("autoproxy.db");
    if db_path.exists() && !force {
        bail!(
            "database {} already exists; pass --force to replace it",
            db_path.display()
        );
    }

    let migrated = build_migration(&config_file, &legacy, &data_dir)?;
    let proxies = config_file.config.build_proxy_groups()?;
    let snapshot = migration_snapshot(&migrated);
    if let Err(errors) = compile_dynamic(
        &config_file.config,
        &proxies,
        &data_dir,
        &snapshot,
        &DynamicRuntime::empty(),
    ) {
        bail!(
            "migrated config does not compile:\n{}",
            format_errors(&errors)
        );
    }

    write_database(&migrated, &data_dir, &db_path, force)?;
    let backup_path = rewrite_static_toml(&config_file.path, &original)?;

    Ok(MigrationSummary {
        rules: migrated.rules.len(),
        domain_sets: migrated.sets.len(),
        domain_entries: migrated.sets.values().map(Vec::len).sum(),
        hosts: migrated.hosts.len(),
        mmdb_sets: migrated.mmdb.len(),
        db_path,
        backup_path,
    })
}

/// Validate the static TOML and the SQLite database without starting listeners.
pub fn check(config_path: &Path) -> anyhow::Result<CheckSummary> {
    let config_file = ConfigFile::load(config_path)?;
    if !config_file.legacy_keys.is_empty() {
        bail!(
            "{} still contains legacy dynamic keys: {}; run `autoproxy migrate` first",
            config_file.path.display(),
            config_file.legacy_keys.join(", ")
        );
    }

    let data_dir = config_file.data_dir();
    let db_path = data_dir.join("autoproxy.db");
    let snapshot = if db_path.exists() {
        if !db_path.is_file() {
            bail!(
                "database path {} exists and is not a regular file",
                db_path.display()
            );
        }
        Store::snapshot_read_only(&db_path)?
    } else {
        Snapshot::empty()
    };

    let proxies = config_file.config.build_proxy_groups()?;
    if let Err(errors) = compile_dynamic(
        &config_file.config,
        &proxies,
        &data_dir,
        &snapshot,
        &DynamicRuntime::empty(),
    ) {
        bail!("configuration check failed:\n{}", format_errors(&errors));
    }

    Ok(CheckSummary {
        revision: snapshot.revision,
        rules: snapshot.rules.len(),
        domain_sets: snapshot.sets.len(),
        hosts: snapshot.hosts.len(),
        mmdb_sets: snapshot.mmdb.len(),
    })
}

fn build_migration(
    config_file: &ConfigFile,
    legacy: &LegacyDynamic,
    data_dir: &Path,
) -> anyhow::Result<MigratedData> {
    let config_dir = &config_file.dir;
    let mut sets = BTreeMap::<String, Vec<DomainEntry>>::new();
    let mut file_sets = HashMap::<String, String>::new();

    for ds in &legacy.domain_sets {
        if !is_valid_set_name(&ds.name) {
            bail!(
                "invalid domain set name {:?} in legacy config: expected 1-128 chars of [A-Za-z0-9._-]",
                ds.name
            );
        }
        if sets.contains_key(&ds.name) {
            bail!("duplicate domain set '{}' in legacy config", ds.name);
        }
        let path = resolve_legacy_path(config_dir, &ds.file);
        let entries = load_domain_entries(&path)?;
        file_sets
            .entry(path_key(&path))
            .or_insert_with(|| ds.name.clone());
        sets.insert(ds.name.clone(), entries);
    }

    let mut mmdb_sources = BTreeMap::<String, PathBuf>::new();
    for ms in &legacy.mmdb_sets {
        if !is_valid_set_name(&ms.name) {
            bail!(
                "invalid MMDB set name {:?} in legacy config: expected 1-128 chars of [A-Za-z0-9._-]",
                ms.name
            );
        }
        if mmdb_sources.contains_key(&ms.name) {
            bail!("duplicate MMDB set '{}' in legacy config", ms.name);
        }
        let path = resolve_legacy_path(config_dir, &ms.file);
        if !path.is_file() {
            bail!("MMDB file {} does not exist", path.display());
        }
        mmdb_sources.insert(ms.name.clone(), path);
    }

    if let Some(global) = &legacy.mmdb {
        let path = resolve_legacy_path(config_dir, global);
        if !path.is_file() {
            bail!("global MMDB file {} does not exist", path.display());
        }
        if let Some(existing) = mmdb_sources.get("default") {
            if existing != &path {
                bail!("global mmdb conflicts with mmdb_sets.default");
            }
        } else {
            mmdb_sources.insert("default".to_string(), path);
        }
    }

    let hosts_ipv4 = legacy
        .hosts_ipv4
        .as_ref()
        .map(|path| resolve_legacy_path(config_dir, path))
        .map(|path| path.to_string_lossy().into_owned());
    let hosts_ipv6 = legacy
        .hosts_ipv6
        .as_ref()
        .map(|path| resolve_legacy_path(config_dir, path))
        .map(|path| path.to_string_lossy().into_owned());
    let hosts = Hosts::load_entries(hosts_ipv4.as_deref(), hosts_ipv6.as_deref())?;

    let mut mmdb = BTreeMap::new();
    for (name, source) in &mmdb_sources {
        mmdb.insert(name.clone(), copy_mmdb(data_dir, name, source)?);
    }

    let mut rules = Vec::with_capacity(legacy.rules.len());
    for (index, rule) in legacy.rules.iter().enumerate() {
        let config = match rule {
            RuleConfig::Direct { rule, group } => DynamicRuleConfig::Direct {
                rule: *rule,
                group: group.clone(),
                description: None,
            },
            RuleConfig::IpNet { ipnet, rule, group } => DynamicRuleConfig::IpNet {
                ipnet: ipnet.clone(),
                rule: *rule,
                group: group.clone(),
                description: None,
            },
            RuleConfig::DomainKeyword {
                keyword,
                rule,
                group,
            } => DynamicRuleConfig::DomainKeyword {
                keyword: keyword.clone(),
                rule: *rule,
                group: group.clone(),
                description: None,
            },
            RuleConfig::DomainSuffixSet {
                name,
                file,
                rule,
                group,
            } => DynamicRuleConfig::DomainSuffixSet {
                set: resolve_domain_set(name, file, config_dir, &mut sets, &mut file_sets)?,
                rule: *rule,
                group: group.clone(),
                description: None,
            },
            RuleConfig::GeoIp {
                name,
                country,
                rule,
                group,
            } => DynamicRuleConfig::GeoIp {
                mmdb: resolve_mmdb_name(name, &mmdb_sources, legacy.mmdb.is_some())?,
                country: country.clone(),
                rule: *rule,
                group: group.clone(),
                description: None,
            },
        };

        rules.push(RuleRecord {
            id: format!("r-{:03}", index + 1),
            position: index as i64,
            config: serde_json::to_string(&config)?,
        });
    }

    Ok(MigratedData {
        rules,
        sets,
        hosts,
        mmdb,
    })
}

fn resolve_domain_set(
    name: &Option<String>,
    file: &Option<String>,
    config_dir: &Path,
    sets: &mut BTreeMap<String, Vec<DomainEntry>>,
    file_sets: &mut HashMap<String, String>,
) -> anyhow::Result<String> {
    if let Some(name) = name {
        if !sets.contains_key(name) {
            bail!("rule references unknown domain set '{name}'");
        }
        return Ok(name.clone());
    }

    let Some(file) = file else {
        bail!("DomainSuffixSet rule needs either a set name or a file");
    };
    let path = resolve_legacy_path(config_dir, file);
    let key = path_key(&path);
    if let Some(existing) = file_sets.get(&key) {
        return Ok(existing.clone());
    }

    let base = sanitize_set_name(
        path.file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or("set"),
    );
    let mut candidate = base.clone();
    let mut suffix = 2;
    while sets.contains_key(&candidate) {
        candidate = format!("{base}-{suffix}");
        suffix += 1;
    }

    let entries = load_domain_entries(&path)?;
    sets.insert(candidate.clone(), entries);
    file_sets.insert(key, candidate.clone());
    Ok(candidate)
}

fn resolve_mmdb_name(
    name: &Option<String>,
    sources: &BTreeMap<String, PathBuf>,
    global_default: bool,
) -> anyhow::Result<String> {
    if let Some(name) = name {
        if !sources.contains_key(name) {
            bail!("rule references unknown MMDB set '{name}'");
        }
        return Ok(name.clone());
    }

    if global_default && sources.contains_key("default") {
        Ok("default".to_string())
    } else {
        bail!("GeoIp rule without a name requires the global `mmdb` setting");
    }
}

fn load_domain_entries(path: &Path) -> anyhow::Result<Vec<DomainEntry>> {
    let content =
        fs::read_to_string(path).with_context(|| format!("read domain set {}", path.display()))?;
    let parsed = parse_domain_text(&content);
    if !parsed.invalid.is_empty() {
        let detail = parsed
            .invalid
            .iter()
            .take(5)
            .map(|item| format!("line {}: {:?} ({})", item.line, item.value, item.reason))
            .collect::<Vec<_>>()
            .join("; ");
        bail!("{} has invalid domain entries: {detail}", path.display());
    }
    Ok(parsed.entries)
}

fn copy_mmdb(data_dir: &Path, name: &str, source: &Path) -> anyhow::Result<MmdbMeta> {
    // Validate before copying so an invalid database fails with the source
    // path rather than after it has been written into the data directory.
    Reader::open_readfile(source).with_context(|| format!("open MMDB {}", source.display()))?;

    let bytes = fs::read(source).with_context(|| format!("read MMDB {}", source.display()))?;
    let digest = Sha256::digest(&bytes);
    let sha256 = digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let mmdb_dir = data_dir.join("mmdb");
    create_private_dir(&mmdb_dir)
        .with_context(|| format!("create MMDB dir {}", mmdb_dir.display()))?;
    let target = mmdb_dir.join(format!("{sha256}.mmdb"));
    if !target.exists() {
        atomic_write(&target, &bytes)?;
        set_private_file_permissions(&target)
            .with_context(|| format!("set permissions on {}", target.display()))?;
    }

    Ok(MmdbMeta {
        name: name.to_string(),
        file: format!("mmdb/{sha256}.mmdb"),
        sha256,
        size: bytes.len() as i64,
        uploaded_at: jiff::Timestamp::now().to_string(),
    })
}

fn migration_snapshot(data: &MigratedData) -> Snapshot {
    let now = jiff::Timestamp::now().to_string();
    let sets = data
        .sets
        .keys()
        .map(|name| {
            (
                name.clone(),
                DomainSetMeta {
                    name: name.clone(),
                    description: None,
                    version: 1,
                    created_at: now.clone(),
                    updated_at: now.clone(),
                },
            )
        })
        .collect::<HashMap<_, _>>();
    let set_entries = data
        .sets
        .iter()
        .map(|(name, entries)| (name.clone(), entries.clone()))
        .collect::<HashMap<_, _>>();
    let mmdb = data
        .mmdb
        .iter()
        .map(|(name, meta)| (name.clone(), meta.clone()))
        .collect::<HashMap<_, _>>();

    Snapshot {
        revision: 1,
        rules: data.rules.clone(),
        sets,
        set_entries,
        hosts: data.hosts.clone(),
        mmdb,
    }
}

fn write_database(
    data: &MigratedData,
    data_dir: &Path,
    db_path: &Path,
    force: bool,
) -> anyhow::Result<()> {
    let temp = data_dir.join("autoproxy.db.migrate");
    remove_db_files(&temp)?;

    let store = Store::open(&temp)?;
    store.write(|tx| {
        for (name, entries) in &data.sets {
            tx.insert_domain_set(name, None)?;
            tx.replace_entries(name, entries)?;
        }
        for rule in &data.rules {
            tx.insert_rule(rule)?;
        }
        tx.replace_hosts(&data.hosts)?;
        for meta in data.mmdb.values() {
            tx.upsert_mmdb(meta)?;
        }
        tx.bump_revision()?;
        Ok(())
    })?;
    store.checkpoint()?;
    drop(store);
    remove_db_sidecars(&temp)?;

    if db_path.exists() {
        if !force {
            let _ = remove_db_files(&temp);
            bail!(
                "database {} appeared during migration; refusing to overwrite",
                db_path.display()
            );
        }
        remove_db_files(db_path)?;
    }
    fs::rename(&temp, db_path)
        .with_context(|| format!("rename {} to {}", temp.display(), db_path.display()))?;
    Ok(())
}

fn rewrite_static_toml(path: &Path, original: &str) -> anyhow::Result<PathBuf> {
    let mut doc: toml_edit::DocumentMut = original
        .parse()
        .context("parse TOML for the static rewrite")?;
    for key in LEGACY_DYNAMIC_KEYS {
        doc.remove(key);
    }

    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow!("config path has no file name: {}", path.display()))?
        .to_string_lossy()
        .into_owned();
    let backup = path.with_file_name(format!("{file_name}.bak"));
    fs::copy(path, &backup)
        .with_context(|| format!("back up {} to {}", path.display(), backup.display()))?;
    atomic_write(path, doc.to_string().as_bytes())?;
    Ok(backup)
}

fn format_errors(errors: &[ConfigError]) -> String {
    errors
        .iter()
        .map(|error| format!("{}: {}", error.path, error.message))
        .collect::<Vec<_>>()
        .join("\n")
}

fn resolve_legacy_path(config_dir: &Path, raw: &str) -> PathBuf {
    let path = Path::new(raw);
    if path.is_absolute() || path.exists() {
        path.to_path_buf()
    } else {
        config_dir.join(path)
    }
}

fn path_key(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn sanitize_set_name(raw: &str) -> String {
    let mut name = raw
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') {
                ch.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>();
    if name.len() > 120 {
        name.truncate(120);
    }
    let name = name.trim_matches(|ch| matches!(ch, '-' | '.')).to_string();
    if name.is_empty() || !is_valid_set_name(&name) {
        "set".to_string()
    } else {
        name
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow!("path has no file name: {}", path.display()))?
        .to_string_lossy();
    let temp = path.with_file_name(format!(".{file_name}.tmp"));
    fs::write(&temp, bytes).with_context(|| format!("write {}", temp.display()))?;
    fs::rename(&temp, path)
        .with_context(|| format!("rename {} to {}", temp.display(), path.display()))?;
    Ok(())
}

fn remove_db_files(path: &Path) -> anyhow::Result<()> {
    for path in [
        path.to_path_buf(),
        sidecar(path, "-wal"),
        sidecar(path, "-shm"),
    ] {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("remove {}", path.display()));
            }
        }
    }
    Ok(())
}

fn remove_db_sidecars(path: &Path) -> anyhow::Result<()> {
    for path in [sidecar(path, "-wal"), sidecar(path, "-shm")] {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("remove {}", path.display()));
            }
        }
    }
    Ok(())
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn write_config(dir: &tempfile::TempDir) -> PathBuf {
        let path = dir.path().join("autoproxy.toml");
        fs::write(
            &path,
            r#"# keep this comment
listen = { http = "127.0.0.1:8080", socks5 = "127.0.0.1:1080" }
proxy = { http = "127.0.0.1:18080", socks5 = "127.0.0.1:11080" }
dns = { listen = "127.0.0.1:55353", upstream_direct = "system", upstream_proxy = "8.8.8.8:53" }

domain_sets = [{ name = "ads", file = "ads.txt" }]
hosts_ipv4 = "hosts4.txt"

rules = [
    { type = "DomainSuffixSet", name = "ads", rule = "Block" },
    { type = "Direct", rule = "Proxy" },
]

[admin]
enabled = false
data_dir = "data"
"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("ads.txt"),
            "ads.example.com\n# comment\ntracker.example.com\n",
        )
        .unwrap();
        fs::write(dir.path().join("hosts4.txt"), "1.2.3.4 example.com\n").unwrap();
        path
    }

    #[test]
    fn migrates_rules_sets_hosts_and_rewrites_toml() {
        let dir = tempfile::tempdir().unwrap();
        let config = write_config(&dir);
        let summary = run(&config, false).unwrap();

        assert_eq!(summary.rules, 2);
        assert_eq!(summary.domain_sets, 1);
        assert_eq!(summary.domain_entries, 2);
        assert_eq!(summary.hosts, 1);
        assert_eq!(summary.mmdb_sets, 0);
        assert!(summary.db_path.is_file());

        let rewritten = fs::read_to_string(&config).unwrap();
        assert!(rewritten.contains("# keep this comment"), "{rewritten}");
        assert!(!rewritten.contains("domain_sets"), "{rewritten}");
        assert!(!rewritten.contains("hosts_ipv4"), "{rewritten}");
        assert!(!rewritten.contains("rules ="), "{rewritten}");

        let reloaded = ConfigFile::load(&config).unwrap();
        assert!(reloaded.legacy_keys.is_empty());

        let store = Store::open(summary.db_path).unwrap();
        assert_eq!(store.revision().unwrap(), 1);
        assert_eq!(store.rules().unwrap().len(), 2);
        assert_eq!(store.domain_sets().unwrap().len(), 1);
        assert_eq!(store.entries("ads", None, None, 10).unwrap().total, 2);
        assert_eq!(store.hosts().unwrap().len(), 1);

        let checked = check(&config).unwrap();
        assert_eq!(checked.revision, 1);
        assert_eq!(checked.rules, 2);
    }

    #[test]
    fn file_only_suffix_rule_gets_a_generated_set() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("autoproxy.toml");
        fs::write(
            &config,
            r#"
listen = { http = "127.0.0.1:8080", socks5 = "127.0.0.1:1080" }
proxy = { http = "127.0.0.1:18080", socks5 = "127.0.0.1:11080" }
dns = { listen = "127.0.0.1:55353", upstream_direct = "system", upstream_proxy = "8.8.8.8:53" }
rules = [{ type = "DomainSuffixSet", file = "ads.txt", rule = "Block" }]
"#,
        )
        .unwrap();
        fs::write(dir.path().join("ads.txt"), "ads.example.com\n").unwrap();

        let summary = run(&config, false).unwrap();
        let store = Store::open(summary.db_path).unwrap();
        let sets = store.domain_sets().unwrap();
        assert_eq!(sets.len(), 1);
        assert_eq!(sets[0].name, "ads");

        let rules = store.rules().unwrap();
        let rule: DynamicRuleConfig = serde_json::from_str(&rules[0].config).unwrap();
        match rule {
            DynamicRuleConfig::DomainSuffixSet { set, .. } => assert_eq!(set, "ads"),
            other => panic!("unexpected rule {other:?}"),
        }
    }

    #[test]
    fn refuses_to_migrate_a_config_without_legacy_data() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("autoproxy.toml");
        fs::write(
            &config,
            r#"
listen = { http = "127.0.0.1:8080", socks5 = "127.0.0.1:1080" }
proxy = { http = "127.0.0.1:18080", socks5 = "127.0.0.1:11080" }
dns = { listen = "127.0.0.1:55353", upstream_direct = "system", upstream_proxy = "8.8.8.8:53" }
"#,
        )
        .unwrap();

        let error = run(&config, false).unwrap_err().to_string();
        assert!(error.contains("no legacy dynamic config"), "{error}");

        let checked = check(&config).unwrap();
        assert_eq!(
            checked,
            CheckSummary {
                revision: 0,
                rules: 0,
                domain_sets: 0,
                hosts: 0,
                mmdb_sets: 0,
            }
        );
        assert!(!dir.path().join("data").exists());
    }

    #[test]
    fn invalid_domain_lines_block_the_migration() {
        let dir = tempfile::tempdir().unwrap();
        let config = write_config(&dir);
        fs::write(dir.path().join("ads.txt"), "bad domain\n").unwrap();

        let error = run(&config, false).unwrap_err().to_string();
        assert!(error.contains("invalid domain entries"), "{error}");
        assert!(!dir.path().join("data/autoproxy.db").exists());
    }

    #[test]
    fn check_before_migration_reports_the_legacy_keys() {
        let dir = tempfile::tempdir().unwrap();
        let config = write_config(&dir);
        let error = check(&config).unwrap_err().to_string();
        assert!(error.contains("legacy dynamic keys"), "{error}");
        assert!(error.contains("migrate"), "{error}");
    }

    #[test]
    fn force_replaces_an_existing_database() {
        let dir = tempfile::tempdir().unwrap();
        let config = write_config(&dir);
        run(&config, false).unwrap();
        write_config(&dir);
        let error = run(&config, false).unwrap_err().to_string();
        assert!(error.contains("already exists"), "{error}");
        run(&config, true).unwrap();
        assert!(dir.path().join("data/autoproxy.db").is_file());
    }

    #[test]
    fn failed_force_migration_preserves_existing_database() {
        let dir = tempfile::tempdir().unwrap();
        let config = write_config(&dir);
        let summary = run(&config, false).unwrap();

        // Restore a legacy config whose domain set file fails validation.
        write_config(&dir);
        fs::write(dir.path().join("ads.txt"), "bad domain\n").unwrap();

        let error = run(&config, true).unwrap_err().to_string();
        assert!(error.contains("invalid domain entries"), "{error}");

        let store = Store::open(&summary.db_path).unwrap();
        assert_eq!(store.revision().unwrap(), 1);
        assert_eq!(store.rules().unwrap().len(), 2);
        assert_eq!(store.entries("ads", None, None, 10).unwrap().total, 2);
    }

    #[test]
    fn rejects_invalid_legacy_set_names_and_sanitizes_dot_stems() {
        assert_eq!(sanitize_set_name(".."), "set");
        assert_eq!(sanitize_set_name(".Ads.List."), "ads.list");

        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("autoproxy.toml");
        fs::write(
            &config,
            r#"
listen = { http = "127.0.0.1:8080", socks5 = "127.0.0.1:1080" }
proxy = { http = "127.0.0.1:18080", socks5 = "127.0.0.1:11080" }
dns = { listen = "127.0.0.1:55353", upstream_direct = "system", upstream_proxy = "8.8.8.8:53" }
domain_sets = [{ name = "bad/name", file = "ads.txt" }]
rules = [{ type = "DomainSuffixSet", name = "bad/name", rule = "Block" }]
"#,
        )
        .unwrap();
        fs::write(dir.path().join("ads.txt"), "ads.example.com\n").unwrap();

        let error = run(&config, false).unwrap_err().to_string();
        assert!(error.contains("invalid domain set name"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn check_reads_readonly_database_without_writing() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let config = write_config(&dir);
        let summary = run(&config, false).unwrap();

        fs::set_permissions(&summary.db_path, fs::Permissions::from_mode(0o400)).unwrap();
        let checked = check(&config).unwrap();
        assert_eq!(checked.revision, 1);
        assert_eq!(checked.rules, 2);

        let mode = fs::metadata(&summary.db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o400);
        fs::set_permissions(&summary.db_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

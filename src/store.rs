use std::{
    collections::{HashMap, HashSet},
    fs,
    path::Path,
    sync::{Mutex, MutexGuard},
};

use anyhow::{Context, anyhow, bail};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, TransactionBehavior, named_params, params,
};

const SCHEMA_VERSION: i64 = 1;

const SCHEMA: &str = r#"
CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE rules (
    id         TEXT PRIMARY KEY,
    position   INTEGER NOT NULL,
    config     TEXT NOT NULL,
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
"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleRecord {
    pub id: String,
    pub position: i64,
    pub config: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainSetMeta {
    pub name: String,
    pub description: Option<String>,
    pub version: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainEntry {
    pub domain: String,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainEntryPatch {
    pub domain: String,
    /// `None` preserves an existing note on conflict; `Some(note)` sets or
    /// clears (`Some(None)`) the note.
    pub note: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostEntry {
    pub domain: String,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MmdbMeta {
    pub name: String,
    pub file: String,
    pub sha256: String,
    pub size: i64,
    pub uploaded_at: String,
}

#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub revision: u64,
    pub rules: Vec<RuleRecord>,
    pub sets: HashMap<String, DomainSetMeta>,
    /// Entries for sets whose `version` changed since `previous`. Unchanged
    /// sets are intentionally absent so the caller can reuse their compiled
    /// matcher.
    pub set_entries: HashMap<String, Vec<DomainEntry>>,
    pub hosts: Vec<HostEntry>,
    pub mmdb: HashMap<String, MmdbMeta>,
}

impl Snapshot {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn set_versions(&self) -> HashMap<String, i64> {
        self.sets
            .iter()
            .map(|(name, set)| (name.clone(), set.version))
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryPage {
    pub total: u64,
    pub entries: Vec<DomainEntry>,
    pub next_after: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportMode {
    Replace,
    Append,
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct ImportOutcome {
    pub revision: u64,
    pub added: usize,
    pub duplicates: usize,
    pub invalid: Vec<InvalidDomain>,
    pub total: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedDomains {
    pub entries: Vec<DomainEntry>,
    pub duplicates: usize,
    pub invalid: Vec<InvalidDomain>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidDomain {
    pub line: usize,
    pub value: String,
    pub reason: String,
}

/// SQLite-backed dynamic configuration store.
///
/// One write connection serializes mutations; one read connection serves
/// pagination and snapshots. WAL keeps readers working during a write
/// transaction.
pub struct Store {
    write: Mutex<Connection>,
    read: Mutex<Connection>,
}

impl Store {
    pub fn open(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            create_private_dir(parent)
                .with_context(|| format!("create data dir {}", parent.display()))?;
        }

        let mut write =
            Connection::open(path).with_context(|| format!("open database {}", path.display()))?;
        set_private_file_permissions(path)
            .with_context(|| format!("set permissions on {}", path.display()))?;
        configure_write(&write)?;
        migrate(&mut write)?;

        let read = Connection::open(path)
            .with_context(|| format!("open database {} for reads", path.display()))?;
        configure_read(&read)?;

        Ok(Self {
            write: Mutex::new(write),
            read: Mutex::new(read),
        })
    }

    /// Load a full snapshot without creating directories, changing permissions,
    /// or running a write transaction. Used by `autoproxy check`.
    pub fn snapshot_read_only(path: impl AsRef<Path>) -> anyhow::Result<Snapshot> {
        let path = path.as_ref();
        let mut conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("open database {} for read-only check", path.display()))?;
        configure_read(&conn)?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if version != SCHEMA_VERSION {
            bail!(
                "unsupported or uninitialized database schema version {version}; expected {SCHEMA_VERSION}"
            );
        }
        let tx = conn.transaction()?;
        let snapshot = load_snapshot(&tx, &HashMap::new())?;
        tx.commit()?;
        Ok(snapshot)
    }

    pub fn schema_version(&self) -> anyhow::Result<i64> {
        let conn = self.read_conn()?;
        Ok(conn.pragma_query_value(None, "user_version", |row| row.get(0))?)
    }

    /// Flush the WAL into the main database. Used by the migration command
    /// before renaming a freshly built database into place.
    pub fn checkpoint(&self) -> anyhow::Result<()> {
        let conn = self.write_conn()?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    /// Write a compact, consistent copy of the database with `VACUUM INTO`.
    /// The destination must not exist.
    pub fn backup_to(&self, path: &Path) -> anyhow::Result<()> {
        if path.symlink_metadata().is_ok() {
            bail!("backup destination already exists: {}", path.display());
        }
        let conn = self.write_conn()?;
        conn.execute("VACUUM INTO ?1", [path.to_string_lossy().as_ref()])?;
        set_private_file_permissions(path)
            .with_context(|| format!("set permissions on {}", path.display()))?;
        Ok(())
    }

    pub fn revision(&self) -> anyhow::Result<u64> {
        let conn = self.read_conn()?;
        revision_from(&conn)
    }

    pub fn rules(&self) -> anyhow::Result<Vec<RuleRecord>> {
        let conn = self.read_conn()?;
        rules_from(&conn)
    }

    pub fn domain_sets(&self) -> anyhow::Result<Vec<DomainSetMeta>> {
        let conn = self.read_conn()?;
        sets_from(&conn)
    }

    pub fn hosts(&self) -> anyhow::Result<Vec<HostEntry>> {
        let conn = self.read_conn()?;
        hosts_from(&conn)
    }

    pub fn mmdb_sets(&self) -> anyhow::Result<Vec<MmdbMeta>> {
        let conn = self.read_conn()?;
        mmdb_from(&conn)
    }

    pub fn entry_counts(&self) -> anyhow::Result<HashMap<String, u64>> {
        let conn = self.read_conn()?;
        entry_counts_from(&conn)
    }

    pub fn entries(
        &self,
        set: &str,
        prefix: Option<&str>,
        after: Option<&str>,
        limit: usize,
    ) -> anyhow::Result<EntryPage> {
        self.read(|rx| rx.entries(set, prefix, after, limit))
    }

    pub fn all_entries(&self, set: &str) -> anyhow::Result<Vec<DomainEntry>> {
        let conn = self.read_conn()?;
        entries_all(&conn, set)
    }

    pub fn count_entries(&self, set: &str) -> anyhow::Result<u64> {
        let conn = self.read_conn()?;
        count_entries(&conn, set)
    }

    pub fn entry_exists(&self, set: &str, domain: &str) -> anyhow::Result<bool> {
        let conn = self.read_conn()?;
        entry_exists_in(&conn, set, domain)
    }

    /// Load a consistent snapshot. Only sets whose version differs from
    /// `previous` have their entries loaded.
    pub fn snapshot(&self, previous: &Snapshot) -> anyhow::Result<Snapshot> {
        self.snapshot_since(&previous.set_versions())
    }

    pub fn snapshot_since(
        &self,
        previous_versions: &HashMap<String, i64>,
    ) -> anyhow::Result<Snapshot> {
        self.read(|rx| load_snapshot(rx.conn, previous_versions))
    }

    /// Run multiple read queries against a single consistent WAL snapshot so
    /// `meta.revision` and every returned table agree.
    pub fn read<T>(
        &self,
        f: impl FnOnce(&StoreRead<'_>) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        let store_rx = StoreRead { conn: &tx };
        let value = f(&store_rx)?;
        tx.commit()?;
        Ok(value)
    }

    /// Run a mutation in an immediate SQLite transaction. The closure decides
    /// whether to bump [`meta.revision`](Self::revision); callers that compile a
    /// new runtime should bump only after every mutation succeeds.
    pub fn write<T>(&self, f: impl FnOnce(&StoreTx<'_>) -> anyhow::Result<T>) -> anyhow::Result<T> {
        let mut conn = self.write_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let store_tx = StoreTx { conn: &tx };
        match f(&store_tx) {
            Ok(value) => {
                tx.commit()?;
                Ok(value)
            }
            Err(error) => {
                let _ = tx.rollback();
                Err(error)
            }
        }
    }

    #[cfg(test)]
    fn import_domain_text(
        &self,
        set: &str,
        text: &str,
        mode: ImportMode,
        strict: bool,
    ) -> anyhow::Result<ImportOutcome> {
        let ParsedDomains {
            entries,
            duplicates,
            invalid,
        } = parse_domain_text(text);

        if strict && !invalid.is_empty() {
            let detail = invalid
                .iter()
                .take(3)
                .map(|item| format!("line {}: {:?} ({})", item.line, item.value, item.reason))
                .collect::<Vec<_>>()
                .join("; ");
            bail!("invalid domain entries: {detail}");
        }

        self.write(|tx| {
            let added = match mode {
                ImportMode::Replace => tx.replace_entries(set, &entries)?,
                ImportMode::Append => tx.add_entries(set, &entries)?,
            };
            let revision = tx.bump_revision()?;
            let total = tx.count_entries(set)?;
            Ok(ImportOutcome {
                revision,
                added,
                duplicates,
                invalid: invalid.clone(),
                total,
            })
        })
    }

    fn read_conn(&self) -> anyhow::Result<MutexGuard<'_, Connection>> {
        self.read
            .lock()
            .map_err(|_| anyhow!("store read lock poisoned"))
    }

    fn write_conn(&self) -> anyhow::Result<MutexGuard<'_, Connection>> {
        self.write
            .lock()
            .map_err(|_| anyhow!("store write lock poisoned"))
    }
}

/// Read-only operations available inside [`Store::read`]. Every query runs on
/// the same WAL snapshot.
pub struct StoreRead<'a> {
    conn: &'a Connection,
}

impl<'a> StoreRead<'a> {
    pub fn revision(&self) -> anyhow::Result<u64> {
        revision_from(self.conn)
    }

    pub fn rules(&self) -> anyhow::Result<Vec<RuleRecord>> {
        rules_from(self.conn)
    }

    pub fn rule(&self, id: &str) -> anyhow::Result<Option<RuleRecord>> {
        rule_from(self.conn, id)
    }

    pub fn domain_sets(&self) -> anyhow::Result<Vec<DomainSetMeta>> {
        sets_from(self.conn)
    }

    pub fn domain_set(&self, name: &str) -> anyhow::Result<Option<DomainSetMeta>> {
        set_from(self.conn, name)
    }

    pub fn entry_counts(&self) -> anyhow::Result<HashMap<String, u64>> {
        entry_counts_from(self.conn)
    }

    pub fn count_entries(&self, set: &str) -> anyhow::Result<u64> {
        count_entries(self.conn, set)
    }

    pub fn entries(
        &self,
        set: &str,
        prefix: Option<&str>,
        after: Option<&str>,
        limit: usize,
    ) -> anyhow::Result<EntryPage> {
        entries_page(self.conn, set, prefix, after, limit)
    }

    pub fn all_entries(&self, set: &str) -> anyhow::Result<Vec<DomainEntry>> {
        entries_all(self.conn, set)
    }

    pub fn hosts(&self) -> anyhow::Result<Vec<HostEntry>> {
        hosts_from(self.conn)
    }

    pub fn mmdb_sets(&self) -> anyhow::Result<Vec<MmdbMeta>> {
        mmdb_from(self.conn)
    }

    pub fn mmdb_set(&self, name: &str) -> anyhow::Result<Option<MmdbMeta>> {
        mmdb_one_from(self.conn, name)
    }
}

/// Operations available inside [`Store::write`]. All statements run on the
/// same immediate transaction; dropping the closure without `commit` rolls
/// everything back.
pub struct StoreTx<'a> {
    conn: &'a Connection,
}

impl<'a> StoreTx<'a> {
    pub fn revision(&self) -> anyhow::Result<u64> {
        revision_from(self.conn)
    }

    pub fn rules(&self) -> anyhow::Result<Vec<RuleRecord>> {
        rules_from(self.conn)
    }

    pub fn domain_sets(&self) -> anyhow::Result<Vec<DomainSetMeta>> {
        sets_from(self.conn)
    }

    pub fn hosts(&self) -> anyhow::Result<Vec<HostEntry>> {
        hosts_from(self.conn)
    }

    pub fn mmdb_sets(&self) -> anyhow::Result<Vec<MmdbMeta>> {
        mmdb_from(self.conn)
    }

    pub fn bump_revision(&self) -> anyhow::Result<u64> {
        let current = self.revision()?;
        let next = current
            .checked_add(1)
            .ok_or_else(|| anyhow!("revision overflow"))?;
        let updated = self.conn.execute(
            "UPDATE meta SET value = ?1 WHERE key = 'revision'",
            [next.to_string()],
        )?;
        if updated == 0 {
            bail!("meta revision row is missing");
        }
        Ok(next)
    }

    pub fn snapshot(&self, previous: &Snapshot) -> anyhow::Result<Snapshot> {
        self.snapshot_since(&previous.set_versions())
    }

    pub fn snapshot_since(
        &self,
        previous_versions: &HashMap<String, i64>,
    ) -> anyhow::Result<Snapshot> {
        load_snapshot(self.conn, previous_versions)
    }

    pub fn insert_rule(&self, rule: &RuleRecord) -> anyhow::Result<()> {
        let now = now_text();
        self.conn.execute(
            "INSERT INTO rules(id, position, config, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?4)",
            params![&rule.id, rule.position, &rule.config, now],
        )?;
        Ok(())
    }

    /// Insert a new rule at `position` (clamped to `0..=len`), shifting
    /// subsequent rules down by one without clobbering existing timestamps.
    pub fn insert_rule_at(
        &self,
        id: &str,
        position: Option<i64>,
        config: &str,
    ) -> anyhow::Result<RuleRecord> {
        let len: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM rules", [], |row| row.get(0))?;
        let position = position.unwrap_or(len).clamp(0, len);
        self.conn.execute(
            "UPDATE rules SET position = position + 1 WHERE position >= ?1",
            [position],
        )?;
        let record = RuleRecord {
            id: id.to_string(),
            position,
            config: config.to_string(),
        };
        self.insert_rule(&record)?;
        Ok(record)
    }

    pub fn upsert_rule(&self, rule: &RuleRecord) -> anyhow::Result<()> {
        let now = now_text();
        self.conn.execute(
            "INSERT INTO rules(id, position, config, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?4)
             ON CONFLICT(id) DO UPDATE SET
                 position = excluded.position,
                 config = excluded.config,
                 updated_at = excluded.updated_at",
            params![&rule.id, rule.position, &rule.config, now],
        )?;
        Ok(())
    }

    pub fn delete_rule(&self, id: &str) -> anyhow::Result<bool> {
        let Some(position): Option<i64> = self
            .conn
            .query_row("SELECT position FROM rules WHERE id = ?1", [id], |row| {
                row.get(0)
            })
            .optional()?
        else {
            return Ok(false);
        };
        self.conn.execute("DELETE FROM rules WHERE id = ?1", [id])?;
        self.conn.execute(
            "UPDATE rules SET position = position - 1 WHERE position > ?1",
            [position],
        )?;
        Ok(true)
    }

    pub fn reorder_rules(&self, ids: &[String]) -> anyhow::Result<()> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM rules", [], |row| row.get(0))?;
        if count != ids.len() as i64 {
            bail!(
                "reorder must include every rule once: {} rules, {} ids",
                count,
                ids.len()
            );
        }

        let mut seen = HashSet::with_capacity(ids.len());
        for (position, id) in ids.iter().enumerate() {
            if !seen.insert(id.as_str()) {
                bail!("duplicate rule id '{id}' in reorder");
            }
            let now = now_text();
            let updated = self.conn.execute(
                "UPDATE rules
                 SET position = ?2,
                     updated_at = CASE WHEN position = ?2 THEN updated_at ELSE ?3 END
                 WHERE id = ?1",
                params![id, position as i64, now],
            )?;
            if updated == 0 {
                bail!("rule '{id}' not found");
            }
        }
        Ok(())
    }

    pub fn insert_domain_set(&self, name: &str, description: Option<&str>) -> anyhow::Result<()> {
        let now = now_text();
        self.conn.execute(
            "INSERT INTO domain_sets(name, description, version, created_at, updated_at)
             VALUES (?1, ?2, 0, ?3, ?3)",
            params![name, description, now],
        )?;
        Ok(())
    }

    pub fn upsert_domain_set(&self, name: &str, description: Option<&str>) -> anyhow::Result<()> {
        let now = now_text();
        self.conn.execute(
            "INSERT INTO domain_sets(name, description, version, created_at, updated_at)
             VALUES (?1, ?2, 0, ?3, ?3)
             ON CONFLICT(name) DO UPDATE SET
                 description = excluded.description,
                 updated_at = excluded.updated_at",
            params![name, description, now],
        )?;
        Ok(())
    }

    pub fn delete_domain_set(&self, name: &str) -> anyhow::Result<bool> {
        Ok(self
            .conn
            .execute("DELETE FROM domain_sets WHERE name = ?1", [name])?
            > 0)
    }

    pub fn replace_entries(&self, set: &str, entries: &[DomainEntry]) -> anyhow::Result<usize> {
        self.bump_set_version(set)?;
        self.conn
            .execute("DELETE FROM domain_entries WHERE set_name = ?1", [set])?;

        let mut statement = self
            .conn
            .prepare("INSERT INTO domain_entries(set_name, domain, note) VALUES (?1, ?2, ?3)")?;
        for entry in entries {
            statement.execute(params![set, &entry.domain, &entry.note])?;
        }
        Ok(entries.len())
    }

    /// Insert new domains and update notes on existing ones when a non-empty
    /// note is provided. The set version is bumped only when at least one
    /// domain was newly inserted; note-only edits do not invalidate the
    /// compiled suffix matcher.
    pub fn add_entries(&self, set: &str, entries: &[DomainEntry]) -> anyhow::Result<usize> {
        self.ensure_set_exists(set)?;
        let mut insert_stmt = self.conn.prepare(
            "INSERT OR IGNORE INTO domain_entries(set_name, domain, note)
             VALUES (?1, ?2, ?3)",
        )?;
        let mut update_stmt = self
            .conn
            .prepare("UPDATE domain_entries SET note = ?3 WHERE set_name = ?1 AND domain = ?2")?;
        let mut inserted = 0usize;
        let mut updated_notes = false;
        for entry in entries {
            let count = insert_stmt.execute(params![set, &entry.domain, &entry.note])?;
            inserted += count;
            if count == 0 && entry.note.is_some() {
                updated_notes |= update_stmt.execute(params![set, &entry.domain, &entry.note])? > 0;
            }
        }
        if inserted > 0 {
            self.bump_set_version(set)?;
        } else if updated_notes {
            self.touch_set(set)?;
        }
        Ok(inserted)
    }

    /// Insert new domains and apply explicit note updates (including clearing a
    /// note to `NULL` when `note` is `Some(None)`). Omitted notes (`None`)
    /// preserve any existing note on conflict.
    pub fn patch_entries(&self, set: &str, entries: &[DomainEntryPatch]) -> anyhow::Result<usize> {
        self.ensure_set_exists(set)?;
        let mut insert_stmt = self.conn.prepare(
            "INSERT OR IGNORE INTO domain_entries(set_name, domain, note)
             VALUES (?1, ?2, ?3)",
        )?;
        let mut update_stmt = self
            .conn
            .prepare("UPDATE domain_entries SET note = ?3 WHERE set_name = ?1 AND domain = ?2")?;
        let mut inserted = 0usize;
        let mut updated_notes = false;
        for entry in entries {
            let initial_note = entry.note.as_ref().and_then(|note| note.as_deref());
            let count = insert_stmt.execute(params![set, &entry.domain, initial_note])?;
            inserted += count;
            if count == 0
                && let Some(ref note) = entry.note
            {
                updated_notes |=
                    update_stmt.execute(params![set, &entry.domain, note.as_deref()])? > 0;
            }
        }
        if inserted > 0 {
            self.bump_set_version(set)?;
        } else if updated_notes {
            self.touch_set(set)?;
        }
        Ok(inserted)
    }

    pub fn remove_entries(&self, set: &str, domains: &[String]) -> anyhow::Result<usize> {
        self.ensure_set_exists(set)?;
        let mut delete_stmt = self
            .conn
            .prepare("DELETE FROM domain_entries WHERE set_name = ?1 AND domain = ?2")?;
        let mut removed = 0usize;
        for domain in domains {
            removed += delete_stmt.execute(params![set, domain])?;
        }
        if removed > 0 {
            self.bump_set_version(set)?;
        }
        Ok(removed)
    }

    pub fn count_entries(&self, set: &str) -> anyhow::Result<u64> {
        count_entries(self.conn, set)
    }

    pub fn entry_exists(&self, set: &str, domain: &str) -> anyhow::Result<bool> {
        entry_exists_in(self.conn, set, domain)
    }

    pub fn upsert_host(&self, host: &HostEntry) -> anyhow::Result<()> {
        if host.ipv4.is_none() && host.ipv6.is_none() {
            bail!("host '{}' needs an ipv4 or ipv6 address", host.domain);
        }
        self.conn.execute(
            "INSERT INTO hosts(domain, ipv4, ipv6) VALUES (?1, ?2, ?3)
             ON CONFLICT(domain) DO UPDATE SET
                 ipv4 = excluded.ipv4,
                 ipv6 = excluded.ipv6",
            params![&host.domain, &host.ipv4, &host.ipv6],
        )?;
        Ok(())
    }

    pub fn replace_hosts(&self, hosts: &[HostEntry]) -> anyhow::Result<()> {
        self.conn.execute("DELETE FROM hosts", [])?;
        for host in hosts {
            self.upsert_host(host)?;
        }
        Ok(())
    }

    pub fn delete_host(&self, domain: &str) -> anyhow::Result<bool> {
        Ok(self
            .conn
            .execute("DELETE FROM hosts WHERE domain = ?1", [domain])?
            > 0)
    }

    pub fn upsert_mmdb(&self, meta: &MmdbMeta) -> anyhow::Result<()> {
        self.conn.execute(
            "INSERT INTO mmdb_sets(name, file, sha256, size, uploaded_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(name) DO UPDATE SET
                 file = excluded.file,
                 sha256 = excluded.sha256,
                 size = excluded.size,
                 uploaded_at = excluded.uploaded_at",
            params![
                &meta.name,
                &meta.file,
                &meta.sha256,
                meta.size,
                &meta.uploaded_at
            ],
        )?;
        Ok(())
    }

    pub fn delete_mmdb(&self, name: &str) -> anyhow::Result<bool> {
        Ok(self
            .conn
            .execute("DELETE FROM mmdb_sets WHERE name = ?1", [name])?
            > 0)
    }

    fn ensure_set_exists(&self, set: &str) -> anyhow::Result<()> {
        let exists: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM domain_sets WHERE name = ?1",
            [set],
            |row| row.get(0),
        )?;
        if exists == 0 {
            bail!("domain set '{set}' not found");
        }
        Ok(())
    }

    fn bump_set_version(&self, set: &str) -> anyhow::Result<()> {
        let now = now_text();
        let updated = self.conn.execute(
            "UPDATE domain_sets
             SET version = version + 1, updated_at = ?2
             WHERE name = ?1",
            params![set, now],
        )?;
        if updated == 0 {
            bail!("domain set '{set}' not found");
        }
        Ok(())
    }

    fn touch_set(&self, set: &str) -> anyhow::Result<()> {
        let now = now_text();
        let updated = self.conn.execute(
            "UPDATE domain_sets SET updated_at = ?2 WHERE name = ?1",
            params![set, now],
        )?;
        if updated == 0 {
            bail!("domain set '{set}' not found");
        }
        Ok(())
    }
}

pub fn is_valid_set_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
}

pub fn is_valid_rule_id(id: &str) -> bool {
    !id.is_empty()
        && id != "reorder"
        && id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
}

pub(crate) fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let existed = path.exists();
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    if !existed {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub(crate) fn set_private_file_permissions(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    if path.is_file() {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn configure_write(conn: &Connection) -> anyhow::Result<()> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;
         PRAGMA synchronous = FULL;
         PRAGMA busy_timeout = 5000;",
    )?;
    Ok(())
}

fn configure_read(conn: &Connection) -> anyhow::Result<()> {
    conn.execute_batch(
        "PRAGMA busy_timeout = 5000;
         PRAGMA query_only = ON;",
    )?;
    Ok(())
}

fn migrate(conn: &mut Connection) -> anyhow::Result<()> {
    let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    match version {
        0 => {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute_batch(SCHEMA)?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            tx.execute(
                "INSERT OR IGNORE INTO meta(key, value) VALUES ('revision', '0')",
                [],
            )?;
            tx.commit()?;
        }
        SCHEMA_VERSION => {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "INSERT OR IGNORE INTO meta(key, value) VALUES ('revision', '0')",
                [],
            )?;
            tx.commit()?;
        }
        other => bail!("unsupported database schema version {other}; expected {SCHEMA_VERSION}"),
    }
    Ok(())
}

fn now_text() -> String {
    jiff::Timestamp::now().to_string()
}

fn revision_from(conn: &Connection) -> anyhow::Result<u64> {
    let raw: String =
        conn.query_row("SELECT value FROM meta WHERE key = 'revision'", [], |row| {
            row.get(0)
        })?;
    raw.parse::<u64>().context("parse meta.revision")
}

fn rules_from(conn: &Connection) -> anyhow::Result<Vec<RuleRecord>> {
    let mut statement =
        conn.prepare("SELECT id, position, config FROM rules ORDER BY position, id")?;
    let rows = statement.query_map([], |row| {
        Ok(RuleRecord {
            id: row.get(0)?,
            position: row.get(1)?,
            config: row.get(2)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

fn rule_from(conn: &Connection, id: &str) -> anyhow::Result<Option<RuleRecord>> {
    Ok(conn
        .query_row(
            "SELECT id, position, config FROM rules WHERE id = ?1",
            [id],
            |row| {
                Ok(RuleRecord {
                    id: row.get(0)?,
                    position: row.get(1)?,
                    config: row.get(2)?,
                })
            },
        )
        .optional()?)
}

fn sets_from(conn: &Connection) -> anyhow::Result<Vec<DomainSetMeta>> {
    let mut statement = conn.prepare(
        "SELECT name, description, version, created_at, updated_at
         FROM domain_sets ORDER BY name",
    )?;
    let rows = statement.query_map([], |row| {
        Ok(DomainSetMeta {
            name: row.get(0)?,
            description: row.get(1)?,
            version: row.get(2)?,
            created_at: row.get(3)?,
            updated_at: row.get(4)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

fn set_from(conn: &Connection, name: &str) -> anyhow::Result<Option<DomainSetMeta>> {
    Ok(conn
        .query_row(
            "SELECT name, description, version, created_at, updated_at
             FROM domain_sets WHERE name = ?1",
            [name],
            |row| {
                Ok(DomainSetMeta {
                    name: row.get(0)?,
                    description: row.get(1)?,
                    version: row.get(2)?,
                    created_at: row.get(3)?,
                    updated_at: row.get(4)?,
                })
            },
        )
        .optional()?)
}

fn entry_counts_from(conn: &Connection) -> anyhow::Result<HashMap<String, u64>> {
    let mut statement =
        conn.prepare("SELECT set_name, COUNT(*) FROM domain_entries GROUP BY set_name")?;
    let rows = statement.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? as u64))
    })?;
    Ok(rows.collect::<rusqlite::Result<HashMap<_, _>>>()?)
}

fn hosts_from(conn: &Connection) -> anyhow::Result<Vec<HostEntry>> {
    let mut statement = conn.prepare("SELECT domain, ipv4, ipv6 FROM hosts ORDER BY domain")?;
    let rows = statement.query_map([], |row| {
        Ok(HostEntry {
            domain: row.get(0)?,
            ipv4: row.get(1)?,
            ipv6: row.get(2)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

fn mmdb_from(conn: &Connection) -> anyhow::Result<Vec<MmdbMeta>> {
    let mut statement = conn.prepare(
        "SELECT name, file, sha256, size, uploaded_at
         FROM mmdb_sets ORDER BY name",
    )?;
    let rows = statement.query_map([], |row| {
        Ok(MmdbMeta {
            name: row.get(0)?,
            file: row.get(1)?,
            sha256: row.get(2)?,
            size: row.get(3)?,
            uploaded_at: row.get(4)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

fn mmdb_one_from(conn: &Connection, name: &str) -> anyhow::Result<Option<MmdbMeta>> {
    Ok(conn
        .query_row(
            "SELECT name, file, sha256, size, uploaded_at
             FROM mmdb_sets WHERE name = ?1",
            [name],
            |row| {
                Ok(MmdbMeta {
                    name: row.get(0)?,
                    file: row.get(1)?,
                    sha256: row.get(2)?,
                    size: row.get(3)?,
                    uploaded_at: row.get(4)?,
                })
            },
        )
        .optional()?)
}

fn entries_all(conn: &Connection, set: &str) -> anyhow::Result<Vec<DomainEntry>> {
    let mut statement = conn
        .prepare("SELECT domain, note FROM domain_entries WHERE set_name = ?1 ORDER BY domain")?;
    let rows = statement.query_map([set], |row| {
        Ok(DomainEntry {
            domain: row.get(0)?,
            note: row.get(1)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

fn count_entries(conn: &Connection, set: &str) -> anyhow::Result<u64> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM domain_entries WHERE set_name = ?1",
        [set],
        |row| row.get(0),
    )?;
    Ok(count as u64)
}

fn entry_exists_in(conn: &Connection, set: &str, domain: &str) -> anyhow::Result<bool> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM domain_entries WHERE set_name = ?1 AND domain = ?2",
        params![set, domain],
        |row| row.get(0),
    )?;
    Ok(count > 0)
}

fn entries_page(
    conn: &Connection,
    set: &str,
    prefix: Option<&str>,
    after: Option<&str>,
    limit: usize,
) -> anyhow::Result<EntryPage> {
    let prefix = prefix
        .map(|value| value.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|value| !value.is_empty());
    let prefix_upper = prefix.as_deref().map(|value| format!("{value}\u{10ffff}"));
    let after = after
        .map(|value| {
            value
                .trim()
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase()
        })
        .filter(|value| !value.is_empty());
    let limit = limit.clamp(1, 1000);
    let fetch_limit = (limit + 1) as i64;

    let total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM domain_entries
         WHERE set_name = :set
           AND (:prefix IS NULL OR (domain >= :prefix AND domain < :prefix_upper))",
        named_params! {
            ":set": set,
            ":prefix": prefix.as_deref(),
            ":prefix_upper": prefix_upper.as_deref(),
        },
        |row| row.get(0),
    )?;

    let mut statement = conn.prepare(
        "SELECT domain, note FROM domain_entries
         WHERE set_name = :set
           AND (:prefix IS NULL OR (domain >= :prefix AND domain < :prefix_upper))
           AND (:after IS NULL OR domain > :after)
         ORDER BY domain
         LIMIT :fetch_limit",
    )?;
    let rows = statement.query_map(
        named_params! {
            ":set": set,
            ":prefix": prefix.as_deref(),
            ":prefix_upper": prefix_upper.as_deref(),
            ":after": after.as_deref(),
            ":fetch_limit": fetch_limit,
        },
        |row| {
            Ok(DomainEntry {
                domain: row.get(0)?,
                note: row.get(1)?,
            })
        },
    )?;
    let mut entries = rows.collect::<rusqlite::Result<Vec<_>>>()?;
    let has_more = entries.len() > limit;
    if has_more {
        entries.truncate(limit);
    }
    let next_after = if has_more {
        entries.last().map(|entry| entry.domain.clone())
    } else {
        None
    };

    Ok(EntryPage {
        total: total as u64,
        entries,
        next_after,
    })
}

fn load_snapshot(
    conn: &Connection,
    previous_versions: &HashMap<String, i64>,
) -> anyhow::Result<Snapshot> {
    let revision = revision_from(conn)?;
    let rules = rules_from(conn)?;
    let sets = sets_from(conn)?
        .into_iter()
        .map(|set| (set.name.clone(), set))
        .collect::<HashMap<_, _>>();

    let mut set_entries = HashMap::new();
    for (name, set) in &sets {
        let unchanged = previous_versions.get(name).copied() == Some(set.version);
        if !unchanged {
            set_entries.insert(name.clone(), entries_all(conn, name)?);
        }
    }

    let mmdb = mmdb_from(conn)?
        .into_iter()
        .map(|meta| (meta.name.clone(), meta))
        .collect();

    Ok(Snapshot {
        revision,
        rules,
        sets,
        set_entries,
        hosts: hosts_from(conn)?,
        mmdb,
    })
}

/// Normalize one domain suffix or hosts entry. IDN conversion is deliberately
/// not done yet: non-ASCII entries are rejected instead of silently never
/// matching.
pub fn normalize_domain(raw: &str) -> anyhow::Result<String> {
    let domain = raw
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();

    if domain.is_empty() {
        bail!("empty domain");
    }
    if domain.len() > 253 {
        bail!("domain is longer than 253 bytes");
    }
    if !domain.is_ascii() {
        bail!("non-ASCII domain is not supported yet");
    }
    for label in domain.split('.') {
        if label.is_empty() {
            bail!("domain contains an empty label");
        }
        if label.len() > 63 {
            bail!("domain label is longer than 63 bytes");
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            bail!("domain contains an invalid character");
        }
    }

    Ok(domain)
}

pub fn parse_domain_text(text: &str) -> ParsedDomains {
    let mut parsed = ParsedDomains::default();
    let mut seen = HashSet::new();

    for (index, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }

        match normalize_domain(line) {
            Ok(domain) => {
                if seen.insert(domain.clone()) {
                    parsed.entries.push(DomainEntry { domain, note: None });
                } else {
                    parsed.duplicates += 1;
                }
            }
            Err(error) => parsed.invalid.push(InvalidDomain {
                line: index + 1,
                value: line.to_string(),
                reason: error.to_string(),
            }),
        }
    }

    parsed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(dir: &tempfile::TempDir) -> Store {
        Store::open(dir.path().join("autoproxy.db")).unwrap()
    }

    fn rule(id: &str, position: i64) -> RuleRecord {
        RuleRecord {
            id: id.to_string(),
            position,
            config: r#"{"type":"Direct","rule":"Proxy"}"#.to_string(),
        }
    }

    fn entry(domain: &str) -> DomainEntry {
        DomainEntry {
            domain: domain.to_string(),
            note: None,
        }
    }

    #[test]
    fn backup_contains_committed_state() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("autoproxy.db")).unwrap();
        store
            .write(|tx| {
                tx.insert_rule(&rule("r1", 0))?;
                tx.bump_revision()?;
                Ok(())
            })
            .unwrap();

        let backup = dir.path().join("backup.db");
        store.backup_to(&backup).unwrap();
        let restored = Store::open(&backup).unwrap();
        assert_eq!(restored.revision().unwrap(), 1);
        assert_eq!(restored.rules().unwrap(), vec![rule("r1", 0)]);
        assert!(store.backup_to(&backup).is_err());
    }

    #[test]
    fn schema_migrates_and_revision_persists() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("autoproxy.db");
        let store = Store::open(&path).unwrap();
        assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
        assert_eq!(store.revision().unwrap(), 0);
        drop(store);

        let store = Store::open(&path).unwrap();
        assert_eq!(store.revision().unwrap(), 0);
    }

    #[test]
    fn rules_can_be_inserted_reordered_and_read() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);

        store
            .write(|tx| {
                tx.insert_rule(&rule("r1", 0))?;
                tx.insert_rule(&rule("r2", 1))?;
                assert_eq!(tx.bump_revision()?, 1);
                Ok(())
            })
            .unwrap();

        let snapshot = store.snapshot(&Snapshot::empty()).unwrap();
        assert_eq!(snapshot.revision, 1);
        assert_eq!(
            snapshot
                .rules
                .iter()
                .map(|rule| rule.id.as_str())
                .collect::<Vec<_>>(),
            vec!["r1", "r2"]
        );

        store
            .write(|tx| {
                tx.reorder_rules(&["r2".to_string(), "r1".to_string()])?;
                tx.bump_revision()?;
                Ok(())
            })
            .unwrap();

        let rules = store.rules().unwrap();
        assert_eq!(
            rules
                .iter()
                .map(|rule| rule.id.as_str())
                .collect::<Vec<_>>(),
            vec!["r2", "r1"]
        );
    }

    #[test]
    fn changed_sets_load_entries_but_unchanged_sets_do_not() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let entries = (0..1000)
            .map(|index| entry(&format!("d{index:04}.example.com")))
            .collect::<Vec<_>>();

        store
            .write(|tx| {
                tx.insert_domain_set("cn", Some("CN domains"))?;
                tx.replace_entries("cn", &entries)?;
                tx.bump_revision()?;
                Ok(())
            })
            .unwrap();

        let first = store.snapshot(&Snapshot::empty()).unwrap();
        assert_eq!(first.sets["cn"].version, 1);
        assert_eq!(first.set_entries["cn"].len(), 1000);

        let second = store.snapshot(&first).unwrap();
        assert!(second.set_entries.is_empty());
        assert_eq!(second.sets["cn"].version, 1);

        store
            .write(|tx| {
                tx.add_entries("cn", &[entry("new.example.com")])?;
                tx.bump_revision()?;
                Ok(())
            })
            .unwrap();

        let third = store.snapshot(&second).unwrap();
        assert_eq!(third.sets["cn"].version, 2);
        assert_eq!(third.set_entries["cn"].len(), 1001);
    }

    #[test]
    fn entries_are_paginated_by_prefix_and_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let entries = (0..1000)
            .map(|index| entry(&format!("d{index:04}.example.com")))
            .collect::<Vec<_>>();

        store
            .write(|tx| {
                tx.insert_domain_set("cn", None)?;
                tx.replace_entries("cn", &entries)?;
                tx.bump_revision()?;
                Ok(())
            })
            .unwrap();

        let first = store.entries("cn", Some("d09"), None, 60).unwrap();
        assert_eq!(first.total, 100);
        assert_eq!(first.entries.len(), 60);
        assert!(first.next_after.is_some());

        let second = store
            .entries("cn", Some("d09"), first.next_after.as_deref(), 60)
            .unwrap();
        assert_eq!(second.total, 100);
        assert_eq!(second.entries.len(), 40);
        assert!(second.next_after.is_none());

        let exact = store.entries("cn", Some("d09"), None, 100).unwrap();
        assert_eq!(exact.total, 100);
        assert_eq!(exact.entries.len(), 100);
        assert!(exact.next_after.is_none());
    }

    #[test]
    fn normalize_domain_accepts_dns_labels_and_rejects_url_punctuation() {
        assert_eq!(
            normalize_domain(" .Sub_1.Example-Host.COM. ").unwrap(),
            "sub_1.example-host.com"
        );
        for invalid in [
            "",
            "...",
            "example..com",
            "example.com?x=1",
            "user@example.com",
            "example.com%20",
            &format!("{}.com", "a".repeat(64)),
        ] {
            assert!(
                normalize_domain(invalid).is_err(),
                "expected {invalid:?} to fail"
            );
        }
    }

    #[test]
    fn text_import_deduplicates_and_reports_invalid_lines() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        store
            .write(|tx| {
                tx.insert_domain_set("cn", None)?;
                tx.bump_revision()?;
                Ok(())
            })
            .unwrap();

        let report = store
            .import_domain_text(
                "cn",
                "Example.COM\n# comment\nbad domain\n\ncn\nexample.com\n",
                ImportMode::Replace,
                false,
            )
            .unwrap();
        assert_eq!(report.duplicates, 1);
        assert_eq!(report.invalid.len(), 1);
        assert_eq!(report.total, 2);

        let error = store
            .import_domain_text("cn", "bad domain\n", ImportMode::Replace, true)
            .unwrap_err();
        assert!(error.to_string().contains("invalid domain entries"));
        assert_eq!(store.entries("cn", None, None, 10).unwrap().total, 2);
    }

    #[test]
    fn hosts_and_mmdb_are_snapshotted() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);

        store
            .write(|tx| {
                tx.upsert_host(&HostEntry {
                    domain: "example.com".to_string(),
                    ipv4: Some("1.2.3.4".to_string()),
                    ipv6: None,
                })?;
                tx.upsert_mmdb(&MmdbMeta {
                    name: "geo".to_string(),
                    file: "mmdb/abc.mmdb".to_string(),
                    sha256: "abc".to_string(),
                    size: 123,
                    uploaded_at: "2026-11-24T00:00:00Z".to_string(),
                })?;
                tx.bump_revision()?;
                Ok(())
            })
            .unwrap();

        let snapshot = store.snapshot(&Snapshot::empty()).unwrap();
        assert_eq!(snapshot.hosts.len(), 1);
        assert_eq!(snapshot.hosts[0].ipv4.as_deref(), Some("1.2.3.4"));
        assert_eq!(snapshot.mmdb["geo"].size, 123);
    }

    #[test]
    fn a_failed_write_rolls_back_everything() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let before = store.revision().unwrap();

        let result = store.write(|tx| -> anyhow::Result<()> {
            tx.insert_rule(&rule("r1", 0))?;
            tx.bump_revision()?;
            bail!("boom");
        });
        assert!(result.is_err());
        assert_eq!(store.revision().unwrap(), before);
        assert!(store.rules().unwrap().is_empty());
    }

    #[test]
    fn deleting_a_set_cascades_its_entries() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        store
            .write(|tx| {
                tx.insert_domain_set("cn", None)?;
                tx.replace_entries("cn", &[entry("example.com")])?;
                tx.bump_revision()?;
                Ok(())
            })
            .unwrap();

        store
            .write(|tx| {
                assert!(tx.delete_domain_set("cn")?);
                tx.bump_revision()?;
                Ok(())
            })
            .unwrap();

        assert_eq!(store.entries("cn", None, None, 10).unwrap().total, 0);
    }

    #[test]
    fn read_transaction_sees_consistent_snapshot_across_concurrent_write() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);

        store
            .read(|rx| {
                assert_eq!(rx.revision()?, 0);

                // Commit a write on the separate write connection while this
                // WAL read transaction is still open.
                store.write(|tx| {
                    tx.insert_rule(&rule("r1", 0))?;
                    tx.bump_revision()?;
                    Ok(())
                })?;

                assert_eq!(rx.revision()?, 0);
                assert!(rx.rules()?.is_empty());
                Ok(())
            })
            .unwrap();

        store
            .read(|rx| {
                assert_eq!(rx.revision()?, 1);
                assert_eq!(rx.rules()?.len(), 1);
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn patch_entries_preserves_updates_and_clears_notes_without_bumping_version() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);

        store
            .write(|tx| {
                tx.insert_domain_set("ads", None)?;
                tx.patch_entries(
                    "ads",
                    &[DomainEntryPatch {
                        domain: "ads.example.com".to_string(),
                        note: Some(Some("initial".to_string())),
                    }],
                )?;
                tx.bump_revision()?;
                Ok(())
            })
            .unwrap();

        assert_eq!(store.domain_sets().unwrap()[0].version, 1);

        // Omitted note (`None`) preserves existing note; explicit string updates; explicit `None` clears.
        store
            .write(|tx| {
                assert_eq!(
                    tx.patch_entries(
                        "ads",
                        &[DomainEntryPatch {
                            domain: "ads.example.com".to_string(),
                            note: None,
                        }],
                    )?,
                    0
                );
                Ok(())
            })
            .unwrap();
        assert_eq!(
            store.all_entries("ads").unwrap()[0].note.as_deref(),
            Some("initial")
        );

        store
            .write(|tx| {
                assert_eq!(
                    tx.patch_entries(
                        "ads",
                        &[DomainEntryPatch {
                            domain: "ads.example.com".to_string(),
                            note: Some(None),
                        }],
                    )?,
                    0
                );
                Ok(())
            })
            .unwrap();
        assert_eq!(store.domain_sets().unwrap()[0].version, 1);
        assert_eq!(store.all_entries("ads").unwrap()[0].note, None);
    }

    #[cfg(unix)]
    #[test]
    fn sets_private_permissions_on_data_dir_and_db() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("private-data");
        let db_path = data_dir.join("autoproxy.db");
        let _store = Store::open(&db_path).unwrap();

        let dir_mode = fs::metadata(&data_dir).unwrap().permissions().mode() & 0o777;
        let db_mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(db_mode, 0o600);
    }

    #[test]
    fn rule_insert_delete_and_reorder_preserve_timestamps() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);

        store
            .write(|tx| {
                tx.conn.execute(
                    "INSERT INTO rules(id, position, config, created_at, updated_at)
                     VALUES ('r1', 0, ?1, '2020-01-01T00:00:00Z', '2020-01-01T00:00:00Z')",
                    [r#"{"type":"Direct","rule":"Proxy"}"#],
                )?;
                tx.bump_revision()?;
                Ok(())
            })
            .unwrap();

        store
            .write(|tx| {
                tx.insert_rule_at("r0", Some(0), r#"{"type":"Direct","rule":"Direct"}"#)?;
                tx.insert_rule_at("r2", None, r#"{"type":"Direct","rule":"Block"}"#)?;
                tx.bump_revision()?;
                Ok(())
            })
            .unwrap();

        let timestamps = |id: &str| -> (i64, String, String) {
            let conn = store.read_conn().unwrap();
            conn.query_row(
                "SELECT position, created_at, updated_at FROM rules WHERE id = ?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap()
        };

        assert_eq!(
            timestamps("r1"),
            (
                1,
                "2020-01-01T00:00:00Z".to_string(),
                "2020-01-01T00:00:00Z".to_string()
            )
        );

        store
            .write(|tx| {
                assert!(tx.delete_rule("r0")?);
                tx.bump_revision()?;
                Ok(())
            })
            .unwrap();

        assert_eq!(
            timestamps("r1"),
            (
                0,
                "2020-01-01T00:00:00Z".to_string(),
                "2020-01-01T00:00:00Z".to_string()
            )
        );
        assert_eq!(timestamps("r2").0, 1);

        let r2_before = timestamps("r2");
        store
            .write(|tx| {
                tx.reorder_rules(&["r1".to_string(), "r2".to_string()])?;
                tx.bump_revision()?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            timestamps("r1"),
            (
                0,
                "2020-01-01T00:00:00Z".to_string(),
                "2020-01-01T00:00:00Z".to_string()
            )
        );
        assert_eq!(timestamps("r2"), r2_before);
    }
}

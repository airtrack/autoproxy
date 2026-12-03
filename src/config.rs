use std::{
    collections::BTreeMap,
    fs,
    net::{Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
};

use anyhow::{Context, anyhow, bail};
use serde::{Deserialize, Serialize};

use crate::{
    proxy_group::{ProxyGroup, ProxyGroups},
    telemetry::OtelConfig,
};

/// Static keys in `autoproxy.toml`. Everything outside this list and
/// [`LEGACY_DYNAMIC_KEYS`] is rejected so a typo cannot silently change
/// runtime behavior.
const STATIC_KEYS: &[&str] = &[
    "listen",
    "proxy",
    "proxy_groups",
    "dns",
    "admin",
    "otel",
    "macos_logging",
];

/// Dynamic keys written by v1. They are accepted here only so startup and the
/// migration command can detect an old file and point the user at
/// `autoproxy migrate`; the runtime never reads them.
pub const LEGACY_DYNAMIC_KEYS: &[&str] = &[
    "rules",
    "domain_sets",
    "mmdb_sets",
    "mmdb",
    "hosts_ipv4",
    "hosts_ipv6",
];

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Listen {
    pub http: String,
    pub socks5: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Proxy {
    pub http: String,
    pub socks5: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    pub listen: String,
    pub upstream_direct: String,
    pub upstream_proxy: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_admin_listen")]
    pub listen: String,
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    #[serde(default)]
    pub cors_origins: Vec<String>,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: default_admin_listen(),
            data_dir: default_data_dir(),
            cors_origins: Vec::new(),
        }
    }
}

impl AdminConfig {
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }
}

fn default_admin_listen() -> String {
    "127.0.0.1:9090".to_string()
}

fn default_data_dir() -> PathBuf {
    PathBuf::from("data")
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MacOsLogging {
    pub enable: bool,
    pub subsystem: String,
}

/// The part of the configuration that is fixed for the process lifetime.
///
/// Rules, domain sets, hosts and MMDB references live in SQLite and are
/// managed by the admin API; they are deliberately absent here.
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

impl StaticConfig {
    /// Parse and validate a static-only TOML document. Used by the migration
    /// command after it has removed the legacy dynamic keys.
    pub fn from_toml(content: &str) -> anyhow::Result<Self> {
        let config: Self = toml::from_str(content).context("parse static config")?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        validate_endpoint("listen.http", &self.listen.http)?;
        validate_endpoint("listen.socks5", &self.listen.socks5)?;

        validate_endpoint("proxy.http", &self.proxy.http)?;
        validate_endpoint("proxy.socks5", &self.proxy.socks5)?;

        for (name, proxy) in &self.proxy_groups {
            if name.is_empty() {
                bail!("proxy group name must not be empty");
            }
            if name == "default" {
                bail!("proxy group name 'default' is reserved for the `proxy` config");
            }
            validate_endpoint(&format!("proxy_groups.{name}.http"), &proxy.http)?;
            validate_endpoint(&format!("proxy_groups.{name}.socks5"), &proxy.socks5)?;
        }

        validate_endpoint("dns.listen", &self.dns.listen)?;
        if self.dns.upstream_direct != "system" {
            validate_socket_addr("dns.upstream_direct", &self.dns.upstream_direct)?;
        }
        validate_socket_addr("dns.upstream_proxy", &self.dns.upstream_proxy)?;

        validate_endpoint("admin.listen", &self.admin.listen)?;
        if self.admin.data_dir.as_os_str().is_empty() {
            bail!("admin.data_dir must not be empty");
        }
        for origin in &self.admin.cors_origins {
            validate_cors_origin(origin)?;
        }

        // Build the groups once so duplicate/empty/default checks live in one
        // place and a bad group fails here instead of at connection time.
        self.build_proxy_groups()?;
        Ok(())
    }

    pub fn build_proxy_groups(&self) -> anyhow::Result<ProxyGroups> {
        let mut groups = Vec::with_capacity(self.proxy_groups.len() + 1);
        groups.push(ProxyGroup {
            name: "default".to_string(),
            http: self.proxy.http.clone(),
            socks5: self.proxy.socks5.clone(),
        });

        for (name, proxy) in &self.proxy_groups {
            if name == "default" {
                bail!("proxy group name 'default' is reserved for the `proxy` config");
            }
            groups.push(ProxyGroup {
                name: name.clone(),
                http: proxy.http.clone(),
                socks5: proxy.socks5.clone(),
            });
        }

        ProxyGroups::new(groups, "default")
    }
}

/// A loaded static config plus the filesystem context needed to resolve
/// relative paths. Paths are not part of `StaticConfig` so the config stays a
/// pure, serializable document.
#[derive(Debug)]
pub struct ConfigFile {
    pub path: PathBuf,
    pub dir: PathBuf,
    pub config: StaticConfig,
    /// Legacy dynamic keys found at the top level. Empty for a v2 config.
    pub legacy_keys: Vec<&'static str>,
}

impl ConfigFile {
    pub fn load(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let requested = path.as_ref();
        let path = std::path::absolute(requested)
            .with_context(|| format!("resolve config file {}", requested.display()))?;
        let content = fs::read_to_string(&path)
            .with_context(|| format!("read config file {}", path.display()))?;

        let mut value: toml::Value = toml::from_str(&content)
            .with_context(|| format!("parse TOML config {}", path.display()))?;
        let table = value
            .as_table_mut()
            .ok_or_else(|| anyhow!("config must be a TOML table"))?;

        let unknown = table
            .keys()
            .filter(|key| {
                !STATIC_KEYS.contains(&key.as_str()) && !LEGACY_DYNAMIC_KEYS.contains(&key.as_str())
            })
            .cloned()
            .collect::<Vec<_>>();
        if !unknown.is_empty() {
            bail!("unknown config key(s): {}", unknown.join(", "));
        }

        let mut legacy_keys = Vec::new();
        for key in LEGACY_DYNAMIC_KEYS {
            if table.remove(*key).is_some() {
                legacy_keys.push(*key);
            }
        }

        // Remove the legacy dynamic keys before deserializing so
        // `deny_unknown_fields` still protects the static schema.
        let config: StaticConfig = StaticConfig::deserialize(value)
            .with_context(|| format!("parse static config {}", path.display()))?;
        config.validate()?;

        let dir = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();

        Ok(Self {
            path,
            dir,
            config,
            legacy_keys,
        })
    }

    pub fn has_legacy_dynamic(&self) -> bool {
        !self.legacy_keys.is_empty()
    }

    /// `admin.data_dir`, resolved against the config file's directory.
    pub fn data_dir(&self) -> PathBuf {
        if self.config.admin.data_dir.is_absolute() {
            self.config.admin.data_dir.clone()
        } else {
            self.dir.join(&self.config.admin.data_dir)
        }
    }
}

fn validate_endpoint(field: &str, value: &str) -> anyhow::Result<()> {
    if value.is_empty() || value.trim() != value {
        bail!("{field} must be a non-empty host:port without surrounding whitespace");
    }

    if value.parse::<SocketAddr>().is_ok() {
        return Ok(());
    }

    let Some((host, port)) = value.rsplit_once(':') else {
        bail!("{field} must be host:port, got {value:?}");
    };
    if host.is_empty()
        || host.contains(':')
        || host.contains('/')
        || host.contains('@')
        || host.chars().any(char::is_whitespace)
    {
        bail!("{field} must be host:port, got {value:?}");
    }
    port.parse::<u16>()
        .map_err(|_| anyhow!("{field} has an invalid port: {value:?}"))?;

    Ok(())
}

fn validate_socket_addr(field: &str, value: &str) -> anyhow::Result<()> {
    if value.is_empty() || value.trim() != value {
        bail!("{field} must be an ip:port socket address without surrounding whitespace");
    }
    value
        .parse::<SocketAddr>()
        .map_err(|_| anyhow!("{field} must be an ip:port socket address, got {value:?}"))?;
    Ok(())
}

fn validate_cors_origin(origin: &str) -> anyhow::Result<()> {
    if origin == "*" {
        return Ok(());
    }
    if origin.is_empty() || !origin.bytes().all(|byte| byte.is_ascii_graphic()) {
        bail!("admin.cors_origins contains invalid origin {origin:?}");
    }
    if origin.bytes().any(|byte| byte.is_ascii_uppercase()) {
        bail!(
            "admin.cors_origins contains uppercase characters in {origin:?}; origins must be lowercase"
        );
    }
    let Some(authority) = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
    else {
        bail!(
            "admin.cors_origins contains invalid origin {origin:?}: expected '*', http://..., or https://..."
        );
    };
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
    {
        bail!(
            "admin.cors_origins contains invalid origin {origin:?}: expected scheme://host[:port] without path or trailing slash"
        );
    }

    if let Some(rest) = authority.strip_prefix('[') {
        let Some((ip, tail)) = rest.split_once(']') else {
            bail!("admin.cors_origins contains invalid origin {origin:?}");
        };
        ip.parse::<Ipv6Addr>()
            .map_err(|_| anyhow!("admin.cors_origins contains invalid IPv6 origin {origin:?}"))?;
        if let Some(port) = tail.strip_prefix(':') {
            port.parse::<u16>()
                .map_err(|_| anyhow!("admin.cors_origins has an invalid port in {origin:?}"))?;
        } else if !tail.is_empty() {
            bail!("admin.cors_origins contains invalid origin {origin:?}");
        }
        return Ok(());
    }

    if let Some((host, port)) = authority.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            bail!("admin.cors_origins contains invalid origin {origin:?}");
        }
        port.parse::<u16>()
            .map_err(|_| anyhow!("admin.cors_origins has an invalid port in {origin:?}"))?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn write_config(dir: &tempfile::TempDir, body: &str) -> PathBuf {
        let path = dir.path().join("autoproxy.toml");
        fs::write(&path, body).unwrap();
        path
    }

    const STATIC_BODY: &str = r#"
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
cors_origins = ["http://localhost:5173"]
"#;

    #[test]
    fn loads_a_static_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(&dir, STATIC_BODY);
        let loaded = ConfigFile::load(&path).unwrap();

        assert_eq!(loaded.config.listen.http, "127.0.0.1:8080");
        assert_eq!(loaded.config.dns.upstream_direct, "system");
        assert_eq!(loaded.config.admin.listen, "127.0.0.1:9090");
        assert!(loaded.config.admin.enabled);
        assert!(loaded.legacy_keys.is_empty());
        assert_eq!(loaded.data_dir(), dir.path().join("data"));
    }

    #[test]
    fn admin_defaults_are_applied() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(
            &dir,
            r#"
listen = { http = "127.0.0.1:8080", socks5 = "127.0.0.1:1080" }
proxy = { http = "127.0.0.1:18080", socks5 = "127.0.0.1:11080" }
dns = { listen = "127.0.0.1:55353", upstream_direct = "system", upstream_proxy = "8.8.8.8:53" }
"#,
        );
        let loaded = ConfigFile::load(&path).unwrap();

        assert!(!loaded.config.admin.enabled);
        assert_eq!(loaded.config.admin.listen, "127.0.0.1:9090");
        assert_eq!(loaded.data_dir(), dir.path().join("data"));
        assert!(loaded.config.admin.cors_origins.is_empty());
    }

    #[test]
    fn detects_legacy_dynamic_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(
            &dir,
            r#"
listen = { http = "127.0.0.1:8080", socks5 = "127.0.0.1:1080" }
proxy = { http = "127.0.0.1:18080", socks5 = "127.0.0.1:11080" }
dns = { listen = "127.0.0.1:55353", upstream_direct = "system", upstream_proxy = "8.8.8.8:53" }

rules = [{ type = "Direct", rule = "Proxy" }]
domain_sets = [{ name = "cn", file = "cn.txt" }]
hosts_ipv4 = "hosts4.txt"

[admin]
enabled = false
"#,
        );
        let loaded = ConfigFile::load(&path).unwrap();

        assert_eq!(
            loaded.legacy_keys,
            vec!["rules", "domain_sets", "hosts_ipv4"]
        );
        assert!(loaded.has_legacy_dynamic());
    }

    #[test]
    fn rejects_unknown_top_level_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(
            &dir,
            r#"
listen = { http = "127.0.0.1:8080", socks5 = "127.0.0.1:1080" }
proxy = { http = "127.0.0.1:18080", socks5 = "127.0.0.1:11080" }
dns = { listen = "127.0.0.1:55353", upstream_direct = "system", upstream_proxy = "8.8.8.8:53" }
rulez = []
"#,
        );
        let error = ConfigFile::load(&path).unwrap_err().to_string();
        assert!(error.contains("unknown config key"), "{error}");
        assert!(error.contains("rulez"), "{error}");
    }

    #[test]
    fn rejects_invalid_proxy_endpoint() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(
            &dir,
            r#"
listen = { http = "127.0.0.1:8080", socks5 = "127.0.0.1:1080" }
proxy = { http = "not-a-host-port", socks5 = "127.0.0.1:11080" }
dns = { listen = "127.0.0.1:55353", upstream_direct = "system", upstream_proxy = "8.8.8.8:53" }
"#,
        );
        let error = ConfigFile::load(&path).unwrap_err().to_string();
        assert!(error.contains("proxy.http"), "{error}");
    }

    #[test]
    fn builds_default_and_named_proxy_groups() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(&dir, STATIC_BODY);
        let loaded = ConfigFile::load(&path).unwrap();
        let groups = loaded.config.build_proxy_groups().unwrap();

        let names = groups
            .iter()
            .map(|group| group.name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(names, vec!["default", "us"]);
        assert_eq!(groups.default_group().http, "127.0.0.1:18080");
        let us = groups.get(groups.resolve(Some("us")).unwrap());
        assert_eq!(us.name, "us");
        assert_eq!(us.http, "127.0.0.1:28080");
    }

    #[test]
    fn rejects_reserved_default_group() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(
            &dir,
            r#"
listen = { http = "127.0.0.1:8080", socks5 = "127.0.0.1:1080" }
proxy = { http = "127.0.0.1:18080", socks5 = "127.0.0.1:11080" }
dns = { listen = "127.0.0.1:55353", upstream_direct = "system", upstream_proxy = "8.8.8.8:53" }

[proxy_groups.default]
http = "127.0.0.1:28080"
socks5 = "127.0.0.1:21080"
"#,
        );
        let error = ConfigFile::load(&path).unwrap_err().to_string();
        assert!(error.contains("reserved"), "{error}");
    }

    #[test]
    fn resolves_absolute_data_dir() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("state");
        let path = write_config(
            &dir,
            &format!(
                r#"
listen = {{ http = "127.0.0.1:8080", socks5 = "127.0.0.1:1080" }}
proxy = {{ http = "127.0.0.1:18080", socks5 = "127.0.0.1:11080" }}
dns = {{ listen = "127.0.0.1:55353", upstream_direct = "system", upstream_proxy = "8.8.8.8:53" }}

[admin]
data_dir = "{}"
"#,
                data_dir.display()
            ),
        );
        let loaded = ConfigFile::load(&path).unwrap();
        assert_eq!(loaded.data_dir(), data_dir);
    }

    #[test]
    fn serializes_and_parses_the_static_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(&dir, STATIC_BODY);
        let loaded = ConfigFile::load(&path).unwrap();

        let encoded = toml::to_string(&loaded.config).unwrap();
        let decoded: StaticConfig = toml::from_str(&encoded).unwrap();
        assert_eq!(decoded, loaded.config);
        assert!(encoded.contains("[admin]"));
        assert!(encoded.contains("[proxy_groups.us]"));
    }

    #[test]
    fn serializes_the_otel_block_with_its_protocol_name() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(
            &dir,
            &format!(
                "{STATIC_BODY}\n[otel]\nendpoint = \"http://127.0.0.1:4318\"\nprotocol = \"http-json\"\nservice_name = \"autoproxy-test\"\nexport_interval_secs = 5\n"
            ),
        );
        let loaded = ConfigFile::load(&path).unwrap();

        let encoded = toml::to_string(&loaded.config).unwrap();
        assert!(encoded.contains("protocol = \"http-json\""), "{encoded}");
        assert!(
            encoded.contains("endpoint = \"http://127.0.0.1:4318\""),
            "{encoded}"
        );
        let decoded: StaticConfig = toml::from_str(&encoded).unwrap();
        assert_eq!(decoded, loaded.config);
    }

    #[test]
    fn validates_cors_origins() {
        for valid in [
            "*",
            "http://localhost:5173",
            "https://admin.example.com",
            "http://[::1]:5173",
            "https://[2001:db8::1]",
        ] {
            assert!(
                validate_cors_origin(valid).is_ok(),
                "expected {valid:?} to be valid"
            );
        }

        for invalid in [
            "",
            "http://localhost:5173/",
            "http://localhost:5173/app",
            "http://localhost:5173?x=1",
            "http://localhost:5173#top",
            "http://user@localhost:5173",
            "http://",
            "http://localhost:99999",
            "http://::1:5173",
            "http://LocalHost:5173",
            "HTTP://localhost:5173",
            "https://[2001:DB8::1]:5173",
            "ftp://example.com",
            "http://localhost:5173\r\n",
        ] {
            assert!(
                validate_cors_origin(invalid).is_err(),
                "expected {invalid:?} to fail"
            );
        }
    }

    #[test]
    fn validates_dns_upstream_socket_addresses() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(
            &dir,
            r#"
listen = { http = "127.0.0.1:8080", socks5 = "127.0.0.1:1080" }
proxy = { http = "127.0.0.1:18080", socks5 = "127.0.0.1:11080" }
dns = { listen = "127.0.0.1:55353", upstream_direct = "[2001:4860:4860::8888]:53", upstream_proxy = "8.8.8.8:53" }
"#,
        );
        assert!(ConfigFile::load(&path).is_ok());

        for (direct, proxy_dns, expected_field) in [
            ("dns.google:53", "8.8.8.8:53", "dns.upstream_direct"),
            ("system", "dns.google:53", "dns.upstream_proxy"),
        ] {
            let path = write_config(
                &dir,
                &format!(
                    r#"
listen = {{ http = "127.0.0.1:8080", socks5 = "127.0.0.1:1080" }}
proxy = {{ http = "127.0.0.1:18080", socks5 = "127.0.0.1:11080" }}
dns = {{ listen = "127.0.0.1:55353", upstream_direct = "{direct}", upstream_proxy = "{proxy_dns}" }}
"#
                ),
            );
            let error = ConfigFile::load(&path).unwrap_err().to_string();
            assert!(error.contains(expected_field), "{error}");
        }
    }
}

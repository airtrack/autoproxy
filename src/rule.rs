use std::{
    fmt,
    io::{Error, Result},
    net::SocketAddr,
    sync::Arc,
};

use aho_corasick::AhoCorasick;
use async_trait::async_trait;
use ipnet::IpNet;
use maxminddb::{Reader, geoip2};
use serde::{Deserialize, Serialize};
use tokio::net;

use crate::proxy_group::ProxyGroupId;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum RuleResult {
    Proxy(ProxyGroupId),
    Direct,
    Block,
    NotFound,
}

/// The action of a rule as written in the config. [`RuleResult`] is the same
/// action with the proxy group name already resolved to a [`ProxyGroupId`].
#[derive(Debug, Copy, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub enum RuleAction {
    Proxy,
    Direct,
    Block,
    NotFound,
}

/// Stable identifier for one rule record in the SQLite store.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RuleId(String);

impl RuleId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone)]
pub struct RuleEntry {
    pub id: RuleId,
    pub rule_type: &'static str,
    pub position: i64,
    pub rule: Arc<dyn Rule>,
}

#[derive(Clone)]
pub struct AsyncRuleEntry {
    pub id: RuleId,
    pub rule_type: &'static str,
    pub position: i64,
    pub rule: Arc<dyn AsyncRule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleTrace {
    pub rule_id: RuleId,
    pub rule_type: &'static str,
    pub position: i64,
    pub result: RuleResult,
}

pub trait Rule: Send + Sync {
    fn find_proxy_rule(&self, host: &str) -> RuleResult;
}

#[allow(clippy::double_must_use)]
#[async_trait]
pub trait AsyncRule: Sync + Send {
    async fn find_proxy_rule(&self, host: &str) -> RuleResult;
}

pub struct DirectRule {
    rule: RuleResult,
}

impl DirectRule {
    pub fn new(rule: RuleResult) -> Self {
        Self { rule }
    }
}

impl Rule for DirectRule {
    fn find_proxy_rule(&self, _: &str) -> RuleResult {
        self.rule
    }
}

#[async_trait]
impl AsyncRule for DirectRule {
    async fn find_proxy_rule(&self, _: &str) -> RuleResult {
        self.rule
    }
}

pub struct IpNetRule {
    net: IpNet,
    rule: RuleResult,
}

impl IpNetRule {
    pub fn new(ip_net: &str, rule: RuleResult) -> anyhow::Result<Self> {
        let net = ip_net.parse()?;
        Ok(Self { net, rule })
    }

    fn apply_proxy_rule(&self, host: &str) -> RuleResult {
        match host.parse::<SocketAddr>() {
            Ok(addr) => {
                if self.net.contains(&addr.ip()) {
                    self.rule
                } else {
                    RuleResult::NotFound
                }
            }
            Err(_) => RuleResult::NotFound,
        }
    }
}

impl Rule for IpNetRule {
    fn find_proxy_rule(&self, host: &str) -> RuleResult {
        self.apply_proxy_rule(host)
    }
}

#[async_trait]
impl AsyncRule for IpNetRule {
    async fn find_proxy_rule(&self, host: &str) -> RuleResult {
        self.apply_proxy_rule(host)
    }
}

pub struct DomainKeywordRule {
    keyword: String,
    rule: RuleResult,
}

impl DomainKeywordRule {
    pub fn new(keyword: String, rule: RuleResult) -> Self {
        Self { keyword, rule }
    }

    fn apply_proxy_rule(&self, host: &str) -> RuleResult {
        if host.contains(&self.keyword) {
            self.rule
        } else {
            RuleResult::NotFound
        }
    }
}

impl Rule for DomainKeywordRule {
    fn find_proxy_rule(&self, host: &str) -> RuleResult {
        self.apply_proxy_rule(host)
    }
}

#[async_trait]
impl AsyncRule for DomainKeywordRule {
    async fn find_proxy_rule(&self, host: &str) -> RuleResult {
        self.apply_proxy_rule(host)
    }
}

pub struct DomainSuffixSetRule {
    ac: Arc<AhoCorasick>,
    rule: RuleResult,
}

impl DomainSuffixSetRule {
    pub fn new(ac: Arc<AhoCorasick>, rule: RuleResult) -> Self {
        Self { ac, rule }
    }

    fn apply_proxy_rule(&self, host: &str) -> RuleResult {
        let domain = host.split(':').next().unwrap_or("").trim_end_matches('.');
        for mat in self.ac.find_overlapping_iter(domain) {
            if mat.end() == domain.len() {
                let index = mat.start();
                if index == 0 {
                    return self.rule;
                }
                if &domain[index - 1..index] == "." {
                    return self.rule;
                }
            }
        }
        RuleResult::NotFound
    }
}

impl Rule for DomainSuffixSetRule {
    fn find_proxy_rule(&self, host: &str) -> RuleResult {
        self.apply_proxy_rule(host)
    }
}

#[async_trait]
impl AsyncRule for DomainSuffixSetRule {
    async fn find_proxy_rule(&self, host: &str) -> RuleResult {
        self.apply_proxy_rule(host)
    }
}

pub struct GeoIpRule {
    mmdb: Arc<Reader<Vec<u8>>>,
    country: String,
    rule: RuleResult,
}

impl GeoIpRule {
    pub fn new(mmdb: Arc<Reader<Vec<u8>>>, country: String, rule: RuleResult) -> Self {
        Self {
            mmdb,
            country,
            rule,
        }
    }

    async fn need_to_proxy(&self, host: &str) -> Result<RuleResult> {
        let addrs = net::lookup_host(host).await?;

        for addr in addrs {
            let country = self
                .mmdb
                .lookup::<geoip2::Country>(addr.ip())
                .map_err(|_| Error::other("mmdb lookup error"))?;
            let in_country = country
                .country
                .map(|c| c.iso_code.map(|code| code == self.country).unwrap_or(false))
                .unwrap_or(false);
            if in_country {
                return Ok(self.rule);
            }
        }

        Ok(RuleResult::NotFound)
    }
}

#[async_trait]
impl AsyncRule for GeoIpRule {
    async fn find_proxy_rule(&self, host: &str) -> RuleResult {
        self.need_to_proxy(host)
            .await
            .unwrap_or(RuleResult::NotFound)
    }
}

#[derive(Clone)]
pub struct AutoRules {
    entries: Arc<Vec<RuleEntry>>,
}

impl AutoRules {
    pub(crate) fn new(entries: Vec<RuleEntry>) -> Self {
        Self {
            entries: Arc::new(entries),
        }
    }

    pub fn empty() -> Self {
        Self::new(Vec::new())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn apply_proxy_rules(&self, host: &str) -> RuleResult {
        for entry in self.entries.iter() {
            match entry.rule.find_proxy_rule(host) {
                RuleResult::NotFound => {}
                result => return result,
            }
        }

        RuleResult::Direct
    }

    pub fn explain(&self, host: &str) -> (RuleResult, Vec<RuleTrace>) {
        let mut trace = Vec::with_capacity(self.entries.len());
        for entry in self.entries.iter() {
            let result = entry.rule.find_proxy_rule(host);
            trace.push(RuleTrace {
                rule_id: entry.id.clone(),
                rule_type: entry.rule_type,
                position: entry.position,
                result,
            });
            if result != RuleResult::NotFound {
                return (result, trace);
            }
        }

        (RuleResult::Direct, trace)
    }
}

#[derive(Clone)]
pub struct AsyncAutoRules {
    entries: Arc<Vec<AsyncRuleEntry>>,
}

impl AsyncAutoRules {
    pub(crate) fn new(entries: Vec<AsyncRuleEntry>) -> Self {
        Self {
            entries: Arc::new(entries),
        }
    }

    pub fn empty() -> Self {
        Self::new(Vec::new())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub async fn apply_proxy_rules(&self, host: &str) -> RuleResult {
        for entry in self.entries.iter() {
            match entry.rule.find_proxy_rule(host).await {
                RuleResult::NotFound => {}
                result => return result,
            }
        }

        RuleResult::Direct
    }

    pub async fn explain(&self, host: &str) -> (RuleResult, Vec<RuleTrace>) {
        let mut trace = Vec::with_capacity(self.entries.len());
        for entry in self.entries.iter() {
            let result = entry.rule.find_proxy_rule(host).await;
            trace.push(RuleTrace {
                rule_id: entry.id.clone(),
                rule_type: entry.rule_type,
                position: entry.position,
                result,
            });
            if result != RuleResult::NotFound {
                return (result, trace);
            }
        }

        (RuleResult::Direct, trace)
    }
}

#[derive(Deserialize)]
#[serde(tag = "type")]
pub enum RuleConfig {
    Direct {
        rule: RuleAction,
        #[serde(default)]
        group: Option<String>,
    },
    IpNet {
        ipnet: String,
        rule: RuleAction,
        #[serde(default)]
        group: Option<String>,
    },
    DomainKeyword {
        keyword: String,
        rule: RuleAction,
        #[serde(default)]
        group: Option<String>,
    },
    DomainSuffixSet {
        name: Option<String>,
        file: Option<String>,
        rule: RuleAction,
        #[serde(default)]
        group: Option<String>,
    },
    GeoIp {
        name: Option<String>,
        country: String,
        rule: RuleAction,
        #[serde(default)]
        group: Option<String>,
    },
}

/// Rule stored in SQLite. Compared to the legacy [`RuleConfig`], domain sets
/// and MMDBs are always referenced by name; there are no `file` paths or
/// global MMDB fallback in the dynamic schema.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum DynamicRuleConfig {
    Direct {
        rule: RuleAction,
        #[serde(default)]
        group: Option<String>,
        #[serde(default)]
        description: Option<String>,
    },
    IpNet {
        ipnet: String,
        rule: RuleAction,
        #[serde(default)]
        group: Option<String>,
        #[serde(default)]
        description: Option<String>,
    },
    DomainKeyword {
        keyword: String,
        rule: RuleAction,
        #[serde(default)]
        group: Option<String>,
        #[serde(default)]
        description: Option<String>,
    },
    DomainSuffixSet {
        set: String,
        rule: RuleAction,
        #[serde(default)]
        group: Option<String>,
        #[serde(default)]
        description: Option<String>,
    },
    GeoIp {
        mmdb: String,
        country: String,
        rule: RuleAction,
        #[serde(default)]
        group: Option<String>,
        #[serde(default)]
        description: Option<String>,
    },
}

#[derive(Deserialize)]
pub struct DomainSetConfig {
    pub name: String,
    pub file: String,
}

#[derive(Deserialize)]
pub struct MmdbSetConfig {
    pub name: String,
    pub file: String,
}

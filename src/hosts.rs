use std::{
    collections::{BTreeMap, HashMap},
    fs::read_to_string,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use anyhow::{anyhow, bail};

use crate::store::{HostEntry, normalize_domain};

#[derive(Clone, Default)]
pub struct Hosts {
    ipv4: Arc<HashMap<String, Ipv4Addr>>,
    ipv6: Arc<HashMap<String, Ipv6Addr>>,
    len: usize,
}

impl Hosts {
    #[cfg(test)]
    fn load(ipv4_file: Option<&str>, ipv6_file: Option<&str>) -> anyhow::Result<Self> {
        let ipv4 = if let Some(file) = ipv4_file {
            load_hosts_file::<Ipv4Addr>(file)?
        } else {
            HashMap::new()
        };

        let ipv6 = if let Some(file) = ipv6_file {
            load_hosts_file::<Ipv6Addr>(file)?
        } else {
            HashMap::new()
        };

        let len = count_domains(&ipv4, &ipv6);
        Ok(Self {
            ipv4: Arc::new(ipv4),
            ipv6: Arc::new(ipv6),
            len,
        })
    }

    /// Build hosts from the SQLite snapshot instead of the legacy files.
    pub fn from_entries(entries: &[HostEntry]) -> anyhow::Result<Self> {
        let mut ipv4 = HashMap::new();
        let mut ipv6 = HashMap::new();

        for entry in entries {
            let domain = normalize_host_domain(&entry.domain)
                .map_err(|error| anyhow!("invalid hosts domain {:?}: {error}", entry.domain))?;
            if entry.ipv4.is_none() && entry.ipv6.is_none() {
                bail!("hosts entry '{domain}' needs an ipv4 or ipv6 address");
            }

            if let Some(raw) = &entry.ipv4 {
                let ip = raw
                    .parse::<Ipv4Addr>()
                    .map_err(|error| anyhow!("invalid IPv4 {raw:?} for {domain}: {error}"))?;
                if ipv4.insert(domain.clone(), ip).is_some() {
                    bail!("duplicate IPv4 hosts entry for '{domain}'");
                }
            }
            if let Some(raw) = &entry.ipv6 {
                let ip = raw
                    .parse::<Ipv6Addr>()
                    .map_err(|error| anyhow!("invalid IPv6 {raw:?} for {domain}: {error}"))?;
                if ipv6.insert(domain.clone(), ip).is_some() {
                    bail!("duplicate IPv6 hosts entry for '{domain}'");
                }
            }
        }

        let len = count_domains(&ipv4, &ipv6);
        Ok(Self {
            ipv4: Arc::new(ipv4),
            ipv6: Arc::new(ipv6),
            len,
        })
    }

    /// Load the legacy hosts files as store entries, merging v4 and v6 by
    /// domain. Used by the migration command.
    pub fn load_entries(
        ipv4_file: Option<&str>,
        ipv6_file: Option<&str>,
    ) -> anyhow::Result<Vec<HostEntry>> {
        let mut entries = BTreeMap::<String, HostEntry>::new();

        if let Some(file) = ipv4_file {
            for (domain, ip) in load_hosts_file::<Ipv4Addr>(file)? {
                let entry = entries.entry(domain.clone()).or_insert_with(|| HostEntry {
                    domain,
                    ipv4: None,
                    ipv6: None,
                });
                entry.ipv4 = Some(ip.to_string());
            }
        }

        if let Some(file) = ipv6_file {
            for (domain, ip) in load_hosts_file::<Ipv6Addr>(file)? {
                let entry = entries.entry(domain.clone()).or_insert_with(|| HostEntry {
                    domain,
                    ipv4: None,
                    ipv6: None,
                });
                entry.ipv6 = Some(ip.to_string());
            }
        }

        Ok(entries.into_values().collect())
    }

    pub fn lookup_ipv4(&self, domain: &str) -> Option<Ipv4Addr> {
        self.ipv4.get(&lookup_key(domain)).copied()
    }

    pub fn lookup_ipv6(&self, domain: &str) -> Option<Ipv6Addr> {
        self.ipv6.get(&lookup_key(domain)).copied()
    }

    pub fn lookup_preferred_ip(&self, domain: &str) -> Option<IpAddr> {
        self.lookup_ipv4(domain)
            .map(IpAddr::V4)
            .or_else(|| self.lookup_ipv6(domain).map(IpAddr::V6))
    }

    pub fn has_domain(&self, domain: &str) -> bool {
        let domain = lookup_key(domain);
        self.ipv4.contains_key(&domain) || self.ipv6.contains_key(&domain)
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

fn count_domains(ipv4: &HashMap<String, Ipv4Addr>, ipv6: &HashMap<String, Ipv6Addr>) -> usize {
    ipv4.len()
        + ipv6
            .keys()
            .filter(|domain| !ipv4.contains_key(*domain))
            .count()
}

fn load_hosts_file<T>(file: &str) -> anyhow::Result<HashMap<String, T>>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    let content = read_to_string(file)?;
    let mut hosts = HashMap::new();

    for (index, line) in content.lines().enumerate() {
        let line = line.split('#').next().unwrap().trim();
        if line.is_empty() {
            continue;
        }

        let mut parts = line.split_whitespace();
        let ip = parts
            .next()
            .ok_or_else(|| anyhow!("Invalid hosts line {} in {}", index + 1, file))?;
        let domain = parts
            .next()
            .ok_or_else(|| anyhow!("Invalid hosts line {} in {}", index + 1, file))?;

        if parts.next().is_some() {
            bail!("Invalid hosts line {} in {}", index + 1, file);
        }

        let domain = normalize_host_domain(domain)
            .map_err(|error| anyhow!("Invalid domain '{}' in {}: {}", domain, file, error))?;
        let ip = ip
            .parse::<T>()
            .map_err(|error| anyhow!("Invalid IP '{}' in {}: {}", ip, file, error))?;

        if hosts.insert(domain.clone(), ip).is_some() {
            bail!("Duplicate hosts entry '{}' in {}", domain, file);
        }
    }

    Ok(hosts)
}

pub fn normalize_host_domain(raw: &str) -> anyhow::Result<String> {
    let domain = normalize_domain(raw)?;
    if domain.parse::<IpAddr>().is_ok() {
        bail!("hosts domain must not be an IP address");
    }
    Ok(domain)
}

fn lookup_key(domain: &str) -> String {
    domain
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::Hosts;
    use crate::store::{HostEntry, normalize_domain};

    #[test]
    fn prefer_ipv4_host() {
        let dir = std::env::temp_dir().join(format!("autoproxy-hosts-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let ipv4 = dir.join("hosts4.txt");
        let ipv6 = dir.join("hosts6.txt");
        fs::write(&ipv4, "1.2.3.4 Example.COM\n").unwrap();
        fs::write(&ipv6, "2408::1 example.com\n").unwrap();

        let hosts = Hosts::load(ipv4.to_str(), ipv6.to_str()).unwrap();
        assert_eq!(
            hosts
                .lookup_preferred_ip("example.com")
                .unwrap()
                .to_string(),
            "1.2.3.4"
        );
        assert!(hosts.has_domain("example.com."));

        fs::remove_file(ipv4).ok();
        fs::remove_file(ipv6).ok();
        fs::remove_dir(dir).ok();
    }

    #[test]
    fn builds_hosts_from_snapshot_entries() {
        let hosts = Hosts::from_entries(&[
            HostEntry {
                domain: "Example.COM.".to_string(),
                ipv4: Some("1.2.3.4".to_string()),
                ipv6: None,
            },
            HostEntry {
                domain: "example.com".to_string(),
                ipv4: None,
                ipv6: Some("2408::1".to_string()),
            },
        ])
        .unwrap();

        assert_eq!(
            hosts
                .lookup_preferred_ip("example.com")
                .unwrap()
                .to_string(),
            "1.2.3.4"
        );
        assert_eq!(
            hosts.lookup_ipv6("EXAMPLE.com").unwrap().to_string(),
            "2408::1"
        );
    }

    #[test]
    fn rejects_duplicate_hosts_family_from_entries() {
        let error = match Hosts::from_entries(&[
            HostEntry {
                domain: "example.com".to_string(),
                ipv4: Some("1.2.3.4".to_string()),
                ipv6: None,
            },
            HostEntry {
                domain: "example.com".to_string(),
                ipv4: Some("1.2.3.5".to_string()),
                ipv6: None,
            },
        ]) {
            Ok(_) => panic!("expected duplicate error"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("duplicate IPv4"));
    }

    #[test]
    fn normalizes_leading_dots_and_rejects_invalid_domains() {
        assert_eq!(normalize_domain(".Example.COM.").unwrap(), "example.com");
        let hosts = Hosts::from_entries(&[HostEntry {
            domain: ".Example.COM.".to_string(),
            ipv4: Some("1.2.3.4".to_string()),
            ipv6: None,
        }])
        .unwrap();
        assert_eq!(
            hosts.lookup_ipv4("example.com").unwrap().to_string(),
            "1.2.3.4"
        );
        assert!(hosts.has_domain(".example.com."));

        let bad = Hosts::from_entries(&[HostEntry {
            domain: "bad/domain".to_string(),
            ipv4: Some("1.2.3.4".to_string()),
            ipv6: None,
        }]);
        assert!(bad.is_err());
    }
}

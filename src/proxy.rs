use std::{
    future::Future,
    io::{Error, ErrorKind, Result},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Instant,
};

use log::{info, trace};
use socks5::{TcpIncoming, UdpIncoming};
use tokio::{
    io::{AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream, UdpSocket},
};

use crate::{
    metrics::{self, CacheLookup, Direction, Outcome, Path},
    protocol::Protocol,
    proxy_group::ProxyGroupId,
    rule::RuleResult,
    runtime::AppState,
};

pub async fn run_http_proxy(listen: &str, state: Arc<AppState>) -> Result<()> {
    let listener = TcpListener::bind(listen).await?;

    loop {
        let (stream, _) = listener.accept().await?;
        let state = state.clone();

        tokio::spawn(async move {
            let tracked = state.clone();
            track_connection(
                &tracked,
                Protocol::Http,
                run_http_proxy_connection(stream, state),
            )
            .await
            .ok();
        });
    }
}

pub async fn run_socks5_proxy(listen: &str, state: Arc<AppState>) -> Result<()> {
    let listener = TcpListener::bind(listen).await?;

    loop {
        let (stream, _) = listener.accept().await?;
        let state = state.clone();

        tokio::spawn(async move {
            let tracked = state.clone();
            track_connection(
                &tracked,
                Protocol::Socks5,
                run_socks5_proxy_connection(stream, state),
            )
            .await
            .ok();
        });
    }
}

/// One accepted client connection, from accept to close: the active gauge, the
/// count, and the duration. Every other metric is recorded inside the
/// connection, where the path a target took is known.
async fn track_connection<F>(state: &AppState, protocol: Protocol, connection: F) -> Result<()>
where
    F: Future<Output = Result<()>>,
{
    struct ConnectionGuard<'a> {
        state: &'a AppState,
        protocol: Protocol,
    }

    impl Drop for ConnectionGuard<'_> {
        fn drop(&mut self) {
            self.state.traffic.connection_finished(self.protocol);
        }
    }

    state.traffic.connection_started(protocol);
    let _guard = ConnectionGuard { state, protocol };
    metrics::connection_started(protocol);
    let started = Instant::now();
    let result = connection.await;
    metrics::connection_finished(
        protocol,
        Outcome::of(result.is_ok()),
        started.elapsed().as_secs_f64(),
    );
    result
}

enum ConnectTarget {
    Proxy(ProxyGroupId),
    Direct,
    DirectAddr(SocketAddr),
    Block,
}

impl ConnectTarget {
    /// The path this target took, for the decision counter. A hosts override
    /// is its own path: the rules were never asked.
    fn path(&self) -> Path {
        match self {
            Self::Proxy(_) => Path::Proxy,
            Self::Direct => Path::Direct,
            Self::DirectAddr(_) => Path::Hosts,
            Self::Block => Path::Block,
        }
    }
}

enum TargetHost {
    Domain(String),
    Ip(IpAddr),
}

/// The HTTP status a failed connect is reported with. A rule's refusal is a
/// 403; anything else means the upstream could not be reached.
fn http_refusal(error: &Error) -> (u16, &'static str) {
    match error.kind() {
        ErrorKind::PermissionDenied => (403, "blocked by a rule\n"),
        ErrorKind::InvalidInput => (400, "invalid target\n"),
        ErrorKind::TimedOut => (504, "upstream timed out\n"),
        _ => (502, "upstream connect failed\n"),
    }
}

/// The SOCKS5 reply code a failed connect is reported with (RFC 1928 section
/// 6). A rule's refusal is the one code that means "not allowed".
fn socks5_refusal(error: &Error) -> u8 {
    match error.kind() {
        ErrorKind::PermissionDenied => socks5::REP_NOT_ALLOWED,
        ErrorKind::ConnectionRefused => socks5::REP_CONNECTION_REFUSED,
        _ => socks5::REP_GENERAL_FAILURE,
    }
}

async fn connect<F>(protocol: Protocol, state: &AppState, target: &str, f: F) -> Result<TcpStream>
where
    F: AsyncFnOnce(&str, &str) -> Result<TcpStream>,
{
    let connect_target = resolve_connect_target(state, target).await?;
    metrics::connect_decision(protocol, connect_target.path());

    match connect_target {
        ConnectTarget::Proxy(group_id) => {
            let group = state.proxies.get(group_id);
            let endpoint = group.endpoint(protocol);
            info!(
                "proxy connect tcp {} via group {} ({})",
                target, group.name, endpoint
            );
            f(endpoint, target).await
        }
        ConnectTarget::Direct => {
            info!("direct connect tcp {}", target);
            TcpStream::connect(target).await
        }
        ConnectTarget::DirectAddr(addr) => {
            info!("hosts connect tcp {} -> {}", target, addr);
            TcpStream::connect(addr).await
        }
        ConnectTarget::Block => {
            trace!("block connect tcp {}", target);
            // The refusal mappers turn this kind into 403 / REP_NOT_ALLOWED,
            // so the client learns that the rules said no.
            Err(Error::new(ErrorKind::PermissionDenied, "Blocked"))
        }
    }
}

async fn resolve_connect_target(state: &AppState, target: &str) -> Result<ConnectTarget> {
    let (host, port) = parse_target(target)?;
    // Drop the snapshot as soon as routing is decided so dialing and long-lived
    // tunnels never pin superseded runtimes.
    let runtime = state.load();

    match host {
        TargetHost::Domain(domain) => {
            if let Some(ip) = runtime.hosts.lookup_preferred_ip(&domain) {
                return Ok(ConnectTarget::DirectAddr(SocketAddr::new(ip, port)));
            }
        }
        TargetHost::Ip(ip) => {
            let cached = runtime.cache.get(ip);
            state.record_dns_cache_metrics();
            metrics::dns_cache_lookup(CacheLookup::of(cached.is_some()));
            if let Some(path) = cached {
                return match path {
                    RuleResult::Proxy(group) => Ok(ConnectTarget::Proxy(group)),
                    RuleResult::Direct => Ok(ConnectTarget::Direct),
                    _ => Ok(ConnectTarget::Block),
                };
            }
        }
    }

    match runtime.async_rules.apply_proxy_rules(target).await {
        RuleResult::Proxy(group) => Ok(ConnectTarget::Proxy(group)),
        RuleResult::Direct => Ok(ConnectTarget::Direct),
        _ => Ok(ConnectTarget::Block),
    }
}

fn parse_target(target: &str) -> Result<(TargetHost, u16)> {
    if let Ok(addr) = target.parse::<SocketAddr>() {
        return Ok((TargetHost::Ip(addr.ip()), addr.port()));
    }

    let (host, port) = target
        .rsplit_once(':')
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "Invalid target"))?;
    if host.is_empty() || host.contains(':') {
        return Err(Error::new(ErrorKind::InvalidInput, "Invalid target host"));
    }
    let port = port
        .parse::<u16>()
        .map_err(|_| Error::new(ErrorKind::InvalidInput, "Invalid target port"))?;

    Ok((TargetHost::Domain(host.to_string()), port))
}

async fn run_http_proxy_connection(stream: TcpStream, state: Arc<AppState>) -> Result<()> {
    let inbound = httpproxy::accept(stream).await?;
    let mut outbound = match connect(
        Protocol::Http,
        &state,
        inbound.host(),
        async |proxy, host| httpproxy::connect(proxy, host).await,
    )
    .await
    {
        Ok(outbound) => outbound,
        Err(error) => {
            let (status, body) = http_refusal(&error);
            inbound.response(status, body).await.ok();
            return Err(error);
        }
    };

    let (mut inbound, req) = inbound.response_200().await?;
    if let Some(req) = req {
        outbound.write_all(&req).await?;
    }

    copy_bidirectional(&mut inbound, &mut outbound)
        .await
        .map(|_| ())
}

async fn run_socks5_proxy_connection(stream: TcpStream, state: Arc<AppState>) -> Result<()> {
    match socks5::accept(stream).await? {
        socks5::AcceptResult::Connect(incoming) => run_socks5_tcp_proxy(incoming, state).await,
        socks5::AcceptResult::UdpAssociate(incoming) => run_socks5_udp_proxy(incoming, state).await,
    }
}

async fn run_socks5_tcp_proxy(incoming: TcpIncoming, state: Arc<AppState>) -> Result<()> {
    let host = match incoming.destination() {
        socks5::Address::Host(host) => host.clone(),
        socks5::Address::Ip(addr) => addr.to_string(),
    };
    let destination = incoming.destination().clone();

    let mut outbound = match connect(Protocol::Socks5, &state, &host, async |proxy, _| {
        socks5::connect(proxy, destination).await
    })
    .await
    {
        Ok(outbound) => outbound,
        Err(error) => {
            incoming.reply_err(socks5_refusal(&error)).await.ok();
            return Err(error);
        }
    };

    let mut inbound = incoming.reply_ok(outbound.local_addr()?).await?;

    copy_bidirectional(&mut inbound, &mut outbound)
        .await
        .map(|_| ())
}

async fn run_socks5_udp_proxy(incoming: UdpIncoming, state: Arc<AppState>) -> Result<()> {
    let mut buf = socks5::UdpSocketBuf::new();
    let (inbound, holder, dst) = incoming.recv_wait(&mut buf).await?;
    // UDP keeps using the default group for now; rules are loaded per packet so
    // long-lived associations do not pin old runtime snapshots.
    let outbound = UdpOutboundSocket::new(inbound.peer_addr(), state);

    async fn udp_relay(
        inbound: socks5::UdpSocket,
        mut outbound: UdpOutboundSocket,
        mut buf: socks5::UdpSocketBuf,
        mut addr: SocketAddr,
    ) -> Result<()> {
        outbound.send(&mut buf, addr).await?;
        metrics::udp_packet(Direction::Up, buf.as_ref().len() as u64);

        let mut buf1 = socks5::UdpSocketBuf::new();
        let mut buf2 = socks5::UdpSocketBuf::new();

        loop {
            tokio::select! {
                r = inbound.recv(&mut buf) => {
                    addr = r?;
                    outbound.send(&mut buf, addr).await?;
                    metrics::udp_packet(Direction::Up, buf.as_ref().len() as u64);
                }
                r = outbound.recv(&mut buf1, &mut buf2) => {
                    let (buf, addr) = r?;
                    metrics::udp_packet(Direction::Down, buf.as_ref().len() as u64);
                    inbound.send(buf, addr).await?;
                }
            }
        }
    }

    async fn udp_holder(mut holder: socks5::UdpSocketHolder) -> Result<()> {
        holder.wait().await
    }

    futures::try_join!(udp_relay(inbound, outbound, buf, dst), udp_holder(holder))?;
    Ok(())
}

struct UdpOutboundSocket {
    from: SocketAddr,
    state: Arc<AppState>,
    direct: Option<UdpSocket>,
    socks5: Option<socks5::UdpSocket>,
    holder: Option<socks5::UdpSocketHolder>,
}

impl UdpOutboundSocket {
    fn new(from: SocketAddr, state: Arc<AppState>) -> Self {
        Self {
            from,
            state,
            direct: None,
            socks5: None,
            holder: None,
        }
    }

    async fn send(&mut self, buf: &mut socks5::UdpSocketBuf, addr: SocketAddr) -> Result<()> {
        let rule_result = {
            let runtime = self.state.load();
            runtime
                .async_rules
                .apply_proxy_rules(&addr.to_string())
                .await
        };
        match rule_result {
            RuleResult::Direct => {
                if self.direct.is_none() {
                    let socket = UdpSocket::bind("0.0.0.0:0").await?;
                    self.direct = Some(socket);
                    info!(
                        "direct start udp socket [{}]: [direct {}, socks5 {}]",
                        self.from,
                        self.direct.is_some(),
                        self.socks5.is_some()
                    );
                }

                trace!("direct send udp packet [{}] to {}", self.from, addr);
                self.direct
                    .as_ref()
                    .expect("udp socket was not initialized")
                    .send_to(buf.as_ref(), addr)
                    .await?;
            }
            // The rule's group is intentionally ignored here for now: this
            // UDP association only has the default group's SOCKS5 address.
            RuleResult::Proxy(_) => {
                if self.socks5.is_none() {
                    let socket = UdpSocket::bind("0.0.0.0:0").await?;
                    let proxy = &self.state.proxies.default_group().socks5;
                    let (socket, holder) = socks5::udp_associate(proxy, socket).await?;
                    self.socks5 = Some(socket);
                    self.holder = Some(holder);
                    info!(
                        "socks5 start udp socket [{}]: [direct {}, socks5 {}]",
                        self.from,
                        self.direct.is_some(),
                        self.socks5.is_some()
                    );
                }

                trace!("socks5 send udp packet [{}] to {}", self.from, addr);
                self.socks5
                    .as_ref()
                    .expect("socks5 udp socket was not initialized")
                    .send(buf, addr)
                    .await?;
            }
            _ => {
                info!("block udp packet {} to {}", self.from, addr);
                metrics::udp_blocked();
            }
        }

        Ok(())
    }

    async fn recv<'a>(
        &mut self,
        buf1: &'a mut socks5::UdpSocketBuf,
        buf2: &'a mut socks5::UdpSocketBuf,
    ) -> Result<(&'a mut socks5::UdpSocketBuf, SocketAddr)> {
        if let Some(ref direct) = self.direct
            && let Some(ref socks5) = self.socks5
            && let Some(ref mut holder) = self.holder
        {
            tokio::select! {
                r = recv_from_direct(direct, buf1) => {
                    return r;
                }
                r = recv_from_socks5(socks5, buf2) => {
                    return r;
                }
                r = holder.wait() => {
                    r?;
                }
            }
        } else if let Some(ref socks5) = self.socks5
            && let Some(ref mut holder) = self.holder
        {
            tokio::select! {
                r = recv_from_socks5(socks5, buf2) => {
                    return r;
                }
                r = holder.wait() => {
                    r?;
                }
            }
        } else if let Some(ref direct) = self.direct {
            return recv_from_direct(direct, buf1).await;
        }

        futures::future::pending().await
    }
}

async fn recv_from_direct<'a>(
    socket: &UdpSocket,
    buf: &'a mut socks5::UdpSocketBuf,
) -> Result<(&'a mut socks5::UdpSocketBuf, SocketAddr)> {
    let (len, from) = socket.recv_from(buf.as_mut()).await?;
    buf.set_len(len);
    Ok((buf, from))
}

async fn recv_from_socks5<'a>(
    socket: &socks5::UdpSocket,
    buf: &'a mut socks5::UdpSocketBuf,
) -> Result<(&'a mut socks5::UdpSocketBuf, SocketAddr)> {
    let from = socket.recv(buf).await?;
    Ok((buf, from))
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, time::Duration};

    use tokio::io::AsyncReadExt;

    use super::*;
    use crate::{
        config::{AdminConfig, DnsConfig, Listen, Proxy, StaticConfig},
        store::{RuleRecord, Store},
        telemetry::OtelConfig,
    };

    fn app_state() -> (tempfile::TempDir, Arc<AppState>) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("autoproxy.db")).unwrap();
        let config = StaticConfig {
            listen: Listen {
                http: "127.0.0.1:0".to_string(),
                socks5: "127.0.0.1:0".to_string(),
            },
            proxy: Proxy {
                http: "127.0.0.1:18080".to_string(),
                socks5: "127.0.0.1:11080".to_string(),
            },
            proxy_groups: BTreeMap::new(),
            dns: DnsConfig {
                listen: "127.0.0.1:0".to_string(),
                upstream_direct: "system".to_string(),
                upstream_proxy: "8.8.8.8:53".to_string(),
            },
            admin: AdminConfig::default(),
            otel: OtelConfig::default(),
            macos_logging: None,
        };
        let state = Arc::new(AppState::new(config, store, dir.path().to_path_buf()).unwrap());
        (dir, state)
    }

    async fn spawn_tcp_echo() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            loop {
                let n = stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                stream.write_all(&buf[..n]).await.unwrap();
            }
        });
        addr
    }

    async fn reload_with_block_rule(state: &AppState) {
        state
            .apply(Some(0), |tx| {
                tx.insert_rule(&RuleRecord {
                    id: "block-all".to_string(),
                    position: 0,
                    config: r#"{"type":"Direct","rule":"Block"}"#.to_string(),
                })?;
                Ok(())
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn http_tunnel_releases_old_runtime_after_connect() {
        let (_dir, state) = app_state();
        let old_runtime = Arc::downgrade(&state.load());
        let target_addr = spawn_tcp_echo().await;

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_state = state.clone();
        let proxy_task = tokio::spawn(async move {
            let (stream, _) = proxy_listener.accept().await.unwrap();
            run_http_proxy_connection(stream, proxy_state).await
        });

        let mut client = httpproxy::connect(&proxy_addr.to_string(), &target_addr.to_string())
            .await
            .unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");

        reload_with_block_rule(&state).await;
        assert!(
            old_runtime.upgrade().is_none(),
            "open HTTP tunnel should not pin superseded runtime snapshot"
        );

        client.write_all(b"pong").await.unwrap();
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");

        drop(client);
        proxy_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn socks5_tcp_tunnel_releases_old_runtime_after_connect() {
        let (_dir, state) = app_state();
        let old_runtime = Arc::downgrade(&state.load());
        let target_addr = spawn_tcp_echo().await;

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_state = state.clone();
        let proxy_task = tokio::spawn(async move {
            let (stream, _) = proxy_listener.accept().await.unwrap();
            run_socks5_proxy_connection(stream, proxy_state).await
        });

        let mut client = socks5::connect(&proxy_addr.to_string(), socks5::Address::Ip(target_addr))
            .await
            .unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");

        reload_with_block_rule(&state).await;
        assert!(
            old_runtime.upgrade().is_none(),
            "open SOCKS5 TCP tunnel should not pin superseded runtime snapshot"
        );

        client.write_all(b"pong").await.unwrap();
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");

        drop(client);
        proxy_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn udp_outbound_socket_releases_old_runtime_and_reloads_rules() {
        let (_dir, state) = app_state();
        let old_runtime = Arc::downgrade(&state.load());

        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let mut outbound =
            UdpOutboundSocket::new("127.0.0.1:12345".parse().unwrap(), state.clone());

        let mut buf = socks5::UdpSocketBuf::new();
        buf.as_mut()[..4].copy_from_slice(b"ping");
        buf.set_len(4);
        outbound.send(&mut buf, target_addr).await.unwrap();

        let mut recv_buf = [0u8; 16];
        let (len, from) = target.recv_from(&mut recv_buf).await.unwrap();
        assert_eq!(&recv_buf[..len], b"ping");
        target.send_to(b"pong", from).await.unwrap();

        let mut buf1 = socks5::UdpSocketBuf::new();
        let mut buf2 = socks5::UdpSocketBuf::new();
        let (reply, reply_from) = outbound.recv(&mut buf1, &mut buf2).await.unwrap();
        assert_eq!(reply_from, target_addr);
        assert_eq!(reply.as_ref(), b"pong");

        reload_with_block_rule(&state).await;
        assert!(
            old_runtime.upgrade().is_none(),
            "active UDP association should not pin superseded runtime snapshot"
        );

        buf.as_mut()[..4].copy_from_slice(b"drop");
        buf.set_len(4);
        outbound.send(&mut buf, target_addr).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(20), target.recv_from(&mut recv_buf))
                .await
                .is_err(),
            "reloaded block rule should drop subsequent UDP packets"
        );
    }
}

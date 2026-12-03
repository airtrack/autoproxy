use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use axum::{
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    AdminState, ApiError, JsonBody, PathParam, QueryParams, TextBody, apply_tx, expected_revision,
    insert_revision_headers, read_tx, revision_response,
};
use crate::{hosts::normalize_host_domain, runtime::ConfigError, store::HostEntry};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HostsReplaceRequest {
    hosts: Vec<HostInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HostInput {
    domain: String,
    #[serde(default)]
    ipv4: Option<String>,
    #[serde(default)]
    ipv6: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HostUpdateRequest {
    #[serde(default)]
    ipv4: Option<String>,
    #[serde(default)]
    ipv6: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ImportQuery {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    strict: Option<bool>,
}

pub async fn list(State(state): State<Arc<AdminState>>) -> Result<Response, ApiError> {
    let (revision, hosts) = read_tx(&state, |rx| {
        let revision = rx.revision()?;
        let hosts = rx.hosts()?;
        Ok((revision, hosts))
    })
    .await?;
    let total = hosts.len();
    Ok(revision_response(
        revision,
        StatusCode::OK,
        json!({
            "revision": revision,
            "total": total,
            "hosts": hosts.into_iter().map(host_json).collect::<Vec<_>>(),
        }),
    ))
}

pub async fn replace(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    JsonBody(request): JsonBody<HostsReplaceRequest>,
) -> Result<Response, ApiError> {
    let expected = expected_revision(&headers)?;
    let hosts = normalize_hosts(request.hosts)?;
    let total = hosts.len();
    let (revision, ()) = apply_tx(&state, expected, move |tx| {
        tx.replace_hosts(&hosts)?;
        Ok(())
    })
    .await?;
    Ok(revision_response(
        revision,
        StatusCode::OK,
        json!({"revision": revision, "total": total}),
    ))
}

pub async fn upsert(
    State(state): State<Arc<AdminState>>,
    PathParam(domain): PathParam<String>,
    headers: HeaderMap,
    JsonBody(request): JsonBody<HostUpdateRequest>,
) -> Result<Response, ApiError> {
    let expected = expected_revision(&headers)?;
    let domain = normalize_host_domain(&domain)
        .map_err(|error| ApiError::bad_request(format!("invalid hosts domain: {error}")))?;
    let host = normalize_host(
        HostInput {
            domain: domain.clone(),
            ipv4: request.ipv4,
            ipv6: request.ipv6,
        },
        &format!("/hosts/{domain}"),
    )
    .map_err(|error| ApiError::validation(vec![error]))?;

    let (revision, host) = apply_tx(&state, expected, move |tx| {
        tx.upsert_host(&host)?;
        Ok(host)
    })
    .await?;

    Ok(revision_response(
        revision,
        StatusCode::OK,
        json!({"revision": revision, "entry": host_json(host)}),
    ))
}

pub async fn delete(
    State(state): State<Arc<AdminState>>,
    PathParam(domain): PathParam<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let expected = expected_revision(&headers)?;
    let domain = normalize_host_domain(&domain)
        .map_err(|error| ApiError::bad_request(format!("invalid hosts domain: {error}")))?;
    let (revision, ()) = apply_tx(&state, expected, move |tx| {
        if !tx.delete_host(&domain)? {
            return Err(ApiError::not_found(format!(
                "hosts entry '{domain}' not found"
            )));
        }
        Ok(())
    })
    .await?;
    Ok(revision_response(
        revision,
        StatusCode::OK,
        json!({"revision": revision, "removed": 1}),
    ))
}

pub async fn import(
    State(state): State<Arc<AdminState>>,
    QueryParams(query): QueryParams<ImportQuery>,
    headers: HeaderMap,
    TextBody(body): TextBody,
) -> Result<Response, ApiError> {
    let expected = expected_revision(&headers)?;
    let mode = match query.mode.as_deref().unwrap_or("append") {
        "replace" => HostsImportMode::Replace,
        "append" => HostsImportMode::Append,
        other => {
            return Err(ApiError::bad_request(format!(
                "invalid mode {other:?}; expected replace or append"
            )));
        }
    };
    let strict = query.strict.unwrap_or(true);
    let parsed = parse_hosts_text(&body);
    if strict && (!parsed.invalid.is_empty() || !parsed.duplicates.is_empty()) {
        return Err(ApiError::validation(import_errors(
            &parsed.invalid,
            &parsed.duplicates,
        )));
    }

    let entries = parsed.entries.clone();
    let imported = entries.len();
    let (revision, total) = apply_tx(&state, expected, move |tx| {
        match mode {
            HostsImportMode::Replace => tx.replace_hosts(&entries)?,
            HostsImportMode::Append => {
                let mut existing = tx
                    .hosts()?
                    .into_iter()
                    .map(|host| (host.domain.clone(), host))
                    .collect::<BTreeMap<_, _>>();
                for entry in entries {
                    let host = existing
                        .entry(entry.domain.clone())
                        .or_insert_with(|| HostEntry {
                            domain: entry.domain.clone(),
                            ipv4: None,
                            ipv6: None,
                        });
                    if entry.ipv4.is_some() {
                        host.ipv4 = entry.ipv4;
                    }
                    if entry.ipv6.is_some() {
                        host.ipv6 = entry.ipv6;
                    }
                    tx.upsert_host(host)?;
                }
            }
        }
        Ok(tx.hosts()?.len())
    })
    .await?;

    Ok(revision_response(
        revision,
        StatusCode::OK,
        json!({
            "revision": revision,
            "mode": mode.as_str(),
            "imported": imported,
            "duplicates": parsed.duplicates.len(),
            "invalid": parsed.invalid.iter().map(import_error_json).collect::<Vec<_>>(),
            "total": total,
        }),
    ))
}

pub async fn export(State(state): State<Arc<AdminState>>) -> Result<Response, ApiError> {
    let (revision, text) = read_tx(&state, |rx| {
        let revision = rx.revision()?;
        let mut text = String::new();
        for host in rx.hosts()? {
            if let Some(ipv4) = host.ipv4 {
                text.push_str(&format!("{ipv4} {}\n", host.domain));
            }
            if let Some(ipv6) = host.ipv6 {
                text.push_str(&format!("{ipv6} {}\n", host.domain));
            }
        }
        Ok((revision, text))
    })
    .await?;
    let mut response = text.into_response();
    insert_revision_headers(response.headers_mut(), revision);
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"hosts.txt\""),
    );
    Ok(response)
}

fn normalize_hosts(inputs: Vec<HostInput>) -> Result<Vec<HostEntry>, ApiError> {
    let mut hosts = BTreeMap::<String, HostEntry>::new();
    let mut errors = Vec::new();
    for (index, input) in inputs.into_iter().enumerate() {
        match normalize_host(input, &format!("/hosts/{index}")) {
            Ok(host) => {
                if hosts.insert(host.domain.clone(), host).is_some() {
                    errors.push(ConfigError {
                        path: format!("/hosts/{index}"),
                        code: "duplicate_host",
                        message: "domain appears more than once".to_string(),
                    });
                }
            }
            Err(error) => errors.push(error),
        }
    }
    if !errors.is_empty() {
        return Err(ApiError::validation(errors));
    }
    Ok(hosts.into_values().collect())
}

fn normalize_host(input: HostInput, path: &str) -> Result<HostEntry, ConfigError> {
    let domain = normalize_host_domain(&input.domain).map_err(|error| ConfigError {
        path: format!("{path}/domain"),
        code: "invalid_domain",
        message: error.to_string(),
    })?;
    let ipv4 = normalize_ipv4(input.ipv4.as_deref(), &format!("{path}/ipv4"))?;
    let ipv6 = normalize_ipv6(input.ipv6.as_deref(), &format!("{path}/ipv6"))?;
    if ipv4.is_none() && ipv6.is_none() {
        return Err(ConfigError {
            path: path.to_string(),
            code: "empty_host",
            message: "hosts entry needs an ipv4 or ipv6 address".to_string(),
        });
    }
    Ok(HostEntry { domain, ipv4, ipv6 })
}

fn normalize_ipv4(raw: Option<&str>, path: &str) -> Result<Option<String>, ConfigError> {
    raw.map(|raw| {
        raw.parse::<Ipv4Addr>()
            .map(|ip| ip.to_string())
            .map_err(|error| ConfigError {
                path: path.to_string(),
                code: "invalid_ipv4",
                message: format!("{raw:?}: {error}"),
            })
    })
    .transpose()
}

fn normalize_ipv6(raw: Option<&str>, path: &str) -> Result<Option<String>, ConfigError> {
    raw.map(|raw| {
        raw.parse::<Ipv6Addr>()
            .map(|ip| ip.to_string())
            .map_err(|error| ConfigError {
                path: path.to_string(),
                code: "invalid_ipv6",
                message: format!("{raw:?}: {error}"),
            })
    })
    .transpose()
}

fn host_json(host: HostEntry) -> Value {
    json!({
        "domain": host.domain,
        "ipv4": host.ipv4,
        "ipv6": host.ipv6,
    })
}

#[derive(Clone, Copy)]
enum HostsImportMode {
    Replace,
    Append,
}

impl HostsImportMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Replace => "replace",
            Self::Append => "append",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HostImportError {
    line: usize,
    value: String,
    reason: String,
}

#[derive(Default)]
struct ParsedHosts {
    entries: Vec<HostEntry>,
    invalid: Vec<HostImportError>,
    duplicates: Vec<HostImportError>,
}

fn parse_hosts_text(text: &str) -> ParsedHosts {
    let mut parsed = ParsedHosts::default();
    let mut hosts = BTreeMap::<String, HostEntry>::new();

    for (index, raw) in text.lines().enumerate() {
        let line_number = index + 1;
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 2 {
            parsed.invalid.push(HostImportError {
                line: line_number,
                value: line.to_string(),
                reason: "expected an IP followed by at least one domain".to_string(),
            });
            continue;
        }

        let ip = match fields[0].parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(error) => {
                parsed.invalid.push(HostImportError {
                    line: line_number,
                    value: line.to_string(),
                    reason: format!("invalid IP {:?}: {error}", fields[0]),
                });
                continue;
            }
        };

        for raw_domain in &fields[1..] {
            let domain = match normalize_host_domain(raw_domain) {
                Ok(domain) => domain,
                Err(error) => {
                    parsed.invalid.push(HostImportError {
                        line: line_number,
                        value: line.to_string(),
                        reason: format!("{:?}: {error}", raw_domain),
                    });
                    continue;
                }
            };

            let entry = hosts.entry(domain.clone()).or_insert_with(|| HostEntry {
                domain,
                ipv4: None,
                ipv6: None,
            });
            match ip {
                IpAddr::V4(ip) => {
                    if entry.ipv4.replace(ip.to_string()).is_some() {
                        parsed.duplicates.push(HostImportError {
                            line: line_number,
                            value: line.to_string(),
                            reason: "duplicate IPv4 hosts entry".to_string(),
                        });
                    }
                }
                IpAddr::V6(ip) => {
                    if entry.ipv6.replace(ip.to_string()).is_some() {
                        parsed.duplicates.push(HostImportError {
                            line: line_number,
                            value: line.to_string(),
                            reason: "duplicate IPv6 hosts entry".to_string(),
                        });
                    }
                }
            }
        }
    }

    parsed.entries = hosts.into_values().collect();
    parsed
}

fn import_errors(invalid: &[HostImportError], duplicates: &[HostImportError]) -> Vec<ConfigError> {
    invalid
        .iter()
        .map(|item| ConfigError {
            path: format!("/hosts/import/line/{}", item.line),
            code: "invalid_hosts",
            message: format!("{:?}: {}", item.value, item.reason),
        })
        .chain(duplicates.iter().map(|item| ConfigError {
            path: format!("/hosts/import/line/{}", item.line),
            code: "duplicate_hosts",
            message: format!("{:?}: {}", item.value, item.reason),
        }))
        .collect()
}

fn import_error_json(item: &HostImportError) -> Value {
    json!({"line": item.line, "value": item.value, "reason": item.reason})
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use axum::body::{Body, to_bytes};
    use axum::http::{HeaderMap, Method, Request, header};
    use tower::ServiceExt;

    use super::*;
    use crate::{
        admin::router,
        config::{AdminConfig, DnsConfig, Listen, Proxy, StaticConfig},
        runtime::AppState,
        store::Store,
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
            admin: AdminConfig {
                enabled: true,
                listen: "127.0.0.1:0".to_string(),
                data_dir: "data".into(),
                cors_origins: Vec::new(),
            },
            otel: OtelConfig::default(),
            macos_logging: None,
        }
    }

    fn admin_state() -> (tempfile::TempDir, Arc<AdminState>) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("autoproxy.db")).unwrap();
        let app =
            Arc::new(AppState::new(static_config(), store, dir.path().to_path_buf()).unwrap());
        let state = Arc::new(AdminState {
            app,
            version: "test".to_string(),
            config_path: dir.path().join("autoproxy.toml"),
            started_at: std::time::Instant::now(),
            started_at_text: "2026-11-24T00:00:00Z".to_string(),
        });
        (dir, state)
    }

    async fn send_json(
        app: axum::Router,
        method: Method,
        uri: &str,
        headers: &[(&str, &str)],
        body: Value,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let body = if body.is_null() {
            Body::empty()
        } else {
            Body::from(body.to_string())
        };
        let response = app.oneshot(request.body(body).unwrap()).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, value)
    }

    async fn send_text(
        app: axum::Router,
        uri: &str,
        headers: &[(&str, &str)],
        text: String,
    ) -> (StatusCode, String) {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "text/plain");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let response = app
            .oneshot(request.body(Body::from(text)).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, String::from_utf8(bytes.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn hosts_crud_import_export_and_decision() {
        let (_dir, state) = admin_state();
        let app = router(state).unwrap();

        let (status, _, body) = send_json(
            app.clone(),
            Method::PUT,
            "/api/v1/hosts/example.com",
            &[("if-match", "\"rev-0\"")],
            json!({"ipv4": "1.2.3.4", "ipv6": "2408::1"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["revision"], 1);
        assert_eq!(body["entry"]["domain"], "example.com");
        assert_eq!(body["entry"]["ipv4"], "1.2.3.4");
        assert_eq!(body["entry"]["ipv6"], "2408::1");

        for (transport, query_type, expected) in [
            ("tcp", None, "1.2.3.4"),
            ("dns", Some("A"), "1.2.3.4"),
            ("dns", Some("AAAA"), "2408::1"),
        ] {
            let mut request = json!({"target": "example.com:443", "transport": transport});
            if transport == "dns" {
                request["target"] = json!("example.com");
                request["query_type"] = json!(query_type);
            }
            let (status, _, decided) =
                send_json(app.clone(), Method::POST, "/api/v1/decide", &[], request).await;
            assert_eq!(status, StatusCode::OK, "{decided}");
            assert_eq!(decided["decision"], "direct");
            assert_eq!(decided["hosts_override"], expected);
            assert!(decided["trace"].as_array().unwrap().is_empty());
        }

        let (status, _, body) = send_json(
            app.clone(),
            Method::PUT,
            "/api/v1/hosts",
            &[("if-match", "\"rev-1\"")],
            json!({"hosts": [
                {"domain": "one.example", "ipv4": "10.0.0.1"},
                {"domain": "two.example", "ipv6": "2001:db8::1"},
            ]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["revision"], 2);
        assert_eq!(body["total"], 2);

        let (status, _, body) =
            send_json(app.clone(), Method::GET, "/api/v1/hosts", &[], Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["total"], 2);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/hosts/export")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/plain; charset=utf-8"
        );
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(text.contains("10.0.0.1 one.example\n"), "{text}");
        assert!(text.contains("2001:db8::1 two.example\n"), "{text}");

        let (status, body) = send_text(
            app.clone(),
            "/api/v1/hosts/import?mode=replace&strict=true",
            &[("if-match", "\"rev-2\"")],
            "not a hosts line\n".to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");

        let (status, body) = send_text(
            app.clone(),
            "/api/v1/hosts/import?mode=replace&strict=true",
            &[("if-match", "\"rev-2\"")],
            "3.3.3.3 three.example\n".to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let body: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["revision"], 3);
        assert_eq!(body["total"], 1);

        let (status, body) = send_text(
            app.clone(),
            "/api/v1/hosts/import?mode=append&strict=true",
            &[("if-match", "\"rev-3\"")],
            "2001:db8::3 three.example\n4.4.4.4 four.example\n".to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let body: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["revision"], 4);
        assert_eq!(body["total"], 2);

        for (query_type, expected) in [("A", "3.3.3.3"), ("AAAA", "2001:db8::3")] {
            let (status, _, decided) = send_json(
                app.clone(),
                Method::POST,
                "/api/v1/decide",
                &[],
                json!({"target": "three.example", "transport": "dns", "query_type": query_type}),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{decided}");
            assert_eq!(decided["hosts_override"], expected);
        }

        let (status, _, body) = send_json(
            app.clone(),
            Method::DELETE,
            "/api/v1/hosts/three.example",
            &[("if-match", "\"rev-4\"")],
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["revision"], 5);

        // `four.example` only has IPv4; an AAAA DNS query must still report
        // the hosts empty-response override instead of falling through to
        // proxy rules.
        let (status, _, _) = send_json(
            app.clone(),
            Method::POST,
            "/api/v1/rules",
            &[],
            json!({"id": "catchall", "type": "Direct", "rule": "Proxy"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);

        let (status, _, decided) = send_json(
            app,
            Method::POST,
            "/api/v1/decide",
            &[],
            json!({"target": "four.example.", "transport": "dns", "query_type": "AAAA"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{decided}");
        assert_eq!(decided["decision"], "direct");
        assert_eq!(decided["hosts_override"], "empty");
        assert!(decided["matched_rule"].is_null());
        assert!(decided["trace"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn invalid_host_ip_is_422() {
        let (_dir, state) = admin_state();
        let app = router(state).unwrap();

        let (status, _, body) = send_json(
            app,
            Method::PUT,
            "/api/v1/hosts/example.com",
            &[],
            json!({"ipv4": "not-an-ip"}),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(body["errors"][0]["code"], "invalid_ipv4");
    }

    #[tokio::test]
    async fn concurrent_host_delete_only_succeeds_once() {
        let (_dir, state) = admin_state();
        let app = router(state.clone()).unwrap();

        let (status, _, body) = send_json(
            app.clone(),
            Method::PUT,
            "/api/v1/hosts/example.com",
            &[],
            json!({"ipv4": "1.2.3.4"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(state.app.revision(), 1);

        let (d1, d2) = tokio::join!(
            send_json(
                app.clone(),
                Method::DELETE,
                "/api/v1/hosts/example.com",
                &[],
                Value::Null,
            ),
            send_json(
                app,
                Method::DELETE,
                "/api/v1/hosts/example.com",
                &[],
                Value::Null,
            ),
        );
        let mut statuses = [d1.0, d2.0];
        statuses.sort_by_key(|status| status.as_u16());
        assert_eq!(statuses, [StatusCode::OK, StatusCode::NOT_FOUND]);
        assert_eq!(state.app.revision(), 2);
    }

    #[tokio::test]
    async fn import_requires_text_plain_content_type() {
        let (_dir, state) = admin_state();
        let app = router(state).unwrap();

        let (status, _, _) = send_json(
            app.clone(),
            Method::PUT,
            "/api/v1/hosts/example.com",
            &[],
            json!({"ipv4": "1.2.3.4"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/hosts/import?mode=replace&strict=false")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"hosts":[]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/problem+json"
        );

        let (status, _, body) =
            send_json(app, Method::GET, "/api/v1/hosts", &[], Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["total"], 1);
    }

    #[tokio::test]
    async fn rejects_ip_literal_as_hosts_domain() {
        let (_dir, state) = admin_state();
        let app = router(state).unwrap();

        let (status, _, body) = send_json(
            app.clone(),
            Method::PUT,
            "/api/v1/hosts/1.2.3.4",
            &[],
            json!({"ipv4": "5.6.7.8"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

        let (status, _, body) = send_json(
            app.clone(),
            Method::PUT,
            "/api/v1/hosts",
            &[],
            json!({"hosts": [{"domain": "1.2.3.4", "ipv4": "5.6.7.8"}]}),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(body["errors"][0]["code"], "invalid_domain");

        let (status, body) = send_text(
            app,
            "/api/v1/hosts/import?mode=replace&strict=true",
            &[],
            "5.6.7.8 1.2.3.4\n".to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    }
}

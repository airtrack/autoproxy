use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    AdminState, ApiError, JsonBody, PathParam, apply_tx, expected_revision, read_tx,
    revision_response, rule_json,
};
use crate::{
    rule::{DynamicRuleConfig, RuleResult, RuleTrace},
    runtime::{ConfigError, MAX_RULES},
    store::{RuleRecord, is_valid_rule_id, normalize_domain},
};

const DECIDE_TIMEOUT: Duration = Duration::from_secs(5);

static NEXT_RULE_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReorderRequest {
    ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DecideRequest {
    target: String,
    transport: String,
    #[serde(default)]
    query_type: Option<String>,
    #[serde(default)]
    ignore_cache: bool,
}

pub async fn list(State(state): State<Arc<AdminState>>) -> Result<Response, ApiError> {
    let (revision, rules) = read_tx(&state, |rx| {
        let revision = rx.revision()?;
        let rules = rx
            .rules()?
            .iter()
            .map(rule_json)
            .collect::<Result<Vec<_>, _>>()?;
        Ok((revision, rules))
    })
    .await?;
    Ok(revision_response(
        revision,
        StatusCode::OK,
        json!({"revision": revision, "rules": rules}),
    ))
}

pub async fn get(
    State(state): State<Arc<AdminState>>,
    PathParam(id): PathParam<String>,
) -> Result<Response, ApiError> {
    let (revision, rule) = read_tx(&state, move |rx| {
        let revision = rx.revision()?;
        let record = rx
            .rule(&id)?
            .ok_or_else(|| ApiError::not_found(format!("rule '{id}' not found")))?;
        Ok((revision, rule_json(&record)?))
    })
    .await?;
    Ok(revision_response(
        revision,
        StatusCode::OK,
        json!({"revision": revision, "rule": rule}),
    ))
}

pub async fn create(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    JsonBody(body): JsonBody<Value>,
) -> Result<Response, ApiError> {
    let expected = expected_revision(&headers)?;
    let (id, position, config) = parse_rule_body(body)?;
    let id = id.unwrap_or_else(new_rule_id);
    validate_rule_id(&id)?;

    let config = serde_json::to_string(&config).map_err(ApiError::internal)?;
    let (revision, record) = apply_tx(&state, expected, move |tx| {
        let records = tx.rules()?;
        if records.iter().any(|rule| rule.id == id) {
            return Err(ApiError::conflict(format!("rule '{id}' already exists")));
        }
        if records.len() >= MAX_RULES {
            return Err(ApiError::validation(vec![ConfigError {
                path: "/rules".to_string(),
                code: "max_rules_exceeded",
                message: format!("rules count exceeds maximum {MAX_RULES}"),
            }]));
        }
        Ok(tx.insert_rule_at(&id, position, &config)?)
    })
    .await?;

    Ok(revision_response(
        revision,
        StatusCode::CREATED,
        json!({"revision": revision, "rule": rule_json(&record)?}),
    ))
}

pub async fn update(
    State(state): State<Arc<AdminState>>,
    PathParam(id): PathParam<String>,
    headers: HeaderMap,
    JsonBody(body): JsonBody<Value>,
) -> Result<Response, ApiError> {
    let expected = expected_revision(&headers)?;
    let (body_id, body_position, config) = parse_rule_body(body)?;
    if let Some(body_id) = body_id
        && body_id != id
    {
        return Err(ApiError::bad_request(format!(
            "rule id in body '{body_id}' does not match path '{id}'"
        )));
    }
    let config = serde_json::to_string(&config).map_err(ApiError::internal)?;
    let (revision, record) = apply_tx(&state, expected, move |tx| {
        let existing = tx
            .rules()?
            .into_iter()
            .find(|rule| rule.id == id)
            .ok_or_else(|| ApiError::not_found(format!("rule '{id}' not found")))?;
        if let Some(position) = body_position
            && position != existing.position
        {
            return Err(ApiError::bad_request(
                "position cannot be changed via PUT /api/v1/rules/{id}; use POST /api/v1/rules/reorder",
            ));
        }
        let record = RuleRecord {
            id,
            position: existing.position,
            config,
        };
        tx.upsert_rule(&record)?;
        Ok(record)
    })
    .await?;

    Ok(revision_response(
        revision,
        StatusCode::OK,
        json!({"revision": revision, "rule": rule_json(&record)?}),
    ))
}

pub async fn delete(
    State(state): State<Arc<AdminState>>,
    PathParam(id): PathParam<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let expected = expected_revision(&headers)?;
    let (revision, ()) = apply_tx(&state, expected, move |tx| {
        if !tx.delete_rule(&id)? {
            return Err(ApiError::not_found(format!("rule '{id}' not found")));
        }
        Ok(())
    })
    .await?;

    Ok(revision_response(
        revision,
        StatusCode::OK,
        json!({"revision": revision}),
    ))
}

pub async fn reorder(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    JsonBody(request): JsonBody<ReorderRequest>,
) -> Result<Response, ApiError> {
    let expected = expected_revision(&headers)?;
    let ids = request.ids;
    let (revision, records) = apply_tx(&state, expected, move |tx| {
        let records = tx.rules()?;
        let expected_ids = records
            .iter()
            .map(|rule| rule.id.clone())
            .collect::<HashSet<_>>();
        let actual_ids = ids.iter().cloned().collect::<HashSet<_>>();
        if ids.len() != records.len() || actual_ids.len() != ids.len() || actual_ids != expected_ids
        {
            return Err(ApiError::validation(vec![ConfigError {
                path: "/rules".to_string(),
                code: "invalid_rule_order",
                message: "ids must contain every current rule exactly once".to_string(),
            }]));
        }
        tx.reorder_rules(&ids)?;
        Ok(tx.rules()?)
    })
    .await?;

    let rules = records
        .iter()
        .map(rule_json)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(revision_response(
        revision,
        StatusCode::OK,
        json!({"revision": revision, "rules": rules}),
    ))
}

pub async fn decide(
    State(state): State<Arc<AdminState>>,
    JsonBody(request): JsonBody<DecideRequest>,
) -> Result<Response, ApiError> {
    let started = Instant::now();
    let runtime = state.app.load();
    let mut hosts_override = None;
    let mut dns_cache = None;

    let (result, trace) = match request.transport.as_str() {
        "tcp" => {
            let (host, _port) = parse_target(&request.target)?;
            if let Ok(ip) = host.parse::<IpAddr>() {
                let cached = if request.ignore_cache {
                    None
                } else {
                    runtime.cache.get(ip)
                };
                if let Some(path) = cached {
                    dns_cache = Some("hit");
                    (path, Vec::new())
                } else {
                    dns_cache = Some(if request.ignore_cache {
                        "ignored"
                    } else {
                        "miss"
                    });
                    tokio::time::timeout(
                        DECIDE_TIMEOUT,
                        runtime.async_rules.explain(&request.target),
                    )
                    .await
                    .map_err(|_| ApiError::gateway_timeout("timed out evaluating async rules"))?
                }
            } else if let Some(ip) = runtime.hosts.lookup_preferred_ip(&host) {
                hosts_override = Some(ip.to_string());
                (RuleResult::Direct, Vec::new())
            } else {
                tokio::time::timeout(DECIDE_TIMEOUT, runtime.async_rules.explain(&request.target))
                    .await
                    .map_err(|_| ApiError::gateway_timeout("timed out evaluating async rules"))?
            }
        }
        "dns" => {
            let trimmed = request
                .target
                .trim()
                .trim_start_matches('.')
                .trim_end_matches('.');
            normalize_domain(trimmed).map_err(|error| {
                ApiError::bad_request(format!("invalid DNS target {:?}: {error}", request.target))
            })?;
            let host = trimmed.to_string();
            let query_type = request.query_type.as_deref().unwrap_or("A");
            let ip = match query_type.to_ascii_uppercase().as_str() {
                "A" => runtime.hosts.lookup_ipv4(&host).map(IpAddr::V4),
                "AAAA" => runtime.hosts.lookup_ipv6(&host).map(IpAddr::V6),
                other => {
                    return Err(ApiError::bad_request(format!(
                        "invalid query_type {other:?}; expected A or AAAA"
                    )));
                }
            };
            if let Some(ip) = ip {
                hosts_override = Some(ip.to_string());
                (RuleResult::Direct, Vec::new())
            } else if runtime.hosts.has_domain(&host) {
                hosts_override = Some("empty".to_string());
                (RuleResult::Direct, Vec::new())
            } else {
                runtime.rules.explain(&host)
            }
        }
        "udp" => {
            let target: SocketAddr = request.target.parse().map_err(|error| {
                ApiError::bad_request(format!("invalid UDP target {:?}: {error}", request.target))
            })?;
            tokio::time::timeout(
                DECIDE_TIMEOUT,
                runtime.async_rules.explain(&target.to_string()),
            )
            .await
            .map_err(|_| ApiError::gateway_timeout("timed out evaluating async rules"))?
        }
        other => {
            return Err(ApiError::bad_request(format!(
                "invalid transport {other:?}; expected tcp, dns or udp"
            )));
        }
    };

    let (decision, group) = decision_fields(result, &state);
    let group_ignored = request.transport == "udp" && matches!(result, RuleResult::Proxy(_));
    let matched_rule = trace_matched(&trace);
    let trace = trace
        .iter()
        .map(|entry| {
            json!({
                "rule_id": entry.rule_id.as_str(),
                "type": entry.rule_type,
                "result": result_name(entry.result),
            })
        })
        .collect::<Vec<_>>();

    Ok(revision_response(
        runtime.revision,
        StatusCode::OK,
        json!({
            "revision": runtime.revision,
            "target": request.target,
            "transport": request.transport,
            "decision": decision,
            "group": group,
            "group_ignored": group_ignored,
            "matched_rule": matched_rule,
            "hosts_override": hosts_override,
            "dns_cache": dns_cache,
            "trace": trace,
            "elapsed_ms": started.elapsed().as_millis() as u64,
        }),
    ))
}

fn parse_rule_body(
    mut body: Value,
) -> Result<(Option<String>, Option<i64>, DynamicRuleConfig), ApiError> {
    let object = body
        .as_object_mut()
        .ok_or_else(|| ApiError::bad_request("rule body must be a JSON object"))?;

    let id = match object.remove("id") {
        None | Some(Value::Null) => None,
        Some(Value::String(id)) => {
            validate_rule_id(&id)?;
            Some(id)
        }
        Some(_) => return Err(ApiError::bad_request("rule id must be a string")),
    };

    let position = match object.remove("position") {
        None | Some(Value::Null) => None,
        Some(Value::Number(number)) => {
            let position = number
                .as_i64()
                .filter(|position| *position >= 0)
                .ok_or_else(|| ApiError::bad_request("position must be a non-negative integer"))?;
            Some(position)
        }
        Some(_) => return Err(ApiError::bad_request("position must be an integer")),
    };

    let config: DynamicRuleConfig = serde_json::from_value(body)
        .map_err(|error| ApiError::bad_request(format!("invalid rule: {error}")))?;
    Ok((id, position, config))
}

fn validate_rule_id(id: &str) -> Result<(), ApiError> {
    if !is_valid_rule_id(id) {
        return Err(ApiError::bad_request(
            "rule id must be non-empty [A-Za-z0-9_-] and not 'reorder'",
        ));
    }
    Ok(())
}

fn new_rule_id() -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let counter = NEXT_RULE_ID.fetch_add(1, Ordering::Relaxed);
    format!("r-{millis}-{counter}")
}

fn parse_target(target: &str) -> Result<(String, u16), ApiError> {
    if target.is_empty() || target.trim() != target {
        return Err(ApiError::bad_request(format!(
            "target must be host:port without surrounding whitespace, got {target:?}"
        )));
    }
    if let Ok(addr) = target.parse::<SocketAddr>() {
        return Ok((addr.ip().to_string(), addr.port()));
    }
    let Some((host, port)) = target.rsplit_once(':') else {
        return Err(ApiError::bad_request(format!(
            "target must be host:port, got {target:?}"
        )));
    };
    if host.is_empty()
        || host.contains(':')
        || host.contains('/')
        || host.contains('@')
        || host.chars().any(char::is_whitespace)
    {
        return Err(ApiError::bad_request(format!(
            "target must be host:port (wrap IPv6 addresses in brackets), got {target:?}"
        )));
    }
    let port = port
        .parse::<u16>()
        .map_err(|_| ApiError::bad_request(format!("invalid port in {target:?}")))?;
    Ok((host.to_string(), port))
}

fn result_name(result: RuleResult) -> &'static str {
    match result {
        RuleResult::Proxy(_) => "proxy",
        RuleResult::Direct => "direct",
        RuleResult::Block => "block",
        RuleResult::NotFound => "not_found",
    }
}

fn decision_fields(result: RuleResult, state: &AdminState) -> (&'static str, Option<String>) {
    match result {
        RuleResult::Proxy(group) => ("proxy", Some(state.app.proxies.get(group).name.clone())),
        RuleResult::Direct | RuleResult::NotFound => ("direct", None),
        RuleResult::Block => ("block", None),
    }
}

fn trace_matched(trace: &[RuleTrace]) -> Value {
    trace
        .iter()
        .rev()
        .find(|entry| entry.result != RuleResult::NotFound)
        .map(|entry| {
            json!({
                "id": entry.rule_id.as_str(),
                "type": entry.rule_type,
                "position": entry.position,
            })
        })
        .unwrap_or(Value::Null)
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
            started_at: Instant::now(),
            started_at_text: "2026-11-24T00:00:00Z".to_string(),
        });
        (dir, state)
    }

    async fn send(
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

    #[tokio::test]
    async fn rules_crud_reorder_and_decide() {
        let (_dir, state) = admin_state();
        let app = router(state).unwrap();

        let (status, headers, body) = send(
            app.clone(),
            Method::POST,
            "/api/v1/rules",
            &[("if-match", "\"rev-0\"")],
            json!({"id": "r1", "type": "Direct", "rule": "Direct"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(headers[header::ETAG], "\"rev-1\"");
        assert_eq!(body["revision"], 1);
        assert_eq!(body["rule"]["id"], "r1");

        let (status, _, body) = send(
            app.clone(),
            Method::PUT,
            "/api/v1/rules/r1",
            &[("if-match", "\"rev-1\"")],
            json!({"type": "Direct", "rule": "Proxy"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["revision"], 2);

        let (status, _, decided) = send(
            app.clone(),
            Method::POST,
            "/api/v1/decide",
            &[],
            json!({"target": "example.com:443", "transport": "tcp"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{decided}");
        assert_eq!(decided["decision"], "proxy");
        assert_eq!(decided["group"], "default");
        assert_eq!(decided["matched_rule"]["id"], "r1");

        for request in [
            json!({"target": "example.com", "transport": "dns", "query_type": "A"}),
            json!({"target": "1.2.3.4:53", "transport": "udp"}),
        ] {
            let (status, _, decided) =
                send(app.clone(), Method::POST, "/api/v1/decide", &[], request).await;
            assert_eq!(status, StatusCode::OK, "{decided}");
            assert_eq!(decided["decision"], "proxy");
            assert_eq!(decided["matched_rule"]["id"], "r1");
        }

        let (status, _, body) = send(
            app.clone(),
            Method::POST,
            "/api/v1/rules",
            &[("if-match", "\"rev-2\"")],
            json!({"id": "r2", "type": "Direct", "rule": "Direct"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["revision"], 3);

        let (status, _, body) = send(
            app.clone(),
            Method::POST,
            "/api/v1/rules/reorder",
            &[("if-match", "\"rev-3\"")],
            json!({"ids": ["r2", "r1"]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["rules"][0]["id"], "r2");
        assert_eq!(body["rules"][1]["id"], "r1");

        let (status, _, body) = send(
            app.clone(),
            Method::DELETE,
            "/api/v1/rules/r1",
            &[("if-match", "\"rev-4\"")],
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _, body) = send(app, Method::GET, "/api/v1/rules", &[], Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["rules"].as_array().unwrap().len(), 1);
        assert_eq!(body["rules"][0]["id"], "r2");
    }

    #[tokio::test]
    async fn invalid_rule_is_a_422_with_a_field_path() {
        let (_dir, state) = admin_state();
        let app = router(state).unwrap();

        let (status, _, body) = send(
            app,
            Method::POST,
            "/api/v1/rules",
            &[],
            json!({"type": "Direct", "rule": "Proxy", "group": "missing"}),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(body["code"], "invalid_config");
        assert!(
            body["errors"][0]["path"]
                .as_str()
                .unwrap()
                .ends_with("/group"),
            "{body}"
        );
    }

    #[tokio::test]
    async fn unknown_rule_fields_are_rejected() {
        let (_dir, state) = admin_state();
        let app = router(state).unwrap();

        let (status, _, body) = send(
            app,
            Method::POST,
            "/api/v1/rules",
            &[],
            json!({"type": "Direct", "rule": "Proxy", "gruop": "us"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body["detail"].as_str().unwrap().contains("unknown field"),
            "{body}"
        );
    }

    #[tokio::test]
    async fn stale_if_match_is_412() {
        let (_dir, state) = admin_state();
        let app = router(state).unwrap();

        let (status, _, body) = send(
            app.clone(),
            Method::POST,
            "/api/v1/rules",
            &[("if-match", "\"rev-0\"")],
            json!({"id": "r1", "type": "Direct", "rule": "Direct"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");

        let (status, _, body) = send(
            app,
            Method::POST,
            "/api/v1/rules",
            &[("if-match", "\"rev-0\"")],
            json!({"id": "r2", "type": "Direct", "rule": "Direct"}),
        )
        .await;
        assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{body}");
        assert_eq!(body["revision"], 1);
    }

    #[tokio::test]
    async fn concurrent_rule_writes_return_conflict_or_not_found() {
        let (_dir, state) = admin_state();
        let app = router(state.clone()).unwrap();

        let (r1, r2) = tokio::join!(
            send(
                app.clone(),
                Method::POST,
                "/api/v1/rules",
                &[],
                json!({"id": "dup", "type": "Direct", "rule": "Direct"}),
            ),
            send(
                app.clone(),
                Method::POST,
                "/api/v1/rules",
                &[],
                json!({"id": "dup", "type": "Direct", "rule": "Proxy"}),
            ),
        );
        let mut statuses = [r1.0, r2.0];
        statuses.sort_by_key(|status| status.as_u16());
        assert_eq!(statuses, [StatusCode::CREATED, StatusCode::CONFLICT]);
        assert_eq!(state.app.revision(), 1);

        let (d1, d2) = tokio::join!(
            send(
                app.clone(),
                Method::DELETE,
                "/api/v1/rules/dup",
                &[],
                Value::Null,
            ),
            send(
                app.clone(),
                Method::DELETE,
                "/api/v1/rules/dup",
                &[],
                Value::Null,
            ),
        );
        let mut del_statuses = [d1.0, d2.0];
        del_statuses.sort_by_key(|status| status.as_u16());
        assert_eq!(del_statuses, [StatusCode::OK, StatusCode::NOT_FOUND]);
        assert_eq!(state.app.revision(), 2);

        let (status, _, body) = send(
            app,
            Method::PUT,
            "/api/v1/rules/dup",
            &[],
            json!({"type": "Direct", "rule": "Direct"}),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(state.app.revision(), 2);
    }

    #[tokio::test]
    async fn update_rejects_mismatched_id_or_position() {
        let (_dir, state) = admin_state();
        let app = router(state).unwrap();

        let (status, _, _) = send(
            app.clone(),
            Method::POST,
            "/api/v1/rules",
            &[],
            json!({"id": "r1", "type": "Direct", "rule": "Direct"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);

        let (status, headers, body) = send(
            app.clone(),
            Method::PUT,
            "/api/v1/rules/r1",
            &[],
            json!({"id": "r2", "type": "Direct", "rule": "Proxy"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(headers[header::CONTENT_TYPE], "application/problem+json");

        let (status, headers, body) = send(
            app.clone(),
            Method::PUT,
            "/api/v1/rules/r1",
            &[],
            json!({"position": 3, "type": "Direct", "rule": "Proxy"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(headers[header::CONTENT_TYPE], "application/problem+json");

        // Echoing the existing id and position (typical read-modify-write) succeeds.
        let (status, _, body) = send(
            app,
            Method::PUT,
            "/api/v1/rules/r1",
            &[],
            json!({"id": "r1", "position": 0, "type": "Direct", "rule": "Proxy"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["rule"]["rule"], "Proxy");
    }

    #[tokio::test]
    async fn decide_validates_targets_and_sets_group_ignored_only_for_udp_proxy() {
        let (_dir, state) = admin_state();
        let app = router(state).unwrap();

        // No rules -> fallback Direct: UDP must not claim group_ignored.
        let (status, _, decided) = send(
            app.clone(),
            Method::POST,
            "/api/v1/decide",
            &[],
            json!({"target": "1.2.3.4:53", "transport": "udp"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{decided}");
        assert_eq!(decided["decision"], "direct");
        assert_eq!(decided["group_ignored"], false);

        for invalid in [
            json!({"target": "2001:db8::1:443", "transport": "tcp"}),
            json!({"target": "https://example.com:443", "transport": "tcp"}),
            json!({"target": "", "transport": "dns"}),
            json!({"target": ".", "transport": "dns"}),
            json!({"target": "example.com:443", "transport": "dns"}),
        ] {
            let (status, _, body) =
                send(app.clone(), Method::POST, "/api/v1/decide", &[], invalid).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        }
    }

    #[tokio::test]
    async fn decide_reports_rule_metadata_and_ignores_hosts_for_ip_targets() {
        let (_dir, state) = admin_state();
        let app = router(state.clone()).unwrap();

        let (status, _, _) = send(
            app.clone(),
            Method::POST,
            "/api/v1/rules",
            &[],
            json!({"id": "r-kw", "type": "DomainKeyword", "keyword": "example", "rule": "Direct"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let (status, _, _) = send(
            app.clone(),
            Method::POST,
            "/api/v1/rules",
            &[],
            json!({"id": "r-ip", "type": "IpNet", "ipnet": "1.2.3.0/24", "rule": "Proxy"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);

        // Cache a Direct path for 9.9.9.9 and verify TCP IP targets follow IP
        // resolution rather than hosts, matching `proxy::resolve_connect_target`.
        state
            .app
            .load()
            .cache
            .insert("9.9.9.9".parse().unwrap(), RuleResult::Direct, 60);

        let (status, headers, decided) = send(
            app.clone(),
            Method::POST,
            "/api/v1/decide",
            &[],
            json!({"target": "1.2.3.4:443", "transport": "tcp"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{decided}");
        assert_eq!(decided["revision"], 2);
        assert_eq!(headers[header::ETAG], "\"rev-2\"");
        assert_eq!(headers["x-config-revision"], "2");
        assert_eq!(decided["decision"], "proxy");
        assert_eq!(decided["dns_cache"], "miss");
        assert_eq!(
            decided["matched_rule"],
            json!({"id": "r-ip", "type": "IpNet", "position": 1})
        );
        assert_eq!(
            decided["trace"],
            json!([
                {"rule_id": "r-kw", "type": "DomainKeyword", "result": "not_found"},
                {"rule_id": "r-ip", "type": "IpNet", "result": "proxy"},
            ])
        );

        let (status, _, cached_decided) = send(
            app,
            Method::POST,
            "/api/v1/decide",
            &[],
            json!({"target": "9.9.9.9:443", "transport": "tcp"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{cached_decided}");
        assert_eq!(cached_decided["decision"], "direct");
        assert_eq!(cached_decided["dns_cache"], "hit");
        assert!(cached_decided["hosts_override"].is_null());
    }

    #[tokio::test]
    async fn if_match_handles_weak_unknown_list_and_malformed_etags() {
        let (_dir, state) = admin_state();
        let app = router(state).unwrap();

        // Weak ETag and non-matching strong ETag must return 412, not 400.
        for tag in ["W/\"rev-0\"", "\"other-tag\""] {
            let (status, _, body) = send(
                app.clone(),
                Method::POST,
                "/api/v1/rules",
                &[("if-match", tag)],
                json!({"id": "r1", "type": "Direct", "rule": "Direct"}),
            )
            .await;
            assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{tag}: {body}");
            assert_eq!(body["revision"], 0);
        }

        // Multi-tag If-Match succeeds when one strong ETag matches.
        let (status, _, body) = send(
            app.clone(),
            Method::POST,
            "/api/v1/rules",
            &[("if-match", "\"rev-99\", \"rev-0\"")],
            json!({"id": "r1", "type": "Direct", "rule": "Direct"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["revision"], 1);

        // Malformed If-Match syntax returns 400.
        for bad in ["", "\"unclosed", "not-a-tag"] {
            let (status, _, body) = send(
                app.clone(),
                Method::DELETE,
                "/api/v1/rules/r1",
                &[("if-match", bad)],
                Value::Null,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad:?}: {body}");
        }
    }
}

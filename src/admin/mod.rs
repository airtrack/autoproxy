use std::{
    collections::HashMap,
    fmt,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

use anyhow::Context;
use axum::{
    Json, Router,
    body::Bytes,
    extract::{
        DefaultBodyLimit, FromRequest, FromRequestParts, Path, Query, Request, State,
        rejection::{BytesRejection, FailedToBufferBody, JsonRejection, StringRejection},
    },
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower_http::cors::{AllowOrigin, CorsLayer};

use crate::{
    runtime::{AppState, ApplyFailure, ConfigError, MAX_DOMAIN_ENTRIES_PER_SET, MAX_RULES},
    store::{RuleRecord, StoreRead, StoreTx},
};

mod domain_sets;
mod hosts;
mod mmdb_sets;
mod rules;

const OPENAPI: &str = include_str!("../../docs/openapi.json");
pub(super) const MAX_IMPORT_BYTES: usize = 64 * 1024 * 1024;
pub(super) const MAX_MMDB_BYTES: usize = 256 * 1024 * 1024;

static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

pub struct AdminState {
    pub app: Arc<AppState>,
    pub version: String,
    pub config_path: PathBuf,
    pub started_at: Instant,
    pub started_at_text: String,
}

#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
    errors: Vec<ConfigError>,
    revision: Option<u64>,
    details: Option<Value>,
}

impl ApiError {
    pub(crate) fn bad_request(message: impl fmt::Display) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "bad_request",
            message: message.to_string(),
            errors: Vec::new(),
            revision: None,
            details: None,
        }
    }

    pub(crate) fn unsupported_media_type(message: impl fmt::Display) -> Self {
        Self {
            status: StatusCode::UNSUPPORTED_MEDIA_TYPE,
            code: "unsupported_media_type",
            message: message.to_string(),
            errors: Vec::new(),
            revision: None,
            details: None,
        }
    }

    pub(crate) fn payload_too_large(message: impl fmt::Display) -> Self {
        Self {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            code: "payload_too_large",
            message: message.to_string(),
            errors: Vec::new(),
            revision: None,
            details: None,
        }
    }

    pub(crate) fn not_found(message: impl fmt::Display) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code: "not_found",
            message: message.to_string(),
            errors: Vec::new(),
            revision: None,
            details: None,
        }
    }

    pub(crate) fn conflict(message: impl fmt::Display) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            code: "conflict",
            message: message.to_string(),
            errors: Vec::new(),
            revision: None,
            details: None,
        }
    }

    pub(crate) fn conflict_with(message: impl fmt::Display, details: Value) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            code: "conflict",
            message: message.to_string(),
            errors: Vec::new(),
            revision: None,
            details: Some(details),
        }
    }

    pub(crate) fn precondition(current: u64) -> Self {
        Self {
            status: StatusCode::PRECONDITION_FAILED,
            code: "revision_conflict",
            message: format!("current revision is {current}"),
            errors: Vec::new(),
            revision: Some(current),
            details: None,
        }
    }

    pub(crate) fn validation(errors: Vec<ConfigError>) -> Self {
        Self {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            code: "invalid_config",
            message: "configuration validation failed".to_string(),
            errors,
            revision: None,
            details: None,
        }
    }

    pub(crate) fn internal(error: impl fmt::Display) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "internal_error",
            message: error.to_string(),
            errors: Vec::new(),
            revision: None,
            details: None,
        }
    }

    pub(crate) fn gateway_timeout(message: impl fmt::Display) -> Self {
        Self {
            status: StatusCode::GATEWAY_TIMEOUT,
            code: "timeout",
            message: message.to_string(),
            errors: Vec::new(),
            revision: None,
            details: None,
        }
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ApiError {}

impl From<anyhow::Error> for ApiError {
    fn from(error: anyhow::Error) -> Self {
        Self::internal(error)
    }
}

pub(super) struct JsonBody<T>(pub(super) T);

impl<S, T> FromRequest<S> for JsonBody<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(JsonRejection::JsonDataError(error)) => {
                Err(ApiError::bad_request(error.body_text()))
            }
            Err(JsonRejection::JsonSyntaxError(error)) => {
                Err(ApiError::bad_request(error.body_text()))
            }
            Err(JsonRejection::MissingJsonContentType(error)) => {
                Err(ApiError::unsupported_media_type(error.body_text()))
            }
            Err(JsonRejection::BytesRejection(error)) => Err(bytes_rejection_error(error)),
            Err(error) => Err(ApiError::bad_request(error.body_text())),
        }
    }
}

pub(super) struct QueryParams<T>(pub(super) T);

impl<S, T> FromRequestParts<S> for QueryParams<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Query::<T>::from_request_parts(parts, state).await {
            Ok(Query(value)) => Ok(Self(value)),
            Err(error) => Err(ApiError::bad_request(error.body_text())),
        }
    }
}

pub(super) struct PathParam<T>(pub(super) T);

impl<S, T> FromRequestParts<S> for PathParam<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Send,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Path::<T>::from_request_parts(parts, state).await {
            Ok(Path(value)) => Ok(Self(value)),
            Err(error) => Err(ApiError::bad_request(error.body_text())),
        }
    }
}

pub(super) struct TextBody(pub(super) String);

impl<S> FromRequest<S> for TextBody
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        require_media_type(
            req.headers(),
            "text/plain",
            "text import requires text/plain",
        )?;
        match String::from_request(req, state).await {
            Ok(text) => Ok(Self(text)),
            Err(StringRejection::FailedToBufferBody(FailedToBufferBody::LengthLimitError(
                error,
            ))) => Err(ApiError::payload_too_large(error.body_text())),
            Err(error) => Err(ApiError::bad_request(error.body_text())),
        }
    }
}

pub(super) struct BinaryBody(pub(super) Bytes);

impl<S> FromRequest<S> for BinaryBody
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        require_media_type(
            req.headers(),
            "application/octet-stream",
            "MMDB upload requires application/octet-stream",
        )?;
        match Bytes::from_request(req, state).await {
            Ok(bytes) => Ok(Self(bytes)),
            Err(error) => Err(bytes_rejection_error(error)),
        }
    }
}

fn require_media_type(headers: &HeaderMap, expected: &str, message: &str) -> Result<(), ApiError> {
    let media_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        .unwrap_or("");
    if !media_type.eq_ignore_ascii_case(expected) {
        return Err(ApiError::unsupported_media_type(message));
    }
    Ok(())
}

fn bytes_rejection_error(rejection: BytesRejection) -> ApiError {
    match rejection {
        BytesRejection::FailedToBufferBody(FailedToBufferBody::LengthLimitError(error)) => {
            ApiError::payload_too_large(error.body_text())
        }
        other => ApiError::bad_request(other.body_text()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ExpectedRevision {
    Any,
    OneOf(Vec<u64>),
    NeverMatch,
}

impl ExpectedRevision {
    fn matches(&self, current: u64) -> bool {
        match self {
            Self::Any => true,
            Self::OneOf(revs) => revs.contains(&current),
            Self::NeverMatch => false,
        }
    }

    fn first(&self) -> Option<u64> {
        match self {
            Self::OneOf(revs) => revs.first().copied(),
            Self::Any | Self::NeverMatch => None,
        }
    }
}

pub(super) async fn apply_tx<F, T>(
    state: &AdminState,
    expected: ExpectedRevision,
    mutate: F,
) -> Result<(u64, T), ApiError>
where
    F: FnOnce(&StoreTx<'_>) -> Result<T, ApiError> + Send + 'static,
    T: Send + 'static,
{
    state
        .app
        .apply_with(None, move |tx| {
            let current = tx.revision()?;
            if !expected.matches(current) {
                return Err(anyhow::Error::new(ApplyFailure::Revision {
                    expected: expected.first().unwrap_or(current),
                    current,
                }));
            }
            mutate(tx).map_err(anyhow::Error::new)
        })
        .await
        .map_err(|failure| match failure {
            ApplyFailure::Revision { current, .. } => ApiError::precondition(current),
            ApplyFailure::Config(errors) => ApiError::validation(errors),
            ApplyFailure::Other(error) => match error.downcast::<ApiError>() {
                Ok(api_error) => api_error,
                Err(error) => ApiError::internal(error),
            },
        })
}

pub(super) async fn read_tx<F, T>(state: &AdminState, query: F) -> Result<T, ApiError>
where
    F: FnOnce(&StoreRead<'_>) -> Result<T, ApiError> + Send + 'static,
    T: Send + 'static,
{
    let store = state.app.store.clone();
    let result =
        tokio::task::spawn_blocking(move || store.read(|rx| query(rx).map_err(anyhow::Error::new)))
            .await;

    match result {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => match error.downcast::<ApiError>() {
            Ok(api_error) => Err(api_error),
            Err(error) => Err(ApiError::internal(error)),
        },
        Err(error) => Err(ApiError::internal(error)),
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut body = json!({
            "type": "about:blank",
            "title": self.status.canonical_reason().unwrap_or("error"),
            "status": self.status.as_u16(),
            "detail": self.message,
            "code": self.code,
        });
        if let Value::Object(map) = &mut body {
            if !self.errors.is_empty() {
                map.insert(
                    "errors".to_string(),
                    Value::Array(
                        self.errors
                            .iter()
                            .map(|error| {
                                json!({
                                    "path": error.path,
                                    "code": error.code,
                                    "message": error.message,
                                })
                            })
                            .collect(),
                    ),
                );
            }
            if let Some(revision) = self.revision {
                map.insert("revision".to_string(), Value::from(revision));
            }
            if let Some(Value::Object(details)) = self.details {
                map.extend(details);
            }
        }
        let mut response = Json(body).into_response();
        *response.status_mut() = self.status;
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        response
    }
}

pub fn router(state: Arc<AdminState>) -> anyhow::Result<Router> {
    let cors = cors_layer(&state.app.static_config.admin.cors_origins)?;
    Ok(Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/api/v1/meta", get(meta))
        .route("/api/v1/status", get(status))
        .route("/api/v1/static-config", get(static_config))
        .route("/api/v1/state", get(state_summary))
        .route("/api/v1/openapi.json", get(openapi))
        .route("/api/v1/rules", get(rules::list).post(rules::create))
        .route("/api/v1/rules/reorder", post(rules::reorder))
        .route(
            "/api/v1/rules/{id}",
            get(rules::get).put(rules::update).delete(rules::delete),
        )
        .route("/api/v1/decide", post(rules::decide))
        .route(
            "/api/v1/domain-sets",
            get(domain_sets::list).post(domain_sets::create),
        )
        .route(
            "/api/v1/domain-sets/{name}",
            get(domain_sets::get)
                .put(domain_sets::update)
                .delete(domain_sets::delete),
        )
        .route(
            "/api/v1/domain-sets/{name}/entries",
            get(domain_sets::entries_list).post(domain_sets::entries_bulk),
        )
        .route(
            "/api/v1/domain-sets/{name}/entries/{domain}",
            axum::routing::delete(domain_sets::entry_delete),
        )
        .route(
            "/api/v1/domain-sets/{name}/import",
            post(domain_sets::import),
        )
        .route(
            "/api/v1/domain-sets/{name}/export",
            get(domain_sets::export),
        )
        .route("/api/v1/hosts", get(hosts::list).put(hosts::replace))
        .route("/api/v1/hosts/import", post(hosts::import))
        .route("/api/v1/hosts/export", get(hosts::export))
        .route(
            "/api/v1/hosts/{domain}",
            axum::routing::put(hosts::upsert).delete(hosts::delete),
        )
        .route("/api/v1/mmdb-sets", get(mmdb_sets::list))
        .route(
            "/api/v1/mmdb-sets/{name}/upload",
            post(mmdb_sets::upload).layer(DefaultBodyLimit::max(MAX_MMDB_BYTES)),
        )
        .route(
            "/api/v1/mmdb-sets/{name}/download",
            get(mmdb_sets::download),
        )
        .route(
            "/api/v1/mmdb-sets/{name}",
            axum::routing::delete(mmdb_sets::delete),
        )
        .layer(DefaultBodyLimit::max(MAX_IMPORT_BYTES))
        .layer(cors)
        .layer(middleware::from_fn(request_id))
        .with_state(state))
}

pub async fn run(app: Arc<AppState>, version: String, config_path: PathBuf) -> anyhow::Result<()> {
    let admin = app.static_config.admin.clone();
    if !admin.enabled {
        return std::future::pending::<anyhow::Result<()>>().await;
    }

    let listener = TcpListener::bind(&admin.listen)
        .await
        .with_context(|| format!("bind Admin API {}", admin.listen))?;
    if let Ok(addr) = listener.local_addr()
        && !addr.ip().is_loopback()
    {
        log::warn!(
            "Admin API has no authentication and is listening on {addr}; restrict it to a trusted network"
        );
    }
    let state = Arc::new(AdminState {
        app,
        version,
        config_path,
        started_at: Instant::now(),
        started_at_text: jiff::Timestamp::now().to_string(),
    });
    let router = router(state)?;
    log::info!("Admin API listening on {}", admin.listen);
    axum::serve(listener, router)
        .await
        .context("Admin API server")?;
    Ok(())
}

async fn healthz() -> Json<Value> {
    Json(json!({"status": "ok"}))
}

async fn openapi() -> Response {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        OPENAPI,
    )
        .into_response()
}

async fn readyz(State(state): State<Arc<AdminState>>) -> Json<Value> {
    Json(json!({
        "status": "ready",
        "revision": state.app.revision(),
    }))
}

async fn meta(State(state): State<Arc<AdminState>>) -> Response {
    let app = &state.app;
    let revision = app.revision();
    let default_group = app.proxies.default_group().name.as_str();
    let proxy_groups = app
        .proxies
        .iter()
        .map(|group| {
            json!({
                "name": group.name,
                "http": group.http,
                "socks5": group.socks5,
                "is_default": group.name == default_group,
            })
        })
        .collect::<Vec<_>>();

    revision_response(
        revision,
        StatusCode::OK,
        json!({
            "api_version": "v1",
            "service_version": state.version,
            "revision": revision,
            "auth": "none",
            "proxy_groups": proxy_groups,
            "rule_types": [
                {"type": "Direct", "fields": ["rule", "group", "description"]},
                {"type": "IpNet", "fields": ["ipnet", "rule", "group", "description"]},
                {"type": "DomainKeyword", "fields": ["keyword", "rule", "group", "description"]},
                {"type": "DomainSuffixSet", "fields": ["set", "rule", "group", "description"]},
                {"type": "GeoIp", "fields": ["mmdb", "country", "rule", "group", "description"]},
            ],
            "limits": {
                "max_rules": MAX_RULES,
                "max_domain_entries_per_set": MAX_DOMAIN_ENTRIES_PER_SET,
                "max_import_bytes": MAX_IMPORT_BYTES,
                "max_mmdb_bytes": MAX_MMDB_BYTES,
            },
        }),
    )
}

async fn status(State(state): State<Arc<AdminState>>) -> Response {
    let app = &state.app;
    let runtime = app.load();
    let rules = runtime.async_rules.len();
    let domain_sets = runtime.sets.len();
    let domain_entries: u64 = runtime.sets.values().map(|set| set.count as u64).sum();
    let hosts = runtime.hosts.len();
    let mmdb_sets = runtime.mmdb.len();
    let db_path = app.data_dir.join("autoproxy.db");
    let db_size = tokio::fs::metadata(&db_path)
        .await
        .map(|meta| meta.len())
        .unwrap_or(0);
    let admin = &app.static_config.admin;
    let traffic = app.traffic.snapshot();
    let last_apply = app.last_apply().map(|last| {
        let mut obj = json!({
            "revision": last.revision,
            "at": last.at,
            "result": last.result,
            "duration_ms": last.duration_ms,
        });
        if let Some(ref error) = last.error
            && let Value::Object(ref mut map) = obj
        {
            map.insert("error".to_string(), Value::String(error.clone()));
        }
        obj
    });

    revision_response(
        runtime.revision,
        StatusCode::OK,
        json!({
            "service": "autoproxy",
            "version": state.version,
            "started_at": state.started_at_text,
            "uptime_secs": state.started_at.elapsed().as_secs(),
            "revision": runtime.revision,
            "static_config_path": state.config_path,
            "data_dir": app.data_dir,
            "db_path": db_path,
            "db_size": db_size,
            "listeners": {
                "http": app.static_config.listen.http,
                "socks5": app.static_config.listen.socks5,
                "dns": app.static_config.dns.listen,
                "admin": {
                    "enabled": admin.enabled,
                    "listen": admin.listen,
                },
            },
            "runtime": {
                "rules": rules,
                "domain_sets": domain_sets,
                "domain_entries": domain_entries,
                "hosts": hosts,
                "mmdb_sets": mmdb_sets,
                "dns_cache_entries": runtime.cache.len(),
            },
            "traffic": {
                "active_http_connections": traffic.active_http_connections,
                "active_socks5_connections": traffic.active_socks5_connections,
                "connections_total": traffic.connections_total,
                "dns_queries_total": traffic.dns_queries_total,
            },
            "last_apply": last_apply,
        }),
    )
}

async fn static_config(State(state): State<Arc<AdminState>>) -> Response {
    let revision = state.app.revision();
    let config = &state.app.static_config;
    let admin = &config.admin;
    let otel = &config.otel;
    let headers = otel
        .headers
        .keys()
        .map(|key| (key.clone(), "***"))
        .collect::<HashMap<_, _>>();

    revision_response(
        revision,
        StatusCode::OK,
        json!({
            "listen": config.listen,
            "proxy": config.proxy,
            "proxy_groups": config.proxy_groups,
            "dns": config.dns,
            "admin": {
                "enabled": admin.enabled,
                "listen": admin.listen,
                "data_dir": admin.data_dir,
                "cors_origins": admin.cors_origins,
            },
            "otel": {
                "endpoint": otel.endpoint,
                "protocol": otel.protocol,
                "metrics_path": otel.metrics_path,
                "service_name": otel.service_name,
                "instance_id": otel.instance_id,
                "export_interval_secs": otel.export_interval_secs,
                "headers": headers,
            },
        }),
    )
}

async fn state_summary(State(state): State<Arc<AdminState>>) -> Result<Response, ApiError> {
    let (revision, body) = read_tx(&state, |rx| {
        let revision = rx.revision()?;
        let rules = rx
            .rules()?
            .iter()
            .map(rule_json)
            .collect::<Result<Vec<_>, _>>()?;

        let counts = rx.entry_counts()?;
        let domain_sets = rx
            .domain_sets()?
            .into_iter()
            .map(|set| {
                json!({
                    "name": set.name,
                    "description": set.description,
                    "count": counts.get(&set.name).copied().unwrap_or(0),
                    "updated_at": set.updated_at,
                })
            })
            .collect::<Vec<_>>();

        let hosts = rx
            .hosts()?
            .into_iter()
            .map(|host| {
                json!({
                    "domain": host.domain,
                    "ipv4": host.ipv4,
                    "ipv6": host.ipv6,
                })
            })
            .collect::<Vec<_>>();

        let mmdb_sets = rx
            .mmdb_sets()?
            .into_iter()
            .map(|meta| {
                json!({
                    "name": meta.name,
                    "sha256": meta.sha256,
                    "size": meta.size,
                    "uploaded_at": meta.uploaded_at,
                })
            })
            .collect::<Vec<_>>();

        Ok((
            revision,
            json!({
                "revision": revision,
                "rules": rules,
                "domain_sets": domain_sets,
                "hosts": hosts,
                "mmdb_sets": mmdb_sets,
            }),
        ))
    })
    .await?;

    Ok(revision_response(revision, StatusCode::OK, body))
}

pub(super) fn rule_json(record: &RuleRecord) -> Result<Value, ApiError> {
    let mut value: Value = serde_json::from_str(&record.config)
        .map_err(|error| ApiError::internal(format!("rule {}: {error}", record.id)))?;
    if let Value::Object(ref mut map) = value {
        map.insert("id".to_string(), Value::String(record.id.clone()));
        map.insert("position".to_string(), Value::from(record.position));
    }
    Ok(value)
}

pub(super) fn expected_revision(headers: &HeaderMap) -> Result<ExpectedRevision, ApiError> {
    let Some(raw) = headers.get(header::IF_MATCH) else {
        return Ok(ExpectedRevision::Any);
    };
    let raw = raw
        .to_str()
        .map_err(|_| ApiError::bad_request("invalid If-Match header"))?
        .trim();
    if raw.is_empty() {
        return Err(ApiError::bad_request("invalid If-Match header"));
    }
    if raw == "*" {
        return Ok(ExpectedRevision::Any);
    }
    if !raw.contains(',') && !raw.contains('"') {
        let stripped = raw.strip_prefix("rev-").unwrap_or(raw);
        let revision = stripped
            .parse::<u64>()
            .map_err(|_| ApiError::bad_request(format!("invalid If-Match header {raw:?}")))?;
        return Ok(ExpectedRevision::OneOf(vec![revision]));
    }

    let mut revisions = Vec::new();
    for item in raw.split(',') {
        let tag = item.trim();
        if let Some(weak) = tag.strip_prefix("W/").or_else(|| tag.strip_prefix("w/")) {
            let Some(inner) = weak.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
                return Err(ApiError::bad_request(format!(
                    "invalid If-Match entity-tag {tag:?}"
                )));
            };
            if inner.contains('"') {
                return Err(ApiError::bad_request(format!(
                    "invalid If-Match entity-tag {tag:?}"
                )));
            }
            // RFC 9110 §13.1.1: If-Match uses strong comparison; weak tags never match.
            continue;
        }
        let Some(inner) = tag.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
            return Err(ApiError::bad_request(format!(
                "invalid If-Match entity-tag {tag:?}"
            )));
        };
        if inner.contains('"') {
            return Err(ApiError::bad_request(format!(
                "invalid If-Match entity-tag {tag:?}"
            )));
        }
        if let Some(rev) = inner
            .strip_prefix("rev-")
            .and_then(|s| s.parse::<u64>().ok())
            .or_else(|| inner.parse::<u64>().ok())
        {
            revisions.push(rev);
        }
    }

    if revisions.is_empty() {
        Ok(ExpectedRevision::NeverMatch)
    } else {
        Ok(ExpectedRevision::OneOf(revisions))
    }
}

pub(super) fn insert_revision_headers(headers: &mut HeaderMap, revision: u64) {
    headers.insert(
        header::ETAG,
        HeaderValue::from_str(&format!("\"rev-{revision}\"")).expect("ETag is valid"),
    );
    headers.insert(
        HeaderName::from_static("x-config-revision"),
        HeaderValue::from_str(&revision.to_string()).expect("revision is valid"),
    );
}

pub(super) fn revision_response(revision: u64, status: StatusCode, body: Value) -> Response {
    let mut response = Json(body).into_response();
    *response.status_mut() = status;
    insert_revision_headers(response.headers_mut(), revision);
    response
}

fn cors_layer(origins: &[String]) -> anyhow::Result<CorsLayer> {
    let mut layer = CorsLayer::new()
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::CONTENT_TYPE,
            header::IF_MATCH,
            HeaderName::from_static("x-request-id"),
        ])
        .expose_headers([
            header::ETAG,
            header::CONTENT_DISPOSITION,
            HeaderName::from_static("x-config-revision"),
            HeaderName::from_static("x-request-id"),
        ]);

    if origins.iter().any(|origin| origin == "*") {
        layer = layer.allow_origin(AllowOrigin::any());
    } else if !origins.is_empty() {
        let values = origins
            .iter()
            .map(|origin| {
                HeaderValue::from_str(origin)
                    .with_context(|| format!("invalid CORS origin {origin:?}"))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        layer = layer.allow_origin(AllowOrigin::list(values));
    }

    Ok(layer)
}

async fn request_id(mut request: Request, next: Next) -> Response {
    let id = request
        .headers()
        .get("x-request-id")
        .cloned()
        .unwrap_or_else(|| {
            let counter = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
            HeaderValue::from_str(&format!("req-{}-{counter}", std::process::id()))
                .expect("generated request id is valid")
        });
    request.headers_mut().insert("x-request-id", id.clone());
    let mut response = next.run(request).await;
    response.headers_mut().insert("x-request-id", id);
    response
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use axum::body::{Body, to_bytes};
    use tower::ServiceExt;

    use super::*;
    use crate::{
        config::{AdminConfig, DnsConfig, Listen, Proxy, StaticConfig},
        runtime::AppState,
        store::Store,
        telemetry::OtelConfig,
    };

    fn static_config(cors_origins: Vec<String>) -> StaticConfig {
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
                cors_origins,
            },
            otel: OtelConfig::default(),
            macos_logging: None,
        }
    }

    fn admin_state(cors_origins: Vec<String>) -> (tempfile::TempDir, Arc<AdminState>) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("autoproxy.db")).unwrap();
        let app = Arc::new(
            AppState::new(static_config(cors_origins), store, dir.path().to_path_buf()).unwrap(),
        );
        let state = Arc::new(AdminState {
            app,
            version: "test".to_string(),
            config_path: dir.path().join("autoproxy.toml"),
            started_at: Instant::now(),
            started_at_text: "2026-11-24T00:00:00Z".to_string(),
        });
        (dir, state)
    }

    async fn get_json(app: Router, uri: &str) -> (StatusCode, Value) {
        let response = app
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value)
    }

    #[tokio::test]
    async fn read_endpoints_do_not_require_auth() {
        let (_dir, state) = admin_state(Vec::new());
        let app = router(state).unwrap();

        let (status, health) = get_json(app.clone(), "/healthz").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(health["status"], "ok");

        let (status, meta) = get_json(app.clone(), "/api/v1/meta").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(meta["api_version"], "v1");
        assert_eq!(meta["auth"], "none");
        assert_eq!(meta["proxy_groups"][0]["name"], "default");

        let (status, runtime) = get_json(app.clone(), "/api/v1/state").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(runtime["revision"], 0);
        assert!(runtime["rules"].as_array().unwrap().is_empty());

        let (status, status_body) = get_json(app.clone(), "/api/v1/status").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(status_body["listeners"]["http"], "127.0.0.1:8080");

        let (status, static_config) = get_json(app.clone(), "/api/v1/static-config").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(static_config["admin"]["data_dir"], "data");
        assert_eq!(static_config["otel"]["metrics_path"], "/v1/metrics");
        assert!(static_config["otel"]["instance_id"].is_null());

        let (status, openapi) = get_json(app, "/api/v1/openapi.json").await;
        assert_eq!(status, StatusCode::OK);
        assert!(openapi["openapi"].as_str().unwrap().starts_with("3."));
        assert_eq!(openapi["info"]["version"], "0.3.0");
        assert!(openapi["paths"]["/api/v1/rules"].is_object());
        assert!(openapi["components"]["schemas"]["MetaResponse"].is_object());
        assert!(openapi["components"]["schemas"]["StatusResponse"].is_object());
        assert!(openapi["components"]["schemas"]["StaticConfigResponse"].is_object());
        assert!(openapi["components"]["schemas"]["StateSummary"].is_object());
        assert!(openapi["components"]["schemas"]["RuleUpdate"]["properties"]["id"].is_object());
        assert!(
            openapi["components"]["schemas"]["RuleUpdate"]["properties"]["position"].is_object()
        );
    }

    #[tokio::test]
    async fn extractor_rejections_return_problem_json() {
        let (_dir, state) = admin_state(Vec::new());
        let app = router(state).unwrap();

        // Missing JSON Content-Type -> 415 problem+json.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/rules")
                    .body(Body::from(r#"{"type":"Direct","rule":"Direct"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/problem+json"
        );
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["code"], "unsupported_media_type");

        // Malformed JSON syntax -> 400 problem+json.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/rules/reorder")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{not-json"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/problem+json"
        );
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["code"], "bad_request");

        // Invalid query parameter -> 400 problem+json.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/domain-sets/ads/entries?limit=not-a-number")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/problem+json"
        );
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["code"], "bad_request");

        // Body exceeding limit -> 413 problem+json.
        let (_dir2, state2) = admin_state(Vec::new());
        let small_app = Router::new()
            .route("/api/v1/hosts/import", post(hosts::import))
            .layer(DefaultBodyLimit::max(16))
            .with_state(state2);
        let response = small_app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/hosts/import")
                    .header(header::CONTENT_TYPE, "text/plain")
                    .body(Body::from(
                        "1.2.3.4 example.com\n5.6.7.8 other.example.com\n",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/problem+json"
        );
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["code"], "payload_too_large");
    }

    #[tokio::test]
    async fn cors_preflight_allows_configured_origin() {
        let (_dir, state) = admin_state(vec!["http://example.com".to_string()]);
        let app = router(state).unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/api/v1/meta")
                    .header(header::ORIGIN, "http://example.com")
                    .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
                    .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "x-request-id")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert!(response.status().is_success());
        assert_eq!(
            response
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|value| value.to_str().ok()),
            Some("http://example.com")
        );
    }

    #[tokio::test]
    async fn request_id_is_echoed() {
        let (_dir, state) = admin_state(Vec::new());
        let app = router(state).unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .header("x-request-id", "req-test")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response
                .headers()
                .get("x-request-id")
                .and_then(|value| value.to_str().ok()),
            Some("req-test")
        );
    }

    #[tokio::test]
    async fn concurrent_reads_and_writes_keep_revision_and_body_consistent() {
        let (_dir, state) = admin_state(Vec::new());
        let app = router(state).unwrap();

        let writer = {
            let app = app.clone();
            tokio::spawn(async move {
                for index in 1..=20u64 {
                    let response = app
                        .clone()
                        .oneshot(
                            Request::builder()
                                .method(Method::POST)
                                .uri("/api/v1/rules")
                                .header(header::CONTENT_TYPE, "application/json")
                                .body(Body::from(
                                    json!({
                                        "id": format!("r-{index}"),
                                        "type": "Direct",
                                        "rule": "Direct",
                                    })
                                    .to_string(),
                                ))
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    assert_eq!(response.status(), StatusCode::CREATED);
                }
            })
        };

        let reader = tokio::spawn(async move {
            for _ in 0..40 {
                for uri in ["/api/v1/state", "/api/v1/rules", "/api/v1/status"] {
                    let response = app
                        .clone()
                        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                        .await
                        .unwrap();
                    assert_eq!(response.status(), StatusCode::OK);
                    let headers = response.headers().clone();
                    let rev_header: u64 = headers["x-config-revision"]
                        .to_str()
                        .unwrap()
                        .parse()
                        .unwrap();
                    assert_eq!(headers[header::ETAG], format!("\"rev-{rev_header}\""));

                    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
                    let body: Value = serde_json::from_slice(&bytes).unwrap();
                    assert_eq!(body["revision"], rev_header, "{uri}: {body}");

                    if uri == "/api/v1/status" {
                        assert_eq!(body["runtime"]["rules"], rev_header, "{uri}: {body}");
                    } else {
                        assert_eq!(
                            body["rules"].as_array().unwrap().len() as u64,
                            rev_header,
                            "{uri}: {body}"
                        );
                    }
                }
            }
        });

        writer.await.unwrap();
        reader.await.unwrap();
    }

    #[tokio::test]
    async fn status_tracks_traffic_last_apply_and_openapi_required_fields() {
        let (_dir, state) = admin_state(Vec::new());
        state
            .app
            .traffic
            .connection_started(crate::protocol::Protocol::Http);
        state
            .app
            .traffic
            .connection_finished(crate::protocol::Protocol::Http);
        state.app.traffic.inc_dns_queries();

        let app = router(state).unwrap();

        for uri in ["/api/v1/meta", "/api/v1/static-config"] {
            let response = app
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::ETAG], "\"rev-0\"");
            assert_eq!(response.headers()["x-config-revision"], "0");
        }

        let (_, initial_status) = get_json(app.clone(), "/api/v1/status").await;
        assert!(initial_status["last_apply"].is_null());
        assert_eq!(initial_status["traffic"]["connections_total"], 1);
        assert_eq!(initial_status["traffic"]["active_http_connections"], 0);
        assert_eq!(initial_status["traffic"]["dns_queries_total"], 1);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/rules")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"id": "r1", "type": "Direct", "rule": "Direct"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);

        let (_, ok_status) = get_json(app.clone(), "/api/v1/status").await;
        assert_eq!(ok_status["last_apply"]["revision"], 1);
        assert_eq!(ok_status["last_apply"]["result"], "ok");
        assert!(ok_status["last_apply"]["error"].is_null());

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/rules")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"id": "r2", "type": "Direct", "rule": "Proxy", "group": "missing"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let (_, err_status) = get_json(app.clone(), "/api/v1/status").await;
        assert_eq!(err_status["last_apply"]["revision"], 1);
        assert_eq!(err_status["last_apply"]["result"], "error");
        assert!(err_status["last_apply"]["error"].is_string());

        let (_, openapi) = get_json(app, "/api/v1/openapi.json").await;
        let schemas = &openapi["components"]["schemas"];
        for schema in [
            "Ready",
            "Revision",
            "Problem",
            "RuleList",
            "RuleItem",
            "MatchedRule",
            "DecisionTrace",
            "Decision",
            "EntryInput",
            "Entry",
            "DomainSet",
            "DomainSetList",
            "DomainSetItem",
            "EntryPage",
            "HostInput",
            "HostEntry",
            "HostsResponse",
            "MmdbSet",
            "TrafficStats",
            "LastApply",
        ] {
            assert!(
                schemas[schema]["required"]
                    .as_array()
                    .is_some_and(|req| !req.is_empty()),
                "schema {schema} should declare required fields"
            );
        }
    }
}

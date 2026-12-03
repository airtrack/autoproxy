use std::{
    collections::{BTreeMap, HashSet, btree_map},
    sync::Arc,
};

use axum::{
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};

use super::{
    AdminState, ApiError, JsonBody, PathParam, QueryParams, TextBody, apply_tx, expected_revision,
    insert_revision_headers, read_tx, revision_response,
};
use crate::{
    rule::DynamicRuleConfig,
    runtime::{ConfigError, MAX_DOMAIN_ENTRIES_PER_SET},
    store::{
        DomainEntry, DomainEntryPatch, DomainSetMeta, ImportMode, InvalidDomain, RuleRecord,
        StoreRead, StoreTx, is_valid_set_name, normalize_domain, parse_domain_text,
    },
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateSetRequest {
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    entries: Vec<EntryInput>,
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub(super) struct EntryInput {
    domain: String,
    #[serde(default)]
    note: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateSetRequest {
    #[serde(default)]
    description: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BulkEntriesRequest {
    #[serde(default)]
    add: Vec<BulkEntryInput>,
    #[serde(default)]
    remove: Vec<String>,
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub(super) struct BulkEntryInput {
    domain: String,
    #[serde(default, deserialize_with = "deserialize_optional_note")]
    note: Option<Option<String>>,
}

fn deserialize_optional_note<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EntriesQuery {
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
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
    let (revision, sets) = read_tx(&state, |rx| {
        let revision = rx.revision()?;
        let sets = set_views(rx)?;
        Ok((revision, sets))
    })
    .await?;
    Ok(revision_response(
        revision,
        StatusCode::OK,
        json!({"revision": revision, "domain_sets": sets}),
    ))
}

pub async fn get(
    State(state): State<Arc<AdminState>>,
    PathParam(name): PathParam<String>,
) -> Result<Response, ApiError> {
    let (revision, set) = read_tx(&state, move |rx| {
        let revision = rx.revision()?;
        let meta = find_set_rx(rx, &name)?;
        let count = rx.count_entries(&name)?;
        let used_by = used_by(&rx.rules()?, &name);
        Ok((revision, set_json(&meta, count, used_by)))
    })
    .await?;
    Ok(revision_response(
        revision,
        StatusCode::OK,
        json!({"revision": revision, "domain_set": set}),
    ))
}

pub async fn create(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    JsonBody(request): JsonBody<CreateSetRequest>,
) -> Result<Response, ApiError> {
    let expected = expected_revision(&headers)?;
    validate_set_name(&request.name)?;
    let entries = normalize_entries(request.entries, "/entries")?;
    if entries.len() > MAX_DOMAIN_ENTRIES_PER_SET {
        return Err(ApiError::validation(vec![ConfigError {
            path: "/entries".to_string(),
            code: "max_domain_entries_exceeded",
            message: format!(
                "domain set '{}' has {} entries, exceeding maximum {}",
                request.name,
                entries.len(),
                MAX_DOMAIN_ENTRIES_PER_SET
            ),
        }]));
    }
    let name = request.name;
    let description = request.description;
    let (revision, (meta, count)) = apply_tx(&state, expected, move |tx| {
        if tx.domain_sets()?.iter().any(|set| set.name == name) {
            return Err(ApiError::conflict(format!(
                "domain set '{name}' already exists"
            )));
        }
        tx.insert_domain_set(&name, description.as_deref())?;
        if !entries.is_empty() {
            tx.replace_entries(&name, &entries)?;
        }
        let meta = find_set_tx(tx, &name)?;
        let count = tx.count_entries(&name)?;
        Ok((meta, count))
    })
    .await?;

    Ok(revision_response(
        revision,
        StatusCode::CREATED,
        json!({"revision": revision, "domain_set": set_json(&meta, count, Vec::new())}),
    ))
}

pub async fn update(
    State(state): State<Arc<AdminState>>,
    PathParam(name): PathParam<String>,
    headers: HeaderMap,
    JsonBody(request): JsonBody<UpdateSetRequest>,
) -> Result<Response, ApiError> {
    let expected = expected_revision(&headers)?;
    let (revision, (meta, count, used_by)) = apply_tx(&state, expected, move |tx| {
        find_set_tx(tx, &name)?;
        tx.upsert_domain_set(&name, request.description.as_deref())?;
        let meta = find_set_tx(tx, &name)?;
        let count = tx.count_entries(&name)?;
        let used_by = used_by(&tx.rules()?, &name);
        Ok((meta, count, used_by))
    })
    .await?;

    Ok(revision_response(
        revision,
        StatusCode::OK,
        json!({"revision": revision, "domain_set": set_json(&meta, count, used_by)}),
    ))
}

pub async fn delete(
    State(state): State<Arc<AdminState>>,
    PathParam(name): PathParam<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let expected = expected_revision(&headers)?;
    let (revision, ()) = apply_tx(&state, expected, move |tx| {
        find_set_tx(tx, &name)?;
        let used = used_by(&tx.rules()?, &name);
        if !used.is_empty() {
            return Err(ApiError::conflict_with(
                format!("domain set '{name}' is used by rules"),
                json!({"used_by": used}),
            ));
        }
        if !tx.delete_domain_set(&name)? {
            return Err(ApiError::not_found(format!(
                "domain set '{name}' not found"
            )));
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

pub async fn entries_list(
    State(state): State<Arc<AdminState>>,
    PathParam(name): PathParam<String>,
    QueryParams(query): QueryParams<EntriesQuery>,
) -> Result<Response, ApiError> {
    let limit = query.limit.unwrap_or(200);
    if !(1..=1000).contains(&limit) {
        return Err(ApiError::bad_request("limit must be between 1 and 1000"));
    }
    let (revision, body) = read_tx(&state, move |rx| {
        let revision = rx.revision()?;
        find_set_rx(rx, &name)?;
        let page = rx.entries(
            &name,
            query.prefix.as_deref(),
            query.after.as_deref(),
            limit,
        )?;
        Ok((
            revision,
            json!({
                "name": name,
                "total": page.total,
                "entries": page.entries.into_iter().map(entry_json).collect::<Vec<_>>(),
                "next_after": page.next_after,
            }),
        ))
    })
    .await?;
    Ok(revision_response(revision, StatusCode::OK, body))
}

pub async fn entries_bulk(
    State(state): State<Arc<AdminState>>,
    PathParam(name): PathParam<String>,
    headers: HeaderMap,
    JsonBody(request): JsonBody<BulkEntriesRequest>,
) -> Result<Response, ApiError> {
    let expected = expected_revision(&headers)?;
    let add = normalize_entry_patches(request.add, "/add")?;
    let remove = normalize_domains(request.remove, "/remove")?;
    if add.len().saturating_sub(remove.len()) > MAX_DOMAIN_ENTRIES_PER_SET {
        return Err(ApiError::validation(vec![ConfigError {
            path: format!("/domain_sets/{name}"),
            code: "max_domain_entries_exceeded",
            message: format!(
                "domain set '{name}' exceeds maximum {MAX_DOMAIN_ENTRIES_PER_SET} entries"
            ),
        }]));
    }

    let (revision, (added, removed, total)) = apply_tx(&state, expected, move |tx| {
        find_set_tx(tx, &name)?;
        let added = tx.patch_entries(&name, &add)?;
        let removed = tx.remove_entries(&name, &remove)?;
        let total = tx.count_entries(&name)?;
        if total > MAX_DOMAIN_ENTRIES_PER_SET as u64 {
            return Err(ApiError::validation(vec![ConfigError {
                path: format!("/domain_sets/{name}"),
                code: "max_domain_entries_exceeded",
                message: format!(
                    "domain set '{name}' has {total} entries, exceeding maximum {MAX_DOMAIN_ENTRIES_PER_SET}"
                ),
            }]));
        }
        Ok((added, removed, total))
    })
    .await?;

    Ok(revision_response(
        revision,
        StatusCode::OK,
        json!({
            "revision": revision,
            "added": added,
            "removed": removed,
            "total": total,
        }),
    ))
}

pub async fn entry_delete(
    State(state): State<Arc<AdminState>>,
    PathParam((name, domain)): PathParam<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let expected = expected_revision(&headers)?;
    let domain =
        normalize_domain(&domain).map_err(|error| ApiError::bad_request(error.to_string()))?;

    let (revision, total) = apply_tx(&state, expected, move |tx| {
        find_set_tx(tx, &name)?;
        if !tx.entry_exists(&name, &domain)? {
            return Err(ApiError::not_found(format!(
                "domain '{domain}' not found in set '{name}'"
            )));
        }
        tx.remove_entries(&name, std::slice::from_ref(&domain))?;
        Ok(tx.count_entries(&name)?)
    })
    .await?;

    Ok(revision_response(
        revision,
        StatusCode::OK,
        json!({"revision": revision, "removed": 1, "total": total}),
    ))
}

pub async fn import(
    State(state): State<Arc<AdminState>>,
    PathParam(name): PathParam<String>,
    QueryParams(query): QueryParams<ImportQuery>,
    headers: HeaderMap,
    TextBody(body): TextBody,
) -> Result<Response, ApiError> {
    let expected = expected_revision(&headers)?;
    let mode = match query.mode.as_deref().unwrap_or("append") {
        "replace" => ImportMode::Replace,
        "append" => ImportMode::Append,
        other => {
            return Err(ApiError::bad_request(format!(
                "invalid mode {other:?}; expected replace or append"
            )));
        }
    };
    let strict = query.strict.unwrap_or(true);
    let parsed = parse_domain_text(&body);
    if strict && !parsed.invalid.is_empty() {
        return Err(ApiError::validation(invalid_errors(&parsed.invalid)));
    }
    if parsed.entries.len() > MAX_DOMAIN_ENTRIES_PER_SET {
        return Err(ApiError::validation(vec![ConfigError {
            path: format!("/domain_sets/{name}"),
            code: "max_domain_entries_exceeded",
            message: format!(
                "domain set '{name}' has {} entries, exceeding maximum {MAX_DOMAIN_ENTRIES_PER_SET}",
                parsed.entries.len()
            ),
        }]));
    }

    let entries = parsed.entries.clone();
    let (revision, (added, total)) = apply_tx(&state, expected, move |tx| {
        find_set_tx(tx, &name)?;
        let added = match mode {
            ImportMode::Replace => tx.replace_entries(&name, &entries)?,
            ImportMode::Append => tx.add_entries(&name, &entries)?,
        };
        let total = tx.count_entries(&name)?;
        if total > MAX_DOMAIN_ENTRIES_PER_SET as u64 {
            return Err(ApiError::validation(vec![ConfigError {
                path: format!("/domain_sets/{name}"),
                code: "max_domain_entries_exceeded",
                message: format!(
                    "domain set '{name}' has {total} entries, exceeding maximum {MAX_DOMAIN_ENTRIES_PER_SET}"
                ),
            }]));
        }
        Ok((added, total))
    })
    .await?;

    Ok(revision_response(
        revision,
        StatusCode::OK,
        json!({
            "revision": revision,
            "mode": if mode == ImportMode::Replace { "replace" } else { "append" },
            "added": added,
            "duplicates": parsed.duplicates,
            "invalid": parsed.invalid.iter().map(invalid_json).collect::<Vec<_>>(),
            "total": total,
        }),
    ))
}

pub async fn export(
    State(state): State<Arc<AdminState>>,
    PathParam(name): PathParam<String>,
) -> Result<Response, ApiError> {
    let export_name = name.clone();
    let (revision, text) = read_tx(&state, move |rx| {
        let revision = rx.revision()?;
        find_set_rx(rx, &export_name)?;
        let text = rx
            .all_entries(&export_name)?
            .into_iter()
            .map(|entry| entry.domain)
            .collect::<Vec<_>>()
            .join("\n");
        let text = if text.is_empty() {
            String::new()
        } else {
            format!("{text}\n")
        };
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
        HeaderValue::from_str(&format!("attachment; filename=\"{name}.txt\""))
            .map_err(ApiError::internal)?,
    );
    Ok(response)
}

fn set_views(rx: &StoreRead<'_>) -> Result<Vec<Value>, ApiError> {
    let records = rx.domain_sets()?;
    let counts = rx.entry_counts()?;
    let rules = rx.rules()?;
    Ok(records
        .into_iter()
        .map(|meta| {
            let count = counts.get(&meta.name).copied().unwrap_or(0);
            let used = used_by(&rules, &meta.name);
            set_json(&meta, count, used)
        })
        .collect())
}

fn find_set_rx(rx: &StoreRead<'_>, name: &str) -> Result<DomainSetMeta, ApiError> {
    rx.domain_set(name)?
        .ok_or_else(|| ApiError::not_found(format!("domain set '{name}' not found")))
}

fn find_set_tx(tx: &StoreTx<'_>, name: &str) -> Result<DomainSetMeta, ApiError> {
    tx.domain_sets()?
        .into_iter()
        .find(|set| set.name == name)
        .ok_or_else(|| ApiError::not_found(format!("domain set '{name}' not found")))
}

fn set_json(meta: &DomainSetMeta, count: u64, used_by: Vec<String>) -> Value {
    json!({
        "name": meta.name,
        "description": meta.description,
        "count": count,
        "version": meta.version,
        "created_at": meta.created_at,
        "updated_at": meta.updated_at,
        "used_by": used_by,
    })
}

fn entry_json(entry: DomainEntry) -> Value {
    json!({"domain": entry.domain, "note": entry.note})
}

fn used_by(rules: &[RuleRecord], name: &str) -> Vec<String> {
    rules
        .iter()
        .filter_map(|rule| {
            let config: DynamicRuleConfig = serde_json::from_str(&rule.config).ok()?;
            match config {
                DynamicRuleConfig::DomainSuffixSet { set, .. } if set == name => {
                    Some(rule.id.clone())
                }
                _ => None,
            }
        })
        .collect()
}

fn normalize_entries(entries: Vec<EntryInput>, path: &str) -> Result<Vec<DomainEntry>, ApiError> {
    let mut normalized = BTreeMap::<String, Option<String>>::new();
    let mut errors = Vec::new();
    for (index, entry) in entries.into_iter().enumerate() {
        match normalize_domain(&entry.domain) {
            Ok(domain) => {
                normalized.insert(domain, entry.note);
            }
            Err(error) => errors.push(ConfigError {
                path: format!("{path}/{index}/domain"),
                code: "invalid_domain",
                message: error.to_string(),
            }),
        }
    }
    if !errors.is_empty() {
        return Err(ApiError::validation(errors));
    }
    Ok(normalized
        .into_iter()
        .map(|(domain, note)| DomainEntry { domain, note })
        .collect())
}

fn normalize_domains(domains: Vec<String>, path: &str) -> Result<Vec<String>, ApiError> {
    let mut seen = HashSet::new();
    let mut normalized = Vec::new();
    let mut errors = Vec::new();
    for (index, domain) in domains.into_iter().enumerate() {
        match normalize_domain(&domain) {
            Ok(domain) => {
                if seen.insert(domain.clone()) {
                    normalized.push(domain);
                }
            }
            Err(error) => errors.push(ConfigError {
                path: format!("{path}/{index}"),
                code: "invalid_domain",
                message: error.to_string(),
            }),
        }
    }
    if !errors.is_empty() {
        return Err(ApiError::validation(errors));
    }
    Ok(normalized)
}

fn invalid_errors(invalid: &[InvalidDomain]) -> Vec<ConfigError> {
    invalid
        .iter()
        .map(|item| ConfigError {
            path: format!("/import/line/{}", item.line),
            code: "invalid_domain",
            message: format!("{:?}: {}", item.value, item.reason),
        })
        .collect()
}

fn invalid_json(item: &InvalidDomain) -> Value {
    json!({"line": item.line, "value": item.value, "reason": item.reason})
}

fn normalize_entry_patches(
    entries: Vec<BulkEntryInput>,
    path: &str,
) -> Result<Vec<DomainEntryPatch>, ApiError> {
    let mut normalized = BTreeMap::<String, Option<Option<String>>>::new();
    let mut errors = Vec::new();
    for (index, entry) in entries.into_iter().enumerate() {
        match normalize_domain(&entry.domain) {
            Ok(domain) => match normalized.entry(domain) {
                btree_map::Entry::Vacant(slot) => {
                    slot.insert(entry.note);
                }
                btree_map::Entry::Occupied(mut slot) => {
                    if entry.note.is_some() {
                        slot.insert(entry.note);
                    }
                }
            },
            Err(error) => errors.push(ConfigError {
                path: format!("{path}/{index}/domain"),
                code: "invalid_domain",
                message: error.to_string(),
            }),
        }
    }
    if !errors.is_empty() {
        return Err(ApiError::validation(errors));
    }
    Ok(normalized
        .into_iter()
        .map(|(domain, note)| DomainEntryPatch { domain, note })
        .collect())
}

fn validate_set_name(name: &str) -> Result<(), ApiError> {
    if !is_valid_set_name(name) {
        return Err(ApiError::bad_request(
            "domain set name must be 1-128 chars of [A-Za-z0-9._-]",
        ));
    }
    Ok(())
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
    ) -> (StatusCode, HeaderMap, String) {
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
        let headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        (status, headers, text)
    }

    #[tokio::test]
    async fn crud_entries_import_export_and_reference_conflict() {
        let (_dir, state) = admin_state();
        let app = router(state).unwrap();

        let (status, _, body) = send_json(
            app.clone(),
            Method::POST,
            "/api/v1/domain-sets",
            &[("if-match", "\"rev-0\"")],
            json!({
                "name": "ads",
                "description": "ad domains",
                "entries": [{"domain": "Ads.Example.com", "note": "manual"}],
            }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["revision"], 1);
        assert_eq!(body["domain_set"]["count"], 1);
        assert_eq!(body["domain_set"]["version"], 1);

        let (status, _, body) = send_json(
            app.clone(),
            Method::GET,
            "/api/v1/domain-sets",
            &[],
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["domain_sets"][0]["name"], "ads");

        let (status, _, body) = send_json(
            app.clone(),
            Method::GET,
            "/api/v1/domain-sets/ads/entries?prefix=ads.",
            &[],
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["total"], 1);
        assert_eq!(body["entries"][0]["domain"], "ads.example.com");

        let (status, _, body) = send_json(
            app.clone(),
            Method::PUT,
            "/api/v1/domain-sets/ads",
            &[("if-match", "\"rev-1\"")],
            json!({"description": "updated"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["domain_set"]["description"], "updated");
        assert_eq!(body["revision"], 2);

        let (status, _, body) = send_json(
            app.clone(),
            Method::POST,
            "/api/v1/domain-sets/ads/entries",
            &[("if-match", "\"rev-2\"")],
            json!({
                "add": [{"domain": "tracker.example.com"}],
                "remove": ["ads.example.com"],
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["added"], 1);
        assert_eq!(body["removed"], 1);
        assert_eq!(body["total"], 1);
        assert_eq!(body["revision"], 3);

        let (status, _, body) = send_text(
            app.clone(),
            "/api/v1/domain-sets/ads/import?mode=replace&strict=true",
            &[("if-match", "\"rev-3\"")],
            "bad domain\n".to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body.contains("invalid_domain"), "{body}");

        let (status, _, body) = send_text(
            app.clone(),
            "/api/v1/domain-sets/ads/import?mode=replace&strict=true",
            &[("if-match", "\"rev-3\"")],
            "new.example.com\nnew.example.com\n".to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let body: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["revision"], 4);
        assert_eq!(body["added"], 1);
        assert_eq!(body["duplicates"], 1);
        assert_eq!(body["total"], 1);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/domain-sets/ads/export")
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
        assert_eq!(
            String::from_utf8(bytes.to_vec()).unwrap(),
            "new.example.com\n"
        );

        let (status, _, body) = send_json(
            app.clone(),
            Method::POST,
            "/api/v1/rules",
            &[("if-match", "\"rev-4\"")],
            json!({"id": "r1", "type": "DomainSuffixSet", "set": "ads", "rule": "Proxy"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["revision"], 5);

        let (status, _, body) = send_json(
            app,
            Method::DELETE,
            "/api/v1/domain-sets/ads",
            &[("if-match", "\"rev-5\"")],
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["used_by"][0], "r1");
    }

    #[tokio::test]
    async fn import_pages_and_exports_large_sets() {
        let (_dir, state) = admin_state();
        let app = router(state).unwrap();

        let (status, _, body) = send_json(
            app.clone(),
            Method::POST,
            "/api/v1/domain-sets",
            &[],
            json!({"name": "bulk"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");

        let text = (0..2500)
            .map(|index| format!("host{index:05}.example.com\n"))
            .collect::<String>();
        let (status, _, body) = send_text(
            app.clone(),
            "/api/v1/domain-sets/bulk/import?mode=replace&strict=true",
            &[],
            text,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let body: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["total"], 2500);

        let (status, _, body) = send_json(
            app.clone(),
            Method::GET,
            "/api/v1/domain-sets/bulk/entries?limit=100",
            &[],
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["total"], 2500);
        assert_eq!(body["entries"].as_array().unwrap().len(), 100);
        assert!(body["next_after"].as_str().is_some());

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/domain-sets/bulk/export")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            String::from_utf8(bytes.to_vec()).unwrap().lines().count(),
            2500
        );
    }

    #[tokio::test]
    async fn concurrent_set_writes_preserve_conflict_and_not_found() {
        let (_dir, state) = admin_state();
        let app = router(state.clone()).unwrap();

        let (c1, c2) = tokio::join!(
            send_json(
                app.clone(),
                Method::POST,
                "/api/v1/domain-sets",
                &[],
                json!({"name": "ads"}),
            ),
            send_json(
                app.clone(),
                Method::POST,
                "/api/v1/domain-sets",
                &[],
                json!({"name": "ads"}),
            ),
        );
        let mut create_statuses = [c1.0, c2.0];
        create_statuses.sort_by_key(|status| status.as_u16());
        assert_eq!(create_statuses, [StatusCode::CREATED, StatusCode::CONFLICT]);
        assert_eq!(state.app.revision(), 1);

        let (del_res, rule_res) = tokio::join!(
            send_json(
                app.clone(),
                Method::DELETE,
                "/api/v1/domain-sets/ads",
                &[],
                Value::Null,
            ),
            send_json(
                app.clone(),
                Method::POST,
                "/api/v1/rules",
                &[],
                json!({"id": "r1", "type": "DomainSuffixSet", "set": "ads", "rule": "Block"}),
            ),
        );
        match (del_res.0, rule_res.0) {
            (StatusCode::OK, StatusCode::UNPROCESSABLE_ENTITY) => {
                assert_eq!(rule_res.2["errors"][0]["code"], "unknown_domain_set");
            }
            (StatusCode::CONFLICT, StatusCode::CREATED) => {
                assert_eq!(del_res.2["used_by"][0], "r1");
            }
            other => panic!("unexpected concurrent outcome: {other:?}"),
        }

        let (status, _, body) = send_json(
            app,
            Method::PUT,
            "/api/v1/domain-sets/missing",
            &[],
            json!({"description": "nope"}),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    }

    #[tokio::test]
    async fn unknown_fields_on_set_update_are_rejected() {
        let (_dir, state) = admin_state();
        let app = router(state).unwrap();

        let (status, _, _) = send_json(
            app.clone(),
            Method::POST,
            "/api/v1/domain-sets",
            &[],
            json!({"name": "ads", "description": "keep me"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/api/v1/domain-sets/ads")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({"desc": "typo"}).to_string()))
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
        let problem: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(problem["code"], "bad_request");

        let (status, _, body) = send_json(
            app,
            Method::GET,
            "/api/v1/domain-sets/ads",
            &[],
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["domain_set"]["description"], "keep me");
    }

    #[tokio::test]
    async fn import_requires_text_plain_content_type() {
        let (_dir, state) = admin_state();
        let app = router(state).unwrap();

        let (status, _, _) = send_json(
            app.clone(),
            Method::POST,
            "/api/v1/domain-sets",
            &[],
            json!({"name": "ads", "entries": [{"domain": "ads.example.com"}]}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/domain-sets/ads/import?mode=replace&strict=false")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"domains":["x.example.com"]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/problem+json"
        );

        let (status, _, body) = send_json(
            app.clone(),
            Method::GET,
            "/api/v1/domain-sets/ads/entries",
            &[],
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["total"], 1);

        // `text/plain; charset=utf-8` is accepted.
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/domain-sets/ads/import?mode=append&strict=true")
                    .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                    .body(Body::from("tracker.example.com\n"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn bulk_entries_updates_preserves_and_clears_notes() {
        let (_dir, state) = admin_state();
        let app = router(state).unwrap();

        let (status, _, _) = send_json(
            app.clone(),
            Method::POST,
            "/api/v1/domain-sets",
            &[],
            json!({
                "name": "ads",
                "entries": [{"domain": "ads.example.com", "note": "keep"}],
            }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);

        // Omitting `note` preserves the existing note.
        let (status, _, _) = send_json(
            app.clone(),
            Method::POST,
            "/api/v1/domain-sets/ads/entries",
            &[],
            json!({"add": [{"domain": "ads.example.com"}]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (_, _, page) = send_json(
            app.clone(),
            Method::GET,
            "/api/v1/domain-sets/ads/entries",
            &[],
            Value::Null,
        )
        .await;
        assert_eq!(page["entries"][0]["note"], "keep");

        // Sending `"note": null` clears the existing note.
        let (status, _, _) = send_json(
            app.clone(),
            Method::POST,
            "/api/v1/domain-sets/ads/entries",
            &[],
            json!({"add": [{"domain": "ads.example.com", "note": null}]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (_, _, page) = send_json(
            app,
            Method::GET,
            "/api/v1/domain-sets/ads/entries",
            &[],
            Value::Null,
        )
        .await;
        assert!(page["entries"][0]["note"].is_null());
    }

    #[tokio::test]
    async fn entries_pagination_normalizes_filters_and_validates_limit() {
        let (_dir, state) = admin_state();
        let app = router(state).unwrap();

        let (status, _, _) = send_json(
            app.clone(),
            Method::POST,
            "/api/v1/domain-sets",
            &[],
            json!({
                "name": "ads",
                "entries": [
                    {"domain": "ads.alpha.example"},
                    {"domain": "ads.beta.example"},
                    {"domain": "other.example"},
                ],
            }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);

        let (status, _, page) = send_json(
            app.clone(),
            Method::GET,
            "/api/v1/domain-sets/ads/entries?prefix=.ADS.&after=.ADS.ALPHA.EXAMPLE.",
            &[],
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(page["total"], 2);
        assert_eq!(page["entries"].as_array().unwrap().len(), 1);
        assert_eq!(page["entries"][0]["domain"], "ads.beta.example");

        for bad_limit in [0, 1001] {
            let (status, _, body) = send_json(
                app.clone(),
                Method::GET,
                &format!("/api/v1/domain-sets/ads/entries?limit={bad_limit}"),
                &[],
                Value::Null,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_limit}: {body}");
        }
    }
}

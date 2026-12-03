use std::{
    fs,
    path::{Path as FsPath, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use axum::{
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use maxminddb::Reader;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    AdminState, ApiError, BinaryBody, MAX_MMDB_BYTES, PathParam, apply_tx, expected_revision,
    insert_revision_headers, read_tx, revision_response,
};
use crate::{
    rule::DynamicRuleConfig,
    runtime::ConfigError,
    store::{
        MmdbMeta, RuleRecord, create_private_dir, is_valid_set_name, set_private_file_permissions,
    },
};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);

pub async fn list(State(state): State<Arc<AdminState>>) -> Result<Response, ApiError> {
    let (revision, sets) = read_tx(&state, |rx| {
        let revision = rx.revision()?;
        let rules = rx.rules()?;
        let sets = rx
            .mmdb_sets()?
            .into_iter()
            .map(|meta| {
                let used = used_by(&rules, &meta.name);
                mmdb_json(meta, used)
            })
            .collect::<Vec<_>>();
        Ok((revision, sets))
    })
    .await?;
    Ok(revision_response(
        revision,
        StatusCode::OK,
        json!({"revision": revision, "mmdb_sets": sets}),
    ))
}

pub async fn upload(
    State(state): State<Arc<AdminState>>,
    PathParam(name): PathParam<String>,
    headers: HeaderMap,
    BinaryBody(body): BinaryBody,
) -> Result<Response, ApiError> {
    let expected = expected_revision(&headers)?;
    validate_name(&name)?;
    if body.len() > MAX_MMDB_BYTES {
        return Err(ApiError::payload_too_large(format!(
            "MMDB exceeds {} bytes",
            MAX_MMDB_BYTES
        )));
    }
    if body.is_empty() {
        return Err(ApiError::validation(vec![ConfigError {
            path: format!("/mmdb_sets/{name}/file"),
            code: "invalid_mmdb",
            message: "uploaded file is empty".to_string(),
        }]));
    }

    let bytes = Vec::from(body);
    let name_for_validate = name.clone();
    let (bytes, sha256) = tokio::task::spawn_blocking(move || {
        match std::panic::catch_unwind(|| Reader::from_source(bytes.as_slice()).map(|_| ())) {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                return Err(ApiError::validation(vec![ConfigError {
                    path: format!("/mmdb_sets/{name_for_validate}/file"),
                    code: "invalid_mmdb",
                    message: error.to_string(),
                }]));
            }
            Err(_) => {
                return Err(ApiError::validation(vec![ConfigError {
                    path: format!("/mmdb_sets/{name_for_validate}/file"),
                    code: "invalid_mmdb",
                    message: "corrupt MMDB metadata".to_string(),
                }]));
            }
        }
        let sha256 = format!("{:x}", Sha256::digest(&bytes));
        Ok((bytes, sha256))
    })
    .await
    .map_err(ApiError::internal)??;

    let data_dir = state.app.data_dir.clone();
    let name_for_write = name.clone();
    let (revision, (meta, used)) = apply_tx(&state, expected, move |tx| {
        let (file, _path) = store_file(&data_dir, &sha256, &bytes)?;
        let meta = MmdbMeta {
            name: name_for_write.clone(),
            file,
            sha256,
            size: bytes.len() as i64,
            uploaded_at: jiff::Timestamp::now().to_string(),
        };
        tx.upsert_mmdb(&meta)?;
        let used = used_by(&tx.rules()?, &name_for_write);
        Ok((meta, used))
    })
    .await?;

    Ok(revision_response(
        revision,
        StatusCode::OK,
        json!({"revision": revision, "mmdb_set": mmdb_json(meta, used)}),
    ))
}

pub async fn delete(
    State(state): State<Arc<AdminState>>,
    PathParam(name): PathParam<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let expected = expected_revision(&headers)?;
    let (revision, ()) = apply_tx(&state, expected, move |tx| {
        if !tx.mmdb_sets()?.iter().any(|meta| meta.name == name) {
            return Err(ApiError::not_found(format!("MMDB set '{name}' not found")));
        }
        let used = used_by(&tx.rules()?, &name);
        if !used.is_empty() {
            return Err(ApiError::conflict_with(
                format!("MMDB set '{name}' is used by GeoIp rules"),
                json!({"used_by": used}),
            ));
        }
        if !tx.delete_mmdb(&name)? {
            return Err(ApiError::not_found(format!("MMDB set '{name}' not found")));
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

pub async fn download(
    State(state): State<Arc<AdminState>>,
    PathParam(name): PathParam<String>,
) -> Result<Response, ApiError> {
    let lookup_name = name.clone();
    let (revision, meta) = read_tx(&state, move |rx| {
        let revision = rx.revision()?;
        let meta = rx
            .mmdb_set(&lookup_name)?
            .ok_or_else(|| ApiError::not_found(format!("MMDB set '{lookup_name}' not found")))?;
        Ok((revision, meta))
    })
    .await?;
    let path = mmdb_path(&state.app.data_dir, &meta.file);
    let bytes = tokio::fs::read(&path).await.map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            ApiError::not_found(format!("MMDB set '{name}' not found"))
        } else {
            ApiError::internal(format!("read {}: {error}", path.display()))
        }
    })?;
    let mut response = bytes.into_response();
    insert_revision_headers(response.headers_mut(), revision);
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{name}.mmdb\""))
            .map_err(ApiError::internal)?,
    );
    Ok(response)
}

fn store_file(
    data_dir: &FsPath,
    sha256: &str,
    bytes: &[u8],
) -> Result<(String, PathBuf), ApiError> {
    let dir = data_dir.join("mmdb");
    create_private_dir(&dir)
        .map_err(|error| ApiError::internal(format!("create {}: {error}", dir.display())))?;
    let target = dir.join(format!("{sha256}.mmdb"));
    if !target.exists() {
        let temp = dir.join(format!(
            ".tmp-upload-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        if let Err(error) = fs::write(&temp, bytes) {
            let _ = fs::remove_file(&temp);
            return Err(ApiError::internal(format!(
                "write {}: {error}",
                temp.display()
            )));
        }
        if let Err(error) = set_private_file_permissions(&temp) {
            let _ = fs::remove_file(&temp);
            return Err(ApiError::internal(format!(
                "set permissions on {}: {error}",
                temp.display()
            )));
        }
        if let Err(error) = fs::rename(&temp, &target) {
            let _ = fs::remove_file(&temp);
            return Err(ApiError::internal(format!(
                "rename to {}: {error}",
                target.display()
            )));
        }
    }
    Ok((format!("mmdb/{sha256}.mmdb"), target))
}

fn mmdb_path(data_dir: &FsPath, file: &str) -> PathBuf {
    let path = FsPath::new(file);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        data_dir.join(path)
    }
}

fn mmdb_json(meta: MmdbMeta, used_by: Vec<String>) -> Value {
    json!({
        "name": meta.name,
        "sha256": meta.sha256,
        "size": meta.size,
        "uploaded_at": meta.uploaded_at,
        "used_by": used_by,
    })
}

fn used_by(rules: &[RuleRecord], name: &str) -> Vec<String> {
    rules
        .iter()
        .filter_map(|rule| {
            let config: DynamicRuleConfig = serde_json::from_str(&rule.config).ok()?;
            match config {
                DynamicRuleConfig::GeoIp { mmdb, .. } if mmdb == name => Some(rule.id.clone()),
                _ => None,
            }
        })
        .collect()
}

fn validate_name(name: &str) -> Result<(), ApiError> {
    if !is_valid_set_name(name) {
        return Err(ApiError::bad_request(
            "MMDB set name must be 1-128 chars of [A-Za-z0-9._-]",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use axum::body::{Body, to_bytes};
    use axum::http::{Method, Request, StatusCode, header};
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

    async fn upload(
        app: axum::Router,
        name: &str,
        content_type: &str,
        bytes: Vec<u8>,
    ) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/v1/mmdb-sets/{name}/upload"))
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(bytes))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value)
    }

    #[tokio::test]
    async fn invalid_uploads_are_rejected_before_writing() {
        let (dir, state) = admin_state();
        let app = router(state).unwrap();

        let (status, body) =
            upload(app.clone(), "geo", "text/plain", b"not an mmdb".to_vec()).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{body}");

        let (status, body) = upload(
            app.clone(),
            "geo",
            "application/octet-stream",
            b"not an mmdb".to_vec(),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(body["errors"][0]["code"], "invalid_mmdb");
        assert!(!dir.path().join("mmdb").exists());

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/mmdb-sets/missing/download")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/api/v1/mmdb-sets/missing")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn empty_list_starts_at_revision_zero() {
        let (_dir, state) = admin_state();
        let app = router(state).unwrap();
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/mmdb-sets")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["revision"], 0);
        assert!(body["mmdb_sets"].as_array().unwrap().is_empty());
    }

    fn mmdb_str(out: &mut Vec<u8>, s: &str) {
        assert!(s.len() < 29);
        out.push((2u8 << 5) | (s.len() as u8));
        out.extend_from_slice(s.as_bytes());
    }

    fn mmdb_u16(out: &mut Vec<u8>, value: u16) {
        let bytes = value.to_be_bytes();
        let trimmed = if value == 0 {
            &[][..]
        } else if bytes[0] == 0 {
            &bytes[1..]
        } else {
            &bytes[..]
        };
        out.push((5u8 << 5) | (trimmed.len() as u8));
        out.extend_from_slice(trimmed);
    }

    fn mmdb_u32(out: &mut Vec<u8>, value: u32) {
        let bytes = value.to_be_bytes();
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        let trimmed = &bytes[start..];
        out.push((6u8 << 5) | (trimmed.len() as u8));
        out.extend_from_slice(trimmed);
    }

    fn mmdb_u64(out: &mut Vec<u8>, value: u64) {
        let bytes = value.to_be_bytes();
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        let trimmed = &bytes[start..];
        out.push(trimmed.len() as u8);
        out.push(2); // extended type 9 (uint64) -> 9 - 7 = 2
        out.extend_from_slice(trimmed);
    }

    fn minimal_mmdb(tag: &str) -> Vec<u8> {
        let mut buf = Vec::new();
        // 1-node search tree (24-bit records), both branches pointing to leaf 1.
        buf.extend_from_slice(&[0, 0, 1, 0, 0, 1]);
        // 16-byte data section separator.
        buf.extend_from_slice(&[0u8; 16]);
        // Metadata marker.
        buf.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        // Metadata map with 9 entries (type 7 = map).
        buf.push((7u8 << 5) | 9);
        mmdb_str(&mut buf, "binary_format_major_version");
        mmdb_u16(&mut buf, 2);
        mmdb_str(&mut buf, "binary_format_minor_version");
        mmdb_u16(&mut buf, 0);
        mmdb_str(&mut buf, "build_epoch");
        mmdb_u64(&mut buf, 1);
        mmdb_str(&mut buf, "database_type");
        mmdb_str(&mut buf, "GeoLite2-Country");
        mmdb_str(&mut buf, "description");
        buf.push((7u8 << 5) | 1);
        mmdb_str(&mut buf, "en");
        mmdb_str(&mut buf, tag);
        mmdb_str(&mut buf, "ip_version");
        mmdb_u16(&mut buf, 4);
        mmdb_str(&mut buf, "languages");
        buf.push(1);
        buf.push(4); // extended type 11 (array) -> 11 - 7 = 4
        mmdb_str(&mut buf, "en");
        mmdb_str(&mut buf, "node_count");
        mmdb_u32(&mut buf, 1);
        mmdb_str(&mut buf, "record_size");
        mmdb_u16(&mut buf, 24);
        buf
    }

    #[tokio::test]
    async fn upload_replaces_and_deletes_orphan_mmdb_files() {
        let (dir, state) = admin_state();
        let app = router(state).unwrap();

        let (status, first) = upload(
            app.clone(),
            "geo",
            "application/octet-stream",
            minimal_mmdb("v1"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{first}");
        let sha1 = first["mmdb_set"]["sha256"].as_str().unwrap().to_string();
        let path1 = dir.path().join("mmdb").join(format!("{sha1}.mmdb"));
        assert!(path1.is_file());

        let (status, second) = upload(
            app.clone(),
            "geo",
            "application/octet-stream",
            minimal_mmdb("v2"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{second}");
        let sha2 = second["mmdb_set"]["sha256"].as_str().unwrap().to_string();
        let path2 = dir.path().join("mmdb").join(format!("{sha2}.mmdb"));
        assert_ne!(sha1, sha2);
        assert!(!path1.is_file(), "old MMDB should be cleaned up");
        assert!(path2.is_file());

        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/api/v1/mmdb-sets/geo")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(!path2.is_file(), "deleted MMDB should be cleaned up");
    }
}

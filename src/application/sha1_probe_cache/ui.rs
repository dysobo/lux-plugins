//! Axum Admin Workbench UI router for `org.lux.sha1-probe-cache` served under `/ui` (ADR-057/062).

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path as AxumPath, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post, put},
};
use serde::Deserialize;
use serde_json::json;

use super::{
    Sha1ProbeCacheService,
    types::{PluginSettings, UpsertNodeRequest, normalize_sha1_40},
};

const WORKBENCH_HTML: &str = include_str!("workbench.html");

pub fn build_ui_router(service: Arc<Sha1ProbeCacheService>) -> Router {
    Router::new()
        .route("/", get(serve_workbench_html))
        .route("/api/bootstrap", get(api_bootstrap))
        .route("/api/events", get(api_events))
        .route("/api/settings", put(api_update_settings))
        .route("/api/nodes", post(api_upsert_node))
        .route("/api/nodes/{id}", delete(api_delete_node))
        .route("/api/nodes/test", post(api_test_node))
        .route("/api/tools/lookup", post(api_manual_lookup))
        .route("/api/tools/flush-queue", post(api_flush_queue))
        .route("/api/tools/purge-local", post(api_purge_local))
        .with_state(service)
}

async fn serve_workbench_html(headers: HeaderMap) -> Response {
    let ui_base = headers
        .get("x-lux-plugin-ui-base")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| s.starts_with('/') && !s.contains(['"', '<', '>', '\r', '\n']))
        .unwrap_or("");
    let meta_tag = format!(r#"<meta name="lux-ui-base" content="{ui_base}">"#);
    let html = WORKBENCH_HTML.replace("<!--LUX_UI_BASE_META-->", &meta_tag);
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        Html(html),
    )
        .into_response()
}

fn api_error(status: StatusCode, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({ "error": { "message": message.into() } })),
    )
        .into_response()
}

async fn api_bootstrap(State(service): State<Arc<Sha1ProbeCacheService>>) -> Response {
    let snapshot = service.bootstrap().await;
    (StatusCode::OK, Json(snapshot)).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EventsQuery {
    #[serde(default)]
    outcome: Option<String>,
    #[serde(default)]
    limit: Option<i64>,
}

async fn api_events(
    State(service): State<Arc<Sha1ProbeCacheService>>,
    Query(query): Query<EventsQuery>,
) -> Response {
    let events = service
        .store()
        .list_events(query.outcome.as_deref(), query.limit.unwrap_or(100))
        .await;
    (StatusCode::OK, Json(json!({ "events": events }))).into_response()
}

async fn api_update_settings(
    State(service): State<Arc<Sha1ProbeCacheService>>,
    Json(settings): Json<PluginSettings>,
) -> Response {
    match service.store().save_settings(&settings).await {
        Ok(()) => {
            let saved = service.store().load_settings().await;
            (StatusCode::OK, Json(json!({ "settings": saved }))).into_response()
        }
        Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, err),
    }
}

async fn api_upsert_node(
    State(service): State<Arc<Sha1ProbeCacheService>>,
    Json(req): Json<UpsertNodeRequest>,
) -> Response {
    match service.upsert_extra_node(req).await {
        Ok(node) => (StatusCode::OK, Json(json!({ "node": node }))).into_response(),
        Err(err) => api_error(StatusCode::BAD_REQUEST, err),
    }
}

async fn api_delete_node(
    State(service): State<Arc<Sha1ProbeCacheService>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    match service.store().delete_extra_node(&id).await {
        Ok(true) => (StatusCode::OK, Json(json!({ "deleted": true }))).into_response(),
        Ok(false) => api_error(StatusCode::NOT_FOUND, "未找到指定节点"),
        Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, err),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestNodeBody {
    node_id: String,
}

async fn api_test_node(
    State(service): State<Arc<Sha1ProbeCacheService>>,
    Json(body): Json<TestNodeBody>,
) -> Response {
    let result = service.test_node(body.node_id.trim()).await;
    (StatusCode::OK, Json(result)).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ManualLookupBody {
    sha1: String,
    #[serde(default)]
    file_size: Option<i64>,
    #[serde(default)]
    skip_local: bool,
}

async fn api_manual_lookup(
    State(service): State<Arc<Sha1ProbeCacheService>>,
    Json(body): Json<ManualLookupBody>,
) -> Response {
    let Some(sha1) = normalize_sha1_40(&body.sha1) else {
        return api_error(StatusCode::BAD_REQUEST, "请输入合法的 40 位十六进制 SHA1");
    };
    let outcome = service
        .lookup_sha1(&sha1, body.file_size, body.skip_local)
        .await;
    (StatusCode::OK, Json(outcome)).into_response()
}

async fn api_flush_queue(State(service): State<Arc<Sha1ProbeCacheService>>) -> Response {
    let summary = service.flush_upload_queue_once().await;
    (StatusCode::OK, Json(summary)).into_response()
}

async fn api_purge_local(State(service): State<Arc<Sha1ProbeCacheService>>) -> Response {
    match service.store().purge_local().await {
        Ok(removed) => (StatusCode::OK, Json(json!({ "removed": removed }))).into_response(),
        Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, err),
    }
}

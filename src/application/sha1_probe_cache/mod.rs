//! Core service & RPC dispatcher for `org.lux.sha1-probe-cache` (ADR-062).

pub mod host_client;
pub mod hub_client;
pub mod store;
pub mod types;
pub mod ui;

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

use serde_json::{Value, json};

use crate::application::plugin_protocol::{PluginRequest, PluginResponse};

use self::{
    host_client::HostProbeGateway,
    hub_client::CloudHubClient,
    store::ProbeCacheStore,
    types::{
        CacheStatsSnapshot, CacheTier, ExtraHexPoolNode, ExtraHexPoolNodeView, FlushSummary,
        HOST_HEXPOOL_NODE_ID, HostHexPoolStatus, MEDIA_PROBE_CACHE_MISS_CODE,
        MediaProbeReportRequest, MediaProbeRequest, MediaProbeRpcResult, NodeTestResult, PLUGIN_ID,
        PLUGIN_VERSION, PluginSettings, ProbeEventRecord, UpsertNodeRequest, mask_url,
        normalize_http_base_url, normalize_sha1_40,
    },
};

pub struct Sha1ProbeCacheService {
    store: ProbeCacheStore,
    hub: CloudHubClient,
    config_path: Option<PathBuf>,
}

#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapSnapshot {
    pub plugin_id: String,
    pub plugin_version: String,
    pub settings: PluginSettings,
    pub stats: CacheStatsSnapshot,
    pub host_status: HostHexPoolStatus,
    pub host_circuit_failures: u32,
    pub host_circuit_open_until: Option<i64>,
    pub extra_nodes: Vec<ExtraHexPoolNodeView>,
    pub recent_events: Vec<ProbeEventRecord>,
}

#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManualLookupOutcome {
    pub hit: bool,
    pub tier: Option<String>,
    pub source: Option<String>,
    pub latency_ms: u64,
    pub media: Option<MediaProbeRpcResult>,
    pub detail: Option<String>,
}

impl Sha1ProbeCacheService {
    pub async fn open(
        state_dir: &Path,
        host: Arc<dyn HostProbeGateway>,
        config_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        let store = ProbeCacheStore::open(state_dir).await?;
        store
            .sync_from_host_config_file(config_path.as_deref())
            .await;
        let hub = CloudHubClient::new(host)?;
        Ok(Self {
            store,
            hub,
            config_path,
        })
    }

    pub async fn open_in_memory(host: Arc<dyn HostProbeGateway>) -> Result<Self, String> {
        let store = ProbeCacheStore::open_in_memory().await?;
        let hub = CloudHubClient::new(host)?;
        Ok(Self {
            store,
            hub,
            config_path: None,
        })
    }

    pub fn store(&self) -> &ProbeCacheStore {
        &self.store
    }

    pub fn hub(&self) -> &CloudHubClient {
        &self.hub
    }

    pub async fn handle_rpc(&self, req: PluginRequest) -> PluginResponse {
        match req.method.as_str() {
            "plugin.hello" => PluginResponse::ok(
                req.id,
                json!({
                    "id": PLUGIN_ID,
                    "name": "SHA1 媒体信息缓存",
                    "version": PLUGIN_VERSION,
                    "apiVersion": 3,
                    "capabilities": ["media.probe", "media.probe.report", "ui.panel"]
                }),
            ),
            "plugin.health" => {
                let stats = self.store.stats_snapshot().await;
                let host_status = self.hub.host_status().await;
                PluginResponse::ok(
                    req.id,
                    json!({
                        "status": "ok",
                        "plugin_id": PLUGIN_ID,
                        "version": PLUGIN_VERSION,
                        "l1Entries": stats.l1_entries,
                        "uploadQueueDepth": stats.upload_queue_depth,
                        "hostHexPoolAvailable": host_status.available,
                        "hostHexPoolConfigured": host_status.configured
                    }),
                )
            }
            "plugin.config_changed" => {
                self.store
                    .sync_from_host_config_file(self.config_path.as_deref())
                    .await;
                PluginResponse::ok(req.id, json!({ "ok": true }))
            }
            "plugin.shutdown" => PluginResponse::ok(req.id, json!({ "accepted": true })),
            "media.probe" => self.handle_media_probe(req.id, req.params).await,
            "media.probe.report" => self.handle_media_probe_report(req.id, req.params).await,
            other => PluginResponse::error(
                req.id,
                "PLUGIN_UNSUPPORTED_METHOD",
                format!("unsupported method: {other}"),
            ),
        }
    }

    async fn handle_media_probe(&self, req_id: String, params: Value) -> PluginResponse {
        let started = Instant::now();
        let request: MediaProbeRequest = match serde_json::from_value(params) {
            Ok(parsed) => parsed,
            Err(err) => {
                return PluginResponse::error(
                    req_id,
                    "INVALID_PARAMS",
                    format!("invalid media.probe params: {err}"),
                );
            }
        };
        let Some(sha1) = request.sha1.as_deref().and_then(normalize_sha1_40) else {
            self.store.record_miss();
            return PluginResponse::error(
                req_id,
                MEDIA_PROBE_CACHE_MISS_CODE,
                "missing or invalid 40-char sha1 hint",
            );
        };

        let outcome = self.lookup_sha1(&sha1, request.file_size, false).await;
        let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        if let Some(media) = outcome.media {
            let result_val = match serde_json::to_value(&media) {
                Ok(val) => val,
                Err(err) => {
                    return PluginResponse::error(req_id, "INTERNAL_ERROR", err.to_string());
                }
            };
            let source_label = outcome.source.as_deref().unwrap_or("cache");
            self.store
                .record_event(
                    if request.cache_only {
                        "probe_cache_only"
                    } else {
                        "probe"
                    },
                    &sha1,
                    request.file_size,
                    "hit",
                    source_label,
                    latency_ms,
                    outcome.tier.as_deref(),
                    Some(&media),
                )
                .await;
            PluginResponse::ok(req_id, result_val)
        } else {
            self.store.record_miss();
            self.store
                .record_event(
                    if request.cache_only {
                        "probe_cache_only"
                    } else {
                        "probe"
                    },
                    &sha1,
                    request.file_size,
                    "miss",
                    "none",
                    latency_ms,
                    outcome.detail.as_deref(),
                    None,
                )
                .await;
            PluginResponse::error(
                req_id,
                MEDIA_PROBE_CACHE_MISS_CODE,
                "sha1 media metadata cache miss",
            )
        }
    }

    async fn handle_media_probe_report(&self, req_id: String, params: Value) -> PluginResponse {
        let started = Instant::now();
        let request: MediaProbeReportRequest = match serde_json::from_value(params) {
            Ok(parsed) => parsed,
            Err(err) => {
                return PluginResponse::error(
                    req_id,
                    "INVALID_PARAMS",
                    format!("invalid media.probe.report params: {err}"),
                );
            }
        };
        let Some(sha1) = normalize_sha1_40(&request.sha1) else {
            return PluginResponse::error(
                req_id,
                "INVALID_PARAMS",
                "sha1 must be a 40-char hex string",
            );
        };
        if request.file_size <= 0 {
            return PluginResponse::error(req_id, "INVALID_PARAMS", "fileSize must be positive");
        }
        let Some(media) = request.media.sanitized() else {
            return PluginResponse::error(
                req_id,
                "INVALID_PARAMS",
                "media must contain non-empty streams and positive durationTicks",
            );
        };

        self.store.record_report_received();
        if let Err(err) = self
            .store
            .put_local(&sha1, request.file_size, &media, "local_report", 0, 1)
            .await
        {
            return PluginResponse::error(req_id, "STORAGE_ERROR", err);
        }

        let settings = self.store.load_settings().await;
        let mut queued_for_upload = false;
        if settings.allow_cloud_submit {
            let probed_by = request
                .probed_by
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .unwrap_or("lux-container-probe/1");
            if self
                .store
                .enqueue_upload(&sha1, request.file_size, &media, probed_by)
                .await
                .is_ok()
            {
                queued_for_upload = true;
            }
        }
        let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.store
            .record_event(
                "report",
                &sha1,
                Some(request.file_size),
                "report",
                if queued_for_upload {
                    "local+queue"
                } else {
                    "local_only"
                },
                latency_ms,
                None,
                Some(&media),
            )
            .await;

        PluginResponse::ok(
            req_id,
            json!({
                "ok": true,
                "queuedForUpload": queued_for_upload
            }),
        )
    }

    /// Executes L0 -> L1 -> L2 lookup (optionally bypassing L0/L1 for cloud diagnostics).
    pub async fn lookup_sha1(
        &self,
        sha1: &str,
        file_size: Option<i64>,
        skip_local: bool,
    ) -> ManualLookupOutcome {
        let started = Instant::now();
        if !skip_local && let Some((tier, record)) = self.store.get_local(sha1).await {
            let mut media = record.media;
            media.thumbnail_jpeg_base64 = None;
            let tier_label = match tier {
                CacheTier::L0 => "L0",
                CacheTier::L1 => "L1",
                CacheTier::L2 => "L2",
            };
            return ManualLookupOutcome {
                hit: true,
                tier: Some(tier_label.to_owned()),
                source: Some(format!("{tier_label}:{}", record.source)),
                latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                media: Some(media),
                detail: None,
            };
        }

        let settings = self.store.load_settings().await;
        let extra_nodes = self.store.list_extra_nodes().await;
        if let Some(hit) = self
            .hub
            .lookup(sha1, file_size, &settings, &extra_nodes)
            .await
        {
            self.store.record_l2_hit();
            let source_tag = format!("cloud:{}", hit.node_name);
            let _ = self
                .store
                .put_local(
                    sha1,
                    hit.file_size,
                    &hit.media,
                    &source_tag,
                    hit.quality_score,
                    hit.verified_count,
                )
                .await;
            return ManualLookupOutcome {
                hit: true,
                tier: Some("L2".to_owned()),
                source: Some(source_tag),
                latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                media: Some(hit.media),
                detail: Some(format!(
                    "quality={} verified={}",
                    hit.quality_score, hit.verified_count
                )),
            };
        }

        ManualLookupOutcome {
            hit: false,
            tier: None,
            source: None,
            latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            media: None,
            detail: Some("L0/L1/L2 均未命中".to_owned()),
        }
    }

    pub async fn flush_upload_queue_once(&self) -> FlushSummary {
        let settings = self.store.load_settings().await;
        if !settings.allow_cloud_submit {
            let remaining = self.store.upload_queue_depth().await;
            return FlushSummary {
                remaining,
                skipped_reason: Some("云端回传开关已关闭".to_owned()),
                ..Default::default()
            };
        }
        let rows = self.store.list_due_uploads(20).await;
        if rows.is_empty() {
            let remaining = self.store.upload_queue_depth().await;
            return FlushSummary {
                remaining,
                ..Default::default()
            };
        }
        let extra_nodes = self.store.list_extra_nodes().await;
        let outcome = self.hub.submit_batch(&rows, &settings, &extra_nodes).await;
        let attempted = rows.len();
        if outcome.attempted_nodes == 0 {
            let remaining = self.store.upload_queue_depth().await;
            return FlushSummary {
                attempted,
                remaining,
                skipped_reason: Some("当前没有可用的可写云端节点".to_owned()),
                ..Default::default()
            };
        }
        if outcome.uploaded_any {
            let sha1s: Vec<String> = rows.iter().map(|r| r.sha1.clone()).collect();
            self.store.mark_upload_succeeded(&sha1s).await;
            self.store.record_upload_result(attempted as u64, 0);
            let remaining = self.store.upload_queue_depth().await;
            FlushSummary {
                attempted,
                succeeded: attempted,
                failed: 0,
                remaining,
                skipped_reason: None,
            }
        } else {
            let err_msg = outcome
                .last_error
                .unwrap_or_else(|| "cloud submit failed".to_owned());
            self.store.mark_upload_failed(&rows, &err_msg).await;
            self.store.record_upload_result(0, attempted as u64);
            let remaining = self.store.upload_queue_depth().await;
            FlushSummary {
                attempted,
                succeeded: 0,
                failed: attempted,
                remaining,
                skipped_reason: Some(err_msg),
            }
        }
    }

    pub async fn bootstrap(&self) -> BootstrapSnapshot {
        let settings = self.store.load_settings().await;
        let stats = self.store.stats_snapshot().await;
        let host_status = self.hub.host_status().await;
        let (host_circuit_failures, host_circuit_open_until) =
            self.hub.circuit_snapshot(HOST_HEXPOOL_NODE_ID);
        let extra_nodes = self
            .store
            .list_extra_nodes()
            .await
            .into_iter()
            .map(|node| {
                let (consecutive_failures, circuit_open_until) =
                    self.hub.circuit_snapshot(&node.id);
                ExtraHexPoolNodeView {
                    id: node.id,
                    name: node.name,
                    base_url_masked: mask_url(&node.base_url),
                    token_configured: !node.token.trim().is_empty(),
                    enabled: node.enabled,
                    allow_submit: node.allow_submit,
                    priority: node.priority,
                    consecutive_failures,
                    circuit_open_until,
                }
            })
            .collect();
        let recent_events = self.store.list_events(None, 50).await;
        BootstrapSnapshot {
            plugin_id: PLUGIN_ID.to_owned(),
            plugin_version: PLUGIN_VERSION.to_owned(),
            settings,
            stats,
            host_status,
            host_circuit_failures,
            host_circuit_open_until,
            extra_nodes,
            recent_events,
        }
    }

    pub async fn upsert_extra_node(
        &self,
        req: UpsertNodeRequest,
    ) -> Result<ExtraHexPoolNodeView, String> {
        let name = req.name.trim();
        if name.is_empty() || name.chars().count() > 64 {
            return Err("节点名称长度需在 1 ~ 64 字符之间".to_owned());
        }
        let base_url = normalize_http_base_url(&req.base_url)?;
        let existing_nodes = self.store.list_extra_nodes().await;
        let id = req
            .id
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty() && *v != HOST_HEXPOOL_NODE_ID)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("ext-{}", uuid::Uuid::new_v4().simple()));
        let token = match req.token.as_deref().map(str::trim) {
            Some(t) if !t.is_empty() => t.to_owned(),
            _ => existing_nodes
                .iter()
                .find(|n| n.id == id)
                .map(|n| n.token.clone())
                .unwrap_or_default(),
        };
        let saved = self
            .store
            .upsert_extra_node(ExtraHexPoolNode {
                id,
                name: name.to_owned(),
                base_url,
                token,
                enabled: req.enabled,
                allow_submit: req.allow_submit,
                priority: req.priority.clamp(1, 999),
            })
            .await?;
        let (consecutive_failures, circuit_open_until) = self.hub.circuit_snapshot(&saved.id);
        Ok(ExtraHexPoolNodeView {
            id: saved.id,
            name: saved.name,
            base_url_masked: mask_url(&saved.base_url),
            token_configured: !saved.token.trim().is_empty(),
            enabled: saved.enabled,
            allow_submit: saved.allow_submit,
            priority: saved.priority,
            consecutive_failures,
            circuit_open_until,
        })
    }

    pub async fn test_node(&self, target_id: &str) -> NodeTestResult {
        let extra_nodes = self.store.list_extra_nodes().await;
        self.hub.test_node(target_id, &extra_nodes).await
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use async_trait::async_trait;
    use axum::{
        Json, Router,
        extract::Query,
        http::{HeaderMap, StatusCode},
        routing::{get, post},
    };
    use serde_json::{Value, json};
    use tower::ServiceExt as _;

    use super::{
        Sha1ProbeCacheService,
        host_client::{HostProbeGateway, HostRpcCallError},
        types::{
            CloudStrategy, HOST_HEXPOOL_NODE_ID, HostHexPoolLookupResult, HostHexPoolStats,
            HostHexPoolStatus, HostHexPoolSubmitItem, HostHexPoolSubmitResult,
            MEDIA_PROBE_CACHE_MISS_CODE, MediaProbeRpcResult, MediaProbeRpcStream,
            MediaProbeRpcStreamType, PluginSettings, UpsertNodeRequest,
        },
        ui::build_ui_router,
    };
    use crate::application::plugin_protocol::PluginRequest;

    fn sample_media() -> MediaProbeRpcResult {
        let mut details = BTreeMap::new();
        details.insert("width".to_owned(), json!(3840));
        details.insert("height".to_owned(), json!(2160));
        MediaProbeRpcResult {
            container: Some("matroska".to_owned()),
            source_size: Some(8_000_000_000),
            duration_ticks: Some(72_000_000_000),
            bitrate: Some(18_500_000),
            streams: vec![MediaProbeRpcStream {
                stream_index: 0,
                stream_type: MediaProbeRpcStreamType::Video,
                codec: Some("hevc".to_owned()),
                language: None,
                title: None,
                is_default: true,
                is_forced: false,
                details,
            }],
            thumbnail_jpeg_base64: None,
        }
    }

    struct MockHostGateway {
        status: Result<HostHexPoolStatus, HostRpcCallError>,
        lookup_hit: Option<MediaProbeRpcResult>,
        lookup_delay_ms: u64,
        submit_count: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl HostProbeGateway for MockHostGateway {
        async fn hexpool_probe_status(&self) -> Result<HostHexPoolStatus, HostRpcCallError> {
            self.status.clone()
        }

        async fn hexpool_probe_stats(&self) -> Result<HostHexPoolStats, HostRpcCallError> {
            Ok(HostHexPoolStats {
                total_entries: 500,
                verified_entries: 220,
                total_hits: 9000,
                unique_contributors: 14,
                updated_at: Some("2026-01-01T00:00:00Z".to_owned()),
                latency_ms: Some(12),
            })
        }

        async fn hexpool_probe_lookup(
            &self,
            _sha1: &str,
            file_size: Option<i64>,
            _timeout: Duration,
        ) -> Result<HostHexPoolLookupResult, HostRpcCallError> {
            if self.lookup_delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(self.lookup_delay_ms)).await;
            }
            if let Some(media) = self.lookup_hit.clone() {
                Ok(HostHexPoolLookupResult {
                    hit: true,
                    media: Some(media),
                    file_size,
                    quality_score: Some(880),
                    verified_count: Some(4),
                    updated_at: Some("2026-01-01T00:00:00Z".to_owned()),
                })
            } else {
                Ok(HostHexPoolLookupResult {
                    hit: false,
                    ..Default::default()
                })
            }
        }

        async fn hexpool_probe_submit(
            &self,
            items: Vec<HostHexPoolSubmitItem>,
            _timeout: Duration,
        ) -> Result<HostHexPoolSubmitResult, HostRpcCallError> {
            self.submit_count.fetch_add(items.len(), Ordering::SeqCst);
            Ok(HostHexPoolSubmitResult {
                accepted: items.len() as i64,
                ..Default::default()
            })
        }
    }

    #[tokio::test]
    async fn l2_host_hit_promotes_to_l0_and_l1_and_report_flushes_to_host_hexpool() {
        let submit_count = Arc::new(AtomicUsize::new(0));
        let host = Arc::new(MockHostGateway {
            status: Ok(HostHexPoolStatus {
                available: true,
                configured: true,
                pool_url_masked: Some("https://pool.example.com".to_owned()),
                node_id: Some("node-1".to_owned()),
                node_name: Some("home-nas".to_owned()),
                approval_status: Some("approved".to_owned()),
                can_lookup: true,
                can_submit: true,
                error: None,
            }),
            lookup_hit: Some(sample_media()),
            lookup_delay_ms: 0,
            submit_count: Arc::clone(&submit_count),
        });
        let svc = Sha1ProbeCacheService::open_in_memory(host)
            .await
            .expect("service");
        let sha1_hit = "0123456789abcdef0123456789abcdef01234567";

        // 1. First probe hits L2 (HOST_HEXPOOL) and caches into L0/L1.
        let r1 = svc
            .handle_rpc(PluginRequest::new(
                "1",
                "media.probe",
                json!({ "url": "", "sha1": sha1_hit, "fileSize": 8_000_000_000_i64, "cacheOnly": true }),
            ))
            .await;
        assert!(r1.error.is_none());
        let stats1 = svc.store().stats_snapshot().await;
        assert_eq!(stats1.l2_hits, 1);
        assert_eq!(stats1.l1_entries, 1);

        // 2. Second probe hits L0 directly.
        let r2 = svc
            .handle_rpc(PluginRequest::new(
                "2",
                "media.probe",
                json!({ "url": "", "sha1": sha1_hit, "cacheOnly": true }),
            ))
            .await;
        assert!(r2.error.is_none());
        let stats2 = svc.store().stats_snapshot().await;
        assert_eq!(stats2.l0_hits, 1);

        // 3. Report a newly probed file and verify upload queue flushes to Host HexPool.
        let sha1_new = "fedcba9876543210fedcba9876543210fedcba98";
        let report_resp = svc
            .handle_rpc(PluginRequest::new(
                "3",
                "media.probe.report",
                json!({
                    "sha1": sha1_new,
                    "fileSize": 4096,
                    "media": sample_media(),
                    "probedBy": "lux-container-probe/1"
                }),
            ))
            .await;
        assert!(report_resp.error.is_none());
        assert_eq!(svc.store().upload_queue_depth().await, 1);

        let flush = svc.flush_upload_queue_once().await;
        assert_eq!(flush.succeeded, 1);
        assert_eq!(flush.remaining, 0);
        assert_eq!(submit_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn pure_lux_host_unavailable_falls_back_to_external_node_and_ui_masks_tokens() {
        let sha1_ext = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let ext_submits = Arc::new(AtomicUsize::new(0));
        let ext_submits_clone = Arc::clone(&ext_submits);
        let app = Router::new()
            .route(
                "/hexpool/v1/ffprobe/lookup",
                get(move |headers: HeaderMap, Query(q): Query<std::collections::HashMap<String, String>>| async move {
                    if headers.get("authorization").and_then(|v| v.to_str().ok())
                        != Some("Bearer ext-secret")
                    {
                        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "unauthorized"})));
                    }
                    if q.get("sha1").map(String::as_str) == Some(sha1_ext) {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "hit": true,
                                "sha1": sha1_ext,
                                "file_size": 12345,
                                "quality_score": 760,
                                "verified_count": 2,
                                "media": sample_media()
                            })),
                        )
                    } else {
                        (StatusCode::NOT_FOUND, Json(json!({"hit": false})))
                    }
                }),
            )
            .route(
                "/hexpool/v1/ffprobe/stats",
                get(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "total_entries": 77,
                            "verified_entries": 33,
                            "total_hits": 444,
                            "unique_contributors": 5
                        })),
                    )
                }),
            )
            .route(
                "/hexpool/v1/ffprobe/submit",
                post(move |Json(body): Json<Value>| {
                    let counter = Arc::clone(&ext_submits_clone);
                    async move {
                        let n = body["items"].as_array().map_or(0, Vec::len);
                        counter.fetch_add(n, Ordering::SeqCst);
                        (StatusCode::OK, Json(json!({"accepted": n})))
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // Pure Lux host returns HostUnavailable.
        let host = Arc::new(MockHostGateway {
            status: Err(HostRpcCallError::HostUnavailable(
                "no embedded hexgate".to_owned(),
            )),
            lookup_hit: None,
            lookup_delay_ms: 0,
            submit_count: Arc::new(AtomicUsize::new(0)),
        });
        let svc = Arc::new(
            Sha1ProbeCacheService::open_in_memory(host)
                .await
                .expect("service"),
        );

        let added = svc
            .upsert_extra_node(UpsertNodeRequest {
                id: None,
                name: "外部共享节点".to_owned(),
                base_url: format!("http://{addr}"),
                token: Some("ext-secret".to_owned()),
                enabled: true,
                allow_submit: true,
                priority: 10,
            })
            .await
            .expect("add node");
        assert!(added.token_configured);
        assert!(!added.base_url_masked.contains("ext-secret"));

        // Lookup hits external node even when host HexPool is unavailable.
        let hit_resp = svc
            .handle_rpc(PluginRequest::new(
                "ext-1",
                "media.probe",
                json!({ "url": "", "sha1": sha1_ext, "cacheOnly": true }),
            ))
            .await;
        assert!(hit_resp.error.is_none());

        // Missing SHA1 returns MEDIA_PROBE_CACHE_MISS.
        let miss_resp = svc
            .handle_rpc(PluginRequest::new(
                "ext-2",
                "media.probe",
                json!({ "url": "", "sha1": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", "cacheOnly": true }),
            ))
            .await;
        assert_eq!(
            miss_resp.error.as_ref().map(|e| e.code.as_str()),
            Some(MEDIA_PROBE_CACHE_MISS_CODE)
        );

        // Connectivity test against external node succeeds.
        let test_res = svc.test_node(&added.id).await;
        assert!(test_res.ok);
        assert_eq!(test_res.stats.as_ref().map(|s| s.total_entries), Some(77));

        // Report + flush submits to external node.
        svc.store()
            .save_settings(&PluginSettings {
                strategy: CloudStrategy::Fallback,
                ..Default::default()
            })
            .await
            .expect("save settings");
        let _ = svc
            .handle_rpc(PluginRequest::new(
                "ext-3",
                "media.probe.report",
                json!({
                    "sha1": "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
                    "fileSize": 8192,
                    "media": sample_media()
                }),
            ))
            .await;
        let flush = svc.flush_upload_queue_once().await;
        assert_eq!(flush.succeeded, 1);
        assert_eq!(ext_submits.load(Ordering::SeqCst), 1);

        // UI router bootstrap endpoint returns masked nodes and never leaks token.
        let ui = build_ui_router(Arc::clone(&svc));
        let resp = ui
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/bootstrap")
                    .body(axum::body::Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = http_body_util::BodyExt::collect(resp.into_body())
            .await
            .expect("body")
            .to_bytes();
        let body_str = String::from_utf8_lossy(&body_bytes);
        assert!(!body_str.contains("ext-secret"));
        assert!(body_str.contains(HOST_HEXPOOL_NODE_ID) || body_str.contains("外部共享节点"));

        server.abort();
    }
}

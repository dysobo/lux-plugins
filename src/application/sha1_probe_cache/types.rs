//! Shared types, wire DTOs, and validation helpers for `org.lux.sha1-probe-cache`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PLUGIN_ID: &str = "org.lux.sha1-probe-cache";
pub const PLUGIN_VERSION: &str = "0.1.0";
pub const MEDIA_PROBE_CACHE_MISS_CODE: &str = "MEDIA_PROBE_CACHE_MISS";
pub const HOST_HEXPOOL_NODE_ID: &str = "HOST_HEXPOOL";
pub const DEFAULT_L0_CAPACITY: usize = 4096;
pub const DEFAULT_CLOUD_TIMEOUT_MS: u64 = 2000;
pub const MIN_CLOUD_TIMEOUT_MS: u64 = 500;
pub const MAX_CLOUD_TIMEOUT_MS: u64 = 5000;

/// Normalizes a strict 40-character hexadecimal SHA-1 digest to uppercase.
pub fn normalize_sha1_40(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() != 40 || !trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(trimmed.to_ascii_uppercase())
}

/// Validates and normalizes an external HexPool node base URL (`http://` or `https://`).
pub fn normalize_http_base_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("节点地址不能为空".to_owned());
    }
    let parsed = url::Url::parse(trimmed).map_err(|_| "节点地址格式无效".to_owned())?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err("仅支持 http:// 或 https:// 协议".to_owned());
    }
    if parsed.host_str().is_none() {
        return Err("节点地址缺少主机名".to_owned());
    }
    Ok(trimmed.to_owned())
}

/// Masks a URL down to `scheme://host[:port]` so paths, queries, and credentials never leak.
pub fn mask_url(raw: &str) -> String {
    let Ok(parsed) = url::Url::parse(raw.trim()) else {
        return String::new();
    };
    let Some(host) = parsed.host_str() else {
        return String::new();
    };
    let host_part = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    match parsed.port() {
        Some(port) => format!("{}://{host_part}:{port}", parsed.scheme()),
        None => format!("{}://{host_part}", parsed.scheme()),
    }
}

/// Canonical Lux `media.probe` RPC result payload.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaProbeRpcResult {
    pub container: Option<String>,
    pub source_size: Option<i64>,
    pub duration_ticks: Option<i64>,
    pub bitrate: Option<i64>,
    pub streams: Vec<MediaProbeRpcStream>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail_jpeg_base64: Option<String>,
}

impl MediaProbeRpcResult {
    /// Ensures thumbnails are stripped and payload obeys basic sanity bounds.
    pub fn sanitized(mut self) -> Option<Self> {
        self.thumbnail_jpeg_base64 = None;
        if self.streams.is_empty() || self.streams.len() > 128 {
            return None;
        }
        if self.duration_ticks.is_none_or(|ticks| ticks <= 0) {
            return None;
        }
        Some(self)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaProbeRpcStream {
    pub stream_index: i64,
    pub stream_type: MediaProbeRpcStreamType,
    pub codec: Option<String>,
    pub language: Option<String>,
    pub title: Option<String>,
    pub is_default: bool,
    pub is_forced: bool,
    #[serde(default)]
    pub details: BTreeMap<String, Value>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MediaProbeRpcStreamType {
    Video,
    Audio,
    Subtitle,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaProbeRequest {
    #[serde(default)]
    pub url: String,
    #[serde(default = "default_true")]
    pub include_media_info: bool,
    #[serde(default)]
    pub include_thumbnail: bool,
    #[serde(default)]
    pub cache_only: bool,
    #[serde(default)]
    pub sha1: Option<String>,
    #[serde(default)]
    pub file_size: Option<i64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaProbeReportRequest {
    pub sha1: String,
    pub file_size: i64,
    pub media: MediaProbeRpcResult,
    #[serde(default)]
    pub probed_by: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CloudStrategy {
    #[default]
    Race,
    Fallback,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginSettings {
    #[serde(default)]
    pub strategy: CloudStrategy,
    #[serde(default = "default_true")]
    pub use_host_hexpool: bool,
    #[serde(default = "default_true")]
    pub allow_host_submit: bool,
    #[serde(default = "default_true")]
    pub allow_cloud_submit: bool,
    #[serde(default = "default_cloud_timeout_ms")]
    pub cloud_timeout_ms: u64,
}

impl Default for PluginSettings {
    fn default() -> Self {
        Self {
            strategy: CloudStrategy::Race,
            use_host_hexpool: true,
            allow_host_submit: true,
            allow_cloud_submit: true,
            cloud_timeout_ms: DEFAULT_CLOUD_TIMEOUT_MS,
        }
    }
}

impl PluginSettings {
    pub fn clamped_timeout_ms(&self) -> u64 {
        self.cloud_timeout_ms
            .clamp(MIN_CLOUD_TIMEOUT_MS, MAX_CLOUD_TIMEOUT_MS)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtraHexPoolNode {
    pub id: String,
    pub name: String,
    pub base_url: String,
    pub token: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub allow_submit: bool,
    #[serde(default = "default_priority")]
    pub priority: i32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtraHexPoolNodeView {
    pub id: String,
    pub name: String,
    pub base_url_masked: String,
    pub token_configured: bool,
    pub enabled: bool,
    pub allow_submit: bool,
    pub priority: i32,
    pub consecutive_failures: u32,
    pub circuit_open_until: Option<i64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertNodeRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    pub base_url: String,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub allow_submit: bool,
    #[serde(default = "default_priority")]
    pub priority: i32,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostHexPoolStatus {
    pub available: bool,
    pub configured: bool,
    #[serde(default)]
    pub pool_url_masked: Option<String>,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub node_name: Option<String>,
    #[serde(default)]
    pub approval_status: Option<String>,
    pub can_lookup: bool,
    pub can_submit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostHexPoolStats {
    #[serde(default)]
    pub total_entries: i64,
    #[serde(default)]
    pub verified_entries: i64,
    #[serde(default)]
    pub total_hits: i64,
    #[serde(default)]
    pub unique_contributors: i64,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub latency_ms: Option<u64>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostHexPoolLookupResult {
    #[serde(default)]
    pub hit: bool,
    #[serde(default)]
    pub media: Option<MediaProbeRpcResult>,
    #[serde(default)]
    pub file_size: Option<i64>,
    #[serde(default)]
    pub quality_score: Option<i32>,
    #[serde(default)]
    pub verified_count: Option<i32>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostHexPoolSubmitItem {
    pub sha1: String,
    pub file_size: i64,
    pub media: MediaProbeRpcResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probed_by: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostHexPoolSubmitDetail {
    pub sha1: String,
    pub status: String,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostHexPoolSubmitResult {
    #[serde(default)]
    pub accepted: i64,
    #[serde(default)]
    pub upgraded: i64,
    #[serde(default)]
    pub corroborated: i64,
    #[serde(default)]
    pub ignored: i64,
    #[serde(default)]
    pub rejected: i64,
    #[serde(default)]
    pub details: Vec<HostHexPoolSubmitDetail>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CacheTier {
    L0,
    L1,
    L2,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CachedMediaRecord {
    pub sha1: String,
    pub file_size: i64,
    pub media: MediaProbeRpcResult,
    pub source: String,
    pub quality_score: i32,
    pub verified_count: i32,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudLookupHit {
    pub node_id: String,
    pub node_name: String,
    pub file_size: i64,
    pub media: MediaProbeRpcResult,
    pub quality_score: i32,
    pub verified_count: i32,
    pub latency_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeEventRecord {
    pub id: i64,
    pub ts: i64,
    pub event_type: String,
    pub sha1: String,
    pub file_size: Option<i64>,
    pub outcome: String,
    pub source: String,
    pub latency_ms: u64,
    pub detail: Option<String>,
    pub media: Option<MediaProbeRpcResult>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheStatsSnapshot {
    pub l0_entries: usize,
    pub l0_capacity: usize,
    pub l1_entries: i64,
    pub upload_queue_depth: i64,
    pub l0_hits: u64,
    pub l1_hits: u64,
    pub l2_hits: u64,
    pub misses: u64,
    pub reports_received: u64,
    pub uploads_succeeded: u64,
    pub uploads_failed: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeTestResult {
    pub node_id: String,
    pub ok: bool,
    pub latency_ms: u64,
    pub stats: Option<HostHexPoolStats>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlushSummary {
    pub attempted: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub remaining: i64,
    pub skipped_reason: Option<String>,
}

#[derive(Clone, Debug)]
pub struct PendingUploadRow {
    pub sha1: String,
    pub file_size: i64,
    pub media: MediaProbeRpcResult,
    pub probed_by: String,
    pub attempts: i64,
}

fn default_true() -> bool {
    true
}

fn default_cloud_timeout_ms() -> u64 {
    DEFAULT_CLOUD_TIMEOUT_MS
}

fn default_priority() -> i32 {
    10
}

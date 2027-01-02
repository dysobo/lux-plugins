//! Multi-node L2 cloud scheduler (Host HexPool proxy + custom external HexPool nodes) with
//! race/fallback lookup, circuit breaker, and async batch submit.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use tokio::task::JoinSet;

use super::{
    host_client::{HostProbeGateway, HostRpcCallError},
    store::now_unix_secs,
    types::{
        CloudLookupHit, CloudStrategy, ExtraHexPoolNode, HOST_HEXPOOL_NODE_ID, HostHexPoolStats,
        HostHexPoolStatus, HostHexPoolSubmitItem, MediaProbeRpcResult, NodeTestResult,
        PendingUploadRow, PluginSettings,
    },
};

const CIRCUIT_FAILURE_THRESHOLD: u32 = 5;
const CIRCUIT_COOLDOWN_SECS: i64 = 60;

#[derive(Clone, Debug, Default)]
struct CircuitState {
    consecutive_failures: u32,
    open_until: Option<i64>,
}

#[derive(Clone)]
pub struct CloudHubClient {
    http: reqwest::Client,
    host: Arc<dyn HostProbeGateway>,
    circuits: Arc<Mutex<HashMap<String, CircuitState>>>,
}

#[derive(Clone, Debug)]
enum LookupTarget {
    HostHexPool,
    External(ExtraHexPoolNode),
}

impl LookupTarget {
    fn id(&self) -> &str {
        match self {
            Self::HostHexPool => HOST_HEXPOOL_NODE_ID,
            Self::External(node) => &node.id,
        }
    }

    fn name(&self) -> &str {
        match self {
            Self::HostHexPool => "宿主 HexPool",
            Self::External(node) => &node.name,
        }
    }
}

#[derive(serde::Deserialize)]
struct ExternalLookupWire {
    #[serde(default)]
    hit: bool,
    #[serde(default)]
    file_size: Option<i64>,
    #[serde(default)]
    media: Option<MediaProbeRpcResult>,
    #[serde(default)]
    quality_score: Option<i32>,
    #[serde(default)]
    verified_count: Option<i32>,
}

#[derive(serde::Deserialize)]
struct ExternalStatsWire {
    #[serde(default)]
    total_entries: i64,
    #[serde(default)]
    verified_entries: i64,
    #[serde(default)]
    total_hits: i64,
    #[serde(default)]
    unique_contributors: i64,
    #[serde(default)]
    updated_at: Option<String>,
}

#[derive(serde::Serialize)]
struct ExternalSubmitItemWire<'a> {
    sha1: &'a str,
    file_size: i64,
    media: &'a MediaProbeRpcResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    probed_by: Option<&'a str>,
}

#[derive(serde::Serialize)]
struct ExternalSubmitWire<'a> {
    schema_version: i32,
    items: Vec<ExternalSubmitItemWire<'a>>,
}

#[derive(Clone, Debug, Default)]
pub struct BatchSubmitOutcome {
    pub uploaded_any: bool,
    pub attempted_nodes: usize,
    pub succeeded_nodes: usize,
    pub last_error: Option<String>,
}

impl CloudHubClient {
    pub fn new(host: Arc<dyn HostProbeGateway>) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(5))
            .user_agent("lux-sha1-probe-cache/0.1")
            .build()
            .map_err(|err| format!("failed to build cloud HTTP client: {err}"))?;
        Ok(Self {
            http,
            host,
            circuits: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub async fn host_status(&self) -> HostHexPoolStatus {
        match self.host.hexpool_probe_status().await {
            Ok(status) => status,
            Err(HostRpcCallError::HostUnavailable(msg)) => HostHexPoolStatus {
                available: false,
                configured: false,
                error: Some(msg),
                ..Default::default()
            },
            Err(HostRpcCallError::PermissionDenied(msg)) => HostHexPoolStatus {
                available: false,
                configured: false,
                error: Some(format!("缺少宿主权限 hexpool.probe.proxy: {msg}")),
                ..Default::default()
            },
            Err(err) => HostHexPoolStatus {
                available: false,
                configured: false,
                error: Some(err.message().to_owned()),
                ..Default::default()
            },
        }
    }

    pub fn is_circuit_open(&self, node_id: &str) -> bool {
        let now = now_unix_secs();
        self.circuits
            .lock()
            .ok()
            .and_then(|guard| guard.get(node_id).and_then(|st| st.open_until))
            .is_some_and(|until| until > now)
    }

    pub fn circuit_snapshot(&self, node_id: &str) -> (u32, Option<i64>) {
        let now = now_unix_secs();
        self.circuits
            .lock()
            .ok()
            .and_then(|guard| guard.get(node_id).cloned())
            .map(|st| {
                let open_until = st.open_until.filter(|&until| until > now);
                (st.consecutive_failures, open_until)
            })
            .unwrap_or((0, None))
    }

    fn record_node_success(&self, node_id: &str) {
        if let Ok(mut guard) = self.circuits.lock() {
            guard.insert(node_id.to_owned(), CircuitState::default());
        }
    }

    fn record_node_failure(&self, node_id: &str) {
        if let Ok(mut guard) = self.circuits.lock() {
            let entry = guard.entry(node_id.to_owned()).or_default();
            entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
            if entry.consecutive_failures >= CIRCUIT_FAILURE_THRESHOLD {
                entry.open_until = Some(now_unix_secs() + CIRCUIT_COOLDOWN_SECS);
            }
        }
    }

    pub async fn lookup(
        &self,
        sha1: &str,
        file_size: Option<i64>,
        settings: &PluginSettings,
        extra_nodes: &[ExtraHexPoolNode],
    ) -> Option<CloudLookupHit> {
        let timeout = Duration::from_millis(settings.clamped_timeout_ms());
        let mut targets: Vec<LookupTarget> = Vec::new();

        if settings.use_host_hexpool && !self.is_circuit_open(HOST_HEXPOOL_NODE_ID) {
            let host_status = self.host_status().await;
            if host_status.available && host_status.can_lookup {
                targets.push(LookupTarget::HostHexPool);
            }
        }
        for node in extra_nodes {
            if node.enabled && !self.is_circuit_open(&node.id) {
                targets.push(LookupTarget::External(node.clone()));
            }
        }
        if targets.is_empty() {
            return None;
        }

        match settings.strategy {
            CloudStrategy::Race if targets.len() > 1 => {
                let mut set = JoinSet::new();
                for target in targets {
                    let hub = self.clone();
                    let sha1_owned = sha1.to_owned();
                    set.spawn(async move {
                        hub.lookup_single(&target, &sha1_owned, file_size, timeout)
                            .await
                    });
                }
                while let Some(joined) = set.join_next().await {
                    if let Ok(Some(hit)) = joined {
                        set.abort_all();
                        return Some(hit);
                    }
                }
                None
            }
            _ => {
                for target in targets {
                    if let Some(hit) = self.lookup_single(&target, sha1, file_size, timeout).await {
                        return Some(hit);
                    }
                }
                None
            }
        }
    }

    async fn lookup_single(
        &self,
        target: &LookupTarget,
        sha1: &str,
        file_size: Option<i64>,
        timeout: Duration,
    ) -> Option<CloudLookupHit> {
        let started = Instant::now();
        match target {
            LookupTarget::HostHexPool => {
                match self
                    .host
                    .hexpool_probe_lookup(sha1, file_size, timeout)
                    .await
                {
                    Ok(res) => {
                        self.record_node_success(target.id());
                        if !res.hit {
                            return None;
                        }
                        let media = res.media?.sanitized()?;
                        Some(CloudLookupHit {
                            node_id: target.id().to_owned(),
                            node_name: target.name().to_owned(),
                            file_size: res
                                .file_size
                                .or(file_size)
                                .or(media.source_size)
                                .unwrap_or(0),
                            media,
                            quality_score: res.quality_score.unwrap_or(0),
                            verified_count: res.verified_count.unwrap_or(1),
                            latency_ms: u64::try_from(started.elapsed().as_millis())
                                .unwrap_or(u64::MAX),
                        })
                    }
                    Err(
                        HostRpcCallError::NotConfigured(_) | HostRpcCallError::HostUnavailable(_),
                    ) => None,
                    Err(_) => {
                        self.record_node_failure(target.id());
                        None
                    }
                }
            }
            LookupTarget::External(node) => {
                let mut url = format!(
                    "{}/hexpool/v1/ffprobe/lookup?sha1={sha1}",
                    node.base_url.trim_end_matches('/')
                );
                if let Some(size) = file_size.filter(|&v| v > 0) {
                    url.push_str(&format!("&size={size}"));
                }
                let mut req = self.http.get(url).timeout(timeout);
                if !node.token.trim().is_empty() {
                    req = req.bearer_auth(node.token.trim());
                }
                let resp = match req.send().await {
                    Ok(r) => r,
                    Err(_) => {
                        self.record_node_failure(&node.id);
                        return None;
                    }
                };
                if resp.status() == reqwest::StatusCode::NOT_FOUND {
                    self.record_node_success(&node.id);
                    return None;
                }
                if !resp.status().is_success() {
                    self.record_node_failure(&node.id);
                    return None;
                }
                let wire: ExternalLookupWire = match resp.json().await {
                    Ok(parsed) => parsed,
                    Err(_) => {
                        self.record_node_failure(&node.id);
                        return None;
                    }
                };
                self.record_node_success(&node.id);
                if !wire.hit {
                    return None;
                }
                let media = wire.media?.sanitized()?;
                Some(CloudLookupHit {
                    node_id: node.id.clone(),
                    node_name: node.name.clone(),
                    file_size: wire
                        .file_size
                        .or(file_size)
                        .or(media.source_size)
                        .unwrap_or(0),
                    media,
                    quality_score: wire.quality_score.unwrap_or(0),
                    verified_count: wire.verified_count.unwrap_or(1),
                    latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                })
            }
        }
    }

    pub async fn submit_batch(
        &self,
        rows: &[PendingUploadRow],
        settings: &PluginSettings,
        extra_nodes: &[ExtraHexPoolNode],
    ) -> BatchSubmitOutcome {
        let mut outcome = BatchSubmitOutcome::default();
        if rows.is_empty() || !settings.allow_cloud_submit {
            return outcome;
        }
        let timeout = Duration::from_secs(5);

        if settings.use_host_hexpool
            && settings.allow_host_submit
            && !self.is_circuit_open(HOST_HEXPOOL_NODE_ID)
        {
            let status = self.host_status().await;
            if status.available && status.can_submit {
                outcome.attempted_nodes += 1;
                let items: Vec<HostHexPoolSubmitItem> = rows
                    .iter()
                    .map(|row| HostHexPoolSubmitItem {
                        sha1: row.sha1.clone(),
                        file_size: row.file_size,
                        media: row.media.clone(),
                        probed_by: Some(row.probed_by.clone()),
                    })
                    .collect();
                match self.host.hexpool_probe_submit(items, timeout).await {
                    Ok(_) => {
                        self.record_node_success(HOST_HEXPOOL_NODE_ID);
                        outcome.succeeded_nodes += 1;
                        outcome.uploaded_any = true;
                    }
                    Err(err) => {
                        self.record_node_failure(HOST_HEXPOOL_NODE_ID);
                        outcome.last_error = Some(err.message().to_owned());
                    }
                }
            }
        }

        for node in extra_nodes {
            if !node.enabled || !node.allow_submit || self.is_circuit_open(&node.id) {
                continue;
            }
            outcome.attempted_nodes += 1;
            let url = format!(
                "{}/hexpool/v1/ffprobe/submit",
                node.base_url.trim_end_matches('/')
            );
            let payload = ExternalSubmitWire {
                schema_version: 1,
                items: rows
                    .iter()
                    .map(|row| ExternalSubmitItemWire {
                        sha1: &row.sha1,
                        file_size: row.file_size,
                        media: &row.media,
                        probed_by: Some(&row.probed_by),
                    })
                    .collect(),
            };
            let mut req = self.http.post(url).timeout(timeout).json(&payload);
            if !node.token.trim().is_empty() {
                req = req.bearer_auth(node.token.trim());
            }
            match req.send().await {
                Ok(resp) if resp.status().is_success() => {
                    self.record_node_success(&node.id);
                    outcome.succeeded_nodes += 1;
                    outcome.uploaded_any = true;
                }
                Ok(resp) => {
                    self.record_node_failure(&node.id);
                    outcome.last_error = Some(format!(
                        "node {} returned HTTP {}",
                        node.name,
                        resp.status().as_u16()
                    ));
                }
                Err(err) => {
                    self.record_node_failure(&node.id);
                    outcome.last_error = Some(format!("node {} failed: {err}", node.name));
                }
            }
        }

        outcome
    }

    pub async fn test_node(
        &self,
        target_id: &str,
        extra_nodes: &[ExtraHexPoolNode],
    ) -> NodeTestResult {
        let started = Instant::now();
        if target_id == HOST_HEXPOOL_NODE_ID {
            match self.host.hexpool_probe_stats().await {
                Ok(stats) => {
                    self.record_node_success(HOST_HEXPOOL_NODE_ID);
                    let latency = stats.latency_ms.unwrap_or_else(|| {
                        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
                    });
                    return NodeTestResult {
                        node_id: HOST_HEXPOOL_NODE_ID.to_owned(),
                        ok: true,
                        latency_ms: latency,
                        stats: Some(stats),
                        error: None,
                    };
                }
                Err(err) => {
                    return NodeTestResult {
                        node_id: HOST_HEXPOOL_NODE_ID.to_owned(),
                        ok: false,
                        latency_ms: u64::try_from(started.elapsed().as_millis())
                            .unwrap_or(u64::MAX),
                        stats: None,
                        error: Some(err.message().to_owned()),
                    };
                }
            }
        }

        let Some(node) = extra_nodes.iter().find(|n| n.id == target_id) else {
            return NodeTestResult {
                node_id: target_id.to_owned(),
                ok: false,
                latency_ms: 0,
                stats: None,
                error: Some("未找到指定节点".to_owned()),
            };
        };
        let url = format!(
            "{}/hexpool/v1/ffprobe/stats",
            node.base_url.trim_end_matches('/')
        );
        let mut req = self.http.get(url).timeout(Duration::from_secs(3));
        if !node.token.trim().is_empty() {
            req = req.bearer_auth(node.token.trim());
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => {
                let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                match resp.json::<ExternalStatsWire>().await {
                    Ok(wire) => {
                        self.record_node_success(&node.id);
                        NodeTestResult {
                            node_id: node.id.clone(),
                            ok: true,
                            latency_ms,
                            stats: Some(HostHexPoolStats {
                                total_entries: wire.total_entries,
                                verified_entries: wire.verified_entries,
                                total_hits: wire.total_hits,
                                unique_contributors: wire.unique_contributors,
                                updated_at: wire.updated_at,
                                latency_ms: Some(latency_ms),
                            }),
                            error: None,
                        }
                    }
                    Err(err) => NodeTestResult {
                        node_id: node.id.clone(),
                        ok: false,
                        latency_ms,
                        stats: None,
                        error: Some(format!("响应解析失败: {err}")),
                    },
                }
            }
            Ok(resp) => NodeTestResult {
                node_id: node.id.clone(),
                ok: false,
                latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                stats: None,
                error: Some(format!("HTTP {}", resp.status().as_u16())),
            },
            Err(err) => NodeTestResult {
                node_id: node.id.clone(),
                ok: false,
                latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                stats: None,
                error: Some(err.to_string()),
            },
        }
    }
}

//! L0 in-memory LRU + L1 SQLite cache store (`--state-dir/probe_cache.db`) for
//! `org.lux.sha1-probe-cache`.

use std::{
    collections::HashMap,
    path::Path,
    str::FromStr,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};

use super::types::{
    CacheStatsSnapshot, CacheTier, CachedMediaRecord, CloudStrategy, DEFAULT_L0_CAPACITY,
    ExtraHexPoolNode, MediaProbeRpcResult, PendingUploadRow, PluginSettings, ProbeEventRecord,
};

const MAX_STORED_EVENTS: i64 = 500;
const MAX_UPLOAD_ATTEMPTS: i64 = 5;
const SETTINGS_KV_KEY: &str = "settings";
const EXTRA_NODES_KV_KEY: &str = "extra_nodes";

#[derive(Default)]
struct L0Cache {
    capacity: usize,
    clock: u64,
    entries: HashMap<String, (u64, CachedMediaRecord)>,
}

impl L0Cache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(64),
            clock: 0,
            entries: HashMap::new(),
        }
    }

    fn get(&mut self, sha1: &str) -> Option<CachedMediaRecord> {
        self.clock = self.clock.wrapping_add(1);
        let tick = self.clock;
        let entry = self.entries.get_mut(sha1)?;
        entry.0 = tick;
        Some(entry.1.clone())
    }

    fn put(&mut self, record: CachedMediaRecord) {
        self.clock = self.clock.wrapping_add(1);
        let tick = self.clock;
        if self.entries.len() >= self.capacity
            && !self.entries.contains_key(&record.sha1)
            && let Some(evict_key) = self
                .entries
                .iter()
                .min_by_key(|(_, (last_used, _))| *last_used)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&evict_key);
        }
        self.entries.insert(record.sha1.clone(), (tick, record));
    }

    fn clear(&mut self) {
        self.entries.clear();
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

pub struct ProbeCacheStore {
    pool: SqlitePool,
    l0: Mutex<L0Cache>,
    l0_hits: AtomicU64,
    l1_hits: AtomicU64,
    l2_hits: AtomicU64,
    misses: AtomicU64,
    reports_received: AtomicU64,
    uploads_succeeded: AtomicU64,
    uploads_failed: AtomicU64,
}

impl ProbeCacheStore {
    pub async fn open(state_dir: &Path) -> Result<Self, String> {
        std::fs::create_dir_all(state_dir)
            .map_err(|err| format!("failed to create plugin state dir: {err}"))?;
        let db_path = state_dir.join("probe_cache.db");
        let options = SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await
            .map_err(|err| format!("failed to open probe_cache.db: {err}"))?;
        Self::init_with_pool(pool, DEFAULT_L0_CAPACITY).await
    }

    pub async fn open_in_memory() -> Result<Self, String> {
        let options = SqliteConnectOptions::from_str("sqlite::memory:")
            .map_err(|err| err.to_string())?
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .map_err(|err| format!("failed to open in-memory sqlite: {err}"))?;
        Self::init_with_pool(pool, DEFAULT_L0_CAPACITY).await
    }

    async fn init_with_pool(pool: SqlitePool, l0_capacity: usize) -> Result<Self, String> {
        for ddl in [
            r#"CREATE TABLE IF NOT EXISTS probe_cache (
                sha1 TEXT PRIMARY KEY,
                file_size INTEGER NOT NULL,
                media_json TEXT NOT NULL,
                source TEXT NOT NULL,
                quality_score INTEGER NOT NULL DEFAULT 0,
                verified_count INTEGER NOT NULL DEFAULT 0,
                hit_count INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            )"#,
            r#"CREATE TABLE IF NOT EXISTS upload_queue (
                sha1 TEXT PRIMARY KEY,
                file_size INTEGER NOT NULL,
                media_json TEXT NOT NULL,
                probed_by TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                next_retry_at INTEGER NOT NULL,
                last_error TEXT,
                created_at INTEGER NOT NULL
            )"#,
            r#"CREATE INDEX IF NOT EXISTS idx_upload_queue_retry ON upload_queue (next_retry_at)"#,
            r#"CREATE TABLE IF NOT EXISTS probe_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                sha1 TEXT NOT NULL,
                file_size INTEGER,
                outcome TEXT NOT NULL,
                source TEXT NOT NULL,
                latency_ms INTEGER NOT NULL,
                detail TEXT,
                media_json TEXT
            )"#,
            r#"CREATE TABLE IF NOT EXISTS plugin_kv (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            )"#,
        ] {
            sqlx::query(ddl)
                .execute(&pool)
                .await
                .map_err(|err| format!("failed to initialize probe_cache schema: {err}"))?;
        }
        Ok(Self {
            pool,
            l0: Mutex::new(L0Cache::new(l0_capacity)),
            l0_hits: AtomicU64::new(0),
            l1_hits: AtomicU64::new(0),
            l2_hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            reports_received: AtomicU64::new(0),
            uploads_succeeded: AtomicU64::new(0),
            uploads_failed: AtomicU64::new(0),
        })
    }

    pub fn record_l2_hit(&self) {
        self.l2_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_miss(&self) {
        self.misses.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_report_received(&self) {
        self.reports_received.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_upload_result(&self, succeeded: u64, failed: u64) {
        if succeeded > 0 {
            self.uploads_succeeded
                .fetch_add(succeeded, Ordering::Relaxed);
        }
        if failed > 0 {
            self.uploads_failed.fetch_add(failed, Ordering::Relaxed);
        }
    }

    pub async fn get_local(&self, sha1: &str) -> Option<(CacheTier, CachedMediaRecord)> {
        if let Ok(mut guard) = self.l0.lock()
            && let Some(record) = guard.get(sha1)
        {
            self.l0_hits.fetch_add(1, Ordering::Relaxed);
            return Some((CacheTier::L0, record));
        }

        let row = sqlx::query(
            "SELECT sha1, file_size, media_json, source, quality_score, verified_count, updated_at
             FROM probe_cache WHERE sha1 = ?1",
        )
        .bind(sha1)
        .fetch_optional(&self.pool)
        .await
        .ok()??;

        let media_json: String = row.try_get("media_json").ok()?;
        let media: MediaProbeRpcResult = serde_json::from_str(&media_json).ok()?;
        let record = CachedMediaRecord {
            sha1: row.try_get("sha1").ok()?,
            file_size: row.try_get("file_size").ok()?,
            media,
            source: row.try_get("source").ok()?,
            quality_score: row.try_get("quality_score").ok().unwrap_or(0),
            verified_count: row.try_get("verified_count").ok().unwrap_or(0),
            updated_at: row.try_get("updated_at").ok().unwrap_or(0),
        };
        let _ = sqlx::query("UPDATE probe_cache SET hit_count = hit_count + 1 WHERE sha1 = ?1")
            .bind(sha1)
            .execute(&self.pool)
            .await;
        if let Ok(mut guard) = self.l0.lock() {
            guard.put(record.clone());
        }
        self.l1_hits.fetch_add(1, Ordering::Relaxed);
        Some((CacheTier::L1, record))
    }

    pub async fn put_local(
        &self,
        sha1: &str,
        file_size: i64,
        media: &MediaProbeRpcResult,
        source: &str,
        quality_score: i32,
        verified_count: i32,
    ) -> Result<(), String> {
        let now = now_unix_secs();
        let media_json = serde_json::to_string(media).map_err(|err| err.to_string())?;
        sqlx::query(
            r#"INSERT INTO probe_cache
                (sha1, file_size, media_json, source, quality_score, verified_count, hit_count, created_at, updated_at)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?7)
               ON CONFLICT(sha1) DO UPDATE SET
                file_size = excluded.file_size,
                media_json = excluded.media_json,
                source = excluded.source,
                quality_score = MAX(probe_cache.quality_score, excluded.quality_score),
                verified_count = MAX(probe_cache.verified_count, excluded.verified_count),
                updated_at = excluded.updated_at"#,
        )
        .bind(sha1)
        .bind(file_size)
        .bind(&media_json)
        .bind(source)
        .bind(quality_score)
        .bind(verified_count)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|err| format!("failed to persist probe_cache entry: {err}"))?;

        if let Ok(mut guard) = self.l0.lock() {
            guard.put(CachedMediaRecord {
                sha1: sha1.to_owned(),
                file_size,
                media: media.clone(),
                source: source.to_owned(),
                quality_score,
                verified_count,
                updated_at: now,
            });
        }
        Ok(())
    }

    pub async fn purge_local(&self) -> Result<u64, String> {
        if let Ok(mut guard) = self.l0.lock() {
            guard.clear();
        }
        let res = sqlx::query("DELETE FROM probe_cache")
            .execute(&self.pool)
            .await
            .map_err(|err| format!("failed to purge local cache: {err}"))?;
        Ok(res.rows_affected())
    }

    pub async fn enqueue_upload(
        &self,
        sha1: &str,
        file_size: i64,
        media: &MediaProbeRpcResult,
        probed_by: &str,
    ) -> Result<(), String> {
        let now = now_unix_secs();
        let media_json = serde_json::to_string(media).map_err(|err| err.to_string())?;
        sqlx::query(
            r#"INSERT INTO upload_queue
                (sha1, file_size, media_json, probed_by, attempts, next_retry_at, last_error, created_at)
               VALUES (?1, ?2, ?3, ?4, 0, ?5, NULL, ?5)
               ON CONFLICT(sha1) DO UPDATE SET
                file_size = excluded.file_size,
                media_json = excluded.media_json,
                probed_by = excluded.probed_by,
                next_retry_at = excluded.next_retry_at"#,
        )
        .bind(sha1)
        .bind(file_size)
        .bind(&media_json)
        .bind(probed_by)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|err| format!("failed to enqueue upload item: {err}"))?;
        Ok(())
    }

    pub async fn list_due_uploads(&self, limit: i64) -> Vec<PendingUploadRow> {
        let now = now_unix_secs();
        let rows = sqlx::query(
            "SELECT sha1, file_size, media_json, probed_by, attempts
             FROM upload_queue
             WHERE next_retry_at <= ?1
             ORDER BY created_at ASC
             LIMIT ?2",
        )
        .bind(now)
        .bind(limit.clamp(1, 50))
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();

        let mut items = Vec::with_capacity(rows.len());
        for row in rows {
            let Ok(sha1) = row.try_get::<String, _>("sha1") else {
                continue;
            };
            let Ok(file_size) = row.try_get::<i64, _>("file_size") else {
                continue;
            };
            let Ok(media_json) = row.try_get::<String, _>("media_json") else {
                continue;
            };
            let Ok(media) = serde_json::from_str::<MediaProbeRpcResult>(&media_json) else {
                continue;
            };
            let probed_by = row
                .try_get::<String, _>("probed_by")
                .unwrap_or_else(|_| "lux-container-probe/1".to_owned());
            let attempts = row.try_get::<i64, _>("attempts").unwrap_or(0);
            items.push(PendingUploadRow {
                sha1,
                file_size,
                media,
                probed_by,
                attempts,
            });
        }
        items
    }

    pub async fn mark_upload_succeeded(&self, sha1s: &[String]) {
        for sha1 in sha1s {
            let _ = sqlx::query("DELETE FROM upload_queue WHERE sha1 = ?1")
                .bind(sha1)
                .execute(&self.pool)
                .await;
        }
    }

    pub async fn mark_upload_failed(&self, rows: &[PendingUploadRow], error: &str) {
        let now = now_unix_secs();
        let truncated_err: String = error.chars().take(240).collect();
        for row in rows {
            let next_attempts = row.attempts + 1;
            if next_attempts >= MAX_UPLOAD_ATTEMPTS {
                let _ = sqlx::query("DELETE FROM upload_queue WHERE sha1 = ?1")
                    .bind(&row.sha1)
                    .execute(&self.pool)
                    .await;
            } else {
                let delay = match next_attempts {
                    1 => 30,
                    2 => 120,
                    3 => 600,
                    _ => 1800,
                };
                let _ = sqlx::query(
                    "UPDATE upload_queue
                     SET attempts = ?1, next_retry_at = ?2, last_error = ?3
                     WHERE sha1 = ?4",
                )
                .bind(next_attempts)
                .bind(now + delay)
                .bind(&truncated_err)
                .bind(&row.sha1)
                .execute(&self.pool)
                .await;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn record_event(
        &self,
        event_type: &str,
        sha1: &str,
        file_size: Option<i64>,
        outcome: &str,
        source: &str,
        latency_ms: u64,
        detail: Option<&str>,
        media: Option<&MediaProbeRpcResult>,
    ) {
        let now = now_unix_secs();
        let media_json = media.and_then(|m| serde_json::to_string(m).ok());
        let _ = sqlx::query(
            r#"INSERT INTO probe_events
                (ts, event_type, sha1, file_size, outcome, source, latency_ms, detail, media_json)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"#,
        )
        .bind(now)
        .bind(event_type)
        .bind(sha1)
        .bind(file_size)
        .bind(outcome)
        .bind(source)
        .bind(i64::try_from(latency_ms).unwrap_or(i64::MAX))
        .bind(detail)
        .bind(media_json)
        .execute(&self.pool)
        .await;

        let _ = sqlx::query(
            "DELETE FROM probe_events
             WHERE id NOT IN (SELECT id FROM probe_events ORDER BY id DESC LIMIT ?1)",
        )
        .bind(MAX_STORED_EVENTS)
        .execute(&self.pool)
        .await;
    }

    pub async fn list_events(
        &self,
        outcome_filter: Option<&str>,
        limit: i64,
    ) -> Vec<ProbeEventRecord> {
        let clamped = limit.clamp(1, 200);
        let rows = if let Some(filter) = outcome_filter
            .map(str::trim)
            .filter(|v| !v.is_empty() && *v != "all")
        {
            sqlx::query(
                "SELECT id, ts, event_type, sha1, file_size, outcome, source, latency_ms, detail, media_json
                 FROM probe_events
                 WHERE outcome = ?1
                 ORDER BY id DESC
                 LIMIT ?2",
            )
            .bind(filter)
            .bind(clamped)
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default()
        } else {
            sqlx::query(
                "SELECT id, ts, event_type, sha1, file_size, outcome, source, latency_ms, detail, media_json
                 FROM probe_events
                 ORDER BY id DESC
                 LIMIT ?1",
            )
            .bind(clamped)
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default()
        };

        rows.into_iter()
            .filter_map(|row| {
                let media_json: Option<String> = row.try_get("media_json").ok().flatten();
                let media = media_json
                    .as_deref()
                    .and_then(|raw| serde_json::from_str::<MediaProbeRpcResult>(raw).ok());
                Some(ProbeEventRecord {
                    id: row.try_get("id").ok()?,
                    ts: row.try_get("ts").ok()?,
                    event_type: row.try_get("event_type").ok()?,
                    sha1: row.try_get("sha1").ok()?,
                    file_size: row.try_get("file_size").ok().flatten(),
                    outcome: row.try_get("outcome").ok()?,
                    source: row.try_get("source").ok()?,
                    latency_ms: u64::try_from(row.try_get::<i64, _>("latency_ms").unwrap_or(0))
                        .unwrap_or(0),
                    detail: row.try_get("detail").ok().flatten(),
                    media,
                })
            })
            .collect()
    }

    pub async fn load_settings(&self) -> PluginSettings {
        self.kv_get_json::<PluginSettings>(SETTINGS_KV_KEY)
            .await
            .unwrap_or_default()
    }

    pub async fn save_settings(&self, settings: &PluginSettings) -> Result<(), String> {
        let mut clean = settings.clone();
        clean.cloud_timeout_ms = clean.clamped_timeout_ms();
        self.kv_set_json(SETTINGS_KV_KEY, &clean).await
    }

    /// Applies overrides from `LUX_PLUGIN_CONFIG_PATH` if the host persisted manifest config fields.
    pub async fn sync_from_host_config_file(&self, path: Option<&Path>) {
        let Some(path) = path else {
            return;
        };
        let Ok(raw) = std::fs::read_to_string(path) else {
            return;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
            return;
        };
        let Some(obj) = val.as_object() else {
            return;
        };
        let mut settings = self.load_settings().await;
        if let Some(strategy) = obj.get("strategy").and_then(serde_json::Value::as_str) {
            settings.strategy = if strategy.eq_ignore_ascii_case("fallback") {
                CloudStrategy::Fallback
            } else {
                CloudStrategy::Race
            };
        }
        if let Some(use_host) = obj
            .get("useHostHexPool")
            .and_then(serde_json::Value::as_bool)
        {
            settings.use_host_hexpool = use_host;
        }
        if let Some(allow_submit) = obj
            .get("allowCloudSubmit")
            .and_then(serde_json::Value::as_bool)
        {
            settings.allow_cloud_submit = allow_submit;
        }
        if let Some(timeout) = obj
            .get("cloudTimeoutMs")
            .and_then(serde_json::Value::as_u64)
        {
            settings.cloud_timeout_ms = timeout;
        }
        let _ = self.save_settings(&settings).await;
    }

    pub async fn list_extra_nodes(&self) -> Vec<ExtraHexPoolNode> {
        let mut nodes = self
            .kv_get_json::<Vec<ExtraHexPoolNode>>(EXTRA_NODES_KV_KEY)
            .await
            .unwrap_or_default();
        nodes.sort_by_key(|n| (n.priority, n.name.clone()));
        nodes
    }

    pub async fn upsert_extra_node(
        &self,
        node: ExtraHexPoolNode,
    ) -> Result<ExtraHexPoolNode, String> {
        let mut nodes = self.list_extra_nodes().await;
        if let Some(existing) = nodes.iter_mut().find(|item| item.id == node.id) {
            *existing = node.clone();
        } else {
            nodes.push(node.clone());
        }
        self.kv_set_json(EXTRA_NODES_KV_KEY, &nodes).await?;
        Ok(node)
    }

    pub async fn delete_extra_node(&self, id: &str) -> Result<bool, String> {
        let mut nodes = self.list_extra_nodes().await;
        let before = nodes.len();
        nodes.retain(|node| node.id != id);
        if nodes.len() == before {
            return Ok(false);
        }
        self.kv_set_json(EXTRA_NODES_KV_KEY, &nodes).await?;
        Ok(true)
    }

    pub async fn upload_queue_depth(&self) -> i64 {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM upload_queue")
            .fetch_one(&self.pool)
            .await
            .unwrap_or(0)
    }

    pub async fn stats_snapshot(&self) -> CacheStatsSnapshot {
        let l1_entries = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM probe_cache")
            .fetch_one(&self.pool)
            .await
            .unwrap_or(0);
        let upload_queue_depth = self.upload_queue_depth().await;
        let (l0_entries, l0_capacity) = self
            .l0
            .lock()
            .map(|guard| (guard.len(), guard.capacity))
            .unwrap_or((0, DEFAULT_L0_CAPACITY));
        CacheStatsSnapshot {
            l0_entries,
            l0_capacity,
            l1_entries,
            upload_queue_depth,
            l0_hits: self.l0_hits.load(Ordering::Relaxed),
            l1_hits: self.l1_hits.load(Ordering::Relaxed),
            l2_hits: self.l2_hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            reports_received: self.reports_received.load(Ordering::Relaxed),
            uploads_succeeded: self.uploads_succeeded.load(Ordering::Relaxed),
            uploads_failed: self.uploads_failed.load(Ordering::Relaxed),
        }
    }

    async fn kv_get_json<T: serde::de::DeserializeOwned>(&self, key: &str) -> Option<T> {
        let raw =
            sqlx::query_scalar::<_, String>("SELECT value_json FROM plugin_kv WHERE key = ?1")
                .bind(key)
                .fetch_optional(&self.pool)
                .await
                .ok()??;
        serde_json::from_str::<T>(&raw).ok()
    }

    async fn kv_set_json<T: serde::Serialize>(&self, key: &str, value: &T) -> Result<(), String> {
        let now = now_unix_secs();
        let raw = serde_json::to_string(value).map_err(|err| err.to_string())?;
        sqlx::query(
            r#"INSERT INTO plugin_kv (key, value_json, updated_at)
               VALUES (?1, ?2, ?3)
               ON CONFLICT(key) DO UPDATE SET
                value_json = excluded.value_json,
                updated_at = excluded.updated_at"#,
        )
        .bind(key)
        .bind(raw)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|err| format!("failed to persist plugin_kv {key}: {err}"))?;
        Ok(())
    }
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

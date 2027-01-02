//! Typed reverse Host RPC gateway for `host.hexpool.probe*` (ADR-062).

use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;

use crate::{application::plugin_protocol::PluginRpcError, plugin_sdk::HostRpcClient};

use super::types::{
    HostHexPoolLookupResult, HostHexPoolStats, HostHexPoolStatus, HostHexPoolSubmitItem,
    HostHexPoolSubmitResult,
};

pub const HOST_HEXPOOL_PROBE_STATUS_METHOD: &str = "host.hexpool.probeStatus";
pub const HOST_HEXPOOL_PROBE_STATS_METHOD: &str = "host.hexpool.probeStats";
pub const HOST_HEXPOOL_PROBE_LOOKUP_METHOD: &str = "host.hexpool.probeLookup";
pub const HOST_HEXPOOL_PROBE_SUBMIT_METHOD: &str = "host.hexpool.probeSubmit";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HostRpcCallError {
    HostUnavailable(String),
    PermissionDenied(String),
    NotConfigured(String),
    AuthError(String),
    RateLimited(String),
    Other(String),
}

impl HostRpcCallError {
    pub fn message(&self) -> &str {
        match self {
            Self::HostUnavailable(msg)
            | Self::PermissionDenied(msg)
            | Self::NotConfigured(msg)
            | Self::AuthError(msg)
            | Self::RateLimited(msg)
            | Self::Other(msg) => msg,
        }
    }

    pub fn from_rpc_error(err: PluginRpcError) -> Self {
        match err.code.as_str() {
            "HOST_UNAVAILABLE" | "METHOD_NOT_FOUND" | "HOST_RPC_NOT_ENABLED" => {
                Self::HostUnavailable(err.message)
            }
            "HOST_PERMISSION_DENIED" => Self::PermissionDenied(err.message),
            "HEXPOOL_NOT_CONFIGURED" => Self::NotConfigured(err.message),
            "HEXPOOL_AUTH_ERROR" => Self::AuthError(err.message),
            "HEXPOOL_RATE_LIMITED" => Self::RateLimited(err.message),
            _ => Self::Other(format!("{}: {}", err.code, err.message)),
        }
    }
}

#[async_trait]
pub trait HostProbeGateway: Send + Sync {
    async fn hexpool_probe_status(&self) -> Result<HostHexPoolStatus, HostRpcCallError>;
    async fn hexpool_probe_stats(&self) -> Result<HostHexPoolStats, HostRpcCallError>;
    async fn hexpool_probe_lookup(
        &self,
        sha1: &str,
        file_size: Option<i64>,
        timeout: Duration,
    ) -> Result<HostHexPoolLookupResult, HostRpcCallError>;
    async fn hexpool_probe_submit(
        &self,
        items: Vec<HostHexPoolSubmitItem>,
        timeout: Duration,
    ) -> Result<HostHexPoolSubmitResult, HostRpcCallError>;
}

pub struct UdsHostProbeGateway {
    client: Option<HostRpcClient>,
}

impl UdsHostProbeGateway {
    pub fn new(client: Option<HostRpcClient>) -> Self {
        Self { client }
    }

    fn require_client(&self) -> Result<&HostRpcClient, HostRpcCallError> {
        self.client.as_ref().ok_or_else(|| {
            HostRpcCallError::HostUnavailable(
                "host callback socket is not available in standalone mode".to_owned(),
            )
        })
    }
}

#[async_trait]
impl HostProbeGateway for UdsHostProbeGateway {
    async fn hexpool_probe_status(&self) -> Result<HostHexPoolStatus, HostRpcCallError> {
        let client = self.require_client()?;
        let val = client
            .call(
                HOST_HEXPOOL_PROBE_STATUS_METHOD,
                json!({}),
                Duration::from_secs(3),
            )
            .await
            .map_err(HostRpcCallError::from_rpc_error)?;
        serde_json::from_value(val).map_err(|err| HostRpcCallError::Other(err.to_string()))
    }

    async fn hexpool_probe_stats(&self) -> Result<HostHexPoolStats, HostRpcCallError> {
        let client = self.require_client()?;
        let val = client
            .call(
                HOST_HEXPOOL_PROBE_STATS_METHOD,
                json!({}),
                Duration::from_secs(4),
            )
            .await
            .map_err(HostRpcCallError::from_rpc_error)?;
        serde_json::from_value(val).map_err(|err| HostRpcCallError::Other(err.to_string()))
    }

    async fn hexpool_probe_lookup(
        &self,
        sha1: &str,
        file_size: Option<i64>,
        timeout: Duration,
    ) -> Result<HostHexPoolLookupResult, HostRpcCallError> {
        let client = self.require_client()?;
        let mut payload = json!({ "sha1": sha1 });
        if let Some(size) = file_size.filter(|&v| v > 0)
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert("fileSize".to_owned(), json!(size));
        }
        let val = client
            .call(HOST_HEXPOOL_PROBE_LOOKUP_METHOD, payload, timeout)
            .await
            .map_err(HostRpcCallError::from_rpc_error)?;
        serde_json::from_value(val).map_err(|err| HostRpcCallError::Other(err.to_string()))
    }

    async fn hexpool_probe_submit(
        &self,
        items: Vec<HostHexPoolSubmitItem>,
        timeout: Duration,
    ) -> Result<HostHexPoolSubmitResult, HostRpcCallError> {
        let client = self.require_client()?;
        let val = client
            .call(
                HOST_HEXPOOL_PROBE_SUBMIT_METHOD,
                json!({ "items": items }),
                timeout,
            )
            .await
            .map_err(HostRpcCallError::from_rpc_error)?;
        serde_json::from_value(val).map_err(|err| HostRpcCallError::Other(err.to_string()))
    }
}

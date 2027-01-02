//! `org.lux.sha1-probe-cache` (`apiVersion: 3`, `lux-uds.v1`) official plugin binary.
//!
//! Serves both:
//! - `/v1/*` unified Lux UDS RPC (`plugin.hello`, `plugin.health`, `plugin.config_changed`,
//!   `plugin.shutdown`, `media.probe`, `media.probe.report`)
//! - `/ui/*` embedded 4-tab Admin Workbench SPA mounted via Lux's ADR-057 UI proxy

use std::{path::PathBuf, sync::Arc, time::Duration};

use luxd::{
    application::sha1_probe_cache::{
        Sha1ProbeCacheService, host_client::UdsHostProbeGateway, ui::build_ui_router,
    },
    plugin_sdk::{HostRpcClient, UdsCliArgs, serve_uds_rpc_with_ui},
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let Some(uds_args) = UdsCliArgs::from_env()? else {
        return Err(
            "org.lux.sha1-probe-cache requires Lux apiVersion 3 uds-http transport (--socket)"
                .into(),
        );
    };

    let host_rpc = HostRpcClient::from_args(&uds_args)?;
    let host_gateway = Arc::new(UdsHostProbeGateway::new(host_rpc));
    let config_path = std::env::var_os("LUX_PLUGIN_CONFIG_PATH").map(PathBuf::from);
    let service = Arc::new(
        Sha1ProbeCacheService::open(&uds_args.state_dir, host_gateway, config_path).await?,
    );

    // Background async flusher for `upload_queue` -> Host HexPool & custom external nodes.
    let flush_service = Arc::clone(&service);
    let flusher = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(15));
        interval.tick().await;
        loop {
            interval.tick().await;
            let _ = flush_service.flush_upload_queue_once().await;
        }
    });

    let ui_router = build_ui_router(Arc::clone(&service));
    let rpc_service = Arc::clone(&service);
    let serve_result = serve_uds_rpc_with_ui(
        uds_args,
        move |req| {
            let svc = Arc::clone(&rpc_service);
            async move { svc.handle_rpc(req).await }
        },
        ui_router,
    )
    .await;

    flusher.abort();
    serve_result?;
    Ok(())
}

use std::net::SocketAddr;
use std::sync::Arc;

use protocol::{HostVersions, ObjectKey};
use tokio::sync::Mutex;

use crate::adapters::artifact_store::ObjectArtifactStore;
use crate::adapters::exec::HostCommands;
use crate::adapters::logs::receiver::TenantLogReceiver;
use crate::adapters::logs::FileLogSink;
use crate::adapters::net::allocator::SlotAllocator;
use crate::adapters::net::firewall::HostFirewall;
use crate::adapters::net::tap::HostNetwork;
use crate::adapters::proxy::activator::AppActivator;
use crate::adapters::proxy::http_log::HttpRequestLog;
use crate::adapters::proxy::Router;
use crate::adapters::vm::layers::LayerImages;
use crate::adapters::vm::manager::{verify_guest_image, VmManager};
use crate::adapters::vm::process::{extract_firecracker, extract_jailer, VmProcesses, FIRECRACKER_VERSION};
use crate::adapters::vm::snapshot::reap_stale_snapshots;
use crate::adapters::volumes::initial_contents::ContentsStaging;
use crate::adapters::volumes::local_file::LocalFileVolumes;
use crate::adapters::volumes::zerofs::{ZerofsFilesystem, ZerofsVolumes};
use crate::config::HostConfig;
use crate::desired::DesiredStateCache;
use crate::domain::report::capacity::{
    guest_memory_mib_with_reserve, read_host_memory_mib, read_vcpu_count, HOST_BASELINE_MIB,
};
use crate::domain::restarts::RestartRecorder;
use crate::domain::waker::{AppWaker, QueuedWaker};
use crate::host::Host;
use crate::state::HostState;

#[derive(Debug, thiserror::Error)]
pub enum StartupError {
    #[error("{0}")]
    Config(String),
    #[error("this host is not one a microVM can run on: {0}")]
    Unusable(String),
}

pub async fn build_host(
    config: HostConfig,
    executable: std::path::PathBuf,
) -> Result<Arc<Host>, StartupError> {
    crate::host_security::report_cpu_vulnerabilities();
    let security = crate::host_security::check(&config.host_security)
        .map_err(|error| StartupError::Unusable(error.to_string()))?;
    crate::install::storage::check(&config).map_err(|error| StartupError::Unusable(error.message()))?;
    for directory in [&config.state_dir, &config.runtime_dir, &config.snapshot_dir] {
        crate::json_store::make_directory(directory, 0o700).map_err(|error| {
            StartupError::Config(format!("{} could not be made: {error}", directory.display()))
        })?;
    }

    let guest_image_version = verify_guest_image(&config.guest_image_dir)
        .map_err(|error| StartupError::Unusable(error.message()))?;
    let firecracker = extract_firecracker(&config.firecracker_dir)
        .map_err(|error| StartupError::Unusable(error.to_string()))?;
    let identities = crate::install::jailer_identities::read(config.max_apps)
        .map_err(|error| StartupError::Unusable(error.message()))?;
    let jailer = crate::adapters::vm::jailer::Jailer::new(
        extract_jailer(&config.firecracker_dir).map_err(|error| StartupError::Unusable(error.to_string()))?,
        identities,
    );
    let commands: Arc<dyn crate::ports::CommandRunner> = Arc::new(HostCommands);
    let state = HostState::shared();
    let cache = Arc::new(Mutex::new(DesiredStateCache::new()));
    let pool = crate::domain::store::open(&config.state_db_file())
        .await
        .map_err(|error| StartupError::Unusable(error.message()))?;
    crate::domain::store::import::import_documents(&pool, &config)
        .await
        .map_err(|error| StartupError::Unusable(format!("could not restore host state: {error}")))?;
    let repositories = crate::repositories::Repositories::sqlite(pool);
    let allocator = Arc::new(Mutex::new(SlotAllocator::addressing(config.max_apps)));

    let artifacts = Arc::new(
        ObjectArtifactStore::open(&config.artifact_store_url)
            .map_err(|error| StartupError::Config(error.message()))?,
    );
    let storage_prefix = ObjectKey::parse(&config.storage_prefix)
        .map_err(|_| StartupError::Config("volumes.storage_prefix is not a key".into()))?;
    let contents = ContentsStaging::new(artifacts.clone(), config.initial_contents_dir());
    let shared_cache_mib;
    let customer_volumes;
    let volumes: Arc<dyn crate::adapters::volumes::VolumeBackend> =
        if let Some(settings) = config.volumes.zerofs() {
            use crate::adapters::volumes::VolumeBackend;
            let shared = ZerofsVolumes::new(
                ZerofsFilesystem::new(storage_prefix, settings),
                allocator.clone(),
                commands.clone(),
                contents,
            );
            shared_cache_mib = shared.reserved_cache().memory_mib();
            let placements = crate::adapters::volumes::customer::CustomerPlacements::open(&config)
                .map_err(|e| StartupError::Config(e.message()))?;
            let owner = crate::install::service_user::ids(crate::install::service_user::ZEROFS_USER)
                .ok_or_else(|| StartupError::Config("the ZeroFS service account is missing".into()))?;
            let volumes = Arc::new(crate::adapters::volumes::customer::CustomerVolumes::new(
                placements,
                shared,
                crate::install::customer_writer::caches(&config),
                owner,
                commands.clone(),
            ));
            customer_volumes = Some(volumes.clone());
            volumes
        } else {
            let profiles = crate::install::customer_writer::profiles(&config);
            if profiles
                .try_exists()
                .map_err(|e| StartupError::Config(e.to_string()))?
                && std::fs::read_dir(profiles)
                    .map_err(|e| StartupError::Config(e.to_string()))?
                    .next()
                    .is_some()
            {
                return Err(StartupError::Config(
                    "this host has customer ZeroFS placements and cannot switch to local-file storage".into(),
                ));
            }
            shared_cache_mib = 0;
            customer_volumes = None;
            Arc::new(LocalFileVolumes::new(
                config.volumes_dir(),
                storage_prefix,
                commands.clone(),
                contents,
            ))
        };
    let metrics = Arc::new(crate::domain::metrics::HostMetrics::new());
    metrics
        .smt_active
        .store(security.smt_active, std::sync::atomic::Ordering::Relaxed);
    let payloads = LayerImages::new(
        artifacts.clone(),
        config.artifact_cache_dir(),
        commands.clone(),
        metrics.clone(),
    );
    let network = open_network()?;
    let cron = Arc::new(crate::domain::cron::registry::CronRegistry::new(
        repositories.cron.clone(),
        config.cron.max_jobs_per_app,
        config.cron.time_zone,
    ));
    cron.validate_restored(chrono::Utc::now())
        .await
        .map_err(|error| StartupError::Unusable(error.to_string()))?;
    let cron_registration = crate::adapters::cron_registration::CronRegistrationReceiver::new(cron.clone());
    let logs = TenantLogReceiver::new();
    let files = Arc::new(FileLogSink::new(
        config.logs_dir(),
        config.logs.keep_bytes_per_app,
    ));
    let sink = Arc::new(RestartRecorder::new(state.clone(), files.clone()));
    let http_log =
        Arc::new(HttpRequestLog::new(config.logs_dir()).map_err(|error| {
            StartupError::Config(format!("HTTP request logs could not be opened: {error}"))
        })?);

    crate::adapters::vm::process::check_compute_guard(false)
        .await
        .map_err(|error| StartupError::Unusable(error.to_string()))?;
    let processes = VmProcesses::new(config.runtime_dir.clone());
    let reaped = reap_stale_snapshots(&config.snapshot_dir, processes.boot_id());
    if reaped.snapshots > 0 {
        tracing::info!(
            snapshots = reaped.snapshots,
            bytes = reaped.bytes,
            "snapshots left by an earlier boot removed"
        );
    }

    let firewall = Arc::new(HostFirewall::new(commands.clone()));
    let vms = Arc::new(VmManager {
        firewall: firewall.clone(),
        start_available: tokio::sync::Notify::new(),
        start_permits: tokio::sync::Semaphore::new(usize::from(config.max_concurrent_vm_starts.get())),
        vm_dir: config.vm_dir(),
        snapshot_dir: config.snapshot_dir.clone(),
        guest_image_dir: config.guest_image_dir.clone(),
        guest_image_version: guest_image_version.clone(),
        firecracker,
        jailer,
        lifecycle_hooks: crate::adapters::vm::hooks::HookClient::new(std::time::Duration::from_secs(
            u64::from(config.lifecycle_hook_timeout_seconds.get()),
        )),
        processes,
        network,
        volumes: volumes.clone(),
        logs,
        cron_registration,
        host_services: crate::adapters::vm::host_services::HostServicesForwarder::new(
            config
                .host_services
                .as_ref()
                .map(|services| services.socket.clone()),
            cache.clone(),
        ),
        identities: crate::adapters::vm::identity::Identities::new(
            std::env::var_os("NIBRUN_IDENTITY_SOURCE_DIR")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| "/run/drop-m1/identities".into()),
            "/etc/nibrunner/workload-identity".into(),
        ),
        sink,
        state: state.clone(),
        metrics: metrics.clone(),
        in_flight: crate::adapters::vm::snapshot::SnapshotsInFlight::default(),
    });

    let waker_slot: Arc<tokio::sync::OnceCell<Arc<AppWaker>>> = Arc::new(tokio::sync::OnceCell::new());
    let activator = AppActivator::new(
        state.clone(),
        QueuedWaker::new(
            Arc::new(DeferredWaker {
                waker: waker_slot.clone(),
            }),
            vms.clone(),
            metrics.clone(),
        ),
        metrics.clone(),
    );
    let deferred = || {
        Arc::new(DeferredWaker {
            waker: waker_slot.clone(),
        })
    };
    // One budget covers both, so a host that carries anything raw binds for either.
    let stream_activator = config.proxy.raw.as_ref().map(|raw| {
        crate::adapters::proxy::StreamActivator::new(
            state.clone(),
            deferred(),
            metrics.clone(),
            raw.listen_address,
        )
    });
    let datagram_activator = config.proxy.raw.as_ref().map(|raw| {
        crate::adapters::proxy::DatagramActivator::new(
            state.clone(),
            deferred(),
            metrics.clone(),
            raw.listen_address,
        )
    });

    let exports: Arc<dyn crate::domain::exports::store::ExportStore> = Arc::new(
        crate::domain::exports::store::ObjectExportStore::open(&config.export_store_url)
            .map_err(|error| StartupError::Config(error.message()))?,
    );
    let http_proxy = Arc::new(crate::adapters::proxy::worker::process::DetachedHttpProxy::new(
        &config,
        executable.clone(),
    ));
    let http_proxy = if config.proxy.http.is_some() {
        Some(http_proxy)
    } else {
        http_proxy
            .drain()
            .await
            .map_err(|error| StartupError::Unusable(error.to_string()))?;
        None
    };

    let host_vcpus = read_vcpu_count();
    let host_cpu_reserve = config
        .host_cpu_reserve
        .unwrap_or_else(|| crate::adapters::vm::limits::default_host_cpu_reserve(host_vcpus));
    let guest_memory_mib = guest_memory_mib_with_reserve(
        read_host_memory_mib(),
        shared_cache_mib,
        config.host_memory_reserve_mib.unwrap_or(HOST_BASELINE_MIB),
    );
    crate::adapters::vm::limits::configure_host_cgroups(
        host_vcpus,
        host_cpu_reserve,
        guest_memory_mib,
        config.max_apps,
    )
    .map_err(|error| StartupError::Unusable(format!("host cgroups could not be configured: {error}")))?;

    let host = Arc::new(Host {
        persist_lock: Default::default(),
        egress: Default::default(),
        cron,
        cron_execution: Arc::new(crate::adapters::cron_worker::process::DetachedCronExecution::new(
            &config,
            executable.clone(),
        )),
        cron_runs: Arc::new(crate::domain::cron::runs::CronRuns::default()),
        customer_volumes,
        guest_memory_mib,
        guest_image_version,
        state,
        allocator: allocator.clone(),
        repositories,
        exports,
        nbd: crate::adapters::volumes::nbd::NbdDevices::new(commands.clone()),
        commands: commands.clone(),
        accepting_document: Default::default(),
        cache,
        vms,
        logs: files,
        volumes,
        artifacts,
        payloads,
        firewall,
        router: Router::with_http_config(metrics.clone(), Some(http_log), config.proxy.http.as_ref()),
        http_proxy,
        metrics,
        waker: deferred(),
        activator,
        stream_activator,
        datagram_activator,
        config,
    });
    if let Some(connections) = &host.config.guest_connections {
        let _server = crate::adapters::guest_connections::serve(&host, &connections.socket)
            .await
            .map_err(|error| {
                StartupError::Config(format!("guest_connections.socket could not be served: {error}"))
            })?;
    }
    let _ = waker_slot.set(AppWaker::new(host.clone()));
    Ok(host)
}

struct DeferredWaker {
    waker: Arc<tokio::sync::OnceCell<Arc<AppWaker>>>,
}

#[async_trait::async_trait]
impl crate::ports::Waker for DeferredWaker {
    async fn wake(&self, app_id: &protocol::AppId) -> Result<(), crate::ports::WakeRefusal> {
        match self.waker.get() {
            Some(waker) => waker.wake(app_id).await,
            None => Err(crate::ports::WakeRefusal::Failed {
                kind: crate::ports::WakeFailure::HostStarting,
                reason: "this host is still starting".into(),
            }),
        }
    }
}

#[cfg(target_os = "linux")]
fn open_network() -> Result<Arc<dyn HostNetwork>, StartupError> {
    crate::adapters::net::tap::KernelNetwork::open()
        .map(|network| Arc::new(network) as Arc<dyn HostNetwork>)
        .map_err(|error| StartupError::Unusable(error.message()))
}

#[cfg(not(target_os = "linux"))]
fn open_network() -> Result<Arc<dyn HostNetwork>, StartupError> {
    Err(StartupError::Unusable(
        "a microVM needs a Linux kernel with /dev/kvm".into(),
    ))
}

pub fn host_versions(host: &Host) -> HostVersions {
    let mut versions = crate::domain::report::versions::read_host_versions(&host.config.versions_file)
        .unwrap_or_else(|_| {
            crate::domain::report::versions::compiled_versions(FIRECRACKER_VERSION, &host.guest_image_version)
        });
    versions.compute_guard = crate::adapters::vm::process::compute_guard().is_ok_and(|guard| guard.is_some());
    versions.defer_until_request = true;
    versions.cpu_quarter_quota = true;
    versions.cpu_weight = true;
    versions.tenant_memory = true;
    versions.local_volume_resize = crate::domain::reconcile::local_resize::capable(host);
    versions
}

pub async fn serve_proxy(host: &Arc<Host>) -> std::io::Result<()> {
    if let Some(proxy) = &host.http_proxy {
        proxy
            .apply(crate::domain::report::routes::renderable_routes(
                &host.state.records().await,
            ))
            .await?;
        host.refresh_http_metrics().await?;
    }
    Ok(())
}

/// Absent from the configuration is a host nothing can ask what a guest holds.
pub fn serve_filesystem(host: &Arc<Host>) {
    let Some(filesystem) = &host.config.filesystem else {
        return;
    };
    crate::adapters::filesystem::serve(host, filesystem.socket.clone());
}

// The scrape surface. It is a second way to read what `reported.json` already says rather than a
// second account of it: the page is rendered from the same builder the status loop writes with, so
// a scraper and the file can never disagree. Nothing here is an input — there is no route that
// changes anything, which is what keeps "nothing may tell this daemon what to do except by writing
// that document" true of a daemon that now answers a connection.
pub fn serve_metrics(host: &Arc<Host>) {
    let Some(metrics) = &host.config.metrics else {
        return;
    };
    let address = SocketAddr::new(metrics.listen_address, metrics.port);
    let host = host.clone();
    tokio::spawn(async move {
        let listener = match tokio::net::TcpListener::bind(address).await {
            Ok(listener) => listener,
            Err(error) => {
                tracing::error!(%error, %address, "metrics could not be served");
                return;
            }
        };
        tracing::info!(%address, "metrics are being served");
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let host = host.clone();
            tokio::spawn(async move {
                let service =
                    hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                        let host = host.clone();
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                answer_scrape(&host, request.uri().path()).await,
                            )
                        }
                    });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
            });
        }
    });
}

async fn answer_scrape(host: &Arc<Host>, path: &str) -> hyper::Response<http_body_util::Full<bytes::Bytes>> {
    use http_body_util::Full;
    if path != "/metrics" {
        return hyper::Response::builder()
            .status(hyper::StatusCode::NOT_FOUND)
            .body(Full::new(bytes::Bytes::from_static(
                b"Metrics are at /metrics.\n",
            )))
            .expect("a constant response is always buildable");
    }
    if let Err(error) = host.refresh_http_metrics().await {
        tracing::warn!(%error, "HTTP worker metrics could not be read");
    }
    let report = crate::domain::report::writer::build(host, host_versions(host)).await;
    let snapshot = host.state.snapshot().await;
    let conntrack = crate::domain::metrics::Conntrack::read();
    if let Some(conntrack) = conntrack {
        host.metrics.conntrack.say(conntrack);
    }
    let page = crate::domain::metrics::render(
        &host.metrics,
        &crate::domain::metrics::Scrape {
            report: &report,
            snapshot: &snapshot,
            now_ms: crate::clock::now_ms(),
            slots_used: host.slots().await.len(),
            slots_total: host.allocator.lock().await.limit(),
            memory_available_bytes: crate::domain::report::capacity::read_memory_available_bytes(),
            conntrack,
        },
    );
    hyper::Response::builder()
        .header("content-type", "text/plain; version=0.0.4; charset=utf-8")
        .body(Full::new(bytes::Bytes::from(page)))
        .expect("a rendered page is always buildable")
}

#[cfg(test)]
mod tests {
    use crate::controllers::converge_controller::ConvergeController;
    use crate::controllers::Controller;
    use crate::services::reconcile_service::HostReconciler;
    use crate::test_support::*;
    use std::time::Duration;

    #[tokio::test]
    async fn an_unavailable_storage_mount_refuses_daemon_startup_before_any_directories_are_created() {
        use crate::config::{HostConfig, HostStorage, StorageFilesystem};
        let directory = tempfile::tempdir().unwrap();
        let mut config = HostConfig::under(directory.path());
        config.snapshot_dir = directory.path().join("data/snapshots");
        config.host_storage = Some(HostStorage {
            device: "/dev/nibrunner-missing-device".into(),
            mount_point: directory.path().join("data"),
            filesystem: StorageFilesystem::Ext4,
        });
        let state = config.state_dir.clone();
        let snapshots = config.snapshot_dir.clone();
        assert!(super::build_host(config, std::env::current_exe().unwrap())
            .await
            .is_err());
        assert!(!state.exists());
        assert!(!snapshots.exists());
    }

    #[tokio::test]
    async fn a_document_written_to_the_watched_file_is_converged_on() {
        let host = test_host().await;
        let desired = desired_state(|state| {
            state.volumes = vec![desired_volume(|_| {})];
            state.instances = vec![desired_instance(|_| {})];
        });
        write_desired_state(&host.config.desired_state_file, &desired);

        let controller = ConvergeController::new(host.arc().clone(), HostReconciler::new(host.arc().clone()));
        let converging = tokio::spawn(async move { controller.run().await });
        for _ in 0..200 {
            if host.state.record(&app_id()).await.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        converging.abort();

        assert!(host.state.record(&app_id()).await.is_some());
        assert_eq!(host.vms.calls(), vec![crate::ports::VmCall::Boot]);
        let accepted = host.accepted_document().await.expect("the document was taken up");
        assert_eq!(accepted.desired, desired);
        assert_eq!(
            accepted.digest,
            crate::desired::digest_of(&std::fs::read(&host.config.desired_state_file).unwrap()),
            "the digest a control plane reads back is the one sha256sum gives of the file it wrote"
        );
    }

    #[tokio::test]
    async fn a_missing_document_is_the_ordinary_state_of_a_fresh_host() {
        let host = test_host().await;
        let controller = ConvergeController::new(host.arc().clone(), HostReconciler::new(host.arc().clone()));
        let converging = tokio::spawn(async move { controller.run().await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        converging.abort();
        assert!(host.state.records().await.is_empty());
    }
}

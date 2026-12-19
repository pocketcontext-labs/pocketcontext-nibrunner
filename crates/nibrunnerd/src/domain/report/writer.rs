use std::path::Path;

use protocol::{HostCapacity, HostId, HostReportedState, HostState, HostVersions};

use crate::clock::now_timestamp;
use crate::domain::report::build_report::{build_reported_state, ReportInputs};
use crate::domain::report::capacity::{
    allocatable_capacity, committed_resources, read_filesystem_space, read_vcpu_count,
};
use crate::host::Host;

pub async fn host_id_of(host: &Host) -> HostId {
    host.known_host_id()
        .await
        .unwrap_or_else(|| HostId::parse("host-local").expect("a constant identifier"))
}

pub async fn build(host: &Host, versions: HostVersions) -> HostReportedState {
    let snapshot = host.state.snapshot().await;
    let records: Vec<_> = snapshot.records.values().cloned().collect();
    let space = read_filesystem_space(&host.config.state_dir).unwrap_or_default();
    let capacity = HostCapacity {
        vcpu_count: read_vcpu_count(),
        memory_mib: host.guest_memory_budget_mib(),
        cache_bytes: space.total_bytes,
    };
    let allocatable = allocatable_capacity(&capacity, &committed_resources(&records), space.available_bytes);

    let mut report = build_reported_state(ReportInputs {
        host_id: host_id_of(host).await,
        reported_at: now_timestamp(),
        state: if snapshot.converged {
            HostState::Ready
        } else {
            HostState::Registering
        },
        capacity,
        allocatable,
        versions,
        records: &records,
        volumes: snapshot.volume_reports.clone(),
        checkpoints: snapshot.checkpoint_reports.clone(),
        exports: snapshot.export_reports.clone(),
        accepted_digest: snapshot.accepted_digest.clone(),
        accepted_revision: snapshot.accepted_revision.clone(),
        message: snapshot.desired_refusal.clone(),
    });
    for instance in &mut report.instances {
        instance.compute = (instance.state != protocol::InstanceState::Idle)
            .then(|| snapshot.compute_usage.get(&instance.app_id).cloned())
            .flatten();
    }
    for volume in &mut report.volumes {
        volume.usage = (volume.state != protocol::VolumeState::Deleted)
            .then(|| snapshot.volume_usage.get(&volume.app_id).cloned())
            .flatten();
    }
    report.cron = match crate::domain::cron::listing::read(host, chrono::Utc::now()).await {
        Ok(listings) => Some(listings),
        Err(error) => {
            tracing::warn!(%error, "cron registrations could not be reported");
            None
        }
    };
    report
}

/// Whether a report says what the one before it said.
///
/// `reportedAt` moves every time a report is built, and the capacity figures are readings of a
/// disk that moves under every write — this host's own report and logs included — so neither is
/// a change worth waking a watcher for. Everything else counts, so a field added to the report
/// is compared without being remembered here. What this excuses is carried by the heartbeat the
/// reporter writes on anyway, which is why free space can be up to that far behind.
fn stable_memory(memory: &Option<protocol::TenantMemoryUsage>) -> Option<(u64, u64, u64)> {
    memory
        .as_ref()
        .map(|m| (m.limit_bytes, m.oom_kills, m.thrash_kills))
}

pub fn says_the_same(held: &HostReportedState, built: &HostReportedState) -> bool {
    let normalize = |report: &HostReportedState| {
        let mut normalized = HostReportedState {
            reported_at: held.reported_at.clone(),
            capacity: held.capacity,
            allocatable: held.allocatable,
            ..report.clone()
        };
        for instance in &mut normalized.instances {
            instance.memory =
                stable_memory(&instance.memory).map(|(limit, oom, thrash)| protocol::TenantMemoryUsage {
                    working_set_bytes: 0,
                    window_peak_bytes: 0,
                    deployment_peak_bytes: 0,
                    limit_bytes: limit,
                    oom_kills: oom,
                    thrash_kills: thrash,
                    major_faults: 0,
                    active_sample_seconds: 0,
                    measured_at: held.reported_at.clone(),
                });
        }
        normalized
    };
    normalize(held) == normalize(built)
}

pub fn write(path: &Path, report: &HostReportedState) -> bool {
    match crate::json_store::write_json(path, report) {
        Ok(()) => true,
        Err(error) => {
            tracing::warn!(error = %error.message(), "this host could not write down what it observed");
            false
        }
    }
}

pub fn reported_state_file(host: &Host) -> std::path::PathBuf {
    host.config.in_state_dir("reported.json")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::*;
    use protocol::InstanceState;

    fn versions() -> HostVersions {
        crate::domain::report::versions::compiled_versions("v1.16.1", "6.1.180-test")
    }

    #[tokio::test]
    async fn guest_measurements_reach_reports_with_their_original_time_and_without_invented_zeros() {
        let host = test_host().await;
        host.state.put_record(instance_record(|_| {})).await;
        host.state
            .modify(|snapshot| snapshot.volume_reports = vec![reported_volume(|_| {})])
            .await;
        let report = build(&host, versions()).await;
        assert!(report.instances[0].compute.is_none());
        assert!(report.volumes[0].usage.is_none());

        let compute = protocol::ComputeUsage {
            memory_total_bytes: 268_435_456,
            memory_used_bytes: 1024,
            cpu_share: Some(0.25),
            measured_at: observed_at(),
        };
        let usage = protocol::FilesystemUsage {
            total_bytes: 2000,
            used_bytes: 500,
            measured_at: observed_at(),
        };
        host.state
            .modify(|snapshot| {
                snapshot.compute_usage.insert(app_id(), compute.clone());
                snapshot.volume_usage.insert(app_id(), usage.clone());
            })
            .await;
        let report = build(&host, versions()).await;
        assert_eq!(report.instances[0].compute, Some(compute));
        assert_eq!(report.volumes[0].usage, Some(usage));

        host.state
            .modify(|snapshot| {
                snapshot.records.get_mut(&app_id()).unwrap().state = InstanceState::Idle;
                snapshot.volume_reports[0].state = protocol::VolumeState::Deleted;
            })
            .await;
        let report = build(&host, versions()).await;
        assert!(report.instances[0].compute.is_none());
        assert!(report.volumes[0].usage.is_none());
    }

    #[tokio::test]
    async fn a_report_says_what_the_host_holds_and_what_is_left_of_it() {
        let host = test_host().await;
        host.state.put_record(instance_record(|_| {})).await;
        host.state.modify(|snapshot| snapshot.converged = true).await;

        let report = build(&host, versions()).await;
        assert_eq!(report.state, HostState::Ready);
        assert_eq!(report.instances.len(), 1);
        assert_eq!(report.instances[0].app_id, app_id());
        assert_eq!(report.instances[0].state, InstanceState::Running);
        assert_eq!(report.capacity.memory_mib, host.guest_memory_budget_mib());
        assert_eq!(
            report.allocatable.memory_mib,
            host.guest_memory_budget_mib()
                - crate::domain::report::capacity::vm_memory_footprint_mib(
                    protocol::DEFAULT_INSTANCE_RESOURCES.memory_mib
                )
        );
    }

    #[tokio::test]
    async fn a_refused_document_this_host_is_still_holding_is_named_at_the_top_of_the_report() {
        let host = test_host().await;
        host.state
            .modify(|snapshot| {
                snapshot.desired_refusal = Some(protocol::StateMessage::new(
                    "desired.json holds a document this host cannot read: missing field `instances`",
                ))
            })
            .await;

        let message = build(&host, versions())
            .await
            .message
            .expect("the refusal reaches the report");
        assert!(message.as_str().contains("missing field `instances`"));
    }

    #[tokio::test]
    async fn a_report_says_which_document_this_host_took_up() {
        let host = test_host().await;
        assert_eq!(
            build(&host, versions()).await.accepted_digest,
            None,
            "a host that has been handed nothing is on no document"
        );

        let document = accepted_document(desired_state(|state| {
            state.host_id = HostId::parse("hetzner-test").unwrap();
            state.revision = protocol::Revision::parse("deploy-4821").unwrap();
        }));
        host.remember_accepted_document(&document).await.unwrap();
        let report = build(&host, versions()).await;
        assert_eq!(report.host_id.as_str(), "hetzner-test");
        assert_eq!(report.accepted_digest, Some(document.digest));
        assert_eq!(
            report.accepted_revision,
            Some(protocol::Revision::parse("deploy-4821").unwrap()),
            "what whoever wrote the document called it is handed back to them"
        );
    }

    #[tokio::test]
    async fn a_restart_recovers_a_missing_identity_from_the_saved_document_before_reporting() {
        let host = test_host().await;
        let document = accepted_document(desired_state(|state| {
            state.host_id = HostId::parse("hetzner-test").unwrap();
        }));
        host.repositories
            .accepted_document
            .remember(&document)
            .await
            .unwrap();
        assert_eq!(host.known_host_id().await, None);

        host.load().await.unwrap();

        assert_eq!(host.known_host_id().await, Some(document.desired.host_id.clone()));
        let report = build(&host, versions()).await;
        assert_eq!(report.host_id, document.desired.host_id);
        assert_eq!(report.accepted_digest, Some(document.digest));
        assert_eq!(report.accepted_revision, Some(document.desired.revision));
    }

    #[tokio::test]
    async fn an_existing_identity_survives_loading_and_accepting_documents_naming_another_host() {
        let host = test_host().await;
        host.remember_host_id("host-7").await;
        let document = accepted_document(desired_state(|state| {
            state.host_id = HostId::parse("hetzner-test").unwrap();
        }));
        host.repositories
            .accepted_document
            .remember(&document)
            .await
            .unwrap();

        host.load().await.unwrap();
        assert_eq!(build(&host, versions()).await.host_id.as_str(), "host-7");

        host.remember_accepted_document(&document).await.unwrap();
        assert_eq!(build(&host, versions()).await.host_id.as_str(), "host-7");
    }

    #[tokio::test]
    async fn a_host_with_no_id_of_its_own_still_has_one_to_report_under() {
        let host = test_host().await;
        assert_eq!(host_id_of(&host).await.as_str(), "host-local");
        host.remember_host_id("host-7").await;
        assert_eq!(host_id_of(&host).await.as_str(), "host-7");

        host.remember_host_id("host-9").await;
        assert_eq!(host_id_of(&host).await.as_str(), "host-7");
    }

    #[tokio::test]
    async fn what_is_written_is_the_document_it_will_be_read_as() {
        let host = test_host().await;
        host.state.put_record(instance_record(|_| {})).await;
        let report = build(&host, versions()).await;
        let path = reported_state_file(&host);
        assert!(write(&path, &report));
        let read_back: HostReportedState = crate::json_store::read_json(&path)
            .unwrap()
            .expect("the report is there");
        assert_eq!(read_back, report);
        assert_eq!(read_back.state, HostState::Registering);
    }

    #[tokio::test]
    async fn a_report_that_cannot_be_written_is_logged_rather_than_thrown() {
        let host = test_host().await;
        let path = reported_state_file(&host);
        std::fs::create_dir_all(&path).unwrap();
        assert!(!write(&path, &build(&host, versions()).await));
        assert!(path.is_dir());
    }
}

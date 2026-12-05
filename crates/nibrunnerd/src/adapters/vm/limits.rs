use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use guest_contract::firecracker::MachineConfig;
use protocol::{MAX_CPU_WEIGHT, MIN_CPU_WEIGHT};

pub(crate) const CGROUP_PARENT: &str = "nibrunner-jailer";
pub(crate) const PROBE_CGROUP_PARENT: &str = "nibrunner-manifest";
const CPU_PERIOD_US: u64 = 100_000;
const SINGLE_CPU_TENANT_QUOTA_US: u64 = 85_000;
const BYTES_PER_MIB: u64 = 1024 * 1024;
const VMM_OVERHEAD_MIB: u64 = 64;
const MEMORY_OVERHEAD_DIVISOR: u64 = 8;
const TENANT_PARENT_CPU_WEIGHT: u32 = 100;
const PROBE_PARENT_CPU_WEIGHT: u32 = 50;
const PIDS_PER_APP: u64 = 64;
const MIN_PARENT_PIDS_MAX: u64 = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CpuLimit {
    QuotaUs(u64),
    Weight(u32),
}

pub(crate) struct VmLimits {
    cpu: CpuLimit,
    memory_max_bytes: u64,
    snapshot_memory_max_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ParentCgroupLimits {
    pub(crate) cpu_weight: u32,
    pub(crate) cpu_quota_us: Option<u64>,
    pub(crate) memory_max_bytes: Option<u64>,
    pub(crate) pids_max: Option<u64>,
}

pub(crate) fn default_host_cpu_reserve(vcpus: u32) -> u32 {
    if vcpus <= 1 {
        0
    } else {
        (vcpus / 8).max(1).min(vcpus - 1)
    }
}

pub(crate) fn tenant_parent_limits(
    vcpus: u32,
    host_cpu_reserve: u32,
    guest_memory_mib: u64,
    max_apps: u32,
) -> ParentCgroupLimits {
    let cpu_quota_us = if host_cpu_reserve == 0 {
        None
    } else if vcpus <= 1 {
        Some(SINGLE_CPU_TENANT_QUOTA_US)
    } else {
        let reserved = host_cpu_reserve.min(vcpus - 1);
        Some(u64::from(vcpus - reserved) * CPU_PERIOD_US)
    };
    ParentCgroupLimits {
        cpu_weight: TENANT_PARENT_CPU_WEIGHT,
        cpu_quota_us,
        memory_max_bytes: (guest_memory_mib > 0).then_some(guest_memory_mib.saturating_mul(BYTES_PER_MIB)),
        pids_max: Some(
            u64::from(max_apps)
                .saturating_mul(PIDS_PER_APP)
                .max(MIN_PARENT_PIDS_MAX),
        ),
    }
}

pub(crate) fn probe_parent_limits() -> ParentCgroupLimits {
    ParentCgroupLimits {
        cpu_weight: PROBE_PARENT_CPU_WEIGHT,
        cpu_quota_us: Some(CPU_PERIOD_US),
        memory_max_bytes: None,
        pids_max: Some(MIN_PARENT_PIDS_MAX),
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn configure_host_cgroups(
    vcpus: u32,
    host_cpu_reserve: u32,
    guest_memory_mib: u64,
    max_apps: u32,
) -> std::io::Result<()> {
    let root = Path::new("/sys/fs/cgroup");
    let tenants = tenant_parent_limits(vcpus, host_cpu_reserve, guest_memory_mib, max_apps);
    configure_parent_cgroup_at(root, CGROUP_PARENT, &tenants)?;
    configure_parent_cgroup_at(root, PROBE_CGROUP_PARENT, &probe_parent_limits())?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn configure_host_cgroups(
    _vcpus: u32,
    _host_cpu_reserve: u32,
    _guest_memory_mib: u64,
    _max_apps: u32,
) -> std::io::Result<()> {
    Ok(())
}

fn enable_subtree_controllers(directory: &Path) -> std::io::Result<()> {
    let path = directory.join("cgroup.subtree_control");
    if !path.exists() {
        return Ok(());
    }
    for controller in ["+cpu", "+memory", "+pids"] {
        if let Err(error) = std::fs::write(&path, controller) {
            if error.kind() != std::io::ErrorKind::NotFound {
                return Err(error);
            }
        }
    }
    let _ = std::fs::write(&path, "+io");
    Ok(())
}

fn configure_parent_cgroup_at(root: &Path, name: &str, limits: &ParentCgroupLimits) -> std::io::Result<()> {
    enable_subtree_controllers(root)?;
    let group = root.join(name);
    std::fs::create_dir_all(&group)?;
    std::fs::write(group.join("cpu.weight"), limits.cpu_weight.to_string())?;
    let cpu_max = match limits.cpu_quota_us {
        Some(quota_us) => format!("{quota_us} {CPU_PERIOD_US}"),
        None => format!("max {CPU_PERIOD_US}"),
    };
    std::fs::write(group.join("cpu.max"), cpu_max)?;
    if let Some(bytes) = limits.memory_max_bytes {
        std::fs::write(group.join("memory.max"), bytes.to_string())?;
        let swap = group.join("memory.swap.max");
        if swap.exists() {
            std::fs::write(swap, "0")?;
        }
    }
    if let Some(pids) = limits.pids_max {
        std::fs::write(group.join("pids.max"), pids.to_string())?;
    }
    enable_subtree_controllers(&group)?;
    Ok(())
}

impl VmLimits {
    pub(crate) fn for_machine(machine: &MachineConfig) -> std::io::Result<Self> {
        Self::for_resources(machine, None, None)
    }

    pub(crate) fn for_resources(
        machine: &MachineConfig,
        quarters: Option<u32>,
        weight: Option<u32>,
    ) -> std::io::Result<Self> {
        if machine.vcpu_count == 0 || machine.mem_size_mib == 0 {
            return Err(std::io::Error::other(
                "a microVM needs positive CPU and memory resources",
            ));
        }
        if quarters.is_some() && weight.is_some() {
            return Err(std::io::Error::other(
                "CPU quota and CPU weight cannot both be set",
            ));
        }
        let cpu = if let Some(weight) = weight {
            if !(MIN_CPU_WEIGHT..=MAX_CPU_WEIGHT).contains(&weight) {
                return Err(std::io::Error::other("CPU weight must be between 1 and 10000"));
            }
            CpuLimit::Weight(weight)
        } else {
            let max_quarters = u64::from(machine.vcpu_count) * 4;
            let quarters = quarters.map_or(max_quarters, u64::from);
            if quarters == 0 || quarters > max_quarters {
                return Err(std::io::Error::other(
                    "CPU quota must fit the configured guest vCPUs",
                ));
            }
            CpuLimit::QuotaUs(quarters * (CPU_PERIOD_US / 4))
        };
        let guest_bytes = u64::from(machine.mem_size_mib) * BYTES_PER_MIB;
        // The memory controller charges VMM allocations and KVM page tables alongside guest RAM.
        let memory_max_bytes =
            guest_bytes + VMM_OVERHEAD_MIB * BYTES_PER_MIB + guest_bytes / MEMORY_OVERHEAD_DIVISOR;
        Ok(Self {
            cpu,
            memory_max_bytes,
            snapshot_memory_max_bytes: memory_max_bytes + guest_bytes,
        })
    }

    pub(crate) fn configure(&self, command: &mut tokio::process::Command) {
        // Always write both cpu.weight and cpu.max so reusing an existing jailer
        // cgroup directory across a redeploy cannot leave a stale quota or weight behind.
        match self.cpu {
            CpuLimit::QuotaUs(quota_us) => {
                command
                    .arg("--cgroup")
                    .arg("cpu.weight=100")
                    .arg("--cgroup")
                    .arg(format!("cpu.max={quota_us} {CPU_PERIOD_US}"));
            }
            CpuLimit::Weight(weight) => {
                command
                    .arg("--cgroup")
                    .arg(format!("cpu.weight={weight}"))
                    .arg("--cgroup")
                    .arg(format!("cpu.max=max {CPU_PERIOD_US}"));
            }
        }
        command
            .arg("--cgroup")
            .arg(format!("memory.max={}", self.memory_max_bytes))
            .arg("--cgroup")
            .arg("memory.swap.max=0");
    }

    pub(crate) fn reserve_snapshot_memory(
        &self,
        cgroup: &Path,
    ) -> std::io::Result<Option<SnapshotMemoryLimit>> {
        let mut limit = File::options()
            .read(true)
            .write(true)
            .open(cgroup.join("memory.max"))?;
        let mut previous = String::new();
        limit.read_to_string(&mut previous)?;
        let previous = previous.trim();
        if previous == "max" {
            return Ok(None);
        }
        let previous = previous.parse::<u64>().map_err(std::io::Error::other)?;
        if previous >= self.snapshot_memory_max_bytes {
            return Ok(None);
        }
        // Firecracker's buffered snapshot writes charge a second copy of guest RAM to its cgroup.
        write_limit(&mut limit, self.snapshot_memory_max_bytes)?;
        Ok(Some(SnapshotMemoryLimit {
            limit,
            previous,
            restored: false,
        }))
    }
}

pub(crate) fn cgroup_path(app_id: &protocol::AppId) -> std::path::PathBuf {
    std::path::Path::new("/sys/fs/cgroup")
        .join(CGROUP_PARENT)
        .join(super::jailer::jail_id(app_id))
}

#[cfg(target_os = "linux")]
pub(crate) async fn release_stopped_cgroup(app_id: &protocol::AppId) -> std::io::Result<()> {
    let path = cgroup_path(app_id);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match std::fs::remove_dir(&path) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error)
                if error.raw_os_error() == Some(libc::EBUSY) && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            Err(error) => return Err(error),
        }
    }
}

fn write_limit(limit: &mut File, bytes: u64) -> std::io::Result<()> {
    limit.seek(SeekFrom::Start(0))?;
    // cgroup files interpret each write as a complete value, including a formatting fragment.
    limit.write_all(bytes.to_string().as_bytes())
}

pub(crate) struct SnapshotMemoryLimit {
    limit: File,
    previous: u64,
    restored: bool,
}

impl SnapshotMemoryLimit {
    pub(crate) fn restore(&mut self) -> std::io::Result<()> {
        write_limit(&mut self.limit, self.previous)?;
        self.restored = true;
        Ok(())
    }
}

impl Drop for SnapshotMemoryLimit {
    fn drop(&mut self) {
        if !self.restored {
            if let Err(error) = self.restore() {
                tracing::error!(%error, "the VM's memory ceiling could not be restored after snapshotting");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machine(vcpu_count: u32, mem_size_mib: u32) -> MachineConfig {
        MachineConfig {
            vcpu_count,
            mem_size_mib,
            smt: false,
        }
    }

    #[test]
    fn quarter_cpu_quotas_fit_the_guest_topology() {
        for q in 1..=8 {
            let quota = VmLimits::for_resources(&machine(2, 256), Some(q), None).unwrap();
            assert_eq!(quota.cpu, CpuLimit::QuotaUs(u64::from(q) * 25_000));
        }
        for q in [0, 5] {
            assert!(VmLimits::for_resources(&machine(1, 256), Some(q), None).is_err());
        }
    }

    #[test]
    fn proportional_cpu_weights_skip_per_vm_cpu_max_and_reject_conflicting_quotas() {
        let limits = VmLimits::for_resources(&machine(1, 256), None, Some(300)).unwrap();
        assert_eq!(limits.cpu, CpuLimit::Weight(300));
        let mut command = tokio::process::Command::new("jailer");
        limits.configure(&mut command);
        let args: Vec<_> = command
            .as_std()
            .get_args()
            .map(|arg| arg.to_str().unwrap())
            .collect();
        assert_eq!(
            args,
            [
                "--cgroup",
                "cpu.weight=300",
                "--cgroup",
                "cpu.max=max 100000",
                "--cgroup",
                &format!("memory.max={}", 352 * BYTES_PER_MIB),
                "--cgroup",
                "memory.swap.max=0"
            ]
        );
        assert!(VmLimits::for_resources(&machine(1, 256), None, Some(0)).is_err());
        assert!(VmLimits::for_resources(&machine(1, 256), None, Some(10_001)).is_err());
        assert!(VmLimits::for_resources(&machine(1, 256), Some(2), Some(200)).is_err());
    }

    #[test]
    fn parent_cgroup_reserves_host_cpu_memory_and_pids() {
        assert_eq!(default_host_cpu_reserve(1), 0);
        assert_eq!(default_host_cpu_reserve(2), 1);
        assert_eq!(default_host_cpu_reserve(8), 1);
        assert_eq!(default_host_cpu_reserve(16), 2);
        assert_eq!(default_host_cpu_reserve(24), 3);

        let limits = tenant_parent_limits(16, 2, 60_000, 24);
        assert_eq!(limits.cpu_weight, 100);
        assert_eq!(limits.cpu_quota_us, Some(1_400_000));
        assert_eq!(limits.memory_max_bytes, Some(60_000 * BYTES_PER_MIB));
        assert_eq!(limits.pids_max, Some(1_536));

        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("cgroup.subtree_control"), "").unwrap();
        let group = root.path().join(CGROUP_PARENT);
        std::fs::create_dir_all(&group).unwrap();
        std::fs::write(group.join("memory.swap.max"), "max").unwrap();
        configure_parent_cgroup_at(root.path(), CGROUP_PARENT, &limits).unwrap();
        assert_eq!(std::fs::read_to_string(group.join("cpu.weight")).unwrap(), "100");
        assert_eq!(
            std::fs::read_to_string(group.join("cpu.max")).unwrap(),
            "1400000 100000"
        );
        assert_eq!(
            std::fs::read_to_string(group.join("memory.max")).unwrap(),
            (60_000 * BYTES_PER_MIB).to_string()
        );
        assert_eq!(
            std::fs::read_to_string(group.join("memory.swap.max")).unwrap(),
            "0"
        );
        assert_eq!(std::fs::read_to_string(group.join("pids.max")).unwrap(), "1536");
    }

    #[test]
    fn host_limits_follow_guest_resources_with_room_for_vmm_and_kernel_memory() {
        for (cpus, memory, ceiling) in [(1, 128, 208), (2, 256, 352), (32, 4096, 4672)] {
            let limits = VmLimits::for_machine(&machine(cpus, memory)).unwrap();
            assert_eq!(limits.cpu, CpuLimit::QuotaUs(u64::from(cpus) * 100_000));
            assert_eq!(limits.memory_max_bytes, ceiling * BYTES_PER_MIB);
            let mut command = tokio::process::Command::new("jailer");
            limits.configure(&mut command);
            let args: Vec<_> = command
                .as_std()
                .get_args()
                .map(|arg| arg.to_str().unwrap())
                .collect();
            assert_eq!(
                args,
                [
                    "--cgroup",
                    "cpu.weight=100",
                    "--cgroup",
                    &format!("cpu.max={} 100000", u64::from(cpus) * 100_000),
                    "--cgroup",
                    &format!("memory.max={}", ceiling * BYTES_PER_MIB),
                    "--cgroup",
                    "memory.swap.max=0"
                ]
            );
        }
    }

    #[test]
    fn resource_limits_reject_zero_and_do_not_overflow_at_the_protocols_integer_boundary() {
        assert!(VmLimits::for_machine(&machine(0, 256)).is_err());
        assert!(VmLimits::for_machine(&machine(1, 0)).is_err());
        let limits = VmLimits::for_machine(&machine(u32::MAX, u32::MAX)).unwrap();
        assert_eq!(limits.cpu, CpuLimit::QuotaUs(u64::from(u32::MAX) * CPU_PERIOD_US));
        assert!(limits.memory_max_bytes > u64::from(u32::MAX) * BYTES_PER_MIB);
        assert!(limits.snapshot_memory_max_bytes > limits.memory_max_bytes);
    }

    #[test]
    fn snapshot_headroom_is_one_guest_memory_and_restores_the_previous_ceiling() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("memory.max");
        let limits = VmLimits::for_machine(&machine(1, 128)).unwrap();
        std::fs::write(&path, (208 * BYTES_PER_MIB).to_string()).unwrap();
        let mut headroom = limits.reserve_snapshot_memory(directory.path()).unwrap().unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap().trim(),
            (336 * BYTES_PER_MIB).to_string()
        );
        headroom.restore().unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap().trim(),
            (208 * BYTES_PER_MIB).to_string()
        );
    }

    #[test]
    fn abandoning_snapshot_headroom_restores_its_original_cgroup_and_not_a_replacement() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("memory.max");
        let limits = VmLimits::for_machine(&machine(1, 128)).unwrap();
        std::fs::write(&path, (208 * BYTES_PER_MIB).to_string()).unwrap();
        let headroom = limits.reserve_snapshot_memory(directory.path()).unwrap().unwrap();
        let original = directory.path().join("original");
        std::fs::rename(&path, &original).unwrap();
        std::fs::write(&path, "max").unwrap();
        drop(headroom);
        assert_eq!(
            std::fs::read_to_string(original).unwrap().trim(),
            (208 * BYTES_PER_MIB).to_string()
        );
        assert_eq!(std::fs::read_to_string(path).unwrap(), "max");
    }

    #[test]
    fn snapshot_headroom_never_reduces_an_existing_larger_or_unlimited_ceiling() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("memory.max");
        let limits = VmLimits::for_machine(&machine(1, 128)).unwrap();
        for ceiling in ["max".to_string(), (512 * BYTES_PER_MIB).to_string()] {
            std::fs::write(&path, &ceiling).unwrap();
            assert!(limits
                .reserve_snapshot_memory(directory.path())
                .unwrap()
                .is_none());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), ceiling);
        }
    }
}

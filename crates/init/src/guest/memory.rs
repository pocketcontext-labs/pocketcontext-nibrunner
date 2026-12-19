//! The cgroup the tenant's ceiling is enforced through. What the ceiling is and what thrashing
//! looks like are `crate::ceiling`, which has no Linux in it and is tested everywhere.

use std::ffi::CString;
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::sync::OnceLock;

use guest_contract::filesystem::MeasuredTenantMemory;

use crate::ceiling::{ceiling_for, field, Reading};
use crate::guest::mounts::MountFailed;

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const TENANT_CGROUP: &str = "/sys/fs/cgroup/tenant";

const TELEMETRY_FIELDS: usize = 9;
const TELEMETRY_BYTES: usize = TELEMETRY_FIELDS * std::mem::size_of::<u64>();

static TELEMETRY: OnceLock<TelemetryStore> = OnceLock::new();

struct TelemetryStore(File);

impl TelemetryStore {
    fn new(limit_bytes: u64) -> std::io::Result<Self> {
        // The filesystem channel forks before tenant exec. Share telemetry across those
        // processes while closing the descriptor before tenant code can inherit it.
        let descriptor =
            nix::sys::memfd::memfd_create("nibrunner-memory", nix::sys::memfd::MFdFlags::MFD_CLOEXEC)?;
        let file = File::from(descriptor);
        file.set_len(TELEMETRY_BYTES as u64)?;
        let store = Self(file);
        store.write(&MeasuredTenantMemory {
            current_bytes: 0,
            working_set_bytes: 0,
            window_working_set_peak_bytes: 0,
            peak_bytes: 0,
            limit_bytes,
            oom_kills: 0,
            thrash_kills: 0,
            major_faults: 0,
            active_sample_seconds: 0,
        })?;
        Ok(store)
    }

    fn write(&self, sample: &MeasuredTenantMemory) -> std::io::Result<()> {
        let mut encoded = [0u8; TELEMETRY_BYTES];
        let values = [
            sample.current_bytes,
            sample.working_set_bytes,
            sample.window_working_set_peak_bytes,
            sample.peak_bytes,
            sample.limit_bytes,
            sample.oom_kills,
            sample.thrash_kills,
            sample.major_faults,
            sample.active_sample_seconds,
        ];
        for (index, value) in values.into_iter().enumerate() {
            let start = index * 8;
            encoded[start..start + 8].copy_from_slice(&value.to_le_bytes());
        }
        self.0.write_all_at(&encoded, 0)
    }

    fn read(&self) -> Option<MeasuredTenantMemory> {
        let mut encoded = [0u8; TELEMETRY_BYTES];
        self.0.read_exact_at(&mut encoded, 0).ok()?;
        let at = |index: usize| {
            let start = index * 8;
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&encoded[start..start + 8]);
            u64::from_le_bytes(bytes)
        };
        let limit_bytes = at(4);
        if limit_bytes == 0 {
            return None;
        }
        Some(MeasuredTenantMemory {
            current_bytes: at(0),
            working_set_bytes: at(1),
            window_working_set_peak_bytes: at(2),
            peak_bytes: at(3),
            limit_bytes,
            oom_kills: at(5),
            thrash_kills: at(6),
            major_faults: at(7),
            active_sample_seconds: at(8),
        })
    }
}

pub(crate) fn initialize_telemetry(limit_bytes: u64) {
    match TelemetryStore::new(limit_bytes) {
        Ok(store) => {
            let _ = TELEMETRY.set(store);
        }
        Err(error) => crate::guest::log(&format!("memory telemetry store is unavailable: {error}")),
    }
}

pub(crate) fn publish_telemetry(sample: &MeasuredTenantMemory) {
    if let Some(store) = TELEMETRY.get() {
        let _ = store.write(sample);
    }
}

pub(crate) fn telemetry_snapshot() -> Option<MeasuredTenantMemory> {
    let stored = TELEMETRY.get()?.read()?;
    if stored.active_sample_seconds > 0 || stored.oom_kills > 0 || stored.thrash_kills > 0 {
        return Some(stored);
    }
    let live = read()?;
    let working_set = live.working_set_bytes();
    Some(MeasuredTenantMemory {
        current_bytes: live.current_bytes,
        working_set_bytes: working_set,
        window_working_set_peak_bytes: working_set,
        peak_bytes: working_set,
        limit_bytes: stored.limit_bytes,
        oom_kills: live.oom_kills,
        thrash_kills: stored.thrash_kills,
        major_faults: live.major_faults,
        active_sample_seconds: stored.active_sample_seconds,
    })
}

#[derive(Debug, Clone)]
pub(crate) struct Ceiling {
    pub limit_bytes: u64,
    procs_file: CString,
}

impl Ceiling {
    /// The file the tenant writes its own pid into, prepared here because the write happens
    /// between fork and exec, where nothing may allocate.
    pub(crate) fn procs_file(&self) -> &CString {
        &self.procs_file
    }
}

pub(crate) fn mount() -> Result<(), MountFailed> {
    crate::guest::mounts::cgroup2(CGROUP_ROOT)
}

/// The cgroup the tenant will be put in, limited before anything is in it. A kill takes every
/// process in it together: a tenant that forks would otherwise limp on without the one that
/// held its memory.
pub(crate) fn prepare(guest_total_bytes: u64) -> Result<Ceiling, String> {
    let limit_bytes = ceiling_for(guest_total_bytes);
    let unwritable = |path: &str, error: std::io::Error| format!("{path} could not be written: {error}");

    let subtree_control = format!("{CGROUP_ROOT}/cgroup.subtree_control");
    std::fs::write(&subtree_control, "+memory").map_err(|error| unwritable(&subtree_control, error))?;
    if let Err(error) = std::fs::create_dir(TENANT_CGROUP) {
        if error.kind() != std::io::ErrorKind::AlreadyExists {
            return Err(format!("{TENANT_CGROUP} could not be made: {error}"));
        }
    }
    for (name, value) in [
        ("memory.max", limit_bytes.to_string()),
        ("memory.swap.max", "0".to_string()),
        ("memory.oom.group", "1".to_string()),
    ] {
        let path = format!("{TENANT_CGROUP}/{name}");
        std::fs::write(&path, value).map_err(|error| unwritable(&path, error))?;
    }
    let procs_file = CString::new(format!("{TENANT_CGROUP}/cgroup.procs"))
        .map_err(|_| "the cgroup path holds a nul byte".to_string())?;
    Ok(Ceiling {
        limit_bytes,
        procs_file,
    })
}

/// Puts the calling process into the tenant's cgroup. Called by the forked child before it
/// execs, so it uses nothing that allocates: the path was made into a C string before the fork
/// and the pid is formatted on the stack.
pub(crate) fn join(procs_file: &CString) -> nix::Result<()> {
    let pid = nix::unistd::getpid().as_raw();
    let mut digits = [0u8; 20];
    let mut end = digits.len();
    let mut rest = pid.unsigned_abs();
    loop {
        end -= 1;
        digits[end] = b'0' + (rest % 10) as u8;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    let fd = nix::fcntl::open(
        procs_file.as_c_str(),
        nix::fcntl::OFlag::O_WRONLY | nix::fcntl::OFlag::O_CLOEXEC,
        nix::sys::stat::Mode::empty(),
    )?;
    let written = nix::unistd::write(&fd, &digits[end..]);
    drop(fd);
    written.map(|_| ())
}

/// Every process in the cgroup, with SIGKILL, at once.
pub(crate) fn kill_everything() -> std::io::Result<()> {
    std::fs::write(format!("{TENANT_CGROUP}/cgroup.kill"), "1")
}

pub(crate) fn read() -> Option<Reading> {
    let value = |name: &str| std::fs::read_to_string(format!("{TENANT_CGROUP}/{name}")).ok();
    let stat = value("memory.stat")?;
    Some(Reading {
        current_bytes: value("memory.current")?.trim().parse().ok()?,
        inactive_file_bytes: field(&stat, "inactive_file").unwrap_or(0),
        major_faults: field(&stat, "pgmajfault")?,
        oom_kills: field(&value("memory.events")?, "oom_kill")?,
    })
}

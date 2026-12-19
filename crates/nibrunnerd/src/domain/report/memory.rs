use guest_contract::filesystem::MeasuredTenantMemory;
use protocol::{TenantMemoryUsage, Timestamp};
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MemoryMeter {
    working_set_bytes: u64,
    window_peak_bytes: u64,
    deployment_peak_bytes: u64,
    limit_bytes: u64,
    cgroup_oom_kills: u64,
    cgroup_thrash_kills: u64,
    restart_oom_kills: u64,
    restart_thrash_kills: u64,
    major_faults: u64,
    active_sample_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    measured_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_raw: Option<RawCounters>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCounters {
    oom_kills: u64,
    thrash_kills: u64,
    major_faults: u64,
    active_sample_seconds: u64,
}

fn counter_delta(previous: Option<u64>, current: u64) -> u64 {
    match previous {
        Some(before) if current >= before => current - before,
        _ => current,
    }
}

impl MemoryMeter {
    pub(crate) fn observe_cgroup(&mut self, measured: MeasuredTenantMemory, at: Timestamp) {
        let prev = self.last_raw;
        self.working_set_bytes = measured.working_set_bytes;
        self.window_peak_bytes = measured
            .window_working_set_peak_bytes
            .max(measured.working_set_bytes);
        self.deployment_peak_bytes = self
            .deployment_peak_bytes
            .max(self.window_peak_bytes)
            .max(measured.peak_bytes);
        if measured.limit_bytes > 0 {
            self.limit_bytes = measured.limit_bytes;
        }
        self.cgroup_oom_kills = self
            .cgroup_oom_kills
            .saturating_add(counter_delta(prev.map(|r| r.oom_kills), measured.oom_kills));
        self.cgroup_thrash_kills = self
            .cgroup_thrash_kills
            .saturating_add(counter_delta(prev.map(|r| r.thrash_kills), measured.thrash_kills));
        self.major_faults = self
            .major_faults
            .saturating_add(counter_delta(prev.map(|r| r.major_faults), measured.major_faults));
        self.active_sample_seconds = self.active_sample_seconds.saturating_add(counter_delta(
            prev.map(|r| r.active_sample_seconds),
            measured.active_sample_seconds,
        ));
        self.last_raw = Some(RawCounters {
            oom_kills: measured.oom_kills,
            thrash_kills: measured.thrash_kills,
            major_faults: measured.major_faults,
            active_sample_seconds: measured.active_sample_seconds,
        });
        self.measured_at = Some(at);
    }

    pub(crate) fn observe_restart(&mut self, reason: &str, at: Timestamp, guest_memory_mib: u32) -> bool {
        let is_oom = reason.contains("running out of memory");
        let is_thrash = reason.contains("killed at its memory ceiling");
        if !is_oom && !is_thrash {
            return false;
        }
        if is_oom {
            self.restart_oom_kills = self.restart_oom_kills.saturating_add(1);
        }
        if is_thrash {
            self.restart_thrash_kills = self.restart_thrash_kills.saturating_add(1);
        }
        if self.limit_bytes == 0 && guest_memory_mib > 0 {
            let guest_bytes = u64::from(guest_memory_mib) * 1024 * 1024;
            let headroom = 32 * 1024 * 1024;
            let smallest = 64 * 1024 * 1024;
            let under = guest_bytes.saturating_sub(headroom);
            self.limit_bytes = if under < smallest { guest_bytes } else { under };
        }
        self.measured_at = Some(at);
        true
    }

    pub(crate) fn reported(&self) -> Option<TenantMemoryUsage> {
        let measured_at = self.measured_at.clone()?;
        Some(TenantMemoryUsage {
            working_set_bytes: self.working_set_bytes,
            window_peak_bytes: self.window_peak_bytes,
            deployment_peak_bytes: self.deployment_peak_bytes,
            limit_bytes: self.limit_bytes,
            oom_kills: self.cgroup_oom_kills.max(self.restart_oom_kills),
            thrash_kills: self.cgroup_thrash_kills.max(self.restart_thrash_kills),
            major_faults: self.major_faults,
            active_sample_seconds: self.active_sample_seconds,
            measured_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::observed_at;

    const MIB: u64 = 1024 * 1024;

    fn sample(
        ws_mib: u64,
        win_mib: u64,
        oom: u64,
        thrash: u64,
        faults: u64,
        secs: u64,
    ) -> MeasuredTenantMemory {
        MeasuredTenantMemory {
            current_bytes: (ws_mib + 16) * MIB,
            working_set_bytes: ws_mib * MIB,
            window_working_set_peak_bytes: win_mib * MIB,
            peak_bytes: win_mib * MIB,
            limit_bytes: 213 * MIB,
            oom_kills: oom,
            thrash_kills: thrash,
            major_faults: faults,
            active_sample_seconds: secs,
        }
    }

    #[test]
    fn memory_meter_accumulates_across_cold_boots_and_deduplicates_restart_oom_kills() {
        let mut meter = MemoryMeter::default();
        assert_eq!(meter.reported(), None);

        meter.observe_cgroup(sample(60, 80, 0, 0, 100, 60), observed_at());
        let first = meter.reported().unwrap();
        assert_eq!(first.working_set_bytes, 60 * MIB);
        assert_eq!(first.window_peak_bytes, 80 * MIB);
        assert_eq!(first.deployment_peak_bytes, 80 * MIB);
        assert_eq!(first.active_sample_seconds, 60);

        // Immediate OOM restart is counted before the next 60s sweep.
        assert!(meter.observe_restart(
            "the tenant exited (137): the kernel killed it for running out of memory at its ceiling of 213 MiB",
            observed_at(),
            256,
        ));
        assert_eq!(meter.reported().unwrap().oom_kills, 1);

        // Subsequent sweep sees the same cgroup oom_kill=1 and must not double-count.
        meter.observe_cgroup(sample(50, 190, 1, 0, 250, 120), observed_at());
        let after_sweep = meter.reported().unwrap();
        assert_eq!(after_sweep.oom_kills, 1);
        assert_eq!(after_sweep.deployment_peak_bytes, 190 * MIB);
        assert_eq!(after_sweep.major_faults, 250);
        assert_eq!(after_sweep.active_sample_seconds, 120);

        // Cold boot resets guest counters to lower values; deltas accumulate cleanly.
        meter.observe_cgroup(sample(40, 45, 0, 1, 30, 55), observed_at());
        let after_boot = meter.reported().unwrap();
        assert_eq!(after_boot.oom_kills, 1);
        assert_eq!(after_boot.thrash_kills, 1);
        assert_eq!(after_boot.major_faults, 280);
        assert_eq!(after_boot.active_sample_seconds, 175);
        assert_eq!(after_boot.window_peak_bytes, 45 * MIB);
        assert_eq!(after_boot.deployment_peak_bytes, 190 * MIB);
    }

    #[test]
    fn memory_meter_ignores_non_memory_restarts() {
        let mut meter = MemoryMeter::default();
        assert!(!meter.observe_restart(
            "the tenant exited (1); restart 1 of 5 in 500ms",
            observed_at(),
            256
        ));
        assert_eq!(meter.reported(), None);
    }
}

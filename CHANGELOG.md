# Changelog

## [2026.12.6] - 2026-12-20

### Fixes

- **host-services:** Raise the per-app host-services connection limit from 32 to 256 (host limit 512 to 2048) in `nibrunnerd` and `64` to `256` (with `RLIMIT_NOFILE` raise) in the guest S3 bridge so Litestream L2 compaction can open all uncompacted L1 objects concurrently without deadlocking; log per-app limit refusals at `WARN` and return `HTTP/1.1 503 Service Unavailable` with `Retry-After: 1` instead of closing with a silent EOF

## [2026.12.5] - 2026-12-20

### Fixes

- **proxy:** Hold HTTP requests in the activator during in-place deployment replacements (`InstancePlan::Replace`) by switching nftables to the activator before stopping the superseded guest, preserving routes across record swaps, and waiting for the new deployment to answer instead of returning immediate 502/503 responses (while keeping `InstancePlan::Stop` immediate for cross-node moves)

## [2026.12.4] - 2026-12-19

### Features

- **telemetry:** Export per-app tenant cgroup v2 working-set memory telemetry (`instances[].memory`, `versions.tenantMemory`) across sleep/wake cycles and expose per-app Prometheus memory gauges and kill counters

## [2026.12.3] - 2026-12-06

### Fixes

- Harden guest isolation (per-TAP IPv4 anti-spoofing, TAP `rp_filter=1`, `0440` jailer config permissions, atomic `0600` layer temp files, `config.squashfs` cleanup on stop, SQLite `secure_delete = ON`), drop unbounded hook response reads, rotate `NIBRUN_HOOK_TOKEN` across deployments, clean up probe directories on error, and recover cleanly from stale resize freeze markers

## [2026.12.2] - 2026-12-05

### Features

- **resources:** Add proportional cpu.weight, parent cgroup host reserves, and overhead-inclusive RAM admission

### Fixes

- **vm:** Reset cpu.max and cpu.weight explicitly when reusing jailer cgroups

## [2026.12.1] - 2026-12-04

### Features

- **proxy:** Render self-refreshing waiting page for browser 503 responses

## [2026.12.0] - 2026-12-03

### Features

- **guest-connections:** Add host-to-guest vsock 51008 control HTTP proxy and PID 1 bridge

## [2026.11.23] - 2026-11-29

### Features

- **host:** Verify required compute admission before daemon startup
- Admit VMMs through an optional host compute guard

## [2026.11.22] - 2026-11-28

### Fixes

- **host-services:** Keep host services open while a stopping guest runs its terminate hook

## [2026.11.21] - 2026-11-28

### Features

- Forward guest sign-in email through host services
- **runner:** Stage on-request deployments until their first request

### Documentation

- Allow active SMT on hosts whose operator admits every executable

## [2026.11.20] - 2026-11-27

### Features

- **volumes:** Retry rejected migrations with corrected writer settings (#396)
- **volumes:** Probe the destination writer before stopping the source (#393)
- **volumes:** Retire shared checkpoints after customer bucket cutover (#389)
- **volumes:** Migrate a shared disk to its requested customer writer (#388)
- **volumes:** Copy and verify detached images between ZeroFS writers (#387)
- **report:** Retain a sanitized boot failure across retry exhaustion (#382)
- **metrics:** Report outbound connections per app (#385)
- **volumes:** Run and recover customer disks on dedicated ZeroFS writers (#373)
- **volumes:** Stage durable customer writer configurations by app (#372)
- **volumes:** Bind customer NBD attachments to their writer and export (#371)
- **install:** Install isolated per-app ZeroFS service templates (#376)

### Fixes

- Record the test tenant's sha2 dependency in Cargo.lock
- **volumes:** Release failed placements on withdrawal or deletion (#400)
- **volumes:** Serve the committed disk while shared cleanup retries (#399)
- **volumes:** Recover the shared source on pre-commit cutover failure (#395)
- **volumes:** Serve the shared disk during migration preflight (#394)
- **proxy:** Bind cold HTTP listeners in the serving worker (#381)
- **reconcile:** Commit desired state before acknowledging its revision (#380)
- **host:** Refuse startup when persisted ownership is unreadable (#379)

### Documentation

- **volumes:** Document customer bucket ownership and independent recovery (#377)

### Maintenance

- Merge ilbertt/nibrunner main through v2026.11.17 (c4e981e)
- **guest:** Verify shared data survives invalid bucket credentials (#397)
- **guest:** Exercise sleeping volume migration during a writer outage (#391)
- **volumes:** Recover a guest disk independently from its S3 bucket (#374)

## [2026.11.19] - 2026-11-26

### Features

- Checkpoint measured and billable awake seconds per deployment

### Fixes

- Bound manifest probes after the tenant starts

## [2026.11.18] - 2026-11-26

### Features

- Inspect approved binary manifests in a disposable microVM
- Enforce fractional CPU quotas on boot and restore

### Fixes

- Stage the probe jail on the device-enabled state filesystem
- Retain bounded startup diagnostics for a failed probe
- Stage the probe with its full vCPU budget
- Wait for the probe drive before reading its payload

### Maintenance

- Report the manifest KVM check independently
- Inspect the guest fixture staged by the host

## [2026.11.17] - 2026-11-25

### Features

- Relay a guest's S3 traffic to a host service instead of handing it credentials

## [2026.11.16] - 2026-11-25

### Features

- Allow active host SMT on test hosts through host_security

### Documentation

- Work on main without branches or pull requests unless the owner asks

## [2026.11.15] - 2026-11-24

### Features

- Deliver deployment-bound guest lifecycle hooks
- Send sign-in codes to deployment-bound mailboxes
- Deliver workload credentials independently of guest readiness
- Deliver app-bound OIDC identity before tenant start and resume
- **protocol:** Recognize explicit customer volume storage (#369)

### Fixes

- Require a final SMTP acceptance for sign-in codes

### Refactoring

- **exports:** Open checkpoint readers through the owning volume backend (#368)
- **volumes:** Identify the app whose filesystem must flush (#367)

## [2026.11.14] - 2026-11-19

### Features

- **proxy:** **Breaking:** Require public addresses for JWKS endpoints (#365)

## [2026.11.13] - 2026-11-18

### Features

- **access:** **Breaking:** Derive JWT algorithms from trusted signing keys (#363)

## [2026.11.12] - 2026-11-13

### Features

- Manage detached HTTP proxy worker handoff (#359)
- Expose boot-slot queue metrics (#358)
- **metrics:** Expose HTTP worker metric snapshots (#357)

### Fixes

- Keep HTTP listeners across daemon restarts (#361)
- Provide a default guest executable search path (#360)
- Reserve startup polling for starting instances (#356)
- Skip format-time discard on ZeroFS NBD volumes (#355)
- Serialize reconciliation with request wakes (#354)

## [2026.11.11] - 2026-11-12

### Fixes

- Queue HTTP wakes when VM start slots are busy (#350)
- Defer health probes until guest initialization finishes (#351)

### Performance

- Use zstd fast mode for layer images (#352)

## [2026.11.10] - 2026-11-12

### Fixes

- Fail closed when tenant isolation cannot be verified (#348)

## [2026.11.9] - 2026-11-12

### Fixes

- Queue cron wakes while VM start slots are busy (#346)

## [2026.11.8] - 2026-11-12

### Features

- Run the HTTP proxy worker in its own process (#343)
- Serve HTTP through a transferable proxy worker (#340)
- Add the HTTP proxy worker control client (#337)
- **metrics:** Measure guest startup through readiness (#344)
- Expose guest startup checkpoints over vsock (#341)
- **metrics:** Measure guest clock handshake phases (#339)
- **metrics:** Measure cold VM boot phases (#334)
- **metrics:** Measure layer preparation phases (#332)
- Transfer HTTP listeners between processes (#329)
- **cron:** Preserve guest execution channels in a worker (#326)

### Fixes

- Coordinate HTTP log rotation across proxy workers (#333)
- **cron:** Keep running jobs alive across daemon restarts (#327)
- **logs:** Coordinate rotation across log writers (#325)

### Performance

- Move layer preparation to bounded blocking workers (#336)
- Detect guest control readiness sooner (#342)
- Write layer images directly to staged files (#335)
- Reuse downloaded artifact buffers (#338)
- Observe startup readiness every 50 ms (#331)
- Reduce executable layer packing cost (#330)

### Refactoring

- **proxy:** Allow listener ownership handoff (#328)
- **proxy:** Drain accepted HTTP connections (#323)
- **cron:** Inject the scheduled command executor (#324)

## [2026.11.7] - 2026-11-11

### Fixes

- **logs:** Preserve tenant line endings (#321)

## [2026.11.6] - 2026-11-10

### Features

- **vm:** Verify snapshot memory with fs-verity (#319)
- **storage:** Seal and measure fs-verity files (#315)
- **storage:** Enable verity on new ext4 host filesystems (#314)

### Fixes

- **vm:** Recover from hypervisor runtime failures (#318)
- **vm:** Preserve restart budgets when replacing snapshots (#317)

## [2026.11.5] - 2026-11-09

### Features

- **metrics:** Expose snapshot restore phase histograms (#311)
- **exports:** Select output format per export (#309)
- **exports:** Publish prepared directories locally (#307)

### Fixes

- **init:** Wait for guest control socket readiness (#310)
- **exports:** Preserve guest symlinks in bundles (#306)

## [2026.11.4] - 2026-11-08

### Features

- **api:** Tunnel deployment-scoped guest connections (#304)
- **config:** Configure a private guest service socket (#302)
- **guest:** Open deployment-fenced service connections (#301)

### Fixes

- **guest:** Backport the ext4 NULL folio correction (#298)

### Refactoring

- **ipc:** Share private host socket binding (#303)
- **state:** Share guest activity leases beyond cron (#299)

## [2026.11.3] - 2026-11-06

### Fixes

- **install:** Check storage in the host mount namespace (#296)

## [2026.11.2] - 2026-11-06

### Fixes

- **ci:** Stabilize integration checks (#294)
- **install:** Initialize signature-free host storage (#292)

## [2026.11.1] - 2026-11-04

### Features

- Report host CPU vulnerability status at startup (#286)
- **proxy:** Redirect the configured fallback hostname (#289)
- Reject hosts with active kernel samepage merging (#285)
- **Breaking:** Require host SMT to be disabled (#284)
- Publish structured tenant log records (#263)
- Report deployment cron registrations (#262)
- Initialize and mount configured host storage (#280)
- Include guest usage measurements in host reports (#261)

### Fixes

- **ci:** Elevate only integration test executables (#288)
- Reject snapshots from outdated guest images (#287)
- **start:** Bind applied inputs to service activations (#282)
- **start:** Persist unapplied service changes across invocations (#279)
- **install:** Allow default AWS credential providers (#274)

### Refactoring

- **config:** Name the fallback hostname origin_host (#290)

### Documentation

- Document host requirements for workload isolation (#283)

## [2026.11.0] - 2026-11-02

### Fixes

- **guest:** Update kernel and Debian base image (#272)

## [2026.10.7] - 2026-10-28

### Features

- Support configured JWKS URLs for JWT access policies (#258)
- **Breaking:** Configure per-app JWT access policies (#257)
- Verify JWT policies in the HTTP proxy (#255)

### Documentation

- Document Cloudflare Access setup (#259)

## [2026.10.6] - 2026-10-27

### Fixes

- Prevent external access to internal HTTP ports (#254)

## [2026.10.5] - 2026-10-22

### Fixes

- Mount devpts and send upgrade requests in origin form (#252)

## [2026.10.4] - 2026-10-14

### Fixes

- Forget reports for removed exports (#248)

### Maintenance

- Deploy docs on each release (#249)

## [2026.10.3] - 2026-10-07

### Features

- Derive VM CPU and memory limits from guest resources (#244)
- Bound concurrent VM boots and restores (#243)
- Bound HTTP concurrency across the host and per app (#242)
- Keep bounded HTTP request logs for each app (#239)

### Fixes

- Reserve VM memory for snapshots (#246)
- Report a start refused for want of a slot on a record, not only in a log (#241)
- Preserve USTAR paths when assembling OCI layers (#238)
- Synchronize guest clocks before resuming restored tenants (#237)

### Maintenance

- Cover popular remote OCI image unpacking in CI (#240)

## [2026.10.2] - 2026-10-04

### Features

- Pull digest-pinned images from public OCI registries (#234)
- Prepare OCI image layers on the host (#218)
- Assemble OCI image archives (#217)

### Documentation

- Consolidate OCI image guidance in layers (#235)

## [2026.10.1] - 2026-10-04

### Features

- Require the Firecracker jailer for every microVM (#232)
- Isolate VMM children in private mount namespaces (#227)
- Stage trusted VM inputs for jail rebuilding (#226)
- Reserve stable non-root identities during installation (#224)
- Readopt VMMs from their recorded root and identity (#222)
- Assign persistent TAPs to non-root VMMs (#220)
- **exports:** Include the app crontab in export bundles (#216)

### Fixes

- Verify and atomically publish microVM snapshots (#212)
- Publish snapshots through a private exchange (#228)
- Verify recorded VMM peers before API commands (#223)
- Reach guest services through their VMM directory (#219)
- Protect private guest sockets from path replacement (#214)
- Persist host identity from accepted desired state (#209)

### Refactoring

- Share guest channel attachment across boot and readoption (#225)
- Separate VMM command construction from supervision (#221)

### Documentation

- Explain automatic jailer isolation in host setup (#230)

### Maintenance

- Prove jailed VMM isolation across sleep and readoption (#229)
- Embed the matching Firecracker jailer (#211)

## [2026.10.0] - 2026-10-03

### Features

- Schedule and cancel cron jobs on the host (#202)
- Dispatch guest cron commands and collect their output (#201)
- Drain cron runs before stopping their deployment (#203)
- Track due cron jobs and keep active guests awake (#200)
- Receive crontabs from current guest deployments (#199)
- Execute cron commands inside the guest (#198)
- Persist deployment-scoped cron registrations (#197)
- Parse crontabs in the configured host time zone (#196)
- Define the guest cron execution transport (#195)
- Register guest cron jobs with crontab (#194)
- Define crontab registration and host policy (#192)

### Fixes

- Recheck sleep eligibility under the transition lock (#191)
- Release activator pools when their apps are removed (#189)

### Documentation

- Explain guest crontabs and host scheduling policy (#205)

### Maintenance

- Require fresh cron registration after deployment replacement (#207)
- Cover cron execution and scheduled guest lifecycle (#204)
- Remove CLAUDE.md symlink and clarify PR guidance (#193)
- Cancel superseded pull request runs (#190)
- Bound the drain of an expired app lifetime (#188)
- Keep an app awake while a quiet request is open (#183)
- Run the new artifact when replacing a sleeping deployment (#186)
- The ports an app names besides its HTTP one (#150)
- Isolate the new owner of a reused slot (#185)
- A tenant's output, its restarts and its silence (#149)
- Recover a killed microVM without disturbing its neighbour (#187)
- Isolation asked of the kernel rather than of the ruleset's text (#148)
- Concurrent callers restore one guest and all receive answers (#182)
- A volume belongs to one app and keeps what that app put in it (#147)
- Sleep and wake, from the caller's side (#146)
- What the document names, what it stops naming, and what the report claims (#143)
- A lane that boots real microVMs, and the tenant it boots (#141)

## [2026.9.1] - 2026-09-30

### Fixes

- Require complete braced environment references (#180)

## [2026.9.0] - 2026-09-29

Initial release.

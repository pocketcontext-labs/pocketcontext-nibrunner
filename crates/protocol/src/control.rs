#[cfg(feature = "schema")]
use std::borrow::Cow;

#[cfg(feature = "schema")]
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Serialize};

use crate::access::AccessPolicy;
use crate::cron::CronListing;
use crate::domain::*;
use crate::wire::*;

/// The whole of an instance's activation policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum DesiredInstanceState {
    /// Keeps the microVM up.
    Running,
    /// Brings the microVM up for the first deploy and for every request that finds it asleep, and
    /// lets it sleep again once it has been quiet for `idleTimeoutMs`.
    OnRequest,
    /// Takes the microVM down and leaves the app reachable enough to say so.
    Stopped,
}

impl DesiredInstanceState {
    pub fn as_str(self) -> &'static str {
        match self {
            DesiredInstanceState::Running => "running",
            DesiredInstanceState::OnRequest => "on-request",
            DesiredInstanceState::Stopped => "stopped",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum DesiredPresence {
    Present,
    Absent,
}

pub const MAX_LAYERS: usize = 8;

/// An object in the store the host's `artifacts.store_url` names, checked against `digest`
/// before anything is made from it. The digest is the whole of what is checked: a `sizeBytes`
/// beside it, which a document used to carry, is read past.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct StoredObject {
    pub digest: Sha256Digest,
    /// Where the object lives in the store.
    pub object_key: ObjectKey,
}

/// One read-only layer of the root filesystem an instance boots into. Layers stack in the order
/// the document lists them, first at the bottom, and the app's volume is stacked writable over
/// all of them. The kind says what the object is, and so what the host does with it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "kebab-case", rename_all_fields = "camelCase")]
pub enum DesiredLayer {
    /// An OCI image for Linux x86_64, from an artifact-store archive or public registry. Its image
    /// configuration does not replace the instance's explicit command or guest account.
    Oci {
        #[serde(flatten)]
        source: OciSource,
    },
    /// A squashfs or ext4 image, attached as it was uploaded.
    Filesystem {
        #[serde(flatten)]
        object: StoredObject,
    },
    /// One program, packed into an image at `destinationPath` and run the way this host has
    /// always run one: by the guest's own init, with the app's arguments and environment.
    Executable {
        #[serde(flatten)]
        object: StoredObject,
        destination_path: ExecutablePath,
    },
}

impl DesiredLayer {
    pub fn digest(&self) -> &Sha256Digest {
        match self {
            Self::Oci {
                source: OciSource::Registry { digest, .. },
            } => digest,
            Self::Oci {
                source: OciSource::Archive(object),
            }
            | Self::Filesystem { object }
            | Self::Executable { object, .. } => &object.digest,
        }
    }

    pub fn stored_object(&self) -> Option<&StoredObject> {
        match self {
            Self::Oci {
                source: OciSource::Registry { .. },
            } => None,
            Self::Oci {
                source: OciSource::Archive(object),
            }
            | Self::Filesystem { object }
            | Self::Executable { object, .. } => Some(object),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(transform = oci_source_rules))]
#[serde(untagged)]
pub enum OciSource {
    Archive(StoredObject),
    Registry {
        repository: OciRepository,
        digest: Sha256Digest,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OciSourceFields {
    digest: Sha256Digest,
    #[serde(default, deserialize_with = "present_source_field")]
    object_key: Option<ObjectKey>,
    #[serde(default, deserialize_with = "present_source_field")]
    repository: Option<OciRepository>,
}

fn present_source_field<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

impl<'de> Deserialize<'de> for OciSource {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let fields = OciSourceFields::deserialize(deserializer)?;
        match (fields.object_key, fields.repository) {
            (Some(object_key), None) => Ok(Self::Archive(StoredObject {
                digest: fields.digest,
                object_key,
            })),
            (None, Some(repository)) => Ok(Self::Registry {
                repository,
                digest: fields.digest,
            }),
            _ => Err(serde::de::Error::custom(
                "an OCI layer names exactly one of objectKey or repository",
            )),
        }
    }
}

#[cfg(feature = "schema")]
fn oci_source_rules(schema: &mut Schema) {
    if let Some(variants) = schema.get_mut("anyOf").and_then(serde_json::Value::as_array_mut) {
        for (variant, other_source) in variants.iter_mut().zip(["repository", "objectKey"]) {
            variant
                .as_object_mut()
                .expect("OCI source variants are object schemas")
                .insert("not".into(), serde_json::json!({ "required": [other_source] }));
        }
    }
}

#[cfg(feature = "schema")]
const OCI_REPOSITORY_PATTERN: &str = r"^(localhost|[a-z0-9]+([.-][a-z0-9]+)*\.[a-z0-9]+(-[a-z0-9]+)*)(:[0-9]{1,5})?(/[a-z0-9]([a-z0-9._-]*[a-z0-9])?)+$";
const MAX_OCI_REPOSITORY_LENGTH: usize = 255;

fn is_oci_repository(value: &str) -> bool {
    let Some((registry, repository)) = value.split_once('/') else {
        return false;
    };
    let host = match registry.split_once(':') {
        Some((host, port))
            if !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit()) =>
        {
            host
        }
        Some(_) => return false,
        None => registry,
    };
    let alphanumeric = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let host_valid = (host == "localhost" || host.contains('.'))
        && host
            .split(['.', '-'])
            .all(|part| !part.is_empty() && part.bytes().all(alphanumeric));
    value.len() <= MAX_OCI_REPOSITORY_LENGTH
        && host_valid
        && repository.split('/').all(|part| {
            part.as_bytes().first().is_some_and(|b| alphanumeric(*b))
                && part.as_bytes().last().is_some_and(|b| alphanumeric(*b))
                && part
                    .bytes()
                    .all(|b| alphanumeric(b) || matches!(b, b'.' | b'_' | b'-'))
        })
}

validated_string!(
    OciRepository,
    "OCI repository",
    "a lowercase registry hostname and repository path, without a scheme, tag or digest",
    is_oci_repository,
    { "pattern": OCI_REPOSITORY_PATTERN, "maxLength": MAX_OCI_REPOSITORY_LENGTH }
);

/// Where the guest's init lives in a stacked root, and so the one place a program cannot be put.
pub const INIT_PATH: &str = "/sbin/init";

fn is_executable_path(path: &str) -> bool {
    is_guest_path(path) && path != "/" && path != INIT_PATH
}

validated_string!(
    /// Where an executable layer's program sits: a file, so not `/`, and not what starts it.
    ExecutablePath,
    "destinationPath",
    "an absolute path to a file other than /sbin/init",
    is_executable_path,
    {
        "pattern": GUEST_PATH_PATTERN,
        "maxLength": MAX_GUEST_PATH_LENGTH,
        "not": { "enum": ["/", INIT_PATH] }
    }
);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SignInEmail {
    pub recipient: SignInMailbox,
}

/// Services the host offers the guest over vsock instead of credentials in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct HostServices {
    /// Forward the guest's S3 traffic to the host's service socket: the guest gets an endpoint on
    /// `127.0.0.1:9000` and static placeholder keys, and no workload identity.
    pub s3: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(!try_from, transform = desired_instance_rules))]
#[serde(rename_all = "camelCase", try_from = "DesiredInstanceFields")]
pub struct DesiredInstance {
    pub app_id: AppId,
    /// A running instance is replaced when this changes, and only then: a new layer or config
    /// under the same `deploymentId` is not picked up.
    pub deployment_id: DeploymentId,
    /// One of this document's `volumes`, mounted in the guest as the app's data directory.
    pub volume_id: VolumeId,
    pub desired_state: DesiredInstanceState,
    /// Stage this on-request deployment asleep. Its first request boots the new configuration.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub defer_until_request: bool,
    /// How long an `on-request` instance stays up after its last request before it sleeps: the
    /// older spelling of `activation.sleepWhen`, refused beside it. 300000 when neither is named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_ms: Option<IdleTimeoutMs>,
    /// What puts this instance to sleep and what tells the host it is ready. A `sleepWhen` other
    /// than `never` is refused on anything but an `on-request` instance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activation: Option<ActivationPolicy>,
    /// The root filesystem, bottom layer first. At least one; at most `MAX_LAYERS`.
    pub layers: Vec<DesiredLayer>,
    pub config: AppConfig,
    /// What the HTTP proxy routes to this app's `httpPort`. Empty for an app nothing outside needs
    /// to reach by name.
    pub hostnames: Vec<AppHostname>,
    /// The access policy for every HTTP hostname.
    pub access: AccessPolicy,
    /// Submit six-digit sign-in codes to this mailbox through the host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in_email: Option<SignInEmail>,
    /// What the host serves this guest over vsock instead of credentials inside it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_services: Option<HostServices>,
}

impl DesiredInstance {
    pub fn host_s3(&self) -> bool {
        self.host_services.is_some_and(|services| services.s3)
    }

    /// The policy this instance runs under, whichever of the two spellings its document used.
    /// A document that used neither is one written before either existed, and means what it
    /// meant then.
    pub fn activation(&self) -> ActivationPolicy {
        self.activation.unwrap_or_else(|| ActivationPolicy {
            sleep_when: match self.desired_state {
                DesiredInstanceState::OnRequest => SleepPolicy::TrafficIdle {
                    timeout_ms: self.idle_timeout_ms.unwrap_or(DEFAULT_IDLE_TIMEOUT),
                },
                DesiredInstanceState::Running | DesiredInstanceState::Stopped => SleepPolicy::Never,
            },
        })
    }
}

// The document is read once and refused whole, so a pair of fields that disagree about when an
// instance sleeps is caught here rather than by whichever loop read one of them first.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DesiredInstanceFields {
    app_id: AppId,
    deployment_id: DeploymentId,
    volume_id: VolumeId,
    desired_state: DesiredInstanceState,
    #[serde(default)]
    defer_until_request: bool,
    #[serde(default)]
    idle_timeout_ms: Option<IdleTimeoutMs>,
    #[serde(default)]
    activation: Option<ActivationPolicy>,
    layers: Vec<DesiredLayer>,
    config: AppConfig,
    hostnames: Vec<AppHostname>,
    access: AccessPolicy,
    sign_in_email: Option<SignInEmail>,
    #[serde(default)]
    host_services: Option<HostServices>,
}

impl TryFrom<DesiredInstanceFields> for DesiredInstance {
    type Error = InvalidValue;

    fn try_from(fields: DesiredInstanceFields) -> Result<Self, Self::Error> {
        if fields.defer_until_request && fields.desired_state != DesiredInstanceState::OnRequest {
            return Err(InvalidValue::new_public(
                "only an on-request instance may defer until a request",
            ));
        }
        if fields.activation.is_some() && fields.idle_timeout_ms.is_some() {
            return Err(InvalidValue::new_public(
                "activation and idleTimeoutMs both say when an instance sleeps; name one",
            ));
        }
        if let Some(policy) = &fields.activation {
            if fields.desired_state != DesiredInstanceState::OnRequest
                && policy.sleep_when != SleepPolicy::Never
            {
                return Err(InvalidValue::new_public(
                    "only an on-request instance may name a sleepWhen other than never, because nothing would wake it again",
                ));
            }
        }
        if fields.host_services.is_some_and(|services| services.s3)
            && fields
                .config
                .command
                .environment
                .iter()
                .any(|(name, _)| name == "AWS_WORKLOAD_IDENTITY")
        {
            return Err(InvalidValue::new_public(
                "hostServices.s3 replaces the workload identity; drop AWS_WORKLOAD_IDENTITY from the environment",
            ));
        }
        if fields.layers.is_empty() {
            return Err(InvalidValue::new_public(
                "an instance names at least one layer, because a microVM boots from something",
            ));
        }
        if fields.layers.len() > MAX_LAYERS {
            return Err(InvalidValue::new_public(&format!(
                "an instance names at most {MAX_LAYERS} layers, because a microVM has that many drives to give them"
            )));
        }
        Ok(Self {
            app_id: fields.app_id,
            deployment_id: fields.deployment_id,
            volume_id: fields.volume_id,
            desired_state: fields.desired_state,
            defer_until_request: fields.defer_until_request,
            idle_timeout_ms: fields.idle_timeout_ms,
            activation: fields.activation,
            layers: fields.layers,
            config: fields.config,
            hostnames: fields.hostnames,
            access: fields.access,
            sign_in_email: fields.sign_in_email,
            host_services: fields.host_services,
        })
    }
}

// What `TryFrom<DesiredInstanceFields>` refuses, said in the schema's words so a document an editor
// passes is one this host takes.
#[cfg(feature = "schema")]
fn desired_instance_rules(schema: &mut schemars::Schema) {
    schema.insert("allOf".into(), serde_json::json!([{
        "if": { "required": ["deferUntilRequest"], "properties": { "deferUntilRequest": { "const": true } } },
        "then": { "properties": { "desiredState": { "const": "on-request" } } }
    }]));
    schema.insert(
        "not".into(),
        serde_json::json!({ "required": ["activation", "idleTimeoutMs"] }),
    );
    schema.insert(
        "if".into(),
        serde_json::json!({
            "required": ["activation"],
            "properties": { "desiredState": { "not": { "const": "on-request" } } }
        }),
    );
    schema.insert(
        "then".into(),
        serde_json::json!({
            "properties": {
                "activation": { "properties": { "sleepWhen": { "properties": { "kind": { "const": "never" } } } } }
            }
        }),
    );
    if let Some(layers) = schema
        .get_mut("properties")
        .and_then(|properties| properties.get_mut("layers"))
        .and_then(serde_json::Value::as_object_mut)
    {
        layers.insert("minItems".into(), serde_json::json!(1));
        layers.insert("maxItems".into(), serde_json::json!(MAX_LAYERS));
    }
}

/// What a volume holds before its app has written a byte: an archive in the store — a tar,
/// gzipped or not, or a zip — unpacked under `destinationPath` in the app's root as the volume is
/// formatted. That happens once, so this is read once: a volume already formatted is its app's,
/// and a change here does nothing to it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct InitialContents {
    #[serde(flatten)]
    pub object: StoredObject,
    /// The directory the archive's entries land under, as the app sees it. Made if no layer holds
    /// it, and given — with everything unpacked into it — to the uid the program runs as.
    pub destination_path: GuestPath,
}

/// A local-file volume maintenance request. The host records the result against its
/// immutable operation ID before the control plane changes the guest allocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct LocalResize {
    pub request_id: String,
    pub from_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum ResizeOutcome {
    Pending,
    Applied,
    Refused,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct LocalResizeReport {
    pub request_id: String,
    pub outcome: ResizeOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct DesiredVolume {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_resize: Option<LocalResize>,
    pub volume_id: VolumeId,
    pub app_id: AppId,
    pub size_bytes: u64,
    pub desired_state: DesiredPresence,
    /// Dedicated S3-compatible storage for this volume. Null selects the host backend.
    // Earlier desired documents predate this field. New writers must select storage explicitly.
    #[serde(default, deserialize_with = "crate::storage::storage")]
    #[cfg_attr(feature = "schema", schemars(!default, schema_with = "Option::<crate::S3VolumeStorage>::json_schema"))]
    pub storage: Option<crate::S3VolumeStorage>,
    /// Absent for a volume that starts empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_contents: Option<InitialContents>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct DesiredCheckpoint {
    pub checkpoint_id: CheckpointId,
    pub volume_id: VolumeId,
    pub desired_state: DesiredPresence,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct DesiredExport {
    pub export_id: ExportId,
    pub app_id: AppId,
    pub volume_id: VolumeId,
    pub object_key: ObjectKey,
    pub format: ExportFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<TenantEnvironment>,
    pub desired_state: DesiredPresence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ExportFormat {
    TarGzip,
    Directory,
}

/// What one host should be running. The daemon watches this document at the path its
/// `paths.desired_state_file` names and converges on every change to it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct HostDesiredState {
    pub host_id: HostId,
    /// What whoever wrote this document calls this version of it, carried back in the report as
    /// `acceptedRevision`. Nothing on the host reads it: it is not ordered and not checked
    /// against the one before it, so a document may name any version it likes. Required, so that
    /// a control plane can always ask which of its own versions a host is on — and so a host
    /// answering with one nobody wrote is impossible.
    pub revision: Revision,
    pub volumes: Vec<DesiredVolume>,
    pub instances: Vec<DesiredInstance>,
    pub checkpoints: Vec<DesiredCheckpoint>,
    pub exports: Vec<DesiredExport>,
}

/// A tenant restart as the host heard of it: what the guest said, and when it said it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ReportedRestart {
    pub at: Timestamp,
    #[serde(flatten)]
    pub restart: TenantRestart,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum HookEvent {
    Suspend,
    Resume,
    Terminate,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum HookOutcome {
    Ok,
    Error,
    Timeout,
    Unreachable,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ReportedHook {
    pub event: HookEvent,
    pub outcome: HookOutcome,
    pub time: Timestamp,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AwakeCounter {
    pub measured_seconds: u64,
    pub billable_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ReportedInstance {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awake_counter: Option<AwakeCounter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<TenantMemoryUsage>,
    pub app_id: AppId,
    pub deployment_id: DeploymentId,
    pub state: InstanceState,
    #[serde(deserialize_with = "Option::deserialize")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "Option::<ComputeUsage>::json_schema")
    )]
    pub compute: Option<ComputeUsage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_port: Option<HostPort>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_ipv4: Option<Ipv4Address>,
    /// The layers the running microVM was booted from, bottom first. Empty until one has been.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layer_digests: Vec<Sha256Digest>,
    /// Times the supervisor inside the guest has restarted the tenant since this host last booted
    /// the app afresh. A restore from a snapshot keeps the count; a cold boot starts it over.
    pub restart_count: u32,
    /// The last of those restarts. Absent until there has been one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_restart: Option<ReportedRestart>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_hook: Option<ReportedHook>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<Timestamp>,
    /// When the instance first became what the document asks of it, for the `deploymentId` and
    /// `desiredState` it now carries. Absent while it is still on its way there, and for a
    /// deployment this host was not there to see arrive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub converged_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<StateMessage>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ReportedVolume {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_resize: Option<LocalResizeReport>,
    pub volume_id: VolumeId,
    pub app_id: AppId,
    pub state: VolumeState,
    pub size_bytes: u64,
    #[serde(deserialize_with = "Option::deserialize")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "Option::<FilesystemUsage>::json_schema")
    )]
    pub usage: Option<FilesystemUsage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_prefix: Option<ObjectKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<StateMessage>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ReportedCheckpoint {
    pub checkpoint_id: CheckpointId,
    pub volume_id: VolumeId,
    pub state: CheckpointState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<StateMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<StateMessage>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ReportedExport {
    pub export_id: ExportId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_id: Option<CheckpointId>,
    pub state: ExportState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<StateMessage>,
}

/// What one host is running, as the daemon last wrote it to `reported.json` in its
/// `paths.state_dir`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct HostReportedState {
    pub host_id: HostId,
    pub reported_at: Timestamp,
    pub state: HostState,
    /// What the machine has.
    pub capacity: HostCapacity,
    /// What is left once every booted app is taken off.
    pub allocatable: HostCapacity,
    pub versions: HostVersions,
    #[serde(deserialize_with = "Option::deserialize")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "Option::<Vec<CronListing>>::json_schema")
    )]
    pub cron: Option<Vec<CronListing>>,
    pub volumes: Vec<ReportedVolume>,
    pub instances: Vec<ReportedInstance>,
    pub checkpoints: Vec<ReportedCheckpoint>,
    pub exports: Vec<ReportedExport>,
    /// The document this host is converging on, as `sha256sum` reads the file it came from.
    /// Absent until one has been taken up. A control plane checks it against the write it made
    /// to learn that this host is on that document rather than on the one before it — which is
    /// what `instances` alone cannot say about a document that changed nothing about an app.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_digest: Option<Sha256Digest>,
    /// The `revision` that document named, if it named one — the control plane's own word for
    /// what this host is converging on, beside the digest that is this host's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_revision: Option<Revision>,
    /// Set when the last document this host was handed was refused — malformed, or not the
    /// document this host reads — and cleared when a readable one is taken up. A control plane
    /// that only reads this file learns from it that its last write did not land, and why.
    #[serde(default)]
    pub message: Option<StateMessage>,
}

//! Pure, strict contracts and planning for the native-client MCP setup wizard.
//!
//! Native clients own OAuth, tokens, MCP transport, and consent. These types never
//! perform I/O or promote a successful configuration command into authentication.
use crate::{
    contracts::{Cloud as FalconCloud, Diagnostic},
    sha256_hex,
};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const SCHEMA_VERSION: u32 = 1;
pub const MAX_STATE_BYTES: u64 = 256 * 1024;
pub const MAX_DISCOVERY_BYTES: u64 = 1024 * 1024;
pub const MAX_COMMAND_BYTES: usize = 256 * 1024;
pub const SEARCH_TOOL: &str = "falcon_search_ngsiem";
/// A server offers search directly, or lists it with `search_tools` and runs it with `execute_tool`.
pub const SEARCH_TOOLS: [&str; 3] = [SEARCH_TOOL, "search_tools", "execute_tool"];
pub const SOURCE_REVIEWED: &str = "2026-11-06";
const HOST_SOURCES_REVIEWED: &str = "2026-11-08";
const VSCODE_CIMD_MINIMUM: (u32, u32, u32) = (1, 106, 0);

/// VS Code 1.106 introduced CIMD; prerelease/unknown version strings are inconclusive.
pub fn vscode_supports_cimd(version: &str) -> bool {
    let Some(line) = version.lines().next() else {
        return false;
    };
    let parts: Vec<_> = line.trim().split('.').collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|part| part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let parsed: Option<Vec<u32>> = parts.iter().map(|part| part.parse().ok()).collect();
    parsed.is_some_and(|parts| (parts[0], parts[1], parts[2]) >= VSCODE_CIMD_MINIMUM)
}

pub fn claude_supports_cimd(version: &str) -> bool {
    let version = version.split_whitespace().next().unwrap_or_default();
    let parts: Option<Vec<u32>> = version.split('.').map(|part| part.parse().ok()).collect();
    parts.is_some_and(|parts| parts.len() == 3 && (parts[0], parts[1], parts[2]) >= (2, 1, 81))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ClientKind {
    Codex,
    VsCode,
    ClaudeCode,
    CopilotCli,
    CopilotApp,
    CopilotVscode,
    External,
}
impl ClientKind {
    pub fn is_native(self) -> bool {
        self != Self::External
    }
    pub fn needs_executable(self) -> bool {
        matches!(self, Self::Codex | Self::VsCode | Self::ClaudeCode)
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Codex => "Codex CLI",
            Self::VsCode => "VS Code Local harness",
            Self::ClaudeCode => "Claude Code",
            Self::CopilotCli => "GitHub Copilot CLI",
            Self::CopilotApp => "GitHub Copilot app",
            Self::CopilotVscode => "VS Code Copilot harness",
            Self::External => "Other agent",
        }
    }
    pub fn install_url(self) -> Option<&'static str> {
        match self {
            Self::Codex => Some("https://developers.openai.com/codex/cli/"),
            Self::VsCode => Some("https://code.visualstudio.com/download"),
            Self::ClaudeCode => Some("https://code.claude.com/docs/en/setup"),
            _ => None,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum Cloud {
    Us1,
    Us2,
    Eu1,
}
impl Cloud {
    pub const ALL: [Self; 3] = [Self::Us1, Self::Us2, Self::Eu1];

    pub fn falcon_cloud(self) -> FalconCloud {
        match self {
            Self::Us1 => FalconCloud::Us1,
            Self::Us2 => FalconCloud::Us2,
            Self::Eu1 => FalconCloud::Eu1,
        }
    }

    pub fn label(self) -> &'static str {
        self.falcon_cloud().label()
    }

    pub fn endpoint(self) -> &'static str {
        match self {
            Self::Us1 => "https://mcp.crowdstrike.com/v1",
            Self::Us2 => "https://mcp.us-2.crowdstrike.com/v1",
            Self::Eu1 => "https://mcp.eu-1.crowdstrike.com/v1",
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "mode", rename_all = "kebab-case", deny_unknown_fields)]
pub enum RegistrationMode {
    Cimd {
        metadata_url: String,
        /// Legacy field retained for saved selections and reviewed plan hashes.
        #[serde(default = "legacy_allowlist_default")]
        allowlist_confirmed: bool,
    },
    Manual {
        client_id: String,
        callback_url: String,
    },
    ApiClient {
        credentials_file: String,
    },
    HostManaged {},
}
fn legacy_allowlist_default() -> bool {
    true
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub client: ClientKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    pub cloud: Cloud,
    pub server_name: String,
    pub registration: RegistrationMode,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ClientObservation {
    pub client: ClientKind,
    /// Absolute, canonical executable discovered locally; never accepted from a request.
    pub executable: String,
    pub executable_sha256: String,
    pub version: String,
    pub supports_http: bool,
    pub supports_cimd: bool,
    pub supports_manual: bool,
    pub supports_login: bool,
    pub capability_sha256: String,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum SetupPhase {
    New,
    Selected,
    InstallationRequired,
    ReviewRequired,
    CommandPending,
    AuthenticationRequired,
    Authenticated,
    ToolDiscoveryVerified,
    AdvancedPending,
    Cancelled,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum AuthenticationEvidence {
    None,
    UserConfirmed,
    SavedHostToolDiscovery,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum PlanOperation {
    Configure,
    Authenticate,
    Recover,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeCommand {
    pub program: String,
    pub args: Vec<String>,
    pub interactive: bool,
    pub timeout_seconds: u32,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ConfigBaseline {
    pub path: String,
    /// None means absent. A zero-byte existing file still has a digest.
    pub sha256: Option<String>,
    pub server: ExistingServer,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ExistingServer {
    Absent,
    Same,
    Collision,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SetupPlan {
    pub schema_version: u32,
    pub state_revision: u64,
    pub operation: PlanOperation,
    pub selection: Selection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<ClientObservation>,
    pub baseline: ConfigBaseline,
    pub commands: Vec<NativeCommand>,
    pub changes: Vec<String>,
    pub backup_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_write_sha256: Option<String>,
    pub confirmation_sha256: String,
}
impl SetupPlan {
    /// A plan without a command or a file to write only describes the current state.
    pub fn runs_something(&self) -> bool {
        !self.commands.is_empty() || self.config_write_sha256.is_some()
    }
    pub fn digest(&self) -> Result<String, Diagnostic> {
        let mut payload = self.clone();
        payload.confirmation_sha256.clear();
        let bytes = serde_json::to_vec(&payload)
            .map_err(|_| error("SETUP_SERIALIZATION", "Cannot fingerprint setup plan."))?;
        Ok(sha256_hex(&bytes))
    }
    pub fn validate(&self) -> Result<(), Diagnostic> {
        self.selection.validate()?;
        if self.schema_version != SCHEMA_VERSION
            || self
                .config_write_sha256
                .as_deref()
                .is_some_and(|hash| !is_digest(hash))
            || self.confirmation_sha256 != self.digest()?
        {
            return Err(error(
                "SETUP_PLAN_INTEGRITY",
                "Setup plan is invalid or changed. Preview again.",
            ));
        }
        Ok(())
    }
    /// Check recovery eligibility without asserting that the original add was dispatched.
    pub fn validate_recovery_origin(&self) -> Result<(), Diagnostic> {
        self.validate()?;
        let client = self.client.as_ref().ok_or_else(|| {
            error(
                "SETUP_RECOVERY_ORIGIN",
                "Recovery needs the original reviewed Codex CIMD add plan.",
            )
        })?;
        if self.operation != PlanOperation::Configure
            || self.selection.client != ClientKind::Codex
            || !matches!(self.selection.registration, RegistrationMode::Cimd { .. })
            || self.baseline.server != ExistingServer::Absent
            || !Path::new(&self.baseline.path).is_absolute()
            || self
                .baseline
                .sha256
                .as_deref()
                .is_some_and(|hash| !is_digest(hash))
            || self.config_write_sha256.is_some()
            || client.client != ClientKind::Codex
            || !Path::new(&client.executable).is_absolute()
            || !is_digest(&client.executable_sha256)
            || !is_digest(&client.capability_sha256)
            || client.version.len() > 160
            || !client.supports_http
            || !client.supports_cimd
            || self.commands
                != vec![NativeCommand {
                    program: client.executable.clone(),
                    args: configure_args(&self.selection, client)?,
                    interactive: true,
                    timeout_seconds: 300,
                }]
        {
            return Err(error(
                "SETUP_RECOVERY_ORIGIN",
                "Recovery needs the original reviewed fresh Codex CIMD add plan; an existing entry or another registration is insufficient.",
            ));
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SetupState {
    pub schema_version: u32,
    pub revision: u64,
    pub phase: SetupPhase,
    pub selection: Option<Selection>,
    pub clients: Vec<ClientObservation>,
    pub plan: Option<SetupPlan>,
    pub configured: bool,
    pub authentication_evidence: AuthenticationEvidence,
    pub configured_sha256: Option<String>,
    pub discovery_sha256: Option<String>,
    /// Whether the saved host report listed the available search tool. Absent when it does not tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search_tool_available: Option<bool>,
    pub last_notice: Option<String>,
    /// Original acknowledged fresh Codex CIMD add; eligibility is not dispatch proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_origin: Option<SetupPlan>,
}
impl Default for SetupState {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            revision: 0,
            phase: SetupPhase::New,
            selection: None,
            clients: Vec::new(),
            plan: None,
            configured: false,
            authentication_evidence: AuthenticationEvidence::None,
            configured_sha256: None,
            discovery_sha256: None,
            search_tool_available: None,
            last_notice: None,
            recovery_origin: None,
        }
    }
}
impl SetupState {
    pub fn validate(&self) -> Result<(), Diagnostic> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(error(
                "SETUP_VERSION",
                "Only setup schema_version 1 is supported.",
            ));
        }
        if let Some(selection) = &self.selection {
            selection.validate()?;
        }
        for client in &self.clients {
            if !Path::new(&client.executable).is_absolute()
                || !is_digest(&client.executable_sha256)
                || !is_digest(&client.capability_sha256)
                || client.version.len() > 160
            {
                return Err(error(
                    "SETUP_STATE",
                    "Stored client observation is invalid. Re-detect clients.",
                ));
            }
        }
        if let Some(plan) = &self.plan {
            plan.validate()?;
            if self.selection.as_ref() != Some(&plan.selection)
                || plan.state_revision != self.revision
            {
                return Err(error(
                    "SETUP_STATE",
                    "Stored plan does not match the current selection and revision.",
                ));
            }
        }
        if let Some(origin) = &self.recovery_origin {
            origin.validate_recovery_origin()?;
            if self.selection.as_ref() != Some(&origin.selection)
                || origin.state_revision >= self.revision
                || self.configured
                || self.configured_sha256.is_some()
                || self.discovery_sha256.is_some()
                || self.authentication_evidence != AuthenticationEvidence::None
            {
                return Err(error(
                    "SETUP_RECOVERY_ORIGIN",
                    "Recovery origin must match the acknowledged selection and remain unconfigured without authentication evidence.",
                ));
            }
        }
        if self.configured && self.selection.is_none() {
            return Err(error(
                "SETUP_STATE",
                "Configured setup needs a selected client.",
            ));
        }
        if self.phase == SetupPhase::ToolDiscoveryVerified
            && (!self.configured
                || self
                    .discovery_sha256
                    .as_deref()
                    .is_none_or(|s| !is_digest(s))
                || self.authentication_evidence != AuthenticationEvidence::SavedHostToolDiscovery)
        {
            return Err(error(
                "SETUP_STATE",
                "Verified setup requires bound host tool-discovery evidence.",
            ));
        }
        Ok(())
    }
    pub fn select(&mut self, selection: Selection) -> Result<(), Diagnostic> {
        selection.validate()?;
        if self.phase == SetupPhase::CommandPending {
            return Err(error(
                "SETUP_PENDING",
                "A prior native command may have changed configuration. Review it before changing selection.",
            ));
        }
        // Replaying a selection keeps evidence, including when it resumes interrupted setup.
        if self.selection.as_ref() == Some(&selection)
            && (self.configured || self.authentication_evidence != AuthenticationEvidence::None)
        {
            if matches!(
                self.phase,
                SetupPhase::Cancelled
                    | SetupPhase::InstallationRequired
                    | SetupPhase::ReviewRequired
            ) {
                self.resume();
                self.last_notice = None;
            }
            return Ok(());
        }
        self.revision += 1;
        self.selection = Some(selection.clone());
        self.plan = None;
        self.recovery_origin = None;
        self.configured = false;
        self.configured_sha256 = None;
        self.clear_authentication_evidence();
        self.last_notice = None;
        self.resume();
        Ok(())
    }
    /// Returns to the phase that the selection and its saved evidence stand for.
    pub fn resume(&mut self) {
        let Some(selection) = &self.selection else {
            return;
        };
        self.phase = if matches!(selection.registration, RegistrationMode::ApiClient { .. }) {
            SetupPhase::AdvancedPending
        } else if !selection.host_managed()
            && selection.client.needs_executable()
            && !self.clients.iter().any(|c| c.client == selection.client)
        {
            SetupPhase::InstallationRequired
        } else {
            match self.authentication_evidence {
                AuthenticationEvidence::SavedHostToolDiscovery
                    if self.search_tool_available == Some(true) =>
                {
                    SetupPhase::ToolDiscoveryVerified
                }
                AuthenticationEvidence::SavedHostToolDiscovery => SetupPhase::Authenticated,
                AuthenticationEvidence::UserConfirmed => SetupPhase::AuthenticationRequired,
                AuthenticationEvidence::None if self.configured => {
                    SetupPhase::AuthenticationRequired
                }
                AuthenticationEvidence::None => SetupPhase::Selected,
            }
        };
    }
    pub fn invalidate_plan(&mut self) {
        self.revision += 1;
        self.plan = None;
    }
    pub fn plan_needs_apply(&self) -> bool {
        self.plan
            .as_ref()
            .is_some_and(|plan| !self.configured || plan.runs_something())
    }
    pub fn preview_can_resume(&self) -> bool {
        self.phase == SetupPhase::ReviewRequired
            && self.configured
            && self.plan.is_some()
            && !self.plan_needs_apply()
    }
    pub fn clear_authentication_evidence(&mut self) {
        self.authentication_evidence = AuthenticationEvidence::None;
        self.discovery_sha256 = None;
        self.search_tool_available = None;
    }
    pub fn cancel(&mut self) {
        if self.phase == SetupPhase::ToolDiscoveryVerified {
            self.invalidate_plan();
            self.last_notice = Some("Cancelled. The finished setup stays as it is.".into());
            return;
        }
        if self.phase != SetupPhase::CommandPending {
            self.invalidate_plan();
            self.phase = SetupPhase::Cancelled;
        }
        self.last_notice = Some("Cancelled. Saved progress remains; resume with cqlmatic setup. A pending native command requires inspection before another attempt.".into());
    }
}
impl Selection {
    /// Use the MCP server already configured in the agent; setup registers and changes nothing.
    pub fn host_managed(&self) -> bool {
        matches!(self.registration, RegistrationMode::HostManaged {})
    }
    pub fn validate(&self) -> Result<(), Diagnostic> {
        if !accepts_server_name(self.client, &self.server_name, self.host_managed()) {
            return Err(error(
                "SETUP_SERVER_NAME",
                "Server name must be 1-64 ASCII letters, digits, underscores or hyphens and start with a letter or digit.",
            ));
        }
        if self.client == ClientKind::External {
            if !self.host_id.as_deref().is_some_and(accepts_host_id) {
                return Err(error(
                    "SETUP_HOST_ID",
                    "Other agents need a 1-64 character ASCII host_id using letters, digits, underscores or hyphens.",
                ));
            }
        } else if self.host_id.is_some() {
            return Err(error(
                "SETUP_HOST_ID",
                "host_id is only valid when client is external.",
            ));
        }
        if !self.client.is_native() && !self.host_managed() {
            return Err(error(
                "SETUP_REGISTRATION_MODE",
                "External agents use host-managed registration: select registration {\"mode\":\"host-managed\"}.",
            ));
        }
        match &self.registration {
            RegistrationMode::Cimd { metadata_url, .. } => {
                let codex_id = metadata_url.strip_prefix("https://chatgpt.com/oauth/codex/");
                let allowed = match self.client {
                    ClientKind::VsCode => {
                        metadata_url == "https://vscode.dev/oauth/client-metadata.json"
                    }
                    ClientKind::ClaudeCode => {
                        metadata_url == "https://claude.ai/oauth/claude-code-client-metadata"
                    }
                    ClientKind::Codex => codex_id.is_some_and(|tail| {
                        tail == "client.json"
                            || tail.strip_suffix("/client.json").is_some_and(identifier)
                    }),
                    _ => false,
                };
                if !allowed {
                    return Err(error(
                        "SETUP_CIMD_IDENTITY",
                        "Use the exact native-client metadata URL. For Codex, read the client_id from your sign-in request.",
                    ));
                }
            }
            RegistrationMode::Manual {
                client_id,
                callback_url,
            } => {
                if self.client == ClientKind::ClaudeCode {
                    return Err(error(
                        "SETUP_REGISTRATION_MODE",
                        "Claude Code's native setup uses its allowlisted CIMD identity; select CIMD for this adapter, or host-managed to use a server already configured in Claude Code.",
                    ));
                }
                if client_id.is_empty()
                    || client_id.len() > 256
                    || !client_id.as_bytes()[0].is_ascii_alphanumeric()
                    || !client_id
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"-_.:".contains(&c))
                {
                    return Err(error(
                        "SETUP_CLIENT_ID",
                        "Manual client ID must be a non-secret ASCII identifier, not an option or URL.",
                    ));
                }
                let url = reqwest::Url::parse(callback_url).map_err(|_| {
                    error(
                        "SETUP_CALLBACK",
                        "Provide the exact callback URI reported by your native client.",
                    )
                })?;
                let loopback = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
                if !(url.scheme() == "https" || (url.scheme() == "http" && loopback))
                    || !url.username().is_empty()
                    || url.password().is_some()
                    || url.fragment().is_some()
                    || callback_url.len() > 512
                {
                    return Err(error(
                        "SETUP_CALLBACK",
                        "Use the native client's exact HTTPS or HTTP loopback callback URI, without embedded credentials or fragments.",
                    ));
                }
            }
            RegistrationMode::ApiClient { credentials_file } => {
                if !Path::new(credentials_file).is_absolute() || credentials_file.len() > 4096 {
                    return Err(error(
                        "SETUP_CREDENTIAL_REFERENCE",
                        "Provide an absolute protected credential-file path. Setup records the reference and never reads the credentials.",
                    ));
                }
            }
            RegistrationMode::HostManaged {} => {}
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SetupRequest {
    pub schema_version: u32,
    #[serde(default)]
    pub id: Option<String>,
    pub action: SetupAction,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SetupAction {
    Status {},
    Detect {},
    Select { selection: Selection },
    Preview { operation: PlanOperation },
    Apply { confirmation_sha256: String },
    ConfirmAuthentication {},
    ImportDiscovery { file: String },
    AcknowledgePending { confirmation_sha256: String },
    Cancel {},
}
impl SetupRequest {
    pub fn validate(&self) -> Result<(), Diagnostic> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(error(
                "SETUP_VERSION",
                "Only setup schema_version 1 is supported.",
            ));
        }
        if self
            .id
            .as_ref()
            .is_some_and(|id| id.len() > 256 || id.chars().any(char::is_control))
        {
            return Err(error(
                "SETUP_REQUEST",
                "Request id is too long or contains control characters.",
            ));
        }
        match &self.action {
            SetupAction::Select { selection } => selection.validate(),
            SetupAction::Apply {
                confirmation_sha256,
            }
            | SetupAction::AcknowledgePending {
                confirmation_sha256,
            } if !is_digest(confirmation_sha256) => Err(error(
                "SETUP_CONFIRMATION",
                "The action needs the exact 64-character lowercase SHA256 from the reviewed preview.",
            )),
            SetupAction::ImportDiscovery { file } if file.is_empty() || file.len() > 4096 => {
                Err(error(
                    "SETUP_DISCOVERY_FILE",
                    "Supply a saved host tool-discovery file.",
                ))
            }
            _ => Ok(()),
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DiscoveryTool {
    pub name: String,
    pub available: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct HostToolDiscovery {
    pub schema_version: u32,
    pub client: ClientKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    pub server_name: String,
    pub endpoint: String,
    pub authenticated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_oauth_client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_config_source: Option<String>,
    pub tools: Vec<DiscoveryTool>,
}
pub const MCP_SIGN_IN_CID_GUIDANCE: &str = "If you sign in again, choose the CID already used by the map during consent, so that the map stays with one account. A view of a parent account can include member accounts.";

/// Match the saved host report exactly; strings containing a tool name are not evidence.
pub fn verify_discovery(
    state: &mut SetupState,
    report: &HostToolDiscovery,
    raw_sha256: String,
) -> Result<(), Diagnostic> {
    let selected = state
        .selection
        .as_ref()
        .ok_or_else(|| error("SETUP_SELECTION", "Choose a client and cloud first."))?;
    if matches!(selected.registration, RegistrationMode::ApiClient { .. }) {
        return Err(error(
            "SETUP_ADVANCED_PENDING",
            "Configure and sign in through the client's approved service plugin, then select host-managed with the same client, cloud and server name before importing discovery. Setup never reads the credential reference or manages tokens.",
        ));
    }
    let host_managed = selected.host_managed();
    if (!host_managed && !state.configured) || state.phase == SetupPhase::CommandPending {
        return Err(error(
            "SETUP_NOT_CONFIGURED",
            "Complete configuration and inspect any pending native command first.",
        ));
    }
    // Name the first binding that fails; never repeat supplied values.
    let binding = if report.schema_version != SCHEMA_VERSION {
        Some(
            "The report's schema_version is not 1. Save the report again in the v1 HostToolDiscovery shape and import it.",
        )
    } else if report.client != selected.client {
        Some(
            "The report's client is not the selected client. Save discovery from the selected client's session, or select the client that produced the report.",
        )
    } else if report.host_id.as_deref() != selected.host_id.as_deref() {
        Some(
            "The report's host_id does not match the selection. External reports carry the selected host_id and named clients omit it; correct the report and import it again.",
        )
    } else if report.server_name != selected.server_name {
        Some(
            "The report's server_name is not the selected server name. Report the server under the name in the setup handoff, or select the name the host uses.",
        )
    } else if report.endpoint != selected.cloud.endpoint() {
        Some(
            "The report's endpoint is not the selected cloud's canonical endpoint. Report the exact endpoint named in the setup handoff, or select the cloud the server uses.",
        )
    } else if !report.authenticated {
        return Err(error(
            "SETUP_DISCOVERY_BINDING",
            format!(
                "The report does not state authenticated: true. Sign in to the server in the host, then save discovery again and import it. {MCP_SIGN_IN_CID_GUIDANCE}"
            ),
        ));
    } else if !is_digest(&raw_sha256) {
        Some("Cannot fingerprint the saved report. Save it again and import it.")
    } else if report.tools.len() > 4096 {
        Some(
            "The report lists more than 4096 tools. Save only the selected server's tools and import it again.",
        )
    } else {
        None
    };
    if let Some(message) = binding {
        return Err(error("SETUP_DISCOVERY_BINDING", message));
    }
    let expected_id = match &selected.registration {
        RegistrationMode::Cimd { metadata_url, .. } => Some(metadata_url.as_str()),
        RegistrationMode::Manual { client_id, .. } => Some(client_id.as_str()),
        _ => None,
    };
    if expected_id.is_some()
        && report
            .effective_oauth_client_id
            .as_deref()
            .is_some_and(|id| Some(id) != expected_id)
    {
        return Err(error(
            "SETUP_DISCOVERY_IDENTITY",
            "The host report contradicts the selected OAuth client identity.",
        ));
    }
    if !host_managed
        && matches!(
            selected.client,
            ClientKind::ClaudeCode
                | ClientKind::CopilotCli
                | ClientKind::CopilotApp
                | ClientKind::CopilotVscode
        )
        && (report.effective_oauth_client_id.as_deref() != expected_id
            || !report
                .effective_config_source
                .as_deref()
                .is_some_and(|source| {
                    !source.is_empty()
                        && source.len() <= 256
                        && !source.chars().any(char::is_control)
                }))
    {
        return Err(error(
            "SETUP_DISCOVERY_IDENTITY",
            "The selected host session must report its effective OAuth client ID and configuration source, matching the selected registration. Caller-supplied evidence is not independent attestation.",
        ));
    }
    let mut names = std::collections::BTreeSet::new();
    for tool in &report.tools {
        if tool.name.len() > 256 || !names.insert(&tool.name) {
            return Err(error(
                "SETUP_DISCOVERY_TOOLS",
                "Tool report contains duplicate or oversized names.",
            ));
        }
    }
    let search_tool = report.tools.iter().find(|tool| tool.name == SEARCH_TOOL);
    let has_search_tool = search_tool.is_some_and(|tool| tool.available);
    let matches_name = |tool: &DiscoveryTool, name: &str| {
        tool.name
            .strip_suffix(name)
            .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with(['_', '-']))
    };
    // A general tool can run the search tool, and a client can show either under its own prefix.
    let not_checked = search_tool.is_none()
        && report.tools.iter().any(|tool| {
            tool.available
                && ["execute_tool", SEARCH_TOOL]
                    .iter()
                    .any(|name| matches_name(tool, name))
        });
    state.invalidate_plan();
    if host_managed {
        state.configured = true;
        state.configured_sha256 = None;
    }
    state.authentication_evidence = AuthenticationEvidence::SavedHostToolDiscovery;
    state.discovery_sha256 = Some(raw_sha256);
    state.search_tool_available = (!not_checked).then_some(has_search_tool);
    state.phase = if has_search_tool {
        SetupPhase::ToolDiscoveryVerified
    } else {
        SetupPhase::Authenticated
    };
    let mut notice = if not_checked { "The report states that sign-in is complete. It does not list falcon_search_ngsiem by that name, so search was not checked. No live query was run." } else if has_search_tool { "Saved host tool-discovery report matches this client and endpoint; no live query was run. Saved reports are caller-supplied evidence, not independent transport or configuration attestation." } else { "Saved host report states authentication, but falcon_search_ngsiem is not available. Tool discovery remains unverified. Check the host's selected tools, Falcon roles, and consent; no live query was run." }.to_owned();
    let additional = report
        .tools
        .iter()
        .filter(|tool| tool.available && !SEARCH_TOOLS.iter().any(|name| matches_name(tool, name)))
        .count();
    if additional > 0 {
        notice.push_str(&format!(" The report lists {additional} additional available tools. Tool names do not establish read or write behavior; review their permissions in the host and restrict unneeded tools before use."));
    }
    state.last_notice = Some(notice);
    Ok(())
}

pub fn build_plan(
    state: &SetupState,
    operation: PlanOperation,
    baseline: ConfigBaseline,
    backup_path: Option<String>,
) -> Result<SetupPlan, Diagnostic> {
    state.validate()?;
    let selection = state
        .selection
        .clone()
        .ok_or_else(|| error("SETUP_SELECTION", "Choose a client and cloud first."))?;
    if selection.host_managed() {
        return Err(error(
            "SETUP_HOST_MANAGED",
            "This agent uses its own MCP configuration. Configure and sign in there, then import a saved host tool-discovery report; no native plan is available.",
        ));
    }
    if matches!(selection.registration, RegistrationMode::ApiClient { .. }) {
        return Err(error(
            "SETUP_ADVANCED_PENDING",
            "Service mode needs a native client or approved plugin supporting OAuth client credentials. Complete its protected UI configuration, then select host-managed with the same client, cloud and server name before importing discovery; CQLmatic does not handle tokens or read this credential reference.",
        ));
    }
    if state.phase == SetupPhase::CommandPending {
        return Err(error(
            "SETUP_PENDING",
            "A native command was interrupted or failed and may have partially changed configuration. Inspect the client, acknowledge the pending plan hash, then preview the current baseline.",
        ));
    }
    let client = if selection.client.needs_executable() {
        state
            .clients
            .iter()
            .find(|c| c.client == selection.client)
            .cloned()
    } else {
        None
    };
    if selection.client.needs_executable() && client.is_none() {
        return Err(error(
            "SETUP_INSTALL",
            format!(
                "Install {} from {}, then detect again. No installer is run by CQLmatic.",
                selection.client.label(),
                selection
                    .client
                    .install_url()
                    .unwrap_or("its official site")
            ),
        ));
    }
    if client.as_ref().is_some_and(|client| !client.supports_http) {
        return Err(error(
            "SETUP_CAPABILITY",
            "Installed native client does not advertise the required HTTP MCP configuration capability. Update it and detect again.",
        ));
    }
    if matches!(selection.registration, RegistrationMode::Cimd { .. })
        && client.as_ref().is_none_or(|client| !client.supports_cimd)
    {
        return Err(error(
            "SETUP_CAPABILITY",
            match selection.client {
                ClientKind::ClaudeCode => {
                    "Installed Claude Code does not support the CIMD flow; it requires stable 2.1.81 or later. Update it and detect again, or select host-managed to use a server already configured in Claude Code; no DCR fallback is attempted."
                }
                ClientKind::VsCode => {
                    "Installed VS Code does not support the CIMD flow; it requires stable 1.106.0 or later. Update it and detect again, or select manual registration; no DCR fallback is attempted."
                }
                _ => {
                    "Installed Codex does not advertise the CIMD flags. Update it and detect again, or select manual registration; no DCR fallback is attempted."
                }
            },
        ));
    }
    if selection.client.needs_executable()
        && matches!(selection.registration, RegistrationMode::Manual { .. })
        && client.as_ref().is_none_or(|client| !client.supports_manual)
    {
        return Err(error(
            "SETUP_CAPABILITY",
            "Installed client does not advertise a supported manual-registration adapter. Update it or use its protected native configuration UI.",
        ));
    }
    if matches!(baseline.server, ExistingServer::Collision) {
        return Err(error(
            "SETUP_COLLISION",
            "The selected server name already has a different configuration. Choose a new name; setup never overwrites collisions.",
        ));
    }
    let mut commands = Vec::new();
    let mut changes = vec![
        format!(
            "Selected server: {} -> {}",
            selection.server_name,
            selection.cloud.endpoint()
        ),
        format!(
            "Client config target: {} (unrelated entries preserved)",
            baseline.path
        ),
    ];
    if let Some(client) = &client {
        changes.insert(0, format!("Native client: {}", client.executable));
    }
    match operation {
        PlanOperation::Configure => {
            if baseline.server == ExistingServer::Same {
                changes.push(
                    "Desired server already exists; skip native configuration command.".into(),
                );
            } else {
                if selection.client.needs_executable() {
                    let client = client.as_ref().expect("checked above");
                    let args = configure_args(&selection, client)?;
                    let interactive = selection.client == ClientKind::Codex;
                    commands.push(NativeCommand {
                        program: client.executable.clone(),
                        args,
                        interactive,
                        timeout_seconds: if interactive { 300 } else { 30 },
                    });
                    changes.push(
                        "Add only the named HTTP MCP server through the native client command."
                            .into(),
                    );
                    if interactive {
                        changes.push("Codex add can immediately open browser login/consent and update native credential storage. Complete those steps in Codex; configuration success still does not attest authentication.".into());
                    }
                } else {
                    changes.push(format!("Create a private Copilot user configuration with one HTTP MCP server and the reviewed oauthClientId, with these three tools enabled: {}. execute_tool can run any tool that your Falcon role permits. Prefer a read-only role.", SEARCH_TOOLS.join(", ")));
                }
                if let Some(path) = &backup_path {
                    changes.push(format!("Protected original-config backup: {path}"));
                } else {
                    changes.push(
                        "Config file is currently absent; no original-config backup is needed."
                            .into(),
                    );
                }
            }
        }
        PlanOperation::Authenticate | PlanOperation::Recover => {
            if operation == PlanOperation::Recover {
                let origin = state.recovery_origin.as_ref().ok_or_else(|| error(
                    "SETUP_RECOVERY_ORIGIN",
                    "Inspect and acknowledge the pending fresh Codex CIMD add plan before previewing recovery. Recovery cannot adopt an existing or manual entry; to use a server already configured in Codex, select host-managed.",
                ))?;
                if baseline.path != origin.baseline.path
                    || baseline.server != ExistingServer::Same
                    || baseline.sha256.is_none()
                    || client.as_ref().is_none_or(|client| !client.supports_login)
                {
                    return Err(error(
                        "SETUP_RECOVERY_BASELINE",
                        "Recovery requires the same enabled HTTP entry and config path, a current file fingerprint, and native CIMD login support. Inspect the client before previewing again.",
                    ));
                }
                changes.push("The acknowledged add may have changed configuration; its dispatch or completion is not established. Reassert CIMD through the reviewed native login without adding or overwriting the server.".into());
            } else if !state.configured || baseline.server != ExistingServer::Same {
                return Err(error(
                    "SETUP_NOT_CONFIGURED",
                    "Configure this exact server before authenticating.",
                ));
            }
            match selection.client {
                ClientKind::Codex if client.as_ref().is_some_and(|client| client.supports_login) => {
                    let client = client.as_ref().expect("checked above");
                    let args = match &selection.registration {
                        RegistrationMode::Cimd { .. } if client.supports_cimd => vec!["mcp".into(), "login".into(), selection.server_name.clone(), "--oauth-client-registration".into(), "cimd".into()],
                        RegistrationMode::Manual { .. } => return Err(error("SETUP_CAPABILITY", "The Codex adapter cannot inspect persisted manual client IDs or select an explicit client ID through its supported login flow. Reauthenticate this registration in Codex; no login command was generated.")),
                        _ => return Err(error("SETUP_CAPABILITY", "Client does not advertise the required native OAuth flow.")),
                    };
                    commands.push(NativeCommand { program: client.executable.clone(), args, interactive: true, timeout_seconds: 300 });
                    changes.push("Native client opens browser login and consent and stores its own OAuth credentials. Secrets never enter CQLmatic.".into());
                }
                _ => changes.push("In the selected client's MCP UI: Start the server, Trust, Allow authentication, then complete Falcon login and consent. No automated authentication command is available.".into()),
            }
        }
    }
    let mut plan = SetupPlan {
        schema_version: SCHEMA_VERSION,
        state_revision: state.revision,
        operation,
        selection,
        client,
        baseline,
        commands,
        changes,
        backup_path,
        config_write_sha256: None,
        confirmation_sha256: String::new(),
    };
    plan.confirmation_sha256 = plan.digest()?;
    Ok(plan)
}
/// Builds the native Codex add command arguments. Without a client ID, use CIMD.
pub fn codex_add_args(server_name: &str, cloud: Cloud, client_id: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "mcp".into(),
        "add".into(),
        server_name.into(),
        "--url".into(),
        cloud.endpoint().into(),
    ];
    match client_id {
        Some(id) => args.extend(["--oauth-client-id".into(), id.into()]),
        None => args.extend(["--oauth-client-registration".into(), "cimd".into()]),
    }
    args
}
fn configure_args(
    selection: &Selection,
    client: &ClientObservation,
) -> Result<Vec<String>, Diagnostic> {
    match selection.client {
        ClientKind::Codex => {
            let client_id = match &selection.registration {
                RegistrationMode::Cimd { .. } if client.supports_cimd => None,
                RegistrationMode::Manual { client_id, .. } if client.supports_manual => {
                    Some(client_id.as_str())
                }
                _ => {
                    return Err(error(
                        "SETUP_CAPABILITY",
                        "Installed client does not advertise CIMD. Use manual native-client setup or update the client.",
                    ));
                }
            };
            Ok(codex_add_args(
                &selection.server_name,
                selection.cloud,
                client_id,
            ))
        }
        ClientKind::VsCode => {
            let mut config = serde_json::json!({"name": selection.server_name, "type": "http", "url": selection.cloud.endpoint()});
            if let RegistrationMode::Manual { client_id, .. } = &selection.registration {
                config["oauth"] = serde_json::json!({"clientId":client_id});
            }
            Ok(vec![
                "--add-mcp".into(),
                serde_json::to_string(&config).map_err(|_| {
                    error("SETUP_SERIALIZATION", "Cannot serialize native MCP config.")
                })?,
            ])
        }
        ClientKind::ClaudeCode
            if matches!(selection.registration, RegistrationMode::Cimd { .. }) =>
        {
            Ok(vec![
                "mcp".into(),
                "add".into(),
                "--scope".into(),
                "user".into(),
                "--transport".into(),
                "http".into(),
                selection.server_name.clone(),
                selection.cloud.endpoint().into(),
            ])
        }
        _ => Err(error(
            "SETUP_HOST_MANAGED",
            "Host-managed agents have no native configuration command.",
        )),
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SourceMetadata {
    pub reviewed_on: String,
    pub title: String,
    pub url: String,
    pub uncertainty: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SetupResult {
    pub schema_version: u32,
    pub id: Option<String>,
    pub state: SetupState,
    pub next_actions: Vec<String>,
    pub handoff: Option<String>,
    pub sources: Vec<SourceMetadata>,
    pub diagnostics: Vec<Diagnostic>,
}
pub fn result(state: SetupState, id: Option<String>) -> SetupResult {
    result_with_connections(state, id, "cqlmatic status --connections")
}

pub fn result_with_connections(
    state: SetupState,
    id: Option<String>,
    connections_command: &str,
) -> SetupResult {
    let mut next_actions = Vec::new();
    let mut handoff = None;
    let selected = state.selection.as_ref();
    let version = env!("CARGO_PKG_VERSION");
    let plan = state
        .plan
        .as_ref()
        .filter(|_| state.phase != SetupPhase::CommandPending);
    if let Some(plan) = plan {
        next_actions.push(if state.preview_can_resume() {
            "Preview again to return to the saved result.".into()
        } else if !state.plan_needs_apply() {
            "This plan runs nothing and changes nothing, so there is nothing to apply.".into()
        } else {
            format!(
                "Show this plan to the user. When they agree, apply it with confirmation_sha256 {}.{}",
                plan.confirmation_sha256,
                if plan.commands.iter().any(|command| command.interactive) {
                    " It opens a sign-in, so the user applies it in their own terminal: send the apply request without --json, or run cqlmatic setup and choose 5."
                } else {
                    ""
                }
            )
        });
    }
    match state.phase {
        SetupPhase::New => {
            next_actions.push("Installing for a user? Install the skill first. See https://docs.cqlmatic.dev/setup/#install-with-an-agent".into());
            let hosted = Cloud::ALL.map(Cloud::label).join(", ");
            next_actions.push(format!("Connect to CrowdStrike's hosted MCP server for Quick or Full discovery in {hosted}. Codex, VS Code Local and Claude Code need a local executable. Copilot can use its shared settings."));
            next_actions.push("Optional CrowdStrike API for Full discovery. Use cqlmatic env inventory --setup-key in your own terminal or use saved parser files.".into());
        }
        SetupPhase::InstallationRequired => {
            if let Some(s) = selected && let Some(url) = s.client.install_url() { next_actions.push(format!("Setup has not found {}. If it is installed, run detect to look for it. If detect does not find it, install it from {url} and run detect again. No installer is run automatically.", s.client.label())); }
        }
        SetupPhase::Selected | SetupPhase::ReviewRequired | SetupPhase::Cancelled => {
            if let Some(s) = selected.filter(|s| s.host_managed() && s.client.is_native()) {
                next_actions.push(format!("Setup uses the MCP server already configured in {} and changes nothing in that client's configuration. The selection names it '{}' at {}; if the server has another name in that client's tool names, or points at another cloud, select again with those.", s.client.label(), s.server_name, s.cloud.endpoint()));
                next_actions.push(format!("Sign in to that server in {} if it is not signed in, then save a caller-supplied v1 HostToolDiscovery report for this client/server/endpoint and import it with cqlmatic setup; setup checks only that report and runs no query.", s.client.label()));
            } else if let Some(s) = selected.filter(|s| s.host_managed()) {
                next_actions.push(format!("Configure '{}' as an HTTP MCP server at {} in {}. Confirm the effective server and supported OAuth identity before connecting; do not fall back to DCR.", s.server_name, s.cloud.endpoint(), s.host_id.as_deref().unwrap_or(s.client.label())));
                next_actions.push(host_setup_hint(s.client).into());
                next_actions.push("Save a caller-supplied v1 HostToolDiscovery report for this host/server/endpoint and import it with cqlmatic setup; setup does not inspect host configuration or run a query.".into());
            } else if state.recovery_origin.is_some() && plan.is_none() {
                next_actions.push("Preview recovery (operation recover) to review a fresh explicit Codex CIMD login and the current configuration fingerprint; apply only with its new confirmation_sha256. Acknowledgement did not retry the pending command or establish that it ran.".into());
            } else {
                if plan.is_none() {
                    next_actions.push("Preview the exact host configuration action and local changes; apply only with that preview's confirmation_sha256.".into());
                }
                if let Some(s) = selected && matches!(s.client, ClientKind::ClaudeCode | ClientKind::CopilotCli | ClientKind::CopilotApp | ClientKind::CopilotVscode) {
                    next_actions.push(host_setup_hint(s.client).into());
                }
            }
        }
        SetupPhase::CommandPending => next_actions.push("Inspect the selected native client's configuration and authentication UI. The last native command may have partially changed it. Acknowledge its exact reviewed confirmation_sha256 after inspection; this does not retry it or claim rollback. An eligible fresh Codex CIMD add can then preview recovery with a new hash.".into()),
        SetupPhase::AuthenticationRequired => {
            next_actions.push("Complete Falcon sign-in and consent in the selected native client. Its successful configuration command does not prove authentication.".into());
            next_actions.push("Ask the selected host session to report its effective OAuth client ID and configuration source, then save tool discovery for this exact client/server/endpoint; import it to confirm falcon_search_ngsiem is available.".into());
        }
        SetupPhase::Authenticated if state.search_tool_available.is_none() => next_actions.push("Sign-in was reported. Search was not checked, because the report does not list falcon_search_ngsiem by that name. If the server lists execute_tool, ask the agent to call the server's search_tools for falcon_search_ngsiem. This runs no query. When that listing returns it, add {\"name\":\"falcon_search_ngsiem\",\"available\":true} to the report and import it again. Write tool names without the client's prefix, such as mcp__SERVER__.".into()),
        SetupPhase::Authenticated => next_actions.push("Authentication was reported, but falcon_search_ngsiem is not available. If the server lists execute_tool, first ask the agent to call the server's search_tools for falcon_search_ngsiem. Otherwise check the selected host's effective server, Falcon roles, enabled tools and consent. Then import a fresh bound report.".into()),
        SetupPhase::ToolDiscoveryVerified => {
            if let Some(s) = selected {
                next_actions.push(format!("Commands below use cqlmatic as shorthand: with npm/npx run npx cqlmatic@{version} followed by the same arguments; with a standalone download use its full executable path unless it is on PATH."));
                next_actions.push(skill_install_hint(s.client).into());
                next_actions.push(capture_hook_hint(s));
                next_actions.push("Start a new agent session or reload skills so the client reads the installed skill and bundled guides before the handoff.".into());
            }
            next_actions.push("Paste the provided handoff into your agent. Choose Quick or Full in chat. Quick needs no API key. Full takes longer and checks parsers. Review the target, time and calculated search limit before approving searches. Use Change mode later without discarding saved evidence.".into());
        }
        SetupPhase::AdvancedPending => next_actions.push("Advanced API-client mode remains pending. Configure and sign in through the native client's approved service plugin in its protected UI using a role or scope that may start searches. Then choose agent/cloud again and select host-managed with the same client, cloud and server name. Only that selection can import discovery for the configured service. Setup never reads your credential reference, obtains tokens, or manages MCP transport.".into()),
    }
    if matches!(
        state.phase,
        SetupPhase::AuthenticationRequired | SetupPhase::Authenticated
    ) {
        next_actions.push(MCP_SIGN_IN_CID_GUIDANCE.into());
    }
    if selected.is_some_and(|s| !matches!(s.registration, RegistrationMode::ApiClient { .. })) {
        next_actions.push("For user sign-in, choose the intended Falcon CID. You need a role that allows CrowdStrike MCP (prefer read-only) and a Falcon role that allows event searches in that CID. If access fails, check the roles, enabled tools and consent for that account.".into());
    }
    if let Some(s) = selected.filter(|s| {
        !matches!(s.registration, RegistrationMode::ApiClient { .. })
            && state.phase != SetupPhase::CommandPending
            && state.phase != SetupPhase::InstallationRequired
            && (s.host_managed() || state.configured)
    }) {
        let host_name = s.host_id.as_deref().unwrap_or(s.client.label());
        let host_id_field = if s.host_id.is_some() { "/host_id" } else { "" };
        if let Some(host_id) = &s.host_id {
            next_actions.push(format!("Selected external host_id: '{host_id}'. Bind its report to this exact host ID, server '{}' and endpoint {}.", s.server_name, s.cloud.endpoint()));
        }
        let identity_guidance = if s.client == ClientKind::External {
            "Inspect the effective server, retain this exact host_id, and confirm supported host-managed authentication. effective_oauth_client_id and effective_config_source are optional operator-supplied fields for external reports; include them only when known."
        } else if s.host_managed() {
            "Inspect the effective server in this host session and confirm it is signed in. effective_oauth_client_id and effective_config_source are optional operator-supplied fields for host-managed reports; include them only when known."
        } else {
            "Inspect the effective server and OAuth client ID in this host session. Claude/Copilot reports require effective_oauth_client_id and effective_config_source matching the selected session; those fields remain optional for legacy Codex/VS Code reports."
        };
        let connections = format!(
            "Use {connections_command} for this setup and inventory. Add --state INVENTORY_FILE if using a separate inventory. Show ✅ separately for the CrowdStrike MCP server (verified search tool for this client) and CrowdStrike API (last parser read succeeded) only when shown for the right cloud. Key saved or imported files alone do not verify API access. Skip completed setup steps. Never require the API for Quick or connect just to check status."
        );
        handoff = Some(if state.phase == SetupPhase::ToolDiscoveryVerified {
            format!(
                "Continue CQLmatic inventory in {host_name} using MCP server '{}' at {}. Saved host discovery was imported. Check the host session before use. A Falcon user sign-in lasts about 12 hours and is tied to one CID. {MCP_SIGN_IN_CID_GUIDANCE} {identity_guidance} {connections} Read the installed CQLmatic skill and bundled guide. Commands use cqlmatic as shorthand: run npx cqlmatic@{version} with the same arguments, or the standalone executable path. For a new map, unless the user already chose, ask 'What should I check?' Offer Quick (selected sources, no API key) or Full (all sources and parsers, takes longer). Use the host's choice picker or a numbered list in chat. Wait for the user to choose. Save their choice with set-discovery-mode after initialization. Keep it when resuming. For Full, offer a saved API key, an existing key file or saved parser files. Without a key, offer Help me set up a key, Use saved files, Switch to Quick, or Decide later. Wait for their choice. For setup help, follow the parser guide. Give the user cqlmatic env inventory --setup-key with their installed command and selected --state if needed. Have them run it in their own terminal. Offer Save on this device, Use once for an approved terminal read after confirming the target, or Later. Input is hidden. Wait for Done. After saving, ask approval for fetch-parsers-with-saved-key with page, parser and time limits. No path is needed. After Use once, recheck status before doing anything else. Never open a key file, ask for key values or enter keys on their behalf. At the beginning of each relevant MCP assistant session, read `cqlmatic status --json --brief` for bounded pending attempts, refresh_reminder and work-notice flags; obtain focused details only when needed. Use brief inventory action responses for routine bookkeeping. Automatic startup refresh is unavailable; do not prepare, dispatch or scout at session entry. Manual Refresh in `cqlmatic env inventory` or Settings prepares an action without executing MCP calls. When refresh_reminder.show_startup_notice is true, present the 30-day due hint with Run or Remind me in 30 days, then submit acknowledge-refresh-reminder with its exact cycle_sha256 and defer:false. Use defer:true only after the user chooses the 30-day deferral. Acknowledgement records delivery, not completed refresh. For user-requested manual refresh, require protected evidence that this exact host session enforces a finite search lifetime of 1–600 seconds; a client timeout or advertised default is insufficient. Do not repeatedly request automatic-startup capability evidence at each launch. Present separate concise new-work or actionable failure notices at a safe foreground point, then acknowledge the exact displayed notification snapshot or individual revisions. Status, brief reads and background imports do not acknowledge delivery. Preserve the confirmed view and unresolved attempts, and follow the installed CQLmatic guide or https://docs.cqlmatic.dev/mcp-companion/ for dispatch, settlement, import and notifications. Quick limits coverage to selected sources, window and depth; Full adds broader field and parser review and can consume substantial time and model tokens. Full-map completion requires parser review and reconciliation. Before measuring fields, import approved saved catalog pages and exact-ID definitions or use a separate protected Falcon API client with NGSIEM Parsers: READ for the same environment. Never ask for the secret in chat. See https://docs.cqlmatic.dev/setup/#parser-inventory-is-a-separate-connection. MCP search access does not retrieve that catalog, and parser write scopes are unnecessary. If parser access or search-all authorization is missing, leave Full completion pending. Never switch modes without the user’s choice. For Quick, offer the chosen view (keeps its visibility boundary) or explicit search-all (widens the visible-source census), then show both options with their descriptions: 'Sources only — See which sources have data.' and 'Sources and fields — Also see a sample of fields from each source.' Wait for their choice. Other fields and parser reviews stay pending. For prepare-discovery, omit max_queries unless the user set a search limit. Show the calculated limit. Confirm cloud/CID, source IDs, exact target/view, absolute UTC window, finite query/time budgets and authorization before any search. Search-all requires separate explicit authorization for that target and window; never select or relay it automatically. Full scouting emits search-all regardless of the saved view; without that authorization offer Quick or wait. Change mode can switch to Full later without discarding saved evidence; Quick evidence alone does not establish Full completion. Use protected local output paths. You perform model reasoning and authorized read-only MCP calls; relay saved MCP results into CQLmatic's offline flow. Where a capture hook or pass-through is registered for this client, discovery results reach CQLmatic without your saving them: after each search, follow next-probe's next_action and save and submit a result only when it asks for one. A list-valued result means completed; result.error means it did not complete, regardless of isError. For refresh and capability settlement, use not-started for a recognized start rejection and timed-out for a hosted cutoff. Lost responses, client waits without an answer, transport errors and unrecognized errors stay unresolved. For a recognized poll failure from the hosted search tool, set search_started_at to the answer's arrival time and use lifetime-expired once recorded_at is at least the retained provider lifetime later. Name the saved answer's SHA-256 and trace ID in evidence. For capability also submit the answer as result_file and keep the case unknown. A recognized final answer ends a format-3 MCP discovery attempt and pauses the run if it has active time left. A narrowed query is a different probe and cannot answer an outstanding attempt. Keep the checkpoint and assert cancellation only if true. After zero results, rerun without the selective filter or field and confirm a non-zero count before concluding no matches. Keep the original source, window and authorized limits; a non-zero control shows data exists there, so check the original field name and value next. After a hosted timeout, narrow the query or window and run again; the job cannot be checked later. Later query execution must retain the confirmed target and view. Registration and browser consent remain my steps. Do not run a live query merely to mark setup complete.",
                s.server_name,
                s.cloud.endpoint()
            )
        } else {
            format!(
                "Continue CQLmatic setup verification in {host_name} using MCP server '{}' at {}. {identity_guidance} {connections} For a user connection, confirm the intended Falcon CID, a role that allows CrowdStrike MCP (prefer read-only), a Falcon role that allows event searches, enabled tools and consent. Discover tools without running a search and save a v1 HostToolDiscovery report with client{host_id_field}/server_name/endpoint/authenticated/tools for `cqlmatic setup` import (its schema is the host_tool_discovery property of `cqlmatic --schema setup`); exact available falcon_search_ngsiem is required for verified discovery. Write tool names without the client's prefix. If the server lists execute_tool but not falcon_search_ngsiem, call its search_tools for falcon_search_ngsiem, which runs no query. Add falcon_search_ngsiem to the report as available only when that listing returned it. Additional reported tools are advisory and their names do not establish read or write behavior. Reports are caller-supplied evidence, not independent transport or identity attestation. Use protected local output paths. Commands use cqlmatic as shorthand: run npx cqlmatic@{version} with the same arguments, or the standalone executable path. Follow the installed CQLmatic guide or https://docs.cqlmatic.dev/setup/. Registration and browser consent remain my steps. Do not run a live query merely to mark setup complete.",
                s.server_name,
                s.cloud.endpoint()
            )
        });
    }
    SetupResult { schema_version: SCHEMA_VERSION, id, state, next_actions, handoff, diagnostics: Vec::new(), sources: vec![
        SourceMetadata { reviewed_on: SOURCE_REVIEWED.into(), title: "CQLmatic setup guide".into(), url: "https://docs.cqlmatic.dev/setup/".into(), uncertainty: "Check the effective client configuration and Falcon permissions in the selected session.".into() },
        SourceMetadata { reviewed_on: SOURCE_REVIEWED.into(), title: "Codex MCP native client".into(), url: "https://developers.openai.com/codex/mcp/".into(), uncertainty: "Codex CIMD metadata URLs depend on version and server capabilities; no universal metadata ID is assumed. Local --help gates commands.".into() },
        SourceMetadata { reviewed_on: SOURCE_REVIEWED.into(), title: "VS Code MCP servers".into(), url: "https://code.visualstudio.com/docs/copilot/customization/mcp-servers".into(), uncertainty: "--add-mcp targets the default user profile. Custom profiles, portable installs and remote extension hosts require manual native-client review.".into() },
        SourceMetadata { reviewed_on: SOURCE_REVIEWED.into(), title: "VS Code 1.106 CIMD support (October 2025)".into(), url: "https://code.visualstudio.com/updates/v1_106".into(), uncertainty: "CIMD requires stable VS Code 1.106.0 or later plus local --add-mcp capability. Check Falcon user roles separately.".into() },
        SourceMetadata { reviewed_on: HOST_SOURCES_REVIEWED.into(), title: "Claude Code MCP".into(), url: "https://code.claude.com/docs/en/mcp".into(), uncertainty: "Configuration scope, managed/session overrides, callback behavior and OAuth support vary by version; review in the selected host.".into() },
        SourceMetadata { reviewed_on: HOST_SOURCES_REVIEWED.into(), title: "GitHub Copilot CLI MCP".into(), url: "https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference".into(), uncertainty: "The user config can be overridden by session, plugin or workspace entries; confirm the effective identity in the selected session.".into() },
        SourceMetadata { reviewed_on: HOST_SOURCES_REVIEWED.into(), title: "GitHub Copilot app MCP".into(), url: "https://docs.github.com/en/copilot/how-tos/github-copilot-app/customize-github-copilot-app".into(), uncertainty: "The app may inherit CLI or repository servers; verify the server actually selected in the session.".into() },
        SourceMetadata { reviewed_on: HOST_SOURCES_REVIEWED.into(), title: "VS Code Copilot MCP".into(), url: "https://code.visualstudio.com/docs/agent-customization/mcp-servers".into(), uncertainty: "Copilot and Local harness configuration destinations differ; select and inspect the intended harness.".into() },
        SourceMetadata { reviewed_on: HOST_SOURCES_REVIEWED.into(), title: "GitHub CLI Copilot launcher".into(), url: "https://cli.github.com/manual/gh_copilot".into(), uncertainty: "gh copilot launches Copilot CLI and can download it when absent; CQLmatic never invokes this launcher.".into() },
    ] }
}
fn skill_install_hint(client: ClientKind) -> &'static str {
    match client {
        ClientKind::Codex => {
            "Give the agent its CQLmatic skill: run cqlmatic skill install --client codex."
        }
        ClientKind::VsCode => {
            "Give the agent its CQLmatic skill: run cqlmatic skill install --client vs-code."
        }
        ClientKind::ClaudeCode => {
            "Give the agent its CQLmatic skill: run cqlmatic skill install --client claude-code."
        }
        ClientKind::CopilotCli => {
            "Give the agent its CQLmatic skill: run cqlmatic skill install --client copilot-cli."
        }
        ClientKind::CopilotApp => {
            "Give the agent its CQLmatic skill: run cqlmatic skill install --client copilot-app."
        }
        ClientKind::CopilotVscode => {
            "Give the agent its CQLmatic skill: run cqlmatic skill install --client copilot-vscode."
        }
        ClientKind::External => {
            "Give the agent its CQLmatic skill: run cqlmatic skill install --dir with the host's user-level skill directory."
        }
    }
}
/// The capture hook hands each search's result to CQLmatic, so the agent need not save it.
fn capture_hook_hint(selection: &Selection) -> String {
    let client = match selection.client {
        ClientKind::Codex => "codex",
        ClientKind::ClaudeCode => "claude-code",
        ClientKind::CopilotCli => "copilot-cli",
        ClientKind::CopilotApp => "copilot-app",
        ClientKind::CopilotVscode => "copilot-vscode",
        ClientKind::VsCode | ClientKind::External => {
            return "To have the client hand search results to CQLmatic, so discovery results arrive without the agent saving them, see the capture hook table and the pass-through in the installed CQLmatic guide or https://docs.cqlmatic.dev/inventory/#scrappy-mode-capture-the-agents-searches.".into();
        }
    };
    let guard = if matches!(selection.client, ClientKind::Codex | ClientKind::ClaudeCode) {
        " The default also installs a guard that can block searches. Add --hooks capture for capture alone."
    } else {
        ""
    };
    let trust = if selection.client == ClientKind::Codex {
        " In Codex review and trust the hooks with /hooks."
    } else {
        ""
    };
    format!(
        "Capture is optional. It delivers results without the agent saving them.{guard} Close the client first. Use a stable executable outside the npx cache or supply a durable --program command. Run cqlmatic env capture --client {client} --server {} --install (add --state if using a custom inventory). The server name must be the one in the client's tool names. Reopen the client.{trust} Verify that this session loaded the hooks. A successful --check verifies only the command in that shell. See https://docs.cqlmatic.dev/setup/#check-each-search-before-it-runs.",
        selection.server_name
    )
}
fn host_setup_hint(client: ClientKind) -> &'static str {
    match client {
        ClientKind::ClaudeCode => {
            "Claude Code: native user-scope configuration uses its CIMD identity. Check managed, local, project and session overrides, then sign in through /mcp. See https://docs.cqlmatic.dev/setup/."
        }
        ClientKind::CopilotCli => {
            "Copilot CLI: copilot (including on Windows) and gh copilot launch the same CLI. Confirm this session's effective oauthClientId after the shared user configuration is written. See https://docs.cqlmatic.dev/setup/."
        }
        ClientKind::CopilotApp => {
            "Copilot app: the shared user configuration is available in the app; confirm the entry and oauthClientId in Customize > MCP before connecting. See https://docs.cqlmatic.dev/setup/."
        }
        ClientKind::CopilotVscode => {
            "VS Code Copilot harness: select Copilot and confirm the shared Copilot Global entry and oauthClientId; the VS Code Local mcp.json adapter is distinct. See https://docs.cqlmatic.dev/setup/."
        }
        ClientKind::External => {
            "Other agent: verify a supported OAuth registration and effective server identity, plus local CLI, protected-file and saved-result access. Otherwise leave setup pending. See https://docs.cqlmatic.dev/setup/."
        }
        _ => "",
    }
}
pub fn is_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub fn accepts_server_name(client: ClientKind, name: &str, host_managed: bool) -> bool {
    identifier(name)
        || host_managed
            && client == ClientKind::ClaudeCode
            && name.starts_with('_')
            && identifier_bytes(name)
}

pub fn accepts_host_id(host_id: &str) -> bool {
    identifier(host_id)
}

fn identifier(s: &str) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric) && identifier_bytes(s)
}
fn identifier_bytes(s: &str) -> bool {
    s.len() <= 64
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
}
fn error(code: &str, message: impl Into<String>) -> Diagnostic {
    Diagnostic::error(code, message)
}

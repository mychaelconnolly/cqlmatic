//! Show the two saved checks without reading credentials or contacting either service.
use super::{InventoryState, ParserRun, default_inventory, load, selected_state};
use crate::setup_cli;
use cqlmatic::{
    contracts::Cloud,
    setup::{self, AuthenticationEvidence, SetupPhase, SetupState},
};
use std::path::PathBuf;

fn region(cloud: Cloud) -> &'static str {
    match cloud {
        Cloud::Us1 => "US-1",
        Cloud::Us2 => "US-2",
        Cloud::Eu1 => "EU-1",
    }
}

pub(crate) struct ParserAccess {
    cloud: Option<Cloud>,
    pub(super) line: String,
}

impl ParserAccess {
    pub(crate) fn read(path: Option<PathBuf>) -> Self {
        let read = selected_state(path)
            .and_then(|selected| load(&selected.path).map_err(|error| selected.explain(error)));
        match read {
            Ok(state) => Self::from_inventory(&state),
            Err(error) => {
                let mut line = "   CrowdStrike API          Saved inventory unavailable".to_owned();
                if default_inventory::is_explained(&error) {
                    line = format!("{line}. {}", error.message);
                }
                Self { cloud: None, line }
            }
        }
    }

    pub(super) fn from_inventory(state: &InventoryState) -> Self {
        let cloud = state.target.as_ref().map(|target| target.environment.cloud);
        let mut access = Self::from_run(cloud, state.parser_runs.last());
        // A pending scout can identify a cloud mismatch, but cannot establish API access.
        if access.cloud.is_none() {
            access.cloud = state.scout_plan.as_ref().map(|plan| plan.environment.cloud);
        }
        access
    }

    pub(super) fn from_run(cloud: Option<Cloud>, run: Option<&ParserRun>) -> Self {
        let line = match (cloud, run) {
            (
                Some(cloud),
                Some(ParserRun {
                    failure: Some(failure),
                    ..
                }),
            ) => {
                let outcome = match failure.code.as_str() {
                    "PARSER_UNREADABLE" | "PARSER_LIMIT" => "was incomplete",
                    _ => "failed",
                };
                format!(
                    "   CrowdStrike API          Last parser read {outcome} ({})",
                    region(cloud)
                )
            }
            (Some(cloud), Some(run)) if run.pages_completed > 0 => {
                format!(
                    "✅ CrowdStrike API          Last parser read succeeded ({})",
                    region(cloud)
                )
            }
            _ => {
                "   CrowdStrike API          Read parsers for Full (optional - recommended)".into()
            }
        };
        Self { cloud, line }
    }

    pub(super) fn with_saved_setup(&self, path: Option<PathBuf>) -> String {
        let setup = path
            .map_or_else(setup_cli::default_state_path, Ok)
            .and_then(|path| setup_cli::load_state(&path));
        self.with_setup(setup.as_ref().ok())
    }

    pub(crate) fn with_setup(&self, setup: Option<&SetupState>) -> String {
        let mcp = match setup {
            None => "   CrowdStrike MCP server   Saved setup unavailable".into(),
            Some(state) => self.mcp_line(state),
        };
        format!("{mcp}\n{}", self.line)
    }

    fn mcp_line(&self, state: &SetupState) -> String {
        let Some(selected) = &state.selection else {
            return "   CrowdStrike MCP server   Start discovery with Quick or Full".into();
        };
        let cloud = match selected.cloud {
            setup::Cloud::Us1 => Cloud::Us1,
            setup::Cloud::Us2 => Cloud::Us2,
            setup::Cloud::Eu1 => Cloud::Eu1,
        };
        if self.cloud.is_some_and(|expected| expected != cloud) {
            return format!(
                "   CrowdStrike MCP server   Setup uses a different cloud ({})",
                region(cloud)
            );
        }
        let verified = state.phase == SetupPhase::ToolDiscoveryVerified
            && state.search_tool_available != Some(false);
        let retained = state.phase == SetupPhase::Cancelled
            && state.configured
            && state.authentication_evidence == AuthenticationEvidence::SavedHostToolDiscovery
            && state.discovery_sha256.is_some()
            && state.search_tool_available == Some(true);
        if verified || retained {
            format!(
                "✅ CrowdStrike MCP server   Search tool verified ({}, {})",
                selected.client.label(),
                region(cloud)
            )
        } else {
            "   CrowdStrike MCP server   Finish setup for search".into()
        }
    }
}

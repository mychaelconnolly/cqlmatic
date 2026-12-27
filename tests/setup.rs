use cqlmatic::{setup::*, sha256_hex};
use serde_json::json;

fn selection(client: ClientKind) -> Selection {
    Selection {
        client,
        host_id: None,
        cloud: Cloud::Us2,
        server_name: "cs-mcp".into(),
        registration: RegistrationMode::Cimd {
            metadata_url: match client {
                ClientKind::Codex => "https://chatgpt.com/oauth/codex/synthetic/client.json",
                ClientKind::VsCode => "https://vscode.dev/oauth/client-metadata.json",
                _ => panic!("native selection only"),
            }
            .into(),
            allowlist_confirmed: true,
        },
    }
}
fn observation(client: ClientKind) -> ClientObservation {
    ClientObservation {
        client,
        executable: std::env::temp_dir()
            .join("synthetic-native-client.exe")
            .to_string_lossy()
            .into_owned(),
        executable_sha256: sha256_hex(b"synthetic executable"),
        version: "synthetic 1.0".into(),
        supports_http: true,
        supports_cimd: true,
        supports_manual: true,
        supports_login: true,
        capability_sha256: sha256_hex(b"synthetic capability"),
    }
}
fn selected(client: ClientKind) -> SetupState {
    let mut state = SetupState {
        clients: vec![observation(client)],
        ..SetupState::default()
    };
    state.select(selection(client)).unwrap();
    state
}
fn host_selection(client: ClientKind, host_id: Option<&str>) -> Selection {
    Selection {
        client,
        host_id: host_id.map(str::to_owned),
        cloud: Cloud::Eu1,
        server_name: "cs-mcp".into(),
        registration: RegistrationMode::HostManaged {},
    }
}
fn baseline(server: ExistingServer) -> ConfigBaseline {
    ConfigBaseline {
        path: std::env::temp_dir()
            .join("synthetic-config.json")
            .to_string_lossy()
            .into_owned(),
        sha256: None,
        server,
    }
}
#[test]
fn strict_requests_reject_unknown_secret_and_executable_fields() {
    for value in [
        json!({"schema_version":1,"action":{"type":"detect","executable":"arbitrary.exe"}}),
        json!({"schema_version":1,"secret":"synthetic","action":{"type":"status"}}),
        json!({"schema_version":1,"action":{"type":"select","selection":{"client":"codex","cloud":"us1","server_name":"cs-mcp","registration":{"mode":"manual","client_id":"synthetic","callback_url":"http://127.0.0.1:1234/callback","client_secret":"synthetic"}}}}),
    ] {
        assert!(serde_json::from_value::<SetupRequest>(value).is_err());
    }
    let request: SetupRequest =
        serde_json::from_value(json!({"schema_version":2,"action":{"type":"status"}})).unwrap();
    assert_eq!(request.validate().unwrap_err().code, "SETUP_VERSION");
}
#[test]
fn bundled_setup_examples_match_strict_contracts() {
    for text in [
        include_str!("../examples/setup/detect.request.json"),
        include_str!("../examples/setup/select.request.json"),
        include_str!("../examples/setup/select-claude.request.json"),
        include_str!("../examples/setup/select-copilot.request.json"),
        include_str!("../examples/setup/select-host.request.json"),
        include_str!("../examples/setup/select-adopt-claude.request.json"),
        include_str!("../examples/setup/preview.request.json"),
    ] {
        serde_json::from_str::<SetupRequest>(text)
            .unwrap()
            .validate()
            .unwrap();
    }
    let report: HostToolDiscovery =
        serde_json::from_str(include_str!("../examples/setup/tool-discovery.json")).unwrap();
    assert_eq!(report.tools[0].name, SEARCH_TOOL);
    let host_report: HostToolDiscovery =
        serde_json::from_str(include_str!("../examples/setup/tool-discovery-host.json")).unwrap();
    assert_eq!(host_report.client, ClientKind::External);
    assert_eq!(host_report.host_id.as_deref(), Some("example-agent"));
    let adopt_report: HostToolDiscovery = serde_json::from_str(include_str!(
        "../examples/setup/tool-discovery-adopt-claude.json"
    ))
    .unwrap();
    assert_eq!(adopt_report.client, ClientKind::ClaudeCode);
    assert!(adopt_report.effective_oauth_client_id.is_none());
    for text in [
        include_str!("../examples/setup/tool-discovery-claude.json"),
        include_str!("../examples/setup/tool-discovery-copilot.json"),
    ] {
        let report: HostToolDiscovery = serde_json::from_str(text).unwrap();
        assert!(report.effective_oauth_client_id.is_some());
        assert!(report.effective_config_source.is_some());
    }
}
#[test]
fn claude_cimd_version_requires_supported_stable_release() {
    assert!(!claude_supports_cimd("2.1.80 (Claude Code)"));
    assert!(claude_supports_cimd("2.1.81 (Claude Code)"));
    assert!(claude_supports_cimd("2.1.314 (Claude Code)"));
    assert!(!claude_supports_cimd("2.1.81-beta"));
    assert!(!claude_supports_cimd("unknown"));
}
#[test]
fn fresh_state_has_no_environment_or_authentication_claim() {
    let state = SetupState::default();
    state.validate().unwrap();
    assert_eq!(state.phase, SetupPhase::New);
    assert!(!state.configured);
    assert!(state.selection.is_none());
    assert_eq!(state.authentication_evidence, AuthenticationEvidence::None);
    assert!(result(state, None).handoff.is_none());
}
#[test]
fn old_v1_native_state_and_preview_remain_readable() {
    let mut state = selected(ClientKind::Codex);
    state.plan = Some(
        build_plan(
            &state,
            PlanOperation::Configure,
            baseline(ExistingServer::Absent),
            None,
        )
        .unwrap(),
    );
    state.phase = SetupPhase::ReviewRequired;
    let old_shape = serde_json::to_value(&state).unwrap();
    assert!(old_shape["selection"].get("host_id").is_none());
    assert!(old_shape["plan"].get("config_write_sha256").is_none());
    assert!(old_shape["plan"]["client"].is_object());
    let loaded: SetupState = serde_json::from_value(old_shape).unwrap();
    loaded.validate().unwrap();
    assert_eq!(loaded.plan.unwrap().commands[0].args[0], "mcp");
}
#[test]
fn endpoints_are_canonical_per_cloud() {
    assert_eq!(Cloud::Us1.endpoint(), "https://mcp.crowdstrike.com/v1");
    assert_eq!(Cloud::Us2.endpoint(), "https://mcp.us-2.crowdstrike.com/v1");
    assert_eq!(Cloud::Eu1.endpoint(), "https://mcp.eu-1.crowdstrike.com/v1");
    assert!(serde_json::from_str::<Cloud>("\"us3\"").is_err());
}
#[test]
fn vscode_cimd_requires_the_documented_stable_minimum() {
    assert!(!vscode_supports_cimd("1.105.9\nsynthetic-commit\nx64\n"));
    assert!(vscode_supports_cimd("1.106.0\nsynthetic-commit\nx64\n"));
    assert!(vscode_supports_cimd("1.107.2"));
    assert!(!vscode_supports_cimd("1.106.0-insider"));
    assert!(!vscode_supports_cimd("unknown"));
}
#[test]
fn cimd_validates_native_identity_without_requiring_legacy_confirmation() {
    for (client, metadata_url) in [
        ("codex", "https://chatgpt.com/oauth/codex/client.json"),
        ("vs-code", "https://vscode.dev/oauth/client-metadata.json"),
        (
            "claude-code",
            "https://claude.ai/oauth/claude-code-client-metadata",
        ),
    ] {
        let mut json = json!({
            "client":client, "cloud":"us1", "server_name":"synthetic-mcp",
            "registration":{"mode":"cimd", "metadata_url":metadata_url}
        });
        let default: Selection = serde_json::from_value(json.clone()).unwrap();
        default.validate().unwrap();
        json["registration"]["allowlist_confirmed"] = json!(true);
        let legacy: Selection = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(legacy, default);
        json["registration"]["allowlist_confirmed"] = json!(false);
        let legacy: Selection = serde_json::from_value(json).unwrap();
        legacy.validate().unwrap();
    }
    let mut value = selection(ClientKind::Codex);
    for url in [
        "https://evil.example/client.json",
        "https://chatgpt.com/oauth/codex/../../evil/client.json",
        "https://chatgpt.com/oauth/codex/a/b/client.json",
    ] {
        value.registration = RegistrationMode::Cimd {
            metadata_url: url.into(),
            allowlist_confirmed: true,
        };
        assert_eq!(value.validate().unwrap_err().code, "SETUP_CIMD_IDENTITY");
    }
    selection(ClientKind::VsCode).validate().unwrap();
}
#[test]
fn identifier_and_callback_injection_are_rejected() {
    for name in ["--url", "a;whoami", "a b", "a\n", "$(whoami)", ""] {
        let mut value = selection(ClientKind::Codex);
        value.server_name = name.into();
        assert_eq!(value.validate().unwrap_err().code, "SETUP_SERVER_NAME");
    }
    for (client_id, callback_url) in [
        ("--secret", "http://127.0.0.1:1234/callback"),
        ("synthetic", "http://external.example/callback"),
        ("synthetic", "https://user:secret@example.com/callback"),
    ] {
        let mut value = selection(ClientKind::Codex);
        value.registration = RegistrationMode::Manual {
            client_id: client_id.into(),
            callback_url: callback_url.into(),
        };
        assert!(value.validate().is_err());
    }
}
#[test]
fn plans_bind_every_argv_change_and_state_revision() {
    let state = selected(ClientKind::Codex);
    let plan = build_plan(
        &state,
        PlanOperation::Configure,
        baseline(ExistingServer::Absent),
        None,
    )
    .unwrap();
    plan.validate().unwrap();
    assert_eq!(plan.commands.len(), 1);
    assert_eq!(
        plan.commands[0].args,
        [
            "mcp",
            "add",
            "cs-mcp",
            "--url",
            "https://mcp.us-2.crowdstrike.com/v1",
            "--oauth-client-registration",
            "cimd"
        ]
    );
    assert!(plan.commands[0].interactive);
    assert!(
        plan.changes
            .iter()
            .any(|c| c.contains("immediately open browser"))
    );
    let mut changed = plan.clone();
    changed.commands[0].args[2] = "other-name".into();
    assert_eq!(changed.validate().unwrap_err().code, "SETUP_PLAN_INTEGRITY");
    let mut changed = plan.clone();
    changed.state_revision += 1;
    assert_ne!(changed.digest().unwrap(), plan.confirmation_sha256);
}
#[test]
fn vscode_cimd_omits_oauth_client_id_and_manual_uses_nonsecret_id() {
    let mut state = selected(ClientKind::VsCode);
    let plan = build_plan(
        &state,
        PlanOperation::Configure,
        baseline(ExistingServer::Absent),
        None,
    )
    .unwrap();
    let native: serde_json::Value = serde_json::from_str(&plan.commands[0].args[1]).unwrap();
    assert!(native.get("oauth").is_none());
    assert_eq!(native["type"], "http");
    state.selection.as_mut().unwrap().registration = RegistrationMode::Manual {
        client_id: "synthetic-generated-id".into(),
        callback_url: "http://127.0.0.1:1234/callback".into(),
    };
    let plan = build_plan(
        &state,
        PlanOperation::Configure,
        baseline(ExistingServer::Absent),
        None,
    )
    .unwrap();
    let native: serde_json::Value = serde_json::from_str(&plan.commands[0].args[1]).unwrap();
    assert_eq!(native["oauth"]["clientId"], "synthetic-generated-id");
    assert!(!plan.commands[0].args.join(" ").contains("secret"));
}
#[test]
fn manual_codex_uses_only_locally_advertised_id_flag() {
    let mut state = selected(ClientKind::Codex);
    state.selection.as_mut().unwrap().registration = RegistrationMode::Manual {
        client_id: "synthetic-id".into(),
        callback_url: "http://127.0.0.1:1234/callback".into(),
    };
    let plan = build_plan(
        &state,
        PlanOperation::Configure,
        baseline(ExistingServer::Absent),
        None,
    )
    .unwrap();
    assert_eq!(
        &plan.commands[0].args[5..],
        ["--oauth-client-id", "synthetic-id"]
    );
    state.clients[0].supports_manual = false;
    assert_eq!(
        build_plan(
            &state,
            PlanOperation::Configure,
            baseline(ExistingServer::Absent),
            None
        )
        .unwrap_err()
        .code,
        "SETUP_CAPABILITY"
    );
}
#[test]
fn collisions_never_overwrite_and_same_config_skips_commands() {
    let state = selected(ClientKind::VsCode);
    assert_eq!(
        build_plan(
            &state,
            PlanOperation::Configure,
            baseline(ExistingServer::Collision),
            None
        )
        .unwrap_err()
        .code,
        "SETUP_COLLISION"
    );
    let plan = build_plan(
        &state,
        PlanOperation::Configure,
        baseline(ExistingServer::Same),
        None,
    )
    .unwrap();
    assert!(plan.commands.is_empty());
}
#[test]
fn unavailable_capability_never_falls_back_to_dcr() {
    let mut state = selected(ClientKind::Codex);
    state.clients[0].supports_cimd = false;
    assert_eq!(
        build_plan(
            &state,
            PlanOperation::Configure,
            baseline(ExistingServer::Absent),
            None
        )
        .unwrap_err()
        .code,
        "SETUP_CAPABILITY"
    );
    assert!(!serde_json::to_string(&state).unwrap().contains("dcr"));
}
#[test]
fn missing_client_and_service_mode_stay_pending() {
    let mut state = SetupState::default();
    state.select(selection(ClientKind::VsCode)).unwrap();
    assert_eq!(state.phase, SetupPhase::InstallationRequired);
    assert!(
        result(state.clone(), None).next_actions[0]
            .contains("https://code.visualstudio.com/download")
    );
    state
        .select(Selection {
            registration: RegistrationMode::ApiClient {
                credentials_file: std::env::temp_dir()
                    .join("never-read-credentials.json")
                    .to_string_lossy()
                    .into_owned(),
            },
            ..selection(ClientKind::VsCode)
        })
        .unwrap();
    assert_eq!(state.phase, SetupPhase::AdvancedPending);
    assert_eq!(
        build_plan(
            &state,
            PlanOperation::Configure,
            baseline(ExistingServer::Absent),
            None
        )
        .unwrap_err()
        .code,
        "SETUP_ADVANCED_PENDING"
    );
}
fn report() -> HostToolDiscovery {
    HostToolDiscovery {
        schema_version: 1,
        client: ClientKind::VsCode,
        host_id: None,
        server_name: "cs-mcp".into(),
        endpoint: Cloud::Us2.endpoint().into(),
        authenticated: true,
        effective_oauth_client_id: None,
        effective_config_source: None,
        tools: vec![DiscoveryTool {
            name: SEARCH_TOOL.into(),
            available: true,
        }],
    }
}
#[test]
fn discovery_requires_exact_available_tool_and_bound_client() {
    let mut state = selected(ClientKind::VsCode);
    assert_eq!(
        verify_discovery(&mut state, &report(), sha256_hex(b"report"))
            .unwrap_err()
            .code,
        "SETUP_NOT_CONFIGURED"
    );
    state.configured = true;
    for wrong in [
        HostToolDiscovery {
            endpoint: Cloud::Us1.endpoint().into(),
            ..report()
        },
        HostToolDiscovery {
            client: ClientKind::Codex,
            ..report()
        },
        HostToolDiscovery {
            authenticated: false,
            ..report()
        },
        HostToolDiscovery {
            server_name: "different-server".into(),
            ..report()
        },
    ] {
        assert_eq!(
            verify_discovery(&mut state, &wrong, sha256_hex(b"report"))
                .unwrap_err()
                .code,
            "SETUP_DISCOVERY_BINDING"
        );
    }
    for tool in [
        DiscoveryTool {
            name: "prefix_falcon_search_ngsiem".into(),
            available: true,
        },
        DiscoveryTool {
            name: SEARCH_TOOL.into(),
            available: false,
        },
    ] {
        let wrong = HostToolDiscovery {
            tools: vec![tool],
            ..report()
        };
        verify_discovery(&mut state, &wrong, sha256_hex(b"report")).unwrap();
        assert_eq!(state.phase, SetupPhase::Authenticated);
    }
    let wrong_identity = HostToolDiscovery {
        effective_oauth_client_id: Some("different-client".into()),
        ..report()
    };
    assert_eq!(
        verify_discovery(&mut state, &wrong_identity, sha256_hex(b"wrong identity"))
            .unwrap_err()
            .code,
        "SETUP_DISCOVERY_IDENTITY"
    );
    verify_discovery(&mut state, &report(), sha256_hex(b"report")).unwrap();
    state.validate().unwrap();
    assert_eq!(state.phase, SetupPhase::ToolDiscoveryVerified);
    assert_eq!(
        state.authentication_evidence,
        AuthenticationEvidence::SavedHostToolDiscovery
    );
    let handoff = result(state, None).handoff.unwrap();
    assert!(handoff.contains("cqlmatic env inventory"));
    assert!(handoff.contains("saved MCP results"));
}
#[test]
fn host_managed_selection_is_tracked_without_native_detection_or_preview() {
    {
        let client = ClientKind::External;
        let host_id = (client == ClientKind::External).then_some("synthetic-host");
        let selection = host_selection(client, host_id);
        selection.validate().unwrap();
        let mut state = SetupState::default();
        state.select(selection.clone()).unwrap();
        assert_eq!(state.phase, SetupPhase::Selected);
        assert!(state.clients.is_empty());
        assert_eq!(
            build_plan(
                &state,
                PlanOperation::Configure,
                baseline(ExistingServer::Absent),
                None
            )
            .unwrap_err()
            .code,
            "SETUP_HOST_MANAGED"
        );
        let guidance = result(state.clone(), None).next_actions.join(" ");
        assert!(guidance.contains("HostToolDiscovery"));
        assert!(!guidance.contains("Preview the exact native-client"));
        state.cancel();
        assert!(
            !result(state, None)
                .next_actions
                .join(" ")
                .contains("Preview the exact native-client")
        );
    }
    let legacy = serde_json::to_value(selection(ClientKind::Codex)).unwrap();
    assert!(legacy.get("host_id").is_none());
    serde_json::from_value::<Selection>(legacy)
        .unwrap()
        .validate()
        .unwrap();
    for bad in [None, Some("bad host"), Some("--bad"), Some("a/b"), Some("")] {
        assert_eq!(
            host_selection(ClientKind::External, bad)
                .validate()
                .unwrap_err()
                .code,
            "SETUP_HOST_ID"
        );
    }
    assert_eq!(
        host_selection(ClientKind::ClaudeCode, Some("extra"))
            .validate()
            .unwrap_err()
            .code,
        "SETUP_HOST_ID"
    );
    let mut wrong_mode = host_selection(ClientKind::External, Some("synthetic-host"));
    wrong_mode.registration = selection(ClientKind::Codex).registration;
    assert_eq!(
        wrong_mode.validate().unwrap_err().code,
        "SETUP_REGISTRATION_MODE"
    );
}
const NAMED: [ClientKind; 6] = [
    ClientKind::Codex,
    ClientKind::VsCode,
    ClientKind::ClaudeCode,
    ClientKind::CopilotCli,
    ClientKind::CopilotApp,
    ClientKind::CopilotVscode,
];
#[test]
fn named_clients_can_use_the_server_already_configured() {
    for client in NAMED {
        let selection = host_selection(client, None);
        selection.validate().unwrap();
        // No executable is detected: host-managed setup runs nothing in the client.
        let mut state = SetupState::default();
        state.select(selection).unwrap();
        assert_eq!(state.phase, SetupPhase::Selected, "{client:?}");
        assert_eq!(
            build_plan(
                &state,
                PlanOperation::Configure,
                baseline(ExistingServer::Absent),
                None
            )
            .unwrap_err()
            .code,
            "SETUP_HOST_MANAGED"
        );
        let guidance = result(state.clone(), None).next_actions.join(" ");
        assert!(guidance.contains("already configured in"), "{guidance}");
        assert!(guidance.contains("changes nothing"), "{guidance}");
        assert!(!guidance.contains("Preview the exact"), "{guidance}");
        let report = HostToolDiscovery {
            schema_version: SCHEMA_VERSION,
            client,
            host_id: None,
            server_name: "cs-mcp".into(),
            endpoint: Cloud::Eu1.endpoint().into(),
            authenticated: true,
            effective_oauth_client_id: None,
            effective_config_source: None,
            tools: vec![DiscoveryTool {
                name: SEARCH_TOOL.into(),
                available: true,
            }],
        };
        verify_discovery(&mut state.clone(), &report, sha256_hex(b"no identity")).unwrap();
        // A supplied identity is not matched against a registration nobody chose.
        let with_identity = HostToolDiscovery {
            effective_oauth_client_id: Some("any-registered-app".into()),
            effective_config_source: Some("user".into()),
            ..report
        };
        verify_discovery(&mut state, &with_identity, sha256_hex(b"identity")).unwrap();
        state.validate().unwrap();
        assert_eq!(state.phase, SetupPhase::ToolDiscoveryVerified);
        assert!(state.configured);
        assert_eq!(state.configured_sha256, None);
        let handoff = result(state, None).handoff.unwrap();
        assert!(handoff.contains("optional operator-supplied fields for host-managed reports"));
        assert!(!handoff.contains("reports require effective_oauth_client_id"));
    }
    let mut external = host_selection(ClientKind::External, Some("synthetic-host"));
    external.registration = RegistrationMode::Manual {
        client_id: "synthetic".into(),
        callback_url: "http://127.0.0.1:1234/callback".into(),
    };
    let refused = external.validate().unwrap_err();
    assert_eq!(refused.code, "SETUP_REGISTRATION_MODE");
    assert!(refused.message.contains("{\"mode\":\"host-managed\"}"));
}
#[test]
fn identical_selection_replay_keeps_saved_configuration_and_evidence() {
    let copilot = Selection {
        client: ClientKind::CopilotCli,
        host_id: None,
        cloud: Cloud::Us1,
        server_name: "cs-mcp".into(),
        registration: RegistrationMode::Manual {
            client_id: "synthetic-copilot-id".into(),
            callback_url: "http://127.0.0.1:1234/callback".into(),
        },
    };
    let mut state = SetupState::default();
    state.select(copilot.clone()).unwrap();
    state.configured = true;
    let report = HostToolDiscovery {
        schema_version: SCHEMA_VERSION,
        client: ClientKind::CopilotCli,
        host_id: None,
        server_name: "cs-mcp".into(),
        endpoint: Cloud::Us1.endpoint().into(),
        authenticated: true,
        effective_oauth_client_id: Some("synthetic-copilot-id".into()),
        effective_config_source: Some("user".into()),
        tools: vec![DiscoveryTool {
            name: SEARCH_TOOL.into(),
            available: true,
        }],
    };
    verify_discovery(&mut state, &report, sha256_hex(b"verified")).unwrap();
    let verified = serde_json::to_value(&state).unwrap();
    state.select(copilot.clone()).unwrap();
    assert_eq!(serde_json::to_value(&state).unwrap(), verified);
    assert_eq!(state.phase, SetupPhase::ToolDiscoveryVerified);
    // Any changed field is a new selection and clears what the old one recorded.
    state
        .select(Selection {
            cloud: Cloud::Us2,
            ..copilot
        })
        .unwrap();
    assert_eq!(state.phase, SetupPhase::Selected);
    assert!(!state.configured);
    assert_eq!(state.discovery_sha256, None);
    // Without saved evidence a replay still re-evaluates the phase after detection.
    let mut waiting = SetupState::default();
    waiting.select(selection(ClientKind::VsCode)).unwrap();
    assert_eq!(waiting.phase, SetupPhase::InstallationRequired);
    waiting.clients.push(observation(ClientKind::VsCode));
    waiting.select(selection(ClientKind::VsCode)).unwrap();
    assert_eq!(waiting.phase, SetupPhase::Selected);
}
#[test]
fn discovery_binding_names_the_failed_field_without_repeating_values() {
    let mut state = SetupState::default();
    state
        .select(host_selection(ClientKind::External, Some("synthetic-host")))
        .unwrap();
    let report = HostToolDiscovery {
        schema_version: SCHEMA_VERSION,
        client: ClientKind::External,
        host_id: Some("synthetic-host".into()),
        server_name: "cs-mcp".into(),
        endpoint: Cloud::Eu1.endpoint().into(),
        authenticated: true,
        effective_oauth_client_id: None,
        effective_config_source: None,
        tools: Vec::new(),
    };
    let cases = [
        (
            HostToolDiscovery {
                schema_version: 7,
                ..report.clone()
            },
            "schema_version",
        ),
        (
            HostToolDiscovery {
                client: ClientKind::Codex,
                ..report.clone()
            },
            "client",
        ),
        (
            HostToolDiscovery {
                host_id: Some("supplied-host-value".into()),
                ..report.clone()
            },
            "host_id",
        ),
        (
            HostToolDiscovery {
                server_name: "supplied-server-value".into(),
                ..report.clone()
            },
            "server_name",
        ),
        (
            HostToolDiscovery {
                endpoint: "https://supplied.example/v1".into(),
                ..report.clone()
            },
            "endpoint",
        ),
        (
            HostToolDiscovery {
                authenticated: false,
                ..report.clone()
            },
            "authenticated",
        ),
    ];
    let mut messages = std::collections::BTreeSet::new();
    for (wrong, field) in cases {
        let refused = verify_discovery(&mut state, &wrong, sha256_hex(b"report")).unwrap_err();
        assert_eq!(refused.code, "SETUP_DISCOVERY_BINDING");
        assert!(
            refused.message.contains(field),
            "{field}: {}",
            refused.message
        );
        assert!(!refused.message.contains("supplied"), "{}", refused.message);
        messages.insert(refused.message);
    }
    assert_eq!(messages.len(), 6);
    let oversized = HostToolDiscovery {
        tools: (0..4097)
            .map(|n| DiscoveryTool {
                name: format!("tool-{n}"),
                available: true,
            })
            .collect(),
        ..report.clone()
    };
    assert!(
        verify_discovery(&mut state, &oversized, sha256_hex(b"report"))
            .unwrap_err()
            .message
            .contains("more than 4096 tools")
    );
    assert!(
        verify_discovery(&mut state, &report, "not-a-digest".into())
            .unwrap_err()
            .message
            .contains("fingerprint")
    );
}
#[test]
fn cimd_capability_refusal_names_a_route_the_client_accepts() {
    for client in [
        ClientKind::ClaudeCode,
        ClientKind::VsCode,
        ClientKind::Codex,
    ] {
        let mut state = SetupState {
            clients: vec![ClientObservation {
                supports_cimd: false,
                ..observation(client)
            }],
            ..SetupState::default()
        };
        let cimd = Selection {
            registration: RegistrationMode::Cimd {
                metadata_url: match client {
                    ClientKind::ClaudeCode => "https://claude.ai/oauth/claude-code-client-metadata",
                    ClientKind::VsCode => "https://vscode.dev/oauth/client-metadata.json",
                    _ => "https://chatgpt.com/oauth/codex/synthetic/client.json",
                }
                .into(),
                allowlist_confirmed: true,
            },
            ..host_selection(client, None)
        };
        state.select(cimd.clone()).unwrap();
        let refused = build_plan(
            &state,
            PlanOperation::Configure,
            baseline(ExistingServer::Absent),
            None,
        )
        .unwrap_err();
        assert_eq!(refused.code, "SETUP_CAPABILITY");
        // The advised registration is one this client's selection accepts.
        let advised = if client == ClientKind::ClaudeCode {
            assert!(
                refused.message.contains("select host-managed"),
                "{}",
                refused.message
            );
            assert!(!refused.message.contains("manual"), "{}", refused.message);
            RegistrationMode::HostManaged {}
        } else {
            assert!(
                refused.message.contains("select manual registration"),
                "{}",
                refused.message
            );
            RegistrationMode::Manual {
                client_id: "synthetic".into(),
                callback_url: "http://127.0.0.1:1234/callback".into(),
            }
        };
        Selection {
            registration: advised,
            ..cimd
        }
        .validate()
        .unwrap();
    }
    let claude_manual = Selection {
        registration: RegistrationMode::Manual {
            client_id: "synthetic".into(),
            callback_url: "http://127.0.0.1:1234/callback".into(),
        },
        ..host_selection(ClientKind::ClaudeCode, None)
    };
    assert!(
        claude_manual
            .validate()
            .unwrap_err()
            .message
            .contains("or host-managed")
    );
}
#[test]
fn external_guidance_names_the_host_id() {
    let mut state = SetupState::default();
    state
        .select(host_selection(ClientKind::External, Some("synthetic-host")))
        .unwrap();
    let guidance = result(state, None).next_actions.join(" ");
    assert!(guidance.contains("in synthetic-host."), "{guidance}");
    assert!(!guidance.contains("in Other agent."), "{guidance}");
}
#[test]
fn host_managed_report_binds_surface_and_preserves_incomplete_discovery() {
    {
        let client = ClientKind::External;
        let host_id = (client == ClientKind::External).then_some("synthetic-host");
        let mut state = SetupState::default();
        state.select(host_selection(client, host_id)).unwrap();
        let mut report = HostToolDiscovery {
            schema_version: SCHEMA_VERSION,
            client,
            host_id: host_id.map(str::to_owned),
            server_name: "cs-mcp".into(),
            endpoint: Cloud::Eu1.endpoint().into(),
            authenticated: true,
            effective_oauth_client_id: Some("synthetic-external-client".into()),
            effective_config_source: Some("selected host session".into()),
            tools: vec![DiscoveryTool {
                name: SEARCH_TOOL.into(),
                available: false,
            }],
        };
        let original = serde_json::to_value(&state).unwrap();
        for wrong in [
            HostToolDiscovery {
                client: ClientKind::Codex,
                ..report.clone()
            },
            HostToolDiscovery {
                host_id: Some("other".into()),
                ..report.clone()
            },
            HostToolDiscovery {
                server_name: "other".into(),
                ..report.clone()
            },
            HostToolDiscovery {
                endpoint: Cloud::Us1.endpoint().into(),
                ..report.clone()
            },
            HostToolDiscovery {
                authenticated: false,
                ..report.clone()
            },
            HostToolDiscovery {
                tools: vec![
                    DiscoveryTool {
                        name: SEARCH_TOOL.into(),
                        available: true,
                    },
                    DiscoveryTool {
                        name: SEARCH_TOOL.into(),
                        available: true,
                    },
                ],
                ..report.clone()
            },
        ] {
            assert!(verify_discovery(&mut state, &wrong, sha256_hex(b"synthetic report")).is_err());
            assert_eq!(serde_json::to_value(&state).unwrap(), original);
        }
        verify_discovery(&mut state, &report, sha256_hex(b"missing tool")).unwrap();
        assert_eq!(state.phase, SetupPhase::Authenticated);
        assert!(state.configured);
        assert_eq!(state.configured_sha256, None);
        assert_eq!(
            state.authentication_evidence,
            AuthenticationEvidence::SavedHostToolDiscovery
        );
        report.tools[0].available = true;
        verify_discovery(&mut state, &report, sha256_hex(b"available tool")).unwrap();
        state.validate().unwrap();
        assert_eq!(state.phase, SetupPhase::ToolDiscoveryVerified);
        let handoff = result(state, None).handoff.unwrap();
        assert!(handoff.contains("search-all"));
        assert!(handoff.contains("separate explicit authorization"));
        if client == ClientKind::External {
            assert!(handoff.contains("host_id"));
        }
    }
}
#[test]
fn external_handoff_keeps_optional_identity_and_exact_host_binding() {
    let mut state = SetupState::default();
    state
        .select(host_selection(ClientKind::External, Some("synthetic-host")))
        .unwrap();
    let report = HostToolDiscovery {
        schema_version: SCHEMA_VERSION,
        client: ClientKind::External,
        host_id: Some("synthetic-host".into()),
        server_name: "cs-mcp".into(),
        endpoint: Cloud::Eu1.endpoint().into(),
        authenticated: true,
        effective_oauth_client_id: None,
        effective_config_source: None,
        tools: vec![DiscoveryTool {
            name: SEARCH_TOOL.into(),
            available: true,
        }],
    };
    verify_discovery(
        &mut state,
        &report,
        sha256_hex(b"synthetic external report"),
    )
    .unwrap();
    let result = result(state, None);
    assert!(
        result
            .next_actions
            .iter()
            .any(|action| action.contains("host_id: 'synthetic-host'"))
    );
    let handoff = result.handoff.unwrap();
    assert!(handoff.contains("optional operator-supplied fields for external reports"));
    assert!(!handoff.contains("save a v1 HostToolDiscovery report"));
    assert!(handoff.contains("synthetic-host"));
}
#[test]
fn verified_setup_offers_persistent_inventory_choices_before_authorized_searches() {
    let mut state = selected(ClientKind::VsCode);
    state.configured = true;
    verify_discovery(&mut state, &report(), sha256_hex(b"synthetic discovery")).unwrap();
    let result = result(state, None);
    let next_actions = result.next_actions.join(" ");
    assert!(next_actions.contains("Choose Quick or Full in chat"));
    assert!(next_actions.contains("without discarding saved evidence"));
    let handoff = result.handoff.unwrap();
    for required in [
        "What should I check?",
        "Quick",
        "Full",
        "numbered list",
        "Wait for the user",
        "status --connections",
        "✅",
        "CrowdStrike API",
        "Help me set up a key",
        "Use saved files",
        "Switch to Quick",
        "Decide later",
        "set-discovery-mode",
        "chosen view (keeps its visibility boundary)",
        "explicit search-all (widens the visible-source census)",
        "Sources only",
        "See which sources have data.",
        "Sources and fields",
        "Also see a sample of fields from each source.",
        "env inventory --setup-key",
        "their own terminal",
        "fetch-parsers-with-saved-key",
        "Use once",
        "absolute UTC window, finite query/time budgets and authorization before any search",
        "never select or relay it automatically",
        "Full scouting emits search-all regardless of the saved view",
        "Change mode can switch to Full later without discarding saved evidence",
        "Quick evidence alone does not establish Full completion",
        "Automatic startup refresh is unavailable; do not prepare, dispatch or scout at session entry",
        "Manual Refresh in `cqlmatic env inventory` or Settings prepares an action without executing MCP calls",
        "30-day due hint with Run or Remind me in 30 days",
        "acknowledge-refresh-reminder with its exact cycle_sha256 and defer:false",
        "Use defer:true only after the user chooses the 30-day deferral",
        "Acknowledgement records delivery, not completed refresh",
        "Status, brief reads and background imports do not acknowledge delivery",
    ] {
        assert!(
            handoff.contains(required),
            "missing handoff boundary: {required}"
        );
    }
}
#[test]
fn additional_available_tools_are_advisory_without_name_based_capability_claims() {
    let mut state = SetupState::default();
    state
        .select(host_selection(ClientKind::External, Some("synthetic-host")))
        .unwrap();
    let report = HostToolDiscovery {
        schema_version: SCHEMA_VERSION,
        client: ClientKind::External,
        host_id: Some("synthetic-host".into()),
        server_name: "cs-mcp".into(),
        endpoint: Cloud::Eu1.endpoint().into(),
        authenticated: true,
        effective_oauth_client_id: None,
        effective_config_source: None,
        tools: vec![
            DiscoveryTool {
                name: SEARCH_TOOL.into(),
                available: true,
            },
            DiscoveryTool {
                name: "synthetic_read".into(),
                available: true,
            },
            DiscoveryTool {
                name: "synthetic_delete".into(),
                available: true,
            },
            DiscoveryTool {
                name: "synthetic_unavailable".into(),
                available: false,
            },
            DiscoveryTool {
                name: "execute_tool".into(),
                available: true,
            },
            DiscoveryTool {
                name: "mcp__cs-mcp__search_tools".into(),
                available: true,
            },
        ],
    };
    verify_discovery(&mut state, &report, sha256_hex(b"synthetic tools report")).unwrap();
    assert_eq!(state.phase, SetupPhase::ToolDiscoveryVerified);
    let notice = state.last_notice.unwrap();
    assert!(notice.contains("2 additional available tools"));
    assert!(notice.contains("Tool names do not establish read or write behavior"));
    assert!(!notice.contains("synthetic_read"));
    assert!(!notice.contains("synthetic_delete"));
}
#[test]
fn named_hosts_use_native_registration_and_bound_session_identity() {
    for client in [
        ClientKind::ClaudeCode,
        ClientKind::CopilotCli,
        ClientKind::CopilotApp,
        ClientKind::CopilotVscode,
    ] {
        let (registration, expected_id) = if client == ClientKind::ClaudeCode {
            let id = "https://claude.ai/oauth/claude-code-client-metadata";
            (
                RegistrationMode::Cimd {
                    metadata_url: id.into(),
                    allowlist_confirmed: true,
                },
                id,
            )
        } else {
            (
                RegistrationMode::Manual {
                    client_id: "synthetic-copilot-id".into(),
                    callback_url: "http://localhost:1234/".into(),
                },
                "synthetic-copilot-id",
            )
        };
        let selection = Selection {
            client,
            host_id: None,
            cloud: Cloud::Eu1,
            server_name: "cs-mcp".into(),
            registration,
        };
        selection.validate().unwrap();
        let mut state = SetupState::default();
        state.select(selection.clone()).unwrap();
        assert_eq!(
            state.phase,
            if client == ClientKind::ClaudeCode {
                SetupPhase::InstallationRequired
            } else {
                SetupPhase::Selected
            }
        );
        if client == ClientKind::ClaudeCode {
            state.clients.push(observation(client));
            state.select(selection).unwrap();
        }
        let plan = build_plan(
            &state,
            PlanOperation::Configure,
            baseline(ExistingServer::Absent),
            None,
        )
        .unwrap();
        if client == ClientKind::ClaudeCode {
            assert_eq!(
                &plan.commands[0].args[..6],
                ["mcp", "add", "--scope", "user", "--transport", "http"]
            );
        } else {
            assert!(plan.client.is_none());
            assert!(plan.commands.is_empty());
        }
        state.configured = true;
        let mut report = HostToolDiscovery {
            schema_version: 1,
            client,
            host_id: None,
            server_name: "cs-mcp".into(),
            endpoint: Cloud::Eu1.endpoint().into(),
            authenticated: true,
            effective_oauth_client_id: Some("wrong-id".into()),
            effective_config_source: Some("user".into()),
            tools: vec![DiscoveryTool {
                name: SEARCH_TOOL.into(),
                available: false,
            }],
        };
        assert_eq!(
            verify_discovery(&mut state, &report, sha256_hex(b"wrong identity"))
                .unwrap_err()
                .code,
            "SETUP_DISCOVERY_IDENTITY"
        );
        report.effective_oauth_client_id = Some(expected_id.into());
        report.effective_config_source = None;
        assert_eq!(
            verify_discovery(&mut state, &report, sha256_hex(b"missing source"))
                .unwrap_err()
                .code,
            "SETUP_DISCOVERY_IDENTITY"
        );
        report.effective_config_source = Some("selected session user config".into());
        verify_discovery(&mut state, &report, sha256_hex(b"missing tool")).unwrap();
        assert_eq!(state.phase, SetupPhase::Authenticated);
        report.tools[0].available = true;
        verify_discovery(&mut state, &report, sha256_hex(b"available tool")).unwrap();
        assert_eq!(state.phase, SetupPhase::ToolDiscoveryVerified);
    }
}
#[test]
fn claude_native_cimd_does_not_silently_configure_manual_registration() {
    let value = Selection {
        client: ClientKind::ClaudeCode,
        host_id: None,
        cloud: Cloud::Us1,
        server_name: "cs-mcp".into(),
        registration: RegistrationMode::Manual {
            client_id: "synthetic-id".into(),
            callback_url: "http://localhost:1234/callback".into(),
        },
    };
    assert_eq!(
        value.validate().unwrap_err().code,
        "SETUP_REGISTRATION_MODE"
    );
}
#[test]
fn pending_native_action_blocks_reselection_and_survives_cancel() {
    let mut state = selected(ClientKind::VsCode);
    state.phase = SetupPhase::CommandPending;
    assert_eq!(
        state.select(selection(ClientKind::Codex)).unwrap_err().code,
        "SETUP_PENDING"
    );
    state.cancel();
    assert_eq!(state.phase, SetupPhase::CommandPending);
    assert_eq!(
        build_plan(
            &state,
            PlanOperation::Configure,
            baseline(ExistingServer::Absent),
            None
        )
        .unwrap_err()
        .code,
        "SETUP_PENDING"
    );
}
#[test]
fn legacy_setup_state_and_plan_hashes_survive_absent_recovery_fields() {
    let legacy = br#"{"schema_version":1,"revision":0,"phase":"new","selection":null,"clients":[],"plan":null,"configured":false,"authentication_evidence":"none","configured_sha256":null,"discovery_sha256":null,"last_notice":null}"#;
    let state: SetupState = serde_json::from_slice(legacy).unwrap();
    state.validate().unwrap();
    assert!(state.recovery_origin.is_none());
    assert_eq!(serde_json::to_vec(&state).unwrap(), legacy);
    assert_eq!(
        sha256_hex(legacy),
        "a32037b16f284553d7a4b76ca89352f2ea9529d2183a1bd5bb694f08aca7b4d3"
    );
    let legacy_plan = br#"{"schema_version":1,"state_revision":1,"operation":"configure","selection":{"client":"codex","cloud":"us1","server_name":"cs-mcp","registration":{"mode":"cimd","metadata_url":"https://chatgpt.com/oauth/codex/synthetic/client.json","allowlist_confirmed":true}},"baseline":{"path":"/synthetic/config.toml","sha256":null,"server":"absent"},"commands":[],"changes":["synthetic reviewed plan"],"backup_path":null,"confirmation_sha256":""}"#;
    let mut plan: SetupPlan = serde_json::from_slice(legacy_plan).unwrap();
    assert_eq!(serde_json::to_vec(&plan).unwrap(), legacy_plan);
    assert_eq!(
        plan.digest().unwrap(),
        "9d7f163dd13331a8c21ddd3956d3e89dfb327ffda238dc86b691ac0388e33fc9"
    );
    plan.confirmation_sha256 = plan.digest().unwrap();
    plan.validate().unwrap();
}
#[test]
fn recovery_origin_validates_its_original_selection_command_and_acknowledged_revision() {
    let mut state = selected(ClientKind::Codex);
    let origin = build_plan(
        &state,
        PlanOperation::Configure,
        baseline(ExistingServer::Absent),
        None,
    )
    .unwrap();
    origin.validate_recovery_origin().unwrap();
    state.invalidate_plan();
    state.recovery_origin = Some(origin.clone());
    state.validate().unwrap();
    for change in [
        "operation",
        "baseline",
        "command",
        "client",
        "selection",
        "revision",
        "configured",
    ] {
        let mut changed = state.clone();
        let original = changed.recovery_origin.as_mut().unwrap();
        match change {
            "operation" => original.operation = PlanOperation::Recover,
            "baseline" => original.baseline.server = ExistingServer::Same,
            "command" => original.commands[0].args[2] = "unreviewed-name".into(),
            "client" => original.client.as_mut().unwrap().executable_sha256 = "invalid".into(),
            "selection" => original.selection.cloud = Cloud::Eu1,
            "revision" => original.state_revision = changed.revision,
            "configured" => changed.configured = true,
            _ => unreachable!(),
        }
        original.confirmation_sha256 = original.digest().unwrap();
        assert!(changed.validate().is_err(), "{change}");
    }
    let mut current = baseline(ExistingServer::Same);
    current.sha256 = Some(sha256_hex(b"current HTTP entry"));
    let recovery = build_plan(&state, PlanOperation::Recover, current.clone(), None).unwrap();
    assert_eq!(
        recovery.commands[0].args,
        [
            "mcp",
            "login",
            "cs-mcp",
            "--oauth-client-registration",
            "cimd"
        ]
    );
    current.path = std::env::temp_dir()
        .join("other-config.json")
        .to_string_lossy()
        .into_owned();
    assert_eq!(
        build_plan(&state, PlanOperation::Recover, current, None)
            .unwrap_err()
            .code,
        "SETUP_RECOVERY_BASELINE"
    );
    state.recovery_origin = None;
    assert_eq!(
        build_plan(
            &state,
            PlanOperation::Recover,
            baseline(ExistingServer::Same),
            None
        )
        .unwrap_err()
        .code,
        "SETUP_RECOVERY_ORIGIN"
    );
}
#[test]
fn handoff_points_at_the_saved_report_schema() {
    let mut state = SetupState::default();
    state
        .select(host_selection(ClientKind::External, Some("synthetic-host")))
        .unwrap();
    let handoff = result(state, None).handoff.unwrap();
    assert!(handoff.contains("host_tool_discovery property of `cqlmatic --schema setup`"));
}
#[test]
fn verified_setup_offers_the_capture_hook_where_the_installer_writes_settings() {
    for client in [
        ClientKind::Codex,
        ClientKind::VsCode,
        ClientKind::ClaudeCode,
        ClientKind::CopilotCli,
        ClientKind::CopilotApp,
        ClientKind::CopilotVscode,
        ClientKind::External,
    ] {
        let state = SetupState {
            phase: SetupPhase::ToolDiscoveryVerified,
            configured: true,
            selection: Some(Selection {
                server_name: "crowdstrike".into(),
                ..host_selection(
                    client,
                    (client == ClientKind::External).then_some("synthetic-host"),
                )
            }),
            ..SetupState::default()
        };
        let result = result(state, None);
        let actions = result.next_actions.join(" ");
        let name = serde_json::to_value(client).unwrap();
        let command = format!(
            "cqlmatic env capture --client {} --server crowdstrike --install",
            name.as_str().unwrap()
        );
        if matches!(client, ClientKind::VsCode | ClientKind::External) {
            assert!(!actions.contains("env capture"), "{client:?}: {actions}");
            assert!(
                actions.contains(
                    "capture hook table and the pass-through in the installed CQLmatic guide"
                ),
                "{actions}"
            );
        } else {
            assert!(actions.contains(&command), "{client:?}: {actions}");
            assert!(actions.contains("the one in the client's tool names"));
            assert!(actions.contains("without the agent saving them"));
        }
        let handoff = result.handoff.unwrap();
        assert!(handoff.contains("Where a capture hook or pass-through is registered"));
    }
}

#[test]
fn identical_selection_resumes_inactive_verified_setup() {
    for mut state in [selected(ClientKind::VsCode), {
        let mut state = SetupState::default();
        state
            .select(host_selection(ClientKind::ClaudeCode, None))
            .unwrap();
        state
    }] {
        let selection = state.selection.clone().unwrap();
        let report = HostToolDiscovery {
            schema_version: 1,
            client: selection.client,
            host_id: None,
            server_name: selection.server_name.clone(),
            endpoint: selection.cloud.endpoint().into(),
            authenticated: true,
            effective_oauth_client_id: None,
            effective_config_source: None,
            tools: vec![DiscoveryTool {
                name: SEARCH_TOOL.into(),
                available: true,
            }],
        };
        state.configured = true;
        verify_discovery(&mut state, &report, "a".repeat(64)).unwrap();
        state.cancel();
        state.select(selection.clone()).unwrap();
        assert_eq!(state.phase, SetupPhase::ToolDiscoveryVerified);
        assert_eq!(
            state.discovery_sha256.as_deref(),
            Some("a".repeat(64).as_str())
        );
        if selection.client.needs_executable() && !selection.host_managed() {
            state.phase = SetupPhase::InstallationRequired;
            state.clients.clear();
            state.select(selection.clone()).unwrap();
            assert_eq!(state.phase, SetupPhase::InstallationRequired);
            state.clients.push(observation(selection.client));
            state.select(selection).unwrap();
            assert_eq!(state.phase, SetupPhase::ToolDiscoveryVerified);
        }
    }
}

#[test]
fn claude_host_managed_accepts_an_existing_underscore_alias() {
    let mut selection = host_selection(ClientKind::ClaudeCode, None);
    selection.server_name = "_soc".into();
    selection.validate().unwrap();
    selection.server_name = "bad.name".into();
    assert_eq!(selection.validate().unwrap_err().code, "SETUP_SERVER_NAME");
}

#[test]
fn resuming_setup_does_not_promote_a_report_without_the_search_tool() {
    let selection = host_selection(ClientKind::Codex, None);
    let mut state = SetupState::default();
    state.select(selection.clone()).unwrap();
    let report = HostToolDiscovery {
        schema_version: 1,
        client: selection.client,
        host_id: None,
        server_name: selection.server_name.clone(),
        endpoint: selection.cloud.endpoint().into(),
        authenticated: true,
        effective_oauth_client_id: None,
        effective_config_source: None,
        tools: vec![],
    };
    verify_discovery(&mut state, &report, "a".repeat(64)).unwrap();
    assert_eq!(state.phase, SetupPhase::Authenticated);
    state.cancel();
    state.select(selection).unwrap();
    assert_eq!(state.phase, SetupPhase::Authenticated);
}

#[test]
fn setup_handoff_is_specific_to_verification_or_inventory() {
    let mut state = SetupState::default();
    state
        .select(host_selection(ClientKind::Codex, None))
        .unwrap();
    let pending = result(state.clone(), None).handoff.unwrap();
    assert!(pending.contains("HostToolDiscovery"));
    assert!(!pending.contains("What should I check?"));
    assert!(result(selected(ClientKind::Codex), None).handoff.is_none());
    state.configured = true;
    state.phase = SetupPhase::ToolDiscoveryVerified;
    let verified = result(state, None);
    let handoff = verified.handoff.unwrap();
    assert!(!handoff.contains("save a v1 HostToolDiscovery report"));
    assert!(handoff.contains("NGSIEM Parsers: READ"));
    assert!(handoff.contains("this exact host session"));
    assert!(handoff.contains("https://docs.cqlmatic.dev/mcp-companion/"));
    let actions = verified.next_actions;
    let skill = actions
        .iter()
        .position(|s| s.contains("skill install"))
        .unwrap();
    let capture = actions
        .iter()
        .position(|s| s.contains("env capture"))
        .unwrap();
    let paste = actions
        .iter()
        .position(|s| s.contains("Paste the provided handoff"))
        .unwrap();
    let reload = actions
        .iter()
        .position(|s| s.contains("reload skills"))
        .unwrap();
    assert!(skill < capture && capture < reload && reload < paste);
    assert!(handoff.contains("import approved saved catalog pages"));
    let actions = actions.join(" ");
    for required in [
        "npx cqlmatic@",
        "reload",
        "optional",
        "--hooks capture",
        "/hooks",
        "stable executable",
    ] {
        assert!(actions.contains(required), "missing {required}: {actions}");
    }
    assert!(actions.contains(&format!("npx cqlmatic@{}", env!("CARGO_PKG_VERSION"))));
    assert!(!actions.contains("@latest"));
    assert!(!actions.contains("docs/INVENTORY.md"));
}

#[test]
fn setup_advanced_pending_requires_host_managed_reselection() {
    let mut state = selected(ClientKind::VsCode);
    state
        .select(Selection {
            registration: RegistrationMode::ApiClient {
                credentials_file: std::env::temp_dir()
                    .join("synthetic-credentials.json")
                    .to_string_lossy()
                    .into_owned(),
            },
            ..selection(ClientKind::VsCode)
        })
        .unwrap();
    let guidance = result(state.clone(), None);
    assert!(guidance.handoff.is_none());
    let actions = guidance.next_actions.join(" ");
    assert!(actions.contains("host-managed"));
    assert!(actions.contains("same client, cloud and server name"));
    assert!(!actions.contains("import a"));
    let error =
        verify_discovery(&mut state, &report(), sha256_hex(b"synthetic report")).unwrap_err();
    assert_eq!(error.code, "SETUP_ADVANCED_PENDING");
    assert!(error.message.contains("host-managed"));
}

#[test]
fn a_report_that_does_not_list_the_search_tool_by_name_says_not_checked_and_how_to_check() {
    let tool = |name: &str| DiscoveryTool {
        name: name.into(),
        available: true,
    };
    for tools in [
        vec![tool("search_tools"), tool("execute_tool")],
        vec![
            tool("mcp__cs-mcp__search_tools"),
            tool("mcp__cs-mcp__execute_tool"),
        ],
        vec![tool("mcp__cs-mcp__falcon_search_ngsiem")],
        vec![tool("cs-mcp-execute_tool")],
    ] {
        let mut state = selected(ClientKind::VsCode);
        state.configured = true;
        let selection = state.selection.clone().unwrap();
        let mut found = HostToolDiscovery { tools, ..report() };
        verify_discovery(&mut state, &found, sha256_hex(b"report")).unwrap();
        for resumed in [false, true] {
            if resumed {
                state.cancel();
                state.select(selection.clone()).unwrap();
            }
            assert_eq!(state.phase, SetupPhase::Authenticated);
            assert_eq!(state.search_tool_available, None);
            let actions = result(state.clone(), None).next_actions;
            let action = &actions[0];
            assert!(action.contains("was not checked"), "{action}");
            for word in ["search_tools", "execute_tool", "client's prefix"] {
                assert!(action.contains(word), "{action}");
            }
            for text in [action, state.last_notice.as_ref().unwrap_or(action)] {
                assert!(!text.contains("not available"), "{text}");
                assert!(!text.contains("roles"), "{text}");
            }
        }
        // The listing returned the search tool, so the next report names it.
        found.tools.push(tool(SEARCH_TOOL));
        verify_discovery(&mut state, &found, sha256_hex(b"next report")).unwrap();
        assert_eq!(state.phase, SetupPhase::ToolDiscoveryVerified);
        assert_eq!(state.search_tool_available, Some(true));
    }
}
#[test]
fn a_report_that_says_the_search_tool_is_unavailable_keeps_that_answer() {
    let gateway = DiscoveryTool {
        name: "execute_tool".into(),
        available: true,
    };
    for tools in [
        vec![],
        vec![DiscoveryTool {
            name: "execute_tool".into(),
            available: false,
        }],
        vec![
            gateway,
            DiscoveryTool {
                name: SEARCH_TOOL.into(),
                available: false,
            },
        ],
    ] {
        let mut state = selected(ClientKind::VsCode);
        state.configured = true;
        let found = HostToolDiscovery { tools, ..report() };
        verify_discovery(&mut state, &found, sha256_hex(b"report")).unwrap();
        assert_eq!(state.search_tool_available, Some(false));
        assert!(
            state
                .last_notice
                .as_ref()
                .unwrap()
                .contains("not available")
        );
        assert!(result(state, None).next_actions[0].contains("not available"));
    }
}

#[test]
fn a_first_adoption_still_requires_applying_a_plan_without_a_command() {
    let mut state = selected(ClientKind::VsCode);
    state.plan = Some(
        build_plan(
            &state,
            PlanOperation::Configure,
            ConfigBaseline {
                path: "/synthetic/mcp.json".into(),
                sha256: Some(sha256_hex(b"settings")),
                server: ExistingServer::Same,
            },
            None,
        )
        .unwrap(),
    );
    assert!(state.plan.as_ref().unwrap().commands.is_empty());
    let guidance = result(state, None);
    let hash = &guidance.state.plan.as_ref().unwrap().confirmation_sha256;
    assert!(guidance.next_actions[0].contains(hash));
}
#[test]
fn the_verification_handoff_tells_the_agent_how_to_find_search_behind_a_general_tool() {
    let mut state = selected(ClientKind::VsCode);
    state.configured = true;
    let handoff = result(state, None).handoff.unwrap();
    assert!(handoff.contains("search_tools for falcon_search_ngsiem"));
    assert!(handoff.contains("only when that listing returned it"));
}
#[test]
fn the_same_selection_restores_a_finished_setup_that_an_older_version_left_in_review() {
    let mut state = selected(ClientKind::VsCode);
    state.configured = true;
    verify_discovery(&mut state, &report(), sha256_hex(b"report")).unwrap();
    state.phase = SetupPhase::ReviewRequired;
    state.select(state.selection.clone().unwrap()).unwrap();
    assert_eq!(state.phase, SetupPhase::ToolDiscoveryVerified);
}

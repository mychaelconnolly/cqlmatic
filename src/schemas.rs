use schemars::JsonSchema;
use std::path::Path;

#[derive(JsonSchema)]
#[allow(dead_code)]
struct AssessContract {
    request: crate::assess::AssessRequest,
    result: crate::assess::AssessResult,
}

#[derive(JsonSchema)]
#[allow(dead_code)]
struct SetupContract {
    request: crate::setup::SetupRequest,
    result: crate::setup::SetupResult,
    state: crate::setup::SetupState,
    /// The saved host report that `import-discovery` reads from `file`.
    host_tool_discovery: crate::setup::HostToolDiscovery,
}

#[derive(JsonSchema)]
#[allow(dead_code)]
struct InventoryContract {
    request: crate::inventory::InventoryRequest,
    state: crate::inventory::InventoryState,
    /// The protected host evidence that `prepare-refresh` and `prepare-capabilities` read from `host_evidence_file`.
    refresh_host_evidence: crate::inventory::RefreshHostEvidence,
    /// The settlement report that `settle-refresh` reads from `evidence_file` and `submit-capability` from `settlement_file`.
    refresh_settlement: crate::inventory::RefreshSettlement,
    /// The cancellation report that `settle-cancelled-discovery` and `env discover --mcp --settle-cancelled` read.
    delegated_cancellation: crate::mcp::DelegatedCancellation,
}

#[derive(JsonSchema)]
#[allow(dead_code)]
struct StatusContract {
    request: crate::inventory::StatusRequest,
    result: crate::inventory::InventoryStatus,
}

fn schema<T: JsonSchema>(name: &str) {
    let data = serde_json::to_string_pretty(&schemars::schema_for!(T)).unwrap() + "\n";
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("schemas")
        .join(format!("{name}.json"));
    if std::env::var_os("UPDATE_SCHEMAS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &data).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(path).unwrap(),
        data,
        "Schema drift; regenerate explicitly with UPDATE_SCHEMAS=1."
    );
}
#[test]
fn contracts_match_bundled_schemas() {
    schema::<crate::contracts::GenerateRequest>("generate");
    schema::<crate::contracts::CheckRequest>("check");
    schema::<crate::contracts::Analysis>("result");
    schema::<crate::environment::Pack>("pack");
    schema::<crate::discovery::DiscoverRequest>("discovery");
    schema::<AssessContract>("assess");
    schema::<SetupContract>("setup");
    schema::<InventoryContract>("inventory");
    schema::<StatusContract>("status");
}

#[test]
fn inventory_contract_exposes_evidence_file_schemas() {
    let schema = serde_json::to_value(schemars::schema_for!(InventoryContract)).unwrap();
    assert_eq!(
        schema["properties"]["refresh_host_evidence"]["$ref"],
        "#/$defs/RefreshHostEvidence"
    );
    assert_eq!(
        schema["properties"]["refresh_settlement"]["$ref"],
        "#/$defs/RefreshSettlement"
    );
    assert_eq!(
        schema["properties"]["delegated_cancellation"]["$ref"],
        "#/$defs/DelegatedCancellation"
    );
    let cancellation = &schema["$defs"]["DelegatedCancellation"];
    assert_eq!(cancellation["additionalProperties"], false);
    assert_eq!(
        cancellation["properties"]["outcome"]["enum"],
        serde_json::json!(["cancelled", "not-started", "lifetime-expired"])
    );
    assert_eq!(cancellation["properties"]["cleanup"]["const"], "confirmed");
    assert_eq!(
        cancellation["properties"]["caller_assertion"]["const"],
        "exact-host-attempt-terminal-cleanup"
    );
    assert_eq!(
        schema["$defs"]["RefreshHostEvidence"]["properties"]["max_search_seconds"]["maximum"],
        600
    );
}

#[test]
fn value_shapes_are_an_optional_bounded_set_of_known_tags() {
    for (schema, definition) in [
        (
            serde_json::to_value(schemars::schema_for!(crate::environment::Pack)).unwrap(),
            "LegacyField",
        ),
        (
            serde_json::to_value(schemars::schema_for!(InventoryContract)).unwrap(),
            "FieldObservation",
        ),
        (
            serde_json::to_value(schemars::schema_for!(StatusContract)).unwrap(),
            "FieldObservation",
        ),
    ] {
        let record = &schema["$defs"][definition];
        let shapes = &record["properties"]["value_shapes"];
        assert_eq!(shapes["type"], "array", "{definition}");
        assert_eq!(shapes["maxItems"], crate::value_shapes::MAX_VALUE_SHAPES);
        assert_eq!(shapes["uniqueItems"], true);
        assert_eq!(
            shapes["items"]["enum"],
            serde_json::json!(crate::value_shapes::VALUE_SHAPES)
        );
        assert!(
            record["required"]
                .as_array()
                .unwrap()
                .iter()
                .all(|name| name != "value_shapes"),
            "{definition}"
        );
    }
}

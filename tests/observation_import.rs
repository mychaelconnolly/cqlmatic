use serde_json::{Value, json};
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cqlmatic-observation-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cqlmatic"));
    command
        .env_remove("FALCON_CLIENT_ID")
        .env_remove("FALCON_CLIENT_SECRET");
    command
}

#[test]
fn checked_in_observation_imports_inspects_and_grounds_without_changing_inputs() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let legacy = root.join("examples/legacy-observation");
    let environment = root.join("examples/environment.json");
    let inputs = [
        legacy.join("sources.jsonl"),
        legacy.join("fields.jsonl"),
        legacy.join("provenance.jsonl"),
        environment.clone(),
    ];
    let original = inputs.each_ref().map(|path| fs::read(path).unwrap());
    let dir = Temp::new();
    let pack = dir.0.join("imported.json");
    let imported = cli()
        .args(["env", "import", "--from"])
        .arg(&legacy)
        .arg("--environment")
        .arg(&environment)
        .arg("--out")
        .arg(&pack)
        .output()
        .unwrap();
    assert!(imported.status.success(), "{:?}", imported);
    let result: Value = serde_json::from_slice(&imported.stdout).unwrap();
    assert_eq!(result["status"], "imported");
    assert_eq!(result["source_files_modified"], false);

    let inspected = cli()
        .args(["env", "inspect"])
        .arg(&pack)
        .args(["--source", "env:repo:example_repo", "--field", "user"])
        .output()
        .unwrap();
    assert!(inspected.status.success(), "{:?}", inspected);
    let result: Value = serde_json::from_slice(&inspected.stdout).unwrap();
    assert_eq!(result["fields"].as_array().unwrap().len(), 1);
    // The compact row is the stored record with its known value shapes, none here.
    let mut expected = serde_json::from_slice::<Value>(&original[1]).unwrap();
    expected["value_shapes"] = json!([]);
    assert_eq!(result["fields"][0], expected);

    let checked = cli()
        .args(["check", "#repo=example_repo | user=* | count()", "--pack"])
        .arg(&pack)
        .args(["--require-observed", "--json"])
        .output()
        .unwrap();
    assert!(checked.status.success(), "{:?}", checked);
    let result: Value = serde_json::from_slice(&checked.stdout).unwrap();
    assert_eq!(result["outcome"], "ready");
    assert_eq!(result["validation"]["execution"], "not-run");
    assert_eq!(
        result["grounding"]["basis"]["example_repo:*:user"],
        "observed in a bounded sample"
    );
    for (path, bytes) in inputs.iter().zip(original) {
        assert_eq!(fs::read(path).unwrap(), bytes, "{}", path.display());
    }
}

#[test]
fn legacy_import_requires_an_explicit_environment_before_creating_output() {
    let legacy = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/legacy-observation");
    let dir = Temp::new();
    let pack = dir.0.join("packs/imported.json");
    let output = cli()
        .args(["env", "import", "--from"])
        .arg(legacy)
        .arg("--out")
        .arg(&pack)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["code"], "CLI_INPUT");
    assert!(error["message"].as_str().unwrap().contains("--environment"));
    assert!(!pack.parent().unwrap().exists());
}

#[test]
fn replay_keeps_the_original_saved_row_and_recovers_its_audit() {
    use cqlmatic::{
        inventory::{InventoryState, QueryObservation},
        sha256_hex,
    };
    use serde_json::json;
    for (retrieved, tag) in [
        ("2026-01-02T00:00:00Z", "Process"),
        ("2026-01-02T00:00:00+00:00", "File"),
    ] {
        let dir = Temp::new();
        let root = dir.0.canonicalize().unwrap();
        let state_path = root.join("state.json");
        let inventory = |action: Value| {
            let request = root.join("request.json");
            fs::write(
                &request,
                json!({"schema_version":1,"action":action}).to_string(),
            )
            .unwrap();
            cli()
                .args(["env", "inventory", "--json", "--state"])
                .arg(&state_path)
                .arg("--request")
                .arg(request)
                .env("HOME", &root)
                .output()
                .unwrap()
        };
        let env: Value =
            serde_json::from_str(include_str!("../examples/environment.json")).unwrap();
        let source = json!({"type":"synthetic"});
        let confirmed = inventory(json!({"kind":"confirm-target","environment":env,
            "scope":"selected-sources","context":"Synthetic source","expected_sources":[source]}));
        assert!(confirmed.status.success(), "{confirmed:?}");
        let clean = fs::read(&state_path).unwrap();
        let mut state: InventoryState = serde_json::from_slice(&clean).unwrap();
        let query_path = root.join("search.cql");
        let query = b"#type=synthetic | #event_simpleName=Process";
        let result_path = root.join("rows.json");
        let result = json!({"result":[{"#event_simpleName":tag, "user":"alice"}]}).to_string();
        fs::write(&query_path, query).unwrap();
        fs::write(&result_path, &result).unwrap();
        let start = "2026-01-01T00:00:00Z";
        let end = "2026-01-02T00:00:00Z";
        let assertion = "exact-query-result-target-window";
        let qhash = sha256_hex(query);
        let rhash = sha256_hex(result.as_bytes());
        let key = json!({"start":start,"end":end,"retrieved_at":retrieved,"environment":env,"source":source,
            "caller_assertion":assertion,"query_sha256":qhash,"result_sha256":rhash});
        let directory = root.join("query-observations");
        fs::create_dir(&directory).unwrap();
        let path = directory.join(format!("{}.json", sha256_hex(key.to_string().as_bytes())));
        // The old ID commits to this exact field order, including the absolute path.
        let frozen = format!(
            concat!(
                r#"{{"id":"","source_id":"{}","environment":{},"query_sha256":"{}","result_sha256":"{}","#,
                r#""audit_path":{},"start":"{}","end":"{}","retrieved_at":"{}","caller_assertion":"{}","#,
                r##""fields":[{{"field":"#event_simpleName","positive_rows":1}},{{"field":"user","positive_rows":1}}]}}"##
            ),
            state.sources[0].id,
            env,
            qhash,
            rhash,
            json!(path),
            start,
            end,
            retrieved,
            assertion
        );
        let id = sha256_hex(frozen.as_bytes());
        let original = frozen.replacen(r#""id":"""#, &format!(r#""id":"{id}""#), 1);
        let obs: QueryObservation = serde_json::from_str(&original).unwrap();
        obs.validate().unwrap();
        assert_eq!(serde_json::to_string(&obs).unwrap(), original);
        state.query_observations.push(obs.clone());
        let digest = state.evidence_digest().unwrap();
        state.reconciled_evidence_sha256 = Some(digest.clone());
        state.reconciled_at = Some(end.into());
        let committed = serde_json::to_vec_pretty(&state).unwrap();
        fs::write(&state_path, &committed).unwrap();
        let audit = json!({"schema_version":1,"query_file":query_path,"result_file":result_path,"observation":obs});
        let mut bytes = serde_json::to_vec_pretty(&audit).unwrap();
        bytes.push(b'\n');
        fs::write(&path, &bytes).unwrap();
        let action = json!({"kind":"import-query-observations","start":start,"end":end,"retrieved_at":retrieved,
            "environment":env,"source":source,"caller_assertion":assertion,"query_file":query_path,"result_file":result_path});
        let retry = |request: &Value| {
            let output = inventory(request.clone());
            assert!(output.status.success(), "{output:?}");
            let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(reply["action"]["query_observation_id"], id);
            assert_eq!(reply["action"]["audit_path"], json!(path));
            assert_eq!(fs::read(&path).unwrap(), bytes);
        };
        retry(&action);
        let mut equivalent = action.clone();
        equivalent["end"] = json!("2026-01-02T00:00:00.000Z");
        retry(&equivalent);
        fs::remove_file(&path).unwrap();
        retry(&action);
        assert_eq!(fs::read(&state_path).unwrap(), committed);
        fs::write(&state_path, &clean).unwrap();
        retry(&action);
        let recovered: InventoryState =
            serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(recovered.query_observations, [obs]);
        assert_eq!(recovered.evidence_digest().unwrap(), digest);

        fs::write(&state_path, &clean).unwrap();
        fs::remove_file(&path).unwrap();
        let fresh = inventory(action);
        assert_eq!(fresh.status.success(), tag == "Process", "{fresh:?}");
        if fresh.status.success() {
            let current: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
            assert_eq!(current["query_observations"][0]["event_family"], "Process");
            assert_ne!(current["query_observations"][0]["id"], id);
            // A fresh import records the shapes of its positive values.
            assert_eq!(
                current["query_observations"][0]["fields"],
                json!([
                    {"field":"#event_simpleName","positive_rows":1,"value_shapes":["text"]},
                    {"field":"user","positive_rows":1,"value_shapes":["text"]}
                ])
            );
        }
    }
}

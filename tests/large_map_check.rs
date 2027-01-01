#[path = "support/cli.rs"]
mod cli_support;

use cli_support::IsolatedProfile;
use cqlmatic::{
    app,
    contracts::{CheckRequest, Context},
    environment::{GuardPack, Pack, PackData},
};
use serde_json::{Value, json};
use std::fs;

#[test]
fn check_large_map_preserves_grounding_parameters_and_input_errors() {
    let profile = IsolatedProfile::new("large-map-check");
    let path = profile.path().join("map.json");
    let window = "2026-01-01T00:00:00Z/2026-01-02T00:00:00Z";
    let machine = json!({
        "id": "env:field:machine", "source_id": "env:repo:orchard", "path": "machine",
        "data_type": "string", "evidence_kind": "observed", "coverage": {"observed": true},
        "observation_window": window, "provenance_ids": ["prov:orchard"]
    });
    let mut fields = vec![machine.clone()];
    for (id, path, tag) in [("tag", "machine", true), ("list", "users[0]", false)] {
        let mut field = machine.clone();
        field["id"] = json!(format!("env:field:{id}"));
        field["path"] = json!(path);
        field["is_tag"] = json!(tag);
        fields.push(field);
    }
    for name in ["ProcessStartTime", "src_ip"] {
        let mut field = machine.clone();
        field["id"] = json!(format!("env:field:{name}"));
        field["path"] = json!(name);
        if name == "ProcessStartTime" {
            field["value_shapes"] = json!(["epoch_ms"]);
        }
        fields.push(field);
    }
    for index in 0..8_000 {
        let mut field = machine.clone();
        field["id"] = json!(format!("env:field:extra-{index}"));
        field["path"] = json!(format!("extra_{index}"));
        fields.push(field);
    }
    let mut pack = Pack::new(
        serde_json::from_value(json!({
            "cloud": "us1", "tenant": "0".repeat(32), "view": "orchard-view"
        }))
        .unwrap(),
        "2026-01-03T00:00:00Z".into(),
        PackData {
            sources: vec![json!({
                "id": "env:repo:orchard", "kind": "repo", "name": "Orchard",
                "selectors": {"repo": "orchard"}, "inventory_status": "observed-only",
                "evidence": {"observed": true, "observation_window": window},
                "provenance_ids": ["prov:orchard"]
            })],
            provenance: vec![json!({
                "id": "prov:orchard", "source_type": "mcp-observation", "canonical_source": "synthetic",
                "retrieved_at": "2026-01-02T00:30:00Z", "redaction_status": "none",
                "coverage_status": "complete", "observation_window": window
            })],
            fields,
            values: vec![json!({
                "id":"env:value:network", "field_id":"env:field:src_ip",
                "value_kind":"sample", "value":"192.168.0.0/16", "vocabulary":"sampled",
                "evidence_kind":"observed", "provenance_ids":["prov:orchard"]
            })],
            ..PackData::default()
        },
    )
    .unwrap();
    let bytes = serde_json::to_vec_pretty(&pack).unwrap();
    assert!(bytes.len() >= 3_000_000);
    let guard = GuardPack::decode(&bytes).unwrap();
    for query in [
        r#"#repo=orchard | formatTime("%Y-%m-%d", field=ProcessStartTime, as=day)"#,
        "#repo=orchard | src_ip=10.0.0.0/8",
    ] {
        let request = || CheckRequest {
            schema_version: 1,
            id: None,
            query: query.into(),
            context: Context::default(),
            parameters: Default::default(),
        };
        let expected = app::check(request(), Some(&pack));
        assert_eq!(json!(expected.outcome), "ready", "{expected:?}");
        let actual = app::check_with_prevalidated_evidence(request(), Some(&guard), None);
        assert_eq!(json!(actual), json!(expected), "{query}");
    }

    let mut with_bom = b"\xef\xbb\xbf".to_vec();
    serde_json::to_writer(&mut with_bom, &pack).unwrap();
    fs::write(&path, with_bom).unwrap();

    for (query, strict) in [
        ("#repo=orchard machine=?machine | count()", false),
        ("#repo=orchard absent_field=?machine | count()", true),
    ] {
        let mut cmd = profile.command();
        cmd.args(["check", "--json", "--pack"]).arg(&path).args([
            "--param",
            "machine=oak",
            "--param",
            "unused=pine",
            query,
        ]);
        if strict {
            cmd.arg("--require-observed");
        }
        let output = cmd.output().unwrap();
        assert!(output.stderr.is_empty(), "{output:?}");
        let actual: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            actual["outcome"],
            if strict { "needs-context" } else { "ready" }
        );
        assert_eq!(actual["grounding"]["pack_id"], pack.content_digest);
        assert!(
            actual["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|diagnostic| diagnostic["code"] == "CQL_UNUSED_PARAMETER")
        );
        let expected = app::check(
            CheckRequest {
                schema_version: 1,
                id: None,
                query: query.into(),
                context: Context {
                    require_observed: strict,
                    ..Context::default()
                },
                parameters: [
                    ("machine".into(), "oak".into()),
                    ("unused".into(), "pine".into()),
                ]
                .into(),
            },
            Some(&pack),
        );
        assert_eq!(output.status.code(), Some(expected.exit_code(false)));
        assert_eq!(actual, json!(expected), "{query}");
    }

    let mut requests = String::new();
    let mut expected = Vec::new();
    let first = json!({"schema_version": 1, "id": "first", "query": "count()"});
    requests.push_str(&format!("{first}\n"));
    expected.push(json!(app::check(
        serde_json::from_value(first).unwrap(),
        Some(&pack)
    )));
    for (id, field) in [
        "extra_3999",
        "#machine",
        "machine",
        "absent_field",
        "users[]",
        "users[0]",
        "extra_0",
    ]
    .iter()
    .enumerate()
    {
        let request = json!({
            "schema_version": 1, "id": id.to_string(),
            "query": format!("#repo=orchard {field}=oak | count()"),
            "context": {"require_observed": id % 2 == 1}
        });
        requests.push_str(&format!("{request}\n"));
        expected.push(json!(app::check(
            serde_json::from_value(request).unwrap(),
            Some(&pack)
        )));
    }
    let output = cli_support::run_with_input(
        profile
            .command()
            .args(["check", "--jsonl", "--pack"])
            .arg(&path),
        requests.as_bytes(),
    );
    assert!(output.stderr.is_empty(), "{output:?}");
    let actual = serde_json::Deserializer::from_slice(&output.stdout)
        .into_iter::<Value>()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(actual, expected);
    assert_eq!(actual[0]["outcome"], "ready");
    assert_eq!(actual[4]["outcome"], "needs-context");

    pack.data.fields.last_mut().unwrap()["source_id"] = json!("env:repo:missing");
    for (digest, code) in [
        (pack.content_digest.clone(), "PACK_DIGEST"),
        (pack.digest().unwrap(), "PACK_INTEGRITY"),
    ] {
        pack.content_digest = digest;
        fs::write(&path, serde_json::to_vec(&pack).unwrap()).unwrap();
        let output = profile
            .command()
            .args(["check", "--json", "--pack"])
            .arg(&path)
            .arg("count()")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["code"], code);
    }
}

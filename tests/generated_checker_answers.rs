//! The checker answers mixed function lists and Unicode inputs, with and without a map.

use cqlmatic::{
    app,
    contracts::{CheckRequest, Cloud, Context, EnvironmentId},
    environment::{Pack, PackData},
};
use proptest::{prelude::*, test_runner::*};
use serde_json::json;

fn map() -> Pack {
    Pack::new(
        EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "0".repeat(32),
            view: "all".into(),
        },
        "2026-01-02T00:00:00Z".into(),
        PackData {
            provenance: vec![json!({
                "id": "prov:answers", "source_type": "ngsiem-api", "canonical_source": "synthetic",
                "retrieved_at": "2026-01-02T00:00:00Z", "redaction_status": "none",
                "coverage_status": "complete",
            })],
            sources: vec![json!({
                "id": "env:repo:answer_lab", "kind": "repo", "name": "answer_lab",
                "selectors": {"repo": "answer_lab"}, "inventory_status": "observed-only",
                "evidence": {"observed": true}, "provenance_ids": ["prov:answers"],
            })],
            ..PackData::default()
        },
    )
    .unwrap()
}

#[test]
fn checker_answers_generated_queries() {
    let names = ["actor", "region", "service", "caféteria"];
    let inputs = (
        proptest::sample::select(names.to_vec()),
        proptest::sample::select(vec!["hits", "amount", "rows"]),
        proptest::sample::select(vec!["=", "!="]),
        proptest::sample::select(vec!["Ω", "é", "雪", "🦉"]),
        any::<bool>(),
        any::<bool>(),
    );
    let pack = map();
    let config = contextualize_config(Config {
        cases: 128,
        rng_seed: RngSeed::Fixed(193),
        failure_persistence: None,
        ..Config::default()
    });
    TestRunner::new(config)
        .run(
            &inputs,
            |(field, output, op, unicode, reversed, explicit)| {
                let filter = if reversed {
                    format!(r#"null{op}"{field}""#)
                } else {
                    format!(r#""{field}"{op}null"#)
                };
                let functions = format!(
                    r#"[collect(["{field}", {output}]), {{{filter} | count(as={output})}}]"#
                );
                let list = if explicit {
                    format!("stats({functions})")
                } else {
                    functions
                };
                for query in [
                    format!("#repo=answer_lab | {list}"),
                    format!(r#"unit:convert("{field}", from="M{unicode}", to="k{unicode}")"#),
                ] {
                    for map in [None, Some(&pack)] {
                        let answered =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                app::check(
                                    CheckRequest {
                                        schema_version: 1,
                                        id: None,
                                        query: query.clone(),
                                        parameters: Default::default(),
                                        context: Context::default(),
                                    },
                                    map,
                                )
                            }));
                        prop_assert!(answered.is_ok(), "{query}, with map: {}", map.is_some());
                    }
                }
                Ok(())
            },
        )
        .unwrap();
}

//! What a check says about the map stays short, and quick, however many sources and types it has.
#[path = "support/cli.rs"]
mod cli_support;

use cqlmatic::{
    app,
    contracts::*,
    environment::{Pack, PackData},
    storage::Writer,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::Stdio,
    time::{Duration, Instant},
};

const WINDOW: &str = "2026-01-01T00:00:00Z/2026-01-02T00:00:00Z";
const SERVER: &str = "synthetic-server";

/// `sources` sources with the fields `common_0`, `common_1` and so on. With `types` they are the
/// types of one repository, otherwise each is a repository of its own.
fn pack(sources: usize, fields: usize, types: bool, listing: &str) -> Pack {
    let proof = |id: String, status: &str| {
        json!({"id": id, "source_type": "ngsiem-api", "canonical_source": "synthetic",
            "retrieved_at": "2026-01-02T00:05:00Z", "redaction_status": "none",
            "coverage_status": status, "observation_window": WINDOW})
    };
    let mut data = PackData {
        provenance: vec![proof("prov:synthetic".into(), "complete")],
        ..PackData::default()
    };
    for s in 0..sources {
        let id = format!("env:repo:{s:04}");
        let listed = format!("prov:api:20260102T000500Z:{s:04}:fieldset:1");
        let selectors = if types {
            json!({"repo": "synthetic_repo", "type": format!("example-type-{s:04}")})
        } else {
            json!({"repo": format!("synthetic_repo_{s:04}")})
        };
        data.provenance.push(proof(listed.clone(), listing));
        data.sources.push(json!({
            "id": id, "kind": "repo", "name": format!("source {s}"), "selectors": selectors,
            "inventory_status": "observed-only",
            "evidence": {"observed": true, "observation_window": WINDOW},
            "provenance_ids": ["prov:synthetic", listed]}));
        for f in 0..fields {
            data.fields.push(json!({
                "id": format!("env:field:{s:04}:common_{f}"), "source_id": id,
                "path": format!("common_{f}"), "data_type": "string", "is_tag": false,
                "evidence_kind": "observed", "observation_window": WINDOW,
                "coverage": {"observed": true}, "provenance_ids": ["prov:synthetic"]}));
        }
    }
    let environment = EnvironmentId {
        cloud: Cloud::Us1,
        tenant: "0".repeat(32),
        view: "search-all".into(),
    };
    Pack::new(environment, "2026-01-02T00:10:00Z".into(), data).unwrap()
}

fn check(query: &str, pack: &Pack, require_observed: bool) -> Analysis {
    let context = Context {
        require_observed,
        ..Context::default()
    };
    let request = CheckRequest {
        parameters: Default::default(),
        schema_version: 1,
        id: None,
        query: query.into(),
        context,
    };
    app::check(request, Some(pack))
}

fn message<'a>(result: &'a Analysis, code: &str) -> &'a str {
    let found: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| d.code == code)
        .collect();
    assert_eq!(found.len(), 1, "{code}: {:?}", result.outcome);
    &found[0].message
}

fn size(result: &Analysis) -> usize {
    serde_json::to_string(result).unwrap().len()
}

/// The faster of two runs, so that a busy machine does not decide.
fn time(mut run: impl FnMut()) -> Duration {
    (0..2)
        .map(|_| {
            let start = Instant::now();
            run();
            start.elapsed()
        })
        .min()
        .unwrap()
}

#[test]
fn an_unknown_field_names_a_few_sources_and_counts_the_rest() {
    let query = "field_typo=* | count()";
    for (listing, code) in [
        ("complete", "CQL_UNMAPPED_FIELD"),
        ("partial", "CQL_INCOMPLETE_MAP"),
    ] {
        for strict in [false, true] {
            let few = check(query, &pack(8, 1, false, listing), strict);
            let result = check(query, &pack(300, 1, false, listing), strict);
            assert!(size(&result) < size(&few) + 50, "{}", size(&result));
            if !strict {
                let text = message(&result, code);
                assert!(text.contains("field_typo"), "{text}");
                assert!(text.contains("#repo=synthetic_repo_0000;"), "{text}");
                assert!(text.contains("295 more"), "{text}");
                assert!(text.len() < 1_000, "{} characters", text.len());
            }
        }
    }
    // With a few sources all of them are named, and so is the measurement that settles it.
    let result = check(query, &pack(5, 1, false, "partial"), false);
    let text = message(&result, "CQL_INCOMPLETE_MAP");
    assert!(text.contains("#repo=synthetic_repo_0004;"), "{text}");
    assert!(!text.contains(" more"), "{text}");
    assert_eq!(text.matches(r#"{"source":"#).count(), 5, "{text}");
}

/// A strict check wants one source for a field. Many sources that have it are not all named.
#[test]
fn a_field_of_many_sources_names_a_few_of_them_in_a_strict_check() {
    let pack = pack(300, 1, false, "complete");
    let result = check("common_0=* | count()", &pack, true);
    assert_eq!(result.outcome, Outcome::NeedsContext);
    let basis = &result.grounding.basis["*:*:common_0"];
    assert!(basis.contains("#repo=\"synthetic_repo_0000\"; "), "{basis}");
    assert!(basis.contains("295 more"), "{basis}");
    assert!(basis.len() < 1_000, "{} characters", basis.len());
}

#[test]
fn an_unknown_source_names_a_few_mapped_ones_and_counts_the_rest() {
    let pack = pack(300, 1, false, "complete");
    let result = check("#repo=synthetic_repo_x | count()", &pack, false);
    let text = message(&result, "CQL_UNMAPPED_SOURCE");
    assert!(text.contains("295 more"), "{text}");
    assert!(text.len() < 1_000, "{} characters", text.len());
}

#[test]
fn a_repository_with_many_types_lists_them_once() {
    let query = "#repo=synthetic_repo common_0=* | count()";
    for strict in [false, true] {
        let result = check(query, &pack(300, 1, true, "complete"), strict);
        let basis = &result.grounding.basis;
        let kinds: Vec<_> = basis
            .iter()
            .filter(|(key, _)| key.ends_with(":@record-kind"))
            .collect();
        assert_eq!(kinds.len(), 1, "{} entries", kinds.len());
        let (key, evidence) = kinds[0];
        assert!(key.contains("synthetic_repo"), "{key}");
        assert!(key.contains("300 sources"), "{key}");
        assert!(evidence.contains("example-type-0299"), "the full list");
        // Each type is there twice: as a kind, and as a source with the date of its last events.
        assert!(size(&result) < 40_000, "strict={strict}: {}", size(&result));
    }
}

#[test]
fn a_brief_reply_about_many_types_stays_small() {
    let temp = Temp::new();
    let path = temp.0.join("pack.json");
    let pack = pack(300, 1, true, "complete");
    Writer::acquire(&path).unwrap().commit(&pack).unwrap();
    let query = "#repo=synthetic_repo common_0=* | count()";
    let output = cli_support::command_in(&temp.0)
        .args(["check", query, "--json", "--brief", "--pack"])
        .arg(&path)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.len() < 4_096, "{}: {text}", text.len());
    assert!(text.contains("300 sources"), "{text}");
    assert!(text.contains("across 300 source(s)"), "{text}");
}

#[test]
fn an_unknown_field_takes_about_as_long_as_a_known_one() {
    let pack = pack(500, 40, false, "complete");
    let known = time(|| drop(check("common_0=* | count()", &pack, false)));
    let unknown = time(|| drop(check("field_typo=* | count()", &pack, false)));
    assert!(
        unknown < known * 2 + Duration::from_millis(300),
        "known {known:?}, unknown {unknown:?}"
    );
}

#[test]
fn a_field_compared_many_times_is_looked_up_once() {
    let pack = pack(500, 2, false, "complete");
    let sweep = |addresses: usize| {
        let any: Vec<_> = (0..addresses)
            .map(|i| format!("common_0=\"192.0.2.{i}\" or common_1=\"192.0.2.{i}\""))
            .collect();
        format!("({}) | count()", any.join(" or "))
    };
    let (few, many) = (sweep(2), sweep(200));
    let few = time(|| drop(check(&few, &pack, false)));
    let many = time(|| drop(check(&many, &pack, false)));
    assert!(
        many < few * 2 + Duration::from_millis(500),
        "2 addresses {few:?}, 200 addresses {many:?}"
    );
}

#[test]
fn many_field_reads_do_not_compare_every_pair_of_sources() {
    let pack = pack(500, 2, true, "complete");
    let query = |leading: &str, operator: &str| {
        let filters = (0..250).map(|i| format!("field_{i}{operator}{i}"));
        std::iter::once(leading.to_owned())
            .chain(filters)
            .collect::<Vec<_>>()
            .join(" | ")
    };
    let reference = query("*", "!=");
    let scoped = query("#repo=synthetic_repo", "=");
    let reference = time(|| drop(check(&reference, &pack, false)));
    let scoped = time(|| drop(check(&scoped, &pack, false)));
    assert!(
        scoped < reference * 3 + Duration::from_millis(500),
        "unscoped {reference:?}, scoped {scoped:?}"
    );
}

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let next = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!("cqlmatic-map-limits-{}-{next}", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(path)
    }

    /// What the search guard answers without a map.
    fn guard(&self, query: &str) -> Value {
        let mut child = cli_support::command_in(&self.0)
            .args(["env", "capture", "--client", "claude-code"])
            .args(["--server", SERVER, "--state"])
            .arg(self.0.join("state.json"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let hook = json!({"hook_event_name": "PreToolUse",
            "tool_name": format!("mcp__{SERVER}__falcon_search_ngsiem"),
            "tool_input": {"query_string": query, "repository": "search-all"}});
        let mut input = child.stdin.take().unwrap();
        input.write_all(hook.to_string().as_bytes()).unwrap();
        drop(input);
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(0));
        serde_json::from_slice(&output.stdout).unwrap()
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_guard_shortens_a_long_reason_and_keeps_its_code_and_field() {
    let temp = Temp::new();
    // One warning that names many fields the query dropped, and then two about other things.
    let long = "x".repeat(9_000);
    let query = format!(
        "drop([gone.{long}, later.field]) | gone.{long}=* | later.field=* | sort(a, limit=5) | head(3)"
    );
    let answer = temp.guard(&query);
    let answer = &answer["hookSpecificOutput"];
    assert_eq!(answer["permissionDecision"], "deny", "{answer}");
    let reason = answer["permissionDecisionReason"].as_str().unwrap();
    assert!(reason.encode_utf16().count() <= 8_000, "{}", reason.len());
    for part in [
        "CQL_DROPPED_FIELD",
        "gone.xxx",
        "later.field",
        "CQL_SORT_HEAD",
    ] {
        assert!(reason.contains(part), "{part}: {reason}");
    }
    assert!(!reason.contains("more. Run"), "{reason}");
    assert!(
        reason.contains("Run cqlmatic check on the query"),
        "{reason}"
    );
}

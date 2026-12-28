//! Which part of the request window each search of a run covers, and what a map says about it.
#[path = "support/cli.rs"]
mod cli_support;
#[path = "support/tenant.rs"]
mod tenant;

use cqlmatic::{
    app,
    contracts::{Analysis, CheckRequest, Context, Outcome},
    discovery::{self, DiscoverRequest, DiscoveryDepth},
    environment::{self, Pack},
    inventory::{InventoryState, PackReference, SourceStatus, TargetScope, assess_at},
};
use serde_json::{Value, json};
use std::fs;
use tenant::*;

fn check(pack: &Pack, filter: &str) -> Analysis {
    app::check(
        CheckRequest {
            parameters: Default::default(),
            schema_version: 1,
            id: None,
            query: format!("#repo={REPO} #type={TYPE} {filter} | count()"),
            context: Context::default(),
        },
        Some(pack),
    )
}

/// The warnings about fields that the map does not have.
fn field_warnings(result: &Analysis) -> Vec<(&str, &str)> {
    let codes = ["CQL_UNMAPPED_FIELD", "CQL_INCOMPLETE_MAP"];
    let diagnostics = result.diagnostics.iter();
    diagnostics
        .filter(|d| codes.contains(&d.code.as_str()))
        .map(|d| (d.code.as_str(), d.message.as_str()))
        .collect()
}

/// Whether the map stops a query on this filter.
fn blocks(pack: &Pack, filter: &str) -> bool {
    let result = check(pack, filter);
    let warnings = field_warnings(&result);
    let blocked = warnings
        .iter()
        .any(|(code, _)| *code == "CQL_UNMAPPED_FIELD");
    assert_eq!(result.outcome != Outcome::Ready, blocked, "{warnings:?}");
    blocked
}

/// A measured zero rules out the source and yields one note about the filter.
fn absent_tag(pack: &Pack, filter: &str) {
    let result = check(pack, filter);
    assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
    let warnings = field_warnings(&result);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(warnings[0].0, "CQL_INCOMPLETE_MAP");
    assert!(
        warnings[0]
            .1
            .contains(&format!("No mapped source matches {filter}")),
        "{warnings:?}"
    );
    assert!(result.grounding.mapped_sources.is_empty());
}

/// The windows of the searches of these kinds.
fn windows(probes: &[discovery::Probe], kinds: &[&str]) -> Vec<String> {
    let probes = probes.iter().filter(|p| kinds.contains(&p.kind.as_str()));
    probes.map(|p| format!("{}/{}", p.start, p.end)).collect()
}

fn status(pack: &Pack) -> SourceStatus {
    let mut state = InventoryState::new(END).unwrap();
    state
        .confirm(
            pack.environment.clone(),
            TargetScope::SelectedSources,
            "Synthetic listing test".into(),
            vec![source()],
            END,
        )
        .unwrap();
    let reference = PackReference {
        pruned_at: None,
        cleanup_pending: false,
        path: "/synthetic/pack.json".into(),
        content_digest: pack.content_digest.clone(),
        input_content_digest: None,
        imported_at: pack.created_at.clone(),
        discovery_run: None,
    };
    state.active_pack = Some(reference.clone());
    state.packs.push(reference);
    let mut status = assess_at(&state, std::slice::from_ref(pack), &pack.created_at).unwrap();
    status.sources.remove(0)
}

fn listing(pack: &Pack) -> Value {
    let coverage = serde_json::to_value(status(pack).field_coverage).unwrap();
    json!([coverage["listing"], coverage["listing_window"]])
}

/// A backup field only at night, and a tag only in the first half of the day.
fn night(count: u64) -> Tenant {
    day(count, |minute| {
        let mut fields = vec![
            ("source.ip", "192.0.2.10"),
            ("event.action", "allow"),
            ("RemoteAddressIP4", "192.0.2.20"),
            ("#vendor", "synthetic"),
        ];
        if minute < 300 {
            fields.push(("backup.status", "failed"));
        }
        if minute < 700 {
            fields.push(("#event.outcome", "failure"));
        }
        fields
    })
}

/// The same map as releases before this one saved it: the source does not name its listing.
fn unlinked(pack: &Pack) -> Pack {
    let mut data = pack.data.clone();
    for source in &mut data.sources {
        source["provenance_ids"]
            .as_array_mut()
            .unwrap()
            .retain(|id| !id.as_str().unwrap().contains(":fieldset:"));
    }
    Pack::new(pack.environment.clone(), pack.created_at.clone(), data).unwrap()
}

#[test]
fn a_small_source_is_listed_over_the_whole_window() {
    for cap in [Some(20), None] {
        let (probes, pack, _) = night(1).discover(&request(cap));
        assert_eq!(windows(&probes, &["fieldset"]), [WHOLE], "{cap:?}");
        // Every other search of the source covers the same window, and no kind needs its own list.
        let rest = ["tag-batch", "population", "value-sample"];
        assert!(windows(&probes, &rest).iter().all(|window| window == WHOLE));
        assert!(windows(&probes, &["kind-fieldset"]).is_empty());
        assert!(!blocks(&pack, "backup.status=failed"));
        assert!(!blocks(&pack, "#event.outcome=failure"));
        // A missing data field stops the query. A tag filter describes a selection.
        assert!(blocks(&pack, "backup.result=failed"));
        absent_tag(&pack, "#event.kind=alert");
        assert_eq!(listing(&pack), json!(["complete", null]));
    }
}

#[test]
fn fifty_thousand_events_are_the_most_that_one_listing_reads() {
    // Every minute has one more event than the whole-window listing of a small source may read.
    let mut tenant = night(34);
    tenant.0[0].count = 50_000 - 34 * 1439;
    let first = |tenant: &Tenant| {
        let probes = tenant.searches(&request(Some(20)));
        windows(&probes, &["fieldset"])
    };
    assert_eq!(first(&tenant), [WHOLE]);
    tenant.0[0].count += 1;
    assert_eq!(first(&tenant), [SAMPLE]);
}

#[test]
fn a_name_missing_from_a_sample_does_not_stop_a_query() {
    for cap in [Some(20), None] {
        let (probes, pack, _) = night(100).discover(&request(cap));
        assert_eq!(windows(&probes, &["fieldset"]), [SAMPLE]);
        // Maps of earlier releases hold the same windows.
        for pack in [&pack, &unlinked(&pack)] {
            for field in ["backup.status", "#event.outcome"] {
                let result = check(pack, &format!("{field}=failed"));
                assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
                let [(code, message)] = field_warnings(&result)[..] else {
                    panic!("{:?}", result.diagnostics)
                };
                assert_eq!(code, "CQL_INCOMPLETE_MAP");
                assert!(message.contains(SAMPLE), "{message}");
                let (_, request) = message.split_once("population_fields: ").unwrap();
                assert_eq!(
                    serde_json::from_str::<Value>(request.trim_end_matches('.')).unwrap(),
                    json!([{"source":{"repo":REPO,"type":TYPE},"fields":[field]}])
                );
                let basis = &result.grounding.basis[&format!("{REPO}:{TYPE}:{field}")];
                assert!(basis.contains("sample in time"), "{basis}");
            }
            // A listed name in other letters, or one letter off, is a mistake in the query.
            for near in [
                "Event.Action",
                "event.acton",
                "event.actoin",
                "event_action",
                "#event.action",
            ] {
                assert!(blocks(pack, &format!("{near}=allow")), "{near}");
            }
            // The vendor tag is measured separately from the similarly named #vendor.
            absent_tag(pack, "#Vendor=allow");
            // Other fields can differ from a listed one in a digit or in a short word.
            for other in ["RemoteAddressIP6", "source.id", "event.reaction"] {
                assert!(!blocks(pack, &format!("{other}=x")), "{other}");
            }
            assert_eq!(listing(pack), json!(["sampled", SAMPLE]));
        }
    }
}

#[test]
fn a_tag_missing_from_a_list_that_stopped_early_does_not_stop_a_query() {
    let long = |count| {
        let mut tenant = night(count);
        let names = (0..20_000).map(|n| (format!("name{n:05}"), "x".to_string()));
        tenant.0[1439].fields.extend(names);
        tenant.discover(&request(Some(20))).1
    };
    let sampled = long(100);
    for field in ["backup.status", "#event.outcome"] {
        let result = check(&sampled, &format!("{field}=failed"));
        assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
        assert_eq!(field_warnings(&result)[0].0, "CQL_INCOMPLETE_MAP");
    }
    // A tag that no event of the whole window has is not one that the list left out.
    absent_tag(&long(1), "#event.kind=alert");
}

/// The day with ten more minutes after it.
fn ten_minutes_more(mut tenant: Tenant) -> Tenant {
    let last = tenant.0.last().unwrap().clone();
    tenant.0.extend((1..=10).map(|n| Events {
        minute: last.minute + n,
        ..last.clone()
    }));
    tenant
}

/// A run that counts the source between two times, or also one of its fields, and gets its first
/// answer at a third. It lists nothing.
fn recount(tenant: &Tenant, (start, end, at): (&str, &str, &str), targeted: bool) -> Pack {
    let mut r = request(None);
    (r.start, r.end) = (start.into(), end.into());
    if targeted {
        r.partial_listing = true;
        r.population_fields =
            serde_json::from_value(json!([{"source":source(),"fields":["source.ip"]}])).unwrap();
    } else {
        r.depth = DiscoveryDepth::SourcesOnly;
    }
    tenant.discover_at(&r, at).1
}

#[test]
fn a_run_without_a_list_does_not_change_what_a_list_says() {
    // The run with the list counts the source at 00:00:05 and lists it a second later.
    let (during, after) = ("2026-01-02T00:00:06Z", "2026-01-03T00:10:05Z");
    // Runs over less time than the sample, and runs over more time than the whole list.
    let less = [
        (END, "2026-01-02T00:10:00Z", after),
        ("2026-01-01T23:50:00Z", END, after),
        // Another machine counted the source over earlier minutes while this run listed it.
        ("2026-01-01T23:30:00Z", "2026-01-01T23:40:00Z", during),
    ];
    let more = [
        ("2025-12-31T00:10:00Z", "2026-01-02T00:10:00Z", after),
        ("2025-12-31T00:00:00Z", END, after),
    ];
    let less = less.map(|run| (100, run, json!("sampled")));
    let more = more.map(|run| (1, run, Value::Null));
    for (count, run, listing) in less.into_iter().chain(more) {
        let tenant = ten_minutes_more(night(count));
        let (_, listed, _) = tenant.discover(&request(Some(20)));
        for targeted in [false, true] {
            let counted = recount(&tenant, run, targeted);
            let merged = environment::merge(&listed, &counted).unwrap();
            for pack in [&listed, &merged] {
                let source = &inspect(pack, &["--summary"])["sources"][0];
                assert_eq!(source["field_listing"], listing, "{targeted}");
                let stops = blocks(pack, "backup.result=failed");
                assert_eq!(stops, listing.is_null(), "{targeted}");
            }
        }
    }
}

#[test]
fn an_update_from_a_file_keeps_the_newest_list() {
    let next = "2026-01-03T00:00:00Z";
    for (old, new) in [(100, 1), (1, 100)] {
        let (_, old, _) = night(old).discover(&request(Some(20)));
        let mut tenant = night(new);
        for events in &mut tenant.0 {
            events.minute += 1440;
        }
        let tenant = ten_minutes_more(tenant);
        let mut r = request(Some(20));
        (r.start, r.end) = (END.into(), next.into());
        let (_, file, _) = tenant.discover(&r);
        // The file of an earlier release, and one whose source was only counted again since.
        let later = (next, "2026-01-03T00:10:00Z", "2026-01-03T00:10:05Z");
        let counted = recount(&tenant, later, false);
        let counted = environment::merge(&file, &counted).unwrap();
        for file in [&file, &unlinked(&file), &counted] {
            let update = |old| environment::import_update(old, file, &Default::default());
            let updated = update(&old).unwrap().pack;
            assert_eq!(blocks(&updated, "backup.result=failed"), new == 1);
            // The file has nothing more to say the second time.
            let again = update(&updated).unwrap().pack;
            assert_eq!(again.content_digest, updated.content_digest);
        }
    }
}

#[test]
fn the_hinted_measurement_settles_a_name_that_the_sample_lacks() {
    let tenant = night(100);
    let (_, pack, _) = tenant.discover(&request(Some(20)));
    let mut targeted = request(Some(20));
    targeted.partial_listing = true;
    targeted.population_fields = serde_json::from_value(json!([{
        "source": source(), "fields": ["backup.status", "backup.result"]
    }]))
    .unwrap();
    let (_, measured, _) = tenant.discover(&targeted);
    let merged = environment::merge(&pack, &measured).unwrap();
    assert!(!blocks(&merged, "backup.status=failed"));
    assert!(blocks(&merged, "backup.result=failed"));
}

/// The output of `env inspect` on a saved map.
fn inspect(pack: &Pack, flags: &[&str]) -> Value {
    let profile = cli_support::IsolatedProfile::new("windows");
    let file = profile.path().join("pack.json");
    fs::write(&file, serde_json::to_vec(pack).unwrap()).unwrap();
    let mut command = profile.command();
    let output = command
        .args(["env", "inspect"])
        .arg(&file)
        .args(flags)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn inspecting_a_map_shows_that_a_field_list_is_a_sample() {
    let (_, sampled, _) = night(100).discover(&request(Some(20)));
    let (_, whole, _) = night(1).discover(&request(Some(20)));
    // The source, the source with some of its fields, and one field of any source. A search for a
    // field that the list lacks says so too.
    for flags in [
        &["--summary"][..],
        &[],
        &["--source", REPO],
        &["--source", REPO, "--field", "backup"],
        &["--field", "source.ip"],
    ] {
        let source = &inspect(&sampled, flags)["sources"][0];
        assert_eq!(source["field_listing"], "sampled", "{flags:?}");
        assert_eq!(source["field_listing_window"], SAMPLE, "{flags:?}");
        let source = &inspect(&whole, flags)["sources"][0];
        assert_eq!(source["field_listing"], Value::Null, "{flags:?}");
    }
}

/// Alerts in one hour of the day, with a field of their own.
fn alerts(count: u64) -> Tenant {
    day(count, |minute| {
        if (200..260).contains(&minute) {
            vec![
                ("#event.kind", "alert"),
                ("#event.dataset", "synthetic.alert"),
                ("rule.name", "Synthetic rule"),
            ]
        } else {
            vec![
                ("#event.kind", "event"),
                ("#event.dataset", "synthetic.flow"),
                ("source.ip", "192.0.2.10"),
            ]
        }
    })
}

#[test]
fn full_lists_the_fields_of_rare_kinds_as_quick_does() {
    let mut listed = Vec::new();
    for cap in [Some(20), None] {
        let r = request(cap);
        let (probes, pack, report) = alerts(100).discover(&r);
        let rare = probes.iter().filter(|p| p.kind == "kind-fieldset");
        listed.push(rare.map(|p| p.query.clone()).collect::<Vec<_>>());
        assert_eq!(
            windows(&probes, &["fieldset", "kind-fieldset"]),
            [SAMPLE, WHOLE]
        );
        let fields = &pack.data.fields;
        let field = fields.iter().find(|f| f["path"] == "rule.name").unwrap();
        // The field has its share of the events of the whole window.
        assert_eq!(field["coverage"]["rate"], json!(60.0 / 1440.0), "{cap:?}");
        assert_eq!(field["observation_window"], WHOLE);
        assert!(!blocks(&pack, "rule.name=*"));
        // A name of another kind still has only the sample to go by.
        assert_eq!(listing(&pack), json!(["sampled", SAMPLE]));

        let expected = discovery::expected_searches(&r).unwrap();
        let searches = u32::try_from(probes.len()).unwrap();
        assert!(
            (expected.low..=expected.high).contains(&searches),
            "{expected:?}"
        );
        assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
    }
    assert_eq!(listed[0], listed[1]);
    assert_eq!(listed[0].len(), 1);
}

#[test]
fn only_a_request_makes_a_dataset_a_kind_of_record_in_full() {
    let kinds = |r: &DiscoverRequest| {
        let (_, pack, _) = alerts(100).discover(r);
        let kinds = pack.data.sources[0]["relationship"]["record_kinds"].clone();
        let kinds = kinds
            .as_array()
            .unwrap()
            .iter()
            .filter(|k| k["values"] != json!([]) || k["truncated"] != false);
        Vec::from_iter(kinds.map(|kind| kind["field"].as_str().unwrap().to_string()))
    };
    let mut r = request(None);
    assert_eq!(kinds(&r), ["#type", "#event.kind"]);
    r.kind_fields = vec!["#event.dataset".into()];
    assert_eq!(kinds(&r), ["#event.dataset", "#type", "#event.kind"]);
}

/// The sampled values of a field, each with the window of the search that found it.
fn values(pack: &Pack, path: &str) -> Vec<(String, String)> {
    let data = &pack.data;
    let field = data.fields.iter().find(|f| f["path"] == path).unwrap();
    let values = data.values.iter().filter(|v| v["field_id"] == field["id"]);
    let mut values = Vec::from_iter(values.map(|value| {
        let id = &value["provenance_ids"][0];
        let mut proofs = data.provenance.iter();
        let proof = proofs.find(|proof| proof["id"] == *id).unwrap();
        let text = |value: &Value| value.as_str().unwrap().to_string();
        (text(&value["value"]), text(&proof["observation_window"]))
    }));
    values.sort();
    values
}

#[test]
fn follow_up_samples_use_the_window_that_has_the_field() {
    let whole = |value: &str| (value.to_string(), WHOLE.to_string());
    for cap in [Some(20), None] {
        let mut r = request(cap);
        let names = ["#event.kind", "#event.dataset", "rule.name", "source.ip"];
        r.value_fields = names.map(String::from).to_vec();
        let (probes, pack, _) = alerts(100).discover(&r);
        // The kinds and datasets of the whole window are already counted.
        let searched = probes.iter().filter(|p| p.kind == "value-facet");
        let searched = searched.map(|p| (p.field.as_deref().unwrap(), p.start.as_str()));
        assert_eq!(
            Vec::from_iter(searched),
            [("rule.name", START), ("source.ip", "2026-01-01T23:45:00Z")],
            "{cap:?}"
        );
        assert_eq!(
            values(&pack, "event.kind"),
            [whole("alert"), whole("event")]
        );
        assert_eq!(
            values(&pack, "event.dataset"),
            [whole("synthetic.alert"), whole("synthetic.flow")]
        );
        assert_eq!(values(&pack, "rule.name"), [whole("Synthetic rule")]);
        assert_eq!(
            values(&pack, "source.ip"),
            [("192.0.2.10".to_string(), SAMPLE.to_string())]
        );

        let expected = discovery::expected_searches(&r).unwrap();
        let searches = u32::try_from(probes.len()).unwrap();
        assert!(
            (expected.low..=expected.high).contains(&searches),
            "{expected:?}"
        );
    }
}

#[test]
fn a_field_of_rare_events_gets_its_value_shapes() {
    for cap in [Some(20), None] {
        let (probes, pack, _) = alerts(100).discover(&request(cap));
        let samples = Vec::from_iter(probes.iter().filter(|p| p.kind == "value-sample"));
        assert_eq!(
            windows(&probes, &["value-sample"]),
            [SAMPLE, WHOLE],
            "{cap:?}"
        );
        assert_eq!(samples[0].fields, ["source.ip"]);
        assert_eq!(samples[1].fields, ["rule.name"]);
        // The newest events of the whole window need not have the field.
        assert!(
            samples[1].query.contains("(rule.name = \"*\")"),
            "{}",
            samples[1].query
        );
        for path in ["source.ip", "rule.name"] {
            let field = pack.data.fields.iter().find(|f| f["path"] == path).unwrap();
            assert!(field["value_shapes"].is_array(), "{cap:?} {field}");
        }
    }
    // A small source, or one whose fields are all recent, takes one sample.
    for tenant in [alerts(1), day(100, |_| vec![("source.ip", "192.0.2.10")])] {
        let probes = tenant.searches(&request(Some(20)));
        assert_eq!(windows(&probes, &["value-sample"]).len(), 1);
    }
}

use cqlmatic::{
    app,
    contracts::*,
    environment::{Pack, PackData},
};
use proptest::{prelude::*, test_runner::*};
use serde_json::json;
use std::cell::Cell;

const TAGS: [&str; 7] = [
    "#repo",
    "#type",
    "#Vendor",
    "#event.module",
    "#event.dataset",
    "#event.kind",
    "#event_simpleName",
];
const EVENTS: [[&str; 7]; 3] = [
    [
        "east", "pine", "birch", "mail", "sent", "signal", "MailSent",
    ],
    [
        "west",
        "cedar",
        "spruce",
        "disk",
        "write",
        "change",
        "DiskWrite",
    ],
    [
        "lab",
        "elm",
        "hazel",
        "web",
        "visit",
        "session",
        "PageVisit",
    ],
];

fn map(cut: Option<usize>) -> Pack {
    let mut data = PackData::default();
    data.provenance.push(json!({
        "id": "prov:map", "source_type": "ngsiem-api", "canonical_source": "synthetic",
        "retrieved_at": "2026-01-03T00:00:00Z", "redaction_status": "none",
        "coverage_status": "complete", "observation_window": "2026-01-01T00:00:00Z/2026-01-02T00:00:00Z"
    }));
    for (i, event) in EVENTS.iter().enumerate() {
        let source = format!("env:repo:s{i}");
        let kinds: Vec<_> = TAGS.iter().zip(event).skip(2).map(|(field, value)| {
            json!({"field": field,"values": [value], "truncated": cut == Some(i)})
        }).collect();
        data.sources.push(json!({
            "id": source, "kind": "repo", "name": event[0], "inventory_status": "observed-only",
            "selectors": {"repo":event[0],"type":event[1]}, "relationship":{"record_kinds": kinds},
            "evidence": {"observed": true}, "provenance_ids":["prov:map"]
        }));
        for field in TAGS
            .into_iter()
            .skip(2)
            .chain(["shared", ["recipient", "volume", "browser"][i]])
        {
            data.fields.push(json!({
                "id":format!("env:field:s{i}:{field}"), "source_id":source,"path":field.trim_start_matches('#'),
                "is_tag":field.starts_with('#'),"data_type":"string","evidence_kind":"observed",
                "coverage":{"observed":true},"provenance_ids":["prov:map"]
            }));
        }
    }
    Pack::new(
        EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "0".repeat(32),
            view: "all".into(),
        },
        "2026-01-04T00:00:00Z".into(),
        data,
    )
    .unwrap()
}

fn check(pack: &Pack, query: &str, strict: bool) -> Analysis {
    app::check(
        CheckRequest {
            schema_version: 1,
            id: None,
            query: query.into(),
            parameters: Default::default(),
            context: Context {
                require_observed: strict,
                accept_mixed_record_kinds: true,
                ..Context::default()
            },
        },
        Some(pack),
    )
}

// If an event passes the filters, its source stays in the comparison. Only a proven mismatch removes it.
#[test]
fn sources_of_matching_events_stay_in_the_map_comparison() {
    let config = contextualize_config(Config {
        cases: 300,
        rng_seed: RngSeed::Fixed(42),
        failure_persistence: None,
        ..Config::default()
    });
    let minimum = config.cases / 4;
    let narrowed = Cell::new(0);
    let inputs = (
        0..7usize,
        0..3usize,
        0..14,
        proptest::option::of(0..3usize),
        any::<bool>(),
    );
    TestRunner::new(config)
        .run(&inputs, |(tag, i, form, cut, strict)| {
            let field = TAGS[tag];
            let value = EVENTS[i][tag];
            let next = EVENTS[(i + 1) % 3][tag];
            let filter = match form {
                0 => format!("{field}={value}"),
                1 => format!("{field}={}*", &value[..2]),
                2 => format!("in({field}, values=[{value},{next}])"),
                3 => format!("{field}!={value}"),
                4 => format!("NOT ({field}={value})"),
                5 => format!("{field}=/^{value}/"),
                6 => format!("{field}={value} and #repo!=absent"),
                7 => format!(
                    "({field}={value} or #event.module={})",
                    EVENTS[(i + 1) % 3][3]
                ),
                8 => format!("({field}={value} or shared=ok)"),
                9 => format!("case {{ {field}={value}; {field}={next} }}"),
                10 => format!("{field} match {{ {value} => *; {next} => * }}"),
                11 => format!("case {{ {field}={value}; * }}"),
                12 => format!("{field} match {{ {value} => *; * => * }}"),
                _ => format!(
                    "in({field}, values=[{}], ignoreCase=true)",
                    value.to_uppercase()
                ),
            };
            let query = format!("{filter} | shared=*");
            let result = check(&map(cut), &query, strict);
            prop_assert_eq!(
                result.validation.status,
                Acceptance::Accepted,
                "{} {:?}",
                query,
                result.diagnostics
            );
            let mut actual = result
                .grounding
                .mapped_sources
                .iter()
                .map(|s| s.selector.clone())
                .collect::<Vec<_>>();
            let mut expected = Vec::new();
            for (j, event) in EVENTS.iter().enumerate() {
                let matches = match form {
                    2 | 9 | 10 => [value, next].contains(&event[tag]),
                    3 | 4 => event[tag] != value,
                    7 => event[tag] == value || event[3] == EVENTS[(i + 1) % 3][3],
                    8 | 11 | 12 => true,
                    _ => event[tag] == value,
                };
                let unknown = form == 5
                    || tag >= 2 && (matches!(form, 3 | 4) || cut == Some(j))
                    || form == 7 && cut == Some(j);
                if matches || unknown {
                    expected.push(format!("#repo={} #type={}", event[0], event[1]));
                }
            }
            actual.sort();
            expected.sort();
            narrowed.set(narrowed.get() + u32::from(expected.len() < EVENTS.len()));
            prop_assert_eq!(
                actual,
                expected,
                "{} events={:?} truncated={:?} strict={}",
                query,
                EVENTS,
                cut,
                strict
            );
            Ok(())
        })
        .unwrap();
    assert!(narrowed.get() >= minimum);
}

fn warning(result: &Analysis, code: &str) -> String {
    result
        .diagnostics
        .iter()
        .filter(|d| d.code == code && d.severity == Severity::Warning)
        .map(|d| d.message.as_str())
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn a_positive_tag_filter_cannot_clear_a_field_missing_from_the_entire_map() {
    let inputs = (
        0..TAGS.len(),
        0..EVENTS.len(),
        0..10,
        proptest::option::of(0..3usize),
        0..1000u16,
    );
    let mut runner = TestRunner::new(contextualize_config(Config {
        cases: 200,
        rng_seed: RngSeed::Fixed(96),
        failure_persistence: None,
        ..Config::default()
    }));
    runner
        .run(&inputs, |(tag, source, form, cut, id)| {
            let pack = map(cut);
            let field = format!("unlisted_{id}");
            let query = format!("{field}=* | count()");
            let before = check(&pack, &query, false);
            prop_assert!(warning(&before, "CQL_UNMAPPED_FIELD").contains(&field));
            let name = TAGS[tag];
            let value = EVENTS[source][tag];
            prop_assume!(tag >= 2 || !matches!(form, 1..=3));
            let filter = match form {
                0 => format!("{name}={value}"),
                1 => format!("{name}=*"),
                2 => format!("{name}={}*", &value[..2]),
                3 => format!("{name}=/^{value}/"),
                4 => format!("in({name}, values=[{value}])"),
                5 => format!("{name}=mistwood"),
                6 => format!("{name}={value} or #Vendor=birch"),
                7 => format!("case {{ {name}={value}; * }}"),
                8 => format!("{name} match {{ {value} => *; * => * }}"),
                _ => format!("not ({name}!={value})"),
            };
            let query = format!("{filter} | {query}");
            let after = check(&pack, &query, false);
            prop_assert_eq!(
                &after.outcome,
                &Outcome::NeedsFix,
                "{} {:?}",
                query,
                after.diagnostics
            );
            prop_assert!(
                warning(&after, "CQL_UNMAPPED_FIELD").contains(&field),
                "{} {:?}",
                query,
                after.diagnostics
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn open_source_filters_keep_an_unlisted_field_visible() {
    let mut runner = TestRunner::new(contextualize_config(Config {
        cases: 120,
        rng_seed: RngSeed::Fixed(98),
        failure_persistence: None,
        ..Config::default()
    }));
    runner
        .run(
            &(0..2usize, 0..3usize, 0..7, 0..1000u16),
            |(tag, source, form, id)| {
                let pack = map(None);
                let field = format!("unlisted_{id}");
                let name = TAGS[tag];
                let value = EVENTS[source][tag];
                let other = EVENTS[(source + 1) % 3];
                let open = match form {
                    0 => format!("{name}!={value}"),
                    1 => format!("not {name}={value}"),
                    2 => format!("{name}!={}*", &value[..2]),
                    3 => format!("{name}={}*", &other[tag][..2]),
                    4 => format!("{name}=/^{}/", &other[tag][..2]),
                    5 => format!(r#"in({name},values=["{}*"])"#, &other[tag][..2]),
                    _ => format!("not in({name},values=[{value}])"),
                };
                let body = format!("#Vendor={} | {field}=* | count()", other[2]);
                prop_assert!(
                    warning(&check(&pack, &body, false), "CQL_UNMAPPED_FIELD").contains(&field)
                );
                let query = format!("{open} | {body}");
                let after = check(&pack, &query, false);
                let warning_text = warning(&after, "CQL_INCOMPLETE_MAP");
                prop_assert_eq!(
                    after.outcome,
                    Outcome::Ready,
                    "{} {:?}",
                    query,
                    after.diagnostics
                );
                prop_assert!(
                    warning_text.contains(&field)
                        && warning_text.contains("No mapped source lists"),
                    "{} {}",
                    query,
                    warning_text
                );
                for strict in [
                    format!("{name}={} | {query}", other[tag]),
                    query.replace(&field, "sharedd"),
                ] {
                    let result = check(&pack, &strict, false);
                    prop_assert_eq!(
                        result.outcome,
                        Outcome::NeedsFix,
                        "{} {:?}",
                        strict,
                        result.diagnostics
                    );
                }
                Ok(())
            },
        )
        .unwrap();
}

#[test]
fn unmeasured_source_tags_share_one_note_per_stage() {
    let mut pack = map(None);
    for source in &mut pack.data.sources {
        source["relationship"]["record_kinds"] = json!([]);
    }
    pack.data.fields.retain(|f| f["is_tag"] != true);
    let pack = Pack::new(pack.environment, pack.created_at, pack.data).unwrap();
    for (filter, stages) in [
        ("#Vendor=birch #event.kind=signal", 1),
        ("#Vendor=birch | #event.kind=signal", 2),
    ] {
        let result = check(&pack, &format!("{filter} | count()"), false);
        let note = warning(&result, "CQL_INCOMPLETE_MAP");
        assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
        assert_eq!(note.matches("cannot confirm").count(), stages, "{note}");
        assert!(
            note.contains("#Vendor") && note.contains("#event.kind"),
            "{note}"
        );
        assert!(!note.contains("listed for none"), "{note}");
    }
    let result = check(&pack, "#Vendor=birch | unlisted_name=*", false);
    assert!(warning(&result, "CQL_UNMAPPED_FIELD").contains("unlisted_name"));
    assert!(!warning(&result, "CQL_UNMAPPED_FIELD").contains("#Vendor"));
}

#[test]
fn a_conflicting_tag_is_named_once() {
    let pack = map(None);
    for filter in [
        "#Vendor=birch #event.module=mail #event.dataset=write",
        "#Vendor=birch #event.module=mail #event.dataset=archive",
    ] {
        let result = check(&pack, &format!("{filter} | count()"), false);
        let note = warning(&result, "CQL_INCOMPLETE_MAP");
        assert_eq!(
            note.matches("No mapped source matches").count(),
            1,
            "{note}"
        );
        assert!(note.contains("#event.dataset="), "{note}");
        assert!(
            !note.contains("#Vendor") && !note.contains("#event.module"),
            "{note}"
        );
    }
}

#[test]
fn an_exclusion_leaving_no_source_names_where_the_field_was_listed() {
    let mut pack = map(None);
    for source in &mut pack.data.sources {
        source["selectors"]["repo"] = json!("east");
    }
    let pack = Pack::new(pack.environment, pack.created_at, pack.data).unwrap();
    let result = check(&pack, "#repo!=east | recipient=* | count()", false);
    assert_eq!(result.outcome, Outcome::Ready);
    let note = warning(&result, "CQL_INCOMPLETE_MAP");
    assert!(
        note.contains("No mapped source") && !note.contains("()"),
        "{note}"
    );
    assert!(
        note.contains("recipient") && note.contains("#repo=east #type=pine"),
        "{note}"
    );
}

#[test]
fn literal_source_alternatives_check_fields_like_equality() {
    let pack = map(None);
    for filter in [
        "#type=pine",
        "in(#type, values=[pine])",
        "in(#repo, values=[east,lab])",
        "#type=pine or #repo=lab",
        "case { #type=pine; #repo=lab }",
        "#type match { pine => *; elm => * }",
        "(#type=pine #Vendor=birch) or (#repo=lab #Vendor=hazel)",
        "in(#type, values=[pine,elm]) | #repo!=lab",
    ] {
        let result = check(&pack, &format!("{filter} | volume=*"), false);
        assert_eq!(
            result.outcome,
            Outcome::NeedsFix,
            "{filter} {:?}",
            result.diagnostics
        );
        assert!(
            warning(&result, "CQL_UNMAPPED_FIELD").contains("volume"),
            "{filter}"
        );
    }
    for filter in [
        "#Vendor=birch",
        "#type=pine or #Vendor=hazel",
        "in(#type, values=[pine,\"el*\"])",
        "#type!=cedar",
        "case { #type=pine; #repo=l* }",
    ] {
        let result = check(&pack, &format!("{filter} | volume=*"), false);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{filter} {:?}",
            result.diagnostics
        );
        assert!(
            warning(&result, "CQL_INCOMPLETE_MAP").contains("volume"),
            "{filter}"
        );
    }
}

#[test]
fn strict_confirmed_tags_allow_sources_proven_to_lack_the_field() {
    let mut pack = map(None);
    pack.data.sources[2]["relationship"]["record_kinds"][0]["values"] = json!(["birch"]);
    pack.data.provenance[0]["notes"] = json!("complete field listing");
    let pack = Pack::new(pack.environment, pack.created_at, pack.data).unwrap();
    for query in [
        "#Vendor=birch | browser=*",
        "in(#event.module, values=[mail,web]) | browser=*",
        "#Vendor=birch | recipient=*",
    ] {
        let result = check(&pack, query, true);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query} {:?}",
            result.grounding
        );
    }
    let missing = check(&pack, "#Vendor=birch | volume=*", true);
    assert_eq!(missing.outcome, Outcome::NeedsContext);
    assert!(!format!("{:?}", missing.grounding.basis).contains("Measure it on each"));
    let mut data = pack.data;
    data.sources[1]["relationship"]["record_kinds"][0]["truncated"] = json!(true);
    let pack = Pack::new(pack.environment, pack.created_at, data).unwrap();
    let unknown = check(&pack, "#Vendor=birch | browser=*", true);
    assert_eq!(unknown.outcome, Outcome::NeedsContext);
}

#[test]
fn strict_exact_selectors_allow_sources_proven_to_lack_the_field() {
    let mut pack = map(None);
    pack.data.sources[1]["selectors"]["repo"] = json!("east");
    pack.data.sources[2]["selectors"]["type"] = json!("pine");
    pack.data.provenance[0]["notes"] = json!("complete field listing");
    let mut partial = pack.data.provenance[0].clone();
    partial["id"] = json!("prov:short");
    partial["coverage_status"] = json!("partial");
    pack.data.provenance.push(partial);
    let pack = Pack::new(pack.environment, pack.created_at, pack.data).unwrap();
    for query in [
        "#type=pine | browser=*",
        "#repo=east | recipient=*",
        "#type=pine | shared=*",
    ] {
        let result = check(&pack, query, true);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query} {:?}",
            result.grounding
        );
    }
    let missing = check(&pack, "#type=pine | absent=*", true);
    assert_eq!(missing.outcome, Outcome::NeedsContext);
    assert!(!format!("{:?}", missing.grounding.basis).contains("Measure it on each"));

    let mut data = pack.data;
    data.sources[0]["provenance_ids"] = json!(["prov:short"]);
    let pack = Pack::new(pack.environment, pack.created_at, data).unwrap();
    for name in ["browser", "absent"] {
        let result = check(&pack, &format!("#type=pine | {name}=*"), true);
        assert_eq!(result.outcome, Outcome::NeedsContext);
        let basis = &result.grounding.basis[&format!("*:pine:{name}")];
        assert!(basis.contains("east") && !basis.contains("lab"), "{basis}");
    }
}

#[test]
fn a_single_exact_selector_can_cover_several_sources() {
    let mut pack = map(None);
    pack.data.sources[1]["selectors"]["repo"] = json!("east");
    pack.data.sources[2]["selectors"]["type"] = json!("pine");
    let pack = Pack::new(pack.environment, pack.created_at, pack.data).unwrap();
    for (query, missing) in [
        (
            "#repo match { east => x := recipient; * => * } | shared=*",
            "cedar",
        ),
        (
            "#type match { pine => x := recipient; * => * } | shared=*",
            "lab",
        ),
    ] {
        let result = check(&pack, query, true);
        assert_eq!(result.outcome, Outcome::NeedsContext, "{query}");
        assert!(result.grounding.basis.values().any(|v| v.contains(missing)));
    }
}

#[test]
fn a_conflict_in_one_arm_does_not_hide_sources_admitted_by_another() {
    let result = check(
        &map(None),
        "case { #type!=pine | x := shared; #repo=east #repo=lab | x := 1; * } | shared=*",
        false,
    );
    assert_eq!(result.grounding.mapped_sources.len(), EVENTS.len());
}

#[test]
fn strict_checks_after_an_open_arm_cover_every_source() {
    let pack = map(None);
    for stage in [
        "case { #Vendor=birch | result := 1; * }",
        "#Vendor match { birch => result := 1; * => * }",
        "#type match { pine => result := 1; * => * }",
    ] {
        for (field, expected) in [
            ("recipient", Outcome::NeedsContext),
            ("shared", Outcome::Ready),
        ] {
            let query = format!("{stage} | {field}=*");
            let result = check(&pack, &query, true);
            assert_eq!(result.outcome, expected, "{query} {:?}", result.grounding);
        }
    }
}

#[test]
fn a_rewritten_tag_and_a_stale_list_cannot_exclude_a_source() {
    let mut pack = map(None);
    let rewritten = check(
        &pack,
        r#"#Vendor := "birch" | #Vendor=birch | volume=*"#,
        false,
    );
    assert_eq!(rewritten.outcome, Outcome::Ready);
    assert!(warning(&rewritten, "CQL_INCOMPLETE_MAP").is_empty());
    pack.data.sources[1]["inventory_status"] = json!("stale");
    let stale = Pack::new(pack.environment, pack.created_at, pack.data).unwrap();
    let result = check(&stale, "#Vendor=birch | shared=*", true);
    assert_eq!(result.outcome, Outcome::NeedsContext);
    assert!(
        result
            .grounding
            .mapped_sources
            .iter()
            .any(|s| s.selector.contains("west"))
    );
}

#[test]
fn exact_source_keeps_strict_checks_when_a_tag_cannot_be_decided() {
    let mut pack = map(None);
    pack.data.sources[0]["relationship"]["record_kinds"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    let old = Pack::new(pack.environment, pack.created_at, pack.data).unwrap();
    for tag in [
        "#event.kind!=other",
        "#Vendor=/^bir/i",
        r#"| !in(#event.dataset, values=["other"])"#,
        "#Vendor=birch",
    ] {
        let query = format!("#repo=east #type=pine {tag} | recipient=*");
        let result = check(&old, &query, true);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query} {:?} {:?}",
            result.grounding,
            result.diagnostics
        );
    }
    let rejected = check(
        &old,
        "#repo=east #type=pine #event.module=web | recipient=*",
        true,
    );
    assert_ne!(rejected.outcome, Outcome::Ready);
}

#[test]
fn negative_and_unmeasured_filters_do_not_repeat_advice_per_field() {
    let mut pack = map(None);
    for tag in ["#event.kind!=other", "#event.dataset=/sent/"] {
        let result = check(
            &pack,
            &format!("#Vendor=birch {tag} | shared=* | recipient=*"),
            false,
        );
        assert_eq!(warning(&result, "CQL_INCOMPLETE_MAP"), "");
    }
    pack.data.sources[0]["relationship"]["record_kinds"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    let old = Pack::new(pack.environment, pack.created_at, pack.data).unwrap();
    let result = check(&old, "#Vendor=birch | shared=* | recipient=*", false);
    let note = warning(&result, "CQL_INCOMPLETE_MAP");
    assert_eq!(note.matches("cannot confirm").count(), 1, "{note}");
    assert!(note.contains("#Vendor"));
}

#[test]
fn a_short_field_typo_still_gets_the_mapped_spelling() {
    let mut pack = map(None);
    let fields = [
        ("user.nme", "user.name"),
        ("source.ipp", "source.ip"),
        ("destination.pi", "destination.ip"),
    ];
    for (_, name) in fields {
        let mut field = pack.data.fields[0].clone();
        field["id"] = json!(format!("env:field:s0:{name}"));
        field["path"] = json!(name);
        field["is_tag"] = json!(false);
        pack.data.fields.push(field);
    }
    let pack = Pack::new(pack.environment, pack.created_at, pack.data).unwrap();
    for (typo, name) in fields {
        let result = check(&pack, &format!("#Vendor=birch | {typo}=*"), false);
        assert_eq!(
            result.outcome,
            Outcome::NeedsFix,
            "{typo} {:?}",
            result.diagnostics
        );
        assert!(warning(&result, "CQL_UNMAPPED_FIELD").contains(name));
    }
}

#[test]
fn only_the_missing_arm_is_named() {
    for query in [
        "(#Vendor=birch or #Vendor=rowan) | shared=*",
        "case { #Vendor=rowan | recipient=*; * } | shared=*",
        "#Vendor match { rowan => recipient=*; * => * } | shared=*",
    ] {
        let result = check(&map(None), query, false);
        let advice = warning(&result, "CQL_INCOMPLETE_MAP");
        assert!(
            advice.contains("No mapped source matches #Vendor=rowan."),
            "{query} {advice}"
        );
        assert!(!advice.contains("#Vendor=birch"), "{query} {advice}");
    }
    let result = check(&map(None), "in(#Vendor, values=?member)", false);
    assert!(!warning(&result, "CQL_INCOMPLETE_MAP").contains("No mapped source"));
}

#[test]
fn a_complete_empty_list_excludes_a_source_while_a_missing_list_leaves_it_open() {
    for (values, expected) in [
        (Some(json!([])), Outcome::Ready),
        (None, Outcome::NeedsContext),
    ] {
        let mut pack = map(None);
        let kinds = pack.data.sources[1]["relationship"]["record_kinds"]
            .as_array_mut()
            .unwrap();
        if let Some(values) = values {
            kinds[0]["values"] = values;
        } else {
            kinds.remove(0);
        }
        let pack = Pack::new(pack.environment, pack.created_at, pack.data).unwrap();
        assert_eq!(
            check(&pack, "#Vendor=birch | recipient=*", true).outcome,
            expected
        );
        if expected == Outcome::Ready {
            let result = check(
                &pack,
                "#repo=west #type=cedar #Vendor=birch | shared=*",
                false,
            );
            assert!(warning(&result, "CQL_UNMAPPED_FIELD").is_empty());
            assert!(warning(&result, "CQL_INCOMPLETE_MAP").contains("#Vendor"));
            let result = check(&pack, "#Vendor=birch #event.module=disk | shared=*", false);
            assert!(warning(&result, "CQL_INCOMPLETE_MAP").contains("No mapped source"));
        }
    }
}

#[test]
fn a_second_list_can_supply_a_value_or_leave_a_source_open() {
    let mut data = map(None).data;
    data.sources[0]["relationship"]["record_kinds"]
        .as_array_mut()
        .unwrap()
        .push(json!({"field":"#Vendor","values":["linden"],"truncated":true}));
    let pack = Pack::new(map(None).environment, "2026-01-04T00:00:00Z".into(), data).unwrap();
    for (vendor, expected) in [("linden", Outcome::Ready), ("other", Outcome::NeedsContext)] {
        let result = check(&pack, &format!("#Vendor={vendor} | recipient=*"), true);
        assert_eq!(result.outcome, expected, "{:?}", result.grounding);
        let sources = result.grounding.mapped_sources;
        assert_eq!(sources.len(), 1);
        assert!(sources[0].selector.contains("east"));
    }
}

#[test]
fn a_nearby_field_missing_everywhere_still_blocks_on_an_unconfirmed_vendor() {
    let mut data = map(None).data;
    data.sources[1]["relationship"]["record_kinds"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    let pack = Pack::new(map(None).environment, "2026-01-04T00:00:00Z".into(), data).unwrap();
    let query = "#Vendor=birch | Volume=*";
    let result = check(&pack, query, false);
    assert_eq!(
        result.outcome,
        Outcome::NeedsFix,
        "{:?}",
        result.diagnostics
    );
    let note = warning(&result, "CQL_UNMAPPED_FIELD");
    assert!(
        note.contains("Volume") && note.contains("volume") && note.contains("west"),
        "{note}"
    );
    assert_eq!(check(&pack, query, true).outcome, Outcome::NeedsContext);
}

#[test]
fn a_field_of_another_product_is_visible_and_a_typo_blocks() {
    let pack = map(None);
    for filter in [
        "#Vendor=birch #event.module=mail #repo!=lab*",
        "#repo!=west",
        "in(#event.dataset, values=[sent])",
        "#event_simpleName=MailSent",
        "#Vendor=birch or #event.kind=session",
        "case { #Vendor=birch | volume=*; * }",
        "#Vendor match { birch => volume=*; * => * }",
    ] {
        let result = check(&pack, &format!("{filter} | volume=*"), false);
        let text = warning(&result, "CQL_INCOMPLETE_MAP");
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{filter} {:?}",
            result.diagnostics
        );
        assert!(
            text.contains("volume") && text.contains("east") && text.contains("west"),
            "{filter} {:?}",
            result.diagnostics
        );
    }
    for query in [
        "#type=pine #repo!=lab* | volume=*",
        "#Vendor=birch | recipent=*",
        "#repo!=west | Recipient=*",
        "(#Vendor=birch recipent=*) or (#Vendor=spruce volume=*)",
    ] {
        let result = check(&pack, query, false);
        assert_eq!(
            result.outcome,
            Outcome::NeedsFix,
            "{query} {:?}",
            result.diagnostics
        );
        let message = warning(&result, "CQL_UNMAPPED_FIELD");
        assert!(
            message.contains("east")
                && (message.contains("recipient") || message.contains("volume")),
            "{query} {message}"
        );
    }
}

#[test]
fn strict_checks_require_the_tags_and_field_on_every_remaining_source() {
    for filter in [
        "#Vendor=birch #event.module=mail",
        "in(#Vendor, values=[birch,spruce])",
        "#repo!=lab*",
        "#Vendor!=hazel",
        "#event.dataset=se*",
    ] {
        let result = check(&map(None), &format!("{filter} | shared=*"), true);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{filter} {:?}",
            result.grounding
        );
    }
    for (pack, query) in [
        (map(Some(1)), "#Vendor=birch | shared=*"),
        (map(Some(1)), "#Vendor!=hazel | shared=*"),
        (map(None), "#Vendor!=hazel | recipient=*"),
        (map(None), "#Vendor=/bir/ | shared=*"),
        (
            map(None),
            "in(#Vendor, values=[birch,spruce]) | recipient=*",
        ),
    ] {
        let result = check(&pack, query, true);
        assert_eq!(
            result.outcome,
            Outcome::NeedsContext,
            "{query} {:?}",
            result.grounding
        );
        assert!(
            format!("{:?}", result.grounding).contains("west"),
            "{query}"
        );
    }
}

#[test]
fn spelling_advice_respects_the_window_and_incomplete_lists() {
    for (query, cut, blocking, wanted) in [
        ("#Vendor=Birch", None, true, "birch"),
        ("#Vendor=birchh", None, true, "birch"),
        ("#event.module=maill", None, true, "mail"),
        ("#Vendor=Birch", Some(1), false, "birch"),
        ("#event_simpleName=MailSentt", None, false, "MailSent"),
        ("#Vendor=birch #event.module=disk", None, false, "mail"),
        (
            "(#Vendor=Birch shared=x) or (#Vendor=birch shared=y)",
            None,
            false,
            "birch",
        ),
        (
            "case { #Vendor=birchh | kind := 1; * }",
            None,
            false,
            "birch",
        ),
        (
            "#Vendor=birch | join({#Vendor=birchh}, field=shared)",
            None,
            true,
            "birch",
        ),
    ] {
        let result = check(&map(cut), query, false);
        let code = if blocking {
            "CQL_UNMAPPED_SOURCE"
        } else {
            "CQL_INCOMPLETE_MAP"
        };
        assert!(
            warning(&result, code).contains(wanted),
            "{query} {:?}",
            result.diagnostics
        );
        assert_eq!(
            result.outcome,
            if blocking {
                Outcome::NeedsFix
            } else {
                Outcome::Ready
            }
        );
    }
}

#[test]
fn a_replaced_parser_can_be_checked_with_or_without_a_repository() {
    let mut data = map(None).data;
    data.sources[1]["selectors"]["repo"] = json!("east");
    data.sources[1]["relationship"]["record_kinds"][1]["values"] = json!(["mail"]);
    let pack = Pack::new(map(None).environment, "2026-01-04T00:00:00Z".into(), data).unwrap();
    let result = check(&pack, "#type=pine-old | count()", false);
    let message = warning(&result, "CQL_UNMAPPED_SOURCE");
    assert!(
        message.contains("parser change") && message.contains("scout"),
        "{message}"
    );
    for query in [
        "#repo=east #type=pinee",
        "#repo=east #type=pine-old #Vendor=birch",
    ] {
        let message = warning(&check(&pack, query, false), "CQL_UNMAPPED_SOURCE");
        assert!(
            message.contains("#Vendor=birch #event.module=mail"),
            "{message}"
        );
    }
}

#[test]
fn vendors_are_source_hints_and_do_not_mix_record_kinds() {
    let mut data = map(None).data;
    data.sources[0]["relationship"]["record_kinds"][0]["values"] = json!(["birch", "linden"]);
    let pack = Pack::new(map(None).environment, "2026-01-04T00:00:00Z".into(), data).unwrap();
    let result = check(&pack, "#repo=east | count()", false);
    assert!(
        result
            .diagnostics
            .iter()
            .all(|d| d.code != "CQL_RECORD_KIND_NOTICE")
    );
}

#[test]
fn selected_sources_keep_authoritative_array_shapes() {
    for index in [0, 1] {
        for shape in ["scalar", "array", "members", "unobserved", "missing"] {
            for reverse in [false, true] {
                let mut pack = map(None);
                pack.data.sources[1]["relationship"]["record_kinds"][0]["values"] =
                    json!(["birch"]);
                for source in 0..2 {
                    let mut member = json!({
                        "id":format!("env:field:s{source}:member"),
                        "source_id":format!("env:repo:s{source}"),
                        "path":"items[0]","data_type":"unknown","evidence_kind":"observed",
                        "coverage":{"observed":true},"provenance_ids":["prov:map"]
                    });
                    if source != index || shape != "missing" {
                        pack.data.fields.push(member.clone());
                    }
                    member["id"] = json!(format!("env:field:s{source}:array"));
                    if source != index {
                        continue;
                    }
                    if shape == "array" {
                        member["path"] = json!("items[]");
                        member["is_array"] = json!(true);
                    } else if shape == "members" {
                        member["path"] = json!("items[1]");
                    } else if shape == "scalar" {
                        member["path"] = json!("items[]");
                        member["is_array"] = json!(false);
                    } else if shape == "unobserved" {
                        member["path"] = json!("items[]");
                        member["coverage"]["observed"] = json!(false);
                    } else {
                        continue;
                    }
                    pack.data.fields.push(member);
                }
                if reverse {
                    pack.data.fields.reverse();
                }
                let pack = Pack::new(pack.environment, pack.created_at, pack.data).unwrap();
                for filter in ["#Vendor=birch", "(#repo=east or #repo=west)"] {
                    let result = check(&pack, &format!("{filter} | split(items)"), true);
                    assert_eq!(
                        result.outcome,
                        if matches!(shape, "array" | "members") {
                            Outcome::Ready
                        } else {
                            Outcome::NeedsContext
                        },
                        "{filter} {index} {shape} {reverse}: {:?}",
                        result.grounding
                    );
                }
            }
        }
    }
}

#[test]
fn source_alternatives_apply_the_strict_record_kind_policy() {
    let mut pack = map(None);
    pack.data.sources[1]["relationship"] = pack.data.sources[0]["relationship"].clone();
    pack.data.sources[1]["selectors"]["type"] = json!("pine");
    pack.data.sources[0]["relationship"]["record_kinds"][2]["values"] = json!(["sent", "received"]);
    let pack = Pack::new(pack.environment, pack.created_at, pack.data).unwrap();
    for filter in [
        "#repo=east",
        "(#repo=east or #repo=west)",
        "in(#repo, values=[east,west])",
        "(#repo=east or #repo=west) #repo!=east",
    ] {
        for (tail, grouped) in [("count()", false), ("groupBy([#event.dataset])", true)] {
            for accept_mixed in [false, true] {
                let result = app::check(
                    CheckRequest {
                        schema_version: 1,
                        id: None,
                        query: format!("{filter} | shared=* | {tail}"),
                        context: Context {
                            require_observed: true,
                            accept_mixed_record_kinds: accept_mixed,
                            ..Context::default()
                        },
                        parameters: Default::default(),
                    },
                    Some(&pack),
                );
                let ambiguous = result
                    .diagnostics
                    .iter()
                    .find(|d| d.code == "CQL_RECORD_KIND_AMBIGUOUS");
                if grouped || filter.contains("!=east") {
                    assert!(ambiguous.is_none(), "{filter} {tail}: {result:?}");
                } else {
                    let diagnostic =
                        ambiguous.unwrap_or_else(|| panic!("{filter} {tail}: {result:?}"));
                    assert!(
                        diagnostic.message.contains("received, sent"),
                        "{diagnostic:?}"
                    );
                    if accept_mixed {
                        assert_eq!(diagnostic.severity, Severity::Warning, "{result:?}");
                        assert_eq!(result.outcome, Outcome::Ready);
                    } else {
                        assert_eq!(diagnostic.severity, Severity::Error, "{result:?}");
                        assert!(
                            result
                                .grounding
                                .missing
                                .iter()
                                .any(|m| m.contains("env:repo:s0"))
                        );
                        assert_eq!(result.outcome, Outcome::NeedsContext);
                    }
                }
            }
        }
    }

    let nested = app::check(
        CheckRequest {
            schema_version: 1,
            id: None,
            query: "* | join({(#repo=east or #repo=west) | shared=*}, field=shared)".into(),
            context: Context {
                require_observed: true,
                ..Context::default()
            },
            parameters: Default::default(),
        },
        Some(&pack),
    );
    assert!(
        nested.diagnostics.iter().any(|d| {
            d.code == "CQL_RECORD_KIND_AMBIGUOUS"
                && d.message.contains("nested query scope")
                && d.message.contains("#repo=east")
                && d.message.contains("#repo=west")
        }),
        "{nested:?}"
    );
}

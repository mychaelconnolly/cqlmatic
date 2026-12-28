use cqlmatic::{app, contracts::*, environment::Pack, language::parser};
use serde_json::json;

fn check(query: &str, strict: bool) -> Analysis {
    let pack: Pack =
        serde_json::from_str(include_str!("fixtures/legacy-core-v1-pack.json")).unwrap();
    app::check(
        CheckRequest {
            parameters: Default::default(),
            schema_version: 1,
            id: None,
            query: query.into(),
            context: Context {
                require_observed: strict,
                ..Context::default()
            },
        },
        Some(&pack),
    )
}

/// Ready, or needs-fix while a blocking warning is neither fixed nor accepted.
fn accepted_outcome(result: &Analysis) -> Outcome {
    if result.diagnostics.iter().any(app::is_unanswered_blocking) {
        Outcome::NeedsFix
    } else {
        Outcome::Ready
    }
}

#[test]
fn temporal_functions_keep_native_arguments_and_caps() {
    for q in [
        r#"findTimestamp(field=date,as=event_time,timezone=UTC,timezoneAs=zone,addErrors=false) | formatTime("%F",field=event_time,as=day)"#,
        r#"bucket(1h,field=[user],function=[count(),sum(bytes)],buckets=1500,limit=500,minSpan="1 hour",timezone=UTC,unit=["events","bytes/hour"])"#,
        r#"timeChart(user,span=1d,minSpan=1h,limit=500,timezone=UTC,unit="bytes/hour")"#,
        r#"session(function=count(),maxpause=15m)"#,
        r#"series(user,maxpause=5m,maxduration=1h,startmatch={kind=start},endmatch={kind=end},memlimit="1KiB")"#,
        r#"count() | neighbor(_count,direction=succeeding,distance=10000,prefix=next)"#,
    ] {
        let r = check(q, false);
        assert_eq!(r.outcome, accepted_outcome(&r), "{q}: {:?}", r.diagnostics);
    }
    for q in [
        "bucket(buckets=0)",
        "bucket(buckets=1501)",
        "bucket(limit=501)",
        "timeChart(limit=max)",
        "timeChart(buckets=0)",
        "head(1) | neighbor(user,distance=10001)",
        "head(1) | neighbor(user,direction=next)",
        "neighbor(user)",
        "series(user,memlimit=\"2KiB\")",
        "series(user,memlimit=\"0B\")",
        "bucket(function=[count(),sum(bytes)],unit=[a,b,c])",
        "findTimestamp(format=yyyy)",
    ] {
        assert_eq!(check(q, false).outcome, Outcome::Invalid, "{q}");
    }
    for q in ["bucket(span=1month)", "bucket(minSpan=1month)"] {
        let r = check(q, false);
        assert_eq!(r.outcome, Outcome::Ready, "{q}: {:?}", r.diagnostics);
    }
    assert_ne!(check("bucket(span=1h@h)", false).outcome, Outcome::Ready);
}

#[test]
fn temporal_aggregates_retire_inputs_and_export_only_outputs() {
    for (aggregate, output) in [
        ("bucket(1h)", "_bucket"),
        ("timeChart(span=1h)", "_count"),
        ("session()", "_count"),
        ("series(user)", "_duration"),
    ] {
        let r = check(
            &format!("user:=\"a\" | {aggregate} | select({output})"),
            false,
        );
        assert_eq!(r.outcome, Outcome::Ready, "{:?}", r.diagnostics);
        assert!(!r.diagnostics.iter().any(|d| d.code == "CQL_DROPPED_FIELD"));
        let r = check(&format!("user:=\"a\" | {aggregate} | select(user)"), false);
        if !aggregate.starts_with("series") {
            assert!(
                r.diagnostics.iter().any(|d| d.code == "CQL_DROPPED_FIELD"),
                "{aggregate}"
            );
        }
    }
    let r = check("bucket(1h) | select(user)", true);
    assert_eq!(r.outcome, Outcome::NeedsContext);
    assert!(
        r.grounding
            .missing
            .iter()
            .any(|m| m.contains("not exported"))
    );
}

#[test]
fn named_queries_attributes_and_links_round_trip_through_public_generation() {
    let req: GenerateRequest=serde_json::from_value(json!({"schema_version":1,"input":{"mode":"plan","plan":{"source":{},"steps":[{"op":"call","function":"correlate","args":[
      {"value":{"kind":"named-query","name":"Login","plan":{"source":{},"filters":[{"op":"exists","field":"user"}]},"include":{"mode":"fields","fields":["user","host"]}}},
      {"value":{"kind":"named-query","name":"Purchase","plan":{"source":{},"steps":[{"op":"link","field":"user","to":"Login","key":"user"}]},"include":{"mode":"all"}}},
      {"name":"aggregation","value":{"kind":"array","items":[{"kind":"named-query","name":"Views","plan":{"source":{},"steps":[{"op":"link","field":"user","to":"Login","key":"user"},{"op":"call","function":"count"}]},"after":{"query":"Login","offset":"+5s"},"before":{"query":"Purchase","offset":"-1s"}}]}},
      {"name":"sequence","value":{"kind":"literal","value":true}}, {"name":"within","value":{"kind":"literal","value":"5m"}}
    ]}]}}})).unwrap();
    let r = app::generate(req, None);
    assert_eq!(r.outcome, Outcome::Ready, "{:?}", r.diagnostics);
    let query = r.query.unwrap();
    assert!(query.contains("include: [\"user\", \"host\"]"), "{query}");
    assert!(query.contains("include: *"));
    assert!(query.contains("user <=> Login.user"));
    assert!(query.contains("after: \"Login +5s\""));
    let r = check(&query, false);
    assert_eq!(r.outcome, accepted_outcome(&r));
}

#[test]
fn correlation_contexts_and_temporal_references_are_checked() {
    for q in [
        "correlate(A:{true},B:{@timestamp <=> A.@timestamp})",
        "correlate(A:{user=* | lower(user,as=normal)} include:[normal], B:{user <=> A.normal},within=5m)",
        "correlate(A:{true},aggregation=[N:{count()} after:\"A -5s\"],within=1m)",
        "correlate(A:{true},aggregation=[N:{groupBy(user) | head(1) | _count>0}])",
        "correlate(A:{true},aggregation=[N:{stats([count(),sum(bytes)]) | n:=_count+1}])",
        "correlate(A:{true},B:{user <=> A.user},sequence=true,sequenceBy=@ingesttimestamp,jitterTolerance=1s,within=1m,root=A,iterationLimit=10)",
    ] {
        let r = check(q, false);
        assert_eq!(r.outcome, accepted_outcome(&r), "{q}: {:?}", r.diagnostics);
    }
    for q in [
        "correlate(A:{true},A:{true})",
        "correlate(A:{true},aggregation=[A:{count()}])",
        "correlate(A:{user <=> A.user})",
        "correlate(A:{user <=> Z.user})",
        "correlate(A:{count()})",
        "correlate(A:{createEvents([\"a\"])})",
        "correlate(A:{correlate(B:{true})})",
        "correlate(A:{true},aggregation=[N:{count() | user <=> A.user}])",
        "correlate(A:{true},aggregation=[N:{user <=> N.user | count()}])",
        "correlate(A:{true},root=Z)",
        "correlate(A:{true},sequenceBy=user)",
        "correlate(A:{true},sequence=true,jitterTolerance=2m,within=1m)",
        "correlate(A:{true},aggregation=[N:{count()} after:\"Z\"])",
        "correlate(A:{true},aggregation=[N:{count()} after:\"A +1m\"],within=1m)",
        "correlate(A:{true},aggregation=[N:{count()} after:\"A +1s\" before:\"A -1s\"])",
        "correlate(A:{true},B:{true},sequence=true,sequenceBy=@timestamp,aggregation=[N:{count()} after:\"B\" before:\"A\"])",
        "correlate(A:{true},sequence=true,sequenceBy=ordinal,aggregation=[N:{count()} after:\"A +1s\"])",
        "correlate(A:{true}) | join({true},field=user)",
        "correlate(A:{true},aggregation=[N:{groupBy(user)}])",
        "correlate(A:{true},aggregation=[N:{head(5)}])",
        "correlate(A:{true},aggregation=[N:{count() | split(_events)}])",
    ] {
        let r = check(q, false);
        assert_eq!(r.outcome, Outcome::Invalid, "{q}: {:?}", r.diagnostics);
    }
    for q in [
        "correlate(A:{true},aggregation=[N:{count()} after:\"A +1month\"])",
        "correlate(A:{true} after:\"A\",B:{@timestamp <=> A.@timestamp})",
        "correlate(A:{case {* | user <=> B.user}},B:{true})",
    ] {
        let r = check(q, false);
        assert_eq!(r.outcome, Outcome::Unsupported, "{q}: {:?}", r.diagnostics);
    }
}

#[test]
fn correlation_accepts_iterations_through_twenty_and_checks_jitter_order() {
    for limit in [1, 10, 11, 15, 20] {
        let query = format!(
            "correlate(Start:{{true}}, End:{{user <=> Start.user}}, iterationLimit={limit})"
        );
        let result = check(&query, false);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for limit in [0, 21] {
        let query = format!(
            "correlate(Start:{{true}}, End:{{user <=> Start.user}}, iterationLimit={limit})"
        );
        let result = check(&query, false);
        assert_eq!(
            result.outcome,
            Outcome::Invalid,
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_ARGUMENT_RANGE"),
            "{:?}",
            result.diagnostics
        );
    }
    for order in [
        "",
        ", sequenceBy=[@timestamp]",
        ", sequenceBy=[@ingesttimestamp, @timestamp]",
    ] {
        let query = format!(
            "correlate(Start:{{true}}, End:{{user <=> Start.user}}, sequence=true, within=30s, jitterTolerance=2s{order})"
        );
        let result = check(&query, false);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for order in ["ordinal", "[ordinal, @timestamp]"] {
        let query = format!(
            "correlate(Start:{{true}}, End:{{user <=> Start.user}}, sequence=true, within=30s, jitterTolerance=2s, sequenceBy={order})"
        );
        let result = check(&query, false);
        assert_eq!(
            result.outcome,
            Outcome::Invalid,
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains("@timestamp or @ingesttimestamp"))
        );
    }
}

#[test]
fn series_collect_rejects_reserved_fields_at_each_call_site() {
    for query in [
        "series(@timestamp)",
        "series(collect=@id)",
        r#"series("_duration")"#,
        "series([label, @timestamp])",
        "groupBy(label, function=series(@timestamp))",
    ] {
        let result = check(query, false);
        assert_eq!(
            result.outcome,
            Outcome::Invalid,
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains("use collect()"))
        );
    }
    for query in [
        "series(user)",
        "series(@ingesttimestamp)",
        "series(@rawstring)",
    ] {
        assert_eq!(check(query, false).outcome, Outcome::Ready, "{query}");
    }
}

#[test]
fn correlation_exports_preserve_each_source_and_unknown_shapes() {
    let prefix = "correlate(A:{user=*} include:[user],B:{host <=> A.user},aggregation=[N:{user <=> A.user | count()}])";
    let r = check(
        &format!("{prefix} | select([A.user,B.host,N._count,A.@timestamp,B.@id])"),
        false,
    );
    assert_eq!(r.outcome, accepted_outcome(&r));
    assert!(
        !r.diagnostics.iter().any(|d| d.code == "CQL_DROPPED_FIELD"),
        "{:?}",
        r.diagnostics
    );
    assert!(
        !r.diagnostics
            .iter()
            .any(|d| d.code == "CQL_UNEXPORTED_FIELD"),
        "{:?}",
        r.diagnostics
    );
    let r = check(&format!("{prefix} | select(@timestamp)"), true);
    assert_eq!(r.outcome, Outcome::NeedsContext);
    assert!(
        r.grounding
            .missing
            .iter()
            .any(|m| m.contains("@timestamp: not exported"))
    );
    let r = check(&format!("{prefix} | select(user)"), true);
    assert_eq!(r.outcome, Outcome::NeedsContext);
    assert!(
        r.grounding
            .missing
            .iter()
            .any(|m| m.contains("user: not exported"))
    );
    let r = check(
        "correlate(A:{user=*} include:*,B:{@timestamp <=> A.@timestamp}) | select(A.unknown)",
        true,
    );
    assert_eq!(r.outcome, Outcome::NeedsContext);
    assert!(r.grounding.missing.iter().any(|m| m.contains("A.unknown")));
    let r = check(
        "correlate(A:{user=*} include:[user],B:{host <=> A.user},includeConstraintValues=false) | select(B.host)",
        true,
    );
    assert!(
        r.grounding
            .missing
            .iter()
            .any(|m| m.contains("B.host: not exported")),
        "{:?}",
        r.grounding
    );
}

#[test]
fn correlation_inherits_prefix_without_leaking_between_queries() {
    for q in [
        "#repo=other | correlate(A:{user=*},B:{@timestamp <=> A.@timestamp})",
        "#repo=example | drop([user]) | correlate(A:{user=*},B:{@timestamp <=> A.@timestamp})",
        "#repo=example | correlate(A:{local:=1},B:{local=* | @timestamp <=> A.@timestamp})",
    ] {
        assert_eq!(check(q, true).outcome, Outcome::NeedsContext, "{q}");
    }
    assert_eq!(
        check(
            "alias:=1 | correlate(A:{alias=*},B:{alias <=> A.alias})",
            true
        )
        .outcome,
        Outcome::Ready
    );
    let mut req: GenerateRequest=serde_json::from_value(json!({"schema_version":1,"input":{"mode":"plan","plan":{"source":{"repo":"other"},"steps":[{"op":"call","function":"correlate","args":[{"value":{"kind":"named-query","name":"A","plan":{"source":{},"filters":[{"op":"exists","field":"user"}]}}},{"value":{"kind":"named-query","name":"B","plan":{"source":{},"steps":[{"op":"link","field":"@timestamp","to":"A","key":"@timestamp"}]}}}]}]}}})).unwrap();
    req.context.require_observed = true;
    let pack: Pack =
        serde_json::from_str(include_str!("fixtures/legacy-core-v1-pack.json")).unwrap();
    assert_eq!(
        app::generate(req, Some(&pack)).outcome,
        Outcome::NeedsContext
    );
    let r = check(
        "select(user) | correlate(A:{true} include:*,B:{user <=> A.user}) | select(A.user)",
        false,
    );
    assert!(
        !r.diagnostics.iter().any(|d| d.code == "CQL_DROPPED_FIELD"),
        "{:?}",
        r.diagnostics
    );
}

#[test]
fn unknown_correlation_columns_do_not_prove_absence_or_entire_array_ownership() {
    let prefix = "correlate(A:{#repo=example | user=*} include:*,B:{@timestamp <=> A.@timestamp})";
    for tail in [
        r#"s:="x" | splitString(s,by=",",as="A.parts") | "A.parts[3]"=*"#,
        r#"case { A.@timestamp=123456789 | "A.secret":=1; * } | "A.secret"=*"#,
        r#""A.items[0]":=1 | array:eval("A.items[]",asArray="out[]",var=x,function={out:=x}) | out[0]=*"#,
        r#""A.items[0].k":=1 | objectArray:exists("A.items[]",var=x,condition={x.k=*})"#,
    ] {
        let r = check(&format!("{prefix} | {tail}"), true);
        assert_eq!(
            r.outcome,
            Outcome::NeedsContext,
            "{tail}: {:?}",
            r.grounding
        );
    }
    for tail in [
        r#""A.secret":=1 | "A.secret"=*"#,
        r#"drop(["A.secret"]) | case { A.@timestamp=123456789 | "A.secret":=1; * } | "A.secret"=*"#,
        r#"select(A.@timestamp) | s:="x" | splitString(s,by=",",as="A.parts") | "A.parts[3]"=*"#,
    ] {
        assert_eq!(
            check(&format!("{prefix} | {tail}"), true).outcome,
            Outcome::Ready,
            "{tail}"
        );
    }
    let q = r#"correlate(A:{#repo=example | user=*} include:[user],B:{@timestamp <=> A.@timestamp}) | "A.items[0]":=1 | array:eval("A.items[]",asArray="out[]",var=x,function={out:=x}) | out[0]=*"#;
    assert_eq!(check(q, true).outcome, Outcome::Ready);
}

#[test]
fn correlation_placement_links_and_single_row_proof_follow_effects() {
    for q in [
        "case {* | correlate(A:{true})}",
        "user match { * => correlate(A:{true}) }",
        "case {* | user <=> A.user}",
        "user match { * => user <=> A.user}",
        "series(user,startmatch={correlate(A:{true})})",
        "series(user,startmatch={count()})",
        "series(user,endmatch={createEvents([\"x\"])})",
        "correlate(A:{user <=> B.user | user:=1},B:{true})",
        "correlate(A:{user <=> B.user | host=*},B:{true})",
        "defineTable({correlate(A:{true},B:{@timestamp <=> A.@timestamp})},name=\"t\",include=*) | readFile(table=\"t\")",
    ] {
        assert_eq!(check(q, false).outcome, Outcome::Invalid, "{q}");
    }
    let orphan = json!({"source":{},"steps":[{"op":"link","field":"user","to":"A","key":"user"}]});
    for branch in [
        json!({"op":"case","branches":[orphan.clone()]}),
        json!({"op":"match","field":"user","arms":[{"pattern":{"kind":"any"},"plan":orphan}]}),
    ] {
        let request: GenerateRequest=serde_json::from_value(json!({"schema_version":1,"input":{"mode":"plan","plan":{"source":{},"steps":[branch]}}})).unwrap();
        let result = app::generate(request, None);
        assert_eq!(result.outcome, Outcome::Invalid);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_LINK_PLACEMENT")
        );
    }
    let repeat = r#"count() | s:="aa" | regex("a",field=s,repeat=true)"#;
    assert_eq!(
        check(
            &format!("correlate(A:{{true}},aggregation=[N:{{{repeat}}}])"),
            false
        )
        .outcome,
        Outcome::Unsupported
    );
    for reducer in ["count()", "head(1)", "tail(1)"] {
        let q = format!("correlate(A:{{true}},aggregation=[N:{{{repeat} | {reducer}}}])");
        let r = check(&q, false);
        assert_eq!(r.outcome, accepted_outcome(&r), "{q}");
    }
    assert_eq!(
        check("correlate(A:{true},aggregation=[N:{stats()}])", false).outcome,
        Outcome::Ready
    );
    let req: GenerateRequest=serde_json::from_value(json!({"schema_version":1,"input":{"mode":"plan","plan":{"source":{},"steps":[{"op":"call","function":"correlate","args":[{"value":{"kind":"named-query","name":"A","plan":{"source":{},"steps":[{"op":"link","field":"user","to":"B","key":"user"},{"op":"assign","field":"user","expression":{"kind":"literal","value":1}}]}}},{"value":{"kind":"named-query","name":"B","plan":{"source":{}}}}]}]}}})).unwrap();
    assert_eq!(app::generate(req, None).outcome, Outcome::Invalid);
}

#[test]
fn correlation_collection_requires_a_single_row_bound() {
    for aggregate in [
        "collect([user],multival=false)",
        "stats([collect([user],multival=false)])",
        "head(1) | head(10)",
        "count(as=user) | sort(user)",
        "selectLast([user]) | groupBy(user)",
        "count(as=user) | rdns(user)",
        "groupBy(user, limit=1, function=tail(3))",
        "groupBy(user, limit=1) | split(user)",
        "top(user, limit=1, rest=true)",
        "stats({head(10) | count()})",
    ] {
        let query = format!("correlate(A:{{true}},aggregation=[N:{{{aggregate}}}])");
        let result = check(&query, false);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_CORRELATION_BRANCH")
        );
        for cap in ["head(1)", "tail(1)"] {
            let query = format!("correlate(A:{{true}},aggregation=[N:{{{aggregate} | {cap}}}])");
            let r = check(&query, false);
            assert_eq!(r.outcome, accepted_outcome(&r), "{query}");
        }
    }
    for aggregate in [
        "collect([user])",
        "collect([user],multival=true)",
        "stats([collect([user],multival=true)])",
        "groupBy(user, limit=1)",
        "top(user, limit=1) | user=*",
        "groupBy(user) | count()",
        "tail(5) | rdns(user, limit=1)",
    ] {
        let query = format!("correlate(A:{{true}},aggregation=[N:{{{aggregate}}}])");
        let result = check(&query, false);
        assert_eq!(
            result.validation.status,
            Acceptance::Accepted,
            "{query}: {result:?}"
        );
    }
}

#[test]
fn ambiguous_time_contracts_retain_coverage_and_runtime_uncertainty() {
    for q in [
        "series(user,maxpause=\"calendar: 1month\")",
        "correlate(A:{true},B:{@timestamp <=> A.@timestamp},sequence=true,jitterTolerance=0s)",
    ] {
        let r = check(q, false);
        assert_eq!(r.outcome, Outcome::Unsupported);
        assert!(
            r.diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNSUPPORTED_DURATION")
        );
    }
    for function in ["bucket", "timeChart"] {
        let r = check(&format!("{function}(minSpan=1000)"), false);
        assert_eq!(r.outcome, Outcome::Unsupported);
        assert!(!r.diagnostics.iter().any(|d| d.code == "CQL_ARGUMENT_TYPE"));
    }
    for options in [
        "sequenceBy=ordinal",
        "within=1m,jitterTolerance=10s",
        "sequenceBy=@ingesttimestamp",
        "within=1m",
    ] {
        let q = format!(
            "correlate(A:{{true}},B:{{@timestamp <=> A.@timestamp}},sequence=true,{options},aggregation=[N:{{count()}} after:\"B\" before:\"A\"])"
        );
        let r = check(&q, false);
        assert_eq!(r.outcome, accepted_outcome(&r), "{q}: {:?}", r.diagnostics);
        assert!(
            r.diagnostics
                .iter()
                .any(|d| d.code == "CQL_TIME_WINDOW_RUNTIME")
        );
    }
    assert_eq!(check("correlate(A:{true},sequence=true,sequenceBy=ordinal,aggregation=[N:{count()} after:\"A +0s\"])",false).outcome,Outcome::Invalid);
}

fn linked_branch(body: &str) -> String {
    format!("correlate(origin:{{kind=origin}}, sample:{{{body}}})")
}

fn check_links(query: &str) -> Analysis {
    app::check(
        CheckRequest {
            schema_version: 1,
            id: None,
            query: query.into(),
            parameters: Default::default(),
            context: Context::default(),
        },
        None,
    )
}

#[test]
fn correlation_link_suffixes_canonicalize_as_link_stages() {
    let cases = [
        (
            "kind=sample join_id <=> origin.join_id",
            "kind=sample | join_id <=> origin.join_id",
        ),
        (
            "kind=sample AND join_id <=> origin.join_id",
            "kind=sample | join_id <=> origin.join_id",
        ),
        (
            "kind=sample and join_id<=>origin.join_id",
            "kind=sample | join_id <=> origin.join_id",
        ),
        (
            "kind=sample (join_id <=> origin.join_id)",
            "kind=sample | join_id <=> origin.join_id",
        ),
        (
            "(kind=sample join_id <=> origin.join_id)",
            "kind=sample | join_id <=> origin.join_id",
        ),
        (
            r#"kind=sample "join_id" <=> origin.join_id"#,
            "kind=sample | join_id <=> origin.join_id",
        ),
        ("join_id <=> origin.join_id", "join_id <=> origin.join_id"),
        (
            "kind=sample | join_id <=> origin.join_id zone <=> origin.zone",
            "kind=sample | join_id <=> origin.join_id | zone <=> origin.zone",
        ),
        (
            "kind=sample | key := join_id | key <=> origin.join_id zone <=> origin.zone",
            "kind=sample | key := join_id | key <=> origin.join_id | zone <=> origin.zone",
        ),
        (
            "(kind=sample OR kind=retry) join_id <=> origin.join_id",
            "(kind=sample OR kind=retry) | join_id <=> origin.join_id",
        ),
        (
            "kind=sample /* after filter */ join_id <=> origin.join_id",
            "kind=sample | join_id <=> origin.join_id",
        ),
    ];
    for (body, piped) in cases {
        let q = linked_branch(body);
        let result = check_links(&q);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{q}: {:?}",
            result.diagnostics
        );
        assert_eq!(
            parser::parse(&q).unwrap().render(),
            parser::parse(&linked_branch(piped)).unwrap().render(),
            "{q}"
        );
    }

    let triple = "correlate(origin:{kind=origin}, sample:{kind=sample join_id <=> origin.join_id zone <=> origin.zone}, audit:{kind=audit trace <=> sample.trace})";
    assert_eq!(check_links(triple).outcome, Outcome::Ready);
    let q = "correlate(origin:{kind=origin}, aggregation=[total:{kind=sample join_id <=> origin.join_id | count()}])";
    let piped = "correlate(origin:{kind=origin}, aggregation=[total:{kind=sample | join_id <=> origin.join_id | count()}])";
    let result = check_links(q);
    assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
    assert_eq!(
        parser::parse(q).unwrap().render(),
        parser::parse(piped).unwrap().render(),
    );

    let q = linked_branch(
        "// cqlmatic accept CQL_FILTER_CONTRADICTION: synthetic empty control\n kind=sample kind=retry join_id <=> origin.join_id",
    );
    let result = check_links(&q);
    assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
    let accepted = result
        .diagnostics
        .iter()
        .find(|d| d.code == "CQL_FILTER_CONTRADICTION" && app::is_accepted_blocking(d))
        .unwrap();
    assert_eq!(marked_text(&q, accepted), "kind=sample kind=retry");
}

fn marked_text<'a>(query: &'a str, diagnostic: &Diagnostic) -> &'a str {
    let span = diagnostic.span.as_ref().unwrap();
    &query[span.start..span.end]
}

#[test]
fn correlation_links_reject_following_query_logic_and_boolean_links() {
    for body in [
        "join_id <=> origin.join_id kind=sample",
        "kind=sample join_id <=> origin.join_id zone=west",
        "kind=sample | join_id <=> origin.join_id zone=west",
        "kind=sample | join_id <=> origin.join_id | zone=west",
        "join_id <=> origin.join_id | kind=sample",
        "kind=sample | join_id <=> origin.join_id | num := 1",
        "kind=sample | join_id <=> origin.join_id | lower(zone)",
    ] {
        let q = linked_branch(body);
        let result = check(&q, false);
        assert_eq!(
            result.outcome,
            Outcome::Invalid,
            "{q}: {:?}",
            result.diagnostics
        );
        let errors: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert_eq!(errors.len(), 1, "{q}: {errors:?}");
        assert_eq!(errors[0].code, "CQL_LINK_ORDER", "{q}: {errors:?}");
    }
    for (body, advice, marked) in [
        (
            "kind=sample (join_id <=> origin.join_id OR zone <=> origin.zone)",
            "cannot be alternatives",
            "zone <=> origin.zone",
        ),
        (
            "kind=sample OR (join_id <=> origin.join_id)",
            "cannot be alternatives",
            "join_id <=> origin.join_id",
        ),
        (
            "kind=sample NOT join_id <=> origin.join_id",
            "cannot be negated",
            "join_id <=> origin.join_id",
        ),
        (
            "NOT (kind=sample join_id <=> origin.join_id)",
            "cannot be negated",
            "join_id <=> origin.join_id",
        ),
    ] {
        let q = linked_branch(body);
        let result = check(&q, false);
        assert_eq!(
            result.outcome,
            Outcome::Invalid,
            "{q}: {:?}",
            result.diagnostics
        );
        assert_eq!(result.diagnostics.len(), 1, "{q}: {:?}", result.diagnostics);
        assert!(
            result.diagnostics[0].message.contains(advice),
            "{q}: {:?}",
            result.diagnostics
        );
        assert_eq!(marked_text(&q, &result.diagnostics[0]), marked);
    }
}

#[test]
fn adjacent_correlation_links_keep_placement_and_target_checks() {
    for q in [
        "join_id <=> origin.join_id",
        "source:key <=> origin.join_id",
        "kind=sample join_id <=> origin.join_id",
        "kind=sample OR (join_id <=> origin.join_id)",
        "kind=sample NOT join_id <=> origin.join_id",
        "kind=sample join_id <=> origin.join_id zone=west",
        "cidr(ip, subnet=\"10.0.0.0/8\") ip <=> origin.ip",
        "case { kind=sample NOT join_id <=> origin.join_id }",
        "join({kind=sample join_id <=> origin.join_id}, field=join_id)",
    ] {
        let result = check(q, false);
        assert_eq!(
            result.outcome,
            Outcome::Invalid,
            "{q}: {:?}",
            result.diagnostics
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_LINK_PLACEMENT"),
            "{q}: {:?}",
            result.diagnostics
        );
    }
    for (q, code) in [
        (linked_branch("kind=sample origin.join_id <=> join_id"), "CQL_LINK_TARGET"),
        (linked_branch("kind=sample join_id <=> missing.join_id"), "CQL_LINK_TARGET"),
        (linked_branch("kind=sample join_id <=> sample.join_id"), "CQL_LINK_TARGET"),
        ("correlate(origin:{kind=origin}, aggregation=[total:{count() | _count>0 join_id <=> origin.join_id}])".into(), "CQL_LINK_AFTER_AGGREGATE"),
        ("correlate(origin:{kind=origin}, sample:{kind=sample join_id <=> origin.join_id}, orphan:{kind=orphan})".into(), "CQL_CORRELATION_UNLINKED"),
    ] {
        let result = check(&q, false);
        assert_eq!(result.outcome, Outcome::Invalid, "{q}: {:?}", result.diagnostics);
        let diagnostic = result
            .diagnostics
            .iter()
            .find(|d| d.code == code)
            .unwrap_or_else(|| panic!("{q}: {:?}", result.diagnostics));
        if code == "CQL_LINK_AFTER_AGGREGATE" {
            let span = diagnostic.span.as_ref().unwrap();
            assert_eq!(&q[span.start..span.end], "join_id <=> origin.join_id");
        }
    }
}

#[test]
fn function_filters_need_a_pipe_before_correlation_links() {
    for (filter, separator) in [
        (r#"!cidr(ip, subnet="10.0.0.0/8")"#, " "),
        ("kind=conn | not in(port, values=[53])", " AND "),
        (r#"cidr(ip, subnet="10.0.0.0/8")"#, " "),
        (r#"cidr(ip, subnet="10.0.0.0/8")"#, " AND "),
    ] {
        let query = linked_branch(&format!("{filter}{separator}ip <=> origin.ip"));
        let result = check_links(&query);
        assert_eq!(
            result.outcome,
            Outcome::Invalid,
            "{query}: {:?}",
            result.diagnostics
        );
        assert_eq!(
            result.diagnostics.len(),
            1,
            "{query}: {:?}",
            result.diagnostics
        );
        let error = &result.diagnostics[0];
        assert_eq!(
            error.code, "CQL_FUNCTION_FILTER_COMPOSITION",
            "{query}: {error:?}"
        );
        assert!(
            error.message.contains("pipe before the link"),
            "{query}: {error:?}"
        );
        assert_eq!(marked_text(&query, error), "ip <=> origin.ip");
        let piped = linked_branch(&format!("{filter} | ip <=> origin.ip"));
        assert_eq!(check_links(&piped).outcome, Outcome::Ready, "{piped}");
    }
}

#[test]
fn only_an_aggregate_can_follow_the_links_of_an_aggregation_query() {
    let query = |body: &str| {
        format!("correlate(origin:{{kind=origin}}, aggregation=[total:{{kind=page | {body}}}])")
    };
    let link = "user <=> origin.user";
    for (following, advice) in [
        ("count(as=n)", "Write a pipe before this function call."),
        (
            "page=home",
            "Put filters and other query logic before the links.",
        ),
        (
            r#"cidr(ip, subnet="10.0.0.0/8")"#,
            "Put filters and other query logic before the links.",
        ),
    ] {
        let rest = if following.starts_with("count") {
            ""
        } else {
            " | count()"
        };
        let query = query(&format!("{link} {following}{rest}"));
        let result = check_links(&query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert_eq!(result.diagnostics.len(), 1, "{query}: {result:?}");
        let error = &result.diagnostics[0];
        assert_eq!(error.code, "CQL_LINK_ORDER", "{query}: {error:?}");
        assert!(error.message.contains(advice), "{query}: {error:?}");
        assert_eq!(marked_text(&query, error), following);
    }
    for step in [
        "page=home",
        "home",
        "x := 1",
        "lower(page)",
        "test(size > 0)",
        r#"cidr(ip, subnet="10.0.0.0/8")"#,
        r#"!cidr(ip, subnet="10.0.0.0/8")"#,
        "case { page=home; * }",
    ] {
        let late = query(&format!("{link} | {step} | count()"));
        let result = check_links(&late);
        assert_eq!(result.outcome, Outcome::Invalid, "{late}: {result:?}");
        let errors: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert_eq!(errors.len(), 1, "{late}: {errors:?}");
        assert_eq!(errors[0].code, "CQL_LINK_ORDER", "{late}: {errors:?}");
        assert_eq!(marked_text(&late, errors[0]).trim_end(), step);
        let first = query(&format!("{step} | {link} | count()"));
        let result = check_links(&first);
        assert_eq!(result.outcome, Outcome::Ready, "{first}: {result:?}");
    }
    for body in [
        format!("{link} | count(as=n)"),
        format!("{link} | n := count()"),
        format!("{link} | host <=> origin.host | count(as=n)"),
        format!("{link} | count(as=n) | n > 1 | twice := n * 2"),
    ] {
        let query = query(&body);
        let result = check_links(&query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }
}

#[test]
fn correlation_links_do_not_become_part_of_filter_advice() {
    let phrase = linked_branch("session closed join_id <=> origin.join_id");
    let result = check_links(&phrase);
    assert_eq!(
        result.outcome,
        Outcome::Ready,
        "{phrase}: {:?}",
        result.diagnostics
    );

    for (filter, code, marked) in [
        (
            "kind=sample | having b=2",
            "CQL_BARE_COMMAND_WORD",
            "having b=2",
        ),
        ("SELECT x FROM y", "CQL_SQL_STATEMENT", "SELECT x FROM y"),
    ] {
        let query = linked_branch(&format!("{filter} join_id <=> origin.join_id"));
        let result = check_links(&query);
        let diagnostic = result
            .diagnostics
            .iter()
            .find(|d| d.code == code)
            .unwrap_or_else(|| panic!("{query}: {:?}", result.diagnostics));
        assert_eq!(marked_text(&query, diagnostic), marked);
    }
}

#[test]
fn correlate_requires_both_event_fields_in_each_named_query() {
    for options in [
        "",
        ", sequence=true, within=5m",
        ", sequence=true, sequenceBy=[@ingesttimestamp]",
    ] {
        for (stage, missing) in [
            ("select([user])", "@id"),
            ("select([user, @timestamp, @ingesttimestamp])", "@id"),
            ("drop(@id)", "@id"),
            ("rename(@id, as=i)", "@id"),
            ("drop(@timestamp)", "@timestamp"),
            ("rename(@timestamp, as=t)", "@timestamp"),
            ("drop([@id, @timestamp])", "@id and @timestamp"),
        ] {
            for (first, second, label) in [
                (format!(" | {stage}"), String::new(), "A"),
                (String::new(), format!(" | {stage}"), "B"),
            ] {
                let query = format!(
                    "correlate(A:{{user=a{first}}}, B:{{user=*{second} | user <=> A.user}}{options})"
                );
                let result = check(&query, false);
                let findings = result
                    .diagnostics
                    .iter()
                    .filter(|d| {
                        d.code == "CQL_UNEXPORTED_FIELD"
                            && d.message.contains(&format!("query {label} drops"))
                    })
                    .collect::<Vec<_>>();
                assert_eq!(findings.len(), 1, "{query}: {:?}", result.diagnostics);
                assert!(
                    findings[0].message.contains(&format!("drops {missing}")),
                    "{query}: {:?}",
                    findings[0]
                );
                assert_eq!(
                    result.outcome,
                    Outcome::NeedsFix,
                    "{query}: {:?}",
                    result.diagnostics
                );
            }
        }
        for stage in [
            "select([user, @ingesttimestamp, @id])",
            "drop([@rawstring, @timestamp.nanos])",
            "drop([@id, @timestamp]) | @id := user | @timestamp := 1700000000000",
        ] {
            let query = format!(
                "correlate(A:{{user=a | {stage}}}, B:{{user=* | {stage} | user <=> A.user}}{options}, aggregation=[Summary:{{count()}}])"
            );
            let result = check(&query, false);
            assert_eq!(
                result.outcome,
                Outcome::Ready,
                "{query}: {:?}",
                result.diagnostics
            );
        }
    }
}

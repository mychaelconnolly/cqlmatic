use cqlmatic::{app, contracts::*};
use serde_json::json;

fn check(query: &str) -> Analysis {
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

fn ready(query: &str) -> Analysis {
    let result = check(query);
    assert_eq!(
        result.outcome,
        Outcome::Ready,
        "{query}: {:?}",
        result.diagnostics
    );
    result
}

fn warns(query: &str, code: &str, text: &str) {
    let result = check(query);
    assert_eq!(
        result.outcome,
        Outcome::NeedsFix,
        "{query}: {:?}",
        result.diagnostics
    );
    let blockers: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| app::is_unanswered_blocking(d))
        .collect();
    assert_eq!(blockers.len(), 1, "{query}: {blockers:?}");
    assert_eq!(blockers[0].code, code, "{query}");
    assert!(blockers[0].message.contains(text), "{query}: {blockers:?}");
}

#[test]
fn local_dates_need_a_zone_only_after_it_is_lost() {
    let parse = r#"parseTimestamp("yyyy-MM-dd", field=stamp, as=parsed)"#;
    for start in [
        "select(stamp)",
        "groupBy(stamp)",
        "table(stamp)",
        "drop(@timezone)",
        r#"createEvents(["2032-05-08"]) | stamp := @rawstring"#,
        r#"createEvents(["stamp=2032-05-08"]) | kvParse()"#,
        r#"createEvents(["{\"stamp\":\"2032-05-08\"}"]) | parseJson()"#,
    ] {
        warns(
            &format!("{start} | {parse}"),
            "CQL_TIMESTAMP_ZONE_MISSING",
            r#"timezone="UTC""#,
        );
    }
    for start in [
        "#type=synthetic",
        "select([stamp, @timezone])",
        "groupBy([stamp, @timezone])",
        "groupBy(stamp, function=selectLast([@timezone]))",
        r#"drop(@timezone) | @timezone := "UTC""#,
        r#"createEvents(["{\"stamp\":\"2032-05-08\",\"@timezone\":\"UTC\"}"]) | parseJson()"#,
        r#"select([stamp, other]) | parseTimestamp(field=other, as=first)"#,
    ] {
        ready(&format!("{start} | {parse}"));
    }
    for call in [
        r#"parseTimestamp("yyyy-MM-dd", field=stamp, timezone="UTC")"#,
        r#"parseTimestamp("yyyy-MM-dd", field=stamp, timezone=?{zone=UTC})"#,
        r#"parseTimestamp("yyyy-MM-dd", field=stamp, timezoneField=zone)"#,
        "parseTimestamp(?{pattern=seconds}, field=stamp)",
        r#"parseTimestamp(?{pattern="yyyy-MM-dd"}, field=stamp)"#,
        "parseTimestamp(field=stamp)",
    ] {
        ready(&format!("select([stamp, zone]) | {call}"));
    }
    let mut request = CheckRequest {
        schema_version: 1,
        id: None,
        query: "select(stamp) | parseTimestamp(format=?pattern, field=stamp)".into(),
        parameters: Default::default(),
        context: Context::default(),
    };
    let unresolved = app::check(request.clone(), None);
    assert!(
        !unresolved
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_TIMESTAMP_ZONE_MISSING")
    );
    request
        .parameters
        .insert("pattern".into(), "yyyy-MM-dd".into());
    let resolved = app::check(request, None);
    assert_eq!(resolved.outcome, Outcome::Ready, "{resolved:?}");
    for pattern in [
        "seconds",
        "millis",
        "unixtime",
        "unixTimeMilliseconds",
        "nanos",
        "yyyy-MM-dd HH:mm:ss X",
        "yyyy-MM-dd HH:mm:ss x",
        "yyyy-MM-dd HH:mm:ss Z",
        "yyyy-MM-dd HH:mm:ss z",
        "yyyy-MM-dd HH:mm:ss VV",
        "yyyy-MM-dd HH:mm:ss O",
        "yyyy-MM-dd HH:mm:ss[XXX]",
    ] {
        ready(&format!(
            r#"select(stamp) | parseTimestamp("{pattern}", field=stamp)"#
        ));
    }
    for pattern in [
        "yyyy-MM-dd'T'HH:mm:ss'Z'",
        "MMM dd HH:mm:ss",
        "yyyy-MM-dd HH:mm:ss",
    ] {
        warns(
            &format!(r#"select(stamp) | parseTimestamp("{pattern}", field=stamp)"#),
            "CQL_TIMESTAMP_ZONE_MISSING",
            "@timezone",
        );
    }
}

#[test]
fn date_tokens_warn_with_a_complete_correction() {
    for (bad, fixed) in [
        ("yyyy-MM-dd hh:mm:ss", "yyyy-MM-dd HH:mm:ss"),
        ("M/d/y h:mm:ss", "M/d/y HH:mm:ss"),
        ("yyyy-MM-dd KK:mm:ss", "yyyy-MM-dd HH:mm:ss"),
        ("yyyy-MM-dd K:mm:ss", "yyyy-MM-dd HH:mm:ss"),
        ("yyyy-MM-dd kk:mm:ss", "yyyy-MM-dd HH:mm:ss"),
        ("yyyy-mm-dd", "yyyy-MM-dd"),
        ("dd/mm/yyyy", "dd/MM/yyyy"),
        ("yyyy-MM-dd HH:MM", "yyyy-MM-dd HH:mm"),
        ("yyyy-MM-dd HH:MM:ss", "yyyy-MM-dd HH:mm:ss"),
        ("yyyy-MM-dd HH:mm:SS", "yyyy-MM-dd HH:mm:ss"),
        ("yyyy-MM-dd HH:mm:S", "yyyy-MM-dd HH:mm:ss"),
        ("uuuu-MM-dd", "yyyy-MM-dd"),
        ("u-MM-dd", "yyyy-MM-dd"),
        ("HH:mm:ss", "yyyy-MM-dd HH:mm:ss"),
        ("yyyy-MM", "yyyy-MM-dd"),
        ("yyyy", "yyyy-MM-dd"),
        ("yyyy-dd", "yyyy-MM-dd"),
    ] {
        let query =
            |pattern| format!(r#"parseTimestamp("{pattern}", field=stamp, timezone="UTC")"#);
        warns(&query(bad), "CQL_TIME_FORMAT_LITERAL", fixed);
        ready(&query(fixed));
    }
    for pattern in [
        "yyyy-MM-dd hh:mm:ss a",
        "yyyy-MM-dd HH",
        "yyyy DDD HH:mm:ss",
        "yyyy-MM-DD",
        "MMM dd HH:mm:ss",
        "MMM [ ]d HH:mm:ss",
        "yy-MM-dd",
        "y LLL dd",
        "MMMM d, yyyy",
        "EEE, dd MMM yyyy HH:mm:ss",
        "yyyy-MM-dd'T'HH:mm:ss.SSSSSS",
        "yyyy-MM-dd'T'HH:mm:ss[.SSS]XXX",
        "yyyy-MM-dd 'hh HH:MM uuuu'",
    ] {
        ready(&format!(
            r#"parseTimestamp("{pattern}", field=stamp, timezone="UTC")"#
        ));
    }
    for pattern in [
        "micros",
        "microseconds",
        "yyyy-MM-ddTHH:mm:ss",
        "yyyy-MM-dd HH:mm:ss.sss",
        "yyyy-mmm-dd",
    ] {
        assert_eq!(
            check(&format!(r#"parseTimestamp("{pattern}", field=stamp)"#)).outcome,
            Outcome::Invalid
        );
    }
    assert_eq!(
        check(r#"parseTimestamp("yyyy-MM-dd", field=stamp, timezone="Paris")"#).outcome,
        Outcome::Invalid
    );
    for pattern in ["yyyy-MM-dd'T'HH:mm:ssZ", "yyyy-MM-dd'T'HH:mm:ss.SSSZ"] {
        let result = ready(&format!(r#"parseTimestamp("{pattern}", field=stamp)"#));
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_TIMESTAMP_OFFSET_PATTERN"
                    && d.severity == Severity::Info
                    && d.message.contains("X"))
        );
    }
}

#[test]
fn percent_time_conversion_follows_its_neighbors() {
    for (bad, fixed) in [
        ("%Y-%M-%d", "%Y-%m-%d"),
        ("%d/%M/%Y", "%d/%m/%Y"),
        ("%Y-%M", "%Y-%m"),
        ("%H:%m", "%H:%M"),
    ] {
        let query = |pattern| format!(r#"shown := formatTime("{pattern}", field=@timestamp)"#);
        warns(&query(bad), "CQL_TIME_FORMAT_LITERAL", fixed);
        ready(&query(fixed));
    }
    ready(r#"shown := formatTime("%H:%M %%m %y-%m", field=@timestamp)"#);
}

#[test]
fn replacement_groups_use_a_dollar_sign() {
    for bad in [
        r#"replace("(r)(s)", with="\\2\\1", field=label)"#,
        r#"replace("(r)", replacement="\1", field=label)"#,
    ] {
        warns(bad, "CQL_REPLACE_BACKSLASH_GROUP", r#"with="$"#);
    }
    for query in [
        r#"replace("(r)(s)", with="$2$1", field=label)"#,
        r#"replace("(r)", with="\\9", field=label)"#,
        r#"replace("(r)", with="\\$1", field=label)"#,
        r#"replace("(r)", with=?{replacement=owl}, field=label)"#,
    ] {
        ready(query);
    }
}

#[test]
fn regex_arguments_distinguish_flags_from_literal_paths() {
    for (bad, fixed, message) in [
        (
            r#"regex("/owl/i", field=label)"#,
            r#"regex("owl", field=label, flags="i")"#,
            r#"flags="i""#,
        ),
        (
            r#"regex("/owl/d", field=label)"#,
            r#"regex("owl", field=label, flags="d")"#,
            r#"flags="d""#,
        ),
        (
            r#"regex("/^owl/i", field=file.path)"#,
            r#"regex("^owl", field=file.path, flags="i")"#,
            r#"flags="i""#,
        ),
        (
            r#"replace("/^owl/i", with="bird", field=label)"#,
            r#"replace("^owl", with="bird", field=label, flags="i")"#,
            r#"flags="i""#,
        ),
        (
            r#"array:regex("codes[]", regex="/^owl/")"#,
            r#"array:regex("codes[]", regex="^owl")"#,
            r#"regex="^owl""#,
        ),
        (
            r#"splitString(label, by="/owl/i")"#,
            r#"splitString(label, by="(?i)owl")"#,
            "(?i)owl",
        ),
    ] {
        warns(bad, "CQL_PATTERN_AS_TEXT", message);
        ready(fixed);
    }
    for query in [
        r#"regex("/mnt/d", field=file.path)"#,
        r#"regex("/archive/d", field=filePath)"#,
        r#"regex("/edge/i", field=RemoteAddressIP4)"#,
        r#"regex("/mnt/d", field=label)"#,
        r#"regex("/tmp/", field=label)"#,
        r#"regex("/reports-.*/", field=request.url)"#,
        r#"regex("/user/(\S+)/pay", field=label)"#,
        r#"regex("/products/(.+) HTTP/", field=label)"#,
        r#"replace("/a/", with="bird", field=label)"#,
        r#"array:regex("codes[]", regex="/a/")"#,
    ] {
        let result = ready(query);
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_PATTERN_AS_TEXT"),
            "{query}: {result:?}"
        );
    }
}

#[test]
fn exact_array_membership_and_scalar_lists() {
    warns(
        r#"array:contains("codes[]", value="tag*")"#,
        "CQL_ARRAY_LITERAL_WILDCARD",
        r#"array:regex("codes[]", regex="^tag")"#,
    );
    warns(
        r#"in(letter, values="a,b")"#,
        "CQL_IN_COMMA_TEXT",
        r#"values=["a", "b"]"#,
    );
    let policy = ready(r#"array:contains("actions[]", value="storage:Read*")"#);
    assert!(
        policy
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_ARRAY_LITERAL_WILDCARD" && d.severity == Severity::Info)
    );
    for query in [
        r#"array:contains("codes[]", value="*")"#,
        r#"array:contains("codes[]", value="tag")"#,
        r#"array:regex("codes[]", regex="^tag")"#,
        r#"in(letter, values=["a", "b"])"#,
        r#"in(letter, values=["a,b"])"#,
        r#"in(letter, values="a, b")"#,
        r#"in(letter, values=["a*"])"#,
        r#"in("codes[0]", values=["a*"])"#,
        r#"wildcard("a*", field=letter)"#,
        r#"array:filter(array="codes[]", var="part", function={part="a*"})"#,
    ] {
        ready(query);
    }
}

#[test]
fn split_outputs_are_indexed_and_arrays_keep_working() {
    let split = r#"splitString(line, by=",", as=parts)"#;
    for later in [
        "groupBy(parts)",
        "parts=owl",
        "shown := parts",
        "table(parts)",
        "select(parts)",
        "sort(parts)",
        r#"format("%s", field=parts)"#,
        "drop(other) | groupBy(parts)",
        "case { parts=owl; * }",
    ] {
        warns(
            &format!("{split} | {later}"),
            "CQL_SPLIT_ARRAY_READ",
            "parts[0]",
        );
    }
    for query in [
        r#"parts := splitString(line, by=",") | groupBy(parts)"#,
        r#"splitString(line, by=",") | groupBy(_splitstring)"#,
    ] {
        warns(query, "CQL_SPLIT_ARRAY_READ", "index=0");
    }
    for later in [
        "groupBy(parts[0])",
        "concatArray(parts)",
        r#"array:length("parts[]")"#,
        r#"array:filter(array="parts[]", var="part", function={part=owl})"#,
        "split(parts) | parts=owl",
        "default(field=parts, value=owl) | groupBy(parts)",
        "parts := line | groupBy(parts)",
    ] {
        ready(&format!("{split} | {later}"));
    }
    ready(&format!(r#"parts=owl | {split} | groupBy(parts)"#));
    ready(r#"splitString(parts, by=",", as=parts) | groupBy(parts)"#);
    ready(r#"parts := splitString(line, by=",", index=0) | groupBy(parts)"#);
}

#[test]
fn fixed_members_and_unprefixed_json() {
    for (bad, good, hint) in [
        (
            "ipLocation(peer) | groupBy(peer.country_name)",
            "ipLocation(peer) | groupBy(peer.country)",
            "peer.country",
        ),
        (
            "asn(peer) | groupBy(peer.asn_org)",
            "asn(peer) | groupBy(peer.org)",
            "peer.org",
        ),
        (
            "parseUrl(link) | groupBy(link.domain)",
            "parseUrl(link) | groupBy(link.host)",
            "link.host",
        ),
        (
            "parseUri(link) | groupBy(link.hostname)",
            "parseUri(link) | groupBy(link.host)",
            "link.host",
        ),
        (
            "ipLocation(peer) | groupBy(peer.org)",
            "ipLocation(peer) | asn(peer) | groupBy(peer.org)",
            "asn(peer)",
        ),
        (
            "ipLocation(peer) | rename(peer.country, as=land) | groupBy(peer.country_name)",
            "ipLocation(peer) | rename(peer.country, as=land) | groupBy(land)",
            "Read land, peer.city",
        ),
    ] {
        warns(bad, "CQL_UNWRITTEN_MEMBER", hint);
        ready(good);
    }
    for query in [
        "parseJson(field=payload) | groupBy(payload.site)",
        r#"payload := "{\"payload\":{\"site\":\"owl\"}}" | parseJson(field=payload) | groupBy(payload.site)"#,
    ] {
        let result = ready(query);
        assert!(
            result.diagnostics.iter().any(|d| {
                d.code == "CQL_UNWRITTEN_MEMBER"
                    && d.severity == Severity::Info
                    && d.message.contains("if the JSON has that nested key")
            }),
            "{query}: {result:?}"
        );
    }
    warns(
        "ipLocation(peer, as=geo) | groupBy(geo.org)",
        "CQL_UNWRITTEN_MEMBER",
        "asn(peer, as=geo)",
    );
    for query in [
        "ipLocation(peer, as=geo) | asn(peer, as=geo) | groupBy([geo.city, geo.org])",
        "parseUri(link, prefix=parsed) | groupBy(parsed.host)",
        "link.domain=* | parseUrl(link) | groupBy(link.domain)",
        "parseUrl(link) | link.domain := site | groupBy(link.domain)",
        "payload.site=* | parseJson(field=payload) | groupBy(payload.site)",
        "parseJson(field=payload, prefix=\"payload.\") | groupBy(payload.site)",
        "parseJson(field=payload) | groupBy(site)",
    ] {
        ready(query);
    }
}

#[test]
fn maskless_addresses_distinguish_a_host_from_a_possible_network() {
    warns(
        r#"cidr(peer, subnet="198.51.100.0")"#,
        "CQL_CIDR_PREFIX_MISSING",
        "198.51.100.0/32",
    );
    ready(r#"cidr(peer, subnet="198.51.100.0/24")"#);
    ready(r#"cidr(peer, subnet="198.51.100.0/32")"#);
    for address in ["198.51.100.9", "2001:db8::1", "0.0.0.0"] {
        let result = ready(&format!(r#"cidr(peer, subnet="{address}")"#));
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_CIDR_PREFIX_MISSING" && d.severity == Severity::Info)
        );
    }
}

#[test]
fn generated_calls_get_the_same_argument_warning() {
    let result = app::generate(
        serde_json::from_value(json!({
            "schema_version": 1,
            "input": {
                "mode": "plan",
                "plan": {
                    "source": {},
                    "steps": [{
                        "op": "call",
                        "function": "replace",
                        "args": [
                            {"name": "regex", "value": {"kind": "literal", "value": "(owl)"}},
                            {"name": "with", "value": {"kind": "literal", "value": "\\1"}},
                            {"name": "field", "value": {"kind": "field", "name": "label"}}
                        ]
                    }]
                }
            }
        }))
        .unwrap(),
        None,
    );
    assert_eq!(result.outcome, Outcome::NeedsFix, "{result:?}");
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_REPLACE_BACKSLASH_GROUP" && d.message.contains(r#"with="$1""#))
    );
}

use cqlmatic::{
    app,
    contracts::*,
    environment::{Pack, PackData},
};
use serde_json::json;

fn check_with(query: &str, pack: Option<&Pack>, require_observed: bool) -> Analysis {
    app::check(
        CheckRequest {
            parameters: Default::default(),
            schema_version: 1,
            id: None,
            query: query.into(),
            context: Context {
                require_observed,
                ..Context::default()
            },
        },
        pack,
    )
}

fn check(query: &str) -> Analysis {
    check_with(query, None, false)
}

/// A map with one source, `#type=synthetic`, that lists `user` and `src_ip`.
fn pack() -> Pack {
    pack_with_values(Vec::new())
}

fn pack_with_values(values: Vec<serde_json::Value>) -> Pack {
    let source_id = cqlmatic::discovery::source_id(&Scope {
        type_: Some("synthetic".into()),
        ..Scope::default()
    });
    Pack::new(
        EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "0".repeat(32),
            view: "synthetic-view".into(),
        },
        "2026-01-01T00:00:00Z".into(),
        PackData {
            sources: vec![
                json!({"id": source_id, "kind": "source", "name": "synthetic",
                "inventory_status": "observed-only", "selectors": {"type": "synthetic"},
                "evidence": {"observed": true}, "provenance_ids": ["prov:synthetic"]}),
            ],
            fields: vec![
                json!({"id": "env:field:synthetic:user", "source_id": source_id,
                "path": "user", "data_type": "string", "is_tag": false,
                "evidence_kind": "observed", "coverage": {"observed": true},
                "provenance_ids": ["prov:synthetic"]}),
                json!({"id": "env:field:synthetic:src_ip", "source_id": source_id,
                "path": "src_ip", "data_type": "string", "is_tag": false,
                "evidence_kind": "observed", "coverage": {"observed": true},
                "provenance_ids": ["prov:synthetic"]}),
                json!({"id": "env:field:synthetic:TRUE", "source_id": source_id,
                "path": "TRUE", "data_type": "boolean", "is_tag": false,
                "evidence_kind": "observed", "coverage": {"observed": true},
                "provenance_ids": ["prov:synthetic"]}),
            ],
            values,
            provenance: vec![json!({"id": "prov:synthetic", "source_type": "ngsiem-api",
                "canonical_source": "Synthetic measurement",
                "retrieved_at": "2026-01-01T00:00:00Z", "redaction_status": "none",
                "coverage_status": "complete"})],
            ..PackData::default()
        },
    )
    .unwrap()
}

/// Correct searches whose values or words resemble another query language.
#[test]
fn ordinary_searches_stay_ready() {
    for query in [
        // The field stores networks, or the value is not a network of single addresses.
        r#"eventName=AuthorizeSecurityGroupIngress cidrIp="0.0.0.0/0""#,
        r#"requestParameters.cidrIp="0.0.0.0/0""#,
        r#"in(requestParameters.cidrIp, values=["0.0.0.0/0", "::/0"])"#,
        r#"cidrIpv6="2001:db8::/32""#,
        r#"cidr_block="10.0.0.0/8""#,
        r#"network.cidr="10.0.0.0/8""#,
        r#"subnet="10.0.0.0/8""#,
        "subnet=10.1.0.0/16",
        r#"rule.source="0.0.0.0/0""#,
        r#"source.network="10.0.0.0/8""#,
        r#"route_prefix="10.0.0.0/8""#,
        r#"ip_range="10.0.0.0/8""#,
        r#"ipRanges.ip="10.0.0.0/8""#,
        r#"address="192.168.1.10/24""#,
        r#"src_ip="0.0.0.0/0""#,
        r#"in(src_ip, values=["0.0.0.0/0", "10.0.0.0/8"])"#,
        r#"net := format("%s/16", field=[prefix]) | net="10.1.0.0/16""#,
        r#"src_ip := format("%s/16", field=[prefix]) | src_ip="10.1.0.0/16""#,
        r#"message=/from (?<src_ip>\S+)/ | src_ip="10.1.0.0/16""#,
        r#"regex("from (?<src_ip>\\S+)", field=message) | src_ip="10.1.0.0/16""#,
        r#"rename(field=prefix, as=src_ip) | src_ip="10.1.0.0/16""#,
        // Directories and routes.
        r#"process.working_directory="/mnt/d""#,
        r#"MountPoint="/mnt/d""#,
        r#"cwd="/home/g""#,
        r#"file.directory="/home/d""#,
        r#"url.original="/login/i""#,
        r#"url="/$metadata/""#,
        r#"url.path="/$batch/""#,
        r#"url.path="/(admin)/""#,
        r#"http.route="/[locale]/""#,
        r#"Parameters="/c+/""#,
        // Percent signs that belong to the text.
        r#"url like "%2e%2e%2f""#,
        r#"url like "%2e%2e%""#,
        r#"url like "%c0%af""#,
        r#"uri like "%00""#,
        r#"CommandLine like "%APPDATA%\\Microsoft""#,
        r#"CommandLine like "echo %USERNAME%""#,
        r#"CommandLine like "%PROCESSOR_ARCHITECTURE%""#,
        r#"CommandLine like "%SystemRoot%""#,
        r#"CommandLine like "%windir%\\system32""#,
        r#"CommandLine like "%ProgramFiles(x86)%""#,
        r#"CommandLine like "%COMSPEC:~0,1%""#,
        // Words of a message.
        "java.lang.NullPointerException reference is null",
        "directory is not empty",
        "queue is empty",
        "queue is empty or severity=high",
        "certificate is not null",
        "file not exists",
        r#""user.name is null""#,
        // A lookup column replaces the field, and split() can return no event.
        r#"a=x | match(file="f.csv", field=k, include=[a]) | a=y"#,
        "case { split(field=a); b=1 }",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }
}

#[test]
fn network_and_regex_text_warn_unless_the_map_observed_that_form() {
    for (query, hint) in [
        (
            "src_ip = 10.0.0.0/8",
            r#"cidr(src_ip, subnet="10.0.0.0/8")"#,
        ),
        (
            "src_ip != 2001:db8::/32",
            r#"not cidr(src_ip, subnet="2001:db8::/32")"#,
        ),
        (
            "SRC_IP=192.0.2.7/32",
            r#"cidr(SRC_IP, subnet="192.0.2.7/32")"#,
        ),
        ("source.ip=10.0.0.0/8", "cidr(source.ip, "),
        ("groupBy(src_ip) | src_ip=10.0.0.0/8", "cidr(src_ip, "),
        ("RemoteAddressIP4=10.0.0.0/8", "cidr(RemoteAddressIP4, "),
        ("aip=10.0.0.0/8", "cidr(aip, "),
        ("clientIP=10.0.0.0/8", "cidr(clientIP, "),
        ("ip_address=10.0.0.0/8", "cidr(ip_address, "),
        ("sourceIPAddress=10.0.0.0/8", "cidr(sourceIPAddress, "),
        ("src_addr=10.0.0.0/8", "cidr(src_addr, "),
        ("clientIPv6=2001:db8::/32", "cidr(clientIPv6, "),
        (
            r#"in(src_ip, values=["10.0.0.0/8", "192.168.0.0/16"])"#,
            r#"cidr(src_ip, subnet=["10.0.0.0/8", "192.168.0.0/16"])"#,
        ),
        (
            r#"in(src_ip, values=["192.0.2.7", "10.0.0.0/8", "2001:db8::7"])"#,
            r#"cidr(src_ip, subnet=["192.0.2.7/32", "10.0.0.0/8", "2001:db8::7/128"])"#,
        ),
        (
            r#"!in(src_ip, values=["10.0.0.0/8"])"#,
            r#"not cidr(src_ip, subnet="10.0.0.0/8")"#,
        ),
        (r#"FileName = "/^cmd/i""#, "FileName=/^cmd/i"),
        (r#"url.path = "/^cmd/i""#, "url.path=/^cmd/i"),
        (r#"FileName != "/^cmd$/""#, "FileName!=/^cmd$/"),
        (r#"FileName = "/cmd$/""#, "FileName=/cmd$/"),
        (r#"FileName = "/\\d+/""#, r"FileName=/\d+/"),
        (r#"FileName = "/v[0-9]/""#, "FileName=/v[0-9]/"),
        (
            r#"CommandLine = "/.*powershell.+/""#,
            "CommandLine=/.*powershell.+/",
        ),
        (
            r#"CommandLine = "/(cmd|powershell)/i""#,
            "CommandLine=/(cmd|powershell)/i",
        ),
        (
            r#"cmd := lower(CommandLine) | cmd = "/^powershell/""#,
            "cmd=/^powershell/",
        ),
        (r#"in(FileName, values=["/^cmd/i"])"#, "FileName=/^cmd/i"),
        (r#"in(FileName, values="/^cmd/i")"#, "FileName=/^cmd/i"),
        // The other values of a list stay in the suggested form.
        (
            r#"in(FileName, values=["a.exe", "/^cmd/i", "b*"])"#,
            r#"use (FileName="a.exe" or FileName=/^cmd/i or FileName="b*")."#,
        ),
        (
            r#"!in(FileName, values=["/^cmd/i", "a.exe"])"#,
            r#"use FileName!=/^cmd/i FileName!="a.exe"."#,
        ),
        (
            r#"in(src_ip, values=["10.0.0.0/8", "unknown", "192.0.2.7"])"#,
            r#"case { cidr(src_ip, subnet=["10.0.0.0/8", "192.0.2.7/32"]); src_ip="unknown" }"#,
        ),
        (
            r#"!in(src_ip, values=["10.0.0.0/8", "unknown"])"#,
            r#"use the stages not cidr(src_ip, subnet="10.0.0.0/8") | src_ip!="unknown"."#,
        ),
        (
            r#"in(src_ip, values=["/^10[.]/", "10.0.0.0/8"])"#,
            r#"use the stage case { cidr(src_ip, subnet="10.0.0.0/8"); src_ip=/^10[.]/ }."#,
        ),
        (
            r#"in(flag, values=[true, -5, "/^x/"])"#,
            r#"use (flag="true" or flag="-5" or flag=/^x/)."#,
        ),
        // A list that ignores case still does so in the suggested form.
        (
            r#"in(FileName, values=["/^cmd/", "a.exe", "/^pw/i", "b*"], ignoreCase=true)"#,
            r#"use the stage case { in(FileName, values=["a.exe", "b*"], ignoreCase=true); FileName=/^cmd/i; FileName=/^pw/i }."#,
        ),
        (
            r#"!in(FileName, values=["/^cmd/i", "a.exe"], ignoreCase=true)"#,
            r#"use the stages not in(FileName, values=["a.exe"], ignoreCase=true) | FileName!=/^cmd/i."#,
        ),
        (
            r#"in(FileName, values=["/^cmd/", "/^pw/i"], ignoreCase=true)"#,
            "use (FileName=/^cmd/i or FileName=/^pw/i).",
        ),
        (
            r#"in(src_ip, values=["10.0.0.0/8", "unknown"], ignoreCase=true)"#,
            r#"use the stage case { cidr(src_ip, subnet="10.0.0.0/8"); in(src_ip, values=["unknown"], ignoreCase=true) }"#,
        ),
        (
            r#"!in(src_ip, values=["10.0.0.0/8", "unknown"], ignoreCase=true)"#,
            r#"use the stages not cidr(src_ip, subnet="10.0.0.0/8") | not in(src_ip, values=["unknown"], ignoreCase=true)."#,
        ),
    ] {
        let result = check(query);
        assert_eq!(
            result.validation.status,
            Acceptance::Accepted,
            "{query}: {result:?}"
        );
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        let message = &result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_PATTERN_AS_TEXT")
            .unwrap_or_else(|| panic!("{query}: {result:?}"))
            .message;
        assert!(message.contains(hint), "{query}: {message}");
        assert_eq!(
            message.contains("right when the field stores networks"),
            hint.contains("cidr("),
            "{query}: {message}"
        );
        let (_, form) = message.split_once(", use ").unwrap();
        let form = form
            .trim_start_matches("the stages ")
            .trim_start_matches("the stage ");
        let form = form.split_once(". The text").map_or(form, |(form, _)| form);
        let form = check(form.trim_end_matches('.'));
        assert_eq!(form.outcome, Outcome::Ready, "{query}: {message}");
    }
    // No form can be written before the parameter has a value.
    let open = check(r#"in(FileName, values=["/^cmd/i", ?name])"#);
    assert!(
        !warning_codes(&open).contains(&"CQL_PATTERN_AS_TEXT"),
        "{open:?}"
    );
    for query in [
        "src_ip=10.*",
        "src_ip=10.0.0.0/48",
        "srcip=10.0.0.0/8",
        "FileName=/^cmd/i",
        r#"FileName="/cmd|powershell/i""#,
        r#"url="/index/""#,
        r#"url="/index.json/""#,
        r#"url="/api/v1/""#,
        r#"url.path="/x/i""#,
        r#"class="/ExampleClass/""#,
        r#"cidr(src_ip, subnet="10.0.0.0/8")"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }

    const NETWORK: &str = "#type=synthetic | src_ip=10.0.0.0/8";
    let sample = |value: &str| {
        json!({
            "id": "env:value:synthetic:one", "field_id": "env:field:synthetic:src_ip",
            "value_kind": "sample", "value": value, "vocabulary": "sampled",
            "evidence_kind": "observed", "provenance_ids": ["prov:synthetic"]
        })
    };
    let warns = |query: &str, pack: &Pack| {
        warning_codes(&check_with(query, Some(pack), false)).contains(&"CQL_PATTERN_AS_TEXT")
    };
    for value in ["192.168.0.0/16", "192.168.1.10/24", "0.0.0.0/0"] {
        let pack = pack_with_values(vec![sample(value)]);
        let result = check_with(NETWORK, Some(&pack), false);
        assert_eq!(result.outcome, Outcome::Ready, "{value}: {result:?}");
        assert!(warns(r#"#type=synthetic | src_ip="/^cmd/i""#, &pack));
        assert!(warns("source.ip=10.0.0.0/8", &pack));
    }
    let bare_regex = r#"#type=synthetic | src_ip="^owl""#;
    assert!(warns(
        bare_regex,
        &pack_with_values(vec![sample("192.0.2.7")])
    ));
    assert!(!warns(bare_regex, &pack_with_values(vec![sample("^hawk")])));
    // Only a value that was measured as it stands shows how the field stores it.
    assert!(warns(NETWORK, &pack_with_values(vec![sample("192.0.2.7")])));
    for (key, value) in [
        ("sanitized", json!(true)),
        ("evidence_kind", json!("documented")),
    ] {
        let mut record = sample("192.168.0.0/16");
        record[key] = value;
        assert!(warns(NETWORK, &pack_with_values(vec![record])), "{key}");
    }
    // A map of another environment says nothing about this one.
    let pack = pack_with_values(vec![sample("192.168.0.0/16")]);
    let mut environment = pack.environment.clone();
    environment.view = "another-view".into();
    let result = app::check(
        CheckRequest {
            parameters: Default::default(),
            schema_version: 1,
            id: None,
            query: NETWORK.into(),
            context: Context {
                environment: Some(environment),
                ..Context::default()
            },
        },
        Some(&pack),
    );
    assert!(
        warning_codes(&result).contains(&"CQL_PATTERN_AS_TEXT"),
        "{result:?}"
    );
}

/// A sample of another source does not show how the field of the searched source stores networks.
#[test]
fn a_pattern_sample_counts_for_the_sources_the_query_can_select() {
    let Pack {
        environment,
        created_at,
        mut data,
        ..
    } = pack();
    let id = cqlmatic::discovery::source_id(&Scope {
        type_: Some("routes".into()),
        ..Scope::default()
    });
    let mut source = data.sources[0].clone();
    source["id"] = json!(id);
    source["name"] = json!("routes");
    source["selectors"] = json!({"type": "routes"});
    data.sources.push(source);
    let mut field = data.fields[1].clone();
    field["id"] = json!("env:field:routes:src_ip");
    field["source_id"] = json!(id);
    data.fields.push(field);
    data.values.push(json!({
        "id": "env:value:routes:one", "field_id": "env:field:routes:src_ip",
        "value_kind": "sample", "value": "192.168.0.0/16", "vocabulary": "sampled",
        "evidence_kind": "observed", "provenance_ids": ["prov:synthetic"]
    }));
    let pack = Pack::new(environment, created_at, data).unwrap();
    for (query, warns) in [
        ("#type=synthetic | src_ip=10.0.0.0/8", true),
        (
            "defineTable(query={#type=routes}, name=\"t\", include=[user]) | #type=synthetic | src_ip=10.0.0.0/8",
            true,
        ),
        ("#type=routes | src_ip=10.0.0.0/8", false),
        ("src_ip=10.0.0.0/8", false),
        ("#type=synthetic OR #type=routes | src_ip=10.0.0.0/8", false),
        (
            "#type=synthetic | join({#type=routes | src_ip=10.0.0.0/8}, field=user)",
            false,
        ),
    ] {
        let result = check_with(query, Some(&pack), false);
        assert_eq!(
            warning_codes(&result).contains(&"CQL_PATTERN_AS_TEXT"),
            warns,
            "{query}: {result:?}"
        );
    }
}

/// One query with each blocking warning, and the same query fixed. The last two need the map.
const CASES: &[(&str, &str, &str)] = &[
    (
        "CQL_DROPPED_FIELD",
        "kind=a | select([user]) | host=*",
        "kind=a | select([user, host]) | host=*",
    ),
    (
        "CQL_ARRAY_NO_OUTPUT",
        r#"objectArray:eval("samples[]", asArray="picked[]", var=x, function={x.label=main})"#,
        r#"objectArray:eval("samples[]", asArray="picked[]", var=x, function={x.label=main | picked:=x.label})"#,
    ),
    (
        "CQL_ARRAY_OLD_ELEMENTS",
        r#"array:eval("samples[]", function={samples!=main})"#,
        r#"array:filter("samples[]", function={samples!=main})"#,
    ),
    (
        "CQL_ARRAY_OUTPUT",
        r#"splitString(label, by=",", as="parts[]")"#,
        r#"splitString(label, by=",", as=parts)"#,
    ),
    (
        "CQL_WHERE_CLAUSE_FIELD",
        "selfJoinFilter(sensor, where=[{label:=lower(sample)}]) | label=*",
        "selfJoinFilter(sensor, where=[{label:=lower(sample)}], prefilter=true) | label=*",
    ),
    (
        "CQL_TEXT_ARITHMETIC",
        r#"full := user + "@" + domain"#,
        r#"full := format("%s@%s", field=[user, domain])"#,
    ),
    ("CQL_TRUTH_OPERAND", "test(!a == 5)", "test(a != 5)"),
    ("CQL_TEXT_ORDER", r#"test(s < "b")"#, r#"test(s == "b")"#),
    ("CQL_MODULO_SPACING", "x := count%2", "x := count % 2"),
    ("CQL_OPERATOR_SPACING", "x := -1*b", "x := -1 * b"),
    (
        "CQL_CONSTANT_TEST",
        r#"test("user" == "bob")"#,
        r#"test(user == "bob")"#,
    ),
    (
        "CQL_COALESCE_TEXT",
        r#"x := coalesce(["primary", secondary])"#,
        "x := coalesce([primary, secondary])",
    ),
    (
        "CQL_SPLIT_SEPARATOR",
        r#"splitString(ip, by=".", index=0)"#,
        r#"splitString(ip, by="[.]", index=0)"#,
    ),
    (
        "CQL_TIMESTAMP_SECONDS",
        "@timestamp > 1735084800",
        "@timestamp > 1735084800000",
    ),
    (
        "CQL_SENSOR_TIME_UNITS",
        "test(LogonTime > start())",
        "test(LogonTime * 1000 > start())",
    ),
    (
        "CQL_FUTURE_TIME",
        "kind=a | join({kind=b}, field=user, start=2d, end=-1d) | count()",
        "kind=a | join({kind=b}, field=user, start=2d, end=1d) | count()",
    ),
    (
        "CQL_UNUSED_LOWER",
        "lower(user) | groupBy(user, limit=max)",
        "user := lower(user) | groupBy(user, limit=max)",
    ),
    (
        "CQL_UNUSED_TRANSFORM",
        "text:trim(label) | groupBy(label, limit=max)",
        "text:trim(label) | groupBy(_trim, limit=max)",
    ),
    (
        "CQL_PARSEINT_RADIX",
        "parseInt(port)",
        "parseInt(port, radix=10)",
    ),
    (
        "CQL_TEXT_AGGREGATE",
        "formatDuration(elapsed) | avg(elapsed)",
        "avg(elapsed)",
    ),
    (
        "CQL_DISTANCE_CAP",
        r#"text:editDistance(label,reference="test",maxDistance=2) | _distance<=2"#,
        r#"text:editDistance(label,reference="test",maxDistance=3) | _distance<=2"#,
    ),
    (
        "CQL_DYNAMIC_FIELD_TARGET",
        "setField(target=dest, value=label)",
        r#"setField(target="dest", value=label)"#,
    ),
    (
        "CQL_DEFAULT_OUTPUT",
        "base64Decode(payload) | _decoded=*",
        "base64Decode(payload) | _base64Decode=*",
    ),
    (
        "CQL_ARGUMENT_RANGE",
        r#"text:positionOf(label,character="x",occurrence=0)"#,
        r#"text:positionOf(label,character="x",occurrence=1)"#,
    ),
    (
        "CQL_UNEXPORTED_FIELD",
        "correlate(first: { kind=a }, second: { kind=b | select([@id]) | user <=> first.user }, within=5m)",
        "correlate(first: { kind=a }, second: { kind=b | select([@id, user]) | user <=> first.user }, within=5m)",
    ),
    (
        "CQL_SORT_HEAD",
        "kind=a | sort(score) | head(3)",
        "kind=a | sort(score, limit=3)",
    ),
    (
        "CQL_TOP_REST_LABEL",
        "top(account, rest=false)",
        "top(account, rest=other)",
    ),
    (
        "CQL_DEFAULT_ROW_LIMIT",
        "kind=a | sort(score) | count()",
        "kind=a | sort(score, limit=max) | count()",
    ),
    (
        "CQL_TAIL_WITHOUT_TIMESTAMP",
        "kind=a | drop(@timestamp) | select([user]) | tail(5)",
        "kind=a | select([user]) | tail(5)",
    ),
    (
        "CQL_JOIN_MAX",
        "kind=dns | dns_ts := @timestamp | join({kind=conn | conn_ts := @timestamp}, field=src, include=[conn_ts]) | test(conn_ts >= dns_ts)",
        "kind=dns | dns_ts := @timestamp | join({kind=conn | conn_ts := @timestamp}, field=src, include=[conn_ts], max=10) | test(conn_ts >= dns_ts)",
    ),
    (
        "CQL_MATCH_NROWS",
        r#"defineTable(name="events_b", query={kind=b | seen_at := @timestamp}, include=[key, seen_at]) | kind=a | match(table="events_b", field=key, column=key, include=[seen_at], strict=true) | test(seen_at >= @timestamp)"#,
        r#"defineTable(name="events_b", query={kind=b | seen_at := @timestamp}, include=[key, seen_at]) | kind=a | match(table="events_b", field=key, column=key, include=[seen_at], strict=true, nrows=10) | test(seen_at >= @timestamp)"#,
    ),
    (
        "CQL_CORRELATION_SEQUENCE_BY",
        "correlate(first: { kind=a } include: [user], second: { kind=b | user <=> first.user }, sequence=true, sequenceBy=user, within=5m)",
        "correlate(first: { kind=a } include: [user], second: { kind=b | user <=> first.user }, sequence=true, within=5m)",
    ),
    (
        "CQL_TIME_BUCKET_SERIES_LIMIT",
        "kind=conn | timeChart(series=src, span=1h, function=count()) | _count > 4",
        "kind=conn | timeChart(series=src, span=1h, limit=500, function=count()) | _count > 4",
    ),
    (
        "CQL_TIME_BUCKET_SPAN_CHANGED",
        "timeChart(span=1m) | count()",
        "timeChart(span=3m) | count()",
    ),
    (
        "CQL_ALIAS_COLLISION",
        "stats([count(as=n), sum(points, as=n)])",
        "stats([count(as=n), sum(points, as=total)])",
    ),
    (
        "CQL_PAIRED_ROWS",
        "kind=conn | [top(src), top(dst)]",
        "kind=conn | [top(src), collect(dst)]",
    ),
    (
        "CQL_REGEX_PATH_ESCAPE",
        r"ImageFileName=/C:\Windows\system32/",
        r"ImageFileName=/C:\\Windows\\system32/",
    ),
    (
        "CQL_REGEX_POSIX_CLASS",
        r"sample=/key[[:digit:]]/",
        r"sample=/key\d/",
    ),
    (
        "CQL_REGEX_CAPTURE_TEXT",
        r#"regex("(?:<shade>blue)", field=sample, strict=true) | table([shade])"#,
        r#"regex("(?<shade>blue)", field=sample, strict=true) | table([shade])"#,
    ),
    (
        "CQL_REGEX_REPETITION_BOUNDS",
        r"sample=/x{4,2}/",
        r"sample=/x{2,4}/",
    ),
    (
        "CQL_REGEX_CAPTURE_COMPATIBILITY",
        r"sample=/(?<=red-)(?<shade>blue)/",
        r"sample=/red-(?<shade>blue)/",
    ),
    (
        "CQL_STRING_ESCAPE_CONTROL",
        r#"path="C:\temp""#,
        r#"path="C:\\temp""#,
    ),
    ("CQL_UNARY_PLUS", "x := +score", "x := score"),
    ("CQL_NEGATION_NO_EFFECT", "!lower(user)", "lower(user)"),
    (
        "CQL_SOURCE_DISCARDS_INPUT",
        r#"kind=a | createEvents(["x=1"])"#,
        r#"createEvents(["x=1"])"#,
    ),
    (
        "CQL_SYNTHETIC_FIELD_BEFORE_PARSE",
        r#"createEvents(["user=a"]) | user=a"#,
        r#"createEvents(["user=a"]) | kvParse() | user=a"#,
    ),
    (
        "CQL_SQL_STATEMENT",
        "SELECT user FROM demo",
        "select([user])",
    ),
    (
        "CQL_FIELD_EXISTS_TEXT",
        "#repo=alpha_repo #event_simpleName=Logon UserName exists",
        "#repo=alpha_repo #event_simpleName=Logon UserName=*",
    ),
    (
        "CQL_OPERATOR_TEXT",
        r#"UserName contains "adm""#,
        r#"UserName="*adm*""#,
    ),
    (
        "CQL_COMMENT_TEXT",
        "fruit=pear # count ripe fruit\n| count()",
        "fruit=pear // count ripe fruit\n| count()",
    ),
    (
        "CQL_CASE_FALLBACK",
        "case { fruit=pear; otherwise | grade := 2 }",
        "case { fruit=pear; * | grade := 2 }",
    ),
    ("CQL_NULL_TEXT", "user.name is null", "not user.name=*"),
    (
        "CQL_EXPRESSION_UNIT",
        "retention := 4h",
        r#"retention := duration("4h")"#,
    ),
    (
        "CQL_TIME_FORMAT_LITERAL",
        r#"stamp := formatTime("yyyy/MM/dd", field=@timestamp)"#,
        r#"stamp := formatTime("%Y/%m/%d", field=@timestamp)"#,
    ),
    (
        "CQL_TIMESTAMP_ZONE_OVERRIDE",
        r#"parseTimestamp("yyyy-MM-dd HH:mm:ssXXX", field=stamp, timezone="Europe/Paris")"#,
        r#"parseTimestamp("yyyy-MM-dd HH:mm:ssXXX", field=stamp)"#,
    ),
    (
        "CQL_SUBSTRING_POSITION",
        "last := text:substring(name, begin=-3)",
        "last := text:substring(name, begin=text:length(name) - 3)",
    ),
    (
        "CQL_UNIT_PREFIX",
        "unit:convert(size, from=B, to=KB)",
        "unit:convert(size, from=B, to=kB)",
    ),
    (
        "CQL_PREFIX_DOT",
        r#"kvParse(note, as="kv.")"#,
        r#"kvParse(note, as="kv")"#,
    ),
    (
        "CQL_PERCENTILE_FRACTION",
        "percentile(wait, percentiles=[0.5, 0.95])",
        "percentile(wait, percentiles=[50, 95])",
    ),
    (
        "CQL_CHART_UNIT",
        r#"timeChart(function=avg(wait), unit="ms")"#,
        "timeChart(function=avg(wait))",
    ),
    (
        "CQL_FIELD_LITERAL",
        r#"parseTimestamp("yyyy-MM-dd", field="2031-04-19")"#,
        r#"received := "2031-04-19" | parseTimestamp("yyyy-MM-dd", field=received)"#,
    ),
    ("CQL_REVERSED_FILTER", "502 = replyCode", "replyCode = 502"),
    ("CQL_STAR_FIELD", "count(*)", "count()"),
    ("CQL_EMPTY_GROUP_KEYS", "groupBy([])", "count()"),
    (
        "CQL_FILTER_CONTRADICTION",
        "a=x a=y",
        r#"in(a, values=["x","y"])"#,
    ),
    ("CQL_FILTER_NO_EFFECT", "a!=x OR a!=y", "a!=x a!=y"),
    (
        "CQL_OR_NO_EFFECT",
        "hue=x mark=y or hue=z",
        "(hue=x mark=y) or (hue=z)",
    ),
    (
        "CQL_WEEKDAY_NAME",
        r#"time:dayOfWeek(as=day) | in(day, values=["Saturday", "Sunday"])"#,
        "time:dayOfWeek(as=day) | in(day, values=[6, 7])",
    ),
    (
        "CQL_TEXT_NEVER_WRITTEN",
        r#"hour := formatTime("%H", field=@timestamp) | hour = 9"#,
        r#"hour := formatTime("%H", field=@timestamp) | hour = "09""#,
    ),
    (
        "CQL_UNREACHABLE_BRANCH",
        "case { *; a=x }",
        "case { a=x; * }",
    ),
    (
        "CQL_PATTERN_AS_TEXT",
        "src_ip = 10.0.0.0/8",
        r#"cidr(src_ip, subnet="10.0.0.0/8")"#,
    ),
    (
        "CQL_FIELD_COMPARE_LITERAL",
        r#"createEvents(["a=1 b=1","a=1 b=2","c=3"]) | kvParse() | a = b"#,
        r#"createEvents(["a=1 b=1","a=1 b=2","c=3"]) | kvParse() | test(a == b)"#,
    ),
    (
        "CQL_FILTER_GLUED_TEXT",
        r#"UserName="admin"i"#,
        r#"UserName="admin" i"#,
    ),
    (
        "CQL_BARE_FUNCTION_NAME",
        "kind=a | count",
        "kind=a | count()",
    ),
    (
        "CQL_UNNAMED_LIST_OPTION",
        "top(account, 10)",
        "top(account, limit=10)",
    ),
    (
        "CQL_CONCAT_SEPARATOR",
        "concat([account, \"-\", region])",
        "_concat := format(\"%s-%s\", field=[account, region])",
    ),
    (
        "CQL_BARE_COMMAND_WORD",
        "kind=a | limit 20",
        "kind=a | head(20)",
    ),
    (
        "CQL_FOREIGN_STEP",
        "kind=a | fillnull value=0",
        "kind=a | default(field=[cost, tax], value=0)",
    ),
    ("CQL_EMPTY_STAGE", "|", "*"),
    (
        "CQL_UNMAPPED_FIELD",
        "#type=synthetic | made_up=*",
        "#type=synthetic | user=*",
    ),
    (
        "CQL_UNMAPPED_SOURCE",
        "#type=unmapped | count()",
        "#type=synthetic | count()",
    ),
    (
        "CQL_TIMESTAMP_ZONE_MISSING",
        r#"createEvents(["2032-05-08"]) | parseTimestamp("yyyy-MM-dd", field=@rawstring)"#,
        r#"createEvents(["2032-05-08"]) | parseTimestamp("yyyy-MM-dd", field=@rawstring, timezone="UTC")"#,
    ),
    (
        "CQL_REPLACE_BACKSLASH_GROUP",
        r#"replace("(a)", with="\1", field=label)"#,
        r#"replace("(a)", with="$1", field=label)"#,
    ),
    (
        "CQL_ARRAY_LITERAL_WILDCARD",
        r#"array:contains("codes[]", value="abc*")"#,
        r#"array:regex("codes[]", regex="^abc")"#,
    ),
    (
        "CQL_IN_COMMA_TEXT",
        r#"in(label, values="owl,newt")"#,
        r#"in(label, values=["owl", "newt"])"#,
    ),
    (
        "CQL_SPLIT_ARRAY_READ",
        r#"splitString(line, by=",", as=parts) | groupBy(parts)"#,
        r#"splitString(line, by=",", index=0, as=parts) | groupBy(parts)"#,
    ),
    (
        "CQL_UNWRITTEN_MEMBER",
        "parseUrl(link) | groupBy(link.domain)",
        "parseUrl(link) | groupBy(link.host)",
    ),
    (
        "CQL_CIDR_PREFIX_MISSING",
        r#"cidr(address, subnet="192.0.2.0")"#,
        r#"cidr(address, subnet="192.0.2.0/24")"#,
    ),
    (
        "CQL_EXPRESSION_WILDCARD",
        r#"text:startsWith(label, substring="owl*")"#,
        r#"text:startsWith(label, substring="owl")"#,
    ),
];

fn checked(code: &str, query: &str) -> Analysis {
    if code == "CQL_TIME_BUCKET_SPAN_CHANGED" {
        return app::check_guard_with_window(
            CheckRequest {
                schema_version: 1,
                id: None,
                query: query.into(),
                parameters: Default::default(),
                context: Context::default(),
            },
            None,
            None,
            Some(("3d", Some("now"))),
        );
    }
    let mapped = code.starts_with("CQL_UNMAPPED_").then(pack);
    check_with(query, mapped.as_ref(), false)
}

fn warning_codes(result: &Analysis) -> Vec<&str> {
    result
        .diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Warning)
        .map(|d| d.code.as_str())
        .collect()
}

#[test]
fn every_blocking_code_needs_a_fix_until_fixed_or_accepted() {
    let covered: Vec<_> = CASES.iter().map(|(code, _, _)| *code).collect();
    let expected: Vec<_> = app::BLOCKING_DEFECT_CODES
        .iter()
        .copied()
        .filter(|code| *code != "CQL_INVALID_ACCEPT")
        .collect();
    assert_eq!(covered, expected);
    // Every percentile() also reports that its results are estimates.
    let others = |result: &Analysis| {
        warning_codes(result)
            .into_iter()
            .filter(|code| *code != "CQL_APPROXIMATE_PERCENTILE")
            .count()
    };
    for (code, bad, fixed) in CASES {
        let result = checked(code, bad);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{bad}: {result:?}");
        assert!(warning_codes(&result).contains(code), "{bad}: {result:?}");
        let last = result.diagnostics.last().unwrap();
        assert_eq!(
            (last.code.as_str(), &last.severity),
            ("CQL_ANSWER_REQUIRED", &Severity::Error),
            "{bad}"
        );
        assert_eq!(result.exit_code(false), 1, "{bad}");

        let result = checked(code, fixed);
        assert_eq!(result.outcome, Outcome::Ready, "{fixed}: {result:?}");
        assert_eq!(others(&result), 0, "{fixed}: {result:?}");

        let reason = "intended exactly as written here";
        let accepted = format!("{bad}\n// cqlmatic accept {code}: {reason}");
        let result = checked(code, &accepted);
        assert_eq!(result.outcome, Outcome::Ready, "{accepted}: {result:?}");
        assert_eq!(others(&result), 0, "{accepted}: {result:?}");
        assert!(
            result.diagnostics.iter().any(|d| d.code == *code
                && d.severity == Severity::Info
                && d.message
                    .starts_with(&format!("Accepted in the query ({reason}): "))),
            "{accepted}: {result:?}"
        );
        assert_eq!(result.exit_code(false), 0, "{accepted}");
    }
}

#[test]
fn plus_in_an_expression_reads_a_field_name() {
    for (query, field) in [
        ("score := 3 | x := +score", "+score"),
        ("x := a ++b", "+b"),
        ("x := a * +b", "+b"),
        ("x := a *\n +#type", "+#type"),
        ("test(a == +b)", "+b"),
        ("x := +5m", "+5m"),
        ("x := lower(+b)", "+b"),
        ("x := +1.25", "+1.25"),
        ("x := +.5", "+.5"),
        ("x := +1.25e-4", "+1.25e-4"),
        ("x := a ++1", "+1"),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        let warnings: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.code == "CQL_UNARY_PLUS")
            .collect();
        assert_eq!(warnings.len(), 1, "{query}: {result:?}");
        let span = warnings[0].span.as_ref().unwrap();
        assert_eq!(&query[span.start..span.end], field);
        assert!(warnings[0].message.contains(field), "{result:?}");
    }
    for query in [
        "x := +(score)",
        "x := + score",
        r#"x := +"score""#,
        "x := +now()",
        "x := +a[0]",
        "x := a + + 1",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Invalid, "{query}: {result:?}");
        assert!(result.diagnostics.iter().any(|d| d.code == "CQL_SYNTAX"));
    }
    for query in [
        "x := a+b",
        "x := a +b",
        "x := a + b",
        "x := a + 1",
        r#"score = "+score" | x := a+b // +score"#,
        "in(a, values=[+b, +1])",
        "default(field=a, value=+b)",
        "a > +5",
        "head(+5)",
        "sort(a, limit=+5)",
        "math:pow(a, exponent=+2)",
        "math:mod(a, divisor=+2)",
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNARY_PLUS")
        );
    }
}

#[test]
fn mapped_literal_shaped_fields_stay_readable() {
    let result = check_with("#type=synthetic | test(TRUE == true)", Some(&pack()), false);
    assert_eq!(result.outcome, Outcome::Ready, "{:?}", result.diagnostics);
}

#[test]
fn mapped_digit_leading_and_hash_shaped_fields_stay_readable() {
    let Pack {
        environment,
        created_at,
        mut data,
        ..
    } = pack();
    let digest = "aB2d".repeat(8);
    for name in ["7kernel", &digest] {
        let mut field = data.fields[0].clone();
        field["id"] = json!(format!("env:field:synthetic:{name}"));
        field["path"] = json!(name);
        data.fields.push(field);
    }
    let pack = Pack::new(environment, created_at, data).unwrap();
    for name in ["7kernel", &digest] {
        let query = format!("#type=synthetic | result := {name}");
        let unresolved = check(&query);
        assert_eq!(unresolved.outcome, Outcome::NeedsFix, "{unresolved:?}");
        let resolved = check_with(&query, Some(&pack), false);
        assert_eq!(resolved.outcome, Outcome::Ready, "{resolved:?}");
    }
}

#[test]
fn a_mapped_field_name_used_as_text_is_blocking() {
    let pack = pack();
    let query = r#"#type=synthetic | text:contains("user", substring=src_ip)"#;
    let ungrounded = check_with(query, None, false);
    assert_eq!(ungrounded.outcome, Outcome::Ready, "{ungrounded:?}");
    let grounded = check_with(query, Some(&pack), false);
    assert_eq!(grounded.outcome, Outcome::NeedsFix, "{grounded:?}");
    assert!(grounded.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == "CQL_CONSTANT_TEST"
            && diagnostic.message.contains("write user without quotes")
    }));
    let corrected = check_with(
        "#type=synthetic | text:contains(user, substring=src_ip)",
        Some(&pack),
        false,
    );
    assert_eq!(corrected.outcome, Outcome::Ready, "{corrected:?}");
}

#[test]
fn generation_withholds_a_query_that_needs_a_fix() {
    let generate = |type_: &str| {
        app::generate(
            serde_json::from_value(json!({"schema_version": 1, "input": {"mode": "plan",
                "plan": {"source": {"type": type_}, "steps": [{"op": "count", "as": "_count"}]}}}))
            .unwrap(),
            Some(&pack()),
        )
    };
    let result = generate("unmapped");
    assert_eq!(result.outcome, Outcome::NeedsFix, "{result:?}");
    assert_eq!(result.query, None);
    assert_eq!(result.exit_code(false), 1);
    let result = generate("synthetic");
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
    assert!(result.query.is_some());
    assert_eq!(result.exit_code(false), 0);
}

const SORT_HEAD: &str = "kind=a | sort(score) | head(3)";

/// The check of the sort-and-head query with `comment` on its own line.
fn commented(comment: &str) -> Analysis {
    check(&format!("{SORT_HEAD}\n{comment}"))
}

fn invalid_accepts(result: &Analysis) -> Vec<&str> {
    result
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_INVALID_ACCEPT")
        .inspect(|d| assert_eq!(d.severity, Severity::Warning))
        .map(|d| d.message.as_str())
        .collect()
}

fn unused_accepts(result: &Analysis) -> Vec<&str> {
    result
        .diagnostics
        .iter()
        .filter(|d| d.code == "CQL_UNUSED_ACCEPT")
        .inspect(|d| assert_eq!(d.severity, Severity::Warning))
        .map(|d| d.message.as_str())
        .collect()
}

#[test]
fn an_accept_needs_well_formed_syntax_and_a_real_reason() {
    // Exactly eight non-space characters is enough; a different case still names the directive.
    for comment in [
        "// cqlmatic accept CQL_SORT_HEAD: abcd efgh",
        "//   CQLmatic ACCEPT  CQL_SORT_HEAD :any three will do",
    ] {
        let result = commented(comment);
        assert_eq!(result.outcome, Outcome::Ready, "{comment}: {result:?}");
        assert!(invalid_accepts(&result).is_empty());
        assert!(unused_accepts(&result).is_empty());
        assert_eq!(result.exit_code(false), 0, "{comment}");
        assert_eq!(result.exit_code(true), 0, "{comment}");
    }
    for (comment, problem) in [
        (
            "// cqlmatic accept CQL_SORT_HEAD any three will do",
            "Write it as // cqlmatic accept CODE: why the query is right (at least 8 non-space characters).",
        ),
        (
            "// cqlmatic accept: any three will do",
            "Write it as // cqlmatic accept CODE: why the query is right (at least 8 non-space characters).",
        ),
        (
            "// cqlmatic accept cql_sort_head: any three will do",
            "Write it as // cqlmatic accept CODE: why the query is right (at least 8 non-space characters).",
        ),
        (
            "// cqlmatic accept CQL_SORT_HEAD: reason",
            "The reason for accepting CQL_SORT_HEAD is too short",
        ),
        (
            "// cqlmatic accept CQL_SORT_HEAD: ok fine",
            "The reason for accepting CQL_SORT_HEAD is too short",
        ),
        (
            "// cqlmatic accept CQL_SORT_HEAD:   a b c d e f g  ",
            "The reason for accepting CQL_SORT_HEAD is too short",
        ),
        (
            "// cqlmatic accept CQL_SORT_HEAD:",
            "The reason for accepting CQL_SORT_HEAD is too short",
        ),
    ] {
        let result = commented(comment);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{comment}: {result:?}");
        assert!(
            warning_codes(&result).contains(&"CQL_SORT_HEAD"),
            "{comment}"
        );
        let messages = invalid_accepts(&result);
        assert_eq!(messages.len(), 1, "{comment}: {result:?}");
        assert!(
            messages[0].starts_with(problem),
            "{comment}: {}",
            messages[0]
        );
        assert!(messages[0].ends_with("Remove or fix this cqlmatic accept comment."));
        assert!(unused_accepts(&result).is_empty(), "{comment}: {result:?}");
        let span = result
            .diagnostics
            .iter()
            .find(|d| d.code == "CQL_INVALID_ACCEPT")
            .and_then(|d| d.span.as_deref())
            .unwrap();
        assert_eq!((span.line, span.column), (2, 1), "{comment}");
        assert_eq!(result.exit_code(false), 1);
    }

    // The first accept answers the warning; a second for the same code blocks as invalid.
    let result = commented(
        "// cqlmatic accept CQL_SORT_HEAD: any three will do\n// cqlmatic accept CQL_SORT_HEAD: said twice by mistake",
    );
    assert_eq!(result.outcome, Outcome::NeedsFix, "{result:?}");
    assert_eq!(warning_codes(&result), ["CQL_INVALID_ACCEPT"]);
    assert!(
        invalid_accepts(&result)[0]
            .starts_with("This repeats an earlier accept for CQL_SORT_HEAD.")
    );
    assert!(unused_accepts(&result).is_empty());

    // Duplicate accepts on a clean query also remain blocking.
    let duplicate_clean = check(
        "kind=a | count()\n// cqlmatic accept CQL_SORT_HEAD: already reviewed\n// cqlmatic accept CQL_SORT_HEAD: repeated a second time",
    );
    assert_eq!(
        duplicate_clean.outcome,
        Outcome::NeedsFix,
        "{duplicate_clean:?}"
    );
    assert!(
        warning_codes(&duplicate_clean).contains(&"CQL_INVALID_ACCEPT"),
        "{duplicate_clean:?}"
    );
    assert!(
        invalid_accepts(&duplicate_clean)[0]
            .starts_with("This repeats an earlier accept for CQL_SORT_HEAD.")
    );
    assert_eq!(duplicate_clean.exit_code(false), 1);

    // A short reason (including literal 6-char `reason` or 7 non-space chars) still blocks even
    // when the underlying query itself is clean.
    for short in [
        "// cqlmatic accept CQL_UNMAPPED_FIELD: reason",
        "// cqlmatic accept CQL_UNMAPPED_FIELD: abcdefg",
        "// cqlmatic accept CQL_UNMAPPED_FIELD:   a b c d e f g   ",
    ] {
        let result = check(&format!("kind=a | count()\n{short}"));
        assert_eq!(result.outcome, Outcome::NeedsFix, "{short}: {result:?}");
        assert_eq!(warning_codes(&result), ["CQL_INVALID_ACCEPT"], "{short}");
        assert!(
            invalid_accepts(&result)[0]
                .starts_with("The reason for accepting CQL_UNMAPPED_FIELD is too short"),
            "{short}: {result:?}"
        );
        assert!(unused_accepts(&result).is_empty(), "{short}");
        assert_eq!(result.exit_code(false), 1, "{short}");
    }

    // A valid accept with no matching warning is a non-blocking advisory: the query stays ready,
    // normal exit is 0, --fail-on-warning exits 1, and the message explains the redundancy.
    for redundant in [
        "kind=a | count() // cqlmatic accept CQL_SORT_HEAD: already reviewed",
        "kind=a | count()\n// cqlmatic accept CQL_UNMAPPED_FIELD: abcd efgh",
        "kind=a | sort(score)\n// cqlmatic accept CQL_DEFAULT_ROW_LIMIT: already reviewed",
    ] {
        let result = check(redundant);
        assert_eq!(result.outcome, Outcome::Ready, "{redundant}: {result:?}");
        assert_eq!(warning_codes(&result), ["CQL_UNUSED_ACCEPT"], "{redundant}");
        assert!(invalid_accepts(&result).is_empty(), "{redundant}");
        let messages = unused_accepts(&result);
        assert_eq!(messages.len(), 1, "{redundant}: {result:?}");
        assert!(
            messages[0].contains("warning applies to this query, so there is nothing to accept.")
                && messages[0].contains("redundant"),
            "{redundant}: {}",
            messages[0]
        );
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| d.code != "CQL_ANSWER_REQUIRED"),
            "{redundant}: {result:?}"
        );
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| !app::is_unanswered_blocking(d)),
            "{redundant}: {result:?}"
        );
        assert_eq!(result.exit_code(false), 0, "{redundant}");
        assert_eq!(result.exit_code(true), 1, "{redundant}");
    }

    // A still-needed accept paired with a redundant valid accept keeps the query ready while
    // warning on the redundant directive.
    let mixed_ready = commented(
        "// cqlmatic accept CQL_SORT_HEAD: any three will do\n// cqlmatic accept CQL_DEFAULT_ROW_LIMIT: already reviewed",
    );
    assert_eq!(mixed_ready.outcome, Outcome::Ready, "{mixed_ready:?}");
    assert_eq!(warning_codes(&mixed_ready), ["CQL_UNUSED_ACCEPT"]);
    assert!(
        mixed_ready
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_SORT_HEAD" && app::is_accepted_blocking(d))
    );
    assert_eq!(mixed_ready.exit_code(false), 0);
    assert_eq!(mixed_ready.exit_code(true), 1);

    // A redundant valid accept does not hide another unaccepted blocking defect.
    let mixed_blocked = commented("// cqlmatic accept CQL_DEFAULT_ROW_LIMIT: already reviewed");
    assert_eq!(
        mixed_blocked.outcome,
        Outcome::NeedsFix,
        "{mixed_blocked:?}"
    );
    assert_eq!(
        warning_codes(&mixed_blocked),
        ["CQL_SORT_HEAD", "CQL_UNUSED_ACCEPT"]
    );
    assert_eq!(
        mixed_blocked
            .diagnostics
            .iter()
            .filter(|d| app::is_unanswered_blocking(d))
            .map(|d| d.code.as_str())
            .collect::<Vec<_>>(),
        ["CQL_SORT_HEAD"]
    );
    assert_eq!(mixed_blocked.exit_code(false), 1);

    // Other comments, including ones that mention CQLmatic, are not directives.
    for comment in [
        "// cqlmatic checked this query",
        "// accept CQL_SORT_HEAD: any three will do",
        "// cqlmatic accepted CQL_SORT_HEAD: any three will do",
    ] {
        let result = check(&format!("kind=a | count()\n{comment}"));
        assert_eq!(result.outcome, Outcome::Ready, "{comment}: {result:?}");
    }
}

#[test]
fn resolved_field_evidence_turns_repeated_valid_accept_into_non_blocking_advisory() {
    let source_id = cqlmatic::discovery::source_id(&Scope {
        type_: Some("synthetic".into()),
        ..Scope::default()
    });
    let with_extra = Pack::new(
        EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "0".repeat(32),
            view: "synthetic-view".into(),
        },
        "2026-01-01T00:00:00Z".into(),
        PackData {
            sources: vec![
                json!({"id": source_id, "kind": "source", "name": "synthetic",
                "inventory_status": "observed-only", "selectors": {"type": "synthetic"},
                "evidence": {"observed": true}, "provenance_ids": ["prov:synthetic"]}),
            ],
            fields: vec![
                json!({"id": "env:field:synthetic:user", "source_id": source_id,
                    "path": "user", "data_type": "string", "is_tag": false,
                    "evidence_kind": "observed", "coverage": {"observed": true},
                    "provenance_ids": ["prov:synthetic"]}),
                json!({"id": "env:field:synthetic:extra", "source_id": source_id,
                    "path": "extra", "data_type": "string", "is_tag": false,
                    "evidence_kind": "observed", "coverage": {"observed": true},
                    "provenance_ids": ["prov:synthetic"]}),
            ],
            provenance: vec![json!({"id": "prov:synthetic", "source_type": "ngsiem-api",
                "canonical_source": "Synthetic measurement",
                "retrieved_at": "2026-01-01T00:00:00Z", "redaction_status": "none",
                "coverage_status": "complete"})],
            ..PackData::default()
        },
    )
    .unwrap();
    let base_pack = pack();
    let query = "#type=synthetic | extra=* | count()\n// cqlmatic accept CQL_UNMAPPED_FIELD: already reviewed";

    // Before `extra` is mapped, the directive is needed and accepts CQL_UNMAPPED_FIELD cleanly.
    let before = check_with(query, Some(&base_pack), false);
    assert_eq!(before.outcome, Outcome::Ready, "{before:?}");
    assert!(warning_codes(&before).is_empty(), "{before:?}");
    assert!(
        before
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_UNMAPPED_FIELD" && app::is_accepted_blocking(d)),
        "{before:?}"
    );
    assert_eq!(before.exit_code(false), 0);
    assert_eq!(before.exit_code(true), 0);

    // Once `extra` is observed in the map, re-checking the exact same query stays ready with a
    // non-blocking CQL_UNUSED_ACCEPT advisory instead of blocking.
    let after = check_with(query, Some(&with_extra), false);
    assert_eq!(after.outcome, Outcome::Ready, "{after:?}");
    assert_eq!(warning_codes(&after), ["CQL_UNUSED_ACCEPT"], "{after:?}");
    assert!(
        unused_accepts(&after)[0].starts_with("No blocking CQL_UNMAPPED_FIELD warning applies"),
        "{after:?}"
    );
    assert_eq!(after.exit_code(false), 0);
    assert_eq!(after.exit_code(true), 1);

    // While another field remains unmapped, the same directive stays needed rather than redundant.
    let partial = check_with(
        "#type=synthetic | extra=* still_missing=* | count()\n// cqlmatic accept CQL_UNMAPPED_FIELD: already reviewed",
        Some(&with_extra),
        false,
    );
    assert_eq!(partial.outcome, Outcome::Ready, "{partial:?}");
    assert!(warning_codes(&partial).is_empty(), "{partial:?}");
    assert!(
        partial
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_UNMAPPED_FIELD" && app::is_accepted_blocking(d)),
        "{partial:?}"
    );
    assert_eq!(partial.exit_code(true), 0);
}

#[test]
fn only_a_line_comment_can_accept_a_warning() {
    let directive = "// cqlmatic accept CQL_SORT_HEAD: hidden inside a literal";
    for query in [
        format!(r#"kind=a | note := "{directive}" | sort(score) | head(3)"#),
        format!("kind=a | note := \"x\n{directive}\" | sort(score) | head(3)"),
        format!(r#"kind=a | regex("{directive}", field=message) | sort(score) | head(3)"#),
        format!("kind=a | sort(score) | head(3) /* {directive} */"),
        format!("kind=a | sort(score) | head(3) /*\n{directive}\n*/"),
        "kind=a foo//cqlmatic accept CQL_SORT_HEAD: intended exactly as written | sort(score) | head(3)".into(),
        r#"kind=a x="a"foo//cqlmatic accept CQL_SORT_HEAD: intended glued literal | sort(score) | head(3)"#.into(),
    ] {
        let result = check(&query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
        assert!(
            warning_codes(&result).contains(&"CQL_SORT_HEAD"),
            "{query}: {result:?}"
        );
    }
    // A line comment inside a subquery is still a comment of the query.
    let nested =
        format!("kind=a | join({{kind=b {directive}\n}}, field=k) | sort(score) | head(3)");
    let result = check(&nested);
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
}

#[test]
fn an_accept_cannot_answer_missing_context_or_a_rejected_query() {
    let accept = "// cqlmatic accept CQL_UNMAPPED_SOURCE: a new source not mapped yet";
    // Strict grounding still needs the missing field evidence.
    let strict = check_with(
        &format!("#type=unmapped | made_up=* | count()\n{accept}"),
        Some(&pack()),
        true,
    );
    assert_eq!(strict.outcome, Outcome::NeedsContext, "{strict:?}");
    assert!(!strict.grounding.missing.is_empty());
    assert!(
        strict
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_UNMAPPED_SOURCE" && d.severity == Severity::Info)
    );
    assert_eq!(strict.exit_code(false), 1);

    let accept = "// cqlmatic accept CQL_SORT_HEAD: any three will do";
    let invalid = check(&format!(
        "kind=a | head(limit=0) | sort(score) | head(3)\n{accept}"
    ));
    assert_eq!(invalid.outcome, Outcome::Invalid, "{invalid:?}");
    let unsupported = check(&format!("kind=a | x := score << 2\n{accept}"));
    assert_eq!(unsupported.outcome, Outcome::Unsupported, "{unsupported:?}");
    for result in [&invalid, &unsupported] {
        assert_eq!(result.exit_code(false), 1);
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| d.code != "CQL_ANSWER_REQUIRED")
        );
    }
}

#[test]
fn caveat_warnings_keep_a_query_ready() {
    for (query, code) in [
        (
            r#"out[0]=1 | array:eval("v[]",asArray="out[]",function={out:=v*v})"#,
            "CQL_ARRAY_OUTPUT_REUSE",
        ),
        (
            r#"correlate(A:{true},B:{@timestamp <=> A.@timestamp},sequence=true,within=1m,aggregation=[N:{count()} after:"B" before:"A"])"#,
            "CQL_TIME_WINDOW_RUNTIME",
        ),
        (
            "kind=a | percentile(k, percentiles=[50])",
            "CQL_APPROXIMATE_PERCENTILE",
        ),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            warning_codes(&result).contains(&code),
            "{query}: {result:?}"
        );
        assert_eq!(result.exit_code(false), 0);
        assert_eq!(result.exit_code(true), 1);
    }
}

fn silent_warning(query: &str, code: &str, message: &str) {
    let result = check(query);
    assert_eq!(result.outcome, Outcome::NeedsFix, "{query}: {result:?}");
    let warnings = result
        .diagnostics
        .iter()
        .filter(|d| d.code == code)
        .collect::<Vec<_>>();
    assert_eq!(warnings.len(), 1, "{query}: {result:?}");
    assert_eq!(warnings[0].severity, Severity::Warning);
    assert!(
        warnings[0].message.contains(message),
        "{query}: {}",
        warnings[0].message
    );
}

fn silent_ready(queries: &[&str]) {
    for query in queries {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
    }
}

#[test]
fn silent_radix_and_array_length() {
    silent_warning(
        "n := parseInt(port)",
        "CQL_PARSEINT_RADIX",
        "443 becomes 1091",
    );
    silent_warning(
        r#"length("parts[]")"#,
        "CQL_ARRAY_NO_OUTPUT",
        r#"array:length("parts[]")"#,
    );
    silent_ready(&[
        "n := parseInt(port, radix=10)",
        "parseInt(id, radix=16)",
        "parseInt(id, radix=?{base=16})",
        r#"line=/key=(?<n>[0-9A-Fa-f]+)/ | parseInt(n)"#,
        r#"line=/key=(?<n>0x[0-9a-f]+)/ | parseInt(n)"#,
        r#"n := "12be" | parseInt(n)"#,
        r#"array:length("parts[]") | _length=*"#,
        "length(label) | _length=*",
    ]);
    silent_warning(
        r#"line=/key=(?<n>[0-9A-Fa-f]+)/ | n := "443" | parseInt(n)"#,
        "CQL_PARSEINT_RADIX",
        "radix=10",
    );
}

#[test]
fn silent_written_names_and_subnets() {
    for (query, expected) in [
        ("time:dayOfWeekName(as=day) | day=MONDAY", "Monday"),
        (
            "day := time:dayOfWeekName() | in(day, values=[Mon])",
            "Monday",
        ),
        (
            r#"time:dayOfWeekName() | test(_dayOfWeekName == "sat")"#,
            "Saturday",
        ),
        ("time:dayOfWeekName(as=day) | case { day=Fri; * }", "Friday"),
        (
            "time:monthName(as=month) | month match { DEC => *; * => * }",
            "December",
        ),
        (
            r#"subnet(address,bits=24) | _subnet="203.0.113.0/24""#,
            "203.0.113.0",
        ),
    ] {
        silent_warning(query, "CQL_TEXT_NEVER_WRITTEN", expected);
    }
    let localized = check(r#"time:dayOfWeekName(locale="en-US",as=day) | day=MONDAY"#);
    assert!(
        !localized
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_TEXT_NEVER_WRITTEN")
    );
    silent_ready(&[
        "time:dayOfWeekName(as=day) | day=Monday",
        "day := time:dayOfWeekName() | in(day, values=[Monday])",
        "time:dayOfWeekName() | _dayOfWeekName=/^mon/i",
        "time:dayOfWeekName() | _dayOfWeekName=Mon*",
        "time:dayOfWeekName() | in(_dayOfWeekName, values=[MONDAY], ignoreCase=true)",
        r#"time:dayOfWeekName(as=day) | test(day == "Saturday")"#,
        "time:dayOfWeekName(as=day) | case { day=Friday; * }",
        "time:monthName(as=month) | month match { December => *; * => * }",
        r#"subnet(address,bits=24) | _subnet="203.0.113.0""#,
        r#"time:dayOfWeekName(as=day) | day := "MONDAY" | day=MONDAY"#,
        r#"time:dayOfWeekName(as=day) | parseJson() | day=MONDAY"#,
    ]);
}

#[test]
fn silent_text_used_as_a_number() {
    for consumer in ["avg", "min", "max", "sum", "percentile", "stdDev", "range"] {
        silent_warning(
            &format!("formatDuration(elapsed) | {consumer}(elapsed)"),
            "CQL_TEXT_AGGREGATE",
            "Aggregate first",
        );
    }
    for (query, code, hint) in [
        (
            r#"formatTime("%F %T", as=stamp) | avg(stamp)"#,
            "CQL_TEXT_AGGREGATE",
            "formatTime()",
        ),
        (
            r#"size := format("%s MB", field=[n]) | sum(size)"#,
            "CQL_TEXT_AGGREGATE",
            "format()",
        ),
        (
            r#"format("%,.0f", field=n, as=size) | max(size)"#,
            "CQL_TEXT_AGGREGATE",
            "format()",
        ),
        (
            "time:dayOfWeekName(as=day) | sum(day)",
            "CQL_TEXT_AGGREGATE",
            "time:dayOfWeekName()",
        ),
        (
            "formatDuration(elapsed) | sort(elapsed,limit=5)",
            "CQL_TEXT_AGGREGATE",
            "Sort the numeric duration",
        ),
        (
            "formatDuration(elapsed) | total := elapsed * 2",
            "CQL_TEXT_ARITHMETIC",
            "Calculate first",
        ),
        (
            "formatDuration(elapsed) | elapsed>500",
            "CQL_TEXT_AGGREGATE",
            "Compare the original number",
        ),
        (
            "formatDuration(elapsed) | groupBy(route,function=avg(elapsed))",
            "CQL_TEXT_AGGREGATE",
            "Aggregate first",
        ),
    ] {
        silent_warning(query, code, hint);
    }
    silent_warning(
        "eval(elapsed=formatDuration(elapsed), total=elapsed*2)",
        "CQL_TEXT_ARITHMETIC",
        "Calculate first",
    );
    silent_ready(&[
        "formatDuration(elapsed) | eval(elapsed=10, total=elapsed*2)",
        "avg(elapsed)",
        "sort(elapsed,limit=5) | formatDuration(elapsed)",
        "total := elapsed * 2 | formatDuration(total)",
        "formatDuration(elapsed,as=shown) | elapsed>500",
        "formatDuration(elapsed,as=shown) | avg(elapsed)",
        "formatDuration(elapsed) | elapsed := 500 | avg(elapsed)",
        "formatDuration(elapsed) | parseJson() | avg(elapsed)",
        "formatDuration(elapsed) | count(elapsed)",
        "formatDuration(elapsed) | collect(elapsed)",
        "formatDuration(elapsed) | selectLast(elapsed)",
        "formatDuration(elapsed) | groupBy(elapsed)",
        r#"formatTime("%F %T",as=stamp) | sort(stamp,type=string,limit=5)"#,
        r#"formatTime("%s",as=stamp) | avg(stamp)"#,
        r#"formatTime("%H",as=stamp) | avg(stamp)"#,
        r#"formatTime("%Y",as=stamp) | avg(stamp)"#,
        r#"formatTime("%Y%m%d",as=stamp) | avg(stamp)"#,
        r#"format("%.2f",field=n,as=size) | avg(size)"#,
        r#"format("%d%s",field=[n,m],as=size) | avg(size)"#,
        r#"format("%d",field=n,as=size) | avg(size)"#,
    ]);
}

#[test]
fn silent_distance_cap_and_position_bounds() {
    for query in [
        r#"text:editDistance(key,reference="alpha",maxDistance=2) | _distance<=2"#,
        r#"text:editDistance(key,reference="alpha",maxDistance=2,as=d) | d<3"#,
        r#"d := text:editDistance(key,reference="alpha",maxDistance=2) | test(d<=2)"#,
        r#"text:editDistanceAsArray(key,references=["alpha","beta"],maxDistance=2) | split(_distance) | _distance.distance<=2"#,
        r#"text:editDistanceAsArray(key,references=["alpha","beta"],maxDistance=2,asArray="matches[]") | matches[0].distance<=2"#,
    ] {
        silent_warning(query, "CQL_DISTANCE_CAP", "maxDistance=3");
    }
    for query in [
        r#"text:positionOf(label,character="x") | _position=-1"#,
        r#"p := text:positionOf(label,character="x") | test(p == -1)"#,
        r#"text:positionOf(label,character="x",as=p) | p<0"#,
    ] {
        silent_warning(query, "CQL_TEXT_NEVER_WRITTEN", "!=*");
    }
    let result = check(r#"text:positionOf(label,character="x") | _position>0"#);
    assert_eq!(result.outcome, Outcome::Ready);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diag| diag.code == "CQL_POSITION_START"
                && diag.severity == Severity::Info
                && diag.message.contains("_position>=0"))
    );
    silent_ready(&[
        r#"text:editDistance(key,reference="alpha",maxDistance=3) | _distance<=2"#,
        r#"text:editDistance(key,reference="alpha",maxDistance=2) | _distance<2"#,
        r#"text:editDistance(key,reference="alpha",maxDistance=2) | _distance := other | _distance<=2"#,
        r#"text:editDistanceAsArray(key,references=["alpha","beta"],maxDistance=3) | split(_distance) | _distance.distance<=2"#,
        r#"text:positionOf(label,character="x") | _position!=*"#,
        r#"text:positionOf(label,character="x") | _position>=0"#,
        r#"text:positionOf(label,character="x") | _position := other | _position<0"#,
    ]);
}

#[test]
fn silent_default_and_dynamic_outputs() {
    for (query, output) in [
        ("base64Decode(payload) | _decoded=*", "_base64Decode"),
        (r#"array:length("parts[]") | _array_length>2"#, "_length"),
        ("crypto:md5(payload) | _hash=*", "_md5"),
        ("urlDecode(payload) | _decoded=*", "_urldecode"),
        (r#"format("%s",field=payload) | _formatted=*"#, "_format"),
        ("round(value) | _round=*", "value"),
        ("findTimestamp(field=source) | _timestamp=*", "@timestamp"),
        ("parseInt(port,radix=10) | _parseInt=*", "port"),
        (
            "sort(@timestamp,order=asc,limit=max) | neighbor(value) | _neighbor_value=*",
            "_neighbor.value",
        ),
    ] {
        silent_warning(query, "CQL_DEFAULT_OUTPUT", output);
    }
    for name in ["_len", "_Length", "_count", "_text_length"] {
        silent_warning(
            &format!("length(payload) | {name}>5"),
            "CQL_DEFAULT_OUTPUT",
            "Read _length here.",
        );
    }
    // Events hold these names, for example in exports of other tools.
    for name in [
        "_path",
        "_id",
        "_HOSTNAME",
        "_write_ts",
        "__REALTIME_TIMESTAMP",
    ] {
        let result = check(&format!("length(payload) | {name}=owl"));
        assert_eq!(result.outcome, Outcome::Ready, "{name}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_DEFAULT_OUTPUT" && d.severity == Severity::Info),
            "{name}: {result:?}"
        );
    }
    silent_warning(
        "setField(target=dest, value=payload)",
        "CQL_DYNAMIC_FIELD_TARGET",
        r#"target="dest""#,
    );
    silent_warning(
        "setField(target=user_name, value=payload)",
        "CQL_DYNAMIC_FIELD_TARGET",
        r#"target="user_name""#,
    );
    silent_ready(&[
        "setField(target=key, value=value)",
        "setField(target=fieldName, value=payload)",
        "base64Decode(payload) | _base64Decode=*",
        r#"array:length("parts[]") | _length>2"#,
        "crypto:md5(payload) | _md5=*",
        "urlDecode(payload) | _urldecode=*",
        r#"format("%s",field=payload) | _format=*"#,
        "round(value) | value=*",
        r#"findTimestamp(field=source) | @timestamp=*"#,
        "parseInt(port,radix=10) | port=*",
        "sort(@timestamp,order=asc,limit=max) | neighbor(value) | _neighbor.value=*",
        r#"setField(target="dest", value=payload)"#,
        "setField(target=entries[0].key, value=entries[0].value)",
        "base64Decode(payload) | groupBy(_base64Decode) | _base64Decode=*",
        r#"dest := "destination" | setField(target=dest, value=payload)"#,
        "base64Decode(payload) | _decoded := other | _decoded=*",
        "base64Decode(payload) | _decoded=* | _decoded := other",
        "parseJson() | base64Decode(payload) | _decoded=*",
        "kvParse() | base64Decode(payload) | _decoded=*",
        r#"base64Decode(payload) | regex("(?<_decoded>[a-z]+)") | _decoded=*"#,
        r#"base64Decode(payload) | match(file="labels.csv",field=key) | _decoded=*"#,
    ]);
    let map = pack();
    let result = check_with("setField(target=user, value=src_ip)", Some(&map), false);
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|diag| diag.code == "CQL_DYNAMIC_FIELD_TARGET")
    );
}

#[test]
fn silent_facts_follow_group_keys_and_columns() {
    let day = "day := time:dayOfWeekName(@timestamp) | ";
    for rest in [
        r#"groupBy([user, day]) | day="Sat""#,
        r#"groupBy([user, day]) | in(day, values=["Sat", "Sunday"])"#,
        r#"groupBy(user, function=[selectLast(day), count()]) | day="Sat""#,
        r#"table([user, day], limit=max) | day="Sat""#,
    ] {
        silent_warning(
            &format!("{day}{rest}"),
            "CQL_TEXT_NEVER_WRITTEN",
            "\"Saturday\"",
        );
    }
    silent_warning(
        r#"hour := formatTime("%H", field=@timestamp) | groupBy([user, hour]) | hour="9""#,
        "CQL_TEXT_NEVER_WRITTEN",
        "09",
    );
    silent_warning(
        r#"name := lower(user) | groupBy(name) | name="ADMIN""#,
        "CQL_TEXT_NEVER_WRITTEN",
        "admin",
    );
    silent_warning(
        "span := formatDuration(ms) | groupBy([user, span]) | avg(span)",
        "CQL_TEXT_AGGREGATE",
        "formatDuration()",
    );
    silent_ready(&[
        r#"day := time:dayOfWeekName(@timestamp) | groupBy([user, day]) | day="Saturday""#,
        r#"name := lower(user) | groupBy(host, function=collect(name)) | name="ADMIN""#,
        "span := formatDuration(ms) | groupBy(user, function=sum(ms, as=span)) | avg(span)",
        r#"hour := formatTime("%H", field=@timestamp) | groupBy(user, function=count(as=hour)) | hour=9"#,
    ]);
}

#[test]
fn silent_unused_output_and_units() {
    for query in [
        r#"upper(label) | label="ALPHA" | table([label])"#,
        r#"upper(label) | label="ALPHA" | drop(_upper)"#,
    ] {
        silent_warning(query, "CQL_UNUSED_TRANSFORM", "_upper");
    }
    for query in [
        r#"upper(label) | label="ALPHA""#,
        r#"length(label) | label="alpha""#,
        r#"base64Decode(payload) | payload=/^SQ/"#,
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready, "{query}: {result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_UNUSED_TRANSFORM" && d.severity == Severity::Info),
            "{query}: {result:?}"
        );
    }
    silent_warning(
        "text:trim(label) | groupBy(label, limit=max)",
        "CQL_UNUSED_TRANSFORM",
        "_trim",
    );
    for function in ["time:year", "time:hour", "time:dayOfWeekName"] {
        silent_warning(
            &format!("{function}(ContextTimeStamp)"),
            "CQL_SENSOR_TIME_UNITS",
            "* 1000",
        );
    }
    silent_warning(
        "gap := ProcessEndTime - ProcessStartTime | formatDuration(gap)",
        "CQL_SENSOR_TIME_UNITS",
        "from=s",
    );
    silent_ready(&[
        r#"lower(label) | label="alpha""#,
        r#"upper(label) | _upper="ALPHA""#,
        "text:trim(label) | groupBy(_trim, limit=max)",
        "upper(label,as=shown) | table([label,shown])",
        "upper(label) | table([label,_upper])",
        "time:year(@timestamp)",
        "ms := ContextTimeStamp * 1000 | time:year(ms)",
        "gap := ProcessEndTime - ProcessStartTime | formatDuration(gap,from=s)",
    ]);
    let result = check("sample(0.5)");
    assert_eq!(result.outcome, Outcome::Ready);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_SAMPLE_PERCENT"
                && d.severity == Severity::Info
                && d.message.contains("0.5 percent")
                && d.message.contains("sample(50)"))
    );
    for query in ["sample()", "sample(1)", "sample(50)"] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::Ready);
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_SAMPLE_PERCENT")
        );
    }
}

#[test]
fn generation_checks_the_same_function_result() {
    let generate = |args| {
        app::generate(
            serde_json::from_value(json!({
                "schema_version": 1, "input": {"mode": "plan", "plan": {
                    "source": {"type": "synthetic"},
                    "steps": [{"op": "call", "function": "parseInt", "args": args}]
                }}
            }))
            .unwrap(),
            None,
        )
    };
    let field = json!({"value": {"kind": "field", "name": "port"}});
    let result = generate(json!([field]));
    assert_eq!(result.outcome, Outcome::NeedsFix, "{result:?}");
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_PARSEINT_RADIX")
    );
    assert!(result.query.is_none());
    let result =
        generate(json!([field, {"name": "radix", "value": {"kind": "literal", "value": 10}}]));
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
}

#[test]
fn sorting_decorated_numbers_warns_per_numeric_key() {
    for query in [
        r#"n := format("%,.0f", field=n) | sort(n, order=desc,limit=10)"#,
        r#"n := format("%.1f s", field=n) | sort(n,type=number,limit=10)"#,
        r#"n := format("%.1f%%", field=n) | sort([tag,n],type=[string,number],limit=10)"#,
        r#"format("%,.0f", field=n,as=shown) | table([label,shown],sortby=[label,shown],type=[string,number])"#,
        r#"n := format("%.1f s", field=n) | table([n],sortby=n)"#,
    ] {
        silent_warning(query, "CQL_TEXT_AGGREGATE", "Sort by the number first");
    }
    silent_ready(&[
        r#"sort(n,limit=10) | n := format("%,.0f",field=n)"#,
        r#"shown := format("%.1f s",field=n) | sort(n,limit=10)"#,
        r#"n := format("%,.0f",field=n) | sort(n,type=string,limit=10)"#,
        r#"n := format("%.1f s",field=n) | sort([tag,n],type=[number,string],limit=10)"#,
        r#"n := format("%.2f",field=n) | sort(n,limit=10)"#,
        r#"n := format("%d",field=n) | sort(n,limit=10)"#,
        r#"n := format("%06d",field=n) | sort(n,limit=10)"#,
        r#"n := format("n%06.0f",field=n) | sort(n,limit=10)"#,
        r#"n := format("%s s",field=n) | sort(n,limit=10)"#,
        r#"n := format("%1$,.0f %1$s",field=n) | sort(n,limit=10)"#,
        r#"n := format("%.0f s",field=n) | n := original | sort(n,limit=10)"#,
    ]);
}

#[test]
fn silent_text_exclusions_use_the_written_form() {
    for (query, hint) in [
        (r#"time:dayOfWeekName(as=day) | day != "Sat""#, "Saturday"),
        (
            r#"time:dayOfWeekName(as=day) | not day = "Sat""#,
            "Saturday",
        ),
        (
            r#"time:dayOfWeekName(as=day) | !in(day,values=["Sat","Sun"])"#,
            "Saturday",
        ),
        (
            r#"day := time:dayOfWeekName() | test(day != "Sat")"#,
            "Saturday",
        ),
        (r#"time:monthName(as=month) | month != "Jan""#, "January"),
        (
            r#"subnet(address,bits=24,as=n) | n != "203.0.113.0/24""#,
            "203.0.113.0",
        ),
        (
            r#"time:dayOfWeekName(as=day) | day!="Sat" day!="Sun""#,
            "Saturday",
        ),
    ] {
        silent_warning(query, "CQL_TEXT_NEVER_WRITTEN", hint);
    }
    silent_ready(&[
        r#"time:dayOfWeekName(as=day) | day != "Saturday""#,
        r#"time:dayOfWeekName(as=day) | not day = "Saturday""#,
        r#"time:dayOfWeekName(as=day) | !in(day,values=["Saturday","Sunday"])"#,
        r#"time:dayOfWeekName(as=day) | test(day != "Saturday")"#,
        r#"time:dayOfWeekName(as=day) | !in(day,values=["SATURDAY"],ignoreCase=true)"#,
        r#"time:monthName(as=month) | month != "January""#,
        r#"subnet(address,bits=24,as=n) | n != "203.0.113.0""#,
    ]);
}

#[test]
fn position_filter_inequality_keeps_missing_rows() {
    silent_warning(
        r#"text:positionOf(label,character="x",as=p) | p != -1"#,
        "CQL_TEXT_NEVER_WRITTEN",
        "Write p=*",
    );
    silent_ready(&[
        r#"text:positionOf(label,character="x",as=p) | test(p != -1)"#,
        r#"text:positionOf(label,character="x",as=p) | p > -1"#,
        r#"text:positionOf(label,character="x",as=p) | p >= 0"#,
        r#"text:positionOf(label,character="x",as=p) | p = *"#,
        r#"text:positionOf(label,character="x",as=p) | p = * | p != -1"#,
        r#"text:positionOf(label,character="x",as=p) | p = * p != -1"#,
    ]);
}

#[test]
fn comparisons_above_the_edit_distance_cap_warn() {
    let prefix = r#"d := text:editDistance(label,reference="oak",maxDistance=3)"#;
    for comparison in ["d>3", "d>=4", "d=5", "test(4 <= d)", "test(d == 5)"] {
        silent_warning(
            &format!("{prefix} | {comparison}"),
            "CQL_DISTANCE_CAP",
            "never matches",
        );
    }
    for comparison in ["d>=3", "d=3", "d!=3", "d<3", "test(d >= 3)"] {
        silent_ready(&[&format!("{prefix} | {comparison}")]);
    }
    silent_ready(&[r#"d := text:editDistance(label,reference="oak",maxDistance=5) | d>3"#]);
}

#[test]
fn expression_comparisons_use_the_written_letter_case() {
    for (query, hint) in [
        (r#"u := lower(label) | test(u == "ADMIN")"#, "admin"),
        (r#"u := upper(label) | test(u != "admin")"#, "ADMIN"),
        (
            r#"u := lower(label) | flag := if(u != "ADMIN",then=1,else=0)"#,
            "admin",
        ),
        (
            r#"u := lower(label) | case { test("ADMIN" == u); * }"#,
            "admin",
        ),
        (
            r#"u := upper(label) | label match { * => test(u == "admin") }"#,
            "ADMIN",
        ),
        (
            r#"eval(u=lower(label), flag=if(u == "ADMIN",then=1,else=0))"#,
            "admin",
        ),
    ] {
        silent_warning(query, "CQL_TEXT_NEVER_WRITTEN", hint);
    }
    silent_ready(&[
        r#"u := lower(label) | test(u == "admin")"#,
        r#"u := upper(label) | test(u != "ADMIN")"#,
        r#"u := lower(label) | flag := if(u != "admin",then=1,else=0)"#,
        r#"u := lower(label) | case { test("admin" == u); * }"#,
        r#"u := upper(label) | label match { * => test(u == "ADMIN") }"#,
        r#"eval(u=lower(label), flag=if(u == "admin",then=1,else=0))"#,
        r#"u := lower(label) | u := user | test(u == "ADMIN")"#,
    ]);
}

#[test]
fn radix_accepts_hexadecimal_field_name_words() {
    silent_ready(&[
        "parseInt(hex_value,as=code)",
        "parseInt(errorHex)",
        "parseInt(errorHEX)",
        "parseInt(HEXValue)",
        "parseInt(hexadecimalValue)",
        "parseInt(payload.HEX_CODE)",
        "parseInt(port,radix=10)",
    ]);
    for query in [
        "parseInt(port)",
        "parseInt(hexagon)",
        "parseInt(hextet)",
        "parseInt(chex)",
    ] {
        silent_warning(query, "CQL_PARSEINT_RADIX", "radix=10");
    }
}

#[test]
fn map_evidence_keeps_an_existing_scalar_after_an_array_split() {
    let query = r#"#type=synthetic | splitString(src_ip, by=":", as=user) | groupBy(user)"#;
    let without_map = check(query);
    assert!(warning_codes(&without_map).contains(&"CQL_SPLIT_ARRAY_READ"));
    let mapped = check_with(query, Some(&pack()), false);
    assert_eq!(mapped.outcome, Outcome::Ready, "{mapped:?}");
    assert!(!warning_codes(&mapped).contains(&"CQL_SPLIT_ARRAY_READ"));
}

#[test]
fn earlier_field_reads_suppress_guessed_output_advice() {
    silent_ready(&[
        "_decoded=* | base64Decode(payload) | _decoded=accepted",
        "previous := _decoded | base64Decode(payload) | _decoded=accepted",
        "_decoded match { accepted => base64Decode(payload) | _decoded=accepted; * => * }",
        "_decoded match { accepted => *; * => base64Decode(payload) | previous := _decoded }",
    ]);
    for query in [
        "payload=* | base64Decode(payload) | _decoded=accepted",
        "_other match { accepted => base64Decode(payload) | _decoded=accepted; * => * }",
        "_other match { accepted => *; * => base64Decode(payload) | previous := _decoded }",
    ] {
        silent_warning(query, "CQL_DEFAULT_OUTPUT", "_base64Decode");
    }
    silent_warning(
        r#"_decoded=* | createEvents(["{\"payload\":\"YWJj\"}"]) | parseJson() | base64Decode(payload) | _decoded=accepted"#,
        "CQL_DEFAULT_OUTPUT",
        "_base64Decode",
    );
}

#[test]
fn position_presence_guards_are_local_to_their_alternatives() {
    let prefix = r#"text:positionOf(label,character="x",as=p)"#;
    silent_ready(&[
        &format!("{prefix} | (p=* p!=-1) or kind=heartbeat"),
        &format!("{prefix} | (p=* (p!=-1 or kind=heartbeat)) or kind=note"),
    ]);
    for filter in [
        "p!=-1 or (p=* kind=heartbeat)",
        "(other=* p!=-1) or kind=heartbeat",
    ] {
        silent_warning(
            &format!("{prefix} | {filter}"),
            "CQL_TEXT_NEVER_WRITTEN",
            "Write p=*",
        );
    }
}

#[test]
fn element_writes_invalidate_array_distance_caps() {
    let prefix = r#"text:editDistanceAsArray(label,references=["fern","moss"],maxDistance=3,asArray="scores[]")"#;
    silent_ready(&[
        &format!(r#"{prefix} | "scores[0].distance" := 10 | scores[0].distance>3"#),
        &format!(r#"{prefix} | "scores[0]" := replacement | scores[0].distance>3"#),
        &format!(r#"{prefix} | "scores[1].reference" := "pine" | scores[0].distance>3"#),
        &format!(r#"{prefix} | "scores[0].distance" := 10 | split(scores) | scores.distance>3"#),
    ]);
    // Names are flat: a field scores leaves the elements of scores[] as they were.
    for step in [r#""other[0].distance" := 10"#, "scores := replacement"] {
        silent_warning(
            &format!("{prefix} | {step} | scores[0].distance>3"),
            "CQL_DISTANCE_CAP",
            "never matches",
        );
    }
}

#[test]
fn truth_values_cannot_be_arithmetic_operands() {
    for query in [
        "score := (level > 3) * 10",
        "score := 1 - (level > 3)",
        "score := -(level > 3)",
        "score := !enabled + 1",
        "score := true + 1",
        "score := weight + false",
        "eval(score = (level > 3) + 1)",
        "test((level > 3) + (size > 8) == 2)",
        r#"score := text:contains(label, substring="ok") + 1"#,
    ] {
        silent_warning(query, "CQL_TRUTH_OPERAND", "Arithmetic takes numbers");
    }
    silent_warning(
        "score := (level > 3) + (size > 8)",
        "CQL_TRUTH_OPERAND",
        "Write if(level > 3, then=1, else=0) + if(size > 8, then=1, else=0)",
    );
    silent_ready(&[
        "score := if(level > 3, then=1, else=0) + if(size > 8, then=1, else=0)",
        "score := -if(level > 3, then=1, else=0)",
        "score := level + size",
    ]);
}

#[test]
fn numeric_consumers_follow_truth_fields() {
    let assigned = "flag := level > 3";
    for (step, hint) in [
        ("sum(flag)", "sum() finds no number and gives 0."),
        ("avg(flag)", "avg() finds no number."),
        ("min(flag)", "min() finds no number."),
        ("max(flag)", "max() finds no number."),
        (
            "percentile(flag, percentiles=[75])",
            "percentile() finds no number.",
        ),
        ("stdDev(flag)", "stdDev() finds no number."),
        ("range(flag)", "range() finds no number."),
        ("round(flag)", "round() finds no number."),
        (
            "groupBy(label, function=sum(flag))",
            "sum() finds no number",
        ),
        (
            "bucket(span=1h, function=sum(flag))",
            "sum() finds no number",
        ),
        ("score := flag * 10", "Arithmetic takes numbers"),
        ("score := flag + flag", "Arithmetic takes numbers"),
        ("flag=1", "Write flag=true"),
        ("flag=0", "Write flag=false"),
        ("flag>0", "Write flag=true"),
        ("flag!=0", "Write flag=true"),
        ("not flag=0", "Write flag=true"),
        ("test(flag == 1)", "Write flag == true"),
        (r#"test(flag == "1")"#, "Write flag == true"),
        ("test(0 == flag)", "Write flag == false"),
        ("flag>=1", "Write flag=true"),
        ("flag=7", "Compare it with true or false"),
        (
            "score := if(flag > 0, then=1, else=2)",
            "Write flag == true",
        ),
        ("in(flag, values=[0, 1])", "Use true and false"),
        ("!in(flag, values=[1])", "Use true and false"),
        ("count(flag)", "counts false as well"),
        (
            "groupBy(label, function=count(flag, as=hits))",
            "{ flag=true | count(as=hits) }",
        ),
    ] {
        silent_warning(&format!("{assigned} | {step}"), "CQL_TRUTH_OPERAND", hint);
    }
    silent_warning(
        &format!("{assigned} | sum(flag)"),
        "CQL_TRUTH_OPERAND",
        "Write flag := if(level > 3, then=1, else=0)",
    );
    silent_ready(&[
        "flag := if(level > 3, then=1, else=0) | sum(flag)",
        "groupBy(label, function=[{level > 3 | count(as=flagged)}, count()])",
        "flag := level > 3 | groupBy(label, function={flag=true | count(as=hits)})",
    ]);
    for step in [
        "flag=true",
        "flag=false",
        "test(flag)",
        "n := if(flag, then=1, else=0)",
        "n := if(flag == true, then=1, else=0)",
        "in(flag, values=[false, 1])",
        "groupBy(flag)",
        "sort(flag)",
        "top(flag)",
        "collect(flag)",
        "selectLast(flag)",
        "count(flag, distinct=true)",
        "flag=true | count(flag)",
        "test(flag) | count(flag)",
    ] {
        silent_ready(&[&format!("{assigned} | {step}")]);
    }
}

#[test]
fn truth_facts_follow_assignments_and_branches() {
    for writer in [
        "flag := !enabled",
        "flag := false",
        "flag := if(level > 3, then=true, else=false)",
        "if(level > 3, then=true, else=false, as=flag)",
        "case { level > 3 | flag := true; * | flag := false }",
        "case { level > 3 | flag := true; * }",
        "case { level > 3 | marker := 1; * | flag := true }",
        "createEvents([\"level=1\", \"level=8\"]) | kvParse() | case { level > 3 | flag := true; * }",
        "test_flag := level > 3 | flag := test_flag",
        "test_flag := level > 3 | rename(test_flag, as=flag)",
        "eval(temp = level > 3, flag = temp)",
    ] {
        silent_warning(
            &format!("{writer} | sum(flag)"),
            "CQL_TRUTH_OPERAND",
            "Use if() to write 1 or 0.",
        );
    }
    silent_warning(
        "case { level > 3 | flag := true; * | flag := false } | count(flag)",
        "CQL_TRUTH_OPERAND",
        "counts false as well",
    );
    let result = check("case { level > 3 | flag := true; * } | [sum(flag), count(flag)]");
    assert_eq!(
        warning_codes(&result)
            .iter()
            .filter(|&&code| code == "CQL_TRUTH_OPERAND")
            .count(),
        1,
        "{result:?}"
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == "CQL_TRUTH_OPERAND" && d.message.contains("sum()")),
        "{result:?}"
    );
    silent_ready(&[
        "case { level > 3 | flag := true; * } | count(flag)",
        "case { level > 3 | flag := false; * } | count(flag)",
        "flag := true | count(flag)",
        "flag := 4 | case { level > 3 | flag := true; * } | sum(flag)",
        "case { level > 3 | flag := true; * | flag := 4 } | sum(flag)",
        "case { level > 3 | flag := true; * | parseJson() } | sum(flag)",
        "parseJson() | case { level > 3 | flag := true; * } | sum(flag)",
        "kvParse() | case { level > 3 | flag := true; * } | sum(flag)",
        "createEvents([\"level=1 flag=4\", \"level=8\"]) | kvParse() | case { level > 3 | flag := true; * } | sum(flag)",
        "case { level > 3 | flag := true; * } | n := if(level > 4, then=flag, else=1) | sum(n)",
    ]);
}

#[test]
fn unknown_writers_end_truth_facts() {
    silent_ready(&[
        "flag := level > 3 | flag := 7 | sum(flag)",
        "flag := level > 3 | parseJson() | sum(flag)",
        "flag := level > 3 | match(file=\"labels.csv\", field=label, include=[flag], strict=false) | sum(flag)",
        "flag := level > 3 | regex(\"(?<flag>[0-9]+)\") | sum(flag)",
        "flag := level > 3 | groupBy(label, function=[{new := 2 | sum(new)}, count()])",
        "flag := level > 3 | groupBy(label, function=[{flag := 2 | sum(flag)}, count()])",
    ]);
    for query in [
        "flag := level > 3 | unlistedFunction() | sum(flag)",
        "flag := level > 3 | createEvents([\"flag=1\"]) | kvParse() | sum(flag)",
    ] {
        let result = check(query);
        assert!(
            !warning_codes(&result).contains(&"CQL_TRUTH_OPERAND"),
            "{result:?}"
        );
    }

    let pack = pack_with_values(["true", "false"].into_iter().map(|value| {
        json!({
            "id": format!("env:value:synthetic:{value}"), "field_id": "env:field:synthetic:src_ip",
            "value_kind": "sample", "value": value, "vocabulary": "sampled",
            "evidence_kind": "observed", "provenance_ids": ["prov:synthetic"]
        })
    }).collect());
    let result = check_with("#type=synthetic | sum(src_ip)", Some(&pack), false);
    assert_eq!(result.outcome, Outcome::Ready, "{result:?}");
}

#[test]
fn generated_arithmetic_and_aggregation_use_truth_checks() {
    let assign = json!({"op":"assign","field":"flag","expression":{
        "kind":"compare","operator":"gt","left":{"kind":"field","name":"level"},
        "right":{"kind":"literal","value":3}
    }});
    for consumer in [
        json!({"op":"assign","field":"score","expression":{"kind":"binary","operator":"multiply",
            "left":{"kind":"field","name":"flag"},"right":{"kind":"literal","value":7}}}),
        json!({"op":"call","function":"sum","args":[{"value":{"kind":"field","name":"flag"}}]}),
    ] {
        let request =
            serde_json::from_value(json!({"schema_version":1,"input":{"mode":"plan","plan":{
                "source":{},"steps":[assign, consumer]
            }}}))
            .unwrap();
        let result = app::generate(request, None);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{result:?}");
        assert_eq!(
            warning_codes(&result)
                .iter()
                .filter(|&&code| code == "CQL_TRUTH_OPERAND")
                .count(),
            1,
            "{result:?}"
        );
    }
}

#[test]
fn numeric_and_fixed_text_conditions_need_a_boolean_test() {
    for (query, hint) in [
        (
            "flag := if(level > 3, then=1, else=0) | test(flag)",
            "Write flag != 0",
        ),
        ("flag := weight + 1 | test(flag)", "this test never passes"),
        ("flag := -weight | test(flag)", "Write flag != 0"),
        (
            "flag := 1 | label := if(flag, then=1, else=0)",
            "always takes else",
        ),
        ("label := if(1, then=2, else=3)", "Write true"),
        (
            "label := if(weight - 3, then=2, else=3)",
            "Write (weight - 3) != 0",
        ),
        (
            "count(as=n) | label := if(n, then=2, else=3)",
            "Write n != 0",
        ),
        ("count() | test(_count)", "Write _count != 0"),
        ("length(label, as=n) | test(n)", "Write n != 0"),
        ("array:length(\"items[]\", as=n) | test(n)", "Write n != 0"),
        ("text:length(label, as=n) | test(n)", "Write n != 0"),
        ("math:abs(weight, as=n) | test(n)", "Write n != 0"),
        ("round(weight, as=n) | test(n)", "Write n != 0"),
        (
            "percentile(weight, percentiles=[75], as=p) | test(p_75)",
            "Write p_75 != 0",
        ),
        (
            "flag := if(level > 3, then=\"yes\", else=\"no\") | test(flag)",
            "Write flag == \"yes\"",
        ),
        (
            "flag := \"enabled\" | test(flag)",
            "Write flag == \"enabled\"",
        ),
        (
            "flag := if(level > 3, then=\"dead\", else=\"beef\") | test(flag)",
            "Write flag == \"dead\"",
        ),
        (
            "flag := weight + 1 | rename(flag, as=n) | test(n)",
            "Write n != 0",
        ),
    ] {
        silent_warning(query, "CQL_TRUTH_OPERAND", hint);
    }
    silent_ready(&[
        "flag := if(level > 3, then=1, else=0) | test(flag != 0)",
        "flag := if(level > 3, then=1, else=0) | test(!flag)",
        "flag := if(level > 3, then=1, else=0) | label := !flag",
        "flag := if(level > 3, then=1, else=0) | label := if(flag > 0, then=2, else=3)",
        "flag := 1 | label := if(flag == 1, then=2, else=3)",
        "flag := if(level > 3, then=\"yes\", else=\"no\") | test(flag == \"yes\")",
        "flag := if(level > 3, then=\"true\", else=\"false\") | test(flag)",
        "flag := \"false\" | test(flag)",
        "flag := 1 | flag := \"true\" | test(flag)",
        "test(\"example\")",
        "test(flag)",
    ]);
}

#[test]
fn computed_number_filters_use_unpadded_decimal_text() {
    for (query, hint) in [
        ("ratio := weight / weight | ratio=1.0", "Write ratio=1"),
        ("ratio := weight / weight | ratio!=1.0", "keeps every row"),
        ("ratio := weight / weight | not ratio=1.0", "Write ratio!=1"),
        (
            "ratio := weight / weight | in(ratio, values=[1.0])",
            "Write 1 in values=",
        ),
        ("avg(weight, as=n) | n=0.0", "Write n=0"),
        ("avg(weight, as=n) | n=0.50", "Write n=0.5"),
        ("avg(weight, as=n) | n=.5", "Write n=0.5"),
        ("n := 007 | n=007", "Write n=7"),
        ("n := 1e3 | n=1e3", "Write n=1000"),
        ("n := 1.0 | n=\"+1\"", "Write n=1"),
        ("n := .5 | n=\".5\"", "Write n=0.5"),
        ("n := 1.0 | copy := n | copy=1.0", "Write copy=1"),
    ] {
        silent_warning(query, "CQL_TEXT_NEVER_WRITTEN", hint);
    }
    silent_ready(&[
        "ratio := weight / weight | ratio=1",
        "avg(weight, as=n) | n=0.5",
        "ratio := weight / weight | ratio>=1.0",
        "ratio := weight / weight | test(ratio == 1.0)",
        "ratio := weight / weight | in(ratio, values=[1.0,1])",
        "ratio := format(\"%.1f\", field=weight) | ratio=1.0",
        "ratio := formatTime(\"%S.0\") | ratio=01.0",
        "ratio := \"1.0\" | ratio=1.0",
        "ratio=1.0",
        "n := 1.0 | n=1234567890123456.0",
        "n := 1.0 | n=1.234567890123450",
        "n := weight * weight | n=1.0E24",
        "n := 1.0 | parseJson() | n=1.0",
    ]);
}

#[test]
fn computed_number_filters_use_the_platform_spelling() {
    for (query, hint) in [
        (
            "avg(weight, as=n) | n=20000001.5",
            "Write test(n == 20000001.5).",
        ),
        (
            "n := size / 1000 | n!=1798472869.549",
            "Write test(n != 1798472869.549).",
        ),
        (
            r#"n := size / 1000 | n="1.798472869549e9""#,
            "1.798472869549E9",
        ),
        ("n := size / 1000 | n=-0.0005", "Write test(n == -0.0005)."),
        ("n := size / 1000 | n=1E18", "Write n=1000000000000000000."),
        (
            r#"unit:convert(size, from="B", to="B", as=n) | n=0.50"#,
            "Write n=0.5.",
        ),
        (
            "n := size / 1000 | in(n, values=[-0.0005, 0.5])",
            r#"Write "-5.0E-4" in values="#,
        ),
        (
            "n := size / 1000 | in(n, values=[0.50])",
            "Write 0.5 in values=",
        ),
    ] {
        silent_warning(query, "CQL_TEXT_NEVER_WRITTEN", hint);
    }
    silent_ready(&[
        r#"n := size / 1000 | n="1.798472869549E9""#,
        "n := size / 1000 | n=1.798472869549E9",
        "n := size / 1000 | n=-5.0E-4",
        r#"n := size / 1000 | in(n, values=["-5.0E-4", 0.5])"#,
        r#"n := size / 1000 | in(n, values=["1.798472869549e9"], ignoreCase=true)"#,
        r#"n := size / 1000 | in(n, values=[-0.0005, "-5.0E-4"])"#,
        "n := size / 1000 | test(n == 1798472869.549)",
        r#"n := size / 1000 | test(n == "1798472869.549")"#,
        "n := size / 1000 | n>1798472869",
        "n := size / 1000 | n=1000000000000000000",
        "n := size / 1000 | n=0.30000000000000004",
        "n=1798472869.549",
        r#"unit:convert(size, from="B", to="B", as=n) | n=0.5"#,
        r#"unit:convert(size, from="B", to="B", keepUnit=true, as=n) | n="0.5 B""#,
    ]);
}

#[test]
fn facts_reach_the_rows_of_an_aggregate() {
    let assigned = "flag := level > 3";
    for step in [
        "groupBy([label, flag]) | flag=1",
        "groupBy(label, function=selectLast(flag)) | flag=1",
        "table([label, flag], limit=max) | test(flag == 1)",
    ] {
        silent_warning(
            &format!("{assigned} | {step}"),
            "CQL_TRUTH_OPERAND",
            "true or false. Write flag",
        );
    }
    for (query, hint) in [
        (
            "groupBy(label, function=count(as=n)) | test(n)",
            "Write n != 0",
        ),
        (
            "groupBy(label, function=[n := count(), collect(weight)]) | hit := if(n, then=1, else=0)",
            "Write n != 0",
        ),
        (
            "groupBy(label, function={level > 3 | count()}) | test(_count)",
            "Write _count != 0",
        ),
        (
            "bucket(span=1h, function=groupBy(label, function=max(weight, as=n))) | test(n)",
            "Write n != 0",
        ),
    ] {
        silent_warning(query, "CQL_TRUTH_OPERAND", hint);
    }
    for query in [
        "groupBy(label, function=avg(weight, as=n)) | n=0.50",
        "groupBy(label, function=[count(), avg(weight, as=n)]) | n!=0.50",
        "ratio := weight / size | groupBy([label, ratio]) | ratio=0.50",
    ] {
        silent_warning(query, "CQL_TEXT_NEVER_WRITTEN", "=0.5.");
    }
    silent_ready(&[
        "groupBy(label, function=selectLast(version)) | version=1.0",
        "groupBy(label, function=collect(version)) | version=1.0",
        "groupBy(label, function=count(as=n)) | n=1",
        "groupBy(label, function=count(as=n)) | test(n > 1)",
        "groupBy([label, enabled]) | test(enabled)",
    ]);
}

#[test]
fn accepts_for_advisory_and_unknown_codes_are_unused() {
    for (code, explanation) in [
        ("CQL_UNLISTED_VALUE", "is not a blocking warning"),
        ("CQL_ARRAY_OUTPUT_REUSE", "is not a blocking warning"),
        ("CQL_UNUSED_ACCEPT", "is not a blocking warning"),
        ("CQL_INVALID_ACCEPT", "cannot answer CQL_INVALID_ACCEPT"),
        ("CQL_EXAMPLE_MISSING", "has no query diagnostic code named"),
    ] {
        let comment = format!("// cqlmatic accept {code}: expected during sampling");
        let result = check(&format!("kind=sample | count()\n{comment}"));
        assert_eq!(result.outcome, Outcome::Ready, "{comment}: {result:?}");
        assert!(invalid_accepts(&result).is_empty(), "{comment}: {result:?}");
        assert_eq!(unused_accepts(&result).len(), 1, "{comment}: {result:?}");
        assert!(
            unused_accepts(&result)[0].contains(explanation),
            "{result:?}"
        );
        assert_eq!(result.exit_code(false), 0, "{result:?}");
        assert_eq!(result.exit_code(true), 1, "{result:?}");
        let blocked = commented(&comment);
        assert_eq!(blocked.outcome, Outcome::NeedsFix, "{blocked:?}");
        assert_eq!(
            warning_codes(&blocked),
            ["CQL_SORT_HEAD", "CQL_UNUSED_ACCEPT"],
            "{blocked:?}"
        );

        let too_short = check(&format!("kind=sample // cqlmatic accept {code}: brief"));
        assert_eq!(too_short.outcome, Outcome::NeedsFix, "{too_short:?}");
        assert!(invalid_accepts(&too_short)[0].contains("too short"));
        let repeated = check(&format!("kind=sample\n{comment}\n{comment}"));
        assert_eq!(repeated.outcome, Outcome::NeedsFix, "{repeated:?}");
        assert!(invalid_accepts(&repeated)[0].contains("repeats an earlier accept"));
    }
}

use cqlmatic::{
    app, catalog,
    contracts::{CheckRequest, Context, Outcome, Severity},
    language::{ast::Step, parser},
};

fn check(query: &str) -> cqlmatic::contracts::Analysis {
    app::check(
        CheckRequest {
            schema_version: 1,
            id: None,
            query: query.into(),
            context: Context::default(),
            parameters: Default::default(),
        },
        None,
    )
}

fn call_arguments(query: &str) -> Vec<(String, String)> {
    let parsed = parser::parse(query).unwrap_or_else(|_| panic!("cannot parse {query}"));
    let [Step::Call(call)] = parsed.steps.as_slice() else {
        panic!("expected one call in {query}");
    };
    let resolved = catalog::resolve(call).expect("known call");
    assert!(resolved.diagnostics.is_empty(), "{query}");
    resolved
        .arguments
        .into_iter()
        .map(|(name, value)| (name, value.render()))
        .collect()
}

#[test]
fn unnamed_arguments_recover_the_values_and_names() {
    for (wrong, right) in [
        (
            "collect(fields=account, 29, false)",
            "collect(account, limit=29, multival=false)",
        ),
        (
            "collect([account, workstation], 23)",
            "collect([account, workstation], limit=23)",
        ),
        (
            "selectLast(fields=region, zone)",
            "selectLast([region, zone])",
        ),
        (
            "selectFromMax(value, [host, zone])",
            "selectFromMax(value, include=[host, zone])",
        ),
        ("select(fields=region, zone)", "select([region, zone])"),
        ("subnet(address, 24)", "subnet(address, bits=24)"),
        ("subnet(16, address)", "subnet(address, bits=16)"),
        ("subnet(16, field=address)", "subnet(address, bits=16)"),
        (
            "subnet(field=address, 24, as=net)",
            "subnet(address, bits=24, as=net)",
        ),
        ("math:pow(bytes, 3)", "math:pow(bytes, exponent=3)"),
        ("math:pow(field=bytes, 4)", "math:pow(bytes, exponent=4)"),
        (
            "math:pow(2, field=sampleSize, as=squared)",
            "math:pow(sampleSize, exponent=2, as=squared)",
        ),
        (
            "text:startsWith(command, \"start\")",
            "text:startsWith(command, substring=\"start\")",
        ),
        (
            "text:endsWith(string=command, \".zip\")",
            "text:endsWith(command, substring=\".zip\")",
        ),
        (
            "text:positionOf(message, \"/\", begin=2)",
            "text:positionOf(message, character=\"/\", begin=2)",
        ),
        ("sample(25, source)", "sample(25, field=source)"),
        ("sample(source, 25)", "sample(25, field=source)"),
        ("sample(source, percentage=15)", "sample(15, field=source)"),
        (
            "parseFixedWidth(message, columns=[date, kind], [10, 4])",
            "parseFixedWidth(message, columns=[date, kind], widths=[10, 4])",
        ),
        (
            "parseFixedWidth([10, 4], columns=[date, kind], field=message)",
            "parseFixedWidth(message, columns=[date, kind], widths=[10, 4])",
        ),
        (
            "parseCsv(field=message, [date, kind])",
            "parseCsv(message, columns=[date, kind])",
        ),
        (
            "parseCsv(message, columns=[date, kind], true, trim=false)",
            "parseCsv(message, columns=[date, kind], excludeEmpty=true, trim=false)",
        ),
        (
            "array:contains(array=\"codes[]\", \"red\")",
            "array:contains(\"codes[]\", value=\"red\")",
        ),
        (
            "match(address, \"labels.csv\", column=ip)",
            "match(\"labels.csv\", field=address, column=ip)",
        ),
        (
            "match(address, table=\"labels.csv\", column=ip)",
            "match(\"labels.csv\", field=address, column=ip)",
        ),
        (
            "matchAsArray(\"addresses.csv\", address, 10, column=ip)",
            "matchAsArray(\"addresses.csv\", field=address, nrows=10, column=ip)",
        ),
        (
            "readFile(7, file=\"hosts.csv\", include=[hostname, zone])",
            "readFile(\"hosts.csv\", include=[hostname, zone], limit=7)",
        ),
        (
            "readFile([hostname, zone], file=\"hosts.csv\")",
            "readFile(\"hosts.csv\", include=[hostname, zone])",
        ),
        (
            "series(collect=region, 10m, maxduration=1h)",
            "series(region, maxpause=10m, maxduration=1h)",
        ),
        (
            "selfJoinFilter(account, {region=west})",
            "selfJoinFilter(account, where={region=west})",
        ),
        (
            "session(10m, function=count())",
            "session(count(), maxpause=10m)",
        ),
        ("session(count(), 30s)", "session(count(), maxpause=30s)"),
        (
            "session(10m, count(), sum(bytes))",
            "session([count(), sum(bytes)], maxpause=10m)",
        ),
        (
            "session(function=count(), 10m, sum(bytes))",
            "session([count(), sum(bytes)], maxpause=10m)",
        ),
        (
            "array:sort(\"tags[]\", descending)",
            "array:sort(\"tags[]\", order=descending)",
        ),
    ] {
        let bad = check(wrong);
        assert!(
            matches!(bad.outcome, Outcome::Invalid | Outcome::Unsupported),
            "{wrong}: {:?}",
            bad.diagnostics
        );
        let forms: Vec<_> = bad
            .diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .filter_map(|d| d.message.split_once(" Write "))
            .filter_map(|(_, form)| form.strip_suffix('.'))
            .collect();
        let expected = check(right);
        assert!(
            matches!(expected.outcome, Outcome::Ready),
            "{right}: {:?}",
            expected.diagnostics
        );
        assert_eq!(forms.len(), 1, "{wrong}: {:?}", bad.diagnostics);
        assert_eq!(
            call_arguments(forms[0]),
            call_arguments(right),
            "{wrong}: {}",
            forms[0]
        );
        // The errors of the wrong binding give way to the one with the call to write.
        let errors = bad
            .diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error);
        assert_eq!(errors.count(), 1, "{wrong}: {:?}", bad.diagnostics);
    }
}

/// A function that takes a plain list reads an unnamed option as one more field.
#[test]
fn options_after_a_plain_list_get_their_names() {
    for (query, form) in [
        ("collect(account, 23)", "collect(account, limit=23)"),
        ("collect(account, true)", "collect(account, multival=true)"),
        (
            "series(region, 10m, maxpause=1m)",
            "series(region, maxduration=10m, maxpause=1m)",
        ),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains(&format!("write {form}."))),
            "{query}: {:?}",
            result.diagnostics
        );
        assert_eq!(check(form).outcome, Outcome::Ready, "{form}");
    }
    for query in ["series(region, 10m)", "groupBy(region, 5m)"] {
        let result = check(query);
        assert_eq!(result.outcome, Outcome::NeedsFix, "{query}");
        assert!(
            result.diagnostics.iter().any(|d| d
                .message
                .contains("m as a field name. Its other arguments are ")),
            "{query}: {:?}",
            result.diagnostics
        );
    }
    for query in [
        "collect(account, workstation, limit=23)",
        "selectLast(region, zone)",
        "table(a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q,r,s,t)",
        "groupBy([region, 5m], limit=max)",
    ] {
        let result = check(query);
        assert_eq!(
            result.outcome,
            Outcome::Ready,
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn ambiguous_arguments_do_not_get_a_replacement() {
    for query in [
        "default(host, login)",
        "regex(host, mail)",
        r#"format("%s", field=account, field=owner)"#,
        "geohash(latitude, longitude)",
        "bucket(span=1h, span=2h, count())",
        "timeChart(count(), [hostname, device])",
        r#"regex(regex="x", field=hostname, false)"#,
        r#"splitString(path, "/", ",")"#,
        r#"formatTime(@timestamp,format="%d %A")"#,
        r#"join(query={region=west}, ...)"#,
        r#"bucket(_time, "1h")"#,
        "timeChart(count(), max)",
        "bucket(1h, count(), max)",
        r#"in(host, ["west"], true)"#,
    ] {
        let result = check(query);
        assert!(
            matches!(result.outcome, Outcome::Invalid | Outcome::Unsupported),
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| !d.message.contains(" Write ")),
            "{query}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn complete_forms_replace_errors_from_the_wrong_binding() {
    for (query, verdict, form) in [
        (
            r#"label := format([account, workstation], "%s/%s")"#,
            Outcome::Invalid,
            r#"label := format("%s/%s", field=[account, workstation])"#,
        ),
        (
            r#"rx := replace(path, regex="[0-9]+", with="*")"#,
            Outcome::Invalid,
            r#"rx := replace(field=path, regex="[0-9]+", with="*")"#,
        ),
        (
            "timeChart(span=3h, sum(bytes))",
            Outcome::Unsupported,
            "timeChart(span=3h, function=sum(bytes))",
        ),
        (
            r#"regex(path, "[0-9]+")"#,
            Outcome::Invalid,
            r#"regex("[0-9]+", field=path)"#,
        ),
        (
            "groupBy(host, count(), [sum(bytes), avg(bytes)])",
            Outcome::Invalid,
            "groupBy(host, function=[count(), sum(bytes), avg(bytes)])",
        ),
    ] {
        let result = check(query);
        assert_eq!(result.outcome, verdict, "{query}: {:?}", result.diagnostics);
        let errors: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert_eq!(errors.len(), 1, "{query}: {:?}", result.diagnostics);
        assert!(
            errors[0].message.ends_with(&format!(" Write {form}.")),
            "{query}: {:?}",
            result.diagnostics
        );
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.code == "CQL_TIME_BUCKET_SERIES_LIMIT"),
            "{query}"
        );
        assert_eq!(check(form).outcome, Outcome::Ready, "{form}");
    }
    let query =
        "label := format([account, workstation], \"%s/%s\") // Keep this output.\n| count()";
    let result = check(query);
    let diagnostic = result
        .diagnostics
        .iter()
        .find(|d| d.code == "CQL_ARGUMENT_COUNT")
        .unwrap();
    let span = diagnostic.span.as_ref().unwrap();
    assert_eq!(
        &query[span.start..span.end],
        r#"label := format([account, workstation], "%s/%s")"#
    );
    assert!(
        diagnostic
            .message
            .contains(r#"Write label := format("%s/%s", field=[account, workstation])."#)
    );

    let calculated = check("timeChart(1 + 2, span=3h)");
    assert!(
        calculated
            .diagnostics
            .iter()
            .any(|d| d.message.contains("Assign the value to a field first."))
    );
}

#[test]
fn verifies_a_complete_replacement_in_its_pipeline() {
    let input = r#"createEvents(["alpha", "beta"]) | "#;
    for (aggregate, function) in [("count()", "count()"), ("{count()}", "{count()}")] {
        let query = format!("{input}partition({{region=west}}, {aggregate})");
        let expected = format!("partition({function}, condition={{region=west}})");
        let result = check(&query);
        let errors: Vec<_> = result
            .diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert_eq!(result.outcome, Outcome::Invalid, "{query}");
        assert_eq!(errors.len(), 1, "{:?}", result.diagnostics);
        assert!(
            errors[0].message.ends_with(&format!("Write {expected}.")),
            "{:?}",
            result.diagnostics
        );
        assert_eq!(check(&format!("{input}{expected}")).outcome, Outcome::Ready);
    }
}

#[test]
fn preserves_an_assignment_inside_an_aggregate_list() {
    let query = "stats([p:=percentile(bytes, [50, 95])])";
    let result = check(query);
    assert_eq!(result.outcome, Outcome::Invalid);
    let error = result
        .diagnostics
        .iter()
        .find(|d| d.code == "CQL_ARGUMENT_COUNT")
        .unwrap();
    assert!(
        error
            .message
            .ends_with("Write p := percentile(bytes, percentiles=[50, 95])."),
        "{error:?}"
    );
    let span = error.span.as_ref().unwrap();
    assert_eq!(
        &query[span.start..span.end],
        "p:=percentile(bytes, [50, 95])"
    );
}

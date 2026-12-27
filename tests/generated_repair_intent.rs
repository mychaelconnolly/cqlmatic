use cqlmatic::{
    app,
    contracts::{Analysis, CheckRequest, Context, Outcome},
};
use proptest::prelude::*;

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

fn finished(message: &str) -> Option<&str> {
    for mark in [
        " Write ",
        ", write ",
        " write ",
        " replace the assignment with ",
    ] {
        if let Some((_, form)) = message.rsplit_once(mark)
            && !form.starts_with("a form such as ")
        {
            let form = form.strip_suffix('.').unwrap_or(form);
            return Some(form.split_once(" instead of ").map_or(form, |(cql, _)| cql));
        }
    }
    None
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    // A finished repair preserves the caller's fields, values and output names.
    #[test]
    fn finished_repairs_keep_query_inputs_and_outputs(seed in 0u16..999, bound in 2u16..79) {
        let key = format!("dock_{seed}");
        let order = format!("time_{seed}");
        let value = format!("depth_{seed}");
        let alias = format!("total_{seed}");
        let text = format!("pier_{seed}");
        let number = bound.to_string();

        let cases = [
            (format!("sum({value}>{bound}, as={alias})"), vec![&value, &number, &alias]),
            (format!("count({value}>{order}, as={alias})"), vec![&value, &order, &alias]),
            (format!("{alias} := count({value}={bound})"), vec![&alias, &value, &number]),
            (format!("trim({value}, as={alias})"), vec![&value, &alias]),
            (format!("tolower({value}, as={alias})"), vec![&value, &alias]),
            (format!("median({value}, as={alias})"), vec![&value, &alias]),
            (format!("variance({value}, as={alias})"), vec![&value, &alias]),
            (format!("values({value}, as={alias})"), vec![&value, &alias]),
            (format!("dedup({key})"), vec![&key]),
            (format!("contains(\"{key}[]\", \"{text}\")"), vec![&key, &text]),
            (format!("startsWith({key}, \"{text}\")"), vec![&key, &text]),
            (format!("indexOf({key}, \"x\", as={alias})"), vec![&key, &alias]),
            (format!("geoDistance({key}, {order}, {value}, {text}, as={alias})"),
                vec![&key, &order, &value, &text, &alias]),
            (format!("eventstats(sum({value}, as={alias}), by={key})"),
                vec![&value, &alias, &key]),
            (format!("eventstats(function=sum({value}, as={alias}))"), vec![&value, &alias]),
            (format!("concat([{key}, {value}], separator=\"{text}\", as={alias})"),
                vec![&key, &value, &text, &alias]),
            (format!("array:join(\"{key}[]\", separator=\"{text}\", as={alias})"),
                vec![&key, &text, &alias]),
            (format!("array:length({key}, as={alias})"), vec![&key, &alias]),
            (format!("if({key}=\"*.{text}\", then={bound}, else=0, as={alias})"),
                vec![&key, &text, &number, &alias]),
            (format!("join({{#type={text}}}, on={key}, type=left, include={value})"),
                vec![&text, &key, &value]),
            (format!("correlate(east: {{#type={text}}}, west: {{#type=dock}}, field=[{key}, {value}], within={bound}m)"),
                vec![&key, &value]),
            (format!("{key}=\"*{text}*\"/i"), vec![&text]),
            (format!("#type={text} ({value}<{bound} OR in({key}, values=[\"{alias}\"]))"),
                vec![&text, &value, &number, &key, &alias]),
            (format!("partition(by={key}, orderby={order}, order=desc, function=sum({value}, as={alias}))"),
                vec![&key, &order, &value, &alias]),
            (format!("groupBy({key}, function=[sort({order}, limit={bound}), neighbor({value}, prefix={alias})])"),
                vec![&order, &number, &value, &alias]),
            (format!("neighbor(field={value}, direction=previous, as={alias})"), vec![&value, &alias]),
            (format!("lower([{key}, {value}])"), vec![&key, &value]),
            (format!("round({key} / {value})"), vec![&key, &value]),
            (format!("groupBy(bucket({bound}h), function=sum({value}, as={alias}))"),
                vec![&number, &value, &alias]),
            (format!("{key} in [\"{text}\"]"), vec![&key, &text]),
        ];
        for (query, names) in cases {
            let result = check(&query);
            prop_assert!(matches!(result.outcome, Outcome::Invalid | Outcome::Unsupported), "{query}: {:?}", result.diagnostics);
            let message = &result.diagnostics[0].message;
            let Some(form) = finished(message) else {
                prop_assert!(false, "{query}: {message}");
                continue;
            };
            for name in names {
                prop_assert!(form.contains(name), "{query}: {name} is absent from {form}");
            }
            if query.starts_with("dedup(") {
                prop_assert!(form.contains("function=tail(1)") && form.contains("limit=max"), "{form}");
            }
        }

        for (call, names) in [
            (format!("array:length({key})"), vec![&key]),
            (
                format!("concat([{key}, {value}], separator=\"{text}\")"),
                vec![&key, &value, &text],
            ),
        ] {
            let result = check(&format!("{alias} := {call}"));
            let message = &result.diagnostics[0].message;
            let Some(form) = finished(message) else {
                prop_assert!(false, "{call}: {message}");
                continue;
            };
            for name in names {
                prop_assert!(form.contains(name), "{call}: {name} is absent from {form}");
            }
            let repaired = format!("{alias} := {form}");
            let result = check(&repaired);
            prop_assert_eq!(result.outcome, Outcome::Ready, "{}: {:?}", repaired, result.diagnostics);
        }

        for case_sensitive in [true, false] {
            let query = format!(r#"in({key}, values=["{text}"], case={case_sensitive})"#);
            let result = check(&query);
            let message = &result.diagnostics[0].message;
            let expected_argument = format!("ignoreCase={}", !case_sensitive);
            prop_assert_eq!(finished(message), Some(expected_argument.as_str()));
            let repaired = query.replace(&format!("case={case_sensitive}"), &expected_argument);
            prop_assert_eq!(check(&repaired).outcome, Outcome::Ready);
        }

        for query in [
            format!("partition(by={key}, orderby={order}, limit={bound}, function=count(as={alias}))"),
            format!("sort({order}, limit={bound}) | accumulate(sum({value}, as={alias}), groupBy={key})"),
            format!("eventstats(function=count(as={alias}))"),
            format!("lower([{key}, {value}], as={alias})"),
            format!("sum({key}={bound}, field={value})"),
            format!("parseCsv(limit={bound})"),
            format!("series([{value}], limit={bound})"),
        ] {
            let result = check(&query);
            prop_assert!(finished(&result.diagnostics[0].message).is_none(), "{query}: {:?}", result.diagnostics);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn foreign_function_names_keep_fields_and_aliases(seed in 0u16..999) {
        let input = format!("depth_{seed}");
        let output = format!("total_{seed}");
        for name in [
            "count_distinct", "countDistinct", "distinct_count", "approx_count_distinct",
            "dcount", "dc", "estdc", "uniq", "nunique", "APPROX_COUNT_DISTINCT",
        ] {
            let call = format!("{name}({input}, as={output})");
            let query = format!("stats(function={call})");
            let result = check(&query);
            prop_assert_ne!(&result.outcome, &Outcome::Ready, "{}", query);
            let advice = finished(&result.diagnostics[0].message);
            let expected = format!("count({input}, distinct=true, as={output})");
            prop_assert_eq!(advice, Some(expected.as_str()), "{}", query);
            prop_assert_eq!(check(&query.replace(&call, &expected)).outcome, Outcome::Ready);
        }
        for (names, argument, expected) in [
            (&["distinct", "unique"][..], input.clone(), format!("groupBy({input}, function=[], limit=max)")),
            (&["make_set", "collect_set"], input.clone(), format!("collect({input})")),
            (&["last", "latest", "last_value"], input.clone(), format!("selectLast({input})")),
            (&["first", "earliest", "first_value"], input.clone(), format!("selectFromMin(field=@timestamp, include=[{input}])")),
            (&["quantile", "approx_percentile", "approx_quantile"], format!("{input}, 0.95"), format!("percentile({input}, percentiles=[95])")),
            (&["unnest", "explode", "mv_expand"], input.clone(), format!("split({input})")),
            (&["to_lower", "toLower", "tolower"], input.clone(), format!("lower({input})")),
            (&["len", "strlen", "char_length"], input.clone(), format!("length({input})")),
        ] {
            for name in names {
                let query = format!("{name}({argument})");
                let result = check(&query);
                prop_assert_ne!(&result.outcome, &Outcome::Ready, "{}", query);
                let advice = finished(&result.diagnostics[0].message);
                prop_assert_eq!(advice, Some(expected.as_str()), "{}", query);
                prop_assert_eq!(check(&expected).outcome, Outcome::Ready);
            }
        }
    }

    #[test]
    fn foreign_argument_names_keep_values_and_other_arguments(seed in 0u16..999, size in 1u16..99) {
        let input = format!("depth_{seed}");
        let output = format!("total_{seed}");
        let argument = format!(r#"file="berths_{seed}.csv""#);
        for (query, wrong, target) in [
            (format!("groupBy(by={input})"), format!("by={input}"), format!("field={input}")),
            (format!("sort({input}, Num={size})"), format!("Num={size}"), format!("limit={size}")),
            (format!("top({input}, rows={size})"), format!("rows={size}"), format!("limit={size}")),
            (format!("timeChart(every=2h, keys={input}, function=count(), limit=500)"), format!("every=2h, keys={input}"), format!("span=2h, series={input}")),
            (format!("table(cols=[{input}], limit={size})"), format!("cols=[{input}]"), format!("fields=[{input}]")),
            (format!("stats(agg=count(as={output}))"), format!("agg=count(as={output})"), format!("function=count(as={output})")),
            (format!("sort({input}, descending=false)"), "descending=false".into(), "order=asc".into()),
            (format!("percentile({input}, q=[90, 95])"), "q=[90, 95]".into(), "percentiles=[90, 95]".into()),
            (format!(r#"readFile(path="berths_{seed}.csv")"#), format!(r#"path="berths_{seed}.csv""#), argument),
            (format!("sum({input}, output={output})"), format!("output={output}"), format!("as={output}")),
            (format!(r#"formatTime("%Y", field={input}, time_zone="UTC", as={output})"#), r#"time_zone="UTC""#.into(), r#"timezone="UTC""#.into()),
            (format!(r#"splitString({input}, sep=",")"#), r#"sep=",""#.into(), r#"by=",""#.into()),
            (format!(r#"in({input}, values=["blue"], ignore_case=true)"#), "ignore_case=true".into(), "ignoreCase=true".into()),
        ] {
            let result = check(&query);
            prop_assert_ne!(&result.outcome, &Outcome::Ready, "{}", query);
            let message = &result.diagnostics[0].message;
            prop_assert!(message.contains(&target), "{}: {}", query, message);
            prop_assert_eq!(result.diagnostics.iter().filter(|d| d.code == "CQL_ARGUMENT_REQUIRED").count(), 0, "{}", query);
            prop_assert_eq!(check(&query.replace(&wrong, &target)).outcome, Outcome::Ready, "{}", query);
        }
        for (names, before, after, value, argument) in [
            (&["by", "on", "key", "keys", "group", "fields"][..], "groupBy(", ")", input.as_str(), "field"),
            (&["n", "num", "count", "rows", "size"], "top(draft, ", ")", "17", "limit"),
            (&["max"], "head(", ")", "17", "limit"),
            (&["interval", "bin", "step", "period", "every", "window"], "timeChart(function=count(), ", ")", "2h", "span"),
            (&["agg", "aggregate", "aggregates", "metrics", "func", "functions"], "stats(", ")", "count()", "function"),
            (&["p", "percentile", "quantile", "quantiles", "q"], "percentile(draft, ", ")", "[91, 97]", "percentiles"),
        ] {
            for name in names {
                let old = format!("{name}={value}");
                let query = format!("{before}{old}{after}");
                let result = check(&query);
                let corrected = format!("{argument}={value}");
                prop_assert_ne!(&result.outcome, &Outcome::Ready, "{}", query);
                prop_assert!(result.diagnostics[0].message.contains(&corrected), "{}: {:?}", query, result.diagnostics);
                prop_assert_eq!(check(&query.replace(&old, &corrected)).outcome, Outcome::Ready, "{}", query);
            }
        }
        prop_assert_eq!(check(&format!("top({input}, max=tide)")).outcome, Outcome::Ready);
    }
}

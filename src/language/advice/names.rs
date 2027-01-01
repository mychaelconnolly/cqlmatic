//! Checked forms for names borrowed from other query languages.
use super::*;

pub(in crate::language) struct FunctionSite<'a> {
    pub query: &'a str,
    pub stage: Option<(usize, usize)>,
    pub assigned: Option<&'a str>,
    pub scalar: bool,
    pub nested: bool,
}

impl FunctionSite<'_> {
    fn message(&self, range: Range<usize>, form: &str, why: &str) -> Option<String> {
        if form.is_empty() || form.len() > 2 * LONGEST || form.contains(['\r', '\n']) {
            return None;
        }
        let mut repaired = self.query.to_owned();
        repaired.replace_range(range.clone(), form);
        if repaired.len() > crate::contracts::MAX_QUERY_UTF16
            && repaired
                .encode_utf16()
                .take(crate::contracts::MAX_QUERY_UTF16 + 1)
                .count()
                > crate::contracts::MAX_QUERY_UTF16
        {
            return None;
        }
        let pipeline = parser::read_query(&repaired)?;
        super::super::validate::replacement_for_advice(
            &pipeline,
            &repaired,
            self.query,
            range,
            form.len(),
        )
        .then(|| format!("{why} Write {form}."))
    }

    fn call(&self, call: &Call, form: &str, why: &str) -> Option<String> {
        self.message(call.start..call.end, form, why)
    }

    fn step(&self, call: &Call, form: &str, why: &str) -> Option<String> {
        let (start, end) = self.stage?;
        if self.nested || end != call.end || (start != call.start && self.assigned.is_none()) {
            return None;
        }
        self.message(start..end, form, why)
    }
}

fn candidates(name: &str) -> Vec<String> {
    let name = normalized_name(name);
    let mut names = vec![name.clone()];
    if let Some((prefix, suffix)) = name.rsplit_once(':') {
        names.push(suffix.into());
        names.push(format!("{prefix}{suffix}"));
        names.push(format!("{suffix}{prefix}"));
    }
    names
}

pub(super) fn is_foreign_function(name: &str) -> bool {
    candidates(name).iter().any(|name| name_is_borrowed(name))
}

fn name_is_borrowed(name: &str) -> bool {
    row_named(name).is_some() || counterpart(name, false).is_some()
}

fn catalog_name(name: &str) -> Option<&'static Function> {
    fn matches(name: &str, candidate: &str) -> bool {
        candidate
            .bytes()
            .filter(|byte| *byte != b'_')
            .map(|byte| byte.to_ascii_lowercase())
            .eq(name.bytes())
    }

    if let Some(spec) = catalog::FUNCTIONS
        .iter()
        .find(|spec| matches(name, spec.name))
    {
        return Some(spec);
    }
    let mut matching = catalog::FUNCTIONS.iter().filter(|spec| {
        spec.name
            .rsplit_once(':')
            .is_some_and(|(_, suffix)| matches(name, suffix))
    });
    let first = matching.next()?;
    matching.next().is_none().then_some(first)
}

pub(in crate::language) fn unknown(site: &FunctionSite<'_>, call: &Call) -> String {
    let (actual, receiver) = match call.name.rsplit_once('.') {
        Some((receiver, method)) => (method, Some(receiver)),
        None => (call.name.as_str(), None),
    };
    let names = candidates(actual);
    if matches!(names[0].as_str(), "union" | "append")
        && let Some(message) = union(site, call)
    {
        return message;
    }
    let mut corrected = call.clone();
    if let Some(receiver) = receiver {
        corrected.args.insert(
            0,
            Arg {
                name: None,
                value: Value::Word(receiver.into()),
            },
        );
    }

    for name in &names {
        if names[0].starts_with("array:") && name != &names[0] {
            break;
        }
        if let Some(message) = grouping(site, &corrected, name) {
            return message;
        }
        if let Some(message) = borrowed(site, &corrected, name, receiver.is_some()) {
            return message;
        }
        if let Some(spec) = catalog_name(name)
            && let Some(message) = rename(site, &corrected, spec, receiver)
        {
            return message;
        }
        if receiver.is_none()
            && (!name.starts_with("array:") || first_array(call))
            && let Some(message) = foreign_repair(
                site.query,
                call,
                name,
                site.scalar,
                site.nested,
                site.assigned,
            )
        {
            return message;
        }
    }

    // If the first argument is not an array name, even a spelling suggestion can mislead.
    let known_guess = receiver.is_some()
        || matches!(names[0].as_str(), "append" | "union" | "filter")
        || names.iter().any(|name| {
            name_is_borrowed(name) || catalog_name(name).is_some() || grouping_spelling(name)
        });
    let suffix = names
        .iter()
        .take(if names[0].starts_with("array:") {
            1
        } else {
            names.len()
        })
        .find_map(|name| foreign_function(site.query, call, name, site.scalar, site.nested))
        .unwrap_or_default();
    catalog::unknown_function(
        &call.name,
        &suffix,
        !known_guess && !call.name.contains(':'),
    )
}

fn rename(
    site: &FunctionSite<'_>,
    call: &Call,
    spec: &Function,
    receiver: Option<&str>,
) -> Option<String> {
    if spec.name.starts_with("array:") && !first_array(call) {
        return None;
    }
    if receiver.is_some() && !matches!(spec.effect, Effect::Transform | Effect::Filter) {
        return None;
    }
    if call
        .args
        .iter()
        .any(|arg| arg.name.as_deref().is_some_and(group_key))
        && spec.effect == Effect::Aggregate
    {
        return None;
    }
    let mut corrected = call.clone();
    corrected.name = spec.name.into();
    let form = if let Some(receiver) = receiver {
        let raw = site
            .query
            .get(call.start..call.end)?
            .split_once('(')?
            .1
            .strip_suffix(')')?;
        let receiver = field(receiver);
        let args = if raw.is_empty() {
            receiver
        } else {
            format!("{receiver}, {raw}")
        };
        format!("{}({args})", spec.name)
    } else {
        let raw = site.query.get(call.start..call.end)?.split_once('(')?.1;
        format!("{}({raw}", spec.name)
    };
    let why = "Use the CQL function name.";
    if spec.name == "now"
        && let Some(target) = site.assigned
    {
        return site.step(call, &format!("{target} := {form}"), why);
    }
    site.call(call, &form, why)
        .or_else(|| computed_argument(site, &corrected, site.query))
}

fn first_array(call: &Call) -> bool {
    call.args
        .first()
        .and_then(|arg| catalog::static_field_name(&arg.value))
        .is_some_and(|array| array.ends_with("[]"))
}

fn computed_argument(site: &FunctionSite<'_>, call: &Call, expressions: &str) -> Option<String> {
    let resolved = catalog::resolve(call)?;
    if !resolved.diagnostics.is_empty() {
        return None;
    }
    let mut corrected = call.clone();
    let mut assignments = Vec::new();
    for ((name, value), arg) in resolved.ordered.iter().zip(&mut corrected.args) {
        if !matches!(resolved.function.argument_kind(name), Some("f" | "F"))
            || !matches!(
                value,
                Value::Call(_) | Value::Binary { .. } | Value::Unary { .. }
            )
        {
            continue;
        }
        let temporary = if assignments.is_empty() {
            "calculated_value".to_owned()
        } else {
            format!("calculated_value_{}", assignments.len() + 1)
        };
        if site.query.contains(&temporary) {
            return None;
        }
        assignments.push(format!(
            "{temporary} := {}",
            computed_expression(expressions, value)?
        ));
        arg.value = Value::Word(temporary);
    }
    if assignments.is_empty() {
        return None;
    }
    let form = format!(
        "{} | {}{}",
        assignments.join(" | "),
        assignment(site.assigned),
        corrected.render()
    );
    if site.nested {
        site.call(
            call,
            &format!("{{{form}}}"),
            "Assign each calculation to a field first.",
        )
    } else {
        site.step(call, &form, "Assign each calculation to a field first.")
    }
}

fn positional(call: &Call) -> Option<Vec<&Value>> {
    call.args
        .iter()
        .map(|arg| arg.name.is_none().then_some(&arg.value))
        .collect()
}

fn assignment(target: Option<&str>) -> String {
    target.map_or_else(String::new, |name| format!("{name} := "))
}

#[derive(Clone, Copy)]
enum Placement {
    Call,
    Filter,
    Step,
}

type Row = (
    &'static [&'static str],
    usize,
    &'static str,
    Placement,
    &'static str,
);

const PRIVATE_IPV4: &str = r#"cidr({0}, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])"#;

#[rustfmt::skip]
const ROWS: &[Row] = &[
    (&["tolower", "lcase", "tolowercase", "lowercase"], 1, "lower({0})", Placement::Call, "Use lower() to return lowercase text."),
    (&["toupper", "ucase", "touppercase", "uppercase"], 1, "upper({0})", Placement::Call, "Use upper() to return uppercase text."),
    (&["strlen", "len", "size", "charlength", "characterlength"], 1, "length({0})", Placement::Call, "Use length() to get the text length."),
    (&["strip", "trim"], 1, "text:trim({0})", Placement::Call, "Use text:trim() to remove surrounding whitespace."),
    (&["ltrim"], 1, "text:trim({0}, mode=start)", Placement::Call, "Set mode=start to trim leading whitespace."),
    (&["rtrim"], 1, "text:trim({0}, mode=end)", Placement::Call, "Set mode=end to trim trailing whitespace."),
    (&["ln"], 1, "math:log({0})", Placement::Call, "Use math:log() for the natural logarithm."),
    (&["power", "pow"], 2, "math:pow({0}, exponent={1})", Placement::Call, "Name the exponent in math:pow()."),
    (&["ceiling"], 1, "math:ceil({0})", Placement::Call, "Use math:ceil() to round up."),
    (&["asin"], 1, "math:arcsin({0})", Placement::Call, "Use math:arcsin() for the inverse sine."),
    (&["acos"], 1, "math:arccos({0})", Placement::Call, "Use math:arccos() for the inverse cosine."),
    (&["atan"], 1, "math:arctan({0})", Placement::Call, "Use math:arctan() for the inverse tangent."),
    (&["radians"], 1, "math:deg2rad({0})", Placement::Call, "Use math:deg2rad() to convert degrees to radians."),
    (&["degrees"], 1, "math:rad2deg({0})", Placement::Call, "Use math:rad2deg() to convert radians to degrees."),
    (&["dayofweek", "weekday", "getdayofweek"], 1, "time:dayOfWeek({0})", Placement::Call, "time:dayOfWeek() returns 1 for Monday through 7 for Sunday."),
    (&["day"], 1, "time:dayOfMonth({0})", Placement::Call, "Use time:dayOfMonth() for the day of the month."),
    (&["week"], 1, "time:weekOfYear({0})", Placement::Call, "time:weekOfYear() gives the ISO week number."),
    (&["getmonth", "monthofyear"], 1, "time:month({0})", Placement::Call, "Use time:month() for the month."),
    (&["getyear"], 1, "time:year({0})", Placement::Call, "Use time:year() for the year."),
    (&["hourofday", "gethour"], 1, "time:hour({0})", Placement::Call, "Use time:hour() for the hour of the day."),
    (&["currenttimestamp", "getdate"], 0, "now()", Placement::Call, "now() returns epoch milliseconds."),
    (&["iff", "iif"], 3, "if({0}, then={1}, else={2})", Placement::Call, "Name the two results in if()."),
    (&["fromunixtime", "unixtimesecondstodatetime"], 1, "{0} * 1000", Placement::Call, "CQL uses epoch milliseconds."),
    (&["base64decodetostring", "frombase64"], 1, "base64Decode({0})", Placement::Call, "Use base64Decode() to decode Base64 text."),
    (&["tobase64"], 1, "base64Encode({0})", Placement::Call, "Use base64Encode() to encode Base64 text."),
    (&["hashsha256"], 1, "crypto:sha256({0})", Placement::Call, "Use crypto:sha256() for SHA-256."),
    (&["geoip", "geoinfofromipaddress"], 1, "ipLocation({0})", Placement::Call, "Use ipLocation() for IP geolocation."),
    (&["kv", "parsekv"], 1, "kvParse({0})", Placement::Call, "Use kvParse() to extract key/value pairs."),
    (&["stddevpop", "stdevp"], 1, "{target}stdDev({0})", Placement::Step, "stdDev() divides by the population size."),
    (&["dcount", "dc", "countdistinct", "distinctcount", "approxcountdistinct", "estdc", "uniq", "nunique"], 1, "{target}count({0}, distinct=true{alias})", Placement::Step, "count() takes a distinct option and estimates the number of distinct values."),
    (&["isnull"], 1, "not {0}=*", Placement::Filter, "Use a missing-field filter."),
    (&["isnotnull", "exists", "isset", "has", "notnull", "isdefined"], 1, "{0}=*", Placement::Filter, "Use a field-presence filter."),
    (&["isempty"], 1, "(not {0}=* or {0}=\"\")", Placement::Filter, "Match missing or empty fields."),
    (&["isnotempty"], 1, "({0}=* {0}!=\"\")", Placement::Filter, "Match fields that are present and nonempty."),
    (&["isprivateip", "ipv4isprivate", "isinternal"], 1, PRIVATE_IPV4, Placement::Filter, "These subnets match RFC 1918 IPv4 addresses."),
    (&["cidrmatch"], 2, "cidr({1}, subnet={0})", Placement::Filter, "Name the CIDR subnet in cidr()."),
    (&["ipv4isinrange"], 2, "cidr({0}, subnet={1})", Placement::Filter, "Name the CIDR subnet in cidr()."),
    (&["rlike", "matches", "regexplike", "regexmatch"], 2, "regex({1}, field={0})", Placement::Filter, "Use regex() to match a field."),
    (&["inlist"], 2, "in({0}, values={1})", Placement::Filter, "Use in() to match a list of values."),
    (&["between"], 3, "({0}>={1} {0}<={2})", Placement::Filter, "Use both inclusive bounds."),
    (&["limit", "take"], 1, "head({0})", Placement::Step, "Use head() to keep the first rows."),
    (&["where", "filter", "search"], 1, "{0}", Placement::Filter, "Write the filter as its own step."),
    (&["argmax"], 2, "selectFromMax(field={0}, include=[{1}])", Placement::Step, "Select the fields from the event with the maximum value."),
    (&["argmin"], 2, "selectFromMin(field={0}, include=[{1}])", Placement::Step, "Select the fields from the event with the minimum value."),
    (&["maxby"], 2, "selectFromMax(field={1}, include=[{0}])", Placement::Step, "Select the field from the event with the maximum value."),
    (&["minby"], 2, "selectFromMin(field={1}, include=[{0}])", Placement::Step, "Select the field from the event with the minimum value."),
];

fn row_named(name: &str) -> Option<&'static Row> {
    ROWS.iter().find(|row| row.0.contains(&name))
}

/// The proposed form before checking where it is used.
fn template_form(
    site: &FunctionSite<'_>,
    call: &Call,
    (_, count, pattern, placement, _): &Row,
) -> Option<String> {
    let allows_alias = pattern.contains("{alias}");
    let raw = site
        .query
        .get(call.start..call.end)?
        .split_once('(')?
        .1
        .strip_suffix(')')?;
    let raw = parts(raw);
    let use_raw = raw.len() == call.args.len();
    let mut args = Vec::new();
    let mut alias = String::new();
    for (index, arg) in call.args.iter().enumerate() {
        match arg.name.as_deref() {
            None => args.push(if use_raw && *pattern != "{0} * 1000" {
                raw[index].to_owned()
            } else {
                arg.value.render()
            }),
            Some("as") if allows_alias && alias.is_empty() && site.assigned.is_none() => {
                alias = format!(", as={}", arg.value.render());
            }
            _ => return None,
        }
    }
    if args.len() != *count
        || (site.assigned.is_some()
            && matches!(placement, Placement::Step)
            && !pattern.contains("{target}"))
    {
        return None;
    }
    // Languages disagree on which argument comes first. The literal is the pattern, subnet or list.
    if matches!(placement, Placement::Filter)
        && let [first, second] = call.args.as_slice()
    {
        let literal = |arg: &Arg| matches!(arg.value, Value::String(_) | Value::Array(_));
        let first_is_literal = pattern.contains("({1}") && !pattern.starts_with("regex(");
        match (literal(first), literal(second)) {
            (true, false) if !first_is_literal => args.swap(0, 1),
            (false, true) if first_is_literal => args.swap(0, 1),
            (false, false) => return None,
            _ => {}
        }
    }

    let mut form = String::new();
    let mut rest = *pattern;
    while let Some((before, slot)) = rest.split_once('{') {
        let (slot, after) = slot.split_once('}')?;
        form.push_str(before);
        match slot {
            "target" => form.push_str(&assignment(site.assigned)),
            "alias" => form.push_str(&alias),
            index => {
                form.push_str(args.get(index.parse::<usize>().ok()?)?);
            }
        }
        rest = after;
    }
    form.push_str(rest);
    Some(form)
}

fn template(site: &FunctionSite<'_>, call: &Call, row: &Row) -> Option<String> {
    let (_, _, pattern, placement, why) = row;
    let form = template_form(site, call, row)?;
    // A value expanded into arithmetic needs parentheses inside a larger expression.
    if *pattern == "{0} * 1000" {
        if let Some(target) = site.assigned {
            return site.step(call, &format!("{target} := {form}"), why);
        }
        let form = format!("({form})");
        return site.scalar.then(|| site.call(call, &form, why)).flatten();
    }
    if *pattern == "{0}" {
        let pipeline = parser::read_query(&form)?;
        if !matches!(pipeline.steps.as_slice(), [Step::Filter(_)])
            && !matches!(pipeline.steps.as_slice(), [Step::Call(predicate)]
                if catalog::resolve(predicate).is_some_and(|resolved|
                    resolved.function.resolved_effect(&resolved.arguments) == Effect::Filter))
        {
            return None;
        }
    }
    if matches!(placement, Placement::Filter)
        && let Some(target) = site.assigned
    {
        return site.step(
            call,
            &form,
            &format!("Remove the assignment to {target} to filter the event stream."),
        );
    }
    let message = match placement {
        Placement::Call => value_form(site, call, &form, why),
        Placement::Filter if !site.scalar => site
            .call(call, &form, why)
            .or_else(|| own_step(site, call, &form, why)),
        Placement::Filter => None,
        Placement::Step if pattern.contains("{target}") => {
            site.step(call, &form, why).or_else(|| {
                let call_form = form.strip_prefix(&assignment(site.assigned))?;
                value_form(site, call, call_form, why)
            })
        }
        Placement::Step if site.nested => site.call(call, &form, why),
        Placement::Step => site.step(call, &form, why),
    }?;
    if matches!(
        normalized_name(&call.name).as_str(),
        "tolower"
            | "lcase"
            | "toupper"
            | "strlen"
            | "len"
            | "iff"
            | "where"
            | "isnull"
            | "isnotnull"
            | "isempty"
            | "isnotempty"
            | "cidrmatch"
            | "ipv4isprivate"
            | "limit"
            | "take"
    ) && message.ends_with(&format!(" Write {form}."))
    {
        return Some(catalog::unknown_function(
            &call.name,
            &format!(" In CQL, write {form}."),
            false,
        ));
    }
    Some(message)
}

/// A candidate for a command assignment. The command adviser checks it in the full pipeline.
pub(super) fn scalar_assignment(target: &str, source: &str, call: &Call) -> Option<String> {
    let name = normalized_name(&call.name);
    if name == "bin"
        && let [input @ Value::Word(_), Value::Number(size)] = positional(call)?.as_slice()
    {
        return numeric_bin(target, input, size);
    }
    let form = if let Some(row) = row_named(&name) {
        if !matches!(row.3, Placement::Call) {
            return None;
        }
        let site = FunctionSite {
            query: source,
            stage: None,
            assigned: Some(target),
            scalar: true,
            nested: false,
        };
        template_form(&site, call, row)?
    } else {
        // Only reuse names whose rounding direction is the same in borrowed syntax.
        if !matches!(name.as_str(), "floor" | "ceil") {
            return None;
        }
        let spec = catalog_name(&name)?;
        let (_, args) = source.get(call.start..call.end)?.split_once('(')?;
        format!("{}({args}", spec.name)
    };
    let (Value::Call(rewritten), end) = parser::read_expression(&form, 0, 0)? else {
        return None;
    };
    let resolved = catalog::resolve(&rewritten)?;
    if end != form.len()
        || resolved.function.name.starts_with("time:")
        || resolved.arguments.iter().any(|(name, value)| {
            matches!(resolved.function.argument_kind(name), Some("f" | "F"))
                && matches!(value, Value::String(_))
        })
    {
        return None;
    }
    Some(format!("{target} := {form}"))
}

fn numeric_bin(target: &str, input: &Value, size: &str) -> Option<String> {
    size.parse::<f64>()
        .is_ok_and(|n| n > 0.0 && n.is_finite())
        .then(|| {
            format!(
                "{target} := {} / {size} | {target} := math:floor({target}) * {size}",
                input.render()
            )
        })
}

/// A filter function that stands beside other filters needs a step of its own.
fn own_step(site: &FunctionSite<'_>, call: &Call, form: &str, why: &str) -> Option<String> {
    let (start, _) = site.stage.filter(|_| !site.nested)?;
    let written = parser::read_query(form)?;
    if !matches!(written.steps.as_slice(), [Step::Call(_)]) || !passes(form) {
        return None;
    }
    let range = call.start..call.end;
    let reader = Reader {
        input: site.query,
        pos: range.end,
        end: range.end,
        stage: start,
        starts: vec![start],
        call: range.clone(),
    };
    Some(format!(
        "{why} {}",
        sentence(&reader.write_step(&range, form))
    ))
}

fn value_form(site: &FunctionSite<'_>, call: &Call, form: &str, why: &str) -> Option<String> {
    site.call(call, form, why).or_else(|| {
        let (Value::Call(mut renamed), end) = parser::read_expression(form, 0, 0)? else {
            return None;
        };
        if end != form.len() {
            return None;
        }
        renamed.start = call.start;
        renamed.end = call.end;
        // The parsed spans are relative to the constructed form, not the original query.
        computed_argument(site, &renamed, form)
    })
}

fn group_key(name: &str) -> bool {
    matches!(normalized_name(name).as_str(), "by" | "groupby" | "keys")
}

fn grouping_spelling(name: &str) -> bool {
    matches!(
        name,
        "stats" | "summarize" | "chart" | "aggregate" | "groupby"
    )
}

pub(in crate::language) fn grouping_argument(spec: &Function, name: &str) -> bool {
    spec.effect == Effect::Aggregate
        && spec.argument_kind(name).is_none()
        && group_key(name)
        // These have separate ordering advice.
        && !matches!(spec.name, "groupBy" | "partition" | "accumulate" | "sort" | "neighbor")
}

pub(in crate::language) fn grouping(
    site: &FunctionSite<'_>,
    call: &Call,
    name: &str,
) -> Option<String> {
    let normalized = normalized_name(name);
    let name = normalized.as_str();
    let spec = catalog_name(name);
    let mut grouped = call.clone();
    remove_implicit_alias(site.query, &mut grouped);
    let mut keys = None;
    if spec.is_none_or(|spec| spec.argument_kind("by").is_none()) {
        for arg in &call.args {
            if arg.name.as_deref().is_some_and(group_key) && keys.replace(&arg.value).is_some() {
                return None;
            }
        }
    }
    grouped
        .args
        .retain(|arg| !arg.name.as_deref().is_some_and(group_key));
    if matches!(name, "timechart" | "bucket") {
        let keys = keys?;
        let (name, key) = if name == "timechart" {
            ("timeChart", "series")
        } else {
            ("bucket", "field")
        };
        if grouped
            .args
            .iter()
            .any(|arg| arg.name.as_deref() == Some(key))
        {
            return None;
        }
        let mut has_function = grouped
            .args
            .iter()
            .any(|arg| arg.name.as_deref() == Some("function"));
        for arg in &mut grouped.args {
            if arg.name.is_none() && aggregate_form(&arg.value).is_some() {
                if std::mem::replace(&mut has_function, true) {
                    return None;
                }
                arg.name = Some("function".into());
            } else if arg.name.is_none() && name == "timeChart" {
                return None;
            }
        }
        grouped.name = name.into();
        // timeChart's series can be positional. Keep bucket's positional argument for span.
        let keys = if name == "timeChart" {
            let [key] = keys.items() else { return None };
            key
        } else {
            keys
        };
        let arg = Arg {
            name: (name == "bucket").then(|| key.into()),
            value: keys.clone(),
        };
        if name == "bucket" {
            let index = call
                .args
                .iter()
                .position(|arg| arg.name.as_deref().is_some_and(group_key))?;
            grouped.args.insert(index, arg);
        } else {
            grouped.args.insert(0, arg);
        }
        if !grouped
            .args
            .iter()
            .any(|arg| arg.name.as_deref() == Some("limit"))
        {
            grouped.args.push(Arg {
                name: Some("limit".into()),
                value: Value::Number("500".into()),
            });
        }
        let why = if name == "timeChart" {
            "Use the series argument for the grouping key. The series limit can cap the results."
        } else {
            "Use field= for the grouping key. The series limit can cap the results."
        };
        return site.call(call, &grouped.render(), why);
    }

    let function = if grouping_spelling(name) {
        let mut functions = Vec::new();
        for arg in &grouped.args {
            if name == "groupby"
                && keys.is_none()
                && matches!(arg.name.as_deref(), None | Some("field"))
                && catalog::static_field_list(&arg.value).is_some()
            {
                keys = Some(&arg.value);
                continue;
            }
            if !matches!(arg.name.as_deref(), None | Some("function")) {
                return None;
            }
            functions.push(aggregate_form(&arg.value)?);
        }
        match functions.as_slice() {
            [] => "count()".into(),
            [one] => one.clone(),
            _ => format!("[{}]", functions.join(", ")),
        }
    } else {
        keys?;
        if matches!(
            name,
            "partition"
                | "accumulate"
                | "sort"
                | "neighbor"
                | "eventstats"
                | "streamstats"
                | "windowstats"
        ) {
            return None;
        }
        grouped.name = name.into();
        if let Some(target) = site.assigned {
            if grouped
                .args
                .iter()
                .any(|arg| arg.name.as_deref() == Some("as"))
            {
                return None;
            }
            grouped.args.push(Arg {
                name: Some("as".into()),
                value: Value::Word(target.into()),
            });
        }
        aggregate_form(&Value::Call(grouped.clone()))?
    };
    let keys = keys?;
    let keys = catalog::static_field_list(keys)?;
    if keys.is_empty() {
        return None;
    }
    let keys = keys.into_iter().map(field).collect::<Vec<_>>().join(", ");
    let cql = format!("groupBy([{keys}], function={function})");
    let why = "Put the grouping keys in groupBy() and the aggregate in function=.";
    if site.assigned.is_some() {
        site.step(call, &cql, why)
    } else {
        site.call(call, &cql, why)
    }
}

fn aggregate_form(value: &Value) -> Option<String> {
    match value {
        Value::Call(call) => {
            let mut call = call.clone();
            if let Some(spec) = candidates(&call.name)
                .iter()
                .find_map(|name| catalog_name(name))
                && spec.effect == Effect::Aggregate
            {
                call.name = spec.name.into();
                return Some(call.render());
            }
            let name = normalized_name(&call.name);
            let name = name.rsplit(':').next()?;
            let canonical = match name {
                "dcount"
                | "countdistinct"
                | "distinctcount"
                | "dc"
                | "nunique"
                | "uniq"
                | "approxcountdistinct"
                | "estdc" => {
                    call.args.push(Arg {
                        name: Some("distinct".into()),
                        value: Value::Bool(true),
                    });
                    "count"
                }
                "mean" => "avg",
                "stddevpop" | "stdevp" => "stdDev",
                _ => return None,
            };
            call.name = canonical.into();
            Some(call.render())
        }
        Value::Array(values) => {
            let functions = values
                .iter()
                .map(aggregate_form)
                .collect::<Option<Vec<_>>>()?;
            Some(format!("[{}]", functions.join(", ")))
        }
        Value::Query {
            label: None,
            attributes,
            ..
        } if attributes.is_empty() => Some(value.render()),
        _ => None,
    }
}

fn borrowed(site: &FunctionSite<'_>, call: &Call, name: &str, method: bool) -> Option<String> {
    if matches!(name, "len" | "size" | "length") && first_array(call) {
        return rename(site, call, catalog::function("array:length")?, None);
    }
    // Kusto writes arg_max(key, value), ClickHouse argMax(value, key).
    if matches!(name, "argmax" | "argmin") && !call.name.contains('_') {
        let (function, end) = if name == "argmax" {
            ("selectFromMax", "highest")
        } else {
            ("selectFromMin", "lowest")
        };
        return Some(catalog::unknown_function(
            &call.name,
            &format!(
                " {function}() keeps the event with the {end} value of field= and the fields in include=. Write a form such as {function}(field=score, include=[player])."
            ),
            false,
        ));
    }
    if let Some(row) = row_named(name) {
        return template(site, call, row).or_else(|| {
            if method {
                return None;
            }
            let pattern = row.2.strip_prefix("{target}").unwrap_or(row.2);
            let canonical = pattern
                .strip_suffix("({0})")
                .or_else(|| pattern.strip_suffix("()"))?;
            rename(site, call, catalog::function(canonical)?, None)
        });
    }
    let in_place = |cql: String, why| value_form(site, call, &cql, why);
    let step = |cql: String, why| site.step(call, &cql, why);

    if matches!(name, "lookup" | "orderby" | "sortby") {
        let args: Vec<_> = call
            .args
            .iter()
            .map(|a| (a.name.as_deref(), &a.value))
            .collect();
        return match (name, args.as_slice()) {
            ("lookup", [(None | Some("file"), file), (None | Some("field"), key)]) => step(
                format!("match(file={}, field={})", file.render(), key.render()),
                "Use match() to look up a field in a file. Its default strict mode drops unmatched events.",
            ),
            ("orderby" | "sortby", [(None | Some("by" | "field"), key), tail @ ..]) => {
                let order = match tail {
                    [] => "asc",
                    [(None | Some("order"), order)] => {
                        match normalized_name(order.text()?).as_str() {
                            "asc" | "ascending" => "asc",
                            "desc" | "descending" => "desc",
                            _ => return None,
                        }
                    }
                    _ => return None,
                };
                step(
                    format!("sort({}, order={order}, limit=max)", key.render()),
                    "Use sort() with an explicit order. Without a limit it keeps 200 rows.",
                )
            }
            _ => None,
        };
    }

    if matches!(name, "stddevsamp" | "stdev") {
        return Some(catalog::unknown_function(
            &call.name,
            " stdDev() gives population standard deviation, dividing by n instead of n - 1.",
            false,
        ));
    }

    if matches!(name, "extend" | "mutate") && site.assigned.is_none() {
        let assignments = call
            .args
            .iter()
            .map(|arg| {
                Some(format!(
                    "{} := {}",
                    field(arg.name.as_deref()?),
                    arg.value.render()
                ))
            })
            .collect::<Option<Vec<_>>>()?;
        if !assignments.is_empty() {
            return step(
                assignments.join(" | "),
                "Use an assignment for each output field.",
            );
        }
        return None;
    }

    if matches!(
        name,
        "json"
            | "parsejson"
            | "json:parse"
            | "fromjson"
            | "jsonparse"
            | "jsondecode"
            | "decodejson"
            | "json:decode"
    ) {
        let mut parsed = call.clone();
        parsed.name = "parseJson".into();
        if let Some(target) = site.assigned {
            if parsed
                .args
                .iter()
                .any(|a| a.name.as_deref() == Some("prefix"))
            {
                return None;
            }
            parsed.args.push(Arg {
                name: Some("prefix".into()),
                value: Value::String(format!("{}.", parser::read_name(target, 0)?.0)),
            });
        }
        return step(
            parsed.render(),
            "parseJson() writes separate fields under the prefix.",
        );
    }

    if matches!(name, "parseurl" | "url:parse" | "urlparse") && site.assigned.is_some() {
        let mut parsed = call.clone();
        parsed.name = "parseUrl".into();
        if parsed.args.iter().any(|a| a.name.as_deref() == Some("as")) {
            return None;
        }
        parsed.args.push(Arg {
            name: Some("as".into()),
            value: Value::Word(site.assigned?.into()),
        });
        return step(
            parsed.render(),
            "parseUrl() writes separate fields such as host, port, and path under the output name.",
        );
    }

    if name == "time:format" {
        return rename(site, call, catalog::function("formatTime")?, None);
    }

    let args = positional(call);
    let target = site.assigned;
    let render = |value: &Value| value.render();

    if let Some(args) = &args {
        match (name, args.as_slice()) {
            (
                "replace" | "replacestring" | "replaceregex" | "regexpreplace" | "regexreplace",
                [input, Value::String(pattern), Value::String(replacement)],
            ) if name != "replace" || method => {
                if replacement.contains(['$', '\\']) || pattern.is_empty() {
                    return None;
                }
                let pattern = if matches!(name, "replace" | "replacestring") {
                    regex_literal_text(pattern)
                } else {
                    pattern.clone()
                };
                return in_place(
                    format!(
                        "replace({}, with={}, field={})",
                        quote(&pattern),
                        quote(replacement),
                        input.render()
                    ),
                    "replace() substitutes every match of the regex.",
                );
            }
            ("trunc" | "truncate", [input]) if site.scalar => {
                let input = render(input);
                let form = format!("{input} - {input} % 1");
                return if let Some(target) = target {
                    step(
                        format!("{target} := {form}"),
                        "Subtract the fractional remainder to truncate toward zero.",
                    )
                } else {
                    in_place(
                        format!("({form})"),
                        "Subtract the fractional remainder to truncate toward zero.",
                    )
                };
            }
            ("bin", [input, Value::Number(size)])
                if size.parse::<f64>().is_ok_and(|n| n > 0.0 && n.is_finite()) =>
            {
                return step(
                    numeric_bin(target?, input, size)?,
                    "Divide by the width and round down before multiplying back.",
                );
            }
            ("bin" | "datetrunc", [input, unit]) if time_unit(unit).is_some() => {
                return time_bucket(site, call, input, time_unit(unit)?);
            }
            ("datetrunc", [unit, input]) => {
                return time_bucket(site, call, input, time_unit(unit)?);
            }
            ("startofday", [input]) => return time_bucket(site, call, input, "day"),
            ("startofhour", [input]) => return time_bucket(site, call, input, "hour"),
            ("startofmonth", [input]) => return time_bucket(site, call, input, "month"),
            ("ago", [span]) if site.scalar => {
                let millis = plan::duration_millis(span.text()?)?;
                return time_offset(site, call, "now()", "-", millis);
            }
            ("relativetime", [when, Value::String(span)]) if site.scalar => {
                let (sign, span) = if let Some(span) = span.strip_prefix('-') {
                    ("-", span)
                } else {
                    ("+", span.strip_prefix('+').unwrap_or(span))
                };
                return time_offset(
                    site,
                    call,
                    &when.render(),
                    sign,
                    plan::duration_millis(span)?,
                );
            }
            ("datetimediff", [Value::String(unit), a, b]) if site.scalar => {
                let millis = unit_millis(unit)?;
                let form = format!("({} - {}) / {millis}", a.render(), b.render());
                return if let Some(target) = target {
                    step(
                        format!("{target} := {form}"),
                        "Convert the elapsed milliseconds to the requested unit.",
                    )
                } else {
                    in_place(
                        format!("({form})"),
                        "Convert the elapsed milliseconds to the requested unit.",
                    )
                };
            }
            ("dateformat" | "formatdatetime" | "strftime", [input, Value::String(pattern)]) => {
                let pattern = match pattern.as_str() {
                    "yyyy-MM-dd" => "%Y-%m-%d",
                    "yyyy-MM-dd HH:mm:ss" => "%Y-%m-%d %H:%M:%S",
                    other if other.contains('%') => other,
                    _ => return None,
                };
                let output = if site.scalar {
                    String::new()
                } else {
                    ", as=formatted_time".into()
                };
                return in_place(
                    format!(
                        "formatTime({}, field={}{output})",
                        quote(pattern),
                        input.render()
                    ),
                    "Use formatTime() to display epoch milliseconds.",
                );
            }
            ("sha2", [input, Value::Number(bits)]) if bits == "256" => {
                return in_place(
                    format!("crypto:sha256({})", input.render()),
                    "Use crypto:sha256() for SHA-256.",
                );
            }
            ("arrayjoin" | "array:join" | "mvjoin", [_, _]) => {
                return in_place(
                    array_join(call, "")?,
                    "concatArray() takes the array name without brackets.",
                );
            }
            ("mvcount" | "arraylength" | "array:count" | "array:size" | "array:len", [input]) => {
                let array = catalog::static_field_name(input)?;
                let array = format!("{}[]", array.trim_end_matches("[]"));
                return in_place(
                    format!("array:length({})", quote(&array)),
                    "Use array:length() to count array elements.",
                );
            }
            ("array:distinct" | "array:unique" | "arraydistinct" | "arrayunique", [input])
                if first_array(call) =>
            {
                return in_place(
                    format!("array:dedup({})", input.render()),
                    "Use array:dedup() to discard duplicate elements.",
                );
            }
            ("mvindex" | "array:get" | "arrayget", [input, Value::Number(index)]) => {
                return indexed_field(site, call, input, index.parse().ok()?);
            }
            ("array:first" | "arrayfirst", [input]) => return indexed_field(site, call, input, 0),
            ("charat", [input, Value::Number(start)]) => {
                let start = start.parse::<u64>().ok()?;
                let end = start.checked_add(1)?;
                return in_place(
                    format!(
                        "text:substring({}, begin={start}, end={end})",
                        input.render()
                    ),
                    "text:substring() uses zero-based positions and excludes the end position.",
                );
            }
            ("substringbefore", [input, Value::String(separator)])
            | ("substringindex", [input, Value::String(separator), Value::Number(_)])
                if name == "substringbefore" || matches!(args[2], Value::Number(n) if n == "1") =>
            {
                return in_place(
                    split_at(input, separator, 0)?,
                    "splitString() uses a zero-based index.",
                );
            }
            ("inputlookup", [file @ Value::String(_)]) => {
                let form = format!("readFile({})", file.render());
                let why = "readFile() starts a new event stream from the lookup file.";
                if let Some(message) = step(form.clone(), why) {
                    return Some(message);
                }
                let (start, end) = site.stage?;
                if start == call.start
                    && end == call.end
                    && !site.nested
                    && let Some(prefix) = site.query.get(..start)?.trim_end().strip_suffix('|')
                    && let Some(prefix) = parser::read_query(prefix)
                    && prefix
                        .steps
                        .iter()
                        .all(|step| matches!(step, Step::Filter(_)))
                {
                    return site.message(0..end, &form, "Replace the preceding filters and this call to start the stream from the lookup file.");
                }
                return ready(&form)
                    .then(|| format!("{why} At the start of a separate query, write {form}."));
            }
            ("fields" | "project" | "columns", fields) if !fields.is_empty() => {
                let fields = match fields {
                    [value @ Value::Array(_)] => value.render(),
                    _ => format!(
                        "[{}]",
                        fields
                            .iter()
                            .map(|v| v.render())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                };
                return step(
                    format!("select({fields})"),
                    "Use select() to keep the listed fields.",
                );
            }
            ("join", [Value::Array(fields), Value::String(separator)])
                if !fields.is_empty()
                    && fields
                        .iter()
                        .all(|field| catalog::static_field_name(field).is_some()) =>
            {
                return in_place(
                    joined_fields(separator, fields.len(), &args[0].render()),
                    "format() can join fields with a separator.",
                );
            }
            (
                "regexpextract" | "regexextract",
                [input, Value::String(pattern), Value::Number(index)],
            )
            | ("extract", [Value::String(pattern), Value::Number(index), input])
                if index == "1" =>
            {
                return extract_group(site, call, input, pattern);
            }
            ("regexextract", [input, Value::String(pattern)]) => {
                return extract_group(site, call, input, pattern);
            }
            ("parse", [Value::String(pattern)])
                if !super::super::validate::regex_captures(pattern).is_empty() =>
            {
                return step(
                    format!("regex({})", quote(pattern)),
                    "Use regex() for a pattern with named captures. It drops unmatched events by default.",
                );
            }
            ("case", [condition, value, rest @ ..]) => {
                return conditional(site, call, target?, condition, value, rest);
            }
            ("rownumber", []) | ("rowcumsum" | "runningtotal" | "runningsum", [_])
                if target.is_some() =>
            {
                let target = target?;
                let function = match args.as_slice() {
                    [] => format!("count(as={target})"),
                    [value] => format!("sum({}, as={target})", value.render()),
                    _ => return None,
                };
                return step(
                    format!("sort(@timestamp, order=asc, limit=max) | accumulate({function})"),
                    "The sort decides the order. This form uses ascending event time.",
                );
            }
            ("bin", [span]) if span.text().is_some_and(plan::duration) => {
                let form = format!("bucket(span={}, function=count())", span.render());
                let suffix = if step(form.clone(), "Use bucket() to count events per time span.")
                    .is_some()
                {
                    format!(" In CQL, write {form}.")
                } else if ready(&form) {
                    format!(
                        " To count events per time span, write a form such as {form}. Later steps can use the bucket and aggregate outputs."
                    )
                } else {
                    return None;
                };
                return Some(catalog::unknown_function(&call.name, &suffix, false));
            }
            _ => {}
        }
    }

    if matches!(
        name,
        "median"
            | "p50"
            | "p90"
            | "p95"
            | "p99"
            | "perc95"
            | "percentile95"
            | "percentilecont"
            | "quantile"
            | "approxquantile"
            | "approxpercentile"
    ) {
        return percentile(site, call, name);
    }

    None
}

fn unit_millis(unit: &str) -> Option<u64> {
    if !unit.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return None;
    }
    plan::duration_millis(&format!("1{unit}"))
}

fn time_unit(value: &Value) -> Option<&str> {
    let unit = value.text()?;
    (unit == "month" || unit_millis(unit).is_some() || plan::duration(unit)).then_some(unit)
}

fn time_bucket(site: &FunctionSite<'_>, call: &Call, input: &Value, unit: &str) -> Option<String> {
    let target = site.assigned?;
    let input = input.render();
    if unit == "month" {
        return site.call(
            call,
            &format!("formatTime(\"%Y-%m\", field={input})"),
            "This gives the UTC month as text.",
        );
    }
    let millis = unit_millis(unit).or_else(|| plan::duration_millis(unit))?;
    if millis == 0 || millis >= 604_800_000 {
        return None;
    }
    site.step(
        call,
        &format!("{target} := {input} - {input} % {millis}"),
        "Subtract the remainder to round epoch milliseconds down to a fixed UTC boundary for timestamps at or after the epoch.",
    )
}

fn time_offset(
    site: &FunctionSite<'_>,
    call: &Call,
    base: &str,
    sign: &str,
    millis: u64,
) -> Option<String> {
    let form = format!("{base} {sign} {millis}");
    let why = "CQL uses milliseconds for timestamp arithmetic.";
    if let Some(target) = site.assigned {
        site.step(call, &format!("{target} := {form}"), why)
    } else {
        site.call(call, &format!("({form})"), why)
    }
}

fn indexed_field(
    site: &FunctionSite<'_>,
    call: &Call,
    input: &Value,
    index: u64,
) -> Option<String> {
    let input = catalog::static_field_name(input)?;
    let form = field(&format!("{}[{index}]", input.trim_end_matches("[]")));
    if let Some(target) = site.assigned {
        // Quoted field names are string literals in value expressions.
        if form.starts_with('"') {
            return None;
        }
        site.step(
            call,
            &format!("{target} := {form}"),
            "Use the zero-based array element field.",
        )
    } else if site.scalar && !form.starts_with('"') {
        site.call(call, &form, "Use the zero-based array element field.")
    } else {
        None
    }
}

fn split_at(input: &Value, separator: &str, index: u64) -> Option<String> {
    (!separator.is_empty()).then(|| {
        format!(
            "splitString({}, by={}, index={index})",
            input.render(),
            quote(&regex_literal_text(separator))
        )
    })
}

fn extract_group(
    site: &FunctionSite<'_>,
    call: &Call,
    input: &Value,
    pattern: &str,
) -> Option<String> {
    let target = site.assigned?;
    if !target.bytes().next()?.is_ascii_alphabetic()
        || !target
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        || super::super::validate::regex_analysis(pattern)
            .ok()?
            .capture_count
            != 1
    {
        return None;
    }
    let mut escaped = false;
    let mut class = false;
    let start = pattern.char_indices().find_map(|(at, ch)| {
        if escaped {
            escaped = false;
            return None;
        }
        match ch {
            '\\' => escaped = true,
            '[' => class = true,
            ']' => class = false,
            '(' if !class && !pattern[at + 1..].starts_with('?') => return Some(at + 1),
            _ => {}
        }
        None
    })?;
    let pattern = format!("{}?<{target}>{}", &pattern[..start], &pattern[start..]);
    site.step(
        call,
        &format!(
            "regex({}, field={}, strict=false)",
            quote(&pattern),
            input.render()
        ),
        "Name the capture after the output field and keep events without a match.",
    )
}

fn percentile(site: &FunctionSite<'_>, call: &Call, name: &str) -> Option<String> {
    let mut args = call.args.iter();
    let input = args.next().filter(|arg| arg.name.is_none())?.value.render();
    let mut args = args.peekable();
    let percentile = if name == "median" {
        50
    } else if matches!(
        name,
        "percentilecont" | "quantile" | "approxquantile" | "approxpercentile"
    ) {
        let fraction = args.next().filter(|arg| arg.name.is_none())?;
        fraction_to_percentile(fraction.value.text()?)?
    } else {
        name.trim_start_matches(|ch: char| ch.is_ascii_alphabetic())
            .parse()
            .ok()?
    };
    let alias = if let Some(target) = site.assigned {
        let (name, end) = parser::read_name(target, 0)?;
        if end != target.len() {
            return None;
        }
        name
    } else if let Some(arg) = args.next() {
        if arg.name.as_deref() != Some("as") {
            return None;
        }
        catalog::static_field_name(&arg.value)?.to_owned()
    } else {
        let form = format!("percentile({input}, percentiles=[{percentile}])");
        return site.call(
            call,
            &form,
            "percentile() estimates the requested percentile for nonnegative values.",
        );
    };
    if args.next().is_some() {
        return None;
    }
    let output = field(&format!("{alias}_{percentile}"));
    let alias = field(&alias);
    let form = format!(
        "percentile({input}, percentiles=[{percentile}], as={alias}) | rename({output}, as={alias})"
    );
    let why = "percentile() estimates the percentile for nonnegative values and adds the percentage to the output name.";
    if site.nested {
        site.call(call, &format!("{{{form}}}"), why)
    } else {
        site.step(call, &form, why)
    }
}

fn conditional(
    site: &FunctionSite<'_>,
    call: &Call,
    output: &str,
    first: &Value,
    first_value: &Value,
    rest: &[&Value],
) -> Option<String> {
    fn always(value: &Value) -> bool {
        match value {
            Value::Bool(true) => true,
            Value::Call(call) => call.name.eq_ignore_ascii_case("true") && call.args.is_empty(),
            Value::Binary {
                left, right, op, ..
            } if op == "==" => {
                matches!((left.as_ref(), right.as_ref()), (Value::Number(a), Value::Number(b)) if a == "1" && b == "1")
            }
            _ => false,
        }
    }

    let mut arms = Vec::new();
    let mut pair = Some((first, first_value));
    let mut rest = rest;
    while let Some((condition, value)) = pair {
        if always(condition) {
            if !rest.is_empty() {
                return None;
            }
            arms.push(format!("* | {output} := {}", value.render()));
            break;
        }
        let filter = match condition {
            Value::Binary {
                left, op, right, ..
            } if matches!(left.as_ref(), Value::Word(_))
                && matches!(right.as_ref(), Value::Number(_))
                && comparison_operator(op) =>
            {
                let op = if op == "==" { "=" } else { op };
                format!("{} {op} {}", left.render(), right.render())
            }
            Value::Bool(false) => "false".into(),
            Value::Binary { op, .. } if comparison_operator(op) => {
                format!("test({})", condition.render())
            }
            Value::Call(_) => format!("test({})", condition.render()),
            _ => return None,
        };
        arms.push(format!("{filter} | {output} := {}", value.render()));
        match rest {
            [condition, value, tail @ ..] => {
                pair = Some((condition, value));
                rest = tail;
            }
            [value] => {
                arms.push(format!("* | {output} := {}", value.render()));
                break;
            }
            [] => {
                arms.push("*".into());
                break;
            }
        }
    }
    site.step(call, &format!("case {{ {} }}", arms.join("; ")), "Use an ordered case block. A final wildcard branch keeps events that did not match earlier branches.")
}

pub(in crate::language) fn known(
    site: &FunctionSite<'_>,
    call: &Call,
    spec: &Function,
) -> Option<String> {
    match spec.name {
        "count" => {
            let mut corrected = call.clone();
            remove_implicit_alias(site.query, &mut corrected);
            let mut found = false;
            for arg in &mut corrected.args {
                match arg.name.as_deref() {
                    Some("distinct")
                        if matches!(&arg.value, Value::Word(_) | Value::String(_))
                            && arg.value.boolean().is_none() =>
                    {
                        if found {
                            return None;
                        }
                        arg.name = None;
                        found = true;
                    }
                    Some("as") => {}
                    _ => return None,
                }
            }
            if !found {
                return None;
            }
            corrected.args.push(Arg {
                name: Some("distinct".into()),
                value: Value::Bool(true),
            });
            site.call(
                call,
                &corrected.render(),
                "Give count() the field and set distinct=true.",
            )
        }
        "sort" => {
            let mut corrected = call.clone();
            let mut found = false;
            for arg in &mut corrected.args {
                if arg.name.as_deref() == Some("by") {
                    if std::mem::replace(&mut found, true) {
                        return None;
                    }
                    arg.name = None;
                }
            }
            if !found {
                return None;
            }
            if !corrected
                .args
                .iter()
                .any(|arg| arg.name.as_deref() == Some("order"))
            {
                corrected.args.push(Arg {
                    name: Some("order".into()),
                    value: Value::Word("asc".into()),
                });
            }
            site.call(
                call,
                &corrected.render(),
                "Use sort() with an explicit order.",
            )
        }
        "join" => borrowed(site, call, "join", false),
        "lowercase" if site.assigned.is_some() => {
            rename(site, call, catalog::function("lower")?, None)
        }
        _ => None,
    }
}

pub(in crate::language) fn indexed_split(query: &str, range: Range<usize>) -> Option<String> {
    let written = query.get(range.clone())?.trim_end();
    let (before, index) = written.strip_suffix(']')?.rsplit_once('[')?;
    let index = index.trim().parse().ok()?;
    let pipeline = parser::read_query(before.trim_end())?;
    let [
        Step::Assign {
            field: target,
            value: Value::Call(call),
        },
    ] = pipeline.steps.as_slice()
    else {
        return None;
    };
    let (receiver, method) = call.name.rsplit_once('.')?;
    if normalized_name(method) != "split" {
        return None;
    }
    let [
        Arg {
            name: None,
            value: Value::String(separator),
        },
    ] = call.args.as_slice()
    else {
        return None;
    };
    let form = split_at(&Value::Word(field(receiver)), separator, index)?;
    let form = format!("{} := {form}", field(target));
    let site = FunctionSite {
        query,
        stage: None,
        assigned: None,
        scalar: true,
        nested: false,
    };
    site.message(
        range,
        &form,
        "splitString() takes a separator and a zero-based index.",
    )
}

fn union(site: &FunctionSite<'_>, call: &Call) -> Option<String> {
    let (start, end) = site.stage?;
    if start != call.start || end != call.end || site.scalar || site.nested {
        return None;
    }
    let filters = |pipeline: &Pipeline| -> Option<String> {
        let filters = pipeline
            .steps
            .iter()
            .map(|step| match step {
                Step::Filter(filter) => Some(filter.render()),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()?;
        match filters.as_slice() {
            [] => None,
            [filter] => Some(filter.clone()),
            _ => Some(format!(
                "({})",
                filters
                    .iter()
                    .map(|filter| format!("({filter})"))
                    .collect::<Vec<_>>()
                    .join(" ")
            )),
        }
    };
    let branches = positional(call)?;
    if branches.is_empty() || !branches.iter().all(|arg| matches!(arg, Value::Query { label: None, attributes, .. } if attributes.is_empty())) {
        return None;
    }
    let why = "To select events matching either filter once, combine the filters with or.";
    let example = || {
        Some(format!(
            "{why} For example, when both branches only filter events, write a form such as (#kind=parcel or #kind=letter)."
        ))
    };
    let mut prior = start;
    let mut forms = Vec::new();
    let before = site.query.get(..start)?.trim_end();
    if let Some(prefix) = before.strip_suffix('|') {
        let prefix = parser::read_query(prefix.trim_end())?;
        prior = prefix.step_ranges.first()?.start;
        let Some(first) = filters(&prefix) else {
            return example();
        };
        forms.push(first);
    } else if !before.is_empty() {
        return None;
    }
    for branch in branches {
        let Value::Query { pipeline, .. } = branch else {
            return None;
        };
        let Some(filter) = filters(pipeline) else {
            return example();
        };
        forms.push(filter);
    }
    if forms.len() < 2 {
        return example();
    }
    site.message(prior..end, &format!("({})", forms.join(" or ")), why)
        .or_else(example)
}

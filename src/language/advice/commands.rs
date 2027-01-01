use super::*;
use crate::language::validate::{CommandInput, ready_for_commands};
use std::cell::OnceCell;

mod assignments;
mod conditions;
mod row_forms;
pub(super) mod slips;
use assignments::{assignment_form, assignments, elapsed_seconds, rescales_own_value};
use conditions::{
    comparison, has_time_operand, mentions_any, mentions_location_column, percent_like,
    search_terms, single_search_text, where_filter, word_condition,
};
use row_forms::{lookup, project, rename_fields, sort, top_metric};

const TIMESTAMP_INTRO: &str = "The @timestamp field counts milliseconds.";
pub(in crate::language) const FILTER_STEP: &str = "Use a field comparison or a test() filter.";
pub(in crate::language) const MISSING_TOP_PERCENT: &str = "By default, the suggested top() form returns frequencies in _count and has no percent output. Add percent=true to top() before filtering on percent.";
const SEARCH_WORD: &str = "Leave out search, which is searched as event text.";

pub(in crate::language) fn message(
    query: &str,
    range: Range<usize>,
    projected: Option<&BTreeSet<String>>,
    repairs: Option<&CommandRepairs<'_>>,
    after_aggregate: bool,
    replacement: &mut Option<String>,
) -> Option<String> {
    let source = query.get(range.clone())?;
    if let Some(message) = sequence_message(source) {
        return Some(message.into());
    }
    let after_pipe = query[..range.start]
        .rsplit_once('|')
        .is_some_and(|(_, tail)| super::filter_scope::trivia(tail).is_empty());
    let bucketed = repairs.is_some_and(|repairs| {
        repairs
            .ranges
            .binary_search_by_key(&range.start, |range| range.start)
            .ok()
            .is_some_and(|index| follows_bucket(query, repairs.ranges, index))
    });
    let repaired = repairs.and_then(|repairs| repairs.step(query, range.start));
    if command_parts(source).0.eq_ignore_ascii_case("where") {
        let cleaned = without_comments(source);
        let (_, body) = command_parts(&cleaned);
        if let Some(previous) = repairs.and_then(|repairs| {
            let index = repairs
                .ranges
                .binary_search_by_key(&range.start, |r| r.start)
                .ok()?;
            query.get(repairs.ranges.get(index.checked_sub(1)?)?.clone())
        }) && missing_top_percent(previous, body)
        {
            return Some(MISSING_TOP_PERCENT.into());
        }
        if repaired.is_some_and(|step| !step.has_instruction()) {
            return Some("Use a field comparison or a test() filter.".into());
        }
        if let Some(form) = where_filter(body)
            && repaired.is_none_or(|step| step.form == form)
            && let Some(message) = where_message(query, range.clone(), form)
        {
            return Some(message);
        }
    }
    if let Some(step) = repaired.filter(|step| step.has_instruction()) {
        *replacement = Some(step.form.clone());
        return Some(step.message(false));
    }
    if after_pipe && let Some(tail) = filter_tail(source, false) {
        let prefix = tail.opening();
        let prefix = format!("{prefix} {}", tail.assumption);
        let mut message = prefix.trim_end().to_owned();
        if let Some(form) = &tail.form {
            match filter_edit(query, range.clone(), form) {
                FilterEdit::Exact => message.push_str(&format!(" Write {form}.")),
                FilterEdit::ForbiddenRows => message = tail.forbidden_rows(),
                FilterEdit::Blocked => {}
            }
        }
        return Some(message);
    }
    let mut advice = suggestion(source, after_pipe, bucketed)?;
    if after_aggregate && advice.why == SEARCH_WORD {
        return Some(
            "Put the text search before the aggregate, or compare a field that the aggregate returns."
                .into(),
        );
    }
    if mentions_location_column(source) && earlier_location_command(query, range.start, repairs) {
        let mut location = "Each ipLocation() output starts with the input field name.".to_owned();
        add_example("iplocation", &mut location);
        let mut stage = advice.why.to_owned();
        add_example(source, &mut stage);
        return Some(format!("{location} {stage}"));
    }
    if is_location_command(source) && mentions_location_column(&query[range.end..]) {
        advice.forms = [None, None];
    }
    let (command, body) = command_parts(source);
    if after_aggregate && command.eq_ignore_ascii_case("sort") {
        advice.forms[0] = sort("sort", body, bucketed, None, "max");
    }
    match_count_name(&mut advice, source, &query[range.end..]);
    keep_rounded_name(&mut advice, source, &query[range.end..]);
    if let Some(form) = advice.forms[0].as_deref()
        && source.split_whitespace().next().is_some_and(|word| {
            word.eq_ignore_ascii_case("having") || word.eq_ignore_ascii_case("where")
        })
        && let Some(projected) = projected
        && let Some((name, end)) = parser::read_name(form, 0)
        && !form[end..].starts_with('(')
        && !projected.contains(&name)
        && projected.contains(&format!("_{name}"))
    {
        let renamed = format!("_{form}");
        if replacement_ready(query, range.clone(), &renamed) {
            return Some(format!(
                "The earlier step outputs {}. Write {renamed}.",
                named_field(&format!("_{name}"))
            ));
        }
    }
    Some(
        advice
            .forms
            .into_iter()
            .zip(advice.intro)
            .find_map(|(form, intro)| {
                let form = form.filter(|form| replacement_ready(query, range.clone(), form))?;
                // SQL reads a word without quotes as a column.
                let note = if command.eq_ignore_ascii_case("select") {
                    compared_word(&form).unwrap_or_default()
                } else {
                    folded_text_note(&form)
                };
                let message = format!("{intro} Write {form}.{note}");
                *replacement = Some(form);
                Some(message)
            })
            .unwrap_or_else(|| advice.why.into()),
    )
}

fn sequence_message(source: &str) -> Option<&'static str> {
    let (command, body) = command_parts(source);
    if !command.eq_ignore_ascii_case("sequence") {
        return None;
    }
    let body = without_comments(body);
    let words = words(&body);
    let first = words.iter().position(|word| word.starts_with('['))?;
    words[first..]
        .iter()
        .all(|clause| {
            clause
                .strip_prefix('[')
                .and_then(|body| body.strip_suffix(']'))
                .is_some_and(|body| {
                    matches!(self::words(body).as_slice(), [category, where_word, _, ..]
                        if safe_field(category).is_some() && where_word.eq_ignore_ascii_case("where"))
                })
        })
        .then_some(concat!(
            "This is EQL sequence syntax. Use correlate() with sequence=true for ordered events, ",
            "matching keys across the event queries, and within= to bound the time window."
        ))
}

fn missing_top_percent(previous: &str, body: &str) -> bool {
    if !command_parts(previous).0.eq_ignore_ascii_case("top") {
        return false;
    }
    suggestion(previous, true, false).is_some_and(|advice| {
        advice.forms[0].as_ref().is_some_and(|form| {
            !form.starts_with("sort(")
                && replacement_fields(form).is_some_and(|fields| !fields.keys.contains("percent"))
        })
    }) && where_filter(body).is_some_and(|form| {
        replacement_fields(&form).is_some_and(|fields| fields.reads.contains("percent"))
    })
}

/// Whether no comparison in `form` has a word on its right that can also be a field.
fn compares_values(form: &str) -> bool {
    parser::read_query(form)
        .is_some_and(|pipeline| parser::bare_comparisons(&pipeline, form).is_empty())
}

fn where_message(query: &str, range: Range<usize>, form: String) -> Option<String> {
    if !super::checked_filter_edit(query, range.clone(), &form) {
        return None;
    }
    let mut message = format!("Use a field comparison. Write {form}.");
    let pipeline = parser::read_query(&form)?;
    if let [Step::Filter(Filter::Compare { .. })] = pipeline.steps.as_slice() {
        if let Some((_, bare)) = parser::bare_comparisons(&pipeline, &form).first()
            && let test = field_comparison(bare)
            && super::checked_filter_edit(query, range, &test)
        {
            message.push_str(&format!(" For the field {}, write {test}.", bare.word));
        }
    } else {
        message.push_str(&compared_word(&form).unwrap_or_default());
    }
    Some(message)
}

fn field_comparison(bare: &parser::BareComparison) -> String {
    let op = if bare.op == "=" { "==" } else { "!=" };
    format!(
        "test({} {op} {})",
        super::field_operand(&bare.field),
        bare.word
    )
}

/// The words on the right side of the comparisons in `form`, where each of them can also be a field.
fn compared_word(form: &str) -> Option<String> {
    let pipeline = parser::read_query(form)?;
    let compared = parser::bare_comparisons(&pipeline, form);
    let terms = match pipeline.steps.first()? {
        // Every term of an `and` can move into a step of its own, a term of an `or` cannot.
        Step::Filter(Filter::And(terms)) => terms.as_slice(),
        Step::Filter(term) => std::slice::from_ref(term),
        _ => &[],
    };
    let tests: Vec<_> = (compared.iter())
        .filter(|(node, _)| terms.iter().any(|term| std::ptr::eq(term, *node)))
        .map(|(_, bare)| field_comparison(bare))
        .collect();
    let mut words: Vec<_> = compared
        .iter()
        .map(|(_, bare)| bare.word.to_string())
        .collect();
    words.sort();
    words.dedup();
    let (text, name) = match words.as_slice() {
        [] => return None,
        [_] => ("the text", "a field of that name"),
        _ => ("the texts", "fields of those names"),
    };
    let mut note = format!(
        " This compares with {text} {}.",
        super::missing_fields::listed(&words)
    );
    if tests.len() == compared.len() {
        let step = match tests.len() {
            1 => "a step of its own",
            _ => "steps of their own",
        };
        note += &format!(" For {name}, write {} as {step}.", tests.join(" | "));
    }
    Some(note)
}

pub(in crate::language) fn recognizes_step(query: &str, range: Range<usize>) -> bool {
    query.get(range.clone()).is_some_and(|source| {
        let after_pipe = query[..range.start].trim_end().ends_with('|');
        suggestion(source, after_pipe, false).is_some()
    })
}

const EXAMPLES: &[(&str, &str)] = &[
    (
        "accumulate",
        "sort(@timestamp, order=asc, limit=max) | accumulate(sum(a, as=total))",
    ),
    (
        "appendAggregation",
        "head(20) | appendAggregation(function=sum(a, as=total))",
    ),
    ("assignment", "a := b + 5"),
    ("bucket", "bucket(span=5m, function=count())"),
    ("case", "case { a<10 | b := \"low\"; * | b := \"high\"; }"),
    ("collect", "collect([a], limit=20)"),
    ("concat", "concat([a, b], as=total)"),
    ("concatArray", "concatArray(a, as=total)"),
    (
        "correlate",
        "correlate(first: {a=one}, second: {a=two}, globalConstraints=[b])",
    ),
    ("count", "count(as=total)"),
    (
        "createEvents",
        "join({createEvents([\"example\"]) | a := \"one\" | b := \"two\"}, field=a, include=[b], mode=left)",
    ),
    ("dedup", "groupBy([a], function=tail(1), limit=max)"),
    ("default", "default(field=a, value=0)"),
    ("drop", "drop([a])"),
    ("eval", "a := b + 5"),
    (
        "eventstats",
        "groupBy([b], function=[sum(a, as=total), sort(a, order=asc, limit=max)], limit=max)",
    ),
    ("fieldstats", "fieldstats()"),
    (
        "filldown",
        "sort(@timestamp, order=asc, limit=max) | accumulate(selectLast(a))",
    ),
    ("format", "format(\"%s\", field=a, as=b)"),
    ("decimal-format", "format(\"%.2f\", field=a, as=b)"),
    ("presence", "a=*"),
    ("absence", "a!=*"),
    (
        "groupBy",
        "groupBy([a], function=count(as=total), limit=max)",
    ),
    ("head", "head(5)"),
    ("in", "in(a, values=[\"one\", \"two\"])"),
    ("ipLocation", "ipLocation(a, as=b)"),
    ("join", "join({b=one}, field=a, include=[b], mode=left)"),
    ("kvParse", "kvParse(field=a)"),
    (
        "match",
        "match(file=\"example.csv\", field=a, column=a, include=[b], strict=false)",
    ),
    ("math:floor", "b := a / 10 | total := math:floor(b)"),
    (
        "neighbor",
        "sort(@timestamp, order=asc, limit=max) | neighbor([a], prefix=b, distance=2)",
    ),
    ("parseJson", "parseJson(field=a, prefix=\"b.\")"),
    ("parseXml", "parseXml(field=a, prefix=\"b\")"),
    (
        "partition",
        "sort(@timestamp, order=asc, limit=max) | partition(condition=test(a != b), function=count(as=total))",
    ),
    (
        "rare",
        "groupBy([a], limit=max) | sort(_count, order=asc, limit=5)",
    ),
    (
        "readFile",
        "join({readFile(\"example.csv\")}, field=a, include=[b], mode=left)",
    ),
    ("regex", "regex(\"(?<b>[0-9]+)\", field=a, strict=false)"),
    ("rename", "rename(field=a, as=b)"),
    ("replace", "replace(\"one\", with=\"two\", field=a, as=b)"),
    ("sample", "sample(percentage=5)"),
    ("select", "select([a, b])"),
    ("selectLast", "selectLast([a])"),
    ("selfJoin", "selfJoin(field=a, where=[{b=one}, {b=two}])"),
    (
        "session",
        "groupBy([a], function=session(maxpause=5m), limit=max)",
    ),
    (
        "slidingWindow",
        "sort(@timestamp, order=asc, limit=max) | slidingWindow(avg(a), events=5)",
    ),
    ("sort", "sort(a, order=asc, limit=max)"),
    ("split", "split(a)"),
    ("splitString", "splitString(field=a, by=\",\", as=b)"),
    ("stats", "stats(function=[count(as=total), sum(a, as=b)])"),
    ("sum", "sum(a, as=total)"),
    ("stdDev", "stdDev(a, as=spread)"),
    ("table", "table([a, b], limit=max)"),
    ("tail", "tail(5)"),
    ("test", "test(a > 5)"),
    ("timeChart", "timeChart(span=5m, function=count())"),
    ("top", "top(a, limit=5)"),
    ("transpose", "transpose(header=a, column=b, limit=5)"),
    ("worldMap", "worldMap(ip=a)"),
];

pub(in crate::language) const QUOTE_COMMAND: &str =
    " To search for the words, put them in double quotes.";

/// The end of a message about an operator of another language.
pub(in crate::language) const QUOTE_PHRASE: &str =
    " To search for the phrase, put it in double quotes.";

pub(in crate::language) fn add_example(stage: &str, message: &mut String) {
    if message == MISSING_TOP_PERCENT
        || message.contains(" Write ")
        || message.contains("such as")
        || message.contains("for example")
    {
        return;
    }
    if message.contains("divides by the number")
        && let Some(form) = population_example(stage)
    {
        message.push_str(&format!(" For population deviation, try `{form}`."));
        return;
    }
    let command = stage
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let named = message.match_indices("()").filter_map(|(end, _)| {
        let before = message.get(..end)?;
        let start = before
            .rfind(|ch: char| !(ch.is_ascii_alphanumeric() || ch == ':'))
            .map_or(0, |index| before.ceil_char_boundary(index + 1));
        before.get(start..)
    });
    let purpose = match command.as_str() {
        "dedup" | "eventstats" | "filldown" | "rare" => Some(command.as_str()),
        "inlinestats" => Some("eventstats"),
        "rangemap" => Some("case"),
        "stats" | "summarize" | "chart" if message.contains("divides by the number") => {
            Some("stdDev")
        }
        "eval" | "extend" if message.contains("decimal places") => Some("decimal-format"),
        "where"
            if command_parts(stage)
                .1
                .to_ascii_lowercase()
                .starts_with("isnull(") =>
        {
            Some("absence")
        }
        "where"
            if {
                let body = command_parts(stage).1.to_ascii_lowercase();
                body.starts_with("isnotnull(") || body.starts_with("not isnull(")
            } =>
        {
            Some("presence")
        }
        "stats" | "summarize"
            if message.contains("groupBy()")
                && words(stage)
                    .iter()
                    .any(|word| word.to_ascii_lowercase().starts_with("values(")) =>
        {
            Some("collect")
        }
        _ if message.contains("assignment") || message.contains(":= expression") => {
            Some("assignment")
        }
        "where" | "having" | "filter" | "search"
            if message.contains("field comparison") || message.contains("Filter on a field") =>
        {
            Some("test")
        }
        _ => None,
    };
    if let Some(example) = purpose.into_iter().chain(named).find_map(|name| {
        EXAMPLES
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, example)| example)
    }) {
        message.push_str(&format!(" Try a form such as `{example}`."));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn borrowed_command_examples_are_ready_after_an_event_filter() {
        for (name, example) in EXAMPLES {
            let result = crate::app::check(
                crate::contracts::CheckRequest {
                    schema_version: 1,
                    id: None,
                    query: format!("#type=alpha | {example}"),
                    parameters: Default::default(),
                    context: Default::default(),
                },
                None,
            );
            assert_eq!(
                result.outcome,
                crate::contracts::Outcome::Ready,
                "{name}: {example}: {:?}",
                result.diagnostics
            );
        }
    }
}

struct Suggestion {
    why: &'static str,
    intro: [&'static str; 2],
    forms: [Option<String>; 2],
}

fn suggestion(source: &str, after_pipe: bool, bucketed: bool) -> Option<Suggestion> {
    if source.len() > LONGEST {
        return None;
    }
    let source = without_comments(source);
    let (command, body) = source
        .trim()
        .split_once(char::is_whitespace)
        .unwrap_or((source.trim(), ""));
    let body = body.trim_start();
    let command = command.to_ascii_lowercase();
    if body.starts_with(['=', ':', '!', '<', '>'])
        || body.starts_with('(') && !matches!(command.as_str(), "where" | "search")
    {
        return None;
    }
    let arguments = words(body);
    let (why, own) = match command.as_str() {
        "stats" | "summarize" | "count" | "chart" | "aggregate" => {
            let bare_count = command == "count" && after_pipe && arguments.is_empty();
            if !bare_count && !aggregate_command(&command, &arguments) {
                return None;
            }
            let (own, aliased) = grouped(&command, &arguments, bucketed)
                .map_or((None, None), |(own, aliased)| (Some(own), aliased));
            let why = if own
                .as_ref()
                .is_some_and(|form| form == "count()" || form.starts_with("count(as="))
            {
                "Use count() to count matching events."
            } else if names_aggregate(&arguments, &["stdev", "stddev"]) {
                "Use groupBy() to aggregate by field. stdDev() divides by the number of events, stdev() by one less."
            } else if names_aggregate(&arguments, &["list", "make_list"]) {
                "Use groupBy() with collect() to gather values. collect() keeps each value once."
            } else {
                "Use groupBy() to aggregate by field."
            };
            let intro = |form: &Option<String>, fallback| {
                if has_time_operand(body) && form.as_ref().is_some_and(|s| s.contains("@timestamp"))
                {
                    TIMESTAMP_INTRO
                } else {
                    fallback
                }
            };
            let own_reason = if own.as_ref().is_some_and(|form| form.starts_with("bucket(")) {
                "Use bucket() to aggregate by time interval."
            } else {
                why
            };
            return Some(Suggestion {
                why,
                intro: [
                    intro(&own, own_reason),
                    intro(
                        &aliased,
                        if names_aggregate(&arguments, &["list", "make_list"]) {
                            why
                        } else {
                            "Name the count to match the surrounding query."
                        },
                    ),
                ],
                forms: [own, aliased],
            });
        }
        "make-series" if clause(&arguments, "on").1.is_some() => (
            "Use timeChart() to aggregate by event timestamp. To use another time field, first set @timestamp from that field.",
            None,
        ),
        "timechart" if aggregate_command(&command, &arguments) => {
            let why = "Use timeChart() to aggregate into time buckets. Choose the interval and any series limits.";
            let intro = if clause(&arguments, "by").1.is_some() {
                "timeChart() keeps up to 500 series with this limit. The default is 10."
            } else {
                "Use timeChart() to aggregate into time buckets."
            };
            return Some(Suggestion {
                why,
                intro: [intro, intro],
                forms: [chart(&arguments), None],
            });
        }
        "bin" | "bucket" if after_pipe => {
            let (input, span) = bin_arguments(&arguments)?;
            if event_time_name(input) {
                let own = plan::duration_millis(span)
                    .filter(|millis| *millis > 0)
                    .map(|millis| format!("@timestamp := @timestamp - @timestamp % {millis}"));
                let why = "Round the event time down to the start of its interval. This keeps every event.";
                return Some(Suggestion {
                    why,
                    intro: [why, why],
                    forms: [own, None],
                });
            } else {
                (
                    "Use math:floor() to bin a numeric field without aggregating events.",
                    None,
                )
            }
        }
        "let" | "var" | "const" | "set" | "extend" | "eval"
            if after_pipe || matches!(command.as_str(), "var" | "const" | "eval" | "extend") =>
        {
            let pairs = assignments(body)?;
            let forms: Option<Vec<_>> = pairs
                .iter()
                .map(|(target, value)| {
                    if matches!(command.as_str(), "eval" | "extend") {
                        assignment_form(target, value)
                    } else {
                        number(value).then(|| format!("{} := {value}", field(target)))
                    }
                })
                .collect();
            let why = if forms.is_none()
                && pairs.iter().any(|(_, value)| value.starts_with("round("))
            {
                "Use round() to round to a whole number. Use format() for display with a fixed number of decimal places."
            } else if command == "eval" {
                "A CQL assignment needs no eval prefix."
            } else {
                "Use an assignment to set a field."
            };
            (why, forms.map(|forms| forms.join(" | ")))
        }
        "pivot"
            if arguments.len() >= 3
                && aggregate_command("stats", &arguments[arguments.len() - 1..]) =>
        {
            (
                "Use transpose() to arrange results around a pivot field.",
                None,
            )
        }
        "mv-apply" if matches!(arguments.as_slice(), [_, "=", _, on, ..] if on.eq_ignore_ascii_case("on")) => {
            (
                "Use split() to emit an event per array element, then apply the rest of the query.",
                None,
            )
        }
        "top" if let Some(form) = top_metric(&arguments) => {
            ("Use sort() to rank rows by a field.", Some(form))
        }
        "rare" | "top" if command == "top" || after_pipe => {
            if !ranking_phrase(&arguments) {
                return None;
            }
            let (fields, by) = clause(&arguments, "by");
            let (limit, fields) = ranking_arguments(fields)?;
            let grouped = rank(&command, fields, by, limit, false);
            if command == "top" {
                let why = "Use top() to rank values by count.";
                let own = top(fields, by, limit);
                let fallback = if own.is_some() {
                    rank(&command, fields, by, limit, true)
                } else {
                    grouped
                };
                return Some(Suggestion {
                    why,
                    intro: [
                        "top() names the frequency column _count.",
                        "Group the values and sort by their frequency. An explicit alias names the frequency column.",
                    ],
                    forms: [own, fallback],
                });
            }
            ("Use groupBy() and sort() to rank values by count.", grouped)
        }
        "delta" if after_pipe => {
            let (input, rest) = delta_arguments(&arguments)?;
            (
                "Use neighbor() after sorting by the field that defines row order.",
                delta(input, rest),
            )
        }
        "sort" | "order" => (
            "Use sort() to order rows.",
            sort(&command, body, bucketed, None, "10000"),
        ),
        "head" | "take" | "limit" | "tail" => {
            let function = if command == "tail" { "tail" } else { "head" };
            let why = if function == "tail" {
                "Use tail() to keep the last rows."
            } else {
                "Use head() to keep the first rows."
            };
            let own = row_limit(&arguments).map(|count| format!("{function}({count})"));
            if own.is_none()
                && !arguments
                    .first()
                    .is_some_and(|word| word.parse::<u32>().is_ok())
            {
                return None;
            }
            return Some(Suggestion {
                why,
                intro: ["Use a row limit."; 2],
                forms: [own, None],
            });
        }
        "rename" => {
            clause(&arguments, "as").1?;
            (
                "Use rename() with the old field and a free new name.",
                rename_fields(body),
            )
        }
        "project" | "project-rename" => {
            let why = if command == "project" && !body.contains('=') {
                "Pass the fields as a list to select()."
            } else {
                "Use rename() to name fields and select() to keep them."
            };
            (why, project(&command, body))
        }
        "project-away" => (
            "Use drop() to remove these fields.",
            time_fields(&arguments, bucketed).map(|list| format!("drop({list})")),
        ),
        "table" | "fields" => {
            let (function, why, names) = match arguments.as_slice() {
                ["-", names @ ..] if command == "fields" => {
                    ("drop", "Pass the fields as a list to drop().", names)
                }
                ["+", names @ ..] if command == "fields" => {
                    ("select", "Pass the fields as a list to select().", names)
                }
                names if command != "table" => {
                    ("select", "Pass the fields as a list to select().", names)
                }
                names => ("table", "Pass the fields as a list to table().", names),
            };
            if names.is_empty() {
                return None;
            }
            let limit = if function == "table" {
                ", limit=max"
            } else {
                ""
            };
            let list = time_fields(names, bucketed);
            let own = list
                .as_ref()
                .map(|list| format!("{function}({list}{limit})"));
            if function == "select" {
                let time = projected_time("_time", bucketed);
                let alternate = list
                    .filter(|list| !list.split(['[', ']', ',', ' ']).any(|name| name == time))
                    .map(|list| format!("select([{time}, {})", &list[1..]));
                return Some(Suggestion {
                    why,
                    intro: [why, "Keep the time field for the later step."],
                    forms: [own, alternate],
                });
            }
            (why, own)
        }
        "dedup" => {
            let (rows, fields) = match arguments.as_slice() {
                [count, fields @ ..] if let Ok(count) = count.parse::<u32>() => (count, fields),
                fields => (1, fields),
            };
            let (fields, ordered) = clause(fields, "sortby");
            let selector = match ordered {
                None | Some(["-_time"] | ["-", "_time"]) => Some("tail"),
                Some(["+_time"] | ["+", "_time"]) => Some("head"),
                _ => None,
            };
            let own = selector
                .filter(|_| {
                    !fields.iter().any(|field| {
                        ["keepevents", "keepempty", "consecutive"]
                            .iter()
                            .any(|option| field.eq_ignore_ascii_case(option))
                    })
                })
                .and_then(|selector| {
                    field_list(fields).map(|fields| {
                        format!("groupBy({fields}, function={selector}({rows}), limit=max)")
                    })
                });
            let intro = if selector == Some("head") {
                "This keeps the oldest events for each value."
            } else if rows == 1 {
                "This keeps the newest event for each value."
            } else {
                "This keeps the newest events for each value."
            };
            return Some(Suggestion {
                why: "Use groupBy() with a row selector. Choose which event to keep for each key.",
                intro: [intro, intro],
                forms: [own, None],
            });
        }
        "distinct" => (
            "Use groupBy() to return distinct keys.",
            field_list(&arguments)
                .map(|fields| format!("groupBy({fields}, function=[], limit=max)")),
        ),
        "streamstats" => (
            "Use accumulate() for a running aggregate after sorting by the field that defines row order.",
            stream_count(&arguments),
        ),
        "eventstats" | "inlinestats" => {
            let (function, by) = clause(&arguments, "by");
            let why = if by.is_some() {
                "Use groupBy() with a list of functions. Combine the total with a row selector that returns every row. Events that have none of the group fields are left out."
            } else {
                "Use stats() or groupBy() with a list of functions. Combine the total with a row selector that returns every row."
            };
            let keys = by.and_then(field_names);
            let first = eventstats(function, by, Some("@timestamp"));
            let second = keys
                .as_ref()
                .and_then(|keys| eventstats(function, by, keys.first().copied()));
            let second = second.filter(|form| first.as_ref() != Some(form));
            return Some(Suggestion {
                why,
                intro: [why, why],
                forms: [first, second],
            });
        }
        "rex"
            if arguments.iter().any(|word| {
                option(word, "mode").is_some_and(|mode| mode.eq_ignore_ascii_case("sed"))
            }) =>
        {
            ("Use replace() to change text.", None)
        }
        "regex" | "rex" => (
            "Use a field regex filter or a regex() step.",
            regex(&command, &arguments),
        ),
        "lookup" if !arguments.is_empty() => (
            "Use match() for a lookup. Choose the imported columns and whether to keep unmatched events.",
            lookup(&arguments),
        ),
        "spath" => (
            "Use parseJson() to extract fields from JSON.",
            match arguments.as_slice() {
                [] => Some("parseJson()".into()),
                [option_word] => option(option_word, "input")
                    .and_then(safe_field)
                    .map(|input| format!("parseJson(field={input})")),
                _ => None,
            },
        ),
        "iplocation" => (
            "Use ipLocation() to add location fields. Each output starts with the input field name.",
            match arguments.as_slice() {
                [input] => safe_field(input).map(|input| format!("ipLocation({input})")),
                _ => None,
            },
        ),
        "join" | "append" | "appendcols" | "appendpipe"
            if arguments
                .last()
                .is_some_and(|argument| argument.starts_with('[') && argument.ends_with(']')) =>
        {
            let why = if command == "join" {
                "A bracketed search has no direct form. Use join() on a shared field."
            } else {
                "A bracketed search has no direct form. To read both sources, use one search with or before groupBy()."
            };
            (why, None)
        }
        "where" | "search" | "filter" | "having" => {
            if matches!(command.as_str(), "filter" | "having") && !after_pipe {
                return None;
            }
            let own = percent_like(body)
                .or_else(|| (command == "where").then(|| where_filter(body))?)
                .or_else(|| comparison(&command, body))
                .or_else(|| word_condition(body))
                .or_else(|| where_filter(body).filter(|form| compares_values(form)));
            if own.is_none()
                && command == "search"
                && let Some(form) = single_search_text(body).or_else(|| search_terms(body))
            {
                return Some(Suggestion {
                    why: SEARCH_WORD,
                    intro: [SEARCH_WORD; 2],
                    forms: [Some(form), None],
                });
            }
            if own.is_none() && !body.contains(['=', '<', '>']) {
                return None;
            }
            (FILTER_STEP, own)
        }
        "select" if let (columns, Some(source)) = clause(&arguments, "from") => {
            let why = if columns == ["*"] {
                "Choose the source in the search target or with a source filter. SELECT * needs no step, because events keep all of their fields."
            } else if columns.iter().any(|column| column.contains('(')) {
                "Choose the source in the search target or with a source filter. Use groupBy() to aggregate."
            } else {
                "Choose the source in the search target or with a source filter. Use select() to project fields."
            };
            (why, sql_statement(columns, source, bucketed))
        }
        "fillnull" => (
            "Use default() with an explicit list of fields to fill.",
            defaults(&arguments),
        ),
        "trendline" => (
            "Use slidingWindow() for a moving average after sorting by the field that defines row order.",
            None,
        ),
        "transaction" => (session(&arguments)?, None),
        "parse"
            if matches!(arguments.as_slice(), [_, pattern, as_word, ..]
                if pattern.starts_with('"') && as_word.eq_ignore_ascii_case("as")) =>
        {
            (
                "Use regex() with named captures to extract values.",
                parse_capture(&arguments),
            )
        }
        _ => return None,
    };
    let intro = if has_time_operand(body) && own.as_ref().is_some_and(|s| s.contains("@timestamp"))
    {
        TIMESTAMP_INTRO
    } else {
        why
    };
    Some(Suggestion {
        why,
        intro: [intro, intro],
        forms: [own, None],
    })
}

pub(in crate::language) struct CommandRepairs<'a> {
    ranges: &'a [Range<usize>],
    repair: OnceCell<Option<Vec<RepairedStep>>>,
}

impl<'a> CommandRepairs<'a> {
    pub(in crate::language) fn new(ranges: &'a [Range<usize>]) -> Self {
        Self {
            ranges,
            repair: OnceCell::new(),
        }
    }

    fn step(&self, query: &str, start: usize) -> Option<&RepairedStep> {
        self.ranges
            .binary_search_by_key(&start, |range| range.start)
            .ok()?;
        self.repair
            .get_or_init(|| repair(query, self.ranges))
            .as_ref()?
            .iter()
            .find(|step| step.start == start)
    }
}

struct RepairedStep {
    start: usize,
    source: String,
    form: String,
    intro: Option<&'static str>,
    omit: Option<String>,
}

impl RepairedStep {
    fn has_instruction(&self) -> bool {
        self.intro.is_some() || self.omit.is_some()
    }

    fn message(&self, named: bool) -> String {
        if let Some(reason) = &self.omit {
            return format!("Leave out {}: {reason}.", self.source);
        }
        let form = &self.form;
        let note = folded_text_note(form);
        if !named {
            return format!("{} Write {form}.{note}", self.intro.unwrap_or_default());
        }
        let command = self.source.split_whitespace().next().unwrap_or_default();
        format!("For {command}, write {form}.{note}")
    }
}

struct Candidate {
    form: String,
    intro: Option<&'static str>,
    omit: Option<String>,
    fields: ReplacementFields,
}

impl Candidate {
    fn write(form: String, intro: Option<&'static str>) -> Option<Self> {
        let fields = replacement_fields(&form)?;
        Some(Self {
            form,
            intro,
            omit: None,
            fields,
        })
    }

    fn skip(reason: Option<String>) -> Self {
        Self {
            form: String::new(),
            intro: None,
            omit: reason,
            fields: ReplacementFields::default(),
        }
    }
}

fn match_count_name(advice: &mut Suggestion, source: &str, suffix: &str) {
    if let Some(form) = &mut advice.forms[1]
        && source
            .split_whitespace()
            .next()
            .is_some_and(|word| word.eq_ignore_ascii_case("summarize"))
        && suffix
            .split(|ch: char| !(ch.is_alphanumeric() || ch == '_'))
            .any(|word| word == "count_")
    {
        *form = form.replace("count(as=count)", "count(as=count_)");
    }
}

/// Borrowed steps after `bin` are rewritten to read @timestamp. A step that is CQL already keeps the name from `bin`.
fn keep_rounded_name(advice: &mut Suggestion, source: &str, suffix: &str) {
    let (command, body) = command_parts(source);
    if !["bin", "bucket"]
        .iter()
        .any(|name| command.eq_ignore_ascii_case(name))
    {
        return;
    }
    if let Some(form) = &mut advice.forms[0]
        && let Some((input, _)) = bin_arguments(&words(body))
        && input != "@timestamp"
        && suffix.split('|').any(|step| {
            suggestion(step.trim(), true, false).is_none()
                && step
                    .split(|ch: char| !(ch.is_alphanumeric() || ch == '_'))
                    .any(|word| word == input)
        })
    {
        form.push_str(&format!(" | {input} := @timestamp"));
    }
}

fn follows_bucket(query: &str, ranges: &[Range<usize>], index: usize) -> bool {
    index
        .checked_sub(1)
        .and_then(|previous| query.get(ranges[previous].clone()))
        .and_then(|source| source.trim_start().split_once('('))
        .is_some_and(|(name, _)| name.eq_ignore_ascii_case("bucket"))
}

pub(in crate::language) struct FilterTail {
    pub function: &'static str,
    pub form: Option<String>,
    pub assumption: &'static str,
}

impl FilterTail {
    pub(in crate::language) fn opening(&self) -> &'static str {
        match self.function {
            "groupBy" => "Use groupBy() to aggregate rows by field.",
            "sort" => "Use sort() to order rows.",
            _ => "Use a row limit.",
        }
    }

    pub(in crate::language) fn forbidden_rows(&self) -> String {
        format!(
            "Use {}() in a pipeline that permits row operations.",
            self.function
        )
    }
}

pub(in crate::language) fn filter_tail(source: &str, inline: bool) -> Option<FilterTail> {
    let cleaned = without_comments(source);
    let tokens = words_with_commas(&cleaned, true);
    let mut rest = tokens.as_slice();
    let mut forms = Vec::new();
    let mut grouping = false;
    let mut function = "head";
    let mut assumption = "";
    let word = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
    let starts = |tail: &[&str]| match tail {
        [command, by, ..]
            if word(by, "by")
                && ["group", "order", "sort"]
                    .iter()
                    .any(|name| word(command, name)) =>
        {
            true
        }
        [keyword, ..] => word(keyword, "having") || word(keyword, "limit"),
        _ => false,
    };
    if let [group, by, keys @ ..] = rest
        && word(group, "group")
        && word(by, "by")
    {
        grouping = true;
        function = "groupBy";
        let end = (1..keys.len())
            .find(|&i| starts(&keys[i..]))
            .unwrap_or(keys.len());
        let fields = keys[..end].join(" ");
        let fields = fields
            .split(',')
            .map(str::trim)
            .map(|key| alias_name(key).map(|name| field(&name)))
            .collect::<Option<Vec<_>>>()?;
        if fields.is_empty() {
            return None;
        }
        forms.push(format!("groupBy([{}], limit=max)", fields.join(", ")));
        rest = &keys[end..];
        if let [having, condition @ ..] = rest
            && word(having, "having")
        {
            let end = (1..condition.len())
                .find(|&i| starts(&condition[i..]))
                .unwrap_or(condition.len());
            let condition_text = condition[..end].join(" ");
            let condition_text = count_result(&condition_text);
            let query = parser::read_query(&condition_text)?;
            if !matches!(query.steps.as_slice(), [Step::Filter(_)]) {
                return None;
            }
            forms.push(condition_text);
            rest = &condition[end..];
        }
    }
    let mut ordered = false;
    if let [command, by, keys @ ..] = rest
        && (word(command, "order") || word(command, "sort"))
        && word(by, "by")
    {
        ordered = true;
        if !grouping {
            function = "sort";
        }
        let asc = inline && word(command, "order");
        let end = (1..keys.len())
            .find(|&i| word(keys[i], "limit"))
            .unwrap_or(keys.len());
        rest = &keys[end..];
        let keys = keys[..end].join(" ");
        let mut count = "max".to_owned();
        if let [limit, n] = rest
            && word(limit, "limit")
        {
            count = whole_count(n)?.to_string();
            rest = &[];
        }
        let mut output = Vec::new();
        let mut directions = Vec::new();
        let mut qualified = !rest.is_empty() || count != "max";
        let mut implicit = false;
        let mut null_order = false;
        for key in words_with_commas(&keys, true).split(|key| *key == ",") {
            let [name, trailing @ ..] = key else {
                return None;
            };
            let trailing = match trailing {
                [direction, rest @ ..] if word(direction, "asc") || word(direction, "desc") => {
                    qualified = true;
                    directions.push(direction.to_ascii_lowercase());
                    rest
                }
                rest => {
                    implicit = true;
                    directions.push(if asc { "asc" } else { "desc" }.into());
                    rest
                }
            };
            match trailing {
                [] => {}
                [nulls, end]
                    if word(nulls, "nulls") && (word(end, "first") || word(end, "last")) =>
                {
                    null_order = true;
                    qualified = true;
                }
                _ => return None,
            }
            let name = count_result(name);
            let name = alias_name(&name)?;
            let name = if inline {
                name.as_str()
            } else {
                projected_time(&name, false)
            };
            output.push(field(name));
        }
        if inline && !qualified && output.len() == 1 && keys.starts_with('"') {
            return None;
        }
        if implicit {
            assumption = if asc {
                "Keys without a direction use ascending SQL order."
            } else {
                "Keys without a direction use descending order."
            };
        }
        if null_order {
            return Some(FilterTail {
                function,
                form: None,
                assumption,
            });
        }
        let order = if directions.iter().all(|dir| dir == &directions[0]) {
            directions.remove(0)
        } else {
            format!("[{}]", directions.join(", "))
        };
        let fields = if output.len() == 1 {
            output.remove(0)
        } else {
            format!("[{}]", output.join(", "))
        };
        forms.push(format!("sort({fields}, order={order}, limit={count})"));
    }
    if let [limit, n] = rest
        && word(limit, "limit")
        && !ordered
    {
        forms.push(format!("head({})", whole_count(n)?));
        rest = &[];
    }
    if forms.is_empty() {
        return None;
    }
    Some(FilterTail {
        function,
        form: rest.is_empty().then(|| forms.join(" | ")),
        assumption,
    })
}

fn whole_count(text: &str) -> Option<u32> {
    text.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| text.parse().ok())?
}

fn count_result(text: &str) -> String {
    if let Some(stem) = text.get(..8)
        && stem.eq_ignore_ascii_case("count(*)")
    {
        format!("_count{}", &text[8..])
    } else {
        text.into()
    }
}

fn command_parts(source: &str) -> (&str, &str) {
    source
        .trim()
        .split_once(char::is_whitespace)
        .map_or((source.trim(), ""), |(command, body)| {
            (command, body.trim())
        })
}

/// The condition behind a command of another language that filters events.
pub(in crate::language) fn filter_command(stage: &str) -> Option<&str> {
    let (command, body) = command_parts(stage);
    ["where", "filter", "search", "having"]
        .iter()
        .any(|word| command.eq_ignore_ascii_case(word))
        .then_some(body)
}

fn is_location_command(source: &str) -> bool {
    command_parts(source).0.eq_ignore_ascii_case("iplocation")
}

fn mapped_location_source(source: &str, input: &str) -> Option<String> {
    let (command, body) = command_parts(source);
    let mapped = |name: &str| {
        let suffix = match name {
            "City" => "city",
            "Country" => "country",
            "Region" => "state",
            "lat" => "lat",
            "lon" => "lon",
            _ => return None,
        };
        Some(format!("{input}.{suffix}"))
    };
    let result = match command.to_ascii_lowercase().as_str() {
        "stats" | "summarize" => {
            let words = words(body);
            let (functions, keys) = clause(&words, "by");
            let keys: Vec<_> = field_names(keys?)?
                .iter()
                .map(|key| mapped(key).unwrap_or_else(|| (*key).to_owned()))
                .collect();
            format!("{command} {} by {}", functions.join(" "), keys.join(", "))
        }
        "table" | "fields" | "project" | "project-away" | "sort" | "order" => {
            let words: Vec<_> = words_with_commas(body, true)
                .iter()
                .map(|word| {
                    let (sign, name) = word
                        .strip_prefix('+')
                        .map(|name| ("+", name))
                        .or_else(|| word.strip_prefix('-').map(|name| ("-", name)))
                        .unwrap_or(("", *word));
                    mapped(name).map_or_else(|| (*word).to_owned(), |name| format!("{sign}{name}"))
                })
                .collect();
            format!("{command} {}", words.join(" "))
        }
        "where" | "search" | "filter" => {
            let (name, end) = parser::read_name(body, 0)?;
            format!("{command} {}{}", mapped(&name)?, &body[end..])
        }
        _ => return None,
    };
    (!mentions_location_column(&result)).then_some(result)
}

fn earlier_location_command(
    query: &str,
    before: usize,
    repairs: Option<&CommandRepairs<'_>>,
) -> bool {
    let has_location = |ranges: &[Range<usize>]| {
        ranges
            .iter()
            .take_while(|range| range.start < before)
            .any(|range| is_location_command(&query[range.clone()]))
    };
    if let Some(repairs) = repairs {
        has_location(repairs.ranges)
    } else {
        parser::read_query(&query[..before])
            .is_some_and(|pipeline| has_location(&pipeline.step_ranges))
    }
}

fn row_limit(arguments: &[&str]) -> Option<u32> {
    let [count] = arguments else {
        return None;
    };
    option(count, "limit").unwrap_or(count).parse().ok()
}

pub(in crate::language) fn limit_sorted_rows(
    query: &str,
    range: Range<usize>,
    repairs: &CommandRepairs<'_>,
) -> Option<Advice> {
    let source = without_comments(query.get(range.clone())?);
    let (keyword, body) = command_parts(&source);
    if !["limit", "take"]
        .iter()
        .any(|word| keyword.eq_ignore_ascii_case(word))
    {
        return None;
    }
    let limit = u64::from(row_limit(&words(body))?);
    let index = repairs
        .ranges
        .binary_search_by_key(&range.start, |step| step.start)
        .ok()?;
    let previous = repairs.ranges.get(index.checked_sub(1)?)?;
    let source = query.get(previous.clone())?;
    if crate::app::takes_parameters(source) {
        return None;
    }
    let pipeline = parser::read_query(source)?;
    let [Step::Call(sort)] = pipeline.steps.as_slice() else {
        return None;
    };
    if !sort.name.eq_ignore_ascii_case("sort") {
        return None;
    }
    let limit = limit.min(super::super::validate::row_cap(sort, Some(limit))?);
    let head = Call::new(
        "head",
        vec![Arg {
            name: None,
            value: Value::Number(limit.to_string()),
        }],
    );
    let form = ordered_rows(sort, &head, "head", limit, |_| true)?;
    let range = previous.start..range.end;
    if super::checked_filter_edit(query, range.clone(), &form) {
        Some((
            range,
            format!("Set the limit on the preceding sort to keep its order. Write {form}."),
        ))
    } else {
        None
    }
}

fn bin_arguments<'a>(arguments: &[&'a str]) -> Option<(&'a str, &'a str)> {
    let [first, second] = arguments else {
        return None;
    };
    let (input, span) = if let Some(span) = option(first, "span") {
        (*second, span)
    } else {
        (*first, option(second, "span")?)
    };
    (plan::duration(span) && safe_field(input).is_some()).then_some((input, span))
}

fn fused_candidates(
    source: &str,
    next: &str,
    bucketed: bool,
    current_form: Option<&str>,
) -> Option<(Vec<Candidate>, Candidate, bool)> {
    let source = without_comments(source);
    let next = without_comments(next);
    let (command, body) = command_parts(&source);
    let (next_command, next_body) = command_parts(&next);
    if ["sort", "order"]
        .iter()
        .any(|name| command.eq_ignore_ascii_case(name))
        && ["head", "take", "limit"]
            .iter()
            .any(|name| next_command.eq_ignore_ascii_case(name))
    {
        let count = row_limit(&words(next_body))?;
        let form = current_form?;
        let (prefix, limit) = form.strip_suffix(')')?.rsplit_once(", limit=")?;
        let count = limit.parse::<u32>().map_or(count, |limit| count.min(limit));
        let sorted = Candidate::write(
            format!("{prefix}, limit={count})"),
            Some("Use sort() to order the rows and keep the requested count."),
        )?;
        let omit = Candidate::skip(Some(format!("sort() already keeps {count} rows")));
        return Some((vec![sorted], omit, bucketed));
    }
    if ["bin", "bucket"]
        .iter()
        .any(|name| command.eq_ignore_ascii_case(name))
        && ["stats", "summarize"]
            .iter()
            .any(|name| next_command.eq_ignore_ascii_case(name))
    {
        let arguments = words(body);
        let (input, span) = bin_arguments(&arguments)?;
        if !event_time_name(input) {
            return None;
        }
        let next_arguments = words(next_body);
        let (functions, keys) = clause(&next_arguments, "by");
        let mut keys = field_names(keys?)?;
        let time = keys.iter().position(|key| event_time_name(key))?;
        keys.remove(time);
        let functions = aggregates(functions)?;
        let intro = if names_aggregate(&next_arguments, &["list", "make_list"]) {
            "Use bucket() to group by time. Its time field is _bucket. collect() keeps each value once."
        } else {
            "Use bucket() to group by time. Its time field is _bucket."
        };
        let candidates = bucket_candidates(span, &keys, functions)
            .into_iter()
            .filter_map(|form| Candidate::write(form, Some(intro)))
            .collect::<Vec<_>>();
        if candidates.is_empty() {
            return None;
        }
        let omit = Candidate::skip(Some("bucket() already computes these aggregates".into()));
        return Some((candidates, omit, true));
    }
    None
}

fn stand_in(source: &str) -> Option<Candidate> {
    let (command, body) = command_parts(source);
    if ["let", "set", "eval", "extend"]
        .iter()
        .any(|name| command.eq_ignore_ascii_case(name))
    {
        let forms: Vec<_> = assignments(body)?
            .into_iter()
            .map(|(target, _)| format!("{} := 1", field(&target)))
            .collect();
        return Candidate::write(forms.join(" | "), None);
    }
    None
}

fn writing_milliseconds(form: &str, shifted_fields: &mut BTreeSet<String>) -> bool {
    if !form.contains("@timestamp") && shifted_fields.is_empty() {
        return false;
    }
    let Some(query) = parser::read_query(form) else {
        return false;
    };
    let mut outputs = BTreeSet::new();
    for step in &query.steps {
        match step {
            Step::Assign {
                field,
                value: Value::Word(input),
            } if input == "@timestamp" || shifted_fields.contains(input) => {
                outputs.insert(field.clone());
            }
            Step::Call(call) | Step::Filter(Filter::Call(call)) => {
                collect_time_outputs(call, shifted_fields, &mut outputs);
            }
            _ => {}
        }
    }
    let writes = !outputs.is_empty();
    shifted_fields.extend(outputs);
    writes
}

fn collect_time_outputs(
    call: &Call,
    shifted_fields: &BTreeSet<String>,
    outputs: &mut BTreeSet<String>,
) {
    let Some(resolved) = catalog::resolve(call) else {
        return;
    };
    let shifted = |input: &str| input == "@timestamp" || shifted_fields.contains(input);
    match resolved.function.name {
        "min" | "max"
            if resolved
                .arguments
                .get("field")
                .and_then(|value| value.text())
                .is_some_and(shifted) =>
        {
            if let Some((fields, _)) = catalog::aggregate_outputs(call) {
                outputs.extend(fields);
            }
        }
        "rename" => outputs.extend(
            catalog::rename_bindings(&resolved.arguments)
                .into_iter()
                .filter(|(input, _)| shifted(input))
                .map(|(_, output)| output.to_owned()),
        ),
        _ => {}
    }
    if let Some(function) = resolved.arguments.get("function") {
        let functions = match function {
            Value::Array(functions) => functions.as_slice(),
            value => std::slice::from_ref(*value),
        };
        for value in functions {
            if let Value::Call(call) = value {
                collect_time_outputs(call, shifted_fields, outputs);
            }
        }
    }
}

fn preserve_elapsed_units(
    advice: &mut Suggestion,
    source: &str,
    shifted_fields: &BTreeSet<String>,
) {
    if shifted_fields.is_empty() {
        return;
    }
    let (command, body) = command_parts(source);
    match command.to_ascii_lowercase().as_str() {
        "where" | "search" | "filter" | "having" if mentions_any(body, shifted_fields) => {
            advice.forms = [None, None];
        }
        "eval" | "extend"
            if let Some(pairs) = assignments(body)
                && pairs.iter().any(|(_, value)| {
                    mentions_any(value, shifted_fields) && !shifted_fields.contains(*value)
                }) =>
        {
            advice.forms = [elapsed_seconds(body, shifted_fields), None];
            advice.intro = ["The earlier timestamps count milliseconds. Divide the difference by 1000 to keep seconds.";
                2];
        }
        _ => {}
    }
}

fn repair(query: &str, ranges: &[Range<usize>]) -> Option<Vec<RepairedStep>> {
    const MAX_COMMANDS: usize = 6;
    const MAX_COMBINATIONS: usize = 32;
    let mut commands = Vec::new();
    let mut skippable = 0_usize;
    let mut bucketed = false;
    let mut shifted_fields = BTreeSet::new();
    let mut seen_location = false;
    let mut location_prefix = None;
    let mut stages = ranges.iter().enumerate().peekable();
    while let Some((index, range)) = stages.next() {
        let source = query.get(range.clone())?;
        let previous_end = index
            .checked_sub(1)
            .map_or(0, |previous| ranges[previous].end);
        let after_pipe =
            super::filter_scope::trivia(&query[previous_end..range.start]).starts_with('|');
        bucketed |= follows_bucket(query, ranges, index);
        let mapped_source = if mentions_location_column(source) {
            location_prefix.and_then(|input| mapped_location_source(source, input))
        } else {
            None
        };
        let translated_source = mapped_source.as_deref().unwrap_or(source);
        let Some(mut advice) = suggestion(translated_source, after_pipe, bucketed) else {
            continue;
        };
        preserve_elapsed_units(&mut advice, source, &shifted_fields);
        let (command, body) = command_parts(translated_source);
        let sorted = command.eq_ignore_ascii_case("sort");
        let ordered = command.eq_ignore_ascii_case("order");
        let native_aggregate = sorted
            && ranges[..index].iter().rev().any(|prior| {
                let text = &query[prior.clone()];
                text.contains('(')
                    && parser::read_query(text).is_some_and(|pipeline| {
                        pipeline.steps.iter().any(|step| match step {
                            Step::Call(call) => catalog::function(&call.name)
                                .is_some_and(|function| function.effect == Effect::Aggregate),
                            Step::Assign { value, .. } => {
                                catalog::assigned_aggregate(value).is_some()
                            }
                            _ => false,
                        })
                    })
            });
        if native_aggregate || (sorted || ordered) && advice.forms[0].is_none() {
            let previous = ranges[..index]
                .iter()
                .rev()
                .map(|range| &query[range.clone()])
                .find(|source| {
                    matches!(
                        command_parts(source).0.to_ascii_lowercase().as_str(),
                        "stats" | "summarize"
                    )
                });
            let implicit_limit = if native_aggregate { "max" } else { "10000" };
            advice.forms[0] = sort(
                &command.to_ascii_lowercase(),
                body,
                bucketed,
                previous,
                implicit_limit,
            );
        }
        let location = is_location_command(source);
        if location {
            location_prefix = safe_field(command_parts(source).1).filter(|input| {
                ranges[index + 1..]
                    .iter()
                    .map(|range| &query[range.clone()])
                    .take_while(|suffix| !is_location_command(suffix))
                    .filter(|suffix| mentions_location_column(suffix))
                    .all(|suffix| mapped_location_source(suffix, input).is_some())
            });
        }
        if location && location_prefix.is_none() && mentions_location_column(&query[range.end..])
            || seen_location && mentions_location_column(source) && mapped_source.is_none()
        {
            advice.forms = [None, None];
        }
        seen_location |= location;
        if let Some(&(next_index, next_range)) = stages.peek()
            && let Some(fused) = fused_candidates(
                source,
                query.get(next_range.clone())?,
                bucketed,
                advice.forms[0].as_deref(),
            )
        {
            commands.push((index, fused.0));
            commands.push((next_index, vec![fused.1]));
            bucketed = fused.2;
            stages.next();
        } else {
            match_count_name(&mut advice, source, &query[range.end..]);
            keep_rounded_name(&mut advice, source, &query[range.end..]);
            let mut forms: Vec<_> = advice
                .forms
                .into_iter()
                .zip(advice.intro)
                .filter_map(|(form, intro)| Candidate::write(form?, Some(intro)))
                .collect();
            let writes_shifted = forms
                .first()
                .is_some_and(|form| writing_milliseconds(&form.form, &mut shifted_fields));
            if !writes_shifted
                && forms.len() < 2
                && let Some(stand_in) = stand_in(source)
            {
                forms.push(stand_in);
            }
            if forms.is_empty() {
                forms.push(Candidate::skip(None));
            }
            if !writes_shifted && !location && forms.iter().all(|form| form.intro.is_some()) {
                skippable |= 1 << commands.len();
            }
            bucketed |= forms.iter().all(|form| form.form.starts_with("bucket("));
            commands.push((index, forms));
        }
        if commands.len() > MAX_COMMANDS {
            return None;
        }
    }
    if commands.len() < 2 {
        return None;
    }
    let combinations: usize = commands.iter().map(|(_, forms)| forms.len()).product();
    if combinations > MAX_COMBINATIONS {
        return None;
    }
    let skipped = [Candidate::skip(None)];
    let mut attempts = 0;
    for count in 0..=skippable.count_ones() {
        for mask in (0_usize..=skippable).rev() {
            if mask & !skippable != 0 || mask.count_ones() != count {
                continue;
            }
            let choices: Vec<_> = commands
                .iter()
                .enumerate()
                .map(|(bit, (index, forms))| {
                    (
                        *index,
                        if mask & (1 << bit) == 0 {
                            forms.as_slice()
                        } else {
                            skipped.as_slice()
                        },
                    )
                })
                .collect();
            let combinations: usize = choices.iter().map(|(_, forms)| forms.len()).product();
            for combination in 0..combinations {
                if attempts == MAX_COMBINATIONS {
                    return None;
                }
                attempts += 1;
                let mut stride = combinations;
                let selected: Vec<_> = choices
                    .iter()
                    .map(|(index, forms)| {
                        stride /= forms.len();
                        (*index, &forms[(combination / stride) % forms.len()])
                    })
                    .collect();
                if choice_ready(query, ranges, &selected) {
                    return Some(
                        selected
                            .into_iter()
                            .map(|(index, candidate)| RepairedStep {
                                start: ranges[index].start,
                                source: query[ranges[index].clone()].to_owned(),
                                form: candidate.form.clone(),
                                intro: candidate.intro,
                                omit: candidate.omit.clone(),
                            })
                            .collect(),
                    );
                }
            }
        }
    }
    None
}

fn choice_ready(query: &str, ranges: &[Range<usize>], choices: &[(usize, &Candidate)]) -> bool {
    let mut result = String::with_capacity(query.len());
    let mut inputs = Vec::with_capacity(choices.len());
    let mut choices = choices.iter().peekable();
    let mut prior = 0;
    let separator = |text: &str| {
        let text = without_comments(text);
        text.chars().all(|c| c == '|' || c.is_whitespace())
    };
    for (index, range) in ranges.iter().enumerate() {
        let gap = &query[prior..range.start];
        let choice = choices
            .next_if(|(at, _)| *at == index)
            .map(|(_, choice)| *choice);
        prior = range.end;
        if choice.is_some_and(|choice| choice.form.is_empty()) {
            if !separator(gap) {
                return false;
            }
            continue;
        }
        if !result.is_empty() || index == 0 {
            result.push_str(gap);
        } else if !separator(gap) {
            return false;
        }
        if let Some(choice) = choice {
            inputs.push(choice.fields.input_at(result.len()));
            result.push_str(&choice.form);
        } else {
            result.push_str(&query[range.clone()]);
        }
    }
    result.push_str(&query[prior..]);
    ready_to_suggest(&result, &inputs, None)
}

pub(in crate::language) fn repair_failure(
    query: &str,
    stage: usize,
    ranges: &[Range<usize>],
) -> Option<String> {
    let steps = repair(query, ranges)?;
    let actionable: Vec<_> = steps.iter().filter(|step| step.has_instruction()).collect();
    let first = actionable.first()?;
    let at_stage = actionable.iter().any(|step| step.start == stage);
    let named = actionable.len() > 1 || !at_stage || first.omit.is_some();
    let mut sentences = Vec::new();
    for step in steps.iter().filter(|step| !step.has_instruction()) {
        if let Some(advice) = suggestion(
            &step.source,
            query[..step.start].trim_end().ends_with('|'),
            false,
        ) {
            let mut example = advice.why.to_owned();
            add_example(&step.source, &mut example);
            sentences.push(example);
        }
    }
    if !at_stage && steps.iter().all(|step| step.start != stage) {
        let source = &query[ranges.iter().find(|range| range.start == stage)?.clone()];
        let mut example = suggestion(source, query[..stage].trim_end().ends_with('|'), false)?
            .why
            .to_owned();
        add_example(source, &mut example);
        sentences.push(example);
    } else if named && let Some(intro) = first.intro {
        sentences.push(intro.to_owned());
    }
    sentences.extend(
        actionable
            .iter()
            .filter(|step| step.omit.is_none())
            .map(|step| step.message(named)),
    );
    sentences.extend(
        actionable
            .iter()
            .filter(|step| step.omit.is_some())
            .map(|step| step.message(named)),
    );
    Some(sentences.join(" "))
}

/// Only outputs and explicit removals affect later map lookups. A word in the
/// command may instead be an input field, a literal or part of a comment.
pub(in crate::language) fn command_effect(
    source: &str,
    form: Option<&str>,
) -> (Vec<Step>, BTreeSet<String>) {
    let mut fields = ReplacementFields::default();
    if let Some(pipeline) = form.and_then(parser::read_query) {
        fields.pipeline(&pipeline);
        for step in &pipeline.steps {
            if let Step::Call(call) = step
                && let Some(resolved) = catalog::resolve(call)
                && let Some(value) = match resolved.function.name {
                    "drop" => resolved.arguments.get("fields"),
                    "match" => resolved.arguments.get("include"),
                    _ => None,
                }
            {
                fields.writes.extend(catalog::fields(value));
            }
        }
        return (pipeline.steps, fields.writes);
    }
    // Even when the right-hand expression has no CQL equivalent, the assignment
    // still names its targets.
    let cleaned = without_comments(source);
    let (command, body) = command_parts(&cleaned);
    if matches!(
        command.to_ascii_lowercase().as_str(),
        "eval" | "extend" | "let" | "var" | "const" | "set"
    ) && let Some(pairs) = assignments(body)
    {
        fields
            .writes
            .extend(pairs.into_iter().map(|(field, _)| field));
    }
    (vec![], fields.writes)
}

fn replacement_fields(form: &str) -> Option<ReplacementFields> {
    if form.len() > LONGEST * 2 || form.contains(['\n', '\r']) {
        return None;
    }
    let replacement = parser::read_query(form)?;
    let mut fields = ReplacementFields::default();
    fields.pipeline(&replacement)?;
    fields.writes.is_disjoint(&fields.keys).then_some(fields)
}

fn ready_to_suggest(
    query: &str,
    inputs: &[CommandInput<'_>],
    edit: Option<(&str, Range<usize>, usize)>,
) -> bool {
    if query.len() > crate::contracts::MAX_QUERY_UTF16
        && query.encode_utf16().count() > crate::contracts::MAX_QUERY_UTF16
    {
        return false;
    }
    parser::read_query(query)
        .is_some_and(|pipeline| ready_for_commands(&pipeline, query, inputs, edit))
}

pub(in crate::language) fn replacement_ready(query: &str, range: Range<usize>, form: &str) -> bool {
    let Some(fields) = replacement_fields(form) else {
        return false;
    };
    let mut repaired = query.to_owned();
    let start = range.start;
    repaired.replace_range(range.clone(), form);
    ready_to_suggest(
        &repaired,
        &[fields.input_at(start)],
        Some((query, range, form.len())),
    )
}

#[derive(Default)]
struct ReplacementFields {
    reads: BTreeSet<String>,
    writes: BTreeSet<String>,
    keys: BTreeSet<String>,
}

impl ReplacementFields {
    fn input_at(&self, start: usize) -> CommandInput<'_> {
        CommandInput {
            start,
            reads: &self.reads,
            writes: &self.writes,
        }
    }

    fn pipeline(&mut self, pipeline: &Pipeline) -> Option<()> {
        for step in &pipeline.steps {
            match step.semantic().as_ref() {
                Step::Call(call) => self.call(call)?,
                Step::Assign { field, value } => {
                    self.expression(value);
                    if !(self.writes.contains(field) && rescales_own_value(value, field)) {
                        self.write(field.clone())?;
                    }
                }
                Step::Filter(filter) => {
                    self.filter(filter);
                    for pattern in super::super::validate::positive_regexes(filter) {
                        for name in super::super::validate::regex_captures(pattern) {
                            self.write(name)?;
                        }
                    }
                }
                Step::Case(arms) => self.case(arms)?,
                _ => return None,
            }
        }
        Some(())
    }

    fn case(&mut self, arms: &[Pipeline]) -> Option<()> {
        let mut common = None;
        for arm in arms {
            let mut branch = Self::default();
            branch.pipeline(arm)?;
            if !branch.keys.is_empty()
                || common
                    .as_ref()
                    .is_some_and(|writes| writes != &branch.writes)
            {
                return None;
            }
            for read in branch.reads {
                self.read(&read);
            }
            common = Some(branch.writes);
        }
        for output in common? {
            self.write(output)?;
        }
        Some(())
    }

    fn write(&mut self, name: String) -> Option<()> {
        self.writes.insert(name).then_some(())
    }

    fn read(&mut self, field: &str) {
        if !self.writes.contains(field) {
            self.reads.insert(field.to_owned());
        }
    }

    fn expression(&mut self, value: &Value) {
        match value {
            Value::Word(field) => self.read(field),
            Value::Call(call) => {
                if let Some(resolved) = catalog::resolve(call) {
                    self.arguments(&resolved);
                    if resolved.function.name == "getField"
                        && let Some(Value::String(field)) = resolved.arguments.get("source")
                    {
                        self.read(field);
                    }
                }
            }
            Value::Binary { left, right, .. } => {
                self.expression(left);
                self.expression(right);
            }
            Value::Unary { value, .. } => self.expression(value),
            _ => {}
        }
    }

    fn filter(&mut self, filter: &Filter) {
        match filter {
            Filter::Compare { field, .. } => self.read(field),
            Filter::Not(filter) => self.filter(filter),
            Filter::And(filters) | Filter::Or(filters) => {
                for filter in filters {
                    self.filter(filter);
                }
            }
            Filter::Call(call) => {
                if let Some(resolved) = catalog::resolve(call) {
                    self.arguments(&resolved);
                }
            }
            _ => {}
        }
    }

    fn arguments(&mut self, call: &catalog::ResolvedCall<'_>) {
        use catalog::ArgumentRole::{Expression, InputField, Removal};
        for (name, value) in &call.arguments {
            match call.function.argument_role(name) {
                InputField | Removal => {
                    for field in catalog::fields(value) {
                        self.read(&field);
                    }
                }
                Expression => self.expression(value),
                _ => {}
            }
        }
        for field in call.function.default_read_fields(&call.arguments) {
            self.read(field);
        }
    }

    fn call(&mut self, call: &Call) -> Option<()> {
        let resolved = catalog::resolve(call)?;
        self.arguments(&resolved);
        let args = &resolved.arguments;
        let name = resolved.function.name;
        match name {
            "groupBy" | "top" | "timeChart" | "bucket" => {
                let keys = if name == "timeChart" {
                    "series"
                } else {
                    "field"
                };
                if let Some(value) = args.get(keys) {
                    let names = catalog::static_field_list(value)?;
                    let distinct: BTreeSet<_> = names.iter().copied().collect();
                    if distinct.len() != names.len() {
                        return None;
                    }
                    self.keys.extend(names.into_iter().map(str::to_owned));
                }
                if name == "top" {
                    self.write(
                        args.get("as")
                            .and_then(|v| v.text())
                            .unwrap_or("_count")
                            .into(),
                    )?;
                } else {
                    if matches!(name, "timeChart" | "bucket") {
                        self.write("_bucket".into())?;
                    }
                    if !args.contains_key("function") {
                        self.write("_count".into())?;
                    }
                }
            }
            "rename" => {
                for (from, to) in catalog::rename_bindings(args) {
                    self.read(from);
                    self.write(to.into())?;
                }
            }
            "head" | "tail" | "parseJson" | "accumulate" => {}
            "count" | "sum" | "avg" | "min" | "max" => {
                let (outputs, _) = catalog::aggregate_outputs(call)?;
                for output in outputs {
                    self.write(output)?;
                }
            }
            _ => {
                let writes = catalog::output_writes(call)?;
                if writes.dynamic_prefix.is_some() {
                    return None;
                }
                for output in writes.fields {
                    self.write(output)?;
                }
            }
        }
        if let Some(function) = args.get("function") {
            let functions = match function {
                Value::Array(values) => values.as_slice(),
                value => std::slice::from_ref(*value),
            };
            for function in functions {
                match function {
                    Value::Call(call) => self.call(call)?,
                    Value::Query { pipeline, .. } => self.pipeline(pipeline)?,
                    _ => return None,
                }
            }
        }
        Some(())
    }
}

fn without_comments(source: &str) -> String {
    let (mut kept, mut quoted, mut escaped) = (String::new(), false, false);
    let mut rest = source;
    while let Some(ch) = rest.chars().next() {
        if !quoted
            && kept.chars().next_back().is_none_or(char::is_whitespace)
            && let Some(length) = comment(rest)
        {
            rest = &rest[length..];
            continue;
        }
        if !quoted && matches!(ch, '\n' | '\r') {
            kept.truncate(kept.trim_end().len());
            if !kept.is_empty() {
                kept.push(' ');
            }
            rest = rest.trim_start();
            continue;
        }
        if ch == '"' && !escaped {
            quoted = !quoted;
        }
        escaped = quoted && ch == '\\' && !escaped;
        kept.push(ch);
        rest = &rest[ch.len_utf8()..];
    }
    kept
}

fn words(source: &str) -> Vec<&str> {
    words_with_commas(source, false)
}

fn words_with_commas(source: &str, split_commas: bool) -> Vec<&str> {
    let (mut start, mut depth, mut quoted, mut escaped) = (0, 0_usize, false, false);
    let mut result = Vec::new();
    for (offset, ch) in source.char_indices() {
        if quoted {
            if ch == '"' && !escaped {
                quoted = false;
            }
            escaped = ch == '\\' && !escaped;
        } else {
            match ch {
                '"' => quoted = true,
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth = depth.saturating_sub(1),
                _ if (ch.is_whitespace() || split_commas && ch == ',') && depth == 0 => {
                    if start < offset {
                        result.push(&source[start..offset]);
                    }
                    start = offset + ch.len_utf8();
                    if ch == ',' {
                        result.push(&source[offset..start]);
                    }
                }
                _ => {}
            }
        }
    }
    if start < source.len() {
        result.push(&source[start..]);
    }
    result
}

fn safe_field(name: &str) -> Option<&str> {
    (bare_field(name)
        && !reserved_field_prefix(name)
        && !["true", "false"]
            .iter()
            .any(|word| name.eq_ignore_ascii_case(word)))
    .then_some(name)
}

fn option<'a>(word: &'a str, name: &str) -> Option<&'a str> {
    let (key, value) = word.split_once('=')?;
    key.eq_ignore_ascii_case(name).then_some(value)
}

fn field_names<'a>(words: &[&'a str]) -> Option<Vec<&'a str>> {
    let mut names = Vec::new();
    let mut seen = BTreeSet::new();
    for (index, word) in words.iter().enumerate() {
        let word = if index + 1 < words.len() {
            word.strip_suffix(',').unwrap_or(word)
        } else {
            word
        };
        for name in word.split(',') {
            let name = safe_field(name)?;
            if !seen.insert(name) {
                return None;
            }
            names.push(name);
        }
    }
    (!names.is_empty()).then_some(names)
}

fn field_list(words: &[&str]) -> Option<String> {
    Some(format!("[{}]", field_names(words)?.join(", ")))
}

fn time_field(name: &str) -> &str {
    if event_time_name(name) {
        "@timestamp"
    } else {
        name
    }
}

fn projected_time(name: &str, bucketed: bool) -> &str {
    if bucketed && event_time_name(name) && name != "@timestamp" {
        "_bucket"
    } else {
        time_field(name)
    }
}

fn time_fields(words: &[&str], bucketed: bool) -> Option<String> {
    let names: Vec<_> = field_names(words)?
        .into_iter()
        .map(|name| projected_time(name, bucketed))
        .collect();
    let unique: BTreeSet<_> = names.iter().copied().collect();
    (unique.len() == names.len()).then(|| format!("[{}]", names.join(", ")))
}

fn clause<'a>(words: &'a [&'a str], keyword: &str) -> (&'a [&'a str], Option<&'a [&'a str]>) {
    match words
        .iter()
        .position(|word| word.eq_ignore_ascii_case(keyword))
    {
        Some(i) => (&words[..i], Some(&words[i + 1..])),
        None => (words, None),
    }
}

pub(in crate::language) fn aggregate_phrase(command: &str, source: &str) -> bool {
    if source.len() > LONGEST {
        return false;
    }
    let source = without_comments(source);
    let body = source
        .trim()
        .split_once(char::is_whitespace)
        .map_or("", |(_, body)| body);
    body.trim_start().starts_with('(') && catalog::function(command).is_some()
        || aggregate_command(&command.to_ascii_lowercase(), &words(body))
}

fn aggregate_command(command: &str, arguments: &[&str]) -> bool {
    let (parts, by) = clause(arguments, "by");
    let parts = if command == "timechart" {
        let options = parts
            .iter()
            .take_while(|word| {
                word.split_once('=').is_some_and(|(name, value)| {
                    safe_field(name).is_some() && !value.is_empty() && !value.contains('(')
                })
            })
            .count();
        &parts[options..]
    } else {
        parts
    };
    if command == "count" {
        return parts.is_empty() && by.is_some();
    }
    if command == "summarize" && parts.is_empty() {
        return by.and_then(field_names).is_some();
    }
    // `sum bytes` without its parentheses. `chart values missing` can be a line of a log, and
    // only `by` shows that a later pair of words is such a call too.
    let calls = |word: &str| {
        [
            "sum",
            "avg",
            "max",
            "min",
            "count",
            "dc",
            "dcount",
            "distinct_count",
            "values",
            "first",
            "last",
            "earliest",
            "latest",
        ]
        .iter()
        .any(|known| word.eq_ignore_ascii_case(known))
    };
    let places = match by {
        Some(_) => parts.len(),
        None => usize::from(!matches!(command, "chart" | "aggregate")),
    };
    if (0..places).any(|at| {
        let Some([name, field, rest @ ..]) = parts.get(at..) else {
            return false;
        };
        calls(name)
            && safe_field(field.trim_end_matches(',')).is_some()
            && (field.ends_with(',')
                || rest.first().is_none_or(|word| {
                    word.eq_ignore_ascii_case("as") || by.is_some() && calls(word)
                }))
    }) {
        return true;
    }
    let first = match parts {
        [alias, "=", expression, ..] if safe_field(alias).is_some() => Some(expression),
        parts => parts.first(),
    };
    first.is_some_and(|word| {
        let expression = match word.split_once('=') {
            Some((name, value)) if safe_field(name).is_some() => value,
            _ => word,
        };
        if expression
            .trim_end_matches(',')
            .eq_ignore_ascii_case("count")
        {
            return parts.len() == 1
                || aggregates(parts).is_some()
                || parts
                    .get(1)
                    .is_some_and(|word| word.eq_ignore_ascii_case("over"));
        }
        let Some((name, _)) = expression.split_once('(') else {
            return false;
        };
        expression.contains(')')
            && (matches!(command, "stats" | "summarize") && safe_field(name).is_some()
                || super::aggregate(name).is_some()
                || [
                    "dcount",
                    "dc",
                    "distinct_count",
                    "earliest",
                    "latest",
                    "values",
                    "countif",
                    "sumif",
                    "avgif",
                ]
                .iter()
                .any(|known| name.eq_ignore_ascii_case(known)))
    })
}

fn names_aggregate(arguments: &[&str], names: &[&str]) -> bool {
    let (functions, _) = clause(arguments, "by");
    let text = functions.join(" ");
    words_with_commas(&text, true).iter().any(|word| {
        let expression = word.split_once('=').map_or(*word, |(_, value)| value);
        expression.split_once('(').is_some_and(|(name, _)| {
            names
                .iter()
                .any(|expected| name.eq_ignore_ascii_case(expected))
        })
    })
}

fn population_example(stage: &str) -> Option<String> {
    let (command, body) = command_parts(stage);
    let command = command.to_ascii_lowercase();
    let tokens: Vec<_> = words(body)
        .into_iter()
        .map(|word| {
            let (prefix, expression) = word
                .split_once('=')
                .map_or((None, word), |(prefix, value)| (Some(prefix), value));
            if let Some((name, arguments)) = expression.split_once('(')
                && ["stdev", "stddev"]
                    .iter()
                    .any(|sample| name.eq_ignore_ascii_case(sample))
            {
                let prefix = prefix.map_or_else(String::new, |prefix| format!("{prefix}="));
                format!("{prefix}stddev_pop({arguments}")
            } else {
                word.to_owned()
            }
        })
        .collect();
    let arguments: Vec<_> = tokens.iter().map(String::as_str).collect();
    let (form, _) = grouped(&command, &arguments, false)?;
    ready(&form).then_some(form)
}

fn alias_name(source: &str) -> Option<String> {
    if let Some(name) = safe_field(source) {
        return Some(name.into());
    }
    let (Value::String(name), end) = parser::read_expression(source, 0, 0)? else {
        return None;
    };
    (end == source.len() && !name.is_empty()).then_some(name)
}

fn aggregate(words: &[&str]) -> Option<String> {
    let (expression, alias) = match words {
        [output, "=", expression] => (*expression, Some(alias_name(output)?)),
        [expression, as_word, output] if as_word.eq_ignore_ascii_case("as") => {
            (*expression, Some(alias_name(output)?))
        }
        [expression]
            if let Some((alias, value)) = expression.split_once('=')
                && let Some(alias) = alias_name(alias) =>
        {
            (value, Some(alias))
        }
        [expression] => (*expression, None),
        _ => return None,
    };
    let expression = if expression.eq_ignore_ascii_case("count")
        || expression.eq_ignore_ascii_case("count(*)")
    {
        "count()"
    } else {
        expression
    };
    let (name, body) = expression.split_once('(')?;
    let body = body.strip_suffix(')')?.trim();
    let name = name.to_ascii_lowercase();
    if let Some(condition) = aggregate_condition(&name, body) {
        let condition = comparison("where", condition)?;
        let output = alias.as_deref().unwrap_or("countif_");
        return Some(format!("{{{condition} | count(as={})}}", field(output)));
    }
    if matches!(name.as_str(), "arg_min" | "arg_max")
        && let Some((input, rest)) = body.split_once(',')
        && rest.trim() == "*"
    {
        return argument_extremum(
            name == "arg_max",
            safe_field(input.trim())?,
            &["*"],
            alias.as_deref(),
        );
    }
    let pipeline = parser::read_query(expression)?;
    let [Step::Call(call) | Step::Filter(Filter::Call(call))] = pipeline.steps.as_slice() else {
        return None;
    };
    if !matches!(
        name.as_str(),
        "count" | "sum" | "avg" | "min" | "max" | "range"
    ) {
        return special_aggregate(&name, call, alias.as_deref());
    }
    let resolved = catalog::resolve(call)?;
    if !matches!(
        resolved.function.name,
        "count" | "sum" | "avg" | "min" | "max" | "range"
    ) || !resolved.diagnostics.is_empty()
        || resolved.arguments.keys().any(|name| name != "field")
    {
        return None;
    }
    let mut call = call.clone();
    call.name = resolved.function.name.into();
    if let [
        Arg {
            value: Value::Word(input),
            ..
        },
    ] = call.args.as_mut_slice()
        && event_time_name(input)
    {
        if !matches!(call.name.as_str(), "min" | "max") {
            return None;
        }
        *input = "@timestamp".into();
    }
    if let Some(alias) = alias {
        call.args.push(Arg {
            name: Some("as".into()),
            value: if bare_field(&alias) {
                Value::Word(alias)
            } else {
                Value::String(alias)
            },
        });
    }
    Some(call.render())
}

fn aggregate_condition<'a>(name: &str, body: &'a str) -> Option<&'a str> {
    if name == "countif" {
        return Some(body);
    }
    let (command, condition) = body.split_once('(')?;
    (name == "count" && command.eq_ignore_ascii_case("eval"))
        .then(|| condition.strip_suffix(')'))
        .flatten()
}

fn event_time_name(name: &str) -> bool {
    ["_time", "TimeGenerated", "timestamp", "@timestamp"]
        .iter()
        .any(|expected| name.eq_ignore_ascii_case(expected))
}

fn renamed_result(form: String, from: &str, to: Option<&str>) -> String {
    match to {
        Some(to) if from != to => format!("{{{form} | {} := rename({})}}", field(to), field(from)),
        _ => form,
    }
}

fn special_aggregate(name: &str, call: &Call, alias: Option<&str>) -> Option<String> {
    let arguments = call
        .args
        .iter()
        .map(|arg| {
            if arg.name.is_some() {
                return None;
            }
            match &arg.value {
                Value::Word(word) | Value::Number(word) => Some(word.as_str()),
                _ => None,
            }
        })
        .collect::<Option<Vec<_>>>()?;
    let (input, remaining) = arguments.split_first()?;
    let input = safe_field(input)?;
    if matches!(name, "arg_min" | "arg_max") {
        return argument_extremum(name == "arg_max", input, remaining, alias);
    }
    let percentile = match (name, remaining) {
        ("median", []) => Some(50),
        ("percentile", [percent]) => percent.parse().ok(),
        (name, []) => name
            .strip_prefix("perc")
            .or_else(|| name.strip_prefix('p'))
            .and_then(|n| n.parse().ok()),
        _ => None,
    };
    if let Some(percent) = percentile {
        if !(0..=100).contains(&percent) || event_time_name(input) {
            return None;
        }
        let default = format!("{name}({})", arguments.join(","));
        let output = alias.unwrap_or(&default);
        return Some(renamed_result(
            format!(
                "percentile({input}, percentiles=[{percent}], as={})",
                field(output)
            ),
            &format!("{output}_{percent}"),
            Some(output),
        ));
    }
    if !remaining.is_empty() {
        return None;
    }
    let default = match name {
        "dcount" => format!("dcount_{input}"),
        _ => format!("{name}({input})"),
    };
    let output = field(alias.unwrap_or(&default));
    match name {
        "dc" | "dcount" | "distinct_count" => {
            Some(format!("count({input}, distinct=true, as={output})"))
        }
        "earliest" | "latest" if event_time_name(input) => {
            let function = if name == "earliest" { "min" } else { "max" };
            Some(format!("{function}(@timestamp, as={output})"))
        }
        "earliest" => Some(renamed_result(
            format!("selectFromMin(@timestamp, include=[{input}])"),
            input,
            alias,
        )),
        "latest" => Some(renamed_result(
            format!("selectLast([{input}])"),
            input,
            alias,
        )),
        "values" | "list" | "make_set" | "make_list" if !event_time_name(input) => {
            Some(renamed_result(format!("collect([{input}])"), input, alias))
        }
        "stdevp" | "stddev_pop" if !event_time_name(input) => {
            let output = alias.map_or_else(String::new, |alias| format!(", as={}", field(alias)));
            Some(format!("stdDev({input}{output})"))
        }
        _ => None,
    }
}

fn argument_extremum(
    maximum: bool,
    input: &str,
    arguments: &[&str],
    alias: Option<&str>,
) -> Option<String> {
    if alias.is_some() {
        return None;
    }
    if arguments == ["*"] {
        if event_time_name(input) {
            return Some(if maximum { "tail(1)" } else { "head(1)" }.into());
        }
        let order = if maximum { "desc" } else { "asc" };
        return Some(format!("sort({input}, order={order}, limit=1)"));
    }
    if arguments.is_empty() {
        return None;
    }
    let fields = field_names(arguments)?;
    let function = if maximum {
        "selectFromMax"
    } else {
        "selectFromMin"
    };
    if event_time_name(input) {
        if fields.iter().any(|field| event_time_name(field)) {
            return None;
        }
        return Some(format!(
            "{function}(field=@timestamp, include=[{}])",
            fields.join(", ")
        ));
    }
    let mut includes = vec![input];
    includes.extend(fields.into_iter().filter(|name| *name != input));
    Some(format!(
        "{function}({input}, include=[{}])",
        includes.join(", ")
    ))
}

fn aggregates(parts: &[&str]) -> Option<Vec<String>> {
    let text = parts.join(" ");
    let tokens = words_with_commas(&text, true);
    let mut rest = tokens.as_slice();
    let mut functions = Vec::new();
    while !rest.is_empty() {
        let count = match rest {
            [_, "=", _, ..] => 3,
            [_, word, _, ..] if word.eq_ignore_ascii_case("as") => 3,
            _ => 1,
        };
        functions.push(aggregate(rest.get(..count)?)?);
        rest = &rest[count..];
        if let [",", tail @ ..] = rest {
            if tail.is_empty() {
                return None;
            }
            rest = tail;
        }
    }
    (!functions.is_empty()).then_some(functions)
}

/// The condition, and the columns or the keys, of a statement `SELECT columns FROM source`.
fn sql_statement(columns: &[&str], source: &[&str], bucketed: bool) -> Option<String> {
    let (source, keys) = clause(source, "group");
    let ([_], condition) = clause(source, "where") else {
        return None;
    };
    let keys = match keys {
        None => vec![],
        Some([by, keys @ ..]) if by.eq_ignore_ascii_case("by") => sql_list(keys),
        Some(_) => return None,
    };
    let (functions, plain): (Vec<_>, Vec<_>) =
        (sql_list(columns).into_iter()).partition(|column| column.contains('('));
    let step = if functions.is_empty() {
        if !keys.is_empty() {
            return None;
        }
        match plain.as_slice() {
            [all] if all == "*" => None,
            _ => Some(format!(
                "select({})",
                time_fields(&[&sql_names(&plain)?], bucketed)?
            )),
        }
    } else {
        if !plain.iter().all(|column| keys.contains(column)) {
            return None;
        }
        let mut words = functions.join(", ");
        if !keys.is_empty() {
            words.push_str(&format!(" by {}", sql_names(&keys)?));
        }
        Some(grouped("stats", &self::words(&words), bucketed)?.0)
    };
    match condition {
        Some(words) => {
            let condition = where_filter(&words.join(" "))?;
            Some(step.map_or(condition.clone(), |step| format!("{condition} | {step}")))
        }
        None => step,
    }
}

/// The items between the commas.
fn sql_list(words: &[&str]) -> Vec<String> {
    (words_with_commas(&words.join(" "), true).split(|word| *word == ","))
        .map(|words| words.join(" "))
        .collect()
}

/// The names as one word, where each item is only a name.
fn sql_names(items: &[String]) -> Option<String> {
    (items.iter().all(|item| safe_field(item).is_some())).then(|| items.join(","))
}

fn grouped(command: &str, arguments: &[&str], bucketed: bool) -> Option<(String, Option<String>)> {
    let (functions, by) = clause(arguments, "by");
    let (functions, over) = if command == "chart" {
        clause(functions, "over")
    } else {
        (functions, None)
    };
    let mut functions = if functions.is_empty() {
        match command {
            "count" => vec!["count()".into()],
            "summarize" => Vec::new(),
            _ => return None,
        }
    } else {
        aggregates(functions)?
    };
    let keys = if let Some(over) = over {
        let [key] = over else {
            return None;
        };
        let mut keys = vec![safe_field(key)?];
        if let Some(by) = by {
            let by = field_names(by)?;
            if by.contains(&keys[0]) {
                return None;
            }
            keys.extend(by);
        }
        Some(format!("[{}]", keys.join(", ")))
    } else if let Some(keys) = by {
        if command == "summarize"
            && let Some((span, keys)) = grouped_bin(keys)
        {
            let mut forms = bucket_candidates(span, &keys, functions).into_iter();
            return Some((forms.next()?, forms.next()));
        }
        let mut keys = field_names(keys)?;
        if let Some(time) = keys.iter_mut().find(|field| event_time_name(field)) {
            if !bucketed {
                return None;
            }
            *time = "_bucket";
        }
        Some(format!("[{}]", keys.join(", ")))
    } else {
        None
    };
    let render = |functions: &[String]| match (keys.as_deref(), functions) {
        (None, [one]) => one.clone(),
        (Some(keys), [one]) => format!("groupBy({keys}, function={one}, limit=max)"),
        (Some(keys), functions) => {
            format!(
                "groupBy({keys}, function=[{}], limit=max)",
                functions.join(", ")
            )
        }
        (None, functions) => format!("stats(function=[{}])", functions.join(", ")),
    };
    let plain = render(&functions);
    let alternate = name_bare_count(&mut functions).then(|| render(&functions));
    Some((plain, alternate))
}

fn name_bare_count(functions: &mut [String]) -> bool {
    if let Some(count) = functions.iter_mut().find(|value| *value == "count()") {
        *count = "count(as=count)".into();
        true
    } else {
        false
    }
}

fn grouped_bin<'a>(keys: &[&'a str]) -> Option<(&'a str, Vec<&'a str>)> {
    let mut span = None;
    let mut ordinary = Vec::new();
    for key in keys {
        let key = key.strip_suffix(',').unwrap_or(key);
        if let Some((command, args)) = key.split_once('(')
            && command.eq_ignore_ascii_case("bin")
        {
            let (name, interval) = args.strip_suffix(')')?.split_once(',')?;
            if !["TimeGenerated", "timestamp", "_time"]
                .iter()
                .any(|time| name.trim().eq_ignore_ascii_case(time))
                || span.is_some()
                || !plan::duration(interval.trim())
            {
                return None;
            }
            span = Some(interval.trim());
        } else {
            ordinary.push(key);
        }
    }
    if ordinary.is_empty() {
        return Some((span?, ordinary));
    }
    Some((span?, field_names(&ordinary)?))
}

fn bucket_candidates(span: &str, keys: &[&str], mut functions: Vec<String>) -> Vec<String> {
    let render = |functions: &[String]| {
        let aggregate = if let [one] = functions {
            one.clone()
        } else {
            format!("[{}]", functions.join(", "))
        };
        if keys.is_empty() {
            format!("bucket(span={span}, function={aggregate})")
        } else {
            format!(
                "bucket(span={span}, field=[{}], function={aggregate}, limit=500)",
                keys.join(", ")
            )
        }
    };
    let mut forms = vec![render(&functions)];
    if name_bare_count(&mut functions) {
        forms.push(render(&functions));
    }
    forms
}

fn chart(arguments: &[&str]) -> Option<String> {
    let (parts, by) = clause(arguments, "by");
    let [span, parts @ ..] = parts else {
        return None;
    };
    let span = option(span, "span")?;
    if !plan::duration(span) {
        return None;
    }
    let function = aggregate(parts)?;
    match by {
        None => Some(format!("timeChart(span={span}, function={function})")),
        Some([series]) => Some(format!(
            "timeChart(span={span}, series={}, function={function}, limit=500)",
            safe_field(series)?
        )),
        _ => None,
    }
}

fn top(fields: &[&str], by: Option<&[&str]>, limit: u32) -> Option<String> {
    let fields = field_names(fields)?;
    let keys = by.map(field_names).unwrap_or_else(|| Some(Vec::new()))?;
    if limit == 0
        || keys.iter().any(|key| fields.contains(key))
        || fields.contains(&"_count")
        || keys.contains(&"_count")
    {
        return None;
    }
    let field = if let [field] = fields.as_slice() {
        field.to_string()
    } else {
        format!("[{}]", fields.join(", "))
    };
    let form = format!("top({field}, limit={limit})");
    Some(if keys.is_empty() {
        form
    } else {
        format!("groupBy([{}], function={form}, limit=max)", keys.join(", "))
    })
}

pub(in crate::language) fn rare_phrase(source: &str) -> bool {
    let source = without_comments(source);
    source
        .split_once(char::is_whitespace)
        .is_some_and(|(_, body)| ranking_phrase(&words(body)))
}

fn ranking_phrase(arguments: &[&str]) -> bool {
    let (fields, _) = clause(arguments, "by");
    fields
        .first()
        .is_some_and(|word| option(word, "limit").is_some())
        || ranking_arguments(fields)
            .and_then(|(_, fields)| field_names(fields))
            .is_some()
}

fn ranking_arguments<'a>(words: &'a [&'a str]) -> Option<(u32, &'a [&'a str])> {
    match words {
        [first, fields @ ..] if let Some(limit) = option(first, "limit") => {
            Some((limit.parse().ok()?, fields))
        }
        [first, fields @ ..] if let Ok(limit) = first.parse() => Some((limit, fields)),
        fields => Some((10, fields)),
    }
}

fn rank(
    command: &str,
    fields: &[&str],
    by: Option<&[&str]>,
    limit: u32,
    alternate: bool,
) -> Option<String> {
    let names = field_names(fields)?;
    let group = by.map(field_names).unwrap_or_else(|| Some(Vec::new()))?;
    if group.iter().any(|key| names.contains(key)) {
        return None;
    }
    let count = ["_count", "_frequency", "_valueCount"]
        .into_iter()
        .find(|name| {
            (!alternate || *name != "_count") && !names.contains(name) && !group.contains(name)
        })?;
    let ranked = format!("[{}]", names.join(", "));
    let by_count = if count == "_count" {
        format!("groupBy({ranked}, limit=max)")
    } else {
        format!("groupBy({ranked}, function=count(as={count}), limit=max)")
    };
    let order = if command == "rare" { "asc" } else { "desc" };
    let limit = if limit == 0 {
        "max".into()
    } else {
        limit.to_string()
    };
    let rank = format!("{by_count} | sort({count}, order={order}, limit={limit})");
    Some(if group.is_empty() {
        rank
    } else {
        format!(
            "groupBy([{}], function={{{rank}}}, limit=max)",
            group.join(", ")
        )
    })
}

pub(in crate::language) fn delta_phrase(source: &str) -> bool {
    let Some((_, body)) = source.split_once(char::is_whitespace) else {
        return false;
    };
    delta_arguments(&words(body)).is_some()
}

fn delta_arguments<'a>(arguments: &'a [&'a str]) -> Option<(&'a str, &'a [&'a str])> {
    let [input, rest @ ..] = arguments else {
        return None;
    };
    let input = safe_field(input)?;
    match rest {
        [] => Some((input, rest)),
        [as_word, output, ..]
            if as_word.eq_ignore_ascii_case("as") && safe_field(output).is_some() =>
        {
            Some((input, rest))
        }
        [first, ..] if option(first, "p").is_some() => Some((input, rest)),
        _ => None,
    }
}

fn delta(input: &str, rest: &[&str]) -> Option<String> {
    let (output, options) = match rest {
        [as_word, output, options @ ..] if as_word.eq_ignore_ascii_case("as") => {
            (safe_field(output)?, options)
        }
        options => ("delta", options),
    };
    if output == input {
        return None;
    }
    let distance = match options {
        [] => String::new(),
        [word] => {
            let distance: u32 = option(word, "p")?.parse().ok()?;
            if distance == 0 {
                return None;
            }
            format!(", distance={distance}")
        }
        _ => return None,
    };
    let previous = format!("previous.{input}");
    let previous_read = if bare_field(&previous) {
        previous
    } else {
        format!("getField({})", quote(&previous))
    };
    Some(format!(
        "sort(@timestamp, order=asc, limit=max) | neighbor([{input}], prefix=previous{distance}) | {output} := {input} - {previous_read}"
    ))
}

fn defaults(arguments: &[&str]) -> Option<String> {
    let (value, names) = match arguments {
        [word, names @ ..] if word.contains('=') => (option(word, "value")?, names),
        names => ("0", names),
    };
    let value = if number(value) {
        value.to_owned()
    } else if value.starts_with('"') {
        let (Pattern::Text(text), end) = parser::read_value(value, 0)? else {
            return None;
        };
        if end != value.len() {
            return None;
        }
        quote(&text)
    } else {
        if value.is_empty() || value.contains(['=', '*', '"']) {
            return None;
        }
        quote(value)
    };
    let fields = match names {
        [name] if safe_field(name).is_some() => name.to_string(),
        names => field_list(names)?,
    };
    Some(format!("default(field={fields}, value={value})"))
}

fn stream_count(arguments: &[&str]) -> Option<String> {
    let (function, by) = clause(arguments, "by");
    if !function
        .first()
        .is_some_and(|word| word.eq_ignore_ascii_case("count"))
    {
        return None;
    }
    let form = aggregate(function)?;
    let order = format!("sort(@timestamp, order=asc, limit=max) | accumulate({form})");
    if let Some(keys) = by {
        Some(format!(
            "groupBy({}, function={{{order}}}, limit=max)",
            field_list(keys)?
        ))
    } else {
        Some(order)
    }
}

fn eventstats(function: &[&str], by: Option<&[&str]>, order: Option<&str>) -> Option<String> {
    let functions = aggregates(function)?;
    let keys = match by {
        Some(keys) => Some(field_list(keys)?),
        None => None,
    };
    if let [one] = functions.as_slice() {
        let pipeline = parser::read_query(one)?;
        let [Step::Call(call) | Step::Filter(Filter::Call(call))] = pipeline.steps.as_slice()
        else {
            return None;
        };
        return beside_every_row(call, keys.as_deref(), order);
    }
    let order = order?;
    let mut totals = Vec::new();
    for function in functions {
        let pipeline = parser::read_query(&function)?;
        let [Step::Call(call) | Step::Filter(Filter::Call(call))] = pipeline.steps.as_slice()
        else {
            return None;
        };
        if !matches!(
            call.name.as_str(),
            "count" | "sum" | "avg" | "min" | "max" | "stdDev"
        ) {
            return None;
        }
        let resolved = catalog::resolve(call)?;
        let input = resolved
            .arguments
            .get("field")
            .and_then(|value| value.text());
        let mut call = call.clone();
        if let Some(alias) = resolved.arguments.get("as") {
            if alias.text() == input {
                return None;
            }
        } else {
            let name = if call.name == "count" {
                "count".to_owned()
            } else {
                format!("{}({})", call.name, input?)
            };
            call.args.push(Arg {
                name: Some("as".into()),
                value: Value::String(name),
            });
        }
        totals.push(call.render());
    }
    let list = format!("[{}, sort({}, limit=max)]", totals.join(", "), field(order));
    let form = if let Some(keys) = keys {
        format!("groupBy({keys}, function={list}, limit=max)")
    } else {
        list
    };
    ready(&form).then_some(form)
}

fn regex(command: &str, arguments: &[&str]) -> Option<String> {
    if command == "regex" {
        let [pair] = arguments else {
            return None;
        };
        let (field, pattern) = pair.split_once('=')?;
        let pattern = pattern.strip_prefix('"')?.strip_suffix('"')?;
        return Some(format!(
            "{}=/{}/",
            safe_field(field)?,
            pattern.replace('/', "\\/")
        ));
    }
    let (field, pattern) = match arguments {
        [pattern] => (None, pattern),
        [field, pattern] if option(field, "field").is_some() => (Some(*field), pattern),
        [pattern, field] => (Some(*field), pattern),
        _ => return None,
    };
    pattern.strip_prefix('"')?.strip_suffix('"')?;
    let pattern = pattern.replace("(?P<", "(?<");
    let field = match field {
        Some(field) => safe_field(option(field, "field")?)?,
        None => "@rawstring",
    };
    Some(format!("regex({pattern}, field={field}, strict=false)"))
}

fn parse_capture(arguments: &[&str]) -> Option<String> {
    let [input, pattern, as_word, output] = arguments else {
        return None;
    };
    if !as_word.eq_ignore_ascii_case("as") || !bare_field(output) || output.contains('.') {
        return None;
    }
    let pattern = pattern.strip_prefix('"')?.strip_suffix('"')?;
    let (prefix, suffix) = pattern.split_once('*')?;
    if suffix.contains('*') || pattern.contains('\\') {
        return None;
    }
    let regex = quote(&format!(
        "{}(?<{output}>.*){}",
        regex_literal_text(prefix),
        regex_literal_text(suffix)
    ));
    Some(format!(
        "regex({regex}, field={}, strict=false)",
        safe_field(input)?
    ))
}

fn session(arguments: &[&str]) -> Option<&'static str> {
    let at = arguments.iter().position(|word| word.contains('='))?;
    field_names(&arguments[..at])?;
    let options = &arguments[at..];
    if options.iter().any(|word| {
        option(word, "startswith")
            .or_else(|| option(word, "endswith"))
            .is_some()
    }) {
        Some(
            "Use session() to group events by time gap. Apply start and end predicates separately.",
        )
    } else if options.iter().any(|word| option(word, "maxspan").is_some()) {
        Some(
            "Use session() to limit the gap between events. A maximum total span is a different constraint.",
        )
    } else if options
        .iter()
        .any(|word| option(word, "maxpause").is_some())
    {
        Some(
            "Use session() to group events by time gap. Choose the keys and which event fields to keep.",
        )
    } else {
        None
    }
}

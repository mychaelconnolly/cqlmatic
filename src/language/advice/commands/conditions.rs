use super::*;

pub(super) fn has_time_operand(source: &str) -> bool {
    any_operand(source, |name, tail| {
        event_time_name(name)
            || tail.trim_start().starts_with('(')
                && ["now", "ago"]
                    .iter()
                    .any(|call| name.eq_ignore_ascii_case(call))
    })
}

pub(super) fn mentions_any(source: &str, names: &BTreeSet<String>) -> bool {
    any_operand(source, |name, _| names.contains(name))
        || names.iter().any(|name| source.contains(&quote(name)))
}

pub(super) fn mentions_location_column(source: &str) -> bool {
    const NAMES: &[&str] = &[
        "City",
        "Country",
        "Region",
        "lat",
        "lon",
        "MetroCode",
        "Timezone",
        "Continent",
    ];
    any_operand(source, |name, _| NAMES.contains(&name))
        || [
            "\"City\"",
            "\"Country\"",
            "\"Region\"",
            "\"lat\"",
            "\"lon\"",
        ]
        .iter()
        .any(|name| source.contains(name))
}

fn any_operand(source: &str, test: impl Fn(&str, &str) -> bool) -> bool {
    let (mut quoted, mut escaped) = (false, false);
    let mut start = 0;
    for (index, ch) in source.char_indices().chain([(source.len(), ' ')]) {
        if quoted || !(ch.is_ascii_alphanumeric() || ch == '_' || ch == '.') {
            if !quoted && test(&source[start..index], &source[index..]) {
                return true;
            }
            start = index + ch.len_utf8();
        }
        if ch == '"' && !escaped {
            quoted = !quoted;
        }
        escaped = quoted && ch == '\\' && !escaped;
    }
    false
}

pub(super) fn comparison(command: &str, body: &str) -> Option<String> {
    if command == "where" {
        return where_condition(body, false, 0).map(|condition| condition.form);
    }
    if has_time_operand(body) {
        return None;
    }
    let normalized;
    let body = if command == "search"
        && let Some((name, "<>", value)) = comparison_parts(body)
    {
        normalized = format!("{}!={value}", field(&name));
        &normalized
    } else {
        body
    };
    let query = parser::read_query(body)?;
    let [Step::Filter(filter)] = query.steps.as_slice() else {
        return None;
    };
    filter_shape(filter).then(|| {
        if command == "search" {
            search_inequality(filter).unwrap_or_else(|| body.to_owned())
        } else {
            body.to_owned()
        }
    })
}

pub(super) fn where_filter(body: &str) -> Option<String> {
    if body.len() > LONGEST || has_time_operand(body) {
        return None;
    }
    fn native(filter: &Filter) -> bool {
        match filter {
            Filter::Compare { op, value, .. } if matches!(op.as_str(), "<" | ">" | "<=" | ">=") => {
                matches!(value, Pattern::Text(text) if number(text))
            }
            Filter::And(filters) | Filter::Or(filters) => filters.iter().all(native),
            Filter::Not(inner) => native(inner),
            _ => filter_shape(filter),
        }
    }
    let (source, query) = parser::read_where_filter(body)?;
    let [Step::Filter(filter)] = query.steps.as_slice() else {
        return None;
    };
    let tokens = words(&source);
    let has = |keyword| {
        tokens
            .iter()
            .any(|token| token.eq_ignore_ascii_case(keyword))
    };
    if !native(filter) || has("and") && has("or") {
        return None;
    }
    if let Filter::And(terms) = filter
        && !has("and")
        && !has("or")
        && terms.iter().any(|term| matches!(term, Filter::Compare { op, .. } if matches!(op.as_str(), "<" | ">" | "<=" | ">=")))
    {
        return None;
    }
    if let Filter::Compare { .. } = filter
        && let Some((name, op @ ("=" | "!="), value)) = comparison_parts(&source)
    {
        return Some(format!("{}{op}{value}", field(&name)));
    }
    Some(
        if matches!(filter, Filter::Or(_)) && !source.starts_with('(') {
            format!("({source})")
        } else {
            source
        },
    )
}

struct Condition {
    form: String,
    staged: bool,
}

impl Condition {
    fn filter(form: String) -> Self {
        Self {
            form,
            staged: false,
        }
    }

    fn stage(form: String) -> Self {
        Self { form, staged: true }
    }
}

fn where_condition(body: &str, nested: bool, depth: usize) -> Option<Condition> {
    if depth >= crate::contracts::MAX_DEPTH {
        return None;
    }
    let tokens = words(body);
    if let [group] = tokens.as_slice()
        && group.starts_with('(')
        && let Some(inner) = group.strip_suffix(')')
        && let Some(condition) = where_condition(&inner[1..], false, depth + 1)
    {
        return Some(if condition.staged {
            condition
        } else {
            Condition::filter(format!("({})", condition.form))
        });
    }
    for operator in ["or", "and"] {
        if tokens
            .iter()
            .any(|token| token.eq_ignore_ascii_case(operator))
        {
            let conditions: Vec<_> = tokens
                .split(|token| token.eq_ignore_ascii_case(operator))
                .map(|part| where_condition(&part.join(" "), true, depth + 1))
                .collect::<Option<_>>()?;
            let staged = conditions.iter().any(|condition| condition.staged);
            if staged && operator == "or" {
                return None;
            }
            let forms: Vec<_> = conditions
                .into_iter()
                .map(|condition| condition.form)
                .collect();
            if staged {
                return Some(Condition::stage(forms.join(" | ")));
            }
            let form = forms.join(if operator == "or" { " or " } else { " and " });
            return Some(Condition::filter(if nested {
                format!("({form})")
            } else {
                form
            }));
        }
    }
    where_term(body)
}

fn where_term(body: &str) -> Option<Condition> {
    let body = body.trim();
    if let Some(form) = relative_event_time(body) {
        return Some(Condition::stage(form));
    }
    if has_time_operand(body) {
        return None;
    }
    if let Some(written) = negated(body) {
        if let Some(form) = text_predicate_call(written) {
            return super::super::filter_scope::negate_filter(&form).map(Condition::filter);
        }
        if let Some((name, argument)) = written.split_once('(')
            && name.trim().eq_ignore_ascii_case("isnull")
        {
            let field = safe_field(argument.strip_suffix(')')?.trim())?;
            return Some(Condition::filter(format!("{field}=*")));
        }
        let (name, sign, rhs) = comparison_parts(written)?;
        let inverse = match sign {
            "=" | "==" => "!=",
            "!=" | "<>" => "==",
            ">" => "<=",
            ">=" => "<",
            "<" => ">=",
            "<=" => ">",
            _ => return None,
        };
        return where_term(&format!("{} {inverse} {rhs}", field(&name)));
    }
    if let Some(form) = text_predicate_call(body) {
        return Some(Condition::filter(form));
    }
    if let Some(condition) = predicate_call(body) {
        return Some(condition);
    }
    if let Some(form) = calculated_comparison(body) {
        return Some(Condition::stage(form));
    }
    if let Some((name, end)) = parser::read_name(body, 0) {
        let rest = body[end..].trim_start();
        if let Some(form) = word_comparison(&name, rest) {
            return Some(form);
        }
    }
    let cql = if let Some((name, sign, rhs)) = comparison_parts(body) {
        let lhs = field(&name);
        let (value, end) = parser::read_expression(rhs, 0, 0)?;
        if end != rhs.len() {
            return None;
        }
        if sign == "=~" {
            let Value::String(text) = value else {
                return None;
            };
            return Some(Condition::filter(format!(
                "{lhs}=/{}/i",
                plan::regex_literal(&text)
            )));
        }
        if matches!(sign, "=" | "==")
            && let Value::String(text) = &value
            && !text.contains(['*', '/', '\\'])
        {
            return Some(Condition::filter(format!("{lhs}={}", quote(text))));
        }
        if number(rhs) && matches!(sign, ">" | "<" | ">=" | "<=") {
            return Some(Condition::filter(body.into()));
        }
        let sign = match sign {
            "=" => "==",
            "<>" => "!=",
            _ => sign,
        };
        format!("test({} {sign} {rhs})", field_operand(&name))
    } else {
        format!("test({body})")
    };
    let query = parser::read_query(&cql)?;
    match query.steps.as_slice() {
        [Step::Filter(Filter::Call(call)) | Step::Call(call)]
            if call.name == "test"
                && matches!(call.args.as_slice(), [Arg { name: None, value: Value::Binary { op, .. } }]
                if matches!(op.as_str(), "==" | "!=" | ">" | "<" | ">=" | "<=")) =>
        {
            name_durations(&call.args[0].value, cql).map(Condition::stage)
        }
        _ => None,
    }
}

/// An expression reads `5s` as a field. Puts it into `duration()` in the written form.
fn name_durations(value: &Value, form: String) -> Option<String> {
    match value {
        Value::Binary { left, right, .. } => name_durations(right, name_durations(left, form)?),
        Value::Word(text) if is_duration(value) => (form.matches(text.as_str()).count() == 1)
            .then(|| form.replace(text.as_str(), &format!("duration({})", quote(text)))),
        _ => Some(form),
    }
}

fn comparison_parts(body: &str) -> Option<(String, &'static str, &str)> {
    let (name, end) = parser::read_name(body, 0)?;
    let (op, value) = comparison_rhs(body[end..].trim_start())?;
    Some((name, op, value))
}

fn comparison_rhs(rest: &str) -> Option<(&'static str, &str)> {
    ["==", "!=", "<>", ">=", "<=", "=~", "=", "<", ">"]
        .into_iter()
        .find_map(|op| {
            let value = rest.strip_prefix(op)?.trim_start();
            (!value.is_empty()).then_some((op, value))
        })
}

fn negated(source: &str) -> Option<&str> {
    let argument = source.get(3..)?;
    if !source[..3].eq_ignore_ascii_case("not")
        || !argument.starts_with(|ch: char| ch.is_whitespace() || ch == '(')
    {
        return None;
    }
    let argument = argument.trim();
    Some(
        argument
            .strip_prefix('(')
            .and_then(|argument| argument.strip_suffix(')'))
            .unwrap_or(argument)
            .trim(),
    )
}

fn relative_event_time(body: &str) -> Option<String> {
    let (name, op, rhs) = comparison_parts(body)?;
    if !event_time_name(&name)
        || name.eq_ignore_ascii_case("_time")
        || !matches!(op, "<" | "<=" | ">" | ">=" | "=" | "==")
    {
        return None;
    }
    let (Value::Call(call), end) = parser::read_expression(rhs, 0, 0)? else {
        return None;
    };
    if end != rhs.len() || !call.name.eq_ignore_ascii_case("ago") {
        return None;
    }
    let [Arg { name: None, value }] = call.args.as_slice() else {
        return None;
    };
    let milliseconds = plan::duration_millis(value.text()?)?;
    let op = if op == "=" { "==" } else { op };
    Some(format!("test(@timestamp {op} now() - {milliseconds})"))
}

fn calculated_comparison(body: &str) -> Option<String> {
    let (name, arguments) = body.split_once('(')?;
    let name = name.trim().to_ascii_lowercase();
    let function = match name.as_str() {
        "len" | "strlen" => "length",
        "mvcount" => "array:length",
        _ => return None,
    };
    let (field, tail) = arguments.split_once(')')?;
    let field = safe_field(field.trim())?;
    let (op, value) = comparison_rhs(tail.trim_start())?;
    let op = match op {
        "=" => "==",
        "<>" => "!=",
        "=~" => return None,
        _ => op,
    };
    let input = if function == "array:length" {
        quote(&format!("{field}[]"))
    } else {
        field.to_owned()
    };
    number(value).then(|| format!("test({function}({input}) {op} {value})"))
}

pub(super) fn quoted_value(source: &str) -> Option<String> {
    let (Value::String(value), end) = parser::read_expression(source, 0, 0)? else {
        return None;
    };
    (end == source.len()).then_some(value)
}

fn text_predicate_call(body: &str) -> Option<String> {
    let (name, rest) = body.split_once('(')?;
    let (receiver, op) = name
        .trim()
        .rsplit_once('.')
        .map_or((None, name.trim()), |(receiver, op)| (Some(receiver), op));
    if !super::super::filter_scope::text_predicate(op) {
        return None;
    }
    let arguments = parts(rest.strip_suffix(')')?);
    let (input, text) = match (receiver, arguments.as_slice()) {
        (Some(input), [text]) => (input, *text),
        (None, [input, text]) => (*input, *text),
        _ => return None,
    };
    super::super::filter_scope::text_operator(
        safe_field(input)?,
        &op.to_ascii_lowercase(),
        &quoted_value(text)?,
        false,
    )
}

fn predicate_call(body: &str) -> Option<Condition> {
    let (name, rest) = body.split_once('(')?;
    let name = name.trim().to_ascii_lowercase();
    let arguments = rest.strip_suffix(')')?.trim();
    if matches!(name.as_str(), "like" | "match") {
        let [field, pattern] = parts(arguments).try_into().ok()?;
        let field = safe_field(field)?;
        let pattern = quoted_value(pattern)?;
        if name == "match" {
            return Some(Condition::filter(format!(
                "{field}=/{}/",
                escape_regex_delimiter(&pattern)
            )));
        }
        return (!pattern.contains(['_', '*', '?', '\\']))
            .then(|| Condition::filter(format!("{field}={}", quote(&pattern.replace('%', "*")))));
    }
    if name == "cidrmatch" {
        let [subnet, input] = parts(arguments).try_into().ok()?;
        let subnet = quoted_value(subnet)?;
        return Some(Condition::stage(format!(
            "cidr({}, subnet={})",
            safe_field(input)?,
            quote(&subnet)
        )));
    }
    let field = safe_field(arguments)?;
    let form = match name.as_str() {
        "isnotnull" => Some(format!("{field}=*")),
        "isnull" => Some(format!("{field}!=*")),
        "isnotempty" => Some(format!("({field}=* {field}!=\"\")")),
        "isempty" => Some(format!("not ({field}=* {field}!=\"\")")),
        _ => None,
    }?;
    Some(Condition::filter(form))
}

fn word_comparison(name: &str, tail: &str) -> Option<Condition> {
    let end = tail.find(|ch: char| ch.is_whitespace() || ch == '(')?;
    let (op, right) = tail.split_at(end);
    let right = right.trim_start();
    let op = op.to_ascii_lowercase();
    if op == "in" {
        let values = list_values(right.strip_prefix('(')?.strip_suffix(')')?)?;
        return Some(Condition::stage(format!(
            "in({}, values={})",
            field(name),
            Value::Array(values).render()
        )));
    }
    if op == "between" {
        let (low, high) = right
            .strip_prefix('(')?
            .strip_suffix(')')?
            .split_once("..")?;
        let (low, high) = (low.trim(), high.trim());
        let name = field(name);
        return (number(low) && number(high))
            .then(|| Condition::filter(format!("({name}>={low} {name}<={high})")));
    }
    let value = quoted_value(right)?;
    let name = field(name);
    let form = match op.as_str() {
        "has" if value.chars().all(|ch| ch.is_alphanumeric() || ch == '_') && !value.is_empty() => {
            format!(r"{name}=/\b{}\b/i", escape_regex_delimiter(&value))
        }
        _ => {
            let negated = op.starts_with('!');
            crate::language::advice::filter_scope::text_operator(
                &name,
                op.trim_start_matches('!'),
                &value,
                negated,
            )?
        }
    };
    Some(Condition::filter(form))
}

/// The filter for a condition with operator words such as `contains`. A comparison with a bare word
/// has two readings, so it has no form here.
pub(super) fn word_condition(body: &str) -> Option<String> {
    let form = where_condition(body, false, 0)?.form;
    (!form.contains("test(")).then_some(form)
}

/// The filter for `field like "%text%"`.
pub(super) fn percent_like(body: &str) -> Option<String> {
    let query = parser::read_query(body)?;
    match query.steps.as_slice() {
        [
            Step::Filter(Filter::Compare {
                field: name,
                op,
                value: Pattern::Text(text),
                ..
            }),
        ] if op == "like"
            && text.contains('%')
            && !text.contains(['*', '_'])
            && !parser::literal_percent(text) =>
        {
            Some(parser::percent_form(&field(name), text))
        }
        _ => None,
    }
}

/// The rest of a `search` step that contains text to find.
pub(super) fn search_terms(body: &str) -> Option<String> {
    fn any_text(filter: &Filter) -> bool {
        match filter {
            Filter::Text(_) => true,
            Filter::And(terms) | Filter::Or(terms) => terms.iter().any(any_text),
            Filter::Not(inner) => any_text(inner),
            _ => false,
        }
    }
    fn terms_only(filter: &Filter) -> bool {
        match filter {
            Filter::Text(_) => true,
            Filter::And(terms) | Filter::Or(terms) => terms.iter().all(terms_only),
            Filter::Not(inner) => terms_only(inner),
            _ => filter_shape(filter),
        }
    }
    if has_time_operand(body) {
        return None;
    }
    let query = parser::read_query(body)?;
    let [Step::Filter(filter)] = query.steps.as_slice() else {
        return None;
    };
    (any_text(filter) && terms_only(filter))
        .then(|| search_inequality(filter).unwrap_or_else(|| body.to_owned()))
}

pub(super) fn single_search_text(body: &str) -> Option<String> {
    let mut terms = Vec::new();
    for word in words(body) {
        if word.starts_with('"') {
            let (Value::String(text), end) = parser::read_expression(word, 0, 0)? else {
                return None;
            };
            if end != word.len() {
                return None;
            }
            terms.push(quote(&text));
        } else {
            let word = safe_field(word)?;
            if ["and", "or", "not"]
                .iter()
                .any(|op| word.eq_ignore_ascii_case(op))
            {
                return None;
            }
            terms.push(quote(word));
        }
    }
    (!terms.is_empty()).then(|| terms.join(" "))
}

fn filter_shape(filter: &Filter) -> bool {
    match filter {
        Filter::Compare { value, .. } => matches!(value, Pattern::Text(_) | Pattern::Regex { .. }),
        Filter::And(filters) | Filter::Or(filters) => filters.iter().all(filter_shape),
        Filter::Not(inner) => filter_shape(inner),
        _ => false,
    }
}

fn search_inequality(filter: &Filter) -> Option<String> {
    match filter {
        Filter::Compare {
            field: name,
            op,
            value,
            ..
        } if op == "!=" => {
            let name = field(name);
            let value = match value {
                Pattern::Text(value) if number(value) => value.clone(),
                value => value.render(),
            };
            Some(format!("{name}=* {name}!={value}"))
        }
        Filter::And(filters) | Filter::Or(filters) => {
            let forms: Vec<_> = filters.iter().map(search_inequality).collect();
            if forms.iter().all(Option::is_none) {
                return None;
            }
            let operator = if matches!(filter, Filter::And(_)) {
                " and "
            } else {
                " or "
            };
            let forms: Vec<_> = filters
                .iter()
                .zip(forms)
                .map(|(filter, form)| {
                    form.map_or_else(|| filter.render(), |form| format!("({form})"))
                })
                .collect();
            Some(forms.join(operator))
        }
        Filter::Not(inner) => search_inequality(inner).map(|form| format!("not ({form})")),
        _ => None,
    }
}

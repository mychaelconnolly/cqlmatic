use super::*;

pub(super) fn rename_fields(body: &str) -> Option<String> {
    let words = words_with_commas(body, true);
    let mut rest = words.as_slice();
    let mut pairs = Vec::new();
    while let [input, as_word, output, tail @ ..] = rest {
        if !as_word.eq_ignore_ascii_case("as") {
            return None;
        }
        let input = alias_name(input)?;
        pairs.push((time_field(&input).to_owned(), alias_name(output)?));
        rest = next_columns(tail)?;
    }
    if !rest.is_empty() {
        return None;
    }
    renames(&pairs)
}

pub(super) fn project(command: &str, body: &str) -> Option<String> {
    let tokens = words_with_commas(body, true);
    let mut rest = tokens.as_slice();
    let mut pairs = Vec::new();
    let mut names = Vec::new();
    while let [item, others @ ..] = rest {
        if let [equals, input, tail @ ..] = others
            && *equals == "="
        {
            let output = alias_name(item)?;
            pairs.push((alias_name(input)?, output.clone()));
            names.push(output);
            rest = next_columns(tail)?;
        } else if let Some((output, input)) = item.split_once('=')
            && let Some(output) = alias_name(output)
        {
            pairs.push((alias_name(input)?, output.clone()));
            names.push(output);
            rest = next_columns(others)?;
        } else {
            if command == "project-rename" {
                return None;
            }
            names.push(alias_name(item)?);
            rest = next_columns(others)?;
        }
    }
    if names.is_empty() || names.iter().collect::<BTreeSet<_>>().len() != names.len() {
        return None;
    }
    if command == "project-rename" {
        return renames(&pairs);
    }
    let names = names.iter().map(|name| field(name)).collect::<Vec<_>>();
    let select = format!("select([{}])", names.join(", "));
    if pairs.is_empty() {
        Some(select)
    } else {
        Some(format!("{} | {select}", renames(&pairs)?))
    }
}

fn next_columns<'a, 'b>(tail: &'b [&'a str]) -> Option<&'b [&'a str]> {
    match tail {
        [",", rest @ ..] if !rest.is_empty() => Some(rest),
        [","] => None,
        rest => Some(rest),
    }
}

fn renames(pairs: &[(String, String)]) -> Option<String> {
    let mut inputs = BTreeSet::new();
    let mut outputs = BTreeSet::new();
    for (input, output) in pairs {
        if !inputs.insert(input) || !outputs.insert(output) {
            return None;
        }
    }
    if !inputs.is_disjoint(&outputs) {
        return None;
    }
    match pairs {
        [] => None,
        [(input, output)] => Some(format!(
            "rename(field={}, as={})",
            field(input),
            field(output)
        )),
        pairs => {
            let names: Vec<_> = pairs
                .iter()
                .map(|(input, output)| format!("[{}, {}]", field(input), field(output)))
                .collect();
            Some(format!("rename([{}])", names.join(", ")))
        }
    }
}

pub(super) fn top_metric(arguments: &[&str]) -> Option<String> {
    let [count, by, name, rest @ ..] = arguments else {
        return None;
    };
    if !by.eq_ignore_ascii_case("by") {
        return None;
    }
    let count: u32 = count.parse().ok()?;
    let order = match rest {
        [] => "desc",
        [word] if word.eq_ignore_ascii_case("asc") => "asc",
        [word] if word.eq_ignore_ascii_case("desc") => "desc",
        _ => return None,
    };
    Some(format!(
        "sort({}, order={order}, limit={count})",
        field(&alias_name(name)?)
    ))
}

pub(super) fn sort(
    command: &str,
    source: &str,
    bucketed: bool,
    previous_aggregate: Option<&str>,
    implicit_limit: &str,
) -> Option<String> {
    let arguments = words_with_commas(source, true);
    let begins_with_by = arguments
        .first()
        .is_some_and(|word| word.eq_ignore_ascii_case("by"));
    let (mut rest, mut default, mut limit) = match arguments.as_slice() {
        [by, tail @ ..] if by.eq_ignore_ascii_case("by") => (tail, "desc", "max".to_owned()),
        tail if command == "order" => (tail, "desc", "max".to_owned()),
        tail => (tail, "asc", implicit_limit.to_owned()),
    };
    if command == "sort"
        && let [count, tail @ ..] = rest
        && let Ok(count) = count.parse::<u32>()
    {
        limit = if count == 0 {
            "max".into()
        } else {
            count.to_string()
        };
        rest = tail;
    }
    if !begins_with_by
        && let [keys @ .., order] = rest
        && keys.contains(&",")
        && keys
            .iter()
            .all(|key| !(key.starts_with(['+', '-']) || direction(key).is_some()))
        && let Some(order) = direction(order)
    {
        default = order;
        rest = keys;
    }
    let mut keys = Vec::new();
    let mut orders = Vec::new();
    let mut seen = BTreeSet::new();
    while let [key, tail @ ..] = rest {
        let (key, signed, tail) = sort_key(key, tail)?;
        let (order, tail) = if let [word, rest @ ..] = tail
            && signed.is_none()
            && let Some(order) = direction(word)
        {
            (order, rest)
        } else {
            (signed.unwrap_or(default), tail)
        };
        let key = if command == "order by" {
            field(safe_field(key)?)
        } else {
            let key =
                alias_name(key).or_else(|| default_aggregate_field(previous_aggregate?, key))?;
            field(projected_time(&key, bucketed))
        };
        if !seen.insert(key.clone()) {
            return None;
        }
        keys.push(key);
        orders.push(order);
        rest = next_columns(tail)?;
    }
    let first = *orders.first()?;
    let order = if orders.iter().all(|order| *order == first) {
        first.into()
    } else {
        format!("[{}]", orders.join(", "))
    };
    let keys = if keys.len() == 1 {
        keys.pop()?
    } else {
        format!("[{}]", keys.join(", "))
    };
    Some(format!("sort({keys}, order={order}, limit={limit})"))
}

fn direction(word: &str) -> Option<&'static str> {
    ["asc", "desc"]
        .into_iter()
        .find(|direction| word.eq_ignore_ascii_case(direction))
}

fn sort_key<'a, 'b>(
    key: &'a str,
    tail: &'b [&'a str],
) -> Option<(&'a str, Option<&'static str>, &'b [&'a str])> {
    let (name, order) = if let Some(name) = key.strip_prefix('-') {
        (name, Some("desc"))
    } else if let Some(name) = key.strip_prefix('+') {
        (name, Some("asc"))
    } else {
        (key, None)
    };
    if name.is_empty() {
        let [name, tail @ ..] = tail else {
            return None;
        };
        return Some((name, order, tail));
    }
    Some((name, order, tail))
}

fn default_aggregate_field(previous: &str, key: &str) -> Option<String> {
    let (_, body) = command_parts(previous);
    let args = words(body);
    let (functions, _) = clause(&args, "by");
    let form = aggregate(&[key])?;
    if !aggregates(functions)?.contains(&form) {
        return None;
    }
    let pipeline = parser::read_query(&form)?;
    let [Step::Call(call) | Step::Filter(Filter::Call(call))] = pipeline.steps.as_slice() else {
        return None;
    };
    let (outputs, _) = catalog::aggregate_outputs(call)?;
    (outputs.len() == 1)
        .then(|| outputs.into_iter().next())
        .flatten()
}

pub(super) fn lookup(arguments: &[&str]) -> Option<String> {
    let [file, column, rest @ ..] = arguments else {
        return None;
    };
    if !file.ends_with(".csv")
        || !file
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
    {
        return None;
    }
    let (input, rest) = match rest {
        [as_word, input, rest @ ..] if as_word.eq_ignore_ascii_case("as") => (*input, rest),
        _ => (*column, rest),
    };
    let [output, names @ ..] = rest else {
        return None;
    };
    if !output.eq_ignore_ascii_case("OUTPUT") {
        return None;
    }
    Some(format!(
        "match(file={}, field={}, column={}, include={}, strict=false)",
        quote(file),
        safe_field(input)?,
        safe_field(column)?,
        field_list(names)?
    ))
}

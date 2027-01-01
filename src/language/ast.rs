use crate::contracts::Span;

pub(super) const LINK_ORDER: &str = "Keep filters and other query logic before the links.";
pub(super) const AGGREGATION_LINK_ORDER: &str = "Only an aggregate can follow the links of an aggregation query. Put filters and other query logic before the links.";
pub(super) const LINK_PLACEMENT: &str = "Link operators belong inside named correlation branches.";

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Word(String),
    String(String),
    ArrayPath {
        name: String,
        spelling: String,
    },
    Number(String),
    Bool(bool),
    Array(Vec<Value>),
    Call(Call),
    Query {
        label: Option<String>,
        pipeline: Pipeline,
        attributes: Vec<Arg>,
    },
    Binary {
        left: Box<Value>,
        op: String,
        right: Box<Value>,
        range: Option<std::ops::Range<usize>>,
    },
    Unary {
        op: String,
        value: Box<Value>,
    },
    Parameter(Parameter),
}
#[derive(Debug, Clone, PartialEq)]
pub struct Parameter {
    pub name: String,
    pub default: Option<String>,
}
#[derive(Debug, Clone, PartialEq)]
pub struct Arg {
    pub name: Option<String>,
    pub value: Value,
}
#[derive(Debug, Clone, PartialEq)]
pub struct Call {
    pub name: String,
    pub args: Vec<Arg>,
    pub start: usize,
    pub end: usize,
    pub field_binding: Option<usize>,
    pub(crate) plain_fields: Option<Box<PlainFields>>,
}
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PlainFields {
    pub items: Vec<PlainField>,
    pub named_count: usize,
}
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum PlainField {
    Bare(std::ops::Range<usize>),
    Quoted(std::ops::Range<usize>),
    Other,
}
#[derive(Debug, Clone, PartialEq)]
pub enum Filter {
    Compare {
        field: String,
        op: String,
        value: Pattern,
        /// A runtime parameter supplied part of this value, even if it has a default.
        parameterized: bool,
    },
    And(Vec<Filter>),
    Or(Vec<Filter>),
    Not(Box<Filter>),
    Call(Call),
    Text(Pattern),
    Bool(bool),
}
#[derive(Debug, Clone, PartialEq)]
pub enum Pattern {
    Any,
    Text(String),
    Regex { pattern: String, flags: String },
    Parameter(String),
    Predicate { call: Call, negated: bool },
}
#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    Filter(Filter),
    Call(Call),
    Assign {
        field: String,
        value: Value,
    },
    Case(Vec<Pipeline>),
    Match {
        field: String,
        arms: Vec<(Pattern, Pipeline)>,
    },
    Link {
        field: String,
        target: String,
    },
}
#[derive(Debug, Clone, Default)]
pub struct Pipeline {
    pub steps: Vec<Step>,
    pub advisories: Vec<(usize, Advisory)>,
    pub step_ranges: Vec<std::ops::Range<usize>>,
}

impl PartialEq for Pipeline {
    fn eq(&self, other: &Self) -> bool {
        self.steps == other.steps && self.advisories == other.advisories
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Advisory {
    pub code: &'static str,
    pub message: String,
    pub informational: bool,
    pub(crate) compared_pattern: Option<(String, String)>,
    pub range: Option<std::ops::Range<usize>>,
}

/// Name a character that must be escaped or removed before it appears in query text.
/// All of them are at or below U+FFFF; the language accepts everything above.
pub fn unreadable_character(c: char) -> Option<&'static str> {
    Some(match c {
        '\0' => "null character",
        '\x0b' => "vertical tab",
        '\x7f' => "delete",
        '\u{85}' => "next line",
        '\u{1}'..='\u{8}' | '\u{e}'..='\u{1f}' | '\u{80}'..='\u{9f}' => "control character",
        '\u{a0}' => "no-break space",
        '\u{ad}' => "soft hyphen",
        '\u{600}'..='\u{605}' | '\u{6dd}' | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' => {
            "formatting character"
        }
        '\u{61c}' => "Arabic letter mark",
        '\u{1680}' => "Ogham space mark",
        '\u{180e}' => "Mongolian vowel separator",
        '\u{2000}' => "en quad",
        '\u{2001}' => "em quad",
        '\u{2002}' => "en space",
        '\u{2003}' => "em space",
        '\u{2004}' => "three-per-em space",
        '\u{2005}' => "four-per-em space",
        '\u{2006}' => "six-per-em space",
        '\u{2007}' => "figure space",
        '\u{2008}' => "punctuation space",
        '\u{2009}' => "thin space",
        '\u{200a}' => "hair space",
        '\u{200b}' => "zero-width space",
        '\u{200c}' => "zero-width non-joiner",
        '\u{200d}' => "zero-width joiner",
        '\u{200e}' => "left-to-right mark",
        '\u{200f}' => "right-to-left mark",
        '\u{2028}' => "line separator",
        '\u{2029}' => "paragraph separator",
        '\u{202a}' => "left-to-right embedding",
        '\u{202b}' => "right-to-left embedding",
        '\u{202c}' => "pop directional formatting",
        '\u{202d}' => "left-to-right override",
        '\u{202e}' => "right-to-left override",
        '\u{202f}' => "narrow no-break space",
        '\u{205f}' => "medium mathematical space",
        '\u{2060}' => "word joiner",
        '\u{2061}' => "function application",
        '\u{2062}' => "invisible times",
        '\u{2063}' => "invisible separator",
        '\u{2064}' => "invisible plus",
        '\u{2066}' => "left-to-right isolate",
        '\u{2067}' => "right-to-left isolate",
        '\u{2068}' => "first strong isolate",
        '\u{2069}' => "pop directional isolate",
        '\u{206a}'..='\u{206f}' => "directional formatting character",
        '\u{3000}' => "ideographic space",
        '\u{feff}' => "zero-width no-break space",
        '\u{fff9}'..='\u{fffb}' => "interlinear annotation character",
        '\u{e000}'..='\u{f8ff}' => "private-use character",
        _ => return None,
    })
}

/// Append a character of text, as the escape that strings and regexes share if a query cannot hold it.
/// Control characters are never written as `\t` or `\n`, which look like a path after a backslash.
pub(super) fn push_text(out: &mut String, c: char) {
    if needs_escape(c) {
        out.push_str(&format!(r"\u{:04X}", c as u32));
    } else {
        out.push(c);
    }
}
pub(super) fn needs_escape(c: char) -> bool {
    c.is_control() || unreadable_character(c).is_some()
}
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        if matches!(c, '"' | '\\') {
            out.push('\\');
        }
        push_text(&mut out, c);
    }
    out.push('"');
    out
}
/// A field name in a sentence: in single quotes, or as a query takes it when that needs double quotes.
pub(crate) fn named_field(name: &str) -> String {
    match field(name) {
        plain if plain == name => format!("'{name}'"),
        quoted => quoted,
    }
}
/// `text` with those escapes and without quotes, for names inside a longer message.
pub fn visible(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        push_text(&mut out, c);
    }
    out
}
pub(super) fn parameter_name_char(c: char) -> bool {
    if c.is_ascii() {
        c.is_ascii_alphanumeric() || "#%&*+-./:@\\^_~".contains(c)
    } else {
        unreadable_character(c).is_none() && !"«»“”„‟".contains(c)
    }
}

pub(super) fn parameter_name(name: &str) -> String {
    if !name.is_empty()
        && !name.starts_with('/')
        && !name.ends_with("//")
        && name.chars().all(parameter_name_char)
    {
        name.to_owned()
    } else {
        quote(name)
    }
}
pub fn escape_regex_delimiter(pattern: &str) -> String {
    let mut out = String::new();
    let mut escaped = false;
    for ch in pattern.chars() {
        if ch == '/' && !escaped {
            out.push('\\');
        }
        if escaped && needs_escape(ch) {
            // The backslash before the character already starts the escape.
            out.pop();
        }
        push_text(&mut out, ch);
        escaped = ch == '\\' && !escaped;
    }
    out
}
// Read the decimal spelling exactly, since floating point can round away a fraction.
fn parse_integer<T: std::str::FromStr>(text: &str) -> Option<T> {
    if !text.contains(['.', 'e', 'E']) {
        return text.parse().ok();
    }
    let (sign, text) = if text.starts_with(['-', '+']) {
        text.split_at(1)
    } else {
        ("", text)
    };
    let (mantissa, exponent) = text.split_once(['e', 'E']).unwrap_or((text, "0"));
    let exponent: i64 = exponent.parse().ok()?;
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{whole}{fraction}");
    if digits.is_empty() || !digits.bytes().all(|digit| digit.is_ascii_digit()) {
        return None;
    }
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() {
        return format!("{sign}0").parse().ok();
    }
    let scale = exponent.checked_sub(fraction.len().try_into().ok()?)?;
    if scale >= 0 {
        let zeros: usize = scale.try_into().ok()?;
        if digits.len().checked_add(zeros)? > 20 {
            return None;
        }
        format!("{sign}{digits}{}", "0".repeat(zeros)).parse().ok()
    } else {
        let zeros: usize = scale.checked_neg()?.try_into().ok()?;
        let boundary = digits.len().checked_sub(zeros)?;
        if !digits[boundary..].bytes().all(|digit| digit == b'0') {
            return None;
        }
        format!("{sign}{}", &digits[..boundary]).parse().ok()
    }
}

pub fn bare_field(s: &str) -> bool {
    if matches!(s, "true" | "false") {
        return false;
    }
    let mut chars = s.chars().peekable();
    if chars.peek().is_some_and(|c| matches!(c, '@' | '#')) {
        chars.next();
    }
    if !chars.next().is_some_and(|c| c.is_alphabetic() || c == '_') {
        return false;
    }
    while let Some(c) = chars.next() {
        if c.is_alphanumeric() || c == '_' {
            continue;
        }
        if c == '.' {
            if !chars
                .next()
                .is_some_and(|c| c.is_alphanumeric() || c == '_')
            {
                return false;
            }
            continue;
        }
        if c == '[' {
            let mut n = 0;
            while chars.peek().is_some_and(|c| c.is_ascii_digit()) {
                chars.next();
                n += 1;
            }
            if n == 0 || chars.next() != Some(']') {
                return false;
            }
            if chars.peek().is_some_and(|c| !matches!(c, '.' | '[')) {
                return false;
            }
            continue;
        }
        return false;
    }
    true
}
pub(super) fn reserved_field_prefix(s: &str) -> bool {
    let prefix = s.split(['.', '[']).next().unwrap_or(s);
    ["not", "and", "or"]
        .iter()
        .any(|keyword| prefix.eq_ignore_ascii_case(keyword))
}
pub fn field(s: &str) -> String {
    if bare_field(s) && !reserved_field_prefix(s) {
        s.into()
    } else {
        quote(s)
    }
}

fn array_identifier(name: &str) -> bool {
    let mut bytes = name.strip_prefix(['@', '#']).unwrap_or(name).bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub(super) fn bare_array_path(path: &str) -> bool {
    path.strip_suffix("[]")
        .unwrap_or(path)
        .split('.')
        .all(|member| {
            let (name, mut indices) = member.split_at(member.find('[').unwrap_or(member.len()));
            if !array_identifier(name) {
                return false;
            }
            while let Some(index) = indices.strip_prefix('[') {
                let Some((digits, rest)) = index.split_once(']') else {
                    return false;
                };
                if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return false;
                }
                indices = rest;
            }
            indices.is_empty()
        })
}

pub(super) fn decoded_array_path(spelling: &str) -> Option<String> {
    let mut name = String::new();
    let mut shape = String::new();
    let mut tail = spelling;
    while let Some((prefix, quoted)) = tail.split_once('`') {
        if !(shape.is_empty() && prefix.is_empty() || prefix.ends_with('.')) {
            return None;
        }
        name.push_str(prefix);
        shape.push_str(prefix);
        let start = name.len();
        let mut chars = quoted.char_indices().peekable();
        let close = loop {
            let (index, ch) = chars.next()?;
            match ch {
                '`' => break index,
                '\\' if chars
                    .peek()
                    .is_some_and(|&(_, next)| matches!(next, '`' | '\\')) =>
                {
                    name.push(chars.next()?.1);
                }
                _ => name.push(ch),
            }
        };
        tail = &quoted[close + 1..];
        if name.len() == start || !(tail.is_empty() || tail.starts_with(['.', '['])) {
            return None;
        }
        shape.push('x');
    }
    name.push_str(tail);
    shape.push_str(tail);
    bare_array_path(&shape).then_some(name)
}

pub(super) fn quote_array_members(path: &str) -> Option<String> {
    if path.contains('`') || bare_array_path(path) {
        return None;
    }
    let spelling = path
        .split('.')
        .map(|member| {
            let (name, indices) = member.split_at(member.find('[').unwrap_or(member.len()));
            if array_identifier(name) {
                member.to_owned()
            } else {
                format!("`{}`{indices}", name.replace('\\', "\\\\"))
            }
        })
        .collect::<Vec<_>>()
        .join(".");
    (decoded_array_path(&spelling).as_deref() == Some(path)).then_some(spelling)
}

pub(crate) fn presence_filter(name: &str, absent: bool) -> String {
    format!("{}{}*", field(name), if absent { "!=" } else { "=" })
}

impl Value {
    pub(crate) fn items(&self) -> &[Self] {
        match self {
            Self::Array(values) => values,
            value => std::slice::from_ref(value),
        }
    }

    pub fn string_array(&self) -> Option<Vec<String>> {
        match self {
            Self::Array(values) => values.iter().map(Self::string_value).collect(),
            value => Some(vec![value.string_value()?]),
        }
    }
    pub fn string_value(&self) -> Option<String> {
        match self {
            Self::Bool(value) => Some(value.to_string()),
            Self::Unary { op, value } if op == "-" && matches!(value.as_ref(), Self::Number(_)) => {
                value.text().map(|number| format!("-{number}"))
            }
            _ => self.text().map(str::to_owned),
        }
    }
    pub fn boolean(&self) -> Option<bool> {
        if let Self::Bool(value) = self {
            return Some(*value);
        }
        match self.text()? {
            text if text.eq_ignore_ascii_case("true") => Some(true),
            text if text.eq_ignore_ascii_case("false") => Some(false),
            _ => None,
        }
    }
    pub fn unsigned_integer(&self) -> Option<u64> {
        parse_integer(self.text()?)
    }
    pub(super) fn signed_integer(&self) -> Option<i64> {
        match self {
            Self::Number(number) | Self::String(number) => parse_integer(number),
            Self::Unary { op, value } if op == "-" || op == "+" => {
                let Self::Number(number) = value.as_ref() else {
                    return None;
                };
                parse_integer(&format!(
                    "{op}{}",
                    number.strip_prefix('+').unwrap_or(number)
                ))
            }
            _ => None,
        }
    }
    pub fn text(&self) -> Option<&str> {
        match self {
            Self::Word(s) | Self::String(s) | Self::Number(s) => Some(s),
            Self::Parameter(parameter) => Some(&parameter.name),
            Self::ArrayPath { name, .. } => Some(name),
            _ => None,
        }
    }
    pub fn render(&self) -> String {
        match self {
            Self::Word(s) | Self::Number(s) => s.clone(),
            Self::String(s) => quote(s),
            Self::ArrayPath { spelling, .. } => quote(spelling),
            Self::Bool(b) => b.to_string(),
            Self::Parameter(parameter) => {
                let name = parameter_name(&parameter.name);
                match &parameter.default {
                    Some(default) => format!("?{{{name}={}}}", quote(default)),
                    None => format!("?{name}"),
                }
            }
            Self::Array(xs) => format!(
                "[{}]",
                xs.iter().map(Self::render).collect::<Vec<_>>().join(", ")
            ),
            Self::Call(c) => c.render(),
            Self::Query {
                label,
                pipeline,
                attributes,
            } => format!(
                "{}{{ {} }}{}",
                label.as_ref().map(|s| format!("{s}: ")).unwrap_or_default(),
                pipeline.render(),
                attributes
                    .iter()
                    .map(|a| format!(" {}: {}", a.name.as_deref().unwrap_or(""), a.value.render()))
                    .collect::<String>()
            ),
            Self::Binary {
                left, op, right, ..
            } => {
                format!("({} {op} {})", left.render(), right.render())
            }
            Self::Unary { op, value } => format!("{op}({})", value.render()),
        }
    }
}
impl Call {
    pub fn new(name: &str, args: Vec<Arg>) -> Self {
        Self {
            name: name.into(),
            args,
            start: 0,
            end: 0,
            field_binding: None,
            plain_fields: None,
        }
    }
    pub fn render(&self) -> String {
        self.render_without_arg(None)
    }
    pub(crate) fn is_saved_query(&self) -> bool {
        self.name.starts_with('$')
    }
    fn render_without_arg(&self, excluded: Option<usize>) -> String {
        format!(
            "{}({})",
            self.name,
            self.args
                .iter()
                .enumerate()
                .filter(|(index, _)| Some(*index) != excluded)
                .map(|(_, a)| format!(
                    "{}{}",
                    a.name
                        .as_ref()
                        .map(|s| format!("{}=", field(s)))
                        .unwrap_or_default(),
                    a.value.render()
                ))
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
    fn render_stage(&self, negated: bool) -> String {
        let negation = if negated { "!" } else { "" };
        match self
            .field_binding
            .and_then(|index| Some((index, self.args.get(index)?.value.text()?)))
        {
            Some((index, target)) => format!(
                "{} =~ {negation}{}",
                field(target),
                self.render_without_arg(Some(index))
            ),
            None => format!("{negation}{}", self.render()),
        }
    }
}
impl Pattern {
    pub fn render(&self) -> String {
        match self {
            Self::Any => "*".into(),
            Self::Text(s) => quote(s),
            Self::Regex { pattern, flags } => format!("/{pattern}/{flags}"),
            Self::Parameter(s) => format!("?{}", parameter_name(s)),
            Self::Predicate { call, negated } => format!(
                "{}{}",
                if *negated { "!" } else { "" },
                call.render_without_arg(call.field_binding)
            ),
        }
    }
}
impl Filter {
    pub(super) fn any_comparison(
        &self,
        matches: &impl Fn(&str, &str, Option<&Pattern>) -> bool,
    ) -> bool {
        match self {
            Self::Compare {
                field,
                op,
                value,
                parameterized,
            } => matches(field, op, (!parameterized).then_some(value)),
            Self::And(terms) | Self::Or(terms) => {
                terms.iter().any(|term| term.any_comparison(matches))
            }
            Self::Not(term) => term.any_comparison(matches),
            _ => false,
        }
    }

    pub fn negated_transform(&self) -> Option<&Call> {
        let Self::Not(inner) = self else {
            return None;
        };
        match inner.as_ref() {
            Self::Not(_) => inner.negated_transform(),
            Self::Call(call)
                if crate::catalog::function(&call.name).is_some_and(|spec| {
                    spec.effect == crate::catalog::Effect::Transform
                        && !matches!(spec.name, "eval" | "ioc:lookup")
                }) =>
            {
                Some(call)
            }
            _ => None,
        }
    }
    pub fn has_call(&self) -> bool {
        match self {
            Self::Call(_) => true,
            Self::And(xs) | Self::Or(xs) => xs.iter().any(Self::has_call),
            Self::Not(x) => x.has_call(),
            _ => false,
        }
    }
    pub fn render(&self) -> String {
        match self {
            Self::Compare {
                field: f,
                op,
                value,
                ..
            } => format!("{} {op} {}", field(f), value.render()),
            Self::And(xs) => format!(
                "({})",
                xs.iter()
                    .map(Self::render)
                    .collect::<Vec<_>>()
                    .join(" AND ")
            ),
            Self::Or(xs) => format!(
                "({})",
                xs.iter().map(Self::render).collect::<Vec<_>>().join(" OR ")
            ),
            Self::Not(x) => match x.as_ref() {
                Self::Call(c) => c.render_stage(true),
                x => format!("!({})", x.render()),
            },
            Self::Call(c) => c.render_stage(false),
            Self::Text(p) => p.render(),
            Self::Bool(b) => b.to_string(),
        }
    }
}
impl Step {
    /// The executable step; rendering retains the original negation spelling.
    pub fn semantic(&self) -> std::borrow::Cow<'_, Step> {
        if let Self::Filter(filter) = self
            && let Some(call) = filter.negated_transform()
        {
            return std::borrow::Cow::Owned(Self::Call(call.clone()));
        }
        std::borrow::Cow::Borrowed(self)
    }
    pub fn render(&self) -> String {
        match self {
            Self::Filter(f) => f.render(),
            Self::Call(c) => c.render_stage(false),
            Self::Assign { field: f, value } => format!("{} := {}", field(f), value.render()),
            Self::Case(xs) => format!(
                "case {{ {} }}",
                xs.iter()
                    .map(Pipeline::render)
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
            Self::Match { field: f, arms } => format!(
                "{} match {{ {} }}",
                field(f),
                arms.iter()
                    .map(|(p, q)| format!("{} => {}", p.render(), q.render()))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
            Self::Link { field: f, target } => {
                let safe = target
                    .split_once('.')
                    .is_some_and(|(label, key)| super::plan::query_label(label) && bare_field(key));
                format!(
                    "{} <=> {}",
                    field(f),
                    if safe { target.clone() } else { quote(target) }
                )
            }
        }
    }
}
impl Pipeline {
    pub fn render(&self) -> String {
        self.steps
            .iter()
            .map(Step::render)
            .collect::<Vec<_>>()
            .join(" | ")
    }
}

pub fn span(query: &str, start: usize, end: usize) -> Span {
    let start = start.min(query.len());
    let prefix = &query[..start];
    Span {
        start,
        end: end.min(query.len()),
        line: prefix.bytes().filter(|b| *b == b'\n').count() + 1,
        column: prefix.rsplit('\n').next().unwrap_or("").chars().count() + 1,
    }
}

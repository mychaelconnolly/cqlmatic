use super::{
    super::{ast::*, validate},
    read_query,
};
use std::{
    collections::{BTreeMap, btree_map::Entry},
    ops::Range,
};

const NOTE: &str = "CQL_OR_PRECEDENCE";
const WARNING: &str = "CQL_OR_NO_EFFECT";
const MAX_REWRITE: usize = 512;

/// Which ORs in an AND were written without parentheses.
pub(super) struct MixedGroup {
    pub direct: Vec<usize>,
    pub range: Range<usize>,
    pub can_rewrite: bool,
}

// The members of each parsed AND keep their allocation when the filter moves.
pub(super) type MixedGroups = BTreeMap<*const Filter, MixedGroup>;
type Required<'a> = BTreeMap<&'a str, (&'a str, &'a Filter)>;

fn equality(filter: &Filter) -> Option<(&str, &str)> {
    match filter {
        Filter::Compare {
            field,
            op,
            value: Pattern::Text(value),
            parameterized: false,
        } if op == "=" && !field.contains(['[', ']']) && validate::exact_filter_value(value) => {
            Some((field, value))
        }
        _ => None,
    }
}

fn conjuncts<'a>(filter: &'a Filter, visit: &mut impl FnMut(&'a Filter)) {
    if let Filter::And(terms) = filter {
        for term in terms {
            conjuncts(term, visit);
        }
    } else {
        visit(filter);
    }
}

fn require<'a>(filter: &'a Filter, facts: &mut Required<'a>) -> Vec<&'a str> {
    let mut added = Vec::new();
    conjuncts(filter, &mut |term| {
        if let Some((field, value)) = equality(term)
            && let Entry::Vacant(entry) = facts.entry(field)
        {
            entry.insert((value, term));
            added.push(field);
        }
    });
    added
}

fn replacement(terms: &[Filter], group: &MixedGroup) -> Option<String> {
    if !group.can_rewrite || group.range.len() > MAX_REWRITE {
        return None;
    }
    let mut sides = vec![Vec::new()];
    for (i, term) in terms.iter().enumerate() {
        let side = sides.last_mut()?;
        if group.direct.binary_search(&i).is_ok() {
            let Filter::Or(alternatives) = term else {
                return None;
            };
            let (first, rest) = alternatives.split_first()?;
            side.push(first);
            sides.extend(rest.iter().map(|term| vec![term]));
        } else {
            side.push(term);
        }
    }
    let flat = |term: &&Filter| {
        let inner = match term {
            Filter::Not(inner) => inner.as_ref(),
            term => term,
        };
        matches!(
            inner,
            Filter::Compare {
                value: Pattern::Text(_) | Pattern::Regex { .. },
                parameterized: false,
                ..
            }
        )
    };
    for (i, side) in sides.iter().enumerate() {
        if !side.iter().all(flat)
            || sides
                .iter()
                .enumerate()
                .any(|(j, other)| i != j && side.iter().all(|term| other.contains(term)))
        {
            return None;
        }
        let mut values = BTreeMap::new();
        for (field, value) in side.iter().filter_map(|term| equality(term)) {
            let seen = values.entry(field).or_insert(value);
            if validate::different_exact_values(seen, value) {
                return None;
            }
        }
    }
    let suggestion = sides
        .into_iter()
        .map(|side| {
            let text = side
                .into_iter()
                .map(Filter::render)
                .collect::<Vec<_>>()
                .join(" ");
            format!("({text})")
        })
        .collect::<Vec<_>>()
        .join(" or ");
    (suggestion.len() <= MAX_REWRITE
        && read_query(&suggestion)
            .is_some_and(|pipeline| validate::accepts(&pipeline, &suggestion)))
    .then_some(suggestion)
}

struct Collision<'a> {
    alternative: &'a Filter,
    required: &'a Filter,
    field: &'a str,
    compared: &'a str,
    expected: &'a str,
    always: bool,
}

impl Collision<'_> {
    fn rank(&self) -> (bool, bool) {
        (self.field.starts_with('#'), self.always)
    }
}

fn collision<'a>(alternatives: &'a [Filter], facts: &Required<'a>) -> Option<Collision<'a>> {
    if facts.is_empty() {
        return None;
    }
    let mut best: Option<Collision<'_>> = None;
    for alternative in alternatives {
        conjuncts(alternative, &mut |term| {
            let Some((field, value)) = equality(term) else {
                return;
            };
            let Some(&(expected, required)) = facts.get(field) else {
                return;
            };
            let always = value == expected && std::ptr::eq(term, alternative);
            if always || validate::different_exact_values(expected, value) {
                let next = Collision {
                    alternative,
                    required,
                    field,
                    compared: value,
                    expected,
                    always,
                };
                if best.as_ref().is_none_or(|prior| next.rank() > prior.rank()) {
                    best = Some(next);
                }
            }
        });
    }
    best
}

struct Check<'a> {
    facts: Required<'a>,
    groups: MixedGroups,
    advisories: Vec<Advisory>,
}

fn same_field(alternatives: &[Filter]) -> bool {
    matches!(
        alternatives,
        [Filter::Compare { field: left, .. }, Filter::Compare { field: right, .. }]
        if left == right
    )
}

impl<'a> Check<'a> {
    fn forget_lookup_outputs(&mut self, step: &Step) {
        if let Some(outputs) = crate::catalog::expression_lookup_outputs(step) {
            for field in outputs {
                self.facts.remove(field.as_str());
            }
        } else {
            self.facts.clear();
        }
    }

    fn alternatives(
        &mut self,
        terms: &'a [Filter],
        detect: bool,
        collision: Option<&Collision<'_>>,
    ) {
        for term in terms {
            if detect && matches!(term, Filter::And(_)) {
                let reported = collision
                    .filter(|c| !c.always && std::ptr::eq(c.alternative, term))
                    .map(|c| (c.field, c.compared, c.expected));
                if let Some(message) = validate::alternative_contradiction(term, reported) {
                    self.advisories.push(Advisory {
                        code: "CQL_FILTER_CONTRADICTION",
                        message,
                        informational: false,
                        compared_pattern: None,
                        range: None,
                    });
                }
            }
            self.filter(term, detect);
        }
    }

    fn filter(&mut self, filter: &'a Filter, detect: bool) {
        match filter {
            Filter::And(terms) => {
                let group = self.groups.remove(&terms.as_ptr());
                let added = if detect {
                    require(filter, &mut self.facts)
                } else {
                    Vec::new()
                };
                let mut best: Option<(usize, Collision<'_>)> = None;
                let mut note = false;
                let mut same = false;
                if let Some(group) = &group {
                    for &i in &group.direct {
                        let Filter::Or(alternatives) = &terms[i] else {
                            continue;
                        };
                        if let Some(found) = detect
                            .then(|| collision(alternatives, &self.facts))
                            .flatten()
                        {
                            if best
                                .as_ref()
                                .is_none_or(|(_, prior)| found.rank() > prior.rank())
                            {
                                best = Some((i, found));
                            }
                        } else {
                            note = true;
                            same |= same_field(alternatives);
                        }
                    }
                }
                for (i, term) in terms.iter().enumerate() {
                    if group
                        .as_ref()
                        .is_some_and(|g| g.direct.binary_search(&i).is_ok())
                        && let Filter::Or(alternatives) = term
                    {
                        let reported = best
                            .as_ref()
                            .filter(|(index, _)| *index == i)
                            .map(|(_, found)| found);
                        self.alternatives(alternatives, detect, reported);
                    } else {
                        self.filter(term, detect);
                    }
                }
                for field in added {
                    self.facts.remove(field);
                }
                if let Some((i, found)) = best {
                    self.warn(
                        &terms[i],
                        &found,
                        group.as_ref().map(|g| (terms.as_slice(), g)),
                    );
                }
                if note {
                    let reading = filter.render();
                    let message = if same && group.as_ref().is_some_and(|g| g.can_rewrite) {
                        format!("or binds tighter than and: the platform reads this as {reading}.")
                    } else {
                        format!(
                            "or binds tighter than and: this is read as {reading}. Add parentheses to make the intent explicit."
                        )
                    };
                    self.advisories.push(Advisory {
                        code: NOTE,
                        message,
                        informational: true,
                        compared_pattern: None,
                        range: None,
                    });
                }
            }
            Filter::Or(terms) => {
                let found = detect.then(|| collision(terms, &self.facts)).flatten();
                if let Some(found) = found.as_ref() {
                    self.warn(filter, found, None);
                }
                self.alternatives(terms, detect, found.as_ref());
            }
            Filter::Not(term) => self.filter(term, false),
            _ => {}
        }
    }

    fn warn(
        &mut self,
        or: &Filter,
        found: &Collision<'_>,
        mixed: Option<(&[Filter], &MixedGroup)>,
    ) {
        let effect = if found.always {
            "always matches, so this or filters nothing"
        } else {
            "never matches"
        };
        let required = match found.field {
            "#repo" | "#type" => "source filter ",
            field if field.starts_with('#') => "tag filter ",
            _ => "",
        };
        let mut message = format!(
            "The alternative `{}` {effect} because {required}`{}` is required. With or binding tighter than and, the disjunction is read as `{}` with that filter outside it.",
            found.alternative.render(),
            found.required.render(),
            or.render()
        );
        if let Some((terms, group)) = mixed
            && terms.iter().any(|term| std::ptr::eq(term, found.required))
            && let Some(text) = replacement(terms, group)
        {
            message.push_str(&format!(
                " To group the filters on each side, write `{text}`."
            ));
        }
        self.advisories.push(Advisory {
            code: WARNING,
            message,
            informational: false,
            compared_pattern: None,
            range: mixed.map(|(_, group)| group.range.clone()),
        });
    }
}

fn contains_or(filter: &Filter) -> bool {
    match filter {
        Filter::Or(_) => true,
        Filter::And(terms) => terms.iter().any(contains_or),
        Filter::Not(term) => contains_or(term),
        _ => false,
    }
}

pub(super) fn advise(
    steps: &[Step],
    ranges: &[Range<usize>],
    parameters: &[usize],
    groups: MixedGroups,
    advisories: &mut Vec<(usize, Advisory)>,
) {
    if !steps
        .iter()
        .any(|step| matches!(step, Step::Filter(filter) if contains_or(filter)))
    {
        return;
    }
    let mut check = Check {
        facts: BTreeMap::new(),
        groups,
        advisories: Vec::new(),
    };
    for (index, (step, range)) in steps.iter().zip(ranges).enumerate() {
        match step {
            Step::Filter(filter) if !filter.has_call() && !validate::filter_sets_fields(filter) => {
                check.filter(filter, true);
                require(filter, &mut check.facts);
            }
            Step::Filter(filter) => {
                check.filter(filter, false);
                check.facts.clear();
            }
            Step::Assign { field, value } if !matches!(value, Value::Call(_)) => {
                check.forget_lookup_outputs(step);
                check.facts.remove(field.as_str());
            }
            Step::Call(call)
                if !super::has_position(parameters, range) && validate::keeps_fields(call) =>
            {
                check.forget_lookup_outputs(step);
            }
            _ => check.facts.clear(),
        }
        advisories.extend(check.advisories.drain(..).map(|advice| (index, advice)));
    }
}

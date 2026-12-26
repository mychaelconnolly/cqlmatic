//! Says which value an inventory request is refused for, without repeating the request.

use super::{INVALID_INVENTORY_JSON, fail, request_label};
use cqlmatic::{contracts::Diagnostic, inventory::InventoryRequest};
use serde_json::{Map, Value, json};

const NOT_JSON: &str = "The inventory request is not valid JSON";
const UNKNOWN_KIND: &str = "Unknown inventory action kind";
const UNKNOWN_FIELD: &str = "Inventory input has an unknown field";
const MISSING_FIELD: &str = "Inventory input is missing the required field";
const WRONG_VALUE: &str = "Inventory input has a wrong value in";

/// No object of a request has this field. A value fits its place when the reader gets past it
/// and refuses this field.
const PROBE: &str = "~";

pub(super) fn explain(raw: &[u8], message: &str) -> Diagnostic {
    let request: Value = match serde_json::from_slice(raw) {
        Ok(request) => request,
        Err(error) => return fail(&format!("{NOT_JSON}: {error}.")),
    };
    let reason = find(&request, &Place::default(), &|value| value).or_else(|| {
        let (field, _) = message.strip_prefix("duplicate field `")?.split_once('`')?;
        Some(format!("Inventory input gives the field {field} twice."))
    });
    fail(reason.as_deref().unwrap_or(INVALID_INVENTORY_JSON))
}

/// The same reason for a brief reply, which leaves out the one name that the request gave.
pub(super) fn brief(message: &str) -> Option<String> {
    if ![
        NOT_JSON,
        UNKNOWN_KIND,
        UNKNOWN_FIELD,
        MISSING_FIELD,
        WRONG_VALUE,
    ]
    .iter()
    .any(|start| message.starts_with(start))
    {
        return None;
    }
    let quoted = message.find(" \"").zip(message.rfind('"'));
    Some(quoted.map_or_else(
        || message.to_owned(),
        |(start, end)| {
            let (before, after) = (&message[..start], &message[end + 1..]);
            format!("{before}{after} Read the full command output.")
        },
    ))
}

#[derive(Clone, Default)]
struct Place {
    /// The kind of the action around the value, with its position in a batch.
    action: String,
    /// The way to the value from that action, or from the request.
    path: String,
    /// What the object around the value takes, as a sentence.
    fields: String,
}

impl Place {
    fn child(&self, name: &str) -> Self {
        let dot = if self.path.is_empty() || name.starts_with('[') {
            ""
        } else {
            "."
        };
        Self {
            path: format!("{}{dot}{name}", self.path),
            ..self.clone()
        }
    }

    fn within(&self) -> String {
        match (self.path.as_str(), self.action.as_str()) {
            ("", "") => String::new(),
            ("", action) => format!(" in action {action}"),
            (path, "") => format!(" in {path}"),
            (path, action) => format!(" in {path} of action {action}"),
        }
    }

    fn takes(&self, fields: &[&str]) -> String {
        let name = match (self.path.as_str(), self.action.as_str()) {
            ("", "") => "The request".to_owned(),
            ("", action) => format!("Action {action}"),
            (path, _) => format!("The object {path}"),
        };
        let fields = if fields.is_empty() {
            "no other fields".to_owned()
        } else {
            fields.join(", ")
        };
        format!("{name} takes {fields}.")
    }
}

/// `wrap` puts a value into the request where `node` stands, beside nothing else that the reader
/// could refuse first.
fn find(node: &Value, place: &Place, wrap: &dyn Fn(Value) -> Value) -> Option<String> {
    let refusal = |value: Value| {
        serde_json::from_value::<InventoryRequest>(wrap(value))
            .err()
            .map_or_else(String::new, |error| error.to_string())
    };
    if let Value::Object(fields) = node {
        let bare = refusal(json!({ PROBE: null }));
        let kind = fields
            .get("kind")
            .filter(|_| bare.starts_with("missing field `kind`"));
        let only = |name: &str, value: Value| {
            let mut object = Map::new();
            object.extend(kind.map(|kind| ("kind".to_owned(), kind.clone())));
            object.insert(name.to_owned(), value);
            object.insert(PROBE.to_owned(), Value::Null);
            Value::Object(object)
        };
        let empty = refusal(only(PROBE, Value::Null));
        if fits(&empty) {
            let mut place = place.clone();
            if let Some(kind) = kind.and_then(Value::as_str) {
                let position = match (place.path.as_str(), place.action.is_empty()) {
                    (_, true) => String::new(),
                    (path, false) => format!(" ({path})"),
                };
                place = Place {
                    action: format!("{kind}{position}"),
                    ..Place::default()
                };
            }
            let known = known(&empty);
            place.fields = place.takes(&known);
            let given: Vec<_> = fields
                .iter()
                .filter(|(name, _)| kind.is_none() || *name != "kind")
                .collect();
            if let Some((name, _)) = given
                .iter()
                .find(|(name, _)| !known.contains(&name.as_str()))
            {
                return Some(format!(
                    "{UNKNOWN_FIELD} {}{}. {}",
                    request_label(name),
                    place.within(),
                    place.fields
                ));
            }
            let wrong = given
                .into_iter()
                .find(|(name, value)| !fits(&refusal(only(name.as_str(), (*value).clone()))));
            if let Some((name, value)) = wrong {
                return find(value, &place.child(name), &|value| wrap(only(name, value)));
            }
            let refused = refusal(node.clone());
            let field = refused.strip_prefix("missing field `")?.split('`').next()?;
            return Some(format!(
                "{MISSING_FIELD} {field}{}. {}",
                place.within(),
                place.fields
            ));
        }
        if bare.starts_with("missing field `kind`") {
            let kinds = refusal(json!({ "kind": PROBE }));
            let choice = format!("Choose one of {}.", known(&kinds).join(", "));
            // The one action of a request needs no position.
            let within = if place.action.is_empty() {
                String::new()
            } else {
                place.within()
            };
            return Some(match kind {
                None => format!("{MISSING_FIELD} kind{}. {choice}", place.within()),
                Some(Value::String(kind)) => {
                    format!("{UNKNOWN_KIND} {}{within}. {choice}", request_label(kind))
                }
                Some(_) => format!("{WRONG_VALUE} kind{}. {choice}", place.within()),
            });
        }
    }
    if let Value::Array(items) = node
        && fits(&refusal(json!([])))
    {
        let index = items
            .iter()
            .position(|item| !fits(&refusal(json!([item]))))?;
        return find(
            &items[index],
            &place.child(&format!("[{index}]")),
            &|value| wrap(json!([value])),
        );
    }
    let refused = refusal(node.clone());
    if refused.is_empty() || fits(&refused) {
        return None;
    }
    let object = refusal(json!({ PROBE: null }));
    let object = if fits(&object) || object.starts_with("missing field `kind`") {
        known(&object).join(", ")
    } else {
        String::new()
    };
    let reason = match refused.rsplit_once(", expected ") {
        _ if !node.is_object() && !object.is_empty() => {
            let whole = node
                .as_str()
                .filter(|text| text.trim_start().starts_with('{'))
                .map_or(
                    "",
                    |_| ". Send the object itself, not a text that contains it",
                );
            format!("{} instead of an object with {object}{whole}", found(node))
        }
        _ if refused.starts_with("unknown variant `")
            || refused.ends_with(", expected string or map") =>
        {
            let choices = refusal(json!(PROBE));
            format!("choose one of {}", known(&choices).join(", "))
        }
        Some((_, expected)) => match expected_words(expected) {
            Some("a whole number") if node.is_number() => {
                "this number is negative, fractional or too large".to_owned()
            }
            Some(expected) => format!("{} instead of {expected}", found(node)),
            None => format!("{} does not fit here", found(node)),
        },
        // The program's own rules, which name no value of the request.
        None if !refused.contains(['`', '"']) => refused,
        None => format!("{} does not fit here", found(node)),
    };
    let path = if place.path.is_empty() {
        "the request"
    } else {
        &place.path
    };
    let action = if place.action.is_empty() {
        String::new()
    } else {
        format!(" of action {}", place.action)
    };
    let message = format!("{WRONG_VALUE} {path}{action}: {reason}. {}", place.fields);
    Some(message.trim_end().to_owned())
}

fn fits(refused: &str) -> bool {
    refused
        .strip_prefix("unknown field `")
        .is_some_and(|rest| rest.starts_with(&format!("{PROBE}`")))
}

/// The field names or choices that a refusal of the JSON reader lists.
fn known(refused: &str) -> Vec<&str> {
    let names = refused.split('`').skip(1).step_by(2);
    names.filter(|name| *name != PROBE).collect()
}

fn expected_words(expected: &str) -> Option<&'static str> {
    Some(match expected {
        "a string" => "a string",
        "a boolean" => "true or false",
        "a sequence" => "a list",
        "u8" | "u16" | "u32" | "u64" | "usize" => "a whole number",
        _ if expected.starts_with("struct ") || expected.starts_with("internally tagged enum ") => {
            "an object"
        }
        _ => return None,
    })
}

fn found(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "true or false",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "a list",
        Value::Object(_) => "an object",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The request with `wrong` in the place of each of its values, one at a time.
    fn variants(node: &Value, wrong: &Value) -> Vec<Value> {
        let mut all = vec![wrong.clone()];
        match node {
            Value::Object(fields) => {
                for (name, value) in fields {
                    all.extend(variants(value, wrong).into_iter().map(|value| {
                        let mut changed = fields.clone();
                        changed.insert(name.clone(), value);
                        Value::Object(changed)
                    }));
                }
            }
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    all.extend(variants(item, wrong).into_iter().map(|value| {
                        let mut changed = items.clone();
                        changed[index] = value;
                        Value::Array(changed)
                    }));
                }
            }
            _ => {}
        }
        all
    }

    #[test]
    fn every_refusal_names_a_place_and_what_belongs_there() {
        let source = json!({"repo":"synthetic_repo"});
        let target = json!({"kind":"confirm-target","environment":{"cloud":"us1","tenant":"0","view":"v"},
            "scope":"selected-sources","context":"c","expected_sources":[source]});
        let probe =
            json!({"kind":"next-probe","run_index":0,"answer":{"probe_id":"p","result_file":"f"}});
        let batch = json!({"kind":"batch","actions":[{"kind":"exclude-parser","parser_id":"a",
            "parser_sha256":"b","reviewed_at":"c","reason":"d"}]});
        let mut refused = 0;
        for action in [target, probe, batch] {
            let request = json!({"schema_version":1,"action":action});
            assert!(serde_json::from_value::<InventoryRequest>(request.clone()).is_ok());
            for wrong in [
                json!(null),
                json!(true),
                json!(-1),
                json!("x"),
                json!([]),
                json!(["x"]),
                json!([[]]),
                json!({}),
                json!({"x":1}),
                json!({"kind":["x"]}),
                json!(request.to_string()),
            ] {
                for changed in variants(&request, &wrong) {
                    let raw = changed.to_string();
                    let Err(error) = serde_json::from_str::<InventoryRequest>(&raw) else {
                        continue;
                    };
                    refused += 1;
                    let message = explain(raw.as_bytes(), &error.to_string()).message;
                    assert_ne!(message, INVALID_INVENTORY_JSON, "{raw}");
                    for blank in ["in :", "of .", "with .", " .", "  ", ", ,"] {
                        assert!(!message.contains(blank), "{raw}: {message}");
                    }
                    assert!(message.ends_with('.'), "{raw}: {message}");
                }
            }
        }
        assert!(refused > 100, "{refused}");
    }
}

use serde_json::{Value, json};
use std::{fs, path::Path};

/// Move every time of a saved relayed run, as if this much time had passed since.
pub fn let_time_pass(checkpoint: &Path, seconds: i64) {
    let mut saved: Value = serde_json::from_slice(&fs::read(checkpoint).unwrap()).unwrap();
    shift(&mut saved, time::Duration::seconds(-seconds));
    bind(&mut saved);
    fs::write(checkpoint, saved.to_string()).unwrap();
}

fn shift(value: &mut Value, by: time::Duration) {
    match value {
        Value::Array(items) => items.iter_mut().for_each(|item| shift(item, by)),
        Value::Object(object) => {
            for (key, item) in object {
                let clock_time = matches!(
                    key.as_str(),
                    "created_at" | "start" | "end" | "dispatched_at" | "ingested_at"
                );
                match item.as_str() {
                    // A search window and the request keep their times, which are whole hours.
                    Some(at) if clock_time && !at.ends_with(":00:00Z") => {
                        let moved = cqlmatic::environment::parse_time(at).unwrap() + by;
                        let format = &time::format_description::well_known::Rfc3339;
                        *item = json!(moved.format(format).unwrap());
                    }
                    _ => shift(item, by),
                }
            }
        }
        _ => {}
    }
}

/// Give the changed file its identity again.
fn bind(saved: &mut Value) {
    let mut identity = serde_json::to_vec(&(
        &saved["request_sha256"],
        &saved["created_at"],
        &saved["pack"],
        &saved["receipt"],
        &saved["session"]["transport"],
        &saved["session"]["predecessor_sha256"],
    ))
    .unwrap();
    identity.extend(b"\0sparse-fieldset-fallback-v1");
    if let Some(owner) = saved["session"].get("inventory_owner") {
        identity.extend(b"\0inventory-owner-v1\0");
        identity.extend(serde_json::to_vec(owner).unwrap());
    }
    identity.extend(b"\0");
    identity.extend(saved["discovery_algorithm"].as_str().unwrap().bytes());
    saved["session"]["binding_sha256"] = json!(cqlmatic::sha256_hex(&identity));
}

use cqlmatic::discovery;
use serde_json::{Value, json};
use std::fs;

/// Restore the volume queries of earlier releases and the IDs derived from them.
pub fn restore(saved: &mut Value) {
    let earlier = |query: &str| {
        query
            .replace(
                "stats([count(as=events), collect([#repo.cid], limit=1000)])",
                "count(as=events)",
            )
            .replace(
                "[#repo, #type, #Vendor, #event.module, #event.dataset], function=[count(as=events), collect([#repo.cid], limit=1000)]",
                "[#event.dataset], function=count(as=events)",
            )
    };
    let view = saved["request"]["environment"]["view"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut answers = saved["answers"].take();
    for attempt in saved["session"]["attempts"].as_array_mut().unwrap() {
        let mut probe: discovery::Probe = serde_json::from_value(attempt["probe"].take()).unwrap();
        let id = discovery::probe_id(&view, &probe);
        probe.query = earlier(&probe.query);
        if let Some(mut answer) = answers.as_object_mut().and_then(|rows| rows.remove(&id)) {
            answer["query"] = json!(probe.query);
            answers[discovery::probe_id(&view, &probe)] = answer;
        }
        attempt["probe"] = json!(probe);
    }
    saved["answers"] = answers;
    if let Some(bytes) = saved
        .pointer("/activation/receipt_bytes")
        .and_then(Value::as_str)
    {
        let bytes = earlier(bytes);
        fs::write(saved["receipt"].as_str().unwrap(), &bytes).unwrap();
        saved["activation"]["receipt_sha256"] = json!(cqlmatic::sha256_hex(bytes.as_bytes()));
        saved["activation"]["receipt_bytes"] = json!(bytes);
    }
}

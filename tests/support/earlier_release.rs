use serde_json::{Value, json};

/// Relabels a saved run as one that an earlier release wrote: its producer, the discovery plan
/// that release used, and the binding that covers the plan.
pub fn relabel(saved: &mut Value, producer: &str, plan: &str) {
    saved["producer_version"] = json!(producer);
    saved["discovery_algorithm"] = json!(plan);
    let session = &saved["session"];
    let mut binding = serde_json::to_vec(&(
        &saved["request_sha256"],
        &saved["created_at"],
        &saved["pack"],
        &saved["receipt"],
        &session["transport"],
        &session["predecessor_sha256"],
    ))
    .unwrap();
    if session["sparse_fieldset_fallback"] == true {
        binding.extend_from_slice(b"\0sparse-fieldset-fallback-v1");
    }
    if let Some(owner) = session.get("inventory_owner") {
        binding.extend_from_slice(b"\0inventory-owner-v1\0");
        binding.extend_from_slice(&serde_json::to_vec(owner).unwrap());
    }
    binding.push(0);
    binding.extend_from_slice(plan.as_bytes());
    saved["session"]["binding_sha256"] = json!(cqlmatic::sha256_hex(&binding));
}

#[path = "support/cli.rs"]
mod cli_support;
#[cfg(unix)]
#[path = "support/terminal.rs"]
mod terminal_input;

use cqlmatic::{
    contracts::Cloud,
    network::{api_base_url, cloud_for_url},
};
use serde_json::{Value, json};
use std::{fs, process::Output};

const CLOUDS: [(&str, &str, &str); 7] = [
    ("us1", "US-1", "https://api.crowdstrike.com"),
    ("us2", "US-2", "https://api.us-2.crowdstrike.com"),
    ("us3", "US-3", "https://api.us-3.crowdstrike.com"),
    ("eu1", "EU-1", "https://api.eu-1.crowdstrike.com"),
    ("sa1", "SA-1", "https://api.sa-1.crowdstrike.com"),
    (
        "usgov1",
        "US-GOV-1",
        "https://api.laggar.gcw.crowdstrike.com",
    ),
    ("usgov2", "US-GOV-2", "https://api.us-gov-2.crowdstrike.mil"),
];
const NAMES: &str = "us1, us2, us3, eu1, sa1, usgov1, usgov2";

fn response(output: Output) -> Value {
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn cloud_json_and_api_addresses_round_trip_without_guessing() {
    for (name, _, address) in CLOUDS {
        let cloud: Cloud = serde_json::from_value(json!(name)).unwrap();
        assert_eq!(serde_json::to_value(cloud).unwrap(), name);
        assert_eq!(api_base_url(cloud), address);
        assert_eq!(cloud_for_url(address), Some(cloud));
        assert_eq!(cloud_for_url(&format!("{address}/")), Some(cloud));
    }
    for unknown in ["us4", "gov1", "eu-2", "us-gov-1", "US-3"] {
        assert!(serde_json::from_value::<Cloud>(json!(unknown)).is_err());
    }
    for invalid in [
        "http://api.us-3.crowdstrike.com",
        "https://api.us-3.crowdstrike.com/path",
        "https://api.us-3.crowdstrike.com.example",
        "https://api.us-gov-2.crowdstrike.mil:8443",
        "https://example@api.sa-1.crowdstrike.com",
    ] {
        assert_eq!(cloud_for_url(invalid), None, "{invalid}");
    }
}

#[test]
fn cli_aliases_bind_the_same_credential_file_and_save_the_canonical_cloud() {
    for (name, label, address) in CLOUDS {
        let profile = cli_support::IsolatedProfile::new(name);
        let credentials = profile.path().join("credentials.json");
        fs::write(
            &credentials,
            json!({
                "client_id":"synthetic-id", "client_secret":"synthetic-secret", "base_url":address
            })
            .to_string(),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&credentials, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let identity = |spelling: &str| {
            profile
                .command()
                .args([
                    "env",
                    "identity",
                    "--json",
                    "--cloud",
                    spelling,
                    "--view",
                    "search-all",
                ])
                .arg("--credentials-file")
                .arg(&credentials)
                .output()
                .unwrap()
        };
        let environment = response(identity(name));
        assert_eq!(environment["cloud"], name);
        for spelling in [
            name.to_ascii_uppercase(),
            label.to_ascii_lowercase(),
            label.into(),
        ] {
            assert_eq!(response(identity(&spelling)), environment);
        }
        let wrong_cloud = if name == "us1" { "us2" } else { "us1" };
        let wrong = identity(wrong_cloud);
        assert_eq!(wrong.status.code(), Some(2), "{wrong:?}");
        assert!(String::from_utf8_lossy(&wrong.stderr).contains("AUTH_CLOUD"));
        if name == "us1" {
            for unknown in ["us4", "gov1", "eu-2"] {
                let wrong = identity(unknown);
                assert_eq!(wrong.status.code(), Some(2), "{wrong:?}");
                assert!(String::from_utf8_lossy(&wrong.stderr).contains(NAMES));
            }
        }
        let state = profile.path().join("map.json");
        let request = json!({
            "schema_version":1, "action":{"kind":"confirm-target","environment":environment,
            "scope":"full-environment","context":"Synthetic map","expected_sources":[]}
        });
        let saved = response(cli_support::run_with_input(
            profile
                .command()
                .args(["env", "inventory", "--json", "--request", "-", "--state"])
                .arg(&state),
            &serde_json::to_vec(&request).unwrap(),
        ));
        assert_eq!(saved["status"]["target"], "done");
        let bytes = fs::read(&state).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["target"]["environment"],
            environment
        );
        let status = response(
            profile
                .command()
                .args(["status", "--json", "--state"])
                .arg(&state)
                .output()
                .unwrap(),
        );
        assert_eq!(status["target"], "done");
        assert_eq!(fs::read(&state).unwrap(), bytes);
        #[cfg(unix)]
        {
            let mut command = profile.command();
            command
                .args(["env", "inventory", "--setup-key", "--state"])
                .arg(&state);
            let alias = format!("{label}\n");
            let (code, text) = terminal_input::play(
                &command,
                &[
                    ("Choose:", "2\n"),
                    ("Read now?", "yes\n"),
                    ("Client ID:", "other-synthetic-id\n"),
                    ("Client secret:", "other-synthetic-secret\n"),
                    ("Base URL", &alias),
                ],
            );
            assert_eq!(code, 2, "{text}");
            assert!(
                text.contains(address) && text.contains("account fingerprint"),
                "{text}"
            );
            assert_eq!(fs::read(&state).unwrap(), bytes);
        }
    }
}

#[cfg(unix)]
#[test]
fn inventory_scout_displays_all_clouds_and_accepts_their_labels() {
    let choices = "1 US-1 / 2 US-2 / 3 US-3 / 4 EU-1 / 5 SA-1 / 6 US-GOV-1 / 7 US-GOV-2";
    for (number, (name, label, _)) in (1..).zip(CLOUDS) {
        let profile = cli_support::IsolatedProfile::new(name);
        let state = profile.path().join("map.json");
        let mut command = profile.command();
        command.args(["env", "inventory", "--state"]).arg(&state);
        // Half of them by name, half by the number shown.
        let input = if number % 2 == 0 {
            format!("{}\n", label.to_ascii_lowercase())
        } else {
            format!("{number}\n")
        };
        let (code, text) = terminal_input::play(
            &command,
            &[
                ("Choose:", "scout\n"),
                ("Falcon cloud [", "gov1\n"),
                ("Falcon cloud [", "0\n"),
                ("Falcon cloud [", "8\n"),
                ("Falcon cloud [", &input),
                ("Falcon CID", "00000000000000000000000000000000\n"),
                ("View for later searches", "team\n"),
                ("Start (UTC", "2026-01-01T00:00:00Z\n"),
                ("End (UTC", "2026-01-01T01:00:00Z\n"),
                ("Host time limit", "60\n"),
                ("Do you have permission", "yes\n"),
            ],
        );
        assert_eq!(code, 0, "{text}");
        assert!(text.contains(choices), "{text}");
        let saved: Value = serde_json::from_slice(&fs::read(state).unwrap()).unwrap();
        assert_eq!(saved["scout_plan"]["environment"]["cloud"], name);
    }
}

#[cfg(unix)]
#[test]
fn hosted_setup_explains_both_discovery_routes_for_another_cloud() {
    for (name, label, _) in [CLOUDS[2], CLOUDS[4], CLOUDS[5], CLOUDS[6]] {
        let profile = cli_support::IsolatedProfile::new(name);
        let mut command = profile.command();
        command
            .args(["setup", "--state"])
            .arg(profile.path().join("setup.json"))
            .env("PATH", profile.path());
        let cloud = format!("{label}\n");
        let (code, text) = terminal_input::play(
            &command,
            &[
                ("\n> ", "2\n"),
                ("Agent [", "codex\n"),
                ("Falcon cloud [", &cloud),
                ("Falcon cloud [", "\x04"),
            ],
        );
        assert_eq!(code, 1, "{text}");
        assert!(
            text.contains(&format!(
                "CrowdStrike's hosted MCP server is unavailable in {label}."
            )),
            "{text}"
        );
        assert!(
            text.contains("cqlmatic env discover --execute") && text.contains("#mcp-discovery"),
            "{text}"
        );
    }
}

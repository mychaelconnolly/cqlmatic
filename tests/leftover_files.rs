//! A stopped command can leave its temporary file, and a later command can get its process number.
#[path = "support/cli.rs"]
mod cli_support;

use cli_support::IsolatedProfile;
use cqlmatic::storage::Writer;
use std::fs;

#[test]
fn a_leftover_temporary_file_does_not_stop_a_later_save() {
    let folder = IsolatedProfile::new("leftover-save");
    let leftover = |n| {
        folder
            .path()
            .join(format!(".cqlmatic-{}-{n}.tmp", std::process::id()))
    };
    for n in 0..20 {
        fs::write(leftover(n), b"half").unwrap();
    }
    let path = folder.path().join("state.json");
    let writer = Writer::acquire(&path).unwrap();
    for text in ["first", "second"] {
        writer.commit_bytes(text.as_bytes(), 100).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), format!("{text}\n"));
    }
    for n in 0..20 {
        assert_eq!(fs::read(leftover(n)).unwrap(), b"half");
    }
    assert!(!leftover(20).exists());
}

/// `exec` keeps the process number of the shell, so the program meets the names the shell made.
#[cfg(unix)]
mod same_process_number {
    use super::*;
    use std::{
        path::{Path, PathBuf},
        process::{Command, Output},
    };

    fn after_leftovers(profile: &IsolatedProfile, leftovers: &[PathBuf], args: &[&str]) -> Output {
        let mut command: Command = profile.binary("/bin/sh");
        command.args([
            "-c",
            r#"while [ "$1" != -- ]; do : > "$(printf %s "$1" | sed "s/PID/$$/")"; shift; done; shift; exec "$@""#,
            "sh",
        ]);
        command.args(leftovers).arg("--");
        command.arg(env!("CARGO_BIN_EXE_cqlmatic")).args(args);
        command.output().unwrap()
    }

    fn names(folder: &Path, part: &str) -> usize {
        fs::read_dir(folder)
            .unwrap()
            .filter(|entry| {
                let name = entry.as_ref().unwrap().file_name();
                name.to_str().unwrap().contains(part)
            })
            .count()
    }

    #[test]
    fn an_inventory_command_saves() {
        let profile = IsolatedProfile::new("leftover-state");
        let state = profile.path().join("state.json");
        let identity = cqlmatic::storage::path_identity(&state).unwrap();
        let prefix = cqlmatic::storage::bound_candidate_prefix(identity.to_str().unwrap());
        let left = [0, 1].map(|n| profile.path().join(format!("{prefix}PID-{n}.tmp")));
        let request = profile.path().join("request.json");
        fs::write(&request, r#"{"schema_version":1,"action":{"kind":"init"}}"#).unwrap();
        let output = after_leftovers(
            &profile,
            &left,
            &[
                "env",
                "inventory",
                "--json",
                "--state",
                state.to_str().unwrap(),
                "--request",
                request.to_str().unwrap(),
            ],
        );
        assert!(output.status.success(), "{output:?}");
        assert!(state.is_file());
        assert_eq!(names(profile.path(), ".tmp"), 2);
    }

    #[test]
    fn an_import_writes_its_review_copy() {
        let profile = IsolatedProfile::new("leftover-import");
        let out = profile.path().join("review-copy");
        let left = [0, 1].map(|n| profile.path().join(format!(".cqlmatic-import-PID-{n}.tmp")));
        let environment = profile.path().join("environment.json");
        fs::write(
            &environment,
            format!(
                r#"{{"cloud":"us1","tenant":"{}","view":"search-all"}}"#,
                "0".repeat(32)
            ),
        )
        .unwrap();
        let output = after_leftovers(
            &profile,
            &left,
            &[
                "env",
                "import",
                "--from",
                concat!(env!("CARGO_MANIFEST_DIR"), "/examples/legacy-observation"),
                "--environment",
                environment.to_str().unwrap(),
                "--repair-out",
                out.to_str().unwrap(),
            ],
        );
        assert!(output.status.success(), "{output:?}");
        assert!(out.join("repair-manifest.json").is_file());
        assert_eq!(names(profile.path(), ".tmp"), 2);
    }

    #[test]
    fn a_skill_install_writes_the_skill() {
        let profile = IsolatedProfile::new("leftover-skill");
        let skill = profile.path().join("skills/cqlmatic-companion");
        fs::create_dir_all(&skill).unwrap();
        let left = ["", "-0", "-1"].map(|end| skill.join(format!("SKILL.md.tmp-PID{end}")));
        let output = after_leftovers(
            &profile,
            &left,
            &[
                "skill",
                "install",
                "--dir",
                profile.path().join("skills").to_str().unwrap(),
            ],
        );
        assert!(output.status.success(), "{output:?}");
        assert!(skill.join("SKILL.md").is_file());
        assert_eq!(names(&skill, ".tmp-"), 3);
    }
}

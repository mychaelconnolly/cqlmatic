//! Which inventory is the default. Choosing another one writes one small file beside the default
//! state file, so everything that names that location follows it, installed hooks included.
use super::*;
use crate::capture_cli::same_state_file;

const CHOICE_FILE: &str = "default-inventory.json";
const CHOICE_FORMAT: &str = "cqlmatic-default-inventory";
const MAX_CHOICE_BYTES: u64 = 256 * 1024;
const WAY_BACK: &str = "send the inventory action restore-default without --state";
/// Starts the part of a read failure that names the chosen inventory. Brief output drops it.
pub(super) const CHOSEN_NOTE: &str = " This inventory is chosen as the default: ";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Choice {
    format: String,
    schema_version: u32,
    state: String,
}

/// The inventory chosen for a path that names the default location, if one is chosen.
pub(crate) fn chosen(path: &Path) -> Result<Option<PathBuf>, Diagnostic> {
    // With no default location, or none that can be looked at, there is no choice to follow.
    let Ok(location) = state_location(None) else {
        return Ok(None);
    };
    let file = location.with_file_name(CHOICE_FILE);
    if std::fs::symlink_metadata(&file).is_err() || !same_state_file(path, &location) {
        return Ok(None);
    }
    read_choice(&file)
}

fn read_choice(file: &Path) -> Result<Option<PathBuf>, Diagnostic> {
    let choice = match storage::read_bytes(file, MAX_CHOICE_BYTES) {
        Ok(bytes) => serde_json::from_slice::<Choice>(&bytes).ok(),
        // The choice can be taken back between looking for the file and reading it.
        Err(_)
            if std::fs::symlink_metadata(file)
                .is_err_and(|error| error.kind() == io::ErrorKind::NotFound) =>
        {
            return Ok(None);
        }
        Err(_) => None,
    };
    choice
        .filter(|choice| choice.format == CHOICE_FORMAT && choice.schema_version == 1)
        .map(|choice| PathBuf::from(choice.state))
        .filter(|state| state.is_absolute())
        .map(Some)
        .ok_or_else(|| {
            unusable(format!(
                "The file that names the default inventory, {}, cannot be read. To use the inventory at the default location again, {WAY_BACK}.",
                file.display()
            ))
        })
}

fn unusable(message: String) -> Diagnostic {
    Diagnostic::error("INVENTORY_DEFAULT", message)
}

/// The state file to use for `path`. Every reader and writer of the default inventory goes
/// through here, so none of them falls back to the inventory that was replaced.
pub(crate) fn in_effect(path: PathBuf) -> Result<PathBuf, Diagnostic> {
    let Some(state) = chosen(&path)? else {
        return Ok(path);
    };
    if std::fs::symlink_metadata(&state).is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
    {
        return Err(unusable(format!(
            "The inventory chosen as the default, {}, does not exist. Put that file back, or {WAY_BACK} to use the inventory at the default location again.",
            state.display()
        )));
    }
    Ok(state)
}

/// The default location that `state` stands in for, when it is the chosen inventory.
pub(crate) fn replaces(state: &Path) -> Option<PathBuf> {
    let location = state_location(None).ok()?;
    let chosen = chosen(&location).ok()??;
    same_state_file(state, &chosen).then_some(location)
}

pub(super) fn describe(state: &Path) -> Option<DefaultInventory> {
    replaces(state).map(|location| DefaultInventory {
        state: state.display().to_string(),
        replaces: location.display().to_string(),
    })
}

/// Adds the chosen file and the way back to a failure to read it.
pub(super) fn explain(state: &Path, mut error: Diagnostic) -> Diagnostic {
    if !error.message.contains(CHOSEN_NOTE) && replaces(state).is_some() {
        error.message.push_str(&format!(
            "{CHOSEN_NOTE}{}. Repair it, or {WAY_BACK} to use the inventory at the default location again.",
            state.display()
        ));
    }
    error
}

pub(super) fn make_default(
    path: &Path,
    include_quiet_census: bool,
) -> Result<(InventoryStatus, Value, InventoryState), Diagnostic> {
    let named = path.display();
    if !crate::setup_cli::private_input_exists(path)? {
        return Err(fail(&format!(
            "The inventory {named} does not exist. Name the finished inventory with --state."
        )));
    }
    let (state, mut report) = read_status(path, include_quiet_census)?;
    let location = state_location(None)?;
    let current = in_effect(location.clone())?;
    if same_state_file(path, &current) {
        let message = if replaces(path).is_some() {
            format!(
                "{named} is already the default inventory. To use {} again, {WAY_BACK}.",
                location.display()
            )
        } else {
            format!("{named} is already the default inventory. Name another one with --state.")
        };
        let extra = json!({"kind":"make-default","status":"already-current","changed":false,
            "message":message,"executes_searches":false});
        return Ok((report, extra, state));
    }
    let Some(target) = &state.target else {
        return Err(fail(&format!(
            "The inventory {named} has no confirmed target. Send it confirm-target and build its map first."
        )));
    };
    if state.active_pack.is_none() {
        return Err(fail(&format!(
            "The inventory {named} has no active pack. Import a pack into it or complete a discovery run with it first."
        )));
    }

    let file = location.with_file_name(CHOICE_FILE);
    let writer = inventory_writer(&file)?;
    // Read again under the lock: another switch may have finished in the meantime.
    let current = in_effect(location.clone())?;
    let previous = load_existing(&current).map_err(|error| {
        fail(&format!(
            "The present default inventory {} cannot be read, so its environment cannot be compared. Repair it, or move it away if it is no longer needed. {}",
            current.display(),
            error.message
        ))
    })?;
    if let Some(replaced) = previous.as_ref().and_then(|state| state.target.as_ref())
        && replaced.environment != target.environment
    {
        return Err(fail(&format!(
            "The inventory {named} is for {}, but the present default inventory {} is for {}. Only an inventory of the same environment can replace it.",
            json!(target.environment),
            current.display(),
            json!(replaced.environment)
        )));
    }
    let state_text = path
        .to_str()
        .ok_or_else(|| fail("Cannot resolve inventory state path."))?;
    let choice = serde_json::to_vec_pretty(&Choice {
        format: CHOICE_FORMAT.into(),
        schema_version: 1,
        state: state_text.into(),
    })
    .map_err(|_| fail("Cannot serialize the default inventory choice."))?;
    writer.commit_bytes(&choice, MAX_CHOICE_BYTES)?;

    let mut message = format!(
        "Everything that uses the default inventory now uses {named}, including hooks that are already installed. "
    );
    message.push_str(&if previous.is_some() {
        format!("{} stays as it was. ", current.display())
    } else {
        format!("There was no inventory at {}. ", current.display())
    });
    let mut extra = json!({"kind":"make-default","changed":true,
        "previous":previous.is_some().then_some(&current),"executes_searches":false});
    if let Some(detail) = &report.completion_detail
        && let Some(next) = &detail.next_action
    {
        message.push_str("The new map is not finished yet; still_open says what is missing. ");
        extra["still_open"] =
            json!({"expected_sources":detail.expected_sources_open,"next_action":next});
    }
    message.push_str(&format!("To switch back, {WAY_BACK}."));
    extra["message"] = json!(message);
    report.default_inventory = describe(path);
    Ok((report, extra, state))
}

/// The default location, when `path` names it or the inventory chosen in its place.
pub(super) fn restorable(path: &Path) -> Result<PathBuf, Diagnostic> {
    let location = state_location(None)?;
    if same_state_file(path, &location) || replaces(path).is_some() {
        Ok(location)
    } else {
        Err(fail(&format!(
            "restore-default changes which inventory is the default, and {} is not. Send it without --state.",
            path.display()
        )))
    }
}

pub(super) fn restore_default(
    path: &Path,
    include_quiet_census: bool,
) -> Result<(InventoryStatus, Value, InventoryState), Diagnostic> {
    let location = restorable(path)?;
    let named = location.display();
    let file = location.with_file_name(CHOICE_FILE);
    let changed = std::fs::symlink_metadata(&file).is_ok();
    let mut previous = None;
    if changed {
        let _writer = inventory_writer(&file)?;
        previous = read_choice(&file).ok().flatten();
        let directory = file.parent().expect("The choice file is in a directory");
        storage::remove_in(directory, &file)
            .and_then(|()| storage::sync_directory(directory))
            .map_err(|error| {
                storage::access_error("LOCAL_IO", "cannot be removed", &file, &error)
            })?;
    }
    let (state, report) = read_status(&location, include_quiet_census).map_err(|mut error| {
        error.message = format!(
            "Everything that uses the default inventory reads {named} again, but that file has a problem. {}",
            error.message
        );
        error
    })?;
    let mut message = if changed {
        format!("Everything that uses the default inventory uses {named} again.")
    } else {
        format!("{named} is already the default inventory.")
    };
    if let Some(previous) = previous.as_ref().filter(|state| state.is_file()) {
        message.push_str(&format!(" {} stays as it was.", previous.display()));
    }
    if !crate::setup_cli::private_input_exists(&location)? {
        message.push_str(" There is no inventory there yet.");
    }
    let mut extra = json!({"kind":"restore-default","changed":changed,"previous":previous,
        "message":message,"executes_searches":false});
    if !changed {
        extra["status"] = json!("already-current");
    }
    Ok((report, extra, state))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cqlmatic::{contracts::Scope, inventory::InventoryHint};

    /// Runs `body` in a process of its own, whose default location is in an empty folder.
    fn with_default_location(test: &str, body: impl FnOnce(&Path)) {
        const FOLDER: &str = "CQLMATIC_TEST_DEFAULT_INVENTORY";
        if let Some(folder) = std::env::var_os(FOLDER) {
            return body(Path::new(&folder));
        }
        let folder = std::env::temp_dir().join(format!("cqlmatic-{test}-{}", std::process::id()));
        std::fs::create_dir(&folder).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "--nocapture"])
            .arg(format!("inventory_cli::default_inventory::tests::{test}"))
            .env(FOLDER, &folder)
            .env("LOCALAPPDATA", &folder)
            .env("XDG_DATA_HOME", &folder)
            .output()
            .unwrap();
        std::fs::remove_dir_all(&folder).unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{output:?}"
        );
    }

    /// An inventory with a map of one source. Returns the content digest of that map.
    fn build(state: &Path, type_: &str) -> String {
        let environment = json!({"cloud":"us1","tenant":"0".repeat(32),"view":"search-all"});
        let date = "2026-12-01T00:00:00Z";
        let map = Pack::new(
            serde_json::from_value(environment.clone()).unwrap(),
            date.into(),
            cqlmatic::environment::PackData {
                sources: vec![json!({"id":"env:source:one","kind":"source","name":type_,
                    "selectors":{"repo":"synthetic_repo","type":type_},
                    "inventory_status":"observed-only","evidence":{"observed":true},
                    "provenance_ids":["prov:sample"]})],
                fields: vec![
                    json!({"id":"env:field:one:user","source_id":"env:source:one",
                    "path":"user","data_type":"string","is_tag":false,"evidence_kind":"observed",
                    "coverage":{"observed":true,"rate":0.5},"provenance_ids":["prov:sample"]}),
                ],
                provenance: vec![json!({"id":"prov:sample","source_type":"ngsiem-api",
                    "canonical_source":"Synthetic source measurement","retrieved_at":date,
                    "redaction_status":"none","coverage_status":"complete"})],
                ..Default::default()
            },
        )
        .unwrap();
        let file = state.with_extension("pack.json");
        storage::Writer::acquire(&file)
            .unwrap()
            .commit(&map)
            .unwrap();
        for action in [
            json!({"kind":"confirm-target","environment":environment,"scope":"selected-sources",
                "context":"Synthetic target",
                "expected_sources":[{"repo":"synthetic_repo","type":type_}]}),
            json!({"kind":"import-pack","mode":"update","pack_file":file}),
        ] {
            apply_request(
                state,
                serde_json::from_value(action).unwrap(),
                MAX_STATE_BYTES,
            )
            .unwrap();
        }
        map.content_digest
    }

    #[test]
    fn leads_are_saved_into_the_inventory_they_were_checked_against() {
        with_default_location(
            "leads_are_saved_into_the_inventory_they_were_checked_against",
            |folder| {
                let (old, new) = (state_path(None).unwrap(), folder.join("new.json"));
                let old_map = build(&old, "old-parser");
                build(&new, "new-parser");
                let mut context = cqlmatic::contracts::Context::default();
                let (read, _) = crate::select_inventory(None, &mut context, None).unwrap();
                make_default(&new, true).unwrap();
                let untouched = std::fs::read(&new).unwrap();
                crate::save_inventory_hints(
                    &read.unwrap(),
                    vec![],
                    vec![InventoryHint {
                        source: Scope {
                            repo: Some("synthetic_repo".into()),
                            type_: Some("old-parser".into()),
                            ..Scope::default()
                        },
                        fields: vec!["unlisted".into()],
                    }],
                )
                .unwrap();
                let saved = load(&old).unwrap();
                assert_eq!(saved.active_pack.unwrap().content_digest, old_map);
                assert_eq!(saved.unverified_leads.len(), 1);
                assert_eq!(std::fs::read(&new).unwrap(), untouched);
            },
        );
    }

    #[test]
    fn two_switches_at_once_never_leave_a_choice_of_the_default_location() {
        with_default_location(
            "two_switches_at_once_never_leave_a_choice_of_the_default_location",
            |folder| {
                let (old, new) = (state_path(None).unwrap(), folder.join("new.json"));
                build(&old, "old-parser");
                build(&new, "new-parser");
                // The first switch names no inventory. The second one finishes before it goes on.
                let first = state_path(None).unwrap();
                make_default(&new, true).unwrap();
                let (_, reply, _) = make_default(&first, true).unwrap();
                assert_eq!(reply["changed"], false, "{reply}");
                assert_eq!(state_path(None).unwrap(), new);
            },
        );
    }
}

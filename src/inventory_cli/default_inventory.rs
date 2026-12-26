//! Which inventory is the default. Choosing another one writes one small file beside the default
//! state file, so everything that names that location follows it, installed hooks included.
use super::*;
use crate::capture_cli::same_state_file;

const CHOICE_FORMAT: &str = "cqlmatic-default-inventory";
const MAX_CHOICE_BYTES: u64 = 256 * 1024;
const UNUSABLE: &str = "INVENTORY_DEFAULT";
/// Starts the part of a read failure that names the chosen inventory. Brief output drops it.
pub(super) const CHOSEN_NOTE: &str = " This inventory is chosen as the default: ";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Choice {
    format: String,
    schema_version: u32,
    /// The state file that the choice stands beside.
    replaces: PathBuf,
    /// The state file to use instead.
    state: PathBuf,
}

/// The inventory a command works on. A command looks it up once, when it starts, and passes it
/// on, so a switch in the meantime cannot mix two inventories.
#[derive(Clone)]
pub(crate) struct Selected {
    /// The state file as the command names it, or the default location.
    pub(super) named: PathBuf,
    /// The state file to read and write.
    pub(crate) path: PathBuf,
    /// The state file it stands in for, when it is the chosen default inventory.
    pub(crate) replaces: Option<PathBuf>,
}

impl Selected {
    /// A state file to use as given, whatever is chosen in its place.
    pub(crate) fn given(path: PathBuf) -> Self {
        Self {
            named: path.clone(),
            path,
            replaces: None,
        }
    }

    pub(super) fn report(&self) -> Option<DefaultInventory> {
        self.replaces.as_ref().map(|replaces| DefaultInventory {
            state: self.path.display().to_string(),
            replaces: replaces.display().to_string(),
        })
    }

    /// The refusal when the chosen inventory, which stands in for `location`, does not exist.
    pub(crate) fn missing(&self, location: &Path) -> Diagnostic {
        unusable(format!(
            "The inventory chosen as the default, {}, does not exist. Put that file back, or {} to use the inventory at {} again.",
            self.path.display(),
            way_back(location),
            location.display()
        ))
    }

    /// Refuses a chosen inventory that does not exist. Installed hooks would use a new one there at
    /// once, with an empty map or for another tenant.
    pub(super) fn require(&self) -> Result<(), Diagnostic> {
        match &self.replaces {
            Some(location) if is_gone(&self.path) => Err(self.missing(location)),
            _ => Ok(()),
        }
    }

    /// Adds the chosen file and the way back to a failure to read it.
    pub(crate) fn explain(&self, mut error: Diagnostic) -> Diagnostic {
        if let Some(location) = &self.replaces {
            error.message.push_str(&format!(
                "{CHOSEN_NOTE}{}. Repair it, or {} to use the inventory at {} again.",
                self.path.display(),
                way_back(location),
                location.display()
            ));
        }
        error
    }

    /// The same for a failure that can have another cause than the chosen file.
    pub(super) fn explain_if_unreadable(&self, error: Diagnostic) -> Diagnostic {
        if self.replaces.is_some()
            && read_status(&self.path, false).is_err_and(|found| found.message == error.message)
        {
            return self.explain(error);
        }
        error
    }
}

/// The file that says which inventory stands in for `state`.
fn choice_file(state: &Path) -> Option<PathBuf> {
    let mut name = state.file_name()?.to_os_string();
    name.push(".replaced-by");
    Some(state.with_file_name(name))
}

/// The choice beside `state`. One that was copied with its folder names another place and does
/// not count.
fn choice_beside(state: &Path) -> Result<Option<Choice>, Diagnostic> {
    let Some(file) = choice_file(state) else {
        return Ok(None);
    };
    if std::fs::symlink_metadata(&file).is_err() {
        return Ok(None);
    }
    let choice = match storage::read_bytes(&file, MAX_CHOICE_BYTES) {
        Ok(bytes) => serde_json::from_slice::<Choice>(&bytes).ok(),
        // The choice can be taken back between looking for the file and reading it.
        Err(_)
            if std::fs::symlink_metadata(&file)
                .is_err_and(|error| error.kind() == io::ErrorKind::NotFound) =>
        {
            return Ok(None);
        }
        Err(_) => None,
    };
    let choice = choice
        .filter(|choice| choice.format == CHOICE_FORMAT && choice.schema_version == 1)
        .filter(|choice| choice.replaces.is_absolute() && choice.state.is_absolute())
        .ok_or_else(|| {
            unusable(format!(
                "The file that names the default inventory, {}, cannot be read. To use the inventory at {} again, {}.",
                file.display(),
                state.display(),
                way_back(state)
            ))
        })?;
    let own_place = choice_file(&choice.replaces).is_some_and(|own| same_state_file(&file, &own));
    Ok(own_place.then_some(choice))
}

fn unusable(message: String) -> Diagnostic {
    Diagnostic::error(UNUSABLE, message)
}

/// How to use the inventory at `location` again.
pub(super) fn way_back(location: &Path) -> String {
    if state_location(None).is_ok_and(|default| same_state_file(&default, location)) {
        "send the inventory action restore-default without --state".into()
    } else {
        format!(
            "send the inventory action restore-default with --state {}",
            location.display()
        )
    }
}

/// The inventory to use for the state file that a command names: the one chosen in its place, or
/// the file itself. The choice of the chosen inventory's own location is not followed.
pub(crate) fn follow(named: PathBuf) -> Result<Selected, Diagnostic> {
    let selected = match choice_beside(&named)? {
        Some(choice) => Selected {
            named,
            path: choice.state,
            replaces: Some(choice.replaces),
        },
        None => Selected {
            replaces: replaced_by(&named),
            path: named.clone(),
            named,
        },
    };
    // Also when a command names the chosen file itself.
    selected.require()?;
    Ok(selected)
}

fn is_gone(state: &Path) -> bool {
    std::fs::symlink_metadata(state).is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
}

/// Refuses a write that would start the chosen inventory again, also when its file went away after
/// the command looked it up.
pub(super) fn refuse_new_start(state: &Path) -> Result<(), Diagnostic> {
    if is_gone(state) {
        follow(state.to_owned())?;
    }
    Ok(())
}

/// The default location, when `state` is the inventory chosen in its place.
fn replaced_by(state: &Path) -> Option<PathBuf> {
    let location = state_location(None).ok()?;
    let choice = choice_beside(&location).ok()??;
    same_state_file(state, &choice.state).then_some(location)
}

/// Whether a failure names the chosen inventory or the choice itself, with the way back.
pub(crate) fn is_explained(error: &Diagnostic) -> bool {
    error.code == UNUSABLE || error.message.contains(CHOSEN_NOTE)
}

/// What brief output says instead of a failure that names a file of the inventory.
pub(crate) fn brief_message(error: &Diagnostic) -> Option<String> {
    const BACK: &str = "send the inventory action restore-default to use the inventory at the default location again.";
    if error.code == UNUSABLE {
        return Some(format!(
            "The chosen default inventory cannot be used. Put its file back, or {BACK} Full output names the file."
        ));
    }
    let (reason, chosen) = match error.message.split_once(CHOSEN_NOTE) {
        Some((reason, _)) => (reason, true),
        None => (error.message.as_str(), false),
    };
    let reason = match reason.split_once("Storage location ") {
        Some((before, _)) => format!("{before}The storage location is inaccessible."),
        None if chosen => reason.to_owned(),
        None => return None,
    };
    let back = if chosen {
        format!(" This inventory is chosen as the default. Repair it, or {BACK}")
    } else {
        String::new()
    };
    Some(format!("{reason}{back} Full output names the file."))
}

/// The run that the present default inventory would leave open. An error while its search still
/// waits for an answer: after a switch, the answer would go to the other inventory.
fn unfinished_run(present: &InventoryState, path: &Path) -> Result<Option<usize>, Diagnostic> {
    let now = discovery::timestamp();
    for (index, run) in present.discovery_runs.iter().enumerate() {
        if run.pruned_at.is_some() {
            continue;
        }
        // A checkpoint that cannot be read takes no answer.
        let Ok(relay) = inspect_selected_run_readonly(present, index) else {
            continue;
        };
        if let Some(probe) = mcp::outstanding_probe_id(&relay)
            && !mcp::time_limit_passed(&relay, &now)
        {
            return Err(fail(&format!(
                "Discovery run_index {index} of the present default inventory {} waits for the answer to its search {probe}. After a switch, that answer would go to the wrong inventory. Submit it with next-probe. If the search was cancelled, report that with settle-cancelled-discovery. Then send make-default again. It is also accepted once the time limit of the run has passed.",
                path.display()
            )));
        }
    }
    Ok(match retained_blocker(present, path, &now) {
        Some(RetainedRun::Settle(index)) => Some(index),
        _ => None,
    })
}

pub(super) fn make_default(
    selected: &Selected,
    include_quiet_census: bool,
) -> Result<(InventoryStatus, Value, InventoryState), Diagnostic> {
    let path = selected.path.as_path();
    let named = path.display();
    if !crate::setup_cli::private_input_exists(path)? {
        return Err(fail(&format!(
            "The inventory {named} does not exist. Name the finished inventory with --state."
        )));
    }
    let (state, mut report) = read_status(path, include_quiet_census)?;
    report.default_inventory = selected.report();
    let location = state_location(None)?;
    let unchanged = |message: String| {
        json!({"kind":"make-default","status":"already-current","changed":false,
            "message":message,"executes_searches":false})
    };
    let already_chosen = || {
        unchanged(format!(
            "{named} is already the default inventory. To use {} again, {}.",
            location.display(),
            way_back(&location)
        ))
    };
    // A choice that names its own place would lead nowhere, whatever another switch does meanwhile.
    if same_state_file(&selected.named, &location) || same_state_file(path, &location) {
        let extra = match selected.replaces {
            Some(_) => already_chosen(),
            None => unchanged(format!(
                "{named} is the default location, so nothing was changed. Name another inventory with --state."
            )),
        };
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

    let file =
        choice_file(&location).ok_or_else(|| fail("Cannot resolve inventory state path."))?;
    let writer = inventory_writer(&file)?;
    // The present default is read under the lock, so another switch cannot change it meanwhile.
    let current = follow(location.clone())?;
    let choice = Selected {
        named: path.to_owned(),
        path: path.to_owned(),
        replaces: Some(location.clone()),
    };
    report.default_inventory = choice.report();
    if same_state_file(path, &current.path) {
        return Ok((report, already_chosen(), state));
    }
    let previous = load_existing(&current.path).map_err(|error| {
        fail(&format!(
            "The present default inventory {} cannot be read, so its environment cannot be compared. Repair it, or move it away if it is no longer needed. {}",
            current.path.display(),
            current.explain(error).message
        ))
    })?;
    if let Some(present) = previous
        .as_ref()
        .and_then(|previous| previous.other_environment(&target.environment))
    {
        return Err(fail(&format!(
            "The inventory {named} is for {}, but the present default inventory {} is for {}. Only an inventory of the same environment can replace it.",
            json!(target.environment),
            current.path.display(),
            json!(present)
        )));
    }
    let unfinished_run = match &previous {
        Some(previous) => unfinished_run(previous, &current.path)?,
        None => None,
    };
    let bytes = serde_json::to_vec_pretty(&Choice {
        format: CHOICE_FORMAT.into(),
        schema_version: 1,
        replaces: location.clone(),
        state: path.to_owned(),
    })
    .map_err(|_| fail("Cannot serialize the default inventory choice."))?;
    writer.commit_bytes(&bytes, MAX_CHOICE_BYTES)?;

    let mut message = format!(
        "Everything that uses the default inventory now uses {named}. That includes installed hooks when the program they start is this release or a later one. An older program at a fixed path goes on with the earlier map until you update it. "
    );
    message.push_str(&if previous.is_some() {
        format!("{} stays as it was. ", current.path.display())
    } else {
        format!("There was no inventory at {}. ", current.path.display())
    });
    if let Some(index) = unfinished_run {
        message.push_str(&format!(
            "Its discovery run_index {index} is not finished; switch back to go on with it. "
        ));
    }
    let mut extra = json!({"kind":"make-default","changed":true,
        "previous":previous.is_some().then_some(&current.path),"executes_searches":false});
    let complete =
        report.full_map_complete || report.selected_scope_complete || report.quick_scope_complete;
    if let Some(completion) = report.known_quiet_completion() {
        message.push_str(&format!("The new map has {completion}. "));
    } else if !complete
        && let Some(detail) = &report.completion_detail
        && let Some(next) = &detail.next_action
    {
        message.push_str("The new map is not finished yet; still_open says what is missing. ");
        extra["still_open"] =
            json!({"expected_sources":detail.expected_sources_open,"next_action":next});
    }
    if current.replaces.is_some() {
        message.push_str(&format!(
            "To return to the inventory that was chosen before, send make-default with --state {}. ",
            current.path.display()
        ));
    }
    message.push_str(&format!(
        "To use the inventory at {} again, {}.",
        location.display(),
        way_back(&location)
    ));
    extra["message"] = json!(message);
    Ok((report, extra, state))
}

/// The state file whose choice `restore-default` takes away: the named one, or the default
/// location when the named file is that location or the inventory chosen in its place.
pub(super) fn restorable(named: &Path) -> Result<PathBuf, Diagnostic> {
    if choice_file(named).is_some_and(|file| std::fs::symlink_metadata(file).is_ok()) {
        return Ok(named.to_owned());
    }
    if let Some(location) = replaced_by(named) {
        return Ok(location);
    }
    match state_location(None) {
        Ok(location) if same_state_file(named, &location) => Ok(location),
        _ => Err(fail(&format!(
            "restore-default changes which inventory is the default, and no other inventory is chosen in place of {}. Send it without --state.",
            named.display()
        ))),
    }
}

/// Gives a file that is not a choice a free name beside it.
fn set_aside(file: &Path) -> io::Result<PathBuf> {
    let mut name = file.as_os_str().to_os_string();
    name.push(".unreadable");
    let mut kept = PathBuf::from(&name);
    let mut number = 2;
    while std::fs::symlink_metadata(&kept).is_ok() {
        let mut next = name.clone();
        next.push(format!("-{number}"));
        kept = next.into();
        number += 1;
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "The caller holds the writer lock of the choice, and no file has the new name."
    )]
    std::fs::rename(file, &kept)?;
    Ok(kept)
}

pub(super) fn restore_default(
    named: &Path,
    include_quiet_census: bool,
) -> Result<(InventoryStatus, Value, InventoryState), Diagnostic> {
    let location = restorable(named)?;
    let named = location.display();
    let file =
        choice_file(&location).ok_or_else(|| fail("Cannot resolve inventory state path."))?;
    let changed = std::fs::symlink_metadata(&file).is_ok();
    let mut previous = None;
    let mut kept = String::new();
    if changed {
        let _writer = inventory_writer(&file)?;
        let directory = file.parent().expect("The choice file is in a directory");
        match choice_beside(&location) {
            Ok(choice) => {
                previous = choice.map(|choice| choice.state);
                storage::remove_in(directory, &file)
            }
            Err(_) => set_aside(&file).map(|name| {
                kept = format!(
                    " The file that could not be read as a choice is now {}.",
                    name.display()
                );
            }),
        }
        .and_then(|()| storage::sync_directory(directory))
        .map_err(|error| {
            storage::access_error("LOCAL_IO", "cannot be taken away", &file, &error)
        })?;
    }
    let (state, report) = read_status(&location, include_quiet_census).map_err(|mut error| {
        error.message = format!(
            "Everything that uses the default inventory reads {named} again, but that file has a problem. {}{kept}",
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
    message.push_str(&kept);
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
                make_default(&follow(new.clone()).unwrap(), true).unwrap();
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
    fn a_chosen_inventory_that_goes_away_is_not_started_again() {
        with_default_location(
            "a_chosen_inventory_that_goes_away_is_not_started_again",
            |folder| {
                let (old, new) = (
                    state_path(None).unwrap(),
                    folder.join("newer").join("state.json"),
                );
                build(&old, "old-parser");
                std::fs::create_dir(new.parent().unwrap()).unwrap();
                build(&new, "new-parser");
                make_default(&follow(new.clone()).unwrap(), true).unwrap();
                // An open menu has looked the inventory up before its folder goes away.
                let selected = selected_state(None).unwrap();
                std::fs::remove_dir_all(new.parent().unwrap()).unwrap();
                for found_again in [true, false] {
                    if !found_again {
                        // A command with another default location cannot look the choice up again.
                        std::fs::remove_file(choice_file(&old).unwrap()).unwrap();
                    }
                    for action in [
                        json!({"kind":"set-discovery-mode","mode":"full"}),
                        json!({"kind":"batch","actions":[
                            {"kind":"reconcile","reviewed_at":"2026-12-02T00:00:00Z"}]}),
                    ] {
                        let result = act(
                            &selected,
                            serde_json::from_value(action.clone()).unwrap(),
                            true,
                        );
                        assert!(!new.parent().unwrap().exists(), "{found_again} {action}");
                        assert_eq!(result.unwrap_err().code, UNUSABLE, "{action}");
                    }
                }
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
                let first = selected_state(None).unwrap();
                make_default(&follow(new.clone()).unwrap(), true).unwrap();
                let (_, reply, _) = make_default(&first, true).unwrap();
                assert_eq!(reply["changed"], false, "{reply}");
                assert_eq!(state_path(None).unwrap(), new);
            },
        );
    }
}

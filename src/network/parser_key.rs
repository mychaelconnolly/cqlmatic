//! Parser credentials stay separate from both inventory state and MCP setup.
use super::{
    Cloud, Credentials, Diagnostic, EnvironmentId, api_base_url, same_account, sha256_hex,
};
use keyring_core::{CredentialStore, Entry, Error};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

const SERVICE: &str = "CQLmatic";
// Windows caps a generic credential blob at 5 * 512 bytes.
const MAX_BLOB: usize = 2560;

pub struct ParserKeyStore {
    entry: Entry,
    /// The entry that earlier releases named after the path as it was typed.
    earlier: Option<Entry>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedKey {
    client_id: String,
    client_secret: String,
    cloud: Cloud,
    tenant: Option<String>,
}

fn unavailable(_: Error) -> Diagnostic {
    Diagnostic::error(
        "AUTH_STORE",
        "Can't access secure storage. Unlock it and try again, or choose Use once in env inventory --setup-key.",
    )
}

fn account(path: &Path) -> String {
    format!("parser-{}", sha256_hex(path.as_os_str().as_encoded_bytes()))
}

/// The path as the file system knows it. Another letter case or a link names the same inventory.
/// The file and its folder may not exist yet.
fn real_path(path: &Path) -> PathBuf {
    let known = |folder: &Path| {
        let mut real = fs::canonicalize(folder).ok()?;
        real.extend(path.strip_prefix(folder).ok()?);
        Some(real)
    };
    let real = path
        .ancestors()
        .find_map(known)
        .unwrap_or_else(|| path.into());
    // Windows ignores letter case, and saving the inventory can change how its name is spelled.
    if cfg!(windows) {
        real.as_os_str().to_ascii_lowercase().into()
    } else {
        real
    }
}

/// The names of an inventory's entry: the one in use, and the earlier one when it differs.
fn accounts(inventory: &Path) -> (String, Option<String>) {
    let (real, typed) = (account(&real_path(inventory)), account(inventory));
    let earlier = (typed != real).then_some(typed);
    (real, earlier)
}

impl ParserKeyStore {
    pub fn open(inventory: &Path) -> Result<Self, Diagnostic> {
        #[cfg(target_os = "macos")]
        use apple_native_keyring_store::keychain::Store;
        #[cfg(windows)]
        use windows_native_keyring_store::Store;
        #[cfg(all(unix, not(target_os = "macos")))]
        use zbus_secret_service_keyring_store::Store;
        let store: Arc<CredentialStore> = Store::new().map_err(unavailable)?;
        let entry = |user: String| {
            #[cfg(windows)]
            let entry = Entry::new_in_store_with_modifiers(
                &store,
                SERVICE,
                &user,
                &std::collections::HashMap::from([("persistence", "Local")]),
            );
            #[cfg(not(windows))]
            let entry = Entry::new_in_store(&store, SERVICE, &user);
            entry.map_err(unavailable)
        };
        let (user, earlier) = accounts(inventory);
        Ok(Self {
            entry: entry(user)?,
            earlier: earlier.map(entry).transpose()?,
        })
    }

    fn read(&self) -> Result<Option<Vec<u8>>, Diagnostic> {
        for entry in std::iter::once(&self.entry).chain(&self.earlier) {
            match entry.get_secret() {
                Ok(bytes) => return Ok(Some(bytes)),
                Err(Error::NoEntry) => {}
                Err(error) => return Err(unavailable(error)),
            }
        }
        Ok(None)
    }

    /// Compare again under the inventory writer lock before replacing an existing key.
    pub fn revision(&self) -> Result<Option<String>, Diagnostic> {
        Ok(self.read()?.map(|bytes| sha256_hex(&bytes)))
    }

    pub fn save(
        &self,
        credentials: Credentials,
        cloud: Cloud,
        identity: Option<&EnvironmentId>,
        previous: Option<String>,
    ) -> Result<(), Diagnostic> {
        if let Some(target) = identity {
            credentials.validate_for(target)?;
        }
        if credentials.base_url.as_deref() != Some(api_base_url(cloud))
            || credentials.member_cid.is_some()
        {
            return Err(Diagnostic::error(
                "AUTH_CLOUD",
                "Use the API key for this cloud and account.",
            ));
        }
        if self.revision()? != previous {
            return Err(Diagnostic::error(
                "AUTH_CHANGED",
                "The saved key changed. Start setup again.",
            ));
        }
        self.write(&SavedKey {
            client_id: credentials.client_id,
            client_secret: credentials.client_secret,
            cloud,
            tenant: identity.map(|id| id.tenant.clone()),
        })
    }

    fn write(&self, key: &SavedKey) -> Result<(), Diagnostic> {
        let bytes = serde_json::to_vec(key).expect("credential strings serialize");
        if bytes.len() > MAX_BLOB {
            return Err(Diagnostic::error(
                "AUTH_SIZE",
                "Key too long to save. Check the values or choose Use once.",
            ));
        }
        self.entry.set_secret(&bytes).map_err(unavailable)?;
        if let Some(earlier) = &self.earlier {
            // The key that counts is saved. An entry that stays is only a leftover.
            let _ = earlier.delete_credential();
        }
        Ok(())
    }

    /// Use under the inventory writer lock, only for an explicitly requested parser read.
    pub fn load(&self, target: &EnvironmentId) -> Result<Credentials, Diagnostic> {
        let raw = self.read()?.ok_or_else(|| Diagnostic::error(
            "AUTH_MISSING", "No key saved for this inventory. Run env inventory --setup-key in your own terminal."
        ))?;
        let mut key: SavedKey = serde_json::from_slice(&raw).map_err(|_| {
            Diagnostic::error(
                "AUTH_STORE_DATA",
                "Can't read this key. Replace it with env inventory --setup-key.",
            )
        })?;
        if key
            .tenant
            .as_deref()
            .is_some_and(|tenant| !same_account(tenant, &target.tenant))
        {
            return Err(Diagnostic::error(
                "AUTH_ACCOUNT",
                "This key is saved for a different account. Check the target or run env inventory --setup-key.",
            ));
        }
        let credentials =
            Credentials::parser_key(key.client_id.clone(), key.client_secret.clone(), key.cloud)?;
        credentials.validate_for(target)?;
        if key.tenant.is_none() {
            // Setup may precede target selection. Pin on the first approved use.
            key.tenant = Some(target.tenant.clone());
            self.write(&key)?;
        }
        Ok(credentials)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock() -> ParserKeyStore {
        let store: Arc<CredentialStore> = keyring_core::mock::Store::new().unwrap();
        ParserKeyStore {
            entry: Entry::new_in_store(&store, SERVICE, "sample").unwrap(),
            earlier: None,
        }
    }

    fn target() -> EnvironmentId {
        EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "a".repeat(32),
            view: "search-all".into(),
        }
    }

    fn sample() -> Credentials {
        Credentials::parser_key("sample".into(), "synthetic".into(), Cloud::Us1).unwrap()
    }

    fn round_trip(store: &ParserKeyStore) {
        let id = target();
        assert!(store.revision().unwrap().is_none());
        assert_eq!(store.load(&id).err().unwrap().code, "AUTH_MISSING");
        store.save(sample(), id.cloud, Some(&id), None).unwrap();
        assert_eq!(
            store
                .save(sample(), id.cloud, Some(&id), None)
                .unwrap_err()
                .code,
            "AUTH_CHANGED"
        );
        let first = store.load(&id).unwrap();
        assert!(first.client_id == "sample" && first.client_secret == "synthetic");
        let mut other = id.clone();
        other.tenant = "b".repeat(32);
        assert_eq!(store.load(&other).err().unwrap().code, "AUTH_ACCOUNT");
        let new = Credentials::parser_key("other".into(), "replacement".into(), id.cloud).unwrap();
        store
            .save(new, id.cloud, Some(&other), store.revision().unwrap())
            .unwrap();
        assert!(store.load(&other).unwrap().client_secret == "replacement");
        store.entry.delete_credential().unwrap();
        assert!(store.revision().unwrap().is_none());
    }

    #[test]
    fn parser_key_round_trip_and_replacement() {
        round_trip(&mock());
        assert_ne!(account(Path::new("a/state")), account(Path::new("b/state")));
        assert!(!account(Path::new("private/state")).contains("private"));
    }

    #[test]
    fn another_spelling_of_the_path_names_the_same_key() {
        let folder =
            std::env::temp_dir().join(format!("cqlmatic-parser-key-{}", std::process::id()));
        fs::create_dir(&folder).unwrap();
        #[cfg(unix)]
        let typed = folder.join("link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&folder, &typed).unwrap();
        #[cfg(not(unix))]
        let typed = folder.clone();

        // A key can be saved before the inventory and its folder exist.
        let typed = typed.join("new").join("state.json");
        let names = accounts(&typed);
        assert_eq!(names.1, Some(account(&typed)));
        let state = folder.join("new").join("state.json");
        fs::create_dir(folder.join("new")).unwrap();
        fs::write(&state, "{}").unwrap();
        assert_eq!(accounts(&typed), names);
        assert_eq!(accounts(&state).0, names.0);
        assert_ne!(accounts(&folder.join("state.json")).0, names.0);

        let capitals = folder.join("NEW").join("STATE.JSON");
        if capitals.exists() {
            let earlier = Some(account(&capitals));
            assert_eq!(accounts(&capitals), (names.0.clone(), earlier));
            // Every change of an inventory replaces its file.
            fs::write(folder.join("new.tmp"), "{}").unwrap();
            fs::rename(folder.join("new.tmp"), &capitals).unwrap();
            assert_eq!(accounts(&state).0, names.0);
            assert_eq!(accounts(&capitals).0, names.0);
        }
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_key_under_the_earlier_name_is_found_and_moves_when_it_is_saved() {
        let saved = mock();
        saved
            .save(sample(), Cloud::Us1, Some(&target()), None)
            .unwrap();
        let store = ParserKeyStore {
            earlier: Some(saved.entry),
            ..mock()
        };
        assert!(store.load(&target()).unwrap().client_secret == "synthetic");
        assert_eq!(
            store
                .save(sample(), Cloud::Us1, Some(&target()), None)
                .unwrap_err()
                .code,
            "AUTH_CHANGED"
        );
        let new = Credentials::parser_key("other".into(), "new".into(), Cloud::Us1).unwrap();
        let previous = store.revision().unwrap();
        store
            .save(new, Cloud::Us1, Some(&target()), previous)
            .unwrap();
        assert!(store.load(&target()).unwrap().client_secret == "new");
        let earlier = store.earlier.as_ref().unwrap();
        assert!(matches!(earlier.get_secret(), Err(Error::NoEntry)));
        // A leftover under the earlier name no longer counts.
        earlier.set_secret(b"synthetic").unwrap();
        assert!(store.load(&target()).unwrap().client_secret == "new");
    }

    #[test]
    fn setup_before_target_pins_on_first_matching_use() {
        let store = mock();
        let mut id = target();
        store.save(sample(), id.cloud, None, None).unwrap();
        let revision = store.revision().unwrap();
        id.cloud = Cloud::Eu1;
        assert_eq!(store.load(&id).err().unwrap().code, "AUTH_CLOUD");
        id.cloud = Cloud::Us1;
        id.tenant = format!("api-client:{}", "0".repeat(64));
        assert_eq!(store.load(&id).err().unwrap().code, "AUTH_ACCOUNT");
        assert_eq!(store.revision().unwrap(), revision);
        store.load(&target()).unwrap();
        assert_eq!(store.load(&id).err().unwrap().code, "AUTH_ACCOUNT");
        assert_ne!(store.revision().unwrap(), revision);
    }

    #[test]
    fn locked_corrupt_or_oversized_entries_never_fall_back_or_echo_values() {
        let store = mock();
        let cred = store
            .entry
            .as_any()
            .downcast_ref::<keyring_core::mock::Cred>()
            .unwrap();
        cred.set_error(Error::Invalid("sample".into(), "synthetic".into()));
        let err = store.revision().unwrap_err();
        assert_eq!(err.code, "AUTH_STORE");
        assert!(!err.message.contains("synthetic"));
        let huge =
            Credentials::parser_key("sample".into(), "x".repeat(MAX_BLOB), Cloud::Us1).unwrap();
        assert_eq!(
            store.save(huge, Cloud::Us1, None, None).unwrap_err().code,
            "AUTH_SIZE"
        );
        assert!(store.revision().unwrap().is_none());
        store.entry.set_secret(b"synthetic").unwrap();
        let err = store.load(&target()).err().unwrap();
        assert_eq!(err.code, "AUTH_STORE_DATA");
        assert!(!err.message.contains("synthetic"));
    }

    #[test]
    #[ignore = "requires an unlocked native credential store"]
    fn native_parser_key_round_trip() {
        let unique = format!(
            "cqlmatic-test-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
        );
        let path = std::env::temp_dir().join(unique);
        let store = ParserKeyStore::open(&path).unwrap();
        assert!(store.revision().unwrap().is_none());
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| round_trip(&store)));
        if let Err(error) = result {
            let _ = store.entry.delete_credential();
            std::panic::resume_unwind(error);
        }
        assert!(
            ParserKeyStore::open(&path)
                .unwrap()
                .revision()
                .unwrap()
                .is_none()
        );
    }
}

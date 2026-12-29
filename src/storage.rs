//! Protected local snapshots. All writers share one persistent lock inode.
pub mod import;

use crate::{
    contracts::Diagnostic,
    environment::{MAX_PACK_BYTES, Pack, PackData},
};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

pub fn sync_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?
            .sync_all()
    }
    #[cfg(not(windows))]
    {
        File::open(path)?.sync_all()
    }
}

/// Removes a file only if its path names a direct child of `directory`.
pub fn remove_in(directory: &Path, file: &Path) -> std::io::Result<()> {
    if file.parent() != Some(directory) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "File must be directly inside the owning directory",
        ));
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "The caller supplies the owning directory and the file must be its direct child."
    )]
    fs::remove_file(file)
}

/// Creates a file or directory under a numbered name that is still free. A stopped command can
/// leave its own behind, and a later command can get the same process number.
pub fn create_numbered<T>(
    next: &AtomicU64,
    mut create: impl FnMut(u64) -> std::io::Result<T>,
) -> std::io::Result<T> {
    loop {
        match create(next.fetch_add(1, Ordering::Relaxed)) {
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            created => return created,
        }
    }
}

fn io(context: &str, e: std::io::Error) -> Diagnostic {
    Diagnostic::error("LOCAL_IO", format!("{context}: {e}"))
}

fn snapshot_write_error(path: &Path, action: &str, error: std::io::Error) -> Diagnostic {
    Diagnostic::error("LOCAL_IO", format!("{action} {path:?}: {error}."))
}

fn replace_snapshot(
    windows: bool,
    mut rename: impl FnMut() -> std::io::Result<()>,
    mut wait: impl FnMut(Duration),
) -> std::io::Result<()> {
    for delay in [50, 100, 200, 400, 800, 1000, 1000, 1000] {
        match rename() {
            Err(error) if windows && matches!(error.raw_os_error(), Some(5 | 32)) => {
                wait(Duration::from_millis(delay));
            }
            result => return result,
        }
    }
    rename()
}

/// Activates a fully written candidate, retrying transient Windows sharing failures.
pub fn replace_file(candidate: &Path, destination: &Path) -> std::io::Result<()> {
    replace_snapshot(
        cfg!(windows),
        || {
            #[expect(
                clippy::disallowed_methods,
                reason = "The writer replaces its destination with the complete candidate file."
            )]
            fs::rename(candidate, destination)
        },
        std::thread::sleep,
    )
}

/// An access failure that names the location, so that a sandbox or device policy
/// blocking it can be adjusted.
pub fn access_error(code: &str, problem: &str, path: &Path, error: &std::io::Error) -> Diagnostic {
    let hint = if error.kind() == std::io::ErrorKind::PermissionDenied {
        " If a sandbox or device policy blocks this location, allow it there or choose another location."
    } else {
        ""
    };
    Diagnostic::error(
        code,
        format!("Storage location {path:?} {problem}: {error}.{hint}"),
    )
}

fn linked(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

pub fn path_identity(path: &Path) -> Result<PathBuf, Diagnostic> {
    match fs::canonicalize(path) {
        Ok(path) => return Ok(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(io("Cannot resolve writer destination", error)),
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent =
        fs::canonicalize(parent).map_err(|error| io("Cannot resolve writer directory", error))?;
    Ok(parent.join(
        path.file_name().ok_or_else(|| {
            Diagnostic::error("LOCAL_PATH", "Writer destination needs a filename.")
        })?,
    ))
}
pub fn read_bytes(path: &Path, limit: u64) -> Result<Vec<u8>, Diagnostic> {
    let meta = fs::symlink_metadata(path).map_err(|e| io("Cannot inspect input", e))?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(Diagnostic::error(
            "LOCAL_FILE_TYPE",
            "Input must be a regular file, not a symlink.",
        ));
    }
    if meta.len() > limit {
        return Err(Diagnostic::error(
            "LOCAL_SIZE",
            "File exceeds the configured byte budget.",
        ));
    }
    let f = File::open(path).map_err(|e| io("Cannot open input", e))?;
    let mut out = Vec::new();
    f.take(limit + 1)
        .read_to_end(&mut out)
        .map_err(|e| io("Cannot read input", e))?;
    if out.len() as u64 > limit {
        return Err(Diagnostic::error(
            "LOCAL_SIZE",
            "Input grew beyond the byte budget.",
        ));
    }
    Ok(out)
}
/// Text that a person or another program saved, without the byte order mark that Windows PowerShell
/// and some editors put in front of UTF-8.
pub fn text_input(bytes: &[u8]) -> Result<&[u8], Diagnostic> {
    if bytes.starts_with(b"\xff\xfe") || bytes.starts_with(b"\xfe\xff") {
        return Err(Diagnostic::error("LOCAL_ENCODING", UTF16_INPUT));
    }
    Ok(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes))
}
pub const UTF16_INPUT: &str = "The input is UTF-16. Save it as UTF-8 and retry. In Windows PowerShell, use `Set-Content -Encoding UTF8` instead of `>`.";

/// [`read_bytes`] for a file that a person or another program saved.
pub fn read_text(path: &Path, limit: u64) -> Result<Vec<u8>, Diagnostic> {
    text_input(&read_bytes(path, limit)?).map(<[u8]>::to_vec)
}
pub fn read_pack(path: &Path) -> Result<Pack, Diagnostic> {
    let data = read_bytes(path, MAX_PACK_BYTES)?;
    decode_pack(text_input(&data)?)
}
pub fn decode_pack(bytes: &[u8]) -> Result<Pack, Diagnostic> {
    let p: Pack = serde_json::from_slice(bytes).map_err(|e| {
        Diagnostic::error(
            "PACK_JSON",
            misplaced_file(bytes, true)
                .map_or_else(|| format!("Invalid pack JSON: {e}"), str::to_owned),
        )
    })?;
    p.validate()?;
    Ok(p)
}
/// Explains one of CQLmatic's own files that was given in place of a map or of an inventory.
pub fn misplaced_file(bytes: &[u8], wants_map: bool) -> Option<&'static str> {
    #[derive(serde::Deserialize)]
    struct Header {
        format: Option<String>,
        content_digest: Option<String>,
    }
    let header: Header = serde_json::from_slice(bytes).ok()?;
    match (header.format.as_deref(), wants_map) {
        (Some("cqlmatic-inventory-state"), true) => Some(
            "This file is a saved inventory, not a map. Pass it with `--state` to `env inspect`, or with `--inventory-state` to `check`, `generate` and `assess`. The path of its map is `active_pack.path` in the output of `cqlmatic status --state FILE --json --summary`.",
        ),
        (Some("cqlmatic-mcp-state"), true) => Some(
            "This file is the checkpoint of a discovery run, not a map. The run writes its map to the file named in the checkpoint's `pack` field.",
        ),
        (Some("cqlmatic-mcp-state"), false) => {
            Some("This file is the checkpoint of a discovery run, not a saved inventory.")
        }
        (None, false) if header.content_digest.is_some() => Some(
            "This file is a map, not a saved inventory. Pass it to `env inspect` without `--state`, or with `--pack` to `check`, `generate` and `assess`.",
        ),
        _ => None,
    }
}

/// Checks the digest of a previously validated snapshot without building its records in memory.
/// Noncanonical snapshots and snapshots from unknown writers still need the ordinary decoder.
pub fn matches_retained_pack(
    bytes: &[u8],
    expected: &str,
    environment: &crate::contracts::EnvironmentId,
) -> bool {
    #[derive(serde::Deserialize)]
    struct Header<'a> {
        format_version: u32,
        producer_version: &'a str,
        profile_id: &'a str,
        knowledge_revision: &'a str,
        environment: crate::contracts::EnvironmentId,
        created_at: &'a str,
        content_digest: &'a str,
    }

    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let Ok(header) = serde_json::from_str::<Header<'_>>(text) else {
        return false;
    };
    if (header.producer_version != env!("CARGO_PKG_VERSION")
        && !crate::mcp::known_historical_producer(header.producer_version))
        || &header.environment != environment
        || header.content_digest != expected
        || crate::environment::validate_pack_header(
            header.format_version,
            &header.environment,
            header.profile_id,
            header.knowledge_revision,
            header.created_at,
        )
        .is_err()
    {
        return false;
    }
    let digest_field = format!("\"content_digest\": \"{expected}\"");
    let Some((before, after)) = text.split_once(&digest_field) else {
        return false;
    };
    use sha2::{Digest, Sha256};
    const BUFFER_BYTES: usize = 64 * 1024;
    let mut digest = Sha256::new();
    let mut buffer = Vec::with_capacity(BUFFER_BYTES);
    let mut append = |chunk: &[u8]| {
        if buffer.len() + chunk.len() > BUFFER_BYTES {
            digest.update(&buffer);
            buffer.clear();
        }
        if chunk.len() > BUFFER_BYTES {
            digest.update(chunk);
        } else {
            buffer.extend_from_slice(chunk);
        }
    };
    compact_json_chunks(before.as_bytes(), &mut append);
    append(br#""content_digest":"""#);
    compact_json_chunks(after.as_bytes(), append);
    digest.update(&buffer);
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(64);
    for byte in digest.finalize() {
        write!(hex, "{byte:02x}").expect("writing to a String cannot fail");
    }
    hex == expected
}

fn compact_json_chunks(bytes: &[u8], mut append: impl FnMut(&[u8])) {
    let mut in_string = false;
    for part in bytes.split_inclusive(|&byte| byte == b'"') {
        if in_string {
            append(part);
            if let Some(prefix) = part.strip_suffix(b"\"") {
                in_string = prefix
                    .iter()
                    .rev()
                    .take_while(|&&byte| byte == b'\\')
                    .count()
                    % 2
                    != 0;
            }
        } else {
            for token in part.split(|byte| matches!(byte, b' ' | b'\n' | b'\r' | b'\t')) {
                if !token.is_empty() {
                    append(token);
                }
            }
            in_string = part.ends_with(b"\"");
        }
    }
}

fn durability_error(error: std::io::Error) -> Diagnostic {
    Diagnostic::error(
        "PACK_DURABILITY",
        format!("Snapshot is visible, but durability could not be confirmed: {error}"),
    )
}

fn snapshot_durability_error(path: &Path, error: std::io::Error) -> Diagnostic {
    Diagnostic::error(
        "PACK_DURABILITY",
        format!(
            "Snapshot {path:?} is visible, but directory durability could not be confirmed: {error}."
        ),
    )
}

pub struct Writer {
    _lock: File,
    path: PathBuf,
    candidate_prefix: String,
    parent: PathBuf,
}
impl Drop for Writer {
    fn drop(&mut self) {
        // A forked child can retain the shared open-file description until exec.
        let _ = self._lock.unlock();
    }
}
pub fn writer_lock_path(path: &Path) -> Result<PathBuf, Diagnostic> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| Diagnostic::error("LOCAL_PATH", "Pack destination needs a filename."))?
        .to_string_lossy();
    Ok(parent.join(format!(".{name}.lock")))
}
#[doc(hidden)]
pub fn is_fd_exhausted(error: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(error.raw_os_error(), Some(23 | 24))
    }
    #[cfg(windows)]
    {
        error.raw_os_error() == Some(4)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = error;
        false
    }
}

pub fn bound_candidate_prefix(identity: &str) -> String {
    format!(
        ".cqlmatic-{}-",
        &crate::sha256_hex(identity.as_bytes())[..12]
    )
}

impl Writer {
    pub fn with_bound_candidates(mut self) -> Result<Self, Diagnostic> {
        let identity = self.identity()?;
        let identity = identity
            .to_str()
            .ok_or_else(|| Diagnostic::error("LOCAL_PATH", "State path must be UTF-8."))?;
        self.candidate_prefix = bound_candidate_prefix(identity);
        Ok(self)
    }

    pub fn identity(&self) -> Result<PathBuf, Diagnostic> {
        path_identity(&self.path)
    }

    pub fn matches_identity(&self, path: &Path) -> Result<bool, Diagnostic> {
        Ok(self.identity()? == path_identity(path)?)
    }

    pub fn acquire(path: &Path) -> Result<Self, Diagnostic> {
        Self::acquire_with_fd_flag(path).map_err(|(error, _)| error)
    }

    #[doc(hidden)]
    pub fn acquire_with_fd_flag(path: &Path) -> Result<Self, (Diagnostic, bool)> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        if !parent.exists() {
            fs::create_dir_all(parent).map_err(|e| {
                let fd = is_fd_exhausted(&e);
                (
                    access_error("LOCAL_IO", "cannot be created", parent, &e),
                    fd,
                )
            })?;
            #[cfg(unix)]
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|e| {
                let fd = is_fd_exhausted(&e);
                (io("Cannot protect pack directory", e), fd)
            })?;
        }
        if fs::symlink_metadata(path).is_ok_and(|m| linked(&m) || !m.is_file()) {
            return Err((
                Diagnostic::error(
                    "LOCAL_FILE_TYPE",
                    "Pack destination must not be a symlink or non-file.",
                ),
                false,
            ));
        }
        let lock_path = writer_lock_path(path).map_err(|e| (e, false))?;
        if fs::symlink_metadata(&lock_path).is_ok_and(|m| linked(&m) || !m.is_file()) {
            return Err((
                Diagnostic::error("LOCAL_FILE_TYPE", "Pack lock must be a regular file."),
                false,
            ));
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        options.mode(0o600);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // A replacement writer must keep the sidecar in its lock domain.
            options.share_mode(1 | 2);
        }
        let open_lock = || {
            let lock = options.open(&lock_path).map_err(|e| {
                let fd = is_fd_exhausted(&e);
                (
                    access_error("LOCAL_IO", "cannot be locked for writing", &lock_path, &e),
                    fd,
                )
            })?;
            lock.try_lock().map_err(|_| {
                (
                    Diagnostic::error(
                        "PACK_BUSY",
                        "Another writer holds this pack. Readers may continue using the committed snapshot.",
                    ),
                    false,
                )
            })?;
            Ok::<_, (Diagnostic, bool)>(lock)
        };
        #[cfg(windows)]
        let lock = open_lock()?;
        #[cfg(unix)]
        let lock = loop {
            let lock = open_lock()?;
            {
                use std::os::unix::fs::MetadataExt;
                let held = lock.metadata().map_err(|e| {
                    let fd = is_fd_exhausted(&e);
                    (io("Cannot inspect held lock", e), fd)
                })?;
                match fs::symlink_metadata(&lock_path) {
                    Ok(current) if (current.dev(), current.ino()) == (held.dev(), held.ino()) => {}
                    Ok(current) if current.is_file() && !linked(&current) => continue,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Ok(_) => {
                        return Err((
                            Diagnostic::error(
                                "LOCAL_FILE_TYPE",
                                "Pack lock must be a regular file.",
                            ),
                            false,
                        ));
                    }
                    Err(error) => {
                        let fd = is_fd_exhausted(&error);
                        return Err((io("Cannot inspect current lock", error), fd));
                    }
                }
            }
            break lock;
        };
        Ok(Self {
            _lock: lock,
            path: path.to_path_buf(),
            candidate_prefix: ".cqlmatic-".into(),
            parent: parent.to_path_buf(),
        })
    }
    /// Retire a sidecar before releasing its Unix lock. An opener of the old inode
    /// must recheck its identity before it can become a writer.
    #[cfg(unix)]
    pub fn unlink_lock(&self) -> Result<(), Diagnostic> {
        let path = writer_lock_path(&self.path)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "The snapshot writer holds this Unix sidecar lock and competing writers recheck its inode."
        )]
        fs::remove_file(path).map_err(|error| io("Cannot retire snapshot lock", error))
    }
    pub fn existing(&self) -> Result<Option<Pack>, Diagnostic> {
        if self.path.exists() {
            Ok(Some(read_pack(&self.path)?))
        } else {
            Ok(None)
        }
    }
    pub fn commit(&self, pack: &Pack) -> Result<(), Diagnostic> {
        self.commit_with(pack, |_| Ok(()), sync_directory)
    }
    fn commit_with(
        &self,
        pack: &Pack,
        stage: impl FnMut(&str) -> Result<(), Diagnostic>,
        sync_parent: impl FnOnce(&Path) -> std::io::Result<()>,
    ) -> Result<(), Diagnostic> {
        pack.validate()?;
        let bytes = serde_json::to_vec_pretty(pack)
            .map_err(|_| Diagnostic::error("PACK_SERIALIZATION", "Cannot serialize pack."))?;
        if bytes.len().saturating_add(1) as u64 > MAX_PACK_BYTES {
            return Err(Diagnostic::error(
                "PACK_SIZE",
                "Pack exceeds the 256 MiB storage budget.",
            ));
        }
        self.commit_bytes_with(&bytes, stage, sync_parent)
    }
    pub fn commit_bytes(&self, bytes: &[u8], limit: u64) -> Result<(), Diagnostic> {
        if bytes.len().saturating_add(1) as u64 > limit {
            return Err(Diagnostic::error(
                "LOCAL_SIZE",
                "State exceeds its byte budget.",
            ));
        }
        self.commit_bytes_with(bytes, |_| Ok(()), sync_directory)
    }
    pub fn create_new_bytes(&self, bytes: &[u8], limit: u64) -> Result<(), Diagnostic> {
        self.create_snapshot(bytes, b"\n", limit)
    }
    /// Retain a completed proof exactly, including any original trailing newline.
    pub fn create_new_frozen_bytes(&self, bytes: &[u8], limit: u64) -> Result<(), Diagnostic> {
        self.create_snapshot(bytes, b"", limit)
    }
    fn create_snapshot(&self, bytes: &[u8], suffix: &[u8], limit: u64) -> Result<(), Diagnostic> {
        if bytes.len().saturating_add(suffix.len()) as u64 > limit {
            return Err(Diagnostic::error(
                "LOCAL_SIZE",
                "State exceeds its byte budget.",
            ));
        }
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts
            .open(&self.path)
            .map_err(|e| io("Cannot create new state", e))?;
        let result = file
            .write_all(bytes)
            .and_then(|_| file.write_all(suffix))
            .and_then(|_| file.sync_all())
            .and_then(|_| sync_directory(&self.parent))
            .map_err(|e| io("Cannot durably initialize state", e));
        if result.is_err() {
            drop(file);
            #[expect(
                clippy::disallowed_methods,
                reason = "The snapshot writer created this file exclusively and its initialization failed."
            )]
            let _ = fs::remove_file(&self.path);
        }
        result
    }
    /// Commit a previously frozen payload, including its final newline, unchanged.
    pub(crate) fn commit_frozen_bytes(&self, bytes: &[u8], limit: u64) -> Result<(), Diagnostic> {
        if bytes.len() as u64 > limit {
            return Err(Diagnostic::error(
                "LOCAL_SIZE",
                "Snapshot exceeds its byte budget.",
            ));
        }
        self.commit_exact_bytes_with(bytes, |_| Ok(()), sync_directory)
    }
    /// Reconfirm durability after a previous rename became visible without a confirmed sync.
    pub(crate) fn confirm_durable(&self) -> Result<(), Diagnostic> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)
            .map_err(|e| io("Cannot open committed snapshot", e))?;
        file.sync_all()
            .and_then(|_| sync_directory(&self.parent))
            .map_err(|error| snapshot_durability_error(&self.path, error))
    }
    /// Reconfirm the directory entry of a snapshot synced before an atomic rename.
    pub fn confirm_parent_durable(&self) -> Result<(), Diagnostic> {
        snapshot_fault(&self.path, "directory-sync")?;
        sync_directory(&self.parent).map_err(|error| snapshot_durability_error(&self.path, error))
    }
    fn commit_bytes_with(
        &self,
        bytes: &[u8],
        stage: impl FnMut(&str) -> Result<(), Diagnostic>,
        sync_parent: impl FnOnce(&Path) -> std::io::Result<()>,
    ) -> Result<(), Diagnostic> {
        let mut persisted = Vec::with_capacity(bytes.len() + 1);
        persisted.extend_from_slice(bytes);
        persisted.push(b'\n');
        self.commit_exact_bytes_with(&persisted, stage, sync_parent)
    }
    fn commit_exact_bytes_with(
        &self,
        bytes: &[u8],
        mut stage: impl FnMut(&str) -> Result<(), Diagnostic>,
        sync_parent: impl FnOnce(&Path) -> std::io::Result<()>,
    ) -> Result<(), Diagnostic> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let (temp, mut file) = create_numbered(&NEXT, |n| {
            let temp = self.parent.join(format!(
                "{}{}-{n}.tmp",
                self.candidate_prefix,
                std::process::id()
            ));
            opts.open(&temp).map(|file| (temp, file))
        })
        .map_err(|e| snapshot_write_error(&self.path, "Cannot stage snapshot", e))?;
        let result = (|| {
            file.write_all(bytes).map_err(|e| {
                snapshot_write_error(&self.path, "Cannot write candidate for snapshot", e)
            })?;
            file.sync_all().map_err(|e| {
                snapshot_write_error(&self.path, "Cannot sync candidate for snapshot", e)
            })?;
            drop(file);
            stage("before-rename")?;
            snapshot_fault(&self.path, "before-rename")?;
            replace_file(&temp, &self.path)
                .map_err(|e| snapshot_write_error(&self.path, "Cannot activate snapshot", e))?;
            stage("after-rename")?;
            snapshot_fault(&self.path, "directory-sync")?;
            sync_parent(&self.parent)
                .map_err(|error| snapshot_durability_error(&self.path, error))?;
            Ok(())
        })();
        if temp.exists() {
            #[expect(
                clippy::disallowed_methods,
                reason = "The snapshot writer created this temporary file for this commit."
            )]
            let _ = fs::remove_file(temp);
        }
        result
    }
}

#[cfg(test)]
thread_local! {
    static SNAPSHOT_FAULT: std::cell::RefCell<Option<(PathBuf, &'static str)>> = const { std::cell::RefCell::new(None) };
    static SNAPSHOT_WRITE_FAILURE: std::cell::RefCell<Option<(PathBuf, usize)>> = const { std::cell::RefCell::new(None) };
}
#[cfg(test)]
pub(crate) fn inject_snapshot_write_failure(path: &Path, attempts: usize) {
    SNAPSHOT_WRITE_FAILURE.with(|fault| {
        *fault.borrow_mut() = (attempts > 0).then(|| (path.to_path_buf(), attempts));
    });
}
#[cfg(test)]
pub(crate) fn inject_snapshot_fault(path: &Path, stage: &'static str) {
    SNAPSHOT_FAULT.with(|fault| *fault.borrow_mut() = Some((path.to_path_buf(), stage)));
}
fn snapshot_fault(_path: &Path, _stage: &str) -> Result<(), Diagnostic> {
    #[cfg(test)]
    {
        if _stage == "before-rename"
            && SNAPSHOT_WRITE_FAILURE.with(|fault| {
                let mut fault = fault.borrow_mut();
                let Some((path, attempts)) = fault.as_mut() else {
                    return false;
                };
                if path != _path {
                    return false;
                }
                *attempts -= 1;
                if *attempts == 0 {
                    fault.take();
                }
                true
            })
        {
            return Err(snapshot_write_error(
                _path,
                "Cannot activate snapshot",
                std::io::Error::from_raw_os_error(5),
            ));
        }
        let triggered = SNAPSHOT_FAULT.with(|fault| {
            let mut fault = fault.borrow_mut();
            if fault
                .as_ref()
                .is_some_and(|(path, stage)| path == _path && *stage == _stage)
            {
                fault.take();
                return true;
            }
            false
        });
        if triggered {
            if _stage == "directory-sync" {
                return Err(snapshot_durability_error(
                    _path,
                    std::io::Error::other("injected interruption"),
                ));
            }
            return Err(Diagnostic::error(
                "TEST_INTERRUPTED",
                "Injected snapshot interruption.",
            ));
        }
    }
    Ok(())
}

pub fn legacy_data(directory: &Path) -> Result<PackData, Diagnostic> {
    let input = import::Input::legacy(directory);
    input.require_valid(false)?;
    Ok(input.data)
}

/// Publish a fresh directory only after every protected file is complete and synced.
pub(super) fn publish_import_directory(
    destination: &Path,
    files: &[(String, Vec<u8>)],
) -> Result<(), Diagnostic> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let _writer = Writer::acquire(destination)?;
    if fs::symlink_metadata(destination).is_ok() {
        return Err(Diagnostic::error(
            "IMPORT_OUTPUT",
            "Import copy output must be a fresh directory.",
        ));
    }
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    #[cfg(unix)]
    let mut builder = fs::DirBuilder::new();
    #[cfg(not(unix))]
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    let staging = create_numbered(&NEXT, |n| {
        let staging = parent.join(format!(".cqlmatic-import-{}-{n}.tmp", std::process::id()));
        builder.create(&staging).map(|()| staging)
    })
    .map_err(|error| io("Cannot stage import copy", error))?;
    let result = (|| {
        for (name, bytes) in files {
            if Path::new(name).components().count() != 1 || name == "." || name == ".." {
                return Err(Diagnostic::error(
                    "IMPORT_OUTPUT",
                    "Import copy components need plain filenames.",
                ));
            }
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            options.mode(0o600);
            let mut file = options
                .open(staging.join(name))
                .map_err(|error| io("Cannot create import copy component", error))?;
            file.write_all(bytes)
                .and_then(|_| file.sync_all())
                .map_err(|error| io("Cannot sync import copy component", error))?;
        }
        sync_directory(&staging).map_err(|error| io("Cannot sync staged import copy", error))?;
        snapshot_fault(destination, "before-rename")?;
        if fs::symlink_metadata(destination).is_ok() {
            return Err(Diagnostic::error(
                "IMPORT_OUTPUT",
                "Import copy output must be a fresh directory.",
            ));
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "Every import component is synced, the output is fresh, and the destination writer lock is held."
        )]
        fs::rename(&staging, destination)
            .map_err(|error| io("Cannot publish import copy", error))?;
        snapshot_fault(destination, "directory-sync")?;
        sync_directory(parent).map_err(durability_error)
    })();
    if staging.exists() {
        #[expect(
            clippy::disallowed_methods,
            reason = "Only this exclusively created import staging directory is removed after failed publication."
        )]
        let _ = fs::remove_dir_all(&staging);
    }
    result
}

pub fn write_receipt(path: &Path, value: &impl serde::Serialize) -> Result<(), Diagnostic> {
    finish_receipt(reserve_receipt(path)?, value)
}
pub fn reserve_receipt(path: &Path) -> Result<File, Diagnostic> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.exists() {
        fs::create_dir_all(parent).map_err(|e| io("Cannot create run directory", e))?;
        #[cfg(unix)]
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
            .map_err(|e| io("Cannot protect run directory", e))?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let file = options
        .open(path)
        .map_err(|e| io("Cannot create a new run receipt", e))?;
    file.sync_all()
        .and_then(|_| sync_directory(parent))
        .map_err(|e| io("Cannot durably reserve the run receipt", e))?;
    Ok(file)
}
pub fn finish_receipt(mut file: File, value: &impl serde::Serialize) -> Result<(), Diagnostic> {
    serde_json::to_writer_pretty(&mut file, value)
        .map_err(|_| Diagnostic::error("LOCAL_SERIALIZATION", "Cannot write run receipt."))?;
    file.write_all(b"\n")
        .and_then(|_| file.sync_all())
        .map_err(|e| io("Cannot sync run receipt", e))
}

#[cfg(test)]
mod tests {
    use super::*;
    pub fn temp() -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "cqlmatic-storage-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        p
    }
    fn empty(date: &str) -> Pack {
        Pack::new(
            crate::contracts::EnvironmentId {
                cloud: crate::contracts::Cloud::Us1,
                tenant: "0".repeat(32),
                view: "search-all".into(),
            },
            date.into(),
            PackData::default(),
        )
        .unwrap()
    }

    #[test]
    fn retained_pack_digest_shortcut_requires_a_known_writer_and_compatible_header() {
        let mut pack = empty("2026-01-01T00:00:00Z");
        let old_revision = crate::environment::compatible_knowledge_revisions()
            .find(|revision| *revision != crate::environment::KNOWLEDGE_REVISION)
            .unwrap();
        for (writer, revision, shortcut) in [
            ("0.1.19", old_revision, true),
            ("unknown", old_revision, false),
            ("999.0.0", old_revision, false),
            ("0.1.19", "incompatible", false),
        ] {
            pack.producer_version = writer.into();
            pack.knowledge_revision = revision.into();
            pack.content_digest = pack.digest().unwrap();
            let bytes = serde_json::to_vec_pretty(&pack).unwrap();
            assert_eq!(
                matches_retained_pack(&bytes, &pack.content_digest, &pack.environment),
                shortcut,
                "{writer} {revision}"
            );
            assert_eq!(decode_pack(&bytes).is_ok(), revision == old_revision);
        }
    }

    #[test]
    fn remove_in_only_deletes_direct_children() {
        let root = temp();
        let directory = root.join("owned");
        fs::create_dir(&directory).unwrap();
        let inside = directory.join("inside");
        let outside = root.join("outside");
        fs::write(&inside, b"inside").unwrap();
        fs::write(&outside, b"outside").unwrap();

        remove_in(&directory, &inside).unwrap();
        assert!(!inside.exists());
        assert_eq!(
            remove_in(&directory, &outside).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(fs::read(&outside).unwrap(), b"outside");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn byte_budget_includes_appended_newline() {
        let directory = temp();
        let path = directory.join("snapshot");
        let writer = Writer::acquire(&path).unwrap();
        assert_eq!(
            writer.create_new_bytes(b"{}", 2).unwrap_err().code,
            "LOCAL_SIZE"
        );
        assert!(!path.exists());
        writer.create_new_bytes(b"{}", 3).unwrap();
        assert_eq!(
            writer.commit_bytes(b"123", 3).unwrap_err().code,
            "LOCAL_SIZE"
        );
        assert_eq!(read_bytes(&path, 3).unwrap(), b"{}\n");
        drop(writer);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn snapshot_rename_retries_only_windows_sharing_errors_for_a_bounded_time() {
        for (windows, code, retries) in [(true, 5, 8), (true, 32, 8), (true, 3, 0), (false, 5, 0)] {
            let mut calls = 0;
            let mut waits = vec![];
            let error = replace_snapshot(
                windows,
                || {
                    calls += 1;
                    Err(std::io::Error::from_raw_os_error(code))
                },
                |delay| waits.push(delay),
            )
            .unwrap_err();
            assert_eq!(error.raw_os_error(), Some(code));
            assert_eq!(calls, retries + 1);
            assert_eq!(waits.len(), retries);
            if retries > 0 {
                assert!(waits.windows(2).all(|pair| pair[0] <= pair[1]));
                assert!(
                    (Duration::from_secs(4)..=Duration::from_secs(6))
                        .contains(&waits.iter().sum::<Duration>())
                );
            }
        }
        let mut attempts = [Err(std::io::Error::from_raw_os_error(5)), Ok(())].into_iter();
        replace_snapshot(true, || attempts.next().unwrap(), |_| {}).unwrap();
        assert_eq!(attempts.len(), 0);
    }

    #[cfg(windows)]
    #[test]
    fn snapshot_replaces_file_after_reader_releases_it() {
        use std::{os::windows::fs::OpenOptionsExt, thread, time::Duration};

        let directory = temp();
        let path = directory.join("snapshot");
        let writer = Writer::acquire(&path).unwrap();
        writer.commit_bytes(b"old", 4096).unwrap();
        let held = OpenOptions::new()
            .read(true)
            .share_mode(1 | 2)
            .open(&path)
            .unwrap();
        let release = thread::spawn(move || {
            thread::sleep(Duration::from_millis(350));
            drop(held);
        });
        let result = writer.commit_bytes(b"new", 4096);
        release.join().unwrap();
        result.unwrap();
        assert_eq!(read_bytes(&path, 4096).unwrap(), b"new\n");
        drop(writer);
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn live_writer_keeps_its_lock_sidecar() {
        let directory = temp();
        let path = directory.join("snapshot");
        let writer = Writer::acquire(&path).unwrap();
        let lock = writer_lock_path(&path).unwrap();
        let error = fs::remove_file(&lock).unwrap_err();
        assert!(
            matches!(error.raw_os_error(), Some(5 | 32)),
            "expected Windows sharing or access error, got {error:?}"
        );
        assert!(lock.exists());
        assert_eq!(Writer::acquire(&path).err().unwrap().code, "PACK_BUSY");
        drop(writer);
        fs::remove_file(&lock).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn writer_identity_tracks_creation_and_case_variants_without_alias_locks() {
        let directory = temp();
        let path = directory.join("owner.json");
        let writer = Writer::acquire(&path).unwrap();
        assert_eq!(
            writer.identity().unwrap(),
            fs::canonicalize(&directory).unwrap().join("owner.json")
        );
        assert!(writer.matches_identity(&path).unwrap());
        assert!(
            !writer
                .matches_identity(&directory.join("different.json"))
                .unwrap()
        );
        writer.create_new_bytes(b"{}", 4096).unwrap();
        assert_eq!(writer.identity().unwrap(), fs::canonicalize(&path).unwrap());
        let alias = directory.join("OWNER.json");
        if alias.exists() {
            assert!(writer.matches_identity(&alias).unwrap());
            assert_eq!(Writer::acquire(&alias).err().unwrap().code, "PACK_BUSY");
            let identity = writer.identity().unwrap();
            drop(writer);
            let alternate = Writer::acquire(&alias).unwrap();
            assert_eq!(alternate.identity().unwrap(), identity);
        } else {
            assert!(!writer.matches_identity(&alias).unwrap());
            drop(writer);
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn writers_work_through_linked_and_shared_directories_but_not_linked_files() {
        use std::os::unix::fs::symlink;
        let directory = temp();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o775)).unwrap();
        let ancestor = directory.join("linked");
        symlink(&directory, &ancestor).unwrap();
        let path = ancestor.join("owner.json");
        let owner = Writer::acquire(&path).unwrap();
        owner.create_new_bytes(b"{}", 4096).unwrap();
        assert!(
            owner
                .matches_identity(&directory.join("owner.json"))
                .unwrap()
        );
        assert_eq!(
            fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
            0o775
        );
        let alias = directory.join("alias.json");
        symlink(&path, &alias).unwrap();
        assert!(owner.matches_identity(&alias).unwrap());
        assert_eq!(
            Writer::acquire(&alias).err().unwrap().code,
            "LOCAL_FILE_TYPE"
        );
        let other = directory.join("other.json");
        symlink(&path, writer_lock_path(&other).unwrap()).unwrap();
        assert_eq!(
            Writer::acquire(&other).err().unwrap().code,
            "LOCAL_FILE_TYPE"
        );
        fs::remove_dir_all(directory).unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn blocked_writer_names_the_location_and_what_to_do() {
        let directory = temp();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o500)).unwrap();
        let lock = directory.join(".pack.json.lock");
        let error = Writer::acquire(&directory.join("pack.json")).err().unwrap();
        let created = Writer::acquire(&directory.join("new/pack.json"))
            .err()
            .unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(error.code, "LOCAL_IO");
        assert!(
            error.message.starts_with(&format!(
                "Storage location {lock:?} cannot be locked for writing: "
            )),
            "{}",
            error.message
        );
        assert!(error.message.ends_with(
            "If a sandbox or device policy blocks this location, allow it there or choose another location."
        ));
        assert!(created.message.starts_with(&format!(
            "Storage location {:?} cannot be created: ",
            directory.join("new")
        )));
        fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn lock_contention_and_failed_commit_preserve_snapshot() {
        let dir = temp();
        let path = dir.join("pack.json");
        let w = Writer::acquire(&path).unwrap();
        let a = empty("2026-01-01T00:00:00Z");
        w.commit(&a).unwrap();
        let original = fs::read(&path).unwrap();
        assert!(Writer::acquire(&path).is_err());
        let b = empty("2026-02-01T00:00:00Z");
        assert!(
            w.commit_with(
                &b,
                |_| Err(Diagnostic::error("TEST", "injected failure")),
                sync_directory,
            )
            .is_err()
        );
        assert_eq!(original, fs::read(&path).unwrap());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        drop(w);
        assert!(Writer::acquire(&path).is_ok());
        fs::remove_dir_all(dir).unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn dropped_writer_unlocks_while_inherited_descriptor_remains_open() {
        let dir = temp();
        let path = dir.join("pack.json");
        let writer = Writer::acquire(&path).unwrap();
        let inherited = writer._lock.try_clone().unwrap();
        assert_eq!(Writer::acquire(&path).err().unwrap().code, "PACK_BUSY");
        drop(writer);
        let replacement = Writer::acquire(&path).unwrap();
        drop(inherited);
        drop(replacement);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn reader_sees_complete_new_snapshot_after_rename_failure() {
        let dir = temp();
        let path = dir.join("pack.json");
        let w = Writer::acquire(&path).unwrap();
        w.commit(&empty("2026-01-01T00:00:00Z")).unwrap();
        let b = empty("2026-02-01T00:00:00Z");
        assert!(
            w.commit_with(
                &b,
                |stage| if stage == "after-rename" {
                    Err(Diagnostic::error("TEST", "injected post-rename failure"))
                } else {
                    Ok(())
                },
                sync_directory,
            )
            .is_err()
        );
        assert_eq!(read_pack(&path).unwrap().content_digest, b.content_digest);
        drop(w);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn directory_sync_failure_reports_activated_snapshot() {
        let dir = temp();
        let path = dir.join("pack.json");
        let w = Writer::acquire(&path).unwrap();
        let original = empty("2026-01-01T00:00:00Z");
        w.commit(&original).unwrap();
        let replacement = empty("2026-02-01T00:00:00Z");
        assert_ne!(original.content_digest, replacement.content_digest);
        let error = w
            .commit_with(
                &replacement,
                |_| Ok(()),
                |parent| {
                    assert_eq!(parent, dir.as_path());
                    Err(std::io::Error::other("injected directory sync failure"))
                },
            )
            .unwrap_err();
        assert_eq!(error.code, "PACK_DURABILITY");
        assert!(error.message.contains(&format!("{path:?}")));
        assert!(error.message.ends_with("injected directory sync failure."));
        assert_eq!(
            read_pack(&path).unwrap().content_digest,
            replacement.content_digest
        );
        drop(w);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn commit_replaces_existing_snapshot() {
        let dir = temp();
        let path = dir.join("pack.json");
        let w = Writer::acquire(&path).unwrap();
        let original = empty("2026-01-01T00:00:00Z");
        w.commit(&original).unwrap();
        let replacement = empty("2026-02-01T00:00:00Z");
        assert_ne!(original.content_digest, replacement.content_digest);
        w.commit(&replacement).unwrap();
        assert_eq!(
            read_pack(&path).unwrap().content_digest,
            replacement.content_digest
        );
        drop(w);
        fs::remove_dir_all(dir).unwrap();
    }
}

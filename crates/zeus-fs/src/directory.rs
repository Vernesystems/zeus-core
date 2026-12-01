//! Directory capabilities for explicitly opted-in local file operations.
//!
//! Opening a root is an ambient-authority decision. Descendants are opened one plain component at
//! a time without following links; each child keeps its ancestors alive. Windows directory handles
//! deny delete sharing. Unix capabilities continue to name the opened directory object after an
//! external rename. These primitives are containment, not isolation from a same-user process.

use crate::{
    FileMeta, FsError, FsResult,
    fs::{file_identity, is_reparse},
};
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt, OpenOptionsMaybeDirExt};
use cap_std::fs::{Dir, OpenOptions};
use std::{
    ffi::OsStr,
    path::{Component, Path},
    sync::Arc,
};

#[derive(Debug)]
struct HeldDir {
    dir: Dir,
    // Keep every opened ancestor alive: Windows path-backed directory operations depend on this.
    _parent: Option<Arc<HeldDir>>,
}

/// Authority over an opened directory. The embedding application supplies read/write policy.
/// After the ambient root open, operations refuse absolute paths and traversal; file methods take
/// a single leaf name.
#[derive(Debug, Clone)]
pub struct DirectoryCap(Arc<HeldDir>);

/// An opened regular file or directory prepared for a no-replace rename.
/// Windows pins the source object with DELETE access and denies other rename/delete operations.
#[derive(Debug)]
pub struct RenameSource {
    _parent: DirectoryCap,
    #[cfg(not(windows))]
    name: std::ffi::OsString,
    file: std::fs::File,
}

fn io_error(e: std::io::Error) -> FsError {
    if e.kind() == std::io::ErrorKind::AlreadyExists {
        FsError::AlreadyExists
    } else {
        e.into()
    }
}

// Names are checked, never silently rewritten. Preserve Unicode normalization and non-UTF8 Unix
// names; reject platform aliases using the ASCII subset of OsStr's self-synchronizing encoding.
fn leaf(name: &OsStr) -> FsResult<()> {
    let b = name.as_encoded_bytes();
    if b.is_empty()
        || b.len() > 255
        || b == b"."
        || b == b".."
        || b.last().is_some_and(|x| *x == b'.' || *x == b' ')
        || b.iter()
            .any(|x| *x < 32 || *x == 127 || b"/\\:<>\"|?*".contains(x))
    {
        return Err(FsError::InvalidName("a plain file name is required"));
    }
    // Device names are ASCII plus three superscript digits, so a lossy view of a non-UTF-8 name
    // cannot produce a false match.
    if crate::names::is_reserved_device_name(&name.to_string_lossy()) {
        return Err(FsError::InvalidName("reserved device name"));
    }
    if Path::new(name).components().count() != 1 {
        return Err(FsError::OutsideRoots);
    }
    Ok(())
}

/// Validate one portable leaf without rewriting it. Preview builders use the same rules as the
/// eventual filesystem operation, including device aliases and alternate-data-stream syntax.
pub fn validate_filename(name: &OsStr) -> FsResult<()> {
    leaf(name)
}

/// Read regular-file or directory metadata and identity from the opened object.
pub fn opened_file_metadata(file: &std::fs::File) -> FsResult<FileMeta> {
    let m = file.metadata()?;
    if is_reparse(&m) || (!m.is_file() && !m.is_dir()) {
        return Err(FsError::SymlinkRefused);
    }
    Ok(FileMeta {
        is_regular_file: m.is_file(),
        is_dir: m.is_dir(),
        is_symlink: false,
        len: m.len(),
        mtime_ms: m
            .modified()?
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis().min(i64::MAX as u128) as i64),
        file_id: Some(file_identity(file)?),
    })
}

impl DirectoryCap {
    /// Open an explicitly authorized ambient root, refusing a final link/reparse point.
    /// Ancestors of this initial path belong to the ambient-authority boundary. Callers retaining a
    /// configured root identity must compare it with [`Self::file_id`] before using this capability.
    pub fn open_root(path: &Path) -> FsResult<Self> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(
                (rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::NONBLOCK)
                    .bits() as i32,
            );
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::*;
            options
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
        }
        let file = options.open(path)?;
        if !opened_file_metadata(&file)?.is_dir {
            return Err(FsError::InvalidName("root is not a directory"));
        }
        Ok(Self(Arc::new(HeldDir {
            dir: Dir::from_std_file(file),
            _parent: None,
        })))
    }

    /// Identity of the retained directory object, without reopening its path.
    pub fn file_id(&self) -> FsResult<zeus_types::FileId> {
        file_identity(&self.0.dir.try_clone()?.into_std_file())
    }

    /// Metadata of the retained directory object, without reopening its path.
    pub fn metadata(&self) -> FsResult<FileMeta> {
        opened_file_metadata(&self.0.dir.try_clone()?.into_std_file())
    }

    /// Native metadata of this retained directory, including OS hidden/system flags.
    pub fn os_metadata(&self) -> FsResult<std::fs::Metadata> {
        Ok(self.0.dir.try_clone()?.into_std_file().metadata()?)
    }

    /// Flush directory entries on Unix. Windows has no portable directory flush here; success
    /// there is not a claim of power-loss durability on the underlying volume.
    pub fn sync(&self) -> FsResult<()> {
        #[cfg(unix)]
        {
            // Child capabilities may use O_PATH on Linux. Reopen the held directory itself,
            // without an ambient pathname, because fsync on O_PATH returns EBADF.
            let directory = rustix::fs::openat(
                &self.0.dir,
                ".",
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(std::io::Error::from)?;
            rustix::fs::fsync(&directory).map_err(std::io::Error::from)?;
        }
        Ok(())
    }

    /// Resolve an existing directory using only normal, non-link components. Empty means this root.
    pub fn open_dir(&self, relative: &Path) -> FsResult<Self> {
        let mut current = self.clone();
        for component in relative.components() {
            let Component::Normal(name) = component else {
                return Err(FsError::OutsideRoots);
            };
            leaf(name)?;
            let dir = current.0.dir.open_dir_nofollow(name)?;
            // The library refuses symlinks; also reject every Windows reparse tag, including junctions.
            if !opened_file_metadata(&dir.try_clone()?.into_std_file())?.is_dir {
                return Err(FsError::SymlinkRefused);
            }
            current = Self(Arc::new(HeldDir {
                dir,
                _parent: Some(current.0),
            }));
        }
        Ok(current)
    }

    /// Create exactly one directory without accepting an existing target.
    pub fn create_dir(&self, name: &OsStr) -> FsResult<()> {
        leaf(name)?;
        let builder = cap_std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use cap_std::fs::DirBuilderExt;
            let mut builder = builder;
            builder.mode(0o700);
            self.0.dir.create_dir_with(name, &builder).map_err(io_error)
        }
        #[cfg(not(unix))]
        self.0.dir.create_dir_with(name, &builder).map_err(io_error)
    }

    /// Create missing normal directory components; refuse links even when they point inside root.
    pub fn create_dir_all(&self, relative: &Path) -> FsResult<Self> {
        let mut current = self.clone();
        for component in relative.components() {
            let Component::Normal(name) = component else {
                return Err(FsError::OutsideRoots);
            };
            leaf(name)?;
            match current.create_dir(name) {
                Ok(()) | Err(FsError::AlreadyExists) => (),
                Err(e) => return Err(e),
            }
            current = current.open_dir(Path::new(name))?;
        }
        Ok(current)
    }

    fn open(
        &self,
        name: &OsStr,
        create: bool,
        write: bool,
        rename: bool,
        directories: bool,
    ) -> FsResult<std::fs::File> {
        leaf(name)?;
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(write)
            .create_new(create)
            .follow(FollowSymlinks::No)
            .maybe_dir(directories);
        #[cfg(unix)]
        {
            let _ = rename; // Source-object pinning for rename is a Windows access-mode choice.
            use cap_std::fs::OpenOptionsExt;
            // Never block on a FIFO substituted for a regular file.
            options
                .mode(0o600)
                .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
        }
        #[cfg(windows)]
        {
            use cap_std::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::*;
            // Read-only observations keep their opened object, and may coexist with a writer's
            // DELETE-capable handle. Writes and rename sources below still deny delete sharing.
            options.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
            if write {
                options
                    .access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE)
                    .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
            }
            // A rename acts on this object, including directories, rather than reopening its name.
            if rename {
                options
                    .access_mode(DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
                    .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
            }
        }
        let file = self
            .0
            .dir
            .open_with(name, &options)
            .map_err(io_error)?
            .into_std();
        let m = opened_file_metadata(&file)?;
        if !directories && !m.is_regular_file {
            return Err(FsError::InvalidName("a regular file is required"));
        }
        Ok(file)
    }

    fn open_observation(&self, name: &OsStr) -> FsResult<std::fs::File> {
        // cap-primitives removes FILE_SHARE_DELETE for maybe-directory handles. Try a regular
        // file first so observations can coexist with its retained DELETE-capable writer.
        // The fallback is still a no-follow open; held directory parents remain pinned.
        #[cfg(windows)]
        if let Ok(file) = self.open(name, false, false, false, false) {
            return Ok(file);
        }
        self.open(name, false, false, false, true)
    }

    /// Inspect a regular file or directory through a read-only no-follow handle.
    pub fn entry_metadata(&self, name: &OsStr) -> FsResult<FileMeta> {
        opened_file_metadata(&self.open_observation(name)?)
    }

    /// Whether a child entry exists, including a final link. Errors other than absence propagate.
    /// This is an advisory presence check; exclusive creation/publication still decides collisions.
    pub fn entry_exists(&self, name: &OsStr) -> FsResult<bool> {
        leaf(name)?;
        match self.0.dir.symlink_metadata(name) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Read OS metadata and optional storage accounting from the same no-follow opened object.
    /// Unsupported allocation information stays unknown, never replaced by logical file length.
    pub fn entry_observation(&self, name: &OsStr) -> FsResult<crate::storage::EntryObservation> {
        let file = self.open_observation(name)?;
        let metadata = file.metadata()?;
        let storage = if metadata.is_file() && !is_reparse(&metadata) {
            crate::storage::observe(&file, &metadata).ok()
        } else {
            None
        };
        Ok(crate::storage::EntryObservation { metadata, storage })
    }

    /// OS metadata from an opened, no-follow regular file or directory. Preserves native
    /// hidden/system flags for metadata indexes without a later ambient-path stat.
    pub fn entry_os_metadata(&self, name: &OsStr) -> FsResult<std::fs::Metadata> {
        Ok(self.open_observation(name)?.metadata()?)
    }

    /// Stream child names without following entries or retaining a directory-sized vector.
    /// Borrowing this capability keeps its complete parent chain alive during enumeration.
    pub fn iter_names(&self) -> FsResult<impl Iterator<Item = FsResult<std::ffi::OsString>> + '_> {
        Ok(self.0.dir.entries()?.map(|entry| Ok(entry?.file_name())))
    }

    /// List up to `limit` child names without following their entries. Exceeding the bound fails.
    pub fn entry_names(&self, limit: usize) -> FsResult<Vec<std::ffi::OsString>> {
        let mut names = Vec::new();
        for entry in self.0.dir.entries()? {
            if names.len() >= limit {
                return Err(FsError::InvalidName("directory entry limit exceeded"));
            }
            names.push(entry?.file_name());
        }
        Ok(names)
    }

    /// Open an existing regular file read-only without following its final component.
    pub fn open_read(&self, name: &OsStr) -> FsResult<std::fs::File> {
        self.open(name, false, false, false, false)
    }

    /// Open an existing regular file for data writes, without following its name. Windows keeps
    /// DELETE access and denies delete sharing, so publication can act on this same object.
    pub fn open_existing(&self, name: &OsStr) -> FsResult<std::fs::File> {
        self.open(name, false, true, false, false)
    }

    /// Publish this opened regular file without replacing a destination. The source parent remains
    /// retained. Unix checks the current source identity before its relative rename.
    pub fn publish_opened(
        &self,
        name: &OsStr,
        file: &std::fs::File,
        destination: &DirectoryCap,
        target: &OsStr,
    ) -> FsResult<()> {
        leaf(name)?;
        leaf(target)?;
        let source = RenameSource {
            _parent: self.clone(),
            file: file.try_clone()?,
            #[cfg(not(windows))]
            name: name.to_owned(),
        };
        if !source.metadata()?.is_regular_file {
            return Err(FsError::SymlinkRefused);
        }
        source.rename_noreplace(destination, target)
    }

    /// Apply native provenance through the retained object and parent. The Windows stream name
    /// is fixed internally; no caller-supplied alternate-data-stream path is accepted.
    pub fn mark_opened(
        &self,
        name: &OsStr,
        file: &std::fs::File,
        marks: &crate::provenance::ProvenanceMarks,
        mode: zeus_types::OsMetadataMode,
    ) -> FsResult<Vec<zeus_types::OsMetadataKind>> {
        leaf(name)?;
        if mode == zeus_types::OsMetadataMode::Off {
            return Ok(Vec::new());
        }
        if !opened_file_metadata(file)?.is_regular_file {
            return Err(FsError::SymlinkRefused);
        }
        #[cfg(windows)]
        {
            crate::sys::mark_retained(&self.0.dir, name, file, marks, mode)
        }
        #[cfg(unix)]
        {
            crate::provenance::mark_opened(file, marks, mode)
        }
    }

    /// Free bytes on the volume of this retained directory. This is advisory admission information.
    pub fn free_space(&self) -> FsResult<u64> {
        #[cfg(unix)]
        {
            let stat = rustix::fs::fstatvfs(&self.0.dir).map_err(std::io::Error::from)?;
            Ok(stat.f_bavail.saturating_mul(stat.f_frsize))
        }
        #[cfg(windows)]
        {
            crate::sys::directory_free_space(&self.0.dir)
        }
    }

    /// Open an existing regular file for checked append/recovery without following links.
    /// This never creates or truncates a file. The caller must compare the opened identity and
    /// durable offset before writing. Windows denies concurrent write/delete sharing.
    pub fn open_write_existing(&self, name: &OsStr) -> FsResult<std::fs::File> {
        leaf(name)?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).follow(FollowSymlinks::No);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
        }
        #[cfg(windows)]
        {
            use cap_std::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
            options.share_mode(FILE_SHARE_READ);
        }
        let file = self
            .0
            .dir
            .open_with(name, &options)
            .map_err(io_error)?
            .into_std();
        if !opened_file_metadata(&file)?.is_regular_file {
            return Err(FsError::InvalidName("a regular file is required"));
        }
        Ok(file)
    }

    /// Exclusively create a regular file (0600 on Unix). Never follows or replaces a target.
    pub fn create_new(&self, name: &OsStr) -> FsResult<std::fs::File> {
        self.open(name, true, true, false, false)
    }

    /// Discard a file created by [`Self::create_new`]. Windows deletes the held object on close;
    /// Unix checks identity before unlinking relative to the parent (not an atomic compare-unlink).
    /// An unrelated replacement is refused, never intentionally cleaned up as this copy's output.
    pub fn discard_created(&self, name: &OsStr, file: std::fs::File) -> FsResult<()> {
        leaf(name)?;
        #[cfg(windows)]
        {
            crate::sys::delete_open_file(&file)
        }
        #[cfg(unix)]
        {
            if file_identity(&file)? != file_identity(&self.open_read(name)?)? {
                return Err(FsError::OutsideRoots);
            }
            self.remove_file(name)
        }
    }

    /// Open and retain the item which a subsequent no-replace rename must move.
    pub fn prepare_rename(&self, name: &OsStr) -> FsResult<RenameSource> {
        // An index reader briefly holds a non-delete-shared directory handle. Retry only the
        // Windows sharing violation while acquiring authority, never the mutation itself. The
        // parent stays pinned, every attempt refuses links, and callers still verify identity.
        #[cfg(windows)]
        let file = {
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
            loop {
                match self.open(name, false, false, true, true) {
                    Err(FsError::Io { ref source, .. })
                        if source.raw_os_error() == Some(32)
                            && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    result => break result?,
                }
            }
        };
        #[cfg(not(windows))]
        let file = self.open(name, false, false, true, true)?;
        Ok(RenameSource {
            file,
            _parent: self.clone(),
            #[cfg(not(windows))]
            name: name.to_owned(),
        })
    }

    /// Remove a regular file name relative to this held directory. No recursive deletion.
    /// Like unlinkat, this addresses a directory entry; it is not an identity-conditional delete.
    pub fn remove_file(&self, name: &OsStr) -> FsResult<()> {
        leaf(name)?;
        self.0.dir.remove_file(name).map_err(io_error)
    }
}

impl RenameSource {
    /// Metadata and identity read from the retained source object.
    pub fn metadata(&self) -> FsResult<FileMeta> {
        opened_file_metadata(&self.file)
    }

    /// Remove this opened file or empty directory only when it has the caller's expected identity.
    /// Windows acts on the retained handle. Unix compares the current entry, then unlinks relative
    /// to its held parent; this is not an atomic compare-unlink against a same-user process.
    pub fn remove(self, expected: &zeus_types::FileId) -> FsResult<()> {
        let meta = self.metadata()?;
        if meta.file_id.as_ref() != Some(expected) {
            return Err(FsError::OutsideRoots);
        }
        #[cfg(windows)]
        {
            crate::sys::delete_open_file(&self.file)
        }
        #[cfg(unix)]
        {
            let current = self._parent.open(&self.name, false, false, true, true)?;
            if file_identity(&current)? != *expected {
                return Err(FsError::OutsideRoots);
            }
            rustix::fs::unlinkat(
                &self._parent.0.dir,
                &self.name,
                if meta.is_dir {
                    rustix::fs::AtFlags::REMOVEDIR
                } else {
                    rustix::fs::AtFlags::empty()
                },
            )
            .map_err(|e| io_error(e.into()))
        }
    }

    /// Atomically publish without replacing a destination. Cross-volume moves fail.
    /// Unix checks source identity immediately before directory-relative rename, but has no atomic
    /// rename-if-file-id primitive against a concurrent same-user source-entry replacement.
    pub fn rename_noreplace(self, destination: &DirectoryCap, name: &OsStr) -> FsResult<()> {
        leaf(name)?;
        #[cfg(windows)]
        {
            crate::sys::rename_handle_noreplace(&self.file, &destination.0.dir, name)
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "redox"
        ))]
        {
            let current = self._parent.open(&self.name, false, false, true, true)?;
            if file_identity(&current)? != file_identity(&self.file)? {
                return Err(FsError::OutsideRoots);
            }
            rustix::fs::renameat_with(
                &self._parent.0.dir,
                &self.name,
                &destination.0.dir,
                name,
                rustix::fs::RenameFlags::NOREPLACE,
            )
            .map_err(|e| io_error(e.into()))
        }
        #[cfg(not(any(
            windows,
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "redox"
        )))]
        {
            let _ = (destination, name);
            Err(FsError::Unsupported(
                "atomic directory-relative no-replace rename",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    fn os(s: &str) -> &OsStr {
        OsStr::new(s)
    }

    #[test]
    fn existing_writer_never_creates_truncates_or_accepts_non_file_targets() {
        use std::io::{Read, Seek, SeekFrom};
        let temp = tempfile::tempdir().unwrap();
        let cap = DirectoryCap::open_root(temp.path()).unwrap();
        assert!(cap.open_write_existing(os("absent")).is_err());
        assert!(!temp.path().join("absent").exists());
        cap.create_dir(os("folder")).unwrap();
        assert!(cap.open_write_existing(os("folder")).is_err());
        cap.create_new(os("sink"))
            .unwrap()
            .write_all(b"prefix")
            .unwrap();
        let mut f = cap.open_write_existing(os("sink")).unwrap();
        let mut data = String::new();
        f.read_to_string(&mut data).unwrap();
        assert_eq!(data, "prefix");
        f.seek(SeekFrom::End(0)).unwrap();
        f.write_all(b"-tail").unwrap();
        drop(f);
        assert_eq!(
            std::fs::read(temp.path().join("sink")).unwrap(),
            b"prefix-tail"
        );
        assert!(cap.open_write_existing(os("../sink")).is_err());
        #[cfg(windows)]
        {
            let _held = cap.open_write_existing(os("sink")).unwrap();
            assert!(
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(temp.path().join("sink"))
                    .is_err()
            );
            assert!(std::fs::rename(temp.path().join("sink"), temp.path().join("moved")).is_err());
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(temp.path().join("sink"), temp.path().join("link")).unwrap();
            assert!(cap.open_write_existing(os("link")).is_err());
        }
    }

    #[test]
    fn creates_and_moves_files_and_directories_without_replacing() {
        let temp = tempfile::tempdir().unwrap();
        let root = DirectoryCap::open_root(temp.path()).unwrap();
        let a = root.create_dir_all(Path::new("a/b")).unwrap();
        let b = root.create_dir_all(Path::new("dest")).unwrap();
        a.create_new(os("one"))
            .unwrap()
            .write_all(b"contents")
            .unwrap();
        b.create_new(os("one")).unwrap().write_all(b"keep").unwrap();
        let identity = a
            .prepare_rename(os("one"))
            .unwrap()
            .metadata()
            .unwrap()
            .file_id;
        assert!(matches!(
            a.prepare_rename(os("one"))
                .unwrap()
                .rename_noreplace(&b, os("one")),
            Err(FsError::AlreadyExists)
        ));
        assert_eq!(
            std::fs::read(temp.path().join("dest/one")).unwrap(),
            b"keep"
        );
        a.prepare_rename(os("one"))
            .unwrap()
            .rename_noreplace(&b, os("two"))
            .unwrap();
        assert_eq!(
            b.prepare_rename(os("two"))
                .unwrap()
                .metadata()
                .unwrap()
                .file_id,
            identity
        );
        assert!(!temp.path().join("a/b/one").exists());
        drop(a);
        root.prepare_rename(os("a"))
            .unwrap()
            .rename_noreplace(&b, os("folder"))
            .unwrap();
        assert!(temp.path().join("dest/folder/b").is_dir());
    }

    #[test]
    fn rejects_path_and_device_aliases_and_exclusive_create_collisions() {
        let temp = tempfile::tempdir().unwrap();
        let root = DirectoryCap::open_root(temp.path()).unwrap();
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a\\b",
            "x:stream",
            "CON",
            "NUL.txt",
            "COM1",
            "LPT².txt",
            "CONIN$",
            "x.",
            "x ",
            "x\0",
        ] {
            assert!(root.create_new(os(bad)).is_err(), "{bad:?}");
            assert!(root.create_dir(os(bad)).is_err(), "{bad:?}");
        }
        assert!(root.open_dir(Path::new("../")).is_err());
        assert!(root.open_dir(temp.path()).is_err());
        root.create_new(os("é normal.txt")).unwrap();
        assert!(matches!(
            root.create_new(os("é normal.txt")),
            Err(FsError::AlreadyExists)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn retained_parent_cannot_be_redirected_by_replacement_or_links() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let root = DirectoryCap::open_root(temp.path()).unwrap();
        let held = root.create_dir_all(Path::new("parent")).unwrap();
        let other = tempfile::tempdir().unwrap();
        std::fs::write(other.path().join("victim"), b"keep").unwrap();
        std::fs::rename(temp.path().join("parent"), temp.path().join("old-parent")).unwrap();
        symlink(other.path(), temp.path().join("parent")).unwrap();
        held.create_new(os("victim"))
            .unwrap()
            .write_all(b"owned")
            .unwrap();
        assert_eq!(std::fs::read(other.path().join("victim")).unwrap(), b"keep");
        assert_eq!(
            std::fs::read(temp.path().join("old-parent/victim")).unwrap(),
            b"owned"
        );
        assert!(root.open_dir(Path::new("parent")).is_err());
        assert!(root.create_dir_all(Path::new("parent/nested")).is_err());
        symlink(other.path().join("victim"), temp.path().join("link")).unwrap();
        assert!(root.open_read(os("link")).is_err());
        assert!(root.prepare_rename(os("link")).is_err());
        assert!(DirectoryCap::open_root(&temp.path().join("parent")).is_err());
        rustix::fs::mknodat(
            &root.0.dir,
            "pipe",
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .unwrap();
        assert!(root.open_read(os("pipe")).is_err());
    }

    #[test]
    fn expected_object_removal_refuses_replacements_and_nonempty_directories() {
        let temp = tempfile::tempdir().unwrap();
        let root = DirectoryCap::open_root(temp.path()).unwrap();
        root.create_new(os("one")).unwrap();
        root.create_new(os("two")).unwrap();
        let one = root.entry_metadata(os("one")).unwrap().file_id.unwrap();
        let two = root.entry_metadata(os("two")).unwrap().file_id.unwrap();
        assert!(
            root.prepare_rename(os("one"))
                .unwrap()
                .remove(&two)
                .is_err()
        );
        assert!(root.entry_exists(os("one")).unwrap());
        root.prepare_rename(os("one"))
            .unwrap()
            .remove(&one)
            .unwrap();
        assert!(!root.entry_exists(os("one")).unwrap());
        let dir = root.create_dir_all(Path::new("dir")).unwrap();
        dir.create_new(os("child")).unwrap();
        let id = dir.file_id().unwrap();
        drop(dir);
        assert!(root.prepare_rename(os("dir")).unwrap().remove(&id).is_err());
        let dir = root.open_dir(Path::new("dir")).unwrap();
        let child = dir.entry_metadata(os("child")).unwrap().file_id.unwrap();
        dir.prepare_rename(os("child"))
            .unwrap()
            .remove(&child)
            .unwrap();
        drop(dir);
        root.prepare_rename(os("dir")).unwrap().remove(&id).unwrap();
        assert!(!root.entry_exists(os("dir")).unwrap());
        root.sync().unwrap();
    }

    #[test]
    fn discards_only_the_opened_incomplete_file() {
        let temp = tempfile::tempdir().unwrap();
        let cap = DirectoryCap::open_root(temp.path()).unwrap();
        let mut incomplete = cap.create_new(os("partial")).unwrap();
        incomplete.write_all(b"partial output").unwrap();
        cap.discard_created(os("partial"), incomplete).unwrap();
        assert!(!temp.path().join("partial").exists());
        #[cfg(unix)]
        {
            let original = cap.create_new(os("changed")).unwrap();
            std::fs::rename(temp.path().join("changed"), temp.path().join("moved")).unwrap();
            std::fs::write(temp.path().join("changed"), b"foreign").unwrap();
            assert!(cap.discard_created(os("changed"), original).is_err());
            assert_eq!(
                std::fs::read(temp.path().join("changed")).unwrap(),
                b"foreign"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn rename_waits_for_brief_index_read_without_weakening_retained_handles() {
        let temp = tempfile::tempdir().unwrap();
        let root = DirectoryCap::open_root(temp.path()).unwrap();
        let scan = root.create_dir_all(Path::new("scanned")).unwrap();
        scan.create_new(os("file"))
            .unwrap()
            .write_all(b"unchanged")
            .unwrap();
        let identity = scan.file_id().unwrap();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(80));
                drop(scan);
            });
            let source = root.prepare_rename(os("scanned")).unwrap();
            assert_eq!(source.metadata().unwrap().file_id, Some(identity.clone()));
            source.rename_noreplace(&root, os("renamed")).unwrap();
        });
        assert_eq!(
            std::fs::read(temp.path().join("renamed/file")).unwrap(),
            b"unchanged"
        );
        let held = root.open_dir(Path::new("renamed")).unwrap();
        // A lasting reader still prevents acquisition and mutation; no delete-sharing relaxation.
        assert!(root.prepare_rename(os("renamed")).is_err());
        assert_eq!(held.file_id().unwrap(), identity);
        assert!(!temp.path().join("scanned").exists());
    }

    #[cfg(windows)]
    #[test]
    fn retained_directories_and_source_refuse_concurrent_rename() {
        let temp = tempfile::tempdir().unwrap();
        let root = DirectoryCap::open_root(temp.path()).unwrap();
        let parent = root.create_dir_all(Path::new("parent")).unwrap();
        assert!(std::fs::rename(temp.path().join("parent"), temp.path().join("replaced")).is_err());
        parent
            .create_new(os("source"))
            .unwrap()
            .write_all(b"owned")
            .unwrap();
        let source = parent.prepare_rename(os("source")).unwrap();
        assert!(
            std::fs::rename(
                temp.path().join("parent/source"),
                temp.path().join("parent/replaced")
            )
            .is_err()
        );
        source.rename_noreplace(&parent, os("renamed")).unwrap();
        assert_eq!(
            std::fs::read(temp.path().join("parent/renamed")).unwrap(),
            b"owned"
        );
    }

    #[cfg(windows)]
    #[test]
    fn refuses_intermediate_final_and_root_junctions() {
        let temp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = DirectoryCap::open_root(temp.path()).unwrap();
        let link = temp.path().join("junction");
        // Junction creation does not require symlink privilege/developer mode on Windows.
        let status = std::process::Command::new("cmd.exe")
            .current_dir(temp.path())
            .args(["/d", "/c", "mklink", "/j"])
            .arg(&link)
            .arg(outside.path())
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        assert!(root.open_dir(Path::new("junction")).is_err());
        assert!(root.create_dir_all(Path::new("junction/new")).is_err());
        assert!(root.prepare_rename(os("junction")).is_err());
        assert!(root.open_read(os("junction")).is_err());
        assert!(DirectoryCap::open_root(&link).is_err());
        std::fs::remove_dir(link).unwrap();
    }
}

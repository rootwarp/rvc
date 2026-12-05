//! A directory opened one time, and file operations relative to it.
//!
//! Each operation is an `*at(2)` call on the directory descriptor. A later
//! change of the directory path, or of a parent, to a symlink does not move
//! the operation to another directory. Entry names are single components:
//! a name with a `/` or a NUL byte is refused.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;

/// An open directory.
#[derive(Debug)]
pub(crate) struct DirHandle {
    file: File,
}

impl DirHandle {
    /// Open the directory at `path`. The path is resolved one time, here.
    /// `None` when it does not exist.
    pub(crate) fn open(path: &Path) -> io::Result<Option<Self>> {
        use std::os::unix::fs::OpenOptionsExt;
        let opened = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(path);
        match opened {
            Ok(file) => Ok(Some(Self { file })),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Open the subdirectory `name` of this directory. A symlink is refused.
    /// `None` when `name` does not exist.
    pub(crate) fn open_subdir(&self, name: &OsStr) -> io::Result<Option<Self>> {
        match self.open_at(name, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW, 0) {
            Ok(file) => Ok(Some(Self { file })),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The descriptor, for `fsync` and `fstat`.
    pub(crate) fn file(&self) -> &File {
        &self.file
    }

    /// The entry names, without `.` and `..`. The list is read from this
    /// descriptor, not from a path.
    #[allow(unsafe_code)]
    pub(crate) fn names(&self) -> io::Result<Vec<OsString>> {
        let fd = self.file.try_clone()?.into_raw_fd();
        // SAFETY: `fd` is a new descriptor that this call owns. `fdopendir`
        // takes it over on success; on failure it stays ours to close.
        let stream = unsafe { libc::fdopendir(fd) };
        if stream.is_null() {
            let err = io::Error::last_os_error();
            // SAFETY: `fdopendir` failed, so `fd` is still owned here.
            drop(unsafe { File::from_raw_fd(fd) });
            return Err(err);
        }
        // The clone shares the offset of `self.file`. Start at the first entry.
        // SAFETY: `stream` is a valid stream from `fdopendir`.
        unsafe { libc::rewinddir(stream) };
        let mut names = Vec::new();
        let result = loop {
            set_errno(0);
            // SAFETY: `stream` is valid until `closedir` below.
            let entry = unsafe { libc::readdir(stream) };
            if entry.is_null() {
                let err = io::Error::last_os_error();
                break if err.raw_os_error().unwrap_or(0) == 0 { Ok(()) } else { Err(err) };
            }
            // SAFETY: `readdir` returned an entry whose `d_name` is a
            // NUL-terminated string that stays valid until the next call.
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
            if name != b"." && name != b".." {
                names.push(OsString::from_vec(name.to_vec()));
            }
        };
        // SAFETY: `stream` is valid, and `closedir` also closes `fd`.
        unsafe { libc::closedir(stream) };
        result.map(|()| names)
    }

    /// Open the entry `name`. `flags` are added to `O_CLOEXEC`. `mode` is
    /// used only with `O_CREAT`.
    #[allow(unsafe_code)]
    pub(crate) fn open_at(
        &self,
        name: &OsStr,
        flags: libc::c_int,
        mode: libc::c_uint,
    ) -> io::Result<File> {
        let name = entry_name(name)?;
        // SAFETY: `name` is a NUL-terminated string that lives during the
        // call, and `self.file` keeps the descriptor open.
        let fd = unsafe {
            libc::openat(self.file.as_raw_fd(), name.as_ptr(), flags | libc::O_CLOEXEC, mode)
        };
        if fd == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `openat` returned a new descriptor that nothing else owns.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    /// Remove the entry `name`. A symlink is removed, not its target.
    #[allow(unsafe_code)]
    pub(crate) fn unlink(&self, name: &OsStr) -> io::Result<()> {
        let name = entry_name(name)?;
        // SAFETY: `name` is a NUL-terminated string that lives during the
        // call, and `self.file` keeps the descriptor open.
        if unsafe { libc::unlinkat(self.file.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// The text of the symlink `name`. A text of `PATH_MAX` bytes or more is
    /// an error.
    pub(crate) fn read_link(&self, name: &OsStr) -> io::Result<OsString> {
        self.read_link_within(name, libc::PATH_MAX as usize)
    }

    /// [`Self::read_link`] with a buffer of `cap` bytes. A text that fills the
    /// buffer can be truncated, so it is an error.
    #[allow(unsafe_code)]
    fn read_link_within(&self, name: &OsStr, cap: usize) -> io::Result<OsString> {
        let name = entry_name(name)?;
        let mut buf = vec![0u8; cap];
        // SAFETY: `name` lives during the call, `buf` has `buf.len()` bytes,
        // and `self.file` keeps the descriptor open.
        let len = unsafe {
            libc::readlinkat(
                self.file.as_raw_fd(),
                name.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        let len = usize::try_from(len).map_err(|_| io::Error::last_os_error())?;
        if len >= buf.len() {
            return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
        }
        buf.truncate(len);
        Ok(OsString::from_vec(buf))
    }

    /// Open, read-only, the file that the symlink `name` names, when its text
    /// is a relative path with no `..` and with no symlink on the way. Each
    /// component is opened from this descriptor with `O_NOFOLLOW`, so the
    /// file is in this directory or below it. `None` for each other link.
    pub(crate) fn open_link_inside(&self, name: &OsStr) -> io::Result<Option<File>> {
        let target = self.read_link(name)?;
        let bytes = target.as_bytes();
        if bytes.first() == Some(&b'/') {
            return Ok(None);
        }
        let parts: Vec<&[u8]> =
            bytes.split(|b| *b == b'/').filter(|part| !part.is_empty() && *part != b".").collect();
        let Some((last, dirs)) = parts.split_last() else {
            return Ok(None);
        };
        if parts.iter().any(|part| *part == b"..") {
            return Ok(None);
        }
        let mut owned: Option<Self> = None;
        for dir in dirs {
            let at = owned.as_ref().unwrap_or(self);
            let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
            match at.open_at(OsStr::from_bytes(dir), flags, 0) {
                Ok(file) => owned = Some(Self { file }),
                Err(e) if refused_link(&e) => return Ok(None),
                Err(e) => return Err(e),
            }
        }
        let at = owned.as_ref().unwrap_or(self);
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK;
        match at.open_at(OsStr::from_bytes(last), flags, 0) {
            Ok(file) => Ok(Some(file)),
            Err(e) if refused_link(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// `O_NOFOLLOW` met a symlink, or `O_DIRECTORY` met a file.
pub(crate) fn refused_link(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR))
}

fn entry_name(name: &OsStr) -> io::Result<CString> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.contains(&b'/') || bytes == b"." || bytes == b".." {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not an entry name"));
    }
    CString::new(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

#[allow(unsafe_code)]
fn set_errno(value: libc::c_int) {
    // SAFETY: the errno location of this thread is always valid.
    unsafe {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            *libc::__errno_location() = value;
        }
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        {
            *libc::__error() = value;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_lists_the_opened_directory_after_its_path_moves() {
        let parent = tempfile::tempdir().unwrap();
        let dir = parent.path().join("d");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("a"), b"1").unwrap();
        let handle = DirHandle::open(&dir).unwrap().expect("exists");
        std::fs::rename(&dir, parent.path().join("moved")).unwrap();
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("b"), b"2").unwrap();
        assert_eq!(handle.names().unwrap(), vec![OsString::from("a")]);
        assert_eq!(handle.names().unwrap(), vec![OsString::from("a")], "a second read");
    }

    #[test]
    fn open_link_inside_follows_only_a_relative_path_with_no_link() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/file"), b"inside").unwrap();
        std::fs::write(outside.path().join("file"), b"outside").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("out")).unwrap();
        let absolute = dir.path().join("sub/file");
        let links = [
            ("rel", Path::new("sub/file"), true),
            ("dot", Path::new("./sub/./file"), true),
            ("abs", absolute.as_path(), false),
            ("up", Path::new("../x/sub/file"), false),
            ("via-link", Path::new("out/file"), false),
            ("chain", Path::new("rel"), false),
        ];
        for (name, target, _) in links {
            std::os::unix::fs::symlink(target, dir.path().join(name)).unwrap();
        }
        let handle = DirHandle::open(dir.path()).unwrap().expect("exists");
        for (name, _, inside) in links {
            let opened = handle.open_link_inside(OsStr::new(name)).unwrap();
            assert_eq!(opened.is_some(), inside, "{name}");
        }
        let dangling = "dangling";
        std::os::unix::fs::symlink("no-such-file", dir.path().join(dangling)).unwrap();
        let err = handle.open_link_inside(OsStr::new(dangling)).expect_err("dangling");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn read_link_refuses_a_text_that_fills_the_buffer() {
        let dir = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("abc", dir.path().join("short")).unwrap();
        std::os::unix::fs::symlink("abcd", dir.path().join("full")).unwrap();
        let handle = DirHandle::open(dir.path()).unwrap().expect("exists");
        assert_eq!(handle.read_link_within(OsStr::new("short"), 4).unwrap(), "abc");
        let err = handle.read_link_within(OsStr::new("full"), 4).expect_err("truncated");
        assert_eq!(err.raw_os_error(), Some(libc::ENAMETOOLONG));
    }

    #[test]
    fn an_entry_name_is_one_component() {
        let dir = tempfile::tempdir().unwrap();
        let handle = DirHandle::open(dir.path()).unwrap().expect("exists");
        for name in ["", ".", "..", "a/b"] {
            let err = handle.unlink(OsStr::new(name)).expect_err(name);
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{name:?}");
        }
    }
}

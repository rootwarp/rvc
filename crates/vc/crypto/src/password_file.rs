//! Secret-file reads that keep each copy of the secret in a zeroized buffer.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use zeroize::Zeroizing;

/// The smallest read buffer, for a file without a size, for example a FIFO.
const MIN_READ_BUFFER: usize = 64;

/// The largest secret file that [`read_password_file`] reads: 16 MiB. An
/// `rvc` password file of 100,000 keys is about 15 MB.
pub const MAX_SECRET_FILE_BYTES: usize = 16 * 1024 * 1024;

/// Reads the password file (or another secret file, for example an API token)
/// at `path` and keeps the part of its text that `trim` returns.
///
/// [`std::fs::read_to_string`] grows a plain `Vec<u8>` and a trim followed by
/// `to_string()` makes a second copy. When those drop, the password stays in
/// freed heap memory. This function reads into a [`Zeroizing`] buffer sized
/// from the file metadata. When the file is larger than that size, the bytes
/// move to a larger [`Zeroizing`] buffer and the old buffer is zeroized. The
/// UTF-8 check and the trim work in place (a removed start moves the kept
/// bytes down in the same buffer), so the returned value is the only copy
/// that this process makes. The kernel page cache is not in scope.
///
/// # Errors
///
/// The I/O error of the open or the read, [`io::ErrorKind::InvalidData`]
/// when the file is not UTF-8 (the same error as `read_to_string`),
/// [`io::ErrorKind::FileTooLarge`] when the file has more than
/// [`MAX_SECRET_FILE_BYTES`] bytes (also a FIFO or a device that does not
/// end), or [`io::ErrorKind::OutOfMemory`] when the buffer cannot be
/// allocated.
///
/// # Panics
///
/// If `trim` returns a value that is not a part of its argument, for
/// example a `&'static str`.
///
/// # Examples
///
/// ```
/// let file = std::env::temp_dir().join(format!("rvc-doc-password-{}", std::process::id()));
/// std::fs::write(&file, "correct horse\n").expect("write the password file");
/// let password = rvc_crypto::read_password_file(&file, |text| text.trim_end_matches('\n'))
///     .expect("read the password file");
/// assert_eq!(password.as_str(), "correct horse");
/// std::fs::remove_file(&file).expect("remove the password file");
/// ```
pub fn read_password_file(
    path: impl AsRef<Path>,
    trim: impl FnOnce(&str) -> &str,
) -> io::Result<Zeroizing<String>> {
    read_secret_from_file(&File::open(path)?, trim)
}

/// Reads the open secret `file` to its end, the same way as
/// [`read_password_file`], and keeps the part of its text that `trim`
/// returns. Use it when the caller opens the file itself, for example
/// relative to a directory handle.
///
/// # Errors
///
/// The same errors as [`read_password_file`], without the open error.
///
/// # Panics
///
/// If `trim` returns a value that is not a part of its argument.
///
/// # Examples
///
/// ```
/// let path = std::env::temp_dir().join(format!("rvc-doc-secret-{}", std::process::id()));
/// std::fs::write(&path, "{\"version\": 4}").expect("write the file");
/// let file = std::fs::File::open(&path).expect("open the file");
/// let text = rvc_crypto::read_secret_from_file(&file, |text| text).expect("read the file");
/// assert_eq!(text.as_str(), "{\"version\": 4}");
/// std::fs::remove_file(&path).expect("remove the file");
/// ```
pub fn read_secret_from_file(
    file: &File,
    trim: impl FnOnce(&str) -> &str,
) -> io::Result<Zeroizing<String>> {
    let size = file.metadata().map(|meta| meta.len()).unwrap_or(0);
    let size_hint = usize::try_from(size).unwrap_or(usize::MAX);
    let mut reader = file;
    let bytes = read_to_end_zeroizing(&mut reader, size_hint, MAX_SECRET_FILE_BYTES)?;
    let mut text = into_zeroizing_string(bytes)?;
    let kept = trim(text.as_str());
    let start = (kept.as_ptr() as usize)
        .checked_sub(text.as_ptr() as usize)
        .filter(|start| start.saturating_add(kept.len()) <= text.len())
        .expect("the trim of a password file must return a part of its text");
    let end = start + kept.len();
    text.truncate(end);
    text.drain(..start);
    Ok(text)
}

/// Reads `reader` to its end into a [`Zeroizing`] buffer of at most
/// `max_len` bytes. One spare byte past `size_hint` lets the read that finds
/// the end use the buffer and not grow it. A read that gets byte
/// `max_len + 1` stops with [`io::ErrorKind::FileTooLarge`].
fn read_to_end_zeroizing(
    reader: &mut impl Read,
    size_hint: usize,
    max_len: usize,
) -> io::Result<Zeroizing<Vec<u8>>> {
    if size_hint > max_len {
        return Err(too_large(max_len));
    }
    let limit = max_len.saturating_add(1);
    let mut buf = zeroed_buffer(size_hint.saturating_add(1).max(MIN_READ_BUFFER).min(limit))?;
    let mut filled = 0;
    loop {
        if filled == buf.len() {
            if filled >= limit {
                return Err(too_large(max_len));
            }
            let mut larger = zeroed_buffer(buf.len().saturating_mul(2).min(limit))?;
            larger[..filled].copy_from_slice(&buf[..filled]);
            buf = larger;
        }
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    buf.truncate(filled);
    Ok(buf)
}

/// A [`Zeroizing`] buffer of `len` zero bytes. A failed allocation is an
/// [`io::ErrorKind::OutOfMemory`] error, not an abort.
fn zeroed_buffer(len: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(len).map_err(|e| {
        io::Error::new(
            io::ErrorKind::OutOfMemory,
            format!("secret-file buffer of {len} bytes: {e}"),
        )
    })?;
    buf.resize(len, 0);
    Ok(Zeroizing::new(buf))
}

fn too_large(max_len: usize) -> io::Error {
    io::Error::new(io::ErrorKind::FileTooLarge, format!("the file is larger than {max_len} bytes"))
}

/// Moves the bytes into a `String` without a copy, after the UTF-8 check.
fn into_zeroizing_string(mut bytes: Zeroizing<Vec<u8>>) -> io::Result<Zeroizing<String>> {
    match String::from_utf8(std::mem::take(&mut *bytes)) {
        Ok(text) => Ok(Zeroizing::new(text)),
        Err(e) => {
            drop(Zeroizing::new(e.into_bytes()));
            Err(io::Error::new(io::ErrorKind::InvalidData, "stream did not contain valid UTF-8"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Gives at most `chunk` bytes for each read, and `Interrupted` before the
    /// first byte.
    struct ChunkedReader<'a> {
        data: &'a [u8],
        chunk: usize,
        interrupted: bool,
    }

    impl Read for ChunkedReader<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::ErrorKind::Interrupted.into());
            }
            let n = self.chunk.min(out.len()).min(self.data.len());
            out[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    fn password_file(content: &[u8]) -> tempfile::NamedTempFile {
        let file = tempfile::NamedTempFile::new().expect("create a temp file");
        std::fs::write(file.path(), content).expect("write the password file");
        file
    }

    #[test]
    fn test_read_password_file_keeps_the_prefix_that_the_trim_returns() {
        let file = password_file(b"pass word\r\n\n");

        let signer = read_password_file(file.path(), |text| text.trim_end_matches('\n'))
            .expect("read with the signer trim");
        let keygen = read_password_file(file.path(), |text| {
            text.trim_end_matches('\n').trim_end_matches('\r')
        })
        .expect("read with the keygen trim");
        let untrimmed = read_password_file(file.path(), |text| text).expect("read untrimmed");

        assert_eq!(signer.as_str(), "pass word\r");
        assert_eq!(keygen.as_str(), "pass word");
        assert_eq!(untrimmed.as_str(), "pass word\r\n\n");
    }

    #[test]
    fn test_read_password_file_of_only_newlines_is_empty() {
        let file = password_file(b"\n\n");
        let password = read_password_file(file.path(), |text| text.trim_end_matches('\n'))
            .expect("read the password file");
        assert_eq!(password.as_str(), "");
    }

    #[test]
    fn test_read_password_file_refuses_non_utf8_like_read_to_string() {
        let file = password_file(b"pass\xff\n");
        let err = read_password_file(file.path(), |text| text).expect_err("not UTF-8");
        let std_err = std::fs::read_to_string(file.path()).expect_err("not UTF-8");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(err.to_string(), std_err.to_string());
    }

    #[test]
    fn test_read_password_file_returns_the_open_error() {
        let dir = tempfile::tempdir().expect("create a temp dir");
        let err = read_password_file(dir.path().join("missing"), |text| text)
            .expect_err("the file does not exist");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn test_read_password_file_removes_a_start_in_place() {
        let file = password_file(b" \t token \n");

        let token = read_password_file(file.path(), str::trim).expect("read the file");

        assert_eq!(token.as_str(), "token");
        assert!(token.capacity() > token.len(), "the trim must not copy into a new buffer");
    }

    #[test]
    #[should_panic(expected = "must return a part of its text")]
    fn test_read_password_file_panics_on_a_trim_that_is_not_a_part_of_the_text() {
        let file = password_file(b"pass");
        let _ = read_password_file(file.path(), |_| "pass");
    }

    #[test]
    fn test_read_to_end_zeroizing_grows_past_a_zero_size_hint_and_keeps_every_byte() {
        let data: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
        let mut reader = ChunkedReader { data: &data, chunk: 7, interrupted: false };

        let read = read_to_end_zeroizing(&mut reader, 0, MAX_SECRET_FILE_BYTES);

        assert_eq!(read.map(|buf| buf.to_vec()).map_err(|e| e.kind()), Ok(data));
    }

    #[test]
    fn test_read_to_end_zeroizing_reads_a_file_of_its_size_hint_without_growth() {
        let data = [b'p'; 200];
        let mut reader = ChunkedReader { data: &data, chunk: usize::MAX, interrupted: false };

        let buf = read_to_end_zeroizing(&mut reader, data.len(), MAX_SECRET_FILE_BYTES)
            .expect("read to the end");

        assert_eq!(buf.as_slice(), data.as_slice());
        assert_eq!(buf.capacity(), data.len() + 1);
    }

    #[test]
    fn test_read_to_end_zeroizing_returns_a_read_error() {
        struct Failing;
        impl Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::PermissionDenied.into())
            }
        }
        let err = read_to_end_zeroizing(&mut Failing, 10, MAX_SECRET_FILE_BYTES)
            .expect_err("the read fails");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }
    #[test]
    fn test_read_to_end_zeroizing_refuses_a_size_hint_above_the_limit() {
        let data = [b'p'; 20];
        let mut reader = ChunkedReader { data: &data, chunk: usize::MAX, interrupted: true };

        let read = read_to_end_zeroizing(&mut reader, 11, 10);

        assert_eq!(
            read.map(|buf| buf.to_vec()).map_err(|e| e.kind()),
            Err(io::ErrorKind::FileTooLarge)
        );
        assert_eq!(reader.data.len(), 20, "no byte is read for a size above the limit");
    }

    #[test]
    fn test_read_to_end_zeroizing_reads_an_input_of_exactly_the_limit() {
        let data = [b'p'; 100];
        let mut reader = ChunkedReader { data: &data, chunk: 7, interrupted: false };

        let read = read_to_end_zeroizing(&mut reader, 0, 100);

        assert_eq!(read.map(|buf| buf.to_vec()).map_err(|e| e.kind()), Ok(data.to_vec()));
    }

    #[test]
    fn test_read_to_end_zeroizing_refuses_an_input_above_the_limit_without_a_size() {
        let data = [b'p'; 101];
        let mut reader = ChunkedReader { data: &data, chunk: 7, interrupted: false };

        let read = read_to_end_zeroizing(&mut reader, 0, 100);

        assert_eq!(
            read.map(|buf| buf.to_vec()).map_err(|e| e.kind()),
            Err(io::ErrorKind::FileTooLarge)
        );
    }

    #[test]
    fn test_read_to_end_zeroizing_stops_an_input_that_does_not_end() {
        let read = read_to_end_zeroizing(&mut io::repeat(b'p'), 0, 1000);

        let err = read.expect_err("an input that does not end is refused");
        assert_eq!(err.kind(), io::ErrorKind::FileTooLarge);
        assert_eq!(err.to_string(), "the file is larger than 1000 bytes");
    }

    #[test]
    fn test_zeroed_buffer_returns_an_error_when_it_cannot_allocate() {
        let result = std::panic::catch_unwind(|| zeroed_buffer(usize::MAX).map(drop));

        let kind = result.map(|alloc| alloc.map_err(|e| e.kind()));
        assert!(
            matches!(kind, Ok(Err(io::ErrorKind::OutOfMemory))),
            "usize::MAX bytes must be an OutOfMemory error, not a panic: {kind:?}"
        );
    }
}

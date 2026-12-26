//! Low-level audit file I/O, locking, sanitization, and quarantine helpers.

#[cfg(unix)]
use nix::libc;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use super::{AuditEntry, AuditError};

pub(super) const DEFAULT_MAX_AUDIT_BYTES: u64 = 16 * 1024 * 1024;
pub(super) const DEFAULT_AUDIT_ARCHIVES: usize = 5;
pub(super) const MAX_AUDIT_FIELD_BYTES: usize = 4096;
/// Audit entries contain three bounded user-controlled fields plus fixed-size
/// metadata. Refuse an unexpectedly large trailing line instead of restoring
/// the former full-log scan on every append.
pub(super) const MAX_AUDIT_ENTRY_BYTES: usize = 128 * 1024;

/// Escape caller-controlled text before it is rendered as a human-readable
/// tracing message.
///
/// The on-disk JSONL path is escaped by `serde_json`, but a plaintext tracing
/// subscriber writes the message verbatim, so a newline, carriage return, ANSI
/// escape, or Unicode bidi/invisible spoofing character in a caller-supplied
/// description would let that caller forge additional log records or spoof the
/// operator's terminal.
pub(super) fn tracing_safe_audit_text(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            c if !crate::cli::style::terminal_character_allowed(c) => {
                // Fully qualified so this stays unambiguous next to `std::io::Write`.
                let _ =
                    std::fmt::Write::write_fmt(&mut escaped, format_args!("\\u{{{:x}}}", c as u32));
            }
            c => escaped.push(c),
        }
    }
    escaped
}

pub(super) fn bounded_audit_field(value: &str) -> String {
    if value.len() <= MAX_AUDIT_FIELD_BYTES {
        return value.to_string();
    }
    let mut end = MAX_AUDIT_FIELD_BYTES;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

pub(super) fn rotated_path(path: &Path, index: usize) -> PathBuf {
    path.with_added_extension(index.to_string())
}

pub(super) fn open_read_file(path: &Path) -> Result<File, AuditError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    open_regular_audit_file(&options, path)
}

pub(super) fn open_lock_file(path: &Path) -> Result<File, AuditError> {
    let mut options = OpenOptions::new();
    options.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    options
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    open_regular_audit_file(&options, path)
}

pub(super) fn open_append_file(path: &Path) -> Result<File, AuditError> {
    let mut options = OpenOptions::new();
    options.create(true).read(true).append(true);
    #[cfg(unix)]
    options
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    open_regular_audit_file(&options, path)
}

pub(super) fn open_err(path: &Path, source: io::Error) -> AuditError {
    AuditError::Open {
        path: path.display().to_string(),
        source,
    }
}

pub(super) fn read_err(path: &Path, source: io::Error) -> AuditError {
    AuditError::Read {
        path: path.display().to_string(),
        source,
    }
}

pub(super) fn write_err(path: &Path, source: io::Error) -> AuditError {
    AuditError::Write {
        path: path.display().to_string(),
        source,
    }
}

pub(super) fn unlock_err(path: &Path, source: io::Error) -> AuditError {
    AuditError::Unlock {
        path: path.display().to_string(),
        source,
    }
}

pub(super) fn finish_locked_operation<T>(
    result: Result<T, AuditError>,
    unlock_result: Result<(), AuditError>,
    context: &str,
) -> Result<T, AuditError> {
    match result {
        Ok(value) => {
            unlock_result?;
            Ok(value)
        }
        Err(error) => {
            if let Err(unlock_error) = unlock_result {
                let error = tracing_safe_audit_text(&unlock_error.to_string());
                tracing::warn!("Failed to unlock audit log after {context} error: {error}");
            }
            Err(error)
        }
    }
}

fn open_regular_audit_file(options: &OpenOptions, path: &Path) -> Result<File, AuditError> {
    let open = || -> io::Result<File> {
        let file = options.open(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "audit storage must be a regular file",
            ));
        }
        Ok(file)
    };
    open().map_err(|source| open_err(path, source))
}

pub(super) fn ensure_trailing_newline(file: &mut File) -> io::Result<()> {
    let len = file.metadata()?.len();
    if len > 0 {
        file.seek(SeekFrom::End(-1))?;
        let mut byte = [0u8; 1];
        file.read_exact(&mut byte)?;
        if byte[0] != b'\n' {
            file.seek(SeekFrom::End(0))?;
            writeln!(file)?;
        }
    }
    Ok(())
}

pub(super) fn quarantine_corrupt_audit_log(path: &Path) -> Result<PathBuf, AuditError> {
    let stamp = jiff::Timestamp::now()
        .strftime("%Y%m%dT%H%M%S%.6fZ")
        .to_string();
    quarantine_corrupt_audit_log_with_stamp(path, &stamp)
}

fn quarantine_corrupt_audit_log_with_stamp(
    path: &Path,
    stamp: &str,
) -> Result<PathBuf, AuditError> {
    if path.file_name().is_none() {
        return Err(AuditError::CreateDir {
            path: path.display().to_string(),
            source: io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"),
        });
    }

    let mut quarantined = path.with_added_extension(format!("corrupt-{stamp}"));
    let mut counter = 1u32;
    // Check symlink_metadata so a dangling symlink at the quarantine path is not clobbered.
    while std::fs::symlink_metadata(&quarantined).is_ok() {
        quarantined = path.with_added_extension(format!("corrupt-{stamp}-{counter}"));
        counter += 1;
    }

    std::fs::rename(path, &quarantined).map_err(|source| write_err(&quarantined, source))?;
    Ok(quarantined)
}

pub(super) fn with_audit_read_lock<T>(
    path: &Path,
    operation: impl FnOnce() -> Result<T, AuditError>,
) -> Result<T, AuditError> {
    let lock_path = path.with_extension("lock");
    let lock = open_lock_file(&lock_path)?;
    lock.lock_shared()
        .map_err(|source| open_err(&lock_path, source))?;
    let result = operation();
    let unlock_result = lock
        .unlock()
        .map_err(|source| unlock_err(&lock_path, source));
    finish_locked_operation(result, unlock_result, "read")
}

/// Bound allocation before parsing, even for an unterminated interior record.
pub(super) fn audit_lines(file: File) -> impl Iterator<Item = io::Result<String>> {
    let mut reader = BufReader::new(file);
    let limit = u64::try_from(MAX_AUDIT_ENTRY_BYTES + 2).unwrap_or(u64::MAX);
    std::iter::from_fn(move || {
        let mut line = String::new();
        match reader.by_ref().take(limit).read_line(&mut line) {
            Ok(0) => return None,
            Err(error) => return Some(Err(error)),
            Ok(_) => {}
        }
        if line.ends_with('\n') {
            line.pop();
            if line.ends_with('\r') {
                line.pop();
            }
        }
        if line.len() > MAX_AUDIT_ENTRY_BYTES {
            return Some(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("audit entry exceeds {MAX_AUDIT_ENTRY_BYTES} bytes"),
            )));
        }
        Some(Ok(line))
    })
}

/// Read every JSONL entry. Missing files are empty; symlinks, IO, and parse failures are errors.
pub(super) fn read_all_entries(path: &Path) -> Result<Vec<AuditEntry>, AuditError> {
    with_audit_read_lock(path, || read_all_entries_unlocked(path))
}

fn read_all_entries_unlocked(path: &Path) -> Result<Vec<AuditEntry>, AuditError> {
    let file = match open_read_file(path) {
        Ok(file) => file,
        Err(AuditError::Open { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return Ok(Vec::new());
        }
        Err(error) => return Err(error),
    };

    let path_str = path.display().to_string();
    let mut entries = Vec::new();
    for (index, line) in audit_lines(file).enumerate() {
        let line = line.map_err(|source| AuditError::Read {
            path: path_str.clone(),
            source,
        })?;
        if line.is_empty() {
            continue;
        }
        let entry = serde_json::from_str::<AuditEntry>(&line).map_err(|source| {
            AuditError::CorruptLine {
                path: path_str.clone(),
                line: index + 1,
                source,
            }
        })?;
        entries.push(entry);
    }
    Ok(entries)
}

pub(super) fn get_last_hash(path: &Path) -> Result<String, AuditError> {
    let mut file = match open_read_file(path) {
        Ok(file) => file,
        Err(AuditError::Open { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return Ok("genesis".to_string());
        }
        Err(error) => return Err(error),
    };
    let length = file
        .metadata()
        .map_err(|source| read_err(path, source))?
        .len();
    if length == 0 {
        return Ok("genesis".to_string());
    }

    // Include the preceding separator and a possible CRLF terminator.
    let max_tail_bytes = u64::try_from(MAX_AUDIT_ENTRY_BYTES + 3).unwrap_or(u64::MAX);
    let tail_start = length.saturating_sub(max_tail_bytes);
    file.seek(SeekFrom::Start(tail_start))
        .map_err(|source| read_err(path, source))?;
    let mut tail = Vec::with_capacity(usize::try_from(length - tail_start).unwrap_or(0));
    file.take(max_tail_bytes)
        .read_to_end(&mut tail)
        .map_err(|source| read_err(path, source))?;

    while tail
        .last()
        .is_some_and(|byte| matches!(byte, b'\n' | b'\r'))
    {
        tail.pop();
    }
    if tail.is_empty() && tail_start == 0 {
        return Ok("genesis".to_string());
    }
    let line_start = tail
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |index| index + 1);
    if (tail_start > 0 && line_start == 0) || tail.len() - line_start > MAX_AUDIT_ENTRY_BYTES {
        return Err(AuditError::Read {
            path: path.display().to_string(),
            source: io::Error::new(
                io::ErrorKind::InvalidData,
                format!("no complete audit entry within {MAX_AUDIT_ENTRY_BYTES} bytes"),
            ),
        });
    }
    let line_number = if tail_start == 0 {
        memchr::memchr_iter(b'\n', &tail[..line_start]).count() + 1
    } else {
        0
    };
    let line = std::str::from_utf8(&tail[line_start..]).map_err(|source| AuditError::Read {
        path: path.display().to_string(),
        source: io::Error::new(io::ErrorKind::InvalidData, source),
    })?;
    let entry =
        serde_json::from_str::<AuditEntry>(line).map_err(|source| AuditError::CorruptLine {
            path: path.display().to_string(),
            line: line_number,
            source,
        })?;
    entry.hash.ok_or_else(|| AuditError::MissingHash {
        path: path.display().to_string(),
        line: line_number,
    })
}

// Directory fsync persists the marker name and quarantine rename on Unix.
// Windows does not support opening a directory with File::open for fsync.
pub(super) fn sync_audit_directory(path: &Path) -> Result<(), AuditError> {
    #[cfg(unix)]
    {
        File::open(path)
            .and_then(|directory| directory.sync_all())
            .map_err(|source| AuditError::Write {
                path: path.display().to_string(),
                source,
            })?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod storage_coverage_tests {
    use super::*;

    #[test]
    fn storage_edge_cases_cover_utf8_truncation_blank_lines_and_errors() {
        let multi = format!("a{}", "🦀".repeat(1025));
        let bounded = bounded_audit_field(&multi);
        assert!(bounded.len() <= MAX_AUDIT_FIELD_BYTES);
        assert!(bounded.is_char_boundary(bounded.len()));

        assert!(quarantine_corrupt_audit_log(Path::new("/")).is_err());

        let dir = tempfile::tempdir().expect("tempdir");
        assert!(quarantine_corrupt_audit_log(&dir.path().join("missing.jsonl")).is_err());

        let blank_only = dir.path().join("blank.jsonl");
        std::fs::write(&blank_only, "\n\r\n").expect("write blank");
        assert_eq!(get_last_hash(&blank_only).expect("genesis"), "genesis");
        assert!(read_all_entries(&blank_only).expect("empty").is_empty());

        let corrupt = dir.path().join("collide.jsonl");
        std::fs::write(&corrupt, b"bad").expect("write corrupt");
        let existing_q = corrupt.with_added_extension("corrupt-20260101T000000.000000Z");
        std::fs::write(&existing_q, b"prior").expect("write existing quarantine");
        let quarantined =
            quarantine_corrupt_audit_log_with_stamp(&corrupt, "20260101T000000.000000Z")
                .expect("quarantine with collision suffix");
        assert!(quarantined.to_string_lossy().ends_with("-1"));

        let err = finish_locked_operation::<()>(
            Err(read_err(&blank_only, io::Error::other("read"))),
            Err(unlock_err(&blank_only, io::Error::other("unlock"))),
            "read",
        );
        assert!(err.is_err());

        assert_eq!(
            tracing_safe_audit_text("ok\u{202e}spoof\u{2066}\u{200b}"),
            "ok\\u{202e}spoof\\u{2066}\\u{200b}"
        );

        #[cfg(unix)]
        {
            assert!(sync_audit_directory(&dir.path().join("no-such-dir")).is_err());
            let dir_file = File::open(dir.path()).expect("open dir");
            assert!(audit_lines(dir_file).next().expect("eisdir item").is_err());
        }
    }
}

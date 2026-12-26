//! Bounded native file snapshots, decompression and shared deb822 syntax.

use std::fs;
use std::io::Read;
use std::path::Path;

#[cfg(test)]
use ahash::AHashSet;
use anyhow::{Context, Result};

use super::MAX_INDEX_SNAPSHOT_BYTES;
use crate::runtimes::common::{BudgetedWriter, decode_xz_to};

// Native files are snapshots, not streams. O_NONBLOCK prevents a FIFO open
// from blocking before the regular-file check; O_NOFOLLOW rejects symlinks.
pub(crate) fn read_native_bytes(path: &Path, limit: u64) -> Result<Vec<u8>> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("Failed to open native index {}", path.display()))?;
    let before = file.metadata()?;
    anyhow::ensure!(
        before.is_file(),
        "Native index must be a regular file: {}",
        path.display()
    );
    anyhow::ensure!(
        before.len() <= limit,
        "Native index exceeds {limit} bytes: {}",
        path.display()
    );
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() as u64 <= limit,
        "Native index exceeds {limit} bytes"
    );
    let after = file.metadata()?;
    anyhow::ensure!(
        before.len() == after.len() && before.modified()? == after.modified()?,
        "Native index changed while reading: {}",
        path.display()
    );
    Ok(bytes)
}

pub(super) fn read_native_text(path: &Path) -> Result<String> {
    String::from_utf8(read_native_bytes(path, MAX_INDEX_SNAPSHOT_BYTES)?)
        .with_context(|| format!("Invalid UTF-8 in native index {}", path.display()))
}

pub(super) fn read_decoded_bytes(reader: impl Read, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(limit + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() as u64 <= limit,
        "Decoded native index exceeds {limit} bytes"
    );
    Ok(bytes)
}

// lz4_flex 0.14 treats EOF before the end mark as successful completion and
// stops Read at each end mark. Check frame boundaries, then let the pinned
// decoder validate header/block/content checksums for every complete frame.
pub(super) fn decode_complete_lz4(bytes: &[u8], limit: u64) -> Result<Vec<u8>> {
    let mut offset = 0;
    let mut output = Vec::new();
    anyhow::ensure!(!bytes.is_empty(), "Missing LZ4 frame");
    while offset < bytes.len() {
        let start = offset;
        let header = bytes
            .get(offset..offset + 7)
            .context("Truncated LZ4 header")?;
        anyhow::ensure!(header[..4] == [4, 34, 77, 24], "Invalid LZ4 frame magic");
        let flags = header[4];
        offset += 7 + usize::from(flags & 8 != 0) * 8 + usize::from(flags & 1 != 0) * 4;
        anyhow::ensure!(offset <= bytes.len(), "Truncated LZ4 header");
        loop {
            let block = bytes
                .get(offset..offset + 4)
                .context("Missing LZ4 end mark")?;
            let size = u32::from_le_bytes(block.try_into()?) as usize;
            offset += 4;
            if size == 0 {
                offset += usize::from(flags & 4 != 0) * 4;
                anyhow::ensure!(offset <= bytes.len(), "Truncated LZ4 content checksum");
                break;
            }
            offset = offset
                .checked_add(size & 0x7fff_ffff)
                .and_then(|value| value.checked_add(usize::from(flags & 16 != 0) * 4))
                .context("LZ4 block length overflow")?;
            anyhow::ensure!(offset <= bytes.len(), "Truncated LZ4 block");
        }
        let remaining = limit
            .checked_sub(output.len() as u64)
            .context("LZ4 output exceeds budget")?;
        lz4_flex::frame::FrameDecoder::new(&bytes[start..offset])
            .take(remaining.saturating_add(1))
            .read_to_end(&mut output)?;
        anyhow::ensure!(
            output.len() as u64 <= limit,
            "Decoded native index exceeds {limit} bytes"
        );
    }
    Ok(output)
}

#[cfg(any(feature = "debian", test))]
pub(super) fn read_packages_file_content(path: &Path) -> Result<String> {
    read_packages_file_content_with_limit(path, MAX_INDEX_SNAPSHOT_BYTES)
}

#[cfg(any(feature = "debian", test))]
pub(super) fn read_packages_file_content_with_limit(path: &Path, limit: u64) -> Result<String> {
    read_packages_file_snapshot(path, limit, limit).map(|(content, _)| content)
}

pub(super) fn read_packages_file_snapshot(
    path: &Path,
    input_limit: u64,
    limit: u64,
) -> Result<(String, u64)> {
    let bytes = read_native_bytes(path, input_limit)?;
    let encoded_bytes = bytes.len() as u64;
    let decoded = match path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("lz4") => decode_complete_lz4(&bytes, limit)?,
        Some("gz") => {
            anyhow::ensure!(!bytes.is_empty(), "Missing gzip stream");
            read_decoded_bytes(flate2::read::MultiGzDecoder::new(bytes.as_slice()), limit)?
        }
        Some("xz") => {
            let mut output = BudgetedWriter::new(Vec::new(), limit);
            decode_xz_to(&mut bytes.as_slice(), &mut output)?;
            output.into_inner()
        }
        _ => bytes,
    };
    let contents = String::from_utf8(decoded)
        .with_context(|| format!("Invalid UTF-8 in Packages file {}", path.display()))?;
    Ok((contents, encoded_bytes))
}

pub(super) fn control_field<'a>(paragraph: &'a str, field: &str) -> Option<&'a str> {
    paragraph
        .lines()
        .filter(|line| !line.starts_with([' ', '\t']))
        .filter_map(|line| line.split_once(':'))
        .find_map(|(name, value)| name.eq_ignore_ascii_case(field).then(|| value.trim()))
}

#[cfg(test)]
pub(super) fn required_control_field<'a>(paragraph: &'a str, field: &str) -> Result<&'a str> {
    control_field(paragraph, field)
        .filter(|value| !value.is_empty())
        .with_context(|| format!("Invalid package entry: missing '{field}' field"))
}

pub(super) fn is_valid_deb822_field_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(['#', '-'])
        && name
            .bytes()
            .all(|byte| (0x21..=0x7e).contains(&byte) && byte != b':')
}

pub(super) fn is_scalar_identity_field(name: &str) -> bool {
    ["Package", "Version", "Architecture", "Status", "Source"]
        .iter()
        .any(|field| name.eq_ignore_ascii_case(field))
}

#[cfg(test)]
pub(super) fn validate_deb822_fields(paragraph: &str) -> Result<()> {
    let mut seen = AHashSet::new();
    let mut has_field = false;
    let mut scalar_identity = false;
    for line in paragraph.lines() {
        if line.is_empty() {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            anyhow::ensure!(has_field, "Orphan deb822 continuation");
            anyhow::ensure!(!scalar_identity, "Continued deb822 identity field");
            continue;
        }
        let (name, _) = line
            .split_once(':')
            .context("Invalid deb822 field without a colon")?;
        anyhow::ensure!(
            is_valid_deb822_field_name(name),
            "Invalid deb822 field name: {name}"
        );
        anyhow::ensure!(
            seen.insert(name.to_ascii_lowercase()),
            "Duplicate deb822 field: {name}"
        );
        has_field = true;
        scalar_identity = is_scalar_identity_field(name);
    }
    Ok(())
}

/// Split a dpkg-style control file into paragraphs separated by blank lines.
/// The final paragraph needs no trailing blank line.
pub(super) fn status_paragraphs(mut content: &str) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        if content.is_empty() {
            return None;
        }
        let bytes = content.as_bytes();
        let separator = memchr::memchr_iter(b'\n', bytes).find_map(|position| {
            let next = &bytes[position + 1..];
            let blank = match next {
                [b'\n', ..] => 1,
                [b'\r', b'\n', ..] => 2,
                _ => return None,
            };
            Some((position, position + 1 + blank))
        });
        if let Some((end, next)) = separator {
            let paragraph = content[..end].trim_end_matches('\r');
            content = &content[next..];
            Some(paragraph)
        } else {
            Some(std::mem::take(&mut content))
        }
    })
}

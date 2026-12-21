//! Reject archive encodings that Rust tar and native libarchive interpret
//! differently before either interpretation can authorize a package.
//!
//! POSIX `pax` extended headers follow IEEE Std 1003.1 (`<length> <keyword>=<value>\n`).

use std::borrow::Cow;
use std::collections::HashSet;
use std::io::Read;

use anyhow::{Context, Result, ensure};

const MAX_HEADERS: usize = 100_000;
const MAX_EXTENSION_BYTES: u64 = 16 * 1024 * 1024;
const MAX_PENDING_HEADERS: usize = 64;
const MAX_PENDING_KEYS: usize = 256;
const MAX_PATH_BYTES: u64 = 4_096;

#[derive(Clone, Copy)]
struct ValidationLimits {
    headers: usize,
    extension_bytes: u64,
    pending_headers: usize,
    pending_keys: usize,
}

const DEFAULT_LIMITS: ValidationLimits = ValidationLimits {
    headers: MAX_HEADERS,
    extension_bytes: MAX_EXTENSION_BYTES,
    pending_headers: MAX_PENDING_HEADERS,
    pending_keys: MAX_PENDING_KEYS,
};

/// libarchive percent-decodes LIBARCHIVE attribute names, while SCHILY names
/// are literal. Keep this interpretation shared with privilege classification.
pub(super) fn attribute_name(key: &[u8]) -> Option<Cow<'_, [u8]>> {
    if let Some(name) = key.strip_prefix(b"LIBARCHIVE.xattr.") {
        Some(urlencoding::decode_binary(name))
    } else {
        key.strip_prefix(b"SCHILY.xattr.").map(Cow::Borrowed)
    }
}

#[derive(Default, PartialEq, Eq)]
enum PathEncoding {
    #[default]
    Header,
    Gnu,
    Pax,
}

impl PathEncoding {
    fn set(&mut self, encoding: Self) -> Result<()> {
        ensure!(
            *self == Self::Header,
            "Duplicate or mixed GNU/PAX path metadata in AUR archive"
        );
        *self = encoding;
        Ok(())
    }
}

#[derive(Default)]
struct PendingExtensions {
    keys: HashSet<Vec<u8>>,
    path: PathEncoding,
    link: PathEncoding,
    size: Option<u64>,
    headers: usize,
    bytes: u64,
}

impl PendingExtensions {
    fn account_header(&mut self, size: u64, limits: ValidationLimits) -> Result<()> {
        self.bytes = self
            .bytes
            .checked_add(size)
            .context("AUR archive PAX metadata size overflow")?;
        ensure!(
            self.bytes <= limits.extension_bytes,
            "AUR archive PAX metadata exceeds limit"
        );
        self.headers += 1;
        ensure!(
            self.headers <= limits.pending_headers,
            "AUR archive has too many consecutive extension headers"
        );
        Ok(())
    }

    fn field(&mut self, key: &[u8], value: &[u8], limits: ValidationLimits) -> Result<()> {
        ensure!(!key.contains(&0), "NUL in AUR archive PAX key");
        let canonical = if let Some(name) = attribute_name(key) {
            ensure!(
                !name.is_empty() && !name.contains(&0),
                "Invalid AUR archive attribute name"
            );
            [b"xattr:".as_slice(), name.as_ref()].concat()
        } else {
            ensure!(
                matches!(
                    key,
                    b"path"
                        | b"linkpath"
                        | b"size"
                        | b"uid"
                        | b"gid"
                        | b"uname"
                        | b"gname"
                        | b"mtime"
                        | b"atime"
                        | b"ctime"
                        | b"charset"
                        | b"hdrcharset"
                        | b"comment"
                ),
                "Unsupported AUR archive PAX extension"
            );
            key.to_vec()
        };
        ensure!(
            self.keys.len() < limits.pending_keys,
            "AUR archive PAX header has too many keys"
        );
        ensure!(
            self.keys.insert(canonical),
            "Duplicate AUR archive PAX key or attribute alias"
        );
        match key {
            b"path" | b"linkpath" => {
                ensure!(
                    !value.is_empty()
                        && value.len() as u64 <= MAX_PATH_BYTES
                        && !value.contains(&0),
                    "Invalid AUR archive PAX path"
                );
                if key == b"path" {
                    self.path.set(PathEncoding::Pax)?;
                } else {
                    self.link.set(PathEncoding::Pax)?;
                }
            }
            b"size" => {
                ensure!(
                    !value.is_empty() && value.iter().all(u8::is_ascii_digit),
                    "Invalid AUR archive PAX size"
                );
                self.size = Some(
                    std::str::from_utf8(value)?
                        .parse()
                        .context("Invalid AUR archive PAX size")?,
                );
            }
            _ => {}
        }
        Ok(())
    }
}

/// Parse POSIX `pax` extended header records (`<length> <keyword>=<value>\n`).
fn parse_pax_records(
    mut remaining: &[u8],
    mut on_field: impl FnMut(&[u8], &[u8]) -> Result<()>,
) -> Result<()> {
    ensure!(
        !remaining.is_empty(),
        "AUR archive PAX header has no extension fields"
    );
    while !remaining.is_empty() {
        let space = remaining
            .iter()
            .position(|&byte| byte == b' ')
            .context("Malformed AUR archive PAX record length")?;
        let len_bytes = &remaining[..space];
        ensure!(
            !len_bytes.is_empty() && len_bytes.iter().all(u8::is_ascii_digit),
            "Invalid AUR archive PAX record length"
        );
        let record_len: usize = std::str::from_utf8(len_bytes)?
            .parse()
            .context("Invalid AUR archive PAX record length")?;
        ensure!(
            record_len > space + 1 && record_len <= remaining.len(),
            "Out-of-bounds AUR archive PAX record length"
        );
        let record = &remaining[..record_len];
        ensure!(
            record.last() == Some(&b'\n'),
            "AUR archive PAX record is missing trailing newline"
        );
        let payload = &record[space + 1..record_len - 1];
        let eq = payload
            .iter()
            .position(|&byte| byte == b'=')
            .context("AUR archive PAX record is missing '='")?;
        let key = &payload[..eq];
        let value = &payload[eq + 1..];
        ensure!(!key.is_empty(), "Empty AUR archive PAX record key");
        on_field(key, value)?;
        remaining = &remaining[record_len..];
    }
    Ok(())
}

pub(super) fn validate(reader: impl Read) -> Result<()> {
    validate_with_limits(reader, DEFAULT_LIMITS)
}

fn validate_with_limits(reader: impl Read, limits: ValidationLimits) -> Result<()> {
    let mut archive = tar::Archive::new(reader);
    let mut pending = PendingExtensions::default();
    // Raw entries expose extension headers that an interpreted iterator hides.
    // Requiring equal raw/PAX sizes keeps this pass on the same file boundaries
    // as the later interpreted pass and the native installer.
    for (index, entry) in archive.entries()?.raw(true).enumerate() {
        ensure!(
            index < limits.headers,
            "AUR archive has too many raw headers"
        );
        let mut entry = entry?;
        let kind = entry.header().entry_type();
        ensure!(
            !kind.is_pax_global_extensions(),
            "Global PAX headers are unsupported in AUR archives"
        );
        if kind.is_pax_local_extensions() {
            pending.account_header(entry.size(), limits)?;
            let mut body = Vec::with_capacity(usize::try_from(entry.size())?);
            entry.read_to_end(&mut body)?;
            parse_pax_records(&body, |key, value| pending.field(key, value, limits))?;
        } else if kind.is_gnu_longname() || kind.is_gnu_longlink() {
            ensure!(
                entry.size() <= MAX_PATH_BYTES + 1,
                "AUR archive GNU path exceeds limit"
            );
            pending.account_header(entry.size(), limits)?;
            let mut bytes = Vec::with_capacity(usize::try_from(entry.size())?);
            entry.read_to_end(&mut bytes)?;
            let path = bytes.strip_suffix(&[0]).unwrap_or(&bytes);
            ensure!(
                !path.is_empty() && !path.contains(&0),
                "Invalid AUR archive GNU path"
            );
            let encoding = if kind.is_gnu_longname() {
                &mut pending.path
            } else {
                &mut pending.link
            };
            encoding.set(PathEncoding::Gnu)?;
        } else {
            ensure!(
                pending.size.is_none_or(|size| size == entry.size()),
                "AUR archive raw and PAX sizes disagree"
            );
            ensure!(
                kind.is_file() || entry.size() == 0,
                "Non-regular AUR archive member carries data"
            );
            pending = PendingExtensions::default();
        }
    }
    ensure!(
        pending.headers == 0,
        "AUR archive ends with unapplied extension metadata"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn append_regular(builder: &mut tar::Builder<Vec<u8>>, path: &str, data: &[u8]) {
        let mut header = tar::Header::new_gnu();
        header.set_path(path).expect("set regular path");
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, data).expect("append regular entry");
    }

    fn append_gnu_long(
        builder: &mut tar::Builder<Vec<u8>>,
        entry_type: tar::EntryType,
        bytes: &[u8],
    ) {
        let mut header = tar::Header::new_gnu();
        header.set_path("././@LongLink").expect("set gnu long path");
        header.set_entry_type(entry_type);
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append(&header, bytes)
            .expect("append gnu long entry");
    }

    #[test]
    fn cumulative_extension_byte_cap_rejects_split_headers_and_counts_gnu_paths() {
        let limits = ValidationLimits {
            extension_bytes: 48,
            ..DEFAULT_LIMITS
        };

        // Two PAX headers whose individual sizes fit under 48 bytes but whose sum exceeds it.
        let mut pax_split = tar::Builder::new(Vec::new());
        pax_split
            .append_pax_extensions([("comment", b"0123456789012345".as_slice())])
            .expect("pax comment");
        pax_split
            .append_pax_extensions([("uname", b"0123456789012345".as_slice())])
            .expect("pax uname");
        append_regular(&mut pax_split, "usr/share/demo", b"ok");
        let bytes = pax_split.into_inner().expect("finish pax_split");
        let error = validate_with_limits(bytes.as_slice(), limits)
            .expect_err("cumulative PAX byte cap must reject split headers");
        assert!(error.to_string().contains("PAX metadata exceeds limit"));

        // GNU longname bytes also charge against pending.bytes alongside PAX headers.
        let mut mixed = tar::Builder::new(Vec::new());
        mixed
            .append_pax_extensions([("comment", b"0123456789012345".as_slice())])
            .expect("pax comment");
        append_gnu_long(
            &mut mixed,
            tar::EntryType::GNULongName,
            b"usr/share/long-member-path\0",
        );
        append_regular(&mut mixed, "placeholder", b"ok");
        let bytes = mixed.into_inner().expect("finish mixed");
        let error = validate_with_limits(bytes.as_slice(), limits)
            .expect_err("GNU longname bytes must count toward extension byte budget");
        assert!(error.to_string().contains("PAX metadata exceeds limit"));
    }

    #[test]
    fn pending_header_limit_is_enforced_and_resets_per_member() {
        let limits = ValidationLimits {
            pending_headers: 2,
            ..DEFAULT_LIMITS
        };

        // Two headers per member across two members must pass after reset.
        let mut ok_archive = tar::Builder::new(Vec::new());
        for member in ["usr/share/a", "usr/share/b"] {
            ok_archive
                .append_pax_extensions([("uname", b"root".as_slice())])
                .expect("pax uname");
            ok_archive
                .append_pax_extensions([("gname", b"root".as_slice())])
                .expect("pax gname");
            append_regular(&mut ok_archive, member, b"ok");
        }
        let bytes = ok_archive.into_inner().expect("finish ok_archive");
        validate_with_limits(bytes.as_slice(), limits).expect("reset per member passes");

        // Three consecutive extension headers before one member must fail.
        let mut too_many = tar::Builder::new(Vec::new());
        too_many
            .append_pax_extensions([("uname", b"root".as_slice())])
            .expect("pax uname");
        too_many
            .append_pax_extensions([("gname", b"root".as_slice())])
            .expect("pax gname");
        too_many
            .append_pax_extensions([("comment", b"extra".as_slice())])
            .expect("pax comment");
        append_regular(&mut too_many, "usr/share/a", b"ok");
        let bytes = too_many.into_inner().expect("finish too_many");
        let error = validate_with_limits(bytes.as_slice(), limits)
            .expect_err("excess consecutive extension headers must fail");
        assert!(
            error
                .to_string()
                .contains("too many consecutive extension headers")
        );
    }

    #[test]
    fn pending_key_limit_is_enforced_across_headers() {
        let limits = ValidationLimits {
            pending_keys: 2,
            ..DEFAULT_LIMITS
        };

        let mut builder = tar::Builder::new(Vec::new());
        builder
            .append_pax_extensions([("uname", b"root".as_slice()), ("gname", b"root".as_slice())])
            .expect("pax keys");
        builder
            .append_pax_extensions([("comment", b"third".as_slice())])
            .expect("third pax key");
        append_regular(&mut builder, "usr/share/a", b"ok");
        let bytes = builder.into_inner().expect("finish builder");
        let error =
            validate_with_limits(bytes.as_slice(), limits).expect_err("excess pending keys fail");
        assert!(error.to_string().contains("too many keys"));
    }

    #[test]
    fn attribute_alias_collision_between_schily_and_libarchive_is_rejected() {
        let mut builder = tar::Builder::new(Vec::new());
        builder
            .append_pax_extensions([
                ("SCHILY.xattr.security.capability", b"AQAAAA==".as_slice()),
                (
                    "LIBARCHIVE.xattr.security%2Ecapability",
                    b"AQAAAA==".as_slice(),
                ),
            ])
            .expect("pax alias keys");
        append_regular(&mut builder, "usr/bin/demo", b"ok");
        let bytes = builder.into_inner().expect("finish builder");
        let error = validate(bytes.as_slice())
            .expect_err("percent-decoded LIBARCHIVE alias must collide with SCHILY key");
        assert!(
            error
                .to_string()
                .contains("Duplicate AUR archive PAX key or attribute alias")
        );
    }

    #[test]
    fn trailing_extension_header_at_eof_is_rejected() {
        let mut pax_eof = tar::Builder::new(Vec::new());
        append_regular(&mut pax_eof, "usr/share/demo", b"ok");
        pax_eof
            .append_pax_extensions([("comment", b"dangling".as_slice())])
            .expect("trailing pax");
        let bytes = pax_eof.into_inner().expect("finish pax_eof");
        let error = validate(bytes.as_slice()).expect_err("trailing PAX header at EOF must fail");
        assert!(error.to_string().contains("unapplied extension metadata"));

        let mut gnu_eof = tar::Builder::new(Vec::new());
        append_gnu_long(
            &mut gnu_eof,
            tar::EntryType::GNULongName,
            b"usr/share/dangling\0",
        );
        let bytes = gnu_eof.into_inner().expect("finish gnu_eof");
        let error =
            validate(bytes.as_slice()).expect_err("trailing GNU longname header at EOF must fail");
        assert!(error.to_string().contains("unapplied extension metadata"));
    }
}

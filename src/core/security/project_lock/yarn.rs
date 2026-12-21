use std::collections::{BTreeMap, BTreeSet};

use super::{LockCoordinates, public_tarball, valid_integrity};

#[derive(Clone, Copy)]
enum Format {
    Classic,
    Modern,
}

#[derive(Default)]
struct Record<'a> {
    header: &'a str,
    version: Option<&'a str>,
    locator: Option<&'a str>,
    digest: Option<&'a str>,
    malformed: bool,
}

pub(super) fn parse(bytes: &[u8], allow_implicit_public: bool) -> LockCoordinates {
    parse_with_workspaces(bytes, allow_implicit_public, &BTreeMap::new(), None)
}

pub(super) fn parse_with_workspaces(
    bytes: &[u8],
    allow_implicit_public: bool,
    local_workspaces: &BTreeMap<String, String>,
    root_name: Option<&str>,
) -> LockCoordinates {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return LockCoordinates {
            incomplete: true,
            ..LockCoordinates::default()
        };
    };
    if super::has_bare_cr(text) {
        return LockCoordinates {
            incomplete: true,
            ..LockCoordinates::default()
        };
    }
    let mut meaningful = text.lines().filter(|line| {
        let line = line.trim();
        !line.is_empty() && (!line.starts_with('#') || line == "# yarn lockfile v1")
    });
    let format = match meaningful.next() {
        Some("# yarn lockfile v1") => Format::Classic,
        Some("__metadata:") => Format::Modern,
        _ => {
            return LockCoordinates {
                incomplete: true,
                ..LockCoordinates::default()
            };
        }
    };
    let mut result = LockCoordinates::default();
    let mut record = match format {
        Format::Classic => None,
        Format::Modern => Some(Record {
            header: "__metadata",
            ..Record::default()
        }),
    };
    let mut metadata_ok = matches!(format, Format::Classic);
    let mut seen_selectors = BTreeSet::new();
    seen_selectors.insert("__metadata");
    for line in meaningful {
        if !line.starts_with(char::is_whitespace) {
            if let Some(previous) = record.take() {
                if previous.header == "__metadata" {
                    metadata_ok = valid_metadata(&previous);
                } else if metadata_ok {
                    add_record(
                        &previous,
                        format,
                        allow_implicit_public,
                        local_workspaces,
                        root_name,
                        &mut result,
                    );
                }
            }
            if let Some(header) = line.trim_end().strip_suffix(':')
                && let Some(selectors) = header_selectors(header)
                && selectors.iter().all(|sel| !seen_selectors.contains(sel))
            {
                seen_selectors.extend(selectors);
                record = Some(Record {
                    header,
                    ..Record::default()
                });
            } else {
                result.incomplete = true;
            }
        } else if let Some(record) = &mut record {
            read_fields(record, line, format);
        } else {
            result.incomplete = true;
        }
    }
    if let Some(record) = record {
        if record.header == "__metadata" {
            metadata_ok = valid_metadata(&record);
        } else if metadata_ok {
            add_record(
                &record,
                format,
                allow_implicit_public,
                local_workspaces,
                root_name,
                &mut result,
            );
        }
    }
    result.incomplete |= !metadata_ok;
    result
}

fn valid_metadata(record: &Record<'_>) -> bool {
    !record.malformed && matches!(record.version, Some("4" | "5" | "6" | "7" | "8"))
}

fn valid_classic_sha1_fragment(fragment: &str) -> bool {
    fragment.len() == 40 && fragment.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_modern_checksum(value: &str) -> bool {
    let digest = match value.split_once('/') {
        Some((cache_key, hex_digest)) => {
            if cache_key.is_empty()
                || cache_key.len() > 16
                || !cache_key.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                return false;
            }
            hex_digest
        }
        None => value,
    };
    digest.len() == 128 && digest.bytes().all(|b| b.is_ascii_hexdigit())
}

fn read_fields<'a>(record: &mut Record<'a>, line: &'a str, format: Format) {
    let Some(line) = line.strip_prefix("  ") else {
        record.malformed = true;
        return;
    };
    if line.starts_with(' ') {
        return;
    }
    let (field, value) = match format {
        Format::Classic => line.split_once(' '),
        Format::Modern => line.split_once(':'),
    }
    .unwrap_or((line, ""));
    let target = match (format, field) {
        (_, "version") => &mut record.version,
        (Format::Classic, "resolved") | (Format::Modern, "resolution") => &mut record.locator,
        (Format::Classic, "integrity") | (Format::Modern, "checksum") => &mut record.digest,
        _ => return,
    };
    if target.is_some() {
        record.malformed = true;
    }
    *target = scalar(value);
    record.malformed |= target.is_none();
}

fn scalar(value: &str) -> Option<&str> {
    let value = value.trim();
    let value = if let Some(quoted) = value.strip_prefix('"') {
        quoted.strip_suffix('"')?
    } else if let Some(quoted) = value.strip_prefix('\'') {
        quoted.strip_suffix('\'')?
    } else {
        value
    };
    (!value.is_empty()
        && !value.contains(['"', '\'', '\\'])
        && !value.chars().any(char::is_control))
    .then_some(value)
}

fn header_selectors(header: &str) -> Option<BTreeSet<&str>> {
    let raw_list = scalar(header).unwrap_or(header);
    let mut selectors = BTreeSet::new();
    for part in raw_list.split(',') {
        let sel = scalar(part)?;
        if !selectors.insert(sel) {
            return None;
        }
    }
    (!selectors.is_empty()).then_some(selectors)
}

fn selector_target(selector: &str) -> Option<&str> {
    let selector = scalar(selector)?;
    let index = selector.get(1..)?.find('@')? + 1;
    let (name, reference) = selector.split_at(index);
    if let Some(alias) = reference.strip_prefix("@npm:")
        && let Some(index) = alias.get(1..).and_then(|target| target.find('@'))
    {
        return Some(&alias[..=index]);
    }
    Some(name)
}

fn classic_name(header: &str) -> Option<&str> {
    let selectors = header_selectors(header)?;
    let mut targets = selectors.into_iter().map(selector_target);
    let name = targets.next()??;
    targets.all(|target| target == Some(name)).then_some(name)
}

fn add_record(
    record: &Record<'_>,
    format: Format,
    allow_implicit_public: bool,
    local_workspaces: &BTreeMap<String, String>,
    root_name: Option<&str>,
    result: &mut LockCoordinates,
) {
    let (Some(version), Some(locator)) = (record.version, record.locator) else {
        result.incomplete = true;
        return;
    };
    if record.malformed {
        result.incomplete = true;
        return;
    }
    match format {
        Format::Classic => {
            if record
                .digest
                .is_some_and(|integrity| !valid_integrity(integrity))
            {
                result.incomplete = true;
                return;
            }
            let Some(name) = classic_name(record.header) else {
                result.incomplete = true;
                return;
            };
            let (tarball, fragment) = locator
                .split_once('#')
                .map_or((locator, None), |(tarball, frag)| (tarball, Some(frag)));
            let has_valid_digest = record.digest.is_some_and(valid_integrity)
                || fragment.is_some_and(valid_classic_sha1_fragment);
            if !has_valid_digest {
                result.incomplete = true;
            }
            result.add(name, version, public_tarball(name, version, tarball));
        }
        Format::Modern => {
            if let Some((name, workspace_path)) = locator.rsplit_once("@workspace:")
                && !name.is_empty()
                && scalar(record.header) == Some(locator)
                && version == "0.0.0-use.local"
                && record.digest.is_none()
                && ((workspace_path == "." && root_name == Some(name))
                    || local_workspaces
                        .get(workspace_path)
                        .is_some_and(|declared| declared == name))
            {
                return;
            }
            let Some((name, reference)) = locator.rsplit_once("@npm:") else {
                result.incomplete = true;
                return;
            };
            if !record.digest.is_some_and(valid_modern_checksum) {
                result.incomplete = true;
                return;
            }
            let (exact, params) = reference
                .split_once("::")
                .map_or((reference, None), |(exact, params)| (exact, Some(params)));
            let public = if let Some(params) = params {
                params
                    .strip_prefix("__archiveUrl=")
                    .filter(|param| !param.contains('&'))
                    .and_then(|param| urlencoding::decode(param).ok())
                    .is_some_and(|url| public_tarball(name, version, &url))
            } else {
                allow_implicit_public
            };
            result.add(name, version, public && exact == version);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_MODERN_CHECKSUM: &str = "10c0/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn modern_root_is_local_and_other_workspaces_remain_unverified() {
        let root = format!(
            "__metadata:\n  version: 8\n\n\"project@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"project@workspace:.\"\n\n\"lodash@npm:^4\":\n  version: 4.17.21\n  resolution: \"lodash@npm:4.17.21\"\n  checksum: {VALID_MODERN_CHECKSUM}\n"
        );
        // Without matching root package.json name, workspace:. fails closed.
        assert!(parse(root.as_bytes(), true).incomplete);
        assert!(
            parse_with_workspaces(root.as_bytes(), true, &BTreeMap::new(), Some("other"))
                .incomplete
        );

        let reviewed =
            parse_with_workspaces(root.as_bytes(), true, &BTreeMap::new(), Some("project"));
        assert!(!reviewed.incomplete);
        assert_eq!(
            reviewed.coordinates.into_iter().collect::<Vec<_>>(),
            [("lodash".to_owned(), "4.17.21".to_owned())]
        );
        let non_root = format!(
            "{root}\n\"other@workspace:packages/other\":\n  version: 0.0.0-use.local\n  resolution: \"other@workspace:packages/other\"\n"
        );
        assert!(
            parse_with_workspaces(non_root.as_bytes(), true, &BTreeMap::new(), Some("project"))
                .incomplete
        );
        let workspaces = BTreeMap::from([("packages/other".to_owned(), "other".to_owned())]);
        let verified =
            parse_with_workspaces(non_root.as_bytes(), true, &workspaces, Some("project"));
        assert!(!verified.incomplete);
        assert_eq!(
            verified.coordinates.into_iter().collect::<Vec<_>>(),
            [("lodash".to_owned(), "4.17.21".to_owned())]
        );
    }

    #[test]
    fn classic_reviews_only_tarball_bound_versions() {
        let lock = br#"# yarn lockfile v1

lodash@^4, lodash@~4.17:
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#abcd"
  integrity sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg==
  dependencies:
    other "^1"

"legacy@npm:@scope/example@^1":
  version "1.2.3"
  resolved "https://registry.npmjs.org/@scope/example/-/example-1.2.3.tgz"

private@^1:
  version "1.0.0"
  resolved "https://registry.internal/private/-/private-1.0.0.tgz"
"#;
        let outcome = parse(lock, false);
        assert_eq!(
            outcome.coordinates.into_iter().collect::<Vec<_>>(),
            [
                ("@scope/example".to_owned(), "1.2.3".to_owned()),
                ("lodash".to_owned(), "4.17.21".to_owned())
            ]
        );
        assert!(outcome.incomplete);
    }

    #[test]
    fn modern_records_require_exact_npm_locators_and_registry_evidence() {
        let lock = format!(
            "__metadata:\n  version: 8\n  cacheKey: 10c0\n\n\"@scope/example@npm:^1\":\n  version: 1.2.3\n  resolution: \"@scope/example@npm:1.2.3\"\n  checksum: {VALID_MODERN_CHECKSUM}\n\n\"private@npm:^1\":\n  version: 1.2.3\n  resolution: \"private@npm:1.2.3::__archiveUrl=https%3A%2F%2Fregistry.internal%2Fprivate%2F-%2Fprivate-1.2.3.tgz\"\n  checksum: {VALID_MODERN_CHECKSUM}\n\n\"mismatch@npm:^2\":\n  version: 2.0.0\n  resolution: \"mismatch@npm:1.0.0\"\n  checksum: {VALID_MODERN_CHECKSUM}\n"
        );
        let implicit_public = parse(lock.as_bytes(), true);
        assert_eq!(
            implicit_public.coordinates.into_iter().collect::<Vec<_>>(),
            [("@scope/example".to_owned(), "1.2.3".to_owned())]
        );
        assert!(implicit_public.incomplete);
        let restricted = parse(lock.as_bytes(), false);
        assert!(restricted.coordinates.is_empty());
        assert!(restricted.incomplete);
    }

    #[test]
    fn validates_integrity_checksum_canonical_selector_dedup_and_bare_cr() {
        // Invalid Classic integrity fails closed.
        let bad_classic_integrity = br#"# yarn lockfile v1

lodash@^4:
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"
  integrity sha512-notvalid
"#;
        let bad_classic = parse(bad_classic_integrity, true);
        assert!(bad_classic.incomplete);
        assert!(bad_classic.coordinates.is_empty());

        // Missing or malformed Modern checksum fails closed.
        let missing_checksum = br#"__metadata:
  version: 8

"lodash@npm:^4":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"
"#;
        let bad_modern = parse(missing_checksum, true);
        assert!(bad_modern.incomplete);
        assert!(bad_modern.coordinates.is_empty());

        // Canonical selector deduplication rejects quoted vs unquoted / reordered duplicates (CWE-436).
        let dup_selector = br#"# yarn lockfile v1

lodash@^4, lodash@~4.17:
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"

"lodash@~4.17", "lodash@^4":
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"
"#;
        assert!(parse(dup_selector, true).incomplete);

        // Bare CR fails closed (CWE-436).
        let bare_cr = b"# yarn lockfile v1\rlodash@^4:\n  version \"4.17.21\"\n  resolved \"https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz\"\n";
        assert!(parse(bare_cr, true).incomplete);
    }

    #[test]
    fn classic_requires_integrity_or_valid_sha1_fragment() {
        let missing_digest = br#"# yarn lockfile v1

lodash@^4:
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"
"#;
        assert!(parse(missing_digest, true).incomplete);

        let short_fragment = br#"# yarn lockfile v1

lodash@^4:
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#abcd"
"#;
        assert!(parse(short_fragment, true).incomplete);

        let valid_sha1_fragment = br#"# yarn lockfile v1

lodash@^4:
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#679591c564c3bffaae8454cf0b3df370c3d6911c"
"#;
        let parsed = parse(valid_sha1_fragment, true);
        assert!(!parsed.incomplete);
        assert_eq!(
            parsed.coordinates.into_iter().collect::<Vec<_>>(),
            [("lodash".to_owned(), "4.17.21".to_owned())]
        );
    }

    #[test]
    fn covers_malformed_headers_fields_checksums_and_non_utf8() {
        assert!(parse(&[0xff], true).incomplete);
        assert!(parse(b"not a yarn lock\n", true).incomplete);

        // Modern lockfile with only __metadata flushes cleanly at EOF.
        assert!(!parse(b"__metadata:\n  version: 8\n", true).incomplete);

        // Modern bare 128-hex checksum (no cacheKey/) is accepted; bad cacheKey is rejected.
        let bare_hex = "0123456789abcdef".repeat(8);
        let bare_modern = format!(
            "__metadata:\n  version: 8\n\n'lodash@npm:^4':\n  version: '4.17.21'\n  resolution: 'lodash@npm:4.17.21'\n  checksum: {bare_hex}\n"
        );
        let parsed = parse(bare_modern.as_bytes(), true);
        assert!(!parsed.incomplete);
        assert!(
            parsed
                .coordinates
                .contains(&("lodash".into(), "4.17.21".into()))
        );

        let bad_cache_key = format!(
            "__metadata:\n  version: 8\n\n\"lodash@npm:^4\":\n  version: 4.17.21\n  resolution: \"lodash@npm:4.17.21\"\n  checksum: bad-key/{bare_hex}\n"
        );
        assert!(parse(bad_cache_key.as_bytes(), true).incomplete);

        // Classic edge cases: bad indent, duplicate field, missing field, duplicate selector in header, mismatched names.
        for bad in [
            b"# yarn lockfile v1\n\nlodash@^4:\n version \"4.17.21\"\n  version \"4.17.21\"\n  resolved \"https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#679591c564c3bffaae8454cf0b3df370c3d6911c\"\n".as_slice(),
            b"# yarn lockfile v1\n\nlodash@^4:\n  version \"4.17.21\"\n  version \"4.17.21\"\n  resolved \"https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#679591c564c3bffaae8454cf0b3df370c3d6911c\"\n".as_slice(),
            b"# yarn lockfile v1\n\nlodash@^4:\n  version \"4.17.21\"\n".as_slice(),
            b"# yarn lockfile v1\n\nlodash@^4, lodash@^4:\n  version \"4.17.21\"\n  resolved \"https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#679591c564c3bffaae8454cf0b3df370c3d6911c\"\n".as_slice(),
            b"# yarn lockfile v1\n\nfoo@^1, bar@^1:\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/foo/-/foo-1.0.0.tgz#679591c564c3bffaae8454cf0b3df370c3d6911c\"\n".as_slice(),
        ] {
            assert!(parse(bad, true).incomplete);
        }
    }
}

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

use super::{LockCoordinates, MAX_METADATA_BYTES, public_tarball, unique_map};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BunLock {
    lockfile_version: u32,
    #[serde(deserialize_with = "unique_map")]
    packages: BTreeMap<String, Value>,
    #[serde(default, deserialize_with = "unique_map")]
    patched_dependencies: BTreeMap<String, Value>,
}

#[cfg(test)]
pub(super) fn parse(bytes: &[u8], allow_implicit_public: bool) -> LockCoordinates {
    parse_with_workspaces(bytes, allow_implicit_public, &BTreeMap::new())
}

pub(super) fn parse_with_workspaces(
    bytes: &[u8],
    allow_implicit_public: bool,
    local_workspaces: &BTreeMap<String, String>,
) -> LockCoordinates {
    let mut result = LockCoordinates::default();
    if bytes.len() > MAX_METADATA_BYTES {
        result.incomplete = true;
        return result;
    }
    let Some(lock) = strip_jsonc(bytes)
        .filter(|json| json.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{'))
        .and_then(|json| serde_json::from_slice::<BunLock>(&json).ok())
        .filter(|lock| lock.lockfile_version <= 3)
    else {
        // Legacy bun.lockb and unrecognized text formats need explicit review.
        result.incomplete = true;
        return result;
    };
    for entry in lock.packages.values() {
        if is_verified_workspace_entry(entry, local_workspaces) {
            continue;
        }
        let Some((descriptor, source)) = npm_entry(entry) else {
            result.incomplete = true;
            continue;
        };
        let Some((name, version)) = descriptor.rsplit_once('@') else {
            result.incomplete = true;
            continue;
        };
        let public = !lock.patched_dependencies.contains_key(descriptor)
            && !lock.patched_dependencies.contains_key(name)
            && if source.is_empty() {
                allow_implicit_public
            } else {
                public_tarball(name, version, source)
            };
        result.add(name, version, public);
    }
    result
}

fn is_verified_workspace_entry(entry: &Value, local_workspaces: &BTreeMap<String, String>) -> bool {
    let Some([descriptor]) = entry.as_array().map(Vec::as_slice) else {
        return false;
    };
    let Some((name, rel_path)) = descriptor
        .as_str()
        .and_then(|s| s.rsplit_once("@workspace:"))
    else {
        return false;
    };
    local_workspaces
        .get(rel_path)
        .is_some_and(|declared| declared == name)
}

fn npm_entry(entry: &Value) -> Option<(&str, &str)> {
    let [descriptor, source, metadata, integrity] = entry.as_array()?.as_slice() else {
        return None;
    };
    if !metadata.is_object() || !integrity.as_str().is_some_and(super::valid_integrity) {
        return None;
    }
    Some((descriptor.as_str()?, source.as_str()?))
}

// Bun's JSONC extends JSON with comments and trailing commas. Keep string
// bytes untouched and let serde_json validate JSON syntax after removal.
fn strip_jsonc(bytes: &[u8]) -> Option<Vec<u8>> {
    let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    let mut json = Vec::with_capacity(bytes.len());
    let mut string = false;
    let mut escaped = false;
    let mut previous_token = None;
    let mut remaining = bytes;
    while let Some((&byte, rest)) = remaining.split_first() {
        remaining = rest;
        if string {
            json.push(byte);
            match (byte, escaped) {
                (_, true) => escaped = false,
                (b'\\', false) => escaped = true,
                (b'"', false) => {
                    string = false;
                    previous_token = Some(json.len() - 1);
                }
                _ => {}
            }
            continue;
        }
        match (byte, rest.first()) {
            (b'/', Some(b'/')) => {
                json.push(b' ');
                remaining = &rest[rest
                    .iter()
                    .position(|&b| matches!(b, b'\r' | b'\n'))
                    .unwrap_or(rest.len())..];
            }
            (b'/', Some(b'*')) => {
                json.push(b' ');
                let end = rest[1..].windows(2).position(|window| window == b"*/")?;
                remaining = &rest[end + 3..];
            }
            (b'"', _) => {
                json.push(byte);
                string = true;
            }
            (b'}' | b']', _) => {
                if let Some(index) = previous_token
                    && json[index] == b','
                    && json[..index]
                        .iter()
                        .rev()
                        .copied()
                        .find(|b| !b.is_ascii_whitespace())
                        .is_some_and(|b| !matches!(b, b'{' | b'[' | b','))
                {
                    json[index] = b' ';
                }
                previous_token = Some(json.len());
                json.push(byte);
            }
            _ => {
                if !byte.is_ascii_whitespace() {
                    previous_token = Some(json.len());
                }
                json.push(byte);
            }
        }
    }
    Some(json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bun_jsonc_and_submits_only_public_registry_coordinates() {
        let lock = br#"{
            // A Bun v2 lock can leave the default source blank.
            "lockfileVersion": 2,
            "patchedDependencies": {"patched@1.0.0": "patches/patched.patch"},
            "packages": {
                "alias": ["@scope/pkg@1.2.3", "", {}, "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=",],
                "tree/nested": ["nested@2.3.4", "https://registry.npmjs.org/nested/-/nested-2.3.4.tgz", {}, "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA="],
                "private": ["private@3.4.5", "https://registry.internal/private/-/private-3.4.5.tgz", {}, "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA="],
                "local": ["local@workspace:packages/local"],
                "patched": ["patched@1.0.0", "", {}, "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA="],
                /* A block comment after the trailing comma. */
            },
        }"#;
        let default_registry = parse(lock, true);
        assert!(default_registry.incomplete);
        assert_eq!(
            default_registry.coordinates,
            std::collections::BTreeSet::from([
                ("@scope/pkg".to_owned(), "1.2.3".to_owned()),
                ("nested".to_owned(), "2.3.4".to_owned()),
            ]),
        );
        let custom_registry = parse(lock, false);
        assert!(custom_registry.incomplete);
        assert_eq!(
            custom_registry.coordinates.into_iter().collect::<Vec<_>>(),
            [("nested".to_owned(), "2.3.4".to_owned())]
        );
    }

    #[test]
    fn rejects_legacy_binary_unknown_version_and_ambiguous_documents() {
        for invalid in [
            b"\0bun-lockfile\0".as_slice(),
            br"[2,{},{}]",
            br#"{"lockfileVersion":4,"packages":{}}"#,
            br#"{"lockfileVersion":2,"packages":{"foo":[],"foo":[]}}"#,
            br#"{"lockfileVersion":2,"patchedDependencies":{"a":"1","a":"2"},"packages":{}}"#,
            br#"{"lockfileVersion":2,"packages":{,}}"#,
            br#"{"lockfileVersion":2,"packages":{}/* unterminated}"#,
        ] {
            let result = parse(invalid, true);
            assert!(result.incomplete);
            assert!(result.coordinates.is_empty());
        }
    }

    #[test]
    fn accepts_supported_text_versions_and_ignores_comments_inside_strings() {
        for version in 0..=3 {
            let lock = format!(
                r#"{{
                  "lockfileVersion": {version},
                  "packages": {{
                    "leaf": ["leaf@1.0.0", "", {{"note": "literal // and */"}}, "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA="]
                  }}
                }}"#
            );
            let result = parse(lock.as_bytes(), true);
            assert!(!result.incomplete);
            assert!(
                result
                    .coordinates
                    .contains(&("leaf".into(), "1.0.0".into()))
            );
        }
    }

    #[test]
    fn verified_local_workspace_entries_do_not_create_false_gaps() {
        let lock = br#"{
            "lockfileVersion": 2,
            "packages": {
                "local": ["local@workspace:packages/local"],
                "leaf": ["leaf@1.0.0", "", {}, "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA="]
            }
        }"#;
        assert!(parse(lock, true).incomplete);
        let workspaces = BTreeMap::from([("packages/local".to_owned(), "local".to_owned())]);
        let verified = parse_with_workspaces(lock, true, &workspaces);
        assert!(!verified.incomplete);
        assert!(
            verified
                .coordinates
                .contains(&("leaf".into(), "1.0.0".into()))
        );
        let mismatched = BTreeMap::from([("packages/local".to_owned(), "other".to_owned())]);
        assert!(parse_with_workspaces(lock, true, &mismatched).incomplete);
    }

    #[test]
    fn handles_oversized_malformed_entries_and_escaped_jsonc_strings() {
        let oversized = vec![b' '; MAX_METADATA_BYTES + 1];
        assert!(parse(&oversized, true).incomplete);

        let lock = br#"{
            "lockfileVersion": 2,
            "packages": {
                "good": ["good@1.0.0", "", {"note": "escaped \"quote\" \\\\"}, "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA="],
                "no_at": ["no-at-sign", "", {}, "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA="],
                "non_ws_single": ["not-a-workspace"],
                "bad_meta": ["bad@1.0.0", "", [], "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA="]
            }
        }"#;
        let parsed = parse(lock, true);
        assert!(parsed.incomplete);
        assert_eq!(
            parsed.coordinates,
            std::collections::BTreeSet::from([("good".into(), "1.0.0".into())])
        );
    }
}

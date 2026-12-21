//! Package records emitted in pnpm lockfile versions 5, 6, 9 and 12.
use super::{LockCoordinates, public_tarball, valid_integrity};
use std::collections::BTreeMap;

#[derive(Default)]
struct Package<'a> {
    key: &'a str,
    integrity: Option<&'a str>,
    tarball: Option<&'a str>,
    resolution: bool,
    unsupported: bool,
}

impl<'a> Package<'a> {
    fn field(&mut self, key: &str, raw: &'a str) {
        let value = scalar(raw);
        let previous = match key {
            "tarball" => self.tarball.replace(value.unwrap_or_default()),
            "integrity" => self.integrity.replace(value.unwrap_or_default()),
            _ => {
                self.unsupported = true;
                return;
            }
        };
        self.unsupported |= previous.is_some() || value.is_none();
    }

    fn start_resolution(&mut self, value: &'a str) -> bool {
        if self.resolution {
            self.unsupported = true;
            return false;
        }
        self.resolution = true;
        if value.is_empty() {
            return true;
        }
        let Some(fields) = value.strip_prefix('{').and_then(|v| v.strip_suffix('}')) else {
            self.unsupported = true;
            return false;
        };
        for field in fields.split(',') {
            if let Some((key, value)) = mapping(field.trim()) {
                self.field(key, value);
            } else {
                self.unsupported = true;
            }
        }
        false
    }

    fn finish(self, version: u8, allow_implicit_public: bool, output: &mut LockCoordinates) {
        let Some((name, exact)) = coordinate(self.key, version) else {
            output.incomplete = true;
            return;
        };
        // W3C SRI: require a valid integrity digest even when an explicit public tarball URL is present.
        let public = !self.unsupported
            && self.resolution
            && self.integrity.is_some_and(valid_integrity)
            && self.tarball.map_or(allow_implicit_public, |url| {
                public_tarball(name, exact, url)
            });
        output.add(name, exact, public);
    }
}

fn coordinate(key: &str, lock_version: u8) -> Option<(&str, &str)> {
    let key = match lock_version {
        5 | 6 => key.strip_prefix('/')?,
        9 | 12 => key,
        _ => return None,
    };
    let (name, release) = if lock_version == 5 {
        key.rsplit_once('/')?
    } else {
        let key = key.split_once('(').map_or(key, |(base, _)| base);
        key.rsplit_once('@')
            .filter(|(name, _)| !name.is_empty())
            .or_else(|| {
                if lock_version == 6 {
                    key.rsplit_once('/')
                } else {
                    None
                }
            })?
    };
    let release = if lock_version == 5 {
        release
            .split_once('_')
            .map_or(release, |(release, _)| release)
    } else {
        release
    };
    let release = release.strip_prefix("npmjs:").unwrap_or(release);
    Some((name, release))
}

// pnpm quotes keys containing YAML punctuation. Accept its emitted plain and
// quoted scalars, without interpreting aliases, tags, or escaped strings.
fn scalar(raw: &str) -> Option<&str> {
    let raw = raw.trim();
    let value = if let Some(quoted) = raw.strip_prefix('\'') {
        quoted.strip_suffix('\'')?
    } else if let Some(quoted) = raw.strip_prefix('"') {
        quoted.strip_suffix('"')?
    } else {
        raw
    };
    if value.is_empty()
        || value.starts_with(['&', '*', '!', '|', '>'])
        || value.contains(['\'', '"', '\\', '\t', '\0'])
    {
        return None;
    }
    Some(value)
}

fn mapping(line: &str) -> Option<(&str, &str)> {
    let (key, value) = if let Some(quote @ ('\'' | '"')) = line.chars().next() {
        let end = line[1..].find(quote)? + 2;
        (line.get(..end)?, line.get(end..)?.strip_prefix(':')?)
    } else {
        let end = line.match_indices(':').find_map(|(i, _)| {
            line[i + 1..]
                .chars()
                .next()
                .is_none_or(char::is_whitespace)
                .then_some(i)
        })?;
        (&line[..end], &line[end + 1..])
    };
    Some((scalar(key)?, value.trim()))
}

fn resolve_relative_workspace(importer: &str, link_target: &str) -> Option<String> {
    let mut parts: Vec<&str> = if importer == "." || importer.is_empty() {
        Vec::new()
    } else {
        importer.split('/').filter(|s| !s.is_empty()).collect()
    };
    for component in link_target.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

fn is_valid_workspace_specifier(specifier: &str) -> bool {
    let Some(rest) = specifier.strip_prefix("workspace:") else {
        return false;
    };
    matches!(rest, "*" | "^" | "~")
        || (!rest.is_empty()
            && !rest.bytes().all(|b| b == b'.')
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-+<>=~^*| ".contains(&b)))
}

const EXOTIC_PROTOCOLS: &[&str] = &[
    "link:",
    "workspace:",
    "file:",
    "http://",
    "https://",
    "git+",
    "git:",
    "github:",
    "gitlab:",
    "bitbucket:",
    "gist:",
    "patch:",
    "catalog:",
    "npm:",
    "jsr:",
    "portal:",
    "exec:",
    "ssh:",
];

fn is_exotic(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    EXOTIC_PROTOCOLS
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

fn has_nonempty_flow_or_exotic(raw_value: &str) -> bool {
    (raw_value != "{}" && raw_value.contains(['{', '}']))
        || scalar(raw_value).is_some_and(is_exotic)
}

fn flush_pending_dep(
    pending: &mut Option<PendingImporterDep<'_>>,
    local_workspaces: &BTreeMap<String, String>,
    output: &mut LockCoordinates,
) {
    if let Some(dep) = pending.take()
        && !dep.verify(local_workspaces)
    {
        output.incomplete = true;
    }
}

#[derive(Default)]
struct PendingImporterDep<'a> {
    importer: &'a str,
    dep: &'a str,
    specifier: Option<&'a str>,
    version: Option<&'a str>,
    unsupported: bool,
}

impl PendingImporterDep<'_> {
    fn verify(self, local_workspaces: &BTreeMap<String, String>) -> bool {
        if self.unsupported {
            return false;
        }
        let (Some(spec), Some(ver)) = (self.specifier, self.version) else {
            return false;
        };
        let spec_lower = spec.to_ascii_lowercase();
        let ver_lower = ver.to_ascii_lowercase();
        if spec_lower.starts_with("workspace:") || ver_lower.starts_with("link:") {
            if !is_valid_workspace_specifier(spec) {
                return false;
            }
            let Some(rel) = ver.strip_prefix("link:") else {
                return false;
            };
            return resolve_relative_workspace(self.importer, rel)
                .and_then(|resolved| local_workspaces.get(&resolved))
                .is_some_and(|name| name == self.dep);
        }
        !is_exotic(spec) && !is_exotic(ver)
    }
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
    let mut output = LockCoordinates::default();
    let Ok(document) = std::str::from_utf8(bytes) else {
        output.incomplete = true;
        return output;
    };
    if super::has_bare_cr(document) {
        output.incomplete = true;
        return output;
    }
    let mut version = None;
    let mut saw_valid_document = false;
    let mut doc_count = 0usize;
    let mut doc_has_content = false;
    let mut in_packages = false;
    let mut in_importers = false;
    let mut current_importer: Option<&str> = None;
    let mut current_importer_section_valid = false;
    let mut pending_importer_dep: Option<PendingImporterDep<'_>> = None;
    let mut saw_packages = false;
    let mut saw_importers = false;
    let mut block_resolution = false;
    let mut entries = BTreeMap::<&str, Package<'_>>::new();
    let mut package: Option<Package<'_>> = None;
    for raw in document
        .trim_start_matches('\u{feff}')
        .lines()
        .chain(["---"])
    {
        let line = raw.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let indentation = raw.len() - line.len();
        if raw.as_bytes()[..indentation].contains(&b'\t') {
            output.incomplete = true;
            if let Some(package) = package.as_mut() {
                package.unsupported = true;
            }
            continue;
        }
        if (indentation == 0 || (in_packages && indentation == 2))
            && let Some(package) = package.take()
        {
            match entries.entry(package.key) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(package);
                }
                std::collections::btree_map::Entry::Occupied(mut entry) => {
                    entry.get_mut().unsupported = true;
                }
            }
            block_resolution = false;
        }
        if indentation == 0 {
            flush_pending_dep(&mut pending_importer_dep, local_workspaces, &mut output);
            if matches!(line, "---" | "...") {
                if doc_has_content {
                    doc_count += 1;
                    let valid_version = version.is_some_and(|v| matches!(v, 5 | 6 | 9 | 12));
                    if valid_version && doc_count == 1 {
                        saw_valid_document = true;
                    } else {
                        output.incomplete = true;
                    }
                }
                for (_, entry) in std::mem::take(&mut entries) {
                    entry.finish(
                        version.unwrap_or_default(),
                        allow_implicit_public,
                        &mut output,
                    );
                }
                in_packages = false;
                in_importers = false;
                current_importer = None;
                current_importer_section_valid = false;
                saw_packages = false;
                saw_importers = false;
                doc_has_content = false;
                version = None;
                continue;
            }
            doc_has_content = true;
            let Some((key, value)) = mapping(line) else {
                output.incomplete = true;
                in_packages = false;
                in_importers = false;
                current_importer = None;
                current_importer_section_valid = false;
                continue;
            };
            in_packages = key == "packages" && value.is_empty();
            in_importers = key == "importers" && value.is_empty();
            current_importer = None;
            current_importer_section_valid = false;
            if key == "packages" {
                output.incomplete |= saw_packages;
                saw_packages = true;
            } else if key == "importers" {
                output.incomplete |= saw_importers;
                saw_importers = true;
            }
            if key == "lockfileVersion" {
                let parsed = scalar(value)
                    .and_then(|s| s.split_once('.'))
                    .filter(|(_, minor)| {
                        !minor.is_empty() && minor.bytes().all(|b| b.is_ascii_digit())
                    })
                    .and_then(|(major, _)| major.parse().ok())
                    .filter(|major| matches!(major, 5 | 6 | 9 | 12));
                if version.is_some() || parsed.is_none() {
                    output.incomplete = true;
                    version = Some(0);
                } else {
                    version = parsed;
                }
            } else if (matches!(key, "packages" | "importers" | "snapshots" | "settings")
                && !matches!(value, "" | "{}"))
                || matches!(
                    key,
                    "patchedDependencies"
                        | "pnpmfileChecksum"
                        | "overrides"
                        | "packageExtensions"
                        | "catalog"
                        | "catalogs"
                        | "dependenciesMeta"
                )
            {
                output.incomplete = true;
            }
        } else if in_packages {
            doc_has_content = true;
            match indentation {
                2 => {
                    if let Some((key, "")) = mapping(line) {
                        package = Some(Package {
                            key,
                            ..Package::default()
                        });
                    } else {
                        output.incomplete = true;
                    }
                }
                4 => {
                    if let Some(entry) = package.as_mut() {
                        block_resolution = false;
                        match mapping(line) {
                            Some(("resolution", value)) => {
                                block_resolution = entry.start_resolution(value);
                            }
                            Some((
                                "<<" | "patched" | "bundledDependencies" | "dependenciesMeta",
                                _,
                            ))
                            | None => {
                                entry.unsupported = true;
                            }
                            Some((_, value)) if has_nonempty_flow_or_exotic(value) => {
                                entry.unsupported = true;
                            }
                            _ => {}
                        }
                    }
                }
                6 if block_resolution => {
                    if let Some(entry) = package.as_mut() {
                        if let Some((key, value)) = mapping(line) {
                            entry.field(key, value);
                        } else {
                            entry.unsupported = true;
                        }
                    }
                }
                _ if indentation < 4 || block_resolution => {
                    output.incomplete = true;
                    if let Some(entry) = package.as_mut() {
                        entry.unsupported = true;
                    }
                }
                _ => {
                    if mapping(line)
                        .is_some_and(|(_, raw_value)| has_nonempty_flow_or_exotic(raw_value))
                    {
                        output.incomplete = true;
                    }
                }
            }
        } else {
            doc_has_content = true;
            if in_importers {
                match indentation {
                    2 => {
                        flush_pending_dep(&mut pending_importer_dep, local_workspaces, &mut output);
                        current_importer_section_valid = false;
                        match mapping(line) {
                            Some((key, "")) => {
                                current_importer = Some(key);
                            }
                            Some((_, "{}")) => {
                                current_importer = None;
                            }
                            _ => {
                                current_importer = None;
                                output.incomplete = true;
                            }
                        }
                    }
                    4 => {
                        flush_pending_dep(&mut pending_importer_dep, local_workspaces, &mut output);
                        if line == "{}" {
                            current_importer_section_valid = false;
                        } else {
                            match mapping(line) {
                                Some((
                                    "dependencies"
                                    | "devDependencies"
                                    | "optionalDependencies"
                                    | "peerDependencies",
                                    "",
                                )) => {
                                    current_importer_section_valid = true;
                                }
                                Some((
                                    "dependencies"
                                    | "devDependencies"
                                    | "optionalDependencies"
                                    | "peerDependencies",
                                    "{}",
                                )) => {
                                    current_importer_section_valid = false;
                                }
                                Some((
                                    "dependencies"
                                    | "devDependencies"
                                    | "optionalDependencies"
                                    | "peerDependencies"
                                    | "dependenciesMeta",
                                    _,
                                ))
                                | None => {
                                    current_importer_section_valid = false;
                                    output.incomplete = true;
                                }
                                Some((_, raw_value)) => {
                                    current_importer_section_valid = false;
                                    if has_nonempty_flow_or_exotic(raw_value) {
                                        output.incomplete = true;
                                    }
                                }
                            }
                        }
                    }
                    6 => {
                        flush_pending_dep(&mut pending_importer_dep, local_workspaces, &mut output);
                        if current_importer_section_valid
                            && let Some(importer) = current_importer
                            && let Some((dep, raw_value)) = mapping(line)
                        {
                            if raw_value.is_empty() {
                                pending_importer_dep = Some(PendingImporterDep {
                                    importer,
                                    dep,
                                    ..PendingImporterDep::default()
                                });
                            } else if has_nonempty_flow_or_exotic(raw_value) {
                                output.incomplete = true;
                            }
                        } else if mapping(line)
                            .is_some_and(|(_, raw_value)| has_nonempty_flow_or_exotic(raw_value))
                        {
                            output.incomplete = true;
                        }
                    }
                    8 if pending_importer_dep.is_some() => {
                        if let Some(pending) = pending_importer_dep.as_mut() {
                            if let Some((key, raw_value)) = mapping(line)
                                && !raw_value.contains(['{', '}'])
                                && let Some(val) = scalar(raw_value)
                            {
                                match key {
                                    "specifier" => {
                                        if pending.specifier.replace(val).is_some() {
                                            pending.unsupported = true;
                                        }
                                    }
                                    "version" => {
                                        if pending.version.replace(val).is_some() {
                                            pending.unsupported = true;
                                        }
                                    }
                                    _ => {
                                        pending.unsupported = true;
                                    }
                                }
                            } else {
                                pending.unsupported = true;
                            }
                        }
                    }
                    _ => {
                        if mapping(line)
                            .is_some_and(|(_, raw_value)| has_nonempty_flow_or_exotic(raw_value))
                        {
                            output.incomplete = true;
                        }
                    }
                }
            } else if mapping(line)
                .is_some_and(|(_, raw_value)| has_nonempty_flow_or_exotic(raw_value))
            {
                output.incomplete = true;
            }
        }
    }
    flush_pending_dep(&mut pending_importer_dep, local_workspaces, &mut output);
    if !saw_valid_document {
        output.incomplete = true;
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn pnpm_separates_public_resolutions_from_unverifiable_packages() {
        let lock = b"lockfileVersion: '9.0'
packages:
  '@scope/public@1.2.3':
    resolution:
      tarball: https://registry.npmjs.org/@scope/public/-/public-1.2.3.tgz
      integrity: sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=
  private@2.0.0:
    resolution: {tarball: https://registry.example/private/-/private-2.0.0.tgz}
  implicit@3.0.0:
    resolution: {integrity: sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=}
snapshots:
  '@scope/public@1.2.3(dep@4.0.0)': {}
";
        let explicit = parse(lock, false);
        assert!(explicit.incomplete);
        assert_eq!(
            explicit.coordinates,
            BTreeSet::from([("@scope/public".into(), "1.2.3".into())])
        );
        let configured = parse(lock, true);
        assert!(configured.incomplete);
        assert_eq!(
            configured.coordinates,
            BTreeSet::from([
                ("@scope/public".into(), "1.2.3".into()),
                ("implicit".into(), "3.0.0".into())
            ])
        );
    }

    #[test]
    fn pnpm_keeps_legacy_peer_suffixes_out_of_the_exact_version() {
        let lock = b"lockfileVersion: 5.4
packages:
  /under_score/1.2.3_dep@2.0.0:
    resolution: {integrity: sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=}
";
        let actual = parse(lock, true);
        assert!(!actual.incomplete);
        assert_eq!(
            actual.coordinates,
            BTreeSet::from([("under_score".into(), "1.2.3".into())])
        );
    }

    #[test]
    fn pnpm_rejects_duplicate_resolutions_without_losing_other_entries() {
        let lock = b"lockfileVersion: 6.0
packages:
  /dupe@1.0.0:
    resolution: {integrity: sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=}
    resolution: {tarball: https://registry.example/dupe/-/dupe-1.0.0.tgz}
  /public@1.0.0(react@2.0.0):
    resolution: {integrity: sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=}
";
        let actual = parse(lock, true);
        assert!(actual.incomplete);
        assert_eq!(
            actual.coordinates,
            BTreeSet::from([("public".into(), "1.0.0".into())])
        );
    }

    #[test]
    fn dependency_free_pnpm_lock_is_complete_while_missing_version_fails_closed() {
        for valid in [
            b"lockfileVersion: '9.0'\nimporters:\n  .:\n    {}\n".as_slice(),
            b"lockfileVersion: '9.0'\npackages: {}\n".as_slice(),
            b"lockfileVersion: 6.0\n".as_slice(),
        ] {
            let parsed = parse(valid, true);
            assert!(
                !parsed.incomplete,
                "valid empty pnpm lock flagged incomplete"
            );
            assert!(parsed.coordinates.is_empty());
        }
        for invalid in [
            b"".as_slice(),
            b"importers:\n  .:\n    {}\n".as_slice(),
            b"lockfileVersion: '99.0'\n".as_slice(),
        ] {
            assert!(parse(invalid, true).incomplete);
        }
    }

    #[test]
    fn pnpm_verified_local_workspace_links_stay_complete_and_escapes_fail_closed() {
        let workspaces = BTreeMap::from([
            ("packages/app".to_owned(), "@repo/app".to_owned()),
            ("packages/shared".to_owned(), "@repo/shared".to_owned()),
        ]);
        let lock = b"lockfileVersion: '9.0'
importers:
  .:
    {}
  packages/app:
    dependencies:
      '@repo/shared':
        specifier: workspace:*
        version: link:../shared
  packages/shared:
    dependencies:
      lodash:
        specifier: ^4.17.21
        version: 4.17.21
packages:
  lodash@4.17.21:
    resolution: {integrity: sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=}
";
        let verified = parse_with_workspaces(lock, true, &workspaces);
        assert!(!verified.incomplete);
        assert_eq!(
            verified.coordinates,
            BTreeSet::from([("lodash".into(), "4.17.21".into())])
        );
        // Without verified workspace evidence, workspace links stay incomplete.
        assert!(parse(lock, true).incomplete);

        // Escaping link outside workspace root must remain incomplete.
        let escape = b"lockfileVersion: '9.0'
importers:
  packages/app:
    dependencies:
      '@repo/shared':
        specifier: workspace:*
        version: link:../../../outside
";
        assert!(parse_with_workspaces(escape, true, &workspaces).incomplete);

        // Pairing workspace:* with a non-link remote tarball version must fail closed.
        let mismatched_pair = b"lockfileVersion: '9.0'
importers:
  packages/app:
    dependencies:
      '@repo/shared':
        specifier: workspace:*
        version: https://evil.example/shared.tgz
";
        assert!(parse_with_workspaces(mismatched_pair, true, &workspaces).incomplete);
    }

    #[test]
    fn pnpm_rejects_exotic_protocols_missing_pair_inline_flow_bare_cr_and_tarball_without_integrity()
     {
        // Explicit tarball without integrity must fail closed (W3C SRI).
        let no_integrity = b"lockfileVersion: '9.0'
packages:
  lodash@4.17.21:
    resolution:
      tarball: https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz
";
        let parsed = parse(no_integrity, true);
        assert!(parsed.incomplete);
        assert!(parsed.coordinates.is_empty());

        for bad in [
            // Bare CR (CWE-436)
            b"lockfileVersion: '9.0'\rpackages: {}\n".as_slice(),
            // Duplicate importers:
            b"lockfileVersion: '9.0'\nimporters:\n  .:\n    {}\nimporters:\n  .:\n    {}\n"
                .as_slice(),
            // Inline flow mappings on importers / snapshots / settings / indent-2 / indent-4
            b"lockfileVersion: '9.0'\nimporters: {.: {dependencies: {a: {specifier: '^1', version: '1.0.0'}}}}\n"
                .as_slice(),
            b"lockfileVersion: '9.0'\nsnapshots: {evil@1.0.0: {dependencies: {a: 1.0.0}}}\n"
                .as_slice(),
            b"lockfileVersion: '9.0'\nsettings: {autoInstallPeers: true}\n".as_slice(),
            b"lockfileVersion: '9.0'\nimporters:\n  .: {dependencies: {a: {specifier: '^1', version: '1.0.0'}}}\n"
                .as_slice(),
            b"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies: {a: {specifier: '^1', version: '1.0.0'}}\n"
                .as_slice(),
            // dependenciesMeta
            b"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependenciesMeta:\n      a:\n        injected: true\n"
                .as_slice(),
            // Unknown key at indent 8
            b"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: ^4.17.21\n        version: 4.17.21\n        injected: true\n"
                .as_slice(),
            // Missing version or missing specifier
            b"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: ^4.17.21\n"
                .as_slice(),
            // Case-insensitive and expanded exotic protocols
            b"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      pkg:\n        specifier: JSR:@std/path\n        version: 1.0.0\n"
                .as_slice(),
            b"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      pkg:\n        specifier: catalog:default\n        version: 1.0.0\n"
                .as_slice(),
            b"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      pkg:\n        specifier: ^1.0.0\n        version: git:github.com/org/repo\n"
                .as_slice(),
        ] {
            assert!(parse(bad, true).incomplete);
        }
    }

    #[test]
    fn pnpm_covers_resolution_coordinate_importer_and_malformed_branches() {
        // Non-UTF-8 input fails closed.
        assert!(parse(&[0xff], true).incomplete);

        // Double-quoted scalar, comments, blank lines, v6 slash key, root '.' workspace specifier.
        let workspaces =
            BTreeMap::from([("packages/shared".to_owned(), "@repo/shared".to_owned())]);
        let v6_slash = b"# comment\n\nlockfileVersion: \"6.0\"\nimporters:\n  .:\n    dependencies:\n      '@repo/shared':\n        specifier: workspace:^1.0.0\n        version: link:packages/shared\n      other:\n        specifier: ^1.0.0\n        version: 1.0.0\n  empty-imp: {}\n  empty-deps:\n    dependencies: {}\npackages:\n  /pkg/1.0.0:\n    resolution: {integrity: sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=}\n    dev: true\n";
        let v6_parsed = parse_with_workspaces(v6_slash, true, &workspaces);
        assert!(!v6_parsed.incomplete);
        assert!(
            v6_parsed
                .coordinates
                .contains(&("pkg".into(), "1.0.0".into()))
        );

        // Malformed package resolutions, coordinates, tabs, duplicates, and importer edge cases.
        for bad in [
            b"lockfileVersion: '99.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=}\n".as_slice(),
            b"lockfileVersion: '9.0'\npackages:\n  badkey:\n    resolution: {integrity: sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=}\n".as_slice(),
            b"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {directory: packages/a}\n".as_slice(),
            b"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: not-flow\n".as_slice(),
            b"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {badfield}\n".as_slice(),
            b"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n\tresolution: {integrity: sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=}\n".as_slice(),
            b"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=}\n  a@1.0.0:\n    resolution: {integrity: sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=}\n".as_slice(),
            b"lockfileVersion: '9.0'\ngarbage-top-level\n".as_slice(),
            b"lockfileVersion: '9.0'\noverrides: {}\n".as_slice(),
            b"lockfileVersion: '9.0'\npackages:\n  a@1.0.0: {}\n".as_slice(),
            b"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=}\n    patched: true\n".as_slice(),
            b"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=}\n    engines: {node: '>=18'}\n".as_slice(),
            b"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution:\n      badline\n".as_slice(),
            b"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution:\n        too-deep: 1\n".as_slice(),
            b"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=}\n    dependencies:\n      foo: link:../bar\n".as_slice(),
            b"lockfileVersion: '9.0'\nimporters:\n  .:\n    custom: {a: b}\n      nested: link:../x\n".as_slice(),
            b"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a: {specifier: ^1}\n".as_slice(),
            b"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n        specifier: ^1.0.0\n        version: link:packages/shared\n".as_slice(),
            b"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n        specifier: ^1.0.0\n        specifier: ^2.0.0\n        version: 1.0.0\n".as_slice(),
            b"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n        specifier: ^1.0.0\n        version: 1.0.0\n        version: 2.0.0\n".as_slice(),
            b"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n        badline\n".as_slice(),
            b"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n        specifier: ^1.0.0\n        version: 1.0.0\n          deep: link:../x\n".as_slice(),
            b"lockfileVersion: '9.0'\nsnapshots:\n  a@1.0.0: {a: b}\n".as_slice(),
        ] {
            assert!(parse_with_workspaces(bad, true, &workspaces).incomplete);
        }
    }
}

//! Compare vendor versions and resolve partial runtime requests.

use std::cmp::Ordering;

/// Compare version strings in ascending order.
///
/// Semantic versions use SemVer precedence, including pre-release ordering.
/// Vendor formats use unbounded numeric cores and recognized stage/sequence
/// tokens. Leading v/V and build metadata do not affect precedence. Unknown
/// vendor suffixes retain natural numeric packaging-revision ordering.
#[must_use]
pub(crate) fn version_cmp(a: &str, b: &str) -> Ordering {
    fn numeric_parts(version: &str) -> Vec<&str> {
        version
            .split(|character: char| !character.is_ascii_digit())
            .filter(|part| !part.is_empty())
            .collect()
    }

    fn compare_numeric_parts(left: &str, right: &str) -> Ordering {
        let left = left.trim_start_matches('0');
        let right = right.trim_start_matches('0');
        let left = if left.is_empty() { "0" } else { left };
        let right = if right.is_empty() { "0" } else { right };
        left.len().cmp(&right.len()).then_with(|| left.cmp(right))
    }

    /// Compare two numeric component lists position by position, padding the
    /// shorter list with zeroes. Components stay as digit strings, so absurdly
    /// long vendor components never overflow an integer.
    fn compare_part_lists(left: &[&str], right: &[&str]) -> Ordering {
        let max_len = left.len().max(right.len());
        (0..max_len)
            .map(|index| {
                compare_numeric_parts(
                    left.get(index).copied().unwrap_or("0"),
                    right.get(index).copied().unwrap_or("0"),
                )
            })
            .find(|&ordering| ordering != Ordering::Equal)
            .unwrap_or(Ordering::Equal)
    }

    /// Split a version at its first character that is neither a digit nor a dot,
    /// yielding the numeric core and the trailing pre-release/build suffix.
    ///
    /// `3.12.0` -> (`3.12.0`, `""`), `3.12.0rc1` -> (`3.12.0`, `rc1`),
    /// `3.12.0-1ubuntu1` -> (`3.12.0`, `-1ubuntu1`).
    fn core_and_suffix(version: &str) -> (&str, &str) {
        match version.find(|character: char| !character.is_ascii_digit() && character != '.') {
            Some(index) => version.split_at(index),
            None => (version, ""),
        }
    }

    // Each operand gets its own key: parsing must not depend on its partner.
    // Valid SemVer keeps dot-delimited identifiers (alpha10 is lexical).
    // Vendor grammar: numeric dot core, optional '-' then a recognized ASCII
    // stage, followed by digits or dot-separated numeric identifiers. Compact
    // rc10 becomes [rc, 10]; stage is compared before its natural sequence.
    // These keys deliberately do not equate SemVer rc10 with vendor rc10.
    // Other suffixes retain numeric packaging-revision ordering, not stage rules.
    fn key(version: &str) -> (Vec<&str>, Option<Vec<&str>>, Vec<&str>) {
        let version = version.trim_start_matches(['v', 'V']);
        let version = version.split_once('+').map_or(version, |(core, _)| core);
        let (core, suffix) = core_and_suffix(version);
        let suffix = suffix.strip_prefix('-').unwrap_or(suffix);
        let prerelease = if semver::Version::parse(version).is_ok() {
            (!suffix.is_empty()).then(|| suffix.split('.').collect())
        } else {
            let stage_end = suffix
                .find(|character: char| !character.is_ascii_alphabetic())
                .unwrap_or(suffix.len());
            let (stage, sequence) = suffix.split_at(stage_end);
            let stage_only = sequence.is_empty();
            let sequence = sequence.strip_prefix('.').unwrap_or(sequence);
            let recognized = [
                "alpha", "beta", "rc", "pre", "dev", "nightly", "snapshot", "a", "b",
            ]
            .contains(&stage);
            if recognized
                && (stage_only
                    || sequence.split('.').all(|part| {
                        !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
                    }))
            {
                let mut identifiers = vec![stage];
                if !sequence.is_empty() {
                    identifiers.extend(sequence.split('.'));
                }
                Some(identifiers)
            } else {
                None
            }
        };
        (numeric_parts(core), prerelease, numeric_parts(suffix))
    }

    fn compare_identifiers(left: &[&str], right: &[&str]) -> Ordering {
        for (left, right) in left.iter().zip(right) {
            let left_numeric = left.bytes().all(|byte| byte.is_ascii_digit());
            let right_numeric = right.bytes().all(|byte| byte.is_ascii_digit());
            let ordering = match (left_numeric, right_numeric) {
                (true, true) => compare_numeric_parts(left, right),
                (true, false) => Ordering::Less,
                (false, true) => Ordering::Greater,
                (false, false) => left.cmp(right),
            };
            if ordering != Ordering::Equal {
                return ordering;
            }
        }
        left.len().cmp(&right.len())
    }

    let (a_core, a_pre, a_revision) = key(a);
    let (b_core, b_pre, b_revision) = key(b);
    compare_part_lists(&a_core, &b_core).then_with(|| match (a_pre, b_pre) {
        (Some(a), Some(b)) => compare_identifiers(&a, &b),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => compare_part_lists(&a_revision, &b_revision),
    })
}

/// Normalize a version string by stripping a single leading 'v' prefix.
#[must_use]
pub(crate) fn normalize_version(version: &str) -> String {
    let bytes = version.as_bytes();
    if matches!(bytes.first(), Some(b'v' | b'V')) && bytes.get(1).is_some_and(u8::is_ascii_digit) {
        version[1..].to_owned()
    } else {
        version.to_owned()
    }
}

/// Return whether a requested version is a partial semver request — one or
/// two all-numeric dot-separated components such as `20` or `3.12`.
///
/// Only partial requests need vendor-list resolution; exact versions and
/// aliases (`latest`, `lts/iron`, `1.22rc1`) pass through untouched.
#[must_use]
pub(crate) fn is_partial_version(requested: &str) -> bool {
    let requested = normalize_version(requested);
    let parts: Vec<&str> = requested.split('.').collect();
    (1..=2).contains(&parts.len())
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Resolve a partial version request against a vendor's available list.
///
/// A request is resolvable when it is one to three dot-separated numeric
/// components. A partial request (`20`, `3.12`) resolves to the newest
/// available version extending it at a component boundary (`3.12` matches
/// `3.12.7` but never `3.120.0`). A fully-specified request passes through
/// only when present in `available`. Anything else — including garbage —
/// returns `None`, and callers fall back to the requested string so the
/// existing not-found UX applies unchanged.
#[must_use]
pub(crate) fn resolve_partial_version(available: &[String], requested: &str) -> Option<String> {
    let requested = normalize_version(requested);
    let parts: Vec<&str> = requested.split('.').collect();
    if parts.len() > 3
        || parts
            .iter()
            .any(|part| part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return None;
    }
    let extends_request = |candidate: &str| -> bool {
        let candidate = normalize_version(candidate);
        candidate == requested
            || (parts.len() < 3
                && candidate
                    .strip_prefix(&requested)
                    .is_some_and(|rest| rest.starts_with('.')))
    };
    available
        .iter()
        .filter(|candidate| extends_request(candidate))
        // `max_by` yields the LAST maximum, so a bare version comparison lets
        // the vendor's list order pick the winner among equal candidates.
        // Tie-break on the raw string to make the choice deterministic; a
        // final release already outranks a pre-release via `version_cmp`.
        .max_by(|a, b| version_cmp(a, b).then_with(|| a.cmp(b)))
        .map(|newest| normalize_version(newest))
}

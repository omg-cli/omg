//! Pure Rust RPM ordering. Compare using Ord directly so normalized numeric
//! segments (e.g. 01 and 1) use RPM semantics, not literal string equality.

use std::cmp::Ordering;

use rpm_version::Evr;

// RPM recognizes an epoch only at the end of a leading decimal run and
// separates the release at the last hyphen. Preserve an absent release:
// rpmverCmp orders it below *any* present release, even "" and "~rc".
fn split(value: &str) -> (&str, &str, Option<&str>) {
    let (epoch, rest) = value
        .split_once(':')
        .filter(|(prefix, _)| {
            !prefix.is_empty() && prefix.bytes().all(|byte| byte.is_ascii_digit())
        })
        .unwrap_or(("0", value));
    let (version, release) = rest
        .rsplit_once('-')
        .map_or((rest, None), |(v, r)| (v, Some(r)));
    (epoch, version, release)
}

pub(in crate::package_managers) fn compare_pair(left: &str, right: &str) -> Ordering {
    if left == right {
        return Ordering::Equal;
    }
    let (le, lv, lr) = split(left);
    let (re, rv, rr) = split(right);
    match (lr, rr) {
        (Some(a), Some(b)) => Evr::new(le, lv, a).cmp(&Evr::new(re, rv, b)),
        _ => Evr::new(le, lv, "")
            .cmp(&Evr::new(re, rv, ""))
            .then_with(|| lr.is_some().cmp(&rr.is_some())),
    }
}

pub(in crate::package_managers) fn hash_value<H: std::hash::Hasher>(value: &str, state: &mut H) {
    use std::hash::Hash as _;

    fn hash_segment<H: std::hash::Hasher>(segment: &str, state: &mut H) {
        let bytes = segment.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'~' {
                1_u8.hash(state);
                i += 1;
            } else if b == b'^' {
                2_u8.hash(state);
                i += 1;
            } else if b.is_ascii_digit() {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let run = &bytes[start..i];
                let trimmed = run
                    .iter()
                    .position(|&c| c != b'0')
                    .map_or(&b"0"[..], |pos| &run[pos..]);
                3_u8.hash(state);
                trimmed.hash(state);
            } else if b.is_ascii_alphabetic() {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                    i += 1;
                }
                4_u8.hash(state);
                bytes[start..i].hash(state);
            } else {
                i += 1;
            }
        }
        0_u8.hash(state);
    }

    let (epoch, version, release) = split(value);
    epoch.trim_start_matches('0').hash(state);
    hash_segment(version, state);
    release.is_some().hash(state);
    if let Some(release) = release {
        hash_segment(release, state);
    }
}

pub(super) fn compare(pairs: &[(String, String)]) -> Vec<i32> {
    pairs
        .iter()
        .map(|(left, right)| match compare_pair(left, right) {
            Ordering::Less => -1,
            Ordering::Equal => 0,
            Ordering::Greater => 1,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::DnfPackageManager;
    use anyhow::Result;

    #[tokio::test]
    async fn rust_order_matches_rpm_lua_including_release_boundaries() -> Result<()> {
        let values = [
            "1.0",
            "1.0-1",
            "0:1.0-1",
            "1.0^git3-1",
            "1.0~rc2-1",
            "1.0-01",
            "1.0-10.fc44",
            "1:0.1-1",
            "2:1.0-1",
            "1.0.1-0.rc3",
            "1.0+test-2",
            "1.0-",
            "1.0-~rc",
            "1.0-^git",
            "1-1-1",
            "1.0:2",
            "a:1",
            "0:1:0",
            "001:1-1",
            "1-α",
            "1.0-0",
            "1.0-..",
            "0:1.0",
            "123456789012345678901234567890-1",
        ];
        let pairs = values
            .into_iter()
            .flat_map(|a| {
                values
                    .into_iter()
                    .map(move |b| (a.to_owned(), b.to_owned()))
            })
            .collect::<Vec<_>>();
        let from_library = super::compare(&pairs);
        assert_eq!(
            from_library,
            DnfPackageManager::compare_evrs_via_rpm(&pairs).await?
        );
        Ok(())
    }

    #[test]
    fn absent_release_is_distinct_from_an_empty_or_prerelease_suffix() {
        use std::cmp::Ordering::{Equal, Greater, Less};
        for (a, b, order) in [
            ("1.0", "1.0-~rc", Less),
            ("1.0-", "1.0", Greater),
            ("1-1-1", "1.0-", Greater),
            ("a:1", "a.1", Equal),
            ("0:01-001", "1-1", Equal),
        ] {
            assert_eq!(super::compare_pair(a, b), order);
            assert_eq!(super::compare_pair(b, a), order.reverse());
        }
    }

    #[test]
    fn rpm_hash_is_consistent_with_evr_equality_and_separates_epoch_zero_versions() {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::Hasher as _;

        let hash_of = |v: &str| {
            let mut hasher = DefaultHasher::new();
            super::hash_value(v, &mut hasher);
            hasher.finish()
        };

        let samples = [
            "1.0",
            "0:1.0",
            "1.0-1",
            "0:1.0-1",
            "1.0-01",
            "1.0-..",
            "1.0-",
            "1.0^git3-1",
            "1.0~rc2-1",
            "2.0-1.fc44",
            "a:1",
            "a.1",
            "1:1.0-1",
            "001:1.0-1",
        ];
        for a in samples {
            for b in samples {
                if super::compare_pair(a, b).is_eq() {
                    assert_eq!(
                        hash_of(a),
                        hash_of(b),
                        "equal EVRs must hash equally: {a} vs {b}"
                    );
                }
            }
        }
        assert_ne!(
            hash_of("1.0-1"),
            hash_of("2.0-1.fc44"),
            "distinct epoch-0 RPM versions must not collapse into one hash bucket"
        );
    }

    #[test]
    fn epoch_above_u32_max_orders_and_hashes_without_truncation() {
        use std::cmp::Ordering::{Equal, Greater};
        use std::collections::hash_map::DefaultHasher;
        use std::hash::Hasher as _;

        let hash_of = |v: &str| {
            let mut hasher = DefaultHasher::new();
            super::hash_value(v, &mut hasher);
            hasher.finish()
        };

        let overflow_epoch = "4294967296:1-1"; // u32::MAX + 1
        for (other, expected) in [
            ("4294967295:1-1", Greater),
            ("0:1-1", Greater),
            ("1-1", Greater),
            ("04294967296:1-1", Equal),
        ] {
            assert_eq!(super::compare_pair(overflow_epoch, other), expected);
            assert_eq!(
                super::compare_pair(other, overflow_epoch),
                expected.reverse()
            );
        }
        assert_eq!(hash_of(overflow_epoch), hash_of("04294967296:1-1"));
    }

    #[tokio::test]
    async fn comparison_preserves_input_limits() -> Result<()> {
        assert!(
            DnfPackageManager::compare_native_evrs(Vec::new())
                .await?
                .is_empty()
        );
        for bad in [
            String::new(),
            "a\u{0}b".to_owned(),
            "a\nb".to_owned(),
            "a".repeat(65_534),
        ] {
            let pairs = vec![(bad, "1".to_owned())];
            assert!(DnfPackageManager::compare_native_evrs(pairs).await.is_err());
        }
        Ok(())
    }
}

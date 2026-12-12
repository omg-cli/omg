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
        .filter(|(prefix, _)| prefix.bytes().all(|byte| byte.is_ascii_digit()))
        .unwrap_or(("0", value));
    let (version, release) = rest
        .rsplit_once('-')
        .map_or((rest, None), |(v, r)| (v, Some(r)));
    (epoch, version, release)
}

fn compare_pair(left: &str, right: &str) -> Ordering {
    let (le, lv, lr) = split(left);
    let (re, rv, rr) = split(right);
    match (lr, rr) {
        (Some(a), Some(b)) => Evr::new(le, lv, a).cmp(&Evr::new(re, rv, b)),
        _ => Evr::new(le, lv, "")
            .cmp(&Evr::new(re, rv, ""))
            .then_with(|| lr.is_some().cmp(&rr.is_some())),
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

//! Native binding upgrade regression: Debian Policy §5.6.12 ordering,
//! non-NUL Rust slice bounds, and total-order algebraic properties.
//!
//! Citations:
//! - Debian Policy Manual §5.6.12 (Version):
//!   https://www.debian.org/doc/debian-policy/ch-controlfields.html#version
//! - `vendor/rust-apt-0.11.3/OMG-PATCH.md` (NUL-terminated `DoCmpVersion`
//!   slice-bound fix preventing `1:1.0-1` vs `1:1.0-1999999` over-reads)
//! - `dpkg(1)` (`dpkg --compare-versions` reference oracle)
#![cfg(all(target_os = "linux", feature = "debian"))]

use std::cmp::Ordering;

fn assert_dpkg_oracle(left: &str, right: &str, expected: Ordering) {
    let operator = match expected {
        Ordering::Less => "lt",
        Ordering::Equal => "eq",
        Ordering::Greater => "gt",
    };
    let oracle = std::process::Command::new("/usr/bin/dpkg")
        .args(["--compare-versions", left, operator, right])
        .status()
        .expect("dpkg oracle must be installed on native APT test hosts");
    assert!(
        oracle.success(),
        "invalid ordering fixture according to dpkg: {left} {operator} {right}"
    );
}

fn assert_bounded_slice_pair(left: &str, right: &str, expected: Ordering) {
    // Deliberately surround both slices with non-NUL prefix and suffix bytes.
    // Unpatched rust-apt passed raw `(data, data + len)` into libapt-pkg
    // `DoCmpVersion`, whose numeric loop could read past the end pointer
    // (e.g. comparing `"1:1.0-1"` as `"1:1.0-1999999"`).
    for (prefix, left_suffix, right_suffix) in [
        ("", "999999", "000001"),
        ("9:", "999999", "000001"),
        ("x", "~0", ":9"),
    ] {
        let left_backing = format!("{prefix}{left}{left_suffix}");
        let right_backing = format!("{prefix}{right}{right_suffix}");
        let bounded_left = &left_backing[prefix.len()..prefix.len() + left.len()];
        let bounded_right = &right_backing[prefix.len()..prefix.len() + right.len()];

        assert_eq!(
            rust_apt::util::cmp_versions(bounded_left, bounded_right),
            expected,
            "forward comparison failed for {left:?} vs {right:?} (prefix={prefix:?})"
        );
        assert_eq!(
            rust_apt::util::cmp_versions(bounded_right, bounded_left),
            expected.reverse(),
            "antisymmetry failed for {right:?} vs {left:?} (prefix={prefix:?})"
        );
        assert_eq!(
            rust_apt::util::cmp_versions(bounded_left, left),
            Ordering::Equal,
            "bounded slice differed from full string for {left:?}"
        );
        assert_eq!(
            rust_apt::util::cmp_versions(bounded_right, right),
            Ordering::Equal,
            "bounded slice differed from full string for {right:?}"
        );
    }
}

#[test]
fn native_version_comparison_matches_dpkg_for_bounded_slices() {
    let cases = [
        // Epochs (Debian Policy §5.6.12)
        ("1:1.0-1", "2.0-1", Ordering::Greater),
        ("0:1.0-1", "1.0-1", Ordering::Equal),
        ("001:1.0-1", "1:1.0-1", Ordering::Equal),
        ("2:1.0-1", "10:1.0-1", Ordering::Less),
        ("1:1.0-1", "1:1.0-1999999", Ordering::Less), // OMG-PATCH.md slice-overread regression
        ("1:2.0:3-1", "1:2.0:4-1", Ordering::Less),
        // Empty / missing revisions and zero-equivalent revisions
        ("1.0", "1.0-0", Ordering::Equal),
        ("1.0", "1.0-00", Ordering::Equal),
        ("1.0-0", "1.0-0~1", Ordering::Greater),
        ("1.0", "1.0-1", Ordering::Less),
        ("1.0-1-1", "1.0-1-2", Ordering::Less),
        // Tilde (`~`) sorts before everything, including empty string
        ("1.0~~", "1.0~~a", Ordering::Less),
        ("1.0~~a", "1.0~", Ordering::Less),
        ("1.0~", "1.0", Ordering::Less),
        ("1.0~rc1-1", "1.0-1", Ordering::Less),
        ("1.0~beta1", "1.0~beta2", Ordering::Less),
        ("1.0~rc1", "1.0~beta2", Ordering::Greater),
        ("1.0-1~deb12u1", "1.0-1", Ordering::Less),
        ("1.0-1~bpo12+1", "1.0-1~deb12u1", Ordering::Less),
        // Plus (`+`, `++`) and letter vs non-letter ASCII ordering (§5.6.12)
        ("1.0", "1.0+", Ordering::Less),
        ("1.0+", "1.0++", Ordering::Less),
        ("1.0+1", "1.0++1", Ordering::Less),
        ("1.0+really0.9-1", "1.0-1", Ordering::Greater),
        ("1.0+dfsg-1", "1.0+ds-1", Ordering::Less),
        ("1.0a", "1.0+", Ordering::Less),
        ("1.0+", "1.0.", Ordering::Less),
        // Numeric runs, leading zeros, and >u64::MAX arbitrary-precision runs
        ("1.0-2", "1.0-10", Ordering::Less),
        ("1.02", "1.2", Ordering::Equal),
        ("1.0001", "1.1", Ordering::Equal),
        ("1.0.0", "1.0", Ordering::Greater),
        (
            "1.999999999999999999999999999999",
            "1.1000000000000000000000000000000",
            Ordering::Less,
        ),
    ];

    for (left, right, expected) in cases {
        assert_dpkg_oracle(left, right, expected);
        assert_bounded_slice_pair(left, right, expected);
    }
}

#[test]
fn native_version_tilde_versus_caret_ordering() {
    // Debian Policy §5.6.12 defines `~` as sorting before everything (including
    // end-of-string). Unlike RPM's caret (`^`) post-release operator, APT/dpkg
    // treats `^` (ASCII 94) as a regular non-letter character that sorts after
    // letters and `.`.
    assert_eq!(rust_apt::util::cmp_versions("1.0~1", "1.0"), Ordering::Less);
    assert_eq!(
        rust_apt::util::cmp_versions("1.0~1", "1.0^1"),
        Ordering::Less
    );
    assert_eq!(rust_apt::util::cmp_versions("1.0", "1.0^1"), Ordering::Less);
    assert_eq!(
        rust_apt::util::cmp_versions("1.0a", "1.0^1"),
        Ordering::Less
    );
    assert_eq!(
        rust_apt::util::cmp_versions("1.0.1", "1.0^1"),
        Ordering::Less
    );
    assert_eq!(
        rust_apt::util::cmp_versions("1.0^1", "1.0~1"),
        Ordering::Greater
    );
}

#[test]
fn native_version_ordering_satisfies_total_order_axioms() {
    // Strictly ascending Debian Policy §5.6.12 chain covering epochs, tildes,
    // missing revisions, letters, `+`, `++`, and the OMG-PATCH.md boundary pair.
    let chain = [
        "1.0~~",
        "1.0~~a",
        "1.0~",
        "1.0~beta1",
        "1.0~rc1",
        "1.0",
        "1.0-1~deb12u1",
        "1.0-1",
        "1.0-2",
        "1.0-10",
        "1.0a",
        "1.0+",
        "1.0+really0.9-1",
        "1.0++",
        "1:1.0-1",
        "1:1.0-1999999",
    ];

    for (i, a) in chain.iter().enumerate() {
        // Reflexivity
        assert_eq!(rust_apt::util::cmp_versions(a, a), Ordering::Equal);

        for (j, b) in chain.iter().enumerate() {
            let expected = i.cmp(&j);
            let actual = rust_apt::util::cmp_versions(a, b);
            assert_eq!(actual, expected, "chain order mismatch: {a} vs {b}");
            // Antisymmetry
            assert_eq!(
                rust_apt::util::cmp_versions(b, a),
                actual.reverse(),
                "antisymmetry violated: {b} vs {a}"
            );
        }
    }

    // Explicit transitivity over all strictly increasing triples i < j < k
    for i in 0..chain.len() {
        for j in (i + 1)..chain.len() {
            for k in (j + 1)..chain.len() {
                assert_eq!(
                    rust_apt::util::cmp_versions(chain[i], chain[j]),
                    Ordering::Less
                );
                assert_eq!(
                    rust_apt::util::cmp_versions(chain[j], chain[k]),
                    Ordering::Less
                );
                assert_eq!(
                    rust_apt::util::cmp_versions(chain[i], chain[k]),
                    Ordering::Less
                );
            }
        }
    }
}

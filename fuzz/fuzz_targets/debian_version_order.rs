#![no_main]

//! Fuzz target for Debian Policy §5.6.12 version ordering and `Hash`/`Eq`
//! consistency on `omg_lib::package_managers::types::DebVersion`.
//!
//! Citations:
//! - Debian Policy Manual §5.6.12 (Version):
//!   https://www.debian.org/doc/debian-policy/ch-controlfields.html#version
//! - Rust `std::cmp::Ord` & `std::hash::Hash` total-order / hash-eq contracts
//! - Rust Fuzz Book: https://rust-fuzz.github.io/book/

use std::cmp::Ordering;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use libfuzzer_sys::fuzz_target;
use omg_lib::package_managers::types::DebVersion;

fn hash_version(version: &DebVersion) -> u64 {
    let mut hasher = DefaultHasher::new();
    version.hash(&mut hasher);
    hasher.finish()
}

fn split_three(input: &str) -> (&str, &str, &str) {
    for sep in ['\0', '\n'] {
        let mut parts = input.split(sep);
        if let (Some(a), Some(b), Some(c)) = (parts.next(), parts.next(), parts.next()) {
            return (a, b, c);
        }
    }

    let char_count = input.chars().count();
    let first_cut = input
        .char_indices()
        .nth(char_count / 3)
        .map_or(input.len(), |(idx, _)| idx);
    let second_cut = input
        .char_indices()
        .nth((char_count * 2) / 3)
        .map_or(input.len(), |(idx, _)| idx);
    (
        &input[..first_cut],
        &input[first_cut..second_cut],
        &input[second_cut..],
    )
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 4096 {
        return;
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    let (a, b, c) = split_three(text);
    let va = DebVersion::new(a);
    let vb = DebVersion::new(b);
    let vc = DebVersion::new(c);

    // Raw representation preservation
    assert_eq!(va.as_str(), a);
    assert_eq!(vb.as_str(), b);
    assert_eq!(vc.as_str(), c);

    // Reflexivity
    for v in [&va, &vb, &vc] {
        assert_eq!(v.cmp(v), Ordering::Equal);
        assert_eq!(v, v);
    }

    // Antisymmetry and Hash/Eq consistency across every pair
    for (left, right) in [(&va, &vb), (&vb, &vc), (&va, &vc)] {
        let forward = left.cmp(right);
        let reverse = right.cmp(left);
        assert_eq!(
            forward,
            reverse.reverse(),
            "antisymmetry violated for {left:?} vs {right:?}"
        );
        assert_eq!(left == right, forward.is_eq());
        if left == right {
            assert_eq!(
                hash_version(left),
                hash_version(right),
                "Hash/Eq contract violated for equal DebVersions {left:?} and {right:?}"
            );
        }
    }

    // Transitivity: sort the triple and verify x <= y <= z implies x <= z
    let mut ordered = [&va, &vb, &vc];
    ordered.sort();
    let [x, y, z] = ordered;
    assert!(x <= y && y <= z && x <= z);
    if x < y && y < z {
        assert!(x < z, "strict transitivity violated: {x:?} < {y:?} < {z:?}");
    }
    if x == y && y == z {
        assert_eq!(
            x, z,
            "equality transitivity violated: {x:?} == {y:?} == {z:?}"
        );
    }
});

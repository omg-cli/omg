use super::{ElevationPathEntry, root_controlled_elevation_path};
use std::path::Path;

const EXECUTABLE: &str = "/usr/local/bin/omg";
const IDENTITY: (u64, u64) = (12, 34);

fn trusted_entry(path: &Path) -> std::io::Result<ElevationPathEntry> {
    let is_file = path == Path::new(EXECUTABLE);
    if !is_file
        && !["/", "/usr", "/usr/local", "/usr/local/bin"].contains(&path.to_str().unwrap())
    {
        return Err(std::io::ErrorKind::NotFound.into());
    }
    Ok(ElevationPathEntry {
        owner: 0,
        mode: 0o755,
        is_file,
        is_directory: !is_file,
        device: IDENTITY.0,
        inode: IDENTITY.1,
    })
}

#[test]
fn matching_root_controlled_executable_is_checked_from_root_outward() {
    let mut inspected = Vec::new();
    assert!(root_controlled_elevation_path(
        Path::new(EXECUTABLE),
        IDENTITY,
        |path| {
            inspected.push(path.to_path_buf());
            trusted_entry(path)
        }
    ));
    assert_eq!(
        inspected,
        ["/", "/usr", "/usr/local", "/usr/local/bin", EXECUTABLE].map(std::path::PathBuf::from)
    );
}

#[test]
fn writable_or_nonroot_file_and_ancestors_are_rejected() {
    for target in [EXECUTABLE, "/usr/local", "/"] {
        for (owner, mode) in [(1000, 0o755), (0, 0o775), (0, 0o757), (0, 0o1777)] {
            let mut inspected = Vec::new();
            let accepted =
                root_controlled_elevation_path(Path::new(EXECUTABLE), IDENTITY, |path| {
                    inspected.push(path.to_path_buf());
                    let mut entry = trusted_entry(path)?;
                    if path == Path::new(target) {
                        entry.owner = owner;
                        entry.mode = mode;
                    }
                    Ok(entry)
                });
            assert!(
                !accepted,
                "accepted {target} owned by {owner} with mode {mode:o}"
            );
            assert_eq!(
                inspected.last().unwrap(),
                Path::new(target),
                "must stop before inspecting children of an untrusted ancestor"
            );
        }
    }
}

#[test]
fn symlink_leaf_and_ancestors_are_rejected_without_following_them() {
    for target in [EXECUTABLE, "/usr/local"] {
        assert!(!root_controlled_elevation_path(
            Path::new(EXECUTABLE),
            IDENTITY,
            |path| {
                let mut entry = trusted_entry(path)?;
                if path == Path::new(target) {
                    // symlink_metadata reports neither a regular file nor directory.
                    entry.is_file = false;
                    entry.is_directory = false;
                }
                Ok(entry)
            }
        ));
    }
}

#[test]
fn replaced_or_different_device_executable_is_rejected() {
    for identity in [(IDENTITY.0, IDENTITY.1 + 1), (IDENTITY.0 + 1, IDENTITY.1)] {
        assert!(!root_controlled_elevation_path(
            Path::new(EXECUTABLE),
            identity,
            trusted_entry
        ));
    }
}

#[test]
fn missing_deleted_relative_and_parent_paths_are_rejected() {
    for candidate in [
        "/usr/local/bin/missing",
        "/usr/local/bin/omg (deleted)",
        "usr/local/bin/omg",
        "/usr/../usr/local/bin/omg",
    ] {
        assert!(!root_controlled_elevation_path(
            Path::new(candidate),
            IDENTITY,
            trusted_entry
        ));
    }
}

#[test]
fn directories_and_nonexecutable_files_are_rejected() {
    for (is_file, is_directory, mode) in [(false, true, 0o755), (true, false, 0o644)] {
        assert!(!root_controlled_elevation_path(
            Path::new(EXECUTABLE),
            IDENTITY,
            |path| {
                let mut entry = trusted_entry(path)?;
                if path == Path::new(EXECUTABLE) {
                    entry.is_file = is_file;
                    entry.is_directory = is_directory;
                    entry.mode = mode;
                }
                Ok(entry)
            }
        ));
    }
}

#[test]
fn security_confirmation_phrase_requires_explicit_acknowledgement() {
    use super::AdvisoryReviewKind;
    assert_eq!(
        AdvisoryReviewKind::Advisory.confirmation_phrase(),
        "proceed"
    );
    for kind in [
        AdvisoryReviewKind::CriticalAdvisory,
        AdvisoryReviewKind::AdvisoryWithUnknownCoverage,
        AdvisoryReviewKind::CoverageUnknown,
    ] {
        assert_eq!(kind.confirmation_phrase(), "install-unsafe");
    }
}

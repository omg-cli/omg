use super::debian::{check_debian_infra_at, debian_health_label};

fn doctor_index_fixture() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let root = tempfile::tempdir().expect("owned doctor fixture");
    let status = root.path().join("status");
    let lists = root.path().join("lists");
    std::fs::write(
        &status,
        "Package: fixture\nVersion: 1\nArchitecture: amd64\nStatus: hold ok installed\n",
    )
    .expect("valid owned dpkg status");
    std::fs::create_dir(&lists).expect("owned APT lists");
    (root, status, lists)
}

fn write_valid_doctor_index(path: &std::path::Path) {
    use std::io::Write;

    let paragraph = b"Package: fixture\nVersion: 1\nArchitecture: amd64\n\n";
    let bytes = match path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("lz4") => {
            let mut encoder = lz4_flex::frame::FrameEncoder::new(Vec::new());
            encoder.write_all(paragraph).expect("encode LZ4 paragraph");
            encoder.finish().expect("finish LZ4 frame")
        }
        Some("gz") => {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(paragraph).expect("encode gzip paragraph");
            encoder.finish().expect("finish gzip stream")
        }
        Some("xz") => {
            let mut bytes = Vec::new();
            lzma_rs::xz_compress(&mut std::io::Cursor::new(paragraph), &mut bytes)
                .expect("encode XZ paragraph");
            bytes
        }
        _ => paragraph.to_vec(),
    };
    std::fs::write(path, bytes).expect("write valid owned APT index");
}

#[test]
fn apt_index_detection_accepts_plain_and_compressed_entries() {
    for (name, compressed) in [
        (
            "deb.debian.org_debian_dists_bookworm_main_binary-amd64_Packages",
            false,
        ),
        (
            "deb.debian.org_debian_dists_bookworm_main_binary-amd64_Packages.lz4",
            true,
        ),
        ("mirror_Packages.gz", true),
        ("mirror_Packages.xz", true),
    ] {
        let (_root, status, lists) = doctor_index_fixture();
        let path = lists.join(name);
        std::fs::write(&path, b"").expect("original empty index fixture");
        assert_eq!(
            check_debian_infra_at(&status, &lists),
            usize::from(compressed),
            "empty {name}"
        );
        write_valid_doctor_index(&path);
        assert_eq!(check_debian_infra_at(&status, &lists), 0, "valid {name}");
    }
    for name in ["deb.debian.org_InRelease", "lock", "partial"] {
        let (_root, status, lists) = doctor_index_fixture();
        std::fs::write(lists.join(name), b"").expect("original non-index fixture");
        assert_eq!(
            check_debian_infra_at(&status, &lists),
            1,
            "non-index {name}"
        );
    }
}

#[test]
fn compressed_packages_indexes_count_as_healthy() {
    let (_root, status, lists) = doctor_index_fixture();
    for name in [
        "deb.debian.org_debian_dists_bookworm_InRelease",
        "deb.debian.org_debian_dists_bookworm_main_binary-amd64_Packages.lz4",
        "lock",
    ] {
        std::fs::write(lists.join(name), b"").expect("original fixture file");
    }
    assert_eq!(
        check_debian_infra_at(&status, &lists),
        1,
        "empty LZ4 is not a readable index"
    );
    write_valid_doctor_index(
        &lists.join("deb.debian.org_debian_dists_bookworm_main_binary-amd64_Packages.lz4"),
    );
    assert_eq!(check_debian_infra_at(&status, &lists), 0);

    let (_root, status, lists) = doctor_index_fixture();
    for name in [
        "mirror_dists_noble_main_binary-amd64_Packages.gz",
        "mirror_dists_noble_main_binary-amd64_Packages.xz",
        "mirror_dists_noble_main_binary-amd64_Packages",
    ] {
        std::fs::write(lists.join(name), b"").expect("original fixture file");
    }
    assert_eq!(
        check_debian_infra_at(&status, &lists),
        1,
        "empty compressed streams are unhealthy"
    );
    for name in [
        "mirror_dists_noble_main_binary-amd64_Packages.gz",
        "mirror_dists_noble_main_binary-amd64_Packages.xz",
    ] {
        write_valid_doctor_index(&lists.join(name));
    }
    assert_eq!(
        check_debian_infra_at(&status, &lists),
        0,
        "valid compressed streams and plain empty index"
    );
}

#[test]
fn dotted_host_packages_indexes_count_as_healthy() {
    for suffix in ["", ".lz4", ".gz", ".xz", ".LZ4", ".GZ", ".XZ"] {
        let (_root, status, lists) = doctor_index_fixture();
        let name =
            format!("deb.debian.org_debian_dists_bookworm_main_binary-amd64_Packages{suffix}");
        let path = lists.join(&name);
        std::fs::write(&path, b"").expect("original index fixture");
        assert_eq!(
            check_debian_infra_at(&status, &lists),
            usize::from(!suffix.is_empty()),
            "empty suffix {suffix:?}"
        );
        write_valid_doctor_index(&path);
        assert_eq!(
            check_debian_infra_at(&status, &lists),
            0,
            "valid suffix {suffix:?}"
        );
    }
}

#[test]
fn non_index_lists_content_stays_an_issue() {
    let (_root, status, lists) = doctor_index_fixture();
    let control = lists.join("control_Packages.gz");
    write_valid_doctor_index(&control);
    assert_eq!(
        check_debian_infra_at(&status, &lists),
        0,
        "valid index positive control"
    );
    std::fs::remove_file(control).expect("retire owned positive control");
    assert_eq!(
        check_debian_infra_at(&status, &lists),
        1,
        "original empty lists case"
    );
    for name in [
        "deb.debian.org_debian_dists_bookworm_InRelease",
        "lock",
        "partial",
        "mirror_main_binary-amd64_Packages.diff_Index",
        "deb.debian.org_main_binary-amd64_Packages.bz2",
        "deb.debian.org_main_binary-amd64_Packages.diff.gz",
        "mirror_main_binary-amd64_Packages_backup",
        "mirror_main_binary-amd64_Packages.gz.bak",
    ] {
        std::fs::write(lists.join(name), b"").expect("original non-index fixture");
    }
    assert_eq!(check_debian_infra_at(&status, &lists), 1);
}

#[test]
fn debian_health_labels_satisfy_the_guest_output_oracle() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let output_path = root.path().join("doctor.out");
    let release_path = root.path().join("os-release");
    let source = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/scripts/qemu-inventory.sh"
    ));
    let (_, oracle) = source.split_once("# BEGIN DOCTOR BACKEND ORACLE").unwrap();
    let (oracle, _) = oracle.split_once("# END DOCTOR BACKEND ORACLE").unwrap();
    let command = format!("{oracle}\ncheck_doctor_native_backend \"$1\" \"$2\" \"$3\"\n");
    for distro in ["debian", "ubuntu"] {
        std::fs::write(&release_path, format!("ID={distro}\n"))?;
        let prefix = "  Debian/Ubuntu detected (apt backend)\n  Found dependency: sudo\n  Found dependency: apt-get\n";
        let healthy = format!(
            "{prefix}  {}\n  {}\n",
            debian_health_label(
                "dpkg package database",
                std::path::Path::new("/var/lib/dpkg/status")
            ),
            debian_health_label(
                "APT package indexes",
                std::path::Path::new("/var/lib/apt/lists")
            ),
        );
        for (text, expected_success) in [
            (healthy, true),
            (
                format!("{prefix}  dpkg package database\n  APT package indexes\n"),
                false,
            ),
        ] {
            std::fs::write(&output_path, text)?;
            let result = std::process::Command::new("bash")
                .args(["-c", &command, "_", distro])
                .arg(&output_path)
                .arg(&release_path)
                .current_dir(root.path())
                .output()?;
            assert_eq!(
                result.status.success(),
                expected_success,
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
        }
    }
    assert_eq!(
        debian_health_label("APT package indexes", root.path()),
        format!("APT package indexes ({})", root.path().display())
    );
    Ok(())
}

#[test]
fn debian_health_counts_content_errors_not_just_paths() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let status = root.path().join("status");
    let lists = root.path().join("lists");
    std::fs::create_dir(&lists)?;
    let index = lists.join("mirror_Packages");
    std::fs::write(
        &status,
        "Package: fixture\nVersion: 1\nArchitecture: amd64\nStatus: hold ok installed\n",
    )?;
    std::fs::write(&index, "")?;
    assert_eq!(check_debian_infra_at(&status, &lists), 0);
    std::fs::write(&status, "garbage")?;
    assert_eq!(check_debian_infra_at(&status, &lists), 1);
    std::fs::write(&index, "Package: fixture\n")?;
    assert_eq!(check_debian_infra_at(&status, &lists), 2);
    std::fs::remove_file(&index)?;
    std::fs::create_dir(&index)?;
    assert_eq!(check_debian_infra_at(&status, &lists), 2);
    assert!(super::finish_doctor(2, 0).is_err());
    Ok(())
}

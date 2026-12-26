use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result};
use owo_colors::OwoColorize;

use crate::cli::style;
use crate::config::Settings;
use crate::core::telemetry::{is_telemetry_opt_out, purge_persisted_queue};

const MAX_PRIVACY_EXPORT_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PRIVACY_EXPORT_TOTAL_BYTES: u64 = 128 * 1024 * 1024;

// =============================================================================
// Privacy Rights (GDPR/CCPA - Available Globally)
// =============================================================================

/// Show local privacy settings and direct account-level requests to the authenticated website.
pub fn privacy_status() -> Result<()> {
    let settings = Settings::load().context("Failed to load OMG settings")?;
    println!(
        "{}",
        style::maybe_color("OMG Privacy Settings", |t| t.bold().underline().to_string())
    );
    println!();
    println!(
        "  Telemetry: {}",
        if settings.telemetry_enabled && !is_telemetry_opt_out() {
            style::maybe_color("Enabled", |t| t.green().to_string())
        } else {
            style::maybe_color("Disabled", |t| t.red().to_string())
        }
    );
    println!();
    println!("  omg privacy export   Export local OMG data");
    println!("  omg privacy opt-out  Disable telemetry collection");
    println!("  omg privacy opt-in   Re-enable telemetry");
    println!();
    println!("  Account export and deletion require an authenticated session:");
    println!("  https://getomg.dev/privacy/");
    Ok(())
}

/// Export all user data (Right to Portability)
pub fn export_data(output_path: Option<&str>) -> Result<()> {
    println!(
        "  {} Collecting local data...",
        style::maybe_color("⏳", |_| "⏳".to_string())
    );

    let data = serde_json::json!({
        "exported_at": jiff::Timestamp::now().to_string(),
        "scope": "local",
        "local": collect_local_privacy_data()?,
    });
    let path = output_path.map_or_else(
        || {
            let date = jiff::Zoned::now().date().to_string();
            format!("omg-data-export-{date}.json")
        },
        String::from,
    );
    write_private_export(Path::new(&path), &serde_json::to_vec_pretty(&data)?)?;

    println!(
        "  {} Data exported to: {}",
        style::maybe_color("✓", |t| t.green().to_string()),
        style::path(&path)
    );
    Ok(())
}

fn collect_local_privacy_data() -> Result<serde_json::Value> {
    collect_local_privacy_data_from(
        &crate::core::paths::data_dir(),
        &crate::core::paths::config_dir(),
    )
}

fn collect_local_privacy_data_from(
    data_dir: &Path,
    config_dir: &Path,
) -> Result<serde_json::Value> {
    collect_local_privacy_data_with_budget(data_dir, config_dir, MAX_PRIVACY_EXPORT_TOTAL_BYTES)
}

fn collect_local_privacy_data_with_budget(
    data_dir: &Path,
    config_dir: &Path,
    max_total_bytes: u64,
) -> Result<serde_json::Value> {
    let mut files = serde_json::Map::new();
    let mut remaining_bytes = max_total_bytes;

    for name in [
        "usage.json",
        "telemetry_queue.json",
        "telemetry_session.json",
        "history.json",
        "completion-cache.json",
        ".installed",
    ] {
        if let Some(value) = read_json_file(&data_dir.join(name), &mut remaining_bytes)? {
            files.insert(name.to_string(), value);
        }
    }

    if let Some(value) = read_license_export(&data_dir.join("license.json"), &mut remaining_bytes)?
    {
        files.insert("license.json".to_string(), value);
    }

    for name in [
        "machine-id",
        "license-clock.highwater",
        "history.json.archive.jsonl",
    ] {
        if let Some(value) = read_text_file(&data_dir.join(name), &mut remaining_bytes)? {
            files.insert(name.to_string(), serde_json::Value::String(value));
        }
    }

    if let Some(value) = collect_text_directory(
        &data_dir.join("audit"),
        |name| {
            name == "audit.jsonl"
                || name
                    .strip_prefix("audit.jsonl.")
                    .is_some_and(|suffix| suffix.parse::<usize>().is_ok())
        },
        &mut remaining_bytes,
    )? {
        files.insert("audit".to_string(), value);
    }

    for category in ["sbom", "snapshots"] {
        if let Some(value) = collect_json_directory(&data_dir.join(category), &mut remaining_bytes)?
        {
            files.insert(category.to_string(), value);
        }
    }

    for name in ["config.toml", "golden-paths.toml"] {
        if let Some(config) = read_text_file(&config_dir.join(name), &mut remaining_bytes)? {
            files.insert(name.to_string(), serde_json::Value::String(config));
        }
    }

    Ok(serde_json::Value::Object(files))
}

fn write_private_export(path: &Path, contents: &[u8]) -> Result<()> {
    crate::core::safe_ops::atomic_write_file_sync_private(path, contents)
}

fn read_bounded_regular_file(path: &Path, remaining_total: &mut u64) -> Result<Option<Vec<u8>>> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("Failed to inspect {}", path.display()));
        }
    };
    anyhow::ensure!(
        metadata.file_type().is_file(),
        "Privacy export source is not a regular file: {}",
        path.display()
    );
    anyhow::ensure!(
        metadata.len() <= MAX_PRIVACY_EXPORT_FILE_BYTES,
        "Privacy export source exceeds the {} byte limit: {}",
        MAX_PRIVACY_EXPORT_FILE_BYTES,
        path.display()
    );

    let mut open_options = std::fs::OpenOptions::new();
    open_options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_options
            .custom_flags((nix::fcntl::OFlag::O_NOFOLLOW | nix::fcntl::OFlag::O_NONBLOCK).bits());
    }
    let file = open_options
        .open(path)
        .with_context(|| format!("Failed to open {}", path.display()))?;
    // Re-validate the opened file descriptor to close the lstat-to-open TOCTOU
    // window against FIFO or special-device swaps.
    let fd_metadata = file
        .metadata()
        .with_context(|| format!("Failed to inspect opened {}", path.display()))?;
    let fd_is_file = fd_metadata.file_type().is_file();
    validate_export_file_bounds(path, fd_is_file, fd_metadata.len(), *remaining_total)?;

    let read_limit = MAX_PRIVACY_EXPORT_FILE_BYTES.min(*remaining_total);
    let mut bytes = Vec::new();
    file.take(read_limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("Failed to read {}", path.display()))?;
    let read_len = bytes.len() as u64;
    validate_export_file_bounds(path, true, read_len, *remaining_total)?;
    *remaining_total -= read_len;
    Ok(Some(bytes))
}

fn validate_export_file_bounds(
    path: &Path,
    is_file: bool,
    len: u64,
    remaining_total: u64,
) -> Result<()> {
    anyhow::ensure!(
        is_file,
        "Privacy export source is not a regular file: {}",
        path.display()
    );
    anyhow::ensure!(
        len <= MAX_PRIVACY_EXPORT_FILE_BYTES,
        "Privacy export source exceeds the {} byte limit: {}",
        MAX_PRIVACY_EXPORT_FILE_BYTES,
        path.display()
    );
    anyhow::ensure!(
        len <= remaining_total,
        "Privacy export exceeds the aggregate size limit while reading {}",
        path.display()
    );
    Ok(())
}

fn read_json_file(path: &Path, remaining_total: &mut u64) -> Result<Option<serde_json::Value>> {
    read_bounded_regular_file(path, remaining_total)?
        .map(|bytes| {
            serde_json::from_slice(&bytes)
                .with_context(|| format!("Failed to parse {}", path.display()))
        })
        .transpose()
}

fn read_license_export(
    path: &Path,
    remaining_total: &mut u64,
) -> Result<Option<serde_json::Value>> {
    let Some(bytes) = read_bounded_regular_file(path, remaining_total)? else {
        return Ok(None);
    };
    let license: crate::core::license::StoredLicense = serde_json::from_slice(&bytes)
        .with_context(|| format!("Failed to parse {}", path.display()))?;
    Ok(Some(serde_json::json!({
        "tier": license.tier,
        "features": license.features,
        "customer": license.customer,
        "expires_at": license.expires_at,
        "validated_at": license.validated_at,
        "machine_id": license.machine_id,
    })))
}

fn read_text_file(path: &Path, remaining_total: &mut u64) -> Result<Option<String>> {
    read_bounded_regular_file(path, remaining_total)?
        .map(|bytes| {
            String::from_utf8(bytes)
                .with_context(|| format!("{} is not valid UTF-8", path.display()))
        })
        .transpose()
}

fn regular_directory_entries(path: &Path) -> Result<Option<Vec<(String, std::path::PathBuf)>>> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("Failed to inspect {}", path.display()));
        }
    };
    anyhow::ensure!(
        metadata.file_type().is_dir(),
        "Privacy export source is not a regular directory: {}",
        path.display()
    );

    let mut entries = std::fs::read_dir(path)
        .with_context(|| format!("Failed to read {}", path.display()))?
        .map(|entry| {
            let entry = entry.with_context(|| format!("Failed to read {}", path.display()))?;
            let name = entry.file_name().into_string().map_err(|_| {
                anyhow::anyhow!(
                    "Privacy export filename is not valid UTF-8 in {}",
                    path.display()
                )
            })?;
            Ok((name, entry.path()))
        })
        .collect::<Result<Vec<_>>>()?;
    entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    Ok(Some(entries))
}

fn collect_json_directory(
    path: &Path,
    remaining_total: &mut u64,
) -> Result<Option<serde_json::Value>> {
    let Some(entries) = regular_directory_entries(path)? else {
        return Ok(None);
    };
    let mut files = serde_json::Map::new();
    for (name, entry_path) in entries {
        if entry_path
            .extension()
            .is_some_and(|extension| extension == "json")
            && let Some(value) = read_json_file(&entry_path, remaining_total)?
        {
            files.insert(name, value);
        }
    }
    Ok(Some(serde_json::Value::Object(files)))
}

fn collect_text_directory(
    path: &Path,
    include: impl Fn(&str) -> bool,
    remaining_total: &mut u64,
) -> Result<Option<serde_json::Value>> {
    let Some(entries) = regular_directory_entries(path)? else {
        return Ok(None);
    };
    let mut files = serde_json::Map::new();
    for (name, entry_path) in entries {
        if include(&name)
            && let Some(value) = read_text_file(&entry_path, remaining_total)?
        {
            files.insert(name, serde_json::Value::String(value));
        }
    }
    Ok(Some(serde_json::Value::Object(files)))
}

/// Disable telemetry on this machine.
pub fn opt_out_api() -> Result<()> {
    let _write_lock = Settings::write_lock()?;
    let mut settings = Settings::load().context("Failed to load OMG settings")?;
    settings.telemetry_enabled = false;
    settings.save()?;
    purge_persisted_queue().context("Failed to purge queued telemetry after opting out")?;
    println!(
        "  {} Telemetry disabled locally",
        style::maybe_color("✓", |t| t.green().to_string())
    );
    Ok(())
}

/// Enable telemetry on this machine.
pub fn opt_in_api() -> Result<()> {
    let _write_lock = Settings::write_lock()?;
    let mut settings = Settings::load().context("Failed to load OMG settings")?;
    settings.telemetry_enabled = true;
    settings.save()?;
    println!(
        "  {} Telemetry enabled locally",
        style::maybe_color("✓", |t| t.green().to_string())
    );
    println!("  Thank you for helping improve OMG!");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_optional_privacy_files_produce_an_empty_export() {
        let directory = tempfile::tempdir().expect("temp directory");
        let export = collect_local_privacy_data_from(
            &directory.path().join("data"),
            &directory.path().join("config"),
        )
        .expect("collect absent local privacy data");

        assert_eq!(export, serde_json::json!({}));
    }

    #[test]
    fn local_export_represents_every_durable_privacy_category() {
        let directory = tempfile::tempdir().expect("temp directory");
        let data_dir = directory.path().join("data");
        let config_dir = directory.path().join("config");
        std::fs::create_dir_all(data_dir.join("audit")).expect("audit directory");
        std::fs::create_dir_all(data_dir.join("sbom")).expect("SBOM directory");
        std::fs::create_dir_all(data_dir.join("snapshots")).expect("snapshots directory");
        std::fs::create_dir_all(&config_dir).expect("config directory");

        for name in [
            "usage.json",
            "telemetry_queue.json",
            "telemetry_session.json",
            "history.json",
            "completion-cache.json",
            ".installed",
        ] {
            std::fs::write(data_dir.join(name), br#"{"fixture":true}"#)
                .expect("write JSON fixture");
        }
        std::fs::write(
            data_dir.join("license.json"),
            br#"{"key":"secret-key","tier":"pro","features":["sbom"],"customer":"customer@example.com","expires_at":null,"validated_at":1700000000,"token":"secret-token","machine_id":"bound-machine"}"#,
        )
        .expect("write license fixture");
        let archive = "{\"id\":\"older\"}\n{\"id\":\"newer\"}\n";
        std::fs::write(data_dir.join("history.json.archive.jsonl"), archive)
            .expect("write history archive fixture");
        std::fs::write(data_dir.join("machine-id"), "machine-fixture")
            .expect("write machine ID fixture");
        std::fs::write(data_dir.join("license-clock.highwater"), "1700000000")
            .expect("write license clock fixture");
        std::fs::write(data_dir.join("audit/audit.jsonl"), "audit-fixture\n")
            .expect("write audit fixture");
        std::fs::write(data_dir.join("audit/audit.jsonl.1"), "rotated-audit\n")
            .expect("write rotated audit fixture");
        std::fs::write(data_dir.join("audit/ignored.txt"), "ignore-me\n")
            .expect("write ignored audit fixture");
        std::fs::write(data_dir.join("sbom/z-last.json"), br#"{"name":"z"}"#)
            .expect("write final SBOM fixture");
        std::fs::write(data_dir.join("sbom/a-first.json"), br#"{"name":"a"}"#)
            .expect("write first SBOM fixture");
        std::fs::write(
            data_dir.join("snapshots/index.json"),
            br#"{"snapshots":[]}"#,
        )
        .expect("write snapshot index fixture");
        std::fs::write(
            data_dir.join("snapshots/snapshot-1.json"),
            br#"{"id":"snapshot-1"}"#,
        )
        .expect("write snapshot fixture");
        std::fs::write(
            config_dir.join("config.toml"),
            "telemetry_enabled = false\n",
        )
        .expect("write config fixture");

        let export = collect_local_privacy_data_from(&data_dir, &config_dir)
            .expect("collect local privacy data");
        let files = export.as_object().expect("local export object");

        for category in [
            "usage.json",
            "telemetry_queue.json",
            "telemetry_session.json",
            "history.json",
            "history.json.archive.jsonl",
            "license.json",
            "machine-id",
            "license-clock.highwater",
            "completion-cache.json",
            ".installed",
            "audit",
            "sbom",
            "snapshots",
            "config.toml",
        ] {
            assert!(files.contains_key(category), "missing category {category}");
        }
        assert_eq!(files["history.json.archive.jsonl"], archive);
        assert_eq!(files["audit"]["audit.jsonl"], "audit-fixture\n");
        assert_eq!(files["audit"]["audit.jsonl.1"], "rotated-audit\n");
        assert!(files["audit"].get("ignored.txt").is_none());
        assert_eq!(files["license.json"]["tier"], "pro");
        assert_eq!(files["license.json"]["machine_id"], "bound-machine");
        assert!(files["license.json"].get("key").is_none());
        assert!(files["license.json"].get("token").is_none());
        let sbom_keys = files["sbom"]
            .as_object()
            .expect("SBOM category object")
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>();
        assert_eq!(sbom_keys, ["a-first.json", "z-last.json"]);
        assert_eq!(files["sbom"]["a-first.json"]["name"], "a");
        assert_eq!(files["sbom"]["z-last.json"]["name"], "z");
        assert_eq!(files["snapshots"]["snapshot-1.json"]["id"], "snapshot-1");
    }

    #[cfg(unix)]
    #[test]
    fn privacy_export_is_owner_only_even_when_replacing_a_permissive_file() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().expect("temp directory");
        let path = directory.path().join("export.json");
        std::fs::write(&path, b"old").expect("write existing export");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .expect("make existing export permissive");

        write_private_export(&path, b"new").expect("write private export");

        assert_eq!(std::fs::read(&path).expect("read export"), b"new");
        assert_eq!(
            std::fs::metadata(&path)
                .expect("export metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn privacy_export_rejects_oversized_regular_files() {
        let directory = tempfile::tempdir().expect("temp directory");
        let data_dir = directory.path().join("data");
        let config_dir = directory.path().join("config");
        let path = data_dir.join("sbom/oversized.json");
        std::fs::create_dir_all(path.parent().expect("SBOM parent"))
            .expect("create SBOM directory");
        let file = std::fs::File::create(&path).expect("create oversized fixture");
        file.set_len(MAX_PRIVACY_EXPORT_FILE_BYTES + 1)
            .expect("size oversized fixture");

        let error = collect_local_privacy_data_from(&data_dir, &config_dir)
            .expect_err("oversized file must fail");

        assert!(error.to_string().contains("exceeds the"));
        assert!(error.to_string().contains(&path.display().to_string()));
    }

    #[test]
    fn privacy_export_enforces_aggregate_budget_and_includes_golden_paths() {
        let directory = tempfile::tempdir().expect("temp directory");
        let data_dir = directory.path().join("data");
        let config_dir = directory.path().join("config");
        std::fs::create_dir_all(&data_dir).expect("data directory");
        std::fs::create_dir_all(&config_dir).expect("config directory");
        std::fs::write(data_dir.join("machine-id"), "1234567890").expect("write machine-id");
        std::fs::write(config_dir.join("golden-paths.toml"), "templates = []\n")
            .expect("write golden-paths");

        let export = collect_local_privacy_data_with_budget(&data_dir, &config_dir, 1024)
            .expect("collect within budget");
        assert_eq!(export["golden-paths.toml"], "templates = []\n");

        let err = collect_local_privacy_data_with_budget(&data_dir, &config_dir, 12)
            .expect_err("aggregate budget must reject cumulative overflow");
        assert!(err.to_string().contains("aggregate size limit"));
    }

    #[cfg(unix)]
    #[test]
    fn privacy_export_rejects_symlinked_files() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().expect("temp directory");
        let data_dir = directory.path().join("data");
        let config_dir = directory.path().join("config");
        let target = directory.path().join("target.json");
        let link = data_dir.join("sbom/linked.json");
        std::fs::create_dir_all(link.parent().expect("SBOM parent"))
            .expect("create SBOM directory");
        std::fs::write(&target, br#"{"private":true}"#).expect("write symlink target");
        symlink(&target, &link).expect("create symlink fixture");

        let error =
            collect_local_privacy_data_from(&data_dir, &config_dir).expect_err("symlink must fail");

        assert!(error.to_string().contains("not a regular file"));
        assert!(error.to_string().contains(&link.display().to_string()));
    }

    #[test]
    fn write_private_export_creates_owner_only_file() {
        let directory = tempfile::tempdir().expect("temp directory");
        let export_path = directory.path().join("privacy-export.json");
        write_private_export(&export_path, br#"{"ok":true}"#).expect("write private export");
        assert_eq!(
            std::fs::read(&export_path).expect("read export"),
            br#"{"ok":true}"#
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&export_path)
                .expect("export metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn validate_export_file_bounds_rejects_non_file_oversized_and_budget_overflow() {
        let path = Path::new("fixture.json");
        validate_export_file_bounds(path, true, 16, 32).expect("within bounds");
        assert!(
            validate_export_file_bounds(path, false, 16, 32)
                .expect_err("non-file must fail")
                .to_string()
                .contains("not a regular file")
        );
        assert!(
            validate_export_file_bounds(
                path,
                true,
                MAX_PRIVACY_EXPORT_FILE_BYTES + 1,
                MAX_PRIVACY_EXPORT_FILE_BYTES + 10
            )
            .expect_err("oversized must fail")
            .to_string()
            .contains("byte limit")
        );
        assert!(
            validate_export_file_bounds(path, true, 64, 32)
                .expect_err("aggregate overflow must fail")
                .to_string()
                .contains("aggregate size limit")
        );
    }

    #[test]
    #[serial_test::serial]
    fn opt_out_api_purges_the_queue_and_is_idempotent() {
        if crate::core::testing::run_isolated_test(
            "cli::telemetry::tests::opt_out_api_purges_the_queue_and_is_idempotent",
        ) {
            return;
        }
        if crate::core::is_root() {
            // Elevated processes resolve the data directory to /var/lib/omg
            // regardless of OMG_DATA_DIR, so this fixture-based purge test is
            // only meaningful unprivileged (root containers skip it).
            eprintln!("skipped: opt-out purge fixture requires an unprivileged process");
            return;
        }
        let directory = tempfile::tempdir().expect("temp directory");
        let data_dir = directory.path().join("data");
        let config_dir = directory.path().join("config");
        std::fs::create_dir_all(&data_dir).expect("create data directory");
        std::fs::write(data_dir.join("telemetry_queue.json"), b"queued")
            .expect("write queue fixture");

        temp_env::with_vars(
            [
                ("OMG_DATA_DIR", Some(data_dir.as_os_str())),
                ("OMG_CONFIG_DIR", Some(config_dir.as_os_str())),
            ],
            || {
                opt_out_api().expect("first opt-out");
                opt_out_api().expect("repeated opt-out");

                assert!(!data_dir.join("telemetry_queue.json").exists());
                assert!(!Settings::load().expect("load settings").telemetry_enabled);
            },
        );
    }
}

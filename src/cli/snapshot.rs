//! `omg snapshot` - Create and restore environment snapshots

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::cli::style;
use crate::core::env::files::{self, Symlinks};
use crate::core::env::fingerprint::{DriftReport, EnvironmentState};
use crate::core::paths;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub id: String,
    pub message: Option<String>,
    pub created_at: i64,
    pub state: EnvironmentState,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct SnapshotIndex {
    snapshots: Vec<SnapshotMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotMeta {
    id: String,
    message: Option<String>,
    created_at: i64,
    hash: String,
}

fn snapshots_dir() -> PathBuf {
    paths::data_dir().join("snapshots")
}

fn index_path() -> PathBuf {
    snapshots_dir().join("index.json")
}

fn load_index() -> Result<SnapshotIndex> {
    let path = index_path();
    match fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(SnapshotIndex::default());
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("Failed to inspect snapshot index: {}", path.display()));
        }
    }
    let content = files::read_utf8(&path, "snapshot index", Symlinks::Refuse)?;
    serde_json::from_str(&content)
        .with_context(|| format!("Failed to parse snapshot index: {}", path.display()))
}

fn load_index_for_update() -> Result<(fs::File, SnapshotIndex)> {
    let directory = snapshots_dir();
    paths::create_private_data_directory(&directory)
        .context("Failed to create snapshots directory")?;
    let path = directory.join(".index.lock");
    let mut options = fs::OpenOptions::new();
    options.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600).custom_flags(nix::libc::O_NOFOLLOW);
    }
    let lock = options
        .open(&path)
        .context("Failed to open snapshot index lock")?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(fs::TryLockError::WouldBlock) => {
            anyhow::bail!("Another snapshot mutation is running; retry when it finishes")
        }
        Err(fs::TryLockError::Error(error)) => {
            return Err(error).context("Failed to acquire snapshot index lock");
        }
    }
    let index = load_index()?;
    Ok((lock, index))
}

fn encode_index(index: &SnapshotIndex, path: &Path) -> Result<String> {
    let content = serde_json::to_string_pretty(index)?;
    files::ensure_size(content.len() as u64, "snapshot index", path)?;
    Ok(content)
}

fn save_index(path: &Path, content: String) -> Result<()> {
    crate::core::safe_ops::atomic_write_file_sync(path, content)
        .with_context(|| format!("Failed to write snapshot index: {}", path.display()))
}

/// Create a new snapshot
pub async fn create(message: Option<String>) -> Result<()> {
    if let Some(ref msg) = message {
        // SECURITY: Validate message length
        if msg.len() > 1000 {
            anyhow::bail!("Snapshot message too long");
        }
    }

    println!("{} Creating snapshot...\n", style::runtime("OMG"));

    let state = EnvironmentState::capture().await?;
    let runtime_count = state.runtimes.len();
    let package_count = state.packages.len();

    // Perform index locking, snapshot writing, and index persistence off the
    // async executor so flock/FS operations never block Tokio worker threads.
    let message_task = message.clone();
    let id = tokio::task::spawn_blocking(move || -> Result<String> {
        let (_index_lock, mut index) = load_index_for_update()?;

        // UUID-backed IDs make collisions practically impossible; still refuse to
        // overwrite an existing snapshot instead of silently replacing it.
        let id = generate_snapshot_id();
        let dir = snapshots_dir();
        let snapshot_path = dir.join(format!("{id}.json"));
        ensure_snapshot_path_absent(&id, &snapshot_path)?;

        let snapshot = Snapshot {
            id: id.clone(),
            message: message_task.clone(),
            created_at: jiff::Timestamp::now().as_second(),
            state,
        };

        let snapshot_content = serde_json::to_string_pretty(&snapshot)?;
        files::ensure_size(
            snapshot_content.len() as u64,
            "snapshot file",
            &snapshot_path,
        )?;
        index.snapshots.push(SnapshotMeta {
            id: id.clone(),
            message: message_task,
            created_at: snapshot.created_at,
            hash: snapshot.state.hash,
        });
        let index_path = index_path();
        let index_content = encode_index(&index, &index_path)?;

        // Claim the path with a hard link instead of `persist` rename: link fails
        // with AlreadyExists when another `create` wins the race, so the
        // non-overwrite guarantee holds atomically. The temp file is fully synced
        // before linking, so no torn file lands.
        write_snapshot_file_exclusive(&dir, &snapshot_path, &id, &snapshot_content)?;

        save_index(&index_path, index_content).with_context(|| {
            format!(
                "Could not confirm the index update for snapshot '{id}'. \
                 Recover the saved snapshot with `omg snapshot restore {id}`"
            )
        })?;

        Ok(id)
    })
    .await
    .context("Snapshot creation task failed")??;

    println!("  {} Snapshot created!", style::positive("✓"));
    println!("  ID: {}", style::accent(&id));
    if let Some(msg) = &message {
        println!("  Message: {}", style::sanitize_terminal_text(msg));
    }
    println!("  Runtimes: {runtime_count}");
    println!("  Packages: {package_count}");
    println!();
    println!(
        "  Restore with: {}",
        style::accent(&format!("omg snapshot restore {id}"))
    );

    Ok(())
}

fn write_snapshot_file_exclusive(
    dir: &Path,
    snapshot_path: &Path,
    id: &str,
    snapshot_content: &str,
) -> Result<()> {
    use std::io::Write as _;
    let mut temp = tempfile::NamedTempFile::new_in(dir)
        .with_context(|| format!("Failed to stage snapshot in {}", dir.display()))?;
    let write_ctx = format!("Failed to write snapshot: {}", snapshot_path.display());
    temp.write_all(snapshot_content.as_bytes())
        .context(write_ctx)?;
    let sync_ctx = format!("Failed to sync snapshot: {}", snapshot_path.display());
    temp.as_file().sync_all().context(sync_ctx)?;
    match std::fs::hard_link(temp.path(), snapshot_path) {
        Ok(()) => {
            crate::core::safe_ops::sync_parent_directory_sync(snapshot_path)?;
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            anyhow::bail!("Snapshot '{id}' already exists; refusing to overwrite it")
        }
        Err(error) => Err(error)
            .with_context(|| format!("Failed to write snapshot: {}", snapshot_path.display())),
    }
}

fn print_extra_runtimes(extra_runtimes: &[String], current: &EnvironmentState) {
    if !extra_runtimes.is_empty() {
        println!("  Runtimes retained (not in snapshot):");
        for runtime in extra_runtimes {
            let ver = current
                .runtimes
                .get(runtime)
                .map_or("unknown", String::as_str);
            println!(
                "    {} {} {}",
                style::dim("~"),
                style::sanitize_terminal_text(runtime),
                style::dim(&style::sanitize_terminal_text(ver))
            );
        }
        println!();
    }
}

fn print_already_satisfied(extra_runtimes: &[String]) {
    if extra_runtimes.is_empty() {
        println!(
            "  {} Environment already matches snapshot!",
            style::positive("✓")
        );
    } else {
        println!(
            "  {} Snapshot targets are already satisfied ({} extra runtime(s) retained; run 'omg env check' for full drift).",
            style::positive("✓"),
            extra_runtimes.len()
        );
    }
}

/// List all snapshots
pub fn list() -> Result<()> {
    println!("{} Snapshots\n", style::runtime("OMG"));

    let index = load_index()?;

    if index.snapshots.is_empty() {
        println!("  {} No snapshots found", style::dim("○"));
        println!();
        println!(
            "  Create one with: {}",
            style::accent("omg snapshot create")
        );
        return Ok(());
    }

    println!(
        "  {:12} {:20} {:12} {}",
        style::emphasis("ID"),
        style::emphasis("Date"),
        style::emphasis("Hash"),
        style::emphasis("Message")
    );
    println!("  {}", "─".repeat(60));

    for snap in index.snapshots.iter().rev() {
        let date = format_timestamp(snap.created_at);
        let msg = snap.message.as_deref().unwrap_or("-");
        let short_hash = short_hash(&snap.hash);

        println!(
            "  {} {} {} {}",
            style::accent(&style::sanitize_terminal_text(&snap.id)),
            style::dim(&date),
            style::dim(&style::sanitize_terminal_text(&short_hash)),
            style::sanitize_terminal_text(msg)
        );
    }

    println!();
    println!("  {} snapshots total", index.snapshots.len());

    Ok(())
}

fn ensure_snapshot_path_absent(id: &str, snapshot_path: &Path) -> Result<()> {
    match fs::symlink_metadata(snapshot_path) {
        Ok(_) => anyhow::bail!("Snapshot '{id}' already exists; refusing to overwrite it"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| {
            format!(
                "Failed to inspect snapshot path: {}",
                snapshot_path.display()
            )
        }),
    }
}

fn validate_snapshot_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.starts_with('-')
        || id.eq_ignore_ascii_case("index")
        || id.chars().any(|c| !c.is_ascii_alphanumeric() && c != '-')
    {
        anyhow::bail!("Invalid snapshot ID: {}", style::sanitize_terminal_text(id));
    }
    Ok(())
}

fn parse_snapshot(id: &str, content: &str, path: &Path) -> Result<Snapshot> {
    let snapshot: Snapshot = serde_json::from_str(content)
        .with_context(|| format!("Failed to parse snapshot: {}", path.display()))?;
    anyhow::ensure!(
        snapshot.id == id,
        "Snapshot '{id}' contains a different snapshot ID"
    );
    Ok(snapshot)
}

fn load_snapshot_file(id: &str, snapshot_path: &Path) -> Result<Snapshot> {
    match fs::symlink_metadata(snapshot_path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            anyhow::bail!("Snapshot '{id}' not found");
        }
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "Failed to inspect snapshot file: {}",
                    snapshot_path.display()
                )
            });
        }
    }

    let content = files::read_utf8(snapshot_path, "snapshot file", Symlinks::Refuse)?;
    parse_snapshot(id, &content, snapshot_path)
}

fn prompt_snapshot_restore_confirm() -> dialoguer::Result<bool> {
    dialoguer::Confirm::new()
        .with_prompt("Do you want to apply all snapshot changes?")
        .default(false)
        .interact()
}

/// Restore a snapshot
pub async fn restore(id: &str, dry_run: bool, yes: bool) -> Result<()> {
    restore_with(
        id,
        dry_run,
        yes,
        console::user_attended(),
        prompt_snapshot_restore_confirm,
    )
    .await
}

async fn restore_with<F>(id: &str, dry_run: bool, yes: bool, attended: bool, ask: F) -> Result<()>
where
    F: FnOnce() -> dialoguer::Result<bool> + Send + 'static,
{
    validate_snapshot_id(id)?;

    println!(
        "{} {} snapshot {}\n",
        style::runtime("OMG"),
        if dry_run {
            "Preview restore of"
        } else {
            "Restoring"
        },
        style::caution(id)
    );

    // Load snapshot off the async executor, using symlink_metadata so broken
    // symlinks are refused instead of misreported as "not found".
    let snapshot_path = snapshots_dir().join(format!("{id}.json"));
    let id_owned = id.to_string();
    let snapshot =
        tokio::task::spawn_blocking(move || load_snapshot_file(&id_owned, &snapshot_path))
            .await
            .context("Snapshot reader task failed")??;
    anyhow::ensure!(
        snapshot.state.schema_version <= EnvironmentState::SCHEMA_VERSION,
        "Snapshot '{id}' uses schema {}, which requires a newer omg",
        snapshot.state.schema_version
    );
    anyhow::ensure!(
        snapshot.state.hash == snapshot.state.calculate_hash(),
        "Snapshot '{id}' failed its integrity check because the saved checksum does not match"
    );

    for (runtime, target_ver) in &snapshot.state.runtimes {
        crate::cli::runtimes::validate_restore_version(runtime, target_ver).with_context(|| {
            format!(
                "Invalid snapshot runtime '{}'",
                style::sanitize_terminal_text(runtime)
            )
        })?;
    }
    crate::cli::packages::validate_install_request(&snapshot.state.packages, false)
        .context("Invalid snapshot package targets")?;

    let current = EnvironmentState::capture()
        .await
        .context("Failed to inspect the current environment for snapshot restore")?;
    let drift = DriftReport::compare(&snapshot.state, &current);
    let runtime_changes: Vec<_> = snapshot
        .state
        .runtimes
        .iter()
        .filter_map(|(runtime, target_ver)| {
            let current_ver = current.runtimes.get(runtime);
            (current_ver != Some(target_ver)).then_some((runtime, current_ver, target_ver))
        })
        .collect();
    let extra_runtimes = &drift.extra_runtimes;

    let current_pkgs: BTreeSet<_> = current.packages.iter().collect();
    let target_pkgs: BTreeSet<_> = snapshot.state.packages.iter().collect();
    let to_install: Vec<String> = target_pkgs
        .difference(&current_pkgs)
        .map(|s| (*s).clone())
        .collect();
    let to_remove: Vec<String> = current_pkgs
        .difference(&target_pkgs)
        .map(|s| (*s).clone())
        .collect();
    println!("  {}", style::emphasis("Changes to apply:"));
    println!();

    if !runtime_changes.is_empty() {
        println!("  Runtimes:");
        for (runtime, from, to) in &runtime_changes {
            let from_str = from.map_or("(none)", String::as_str);
            println!(
                "    {} {} → {}",
                style::caution(&style::sanitize_terminal_text(runtime)),
                style::dim(&style::sanitize_terminal_text(from_str)),
                style::positive(&style::sanitize_terminal_text(to))
            );
        }
        println!();
    }

    if !to_install.is_empty() {
        println!("  Packages to install ({}):", to_install.len());
        for pkg in to_install.iter().take(10) {
            println!(
                "    {} {}",
                style::positive("+"),
                style::sanitize_terminal_text(pkg)
            );
        }
        if to_install.len() > 10 {
            println!("    ... and {} more", to_install.len() - 10);
        }
        println!();
    }

    if !to_remove.is_empty() {
        println!("  Packages to remove ({}):", to_remove.len());
        for pkg in to_remove.iter().take(10) {
            println!(
                "    {} {}",
                style::negative("-"),
                style::sanitize_terminal_text(pkg)
            );
        }
        if to_remove.len() > 10 {
            println!("    ... and {} more", to_remove.len() - 10);
        }
        println!();
    }

    print_extra_runtimes(extra_runtimes, &current);

    if runtime_changes.is_empty() && to_install.is_empty() && to_remove.is_empty() {
        print_already_satisfied(extra_runtimes);
        return Ok(());
    }

    if dry_run {
        println!("  {} No changes made (dry run)", style::info("ℹ"));
        println!(
            "  Run without --dry-run to apply: {}",
            style::accent(&format!("omg snapshot restore {id}"))
        );
        return Ok(());
    }

    let has_package_changes = !to_install.is_empty() || !to_remove.is_empty();
    if has_package_changes && !yes {
        println!();
        println!(
            "  {} Package changes found ({} to install, {} to remove):",
            style::caution("⚠"),
            to_install.len(),
            to_remove.len()
        );

        if !confirm_snapshot_restore(id, attended, ask).await? {
            return Ok(());
        }
    }

    // Consent covers the complete restore. Do not mutate runtimes or packages
    // before the package-change gate above succeeds.
    println!("  {}", style::emphasis("Applying changes..."));

    for (runtime, _, target_ver) in &runtime_changes {
        println!("    Switching {runtime} to {target_ver}...");
        crate::cli::runtimes::restore_version(runtime, target_ver)
            .await
            .with_context(|| {
                format!("Snapshot '{id}' stopped while switching {runtime} to {target_ver}")
            })?;
    }

    if !to_install.is_empty() {
        println!("    Installing {} packages...", to_install.len());
        crate::cli::packages::install(&to_install, true, false, false)
            .await
            .context("Snapshot restore stopped while installing packages")?;
    }

    if !to_remove.is_empty() {
        println!("    Removing {} packages...", to_remove.len());
        crate::cli::packages::remove(&to_remove, false, true, false)
            .await
            .context("Snapshot restore stopped while removing packages")?;
    }

    println!();
    println!("  {} Snapshot restore complete!", style::positive("✓"));

    Ok(())
}

fn short_hash(hash: &str) -> String {
    hash.chars().take(8).collect()
}

/// Delete a snapshot
pub fn delete(id: &str) -> Result<()> {
    validate_snapshot_id(id)?;

    let (_index_lock, mut index) = load_index_for_update()?;
    let snapshot_path = snapshots_dir().join(format!("{id}.json"));
    let has_payload = match fs::symlink_metadata(&snapshot_path) {
        Ok(metadata) => {
            anyhow::ensure!(!metadata.is_dir(), "Snapshot '{id}' path is a directory");
            true
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.into()),
    };
    let entries_before = index.snapshots.len();
    index.snapshots.retain(|snapshot| snapshot.id != id);
    let listed = index.snapshots.len() != entries_before;
    anyhow::ensure!(has_payload || listed, "Snapshot '{id}' not found");

    // Commit the index first so a failed write cannot discard the saved file.
    if listed {
        let index_path = index_path();
        let index_content = encode_index(&index, &index_path)?;
        save_index(&index_path, index_content)?;
    }
    if has_payload {
        fs::remove_file(&snapshot_path)?;
        crate::core::safe_ops::sync_parent_directory_sync(&snapshot_path)?;
    }

    println!(
        "{} Deleted snapshot {}",
        style::positive("✓"),
        style::caution(id)
    );

    Ok(())
}

async fn confirm_snapshot_restore(
    id: &str,
    attended: bool,
    prompt: impl FnOnce() -> dialoguer::Result<bool> + Send + 'static,
) -> Result<bool> {
    if attended {
        let confirm = tokio::task::spawn_blocking(prompt)
            .await
            .context("Confirmation prompt task failed")??;
        if !confirm {
            println!("  {} Snapshot restore cancelled", style::info("ℹ"));
            return Ok(false);
        }
        Ok(true)
    } else {
        anyhow::bail!(
            "This command requires an interactive terminal or the --yes flag.\n\
             For automation, use: omg snapshot restore {id} --yes"
        );
    }
}

fn generate_snapshot_id() -> String {
    let now = jiff::Timestamp::now();
    let date = format!("{now}").chars().take(10).collect::<String>();
    let random = uuid::Uuid::new_v4().simple().to_string()[..8].to_string();
    format!("snap-{date}-{random}")
}

fn format_timestamp(ts: i64) -> String {
    crate::cli::format_short_timestamp(ts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_hash_handles_multibyte_index_values_without_panicking() {
        assert_eq!(short_hash("éééééééémore"), "éééééééé");
        assert_eq!(short_hash("abc"), "abc");
    }

    #[test]
    fn generated_ids_are_unique_and_wellformed() {
        let first = generate_snapshot_id();
        let second = generate_snapshot_id();
        assert_ne!(first, second, "IDs must not collide within a session");
        for id in [first, second] {
            let rest = id.strip_prefix("snap-").expect("snap- prefix");
            assert_eq!(rest.len(), 19, "YYYY-MM-DD-8hex, got {id}");
            assert!(
                rest.chars().all(|c| c.is_ascii_hexdigit() || c == '-'),
                "filesystem-safe ID, got {id}"
            );
        }
    }

    #[test]
    fn timestamps_render_as_compact_strings_or_unknown() {
        assert_eq!(format_timestamp(0).len(), 16);
        assert_eq!(format_timestamp(i64::MAX), "unknown");
    }

    #[tokio::test]
    async fn invalid_snapshot_ids_are_rejected_before_file_access() {
        for id in ["", "-flag", "index", "INDEX", "../other"] {
            let error = restore(id, true, false).await.expect_err("invalid ID");
            assert_eq!(error.to_string(), format!("Invalid snapshot ID: {id}"));
        }
        for id in ["", "-flag"] {
            let error = delete(id).expect_err("invalid ID");
            assert_eq!(error.to_string(), format!("Invalid snapshot ID: {id}"));
        }
    }

    #[test]
    fn restore_rejects_swapped_payloads() {
        let content = r#"{"id":"snap-a","created_at":0,"state":{"runtimes":{},"packages":[],"timestamp":0,"hash":""}}"#;
        let path = Path::new("snap-a.json");
        parse_snapshot("snap-a", content, path).expect("matching ID");
        let error = parse_snapshot("snap-b", content, Path::new("snap-b.json"))
            .expect_err("wrong snapshot");
        assert!(error.to_string().contains("different snapshot ID"));
    }

    #[test]
    fn write_snapshot_file_exclusive_and_extra_runtime_display_cover_branches() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dest = dir.path().join("snap-1.json");
        write_snapshot_file_exclusive(dir.path(), &dest, "snap-1", "{}").expect("first write");
        let dup_err = write_snapshot_file_exclusive(dir.path(), &dest, "snap-1", "{}")
            .expect_err("duplicate must fail");
        assert!(dup_err.to_string().contains("already exists"));

        let missing_dest = dir.path().join("missing-subdir/snap-2.json");
        let link_err = write_snapshot_file_exclusive(dir.path(), &missing_dest, "snap-2", "{}")
            .expect_err("missing subdir must fail");
        assert!(link_err.to_string().contains("Failed to write snapshot"));

        let current = EnvironmentState {
            schema_version: EnvironmentState::SCHEMA_VERSION,
            runtimes: std::collections::BTreeMap::from([(
                "node".to_string(),
                "22.0.0".to_string(),
            )]),
            packages: Vec::new(),
            timestamp: 0,
            hash: String::new(),
        };
        let extras = vec!["node".to_string(), "python".to_string()];
        print_extra_runtimes(&extras, &current);
        print_already_satisfied(&extras);
        print_already_satisfied(&[]);
    }

    #[test]
    fn load_snapshot_file_handles_missing_valid_and_broken_symlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("snap-missing.json");
        let err = load_snapshot_file("snap-missing", &missing).expect_err("missing must fail");
        assert!(err.to_string().contains("not found"));

        let valid = dir.path().join("snap-ok.json");
        fs::write(
            &valid,
            r#"{"id":"snap-ok","created_at":0,"state":{"runtimes":{},"packages":[],"timestamp":0,"hash":""}}"#,
        )
        .expect("write snapshot");
        let loaded = load_snapshot_file("snap-ok", &valid).expect("valid snapshot");
        assert_eq!(loaded.id, "snap-ok");

        let inspect_err = load_snapshot_file("snap-bad", &valid.join("snap-bad.json"))
            .expect_err("path under regular file must fail inspection");
        assert!(
            inspect_err
                .to_string()
                .contains("Failed to inspect snapshot file")
        );

        ensure_snapshot_path_absent("snap-new", &missing).expect("missing path is absent");
        let exists_err = ensure_snapshot_path_absent("snap-ok", &valid)
            .expect_err("existing path must be refused");
        assert!(exists_err.to_string().contains("already exists"));
        let absent_inspect_err =
            ensure_snapshot_path_absent("snap-bad", &valid.join("snap-bad.json"))
                .expect_err("path under regular file must fail inspection");
        assert!(
            absent_inspect_err
                .to_string()
                .contains("Failed to inspect snapshot path")
        );

        #[cfg(unix)]
        {
            let broken_link = dir.path().join("snap-link.json");
            std::os::unix::fs::symlink(dir.path().join("nonexistent-target.json"), &broken_link)
                .expect("create broken symlink");
            let link_err = load_snapshot_file("snap-link", &broken_link)
                .expect_err("broken symlink must be refused, not reported as not found");
            assert!(
                link_err.to_string().contains("not a regular file"),
                "expected symlink refusal, got: {link_err}"
            );
        }
    }

    #[tokio::test]
    async fn confirm_snapshot_restore_covers_attended_and_unattended_branches() {
        assert!(
            confirm_snapshot_restore("snap-1", true, || Ok(true))
                .await
                .expect("accepted restore")
        );
        assert!(
            !confirm_snapshot_restore("snap-1", true, || Ok(false))
                .await
                .expect("cancelled restore")
        );
        let err = confirm_snapshot_restore("snap-1", false, || Ok(true))
            .await
            .expect_err("unattended restore without --yes must fail");
        assert!(err.to_string().contains("--yes"));
    }

    #[test]
    #[serial_test::serial]
    fn restore_with_cancelled_prompt_returns_ok_without_mutating() -> Result<()> {
        use std::io::IsTerminal as _;
        let _ = (!std::io::stdin().is_terminal() && !std::io::stderr().is_terminal())
            .then(prompt_snapshot_restore_confirm);

        let dir = tempfile::tempdir()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        }
        let snaps = dir.path().join("snapshots");
        fs::create_dir_all(&snaps)?;
        let mut state = EnvironmentState {
            schema_version: EnvironmentState::SCHEMA_VERSION,
            runtimes: std::collections::BTreeMap::new(),
            packages: vec!["zzz-snapshot-cancel-fixture".to_string()],
            timestamp: 0,
            hash: String::new(),
        };
        state.hash = state.calculate_hash();
        let snapshot = Snapshot {
            id: "snap-cancel".to_string(),
            message: None,
            created_at: 0,
            state,
        };
        let payload = serde_json::to_string(&snapshot)?;
        fs::write(snaps.join("snap-cancel.json"), payload)?;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let result = temp_env::with_vars(
            [
                ("OMG_DATA_DIR", Some(dir.path().as_os_str())),
                ("OMG_NATIVE_TEST_DATA_DIR", Some(std::ffi::OsStr::new("1"))),
                ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("1"))),
                ("OMG_TEST_DISTRO", None),
            ],
            || {
                runtime.block_on(restore_with("snap-cancel", false, false, true, || {
                    Ok(false)
                }))
            },
        );
        #[cfg(any(feature = "arch", feature = "debian-pure", feature = "fedora"))]
        {
            result
        }
        #[cfg(not(any(feature = "arch", feature = "debian-pure", feature = "fedora")))]
        {
            let err = result.expect_err("portable build without package backend must error");
            assert!(
                err.to_string()
                    .contains("Failed to inspect the current environment")
            );
            Ok(())
        }
    }
}

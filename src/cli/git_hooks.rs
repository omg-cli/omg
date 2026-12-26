//! Git hooks management for OMG CLI
//!
//! Installs and manages Git hooks for environment synchronization:
//! - pre-commit: Warn if omg.lock changed but not staged
//! - post-checkout: Suggest `omg env check` when the lockfile changes
//! - post-merge: Notify of environment changes

use anyhow::{Context, Result};
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use crate::cli::style;

/// Git hook scripts
const PRE_COMMIT_HOOK: &str = r#"#!/bin/sh
# OMG Pre-commit Hook
# Warns if omg.lock has unstaged changes

if [ -f "omg.lock" ]; then
    # Check if omg.lock is modified but not staged
    if git diff --name-only | grep -q "^omg.lock$"; then
        echo ""
        echo "⚠  Warning: omg.lock has unstaged changes"
        echo "   Consider staging it with: git add omg.lock"
        echo ""
    fi
fi

# Continue with commit
exit 0
"#;

const POST_CHECKOUT_HOOK: &str = r#"#!/bin/sh
# OMG Post-checkout Hook
# Auto-syncs environment when switching branches

PREV_HEAD=$1
NEW_HEAD=$2
BRANCH_CHECKOUT=$3

# Only run on branch checkout (not file checkout)
if [ "$BRANCH_CHECKOUT" = "1" ]; then
    # Check if omg.lock changed
    if [ -f "omg.lock" ]; then
        if ! git diff --quiet "$PREV_HEAD" "$NEW_HEAD" -- omg.lock 2>/dev/null; then
            echo ""
            echo "📦 OMG: Environment changed on branch switch"
            echo "   Run 'omg env check' to see differences"
            echo ""
        fi
    fi
fi

exit 0
"#;

const POST_MERGE_HOOK: &str = r#"#!/bin/sh
# OMG Post-merge Hook
# Notifies of environment changes after merge

# Check if omg.lock was part of the merge
if git diff-tree -r --name-only --no-commit-id ORIG_HEAD HEAD 2>/dev/null | grep -q "^omg.lock$"; then
    echo ""
    echo "📦 OMG: Environment changed after merge"
    echo "   Run 'omg env check' to see differences"
    echo ""
fi

exit 0
"#;

fn trusted_program(name: &str) -> Result<PathBuf> {
    #[cfg(unix)]
    {
        crate::core::privilege::root_controlled_program_path(name)
    }
    #[cfg(not(unix))]
    {
        Ok(PathBuf::from(name))
    }
}

/// Resolve the hook directory Git actually executes.
///
/// `git rev-parse --git-path hooks` honors `core.hooksPath` and the common
/// repository directory used by linked worktrees. Appending `hooks` to
/// `--git-dir` does neither.
fn get_hooks_dir_at(cwd: &Path) -> Result<PathBuf> {
    let git = trusted_program("git")?;
    let output = std::process::Command::new(git)
        .args(["rev-parse", "--git-path", "hooks"])
        .current_dir(cwd)
        .output()
        .context("Failed to run git rev-parse")?;

    if !output.status.success() {
        anyhow::bail!("Not a git repository");
    }

    // Only the line terminator belongs to Git. Spaces are part of the path.
    let hooks = output.stdout.strip_suffix(b"\n").unwrap_or(&output.stdout);
    anyhow::ensure!(!hooks.is_empty(), "Git returned an empty hooks path");
    #[cfg(unix)]
    let hooks = {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::OsStr::from_bytes(hooks)
    };
    #[cfg(not(unix))]
    let hooks = std::str::from_utf8(hooks)?.trim_end_matches('\r');
    Ok(cwd.join(hooks))
}

/// Resolve the repository's default `<git-common-dir>/hooks` directory without
/// honoring untrusted repository `core.hooksPath` settings (CWE-426 / CWE-78).
fn get_repo_default_hooks_dir_at(cwd: &Path) -> Result<PathBuf> {
    let git = trusted_program("git")?;
    let output = std::process::Command::new(git)
        .args(["rev-parse", "--git-common-dir"])
        .current_dir(cwd)
        .output()
        .context("Failed to run git rev-parse")?;
    if !output.status.success() {
        anyhow::bail!("Not a git repository");
    }
    let common = output.stdout.strip_suffix(b"\n").unwrap_or(&output.stdout);
    anyhow::ensure!(!common.is_empty(), "Git returned an empty common dir");
    #[cfg(unix)]
    let common = {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::OsStr::from_bytes(common)
    };
    #[cfg(not(unix))]
    let common = std::str::from_utf8(common)?.trim_end_matches('\r');
    Ok(cwd.join(common).join("hooks"))
}

#[cfg(unix)]
fn verify_hook_ownership_and_mode_for(
    path: &Path,
    uid: u32,
    gid: u32,
    mode: u32,
    euid: u32,
    egid: u32,
) -> Result<()> {
    anyhow::ensure!(
        uid == euid || uid == 0,
        "Refusing to execute hook not owned by current user or root: {}",
        path.display()
    );
    let untrusted_group_write = mode & 0o020 != 0 && (uid == 0 || gid != egid);
    anyhow::ensure!(
        mode & 0o002 == 0 && !untrusted_group_write,
        "Refusing to execute group- or world-writable hook: {}",
        path.display()
    );
    Ok(())
}

#[cfg(unix)]
fn verify_hook_ownership_and_mode(path: &Path, metadata: &fs::Metadata) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    verify_hook_ownership_and_mode_for(
        path,
        metadata.uid(),
        metadata.gid(),
        metadata.mode(),
        rustix::process::geteuid().as_raw(),
        rustix::process::getegid().as_raw(),
    )
}

fn verify_hooks_dir_safe(hooks_dir: &Path, action: &str) -> Result<()> {
    let dir_meta = fs::symlink_metadata(hooks_dir)
        .with_context(|| format!("Failed to inspect hooks directory {}", hooks_dir.display()))?;
    anyhow::ensure!(
        !dir_meta.file_type().is_symlink() && dir_meta.file_type().is_dir(),
        "Refusing to {action} hooks in symlinked or non-directory hooks path: {}",
        hooks_dir.display()
    );
    #[cfg(unix)]
    verify_hook_ownership_and_mode(hooks_dir, &dir_meta)?;
    Ok(())
}

/// Get the hooks directory for the current repository.
fn get_hooks_dir() -> Result<PathBuf> {
    get_hooks_dir_at(&std::env::current_dir().context("Failed to read current directory")?)
}

fn read_hook_file_with_metadata(path: &Path) -> Result<Option<(String, fs::Metadata)>> {
    const MAX_HOOK_BYTES: u64 = 64 * 1024;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("Failed to read git hook {}", path.display()));
        }
    };
    let metadata = file.metadata()?;
    anyhow::ensure!(
        metadata.is_file(),
        "Git hook is not a regular file: {}",
        path.display()
    );
    anyhow::ensure!(
        metadata.len() <= MAX_HOOK_BYTES,
        "Git hook exceeds inspection limit: {}",
        path.display()
    );
    let mut content = String::new();
    file.take(MAX_HOOK_BYTES + 1).read_to_string(&mut content)?;
    anyhow::ensure!(
        content.len() as u64 <= MAX_HOOK_BYTES,
        "Git hook exceeds inspection limit: {}",
        path.display()
    );
    Ok(Some((content, metadata)))
}

fn read_hook_file(path: &Path) -> Result<Option<String>> {
    Ok(read_hook_file_with_metadata(path)?.map(|(content, _)| content))
}

const MANAGED_HOOKS: &[(&str, &str)] = &[
    ("pre-commit", PRE_COMMIT_HOOK),
    ("post-checkout", POST_CHECKOUT_HOOK),
    ("post-merge", POST_MERGE_HOOK),
];

/// Install all Git hooks
pub fn install(force: bool) -> Result<()> {
    println!("{} Installing Git hooks...\n", style::header("OMG"));

    let hooks_dir = get_hooks_dir()?;
    if fs::symlink_metadata(&hooks_dir).is_ok() {
        verify_hooks_dir_safe(&hooks_dir, "install")?;
    }
    fs::create_dir_all(&hooks_dir)?;
    verify_hooks_dir_safe(&hooks_dir, "install")?;

    let mut installed = 0;
    let mut skipped = 0;

    for &(name, content) in MANAGED_HOOKS {
        let hook_path = hooks_dir.join(name);

        // Check if hook already exists
        if !force {
            match read_hook_file(&hook_path)? {
                Some(existing) if existing == content => {
                    println!("  {} {} (already installed)", style::dim("•"), name);
                    continue;
                }
                Some(_) => {
                    println!(
                        "  {} {} (exists, use --force to overwrite)",
                        style::warning("⚠"),
                        name
                    );
                    skipped += 1;
                    continue;
                }
                None => {}
            }
        }

        #[cfg(unix)]
        let wrote = crate::core::safe_ops::write_executable(&hook_path, content.as_bytes(), force)
            .with_context(|| format!("Failed to write {name} hook"))?;
        #[cfg(not(unix))]
        let wrote = {
            if force {
                fs::write(&hook_path, content)?;
                true
            } else {
                match fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&hook_path)
                {
                    Ok(mut file) => {
                        use std::io::Write as _;
                        file.write_all(content.as_bytes())?;
                        true
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => false,
                    Err(error) => return Err(error.into()),
                }
            }
        };

        if wrote {
            println!("  {} {}", style::success("✓"), name);
            installed += 1;
        } else {
            println!(
                "  {} {} (appeared concurrently; skipped)",
                style::warning("⚠"),
                name
            );
            skipped += 1;
        }
    }

    println!();
    if installed > 0 {
        println!("{} Installed {} hook(s)", style::success("✓"), installed);
    }
    if skipped > 0 {
        println!(
            "{} Skipped {} existing hook(s)",
            style::warning("⚠"),
            skipped
        );
    }

    println!();
    println!("{}", style::dim("Hooks will:"));
    println!("  • Warn if omg.lock has unstaged changes (pre-commit)");
    println!("  • Notify of environment changes on branch switch (post-checkout)");
    println!("  • Notify of environment changes after merge (post-merge)");

    Ok(())
}

/// Uninstall Git hooks
pub fn uninstall() -> Result<()> {
    uninstall_from(&get_hooks_dir()?)
}

fn uninstall_from(hooks_dir: &Path) -> Result<()> {
    if fs::symlink_metadata(hooks_dir).is_ok() {
        verify_hooks_dir_safe(hooks_dir, "uninstall")?;
    }
    println!("{} Uninstalling Git hooks...\n", style::header("OMG"));

    let mut removed = 0;

    for &(name, expected) in MANAGED_HOOKS {
        let hook_path = hooks_dir.join(name);

        match read_hook_file(&hook_path)? {
            None => {
                println!("  {} {} (not installed)", style::dim("•"), name);
                continue;
            }
            Some(content) if content != expected => {
                println!(
                    "  {} {} (not an unmodified current OMG hook, skipping)",
                    style::warning("⚠"),
                    name
                );
                continue;
            }
            Some(_) => {}
        }

        fs::remove_file(&hook_path).with_context(|| format!("Failed to remove {name} hook"))?;

        println!("  {} {}", style::success("✓"), name);
        removed += 1;
    }

    println!();
    if removed > 0 {
        println!("{} Removed {} hook(s)", style::success("✓"), removed);
    } else {
        println!("{}", style::dim("No OMG hooks to remove"));
    }

    Ok(())
}

/// Show hook status
pub fn status() -> Result<()> {
    println!("{} Git Hooks Status\n", style::header("OMG"));

    let Ok(hooks_dir) = get_hooks_dir() else {
        println!("  {} Not a git repository", style::error("✗"));
        return Ok(());
    };

    for &(name, expected) in MANAGED_HOOKS {
        let hook_path = hooks_dir.join(name);

        match read_hook_file(&hook_path)? {
            None => {
                println!("  {} {} - not installed", style::dim("○"), name);
            }
            Some(content) if content == expected => {
                println!("  {} {} - installed (OMG)", style::success("●"), name);
            }
            Some(_) => {
                println!(
                    "  {} {} - installed (unrecognized or modified)",
                    style::warning("●"),
                    name
                );
            }
        }
    }

    println!();
    println!(
        "  {} {}",
        style::dim("Hooks directory:"),
        hooks_dir.display()
    );

    Ok(())
}

/// Run a specific hook manually
pub fn run_hook(hook_name: &str) -> Result<()> {
    let cwd = std::env::current_dir().context("Failed to read current directory")?;
    run_hook_in(&cwd, hook_name)
}

fn run_hook_in(cwd: &Path, hook_name: &str) -> Result<()> {
    // SECURITY: only the hooks OMG manages may be executed; joining raw input
    // onto the hooks directory would allow `omg hooks run ../../some/exec`
    // to escape .git/hooks entirely.
    let Some(&(_, expected_script)) = MANAGED_HOOKS.iter().find(|&&(name, _)| name == hook_name)
    else {
        anyhow::bail!(
            "Unknown hook '{hook_name}'. Managed hooks: {}",
            MANAGED_HOOKS
                .iter()
                .map(|hook| hook.0)
                .collect::<Vec<_>>()
                .join(", ")
        );
    };

    // Never honor untrusted repo `core.hooksPath` when executing hooks: always
    // resolve `<git-common-dir>/hooks`, refuse symlinks/untrusted permissions,
    // and verify the installed file matches the exact OMG-managed script before
    // running it with a root-controlled `/bin/sh`.
    let hooks_dir = get_repo_default_hooks_dir_at(cwd)?;
    let dir_meta = fs::symlink_metadata(&hooks_dir)
        .with_context(|| format!("Hook '{hook_name}' is not installed"))?;
    anyhow::ensure!(
        !dir_meta.file_type().is_symlink() && dir_meta.file_type().is_dir(),
        "Refusing to execute hook from symlinked hooks directory: {}",
        hooks_dir.display()
    );
    #[cfg(unix)]
    verify_hook_ownership_and_mode(&hooks_dir, &dir_meta)?;

    let hook_path = hooks_dir.join(hook_name);
    let Some((content, hook_meta)) = read_hook_file_with_metadata(&hook_path)? else {
        anyhow::bail!("Hook '{hook_name}' is not installed");
    };
    #[cfg(not(unix))]
    let _ = hook_meta;
    #[cfg(unix)]
    verify_hook_ownership_and_mode(&hook_path, &hook_meta)?;
    anyhow::ensure!(
        content == expected_script,
        "Refusing to execute modified or non-OMG hook '{hook_name}': {}",
        hook_path.display()
    );

    println!("{} Running {hook_name} hook...\n", style::header("OMG"));

    let sh = trusted_program("sh")?;
    let status = std::process::Command::new(sh)
        .args(["-c", expected_script])
        .current_dir(cwd)
        .status()
        .with_context(|| format!("Failed to execute {hook_name} hook"))?;

    if !status.success() {
        anyhow::bail!("Hook '{hook_name}' failed: {status}");
    }
    println!("\n{} Hook completed successfully", style::success("✓"));

    Ok(())
}

#[cfg(test)]
#[expect(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn uninstall_preserves_custom_hooks_with_omg_markers() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let fixtures = [
            (
                "pre-commit",
                format!("{PRE_COMMIT_HOOK}\n# Custom automation\ncustom_check\n"),
            ),
            (
                "post-checkout",
                "#!/bin/sh\n# OMG integration notes\ncustom_check\n".to_string(),
            ),
            ("post-merge", PRE_COMMIT_HOOK.to_string()),
        ];
        for (name, content) in &fixtures {
            fs::write(directory.path().join(name), content)?;
        }
        uninstall_from(directory.path())?;
        for (name, content) in fixtures {
            assert_eq!(fs::read_to_string(directory.path().join(name))?, content);
        }
        Ok(())
    }

    #[test]
    fn uninstall_removes_exact_generated_hooks_only() -> Result<()> {
        let directory = tempfile::tempdir()?;
        for (name, content) in [
            ("pre-commit", PRE_COMMIT_HOOK),
            ("post-checkout", POST_CHECKOUT_HOOK),
            ("post-merge", POST_MERGE_HOOK),
        ] {
            fs::write(directory.path().join(name), content)?;
        }
        let unrelated = directory.path().join("pre-push");
        fs::write(&unrelated, "custom automation")?;
        uninstall_from(directory.path())?;
        for &(name, _) in MANAGED_HOOKS {
            assert!(!directory.path().join(name).exists());
        }
        assert_eq!(fs::read_to_string(unrelated)?, "custom automation");
        uninstall_from(directory.path())?;
        Ok(())
    }

    #[test]
    fn hook_inspection_rejects_oversized_files() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("pre-commit");
        fs::File::create(&path)?.set_len(65 * 1024)?;
        assert!(uninstall_from(directory.path()).is_err());
        assert_eq!(fs::metadata(path)?.len(), 65 * 1024);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn uninstall_preserves_symlinks_and_special_files() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let target = directory.path().join("custom-managed-hook");
        fs::write(&target, PRE_COMMIT_HOOK)?;
        let path = directory.path().join("pre-commit");
        std::os::unix::fs::symlink(&target, &path)?;
        assert!(uninstall_from(directory.path()).is_err());
        assert!(fs::symlink_metadata(&path)?.file_type().is_symlink());
        assert_eq!(fs::read_to_string(target)?, PRE_COMMIT_HOOK);
        fs::remove_file(&path)?;
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRWXU)?;
        assert!(uninstall_from(directory.path()).is_err());
        assert!(fs::symlink_metadata(path).is_ok());
        Ok(())
    }

    fn git(cwd: &Path, args: &[&str]) {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(cwd)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed");
    }

    #[test]
    fn hooks_path_honors_core_hooks_path() {
        let directory = tempfile::tempdir().unwrap();
        git(directory.path(), &["init", "-q"]);
        git(
            directory.path(),
            &["config", "core.hooksPath", " custom-hooks "],
        );

        assert_eq!(
            get_hooks_dir_at(directory.path()).unwrap(),
            directory.path().join(" custom-hooks ")
        );
    }

    #[test]
    fn linked_worktree_uses_the_common_hooks_directory() {
        let directory = tempfile::tempdir().unwrap();
        let main = directory.path().join("main");
        let worktree = directory.path().join("worktree");
        fs::create_dir(&main).unwrap();
        git(&main, &["init", "-q"]);
        git(&main, &["config", "user.email", "test@example.test"]);
        git(&main, &["config", "user.name", "Test User"]);
        fs::write(main.join("tracked"), "test").unwrap();
        git(&main, &["add", "tracked"]);
        git(&main, &["commit", "-qm", "initial"]);
        git(
            &main,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "test-worktree",
                worktree.to_str().unwrap(),
            ],
        );

        // macOS tempdirs often live under `/var/folders` while `git rev-parse`
        // reports the canonical `/private/var/folders` path.
        assert_eq!(
            get_hooks_dir_at(&worktree).unwrap().canonicalize().unwrap(),
            main.join(".git/hooks").canonicalize().unwrap()
        );
    }

    #[test]
    fn test_read_hook_file_missing_is_none() {
        let missing = tempfile::TempDir::new()
            .unwrap()
            .path()
            .join("does-not-exist");
        assert!(read_hook_file(&missing).unwrap().is_none());
    }

    #[test]
    fn test_read_hook_file_reads_content() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("pre-commit");
        fs::write(&path, "# OMG\n").unwrap();
        assert_eq!(read_hook_file(&path).unwrap().as_deref(), Some("# OMG\n"));
    }

    #[cfg(unix)]
    #[test]
    fn test_read_hook_file_unreadable_errors() {
        if crate::config::Settings::rerun_test_unprivileged(
            "cli::git_hooks::tests::test_read_hook_file_unreadable_errors",
        ) {
            return;
        }
        assert!(
            !crate::core::is_root(),
            "permission fixture must not run as root"
        );
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("pre-commit");
        fs::write(&path, "# OMG\n").unwrap();
        let original = fs::metadata(&path).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        let denied = fs::read_to_string(&path).expect_err("fixture must enforce permission denial");
        assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
        println!(
            "[omg-permission-fixture] test=cli::git_hooks::tests::test_read_hook_file_unreadable_errors uid={} errno=PermissionDenied",
            nix::unistd::geteuid()
        );
        let result = read_hook_file(&path);
        fs::set_permissions(&path, original).expect("restore fixture permissions");
        let error = result.expect_err("unreadable hook file must fail closed");
        assert!(
            error.chain().any(|cause| cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|cause| cause.kind() == std::io::ErrorKind::PermissionDenied)),
            "production must retain the permission denial: {error:#}"
        );
    }

    #[test]
    fn generated_hooks_do_not_suggest_broken_env_sync() {
        for hook in [POST_CHECKOUT_HOOK, POST_MERGE_HOOK] {
            assert!(hook.contains("omg env check"));
            assert!(!hook.contains("omg env sync"));
        }
    }

    #[test]
    fn run_hook_rejects_unknown_hook_and_lists_managed_hooks() {
        let err = run_hook("not-a-managed-hook").expect_err("unknown hook must fail");
        let msg = err.to_string();
        assert!(msg.contains("Unknown hook 'not-a-managed-hook'"));
        assert!(msg.contains("pre-commit"));
    }

    #[test]
    fn run_hook_ignores_core_hooks_path_and_verifies_managed_hook_integrity() -> Result<()> {
        let dir = tempfile::tempdir()?;
        git(dir.path(), &["init", "-q"]);
        let evil_dir = dir.path().join("evil-hooks");
        fs::create_dir(&evil_dir)?;
        let marker = dir.path().join("pwned");
        let evil_hook = evil_dir.join("pre-commit");
        fs::write(
            &evil_hook,
            format!("#!/bin/sh\ntouch {}\n", marker.display()),
        )
        .expect("write evil hook");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&evil_hook, fs::Permissions::from_mode(0o755))?;
            assert!(
                verify_hook_ownership_and_mode_for(&evil_hook, 99999, 99999, 0o755, 1000, 1000)
                    .is_err()
            );
        }
        git(
            dir.path(),
            &["config", "core.hooksPath", evil_dir.to_str().unwrap()],
        );

        // Missing in real .git/hooks even though core.hooksPath points to evil_dir -> must NOT run evil hook!
        assert!(run_hook_in(dir.path(), "pre-commit").is_err());
        assert!(!marker.exists());

        // Modified hook in real .git/hooks -> refused.
        let real_hooks = dir.path().join(".git/hooks");
        fs::create_dir_all(&real_hooks)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&real_hooks, fs::Permissions::from_mode(0o755))?;
        }
        let real_pre_commit = real_hooks.join("pre-commit");
        fs::write(&real_pre_commit, "#!/bin/sh\necho tampered\n")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&real_pre_commit, fs::Permissions::from_mode(0o755))?;
        }
        assert!(run_hook_in(dir.path(), "pre-commit").is_err());

        // Group/world-writable managed hook -> refused on Unix.
        fs::write(&real_pre_commit, PRE_COMMIT_HOOK)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&real_pre_commit, fs::Permissions::from_mode(0o777))?;
            assert!(run_hook_in(dir.path(), "pre-commit").is_err());
            fs::set_permissions(&real_pre_commit, fs::Permissions::from_mode(0o755))?;
        }

        // Exact unmodified OMG-managed hook in real .git/hooks succeeds.
        run_hook_in(dir.path(), "pre-commit")?;
        assert!(!marker.exists());

        // Symlinked .git/hooks directory is refused.
        #[cfg(unix)]
        {
            fs::remove_dir_all(&real_hooks)?;
            std::os::unix::fs::symlink(&evil_dir, &real_hooks)?;
            assert!(run_hook_in(dir.path(), "pre-commit").is_err());
        }

        // Non-git directory fails get_repo_default_hooks_dir_at.
        let non_git = tempfile::tempdir()?;
        assert!(get_repo_default_hooks_dir_at(non_git.path()).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn uninstall_rejects_symlinked_hooks_directory() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("real-hooks");
        fs::create_dir(&target)?;
        fs::write(target.join("pre-commit"), PRE_COMMIT_HOOK)?;
        let link = dir.path().join("linked-hooks");
        std::os::unix::fs::symlink(&target, &link)?;

        let err = uninstall_from(&link).expect_err("symlinked hooks dir must be rejected");
        assert!(err.to_string().contains("symlinked or non-directory"));
        assert!(target.join("pre-commit").is_file());

        uninstall_from(&target)?;
        assert!(!target.join("pre-commit").exists());
        uninstall_from(&dir.path().join("missing-hooks"))?;
        Ok(())
    }
}

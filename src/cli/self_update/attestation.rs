//! Sigstore build-provenance attestation verification for release archives.

use std::env;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use owo_colors::OwoColorize;
use semver::Version;

use crate::cli::style;

/// Repository used to verify Sigstore build-provenance attestations.
const ATTESTATION_REPO: &str = "omg-cli/omg";
pub(super) const ATTESTATION_TIMEOUT: Duration = Duration::from_mins(1);
const MAX_ATTESTATION_STDERR_BYTES: usize = 4096;

/// Explicit opt-in that downgrades the provenance gate from fail-closed to
/// warning-only.
///
/// By default `omg self-update` refuses to install when Sigstore provenance
/// cannot be verified (typically because the GitHub CLI is not installed).
/// Setting this variable to `1`, `true`, or `yes` accepts an unverified
/// update deliberately; any other value (including unset) keeps the gate
/// closed.
pub(super) const ALLOW_UNVERIFIED_PROVENANCE_ENV: &str =
    "OMG_SELF_UPDATE_ALLOW_UNVERIFIED_PROVENANCE";

/// Absolute system locations where the GitHub CLI is conventionally
/// installed.
///
/// The attestation gate trusts whatever binary `gh` resolves to, so it must
/// never be resolved through PATH: a project-controlled directory earlier in
/// PATH could ship an impostor `gh` whose only job is to approve a tampered
/// archive. Only well-known absolute install locations are consulted.
#[cfg(unix)]
pub(super) const GH_CANDIDATES: &[&str] = &[
    "/usr/bin/gh",
    "/usr/local/bin/gh",
    "/opt/homebrew/bin/gh",
    "/snap/bin/gh",
];

#[cfg(not(unix))]
pub(super) const GH_CANDIDATES: &[&str] = &[];

pub(super) fn attestation_repository(tag: &str) -> Result<&'static str> {
    let version = Version::parse(tag.strip_prefix('v').context("Invalid release tag")?)?;
    // The namespace changed after v0.1.221. Do not fall back to another signer
    // after verification fails: each release has exactly one expected identity.
    Ok(
        if (version.major, version.minor, version.patch) <= (0, 1, 221) {
            "PyRo1121/omg"
        } else {
            ATTESTATION_REPO
        },
    )
}

/// Resolve the attestation helper by absolute path only.
///
/// Returns `None` when no attestation-capable tool is installed, which maps
/// to the existing fail-closed "no `gh`" provenance outcome.
pub(super) fn locate_gh(candidates: &[&str]) -> Option<PathBuf> {
    candidates
        .iter()
        .find_map(|path| trusted_attestation_helper(Path::new(path)))
}

/// Whether `path` sits under a Linux system-managed binary prefix where the
/// attestation helper and its ancestors must be owned by root (`uid == 0`).
///
/// On macOS, Homebrew installs `/opt/homebrew/bin/gh` under the local admin
/// user rather than root, so caller-owned helpers remain permitted there and
/// for non-system test fixtures.
#[cfg(unix)]
fn requires_root_ownership(path: &Path) -> bool {
    cfg!(target_os = "linux")
        && ["/usr/bin", "/usr/local/bin", "/snap/bin"]
            .iter()
            .any(|prefix| path.starts_with(prefix))
}

#[cfg(unix)]
fn is_trusted_helper_owner(require_root: bool, entry_uid: u32, caller_uid: u32) -> bool {
    if require_root {
        entry_uid == 0
    } else {
        entry_uid == 0 || entry_uid == caller_uid
    }
}

pub(super) fn trusted_attestation_helper(path: &Path) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = nix::unistd::geteuid().as_raw();
        let require_root = requires_root_ownership(path);
        let trusted_namespace = |path: &Path, must_be_root: bool| {
            path.is_absolute()
                && path.ancestors().all(|entry| {
                    let Ok(metadata) = std::fs::symlink_metadata(entry) else {
                        return false;
                    };
                    let trusted_owner =
                        is_trusted_helper_owner(must_be_root, metadata.uid(), owner);
                    // A root-owned sticky directory protects each owned child
                    // from replacement by other users (e.g. /tmp).
                    let sticky_root_directory =
                        metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o1000 != 0;
                    trusted_owner
                        && (metadata.file_type().is_symlink()
                            || metadata.mode() & 0o022 == 0
                            || sticky_root_directory)
                })
        };
        // Validate the original name too: an attacker-owned symlink to a
        // root-owned program such as `true` is not an attestation verifier.
        if !trusted_namespace(path, require_root) {
            return None;
        }
        let resolved = std::fs::canonicalize(path).ok()?;
        let metadata = std::fs::metadata(&resolved).ok()?;
        let resolved_require_root = require_root || requires_root_ownership(&resolved);
        // Execute the vetted launcher rather than its canonical target: Snap
        // aliases dispatch based on argv[0].
        (metadata.is_file()
            && metadata.mode() & 0o111 != 0
            && trusted_namespace(&resolved, resolved_require_root))
        .then_some(path.to_path_buf())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Verify the Sigstore build-provenance attestation of `archive_path` using
/// the GitHub CLI (`gh attestation verify`).
///
/// Returns `Ok(true)` when the attestation verified, `Ok(false)` when no
/// attestation-capable tool (`gh`) is installed locally, and an error when an
/// attestation tool IS present but rejects the archive (fail closed).
#[cfg(test)]
pub(super) async fn verify_attestation(archive_path: &Path, tag: &str) -> Result<bool> {
    verify_attestation_with_candidates(archive_path, tag, GH_CANDIDATES, ATTESTATION_TIMEOUT).await
}

fn build_attestation_command(
    gh: &Path,
    isolated_config: &Path,
    archive_path: &Path,
    repository: &str,
    tag: &str,
    signer_workflow: &str,
) -> tokio::process::Command {
    use std::process::Stdio;

    let mut command = tokio::process::Command::new(gh);
    command
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("GH_CONFIG_DIR", isolated_config)
        .env("HOME", isolated_config);
    // Forward only GitHub API auth tokens. Never forward proxy/CA overrides
    // (HTTPS_PROXY, HTTP_PROXY, ALL_PROXY, SSL_CERT_FILE, SSL_CERT_DIR) or
    // GH_HOST/extensions, so an untrusted environment cannot MITM or redirect
    // Sigstore provenance verification.
    for var in ["GH_TOKEN", "GITHUB_TOKEN"] {
        if let Some(value) = std::env::var_os(var) {
            command.env(var, value);
        }
    }
    #[cfg(test)]
    if let Some(marker) = std::env::var_os("OMG_ATTESTATION_TEST_MARKER") {
        command.env("OMG_ATTESTATION_TEST_MARKER", marker);
    }
    command
        .args(["attestation", "verify"])
        .arg(archive_path)
        .args([
            "-R",
            repository,
            "--source-ref",
            &format!("refs/tags/{tag}"),
            "--signer-workflow",
            signer_workflow,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    command.process_group(0);
    command
}

async fn read_bounded_stderr(mut stderr: tokio::process::ChildStderr) -> Vec<u8> {
    use tokio::io::AsyncReadExt as _;

    let mut captured = Vec::new();
    let mut buf = [0u8; 1024];
    while let Ok(read) = stderr.read(&mut buf).await {
        if read == 0 {
            break;
        }
        let remaining = MAX_ATTESTATION_STDERR_BYTES.saturating_sub(captured.len());
        if remaining > 0 {
            captured.extend_from_slice(&buf[..read.min(remaining)]);
        }
    }
    captured
}

#[cfg(test)]
pub(super) async fn verify_attestation_with_candidates(
    archive_path: &Path,
    tag: &str,
    candidates: &[&str],
    deadline: Duration,
) -> Result<bool> {
    let staging_base = super::attestation_staging_base(crate::core::privilege::is_root());
    verify_attestation_in(archive_path, tag, candidates, deadline, &staging_base).await
}

pub(super) async fn verify_attestation_in(
    archive_path: &Path,
    tag: &str,
    candidates: &[&str],
    deadline: Duration,
    staging_base: &Path,
) -> Result<bool> {
    let repository = attestation_repository(tag)?;
    let signer_workflow = format!("{repository}/.github/workflows/release.yml");
    let Some(gh) = locate_gh(candidates) else {
        return Ok(false);
    };
    let isolated_config = tempfile::Builder::new()
        .prefix("omg-gh-attestation-")
        .tempdir_in(staging_base)
        .context("Failed to create isolated GitHub CLI config directory")?;
    let mut command = build_attestation_command(
        &gh,
        isolated_config.path(),
        archive_path,
        repository,
        tag,
        &signer_workflow,
    );
    let mut child = command
        .spawn()
        .context("Failed to execute GitHub CLI attestation check")?;
    #[cfg(unix)]
    let child_group = child.id();
    let stderr = child
        .stderr
        .take()
        .context("Missing GitHub CLI attestation stderr")?;

    let Ok((status, stderr_bytes)) = tokio::time::timeout(deadline, async {
        tokio::join!(child.wait(), read_bounded_stderr(stderr))
    })
    .await
    else {
        let timeout = || format!("GitHub CLI attestation check timed out after {deadline:?}");
        #[cfg(unix)]
        if let Some(group) = child_group {
            let _ = super::install::kill_probe_group(group);
        }
        tokio::time::timeout(Duration::from_secs(2), child.kill())
            .await
            .context("Timed out waiting for the attestation verifier to exit")
            .and_then(|result| result.context("Failed to stop the attestation verifier"))
            .with_context(timeout)?;
        anyhow::bail!(timeout());
    };
    let status = status.context("Failed to collect GitHub CLI attestation result")?;

    if status.success() {
        if crate::cli::modern_ui::output_mode() != crate::cli::modern_ui::OutputMode::Quiet {
            println!(
                "  {} build provenance verified",
                style::maybe_color("🔒", |t| t.green().to_string())
            );
        }
        Ok(true)
    } else {
        let details = style::sanitize_terminal_text(&String::from_utf8_lossy(&stderr_bytes));
        let details = details.trim();
        let detail_suffix = if details.is_empty() {
            String::new()
        } else {
            format!("\n  gh stderr: {details}")
        };
        Err(anyhow::anyhow!(
            "Sigstore attestation verification FAILED for {} ({status}). \
             This may indicate supply-chain tampering, a network/GitHub API error, or an \
             outdated/unauthenticated `gh` CLI.{detail_suffix}\n\
             Run manually to inspect:\n  gh attestation verify {} -R {repository}",
            archive_path.display(),
            archive_path.display(),
        ))
    }
}

/// Decide what to do when Sigstore provenance could not be verified.
///
/// Fails closed by default: the update is refused with instructions for
/// verifying the artifact manually. The only way past the gate is the
/// explicit `OMG_SELF_UPDATE_ALLOW_UNVERIFIED_PROVENANCE` opt-in, which
/// downgrades the refusal to a loud warning.
pub(super) fn decide_unverified_provenance(allow_unverified: bool) -> Result<()> {
    if allow_unverified {
        eprintln!(
            "  {} PROVENANCE NOT VERIFIED: continuing because \
             {ALLOW_UNVERIFIED_PROVENANCE_ENV} is set",
            style::maybe_color("⚠", |t| t.yellow().to_string())
        );
        return Ok(());
    }
    anyhow::bail!(
        "Refusing to install: Sigstore build provenance could not be verified \
         because no attestation tool (the GitHub CLI, `gh`) is installed. \
         The checksum gate alone cannot detect a compromised release origin \
         that rewrites binaries and sidecars together.\n\
         \nVerify the artifact manually, then retry:\n\
         \x20 1. Install the GitHub CLI (https://cli.github.com)\n\
         \x20 2. Re-run `omg self-update`, or verify by hand:\n\
         \x20    gh attestation verify <archive.tar.gz> -R {ATTESTATION_REPO}\n\
         \nTo accept an unverified update deliberately, re-run with:\n\
         \x20 {ALLOW_UNVERIFIED_PROVENANCE_ENV}=1 omg self-update"
    )
}

/// Evaluate the opt-in escape hatch from the environment only. `--force`
/// no longer bypasses provenance: it governs version and downgrade policy,
/// never trust.
pub(super) fn refuse_unverified_provenance() -> Result<()> {
    let raw = env::var(ALLOW_UNVERIFIED_PROVENANCE_ENV).ok();
    decide_unverified_provenance(parse_allow_unverified(raw.as_deref()))
}

/// Parse the escape-hatch environment variable.
///
/// Only `1`, `true`, and `yes` (case-sensitive, matching common CI idiom)
/// count as explicit opt-in; unset, empty, misspelled, or falsy values all
/// keep the gate closed.
pub(super) fn parse_allow_unverified(value: Option<&str>) -> bool {
    matches!(value, Some("1" | "true" | "yes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[serial_test::serial]
    fn attestation_command_strips_proxy_and_ca_overrides() {
        temp_env::with_vars(
            [
                ("GH_TOKEN", Some("test-token")),
                ("HTTPS_PROXY", Some("http://attacker.invalid:8080")),
                ("HTTP_PROXY", Some("http://attacker.invalid:8080")),
                ("ALL_PROXY", Some("socks5://attacker.invalid:1080")),
                ("SSL_CERT_FILE", Some("/tmp/attacker-ca.pem")),
                ("SSL_CERT_DIR", Some("/tmp/attacker-certs")),
                ("GH_HOST", Some("attacker.invalid")),
            ],
            || {
                let command = build_attestation_command(
                    Path::new("/usr/bin/gh"),
                    Path::new("/tmp/isolated"),
                    Path::new("/tmp/archive.tar.gz"),
                    ATTESTATION_REPO,
                    "v0.2.0",
                    "omg-cli/omg/.github/workflows/release.yml",
                );
                let envs: std::collections::HashMap<String, Option<String>> = command
                    .as_std()
                    .get_envs()
                    .map(|(k, v)| {
                        (
                            k.to_string_lossy().into_owned(),
                            v.map(|val| val.to_string_lossy().into_owned()),
                        )
                    })
                    .collect();
                assert_eq!(
                    envs.get("GH_TOKEN").and_then(Option::as_deref),
                    Some("test-token")
                );
                for blocked in [
                    "HTTPS_PROXY",
                    "HTTP_PROXY",
                    "ALL_PROXY",
                    "SSL_CERT_FILE",
                    "SSL_CERT_DIR",
                    "GH_HOST",
                ] {
                    assert!(
                        !envs.contains_key(blocked),
                        "{blocked} must not be forwarded to gh attestation verify"
                    );
                }
            },
        );
    }

    #[cfg(unix)]
    #[test]
    fn linux_system_gh_paths_require_root_ownership() {
        for path in ["/usr/bin/gh", "/usr/local/bin/gh", "/snap/bin/gh"] {
            assert_eq!(
                requires_root_ownership(Path::new(path)),
                cfg!(target_os = "linux"),
                "{path}"
            );
        }
        assert!(!requires_root_ownership(Path::new("/opt/homebrew/bin/gh")));
        assert!(!requires_root_ownership(Path::new("/tmp/test/gh")));

        // Root-required paths reject non-root owner even when matching caller UID.
        assert!(is_trusted_helper_owner(true, 0, 1000));
        assert!(!is_trusted_helper_owner(true, 1000, 1000));
        // Non-root-required paths (macOS Homebrew, test fixtures) allow root or caller.
        assert!(is_trusted_helper_owner(false, 0, 1000));
        assert!(is_trusted_helper_owner(false, 1000, 1000));
        assert!(!is_trusted_helper_owner(false, 65534, 1000));
    }

    #[test]
    #[serial_test::serial]
    fn refuse_unverified_provenance_honors_env_opt_in() {
        temp_env::with_var(ALLOW_UNVERIFIED_PROVENANCE_ENV, None::<&str>, || {
            assert!(refuse_unverified_provenance().is_err());
        });
        temp_env::with_var(ALLOW_UNVERIFIED_PROVENANCE_ENV, Some("1"), || {
            refuse_unverified_provenance().expect("explicit opt-in allows unverified provenance");
        });
    }

    #[cfg(unix)]
    #[tokio::test]
    #[serial_test::serial]
    async fn verify_attestation_succeeds_in_quiet_and_normal_modes() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let archive = dir.path().join("archive.tar.gz");
        std::fs::write(&archive, b"archive").expect("write archive");
        let fake_gh = dir.path().join("gh");
        std::fs::write(&fake_gh, b"#!/bin/sh\nexit 0\n").expect("write fake gh");
        std::fs::set_permissions(&fake_gh, std::fs::Permissions::from_mode(0o755))
            .expect("chmod fake gh");
        let gh_path = fake_gh.to_str().expect("utf8 path");

        crate::cli::modern_ui::configure_output(0, true);
        assert!(
            verify_attestation_in(
                &archive,
                "v0.2.0",
                &[gh_path],
                Duration::from_secs(5),
                dir.path(),
            )
            .await
            .expect("quiet attestation verify")
        );

        crate::cli::modern_ui::configure_output(0, false);
        assert!(
            verify_attestation_in(
                &archive,
                "v0.2.0",
                &[gh_path],
                Duration::from_secs(5),
                dir.path(),
            )
            .await
            .expect("normal attestation verify")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn verify_attestation_surfaces_bounded_sanitized_stderr_and_exit_status() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let archive = dir.path().join("archive.tar.gz");
        std::fs::write(&archive, b"archive").expect("write archive");
        let fake_gh = dir.path().join("gh");
        std::fs::write(
            &fake_gh,
            b"#!/bin/sh\nprintf 'API rate limit exceeded\\033[31m\\n' >&2\nprintf '%5000s' x >&2\nexit 2\n",
        )
        .expect("write fake gh");
        std::fs::set_permissions(&fake_gh, std::fs::Permissions::from_mode(0o755))
            .expect("chmod fake gh");
        let gh_path = fake_gh.to_str().expect("utf8 path");

        let err = verify_attestation_in(
            &archive,
            "v0.2.0",
            &[gh_path],
            Duration::from_secs(5),
            dir.path(),
        )
        .await
        .expect_err("non-zero gh exit must fail");
        let message = err.to_string();
        assert!(message.contains("Sigstore attestation verification FAILED"));
        assert!(message.contains("exit status: 2"));
        assert!(message.contains("gh stderr: API rate limit exceeded"));
        assert!(!message.contains('\x1b'));
        assert!(message.len() < MAX_ATTESTATION_STDERR_BYTES + 1024);
    }

    #[cfg(unix)]
    #[tokio::test]
    #[serial_test::serial]
    async fn verify_attestation_places_isolated_config_in_staging_base() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let staging_base = dir.path().join("trusted-staging");
        std::fs::create_dir(&staging_base).expect("create staging base");
        assert_ne!(staging_base, std::env::temp_dir());

        let archive = dir.path().join("archive.tar.gz");
        std::fs::write(&archive, b"archive").expect("write archive");
        let marker = dir.path().join("captured-config-env");
        let fake_gh = dir.path().join("gh");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n%s\\n' \"$GH_CONFIG_DIR\" \"$HOME\" > '{}'\nexit 0\n",
            marker.display()
        );
        std::fs::write(&fake_gh, script).expect("write fake gh");
        std::fs::set_permissions(&fake_gh, std::fs::Permissions::from_mode(0o755))
            .expect("chmod fake gh");
        let gh_path = fake_gh.to_str().expect("utf8 gh path");

        assert!(
            verify_attestation_in(
                &archive,
                "v0.2.0",
                &[gh_path],
                Duration::from_secs(5),
                &staging_base,
            )
            .await
            .expect("attestation verify succeeds")
        );

        let captured = std::fs::read_to_string(&marker).expect("read captured env");
        let mut lines = captured.lines();
        let gh_config_dir = lines.next().expect("GH_CONFIG_DIR line");
        let home_dir = lines.next().expect("HOME line");
        assert_eq!(gh_config_dir, home_dir);
        assert!(lines.next().is_none());

        let config_path = Path::new(gh_config_dir);
        assert_eq!(
            config_path.parent(),
            Some(staging_base.as_path()),
            "isolated GH config dir must be created inside staging_base, got {gh_config_dir}"
        );
        assert!(
            config_path
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|name| name.starts_with("omg-gh-attestation-")),
            "isolated GH config dir must use omg-gh-attestation- prefix, got {gh_config_dir}"
        );
        assert!(
            !config_path.exists(),
            "isolated GH config dir must be cleaned up after verification"
        );

        let missing_staging = dir.path().join("missing-staging");
        let err = verify_attestation_in(
            &archive,
            "v0.2.0",
            &[gh_path],
            Duration::from_secs(5),
            &missing_staging,
        )
        .await
        .expect_err("nonexistent staging base must fail");
        assert!(
            err.to_string()
                .contains("Failed to create isolated GitHub CLI config directory")
        );

        assert!(
            verify_attestation_with_candidates(
                &archive,
                "v0.2.0",
                &[gh_path],
                Duration::from_secs(5),
            )
            .await
            .expect("wrapper attestation verify succeeds")
        );
        let wrapper_captured = std::fs::read_to_string(&marker).expect("read wrapper env");
        let wrapper_dir = wrapper_captured
            .lines()
            .next()
            .expect("wrapper GH_CONFIG_DIR line");
        let expected_default_base =
            super::super::attestation_staging_base(crate::core::privilege::is_root());
        assert_eq!(
            Path::new(wrapper_dir).parent(),
            Some(expected_default_base.as_path()),
            "wrapper must place isolated GH config dir inside attestation_staging_base, got {wrapper_dir}"
        );
    }
}

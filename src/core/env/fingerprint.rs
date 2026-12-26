//! Environment fingerprinting and drift detection
//!
//! Captures the state of all managed runtimes and system packages
//! to detect environment drift and ensure reproducibility.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use tokio::task;

use crate::runtimes::{SUPPORTED_RUNTIMES, probe_version, tool_registry::REGISTRY_TOOLS};

/// Represents the captured state of the environment
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone)]
pub struct EnvironmentState {
    /// Lockfile schema version. Written on save; `load` rejects files written
    /// by a NEWER schema instead of guessing at unknown fields.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Runtime versions (`runtime_name` -> version)
    pub runtimes: BTreeMap<String, String>,
    /// Explicitly installed system packages
    pub packages: Vec<String>,
    /// Timestamp of capture
    pub timestamp: i64,
    /// SHA256 hash of the state (runtimes + packages)
    pub hash: String,
}

fn default_schema_version() -> u32 {
    EnvironmentState::SCHEMA_VERSION
}

impl EnvironmentState {
    /// Current lockfile schema version.
    pub const SCHEMA_VERSION: u32 = 1;

    /// Capture the current environment state
    pub async fn capture() -> Result<Self> {
        // One bounded filesystem pass covers the same registered names as the
        // runtime CLI. A hand-maintained subset silently misses drift.
        let runtimes = task::spawn_blocking(|| {
            SUPPORTED_RUNTIMES
                .iter()
                .copied()
                .chain(REGISTRY_TOOLS.iter().map(|tool| tool.name))
                .filter_map(|runtime| {
                    probe_version(runtime)
                        .map(|version| (runtime.to_owned(), version.trim().to_owned()))
                })
                .collect::<BTreeMap<_, _>>()
        })
        .await
        .context("Failed to probe managed runtime versions")?;

        let packages = explicit_packages_for_fingerprint().await?;

        let timestamp = jiff::Timestamp::now().as_second();

        let mut state = Self {
            schema_version: Self::SCHEMA_VERSION,
            runtimes,
            packages,
            timestamp,
            hash: String::new(),
        };

        state.hash = state.normalize_and_hash();

        Ok(state)
    }

    /// Calculate SHA256 hash of the state
    #[must_use]
    pub fn calculate_hash(&self) -> String {
        let runtimes: BTreeMap<&str, &str> = self
            .runtimes
            .iter()
            .map(|(k, v)| (k.trim(), v.trim()))
            .collect();
        let mut packages: Vec<&str> = self
            .packages
            .iter()
            .map(|pkg| pkg.trim())
            .filter(|pkg| !pkg.is_empty())
            .collect();
        packages.sort_unstable();
        packages.dedup();
        hash_normalized(runtimes, packages)
    }

    fn normalize_and_hash(&mut self) -> String {
        if self
            .runtimes
            .iter()
            .any(|(k, v)| k.len() != k.trim().len() || v.len() != v.trim().len())
        {
            self.runtimes = self
                .runtimes
                .iter()
                .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
                .collect();
        }
        self.packages.retain_mut(|pkg| {
            if pkg.len() != pkg.trim().len() {
                *pkg = pkg.trim().to_owned();
            }
            !pkg.is_empty()
        });
        self.packages.sort_unstable();
        self.packages.dedup();

        hash_normalized(
            self.runtimes.iter().map(|(k, v)| (k.as_str(), v.as_str())),
            self.packages.iter().map(String::as_str),
        )
    }

    /// Save state to omg.lock file
    pub fn save<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        let mut normalized = self.clone();
        normalized.schema_version = Self::SCHEMA_VERSION;
        normalized.hash = normalized.normalize_and_hash();
        let content = toml::to_string_pretty(&normalized)?;
        write_lockfile(path.as_ref(), content.as_bytes())
    }

    /// Load and verify state from an omg.lock file.
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path = path.as_ref();
        let content = read_lockfile(path)?;
        Self::parse_lockfile(&content)
            .map_err(|error| anyhow::anyhow!("Invalid lockfile {}: {error}", path.display()))
    }

    /// Parse and verify lockfile content before it is persisted.
    pub fn parse_lockfile(content: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct SchemaHeader {
            schema_version: Option<i64>,
        }

        let mut state: Self = match toml::from_str(content) {
            Ok(state) => state,
            Err(parse_error) => {
                // Reject files written by a newer schema with an actionable
                // message when future fields/removals prevent deserialization.
                if let Ok(SchemaHeader {
                    schema_version: Some(file_version),
                }) = toml::from_str::<SchemaHeader>(content)
                    && file_version > i64::from(Self::SCHEMA_VERSION)
                {
                    anyhow::bail!(
                        "Lockfile was written by a newer omg (schema version {file_version}). \
                         Upgrade omg to read it."
                    );
                }
                return Err(parse_error).context("Failed to parse lockfile");
            }
        };
        if state.schema_version > Self::SCHEMA_VERSION {
            anyhow::bail!(
                "Lockfile was written by a newer omg (schema version {}). \
                 Upgrade omg to read it.",
                state.schema_version
            );
        }
        // Corruption check, not authentication: the hash is recomputed from
        // the same content, so anyone who can write the file can forge it.
        // Trust comes from the transport (gist ownership, file ownership),
        // never from this comparison.
        let calculated_hash = state.normalize_and_hash();
        if state.hash != calculated_hash {
            anyhow::bail!("Lockfile integrity check failed: stored hash does not match contents");
        }
        Ok(state)
    }
}

fn hash_normalized<'a>(
    runtimes: impl IntoIterator<Item = (&'a str, &'a str)>,
    packages: impl IntoIterator<Item = &'a str>,
) -> String {
    let mut hasher = Sha256::new();
    for (key, value) in runtimes {
        hasher.update(key.as_bytes());
        hasher.update(b":");
        hasher.update(value.as_bytes());
        hasher.update(b";");
    }

    for pkg in packages {
        hasher.update(pkg.as_bytes());
        hasher.update(b";");
    }

    hex::encode(hasher.finalize())
}

#[allow(
    clippy::unused_async,
    reason = "backend builds await a blocking package probe while backend-free builds fail directly"
)]
async fn explicit_packages_for_fingerprint() -> Result<Vec<String>> {
    #[cfg(feature = "fedora")]
    if matches!(
        crate::core::env::distro::detect_distro(),
        crate::core::env::distro::Distro::Fedora
    ) {
        // Keep fingerprinting aligned with status/list-explicit. DNF owns
        // installation reasons; RPM's installed set alone cannot recover them.
        return crate::package_managers::get_package_manager()?
            .list_explicit()
            .await;
    }

    #[cfg(any(feature = "arch", feature = "debian", feature = "debian-pure"))]
    {
        tokio::task::spawn_blocking(crate::package_managers::list_explicit_fast)
            .await
            .context("Explicit package probe task failed")?
    }

    #[cfg(not(any(feature = "arch", feature = "debian", feature = "debian-pure")))]
    fingerprint_requires_backend()
}

#[cfg(any(
    not(any(feature = "arch", feature = "debian", feature = "debian-pure")),
    test
))]
fn fingerprint_requires_backend() -> Result<Vec<String>> {
    anyhow::bail!(
        "Environment fingerprinting is not available without an Arch, Debian, or Fedora package backend"
    )
}

pub(crate) fn read_lockfile(path: &Path) -> Result<String> {
    super::files::read_utf8(path, "lockfile", super::files::Symlinks::Refuse)
}

fn write_lockfile(path: &Path, content: &[u8]) -> Result<()> {
    super::files::ensure_size(content.len() as u64, "lockfile", path)?;
    crate::core::safe_ops::atomic_write_file_sync_private(path, content)
        .with_context(|| format!("Failed to write lockfile {}", path.display()))
}

/// Drift analysis result
#[derive(Debug)]
pub struct DriftReport {
    pub has_drift: bool,
    pub missing_runtimes: Vec<String>,
    pub different_runtimes: Vec<(String, String, String)>, // (name, expected, actual)
    pub extra_runtimes: Vec<String>,
    pub missing_packages: Vec<String>,
    pub extra_packages: Vec<String>,
}

impl DriftReport {
    /// Compare two states and generate a drift report
    #[must_use]
    pub fn compare(expected: &EnvironmentState, actual: &EnvironmentState) -> Self {
        let mut report = Self {
            has_drift: false,
            missing_runtimes: Vec::new(),
            different_runtimes: Vec::new(),
            extra_runtimes: Vec::new(),
            missing_packages: Vec::new(),
            extra_packages: Vec::new(),
        };

        // Check runtimes
        for (name, ver) in &expected.runtimes {
            if let Some(actual_ver) = actual.runtimes.get(name) {
                if ver != actual_ver {
                    report
                        .different_runtimes
                        .push((name.clone(), ver.clone(), actual_ver.clone()));
                    report.has_drift = true;
                }
            } else {
                report.missing_runtimes.push(name.clone());
                report.has_drift = true;
            }
        }

        for name in actual.runtimes.keys() {
            if !expected.runtimes.contains_key(name) {
                report.extra_runtimes.push(name.clone());
                report.has_drift = true;
            }
        }

        // Check packages
        let actual_packages: std::collections::HashSet<&str> =
            actual.packages.iter().map(String::as_str).collect();
        for pkg in &expected.packages {
            if !actual_packages.contains(pkg.as_str()) {
                report.missing_packages.push(pkg.clone());
                report.has_drift = true;
            }
        }

        let expected_packages: std::collections::HashSet<&str> =
            expected.packages.iter().map(String::as_str).collect();
        for pkg in &actual.packages {
            if !expected_packages.contains(pkg.as_str()) {
                report.extra_packages.push(pkg.clone());
                report.has_drift = true;
            }
        }

        report
    }

    /// Render the drift report as terminal-safe lines.
    ///
    /// Lockfile fields (and package-manager metadata) are remote/user input;
    /// every dynamic string is stripped of terminal control sequences before
    /// display so a hostile lockfile cannot inject OSC/CSI output.
    #[must_use]
    pub fn render_lines(&self) -> Vec<String> {
        let clean = |text: &str| crate::cli::style::sanitize_terminal_text(text);
        let mut lines = Vec::new();
        if !self.has_drift {
            lines.push(format!(
                "{} No drift detected. Environment matches lockfile.",
                crate::cli::style::positive("✓")
            ));
            return lines;
        }

        lines.push(format!(
            "{} Environment drift detected!\n",
            crate::cli::style::caution("⚠")
        ));

        if !self.missing_runtimes.is_empty() {
            lines.push(crate::cli::style::negative("Missing Runtimes:"));
            for r in &self.missing_runtimes {
                lines.push(format!("  - {}", clean(r)));
            }
        }

        if !self.different_runtimes.is_empty() {
            lines.push(crate::cli::style::caution("Version Mismatches:"));
            for (name, expected, actual) in &self.different_runtimes {
                lines.push(format!(
                    "  ~ {} (expected: {}, actual: {})",
                    clean(name),
                    crate::cli::style::positive(&clean(expected)),
                    crate::cli::style::negative(&clean(actual))
                ));
            }
        }

        if !self.extra_runtimes.is_empty() {
            lines.push(crate::cli::style::informative(
                "Extra Runtimes (not in lockfile):",
            ));
            for r in &self.extra_runtimes {
                lines.push(format!("  + {}", clean(r)));
            }
        }

        if !self.missing_packages.is_empty() {
            lines.push(String::new());
            lines.push(crate::cli::style::negative("Missing Packages:"));
            for p in &self.missing_packages {
                lines.push(format!("  - {}", clean(p)));
            }
        }

        if !self.extra_packages.is_empty() {
            lines.push(String::new());
            lines.push(crate::cli::style::informative(
                "Extra Packages (not in lockfile):",
            ));
            for p in &self.extra_packages {
                lines.push(format!("  + {}", clean(p)));
            }
        }
        lines
    }

    /// Print the drift report.
    pub fn print(&self) {
        for line in self.render_lines() {
            println!("{line}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drift_report_never_renders_terminal_control_sequences() {
        let hostile = "\u{1b}]52;c;pwned\u{7}pkg\u{1b}[31mred".to_string();
        let report = DriftReport {
            has_drift: true,
            missing_runtimes: vec![hostile.clone()],
            different_runtimes: vec![(hostile.clone(), hostile.clone(), hostile.clone())],
            extra_runtimes: vec![hostile.clone()],
            missing_packages: vec![hostile.clone()],
            extra_packages: vec![hostile],
        };

        let rendered = report.render_lines().join("\n");
        assert!(!rendered.contains('\u{1b}'), "ESC must be stripped");
        assert!(!rendered.contains('\u{7}'), "BEL must be stripped");
        assert!(rendered.contains("pkg"), "legible text must survive");
        assert_eq!(
            DriftReport {
                has_drift: false,
                ..report
            }
            .render_lines()
            .join("\n"),
            crate::cli::style::positive("✓") + " No drift detected. Environment matches lockfile."
        );
    }

    #[test]
    fn lockfile_runtime_keys_are_serialized_in_order() {
        let mut state = EnvironmentState {
            schema_version: EnvironmentState::SCHEMA_VERSION,
            runtimes: std::collections::BTreeMap::from([
                ("zsh".to_string(), "1".to_string()),
                ("bash".to_string(), "2".to_string()),
            ]),
            packages: Vec::new(),
            timestamp: 0,
            hash: String::new(),
        };
        state.hash = state.calculate_hash();

        let serialized = toml::to_string_pretty(&state).expect("serialize lockfile");
        assert!(serialized.find("bash =").unwrap() < serialized.find("zsh =").unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn save_creates_owner_only_lockfile() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::TempDir::new().expect("temp dir");
        let path = directory.path().join("omg.lock");
        let state = EnvironmentState {
            schema_version: EnvironmentState::SCHEMA_VERSION,
            runtimes: BTreeMap::new(),
            packages: vec!["foo".to_string()],
            timestamp: 0,
            hash: "abc".to_string(),
        };

        state.save(&path).expect("save lockfile");

        let mode = std::fs::metadata(&path)
            .expect("lockfile metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "lockfile must not be group or world accessible, got {mode:o}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn load_rejects_symlinked_lockfiles() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::TempDir::new().expect("temp dir");
        let target = directory.path().join("target.lock");
        let link = directory.path().join("omg.lock");
        let state = EnvironmentState {
            schema_version: EnvironmentState::SCHEMA_VERSION,
            runtimes: BTreeMap::new(),
            packages: vec!["curl".to_string()],
            timestamp: 0,
            hash: String::new(),
        };
        state.save(&target).expect("save target lockfile");
        symlink(&target, &link).expect("create lockfile symlink");

        let error = EnvironmentState::load(&link).expect_err("symlinked lockfile must be rejected");
        assert!(
            error.to_string().contains("regular file"),
            "error must name the rejected file type: {error}"
        );
    }

    #[test]
    fn load_rejects_lockfiles_from_newer_schema_versions() {
        let directory = tempfile::TempDir::new().expect("temp dir");
        let path = directory.path().join("omg.lock");

        // A file written by a hypothetical future omg with schema_version 99
        // must be rejected with an actionable message, not deserialized by
        // best-effort field matching.
        let newer_schema =
            "schema_version = 99\nruntimes = {}\npackages = []\ntimestamp = 0\nhash = 'x'\n";
        std::fs::write(&path, newer_schema).expect("write future lockfile");

        let error = EnvironmentState::load(&path).expect_err("future schema must be rejected");
        assert!(
            error.to_string().contains("newer omg"),
            "error must explain the version mismatch: {error}"
        );

        // Even when a future schema removes or renames required fields, the
        // version mismatch error must still be surfaced.
        let incompatible_future = "schema_version = 99\nfuture_field = true\n";
        let error = EnvironmentState::parse_lockfile(incompatible_future)
            .expect_err("incompatible future schema must be rejected");
        assert!(
            error.to_string().contains("newer omg"),
            "error must explain the version mismatch: {error}"
        );
    }

    #[test]
    fn save_recomputes_hash_from_normalized_contents() {
        let directory = tempfile::TempDir::new().expect("temp dir");
        let path = directory.path().join("omg.lock");
        let state = EnvironmentState {
            schema_version: EnvironmentState::SCHEMA_VERSION,
            runtimes: BTreeMap::from([
                (" node".into(), "18".into()),
                ("node".into(), " 22 ".into()),
            ]),
            packages: vec!["zlib".into(), "curl".into(), " curl ".into(), " ".into()],
            timestamp: 0,
            hash: "stale".to_string(),
        };

        state.save(&path).expect("save lockfile");
        let loaded = EnvironmentState::load(&path).expect("load verified lockfile");

        assert_ne!(loaded.hash, "stale");
        assert_eq!(loaded.hash, state.calculate_hash());
        assert_eq!(loaded.packages, ["curl", "zlib"]);
        assert_eq!(loaded.hash, loaded.calculate_hash());
        assert_eq!(loaded.runtimes["node"], "22");
    }

    #[test]
    fn load_rejects_contents_that_do_not_match_stored_hash() {
        let directory = tempfile::TempDir::new().expect("temp dir");
        let path = directory.path().join("omg.lock");
        let mut state = EnvironmentState {
            schema_version: EnvironmentState::SCHEMA_VERSION,
            runtimes: BTreeMap::new(),
            packages: vec!["curl".to_string()],
            timestamp: 0,
            hash: String::new(),
        };
        state.hash = state.calculate_hash();
        state.packages.push("tampered".to_string());
        std::fs::write(
            &path,
            toml::to_string_pretty(&state).expect("serialize state"),
        )
        .expect("write tampered lockfile");

        let error = EnvironmentState::load(&path)
            .expect_err("tampered lockfile must fail its integrity check");

        assert!(error.to_string().contains("integrity check failed"));
    }

    #[test]
    fn fingerprint_without_backend_is_an_error() {
        let error = fingerprint_requires_backend()
            .expect_err("env capture with no backend must not invent an empty package list");
        assert!(
            error
                .to_string()
                .contains("not available without an Arch, Debian, or Fedora package backend"),
            "got: {error}"
        );
    }

    #[cfg(all(
        unix,
        not(any(
            feature = "arch",
            feature = "debian",
            feature = "debian-pure",
            feature = "fedora"
        ))
    ))]
    #[test]
    fn capture_without_backend_is_an_error() {
        const NAME: &str = "core::env::fingerprint::tests::capture_without_backend_is_an_error";
        if crate::config::Settings::rerun_test_unprivileged(NAME) {
            return;
        }
        println!(
            "[fingerprint-fixture-identity] euid={} groups={:?}",
            nix::unistd::geteuid().as_raw(),
            rustix::process::getgroups().expect("read fixture supplementary groups")
        );
        if crate::core::testing::run_isolated_test(NAME) {
            return;
        }
        assert!(
            !crate::core::is_root(),
            "capture fixture must use an ordinary user"
        );
        let directory = tempfile::tempdir_in("/var/tmp").expect("private runtime fixture");
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", None::<&std::ffi::OsStr>),
                ("OMG_TEST_DISTRO", None),
                ("OMG_DATA_DIR", Some(directory.path().as_os_str())),
            ],
            || {
                let error = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("create isolated test runtime")
                    .block_on(EnvironmentState::capture())
                    .expect_err("backendless capture must not invent an empty package list");
                assert_eq!(
                    error.to_string(),
                    "Environment fingerprinting is not available without an Arch, Debian, or Fedora package backend"
                );
            },
        );
    }
}

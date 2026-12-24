//! OMG Settings and Configuration

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::core::paths;

/// Set by `omg install --review` / `omg update --review` for this process.
static CLI_REVIEW_PKGBUILD: AtomicBool = AtomicBool::new(false);

/// Maximum config file size (1MB) to prevent `DoS` via large configs
const MAX_CONFIG_SIZE: u64 = 1024 * 1024;

/// Maximum metadata cache TTL (7 days in seconds)
const MAX_CACHE_TTL_SECS: u64 = 7 * 24 * 60 * 60;

/// Maximum concurrent AUR builds: the `omg config set` CLI rejects values
/// outside `1..=MAX_BUILD_CONCURRENCY`, and every consumer clamps
/// (`build_concurrency()` floors at 1, parallel builds clamp 1..=8).
pub(crate) const MAX_BUILD_CONCURRENCY: usize = 8;

/// Reject concurrency outside `1..=MAX_BUILD_CONCURRENCY`.
///
/// # Errors
/// Returns an error when `value` is zero or above the maximum, so a
/// poisoned config fails closed instead of exhausting resources.
pub(crate) fn validate_build_concurrency(value: usize) -> Result<()> {
    if value == 0 {
        anyhow::bail!("aur.build_concurrency must be at least 1");
    }
    if value > MAX_BUILD_CONCURRENCY {
        anyhow::bail!(
            "aur.build_concurrency exceeds maximum of {MAX_BUILD_CONCURRENCY}. \
             Use a value between 1 and {MAX_BUILD_CONCURRENCY}."
        );
    }
    Ok(())
}

/// Reject MAKEFLAGS containing anything outside the allowlist.
///
/// The allowlist already excludes every shell metacharacter, so no
/// separate denylist is needed.
///
/// # Errors
/// Returns an error naming the allowed characters when `value` contains
/// anything else, so a poisoned config fails closed instead of reaching
/// a build command.
pub(crate) fn validate_makeflags(value: &str) -> Result<()> {
    let is_safe = value.chars().all(|c| {
        c.is_ascii_alphanumeric() || c == '-' || c == '=' || c == ' ' || c == ',' || c == '.'
    });
    if !is_safe {
        anyhow::bail!(
            "Invalid MAKEFLAGS: only alphanumeric, '-', '=', space, comma, and '.' \
             are allowed (e.g. '-j8'). Shell metacharacters such as '$()' are rejected."
        );
    }
    Ok(())
}

/// Convert a serialized TOML value into its editable counterpart for
/// comment-preserving config merges.
fn edit_item(value: toml::Value) -> toml_edit::Item {
    match value {
        toml::Value::Table(table) => {
            let mut edit = toml_edit::Table::new();
            for (key, value) in table {
                edit.insert(&key, toml_edit::Item::Value(edit_value(value)));
            }
            toml_edit::Item::Table(edit)
        }
        value => toml_edit::Item::Value(edit_value(value)),
    }
}

fn edit_value(value: toml::Value) -> toml_edit::Value {
    match value {
        toml::Value::String(text) => toml_edit::Value::from(text),
        toml::Value::Integer(number) => toml_edit::Value::from(number),
        toml::Value::Float(number) => toml_edit::Value::from(number),
        toml::Value::Boolean(flag) => toml_edit::Value::from(flag),
        toml::Value::Datetime(stamp) => stamp
            .to_string()
            .parse::<toml_edit::Datetime>()
            .map_or_else(
                |_| toml_edit::Value::from(stamp.to_string()),
                toml_edit::Value::from,
            ),
        toml::Value::Array(items) => items
            .into_iter()
            .map(edit_value)
            .collect::<toml_edit::Value>(),
        toml::Value::Table(table) => {
            let mut inline = toml_edit::InlineTable::new();
            for (key, value) in table {
                inline.insert(&key, edit_value(value));
            }
            toml_edit::Value::InlineTable(inline)
        }
    }
}

fn canonicalize_deepest_ancestor(path: &Path, field_name: &str) -> Result<PathBuf> {
    let mut tail = Vec::new();
    let mut current = path;
    loop {
        match std::fs::symlink_metadata(current) {
            Ok(_) => {
                let resolved = current.canonicalize().with_context(|| {
                    format!(
                        "Config error: {field_name} cannot resolve ancestor {} (dangling symlink or unreadable path)",
                        current.display()
                    )
                })?;
                let mut rebuilt = resolved;
                for component in tail.into_iter().rev() {
                    rebuilt.push(component);
                }
                return Ok(rebuilt);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let (Some(file_name), Some(parent)) = (current.file_name(), current.parent())
                else {
                    return Ok(path.to_path_buf());
                };
                tail.push(file_name.to_os_string());
                current = parent;
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "Config error: failed to inspect {field_name} ancestor {}",
                        current.display()
                    )
                });
            }
        }
    }
}

/// Validate a path doesn't contain path traversal sequences or symlink escapes.
fn validate_config_path(path: &Path, field_name: &str) -> Result<()> {
    let path_str = path.to_string_lossy();

    if path
        .components()
        .any(|component| component == Component::ParentDir)
    {
        anyhow::bail!("Config error: {field_name} contains a parent-directory component");
    }

    if path_str.contains('\0') {
        anyhow::bail!("Config error: {field_name} contains null byte");
    }

    if path.is_absolute() {
        let home = dirs::home_dir();
        let temp = std::env::temp_dir();
        let allowed_roots: Vec<PathBuf> = home
            .into_iter()
            .chain([
                temp.clone(),
                PathBuf::from("/var/cache"),
                PathBuf::from("/var/tmp"),
            ])
            .collect();
        let matches_allowed = |candidate: &Path| {
            allowed_roots.iter().any(|root| {
                candidate.starts_with(root)
                    || root
                        .canonicalize()
                        .is_ok_and(|canonical_root| candidate.starts_with(canonical_root))
            })
        };

        if !matches_allowed(path) {
            anyhow::bail!(
                "Config error: {field_name} absolute path must be under the current home directory, {}, /var/cache, or /var/tmp",
                temp.display()
            );
        }

        let resolved = canonicalize_deepest_ancestor(path, field_name)?;
        if !matches_allowed(&resolved) {
            anyhow::bail!(
                "Config error: {field_name} resolves outside the current home directory, {}, /var/cache, or /var/tmp",
                temp.display()
            );
        }

        // Shared-writable build dirs let another local user plant files the
        // build later trusts. Sticky dirs (like /tmp) still allow planting,
        // so say so loudly instead of failing closed on common setups.
        #[cfg(unix)]
        if let Ok(meta) = std::fs::metadata(path) {
            use std::os::unix::fs::MetadataExt as _;
            if meta.mode() & 0o022 != 0 {
                eprintln!(
                    "Warning: {field_name} '{}' is group/world-writable; another local user could plant build inputs there.",
                    crate::cli::style::sanitize_terminal_text(&path.display().to_string())
                );
            }
        }
    }

    Ok(())
}

/// OMG configuration settings
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// OMG data directory, resolved from the current environment at load time.
    #[serde(skip, default = "paths::data_dir")]
    pub data_dir: PathBuf,

    /// Daemon socket path, resolved from the current environment at load time.
    #[serde(skip, default = "paths::socket_path")]
    pub socket_path: PathBuf,

    /// Whether telemetry is enabled
    pub telemetry_enabled: bool,

    /// AUR build configuration
    pub aur: AurBuildSettings,
}

/// AUR build configuration
#[expect(clippy::struct_excessive_bools)] // Configuration struct: booleans map to user-facing toggle options
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AurBuildSettings {
    /// Admission and build requirements for AUR code.
    pub security_profile: AurSecurityProfile,
    /// Build method for AUR packages
    pub build_method: AurBuildMethod,
    /// Maximum concurrent AUR builds
    pub build_concurrency: usize,
    /// Require interactive PKGBUILD review before building.
    /// On by default; disable with `aur.review_pkgbuild = false` (CI only).
    pub review_pkgbuild: bool,
    /// Use stricter makepkg flags (cleanbuild/verifysource)
    pub secure_makepkg: bool,
    /// Allow native builds without sandboxing
    pub allow_unsafe_builds: bool,
    /// Explicitly expose host networking to sandboxed build code.
    pub allow_network: bool,
    /// Use AUR metadata archive for bulk update checks
    pub use_metadata_archive: bool,
    /// Metadata archive cache TTL (seconds)
    pub metadata_cache_ttl_secs: u64,
    /// Custom MAKEFLAGS (overrides auto -jN)
    pub makeflags: Option<String>,
    /// Legacy destination, accepted for compatibility but ignored.
    pub pkgdest: Option<PathBuf>,
    /// Legacy destination, accepted for compatibility but ignored.
    pub srcdest: Option<PathBuf>,
    /// Legacy cache request. Persistent artifact reuse is disabled.
    pub cache_builds: bool,
    /// Enable ccache integration
    pub enable_ccache: bool,
    /// Optional ccache directory
    pub ccache_dir: Option<PathBuf>,
    /// Enable sccache integration
    pub enable_sccache: bool,
    /// Optional sccache directory
    pub sccache_dir: Option<PathBuf>,
}

/// AUR build method options
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AurBuildMethod {
    Bubblewrap,
    Chroot,
    Native,
}

/// Stronger admission is explicit and cannot silently fall back to host builds.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AurSecurityProfile {
    #[default]
    Standard,
    Hardened,
}

impl AurSecurityProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Hardened => "hardened",
        }
    }
}

impl std::str::FromStr for AurSecurityProfile {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "standard" => Ok(Self::Standard),
            "hardened" => Ok(Self::Hardened),
            _ => anyhow::bail!("Unknown AUR security profile '{value}'; use standard or hardened"),
        }
    }
}

impl AurBuildSettings {
    pub(crate) fn validate_security_profile(&self) -> Result<()> {
        if self.security_profile == AurSecurityProfile::Hardened {
            anyhow::ensure!(
                matches!(self.build_method, AurBuildMethod::Bubblewrap)
                    && self.review_pkgbuild
                    && self.secure_makepkg
                    && !self.allow_network
                    && !self.allow_unsafe_builds,
                "aur.security_profile = hardened requires build_method = bubblewrap, review_pkgbuild = true, secure_makepkg = true, allow_network = false and allow_unsafe_builds = false"
            );
        }
        Ok(())
    }
}

impl Default for Settings {
    fn default() -> Self {
        let data_dir = paths::data_dir();

        // Socket in XDG_RUNTIME_DIR or /tmp
        let socket_path = paths::socket_path();

        Self {
            data_dir,
            socket_path,
            telemetry_enabled: false,
            aur: AurBuildSettings::default(),
        }
    }
}

impl Default for AurBuildSettings {
    fn default() -> Self {
        Self {
            security_profile: AurSecurityProfile::Standard,
            build_method: AurBuildMethod::Bubblewrap,
            build_concurrency: 1,
            review_pkgbuild: true,
            secure_makepkg: true,
            allow_unsafe_builds: false,
            allow_network: false,
            use_metadata_archive: true,
            metadata_cache_ttl_secs: 300,
            makeflags: None,
            pkgdest: None,
            srcdest: None,
            cache_builds: false,
            enable_ccache: false,
            ccache_dir: None,
            enable_sccache: false,
            sccache_dir: None,
        }
    }
}

impl Settings {
    /// Reject unknown top-level and `aur`-table keys before deserialization.
    ///
    /// Serde would otherwise silently ignore typos, fabricating a working-looking
    /// config from misspelled settings.
    fn validate_known_keys(content: &str) -> Result<()> {
        let table: toml::Table = toml::from_str(content).context("Config is not valid TOML")?;
        crate::core::security::policy::validate_legacy_security_config(
            &table,
            std::path::Path::new("config.toml"),
        )?;

        // Legacy sections written by older omg releases. They carry no
        // settings the current schema consumes; recognize them so existing
        // installs keep working, but tell the user they are ignored. Populated
        // security controls were rejected above and never reach this fallback.
        const LEGACY_KEYS: [&str; 8] = [
            "cache",
            "general",
            "security",
            "data_dir",
            "socket_path",
            "shims_enabled",
            "default_shell",
            "auto_update",
        ];

        let mut unknown = Vec::new();
        for key in table.keys() {
            if Self::TOP_LEVEL_KEYS.contains(&key.as_str()) {
                continue;
            }
            if LEGACY_KEYS.contains(&key.as_str()) {
                // Settings::load runs many times per invocation (telemetry
                // gates, completions, ...); warn once per process so a daily
                // command is not spammed with the same notice. This stays a
                // warn (not debug): RUST_LOG=warn must surface it, per the
                // tracing-diagnostics contract test.
                use std::sync::atomic::{AtomicBool, Ordering};
                static WARNED: AtomicBool = AtomicBool::new(false);
                if !WARNED.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        key = key.as_str(),
                        "config section '{key}' is deprecated and ignored by this omg version"
                    );
                }
                continue;
            }
            unknown.push(key.clone());
        }
        if let Some(aur) = table.get("aur").and_then(|value| value.as_table()) {
            for key in aur.keys() {
                if !Self::AUR_KEYS.contains(&key.as_str()) {
                    unknown.push(format!("aur.{key}"));
                }
            }
        }

        if unknown.is_empty() {
            return Ok(());
        }
        anyhow::bail!(
            "unknown configuration keys: {}. Allowed top-level keys: {}; allowed 'aur' keys: {}",
            unknown.join(", "),
            Self::TOP_LEVEL_KEYS.join(", "),
            Self::AUR_KEYS.join(", ")
        )
    }

    /// Opt into PKGBUILD review for this invocation (`--review`).
    pub fn enable_cli_review_pkgbuild() {
        CLI_REVIEW_PKGBUILD.store(true, Ordering::SeqCst);
    }

    /// Run an explicitly selected fixture as an ordinary user when the test
    /// container is root. Keep other root-specific contracts at their real UID.
    #[cfg(test)]
    pub(crate) fn rerun_test_unprivileged(test_name: &str) -> bool {
        #[cfg(unix)]
        {
            use sha2::{Digest, Sha256};
            use std::io::Read;
            use std::os::unix::fs::PermissionsExt;
            use std::os::unix::process::CommandExt;

            fn executable_digest(path: &std::path::Path) -> String {
                let mut file = std::fs::File::open(path).expect("open test executable");
                let mut digest = Sha256::new();
                let mut buffer = [0u8; 8192];
                loop {
                    let count = file.read(&mut buffer).expect("hash test executable");
                    if count == 0 {
                        break;
                    }
                    digest.update(&buffer[..count]);
                }
                format!("{:x}", digest.finalize())
            }

            if !crate::core::is_root() {
                let directly_launched =
                    std::env::var("OMG_TEST_FIXTURE_PARENT_PID").is_ok_and(|parent| {
                        parent
                            .parse::<i32>()
                            .is_ok_and(|pid| nix::unistd::getppid().as_raw() == pid)
                    });
                if directly_launched {
                    assert_ne!(
                        nix::unistd::getuid().as_raw(),
                        0,
                        "fixture process must not be root"
                    );
                    println!(
                        "[omg-unprivileged-fixture-child] test={test_name} uid={} executable_sha256={}",
                        nix::unistd::getuid().as_raw(),
                        executable_digest(&std::env::current_exe().expect("child test executable"))
                    );
                }
                return false;
            }
            let account = nix::unistd::User::from_name("nobody")
                .expect("look up unprivileged fixture account")
                .expect("root test containers must provide nobody");
            assert_ne!(account.uid.as_raw(), 0, "fixture account must not be root");
            // Copy outside potentially root-only checkout ancestors. The parent
            // keeps ownership so the child cannot replace its test executable.
            let fixture = tempfile::TempDir::new_in("/var/tmp").expect("test executable directory");
            std::fs::set_permissions(fixture.path(), std::fs::Permissions::from_mode(0o755))
                .expect("allow fixture account to traverse executable directory");
            let home = tempfile::TempDir::new_in(fixture.path()).expect("fixture home directory");
            nix::unistd::chown(home.path(), Some(account.uid), Some(account.gid))
                .expect("give the fixture account its own home");
            let executable = fixture.path().join("unprivileged-test");
            std::fs::copy(
                std::env::current_exe().expect("test executable"),
                &executable,
            )
            .expect("copy test executable");
            std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755))
                .expect("allow fixture account to execute tests");
            let digest = executable_digest(&executable);
            println!(
                "[omg-unprivileged-fixture] test={test_name} parent_uid=0 executable_sha256={digest}"
            );
            let output = std::process::Command::new(&executable)
                .args([
                    "--exact",
                    test_name,
                    "--include-ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .current_dir(fixture.path())
                .env("TMPDIR", "/var/tmp")
                .env("HOME", home.path())
                .env_remove("XDG_CONFIG_HOME")
                .env_remove("XDG_CACHE_HOME")
                .env_remove("XDG_DATA_HOME")
                .env_remove("XDG_STATE_HOME")
                .env_remove("OMG_CONFIG_DIR")
                .env_remove("OMG_CACHE_DIR")
                .env_remove("OMG_DATA_DIR")
                .env(
                    "OMG_TEST_FIXTURE_PARENT_PID",
                    std::process::id().to_string(),
                )
                .uid(account.uid.as_raw())
                .gid(account.gid.as_raw())
                .output()
                .expect("execute unprivileged fixture");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let expected_proof = format!(
                "[omg-unprivileged-fixture-child] test={test_name} uid={} executable_sha256={digest}",
                account.uid.as_raw()
            );
            let proofs: Vec<&str> = stdout
                .lines()
                .filter_map(|line| {
                    line.find("[omg-unprivileged-fixture-child]")
                        .map(|start| &line[start..])
                })
                .collect();
            assert!(
                output.status.success()
                    && stdout.contains("1 passed; 0 failed; 0 ignored;")
                    && proofs == [expected_proof.as_str()],
                "unprivileged {test_name} failed or did not run: {}\n{stdout}\n{stderr}",
                output.status
            );
            print!("{stdout}");
            eprint!("{stderr}");
            true
        }
        #[cfg(not(unix))]
        {
            let _ = test_name;
            false
        }
    }

    #[cfg(test)]
    fn reset_cli_review_pkgbuild() {
        CLI_REVIEW_PKGBUILD.store(false, Ordering::SeqCst);
    }

    pub(crate) fn read_config_file(config_path: &Path) -> Result<Option<String>> {
        use std::io::Read;

        #[cfg(not(unix))]
        match std::fs::symlink_metadata(config_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                anyhow::bail!("Config must not be a symlink: {}", config_path.display());
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("Failed to stat config: {}", config_path.display()));
            }
        }

        // Security: open without following symlinks (catching dangling symlinks
        // too via ELOOP) and without blocking on FIFOs so TOCTOU swaps cannot
        // bypass validation.
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC);
        }

        let file = match options.open(config_path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            #[cfg(unix)]
            Err(error) if error.raw_os_error() == Some(nix::libc::ELOOP) => {
                anyhow::bail!("Config must not be a symlink: {}", config_path.display());
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("Failed to stat config: {}", config_path.display()));
            }
        };

        let metadata = file
            .metadata()
            .with_context(|| format!("Failed to stat config: {}", config_path.display()))?;
        if !metadata.file_type().is_file() {
            anyhow::bail!("Config must be a regular file: {}", config_path.display());
        }

        // Security: bound read to MAX_CONFIG_SIZE + 1 so both statically
        // oversized files and files that grow during read fail closed.
        let mut bytes = Vec::new();
        file.take(MAX_CONFIG_SIZE + 1)
            .read_to_end(&mut bytes)
            .with_context(|| format!("Failed to read config: {}", config_path.display()))?;
        if (bytes.len() as u64) > MAX_CONFIG_SIZE {
            anyhow::bail!(
                "Config file too large: {} bytes (max {} bytes)",
                metadata.len().max(bytes.len() as u64),
                MAX_CONFIG_SIZE
            );
        }

        let content = String::from_utf8(bytes)
            .with_context(|| format!("Failed to read config: {}", config_path.display()))?;
        Ok(Some(content))
    }

    pub fn load() -> Result<Self> {
        let config_path = Self::config_path()?;

        if let Some(content) = Self::read_config_file(&config_path)? {
            Self::validate_known_keys(&content).with_context(|| {
                format!(
                    "Invalid config: {} (unknown keys are rejected to catch typos)",
                    config_path.display()
                )
            })?;
            let settings: Self = toml::from_str(&content)
                .with_context(|| format!("Failed to parse config: {}", config_path.display()))?;

            settings.validate()?;
            Ok(settings.with_runtime_overrides())
        } else {
            if let Some(dir) = std::env::var_os("OMG_CONFIG_DIR").filter(|v| !v.is_empty()) {
                tracing::warn!(
                    "OMG_CONFIG_DIR {} is set but {} is missing; using defaults",
                    PathBuf::from(&dir).display(),
                    config_path.display()
                );
            }
            Ok(Self::default().with_runtime_overrides())
        }
    }

    fn with_runtime_overrides(mut self) -> Self {
        if CLI_REVIEW_PKGBUILD.load(Ordering::SeqCst) {
            self.aur.review_pkgbuild = true;
        }
        self
    }

    fn validate(&self) -> Result<()> {
        // Security: Validate all path fields to prevent path traversal
        self.validate_paths()?;

        // Security: Validate TTL bounds
        if self.aur.metadata_cache_ttl_secs > MAX_CACHE_TTL_SECS {
            anyhow::bail!(
                "aur.metadata_cache_ttl_secs too large: {} (max {} = 7 days)",
                self.aur.metadata_cache_ttl_secs,
                MAX_CACHE_TTL_SECS
            );
        }
        // Security: the `omg config set` CLI validates MAKEFLAGS, but
        // the file itself is a trust boundary (shared dotfiles,
        // OMG_CONFIG_DIR). Enforce the same allowlist here so
        // direct-TOML edits cannot smuggle shell metacharacters into
        // build commands.
        // Note: build_concurrency is deliberately NOT range-checked
        // here. The pinned contract
        // (tests/coverage_1.rs
        // `build_concurrency_clamps_configured_zero_to_one`) requires
        // that a configured 0 loads and clamps to 1 at the consumer,
        // and every consumer already bounds the value
        // (`build_concurrency()` floors at 1, update checks clamp
        // 4..=16, parallel builds clamp 1..=8). Rejecting here would
        // hard-fail every command on out-of-range files for no gain.
        if let Some(makeflags) = &self.aur.makeflags {
            validate_makeflags(makeflags)?;
        }

        self.aur.validate_security_profile()
    }

    /// Validate all path fields to prevent path traversal attacks
    fn validate_paths(&self) -> Result<()> {
        if let Some(ref path) = self.aur.pkgdest {
            validate_config_path(path, "aur.pkgdest")?;
        }
        if let Some(ref path) = self.aur.srcdest {
            validate_config_path(path, "aur.srcdest")?;
        }
        if let Some(ref path) = self.aur.ccache_dir {
            validate_config_path(path, "aur.ccache_dir")?;
        }
        if let Some(ref path) = self.aur.sccache_dir {
            validate_config_path(path, "aur.sccache_dir")?;
        }
        Ok(())
    }

    /// Hold this lease across the complete read-modify-save operation.
    pub(crate) fn write_lock() -> Result<std::fs::File> {
        let path = Self::config_path()?.with_extension("lock");
        Self::write_lock_at(&path)
    }

    fn write_lock_at(path: &Path) -> Result<std::fs::File> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).context("Failed to create config directory")?;
        }
        #[cfg(not(unix))]
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                anyhow::bail!(
                    "Configuration lock must not be a symlink: {}",
                    path.display()
                );
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("Failed to stat configuration lock: {}", path.display())
                });
            }
        }
        let mut options = std::fs::OpenOptions::new();
        options.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600).custom_flags(nix::libc::O_NOFOLLOW);
        }
        let lock = options
            .open(path)
            .context("Failed to open configuration lock")?;
        anyhow::ensure!(
            lock.metadata()
                .context("Failed to stat configuration lock")?
                .file_type()
                .is_file(),
            "Configuration lock must be a regular file: {}",
            path.display()
        );
        match lock.try_lock() {
            Ok(()) => Ok(lock),
            Err(std::fs::TryLockError::WouldBlock) => {
                anyhow::bail!("Another configuration mutation is running; retry when it finishes")
            }
            Err(std::fs::TryLockError::Error(error)) => {
                Err(error).context("Failed to acquire configuration lock")
            }
        }
    }

    /// Save a complete settings value, replacing all managed values rather than patching a field.
    pub fn save(&self) -> Result<()> {
        let config_path = Self::config_path()?;
        self.save_to(&config_path)
    }

    fn save_to(&self, config_path: &Path) -> Result<()> {
        self.validate()?;

        if let Some(parent) = config_path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create config dir: {}", parent.display()))?;
        }

        // Merge into the existing document instead of reserializing: a full
        // rewrite destroys user comments and unknown keys. Only managed
        // tables are touched; everything else keeps its text verbatim.
        let content = match Self::read_config_file(config_path)? {
            Some(existing) => {
                let mut document =
                    existing
                        .parse::<toml_edit::DocumentMut>()
                        .with_context(|| {
                            format!("Failed to parse config: {}", config_path.display())
                        })?;
                self.merge_settings(&mut document)?;
                document.to_string()
            }
            None => toml::to_string_pretty(self).context("Failed to serialize config")?,
        };
        if (content.len() as u64) > MAX_CONFIG_SIZE {
            anyhow::bail!(
                "Serialized config file too large: {} bytes (max {} bytes)",
                content.len(),
                MAX_CONFIG_SIZE
            );
        }
        crate::core::safe_ops::atomic_write_file_sync(config_path, content)
            .with_context(|| format!("Failed to write config: {}", config_path.display()))
    }

    /// Known keys per managed table. A key present here but absent from the
    /// serialized update is a cleared `Option` and is removed; any other
    /// absent key is the user's own and is preserved.
    const TOP_LEVEL_KEYS: &[&str] = &["telemetry_enabled", "aur"];
    const AUR_KEYS: &[&str] = &[
        "security_profile",
        "build_method",
        "build_concurrency",
        "review_pkgbuild",
        "secure_makepkg",
        "allow_unsafe_builds",
        "allow_network",
        "use_metadata_archive",
        "metadata_cache_ttl_secs",
        "makeflags",
        "pkgdest",
        "srcdest",
        "cache_builds",
        "enable_ccache",
        "ccache_dir",
        "enable_sccache",
        "sccache_dir",
    ];

    fn merge_settings(&self, document: &mut toml_edit::DocumentMut) -> Result<()> {
        let table = toml::Value::try_from(self).context("Failed to serialize config")?;
        let toml::Value::Table(map) = table else {
            anyhow::bail!("Settings did not serialize to a TOML table");
        };
        Self::merge_table(document.as_table_mut(), map, Self::TOP_LEVEL_KEYS);
        Ok(())
    }

    /// Assign a merged value while keeping the key's existing decor
    /// (comments, whitespace). `Table::insert` replaces decor; occupied
    /// assignment keeps it.
    fn set_preserving_decor(
        document: &mut dyn toml_edit::TableLike,
        key: &str,
        mut item: toml_edit::Item,
    ) {
        match document.entry(key) {
            toml_edit::Entry::Occupied(mut entry) => {
                if let (Some(old), Some(new)) = (entry.get().as_value(), item.as_value_mut()) {
                    *new.decor_mut() = old.decor().clone();
                }
                *entry.get_mut() = item;
            }
            toml_edit::Entry::Vacant(entry) => {
                entry.insert(item);
            }
        }
    }

    fn merge_table(
        document: &mut dyn toml_edit::TableLike,
        update: toml::map::Map<String, toml::Value>,
        known: &[&str],
    ) {
        let mut seen = std::collections::HashSet::with_capacity(update.len());
        for (key, value) in update {
            seen.insert(key.clone());
            let nested = match key.as_str() {
                "aur" => Some(Self::AUR_KEYS),
                _ => None,
            };
            match (nested, value) {
                (Some(nested_known), toml::Value::Table(nested_update)) => {
                    let entry = document
                        .entry(&key)
                        .or_insert(toml_edit::Item::Table(toml_edit::Table::new()));
                    if let Some(table) = entry.as_table_like_mut() {
                        Self::merge_table(table, nested_update, nested_known);
                    } else {
                        *entry = edit_item(toml::Value::Table(nested_update));
                    }
                }
                (_, value) => {
                    Self::set_preserving_decor(document, &key, edit_item(value));
                }
            }
        }
        for key in known {
            if !seen.contains(*key) {
                document.remove(key);
            }
        }
    }

    /// Get the config file path
    pub fn config_path() -> Result<PathBuf> {
        let config_dir = paths::config_dir();

        Ok(config_dir.join("config.toml"))
    }

    /// Get the versions directory
    #[must_use]
    pub fn versions_dir(&self) -> PathBuf {
        self.data_dir.join("versions")
    }
}

#[cfg(test)]
#[path = "settings_tests.rs"]
mod tests;

#[cfg(test)]
mod coverage_tests {
    use super::*;

    #[test]
    fn canonicalize_deepest_ancestor_and_read_config_error_paths() {
        let missing_rel = Path::new("nonexistent_omg_relative_dir");
        assert_eq!(
            canonicalize_deepest_ancestor(missing_rel, "pkgdest").expect("relative fallback"),
            missing_rel
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let regular_file = dir.path().join("not_a_dir");
        std::fs::write(&regular_file, b"file").expect("write file");
        assert!(validate_config_path(&regular_file.join("child"), "pkgdest").is_err());

        // Directory is rejected as a non-regular config file.
        assert!(Settings::read_config_file(dir.path()).is_err());

        // Oversized config file (> MAX_CONFIG_SIZE) is rejected.
        let huge = dir.path().join("huge.toml");
        std::fs::write(&huge, vec![b' '; (MAX_CONFIG_SIZE + 1) as usize]).expect("write huge");
        assert!(Settings::read_config_file(&huge).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn write_lock_rejects_fifo_and_save_rejects_oversized_serialized_config() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fifo = dir.path().join("config.lock");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600))
            .expect("create fifo");
        assert!(Settings::write_lock_at(&fifo).is_err());

        // Existing valid config at MAX_CONFIG_SIZE bytes grows past limit on merge.
        let config = dir.path().join("config.toml");
        let mut comment = vec![b'#'; MAX_CONFIG_SIZE as usize];
        comment[MAX_CONFIG_SIZE as usize - 1] = b'\n';
        std::fs::write(&config, comment).expect("write near-limit config");
        assert!(Settings::default().save_to(&config).is_err());
    }
}

//! Configuration management for OMG CLI
//!
//! Handles getting, setting, validating, and displaying configuration.

use anyhow::{Context, Result};
use dialoguer::Confirm;

use crate::cli::style;
use crate::config::Settings;

/// Get a configuration value
pub fn get(key: &str) -> Result<()> {
    // SECURITY: Validate config key
    validate_key(key)?;

    let settings = Settings::load().context("Failed to load OMG settings")?;

    let value = match key {
        "data_dir" => settings.data_dir.display().to_string(),
        "socket" => settings.socket_path.display().to_string(),
        "telemetry.enabled" => settings.telemetry_enabled.to_string(),
        "aur.build_concurrency" => settings.aur.build_concurrency.to_string(),
        "aur.enable_ccache" => settings.aur.enable_ccache.to_string(),
        "aur.enable_sccache" => settings.aur.enable_sccache.to_string(),
        "aur.secure_makepkg" => settings.aur.secure_makepkg.to_string(),
        "aur.security_profile" => settings.aur.security_profile.as_str().to_owned(),
        "aur.makeflags" => settings
            .aur
            .makeflags
            .as_deref()
            .map_or_else(|| "(not set)".to_string(), str::to_string),
        _ => anyhow::bail!("Unknown config key: '{key}'"),
    };

    println!("{value}");
    Ok(())
}

/// Set a configuration value
pub fn set(key: &str, value: &str) -> Result<()> {
    // SECURITY: Validate config key and value
    validate_key(key)?;
    validate_value(value)?;

    let _write_lock = Settings::write_lock()?;
    let mut settings = Settings::load().context("Failed to load OMG settings")?;

    match key {
        "aur.security_profile" => {
            settings.aur.security_profile = value.parse()?;
        }
        "telemetry.enabled" => {
            settings.telemetry_enabled = value.parse().context("Invalid boolean value")?;
        }
        "aur.build_concurrency" => {
            let concurrency: usize = value.parse().context("Invalid number")?;
            crate::config::validate_build_concurrency(concurrency)?;
            settings.aur.build_concurrency = concurrency;
        }
        "aur.enable_ccache" => {
            settings.aur.enable_ccache = value.parse().context("Invalid boolean value")?;
        }
        "aur.enable_sccache" => {
            settings.aur.enable_sccache = value.parse().context("Invalid boolean value")?;
        }
        "aur.secure_makepkg" => {
            settings.aur.secure_makepkg = value.parse().context("Invalid boolean value")?;
        }
        "aur.makeflags" => {
            settings.aur.makeflags = if value.is_empty() {
                None
            } else {
                // Security: same rule as Settings::load enforces on the file.
                crate::config::validate_makeflags(value)?;
                Some(value.to_string())
            };
        }
        _ => {
            anyhow::bail!(
                "Unknown config key: '{key}'. \
                 Writable keys: telemetry.enabled, aur.build_concurrency, aur.enable_ccache, \
                 aur.enable_sccache, aur.secure_makepkg, aur.security_profile, aur.makeflags"
            );
        }
    }

    settings.save()?;
    if key == "telemetry.enabled" && !settings.telemetry_enabled {
        crate::core::telemetry::purge_persisted_queue()
            .context("Failed to purge queued telemetry after disabling telemetry")?;
    }
    println!(
        "{} Set {} = {}",
        style::success("✓"),
        key,
        style::sanitize_terminal_text(value)
    );
    Ok(())
}

/// List all configuration values
pub fn list() -> Result<()> {
    let settings = Settings::load().context("Failed to load OMG settings")?;

    println!("{}", style::header("OMG Configuration"));
    println!();

    // Paths (read-only)
    println!("  {}", style::dim("Paths:"));
    println!(
        "    {} = {}",
        style::info("data_dir"),
        style::sanitize_terminal_text(&settings.data_dir.display().to_string())
    );
    println!(
        "    {} = {}",
        style::info("socket"),
        style::sanitize_terminal_text(&settings.socket_path.display().to_string())
    );
    println!(
        "    {} = {}",
        style::info("config_file"),
        style::sanitize_terminal_text(&Settings::config_path()?.display().to_string())
    );

    // General settings
    println!();
    println!("  {}", style::dim("General:"));
    println!(
        "    {} = {}",
        style::info("telemetry.enabled"),
        settings.telemetry_enabled
    );
    // AUR settings
    println!();
    println!("  {}", style::dim("AUR Build:"));
    println!(
        "    {} = {}",
        style::info("aur.security_profile"),
        settings.aur.security_profile.as_str()
    );
    println!(
        "    {} = {}",
        style::info("aur.build_concurrency"),
        settings.aur.build_concurrency
    );
    println!(
        "    {} = {}",
        style::info("aur.enable_ccache"),
        settings.aur.enable_ccache
    );
    println!(
        "    {} = {}",
        style::info("aur.enable_sccache"),
        settings.aur.enable_sccache
    );
    println!(
        "    {} = {}",
        style::info("aur.secure_makepkg"),
        settings.aur.secure_makepkg
    );
    println!(
        "    {} = {}",
        style::info("aur.makeflags"),
        settings
            .aur
            .makeflags
            .as_deref()
            .map_or_else(|| "(not set)".to_string(), style::sanitize_terminal_text)
    );

    println!();
    Ok(())
}

const MAX_CONFIG_SIZE: u64 = 1024 * 1024;

/// Open the config file once without following symlinks so content and Unix
/// permission mode come from the same file descriptor.
fn read_config_with_mode(config_path: &std::path::Path) -> Result<Option<(String, Option<u32>)>> {
    use std::io::Read as _;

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

    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC);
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

    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt as _;
        Some(metadata.permissions().mode())
    };
    #[cfg(not(unix))]
    let mode = None;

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
    Ok(Some((content, mode)))
}

/// Validate configuration file
pub fn validate() -> Result<()> {
    validate_at(&Settings::config_path()?)
}

fn validate_at(config_file: &std::path::Path) -> Result<()> {
    println!("{} Validating configuration...", style::info("→"));
    println!();

    let mut issues = 0;
    let mut schema_error: Option<anyhow::Error> = None;

    let safe_config_file = style::sanitize_terminal_text(&config_file.display().to_string());
    // Open once without following symlinks so dangling symlinks, non-regular
    // files, oversized configs, and loose permissions are all checked against
    // the same file descriptor.
    let Some((content, mode)) =
        read_config_with_mode(config_file).context("Configuration validation failed")?
    else {
        println!(
            "  {} No config file found (using defaults)",
            style::dim("•")
        );
        println!("    Path: {safe_config_file}");
        println!();
        println!(
            "{} Configuration is valid (using defaults)",
            style::success("✓")
        );
        return Ok(());
    };

    println!(
        "  {} Found config file: {safe_config_file}",
        style::success("✓"),
    );

    // Check TOML syntax
    let toml_valid = match toml::from_str::<toml::Value>(&content) {
        Ok(_) => {
            println!("  {} TOML syntax is valid", style::success("✓"));
            true
        }
        Err(e) => {
            println!(
                "  {} TOML syntax error: {}",
                style::error("✗"),
                style::sanitize_terminal_text(&e.to_string())
            );
            issues += 1;
            false
        }
    };

    // Validate schema and settings only when TOML syntax succeeded; record
    // failures as validation issues so the permissions check and summary still run.
    if toml_valid {
        match Settings::parse_and_validate(&content, config_file) {
            Ok(settings) => {
                println!("  {} Configuration schema is valid", style::success("✓"));

                // Validate specific values
                if settings.aur.build_concurrency == 0 {
                    println!(
                        "  {} aur.build_concurrency should be > 0",
                        style::warning("⚠")
                    );
                    issues += 1;
                }

                if settings.aur.build_concurrency > 8 {
                    println!(
                        "  {} aur.build_concurrency is unusually high ({})",
                        style::warning("⚠"),
                        settings.aur.build_concurrency
                    );
                }
            }
            Err(e) => {
                println!(
                    "  {} Failed to load configuration: {}",
                    style::error("✗"),
                    style::sanitize_terminal_text(&format!("{e:#}"))
                );
                issues += 1;
                schema_error = Some(e);
            }
        }
    }

    // Check file permissions from the already-opened descriptor
    #[cfg(not(unix))]
    let _ = mode;
    #[cfg(unix)]
    if let Some(mode) = mode {
        if mode & 0o077 != 0 {
            let perm_str = format!("{:o}", mode & 0o777);
            println!(
                "  {} Config file has loose permissions ({perm_str})",
                style::warning("⚠")
            );
            println!("    Consider running: chmod 600 {safe_config_file}");
            issues += 1;
        } else {
            println!("  {} File permissions are secure", style::success("✓"));
        }
    }

    println!();
    if issues == 0 {
        println!("{} Configuration is valid!", style::success("✓"));
    } else {
        println!("{} Found {} issue(s)", style::warning("⚠"), issues);
        if let Some(err) = schema_error {
            return Err(err).context(format!(
                "Configuration validation failed: {issues} issue(s)"
            ));
        }
        anyhow::bail!("Configuration validation failed: {issues} issue(s)");
    }

    Ok(())
}

/// Reset configuration to defaults
pub fn reset(yes: bool) -> Result<()> {
    let config_file = Settings::config_path()?;
    let Some(original) =
        Settings::read_config_file(&config_file).context("Failed to inspect configuration file")?
    else {
        println!("{} No config file exists", style::dim("•"));
        return Ok(());
    };

    if !yes {
        let confirm = Confirm::new()
            .with_prompt("Reset configuration to defaults? This cannot be undone.")
            .default(false)
            .interact()?;

        if !confirm {
            println!("{} Cancelled", style::dim("•"));
            return Ok(());
        }
    }

    let _write_lock = Settings::write_lock()?;
    reset_if_unchanged(&config_file, &original)
}

fn reset_if_unchanged(config_file: &std::path::Path, original: &str) -> Result<()> {
    if Settings::read_config_file(config_file)?.as_deref() != Some(original) {
        anyhow::bail!("Configuration changed during reset. Review the file and retry.");
    }
    let backup_path = config_file.with_extension("toml.backup");
    // Replace the backup entry atomically; copying into an existing symlink or
    // hard link would overwrite an unrelated file. Backups remain owner-only.
    crate::core::safe_ops::atomic_write_file_sync_private(&backup_path, original)
        .context("Failed to back up configuration")?;
    println!(
        "  {} Created backup at {}",
        style::dim("•"),
        style::sanitize_terminal_text(&backup_path.display().to_string())
    );

    crate::core::safe_ops::atomic_write_file_sync_private(
        config_file,
        toml::to_string_pretty(&Settings::default())?,
    )
    .context("Failed to reset configuration")?;

    println!("{} Configuration reset to defaults", style::success("✓"));
    Ok(())
}

/// Show configuration file path
pub fn path() -> Result<()> {
    println!("{}", Settings::config_path()?.display());
    Ok(())
}

/// Validate a configuration key
fn validate_key(key: &str) -> Result<()> {
    if key
        .chars()
        .any(|c| !c.is_ascii_alphanumeric() && c != '.' && c != '_')
    {
        anyhow::bail!("Invalid configuration key: {key}");
    }
    if key.len() > 64 {
        anyhow::bail!("Configuration key too long");
    }
    Ok(())
}

/// Validate a configuration value
fn validate_value(value: &str) -> Result<()> {
    if value.len() > 1024 {
        anyhow::bail!("Configuration value too long");
    }
    Ok(())
}

#[test]
fn reset_preserves_intervening_edits_and_previous_backup() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let config = dir.path().join("config.toml");
    let backup = dir.path().join("config.toml.backup");
    std::fs::write(&config, "edited")?;
    std::fs::write(&backup, "previous")?;
    assert!(reset_if_unchanged(&config, "original").is_err());
    assert_eq!(std::fs::read_to_string(&config)?, "edited");
    std::fs::remove_file(&config)?;
    assert!(reset_if_unchanged(&config, "original").is_err());
    assert!(!config.exists());
    assert_eq!(std::fs::read_to_string(backup)?, "previous");
    Ok(())
}

#[test]
fn read_config_with_mode_handles_missing_regular_and_symlink() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let missing = dir.path().join("missing.toml");
    assert!(read_config_with_mode(&missing)?.is_none());

    let regular = dir.path().join("config.toml");
    std::fs::write(&regular, "telemetry_enabled = false\n")?;
    let (content, mode) =
        read_config_with_mode(&regular)?.expect("regular config file must be read");
    assert_eq!(content, "telemetry_enabled = false\n");
    #[cfg(unix)]
    assert!(mode.is_some());
    #[cfg(not(unix))]
    assert!(mode.is_none());

    #[cfg(unix)]
    {
        let link = dir.path().join("link.toml");
        std::os::unix::fs::symlink(&regular, &link)?;
        assert!(read_config_with_mode(&link).is_err());

        let dir_err = read_config_with_mode(dir.path())
            .expect_err("directory must be rejected as non-regular config");
        assert!(dir_err.to_string().contains("regular file"));
    }

    let oversized = dir.path().join("oversized.toml");
    let file = std::fs::File::create(&oversized)?;
    file.set_len(MAX_CONFIG_SIZE + 1)?;
    let size_err = read_config_with_mode(&oversized).expect_err("oversized config must fail");
    assert!(size_err.to_string().contains("too large"));

    Ok(())
}

#[test]
fn validate_continues_to_permissions_check_after_schema_failure() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let config_file = dir.path().join("config.toml");
    std::fs::write(&config_file, "unknown_key_for_test = true\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&config_file, std::fs::Permissions::from_mode(0o644))?;
    }

    let err = validate_at(&config_file).expect_err("invalid schema must fail validation");
    #[cfg(unix)]
    assert!(
        err.to_string().contains("2 issue(s)"),
        "expected both schema and permissions issues, got: {err:#}"
    );
    #[cfg(not(unix))]
    assert!(err.to_string().contains("1 issue(s)"));

    Ok(())
}

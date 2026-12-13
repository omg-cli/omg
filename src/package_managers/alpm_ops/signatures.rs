//! Pacman signature levels, keyring configuration, and sync database validation.

use anyhow::{Context, Result};

use super::{TransactionKind, pacman_option_path};
use crate::core::paths;

#[derive(Debug, Clone, Copy)]
pub(crate) struct SignaturePolicy {
    pub(crate) default: alpm::SigLevel,
    pub(crate) local_file: alpm::SigLevel,
    pub(crate) remote_file: alpm::SigLevel,
}

#[derive(Debug, Clone, Copy)]
struct ParsedSignatureLevel {
    level: alpm::SigLevel,
    mask: alpm::SigLevel,
}

fn set_signature_flags(parsed: &mut ParsedSignatureLevel, flags: alpm::SigLevel) {
    parsed.level.insert(flags);
    parsed.mask.insert(flags);
}

fn unset_signature_flags(parsed: &mut ParsedSignatureLevel, flags: alpm::SigLevel) {
    parsed.level.remove(flags);
    parsed.mask.insert(flags);
}

fn parse_signature_level(
    value: Option<&str>,
    initial: alpm::SigLevel,
) -> Result<ParsedSignatureLevel> {
    let mut parsed = ParsedSignatureLevel {
        level: initial,
        mask: alpm::SigLevel::NONE,
    };
    let Some(value) = value else {
        return Ok(parsed);
    };

    for original in value.split_whitespace() {
        let (package, database, directive) = if let Some(value) = original.strip_prefix("Package") {
            (true, false, value)
        } else if let Some(value) = original.strip_prefix("Database") {
            (false, true, value)
        } else {
            (true, true, original)
        };

        let package_required = alpm::SigLevel::PACKAGE;
        let package_optional = alpm::SigLevel::PACKAGE_OPTIONAL;
        let package_trust =
            alpm::SigLevel::PACKAGE_MARGINAL_OK | alpm::SigLevel::PACKAGE_UNKNOWN_OK;
        let database_required = alpm::SigLevel::DATABASE;
        let database_optional = alpm::SigLevel::DATABASE_OPTIONAL;
        let database_trust =
            alpm::SigLevel::DATABASE_MARGINAL_OK | alpm::SigLevel::DATABASE_UNKNOWN_OK;

        match directive {
            "Never" => {
                if package {
                    unset_signature_flags(&mut parsed, package_required);
                }
                if database {
                    unset_signature_flags(&mut parsed, database_required);
                }
            }
            "Optional" => {
                if package {
                    set_signature_flags(&mut parsed, package_required | package_optional);
                }
                if database {
                    set_signature_flags(&mut parsed, database_required | database_optional);
                }
            }
            "Required" => {
                if package {
                    set_signature_flags(&mut parsed, package_required);
                    unset_signature_flags(&mut parsed, package_optional);
                }
                if database {
                    set_signature_flags(&mut parsed, database_required);
                    unset_signature_flags(&mut parsed, database_optional);
                }
            }
            "TrustedOnly" => {
                if package {
                    unset_signature_flags(&mut parsed, package_trust);
                }
                if database {
                    unset_signature_flags(&mut parsed, database_trust);
                }
            }
            "TrustAll" => {
                if package {
                    set_signature_flags(&mut parsed, package_trust);
                }
                if database {
                    set_signature_flags(&mut parsed, database_trust);
                }
            }
            _ => anyhow::bail!("Invalid pacman SigLevel directive '{original}'"),
        }
        parsed.level.remove(alpm::SigLevel::USE_DEFAULT);
    }
    Ok(parsed)
}

fn merge_signature_level(
    base: alpm::SigLevel,
    override_level: ParsedSignatureLevel,
) -> alpm::SigLevel {
    if override_level.mask.is_empty() {
        if override_level.level.contains(alpm::SigLevel::USE_DEFAULT) {
            base
        } else {
            override_level.level
        }
    } else {
        (override_level.level & override_level.mask) | (base & !override_level.mask)
    }
}

pub(crate) fn signature_policy(
    config: &crate::core::pacman_conf::PacmanConfig,
) -> Result<SignaturePolicy> {
    let default = parse_signature_level(
        config.sig_level.as_deref(),
        alpm::SigLevel::PACKAGE | alpm::SigLevel::DATABASE,
    )?
    .level;
    let local_file = merge_signature_level(
        default,
        parse_signature_level(
            config.local_file_sig_level.as_deref(),
            alpm::SigLevel::USE_DEFAULT,
        )?,
    );
    let remote_file = merge_signature_level(
        default,
        parse_signature_level(
            config.remote_file_sig_level.as_deref(),
            alpm::SigLevel::USE_DEFAULT,
        )?,
    );
    Ok(SignaturePolicy {
        default,
        local_file,
        remote_file,
    })
}

pub(crate) fn repository_siglevel(
    default: alpm::SigLevel,
    configured: Option<&str>,
) -> Result<alpm::SigLevel> {
    Ok(merge_signature_level(
        default,
        parse_signature_level(configured, alpm::SigLevel::USE_DEFAULT)?,
    ))
}

pub(super) fn enforce_required_package_signature(
    mut level: alpm::SigLevel,
    required: bool,
) -> alpm::SigLevel {
    if required {
        level.insert(alpm::SigLevel::PACKAGE);
        level.remove(alpm::SigLevel::PACKAGE_OPTIONAL | alpm::SigLevel::USE_DEFAULT);
    }
    level
}

pub(crate) fn configure_signature_policy(
    alpm: &mut alpm::Alpm,
    config: &crate::core::pacman_conf::PacmanConfig,
) -> Result<SignaturePolicy> {
    let mut signatures = signature_policy(config)?;
    let require_pgp = crate::core::security::policy::SecurityPolicy::load_default()?.require_pgp;
    signatures.default = enforce_required_package_signature(signatures.default, require_pgp);
    signatures.local_file = enforce_required_package_signature(signatures.local_file, require_pgp);
    signatures.remote_file =
        enforce_required_package_signature(signatures.remote_file, require_pgp);
    alpm.set_default_siglevel(signatures.default)
        .context("Failed to configure default package signature policy")?;
    alpm.set_local_file_siglevel(signatures.local_file)
        .context("Failed to configure local package signature policy")?;
    alpm.set_remote_file_siglevel(signatures.remote_file)
        .context("Failed to configure remote package signature policy")?;
    let root = paths::pacman_root_result()?;
    let keyring = pacman_option_path(&root, config.gpg_dir.as_deref(), "etc/pacman.d/gnupg");
    let keyring = keyring
        .to_str()
        .context("Pacman keyring path contains invalid UTF-8")?;
    anyhow::ensure!(
        !keyring.as_bytes().contains(&0),
        "Pacman keyring path contains NUL"
    );
    alpm.set_gpgdir(keyring)
        .context("Failed to configure pacman keyring")?;
    Ok(signatures)
}

pub(super) fn local_package_siglevel(
    kind: TransactionKind,
    configured: alpm::SigLevel,
) -> alpm::SigLevel {
    if kind == TransactionKind::InstallAurArtifact {
        configured & (alpm::SigLevel::PACKAGE_MARGINAL_OK | alpm::SigLevel::PACKAGE_UNKNOWN_OK)
            | alpm::SigLevel::PACKAGE
            | alpm::SigLevel::PACKAGE_OPTIONAL
    } else {
        configured
    }
}

pub(crate) fn configure_signature_verification(
    alpm: &mut alpm::Alpm,
    pacman_config: &crate::core::pacman_conf::PacmanConfig,
) -> Result<()> {
    configure_signature_policy(alpm, pacman_config)?;
    let keyring = alpm
        .gpgdir()
        .context("Pacman keyring path is not configured")?;
    anyhow::ensure!(
        std::path::Path::new(keyring).is_dir(),
        "Pacman keyring is unavailable at {keyring}. Initialize it before installing packages."
    );
    Ok(())
}

pub(super) fn validate_sync_signature(alpm: &alpm::Alpm, database: &alpm::Db) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let path = std::path::Path::new(alpm.dbpath())
        .join("sync")
        .join(format!("{}.db", database.name()));
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(&path)
        .with_context(|| {
            format!(
                "Repository '{}' is unavailable at {}; run 'omg sync'",
                database.name(),
                path.display()
            )
        })?;
    anyhow::ensure!(
        file.metadata()?.is_file(),
        "Repository '{}' is not a regular database",
        database.name()
    );
    database
        .is_valid()
        .with_context(|| format!("Repository '{}' failed native validation", database.name()))
}

pub(crate) fn validate_sync_database(alpm: &alpm::Alpm, database: &alpm::Db) -> Result<()> {
    validate_sync_signature(alpm, database)?;
    // libalpm loads catalogs lazily. A parse failure invalidates the database,
    // while pkgs() alone represents both failure and a valid empty catalog as [].
    let _ = database.pkgs();
    database
        .is_valid()
        .with_context(|| format!("Repository '{}' failed native validation", database.name()))
}

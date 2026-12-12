//! DNF previews, stored transaction review, elevation, and replay.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::advisories::PlannedDnfAdvisories;
use super::{DnfPackageManager, NativeTransactionPackage, REQUIRE_ALL_REPOSITORIES};
use crate::cli::modern_ui::OutputMode;
use crate::cli::style::sanitize_terminal_diagnostic;
use crate::core::is_root;
use crate::package_managers::types::{RemovalPackage, SecurityOrigin, SecurityPackage};
use crate::package_managers::{Backend, dnf_advisory, resolve_backend};

const CACHED_UPGRADE_METADATA: &str = "--setopt=cacheonly=metadata";

pub(super) const CACHED_UPGRADE_PREVIEW_ARGS: [&str; 3] =
    ["--cacheonly", REQUIRE_ALL_REPOSITORIES, "upgrade"];

#[derive(Debug)]
pub(crate) struct DnfTransactionPreview {
    pub(crate) plan: String,
    pub(crate) diagnostics: String,
    pub(crate) has_changes: bool,
}

pub(crate) struct PreparedDnfRemoval {
    directory: tempfile::TempDir,
    packages: Vec<RemovalPackage>,
}

impl PreparedDnfRemoval {
    pub(crate) fn packages(&self) -> &[RemovalPackage] {
        &self.packages
    }
}

enum DnfAdmission<'a> {
    Install,
    Upgrade {
        cached: bool,
    },
    Remove {
        packages: &'a [String],
        comment: Option<&'a str>,
        yes: bool,
        output: OutputMode,
    },
}

#[derive(serde::Deserialize)]
struct StoredRemovalTransaction {
    version: String,
    #[serde(default)]
    rpms: Vec<NativeTransactionPackage>,
    #[serde(default)]
    groups: Vec<serde_json::Value>,
    #[serde(default)]
    environments: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum DnfCleanup {
    Orphans { yes: bool },
    PackageCache,
}

impl DnfPackageManager {
    pub(super) fn parse_removal_plan(bytes: &[u8]) -> Result<Vec<RemovalPackage>> {
        let transaction: StoredRemovalTransaction = serde_json::from_slice(bytes)
            .context("DNF5 did not produce a valid stored removal transaction")?;
        anyhow::ensure!(
            transaction.version == "1.0",
            "Unsupported DNF5 stored transaction version"
        );
        anyhow::ensure!(
            transaction.groups.is_empty() && transaction.environments.is_empty(),
            "DNF removal would also modify groups or environments"
        );
        let mut seen = BTreeSet::new();
        let mut plan = transaction
            .rpms
            .into_iter()
            .map(|package| {
                anyhow::ensure!(
                    package.action == "Remove",
                    "DNF removal would also perform '{}'; inspect the transaction with dnf",
                    package.action
                );
                anyhow::ensure!(
                    seen.insert(package.nevra.clone()),
                    "Duplicate DNF removal identity"
                );
                let (name, architecture) = dnf_advisory::package_identity(&package.nevra)?;
                let version =
                    &package.nevra[name.len() + 1..package.nevra.len() - architecture.len() - 1];
                Ok(RemovalPackage {
                    name: format!("{name}.{architecture}"),
                    version: version.to_owned(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        plan.sort_by(|left, right| {
            left.name
                .cmp(&right.name)
                .then_with(|| left.version.cmp(&right.version))
        });
        Ok(plan)
    }

    #[cfg(unix)]
    pub(super) fn trusted_removal_preview_parent(parent: &Path) -> Result<PathBuf> {
        use std::os::unix::fs::MetadataExt;

        let canonical = parent
            .canonicalize()
            .context("Could not resolve DNF removal preview parent")?;
        for ancestor in canonical.ancestors() {
            let metadata = ancestor
                .metadata()
                .context("Could not inspect DNF removal preview ancestor")?;
            anyhow::ensure!(
                metadata.is_dir() && metadata.uid() == 0,
                "DNF removal preview ancestors must be root-owned directories"
            );
            let writable = metadata.mode() & 0o022 != 0;
            let protected_sticky_parent = ancestor == canonical && metadata.mode() & 0o1000 != 0;
            anyhow::ensure!(
                !writable || protected_sticky_parent,
                "DNF removal preview ancestor is writable without a safe sticky parent"
            );
        }
        Ok(canonical)
    }

    pub(super) fn removal_preview_directory() -> Result<tempfile::TempDir> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // The elevated process must not follow caller TMPDIR into a
            // replaceable directory. Immutable ancestors plus a root-owned
            // sticky parent protect the private 0700 child's pathname.
            let parent = Self::trusted_removal_preview_parent(Path::new("/var/tmp"))?;
            tempfile::Builder::new()
                .prefix("omg-dnf-removal-")
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir_in(parent)
                .context("Could not create private DNF removal preview directory")
        }
        #[cfg(not(unix))]
        anyhow::bail!("DNF removal preview requires a Unix filesystem ownership boundary")
    }

    pub(super) async fn simulate_removal(packages: &[String]) -> Result<Vec<RemovalPackage>> {
        Ok(Self::prepare_removal(packages)
            .await?
            .map_or_else(Vec::new, |plan| plan.packages))
    }

    pub(crate) async fn prepare_removal(packages: &[String]) -> Result<Option<PreparedDnfRemoval>> {
        Self::validate_package_selectors(packages)?;
        let directory = Self::removal_preview_directory()?;
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command
            .env("LC_ALL", "C")
            .args([
                "--cacheonly".to_owned(),
                format!("--setopt=logdir={}", directory.path().display()),
                "remove".to_owned(),
                "--assumeyes".to_owned(),
                format!("--store={}", directory.path().display()),
            ])
            .args(packages);
        let Some((directory, bytes)) =
            Self::owned_stored_transaction(command, directory, std::time::Duration::from_mins(1))
                .await
                .context("Could not simulate removal with DNF5 --store")?
        else {
            return Ok(None);
        };
        let packages = Self::parse_removal_plan(&bytes)?;
        Ok(Some(PreparedDnfRemoval {
            directory,
            packages,
        }))
    }

    pub(crate) async fn replay_removal(
        &self,
        plan: PreparedDnfRemoval,
        history: &crate::core::history::HistoryManager,
    ) -> Result<()> {
        Self::record_native_mutation(
            crate::core::history::TransactionType::Remove,
            Some(history),
            |comment| self.replay_removal_plan(plan, comment),
        )
        .await
        .map(|_| ())
    }

    async fn replay_removal_plan(
        &self,
        plan: PreparedDnfRemoval,
        comment: Option<String>,
    ) -> Result<()> {
        // Replay normally loads available repositories. Removal uses only
        // installed packages, and DNF rejects a disable glob with no matches.
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command.args(["repo", "list", "--all", "--json"]);
        let output = Self::query_output(command).await?;
        let repositories: Vec<serde::de::IgnoredAny> =
            serde_json::from_slice(&output).context("Invalid DNF repository list")?;
        let options: &'static [&'static str] = if repositories.is_empty() {
            &[]
        } else {
            &["--disable-repo=*"]
        };
        self.replay_stored_transaction(plan.directory, options, comment)
            .await
    }

    pub(crate) async fn remove_with_elevation(packages: &[String], yes: bool) -> Result<()> {
        let mode = if yes { "-y" } else { "--confirm" };
        let output = match crate::cli::modern_ui::output_mode() {
            OutputMode::Quiet => Some("--quiet"),
            OutputMode::Verbose => Some("--verbose"),
            OutputMode::Plain | OutputMode::Interactive => None,
        };
        let operation = |comment: Option<String>| async move {
            let mut args: Vec<_> = comment.into_iter().collect();
            args.extend(["remove".to_owned(), mode.to_owned()]);
            args.extend(output.map(str::to_owned));
            args.extend_from_slice(packages);
            crate::core::privilege::run_privileged_dnf(&args).await
        };
        let history = crate::core::history::HistoryManager::new()?;
        Self::record_native_mutation(
            crate::core::history::TransactionType::Remove,
            Some(&history),
            operation,
        )
        .await
        .map(|_| ())
    }

    pub(super) fn cached_update_args() -> Vec<String> {
        [CACHED_UPGRADE_METADATA, "upgrade", "-y"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    /// Return the recorded package-change count when this caller owns history.
    pub(crate) async fn update_with_history(
        &self,
        cached: bool,
        history: Option<&crate::core::history::HistoryManager>,
    ) -> Result<Option<usize>> {
        let args = if cached {
            Self::cached_update_args()
        } else {
            vec!["upgrade".to_owned(), "-y".to_owned()]
        };
        self.recorded_mutation(crate::core::history::TransactionType::Update, args, history)
            .await
    }

    pub(super) async fn execute_dnf(&self, args: Vec<String>) -> Result<()> {
        let guarded = args
            .iter()
            .find(|arg| !arg.starts_with('-'))
            .is_some_and(|arg| matches!(arg.as_str(), "install" | "upgrade"));
        if guarded {
            crate::core::security::policy::require_native_plan_support("DNF")?;
        }
        let operation = if guarded && !is_root() {
            crate::core::privilege::run_privileged_dnf(&args).await
        } else if guarded {
            self.execute_reviewed_transaction(&args).await
        } else if is_root() {
            let manager = self.cache_handle();
            tokio::task::spawn_blocking(move || {
                let arguments: Vec<_> = args.iter().map(String::as_str).collect();
                manager.run_dnf(&arguments)
            })
            .await
            .map_err(anyhow::Error::from)
            .and_then(std::convert::identity)
        } else {
            let arguments: Vec<_> = args.iter().map(String::as_str).collect();
            crate::core::privilege::run_privileged_program("dnf", &arguments).await
        };
        self.invalidate_installed_cache();
        operation
    }

    /// Only fixed transaction modes and validated package selectors cross elevation.
    #[doc(hidden)]
    pub fn validate_admission_args(args: &[String]) -> Result<()> {
        Self::admission_request(args).map(|_| ())
    }

    fn admission_request(args: &[String]) -> Result<DnfAdmission<'_>> {
        anyhow::ensure!(
            args.len() <= 10_004,
            "DNF transaction has too many arguments"
        );
        let mut remaining = args;
        let mut correlation = None;
        if let Some(comment) = remaining
            .first()
            .and_then(|value| value.strip_prefix("--comment=omg-"))
        {
            let id = uuid::Uuid::parse_str(comment).context("Invalid DNF transaction comment")?;
            anyhow::ensure!(
                id.to_string() == comment,
                "Noncanonical DNF transaction comment"
            );
            correlation = remaining.first().map(String::as_str);
            remaining = &remaining[1..];
        }
        let cached = remaining
            .first()
            .is_some_and(|value| value == CACHED_UPGRADE_METADATA);
        if cached {
            remaining = &remaining[1..];
        }
        let [action, mode, packages @ ..] = remaining else {
            anyhow::bail!("Incomplete DNF admission request");
        };
        anyhow::ensure!(
            !cached || action == "upgrade",
            "Cached metadata mode is only supported for upgrades"
        );
        if action == "remove" {
            let (output, packages) = match packages {
                [flag, rest @ ..] if flag == "--quiet" => (OutputMode::Quiet, rest),
                [flag, rest @ ..] if flag == "--verbose" => (OutputMode::Verbose, rest),
                _ => (OutputMode::Plain, packages),
            };
            anyhow::ensure!(!packages.is_empty(), "Remove requires package operands");
            let yes = match mode.as_str() {
                "-y" => true,
                "--confirm" => false,
                _ => anyhow::bail!("Unsupported DNF removal mode"),
            };
            Self::validate_package_selectors(packages)?;
            return Ok(DnfAdmission::Remove {
                packages,
                comment: correlation,
                yes,
                output,
            });
        }
        anyhow::ensure!(
            matches!(action.as_str(), "install" | "upgrade") && mode == "-y",
            "Unsupported DNF admission request"
        );
        anyhow::ensure!(
            action != "upgrade" || packages.is_empty(),
            "System upgrade does not accept operands"
        );
        anyhow::ensure!(
            action != "install" || !packages.is_empty(),
            "Install requires package operands"
        );
        Self::validate_install_selectors(packages)?;
        if action == "upgrade" {
            Ok(DnfAdmission::Upgrade { cached })
        } else {
            Ok(DnfAdmission::Install)
        }
    }

    #[doc(hidden)]
    pub async fn execute_elevated_admission(args: &[String]) -> Result<()> {
        anyhow::ensure!(is_root(), "Native DNF admission requires root");
        anyhow::ensure!(
            resolve_backend()? == Backend::Fedora,
            "Native DNF admission requires the Fedora backend"
        );
        let manager = Self::new();
        match Self::admission_request(args)? {
            DnfAdmission::Install | DnfAdmission::Upgrade { .. } => {
                manager.execute_reviewed_transaction(args).await
            }
            DnfAdmission::Remove {
                packages,
                comment,
                yes,
                output,
            } => {
                crate::cli::modern_ui::configure_output(
                    u8::from(output == OutputMode::Verbose),
                    output == OutputMode::Quiet,
                );
                let Some(plan) = crate::cli::packages::review_fedora_removal(packages, yes).await?
                else {
                    return Ok(());
                };
                crate::cli::packages::common::report_removal(
                    packages,
                    manager.replay_removal_plan(plan, comment.map(str::to_owned)),
                )
                .await
            }
        }
    }

    async fn execute_reviewed_transaction(&self, args: &[String]) -> Result<()> {
        let (prepare_options, replay_options): (&[&str], &'static [&'static str]) =
            match Self::admission_request(args)? {
                DnfAdmission::Install => (&[], &[]),
                DnfAdmission::Upgrade { cached: false } => {
                    (&[REQUIRE_ALL_REPOSITORIES], &[REQUIRE_ALL_REPOSITORIES])
                }
                DnfAdmission::Upgrade { cached: true } => (
                    &[REQUIRE_ALL_REPOSITORIES],
                    &[REQUIRE_ALL_REPOSITORIES, CACHED_UPGRADE_METADATA],
                ),
                DnfAdmission::Remove { .. } => {
                    anyhow::bail!("DNF install/upgrade admission requires an install or upgrade");
                }
            };
        crate::core::security::policy::require_native_plan_support("DNF")?;
        anyhow::ensure!(
            is_root(),
            "DNF stored transaction must be prepared by its root owner"
        );
        let directory = Self::removal_preview_directory()?;
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command
            .args(prepare_options)
            .args(args)
            .arg(format!("--store={}", directory.path().display()));
        let Some((directory, bytes)) =
            Self::owned_stored_transaction(command, directory, std::time::Duration::from_mins(30))
                .await
                .context("Could not prepare a stored DNF5 installation transaction")?
        else {
            crate::cli::modern_ui::print_info("DNF reported no package changes");
            return Ok(());
        };
        let inventory = Self::proposed_inventory(&bytes)?;
        if inventory.is_empty() {
            return Ok(());
        }
        let (directory, digest) = tokio::task::spawn_blocking(move || -> Result<_> {
            let digest = Self::stored_tree_digest(directory.path())?;
            Ok((directory, digest))
        })
        .await??;
        let context = serde_json::to_string(&("omg-native-dnf-stored-v1", args, &digest))?;
        let gaps = vec!["Fedora advisory matches are possible findings. Vendor fixed versions do not establish introduced ranges or branch applicability. CVE and disclosed zero-day coverage remains unknown. https://dnf5.readthedocs.io/en/stable/commands/advisory.8.html".into()];
        let source = PlannedDnfAdvisories;
        crate::core::security::package_review::review_async(&inventory, &context, &gaps, &source)
            .await?;
        let (directory, checked) = tokio::task::spawn_blocking(move || -> Result<_> {
            let digest = Self::stored_tree_digest(directory.path())?;
            Ok((directory, digest))
        })
        .await??;
        anyhow::ensure!(
            checked == digest,
            "DNF stored artifacts or repository evidence changed after review"
        );
        let comment = args
            .first()
            .filter(|value| value.starts_with("--comment=omg-"))
            .cloned();
        self.replay_stored_transaction(directory, replay_options, comment)
            .await
    }

    async fn replay_stored_transaction(
        &self,
        directory: tempfile::TempDir,
        options: &'static [&'static str],
        comment: Option<String>,
    ) -> Result<()> {
        anyhow::ensure!(
            is_root(),
            "DNF stored transactions require their root owner"
        );
        let manager = self.cache_handle();
        tokio::task::spawn_blocking(move || {
            let mut args = options.to_vec();
            args.extend([
                "replay",
                directory.path().to_str().context("Invalid DNF plan path")?,
                "-y",
            ]);
            if let Some(comment) = comment.as_deref() {
                args.insert(0, comment);
            }
            let result = manager.run_dnf(&args);
            manager.invalidate_installed_cache();
            result
        })
        .await?
    }

    pub(super) fn proposed_inventory(bytes: &[u8]) -> Result<Vec<SecurityPackage>> {
        let transaction: StoredRemovalTransaction = serde_json::from_slice(bytes)
            .context("Invalid DNF5 stored installation transaction")?;
        anyhow::ensure!(
            transaction.version == "1.0",
            "Unsupported DNF stored transaction version"
        );
        anyhow::ensure!(
            transaction.groups.is_empty() && transaction.environments.is_empty(),
            "DNF group/environment changes require separate review support"
        );
        let mut inventory = Vec::new();
        let mut seen = BTreeSet::new();
        for package in transaction.rpms {
            anyhow::ensure!(
                seen.insert((package.nevra.clone(), package.action.clone())),
                "Duplicate DNF stored transaction operation"
            );
            match package.action.as_str() {
                "Remove" | "Replaced" => continue,
                "Install" | "Upgrade" | "Downgrade" | "Reinstall" => {}
                _ => anyhow::bail!("Unsupported DNF stored action: {}", package.action),
            }
            let (name, architecture) = dnf_advisory::package_identity(&package.nevra)?;
            inventory.push(SecurityPackage {
                origin: SecurityOrigin::DistributionPackage,
                name: name.into(),
                version: package.nevra
                    [name.len() + 1..package.nevra.len() - architecture.len() - 1]
                    .into(),
                advisory_source: None,
                architecture: Some(architecture.into()),
                description: String::new(),
                licenses: Vec::new(),
            });
        }
        inventory.sort_by(|left, right| {
            (&left.name, &left.version, &left.architecture).cmp(&(
                &right.name,
                &right.version,
                &right.architecture,
            ))
        });
        Ok(inventory)
    }

    pub(super) fn stored_tree_digest(root: &Path) -> Result<String> {
        use sha2::{Digest, Sha256};
        use std::io::Read;
        let mut hash = Sha256::new();
        let mut pending = vec![root.to_owned()];
        let mut files = BTreeMap::new();
        let mut count = 0usize;
        let mut total = 0u64;
        while let Some(path) = pending.pop() {
            count += 1;
            anyhow::ensure!(count <= 100_000, "DNF stored tree has too many entries");
            let metadata = path.symlink_metadata()?;
            anyhow::ensure!(
                !metadata.file_type().is_symlink(),
                "DNF stored tree contains a symlink"
            );
            if metadata.is_dir() {
                for entry in std::fs::read_dir(&path)? {
                    anyhow::ensure!(
                        pending.len() + count < 100_000,
                        "DNF stored tree has too many entries"
                    );
                    pending.push(entry?.path());
                }
            } else {
                anyhow::ensure!(
                    metadata.is_file(),
                    "DNF stored tree contains a nonregular file"
                );
                total = total
                    .checked_add(metadata.len())
                    .context("DNF stored tree size overflow")?;
                anyhow::ensure!(
                    total <= 32 * 1024 * 1024 * 1024,
                    "DNF stored tree exceeds 32 GiB"
                );
                files.insert(path.strip_prefix(root)?.to_owned(), (path, metadata.len()));
            }
        }
        for (relative, (path, length)) in files {
            let encoded = serde_json::to_vec(&relative)?;
            hash.update((encoded.len() as u64).to_be_bytes());
            hash.update(encoded);
            hash.update(length.to_be_bytes());
            let mut file = std::fs::File::open(path)?;
            let mut read = 0u64;
            let mut buffer = vec![0u8; 64 * 1024];
            loop {
                let length = file.read(&mut buffer)?;
                if length == 0 {
                    break;
                }
                read += length as u64;
                anyhow::ensure!(
                    read <= 32 * 1024 * 1024 * 1024,
                    "DNF stored file grew beyond limit"
                );
                hash.update(&buffer[..length]);
            }
            anyhow::ensure!(read == length, "DNF stored file changed while hashing");
        }
        Ok(hex::encode(hash.finalize()))
    }

    pub(crate) async fn preview_orphan_cleanup() -> Result<DnfTransactionPreview> {
        Self::preview_declined_transaction(["--cacheonly", "autoremove"]).await
    }

    pub(crate) async fn preview_cached_upgrade() -> Result<DnfTransactionPreview> {
        Self::preview_declined_transaction(CACHED_UPGRADE_PREVIEW_ARGS).await
    }

    pub(crate) async fn preview_removal(packages: &[String]) -> Result<DnfTransactionPreview> {
        Self::validate_package_selectors(packages)?;
        Self::preview_declined_transaction(
            ["--cacheonly", "remove"]
                .into_iter()
                .chain(packages.iter().map(String::as_str)),
        )
        .await
    }

    pub(crate) async fn preview_install(packages: &[String]) -> Result<DnfTransactionPreview> {
        Self::validate_install_selectors(packages)?;
        Self::preview_declined_transaction(
            std::iter::once("install").chain(packages.iter().map(String::as_str)),
        )
        .await
    }

    async fn preview_declined_transaction<'a>(
        args: impl IntoIterator<Item = &'a str>,
    ) -> Result<DnfTransactionPreview> {
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command
            .env("LC_ALL", "C")
            .args(["--color=never", "--setopt=assumeyes=false", "--assumeno"])
            .args(args);
        let output = Self::capture_query(
            "DNF",
            command,
            std::time::Duration::from_mins(1),
            None,
            false,
        )
        .await?;
        Self::transaction_preview_output(&output)
    }

    pub(super) fn transaction_preview_output(
        output: &std::process::Output,
    ) -> Result<DnfTransactionPreview> {
        let redact = |text: &str| {
            let mut output = String::with_capacity(text.len());
            for line in text.split_inclusive('\n') {
                let (line, newline) = line
                    .strip_suffix('\n')
                    .map_or((line, ""), |line| (line, "\n"));
                output.push_str(&sanitize_terminal_diagnostic(line));
                output.push_str(newline);
            }
            output
        };
        let plan = String::from_utf8_lossy(&output.stdout);
        let diagnostics = String::from_utf8_lossy(&output.stderr);
        // DNF5 exits 1 after displaying a nonempty plan that --assumeno declined.
        if output.status.code() == Some(1)
            && !plan.trim().is_empty()
            && let Some(prefix) = diagnostics
                .trim_end()
                .strip_suffix("Operation aborted by the user.")
            && (prefix.is_empty() || prefix.ends_with('\n'))
        {
            return Ok(DnfTransactionPreview {
                plan: redact(&plan),
                diagnostics: redact(prefix.trim_end()),
                has_changes: true,
            });
        }
        if !output.status.success() && !diagnostics.trim().is_empty() {
            let diagnostics = redact(diagnostics.trim());
            anyhow::bail!("DNF query failed ({})\n{diagnostics}", output.status);
        }
        Self::require_query_success("DNF", output)?;
        Ok(DnfTransactionPreview {
            plan: redact(&plan),
            diagnostics: redact(&diagnostics),
            has_changes: false,
        })
    }

    pub(crate) async fn cleanup(
        &self,
        operation: DnfCleanup,
        history: Option<&crate::core::history::HistoryManager>,
    ) -> Result<()> {
        match operation {
            DnfCleanup::Orphans { yes } => {
                let mut arguments = vec!["autoremove".to_owned()];
                if yes {
                    arguments.push("--assumeyes".to_owned());
                } else {
                    // The CLI owns opt-in. DNF's config may skip the prompt or
                    // select yes when the user's answer is blank.
                    arguments.extend(
                        ["--setopt=assumeyes=false", "--setopt=defaultyes=false"]
                            .map(str::to_owned),
                    );
                }
                self.recorded_mutation(
                    crate::core::history::TransactionType::Remove,
                    arguments,
                    history,
                )
                .await
                .map(|_| ())
            }
            DnfCleanup::PackageCache => {
                self.execute_dnf(vec!["clean".to_owned(), "packages".to_owned()])
                    .await
            }
        }
    }

    pub(super) fn run_dnf(&self, args: &[&str]) -> Result<()> {
        if args
            .first()
            .is_some_and(|arg| matches!(*arg, "install" | "upgrade"))
        {
            crate::core::security::policy::require_native_plan_support("DNF")?;
        }
        let mut cmd = Self::native_package_command("dnf")?;

        let targets = args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
        crate::core::security::audit::record_operation("dnf", &targets, "attempt")?;
        cmd.args(args);
        let status = Self::run_native_command(cmd, args == ["clean", "packages"]);
        crate::core::security::audit::record_operation(
            "dnf",
            &targets,
            if status.as_ref().is_ok_and(std::process::ExitStatus::success) {
                "succeeded"
            } else {
                "failed"
            },
        )?;

        let status = status?;
        if status.success() {
            self.invalidate_installed_cache();
            Ok(())
        } else {
            anyhow::bail!("dnf command failed with status {status}")
        }
    }
}

//! Preflight and execution of Omarchy migrations and their native package equivalents.

use std::fs::File;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use tokio::process::Command;

use super::{Commands, OmarchyRuntime, open_owned_file};
use crate::package_managers::arch::NativeOmarchyOperation;

const MAX_MIGRATIONS: usize = 4096;
pub(super) const MAX_MIGRATION_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum NativeMigration {
    TrayMenuDependency,
    OmnibookAudio,
    MediaViewer,
    SkipQualcommHardware,
    FacetimeHdCamera,
    PiCodingAgent,
    Kmscon,
    PodmanAndCrun,
}

#[derive(Debug)]
pub(super) struct PendingMigration {
    pub(super) path: PathBuf,
    pub(super) digest: [u8; 32],
    pub(super) native: Option<NativeMigration>,
}

fn read_migration(path: &Path) -> Result<String> {
    use std::io::Read;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("Cannot inspect Omarchy migration {}", path.display()))?;
    let metadata = file.metadata()?;
    anyhow::ensure!(
        metadata.is_file() && metadata.len() <= MAX_MIGRATION_BYTES,
        "Invalid or oversized Omarchy migration {}",
        path.display()
    );
    let mut contents = String::new();
    file.take(MAX_MIGRATION_BYTES + 1)
        .read_to_string(&mut contents)?;
    anyhow::ensure!(
        contents.len() as u64 <= MAX_MIGRATION_BYTES,
        "Omarchy migration grew beyond its limit"
    );
    Ok(contents)
}

pub(super) fn migration_digest(contents: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(contents.as_bytes()).into()
}

pub(super) fn qualcomm_migration_for_machine(
    machine: &std::ffi::OsStr,
    path: &Path,
) -> Result<NativeMigration> {
    anyhow::ensure!(
        machine == "x86_64",
        "Omarchy hardware migration {} requires a native ARM equivalent",
        path.display()
    );
    Ok(NativeMigration::SkipQualcommHardware)
}

pub(super) fn pending_migrations(migrations: &Path, state: &Path) -> Result<Vec<PendingMigration>> {
    let entries = match std::fs::read_dir(migrations) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).context("Cannot inspect pending Omarchy migrations"),
    };
    let mut pending = Vec::new();
    for (index, entry) in entries.enumerate() {
        anyhow::ensure!(
            index < MAX_MIGRATIONS,
            "Omarchy migration inventory exceeds its limit"
        );
        let path = entry?.path();
        if path.extension().is_none_or(|extension| extension != "sh") {
            continue;
        }
        let name = path.file_name().context("Invalid Omarchy migration name")?;
        if state.join(name).is_file() {
            continue;
        }
        let contents = read_migration(&path)?;
        let digest = migration_digest(&contents);
        // Each equivalent replaces the entire published script, including its guards.
        let native = match (name.to_str(), hex::encode(digest).as_str()) {
            (
                Some("1794518371.sh"),
                "d3652d3d03b33d3d250f0681065dbaee2c17b3baee330be681248cc2139f74ea",
            ) => Some(NativeMigration::TrayMenuDependency),
            (
                Some("1794675791.sh"),
                "51547c19027f82b16bfddc3121fb1c14ff01425322afc0bce0ea207f069d4eac",
            ) => Some(NativeMigration::OmnibookAudio),
            (
                Some("1794774234.sh"),
                "2e4a9686547c5615eceb9c23cb3b079df491d000078da10b7d995ea1caf9a954",
            ) => Some(NativeMigration::MediaViewer),
            (
                Some("1795284903.sh"),
                "28a0c1d32f634efe9c005c42fe4353b8ead88914867abccc7dbb310d4a7c937b",
            ) => Some(NativeMigration::FacetimeHdCamera),
            (
                Some("1795318856.sh"),
                "559ed11ca9d1dcb21b3a2f4cfcc2907cd8ee68e056b60e549f6fed532f152b70",
            ) => Some(NativeMigration::PiCodingAgent),
            (
                Some("1795354955.sh"),
                "c5328f65a8d4afa9157339f4821f0121e911e741f7d9cee581586a6d241e6bfd",
            ) => Some(NativeMigration::Kmscon),
            (
                Some("1795354646.sh"),
                "a40d46ed75d0701a64c72fba2a6dd0a46d8608ef0966b59723cc553e1dc921fe",
            ) => Some(NativeMigration::PodmanAndCrun),
            (
                Some("1794864665.sh"),
                "21a57acd1251ef82766a31004f6b260493917ae0d1890e430f698b01f3ad6373",
            )
            | (
                Some("1794909082.sh"),
                "61102765f4dc278d004a38ecdb91f25f6dca1751ba2e7e34ccbaac5e23a2f084",
            )
            | (
                Some("1795274792.sh"),
                "30bd8bec776d5797f1b08b76ffa3ef17b0d497152828b09a846cd1894594b711",
            )
            | (
                Some("1795337583.sh"),
                "bc0609dfe8064c3ea023ccf834b414e45e9195449f00ee68c53bf043f4d46255",
            ) => {
                let platform = nix::sys::utsname::uname()
                    .context("Cannot read the Omarchy machine architecture")?;
                Some(qualcomm_migration_for_machine(platform.machine(), &path)?)
            }
            (Some("1794864665.sh" | "1794909082.sh" | "1795274792.sh" | "1795337583.sh"), _) => {
                anyhow::bail!(
                    "Omarchy hardware migration {} differs from the reviewed script",
                    path.display()
                )
            }
            _ => None,
        };
        let known_external_aur = [
            "omarchy-pkg-aur-",
            "yay ",
            "yay\n",
            "aura ",
            "paru ",
            "pacman",
            "paccache",
            "omarchy-pkg-add",
            "omarchy-pkg-drop",
            "omarchy-pkg-present",
            "omarchy-pkg-missing",
        ];
        let references_external_helper = known_external_aur
            .iter()
            .any(|command| contents.contains(command))
            || contents
                .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
                .any(|word| matches!(word, "yay" | "aura" | "paru"));
        anyhow::ensure!(
            native.is_some() || !references_external_helper,
            "Native AUR integration refuses pending Omarchy migration {} because it references an external package helper. A native migration equivalent is required before continuing.",
            path.display()
        );
        pending.push(PendingMigration {
            path,
            digest,
            native,
        });
    }
    pending.sort_by(|left, right| left.path.file_name().cmp(&right.path.file_name()));
    Ok(pending)
}

pub(super) fn ensure_migrations_use_native_aur(migrations: &Path, state: &Path) -> Result<()> {
    pending_migrations(migrations, state).map(|_| ())
}

pub(super) trait MigrationExecutor {
    async fn execute_migration(&mut self, migration: &PendingMigration) -> Result<()>;
}

pub(super) async fn run_migration_plan(
    plan: &[PendingMigration],
    state: &Path,
    executor: &mut impl MigrationExecutor,
) -> Result<()> {
    for migration in plan {
        let marker = state.join(
            migration
                .path
                .file_name()
                .context("Migration name is missing")?,
        );
        if marker.is_file() {
            continue;
        }
        anyhow::ensure!(
            migration_digest(&read_migration(&migration.path)?) == migration.digest,
            "Omarchy migration changed after preflight: {}",
            migration.path.display()
        );
        std::fs::create_dir_all(state)?;
        executor.execute_migration(migration).await?;
        anyhow::ensure!(
            migration_digest(&read_migration(&migration.path)?) == migration.digest,
            "Omarchy migration changed during execution: {}",
            migration.path.display()
        );
        open_owned_file(&marker)?.sync_all()?;
        File::open(state)?.sync_all()?;
    }
    Ok(())
}

impl MigrationExecutor for Commands {
    async fn execute_migration(&mut self, migration: &PendingMigration) -> Result<()> {
        OmarchyRuntime::validate_root_directory(
            migration
                .path
                .parent()
                .context("Migration directory is missing")?,
        )?;
        let metadata = std::fs::symlink_metadata(&migration.path)?;
        anyhow::ensure!(
            metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
            "Omarchy migration must be a root-controlled regular file"
        );
        println!(
            "Running Omarchy migration {}",
            migration
                .path
                .file_stem()
                .context("Migration name")?
                .display()
        );
        let Some(native) = migration.native else {
            let shell = crate::core::privilege::root_controlled_program_path("bash")?;
            let status = self
                .run_program(
                    &shell,
                    &[
                        "-euo",
                        "pipefail",
                        migration
                            .path
                            .to_str()
                            .context("Migration path is not UTF-8")?,
                    ],
                )
                .await?;
            anyhow::ensure!(
                status.success(),
                "Omarchy migration {} failed: {status}",
                migration.path.display()
            );
            return Ok(());
        };
        self.run_native_migration(native, dirs::home_dir()).await
    }
}

impl Commands {
    async fn capture_program_stdout(
        &self,
        program: &Path,
        args: &[&str],
    ) -> Result<std::process::Output> {
        let mut command = self.build_program_command(program, args, &self.runtime.root)?;
        command
            .output()
            .await
            .with_context(|| format!("Failed to run {}", program.display()))
    }

    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "uses self.migration_overrides in unit tests"
        )
    )]
    pub(super) fn sudo_command(&self) -> Result<Command> {
        #[cfg(test)]
        if let Some(program) = self
            .migration_overrides
            .as_ref()
            .and_then(|overrides| overrides.sudo_program.as_ref())
        {
            return Ok(Command::new(program));
        }
        crate::core::privilege::sudo_command()
    }

    pub(super) fn resolve_migration_helper(&self, name: &str) -> Result<PathBuf> {
        #[cfg(test)]
        if let Some(path) = self
            .migration_overrides
            .as_ref()
            .and_then(|overrides| overrides.helper_overrides.get(name))
        {
            return Ok(path.clone());
        }
        let helper = crate::core::privilege::root_controlled_program_path(name)?;
        self.runtime.check_helper_layout(name, &helper)?;
        Ok(helper)
    }

    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "uses self.migration_overrides in unit tests"
        )
    )]
    pub(super) fn resolve_optional_helper(&self, name: &str) -> Option<PathBuf> {
        #[cfg(test)]
        if let Some(overrides) = self.migration_overrides.as_ref() {
            if overrides.absent_optional_helpers.contains(name) {
                return None;
            }
            if let Some(path) = overrides.helper_overrides.get(name) {
                return Some(path.clone());
            }
        }
        crate::core::privilege::root_controlled_program_path(name).ok()
    }

    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "uses self.migration_overrides in unit tests"
        )
    )]
    pub(super) fn is_package_installed(&self, name: &str) -> Result<bool> {
        #[cfg(test)]
        if let Some(packages) = self
            .migration_overrides
            .as_ref()
            .and_then(|overrides| overrides.installed_packages.as_ref())
        {
            return Ok(packages.contains(name));
        }
        crate::package_managers::is_installed_fast(name)
    }

    async fn run_sudo(&mut self, args: &[&str], error_context: &str) -> Result<()> {
        let mut command = self.sudo_command()?;
        command.args(args);
        let label = format!("sudo {}", args.join(" "));
        let status = self.run_command(command, &label).await?;
        anyhow::ensure!(status.success(), "{error_context}: {status}");
        Ok(())
    }

    pub(super) async fn run_native_migration(
        &mut self,
        native: NativeMigration,
        home: Option<PathBuf>,
    ) -> Result<()> {
        let operation = match native {
            NativeMigration::TrayMenuDependency => {
                NativeOmarchyOperation::InstallTrayMenuDependency
            }
            NativeMigration::OmnibookAudio => {
                for (name, args) in [
                    ("omarchy-hw-aarch64-qualcomm", &[][..]),
                    ("omarchy-hw-match", &["OmniBook 3 Laptop"][..]),
                ] {
                    let helper = crate::core::privilege::root_controlled_program_path(name)?;
                    self.runtime.check_helper_layout(name, &helper)?;
                    let status = self.run_program(&helper, args).await?;
                    if status.code() == Some(1)
                        || name == "omarchy-hw-match" && status.code() == Some(2)
                    {
                        return Ok(());
                    }
                    anyhow::ensure!(
                        status.success(),
                        "Omarchy hardware detection {name} failed: {status}"
                    );
                }
                if crate::package_managers::is_installed_fast("hp-omnibook-3-audio")? {
                    return Ok(());
                }
                NativeOmarchyOperation::InstallOmnibookAudio
            }
            NativeMigration::MediaViewer => return self.replace_media_viewer(home).await,
            NativeMigration::FacetimeHdCamera => return self.install_facetimehd_camera().await,
            NativeMigration::PiCodingAgent => return self.install_pi_coding_agent().await,
            NativeMigration::Kmscon => NativeOmarchyOperation::InstallKmscon,
            NativeMigration::PodmanAndCrun => NativeOmarchyOperation::InstallPodmanAndCrun,
            NativeMigration::SkipQualcommHardware => {
                println!("  Qualcomm hardware migration does not apply on x86_64");
                return Ok(());
            }
        };
        self.run_native_package(operation).await?;
        if native == NativeMigration::OmnibookAudio {
            self.mark_reboot_required(
                "Cannot mark the Omarchy audio migration as requiring a reboot",
            )
            .await?;
        }
        Ok(())
    }

    async fn replace_media_viewer(&mut self, home: Option<PathBuf>) -> Result<()> {
        const SHIPPED_LAUNCHERS: &[&str] = &[
            "120d30326a77e1f23d050e52293d0acf1aeb9499bf9cd47b93996d6e2be99480",
            "a7a75999f161c6a409ff4c5da26ad9c79fc1ffdd4e633aac87f972ad72fc85d4",
            "d105a16b60ecc1c67f6cc37e5bb7831ca8a08d0e602cb64dd4a1386703362385",
            "9844e9d22d1b4b9801965afea1eb250103cfc6f12e6e62e542ac47abd4b8094d",
        ];
        self.run_native_package(NativeOmarchyOperation::InstallMediaViewer)
            .await?;
        let applications = home
            .context("Cannot locate the Omarchy user's home")?
            .join(".local/share/applications");
        if remove_shipped_media_launchers(&applications, SHIPPED_LAUNCHERS)? {
            let program = "update-desktop-database";
            #[cfg(test)]
            let program = self
                .native_fixture
                .as_ref()
                .map_or(program, |fixture| fixture.desktop_database_program);
            let updater = crate::core::privilege::root_controlled_program_path(program)?;
            let path = applications
                .to_str()
                .context("Desktop application directory is not UTF-8")?;
            let status = self.run_program(&updater, &[path]).await?;
            anyhow::ensure!(
                status.success(),
                "Cannot refresh the desktop application database: {status}"
            );
        }
        self.run_native_package(NativeOmarchyOperation::RemoveLegacyMediaViewers)
            .await
    }

    async fn mark_reboot_required(&mut self, error_context: &str) -> Result<()> {
        let helper = self.resolve_migration_helper("omarchy-state")?;
        let status = self
            .run_program(&helper, &["set", "reboot-required"])
            .await?;
        anyhow::ensure!(status.success(), "{error_context}");
        Ok(())
    }

    async fn install_facetimehd_camera(&mut self) -> Result<()> {
        let detector = self.resolve_migration_helper("omarchy-hw-facetimehd")?;
        let status = self.run_program(&detector, &[]).await?;
        if status.code() == Some(1) {
            return Ok(());
        }
        anyhow::ensure!(
            status.success(),
            "Omarchy hardware detection omarchy-hw-facetimehd failed: {status}"
        );
        let missing_driver = !self.is_package_installed("facetimehd-dkms")?
            && !self.is_package_installed("bcwc-pcie")?
            && !self.is_package_installed("bcwc-pcie-dkms")?;
        let missing_firmware = !self.is_package_installed("facetimehd-firmware")?
            && !self.is_package_installed("bcwc-pcie-firmware")?
            && !self.is_package_installed("facetimehd-firmware-fetcher")?;
        if missing_driver || missing_firmware {
            self.run_native_package(NativeOmarchyOperation::InstallFacetimeHd)
                .await?;
            self.mark_reboot_required(
                "Cannot mark the FaceTime HD migration as requiring a reboot",
            )
            .await?;
        }
        if self.is_package_installed("facetimehd-firmware-fetcher")? {
            self.run_sudo(
                &["systemctl", "enable", "facetimehd-firmware-fetcher.service"],
                "Failed to enable facetimehd-firmware-fetcher.service",
            )
            .await?;
            self.run_sudo(
                &[
                    "systemctl",
                    "start",
                    "--no-block",
                    "facetimehd-firmware-fetcher.service",
                ],
                "Failed to start facetimehd-firmware-fetcher.service",
            )
            .await?;
        }
        let source = self
            .runtime
            .root
            .join("default/systemd/system/omarchy-facetimehd-hibernate.conf");
        let source = source
            .to_str()
            .context("FaceTime HD systemd drop-in path is not UTF-8")?;
        for unit in [
            "systemd-hibernate",
            "systemd-hybrid-sleep",
            "systemd-suspend-then-hibernate",
        ] {
            let destination =
                format!("/etc/systemd/system/{unit}.service.d/omarchy-facetimehd.conf");
            self.run_sudo(
                &["install", "-Dm644", source, &destination],
                "Failed to install FaceTime HD hibernation drop-in",
            )
            .await?;
        }
        self.run_sudo(
            &["systemctl", "daemon-reload"],
            "Failed to reload systemd units",
        )
        .await
    }

    async fn install_pi_coding_agent(&mut self) -> Result<()> {
        let helper = self.resolve_migration_helper("omarchy-mise-default-tools")?;
        let output = self.capture_program_stdout(&helper, &["list"]).await?;
        anyhow::ensure!(
            output.status.success(),
            "Failed to check Omarchy default mise tools: {}",
            output.status
        );
        let stdout = std::str::from_utf8(&output.stdout)
            .context("omarchy-mise-default-tools output is not valid UTF-8")?;
        anyhow::ensure!(
            !stdout.lines().any(|line| line == "pi"),
            "Waiting for the omarchy-settings package that drops Pi from the default mise tools"
        );
        self.run_native_package(NativeOmarchyOperation::InstallPiCodingAgent)
            .await?;
        if let Some(mise) = self.resolve_optional_helper("mise") {
            let mise_output = self
                .capture_program_stdout(&mise, &["ls", "pi", "--json"])
                .await?;
            if mise_output.status.success() {
                let items: serde_json::Value = serde_json::from_slice(&mise_output.stdout)
                    .context("Invalid JSON from `mise ls pi --json`")?;
                let user_declared = items.as_array().is_some_and(|entries| {
                    entries.iter().any(|entry| {
                        entry.get("source").is_some_and(|source| {
                            !source.is_null() && *source != serde_json::Value::Bool(false)
                        })
                    })
                });
                if !user_declared {
                    if items.as_array().is_some_and(|entries| !entries.is_empty()) {
                        let status = self
                            .run_program(&mise, &["uninstall", "--all", "pi"])
                            .await?;
                        anyhow::ensure!(status.success(), "Failed to uninstall mise pi: {status}");
                    }
                    let status = self.run_program(&mise, &["reshim"]).await?;
                    anyhow::ensure!(status.success(), "Failed to run mise reshim: {status}");
                }
            }
        }
        Ok(())
    }
}

pub(super) fn remove_shipped_media_launchers(
    applications: &Path,
    shipped_digests: &[&str],
) -> Result<bool> {
    use std::io::Read;

    const MAX_LAUNCHER_BYTES: u64 = 64 * 1024;
    let directory = match std::fs::symlink_metadata(applications) {
        Ok(directory) => directory,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error).context("Cannot inspect the desktop application directory");
        }
    };
    if !directory.is_dir() {
        return Ok(false);
    }
    for name in ["imv.desktop", "mpv.desktop"] {
        let path = applications.join(name);
        let file = match File::options()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(&path)
        {
            Ok(file) => file,
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    || error.raw_os_error() == Some(nix::libc::ELOOP) =>
            {
                continue;
            }
            Err(error) => return Err(error).with_context(|| format!("Cannot inspect {name}")),
        };
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() > MAX_LAUNCHER_BYTES {
            continue;
        }
        let mut contents = Vec::new();
        file.take(MAX_LAUNCHER_BYTES + 1)
            .read_to_end(&mut contents)?;
        use sha2::{Digest, Sha256};
        let digest = hex::encode(Sha256::digest(&contents));
        if contents.len() as u64 <= MAX_LAUNCHER_BYTES && shipped_digests.contains(&digest.as_str())
        {
            let current = std::fs::symlink_metadata(&path)?;
            anyhow::ensure!(
                current.is_file()
                    && current.dev() == metadata.dev()
                    && current.ino() == metadata.ino()
                    && current.mtime() == metadata.mtime()
                    && current.mtime_nsec() == metadata.mtime_nsec()
                    && current.ctime() == metadata.ctime()
                    && current.ctime_nsec() == metadata.ctime_nsec(),
                "Desktop entry {name} changed while it was being checked"
            );
            std::fs::remove_file(path)
                .with_context(|| format!("Cannot remove the old Omarchy launcher {name}"))?;
        }
    }
    Ok(true)
}

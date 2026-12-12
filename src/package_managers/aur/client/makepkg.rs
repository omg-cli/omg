//! Prepare and launch bubblewrap, chroot and native AUR builds.

use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{Context, Result};
use tokio::process::Command;

use super::build_env::MakepkgEnv;
use super::build_process::BuildIsolation;
use super::{AurClient, ReviewedSource};
use crate::config::AurBuildMethod;
use crate::core::paths;
use crate::package_managers::aur::error::AurError;
use crate::package_managers::aur::utils::{build_user, is_symlink, validate_path_inside};
use crate::package_managers::aur_sources::{
    download_sources, http_sources, prefetch_vcs_sources, vcs_sources,
};

pub(super) const SANDBOX_FAKEROOT_ENV: (&str, &str) = ("FAKEROOTDONTTRYCHOWN", "1");

// makepkg records BUILDDIR in .BUILDINFO; physical invocation storage stays private.
pub(super) const SANDBOX_BUILD_ROOT: &str = "/omg-build";

pub(super) fn sandbox_build_root(mount_destinations: &[&Path]) -> Result<PathBuf> {
    (0..=mount_destinations.len())
        .map(|index| {
            if index == 0 {
                PathBuf::from(SANDBOX_BUILD_ROOT)
            } else {
                PathBuf::from(format!("{SANDBOX_BUILD_ROOT}-{index}"))
            }
        })
        .find(|candidate| {
            mount_destinations.iter().all(|destination| {
                !destination.starts_with(candidate) && !candidate.starts_with(destination)
            })
        })
        .context("Sandbox build root overlaps an existing mount")
}

/// Give PKGBUILD-driven processes a minimal deterministic environment.
/// Credentials, agent sockets, language injection paths, and caller-specific
/// tokens are absent because the command starts from `env_clear`.
pub(super) fn configure_build_environment(command: &mut Command, home: &Path, user: &str) {
    command
        .env_clear()
        .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/bin")
        .env("HOME", home)
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("USER", user)
        .env("LOGNAME", user)
        .env("LANG", "C.UTF-8")
        .env("LC_ALL", "C.UTF-8");
}

pub(super) fn native_build_command() -> Result<Command> {
    let mut command = Command::new(crate::core::privilege::root_controlled_program_path(
        "setpriv",
    )?);
    command
        .args(["--no-new-privs", "--"])
        .arg(crate::core::privilege::root_controlled_program_path(
            "setsid",
        )?)
        .args(["-w", "makepkg"]);
    Ok(command)
}

pub(super) fn chroot_build_command(
    secure_makepkg: bool,
    resolve_program: impl Fn(&str) -> Result<PathBuf>,
) -> Result<Command> {
    let mut command = Command::new(resolve_program("setsid")?);
    command.args(["-w", "--"]).stdin(Stdio::null());
    if let Ok(pkgctl) = resolve_program("pkgctl") {
        command.arg(pkgctl).arg("build");
        if secure_makepkg {
            command.arg("--clean");
        }
    } else if let Ok(makechrootpkg) = resolve_program("makechrootpkg") {
        command
            .arg(makechrootpkg)
            .args(["-r", "/var/lib/archbuild", "--"]);
    } else {
        anyhow::bail!(
            "Chroot build requires devtools (pkgctl/makechrootpkg). Install devtools or choose bubblewrap/native."
        );
    }
    Ok(command)
}

pub(super) fn sandbox_command(home: &Path, user: &str) -> Result<Command> {
    sandbox_command_with(
        home,
        user,
        crate::core::privilege::root_controlled_program_path,
    )
}

pub(super) fn sandbox_command_with(
    home: &Path,
    user: &str,
    resolve: impl FnOnce(&str) -> Result<PathBuf>,
) -> Result<Command> {
    let mut command = Command::new(resolve("bwrap")?);
    configure_build_environment(&mut command, home, user);
    command.args([
        "--clearenv",
        "--share-net",
        "--unshare-pid",
        "--unshare-ipc",
        "--new-session",
        "--die-with-parent",
    ]);
    Ok(command)
}

/// Make `/etc/resolv.conf` usable when it points outside the read-only `/etc`
/// mount, as systemd-resolved and NetworkManager commonly do under `/run`.
pub(super) fn configure_sandbox_resolver(command: &mut Command) -> Result<()> {
    configure_sandbox_resolver_at(command, "/etc/resolv.conf".as_ref())
}

pub(super) fn configure_sandbox_resolver_at(
    command: &mut Command,
    resolver_config: &Path,
) -> Result<()> {
    let resolver = match resolver_config.canonicalize() {
        Ok(resolved) => resolved,
        // A host without a resolver (container, offline chroot, dangling
        // symlink to an unmounted /run) has nothing to bind; skipping keeps
        // the sandbox identical to the host instead of failing every build.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "Failed to resolve {} for the AUR sandbox",
                    resolver_config.display()
                )
            });
        }
    };
    if resolver.starts_with("/etc") {
        return Ok(());
    }
    anyhow::ensure!(
        resolver.is_file(),
        "AUR sandbox resolver target is not a file: {}",
        resolver.display()
    );

    let mut parents: Vec<_> = resolver
        .parent()
        .into_iter()
        .flat_map(Path::ancestors)
        .filter(|path| *path != Path::new("/"))
        .collect();
    parents.reverse();
    for parent in parents {
        command.arg("--dir").arg(parent);
    }
    command.arg("--ro-bind").arg(&resolver).arg(&resolver);
    Ok(())
}

fn build_identity() -> (String, PathBuf) {
    let user =
        build_user().unwrap_or_else(|| whoami::username().unwrap_or_else(|_| "nobody".into()));
    let home = std::env::var_os("SUDO_HOME")
        .map(PathBuf::from)
        .or_else(home::home_dir)
        .unwrap_or_else(|| PathBuf::from(format!("/home/{user}")));
    (user, home)
}

impl AurClient {
    pub(super) async fn run_build(
        &self,
        pkg_dir: &Path,
        env: &MakepkgEnv,
        package: &str,
        source: &ReviewedSource,
    ) -> Result<std::process::ExitStatus> {
        self.settings.aur.validate_security_profile()?;
        if !self.settings.aur.allow_network {
            let metadata = source.optional_srcinfo()?;
            let sources = metadata.as_deref().map_or_else(Vec::new, http_sources);
            let summary = download_sources(sources, &env.srcdest).await;
            anyhow::ensure!(
                summary.failed == 0,
                "AUR source prefetch failed; build networking is disabled. Cache the declared sources before retrying."
            );

            // VCS sources (git+, svn+, …) are fetched by makepkg with a VCS
            // client, which cannot reach the network inside the sandbox. Mirror
            // the ones omg can reproduce into SRCDEST, and fail with an
            // actionable message for the rest instead of letting makepkg
            // surface a bare DNS failure from inside the namespace.
            let vcs_sources = metadata.as_deref().map_or_else(Vec::new, vcs_sources);
            if !vcs_sources.is_empty() {
                let vcs = prefetch_vcs_sources(&vcs_sources, &env.srcdest).await;
                anyhow::ensure!(
                    vcs.needs_network.is_empty(),
                    "AUR package '{package}' declares VCS sources that must be fetched while building, \
                     but build networking is disabled and no cached copy exists in SRCDEST: {}. \
                     Set 'aur.allow_network = true' (or pre-populate SRCDEST) and retry.",
                    vcs.needs_network.join(", ")
                );
            }
        }
        match self.settings.aur.build_method {
            AurBuildMethod::Bubblewrap => self.run_sandboxed_makepkg(pkg_dir, env, package).await,
            AurBuildMethod::Chroot => self.run_chroot_build(pkg_dir, env, package).await,
            AurBuildMethod::Native => {
                if !self.settings.aur.allow_unsafe_builds {
                    anyhow::bail!(
                        "Native AUR builds are disabled. Enable 'aur.allow_unsafe_builds' or use bubblewrap/chroot."
                    );
                }
                self.run_native_makepkg(pkg_dir, env, package).await
            }
        }
    }

    /// Run makepkg with bubblewrap sandboxing if available
    /// Falls back to regular makepkg if bwrap is not installed and unsafe builds are allowed
    async fn run_sandboxed_makepkg(
        &self,
        pkg_dir: &Path,
        env: &MakepkgEnv,
        package: &str,
    ) -> Result<std::process::ExitStatus> {
        let bwrap_available = crate::core::privilege::root_controlled_program_path("bwrap").is_ok();

        if bwrap_available {
            tracing::info!("Using bubblewrap sandbox for secure AUR build");

            // Repository dependencies were installed before entering the
            // sandbox; the untrusted build itself receives no sudo-capable TTY.

            // - Read-only bind: /usr, /etc, /lib, /lib64
            // - Writable: Build directory, /tmp
            // - Minimal device access

            // Security: Canonicalize all writable paths to prevent symlink-based sandbox escapes
            // An attacker could create symlink: ~/.cache/omg/aur/evil -> /etc
            // Without this check, we'd bind /etc as writable inside the sandbox
            // Validate pkg_dir isn't a symlink and is inside build_dir.
            // Fails closed: an uninspectable path is rejected, not trusted.
            if is_symlink(pkg_dir)
                .context("Security: Cannot inspect package directory (potential sandbox escape)")?
            {
                anyhow::bail!(
                    "Security: Package directory is a symlink (potential sandbox escape): {}",
                    pkg_dir.display()
                );
            }
            validate_path_inside(&self.build_dir, pkg_dir)?;

            // Canonicalize all writable bind mount paths
            let pkg_dir_canonical = pkg_dir
                .canonicalize()
                .with_context(|| format!("Failed to canonicalize: {}", pkg_dir.display()))?;
            let pkgdest_canonical = env.pkgdest.canonicalize().with_context(|| {
                format!("Failed to canonicalize pkgdest: {}", env.pkgdest.display())
            })?;
            let srcdest_canonical = env.srcdest.canonicalize().with_context(|| {
                format!("Failed to canonicalize srcdest: {}", env.srcdest.display())
            })?;
            let builddir_canonical = env.builddir.canonicalize().with_context(|| {
                format!(
                    "Failed to canonicalize builddir: {}",
                    env.builddir.display()
                )
            })?;

            // Verify all writable paths are inside user's cache directory (not /etc, /root, etc.)
            let cache_base = paths::cache_dir().canonicalize().with_context(|| {
                format!(
                    "Failed to canonicalize cache directory: {}",
                    paths::cache_dir().display()
                )
            })?;
            for (name, path) in [
                ("pkgdest", &pkgdest_canonical),
                ("srcdest", &srcdest_canonical),
                ("builddir", &builddir_canonical),
            ] {
                if !path.starts_with(&cache_base) {
                    anyhow::bail!(
                        "Security: {} escapes cache directory!\n  Path: {}\n  Allowed: {}/*",
                        name,
                        path.display(),
                        cache_base.display()
                    );
                }
            }
            let compiler_cache_mounts =
                Self::sandbox_cache_mounts(&cache_base, &env.compiler_cache_dirs)?;
            let pgp_home = env
                .pgp_home
                .as_ref()
                .map(|home| {
                    home.path().canonicalize().with_context(|| {
                        format!(
                            "Failed to canonicalize package-scoped PGP keyring: {}",
                            home.path().display()
                        )
                    })
                })
                .transpose()?;
            if let Some(path) = &pgp_home {
                anyhow::ensure!(
                    path.starts_with(&cache_base),
                    "Security: package-scoped PGP keyring escapes cache directory: {}",
                    path.display()
                );
            }

            let pkg_dir_str = pkg_dir_canonical.to_string_lossy();
            let (build_user_name, home) = build_identity();

            let pkgdest_str = pkgdest_canonical.to_string_lossy();
            let srcdest_str = srcdest_canonical.to_string_lossy();
            let builddir_str = builddir_canonical.to_string_lossy();
            let pacman_db_dir = paths::pacman_db_dir_result()?;
            let pacman_db_dir_str = pacman_db_dir.to_string_lossy();
            let pacman_cache_root = paths::pacman_cache_root_dir_result()?;
            let pacman_cache_root_str = pacman_cache_root.to_string_lossy();
            let home_str = home.to_string_lossy();
            let mut mount_destinations = vec![
                home.as_path(),
                pkg_dir_canonical.as_path(),
                pkgdest_canonical.as_path(),
                srcdest_canonical.as_path(),
                pacman_db_dir.as_path(),
                pacman_cache_root.as_path(),
            ];
            mount_destinations.extend(compiler_cache_mounts.iter().map(PathBuf::as_path));
            mount_destinations.extend(pgp_home.as_deref());
            let build_root = sandbox_build_root(&mount_destinations)?;

            // Keep bwrap as omg's direct child for parent-death handling.
            // Its PID namespace makes cancellation kill compiler descendants
            // too; --die-with-parent alone only kills the direct command.
            // --new-session blocks reuse of tty-scoped sudo credentials.
            let mut cmd = sandbox_command(&home, &build_user_name)?;
            if self.settings.aur.allow_network {
                crate::cli::modern_ui::print_warning(
                    "AUR build networking is enabled: untrusted build code can reach host-local and private services.",
                );
            } else {
                cmd.arg("--unshare-net");
            }
            cmd.args([
                "--ro-bind",
                "/usr",
                "/usr",
                "--ro-bind",
                "/etc",
                "/etc",
                "--ro-bind",
                "/lib",
                "/lib",
                "--ro-bind",
                "/lib64",
                "/lib64",
                "--symlink",
                "/usr/bin",
                "/bin",
                "--symlink",
                "/usr/sbin",
                "/sbin",
                "--tmpfs",
            ]);
            cmd.arg(&*home_str);
            configure_sandbox_resolver(&mut cmd)?;

            cmd.args(["--bind"]);
            cmd.arg(&*pkg_dir_str);
            cmd.arg(&*pkg_dir_str);
            cmd.args(["--bind"]);
            cmd.arg(&*pkgdest_str);
            cmd.arg(&*pkgdest_str);
            cmd.args(["--bind"]);
            cmd.arg(&*srcdest_str);
            cmd.arg(&*srcdest_str);
            cmd.args(["--bind"]);
            cmd.arg(&*builddir_str);
            cmd.arg(&build_root);
            for cache_dir in &compiler_cache_mounts {
                cmd.args(["--bind"]);
                cmd.arg(cache_dir);
                cmd.arg(cache_dir);
            }
            if let Some(path) = &pgp_home {
                cmd.args(["--bind"]);
                cmd.arg(path);
                cmd.arg(path);
            }
            cmd.args([
                "--tmpfs",
                "/tmp",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "--ro-bind",
            ]);
            cmd.arg(&*pacman_db_dir_str);
            cmd.arg(&*pacman_db_dir_str);
            cmd.args(["--ro-bind"]);
            cmd.arg(&*pacman_cache_root_str);
            cmd.arg(&*pacman_cache_root_str);
            cmd.arg("--chdir");
            cmd.arg(&*pkg_dir_str);
            for (key, value) in [
                ("HOME", home_str.as_ref()),
                ("XDG_CACHE_HOME", "/tmp/.cache"),
                ("USER", build_user_name.as_str()),
                ("LOGNAME", build_user_name.as_str()),
                ("PATH", "/usr/local/sbin:/usr/local/bin:/usr/bin"),
                ("LANG", "C.UTF-8"),
                ("LC_ALL", "C.UTF-8"),
                SANDBOX_FAKEROOT_ENV,
            ] {
                cmd.args(["--setenv", key, value]);
            }
            cmd.args(["--setenv", "MAKEFLAGS"]);
            cmd.arg(&env.makeflags);
            cmd.args(["--setenv", "PKGDEST"]);
            cmd.arg(&*pkgdest_str);
            cmd.args(["--setenv", "SRCDEST"]);
            cmd.arg(&*srcdest_str);
            cmd.args(["--setenv", "BUILDDIR"]);
            cmd.arg(&build_root);
            if let Some(path) = &pgp_home {
                cmd.args(["--setenv", "GNUPGHOME"]);
                cmd.arg(path);
            }

            for (key, value) in &env.extra_env {
                cmd.args(["--setenv", key, value]);
            }

            // Use sandbox-safe args (no -s since deps installed above)
            let makepkg_args = self.makepkg_args_sandbox();
            cmd.args(["--", "makepkg"]);
            cmd.args(makepkg_args);

            cmd.stdin(Stdio::null());
            self.run_logged_build_command(&mut cmd, package, BuildIsolation::ProcessGroup)
                .await
                .context("Failed to run sandboxed makepkg")
        } else {
            if !self.settings.aur.allow_unsafe_builds {
                return Err(AurError::SandboxUnavailable.into());
            }

            tracing::debug!("bubblewrap not found, using regular makepkg");
            println!(
                "{} Building without sandbox (install 'bubblewrap' for isolation)...",
                crate::cli::style::dim("→")
            );
            self.run_native_makepkg(pkg_dir, env, package).await
        }
    }

    async fn run_native_makepkg(
        &self,
        pkg_dir: &Path,
        env: &MakepkgEnv,
        package: &str,
    ) -> Result<std::process::ExitStatus> {
        let (build_user, build_home) = build_identity();

        // Install and rollback reject root before reaching the build path.
        // Untrusted PKGBUILDs still need an allowlisted environment.
        let mut cmd = native_build_command()?;
        configure_build_environment(&mut cmd, &build_home, &build_user);
        if let Some(pgp_home) = &env.pgp_home {
            cmd.env("GNUPGHOME", pgp_home.path());
        }

        // no_new_privs blocks privilege gains even with global sudo tickets.
        // setsid detaches the authentication TTY and propagates the build status.

        cmd.args(self.makepkg_args())
            .env("MAKEFLAGS", &env.makeflags)
            .env("PKGDEST", &env.pkgdest)
            .env("SRCDEST", &env.srcdest)
            .env("BUILDDIR", &env.builddir);

        for (key, value) in &env.extra_env {
            cmd.env(key, value);
        }

        cmd.current_dir(pkg_dir).stdin(Stdio::null());
        self.run_logged_build_command(&mut cmd, package, BuildIsolation::NativeSession)
            .await
            .context("Failed to run makepkg")
    }

    pub(super) async fn run_chroot_build(
        &self,
        pkg_dir: &Path,
        env: &MakepkgEnv,
        package: &str,
    ) -> Result<std::process::ExitStatus> {
        self.run_chroot_build_with(
            pkg_dir,
            env,
            package,
            crate::core::privilege::root_controlled_program_path,
        )
        .await
    }

    pub(super) async fn run_chroot_build_with(
        &self,
        pkg_dir: &Path,
        env: &MakepkgEnv,
        package: &str,
        resolve_program: impl Fn(&str) -> Result<PathBuf>,
    ) -> Result<std::process::ExitStatus> {
        anyhow::ensure!(
            self.settings.aur.allow_unsafe_builds,
            "Chroot devtools execute AUR recipe code on the host before isolation. Use bubblewrap, or explicitly enable aur.allow_unsafe_builds to accept host code execution."
        );
        crate::cli::modern_ui::print_warning(
            "AUR chroot devtools will execute recipe code on the host as your user before entering the chroot; private build storage does not isolate that host code.",
        );
        anyhow::ensure!(
            self.settings.aur.allow_network,
            "Chroot devtools cannot enforce offline builds; choose bubblewrap or explicitly enable aur.allow_network"
        );
        let mut cmd = chroot_build_command(self.settings.aur.secure_makepkg, resolve_program)?;

        let (build_user, build_home) = build_identity();
        configure_build_environment(&mut cmd, &build_home, &build_user);
        if let Some(pgp_home) = &env.pgp_home {
            cmd.env("GNUPGHOME", pgp_home.path());
        }
        cmd.current_dir(pkg_dir)
            .env("MAKEFLAGS", &env.makeflags)
            .env("PKGDEST", &env.pkgdest)
            .env("SRCDEST", &env.srcdest)
            .env("BUILDDIR", &env.builddir);
        for (key, value) in &env.extra_env {
            cmd.env(key, value);
        }

        self.run_logged_build_command(&mut cmd, package, BuildIsolation::NativeSession)
            .await
            .context("Failed to run chroot build")
    }

    pub(super) fn makepkg_args(&self) -> Vec<&'static str> {
        let mut args = vec!["--noconfirm", "-f", "--needed"];
        if self.settings.aur.secure_makepkg {
            args.push("--cleanbuild");
        }
        args
    }

    /// Makepkg args for sandboxed builds (no -s since deps are pre-installed)
    pub(super) fn makepkg_args_sandbox(&self) -> Vec<&'static str> {
        let mut args = vec!["--noconfirm", "-f"];
        if self.settings.aur.secure_makepkg {
            args.push("--cleanbuild");
        }
        args
    }

    pub(super) fn sandbox_cache_mounts(
        cache_base: &Path,
        cache_dirs: &[PathBuf],
    ) -> Result<Vec<PathBuf>> {
        let cache_base = cache_base.canonicalize().with_context(|| {
            format!(
                "Failed to canonicalize cache directory: {}",
                cache_base.display()
            )
        })?;
        let mut mounts = Vec::with_capacity(cache_dirs.len());

        for cache_dir in cache_dirs {
            let canonical = cache_dir.canonicalize().with_context(|| {
                format!(
                    "Failed to canonicalize compiler cache directory: {}",
                    cache_dir.display()
                )
            })?;
            anyhow::ensure!(
                canonical.starts_with(&cache_base),
                "Security: compiler cache directory escapes cache directory: {}",
                canonical.display()
            );
            if !mounts.contains(&canonical) {
                mounts.push(canonical);
            }
        }

        Ok(mounts)
    }
}

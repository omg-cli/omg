//! Private per-invocation storage, compiler settings and reproducible timestamps.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::{AurClient, ReviewedSource};
use crate::core::paths;
use crate::package_managers::aur::utils::{create_dir_as_user_sync, original_user};

pub(super) struct MakepkgEnv {
    // Own the private invocation tree until archives have been sealed.
    pub(super) _invocation: tempfile::TempDir,
    pub(super) makeflags: String,
    pub(super) pkgdest: PathBuf,
    pub(super) srcdest: PathBuf,
    pub(super) builddir: PathBuf,
    pub(super) compiler_cache_dirs: Vec<PathBuf>,
    pub(super) extra_env: Vec<(String, String)>,
    pub(super) pgp_home: Option<tempfile::TempDir>,
}

pub(super) fn reproducible_source_epoch(source_digest: &str) -> Result<String> {
    let prefix = source_digest
        .get(..16)
        .context("Reviewed AUR source digest is truncated")?;
    let value = u64::from_str_radix(prefix, 16).context("Reviewed AUR source digest is invalid")?;
    // SOURCE_DATE_EPOCH is the reproducible-build ecosystem's standard input
    // for timestamps that would otherwise vary between builds. Deriving it
    // solely from the reviewed source preserves that invariant without trusting
    // repository-controlled Git metadata.
    // https://reproducible-builds.org/specs/source-date-epoch/
    // Arch makepkg unifies source/package mtimes and package metadata when this
    // variable is set: https://man.archlinux.org/man/makepkg.8#REPRODUCIBILITY
    Ok((946_684_800_u64 + value % 1_577_923_200).to_string())
}

pub(super) fn set_reproducible_source_epoch(
    env: &mut MakepkgEnv,
    source: &ReviewedSource,
) -> Result<()> {
    env.extra_env.retain(|(key, _)| key != "SOURCE_DATE_EPOCH");
    env.extra_env.push((
        "SOURCE_DATE_EPOCH".to_owned(),
        reproducible_source_epoch(&source.digest)?,
    ));
    Ok(())
}

/// Change only the newly created invocation directory, using its open handle.
/// Children must be created after this succeeds when setup was elevated.
pub(super) fn prepare_invocation_directory(
    path: &Path,
    owner: Option<(nix::unistd::Uid, nix::unistd::Gid)>,
) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let directory = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let metadata = directory.metadata()?;
    anyhow::ensure!(
        metadata.is_dir()
            && metadata.uid() == nix::unistd::geteuid().as_raw()
            && metadata.mode() & 0o777 == 0o700,
        "AUR invocation must be a private directory owned by its creator"
    );
    if let Some((uid, gid)) = owner {
        nix::unistd::fchown(&directory, Some(uid), Some(gid))
            .context("Failed to assign the private AUR invocation to the build user")?;
        let metadata = directory.metadata()?;
        anyhow::ensure!(
            metadata.uid() == uid.as_raw()
                && metadata.gid() == gid.as_raw()
                && metadata.mode() & 0o777 == 0o700,
            "AUR invocation ownership or permissions did not match the build user"
        );
    }
    Ok(())
}

pub(super) fn compiler_job_flags(
    configured: Option<&str>,
    env_makeflags: Option<&str>,
    cpu_jobs: usize,
    concurrent_builds: usize,
) -> String {
    if let Some(flags) = configured.filter(|flags| !flags.is_empty()) {
        return flags.to_string();
    }
    if let Some(flags) = env_makeflags.filter(|flags| !flags.is_empty()) {
        return flags.to_string();
    }
    let per_build = cpu_jobs.saturating_div(concurrent_builds.max(1)).max(1);
    if per_build > 1 {
        format!("-j{per_build}")
    } else {
        String::new()
    }
}

impl AurClient {
    pub(super) async fn makepkg_env(&self, pkg_dir: &Path) -> Result<MakepkgEnv> {
        let client = self.clone();
        let pkg_dir = pkg_dir.to_path_buf();
        self.blocking_build_work(move || client.makepkg_env_sync(&pkg_dir))
            .await
            .context("AUR build environment task failed")
    }

    fn makepkg_env_sync(&self, pkg_dir: &Path) -> Result<MakepkgEnv> {
        let jobs = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
        let concurrent = self.settings.aur.build_concurrency.max(1);
        let makeflags = compiler_job_flags(
            self.settings.aur.makeflags.as_deref(),
            std::env::var("MAKEFLAGS").ok().as_deref(),
            jobs,
            concurrent,
        );

        // No recipe receives a shared writable cache. A failed or concurrent
        // build must never leave selectable outputs for a different invocation.
        let invocation_base = paths::cache_dir().join("_aur-invocations");
        create_dir_as_user_sync(&invocation_base)?;
        use std::os::unix::fs::PermissionsExt;
        // tempfile's directory default follows the process umask. Request
        // private permissions at creation, before any ownership handoff.
        let invocation = tempfile::Builder::new()
            .prefix("build-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(&invocation_base)?;
        let owner = original_user()
            .map(|name| {
                let account = nix::unistd::User::from_name(&name)?
                    .with_context(|| format!("Original user '{name}' has no system account"))?;
                Ok::<_, anyhow::Error>((account.uid, account.gid))
            })
            .transpose()?;
        prepare_invocation_directory(invocation.path(), owner)?;
        let invocation_path = invocation.path().canonicalize()?;
        let checkout = pkg_dir.canonicalize()?;
        anyhow::ensure!(
            !invocation_path.starts_with(&checkout) && !checkout.starts_with(&invocation_path),
            "AUR checkout overlaps private invocation storage"
        );
        let pkgdest = invocation_path.join("packages");
        let srcdest = invocation_path.join("sources");
        let builddir = invocation_path
            .join("build")
            .join(pkg_dir.file_name().context("Missing AUR checkout name")?);
        create_dir_as_user_sync(&pkgdest)?;
        create_dir_as_user_sync(&srcdest)?;
        create_dir_as_user_sync(&builddir)?;
        if self.settings.aur.cache_builds
            || self.settings.aur.pkgdest.is_some()
            || self.settings.aur.srcdest.is_some()
            || self.settings.aur.ccache_dir.is_some()
            || self.settings.aur.sccache_dir.is_some()
        {
            tracing::warn!(
                "AUR builds use private invocation storage; persistent build/source/compiler caches and custom cache destinations are disabled"
            );
        }

        let mut compiler_cache_dirs = Vec::new();
        let mut extra_env = Vec::new();

        if self.settings.aur.enable_ccache {
            let ccache_dir = invocation_path.join("ccache");
            create_dir_as_user_sync(&ccache_dir)?;
            let ccache_dir = ccache_dir.canonicalize().with_context(|| {
                format!(
                    "Failed to canonicalize ccache directory: {}",
                    ccache_dir.display()
                )
            })?;
            compiler_cache_dirs.push(ccache_dir.clone());
            extra_env.push((
                "CCACHE_DIR".to_string(),
                ccache_dir.to_string_lossy().into_owned(),
            ));
            extra_env.push((
                "CCACHE_BASEDIR".to_string(),
                pkg_dir.to_string_lossy().into_owned(),
            ));
        }

        if self.settings.aur.enable_sccache {
            let sccache_dir = invocation_path.join("sccache");
            create_dir_as_user_sync(&sccache_dir)?;
            let sccache_dir = sccache_dir.canonicalize().with_context(|| {
                format!(
                    "Failed to canonicalize sccache directory: {}",
                    sccache_dir.display()
                )
            })?;
            if !compiler_cache_dirs.contains(&sccache_dir) {
                compiler_cache_dirs.push(sccache_dir.clone());
            }
            extra_env.push(("RUSTC_WRAPPER".to_string(), "sccache".to_string()));
            extra_env.push((
                "SCCACHE_DIR".to_string(),
                sccache_dir.to_string_lossy().into_owned(),
            ));
        }

        Ok(MakepkgEnv {
            _invocation: invocation,
            makeflags,
            pkgdest,
            srcdest,
            builddir,
            compiler_cache_dirs,
            extra_env,
            pgp_home: None,
        })
    }
}

//! Compiles the production mise modules independently of platform package backends.
#![allow(dead_code)]

mod core {
    pub(crate) mod privilege {
        use anyhow::Result;
        use std::path::{Path, PathBuf};

        const SYSTEM_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

        pub(crate) fn root_controlled_program_path(program: &str) -> Result<PathBuf> {
            let input = Path::new(program);
            let candidates = if input.is_absolute() {
                vec![input.to_path_buf()]
            } else {
                anyhow::ensure!(
                    input.components().count() == 1,
                    "Invalid system program: {program}"
                );
                SYSTEM_PATH
                    .split(':')
                    .map(|dir| Path::new(dir).join(input))
                    .collect()
            };
            for candidate in candidates {
                let Ok(canonical) = candidate.canonicalize() else {
                    continue;
                };
                let Ok(meta) = std::fs::metadata(&canonical) else {
                    continue;
                };
                if !meta.is_file() {
                    continue;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt as _;
                    if meta.uid() == 0 && meta.mode() & 0o022 == 0 && meta.mode() & 0o111 != 0 {
                        return Ok(canonical);
                    }
                }
                #[cfg(not(unix))]
                {
                    return Ok(canonical);
                }
            }
            anyhow::bail!("System program not found in trusted directories: {program}")
        }
    }

    pub(crate) mod safe_ops {
        use anyhow::{Context, Result};
        use std::io::Read as _;
        use std::path::Path;

        pub(crate) fn read_bounded_regular_file_with_owner(
            path: &Path,
            max_bytes: u64,
            label: &str,
            ancestor_euid: Option<u32>,
        ) -> Result<Option<String>> {
            #[cfg(not(unix))]
            match std::fs::symlink_metadata(path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    anyhow::bail!(
                        "{label} must not be a symlink (not a regular file): {}",
                        path.display()
                    );
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("Failed to stat {label}: {}", path.display()));
                }
            }

            let mut options = std::fs::OpenOptions::new();
            options.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.custom_flags(
                    nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC,
                );
            }
            let file = match options.open(path) {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                #[cfg(unix)]
                Err(error) if error.raw_os_error() == Some(nix::libc::ELOOP) => {
                    anyhow::bail!(
                        "{label} must not be a symlink (not a regular file): {}",
                        path.display()
                    );
                }
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("Failed to stat {label}: {}", path.display()));
                }
            };
            let metadata = file
                .metadata()
                .with_context(|| format!("Failed to stat {label}: {}", path.display()))?;
            anyhow::ensure!(
                metadata.is_file(),
                "{label} {} is not a regular file; refusing to load",
                path.display()
            );
            #[cfg(unix)]
            if let Some(euid) = ancestor_euid {
                use std::os::unix::fs::MetadataExt as _;
                let uid = metadata.uid();
                let mode = metadata.mode();
                if (uid != euid && uid != 0) || (mode & 0o022 != 0) {
                    let display_path = path.display();
                    let mode_bits = mode & 0o7777;
                    tracing::warn!(
                        "Ignoring untrusted ancestor configuration file {display_path} (uid={uid}, mode={mode_bits:o})"
                    );
                    return Ok(None);
                }
            }
            #[cfg(not(unix))]
            let _ = ancestor_euid;

            let capacity = usize::try_from(metadata.len().min(max_bytes)).unwrap_or(0);
            let mut buffer = Vec::with_capacity(capacity.saturating_add(1));
            file.take(max_bytes.saturating_add(1))
                .read_to_end(&mut buffer)
                .with_context(|| format!("Failed to read {label}: {}", path.display()))?;
            anyhow::ensure!(
                buffer.len() as u64 <= max_bytes,
                "{label} {} exceeds {} bytes; refusing to load",
                path.display(),
                max_bytes
            );
            let content = String::from_utf8(buffer)
                .with_context(|| format!("{label} {} is not valid UTF-8", path.display()))?;
            Ok(Some(content))
        }
    }
}

mod hooks {
    pub(crate) fn posix_single_quoted(value: &str) -> String {
        format!("'{}'", value.replace('\'', r"'\''"))
    }
}

#[path = "../../../src/config/mise_config.rs"]
mod mise_config;
#[path = "../../../src/config/mise_env.rs"]
mod mise_env;
#[path = "../../../src/config/mise_tasks.rs"]
mod mise_tasks;
#[path = "../../../src/config/mise_tools.rs"]
mod mise_tools;

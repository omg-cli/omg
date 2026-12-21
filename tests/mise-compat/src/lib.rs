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

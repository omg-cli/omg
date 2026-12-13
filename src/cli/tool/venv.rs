//! Distinguish virtualenv plumbing from Python tools and relocate entry points.

use anyhow::{Context, Result};
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

/// Whether `name` is base-environment plumbing of a Python virtualenv rather
/// than an installed tool's entry point (`python`, pip, activate variants).
pub(super) fn is_venv_base_tool(name: &std::ffi::OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    let name = name.strip_suffix(".exe").unwrap_or(name);
    name == "pip"
        || name == "pip3"
        || name.starts_with("pip3.")
        || name.starts_with("python")
        || name.starts_with("pydoc")
        || matches!(
            name,
            "activate" | "activate.csh" | "activate.fish" | "Activate.ps1"
        )
}

pub(super) fn is_venv_base_entry(install_dir: &Path, path: &Path) -> Result<bool> {
    let Some(name) = path.file_name() else {
        return Ok(false);
    };
    if is_venv_base_tool(name) {
        return Ok(true);
    }
    if name != "𝜋thon" {
        return Ok(false);
    }
    // CPython 3.14's UTF-8 alias is interpreter plumbing only when it points
    // to (or is an exact contained copy of) this venv's recorded base Python.
    let mut config = String::new();
    fs::File::open(install_dir.join("pyvenv.cfg"))?
        .take(64 * 1024)
        .read_to_string(&mut config)?;
    let Some(base) = config.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        (key.trim() == "executable").then(|| PathBuf::from(value.trim()))
    }) else {
        return Ok(false);
    };
    let base = fs::canonicalize(base)?;
    let target = fs::canonicalize(path)?;
    if !fs::metadata(&base)?.is_file() || !fs::metadata(&target)?.is_file() {
        return Ok(false);
    }
    if target == base {
        return Ok(true);
    }
    if !target.starts_with(fs::canonicalize(install_dir)?) {
        return Ok(false);
    }
    let mut alias = fs::File::open(target)?;
    let mut python = fs::File::open(base)?;
    if alias.metadata()?.len() != python.metadata()?.len() {
        return Ok(false);
    }
    let mut alias_chunk = [0_u8; 8192];
    let mut python_chunk = [0_u8; 8192];
    loop {
        let length = alias.read(&mut alias_chunk)?;
        python.read_exact(&mut python_chunk[..length])?;
        if alias_chunk[..length] != python_chunk[..length] {
            return Ok(false);
        }
        if length == 0 {
            return Ok(true);
        }
    }
}

pub(crate) fn relocate_venv_entry_points(staging_dir: &Path, install_dir: &Path) -> Result<()> {
    use std::io::{Seek as _, Write as _};

    if !staging_dir.join("pyvenv.cfg").is_file() {
        return Ok(());
    }
    let old = staging_dir
        .to_str()
        .context("Non-UTF-8 venv staging path")?;
    let new = install_dir
        .to_str()
        .context("Non-UTF-8 venv install path")?;
    let old_interpreter = format!("{old}/bin/python");
    for entry in fs::read_dir(staging_dir.join("bin"))? {
        let path = entry?.path();
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_file() {
            continue;
        }
        let mut file = fs::File::open(&path)?;
        let mut prefix = Vec::new();
        (&mut file).take(4096).read_to_end(&mut prefix)?;
        // Only interpreter headers are relocation metadata. Never rewrite a
        // package's script body or binary content that mentions the old path.
        let header_len = prefix
            .iter()
            .enumerate()
            .filter(|(_, byte)| **byte == b'\n')
            .nth(2)
            .map_or(prefix.len(), |(offset, _)| offset + 1);
        let Ok(header) = std::str::from_utf8(&prefix[..header_len]) else {
            continue;
        };
        let direct = header.starts_with(&format!("#!{old_interpreter}"));
        let trampoline = header.starts_with("#!/bin/sh\n'''exec' ")
            && header
                .lines()
                .nth(1)
                .is_some_and(|line| line.contains(&old_interpreter));
        if !direct && !trampoline {
            continue;
        }
        let first_line_end = header.find('\n').map_or(header.len(), |offset| offset + 1);
        let replace_end = if direct {
            first_line_end
        } else {
            first_line_end
                + header[first_line_end..]
                    .find('\n')
                    .map_or(header.len() - first_line_end, |offset| offset + 1)
        };
        let relocated = header[..replace_end].replace(old, new);
        let mut temp = tempfile::NamedTempFile::new_in(staging_dir.join("bin"))?;
        temp.write_all(relocated.as_bytes())?;
        file.seek(std::io::SeekFrom::Start(replace_end as u64))?;
        std::io::copy(&mut file, &mut temp)?;
        temp.as_file().set_permissions(metadata.permissions())?;
        temp.as_file().sync_all()?;
        temp.persist(&path)
            .with_context(|| format!("Relocate venv entry point {}", path.display()))?;
    }
    Ok(())
}

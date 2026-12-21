//! Shell hook system for PATH modification
//!
//! Implements fast shell-hook PATH switching for native runtimes.
//! This is the default and fastest method - shims are optional fallback.

pub mod completions;
mod detect;
mod resolve;
mod templates;

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::core::paths;

use self::detect::detect_versions_for_hook;
#[cfg(test)]
use self::detect::{
    detect_versions_with_env, parse_global_json_file, parse_go_mod_file, parse_tool_versions_file,
    read_pin_file,
};
#[cfg(test)]
use self::resolve::{
    flat_version_bin_path, node_version_bin_path, nvm_node_bin, resolve_installed_version_req,
    resolve_node_bin_path, resolve_nvm_alias, selected_runtime_paths_in, validated_runtime_bin_dir,
};
use self::templates::{BASH_HOOK, FISH_HOOK, ZSH_HOOK, fish_single_quoted};

pub use self::detect::{detect_versions, get_active_versions};
pub use self::resolve::build_path_additions;
pub(crate) use self::resolve::{normalize_version_req, selected_runtime_paths};
pub(crate) use self::templates::posix_single_quoted;

/// Print the shell hook script to be added to shell rc file
///
/// Usage: eval "$(omg hook zsh)"
pub fn print_hook(shell: &str) -> Result<()> {
    let normalized = shell.to_lowercase();
    let script = match normalized.as_str() {
        "zsh" => ZSH_HOOK,
        "bash" => BASH_HOOK,
        "fish" => FISH_HOOK,
        _ => {
            anyhow::bail!("Unsupported shell: {shell}. Supported: zsh, bash, fish");
        }
    };
    let status_path = paths::fast_status_path().to_string_lossy().into_owned();
    let quoted_status_path = if normalized == "fish" {
        fish_single_quoted(&status_path)
    } else {
        posix_single_quoted(&status_path)
    };

    println!(
        "{}",
        script.replace("__OMG_STATUS_FILE__", &quoted_status_path)
    );
    Ok(())
}

fn hook_line(shell: &str) -> String {
    match shell.to_lowercase().as_str() {
        "fish" => "omg hook fish | source".to_string(),
        other => format!("eval \"$(omg hook {other})\""),
    }
}

fn without_hook(content: &str, shell: &str) -> String {
    let hook = hook_line(shell);
    let mut kept: Vec<&str> = Vec::new();
    for line in content.split_inclusive('\n') {
        if line.trim() != hook {
            kept.push(line);
            continue;
        }
        // Only remove daemon startup when it belongs to the block written by omg init.
        match kept.as_slice() {
            [.., header, comment, command]
                if header.trim() == "# OMG shell integration"
                    && comment.trim()
                        == "# Start OMG daemon if not running (for 22x faster searches)"
                    && command.trim() == "omg daemon >/dev/null 2>&1 &" =>
            {
                kept.truncate(kept.len() - 3);
            }
            [.., header]
                if matches!(
                    header.trim(),
                    "# OMG shell integration" | "# OMG Package Manager"
                ) =>
            {
                kept.pop();
            }
            _ => {}
        }
    }
    kept.concat()
}

fn rc_file_for_shell(shell: &str) -> Result<PathBuf> {
    let home = dirs::home_dir().context("No home directory for shell hook removal")?;
    let relative = match shell.to_lowercase().as_str() {
        "bash" => ".bashrc",
        "zsh" => ".zshrc",
        "fish" => ".config/fish/config.fish",
        _ => anyhow::bail!("Unsupported shell: {shell}. Supported: zsh, bash, fish"),
    };
    Ok(home.join(relative))
}

/// Remove OMG shell integration lines from the shell's rc file, keeping a
/// `.omg-backup` copy. Returns whether anything was removed.
///
/// Refuses symlink-managed rc files instead of replacing their link with a copy.
pub fn remove_hook(shell: &str) -> Result<bool> {
    let rc = rc_file_for_shell(shell)?;
    let metadata = match fs::symlink_metadata(&rc) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error).with_context(|| format!("Failed to inspect {}", rc.display()));
        }
    };
    anyhow::ensure!(
        !metadata.file_type().is_symlink(),
        "Refusing to replace symlink-managed shell config {}. Remove the OMG hook lines from its managed source instead.",
        rc.display()
    );
    anyhow::ensure!(
        metadata.is_file(),
        "Shell config must be a regular file: {}",
        rc.display()
    );
    let content = fs::read_to_string(&rc)
        .with_context(|| format!("Failed to read shell config {}", rc.display()))?;
    let rewritten = without_hook(&content, shell);
    if rewritten == content {
        return Ok(false);
    }
    let backup = rc.with_file_name(format!(
        "{}.omg-backup",
        rc.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default()
    ));
    crate::core::safe_ops::atomic_write_file_sync(&backup, content.as_bytes())
        .with_context(|| format!("Failed to back up {} to {}", rc.display(), backup.display()))?;
    crate::core::safe_ops::atomic_write_file_sync(&rc, rewritten)
        .with_context(|| format!("Failed to rewrite {}", rc.display()))?;
    Ok(true)
}

/// Called by shell hook on directory change to update PATH
///
/// This is the fast path - only outputs changes when version changes.
/// Target: <10ms execution time
pub fn hook_env(shell: &str) -> Result<()> {
    // SECURITY: Validate shell
    if !matches!(shell.to_lowercase().as_str(), "zsh" | "bash" | "fish") {
        anyhow::bail!("Unsupported shell: {shell}");
    }

    let cwd = std::env::current_dir()?;
    print!("{}", hook_env_output(shell, &cwd)?);
    Ok(())
}

/// Automatic prompts only select installed runtimes. Project environment
/// assignments (including prompt/loader variables), files, paths and scripts
/// require explicit `omg run` or task execution, where their semantics remain.
fn hook_env_output(shell: &str, cwd: &Path) -> Result<String> {
    use std::fmt::Write as _;
    let versions = detect_versions_for_hook(cwd);
    let additions = build_path_additions(&versions)?;
    let mut output = String::new();
    match shell.to_ascii_lowercase().as_str() {
        "bash" | "zsh" => {
            if !additions.is_empty() {
                let quoted: Vec<String> = additions
                    .iter()
                    .map(|path| posix_single_quoted(path))
                    .collect();
                let paths = quoted.join(":");
                let owned = quoted.join(" ");
                writeln!(output, "_OMG_PATH_ADDITIONS=({owned})")?;
                writeln!(output, "_omg_base=${{_OMG_PATH_BASE-$PATH}}")?;
                writeln!(
                    output,
                    "export PATH=\"${{_OMG_PATH_PREFIX:+${{_OMG_PATH_PREFIX}}:}}\"{paths}\"${{_omg_base:+:${{_omg_base}}}}\""
                )?;
                writeln!(output, "unset _omg_base")?;
            }
        }
        "fish" => {
            if !additions.is_empty() {
                let paths = additions
                    .iter()
                    .map(|path| fish_single_quoted(path))
                    .collect::<Vec<_>>()
                    .join(" ");
                writeln!(output, "set -g _OMG_PATH_ADDITIONS {paths}")?;
                writeln!(output, "set -l _omg_base $PATH")?;
                writeln!(
                    output,
                    "if set -q _OMG_PATH_BASE; set _omg_base $_OMG_PATH_BASE; end"
                )?;
                writeln!(output, "set -gx PATH $_OMG_PATH_PREFIX {paths} $_omg_base")?;
            }
        }
        _ => anyhow::bail!("Unsupported shell: {shell}"),
    }
    Ok(output)
}

#[cfg(test)]
#[expect(clippy::unwrap_used)] // Idiomatic in tests: panics on failure with clear error context
mod tests;

#[cfg(test)]
mod coverage_tests {
    use super::without_hook;

    #[test]
    fn without_hook_removes_bare_hook_line_without_header() {
        let input = "export FOO=1\neval \"$(omg hook bash)\"\n";
        assert_eq!(without_hook(input, "bash"), "export FOO=1\n");
    }
}

//! Shell hook system for PATH modification
//!
//! Implements fast shell-hook PATH switching for native runtimes.
//! This is the default and fastest method - shims are optional fallback.

pub mod completions;
mod detect;
mod resolve;
mod templates;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::core::paths;

use self::detect::detect_versions_for_hook;
#[cfg(test)]
use self::detect::{
    detect_versions_with_env, parse_global_json_content, parse_go_mod_content,
    parse_tool_versions_content, read_pin_file_checked,
};
#[cfg(test)]
use self::resolve::{
    nvm_node_bin, resolve_installed_version_req, resolve_node_bin_path, resolve_nvm_alias,
    selected_runtime_paths_in, validated_runtime_bin_dir,
};
#[cfg(test)]
use self::templates::FISH_HOOK;
use self::templates::{fish_single_quoted, render_hook};

pub use self::detect::{detect_versions, get_active_versions};
pub use self::resolve::build_path_additions;
pub(crate) use self::resolve::{normalize_version_req, selected_runtime_paths};
pub(crate) use self::templates::posix_single_quoted;

const MAX_SHELL_RC_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HookShell {
    Zsh,
    Bash,
    Fish,
}

impl std::str::FromStr for HookShell {
    type Err = anyhow::Error;

    fn from_str(shell: &str) -> Result<Self> {
        if shell.eq_ignore_ascii_case("zsh") {
            Ok(Self::Zsh)
        } else if shell.eq_ignore_ascii_case("bash") {
            Ok(Self::Bash)
        } else if shell.eq_ignore_ascii_case("fish") {
            Ok(Self::Fish)
        } else {
            anyhow::bail!("Unsupported shell: {shell}. Supported: zsh, bash, fish")
        }
    }
}

/// Print the shell hook script to be added to shell rc file
///
/// Usage: eval "$(omg hook zsh)"
pub fn print_hook(shell: &str) -> Result<()> {
    let shell: HookShell = shell.parse()?;
    let status_path = paths::fast_status_path().to_string_lossy().into_owned();
    println!("{}", render_hook(shell, &status_path));
    Ok(())
}

fn hook_line(shell: HookShell) -> &'static str {
    match shell {
        HookShell::Fish => "omg hook fish | source",
        HookShell::Bash => "eval \"$(omg hook bash)\"",
        HookShell::Zsh => "eval \"$(omg hook zsh)\"",
    }
}

fn without_hook(content: &str, shell: HookShell) -> String {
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

fn rc_file_for_shell(shell: HookShell) -> Result<PathBuf> {
    let home = dirs::home_dir().context("No home directory for shell hook removal")?;
    let relative = match shell {
        HookShell::Bash => ".bashrc",
        HookShell::Zsh => ".zshrc",
        HookShell::Fish => ".config/fish/config.fish",
    };
    Ok(home.join(relative))
}

fn read_regular_rc_file(rc: &Path, max_bytes: u64) -> Result<Option<String>> {
    crate::config::mise_env::read_bounded_regular_file_with_limit(rc, max_bytes)
}

/// Remove OMG shell integration lines from the shell's rc file, keeping a
/// `.omg-backup` copy. Returns whether anything was removed.
///
/// Refuses symlink-managed rc files instead of replacing their link with a copy.
pub fn remove_hook(shell: &str) -> Result<bool> {
    let shell: HookShell = shell.parse()?;
    let rc = rc_file_for_shell(shell)?;
    let Some(content) = read_regular_rc_file(&rc, MAX_SHELL_RC_BYTES)? else {
        return Ok(false);
    };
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
    let shell: HookShell = shell.parse()?;
    let cwd = std::env::current_dir()?;
    print!("{}", hook_env_output(shell, &cwd)?);
    Ok(())
}

/// Automatic prompts only select installed runtimes. Project environment
/// assignments (including prompt/loader variables), files, paths and scripts
/// require explicit `omg run` or task execution, where their semantics remain.
fn hook_env_output(shell: HookShell, cwd: &Path) -> Result<String> {
    use std::fmt::Write as _;
    let versions = detect_versions_for_hook(cwd);
    let additions = build_path_additions(&versions)?;
    let mut output = String::new();
    match shell {
        HookShell::Bash | HookShell::Zsh => {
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
        HookShell::Fish => {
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
    }
    Ok(output)
}

#[cfg(test)]
#[expect(clippy::unwrap_used)] // Idiomatic in tests: panics on failure with clear error context
mod tests;

#[cfg(test)]
mod coverage_tests {
    use super::{HookShell, hook_env, read_regular_rc_file, without_hook};

    #[test]
    fn hook_shell_parses_case_insensitively_and_rejects_unknown() {
        assert_eq!("ZSH".parse::<HookShell>().unwrap(), HookShell::Zsh);
        assert_eq!("Bash".parse::<HookShell>().unwrap(), HookShell::Bash);
        assert_eq!("fish".parse::<HookShell>().unwrap(), HookShell::Fish);
        assert!("tcsh".parse::<HookShell>().is_err());
        assert!(hook_env("tcsh").is_err());
    }

    #[test]
    fn without_hook_removes_bare_hook_line_without_header() {
        let input = "export FOO=1\neval \"$(omg hook bash)\"\n";
        assert_eq!(without_hook(input, HookShell::Bash), "export FOO=1\n");
    }

    #[test]
    fn read_regular_rc_file_rejects_symlinks_dirs_invalid_utf8_and_oversized() -> anyhow::Result<()>
    {
        let temp = tempfile::tempdir()?;
        let missing = temp.path().join("missing");
        assert_eq!(read_regular_rc_file(&missing, 32)?, None);

        let regular = temp.path().join("bashrc");
        std::fs::write(&regular, "export PATH=$PATH\n")?;
        assert_eq!(
            read_regular_rc_file(&regular, 64)?.as_deref(),
            Some("export PATH=$PATH\n")
        );

        #[cfg(unix)]
        {
            let link = temp.path().join("linkrc");
            std::os::unix::fs::symlink(&regular, &link)?;
            assert!(read_regular_rc_file(&link, 64).is_err());
        }

        let dir = temp.path().join("dirrc");
        std::fs::create_dir(&dir)?;
        assert!(read_regular_rc_file(&dir, 64).is_err());

        let bad_utf8 = temp.path().join("badutf8");
        std::fs::write(&bad_utf8, [0xff, 0xfe])?;
        assert!(read_regular_rc_file(&bad_utf8, 64).is_err());

        let oversized = temp.path().join("bigrc");
        std::fs::write(&oversized, "a".repeat(65))?;
        assert!(read_regular_rc_file(&oversized, 64).is_err());
        Ok(())
    }
}

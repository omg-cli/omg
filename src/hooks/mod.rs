//! Shell hook system for PATH modification
//!
//! Implements fast shell-hook PATH switching for native runtimes.
//! This is the default and fastest method - shims are optional fallback.

pub mod completions;
mod pins;
mod selection;

use std::fs;
use std::path::{Path, PathBuf};

use crate::core::paths;
use anyhow::{Context, Result};

use pins::detect_versions_for_hook;
pub use pins::{detect_versions, get_active_versions};
pub use selection::build_path_additions;
pub(crate) use selection::selected_runtime_paths;

/// Print the shell hook script to be added to shell rc file
///
/// Usage: eval "$(omg hook zsh)"
pub fn print_hook(shell: &str) -> Result<()> {
    // SECURITY: Validate shell
    let script = match shell.to_lowercase().as_str() {
        "zsh" => ZSH_HOOK,
        "bash" => BASH_HOOK,
        "fish" => FISH_HOOK,
        _ => {
            anyhow::bail!("Unsupported shell: {shell}. Supported: zsh, bash, fish");
        }
    };
    let status_path = paths::fast_status_path().to_string_lossy().into_owned();
    let quoted_status_path = match shell.to_lowercase().as_str() {
        "fish" => fish_single_quoted(&status_path),
        _ => posix_single_quoted(&status_path),
    };

    println!(
        "{}",
        script.replace("__OMG_STATUS_FILE__", &quoted_status_path)
    );
    Ok(())
}

/// Lines the shell integration owns inside rc files. `remove_hook` deletes
/// exactly these (plus the `# OMG Package Manager` marker) and nothing else.
fn hook_lines(shell: &str) -> Vec<String> {
    match shell.to_lowercase().as_str() {
        "fish" => vec!["omg hook fish | source".to_string()],
        other => vec![format!("eval \"$(omg hook {other})\"")],
    }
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
    let owned = hook_lines(shell);
    // Preserve the exact bytes of every unowned line, including CRLF and
    // the absence of a final newline.
    let rewritten: String = content
        .split_inclusive('\n')
        .filter(|line| {
            let trimmed = line.trim();
            trimmed != "# OMG Package Manager" && !owned.iter().any(|own| own == trimmed)
        })
        .collect();
    if rewritten.len() == content.len() {
        return Ok(false);
    }
    let backup = rc.with_file_name(format!(
        "{}.omg-backup",
        rc.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default()
    ));
    crate::core::safe_ops::atomic_write_file_sync_private(&backup, content.as_bytes())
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
                let paths = additions
                    .iter()
                    .map(|p| posix_single_quoted(p))
                    .collect::<Vec<_>>()
                    .join(":");
                let owned = additions
                    .iter()
                    .map(|path| posix_single_quoted(path))
                    .collect::<Vec<_>>()
                    .join(" ");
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

/// Render `value` as a POSIX single-quoted shell word (`'` becomes `'\''`),
/// so no `$`, backtick, or double-quote inside can alter the emitted command.
pub(crate) fn posix_single_quoted(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// Render `value` as a fish single-quoted word, escaping backslashes and apostrophes.
fn fish_single_quoted(value: &str) -> String {
    format!("'{}'", value.replace('\\', r"\\").replace('\'', r"\'"))
}

/// Zsh hook script
const ZSH_HOOK: &str = r#"
# OMG Shell Hook for Zsh
# Add to ~/.zshrc: eval "$(omg hook zsh)"

if [[ -o interactive && -z ${_OMG_NOTICE_STARTED+x} ]]; then
  typeset -g _OMG_NOTICE_STARTED=1
  \command omg __update-notice
fi

zmodload zsh/datetime

_omg_reset_path() {
  local _omg_path=":$PATH:" _omg_owned _omg_virtual_path="" _omg_venv_path="${VIRTUAL_ENV:-}/bin"
  if [[ -n "${VIRTUAL_ENV:-}" && -n "${_OLD_VIRTUAL_PATH+x}" ]]; then
    _omg_virtual_path=":$_OLD_VIRTUAL_PATH:"
  fi
  for _omg_owned in "${_OMG_PATH_ADDITIONS[@]}"; do
    [[ -n "$_omg_owned" ]] && _omg_path=${_omg_path/":$_omg_owned:"/:}
    if [[ -n "$_omg_owned" && -n "$_omg_virtual_path" ]]; then
      _omg_virtual_path=${_omg_virtual_path/":$_omg_owned:"/:}
    fi
  done
  if [[ -n "$_omg_virtual_path" ]]; then
    _OLD_VIRTUAL_PATH=${_omg_virtual_path#:}
    _OLD_VIRTUAL_PATH=${_OLD_VIRTUAL_PATH%:}
  fi
  _OMG_PATH_BASE=${_omg_path#:}
  _OMG_PATH_BASE=${_OMG_PATH_BASE%:}
  _OMG_PATH_PREFIX=
  if [[ -n "${VIRTUAL_ENV:-}" && ":$_OMG_PATH_BASE:" == *":$_omg_venv_path:"* ]]; then
    _OMG_PATH_PREFIX=$_omg_venv_path
    _omg_path=":$_OMG_PATH_BASE:"
    _omg_path=${_omg_path/":$_omg_venv_path:"/:}
    _OMG_PATH_BASE=${_omg_path#:}
    _OMG_PATH_BASE=${_OMG_PATH_BASE%:}
  fi
  unset _OMG_PATH_ADDITIONS
  export PATH="${_OMG_PATH_PREFIX:+${_OMG_PATH_PREFIX}${_OMG_PATH_BASE:+:}}$_OMG_PATH_BASE"
}

_omg_hook() {
  setopt localoptions localtraps
  trap -- '' SIGINT
  _omg_reset_path
  eval "$(\command omg hook-env -s zsh)"
  _omg_refresh_cache
  trap - SIGINT
}

typeset -ag precmd_functions
if [[ -z "${precmd_functions[(r)_omg_hook]+1}" ]]; then
  precmd_functions=(_omg_hook ${precmd_functions[@]})
fi

typeset -ag chpwd_functions
if [[ -z "${chpwd_functions[(r)_omg_hook]+1}" ]]; then
  chpwd_functions=(_omg_hook ${chpwd_functions[@]})
fi

# ═══════════════════════════════════════════════════════════════════════════════
# ULTRA-FAST PACKAGE QUERIES (10-50x faster than pacman!)
#
# Two modes:
#   1. CACHED (instant): omg-ec uses $_OMG_EXPLICIT - sub-microsecond
#   2. FRESH (fast): omg-explicit-count reads file - ~1ms
#
# The cache is refreshed every 60 seconds by the prompt hook.
# ═══════════════════════════════════════════════════════════════════════════════

# Cached values (refreshed by _omg_refresh_cache)
typeset -g _OMG_TOTAL=0
typeset -g _OMG_EXPLICIT=0
typeset -g _OMG_ORPHANS=0
typeset -g _OMG_UPDATES=0
typeset -g _OMG_CACHE_TIME=0

# Refresh cache from status file (called by prompt hook)
_omg_status_file_valid() {
  local f=__OMG_STATUS_FILE__
  [[ -f "$f" && ! -L "$f" && -O "$f" ]] || return 1
  [[ "$(wc -c < "$f" 2>/dev/null)" -eq 32 ]] || return 1
  [[ "$(od -An -N4 -tu4 "$f" 2>/dev/null)" -eq 1330464595 ]] || return 1
  [[ "$(od -An -j4 -N1 -tu1 "$f" 2>/dev/null)" -eq 1 ]] || return 1
  local timestamp=$(od -An -j24 -N8 -tu8 "$f" 2>/dev/null)
  local now=$EPOCHSECONDS
  timestamp=${timestamp//[[:space:]]/}
  # Reject oversized unsigned timestamps before signed shell arithmetic.
  (( ${#timestamp} <= ${#now} && timestamp <= now && now - timestamp <= 300 ))
}

_omg_refresh_cache() {
  local f=__OMG_STATUS_FILE__
  local now=$EPOCHSECONDS
  # Only refresh every 60 seconds when we already have a cached reading
  (( _OMG_CACHE_TIME > 0 && now - _OMG_CACHE_TIME < 60 )) && [[ -f "$f" ]] && return
  _omg_status_file_valid || {
    _OMG_TOTAL=0
    _OMG_EXPLICIT=0
    _OMG_ORPHANS=0
    _OMG_UPDATES=0
    _OMG_CACHE_TIME=0
    return 0
  }
  _OMG_CACHE_TIME=$now
  # Read all values at once
  local data=$(od -An -j8 -N16 -tu4 "$f" 2>/dev/null)
  read _OMG_TOTAL _OMG_EXPLICIT _OMG_ORPHANS _OMG_UPDATES <<< "$data"
}

# INSTANT access (sub-microsecond) - uses cached values
omg-ec() { echo ${_OMG_EXPLICIT:-0}; }
omg-tc() { echo ${_OMG_TOTAL:-0}; }
omg-oc() { echo ${_OMG_ORPHANS:-0}; }
omg-uc() { echo ${_OMG_UPDATES:-0}; }

# Fresh read (~1ms) - reads file directly, 10x faster than pacman
omg-explicit-count() {
  local f=__OMG_STATUS_FILE__
  _omg_status_file_valid || { command omg explicit --count; return; }
  od -An -j12 -N4 -tu4 "$f" 2>/dev/null | tr -d ' '
}
omg-total-count() {
  local f=__OMG_STATUS_FILE__
  _omg_status_file_valid || { echo 0; return; }
  od -An -j8 -N4 -tu4 "$f" 2>/dev/null | tr -d ' '
}
omg-orphan-count() {
  local f=__OMG_STATUS_FILE__
  _omg_status_file_valid || { echo 0; return; }
  od -An -j16 -N4 -tu4 "$f" 2>/dev/null | tr -d ' '
}
omg-updates-count() {
  local f=__OMG_STATUS_FILE__
  _omg_status_file_valid || { echo 0; return; }
  od -An -j20 -N4 -tu4 "$f" 2>/dev/null | tr -d ' '
}

# Initialize cache on shell startup
_omg_refresh_cache

# ~/.zfunc is not on a default omz fpath; prepend both so tab-complete finds _omg.
if (( $+functions[compdef] )); then
  fpath=("$HOME/.oh-my-zsh/completions" "$HOME/.zfunc" $fpath)
  autoload -Uz _omg
  compdef _omg omg
fi
"#;

/// Bash hook script
const BASH_HOOK: &str = r#"
# OMG Shell Hook for Bash
# Add to ~/.bashrc: eval "$(omg hook bash)"

if [[ $- == *i* && -z ${_OMG_NOTICE_STARTED+x} ]]; then
  _OMG_NOTICE_STARTED=1
  \command omg __update-notice
fi

_omg_reset_path() {
  local _omg_path=":$PATH:" _omg_owned _omg_virtual_path="" _omg_venv_path="${VIRTUAL_ENV:-}/bin"
  if [[ -n "${VIRTUAL_ENV:-}" && -n "${_OLD_VIRTUAL_PATH+x}" ]]; then
    _omg_virtual_path=":$_OLD_VIRTUAL_PATH:"
  fi
  for _omg_owned in "${_OMG_PATH_ADDITIONS[@]}"; do
    [[ -n "$_omg_owned" ]] && _omg_path=${_omg_path/":$_omg_owned:"/:}
    if [[ -n "$_omg_owned" && -n "$_omg_virtual_path" ]]; then
      _omg_virtual_path=${_omg_virtual_path/":$_omg_owned:"/:}
    fi
  done
  if [[ -n "$_omg_virtual_path" ]]; then
    _OLD_VIRTUAL_PATH=${_omg_virtual_path#:}
    _OLD_VIRTUAL_PATH=${_OLD_VIRTUAL_PATH%:}
  fi
  _OMG_PATH_BASE=${_omg_path#:}
  _OMG_PATH_BASE=${_OMG_PATH_BASE%:}
  _OMG_PATH_PREFIX=
  if [[ -n "${VIRTUAL_ENV:-}" && ":$_OMG_PATH_BASE:" == *":$_omg_venv_path:"* ]]; then
    _OMG_PATH_PREFIX=$_omg_venv_path
    _omg_path=":$_OMG_PATH_BASE:"
    _omg_path=${_omg_path/":$_omg_venv_path:"/:}
    _OMG_PATH_BASE=${_omg_path#:}
    _OMG_PATH_BASE=${_OMG_PATH_BASE%:}
  fi
  unset _OMG_PATH_ADDITIONS
  export PATH="${_OMG_PATH_PREFIX:+${_OMG_PATH_PREFIX}${_OMG_PATH_BASE:+:}}$_OMG_PATH_BASE"
}

_omg_hook() {
  local previous_exit_status=$?
  local previous_int_trap
  previous_int_trap=$(trap -p SIGINT)
  trap -- '' SIGINT
  _omg_reset_path
  eval "$(\command omg hook-env -s bash)"
  if [[ -n "$previous_int_trap" ]]; then
    eval "$previous_int_trap"
  else
    trap - SIGINT
  fi
  return $previous_exit_status
}

case "$(declare -p PROMPT_COMMAND 2>/dev/null)" in
  "declare -a"*)
    _omg_prompt_hook_present=false
    for _omg_prompt_command in "${PROMPT_COMMAND[@]}"; do
      if [[ "$_omg_prompt_command" == *"_omg_hook"* ]]; then
        _omg_prompt_hook_present=true
        break
      fi
    done
    if [[ "$_omg_prompt_hook_present" == false ]]; then
      PROMPT_COMMAND=("_omg_hook" "${PROMPT_COMMAND[@]}")
    fi
    unset _omg_prompt_command _omg_prompt_hook_present
    ;;
  *)
    if [[ ! "${PROMPT_COMMAND:-}" =~ _omg_hook ]]; then
      PROMPT_COMMAND="_omg_hook${PROMPT_COMMAND:+;$PROMPT_COMMAND}"
    fi
    ;;
esac

# ═══════════════════════════════════════════════════════════════════════════════
# ULTRA-FAST PACKAGE QUERIES (10x+ faster than pacman!)
#
# Functions:
#   omg-ec / omg-explicit-count  - explicit package count
#   omg-tc / omg-total-count     - total package count
#   omg-oc / omg-orphan-count    - orphan package count
#   omg-uc / omg-updates-count   - available updates count
# ═══════════════════════════════════════════════════════════════════════════════

_omg_status_file_valid() {
  local f=__OMG_STATUS_FILE__
  [[ -f "$f" && ! -L "$f" && -O "$f" ]] || return 1
  [[ "$(wc -c < "$f" 2>/dev/null)" -eq 32 ]] || return 1
  [[ "$(od -An -N4 -tu4 "$f" 2>/dev/null)" -eq 1330464595 ]] || return 1
  [[ "$(od -An -j4 -N1 -tu1 "$f" 2>/dev/null)" -eq 1 ]] || return 1
  local timestamp=$(od -An -j24 -N8 -tu8 "$f" 2>/dev/null)
  local now=$(date +%s)
  timestamp=${timestamp//[[:space:]]/}
  # Reject oversized unsigned timestamps before signed shell arithmetic.
  (( ${#timestamp} <= ${#now} && timestamp <= now && now - timestamp <= 300 ))
}

omg-explicit-count() {
  local f=__OMG_STATUS_FILE__
  _omg_status_file_valid || { command omg explicit --count; return; }
  od -An -j12 -N4 -tu4 "$f" 2>/dev/null | tr -d ' '
}
omg-total-count() {
  local f=__OMG_STATUS_FILE__
  _omg_status_file_valid || { echo 0; return; }
  od -An -j8 -N4 -tu4 "$f" 2>/dev/null | tr -d ' '
}
omg-orphan-count() {
  local f=__OMG_STATUS_FILE__
  _omg_status_file_valid || { echo 0; return; }
  od -An -j16 -N4 -tu4 "$f" 2>/dev/null | tr -d ' '
}
omg-updates-count() {
  local f=__OMG_STATUS_FILE__
  _omg_status_file_valid || { echo 0; return; }
  od -An -j20 -N4 -tu4 "$f" 2>/dev/null | tr -d ' '
}

alias omg-ec='omg-explicit-count'
alias omg-tc='omg-total-count'
alias omg-oc='omg-orphan-count'
alias omg-uc='omg-updates-count'
"#;

/// Fish hook script
const FISH_HOOK: &str = r#"
# OMG Shell Hook for Fish
# Add to ~/.config/fish/config.fish: omg hook fish | source

if status is-interactive; and not set -q _OMG_NOTICE_STARTED
  set -g _OMG_NOTICE_STARTED 1
  command omg __update-notice
end

function _omg_hook --on-variable PWD --on-event fish_prompt
  set -l _omg_base $PATH
  for _omg_owned in $_OMG_PATH_ADDITIONS
    set -l index (contains -i -- $_omg_owned $_omg_base)
    if test -n "$index"
      set -e _omg_base[$index]
    end
    if set -q VIRTUAL_ENV; and set -q _OLD_VIRTUAL_PATH
      set index (contains -i -- $_omg_owned $_OLD_VIRTUAL_PATH)
      if test -n "$index"
        set -e _OLD_VIRTUAL_PATH[$index]
      end
    end
  end
  set -g _OMG_PATH_PREFIX
  if set -q VIRTUAL_ENV
    set -l index (contains -i -- "$VIRTUAL_ENV/bin" $_omg_base)
    if test -n "$index"
      set -g _OMG_PATH_PREFIX "$VIRTUAL_ENV/bin"
      set -e _omg_base[$index]
    end
  end
  set -g _OMG_PATH_BASE $_omg_base
  set -e _OMG_PATH_ADDITIONS
  set -gx PATH $_OMG_PATH_PREFIX $_OMG_PATH_BASE
  # `command` bypasses fish functions and aliases, so a user-defined `omg`
  # function can neither shadow nor recursively invoke the real binary
  # (mirrors the `\command omg` guard in the zsh and bash hooks).
  command omg hook-env -s fish | source
end
"#;

#[cfg(test)]
#[expect(clippy::unwrap_used)] // Idiomatic in tests: panics on failure with clear error context
mod tests;

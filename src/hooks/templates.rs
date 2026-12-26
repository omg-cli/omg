//! Shell quoting helpers and hook script templates for Zsh, Bash, and Fish.

use std::mem::{offset_of, size_of};

use crate::core::fast_status::{FAST_STATUS_FRESHNESS_SECS, FastStatus};

use super::HookShell;

/// Render `value` as a POSIX single-quoted shell word (`'` becomes `'\''`),
/// so no `$`, backtick, or double-quote inside can alter the emitted command.
pub(crate) fn posix_single_quoted(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// Render `value` as a fish single-quoted word, escaping backslashes and apostrophes.
pub(super) fn fish_single_quoted(value: &str) -> String {
    format!("'{}'", value.replace('\\', r"\\").replace('\'', r"\'"))
}

/// Shared PATH manipulation helpers for POSIX shells (Zsh and Bash).
const POSIX_PATH_HELPERS: &str = r#"_omg_remove_path_once() {
  local _omg_in="$1" _omg_target="$2" _omg_out="" _omg_seg _omg_removed=0 _omg_first=1 _omg_has_more
  if [[ -z "$_omg_in" || -z "$_omg_target" ]]; then
    REPLY="$_omg_in"
    return 0
  fi
  local _omg_rem="$_omg_in"
  while :; do
    if [[ "$_omg_rem" == *:* ]]; then
      _omg_seg=${_omg_rem%%:*}
      _omg_rem=${_omg_rem#*:}
      _omg_has_more=1
    else
      _omg_seg=$_omg_rem
      _omg_has_more=0
    fi
    if (( ! _omg_removed )) && [[ "$_omg_seg" == "$_omg_target" ]]; then
      _omg_removed=1
    else
      if (( _omg_first )); then
        _omg_out=$_omg_seg
        _omg_first=0
      else
        _omg_out="${_omg_out}:${_omg_seg}"
      fi
    fi
    (( _omg_has_more )) || break
  done
  REPLY=$_omg_out
}

_omg_filter_path() {
  local _omg_cur="$1" _omg_owned
  shift
  for _omg_owned in "$@"; do
    _omg_remove_path_once "$_omg_cur" "$_omg_owned"
    _omg_cur=$REPLY
  done
  REPLY=$_omg_cur
}

_omg_reset_path() {
  local REPLY _omg_before _omg_venv_path="${VIRTUAL_ENV:-}/bin"
  _omg_filter_path "$PATH" ${_OMG_PATH_ADDITIONS[@]+"${_OMG_PATH_ADDITIONS[@]}"}
  _OMG_PATH_BASE=$REPLY
  if [[ -n "${VIRTUAL_ENV:-}" && -n "${_OLD_VIRTUAL_PATH+x}" ]]; then
    _omg_filter_path "$_OLD_VIRTUAL_PATH" ${_OMG_PATH_ADDITIONS[@]+"${_OMG_PATH_ADDITIONS[@]}"}
    _OLD_VIRTUAL_PATH=$REPLY
  fi
  _OMG_PATH_PREFIX=
  if [[ -n "${VIRTUAL_ENV:-}" ]]; then
    _omg_before=$_OMG_PATH_BASE
    _omg_filter_path "$_OMG_PATH_BASE" "$_omg_venv_path"
    if [[ "$REPLY" != "$_omg_before" ]]; then
      _OMG_PATH_PREFIX=$_omg_venv_path
      _OMG_PATH_BASE=$REPLY
    fi
  fi
  unset _OMG_PATH_ADDITIONS
  export PATH="${_OMG_PATH_PREFIX:+${_OMG_PATH_PREFIX}${_OMG_PATH_BASE:+:}}$_OMG_PATH_BASE"
}"#;

/// Render shared POSIX status validation, 60s prompt cache, and count helpers
/// derived directly from [`FastStatus`]'s binary layout and freshness TTL.
fn render_posix_status_helpers(quoted_status_path: &str) -> String {
    let header = FastStatus::new(0, 0, 0, 0);
    let status_size = size_of::<FastStatus>();
    let magic = header.magic;
    let version = header.version;
    let version_offset = offset_of!(FastStatus, version);
    let total_offset = offset_of!(FastStatus, total_packages);
    let explicit_offset = offset_of!(FastStatus, explicit_packages);
    let orphans_offset = offset_of!(FastStatus, orphan_packages);
    let updates_offset = offset_of!(FastStatus, updates_available);
    let timestamp_offset = offset_of!(FastStatus, timestamp);
    let counts_bytes = 4 * size_of::<u32>();

    format!(
        r#"_omg_status_file_valid() {{
  local f={quoted_status_path}
  [[ -f "$f" && ! -L "$f" && -O "$f" ]] || return 1
  [[ "$(wc -c < "$f" 2>/dev/null)" -eq {status_size} ]] || return 1
  [[ "$(od -An -N4 -tu4 "$f" 2>/dev/null)" -eq {magic} ]] || return 1
  [[ "$(od -An -j{version_offset} -N1 -tu1 "$f" 2>/dev/null)" -eq {version} ]] || return 1
  local timestamp now
  timestamp=$(od -An -j{timestamp_offset} -N8 -tu8 "$f" 2>/dev/null) || return 1
  now=${{EPOCHSECONDS:-$(date +%s)}} || return 1
  timestamp=${{timestamp//[[:space:]]/}}
  [[ "$timestamp" =~ ^[0-9]+$ && "$now" =~ ^[0-9]+$ ]] || return 1
  # Reject oversized unsigned timestamps before signed shell arithmetic.
  (( ${{#timestamp}} <= ${{#now}} && timestamp <= now && now - timestamp <= {FAST_STATUS_FRESHNESS_SECS} ))
}}

_omg_refresh_cache() {{
  local f={quoted_status_path}
  local now
  now=${{EPOCHSECONDS:-$(date +%s)}} || return 0
  # Only refresh every 60 seconds when we already have a cached reading
  (( _OMG_CACHE_TIME > 0 && now >= _OMG_CACHE_TIME && now - _OMG_CACHE_TIME < 60 )) && [[ -f "$f" ]] && return
  _omg_status_file_valid || {{
    _OMG_TOTAL=0
    _OMG_EXPLICIT=0
    _OMG_ORPHANS=0
    _OMG_UPDATES=0
    _OMG_CACHE_TIME=0
    return 0
  }}
  _OMG_CACHE_TIME=$now
  # Read all values at once
  local data
  data=$(od -An -j{total_offset} -N{counts_bytes} -tu4 "$f" 2>/dev/null)
  IFS=$' \t' read -r _OMG_TOTAL _OMG_EXPLICIT _OMG_ORPHANS _OMG_UPDATES <<< "$data"
}}

omg-ec() {{ echo ${{_OMG_EXPLICIT:-0}}; }}
omg-tc() {{ echo ${{_OMG_TOTAL:-0}}; }}
omg-oc() {{ echo ${{_OMG_ORPHANS:-0}}; }}
omg-uc() {{ echo ${{_OMG_UPDATES:-0}}; }}

# Read and validate the current snapshot.
omg-explicit-count() {{
  local f={quoted_status_path}
  _omg_status_file_valid || {{ \command omg explicit --count; return; }}
  od -An -j{explicit_offset} -N4 -tu4 "$f" 2>/dev/null | tr -d ' '
}}
omg-total-count() {{
  local f={quoted_status_path}
  _omg_status_file_valid || {{ echo 0; return; }}
  od -An -j{total_offset} -N4 -tu4 "$f" 2>/dev/null | tr -d ' '
}}
omg-orphan-count() {{
  local f={quoted_status_path}
  _omg_status_file_valid || {{ echo 0; return; }}
  od -An -j{orphans_offset} -N4 -tu4 "$f" 2>/dev/null | tr -d ' '
}}
omg-updates-count() {{
  local f={quoted_status_path}
  _omg_status_file_valid || {{ echo 0; return; }}
  od -An -j{updates_offset} -N4 -tu4 "$f" 2>/dev/null | tr -d ' '
}}

# Initialize cache on shell startup
_omg_refresh_cache"#
    )
}

/// Fish hook script
pub(super) const FISH_HOOK: &str = r#"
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

/// Render the shell hook script for `shell` with `status_path` properly quoted.
pub(super) fn render_hook(shell: HookShell, status_path: &str) -> String {
    match shell {
        HookShell::Zsh => {
            let quoted = posix_single_quoted(status_path);
            let status_helpers = render_posix_status_helpers(&quoted);
            format!(
                r#"
# OMG Shell Hook for Zsh
# Add to ~/.zshrc: eval "$(omg hook zsh)"

if [[ -o interactive && -z ${{_OMG_NOTICE_STARTED+x}} ]]; then
  typeset -g _OMG_NOTICE_STARTED=1
  \command omg __update-notice
fi

zmodload zsh/datetime

{POSIX_PATH_HELPERS}

_omg_hook() {{
  local previous_exit_status=$?
  setopt localoptions localtraps
  trap -- '' SIGINT
  _omg_reset_path
  eval "$(\command omg hook-env -s zsh)"
  _omg_refresh_cache
  trap - SIGINT
  return $previous_exit_status
}}

typeset -ag precmd_functions
if [[ -z "${{precmd_functions[(r)_omg_hook]+1}}" ]]; then
  precmd_functions=(_omg_hook ${{precmd_functions[@]}})
fi

typeset -ag chpwd_functions
if [[ -z "${{chpwd_functions[(r)_omg_hook]+1}}" ]]; then
  chpwd_functions=(_omg_hook ${{chpwd_functions[@]}})
fi

# Prompt counters reuse the most recent snapshot read.
typeset -g _OMG_TOTAL=0
typeset -g _OMG_EXPLICIT=0
typeset -g _OMG_ORPHANS=0
typeset -g _OMG_UPDATES=0
typeset -g _OMG_CACHE_TIME=0

{status_helpers}

# ~/.zfunc is not on a default omz fpath; prepend both so tab-complete finds _omg.
if (( $+functions[compdef] )); then
  fpath=("$HOME/.oh-my-zsh/completions" "$HOME/.zfunc" $fpath)
  autoload -Uz _omg
  compdef _omg omg
fi
"#
            )
        }
        HookShell::Bash => {
            let quoted = posix_single_quoted(status_path);
            let status_helpers = render_posix_status_helpers(&quoted);
            format!(
                r#"
# OMG Shell Hook for Bash
# Add to ~/.bashrc: eval "$(omg hook bash)"

if [[ $- == *i* && -z ${{_OMG_NOTICE_STARTED+x}} ]]; then
  _OMG_NOTICE_STARTED=1
  \command omg __update-notice
fi

{POSIX_PATH_HELPERS}

_omg_hook() {{
  local previous_exit_status=$?
  local previous_int_trap
  previous_int_trap=$(trap -p SIGINT)
  trap -- '' SIGINT
  _omg_reset_path
  eval "$(\command omg hook-env -s bash)"
  _omg_refresh_cache
  if [[ -n "$previous_int_trap" ]]; then
    eval "$previous_int_trap"
  else
    trap - SIGINT
  fi
  return $previous_exit_status
}}

case "$(declare -p PROMPT_COMMAND 2>/dev/null)" in
  "declare -a"*)
    _omg_prompt_hook_present=false
    for _omg_prompt_command in "${{PROMPT_COMMAND[@]}}"; do
      if [[ "$_omg_prompt_command" == "_omg_hook" ]]; then
        _omg_prompt_hook_present=true
        break
      fi
    done
    if [[ "$_omg_prompt_hook_present" == false ]]; then
      PROMPT_COMMAND=("_omg_hook" "${{PROMPT_COMMAND[@]}}")
    fi
    unset _omg_prompt_command _omg_prompt_hook_present
    ;;
  *)
    if [[ ! "${{PROMPT_COMMAND:-}}" =~ (^|[\;$'\n'])[[:blank:]]*_omg_hook[[:blank:]]*($|[\;$'\n']) ]]; then
      PROMPT_COMMAND="_omg_hook${{PROMPT_COMMAND:+;$PROMPT_COMMAND}}"
    fi
    ;;
esac

# Prompt counters reuse the most recent snapshot read.
_OMG_TOTAL=0
_OMG_EXPLICIT=0
_OMG_ORPHANS=0
_OMG_UPDATES=0
_OMG_CACHE_TIME=0

{status_helpers}
"#
            )
        }
        HookShell::Fish => {
            let quoted = fish_single_quoted(status_path);
            FISH_HOOK.replace("__OMG_STATUS_FILE__", &quoted)
        }
    }
}

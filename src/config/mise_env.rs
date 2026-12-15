//! mise `[env]` parity: project environment variables from `mise.toml`.
//!
//! mise supplies `[env]` entries to `mise exec`, tasks, and activated shells
//! ([`Environments`](https://mise.jdx.dev/environments/)). OMG resolves the
//! same table natively for explicit `omg run` and task execution. Automatic
//! shell hooks only select installed runtimes and never import project env.
//!
//! Supported subset (one intentional deviation each, documented below):
//! - `KEY = "value"` / `KEY = 123` â€” plain assignments.
//! - `KEY = false` â€” unset a previously set variable.
//! - `KEY = { default = "â€¦" }` â€” fill in only when unset or empty.
//! - `KEY = { value = "â€¦", tools = true }` â€” resolve after tool `PATH`s are
//!   computed (lazy eval); otherwise entries resolve before tools.
//! - `KEY = { value = "â€¦", redact = true }` plus top-level
//!   `redactions = [...]` glob patterns â€” recorded on [`ResolvedEnv`] so
//!   output paths can mask secrets.
//! - `KEY = { required = true }` â€” fail when unset or empty in explicit
//!   `run`/task contexts. Automatic hooks never load these directives.
//! - `_.path` â€” directories prepended to `PATH` (after tool bin dirs),
//!   relative paths resolving against the declaring file's directory
//!   (mise `config_root`).
//! - `_.file` â€” dotenv, JSON, or TOML files merged into the environment.
//!   YAML is rejected with an explicit error (no YAML parser vendored).
//!   Missing files fail closed in strict contexts; lenient loaders warn and skip.
//! - `_.source` â€” shell scripts evaluated by explicit `run` and task
//!   execution via `bash -c â€¦ && env -0` snapshots. Automatic hooks ignore
//!   all project environment directives.
//! - `{{env.NAME}}` / `{{config_root}}` templates in TOML string values.
//!   Full Tera is out of scope: any other `{{â€¦}}` is a hard error rather
//!   than a silently literal string.
//!
//! Project configuration includes local overrides, selected `MISE_ENV` layers,
//! and grouped configuration files. Encrypted-secret backends and per-plugin
//! env directives remain out of scope.

use std::collections::{HashMap, HashSet};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// Untrusted repo input: refuse absurdly large env files before parsing.
const MAX_ENV_FILE_BYTES: u64 = 1024 * 1024;

/// What one `[env]` entry does to a variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EnvAction {
    /// Assign unconditionally.
    Set(String),
    /// Assign only when the variable is unset or empty.
    Default(String),
    /// Fail when the variable is unset or empty; never assigns.
    Required { redact: bool },
    /// Remove the variable.
    Unset,
}

/// One resolved `[env]` entry, in declaration order.
#[derive(Debug, Clone)]
pub(crate) struct EnvEntry {
    /// Variable name (validated: `[A-Za-z_][A-Za-z0-9_]*`).
    pub name: String,
    /// Assignment semantics.
    pub action: EnvAction,
    /// mise `tools = true`: resolve after tool `PATH`s are computed.
    pub tools_phase: bool,
    /// Sensitive value: mask wherever OMG echoes environments.
    pub redact: bool,
}

/// An `_.file` directive: load variables from a dotenv/JSON/TOML file.
#[derive(Debug, Clone)]
pub(crate) struct EnvFileDirective {
    /// File path; relative paths resolve against the declaring file's dir.
    pub path: PathBuf,
    /// Mark every variable loaded from this file as sensitive.
    pub redact: bool,
    /// Load after tool `PATH`s are computed.
    pub tools_phase: bool,
    /// Allow `$NAME`/`${NAME}` references to previously loaded values.
    pub expand: bool,
}

/// Parsed `[env]` table of one `mise.toml` file.
#[derive(Debug, Default, Clone)]
pub(crate) struct MiseEnv {
    /// Variable entries in declaration order.
    pub entries: Vec<EnvEntry>,
    /// `_.path` additions as `(dir, tools_phase)` in declaration order.
    pub paths: Vec<(PathBuf, bool)>,
    /// `_.file` directives in declaration order.
    pub files: Vec<EnvFileDirective>,
    /// `_.source` scripts as `(script, tools_phase)` in declaration order.
    pub sources: Vec<(PathBuf, bool)>,
    /// Top-level `redactions = [...]` glob patterns (`*` wildcards).
    pub redactions: Vec<String>,
}

/// Fully resolved environment: ordered assignments plus removals.
#[derive(Debug, Default, Clone)]
pub(crate) struct ResolvedEnv {
    /// `(name, value)` assignments in application order; later wins.
    pub set: Vec<(String, String)>,
    /// Variables to remove.
    pub unset: Vec<String>,
    /// Directories to prepend to `PATH` (after tool bin dirs), in order.
    pub path_additions: Vec<String>,
    /// `_.source` scripts to evaluate (config-root-resolved).
    pub sources: Vec<PathBuf>,
    /// Names whose values must be masked in echoed output.
    pub redacted: HashSet<String>,
}

impl ResolvedEnv {
    /// Whether `name` matches a redaction flag or glob pattern.
    fn is_redacted(name: &str, entry_redact: bool, patterns: &[String]) -> bool {
        if entry_redact {
            return true;
        }
        patterns.iter().any(|pattern| glob_match(pattern, name))
    }
}

/// `*`-only glob match used by mise `redactions` patterns.
fn glob_match(pattern: &str, name: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == name;
    }
    let mut rest = name;
    if !pattern.starts_with('*') {
        let first = parts[0];
        if let Some(stripped) = rest.strip_prefix(first) {
            rest = stripped;
        } else {
            return false;
        }
    }
    for (index, part) in parts.iter().enumerate().skip(1) {
        if part.is_empty() {
            continue;
        }
        if index == parts.len() - 1 {
            break;
        }
        match rest.find(part) {
            Some(index) => rest = &rest[index + part.len()..],
            None => return false,
        }
    }
    if !pattern.ends_with('*') {
        return rest.ends_with(parts[parts.len() - 1]);
    }
    true
}

/// Repo-supplied variable names are untrusted input: only plain shell
/// identifiers are accepted, so a hostile key can never smuggle quoting or
/// whitespace into generated hook output.
pub(crate) fn validate_env_name(name: &str) -> Result<()> {
    let mut chars = name.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    let rest_ok = chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !name.is_empty() && first_ok && rest_ok {
        Ok(())
    } else {
        anyhow::bail!("Invalid environment variable name: {name:?}")
    }
}

/// Overlay `PATH` for `tools = true` resolution: tool bin dirs are already
/// known while the rest of the environment is not yet resolved, so lazy
/// entries referencing `{{env.PATH}}` see the final tool-augmented value.
pub(crate) fn with_path_overlay(
    base: &HashMap<String, String>,
    tool_bins: &[String],
) -> HashMap<String, String> {
    let mut overlaid = base.clone();
    if !tool_bins.is_empty() {
        let current = base.get("PATH").cloned().unwrap_or_default();
        let joined = if current.is_empty() {
            tool_bins.join(":")
        } else {
            format!("{}:{current}", tool_bins.join(":"))
        };
        overlaid.insert("PATH".to_string(), joined);
    }
    overlaid
}

/// Expand `{{env.NAME}}` and `{{config_root}}` templates in a TOML value.
///
/// `lookup` sees already-resolved variables first, then the base environment.
/// Any other `{{â€¦}}` is a hard error: silently leaving Tera syntax literal
/// would set a wrong value that looks right.
pub(crate) fn expand_templates(
    value: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<String> {
    let mut output = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(start) = rest.find("{{") {
        output.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            anyhow::bail!("Unclosed template expression in env value: {value:?}");
        };
        let expression = after[..end].trim();
        if let Some(var) = expression.strip_prefix("env.") {
            let var = var.trim();
            match lookup(var) {
                Some(resolved) => output.push_str(&resolved),
                None => anyhow::bail!("Unknown template variable {{{{{var}}}}} in env value"),
            }
        } else if expression == "config_root" {
            match lookup("\0config_root") {
                Some(root) => output.push_str(&root),
                None => anyhow::bail!("{{config_root}} is unavailable in this context"),
            }
        } else {
            anyhow::bail!("Unsupported template expression {{{{{expression}}}}} in env value");
        }
        rest = &after[end + 2..];
    }
    output.push_str(rest);
    Ok(output)
}

/// Expand `$NAME` / `${NAME}` against `lookup`; unknown names expand empty
/// (dotenv semantics). Used for dotenv files and `expand = true` files.
fn expand_dollar(value: &str, lookup: &dyn Fn(&str) -> Option<String>) -> String {
    let mut output = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(char) = chars.next() {
        if char != '$' {
            output.push(char);
            continue;
        }
        match chars.peek() {
            Some('{') => {
                chars.next();
                let mut name = String::new();
                while let Some(c) = chars.next_if(|c| *c != '}') {
                    name.push(c);
                }
                if chars.next().is_none() {
                    output.push_str("${");
                    output.push_str(&name);
                } else if let Some(resolved) = lookup(&name) {
                    output.push_str(&resolved);
                }
            }
            Some(c) if c.is_ascii_alphabetic() || *c == '_' => {
                let mut name = String::new();
                while let Some(c) = chars.next_if(|c| c.is_ascii_alphanumeric() || *c == '_') {
                    name.push(c);
                }
                if let Some(resolved) = lookup(&name) {
                    output.push_str(&resolved);
                }
            }
            _ => output.push('$'),
        }
    }
    output
}

fn opt_bool(table: &toml::Table, key: &str, context: &str) -> Result<bool> {
    match table.get(key) {
        None => Ok(false),
        Some(toml::Value::Boolean(value)) => Ok(*value),
        Some(other) => anyhow::bail!("Option `{key}` in {context} must be a boolean, got {other}"),
    }
}

/// Parse one `[env]` variable spec into an [`EnvEntry`].
///
/// `false` unsets; `{ default = â€¦ }` fills gaps; `{ required = true }`
/// validates; `{ value = â€¦, tools = â€¦, redact = â€¦ }` assigns with options.
/// Plain strings and integers assign directly. Anything else is rejected.
fn parse_entry(name: &str, spec: &toml::Value) -> Result<EnvEntry> {
    validate_env_name(name)?;
    let mut tools_phase = false;
    let mut redact = false;
    let action = match spec {
        toml::Value::String(value) => EnvAction::Set(value.clone()),
        toml::Value::Integer(number) => EnvAction::Set(number.to_string()),
        toml::Value::Boolean(false) => EnvAction::Unset,
        toml::Value::Boolean(true) => EnvAction::Set("true".to_string()),
        toml::Value::Table(table) => {
            for key in table.keys() {
                match key.as_str() {
                    "value" | "default" | "required" | "tools" | "redact" => {}
                    other => anyhow::bail!("Unknown option {other:?} in [env] {name}"),
                }
            }
            let ctx = format!("[env] {name}");
            tools_phase = opt_bool(table, "tools", &ctx)?;
            redact = opt_bool(table, "redact", &ctx)?;
            if let Some(default) = table.get("default") {
                let fallback = match default {
                    toml::Value::String(value) => value.clone(),
                    toml::Value::Integer(number) => number.to_string(),
                    other => anyhow::bail!(
                        "Unsupported default value {other} in [env] {name}: want string or integer"
                    ),
                };
                EnvAction::Default(fallback)
            } else if opt_bool(table, "required", &ctx)? {
                EnvAction::Required { redact }
            } else if let Some(value) = table.get("value") {
                let assigned = match value {
                    toml::Value::String(value) => value.clone(),
                    toml::Value::Integer(number) => number.to_string(),
                    other => anyhow::bail!(
                        "Unsupported value {other} in [env] {name}: want string or integer"
                    ),
                };
                EnvAction::Set(assigned)
            } else {
                anyhow::bail!("[env] {name} needs one of `value`, `default`, or `required`");
            }
        }
        other => anyhow::bail!("Unsupported value {other} in [env] {name}"),
    };
    Ok(EnvEntry {
        name: name.to_string(),
        action,
        tools_phase,
        redact,
    })
}

/// Collect path strings from a directive value: a single string, an array of
/// strings and `{ path = â€¦ }` objects, or a bare `{ path = â€¦ }` object. The
/// deprecated `value`/`values` spellings are accepted as `path` aliases so
/// older configs keep working.
pub(crate) fn directive_paths(spec: &toml::Value, directive: &str) -> Result<Vec<(String, bool)>> {
    fn one(item: &toml::Value, directive: &str) -> Result<Vec<(String, bool)>> {
        match item {
            toml::Value::String(path) => Ok(vec![(path.clone(), false)]),
            toml::Value::Table(table) => {
                let raw = table
                    .get("path")
                    .or_else(|| table.get("value"))
                    .or_else(|| table.get("values"));
                let paths = match raw {
                    Some(toml::Value::String(path)) => vec![path.clone()],
                    Some(toml::Value::Array(paths)) => paths
                        .iter()
                        .map(|path| {
                            path.as_str().map(str::to_owned).with_context(|| {
                                format!("{directive} entry `path` must be a string or string array")
                            })
                        })
                        .collect::<Result<Vec<_>>>()?,
                    _ => anyhow::bail!("{directive} entry needs a `path` string"),
                };
                let tools_phase = opt_bool(table, "tools", &format!("{directive} entry"))?;
                Ok(paths.into_iter().map(|path| (path, tools_phase)).collect())
            }
            other => anyhow::bail!("Unsupported {directive} entry: {other}"),
        }
    }
    match spec {
        toml::Value::Array(items) => {
            let mut merged = Vec::new();
            for item in items {
                merged.extend(one(item, directive)?);
            }
            Ok(merged)
        }
        single => one(single, directive),
    }
}

/// Parse one `_.file` object: `{ path, redact, tools, expand }` (plus the
/// deprecated `value`/`values` aliases for `path`).
pub(crate) fn parse_file_directive(item: &toml::Value) -> Result<EnvFileDirective> {
    let (path, tools_phase) = match item {
        toml::Value::String(path) => (PathBuf::from(path), false),
        toml::Value::Table(table) => {
            let raw = table
                .get("path")
                .or_else(|| table.get("value"))
                .or_else(|| table.get("values"));
            let Some(path) = raw.and_then(toml::Value::as_str) else {
                anyhow::bail!("_.file entry needs a `path` string");
            };
            for key in table.keys() {
                match key.as_str() {
                    "path" | "value" | "values" | "redact" | "tools" | "expand" => {}
                    other => anyhow::bail!("Unknown option {other:?} in _.file entry"),
                }
            }
            let tools_phase = opt_bool(table, "tools", "_.file entry")?;
            (PathBuf::from(path), tools_phase)
        }
        other => anyhow::bail!("Unsupported _.file entry: {other}"),
    };
    let (redact, expand) = match item.as_table() {
        Some(table) => (
            opt_bool(table, "redact", "_.file entry")?,
            opt_bool(table, "expand", "_.file entry")?,
        ),
        None => (false, false),
    };
    Ok(EnvFileDirective {
        path,
        redact,
        tools_phase,
        expand,
    })
}

/// Resolve a directive path against the declaring file's directory
/// (mise `config_root`; here the containing directory).
fn resolve_against(path: &str, config_root: &Path) -> PathBuf {
    let candidate = PathBuf::from(path);
    if candidate.is_absolute() {
        candidate
    } else {
        config_root.join(candidate)
    }
}

/// Parse the `[env]` table of one `mise.toml` document.
///
/// `config_root` is the declaring file's directory; relative `_.path`,
/// `_.file`, and `_.source` entries resolve against it.
pub(crate) fn parse_mise_env(document: &toml::Value, config_root: &Path) -> Result<MiseEnv> {
    let mut parsed = MiseEnv::default();
    let Some(env) = document.get("env").and_then(toml::Value::as_table) else {
        return Ok(parsed);
    };
    for (name, spec) in env {
        if name == "_" {
            let Some(directives) = spec.as_table() else {
                anyhow::bail!("env._ must be a table of directives");
            };
            for (directive, value) in directives {
                match directive.as_str() {
                    "path" => {
                        for (raw, tools_phase) in directive_paths(value, "_.path")? {
                            parsed
                                .paths
                                .push((resolve_against(&raw, config_root), tools_phase));
                        }
                    }
                    "file" => {
                        let items = match value {
                            toml::Value::Array(items) => items.clone(),
                            single => vec![single.clone()],
                        };
                        for item in &items {
                            let mut entry = parse_file_directive(item)?;
                            entry.path =
                                resolve_against(&entry.path.to_string_lossy(), config_root);
                            parsed.files.push(entry);
                        }
                    }
                    "source" => {
                        for (raw, tools_phase) in directive_paths(value, "_.source")? {
                            parsed
                                .sources
                                .push((resolve_against(&raw, config_root), tools_phase));
                        }
                    }
                    other => anyhow::bail!("Unknown env directive _.{other}"),
                }
            }
            continue;
        }
        parsed.entries.push(parse_entry(name, spec)?);
    }
    if let Some(patterns) = document.get("redactions").and_then(toml::Value::as_array) {
        for pattern in patterns {
            let Some(pattern) = pattern.as_str() else {
                anyhow::bail!("redactions entries must be strings");
            };
            parsed.redactions.push(pattern.to_string());
        }
    }
    Ok(parsed)
}

/// Read through one bounded, regular-file descriptor. Nonblocking open prevents
/// FIFO replacement races; no-follow rejects final-component symlinks. Missing
/// files remain `None` for the caller's strict/lenient policy.
pub(crate) fn read_bounded_regular_file(path: &Path) -> Result<Option<String>> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_NOFOLLOW);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "Failed to read {} as a regular file (symlinks are not a regular file)",
                    path.display()
                )
            });
        }
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("Failed to stat {}", path.display()))?;
    anyhow::ensure!(
        metadata.is_file(),
        "Env file {} is not a regular file; refusing to load",
        path.display()
    );
    anyhow::ensure!(
        metadata.len() <= MAX_ENV_FILE_BYTES,
        "Env file {} exceeds {} bytes; refusing to load",
        path.display(),
        MAX_ENV_FILE_BYTES
    );

    // Read from the opened handle with a hard take() bound so a file that
    // lies about its size (or grows while being read) cannot exhaust memory.
    let mut buffer = Vec::with_capacity(
        usize::try_from(metadata.len()).unwrap_or(MAX_ENV_FILE_BYTES as usize) + 1,
    );
    file.take(MAX_ENV_FILE_BYTES + 1)
        .read_to_end(&mut buffer)
        .with_context(|| format!("Failed to read {}", path.display()))?;
    anyhow::ensure!(
        buffer.len() as u64 <= MAX_ENV_FILE_BYTES,
        "Env file {} exceeds {} bytes; refusing to load",
        path.display(),
        MAX_ENV_FILE_BYTES
    );
    let content = String::from_utf8(buffer)
        .with_context(|| format!("Env file {} is not valid UTF-8", path.display()))?;
    Ok(Some(content))
}

/// Parse dotenv content: `KEY=value`, optional `export` prefix, `#`
/// comments, single/double quotes. Malformed lines are hard errors â€”
/// silently skipping a line would set a partial environment that looks
/// complete.
fn parse_dotenv(content: &str, path: &Path) -> Result<Vec<(String, String)>> {
    let mut pairs = Vec::new();
    for (index, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line
            .strip_prefix("export")
            .filter(|rest| rest.starts_with(char::is_whitespace))
            .map_or(line, str::trim_start);
        let Some((key, value)) = line.split_once('=') else {
            anyhow::bail!(
                "Malformed line {} in {}: expected KEY=value",
                index + 1,
                path.display()
            );
        };
        let key = key.trim();
        validate_env_name(key)?;
        let value = value.trim();
        let unquoted = parse_dotenv_value(value);
        pairs.push((key.to_string(), unquoted.to_string()));
    }
    Ok(pairs)
}

/// Extract a dotenv value, respecting quoted spans so `#` inside quotes is
/// preserved while trailing `# comment` outside quotes is stripped cleanly.
fn parse_dotenv_value(value: &str) -> &str {
    let mut chars = value.char_indices();
    if let Some((_, quote @ ('"' | '\''))) = chars.next() {
        let mut escaped = false;
        for (idx, ch) in chars {
            if quote == '"' && escaped {
                escaped = false;
                continue;
            }
            if quote == '"' && ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == quote {
                let trailing = value[idx + ch.len_utf8()..].trim();
                if trailing.is_empty() || trailing.starts_with('#') {
                    return &value[quote.len_utf8()..idx];
                }
                break;
            }
        }
    }
    value.split(" #").next().unwrap_or(value).trim_end()
}

/// Scalar to string for JSON/TOML env files. Nested containers are rejected:
///
/// environment values are flat strings downstream.
fn flat_scalar(value: &serde_json::Value, key: &str, path: &Path) -> Result<Option<String>> {
    match value {
        serde_json::Value::String(text) => Ok(Some(text.clone())),
        serde_json::Value::Number(number) => Ok(Some(number.to_string())),
        serde_json::Value::Bool(flag) => Ok(Some(flag.to_string())),
        serde_json::Value::Null => Ok(None),
        other => anyhow::bail!("Non-scalar value for {key} in {}: {other}", path.display()),
    }
}

/// Load one `_.file` directive. Returns `Ok(None)` when the file is missing;
/// strict callers turn that into an error, lenient callers warn and skip.
pub(crate) fn load_env_file(directive: &EnvFileDirective) -> Result<Option<Vec<(String, String)>>> {
    let Some(content) = read_bounded_regular_file(&directive.path)? else {
        return Ok(None);
    };
    let extension = directive
        .path
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    // Extensionless files and `.env*` are dotenv; JSON/TOML select their own
    // parser. YAML has no vendored parser and fails closed with guidance.
    let pairs = match extension.as_str() {
        "json" => {
            let parsed: serde_json::Value = serde_json::from_str(&content)
                .with_context(|| format!("Failed to parse {}", directive.path.display()))?;
            let Some(table) = parsed.as_object() else {
                anyhow::bail!(
                    "Env file {} must hold a top-level object",
                    directive.path.display()
                );
            };
            let mut pairs = Vec::with_capacity(table.len());
            for (key, value) in table {
                validate_env_name(key)?;
                if let Some(text) = flat_scalar(value, key, &directive.path)? {
                    pairs.push((key.clone(), text));
                }
            }
            pairs
        }
        "toml" => {
            let parsed: toml::Value = toml::from_str(&content)
                .with_context(|| format!("Failed to parse {}", directive.path.display()))?;
            let Some(table) = parsed.as_table() else {
                anyhow::bail!(
                    "Env file {} must hold a top-level table",
                    directive.path.display()
                );
            };
            let mut pairs = Vec::with_capacity(table.len());
            for (key, value) in table {
                validate_env_name(key)?;
                match value {
                    toml::Value::String(text) => pairs.push((key.clone(), text.clone())),
                    toml::Value::Integer(number) => pairs.push((key.clone(), number.to_string())),
                    toml::Value::Float(number) => pairs.push((key.clone(), number.to_string())),
                    toml::Value::Boolean(flag) => pairs.push((key.clone(), flag.to_string())),
                    other => anyhow::bail!(
                        "Non-scalar value for {key} in {}: {other}",
                        directive.path.display()
                    ),
                }
            }
            pairs
        }
        "yaml" | "yml" => {
            anyhow::bail!(
                "Env file {} is YAML, which OMG cannot parse; convert it to dotenv, JSON, or TOML",
                directive.path.display()
            );
        }
        _ => parse_dotenv(&content, &directive.path)?,
    };
    Ok(Some(pairs))
}

/// How strictly to treat missing inputs.
///
/// Explicit `run` and task execution fail closed. Automatic hooks no longer
/// resolve project environments; tests retain the legacy lenient mode as a
/// comparison for required-input handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Strictness {
    /// Fail closed on missing files and unmet `required` entries.
    Strict,
    /// Warn once and skip missing files and unmet `required` entries.
    #[cfg(test)]
    Lenient,
}

/// Accumulator for one resolution pass.
struct Resolver<'a> {
    /// Base environment (process snapshot): never mutated, only read.
    base: &'a HashMap<String, String>,
    /// config_root for `{{config_root}}` templates.
    config_root: String,
    /// Ordered assignments; later entries override earlier ones.
    assigned: Vec<(String, String)>,
    /// Index into `assigned` for override-in-place.
    index: HashMap<String, usize>,
    unset: Vec<String>,
    redacted: HashSet<String>,
    patterns: &'a [String],
    strict: Strictness,
    defer_required: bool,
    warned: bool,
}

impl Resolver<'_> {
    fn lookup(&self, name: &str) -> Option<String> {
        if name == "\0config_root" {
            return Some(self.config_root.clone());
        }
        if self.unset.iter().any(|removed| removed == name) {
            return None;
        }
        self.index
            .get(name)
            .and_then(|position| self.assigned.get(*position))
            .map(|(_, value)| value.clone())
            .or_else(|| self.base.get(name).cloned())
    }

    fn warn(&mut self, message: &str) {
        if !self.warned {
            self.warned = true;
            tracing::warn!("{message}");
        }
    }

    fn assign(&mut self, name: &str, value: String, redact: bool) {
        if ResolvedEnv::is_redacted(name, redact, self.patterns) {
            self.redacted.insert(name.to_string());
        }
        if let Some(position) = self.index.get(name) {
            self.assigned[*position] = (name.to_string(), value);
        } else {
            self.index.insert(name.to_string(), self.assigned.len());
            self.assigned.push((name.to_string(), value));
        }
        self.unset.retain(|removed| removed != name);
    }

    fn remove(&mut self, name: &str) {
        if let Some(position) = self.index.remove(name) {
            self.assigned.remove(position);
            self.index.clear();
            for (slot, (key, _)) in self.assigned.iter().enumerate() {
                self.index.insert(key.clone(), slot);
            }
        }
        if !self.unset.contains(&name.to_string()) {
            self.unset.push(name.to_string());
        }
    }

    /// Apply one entry in the current phase. Returns `Ok(false)` when the
    /// entry belongs to the other phase.
    fn apply_entry(&mut self, entry: &EnvEntry, tools_phase: bool) -> Result<bool> {
        if entry.tools_phase != tools_phase {
            return Ok(false);
        }
        match &entry.action {
            EnvAction::Set(raw) => {
                let value = expand_templates(raw, &|name| self.lookup(name))?;
                self.assign(&entry.name, value, entry.redact);
            }
            EnvAction::Default(raw) => {
                let current = self.lookup(&entry.name);
                if current.as_deref().is_none_or(str::is_empty) {
                    let value = expand_templates(raw, &|name| self.lookup(name))?;
                    self.assign(&entry.name, value, entry.redact);
                } else if let Some(value) = current {
                    self.assign(&entry.name, value, entry.redact);
                }
            }
            EnvAction::Required { .. } => {
                let current = self.lookup(&entry.name);
                if current.as_deref().is_none_or(str::is_empty) {
                    if !self.defer_required {
                        let message = format!(
                            "Required environment variable {} is not set; define it in the shell or mise.local.toml",
                            entry.name
                        );
                        if self.strict == Strictness::Strict {
                            anyhow::bail!("{message}");
                        }
                        self.warn(&message);
                    }
                } else if let Some(value) = current {
                    self.assign(&entry.name, value, entry.redact);
                }
            }
            EnvAction::Unset => self.remove(&entry.name),
        }
        Ok(true)
    }

    /// Apply one loaded file's pairs in the current phase.
    fn apply_file(
        &mut self,
        directive: &EnvFileDirective,
        pairs: &[(String, String)],
        tools_phase: bool,
    ) {
        if directive.tools_phase != tools_phase {
            return;
        }
        for (key, raw) in pairs {
            let value = if directive.expand {
                expand_dollar(raw, &|name| self.lookup(name))
            } else {
                raw.clone()
            };
            self.assign(key, value, directive.redact);
        }
    }
}

/// Resolve one parsed `[env]` in two phases: entries without `tools = true`
/// first (so tool installs see them), then the lazy `tools = true` phase
/// once `PATH` is final.
fn resolve_one(
    parsed: &MiseEnv,
    file_pairs: &[(EnvFileDirective, Vec<(String, String)>)],
    base: &HashMap<String, String>,
    config_root: &Path,
    patterns: &[String],
    strict: Strictness,
    defer_required: bool,
) -> Result<ResolvedEnv> {
    let mut resolver = Resolver {
        base,
        config_root: config_root.display().to_string(),
        assigned: Vec::new(),
        index: HashMap::new(),
        unset: Vec::new(),
        redacted: HashSet::new(),
        patterns,
        strict,
        defer_required,
        warned: false,
    };
    for tools_phase in [false, true] {
        for (directive, pairs) in file_pairs {
            if directive.tools_phase == tools_phase {
                resolver.apply_file(directive, pairs, tools_phase);
            }
        }
        for entry in &parsed.entries {
            resolver.apply_entry(entry, tools_phase)?;
        }
        let paths: Vec<String> = parsed
            .paths
            .iter()
            .filter(|(_, phase)| *phase == tools_phase)
            .map(|(path, _)| path.display().to_string())
            .collect();
        if !paths.is_empty() {
            let current = resolver.lookup("PATH").unwrap_or_default();
            let path = if current.is_empty() {
                paths.join(":")
            } else {
                format!("{}:{current}", paths.join(":"))
            };
            // PATH is an ordered layer effect like any other assignment.
            // Deferring it would hide parent paths from later source scripts
            // and let a parent source overwrite a child's later directive.
            resolver.assign("PATH", path, false);
        }
        for (script, phase) in &parsed.sources {
            if *phase != tools_phase {
                continue;
            }
            #[cfg(unix)]
            {
                // Resolve source effects in their declaring layer so later
                // documents see them and can override them. Do not replay
                // these scripts after the chain has already been merged.
                let mut effective = resolver.base.clone();
                effective.extend(resolver.assigned.iter().cloned());
                for name in &resolver.unset {
                    effective.remove(name);
                }
                let sourced = eval_sourced_file(script, &effective)?;
                for (key, value) in sourced.set {
                    resolver.assign(&key, value, false);
                }
                for key in sourced.unset {
                    resolver.remove(&key);
                }
            }
            #[cfg(not(unix))]
            anyhow::bail!(
                "_.source scripts require a Unix shell: {}",
                script.display()
            );
        }
    }
    Ok(ResolvedEnv {
        set: resolver.assigned,
        unset: resolver.unset,
        path_additions: Vec::new(),
        sources: Vec::new(),
        redacted: resolver.redacted,
    })
}

pub(crate) fn resolve_task_env(
    parsed: &MiseEnv,
    base: &HashMap<String, String>,
    config_root: &Path,
) -> Result<ResolvedEnv> {
    let file_pairs = parsed
        .files
        .iter()
        .map(|directive| {
            let pairs = load_env_file(directive)?.with_context(|| {
                format!("Task env file not found: {}", directive.path.display())
            })?;
            Ok((directive.clone(), pairs))
        })
        .collect::<Result<Vec<_>>>()?;
    resolve_one(
        parsed,
        &file_pairs,
        base,
        config_root,
        &parsed.redactions,
        Strictness::Strict,
        false,
    )
}

/// Merge one [`ResolvedEnv`] into an accumulated chain result: later files
/// override earlier assignments, removals win over prior assignments, and
/// path additions, sources, and redactions accumulate in order.
fn merge_chain(accumulated: &mut ResolvedEnv, next: ResolvedEnv) {
    let mut index: HashMap<String, usize> = HashMap::new();
    for (slot, (key, _)) in accumulated.set.iter().enumerate() {
        index.insert(key.clone(), slot);
    }
    for (key, value) in next.set {
        accumulated.unset.retain(|removed| removed != &key);
        if let Some(slot) = index.get(&key).copied() {
            accumulated.set[slot] = (key, value);
        } else {
            index.insert(key.clone(), accumulated.set.len());
            accumulated.set.push((key, value));
        }
    }
    for removed in next.unset {
        accumulated.set.retain(|(key, _)| key != &removed);
        if !accumulated.unset.contains(&removed) {
            accumulated.unset.push(removed);
        }
    }
    accumulated.path_additions.extend(next.path_additions);
    for script in next.sources {
        if !accumulated.sources.contains(&script) {
            accumulated.sources.push(script);
        }
    }
    accumulated.redacted.extend(next.redacted);
}

/// Load and resolve `[env]` from `start` and its ancestors.
///
/// `base` is the process environment snapshot. Production callers use
/// [`Strictness::Strict`] and fail closed on missing required inputs.
pub(crate) fn load_mise_env_chain(
    start: &Path,
    base: &HashMap<String, String>,
    strict: Strictness,
) -> Result<ResolvedEnv> {
    let mut merged = ResolvedEnv::default();
    let mut effective = base.clone();
    let mut patterns: Vec<String> = Vec::new();
    let mut required_entries: Vec<(String, bool)> = Vec::new();
    for document in super::mise_config::load(start, base)? {
        let parsed = parse_mise_env(&document.value, &document.root)
            .with_context(|| format!("Invalid mise environment in {}", document.path.display()))?;
        patterns.extend(parsed.redactions.iter().cloned());
        for entry in &parsed.entries {
            if matches!(entry.action, EnvAction::Required { .. }) {
                required_entries.push((entry.name.clone(), entry.redact));
            }
        }
        let config_root = &document.root;
        let mut file_pairs = Vec::new();
        for directive in &parsed.files {
            match load_env_file(directive)? {
                Some(pairs) => file_pairs.push((directive.clone(), pairs)),
                None if strict == Strictness::Strict => {
                    anyhow::bail!("Env file not found: {}", directive.path.display());
                }
                // Same warn-once-per-process pattern as stale pins in the
                // hook: a deleted `.env` must not spam every prompt.
                None => {
                    use std::sync::atomic::{AtomicBool, Ordering};
                    static WARNED_MISSING_ENV_FILE: AtomicBool = AtomicBool::new(false);
                    if !WARNED_MISSING_ENV_FILE.swap(true, Ordering::Relaxed) {
                        tracing::warn!("Ignoring missing env file: {}", directive.path.display());
                    }
                }
            }
        }
        let resolved = resolve_one(
            &parsed,
            &file_pairs,
            &effective,
            config_root,
            &patterns,
            strict,
            true,
        )?;
        effective.extend(resolved.set.iter().cloned());
        for name in &resolved.unset {
            effective.remove(name);
        }
        merge_chain(&mut merged, resolved);
    }
    let mut warned_missing_required = false;
    for (name, redact) in required_entries {
        if effective
            .get(&name)
            .map(String::as_str)
            .is_none_or(str::is_empty)
        {
            let message = format!(
                "Required environment variable {name} is not set; define it in the shell or mise.local.toml"
            );
            if strict == Strictness::Strict {
                anyhow::bail!("{message}");
            }
            if !warned_missing_required {
                warned_missing_required = true;
                tracing::warn!("{message}");
            }
        } else if ResolvedEnv::is_redacted(&name, redact, &patterns) {
            merged.redacted.insert(name);
        }
    }
    Ok(merged)
}

/// Evaluate a `_.source` script and return the variables it defines.
///
/// Runs the script with `bash` (falling back to `sh`), snapshots
/// `env -0` before and after inside the same shell, and returns the
/// difference. A non-zero script exit is a hard error: a half-sourced
/// environment must never silently apply.
#[cfg(unix)]
pub(crate) fn eval_sourced_file(
    script: &Path,
    base: &HashMap<String, String>,
) -> Result<ResolvedEnv> {
    fn snapshot(
        shell: &str,
        script: Option<&Path>,
        base: &HashMap<String, String>,
    ) -> Result<HashMap<String, String>> {
        const ENV_COMPLETE_MARKER: &[u8] = b"__OMG_ENV_SNAPSHOT_COMPLETE__\0";
        let mut command = std::process::Command::new(shell);
        command.env_clear().envs(base);
        command.arg("-c");
        if let Some(script) = script {
            command.arg(
                ". \"$0\" >/dev/null 2>&1 && env -0 && printf '__OMG_ENV_SNAPSHOT_COMPLETE__\\0'",
            );
            command.arg(script);
        } else {
            command.arg("env -0 && printf '__OMG_ENV_SNAPSHOT_COMPLETE__\\0'");
        }
        // A hostile script path must not become shell syntax: it travels as
        // `$0`, never interpolated into the program text.
        let output = command.output().with_context(|| {
            format!(
                "Failed to run {shell} for {}",
                script.map_or_else(|| "-".into(), |s: &Path| s.display().to_string())
            )
        })?;
        if !output.status.success() {
            let which = script.map_or_else(
                || "baseline snapshot".to_string(),
                |s| format!("sourcing {}", s.display()),
            );
            anyhow::bail!("{shell} failed while {which}");
        }
        // Require the explicit completion marker so an early `exit 0` inside
        // the sourced script cannot masquerade as an empty environment and
        // unset the entire baseline.
        let Some(env_bytes) = output.stdout.strip_suffix(ENV_COMPLETE_MARKER) else {
            let which = script.map_or_else(
                || "baseline snapshot".to_string(),
                |s| format!("sourcing {}", s.display()),
            );
            anyhow::bail!(
                "{shell} exited early before completing environment snapshot while {which}"
            );
        };
        Ok(parse_nul_env(env_bytes))
    }

    let shell = if which_shell("bash") { "bash" } else { "sh" };
    let before = snapshot(shell, None, base)?;
    let after = snapshot(shell, Some(script), base)?;
    let mut unset: Vec<String> = before
        .keys()
        .filter(|key| !after.contains_key(*key))
        .cloned()
        .collect();
    unset.sort();
    let mut set: Vec<(String, String)> = after
        .into_iter()
        .filter(|(key, value)| before.get(key) != Some(value))
        .collect();
    set.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(ResolvedEnv {
        set,
        unset,
        ..ResolvedEnv::default()
    })
}

/// Whether `shell` resolves to an executable on `PATH` (checked without spawning it).
#[cfg(unix)]
fn which_shell(name: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;

    let Some(path_env) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_env).any(|dir| {
        let candidate = dir.join(name);
        candidate
            .metadata()
            .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
    })
}

/// Parse NUL-separated `KEY=value` records from `env -0` output. Records
/// without `=` cannot come from `env` and are ignored defensively.
fn parse_nul_env(output: &[u8]) -> HashMap<String, String> {
    let mut vars = HashMap::new();
    for record in output.split(|byte| *byte == 0) {
        let Ok(text) = std::str::from_utf8(record) else {
            continue;
        };
        if let Some((key, value)) = text.split_once('=')
            && !key.is_empty()
            && validate_env_name(key).is_ok()
        {
            vars.insert(key.to_string(), value.to_string());
        }
    }
    vars
}

#[cfg(test)]
#[path = "mise_env_tests.rs"]
mod tests;

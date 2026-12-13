//! Resolve task environment overlays without mutating the parent process.

use std::collections::HashMap;
use std::process::Command;

use anyhow::Result;

pub(super) fn command_environment(command: &Command) -> Result<HashMap<String, String>> {
    // An override may replace or remove inherited non-UTF-8 data. Only
    // values that survive into the task environment need to be decoded.
    let mut effective: HashMap<_, _> = std::env::vars_os().collect();
    for (key, value) in command.get_envs() {
        if let Some(value) = value {
            effective.insert(key.to_owned(), value.to_owned());
        } else {
            effective.remove(key);
        }
    }
    effective
        .into_iter()
        .map(|(key, value)| {
            let key = key
                .into_string()
                .map_err(|_| anyhow::anyhow!("Environment name is not UTF-8"))?;
            let value = value
                .into_string()
                .map_err(|_| anyhow::anyhow!("Environment value is not UTF-8"))?;
            Ok((key, value))
        })
        .collect()
}

pub(super) fn apply_resolved_environment(
    command: &mut Command,
    resolved: &crate::config::mise_env::ResolvedEnv,
) -> Result<()> {
    let mut effective = command_environment(command)?;
    if !resolved.path_additions.is_empty() {
        effective =
            crate::config::mise_env::with_path_overlay(&effective, &resolved.path_additions);
        if let Some(path) = effective.get("PATH") {
            command.env("PATH", path);
        }
    }
    for (key, value) in &resolved.set {
        command.env(key, value);
        effective.insert(key.clone(), value.clone());
    }
    for key in &resolved.unset {
        command.env_remove(key);
        effective.remove(key);
    }
    #[cfg(unix)]
    for script in &resolved.sources {
        let sourced = crate::config::mise_env::eval_sourced_file(script, &effective)?;
        for (key, value) in sourced.set {
            command.env(&key, &value);
            effective.insert(key, value);
        }
        for key in sourced.unset {
            command.env_remove(&key);
            effective.remove(&key);
        }
    }
    #[cfg(not(unix))]
    anyhow::ensure!(
        resolved.sources.is_empty(),
        "_.source scripts require a Unix shell"
    );
    Ok(())
}

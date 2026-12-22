//! Root-controlled program lookup, environment scrubbing, and sudo re-execution.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use super::{ELEVATED_MARKER, FLOW_PARENT_RECORDS, SYSTEM_PATH, get_yes_flag};

/// Environment variables stripped from every sudo child. One list so a new
/// scrub variable cannot be added in one elevation path and missed in another.
pub(super) const PRIVILEGED_ENV_SCRUB: &[&str] = &[
    // Package-manager configuration can define root-executed transaction hooks.
    "APT_CONFIG",
    "DPKG_ROOT",
    "DPKG_ADMINDIR",
    "RPM_CONFIGDIR",
    "DNF0",
    "DNF1",
    "DNF2",
    "DNF3",
    "DNF4",
    "DNF5",
    "DNF6",
    "DNF7",
    "DNF8",
    "DNF9",
    "OMG_PACMAN_CONF",
    "OMG_PACMAN_ROOT",
    "OMG_PACMAN_DB_DIR",
    "OMG_PACMAN_SYNC_DIR",
    "OMG_PACMAN_LOCAL_DIR",
    "OMG_PACMAN_CACHE_DIR",
    "OMG_PACMAN_CACHE_ROOT_DIR",
    "OMG_PACMAN_MIRRORLIST",
    // State and configuration redirection: a root child must resolve its
    // config, policy, data, cache and socket locations itself, never from the
    // caller's environment. `paths::env_path` also refuses these for root, so
    // this list covers paths that read the environment directly.
    "OMG_CONFIG_DIR",
    "OMG_DATA_DIR",
    "OMG_CACHE_DIR",
    "OMG_DAEMON_DATA_DIR",
    "OMG_SOCKET_PATH",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR",
    // Diagnostic sinks and trust-policy overrides that must not be selectable
    // by the caller of a privileged operation.
    "OMG_SENTRY_DSN",
    "OMG_SELF_UPDATE_ALLOW_UNVERIFIED_PROVENANCE",
    // TLS trust anchors and the egress path. reqwest reads these on its own
    // (rustls-native-certs honours SSL_CERT_FILE/SSL_CERT_DIR; hyper-util reads
    // the proxy variables), so a permissive sudoers env_keep would otherwise
    // let the caller choose which CA root trusts or which proxy it talks to.
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "CURL_CA_BUNDLE",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "https_proxy",
    "http_proxy",
    "all_proxy",
    "no_proxy",
    // Force terminal-based password prompt, never GUI askpass
    "SUDO_ASKPASS",
    "SSH_ASKPASS",
    "SSH_ASKPASS_REQUIRE",
    // Invoking-user spoofing vector: sudo sets SUDO_USER itself, so an
    // inherited DOAS_USER must never be smuggled into a sudo child.
    "DOAS_USER",
    // Cargo build environment
    "CARGO_PRIMARY_PACKAGE",
    "CARGO_MANIFEST_DIR",
    "CARGO_TARGET_DIR",
    "CARGO_PKG_NAME",
    "CARGO_PKG_VERSION",
    "OUT_DIR",
    // Library injection vectors (Linux)
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "LD_DEBUG",
    // Library injection vectors (macOS dyld; sudo strips these by default,
    // but a permissive sudoers env_keep must not smuggle them into root)
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
    "DYLD_FALLBACK_FRAMEWORK_PATH",
    "DYLD_FRAMEWORK_PATH",
    // Script execution vectors (CWE-250 / CWE-426)
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "PYTHONUSERBASE",
    "RUBYLIB",
    "RUBYOPT",
    "PERL5LIB",
    "PERL5OPT",
    "PERLLIB",
    "NODE_PATH",
    "NODE_OPTIONS",
    // Shell startup and parsing vectors: sourced or honored by non-interactive
    // sh/bash/zsh, which is how package maintainer scripts run as root.
    "BASH_ENV",
    "ENV",
    "PS4",
    "CDPATH",
    "IFS",
    "GLOBIGNORE",
    "ZDOTDIR",
    "SHELLOPTS",
    "BASHOPTS",
];

/// Dynamic environment variable prefixes that cannot be enumerated statically
/// (CWE-250):
/// - `DNF_VAR_*`: DNF repository files interpolate arbitrary `DNF_VAR_*` names.
/// - `LD_*` / `DYLD_*`: Linux glibc / macOS dyld dynamic linker controls.
/// - `BASH_FUNC_*`: exported bash functions inherited across exec.
///
/// Operates on raw encoded bytes so non-UTF-8 keys are still removed.
fn dangerous_prefixed_env_names() -> Vec<OsString> {
    const PREFIXES: &[&[u8]] = &[b"DNF_VAR_", b"LD_", b"DYLD_", b"BASH_FUNC_"];
    std::env::vars_os()
        .filter_map(|(name, _)| {
            let bytes = name.as_encoded_bytes();
            PREFIXES
                .iter()
                .any(|prefix| bytes.starts_with(prefix))
                .then_some(name)
        })
        .collect()
}

pub(crate) fn scrub_std_env(command: &mut std::process::Command) {
    command.env("PATH", SYSTEM_PATH);
    for name in PRIVILEGED_ENV_SCRUB {
        command.env_remove(name);
    }
    for name in dangerous_prefixed_env_names() {
        command.env_remove(name);
    }
}

/// Strip [`PRIVILEGED_ENV_SCRUB`] from a sudo command builder.
fn scrub_privileged_env(command: &mut tokio::process::Command) {
    scrub_std_env(command.as_std_mut());
}

/// Resolve a canonical executable path whose file and every ancestor are controlled by root.
/// Canonicalization permits the standard /bin -> /usr/bin merged layout.
pub fn root_controlled_program_path(program: &str) -> anyhow::Result<PathBuf> {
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
    let mut last_trust_error = None;
    for candidate in candidates {
        match trusted_executable_path(&candidate) {
            Ok(path) => return Ok(path),
            Err(error) => {
                let not_found = error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound);
                if !not_found {
                    last_trust_error = Some(error);
                }
            }
        }
    }
    if let Some(error) = last_trust_error {
        return Err(error.context(format!(
            "Refusing untrusted system executable candidate for {program}"
        )));
    }
    anyhow::bail!("No root-controlled system executable found for {program}")
}

pub(super) fn trusted_executable_path(path: &Path) -> anyhow::Result<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let path = std::fs::canonicalize(path)?;
        let metadata = std::fs::metadata(&path)?;
        anyhow::ensure!(
            metadata.is_file() && metadata.mode() & 0o111 != 0,
            "Not executable"
        );
        for ancestor in path.ancestors() {
            let metadata = std::fs::metadata(ancestor)?;
            anyhow::ensure!(
                metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
                "Executable path is writable by an unprivileged account: {}",
                ancestor.display()
            );
        }
        Ok(path)
    }
    #[cfg(not(unix))]
    anyhow::bail!(
        "Privilege elevation is unsupported on this platform: {}",
        path.display()
    )
}

pub fn system_command(program: &str) -> anyhow::Result<std::process::Command> {
    let mut command = std::process::Command::new(root_controlled_program_path(program)?);
    scrub_std_env(&mut command);
    Ok(command)
}

pub fn sudo_command() -> anyhow::Result<tokio::process::Command> {
    Ok(system_command("sudo")?.into())
}

fn is_valid_invoking_username(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && !name.contains('/')
        && !name.contains("..")
        && !name.chars().any(char::is_control)
        && name.len() <= 256
}

/// Resolve and validate the invoking account name from `SUDO_USER`/`DOAS_USER`.
///
/// Fails closed if either variable is present with an invalid username (empty,
/// leading `-`, `/`, `..`, control characters, or over 256 bytes) or if both
/// variables are set and disagree. Never falls through from an invalid
/// `SUDO_USER` to `DOAS_USER`.
pub(crate) fn resolve_invoking_user<'a>(
    sudo_user: Option<&'a str>,
    doas_user: Option<&'a str>,
) -> anyhow::Result<Option<&'a str>> {
    if let Some(user) = sudo_user {
        anyhow::ensure!(is_valid_invoking_username(user), "Invalid SUDO_USER value");
    }
    if let Some(user) = doas_user {
        anyhow::ensure!(is_valid_invoking_username(user), "Invalid DOAS_USER value");
    }
    if let (Some(sudo), Some(doas)) = (sudo_user, doas_user) {
        anyhow::ensure!(sudo == doas, "Conflicting SUDO_USER and DOAS_USER values");
    }
    Ok(sudo_user.or(doas_user))
}

/// Effective identity of the account that initiated an elevated process.
///
/// Numeric `SUDO_UID` is intentionally ignored: permissive sudoers `SETENV`
/// rules can preserve caller-selected numeric values. `sudo` and `doas`
/// establish an invoking user name; resolving that name through the system
/// account database gives ownership checks and audit records one consistent
/// identity source.
pub fn invoking_uid() -> anyhow::Result<u32> {
    use anyhow::Context;

    let effective_uid = rustix::process::geteuid().as_raw();
    if effective_uid != 0 {
        return Ok(effective_uid);
    }
    let read_env = |name: &str| -> anyhow::Result<Option<String>> {
        match std::env::var_os(name) {
            None => Ok(None),
            Some(value) => value
                .into_string()
                .map(Some)
                .map_err(|_| anyhow::anyhow!("{name} is not valid UTF-8")),
        }
    };
    let sudo_user = read_env("SUDO_USER")?;
    let doas_user = read_env("DOAS_USER")?;
    let Some(user) = resolve_invoking_user(sudo_user.as_deref(), doas_user.as_deref())? else {
        return Ok(0);
    };
    let account = nix::unistd::User::from_name(user)
        .with_context(|| format!("Failed to resolve invoking account '{user}'"))?
        .with_context(|| format!("Invoking account '{user}' does not exist"))?;
    Ok(account.uid.as_raw())
}

#[cfg(target_os = "linux")]
pub(super) struct ElevationPathEntry {
    pub(super) owner: u32,
    pub(super) mode: u32,
    pub(super) is_file: bool,
    pub(super) is_directory: bool,
    pub(super) device: u64,
    pub(super) inode: u64,
}

/// Validate the namespace from root outward, establishing each trusted parent
/// before looking at its child. Unlike system-program lookup, symlinks are not
/// canonicalized: a candidate must name the running inode in a namespace that
/// an unprivileged account cannot replace. Root-admin replacement remains within
/// the trusted administrative boundary.
#[cfg(target_os = "linux")]
pub(super) fn root_controlled_elevation_path(
    candidate: &Path,
    running_identity: (u64, u64),
    mut inspect: impl FnMut(&Path) -> std::io::Result<ElevationPathEntry>,
) -> bool {
    use std::path::Component;

    if !candidate.is_absolute() {
        return false;
    }
    let mut prefix = PathBuf::new();
    let mut components = candidate.components().peekable();
    let mut valid = false;
    while let Some(component) = components.next() {
        if !matches!(component, Component::RootDir | Component::Normal(_)) {
            return false;
        }
        prefix.push(component);
        let Ok(entry) = inspect(&prefix) else {
            return false;
        };
        if entry.owner != 0 || entry.mode & 0o022 != 0 {
            return false;
        }
        if components.peek().is_none() {
            valid = entry.is_file
                && entry.mode & 0o111 != 0
                && (entry.device, entry.inode) == running_identity;
            break;
        }
        if !entry.is_directory {
            return false;
        }
    }
    valid
}

/// Root-controlled Linux installations can re-exec directly in containers that
/// deny cross-UID procfs access. Mutable installations retain the pinned proc
/// inode. Selection happens before sudo, never as a retry after payload failure.
pub(super) fn elevation_executable() -> anyhow::Result<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;

        let pinned = PathBuf::from(format!("/proc/{}/exe", std::process::id()));
        let running = std::fs::metadata(&pinned)?;
        if let Ok(candidate) = std::fs::read_link(&pinned)
            && root_controlled_elevation_path(&candidate, (running.dev(), running.ino()), |path| {
                let metadata = std::fs::symlink_metadata(path)?;
                Ok(ElevationPathEntry {
                    owner: metadata.uid(),
                    mode: metadata.mode(),
                    is_file: metadata.is_file(),
                    is_directory: metadata.is_dir(),
                    device: metadata.dev(),
                    inode: metadata.ino(),
                })
            })
        {
            return Ok(candidate);
        }
        Ok(pinned)
    }
    #[cfg(not(target_os = "linux"))]
    trusted_executable_path(&std::env::current_exe()?)
}

pub(super) fn reject_privileged_program_in_dev_mode(
    dev_mode: bool,
    program: &str,
    args: &[&str],
) -> anyhow::Result<()> {
    anyhow::ensure!(
        !dev_mode,
        "Privilege elevation not supported in development mode.\n\
         \n\
         Options:\n\
         • Prime sudo credentials: omg doctor --turbo\n\
         • Run directly with sudo: sudo {program} {args:?}"
    );
    Ok(())
}

async fn sudo_preflight_status(sudo_program: &Path) -> std::io::Result<std::process::ExitStatus> {
    let mut preflight = tokio::process::Command::new(sudo_program);
    scrub_privileged_env(&mut preflight);
    preflight
        .arg("-n")
        .arg("-v")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .await
}

// Direct sudo has no prepared transaction to review. Admit only the maintenance
// forms emitted by our adapters, even when no explicit policy is configured.
pub(super) fn validate_native_maintenance(program: &str, args: &[&str]) -> anyhow::Result<()> {
    let allowed = match (program, args) {
        ("apt-get", ["update"]) => true,
        ("dnf", args) => {
            let args = match args {
                [comment, rest @ ..] if comment.starts_with("--comment=omg-") => rest,
                _ => args,
            };
            match args {
                ["remove", "-y", packages @ ..] => {
                    !packages.is_empty()
                        && packages
                            .iter()
                            .all(|name| !name.is_empty() && !name.starts_with('-'))
                }
                ["clean", "packages"]
                | [
                    "--refresh",
                    "--setopt=*.skip_if_unavailable=false",
                    "makecache",
                    "-y",
                ]
                | ["autoremove", "--assumeyes"]
                | [
                    "autoremove",
                    "--setopt=assumeyes=false",
                    "--setopt=defaultyes=false",
                ] => true,
                _ => false,
            }
        }
        _ => false,
    };
    anyhow::ensure!(
        allowed,
        "Unsupported direct sudo operation for {program}; installs and upgrades require a reviewed transaction"
    );
    Ok(())
}

/// Run a supported native maintenance command under sudo.
///
/// Unlike [`run_privileged_child`] this never re-executes omg: the native
/// package manager runs directly with explicit arguments. Credentials are
/// validated with `sudo -n -v`; when that fails in an interactive session,
/// one authentication prompt is offered. The payload runs with `sudo -n`
/// so expired credentials cannot cause a second prompt.
///
/// # Errors
/// Dev/test mode bails without touching sudo. A password requirement in a
/// non-interactive session, or a nonzero child status, is returned as an error.
pub async fn run_privileged_program(program: &str, args: &[&str]) -> anyhow::Result<()> {
    run_privileged_program_with(
        crate::core::paths::test_mode() || std::env::var("CARGO_PRIMARY_PACKAGE").is_ok(),
        program,
        args,
        root_controlled_program_path,
        console::user_attended(),
    )
    .await
}

async fn run_privileged_program_with(
    dev_mode: bool,
    program: &str,
    args: &[&str],
    resolve: impl Fn(&str) -> anyhow::Result<PathBuf>,
    attended: bool,
) -> anyhow::Result<()> {
    // Detect dev/test mode — identical contract to run_self_sudo.
    reject_privileged_program_in_dev_mode(dev_mode, program, args)?;

    validate_native_maintenance(program, args)?;
    let program_path = resolve(program)?;
    let sudo_program = resolve("sudo")?;
    run_privileged_program_in(&sudo_program, program, &program_path, args, attended).await
}

pub(super) async fn run_privileged_program_in(
    sudo_program: &Path,
    program: &str,
    program_path: &Path,
    args: &[&str],
    attended: bool,
) -> anyhow::Result<()> {
    // Pre-flight: validate/refresh credentials WITHOUT running the payload,
    // so a password requirement is detected before any partial work.
    let authenticated = match sudo_preflight_status(sudo_program).await {
        Ok(status) if status.success() => true,
        Ok(_) => false,
        Err(e) => {
            return Err(anyhow::anyhow!(
                "Failed to run sudo for privilege elevation: {e}\n\
                 \n\
                 Run 'omg doctor --turbo' interactively to prime sudo credentials,\n\
                 and use your administrator-approved sudo policy for automation."
            ));
        }
    };

    if !authenticated {
        if get_yes_flag() || !attended {
            anyhow::bail!(
                "Privilege elevation requires a password but no interactive terminal is available.\n\
                 \n\
                 Run 'omg doctor --turbo' interactively to prime sudo credentials,\n\
                 and use your administrator-approved sudo policy for automation."
            );
        }
        // One interactive authentication prompt with inherited stdio.
        let mut auth_cmd = tokio::process::Command::new(sudo_program);
        scrub_privileged_env(&mut auth_cmd);
        let status = auth_cmd
            .arg("-v")
            .stdin(std::process::Stdio::inherit())
            .stdout(std::process::Stdio::inherit())
            .stderr(std::process::Stdio::inherit())
            .status()
            .await
            .map_err(|e| anyhow::anyhow!("Failed to run sudo for credential validation: {e}"))?;
        if !status.success() {
            anyhow::bail!("sudo authentication failed");
        }
    }

    let audit_targets = args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
    crate::core::security::audit::record_operation(program, &audit_targets, "attempt")?;
    let mut elevated = tokio::process::Command::new(sudo_program);
    scrub_privileged_env(&mut elevated);
    elevated
        // Authentication is complete. If credentials expire now, fail rather
        // than offering a second prompt inside a previously confirmed mutation.
        .arg("-n")
        .arg("--")
        .arg(program_path)
        .args(args)
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit());
    #[cfg(feature = "fedora")]
    let status = if program == "dnf" {
        let cache_cleanup = args == ["clean", "packages"];
        tokio::task::spawn_blocking(move || {
            crate::package_managers::DnfPackageManager::run_native_command(
                elevated.into_std(),
                cache_cleanup,
            )
        })
        .await?
    } else {
        elevated.status().await
    };
    #[cfg(not(feature = "fedora"))]
    let status = elevated.status().await;
    let audit_result = crate::core::security::audit::record_operation(
        program,
        &audit_targets,
        if status.as_ref().is_ok_and(std::process::ExitStatus::success) {
            "succeeded"
        } else {
            "failed"
        },
    );
    combine_privileged_program_result(program, status, audit_result)
}

fn combine_privileged_program_result(
    program: &str,
    status: std::io::Result<std::process::ExitStatus>,
    audit_result: anyhow::Result<()>,
) -> anyhow::Result<()> {
    let command_result = match status {
        Ok(exit) if exit.success() => Ok(()),
        Ok(exit) => Err(describe_program_failure(program, exit)),
        Err(e) => Err(anyhow::anyhow!("Failed to run {program} under sudo: {e}")),
    };
    match (command_result, audit_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(cmd_err), Ok(())) => Err(cmd_err),
        (Ok(()), Err(audit_err)) => {
            Err(audit_err.context(format!("{program} succeeded, but audit persistence failed")))
        }
        (Err(cmd_err), Err(audit_err)) => Err(anyhow::anyhow!(
            "{cmd_err:#}; audit persistence also failed: {audit_err:#}"
        )),
    }
}

/// Report a failed privileged program without losing how it terminated.
///
/// `std::process::ExitStatus::code` returns `None` when a child was terminated
/// by a signal (std 1.98, "On Unix, this will return None if the process was
/// terminated by a signal"), so a killed `dnf`/`apt`/`pacman` must not be
/// reported as a generic exit-code failure: `ExitStatusExt::signal` carries the
/// signal that actually ended it. Evidence: Fedora lane 36204199869 reported
/// only `dnf failed with exit code 1` while the transaction row stayed in
/// libdnf5's `STARTED` state, i.e. the run was interrupted rather than refused.
pub(super) fn describe_program_failure(
    program: &str,
    status: std::process::ExitStatus,
) -> anyhow::Error {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return anyhow::anyhow!("{program} was terminated by signal {signal}");
        }
    }
    anyhow::anyhow!(
        "{program} failed with exit code {}",
        status.code().unwrap_or(1)
    )
}

fn strip_parent_records_marker<T: AsRef<str>>(args: &[T]) -> (&[T], bool) {
    if args
        .last()
        .is_some_and(|arg| arg.as_ref() == FLOW_PARENT_RECORDS)
    {
        (&args[..args.len() - 1], true)
    } else {
        (args, false)
    }
}

/// Build a scrubbed sudo command that re-executes the current binary.
/// Authenticated elevation and history ownership travel as positional markers.
///
/// CRITICAL: Remove CARGO_* environment variables to prevent the elevated
/// process from writing to the user's target directory as root (causing
/// permission errors).
///
/// SECURITY: Also remove dangerous environment variables that could be used
/// to hijack library loading or script execution in an elevated context.
/// Askpass variables are removed to force the terminal-based prompt.
pub(super) fn payload_command(
    sudo_program: &Path,
    exe: &Path,
    args: &[&str],
    non_interactive: bool,
) -> anyhow::Result<tokio::process::Command> {
    let (payload_args, parent_records) = strip_parent_records_marker(args);
    let mut command = tokio::process::Command::new(sudo_program);
    if non_interactive {
        // -n fails immediately if a password would be required
        command.arg("-n");
    }
    command
        // Elevation is transmitted via an ARGV MARKER, not the environment:
        // sudo's default env_reset strips OMG_ELEVATED from the child, which
        // made every fast-elevated path dead code. The child strips this
        // marker and sets OMG_ELEVATED itself before any dispatch.
        .env("OMG_ELEVATED", "1");
    scrub_privileged_env(&mut command);
    command
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .arg("--");
    let verb = payload_args
        .first()
        .copied()
        .filter(|argument| !argument.starts_with(crate::core::security::policy::POLICY_MARKER))
        .or_else(|| payload_args.get(1).copied());
    if verb == Some("omarchy-native") {
        // Package hooks can reexecute the user manager. Keep our worker in a
        // system scope while retaining this invocation's namespaces and TTY.
        command
            .arg(root_controlled_program_path("systemd-run")?)
            .args(["--scope", "--quiet", "--collect", "--"]);
    }
    command.arg(exe).arg(ELEVATED_MARKER);
    if parent_records {
        // Internal flow ownership is positional protocol metadata, never a
        // package-list token. The root child accepts it only immediately
        // after the authenticated elevation marker.
        command.arg(FLOW_PARENT_RECORDS);
    }
    command.args(payload_args);
    Ok(command)
}

/// Build a supervised, fixed native package stage after Omarchy authorization.
#[cfg(feature = "arch")]
pub(crate) fn native_omarchy_command(
    operation: crate::package_managers::arch::NativeOmarchyOperation,
    interaction: crate::package_managers::arch::NativeOmarchyInteraction,
) -> anyhow::Result<tokio::process::Command> {
    let policy = crate::core::security::policy::policy_handoff()?;
    let mut arguments = vec![
        "omarchy-native",
        "--",
        operation.argument(),
        interaction.argument(),
    ];
    if let Some(policy) = &policy {
        arguments.insert(0, policy);
    }
    payload_command(
        &root_controlled_program_path("sudo")?,
        &elevation_executable()?,
        &arguments,
        true,
    )
}

/// Run the omg payload under sudo exactly once and return its exit status
/// without terminating this process.
///
/// In-flow callers (composite operations such as "sync then list then
/// upgrade") must use [`run_privileged_child`] so work after the elevated
/// step still runs. Only whole-process re-exec points should use
/// [`run_self_sudo`], which exits to mimic exec() semantics.
pub(super) async fn sudo_payload_status(args: &[&str]) -> anyhow::Result<std::process::ExitStatus> {
    let exe = elevation_executable()?;

    // Detect if we're running in development/test mode.
    let is_test_mode =
        crate::core::paths::test_mode() || std::env::var("CARGO_PRIMARY_PACKAGE").is_ok();
    let owned_args = args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
    let pinned = snapshot_install_inputs(&owned_args)?;
    let policy = crate::core::security::policy::policy_handoff()?;
    let mut args: Vec<_> = pinned
        .as_ref()
        .map_or(owned_args.as_slice(), |inputs| inputs.targets.as_slice())
        .iter()
        .map(String::as_str)
        .collect();
    if let Some(policy) = &policy {
        args.insert(0, policy);
    }
    sudo_payload_status_in(
        &root_controlled_program_path("sudo")?,
        exe,
        is_test_mode,
        &args,
    )
    .await
}

/// Privileged re-exec verbs that are not clap user commands. `update --fast`
/// and `update --turbo` elevate as `fullupdate` / `turboupdate`; the elevated
/// child also accepts `upgrade`. See `try_fast_elevated` in `src/bin/omg.rs`.
const INTERNAL_PRIVILEGED_ENTRYPOINTS: &[&str] = &[
    "upgrade",
    "fullupdate",
    "turboupdate",
    "install-plan",
    "omarchy-native",
    "dnf-native",
];

pub(super) fn snapshot_install_inputs(
    args: &[String],
) -> anyhow::Result<Option<crate::core::security::artifact::SnapshotInputs>> {
    use clap::Parser;

    let (payload, _) = strip_parent_records_marker(args);
    let cli = match crate::cli::Cli::try_parse_from(
        std::iter::once("omg").chain(payload.iter().map(String::as_str)),
    ) {
        Ok(cli) => cli,
        Err(error) => {
            if payload
                .first()
                .is_some_and(|command| INTERNAL_PRIVILEGED_ENTRYPOINTS.contains(&command.as_str()))
            {
                return Ok(None);
            }
            return Err(error.into());
        }
    };
    if matches!(cli.command, crate::cli::Commands::Install { .. }) {
        Ok(Some(
            crate::core::security::artifact::SnapshotInputs::capture(args)?,
        ))
    } else {
        Ok(None)
    }
}

/// Dev-mode-injectable core of [`sudo_payload_status`]: `dev_mode` short-
/// circuits before any sudo invocation so tests never touch real sudo.
pub(super) async fn sudo_payload_status_in(
    sudo_program: &Path,
    exe: PathBuf,
    dev_mode: bool,
    args: &[&str],
) -> anyhow::Result<std::process::ExitStatus> {
    if dev_mode {
        anyhow::bail!(
            "Privilege elevation not supported in development mode.\n\
             \n\
             Options:\n\
             • Prime sudo credentials: omg doctor --turbo\n\
             • Run directly with sudo: sudo {} {:?}",
            exe.display(),
            args
        );
    }

    // Check if --yes flag is set for non-interactive mode
    let yes_flag = get_yes_flag();

    // Correctness: validate sudo authentication BEFORE running the payload.
    // Without this pre-flight, a payload command failing under cached
    // credentials (sudo -n executes it directly) was misattributed to "password
    // required" and the entire privileged operation was silently re-executed,
    // repeating its side effects. The validation only refreshes the sudo
    // timestamp; it never runs the payload.
    let authenticated = match sudo_preflight_status(sudo_program).await {
        Ok(status) if status.success() => true,
        Ok(_) => false,
        Err(e) => {
            return Err(anyhow::anyhow!(
                "Failed to run sudo for privilege elevation: {e}\n\
                 \n\
                 Run 'omg doctor --turbo' interactively to prime sudo credentials,\n\
                 and use your administrator-approved sudo policy for automation."
            ));
        }
    };

    if !authenticated {
        // sudo cannot authenticate non-interactively: a password is needed.
        if yes_flag {
            return Err(anyhow::anyhow!(
                "Privilege elevation failed (--yes flag prevents password prompt).\n\
                 \n\
                 Run 'omg doctor --turbo' interactively to prime sudo credentials.\n\
                 For automation, use an administrator-approved authenticated session.\n\
                 \n\
                 Alternative: remove --yes to allow a password prompt.\n\
                 Current user: {user}; omg executable: {exe}",
                user = whoami::username().unwrap_or_else(|_| "username".to_string()),
                exe = exe.display()
            ));
        }

        // Interactive sudo WITHOUT timeout. IMPORTANT: stdin/stdout/stderr are
        // inherited by `payload_command` so the password prompt stays in the
        // terminal instead of spawning a GUI askpass dialog. The user can
        // Ctrl+C if needed. Runs exactly once.
        tracing::debug!("Password required, running interactive sudo");
        return payload_command(sudo_program, &exe, args, false)?
            .status()
            .await
            .map_err(|e| {
                anyhow::anyhow!(
                    "Failed to run with sudo privileges: {e}\n\
                 \n\
                 Run 'omg doctor --turbo' interactively to prime sudo credentials\n\
                 before retrying."
                )
            });
    }

    // Authenticated non-interactively: run the payload exactly once and
    // propagate its result. Never retried — a failing elevated command must
    // surface its own error, not trigger a second execution.
    payload_command(sudo_program, &exe, args, true)?
        .status()
        .await
        .map_err(|e| {
            anyhow::anyhow!(
                "Failed to elevate privileges: {e}\n\
             \n\
             Run 'omg doctor --turbo' interactively to prime sudo credentials\n\
             before retrying."
            )
        })
}

/// Re-execute the current command under sudo, replacing this process.
///
/// Does not return on success: the elevated child handles the entire
/// command. Use only where the privileged operation IS the whole command
/// (top-of-main elevation, `elevate_if_needed`). For an elevated step inside
/// a larger flow, use [`run_privileged_child`].
pub async fn run_self_sudo(args: &[&str]) -> anyhow::Result<()> {
    let status = sudo_payload_status(args).await?;
    std::process::exit(status.code().unwrap_or(1));
}

pub(super) fn check_privileged_child_status(
    status: std::process::ExitStatus,
) -> anyhow::Result<()> {
    if status.success() {
        return Ok(());
    }
    Err(describe_program_failure("Elevated command", status))
}

/// Run the current command under sudo as one step inside a larger operation,
/// returning once the elevated child finishes.
///
/// Unlike [`run_self_sudo`] this never terminates the calling process:
/// success returns `Ok(())`, a nonzero child status is returned as an error,
/// and the caller continues with the rest of the flow (listing updates,
/// building AUR packages, recording history, printing summaries).
pub async fn run_privileged_child(args: &[&str]) -> anyhow::Result<()> {
    check_privileged_child_status(sudo_payload_status(args).await?)
}

/// Re-enter OMG so its root owner resolves, reviews and replays the DNF plan.
/// A caller can supply package names and fixed internal modes, never a replay path.
#[cfg(feature = "fedora")]
pub(crate) async fn run_privileged_dnf(args: &[String]) -> anyhow::Result<()> {
    crate::package_managers::dnf::DnfPackageManager::validate_admission_args(args)?;
    let mut payload = vec!["dnf-native", "--"];
    payload.extend(args.iter().map(String::as_str));
    payload.push(FLOW_PARENT_RECORDS);
    run_privileged_child(&payload).await
}

#[cfg(all(test, unix))]
mod elevation_coverage_tests {
    use super::*;

    #[tokio::test]
    async fn run_privileged_program_with_and_combine_result_cover_error_branches() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fake_sudo = dir.path().join("fake-sudo");
        std::fs::write(&fake_sudo, "#!/bin/sh\nexit 1\n").expect("write fake sudo");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&fake_sudo, std::fs::Permissions::from_mode(0o755))
                .expect("chmod fake sudo");
        }
        let fake_prog = dir.path().join("fake-apt");
        let err = run_privileged_program_with(
            false,
            "apt-get",
            &["update"],
            |name| {
                if name == "sudo" {
                    Ok(fake_sudo.clone())
                } else {
                    Ok(fake_prog.clone())
                }
            },
            false,
        )
        .await
        .expect_err("unattended failing preflight must error");
        assert!(err.to_string().contains("no interactive terminal"));

        let ok_status = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .status()
            .expect("ok status");
        let err_status = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 2"])
            .status()
            .expect("err status");

        combine_privileged_program_result("apt-get", Ok(ok_status), Ok(())).expect("ok");
        assert!(
            combine_privileged_program_result(
                "apt-get",
                Ok(ok_status),
                Err(anyhow::anyhow!("audit fail")),
            )
            .expect_err("audit failure on ok cmd")
            .to_string()
            .contains("audit persistence failed")
        );
        assert!(
            combine_privileged_program_result(
                "apt-get",
                Ok(err_status),
                Err(anyhow::anyhow!("audit fail")),
            )
            .expect_err("both cmd and audit failure")
            .to_string()
            .contains("audit persistence also failed")
        );
        assert!(
            combine_privileged_program_result(
                "apt-get",
                Err(std::io::Error::other("spawn boom")),
                Ok(()),
            )
            .expect_err("spawn error")
            .to_string()
            .contains("Failed to run apt-get under sudo")
        );
    }
}

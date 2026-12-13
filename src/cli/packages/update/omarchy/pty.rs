//! Relay terminal I/O and signals while recording the coordinator's update transcript.

use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::{ExitStatus, Stdio};

use anyhow::{Context, Result};
use nix::fcntl::{FcntlArg, fcntl};
use tokio::process::Command;

use super::{
    ATTENDED_ENV, LOCK_FD, LOG_FD, OmarchyRuntime, TERMINATION_GRACE, transport_inheritance_action,
};

pub(super) struct Interruptions {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
    hangup: tokio::signal::unix::Signal,
    // The CLI restores SIGPIPE's default at startup. Keep pipe writes fallible
    // during an update so the relay can drain the coordinator's cleanup.
    _broken_pipe: tokio::signal::unix::Signal,
}

impl Interruptions {
    pub(super) fn new() -> Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
            hangup: signal(SignalKind::hangup())?,
            _broken_pipe: signal(SignalKind::pipe())?,
        })
    }

    async fn receive(&mut self) {
        // Tokio's Unix signal streams never close.
        tokio::select! {
            _ = self.interrupt.recv() => {},
            _ = self.terminate.recv() => {},
            _ = self.hangup.recv() => {},
        }
    }
}

pub(super) async fn interrupt() -> Result<()> {
    Interruptions::new()?.receive().await;
    Ok(())
}

pub(super) struct TerminalMode {
    pub(super) file: File,
    pub(super) saved: nix::sys::termios::Termios,
}

impl Drop for TerminalMode {
    fn drop(&mut self) {
        if let Err(error) = nix::sys::termios::tcsetattr(
            &self.file,
            nix::sys::termios::SetArg::TCSANOW,
            &self.saved,
        ) && !matches!(error, nix::errno::Errno::ENOTTY | nix::errno::Errno::EIO)
        {
            tracing::warn!("Cannot restore update terminal settings: {error}");
        }
    }
}

pub(super) enum PtyInput {
    Pollable(tokio::io::unix::AsyncFd<File>),
    Regular(tokio::fs::File),
    Eof,
    // EOF has already been forwarded to the coordinator.
    Closed,
}

impl PtyInput {
    async fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        use tokio::io::AsyncReadExt;
        match self {
            Self::Pollable(input) => read_pty(input, buffer).await,
            Self::Regular(input) => input.read(buffer).await,
            Self::Eof => Ok(0),
            Self::Closed => std::future::pending().await,
        }
    }
}

pub(super) fn register_file(file: File) -> Result<tokio::io::unix::AsyncFd<File>> {
    // SAFETY: AsyncFd owns this File. Its descriptor is never closed or replaced
    // independently, and no mutable reference to the owned File escapes.
    #[expect(
        unsafe_code,
        reason = "Tokio requires an explicit owned descriptor proof"
    )]
    let registered = unsafe { tokio::io::unix::AsyncFd::register(file) };
    Ok(registered?)
}

pub(super) fn terminal_input() -> Result<(PtyInput, Option<TerminalMode>)> {
    use std::io::IsTerminal;
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_NOCTTY | nix::libc::O_CLOEXEC)
        .open("/proc/self/fd/0")
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok((PtyInput::Eof, None));
        }
        Err(error) => return Err(error).context("Cannot open update input"),
    };
    if file.is_terminal() {
        let saved = nix::sys::termios::tcgetattr(&file)?;
        let mut raw = saved.clone();
        nix::sys::termios::cfmakeraw(&mut raw);
        let restoration = TerminalMode {
            file: file.try_clone()?,
            saved,
        };
        nix::sys::termios::tcsetattr(&file, nix::sys::termios::SetArg::TCSANOW, &raw)?;
        return Ok((PtyInput::Pollable(register_file(file)?), Some(restoration)));
    }
    let metadata = file.metadata()?;
    if metadata.is_file() || metadata.rdev() == std::fs::metadata("/dev/null")?.rdev() {
        return Ok((PtyInput::Regular(tokio::fs::File::from_std(file)), None));
    }
    Ok((PtyInput::Pollable(register_file(file)?), None))
}

pub(super) async fn read_pty(
    file: &tokio::io::unix::AsyncFd<File>,
    buffer: &mut [u8],
) -> std::io::Result<usize> {
    loop {
        let mut ready = file.readable().await?;
        match ready
            .try_io(|file| nix::unistd::read(file.get_ref(), buffer).map_err(std::io::Error::from))
        {
            Ok(Err(error)) if error.raw_os_error() == Some(nix::libc::EIO) => return Ok(0),
            Ok(result) => return result,
            Err(_) => {}
        }
    }
}

pub(super) async fn write_pty(
    file: &tokio::io::unix::AsyncFd<File>,
    buffer: &[u8],
) -> std::io::Result<usize> {
    loop {
        let mut ready = file.writable().await?;
        if let Ok(result) = ready
            .try_io(|file| nix::unistd::write(file.get_ref(), buffer).map_err(std::io::Error::from))
        {
            return result;
        }
    }
}

pub(super) fn interrupt_coordinator(child: &tokio::process::Child) -> Result<()> {
    if let Some(pid) = child.id() {
        let pid =
            nix::unistd::Pid::from_raw(i32::try_from(pid).context("Invalid coordinator PID")?);
        match nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM) {
            Ok(()) | Err(nix::errno::Errno::ESRCH) => {}
            Err(error) => return Err(error).context("Cannot interrupt the owned coordinator"),
        }
    }
    Ok(())
}

pub(super) async fn drain_interrupted_coordinator(
    child: &mut tokio::process::Child,
    master: tokio::io::unix::AsyncFd<File>,
) -> Result<ExitStatus> {
    let interruption = interrupt_coordinator(child);
    let mut output = vec![0_u8; 4096];
    let mut output_open = true;
    loop {
        tokio::select! {
            status = child.wait() => {
                let status = status.context("Cannot reap interrupted Omarchy coordinator")?;
                interruption?;
                return Ok(status);
            }
            result = read_pty(&master, &mut output), if output_open => {
                match result {
                    Ok(0) => output_open = false,
                    Ok(_) => {},
                    Err(error) => {
                        drop(master);
                        child.wait().await.context("Cannot reap coordinator after terminal failure")?;
                        return Err(error).context("Cannot drain interrupted Omarchy terminal");
                    }
                }
            }
        }
    }
}

pub(super) async fn drain_completed_coordinator(
    master: &tokio::io::unix::AsyncFd<File>,
    mut transcript: &File,
    terminal: &mut impl std::io::Write,
) -> Result<()> {
    use std::io::Write;
    let drain = async {
        let mut output = vec![0_u8; 4096];
        loop {
            let count = read_pty(master, &mut output).await?;
            if count == 0 {
                return Ok::<_, anyhow::Error>(());
            }
            transcript.write_all(&output[..count])?;
            let _ = terminal
                .write_all(&output[..count])
                .and_then(|()| terminal.flush());
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(TERMINATION_GRACE, drain)
        .await
        .context("Omarchy terminal remained open after the coordinator exited")?
}

#[cfg(target_os = "linux")]
pub(super) fn open_transport_pty(
    saved: Option<&nix::sys::termios::Termios>,
) -> Result<(File, File)> {
    use rustix::pty::{OpenptFlags, ioctl_tiocgptpeer, openpt, unlockpt};
    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
    let master = openpt(flags).context("Cannot open update terminal master")?;
    unlockpt(&master).context("Cannot unlock update terminal")?;
    let slave = ioctl_tiocgptpeer(&master, flags).context("Cannot open update terminal peer")?;
    if let Some(saved) = saved {
        nix::sys::termios::tcsetattr(&slave, nix::sys::termios::SetArg::TCSANOW, saved)
            .context("Cannot configure update terminal peer")?;
    }
    Ok((File::from(master), File::from(slave)))
}

#[cfg(not(target_os = "linux"))]
pub(super) fn open_transport_pty(
    _saved: Option<&nix::sys::termios::Termios>,
) -> Result<(File, File)> {
    anyhow::bail!("Omarchy update terminals require Linux")
}

pub(super) async fn execute_logged(
    program: &Path,
    args: &[&str],
    lock: &File,
    log: &File,
    runtime: &OmarchyRuntime,
) -> Result<()> {
    use std::io::Write;
    let mut interruptions = Interruptions::new()?;
    let (mut input, terminal) = terminal_input()?;
    let outer_attended = terminal.is_some() && console::user_attended();
    let (master, slave) = open_transport_pty(terminal.as_ref().map(|terminal| &terminal.saved))?;
    let flags = nix::fcntl::OFlag::from_bits_truncate(fcntl(&master, FcntlArg::F_GETFL)?);
    fcntl(
        &master,
        FcntlArg::F_SETFL(flags | nix::fcntl::OFlag::O_NONBLOCK),
    )?;
    if let Some(terminal) = &terminal {
        rustix::termios::tcsetwinsize(&master, rustix::termios::tcgetwinsize(&terminal.file)?)?;
    }
    let resize_terminal = terminal
        .as_ref()
        .map(|terminal| terminal.file.try_clone())
        .transpose()?;
    let master = register_file(master)?;
    let mut transcript = log;
    transcript.write_all(b"OMG Omarchy update started\n")?;
    let launcher = crate::core::privilege::root_controlled_program_path("setsid")?;
    let mut resized =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())?;
    let handoff_lock = lock.try_clone()?;
    let handoff_log = log.try_clone()?;
    let lock_fd = handoff_lock.as_raw_fd();
    let log_fd = handoff_log.as_raw_fd();
    let mut command = Command::new(launcher);
    command
        .args(["--ctty", "--"])
        .arg(program)
        .args(args)
        .stdin(Stdio::from(slave.try_clone()?))
        .stdout(Stdio::from(slave.try_clone()?))
        .stderr(Stdio::from(slave))
        .env(LOCK_FD, lock_fd.to_string())
        .env(LOG_FD, log_fd.to_string())
        .env(ATTENDED_ENV, if outer_attended { "1" } else { "0" })
        .env("OMARCHY_PATH", &runtime.root)
        .env("OMARCHY_MIGRATION_STATE", &runtime.migration_state)
        .kill_on_drop(true);
    // SAFETY: only integer descriptor operations run after fork. The local
    // handoff Files remain open through spawn, their clones are above stdio,
    // and this Command is dropped before those Files can be released.
    #[expect(
        unsafe_code,
        reason = "only the coordinator child may inherit its transport"
    )]
    unsafe {
        command.pre_exec(transport_inheritance_action(lock_fd, log_fd));
    }
    // Inherit the outer process group so setsid can exec directly without
    // forking. Child::id then remains the inner coordinator's session leader.
    let spawned = command.spawn();
    drop(command);
    drop((handoff_lock, handoff_log));
    let mut child = spawned.context("Cannot start the Omarchy update terminal")?;
    let mut output = vec![0_u8; 4096];
    let mut incoming = vec![0_u8; 4096];
    let mut queued = vec![0_u8; 4096];
    let mut pending = (0, 0);
    let mut output_open = true;
    let mut cancellation = None;
    let relay = async {
        loop {
            tokio::select! {
                status = child.wait() => {
                    let status = status?;
                    drain_completed_coordinator(&master, transcript, &mut std::io::stdout()).await?;
                    return Ok::<_, anyhow::Error>(status);
                }
                result = read_pty(&master, &mut output), if output_open => {
                    let count = result?;
                    if count == 0 {
                        output_open = false;
                    } else {
                        transcript.write_all(&output[..count])?;
                        if let Err(error) = std::io::stdout()
                            .write_all(&output[..count])
                            .and_then(|()| std::io::stdout().flush())
                            && cancellation.is_none()
                        {
                            cancellation = Some(anyhow::Error::new(error).context("Update output disconnected"));
                            interrupt_coordinator(&child)?;
                        }
                    }
                }
                result = input.read(&mut incoming), if pending.0 == pending.1 && cancellation.is_none() => {
                    let count = result?;
                    if count == 0 {
                        input = PtyInput::Closed;
                        queued[0] = 4;
                        pending = (0, 1);
                    } else {
                        queued[..count].copy_from_slice(&incoming[..count]);
                        pending = (0, count);
                    }
                }
                result = write_pty(&master, &queued[pending.0..pending.1]), if pending.0 < pending.1 && output_open => {
                    pending.0 += result?;
                }
                () = interruptions.receive(), if cancellation.is_none() => {
                    cancellation = Some(anyhow::anyhow!("Omarchy update interrupted; inspect the update log before retrying"));
                    interrupt_coordinator(&child)?;
                }
                Some(terminal) = async { resized.recv().await.and(resize_terminal.as_ref()) }, if resize_terminal.is_some() => {
                    rustix::termios::tcsetwinsize(master.get_ref(), rustix::termios::tcgetwinsize(terminal)?)?;
                }
            }
        }
    }.await;
    let status = match relay {
        Ok(status) => status,
        Err(error) => {
            return match drain_interrupted_coordinator(&mut child, master).await {
                Ok(status) => {
                    if let Err(footer) =
                        writeln!(transcript, "\nOMG Omarchy update finished: {status}")
                    {
                        tracing::warn!("Cannot finish interrupted update transcript: {footer}");
                    }
                    Err(error)
                }
                Err(cleanup) => {
                    Err(error).context(format!("Transport cleanup failed: {cleanup:#}"))
                }
            };
        }
    };
    writeln!(transcript, "\nOMG Omarchy update finished: {status}")?;
    if let Some(error) = cancellation {
        return Err(error);
    }
    anyhow::ensure!(
        status.success(),
        "Omarchy update did not complete: {status}"
    );
    Ok(())
}

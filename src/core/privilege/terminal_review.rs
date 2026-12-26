//! Foreground controlling-terminal verification and interactive security review.
//!
//! Isolates the low-level `/dev/tty`, `ioctl`, `select`, and signal-masking
//! syscalls required to prove that a human in the owning foreground terminal
//! explicitly acknowledged an advisory risk.

use crate::core::security::advisory_review::AdvisoryReviewKind;

/// Sanitize untrusted review text line-by-line while preserving `\n`.
///
/// Defense-in-depth before rendering privileged consent cards to `/dev/tty` or
/// error output: strips ECMA-48 control/escape sequences (including OSC 52
/// clipboard injection and OSC 8 hyperlinks) and Unicode bidi overrides and
/// isolates (Unicode TR36 / CVE-2021-42574).
pub(super) fn sanitize_review_details(details: &str) -> String {
    details
        .split('\n')
        .map(crate::cli::style::sanitize_terminal_text)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Require an intentional, human-friendly decision from the owning foreground terminal.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn confirm_security_review(
    details: &str,
    digest: &str,
    kind: AdvisoryReviewKind,
    invoking_uid: u32,
    check_cancelled: &dyn Fn() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    use anyhow::Context as _;
    use std::os::unix::fs::OpenOptionsExt;
    check_cancelled()?;
    let safe_details = sanitize_review_details(details);
    let tty = std::fs::OpenOptions::new().read(true).write(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC | nix::libc::O_NONBLOCK | nix::libc::O_NOCTTY)
        .open("/dev/tty").with_context(|| format!("{safe_details}\nSecurity review requires an attended controlling terminal; --yes cannot accept advisory risk or unknown coverage"))?;
    anyhow::ensure!(
        nix::unistd::tcgetpgrp(&tty)? == nix::unistd::getpgrp(),
        "Security acknowledgement must run in the terminal foreground"
    );
    verify_review_terminal(&tty, invoking_uid)?;
    let phrase = kind.confirmation_phrase();
    let short_id: String = crate::cli::style::sanitize_terminal_text(digest)
        .chars()
        .take(8)
        .collect();
    let prompt = crate::cli::ui::render_security_review_card(&safe_details, &short_id, kind);
    anyhow::ensure!(
        prompt.len() <= 64 * 1024,
        "Security acknowledgement display exceeds limit"
    );
    let _quiesce = crate::cli::modern_ui::quiesce_terminal();
    let deadline = std::time::Instant::now() + std::time::Duration::from_mins(1);
    read_security_review(&tty, &prompt, phrase, digest, deadline, check_cancelled)
}

#[cfg(target_os = "linux")]
pub(super) fn verify_review_terminal(tty: &std::fs::File, invoking_uid: u32) -> anyhow::Result<()> {
    use anyhow::Context as _;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let mut session: nix::libc::pid_t = 0;
    // SAFETY: TIOCGSID writes one session identifier into this valid stack value.
    #[expect(
        unsafe_code,
        reason = "the acknowledgement must use this process's controlling terminal session"
    )]
    let status =
        unsafe { nix::libc::ioctl(tty.as_raw_fd(), nix::libc::TIOCGSID, &raw mut session) };
    nix::errno::Errno::result(status)
        .map_err(std::io::Error::from)
        .context("Cannot establish acknowledgement terminal session")?;
    anyhow::ensure!(
        nix::unistd::getsid(None)?.as_raw() == session,
        "Security acknowledgement terminal belongs to another session"
    );
    let mut device: nix::libc::c_uint = 0;
    // SAFETY: TIOCGDEV writes one kernel device number into this valid stack value.
    #[expect(
        unsafe_code,
        reason = "kernel terminal identity must be resolved independently of the /dev/tty alias"
    )]
    let status = unsafe { nix::libc::ioctl(tty.as_raw_fd(), nix::libc::TIOCGDEV, &raw mut device) };
    nix::errno::Errno::result(status)
        .map_err(std::io::Error::from)
        .context("Cannot establish acknowledgement terminal identity")?;
    let path = review_terminal_device_path(device)?;
    let metadata = std::fs::symlink_metadata(path)?;
    anyhow::ensure!(
        metadata.file_type().is_char_device()
            && metadata.rdev() == u64::from(device)
            && (metadata.uid() == invoking_uid || metadata.uid() == 0),
        "Security acknowledgement terminal is not owned by root or the invoking user"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn review_terminal_device_path(device: u32) -> anyhow::Result<String> {
    let major = (device >> 8) & 0xfff;
    let minor = (device & 0xff) | ((device >> 12) & 0xfff00);
    Ok(if (136..=143).contains(&major) {
        format!("/dev/pts/{minor}")
    } else if major == 4 && (1..=63).contains(&minor) {
        format!("/dev/tty{minor}")
    } else {
        anyhow::bail!("Unsupported terminal identity for Security acknowledgement");
    })
}

#[cfg(target_os = "macos")]
pub(super) fn verify_review_terminal(
    _tty: &std::fs::File,
    invoking_uid: u32,
) -> anyhow::Result<()> {
    use nix::libc;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = std::mem::size_of::<libc::proc_bsdinfo>();
    // SAFETY: the kernel receives a writable typed buffer of the supplied size.
    #[expect(
        unsafe_code,
        reason = "Darwin exposes controlling-terminal identity through proc_pidinfo"
    )]
    let actual = unsafe {
        libc::proc_pidinfo(
            nix::unistd::getpid().as_raw(),
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            i32::try_from(size)?,
        )
    };
    anyhow::ensure!(
        usize::try_from(actual).ok() == Some(size),
        "Cannot establish acknowledgement terminal identity"
    );
    // SAFETY: only an exact-sized successful BSDINFO response is read.
    #[expect(
        unsafe_code,
        reason = "the kernel initialized the complete BSDINFO response"
    )]
    let info = unsafe { info.assume_init() };
    anyhow::ensure!(
        info.pbi_pid == nix::unistd::getpid().as_raw().cast_unsigned()
            && info.pbi_pgid == nix::unistd::getpgrp().as_raw().cast_unsigned()
            && info.e_tpgid == info.pbi_pgid
            && info.e_tdev != u32::MAX,
        "Security acknowledgement terminal identity changed"
    );
    // /dev/tty is an alias; bind ownership to the kernel's actual device instead.
    for (index, entry) in std::fs::read_dir("/dev")?.enumerate() {
        anyhow::ensure!(
            index < 8192,
            "Acknowledgement terminal device inventory exceeds limit"
        );
        let entry = entry?;
        let name = entry.file_name();
        let name = name.as_encoded_bytes();
        if !name.starts_with(b"tty") && name != b"console" {
            continue;
        }
        let metadata = match std::fs::symlink_metadata(entry.path()) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        if metadata.file_type().is_char_device() && metadata.rdev() == u64::from(info.e_tdev) {
            anyhow::ensure!(
                metadata.uid() == invoking_uid || metadata.uid() == 0,
                "Security acknowledgement terminal is not owned by root or the invoking user"
            );
            return Ok(());
        }
    }
    anyhow::bail!("Cannot resolve acknowledgement terminal device")
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn review_io_count(result: std::io::Result<usize>) -> anyhow::Result<Option<usize>> {
    match result {
        Ok(0) => anyhow::bail!("Security acknowledgement terminal closed"),
        Ok(count) => Ok(Some(count)),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn handle_select_result(
    result: rustix::io::Result<i32>,
    check_cancelled: &dyn Fn() -> anyhow::Result<()>,
) -> anyhow::Result<i32> {
    use anyhow::Context as _;
    match result {
        Ok(ready_count) => Ok(ready_count),
        Err(rustix::io::Errno::INTR) => {
            check_cancelled()?;
            Ok(0)
        }
        Err(error) => Err(error).context("Security acknowledgement interrupted"),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn read_security_review(
    tty: &std::fs::File,
    prompt: &str,
    phrase: &str,
    digest: &str,
    deadline: std::time::Instant,
    check_cancelled: &dyn Fn() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    use anyhow::Context as _;
    use std::io::{Read, Write};
    fn ready(
        tty: &std::fs::File,
        writing: bool,
        deadline: std::time::Instant,
        check_cancelled: &dyn Fn() -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        use rustix::event::{FdSetElement, Timespec, fd_set_insert, fd_set_num_elements, select};
        use std::os::fd::AsRawFd;
        let descriptor = tty.as_raw_fd();
        let bound = descriptor
            .checked_add(1)
            .context("Invalid terminal descriptor")?;
        let mut descriptors = vec![FdSetElement::default(); fd_set_num_elements(1, bound)];
        loop {
            check_cancelled()?;
            anyhow::ensure!(
                nix::unistd::tcgetpgrp(tty)? == nix::unistd::getpgrp(),
                "Security terminal foreground changed during acknowledgement"
            );
            let remaining = deadline
                .checked_duration_since(std::time::Instant::now())
                .context("Security acknowledgement timed out")?;
            let timeout = Timespec::try_from(remaining.min(std::time::Duration::from_millis(100)))
                .context("Invalid acknowledgement timeout")?;
            // Darwin cannot poll /dev/tty; select supports the controlling-terminal alias.
            descriptors.fill(FdSetElement::default());
            fd_set_insert(&mut descriptors, descriptor);
            // SAFETY: the only selected descriptor belongs to tty, borrowed for this entire call.
            #[expect(
                unsafe_code,
                reason = "select requires proof that every selected descriptor remains open"
            )]
            let select_result = unsafe {
                if writing {
                    select(bound, None, Some(&mut descriptors), None, Some(&timeout))
                } else {
                    select(bound, Some(&mut descriptors), None, None, Some(&timeout))
                }
            };
            let result = handle_select_result(select_result, check_cancelled)?;
            check_cancelled()?;
            anyhow::ensure!(
                nix::unistd::tcgetpgrp(tty)? == nix::unistd::getpgrp(),
                "Security terminal foreground changed during acknowledgement"
            );
            if result == 0 {
                continue;
            }
            return Ok(());
        }
    }
    fn foreground_io<T>(
        tty: &std::fs::File,
        operation: impl FnOnce(&std::fs::File) -> std::io::Result<T>,
    ) -> anyhow::Result<std::io::Result<T>> {
        use nix::sys::signal::{SigSet, SigmaskHow, Signal, pthread_sigmask};
        // Foreground ownership can change between the check and the syscall.
        // Blocking job-control signals makes that race return EIO rather than
        // suspending the privileged transaction with its database lock held.
        let mut blocked = SigSet::empty();
        blocked.add(Signal::SIGTTIN);
        blocked.add(Signal::SIGTTOU);
        let mut previous = SigSet::empty();
        pthread_sigmask(SigmaskHow::SIG_BLOCK, Some(&blocked), Some(&mut previous))?;
        let result = operation(tty);
        previous.thread_set_mask()?;
        anyhow::ensure!(
            nix::unistd::tcgetpgrp(tty)? == nix::unistd::getpgrp(),
            "Security terminal foreground changed during acknowledgement"
        );
        Ok(result)
    }
    // Discard any stale pre-buffered terminal typeahead BEFORE displaying the
    // prompt so untrusted input cannot pre-fill the acknowledgement without
    // racing legitimate responses written after the prompt appears (CWE-367).
    let _ = nix::sys::termios::tcflush(tty, nix::sys::termios::FlushArg::TCIFLUSH);
    let mut remaining = prompt.as_bytes();
    while !remaining.is_empty() {
        ready(tty, true, deadline, check_cancelled)?;
        let count =
            review_io_count(foreground_io(tty, |mut tty| tty.write(remaining))?)?.unwrap_or(0);
        remaining = &remaining[count..];
    }
    let mut answer = Vec::new();
    loop {
        ready(tty, false, deadline, check_cancelled)?;
        let mut buffer = [0_u8; 128];
        let count =
            review_io_count(foreground_io(tty, |mut tty| tty.read(&mut buffer))?)?.unwrap_or(0);
        answer.extend_from_slice(&buffer[..count]);
        anyhow::ensure!(
            answer.len() <= 96,
            "Security acknowledgement input exceeds limit"
        );
        if answer.contains(&b'\n') {
            break;
        }
    }
    anyhow::ensure!(
        nix::unistd::tcgetpgrp(tty)? == nix::unistd::getpgrp(),
        "Security terminal foreground changed during acknowledgement"
    );
    let trimmed = std::str::from_utf8(&answer)
        .ok()
        .map(|s| s.trim_end_matches(['\r', '\n']));
    let legacy_accept = format!("accept {digest}");
    let accepted =
        trimmed.is_some_and(|line| line.eq_ignore_ascii_case(phrase) || line == legacy_accept);
    if !accepted {
        if answer.trim_ascii().is_empty() {
            anyhow::bail!("Security acknowledgement declined");
        }
        anyhow::bail!("Security acknowledgement declined (expected '{phrase}')");
    }
    check_cancelled()?;
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn confirm_security_review(
    details: &str,
    _digest: &str,
    _kind: AdvisoryReviewKind,
    _invoking_uid: u32,
    _check_cancelled: &dyn Fn() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let safe_details = sanitize_review_details(details);
    anyhow::bail!(
        "{safe_details}\nSecurity acknowledgement requires a supported foreground terminal"
    )
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;

    #[test]
    fn handle_select_result_covers_ready_intr_and_error() {
        assert_eq!(handle_select_result(Ok(1), &|| Ok(())).unwrap(), 1);
        assert_eq!(
            handle_select_result(Err(rustix::io::Errno::INTR), &|| Ok(())).unwrap(),
            0
        );
        let cancelled =
            handle_select_result(Err(rustix::io::Errno::INTR), &|| anyhow::bail!("cancelled"))
                .expect_err("cancelled INTR must propagate");
        assert!(cancelled.to_string().contains("cancelled"));

        let err = handle_select_result(Err(rustix::io::Errno::BADF), &|| Ok(()))
            .expect_err("non-INTR select error must fail");
        assert!(
            err.to_string()
                .contains("Security acknowledgement interrupted")
        );
    }
}

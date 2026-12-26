//! Error suggestion helpers for user-facing CLI failures.

/// Common error suggestions for anyhow errors
#[cold]
#[must_use]
pub fn suggest_for_anyhow(err: &anyhow::Error) -> Option<&'static str> {
    let msg = format!("{err:#}").to_lowercase();

    if msg.contains("package not found") || msg.contains("no such package") {
        return Some("Try: omg search <query> to find available packages");
    }
    if msg.contains("version not found") || msg.contains("no matching version") {
        return Some("Try: omg list <runtime> --available to see available versions");
    }
    if msg.contains("permission denied") || msg.contains("access denied") {
        return Some("Try running with sudo, or check file/directory permissions");
    }
    if msg.contains("not found") && msg.contains("command") {
        return Some("The required tool is not installed. Try: omg tool install <name>");
    }
    if msg.contains("rate limit") || msg.contains("too many requests") {
        return Some("Wait for the cooldown period, then retry your request");
    }
    if is_daemon_connectivity_error(&msg) {
        return Some("Start the daemon with: omg daemon");
    }
    if msg.contains("no such file") || msg.contains("file not found") {
        return Some("Check that the file path is correct and the file exists");
    }
    if msg
        .split(|c: char| !c.is_alphanumeric())
        .any(|word| matches!(word, "lock" | "lockfile"))
        && (msg.contains("exists") || msg.contains("conflict"))
    {
        return Some(
            "Check which process holds the lock and wait for it to finish before retrying.",
        );
    }
    if msg.contains("connection") || msg.contains("network") || msg.contains("timeout") {
        return Some("Check your internet connection and try again");
    }

    None
}

fn is_daemon_connectivity_error(msg: &str) -> bool {
    if !msg.contains("daemon") {
        return false;
    }
    if msg.contains("daemon disabled")
        || msg.contains("refusing daemon")
        || msg.contains("refusing insecure daemon")
        || msg.contains("daemon error (")
        || msg.contains("invalid daemon")
        || msg.contains("peer credentials")
    {
        return false;
    }
    msg.contains("connect")
        || msg.contains("disconnect")
        || msg.contains("timeout")
        || msg.contains("timed out")
        || msg.contains("not running")
        || msg.contains("unavailable")
        || msg.contains("socket")
        || msg.contains("broken pipe")
        || msg.contains("interrupted")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_suggest_for_anyhow_permission() {
        let err = anyhow::anyhow!("permission denied: /etc/foo");
        assert_eq!(
            suggest_for_anyhow(&err),
            Some("Try running with sudo, or check file/directory permissions")
        );
    }

    #[test]
    fn test_suggest_for_anyhow_network() {
        let err = anyhow::anyhow!("connection refused");
        assert_eq!(
            suggest_for_anyhow(&err),
            Some("Check your internet connection and try again")
        );
    }

    #[test]
    fn test_suggest_for_anyhow_none() {
        let err = anyhow::anyhow!("some random error");
        assert!(suggest_for_anyhow(&err).is_none());
    }

    #[test]
    fn neutral_context_preserves_permission_guidance() {
        let err = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
            .context("omg doctor");
        assert_eq!(
            suggest_for_anyhow(&err),
            Some("Try running with sudo, or check file/directory permissions")
        );
    }

    #[test]
    fn generic_network_context_does_not_hide_specific_permission_cause() {
        let err = anyhow::anyhow!("Permission denied: credentials")
            .context("Preparing request")
            .context("Network operation timed out");
        assert_eq!(
            suggest_for_anyhow(&err),
            Some("Try running with sudo, or check file/directory permissions")
        );
    }

    #[test]
    fn neutral_context_preserves_remote_network_guidance() {
        let err = anyhow::anyhow!("Connection refused by remote HTTPS endpoint")
            .context("Installing runtime");
        assert_eq!(
            suggest_for_anyhow(&err),
            Some("Check your internet connection and try again")
        );
    }

    #[test]
    fn daemon_transport_failures_do_not_recommend_internet_recovery() {
        for err in [
            anyhow::anyhow!("Daemon request timeout"),
            anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::ConnectionRefused))
                .context("Failed to connect to daemon at /tmp/omgd.sock"),
            anyhow::anyhow!("Timeout receiving response").context("Calling local daemon"),
        ] {
            assert_eq!(
                suggest_for_anyhow(&err),
                Some("Start the daemon with: omg daemon")
            );
        }
    }

    #[test]
    fn daemon_rate_limits_do_not_suggest_starting_another_daemon() {
        let err = anyhow::anyhow!("Rate limit exceeded").context("Daemon request failed");
        assert_eq!(
            suggest_for_anyhow(&err),
            Some("Wait for the cooldown period, then retry your request")
        );
    }

    #[test]
    fn daemon_disabled_security_and_rpc_errors_do_not_suggest_starting_daemon() {
        for message in [
            "Daemon disabled by environment",
            "Refusing daemon socket owned by unexpected UID 1001 (expected 1000)",
            "Refusing insecure daemon socket directory for /tmp/omg.sock",
            "Invalid daemon security audit",
            "Daemon error (42): refused",
            "Failed to verify daemon peer credentials",
            "Daemon protocol error: unsupported version",
        ] {
            assert_eq!(
                suggest_for_anyhow(&anyhow::anyhow!(message)),
                None,
                "unexpected suggestion for: {message}"
            );
        }
    }

    #[test]
    fn lock_guidance_requires_a_lock_token() {
        assert_eq!(suggest_for_anyhow(&anyhow::anyhow!("Clock conflict")), None);
        for message in [
            "db.lck lock exists",
            "lockfile conflict",
            "file.lock exists",
        ] {
            assert_eq!(
                suggest_for_anyhow(&anyhow::anyhow!(message)),
                Some(
                    "Check which process holds the lock and wait for it to finish before retrying."
                )
            );
        }
    }

    #[test]
    fn specific_causes_take_precedence_over_generic_network_context() {
        let cases = [
            (
                "Too many requests",
                "Wait for the cooldown period, then retry your request",
            ),
            (
                "No such file: config",
                "Check that the file path is correct and the file exists",
            ),
        ];
        for (cause, expected) in cases {
            let err = anyhow::anyhow!(cause).context("Network operation failed");
            assert_eq!(suggest_for_anyhow(&err), Some(expected));
        }
    }

    #[test]
    fn unknown_error_chain_remains_without_suggestion() {
        let err = anyhow::anyhow!("unclassified failure").context("omg operation");
        assert_eq!(suggest_for_anyhow(&err), None);
    }
}

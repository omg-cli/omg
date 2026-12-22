//! Network, mirror, DNS, and basic connectivity probes for `omg doctor`.

#[cfg(any(feature = "macos", target_os = "macos"))]
use anyhow::Result;
use tokio::time::Duration;

use crate::cli::style;
use crate::core::env::distro::Distro;
use crate::core::http::shared_client;

/// Mirror endpoints to test connectivity.
/// `ARCH_MIRROR_ENDPOINTS` only applies to the Arch backend (W3-A-02).
pub(super) const ARCH_MIRROR_ENDPOINTS: &[(&str, &str)] = &[
    ("Arch Linux", "https://archlinux.org"),
    ("Kernel.org", "https://kernel.org"),
    ("GitHub", "https://github.com"),
    ("AUR", "https://aur.archlinux.org"),
];

pub(super) const GENERIC_MIRROR_ENDPOINTS: &[(&str, &str)] = &[
    ("Kernel.org", "https://kernel.org"),
    ("GitHub", "https://github.com"),
];

pub(super) const ARCH_DNS_HOSTS: &[&str] = &["archlinux.org", "aur.archlinux.org", "github.com"];
pub(super) const GENERIC_DNS_HOSTS: &[&str] = &["kernel.org", "github.com"];

pub(super) const HOMEBREW_MIRROR_ENDPOINTS: &[(&str, &str)] = &[
    (
        "Homebrew formula API",
        "https://formulae.brew.sh/api/formula.json",
    ),
    (
        "Homebrew cask API",
        "https://formulae.brew.sh/api/cask.json",
    ),
    ("GitHub", "https://github.com"),
];
pub(super) const HOMEBREW_DNS_HOSTS: &[&str] = &["formulae.brew.sh", "github.com"];
#[cfg(any(feature = "macos", target_os = "macos"))]
pub(super) const HOMEBREW_API_BODY_LIMIT: usize = 64 * 1024 * 1024;

pub(super) fn mirror_status_is_issue(status: reqwest::StatusCode) -> bool {
    !status.is_success() && !status.is_redirection()
}

pub(super) fn network_targets(
    distro: Distro,
) -> (
    &'static [(&'static str, &'static str)],
    &'static [&'static str],
) {
    match distro {
        Distro::Arch => (ARCH_MIRROR_ENDPOINTS, ARCH_DNS_HOSTS),
        Distro::MacOS => (HOMEBREW_MIRROR_ENDPOINTS, HOMEBREW_DNS_HOSTS),
        _ => (GENERIC_MIRROR_ENDPOINTS, GENERIC_DNS_HOSTS),
    }
}

pub(super) fn count_usable_dns_addresses<T>(
    addresses: impl Iterator<Item = T>,
) -> std::io::Result<usize> {
    let count = addresses.count();
    if count == 0 {
        Err(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "resolver returned no addresses",
        ))
    } else {
        Ok(count)
    }
}

#[cfg(any(feature = "macos", target_os = "macos"))]
pub(super) async fn validate_homebrew_api_response(
    mut response: reqwest::Response,
    kind: crate::package_managers::homebrew::HomebrewIndexKind,
    limit: usize,
) -> Result<()> {
    // The current official formula and cask indexes are about 31 and 19 MiB.
    // Bound decoded bytes as well as the advertised length so compression or
    // a misbehaving server cannot turn a Doctor probe into an unbounded read.
    anyhow::ensure!(
        response
            .content_length()
            .is_none_or(|length| length <= limit as u64),
        "Homebrew API response exceeds {limit} bytes"
    );
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        anyhow::ensure!(
            chunk.len() <= limit - body.len(),
            "Homebrew API response exceeds {limit} bytes"
        );
        body.extend_from_slice(&chunk);
    }
    crate::package_managers::homebrew::validate_homebrew_index(kind, &body)
}

fn bounded_anyhow_error(error: anyhow::Error) -> String {
    let message = match error.downcast::<reqwest::Error>() {
        Ok(request_error) => request_error.without_url().to_string(),
        Err(other) => other.to_string(),
    };
    style::sanitize_terminal_text(&message)
        .chars()
        .take(160)
        .collect()
}

pub(super) async fn check_mirror(
    client: &reqwest::Client,
    name: &str,
    url: &str,
    is_homebrew_index: bool,
    deadline: Duration,
) -> usize {
    let start = std::time::Instant::now();
    let result = tokio::time::timeout(deadline, async {
        let response = client.get(url).send().await?;
        let status = response.status();
        #[cfg(any(feature = "macos", target_os = "macos"))]
        if is_homebrew_index && status.is_success() {
            let kind = match name {
                "Homebrew formula API" => {
                    crate::package_managers::homebrew::HomebrewIndexKind::Formula
                }
                "Homebrew cask API" => crate::package_managers::homebrew::HomebrewIndexKind::Cask,
                _ => unreachable!("Homebrew index name was checked above"),
            };
            validate_homebrew_api_response(response, kind, HOMEBREW_API_BODY_LIMIT).await?;
        }
        Ok::<_, anyhow::Error>(status)
    })
    .await;

    match result {
        Ok(Ok(status)) => {
            let latency = start.elapsed().as_millis();
            if mirror_status_is_issue(status) || (is_homebrew_index && !status.is_success()) {
                println!(
                    "  {} {} (HTTP {})",
                    style::warning("⚠"),
                    name,
                    status.as_u16()
                );
                1
            } else {
                println!("  {} {} ({} ms)", style::success("✓"), name, latency);
                0
            }
        }
        Ok(Err(e)) => {
            println!(
                "  {} {} ({})",
                style::error("✗"),
                name,
                bounded_anyhow_error(e)
            );
            1
        }
        Err(_) => {
            println!("  {} {} (timeout)", style::error("✗"), name);
            1
        }
    }
}

fn mirror_client_and_deadline(
    distro: Distro,
    name: &str,
) -> (bool, &'static reqwest::Client, Duration) {
    let is_homebrew_index = matches!(distro, Distro::MacOS)
        && matches!(name, "Homebrew formula API" | "Homebrew cask API");
    // The shared client has a 15-second request timeout. Full indexes
    // need the same read-stall-aware download client as the live backend.
    let client = if is_homebrew_index {
        crate::core::http::download_client()
    } else {
        shared_client()
    };
    // Full Homebrew indexes are tens of MiB. This longer bound applies
    // only to the opt-in API validation, including its response body.
    let deadline = if is_homebrew_index {
        Duration::from_mins(3)
    } else {
        Duration::from_secs(5)
    };
    (is_homebrew_index, client, deadline)
}

fn report_dns_probe(
    host: &str,
    resolved: std::result::Result<
        std::result::Result<std::io::Result<usize>, tokio::task::JoinError>,
        tokio::time::error::Elapsed,
    >,
) -> usize {
    match resolved {
        Ok(Ok(Ok(count))) => {
            println!("    {} {} ({} addresses)", style::success("✓"), host, count);
            0
        }
        Ok(Ok(Err(e))) => {
            println!(
                "    {} {} ({})",
                style::error("✗"),
                host,
                style::sanitize_terminal_text(&e.to_string())
            );
            1
        }
        Ok(Err(e)) => {
            println!(
                "    {} {} (resolver task failed: {e})",
                style::error("✗"),
                host
            );
            1
        }
        Err(_) => {
            println!("    {} {} (DNS timeout)", style::error("✗"), host);
            1
        }
    }
}

pub(super) async fn check_network(distro: Distro) -> usize {
    let mut issues = 0;
    let (endpoints, dns_hosts) = network_targets(distro);

    for (name, url) in endpoints {
        let (is_homebrew_index, client, deadline) = mirror_client_and_deadline(distro, name);
        issues += check_mirror(client, name, url, is_homebrew_index, deadline).await;
    }

    // DNS resolution test
    println!();
    println!("  {}", style::dim("DNS Resolution:"));
    for host in dns_hosts {
        // A dead resolver blocks ToSocketAddrs forever and would hang the
        // whole doctor run, so resolve off the executor with a hard timeout.
        let lookup = format!("{host}:443");
        let resolved = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::task::spawn_blocking(move || {
                std::net::ToSocketAddrs::to_socket_addrs(lookup.as_str())
                    .and_then(count_usable_dns_addresses)
            }),
        )
        .await;
        issues += report_dns_probe(host, resolved);
    }

    issues
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum EndpointProbe {
    Healthy,
    HttpStatus(u16),
    DeadlineExceeded(Duration),
    RequestTimeout,
    ConnectFailure(String),
    RequestFailure(String),
}

impl EndpointProbe {
    pub(super) const fn is_transient(&self) -> bool {
        match self {
            Self::DeadlineExceeded(_)
            | Self::RequestTimeout
            | Self::HttpStatus(500..=599 | 408 | 429) => true,
            Self::Healthy
            | Self::HttpStatus(_)
            | Self::ConnectFailure(_)
            | Self::RequestFailure(_) => false,
        }
    }

    pub(super) fn diagnostic(&self) -> String {
        match self {
            Self::Healthy => "healthy".to_owned(),
            Self::HttpStatus(status) => format!("HTTP {status}"),
            Self::DeadlineExceeded(deadline) => format!("deadline exceeded after {deadline:?}"),
            Self::RequestTimeout => "request timed out".to_owned(),
            Self::ConnectFailure(error) => format!("connection error: {error}"),
            Self::RequestFailure(error) => format!("request error: {error}"),
        }
    }
}

fn bounded_request_error(error: reqwest::Error) -> String {
    // A redirect or proxy error can contain an untrusted URL. Remove the URL
    // and bound terminal-safe detail before including it in doctor output.
    style::sanitize_terminal_text(&error.without_url().to_string())
        .chars()
        .take(160)
        .collect()
}

pub(super) async fn probe_endpoint(
    client: &reqwest::Client,
    url: &str,
    deadline: Duration,
) -> EndpointProbe {
    match tokio::time::timeout(deadline, client.get(url).send()).await {
        Ok(Ok(response)) if !mirror_status_is_issue(response.status()) => EndpointProbe::Healthy,
        Ok(Ok(response)) => EndpointProbe::HttpStatus(response.status().as_u16()),
        Ok(Err(error)) if error.is_timeout() => EndpointProbe::RequestTimeout,
        Ok(Err(error)) if error.is_connect() => {
            EndpointProbe::ConnectFailure(bounded_request_error(error))
        }
        Ok(Err(error)) => EndpointProbe::RequestFailure(bounded_request_error(error)),
        Err(_) => EndpointProbe::DeadlineExceeded(deadline),
    }
}

pub(super) async fn check_internet(
    distro: Distro,
) -> std::result::Result<&'static str, [(&'static str, EndpointProbe); 2]> {
    // This is a basic Internet check, not a claim that any configured package
    // repository is healthy. Repositories can use arbitrary user-configured
    // mirrors, and one public site's outage does not mean Internet is down.
    let endpoints = if matches!(distro, Distro::Arch) {
        [
            ("archlinux.org", "https://archlinux.org"),
            ("kernel.org", "https://kernel.org"),
        ]
    } else {
        [
            ("github.com", "https://github.com"),
            ("kernel.org", "https://kernel.org"),
        ]
    };
    if crate::core::paths::test_mode() {
        return Ok(endpoints[0].0);
    }
    // The detailed mirror probe already uses five seconds. Start both sites
    // together so the basic check has the same ceiling, even when one stalls.
    probe_connectivity(shared_client(), endpoints, Duration::from_secs(5)).await
}

pub(super) async fn probe_connectivity(
    client: &reqwest::Client,
    endpoints: [(&'static str, &str); 2],
    deadline: Duration,
) -> std::result::Result<&'static str, [(&'static str, EndpointProbe); 2]> {
    probe_connectivity_with_retry(client, endpoints, deadline, Duration::from_millis(250)).await
}

pub(super) async fn probe_connectivity_with_retry(
    client: &reqwest::Client,
    endpoints: [(&'static str, &str); 2],
    deadline: Duration,
    backoff: Duration,
) -> std::result::Result<&'static str, [(&'static str, EndpointProbe); 2]> {
    match probe_connectivity_once(client, endpoints, deadline).await {
        Ok(name) => Ok(name),
        Err(failures) if failures.iter().any(|(_, probe)| probe.is_transient()) => {
            tokio::time::sleep(backoff).await;
            probe_connectivity_once(client, endpoints, deadline).await
        }
        Err(failures) => Err(failures),
    }
}

pub(super) async fn probe_connectivity_once(
    client: &reqwest::Client,
    [(first_name, first_url), (second_name, second_url)]: [(&'static str, &str); 2],
    deadline: Duration,
) -> std::result::Result<&'static str, [(&'static str, EndpointProbe); 2]> {
    let first_probe = probe_endpoint(client, first_url, deadline);
    let second_probe = probe_endpoint(client, second_url, deadline);
    tokio::pin!(first_probe, second_probe);
    let (first_finished, result) = tokio::select! {
        result = &mut first_probe => (true, result),
        result = &mut second_probe => (false, result),
    };
    if result == EndpointProbe::Healthy {
        return Ok(if first_finished {
            first_name
        } else {
            second_name
        });
    }
    let remaining = if first_finished {
        second_probe.await
    } else {
        first_probe.await
    };
    if remaining == EndpointProbe::Healthy {
        return Ok(if first_finished {
            second_name
        } else {
            first_name
        });
    }
    Err(if first_finished {
        [(first_name, result), (second_name, remaining)]
    } else {
        [(first_name, remaining), (second_name, result)]
    })
}

#[cfg(test)]
mod coverage_tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    #[test]
    fn bounded_error_and_healthy_diagnostic_and_mirror_deadlines() {
        let sanitized = bounded_anyhow_error(anyhow::anyhow!("plain\x1b[31m error"));
        assert_eq!(sanitized, "plain[31m error");
        assert_eq!(EndpointProbe::Healthy.diagnostic(), "healthy");

        let (is_hb, _, deadline) =
            mirror_client_and_deadline(Distro::MacOS, "Homebrew formula API");
        assert!(is_hb);
        assert_eq!(deadline, Duration::from_mins(3));

        let (is_hb_cask, _, deadline_cask) =
            mirror_client_and_deadline(Distro::MacOS, "Homebrew cask API");
        assert!(is_hb_cask);
        assert_eq!(deadline_cask, Duration::from_mins(3));

        let (is_hb_other, _, deadline_other) = mirror_client_and_deadline(Distro::Arch, "GitHub");
        assert!(!is_hb_other);
        assert_eq!(deadline_other, Duration::from_secs(5));
    }

    #[tokio::test]
    async fn report_dns_probe_covers_all_outcomes() {
        assert_eq!(report_dns_probe("example.com", Ok(Ok(Ok(2)))), 0);
        assert_eq!(
            report_dns_probe(
                "example.com",
                Ok(Ok(Err(std::io::Error::other("nxdomain"))))
            ),
            1
        );
        let join_err = tokio::spawn(async { panic!("resolver panic") })
            .await
            .expect_err("panicking task must return JoinError");
        assert_eq!(report_dns_probe("example.com", Ok(Err(join_err))), 1);
        let elapsed = tokio::time::timeout(Duration::ZERO, std::future::pending::<()>())
            .await
            .expect_err("zero timeout must elapse");
        assert_eq!(report_dns_probe("example.com", Err(elapsed)), 1);
    }

    #[tokio::test]
    async fn probe_connectivity_once_returns_second_name_when_first_fails_fast() {
        let first_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind first");
        let second_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind second");
        let first_url = format!(
            "http://{}",
            first_listener.local_addr().expect("first addr")
        );
        let second_url = format!(
            "http://{}",
            second_listener.local_addr().expect("second addr")
        );

        let first_task = tokio::spawn(async move {
            let (mut stream, _) = first_listener.accept().await.expect("accept first");
            let mut buf = [0_u8; 512];
            let _ = stream.read(&mut buf).await;
            stream
                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .expect("write 500");
        });
        let second_task = tokio::spawn(async move {
            let (mut stream, _) = second_listener.accept().await.expect("accept second");
            let mut buf = [0_u8; 512];
            let _ = stream.read(&mut buf).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .expect("write 200");
        });

        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client");
        let result = probe_connectivity_once(
            &client,
            [
                ("first", first_url.as_str()),
                ("second", second_url.as_str()),
            ],
            Duration::from_secs(2),
        )
        .await
        .expect("second endpoint should succeed");
        assert_eq!(result, "second");
        first_task.await.expect("first server");
        second_task.await.expect("second server");
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn check_internet_runs_non_test_mode_branch() {
        let _ = check_internet(Distro::Arch).await;
    }
}

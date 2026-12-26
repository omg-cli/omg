//! Network, mirror, DNS, and basic connectivity probes for `omg doctor`.

#[cfg(any(feature = "macos", target_os = "macos"))]
use anyhow::Result;
use tokio::time::Duration;

use crate::cli::style;
use crate::core::env::distro::Distro;
use crate::core::http::shared_client;

/// How a mirror endpoint should be probed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MirrorProbeKind {
    Reachability,
    #[cfg(any(feature = "macos", target_os = "macos"))]
    HomebrewIndex(crate::package_managers::homebrew::HomebrewIndexKind),
}

impl MirrorProbeKind {
    const fn requires_success_status(self) -> bool {
        match self {
            Self::Reachability => false,
            #[cfg(any(feature = "macos", target_os = "macos"))]
            Self::HomebrewIndex(_) => true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct MirrorEndpoint {
    pub(super) name: &'static str,
    pub(super) url: &'static str,
    pub(super) probe: MirrorProbeKind,
}

/// Mirror endpoints to test connectivity.
/// `ARCH_MIRROR_ENDPOINTS` only applies to the Arch backend (W3-A-02).
pub(super) const ARCH_MIRROR_ENDPOINTS: &[MirrorEndpoint] = &[
    MirrorEndpoint {
        name: "Arch Linux",
        url: "https://archlinux.org",
        probe: MirrorProbeKind::Reachability,
    },
    MirrorEndpoint {
        name: "Kernel.org",
        url: "https://kernel.org",
        probe: MirrorProbeKind::Reachability,
    },
    MirrorEndpoint {
        name: "GitHub",
        url: "https://github.com",
        probe: MirrorProbeKind::Reachability,
    },
    MirrorEndpoint {
        name: "AUR",
        url: "https://aur.archlinux.org",
        probe: MirrorProbeKind::Reachability,
    },
];

pub(super) const GENERIC_MIRROR_ENDPOINTS: &[MirrorEndpoint] = &[
    MirrorEndpoint {
        name: "Kernel.org",
        url: "https://kernel.org",
        probe: MirrorProbeKind::Reachability,
    },
    MirrorEndpoint {
        name: "GitHub",
        url: "https://github.com",
        probe: MirrorProbeKind::Reachability,
    },
];

pub(super) const ARCH_DNS_HOSTS: &[&str] = &["archlinux.org", "aur.archlinux.org", "github.com"];
pub(super) const GENERIC_DNS_HOSTS: &[&str] = &["kernel.org", "github.com"];

pub(super) const HOMEBREW_MIRROR_ENDPOINTS: &[MirrorEndpoint] = &[
    MirrorEndpoint {
        name: "Homebrew formula API",
        url: "https://formulae.brew.sh/api/formula.json",
        #[cfg(any(feature = "macos", target_os = "macos"))]
        probe: MirrorProbeKind::HomebrewIndex(
            crate::package_managers::homebrew::HomebrewIndexKind::Formula,
        ),
        #[cfg(not(any(feature = "macos", target_os = "macos")))]
        probe: MirrorProbeKind::Reachability,
    },
    MirrorEndpoint {
        name: "Homebrew cask API",
        url: "https://formulae.brew.sh/api/cask.json",
        #[cfg(any(feature = "macos", target_os = "macos"))]
        probe: MirrorProbeKind::HomebrewIndex(
            crate::package_managers::homebrew::HomebrewIndexKind::Cask,
        ),
        #[cfg(not(any(feature = "macos", target_os = "macos")))]
        probe: MirrorProbeKind::Reachability,
    },
    MirrorEndpoint {
        name: "GitHub",
        url: "https://github.com",
        probe: MirrorProbeKind::Reachability,
    },
];
pub(super) const HOMEBREW_DNS_HOSTS: &[&str] = &["formulae.brew.sh", "github.com"];
#[cfg(any(feature = "macos", target_os = "macos"))]
pub(super) const HOMEBREW_API_BODY_LIMIT: usize = 64 * 1024 * 1024;

pub(super) fn mirror_status_is_issue(status: reqwest::StatusCode) -> bool {
    !status.is_success() && !status.is_redirection()
}

pub(super) fn network_targets(
    distro: Distro,
) -> (&'static [MirrorEndpoint], &'static [&'static str]) {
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
    match error.downcast::<reqwest::Error>() {
        Ok(request_error) => bounded_request_error(request_error),
        Err(other) => super::truncate_sanitized(&other.to_string()),
    }
}

enum MirrorOutcome {
    Ok { latency_ms: u128 },
    BadStatus(u16),
    Error(String),
    Timeout,
}

async fn probe_mirror(
    client: &reqwest::Client,
    url: &str,
    probe: MirrorProbeKind,
    deadline: Duration,
) -> MirrorOutcome {
    let start = std::time::Instant::now();
    let result = tokio::time::timeout(deadline, async {
        let response = client.get(url).send().await?;
        let status = response.status();
        #[cfg(any(feature = "macos", target_os = "macos"))]
        if let MirrorProbeKind::HomebrewIndex(kind) = probe
            && status.is_success()
        {
            validate_homebrew_api_response(response, kind, HOMEBREW_API_BODY_LIMIT).await?;
        }
        Ok::<_, anyhow::Error>(status)
    })
    .await;

    match result {
        Ok(Ok(status)) => {
            if mirror_status_is_issue(status)
                || (probe.requires_success_status() && !status.is_success())
            {
                MirrorOutcome::BadStatus(status.as_u16())
            } else {
                MirrorOutcome::Ok {
                    latency_ms: start.elapsed().as_millis(),
                }
            }
        }
        Ok(Err(e)) => MirrorOutcome::Error(bounded_anyhow_error(e)),
        Err(_) => MirrorOutcome::Timeout,
    }
}

fn report_mirror_outcome(name: &str, outcome: MirrorOutcome) -> usize {
    match outcome {
        MirrorOutcome::Ok { latency_ms } => {
            println!("  {} {} ({} ms)", style::success("✓"), name, latency_ms);
            0
        }
        MirrorOutcome::BadStatus(code) => {
            println!("  {} {} (HTTP {})", style::warning("⚠"), name, code);
            1
        }
        MirrorOutcome::Error(detail) => {
            println!("  {} {} ({})", style::error("✗"), name, detail);
            1
        }
        MirrorOutcome::Timeout => {
            println!("  {} {} (timeout)", style::error("✗"), name);
            1
        }
    }
}

#[cfg(test)]
pub(super) async fn check_mirror(
    client: &reqwest::Client,
    name: &str,
    url: &str,
    probe: MirrorProbeKind,
    deadline: Duration,
) -> usize {
    let outcome = probe_mirror(client, url, probe, deadline).await;
    report_mirror_outcome(name, outcome)
}

fn mirror_client_and_deadline(probe: MirrorProbeKind) -> (&'static reqwest::Client, Duration) {
    match probe {
        MirrorProbeKind::Reachability => (shared_client(), Duration::from_secs(5)),
        #[cfg(any(feature = "macos", target_os = "macos"))]
        MirrorProbeKind::HomebrewIndex(_) => {
            // The shared client has a 15-second request timeout. Full indexes
            // need the same read-stall-aware download client as the live backend.
            // Full Homebrew indexes are tens of MiB. This longer bound applies
            // only to the opt-in API validation, including its response body.
            (crate::core::http::download_client(), Duration::from_mins(3))
        }
    }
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

    let mirror_outcomes = futures::future::join_all(endpoints.iter().map(|endpoint| async move {
        let (client, deadline) = mirror_client_and_deadline(endpoint.probe);
        let outcome = probe_mirror(client, endpoint.url, endpoint.probe, deadline).await;
        (endpoint.name, outcome)
    }))
    .await;
    for (name, outcome) in mirror_outcomes {
        issues += report_mirror_outcome(name, outcome);
    }

    // DNS resolution test
    println!();
    println!("  {}", style::dim("DNS Resolution:"));
    let dns_outcomes = futures::future::join_all(dns_hosts.iter().map(|&host| async move {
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
        (host, resolved)
    }))
    .await;
    for (host, resolved) in dns_outcomes {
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
    super::truncate_sanitized(&error.without_url().to_string())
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

    #[test]
    fn bounded_error_and_healthy_diagnostic_and_mirror_deadlines() {
        let sanitized = bounded_anyhow_error(anyhow::anyhow!("plain\x1b[31m error"));
        assert_eq!(sanitized, "plain[31m error");
        let long = "a".repeat(200);
        assert_eq!(
            bounded_anyhow_error(anyhow::anyhow!(long)).chars().count(),
            160
        );
        assert_eq!(EndpointProbe::Healthy.diagnostic(), "healthy");

        let (_, deadline_other) = mirror_client_and_deadline(MirrorProbeKind::Reachability);
        assert_eq!(deadline_other, Duration::from_secs(5));
        assert!(!MirrorProbeKind::Reachability.requires_success_status());

        #[cfg(any(feature = "macos", target_os = "macos"))]
        {
            use crate::package_managers::homebrew::HomebrewIndexKind;

            for kind in [HomebrewIndexKind::Formula, HomebrewIndexKind::Cask] {
                let probe = MirrorProbeKind::HomebrewIndex(kind);
                let (_, deadline) = mirror_client_and_deadline(probe);
                assert_eq!(deadline, Duration::from_mins(3));
                assert!(probe.requires_success_status());
            }
        }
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
}

//! Shared HTTP client utilities
//!
//! Centralizes reqwest client configuration for connection pooling
//! and consistent timeouts across the codebase.

use std::sync::LazyLock;
use std::time::Duration;

use reqwest::{Client, Url, redirect};

const MAX_REDIRECTS: usize = 10;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(30);
const DOWNLOAD_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DOWNLOAD_READ_TIMEOUT: Duration = Duration::from_mins(1);

static SHARED_CLIENT: LazyLock<Client> = LazyLock::new(|| {
    build_client(
        Some(DEFAULT_TIMEOUT),
        DEFAULT_CONNECT_TIMEOUT,
        DEFAULT_READ_TIMEOUT,
    )
});

/// Download client with extended timeouts and read timeout for stall detection.
///
/// Uses `.read_timeout()` to detect stalled downloads - this timeout resets after
/// each successful read, unlike `.timeout()` which covers the entire request.
static DOWNLOAD_CLIENT: LazyLock<Client> =
    LazyLock::new(|| build_client(None, DOWNLOAD_CONNECT_TIMEOUT, DOWNLOAD_READ_TIMEOUT));

/// Shared proxy-free, manual-redirect clients backed by [`PublicDnsResolver`]
/// so [`fetch_public_download_with_options`] reuses TLS configuration and
/// connection pools across redirect hops instead of rebuilding a client per hop.
static PUBLIC_DOWNLOAD_CLIENT: LazyLock<Client> =
    LazyLock::new(|| build_public_download_client(false));
static PUBLIC_BINARY_DOWNLOAD_CLIENT: LazyLock<Client> =
    LazyLock::new(|| build_public_download_client(true));

/// Shared proxy-free, no-redirect client for security advisory requests,
/// enforcing TLS 1.2+, pinned public DNS resolution, and read/total timeouts.
#[allow(dead_code)] // Shared primitive consumed by security advisory callers.
static ADVISORY_CLIENT: LazyLock<Client> = LazyLock::new(build_advisory_client);

fn validate_redirect(previous: &[Url], next: &Url) -> Result<(), &'static str> {
    if previous.len() > MAX_REDIRECTS {
        return Err("too many redirects");
    }
    if !next.username().is_empty() || next.password().is_some() {
        return Err("refusing redirect with embedded credentials");
    }
    if previous
        .last()
        .is_some_and(|url| url.scheme() == "https" && next.scheme() != "https")
    {
        return Err("refusing HTTPS-to-HTTP redirect");
    }
    if is_private_or_local_host(next.host_str()) {
        return Err("refusing redirect to a private or local address");
    }
    Ok(())
}

fn normalize_host(host: &str) -> &str {
    host.trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
}

fn is_localhost_name(host: &str) -> bool {
    const SUFFIX: &str = ".localhost";
    host.eq_ignore_ascii_case("localhost")
        || (host.len() >= SUFFIX.len()
            && host.is_char_boundary(host.len() - SUFFIX.len())
            && host[host.len() - SUFFIX.len()..].eq_ignore_ascii_case(SUFFIX))
}

/// Whether a URL host refers to a loopback, private, or link-local target.
///
/// Hostnames that are not IP literals are treated as public; IP literals
/// inside RFC 1918/RFC 4193 space, loopback, link-local, unspecified, and
/// IPv4-mapped private ranges are all local. `None` (no host, e.g. malformed
/// authority) counts as local so callers fail closed.
#[must_use]
pub fn is_private_or_local_host(host: Option<&str>) -> bool {
    let Some(host) = host else {
        return true;
    };
    let host = normalize_host(host);
    if is_localhost_name(host) {
        return true;
    }
    let Ok(ip) = host.parse::<std::net::IpAddr>() else {
        return false;
    };
    !is_public_address(ip)
}

/// Require a globally routable address after DNS resolution, not just a
/// public-looking hostname. Used by downloads of metadata-selected URLs.
#[must_use]
pub(crate) fn is_public_address(address: std::net::IpAddr) -> bool {
    match address {
        std::net::IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_unspecified()
                && !ip.is_documentation()
                && !ip.is_broadcast()
                && a != 0
                && a < 224
                && !(a == 100 && (64..=127).contains(&b))
                && !(a == 192 && b == 0 && c == 0)
                && !(a == 198 && (18..=19).contains(&b))
        }
        std::net::IpAddr::V6(ip) => {
            let segments = ip.segments();
            segments[0] & 0xe000 == 0x2000
                && !(segments[0] == 0x2001 && segments[1] == 0x0db8)
                && !(segments[0] == 0x2001 && segments[1] == 0)
                && segments[0] != 0x2002
        }
    }
}

fn resolved_addresses_allowed(addresses: &[std::net::SocketAddr], loopback_only: bool) -> bool {
    !addresses.is_empty()
        && if loopback_only {
            addresses.iter().all(|address| address.ip().is_loopback())
        } else {
            addresses
                .iter()
                .all(|address| is_public_address(address.ip()))
        }
}

#[cfg(test)]
fn validate_resolved_addresses(
    addresses: &[std::net::SocketAddr],
    loopback_fixture: bool,
) -> anyhow::Result<()> {
    if loopback_fixture {
        anyhow::ensure!(
            resolved_addresses_allowed(addresses, true),
            "HTTP test fixture must resolve exclusively to loopback"
        );
        return Ok(());
    }
    anyhow::ensure!(
        resolved_addresses_allowed(addresses, false),
        "Download resolves to a non-public address"
    );
    Ok(())
}

/// Connect to a metadata-selected URL only after validating every redirect hop
/// through a proxy-free client backed by [`PublicDnsResolver`].
pub(crate) async fn fetch_public_download(
    raw: &str,
    user_agent: &str,
) -> anyhow::Result<reqwest::Response> {
    fetch_public_download_with_options(raw, user_agent, None, None, true, false).await
}

pub(crate) async fn fetch_public_download_with_timeout(
    raw: &str,
    user_agent: &str,
    total_timeout: Option<Duration>,
) -> anyhow::Result<reqwest::Response> {
    fetch_public_download_with_options(raw, user_agent, total_timeout, None, false, false).await
}

#[derive(Debug)]
struct DownloadTimeoutError;

impl std::fmt::Display for DownloadTimeoutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Download exceeded overall timeout across redirects")
    }
}

impl std::error::Error for DownloadTimeoutError {}

fn is_retryable_download_error(error: &anyhow::Error) -> bool {
    error.chain().any(|source| {
        source
            .downcast_ref::<reqwest::Error>()
            .is_some_and(is_retryable_error)
            || source.is::<DownloadTimeoutError>()
            || source.is::<tokio::time::error::Elapsed>()
    })
}

fn deadline_from_timeout(
    total_timeout: Option<Duration>,
) -> anyhow::Result<Option<tokio::time::Instant>> {
    total_timeout
        .map(|timeout| {
            tokio::time::Instant::now()
                .checked_add(timeout)
                .ok_or_else(|| anyhow::anyhow!("Download timeout is too large"))
        })
        .transpose()
}

/// Revalidate public metadata through the same pinned-DNS download boundary.
/// Both the initial attempt and a single transient retry share one overall
/// `total_timeout` deadline.
pub(crate) async fn fetch_public_download_fresh(
    raw: &str,
    user_agent: &str,
    total_timeout: Option<Duration>,
) -> anyhow::Result<reqwest::Response> {
    const RETRY_BACKOFF: Duration = Duration::from_millis(100);

    let deadline = deadline_from_timeout(total_timeout)?;
    let first_deadline = remaining_before_deadline(deadline)?.map(|remaining| {
        let attempt_budget = remaining
            .checked_sub(RETRY_BACKOFF)
            .map_or(remaining / 2, |net| net / 2)
            .max(Duration::from_millis(1));
        tokio::time::Instant::now() + attempt_budget
    });
    let result =
        fetch_public_download_with_deadline(raw, user_agent, first_deadline, None, false, true)
            .await;
    let retry = match &result {
        Err(error) => is_retryable_download_error(error),
        Ok(response) => is_retryable_status(response.status()),
    };
    if !retry {
        return result;
    }
    drop(result);
    let sleep_duration = remaining_before_deadline(deadline)?
        .map_or(RETRY_BACKOFF, |remaining| RETRY_BACKOFF.min(remaining / 2));
    tokio::time::sleep(sleep_duration).await;
    fetch_public_download_with_deadline(raw, user_agent, deadline, None, false, true).await
}

/// Request the remaining bytes of a public archive using a strong entity tag.
/// The range headers are carried across every independently validated redirect.
pub(crate) async fn fetch_public_download_with_range(
    raw: &str,
    user_agent: &str,
    offset: u64,
    validator: reqwest::header::HeaderValue,
) -> anyhow::Result<reqwest::Response> {
    fetch_public_download_with_options(
        raw,
        user_agent,
        None,
        Some((offset, validator)),
        true,
        false,
    )
    .await
}

fn remaining_before_deadline(
    deadline: Option<tokio::time::Instant>,
) -> anyhow::Result<Option<Duration>> {
    let Some(deadline) = deadline else {
        return Ok(None);
    };
    let remaining = deadline
        .checked_duration_since(tokio::time::Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or(DownloadTimeoutError)?;
    Ok(Some(remaining))
}

async fn fetch_public_download_with_options(
    raw: &str,
    user_agent: &str,
    total_timeout: Option<Duration>,
    range: Option<(u64, reqwest::header::HeaderValue)>,
    binary_transfer: bool,
    fresh: bool,
) -> anyhow::Result<reqwest::Response> {
    let deadline = deadline_from_timeout(total_timeout)?;
    fetch_public_download_with_deadline(raw, user_agent, deadline, range, binary_transfer, fresh)
        .await
}

async fn fetch_public_download_with_deadline(
    raw: &str,
    user_agent: &str,
    deadline: Option<tokio::time::Instant>,
    range: Option<(u64, reqwest::header::HeaderValue)>,
    binary_transfer: bool,
    fresh: bool,
) -> anyhow::Result<reqwest::Response> {
    let mut url = Url::parse(raw).map_err(|_| anyhow::anyhow!("Invalid download URL"))?;
    let client = if binary_transfer {
        &*PUBLIC_BINARY_DOWNLOAD_CLIENT
    } else {
        &*PUBLIC_DOWNLOAD_CLIENT
    };
    for hop in 0..=MAX_REDIRECTS {
        let _remaining = remaining_before_deadline(deadline)?;
        validate_download_target(&url)?;
        let mut request = client
            .get(url.clone())
            .header(reqwest::header::USER_AGENT, user_agent);
        if fresh {
            request = request.header(reqwest::header::CACHE_CONTROL, "no-cache");
        }
        if binary_transfer {
            request = request.header(reqwest::header::ACCEPT_ENCODING, "identity");
        }
        if let Some((offset, validator)) = &range {
            request = request
                .header(reqwest::header::RANGE, format!("bytes={offset}-"))
                .header(reqwest::header::IF_RANGE, validator.clone());
        }
        let response = if let Some(timeout) = remaining_before_deadline(deadline)? {
            tokio::time::timeout(timeout, request.timeout(timeout).send())
                .await
                .map_err(|_| anyhow::Error::new(DownloadTimeoutError))?
                .map_err(reqwest::Error::without_url)?
        } else {
            request.send().await.map_err(reqwest::Error::without_url)?
        };
        if !response.status().is_redirection() {
            return Ok(response);
        }
        anyhow::ensure!(hop < MAX_REDIRECTS, "Too many download redirects");
        let location = response
            .headers()
            .get(reqwest::header::LOCATION)
            .ok_or_else(|| anyhow::anyhow!("Download redirect has no location"))?
            .to_str()?;
        let next = url.join(location)?;
        anyhow::ensure!(
            url.scheme() != "https" || next.scheme() == "https",
            "Refusing HTTPS-to-HTTP download redirect"
        );
        url = next;
    }
    unreachable!("bounded redirect loop returns or errors")
}

/// Pin a downloader entry-point URL: HTTPS only, on a routable host.
///
/// Vendor metadata (release manifests, channel manifests, package indexes)
/// supplies these URLs, so a hostile or tampered metadata document must not
/// be able to aim downloads at plain HTTP or at local/private-network
/// services. Plain-HTTP loopback targets are tolerated only in hermetic
/// test mode (debug builds with `OMG_TEST_MODE=1`), where local fixture
/// servers stand in for vendors; release binaries always require TLS.
///
/// # Errors
///
/// Returns an error for unparseable URLs, non-HTTPS schemes (outside the
/// loopback test-mode carve-out), and private or local hosts.
pub fn validate_download_url(raw: &str) -> anyhow::Result<()> {
    let url = Url::parse(raw).map_err(|_| anyhow::anyhow!("Invalid download URL"))?;
    validate_download_target(&url)
}

fn validate_download_target(url: &Url) -> anyhow::Result<()> {
    anyhow::ensure!(
        url.username().is_empty() && url.password().is_none(),
        "Download URL must not contain credentials"
    );
    if url.scheme() != "https" {
        // Plain HTTP is only ever tolerated for loopback targets under
        // hermetic test mode, where local fixture servers stand in for
        // vendors; every other local/private target is rejected outright.
        if url.scheme() == "http"
            && is_loopback_host(url.host_str())
            && crate::core::paths::test_mode()
        {
            return Ok(());
        }
        anyhow::bail!(
            "Download must use HTTPS, refusing {}",
            redact_url(url.as_str())
        );
    }
    if is_private_or_local_host(url.host_str()) {
        anyhow::bail!(
            "Download must not target a private or local address, refusing {}",
            redact_url(url.as_str())
        );
    }
    Ok(())
}

/// Whether a URL host is a loopback target (loopback IP literal or a
/// localhost name).
fn is_loopback_host(host: Option<&str>) -> bool {
    let Some(host) = host else {
        return false;
    };
    let host = normalize_host(host);
    if is_localhost_name(host) {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn redirect_policy() -> redirect::Policy {
    redirect::Policy::custom(
        |attempt| match validate_redirect(attempt.previous(), attempt.url()) {
            Ok(()) => attempt.follow(),
            Err(reason) => attempt.error(reason),
        },
    )
}

/// Shared base builder for [`SHARED_CLIENT`], [`DOWNLOAD_CLIENT`], and per-hop
/// pinned-DNS download clients so TLS floor and timeout policy cannot drift.
///
/// Enforces TLS 1.2+ (RFC 8446 / RFC 8996) on every outgoing HTTPS connection.
fn base_client_builder(
    connect_timeout: Duration,
    read_timeout: Duration,
) -> reqwest::ClientBuilder {
    Client::builder()
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .connect_timeout(connect_timeout)
        .read_timeout(read_timeout)
        .tcp_nodelay(true)
}

/// DNS resolver for [`SHARED_CLIENT`] and [`DOWNLOAD_CLIENT`] that validates
/// every resolved IP against [`is_public_address`] and returns those exact
/// pinned socket addresses to hyper, blocking SSRF and DNS rebinding across
/// redirects (CWE-918).
#[derive(Debug, Default)]
struct PublicDnsResolver;

fn filter_public_dns_addrs(
    host: &str,
    addrs: Vec<std::net::SocketAddr>,
    allow_loopback: bool,
) -> std::io::Result<Vec<std::net::SocketAddr>> {
    if addrs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            format!("DNS lookup returned no addresses for {host}"),
        ));
    }
    if !resolved_addresses_allowed(&addrs, allow_loopback && is_localhost_name(host)) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("Refusing connection to non-public resolved address for {host}"),
        ));
    }
    Ok(addrs)
}

impl reqwest::dns::Resolve for PublicDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let host = name.as_str().to_owned();
            let addrs: Vec<std::net::SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            let validated = filter_public_dns_addrs(&host, addrs, crate::core::paths::test_mode())?;
            let iter: reqwest::dns::Addrs = Box::new(validated.into_iter());
            Ok(iter)
        })
    }
}

/// Build HTTP client with standard configuration.
///
/// This function uses `.expect()` because:
/// 1. All configuration values are static and known-valid
/// 2. Building can only fail with TLS backend issues (extremely rare)
/// 3. If this fails, the application cannot function at all (no network = no package manager)
/// 4. Panicking early on startup is better than propagating errors through the entire app
///
/// # Panics
/// Panics if the HTTP client cannot be built, which should only happen with:
/// - Missing TLS certificates (system misconfiguration)
/// - Incompatible TLS backend (build issue)
#[expect(clippy::expect_used)] // System misconfiguration or build issue; panics documented above
fn build_client(
    timeout: Option<Duration>,
    connect_timeout: Duration,
    read_timeout: Duration,
) -> Client {
    let mut builder = base_client_builder(connect_timeout, read_timeout)
        .user_agent("omg-package-manager")
        .dns_resolver(std::sync::Arc::new(PublicDnsResolver))
        .redirect(redirect_policy())
        .pool_max_idle_per_host(32)
        .pool_idle_timeout(Duration::from_secs(90));
    if let Some(timeout) = timeout {
        builder = builder.timeout(timeout);
    }
    builder
        .build()
        .expect("Failed to build HTTP client - check TLS configuration")
}

#[expect(clippy::expect_used)] // System misconfiguration or build issue; same contract as build_client
fn build_public_download_client(binary_transfer: bool) -> Client {
    let mut builder = base_client_builder(DOWNLOAD_CONNECT_TIMEOUT, DOWNLOAD_READ_TIMEOUT)
        .no_proxy()
        .dns_resolver(std::sync::Arc::new(PublicDnsResolver))
        .redirect(redirect::Policy::none())
        .pool_max_idle_per_host(16)
        .pool_idle_timeout(Duration::from_secs(90));
    if binary_transfer {
        builder = builder.no_gzip().no_brotli().no_zstd();
    }
    builder
        .build()
        .expect("Failed to build public download HTTP client - check TLS configuration")
}

#[allow(dead_code)] // Shared primitive consumed by security advisory callers.
#[expect(clippy::expect_used)] // System misconfiguration or build issue; same contract as build_client
fn build_advisory_client() -> Client {
    base_client_builder(DEFAULT_CONNECT_TIMEOUT, DEFAULT_READ_TIMEOUT)
        .no_proxy()
        .user_agent("omg-package-manager")
        .dns_resolver(std::sync::Arc::new(PublicDnsResolver))
        .redirect(redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .build()
        .expect("Failed to build advisory HTTP client - check TLS configuration")
}

/// Calculate bounded exponential backoff for a zero-based retry number.
///
/// The exponent is capped so attacker-influenced retry counters cannot overflow
/// or create effectively unbounded sleeps.
#[must_use]
pub fn retry_backoff(initial: Duration, retry_number: u32) -> Duration {
    initial.saturating_mul(1_u32 << retry_number.min(20))
}

/// Whether an HTTP status represents a transient server-side failure.
#[must_use]
pub fn is_retryable_status(status: reqwest::StatusCode) -> bool {
    status.is_server_error()
        || status == reqwest::StatusCode::REQUEST_TIMEOUT
        || status == reqwest::StatusCode::TOO_MANY_REQUESTS
}

fn is_refused_http2_stream_message(message: &str) -> bool {
    message.contains("refused stream before processing any application logic")
        || message.contains("REFUSED_STREAM")
}

fn error_chain_has_refused_http2_stream(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(current) = source {
        if is_refused_http2_stream_message(&current.to_string()) {
            return true;
        }
        source = current.source();
    }
    false
}

fn is_refused_http2_stream(error: &reqwest::Error) -> bool {
    error.is_request() && error_chain_has_refused_http2_stream(error)
}

/// Whether a request transport failure is safe to retry.
#[must_use]
pub fn is_retryable_error(error: &reqwest::Error) -> bool {
    error.is_timeout() || error.is_connect() || error.is_body() || is_refused_http2_stream(error)
}

/// Render a remote URL without credentials, query parameters, or fragments.
///
/// Error messages and logs must not echo URL-embedded tokens. Invalid URLs are
/// represented by a fixed placeholder rather than reflecting unparsed input.
#[must_use]
pub fn redact_url(raw: &str) -> String {
    let Ok(mut url) = Url::parse(raw) else {
        return "<invalid URL>".to_string();
    };
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_query(None);
    url.set_fragment(None);
    url.to_string()
}

/// Shared default HTTP client.
#[must_use]
#[inline]
pub fn shared_client() -> &'static Client {
    &SHARED_CLIENT
}

/// Shared HTTP client with extended timeouts for large downloads.
#[must_use]
#[inline]
pub fn download_client() -> &'static Client {
    &DOWNLOAD_CLIENT
}

/// Shared HTTP client for security advisory endpoints (TLS 1.2+, pinned public DNS, no redirects).
#[allow(dead_code)] // Shared primitive consumed by security advisory callers.
#[must_use]
#[inline]
pub(crate) fn advisory_client() -> &'static Client {
    &ADVISORY_CLIENT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolved_download_addresses_must_all_be_public() {
        use std::net::SocketAddr;

        let public: SocketAddr = "8.8.8.8:443".parse().unwrap();
        let private: SocketAddr = "10.0.0.7:443".parse().unwrap();
        let loopback: SocketAddr = "127.0.0.1:443".parse().unwrap();
        assert!(validate_resolved_addresses(&[public], false).is_ok());
        assert!(validate_resolved_addresses(&[public, private], false).is_err());
        assert!(validate_resolved_addresses(&[loopback], false).is_err());
        assert!(validate_resolved_addresses(&[loopback], true).is_ok());
        assert!(validate_resolved_addresses(&[public], true).is_err());
        assert!(validate_resolved_addresses(&[loopback, public], true).is_err());
        assert!(validate_resolved_addresses(&[], false).is_err());

        // PublicDnsResolver IP pinning filter blocks private/metadata/loopback DNS rebinding.
        assert!(filter_public_dns_addrs("example.com", vec![public], false).is_ok());
        assert!(filter_public_dns_addrs("example.com", vec![], false).is_err());
        assert!(filter_public_dns_addrs("rebind.example", vec![private], false).is_err());
        assert!(filter_public_dns_addrs("rebind.example", vec![public, loopback], false).is_err());
        assert!(filter_public_dns_addrs("localhost", vec![loopback], false).is_err());
        assert!(filter_public_dns_addrs("localhost", vec![loopback], true).is_ok());
    }

    #[test]
    fn resolved_download_addresses_preserve_ipv6_global_boundaries() {
        // IANA IPv6 Address Space and Special-Purpose registries:
        // https://www.iana.org/assignments/ipv6-address-space/
        // https://www.iana.org/assignments/iana-ipv6-special-registry/
        // The existing downloader conservatively rejects Teredo and 6to4.
        let public: std::net::SocketAddr = "[2606:4700:4700::1111]:443".parse().unwrap();
        for raw in [
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
            "2000:db8::1",
            "2003:db8::1",
            "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:db9::1",
        ] {
            let address = std::net::SocketAddr::new(raw.parse().unwrap(), 443);
            assert!(
                validate_resolved_addresses(&[address], false).is_ok(),
                "{raw}"
            );
        }
        for raw in [
            "::",
            "::1",
            "::ffff:8.8.8.8",
            "100::1",
            "fc00::1",
            "fdff::1",
            "fe80::1",
            "ff02::1",
            "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "4000::1",
            "2001:db8::",
            "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001::",
            "2001:0:ffff:ffff:ffff:ffff:ffff:ffff",
            "2002::",
            "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            let address = std::net::SocketAddr::new(raw.parse().unwrap(), 443);
            assert!(
                validate_resolved_addresses(&[address], false).is_err(),
                "{raw}"
            );
            assert!(
                validate_resolved_addresses(&[public, address], false).is_err(),
                "{raw}"
            );
            assert!(
                validate_resolved_addresses(&[address, public], false).is_err(),
                "{raw}"
            );
        }
    }

    #[test]
    fn resolved_download_addresses_preserve_shared_space_boundaries() -> anyhow::Result<()> {
        use std::net::SocketAddr;

        for allowed in [
            "100.63.255.254:443",
            "100.128.0.1:443",
            "8.64.0.1:443",
            "8.127.255.254:443",
        ] {
            let address: SocketAddr = allowed.parse()?;
            assert!(
                validate_resolved_addresses(&[address], false).is_ok(),
                "ordinary unicast address {allowed} must not be confused with 100.64.0.0/10"
            );
        }
        let public: SocketAddr = "8.8.8.8:443".parse()?;
        for blocked in ["100.64.0.0:443", "100.127.255.255:443"] {
            let address: SocketAddr = blocked.parse()?;
            assert!(validate_resolved_addresses(&[address], false).is_err());
            assert!(validate_resolved_addresses(&[public, address], false).is_err());
            assert!(validate_resolved_addresses(&[address], true).is_err());
        }
        Ok(())
    }

    #[test]
    fn resolved_download_addresses_preserve_ipv4_special_use_boundaries() {
        // IANA's IPv4 Special-Purpose registry. Preserve this downloader's
        // conservative whole-192.0.0.0/24 exclusion, including its exceptions.
        for raw in [
            "1.0.0.1",
            "8.0.0.1",
            "191.255.255.254",
            "192.0.1.1",
            "192.1.0.1",
            "198.17.255.254",
            "198.20.0.1",
            "223.255.255.254",
        ] {
            assert!(is_public_address(raw.parse().unwrap()), "{raw}");
        }
        for raw in [
            "0.0.0.0",
            "0.255.255.255",
            "10.0.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.0",
            "192.0.0.8",
            "192.0.0.9",
            "192.0.0.10",
            "192.0.0.255",
            "192.0.2.1",
            "192.168.0.1",
            "198.18.0.0",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.0",
            "239.255.255.255",
            "240.0.0.0",
            "255.255.255.255",
        ] {
            assert!(!is_public_address(raw.parse().unwrap()), "{raw}");
        }
    }

    #[tokio::test]
    async fn download_client_allows_long_transfers_that_keep_progressing() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request).await.unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n")
                .await
                .unwrap();
            for byte in b"progress" {
                stream.write_all(&[*byte]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });

        // Read timeout must stay well above the 50ms inter-byte gap so CI
        // scheduling jitter cannot look like a stalled download.
        let client = build_client(None, Duration::from_secs(1), Duration::from_secs(5));
        let body = client
            .get(format!("http://{address}"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(&body[..], b"progress");
        server.await.unwrap();
    }

    #[test]
    fn retry_policy_is_bounded_and_rejects_client_errors() {
        assert_eq!(
            retry_backoff(Duration::from_millis(100), 0),
            Duration::from_millis(100)
        );
        assert_eq!(
            retry_backoff(Duration::from_millis(100), 2),
            Duration::from_millis(400)
        );
        assert_eq!(
            retry_backoff(Duration::MAX, u32::MAX),
            Duration::MAX,
            "backoff arithmetic must saturate"
        );
        assert!(is_retryable_status(reqwest::StatusCode::BAD_GATEWAY));
        assert!(is_retryable_status(reqwest::StatusCode::REQUEST_TIMEOUT));
        assert!(is_retryable_status(reqwest::StatusCode::TOO_MANY_REQUESTS));
        assert!(!is_retryable_status(reqwest::StatusCode::NOT_FOUND));
        assert!(is_refused_http2_stream_message(
            "client error (SendRequest): http2 error: stream error received: refused stream before processing any application logic"
        ));
        assert!(is_refused_http2_stream_message(
            "http2 error: REFUSED_STREAM"
        ));
        assert!(!is_refused_http2_stream_message("connection reset by peer"));

        #[derive(Debug)]
        struct TestError {
            message: &'static str,
            inner: Option<Box<dyn std::error::Error + 'static>>,
        }
        impl std::fmt::Display for TestError {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(self.message)
            }
        }
        impl std::error::Error for TestError {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                self.inner.as_deref()
            }
        }

        let refused = TestError {
            message: "client error (SendRequest)",
            inner: Some(Box::new(TestError {
                message: "http2 error: REFUSED_STREAM",
                inner: None,
            })),
        };
        assert!(error_chain_has_refused_http2_stream(&refused));
        let reset = TestError {
            message: "connection reset by peer",
            inner: None,
        };
        assert!(!error_chain_has_refused_http2_stream(&reset));
    }

    #[tokio::test]
    async fn retryable_download_errors_cover_timeout_and_elapsed() {
        let download_timeout = anyhow::Error::new(DownloadTimeoutError);
        assert!(is_retryable_download_error(&download_timeout));

        let elapsed = tokio::time::timeout(Duration::ZERO, std::future::pending::<()>())
            .await
            .expect_err("zero timeout elapses");
        assert!(is_retryable_download_error(&anyhow::Error::new(elapsed)));
        assert!(!is_retryable_download_error(&anyhow::anyhow!(
            "non-retryable"
        )));
    }

    #[test]
    fn redirects_with_embedded_credentials_are_rejected() {
        let origin = Url::parse("https://example.com/start").unwrap();
        for target in [
            "https://user@example.com/pkg",
            "https://user:pass@example.com/pkg",
            "https://:pass@example.com/pkg",
        ] {
            let next = Url::parse(target).unwrap();
            assert_eq!(
                validate_redirect(std::slice::from_ref(&origin), &next),
                Err("refusing redirect with embedded credentials"),
                "{target}"
            );
        }
    }

    #[test]
    fn private_and_local_hosts_are_never_redirect_targets() {
        for host in [
            "https://127.0.0.1/steal",
            "https://10.1.2.3/steal",
            "https://192.168.0.10/steal",
            "https://172.16.5.5/steal",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]/steal",
            "https://[fe80::1]/steal",
            "https://[fc00::1]/steal",
            "https://[::ffff:10.0.0.1]/steal",
            "https://localhost/steal",
            "https://metadata.localhost/steal",
        ] {
            let next = Url::parse(host).unwrap();
            assert_eq!(
                validate_redirect(std::slice::from_ref(&next), &next),
                Err("refusing redirect to a private or local address"),
                "{host}"
            );
        }
    }

    #[tokio::test]
    async fn invalid_download_budgets_fail_before_lookup() {
        for (timeout, expected) in [
            (Duration::ZERO, "overall timeout"),
            (Duration::MAX, "timeout is too large"),
        ] {
            let error = fetch_public_download_with_timeout(
                "https://example.invalid/archive",
                "omg-test",
                Some(timeout),
            )
            .await
            .expect_err("invalid budget");
            assert!(error.to_string().contains(expected), "{error:#}");
        }
    }

    #[test]
    fn private_host_detection_matches_ip_literals_and_localhost_names() {
        for host in [
            "127.0.0.1",
            "10.0.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "224.0.0.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fc00::1",
            "ff02::1",
            "::ffff:192.168.1.1",
            "localhost",
            "foo.localhost",
            "localhost.",
            "foo.localhost.",
        ] {
            assert!(is_private_or_local_host(Some(host)), "{host}");
        }
        for host in [
            "example.com",
            "static.rust-lang.org",
            "8.8.8.8",
            "2606:4700::1111",
        ] {
            assert!(!is_private_or_local_host(Some(host)), "{host}");
        }
        assert!(is_private_or_local_host(None), "missing host fails closed");
    }

    #[test]
    fn download_urls_pin_https_on_routable_hosts() {
        assert!(validate_download_url("https://static.rust-lang.org/dist/x.tar.xz").is_ok());
        assert!(validate_download_url("https://user:password@example.com/archive").is_err());
        for url in [
            "http://static.rust-lang.org/dist/x.tar.xz",
            "http://192.168.1.5/evil.tar.xz",
            "https://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1/evil.tar.xz",
            "ftp://static.rust-lang.org/dist/x.tar.xz",
        ] {
            let error = validate_download_url(url).expect_err(url);
            let message = error.to_string();
            assert!(
                message.contains("HTTPS") || message.contains("private or local"),
                "{url}: {message}"
            );
        }
    }

    #[test]
    fn redirect_validation_rejects_downgrades_and_excessive_hops() {
        let https = Url::parse("https://example.com/start").unwrap();
        let next_http = Url::parse("http://example.com/plaintext").unwrap();
        let next_https = Url::parse("https://example.net/secure").unwrap();
        let initial_http = Url::parse("http://mirror.example/start").unwrap();

        assert_eq!(
            validate_redirect(std::slice::from_ref(&https), &next_http),
            Err("refusing HTTPS-to-HTTP redirect")
        );
        assert_eq!(validate_redirect(&[https], &next_https), Ok(()));
        assert_eq!(validate_redirect(&[initial_http], &next_http), Ok(()));

        let ten_previous = (0..10)
            .map(|index| Url::parse(&format!("https://example.com/{index}")).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(validate_redirect(&ten_previous, &next_https), Ok(()));

        let mut eleven_previous = ten_previous;
        eleven_previous.push(next_https.clone());
        assert_eq!(
            validate_redirect(&eleven_previous, &next_https),
            Err("too many redirects")
        );
    }

    #[test]
    fn redacted_urls_never_reflect_credentials_or_query_secrets() {
        let redacted = redact_url("https://user:password@example.com/file?token=secret#fragment");
        assert_eq!(redacted, "https://example.com/file");
        for secret in ["user", "password", "token", "secret", "fragment"] {
            assert!(!redacted.contains(secret));
        }
        assert_eq!(redact_url("not a URL with secret"), "<invalid URL>");
    }
}

/// Metadata is small control-plane input, never an unbounded artifact stream.
pub(crate) trait BoundedResponseExt {
    async fn bounded_json<T: serde::de::DeserializeOwned>(self) -> anyhow::Result<T>;
    async fn bounded_text(self) -> anyhow::Result<String>;
}

/// Retry a metadata GET at most three times under one forty-five-second budget.
/// Each attempt includes the bounded body read; permanent errors retain their
/// cause. Reuse the caller's client so trust and redirect policy stay intact.
pub(crate) async fn fetch_metadata_text(client: &Client, url: &str) -> anyhow::Result<String> {
    fetch_metadata_text_with_limits(
        client,
        url,
        Duration::from_secs(45),
        DEFAULT_METADATA_BODY_LIMIT,
    )
    .await
}

const DEFAULT_METADATA_BODY_LIMIT: usize = 16 * 1024 * 1024;
const DEFAULT_METADATA_BODY_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
struct MetadataBodyTimeoutError(Duration);

impl std::fmt::Display for MetadataBodyTimeoutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Metadata response exceeded {} second deadline",
            self.0.as_secs()
        )
    }
}

impl std::error::Error for MetadataBodyTimeoutError {}

#[cfg(any(feature = "pgp", test))]
pub(crate) async fn fetch_metadata_text_limited(
    client: &Client,
    url: &str,
    limit: usize,
) -> anyhow::Result<String> {
    fetch_metadata_text_with_limits(client, url, Duration::from_secs(30), limit).await
}

async fn fetch_metadata_text_with_limits(
    client: &Client,
    url: &str,
    total: Duration,
    limit: usize,
) -> anyhow::Result<String> {
    let deadline = tokio::time::Instant::now()
        .checked_add(total)
        .ok_or_else(|| anyhow::anyhow!("Metadata request timeout is too large"))?;
    tokio::time::timeout_at(deadline, async {
        for attempt in 0..3 {
            let result = async {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let response = client
                    .get(url)
                    .timeout(remaining)
                    .send()
                    .await
                    .map_err(reqwest::Error::without_url)?
                    .error_for_status()
                    .map_err(reqwest::Error::without_url)?;
                let body_remaining =
                    deadline.saturating_duration_since(tokio::time::Instant::now());
                Ok::<_, anyhow::Error>(String::from_utf8(
                    bounded_metadata_body_with_limit_and_timeout(response, limit, body_remaining)
                        .await?,
                )?)
            }
            .await;
            match result {
                Err(error)
                    if attempt < 2
                        && error.chain().any(|source| {
                            source.is::<MetadataBodyTimeoutError>()
                                || source
                                    .downcast_ref::<reqwest::Error>()
                                    .is_some_and(|cause| {
                                        is_retryable_error(cause)
                                            || cause.status().is_some_and(is_retryable_status)
                                    })
                        }) =>
                {
                    tokio::time::sleep(retry_backoff(Duration::from_millis(100), attempt)).await;
                }
                result => return result,
            }
        }
        unreachable!("last metadata attempt returns its result")
    })
    .await
    .map_err(|_| anyhow::anyhow!("Metadata request exceeded its total deadline"))?
}

pub(crate) async fn bounded_metadata_body(response: reqwest::Response) -> anyhow::Result<Vec<u8>> {
    bounded_metadata_body_with_limit(response, DEFAULT_METADATA_BODY_LIMIT).await
}

pub(crate) async fn bounded_metadata_body_with_limit(
    response: reqwest::Response,
    limit: usize,
) -> anyhow::Result<Vec<u8>> {
    bounded_metadata_body_with_limit_and_timeout(response, limit, DEFAULT_METADATA_BODY_TIMEOUT)
        .await
}

async fn bounded_metadata_body_with_limit_and_timeout(
    mut response: reqwest::Response,
    limit: usize,
    timeout: Duration,
) -> anyhow::Result<Vec<u8>> {
    let limit_error = if limit == DEFAULT_METADATA_BODY_LIMIT {
        "Metadata exceeds 16 MiB limit".to_owned()
    } else {
        format!("Metadata exceeds {limit}-byte limit")
    };
    tokio::time::timeout(timeout, async move {
        anyhow::ensure!(
            response
                .content_length()
                .is_none_or(|length| length <= limit as u64),
            "{limit_error}"
        );
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(reqwest::Error::without_url)?
        {
            anyhow::ensure!(chunk.len() <= limit - bytes.len(), "{limit_error}");
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    })
    .await
    .map_err(|_| anyhow::Error::new(MetadataBodyTimeoutError(timeout)))?
}

impl BoundedResponseExt for reqwest::Response {
    async fn bounded_json<T: serde::de::DeserializeOwned>(self) -> anyhow::Result<T> {
        Ok(serde_json::from_slice(&bounded_metadata_body(self).await?)?)
    }
    async fn bounded_text(self) -> anyhow::Result<String> {
        Ok(String::from_utf8(bounded_metadata_body(self).await?)?)
    }
}

#[cfg(test)]
mod metadata_limit_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct RetryFixture {
        url: String,
        task: Option<tokio::task::JoinHandle<anyhow::Result<Vec<String>>>>,
    }

    impl RetryFixture {
        async fn new(responses: Vec<Vec<u8>>, stall: bool) -> anyhow::Result<Self> {
            Self::new_with_body_delay(responses, stall, Duration::ZERO).await
        }

        async fn new_with_body_delay(
            responses: Vec<Vec<u8>>,
            stall: bool,
            body_delay: Duration,
        ) -> anyhow::Result<Self> {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let url = format!("http://{}/manifest", listener.local_addr()?);
            let task = tokio::spawn(async move {
                let mut requests = Vec::new();
                let response_count = responses.len();
                for (index, response) in responses.into_iter().enumerate() {
                    let (mut stream, _) = listener.accept().await?;
                    let mut headers = Vec::new();
                    while !headers.ends_with(b"\r\n\r\n") {
                        anyhow::ensure!(headers.len() < 8192, "fixture header bound");
                        headers.push(stream.read_u8().await?);
                    }
                    let request = String::from_utf8(headers)?;
                    let line = request.lines().next().unwrap().to_owned();
                    anyhow::ensure!(line == "GET /manifest HTTP/1.1", "unexpected request");
                    requests.push(request);
                    if response.is_empty() {
                        let closed = stream
                            .read_u8()
                            .await
                            .expect_err("timed-out client must close");
                        assert_eq!(closed.kind(), std::io::ErrorKind::UnexpectedEof);
                        continue;
                    }
                    let header_end = response
                        .windows(4)
                        .position(|bytes| bytes == b"\r\n\r\n")
                        .unwrap()
                        + 4;
                    stream.write_all(&response[..header_end]).await?;
                    tokio::time::sleep(body_delay).await;
                    stream.write_all(&response[header_end..]).await?;
                    if stall && index + 1 == response_count {
                        std::future::pending::<()>().await;
                    }
                    stream.shutdown().await?;
                }
                Ok(requests)
            });
            Ok(Self {
                url,
                task: Some(task),
            })
        }

        async fn finish(mut self) -> anyhow::Result<Vec<String>> {
            let task = self.task.as_mut().unwrap();
            let requests = tokio::time::timeout(Duration::from_secs(5), task).await???;
            self.task = None;
            Ok(requests)
        }
    }

    impl Drop for RetryFixture {
        fn drop(&mut self) {
            if let Some(task) = &self.task {
                task.abort();
            }
        }
    }

    fn metadata_client() -> Client {
        Client::builder().no_proxy().build().unwrap()
    }

    #[test]
    #[expect(unsafe_code)] // Process-wide environment is changed only in the isolated child.
    fn fresh_public_download_revalidates_every_redirect_without_changing_ordinary_requests()
    -> anyhow::Result<()> {
        const NAME: &str = "core::http::metadata_limit_tests::fresh_public_download_revalidates_every_redirect_without_changing_ordinary_requests";
        if crate::core::testing::run_isolated_test(NAME) {
            return Ok(());
        }
        // SAFETY: this is a fresh single-test child with no concurrent environment users.
        unsafe {
            std::env::set_var("OMG_TEST_MODE", "1");
        }
        tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
            let redirect = b"HTTP/1.1 302 Found\r\nLocation: /manifest\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
            let success = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec();
            let fixture = RetryFixture::new(vec![redirect.clone(), success.clone(), redirect, success], false).await?;
            let fresh = fetch_public_download_fresh(&fixture.url, "omg-runtime-security-fixture", Some(Duration::from_secs(5))).await?;
            assert_eq!(fresh.text().await?, "ok");
            let ordinary = fetch_public_download_with_timeout(&fixture.url, "omg-runtime-security-fixture", Some(Duration::from_secs(5))).await?;
            assert_eq!(ordinary.text().await?, "ok");
            let requests = fixture.finish().await?;
            assert_eq!(requests.len(), 4, "both requests must follow the real redirect");
            for (index, request) in requests.iter().enumerate() {
                let headers = request.to_ascii_lowercase();
                assert!(headers.lines().any(|line| line == "user-agent: omg-runtime-security-fixture"));
                assert_eq!(headers.lines().filter(|line| line.starts_with("cache-control:")).collect::<Vec<_>>(), if index < 2 { vec!["cache-control: no-cache"] } else { Vec::new() }, "request {index} must preserve its cache policy across redirects");
            }
            let success = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec();
            let retry = RetryFixture::new(vec![Vec::new(), success], false).await?;
            let timeout = Some(Duration::from_millis(250));
            let fresh = fetch_public_download_fresh(&retry.url, "omg-runtime-security-fixture", timeout).await?;
            assert_eq!(fresh.text().await?, "ok");
            let requests = retry.finish().await?;
            assert_eq!(requests.len(), 2, "fresh advisory reads recover from one silent timeout");
            assert!(requests.iter().all(|request| request.to_ascii_lowercase().contains("cache-control: no-cache\r\n")));
            let exhausted = RetryFixture::new(vec![Vec::new(), Vec::new()], false).await?;
            let error = fetch_public_download_fresh(&exhausted.url, "omg-runtime-security-fixture", timeout)
                .await.expect_err("a second timeout must remain an error");
            assert!(error.is::<DownloadTimeoutError>() || error.downcast_ref::<reqwest::Error>().is_some_and(reqwest::Error::is_timeout));
            assert_eq!(exhausted.finish().await?.len(), 2);
            Ok(())
        })
    }

    #[test]
    fn fresh_public_download_retries_transient_503_once() -> anyhow::Result<()> {
        const NAME: &str =
            "core::http::metadata_limit_tests::fresh_public_download_retries_transient_503_once";
        if crate::core::testing::run_isolated_test(NAME) {
            return Ok(());
        }
        // SAFETY: this is a fresh single-test child with no concurrent environment users.
        #[expect(unsafe_code, reason = "isolated single-test child process")]
        unsafe {
            std::env::set_var("OMG_TEST_MODE", "1");
        }
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let success =
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec();
                let unavailable =
                    b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_vec();
                let recovered_503 =
                    RetryFixture::new(vec![unavailable.clone(), success], false).await?;
                let fresh = fetch_public_download_fresh(
                    &recovered_503.url,
                    "omg-runtime-security-fixture",
                    Some(Duration::from_secs(5)),
                )
                .await?;
                assert_eq!(fresh.text().await?, "ok");
                assert_eq!(
                    recovered_503.finish().await?.len(),
                    2,
                    "fresh advisory reads recover from one transient 503"
                );

                let persistent_503 =
                    RetryFixture::new(vec![unavailable.clone(), unavailable], false).await?;
                let response = fetch_public_download_fresh(
                    &persistent_503.url,
                    "omg-runtime-security-fixture",
                    Some(Duration::from_secs(5)),
                )
                .await?;
                assert_eq!(response.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
                assert_eq!(persistent_503.finish().await?.len(), 2);
                Ok(())
            })
    }

    #[tokio::test]
    async fn metadata_retry_retries_truncated_body_and_limits_attempts() -> anyhow::Result<()> {
        let truncated =
            b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\nx".to_vec();
        let healthy =
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec();
        let fixture = RetryFixture::new(vec![truncated, healthy], false).await?;
        assert_eq!(
            fetch_metadata_text(&metadata_client(), &fixture.url).await?,
            "ok"
        );
        assert_eq!(fixture.finish().await?.len(), 2);

        let unavailable =
            b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        let fixture = RetryFixture::new(vec![unavailable; 3], false).await?;
        let error = fetch_metadata_text(&metadata_client(), &fixture.url)
            .await
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<reqwest::Error>().unwrap().status(),
            Some(reqwest::StatusCode::SERVICE_UNAVAILABLE)
        );
        assert_eq!(fixture.finish().await?.len(), 3);
        Ok(())
    }

    #[tokio::test]
    async fn metadata_retry_refuses_permanent_status_size_and_encoding() -> anyhow::Result<()> {
        for response in [
            b"HTTP/1.1 404 Missing\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 16777217\r\nConnection: close\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n\xff".to_vec(),
        ] {
            let fixture = RetryFixture::new(vec![response], false).await?;
            let error = fetch_metadata_text(&metadata_client(), &fixture.url)
                .await
                .unwrap_err();
            assert!(
                !error.to_string().contains("connect"),
                "terminal error must retain its cause: {error}"
            );
            assert_eq!(fixture.finish().await?.len(), 1);
        }
        Ok(())
    }

    #[tokio::test]
    async fn metadata_retry_total_deadline_includes_body_and_backoff() -> anyhow::Result<()> {
        let fixture = RetryFixture::new(
            vec![
                b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_vec(),
                b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\nx".to_vec(),
            ],
            true,
        )
        .await?;
        let start = tokio::time::Instant::now();
        let error = fetch_metadata_text_with_limits(
            &metadata_client(),
            &fixture.url,
            Duration::from_millis(250),
            DEFAULT_METADATA_BODY_LIMIT,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("total deadline"), "got: {error}");
        assert!(start.elapsed() >= Duration::from_millis(250));
        assert!(start.elapsed() < Duration::from_secs(2));
        drop(fixture);
        Ok(())
    }

    #[tokio::test]
    async fn metadata_retry_preserves_slow_healthy_body_budget() -> anyhow::Result<()> {
        let budget = Duration::from_millis(600);
        let fixture = RetryFixture::new_with_body_delay(
            vec![b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()],
            false,
            Duration::from_millis(250),
        )
        .await?;
        let start = tokio::time::Instant::now();
        assert_eq!(
            fetch_metadata_text_with_limits(
                &metadata_client(),
                &fixture.url,
                budget,
                DEFAULT_METADATA_BODY_LIMIT,
            )
            .await?,
            "ok"
        );
        assert!(start.elapsed() > budget / 3);
        assert!(start.elapsed() < budget);
        assert_eq!(fixture.finish().await?.len(), 1);
        Ok(())
    }

    async fn response(bytes: Vec<u8>) -> reqwest::Response {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 2048];
            let _ = stream.read(&mut request).await.unwrap();
            // The client may correctly reject before the entire body is sent.
            let _result = stream.write_all(&bytes).await;
        });
        reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(format!("http://{address}"))
            .send()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn bounded_metadata_checks_declared_and_streamed_lengths() {
        let valid = response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec()).await;
        assert_eq!(
            valid.bounded_json::<serde_json::Value>().await.unwrap(),
            serde_json::json!({})
        );
        let oversized =
            response(b"HTTP/1.1 200 OK\r\nContent-Length: 16777217\r\n\r\n".to_vec()).await;
        assert!(
            oversized
                .bounded_text()
                .await
                .unwrap_err()
                .to_string()
                .contains("16 MiB")
        );
        let mut streamed = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        streamed.extend(std::iter::repeat_n(b'x', 16 * 1024 * 1024 + 1));
        assert!(
            response(streamed)
                .await
                .bounded_text()
                .await
                .unwrap_err()
                .to_string()
                .contains("16 MiB")
        );
    }

    #[tokio::test]
    async fn metadata_supports_smaller_signed_manifest_bounds_without_retries() -> anyhow::Result<()>
    {
        for header in ["Content-Length: 9\r\n", ""] {
            let fixture = RetryFixture::new_with_body_delay(
                vec![
                    format!("HTTP/1.1 200 OK\r\n{header}Connection: close\r\n\r\n123456789")
                        .into_bytes(),
                ],
                false,
                Duration::ZERO,
            )
            .await?;
            let result = fetch_metadata_text_limited(&metadata_client(), &fixture.url, 4).await;
            assert!(
                result.is_err(),
                "a smaller signed-input cap must reject the body"
            );
            assert_eq!(
                fixture.finish().await?.len(),
                1,
                "an excessive body is not retryable"
            );
        }
        let fixture = RetryFixture::new_with_body_delay(
            vec![
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\n123456789"
                    .to_vec(),
            ],
            false,
            Duration::ZERO,
        )
        .await?;
        assert_eq!(
            fetch_metadata_text_limited(&metadata_client(), &fixture.url, 9).await?,
            "123456789"
        );
        assert_eq!(fixture.finish().await?.len(), 1);
        Ok(())
    }

    #[test]
    fn unspecified_ipv6_must_not_be_a_public_host_or_redirect() {
        assert!(is_private_or_local_host(Some("::")));
        for mapped in [
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.1.1",
            "::ffff:0.0.0.0",
        ] {
            assert!(
                is_private_or_local_host(Some(mapped)),
                "{mapped}: mapped local address must refuse"
            );
        }
        assert!(is_private_or_local_host(Some("[::]")));
        let target = Url::parse("https://[::]/private").unwrap();
        assert_eq!(
            validate_redirect(&[], &target),
            Err("refusing redirect to a private or local address")
        );
    }

    #[test]
    #[expect(unsafe_code)] // Process-wide environment is changed only in the isolated child.
    fn loopback_download_exception_requires_explicit_test_mode() {
        if crate::core::testing::run_isolated_test(
            "core::http::metadata_limit_tests::loopback_download_exception_requires_explicit_test_mode",
        ) {
            return;
        }
        // SAFETY: this is a fresh single-test child with no concurrent environment users.
        unsafe {
            std::env::set_var("OMG_TEST_MODE", "0");
        }
        for url in [
            "http://127.0.0.1/archive",
            "http://localhost/archive",
            "http://[::1]/archive",
        ] {
            assert!(
                validate_download_url(url).is_err(),
                "{url}: mode0 must refuse"
            );
        }
        // SAFETY: the same isolated single-test child remains the sole environment user.
        unsafe {
            std::env::set_var("OMG_TEST_MODE", "1");
        }
        for url in [
            "http://127.0.0.1/archive",
            "http://localhost/archive",
            "http://[::1]/archive",
        ] {
            assert!(
                validate_download_url(url).is_ok(),
                "{url}: mode1 fixture must work"
            );
        }
        for url in [
            "ftp://localhost/archive",
            "http://user:password@localhost/archive",
            "http://8.8.8.8/archive",
            "https://127.0.0.1/archive",
        ] {
            assert!(
                validate_download_url(url).is_err(),
                "{url}: exception must stay confined"
            );
        }
    }

    #[test]
    fn invalid_request_builders_are_not_retryable_transport_failures() {
        let error = shared_client()
            .get("://invalid")
            .build()
            .expect_err("invalid URL must refuse");
        assert!(error.is_builder());
        assert!(!is_retryable_error(&error), "builder errors must not retry");
    }

    async fn assert_private_redirect_is_refused(client: &Client) {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_address = origin.local_addr().unwrap();
        let destination_address = destination.local_addr().unwrap();
        let contacted = Arc::new(AtomicBool::new(false));
        let observed = contacted.clone();
        let destination_task = tokio::spawn(async move {
            let (mut stream, _) = destination.accept().await.unwrap();
            observed.store(true, Ordering::SeqCst);
            let mut request = [0; 4096];
            let mut received = 0;
            loop {
                assert!(
                    received < request.len(),
                    "fixture request header exceeds its bound"
                );
                let count = stream.read(&mut request[received..]).await.unwrap();
                assert!(
                    count > 0,
                    "fixture peer closed before sending a request header"
                );
                received += count;
                if request[..received]
                    .windows(4)
                    .any(|part| part == b"\r\n\r\n")
                {
                    break;
                }
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });
        let origin_task = tokio::spawn(async move {
            let (mut stream, _) = origin.accept().await.unwrap();
            let mut request = [0; 4096];
            let mut received = 0;
            loop {
                assert!(
                    received < request.len(),
                    "fixture request header exceeds its bound"
                );
                let count = stream.read(&mut request[received..]).await.unwrap();
                assert!(
                    count > 0,
                    "fixture peer closed before sending a request header"
                );
                received += count;
                if request[..received]
                    .windows(4)
                    .any(|part| part == b"\r\n\r\n")
                {
                    break;
                }
            }
            let redirect = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{destination_address}/private\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(redirect.as_bytes()).await.unwrap();
        });
        let response = tokio::time::timeout(
            Duration::from_secs(5),
            client
                .get(format!("http://{origin_address}/redirect"))
                .send(),
        )
        .await;
        origin_task.abort();
        destination_task.abort();
        let _ = origin_task.await;
        let _ = destination_task.await;
        assert!(
            matches!(&response, Ok(Err(error)) if error.is_redirect()),
            "private redirect must be refused: {response:?}"
        );
        assert!(
            !contacted.load(Ordering::SeqCst),
            "private target must receive no connection"
        );
    }

    #[tokio::test]
    async fn actual_shared_client_refuses_a_redirect_to_a_private_listener() {
        assert_private_redirect_is_refused(shared_client()).await;
    }

    #[tokio::test]
    async fn actual_download_client_refuses_a_redirect_to_a_private_listener() {
        assert_private_redirect_is_refused(download_client()).await;
    }

    #[tokio::test]
    async fn actual_advisory_client_does_not_follow_redirects() -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let destination = std::net::TcpListener::bind("127.0.0.1:0")?;
        destination.set_nonblocking(true)?;
        let origin_addr = origin.local_addr()?;
        let destination_addr = destination.local_addr()?;
        let origin_task = tokio::spawn(async move {
            let (mut stream, _) = origin.accept().await.expect("accept origin");
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request).await;
            let redirect = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{destination_addr}/private\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(redirect.as_bytes()).await;
        });

        let response = tokio::time::timeout(
            Duration::from_secs(5),
            advisory_client()
                .get(format!("http://{origin_addr}/advisory"))
                .send(),
        )
        .await??;
        origin_task.await?;

        assert_eq!(response.status(), reqwest::StatusCode::FOUND);
        assert_eq!(
            destination
                .accept()
                .expect_err("advisory_client must not follow redirects")
                .kind(),
            std::io::ErrorKind::WouldBlock
        );
        Ok(())
    }

    #[test]
    #[expect(unsafe_code)] // Process-wide environment is changed only in the isolated child.
    fn fetch_public_download_with_timeout_enforces_overall_deadline_across_redirects()
    -> anyhow::Result<()> {
        const NAME: &str = "core::http::metadata_limit_tests::fetch_public_download_with_timeout_enforces_overall_deadline_across_redirects";
        if crate::core::testing::run_isolated_test(NAME) {
            return Ok(());
        }
        // SAFETY: isolated single-test child process with no concurrent env readers.
        unsafe {
            std::env::set_var("OMG_TEST_MODE", "1");
        }
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                use tokio::net::TcpListener;

                let listener = TcpListener::bind("127.0.0.1:0").await?;
                let address = listener.local_addr()?;
                let (done_tx, mut done_rx) = tokio::sync::oneshot::channel::<()>();
                let server = tokio::spawn(async move {
                    let mut hop = 0_u32;
                    loop {
                        let mut stream = tokio::select! {
                            _ = &mut done_rx => break,
                            accepted = listener.accept() => accepted.expect("accept hop").0,
                        };
                        let mut buf = [0_u8; 1024];
                        let _ = stream.read(&mut buf).await;
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        hop += 1;
                        let body = format!(
                            "HTTP/1.1 302 Found\r\nLocation: http://{address}/hop-{hop}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(body.as_bytes()).await;
                    }
                });

                let started = tokio::time::Instant::now();
                let result = fetch_public_download_with_timeout(
                    &format!("http://{address}/hop-0"),
                    "omg-redirect-deadline-test",
                    Some(Duration::from_millis(200)),
                )
                .await;
                let elapsed = started.elapsed();
                let _ = done_tx.send(());
                let _ = server.await;

                let error = result
                    .expect_err("slow redirect chain must fail once overall deadline expires");
                let is_deadline_error = error
                    .to_string()
                    .contains("overall timeout across redirects")
                    || error.chain().any(|cause| {
                        cause
                            .downcast_ref::<reqwest::Error>()
                            .is_some_and(reqwest::Error::is_timeout)
                    });
                assert!(is_deadline_error, "unexpected error: {error:#}");
                assert!(
                    elapsed < Duration::from_millis(450),
                    "overall deadline should not reset per hop (elapsed={elapsed:?})"
                );
                Ok(())
            })
    }

    #[tokio::test]
    async fn metadata_errors_strip_raw_url_secrets_and_localhost_check_is_case_insensitive()
    -> anyhow::Result<()> {
        assert!(is_localhost_name("LOCALHOST"));
        assert!(is_localhost_name("sub.LOCALHOST"));
        assert!(is_localhost_name(".localhost"));
        assert!(!is_localhost_name("notlocalhost"));
        assert!(!is_localhost_name("a.b"));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0_u8; 1024];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        });

        let secret_url = format!("http://{address}/manifest?token=super-secret-value");
        let error = fetch_metadata_text(&metadata_client(), &secret_url)
            .await
            .expect_err("404 must fail");
        let rendered = format!("{error:#}");
        assert!(
            !rendered.contains("super-secret-value"),
            "error must not leak URL query secrets: {rendered}"
        );
        server.await?;
        Ok(())
    }

    #[test]
    fn metadata_body_timeout_error_formats_seconds() {
        let error = MetadataBodyTimeoutError(Duration::from_secs(30));
        assert_eq!(
            error.to_string(),
            "Metadata response exceeded 30 second deadline"
        );
    }

    #[serial_test::serial]
    #[test]
    fn fetch_public_download_fresh_retries_with_and_without_total_timeout() -> anyhow::Result<()> {
        temp_env::with_var("OMG_TEST_MODE", Some("1"), || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(async {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    use tokio::net::TcpListener;

                    let listener = TcpListener::bind("127.0.0.1:0").await?;
                    let address = listener.local_addr()?;
                    let server = tokio::spawn(async move {
                        for attempt in 0..4_u8 {
                            let (mut stream, _) = listener.accept().await.expect("accept request");
                            let mut buf = [0_u8; 1024];
                            let _ = stream.read(&mut buf).await;
                            let response = if attempt % 2 == 0 {
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .as_slice()
                            } else {
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                                    .as_slice()
                            };
                            let _ = stream.write_all(response).await;
                        }
                    });

                    let url = format!("http://{address}/archive.tar.gz");
                    let with_timeout = fetch_public_download_fresh(
                        &url,
                        "omg-fresh-retry-test",
                        Some(Duration::from_secs(5)),
                    )
                    .await
                    .expect("fresh download with timeout");
                    assert_eq!(with_timeout.status(), reqwest::StatusCode::OK);
                    assert_eq!(with_timeout.text().await.expect("body"), "ok");

                    let without_timeout =
                        fetch_public_download_fresh(&url, "omg-fresh-retry-test", None)
                            .await
                            .expect("fresh download without timeout");
                    assert_eq!(without_timeout.status(), reqwest::StatusCode::OK);
                    assert_eq!(without_timeout.text().await.expect("body"), "ok");

                    server.await.expect("server task");
                    Ok(())
                })
        })
    }
}

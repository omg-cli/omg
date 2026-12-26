use super::*;
#[cfg(feature = "arch")]
use anyhow::Context;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Duration;

#[test]
fn unknown_runtime_support_counts_as_a_nonfatal_warning() -> Result<()> {
    let (issues, warnings) =
        check_eol_runtimes(|runtime| (runtime == "node").then(|| "99.1.0".to_owned()))?;
    assert_eq!((issues, warnings), (0, 1));
    finish_doctor(issues, warnings)
}

#[cfg(target_os = "linux")]
#[test]
fn capability_probe_distinguishes_absent_attribute_from_missing_file() {
    let file = tempfile::NamedTempFile::new().expect("temporary executable");
    assert!(!file_has_capability_xattr(file.path()).expect("file without capabilities"));
    assert!(file_has_capability_xattr(&file.path().with_extension("missing")).is_err());
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires an explicitly provisioned native root fixture with CAP_SETFCAP"]
fn native_capability_probe_recognizes_an_empty_capability_attribute() {
    assert!(crate::core::is_root());
    assert_eq!(
        std::env::var("OMG_ARCH_INSTALL_FIXTURE").as_deref(),
        Ok("isolated-container")
    );
    let file = tempfile::NamedTempFile::new().expect("owned inert capability fixture");
    assert!(!file_has_capability_xattr(file.path()).expect("no initial capability attribute"));
    let mut empty_v2 = [0_u8; 20];
    empty_v2[..4].copy_from_slice(&0x0200_0000_u32.to_le_bytes());
    rustix::fs::setxattr(
        file.path(),
        "security.capability",
        &empty_v2,
        rustix::fs::XattrFlags::empty(),
    )
    .expect("set a real empty Linux capability attribute on the owned inert file");
    assert!(file_has_capability_xattr(file.path()).expect("empty attribute remains present"));
    rustix::fs::removexattr(file.path(), "security.capability")
        .expect("remove only the owned fixture attribute");
    assert!(!file_has_capability_xattr(file.path()).expect("removed capability attribute"));
}

#[test]
fn doctor_network_targets_match_selected_backend() {
    let (mac_endpoints, mac_dns) = network_targets(Distro::MacOS);
    let mac_pairs: Vec<_> = mac_endpoints.iter().map(|e| (e.name, e.url)).collect();
    assert_eq!(
        mac_pairs,
        [
            (
                "Homebrew formula API",
                "https://formulae.brew.sh/api/formula.json"
            ),
            (
                "Homebrew cask API",
                "https://formulae.brew.sh/api/cask.json"
            ),
            ("GitHub", "https://github.com"),
        ]
    );
    #[cfg(any(feature = "macos", target_os = "macos"))]
    {
        use crate::package_managers::homebrew::HomebrewIndexKind;
        assert_eq!(
            mac_endpoints[0].probe,
            MirrorProbeKind::HomebrewIndex(HomebrewIndexKind::Formula)
        );
        assert_eq!(
            mac_endpoints[1].probe,
            MirrorProbeKind::HomebrewIndex(HomebrewIndexKind::Cask)
        );
    }
    #[cfg(not(any(feature = "macos", target_os = "macos")))]
    {
        assert_eq!(mac_endpoints[0].probe, MirrorProbeKind::Reachability);
        assert_eq!(mac_endpoints[1].probe, MirrorProbeKind::Reachability);
    }
    assert_eq!(mac_endpoints[2].probe, MirrorProbeKind::Reachability);
    assert_eq!(mac_dns, ["formulae.brew.sh", "github.com"]);
    assert_eq!(network_targets(Distro::Arch).0, ARCH_MIRROR_ENDPOINTS);
    assert_eq!(network_targets(Distro::Fedora).0, GENERIC_MIRROR_ENDPOINTS);
}

#[test]
fn dns_lookup_without_addresses_is_an_issue() {
    let empty = count_usable_dns_addresses(std::iter::empty::<std::net::SocketAddr>());
    assert_eq!(
        empty
            .expect_err("an empty successful lookup must fail")
            .kind(),
        std::io::ErrorKind::AddrNotAvailable
    );
    let one = std::net::SocketAddr::from(([127, 0, 0, 1], 443));
    assert_eq!(count_usable_dns_addresses(std::iter::once(one)).unwrap(), 1);
}

#[cfg(all(unix, any(feature = "macos", target_os = "macos")))]
fn fake_brew(prefix: &std::path::Path, script: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let bin = prefix.join("bin");
    std::fs::create_dir_all(&bin).expect("fake brew bin");
    let brew = bin.join("brew");
    std::fs::write(&brew, script).expect("fake brew executable");
    std::fs::set_permissions(&brew, std::fs::Permissions::from_mode(0o755))
        .expect("executable mode");
    brew
}

#[cfg(all(unix, any(feature = "macos", target_os = "macos")))]
#[tokio::test]
async fn homebrew_doctor_requires_real_matching_backend_paths() {
    let root = tempfile::tempdir().expect("temporary prefix");
    let cellar = root.path().join("Cellar");
    let caskroom = root.path().join("Caskroom");
    let expected = || {
        [
            ("--prefix", root.path()),
            ("--cellar", cellar.as_path()),
            ("--caskroom", caskroom.as_path()),
        ]
    };
    let brew = root.path().join("bin/brew");
    assert_eq!(check_homebrew_paths(&brew, expected()).await, 1);

    let valid = "#!/bin/sh\nprefix=${0%/bin/brew}\ncase \"$1\" in\n  --prefix) printf '%s\\n' \"$prefix\";;\n  --cellar) printf '%s/Cellar\\n' \"$prefix\";;\n  --caskroom) printf '%s/Caskroom\\n' \"$prefix\";;\n  *) exit 64;;\nesac\n";
    let brew = fake_brew(root.path(), valid);
    assert_eq!(check_homebrew_paths(&brew, expected()).await, 0);

    std::fs::write(&cellar, b"not a directory").expect("bad inventory path");
    assert_eq!(check_homebrew_paths(&brew, expected()).await, 1);
    std::fs::remove_file(&cellar).expect("remove bad inventory path");

    let mismatch = valid.replace("'%s/Caskroom\\n' \"$prefix\"", "'/other/Caskroom\\n'");
    fake_brew(root.path(), &mismatch);
    let count = check_homebrew_paths(&brew, expected()).await;
    assert_eq!(count, 1, "mismatched cask inventory must be an issue");
    assert!(finish_doctor(count, 0).is_err());

    let failed = valid.replace(
        "--cellar) printf '%s/Cellar\\n' \"$prefix\";;",
        "--cellar) printf 'broken' >&2; exit 23;;",
    );
    fake_brew(root.path(), &failed);
    assert_eq!(check_homebrew_paths(&brew, expected()).await, 1);
}

#[cfg(all(unix, any(feature = "macos", target_os = "macos")))]
#[tokio::test]
async fn homebrew_doctor_matches_backend_selected_repository_cellar() {
    let root = tempfile::tempdir().expect("temporary prefix");
    let prefix = root.path();
    let prefix_cellar = prefix.join("Cellar");
    let repository_cellar = prefix.join("Homebrew/Cellar");
    let caskroom = prefix.join("Caskroom");
    let script = "#!/bin/sh\nprefix=${0%/bin/brew}\ncase \"$1\" in\n  --prefix) printf '%s\\n' \"$prefix\";;\n  --cellar) printf '%s/Homebrew/Cellar\\n' \"$prefix\";;\n  --caskroom) printf '%s/Caskroom\\n' \"$prefix\";;\n  *) exit 64;;\nesac\n";
    let brew = fake_brew(prefix, script);
    std::fs::create_dir_all(repository_cellar.join("wget/1.0"))
        .expect("repository inventory contains a package");
    assert_eq!(
        check_homebrew_paths(
            &brew,
            [
                ("--prefix", prefix),
                ("--cellar", repository_cellar.as_path()),
                ("--caskroom", caskroom.as_path()),
            ],
        )
        .await,
        0,
        "Doctor must validate the repository inventory selected by the backend"
    );

    std::fs::create_dir_all(prefix_cellar.join("curl/2.0"))
        .expect("prefix inventory contains a package");
    assert_eq!(
        check_homebrew_paths(
            &brew,
            [
                ("--prefix", prefix),
                ("--cellar", repository_cellar.as_path()),
                ("--caskroom", caskroom.as_path()),
            ],
        )
        .await,
        0,
        "a prefix Cellar must not override Homebrew's repository Cellar"
    );
    assert_eq!(
        check_homebrew_paths(
            &brew,
            [
                ("--prefix", prefix),
                ("--cellar", prefix_cellar.as_path()),
                ("--caskroom", caskroom.as_path()),
            ],
        )
        .await,
        1,
        "Doctor must reject a different Cellar from the selected backend"
    );
}

#[cfg(all(unix, any(feature = "macos", target_os = "macos")))]
#[tokio::test]
async fn homebrew_doctor_bounds_hung_probe_and_rejects_bad_output() {
    let root = tempfile::tempdir().expect("temporary prefix");
    let brew = fake_brew(
        root.path(),
        "#!/bin/sh\nsleep 1\nprintf '/opt/homebrew\\n'\n",
    );
    let timeout = query_homebrew_path(&brew, "--prefix", Duration::from_millis(20)).await;
    assert!(
        timeout
            .expect_err("hung brew must fail")
            .to_string()
            .contains("timed out")
    );

    fake_brew(
        root.path(),
        "#!/bin/sh\nprintf '/opt/homebrew\\n/other\\n'\n",
    );
    assert!(
        query_homebrew_path(&brew, "--prefix", Duration::from_secs(1))
            .await
            .is_err()
    );
}

async fn serve_probe_response(
    response: &[u8],
    delay: Duration,
) -> (String, tokio::task::JoinHandle<()>) {
    let response = response.to_vec();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("local probe listener");
    let url = format!(
        "http://{}",
        listener.local_addr().expect("listener address")
    );
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("probe connection");
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        while !request.ends_with(b"\r\n\r\n") {
            let count = socket.read(&mut chunk).await.expect("probe request read");
            assert!(count > 0, "probe request ended before headers");
            request.extend_from_slice(&chunk[..count]);
            assert!(request.len() <= 8192, "probe request headers too large");
        }
        tokio::time::sleep(delay).await;
        if delay.is_zero() {
            socket
                .write_all(&response)
                .await
                .expect("probe response write");
        } else {
            // The timeout test intentionally drops the client request.
            let _ = socket.write_all(&response).await;
        }
    });
    (url, server)
}

async fn finish_probe_server(mut server: tokio::task::JoinHandle<()>) {
    if let Ok(result) = tokio::time::timeout(Duration::from_secs(2), &mut server).await {
        result.expect("local probe server");
    } else {
        server.abort();
        panic!("local probe server did not finish");
    }
}

#[cfg(any(feature = "macos", target_os = "macos"))]
#[tokio::test]
async fn homebrew_api_probe_requires_bounded_typed_plausible_catalogs() {
    use crate::package_managers::homebrew::HomebrewIndexKind;

    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("local Homebrew API client");
    const FORMULA: &[u8] = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n[{\"name\":\"wget\",\"versions\":{\"stable\":\"1.0\"}}]";
    const CASK: &[u8] = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n[{\"token\":\"firefox\",\"desc\":null,\"version\":\"1.0\"}]";
    const HTML: &[u8] = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n<html>proxy login</html>";
    const TRUNCATED: &[u8] = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n[{\"name\":\"wget\"";
    const EMPTY: &[u8] = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n[]";
    const EXCESS_LENGTH: &[u8] =
        b"HTTP/1.1 200 OK\r\nContent-Length: 2048\r\nConnection: close\r\n\r\n";
    for (kind, count) in [
        (HomebrewIndexKind::Formula, 4_000),
        (HomebrewIndexKind::Cask, 2_000),
    ] {
        let entries: Vec<_> = (0..count)
            .map(|index| match kind {
                HomebrewIndexKind::Formula => serde_json::json!({
                    "name": format!("formula-{index}"),
                    "versions": {"stable": "1.0"}
                }),
                HomebrewIndexKind::Cask => serde_json::json!({
                    "token": format!("cask-{index}"),
                    "version": "1.0"
                }),
            })
            .collect();
        let mut wire = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        wire.extend(serde_json::to_vec(&entries).expect("valid catalog fixture"));
        let (url, server) = serve_probe_response(&wire, Duration::ZERO).await;
        let response = client.get(&url).send().await.expect("local API response");
        assert!(
            validate_homebrew_api_response(response, kind, 2_000_000)
                .await
                .is_ok(),
            "full-sized typed catalog must pass"
        );
        finish_probe_server(server).await;
    }
    for (wire, kind, limit, should_pass) in [
        (FORMULA, HomebrewIndexKind::Formula, 1024, false),
        (CASK, HomebrewIndexKind::Cask, 1024, false),
        (FORMULA, HomebrewIndexKind::Cask, 1024, false),
        (CASK, HomebrewIndexKind::Formula, 1024, false),
        (HTML, HomebrewIndexKind::Formula, 1024, false),
        (TRUNCATED, HomebrewIndexKind::Formula, 1024, false),
        (EMPTY, HomebrewIndexKind::Cask, 1024, false),
        (FORMULA, HomebrewIndexKind::Formula, 32, false),
        (EXCESS_LENGTH, HomebrewIndexKind::Formula, 1024, false),
    ] {
        let (url, server) = serve_probe_response(wire, Duration::ZERO).await;
        let response = client.get(&url).send().await.expect("local API response");
        let result = validate_homebrew_api_response(response, kind, limit).await;
        assert_eq!(result.is_ok(), should_pass, "fixture {wire:?}: {result:?}");
        finish_probe_server(server).await;
    }
}

#[tokio::test]
async fn mirror_check_counts_transport_errors_with_local_http() {
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("local mirror client");
    let (url, server) = serve_probe_response(b"not an HTTP response\r\n\r\n", Duration::ZERO).await;
    assert_eq!(
        check_mirror(
            &client,
            "local malformed mirror",
            &url,
            MirrorProbeKind::Reachability,
            Duration::from_secs(2)
        )
        .await,
        1,
        "a completed transport error must count as one Doctor issue"
    );
    finish_probe_server(server).await;
}

#[tokio::test]
async fn mirror_check_counts_status_failures_without_rejecting_success() {
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("local mirror client");
    for (wire, issues) in [
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice(),
            0,
        ),
        (
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .as_slice(),
            1,
        ),
    ] {
        let (url, server) = serve_probe_response(wire, Duration::ZERO).await;
        assert_eq!(
            check_mirror(
                &client,
                "local mirror",
                &url,
                MirrorProbeKind::Reachability,
                Duration::from_secs(2)
            )
            .await,
            issues
        );
        finish_probe_server(server).await;
    }
}

#[tokio::test(start_paused = true)]
async fn mirror_check_counts_outer_deadline_after_request_delivery() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("local stalled mirror listener");
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (delivered, delivery) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    // Socket readiness can arrive while the Tokio executor is idle.
    let (ready, readiness) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        readiness.await.expect("external socket readiness");
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut chunk = [0_u8; 1024];
        while !request.ends_with(b"\r\n\r\n") {
            let count = socket.read(&mut chunk).await.unwrap();
            assert!(count > 0, "mirror request ended before headers");
            request.extend_from_slice(&chunk[..count]);
            assert!(request.len() <= 8192);
        }
        delivered.send(()).unwrap();
        released.await.unwrap();
    });
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .build()
        .expect("local stalled mirror client");
    let deadline = Duration::from_secs(5);
    // A blocking task inhibits paused-time auto-advance while the real
    // socket is becoming ready. Dropping the sender also releases it if
    // an assertion fails, so runtime shutdown cannot wait forever.
    let (keep_clock_paused, clock_paused) = tokio::sync::oneshot::channel::<()>();
    let clock_guard = tokio::task::spawn_blocking(move || {
        let _ = clock_paused.blocking_recv();
    });
    let started_at = tokio::time::Instant::now();
    let readiness_thread = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        let _ = ready.send(());
    });
    let check = check_mirror(
        &client,
        "local stalled mirror",
        &url,
        MirrorProbeKind::Reachability,
        deadline,
    );
    tokio::pin!(check);
    tokio::select! {
        arrived = delivery => { arrived.expect("complete mirror request delivered"); }
        result = &mut check => panic!("mirror finished before the outer deadline: {result}"),
    }
    assert_eq!(started_at.elapsed(), Duration::ZERO);
    tokio::time::advance(Duration::from_secs(4)).await;
    assert!(
        futures::poll!(check.as_mut()).is_pending(),
        "mirror must remain pending before the outer deadline"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    drop(keep_clock_paused);
    clock_guard.await.expect("paused-clock guard");
    assert_eq!(check.await, 1, "outer deadline must count one Doctor issue");
    assert_eq!(
        started_at.elapsed(),
        deadline,
        "outer deadline must finish before the 30-second client timeout"
    );
    release.send(()).unwrap();
    finish_probe_server(server).await;
    readiness_thread.join().expect("socket readiness thread");
}

#[tokio::test]
async fn connectivity_probe_distinguishes_http_status_and_transport_failures() {
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("local probe client");
    const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    const ERROR: &[u8] =
        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let (url, server) = serve_probe_response(OK, Duration::ZERO).await;
    assert_eq!(
        probe_endpoint(&client, &url, Duration::from_secs(1)).await,
        EndpointProbe::Healthy
    );
    finish_probe_server(server).await;

    let (url, server) = serve_probe_response(ERROR, Duration::ZERO).await;
    let status = probe_endpoint(&client, &url, Duration::from_secs(1)).await;
    assert_eq!(status, EndpointProbe::HttpStatus(500));
    assert_eq!(status.diagnostic(), "HTTP 500");
    finish_probe_server(server).await;

    // An explicit empty DNS override exercises the real connector's error
    // classification without external DNS or a platform-specific TCP state.
    let disconnected_client = reqwest::Client::builder()
        .no_proxy()
        .resolve_to_addrs("connect-failure.invalid", &[])
        .build()
        .expect("controlled connection-failure client");
    let failed = probe_endpoint(
        &disconnected_client,
        "https://connect-failure.invalid",
        Duration::from_secs(1),
    )
    .await;
    assert!(
        matches!(failed, EndpointProbe::ConnectFailure(_)),
        "a connector with no destination addresses must report a connection failure: {failed:?}"
    );
    assert!(failed.diagnostic().starts_with("connection error: "));

    let deadline = Duration::from_millis(50);
    let (url, server) = serve_probe_response(OK, Duration::from_millis(250)).await;
    let elapsed = probe_endpoint(&client, &url, deadline).await;
    assert_eq!(elapsed, EndpointProbe::DeadlineExceeded(deadline));
    assert_eq!(elapsed.diagnostic(), "deadline exceeded after 50ms");
    server.abort();
    let result = server.await;
    assert!(result.is_ok() || result.is_err_and(|error| error.is_cancelled()));

    let short_client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(50))
        .build()
        .expect("short-timeout client");
    let (url, server) = serve_probe_response(OK, Duration::from_millis(250)).await;
    let timed_out = probe_endpoint(&short_client, &url, Duration::from_secs(1)).await;
    assert_eq!(timed_out, EndpointProbe::RequestTimeout);
    assert_eq!(timed_out.diagnostic(), "request timed out");
    server.abort();
    let result = server.await;
    assert!(result.is_ok() || result.is_err_and(|error| error.is_cancelled()));

    let (url, server) = serve_probe_response(b"not an HTTP response\r\n\r\n", Duration::ZERO).await;
    let malformed = probe_endpoint(&client, &url, Duration::from_secs(1)).await;
    assert!(matches!(malformed, EndpointProbe::RequestFailure(_)));
    assert!(malformed.diagnostic().starts_with("request error: "));
    finish_probe_server(server).await;
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn reserved_non_listening_port_preserves_kernel_probe_outcome() {
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("local probe client");
    let reservation = tokio::net::TcpSocket::new_v4().expect("reserved probe socket");
    reservation
        .bind("127.0.0.1:0".parse().unwrap())
        .expect("reserve probe address");
    let url = format!(
        "http://{}",
        reservation.local_addr().expect("reserved address")
    );
    // Keep the socket bound throughout the probe to prevent port reuse.
    // Linux rejects this connection; Darwin drops TCP input for the closed
    // PCB, so the outer deadline must remain distinct from a connect error.
    let deadline = Duration::from_secs(1);
    let outcome = probe_endpoint(&client, &url, deadline).await;
    #[cfg(target_os = "linux")]
    {
        assert!(
            matches!(outcome, EndpointProbe::ConnectFailure(_)),
            "{outcome:?}"
        );
        assert!(outcome.diagnostic().starts_with("connection error: "));
    }
    #[cfg(target_os = "macos")]
    assert_eq!(outcome, EndpointProbe::DeadlineExceeded(deadline));
    drop(reservation);
}

#[tokio::test]
async fn basic_connectivity_uses_an_independent_site_but_fails_when_both_fail() {
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("local probe client");
    const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    const ERROR: &[u8] =
        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    // Either endpoint can fail first. The other must still be awaited.
    for (healthy, failing) in [("primary", "alternate"), ("alternate", "primary")] {
        let (bad_url, bad_server) = serve_probe_response(ERROR, Duration::ZERO).await;
        let (good_url, good_server) = serve_probe_response(OK, Duration::from_millis(100)).await;
        let endpoints = if healthy == "primary" {
            [(healthy, good_url.as_str()), (failing, bad_url.as_str())]
        } else {
            [(failing, bad_url.as_str()), (healthy, good_url.as_str())]
        };
        assert_eq!(
            probe_connectivity(&client, endpoints, Duration::from_secs(2)).await,
            Ok(healthy)
        );
        finish_probe_server(bad_server).await;
        finish_probe_server(good_server).await;
    }

    let (first_url, first_server) = serve_probe_response(ERROR, Duration::ZERO).await;
    let (second_url, second_server) = serve_probe_response(ERROR, Duration::ZERO).await;
    assert_eq!(
        probe_connectivity_once(
            &client,
            [("primary", &first_url), ("alternate", &second_url)],
            Duration::from_secs(1)
        )
        .await,
        Err([
            ("primary", EndpointProbe::HttpStatus(500)),
            ("alternate", EndpointProbe::HttpStatus(500))
        ])
    );
    finish_probe_server(first_server).await;
    finish_probe_server(second_server).await;
}

#[tokio::test]
async fn failed_connectivity_probes_preserve_each_endpoint_status() {
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("local probe client");
    const PRIMARY: &[u8] =
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    const ALTERNATE: &[u8] =
        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let delayed = Duration::from_millis(100);
    for (primary_delay, alternate_delay) in [(Duration::ZERO, delayed), (delayed, Duration::ZERO)] {
        let (primary_url, primary_server) = serve_probe_response(PRIMARY, primary_delay).await;
        let (alternate_url, alternate_server) =
            serve_probe_response(ALTERNATE, alternate_delay).await;
        assert_eq!(
            probe_connectivity_once(
                &client,
                [("primary", &primary_url), ("alternate", &alternate_url)],
                Duration::from_secs(1)
            )
            .await,
            Err([
                ("primary", EndpointProbe::HttpStatus(503)),
                ("alternate", EndpointProbe::HttpStatus(502))
            ])
        );
        finish_probe_server(primary_server).await;
        finish_probe_server(alternate_server).await;
    }
}

#[tokio::test]
async fn basic_connectivity_retries_once_after_transient_outage() {
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("local probe client");
    let primary_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind primary");
    let primary_url = format!("http://{}", primary_listener.local_addr().unwrap());
    let primary_server = tokio::spawn(async move {
        for response in [
            &b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                [..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"[..],
        ] {
            let (mut stream, _) = primary_listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf).await;
            stream.write_all(response).await.unwrap();
            let _ = stream.shutdown().await;
        }
    });
    let alternate_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind alternate");
    let alternate_url = format!("http://{}", alternate_listener.local_addr().unwrap());
    let alternate_server = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut stream, _) = alternate_listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf).await;
            stream
                .write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            let _ = stream.shutdown().await;
        }
    });
    assert_eq!(
        probe_connectivity_with_retry(
            &client,
            [("primary", &primary_url), ("alternate", &alternate_url)],
            Duration::from_secs(1),
            Duration::from_millis(10),
        )
        .await,
        Ok("primary")
    );
    primary_server.await.unwrap();
    alternate_server.abort();
}

#[test]
fn endpoint_probe_classifies_transient_and_terminal_failures() {
    assert!(EndpointProbe::DeadlineExceeded(Duration::from_secs(1)).is_transient());
    assert!(EndpointProbe::RequestTimeout.is_transient());
    assert!(EndpointProbe::HttpStatus(503).is_transient());
    assert!(EndpointProbe::HttpStatus(408).is_transient());
    assert!(EndpointProbe::HttpStatus(429).is_transient());
    assert!(!EndpointProbe::Healthy.is_transient());
    assert!(!EndpointProbe::HttpStatus(404).is_transient());
    assert!(!EndpointProbe::ConnectFailure("refused".to_owned()).is_transient());
    assert!(!EndpointProbe::RequestFailure("reset".to_owned()).is_transient());
}

#[tokio::test]
async fn basic_connectivity_handles_immediate_success_and_non_transient_failure() {
    const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    const NOT_FOUND: &[u8] =
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("local probe client");

    let (ok_primary_url, ok_primary_server) = serve_probe_response(OK, Duration::ZERO).await;
    let (ok_alt_url, ok_alt_server) = serve_probe_response(OK, Duration::from_secs(1)).await;
    assert_eq!(
        probe_connectivity_with_retry(
            &client,
            [("primary", &ok_primary_url), ("alternate", &ok_alt_url)],
            Duration::from_secs(1),
            Duration::from_millis(10),
        )
        .await,
        Ok("primary")
    );
    finish_probe_server(ok_primary_server).await;
    ok_alt_server.abort();

    let (nf_primary_url, nf_primary_server) = serve_probe_response(NOT_FOUND, Duration::ZERO).await;
    let (nf_alt_url, nf_alt_server) = serve_probe_response(NOT_FOUND, Duration::ZERO).await;
    assert_eq!(
        probe_connectivity_with_retry(
            &client,
            [("primary", &nf_primary_url), ("alternate", &nf_alt_url)],
            Duration::from_secs(1),
            Duration::from_millis(10),
        )
        .await,
        Err([
            ("primary", EndpointProbe::HttpStatus(404)),
            ("alternate", EndpointProbe::HttpStatus(404)),
        ])
    );
    finish_probe_server(nf_primary_server).await;
    finish_probe_server(nf_alt_server).await;

    let (ep1_url, ep1_server) = serve_probe_response(OK, Duration::ZERO).await;
    let (ep2_url, ep2_server) = serve_probe_response(OK, Duration::from_secs(1)).await;
    assert_eq!(
        probe_connectivity(
            &client,
            [("primary", &ep1_url), ("alternate", &ep2_url)],
            Duration::from_secs(1),
        )
        .await,
        Ok("primary")
    );
    finish_probe_server(ep1_server).await;
    ep2_server.abort();
}

#[tokio::test]
async fn basic_connectivity_returns_before_an_unneeded_slow_site() {
    const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("local probe client");
    let (fast_url, fast_server) = serve_probe_response(OK, Duration::ZERO).await;
    let (slow_url, slow_server) = serve_probe_response(OK, Duration::from_secs(3)).await;
    let result = tokio::time::timeout(
        Duration::from_secs(1),
        probe_connectivity(
            &client,
            [("primary", &fast_url), ("alternate", &slow_url)],
            Duration::from_secs(4),
        ),
    )
    .await
    .expect("a healthy primary must not wait for the slow alternate");
    assert_eq!(result, Ok("primary"));
    finish_probe_server(fast_server).await;
    slow_server.abort();
    let result = slow_server.await;
    assert!(result.is_ok() || result.is_err_and(|error| error.is_cancelled()));
}

#[test]
fn non_success_non_redirect_mirror_status_is_an_issue() {
    assert!(mirror_status_is_issue(
        reqwest::StatusCode::INTERNAL_SERVER_ERROR
    ));
    assert!(!mirror_status_is_issue(reqwest::StatusCode::OK));
    assert!(!mirror_status_is_issue(
        reqwest::StatusCode::TEMPORARY_REDIRECT
    ));
}

#[cfg(feature = "arch")]
#[test]
fn manager_scan_ignores_self_pid_but_finds_other_managers() {
    let proc = tempfile::TempDir::new().expect("isolated proc dir");
    let self_pid = 4242;
    std::fs::create_dir(proc.path().join(self_pid.to_string())).expect("self pid dir");
    std::fs::write(proc.path().join(self_pid.to_string()).join("comm"), "omg\n")
        .expect("self comm");
    // Only ourselves present: no other manager running.
    assert!(!any_manager_running(proc.path(), self_pid).expect("visible process list"));
    // An unrelated process does not count either.
    std::fs::create_dir(proc.path().join("999")).expect("other pid dir");
    std::fs::write(proc.path().join("999").join("comm"), "bash\n").expect("other comm");
    assert!(!any_manager_running(proc.path(), self_pid).expect("visible process list"));
    // A real second manager does count.
    std::fs::write(proc.path().join("999").join("comm"), "pacman\n").expect("pacman comm");
    assert!(any_manager_running(proc.path(), self_pid).expect("visible process list"));
}

#[cfg(feature = "arch")]
#[test]
fn manager_scan_matches_exact_process_name_bytes() -> Result<()> {
    let proc = tempfile::tempdir()?;
    std::fs::create_dir(proc.path().join("999"))?;
    let comm = proc.path().join("999/comm");
    for name in [b"\xff\n".as_slice(), b" pacman\n", b"pacman\n\n"] {
        std::fs::write(&comm, name)?;
        assert!(!any_manager_running(proc.path(), 4242)?);
    }
    Ok(())
}

#[cfg(feature = "arch")]
#[test]
fn manager_activity_cannot_explain_a_directory_at_the_lock_path() -> Result<()> {
    let database = tempfile::tempdir()?;
    std::fs::create_dir(database.path().join("db.lck"))?;
    let path = database.path().to_str().context("database fixture path")?;
    assert_eq!(check_pacman_lock_with(Some(path), || Ok(true)), 1);
    Ok(())
}

#[cfg(feature = "arch")]
#[test]
fn manager_scan_reports_an_inaccessible_process_list() -> Result<()> {
    let proc = tempfile::tempdir()?;
    assert!(any_manager_running(&proc.path().join("missing"), 4242).is_err());

    let process = proc.path().join("999");
    std::fs::create_dir(&process)?;
    assert!(!any_manager_running(proc.path(), 4242)?);

    // A process may exit between enumeration and reading its name. Other
    // read errors indicate that visible process inventory is incomplete.
    std::fs::create_dir(process.join("comm"))?;
    assert!(any_manager_running(proc.path(), 4242).is_err());

    let database = tempfile::tempdir()?;
    let lock = database.path().join("db.lck");
    std::fs::write(&lock, b"sentinel")?;
    let database = database.path().to_str().context("database fixture path")?;
    assert_eq!(
        check_pacman_lock_with(Some(database), || any_manager_running(proc.path(), 4242)),
        1
    );
    assert_eq!(std::fs::read(lock)?, b"sentinel");
    Ok(())
}

#[cfg(feature = "arch")]
#[test]
fn stale_lock_without_a_manager_is_an_issue() {
    let dir = tempfile::TempDir::new().expect("isolated db dir");
    let proc = tempfile::TempDir::new().expect("isolated proc dir");
    let dir_str = dir.path().to_string_lossy().into_owned();
    assert_eq!(
        check_pacman_lock_with(Some(&dir_str), || panic!("no lock must not scan processes")),
        0
    );

    let lock = dir.path().join("db.lck");
    std::fs::write(&lock, b"sentinel").expect("stale lock");
    assert_eq!(
        check_pacman_lock_with(lock.to_str(), || panic!(
            "metadata failure must not scan processes"
        )),
        1
    );
    let self_pid = 4242;
    std::fs::create_dir(proc.path().join("4242")).expect("self pid dir");
    std::fs::write(proc.path().join("4242/comm"), "omg\n").expect("self comm");
    std::fs::create_dir(proc.path().join("999")).expect("other pid dir");
    std::fs::write(proc.path().join("999/comm"), "bash\n").expect("other comm");
    assert_eq!(
        check_pacman_lock_with(Some(&dir_str), || any_manager_running(
            proc.path(),
            self_pid
        )),
        1
    );
    std::fs::write(proc.path().join("999/comm"), "pacman\n").expect("manager comm");
    assert_eq!(
        check_pacman_lock_with(Some(&dir_str), || any_manager_running(
            proc.path(),
            self_pid
        )),
        0
    );
    assert_eq!(
        std::fs::read(lock).expect("lock remains intact"),
        b"sentinel"
    );
}

#[cfg(all(feature = "arch", target_os = "linux"))]
#[tokio::test]
async fn native_lock_check_preserves_a_live_manager_lock() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let manager = directory.path().join("pacman");
    std::os::unix::fs::symlink("/usr/bin/sleep", &manager)?;
    let mut child = tokio::process::Command::new(manager)
        .arg("30")
        .kill_on_drop(true)
        .spawn()?;
    let pid = child.id().context("live manager fixture PID")?;
    let comm = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::fs::read_to_string(format!("/proc/{pid}/comm")),
    )
    .await??;
    assert_eq!(comm.trim(), "pacman");

    let database = directory.path().to_str().context("database fixture path")?;
    assert_eq!(check_pacman_lock(Some(database)), 0);
    let lock = directory.path().join("db.lck");
    std::fs::write(&lock, b"live lock")?;
    assert!(package_manager_running()?);
    assert_eq!(check_pacman_lock(Some(database)), 0);
    assert_eq!(std::fs::read(lock)?, b"live lock");
    tokio::time::timeout(Duration::from_secs(2), child.kill()).await??;
    Ok(())
}

#[cfg(feature = "arch")]
fn alpm_doctor_fixture(dependencies: &str) -> tempfile::TempDir {
    let temp = tempfile::TempDir::new().unwrap();
    let package = temp.path().join("app");
    std::fs::create_dir(&package).unwrap();
    std::fs::write(
        package.join("desc"),
        format!("%NAME%\napp\n\n%VERSION%\n1.0-1\n\n%DEPENDS%\n{dependencies}\n"),
    )
    .unwrap();
    std::fs::write(package.join("files"), "").unwrap();
    temp
}

#[cfg(feature = "arch")]
fn alpm_fixture_health(
    path: &std::path::Path,
    native: Result<()>,
) -> Result<crate::package_managers::pacman_db::NativeLocalDbHealth> {
    crate::package_managers::pacman_db::check_local_db_health(path).map(|(packages, missing)| {
        crate::package_managers::pacman_db::NativeLocalDbHealth {
            packages,
            missing,
            native,
        }
    })
}

#[cfg(feature = "arch")]
#[test]
fn alpm_health_doctor_healthy_snapshot_has_no_issue() {
    let temp = alpm_doctor_fixture("app>=1");
    let health = alpm_fixture_health(temp.path(), Ok(()));
    assert_eq!(alpm_health_issue_count(&health), 0);
    let observed = health.unwrap();
    assert_eq!((observed.packages, observed.missing), (1, Vec::new()));
}

#[cfg(feature = "arch")]
#[test]
fn alpm_health_doctor_wrong_version_is_an_issue_with_raw_relation() {
    let temp = alpm_doctor_fixture("app>=9");
    let health = alpm_fixture_health(
        temp.path(),
        Err(anyhow::anyhow!("native rejected dependency")),
    );
    assert_eq!(alpm_health_issue_count(&health), 1);
    let observed = health.unwrap();
    assert_eq!(observed.packages, 1);
    assert_eq!(
        observed.missing,
        vec![crate::package_managers::pacman_db::UnsatisfiedDependency {
            package: "app".into(),
            dependency: "app>=9".into()
        }]
    );
}

#[cfg(feature = "arch")]
#[test]
fn alpm_health_doctor_failed_or_skipped_observation_is_an_issue() {
    let temp = alpm_doctor_fixture("absent>=9");
    for path in [temp.path().join("absent"), temp.path().join("app/desc")] {
        let health = alpm_fixture_health(&path, Ok(()));
        assert!(health.is_err());
        assert_eq!(alpm_health_issue_count(&health), 1);
    }
    std::fs::write(temp.path().join("app/desc"), "%VERSION%\n1.0-1\n").unwrap();
    let health = alpm_fixture_health(temp.path(), Ok(()));
    assert!(health.is_err());
    assert_eq!(alpm_health_issue_count(&health), 1);
}

#[cfg(feature = "arch")]
#[test]
fn alpm_health_native_graph_verdict_and_parser_errors_are_counted_once() {
    let temp = alpm_doctor_fixture("app>=9");
    let health = alpm_fixture_health(temp.path(), Ok(()));
    assert_eq!(alpm_health_issue_count(&health), 0);
    let rejected = Ok(crate::package_managers::pacman_db::NativeLocalDbHealth {
        packages: 1,
        missing: Vec::new(),
        native: Err(anyhow::anyhow!(
            "native rejected conflict or file ownership"
        )),
    });
    assert_eq!(alpm_health_issue_count(&rejected), 1);
    assert_eq!(
        alpm_health_issue_count(&Err(anyhow::anyhow!("malformed entry"))),
        1
    );
}

// W3-A-02: every supported backend distro must get a healthy OS verdict;
// only an unsupported system is an issue.
#[test]
fn supported_distros_are_healthy_and_unknown_is_an_issue() {
    assert_eq!(
        supported_distro_label(Distro::Arch),
        Some("Arch Linux detected")
    );
    assert!(supported_distro_label(Distro::Debian).is_some());
    assert!(supported_distro_label(Distro::Ubuntu).is_some());
    assert!(supported_distro_label(Distro::Fedora).is_some());
    assert!(supported_distro_label(Distro::MacOS).is_some());
    assert_eq!(supported_distro_label(Distro::Unknown), None);
}

#[test]
#[serial_test::serial]
fn test_distro_vocabulary_matches_mock_backend() {
    for (value, expected) in [
        ("arch", Distro::Arch),
        ("debian", Distro::Debian),
        ("ubuntu", Distro::Ubuntu),
        ("rhel", Distro::Fedora),
        ("darwin", Distro::MacOS),
        ("nonsense", Distro::Unknown),
    ] {
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", Some("1")),
                ("OMG_TEST_DISTRO", Some(value)),
            ],
            || {
                assert_eq!(detect_distro(), expected, "OMG_TEST_DISTRO={value}");
            },
        );
    }
}

// W3-A-03: exit contract — 0 issues is Ok (exit 0); any issue count is
// Err (exit 1) so automation can detect failure. Warnings never fail.
#[test]
fn zero_issues_is_ok_and_found_issues_are_err() {
    assert!(finish_doctor(0, 0).is_ok());
    assert!(finish_doctor(0, 2).is_ok());
    let err = finish_doctor(3, 0).expect_err("issues must produce Err");
    assert!(err.to_string().contains('3'), "err: {err}");
}

#[cfg(unix)]
#[test]
fn path_requires_an_executable_omg_not_just_a_listed_bin_directory() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = tempfile::TempDir::new().expect("isolated PATH fixture");
    let bin = fixture.path().join(".local/bin");
    std::fs::create_dir_all(&bin).expect("user bin fixture");
    let path = std::env::join_paths([&bin]).expect("fixture PATH");

    let status = || path_status(&path, fixture.path(), &bin.join("omg"));
    assert_eq!(status(), PathStatus::Missing, "empty bin is not proof");
    let other = bin.join("omgd");
    std::fs::write(&other, b"#!/bin/sh\nexit 0\n").expect("other executable");
    std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o700))
        .expect("executable permissions");
    assert_eq!(status(), PathStatus::Missing, "omgd does not satisfy omg");

    let omg = bin.join("omg");
    std::fs::write(&omg, b"#!/bin/sh\nexit 0\n").expect("omg fixture");
    std::fs::set_permissions(&omg, std::fs::Permissions::from_mode(0o600))
        .expect("non-executable permissions");
    assert_eq!(
        status(),
        PathStatus::Missing,
        "non-executable omg is not runnable"
    );
    std::fs::set_permissions(&omg, std::fs::Permissions::from_mode(0o700))
        .expect("executable permissions");
    assert_eq!(status(), PathStatus::Current, "runnable omg must be found");
}

#[cfg(unix)]
#[test]
fn path_rejects_a_directory_named_omg_and_keeps_searching() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = tempfile::TempDir::new().expect("isolated PATH fixture");
    let decoy = fixture.path().join("decoy");
    let real = fixture.path().join("real");
    std::fs::create_dir_all(&decoy).expect("decoy bin fixture");
    std::fs::create_dir_all(&real).expect("real bin fixture");
    let path = std::env::join_paths([&decoy, &real]).expect("fixture PATH");

    // `which` decides executability from mode bits alone, so a directory
    // carrying the execute bit can be handed back as a match. A directory
    // is not a runnable `omg` and must not satisfy the check.
    let as_directory = decoy.join("omg");
    std::fs::create_dir_all(&as_directory).expect("omg directory fixture");
    std::fs::set_permissions(&as_directory, std::fs::Permissions::from_mode(0o755))
        .expect("executable directory permissions");

    let status = || path_status(&path, fixture.path(), &real.join("omg"));
    assert_eq!(
        status(),
        PathStatus::Missing,
        "a directory named omg is not a runnable omg"
    );

    let omg = real.join("omg");
    std::fs::write(&omg, b"#!/bin/sh\nexit 0\n").expect("omg fixture");
    std::fs::set_permissions(&omg, std::fs::Permissions::from_mode(0o700))
        .expect("executable permissions");
    assert_eq!(
        status(),
        PathStatus::Current,
        "a runnable omg later on PATH must still be found"
    );

    let missing_dir = fixture.path().join("does-not-exist");
    let joined = std::env::join_paths([&missing_dir, &decoy, &real]).expect("join PATH");
    assert_eq!(
        path_status(
            &joined,
            fixture.path(),
            &fixture.path().join("missing-current-exe"),
        ),
        PathStatus::Unverifiable,
        "a missing current executable must report Unverifiable after skipping missing/dir entries"
    );
}

#[cfg(unix)]
#[test]
fn path_status_skips_fifo_named_omg() {
    let dir = tempfile::tempdir().expect("tempdir");
    nix::unistd::mkfifo(
        &dir.path().join("omg"),
        nix::sys::stat::Mode::from_bits_truncate(0o755),
    )
    .expect("fifo named omg");
    assert_eq!(
        path_status(
            dir.path().as_os_str(),
            dir.path(),
            std::path::Path::new("/nonexistent/omg"),
        ),
        PathStatus::Missing
    );
}

#[cfg(unix)]
#[test]
fn path_follows_a_runnable_symlink_and_rejects_a_broken_one() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let fixture = tempfile::TempDir::new().expect("isolated PATH fixture");
    let bin = fixture.path().join("bin");
    std::fs::create_dir(&bin).expect("bin fixture");
    let target = fixture.path().join("real-omg");
    symlink(&target, bin.join("omg")).expect("omg symlink");
    let path = std::env::join_paths([&bin]).expect("fixture PATH");
    assert_eq!(
        path_status(&path, fixture.path(), &target),
        PathStatus::Missing,
        "broken symlink is not runnable"
    );

    std::fs::write(&target, b"#!/bin/sh\nexit 0\n").expect("symlink target");
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700))
        .expect("executable permissions");
    assert_eq!(
        path_status(&path, fixture.path(), &target),
        PathStatus::Current,
        "runnable symlink must be found"
    );

    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
        .expect("non-executable permissions");
    assert_eq!(
        path_status(&path, fixture.path(), &target),
        PathStatus::Missing,
        "symlink target must be runnable"
    );
}

#[cfg(unix)]
#[test]
fn path_uses_relative_entries_and_rejects_an_earlier_shadowing_binary() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = tempfile::TempDir::new().expect("isolated PATH fixture");
    let bin = fixture.path().join("bin");
    let stale = fixture.path().join("stale");
    std::fs::create_dir(&bin).expect("current bin");
    std::fs::create_dir(&stale).expect("stale bin");
    let current = bin.join("omg");
    let shadow = stale.join("omg");
    for executable in [&current, &shadow] {
        std::fs::write(executable, b"#!/bin/sh\nexit 0\n").expect("executable fixture");
        std::fs::set_permissions(executable, std::fs::Permissions::from_mode(0o700))
            .expect("executable permissions");
    }

    let relative = std::env::join_paths(["./bin"]).expect("relative PATH");
    assert_eq!(
        path_status(&relative, fixture.path(), &current),
        PathStatus::Current,
        "a relative PATH entry launches the current OMG from this directory"
    );

    let hardlink_bin = fixture.path().join("hardlink-bin");
    std::fs::create_dir(&hardlink_bin).expect("hardlink bin");
    std::fs::hard_link(&current, hardlink_bin.join("omg")).expect("same executable hardlink");
    let hardlinked = std::env::join_paths([&hardlink_bin, &bin]).expect("hardlink PATH");
    assert_eq!(
        path_status(&hardlinked, fixture.path(), &current),
        PathStatus::Current,
        "an earlier hardlink to the running binary is not a shadow"
    );

    let shadowed = std::env::join_paths([&stale, &bin]).expect("shadowed PATH");
    assert_eq!(
        path_status(&shadowed, fixture.path(), &current),
        PathStatus::Shadowed(shadow),
        "the first executable on PATH controls the next plain omg command"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn fedora_local_db_check_requires_exact_offline_command_and_success() {
    use std::os::unix::fs::symlink;

    let fixture = tempfile::TempDir::new().expect("isolated DNF fixture");
    let program = fixture.path().join("dnf5");
    for (name, remaining_arguments) in [
        ("dnf5", "[ \"$2\" = check ] && [ \"$#\" = 2 ]"),
        (
            "dnf",
            "[ \"$2\" = '--disablerepo=*' ] && [ \"$3\" = check ] && [ \"$#\" = 3 ]",
        ),
    ] {
        let program = fixture.path().join(name);
        let script = fixture.path().join(format!("{name}.sh"));
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\n\
                 [ \"$HOME\" = / ] && [ -z \"${{XDG_CONFIG_HOME+x}}\" ] && \
                 [ -d \"${{XDG_STATE_HOME%/*}}\" ] && [ -d \"${{XDG_CACHE_HOME%/*}}\" ] && \
                 [ \"$1\" = --cacheonly ] && {remaining_arguments}\n"
            ),
        )
        .expect("DNF fixture");
        symlink("/bin/sh", &program).expect("immutable named fixture interpreter");
        // Execute the native interpreter, not an inode a concurrent child
        // may still hold for writing. execve rejects that inode with ETXTBSY.
        let _writer = std::fs::OpenOptions::new()
            .write(true)
            .open(&script)
            .expect("retain fixture writer through native launch");
        let mut command = std::process::Command::new(&program);
        command
            .env("HOME", fixture.path())
            .env("XDG_CONFIG_HOME", fixture.path())
            .arg(&script);
        assert_eq!(
            check_fedora_package_db(command, Duration::from_secs(2)).await,
            0,
            "{name} should use its documented offline flags"
        );
    }
    let script = fixture.path().join("dnf5.sh");
    std::fs::write(
        &script,
        b"#!/bin/sh\nprintf 'fixture-0:1-1.noarch\nmissing requirement\n'\nprintf 'Check discovered 1 problem\n' >&2\nexit 23\n",
    )
    .expect("failing DNF fixture");
    let mut command = std::process::Command::new(&program);
    command.arg(&script);
    let issues = check_fedora_package_db(command, Duration::from_secs(2)).await;
    assert_eq!(issues, 1);
    let mut doctor_issues = 0;
    add_native_infra_issues(Distro::Fedora, &mut doctor_issues, async { issues }).await;
    assert_eq!(doctor_issues, 1);
    let error = finish_doctor(doctor_issues, 0).expect_err("failed DNF must fail doctor");
    assert!(error.to_string().contains("1 health issue"));

    let missing = std::process::Command::new(fixture.path().join("missing-dnf5"));
    assert_eq!(
        check_fedora_package_db(missing, Duration::from_secs(2)).await,
        1
    );

    let mut slow = std::process::Command::new(&program);
    slow.args(["-c", "exec sleep 5"]);
    let error = fedora_package_db_output(slow, Duration::from_millis(25))
        .await
        .expect_err("slow DNF probe must time out");
    assert!(
        error
            .to_string()
            .contains("local package database check timed out")
    );
}

#[test]
fn dnf_health_diagnostics_show_summary_package_and_first_problem() {
    let long = "x".repeat(200);
    let stdout = format!("\nfixture-0:1-1.noarch\n missing require \"{long}\"\n another package\n");
    let details = dnf_check_details(
        stdout.as_bytes(),
        b"\nCheck discovered 2 problem(s)\x1b\nextra setup message\n",
    );

    assert_eq!(details[0], "Check discovered 2 problem(s)");
    assert_eq!(details[1], "fixture-0:1-1.noarch");
    assert!(details[2].starts_with("missing require"));
    assert_eq!(details[2].chars().count(), 160);
    assert_eq!(details.len(), 3);
}

#[test]
fn dnf_health_diagnostics_hide_repository_credentials() {
    let details = dnf_check_details(
        b"fixture-0:1-1.noarch\nconflict in https://mirror.invalid/meta?token=example\n",
        b"DNF check failed while reading https://account:example@mirror.invalid/cache#example\n",
    );

    assert_eq!(
        details,
        [
            "DNF check failed while reading https://mirror.invalid/cache",
            "fixture-0:1-1.noarch",
            "conflict in https://mirror.invalid/meta",
        ]
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn fedora_dnf_health_check_rejects_oversized_output_on_either_pipe() {
    for invocation in [
        "exec head -c 8388609 /dev/zero",
        "exec head -c 8388609 /dev/zero >&2",
    ] {
        let mut command = std::process::Command::new("/bin/sh");
        command.args(["-c", invocation]);
        let failure = fedora_package_db_output(command, Duration::from_secs(5))
            .await
            .map(|output| output.stdout.len() + output.stderr.len())
            .expect_err("DNF health output must be bounded");
        assert!(failure.to_string().contains("output exceeds 8388608 bytes"));
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn fedora_rpm_health_check_refuses_oversized_inventory() {
    let mut command = std::process::Command::new("/bin/sh");
    command.args(["-c", "yes filesystem-1-1 | head -c 8388609"]);
    assert_eq!(
        check_fedora_installed_db(command, Duration::from_secs(5)).await,
        1,
        "an oversized inventory must not count as a healthy package database"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn fedora_empty_rpm_inventory_is_a_health_issue() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = tempfile::TempDir::new().expect("isolated RPM fixture");
    let program = fixture.path().join("rpm");
    let caller_home = fixture.path().join("caller-home");
    std::fs::create_dir(&caller_home).expect("caller home");
    std::fs::write(caller_home.join(".rpmmacros"), "%_dbpath /alternate-db\n")
        .expect("user RPM macro fixture");
    let probe = || {
        let mut command = std::process::Command::new(&program);
        command.env("HOME", &caller_home);
        check_fedora_installed_db(command, Duration::from_secs(2))
    };
    for (script, expected) in [
        (
            "#!/bin/sh\n[ \"$HOME\" = / ] && [ \"$1\" = -qa ] && printf 'filesystem-1-1\\n'\n",
            0,
        ),
        ("#!/bin/sh\n[ \"$1\" = -qa ]\n", 1),
        ("#!/bin/sh\nexit 23\n", 1),
    ] {
        std::fs::write(&program, script).expect("RPM fixture");
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700))
            .expect("executable RPM fixture");
        assert_eq!(probe().await, expected);
    }
    let doctor_issues = probe().await;
    assert_eq!(doctor_issues, 1);
    assert!(finish_doctor(doctor_issues, 0).is_err());
}

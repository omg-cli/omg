use std::cmp::Ordering;
use tempfile::TempDir;

use super::*;

fn prepare_runtime_fixture(
    tree: &std::path::Path,
    destination: &std::path::Path,
    version: &str,
) -> anyhow::Result<()> {
    crate::runtimes::security::fixture_prepare("node", version, tree, destination)?;
    Ok(())
}

#[tokio::test]
async fn runtime_download_reports_stalled_body_without_exposing_urls() -> anyhow::Result<()> {
    if crate::core::testing::run_isolated_test(
        "runtimes::common::tests::runtime_download_reports_stalled_body_without_exposing_urls",
    ) {
        return Ok(());
    }
    for url in [
        "https://example.com/private-path?token=private-token",
        "https://example.com?token=private-token",
        "https://example.com#private-fragment",
        "https://private-user:private-password@example.com/archive",
        "invalid-private-url",
    ] {
        assert_runtime_download_logs_are_redacted(url).await?;
    }
    Ok(())
}

async fn assert_runtime_download_logs_are_redacted(host_url: &str) -> anyhow::Result<()> {
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tracing::instrument::WithSubscriber;

    #[derive(Clone)]
    struct Capture {
        bytes: Arc<Mutex<Vec<u8>>>,
        body_started: Arc<tokio::sync::Notify>,
        progress: Arc<tokio::sync::Notify>,
    }
    impl Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let mut captured = self.bytes.lock().unwrap();
            captured.extend_from_slice(bytes);
            let text = String::from_utf8_lossy(&captured);
            if text.contains("Runtime download body started") {
                self.body_started.notify_one();
            }
            if text.contains("Runtime download body progress") {
                self.progress.notify_one();
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let captured = Capture {
        bytes: Arc::new(Mutex::new(Vec::new())),
        body_started: Arc::new(tokio::sync::Notify::new()),
        progress: Arc::new(tokio::sync::Notify::new()),
    };
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let directory = tempfile::tempdir()?;
    let dest = directory.path().join("private-filename.tar.gz");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!(
        "http://{}/private-path?token=private-token",
        listener.local_addr()?
    );
    let client = reqwest::Client::builder().no_proxy().build()?;
    let (release, released) = tokio::sync::oneshot::channel();
    let server = async {
        let (mut socket, _) = listener.accept().await?;
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(socket.read_u8().await?);
        }
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\na")
            .await?;
        released.await?;
        socket.write_all(b"bcd").await?;
        Ok::<_, anyhow::Error>(())
    };
    let host = extract_domain(host_url);
    let download = stream_runtime_download_to_temp::<Sha256, _, _>(
        &host,
        |_| async { Ok(client.get(&url).send().await?) },
        &dest,
    )
    .with_subscriber(subscriber);
    let observe = async {
        // Keep real socket setup independent of virtual-clock scheduling.
        captured.body_started.notified().await;
        let partial = fs::read_dir(directory.path())?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<Vec<_>>>()?
            .into_iter()
            .find(|path| {
                path.file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with(".download-"))
            })
            .expect("owned partial download exists before body progress");
        let mut partial_bytes = 0;
        while partial_bytes == 0 {
            tokio::task::yield_now().await;
            partial_bytes = fs::metadata(&partial)?.len();
        }
        assert_eq!(partial_bytes, 1);
        tokio::time::pause();
        tokio::time::advance(std::time::Duration::from_secs(31)).await;
        captured.progress.notified().await;
        let logs = String::from_utf8(captured.bytes.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("Runtime download body progress"), "{logs}");
        assert!(!logs.contains("Runtime download body complete"));
        let progress = logs
            .lines()
            .find(|line| line.contains("Runtime download body progress"))
            .expect("complete heartbeat event");
        let fields: Vec<_> = progress
            .split_whitespace()
            .filter_map(|token| token.split_once('='))
            .collect();
        for name in [
            "attempt",
            "host",
            "bytes_received",
            "downloaded",
            "elapsed_ms",
        ] {
            assert_eq!(
                fields.iter().filter(|(key, _)| *key == name).count(),
                1,
                "{progress}"
            );
        }
        let value = |name: &str| fields.iter().find(|(key, _)| *key == name).unwrap().1;
        let number = |name: &str| {
            value(name)
                .parse::<u128>()
                .expect("numeric heartbeat field")
        };
        assert_eq!(number("attempt"), 1, "{progress}");
        let expected_host = if host_url == "invalid-private-url" {
            "unknown-host"
        } else {
            "example.com"
        };
        assert_eq!(value("host").trim_matches('"'), expected_host, "{progress}");
        assert_eq!(number("bytes_received"), number("downloaded"), "{progress}");
        assert!(number("bytes_received") <= 1, "{progress}");
        assert_eq!(number("bytes_received"), 1, "{progress}");
        assert!(number("elapsed_ms") >= 30_000, "{progress}");
        tokio::time::resume();
        release.send(()).unwrap();
        Ok::<_, anyhow::Error>(())
    };
    let ((), (temporary, digest), ()) =
        tokio::time::timeout(std::time::Duration::from_secs(90), async {
            tokio::try_join!(server, download, observe)
        })
        .await
        .expect("download phase evidence must arrive")?;
    assert_eq!(fs::read(&temporary)?, b"abcd");
    assert_eq!(digest, hex::encode(Sha256::digest(b"abcd")));
    let logs = String::from_utf8(captured.bytes.lock().unwrap().clone())?;
    assert!(
        logs.contains("request started") && logs.contains("body complete"),
        "{logs}"
    );
    assert!(logs.contains("downloaded=4"));
    for secret in [
        "private-path",
        "private-token",
        "private-filename",
        "private-fragment",
        "private-user",
        "private-password",
        "invalid-private-url",
    ] {
        assert!(!logs.contains(secret));
    }
    assert!(!dest.exists());
    drop(temporary);
    assert_eq!(fs::read_dir(directory.path())?.count(), 0);
    Ok(())
}

#[tokio::test]
async fn runtime_download_recovers_from_low_speed_stall_with_validated_resume() -> anyhow::Result<()>
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let payload: Vec<u8> = (0..256_u32).map(|i| (i & 0xff) as u8).collect();
    let prefix_len = 16;
    let etag = "\"stall-fixture-v1\"";
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/archive", listener.local_addr()?);
    let client = reqwest::Client::builder().no_proxy().build()?;
    let server_payload = payload.clone();
    let server = tokio::spawn(async move {
        // Attempt 1: send only 16 bytes (< 64-byte floor) and then stall.
        let (mut first, _) = listener.accept().await?;
        let mut req1 = Vec::new();
        while !req1.ends_with(b"\r\n\r\n") {
            req1.push(first.read_u8().await?);
        }
        let head1 = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: {etag}\r\nConnection: close\r\n\r\n",
            server_payload.len()
        );
        first.write_all(head1.as_bytes()).await?;
        first.write_all(&server_payload[..prefix_len]).await?;
        // Wait for the client to abort the stalled stream.
        let mut drain = [0u8; 16];
        let _ = first.read(&mut drain).await;
        drop(first);

        // Attempt 2: expect validated Range resume from offset 16 and deliver the rest fast.
        let (mut second, _) = listener.accept().await?;
        let mut req2 = Vec::new();
        while !req2.ends_with(b"\r\n\r\n") {
            req2.push(second.read_u8().await?);
        }
        let req2_text = String::from_utf8(req2)?.to_ascii_lowercase();
        assert!(
            req2_text.contains(&format!("range: bytes={prefix_len}-")),
            "stalled attempt must resume with Range header: {req2_text}"
        );
        assert!(
            req2_text.contains(&format!("if-range: {etag}")),
            "stalled attempt must bind resume to strong ETag: {req2_text}"
        );
        let remaining = &server_payload[prefix_len..];
        let head2 = format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {}-{}/{}\r\nETag: {etag}\r\nConnection: close\r\n\r\n",
            remaining.len(),
            prefix_len,
            server_payload.len() - 1,
            server_payload.len()
        );
        second.write_all(head2.as_bytes()).await?;
        second.write_all(remaining).await?;
        second.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    });

    let directory = tempfile::tempdir()?;
    let dest = directory.path().join("go.tar.gz");
    let (temporary, digest) = stream_runtime_download_to_temp_with_low_speed::<Sha256, _, _>(
        "go.dev",
        |resume| {
            let client = client.clone();
            let url = url.clone();
            async move {
                let mut req = client.get(&url);
                if let Some(range) = resume {
                    req = req
                        .header(reqwest::header::RANGE, format!("bytes={}-", range.offset))
                        .header(reqwest::header::IF_RANGE, range.validator);
                }
                Ok(req.send().await?)
            }
        },
        &dest,
        std::time::Duration::from_millis(80),
        64,
    )
    .await?;
    server.await??;
    let root = File::open(directory.path())?;
    let name = temporary.file_name().context("Download lacks a filename")?;
    let handle = rustix::fs::openat(
        &root,
        name,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW,
        rustix::fs::Mode::empty(),
    )
    .expect("open downloaded runtime temp file");
    let mut written = Vec::new();
    File::from(handle).read_to_end(&mut written)?;
    assert_eq!(written, payload);
    assert_eq!(digest, hex::encode(Sha256::digest(&payload)));
    Ok(())
}

async fn runtime_status_download_fixture(
    statuses: &[u16],
    dest: &Path,
    requests: &std::sync::atomic::AtomicUsize,
) -> anyhow::Result<(tempfile::TempPath, String)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/archive", listener.local_addr()?);
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(2))
        .build()?;
    let server = async {
        for status in statuses {
            let (mut stream, _) = listener.accept().await?;
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                anyhow::ensure!(header.len() < 4096, "fixture request header too large");
                header.push(stream.read_u8().await?);
            }
            anyhow::ensure!(header.starts_with(b"GET /archive HTTP/1.1\r\n"));
            requests.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let body: &[u8] = if *status == 200 {
                b"verified runtime archive fixture"
            } else {
                b"upstream error body must not enter the archive"
            };
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await?;
            stream.write_all(body).await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    let download = stream_runtime_download_to_temp::<Sha256, _, _>(
        "127.0.0.1",
        |resume| {
            assert!(resume.is_none());
            let client = &client;
            let url = &url;
            async move { Ok(client.get(url).send().await?) }
        },
        dest,
    );
    let ((), result) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::try_join!(server, download)
    })
    .await??;
    Ok(result)
}

#[tokio::test]
async fn runtime_download_recovers_from_transient_status_without_error_body() -> anyhow::Result<()>
{
    use rustix::fs::{Mode, OFlags, openat};

    for status in [408, 429, 500, 502, 503, 504] {
        let directory = tempfile::tempdir()?;
        let dest = directory.path().join("archive.tar.gz");
        let requests = std::sync::atomic::AtomicUsize::new(0);
        let result = runtime_status_download_fixture(&[status, 200], &dest, &requests).await;
        assert!(result.is_ok(), "HTTP {status} must recover: {result:?}");
        let (temporary, actual) = result?;
        let expected = b"verified runtime archive fixture";
        assert_eq!(actual, hex::encode(Sha256::digest(expected)));
        assert_eq!(temporary.parent(), Some(directory.path()));
        let root = File::open(directory.path())?;
        let name = temporary.file_name().context("Download lacks a filename")?;
        let handle = openat(
            &root,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;
        let mut written = Vec::new();
        File::from(handle).read_to_end(&mut written)?;
        assert_eq!(written, expected);
        assert!(
            !dest.exists(),
            "unverified downloads must remain unpublished"
        );
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 2);
        drop(temporary);
        assert_eq!(fs::read_dir(directory.path())?.count(), 0);
    }
    Ok(())
}

#[tokio::test]
async fn runtime_download_status_budget_preserves_refusals_and_destination() -> anyhow::Result<()> {
    for (statuses, expected_requests, diagnostic) in [
        (vec![502, 502, 502, 200], 3, "HTTP 502"),
        (vec![403, 200], 1, "HTTP 403"),
        (vec![404, 200], 1, "Version not found (404)"),
        (vec![416, 200], 1, "HTTP 416"),
    ] {
        let directory = tempfile::tempdir()?;
        let dest = directory.path().join("archive.tar.gz");
        fs::write(&dest, b"existing verified archive")?;
        let requests = std::sync::atomic::AtomicUsize::new(0);
        let error = runtime_status_download_fixture(&statuses, &dest, &requests)
            .await
            .expect_err("persistent errors and permanent refusals must remain failures");
        assert!(format!("{error:#}").contains(diagnostic), "{error:#}");
        assert_eq!(
            requests.load(std::sync::atomic::Ordering::SeqCst),
            expected_requests
        );
        assert_eq!(fs::read(&dest)?, b"existing verified archive");
        assert_eq!(fs::read_dir(directory.path())?.count(), 1);
    }
    Ok(())
}

#[tokio::test]
async fn runtime_download_status_retry_retains_range_and_shares_body_budget() -> anyhow::Result<()>
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for recover in [true, false] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/archive", listener.local_addr()?);
        let body = b"runtime archive with a retained prefix";
        let directory = tempfile::tempdir()?;
        let dest = directory.path().join("archive.tar.gz");
        let requests = std::sync::atomic::AtomicUsize::new(0);
        let client = reqwest::Client::builder()
            .no_proxy()
            .read_timeout(std::time::Duration::from_secs(1))
            .build()?;
        let server = async {
            async fn read_request(stream: &mut tokio::net::TcpStream) -> anyhow::Result<String> {
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    anyhow::ensure!(header.len() < 4096, "fixture request header too large");
                    header.push(stream.read_u8().await?);
                }
                Ok(String::from_utf8(header)?.to_ascii_lowercase())
            }
            let (mut stream, _) = listener.accept().await?;
            assert!(
                read_request(&mut stream)
                    .await?
                    .starts_with("get /archive http/1.1\r\n")
            );
            requests.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"stable\"\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await?;
            stream.write_all(&body[..8]).await?;
            let _stalled_body = stream;
            let mut retained_range = None;
            for attempt in 2..=3 {
                let (mut stream, _) = listener.accept().await?;
                let header = read_request(&mut stream).await?;
                requests.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let range = header
                    .lines()
                    .find_map(|line| line.strip_prefix("range: bytes="))
                    .context("retained-prefix range header")?;
                assert!(header.contains("if-range: \"stable\"\r\n"));
                let offset = range
                    .strip_suffix('-')
                    .context("range suffix")?
                    .parse::<usize>()?;
                assert!(offset > 0 && offset <= 8);
                if let Some(previous) = &retained_range {
                    assert_eq!(
                        range, previous,
                        "HTTP 502 must preserve the validated prefix"
                    );
                } else {
                    retained_range = Some(range.to_string());
                }
                if recover && attempt == 3 {
                    stream
                        .write_all(
                            format!(
                                "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {offset}-{}/{}\r\nETag: \"stable\"\r\nConnection: close\r\n\r\n",
                                body.len() - offset,
                                body.len() - 1,
                                body.len()
                            )
                            .as_bytes(),
                        )
                        .await?;
                    stream.write_all(&body[offset..]).await?;
                } else {
                    stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 5\r\nConnection: close\r\n\r\nerror").await?;
                }
            }
            Ok::<_, anyhow::Error>(())
        };
        let download = stream_runtime_download_to_temp::<Sha256, _, _>(
            "127.0.0.1",
            |resume| {
                let client = &client;
                let url = &url;
                async move {
                    let mut request = client.get(url);
                    if let Some(resume) = resume {
                        request = request
                            .header(reqwest::header::RANGE, format!("bytes={}-", resume.offset))
                            .header(reqwest::header::IF_RANGE, resume.validator);
                    }
                    Ok(request.send().await?)
                }
            },
            &dest,
        );
        let result = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::try_join!(server, download)
        })
        .await?;
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 3);
        if recover {
            let ((), (temporary, digest)) = result?;
            assert_eq!(fs::read(&temporary)?, body);
            assert_eq!(digest, hex::encode(Sha256::digest(body)));
            drop(temporary);
        } else {
            assert!(
                format!(
                    "{:#}",
                    result.expect_err("three attempts exhaust the shared budget")
                )
                .contains("HTTP 502")
            );
        }
        assert!(!dest.exists());
        assert_eq!(fs::read_dir(directory.path())?.count(), 0);
    }
    Ok(())
}

#[tokio::test]
async fn runtime_download_request_recovers_once_and_preserves_http_refusals() -> anyhow::Result<()>
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    for (stalled_requests, status, expected_requests) in [
        (1, "200 OK", 2),
        (0, "404 Not Found", 1),
        (0, "403 Forbidden", 1),
        (usize::MAX, "200 OK", 3),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/archive", listener.local_addr()?);
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(std::time::Duration::from_millis(500))
            .build()?;
        let directory = tempfile::tempdir()?;
        let dest = directory.path().join("runtime.tar.gz");
        let requests = std::sync::atomic::AtomicUsize::new(0);
        let mut held = Vec::new();
        let server = async {
            loop {
                let (mut stream, _) = listener.accept().await?;
                let mut request = [0; 4096];
                let length = stream.read(&mut request).await?;
                anyhow::ensure!(request[..length].starts_with(b"GET /archive HTTP/1.1\r\n"));
                let attempt = requests.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                if attempt <= stalled_requests {
                    held.push(stream);
                } else {
                    stream.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 7\r\nConnection: close\r\n\r\nfixture").as_bytes()).await?;
                }
            }
        };
        let download = stream_runtime_download_to_temp::<Sha256, _, _>(
            "127.0.0.1",
            |_resume| async { Ok(client.get(&url).send().await?) },
            &dest,
        );
        let result = tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::select! {
                result = download => result,
                result = server => { let result: anyhow::Result<()> = result; result?; anyhow::bail!("fixture server stopped") }
            }
        }).await?;
        assert_eq!(
            requests.load(std::sync::atomic::Ordering::SeqCst),
            expected_requests
        );
        assert_eq!(held.len(), stalled_requests.min(expected_requests));
        drop(held);
        if stalled_requests == usize::MAX {
            let error = result.expect_err("connection failures must exhaust three shared attempts");
            assert!(error.chain().any(|cause| {
                cause
                    .downcast_ref::<reqwest::Error>()
                    .is_some_and(reqwest::Error::is_timeout)
            }));
        } else if status == "200 OK" {
            let (temporary, digest) = result?;
            assert_eq!(fs::read(&temporary)?, b"fixture");
            assert_eq!(digest, hex::encode(Sha256::digest(b"fixture")));
            drop(temporary);
        } else {
            assert!(
                format!("{:#}", result.expect_err("HTTP refusal must remain fatal"))
                    .contains(&status[..3])
            );
        }
        assert!(!dest.exists());
        assert_eq!(fs::read_dir(directory.path())?.count(), 0);
    }
    Ok(())
}

#[tokio::test]
async fn runtime_download_retries_a_truncated_body_before_verifying() -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/archive", listener.local_addr()?);
    let body = b"runtime archive fixture bytes".to_vec();
    let digest = hex::encode(Sha256::digest(&body));
    let server = async {
        let mut request = [0; 4096];
        // Attempt 1: advertise more bytes than the body contains and close
        // the connection, which surfaces as a mid-stream body error.
        let (mut stream, _) = listener.accept().await?;
        let _ = stream.read(&mut request).await?;
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\ntruncated",
            )
            .await?;
        drop(stream);
        // Attempt 2: the complete body.
        let (mut stream, _) = listener.accept().await?;
        let _ = stream.read(&mut request).await?;
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .await?;
        stream.write_all(&body).await?;
        Ok::<_, anyhow::Error>(())
    };
    let directory = tempfile::tempdir()?;
    let dest = directory.path().join("archive.tar.gz");
    let client = reqwest::Client::builder().no_proxy().build()?;
    let download = stream_runtime_download_to_temp::<Sha256, _, _>(
        "127.0.0.1",
        |_| {
            let client = client.clone();
            let url = url.clone();
            async move { Ok(client.get(url).send().await?) }
        },
        &dest,
    );
    let (server, download) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(server, download)
    })
    .await?;
    server?;
    let (temporary_path, actual) = download?;
    assert_eq!(actual, digest);
    temporary_path.persist(&dest).map_err(|error| error.error)?;
    assert_eq!(std::fs::read(&dest)?, body);
    Ok(())
}

#[tokio::test]
async fn runtime_download_keeps_validated_prefix_across_partial_response() -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for fragmented in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/archive", listener.local_addr()?);
        let body = b"runtime archive fixture bytes".to_vec();
        let split = 8;
        let cap = body.len() - 5;
        let digest = hex::encode(Sha256::digest(&body));
        let directory = tempfile::tempdir()?;
        let dest = directory.path().join("archive.tar.gz");
        let (observed, mut offsets) = tokio::sync::mpsc::unbounded_channel();
        let server = async {
            async fn read_request(stream: &mut tokio::net::TcpStream) -> anyhow::Result<String> {
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    anyhow::ensure!(header.len() < 4096, "fixture header too large");
                    header.push(stream.read_u8().await?);
                }
                Ok(String::from_utf8(header)?.to_ascii_lowercase())
            }
            let (mut stream, _) = listener.accept().await?;
            let request_text = read_request(&mut stream).await?;
            anyhow::ensure!(offsets.recv().await == Some(0));
            anyhow::ensure!(!request_text.contains("range:"));
            stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"stable\"\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .await?;
            stream.write_all(&body[..split]).await?;
            // Keep the first body open until the client's read timeout, as in
            // the Fedora Go archive failure. The next request must resume it.
            let _stalled_body = stream;

            let (mut stream, _) = listener.accept().await?;
            let request_text = read_request(&mut stream).await?;
            let retained = offsets.recv().await.context("observed retained prefix")?;
            anyhow::ensure!(retained > 0 && retained <= split as u64);
            anyhow::ensure!(request_text.contains(&format!("range: bytes={retained}-\r\n")));
            let split = usize::try_from(retained)?;
            anyhow::ensure!(request_text.contains("if-range: \"stable\"\r\n"));
            stream
            .write_all(
                format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {split}-{}/{}\r\nETag: \"stable\"\r\nConnection: close\r\n\r\n",
                    cap - split,
                    cap - 1,
                    body.len()
                )
                .as_bytes(),
            )
            .await?;
            let sent_end = if fragmented { split + 2 } else { cap };
            stream.write_all(&body[split..sent_end]).await?;
            // Deliberately stop within the declared partial body in the second
            // case. TCP writes do not define the bytes the client retained
            // before its read deadline (RFC 9293 section 3.7).
            let _stalled_partial = if fragmented { Some(stream) } else { None };

            let (mut stream, _) = listener.accept().await?;
            let request_text = read_request(&mut stream).await?;
            let retained = offsets
                .recv()
                .await
                .context("observed retained partial body")?;
            anyhow::ensure!(retained >= split as u64 && retained <= sent_end as u64);
            println!(
                "retained-prefix fixture: fragmented={fragmented} declared_end={cap} observed_offset={retained}"
            );
            anyhow::ensure!(request_text.contains(&format!("range: bytes={retained}-\r\n")));
            let cap = usize::try_from(retained)?;
            anyhow::ensure!(request_text.contains("if-range: \"stable\"\r\n"));
            stream
            .write_all(
                format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {cap}-{}/{}\r\nETag: \"stable\"\r\nConnection: close\r\n\r\n",
                    body.len() - cap,
                    body.len() - 1,
                    body.len()
                )
                .as_bytes(),
            )
            .await?;
            stream.write_all(&body[cap..]).await?;
            Ok::<_, anyhow::Error>(())
        };
        let client = reqwest::Client::builder()
            .no_proxy()
            .read_timeout(std::time::Duration::from_millis(100))
            .build()?;
        let download = stream_runtime_download_to_temp::<Sha256, _, _>(
            "127.0.0.1",
            |resume| {
                let client = client.clone();
                let url = url.clone();
                let observed = observed.clone();
                let body = body.clone();
                async move {
                    let retained = resume.as_ref().map_or(0, |range| range.offset);
                    if let Some(range) = &resume {
                        anyhow::ensure!(range.total == body.len() as u64);
                        anyhow::ensure!(range.validator == "\"stable\"");
                    }
                    // Compare the wire request to the driver's retained
                    // offset; the final digest and exact bytes verify that
                    // this prefix was retained once, without gaps/duplication.
                    observed.send(retained)?;
                    let mut request = client.get(url);
                    if let Some(resume) = resume {
                        request = request
                            .header(reqwest::header::RANGE, format!("bytes={}-", resume.offset))
                            .header(reqwest::header::IF_RANGE, resume.validator);
                    }
                    Ok(request.send().await?)
                }
            },
            &dest,
        );
        let (server, download) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(server, download)
        })
        .await?;
        server?;
        let (temporary_path, actual) = download?;
        assert_eq!(
            actual, digest,
            "the resumed archive must include its first body"
        );
        temporary_path.persist(&dest).map_err(|error| error.error)?;
        assert_eq!(std::fs::read(&dest)?, body);
    }
    Ok(())
}

#[test]
fn runtime_download_production_range_survives_redirects() -> anyhow::Result<()> {
    let output = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "runtimes::common::tests::runtime_download_production_range_child",
            "--nocapture",
        ])
        .env("OMG_TEST_MODE", "1")
        .env("OMG_RUNTIME_RANGE_FIXTURE_CHILD", "1")
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    anyhow::ensure!(
        output.status.success()
            && stdout.matches("1 passed; 0 failed; 0 ignored;").count() == 1
            && stdout.lines().filter(|line| *line ==
                "[omg-runtime-download-child] test=runtimes::common::tests::runtime_download_production_range_child"
            ).count() == 1,
        "production resume probe failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
fn runtime_download_production_range_child() -> anyhow::Result<()> {
    if std::env::var("OMG_RUNTIME_RANGE_FIXTURE_CHILD").as_deref() != Ok("1") {
        return runtime_download_production_range_survives_redirects();
    }
    tokio::runtime::Runtime::new()?.block_on(runtime_download_production_range_fixture())?;
    println!(
        "[omg-runtime-download-child] test=runtimes::common::tests::runtime_download_production_range_child"
    );
    Ok(())
}

async fn runtime_download_production_range_fixture() -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    anyhow::ensure!(crate::core::paths::test_mode());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/start", listener.local_addr()?);
    let body = b"runtime production redirect fixture";
    let split = 8;
    let server = async {
        for step in 0..4 {
            let (mut stream, _) = listener.accept().await?;
            let mut request = [0; 4096];
            let length = stream.read(&mut request).await?;
            let request = String::from_utf8_lossy(&request[..length]).to_ascii_lowercase();
            anyhow::ensure!(request.contains("accept-encoding: identity\r\n"));
            anyhow::ensure!(request.contains("range: bytes=8-\r\n") == (step >= 2));
            anyhow::ensure!(request.contains("if-range: \"stable\"\r\n") == (step >= 2));
            if step % 2 == 0 {
                anyhow::ensure!(request.starts_with("get /start http/1.1\r\n"));
                stream
                    .write_all(b"HTTP/1.1 302 Found\r\nLocation: /archive\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await?;
            } else if step == 1 {
                anyhow::ensure!(request.starts_with("get /archive http/1.1\r\n"));
                stream
                    .write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"stable\"\r\nConnection: close\r\n\r\n", body.len()).as_bytes())
                    .await?;
                stream.write_all(&body[..split]).await?;
            } else {
                anyhow::ensure!(request.starts_with("get /archive http/1.1\r\n"));
                stream
                    .write_all(format!("HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {split}-{}/{}\r\nETag: \"stable\"\r\nConnection: close\r\n\r\n", body.len() - split, body.len() - 1, body.len()).as_bytes())
                    .await?;
                stream.write_all(&body[split..]).await?;
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    let directory = tempfile::tempdir()?;
    let dest = directory.path().join("archive.tar.gz");
    let client = reqwest::Client::new();
    let digest = hex::encode(Sha256::digest(body));
    let download = download_with_progress(&client, &url, &dest, &digest);
    let (server, download) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(server, download)
    })
    .await?;
    server?;
    download?;
    anyhow::ensure!(std::fs::read(dest)? == body);
    Ok(())
}

#[tokio::test]
async fn runtime_download_restarts_when_range_is_ignored_or_unvalidated() -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for validator in [Some("\"stable\""), None] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/archive", listener.local_addr()?);
        let body = b"runtime archive fixture bytes".to_vec();
        let digest = hex::encode(Sha256::digest(&body));
        let server = async {
            let mut request = [0; 4096];
            let (mut stream, _) = listener.accept().await?;
            let _ = stream.read(&mut request).await?;
            let etag = validator.map_or(String::new(), |value| format!("ETag: {value}\r\n"));
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{etag}Connection: close\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await?;
            stream.write_all(&body[..8]).await?;
            drop(stream);

            let (mut stream, _) = listener.accept().await?;
            let length = stream.read(&mut request).await?;
            let request = String::from_utf8_lossy(&request[..length]).to_ascii_lowercase();
            assert_eq!(request.contains("range: bytes=8-\r\n"), validator.is_some());
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"replacement\"\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await?;
            stream.write_all(&body).await?;
            Ok::<_, anyhow::Error>(())
        };
        let directory = tempfile::tempdir()?;
        let dest = directory.path().join("archive.tar.gz");
        let client = reqwest::Client::builder().no_proxy().build()?;
        let download = stream_runtime_download_to_temp::<Sha256, _, _>(
            "127.0.0.1",
            |resume| {
                let client = client.clone();
                let url = url.clone();
                async move {
                    let mut request = client.get(url);
                    if let Some(resume) = resume {
                        request = request
                            .header(reqwest::header::RANGE, format!("bytes={}-", resume.offset))
                            .header(reqwest::header::IF_RANGE, resume.validator);
                    }
                    Ok(request.send().await?)
                }
            },
            &dest,
        );
        let (server, download) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(server, download)
        })
        .await?;
        server?;
        let (temporary_path, actual) = download?;
        assert_eq!(actual, digest);
        temporary_path.persist(&dest).map_err(|error| error.error)?;
        assert_eq!(std::fs::read(&dest)?, body);
    }
    Ok(())
}

#[tokio::test]
async fn runtime_download_rejects_changed_or_misaligned_ranges() -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for (validator, start, expected_error) in [
        ("\"changed\"", 8, "range validator changed"),
        ("\"stable\"", 9, "range does not match"),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/archive", listener.local_addr()?);
        let body = b"runtime archive fixture bytes".to_vec();
        let server = async {
            let mut request = [0; 4096];
            let (mut stream, _) = listener.accept().await?;
            let _ = stream.read(&mut request).await?;
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"stable\"\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await?;
            stream.write_all(&body[..8]).await?;
            drop(stream);

            let (mut stream, _) = listener.accept().await?;
            let length = stream.read(&mut request).await?;
            let request = String::from_utf8_lossy(&request[..length]).to_ascii_lowercase();
            anyhow::ensure!(request.contains("range: bytes=8-\r\n"));
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {start}-{}/{}\r\nETag: {validator}\r\nConnection: close\r\n\r\n",
                        body.len() - 8,
                        body.len() - 1,
                        body.len()
                    )
                    .as_bytes(),
                )
                .await?;
            Ok::<_, anyhow::Error>(())
        };
        let directory = tempfile::tempdir()?;
        let dest = directory.path().join("archive.tar.gz");
        let client = reqwest::Client::builder().no_proxy().build()?;
        let download = stream_runtime_download_to_temp::<Sha256, _, _>(
            "127.0.0.1",
            |resume| {
                let client = client.clone();
                let url = url.clone();
                async move {
                    let mut request = client.get(url);
                    if let Some(resume) = resume {
                        request = request
                            .header(reqwest::header::RANGE, format!("bytes={}-", resume.offset))
                            .header(reqwest::header::IF_RANGE, resume.validator);
                    }
                    Ok(request.send().await?)
                }
            },
            &dest,
        );
        let (server, download) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(server, download)
        })
        .await?;
        server?;
        let error = download.expect_err("unmatched ranges cannot be combined");
        assert!(format!("{error:#}").contains(expected_error), "{error:#}");
        assert_eq!(std::fs::read_dir(directory.path())?.count(), 0);
    }
    Ok(())
}

#[tokio::test]
async fn runtime_download_retries_a_connect_deadline_before_giving_up() -> anyhow::Result<()> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/archive", listener.local_addr()?);
    let body = b"runtime archive fixture bytes".to_vec();
    let digest = hex::encode(Sha256::digest(&body));
    let server = async {
        let mut request = [0; 4096];
        let (mut stream, _) = listener.accept().await?;
        let _ = stream.read(&mut request).await?;
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .await?;
        stream.write_all(&body).await?;
        Ok::<_, anyhow::Error>(())
    };
    let directory = tempfile::tempdir()?;
    let dest = directory.path().join("archive.tar.gz");
    let client = reqwest::Client::builder().no_proxy().build()?;
    let attempts = AtomicUsize::new(0);
    let download = stream_runtime_download_to_temp::<Sha256, _, _>(
        "127.0.0.1",
        |_| {
            let client = client.clone();
            let url = url.clone();
            let attempts = &attempts;
            async move {
                // First attempt: our DNS deadline elapses before any request
                // leaves the process, exactly like the Go row in the Debian
                // sweep lane. The retry must still finish the download.
                if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                    let elapsed = tokio::time::timeout(
                        std::time::Duration::ZERO,
                        std::future::pending::<()>(),
                    )
                    .await
                    .expect_err("zero-duration deadline must elapse");
                    return Err(anyhow::Error::from(elapsed));
                }
                Ok(client.get(url).send().await?)
            }
        },
        &dest,
    );
    let (server, download) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(server, download)
    })
    .await?;
    server?;
    let (temporary_path, actual) = download?;
    assert_eq!(actual, digest);
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        2,
        "exactly one deadline retry must be used"
    );
    temporary_path.persist(&dest).map_err(|error| error.error)?;
    assert_eq!(std::fs::read(&dest)?, body);
    Ok(())
}

#[tokio::test]
async fn runtime_download_connect_retry_keeps_local_refusals_fatal() {
    let elapsed = tokio::time::timeout(std::time::Duration::ZERO, std::future::pending::<()>())
        .await
        .expect_err("zero-duration deadline must elapse");
    assert!(is_retryable_connect_error(&anyhow::Error::from(elapsed)));
    let timed_out = std::io::Error::new(std::io::ErrorKind::TimedOut, "connect deadline");
    assert!(is_retryable_connect_error(&anyhow::Error::from(timed_out)));
    for permanent in [
        anyhow::anyhow!("Download resolves to a non-public address"),
        anyhow::anyhow!("Download URL must not contain credentials"),
        anyhow::anyhow!("Too many download redirects"),
    ] {
        assert!(
            !is_retryable_connect_error(&permanent),
            "{permanent} must stay fatal instead of being retried"
        );
    }
}

#[tokio::test]
async fn runtime_download_request_ignores_caller_proxy_and_rejects_private_target()
-> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let proxy = reqwest::Proxy::all(format!("http://{}", listener.local_addr()?))?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(std::time::Duration::from_secs(1))
        .build()?;
    for resume in [
        None,
        Some(ResumeRequest {
            offset: 1,
            total: 2,
            validator: reqwest::header::HeaderValue::from_static("\"stable\""),
        }),
    ] {
        let error = super::request_runtime_download(&client, "https://127.0.0.1/archive", resume)
            .await
            .expect_err("private target must be rejected before any connection");
        assert!(format!("{error:#}").contains("private or local"));
    }
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), listener.accept())
            .await
            .is_err(),
        "the caller's proxy must never see the request"
    );
    Ok(())
}

/// Uninstall removes the version directory, refuses the active
/// version and missing versions, and never follows a symlinked
/// version path outside the versions tree.
#[cfg(unix)]
#[test]
fn uninstall_removes_only_inactive_real_version_dirs() -> anyhow::Result<()> {
    use std::os::unix::fs::symlink;
    let temp = TempDir::new()?;
    let versions = temp.path();
    for version in ["20.10.0", "22.0.0"] {
        let dir = versions.join(version);
        fs::create_dir_all(dir.join("bin"))?;
        fs::write(dir.join("bin").join("node"), b"fake")?;
        mark_test_runtime_complete(&dir)?;
    }
    symlink(versions.join("20.10.0"), versions.join("current"))?;

    assert!(uninstall_version(versions, "22.0.0").is_ok());
    assert!(!versions.join("22.0.0").exists());
    assert!(versions.join("20.10.0").exists());

    let active = uninstall_version(versions, "20.10.0").expect_err("active refusal");
    assert!(active.to_string().contains("active"), "{active:#}");
    assert!(versions.join("20.10.0").exists());

    let missing = uninstall_version(versions, "99.99.99").expect_err("missing refusal");
    assert!(missing.to_string().contains("not installed"), "{missing:#}");

    symlink(versions.join("20.10.0"), versions.join("9.9.9"))?;
    let linked = uninstall_version(versions, "9.9.9").expect_err("symlink refusal");
    assert!(linked.to_string().contains("not installed"), "{linked:#}");
    assert!(versions.join("20.10.0").exists());
    Ok(())
}

fn tar_archive(entry_type: tar::EntryType) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut builder = tar::Builder::new(&mut bytes);
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(entry_type);
    header.set_mode(0o755);
    header.set_size(if entry_type.is_file() { 4 } else { 0 });
    header.set_cksum();
    builder
        .append_data(&mut header, "runtime/bin/tool", &b"tool"[..])
        .unwrap();
    builder.finish().unwrap();
    drop(builder);
    bytes
}

#[test]
fn github_release_decodes_runtime_specific_payload_subsets() {
    let minimal: GithubRelease = serde_json::from_str(
        r#"{"tag_name":"v1.2.3","assets":[{"name":"runtime.zip","digest":"sha256:abc"}]}"#,
    )
    .unwrap();
    assert!(!minimal.prerelease);
    assert!(minimal.assets[0].browser_download_url.is_none());

    let downloadable: GithubRelease = serde_json::from_str(
        r#"{"tag_name":"v1.2.3","prerelease":true,"assets":[{"name":"runtime.tgz","browser_download_url":"https://example.invalid/runtime.tgz"}]}"#,
    )
    .unwrap();
    assert!(downloadable.prerelease);
    assert_eq!(
        downloadable.assets[0].browser_download_url.as_deref(),
        Some("https://example.invalid/runtime.tgz")
    );
}

#[test]
fn github_rate_limit_diagnostic_fires_only_on_exhaustion() {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        "x-ratelimit-remaining",
        reqwest::header::HeaderValue::from_static("0"),
    );
    headers.insert(
        "x-ratelimit-reset",
        reqwest::header::HeaderValue::from_static("1893456000"),
    );
    let message = github_rate_limit_diagnostic(reqwest::StatusCode::FORBIDDEN, &headers).unwrap();
    assert!(message.contains("rate limit exhausted"));
    assert!(message.contains("1893456000"));

    *headers.get_mut("x-ratelimit-remaining").unwrap() =
        reqwest::header::HeaderValue::from_static("4999");
    assert!(
        github_rate_limit_diagnostic(reqwest::StatusCode::FORBIDDEN, &headers).is_none(),
        "remaining quota must not read as exhaustion"
    );
    *headers.get_mut("x-ratelimit-remaining").unwrap() =
        reqwest::header::HeaderValue::from_static("0");
    assert!(
        github_rate_limit_diagnostic(reqwest::StatusCode::OK, &headers).is_none(),
        "a successful final request must remain usable"
    );
}

#[tokio::test]
async fn github_release_http_failures_never_return_partial_catalogs() -> Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    // The first page is valid. A later failure must invalidate the entire
    // discovery, rather than presenting an incomplete version catalog.
    for (status, headers, body, expected) in [
        (
            "403 Forbidden",
            "X-RateLimit-Remaining: 0\r\nX-RateLimit-Reset: 1893456000\r\n",
            "{}",
            "rate limit exhausted",
        ),
        (
            "429 Too Many Requests",
            "X-RateLimit-Remaining: 0\r\nX-RateLimit-Reset: 1893456000\r\n",
            "{}",
            "rate limit exhausted",
        ),
        (
            "403 Forbidden",
            "X-RateLimit-Remaining: 4999\r\n",
            "{}",
            "403 Forbidden",
        ),
        (
            "500 Internal Server Error",
            "",
            "{}",
            "500 Internal Server Error",
        ),
        (
            "200 OK",
            "",
            "not-json",
            "Failed to parse GitHub releases payload",
        ),
        (
            "200 OK",
            "",
            "{\"message\":\"not a release list\"}",
            "Failed to parse GitHub releases payload",
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/releases", listener.local_addr()?);
        let client = reqwest::Client::builder().no_proxy().build()?;
        let server = async {
            for page in 1..=2 {
                let (mut stream, _) = listener.accept().await?;
                let mut reader = BufReader::new(&mut stream);
                let mut request = String::new();
                reader.read_line(&mut request).await?;
                anyhow::ensure!(
                    request == format!("GET /releases?per_page=1&page={page} HTTP/1.1\r\n"),
                    "Unexpected release request: {request}"
                );
                let mut user_agent = false;
                loop {
                    let mut line = String::new();
                    anyhow::ensure!(reader.read_line(&mut line).await? > 0, "Incomplete request");
                    if line == "\r\n" {
                        break;
                    }
                    if line.to_ascii_lowercase().starts_with("user-agent:") {
                        user_agent = line.trim().ends_with(GITHUB_USER_AGENT);
                    }
                }
                anyhow::ensure!(user_agent, "Missing runtime discovery user agent");
                let (response_status, response_headers, payload) = if page == 1 {
                    ("200 OK", "", "[{\"tag_name\":\"v1.0.0\"}]")
                } else {
                    (status, headers, body)
                };
                stream.write_all(format!(
                    "HTTP/1.1 {response_status}\r\n{response_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                ).as_bytes()).await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        let (result, served) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(
                fetch_github_releases(&client, &url, 1, 4, |_| false),
                server
            )
        })
        .await
        .context("Release failure fixture timed out")?;
        served?;
        let error = format!(
            "{:#}",
            result.expect_err("A failed page must not return partial releases")
        );
        assert!(error.contains(expected), "{status}: {error}");
        if headers.contains("Remaining: 0") {
            assert!(
                error.contains("1893456000"),
                "Reset diagnostic missing: {error}"
            );
        } else {
            assert!(
                !error.contains("rate limit exhausted"),
                "Misclassified failure: {error}"
            );
            assert!(error.contains(&url), "Missing source context: {error}");
        }
    }
    Ok(())
}

#[test]
fn normalize_version_accepts_common_v_prefix_case() {
    assert_eq!(normalize_version("v1.2.3"), "1.2.3");
    assert_eq!(normalize_version("V1.2.3"), "1.2.3");
    assert_eq!(normalize_version("version1"), "version1");
}

#[test]
fn test_version_cmp() {
    assert_eq!(version_cmp("1.0.0", "1.0.0"), Ordering::Equal);
    assert_eq!(version_cmp("1.0.1", "1.0.0"), Ordering::Greater);
    assert_eq!(version_cmp("1.0.0", "1.0.1"), Ordering::Less);
    assert_eq!(version_cmp("2.0.0", "1.9.9"), Ordering::Greater);
    assert_eq!(version_cmp("22.0.0", "20.10.0"), Ordering::Greater);
    assert_eq!(version_cmp("1.0.0-beta.2", "1.0.0"), Ordering::Less);
    assert_eq!(version_cmp("1.0.0-rc.10", "1.0.0-rc.2"), Ordering::Greater);
}

#[test]
fn equal_runtime_versions_have_a_deterministic_directory_order() {
    let temp = TempDir::new().unwrap();
    for version in ["1.0", "1.0.0"] {
        fs::create_dir(temp.path().join(version)).unwrap();
        mark_test_runtime_complete(&temp.path().join(version)).unwrap();
    }
    assert_eq!(
        list_installed_versions(temp.path()).unwrap(),
        ["1.0.0", "1.0"]
    );
    let mut versions = ["1.0".to_string(), "1.0.0".to_string()];
    versions.sort_by(|a, b| version_cmp(b, a).then_with(|| b.cmp(a)));
    assert_eq!(versions, ["1.0.0", "1.0"]);
}

#[test]
fn version_cmp_preserves_oversized_numeric_components() {
    assert_eq!(version_cmp("1.42949672960.0", "1.9.0"), Ordering::Greater);
    assert_eq!(
        version_cmp("1.00000000000000000010", "1.9"),
        Ordering::Greater
    );
}

#[test]
fn version_cmp_orders_a_non_semver_prerelease_below_its_release() {
    // These fall through to the vendor-format comparison because the
    // four-component / two-component forms do not parse as semver. Before
    // the fix, `numeric_parts` kept the digits trailing the separator, so
    // `1.2.3.4-rc1` reduced to ["1","2","3","4","1"] and outranked
    // `1.2.3.4`.
    assert_eq!(version_cmp("1.2.3.4-rc1", "1.2.3.4"), Ordering::Less);
    assert_eq!(version_cmp("1.2.3.4", "1.2.3.4-rc1"), Ordering::Greater);
    assert_eq!(version_cmp("2024.01-beta", "2024.01"), Ordering::Less);
    assert_eq!(version_cmp("3.12.0-beta.2", "3.12.0"), Ordering::Less);
}

#[test]
fn version_cmp_keeps_distinct_release_lines_ordered_across_pre_release_markers() {
    // The numeric core must decide first: a pre-release marker on a newer
    // line still outranks an older final release.
    assert_eq!(version_cmp("3.15.0rc1", "3.14.0"), Ordering::Greater);
    assert_eq!(version_cmp("3.12.0-beta1", "3.13.0"), Ordering::Less);
    assert_eq!(version_cmp("1.0.0-rc.10", "1.0.0-rc.2"), Ordering::Greater);
}

#[test]
fn version_cmp_ignores_distro_and_build_suffixes_when_ordering() {
    // A packaging suffix is not a pre-release, so numeric ordering decides.
    assert_eq!(
        version_cmp("1.0.0-1ubuntu1", "1.0.0-1ubuntu2"),
        Ordering::Less
    );
    assert_eq!(
        version_cmp("1.0.0-1.fc39", "1.0.0-1.fc38"),
        Ordering::Greater
    );
    assert_eq!(
        version_cmp("1.0.0-1ubuntu1", "1.0.0-2ubuntu1"),
        Ordering::Less
    );
}

#[test]
fn resolve_partial_version_breaks_ties_independently_of_input_order() {
    // `3.12` and `3.12.0` compare Equal, so the winner used to be decided
    // by the position in the vendor's remote list. It must not be.
    let forward = ["3.12".to_string(), "3.12.0".to_string()];
    let reversed = ["3.12.0".to_string(), "3.12".to_string()];
    let from_forward = resolve_partial_version(&forward, "3.12").expect("match");
    let from_reversed = resolve_partial_version(&reversed, "3.12").expect("match");
    assert_eq!(
        from_forward, from_reversed,
        "candidate order from a remote index must not change the resolution"
    );
    assert_eq!(from_forward, "3.12.0");
}

#[test]
fn ordering_mixed_counterexample_has_no_cycle() {
    let a = "1.2.3-alpha10";
    let b = "1.2.3-alpha2";
    let c = "1.2.3alpha3";
    assert_eq!(version_cmp(a, b), Ordering::Less);
    assert_eq!(version_cmp(c, a), Ordering::Less);
    assert_eq!(version_cmp(c, b), Ordering::Less);
}

#[test]
fn ordering_stage_sequence_prefix_and_metadata_contracts() {
    for (a, b) in [
        ("1.2.3.4-rc1", "1.2.3.4-alpha2"),
        ("1.2.3.4-beta1", "1.2.3.4-alpha99"),
        ("1.2.3.4-rc10", "1.2.3.4-rc2"),
        ("1.2.3alpha10", "1.2.3alpha2"),
        ("v1.2.3.4", "1.2.3.4rc1"),
        ("V1.2.3.4", "1.2.3.4rc1"),
        ("1.2.3.4-rc99999999999999999999", "1.2.3.4-rc10"),
    ] {
        assert_eq!(version_cmp(a, b), Ordering::Greater, "{a}, {b}");
        assert_eq!(version_cmp(b, a), Ordering::Less, "{b}, {a}");
    }
    assert_eq!(version_cmp("1.2.3-alpha10", "1.2.3-alpha2"), Ordering::Less);
    for (a, b) in [
        ("v1.0.0+99", "V1.0.0+2"),
        ("v1.2.3.4-rc1+build99", "1.2.3.4-rc1+build2"),
        ("v1.2.3.4", "V1.2.3.4+build999"),
    ] {
        assert_eq!(version_cmp(a, b), Ordering::Equal, "{a}, {b}");
    }
}

#[test]
fn ordering_mixed_catalog_obeys_comparison_laws() {
    let temp = TempDir::new().unwrap();
    for version in ["1.2.3alpha3", "1.2.3-alpha10", "1.2.3-alpha2"] {
        fs::create_dir(temp.path().join(version)).unwrap();
        mark_test_runtime_complete(&temp.path().join(version)).unwrap();
    }
    assert_eq!(
        list_installed_versions(temp.path()).unwrap(),
        ["1.2.3-alpha2", "1.2.3-alpha10", "1.2.3alpha3"]
    );
    let versions = [
        "1.2.3-alpha10",
        "1.2.3-alpha2",
        "1.2.3alpha3",
        "1.2.3alpha2",
        "1.2.3-alpha.2",
        "1.2.3-alpha.10",
        "1.2.3-beta1",
        "1.2.3-1",
        "1.2.3-rc.2",
        "1.2.3rc10",
        "1.2.3",
        "v1.2.3+build99",
        "V1.2.3+build2",
        "1.2.3.0",
        "1.2.3.0-alpha2",
        "1.2.3.0-rc1",
        "1.2.3.0-rc10",
        "1.2.3.4-rc2",
        "1.2.3.4-rc10",
        "v1.2.3.4-rc10+build2",
        "1.2.3.4",
        "V1.2.3.4+build999",
        "1.2.3.4-1ubuntu1",
        "1.2.3.4-1ubuntu2",
        "1.2.3.4-1.fc39",
        "1.2.3.4-2ubuntu1",
        "1.2.4",
        "1.42949672960.0",
        "1.00000000000000000010",
    ];
    for a in versions {
        assert_eq!(version_cmp(a, a), Ordering::Equal);
        for b in versions {
            let ab = version_cmp(a, b);
            assert_eq!(ab, version_cmp(b, a).reverse(), "{a}, {b}");
            for c in versions {
                if ab != Ordering::Greater && version_cmp(b, c) != Ordering::Greater {
                    assert_ne!(version_cmp(a, c), Ordering::Greater, "{a} <= {b} <= {c}");
                }
                if ab == Ordering::Equal {
                    assert_eq!(version_cmp(a, c), version_cmp(b, c), "{a} == {b}, {c}");
                }
            }
        }
    }
}

#[test]
fn ordering_partial_resolution_is_permutation_independent() {
    let candidates = ["3.12", "3.12.0", "v3.12.0"];
    for a in 0..3 {
        for b in 0..3 {
            for c in 0..3 {
                if a != b && a != c && b != c {
                    let versions = [candidates[a], candidates[b], candidates[c]].map(str::to_owned);
                    assert_eq!(
                        resolve_partial_version(&versions, "3.12").as_deref(),
                        Some("3.12.0")
                    );
                }
            }
        }
    }
}

#[test]
fn test_version_cmp_partial() {
    assert_eq!(version_cmp("1.0", "1.0.0"), Ordering::Equal);
    assert_eq!(version_cmp("1", "1.0.0"), Ordering::Equal);
    assert_eq!(version_cmp("2", "1.9.9"), Ordering::Greater);
}

#[test]
fn runtime_download_size_is_bounded_even_without_content_length() {
    assert_eq!(bounded_download_size(10, 5).unwrap(), 15);
    assert!(bounded_download_size(MAX_RUNTIME_DOWNLOAD_BYTES, 1).is_err());
}

#[test]
fn vendor_download_filename_must_be_one_component() {
    assert_eq!(
        validate_download_filename("runtime.tar.gz").unwrap(),
        "runtime.tar.gz"
    );
    for hostile in [
        "",
        ".",
        "..",
        "../runtime.tar.gz",
        "nested/runtime.tar.gz",
        "nested\\runtime.tar.gz",
        "/runtime.tar.gz",
        "runtime\0.tar.gz",
    ] {
        assert!(
            validate_download_filename(hostile).is_err(),
            "hostile vendor filename must fail: {hostile:?}"
        );
    }
}

#[test]
fn test_normalize_version() {
    assert_eq!(normalize_version("v1.0.0"), "1.0.0");
    assert_eq!(normalize_version("1.0.0"), "1.0.0");
    assert_eq!(normalize_version("v22.0.0"), "22.0.0");
    assert_eq!(normalize_version("latest"), "latest");
}

#[test]
fn test_extract_domain() {
    assert_eq!(
        extract_domain("https://nodejs.org/dist/v20.0.0/node.tar.gz"),
        "nodejs.org"
    );
    assert_eq!(extract_domain("https://github.com/foo/bar"), "github.com");
    assert_eq!(
        extract_domain("https://user:secret@example.com/file"),
        "example.com"
    );
    assert_eq!(
        extract_domain("https://example.com?token=secret"),
        "example.com"
    );
    assert_eq!(extract_domain("https://example.com#secret"), "example.com");
    assert_eq!(
        extract_domain("https://example.com:8443/file"),
        "example.com"
    );
    assert_eq!(extract_domain("invalid-url"), "unknown-host");
    assert_eq!(extract_domain("file:///private-path"), "unknown-host");
}

#[test]
fn parse_sha256_digest_accepts_a_vendor_manifest_line() -> Result<()> {
    let digest = "A".repeat(64);
    assert_eq!(
        parse_sha256_digest(
            &format!("{digest}  node-v20.0.0-linux-x64.tar.xz"),
            "nodejs.org"
        )?,
        digest.to_lowercase()
    );
    // Digest-only payloads (go.dev style) are also accepted.
    assert_eq!(
        parse_sha256_digest(&digest, "go.dev")?,
        digest.to_lowercase()
    );
    assert_eq!(
        parse_sha256_digest(&format!("sha256:{digest}"), "GitHub")?,
        digest.to_lowercase()
    );
    Ok(())
}

#[test]
fn parse_sha512_digest_accepts_dotnet_metadata_hashes() -> Result<()> {
    let digest = "B".repeat(128);
    assert_eq!(
        parse_sha512_digest(&digest, "builds.dotnet.microsoft.com")?,
        digest.to_lowercase()
    );
    assert_eq!(
        parse_sha512_digest(&format!("sha512:{digest}"), "builds.dotnet.microsoft.com")?,
        digest.to_lowercase()
    );
    assert!(parse_sha512_digest(&"C".repeat(64), "builds.dotnet.microsoft.com").is_err());
    assert!(parse_sha512_digest("not-a-hash", "builds.dotnet.microsoft.com").is_err());
    Ok(())
}

#[test]
fn is_partial_version_accepts_only_numeric_prefixes() {
    assert!(is_partial_version("20"));
    assert!(is_partial_version("3.12"));
    assert!(is_partial_version("v20"));
    assert!(!is_partial_version("20.10.0"));
    assert!(!is_partial_version("latest"));
    assert!(!is_partial_version("1.22rc1"));
    assert!(!is_partial_version("garbage"));
    assert!(!is_partial_version(""));
    assert!(!is_partial_version("20."));
    assert!(!is_partial_version("1.2.3.4"));
}

#[test]
fn resolve_partial_version_major_only_picks_the_newest_match() {
    let available = ["19.0.0", "20.10.0", "20.1.0", "20.0.0"]
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    assert_eq!(
        resolve_partial_version(&available, "20").as_deref(),
        Some("20.10.0")
    );
}

#[test]
fn resolve_partial_version_minor_picks_the_newest_patch() {
    let available = ["3.12.0", "3.12.7", "3.11.9"]
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    assert_eq!(
        resolve_partial_version(&available, "3.12").as_deref(),
        Some("3.12.7")
    );
}

#[test]
fn resolve_partial_version_passes_exact_versions_through() {
    let available = ["20.10.0", "20.11.0"]
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    assert_eq!(
        resolve_partial_version(&available, "20.10.0").as_deref(),
        Some("20.10.0")
    );
    let extended = ["20.10.0.1".to_owned(), "v20.10.0".to_owned()];
    assert_eq!(
        resolve_partial_version(&extended, "20.10.0").as_deref(),
        Some("20.10.0")
    );
    assert_eq!(resolve_partial_version(&extended[..1], "20.10.0"), None);
}

#[test]
fn resolve_partial_version_returns_none_without_a_match() {
    let available = vec!["19.0.0".to_string()];
    assert_eq!(resolve_partial_version(&available, "20"), None);
    // An exact request missing from the vendor list also misses.
    assert_eq!(resolve_partial_version(&available, "20.0.0"), None);
}

#[test]
fn version_request_preserves_partial_when_catalog_has_only_repeated_prefixes() {
    for malformed in ["vv20.99.0", "VV20.99.0", "vV20.99.0", "Vv20.99.0"] {
        let available = vec![malformed.to_owned()];
        assert_eq!(
            crate::runtimes::resolve_version_request(&available, "20"),
            "20",
            "malformed catalog entry {malformed:?} must not resolve the request"
        );
    }
}

#[test]
fn version_request_selects_valid_release_from_mixed_prefix_catalog() {
    let available = [
        "vv20.99.0",
        "VV20.98.0",
        "vV20.97.0",
        "Vv20.96.0",
        "20.10.0",
        "v20.11.0",
    ]
    .iter()
    .map(ToString::to_string)
    .collect::<Vec<_>>();
    assert_eq!(
        crate::runtimes::resolve_version_request(&available, "20"),
        "20.11.0"
    );
}

#[test]
fn version_request_accepts_single_lowercase_and_uppercase_prefixes() {
    for available in [vec!["v20.10.0".to_owned()], vec!["V20.10.0".to_owned()]] {
        assert_eq!(
            crate::runtimes::resolve_version_request(&available, "20"),
            "20.10.0"
        );
    }
}

#[test]
fn resolve_partial_version_matches_on_component_boundaries() {
    let available = ["3.120.0", "3.12.1"]
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    assert_eq!(
        resolve_partial_version(&available, "3.12").as_deref(),
        Some("3.12.1")
    );
}

#[test]
fn resolve_partial_version_rejects_garbage_input() {
    let available = vec!["20.10.0".to_string()];
    for garbage in ["", "garbage", "20.x", "1.2.3.4", "20-rc"] {
        assert_eq!(
            resolve_partial_version(&available, garbage),
            None,
            "garbage request {garbage:?} must not resolve"
        );
    }
}

#[test]
fn resolve_partial_version_is_order_independent() {
    let ascending = ["20.0.0", "20.10.0"]
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let mut descending = ascending.clone();
    descending.reverse();
    assert_eq!(
        resolve_partial_version(&ascending, "20"),
        resolve_partial_version(&descending, "20")
    );
}

#[test]
fn parse_sha256_digest_rejects_malformed_values() {
    assert!(parse_sha256_digest("not-a-digest", "nodejs.org").is_err());
    assert!(parse_sha256_digest(&"a".repeat(63), "nodejs.org").is_err());
    assert!(parse_sha256_digest(&"z".repeat(64), "nodejs.org").is_err());
}

#[test]
fn pending_runtime_is_neither_listed_activated_nor_removed() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let version = temp.path().join("1.0.0");
    fs::create_dir_all(version.join("bin"))?;
    fs::write(version.join("bin/tool"), b"fixture")?;
    mark_test_runtime_complete(&version)?;
    fs::write(version.join(INSTALL_PENDING_MARKER), b"")?;
    assert!(!is_valid_version_dir(&version));
    assert!(list_installed_versions(temp.path())?.is_empty());
    assert!(activate_version(temp.path(), "1.0.0", Path::new("bin/tool")).is_err());
    assert!(uninstall_version(temp.path(), "1.0.0").is_err());
    assert!(version.exists());
    fs::remove_file(version.join(INSTALL_PENDING_MARKER))?;
    assert!(is_valid_version_dir(&version));
    assert_eq!(list_installed_versions(temp.path())?, vec!["1.0.0"]);
    Ok(())
}

#[test]
fn interrupted_final_directory_is_not_an_install() -> Result<()> {
    let temp = TempDir::new()?;
    let versions = temp.path().join("python");
    let version = versions.join("3.12.0");
    fs::create_dir_all(version.join("bin"))?;
    std::os::unix::fs::symlink("3.12.0", versions.join("current"))?;

    assert!(list_installed_versions(&versions)?.is_empty());
    assert_eq!(get_current_version(&versions), None);
    let error = set_current_version(&versions, "3.12.0").unwrap_err();
    assert!(error.to_string().contains("is not installed"));
    fs::remove_file(versions.join("current"))?;
    let error = uninstall_version(&versions, "3.12.0").unwrap_err();
    assert!(error.to_string().contains("if you own it, move it aside"));
    assert!(version.join("bin").is_dir());
    Ok(())
}

#[test]
fn legacy_runtime_requires_a_contained_executable_and_no_invalid_marker() -> Result<()> {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let temp = TempDir::new()?;
    for (runtime, relative) in [
        ("python", "bin/python3"),
        ("bun", "bun"),
        ("dotnet", "dotnet"),
        ("swift", "usr/bin/swift"),
        ("ripgrep", "bin/rg"),
    ] {
        let versions = temp.path().join(runtime);
        let version = versions.join("1.0.0");
        let launcher = version.join(relative);
        fs::create_dir_all(launcher.parent().unwrap())?;
        let executable = version.join("launcher");
        fs::write(&executable, b"#!/bin/sh\n")?;
        symlink(&executable, &launcher)?;
        assert!(!is_valid_version_dir(&version), "{runtime}");
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755))?;
        assert_eq!(list_installed_versions(&versions)?, ["1.0.0"], "{runtime}");

        let marker = version.join(INSTALL_MARKER);
        symlink(&executable, &marker)?;
        assert!(!is_valid_version_dir(&version), "{runtime}");
        fs::remove_file(&marker)?;
        fs::create_dir(&marker)?;
        assert!(!is_valid_version_dir(&version), "{runtime}");
        fs::remove_dir(&marker)?;
        fs::remove_file(&launcher)?;
        let outside = temp.path().join("outside").join(runtime);
        fs::create_dir_all(outside.parent().unwrap())?;
        fs::rename(&executable, &outside)?;
        symlink(&outside, &launcher)?;
        assert!(!is_valid_version_dir(&version), "{runtime}");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_runtime_requires_a_utf8_runtime_directory_name() -> Result<()> {
    use std::os::unix::ffi::OsStrExt as _;
    let temp = TempDir::new()?;
    let version = temp
        .path()
        .join(std::ffi::OsStr::from_bytes(b"\xff"))
        .join("1.0.0");
    fs::create_dir_all(&version)?;
    assert!(!is_valid_version_dir(&version));
    Ok(())
}

#[test]
fn unavailable_install_destination_reports_the_inspection_error() -> Result<()> {
    let temp = TempDir::new()?;
    let parent = temp.path().join("existing-file");
    fs::write(&parent, b"unchanged")?;
    let error = require_unoccupied_install_destination(&parent.join("1.0.0")).unwrap_err();
    assert!(error.to_string().contains("left untouched"));
    assert_eq!(
        error.downcast_ref::<io::Error>().unwrap().kind(),
        io::ErrorKind::NotADirectory
    );
    assert_eq!(fs::read(parent)?, b"unchanged");
    Ok(())
}

#[test]
fn activation_and_removal_share_a_mutation_lease() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let version = temp.path().join("1.0.0");
    fs::create_dir(&version)?;
    let lease = try_lock_runtime_file(temp.path(), ".mutation.lock")?;
    assert!(set_current_version(temp.path(), "1.0.0").is_err());
    assert!(uninstall_version(temp.path(), "1.0.0").is_err());
    assert!(version.exists());
    drop(lease);
    prepare_runtime_fixture(&version, &version, "1.0.0")?;
    set_current_version(temp.path(), "1.0.0")?;
    assert!(uninstall_version(temp.path(), "1.0.0").is_err());
    assert!(version.exists());
    Ok(())
}

#[test]
fn runtime_lease_release_is_not_delayed_by_a_duplicate_descriptor() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let lease = try_lock_runtime_file(temp.path(), ".mutation.lock")?;
    let inherited = lease.file.try_clone()?;
    drop(lease);
    let _next = try_lock_runtime_file(temp.path(), ".mutation.lock")?;
    drop(inherited);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn runtime_lease_drop_reports_os_fault_without_unlocking_another_owner() -> anyhow::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::fmt::MakeWriter;

    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl<'a> MakeWriter<'a> for Capture {
        type Writer = <Mutex<Vec<u8>> as MakeWriter<'a>>::Writer;

        fn make_writer(&'a self) -> Self::Writer {
            MakeWriter::make_writer(self.0.as_ref())
        }
    }

    let temp = TempDir::new()?;
    let lease = try_lock_runtime_file(temp.path(), ".mutation.lock")?;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_PATH)
        .open(temp.path().join(".mutation.lock"))?;
    assert_eq!(file.metadata()?.ino(), lease.file.metadata()?.ino());
    let captured = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .without_time()
        .with_ansi(false)
        .with_writer(Capture(Arc::clone(&captured)))
        .finish();
    // O_PATH remains a valid owned handle, but cannot unlock. Inject it only into this fault fixture.
    tracing::subscriber::with_default(subscriber, || drop(RuntimeLease { file }));
    let log = String::from_utf8(captured.lock().unwrap().clone())?;
    assert!(log.contains("WARN"));
    assert!(log.contains("Failed to release runtime lease"));
    assert!(log.contains(&io::Error::from_raw_os_error(nix::libc::EBADF).to_string()));

    let error = try_lock_runtime_file(temp.path(), ".mutation.lock")
        .expect_err("failed unlock must preserve the real owner's lease");
    assert!(matches!(
        error.downcast_ref::<fs::TryLockError>(),
        Some(fs::TryLockError::WouldBlock)
    ));
    drop(lease);
    let _next = try_lock_runtime_file(temp.path(), ".mutation.lock")?;
    Ok(())
}

#[test]
fn runtime_install_lease_excludes_concurrent_recovery() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let lease = try_lock_runtime_install(temp.path(), "1.0.0")?;
    assert!(try_lock_runtime_install(temp.path(), "1.0.0").is_err());
    drop(lease);
    let _next = try_lock_runtime_install(temp.path(), "1.0.0")?;
    Ok(())
}

#[tokio::test]
async fn gzip_explicit_budget_covers_the_complete_decompressed_stream() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let raw = tar_archive(tar::EntryType::Regular);
    let length = u64::try_from(raw.len())?;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    std::io::Write::write_all(&mut encoder, &raw)?;
    let archive = temp.path().join("runtime.tar.gz");
    fs::write(&archive, encoder.finish()?)?;
    for (name, budget, accepted) in [
        ("below", length - 1, false),
        ("exact", length, true),
        ("above", length + 1, true),
    ] {
        let output = temp.path().join(name);
        let result = extract_tar_gz_with_budget(&archive, &output, 1, budget).await;
        if accepted {
            result.expect("complete archive within its finite budget");
            assert_eq!(fs::read(output.join("bin/tool"))?, b"tool");
        } else {
            let error = result.expect_err("even one byte beyond the stream budget must refuse");
            assert!(format!("{error:#}").contains("configured limit"));
        }
    }
    assert_eq!(MAX_DECOMPRESSED_BYTES, 2 * 1024 * 1024 * 1024);
    let default_output = temp.path().join("default");
    extract_tar_gz(&archive, &default_output, 1).await?;
    assert_eq!(fs::read(default_output.join("bin/tool"))?, b"tool");
    Ok(())
}

#[test]
fn gzip_finalization_rejects_invalid_streams() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let mut raw = tar_archive(tar::EntryType::Regular);
    raw.resize(raw.len() + 64 * 1024, 0);
    let encode = |bytes: &[u8]| -> anyhow::Result<Vec<u8>> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut encoder, bytes)?;
        Ok(encoder.finish()?)
    };
    let valid = encode(&raw)?;
    let archive_path = temp.path().join("runtime.tar.gz");
    fs::write(&archive_path, &valid)?;
    extract_component_tar_gz(
        &archive_path,
        &temp.path().join("valid"),
        MAX_DECOMPRESSED_BYTES,
        &|path| stripped_archive_path(path, 1),
    )?;
    assert_eq!(fs::read(temp.path().join("valid/bin/tool"))?, b"tool");

    let mut crc = valid.clone();
    let crc_offset = crc.len() - 8;
    crc[crc_offset] ^= 1;
    let mut size = valid.clone();
    let size_offset = size.len() - 1;
    size[size_offset] ^= 1;
    let mut truncated = valid.clone();
    truncated.truncate(truncated.len() - 8);
    let mut extra_member = valid;
    extra_member.extend_from_slice(&crc);
    for (name, bytes) in [
        ("crc", crc),
        ("size", size),
        ("truncated", truncated),
        ("extra-member", extra_member),
    ] {
        fs::write(&archive_path, bytes)?;
        assert!(
            extract_component_tar_gz(
                &archive_path,
                &temp.path().join(name),
                MAX_DECOMPRESSED_BYTES,
                &|path| stripped_archive_path(path, 1),
            )
            .is_err(),
            "invalid gzip {name} must be rejected"
        );
    }
    Ok(())
}

#[test]
fn gzip_finalization_charges_post_tar_output_to_budget() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let mut raw = tar_archive(tar::EntryType::Regular);
    let budget = u64::try_from(raw.len() + 512)?;
    raw.resize(raw.len() + 64 * 1024, 0);
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    std::io::Write::write_all(&mut encoder, &raw)?;
    let archive_path = temp.path().join("runtime.tar.gz");
    fs::write(&archive_path, encoder.finish()?)?;
    assert!(
        extract_component_tar_gz(&archive_path, &temp.path().join("out"), budget, &|path| {
            stripped_archive_path(path, 1)
        },)
        .is_err(),
        "output after TAR termination must still consume the decompression budget"
    );
    Ok(())
}

fn tar_archive_with_symlink(target: &str) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut builder = tar::Builder::new(&mut bytes);

    let mut file_header = tar::Header::new_gnu();
    file_header.set_entry_type(tar::EntryType::Regular);
    file_header.set_mode(0o755);
    file_header.set_size(4);
    file_header.set_cksum();
    builder.append_data(&mut file_header, "runtime/lib/tool", &b"tool"[..])?;

    let mut link_header = tar::Header::new_gnu();
    link_header.set_entry_type(tar::EntryType::Symlink);
    link_header.set_mode(0o755);
    link_header.set_size(0);
    link_header.set_link_name(target)?;
    link_header.set_cksum();
    builder.append_data(&mut link_header, "runtime/bin/tool", std::io::empty())?;
    builder.finish()?;
    drop(builder);
    Ok(bytes)
}

#[tokio::test]
async fn tar_gz_extraction_rejects_escaping_symlinks() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let archive_path = temp.path().join("runtime.tar.gz");
    let gz = {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut encoder, &tar_archive_with_symlink("../../outside")?)?;
        encoder.finish()?
    };
    fs::write(&archive_path, gz)?;

    let error = extract_tar_gz(&archive_path, temp.path().join("out").as_path(), 1)
        .await
        .expect_err("escaping symlink entries must be rejected");
    assert!(
        error
            .to_string()
            .contains("escapes the extraction directory")
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn tar_gz_extraction_rejects_composed_symlink_escape() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    fs::write(temp.path().join("victim"), b"untouched")?;
    let archive_path = temp.path().join("runtime.tar.gz");
    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut builder = tar::Builder::new(encoder);
    for (name, target) in [
        ("runtime/a", "."),
        ("runtime/usr/bin/swift", "../../a/../victim"),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_mode(0o777);
        header.set_size(0);
        header.set_link_name(target)?;
        header.set_cksum();
        builder.append_data(&mut header, name, std::io::empty())?;
    }
    fs::write(&archive_path, builder.into_inner()?.finish()?)?;
    let error = extract_tar_gz(&archive_path, &temp.path().join("out"), 1)
        .await
        .expect_err("composed escape must fail");
    assert!(
        error
            .to_string()
            .contains("escapes the extraction directory")
    );
    assert_eq!(fs::read(temp.path().join("victim"))?, b"untouched");
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn tar_gz_extraction_accepts_internal_symlinks() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let archive_path = temp.path().join("runtime.tar.gz");
    let gz = {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut encoder, &tar_archive_with_symlink("../lib/tool")?)?;
        encoder.finish()?
    };
    fs::write(&archive_path, gz)?;

    let output = temp.path().join("out");
    extract_tar_gz(&archive_path, &output, 1).await?;
    assert_eq!(fs::read(output.join("bin/tool"))?, b"tool");
    assert!(
        fs::symlink_metadata(output.join("bin/tool"))?
            .file_type()
            .is_symlink()
    );
    Ok(())
}

#[tokio::test]
async fn tar_xz_extraction_accepts_regular_files() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let archive_path = temp.path().join("runtime.tar.xz");
    let mut compressed = Vec::new();
    lzma_rs::xz_compress(
        &mut std::io::Cursor::new(tar_archive(tar::EntryType::Regular)),
        &mut compressed,
    )?;
    fs::write(&archive_path, compressed)?;

    extract_tar_xz(&archive_path, temp.path().join("out").as_path(), 1).await?;
    assert_eq!(fs::read(temp.path().join("out/bin/tool"))?, b"tool");
    Ok(())
}

#[test]
fn archive_identity_reports_size_and_digest() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let path = temp.path().join("artifact.bin");
    fs::write(&path, b"abc")?;
    let (bytes, digest) = archive_identity(&path);
    assert_eq!(bytes, 3);
    assert_eq!(
        digest,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    Ok(())
}

#[tokio::test]
async fn decompression_failure_reports_the_archive_identity() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let archive_path = temp.path().join("runtime.tar.xz");
    fs::write(
        &archive_path,
        b"not an xz stream, but long enough to attempt decoding",
    )?;
    let error = extract_tar_xz(&archive_path, temp.path().join("out").as_path(), 1)
        .await
        .expect_err("garbage archive must fail");
    let message = format!("{error:#}");
    assert!(
        message.contains("Failed to decompress XZ archive"),
        "{message}"
    );
    assert!(message.contains("bytes="), "{message}");
    assert!(message.contains("sha256="), "{message}");
    assert!(message.contains("runtime.tar.xz"), "{message}");
    assert!(
        message.contains(
            "bytes=53 sha256=3ae02d12460688961d71ac07139d60958c636c8656d1b7f714809d49b4ae1116)"
        ),
        "{message}"
    );
    Ok(())
}

/// System-encoded fixtures exercise single and multi-block streams with
/// no check, CRC64, and SHA-256 through the runtime extraction path.
#[test]
fn xz_stream_variants_decode_through_the_extraction_path() {
    let fixtures: [(&str, &[u8]); 5] = [
        (
            "single-block/crc64",
            include_bytes!("../../../tests/data/xz-subset/single-block-crc64.tar.xz"),
        ),
        (
            "single-block/no-check",
            include_bytes!("../../../tests/data/xz-subset/single-block-none.tar.xz"),
        ),
        (
            "multi-block/crc64",
            include_bytes!("../../../tests/data/xz-subset/multi-block-crc64.tar.xz"),
        ),
        (
            "single-block/sha256",
            include_bytes!("../../../tests/data/xz-subset/single-block-sha256.tar.xz"),
        ),
        (
            "multi-block/sha256",
            include_bytes!("../../../tests/data/xz-subset/multi-block-sha256.tar.xz"),
        ),
    ];
    for (label, bytes) in fixtures {
        let temp = TempDir::new().expect("fixture directory");
        let archive_path = temp.path().join("variant.tar.xz");
        fs::write(&archive_path, bytes).expect("write fixture");
        let dest = temp.path().join("out");
        let select = |path: &Path| -> Result<Option<PathBuf>> { Ok(Some(path.to_path_buf())) };
        extract_component_tar_xz(&archive_path, &dest, MAX_DECOMPRESSED_BYTES, &select)
            .unwrap_or_else(|error| panic!("{label} failed to decode: {error:#}"));
        let mut names: Vec<String> = fs::read_dir(&dest)
            .expect("output directory")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        assert_eq!(names.len(), 3, "{label} extracted {names:?}");
        assert_eq!(names, ["file-1.txt", "file-2.txt", "file-3.txt"], "{label}");
        for (name, first, repeated) in [
            (
                "file-1.txt",
                "omg xz fixture file 1\n",
                "repeated line for block splitting 1\n",
            ),
            (
                "file-2.txt",
                "omg xz fixture file 2\n",
                "repeated line for block splitting 2\n",
            ),
            (
                "file-3.txt",
                "omg xz fixture file 3\n",
                "repeated line for block splitting 3\n",
            ),
        ] {
            let expected = format!("{first}{}", repeated.repeat(400));
            assert_eq!(
                fs::read(dest.join(name)).expect("extracted fixture"),
                expected.as_bytes(),
                "{label} {name}"
            );
        }
        assert!(
            names.iter().all(|name| name.starts_with("file-")),
            "{label} extracted unexpected names: {names:?}"
        );
    }
}

/// A corrupt SHA-256 check must fail before any tar entry is published.
#[test]
fn corrupt_xz_sha256_check_is_rejected_before_tar_extraction() {
    let mut bytes =
        include_bytes!("../../../tests/data/xz-subset/single-block-sha256.tar.xz").to_vec();
    let check_byte = bytes.len() - 32;
    bytes[check_byte] ^= 1;
    let temp = TempDir::new().expect("fixture directory");
    let archive_path = temp.path().join("variant.tar.xz");
    fs::write(&archive_path, bytes).expect("write corrupt fixture");
    let dest = temp.path().join("out");
    let select = |path: &Path| -> Result<Option<PathBuf>> { Ok(Some(path.to_path_buf())) };
    let error = extract_component_tar_xz(&archive_path, &dest, MAX_DECOMPRESSED_BYTES, &select)
        .expect_err("corrupt SHA-256 check must not be admitted");
    let message = format!("{error:#}");
    assert!(message.contains("invalid block checksum"), "{message}");
    assert!(message.contains("variant.tar.xz"), "{message}");
    assert!(
        fs::read_dir(dest)
            .expect("output directory")
            .next()
            .is_none()
    );
}

#[test]
fn concurrent_downloads_with_identical_names_keep_independent_contents() -> anyhow::Result<()> {
    let versions = TempDir::new()?;
    for filename in ["bun-linux-x64.zip", "deno-x86_64-unknown-linux-gnu.zip"] {
        let first = begin_download(versions.path())?;
        let second = begin_download(versions.path())?;
        let first_path = first.path().join(filename);
        let second_path = second.path().join(filename);
        fs::write(&first_path, b"verified first version")?;
        fs::write(&second_path, b"verified second version")?;

        assert_ne!(first_path, second_path);
        assert_eq!(fs::read(&first_path)?, b"verified first version");
        assert!(list_installed_versions(versions.path())?.is_empty());
        drop(first);
        assert!(!first_path.exists());
        assert_eq!(fs::read(&second_path)?, b"verified second version");
        drop(second);
        assert!(!second_path.exists());
    }
    assert_eq!(fs::read_dir(versions.path())?.count(), 0);
    Ok(())
}

#[tokio::test]
async fn cancelled_download_removes_only_its_own_directory() -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const BODY: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/";
    let versions = TempDir::new()?;
    let surviving = begin_download(versions.path())?;
    let survivor_path = surviving.path().join("runtime.zip");
    fs::write(&survivor_path, b"verified")?;
    for slow in [true, false] {
        let cancelled = begin_download(versions.path())?;
        let cancelled_path = cancelled.path().to_path_buf();
        let dest = cancelled_path.join("runtime.zip");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/archive", listener.local_addr()?);
        let (_release_completion, mut completion) = tokio::sync::oneshot::channel::<()>();
        let mut servers = tokio::task::JoinSet::new();
        servers.spawn(async move {
            let (mut socket, _) = listener.accept().await?;
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                anyhow::ensure!(header.len() < 4096, "fixture header too large");
                header.push(socket.read_u8().await?);
            }
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\nConnection: close\r\n\r\n")
                .await?;
            for (offset, byte) in BODY.iter().enumerate() {
                if slow && offset == 32 {
                    (&mut completion).await?;
                }
                socket.write_all(&[*byte]).await?;
                if slow {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            }
            Ok::<_, anyhow::Error>(())
        });
        let request_dest = dest.clone();
        let mut transfers = tokio::task::JoinSet::new();
        transfers.spawn(async move {
            let client = reqwest::Client::builder()
                .no_proxy()
                .read_timeout(std::time::Duration::from_secs(5))
                .build()?;
            let result = stream_runtime_download_to_temp::<Sha256, _, _>(
                "fixture",
                |_| async { Ok(client.get(&url).send().await?) },
                &request_dest,
            )
            .await?;
            Ok::<_, anyhow::Error>((cancelled, result))
        });
        if slow {
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                loop {
                    let mut positive = false;
                    for entry in fs::read_dir(&cancelled_path)? {
                        let bytes = fs::read(entry?.path())?;
                        if bytes.len() >= 4 {
                            assert!(bytes.len() <= 32);
                            assert_eq!(bytes, BODY[..bytes.len()]);
                            positive = true;
                        }
                    }
                    if positive {
                        break Ok::<_, anyhow::Error>(());
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("at least four body bytes must arrive before cancellation")?;
            assert!(!dest.exists());
            tokio::time::timeout(std::time::Duration::from_millis(200), transfers.join_next())
                .await
                .expect_err(
                    "progressing response with held completion must exceed the outer deadline",
                );
            let files = fs::read_dir(&cancelled_path)?.collect::<std::io::Result<Vec<_>>>()?;
            assert_eq!(files.len(), 1);
            let prefix = fs::read(files[0].path())?;
            assert!(prefix.len() >= 4 && prefix.len() <= 32);
            assert_eq!(prefix, BODY[..prefix.len()]);
            transfers.abort_all();
            servers.abort_all();
            assert!(
                transfers
                    .join_next()
                    .await
                    .unwrap()
                    .expect_err("task must be cancelled")
                    .is_cancelled()
            );
            assert!(!cancelled_path.exists());
            assert!(!dest.exists());
            assert!(
                servers
                    .join_next()
                    .await
                    .unwrap()
                    .expect_err("fixture must be cancelled")
                    .is_cancelled()
            );
        } else {
            let (owner, (temporary, digest)) =
                tokio::time::timeout(std::time::Duration::from_secs(5), transfers.join_next())
                    .await
                    .expect("fast body must complete")
                    .expect("transfer task must exist")??;
            assert_eq!(fs::read(&temporary)?, BODY);
            assert_eq!(
                digest,
                "e5b38ac5aa22fee56fe7095e076e74c03ce60d2ea43b818d0f7b4252faf32e5a"
            );
            drop(temporary);
            assert_eq!(fs::read_dir(owner.path())?.count(), 0);
            drop(owner);
            servers.join_next().await.unwrap()??;
        }
        assert_eq!(fs::read(&survivor_path)?, b"verified");
    }
    Ok(())
}

#[test]
fn staged_install_publishes_marker_on_success() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let versions_dir = temp.path().join("versions");
    let version_dir = versions_dir.join("1.0.0");

    let staging = begin_staged_install(&versions_dir)?;
    fs::write(staging.path().join("bin"), "binary")?;
    prepare_runtime_fixture(staging.path(), &version_dir, "1.0.0")?;
    complete_staged_install(&staging, &version_dir, "1.0.0")?;

    assert!(version_dir.join("bin").is_file());
    assert_eq!(fs::read(version_dir.join("bin"))?, b"binary");
    assert_eq!(
        fs::read_to_string(version_dir.join(INSTALL_MARKER))?,
        "1.0.0\n"
    );
    assert_eq!(
        list_installed_versions(&versions_dir)?,
        vec!["1.0.0".to_string()]
    );
    Ok(())
}

#[test]
fn interrupted_staged_install_leaves_no_version_or_staging_entry() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let versions_dir = temp.path().join("versions");
    let version_dir = versions_dir.join("1.0.0");

    let staging_path;
    {
        let staging = begin_staged_install(&versions_dir)?;
        staging_path = staging.path().to_path_buf();
        fs::write(staging.path().join("bin"), "partial")?;
        // Simulate an interrupted install: staging drops without publishing.
    }

    assert!(!staging_path.exists());
    assert_eq!(fs::read_dir(&versions_dir)?.count(), 0);
    assert!(!version_dir.exists());
    assert!(list_installed_versions(&versions_dir)?.is_empty());
    Ok(())
}

#[test]
fn staged_install_refuses_to_clobber_an_existing_version() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let versions_dir = temp.path().join("versions");
    let version_dir = versions_dir.join("1.0.0");
    fs::create_dir_all(&version_dir)?;

    let staging = begin_staged_install(&versions_dir)?;
    prepare_runtime_fixture(staging.path(), &version_dir, "1.0.0")?;
    let error = complete_staged_install(&staging, &version_dir, "1.0.0")
        .expect_err("must refuse to publish over an existing version");
    assert!(error.to_string().contains("if you own it, move it aside"));
    assert_eq!(
        error.downcast_ref::<rustix::io::Errno>(),
        Some(&rustix::io::Errno::EXIST)
    );
    assert!(version_dir.is_dir());
    assert!(fs::read_dir(&version_dir)?.next().is_none());
    assert!(staging.path().join(INSTALL_MARKER).is_file());
    Ok(())
}

#[test]
fn staged_install_collision_preserves_a_completed_version_and_its_diagnostic() -> Result<()> {
    let temp = TempDir::new()?;
    let version = temp.path().join("1.0.0");
    fs::create_dir(&version)?;
    mark_test_runtime_complete(&version)?;
    fs::write(version.join("payload"), b"prior runtime bytes")?;
    let staging = begin_staged_install(temp.path())?;
    prepare_runtime_fixture(staging.path(), &version, "1.0.0")?;

    let error = complete_staged_install(&staging, &version, "1.0.0").unwrap_err();
    assert_eq!(
        error.to_string(),
        format!(
            "Failed to publish runtime installation at {}",
            version.display()
        )
    );
    assert_eq!(
        error.downcast_ref::<rustix::io::Errno>(),
        Some(&rustix::io::Errno::EXIST)
    );
    assert_eq!(fs::read(version.join("payload"))?, b"prior runtime bytes");
    assert!(is_valid_version_dir(&version));
    Ok(())
}

#[test]
fn replace_staged_install_swaps_the_published_directory() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let versions_dir = temp.path().join("versions");
    let version_dir = versions_dir.join("1.0.0");
    fs::create_dir_all(&version_dir)?;
    fs::write(version_dir.join("bin"), "old")?;
    mark_test_runtime_complete(&version_dir)?;

    let staging = begin_staged_install(&versions_dir)?;
    fs::write(staging.path().join("bin"), "new")?;
    prepare_runtime_fixture(staging.path(), &version_dir, "1.0.0")?;
    replace_staged_install(&staging, &version_dir, "1.0.0")?;

    assert_eq!(fs::read_to_string(staging.path().join("bin"))?, "old");
    assert_eq!(fs::read_to_string(version_dir.join("bin"))?, "new");
    assert_eq!(
        fs::read_to_string(version_dir.join(INSTALL_MARKER))?,
        "1.0.0\n"
    );
    assert_eq!(
        list_installed_versions(&versions_dir)?,
        vec!["1.0.0".to_string()]
    );
    let retired_path = staging.path().to_path_buf();
    drop(staging);
    assert!(!retired_path.exists());
    assert_eq!(fs::read_to_string(version_dir.join("bin"))?, "new");
    Ok(())
}

#[test]
fn replace_staged_install_preserves_trees_when_exchange_fails() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let version_dir = temp.path().join("1.0.0");
    fs::create_dir(&version_dir)?;
    fs::write(version_dir.join("bin"), "old")?;
    mark_test_runtime_complete(&version_dir)?;
    let staging = begin_staged_install(&version_dir)?;
    fs::write(staging.path().join("bin"), "new")?;
    prepare_runtime_fixture(staging.path(), &version_dir, "1.0.0")?;

    replace_staged_install(&staging, &version_dir, "1.0.0")
        .expect_err("cannot exchange a directory with its descendant");

    assert_eq!(fs::read_to_string(version_dir.join("bin"))?, "old");
    assert_eq!(fs::read_to_string(staging.path().join("bin"))?, "new");
    Ok(())
}

#[test]
#[cfg(unix)]
fn copy_regular_tree_rejects_symlinks() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let src = temp.path().join("src");
    let dest = temp.path().join("dest");
    fs::create_dir_all(src.join("nested/deeper"))?;
    fs::write(src.join("root.bin"), b"root\0payload")?;
    fs::write(src.join("nested/deeper/tool"), b"nested\xffpayload")?;
    copy_regular_tree(&src, &dest, false)?;
    assert_eq!(fs::read(dest.join("root.bin"))?, b"root\0payload");
    assert_eq!(
        fs::read(dest.join("nested/deeper/tool"))?,
        b"nested\xffpayload"
    );
    std::os::unix::fs::symlink("/tmp", src.join("link"))?;

    let error = copy_regular_tree(&src, &dest, false).expect_err("symlinks must be rejected");
    assert!(error.to_string().contains("symlink or special file"));
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn zip_extraction_strips_special_permission_bits() -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let temp = TempDir::new()?;
    let archive_path = temp.path().join("runtime.zip");
    let file = File::create(&archive_path)?;
    let mut archive = zip::ZipWriter::new(file);
    let options = zip::write::SimpleFileOptions::default().external_attributes(0o106_755 << 16);
    archive.start_file("runtime/bin/tool", options)?;
    archive.write_all(b"tool")?;
    archive.finish()?;

    {
        let mut fixture = zip::ZipArchive::new(File::open(&archive_path)?)?;
        let archived_mode = fixture.by_index(0)?.external_attributes() >> 16;
        assert_eq!(
            archived_mode & 0o6000,
            0o6000,
            "fixture must contain setuid and setgid bits"
        );
    }

    let destination = temp.path().join("destination");
    extract_zip(&archive_path, &destination, 1).await?;
    assert_eq!(
        fs::read(destination.join("bin/tool"))?,
        b"tool",
        "ZIP extraction must preserve file contents"
    );
    let mode = fs::metadata(destination.join("bin/tool"))?
        .permissions()
        .mode();
    assert_eq!(mode & 0o7000, 0, "special mode bits must be stripped");
    assert_eq!(mode & 0o777, 0o755);
    Ok(())
}

#[tokio::test]
async fn zip_extraction_reports_unsafe_entry_name() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let archive_path = temp.path().join("runtime.zip");
    let mut archive = zip::ZipWriter::new(File::create(&archive_path)?);
    archive.start_file("../outside-tool", zip::write::SimpleFileOptions::default())?;
    archive.write_all(b"must not extract")?;
    archive.finish()?;

    let destination = temp.path().join("destination");
    let error = extract_zip(&archive_path, &destination, 0)
        .await
        .expect_err("parent entry must be refused");
    assert_eq!(
        error.to_string(),
        "Unsafe path in runtime ZIP archive: ../outside-tool"
    );
    assert!(!temp.path().join("outside-tool").exists());
    Ok(())
}

#[tokio::test]
async fn zip_extraction_reports_cp437_parent_entry_name() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let archive_path = temp.path().join("runtime.zip");
    let mut archive = zip::ZipWriter::new(File::create(&archive_path)?);
    archive.start_file("../cafe", zip::write::SimpleFileOptions::default())?;
    archive.write_all(b"must not extract")?;
    archive.finish()?;

    let mut bytes = fs::read(&archive_path)?;
    let name_positions: Vec<_> = bytes
        .windows(b"../cafe".len())
        .enumerate()
        .filter_map(|(index, window)| (window == b"../cafe").then_some(index))
        .collect();
    assert_eq!(name_positions.len(), 2, "local and central ZIP names");
    for index in name_positions {
        bytes[index + 6] = 0x82;
    }
    fs::write(&archive_path, bytes)?;
    {
        let mut fixture = zip::ZipArchive::new(File::open(&archive_path)?)?;
        assert_eq!(fixture.len(), 1);
        let entry = fixture.by_index(0)?;
        assert_eq!(entry.name_raw(), b"../caf\x82");
        assert!(std::str::from_utf8(entry.name_raw()).is_err());
        assert_eq!(entry.name()?, "../café");
    }

    let destination = temp.path().join("destination");
    let error = extract_zip(&archive_path, &destination, 0)
        .await
        .expect_err("CP437 parent entry must be refused");
    assert_eq!(
        error.to_string(),
        "Unsafe path in runtime ZIP archive: ../café"
    );
    assert!(!temp.path().join("café").exists());
    assert_eq!(fs::read_dir(&destination)?.count(), 0);
    Ok(())
}

#[test]
fn test_list_installed_versions_empty() {
    let temp = TempDir::new().unwrap();
    let versions = list_installed_versions(temp.path()).unwrap();
    assert!(versions.is_empty());
}

#[test]
fn test_list_installed_versions() {
    let temp = TempDir::new().unwrap();
    fs::create_dir(temp.path().join("1.0.0")).unwrap();
    fs::create_dir(temp.path().join("2.0.0")).unwrap();
    fs::create_dir(temp.path().join("10.0.0")).unwrap();
    fs::create_dir(temp.path().join("current")).unwrap(); // Should be excluded
    for name in ["1.0.0", "2.0.0", "10.0.0", "current"] {
        mark_test_runtime_complete(&temp.path().join(name)).unwrap();
    }

    let versions = list_installed_versions(temp.path()).unwrap();
    assert_eq!(versions, ["10.0.0", "2.0.0", "1.0.0"]);
}

#[test]
fn synthetic_test_runtime_is_not_installed_or_activatable() {
    let temp = TempDir::new().unwrap();
    let synthetic = temp.path().join("3.12.0");
    fs::create_dir(&synthetic).unwrap();
    mark_test_runtime_complete(&synthetic).unwrap();
    fs::write(synthetic.join(TEST_RUNTIME_MARKER), "synthetic\n").unwrap();

    assert!(list_installed_versions(temp.path()).unwrap().is_empty());
    let error = set_current_version(temp.path(), "3.12.0").unwrap_err();
    assert!(error.to_string().contains("valid directory"));
}

#[test]
#[cfg(unix)]
fn version_listing_and_activation_reject_symlinked_version_dirs() {
    let temp = TempDir::new().unwrap();
    fs::create_dir(temp.path().join("real")).unwrap();
    mark_test_runtime_complete(&temp.path().join("real")).unwrap();
    std::os::unix::fs::symlink("real", temp.path().join("1.0.0")).unwrap();
    fs::write(temp.path().join("2.0.0"), b"not a directory").unwrap();

    let versions = list_installed_versions(temp.path()).unwrap();
    assert_eq!(versions, vec!["real".to_string()]);

    let error = set_current_version(temp.path(), "1.0.0").unwrap_err();
    assert!(error.to_string().contains("valid directory"));
}

#[test]
fn test_get_current_version_none() {
    let temp = TempDir::new().unwrap();
    assert!(get_current_version(temp.path()).is_none());
}

#[test]
#[cfg(unix)]
fn current_version_rejects_missing_or_external_targets() {
    let temp = TempDir::new().unwrap();
    fs::create_dir(temp.path().join("1.0.0")).unwrap();
    let current = temp.path().join("current");
    mark_test_runtime_complete(&temp.path().join("1.0.0")).unwrap();

    std::os::unix::fs::symlink("missing", &current).unwrap();
    assert!(get_current_version(temp.path()).is_none());
    fs::remove_file(&current).unwrap();

    let outside_root = TempDir::new().unwrap();
    let outside = outside_root.path().join("1.0.0");
    fs::create_dir(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, &current).unwrap();
    assert!(get_current_version(temp.path()).is_none());
}

#[test]
#[cfg(unix)]
fn switching_current_version_replaces_the_existing_link() {
    let temp = TempDir::new().unwrap();
    let first_version = temp.path().join("1.0.0");
    let second_version = temp.path().join("2.0.0");
    fs::create_dir(&first_version).unwrap();
    fs::create_dir(&second_version).unwrap();

    prepare_runtime_fixture(&first_version, &first_version, "1.0.0").unwrap();
    prepare_runtime_fixture(&second_version, &second_version, "2.0.0").unwrap();

    set_current_version(temp.path(), "1.0.0").unwrap();
    set_current_version(temp.path(), "2.0.0").unwrap();

    assert_eq!(
        fs::read_link(temp.path().join("current")).unwrap(),
        second_version
    );
    assert_eq!(get_current_version(temp.path()), Some("2.0.0".to_string()));
    assert!(first_version.is_dir());
}

#[test]
#[cfg(unix)]
fn missing_version_preserves_the_current_link() {
    let temp = TempDir::new().unwrap();
    let installed_version = temp.path().join("1.0.0");
    fs::create_dir(&installed_version).unwrap();
    prepare_runtime_fixture(&installed_version, &installed_version, "1.0.0").unwrap();
    set_current_version(temp.path(), "1.0.0").unwrap();

    let error = set_current_version(temp.path(), "2.0.0").unwrap_err();

    assert!(error.to_string().contains("is not installed"));
    assert_eq!(
        fs::read_link(temp.path().join("current")).unwrap(),
        installed_version
    );
}

#[test]
#[cfg(unix)]
fn activation_refuses_to_replace_a_regular_file() {
    let temp = TempDir::new().unwrap();
    fs::create_dir(temp.path().join("1.0.0")).unwrap();
    let current_path = temp.path().join("current");
    fs::write(&current_path, "sentinel").unwrap();
    let version = temp.path().join("1.0.0");
    prepare_runtime_fixture(&version, &version, "1.0.0").unwrap();

    let error = set_current_version(temp.path(), "1.0.0").unwrap_err();

    assert!(
        error
            .to_string()
            .contains("Refusing to replace non-symlink")
    );
    assert_eq!(fs::read_to_string(current_path).unwrap(), "sentinel");
}

#[test]
fn set_current_version_rejects_missing_versions() {
    let temp = TempDir::new().unwrap();
    let error = set_current_version(temp.path(), "1.0.0").unwrap_err();
    assert!(error.to_string().contains("is not installed"));
}

#[cfg(unix)]
#[test]
fn activation_without_advisory_authority_preserves_current_link() -> Result<()> {
    let root = TempDir::new()?;
    let versions = root.path().join("versions/node");
    let previous = versions.join("20.0.0");
    let candidate = versions.join("24.22.3");
    fs::create_dir_all(previous.join("bin"))?;
    fs::create_dir_all(candidate.join("bin"))?;
    fs::write(candidate.join("bin/node"), b"unreviewed executable bytes")?;
    mark_test_runtime_complete(&candidate)?;
    std::os::unix::fs::symlink(&previous, versions.join("current"))?;
    let error = set_current_version(&versions, "24.22.3")
        .expect_err("an installation without advisory authority must not become active");
    assert!(format!("{error:#}").to_lowercase().contains("advisory"));
    assert_eq!(fs::read_link(versions.join("current"))?, previous);
    Ok(())
}

#[cfg(unix)]
#[test]
fn runtime_path_rejects_a_missing_bin_directory() {
    let temp = tempfile::tempdir().unwrap();
    let version = temp.path().join("20.11.1");
    fs::create_dir(&version).unwrap();
    mark_test_runtime_complete(&version).unwrap();

    assert!(!is_trusted_runtime_dir_chain(
        &version.join("bin"),
        temp.path()
    ));
}

#[cfg(unix)]
#[test]
fn runtime_path_rejects_group_writable_directories() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let bin = temp.path().join("bin");
    fs::create_dir(&bin).unwrap();
    // Keep the boundary trusted until the ancestor case, regardless of umask.
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o775)).unwrap();

    assert!(!is_trusted_runtime_dir_chain(&bin, temp.path()));
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(is_trusted_runtime_dir_chain(&bin, temp.path()));

    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o775)).unwrap();
    assert!(
        !is_trusted_runtime_dir_chain(&bin, temp.path()),
        "a writable ancestor must invalidate the runtime path"
    );
}

#[test]
fn activate_version_requires_a_regular_expected_binary() {
    let temp = TempDir::new().unwrap();
    let version_dir = temp.path().join("1.0.0");
    fs::create_dir_all(version_dir.join("bin")).unwrap();

    let missing = activate_version(temp.path(), "1.0.0", Path::new("bin/node")).unwrap_err();
    assert!(
        missing
            .to_string()
            .contains("Missing required runtime binary")
    );
    assert!(!temp.path().join("current").exists());

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("elsewhere", version_dir.join("bin/node")).unwrap();
        let linked = activate_version(temp.path(), "1.0.0", Path::new("bin/node")).unwrap_err();
        assert!(linked.to_string().contains("regular file"));
        assert!(!temp.path().join("current").exists());
        fs::remove_file(version_dir.join("bin/node")).unwrap();
    }

    fs::write(version_dir.join("bin/node"), b"node").unwrap();
    prepare_runtime_fixture(&version_dir, &version_dir, "1.0.0").unwrap();
    activate_version(temp.path(), "1.0.0", Path::new("bin/node")).unwrap();
    #[cfg(unix)]
    assert_eq!(
        fs::read_link(temp.path().join("current")).unwrap(),
        version_dir
    );
}

#[cfg(unix)]
#[test]
fn linked_runtime_binary_must_resolve_inside_the_version_directory() {
    let temp = TempDir::new().unwrap();
    let version_dir = temp.path().join("3.12.0");
    fs::create_dir_all(version_dir.join("bin")).unwrap();
    fs::write(version_dir.join("bin/python3.12"), b"python").unwrap();
    std::os::unix::fs::symlink("python3.12", version_dir.join("bin/python3")).unwrap();
    prepare_runtime_fixture(&version_dir, &version_dir, "3.12.0").unwrap();

    activate_version_with_linked_binary(temp.path(), "3.12.0", Path::new("bin/python3"))
        .expect("an internal vendor symlink is safe");
    assert_eq!(
        fs::read_link(temp.path().join("current")).unwrap(),
        version_dir
    );

    fs::remove_file(temp.path().join("current")).unwrap();
    fs::remove_file(temp.path().join("3.12.0/bin/python3")).unwrap();
    let outside = temp.path().join("outside-python");
    fs::write(&outside, b"outside").unwrap();
    std::os::unix::fs::symlink(&outside, temp.path().join("3.12.0/bin/python3")).unwrap();

    let error =
        activate_version_with_linked_binary(temp.path(), "3.12.0", Path::new("bin/python3"))
            .expect_err("a vendor link may not escape the version directory");
    assert!(
        error.to_string().contains("escapes version directory"),
        "{error}"
    );
    assert!(!temp.path().join("current").exists());
}

#[test]
#[cfg(not(unix))]
fn activation_fails_explicitly_on_unsupported_platforms() {
    let temp = TempDir::new().unwrap();
    fs::create_dir(temp.path().join("1.0.0")).unwrap();

    let error = set_current_version(temp.path(), "1.0.0").unwrap_err();

    assert!(error.to_string().contains("unsupported on this platform"));
    assert!(!temp.path().join("current").exists());
}

/// Build a gzip bomb: `expanded` bytes of zeros compress to a few KiB.
fn gzip_bomb(expanded: usize) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Read as _;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    std::io::copy(
        &mut std::io::repeat(0u8).take(expanded as u64),
        &mut encoder,
    )
    .unwrap();
    encoder.finish().unwrap()
}

#[test]
fn budgeted_reader_aborts_a_decompression_bomb_during_streaming() {
    let mut legal = BudgetedReader::new(std::io::Cursor::new(b"safe-payload"), 12);
    let mut payload = Vec::new();
    assert_eq!(
        legal
            .read_to_end(&mut payload)
            .expect("payload fits exactly"),
        12
    );
    assert_eq!(payload, b"safe-payload");
    let bomb = gzip_bomb(64 * 1024 * 1024); // 64 MiB of zeros compresses to ~60 KiB
    let decoder = flate2::read::GzDecoder::new(bomb.as_slice());
    let mut reader = BudgetedReader::new(decoder, 1024 * 1024); // 1 MiB budget

    let mut sink = Vec::new();
    let error = reader
        .read_to_end(&mut sink)
        .expect_err("budget must abort the stream");

    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(
        error
            .to_string()
            .contains("configured limit of 1048576 bytes")
    );
    // Allocation stopped at the budget instead of expanding to 64 MiB.
    assert!(sink.len() <= 1024 * 1024 + 64 * 1024);
}

#[test]
fn file_gzip_budget_refuses_excess_and_preserves_exact_limit() -> anyhow::Result<()> {
    let owner = TempDir::new()?;
    let archive = owner.path().join("bounded.gz");
    fs::write(&archive, gzip_bomb(4096))?;
    for budget in [4095, 4096] {
        let decoder = flate2::read::GzDecoder::new(File::open(&archive)?);
        let mut reader = BudgetedReader::new(decoder, budget);
        let mut output = Vec::new();
        let result = reader.read_to_end(&mut output);
        if budget == 4096 {
            assert_eq!(result?, 4096);
            assert_eq!(output, vec![0; 4096]);
        } else {
            let error = result.expect_err("File-backed gzip must reject the first excess byte");
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            assert!(error.to_string().contains("configured limit of 4095 bytes"));
            assert!(output.len() <= usize::try_from(budget)?);
        }
    }
    Ok(())
}

#[test]
fn file_zstd_budget_refuses_excess_and_preserves_exact_limit() -> anyhow::Result<()> {
    let owner = TempDir::new()?;
    let archive = owner.path().join("bounded.zst");
    let payload = vec![b'z'; 4096];
    fs::write(&archive, zstd::stream::encode_all(payload.as_slice(), 1)?)?;
    for budget in [4095, 4096] {
        let decoder = ruzstd::decoding::StreamingDecoder::new(File::open(&archive)?)
            .expect("owned tiny Zstd fixture must decode");
        let mut reader = BudgetedReader::new(decoder, budget);
        let mut output = Vec::new();
        let result = reader.read_to_end(&mut output);
        if budget == 4096 {
            assert_eq!(result?, 4096);
            assert_eq!(output, payload);
        } else {
            let error = result.expect_err("File-backed Zstd must reject the first excess byte");
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            assert!(error.to_string().contains("configured limit of 4095 bytes"));
            assert!(output.len() <= usize::try_from(budget)?);
        }
    }
    Ok(())
}

#[test]
fn budgeted_writer_stops_before_exceeding_cumulative_budget() {
    {
        let mut remaining = 16;
        let mut output = Vec::new();
        let first = copy_with_budget(
            &mut std::io::Cursor::new(b"archive-"),
            &mut output,
            &mut remaining,
        )
        .expect("first payload fits the shared budget");
        let second = copy_with_budget(
            &mut std::io::Cursor::new(b"payload!"),
            &mut output,
            &mut remaining,
        )
        .expect("second payload fits the remaining budget exactly");
        assert_eq!((first, second, remaining), (8, 8, 0));
        assert_eq!(output, b"archive-payload!");
        let error = copy_with_budget(&mut std::io::Cursor::new(b"x"), &mut output, &mut remaining)
            .expect_err("a later copy must share the exhausted budget");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(output, b"archive-payload!");
    }
    let mut remaining = 16;
    let mut output = Vec::new();
    let error = copy_with_budget(
        &mut std::io::Cursor::new(vec![0_u8; 17]),
        &mut output,
        &mut remaining,
    )
    .expect_err("budget must abort before writing excess bytes");

    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(output.len() <= 16);
}

#[test]
fn budgeted_sink_stops_growing_at_the_budget() {
    let mut sink = BudgetedSink::with_budget(16);

    let ok = sink.write(b"payload123").unwrap();
    let cumulative = sink
        .write(b"1234567")
        .expect_err("a write must fit the remaining budget");
    assert_eq!(cumulative.kind(), std::io::ErrorKind::InvalidData);
    let error = sink.write(&[0u8; 32]).expect_err("budget must abort");

    assert_eq!(ok, 10);
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    let payload = sink.into_inner();
    assert_eq!(payload.len(), 10);
    assert_eq!(payload, b"payload123");
}

#[test]
fn budgeted_writer_rejects_excess_without_growing_output() {
    let mut sink = BudgetedWriter::new(Vec::new(), 16);

    let ok = sink.write(b"payload123").unwrap();
    let cumulative = sink
        .write(b"1234567")
        .expect_err("a write must fit the remaining budget");
    assert_eq!(cumulative.kind(), std::io::ErrorKind::Other);
    let error = sink.write(&[0u8; 32]).expect_err("budget must abort");

    assert_eq!(ok, 10);
    assert_eq!(error.kind(), std::io::ErrorKind::Other);
    let payload = sink.into_inner();
    assert_eq!(payload.len(), 10);
    assert_eq!(payload, b"payload123");
}

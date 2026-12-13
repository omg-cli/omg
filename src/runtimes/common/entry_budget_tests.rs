use super::*;
#[tokio::test]
async fn empty_tar_entry_flood_is_rejected_even_when_selection_skips_everything() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let archive_path = directory.path().join("empty-flood.tar.gz");
    let encoder =
        flate2::write::GzEncoder::new(File::create(&archive_path)?, flate2::Compression::fast());
    let mut builder = tar::Builder::new(encoder);
    for _ in 0..=MAX_ARCHIVE_ENTRIES {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o644);
        header.set_size(0);
        header.set_cksum();
        builder.append_data(&mut header, "runtime/empty", std::io::empty())?;
    }
    builder.into_inner()?.finish()?;
    let decoder = flate2::read::GzDecoder::new(File::open(&archive_path)?);
    let mut archive = tar::Archive::new(decoder);
    let output = directory.path().join("out");
    let error = extract_tar_entries(
        &mut archive,
        &output,
        &|_| Ok(None),
        &extract_task(&archive_path),
    )
    .unwrap_err();
    assert!(error.to_string().contains("entry count"), "{error}");
    assert!(!output.exists());
    Ok(())
}

#[test]
fn empty_entries_and_deep_paths_are_bounded() {
    let mut budget = ArchiveEntryBudget {
        entries: MAX_ARCHIVE_ENTRIES,
        path_bytes: 0,
    };
    assert!(budget.charge(Path::new("empty")).is_err());
    let deep = std::iter::repeat_n("x", 65).collect::<Vec<_>>().join("/");
    assert!(
        ArchiveEntryBudget::default()
            .charge(Path::new(&deep))
            .is_err()
    );
    assert!(
        ArchiveEntryBudget::default()
            .charge(Path::new("runtime/bin/node"))
            .is_ok()
    );
    let mut pathname_budget = ArchiveEntryBudget {
        entries: 0,
        path_bytes: 32 * 1024 * 1024 - 3,
    };
    assert!(pathname_budget.charge(Path::new("abc")).is_ok());
    assert!(pathname_budget.charge(Path::new("d")).is_err());
}

#[tokio::test]
async fn extract_zip_handles_dirs_stripped_entries_and_rejects_symlinks() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let dest = dir.path().join("out");

    let ok_zip = dir.path().join("ok.zip");
    {
        let mut archive = zip::ZipWriter::new(File::create(&ok_zip)?);
        let opts = zip::write::SimpleFileOptions::default();
        archive.add_directory("top/sub/", opts)?;
        archive.start_file("top-only", opts)?;
        archive.write_all(b"skipped")?;
        archive.start_file("top/sub/file.txt", opts)?;
        archive.write_all(b"ok")?;
        archive.finish()?;
    }
    extract_zip(&ok_zip, &dest, 1).await?;
    assert!(dest.join("sub").is_dir());
    assert_eq!(fs::read(dest.join("sub/file.txt"))?, b"ok");
    assert!(!dest.join("top-only").exists());

    let sym_zip = dir.path().join("sym.zip");
    {
        let mut archive = zip::ZipWriter::new(File::create(&sym_zip)?);
        let sym_opts =
            zip::write::SimpleFileOptions::default().external_attributes(0o120_777 << 16);
        archive.start_file("link", sym_opts)?;
        archive.write_all(b"/etc/passwd")?;
        archive.finish()?;
    }
    assert!(extract_zip(&sym_zip, &dest, 0).await.is_err());
    Ok(())
}

#[tokio::test]
async fn extract_tar_gz_staged_transfers_ownership_and_cleans_up_on_cancel() -> Result<()> {
    let versions = tempfile::tempdir()?;
    let archive_path = versions.path().join("sample.tar.gz");
    {
        let file = File::create(&archive_path)?;
        let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
        let mut tar = tar::Builder::new(encoder);
        let payload = b"hello staged runtime";
        let mut header = tar::Header::new_gnu();
        header.set_size(payload.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, "pkg/bin/tool", &payload[..])?;
        tar.into_inner()?.finish()?;
    }

    // Normal path returns the owned staging directory intact.
    let staging = begin_staged_install(versions.path())?;
    let staging = extract_tar_gz_staged(&archive_path, staging, 1).await?;
    assert_eq!(
        fs::read(staging.path().join("bin/tool"))?,
        b"hello staged runtime"
    );
    drop(staging);

    // Owned-staging zip extraction supports both root and relative subdir targets.
    let zip_path = versions.path().join("sample.zip");
    {
        let mut archive = zip::ZipWriter::new(File::create(&zip_path)?);
        let opts = zip::write::SimpleFileOptions::default();
        archive.start_file("tool", opts)?;
        archive.write_all(b"zip-tool")?;
        archive.finish()?;
    }
    let staging = begin_staged_install(versions.path())?;
    let staging = extract_zip_staged(&zip_path, staging, None, 0).await?;
    assert_eq!(fs::read(staging.path().join("tool"))?, b"zip-tool");
    drop(staging);
    let staging = begin_staged_install(versions.path())?;
    let staging = extract_zip_staged(&zip_path, staging, Some(Path::new("bin")), 0).await?;
    assert_eq!(fs::read(staging.path().join("bin/tool"))?, b"zip-tool");
    drop(staging);

    // Cancelled future transfers TempDir ownership to spawn_blocking so
    // cleanup happens cleanly after the blocking task exits with no orphan.
    let staging = begin_staged_install(versions.path())?;
    let staged_path = staging.path().to_path_buf();
    let _ = tokio::time::timeout(
        std::time::Duration::from_nanos(1),
        extract_tar_gz_staged(&archive_path, staging, 1),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(!staged_path.exists());
    Ok(())
}

#[tokio::test]
async fn stream_runtime_download_enforces_overall_deadline_on_trickle() -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let dir = tempfile::tempdir()?;
    let dest = dir.path().join("slow.tar.xz");

    let pending_request = |_resume| std::future::pending::<Result<reqwest::Response>>();
    let zero_err = stream_runtime_download_to_temp_with_limits::<Sha256, _, _>(
        "127.0.0.1",
        pending_request,
        &dest,
        std::time::Duration::from_secs(30),
        0,
        std::time::Duration::ZERO,
    )
    .await
    .expect_err("zero overall budget must fail immediately");
    assert!(zero_err.to_string().contains("overall deadline"));

    let connect_err = stream_runtime_download_to_temp_with_limits::<Sha256, _, _>(
        "127.0.0.1",
        pending_request,
        &dest,
        std::time::Duration::from_secs(30),
        0,
        std::time::Duration::from_millis(20),
    )
    .await
    .expect_err("slow connect must fail on overall deadline");
    assert!(connect_err.to_string().contains("overall deadline"));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (done_tx, mut done_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        loop {
            let mut stream = tokio::select! {
                _ = &mut done_rx => break,
                accepted = listener.accept() => accepted.expect("accept trickle client").0,
            };
            let mut buf = [0_u8; 1024];
            let _ = stream.read(&mut buf).await;
            let headers = "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(headers.as_bytes()).await;
            for _ in 0..8 {
                let _ = stream.write_all(&[b'x'; 16]).await;
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            }
        }
    });

    let client = reqwest::Client::new();
    let url = format!("http://{address}/slow.tar.xz");
    let error = stream_runtime_download_to_temp_with_limits::<Sha256, _, _>(
        "127.0.0.1",
        |_resume| {
            let client = client.clone();
            let url = url.clone();
            async move { client.get(url).send().await.map_err(Into::into) }
        },
        &dest,
        std::time::Duration::from_secs(30),
        0,
        std::time::Duration::from_millis(200),
    )
    .await
    .expect_err("trickling artifact must fail once overall deadline expires");
    assert!(error.to_string().contains("overall deadline"));

    let stall_err = stream_runtime_download_to_temp_with_limits::<Sha256, _, _>(
        "127.0.0.1",
        |_resume| {
            let client = client.clone();
            let url = url.clone();
            async move { client.get(url).send().await.map_err(Into::into) }
        },
        &dest,
        std::time::Duration::from_millis(25),
        2048,
        std::time::Duration::from_secs(10),
    )
    .await
    .expect_err("sustained low-speed trickle must fail on final attempt");
    let _ = done_tx.send(());
    let _ = server.await;
    assert!(
        stall_err
            .to_string()
            .contains("stalled below minimum throughput")
    );
    Ok(())
}

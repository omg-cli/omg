use super::*;

pub(super) async fn reader_lock_failure(fixture: &S72Fixture) -> Result<()> {
    S72Fixture::index(&["metadata-demo"])?;
    let client = fixture.client();
    let snapshot = client
        .fresh_metadata_index()
        .await
        .context("published metadata must be readable before the lock fault")?;
    assert_eq!(
        snapshot
            .get("metadata-demo")
            .context("published package")?
            .version
            .as_str(),
        "2.0-1"
    );
    let local_before = fixture.local_bytes()?;
    let metadata_root = paths::cache_dir().join("aur/_meta");
    let manifest = metadata_root.join("manifest.json");
    let manifest_before = std::fs::read(&manifest)?;
    let published: serde_json::Value = serde_json::from_slice(&manifest_before)?;
    let generation = metadata_root.join(
        published["generation"]
            .as_str()
            .context("published fixture must name its generation")?,
    );
    let archive = generation.join("archive.gz");
    let index = generation.join("index.rkyv");
    let archive_before = std::fs::read(&archive)?;
    let index_before = std::fs::read(&index)?;
    let lock = metadata_root.join("publication.lock");
    let saved_lock = metadata_root.join("publication.lock.saved");
    std::fs::rename(&lock, &saved_lock)?;
    std::fs::create_dir(&lock)?;

    let error = open_fresh_metadata_index(Duration::from_hours(1))
        .expect_err("a directory cannot be opened as the metadata publication lock");
    assert!(
        error
            .chain()
            .any(|cause| cause.downcast_ref::<std::io::Error>().is_some()),
        "the fixture must exercise a real metadata I/O failure: {error:#}"
    );
    assert!(
        client.fresh_metadata_index().await.is_none(),
        "an unreadable metadata generation must fall back instead of failing the caller"
    );
    assert!(
        lock.is_dir(),
        "reader fallback must preserve the failed lock for diagnosis"
    );
    assert_eq!(std::fs::read(&manifest)?, manifest_before);
    assert_eq!(std::fs::read(&archive)?, archive_before);
    assert_eq!(std::fs::read(&index)?, index_before);
    assert_eq!(fixture.local_bytes()?, local_before);
    assert!(
        snapshot.get("metadata-demo").is_some(),
        "an earlier owned snapshot stays usable"
    );

    std::fs::remove_dir(&lock)?;
    std::fs::rename(&saved_lock, &lock)?;
    assert!(
        client.fresh_metadata_index().await.is_some(),
        "restored access must make the same generation readable again"
    );
    let mut disabled = fixture.client();
    disabled.settings.aur.use_metadata_archive = false;
    assert!(
        disabled.fresh_metadata_index().await.is_none(),
        "disabling the metadata archive must ignore a healthy generation"
    );
    Ok(())
}

pub(super) async fn task_completion() -> Result<()> {
    S72Fixture::index(&["metadata-demo"])?;
    let index = open_fresh_metadata_index(Duration::from_hours(1))?
        .context("published metadata fixture must contain an index")?;
    let snapshot = finish_metadata_read(tokio::spawn(async move { Ok(Some(index)) }))
        .await
        .context("a successful metadata worker must retain its owned snapshot")?;
    assert_eq!(
        snapshot
            .get("metadata-demo")
            .context("published package")?
            .version
            .as_str(),
        "2.0-1"
    );
    assert!(
        finish_metadata_read(tokio::spawn(async { Ok(None) }))
            .await
            .is_none()
    );
    assert!(
        finish_metadata_read(tokio::spawn(async {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "metadata reader sentinel",
            )
            .into())
        }))
        .await
        .is_none(),
        "metadata-reader errors must leave the caller free to use RPC"
    );
    let panicked = tokio::spawn(async {
        panic!("metadata worker panic sentinel");
    });
    assert!(
        finish_metadata_read(panicked).await.is_none(),
        "a real panicked task must use the same fallback contract"
    );

    for cancel in [false, true] {
        let (started, entered) = tokio::sync::oneshot::channel();
        let (finish, completion) = tokio::sync::oneshot::channel();
        let reader = tokio::spawn(async move {
            started
                .send(())
                .expect("metadata worker observer stays alive");
            completion.await.expect("metadata worker must be released");
            Ok(None)
        });
        entered.await.expect("metadata worker must have started");
        if cancel {
            reader.abort();
        } else {
            finish
                .send(())
                .expect("metadata worker still awaits completion");
        }
        assert!(
            finish_metadata_read(reader).await.is_none(),
            "both an empty result and cancellation must fall back, cancellation={cancel}"
        );
    }
    assert!(
        snapshot.get("metadata-demo").is_some(),
        "task failures must not invalidate a separately owned index"
    );
    Ok(())
}

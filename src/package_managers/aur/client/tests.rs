//! AUR client tests. CI, audit inventories and isolated children select exact
//! test names in this module. Keep those entry points here and put reusable
//! fixtures and new cases in the corresponding submodules.

mod admission;
mod archives;
mod catalog;
mod checkout;
mod history;
mod isolation;
mod metadata;
mod native_build;
mod native_probe;
mod reviewed_source;
mod rpc;

use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::build_env::{
    compiler_job_flags, prepare_invocation_directory, reproducible_source_epoch,
};
use super::build_process::{
    BuildIsolation, BuildLog, BuildOutputStream, MAX_AUR_BUILD_LOG_BYTES, drain_build_output,
    terminate_build_group,
};
use super::makepkg::{
    SANDBOX_BUILD_ROOT, SANDBOX_FAKEROOT_ENV, chroot_build_command, configure_build_environment,
    configure_sandbox_resolver, configure_sandbox_resolver_at, native_build_command,
    sandbox_build_root, sandbox_command, sandbox_command_with,
};
use super::*;
use crate::package_managers::aur_metadata::{index_path, metadata_path, publish_test_metadata};
use admission::with_private_admission_fixture;
use archives::{
    LEGIT_INSTALL, TROJAN_INSTALL, assert_split_architecture_authorization, paired_fixture,
    provenance_pkg_dir, write_discovery_archive,
};
use catalog::{S72Fixture, write_review_repository};
#[cfg(target_os = "linux")]
use isolation::{logged_sandbox_fixture_readiness, spawn_logged_sandbox_fixture};
use native_probe::{
    checked_reap_native_probe_child, native_build_cleanup_probe, reap_native_probe_child,
};
use rpc::{rpc_body_server, rpc_json_of_size, s72_info_reply, s72_rpc_json};

#[tokio::test]
async fn aur_rpc_info_rejects_unrequested_package() -> Result<()> {
    let result = s72_info_reply(&[("core-demo", "2.0-1")], &["aur-demo"]).await;
    let error = result.expect_err("info response must be bound to this request chunk");
    assert!(
        error.to_string().contains("unrequested package"),
        "{error:#}"
    );
    Ok(())
}

#[tokio::test]
async fn aur_rpc_info_rejects_duplicate_and_conflicting_rows() -> Result<()> {
    for second_version in ["2.0-1", "3.0-1"] {
        let result = s72_info_reply(
            &[("aur-demo", "2.0-1"), ("aur-demo", second_version)],
            &["aur-demo"],
        )
        .await;
        let error = result.expect_err("one requested name must have at most one result");
        assert!(error.to_string().contains("duplicate package"), "{error:#}");
    }
    Ok(())
}

#[tokio::test]
async fn aur_rpc_info_allows_reordered_partial_and_empty_results() -> Result<()> {
    let requested = &["aur-demo", "other-demo", "gone-demo"];
    let response =
        s72_info_reply(&[("other-demo", "2.0-1"), ("aur-demo", "2.0-1")], requested).await?;
    let identities: Vec<_> = response
        .results
        .iter()
        .map(|package| (package.name.as_str(), package.version.as_str()))
        .collect();
    assert_eq!(identities, [("other-demo", "2.0-1"), ("aur-demo", "2.0-1")]);
    let empty = s72_info_reply(&[], requested).await?;
    assert!(
        empty.results.is_empty(),
        "deleted AUR packages may be absent"
    );
    Ok(())
}

#[test]
fn cached_aur_upgrade_reaches_service_and_cli_update_views() -> Result<()> {
    use crate::core::packages::PackageService;
    use crate::package_managers::{Backend, mock::MockPackageManager};

    const CASE: &str = "package_managers::aur::client::tests::cached_aur_upgrade_reaches_service_and_cli_update_views";
    if crate::core::testing::run_isolated_test(CASE) || Settings::rerun_test_unprivileged(CASE) {
        return Ok(());
    }
    let fixture = S72Fixture::new(&["aur-update-demo"])?;
    let config = fixture.directory.path().join("config");
    let data = fixture.directory.path().join("state");
    temp_env::with_var("OMG_CONFIG_DIR", Some(&config), || {
        fixture.with_environment(async {
            S72Fixture::index(&["aur-update-demo"])?;
            let backend = Arc::new(MockPackageManager::new_in("arch", &data));
            let service = PackageService::builder(backend)
                .aur_client(fixture.client())
                .without_history()
                .build()?;
            let updates = service.list_updates().await?;
            let update = updates
                .iter()
                .find(|update| update.repo == "aur")
                .context("published AUR upgrade")?;
            assert_eq!(update.name, "aur-update-demo");
            assert_eq!(update.old_version, "1.0-1");
            assert_eq!(update.new_version, "2.0-1");
            assert_eq!(update.architecture, None);

            let cli = (crate::package_managers::resolve_backend().ok() == Some(Backend::Arch))
                .then(|| crate::cli::packages::update(true, false, false, true, true));
            futures::future::OptionFuture::from(cli)
                .await
                .unwrap_or(Ok(()))
        })
    })
}

#[test]
fn aur_metadata_reader_lock_failure_preserves_generation() -> Result<()> {
    const TEST: &str = "package_managers::aur::client::tests::aur_metadata_reader_lock_failure_preserves_generation";
    if crate::core::testing::run_isolated_test(TEST) || Settings::rerun_test_unprivileged(TEST) {
        return Ok(());
    }
    let fixture = S72Fixture::new(&["installed-demo"])?;
    fixture.with_environment(metadata::reader_lock_failure(&fixture))
}

#[test]
fn aur_metadata_task_completion_preserves_snapshots_and_falls_back() -> Result<()> {
    const TEST: &str = "package_managers::aur::client::tests::aur_metadata_task_completion_preserves_snapshots_and_falls_back";
    if crate::core::testing::run_isolated_test(TEST) || Settings::rerun_test_unprivileged(TEST) {
        return Ok(());
    }
    let fixture = S72Fixture::new(&[])?;
    fixture.with_environment(metadata::task_completion())
}

#[test]
fn aur_official_dependencies_reject_oversized_install_request_before_mutation() -> Result<()> {
    const TEST: &str = "package_managers::aur::client::tests::aur_official_dependencies_reject_oversized_install_request_before_mutation";
    if crate::core::testing::run_isolated_test(TEST) || Settings::rerun_test_unprivileged(TEST) {
        return Ok(());
    }
    let fixture = S72Fixture::new(&["installed-demo"])?;
    fixture.with_environment(async {
        let local_before = fixture.local_bytes()?;
        let selected = (0..4_097)
            .map(|index| {
                let name = format!("dependency-{index}");
                OfficialTarget {
                    repository: "fixture".to_owned(),
                    relations: vec![format!("{name}>=1")],
                    name,
                }
            })
            .collect::<Vec<_>>();
        let error = AurClient::install_official_dependencies(&selected)
            .await
            .expect_err(
                "an oversized dependency graph must be refused at the bounded request boundary",
            );
        assert_eq!(
            error.to_string(),
            "Invalid installation item count",
            "the refusal must occur before native installation or elevation: {error:#}"
        );
        assert_eq!(
            fixture.local_bytes()?,
            local_before,
            "bounded-request refusal must preserve the installed catalog"
        );
        assert!(
            !fixture.db.join("db.lck").exists(),
            "request refusal must not acquire a native transaction lock"
        );
        Ok(())
    })
}

#[test]
fn aur_updates_honor_exact_and_glob_ignore_pkg_in_fresh_index() -> Result<()> {
    if crate::core::testing::run_isolated_test(
        "package_managers::aur::client::tests::aur_updates_honor_exact_and_glob_ignore_pkg_in_fresh_index",
    ) {
        return Ok(());
    }
    if Settings::rerun_test_unprivileged(
        "package_managers::aur::client::tests::aur_updates_honor_exact_and_glob_ignore_pkg_in_fresh_index",
    ) {
        return Ok(());
    }
    let fixture = S72Fixture::new(&["held-demo", "held-extra", "free-demo"])?;
    fixture.with_environment(async {
        S72Fixture::index(&["held-demo", "held-extra", "free-demo"])?;
        let held_desc = fixture.db.join("local/held-demo-1.0-1/desc");
        let mut content = std::fs::read_to_string(&held_desc)?;
        content.push_str("%GROUPS%\npinned\n\n");
        std::fs::write(&held_desc, content)?;
        let client = fixture.client();
        let before = fixture.local_bytes()?;
        let names = |mut updates: Vec<(String, Version, Version)>| {
            updates.sort_by(|a, b| a.0.cmp(&b.0));
            for (_, old, new) in &updates {
                assert_eq!(old.to_string(), "1.0-1");
                assert_eq!(new.to_string(), "2.0-1");
            }
            updates.into_iter().map(|row| row.0).collect::<Vec<_>>()
        };
        assert_eq!(
            names(client.get_update_list().await?),
            ["free-demo", "held-demo", "held-extra"]
        );
        std::fs::write(&fixture.conf, "[options]\nIgnoreGroup = pinned\n")?;
        assert_eq!(
            names(client.get_update_list().await?),
            ["free-demo", "held-extra"]
        );
        std::fs::write(&fixture.conf, "[options]\nIgnorePkg = held{,-demo}\n")?;
        assert_eq!(
            names(client.get_update_list().await?),
            ["free-demo", "held-demo", "held-extra"]
        );
        std::fs::write(&fixture.conf, "[options]\nIgnorePkg = held-demo\n")?;
        assert_eq!(
            names(client.get_update_list().await?),
            ["free-demo", "held-extra"]
        );
        std::fs::write(&fixture.conf, "[options]\nIgnorePkg = held-*\n")?;
        assert_eq!(names(client.get_update_list().await?), ["free-demo"]);
        assert_eq!(
            fixture.local_bytes()?,
            before,
            "update reads preserve package state"
        );
        Ok(())
    })
}

#[test]
fn aur_updates_empty_local_catalog_does_not_require_index_or_rpc() -> Result<()> {
    const TEST: &str = "package_managers::aur::client::tests::aur_updates_empty_local_catalog_does_not_require_index_or_rpc";
    if crate::core::testing::run_isolated_test(TEST) || Settings::rerun_test_unprivileged(TEST) {
        return Ok(());
    }
    let fixture = S72Fixture::new(&[])?;
    std::fs::create_dir(fixture.db.join("local"))?;
    fixture.with_environment(async {
        assert!(pacman_db::get_potential_aur_package_records()?.is_empty());
        assert!(!metadata_path().exists() && !index_path().exists());
        let updates =
            tokio::time::timeout(Duration::from_secs(2), fixture.client().get_update_list())
                .await
                .context("an empty installed catalog must complete without AUR RPC")??;
        assert!(updates.is_empty());
        assert!(!metadata_path().exists() && !index_path().exists());
        assert!(fixture.local_bytes()?.is_empty());
        Ok(())
    })
}

#[test]
fn aur_updates_all_ignored_do_not_require_index_or_rpc() -> Result<()> {
    if crate::core::testing::run_isolated_test(
        "package_managers::aur::client::tests::aur_updates_all_ignored_do_not_require_index_or_rpc",
    ) {
        return Ok(());
    }
    if Settings::rerun_test_unprivileged(
        "package_managers::aur::client::tests::aur_updates_all_ignored_do_not_require_index_or_rpc",
    ) {
        return Ok(());
    }
    let fixture = S72Fixture::new(&["held-demo"])?;
    fixture.with_environment(async {
        std::fs::write(&fixture.conf, "[options]\nIgnorePkg = held-*\n")?;
        assert!(!metadata_path().exists() && !index_path().exists());
        let before = fixture.local_bytes()?;
        let result =
            tokio::time::timeout(Duration::from_secs(2), fixture.client().get_update_list()).await;
        let updates = result.expect("ignored-only update check must complete without RPC")?;
        assert!(updates.is_empty());
        assert_eq!(fixture.local_bytes()?, before);
        Ok(())
    })
}

#[test]
fn aur_rpc_updates_use_one_installed_snapshot() -> Result<()> {
    let test = "package_managers::aur::client::tests::aur_rpc_updates_use_one_installed_snapshot";
    if crate::core::testing::run_isolated_test(test) || Settings::rerun_test_unprivileged(test) {
        return Ok(());
    }
    let fixture = S72Fixture::new(&["aur-demo"])?;
    fixture.with_environment(async {
        let installed = Arc::new(
            pacman_db::list_local_cached()?
                .into_iter()
                .map(|package| (package.name, package.version))
                .collect(),
        );
        let (endpoint, server) = rpc::change_installed_version_on_request(&fixture.db).await?;
        let updates = tokio::time::timeout(
            Duration::from_secs(5),
            fixture
                .client()
                .query_aur_updates_at(&endpoint, &["aur-demo".to_owned()], installed),
        )
        .await??;
        tokio::time::timeout(Duration::from_secs(5), server).await???;
        assert_eq!(
            updates
                .into_iter()
                .map(|(name, old, new)| (name, old.to_string(), new.to_string()))
                .collect::<Vec<_>>(),
            [(
                "aur-demo".to_owned(),
                "1.0-1".to_owned(),
                "2.0-1".to_owned()
            )],
        );
        Ok(())
    })
}

#[test]
fn aur_rpc_updates_rejects_unsolicited_installed_official_package() -> Result<()> {
    if crate::core::testing::run_isolated_test(
        "package_managers::aur::client::tests::aur_rpc_updates_rejects_unsolicited_installed_official_package",
    ) {
        return Ok(());
    }
    if Settings::rerun_test_unprivileged(
        "package_managers::aur::client::tests::aur_rpc_updates_rejects_unsolicited_installed_official_package",
    ) {
        return Ok(());
    }
    let fixture = S72Fixture::new(&["aur-demo", "core-demo"])?;
    fixture.with_environment(async {
        let sync_path = catalog::publish_official_package(&fixture)?;
        let foreign: Vec<String> = pacman_db::get_potential_aur_package_records()?
            .into_iter()
            .map(|package| package.name)
            .collect();
        assert_eq!(
            foreign,
            ["aur-demo"],
            "fixture must prove core-demo is official and unrequested"
        );
        let local_before = fixture.local_bytes()?;
        let sync_before = std::fs::read(&sync_path)?;
        let (endpoint, server) =
            rpc_body_server(s72_rpc_json(&[("core-demo", "3.0-1")]), false).await?;
        let installed = Arc::new(
            pacman_db::list_local_cached()?
                .into_iter()
                .map(|package| (package.name, package.version))
                .collect(),
        );
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            fixture
                .client()
                .query_aur_updates_at(&endpoint, &foreign, installed),
        )
        .await?;
        tokio::time::timeout(Duration::from_secs(5), server).await???;
        let error = result.expect_err("RPC must not relabel an installed official package as AUR");
        assert!(
            format!("{error:#}").contains("AUR RPC response was invalid"),
            "{error:#}"
        );
        assert_eq!(fixture.local_bytes()?, local_before);
        assert_eq!(std::fs::read(&sync_path)?, sync_before);
        Ok(())
    })
}

#[tokio::test]
async fn aur_rpc_body_limit_rejects_declared_and_chunked_oversized_json() -> Result<()> {
    for chunked in [false, true] {
        let (endpoint, server) =
            rpc_body_server(rpc_json_of_size(16 * 1024 * 1024 + 1), chunked).await?;
        let response = reqwest::Client::builder()
            .no_proxy()
            .build()?
            .get(endpoint)
            .send()
            .await?;
        let error = decode_aur_rpc_response::<AurResponse>(response)
            .await
            .expect_err("oversized valid JSON must be rejected");
        assert!(error.to_string().contains("16 MiB"), "{error:#}");
        server.await??;
    }
    Ok(())
}

#[tokio::test]
async fn aur_rpc_body_limit_applies_to_update_info_chunks() -> Result<()> {
    for chunked in [false, true] {
        let (endpoint, server) =
            rpc_body_server(rpc_json_of_size(16 * 1024 * 1024 + 1), chunked).await?;
        let error = AurClient::rpc_info_chunk_at(&endpoint, &["example".to_string()])
            .await
            .expect_err("update responses must use the metadata limit");
        assert!(error.to_string().contains("16 MiB"), "{error:#}");
        server.await??;
    }
    Ok(())
}

#[tokio::test]
async fn aur_rpc_body_limit_rejects_chunked_json_without_content_length() -> Result<()> {
    let (endpoint, server) = rpc_body_server(rpc_json_of_size(16 * 1024 * 1024 + 1), true).await?;
    let response = reqwest::Client::builder()
        .no_proxy()
        .build()?
        .get(endpoint)
        .send()
        .await?;
    assert_eq!(response.content_length(), None);
    let error = decode_aur_rpc_response::<AurResponse>(response)
        .await
        .expect_err("streamed oversized JSON must be rejected without Content-Length");
    assert!(error.to_string().contains("16 MiB"), "{error:#}");
    server.await??;
    Ok(())
}

#[tokio::test]
async fn aur_rpc_body_limit_accepts_exact_limit_json() -> Result<()> {
    let (endpoint, server) = rpc_body_server(rpc_json_of_size(16 * 1024 * 1024), true).await?;
    let response = reqwest::Client::builder()
        .no_proxy()
        .build()?
        .get(endpoint)
        .send()
        .await?;
    assert!(
        decode_aur_rpc_response::<AurResponse>(response)
            .await?
            .results
            .is_empty()
    );
    server.await??;
    Ok(())
}

#[tokio::test]
async fn aur_rpc_body_limit_preserves_rpc_error_envelopes() -> Result<()> {
    let (endpoint, server) = rpc_body_server(
        br#"{"type":"error","error":"fixture RPC error"}"#.to_vec(),
        true,
    )
    .await?;
    let response = reqwest::Client::builder()
        .no_proxy()
        .build()?
        .get(endpoint)
        .send()
        .await?;
    let error = decode_aur_rpc_response::<AurResponse>(response)
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "AUR RPC returned an error: fixture RPC error"
    );
    server.await??;
    Ok(())
}

#[tokio::test]
async fn aur_rpc_body_limit_redacts_body_transport_errors() -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let endpoint = format!("http://{}/rpc?arg=private-query", listener.local_addr()?);
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut request = [0_u8; 2048];
        anyhow::ensure!(stream.read(&mut request).await? > 0, "empty request");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\n{")
            .await?;
        stream.shutdown().await?;
        anyhow::Ok(())
    });
    let response = reqwest::Client::builder()
        .no_proxy()
        .build()?
        .get(endpoint)
        .send()
        .await?;
    let error = decode_aur_rpc_response::<AurResponse>(response)
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "AUR RPC transport failed. Check your internet connection."
    );
    assert!(!format!("{error:#}").contains("private-query"));
    server.await??;
    Ok(())
}

#[cfg(unix)]
#[test]
fn sandbox_helper_resolves_outside_the_callers_path() {
    let command = sandbox_command_with(Path::new("/home/builder"), "builder", |program| {
        assert_eq!(program, "bwrap");
        Ok(PathBuf::from("/usr/bin/bwrap"))
    })
    .expect("trusted bubblewrap installation");
    assert!(Path::new(command.as_std().get_program()).is_absolute());
}

#[test]
fn auto_makeflags_divide_cores_across_concurrent_builds() {
    assert_eq!(compiler_job_flags(None, None, 16, 1), "-j16");
    assert_eq!(compiler_job_flags(None, None, 16, 4), "-j4");
    assert_eq!(compiler_job_flags(None, None, 8, 8), "");
    assert_eq!(compiler_job_flags(Some("-j2"), None, 16, 8), "-j2");
    assert_eq!(compiler_job_flags(None, Some("-j32"), 16, 8), "-j32");
    assert_eq!(compiler_job_flags(Some("-j2"), Some("-j32"), 16, 8), "-j2");
    assert_eq!(compiler_job_flags(None, None, 16, 0), "-j16");
}

#[tokio::test]
async fn aur_rpc_transport_error_redacts_query_from_display_and_sources() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let query = "private-aur-query";
    let url = format!(
        "http://{}/rpc?v=5&type=search&arg={query}",
        listener.local_addr()?
    );
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await?;
        drop(stream);
        anyhow::Ok(())
    });

    let transport_error = reqwest::Client::new()
        .get(url)
        .send()
        .await
        .expect_err("closed connection must produce a transport error");
    server.await??;
    assert!(transport_error.to_string().contains(query));

    let error = redact_aur_transport_error(transport_error);
    let mut rendered_chain = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        rendered_chain.push_str(&cause.to_string());
        source = cause.source();
    }

    assert!(!rendered_chain.contains(query), "got: {rendered_chain}");
    assert!(!rendered_chain.contains("arg="), "got: {rendered_chain}");
    Ok(())
}

#[tokio::test]
async fn rpc_info_chunk_retries_a_truncated_response_body() -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let endpoint = format!("http://{}/rpc", listener.local_addr()?);
    let server = tokio::spawn(async move {
        let (mut first, _) = listener.accept().await?;
        let mut request = [0_u8; 2048];
        let first_request_len = first.read(&mut request).await?;
        anyhow::ensure!(first_request_len > 0, "first request was empty");
        first
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\n{\"results\":")
            .await?;
        first.shutdown().await?;

        let (mut second, _) = listener.accept().await?;
        let second_request_len = second.read(&mut request).await?;
        anyhow::ensure!(second_request_len > 0, "second request was empty");
        let body = br#"{"type":"info","resultcount":0,"results":[]}"#;
        second
            .write_all(
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes(),
            )
            .await?;
        second.write_all(body).await?;
        second.shutdown().await?;
        anyhow::Ok(())
    });

    let response = AurClient::rpc_info_chunk_at(&endpoint, &["example".to_string()]).await?;
    assert!(response.results.is_empty());
    server.await??;
    Ok(())
}

#[test]
fn source_additions_and_duplicate_archive_fields_are_rejected() -> Result<()> {
    let directory = tempfile::tempdir()?;
    std::fs::write(
        directory.path().join("PKGBUILD"),
        "source ./optional-helper\n",
    )?;
    std::fs::write(
        directory.path().join(".SRCINFO"),
        "pkgbase = example\npkgname = example\n",
    )?;
    let source = ReviewedSource::capture(directory.path())?;
    source.verify(directory.path())?;
    std::fs::write(directory.path().join("optional-helper"), "evil\n")?;
    assert!(source.verify(directory.path()).is_err());
    let valid = "pkgname = example\npkgver = 1-1\npkgbase = example\n";
    assert!(AurClient::parse_pkginfo_identity(valid).is_some());
    for extra in ["pkgname = other\n", "pkgver = 2-1\n", "pkgbase = other\n"] {
        assert!(AurClient::parse_pkginfo_identity(&format!("{valid}{extra}")).is_none());
    }
    Ok(())
}

#[test]
fn contained_license_symlink_is_reviewed_by_target() -> Result<()> {
    let directory = tempfile::tempdir()?;
    std::fs::write(directory.path().join("PKGBUILD"), "pkgname=demo\n")?;
    std::fs::write(directory.path().join(".SRCINFO"), "pkgbase = demo\n")?;
    std::fs::write(directory.path().join("LICENSE"), "0BSD\n")?;
    std::fs::create_dir(directory.path().join("LICENSES"))?;
    std::os::unix::fs::symlink("../LICENSE", directory.path().join("LICENSES/0BSD.txt"))?;

    let source = ReviewedSource::capture(directory.path())?;
    source.verify(directory.path())?;
    assert!(source.files.contains_key(Path::new("LICENSES/0BSD.txt")));
    Ok(())
}

#[test]
fn live_antigravity_checkout_is_reviewable_when_present() -> Result<()> {
    let path =
        PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".cache/omg/aur/antigravity");
    if !path.join("PKGBUILD").is_file() {
        return Ok(());
    }
    ReviewedSource::capture(&path).with_context(|| format!("capture {}", path.display()))?;
    Ok(())
}

#[test]
fn escaping_and_absolute_source_symlinks_are_rejected() -> Result<()> {
    let directory = tempfile::tempdir()?;
    std::fs::write(directory.path().join("PKGBUILD"), "pkgname=demo\n")?;
    std::fs::write(directory.path().join(".SRCINFO"), "pkgbase = demo\n")?;
    std::os::unix::fs::symlink("../../etc/passwd", directory.path().join("escape"))?;
    let error = ReviewedSource::capture(directory.path()).expect_err("escape");
    assert!(
        error.to_string().contains("escapes the checkout"),
        "{error}"
    );

    std::fs::remove_file(directory.path().join("escape"))?;
    std::os::unix::fs::symlink("/etc/passwd", directory.path().join("absolute"))?;
    let error = ReviewedSource::capture(directory.path()).expect_err("absolute");
    assert!(error.to_string().contains("must be relative"), "{error}");
    Ok(())
}

#[test]
fn pkgbuild_symlink_is_rejected() -> Result<()> {
    let directory = tempfile::tempdir()?;
    std::fs::write(directory.path().join("real-pkgbuild"), "pkgname=demo\n")?;
    std::fs::write(directory.path().join(".SRCINFO"), "pkgbase = demo\n")?;
    std::os::unix::fs::symlink("real-pkgbuild", directory.path().join("PKGBUILD"))?;
    let error = ReviewedSource::capture(directory.path()).expect_err("pkgbuild link");
    assert!(
        error.to_string().contains("must be a regular file"),
        "{error}"
    );
    Ok(())
}

#[test]
fn vcs_version_changes_are_authorized_only_for_fresh_outputs() -> Result<()> {
    let directory = tempfile::tempdir()?;
    std::fs::write(
        directory.path().join("PKGBUILD"),
        "pkgname=demo\npkgver() { echo 2; }\n",
    )?;
    std::fs::write(
        directory.path().join(".SRCINFO"),
        "pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\npkgname = demo\n",
    )?;
    let source = ReviewedSource::capture(directory.path())?;
    let archive_dir = private_fixture_dir()?;
    let archive = archive_dir.path().join("demo-2-1-any.pkg.tar.gz");
    write_pkg_archive(
        &archive,
        "pkgname = demo\npkgbase = demo\npkgver = 2-1\n",
        None,
    );
    let paths = [archive];
    let outputs = ["demo".to_owned()];
    assert!(AurClient::authorize_archives(&paths, &source, "demo", &outputs, true).is_ok());
    assert!(AurClient::authorize_archives(&paths, &source, "demo", &outputs, false).is_err());
    Ok(())
}

#[test]
fn reviewed_source_and_fresh_archive_share_one_authorization_boundary() -> Result<()> {
    let directory = tempfile::tempdir()?;
    std::fs::write(
        directory.path().join("PKGBUILD"),
        "pkgname=demo\npkgver=1\n",
    )?;
    std::fs::write(
        directory.path().join(".SRCINFO"),
        "pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\ninstall = demo.install\npkgname = demo\n",
    )?;
    std::fs::write(
        directory.path().join("demo.install"),
        "post_install() { :; }\n",
    )?;
    let source = ReviewedSource::capture(directory.path())?;
    let archive_dir = private_fixture_dir()?;
    let archive = archive_dir.path().join("demo-1-1-any.pkg.tar.gz");
    // write_pkg_archive supplies the fixture's single `arch = any` field.
    let info = "pkgname = demo\npkgbase = demo\npkgver = 1-1\n";
    write_pkg_archive(&archive, info, Some("post_install() { :; }\n"));
    let accepted = AurClient::authorize_archives(
        std::slice::from_ref(&archive),
        &source,
        "demo",
        &["demo".to_owned()],
        true,
    )?;
    write_pkg_archive(&archive, info, Some("post_install() { evil; }\n"));
    assert!(
        AurClient::authorize_archives(
            std::slice::from_ref(&archive),
            &source,
            "demo",
            &["demo".to_owned()],
            true
        )
        .is_err()
    );
    // The previously approved snapshot still carries the original bytes.
    let identity = AurClient::cached_archive_identity(Path::new(&accepted[0].handoff()))?.unwrap();
    assert_eq!(
        identity.install_script.as_deref(),
        Some("post_install() { :; }\n")
    );
    std::fs::write(directory.path().join("demo.install"), "changed")?;
    assert!(source.verify(directory.path()).is_err());
    assert!(
        AurClient::authorize_archives(&[], &source, "demo", &["demo".to_owned()], true).is_err()
    );
    Ok(())
}

#[tokio::test]
async fn native_child_cannot_gain_new_privileges() -> Result<()> {
    // Exercise the real setpriv boundary without sudo or package mutation.
    let output = Command::new(crate::core::privilege::root_controlled_program_path(
        "setpriv",
    )?)
    .args(["--no-new-privs", "--", "/usr/bin/cat", "/proc/self/status"])
    .output()
    .await?;
    assert!(output.status.success());
    assert!(String::from_utf8(output.stdout)?.contains("NoNewPrivs:\t1"));
    let command = native_build_command()?;
    assert!(
        command
            .as_std()
            .get_args()
            .any(|argument| argument == "--no-new-privs")
    );
    Ok(())
}

#[test]
fn aur_rpc_error_envelope_is_not_an_empty_success() {
    let error = decode_aur_rpc_body::<AurResponse>(
        br#"{"type":"error","error":"Incorrect request type specified.","results":"malformed"}"#,
    )
    .expect_err("AUR RPC error envelopes must fail");

    assert!(
        error
            .to_string()
            .contains("Incorrect request type specified.")
    );
}

#[test]
fn aur_rpc_success_envelope_still_decodes() {
    let response =
        decode_aur_rpc_body::<AurResponse>(br#"{"type":"search","resultcount":0,"results":[]}"#)
            .expect("valid AUR RPC response");

    assert!(response.results.is_empty());
    let response = decode_aur_rpc_body::<AurResponse>(&s72_rpc_json(&[("aur-demo", "2.0-1")]))
        .expect("valid nonempty AUR RPC response");
    let identities: Vec<_> = response
        .results
        .iter()
        .map(|package| (package.name.as_str(), package.version.as_str()))
        .collect();
    assert_eq!(identities, [("aur-demo", "2.0-1")]);
}

#[test]
fn aur_rpc_http_error_uses_redacted_endpoint() {
    let error = ensure_aur_rpc_success(reqwest::StatusCode::SERVICE_UNAVAILABLE)
        .expect_err("non-success statuses must fail");
    let message = error.to_string();

    assert!(message.contains("503 Service Unavailable"));
    assert!(message.contains(AUR_RPC_URL));
    assert!(!message.contains("arg="));
}

fn private_fixture_dir() -> std::io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
}

fn write_tar_gz(path: &std::path::Path, entries: &[(&str, &[u8])]) {
    let encoder = flate2::write::GzEncoder::new(
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .unwrap(),
        flate2::Compression::fast(),
    );
    let mut tar = tar::Builder::new(encoder);
    for (name, content) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, name, *content).unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap();
}

#[test]
fn pkginfo_parser_tolerates_partial_metadata_and_rejects_duplicate_keys() {
    assert_eq!(
        AurClient::parse_pkginfo_name_version("pkgname = example\npkgver = 1.0-1\n"),
        Some(("example".to_string(), "1.0-1".to_string()))
    );
    // Reject parser ambiguity rather than choosing an occurrence.
    assert_eq!(
        AurClient::parse_pkginfo_name_version(
            "pkgname = first\npkgname = second\npkgver = a\npkgver = b\n"
        ),
        None
    );
    // Missing either required key fails closed.
    assert_eq!(
        AurClient::parse_pkginfo_name_version("pkgname = example\n"),
        None
    );
    assert_eq!(
        AurClient::parse_pkginfo_name_version("pkgver = 1.0-1\n"),
        None
    );
    assert_eq!(
        AurClient::parse_pkginfo_name_version("desc = other stuff\n"),
        None
    );
    // Value trimming is part of the tolerated surface.
    assert_eq!(
        AurClient::parse_pkginfo_name_version("  pkgname =   spaced  \n pkgver =  2.0 \n"),
        Some(("spaced".to_string(), "2.0".to_string()))
    );
}

#[tokio::test]
async fn built_package_discovery_accepts_requested_debug_named_output() {
    let directory = tempfile::tempdir().unwrap();
    for name in ["docker-debug", "docker-debug-tools"] {
        let archive = write_discovery_archive(directory.path(), name, name);
        assert_eq!(
            AurClient::find_built_packages(directory.path(), directory.path(), &[name.to_string()])
                .await
                .unwrap(),
            vec![archive]
        );
    }
}

#[tokio::test]
async fn built_package_discovery_accepts_requested_debug_named_split_outputs() {
    let directory = tempfile::tempdir().unwrap();
    let main = write_discovery_archive(directory.path(), "docker", "docker");
    let debug = write_discovery_archive(directory.path(), "docker-debug", "docker-debug");
    write_discovery_archive(directory.path(), "docker-debug-debug", "docker-debug-debug");
    assert_eq!(
        AurClient::find_built_packages(
            directory.path(),
            directory.path(),
            &["docker-debug".to_string(), "docker".to_string()],
        )
        .await
        .unwrap(),
        vec![debug, main]
    );
}

#[tokio::test]
async fn built_package_discovery_does_not_add_unrequested_debug_outputs() {
    let directory = tempfile::tempdir().unwrap();
    write_discovery_archive(directory.path(), "docker-debug", "docker-debug");
    let requested = ["docker".to_string()];
    assert!(
        AurClient::find_built_packages(directory.path(), directory.path(), &requested)
            .await
            .is_err()
    );
    let main = write_discovery_archive(directory.path(), "docker", "docker");
    assert_eq!(
        AurClient::find_built_packages(directory.path(), directory.path(), &requested)
            .await
            .unwrap(),
        vec![main]
    );
}

#[test]
fn built_package_discovery_rejects_mismatched_debug_named_identity() {
    let directory = tempfile::tempdir().unwrap();
    write_discovery_archive(directory.path(), "docker-debug", "unrelated");
    assert_eq!(
        AurClient::find_package_in_dir(directory.path(), &["docker-debug".to_string()]),
        None
    );
}

#[test]
fn built_package_discovery_rejects_unreadable_archive_identity() {
    let directory = tempfile::tempdir().unwrap();
    let archive = directory.path().join("requested-1.0-1-x86_64.pkg.tar.zst");
    std::fs::write(&archive, b"not a package archive").unwrap();

    assert_eq!(
        AurClient::find_package_in_dir(directory.path(), &["requested".to_string()]),
        None
    );
}

#[test]
fn build_only_rejects_cached_archives_with_mismatched_identity() {
    let directory = tempfile::tempdir().unwrap();
    let pkg_dir = directory.path().join("pkg");
    std::fs::create_dir(&pkg_dir).unwrap();
    std::fs::write(
        pkg_dir.join(".SRCINFO"),
        "pkgbase = requested\npkgver = 1.0\npkgrel = 1\n\npkgname = requested\n",
    )
    .unwrap();
    let archive = directory.path().join("requested.pkg.tar.gz");
    write_tar_gz(
        &archive,
        &[(".PKGINFO", b"pkgname = different\npkgver = 1.0-1\n")],
    );

    assert_eq!(
        AurClient::select_cached_artifacts(
            vec![archive],
            &["requested".to_string()],
            &pkg_dir,
            "requested"
        ),
        None
    );
}

#[test]
fn archive_identity_reader_requires_a_readable_root_pkginfo() {
    let directory = tempfile::tempdir().unwrap();

    let with_pkginfo = directory.path().join("with.pkg.tar.gz");
    write_tar_gz(
        &with_pkginfo,
        &[(".PKGINFO", b"pkgname = example\npkgver = 1.0-1\n")],
    );
    assert_eq!(
        AurClient::pkg_name_and_version_from_archive(&with_pkginfo),
        Some(("example".to_string(), "1.0-1".to_string()))
    );

    // Corrupt gzip fails closed instead of yielding an identity.
    let corrupt = directory.path().join("corrupt.pkg.tar.gz");
    std::fs::write(&corrupt, b"not a gzip archive").unwrap();
    assert_eq!(AurClient::pkg_name_and_version_from_archive(&corrupt), None);

    // An archive without .PKGINFO cannot claim any identity.
    let empty = directory.path().join("empty.pkg.tar.gz");
    write_tar_gz(&empty, &[]);
    assert_eq!(AurClient::pkg_name_and_version_from_archive(&empty), None);

    // PKGINFO-like entries nested deeper than two components are ignored.
    let deep = directory.path().join("deep.pkg.tar.gz");
    write_tar_gz(
        &deep,
        &[("a/b/.PKGINFO", b"pkgname = deep\npkgver = 9.9\n")],
    );
    assert_eq!(AurClient::pkg_name_and_version_from_archive(&deep), None);

    // Metadata is untrusted and must not cause unbounded allocation.
    let oversized = directory.path().join("oversized.pkg.tar.gz");
    let mut pkginfo = b"pkgname = oversized\npkgver = 1.0-1\n".to_vec();
    pkginfo.resize((MAX_PKGINFO_BYTES + 1) as usize, b'x');
    write_tar_gz(&oversized, &[(".PKGINFO", &pkginfo)]);
    assert_eq!(
        AurClient::pkg_name_and_version_from_archive(&oversized),
        None
    );
}

#[test]
fn xz_package_metadata_scan_enforces_decompressed_budget() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("oversized.pkg.tar.xz");
    let content = vec![b'x'; 1024];
    let mut tar = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(content.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    tar.append_data(&mut header, "payload", content.as_slice())
        .unwrap();
    let raw = tar.into_inner().unwrap();
    let mut compressed = Vec::new();
    lzma_rs::xz_compress(&mut raw.as_slice(), &mut compressed).unwrap();
    std::fs::write(&path, compressed).unwrap();

    let error = AurClient::package_archive_reader(&path, 128)
        .err()
        .expect("oversized XZ output must fail before it is retained in memory");
    assert!(
        error.to_string().contains("xz"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn sandbox_launcher_uses_bwrap_directly_and_detaches_the_tty() {
    let command = sandbox_command_with(Path::new("/home/builder"), "builder", |_| {
        Ok(PathBuf::from("/usr/bin/bwrap"))
    })
    .unwrap();
    let command = command.as_std();
    let args: Vec<_> = command.get_args().collect();

    assert!(Path::new(command.get_program()).is_absolute());
    assert_eq!(
        Path::new(command.get_program()).file_name().unwrap(),
        "bwrap"
    );
    assert!(args.contains(&"--new-session".as_ref()));
    assert!(args.contains(&"--die-with-parent".as_ref()));
    assert!(args.contains(&"--unshare-pid".as_ref()));
    assert!(!args.contains(&"setsid".as_ref()));
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires bubblewrap and permission to create PID namespaces"]
async fn cancelling_logged_sandbox_build_terminates_descendants() {
    use futures::FutureExt as _;
    use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
    use tokio::io::{AsyncBufReadExt, unix::AsyncFd};

    let directory = tempfile::tempdir().expect("isolated build logs");
    let client = AurClient {
        build_dir: directory.path().to_path_buf(),
        settings: Settings::default(),
        package_base_locks: Arc::new(dashmap::DashMap::new()),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let log_path = client.build_log_path("fixture");
    let early_log = client.build_log_path("early-fixture");
    let spawn_early_exit = |package| {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "printf 'early-exit-fixture\\n'; exit 23"]);
        spawn_logged_sandbox_fixture(client.clone(), command, package)
    };
    let mut completed = spawn_early_exit("early-completion");
    let _abort_completed = scopeguard::guard(completed.abort_handle(), |handle| handle.abort());
    let status = tokio::time::timeout(Duration::from_secs(5), &mut completed)
        .await
        .expect("early-exit control must finish promptly")
        .expect("early-exit build task must not panic")
        .expect("early-exit build command must run");
    assert_eq!(status.code(), Some(23));

    let mut early_runner = spawn_early_exit("early-fixture");
    let _abort_early = scopeguard::guard(early_runner.abort_handle(), |handle| handle.abort());
    let failure = std::panic::AssertUnwindSafe(logged_sandbox_fixture_readiness(
        &listener,
        &mut early_runner,
        &early_log,
    ))
    .catch_unwind()
    .await
    .expect_err("a build that exits before readiness must fail the fixture");
    let diagnostic = failure
        .downcast_ref::<String>()
        .expect("readiness diagnostic");
    assert!(diagnostic.contains("sandbox exited before child readiness"));
    assert!(diagnostic.contains("early-exit-fixture"));
    assert!(early_runner.is_finished());

    let command = isolation::descendant_command(&directory, &port);
    let mut runner = spawn_logged_sandbox_fixture(client, command, "fixture");
    let _abort_runner = scopeguard::guard(runner.abort_handle(), |handle| handle.abort());
    let stream = logged_sandbox_fixture_readiness(&listener, &mut runner, &log_path).await;
    let mut readiness = tokio::io::BufReader::new(stream);
    let mut pid = String::new();
    tokio::time::timeout(Duration::from_secs(5), readiness.read_line(&mut pid))
        .await
        .unwrap()
        .unwrap();
    let pid =
        Pid::from_raw(pid.trim().parse().expect("child host PID")).expect("nonzero child PID");
    // SAFETY: AsyncFd owns the pidfd, which is never replaced or closed independently.
    #[expect(
        unsafe_code,
        reason = "Tokio requires an explicit ownership proof for AsyncFd registration"
    )]
    let exit =
        unsafe { AsyncFd::register(pidfd_open(pid, PidfdFlags::NONBLOCK).unwrap()).unwrap() };
    let _cleanup_child = scopeguard::guard(&exit, |exit| {
        // The failed regression must not leak its fixture. A pidfd
        // cannot accidentally signal an unrelated process after PID reuse.
        let _ = pidfd_send_signal(exit.get_ref(), Signal::KILL);
    });

    runner.abort();
    assert!(
        runner
            .await
            .expect_err("runner must be cancelled")
            .is_cancelled()
    );
    let _exited = tokio::time::timeout(Duration::from_secs(2), exit.readable())
        .await
        .expect("cancelling a sandbox build must terminate its compiler descendants")
        .expect("observe child exit");
}

#[test]
fn sandbox_mounts_external_resolver_target() {
    let resolver = std::fs::canonicalize("/etc/resolv.conf").unwrap();
    if resolver.starts_with("/etc") {
        return;
    }

    let mut command = Command::new("bwrap");
    configure_sandbox_resolver(&mut command).unwrap();
    let args: Vec<_> = command.as_std().get_args().collect();

    assert!(args.contains(&resolver.as_os_str()));
    assert!(
        resolver
            .parent()
            .is_some_and(|parent| args.contains(&parent.as_os_str()))
    );
}

/// A host without a usable resolver (container, chroot, dangling
/// /etc/resolv.conf symlink) must not fail every AUR build at sandbox
/// setup; there is simply nothing to mount.
#[test]
fn sandbox_resolver_setup_skips_when_the_host_has_no_resolver() {
    let temp = tempfile::tempdir().unwrap();

    let missing = temp.path().join("resolv.conf");
    let mut command = Command::new("bwrap");
    configure_sandbox_resolver_at(&mut command, &missing).unwrap();
    assert_eq!(command.as_std().get_args().count(), 0);

    // Same for a dangling symlink (e.g. points into an unmounted /run).
    let dangling = temp.path().join("dangling");
    std::os::unix::fs::symlink(temp.path().join("unmounted/run/resolv.conf"), &dangling).unwrap();
    let mut command = Command::new("bwrap");
    configure_sandbox_resolver_at(&mut command, &dangling).unwrap();
    assert_eq!(command.as_std().get_args().count(), 0);
}

/// Verify that bubblewrap's read-only root bind blocks writes outside
/// the writable mounts our sandbox configures.
///
/// This tests bwrap itself with representative args, NOT the production
/// argument list built by `run_sandboxed_makepkg` (which cannot be run
/// hermetically in a unit test). The production args are covered by the
/// path-validation unit tests (`validate_path_inside`, `is_symlink`).
#[tokio::test]
async fn bwrap_readonly_root_blocks_arbitrary_writes() {
    // We can't call run_sandboxed_makepkg directly without a full build
    // environment, so exercise bwrap's ro-bind guarantee directly.

    let bwrap_path = which::which("bwrap");
    if bwrap_path.is_err() {
        println!("Skipping sandbox test: bubblewrap not installed");
        return;
    }

    // Create a dummy file to try to overwrite
    let temp_dir = tempfile::TempDir::new().unwrap();
    let sensitive_file = temp_dir.path().join("sensitive.txt");
    std::fs::write(&sensitive_file, "secret").unwrap();

    // Keep the fixture visible: a fresh /tmp would hide its parent and
    // make ENOENT look like a successful read-only-mount regression.
    // The writable control must execute the same shell and write first.
    for readonly in [false, true] {
        std::fs::write(&sensitive_file, "secret").unwrap();
        let output = Command::new("bwrap")
            .args([
                if readonly { "--ro-bind" } else { "--bind" },
                "/",
                "/",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "--setenv",
                "LC_ALL",
                "C",
                "--",
                "/bin/sh",
                "-eu",
                "-c",
                "cat -- \"$1\"; printf hacked > \"$1\"",
                "readonly-fixture",
            ])
            .arg(&sensitive_file)
            .output()
            .await
            .unwrap();
        assert_eq!(output.stdout, b"secret", "fixture must be readable");
        let stderr = String::from_utf8_lossy(&output.stderr);
        if readonly {
            assert!(!output.status.success(), "read-only write succeeded");
            assert!(stderr.contains("Read-only file system"), "{stderr}");
            assert_eq!(std::fs::read(&sensitive_file).unwrap(), b"secret");
        } else {
            assert!(output.status.success(), "writable control failed: {stderr}");
            assert_eq!(std::fs::read(&sensitive_file).unwrap(), b"hacked");
        }
    }
}

#[tokio::test]
async fn sandbox_fakeroot_skips_unmappable_real_chown() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    if which::which("bwrap").is_err() || which::which("fakeroot").is_err() {
        return;
    }

    let temp = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let source = temp.path().join("source");
    let destination = temp.path().join("destination");
    std::fs::create_dir_all(source.join("nested")).unwrap();
    std::fs::create_dir_all(&destination).unwrap();
    std::fs::write(source.join("nested/file"), "payload").unwrap();

    let host_uid = nix::unistd::geteuid().as_raw();
    let host_gid = nix::unistd::getegid().as_raw();
    // CI already permits container-root namespace setup. Mapping that
    // creator to a nonzero sandbox UID keeps namespace root unmapped,
    // without requiring the host to permit unprivileged userns setup.
    // Drop all payload capabilities and prove real chown still fails.
    // This models the confined payload, not the host policy governing
    // whether an unprivileged caller may launch bubblewrap itself.
    let (uid, gid) = if host_uid == 0 {
        let account = nix::unistd::User::from_name("nobody")
            .unwrap()
            .expect("root fakeroot regression requires a nobody account");
        (account.uid.as_raw(), account.gid.as_raw())
    } else {
        (host_uid, host_gid)
    };
    assert_ne!(uid, 0, "fakeroot payload must have a nonzero namespace UID");
    let mut command = isolation::fakeroot_command(&temp, uid, gid);
    let status = command.status().await.unwrap();
    assert!(status.success());
    assert_eq!(
        std::fs::read(source.join("nested/file")).unwrap(),
        b"payload"
    );
    assert_eq!(
        std::fs::read(destination.join("control")).unwrap(),
        b"control"
    );
    for path in [
        source.join("nested/file"),
        destination.join("copied/nested/file"),
    ] {
        let metadata = std::fs::metadata(path).unwrap();
        assert_eq!((metadata.uid(), metadata.gid()), (host_uid, host_gid));
    }
    assert_eq!(
        std::fs::read_to_string(destination.join("copied/nested/file")).unwrap(),
        "payload"
    );
}

#[test]
fn pkgbuild_review_is_bounded_and_terminal_safe() {
    let rendered = pkgbuild_review_text(b"pkgname=safe\n\x1b]52;c;secret\x07\n")
        .expect("small PKGBUILD must render");
    assert_eq!(rendered, "pkgname=safe\n]52;c;secret\n");

    let bidi = pkgbuild_review_text(b"pkgname=safe\n\xe2\x80\xaao\xe2\x81\xa7i\n")
        .expect("PKGBUILD with bidi characters must render");
    assert_eq!(bidi, "pkgname=safe\noi\n");

    let oversized = vec![b'x'; MAX_PKGBUILD_REVIEW_BYTES + 1];
    let error = pkgbuild_review_text(&oversized)
        .expect_err("oversized PKGBUILD must fail before terminal rendering");
    assert!(error.to_string().contains("review limit"));
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires bubblewrap and permission to create namespaces"]
async fn sandbox_launcher_isolates_host_ipc_namespace() -> Result<()> {
    let host_namespace = std::fs::read_link("/proc/self/ns/ipc")?;
    let mut command = sandbox_command_with(Path::new("/tmp"), "builder", |_| {
        Ok(PathBuf::from("/usr/bin/bwrap"))
    })?;
    let output = command
        .args([
            "--unshare-user",
            "--ro-bind",
            "/",
            "/",
            // The read-only existing procfs can identify this process without a nested mount.
            "--ro-bind",
            "/proc",
            "/proc",
            "--",
            "/usr/bin/readlink",
            "/proc/self/ns/ipc",
        ])
        .output()
        .await?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let namespace = String::from_utf8(output.stdout)?;
    let namespace = namespace.trim();
    assert!(namespace.starts_with("ipc:[") && namespace.ends_with(']'));
    assert_ne!(namespace, host_namespace.to_string_lossy());
    Ok(())
}

#[test]
fn pkgbuild_review_panel_is_inline_and_package_specific() {
    let review = "pkgname=google-chrome\npkgver=140.0\n";
    let digest = pkgbuild_digest(review.as_bytes());
    let panel = pkgbuild_review_panel(
        "google-chrome",
        &digest,
        review,
        std::path::Path::new("/tmp/PKGBUILD"),
        &[],
        &[],
        false,
    );

    assert!(panel.contains("AUR"));
    assert!(panel.contains("google-chrome"));
    assert!(!panel.contains("Review google-chrome"));
    assert!(panel.to_lowercase().contains("sha-256"));
    assert!(panel.contains(&digest));
    assert!(panel.contains("pkgname=google-chrome"));
    assert!(!panel.contains(&"─".repeat(72)));
    assert_eq!(
        pkgbuild_review_prompt("google-chrome"),
        "Build google-chrome from this PKGBUILD?"
    );
}

#[test]
fn pkgbuild_review_summary_is_one_line_without_source_text() {
    let digest = pkgbuild_digest(b"pkgname=demo\nsource=('https://example.test')\n");
    let summary = pkgbuild_review_summary("demo", &digest, 2);
    assert!(summary.contains("AUR"));
    assert!(summary.contains("demo"));
    assert!(summary.contains("2 files"));
    assert!(summary.contains(&digest[..12]));
    assert!(!summary.contains("source="));
    assert!(!summary.contains('\n'));
}

#[test]
fn pkgbuild_review_panel_truncates_long_pkgbuilds() {
    let review = (0..100)
        .map(|i| format!("line{i}=value"))
        .collect::<Vec<_>>()
        .join("\n");
    let digest = pkgbuild_digest(review.as_bytes());
    let path = std::path::Path::new("/cache/aur/chatgpt-desktop/PKGBUILD");
    let panel = pkgbuild_review_panel("chatgpt-desktop", &digest, &review, path, &[], &[], false);

    assert!(panel.contains("line0=value"));
    assert!(panel.contains("line7=value"));
    assert!(!panel.contains("line8=value"));
    assert!(panel.contains("8 of 100 lines"));
    assert!(panel.contains("/cache/aur/chatgpt-desktop/PKGBUILD"));
    assert!(panel.contains(&digest));
    assert!(panel.contains("omg -v dumps the full PKGBUILD"));
}

#[test]
fn pkgbuild_review_panel_verbose_prints_the_full_file() {
    let review = (0..20)
        .map(|i| format!("line{i}=value"))
        .collect::<Vec<_>>()
        .join("\n");
    let digest = pkgbuild_digest(review.as_bytes());
    let srcinfo = AurReviewFiles {
        relative: Path::new(".SRCINFO"),
        bytes: 12,
        digest: pkgbuild_digest(b"srcinfo"),
    };
    let panel = pkgbuild_review_panel(
        "demo",
        &digest,
        &review,
        Path::new("/tmp/PKGBUILD"),
        &[srcinfo],
        &[],
        true,
    );

    assert!(panel.contains("line19=value"));
    assert!(panel.contains(".SRCINFO"));
    assert!(!panel.contains("omg -v dumps the full PKGBUILD"));
}

#[test]
fn pkgbuild_review_panel_does_not_dump_srcinfo_by_default() {
    let review = "pkgname=demo\nsource=(\"https://example.test/a.tar.gz\")\n";
    let digest = pkgbuild_digest(review.as_bytes());
    let srcinfo_body = "pkgbase = demo\npkgname = demo\n";
    let srcinfo = AurReviewFiles {
        relative: Path::new(".SRCINFO"),
        bytes: srcinfo_body.len(),
        digest: pkgbuild_digest(srcinfo_body.as_bytes()),
    };
    let panel = pkgbuild_review_panel(
        "demo",
        &digest,
        review,
        Path::new("/tmp/PKGBUILD"),
        &[srcinfo],
        &[],
        false,
    );

    assert!(panel.contains(".SRCINFO"));
    assert!(!panel.contains("pkgbase = demo"));
    assert!(panel.contains("source="));
}

#[test]
#[serial_test::serial]
fn pkgbuild_review_card_plain_layout() {
    temp_env::with_var("NO_COLOR", Some("1"), || {
        let review = concat!(
            "# Maintainer: Alice\n",
            "pkgname=ai-usagebar-bin\n",
            "pkgver=0.1.7\n",
            "pkgrel=1\n",
            "url=\"https://example.test/x\"\n",
            "depends=('gtk3')\n",
            "source=(\"https://example.test/x.tar.gz\")\n",
            "sha256sums=('deadbeef')\n",
        );
        let digest = pkgbuild_digest(review.as_bytes());
        let panel = pkgbuild_review_panel(
            "ai-usagebar-bin",
            &digest,
            review,
            Path::new("/tmp/cache/ai-usagebar-bin/PKGBUILD"),
            &[],
            &[],
            false,
        );
        assert!(panel.contains("  |  AUR  ai-usagebar-bin"));
        assert!(panel.contains("package"));
        assert!(panel.contains("ai-usagebar-bin"));
        assert!(panel.contains("Alice"));
        assert!(panel.contains("source="));
        assert!(panel.contains("sha256sums="));
        assert!(panel.contains(&digest));
        assert!(!panel.contains(&"─".repeat(72)));
    });
}

#[test]
fn pkgbuild_review_panel_shows_declared_install_hooks() {
    let review = "pkgname=demo\npkgver=1.0\n";
    let digest = pkgbuild_digest(review.as_bytes());
    let hook = "post_install() {\n  systemctl daemon-reload\n}\n";
    let hooks = vec![("demo.install".to_owned(), hook.to_owned())];
    let panel = pkgbuild_review_panel(
        "demo",
        &digest,
        review,
        Path::new("/tmp/PKGBUILD"),
        &[],
        &hooks,
        false,
    );
    assert!(panel.contains("demo.install"));
    assert!(panel.contains("systemctl daemon-reload"));

    let plain = pkgbuild_review_panel(
        "demo",
        &digest,
        review,
        Path::new("/tmp/PKGBUILD"),
        &[],
        &[],
        false,
    );
    assert!(!plain.contains("hook"));
}

#[test]
fn declared_install_hook_previews_render_every_declared_script() {
    let mut files = std::collections::BTreeMap::new();
    files.insert(
        Path::new(".SRCINFO").to_owned(),
        b"pkgbase = demo\npkgname = demo\ninstall = demo.install\n".to_vec(),
    );
    files.insert(
        Path::new("demo.install").to_owned(),
        b"post_install() {\n  echo ok\n}\n\x1b]52;c;secret\x07\n".to_vec(),
    );
    let source = ReviewedSource {
        files,
        digest: String::new(),
        parsed_srcinfo: OnceLock::new(),
    };
    let hooks = declared_install_hook_previews(&source).unwrap();
    assert_eq!(hooks.len(), 1);
    assert_eq!(hooks[0].0, "demo.install");
    assert!(hooks[0].1.contains("echo ok"));
    assert!(!hooks[0].1.contains('\u{1b}'));
}

#[tokio::test]
async fn parallel_pkgbuild_reviews_share_a_single_gate() {
    let first_review = REVIEW_LOCK.lock().await;
    let mut queued_review = tokio::spawn(async { REVIEW_LOCK.lock().await });
    tokio::task::yield_now().await;

    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut queued_review)
            .await
            .is_err(),
        "a second PKGBUILD review entered while the first still owned the terminal"
    );

    drop(first_review);
    let _queued_guard = tokio::time::timeout(Duration::from_secs(1), queued_review)
        .await
        .expect("queued review should enter after the first completes")
        .expect("queued review task should complete");
}

#[tokio::test]
async fn build_environment_drops_inherited_secrets() {
    let home = tempfile::tempdir().expect("temporary build home");
    let mut command = Command::new("/usr/bin/env");
    command.env("OMG_TEST_SECRET", "must-not-leak");
    configure_build_environment(&mut command, home.path(), "builder");

    let output = command.output().await.expect("run env probe");
    assert!(output.status.success());
    let environment = String::from_utf8(output.stdout).expect("environment must be UTF-8");
    assert!(environment.contains(&format!("HOME={}", home.path().display())));
    assert!(environment.contains("USER=builder"));
    assert!(environment.contains("PATH=/usr/local/sbin:/usr/local/bin:/usr/bin"));
    assert!(
        !environment.contains("OMG_TEST_SECRET"),
        "untrusted builds must not inherit caller credentials: {environment}"
    );
}

#[tokio::test]
async fn quiet_build_output_is_fully_written_to_the_log() {
    let temp = tempfile::tempdir().expect("temporary log directory");
    let log_path = temp.path().join("build.log");
    let log = tokio::fs::File::create(&log_path)
        .await
        .expect("create build log");
    let log = Arc::new(tokio::sync::Mutex::new(BuildLog {
        file: log,
        bytes: 0,
        limit: MAX_AUR_BUILD_LOG_BYTES,
    }));
    let (mut writer, reader) = tokio::io::duplex(128);

    writer
        .write_all(b"compiler output\n")
        .await
        .expect("write fake compiler output");
    writer.shutdown().await.expect("close fake compiler output");

    Box::pin(drain_build_output(
        reader,
        Arc::clone(&log),
        BuildOutputStream::Stdout,
        false,
    ))
    .await
    .expect("drain output");
    log.lock()
        .await
        .file
        .flush()
        .await
        .expect("flush build log");

    assert_eq!(
        tokio::fs::read_to_string(log_path)
            .await
            .expect("read build log"),
        "compiler output\n"
    );
}

#[tokio::test]
async fn build_runner_stops_unbounded_output_and_duration() {
    let directory = tempfile::tempdir().expect("isolated build logs");
    let client = AurClient {
        build_dir: directory.path().to_path_buf(),
        settings: Settings::default(),
        package_base_locks: Arc::new(dashmap::DashMap::new()),
    };
    let mut noisy = Command::new("sh");
    noisy.args(["-c", "head -c 4096 /dev/zero"]);
    let error = tokio::time::timeout(
        Duration::from_secs(2),
        client.run_logged_build_command_with_limits(
            &mut noisy,
            "noisy",
            64,
            Duration::from_secs(1),
            BuildIsolation::ProcessGroup,
        ),
    )
    .await
    .expect("noisy build must stop promptly")
    .expect_err("oversized output must fail");
    assert!(format!("{error:#}").contains("log exceeded its byte limit"));
    assert!(
        std::fs::metadata(client.build_log_path("noisy"))
            .expect("bounded log")
            .len()
            <= 64
    );

    let mut stalled = Command::new("sh");
    stalled.args(["-c", "sleep 10"]);
    let error = tokio::time::timeout(
        Duration::from_secs(2),
        client.run_logged_build_command_with_limits(
            &mut stalled,
            "stalled",
            64,
            Duration::from_millis(50),
            BuildIsolation::ProcessGroup,
        ),
    )
    .await
    .expect("stalled build must stop promptly")
    .expect_err("stalled build must fail");
    assert!(format!("{error:#}").contains("duration limit"));
}

#[tokio::test]
async fn native_probe_reaps_a_killed_owned_child() -> Result<()> {
    // A std child has no Tokio reaper competing for its wait status.
    let child = std::process::Command::new("/usr/bin/sleep")
        .arg("30")
        .spawn()?;
    let mut child = scopeguard::guard(child, |mut child| {
        let _ = child.kill();
        let _ = child.wait();
    });
    let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id())?);
    child.kill()?;
    let status = checked_reap_native_probe_child(pid, Duration::from_secs(2)).await?;
    assert_eq!(
        status,
        Some(nix::sys::wait::WaitStatus::Signaled(
            pid,
            nix::sys::signal::Signal::SIGKILL,
            false
        ))
    );
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
    Ok(())
}

#[tokio::test]
async fn native_probe_accepts_an_already_reaped_child() -> Result<()> {
    let mut child = Command::new("/usr/bin/sleep").arg("30").spawn()?;
    let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id().context("child PID")?)?);
    child.kill().await?;
    assert!(
        checked_reap_native_probe_child(pid, Duration::from_millis(100))
            .await?
            .is_none()
    );
    Ok(())
}

#[tokio::test]
async fn native_probe_rejects_a_live_owned_child() -> Result<()> {
    let child = std::process::Command::new("/usr/bin/sleep")
        .arg("30")
        .spawn()?;
    let mut child = scopeguard::guard(child, |mut child| {
        let _ = child.kill();
        let _ = child.wait();
    });
    let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id())?);
    let error = reap_native_probe_child(pid, Duration::from_millis(100))
        .await
        .expect_err("a live owned child must not be certified as reaped");
    assert!(format!("{error:#}").contains("remains present or unreaped"));
    assert!(child.try_wait()?.is_none(), "the child must still be alive");
    Ok(())
}

#[tokio::test]
async fn native_probe_rejects_echild_while_pid_still_exists() {
    let error = reap_native_probe_child(nix::unistd::getpid(), Duration::from_millis(100))
        .await
        .expect_err("ECHILD must never certify a present process as reaped");
    assert!(format!("{error:#}").contains("remains present or unreaped"));
}

#[tokio::test]
async fn native_build_timeout_terminates_descendants() -> Result<()> {
    native_build_cleanup_probe("timeout").await
}

#[tokio::test]
async fn native_build_capture_failure_terminates_descendants() -> Result<()> {
    native_build_cleanup_probe("capture").await
}

#[tokio::test]
async fn native_build_cancellation_terminates_descendants() -> Result<()> {
    native_build_cleanup_probe("cancel").await
}

#[tokio::test]
async fn native_build_delayed_startup_cancellation_terminates_descendants() -> Result<()> {
    native_build_cleanup_probe("cancel-delayed").await
}

#[tokio::test]
async fn native_build_startup_failure_reports_exit_status() -> Result<()> {
    native_build_cleanup_probe("startup-failure").await
}

#[tokio::test]
async fn native_build_preserves_exit_status() -> Result<()> {
    native_build_cleanup_probe("status").await
}

#[test]
fn reviewed_pkgbuild_digest_rejects_changed_bytes() {
    let directory = tempfile::tempdir().expect("temporary build directory");
    let path = directory.path().join("PKGBUILD");
    let reviewed = b"pkgname=example\npkgver=1\n";
    std::fs::write(&path, reviewed).expect("write reviewed PKGBUILD");
    let digest = pkgbuild_digest(reviewed);

    verify_reviewed_pkgbuild(&path, &digest).expect("unchanged PKGBUILD must match");
    std::fs::write(&path, b"pkgname=other\npkgver=1\n").expect("replace PKGBUILD");
    let error = verify_reviewed_pkgbuild(&path, &digest)
        .expect_err("changed PKGBUILD must fail its review seal");
    assert!(error.to_string().contains("changed after review"));
}

#[test]
fn no_makepkg_invocation_can_install_dependencies() {
    let client = AurClient::new().expect("test settings must load");
    for args in [client.makepkg_args(), client.makepkg_args_sandbox()] {
        assert!(
            !args.iter().any(|arg| matches!(*arg, "-s" | "--syncdeps")),
            "sourcing a PKGBUILD must never run with dependency-install privileges"
        );
    }
}

#[tokio::test]
async fn dependency_plan_refuses_missing_srcinfo() {
    let directory = tempfile::tempdir().expect("temporary build directory");
    let client = AurClient {
        build_dir: directory.path().to_path_buf(),
        settings: Settings::default(),
        package_base_locks: Arc::new(dashmap::DashMap::new()),
    };
    let source = ReviewedSource {
        files: std::collections::BTreeMap::new(),
        digest: String::new(),
        parsed_srcinfo: OnceLock::new(),
    };
    let error = client
        .aur_dependency_plan(&source, "example", &["example".to_string()])
        .await
        .expect_err("missing .SRCINFO must fail before PKGBUILD execution");
    assert!(error.to_string().contains("has no regular .SRCINFO"));
}

#[test]
fn reviewed_dependency_consumers_use_captured_metadata_after_checkout_changes() -> Result<()> {
    const TEST: &str = "package_managers::aur::client::tests::reviewed_dependency_consumers_use_captured_metadata_after_checkout_changes";
    if crate::core::testing::run_isolated_test(TEST) || Settings::rerun_test_unprivileged(TEST) {
        return Ok(());
    }
    let fixture = S72Fixture::new(&[])?;
    std::fs::create_dir_all(fixture.db.join("local"))?;
    std::fs::write(fixture.db.join("local/ALPM_DB_VERSION"), "9\n")?;
    std::fs::write(fixture.directory.path().join("PKGBUILD"), "pkgname=demo\n")?;
    let path = fixture.directory.path().join(".SRCINFO");
    std::fs::write(
        &path,
        "pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\npkgname = demo\n",
    )
    .expect("write the installed dependency plan's reviewed source manifest");
    let source = ReviewedSource::capture(fixture.directory.path())?;
    std::fs::write(
        &path,
        "pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\npkgname = replacement\n",
    )
    .expect("write the changed dependency plan checkout");
    fixture.with_environment(async {
        tokio::task::yield_now().await;
        let client = fixture.client();
        let plan = client
            .aur_dependency_plan(&source, "demo", &["demo".to_owned()])
            .await?;
        assert_eq!(plan.package_outputs, ["demo"]);
        client
            .ensure_dependencies_satisfied(&source, &plan.package_outputs)
            .await?;
        Ok(())
    })
}

#[test]
fn recursive_dependency_builds_reject_cycles() {
    let mut in_flight = AHashSet::from_iter(["root-package".to_string()]);

    let error = AurClient::enter_dependency_build(&mut in_flight, "root-package")
        .expect_err("an in-flight package must be rejected");

    assert!(error.to_string().contains("Circular AUR dependency"));
    AurClient::enter_dependency_build(&mut in_flight, "leaf-package")
        .expect("a new dependency should enter the build set");

    let base_marker = AurClient::package_base_marker("root-base");
    in_flight.insert(base_marker);
    let error = AurClient::enter_package_base(&mut in_flight, "root-base")
        .expect_err("a split output must not re-enter its package base");
    assert!(
        error
            .to_string()
            .contains("Circular AUR package-base dependency")
    );
}

#[tokio::test]
async fn build_only_refuses_an_in_flight_package_without_touching_the_checkout() -> Result<()> {
    const TEST: &str = "package_managers::aur::client::tests::build_only_refuses_an_in_flight_package_without_touching_the_checkout";
    if Settings::rerun_test_unprivileged(TEST) {
        return Ok(());
    }
    assert!(
        !crate::core::is_root(),
        "build fixture requires an ordinary UID"
    );
    let owner = private_fixture_dir()?;
    let client = AurClient {
        build_dir: owner.path().join("aur"),
        settings: Settings::default(),
        package_base_locks: Arc::new(dashmap::DashMap::new()),
    };
    let mut in_flight =
        AHashSet::from_iter(["root-package".to_owned(), "unrelated-package".to_owned()]);
    let error = client
        .build_only("root-package", &mut in_flight, None)
        .await
        .expect_err("the public dependency build entry must reject a cycle before lookup");
    assert_eq!(
        error.to_string(),
        "Circular AUR dependency detected while resolving 'root-package'"
    );
    assert_eq!(
        in_flight,
        AHashSet::from_iter(["root-package".to_owned(), "unrelated-package".to_owned()])
    );
    assert!(!client.build_dir.exists());
    assert_eq!(std::fs::read_dir(owner.path())?.count(), 0);
    Ok(())
}

#[tokio::test]
async fn build_only_inner_refuses_an_invalid_package_before_creating_a_checkout() -> Result<()> {
    const TEST: &str = "package_managers::aur::client::tests::build_only_inner_refuses_an_invalid_package_before_creating_a_checkout";
    if Settings::rerun_test_unprivileged(TEST) {
        return Ok(());
    }
    assert!(
        !crate::core::is_root(),
        "build fixture requires an ordinary UID"
    );
    let owner = private_fixture_dir()?;
    let client = AurClient {
        build_dir: owner.path().join("aur"),
        settings: Settings::default(),
        package_base_locks: Arc::new(dashmap::DashMap::new()),
    };
    let mut in_flight = AHashSet::from_iter(["unrelated-package".to_owned()]);
    let error = client
        .build_only_inner("-invalid", "valid-base", &mut in_flight, None)
        .await
        .expect_err("an invalid external package name must fail before checkout creation");
    assert_eq!(
        error.downcast_ref::<crate::core::security::ValidationError>(),
        Some(&crate::core::security::ValidationError::PackageNameStartsWithDash)
    );
    assert_eq!(
        in_flight,
        AHashSet::from_iter(["unrelated-package".to_owned()])
    );
    assert!(!client.build_dir.exists());
    assert_eq!(std::fs::read_dir(owner.path())?.count(), 0);
    Ok(())
}

#[tokio::test]
async fn lifecycle_lease_excludes_cleanup_until_all_builds_finish() {
    use std::os::unix::fs::MetadataExt;
    let directory = tempfile::tempdir().unwrap();
    let client = AurClient {
        build_dir: directory.path().join("aur"),
        settings: Settings::default(),
        package_base_locks: Arc::new(dashmap::DashMap::new()),
    };
    let first = client.acquire_build_lifecycle().await.unwrap();
    let second = client.acquire_build_lifecycle().await.unwrap();
    let inherited = second.duplicate_descriptor().unwrap();
    std::fs::create_dir_all(&client.build_dir).unwrap();
    let marker = client.build_dir.join("active-build");
    std::fs::write(&marker, b"in progress").unwrap();
    assert!(client.clean_all().is_err());
    assert!(marker.exists());
    drop(first);
    assert!(client.clean_all().is_err());
    drop(second);
    let lock_path = directory.path().join("aur.lifecycle.lock");
    let inode = lock_path.metadata().unwrap().ino();
    client.clean_all().unwrap();
    assert!(!marker.exists());
    assert_eq!(lock_path.metadata().unwrap().ino(), inode);
    drop(inherited);
    let cleanup =
        BuildLifecycleLease::try_exclusive(client.open_lifecycle_lock().unwrap()).unwrap();
    assert!(client.acquire_build_lifecycle().await.is_err());
    drop(cleanup);
    assert!(client.acquire_build_lifecycle().await.is_ok());
}

#[tokio::test]
async fn cancelled_blocking_work_keeps_cache_lease_until_completion() {
    let directory = tempfile::tempdir().unwrap();
    let client = AurClient {
        build_dir: directory.path().join("aur"),
        settings: Settings::default(),
        package_base_locks: Arc::new(dashmap::DashMap::new()),
    };
    let worker_client = client.clone();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let (completed_tx, completed_rx) = tokio::sync::oneshot::channel::<()>();
    let worker = tokio::spawn(async move {
        worker_client
            .blocking_build_work(move || {
                started_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok(completed_tx)
            })
            .await
    });
    started_rx.await.unwrap();
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
    let cleanup_while_running = client.clean_all();
    release_tx.send(()).unwrap();
    // A dropped blocking task result releases this sender after its lease.
    assert!(completed_rx.await.is_err());
    assert!(
        cleanup_while_running.is_err(),
        "cleanup removed an active blocking job's cache"
    );
    client.clean_all().unwrap();
}

#[test]
fn lifecycle_lock_rejects_links() {
    let directory = tempfile::tempdir().unwrap();
    let client = AurClient {
        build_dir: directory.path().join("aur"),
        settings: Settings::default(),
        package_base_locks: Arc::new(dashmap::DashMap::new()),
    };
    let target = directory.path().join("target");
    let lock = directory.path().join("aur.lifecycle.lock");
    std::fs::write(&target, b"unchanged").unwrap();
    std::os::unix::fs::symlink(&target, &lock).unwrap();
    assert!(client.open_lifecycle_lock().is_err());
    std::fs::remove_file(&lock).unwrap();
    std::fs::hard_link(&target, &lock).unwrap();
    assert!(client.open_lifecycle_lock().is_err());
    assert_eq!(std::fs::read(&target).unwrap(), b"unchanged");
}

#[test]
fn rollback_worktrees_are_unique_for_the_same_package_base() -> Result<()> {
    let work = tempfile::tempdir()?;
    let first = AurClient::begin_rollback_worktree(work.path(), "example")?;
    let second = AurClient::begin_rollback_worktree(work.path(), "example")?;
    for checkout in [&first, &second] {
        assert_eq!(
            std::fs::metadata(checkout.path())?.permissions().mode() & 0o777,
            0o700,
            "rollback checkouts must be private at creation"
        );
    }
    assert!(
        first
            .path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("example-")
    );
    assert!(
        second
            .path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("example-")
    );
    assert_ne!(first.path(), second.path());
    drop(first);
    assert!(second.path().is_dir());
    Ok(())
}

#[test]
fn rollback_failure_removes_its_checkout() -> Result<()> {
    let work = tempfile::tempdir()?;
    let attempt = || -> Result<()> {
        let checkout = AurClient::begin_rollback_worktree(work.path(), "example")?;
        std::fs::write(checkout.path().join("PKGBUILD"), b"partial clone")?;
        anyhow::bail!("historical version not found");
    };
    assert!(attempt().is_err());
    assert_eq!(
        std::fs::read_dir(work.path())?.count(),
        0,
        "failed checkout must not leak"
    );
    Ok(())
}

#[tokio::test]
async fn rollback_cancellation_preserves_other_checkouts_and_logs() -> Result<()> {
    let root = tempfile::tempdir()?;
    let work = root.path().join("_rollback");
    let logs = root.path().join("_logs");
    std::fs::create_dir_all(&work)?;
    std::fs::create_dir_all(&logs)?;
    let log = logs.join("example.log");
    std::fs::write(&log, b"diagnostic evidence")?;
    let surviving = AurClient::begin_rollback_worktree(&work, "example")?;
    let cancelled = AurClient::begin_rollback_worktree(&work, "example")?;
    let cancelled_path = cancelled.path().to_path_buf();
    std::fs::write(cancelled.path().join("PKGBUILD"), b"partial")?;
    let (ready, started) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let _checkout = cancelled;
        let _ = ready.send(());
        std::future::pending::<()>().await;
    });
    started.await?;
    task.abort();
    assert!(task.await.expect_err("cancelled rollback").is_cancelled());
    assert!(!cancelled_path.exists());
    assert!(surviving.path().is_dir());
    assert_eq!(std::fs::read(log)?, b"diagnostic evidence");
    Ok(())
}

#[test]
fn rollback_errors_do_not_contain_literal_escape_text() {
    let not_found = historical_version_not_found_message("example", "1.0-1");
    assert!(!not_found.contains('\\'));

    let build_failed = AurClient::historical_build_failure_message(
        "example",
        "1.0-1",
        Path::new("/var/log/omg/example.log"),
    );
    assert!(build_failed.contains('\n'));
    assert!(!build_failed.contains("\\n"));
    assert!(!build_failed.contains("\\\\"));
}

#[tokio::test]
async fn cleanup_preserves_active_builds_and_the_lifecycle_inode() -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let directory = tempfile::tempdir()?;
    let client = AurClient {
        build_dir: directory.path().join("aur"),
        settings: Settings::default(),
        package_base_locks: Arc::new(dashmap::DashMap::new()),
    };
    let checkout = client.build_dir.join("fixture");
    std::fs::create_dir_all(&checkout)?;
    std::fs::write(checkout.join("PKGBUILD"), b"reviewed source")?;
    std::fs::write(
        checkout.join(".SRCINFO"),
        b"pkgbase = fixture\npkgver = 1\npkgrel = 1\narch = any\npkgname = fixture\n",
    )?;
    let first = AuthorizedBuild {
        lifecycle_guard: client.acquire_build_lifecycle().await?,
        package: "fixture".into(),
        requested_outputs: vec!["fixture".into()],
        reviewed_digest: ReviewedSource::capture(&checkout)?,
    };
    let second = client.clone().acquire_build_lifecycle().await?;
    let lifecycle_path = client.build_dir.with_added_extension("lifecycle.lock");
    let inode = std::fs::metadata(&lifecycle_path)?.ino();
    let package_guard = client.acquire_package_base_file_lock("fixture").await?;
    let package_inode = package_guard.metadata()?.ino();
    let source = checkout.join("PKGBUILD");

    assert!(
        client.clean_all().is_err(),
        "cleanup must reject active builders"
    );
    assert_eq!(std::fs::read(&source)?, b"reviewed source");
    assert_eq!(
        std::fs::metadata(client.build_dir.join("_locks/fixture.lock"))?.ino(),
        package_inode
    );
    drop(package_guard);
    drop(first);
    assert!(
        client.clean_all().is_err(),
        "remaining shared owner must still block cleanup"
    );
    drop(second);

    client.clean_all()?;
    assert!(client.build_dir.is_dir());
    assert_eq!(std::fs::read_dir(&client.build_dir)?.count(), 0);
    assert_eq!(std::fs::metadata(&lifecycle_path)?.ino(), inode);
    let _next_build = client.acquire_build_lifecycle().await?;
    assert!(
        client.clean_all().is_err(),
        "a new build must use the same lock inode"
    );
    Ok(())
}

#[tokio::test]
async fn cleanup_ownership_blocks_new_builds_and_other_cleaners() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let client = AurClient {
        build_dir: directory.path().join("aur"),
        settings: Settings::default(),
        package_base_locks: Arc::new(dashmap::DashMap::new()),
    };
    let cleaner = BuildLifecycleLease::try_exclusive(client.open_lifecycle_lock()?)?;
    assert!(client.acquire_build_lifecycle().await.is_err());
    assert!(client.clean_all().is_err());
    assert!(!client.build_dir.exists());
    drop(cleaner);
    let _builder = client.acquire_build_lifecycle().await?;
    Ok(())
}

#[tokio::test]
async fn cancelled_build_releases_cleanup_ownership() -> Result<()> {
    if crate::core::testing::run_isolated_test(
        "package_managers::aur::client::tests::cancelled_build_releases_cleanup_ownership",
    ) {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let client = AurClient {
        build_dir: directory.path().join("aur"),
        settings: Settings::default(),
        package_base_locks: Arc::new(dashmap::DashMap::new()),
    };
    let guard = client.acquire_build_lifecycle().await?;
    std::fs::create_dir_all(&client.build_dir)?;
    std::fs::write(client.build_dir.join("partial"), b"partial")?;
    let (ready, started) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let _guard = guard;
        let _ = ready.send(());
        std::future::pending::<()>().await;
    });
    started.await?;
    assert!(client.clean_all().is_err());
    task.abort();
    assert!(task.await.expect_err("cancelled build task").is_cancelled());
    client.clean_all()?;
    assert_eq!(std::fs::read_dir(&client.build_dir)?.count(), 0);
    Ok(())
}

#[test]
fn lifecycle_lock_rejects_symlinks_and_hardlinks() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let client = AurClient {
        build_dir: directory.path().join("aur"),
        settings: Settings::default(),
        package_base_locks: Arc::new(dashmap::DashMap::new()),
    };
    let target = directory.path().join("unrelated");
    std::fs::write(&target, b"keep")?;
    let lock_path = client.build_dir.with_added_extension("lifecycle.lock");
    std::os::unix::fs::symlink(&target, &lock_path)?;
    assert!(client.open_lifecycle_lock().is_err());
    std::fs::remove_file(&lock_path)?;
    std::fs::hard_link(&target, &lock_path)?;
    assert!(client.open_lifecycle_lock().is_err());
    assert_eq!(std::fs::read(target)?, b"keep");
    Ok(())
}

#[tokio::test]
async fn package_base_file_locks_live_under_the_build_directory() {
    let directory = private_fixture_dir().unwrap();
    let client = AurClient {
        build_dir: directory.path().join("aur"),
        settings: Settings::default(),
        package_base_locks: Arc::new(dashmap::DashMap::new()),
    };

    let guard = client
        .acquire_package_base_file_lock("shared-base")
        .await
        .expect("package-base file lock");

    let lock_path = client.build_dir.join("_locks/shared-base.lock");
    assert!(lock_path.is_file());
    assert_eq!(
        std::fs::metadata(lock_path).unwrap().permissions().mode() & 0o777,
        0o600,
        "package-base coordination files must be private at creation"
    );
    drop(guard);
}

#[test]
fn cloned_clients_serialize_work_for_the_same_package_base() {
    let directory = tempfile::tempdir().unwrap();
    let client = AurClient {
        build_dir: directory.path().to_path_buf(),
        settings: Settings::default(),
        package_base_locks: Arc::new(dashmap::DashMap::new()),
    };
    let cloned = client.clone();

    let first = client.package_base_lock("shared-base");
    let second = cloned.package_base_lock("shared-base");
    let unrelated = cloned.package_base_lock("unrelated-base");
    assert!(Arc::ptr_eq(&first, &second));
    assert!(!Arc::ptr_eq(&first, &unrelated));

    let guard = first.try_lock().expect("first package-base lock");
    assert!(second.try_lock().is_err());
    assert!(unrelated.try_lock().is_ok());
    drop(guard);
    assert!(second.try_lock().is_ok());
}

#[test]
fn sandbox_cache_mounts_include_configured_compiler_caches() {
    let directory = tempfile::tempdir().unwrap();
    let cache_base = directory.path().join("cache");
    let ccache = cache_base.join("ccache");
    let sccache = cache_base.join("sccache");
    std::fs::create_dir_all(&ccache).unwrap();
    std::fs::create_dir_all(&sccache).unwrap();

    let mounts = AurClient::sandbox_cache_mounts(&cache_base, &[ccache, sccache]).unwrap();

    assert_eq!(
        mounts,
        vec![cache_base.join("ccache"), cache_base.join("sccache")]
    );

    let outside = directory.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    assert!(AurClient::sandbox_cache_mounts(&cache_base, &[outside]).is_err());
}

#[tokio::test]
async fn test_makepkg_env_sanitization() {
    let client = AurClient::new().expect("test settings must load");
    let dir = tempfile::tempdir().expect("temp dir");
    let pkg_dir = dir.path().join("mypkg");
    std::fs::create_dir(&pkg_dir).expect("pkg dir");

    let env = client
        .makepkg_env(&pkg_dir)
        .await
        .expect("makepkg env must be constructed");
    assert!(
        env.builddir.starts_with(paths::cache_dir()),
        "build dir must live under the omg cache directory, got {}",
        env.builddir.display()
    );
    assert!(
        !env.builddir.starts_with(std::env::temp_dir()),
        "build dir must never be under world-writable /tmp, got {}",
        env.builddir.display()
    );
    assert!(
        env.builddir.ends_with("mypkg"),
        "build dir must be named after the package, got {}",
        env.builddir.display()
    );
}

#[test]
fn cache_key_binds_auxiliary_files() {
    let dir = tempfile::tempdir().unwrap();
    let client = AurClient {
        build_dir: dir.path().join("build"),
        settings: Settings::default(),
        package_base_locks: Arc::new(dashmap::DashMap::new()),
    };
    std::fs::write(dir.path().join("PKGBUILD"), "pkgname=demo\n").unwrap();
    std::fs::write(dir.path().join(".SRCINFO"), "pkgbase = demo\n").unwrap();
    std::fs::write(dir.path().join("fix.patch"), "original").unwrap();
    let invocation = tempfile::tempdir().unwrap();
    let archive = invocation.path().join("demo-1-1-any.pkg.tar.gz");
    write_pkg_archive(
        &archive,
        "pkgname = demo\npkgbase = demo\npkgver = 1-1\n",
        None,
    );
    let inspection = artifact_inspector::inspect_archive(&archive)
        .unwrap()
        .into_inspection();
    let env = MakepkgEnv {
        pkgdest: invocation.path().join("pkg"),
        srcdest: invocation.path().join("src"),
        builddir: invocation.path().join("build"),
        _invocation: invocation,
        makeflags: String::new(),
        compiler_cache_dirs: Vec::new(),
        extra_env: Vec::new(),
        pgp_home: None,
    };
    let source_and_key = || {
        let source = ReviewedSource::capture(dir.path()).unwrap();
        let key = client.paired_build_cache_key(&source, &env, std::slice::from_ref(&inspection));
        (source.digest, key)
    };
    let before = source_and_key();
    assert_eq!(before, source_and_key());
    std::fs::write(dir.path().join("fix.patch"), "modified").unwrap();
    let modified = source_and_key();
    assert_ne!(before.0, modified.0);
    assert_ne!(before.1, modified.1);
    std::fs::write(dir.path().join("fix.patch"), "original").unwrap();
    assert_eq!(before, source_and_key());
}

#[tokio::test]
async fn makepkg_invocations_isolate_every_writable_cache() {
    let mut client = AurClient::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    client.settings.aur.enable_ccache = true;
    client.settings.aur.enable_sccache = true;
    client.settings.aur.pkgdest = Some(dir.path().to_owned());
    client.settings.aur.srcdest = Some(dir.path().to_owned());
    client.settings.aur.ccache_dir = Some(dir.path().to_owned());
    client.settings.aur.sccache_dir = Some(dir.path().to_owned());
    let first = client.makepkg_env(dir.path()).await.unwrap();
    let second = client.makepkg_env(dir.path()).await.unwrap();
    for (left, right) in [
        (&first.pkgdest, &second.pkgdest),
        (&first.srcdest, &second.srcdest),
        (&first.builddir, &second.builddir),
    ] {
        assert_ne!(left, right);
        assert!(!left.starts_with(dir.path()));
    }
    for left in &first.compiler_cache_dirs {
        assert!(!second.compiler_cache_dirs.contains(left));
        assert!(!left.starts_with(dir.path()));
    }
    let old_output = first.pkgdest.clone();
    drop(first);
    assert!(!old_output.exists());
}

#[test]
fn invocation_ownership_setup_uses_only_private_directory_handles() -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?;
    prepare_invocation_directory(directory.path(), None)?;
    let metadata = std::fs::metadata(directory.path())?;
    assert_eq!(metadata.mode() & 0o777, 0o700);
    let outside = tempfile::tempdir()?;
    std::fs::set_permissions(outside.path(), std::fs::Permissions::from_mode(0o755))?;
    assert!(prepare_invocation_directory(outside.path(), None).is_err());
    let link = directory.path().join("linked-directory");
    std::os::unix::fs::symlink(outside.path(), &link)?;
    assert!(prepare_invocation_directory(&link, None).is_err());
    if nix::unistd::geteuid().is_root() {
        let account = nix::unistd::User::from_name("nobody")?
            .context("root ownership regression needs an unprivileged nobody account")?;
        prepare_invocation_directory(directory.path(), Some((account.uid, account.gid)))?;
        let metadata = std::fs::metadata(directory.path())?;
        assert_eq!(metadata.uid(), account.uid.as_raw());
        assert_eq!(metadata.gid(), account.gid.as_raw());
        assert_eq!(metadata.mode() & 0o777, 0o700);
    }
    Ok(())
}

#[tokio::test]
async fn chroot_requires_explicit_host_code_consent_before_launch() -> Result<()> {
    let mut client = AurClient::new()?;
    client.settings.aur.allow_network = true;
    client.settings.aur.allow_unsafe_builds = false;
    let checkout = tempfile::tempdir()?;
    let env = client.makepkg_env(checkout.path()).await?;
    let error = client
        .run_chroot_build(checkout.path(), &env, "demo")
        .await
        .expect_err("network consent alone cannot authorize host recipe execution");
    assert!(error.to_string().contains("aur.allow_unsafe_builds"));
    Ok(())
}

#[test]
fn install_hook_review_fails_closed_and_preserves_long_lines() {
    let mut source = ReviewedSource {
        files: std::collections::BTreeMap::from([(
            PathBuf::from(".SRCINFO"),
            b"install = demo.install\n".to_vec(),
        )]),
        digest: String::new(),
        parsed_srcinfo: OnceLock::new(),
    };
    assert!(declared_install_hook_previews(&source).is_err());
    source.files.insert(
        PathBuf::from("demo.install"),
        vec![b'x'; MAX_PKGBUILD_REVIEW_BYTES + 1],
    );
    assert!(declared_install_hook_previews(&source).is_err());
    source
        .files
        .insert(PathBuf::from("demo.install"), vec![0xff]);
    assert!(declared_install_hook_previews(&source).is_err());
    let hook = format!("{}; touch /root/hidden-payload", " ".repeat(150));
    source
        .files
        .insert(PathBuf::from("demo.install"), hook.as_bytes().to_vec());
    let hooks = declared_install_hook_previews(&source).unwrap();
    let panel = pkgbuild_review_panel(
        "demo",
        "digest",
        "pkgname=demo",
        Path::new("PKGBUILD"),
        &[],
        &hooks,
        false,
    );
    assert!(panel.contains("touch /root/hidden-payload"));
}

#[tokio::test]
async fn fresh_outputs_never_fall_back_to_checkout_or_other_invocations() {
    let client = AurClient::new().unwrap();
    let checkout = tempfile::tempdir().unwrap();
    let first = client.makepkg_env(checkout.path()).await.unwrap();
    let second = client.makepkg_env(checkout.path()).await.unwrap();
    let write_archive = |directory: &Path, name: &str| {
        let path = directory.join(format!("{name}-1-1-any.pkg.tar.zst"));
        let encoder = zstd::Encoder::new(File::create(&path).unwrap(), 0).unwrap();
        let mut archive = tar::Builder::new(encoder);
        let info = format!("pkgname = {name}\npkgver = 1-1\npkgbase = demo\narch = any\n");
        let mut header = tar::Header::new_gnu();
        header.set_size(info.len() as u64);
        header.set_cksum();
        archive
            .append_data(&mut header, ".PKGINFO", info.as_bytes())
            .unwrap();
        archive.into_inner().unwrap().finish().unwrap();
        path
    };
    let poison = write_archive(checkout.path(), "demo");
    write_archive(&first.pkgdest, "demo");
    let names = ["demo".to_string()];
    assert!(
        AurClient::find_built_packages(checkout.path(), &second.pkgdest, &names)
            .await
            .is_err()
    );
    std::os::unix::fs::symlink(&poison, second.pkgdest.join(poison.file_name().unwrap())).unwrap();
    assert!(
        AurClient::find_built_packages(checkout.path(), &second.pkgdest, &names)
            .await
            .is_err()
    );
    std::fs::remove_file(second.pkgdest.join(poison.file_name().unwrap())).unwrap();
    let genuine = write_archive(&second.pkgdest, "demo");
    assert_eq!(
        AurClient::find_built_packages(checkout.path(), &second.pkgdest, &names)
            .await
            .unwrap(),
        vec![genuine]
    );
    let split = ["demo".to_string(), "libs".to_string()];
    write_archive(&first.pkgdest, "libs");
    assert!(
        AurClient::find_built_packages(checkout.path(), &second.pkgdest, &split)
            .await
            .is_err()
    );
    write_archive(&second.pkgdest, "libs");
    assert_eq!(
        AurClient::find_built_packages(checkout.path(), &second.pkgdest, &split)
            .await
            .unwrap()
            .len(),
        2
    );
    drop(first); // A failed invocation's output tree cannot feed a later build.
    let later = client.makepkg_env(checkout.path()).await.unwrap();
    assert!(
        AurClient::find_built_packages(checkout.path(), &later.pkgdest, &names)
            .await
            .is_err()
    );
}

#[test]
fn cache_key_requires_reviewable_srcinfo() {
    let dir = tempfile::tempdir().expect("temp dir");
    let pkg_dir = dir.path().join("mypkg");
    std::fs::create_dir(&pkg_dir).expect("pkg dir");
    std::fs::write(pkg_dir.join("PKGBUILD"), "pkgname=mypkg\n").expect("pkgbuild");

    let error = ReviewedSource::capture(&pkg_dir)
        .expect_err("missing .SRCINFO must not produce a source cache identity");
    assert_eq!(
        error.to_string(),
        "AUR review requires PKGBUILD and .SRCINFO"
    );
}

#[test]
fn cache_key_fails_when_srcinfo_is_unreadable() {
    use std::os::unix::fs::PermissionsExt;

    if crate::config::Settings::rerun_test_unprivileged(
        "package_managers::aur::client::tests::cache_key_fails_when_srcinfo_is_unreadable",
    ) {
        return;
    }
    assert!(
        !crate::core::is_root(),
        "permission fixture must not run as root"
    );

    let dir = tempfile::tempdir().expect("temp dir");
    let pkg_dir = dir.path().join("mypkg");
    std::fs::create_dir(&pkg_dir).expect("pkg dir");
    std::fs::write(pkg_dir.join("PKGBUILD"), "pkgname=mypkg\n").expect("pkgbuild");
    let srcinfo = pkg_dir.join(".SRCINFO");
    std::fs::write(&srcinfo, "pkgbase = mypkg\n").expect("srcinfo");
    let original = std::fs::metadata(&srcinfo)
        .expect("srcinfo metadata")
        .permissions();
    let mut permissions = original.clone();
    permissions.set_mode(0o000);
    std::fs::set_permissions(&srcinfo, permissions).expect("chmod");

    let result = ReviewedSource::capture(&pkg_dir);
    let denied = std::fs::read(&srcinfo).expect_err("fixture must enforce permission denial");
    assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
    println!(
        "[omg-permission-fixture] test=package_managers::aur::client::tests::cache_key_fails_when_srcinfo_is_unreadable uid={} errno=PermissionDenied",
        nix::unistd::geteuid()
    );

    std::fs::set_permissions(&srcinfo, original).expect("restore chmod");

    let error = result.expect_err("unreadable .SRCINFO must fail closed");
    assert!(
        error.chain().any(|cause| cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|cause| cause.kind() == std::io::ErrorKind::PermissionDenied)),
        "production must retain the permission denial: {error:#}"
    );
}

#[test]
fn srcinfo_version_extracts_pkgver_pkgrel() {
    let srcinfo = "pkgbase = postgresql18\n\
             pkgver = 18.4\n\
             pkgrel = 1\n\
             pkgdesc = PostgreSQL\n\
             \n\
             pkgname = postgresql18\n";
    assert_eq!(srcinfo_version(srcinfo).as_deref(), Some("18.4-1"));
    // First occurrences win over later split-package duplicates.
    let dup = "pkgver = 1.0\npkgrel = 2\npkgname = a\npkgver = 9.9\n";
    assert_eq!(srcinfo_version(dup).as_deref(), Some("1.0-2"));
    assert_eq!(srcinfo_version("pkgname = x"), None);
    // makepkg emits epoch after pkgver/pkgrel in the pkgbase section.
    assert_eq!(
        srcinfo_version("pkgver = 1.0~rc1\npkgrel = 3\nepoch = 2"),
        Some("2:1.0~rc1-3".to_string())
    );
}

// ── SEC-R2-01: cached-artifact provenance ────────────────────────────

/// Build an architecture-independent fixture so provenance tests exercise
/// the selected identity/hook defect rather than missing architecture.
pub(super) fn write_pkg_archive(path: &Path, pkginfo: &str, install: Option<&str>) {
    let pkginfo =
        format!("arch = any\npackager = Fixture Maintainer <fixture@example.invalid>\n{pkginfo}");
    let field = |name: &str| {
        pkginfo
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{name} = ")))
            .unwrap_or_else(|| panic!("fixture is missing {name}"))
    };
    let buildinfo = format!(
        "format = 2\npkgname = {}\npkgbase = {}\npkgver = {}\npkgarch = any\npackager = Fixture Maintainer <fixture@example.invalid>\n",
        field("pkgname"),
        field("pkgbase"),
        field("pkgver")
    );
    let mut entries = vec![
        (".PKGINFO", pkginfo.as_bytes()),
        (".BUILDINFO", buildinfo.as_bytes()),
        (".MTREE", b"#mtree\n".as_slice()),
    ];
    if let Some(install) = install {
        entries.push((".INSTALL", install.as_bytes()));
    }
    write_tar_gz(path, &entries);
}

#[test]
fn split_output_architecture_rejects_sibling_any_for_host_output() -> Result<()> {
    const TEST: &str = "package_managers::aur::client::tests::split_output_architecture_rejects_sibling_any_for_host_output";
    if crate::core::testing::run_isolated_test(TEST)
        || crate::config::Settings::rerun_test_unprivileged(TEST)
    {
        return Ok(());
    }
    let host = super::super::utils::current_arch()
        .expect("supported Arch test host")
        .to_string();
    let srcinfo = format!(
        "pkgbase = split\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = {host}\npkgname = app\npkgname = docs\n\tarch = any\n"
    );
    assert_split_architecture_authorization(&srcinfo, &[("app", &host)], true)?;
    assert_split_architecture_authorization(&srcinfo, &[("app", "any")], false)
}

#[test]
fn split_output_architecture_rejects_base_host_for_any_override() -> Result<()> {
    const TEST: &str = "package_managers::aur::client::tests::split_output_architecture_rejects_base_host_for_any_override";
    if crate::core::testing::run_isolated_test(TEST)
        || crate::config::Settings::rerun_test_unprivileged(TEST)
    {
        return Ok(());
    }
    let host = super::super::utils::current_arch()
        .expect("supported Arch test host")
        .to_string();
    let srcinfo = format!(
        "pkgbase = split\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = {host}\npkgname = app\npkgname = docs\n\tarch = any\n"
    );
    assert_split_architecture_authorization(&srcinfo, &[("docs", "any")], true)?;
    assert_split_architecture_authorization(&srcinfo, &[("docs", &host)], false)
}

#[test]
fn split_output_architecture_rejects_base_any_for_host_override() -> Result<()> {
    const TEST: &str = "package_managers::aur::client::tests::split_output_architecture_rejects_base_any_for_host_override";
    if crate::core::testing::run_isolated_test(TEST)
        || crate::config::Settings::rerun_test_unprivileged(TEST)
    {
        return Ok(());
    }
    let host = super::super::utils::current_arch()
        .expect("supported Arch test host")
        .to_string();
    let srcinfo = format!(
        "pkgbase = split\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = any\npkgname = app\n\tarch = {host}\npkgname = docs\n"
    );
    assert_split_architecture_authorization(&srcinfo, &[("docs", "any")], true)?;
    assert_split_architecture_authorization(&srcinfo, &[("app", &host)], true)?;
    assert_split_architecture_authorization(&srcinfo, &[("app", "any")], false)
}

#[test]
fn split_output_architecture_refuses_whole_pair_with_wrong_second_output() -> Result<()> {
    const TEST: &str = "package_managers::aur::client::tests::split_output_architecture_refuses_whole_pair_with_wrong_second_output";
    if crate::core::testing::run_isolated_test(TEST)
        || crate::config::Settings::rerun_test_unprivileged(TEST)
    {
        return Ok(());
    }
    let host = super::super::utils::current_arch()
        .expect("supported Arch test host")
        .to_string();
    let srcinfo = format!(
        "pkgbase = split\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = {host}\npkgname = app\npkgname = docs\n\tarch = any\n"
    );
    assert_split_architecture_authorization(&srcinfo, &[("app", &host), ("docs", "any")], true)?;
    assert_split_architecture_authorization(&srcinfo, &[("app", &host), ("docs", &host)], false)
}

#[test]
fn cached_architecture_eligibility_matches_sealed_authorization() -> Result<()> {
    let dir = private_fixture_dir()?;
    let root = dir.path().canonicalize()?;
    let pkg_dir = root.join("fixture");
    std::fs::create_dir(&pkg_dir)?;
    std::fs::write(
        pkg_dir.join("PKGBUILD"),
        b"pkgname=fixture\npkgver=1.0\npkgrel=1\n",
    )?;
    let archive = root.join("fixture.pkg.tar.gz");
    let host_architecture = super::super::utils::current_arch().unwrap().to_string();
    let host = host_architecture.as_str();
    for (declared, actual, expected) in [
        ("any", None, false),
        ("any", Some("any"), true),
        (host, Some(host), true),
        ("foreign-architecture", Some("foreign-architecture"), false),
        ("any", Some(host), false),
        (host, Some("any"), false),
    ] {
        std::fs::write(
            pkg_dir.join(".SRCINFO"),
            format!(
                "pkgbase = fixture\npkgver = 1.0\npkgrel = 1\narch = {declared}\npkgname = fixture\n"
            ),
        )?;
        let mut pkginfo = "pkgname = fixture\npkgver = 1.0-1\npkgbase = fixture\n".to_string();
        if let Some(architecture) = actual {
            use std::fmt::Write;
            writeln!(pkginfo, "arch = {architecture}")?;
        }
        let buildinfo = format!(
            "format = 2\npkgname = fixture\npkgbase = fixture\npkgver = 1.0-1\npkgarch = {}\n",
            actual.unwrap_or("any")
        );
        write_tar_gz(
            &archive,
            &[
                (".PKGINFO", pkginfo.as_bytes()),
                (".BUILDINFO", buildinfo.as_bytes()),
                (".MTREE", b"#mtree\n"),
            ],
        );
        let outputs = ["fixture".to_string()];
        let cached = AurClient::select_cached_artifacts(
            vec![archive.clone()],
            &outputs,
            &pkg_dir,
            "fixture",
        )
        .is_some();
        let reviewed = ReviewedSource::capture(&pkg_dir)?;
        let authorized = AurClient::authorize_archives(
            std::slice::from_ref(&archive),
            &reviewed,
            "fixture",
            &outputs,
            false,
        );
        assert_eq!(
            authorized.is_ok(),
            expected,
            "final check: {declared:?} / {actual:?}: {authorized:?}"
        );
        assert_eq!(
            cached, expected,
            "cache eligibility: {declared:?} / {actual:?}"
        );
    }
    Ok(())
}

#[test]
fn select_cached_artifact_rejects_mismatched_install_hook() {
    // SEC-R2-01: a poisoned cache with a matching pkgname but a trojaned
    // .INSTALL hook must NEVER be installed from cache; it must fall
    // through to a fresh, reviewed rebuild.
    let dir = tempfile::tempdir().expect("temp dir");
    let pkg_dir = provenance_pkg_dir(
        dir.path(),
        "pkgbase = mypkg\npkgver = 1.0\npkgrel = 1\n\npkgname = mypkg\ninstall = mypkg.install\n",
        Some(("mypkg.install", LEGIT_INSTALL)),
    );
    let poisoned = dir.path().join("mypkg-1.0-1-x86_64.pkg.tar.gz");
    write_pkg_archive(
        &poisoned,
        "pkgname = mypkg\npkgver = 1.0-1\npkgbase = mypkg\n",
        Some(TROJAN_INSTALL),
    );

    assert_eq!(
        AurClient::select_cached_artifacts(
            vec![poisoned],
            &["mypkg".to_string()],
            &pkg_dir,
            "mypkg"
        ),
        None,
        "a cache hit whose .INSTALL hook does not match the reviewed install script must be rejected"
    );
}

#[test]
fn select_cached_artifact_accepts_verified_artifact() {
    let dir = tempfile::tempdir().expect("temp dir");
    let pkg_dir = provenance_pkg_dir(
        dir.path(),
        "pkgbase = mypkg\npkgver = 1.0\npkgrel = 1\n\npkgname = mypkg\ninstall = mypkg.install\n",
        Some(("mypkg.install", LEGIT_INSTALL)),
    );
    let genuine = dir.path().join("mypkg-1.0-1-x86_64.pkg.tar.gz");
    write_pkg_archive(
        &genuine,
        "pkgname = mypkg\npkgver = 1.0-1\npkgbase = mypkg\n",
        Some(LEGIT_INSTALL),
    );

    assert_eq!(
        AurClient::select_cached_artifacts(
            vec![genuine.clone()],
            &["mypkg".to_string()],
            &pkg_dir,
            "mypkg"
        ),
        Some(vec![genuine]),
        "a cache hit whose .PKGINFO and .INSTALL match the reviewed source must be usable"
    );
}

#[test]
fn cached_artifacts_requires_all_split_outputs_to_match_the_checkout() {
    let dir = tempfile::tempdir().expect("temp dir");
    let pkg_dir = provenance_pkg_dir(
        dir.path(),
        "pkgbase = shared\npkgver = 1.0\npkgrel = 1\n\npkgname = app\n\npkgname = libs\n",
        None,
    );
    let mut settings = Settings::default();
    settings.aur.cache_builds = true;
    let client = AurClient {
        build_dir: dir.path().to_path_buf(),
        settings,
        package_base_locks: Arc::new(dashmap::DashMap::new()),
    };
    let cache_path = client.cache_path("shared");
    std::fs::create_dir_all(cache_path.parent().unwrap()).unwrap();
    std::fs::write(cache_path, "matching-key").unwrap();
    let write_split_archive = |path: &Path, pkginfo: &str| {
        let pkginfo = format!(
            "arch = any\npackager = Fixture Maintainer <fixture@example.invalid>\n{pkginfo}"
        );
        let encoder = zstd::Encoder::new(std::fs::File::create(path).unwrap(), 0).unwrap();
        let mut archive = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_size(pkginfo.len() as u64);
        header.set_cksum();
        archive
            .append_data(&mut header, ".PKGINFO", pkginfo.as_bytes())
            .unwrap();
        archive.into_inner().unwrap().finish().unwrap();
    };
    let app = dir.path().join("app-1.0-1-x86_64.pkg.tar.zst");
    let libs = dir.path().join("libs-1.0-1-x86_64.pkg.tar.zst");
    write_split_archive(&app, "pkgname = app\npkgver = 1.0-1\npkgbase = shared\n");
    write_split_archive(&libs, "pkgname = libs\npkgver = 1.0-1\npkgbase = shared\n");
    let outputs = ["app".to_string(), "libs".to_string()];

    assert_eq!(
        AurClient::cached_artifacts("shared", &outputs, &pkg_dir, dir.path(), "matching-key"),
        None,
    );
    assert!(
        AurClient::select_cached_artifacts(vec![libs.clone(), app], &outputs, &pkg_dir, "shared")
            .is_none(),
        "archives must correspond to their requested outputs in order",
    );
    assert!(
        AurClient::select_cached_artifacts(Vec::new(), &[], &pkg_dir, "shared").is_none(),
        "empty outputs must not be treated as a cache hit",
    );

    std::fs::remove_file(&libs).unwrap();
    assert!(
        AurClient::cached_artifacts("shared", &outputs, &pkg_dir, dir.path(), "matching-key")
            .is_none(),
        "a missing split output must reject the whole cached build",
    );
    write_split_archive(&libs, "pkgname = libs\npkgver = 9.9-1\npkgbase = shared\n");
    assert!(
        AurClient::cached_artifacts("shared", &outputs, &pkg_dir, dir.path(), "matching-key")
            .is_none(),
        "a matching hash and filename must not hide one poisoned split output",
    );
}

#[test]
fn select_cached_artifact_rejects_undeclared_install_hook() {
    // No `install=` in the reviewed source: any embedded .INSTALL in the
    // cached artifact is attacker-supplied.
    let dir = tempfile::tempdir().expect("temp dir");
    let pkg_dir = provenance_pkg_dir(
        dir.path(),
        "pkgbase = mypkg\npkgver = 1.0\npkgrel = 1\n\npkgname = mypkg\n",
        None,
    );
    let poisoned = dir.path().join("mypkg-1.0-1-x86_64.pkg.tar.gz");
    write_pkg_archive(
        &poisoned,
        "pkgname = mypkg\npkgver = 1.0-1\npkgbase = mypkg\n",
        Some(TROJAN_INSTALL),
    );

    assert_eq!(
        AurClient::select_cached_artifacts(
            vec![poisoned],
            &["mypkg".to_string()],
            &pkg_dir,
            "mypkg"
        ),
        None,
        "an undeclared .INSTALL hook in a cached artifact must be rejected"
    );
}

#[test]
fn select_cached_artifact_rejects_pkginfo_identity_mismatch() {
    let dir = tempfile::tempdir().expect("temp dir");
    let pkg_dir = provenance_pkg_dir(
        dir.path(),
        "pkgbase = mypkg\npkgver = 1.0\npkgrel = 1\n\npkgname = mypkg\n",
        None,
    );
    let wrong_version = dir.path().join("mypkg-9.9-1-x86_64.pkg.tar.gz");
    write_pkg_archive(
        &wrong_version,
        "pkgname = mypkg\npkgver = 9.9-1\npkgbase = mypkg\n",
        None,
    );
    let wrong_base = dir.path().join("evil-1.0-1-x86_64.pkg.tar.gz");
    write_pkg_archive(
        &wrong_base,
        "pkgname = mypkg\npkgver = 1.0-1\npkgbase = evil\n",
        None,
    );

    assert_eq!(
        AurClient::select_cached_artifacts(
            vec![wrong_version],
            &["mypkg".to_string()],
            &pkg_dir,
            "mypkg"
        ),
        None,
        "a cache hit whose .PKGINFO version differs from the reviewed .SRCINFO must be rejected"
    );
    assert_eq!(
        AurClient::select_cached_artifacts(
            vec![wrong_base],
            &["mypkg".to_string()],
            &pkg_dir,
            "mypkg"
        ),
        None,
        "a cache hit whose .PKGINFO pkgbase differs from the reviewed package base must be rejected"
    );
}

#[test]
fn select_cached_artifact_fails_closed_without_srcinfo() {
    // Missing .SRCINFO means missing proof of provenance: fail closed.
    let dir = tempfile::tempdir().expect("temp dir");
    let pkg_dir = dir.path().join("mypkg");
    std::fs::create_dir(&pkg_dir).expect("pkg dir");
    let archive = dir.path().join("mypkg-1.0-1-x86_64.pkg.tar.gz");
    write_pkg_archive(
        &archive,
        "pkgname = mypkg\npkgver = 1.0-1\npkgbase = mypkg\n",
        None,
    );

    assert_eq!(
        AurClient::select_cached_artifacts(
            vec![archive],
            &["mypkg".to_string()],
            &pkg_dir,
            "mypkg"
        ),
        None,
        "provenance cannot be proven without .SRCINFO; must fail closed"
    );
}

#[test]
fn install_plan_for_one_split_output_installs_only_that_output() {
    // `omg install postgresql18-libs` must build the shared base once but
    // install only the requested output, never its unrequested siblings.
    let response: AurResponse = serde_json::from_str(
        r#"{
                "results": [
                    {
                        "Name": "postgresql18-libs",
                        "Version": "18.4-1",
                        "PackageBase": "postgresql18"
                    },
                    {
                        "Name": "postgresql18",
                        "Version": "18.4-1",
                        "PackageBase": "postgresql18",
                        "Depends": ["postgresql18-libs>=18.4"]
                    }
                ]
            }"#,
    )
    .expect("valid AUR RPC fixture");
    let requested = vec!["postgresql18-libs".to_string()];

    let jobs = AurClient::build_jobs_from_package_info(&requested, &response.results)
        .expect("single-output build plan");

    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].package, "postgresql18");
    assert_eq!(jobs[0].outputs, vec!["postgresql18-libs".to_string()]);
}

#[test]
fn update_build_jobs_include_cross_base_build_dependencies() {
    let response: AurResponse = serde_json::from_str(
        r#"{
                "results": [
                    {
                        "Name": "compiler-git",
                        "Version": "1.0-1",
                        "PackageBase": "compiler-git"
                    },
                    {
                        "Name": "application-git",
                        "Version": "1.0-1",
                        "PackageBase": "application-git",
                        "MakeDepends": ["compiler-git>=1.0"]
                    }
                ]
            }"#,
    )
    .expect("valid AUR RPC fixture");
    let requested = vec!["application-git".to_string(), "compiler-git".to_string()];

    let jobs = AurClient::build_jobs_from_package_info(&requested, &response.results)
        .expect("cross-base build plan");
    let application = jobs
        .iter()
        .find(|job| job.package == "application-git")
        .expect("application job");
    assert_eq!(application.dependencies, ["compiler-git"]);
}

#[test]
fn update_build_jobs_group_split_packages_by_aur_package_base() {
    // AUR RPC v5 reports both PostgreSQL split outputs under one PackageBase.
    // Building the output name directly creates an empty/nonexistent checkout;
    // the shared package base must be built once and both installed outputs selected.
    let response: AurResponse = serde_json::from_str(
        r#"{
                "results": [
                    {
                        "Name": "postgresql18-libs",
                        "Version": "18.4-1",
                        "PackageBase": "postgresql18",
                        "Depends": ["krb5"]
                    },
                    {
                        "Name": "postgresql18",
                        "Version": "18.4-1",
                        "PackageBase": "postgresql18",
                        "Depends": ["postgresql18-libs>=18.4"]
                    }
                ]
            }"#,
    )
    .expect("valid AUR RPC fixture");
    let requested = vec!["postgresql18-libs".to_string(), "postgresql18".to_string()];

    let jobs = AurClient::build_jobs_from_package_info(&requested, &response.results)
        .expect("split-package build plan");

    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].package, "postgresql18");
    assert_eq!(
        jobs[0].outputs,
        vec!["postgresql18".to_string(), "postgresql18-libs".to_string()]
    );
    assert!(jobs[0].dependencies.is_empty());
}

#[test]
fn test_chunk_aur_names_empty() {
    let names: Vec<String> = vec![];
    let chunks = AurClient::chunk_aur_names(&names);
    assert_eq!(chunks.len(), 0, "Empty input should produce zero chunks");
}

#[test]
fn test_chunk_aur_names_single() {
    let names = vec!["firefox".to_string()];
    let chunks = AurClient::chunk_aur_names(&names);
    assert_eq!(chunks.len(), 1, "Single package should produce one chunk");
    assert_eq!(chunks[0].len(), 1);
    assert_eq!(chunks[0][0], "firefox");
}

#[test]
fn test_chunk_aur_names_boundary() {
    let mut names = Vec::new();

    // URL boundary calculation: Each package adds "&arg[]=".len() (7) + name.len()
    // Base: "https://aur.archlinux.org/rpc?v=5&type=info" = 47 chars
    // Available: 4400 - 47 = 4353 chars. With 20-char names: 4353 / 27 ≈ 161 packages/chunk
    for i in 0..200 {
        names.push(format!("package-name-{i:04}"));
    }

    let chunks = AurClient::chunk_aur_names(&names);

    for (idx, chunk) in chunks.iter().enumerate() {
        let mut url_len = AUR_RPC_INFO_BASE_LEN;
        for name in chunk {
            url_len += "&arg[]=".len() + urlencoding::encode(name).len();
        }
        assert!(
            url_len <= AUR_RPC_MAX_URI,
            "Chunk {idx} has URL length {url_len} which exceeds max {AUR_RPC_MAX_URI}"
        );
    }

    let total_packages: usize = chunks.iter().map(Vec::len).sum();
    assert_eq!(
        total_packages, 200,
        "All packages must be included in chunks"
    );
}

#[test]
fn test_chunk_aur_names_long_package_names() {
    let names = vec![
        "a".repeat(100),
        "b".repeat(150),
        "c".repeat(200),
        "short".to_string(),
    ];

    let chunks = AurClient::chunk_aur_names(&names);

    for chunk in &chunks {
        let mut url_len = AUR_RPC_INFO_BASE_LEN;
        for name in chunk {
            url_len += "&arg[]=".len() + urlencoding::encode(name).len();
        }
        assert!(url_len <= AUR_RPC_MAX_URI);
    }

    let total: usize = chunks.iter().map(Vec::len).sum();
    assert_eq!(total, 4);
}

#[test]
fn chunk_aur_names_accounts_for_percent_encoding() {
    let names = (0..220)
        .map(|index| format!("package+variant+{index:04}"))
        .collect::<Vec<_>>();

    let chunks = AurClient::chunk_aur_names(&names);
    assert!(chunks.len() > 1, "encoded request must be split");
    for chunk in chunks {
        let url_len = chunk.iter().fold(AUR_RPC_INFO_BASE_LEN, |length, name| {
            length + "&arg[]=".len() + urlencoding::encode(name).len()
        });
        assert!(url_len <= AUR_RPC_MAX_URI, "wire URI length was {url_len}");
    }
}

#[test]
fn test_chunk_aur_names_exactly_at_boundary() {
    let available = AUR_RPC_MAX_URI - AUR_RPC_INFO_BASE_LEN;

    // Formula: arg_size = "&arg[]=".len() + pkg_name.len() = 7 + 10 = 17 chars/pkg
    let arg_size = "&arg[]=".len() + 10;
    let count = available / arg_size;

    let names: Vec<String> = (0..count).map(|i| format!("pkg{i:06}")).collect();
    let chunks = AurClient::chunk_aur_names(&names);

    assert_eq!(chunks.len(), 1, "Should fit exactly in one chunk");
    assert_eq!(chunks[0].len(), count);
}

#[test]
fn test_has_word_boundary_match_start() {
    assert!(has_word_boundary_match("firefox-bin", "firefox"));
    assert!(has_word_boundary_match("firefox", "firefox"));
}

#[test]
fn test_has_word_boundary_match_after_separator() {
    assert!(has_word_boundary_match("visual-studio-code", "studio"));
    assert!(has_word_boundary_match("lib_test_util", "test"));
    assert!(has_word_boundary_match("package.name", "name"));
}

#[test]
fn test_has_word_boundary_match_no_match_substring() {
    assert!(!has_word_boundary_match("firefox-bin", "irefox"));
    assert!(!has_word_boundary_match("libtest", "test"));
    assert!(!has_word_boundary_match("mypackage", "pack"));
}

#[test]
fn test_has_word_boundary_match_empty() {
    assert!(has_word_boundary_match("firefox", ""));
    assert!(!has_word_boundary_match("", "firefox"));
    assert!(has_word_boundary_match("", ""));
}

#[test]
fn test_has_word_boundary_match_case_sensitive() {
    assert!(has_word_boundary_match("Firefox-Bin", "Firefox"));
    assert!(!has_word_boundary_match("firefox-bin", "Firefox"));
}

// ────────────────────────────────────────────────────────────────────────
// PGP Key ID Validation Tests
// ────────────────────────────────────────────────────────────────────────

#[test]
fn test_pgp_key_id_full_fingerprint() {
    // 40-char fingerprint - most secure
    let fingerprint = "ABCDEF1234567890ABCDEF1234567890ABCDEF12";
    assert_eq!(
        validate_pgp_key_id(fingerprint),
        PgpKeyIdStatus::FullFingerprint
    );
}

#[test]
fn test_pgp_key_id_long_key_id() {
    // 16-char long key ID - acceptable
    let long_id = "ABCDEF1234567890";
    assert_eq!(validate_pgp_key_id(long_id), PgpKeyIdStatus::LongKeyId);
}

#[test]
fn test_pgp_key_id_short_key_id_rejected() {
    // 8-char short key ID - VULNERABLE to collision attacks
    let short_id = "ABCDEF12";
    assert_eq!(validate_pgp_key_id(short_id), PgpKeyIdStatus::ShortKeyId);
}

#[test]
fn test_pgp_key_id_very_short_rejected() {
    // Any ID < 16 chars is treated as short (vulnerable)
    assert_eq!(validate_pgp_key_id("ABCDEF"), PgpKeyIdStatus::ShortKeyId);
    assert_eq!(validate_pgp_key_id("AB"), PgpKeyIdStatus::ShortKeyId);
}

#[test]
fn test_pgp_key_id_empty() {
    assert_eq!(validate_pgp_key_id(""), PgpKeyIdStatus::Empty);
}

#[test]
fn test_pgp_key_id_too_long() {
    // More than 64 chars is invalid
    let too_long = "A".repeat(65);
    assert_eq!(validate_pgp_key_id(&too_long), PgpKeyIdStatus::TooLong);
}

#[test]
fn test_pgp_key_id_boundary_64_chars_is_not_too_long() {
    // Exactly 64 hex chars must pass the length limit and fall through to
    // the non-standard-length classification (not be rejected as TooLong).
    let max_hex = "A".repeat(64);
    assert_eq!(
        validate_pgp_key_id(&max_hex),
        PgpKeyIdStatus::NonStandardLength
    );
}

#[test]
fn test_pgp_key_id_invalid_chars() {
    // Non-hexadecimal characters
    assert_eq!(
        validate_pgp_key_id("GHIJKL1234567890"),
        PgpKeyIdStatus::InvalidChars
    );
    assert_eq!(
        validate_pgp_key_id("ABCDEF12!@#$%^&*"),
        PgpKeyIdStatus::InvalidChars
    );
}

#[test]
fn test_pgp_key_id_non_standard_length() {
    // Valid hex but non-standard length (e.g., 20 chars)
    let non_standard = "ABCDEF1234567890ABCD";
    assert_eq!(
        validate_pgp_key_id(non_standard),
        PgpKeyIdStatus::NonStandardLength
    );
}

#[test]
fn test_pgp_key_id_lowercase_hex() {
    // Lowercase hex should be valid (a-f)
    let lowercase = "abcdef1234567890";
    assert_eq!(validate_pgp_key_id(lowercase), PgpKeyIdStatus::LongKeyId);
}

#[test]
fn test_pgp_key_id_mixed_case() {
    // Mixed case should be valid
    let mixed = "AbCdEf1234567890";
    assert_eq!(validate_pgp_key_id(mixed), PgpKeyIdStatus::LongKeyId);
}

#[test]
fn require_fetchable_pgp_key_id_accepts_long_and_fingerprint() {
    require_fetchable_pgp_key_id("ABCDEF1234567890").expect("long key id");
    require_fetchable_pgp_key_id("ABCDEF1234567890ABCDEF1234567890ABCDEF12").expect("fingerprint");
}

#[test]
fn require_fetchable_pgp_key_id_rejects_short_and_invalid() {
    let short =
        require_fetchable_pgp_key_id("ABCDEF12").expect_err("short key ids must not be skipped");
    assert!(
        short.to_string().contains("short PGP key ID"),
        "got: {short}"
    );
    let invalid = require_fetchable_pgp_key_id("GHIJKL1234567890")
        .expect_err("non-hex key ids must not be skipped");
    assert!(
        invalid.to_string().contains("non-hex chars"),
        "got: {invalid}"
    );
}

#[cfg(feature = "pgp")]
#[test]
fn package_scoped_pgp_home_contains_public_keys_without_secret_material() {
    use crate::core::security::keyserver;

    if which::which("gpg").is_err() {
        return;
    }
    let source_home = private_fixture_dir().unwrap();
    let cache_dir = private_fixture_dir().unwrap();
    let identity = format!(
        "OMG scoped keyring test {} <test@example.invalid>",
        uuid::Uuid::new_v4()
    );
    let generated = std::process::Command::new("gpg")
        .args([
            "--no-options",
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--homedir",
        ])
        .arg(source_home.path())
        .args(["--quick-generate-key", &identity, "ed25519", "sign", "1d"])
        .output()
        .unwrap();
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let listing = std::process::Command::new("gpg")
        .args([
            "--no-options",
            "--batch",
            "--with-colons",
            "--fingerprint",
            "--homedir",
        ])
        .arg(source_home.path())
        .args(["--list-keys", &identity])
        .output()
        .unwrap();
    let fingerprint = String::from_utf8_lossy(&listing.stdout)
        .lines()
        .find_map(|line| {
            let fields: Vec<_> = line.split(':').collect();
            (fields.first() == Some(&"fpr"))
                .then(|| fields.get(9).copied())
                .flatten()
        })
        .expect("generated key fingerprint")
        .to_string();

    let scoped = create_scoped_pgp_home(
        std::slice::from_ref(&fingerprint),
        source_home.path(),
        cache_dir.path(),
    )
    .unwrap();
    assert_eq!(
        std::fs::metadata(scoped.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700,
        "package-scoped keyrings must be private at creation"
    );
    assert_eq!(
        std::fs::metadata(scoped.path().join("trusted-keys.pgp"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600,
        "the staged key bundle must be private"
    );
    assert!(keyserver::is_key_in_gnupg(&fingerprint, scoped.path()).unwrap());
    let secrets = std::process::Command::new("gpg")
        .args(["--no-options", "--batch", "--with-colons", "--homedir"])
        .arg(scoped.path())
        .arg("--list-secret-keys")
        .output()
        .unwrap();
    assert!(
        secrets.status.success(),
        "failed to list package-scoped secret keys: {}",
        String::from_utf8_lossy(&secrets.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&secrets.stdout)
            .lines()
            .any(|line| line.starts_with("sec:")),
        "package-scoped keyrings must not expose the user's secret keys"
    );
}

#[tokio::test]
async fn aur_refresh_discards_tainted_git_configuration_and_dirty_sources() {
    let temp = tempfile::tempdir().unwrap();
    let checkout::TaintedCheckout {
        remote,
        checkout,
        outside,
        marker,
    } = checkout::tainted(&temp);

    let client = AurClient {
        build_dir: temp.path().to_path_buf(),
        settings: Settings::default(),
        package_base_locks: Arc::new(dashmap::DashMap::new()),
    };
    client
        .refresh_checkout_from(&checkout, remote.to_str().unwrap())
        .await
        .unwrap();
    assert!(
        !marker.exists(),
        "a tainted checkout must never execute a Git filter on the host"
    );
    assert!(
        outside.join("precious.txt").exists(),
        "a tainted core.worktree must never redirect Git outside the checkout"
    );
    assert!(!checkout.join(".gitattributes").exists());
    assert!(
        !checkout.join(".git/info/attributes").exists(),
        "repository-local attributes must not survive a refresh"
    );
    assert_eq!(
        std::fs::read_to_string(checkout.join("PKGBUILD")).unwrap(),
        "pkgver=1\n",
        "the checkout must be re-cloned from the remote, discarding local edits"
    );
}

#[tokio::test]
async fn refresh_checkout_from_fetches_new_origin_commit() {
    let temp = tempfile::tempdir().unwrap();
    let (remote, checkout) = checkout::with_new_commit(&temp);
    assert!(!checkout.join("new-file").exists());
    let client = AurClient {
        build_dir: temp.path().to_path_buf(),
        settings: Settings::default(),
        package_base_locks: Arc::new(dashmap::DashMap::new()),
    };
    client
        .refresh_checkout_from(&checkout, remote.to_str().unwrap())
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(checkout.join("new-file")).unwrap(),
        "from-origin\n"
    );
}

#[test]
fn aur_builds_reject_root_and_accept_an_unprivileged_user() {
    require_unprivileged_builder("example", false).expect("regular user");
    let error =
        require_unprivileged_builder("example", true).expect_err("root builds must be rejected");
    assert!(error.to_string().contains("must not be built as root"));
    assert!(error.to_string().contains("omg install example"));
}

#[test]
fn resolved_package_base_rejects_untrusted_path_and_option_syntax() {
    assert_eq!(
        AurClient::validated_package_base("output", Some("valid-base")).unwrap(),
        "valid-base"
    );
    assert!(AurClient::validated_package_base("output", Some("../escape")).is_err());
    assert!(AurClient::validated_package_base("output", Some("-option")).is_err());
}

#[test]
fn index_entry_names_are_validated_against_expected_packages() {
    validate_index_entry_name("valid-package", None).expect("valid index package");
    assert!(validate_index_entry_name("../escape", None).is_err());
    let error = validate_index_entry_name("different", Some("expected"))
        .expect_err("an exact lookup must reject a different package");
    assert!(error.to_string().contains("unexpected package 'different'"));
}

#[test]
fn search_query_validation_is_shared_by_all_aur_search_paths() {
    use crate::core::packages::search::MAX_SEARCH_QUERY_BYTES;
    assert!(validate_aur_search_query("normal package").is_ok());
    assert!(validate_aur_search_query(&"x".repeat(MAX_SEARCH_QUERY_BYTES)).is_ok());
    assert!(validate_aur_search_query(&"x".repeat(MAX_SEARCH_QUERY_BYTES + 1)).is_err());
    assert!(validate_aur_search_query("").is_err());
    assert!(validate_aur_search_query("   ").is_err());
    assert!(validate_aur_search_query("x").is_err());
    assert!(validate_aur_search_query("é").is_ok());
    assert!(validate_aur_search_query("package\nname").is_err());
    assert!(validate_aur_search_query("package\0name").is_err());
    assert!(validate_aur_search_query("../path").is_err());
    assert!(validate_aur_search_query("package;name").is_err());
}

#[test]
fn test_dependency_name_parses_constraints() {
    assert_eq!(dependency_name("simdutf-git"), "simdutf-git");
    assert_eq!(dependency_name("fast_float>=7.0"), "fast_float");
    assert_eq!(dependency_name("foo<2.0"), "foo");
    assert_eq!(dependency_name("bar=1.2.3"), "bar");
}

#[test]
#[ignore = "requires native Arch build tools and explicitly isolated fixture state"]
fn native_isolated_fixture_builds_reviewed_source_without_installing() -> Result<()> {
    anyhow::ensure!(
        matches!(
            std::env::var("OMG_AUR_NATIVE_FIXTURE").as_deref(),
            Ok("isolated-container" | "private-build")
        ),
        "native fixture requires explicitly isolated build state"
    );
    for variable in ["OMG_CACHE_DIR", "OMG_DATA_DIR", "OMG_CONFIG_DIR"] {
        anyhow::ensure!(
            std::env::var_os(variable).is_some_and(|path| Path::new(&path).is_absolute()),
            "native fixture requires an absolute private {variable}"
        );
    }
    anyhow::ensure!(
        !crate::core::is_root(),
        "native fixture must run unprivileged"
    );
    let cache = paths::cache_dir();
    std::fs::create_dir_all(&cache)?;
    let directory = tempfile::tempdir_in(&cache)?;
    let socket = directory.path().join("absent.sock");
    temp_env::with_vars(
        [
            ("CARGO_PRIMARY_PACKAGE", Some(std::ffi::OsStr::new("1"))),
            ("OMG_SOCKET_PATH", Some(socket.as_os_str())),
        ],
        || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(native_build::exercise_reviewed_build(&directory))
        },
    )
}

#[test]
#[ignore = "requires the disposable, network-isolated Arch coverage container"]
fn native_isolated_history_requires_hardened_review() -> Result<()> {
    anyhow::ensure!(
        std::env::var("OMG_AUR_NATIVE_FIXTURE").as_deref() == Ok("isolated-container")
            && !crate::core::is_root(),
        "history fixture requires the unprivileged isolated container"
    );
    let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "package_managers::aur::client::tests::attended_review_requires_hardened_confirmation_even_with_yes",
                "--nocapture",
            ])
            .env("OMG_AUR_HISTORY_FIXTURE", "1")
            .output()?;
    let diagnostic = format!(
        "history fixture failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    anyhow::ensure!(output.status.success(), "{diagnostic}");
    Ok(())
}

#[tokio::test]
async fn attended_review_requires_hardened_confirmation_even_with_yes() -> Result<()> {
    if Settings::rerun_test_unprivileged(
        "package_managers::aur::client::tests::attended_review_requires_hardened_confirmation_even_with_yes",
    ) {
        return Ok(());
    }
    const MODE: &str = "OMG_AUR_REVIEW_PTY_MODE";
    if let Ok(mode) = std::env::var(MODE) {
        return history::exercise_review(&mode).await;
    }

    let driver = history::REVIEW_DRIVER;
    let mut modes = vec!["git-contract", "standard", "hardened", "authorize"];
    if std::env::var("OMG_AUR_HISTORY_FIXTURE").as_deref() == Ok("1") {
        modes.extend([
            "history",
            "history-accept-failing-build",
            "history-accept-rebuilt-archive",
        ]);
    }
    for mode in modes {
        let output = std::process::Command::new("python3")
                .args(["-c", driver, mode])
                .arg(std::env::current_exe()?)
                .arg("package_managers::aur::client::tests::attended_review_requires_hardened_confirmation_even_with_yes")
                .output()?;
        let diagnostic = format!(
            "{mode} review fixture failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.status.success(), "{diagnostic}");
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires the disposable, network-isolated Arch coverage container"]
async fn native_isolated_dynamic_history_pairs_reviewed_source() -> Result<()> {
    const CASE: &str = "package_managers::aur::client::tests::native_isolated_dynamic_history_pairs_reviewed_source";
    const CHILD: &str = "OMG_AUR_DYNAMIC_HISTORY_FIXTURE_DIR";
    anyhow::ensure!(
        std::env::var("OMG_AUR_NATIVE_FIXTURE").as_deref() == Ok("isolated-container")
            && !crate::core::is_root(),
        "dynamic history fixture requires the unprivileged isolated container"
    );
    if let Some(fixture) = std::env::var_os(CHILD) {
        let mut settings = Settings::default();
        settings.aur.security_profile = AurSecurityProfile::Hardened;
        let client = AurClient {
            build_dir: PathBuf::from(fixture).join("build"),
            settings,
            package_base_locks: Arc::new(dashmap::DashMap::new()),
        };
        let rebuilt = client
            .rebuild_from_history_with_install("demo", "1-1", async |batches, _| {
                assert_eq!(batches.len(), 1);
                assert_eq!(batches[0].len(), 1);
                Ok(())
            })
            .await?;
        assert_eq!(rebuilt, "2-1");
        println!("HISTORY_DYNAMIC_VERSION_VERIFIED");
        return Ok(());
    }

    let fixture = tempfile::tempdir_in(paths::cache_dir())?;
    let git_config_path = history::prepare_repository(&fixture)?;
    let terminal_driver = history::DYNAMIC_VERSION_DRIVER;
    let output = std::process::Command::new("python3")
        .args(["-c", terminal_driver])
        .arg(std::env::current_exe()?)
        .args(["--exact", CASE, "--include-ignored", "--nocapture"])
        .env(CHILD, fixture.path())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", git_config_path)
        .env("CARGO_PRIMARY_PACKAGE", "1")
        .env("OMG_DATA_DIR", fixture.path())
        .env("OMG_SOCKET_PATH", fixture.path().join("absent.sock"))
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    anyhow::ensure!(
        output.status.success(),
        "dynamic history fixture failed:\n{stdout}\n{stderr}"
    );
    println!("{stdout}");
    Ok(())
}

#[test]
fn archive_admission_enforces_profile_and_binds_paired_cache_to_it() -> Result<()> {
    const TEST: &str = "package_managers::aur::client::tests::archive_admission_enforces_profile_and_binds_paired_cache_to_it";
    with_private_admission_fixture(TEST, admission::paired_cache_profile)
}

#[test]
fn standard_admission_accepts_an_ordinary_archive_without_rebuild() -> Result<()> {
    const TEST: &str = "package_managers::aur::client::tests::standard_admission_accepts_an_ordinary_archive_without_rebuild";
    with_private_admission_fixture(TEST, admission::ordinary_archive)
}

#[test]
fn standard_build_is_rejected_after_current_profile_becomes_hardened() -> Result<()> {
    const TEST: &str = "package_managers::aur::client::tests::standard_build_is_rejected_after_current_profile_becomes_hardened";
    with_private_admission_fixture(TEST, admission::profile_change)
}

#[test]
fn review_official_classification_requires_complete_install_catalog() -> Result<()> {
    const TEST: &str = "package_managers::aur::client::tests::review_official_classification_requires_complete_install_catalog";
    if crate::core::testing::run_isolated_test(TEST) || Settings::rerun_test_unprivileged(TEST) {
        return Ok(());
    }
    let fixture = S72Fixture::new(&[])?;
    std::fs::create_dir_all(fixture.db.join("local"))?;
    std::fs::write(fixture.db.join("local/ALPM_DB_VERSION"), "9\n")?;
    write_review_repository(&fixture.db, "low", "2-1", "virtual-helper=2")?;
    let alpm = alpm::Alpm::new(
        fixture
            .directory
            .path()
            .join("root")
            .to_str()
            .context("fixture root is not UTF-8")?,
        fixture
            .db
            .to_str()
            .context("fixture database is not UTF-8")?,
    )
    .expect("open the isolated AUR dependency database");
    let missing = alpm.register_syncdb("missing", alpm::SigLevel::NONE)?;
    missing.set_usage(alpm::Usage::SEARCH)?;
    alpm.register_syncdb("low", alpm::SigLevel::NONE)?;
    assert_eq!(
        resolve_official_dependency(&alpm, "helper>=2")?
            .context("low helper must be selected")?
            .repository,
        "low"
    );
    assert_eq!(resolve_official_dependency(&alpm, "aur-helper")?, None);
    missing.set_usage(alpm::Usage::INSTALL)?;
    for relation in ["aur-helper", "helper>=2"] {
        let error = resolve_official_dependency(&alpm, relation).expect_err(
            "an unavailable eligible repository cannot prove absence or select a lower repository",
        );
        assert!(
            format!("{error:#}").contains("missing"),
            "{relation}: {error:#}"
        );
    }
    std::fs::write(
        &fixture.conf,
        "[options]\nSigLevel = Never\n[missing]\n[low]\n",
    )
    .expect("write the fixture with an unavailable first-priority repository");
    std::fs::write(fixture.directory.path().join("PKGBUILD"), "pkgname=demo\n")?;
    fixture.with_environment(async {
            S72Fixture::index(&["aur-helper"])?;
            let client = fixture.client();
            assert!(client.info("aur-helper").await?.is_some(), "same-named AUR candidate exists");
            std::fs::write(fixture.directory.path().join(".SRCINFO"), "pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\npkgname = demo\ndepends = aur-helper\n")?;
            let error = client.aur_dependency_plan(&ReviewedSource::capture(fixture.directory.path())?, "demo", &["demo".to_owned()]).await
                .expect_err("incomplete official classification must fail before accepting the AUR candidate");
            assert!(format!("{error:#}").contains("missing"), "{error:#}");
            Ok(())
        })
}

#[test]
fn review_official_plan_combines_constraints_for_one_selected_identity() -> Result<()> {
    const TEST: &str = "package_managers::aur::client::tests::review_official_plan_combines_constraints_for_one_selected_identity";
    if crate::core::testing::run_isolated_test(TEST) || Settings::rerun_test_unprivileged(TEST) {
        return Ok(());
    }
    let fixture = S72Fixture::new(&[])?;
    std::fs::create_dir_all(fixture.db.join("local"))?;
    std::fs::write(fixture.db.join("local/ALPM_DB_VERSION"), "9\n")?;
    write_review_repository(&fixture.db, "high", "1-1", "virtual-helper=5")?;
    write_review_repository(&fixture.db, "low", "2-1", "virtual-helper=10")?;
    write_review_repository(&fixture.db, "search-only", "99-1", "virtual-helper=99")?;
    write_tar_gz(&fixture.db.join("sync/empty.db"), &[]);
    std::fs::write(
        &fixture.conf,
        "[options]\nSigLevel = Never\n[search-only]\nUsage = Search\n[empty]\n[high]\n[low]\n",
    )
    .expect("write the isolated repository usage order");
    std::fs::write(fixture.directory.path().join("PKGBUILD"), "pkgname=demo\n")?;
    fixture.with_environment(async {
            let client = fixture.client();
            for relations in [["helper>=1", "helper>=2"], ["helper>=2", "virtual-helper>=10"], ["virtual-helper>=1", "virtual-helper>=10"]] {
                std::fs::write(fixture.directory.path().join(".SRCINFO"), format!("pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\npkgname = demo\ndepends = {}\ndepends = {}\n", relations[0], relations[1]))?;
                let plan = client.aur_dependency_plan(&ReviewedSource::capture(fixture.directory.path())?, "demo", &["demo".to_owned()]).await?;
                assert!(plan.aur_dependencies.is_empty(), "official relations must not fall back to AUR");
                assert_eq!(plan.official_dependencies, vec![OfficialTarget {
                    repository: "low".to_owned(),
                    name: "helper".to_owned(),
                    relations: relations.map(str::to_owned).to_vec(),
                }], "all constraints must select one coherent package for {relations:?}");
                InstallRequest::new(plan.official_dependencies.into_iter().map(|selected| InstallItem {
                    target: InstallTarget::Resolved(selected),
                    intent: InstallIntent::Automatic,
                }).collect())?;
            }
            S72Fixture::index(&["aur-helper"])?;
            std::fs::write(fixture.directory.path().join(".SRCINFO"), "pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\npkgname = demo\ndepends = aur-helper\n")?;
            let plan = client.aur_dependency_plan(&ReviewedSource::capture(fixture.directory.path())?, "demo", &["demo".to_owned()]).await?;
            assert!(plan.official_dependencies.is_empty());
            assert_eq!(plan.aur_dependencies, ["aur-helper"]);
            std::fs::write(fixture.directory.path().join(".SRCINFO"), "pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\npkgname = demo\ndepends = helper<2\ndepends = helper>=2\n")?;
            client.aur_dependency_plan(&ReviewedSource::capture(fixture.directory.path())?, "demo", &["demo".to_owned()]).await
                .expect_err("contradictory constraints must fail closed before installation");
            Ok(())
        })
}

#[test]
fn review_queued_install_rechecks_current_profile_before_elevation() -> Result<()> {
    const TEST: &str = "package_managers::aur::client::tests::review_queued_install_rechecks_current_profile_before_elevation";
    if crate::core::testing::run_isolated_test(TEST) || Settings::rerun_test_unprivileged(TEST) {
        return Ok(());
    }
    let directory = private_fixture_dir()?;
    let configuration = directory.path().join("config.toml");
    let socket = directory.path().join("absent.sock");
    std::fs::write(&configuration, "[aur]\nsecurity_profile = 'standard'\n")?;
    let archive = directory.path().join("demo-1-1-any.pkg.tar.gz");
    write_pkg_archive(
        &archive,
        "pkgname = demo\npkgbase = demo\npkgver = 1-1\n",
        None,
    );
    let standard = BuiltPackages {
        archives: vec![ArchiveSnapshot::capture(&archive)?],
        profile: AurSecurityProfile::Standard,
        requested_outputs: BTreeSet::from(["demo".to_owned()]),
    };
    temp_env::with_vars(
        [
            ("OMG_CONFIG_DIR", Some(directory.path().as_os_str())),
            ("OMG_CACHE_DIR", Some(directory.path().as_os_str())),
            ("OMG_SOCKET_PATH", Some(socket.as_os_str())),
            ("CARGO_PRIMARY_PACKAGE", Some(std::ffi::OsStr::new("1"))),
        ],
        || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(async {
                    let control =
                        AurClient::install_built_packages(std::slice::from_ref(&standard), None)
                            .await
                            .expect_err("the admitted Standard control reaches inert elevation");
                    assert!(
                        format!("{control:#}")
                            .contains("Privilege elevation not supported in development mode"),
                        "{control:#}"
                    );
                    let mut stopped = crate::core::sudoloop::SudoLoop::start();
                    stopped.stop();
                    assert!(!stopped.is_running());
                    let stopped_control = AurClient::install_built_packages(
                        std::slice::from_ref(&standard),
                        Some(&stopped),
                    )
                    .await
                    .expect_err("a stopped sudoloop must retain the inert elevation refusal");
                    assert!(
                        format!("{stopped_control:#}")
                            .contains("Privilege elevation not supported in development mode"),
                        "{stopped_control:#}"
                    );
                    let lock = INSTALL_LOCK.lock().await;
                    let mut install = Box::pin(AurClient::install_built_packages(
                        std::slice::from_ref(&standard),
                        None,
                    ));
                    assert!(
                        futures::poll!(install.as_mut()).is_pending(),
                        "the validated Standard batch must wait for INSTALL_LOCK"
                    );
                    std::fs::write(&configuration, "[aur]\nsecurity_profile = 'hardened'\n")?;
                    drop(lock);
                    let error = install.await.expect_err(
                        "queued Standard evidence must fail under the newly Hardened profile",
                    );
                    assert!(
                        format!("{error:#}").contains("built under the Standard AUR profile"),
                        "{error:#}"
                    );
                    Ok(())
                })
        },
    )
}

#[tokio::test]
#[ignore = "requires an explicitly provisioned disposable native Arch fixture"]
async fn batch2_native_automatic_dependency_reason() -> Result<()> {
    anyhow::ensure!(
        std::env::var("OMG_ARCH_INSTALL_FIXTURE").as_deref() == Ok("isolated-container"),
        "OMG_ARCH_INSTALL_FIXTURE=isolated-container is required"
    );
    anyhow::ensure!(crate::core::is_root(), "guest fixture requires root");
    let directory = tempfile::tempdir()?;
    let (root, database) = catalog::provision_guest_repository(&directory)?;
    let open_fixture = || {
        alpm::Alpm::new(
            root.to_str().expect("fixture root must be UTF-8"),
            database
                .to_str()
                .expect("fixture database path must be UTF-8"),
        )
        .expect("open the isolated package database to observe install reasons")
    };
    let before = open_fixture();
    assert_eq!(before.localdb().pkgs().len(), 0);
    drop(before);
    let selected = crate::package_managers::alpm_direct::with_handle(|alpm| {
        resolve_official_dependency(alpm, "helper>=2")?
            .context("fixture helper is absent from sync repositories")
    })
    .expect("resolve the official dependency from the isolated repository");
    assert_eq!(selected.repository, "omg-fixture");
    AurClient::install_official_dependencies(std::slice::from_ref(&selected)).await?;
    let after = open_fixture();
    assert_eq!(after.localdb().pkgs().len(), 1);
    assert_eq!(
        after.localdb().pkg("helper")?.reason(),
        alpm::PackageReason::Depend,
        "new official AUR build dependencies must remain eligible for orphan cleanup"
    );
    drop(after);
    use crate::package_managers::traits::PackageManager;
    crate::package_managers::ArchPackageManager::new()
        .install(&["omg-fixture/helper".to_owned()])
        .await?;
    AurClient::install_official_dependencies(&[selected]).await?;
    let promoted = open_fixture();
    assert_eq!(
        promoted.localdb().pkg("helper")?.reason(),
        alpm::PackageReason::Explicit,
        "an automatic build dependency request must preserve an existing explicit reason"
    );
    drop(promoted);
    let mut archives = Vec::new();
    for name in ["omg-fixture-app", "omg-fixture-libs"] {
        let archive = directory.path().join(format!("{name}-1-1-any.pkg.tar.gz"));
        write_pkg_archive(
            &archive,
            &format!("pkgname = {name}\npkgbase = omg-fixture-split\npkgver = 1-1\n"),
            None,
        );
        archives.push(ArchiveSnapshot::capture(&archive)?);
    }
    let mut batch = BuiltPackages {
        archives,
        profile: AurSecurityProfile::Hardened,
        requested_outputs: BTreeSet::from(["omg-fixture-app".to_owned()]),
    };
    AurClient::install_built_packages(std::slice::from_ref(&batch), None).await?;
    let installed = || {
        let alpm = open_fixture();
        let mut packages = alpm
            .localdb()
            .pkgs()
            .iter()
            .map(|package| (package.name().to_owned(), package.reason()))
            .collect::<Vec<_>>();
        packages.sort_by(|left, right| left.0.cmp(&right.0));
        packages
    };
    use alpm::PackageReason::{Depend, Explicit};
    assert_eq!(
        installed(),
        vec![
            ("helper".to_owned(), Explicit),
            ("omg-fixture-app".to_owned(), Explicit),
            ("omg-fixture-libs".to_owned(), Depend),
        ],
        "only requested outputs from an admitted build batch become explicit"
    );
    batch.requested_outputs.clear();
    AurClient::install_built_packages(std::slice::from_ref(&batch), None).await?;
    assert_eq!(
        installed()[1].1,
        Explicit,
        "an automatic rebuild must not demote an existing explicit split output"
    );
    batch
        .requested_outputs
        .insert("omg-fixture-libs".to_owned());
    AurClient::install_built_packages(std::slice::from_ref(&batch), None).await?;
    assert!(installed().iter().all(|(_, reason)| *reason == Explicit));
    Ok(())
}

#[test]
fn final_install_rechecks_current_hardened_profile_before_elevation() -> Result<()> {
    const TEST: &str = "package_managers::aur::client::tests::final_install_rechecks_current_hardened_profile_before_elevation";
    if Settings::rerun_test_unprivileged(TEST) || crate::core::testing::run_isolated_test(TEST) {
        return Ok(());
    }
    let directory = private_fixture_dir()?;
    let archive = directory.path().join("demo-1-1-any.pkg.tar.gz");
    write_pkg_archive(
        &archive,
        "pkgname = demo\npkgbase = demo\npkgver = 1-1\narch = any\n",
        Some("post_install() { :; }\n"),
    );
    let snapshot = ArchiveSnapshot::capture(&archive)?;
    std::fs::write(
        directory.path().join("config.toml"),
        "[aur]\nsecurity_profile = 'hardened'\n",
    )
    .expect("write fixture file");
    temp_env::with_var("OMG_CONFIG_DIR", Some(directory.path()), || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let error = runtime
            .block_on(AurClient::install_built_packages(
                &[BuiltPackages {
                    archives: vec![snapshot],
                    profile: AurSecurityProfile::Hardened,
                    requested_outputs: BTreeSet::from(["demo".to_owned()]),
                }],
                None,
            ))
            .expect_err("the current hardened profile must reject hooks before elevation");
        assert!(
            error.to_string().contains("Hardened AUR profile rejects"),
            "{error:#}"
        );
        Ok(())
    })
}

#[test]
fn paired_output_verification_is_order_independent_and_exact() {
    let first = vec![paired_fixture("app", "aa"), paired_fixture("libs", "bb")];
    let reversed = vec![paired_fixture("libs", "bb"), paired_fixture("app", "aa")];
    AurClient::verify_paired_outputs(&first, &reversed).expect("same exact outputs");

    let changed = vec![paired_fixture("app", "aa"), paired_fixture("libs", "cc")];
    let error = AurClient::verify_paired_outputs(&first, &changed)
        .expect_err("one changed byte hash must reject the pair");
    assert!(error.to_string().contains("byte-for-byte"));
}

#[test]
fn reproducible_epoch_is_stable_and_rejects_invalid_digests() {
    let digest = "0123456789abcdef".repeat(4);
    let first = reproducible_source_epoch(&digest).expect("valid source digest");
    let second = reproducible_source_epoch(&digest).expect("same source digest");
    assert_eq!(first, second);
    assert!(first.parse::<u64>().is_ok());
    assert!(reproducible_source_epoch("short").is_err());
    assert!(reproducible_source_epoch("not-a-valid-hash!").is_err());
}

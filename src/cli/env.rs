use crate::cli::components::Components;
use crate::cli::tea::Cmd;
use crate::cli::{CliContext, EnvCommands, LocalCommandRunner};
use crate::core::env::fingerprint::{DriftReport, EnvironmentState};
use crate::core::http::{BoundedResponseExt, shared_client};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

impl LocalCommandRunner for EnvCommands {
    async fn execute(&self, ctx: &CliContext) -> Result<()> {
        match self {
            EnvCommands::Export { source_target } => {
                let state = EnvironmentState::load("omg.lock")?;
                let output = crate::core::env::portable::from_snapshot(
                    state.runtimes,
                    state.packages,
                    source_target,
                )?;
                print!("{output}");
                Ok(())
            }
            EnvCommands::Plan { target } => {
                let content = crate::core::env::fingerprint::read_lockfile(Path::new(".omg.toml"))
                    .context("Cannot read .omg.toml for environment planning")?;
                let output = crate::core::env::portable::to_json(&content, target)?;
                println!("{output}");
                Ok(())
            }
            EnvCommands::Capture => capture_with_json(ctx.json).await,
            EnvCommands::Check => check_with_json(ctx.json).await,
            EnvCommands::Share {
                description,
                public,
            } => share_with_json(description.clone(), *public, ctx.json).await,
            EnvCommands::Sync { url } => sync_with_json(url.clone(), ctx.json).await,
        }
    }
}

/// Capture environment state
pub async fn capture() -> Result<()> {
    capture_with_json(false).await
}

async fn capture_with_json(json: bool) -> Result<()> {
    capture_with_loader(json, Path::new("omg.lock"), EnvironmentState::capture).await
}

async fn capture_with_loader<F, Fut>(json: bool, lock_path: &Path, load_state: F) -> Result<()>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<EnvironmentState>>,
{
    use crate::cli::packages::execute_cmd;

    if !json {
        execute_cmd(Components::loading("Capturing environment state..."))?;
    }

    let state = load_state().await?;
    state.save(lock_path)?;

    if json {
        let payload = serde_json::to_string_pretty(&serde_json::json!({
            "file": "omg.lock",
            "hash": state.hash,
            "packages": state.packages.len(),
            "runtimes": state.runtimes.len(),
        }))?;
        println!("{payload}");
        return Ok(());
    }

    let short_hash: String = state.hash.chars().take(16).collect();
    execute_cmd(Cmd::batch([
        Cmd::success("Environment state captured"),
        Components::kv_list(
            Some("Capture Details"),
            vec![
                ("File", "omg.lock"),
                ("Hash", short_hash.as_str()),
                ("Packages", &state.packages.len().to_string()),
            ],
        ),
        Components::complete("Environment state saved to omg.lock"),
    ]))?;

    Ok(())
}

/// Check for environment drift
pub async fn check() -> Result<()> {
    check_with_json(false).await
}

async fn check_with_json(json: bool) -> Result<()> {
    check_with_loader(json, Path::new("omg.lock"), EnvironmentState::capture).await
}

async fn check_with_loader<F, Fut>(json: bool, lock_path: &Path, load_state: F) -> Result<()>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<EnvironmentState>>,
{
    use crate::cli::packages::execute_cmd;

    if !lock_path.exists() {
        return execute_cmd(Components::error_with_suggestion(
            "No omg.lock file found",
            "Run 'omg env capture' to create an environment lockfile",
        ));
    }

    if !json {
        execute_cmd(Components::loading("Checking for environment drift..."))?;
    }

    let expected = EnvironmentState::load(lock_path)?;
    let current = load_state().await?;

    let report = DriftReport::compare(&expected, &current);

    if report.has_drift {
        if json {
            let payload = serde_json::to_string_pretty(&serde_json::json!({
                "lockfile": "omg.lock",
                "in_sync": false,
                "has_drift": true,
            }))?;
            println!("{payload}");
        } else {
            execute_cmd(Cmd::batch([
                Cmd::warning("Environment drift detected"),
                Cmd::spacer(),
                Cmd::println("  The following differences were found:"),
            ]))?;
            report.print();
        }
        anyhow::bail!("Environment drift detected");
    }

    if json {
        let payload = serde_json::to_string_pretty(&serde_json::json!({
            "lockfile": "omg.lock",
            "in_sync": true,
            "has_drift": false,
        }))?;
        println!("{payload}");
        return Ok(());
    }

    execute_cmd(Cmd::batch([
        Cmd::success("Environment is in sync"),
        Cmd::spacer(),
        Components::kv_list(
            Some("Environment Status"),
            vec![("Lockfile", "omg.lock"), ("Status", "No drift detected")],
        ),
    ]))?;

    Ok(())
}

#[derive(Serialize)]
struct CreateGist {
    description: String,
    public: bool,
    files: HashMap<String, GistFile>,
}

#[derive(Serialize)]
struct GistFile {
    content: String,
}

#[derive(Deserialize)]
struct GistResponse {
    html_url: String,
    files: HashMap<String, GistFileResponse>,
}

#[derive(Deserialize)]
struct GistFileResponse {
    raw_url: String,
    content: Option<String>,
    #[serde(default)]
    truncated: bool,
}

fn parse_gist_id(input: &str) -> Result<String> {
    anyhow::ensure!(
        input.len() <= 255
            && input
                .chars()
                .all(crate::cli::style::terminal_character_allowed),
        "Invalid Gist URL or ID"
    );
    let gist_id = if input.starts_with("https://") {
        let url = reqwest::Url::parse(input).context("Invalid Gist URL")?;
        anyhow::ensure!(
            url.scheme() == "https" && url.host_str() == Some("gist.github.com"),
            "Gist URL must use https://gist.github.com"
        );
        anyhow::ensure!(
            url.query().is_none() && url.fragment().is_none(),
            "Gist URL must not contain a query or fragment"
        );
        url.path_segments()
            .and_then(|mut segments| segments.rfind(|segment| !segment.is_empty()))
            .context("Gist URL does not contain an ID")?
            .to_string()
    } else {
        input.to_string()
    };

    anyhow::ensure!(
        (7..=64).contains(&gist_id.len())
            && gist_id
                .chars()
                .all(|character| character.is_ascii_hexdigit()),
        "Gist ID must be 7 to 64 hexadecimal characters"
    );
    Ok(gist_id)
}

/// Share environment state to GitHub Gist
fn sanitize_remote_error_body(body: &str) -> String {
    crate::cli::style::sanitize_terminal_text(body)
        .chars()
        .take(200)
        .collect()
}

fn validate_github_token(raw: &str) -> Result<&str> {
    let token = raw.trim();
    anyhow::ensure!(
        !token.is_empty(),
        "GITHUB_TOKEN must not be empty for GitHub Gist upload"
    );
    anyhow::ensure!(
        !token.chars().any(char::is_control),
        "GITHUB_TOKEN contains invalid control characters"
    );
    Ok(token)
}

pub async fn share(description: String, public: bool) -> Result<()> {
    share_with_json(description, public, false).await
}

async fn share_with_json(description: String, public: bool, json: bool) -> Result<()> {
    share_with_api_base_mode(
        description,
        public,
        "https://api.github.com",
        Path::new("omg.lock"),
        None,
        json,
    )
    .await
}

#[cfg(test)]
async fn share_with_api_base(
    description: String,
    public: bool,
    api_base: &str,
    lock_path: &Path,
    token_override: Option<&str>,
) -> Result<()> {
    share_with_api_base_mode(
        description,
        public,
        api_base,
        lock_path,
        token_override,
        false,
    )
    .await
}

async fn share_with_api_base_mode(
    description: String,
    public: bool,
    api_base: &str,
    lock_path: &Path,
    token_override: Option<&str>,
    json: bool,
) -> Result<()> {
    use crate::cli::packages::execute_cmd;

    // SECURITY: Validate description
    if description.len() > 1000 {
        return execute_cmd(Cmd::error("Description too long (max 1000 characters)"));
    }

    if !lock_path.exists() {
        return execute_cmd(Components::error_with_suggestion(
            "No omg.lock file found",
            "Run 'omg env capture' to create an environment lockfile",
        ));
    }

    let raw_token = match token_override {
        Some(t) => t.to_string(),
        None => {
            std::env::var("GITHUB_TOKEN").context("GITHUB_TOKEN environment variable not set")?
        }
    };
    let token = validate_github_token(&raw_token)?;
    let content = crate::core::env::fingerprint::read_lockfile(lock_path)
        .context("Failed to read omg.lock for sharing")?;

    let mut files = HashMap::new();
    files.insert("omg.lock".to_string(), GistFile { content });

    let gist = CreateGist {
        description,
        public,
        files,
    };

    if !json {
        execute_cmd(Components::loading("Uploading to GitHub Gist..."))?;
    }

    let client = shared_client();

    let response = client
        .post(format!("{api_base}/gists"))
        .header("Authorization", format!("token {token}"))
        .json(&gist)
        .send()
        .await?;

    if !response.status().is_success() {
        let status = response.status();
        // Error bodies are remote input: bound them before allocation.
        let body = response
            .bounded_text()
            .await
            .unwrap_or_else(|error| format!("<unreadable error body: {error}>"));
        let safe_body = sanitize_remote_error_body(&body);
        tracing::debug!(status = %status, body_bytes = body.len(), "GitHub Gist request failed");
        return execute_cmd(Cmd::error(format!(
            "Failed to create gist: {status} - {safe_body}"
        )));
    }

    let gist_resp: GistResponse = response
        .bounded_json()
        .await
        .context("Failed to read gist response (is it larger than the 16 MiB limit?)")?;

    let safe_url = crate::cli::style::sanitize_terminal_text(&gist_resp.html_url);
    if json {
        let payload = serde_json::to_string_pretty(&serde_json::json!({
            "url": safe_url,
            "public": public,
        }))?;
        println!("{payload}");
        return Ok(());
    }

    execute_cmd(Cmd::batch([
        Cmd::success("Environment shared successfully!"),
        Components::kv_list(
            Some("Gist Details"),
            vec![
                ("URL", safe_url.as_str()),
                (
                    "Visibility",
                    &(if public {
                        "Public".to_string()
                    } else {
                        "Private".to_string()
                    }),
                ),
            ],
        ),
    ]))?;

    Ok(())
}

/// Sync environment from Gist into the current directory.
pub async fn sync(url_or_id: String) -> Result<()> {
    sync_with_json(url_or_id, false).await
}

async fn sync_with_json(url_or_id: String, json: bool) -> Result<()> {
    sync_with_api_base_mode(
        url_or_id,
        Path::new("."),
        "https://api.github.com",
        json,
        EnvironmentState::capture,
    )
    .await
}

async fn sync_with_api_base_mode<F, Fut>(
    url_or_id: String,
    root: &Path,
    api_base: &str,
    json: bool,
    load_state: F,
) -> Result<()>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<EnvironmentState>>,
{
    use crate::cli::packages::execute_cmd;

    if parse_gist_id(&url_or_id).is_err() {
        return execute_cmd(Cmd::error("Invalid Gist URL or ID"));
    }

    if !json {
        execute_cmd(Components::loading("Syncing environment..."))?;
    }
    sync_lockfile_with_api_base(&url_or_id, root, api_base).await?;
    if !json {
        execute_cmd(Cmd::batch([
            Cmd::success("omg.lock updated from Gist"),
            Cmd::info("Running environment check..."),
        ]))?;
    }
    check_with_loader(json, &root.join("omg.lock"), load_state).await
}

/// Fetch and validate a Gist lockfile into an explicit workspace root.
///
/// Team pulls use this entry point so a caller's process directory cannot
/// redirect the lockfile write away from the team workspace.
pub(crate) async fn sync_at(url_or_id: &str, root: &Path) -> Result<()> {
    sync_lockfile_with_api_base(url_or_id, root, "https://api.github.com").await
}

fn attach_github_token(
    req: reqwest::RequestBuilder,
    api_base: &str,
    token: Option<&str>,
) -> Result<reqwest::RequestBuilder> {
    if api_base != "https://api.github.com" {
        return Ok(req);
    }
    if let Some(raw) = token.filter(|t| !t.trim().is_empty()) {
        let token = validate_github_token(raw)?;
        return Ok(req.header("Authorization", format!("token {token}")));
    }
    Ok(req)
}

async fn sync_lockfile_with_api_base(url_or_id: &str, root: &Path, api_base: &str) -> Result<()> {
    let client = shared_client();
    let gist_id = parse_gist_id(url_or_id)?;
    let api_url = format!("{api_base}/gists/{gist_id}");

    let env_token = std::env::var("GITHUB_TOKEN").ok();
    let req = attach_github_token(client.get(&api_url), api_base, env_token.as_deref())?;

    let response = req.send().await?.error_for_status()?;
    // Gist metadata and raw lockfile content are remote input: cap both
    // before allocation so a huge response cannot exhaust memory.
    let mut gist_resp: GistResponse = response
        .bounded_json()
        .await
        .context("Failed to read gist response (is it larger than the 16 MiB limit?)")?;
    let file = gist_resp
        .files
        .remove("omg.lock")
        .context("Gist does not contain omg.lock")?;
    // GitHub includes a partial `content` field when `truncated` is true.
    let content = if let (Some(content), false) = (file.content, file.truncated) {
        content
    } else {
        validate_gist_raw_url(&file.raw_url, api_base)?;
        let raw_response = fetch_gist_raw_response(client, &file.raw_url, api_base).await?;
        validate_gist_raw_url(raw_response.url().as_str(), api_base)?;
        raw_response.error_for_status()?.bounded_text().await?
    };

    EnvironmentState::parse_lockfile(&content)
        .context("Downloaded Gist contains an invalid omg.lock")?;
    backup_replaced_lock(root, &content)?;
    crate::core::safe_ops::atomic_write_file_sync(root.join("omg.lock"), content)
        .context("Failed to write omg.lock from Gist")?;
    Ok(())
}

async fn fetch_gist_raw_response(
    client: &reqwest::Client,
    raw_url: &str,
    api_base: &str,
) -> Result<reqwest::Response> {
    if api_base == "https://api.github.com" {
        crate::core::http::fetch_public_download(
            raw_url,
            concat!("omg/", env!("CARGO_PKG_VERSION")),
        )
        .await
    } else {
        Ok(client.get(raw_url).send().await?)
    }
}

/// Ensure Gist raw lockfile downloads stay on `https://gist.githubusercontent.com`
/// (or, for loopback test fixtures, on the same origin as `api_base`).
fn validate_gist_raw_url(raw_url: &str, api_base: &str) -> Result<()> {
    let parsed = reqwest::Url::parse(raw_url).with_context(|| {
        format!(
            "Invalid Gist raw_url: {}",
            crate::cli::style::sanitize_terminal_text(raw_url)
        )
    })?;
    if api_base == "https://api.github.com" {
        anyhow::ensure!(
            parsed.scheme() == "https"
                && parsed.host_str() == Some("gist.githubusercontent.com")
                && parsed.port().is_none()
                && parsed.username().is_empty()
                && parsed.password().is_none(),
            "Refusing Gist raw_url outside https://gist.githubusercontent.com"
        );
    } else {
        let base = reqwest::Url::parse(api_base).context("Invalid Gist api_base")?;
        anyhow::ensure!(
            parsed.scheme() == base.scheme()
                && parsed.host_str() == base.host_str()
                && parsed.port_or_known_default() == base.port_or_known_default()
                && parsed.username().is_empty()
                && parsed.password().is_none(),
            "Refusing Gist raw_url outside test api_base origin"
        );
    }
    Ok(())
}

/// Preserve the local lock before a pull overwrites it with the team
/// version. Returns whether a backup was taken: only when a local lock
/// exists and actually differs from the incoming content.
fn backup_replaced_lock(root: &Path, incoming: &str) -> Result<bool> {
    let lock_path = root.join("omg.lock");
    match std::fs::symlink_metadata(&lock_path) {
        Ok(metadata) if metadata.file_type().is_symlink() => return Ok(false),
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error).context("Failed to inspect local omg.lock before pull");
        }
    }
    // Read through the hardened lockfile reader: symlinks and oversized
    // files are refused instead of being pulled into memory.
    let existing = crate::core::env::fingerprint::read_lockfile(&lock_path)
        .context("Failed to read local omg.lock before pull")?;
    if existing == incoming {
        return Ok(false);
    }
    let backup = root.join("omg.lock.backup");
    crate::core::safe_ops::atomic_write_file_sync(&backup, existing)
        .context("Failed to back up local omg.lock before pull")?;
    tracing::info!(
        "Replaced local omg.lock with the team version; previous copy kept at {}",
        backup.display()
    );
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::{
        EnvironmentState, backup_replaced_lock, parse_gist_id, sanitize_remote_error_body,
        sync_lockfile_with_api_base,
    };
    use std::collections::BTreeMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn lockfile_with_package(package: &str) -> String {
        let mut state = EnvironmentState {
            schema_version: EnvironmentState::SCHEMA_VERSION,
            runtimes: BTreeMap::new(),
            packages: vec![package.to_string()],
            timestamp: 1_700_000_000,
            hash: String::new(),
        };
        state.hash = state.calculate_hash();
        toml::to_string_pretty(&state).expect("serialize valid lockfile")
    }

    async fn sync_from_inline_gist_fixture(
        root: &std::path::Path,
        content: &str,
    ) -> anyhow::Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback gist fixture");
        let api_base = format!("http://{}", listener.local_addr().expect("fixture address"));
        let metadata = serde_json::json!({
            "html_url": "https://gist.github.com/0123abcdef",
            "files": {"omg.lock": {
                "raw_url": "http://127.0.0.1:1/never-fetch",
                "content": content,
                "truncated": false
            }}
        })
        .to_string();
        let fixture = tokio::spawn(async move {
            let (mut stream, _) =
                tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept())
                    .await
                    .expect("expected gist metadata request")
                    .expect("accept gist metadata request");
            let mut request = [0_u8; 4096];
            let count = stream.read(&mut request).await.expect("read request");
            assert!(request[..count].starts_with(b"GET /gists/0123abcdef "));
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{metadata}",
                metadata.len()
            );
            stream
                .write_all(response.as_bytes())
                .await
                .expect("write gist response");
        });
        let result = sync_lockfile_with_api_base("0123abcdef", root, &api_base).await;
        tokio::time::timeout(std::time::Duration::from_secs(5), fixture)
            .await
            .expect("gist fixture completed")
            .expect("gist fixture passed");
        result
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sync_preserves_unreadable_regular_local_lock() {
        const NAME: &str = "cli::env::tests::sync_preserves_unreadable_regular_local_lock";
        if crate::config::Settings::rerun_test_unprivileged(NAME) {
            return;
        }
        assert!(
            !crate::core::is_root(),
            "permission fixture must run as ordinary user"
        );
        use std::os::unix::fs::PermissionsExt;
        let workspace = tempfile::tempdir().expect("isolated workspace");
        let lock = workspace.path().join("omg.lock");
        let original = lockfile_with_package("local-package");
        std::fs::write(&lock, &original).expect("seed local lock");
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000))
            .expect("deny local lock reads");
        let denied = std::fs::read(&lock).expect_err("fixture must deny reads");
        assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
        let result = sync_from_inline_gist_fixture(
            workspace.path(),
            &lockfile_with_package("remote-package"),
        )
        .await;
        let mode = std::fs::metadata(&lock)
            .expect("retained lock")
            .permissions()
            .mode()
            & 0o777;
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600))
            .expect("restore fixture readability");
        let retained = std::fs::read(&lock).expect("read retained bytes");
        println!(
            "[omg-lock-sync] uid={} result={result:?} mode={mode:o} retained={} backup={}",
            nix::unistd::geteuid(),
            retained == original.as_bytes(),
            workspace.path().join("omg.lock.backup").exists()
        );
        assert_eq!(
            retained,
            original.as_bytes(),
            "sync must retain unreadable local lock bytes"
        );
        assert_eq!(mode, 0o000, "failed sync must preserve the original mode");
        assert!(!workspace.path().join("omg.lock.backup").exists());
        let error = result.expect_err("unreadable regular lock must refuse replacement");
        assert!(
            error.chain().any(|cause| cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|cause| cause.kind() == std::io::ErrorKind::PermissionDenied)),
            "sync must retain the permission error: {error:#}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sync_preserves_oversized_regular_local_lock() {
        const NAME: &str = "cli::env::tests::sync_preserves_oversized_regular_local_lock";
        if crate::config::Settings::rerun_test_unprivileged(NAME) {
            return;
        }
        assert!(
            !crate::core::is_root(),
            "lock preservation fixture must run as ordinary user"
        );
        use std::os::unix::fs::PermissionsExt;
        let workspace = tempfile::tempdir().expect("isolated workspace");
        let lock = workspace.path().join("omg.lock");
        let original = format!(
            "{}# {}",
            lockfile_with_package("local-package"),
            "x".repeat(16 * 1024 * 1024)
        );
        std::fs::write(&lock, &original).expect("seed oversized local lock");
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o640))
            .expect("set original mode");
        let result = sync_from_inline_gist_fixture(
            workspace.path(),
            &lockfile_with_package("remote-package"),
        )
        .await;
        let retained = std::fs::read(&lock).expect("read retained bytes");
        let mode = std::fs::metadata(&lock)
            .expect("retained lock")
            .permissions()
            .mode()
            & 0o777;
        println!(
            "[omg-lock-sync] uid={} result={result:?} original_len={} retained_len={} mode={mode:o} backup={}",
            nix::unistd::geteuid(),
            original.len(),
            retained.len(),
            workspace.path().join("omg.lock.backup").exists()
        );
        assert_eq!(
            retained.len(),
            original.len(),
            "sync must retain oversized local lock length"
        );
        assert_eq!(
            retained,
            original.as_bytes(),
            "sync must retain oversized local lock bytes"
        );
        assert_eq!(mode, 0o640, "failed sync must preserve the original mode");
        assert!(!workspace.path().join("omg.lock.backup").exists());
        result.expect_err("oversized regular lock must refuse replacement");
    }

    #[tokio::test]
    async fn sync_missing_identical_and_different_local_lock_controls() {
        let incoming = lockfile_with_package("remote-package");
        let different = lockfile_with_package("local-package");
        for (label, original, expected_backup) in [
            ("missing", None, None),
            ("identical", Some(incoming.as_str()), None),
            (
                "different",
                Some(different.as_str()),
                Some(different.as_str()),
            ),
        ] {
            let workspace = tempfile::tempdir().expect("isolated workspace");
            if let Some(original) = original {
                std::fs::write(workspace.path().join("omg.lock"), original)
                    .expect("seed local lock");
            }
            sync_from_inline_gist_fixture(workspace.path(), &incoming)
                .await
                .expect(label);
            assert_eq!(
                std::fs::read_to_string(workspace.path().join("omg.lock")).expect("synced lock"),
                incoming,
                "{label}"
            );
            match expected_backup {
                Some(expected) => assert_eq!(
                    std::fs::read_to_string(workspace.path().join("omg.lock.backup"))
                        .expect("backup"),
                    expected,
                    "{label}"
                ),
                None => assert!(
                    !workspace.path().join("omg.lock.backup").exists(),
                    "{label}"
                ),
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sync_replaces_symlink_without_reading_or_changing_its_target() {
        use std::os::unix::fs::symlink;
        let workspace = tempfile::tempdir().expect("isolated workspace");
        let outside = tempfile::tempdir().expect("external target directory");
        let target = outside.path().join("outside.lock");
        std::fs::write(&target, "external-sentinel").expect("seed target");
        let lock = workspace.path().join("omg.lock");
        symlink(&target, &lock).expect("seed local symlink");
        let incoming = lockfile_with_package("remote-package");
        sync_from_inline_gist_fixture(workspace.path(), &incoming)
            .await
            .expect("sync replaces link itself");
        assert!(
            std::fs::symlink_metadata(&lock)
                .expect("synced lock")
                .is_file()
        );
        assert_eq!(
            std::fs::read_to_string(&lock).expect("synced lock"),
            incoming
        );
        assert_eq!(
            std::fs::read_to_string(&target).expect("untouched target"),
            "external-sentinel"
        );
        assert!(!workspace.path().join("omg.lock.backup").exists());
    }

    #[tokio::test]
    async fn sync_fetches_raw_lock_when_gist_inline_content_is_truncated() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback gist fixture");
        let api_base = format!("http://{}", listener.local_addr().expect("fixture address"));
        let raw_content = lockfile_with_package("new-package");
        let metadata = serde_json::json!({
            "html_url": "https://gist.github.com/0123abcdef",
            "files": {"omg.lock": {
                "raw_url": format!("{api_base}/raw/omg.lock"),
                "content": "truncated content is not a valid lockfile",
                "truncated": true
            }}
        })
        .to_string();
        let served_content = raw_content.clone();
        let fixture = tokio::spawn(async move {
            for (path, body) in [
                ("/gists/0123abcdef", metadata),
                ("/raw/omg.lock", served_content),
            ] {
                let (mut stream, _) =
                    tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept())
                        .await
                        .expect("expected gist request")
                        .expect("accept gist request");
                let mut request = [0_u8; 4096];
                let count = stream.read(&mut request).await.expect("read request");
                assert!(
                    request[..count].starts_with(format!("GET {path} ").as_bytes()),
                    "unexpected gist request: {}",
                    String::from_utf8_lossy(&request[..count])
                );
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream
                    .write_all(response.as_bytes())
                    .await
                    .expect("write gist response");
            }
        });

        let workspace = tempfile::TempDir::new().expect("isolated workspace");
        let old_content = lockfile_with_package("old-package");
        std::fs::write(workspace.path().join("omg.lock"), &old_content).expect("seed old lockfile");
        let result = sync_lockfile_with_api_base("0123abcdef", workspace.path(), &api_base).await;
        if result.is_err() {
            fixture.abort();
            assert_eq!(
                std::fs::read_to_string(workspace.path().join("omg.lock")).unwrap(),
                old_content,
                "failed sync replaced the existing lockfile"
            );
            assert!(
                !workspace.path().join("omg.lock.backup").exists(),
                "failed sync created a backup"
            );
        }
        result.expect("truncated gist must fetch its complete raw lockfile");
        tokio::time::timeout(std::time::Duration::from_secs(5), fixture)
            .await
            .expect("gist fixture completed")
            .expect("gist fixture passed");
        assert_eq!(
            std::fs::read_to_string(workspace.path().join("omg.lock")).unwrap(),
            raw_content
        );
        assert_eq!(
            std::fs::read_to_string(workspace.path().join("omg.lock.backup")).unwrap(),
            old_content
        );
        workspace.close().expect("clean gist workspace");
    }

    #[tokio::test]
    async fn sync_uses_complete_inline_lock_without_fetching_raw_url() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback gist fixture");
        let api_base = format!("http://{}", listener.local_addr().expect("fixture address"));
        let content = lockfile_with_package("inline-package");
        let metadata = serde_json::json!({
            "html_url": "https://gist.github.com/0123abcdef",
            "files": {"omg.lock": {
                "raw_url": "http://127.0.0.1:1/never-fetch",
                "content": &content,
                "truncated": false
            }}
        })
        .to_string();
        let fixture = tokio::spawn(async move {
            let (mut stream, _) =
                tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept())
                    .await
                    .expect("expected gist metadata request")
                    .expect("accept gist metadata request");
            let mut request = [0_u8; 4096];
            let count = stream.read(&mut request).await.expect("read request");
            assert!(request[..count].starts_with(b"GET /gists/0123abcdef "));
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{metadata}",
                metadata.len()
            );
            stream
                .write_all(response.as_bytes())
                .await
                .expect("write gist response");
        });

        let workspace = tempfile::TempDir::new().expect("isolated workspace");
        sync_lockfile_with_api_base("0123abcdef", workspace.path(), &api_base)
            .await
            .expect("complete inline lockfile must sync without raw fetch");
        tokio::time::timeout(std::time::Duration::from_secs(5), fixture)
            .await
            .expect("gist fixture completed")
            .expect("gist fixture passed");
        assert_eq!(
            std::fs::read_to_string(workspace.path().join("omg.lock")).unwrap(),
            content
        );
        assert!(!workspace.path().join("omg.lock.backup").exists());
        workspace.close().expect("clean gist workspace");
    }

    #[test]
    fn replaced_lock_is_backed_up_once_and_identical_content_is_not() {
        let dir = tempfile::TempDir::new().expect("isolated workspace");
        // No local lock: nothing to preserve.
        assert!(!backup_replaced_lock(dir.path(), "new").expect("backup"));
        assert!(!dir.path().join("omg.lock.backup").exists());
        // Identical content: no backup taken.
        std::fs::write(dir.path().join("omg.lock"), "same").expect("seed lock");
        assert!(!backup_replaced_lock(dir.path(), "same").expect("backup"));
        assert!(!dir.path().join("omg.lock.backup").exists());
        // Differing content: previous copy preserved.
        assert!(backup_replaced_lock(dir.path(), "new").expect("backup"));
        assert_eq!(
            std::fs::read_to_string(dir.path().join("omg.lock.backup")).expect("backup"),
            "same"
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_local_lock_is_refused_during_backup() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::TempDir::new().expect("isolated workspace");
        let outside = dir.path().join("outside.lock");
        std::fs::write(&outside, "big or foreign lock").expect("seed target");
        symlink(&outside, dir.path().join("omg.lock")).expect("seed symlink");

        // A symlinked local lock must be refused (treated as absent) rather
        // than read through, and no backup may follow it either.
        assert!(!backup_replaced_lock(dir.path(), "new").expect("backup"));
        assert!(!dir.path().join("omg.lock.backup").exists());
        assert_eq!(
            std::fs::read_to_string(&outside).expect("target untouched"),
            "big or foreign lock"
        );
    }

    #[test]
    fn gist_ids_are_extracted_and_strictly_validated() {
        assert_eq!(
            parse_gist_id("https://gist.github.com/alice/0123abcdef").unwrap(),
            "0123abcdef"
        );
        assert_eq!(parse_gist_id("0123abcdef").unwrap(), "0123abcdef");

        for invalid in [
            "https://gist.github.com/",
            "https://gist.github.com/alice/0123abcdef?file=omg.lock",
            "https://example.com/alice/0123abcdef",
            "not-a-gist-id",
            "123",
        ] {
            assert!(parse_gist_id(invalid).is_err(), "accepted {invalid}");
        }
    }

    #[test]
    fn remote_error_body_is_terminal_safe_and_bounded() {
        let body = format!("\u{1b}]52;c;secret\u{7}{}", "x".repeat(400));
        let safe = sanitize_remote_error_body(&body);
        assert!(!safe.contains('\u{1b}'));
        assert!(!safe.contains('\u{7}'));
        assert_eq!(safe.chars().count(), 200);
    }

    #[test]
    fn validate_gist_raw_url_enforces_https_gist_host_for_github_api() {
        for url in [
            "https://gist.githubusercontent.com:8443/omg.lock",
            "https://user:pass@gist.githubusercontent.com/omg.lock",
        ] {
            assert!(super::validate_gist_raw_url(url, "https://api.github.com").is_err());
        }
        assert!(
            super::validate_gist_raw_url(
                "https://gist.githubusercontent.com/alice/0123/raw/omg.lock",
                "https://api.github.com",
            )
            .is_ok()
        );
        assert!(
            super::validate_gist_raw_url(
                "http://gist.githubusercontent.com/alice/0123/raw/omg.lock",
                "https://api.github.com",
            )
            .is_err()
        );
        assert!(super::validate_gist_raw_url(
            "https://evil.example/omg.lock",
            "https://api.github.com",
        )
        .is_err());
        assert!(super::validate_gist_raw_url("not a url", "https://api.github.com").is_err());
    }

    #[tokio::test]
    async fn sync_rejects_raw_url_redirect_to_different_origin() {
        let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind api listener");
        let other_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind other origin listener");
        let api_base = format!("http://{}", api_listener.local_addr().expect("api address"));
        let other_url = format!(
            "http://{}/evil.lock",
            other_listener.local_addr().expect("other address")
        );
        let metadata = serde_json::json!({
            "html_url": "https://gist.github.com/0123abcdef",
            "files": {"omg.lock": {
                "raw_url": format!("{api_base}/raw/omg.lock"),
                "content": "truncated",
                "truncated": true
            }}
        })
        .to_string();

        let other_server = tokio::spawn(async move {
            let timed_out = tokio::time::timeout(
                std::time::Duration::from_millis(200),
                other_listener.accept(),
            )
            .await;
            assert!(timed_out.is_err(), "redirect target must not be contacted");
        });

        let api_server = tokio::spawn(async move {
            for (expected, resp) in [
                (
                    "GET /gists/0123abcdef ",
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{metadata}",
                        metadata.len()
                    ),
                ),
                (
                    "GET /raw/omg.lock ",
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: {other_url}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    ),
                ),
            ] {
                let (mut stream, _) =
                    tokio::time::timeout(std::time::Duration::from_secs(5), api_listener.accept())
                        .await
                        .expect("expected request")
                        .expect("accept request");
                let mut req = [0_u8; 4096];
                let n = stream.read(&mut req).await.expect("read request");
                assert!(req[..n].starts_with(expected.as_bytes()));
                stream.write_all(resp.as_bytes()).await.expect("write resp");
            }
        });

        let workspace = tempfile::TempDir::new().expect("workspace");
        let err = sync_lockfile_with_api_base("0123abcdef", workspace.path(), &api_base)
            .await
            .expect_err("redirect to different origin must be rejected");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("Refusing Gist raw_url outside") || msg.contains("refusing redirect"),
            "unexpected error: {msg}"
        );
        assert!(!workspace.path().join("omg.lock").exists());
        let _ = api_server.await;
        let _ = other_server.await;
    }

    #[tokio::test]
    async fn share_rejects_oversized_description_and_sanitizes_gist_url() {
        let too_long = "a".repeat(1001);
        let dir = tempfile::TempDir::new().expect("tempdir");
        let lock = dir.path().join("omg.lock");
        let err = super::share_with_api_base(too_long, false, "http://127.0.0.1:1", &lock, None)
            .await
            .expect_err("oversized description must fail");
        assert!(err.to_string().contains("Description too long"));

        std::fs::write(&lock, lockfile_with_package("git")).expect("write lock");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind gist share fixture");
        let api_base = format!("http://{}", listener.local_addr().expect("addr"));
        let body = serde_json::json!({
            "html_url": "https://gist.github.com/alice/0123abcdef\x1b[31m",
            "files": {}
        })
        .to_string();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept share");
            let mut buf = [0_u8; 4096];
            let _ = stream.read(&mut buf).await.expect("read share");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream
                .write_all(resp.as_bytes())
                .await
                .expect("write share");
        });
        super::share_with_api_base(
            "demo".to_string(),
            false,
            &api_base,
            &lock,
            Some("fixture-token"),
        )
        .await
        .expect("share against loopback fixture must succeed");
        server.await.expect("share server");

        let client = crate::core::http::shared_client();
        assert!(
            super::fetch_gist_raw_response(
                client,
                "http://127.0.0.1:1/raw",
                "https://api.github.com",
            )
            .await
            .is_err()
        );

        // Reject control characters in Gist IDs and GITHUB_TOKEN headers.
        assert!(
            super::attach_github_token(
                client.get("https://api.github.com"),
                "https://api.github.com",
                Some("ghp_ok"),
            )
            .is_ok()
        );
        assert!(
            super::attach_github_token(
                client.get("https://api.github.com"),
                "https://api.github.com",
                Some("bad\ntok"),
            )
            .is_err()
        );
        assert!(
            super::attach_github_token(
                client.get("https://api.github.com"),
                "https://api.github.com",
                Some("   "),
            )
            .is_ok()
        );
        assert!(
            super::attach_github_token(
                client.get("https://api.github.com"),
                "https://api.github.com",
                None,
            )
            .is_ok()
        );
        let _ = super::sync("0123456789abcdef\r\ninjected".to_string()).await;
        assert!(
            super::sync_lockfile_with_api_base(
                "0123456789abcdef\r\ninjected",
                dir.path(),
                "https://api.github.com",
            )
            .await
            .is_err()
        );
        assert!(
            super::share_with_api_base(
                "demo".to_string(),
                false,
                &api_base,
                &lock,
                Some("bad\r\ntoken"),
            )
            .await
            .is_err()
        );
        assert!(
            super::share_with_api_base("demo".to_string(), false, &api_base, &lock, Some("   "),)
                .await
                .is_err()
        );
        assert_eq!(
            super::validate_github_token("  ghp_trimmed  ").unwrap(),
            "ghp_trimmed"
        );
        assert!(super::validate_github_token("").is_err());
        assert!(parse_gist_id(&"a".repeat(256)).is_err());
        assert!(parse_gist_id("0123abcdef\u{202e}").is_err());
    }

    fn state_with_package(package: &str) -> EnvironmentState {
        let mut state = EnvironmentState {
            schema_version: EnvironmentState::SCHEMA_VERSION,
            runtimes: std::collections::BTreeMap::new(),
            packages: vec![package.to_string()],
            timestamp: 0,
            hash: String::new(),
        };
        state.hash = state.calculate_hash();
        state
    }

    #[serial_test::serial]
    #[test]
    fn capture_check_and_share_entry_points_cover_wrappers() {
        struct RestoreDir(std::path::PathBuf);
        impl Drop for RestoreDir {
            fn drop(&mut self) {
                let _ = std::env::set_current_dir(&self.0);
            }
        }

        let original_dir = std::env::current_dir().expect("current dir");
        let _restore = RestoreDir(original_dir);
        let dir = tempfile::TempDir::new().expect("tempdir");
        std::env::set_current_dir(dir.path()).expect("chdir tempdir");

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        runtime.block_on(async {
            let _ = super::capture().await;
            let _ = std::fs::remove_file(dir.path().join("omg.lock"));
            super::check()
                .await
                .expect("missing lockfile returns cleanly");
            assert!(super::share("a".repeat(1001), false).await.is_err());
        });
    }

    #[tokio::test]
    async fn capture_and_check_cover_text_and_json_modes() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let lock = dir.path().join("omg.lock");
        let baseline = state_with_package("git");
        let drifted = state_with_package("curl");

        for json in [false, true] {
            let expected = baseline.clone();
            super::capture_with_loader(json, &lock, move || async move { Ok(expected) })
                .await
                .expect("capture succeeds");

            let matching = baseline.clone();
            super::check_with_loader(json, &lock, move || async move { Ok(matching) })
                .await
                .expect("in-sync check succeeds");

            let different = drifted.clone();
            let err = super::check_with_loader(json, &lock, move || async move { Ok(different) })
                .await
                .expect_err("drifted check must fail");
            assert!(err.to_string().contains("Environment drift detected"));
        }
    }

    #[tokio::test]
    async fn share_json_and_sync_modes_cover_output_paths() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let lock = dir.path().join("omg.lock");
        let content = lockfile_with_package("git");
        std::fs::write(&lock, &content).expect("write lock");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind share fixture");
        let api_base = format!("http://{}", listener.local_addr().expect("addr"));
        let share_body = serde_json::json!({
            "html_url": "https://gist.github.com/alice/0123abcdef",
            "files": {}
        })
        .to_string();
        let share_server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept share");
            let mut buf = [0_u8; 4096];
            let _ = stream.read(&mut buf).await.expect("read share");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{share_body}",
                share_body.len()
            );
            stream.write_all(resp.as_bytes()).await.expect("write");
        });
        super::share_with_api_base_mode(
            "demo".to_string(),
            true,
            &api_base,
            &lock,
            Some("fixture-token"),
            true,
        )
        .await
        .expect("json share succeeds");
        share_server.await.expect("share server");

        let sync_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind sync fixture");
        let sync_api = format!("http://{}", sync_listener.local_addr().expect("sync addr"));
        let metadata = serde_json::json!({
            "html_url": "https://gist.github.com/0123abcdef",
            "files": {"omg.lock": {
                "raw_url": "http://127.0.0.1:1/never-fetch",
                "content": content,
                "truncated": false
            }}
        })
        .to_string();
        let sync_server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = sync_listener.accept().await.expect("accept sync");
                let mut buf = [0_u8; 4096];
                let _ = stream.read(&mut buf).await.expect("read sync");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{metadata}",
                    metadata.len()
                );
                stream.write_all(resp.as_bytes()).await.expect("write sync");
            }
        });

        let baseline = state_with_package("git");
        for json in [false, true] {
            let current = baseline.clone();
            super::sync_with_api_base_mode(
                "0123abcdef".to_string(),
                dir.path(),
                &sync_api,
                json,
                move || async move { Ok(current) },
            )
            .await
            .expect("sync mode succeeds");
        }
        sync_server.await.expect("sync server");
    }
}

//! Intelligent completions with fuzzy matching and context awareness.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use jiff::Timestamp;
#[cfg(test)]
use nucleo_matcher::Utf32String;
use nucleo_matcher::{
    Config, Matcher, Utf32Str,
    chars::graphemes,
    pattern::{CaseMatching, Normalization, Pattern},
};

use crate::core::paths;

const MAX_AUR_COMPLETION_COMPRESSED_BYTES: usize = 16 * 1024 * 1024;
const MAX_AUR_COMPLETION_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
const MAX_AUR_COMPLETION_PACKAGES: usize = 500_000;
/// Maximum persisted completion-cache JSON size (decompressed AUR cap + JSON overhead).
const MAX_COMPLETION_CACHE_BYTES: u64 = MAX_AUR_COMPLETION_DECOMPRESSED_BYTES + 1024 * 1024;

/// File-backed completion cache (single atomically-replaced JSON document).
///
/// Replaces the former redb table: the cache holds two keys, which does not
/// justify an embedded transactional database.
#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedCompletionCache {
    format_version: u32,
    entries: std::collections::HashMap<String, String>,
}

impl PersistedCompletionCache {
    const FORMAT_VERSION: u32 = 1;

    fn path() -> PathBuf {
        paths::data_dir().join("completion-cache.json")
    }

    fn load() -> Self {
        Self::load_from(&Self::path(), MAX_COMPLETION_CACHE_BYTES)
    }

    fn load_from(path: &Path, max_bytes: u64) -> Self {
        let Ok(file) = std::fs::File::open(path) else {
            return Self::default();
        };
        if file
            .metadata()
            .is_ok_and(|meta| !meta.is_file() || meta.len() > max_bytes)
        {
            tracing::debug!("Discarding oversized or non-regular completion cache");
            return Self::default();
        }
        Self::load_from_reader(file, max_bytes)
    }

    fn load_from_reader(reader: impl std::io::Read, max_bytes: u64) -> Self {
        use std::io::Read as _;

        let mut content = String::new();
        if reader
            .take(max_bytes.saturating_add(1))
            .read_to_string(&mut content)
            .is_err()
        {
            return Self::default();
        }
        if (content.len() as u64) > max_bytes {
            tracing::debug!("Discarding oversized completion cache (> {max_bytes} bytes)");
            return Self::default();
        }
        Self::decode(&content)
    }

    fn with_aur_packages(names: &[String], refreshed_at: Timestamp) -> Self {
        let mut cache = Self::default();
        cache
            .entries
            .insert("aur_packages".to_string(), names.join(","));
        cache
            .entries
            .insert("aur_last_refresh".to_string(), refreshed_at.to_string());
        cache
    }

    fn decode(content: &str) -> Self {
        match serde_json::from_str::<Self>(content) {
            Ok(cache) if cache.format_version == Self::FORMAT_VERSION => cache,
            Ok(cache) => {
                tracing::debug!(
                    "Discarding completion cache format version {} (expected {})",
                    cache.format_version,
                    Self::FORMAT_VERSION
                );
                Self::default()
            }
            Err(error) => {
                tracing::debug!("Discarding malformed completion cache: {error}");
                Self::default()
            }
        }
    }

    fn save(&self) -> Result<()> {
        let content = serde_json::to_vec(self).context("Failed to serialize completion cache")?;
        paths::ensure_data_dir().context("Failed to create completion cache directory")?;
        crate::core::safe_ops::atomic_write_file_sync(Self::path(), content)
            .with_context(|| format!("Failed to write {}", Self::path().display()))
    }
}

impl Default for PersistedCompletionCache {
    fn default() -> Self {
        Self {
            format_version: Self::FORMAT_VERSION,
            entries: std::collections::HashMap::new(),
        }
    }
}

/// Intelligent completion engine
#[derive(Default)]
pub struct CompletionEngine;

impl CompletionEngine {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Rank candidates using the shared fuzzy matcher.
    #[must_use]
    pub fn fuzzy_match(&self, pattern: &str, mut candidates: Vec<String>) -> Vec<String> {
        Self::fuzzy_indices(pattern, &candidates, candidates.len())
            .into_iter()
            .map(|index| std::mem::take(&mut candidates[index]))
            .collect()
    }

    pub(crate) fn fuzzy_indices(
        pattern: &str,
        candidates: &[impl AsRef<str>],
        limit: usize,
    ) -> Vec<usize> {
        if limit == 0 {
            return Vec::new();
        }
        if pattern.is_empty() {
            return (0..candidates.len()).take(limit).collect();
        }

        let mut matcher = Matcher::new(Config::DEFAULT);
        let pat = Pattern::parse(pattern, CaseMatching::Ignore, Normalization::Smart);
        let mut unicode = Vec::new();

        let mut matches: Vec<(usize, u32, bool)> = candidates
            .iter()
            .enumerate()
            .filter_map(|(index, candidate)| {
                let candidate = candidate.as_ref();
                let haystack = if candidate.is_ascii() {
                    Utf32Str::Ascii(candidate.as_bytes())
                } else {
                    unicode.clear();
                    unicode.extend(graphemes(candidate));
                    Utf32Str::Unicode(&unicode)
                };
                let score = pat.score(haystack, &mut matcher)?;
                // Prefix preference is ASCII-only, unlike nucleo's scoring.
                // Compare bytes so a short UTF-8 prefix need not be a str boundary.
                let prefix = candidate
                    .as_bytes()
                    .get(..pattern.len())
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(pattern.as_bytes()));
                Some((index, score, prefix))
            })
            .collect();

        let cmp = |a: &(usize, u32, bool), b: &(usize, u32, bool)| {
            let a_prefix = a.2;
            let b_prefix = b.2;
            let a_name = candidates[a.0].as_ref();
            let b_name = candidates[b.0].as_ref();
            b_prefix
                .cmp(&a_prefix)
                .then_with(|| {
                    if a_prefix && b_prefix {
                        std::cmp::Ordering::Equal
                    } else {
                        b.1.cmp(&a.1)
                    }
                })
                .then_with(|| a_name.len().cmp(&b_name.len()))
                .then_with(|| a_name.cmp(b_name))
                .then_with(|| a.0.cmp(&b.0))
        };
        if matches.len() > limit {
            matches.select_nth_unstable_by(limit, cmp);
            matches.truncate(limit);
        }
        matches.sort_by(cmp);

        matches.into_iter().map(|(index, _, _)| index).collect()
    }

    /// Probe context (package.json, .nvmrc, etc.) to prioritize versions
    pub fn probe_context(&self, runtime: &str) -> Result<Vec<String>> {
        let current_dir = std::env::current_dir().context("Failed to get current directory")?;
        Self::probe_context_from(&current_dir, runtime)
    }

    fn probe_context_from(start: &Path, runtime: &str) -> Result<Vec<String>> {
        for path in start.ancestors() {
            let mut suggestions = Vec::new();
            let probe_result = (|| -> Result<bool> {
                match runtime {
                    "node" => {
                        for name in [".node-version", ".nvmrc"] {
                            let pin = path.join(name);
                            if let Some(content) = read_optional_file(&pin)? {
                                let trimmed = content.trim();
                                if !trimmed.is_empty() {
                                    suggestions.push(trimmed.to_string());
                                }
                            }
                        }
                        let pkg_json = path.join("package.json");
                        if let Some(content) = read_optional_file(&pkg_json)? {
                            let value: serde_json::Value = serde_json::from_str(&content)
                                .with_context(|| {
                                    format!("Failed to parse {}", pkg_json.display())
                                })?;
                            if let Some(s) = value
                                .get("engines")
                                .and_then(|engines| engines.get("node"))
                                .and_then(serde_json::Value::as_str)
                                .map(str::trim)
                                .filter(|version| !version.is_empty())
                            {
                                suggestions.push(s.to_string());
                            }
                        }
                    }
                    "python" => {
                        let py_version = path.join(".python-version");
                        if let Some(content) = read_optional_file(&py_version)?
                            && !content.trim().is_empty()
                        {
                            suggestions.push(content.trim().to_string());
                        }
                    }
                    "rust" => {
                        use crate::runtimes::RustManager;

                        for name in ["rust-toolchain", "rust-toolchain.toml"] {
                            let pin = path.join(name);
                            if let Some(content) = read_optional_file(&pin)? {
                                let channel = RustManager::completion_channel(&pin, &content)
                                    .with_context(|| {
                                        format!("Failed to parse {}", pin.display())
                                    })?;
                                suggestions.extend(channel);
                                return Ok(true);
                            }
                        }
                    }
                    _ => return Ok(true),
                }
                Ok(!suggestions.is_empty())
            })();

            match probe_result {
                Ok(true) => return Ok(suggestions),
                Ok(false) => {}
                Err(error) => {
                    if path == start {
                        return Err(error);
                    }
                    let display_path = path.display();
                    tracing::warn!(
                        "Ignoring invalid ancestor runtime completion metadata in {display_path}: {error:#}"
                    );
                }
            }
        }

        Ok(Vec::new())
    }

    pub(crate) fn cached_aur_package_names() -> Option<Vec<String>> {
        let cache = PersistedCompletionCache::load();
        if let Some(last_refresh) = cache
            .entries
            .get("aur_last_refresh")
            .and_then(|value| value.parse::<Timestamp>().ok())
        {
            let age_secs = Timestamp::now().as_second() - last_refresh.as_second();
            if (0..24 * 3600).contains(&age_secs)
                && let Some(data) = cache.entries.get("aur_packages")
            {
                let names: Vec<_> = data
                    .split(',')
                    .take(MAX_AUR_COMPLETION_PACKAGES + 1)
                    .map(String::from)
                    .collect();
                if names.len() <= MAX_AUR_COMPLETION_PACKAGES
                    && names
                        .iter()
                        .all(|name| crate::core::security::validate_package_name(name).is_ok())
                {
                    return Some(names);
                }
            }
        }
        None
    }

    /// Get AUR package names from cache or refresh if needed
    pub async fn get_aur_package_names(&self) -> Result<Vec<String>> {
        self.get_aur_package_names_at("https://aur.archlinux.org/packages.gz")
            .await
    }

    async fn get_aur_package_names_at(&self, url: &str) -> Result<Vec<String>> {
        Self::get_aur_package_names_with(
            Self::cached_aur_package_names,
            || Self::fetch_aur_names_from(url),
            PersistedCompletionCache::save,
        )
        .await
    }

    async fn get_aur_package_names_with<Load, Fetch, FetchFut, Save>(
        load_cached: Load,
        fetch: Fetch,
        save: Save,
    ) -> Result<Vec<String>>
    where
        Load: FnOnce() -> Option<Vec<String>> + Send + 'static,
        Fetch: FnOnce() -> FetchFut,
        FetchFut: std::future::Future<Output = Result<Vec<String>>>,
        Save: FnOnce(&PersistedCompletionCache) -> Result<()> + Send + 'static,
    {
        if let Ok(Some(names)) = tokio::task::spawn_blocking(load_cached).await {
            return Ok(names);
        }

        // Refresh cache without re-reading the stale file on miss.
        let names = fetch().await?;
        let cache = PersistedCompletionCache::with_aur_packages(&names, Timestamp::now());
        match tokio::task::spawn_blocking(move || save(&cache)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::warn!("AUR completion cache could not be persisted: {error:#}");
            }
            Err(error) => {
                tracing::warn!("AUR completion cache persistence task failed: {error}");
            }
        }

        Ok(names)
    }

    async fn fetch_aur_names_from(url: &str) -> Result<Vec<String>> {
        // Shared client: bounded timeouts (a bare reqwest::get has none and
        // hung shell completions when aur.archlinux.org black-holed).
        let response = crate::core::http::shared_client()
            .get(url)
            .timeout(std::time::Duration::from_secs(15))
            .send()
            .await?
            .error_for_status()?;
        if response.content_length().is_some_and(|length| {
            length > u64::try_from(MAX_AUR_COMPLETION_COMPRESSED_BYTES).unwrap_or(u64::MAX)
        }) {
            anyhow::bail!("AUR completion response exceeds compressed-size limit");
        }

        use futures::StreamExt as _;
        let mut compressed = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.context("Failed to read AUR completion response")?;
            if compressed.len().saturating_add(chunk.len()) > MAX_AUR_COMPLETION_COMPRESSED_BYTES {
                anyhow::bail!("AUR completion response exceeds compressed-size limit");
            }
            compressed.extend_from_slice(&chunk);
        }

        decode_aur_names(&compressed, MAX_AUR_COMPLETION_DECOMPRESSED_BYTES)
    }
}

fn decode_aur_names(compressed: &[u8], decompressed_limit: u64) -> Result<Vec<String>> {
    use std::io::Read as _;

    let decoder = flate2::read::GzDecoder::new(compressed);
    let mut bounded = crate::runtimes::common::BudgetedReader::new(decoder, decompressed_limit);
    let mut text = String::new();
    bounded
        .read_to_string(&mut text)
        .context("AUR completion index exceeds decompressed-size limit")?;

    let mut names = Vec::new();
    for name in text
        .lines()
        .filter(|name| !name.is_empty() && !name.starts_with('#'))
    {
        anyhow::ensure!(
            names.len() < MAX_AUR_COMPLETION_PACKAGES,
            "AUR completion index exceeds package-count limit"
        );
        crate::core::security::validate_package_name(name)
            .context("AUR completion index contains an invalid package name")?;
        names.push(name.to_string());
    }
    anyhow::ensure!(!names.is_empty(), "AUR completion index is empty");
    Ok(names)
}

fn read_optional_file(path: &Path) -> Result<Option<String>> {
    crate::config::mise_env::read_bounded_regular_file(path)
        .with_context(|| format!("Failed to read {}", path.display()))
}

#[cfg(test)]
#[expect(clippy::unwrap_used)] // Idiomatic in tests: panics on failure with clear error context
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn gzip_text(text: &[u8]) -> Vec<u8> {
        use std::io::Write as _;

        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        encoder.write_all(text).expect("compress fixture");
        encoder.finish().expect("finish fixture")
    }

    #[test]
    fn completion_cache_rejects_unknown_format_versions() {
        let decoded = PersistedCompletionCache::decode(
            r#"{"format_version":99,"entries":{"aur_packages":"unsafe"}}"#,
        );
        assert_eq!(
            decoded.format_version,
            PersistedCompletionCache::FORMAT_VERSION
        );
        assert!(decoded.entries.is_empty());
        let valid = PersistedCompletionCache::decode(
            r#"{"format_version":1,"entries":{"aur_packages":"pkg-one,pkg-two"}}"#,
        );
        assert_eq!(valid.format_version, 1);
        assert_eq!(
            valid.entries.get("aur_packages").map(String::as_str),
            Some("pkg-one,pkg-two")
        );
    }

    #[test]
    fn completion_cache_load_from_enforces_size_limit_and_populates_keys() {
        let dir = TempDir::new().unwrap();
        let missing = dir.path().join("missing.json");
        assert!(
            PersistedCompletionCache::load_from(&missing, 1024)
                .entries
                .is_empty()
        );

        let now = Timestamp::now();
        let built = PersistedCompletionCache::with_aur_packages(
            &["pkg-a".to_string(), "pkg-b".to_string()],
            now,
        );
        assert_eq!(
            built.entries.get("aur_packages").map(String::as_str),
            Some("pkg-a,pkg-b")
        );
        assert_eq!(
            built.entries.get("aur_last_refresh").map(String::as_str),
            Some(now.to_string().as_str())
        );

        let cache_file = dir.path().join("cache.json");
        let serialized = serde_json::to_vec(&built).unwrap();
        std::fs::write(&cache_file, &serialized).unwrap();

        let loaded = PersistedCompletionCache::load_from(&cache_file, serialized.len() as u64);
        assert_eq!(
            loaded.entries.get("aur_packages").map(String::as_str),
            Some("pkg-a,pkg-b")
        );

        let oversized =
            PersistedCompletionCache::load_from(&cache_file, (serialized.len() - 1) as u64);
        assert!(oversized.entries.is_empty());

        assert!(
            PersistedCompletionCache::load_from_reader(&[0xff_u8, 0xfe][..], 64)
                .entries
                .is_empty()
        );
        assert!(
            PersistedCompletionCache::load_from_reader(&b"1234567890"[..], 4)
                .entries
                .is_empty()
        );
    }

    #[serial_test::serial]
    #[test]
    fn get_aur_package_names_covers_cache_hit_and_save_outcomes() {
        let dir = TempDir::new().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let cache = PersistedCompletionCache::with_aur_packages(
            &["ripgrep".to_string(), "fd".to_string()],
            Timestamp::now(),
        );
        std::fs::write(
            dir.path().join("completion-cache.json"),
            serde_json::to_vec(&cache).unwrap(),
        )
        .unwrap();

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        temp_env::with_vars(
            [
                ("OMG_DATA_DIR", Some(dir.path().as_os_str())),
                ("OMG_NATIVE_TEST_DATA_DIR", Some(std::ffi::OsStr::new("1"))),
            ],
            || {
                let engine = CompletionEngine::new();
                let cached = runtime.block_on(engine.get_aur_package_names()).unwrap();
                assert_eq!(cached, vec!["ripgrep".to_string(), "fd".to_string()]);
            },
        );

        async fn fetch_fixture() -> Result<Vec<String>> {
            Ok(vec!["bat".to_string()])
        }
        #[expect(clippy::unnecessary_wraps)]
        fn save_ok(_: &PersistedCompletionCache) -> Result<()> {
            Ok(())
        }
        fn save_err(_: &PersistedCompletionCache) -> Result<()> {
            Err(anyhow::anyhow!("disk full"))
        }
        fn save_panic(_: &PersistedCompletionCache) -> Result<()> {
            panic!("simulated completion cache save panic")
        }

        runtime.block_on(async {
            let ok = CompletionEngine::get_aur_package_names_with(|| None, fetch_fixture, save_ok)
                .await
                .unwrap();
            assert_eq!(ok, vec!["bat".to_string()]);

            // Cover fetch_aur_names_from against a local gzip fixture.
            use flate2::{Compression, write::GzEncoder};
            use std::io::Write as _;
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(b"# comment\nripgrep\nfd\n").unwrap();
            let body = encoder.finish().unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut req = [0_u8; 512];
                let _ = stream.read(&mut req).await;
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes()).await;
                let _ = stream.write_all(&body).await;
            });
            let fetched =
                CompletionEngine::fetch_aur_names_from(&format!("http://{addr}/packages.gz"))
                    .await
                    .unwrap();
            assert_eq!(fetched, vec!["ripgrep".to_string(), "fd".to_string()]);
            server.await.unwrap();

            let err =
                CompletionEngine::get_aur_package_names_with(|| None, fetch_fixture, save_err)
                    .await
                    .unwrap();
            assert_eq!(err, vec!["bat".to_string()]);

            let panicked =
                CompletionEngine::get_aur_package_names_with(|| None, fetch_fixture, save_panic)
                    .await
                    .unwrap();
            assert_eq!(panicked, vec!["bat".to_string()]);
        });

        // Also cover get_aur_package_names_at cache-miss closure.
        let miss_dir = TempDir::new().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(miss_dir.path(), std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        temp_env::with_vars(
            [
                ("OMG_DATA_DIR", Some(miss_dir.path().as_os_str())),
                ("OMG_NATIVE_TEST_DATA_DIR", Some(std::ffi::OsStr::new("1"))),
            ],
            || {
                runtime.block_on(async {
                    use flate2::{Compression, write::GzEncoder};
                    use std::io::Write as _;
                    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
                    encoder.write_all(b"ripgrep\nfd\n").unwrap();
                    let body = encoder.finish().unwrap();
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let addr = listener.local_addr().unwrap();
                    let server = tokio::spawn(async move {
                        let (mut stream, _) = listener.accept().await.unwrap();
                        let mut req = [0_u8; 512];
                        let _ = stream.read(&mut req).await;
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(header.as_bytes()).await;
                        let _ = stream.write_all(&body).await;
                    });
                    let url = format!("http://{addr}/packages.gz");
                    let fetched = CompletionEngine::new()
                        .get_aur_package_names_at(&url)
                        .await
                        .unwrap();
                    assert_eq!(fetched, vec!["ripgrep".to_string(), "fd".to_string()]);
                    server.await.unwrap();
                });
            },
        );
    }

    #[test]
    fn aur_completion_index_is_bounded_and_validated() {
        let valid =
            gzip_text(b"# AUR package list, generated on Monday\npackage-one\npackage-two\n");
        assert_eq!(
            decode_aur_names(&valid, 1024).expect("valid package index"),
            vec!["package-one", "package-two"]
        );

        let empty = gzip_text(b"# AUR package list\n\n");
        assert!(decode_aur_names(&empty, 1024).is_err());

        let bomb = gzip_text(&vec![b'a'; 64 * 1024]);
        let error = decode_aur_names(&bomb, 1024).expect_err("inflation must be bounded");
        assert!(error.to_string().contains("decompressed-size limit"));

        let invalid = gzip_text(b"valid\n../escape\n");
        let error = decode_aur_names(&invalid, 1024).expect_err("invalid names must fail closed");
        assert!(error.to_string().contains("invalid package name"));
    }

    #[test]
    fn fuzzy_match_returns_matches() {
        let engine = CompletionEngine::new();

        let candidates = vec![
            "firefox".to_string(),
            "chromium".to_string(),
            "brave".to_string(),
        ];

        let results = engine.fuzzy_match("fire", candidates);
        assert_eq!(results.first().map(String::as_str), Some("firefox"));
    }

    #[test]
    fn fuzzy_indices_prefers_short_prefix_over_long_score() {
        let candidates = vec![
            "firefox-developer-edition-i18n-trs".to_string(),
            "firefox".to_string(),
        ];
        let ranked = CompletionEngine::fuzzy_indices("fire", &candidates, 10);
        assert_eq!(ranked.first().copied(), Some(1));
    }

    #[test]
    fn fuzzy_indices_ranks_transposed_query() {
        let candidates = vec!["firefox".to_string(), "python".to_string()];
        let ranked = CompletionEngine::fuzzy_indices("frfox", &candidates, 10);
        assert_eq!(ranked.first().copied(), Some(0));
    }

    #[test]
    fn fuzzy_match_empty_pattern_returns_all() {
        let engine = CompletionEngine::new();

        let candidates = vec!["a".to_string(), "b".to_string()];
        let results = engine.fuzzy_match("", candidates.clone());
        assert_eq!(results, candidates);
    }

    #[test]
    fn nearest_rust_toolchain_file_suppresses_an_ancestor_channel() {
        let project = TempDir::new().unwrap();
        let child = project.path().join("child");
        let nested = child.join("src");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(project.path().join("rust-toolchain"), "nightly").unwrap();
        let pin = child.join("rust-toolchain.toml");
        for settings in ["path = '/opt/custom-rust'", "components = ['rustfmt']"] {
            std::fs::write(&pin, format!("[toolchain]\n{settings}")).unwrap();
            assert!(crate::runtimes::RustManager::parse_toolchain_file(&pin).is_err());
            for start in [&child, &nested] {
                assert!(
                    CompletionEngine::probe_context_from(start, "rust")
                        .unwrap()
                        .is_empty()
                );
            }
        }
        std::fs::write(child.join("rust-toolchain"), "stable").unwrap();
        assert_eq!(
            CompletionEngine::probe_context_from(&nested, "rust").unwrap(),
            ["stable"]
        );
    }

    #[test]
    fn probe_context_reads_the_active_rust_toolchain_channel() {
        let project = TempDir::new().unwrap();
        std::fs::write(
            project.path().join("rust-toolchain.toml"),
            "[toolchain]\n# channel = \"nightly\"\nchannel='stable'\n",
        )
        .unwrap();
        let suggestions = CompletionEngine::probe_context_from(project.path(), "rust").unwrap();
        assert_eq!(suggestions, ["stable"]);
    }

    #[test]
    fn empty_runtime_pins_do_not_hide_ancestor_versions() -> Result<()> {
        let root = tempfile::tempdir()?;
        let child = root.path().join("app");
        std::fs::create_dir(&child)?;
        std::fs::write(root.path().join(".python-version"), "3.12")?;
        std::fs::write(child.join(".python-version"), "  \n")?;
        std::fs::write(root.path().join(".nvmrc"), "22")?;
        std::fs::write(child.join("package.json"), r#"{"engines":{"node":" "}}"#)?;
        assert_eq!(
            CompletionEngine::probe_context_from(&child, "python")?,
            ["3.12"]
        );
        assert_eq!(
            CompletionEngine::probe_context_from(&child, "node")?,
            ["22"]
        );
        Ok(())
    }

    #[test]
    fn probe_context_reads_python_version() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join(".python-version"), "3.12.0\n").unwrap();
        let suggestions = CompletionEngine::probe_context_from(temp_dir.path(), "python").unwrap();
        assert_eq!(suggestions.first().map(String::as_str), Some("3.12.0"));
    }

    #[cfg(unix)]
    #[test]
    fn probe_context_unreadable_pin_fails_closed() {
        if crate::config::Settings::rerun_test_unprivileged(
            "core::completion::tests::probe_context_unreadable_pin_fails_closed",
        ) {
            return;
        }
        assert!(
            !crate::core::is_root(),
            "permission fixture must not run as root"
        );
        let temp_dir = TempDir::new().unwrap();
        let pin = temp_dir.path().join(".python-version");
        std::fs::write(&pin, "3.12.0\n").unwrap();
        let original = std::fs::metadata(&pin).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pin, std::fs::Permissions::from_mode(0o000)).unwrap();
        let denied =
            std::fs::read_to_string(&pin).expect_err("fixture must enforce permission denial");
        assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
        println!(
            "[omg-permission-fixture] test=core::completion::tests::probe_context_unreadable_pin_fails_closed uid={} errno=PermissionDenied",
            nix::unistd::geteuid()
        );
        let result = CompletionEngine::probe_context_from(temp_dir.path(), "python");
        std::fs::set_permissions(&pin, original).expect("restore fixture permissions");
        let error = result.expect_err("unreadable pin must fail closed");
        assert!(
            error.chain().any(|cause| cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|cause| cause.kind() == std::io::ErrorKind::PermissionDenied)),
            "production must retain the permission denial: {error:#}"
        );
    }

    #[test]
    fn malformed_ancestor_metadata_does_not_break_child_completions() {
        let temp_dir = TempDir::new().unwrap();
        let child = temp_dir.path().join("project");
        std::fs::create_dir(&child).unwrap();
        std::fs::write(temp_dir.path().join("package.json"), "not json").unwrap();

        let suggestions = CompletionEngine::probe_context_from(&child, "node").unwrap();
        assert!(suggestions.is_empty());
        std::fs::write(child.join(".nvmrc"), "20.11.1\n").unwrap();
        let suggestions = CompletionEngine::probe_context_from(&child, "node").unwrap();
        assert_eq!(suggestions, vec!["20.11.1".to_string()]);
    }

    #[test]
    fn probe_context_invalid_package_json_fails_closed() {
        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join("package.json"), "not json").unwrap();
        let error = CompletionEngine::probe_context_from(temp_dir.path(), "node").unwrap_err();
        assert!(
            error.to_string().contains("Failed to parse"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn read_optional_file_missing_is_none() {
        let missing = TempDir::new().unwrap().path().join("does-not-exist");
        assert!(read_optional_file(&missing).unwrap().is_none());
        let directory = TempDir::new().unwrap();
        let present = directory.path().join(".python-version");
        std::fs::write(&present, "3.12.0\n").unwrap();
        assert_eq!(
            read_optional_file(&present).unwrap(),
            Some("3.12.0\n".to_string())
        );
    }

    #[test]
    fn fuzzy_indices_preserves_legacy_ordering() {
        let mut candidates: Vec<String> = [
            "pkg",
            "Pkg",
            "PKG",
            "pkg",
            "pkg-a",
            "pkg-z",
            "pkg-longer",
            "x-pkg",
            "p-k-g",
            "prefix-pkg",
            "éPkg",
            "Épkg",
            "pkg-é",
            "pkg-É",
            "pkg-e\u{301}",
            "e\u{301}pkg",
            "猫pkg",
            "p猫kg",
            "é",
            "É",
            "unrelated",
            "",
            "p",
            "猫",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        for pattern in [
            "pkg", "PKG", "p", "é", "É", "e\u{301}", "猫", "p猫", "absent", "", "^pkg", "pkg$",
            "!pkg",
        ] {
            for limit in [0, 1, 3, 16, usize::MAX] {
                for _ in 0..candidates.len() {
                    assert_eq!(
                        CompletionEngine::fuzzy_indices(pattern, &candidates, limit),
                        legacy_fuzzy_indices(pattern, &candidates, limit),
                        "pattern={pattern:?} limit={limit}",
                    );
                    candidates.rotate_left(1);
                }
            }
        }
    }

    // Compatibility oracle: verbatim ranking from a69cb34218b59aa692ca380622a48402f1ecabfe.
    fn legacy_fuzzy_indices(pattern: &str, candidates: &[String], limit: usize) -> Vec<usize> {
        if pattern.is_empty() {
            return (0..candidates.len()).take(limit).collect();
        }

        let mut matcher = Matcher::new(Config::DEFAULT);
        let pat = Pattern::parse(pattern, CaseMatching::Ignore, Normalization::Smart);

        let mut matches: Vec<(usize, u32)> = candidates
            .iter()
            .enumerate()
            .filter_map(|(index, candidate)| {
                let haystack = Utf32String::from(candidate.as_str());
                let score = pat.score(haystack.slice(..), &mut matcher)?;
                Some((index, score))
            })
            .collect();

        let pattern_lower = pattern.to_ascii_lowercase();
        matches.sort_by(|a, b| {
            let a_prefix = candidates[a.0]
                .to_ascii_lowercase()
                .starts_with(&pattern_lower);
            let b_prefix = candidates[b.0]
                .to_ascii_lowercase()
                .starts_with(&pattern_lower);
            b_prefix.cmp(&a_prefix).then_with(|| {
                if a_prefix && b_prefix {
                    candidates[a.0]
                        .len()
                        .cmp(&candidates[b.0].len())
                        .then_with(|| candidates[a.0].cmp(&candidates[b.0]))
                } else {
                    b.1.cmp(&a.1)
                        .then_with(|| candidates[a.0].len().cmp(&candidates[b.0].len()))
                        .then_with(|| candidates[a.0].cmp(&candidates[b.0]))
                }
            })
        });

        matches
            .into_iter()
            .take(limit)
            .map(|(index, _)| index)
            .collect()
    }

    #[test]
    fn runtime_version_completion_handles_unknown_and_invalid_rust_pins() {
        let root = tempfile::tempdir().expect("temp root");
        let child = root.path().join("sub");
        std::fs::create_dir(&child).expect("create child dir");

        // Unknown runtime returns empty immediately via `_ => return Ok(true)`.
        let unknown =
            CompletionEngine::probe_context_from(root.path(), "unknown-rt").expect("unknown");
        assert!(unknown.is_empty());

        // Invalid rust-toolchain.toml in start dir returns Err with context.
        std::fs::write(root.path().join("rust-toolchain.toml"), "[[[invalid toml")
            .expect("write invalid toolchain");
        let err = CompletionEngine::probe_context_from(root.path(), "rust")
            .expect_err("invalid rust-toolchain.toml in start dir must fail");
        assert!(err.to_string().contains("Failed to parse"));

        // Invalid rust-toolchain.toml in ancestor dir logs warning and continues.
        let ancestor_ok = CompletionEngine::probe_context_from(&child, "rust")
            .expect("invalid ancestor metadata is ignored");
        assert!(ancestor_ok.is_empty());
    }
}

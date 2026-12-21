//! APT Sources.list Parser - Pure Rust Implementation
//!
//! Parses APT repository configuration from:
//! - `/etc/apt/sources.list` (legacy one-liner format)
//! - `/etc/apt/sources.list.d/*.list` (legacy format)
//! - `/etc/apt/sources.list.d/*.sources` (deb822 format, Debian 12+)
//!
//! Supports:
//! - Both `deb` and `deb-src` types
//! - Options in brackets like `[arch=amd64 signed-by=/path/to/key.gpg]`
//! - HTTP, HTTPS, and file:// URIs
//! - CDROMs and local repositories

#![cfg(any(feature = "debian", feature = "debian-pure"))]

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

const MAX_SOURCES_FILE_BYTES: u64 = 1024 * 1024;
const MAX_REPOS_PER_FILE: usize = 1024;

fn is_valid_suite(suite: &str) -> bool {
    !suite.is_empty()
        && !suite.starts_with('/')
        && !suite.contains("..")
        && !suite
            .chars()
            .any(|ch| matches!(ch, '?' | '#' | '\\') || ch.is_control())
}

fn read_sources_file(path: &Path, limit: u64) -> Result<String> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("Failed to open APT sources file: {}", path.display()))?;
    let metadata = file.metadata()?;
    anyhow::ensure!(
        metadata.is_file(),
        "APT sources path must be a regular file: {}",
        path.display()
    );
    anyhow::ensure!(
        metadata.len() <= limit,
        "APT sources file exceeds {limit} bytes: {}",
        path.display()
    );
    let capacity = usize::try_from(metadata.len()).unwrap_or(0);
    let mut bytes = Vec::with_capacity(capacity);
    Read::by_ref(&mut file)
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() as u64 <= limit,
        "APT sources file exceeds {limit} bytes: {}",
        path.display()
    );
    String::from_utf8(bytes)
        .with_context(|| format!("Invalid UTF-8 in APT sources file: {}", path.display()))
}

/// Represents a single APT repository source
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repository {
    /// Type: "deb" for binary packages, "deb-src" for source packages
    pub repo_type: RepoType,
    /// Base URI (e.g., `<http://deb.debian.org/debian>`)
    pub uri: String,
    /// Suite/distribution (e.g., "bookworm", "stable", "bookworm-updates")
    pub suite: String,
    /// Components (e.g., `["main", "contrib", "non-free"]`)
    pub components: Vec<String>,
    /// Architecture filter (e.g., "amd64", "i386")
    pub arch: Option<String>,
    /// Path to GPG key for signature verification
    pub signed_by: Option<PathBuf>,
    /// Whether this repository is enabled
    pub enabled: bool,
    /// Source file this repository was loaded from
    pub source_file: PathBuf,
    /// Additional options from brackets
    pub options: HashMap<String, String>,
}

impl Repository {
    /// Validate `suite` and return the Release file URL.
    pub fn checked_release_url(&self) -> Result<String> {
        anyhow::ensure!(
            is_valid_suite(&self.suite),
            "Invalid APT suite in release URL: {:?}",
            self.suite
        );
        let base = self.uri.trim_end_matches('/');
        if self.suite.ends_with('/') {
            Ok(format!("{base}/{}InRelease", self.suite))
        } else {
            Ok(format!("{base}/dists/{}/InRelease", self.suite))
        }
    }

    /// Get the Release file URL.
    ///
    /// Returns an empty string if `suite` contains path traversal (`..`),
    /// query/fragment delimiters (`?`, `#`), backslashes, or control chars.
    #[must_use]
    pub fn release_url(&self) -> String {
        self.checked_release_url().unwrap_or_default()
    }
}

/// Repository type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepoType {
    /// Binary packages
    Binary,
    /// Source packages
    Source,
}

impl RepoType {
    fn from_str(s: &str) -> Option<Self> {
        match s {
            "deb" => Some(Self::Binary),
            "deb-src" => Some(Self::Source),
            _ => None,
        }
    }
}

/// Parse all APT sources from the system
///
/// Reads from:
/// - `/etc/apt/sources.list`
/// - `/etc/apt/sources.list.d/*.list`
/// - `/etc/apt/sources.list.d/*.sources`
pub fn parse_all_sources() -> Result<Vec<Repository>> {
    let mut repos = Vec::new();

    // Parse main sources.list
    let main_sources = Path::new("/etc/apt/sources.list");
    if main_sources
        .try_exists()
        .context("Failed to inspect the main APT sources file")?
    {
        let parsed = require_parsed_apt_sources(parse_sources_list(main_sources))?;
        tracing::debug!(
            "Parsed {} repositories from {}",
            parsed.len(),
            main_sources.display()
        );
        repos.extend(parsed);
    } else {
        tracing::debug!("Main sources.list not found at {}", main_sources.display());
    }

    // Parse sources.list.d directory
    let sources_dir = Path::new("/etc/apt/sources.list.d");
    match sources_list_d_from_read_dir(fs::read_dir(sources_dir))? {
        Some(entries) => {
            let mut paths = entries
                .map(|entry| sources_list_d_entry(entry).map(|entry| entry.path()))
                .collect::<Result<Vec<_>>>()?;
            paths.sort_unstable();
            for path in paths {
                if !path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| {
                        name.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
                        })
                    })
                {
                    continue;
                }
                let Some(ext) = path.extension() else {
                    continue;
                };
                let parsed = require_parsed_apt_sources(if ext == "list" {
                    parse_sources_list(&path)
                } else if ext == "sources" {
                    parse_deb822_sources(&path)
                } else {
                    continue;
                })?;
                tracing::debug!(
                    "Parsed {} repositories from {}",
                    parsed.len(),
                    path.display()
                );
                repos.extend(parsed);
            }
        }
        None => {
            tracing::debug!("Sources directory not found at {}", sources_dir.display());
        }
    }

    tracing::info!("Loaded {} total repositories from APT sources", repos.len());
    Ok(repos)
}

fn sources_list_d_from_read_dir(
    result: std::io::Result<fs::ReadDir>,
) -> Result<Option<fs::ReadDir>> {
    match result {
        Ok(entries) => Ok(Some(entries)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).context("Failed to read APT sources directory"),
    }
}

fn require_parsed_apt_sources(result: Result<Vec<Repository>>) -> Result<Vec<Repository>> {
    result.context("Failed to parse APT sources file")
}

fn sources_list_d_entry(result: std::io::Result<fs::DirEntry>) -> Result<fs::DirEntry> {
    result.context("Failed to read APT sources directory entry")
}

/// Parse a legacy sources.list file
///
/// Format: `deb [options] uri suite [component1] [component2] ...`
///
/// Examples:
/// ```text
/// deb http://deb.debian.org/debian bookworm main contrib non-free
/// deb [arch=amd64] https://example.com/repo stable main
/// deb-src http://deb.debian.org/debian bookworm main
/// ```
pub fn parse_sources_list(path: &Path) -> Result<Vec<Repository>> {
    let content = read_sources_file(path, MAX_SOURCES_FILE_BYTES)
        .with_context(|| format!("Failed to read sources.list: {}", path.display()))?;

    parse_sources_list_content(&content, path)
}

/// Parse sources.list content from a string
pub fn parse_sources_list_content(content: &str, source_file: &Path) -> Result<Vec<Repository>> {
    let mut repos = Vec::new();
    for (index, line) in content.lines().enumerate() {
        let line = line.trim();

        if line.is_empty() {
            continue;
        }

        // APT disables legacy entries by commenting out the complete `deb` or
        // `deb-src` line. Preserve those entries for configuration tooling,
        // while continuing to ignore ordinary prose comments.
        let (line, enabled) = if let Some(stripped) = line.strip_prefix('#') {
            let disabled_line = stripped.trim();
            if !matches!(
                disabled_line.split_whitespace().next(),
                Some("deb" | "deb-src")
            ) {
                continue;
            }
            (disabled_line, false)
        } else {
            (line, true)
        };

        if let Some(repo) = parse_source_line(line, source_file, enabled) {
            anyhow::ensure!(
                repos.len() < MAX_REPOS_PER_FILE,
                "APT sources file {} exceeds maximum {MAX_REPOS_PER_FILE} repositories",
                source_file.display()
            );
            repos.push(repo);
        } else {
            tracing::debug!(
                "Skipped invalid line {} in {}: {}",
                index + 1,
                source_file.display(),
                line
            );
        }
    }

    Ok(repos)
}

/// Parse a single source line
fn parse_source_line(line: &str, source_file: &Path, enabled: bool) -> Option<Repository> {
    let line = line
        .split_once('#')
        .map_or(line, |(before, _)| before)
        .trim();

    let (type_token, rest) = line.split_once(char::is_whitespace)?;
    let rest = rest.trim_start();
    let repo_type = match type_token {
        "deb" => RepoType::Binary,
        "deb-src" => RepoType::Source,
        _ => return None,
    };

    let (options, rest) = if let Some(body) = rest.strip_prefix('[') {
        let (opts_str, rest) = body.split_once(']')?;
        (parse_options(opts_str), rest)
    } else {
        (HashMap::new(), rest)
    };

    let mut parts = rest.split_whitespace();
    let uri = parts.next()?.to_string();
    let suite = parts.next()?.to_string();
    if !is_valid_suite(&suite) {
        return None;
    }
    let components = parts.map(String::from).collect();

    // Extract specific options
    let arch = options.get("arch").cloned();
    let signed_by = options.get("signed-by").map(PathBuf::from);

    Some(Repository {
        repo_type,
        uri,
        suite,
        components,
        arch,
        signed_by,
        enabled,
        source_file: source_file.to_path_buf(),
        options,
    })
}

/// Parse options from bracket content
fn parse_options(opts_str: &str) -> HashMap<String, String> {
    let mut options = HashMap::new();

    for opt in opts_str.split_whitespace() {
        if let Some((key, value)) = opt.split_once('=') {
            options.insert(key.to_string(), value.to_string());
        }
    }

    options
}

/// Parse a deb822 format .sources file
///
/// Format (RFC 822-style):
/// ```text
/// Types: deb deb-src
/// URIs: http://deb.debian.org/debian
/// Suites: bookworm bookworm-updates
/// Components: main contrib non-free
/// Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
/// ```
pub fn parse_deb822_sources(path: &Path) -> Result<Vec<Repository>> {
    let content = read_sources_file(path, MAX_SOURCES_FILE_BYTES)
        .with_context(|| format!("Failed to read deb822 sources: {}", path.display()))?;

    parse_deb822_content(&content, path)
}

/// Parse deb822 content from a string
pub fn parse_deb822_content(content: &str, source_file: &Path) -> Result<Vec<Repository>> {
    let mut repos = Vec::new();
    let mut current_stanza: HashMap<String, String> = HashMap::new();

    let mut last_key: Option<String> = None;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();

        // Empty line separates stanzas
        if trimmed.is_empty() {
            if !current_stanza.is_empty() {
                let remaining = MAX_REPOS_PER_FILE.saturating_sub(repos.len());
                repos.extend(expand_deb822_stanza(
                    &current_stanza,
                    source_file,
                    remaining,
                )?);
                current_stanza.clear();
            }
            last_key = None;
            continue;
        }

        // Skip comments
        if trimmed.starts_with('#') {
            continue;
        }

        // Continuation lines (leading whitespace) extend the previous value,
        // e.g. multi-line `Signed-By` key blocks.
        if raw_line.starts_with(' ') || raw_line.starts_with('\t') {
            if let Some(key) = &last_key
                && let Some(value) = current_stanza.get_mut(key.as_str())
            {
                value.push('\n');
                value.push_str(trimmed);
            }
            continue;
        }

        // Parse key: value
        if let Some((key, value)) = trimmed.split_once(':') {
            let key = key.trim().to_lowercase();
            anyhow::ensure!(
                !current_stanza.contains_key(&key),
                "Duplicate deb822 field '{key}' in {}",
                source_file.display()
            );
            let value = value.trim().to_string();
            current_stanza.insert(key.clone(), value);
            last_key = Some(key);
        }
    }

    // Process final stanza
    if !current_stanza.is_empty() {
        let remaining = MAX_REPOS_PER_FILE.saturating_sub(repos.len());
        repos.extend(expand_deb822_stanza(
            &current_stanza,
            source_file,
            remaining,
        )?);
    }

    Ok(repos)
}

/// Expand a deb822 stanza into multiple Repository entries
///
/// A single stanza can specify multiple types, URIs, suites, and components,
/// which we expand into individual Repository entries.
fn expand_deb822_stanza(
    stanza: &HashMap<String, String>,
    source_file: &Path,
    remaining: usize,
) -> Result<Vec<Repository>> {
    // Parse types (deb, deb-src)
    let types: Vec<RepoType> = stanza.get("types").map_or_else(
        || vec![RepoType::Binary],
        |s| {
            s.split_whitespace()
                .filter_map(RepoType::from_str)
                .collect()
        },
    );

    // Parse URIs
    let uris: Vec<&str> = stanza
        .get("uris")
        .map(|s| s.split_whitespace().collect())
        .unwrap_or_default();

    if uris.is_empty() {
        return Ok(Vec::new()); // No URIs, skip this stanza
    }

    // Parse suites
    let suites: Vec<&str> = stanza
        .get("suites")
        .map(|s| s.split_whitespace().collect())
        .unwrap_or_default();

    if suites.is_empty() {
        return Ok(Vec::new()); // No suites, skip this stanza
    }

    for suite in &suites {
        anyhow::ensure!(
            is_valid_suite(suite),
            "Invalid APT suite '{suite}' in {}",
            source_file.display()
        );
    }

    let expanded_count = types
        .len()
        .checked_mul(uris.len())
        .and_then(|count| count.checked_mul(suites.len()))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "APT sources file {} exceeds maximum {MAX_REPOS_PER_FILE} repositories",
                source_file.display()
            )
        })?;
    anyhow::ensure!(
        expanded_count <= remaining,
        "APT sources file {} exceeds maximum {MAX_REPOS_PER_FILE} repositories",
        source_file.display()
    );

    // Parse components
    let components: Vec<String> = stanza
        .get("components")
        .map(|s| s.split_whitespace().map(String::from).collect())
        .unwrap_or_default();

    // Parse architectures
    let arch = stanza.get("architectures").cloned();

    // A deb822 Signed-By value can be either a keyring path/fingerprint or an
    // inline armored public key. Only path-shaped values belong in the typed
    // filesystem field; preserve inline key material verbatim in options.
    let signed_by_value = stanza.get("signed-by");
    let signed_by = signed_by_value
        .filter(|value| !value.contains('\n'))
        .map(PathBuf::from);

    // Check if enabled (APT StringToBool is case-insensitive)
    let enabled = stanza.get("enabled").is_none_or(|s| {
        !matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "no" | "false" | "0" | "off"
        )
    });

    // Build options map from remaining fields
    let mut options = HashMap::new();
    for (key, value) in stanza {
        if ![
            "types",
            "uris",
            "suites",
            "components",
            "architectures",
            "signed-by",
            "enabled",
        ]
        .contains(&key.as_str())
        {
            options.insert(key.clone(), value.clone());
        }
    }
    if signed_by.is_none()
        && let Some(value) = signed_by_value
    {
        options.insert("signed-by".to_string(), value.clone());
    }

    // Expand all combinations
    let mut repos = Vec::with_capacity(expanded_count);
    for repo_type in &types {
        for uri in &uris {
            for suite in &suites {
                repos.push(Repository {
                    repo_type: *repo_type,
                    uri: (*uri).to_string(),
                    suite: (*suite).to_string(),
                    components: components.clone(),
                    arch: arch.clone(),
                    signed_by: signed_by.clone(),
                    enabled,
                    source_file: source_file.to_path_buf(),
                    options: options.clone(),
                });
            }
        }
    }

    Ok(repos)
}

/// Get only enabled binary repositories
pub fn get_enabled_binary_repos() -> Result<Vec<Repository>> {
    Ok(parse_all_sources()?
        .into_iter()
        .filter(|r| r.enabled && r.repo_type == RepoType::Binary)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_sources_accept_tabs_after_type() -> Result<()> {
        let repos = parse_sources_list_content(
            "# deb-src\thttps://example.org stable main",
            Path::new("/t.list"),
        )?;
        assert_eq!(repos.len(), 1);
        assert!(!repos[0].enabled);
        assert_eq!(repos[0].repo_type, RepoType::Source);
        Ok(())
    }

    #[test]
    fn test_parse_simple_source_line() {
        let line = "deb http://deb.debian.org/debian bookworm main contrib non-free";
        let repo = parse_source_line(line, Path::new("/etc/apt/sources.list"), true).unwrap();

        assert_eq!(repo.repo_type, RepoType::Binary);
        assert_eq!(repo.uri, "http://deb.debian.org/debian");
        assert_eq!(repo.suite, "bookworm");
        assert_eq!(repo.components, vec!["main", "contrib", "non-free"]);
        assert!(repo.enabled);
    }

    #[test]
    fn test_parse_source_with_options() {
        let line = "deb [arch=amd64 signed-by=/usr/share/keyrings/test.gpg] https://example.com/repo stable main";
        let repo = parse_source_line(line, Path::new("/test"), true).unwrap();

        assert_eq!(repo.arch, Some("amd64".to_string()));
        assert_eq!(
            repo.signed_by,
            Some(PathBuf::from("/usr/share/keyrings/test.gpg"))
        );
        assert_eq!(repo.uri, "https://example.com/repo");
    }

    #[test]
    fn test_parse_deb_src() {
        let line = "deb-src http://deb.debian.org/debian bookworm main";
        let repo = parse_source_line(line, Path::new("/test"), true).unwrap();

        assert_eq!(repo.repo_type, RepoType::Source);
    }

    #[test]
    fn test_parse_deb822_stanza() {
        let content = r"
Types: deb deb-src
URIs: http://deb.debian.org/debian
Suites: bookworm bookworm-updates
Components: main contrib non-free
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
";

        let repos = parse_deb822_content(content, Path::new("/test.sources")).unwrap();

        // 2 types * 1 URI * 2 suites = 4 repos
        assert_eq!(repos.len(), 4);

        // Check first repo
        let first = &repos[0];
        assert_eq!(first.repo_type, RepoType::Binary);
        assert_eq!(first.uri, "http://deb.debian.org/debian");
        assert_eq!(first.suite, "bookworm");
        assert_eq!(first.components, vec!["main", "contrib", "non-free"]);
    }

    #[test]
    fn test_parse_disabled_repo() {
        let content = r"
Types: deb
URIs: http://example.com/repo
Suites: stable
Components: main
Enabled: no
";

        let repos = parse_deb822_content(content, Path::new("/test.sources")).unwrap();
        assert_eq!(repos.len(), 1);
        assert!(!repos[0].enabled);
    }

    #[test]
    fn test_release_url() {
        let repo = Repository {
            repo_type: RepoType::Binary,
            uri: "http://deb.debian.org/debian".to_string(),
            suite: "bookworm".to_string(),
            components: vec!["main".to_string()],
            arch: None,
            signed_by: None,
            enabled: true,
            source_file: PathBuf::new(),
            options: HashMap::new(),
        };

        assert_eq!(
            repo.release_url(),
            "http://deb.debian.org/debian/dists/bookworm/InRelease"
        );
        let exact_path = Repository {
            suite: "mirror/stable/".into(),
            ..repo
        };
        assert_eq!(
            exact_path.release_url(),
            "http://deb.debian.org/debian/mirror/stable/InRelease"
        );
    }

    #[test]
    fn test_parse_sources_list_content() {
        let content = r"
# Main Debian repos
deb http://deb.debian.org/debian bookworm main
deb-src http://deb.debian.org/debian bookworm main

# Security updates
deb http://security.debian.org/debian-security bookworm-security main
";

        let repos =
            parse_sources_list_content(content, Path::new("/etc/apt/sources.list")).unwrap();
        assert_eq!(repos.len(), 3);

        assert_eq!(repos[0].repo_type, RepoType::Binary);
        assert_eq!(repos[1].repo_type, RepoType::Source);
        assert_eq!(repos[2].suite, "bookworm-security");
    }

    #[test]
    fn test_skip_invalid_lines() {
        let content = r"
not a valid line
deb http://example.com/repo stable main
random text here
";

        let repos = parse_sources_list_content(content, Path::new("/test")).unwrap();
        assert_eq!(repos.len(), 1);
    }

    #[test]
    fn test_sources_list_d_from_read_dir_allows_missing() {
        assert!(
            sources_list_d_from_read_dir(Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no dir",
            )))
            .expect("missing sources.list.d is not an error")
            .is_none()
        );
    }

    #[test]
    fn test_sources_list_d_from_read_dir_rejects_unreadable() {
        let error = sources_list_d_from_read_dir(Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "denied",
        )))
        .expect_err("unreadable sources.list.d must not look empty");
        assert!(
            error
                .to_string()
                .contains("Failed to read APT sources directory"),
            "got: {error}"
        );
    }

    #[test]
    fn test_require_parsed_apt_sources_allows_success() {
        let repos =
            require_parsed_apt_sources(Ok(Vec::new())).expect("successful parse must be kept");
        assert!(repos.is_empty());
    }

    #[test]
    fn test_require_parsed_apt_sources_rejects_error() {
        let error = require_parsed_apt_sources(Err(anyhow::anyhow!("corrupt")))
            .expect_err("corrupt APT sources must not look like fewer repos");
        assert!(
            error
                .to_string()
                .contains("Failed to parse APT sources file"),
            "got: {error}"
        );
    }

    #[test]
    fn test_sources_list_d_entry_allows_success() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("foo.list"), b"").unwrap();
        let entry = fs::read_dir(dir.path())
            .unwrap()
            .next()
            .expect("temp sources.list.d should contain one file");
        sources_list_d_entry(entry).expect("readable directory entry must be kept");
    }

    #[test]
    fn test_sources_list_d_entry_rejects_error() {
        let error = sources_list_d_entry(Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "denied",
        )))
        .expect_err("failed sources.list.d entry must not be skipped");
        assert!(
            error
                .to_string()
                .contains("Failed to read APT sources directory entry"),
            "got: {error}"
        );
        let cause = error
            .downcast_ref::<std::io::Error>()
            .expect("original I/O error must remain available");
        assert_eq!(cause.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(cause.to_string(), "denied");
    }
    #[test]
    fn commented_source_entries_are_preserved_as_disabled() {
        let repos = parse_sources_list_content(
            "# deb https://example.com/debian stable main\n# ordinary comment\n",
            Path::new("/t.list"),
        )
        .expect("parse sources");

        assert_eq!(repos.len(), 1);
        assert_eq!(repos[0].uri, "https://example.com/debian");
        assert!(!repos[0].enabled);
    }

    #[test]
    fn source_line_type_must_be_a_complete_word() {
        assert!(
            parse_source_line(
                "debsomething http://example.com stable main",
                Path::new("/t"),
                true
            )
            .is_none()
        );
        assert!(parse_source_line("deb", Path::new("/t"), true).is_none());
        let repo = parse_source_line("deb http://example.com stable main", Path::new("/t"), true)
            .expect("valid line");
        assert_eq!(repo.uri, "http://example.com");
    }

    #[test]
    fn unterminated_option_bracket_rejects_the_line() {
        // signed-by would be silently dropped otherwise
        assert!(
            parse_source_line(
                "deb [arch=amd64 signed-by=/key.gpg https://example.com stable main",
                Path::new("/t"),
                true,
            )
            .is_none(),
            "malformed bracket must reject the line, not drop its options"
        );
    }

    #[test]
    fn deb822_inline_signing_keys_remain_data_not_paths() {
        let content = "Types: deb\nURIs: http://example.com\nSuites: stable\nSigned-By:\n -----BEGIN PGP PUBLIC KEY BLOCK-----\n abcdef\n -----END PGP PUBLIC KEY BLOCK-----\n";

        let repos = parse_deb822_content(content, Path::new("/t.sources")).expect("parse");
        assert_eq!(repos.len(), 1);
        assert!(
            repos[0].signed_by.is_none(),
            "inline key material must not become a filesystem path"
        );
        assert_eq!(
            repos[0].options.get("signed-by").map(String::as_str),
            Some(
                "\n-----BEGIN PGP PUBLIC KEY BLOCK-----\nabcdef\n-----END PGP PUBLIC KEY BLOCK-----"
            )
        );
    }

    #[test]
    fn deb822_multiline_values_are_preserved() {
        let content = "Types: deb\nURIs: http://example.com\nSuites: stable\nComponents: main\nX-Notes: first\n second\n third\n";

        let repos = parse_deb822_content(content, Path::new("/t.sources")).expect("parse");
        assert_eq!(repos.len(), 1);
        assert_eq!(
            repos[0].options.get("x-notes").map(String::as_str),
            Some("first\nsecond\nthird")
        );
    }

    #[test]
    fn inline_comments_and_case_insensitive_deb822_enabled() {
        let list_repos = parse_sources_list_content(
            "deb http://deb.debian.org/debian bookworm main contrib # trailing comment\n",
            Path::new("/etc/apt/sources.list"),
        )
        .expect("parse sources.list");
        assert_eq!(list_repos.len(), 1);
        assert_eq!(list_repos[0].components, vec!["main", "contrib"]);

        let deb822 = "Types: deb\nURIs: http://example.com\nSuites: stable\nEnabled: No\n\nTypes: deb\nURIs: http://example.com\nSuites: testing\nEnabled: FALSE\n\nTypes: deb\nURIs: http://example.com\nSuites: unstable\nEnabled: Yes\n";
        let deb822_repos =
            parse_deb822_content(deb822, Path::new("/t.sources")).expect("parse deb822");
        assert_eq!(deb822_repos.len(), 3);
        assert!(!deb822_repos[0].enabled);
        assert!(!deb822_repos[1].enabled);
        assert!(deb822_repos[2].enabled);
    }

    #[test]
    fn deb822_rejects_duplicate_keys_in_same_stanza() {
        let dup_signed_by = "Types: deb\nURIs: https://example.com/debian\nSuites: stable\nSigned-By: /key1.gpg\nSigned-By: /key2.gpg\n";
        let err = parse_deb822_content(dup_signed_by, Path::new("/t.sources"))
            .expect_err("duplicate Signed-By in same stanza must fail");
        assert!(err.to_string().contains("Duplicate deb822 field"), "{err}");

        let dup_uris =
            "Types: deb\nURIs: https://a.example\nuris: https://b.example\nSuites: stable\n";
        assert!(parse_deb822_content(dup_uris, Path::new("/t.sources")).is_err());
    }

    #[test]
    fn deb822_caps_cartesian_expansion_per_file() {
        let uris = (0..32)
            .map(|i| format!("https://mirror{i}.example/debian"))
            .collect::<Vec<_>>()
            .join(" ");
        let suites = (0..17)
            .map(|i| format!("suite-{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        let content = format!("Types: deb deb-src\nURIs: {uris}\nSuites: {suites}\n");
        let err = parse_deb822_content(&content, Path::new("/huge.sources"))
            .expect_err("Cartesian product 2*32*17=1088 must exceed MAX_REPOS_PER_FILE");
        assert!(err.to_string().contains("exceeds maximum"), "{err}");
    }

    #[test]
    fn sources_file_reader_rejects_oversized_and_symlink_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("test.sources");
        fs::write(
            &path,
            "Types: deb\nURIs: https://example.com\nSuites: stable\n",
        )?;
        assert!(read_sources_file(&path, 16).is_err());
        assert!(read_sources_file(&path, 1024).is_ok());

        let link = dir.path().join("link.sources");
        std::os::unix::fs::symlink(&path, &link)?;
        assert!(read_sources_file(&link, 1024).is_err());
        Ok(())
    }

    #[test]
    fn malformed_suite_is_rejected_by_parsers_and_release_url() {
        for bad_suite in [
            "../etc",
            "bookworm?x=1",
            "bookworm#frag",
            "bookworm\x07",
            "bookworm\x1b[31m",
            "/abs",
        ] {
            let deb822 = format!("Types: deb\nURIs: https://example.com\nSuites: {bad_suite}\n");
            assert!(
                parse_deb822_content(&deb822, Path::new("/t.sources")).is_err(),
                "deb822 accepted bad suite {bad_suite:?}"
            );

            let list = format!("deb https://example.com {bad_suite} main\n");
            let repos =
                parse_sources_list_content(&list, Path::new("/t.list")).expect("list parse");
            if bad_suite.contains('#') {
                // In legacy sources.list, `#` begins an inline comment rather than
                // becoming part of `suite`, so the parsed suite never contains `#`.
                assert!(
                    repos.iter().all(|repo| !repo.suite.contains('#')),
                    "sources.list retained '#' in suite for {bad_suite:?}"
                );
            } else {
                assert!(
                    repos.is_empty(),
                    "sources.list accepted bad suite {bad_suite:?}"
                );
            }

            let direct = Repository {
                repo_type: RepoType::Binary,
                uri: "https://example.com/debian".to_owned(),
                suite: bad_suite.to_owned(),
                components: vec!["main".to_owned()],
                arch: None,
                signed_by: None,
                enabled: true,
                source_file: PathBuf::new(),
                options: HashMap::new(),
            };
            assert!(direct.checked_release_url().is_err());
            assert!(direct.release_url().is_empty());
        }
        let cr_suite = Repository {
            repo_type: RepoType::Binary,
            uri: "https://example.com/debian".to_owned(),
            suite: "bookworm\r".to_owned(),
            components: vec!["main".to_owned()],
            arch: None,
            signed_by: None,
            enabled: true,
            source_file: PathBuf::new(),
            options: HashMap::new(),
        };
        assert!(cr_suite.checked_release_url().is_err());
        assert!(cr_suite.release_url().is_empty());
    }
}

//! Regex-based detection of accidentally committed credentials.

use std::io::{self, Read};
use std::path::Path;
use std::sync::{LazyLock, OnceLock};

use regex::{Regex, RegexSet};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Types of secrets that can be detected
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretType {
    AwsAccessKey,
    AwsSecretKey,
    GithubToken,
    GitlabToken,
    SlackToken,
    SlackWebhook,
    PrivateKey,
    GenericApiKey,
    GenericPassword,
    JwtToken,
    GoogleApiKey,
    StripeKey,
    TwilioKey,
    SendgridKey,
    NpmToken,
    PypiToken,
    DockerHubToken,
    HerokuApiKey,
    DigitalOceanToken,
    GoogleOAuth,
    OpenAiKey,
    AnthropicKey,
}

impl std::fmt::Display for SecretType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AwsAccessKey => write!(f, "AWS Access Key"),
            Self::AwsSecretKey => write!(f, "AWS Secret Key"),
            Self::GithubToken => write!(f, "GitHub Token"),
            Self::GitlabToken => write!(f, "GitLab Token"),
            Self::SlackToken => write!(f, "Slack Token"),
            Self::SlackWebhook => write!(f, "Slack Webhook"),
            Self::PrivateKey => write!(f, "Private Key"),
            Self::GenericApiKey => write!(f, "API Key"),
            Self::GenericPassword => write!(f, "Password"),
            Self::JwtToken => write!(f, "JWT Token"),
            Self::GoogleApiKey => write!(f, "Google API Key"),
            Self::StripeKey => write!(f, "Stripe Key"),
            Self::TwilioKey => write!(f, "Twilio Key"),
            Self::SendgridKey => write!(f, "SendGrid Key"),
            Self::NpmToken => write!(f, "NPM Token"),
            Self::PypiToken => write!(f, "PyPI Token"),
            Self::DockerHubToken => write!(f, "Docker Hub Token"),
            Self::HerokuApiKey => write!(f, "Heroku API Key"),
            Self::DigitalOceanToken => write!(f, "DigitalOcean Token"),
            Self::GoogleOAuth => write!(f, "Google OAuth Credential"),
            Self::OpenAiKey => write!(f, "OpenAI API Key"),
            Self::AnthropicKey => write!(f, "Anthropic API Key"),
        }
    }
}

/// A detected secret finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretFinding {
    /// Category of credential detected.
    pub secret_type: SecretType,
    /// File the match came from (or the caller-provided source label).
    pub file_path: String,
    /// 1-based line number of the match.
    pub line_number: usize,
    /// Masked form safe for display and reports.
    pub redacted: String,
    /// Severity assigned by the pattern that matched.
    pub severity: SecretSeverity,
}

/// Severity of the secret finding
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretSeverity {
    Low = 0,
    Medium = 1,
    High = 2,
    Critical = 3,
}

impl std::fmt::Display for SecretSeverity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Low => write!(f, "LOW"),
            Self::Medium => write!(f, "MEDIUM"),
            Self::High => write!(f, "HIGH"),
            Self::Critical => write!(f, "CRITICAL"),
        }
    }
}

/// Pattern definition for secret detection
struct SecretPattern {
    secret_type: SecretType,
    raw: &'static str,
    compiled: OnceLock<Regex>,
    severity: SecretSeverity,
}

impl SecretPattern {
    const fn new(secret_type: SecretType, raw: &'static str, severity: SecretSeverity) -> Self {
        Self {
            secret_type,
            raw,
            compiled: OnceLock::new(),
            severity,
        }
    }

    fn regex(&self) -> &Regex {
        self.compiled.get_or_init(|| match Regex::new(self.raw) {
            Ok(regex) => regex,
            Err(error) => panic!("invalid built-in secret regex: {error}"),
        })
    }
}

/// Static list of all secret patterns. Individual `Regex` instances are compiled
/// lazily only when `PATTERN_SET` matches that index.
static PATTERNS: [SecretPattern; 22] = [
    SecretPattern::new(
        SecretType::AwsAccessKey,
        r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b",
        SecretSeverity::Critical,
    ),
    SecretPattern::new(
        SecretType::AwsSecretKey,
        r#"(?i)aws[_-]?secret[_-]?access[_-]?key['"]?\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})"#,
        SecretSeverity::Critical,
    ),
    SecretPattern::new(
        SecretType::GithubToken,
        r"(ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}|gho_[a-zA-Z0-9]{36}|ghu_[a-zA-Z0-9]{36}|ghs_[a-zA-Z0-9]{36}|ghr_[a-zA-Z0-9]{36})",
        SecretSeverity::Critical,
    ),
    SecretPattern::new(
        SecretType::GitlabToken,
        r"(glpat-[a-zA-Z0-9\-]{20,})",
        SecretSeverity::Critical,
    ),
    SecretPattern::new(
        SecretType::SlackToken,
        r"(xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*|xapp-[0-9]-[A-Z0-9]+-[0-9]+-[a-zA-Z0-9]+)",
        SecretSeverity::High,
    ),
    SecretPattern::new(
        SecretType::SlackWebhook,
        r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+",
        SecretSeverity::High,
    ),
    SecretPattern::new(
        SecretType::PrivateKey,
        r"-----BEGIN (?:(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----",
        SecretSeverity::Critical,
    ),
    SecretPattern::new(
        SecretType::JwtToken,
        r"\beyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\b",
        SecretSeverity::Medium,
    ),
    SecretPattern::new(
        SecretType::GoogleApiKey,
        r"AIza[0-9A-Za-z\-_]{35}",
        SecretSeverity::High,
    ),
    SecretPattern::new(
        SecretType::GoogleOAuth,
        r"(ya29\.[a-zA-Z0-9_\-]{25,}|GOCSPX-[a-zA-Z0-9_\-]{16,})",
        SecretSeverity::Critical,
    ),
    SecretPattern::new(
        SecretType::OpenAiKey,
        r"sk-(proj-[a-zA-Z0-9_\-]{20,}|[a-zA-Z0-9]{48})",
        SecretSeverity::Critical,
    ),
    SecretPattern::new(
        SecretType::AnthropicKey,
        r"sk-ant-(?:api[0-9]{2}-|admin[0-9]{2}-)?[a-zA-Z0-9_\-]{20,}",
        SecretSeverity::Critical,
    ),
    SecretPattern::new(
        SecretType::StripeKey,
        r"((?:sk|rk)_live_[0-9a-zA-Z]{24,}|whsec_[0-9a-zA-Z]{24,})",
        SecretSeverity::Critical,
    ),
    SecretPattern::new(
        SecretType::TwilioKey,
        r"\bSK[0-9a-fA-F]{32}\b",
        SecretSeverity::High,
    ),
    SecretPattern::new(
        SecretType::SendgridKey,
        r"SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}",
        SecretSeverity::High,
    ),
    SecretPattern::new(
        SecretType::NpmToken,
        r"npm_[a-zA-Z0-9]{36}",
        SecretSeverity::Critical,
    ),
    SecretPattern::new(
        SecretType::PypiToken,
        r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{50,}",
        SecretSeverity::Critical,
    ),
    SecretPattern::new(
        SecretType::DockerHubToken,
        r"dckr_pat_[a-zA-Z0-9_-]{27}",
        SecretSeverity::Critical,
    ),
    SecretPattern::new(
        SecretType::HerokuApiKey,
        r#"(?i)heroku[_-]?api[_-]?key['"]?\s*[:=]\s*['"]?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"#,
        SecretSeverity::High,
    ),
    SecretPattern::new(
        SecretType::DigitalOceanToken,
        r"dop_v1_[a-f0-9]{64}",
        SecretSeverity::Critical,
    ),
    SecretPattern::new(
        SecretType::GenericApiKey,
        r#"(?i)api[_-]?key['"]?\s*[:=]\s*['"]?([a-zA-Z0-9_-]{20,})"#,
        SecretSeverity::Medium,
    ),
    SecretPattern::new(
        SecretType::GenericPassword,
        r#"(?i)(password|passwd|pwd)['"]?\s*[:=]\s*['"]?([^\s'"]{8,})"#,
        SecretSeverity::Medium,
    ),
];

const BINARY_KEYSTORE_EXTENSIONS: &[&str] = &[".p12", ".pfx", ".keystore"];

const SKIP_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    "target",
    "vendor",
    "__pycache__",
    ".venv",
    "venv",
];

const SCANNABLE_EXTENSIONS: &[&str] = &[
    "rs",
    "py",
    "js",
    "ts",
    "jsx",
    "tsx",
    "go",
    "rb",
    "java",
    "kt",
    "c",
    "cpp",
    "h",
    "hpp",
    "cs",
    "php",
    "sh",
    "bash",
    "zsh",
    "yaml",
    "yml",
    "json",
    "toml",
    "ini",
    "cfg",
    "conf",
    "config",
    "env",
    "properties",
    "xml",
    "md",
    "txt",
];

const SENSITIVE_FILES: &[&str] = &[
    ".env",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "credentials",
    "secrets",
    "config",
];

const KEY_MATERIAL: &[&str] = &[
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".keystore",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
];

static PATTERN_SET: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSet::new(PATTERNS.iter().map(|p| p.raw)).expect("built-in secret patterns are valid")
});

/// Failures reading files or directories while scanning for secrets.
#[derive(Debug, Error)]
pub enum SecretError {
    #[error("Failed to read '{path}'")]
    Read {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("Refusing to scan '{path}' because it is not a regular file")]
    UnsupportedFileType { path: String },
    #[error("File '{path}' exceeds the maximum secret-scan size of {max} bytes ({size} bytes)")]
    FileTooLarge { path: String, size: u64, max: u64 },
    #[error("Directory nesting exceeds the maximum scan depth of {max} at '{path}'")]
    DepthExceeded { path: String, max: usize },
}

/// Secret scanner for detecting leaked credentials
pub struct SecretScanner;

impl SecretScanner {
    const MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;

    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Scan a file for secrets
    pub fn scan_file<P: AsRef<Path>>(&self, path: P) -> Result<Vec<SecretFinding>, SecretError> {
        let path = path.as_ref();
        let path_str = path.display().to_string();
        let metadata = std::fs::symlink_metadata(path).map_err(|source| SecretError::Read {
            path: path_str.clone(),
            source,
        })?;
        if !metadata.file_type().is_file() {
            return Err(SecretError::UnsupportedFileType { path: path_str });
        }
        if metadata.len() > Self::MAX_FILE_BYTES {
            return Err(SecretError::FileTooLarge {
                path: path_str,
                size: metadata.len(),
                max: Self::MAX_FILE_BYTES,
            });
        }

        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
        }
        let file = options.open(path).map_err(|source| SecretError::Read {
            path: path_str.clone(),
            source,
        })?;
        if !file
            .metadata()
            .map_err(|source| SecretError::Read {
                path: path_str.clone(),
                source,
            })?
            .file_type()
            .is_file()
        {
            return Err(SecretError::UnsupportedFileType { path: path_str });
        }
        // Binary keystore containers (.p12/.pfx/.keystore) are non-UTF-8 by
        // definition; flag them directly as private-key material instead of
        // aborting the directory scan with an InvalidData UTF-8 error.
        let lower_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if BINARY_KEYSTORE_EXTENSIONS
            .iter()
            .any(|ext| lower_name.ends_with(ext))
        {
            return Ok(vec![SecretFinding {
                secret_type: SecretType::PrivateKey,
                file_path: path_str,
                line_number: 1,
                redacted: "[BINARY KEYSTORE]".to_string(),
                severity: SecretSeverity::Critical,
            }]);
        }
        let mut content = String::new();
        let bytes_read = file
            .take(Self::MAX_FILE_BYTES + 1)
            .read_to_string(&mut content)
            .map_err(|source| SecretError::Read {
                path: path_str.clone(),
                source,
            })?;
        if bytes_read as u64 > Self::MAX_FILE_BYTES {
            return Err(SecretError::FileTooLarge {
                path: path_str,
                size: bytes_read as u64,
                max: Self::MAX_FILE_BYTES,
            });
        }

        Ok(self.scan_content(&content, &path_str))
    }

    /// Scan content for secrets
    #[must_use]
    pub fn scan_content(&self, content: &str, source: &str) -> Vec<SecretFinding> {
        let mut findings = Vec::new();

        for (line_num, line) in content.lines().enumerate() {
            for pattern_idx in PATTERN_SET.matches(line) {
                let pattern = &PATTERNS[pattern_idx];
                for captures in pattern.regex().captures_iter(line) {
                    let matched = captures.get(0).map_or("", |m| m.as_str());

                    // Skip only when the captured secret value itself is an
                    // obvious placeholder; never drop findings merely because
                    // the value contains a placeholder-like substring.
                    let secret_value = captures
                        .get(captures.len() - 1)
                        .map_or(matched, |m| m.as_str());
                    if Self::is_placeholder(secret_value) {
                        continue;
                    }

                    findings.push(SecretFinding {
                        secret_type: pattern.secret_type.clone(),
                        file_path: source.to_string(),
                        line_number: line_num + 1,
                        redacted: if pattern.secret_type == SecretType::GenericPassword {
                            // Never leak prefix or trailing plaintext characters of a password.
                            "********".to_string()
                        } else {
                            Self::redact(matched)
                        },
                        severity: pattern.severity,
                    });
                }
            }
        }

        findings
    }

    /// Scan a directory recursively for secrets
    ///
    /// Symlinked directories are never followed (a cyclic symlink would
    /// otherwise recurse forever), and nesting deeper than
    /// [`MAX_SCAN_DEPTH`] fails closed rather than silently skipping files.
    pub fn scan_directory<P: AsRef<Path>>(
        &self,
        path: P,
    ) -> Result<Vec<SecretFinding>, SecretError> {
        // The root has no parent DirEntry to apply the traversal's symlink check.
        let path = path.as_ref().components().as_path();
        let metadata = std::fs::symlink_metadata(path).map_err(|source| SecretError::Read {
            path: path.display().to_string(),
            source,
        })?;
        if metadata.is_symlink() {
            return Err(SecretError::Read {
                path: path.display().to_string(),
                source: io::Error::new(io::ErrorKind::InvalidInput, "symlinked scan root"),
            });
        }
        let mut findings = Vec::new();
        self.scan_directory_recursive(path, &mut findings, 0)?;

        Ok(findings)
    }

    /// Maximum directory nesting followed during a scan. Deep enough for
    /// real source trees (after `node_modules`/`target` pruning) while
    /// bounding attacker-controlled recursion work.
    const MAX_SCAN_DEPTH: usize = 64;

    fn scan_directory_recursive(
        &self,
        path: &Path,
        findings: &mut Vec<SecretFinding>,
        depth: usize,
    ) -> Result<(), SecretError> {
        if depth > Self::MAX_SCAN_DEPTH {
            return Err(SecretError::DepthExceeded {
                path: path.display().to_string(),
                max: Self::MAX_SCAN_DEPTH,
            });
        }
        let path_str = path.display().to_string();
        for entry in std::fs::read_dir(path).map_err(|source| SecretError::Read {
            path: path_str.clone(),
            source,
        })? {
            let entry = entry.map_err(|source| SecretError::Read {
                path: path_str.clone(),
                source,
            })?;
            let entry_path = entry.path();
            // DirEntry::file_type does not traverse symlinks, so symlinked
            // directories and files are skipped outright instead of being
            // descended into via the cycle-prone `Path::is_dir`.
            let file_type = entry.file_type().map_err(|source| SecretError::Read {
                path: path_str.clone(),
                source,
            })?;
            if file_type.is_symlink() {
                continue;
            }

            // Skip common non-text directories
            if file_type.is_dir() {
                let dir_name = entry_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("");

                if SKIP_DIRS.contains(&dir_name) {
                    continue;
                }

                self.scan_directory_recursive(&entry_path, findings, depth + 1)?;
            } else if file_type.is_file() && Self::is_scannable_file(&entry_path) {
                findings.extend(self.scan_file(&entry_path)?);
            }
        }

        Ok(())
    }

    /// Check if a file should be scanned
    fn is_scannable_file(path: &Path) -> bool {
        let extension = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        let file_name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();

        SCANNABLE_EXTENSIONS
            .iter()
            .any(|ext| extension.eq_ignore_ascii_case(ext))
            || SENSITIVE_FILES.contains(&file_name.as_str())
            || file_name.starts_with(".env.")
            || KEY_MATERIAL.iter().any(|f| file_name.ends_with(f))
    }

    /// Check if the captured secret value looks like a placeholder.
    ///
    /// Placeholder detection must be conservative: generic words such as
    /// `test` or `123` appear inside real credentials all the time, so they
    /// are only skipped when they equal the whole value. A password can
    /// contain template punctuation (e.g. `<x>REAL<y>`), so require a single
    /// balanced wrapper with no embedded delimiters.
    fn is_placeholder(value: &str) -> bool {
        let is_single_wrapped = value
            .strip_prefix('<')
            .and_then(|inner| inner.strip_suffix('>'))
            .is_some_and(|inner| !inner.is_empty() && !inner.contains(['<', '>']))
            || value
                .strip_prefix("${")
                .and_then(|inner| inner.strip_suffix('}'))
                .is_some_and(|inner| !inner.is_empty() && !inner.contains(['{', '}']))
            || value
                .strip_prefix("{{")
                .and_then(|inner| inner.strip_suffix("}}"))
                .is_some_and(|inner| !inner.is_empty() && !inner.contains(['{', '}']));
        if is_single_wrapped {
            return true;
        }

        let normalized = value.trim().to_lowercase();
        const PLACEHOLDER_VALUES: [&str; 12] = [
            "example",
            "sample",
            "test",
            "demo",
            "placeholder",
            "xxx",
            "yyy",
            "zzz",
            "abc",
            "123",
            "fake",
            "dummy",
        ];
        if PLACEHOLDER_VALUES.contains(&normalized.as_str()) {
            return true;
        }

        normalized.starts_with("your_")
            || normalized.starts_with("my_")
            || normalized.starts_with("example_")
            || normalized.starts_with("sample_")
            || normalized.starts_with("placeholder_")
    }

    /// Redact a secret for safe display
    ///
    /// Slices on `char` boundaries only: matched secrets may contain
    /// arbitrary non-whitespace UTF-8 (e.g. via the generic password
    /// pattern), and byte-index slicing would panic on multi-byte chars.
    fn redact(text: &str) -> String {
        let visible_chars = 4;
        let total_chars = text.chars().count();
        if total_chars <= visible_chars * 2 {
            return "*".repeat(total_chars);
        }

        let prefix: String = text.chars().take(visible_chars).collect();
        let suffix: String = text
            .chars()
            .skip(total_chars.saturating_sub(visible_chars))
            .collect();
        let hidden_chars = total_chars.saturating_sub(visible_chars * 2);

        format!(
            "{}{}...{}",
            prefix,
            "*".repeat(hidden_chars.min(10)),
            suffix
        )
    }
}

impl Default for SecretScanner {
    fn default() -> Self {
        Self::new()
    }
}

/// Scan result summary
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretScanResult {
    pub total_findings: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub findings: Vec<SecretFinding>,
}

impl SecretScanResult {
    /// Summarize findings by severity. `#[must_use]`: dropping the summary
    /// defeats the critical/high counts callers rely on.
    #[must_use]
    pub fn from_findings(findings: Vec<SecretFinding>) -> Self {
        let [low_count, medium_count, high_count, critical_count] =
            findings.iter().fold([0; 4], |mut counts, finding| {
                counts[finding.severity as usize] += 1;
                counts
            });

        Self {
            total_findings: findings.len(),
            critical_count,
            high_count,
            medium_count,
            low_count,
            findings,
        }
    }

    #[must_use]
    pub fn has_critical(&self) -> bool {
        self.critical_count > 0
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used)] // Idiomatic in tests: panics on failure with clear error context
mod tests {
    use super::*;

    #[test]
    fn test_private_key_detection() {
        let scanner = SecretScanner::new();
        let content = "-----BEGIN RSA PRIVATE KEY-----\nMIIE...";
        let findings = scanner.scan_content(content, "key.pem");

        assert!(!findings.is_empty(), "Should detect private key");
        assert!(
            findings
                .iter()
                .any(|f| matches!(f.secret_type, SecretType::PrivateKey))
        );
    }

    #[test]
    fn encrypted_pkcs8_armor_is_detected_and_redacted() {
        let scanner = SecretScanner::new();
        // Inert marker fixture: no private key or passphrase.
        let content = "fixture\n-----BEGIN ENCRYPTED PRIVATE KEY-----\ninert\n-----END ENCRYPTED PRIVATE KEY-----";
        let findings = scanner.scan_content(content, "encrypted.pem");

        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.secret_type, SecretType::PrivateKey);
        assert_eq!(finding.severity, SecretSeverity::Critical);
        assert_eq!(finding.file_path, "encrypted.pem");
        assert_eq!(finding.line_number, 2);
        assert_eq!(finding.redacted, "----**********...----");
    }

    #[test]
    fn existing_private_key_armor_remains_detected() {
        let scanner = SecretScanner::new();
        for label in [
            "PRIVATE KEY",
            "RSA PRIVATE KEY",
            "EC PRIVATE KEY",
            "DSA PRIVATE KEY",
            "OPENSSH PRIVATE KEY",
        ] {
            let content = format!("-----BEGIN {label}-----\ninert\n-----END {label}-----");
            let findings = scanner.scan_content(&content, "key.pem");
            assert_eq!(findings.len(), 1, "{label}");
            assert_eq!(findings[0].secret_type, SecretType::PrivateKey, "{label}");
        }
    }

    #[test]
    fn unrelated_armor_is_not_a_private_key() {
        let scanner = SecretScanner::new();
        for label in ["PUBLIC KEY", "CERTIFICATE", "ENCRYPTED PUBLIC KEY"] {
            let content = format!("-----BEGIN {label}-----\ninert\n-----END {label}-----");
            assert!(
                scanner.scan_content(&content, "fixture.pem").is_empty(),
                "{label}"
            );
        }
    }

    #[test]
    fn pgp_private_key_block_and_registry_tokens_are_critical() {
        let scanner = SecretScanner::new();
        let pgp =
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\ninert\n-----END PGP PRIVATE KEY BLOCK-----";
        let findings = scanner.scan_content(pgp, "key.asc");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].secret_type, SecretType::PrivateKey);
        assert_eq!(findings[0].severity, SecretSeverity::Critical);

        let npm_token = format!("{}{}", "npm_", "0123456789abcdefghijklmnopqrstuvwxyz");
        let pypi_token = format!(
            "{}{}",
            "pypi-AgEIcHlwaS5vcmc",
            "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
        );
        let docker_token = format!("{}{}", "dckr_pat_", "0123456789abcdefghijklmnopq");
        let do_token = format!(
            "{}{}",
            "dop_v1_", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
        let token_cases = [
            (npm_token.as_str(), SecretType::NpmToken),
            (pypi_token.as_str(), SecretType::PypiToken),
            (docker_token.as_str(), SecretType::DockerHubToken),
            (do_token.as_str(), SecretType::DigitalOceanToken),
        ];
        for (token, expected_type) in token_cases {
            let findings = scanner.scan_content(token, ".env");
            assert!(
                findings
                    .iter()
                    .any(|f| f.secret_type == expected_type
                        && f.severity == SecretSeverity::Critical),
                "expected Critical {expected_type:?} for {token}"
            );
        }
    }

    #[test]
    fn test_google_oauth_and_openai_detection() {
        let scanner = SecretScanner::new();
        let oauth =
            "token = \"ya29.a0AfH6SMBx_prefix_and_64_chars_of_token_body_0123456789abcdef\"";
        assert!(
            scanner
                .scan_content(oauth, "token.json")
                .iter()
                .any(|f| matches!(f.secret_type, SecretType::GoogleOAuth)),
            "Should detect Google OAuth access token"
        );
        let client_secret = "secret = \"GOCSPX-abcdefghijklmnop1234567890AB\"";
        assert!(
            scanner
                .scan_content(client_secret, "client.json")
                .iter()
                .any(|f| matches!(f.secret_type, SecretType::GoogleOAuth)),
            "Should detect Google OAuth client secret"
        );
        let openai = "key = \"sk-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKL\"";
        assert!(
            scanner
                .scan_content(openai, ".env")
                .iter()
                .any(|f| matches!(f.secret_type, SecretType::OpenAiKey)),
            "Should detect OpenAI API key"
        );
    }

    #[test]
    fn password_label_does_not_count_toward_redaction_length() {
        let findings = SecretScanner::new().scan_content("password='паролями'", "config.py");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].redacted, "********");
    }

    #[test]
    fn placeholder_prefixes_are_independently_ignored() {
        let scanner = SecretScanner::new();
        assert_eq!(
            scanner
                .scan_content("apikey = 'abcd1234test567890efgh'", "config.py")
                .len(),
            1
        );
        for prefix in ["your_", "my_", "example_", "sample_", "placeholder_"] {
            let content = format!("api_key = '{prefix}api_key_here_0000'");
            assert!(
                scanner.scan_content(&content, "config.py").is_empty(),
                "{prefix}"
            );
        }
    }

    #[test]
    fn scan_directory_selects_source_sensitive_and_key_files() {
        let temp = tempfile::TempDir::new().unwrap();
        let marker = concat!("-----BEGIN ", "RSA PRIVATE KEY-----\n");
        let selected = [
            "module.rs",
            ".npmrc",
            "id_ed25519",
            "KEY.PEM",
            ".ENV",
            "app.YML",
        ];
        for name in selected.into_iter().chain(["image.png"]) {
            std::fs::write(temp.path().join(name), marker).unwrap();
        }
        let findings = SecretScanner::new().scan_directory(temp.path()).unwrap();
        assert_eq!(findings.len(), selected.len());
        for name in selected {
            assert!(
                findings.iter().any(|finding| {
                    finding.file_path == temp.path().join(name).display().to_string()
                        && finding.secret_type == SecretType::PrivateKey
                }),
                "{name}"
            );
        }
    }

    #[test]
    fn scan_directory_includes_files_at_the_depth_limit() {
        let temp = tempfile::TempDir::new().unwrap();
        let mut path = temp.path().to_path_buf();
        for _ in 0..64 {
            path = path.join("d");
        }
        std::fs::create_dir_all(&path).unwrap();
        let file = path.join("tail.pem");
        std::fs::write(&file, concat!("-----BEGIN ", "RSA PRIVATE KEY-----\n")).unwrap();
        let findings = SecretScanner::new().scan_directory(temp.path()).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].file_path, file.display().to_string());
    }

    #[test]
    fn test_redaction() {
        let secret = "secret_token_1234567890abcdef";
        let redacted = SecretScanner::redact(secret);

        assert!(
            !redacted.contains(secret),
            "must not expose the full secret"
        );
        assert_eq!(redacted, "secr**********...cdef");
    }

    #[test]
    fn redaction_never_exposes_short_multibyte_secrets() {
        let secret = "паролями";
        let redacted = SecretScanner::redact(secret);

        assert_eq!(redacted, "********");
        assert!(!secret.chars().any(|character| redacted.contains(character)));

        let long_secret = "пароль12345678";
        let longer = SecretScanner::redact(long_secret);
        assert!(
            !longer.contains(long_secret),
            "must not expose the full secret"
        );
        assert_eq!(longer, "паро******...5678");
    }

    #[cfg(unix)]
    #[test]
    fn scan_file_rejects_symlinks_before_reading() {
        let temp = tempfile::TempDir::new().expect("temp directory");
        let target = temp.path().join("secret.env");
        let link = temp.path().join("link.env");
        std::fs::write(&target, "API_KEY=real-secret-value").expect("write target");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");

        let error = SecretScanner::new()
            .scan_file(&link)
            .expect_err("symlink must not be scanned");
        assert!(matches!(error, SecretError::UnsupportedFileType { .. }));
    }

    #[test]
    fn scan_file_accepts_exact_bounded_read_limit_and_scans_the_tail() {
        use std::io::{Seek, SeekFrom, Write};

        let mut temp = tempfile::NamedTempFile::new().expect("temporary scan file");
        let marker = b"\n-----BEGIN RSA PRIVATE KEY-----\n";
        temp.as_file()
            .set_len(10_485_760_u64)
            .expect("exact supported file size");
        let offset = 10_485_760_u64
            .checked_sub(u64::try_from(marker.len()).expect("marker length fits u64"))
            .expect("marker fits inside the supported limit");
        temp.seek(SeekFrom::Start(offset))
            .expect("seek to final secret marker");
        temp.write_all(marker).expect("write final secret marker");
        assert_eq!(
            temp.as_file().metadata().expect("fixture metadata").len(),
            10_485_760_u64
        );

        let findings = SecretScanner::new()
            .scan_file(temp.path())
            .expect("a file exactly at the supported limit must be scanned");
        assert_eq!(findings.len(), 1);
        assert!(matches!(findings[0].secret_type, SecretType::PrivateKey));
        assert_eq!(findings[0].line_number, 2);
        assert_eq!(findings[0].secret_type.to_string(), "Private Key");
        assert_eq!(findings[0].severity.to_string(), "CRITICAL");
    }

    #[test]
    fn scan_file_rejects_files_over_the_bounded_read_limit() {
        let temp = tempfile::NamedTempFile::new().unwrap();
        temp.as_file().set_len(10_485_760_u64 + 1).unwrap();

        let error = SecretScanner::new()
            .scan_file(temp.path())
            .expect_err("oversized files must not be buffered");

        assert!(matches!(error, SecretError::FileTooLarge { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn scan_directory_rejects_symlinked_root() {
        let temp = tempfile::TempDir::new().unwrap();
        let link = temp.path().join("link");
        std::os::unix::fs::symlink(temp.path(), &link).unwrap();
        assert!(matches!(
            SecretScanner::new().scan_directory(link),
            Err(SecretError::Read { source, .. }) if source.kind() == io::ErrorKind::InvalidInput
        ));
    }

    #[cfg(unix)]
    #[test]
    fn scan_directory_survives_symlink_cycles() {
        // Regression: `entry_path.is_dir()` follows symlinks, so a cyclic
        // symlink (`sub/loop -> root`) recursed forever and crashed the
        // scanner with a stack overflow.
        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().join("root");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::os::unix::fs::symlink(&root, root.join("sub").join("loop")).unwrap();
        std::fs::write(
            root.join("secrets.txt"),
            "-----BEGIN RSA PRIVATE KEY-----\nMIIE...",
        )
        .unwrap();

        let findings = SecretScanner::new().scan_directory(temp.path()).unwrap();
        assert!(
            findings
                .iter()
                .any(|f| matches!(f.secret_type, SecretType::PrivateKey)),
            "real file inside the cycle must still be scanned"
        );
    }

    #[test]
    fn scan_directory_fails_closed_beyond_max_depth() {
        let temp = tempfile::TempDir::new().unwrap();
        let mut deep = temp.path().to_path_buf();
        for level in 0..SecretScanner::MAX_SCAN_DEPTH + 2 {
            deep = deep.join(format!("level-{level}"));
        }
        std::fs::create_dir_all(&deep).unwrap();

        let error = SecretScanner::new()
            .scan_directory(temp.path())
            .expect_err("nesting beyond the scan-depth bound must fail closed");
        assert!(
            matches!(
                error,
                SecretError::DepthExceeded {
                    max: SecretScanner::MAX_SCAN_DEPTH,
                    ..
                }
            ),
            "got: {error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn scan_directory_skips_symlinked_files_without_error() {
        let temp = tempfile::TempDir::new().unwrap();
        let real = temp.path().join("real.env");
        std::fs::write(&real, "password = super-secret-value-123").unwrap();
        std::os::unix::fs::symlink(&real, temp.path().join("link.env")).unwrap();

        let findings = SecretScanner::new().scan_directory(temp.path()).unwrap();
        assert_eq!(
            findings.len(),
            1,
            "symlink duplicates must not be scanned twice"
        );
        assert_eq!(findings[0].file_path, real.display().to_string());
    }

    #[test]
    fn real_api_key_containing_placeholder_substrings_is_still_reported() {
        // Regression: substring placeholder filtering dropped genuine keys
        // that merely contained words like `test` or `123`.
        let scanner = SecretScanner::new();
        let content = "apikey = 'abcd1234test567890efgh'";
        let findings = scanner.scan_content(content, "config.ini");

        assert!(
            !findings.is_empty(),
            "a real key containing the word 'test' must still be reported"
        );
    }

    #[test]
    fn password_placeholders_are_distinct_from_embedded_punctuation() {
        let scanner = SecretScanner::new();
        for value in ["placeholder", "<PASSWORD>", "${PASSWORD}", "{{PASSWORD}}"] {
            let content = format!(
                "password = '{value}'\npassword = 'Q7!w{value}9e'\npassword = '{value}Q7!w9e'"
            );
            let findings = scanner.scan_content(&content, "config.py");
            assert_eq!(findings.len(), 2, "{value}");
            assert_eq!(findings[0].line_number, 2, "{value}");
            assert_eq!(findings[1].line_number, 3, "{value}");
        }
    }

    #[test]
    fn test_scan_result_from_findings() {
        let findings = vec![SecretFinding {
            secret_type: SecretType::PrivateKey,
            file_path: "test.pem".to_string(),
            line_number: 1,
            redacted: "****".to_string(),
            severity: SecretSeverity::Critical,
        }];

        let result = SecretScanResult::from_findings(findings);
        assert_eq!(result.total_findings, 1);
        assert_eq!(result.critical_count, 1);
        assert!(result.has_critical());
    }

    #[test]
    fn scan_directory_fails_closed_on_unreadable_file() {
        let temp = tempfile::TempDir::new().unwrap();
        std::fs::write(temp.path().join("secrets.env"), [0xff, 0xfe, 0xfd]).unwrap();
        let error = SecretScanner::new()
            .scan_directory(temp.path())
            .expect_err("invalid UTF-8 in a scannable file must fail closed");
        assert!(matches!(error, SecretError::Read { .. }), "got: {error}");
    }

    #[test]
    fn scan_directory_fails_closed_when_path_is_missing() {
        let temp = tempfile::TempDir::new().unwrap();
        let missing = temp.path().join("does-not-exist");
        let error = SecretScanner::new()
            .scan_directory(&missing)
            .expect_err("a missing scan root must fail closed");
        assert!(matches!(error, SecretError::Read { .. }), "got: {error}");
    }

    #[test]
    fn scan_file_finds_private_key() {
        let temp = tempfile::TempDir::new().unwrap();
        let path = temp.path().join("key.pem");
        std::fs::write(&path, "-----BEGIN RSA PRIVATE KEY-----\nMIIE...").unwrap();
        let findings = SecretScanner::new().scan_file(&path).unwrap();
        assert!(
            findings
                .iter()
                .any(|f| matches!(f.secret_type, SecretType::PrivateKey))
        );
    }

    #[test]
    fn scan_content_finds_multiple_same_type_secrets_on_one_line() {
        let line = "k1=AKIA1234567890ABCDEF k2=AKIAFEDCBA0987654321";
        let findings = SecretScanner::new().scan_content(line, "minified.env");
        let aws_count = findings
            .iter()
            .filter(|f| matches!(f.secret_type, SecretType::AwsAccessKey))
            .count();
        assert_eq!(aws_count, 2, "both AWS keys on one line must be detected");
    }

    #[test]
    fn modern_token_prefixes_and_wrapper_bypass_are_detected() {
        let scanner = SecretScanner::new();
        let slack_app = format!(
            "slack_app = '{}{}'",
            "xapp-1-", "A0123456789-1234567890123-abcdef0123456789abcdef0123456789"
        );
        let anthropic = format!(
            "anthropic = '{}{}'",
            "sk-ant-api03-", "abcdefghijklmnopqrstuvwxyz0123456789"
        );
        let stripe_wh = format!("stripe_wh = '{}{}'", "whsec_", "0123456789abcdefghijklmnop");
        let stripe_long = format!(
            "stripe_long = '{}{}'",
            "sk_live_", "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
        );
        let cases = [
            ("aws_sts = 'ASIA0123456789ABCDEF'", SecretType::AwsAccessKey),
            (slack_app.as_str(), SecretType::SlackToken),
            (anthropic.as_str(), SecretType::AnthropicKey),
            (stripe_wh.as_str(), SecretType::StripeKey),
            (stripe_long.as_str(), SecretType::StripeKey),
            (
                "password = '<x>REAL_SECRET<y>'",
                SecretType::GenericPassword,
            ),
            (
                "password = '${a}REAL_SECRET${b}'",
                SecretType::GenericPassword,
            ),
            (
                "password = '{{a}}REAL_SECRET{{b}}'",
                SecretType::GenericPassword,
            ),
        ];
        for (line, expected) in cases {
            let findings = scanner.scan_content(line, ".env");
            assert!(
                findings.iter().any(|f| f.secret_type == expected),
                "expected {expected:?} for {line}"
            );
        }
        assert_eq!(SecretType::AnthropicKey.to_string(), "Anthropic API Key");
    }

    #[test]
    fn binary_keystore_containers_are_flagged_without_utf8_failure() {
        let temp = tempfile::TempDir::new().unwrap();
        let binary_payload = [0x30_u8, 0x82, 0xff, 0xfe, 0x00, 0x01];
        for name in ["cert.p12", "bundle.pfx", "signing.keystore"] {
            std::fs::write(temp.path().join(name), binary_payload).unwrap();
        }
        let findings = SecretScanner::new().scan_directory(temp.path()).unwrap();
        assert_eq!(findings.len(), 3);
        for finding in findings {
            assert_eq!(finding.secret_type, SecretType::PrivateKey);
            assert_eq!(finding.severity, SecretSeverity::Critical);
            assert_eq!(finding.redacted, "[BINARY KEYSTORE]");
            assert_eq!(finding.line_number, 1);
        }
    }

    #[test]
    fn scan_directory_skips_binary_artifacts_containing_sensitive_substrings() {
        let temp = tempfile::TempDir::new().unwrap();
        let binary_payload = [0x00_u8, 0x61, 0x73, 0x6d, 0xff, 0xfe];
        for name in [
            "config.wasm",
            "config.pyc",
            "config.png",
            "credentials.db",
            "secrets.sqlite",
        ] {
            std::fs::write(temp.path().join(name), binary_payload).unwrap();
        }
        let marker = concat!("-----BEGIN ", "RSA PRIVATE KEY-----\n");
        for name in ["credentials", "secrets", "config", ".env.local"] {
            std::fs::write(temp.path().join(name), marker).unwrap();
        }
        let findings = SecretScanner::new().scan_directory(temp.path()).unwrap();
        assert_eq!(findings.len(), 4);
    }

    #[test]
    fn jwt_twilio_and_aws_access_key_require_boundaries_and_minimum_lengths() {
        let scanner = SecretScanner::new();
        let hex32 = "0123456789abcdef".repeat(2);
        let benign_samples = [
            "eyJ.eyJ.".to_string(),
            "eyJshort.eyJshort.sig".to_string(),
            format!("MA{}{hex32}", "SK"),
            format!("TA{}{hex32}", "SK"),
            format!("EURA{}0123456789ABCDEF", "SIA"),
            format!("{}IA0123456789ABCDEFGH", "AK"),
        ];
        // False positives that must not match
        for benign in &benign_samples {
            assert!(
                scanner.scan_content(benign, "fixture.txt").is_empty(),
                "unexpected match for {benign}"
            );
        }
        // Valid tokens that must match
        let valid_jwt = [
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        ]
        .join(".");
        assert!(
            scanner
                .scan_content(&valid_jwt, ".env")
                .iter()
                .any(|f| f.secret_type == SecretType::JwtToken)
        );
        let valid_twilio = format!("TWILIO_KEY={}{hex32}", "SK");
        assert!(
            scanner
                .scan_content(&valid_twilio, ".env")
                .iter()
                .any(|f| f.secret_type == SecretType::TwilioKey)
        );
    }
}

//! Parser for /etc/pacman.conf to extract repository configuration

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

bitflags::bitflags! {
    /// Operations for which a configured repository may supply package data.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub struct RepoUsage: u8 {
        /// Refresh this repository during database synchronization.
        const SYNC = 1;
        /// Include this repository in package searches.
        const SEARCH = 2;
        /// Use this repository for implicit package installation.
        const INSTALL = 4;
        /// Use this repository for system upgrades.
        const UPGRADE = 8;
        /// Enable every repository operation.
        const ALL = Self::SYNC.bits() | Self::SEARCH.bits() | Self::INSTALL.bits() | Self::UPGRADE.bits();
    }
}

impl Default for RepoUsage {
    fn default() -> Self {
        Self::ALL
    }
}

impl std::str::FromStr for RepoUsage {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let mut usage = Self::empty();
        for token in value.split_whitespace() {
            usage |= match token {
                "Sync" => Self::SYNC,
                "Search" => Self::SEARCH,
                "Install" => Self::INSTALL,
                "Upgrade" => Self::UPGRADE,
                "All" => Self::ALL,
                _ => anyhow::bail!("Invalid repository Usage token: {token}"),
            };
        }
        anyhow::ensure!(!usage.is_empty(), "Repository Usage cannot be empty");
        Ok(usage)
    }
}

#[cfg(feature = "arch")]
impl RepoUsage {
    pub(crate) fn to_alpm(self) -> alpm::Usage {
        let mut usage = alpm::Usage::empty();
        for (configured, native) in [
            (Self::SYNC, alpm::Usage::SYNC),
            (Self::SEARCH, alpm::Usage::SEARCH),
            (Self::INSTALL, alpm::Usage::INSTALL),
            (Self::UPGRADE, alpm::Usage::UPGRADE),
        ] {
            if self.contains(configured) {
                usage |= native;
            }
        }
        usage
    }
}

#[derive(Debug, Clone, Default)]
pub struct RepoConfig {
    pub usage: RepoUsage,
    pub name: String,
    pub servers: Vec<String>,
    pub sig_level: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct PacmanConfig {
    pub root_dir: Option<String>,
    pub db_path: Option<String>,
    pub cache_dirs: Vec<String>,
    pub log_file: Option<String>,
    pub gpg_dir: Option<String>,
    pub download_user: Option<String>,
    pub hook_dirs: Vec<String>,
    pub hold_pkg: Vec<String>,
    pub ignore_pkg: Vec<String>,
    pub ignore_group: Vec<String>,
    pub no_upgrade: Vec<String>,
    pub no_extract: Vec<String>,
    pub architecture: Option<String>,
    pub sig_level: Option<String>,
    pub local_file_sig_level: Option<String>,
    pub remote_file_sig_level: Option<String>,
    pub parallel_downloads: Option<u32>,
    pub repos: Vec<RepoConfig>,
}

const MAX_PACMAN_CONF_DEPTH: usize = 64;
const MAX_PACMAN_CONF_INCLUDES: usize = 1024;
const MAX_PACMAN_CONF_BYTES: usize = 4 * 1024 * 1024;

fn strip_inline_comment(line: &str) -> &str {
    line.split('#').next().unwrap_or_default().trim_end()
}

fn read_bounded_config_file(path: &Path, limit: usize) -> Result<String> {
    use std::io::Read as _;

    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC);
    }
    let file = options
        .open(path)
        .with_context(|| format!("Failed to read {}", path.display()))?;
    anyhow::ensure!(
        file.metadata()
            .with_context(|| format!("Failed to inspect {}", path.display()))?
            .is_file(),
        "Pacman configuration must be a regular file: {}",
        path.display()
    );
    let mut content = String::new();
    file.take(limit.saturating_add(1) as u64)
        .read_to_string(&mut content)
        .with_context(|| format!("Failed to read {}", path.display()))?;
    anyhow::ensure!(
        content.len() <= limit,
        "Pacman configuration exceeds {MAX_PACMAN_CONF_BYTES}-byte limit at {}",
        path.display()
    );
    Ok(content)
}

fn load_config_with_includes(
    path: &Path,
    visited: &mut HashSet<PathBuf>,
    expanded_count: &mut usize,
    output: &mut String,
) -> Result<()> {
    anyhow::ensure!(
        visited.len() < MAX_PACMAN_CONF_DEPTH,
        "Pacman configuration includes are nested too deeply"
    );
    anyhow::ensure!(
        *expanded_count < MAX_PACMAN_CONF_INCLUDES,
        "Pacman configuration exceeded maximum include expansions ({MAX_PACMAN_CONF_INCLUDES})"
    );
    *expanded_count += 1;
    let canonical = path
        .canonicalize()
        .with_context(|| format!("Failed to resolve pacman configuration {}", path.display()))?;
    anyhow::ensure!(
        visited.insert(canonical.clone()),
        "Pacman configuration include cycle at {}",
        canonical.display()
    );

    let remaining_bytes = MAX_PACMAN_CONF_BYTES.saturating_sub(output.len());
    let content = read_bounded_config_file(&canonical, remaining_bytes)?;
    for raw_line in content.lines() {
        let line = strip_inline_comment(raw_line).trim();
        let include = line
            .split_once('=')
            .filter(|(key, _)| key.trim() == "Include")
            .map(|(_, value)| value.trim());
        if let Some(include) = include {
            anyhow::ensure!(!include.is_empty(), "Pacman Include path cannot be empty");
            let include_path = Path::new(include);
            let parent = canonical
                .parent()
                .context("Pacman configuration has no parent directory")?;
            if include.contains(['*', '?', '[']) {
                let pattern = if include_path.is_absolute() {
                    include.to_owned()
                } else {
                    let parent = parent
                        .to_str()
                        .context("Pacman configuration path is not UTF-8")?;
                    Path::new(&glob::Pattern::escape(parent))
                        .join(include_path)
                        .into_os_string()
                        .into_string()
                        .map_err(|_| anyhow::anyhow!("Pacman Include pattern is not UTF-8"))?
                };
                let options = glob::MatchOptions {
                    case_sensitive: true,
                    require_literal_separator: true,
                    require_literal_leading_dot: true,
                };
                let glob_iter = glob::glob_with(&pattern, options)
                    .with_context(|| format!("Invalid pacman Include pattern {include:?}"))?;
                let glob_error_context =
                    format!("Failed to expand pacman Include pattern {include:?}");
                let mut paths = glob_iter
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .context(glob_error_context)?;
                anyhow::ensure!(
                    !paths.is_empty(),
                    "Pacman Include pattern {include:?} matched no files"
                );
                // Match pacman's ordered glob expansion so includes retain mirror priority.
                paths.sort_unstable();
                for path in paths {
                    load_config_with_includes(&path, visited, expanded_count, output)?;
                }
            } else {
                load_config_with_includes(
                    &parent.join(include_path),
                    visited,
                    expanded_count,
                    output,
                )?;
            }
        } else {
            anyhow::ensure!(
                output
                    .len()
                    .saturating_add(raw_line.len())
                    .saturating_add(1)
                    <= MAX_PACMAN_CONF_BYTES,
                "Pacman configuration exceeds {MAX_PACMAN_CONF_BYTES}-byte limit"
            );
            output.push_str(raw_line);
            output.push('\n');
        }
    }

    visited.remove(&canonical);
    Ok(())
}

fn validate_repository_name(name: &str) -> Result<()> {
    anyhow::ensure!(
        !name.chars().any(char::is_control),
        "Invalid repository name {name:?}: control characters are not allowed"
    );
    let mut components = Path::new(name).components();
    anyhow::ensure!(
        matches!(components.next(), Some(std::path::Component::Normal(component)) if component == name)
            && components.next().is_none(),
        "Invalid repository name '{name}': expected one filesystem path component"
    );
    Ok(())
}

impl PacmanConfig {
    /// Identify the ordered configuration consumed by this parser, including
    /// recursively expanded includes. This observes bytes; it does not lock writers.
    pub(crate) fn fingerprint(path: &Path) -> Result<[u8; 32]> {
        use sha2::{Digest, Sha256};

        let canonical = path.canonicalize().with_context(|| {
            format!("Failed to resolve pacman configuration {}", path.display())
        })?;
        let mut content = String::new();
        let mut expanded_count = 0;
        load_config_with_includes(
            &canonical,
            &mut HashSet::new(),
            &mut expanded_count,
            &mut content,
        )?;
        let mut hash = Sha256::new();
        hash.update(b"omg-pacman-config-v1");
        let path_bytes = canonical.as_os_str().as_encoded_bytes();
        hash.update((path_bytes.len() as u64).to_le_bytes());
        hash.update(path_bytes);
        hash.update((content.len() as u64).to_le_bytes());
        hash.update(content.as_bytes());
        Ok(hash.finalize().into())
    }

    pub fn parse<P: AsRef<Path>>(path: P) -> Result<Self> {
        let mut content = String::new();
        let mut expanded_count = 0;
        load_config_with_includes(
            path.as_ref(),
            &mut HashSet::new(),
            &mut expanded_count,
            &mut content,
        )?;
        Self::parse_str(&content)
    }

    pub fn parse_str(content: &str) -> Result<Self> {
        enum Section {
            Preamble,
            Options,
            Repository(RepoConfig),
        }

        let finish = |section: Section, repos: &mut Vec<RepoConfig>| {
            if let Section::Repository(mut repo) = section {
                if repo.usage.is_empty() {
                    repo.usage = RepoUsage::ALL;
                }
                repos.push(repo);
            }
        };
        let mut config = PacmanConfig::default();
        let mut current_section = Section::Preamble;
        let mut repository_names = HashSet::new();

        for line in content.lines() {
            let line = strip_inline_comment(line.trim()).trim();

            if line.is_empty() {
                continue;
            }

            if line.starts_with('[') {
                anyhow::ensure!(
                    line.ends_with(']'),
                    "Unterminated pacman section header: {line}"
                );
                finish(
                    std::mem::replace(&mut current_section, Section::Preamble),
                    &mut config.repos,
                );

                let section = &line[1..line.len() - 1];
                current_section = if section == "options" {
                    Section::Options
                } else {
                    validate_repository_name(section)?;
                    anyhow::ensure!(
                        repository_names.insert(section.to_string()),
                        "Duplicate pacman repository section: {section}"
                    );
                    Section::Repository(RepoConfig {
                        name: section.to_string(),
                        usage: RepoUsage::empty(),
                        ..Default::default()
                    })
                };
                continue;
            }

            let (key, value) = match line.split_once('=') {
                Some((k, v)) => (k.trim(), Some(v.trim())),
                None => (line, None),
            };

            match &mut current_section {
                Section::Options => {
                    Self::parse_option(&mut config, key, value)?;
                }
                Section::Repository(repo) => {
                    Self::parse_repo_option(repo, key, value)?;
                }
                Section::Preamble => {}
            }
        }

        finish(current_section, &mut config.repos);

        Ok(config)
    }

    fn require_non_empty_value<'a>(key: &str, value: Option<&'a str>) -> Result<&'a str> {
        let value = value.with_context(|| format!("{key} requires a value"))?;
        anyhow::ensure!(!value.is_empty(), "{key} requires a non-empty value");
        Ok(value)
    }

    fn extend_list_option(target: &mut Vec<String>, key: &str, value: Option<&str>) -> Result<()> {
        let value = value.with_context(|| format!("{key} requires a value"))?;
        target.extend(value.split_whitespace().map(String::from));
        Ok(())
    }

    fn append_option_value(
        option: &mut Option<String>,
        key: &str,
        value: Option<&str>,
    ) -> Result<()> {
        let value = Self::require_non_empty_value(key, value)?;
        match option {
            Some(existing) => {
                existing.push(' ');
                existing.push_str(value);
            }
            None => *option = Some(value.to_string()),
        }
        Ok(())
    }

    fn parse_option(config: &mut PacmanConfig, key: &str, value: Option<&str>) -> Result<()> {
        match key {
            "RootDir" => {
                config.root_dir = Some(Self::require_non_empty_value(key, value)?.to_owned());
            }
            "DBPath" => {
                config.db_path = Some(Self::require_non_empty_value(key, value)?.to_owned());
            }
            "CacheDir" => Self::extend_list_option(&mut config.cache_dirs, key, value)?,
            "LogFile" => {
                config.log_file = Some(Self::require_non_empty_value(key, value)?.to_owned());
            }
            "GPGDir" => {
                config.gpg_dir = Some(Self::require_non_empty_value(key, value)?.to_owned());
            }
            "DownloadUser" => {
                let username = value.context("DownloadUser requires a username")?;
                anyhow::ensure!(
                    username.split_whitespace().count() == 1
                        && !username.chars().any(char::is_control),
                    "DownloadUser requires exactly one username without control characters"
                );
                config.download_user = Some(username.to_owned());
            }
            "HookDir" => Self::extend_list_option(&mut config.hook_dirs, key, value)?,
            "Architecture" => Self::append_option_value(&mut config.architecture, key, value)?,
            "SigLevel" => Self::append_option_value(&mut config.sig_level, key, value)?,
            "LocalFileSigLevel" => {
                Self::append_option_value(&mut config.local_file_sig_level, key, value)?;
            }
            "RemoteFileSigLevel" => {
                Self::append_option_value(&mut config.remote_file_sig_level, key, value)?;
            }
            "HoldPkg" => Self::extend_list_option(&mut config.hold_pkg, key, value)?,
            "IgnorePkg" => Self::extend_list_option(&mut config.ignore_pkg, key, value)?,
            "IgnoreGroup" => Self::extend_list_option(&mut config.ignore_group, key, value)?,
            "NoUpgrade" => Self::extend_list_option(&mut config.no_upgrade, key, value)?,
            "NoExtract" => Self::extend_list_option(&mut config.no_extract, key, value)?,
            "ParallelDownloads" => {
                let value = value.context("ParallelDownloads requires a value")?;
                let count: u32 = value
                    .parse()
                    .with_context(|| format!("Invalid ParallelDownloads value '{value}'"))?;
                anyhow::ensure!(
                    (1..=64).contains(&count),
                    "ParallelDownloads must be between 1 and 64, got {count}"
                );
                config.parallel_downloads = Some(count);
            }
            _ => {}
        }
        Ok(())
    }

    fn parse_repo_option(repo: &mut RepoConfig, key: &str, value: Option<&str>) -> Result<()> {
        match key {
            "Server" => {
                let server = value.context("Repository Server requires a value")?;
                repo.servers.push(server.to_owned());
            }
            "SigLevel" => Self::append_option_value(&mut repo.sig_level, key, value)?,
            "Usage" => {
                repo.usage |= value
                    .context("Repository Usage requires a value")?
                    .parse::<RepoUsage>()?;
            }
            _ => {}
        }
        Ok(())
    }

    pub fn get_repo_names(&self) -> Vec<&str> {
        self.repos.iter().map(|r| r.name.as_str()).collect()
    }

    #[cfg(feature = "arch")]
    pub(crate) fn package_architectures(&self) -> Result<Vec<String>> {
        let mut architectures = self
            .architecture
            .as_deref()
            .filter(|configured| !configured.trim().is_empty())
            .unwrap_or("auto")
            .split_whitespace()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        if architectures
            .iter()
            .any(|architecture| architecture == "auto")
        {
            let system = nix::sys::utsname::uname()
                .context("Cannot read the kernel machine architecture")?;
            let machine = system
                .machine()
                .to_str()
                .context("Kernel machine architecture is not UTF-8")?;
            for architecture in architectures
                .iter_mut()
                .filter(|architecture| architecture.as_str() == "auto")
            {
                machine.clone_into(architecture);
            }
        }
        Ok(architectures)
    }

    #[cfg(feature = "arch")]
    pub(crate) fn primary_package_architecture(&self) -> Result<String> {
        self.package_architectures()?
            .into_iter()
            .next()
            .context("No package architecture is configured")
    }

    pub fn resolve_servers(&self, repo: &RepoConfig, arch: &str) -> Result<Vec<String>> {
        let servers = repo
            .servers
            .iter()
            .map(|server| server.replace("$repo", &repo.name).replace("$arch", arch))
            .collect::<Vec<_>>();

        anyhow::ensure!(
            servers
                .iter()
                .all(|server| !server.is_empty() && !server.chars().any(char::is_control)),
            "Repository '{}' has an empty mirror or a mirror containing control characters",
            repo.name
        );
        Ok(servers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directives_before_a_section_do_not_configure_a_later_repository() {
        let config = PacmanConfig::parse_str(
            "Server = https://ignored.invalid\nUsage = Unknown\n[core]\nUsage = Search\n",
        )
        .expect("pre-section directives are ignored");
        assert_eq!(config.repos.len(), 1);
        assert_eq!(config.repos[0].name, "core");
        assert_eq!(config.repos[0].usage, RepoUsage::SEARCH);
        assert!(config.repos[0].servers.is_empty());
    }

    #[test]
    fn section_transitions_keep_repository_and_option_state_separate() {
        let config = PacmanConfig::parse_str(
            "Usage = Invalid\nServer = ignored\n\
             [first]\nServer = https://first.invalid\nUsage = Search\n\
             [options]\nIgnorePkg = first-held\nServer = ignored\n\
             [second]\nServer = https://second.invalid\nIgnorePkg = ignored\n\
             [options]\nIgnorePkg = second-held\n\
             [options]\nIgnorePkg = final-held\n",
        )
        .expect("mixed sections retain their own directives");
        assert_eq!(
            config.ignore_pkg,
            ["first-held", "second-held", "final-held"]
        );
        assert_eq!(config.repos.len(), 2);
        assert_eq!(config.repos[0].name, "first");
        assert_eq!(config.repos[0].servers, ["https://first.invalid"]);
        assert_eq!(config.repos[0].usage, RepoUsage::SEARCH);
        assert_eq!(config.repos[1].name, "second");
        assert_eq!(config.repos[1].servers, ["https://second.invalid"]);
        assert_eq!(config.repos[1].usage, RepoUsage::ALL);
    }

    #[test]
    fn repository_usage_defaults_and_repeated_directives() {
        let config = PacmanConfig::parse_str(
            "[default]\n[restricted]\nUsage = Sync Search\nUsage = Upgrade\n[all]\nUsage = All\n",
        )
        .unwrap();
        assert_eq!(config.repos[0].usage, RepoUsage::ALL);
        assert_eq!(
            config.repos[1].usage,
            RepoUsage::SYNC | RepoUsage::SEARCH | RepoUsage::UPGRADE
        );
        assert_eq!(config.repos[2].usage, RepoUsage::ALL);
    }

    #[test]
    fn rejects_invalid_repository_usage() {
        for usage in ["Upgarde", "", "Search Unknown"] {
            let result = PacmanConfig::parse_str(&format!("[core]\nUsage = {usage}\n"));
            assert!(
                result.is_err(),
                "invalid Usage {usage:?} was accepted: {result:?}"
            );
        }
    }

    #[test]
    fn download_user_requires_one_username() {
        for directive in [
            "DownloadUser",
            "DownloadUser =",
            "DownloadUser = root nobody",
            "DownloadUser = root\0",
        ] {
            let error = PacmanConfig::parse_str(&format!("[options]\n{directive}\n"))
                .expect_err("invalid download identity");
            assert!(error.to_string().contains("DownloadUser"), "{error:#}");
        }
    }

    #[test]
    #[serial_test::serial]
    fn missing_pacman_config_is_not_replaced_with_fabricated_repositories() {
        const NAME: &str = "core::pacman_conf::tests::missing_pacman_config_is_not_replaced_with_fabricated_repositories";
        if crate::config::Settings::rerun_test_unprivileged(NAME) {
            return;
        }
        if crate::core::testing::run_isolated_test(NAME) {
            return;
        }
        assert!(!crate::core::is_root(), "fixture must run as ordinary user");
        let directory = tempfile::tempdir().expect("temp dir");
        let missing = directory.path().join("missing-pacman.conf");

        temp_env::with_var("OMG_PACMAN_CONF", Some(missing.as_os_str()), || {
            let conf_path = crate::core::paths::pacman_conf_path();
            assert_eq!(conf_path, missing);
            let error = PacmanConfig::parse(&conf_path)
                .expect_err("missing pacman config must be reported explicitly");
            assert!(
                error
                    .to_string()
                    .contains("Failed to resolve pacman configuration"),
                "{error:#}"
            );
        });
    }

    #[test]
    fn file_parser_applies_includes_in_options_and_repository_sections() {
        let directory = tempfile::tempdir().expect("temp dir");
        let options = directory.path().join("options.conf");
        let mirrors = directory.path().join("mirrors.conf");
        std::fs::write(&options, "HoldPkg = pacman glibc\n").expect("write options");
        std::fs::write(
            &mirrors,
            "Server = https://mirror.example/$repo/$arch # preferred\n",
        )
        .expect("write mirrors");
        let config_path = directory.path().join("pacman.conf");
        std::fs::write(
            &config_path,
            "[options]\nInclude = options.conf\n[core]\nInclude = mirrors.conf\n",
        )
        .expect("write config");

        let config = PacmanConfig::parse(&config_path).expect("parse included config");
        assert_eq!(config.hold_pkg, ["pacman", "glibc"]);
        assert_eq!(
            config.resolve_servers(&config.repos[0], "x86_64").unwrap(),
            ["https://mirror.example/core/x86_64"]
        );
    }

    #[test]
    fn wildcard_includes_preserve_order_and_change_the_config_fingerprint() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path().join("config[1]");
        std::fs::create_dir(&root)?;
        let config_path = root.join("pacman.conf");
        std::fs::write(&config_path, "[core]\nInclude = mirrors-*.conf\n")?;
        std::fs::write(
            root.join("mirrors-b.conf"),
            "Server = https://backup.invalid\n",
        )
        .expect("write mirrors-b.conf");
        let before = PacmanConfig::fingerprint(&config_path)?;
        std::fs::write(
            root.join("mirrors-a.conf"),
            "Server = https://primary.invalid\n",
        )
        .expect("write mirrors-a.conf");
        let config = PacmanConfig::parse(&config_path)?;
        assert_eq!(
            config.repos[0].servers,
            ["https://primary.invalid", "https://backup.invalid"]
        );
        assert_ne!(before, PacmanConfig::fingerprint(&config_path)?);
        Ok(())
    }

    #[test]
    fn invalid_repository_mirrors_do_not_reach_native_clients() -> Result<()> {
        for server in ["", "https://mirror.example/\0repo"] {
            let config = PacmanConfig::parse_str(&format!("[core]\nServer = {server}\n"))?;
            let error = config
                .resolve_servers(&config.repos[0], "x86_64")
                .expect_err("invalid mirror");
            assert!(error.to_string().contains("Repository 'core'"));
        }
        let missing_value =
            PacmanConfig::parse_str("[core]\nServer\n").expect_err("missing mirror value");
        assert!(missing_value.to_string().contains("requires a value"));
        let invalid_name =
            PacmanConfig::parse_str("[core\0]\n").expect_err("invalid repository name");
        let diagnostic = invalid_name.to_string();
        assert!(diagnostic.contains("Invalid repository name"));
        assert!(!diagnostic.chars().any(char::is_control));
        Ok(())
    }

    #[test]
    fn parallel_downloads_option_is_parsed_and_bounded() {
        let config = PacmanConfig::parse_str(
            "[options]\nParallelDownloads = 12\n\n[core]\nServer = https://example.invalid\n",
        )
        .expect("valid ParallelDownloads");
        assert_eq!(config.parallel_downloads, Some(12));

        let error = PacmanConfig::parse_str("[options]\nParallelDownloads = 0\n")
            .expect_err("zero ParallelDownloads must fail");
        assert!(error.to_string().contains("between 1 and 64"), "{error}");
    }

    #[test]
    fn file_parser_rejects_include_cycles() {
        let directory = tempfile::tempdir().expect("temp dir");
        let first = directory.path().join("first.conf");
        let second = directory.path().join("second.conf");
        std::fs::write(&first, "Include = second.conf\n").expect("write first");
        std::fs::write(&second, "Include = first.conf\n").expect("write second");

        let error = PacmanConfig::parse(&first).expect_err("include cycles must fail");
        assert!(error.to_string().contains("include cycle"), "{error}");
    }

    #[test]
    fn malformed_section_cannot_attach_servers_to_the_previous_repository() {
        let error =
            PacmanConfig::parse_str("[core]\n[extra\nServer = https://example.invalid/extra\n")
                .expect_err("unterminated section must fail");
        assert!(error.to_string().contains("Unterminated pacman section"));
    }

    #[test]
    fn repository_names_must_be_single_path_components() {
        for invalid in ["../escape", "nested/repo", ".", "..", ""] {
            let config = format!("[options]\n[{invalid}]\nServer = https://example.invalid\n");
            let error = PacmanConfig::parse_str(&config)
                .expect_err("unsafe repository name must be rejected");
            assert!(error.to_string().contains("Invalid repository name"));
        }
        PacmanConfig::parse_str(
            "[options]\n[custom.repo-name_1]\nServer = https://example.invalid\n",
        )
        .expect("safe path component");
    }

    #[test]
    fn inline_comments_are_removed_from_values() {
        let config = PacmanConfig::parse_str(
            "[options]\nIgnorePkg = linux # keep the kernel pinned\n\n[core]\nServer = https://mirror.example/$repo/$arch # primary\n",
        )
        .expect("valid pacman configuration");

        assert_eq!(config.ignore_pkg, ["linux"]);
        assert_eq!(
            config.repos[0].servers,
            ["https://mirror.example/$repo/$arch"]
        );
    }

    #[test]
    fn signature_policy_directives_are_preserved_in_order() {
        let config = PacmanConfig::parse_str(
            "[options]\nSigLevel = Required DatabaseOptional\nSigLevel = TrustedOnly\nLocalFileSigLevel = PackageOptional\nRemoteFileSigLevel = PackageRequired\n\n[core]\nSigLevel = PackageRequired\nSigLevel = DatabaseNever\n",
        )
        .expect("valid signature policy");

        assert_eq!(
            config.sig_level.as_deref(),
            Some("Required DatabaseOptional TrustedOnly")
        );
        assert_eq!(
            config.local_file_sig_level.as_deref(),
            Some("PackageOptional")
        );
        assert_eq!(
            config.remote_file_sig_level.as_deref(),
            Some("PackageRequired")
        );
        assert_eq!(
            config.repos[0].sig_level.as_deref(),
            Some("PackageRequired DatabaseNever")
        );
    }

    #[test]
    #[cfg(feature = "arch")]
    fn repeated_architecture_directives_keep_order_for_alpm_and_mirrors() {
        let config = PacmanConfig::parse_str(
            "[options]\nArchitecture = x86_64 i686\nArchitecture = aarch64\n",
        )
        .unwrap();
        assert_eq!(
            config.package_architectures().unwrap(),
            ["x86_64", "i686", "aarch64"]
        );
        assert_eq!(config.primary_package_architecture().unwrap(), "x86_64");
    }

    #[test]
    fn test_parse_basic_config() {
        let content = r"
[options]
RootDir = /
DBPath = /var/lib/pacman
CacheDir = /var/cache/pacman/pkg /srv/pacman-cache
CacheDir = relative-cache
HookDir = /usr/local/share/libalpm/hooks
HookDir = etc/pacman.d/hooks
Architecture = auto
HoldPkg = pacman glibc
IgnorePkg = linux linux-lts
IgnoreGroup = modified
NoUpgrade = etc/passwd etc/group
NoExtract = usr/share/help/*

[core]
Include = /etc/pacman.d/mirrorlist

[extra]
Include = /etc/pacman.d/mirrorlist

[multilib]
Include = /etc/pacman.d/mirrorlist
";

        let config = PacmanConfig::parse_str(content).unwrap();
        assert_eq!(config.root_dir, Some("/".to_string()));
        assert_eq!(config.db_path, Some("/var/lib/pacman".to_string()));
        assert_eq!(
            config.cache_dirs,
            [
                "/var/cache/pacman/pkg",
                "/srv/pacman-cache",
                "relative-cache"
            ]
        );
        assert_eq!(
            config.hook_dirs,
            ["/usr/local/share/libalpm/hooks", "etc/pacman.d/hooks"]
        );
        assert_eq!(config.hold_pkg, ["pacman", "glibc"]);
        assert_eq!(config.ignore_pkg, ["linux", "linux-lts"]);
        assert_eq!(config.ignore_group, ["modified"]);
        assert_eq!(config.no_upgrade, ["etc/passwd", "etc/group"]);
        assert_eq!(config.no_extract, ["usr/share/help/*"]);
        assert_eq!(config.repos.len(), 3);
        assert_eq!(config.repos[0].name, "core");
        assert_eq!(config.repos[1].name, "extra");
        assert_eq!(config.repos[2].name, "multilib");
    }

    #[test]
    fn test_parse_custom_repos() {
        let content = r"
[options]
Architecture = x86_64

[core]
Include = /etc/pacman.d/mirrorlist

[extra]
Include = /etc/pacman.d/mirrorlist

[chaotic-aur]
Server = https://cdn-mirror.chaotic.cx/$repo/$arch
Server = https://us-tx-mirror.chaotic.cx/$repo/$arch
";

        let config = PacmanConfig::parse_str(content).unwrap();
        assert_eq!(config.repos.len(), 3);
        assert_eq!(config.repos[2].name, "chaotic-aur");
        assert_eq!(config.repos[2].servers.len(), 2);
    }

    #[test]
    fn duplicate_repository_sections_are_rejected() {
        let error = PacmanConfig::parse_str(
            "[core]\nServer = https://one.invalid\n[extra]\nServer = https://extra.invalid\n[core]\nServer = https://two.invalid\n",
        )
        .expect_err("duplicate repositories must fail before libalpm registration");
        assert!(
            error
                .to_string()
                .contains("Duplicate pacman repository section: core")
        );
    }

    #[test]
    fn test_get_repo_names() {
        let content = r"
[core]
Include = /etc/pacman.d/mirrorlist

[extra]
Include = /etc/pacman.d/mirrorlist

[custom-repo]
Server = https://example.com/$repo/$arch
";

        let config = PacmanConfig::parse_str(content).unwrap();
        let names = config.get_repo_names();
        assert_eq!(names, vec!["core", "extra", "custom-repo"]);
    }

    #[test]
    fn bare_and_empty_value_requiring_directives_are_rejected() {
        for directive in [
            "[options]\nRootDir\n",
            "[options]\nRootDir =\n",
            "[options]\nDBPath\n",
            "[options]\nSigLevel\n",
            "[options]\nSigLevel =\n",
            "[options]\nArchitecture =\n",
            "[options]\nIgnorePkg\n",
            "[core]\nSigLevel\n",
            "[core]\nSigLevel =\n",
        ] {
            let error = PacmanConfig::parse_str(directive)
                .expect_err("bare or empty value-requiring directive must fail");
            assert!(
                error.to_string().contains("requires a"),
                "{directive:?} -> {error:#}"
            );
        }
    }

    #[test]
    fn absolute_wildcard_include_expands_matching_files() {
        let directory = tempfile::tempdir().expect("temp dir");
        let mirror = directory.path().join("mirror-1.conf");
        std::fs::write(&mirror, "Server = https://abs.invalid\n").expect("write mirror");
        let pattern = directory.path().join("mirror-*.conf");
        let config_path = directory.path().join("pacman.conf");
        std::fs::write(
            &config_path,
            format!("[core]\nInclude = {}\n", pattern.display()),
        )
        .expect("write config");
        let config = PacmanConfig::parse(&config_path).expect("parse absolute wildcard");
        assert_eq!(config.repos[0].servers, ["https://abs.invalid"]);
    }

    #[test]
    fn include_expansion_rejects_diamond_dag_bomb_and_non_regular_files() -> Result<()> {
        let directory = tempfile::tempdir()?;
        // Build a depth-12 binary DAG (2^12 = 4096 expansions > MAX_PACMAN_CONF_INCLUDES).
        let leaf = directory.path().join("level-12.conf");
        std::fs::write(&leaf, "Server = https://mirror.invalid/$repo/$arch\n")?;
        for level in (0..12).rev() {
            let next = format!("level-{}.conf", level + 1);
            std::fs::write(
                directory.path().join(format!("level-{level}.conf")),
                format!("Include = {next}\nInclude = {next}\n"),
            )
            .expect("write level config");
        }
        let dag_root = directory.path().join("dag.conf");
        std::fs::write(&dag_root, "[core]\nInclude = level-0.conf\n")?;
        let error = PacmanConfig::parse(&dag_root).expect_err("diamond DAG must hit include cap");
        assert!(
            error.to_string().contains("maximum include expansions"),
            "{error:#}"
        );

        let dir_err = PacmanConfig::parse(directory.path()).expect_err("directory must be refused");
        assert!(dir_err.to_string().contains("regular file"), "{dir_err:#}");
        Ok(())
    }

    #[test]
    fn bounded_read_and_fingerprint_report_size_and_include_errors() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let oversized = directory.path().join("oversized.conf");
        std::fs::write(&oversized, "Server = https://mirror.invalid\n")?;
        let err = read_bounded_config_file(&oversized, 4)
            .expect_err("file exceeding byte limit must fail");
        assert!(err.to_string().contains("byte limit"), "{err:#}");

        let broken = directory.path().join("broken.conf");
        std::fs::write(&broken, "[core]\nInclude = missing-mirror.conf\n")?;
        let err = PacmanConfig::fingerprint(&broken)
            .expect_err("fingerprint must fail on missing include");
        assert!(
            err.to_string()
                .contains("Failed to resolve pacman configuration"),
            "{err:#}"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn read_bounded_config_file_rejects_fifo_device_and_symlink() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let fifo = directory.path().join("pacman.fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRUSR)?;
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let err = read_bounded_config_file(&fifo, 1024)
                .expect_err("FIFO config must be rejected without blocking");
            tx.send(err.to_string()).unwrap();
        });
        let fifo_msg = rx.recv_timeout(std::time::Duration::from_secs(2))?;
        assert!(fifo_msg.contains("regular file"), "{fifo_msg}");

        let dev_err = PacmanConfig::parse(Path::new("/dev/zero"))
            .expect_err("character device config must be rejected");
        assert!(dev_err.to_string().contains("regular file"), "{dev_err:#}");

        let real = directory.path().join("real.conf");
        std::fs::write(&real, "[options]\n")?;
        let link = directory.path().join("link.conf");
        std::os::unix::fs::symlink(&real, &link)?;
        let link_err = read_bounded_config_file(&link, 1024)
            .expect_err("direct bounded read must refuse symlinks with O_NOFOLLOW");
        assert!(
            link_err.to_string().contains("Failed to read"),
            "{link_err:#}"
        );
        Ok(())
    }
}

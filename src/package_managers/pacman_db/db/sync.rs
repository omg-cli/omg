//! Decode and validate repository archives for bulk and exact package queries.
use alpm_types::Version;
use anyhow::{Context, Result};
use flate2::read::GzDecoder;
use rayon::prelude::*;
use std::collections::HashMap;
use std::fs;
use std::io::{BufReader, Cursor, Read, Seek};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use super::records::{require_package_version, validate_desc_cardinality};
use super::{MAX_DESC_BYTES, SyncDbPackage};
use crate::runtimes::common::{BudgetedReader, BudgetedSink, BudgetedWriter, decode_xz_to};

const MAX_SYNC_ENTRIES: usize = 100_000;

/// Parse a sync database file (core.db, extra.db, multilib.db)
/// Returns a `HashMap` of package name -> `SyncDbPackage`
pub fn parse_sync_db(path: &Path, repo_name: &str) -> Result<HashMap<String, SyncDbPackage>> {
    let mut packages = HashMap::new();
    parse_sync_db_into(
        path,
        repo_name,
        &|desc| desc.into_package(repo_name),
        &mut |entry, package| {
            anyhow::ensure!(
                packages.insert(package.name.clone(), package).is_none(),
                "Duplicate package identity in {} from repository {repo_name}",
                entry.display()
            );
            Ok(())
        },
    )?;
    Ok(packages)
}

/// Validate the entire catalog while retaining only one requested package.
/// Unrelated metadata, duplicate names and the compressed footer still matter.
pub(crate) fn parse_sync_db_package(
    path: &Path,
    repo_name: &str,
    name: &str,
) -> Result<Option<SyncDbPackage>> {
    let mut names = std::collections::HashSet::new();
    let mut selected = None;
    parse_sync_db_into(
        path,
        repo_name,
        &|desc| {
            let identity = desc.name().to_owned();
            let package = (identity == name).then(|| desc.into_package(repo_name));
            (identity, package)
        },
        &mut |entry, (identity, package)| {
            anyhow::ensure!(
                names.insert(identity),
                "Duplicate package identity in {} from repository {repo_name}",
                entry.display()
            );
            if let Some(package) = package {
                selected = Some(package);
            }
            Ok(())
        },
    )?;
    Ok(selected)
}

fn parse_sync_db_into<T: Send>(
    path: &Path,
    repo_name: &str,
    project: &(impl Fn(ParsedSyncDesc) -> T + Sync),
    collect: &mut impl FnMut(&Path, T) -> Result<()>,
) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("Failed to open {}", path.display()))?;
    anyhow::ensure!(
        file.metadata()?.is_file(),
        "Pacman sync database is not a regular file: {}",
        path.display()
    );

    let reader: Box<dyn Read> = {
        let mut probe = [0u8; 263];
        let probe_len = file.read(&mut probe)?;
        file.rewind()?;

        if probe.starts_with(&[0x1f, 0x8b]) {
            Box::new(BudgetedReader::new(
                GzDecoder::new(file),
                BudgetedSink::max_budget(),
            ))
        } else if probe.starts_with(b"BZh") {
            Box::new(BudgetedReader::new(
                bzip2::read::MultiBzDecoder::new(file),
                BudgetedSink::max_budget(),
            ))
        } else if probe.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            let decoder = ruzstd::decoding::StreamingDecoder::new(file)
                .map_err(|e| anyhow::anyhow!("zstd init: {e}"))?;
            Box::new(BudgetedReader::new(decoder, BudgetedSink::max_budget()))
        } else if probe.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
            let mut output = BudgetedWriter::new(Vec::new(), BudgetedSink::max_budget());
            decode_xz_to(BufReader::new(file), &mut output)
                .context("Failed to decompress xz pacman database")?;
            Box::new(Cursor::new(output.into_inner()))
        } else if probe.starts_with(&[0x04, 0x22, 0x4d, 0x18]) {
            Box::new(BudgetedReader::new(
                lz4_flex::frame::FrameDecoder::new(file),
                BudgetedSink::max_budget(),
            ))
        } else if probe_len >= 262 && &probe[257..262] == b"ustar" {
            Box::new(BudgetedReader::new(file, BudgetedSink::max_budget()))
        } else {
            anyhow::bail!(
                "Unsupported pacman database compression: {}",
                path.display()
            );
        }
    };

    let mut archive = tar::Archive::new(BufReader::with_capacity(64 * 1024, reader));
    let mut entry_count = 0usize;
    let mut descriptions = Vec::new();
    let mut buffered_bytes = 0usize;

    for entry in archive.entries().with_context(|| {
        format!(
            "Failed to read tar entries from {} (repo: {})",
            path.display(),
            repo_name
        )
    })? {
        entry_count += 1;
        anyhow::ensure!(
            entry_count <= MAX_SYNC_ENTRIES,
            "Pacman sync database has too many entries"
        );
        let entry = entry?;
        let entry_path = entry.path()?.to_path_buf();
        let path_str = entry_path.to_string_lossy();

        if path_str.ends_with("/desc") {
            anyhow::ensure!(
                entry.size() <= MAX_DESC_BYTES,
                "Pacman sync database desc exceeds the {MAX_DESC_BYTES}-byte limit"
            );
            let mut raw = Vec::new();
            entry
                .take(MAX_DESC_BYTES + 1)
                .read_to_end(&mut raw)
                .with_context(|| {
                    format!(
                        "Failed to read desc {} from repo {repo_name}",
                        entry_path.display()
                    )
                })?;
            anyhow::ensure!(
                raw.len() as u64 <= MAX_DESC_BYTES,
                "Pacman sync database desc exceeds the {MAX_DESC_BYTES}-byte limit"
            );
            buffered_bytes += raw.len() + entry_path.as_os_str().len();
            descriptions.push((entry_path, raw));
            if descriptions.len() == 512 || buffered_bytes >= 1024 * 1024 {
                parse_sync_descriptions(&mut descriptions, repo_name, project, collect)?;
                buffered_bytes = 0;
            }
        }
    }

    parse_sync_descriptions(&mut descriptions, repo_name, project, collect)?;

    std::io::copy(&mut archive.into_inner(), &mut std::io::sink()).with_context(|| {
        format!(
            "Failed to finish decoding repository database {}",
            path.display()
        )
    })?;
    Ok(())
}

fn parse_sync_desc(entry_path: &Path, raw: Vec<u8>, repo_name: &str) -> Result<ParsedSyncDesc> {
    let content = String::from_utf8(raw).with_context(|| {
        format!(
            "Invalid UTF-8 in {} from repository {repo_name}",
            entry_path.display()
        )
    })?;
    let pkg = parse_desc_content(&content, repo_name).with_context(|| {
        format!(
            "Malformed desc {} from repository {repo_name}",
            entry_path.display()
        )
    })?;
    anyhow::ensure!(
        !pkg.name().is_empty(),
        "Missing package name in {} from repository {repo_name}",
        entry_path.display()
    );
    let package_version = pkg.canonical_version();
    require_package_version(&package_version)?;
    let directory = entry_path
        .parent()
        .and_then(Path::to_str)
        .context("Invalid sync package directory identity")?;
    anyhow::ensure!(
        !directory.contains('/'),
        "Nested sync package directory identity in {} from repository {repo_name}",
        entry_path.display()
    );
    alpm_types::Name::from_str(pkg.name()).with_context(|| {
        format!(
            "Invalid package name in {} from repository {repo_name}",
            entry_path.display()
        )
    })?;
    let (before_release, _) = directory
        .rsplit_once('-')
        .context("Missing sync package release in directory identity")?;
    let (native_name, _) = before_release
        .rsplit_once('-')
        .context("Missing sync package version in directory identity")?;
    let native_version = require_package_version(&directory[native_name.len() + 1..])?;
    anyhow::ensure!(
        native_name == pkg.name() && native_version.to_string() == package_version,
        "Inconsistent package identity in {} from repository {repo_name}",
        entry_path.display()
    );
    Ok(pkg)
}

fn parse_sync_descriptions<T: Send>(
    descriptions: &mut Vec<(PathBuf, Vec<u8>)>,
    repo_name: &str,
    project: &(impl Fn(ParsedSyncDesc) -> T + Sync),
    collect: &mut impl FnMut(&Path, T) -> Result<()>,
) -> Result<()> {
    static POOL: std::sync::LazyLock<Option<rayon::ThreadPool>> = std::sync::LazyLock::new(|| {
        let workers = std::thread::available_parallelism().map_or(1, |count| count.get().min(4));
        match rayon::ThreadPoolBuilder::new().num_threads(workers).build() {
            Ok(pool) => Some(pool),
            Err(error) => {
                tracing::warn!(
                    "Cannot start repository parsing workers; parsing serially: {error}"
                );
                None
            }
        }
    });
    if descriptions.is_empty() {
        return Ok(());
    }
    // At most four parsing tasks per bounded batch. Archive I/O stays serial.
    let minimum_records = descriptions.len().div_ceil(4).max(16);
    let entries = std::mem::take(descriptions);
    let parse = |(path, raw): (PathBuf, Vec<u8>)| {
        let package = parse_sync_desc(&path, raw, repo_name).map(project);
        (path, package)
    };
    let parsed: Vec<_> = match &*POOL {
        Some(pool) => pool.install(|| {
            entries
                .into_par_iter()
                .with_min_len(minimum_records)
                .map(parse)
                .collect()
        }),
        None => entries.into_iter().map(parse).collect(),
    };
    for (path, package) in parsed {
        collect(&path, package?)?;
    }
    Ok(())
}

/// Extract a human-readable message from a `catch_unwind` panic payload.
fn panic_message(info: &(dyn std::any::Any + Send)) -> &str {
    info.downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| info.downcast_ref::<&str>().copied())
        .unwrap_or("unknown panic")
}

/// Convert an alpm desc (V1 or V2) into a `SyncDbPackage`.
/// Both desc types expose identical field names, so a macro avoids duplication.
macro_rules! sync_pkg_from_desc {
    ($desc:expr, $repo:expr) => {
        SyncDbPackage {
            name: $desc.name.to_string(),
            version: Version::from($desc.version),
            desc: $desc.description.to_string(),
            filename: $desc.file_name.to_string(),
            csize: $desc.compressed_size,
            isize: $desc.installed_size,
            url: $desc
                .url
                .as_ref()
                .map(std::string::ToString::to_string)
                .unwrap_or_default(),
            arch: $desc.arch.to_string(),
            repo: $repo.to_string(),
            licenses: $desc.license.iter().map(ToString::to_string).collect(),
            depends: $desc
                .dependencies
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            makedepends: $desc
                .make_dependencies
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            optdepends: $desc
                .optional_dependencies
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            groups: $desc
                .groups
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            provides: $desc
                .provides
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            conflicts: $desc
                .conflicts
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            replaces: $desc
                .replaces
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
        }
    };
}

enum ParsedSyncDesc {
    V2(alpm_repo_db::desc::RepoDescFileV2),
    V1(alpm_repo_db::desc::RepoDescFileV1),
    Manual(SyncDbPackage),
}

impl ParsedSyncDesc {
    fn name(&self) -> &str {
        match self {
            Self::V2(desc) => desc.name.as_ref(),
            Self::V1(desc) => desc.name.as_ref(),
            Self::Manual(package) => &package.name,
        }
    }

    fn canonical_version(&self) -> String {
        match self {
            Self::V2(desc) => desc.version.to_string(),
            Self::V1(desc) => desc.version.to_string(),
            Self::Manual(package) => package.version.to_string(),
        }
    }

    fn into_package(self, repo: &str) -> SyncDbPackage {
        match self {
            Self::V2(desc) => sync_pkg_from_desc!(desc, repo),
            Self::V1(desc) => sync_pkg_from_desc!(desc, repo),
            Self::Manual(package) => package,
        }
    }
}

fn parse_desc_content(content: &str, repo: &str) -> Result<ParsedSyncDesc> {
    // Try V2 first (newer format without MD5SUM).
    // Wrap in catch_unwind because alpm_repo_db can panic on corrupted data
    // (e.g., PackageRelation::from_str panics on malformed dependency strings).
    let v2_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        alpm_repo_db::desc::RepoDescFileV2::from_str(content)
    }));

    match v2_result {
        Ok(Ok(desc)) => return Ok(ParsedSyncDesc::V2(desc)),
        Ok(Err(_)) => {}
        Err(panic_info) => {
            tracing::warn!(
                repo = repo,
                error = panic_message(&*panic_info),
                "Corrupted package desc in repo (V2 parse panic), trying V1 fallback"
            );
        }
    }

    // Fallback to V1 (older format with MD5SUM)
    let v1_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        alpm_repo_db::desc::RepoDescFileV1::from_str(content)
    }));

    match v1_result {
        Ok(Ok(desc)) => return Ok(ParsedSyncDesc::V1(desc)),
        Ok(Err(_)) => {}
        Err(panic_info) => {
            tracing::warn!(
                repo = repo,
                error = panic_message(&*panic_info),
                "Corrupted package desc in repo (V1 parse panic), trying manual fallback"
            );
        }
    }

    // Both V2 and V1 failed - use manual lenient parser as final fallback
    // This handles cases like "Unknown Packager" without email (common in custom repos)
    parse_desc_manual(content, repo).map(ParsedSyncDesc::Manual)
}

fn parse_desc_manual(content: &str, repo: &str) -> Result<SyncDbPackage> {
    validate_desc_cardinality(
        content,
        &[
            "%NAME%",
            "%VERSION%",
            "%DESC%",
            "%URL%",
            "%ARCH%",
            "%CSIZE%",
            "%ISIZE%",
            "%FILENAME%",
        ],
    )?;
    let mut pkg = SyncDbPackage {
        repo: repo.to_string(),
        ..SyncDbPackage::default()
    };

    let mut current_section = "";
    let mut has_version = false;
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }

        if line.starts_with('%') && line.ends_with('%') {
            current_section = line;
            continue;
        }

        match current_section {
            "%NAME%" => pkg.name = line.to_string(),
            "%VERSION%" => {
                pkg.version = require_package_version(line)?;
                has_version = true;
            }
            "%DESC%" => pkg.desc = line.to_string(),
            "%URL%" => pkg.url = line.to_string(),
            "%ARCH%" => pkg.arch = line.to_string(),
            "%CSIZE%" => {
                pkg.csize = line
                    .parse()
                    .with_context(|| format!("Invalid compressed size in repo {repo}: {line}"))?;
            }
            "%ISIZE%" => {
                pkg.isize = line
                    .parse()
                    .with_context(|| format!("Invalid installed size in repo {repo}: {line}"))?;
            }
            "%FILENAME%" => pkg.filename = line.to_string(),
            "%DEPENDS%" => pkg.depends.push(line.to_string()),
            "%PROVIDES%" => pkg.provides.push(line.to_string()),
            "%CONFLICTS%" => pkg.conflicts.push(line.to_string()),
            "%REPLACES%" => pkg.replaces.push(line.to_string()),
            "%OPTDEPENDS%" => pkg.optdepends.push(line.to_string()),
            "%GROUPS%" => pkg.groups.push(line.to_string()),
            "%MAKEDEPENDS%" => pkg.makedepends.push(line.to_string()),
            "%LICENSE%" => pkg.licenses.push(line.to_string()),
            _ => {}
        }
    }

    anyhow::ensure!(has_version, "Missing package version in repository {repo}");
    Ok(pkg)
}

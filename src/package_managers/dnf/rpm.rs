//! RPM database reads, header decoding, and native version and inventory queries.

mod evr;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags};
use zerocopy::{FromBytes, Immutable, KnownLayout, big_endian::U32};

use super::{DnfPackageManager, InstalledPackage, RpmDatabaseObservation};
use crate::package_managers::dnf_advisory;

#[derive(Clone)]
pub(super) enum RpmDatabaseSource {
    System,
    #[cfg(test)]
    Fixture(PathBuf),
}

impl RpmDatabaseSource {
    pub(super) fn sqlite_path(&self) -> Result<Option<PathBuf>> {
        match self {
            Self::System => {
                // Resolve each observation against native configuration. A
                // live daemon can outlast an administrator's macro change.
                let output = DnfPackageManager::rpm_query(
                    ["--eval", "%{_db_backend}\t%{_dbpath}"],
                    std::time::Duration::from_secs(2),
                )
                .context("Could not read RPM database configuration")?;
                Self::parse(&output)
            }
            #[cfg(test)]
            Self::Fixture(path) => Ok(Some(path.clone())),
        }
    }

    pub(super) fn parse(output: &[u8]) -> Result<Option<PathBuf>> {
        let (backend, directory) = std::str::from_utf8(output)
            .context("RPM database configuration is not UTF-8")?
            .trim_end_matches('\n')
            .split_once('\t')
            .context("RPM database configuration must specify backend and path")?;
        if backend != "sqlite" {
            return Ok(None);
        }
        let path = Path::new(directory);
        anyhow::ensure!(
            path.is_absolute() && !directory.chars().any(char::is_control),
            "RPM database path must be an absolute path without control characters"
        );
        Ok(Some(path.join("rpmdb.sqlite")))
    }
}

/// RPM tag constants for parsing header entries
#[cfg(feature = "fedora")]
pub(super) mod rpm_tags {
    pub const NAME: u32 = 1000;
    pub const VERSION: u32 = 1001;
    pub const RELEASE: u32 = 1002;
    pub const EPOCH: u32 = 1003;
    pub const SUMMARY: u32 = 1004;
    pub const SIZE: u32 = 1009;
    pub const VENDOR: u32 = 1011;
    pub const LICENSE: u32 = 1014;
    pub const LONGSIZE: u32 = 5009;
    pub const ARCH: u32 = 1022;
}

// RPM header data types (librpm numbering): 1=CHAR 2=INT8 3=INT16 4=INT32
// 5=INT64 6=STRING 7=BIN 8=STRING_ARRAY 9=I18NSTRING. The parser matches on
// these numerals directly; see parse_rpm_header for the invariant table.

#[derive(Clone, Copy)]
pub(super) enum HeaderFields {
    Installed,
    Sbom,
    Size,
}

const MAX_EVR_BYTES: usize = 64 * 1024;

impl DnfPackageManager {
    pub(super) async fn compare_native_evrs(pairs: Vec<(String, String)>) -> Result<Vec<i32>> {
        if pairs.is_empty() {
            return Ok(Vec::new());
        }
        for (left, right) in &pairs {
            anyhow::ensure!(
                left.len() + right.len() + 2 <= MAX_EVR_BYTES,
                "Native RPM comparison input exceeds limit"
            );
            anyhow::ensure!(
                [left, right]
                    .iter()
                    .all(|value| !value.is_empty() && !value.chars().any(char::is_control)),
                "Invalid native comparison input"
            );
        }
        // Small comparisons no longer need I/O or a blocking worker. Keep
        // large advisory and catalog batches off the async executor.
        if pairs.len() <= 8 && pairs.iter().all(|(a, b)| a.len() + b.len() <= 512) {
            return Ok(evr::compare(&pairs));
        }
        Ok(tokio::task::spawn_blocking(move || evr::compare(&pairs)).await?)
    }

    // Differential test oracle only. Production comparisons never execute RPM.
    #[cfg(test)]
    async fn compare_evrs_via_rpm(pairs: &[(String, String)]) -> Result<Vec<i32>> {
        let mut results = Vec::with_capacity(pairs.len());
        let mut pairs = pairs.iter().peekable();
        while pairs.peek().is_some() {
            let mut input = String::new();
            let mut pair_count = 0;
            while let Some((left, right)) = pairs.peek() {
                let pair_bytes = left.len() + right.len() + 2;
                if input.len() + pair_bytes > MAX_EVR_BYTES {
                    anyhow::ensure!(pair_count > 0, "Native RPM comparison input exceeds limit");
                    break;
                }
                input.push_str(left);
                input.push('\n');
                input.push_str(right);
                input.push('\n');
                let _ = pairs.next();
                pair_count += 1;
            }
            let mut command = Self::rpm_query_command()?;
            command.env("OMG_EVR_PAIRS", input).args(["--eval", r#"%{lua:local left=nil; for value in string.gmatch(os.getenv("OMG_EVR_PAIRS"), "[^\n]+") do if left then print(string.format("%d\n",rpm.vercmp(left,value))); left=nil else left=value end end; if left then error("incomplete comparison") end}"#]);
            let output = Self::controlled_query_output(
                "RPM",
                command,
                std::time::Duration::from_mins(1),
                None,
            )
            .await?;
            let compared = std::str::from_utf8(&output)?
                .split_whitespace()
                .map(|value| match value {
                    "-1" => Ok(-1),
                    "0" => Ok(0),
                    "1" => Ok(1),
                    _ => Err(anyhow::anyhow!(
                        "Invalid native RPM version comparison result"
                    )),
                })
                .collect::<Result<Vec<_>>>()?;
            anyhow::ensure!(
                compared.len() == pair_count,
                "Incomplete native RPM version comparisons"
            );
            results.extend(compared);
        }
        Ok(results)
    }

    pub(super) fn read_rpm_name_index(
        path: &Path,
        selector: &str,
    ) -> Result<Vec<InstalledPackage>> {
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        connection.busy_timeout(std::time::Duration::ZERO)?;
        // A literal package name can also look like a qualified selector.
        // Read every plausible name in a single snapshot before matching.
        let name_arch = selector.rsplit_once('.').map(|(name, _)| name);
        let nevra_name = dnf_advisory::package_identity(selector)
            .ok()
            .map(|(name, _)| name);
        let mut statement = connection.prepare(
            "SELECT Name.key, Name.hnum, Packages.blob
             FROM Name LEFT JOIN Packages USING (hnum)
             WHERE Name.key IN (?1, ?2, ?3)",
        )?;
        let mut rows = statement.query(rusqlite::params![selector, name_arch, nevra_name])?;
        let mut headers = HashSet::new();
        let mut packages = Vec::new();
        while let Some(row) = rows.next()? {
            let name = row.get_ref(0)?.as_str()?;
            let header: i64 = row.get(1)?;
            let package = Self::parse_package_from_blob(row.get_ref(2)?.as_blob()?)?;
            anyhow::ensure!(
                package.name == name && headers.insert(header),
                "Inconsistent RPM name index"
            );
            if package.matches_selector(selector) {
                packages.push(package);
            }
        }
        Ok(packages)
    }

    /// Read RPM database, trying `SQLite` first then falling back to subprocess
    pub(super) fn read_rpm_database(
        db_path: Option<&Path>,
        observe_snapshot: bool,
    ) -> Result<(Vec<InstalledPackage>, Option<RpmDatabaseObservation>)> {
        if let Some(db_path) = db_path.filter(|path| path.exists()) {
            let identity = observe_snapshot
                .then(|| RpmDatabaseObservation::read(db_path))
                .flatten();
            // Opening another SQLite connection can chmod the WAL and change
            // its ctime even without a commit. Read through the observer so
            // the inventory and its commit generation share one connection.
            let result = if let Some(observation) = &identity {
                let connection = observation
                    .connection
                    .lock()
                    .map_err(|_| anyhow::anyhow!("RPM observer connection lock poisoned"))?;
                Self::read_rpm_sqlite_connection(&connection)
            } else {
                Self::read_rpm_sqlite(db_path)
            };
            match result {
                Ok(packages) => return Ok((packages, identity)),
                Err(e) => {
                    tracing::warn!("SQLite access failed: {e:#}, falling back to rpm -qa");
                }
            }
        }

        // Fallback to subprocess for BDB/NDB systems or when SQLite fails
        Ok((Self::read_rpm_via_query()?, None))
    }

    /// Parse installed packages using `rpm -qa` subprocess
    ///
    /// Fallback for systems without `SQLite` RPM database (`BerkeleyDB`, `NDB`).
    fn read_rpm_via_query() -> Result<Vec<InstalledPackage>> {
        let output = Self::rpm_query(
            [
                "-qa",
                "--queryformat",
                "%{NAME}\t%{VERSION}\t%{RELEASE}\t%{EPOCHNUM}\t%{ARCH}\t%{SUMMARY}\n",
            ],
            std::time::Duration::from_mins(1),
        )?;

        Self::parse_rpm_qa_output(&output)
    }

    fn parse_rpm_qa_output(output: &[u8]) -> Result<Vec<InstalledPackage>> {
        let mut packages = Vec::with_capacity(2048);
        for line in output.split(|&byte| byte == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if !line.is_empty() {
                packages.push(Self::parse_rpm_qa_line(line)?);
            }
        }
        Ok(packages)
    }

    pub(super) fn rpm_query_command() -> Result<tokio::process::Command> {
        let mut command =
            tokio::process::Command::from(crate::core::privilege::system_command("rpm")?);
        // Exclude caller macros and preserve the system macro configuration.
        command.env("HOME", "/").env("LC_ALL", "C");
        Ok(command)
    }

    fn rpm_query<const N: usize>(
        arguments: [&str; N],
        deadline: std::time::Duration,
    ) -> Result<Vec<u8>> {
        let mut command = Self::rpm_query_command()?;
        command.args(arguments);
        crate::cli::tea::run_blocking_future(Self::controlled_query_output(
            "RPM", command, deadline, None,
        ))?
    }

    pub(super) fn validate_rpm_identity(
        name: &str,
        version: &str,
        release: &str,
        arch: &str,
    ) -> Result<()> {
        let fields = [name, version, release, arch];
        // Legacy RPM databases keep imported keys without an architecture.
        let fields = if name == "gpg-pubkey" && arch.is_empty() {
            &fields[..3]
        } else {
            &fields[..]
        };
        anyhow::ensure!(
            !fields.contains(&"(none)"),
            "Incomplete RPM package identity"
        );
        anyhow::ensure!(
            !version.contains(':'),
            "Unexpected epoch in RPM VERSION tag"
        );
        Self::validate_versioned_fields(fields)
    }

    pub(super) fn rpm_epoch(value: &str) -> Result<u32> {
        anyhow::ensure!(
            value.as_bytes().first().is_some_and(u8::is_ascii_digit),
            "Invalid RPM epoch"
        );
        value.parse().context("Malformed RPM epoch")
    }

    pub(super) fn parse_rpm_qa_line(line: &[u8]) -> Result<InstalledPackage> {
        // Only the free-form summary can include tabs or non-UTF-8 bytes.
        let mut fields = line.splitn(6, |&byte| byte == b'\t');
        let [
            Some(name),
            Some(version),
            Some(release),
            Some(epoch),
            Some(arch),
            Some(summary),
        ] = std::array::from_fn(|_| fields.next())
        else {
            anyhow::bail!("malformed rpm -qa output: expected 6 fields");
        };
        let name = std::str::from_utf8(name)?;
        let version = std::str::from_utf8(version)?;
        let release = std::str::from_utf8(release)?;
        let epoch = Self::rpm_epoch(std::str::from_utf8(epoch)?)?;
        let arch = std::str::from_utf8(arch)?;
        let arch = if name == "gpg-pubkey" && arch == "(none)" {
            ""
        } else {
            arch
        };
        Self::validate_rpm_identity(name, version, release, arch)?;
        Ok(InstalledPackage {
            name: name.to_owned(),
            version: if epoch == 0 {
                version.to_owned()
            } else {
                format!("{epoch}:{version}")
            },
            release: release.to_owned(),
            architecture: arch.to_owned(),
            summary: String::from_utf8_lossy(summary).into_owned(),
        })
    }

    /// Database blobs omit the magic/reserved prefix used in RPM archive headers.
    /// All entries are validated, but only the package fields are retained.
    pub(super) fn parse_rpm_header(blob: &[u8]) -> Result<HashMap<u32, &[u8]>> {
        Self::parse_selected_header(blob, HeaderFields::Installed)
    }

    // Keep optional metadata failures scoped to the caller requesting it.
    pub(super) fn parse_selected_header(
        blob: &[u8],
        fields: HeaderFields,
    ) -> Result<HashMap<u32, &[u8]>> {
        const MAX_HEADER_ENTRIES: u32 = 100_000;

        #[derive(FromBytes, KnownLayout, Immutable)]
        #[repr(C)]
        struct HeaderIntro {
            num_entries: U32,
            data_size: U32,
        }

        #[derive(FromBytes, KnownLayout, Immutable)]
        #[repr(C)]
        struct IndexEntry {
            tag: U32,
            tag_type: U32,
            offset: [u8; 4],
            count: U32,
        }

        if blob.len() < size_of::<HeaderIntro>() {
            anyhow::bail!("RPM header too short");
        }
        let (intro_bytes, rest) = blob.split_at(size_of::<HeaderIntro>());
        let intro = HeaderIntro::ref_from_bytes(intro_bytes).expect("intro length checked above");
        let num_entries = intro.num_entries.get();
        anyhow::ensure!(num_entries > 0, "RPM database header must contain entries");
        anyhow::ensure!(
            num_entries <= MAX_HEADER_ENTRIES,
            "RPM header declares {num_entries} entries (limit {MAX_HEADER_ENTRIES})"
        );
        let data_size = intro.data_size.get() as usize;

        let entries_len = num_entries as usize * size_of::<IndexEntry>();
        // The data area starts immediately after the index (librpm layout);
        // deriving it from the tail would let appended bytes shift the
        // payload window and satisfy string terminators outside the
        // declared region.
        let data_start = entries_len;
        anyhow::ensure!(
            data_start
                .checked_add(data_size)
                .is_some_and(|end| end <= rest.len()),
            "RPM header truncated"
        );

        let payload = &rest[data_start..data_start + data_size];
        let mut tags = HashMap::with_capacity(6);
        for chunk in rest[..data_start].chunks_exact(size_of::<IndexEntry>()) {
            let entry =
                IndexEntry::ref_from_bytes(chunk).expect("chunk length checked by chunks_exact");
            let tag = entry.tag.get();
            let tag_type = entry.tag_type.get();
            let count = entry.count.get() as usize;

            if matches!(
                tag,
                rpm_tags::NAME | rpm_tags::VERSION | rpm_tags::RELEASE | rpm_tags::ARCH
            ) {
                anyhow::ensure!(
                    tag_type == 6 && count == 1,
                    "RPM identity tag {tag} must be a single string"
                );
            }
            if tag == rpm_tags::EPOCH {
                anyhow::ensure!(
                    tag_type == 4 && count == 1,
                    "RPM EPOCH identity tag must be a single INT32"
                );
            }

            anyhow::ensure!(
                (1..=9).contains(&tag_type),
                "RPM tag {tag} has unsupported type {tag_type}"
            );
            anyhow::ensure!(
                tag_type != 6 || count == 1,
                "RPM string tag {tag} must have count 1, got {count}"
            );

            let rel = i32::from_be_bytes(entry.offset);
            anyhow::ensure!(rel >= 0, "RPM tag {tag} has negative data offset {rel}");
            let base = rel as usize;
            anyhow::ensure!(
                base < payload.len(),
                "RPM tag {tag} data offset outside payload"
            );

            // Region length this tag occupies inside the payload.
            let region: usize = match tag_type {
                1 | 2 => count.saturating_mul(1),
                3 => count.saturating_mul(2),
                4 => count.saturating_mul(4),
                5 => count.saturating_mul(8),
                7 => count,
                6 | 8 | 9 => {
                    let last = count.checked_sub(1).context("RPM string array is empty")?;
                    memchr::memchr_iter(0, &payload[base..])
                        .nth(last)
                        .ok_or_else(|| anyhow::anyhow!("RPM tag {tag} string missing terminator"))?
                }
                _ => unreachable!("type range validated above"),
            };

            let abs_end = base
                .checked_add(region)
                .ok_or_else(|| anyhow::anyhow!("RPM tag {tag} data region overflows"))?;
            anyhow::ensure!(
                abs_end <= payload.len(),
                "RPM tag {tag} data region exceeds payload"
            );

            let extra_type = match (fields, tag) {
                (HeaderFields::Sbom, rpm_tags::VENDOR | rpm_tags::LICENSE) => Some(6),
                (HeaderFields::Size, rpm_tags::SIZE) => Some(4),
                (HeaderFields::Size, rpm_tags::LONGSIZE) => Some(5),
                _ => None,
            };
            if let Some(expected) = extra_type {
                anyhow::ensure!(
                    tag_type == expected && count == 1,
                    "RPM inventory tag {tag} must be a singleton of type {expected}"
                );
            }
            if extra_type.is_some()
                || (matches!(fields, HeaderFields::Installed) && tag == rpm_tags::SUMMARY)
                || matches!(
                    tag,
                    rpm_tags::NAME
                        | rpm_tags::VERSION
                        | rpm_tags::RELEASE
                        | rpm_tags::EPOCH
                        | rpm_tags::ARCH
                )
            {
                let previous = tags.insert(tag, &payload[base..abs_end]);
                anyhow::ensure!(
                    previous.is_none() || tag == rpm_tags::SUMMARY,
                    "Duplicate RPM identity tag {tag}"
                );
            }
        }

        Ok(tags)
    }

    /// Parse an RPM blob into an `InstalledPackage`
    ///
    /// Extracts name, version, release, and summary from the RPM header blob.
    /// Installation reason is loaded from DNF's system-state query.
    pub(super) fn parse_package_from_blob(blob: &[u8]) -> Result<InstalledPackage> {
        Self::package_from_tags(&Self::parse_rpm_header(blob)?)
    }

    pub(super) fn package_from_tags(tags: &HashMap<u32, &[u8]>) -> Result<InstalledPackage> {
        // An invalid identity must never be silently changed by lossy decoding.
        let identity = |tag: u32| -> Result<String> {
            let data = tags.get(&tag).copied().unwrap_or_default();
            Ok(std::str::from_utf8(data)
                .context("Invalid UTF-8 in RPM identity")?
                .to_owned())
        };
        let name = identity(rpm_tags::NAME)?;

        let epoch = tags
            .get(&rpm_tags::EPOCH)
            .map(|bytes| {
                let bytes: [u8; 4] = (*bytes).try_into().context("Malformed RPM EPOCH tag")?;
                Ok::<_, anyhow::Error>(u32::from_be_bytes(bytes))
            })
            .transpose()?
            .unwrap_or(0);
        let version = identity(rpm_tags::VERSION)?;
        let release = identity(rpm_tags::RELEASE)?;
        let architecture = identity(rpm_tags::ARCH)?;
        Self::validate_rpm_identity(&name, &version, &release, &architecture)?;
        Ok(InstalledPackage {
            name,
            version: if epoch == 0 {
                version
            } else {
                format!("{epoch}:{version}")
            },
            release,
            architecture,
            summary: tags
                .get(&rpm_tags::SUMMARY)
                .and_then(|data| data.split(|&byte| byte == 0).next())
                .map(|data| String::from_utf8_lossy(data).into_owned())
                .unwrap_or_default(),
        })
    }

    /// Read RPM database directly from `SQLite` (Fedora 33+, RHEL 9+)
    ///
    /// Opens the configured database in read-only mode and parses
    /// RPM header blobs from the `Packages` table without a subprocess.
    pub(super) fn read_rpm_sqlite(db_path: &Path) -> Result<Vec<InstalledPackage>> {
        Self::read_rpm_sqlite_connection(&Self::open_rpm_sqlite(db_path)?)
    }

    pub(super) fn open_rpm_sqlite(db_path: &Path) -> Result<Connection> {
        Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .context("Failed to open RPM SQLite database")
    }

    pub(super) fn read_rpm_sqlite_connection(conn: &Connection) -> Result<Vec<InstalledPackage>> {
        Self::read_header_rows(conn, |blob| Self::parse_package_from_blob(blob).map(Some))
    }

    pub(super) fn read_header_rows<T>(
        conn: &Connection,
        mut parse: impl FnMut(&[u8]) -> Result<Option<T>>,
    ) -> Result<Vec<T>> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;

        let mut stmt = conn.prepare("SELECT blob FROM Packages ORDER BY hnum")?;
        let mut packages = Vec::with_capacity(2048);

        let mut rows = stmt.query([])?;
        let mut row_number = 0_usize;
        while let Some(row) = rows.next()? {
            row_number += 1;
            let blob = row.get_ref(0)?.as_blob()?;
            let pkg = parse(blob).with_context(|| {
                format!(
                    "Malformed RPM header in Packages table (row {}, {} packages decoded before the failure)",
                    row_number,
                    packages.len()
                )
            })?;
            if let Some(pkg) = pkg {
                packages.push(pkg);
            }
        }

        tracing::debug!("Loaded {} packages from SQLite database", packages.len());
        Ok(packages)
    }
}

#[cfg(test)]
mod identity_tests;

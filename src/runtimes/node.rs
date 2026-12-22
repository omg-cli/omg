//! Downloads Node.js releases and checks their publisher-signed checksums.

use crate::core::http::BoundedResponseExt;
use anyhow::{Context, Result};
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};

use super::common::{
    activate_version_with_lease, begin_download, begin_staged_install, complete_staged_install,
    download_with_progress, normalize_version, print_already_installed, print_installed,
    print_using,
};
use crate::{cli::style, core::http::download_client};

#[cfg(feature = "pgp")]
use super::common::parse_sha256_digest;

const NODE_DIST_URL: &str = "https://nodejs.org/dist";

#[cfg(feature = "pgp")]
const NODE_RELEASE_FINGERPRINTS: [&str; 8] = [
    "108F52B48DB57BB0CC439B2997B01419BD92F80A",
    "5BE8A3F6C8A5C01D106C0AD820B1A390B168D356",
    "655F3B5C1FB3FA8D1A0CA6BDE4A7D232B936D2FD",
    "890C08DB8579162FEE0DF9DB8BEAB4DFCF555EF4",
    "A363A499291CBBC940DD62E41F10027AF002F8B0",
    "C82FA3AE1CBEDC6BE46B9360C43CEC45C17AB93C",
    "CC68F5A3106FF448322E48ED27F5E38D5B0A215F",
    "DD792F5973C6DE52C432CBDAC77ABFA00DDBF2B7",
];

#[cfg(feature = "pgp")]
fn node_release_verifier() -> Result<crate::core::security::pgp::PgpVerifier> {
    crate::core::security::pgp::PgpVerifier::from_public_key_bytes(
        include_bytes!("keys/node-release-keys.asc"),
        &NODE_RELEASE_FINGERPRINTS,
    )
    .context("Cannot load pinned Node release certificates")
}

#[cfg(feature = "pgp")]
fn checksum_for_filename(text: &str, filename: &str, source: &str) -> Result<String> {
    let mut matches = text.lines().filter_map(|line| {
        let mut parts = line.split_whitespace();
        let digest = parts.next()?;
        let name = parts.next()?;
        (name == filename && parts.next().is_none()).then_some(digest)
    });
    let digest = matches
        .next()
        .ok_or_else(|| anyhow::anyhow!("Checksum not found for {filename}"))?;
    anyhow::ensure!(
        matches.next().is_none(),
        "Duplicate checksum entries found for {filename}"
    );
    parse_sha256_digest(digest, source)
}

/// Node.js version info from nodejs.org.
///
/// Parsed once at the network boundary; `lts` is decoded into [`LtsStatus`]
/// instead of leaking the vendor's bool-or-string JSON shape.
#[derive(Debug, Deserialize)]
pub(crate) struct NodeVersion {
    pub(crate) version: String,
    lts: LtsStatus,
}

/// The `lts` field of a nodejs.org index entry: a codename string for LTS
/// releases, or `false` otherwise. Parsed explicitly so the vendor's
/// bool-or-string shape never leaks past the boundary.
#[derive(Debug)]
enum LtsStatus {
    Lts(String),
    NotLts,
}

impl<'de> Deserialize<'de> for LtsStatus {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct LtsVisitor;

        impl serde::de::Visitor<'_> for LtsVisitor {
            type Value = LtsStatus;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an LTS codename string or false")
            }

            fn visit_bool<E: serde::de::Error>(self, flag: bool) -> Result<Self::Value, E> {
                if flag {
                    return Err(E::invalid_value(serde::de::Unexpected::Bool(true), &self));
                }
                Ok(LtsStatus::NotLts)
            }

            fn visit_str<E: serde::de::Error>(self, name: &str) -> Result<Self::Value, E> {
                if name.trim().is_empty() {
                    return Ok(LtsStatus::NotLts);
                }
                Ok(LtsStatus::Lts(name.to_owned()))
            }
        }

        deserializer.deserialize_any(LtsVisitor)
    }
}

impl LtsStatus {
    fn codename(&self) -> Option<&str> {
        match self {
            LtsStatus::Lts(name) => Some(name),
            LtsStatus::NotLts => None,
        }
    }
}

/// Node.js runtime manager
pub(crate) struct NodeManager {
    security: super::security::RuntimeSecurity,
    versions_dir: PathBuf,
    client: &'static reqwest::Client,
}

impl NodeManager {
    pub fn new() -> Self {
        Self {
            security: super::security::RuntimeSecurity::default(),
            versions_dir: super::DATA_DIR.join("versions/node"),
            client: download_client(),
        }
    }

    pub async fn list_available(&self) -> Result<Vec<NodeVersion>> {
        let url = format!("{NODE_DIST_URL}/index.json");

        self.client
            .get(&url)
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await
            .context("Failed to fetch Node.js version list. Check your internet connection.")?
            .error_for_status()
            .context("Node.js version list request failed")?
            .bounded_json()
            .await
            .context("Failed to parse Node.js version list from nodejs.org")
    }

    /// Resolve version alias (latest, lts, lts/<codename>) to an actual
    /// version number
    pub async fn resolve_alias(&self, alias: &str) -> Result<String> {
        let alias = normalize_version(alias);

        let result = match alias.as_str() {
            "latest" => {
                let versions = self.list_available().await?;
                versions
                    .iter()
                    .find_map(stable_version)
                    .map(str::to_owned)
                    .ok_or_else(|| anyhow::anyhow!("No Node.js versions found upstream"))?
            }
            "lts" => {
                let versions = self.list_available().await?;
                versions
                    .iter()
                    .filter(|v| v.lts.codename().is_some())
                    .find_map(stable_version)
                    .map(str::to_owned)
                    .ok_or_else(|| anyhow::anyhow!("No LTS version found"))?
            }
            _ => match alias.strip_prefix("lts/") {
                Some(codename) => {
                    let versions = self.list_available().await?;
                    find_lts_codename(&versions, codename)
                        .map(str::to_owned)
                        .ok_or_else(|| {
                            anyhow::anyhow!("No Node.js LTS release with codename '{codename}'")
                        })?
                }
                None => alias,
            },
        };

        Ok(result)
    }

    /// Download, verify, extract, and execution-test Node.js before publication.
    pub async fn install(&self, version: &str) -> Result<()> {
        let version = self.resolve_alias(version).await?;
        let version = self.resolve_requested_version(&version).await?;
        crate::core::security::validate_runtime_version(&version)?;
        let version_dir = self.versions_dir.join(&version);

        if crate::runtimes::common::is_valid_version_dir(&version_dir) {
            print_already_installed("Node.js", &version);
            return self.use_version(&version);
        }

        println!(
            "{} Installing Node.js {}...\n",
            style::runtime("OMG"),
            style::caution(&version)
        );

        let filename = format!("node-v{version}-{}.tar.xz", node_platform()?);
        let url = format!("{NODE_DIST_URL}/v{version}/{filename}");

        fs::create_dir_all(&self.versions_dir)?;

        // A vendor checksum is required before installing a downloaded runtime.
        let checksum = self.fetch_checksum(&version, &filename).await?;

        println!("{} Downloading {}...", style::informative("→"), filename);
        let download = begin_download(&self.versions_dir)?;
        let download_path = download.path().join(&filename);
        download_with_progress(self.client, &url, &download_path, &checksum).await?;

        println!("{} Extracting (pure Rust)...", style::informative("→"));
        let publisher =
            super::security::record_download("node", &version, &version_dir, &download_path, &url)?;
        let staging = begin_staged_install(&self.versions_dir)?;
        let staging = super::common::extract_tar_xz_staged(&download_path, staging, 1).await?;
        self.publish_install(&staging, &version).await?;
        publisher.commit();

        print_installed("Node.js", &version);
        self.use_version(&version)?;

        Ok(())
    }

    async fn publish_install(&self, staging: &tempfile::TempDir, version: &str) -> Result<()> {
        super::common::require_regular_file(&staging.path().join("bin/node"))?;
        let admission = self
            .security
            .prepare_staged(
                "node",
                version,
                staging.path(),
                &self.versions_dir.join(version),
            )
            .context("Failed to review staged Node.js runtime")?;
        admission.before_execution(staging.path())?;
        let directory =
            fs::canonicalize(staging.path()).context("Failed to resolve Node.js candidate")?;
        probe_node(&directory, version, std::time::Duration::from_secs(5)).await?;
        complete_staged_install(staging, &self.versions_dir.join(version), version)
    }

    /// Resolve a partial version request (`20`, `20.1`) to the newest matching
    /// nodejs.org release, falling back to the best matching locally installed
    /// version when upstream metadata is unreachable (offline selection).
    /// Exact and non-numeric requests pass through unchanged, preserving the
    /// already-installed fast path and the existing not-found UX.
    async fn resolve_requested_version(&self, version: &str) -> Result<String> {
        if !crate::runtimes::common::is_partial_version(version) {
            return Ok(version.to_owned());
        }
        match self.list_available().await {
            Ok(available) => Ok(crate::runtimes::resolve_version_request(
                &available_version_names(&available),
                version,
            )),
            Err(upstream_err) => {
                if let Ok(installed) = self.list_installed() {
                    let matched = crate::runtimes::resolve_version_request(&installed, version);
                    if matched != version && installed.iter().any(|v| v == &matched) {
                        tracing::warn!(
                            requested = version,
                            selected = %matched,
                            error = %upstream_err,
                            "Upstream Node.js index unavailable; using best locally installed match"
                        );
                        return Ok(matched);
                    }
                }
                Err(upstream_err)
            }
        }
    }

    /// Authenticate the publisher before selecting its exact archive checksum.
    #[cfg(feature = "pgp")]
    async fn fetch_checksum(&self, version: &str, filename: &str) -> Result<String> {
        let verifier = node_release_verifier()?;
        let url = format!("{NODE_DIST_URL}/v{version}/SHASUMS256.txt.asc");
        let signed = crate::core::http::fetch_metadata_text_limited(self.client, &url, 1024 * 1024)
            .await
            .context("Failed to fetch Node.js checksum manifest")?;
        let plaintext = verifier.verify_cleartext_memory(signed.as_bytes(), 1024 * 1024)
            .context("Node checksum manifest is not authenticated by a currently trusted releaser; update OMG's reviewed release keys if the signing authority changed")?;
        let text =
            std::str::from_utf8(&plaintext).context("Authenticated Node manifest is not UTF-8")?;
        checksum_for_filename(text, filename, &url)
    }

    #[cfg(not(feature = "pgp"))]
    fn fetch_checksum(
        &self,
        _version: &str,
        _filename: &str,
    ) -> std::future::Ready<Result<String>> {
        std::future::ready(Err(anyhow::anyhow!(
            "Authenticated Node installation requires an OMG build with PGP support (installation root: {})",
            self.versions_dir.display()
        )))
    }

    /// Switch to a specific version
    pub fn use_version(&self, version: &str) -> Result<()> {
        let version = normalize_version(version);
        crate::core::security::validate_runtime_version(&version)?;
        let lease = super::common::try_lock_runtime_file(&self.versions_dir, ".mutation.lock")?;
        let version_dir = self.versions_dir.join(&version);
        anyhow::ensure!(
            super::common::is_valid_version_dir(&version_dir),
            "Node.js version {version} is not installed as a valid directory"
        );
        super::common::require_regular_file(&version_dir.join("bin/node"))?;
        let admission = self
            .security
            .installed(
                "node",
                &self.versions_dir.join(&version),
                super::security::ReviewMode::FreshAttended,
            )
            .context("Failed to review installed Node.js runtime")?;
        admission.verify(&self.versions_dir.join(&version))?;
        smoke_node(&version_dir, &version)?;
        activate_version_with_lease(&self.versions_dir, &version, Path::new("bin/node"), &lease)?;
        print_using("Node.js", &version, &self.versions_dir.join("current/bin"));
        Ok(())
    }

    /// Remove an installed version. Refuses the active version.
    pub fn uninstall(&self, version: &str) -> Result<()> {
        let version = normalize_version(version);
        super::common::uninstall_version(&self.versions_dir, &version)
    }
}

fn smoke_node(version_dir: &Path, expected: &str) -> Result<()> {
    let directory = fs::canonicalize(version_dir).context("Failed to resolve Node.js candidate")?;
    let expected = expected.to_owned();
    crate::cli::tea::run_blocking_future(async move {
        probe_node(&directory, &expected, std::time::Duration::from_secs(5)).await
    })?
}

#[cfg(any(target_os = "macos", test))]
mod terminal_group {
    use anyhow::{Context, Result, ensure};

    pub(super) const CAPACITY: usize = 16;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) struct Identity {
        pub pid: u32,
        pub pgid: u32,
        pub ppid: u32,
        pub uid: u32,
        pub ruid: u32,
        pub start_sec: u64,
        pub start_usec: u64,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) enum State {
        Zombie,
        Other(u32),
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) struct Member {
        pub identity: Identity,
        pub state: State,
    }

    #[derive(Debug)]
    pub(super) struct OwnedLeader(Identity);

    pub(super) fn member_count(count: i32) -> Result<usize> {
        let count = usize::try_from(count).context("Failed to list Node.js probe group")?;
        ensure!(
            count > 0 && count < CAPACITY,
            "Incomplete Node.js probe group observation"
        );
        Ok(count)
    }

    pub(super) fn info_size(actual: i32, expected: usize) -> Result<()> {
        ensure!(
            usize::try_from(actual).ok() == Some(expected),
            "Incomplete Node.js probe process identity"
        );
        Ok(())
    }

    pub(super) fn validate_member(member: &Member, pid: i32, pgid: i32) -> Result<()> {
        let identity = member.identity;
        ensure!(pid > 0 && pgid > 0, "Invalid Node.js probe process ID");
        ensure!(
            identity.pid == u32::try_from(pid)? && identity.pgid == u32::try_from(pgid)?,
            "Node.js probe process identity changed"
        );
        ensure!(
            identity.start_sec > 0 && identity.start_usec < 1_000_000,
            "Invalid Node.js probe process start time"
        );
        Ok(())
    }

    pub(super) fn capture_owned(
        member: Member,
        pgid: i32,
        parent: u32,
        uid: u32,
        ruid: u32,
    ) -> Result<OwnedLeader> {
        validate_member(&member, pgid, pgid)?;
        ensure!(
            member.identity.ppid == parent
                && member.identity.uid == uid
                && member.identity.ruid == ruid,
            "Node.js probe leader is not owned by this caller"
        );
        // Initial status may be live or already zombie; identity pins the
        // direct child, while later complete observations prove terminal state.
        Ok(OwnedLeader(member.identity))
    }

    fn observation(owned: &OwnedLeader, members: &[Member]) -> Result<Vec<Member>> {
        member_count(i32::try_from(members.len())?)?;
        let mut members = members.to_vec();
        members.sort_unstable_by_key(|member| member.identity.pid);
        ensure!(
            members
                .windows(2)
                .all(|pair| pair[0].identity.pid != pair[1].identity.pid),
            "Duplicate Node.js probe group member"
        );
        for member in &members {
            validate_member(
                member,
                i32::try_from(member.identity.pid)?,
                i32::try_from(owned.0.pgid)?,
            )?;
            ensure!(
                member.state == State::Zombie,
                "Node.js probe group still has a nonterminal member"
            );
            ensure!(
                member.identity.uid == owned.0.uid && member.identity.ruid == owned.0.ruid,
                "Node.js probe group has a foreign owner"
            );
        }
        ensure!(
            members.iter().any(|member| member.identity == owned.0),
            "Owned Node.js probe leader is missing or changed"
        );
        Ok(members)
    }

    pub(super) fn verify(
        owned: Result<&OwnedLeader, &anyhow::Error>,
        first: &[Member],
        second: &[Member],
    ) -> Result<()> {
        let owned = owned
            .map_err(|error| anyhow::anyhow!("Node.js probe ownership unavailable: {error:#}"))?;
        let census = |stage| {
            format!(
                "stage={stage} owned={:?} first_count={} second_count={} first_truncated={} second_truncated={} first={:?} second={:?}",
                owned.0,
                first.len(),
                second.len(),
                first.len() > CAPACITY,
                second.len() > CAPACITY,
                &first[..first.len().min(CAPACITY)],
                &second[..second.len().min(CAPACITY)],
            )
        };
        let observed_first = observation(owned, first).with_context(|| census("first"))?;
        let observed_second = observation(owned, second).with_context(|| census("second"))?;
        (|| {
            ensure!(
                observed_first == observed_second,
                "Node.js probe group changed between observations"
            );
            Ok(())
        })()
        .with_context(|| census("comparison"))
    }

    #[cfg(target_os = "macos")]
    pub(super) fn verify_no_descendants(
        owned: Result<&OwnedLeader, &anyhow::Error>,
        first: &[Member],
        second: &[Member],
    ) -> Result<()> {
        verify(owned, first, second)?;
        ensure!(
            first.len() == 1 && second.len() == 1,
            "Node.js probe descendant absence was not proven: first_count={} second_count={}",
            first.len(),
            second.len()
        );
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub(super) mod macos {
        use super::*;
        use nix::libc;

        fn read_member(pid: i32, pgid: i32) -> Result<Member> {
            let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
            let size = std::mem::size_of::<libc::proc_bsdinfo>();
            // SAFETY: the pointer targets a writable typed buffer of exactly
            // the supplied byte size. Arg 1 admits the unreaped zombie leader.
            let actual = unsafe {
                libc::proc_pidinfo(
                    pid,
                    libc::PROC_PIDTBSDINFO,
                    1,
                    info.as_mut_ptr().cast(),
                    i32::try_from(size)?,
                )
            };
            info_size(actual, size)?;
            // SAFETY: only an exact-sized successful BSDINFO response is read.
            let info = unsafe { info.assume_init() };
            let member = Member {
                identity: Identity {
                    pid: info.pbi_pid,
                    pgid: info.pbi_pgid,
                    ppid: info.pbi_ppid,
                    uid: info.pbi_uid,
                    ruid: info.pbi_ruid,
                    start_sec: info.pbi_start_tvsec,
                    start_usec: info.pbi_start_tvusec,
                },
                state: if info.pbi_status == libc::SZOMB {
                    State::Zombie
                } else {
                    State::Other(info.pbi_status)
                },
            };
            validate_member(&member, pid, pgid)?;
            Ok(member)
        }

        #[cfg(test)]
        pub(in crate::runtimes::node) fn diagnostic_member(pid: i32, pgid: i32) -> Result<Member> {
            read_member(pid, pgid)
        }

        #[cfg(test)]
        pub(in crate::runtimes::node) fn diagnostic_snapshot(pgid: i32) -> Result<Vec<Member>> {
            snapshot(pgid)
        }

        pub(in crate::runtimes::node) fn capture(pgid: i32) -> Result<OwnedLeader> {
            // SAFETY: these identity queries have no arguments or pointers.
            let (uid, ruid) = unsafe { (libc::geteuid(), libc::getuid()) };
            capture_owned(
                read_member(pgid, pgid)?,
                pgid,
                std::process::id(),
                uid,
                ruid,
            )
        }

        fn snapshot(pgid: i32) -> Result<Vec<Member>> {
            let mut pids = [0_i32; CAPACITY];
            let bytes = i32::try_from(std::mem::size_of_val(&pids))?;
            // SAFETY: initialized PID buffer, with its capacity supplied in
            // bytes. libproc returns a PID count, not a byte count.
            let count = unsafe { libc::proc_listpgrppids(pgid, pids.as_mut_ptr().cast(), bytes) };
            let count = member_count(count)?;
            pids[..count]
                .iter()
                .map(|&pid| read_member(pid, pgid))
                .collect()
        }

        pub(in crate::runtimes::node) fn prove(
            owned: &Result<OwnedLeader>,
            pgid: i32,
        ) -> Result<()> {
            // Fail closed before querying a group if initial ownership failed.
            let leader = owned.as_ref().map_err(|error| {
                anyhow::anyhow!("Node.js probe ownership unavailable: {error:#}")
            })?;
            let first = snapshot(pgid)?;
            let second = snapshot(pgid)?;
            verify(Ok(leader), &first, &second)
        }

        pub(in crate::runtimes::node) fn prove_no_descendants(
            owned: &Result<OwnedLeader>,
            pgid: i32,
        ) -> Result<()> {
            let leader = owned.as_ref().map_err(|error| {
                anyhow::anyhow!("Node.js probe ownership unavailable: {error:#}")
            })?;
            let first = snapshot(pgid)?;
            let second = snapshot(pgid)?;
            verify_no_descendants(Ok(leader), &first, &second)
        }
    }
}

fn node_probe_exit_observed(group: nix::unistd::Pid) -> Result<bool> {
    use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
    let pid = Pid::from_raw(group.as_raw()).context("Invalid Node.js probe process ID")?;
    Ok(waitid(
        WaitId::Pid(pid),
        WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
    )
    .context("Failed to observe Node.js probe exit")?
    .is_some())
}

async fn observe_node_probe_exit(group: nix::unistd::Pid) -> Result<()> {
    while !node_probe_exit_observed(group)? {
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
async fn observe_node_probe_group_cleanup(
    group: nix::unistd::Pid,
    owned_leader: &Result<terminal_group::OwnedLeader>,
    observation_end: tokio::time::Instant,
) -> Result<()> {
    loop {
        match terminal_group::macos::prove_no_descendants(owned_leader, group.as_raw()) {
            Ok(()) => return Ok(()),
            Err(error) if tokio::time::Instant::now() >= observation_end => return Err(error),
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(2)).await,
        }
    }
}

async fn probe_node(directory: &Path, expected: &str, deadline: std::time::Duration) -> Result<()> {
    probe_node_with_signals(
        directory,
        expected,
        deadline,
        |group| nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGKILL),
        tokio::process::Child::start_kill,
    )
    .await
}

async fn probe_node_with_signals(
    directory: &Path,
    expected: &str,
    deadline: std::time::Duration,
    signal_group: impl FnOnce(nix::unistd::Pid) -> nix::Result<()>,
    signal_leader: impl FnOnce(&mut tokio::process::Child) -> std::io::Result<()>,
) -> Result<()> {
    use std::process::Stdio;
    use tokio::io::AsyncReadExt as _;

    const OUTPUT_LIMIT: u64 = 4096;
    let binary = directory.join("bin/node");
    let mut command = std::process::Command::new(&binary);
    super::common::harden_untrusted_runtime_command(&mut command, directory);
    command
        .arg("--version")
        .current_dir(directory)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut command = tokio::process::Command::from(command);
    command.process_group(0).kill_on_drop(true);
    let probe_end = tokio::time::Instant::now() + deadline;
    let startup_end =
        probe_end.min(tokio::time::Instant::now() + std::time::Duration::from_millis(100));
    // A concurrent fork can briefly retain a just-closed executable writer.
    let mut child = loop {
        match command.spawn() {
            Ok(child) => break child,
            Err(error)
                if error.raw_os_error() == Some(nix::libc::ETXTBSY)
                    && tokio::time::Instant::now() < startup_end =>
            {
                tokio::time::sleep_until(
                    startup_end
                        .min(tokio::time::Instant::now() + std::time::Duration::from_millis(10)),
                )
                .await;
            }
            Err(error) => return Err(error).context("Failed to execute Node.js version probe"),
        }
    };
    let Some(id) = child.id() else {
        child
            .wait()
            .await
            .context("Failed to reap Node.js version probe")?;
        anyhow::bail!("Node.js version probe has no process ID");
    };
    let group = match i32::try_from(id) {
        Ok(group) => nix::unistd::Pid::from_raw(group),
        Err(error) => {
            child
                .kill()
                .await
                .context("Failed to terminate invalid Node.js probe process")?;
            return Err(error).context("Node.js probe process ID exceeded i32");
        }
    };
    #[cfg(target_os = "macos")]
    let owned_leader = terminal_group::macos::capture(group.as_raw());
    // Keep the leader unreaped until group cleanup. Its PID then cannot be
    // recycled while a descendant still holds a probe output pipe open.
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let read_output = |stream: std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send>>| async move {
        let mut bytes = Vec::new();
        stream
            .take(OUTPUT_LIMIT + 1)
            .read_to_end(&mut bytes)
            .await?;
        anyhow::ensure!(
            bytes.len() <= OUTPUT_LIMIT as usize,
            "Node.js version probe output exceeds {OUTPUT_LIMIT} bytes"
        );
        Ok::<_, anyhow::Error>(bytes)
    };
    let capture = tokio::time::timeout_at(probe_end, async {
        let stdout = stdout.context("Missing Node.js version probe stdout")?;
        let stderr = stderr.context("Missing Node.js version probe stderr")?;
        tokio::try_join!(
            read_output(Box::pin(stdout)),
            read_output(Box::pin(stderr)),
            observe_node_probe_exit(group)
        )
    })
    .await
    .context("Node.js version probe timed out")
    .and_then(std::convert::identity);

    // Every post-spawn path terminates the isolated group before reaping the
    // leader, including bounded-read failures and inherited-pipe timeouts.
    #[cfg(all(test, target_os = "macos"))]
    eprintln!(
        "NODE_MAC_CLEANUP_BEFORE group={group} owned_leader={owned_leader:?} snapshot={:?}",
        terminal_group::macos::diagnostic_snapshot(group.as_raw())
    );
    let cleanup_end = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    let observation_end = cleanup_end - std::time::Duration::from_millis(250);
    let group_signal = signal_group(group);
    #[cfg(all(test, target_os = "macos"))]
    eprintln!(
        "NODE_MAC_GROUP_SIGNAL group={group} result={group_signal:?} owned_leader={owned_leader:?}"
    );
    let leader_cleanup = if group_signal.is_err() && group_signal != Err(nix::errno::Errno::ESRCH) {
        node_probe_exit_observed(group).and_then(|terminal| {
            if terminal {
                Ok(())
            } else {
                signal_leader(&mut child).context("Failed to terminate Node.js probe leader")
            }
        })
    } else {
        Ok(())
    };
    let observer_cleanup = tokio::time::timeout_at(observation_end, observe_node_probe_exit(group))
        .await
        .context("Node.js probe exit observation timed out during cleanup")
        .and_then(std::convert::identity);
    let group_cleanup = match group_signal {
        Ok(()) | Err(nix::errno::Errno::ESRCH) => {
            #[cfg(target_os = "macos")]
            {
                match &observer_cleanup {
                    Ok(()) => {
                        observe_node_probe_group_cleanup(group, &owned_leader, observation_end)
                            .await
                            .context("Node.js probe descendant absence was not proven")
                    }
                    Err(error) => Err(anyhow::anyhow!(
                        "Node.js probe leader exit was not observed: {error:#}"
                    )),
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                Ok(())
            }
        }
        #[cfg(target_os = "macos")]
        Err(error @ nix::errno::Errno::EPERM) => {
            let proof = match &observer_cleanup {
                Ok(()) => terminal_group::macos::prove(&owned_leader, group.as_raw()),
                Err(error) => Err(anyhow::anyhow!(
                    "Node.js probe leader exit was not observed: {error:#}"
                )),
            };
            proof.with_context(|| {
                format!(
                    "Failed to terminate Node.js probe process group ({error}); terminal-state proof rejected"
                )
            })
        }
        Err(error) => Err(error).context("Failed to terminate Node.js probe process group"),
    };
    let status = tokio::time::timeout_at(cleanup_end, child.wait())
        .await
        .context("Node.js probe reap timed out during cleanup")
        .and_then(|status| status.context("Failed to reap Node.js version probe"));
    #[cfg(target_os = "macos")]
    let leader_cleanup = match leader_cleanup {
        Err(error)
            if group_signal == Err(nix::errno::Errno::EPERM)
                && group_cleanup.is_ok()
                && observer_cleanup.is_ok()
                && status.is_ok()
                && error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.raw_os_error() == Some(nix::libc::ESRCH)) =>
        {
            Ok(())
        }
        result => result,
    };
    let status = match group_cleanup
        .and(leader_cleanup)
        .and(observer_cleanup)
        .and(status)
    {
        Ok(status) => status,
        Err(error) => {
            return Err(match &capture {
                Err(capture_error) => error.context(format!(
                    "Node.js probe capture also failed: {capture_error:#}"
                )),
                Ok(_) => error,
            });
        }
    };
    let (stdout, stderr, ()) = capture?;
    anyhow::ensure!(
        status.success(),
        "Node.js version probe failed ({status}): {}",
        style::sanitize_terminal_text(&String::from_utf8_lossy(&stderr))
    );
    let actual = std::str::from_utf8(&stdout)
        .context("Node.js version output is not UTF-8")?
        .trim();
    anyhow::ensure!(
        actual == format!("v{expected}"),
        "Node.js artifact version {actual:?} does not match requested v{expected}"
    );
    Ok(())
}

crate::runtimes::common::impl_runtime_common!(NodeManager);

fn node_platform() -> Result<String> {
    let os = super::common::host_os_tag("Node.js", "linux", "darwin")?;
    let arch = super::common::host_arch_tag("Node.js", "x64", "arm64")?;
    Ok(format!("{os}-{arch}"))
}

/// Flatten a nodejs.org index into unprefixed version numbers.
fn available_version_names(versions: &[NodeVersion]) -> Vec<String> {
    versions
        .iter()
        .filter_map(stable_version)
        .map(str::to_owned)
        .collect()
}

fn stable_version(release: &NodeVersion) -> Option<&str> {
    let version = release
        .version
        .strip_prefix(['v', 'V'])
        .unwrap_or(&release.version);
    let parsed = semver::Version::parse(version).ok()?;
    parsed.pre.is_empty().then_some(version)
}

/// Find the newest release carrying an LTS codename matching `codename`
/// (case-insensitive), returning its unprefixed version number.
fn find_lts_codename<'a>(versions: &'a [NodeVersion], codename: &str) -> Option<&'a str> {
    versions
        .iter()
        .filter(|v| {
            v.lts
                .codename()
                .is_some_and(|name| name.eq_ignore_ascii_case(codename))
        })
        .find_map(stable_version)
}

/// Get LTS version name if applicable
#[must_use]
pub(crate) fn get_lts_name(version: &NodeVersion) -> Option<&str> {
    version.lts.codename()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "pgp")]
    const SIGNED_NODE_MANIFEST: &[u8] = include_bytes!(
        "../../tests/fixtures/node-release-authentication/SHASUMS256-v24.22.3.txt.asc"
    );
    #[cfg(feature = "pgp")]
    const SIGNED_NODE_ARCHIVE_SHA256: &str =
        "4f2b175a6d53a5c617a80dba2676238a0688cef28c6da4eba35c7d844e66fcfb";

    #[test]
    #[cfg(feature = "pgp")]
    fn node_manifest_interoperates_with_exact_pinned_public_authorities() -> Result<()> {
        use sequoia_openpgp::parse::Parse as _;
        let pinned = include_bytes!("keys/node-release-keys.asc");
        let certs = sequoia_openpgp::cert::CertParser::from_bytes(pinned)
            .context("Pinned Node release certificates must parse")?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        assert_eq!(certs.len(), NODE_RELEASE_FINGERPRINTS.len());
        assert!(certs.iter().all(|cert| !cert.is_tsk()));
        let mut fingerprints = certs
            .iter()
            .map(|cert| cert.fingerprint().to_hex())
            .collect::<Vec<_>>();
        fingerprints.sort();
        assert_eq!(fingerprints, NODE_RELEASE_FINGERPRINTS);
        let plaintext =
            node_release_verifier()?.verify_cleartext_memory(SIGNED_NODE_MANIFEST, 1024 * 1024)?;
        assert!(
            std::str::from_utf8(&plaintext)?.lines().any(|line| line
                == format!("{SIGNED_NODE_ARCHIVE_SHA256}  node-v24.22.3-linux-x64.tar.xz"))
        );
        let text = std::str::from_utf8(&plaintext)?;
        assert_eq!(
            checksum_for_filename(text, "node-v24.22.3-linux-x64.tar.xz", "fixture")?,
            SIGNED_NODE_ARCHIVE_SHA256
        );
        assert!(checksum_for_filename(text, "node-v24.22.4-linux-x64.tar.xz", "fixture").is_err());
        assert!(
            checksum_for_filename(
                &format!("{SIGNED_NODE_ARCHIVE_SHA256}  node-v24.22.3-linux-x64.tar.xz extra\n"),
                "node-v24.22.3-linux-x64.tar.xz",
                "fixture"
            )
            .is_err()
        );
        let duplicate = format!(
            "{SIGNED_NODE_ARCHIVE_SHA256}  node-v24.22.3-linux-x64.tar.xz\n\
             {SIGNED_NODE_ARCHIVE_SHA256}  node-v24.22.3-linux-x64.tar.xz\n"
        );
        assert!(
            checksum_for_filename(&duplicate, "node-v24.22.3-linux-x64.tar.xz", "fixture").is_err()
        );
        Ok(())
    }

    #[test]
    fn node_lts_status_rejects_true_boolean() {
        let valid_false: NodeVersion =
            serde_json::from_str(r#"{"version":"v24.0.0","lts":false}"#).unwrap();
        assert_eq!(get_lts_name(&valid_false), None);
        let valid_codename: NodeVersion =
            serde_json::from_str(r#"{"version":"v22.14.0","lts":"Jod"}"#).unwrap();
        assert_eq!(get_lts_name(&valid_codename), Some("Jod"));
        assert!(
            serde_json::from_str::<NodeVersion>(r#"{"version":"v24.0.0","lts":true}"#).is_err()
        );
    }

    #[tokio::test]
    async fn resolve_requested_version_falls_back_to_installed_when_upstream_fails() -> Result<()> {
        let fixture = super::super::test_https::HttpsFixture::new_with_statuses(
            "nodejs.org",
            vec![
                ("/dist/index.json".into(), 503, b"unavailable".to_vec()),
                ("/dist/index.json".into(), 503, b"unavailable".to_vec()),
            ],
        )
        .await?;
        let temp = tempfile::tempdir()?;
        let versions = temp.path().join("node");
        let installed = versions.join("20.11.1");
        fs::create_dir_all(installed.join("bin"))?;
        fs::write(installed.join("bin/node"), b"node")?;
        super::super::common::mark_test_runtime_complete(&installed)?;
        let manager = NodeManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: versions,
            client: Box::leak(Box::new(fixture.client(true)?)),
        };
        assert_eq!(manager.resolve_requested_version("20").await?, "20.11.1");
        assert!(manager.resolve_requested_version("22").await.is_err());
        assert_eq!(fixture.finish().await?.len(), 2);
        Ok(())
    }

    #[tokio::test]
    #[cfg(feature = "pgp")]
    async fn node_install_authenticates_the_signed_manifest_before_selecting_a_checksum()
    -> Result<()> {
        let filename = "node-v24.22.3-linux-x64.tar.xz";
        let fixture = super::super::test_https::HttpsFixture::new(
            "nodejs.org",
            vec![(
                "/dist/v24.22.3/SHASUMS256.txt.asc".into(),
                SIGNED_NODE_MANIFEST.to_vec(),
            )],
        )
        .await?;
        let directory = tempfile::tempdir()?;
        let manager = NodeManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: directory.path().to_path_buf(),
            client: Box::leak(Box::new(fixture.client(true)?)),
        };
        assert_eq!(
            manager.fetch_checksum("24.22.3", filename).await?,
            SIGNED_NODE_ARCHIVE_SHA256
        );
        assert_eq!(
            fixture.finish().await?,
            ["GET /dist/v24.22.3/SHASUMS256.txt.asc HTTP/1.1"]
        );
        assert_eq!(fs::read_dir(directory.path())?.count(), 0);
        Ok(())
    }

    #[tokio::test]
    #[cfg(feature = "pgp")]
    async fn node_install_refuses_a_tampered_signature_before_any_archive_request() -> Result<()> {
        let tampered = std::str::from_utf8(SIGNED_NODE_MANIFEST)?
            .replace(SIGNED_NODE_ARCHIVE_SHA256, &"a".repeat(64));
        assert_ne!(tampered.as_bytes(), SIGNED_NODE_MANIFEST);
        refused_node_manifest(tampered.into_bytes()).await
    }

    #[tokio::test]
    #[cfg(feature = "pgp")]
    async fn node_install_refuses_a_valid_foreign_signature_before_any_archive_request()
    -> Result<()> {
        let filename = format!("node-v24.22.3-{}.tar.xz", node_platform()?);
        let (_, signed) = crate::core::security::pgp::tests::cleartext_fixture(
            format!("{}  {filename}\n", "a".repeat(64)).as_bytes(),
            sequoia_openpgp::types::HashAlgorithm::SHA256,
            std::time::SystemTime::now(),
            std::time::Duration::from_hours(1),
            std::time::Duration::from_hours(48),
            false,
        );
        refused_node_manifest(signed).await
    }

    #[cfg(feature = "pgp")]
    async fn refused_node_manifest(signed: Vec<u8>) -> Result<()> {
        let fixture = super::super::test_https::HttpsFixture::new(
            "nodejs.org",
            vec![("/dist/v24.22.3/SHASUMS256.txt.asc".into(), signed)],
        )
        .await?;
        let directory = tempfile::tempdir()?;
        let manager = NodeManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: directory.path().to_path_buf(),
            client: Box::leak(Box::new(fixture.client(true)?)),
        };
        let error = manager
            .install("24.22.3")
            .await
            .expect_err("an untrusted signature must prevent installation");
        assert!(format!("{error:#}").contains("Node checksum manifest is not authenticated"));
        assert_eq!(
            fixture.finish().await?,
            ["GET /dist/v24.22.3/SHASUMS256.txt.asc HTTP/1.1"]
        );
        assert_eq!(fs::read_dir(directory.path())?.count(), 0);
        Ok(())
    }

    #[tokio::test]
    #[cfg(not(feature = "pgp"))]
    async fn node_install_without_pgp_refuses_before_contacting_the_publisher() -> Result<()> {
        let fixture = super::super::test_https::HttpsFixture::new("nodejs.org", vec![]).await?;
        let directory = tempfile::tempdir()?;
        let manager = NodeManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: directory.path().to_path_buf(),
            client: Box::leak(Box::new(fixture.client(true)?)),
        };
        let error = manager
            .install("24.22.3")
            .await
            .expect_err("PGP-free builds cannot authenticate a release");
        assert!(format!("{error:#}").contains("requires an OMG build with PGP support"));
        assert!(fixture.finish().await?.is_empty());
        assert_eq!(fs::read_dir(directory.path())?.count(), 0);
        Ok(())
    }

    mod terminal_group_tests {
        use super::super::terminal_group::{self, Identity, Member, State};
        use anyhow::Result;

        fn leader() -> Member {
            Member {
                identity: Identity {
                    pid: 40,
                    pgid: 40,
                    ppid: 20,
                    uid: 501,
                    ruid: 501,
                    start_sec: 100,
                    start_usec: 123,
                },
                state: State::Zombie,
            }
        }

        fn owned(member: Member) -> Result<terminal_group::OwnedLeader> {
            terminal_group::capture_owned(member, 40, 20, 501, 501)
        }

        fn descendant(pid: u32) -> Member {
            Member {
                identity: Identity {
                    pid,
                    ppid: 1,
                    start_sec: 101,
                    ..leader().identity
                },
                ..leader()
            }
        }

        #[test]
        fn terminal_group_error_census_records_first_nonterminal_leader() -> Result<()> {
            let leader = leader();
            let owned = owned(leader)?;
            let live = Member {
                state: State::Other(3),
                ..leader
            };
            let error = terminal_group::verify(Ok(&owned), &[live], &[leader]).unwrap_err();
            let message = format!("{error:#}");
            for expected in [
                "Node.js probe group still has a nonterminal member",
                "stage=first",
                "owned=Identity { pid: 40, pgid: 40, ppid: 20, uid: 501, ruid: 501, start_sec: 100, start_usec: 123 }",
                "first_count=1",
                "second_count=1",
                "first_truncated=false",
                "second_truncated=false",
                "first=[Member { identity: Identity { pid: 40, pgid: 40, ppid: 20, uid: 501, ruid: 501, start_sec: 100, start_usec: 123 }, state: Other(3) }]",
                "second=[Member { identity: Identity { pid: 40, pgid: 40, ppid: 20, uid: 501, ruid: 501, start_sec: 100, start_usec: 123 }, state: Zombie }]",
            ] {
                assert!(
                    message.contains(expected),
                    "missing {expected:?}: {message}"
                );
            }
            Ok(())
        }

        #[test]
        fn terminal_group_error_census_records_second_nonterminal_other() -> Result<()> {
            let leader = leader();
            let owned = owned(leader)?;
            let child = descendant(41);
            let live = Member {
                state: State::Other(3),
                ..child
            };
            let error =
                terminal_group::verify(Ok(&owned), &[leader, child], &[leader, live]).unwrap_err();
            let message = format!("{error:#}");
            for expected in [
                "Node.js probe group still has a nonterminal member",
                "stage=second",
                "owned=Identity { pid: 40, pgid: 40, ppid: 20, uid: 501, ruid: 501, start_sec: 100, start_usec: 123 }",
                "first_count=2",
                "second_count=2",
                "first_truncated=false",
                "second_truncated=false",
                "first=[Member { identity: Identity { pid: 40, pgid: 40, ppid: 20, uid: 501, ruid: 501, start_sec: 100, start_usec: 123 }, state: Zombie }, Member { identity: Identity { pid: 41, pgid: 40, ppid: 1, uid: 501, ruid: 501, start_sec: 101, start_usec: 123 }, state: Zombie }]",
                "second=[Member { identity: Identity { pid: 40, pgid: 40, ppid: 20, uid: 501, ruid: 501, start_sec: 100, start_usec: 123 }, state: Zombie }, Member { identity: Identity { pid: 41, pgid: 40, ppid: 1, uid: 501, ruid: 501, start_sec: 101, start_usec: 123 }, state: Other(3) }]",
            ] {
                assert!(
                    message.contains(expected),
                    "missing {expected:?}: {message}"
                );
            }
            Ok(())
        }

        #[test]
        fn terminal_group_error_census_bounds_both_refused_snapshots() -> Result<()> {
            let leader = leader();
            let owned = owned(leader)?;
            let members: Vec<_> = std::iter::once(leader)
                .chain((41..1064).map(descendant))
                .collect();
            let error = terminal_group::verify(Ok(&owned), &members, &members).unwrap_err();
            let message = format!("{error:#}");
            for expected in [
                "Incomplete Node.js probe group observation",
                "stage=first",
                "owned=Identity { pid: 40, pgid: 40, ppid: 20, uid: 501, ruid: 501, start_sec: 100, start_usec: 123 }",
                "first_count=1024",
                "second_count=1024",
                "first_truncated=true",
                "second_truncated=true",
                "pid: 55, pgid: 40, ppid: 1, uid: 501, ruid: 501, start_sec: 101, start_usec: 123",
            ] {
                assert!(
                    message.contains(expected),
                    "missing {expected:?}: {message}"
                );
            }
            assert_eq!(message.matches("Member {").count(), 32, "{message}");
            assert!(
                !message.contains("pid: 56,"),
                "snapshot tail escaped: {message}"
            );
            let diagnostic_bytes = message.len();
            assert!(
                diagnostic_bytes < 8192,
                "diagnostic grew to {diagnostic_bytes} bytes"
            );
            Ok(())
        }

        #[test]
        fn terminal_group_accepts_complete_stable_owned_zombies() -> Result<()> {
            let leader = leader();
            let owned = owned(Member {
                state: State::Other(1),
                ..leader
            })?;
            terminal_group::verify(Ok(&owned), &[leader], &[leader])?;
            let members = [leader, descendant(41), descendant(42)];
            terminal_group::verify(Ok(&owned), &members, &[members[2], members[0], members[1]])?;
            let maximum: Vec<_> = std::iter::once(leader)
                .chain((41..55).map(descendant))
                .collect();
            terminal_group::verify(Ok(&owned), &maximum, &maximum)?;
            Ok(())
        }

        #[test]
        fn terminal_group_refuses_failed_capture_and_wrong_owned_identity() -> Result<()> {
            let leader = leader();
            let failed = anyhow::anyhow!("actual initial identity query failed");
            assert!(terminal_group::verify(Err(&failed), &[leader], &[leader]).is_err());
            for identity in [
                Identity {
                    pid: 41,
                    ..leader.identity
                },
                Identity {
                    pgid: 41,
                    ..leader.identity
                },
                Identity {
                    ppid: 21,
                    ..leader.identity
                },
                Identity {
                    uid: 502,
                    ..leader.identity
                },
                Identity {
                    ruid: 502,
                    ..leader.identity
                },
                Identity {
                    start_sec: 0,
                    ..leader.identity
                },
                Identity {
                    start_usec: 1_000_000,
                    ..leader.identity
                },
            ] {
                assert!(
                    owned(Member { identity, ..leader }).is_err(),
                    "accepted {identity:?}"
                );
            }
            owned(Member {
                state: State::Other(u32::MAX),
                ..leader
            })?;
            Ok(())
        }

        #[test]
        fn terminal_group_refuses_incomplete_api_responses_and_mismatched_rows() -> Result<()> {
            for count in [i32::MIN, -1, 0, 16, 17, i32::MAX] {
                assert!(
                    terminal_group::member_count(count).is_err(),
                    "accepted count {count}"
                );
            }
            for count in 1..16 {
                assert_eq!(terminal_group::member_count(count)?, count as usize);
            }
            for size in [-1, 0, 127, 129, i32::MAX] {
                assert!(
                    terminal_group::info_size(size, 128).is_err(),
                    "accepted bytes {size}"
                );
            }
            terminal_group::info_size(128, 128)?;
            let leader = leader();
            terminal_group::validate_member(&leader, 40, 40)?;
            for (pid, pgid) in [(-1, 40), (0, 40), (40, 0), (41, 40), (40, 41)] {
                assert!(terminal_group::validate_member(&leader, pid, pgid).is_err());
            }
            Ok(())
        }

        #[test]
        fn terminal_group_refuses_missing_duplicate_live_foreign_and_malformed_members()
        -> Result<()> {
            let leader = leader();
            let owned = owned(leader)?;
            for members in [
                vec![],
                vec![descendant(41)],
                vec![leader, leader],
                vec![leader; 16],
            ] {
                assert!(
                    terminal_group::verify(Ok(&owned), &members, &members).is_err(),
                    "accepted {members:?}"
                );
            }
            let child = descendant(41);
            let mut invalid = vec![
                Member {
                    identity: Identity {
                        pid: 0,
                        ..child.identity
                    },
                    ..child
                },
                Member {
                    identity: Identity {
                        pid: u32::MAX,
                        ..child.identity
                    },
                    ..child
                },
                Member {
                    identity: Identity {
                        pgid: 41,
                        ..child.identity
                    },
                    ..child
                },
                Member {
                    identity: Identity {
                        uid: 502,
                        ..child.identity
                    },
                    ..child
                },
                Member {
                    identity: Identity {
                        ruid: 502,
                        ..child.identity
                    },
                    ..child
                },
                Member {
                    identity: Identity {
                        start_sec: 0,
                        ..child.identity
                    },
                    ..child
                },
                Member {
                    identity: Identity {
                        start_usec: 1_000_000,
                        ..child.identity
                    },
                    ..child
                },
            ];
            invalid.extend([0, 1, 2, 3, 4, u32::MAX].map(|state| Member {
                state: State::Other(state),
                ..child
            }));
            for member in invalid {
                let members = [leader, member];
                assert!(
                    terminal_group::verify(Ok(&owned), &members, &members).is_err(),
                    "accepted {member:?}"
                );
            }
            for identity in [
                Identity {
                    ppid: 21,
                    ..leader.identity
                },
                Identity {
                    start_sec: 101,
                    ..leader.identity
                },
                Identity {
                    start_usec: 124,
                    ..leader.identity
                },
            ] {
                let changed = [Member { identity, ..leader }];
                assert!(terminal_group::verify(Ok(&owned), &changed, &changed).is_err());
            }
            Ok(())
        }

        #[test]
        fn terminal_group_refuses_membership_or_identity_churn() -> Result<()> {
            let leader = leader();
            let owned = owned(leader)?;
            let child = descendant(41);
            let first = [leader, child];
            for identity in [
                Identity {
                    pid: 42,
                    ..child.identity
                },
                Identity {
                    ppid: 2,
                    ..child.identity
                },
                Identity {
                    start_sec: 102,
                    ..child.identity
                },
                Identity {
                    start_usec: 124,
                    ..child.identity
                },
            ] {
                let second = [leader, Member { identity, ..child }];
                assert!(
                    terminal_group::verify(Ok(&owned), &first, &second).is_err(),
                    "accepted churn {identity:?}"
                );
            }
            assert!(terminal_group::verify(Ok(&owned), &first, &[leader]).is_err());
            assert!(
                terminal_group::verify(Ok(&owned), &first, &[leader, child, descendant(42)])
                    .is_err()
            );
            Ok(())
        }
    }

    #[tokio::test]
    #[cfg(feature = "pgp")]
    async fn metadata_retry_recovers_node_checksum_without_skipping_integrity() -> Result<()> {
        let filename = "node-v24.22.3-linux-x64.tar.xz";
        let digest = SIGNED_NODE_ARCHIVE_SHA256;
        let path = "/dist/v24.22.3/SHASUMS256.txt.asc";
        let fixture = super::super::test_https::HttpsFixture::new_with_statuses(
            "nodejs.org",
            vec![
                (path.into(), 503, b"temporarily unavailable".to_vec()),
                (path.into(), 200, SIGNED_NODE_MANIFEST.to_vec()),
            ],
        )
        .await?;
        let directory = tempfile::tempdir()?;
        let client = fixture.client(true)?;
        let manager = NodeManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: directory.path().to_path_buf(),
            client: Box::leak(Box::new(client)),
        };
        assert_eq!(manager.fetch_checksum("24.22.3", filename).await?, digest);
        assert_eq!(
            fixture.finish().await?,
            vec![format!("GET {path} HTTP/1.1"); 2]
        );
        assert_eq!(fs::read_dir(directory.path())?.count(), 0);
        Ok(())
    }

    #[tokio::test]
    #[cfg(feature = "pgp")]
    async fn metadata_retry_does_not_retry_invalid_node_checksum() -> Result<()> {
        assert!(
            checksum_for_filename(
                "invalid node-v24.22.3-linux-x64.tar.xz\n",
                "node-v24.22.3-linux-x64.tar.xz",
                "fixture"
            )
            .is_err()
        );
        let path = "/dist/v24.22.3/SHASUMS256.txt.asc";
        let fixture = super::super::test_https::HttpsFixture::new(
            "nodejs.org",
            vec![(
                path.into(),
                b"invalid node-v24.22.3-linux-x64.tar.xz\n".to_vec(),
            )],
        )
        .await?;
        let directory = tempfile::tempdir()?;
        let manager = NodeManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: directory.path().to_path_buf(),
            client: Box::leak(Box::new(fixture.client(true)?)),
        };
        assert!(
            manager
                .fetch_checksum("24.22.3", "node-v24.22.3-linux-x64.tar.xz")
                .await
                .is_err()
        );
        assert_eq!(fixture.finish().await?.len(), 1);
        assert_eq!(fs::read_dir(directory.path())?.count(), 0);
        Ok(())
    }

    #[tokio::test]
    #[cfg(feature = "pgp")]
    async fn metadata_retry_recovers_real_connection_interruption() -> Result<()> {
        let path = "/dist/v24.22.3/SHASUMS256.txt.asc";
        let interrupted = super::super::test_https::HttpsFixture::new_with_statuses(
            "nodejs.org",
            vec![(path.into(), 0, vec![])],
        )
        .await?;
        let error = interrupted
            .client(true)?
            .get(format!("https://nodejs.org{path}"))
            .send()
            .await
            .unwrap_err();
        assert!(
            error.is_connect(),
            "expected actual connection failure: {error}"
        );
        assert_eq!(
            interrupted.finish().await?,
            ["CONNECT nodejs.org:443 HTTP/1.1"]
        );

        let filename = "node-v24.22.3-linux-x64.tar.xz";
        let digest = SIGNED_NODE_ARCHIVE_SHA256;
        let fixture = super::super::test_https::HttpsFixture::new_with_statuses(
            "nodejs.org",
            vec![
                (path.into(), 0, vec![]),
                (path.into(), 200, SIGNED_NODE_MANIFEST.to_vec()),
            ],
        )
        .await?;
        let directory = tempfile::tempdir()?;
        let manager = NodeManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: directory.path().to_path_buf(),
            client: Box::leak(Box::new(fixture.client(true)?)),
        };
        assert_eq!(manager.fetch_checksum("24.22.3", filename).await?, digest);
        assert_eq!(
            fixture.finish().await?,
            [
                "CONNECT nodejs.org:443 HTTP/1.1".to_owned(),
                format!("GET {path} HTTP/1.1"),
            ]
        );
        assert_eq!(fs::read_dir(directory.path())?.count(), 0);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn installed_node_fast_path_refuses_invalid_identity_before_execution() {
        let fixture = super::super::test_archive::PublicationFixture::new("node", "bin/node");
        let candidate = fixture.versions.join("24.22.3");
        let marker = fixture.owner.path().join("node-probe-invoked");
        let quoted_marker = format!("'{}'", marker.display().to_string().replace('\'', "'\\''"));
        write_node_probe(
            &candidate,
            &format!("printf invoked > {quoted_marker}; printf 'v24.22.3\\n'"),
            true,
        )
        .expect("create executable owned Node candidate");
        crate::runtimes::security::fixture_prepare("node", "24.22.3", &candidate, &candidate)
            .expect("admit exact installed Node fixture");
        let manager = NodeManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: fixture.versions.clone(),
            client: download_client(),
        };
        manager
            .install("24.22.3")
            .await
            .expect("existing exact Node installation activates without a download");
        assert_eq!(
            fs::read(&marker).expect("valid Node candidate was probed"),
            b"invoked"
        );
        assert_eq!(manager.current_version().as_deref(), Some("24.22.3"));

        fs::remove_file(&marker).expect("clear the first probe marker");
        fs::remove_file(fixture.versions.join("current")).expect("restore prior selection");
        std::os::unix::fs::symlink("1.0.0", fixture.versions.join("current"))
            .expect("reselect previously reviewed Node");
        fixture.corrupt_identity("24.22.3");
        let identity = fs::read(fixture.identity_path("24.22.3")).expect("corrupted identity");
        let binary = fs::read(candidate.join("bin/node")).expect("candidate launcher");

        let error = manager
            .install("24.22.3")
            .await
            .expect_err("invalid installed identity must stop the existing-version fast path");

        assert_eq!(
            error.to_string(),
            "Failed to review installed Node.js runtime"
        );
        assert!(format!("{error:#}").contains("Invalid runtime publisher identity"));
        assert!(error.downcast_ref::<serde_json::Error>().is_some());
        assert!(
            !marker.exists(),
            "unreviewed Node must never reach the version probe"
        );
        assert_eq!(
            fs::read(candidate.join("bin/node")).expect("preserved launcher"),
            binary
        );
        assert_eq!(
            fs::read(fixture.identity_path("24.22.3")).expect("preserved evidence"),
            identity
        );
        fixture.assert_previous();
    }

    #[tokio::test]
    async fn incomplete_node_install_is_not_published_and_can_be_retried() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let manager = NodeManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: directory.path().to_path_buf(),
            client: download_client(),
        };
        let staging = begin_staged_install(directory.path())?;
        assert!(manager.publish_install(&staging, "22.0.0").await.is_err());
        assert!(!directory.path().join("22.0.0").exists());
        assert!(manager.list_installed()?.is_empty());
        drop(staging);

        let staging = begin_staged_install(directory.path())?;
        fs::create_dir(staging.path().join("bin"))?;
        write_node_probe(staging.path(), "printf 'v22.0.0\\n'", true)?;
        crate::runtimes::security::fixture_bind_candidate(
            "node",
            "22.0.0",
            staging.path(),
            &manager.versions_dir.join("22.0.0"),
        )
        .context("Bind complete Node publication retry fixture")?;
        manager.publish_install(&staging, "22.0.0").await?;
        assert_eq!(manager.list_installed()?, vec!["22.0.0"]);
        Ok(())
    }

    #[cfg(unix)]
    fn write_node_probe(directory: &Path, body: &str, executable: bool) -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        fs::create_dir_all(directory.join("bin"))?;
        let binary = directory.join("bin/node");
        fs::write(&binary, format!("#!/bin/sh\n{body}\n"))?;
        fs::set_permissions(
            binary,
            fs::Permissions::from_mode(if executable { 0o755 } else { 0o644 }),
        )?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn node_probe_refuses_persistently_busy_binary_and_recovers() -> Result<()> {
        let directory = tempfile::tempdir()?;
        write_node_probe(directory.path(), "printf 'v22.0.0\\n'", true)?;
        let writer = fs::OpenOptions::new()
            .write(true)
            .open(directory.path().join("bin/node"))?;
        let inherited = writer.try_clone()?;
        drop(writer);

        let error = probe_node(
            directory.path(),
            "22.0.0",
            std::time::Duration::from_millis(30),
        )
        .await
        .expect_err("an executable with a live writer must remain an error");
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .context("startup error must preserve its OS cause")?
                .raw_os_error(),
            Some(nix::libc::ETXTBSY)
        );
        let (result, ()) = tokio::join!(
            biased;
            probe_node(directory.path(), "22.0.0", std::time::Duration::from_secs(5)),
            async move { drop(inherited) },
        );
        result
    }

    #[cfg(unix)]
    fn assert_node_candidate_refused(
        body: &str,
        executable: bool,
        publication: bool,
        expected_error: &str,
    ) -> Result<()> {
        #[cfg(target_os = "linux")]
        if body.contains("(/bin/sleep 30)") && run_node_descendant_test_in_child()? {
            return Ok(());
        }
        let directory = tempfile::tempdir()?;
        let manager = NodeManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: directory.path().to_path_buf(),
            client: download_client(),
        };
        let previous = directory.path().join("20.0.0");
        write_node_probe(&previous, "printf 'v20.0.0\\n'", true)?;
        crate::runtimes::security::fixture_bind_candidate(
            "node",
            "20.0.0",
            &manager.versions_dir.join("20.0.0"),
            &manager.versions_dir.join("20.0.0"),
        )
        .context("Bind previous Node refusal-control runtime")?;
        manager.use_version("20.0.0")?;
        let original = fs::read(previous.join("bin/node"))?;
        let staging = begin_staged_install(directory.path())?;
        let candidate = if publication {
            staging.path().to_path_buf()
        } else {
            directory.path().join("22.0.0")
        };
        write_node_probe(&candidate, body, executable)?;
        crate::runtimes::security::fixture_bind_candidate(
            "node",
            "22.0.0",
            &candidate,
            &directory.path().join("22.0.0"),
        )
        .context("Bind candidate Node refusal-control runtime")?;
        let candidate_bytes = fs::read(candidate.join("bin/node"))?;
        let result = if publication {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(manager.publish_install(&staging, "22.0.0"))
        } else {
            manager.use_version("22.0.0")
        };
        assert!(
            result.is_err(),
            "accepted unusable candidate; publication={publication}"
        );
        let error = result.unwrap_err();
        #[cfg(target_os = "macos")]
        if body.contains("probe.pid") {
            eprintln!("NODE_MAC_REFUSAL publication={publication} error={error:#}");
        }
        assert!(
            format!("{error:#}").contains(expected_error),
            "wrong refusal: {error:#}"
        );
        if body.contains("exit 127") {
            assert!(
                format!("{error:#}").contains("exit status: 127"),
                "loader exit was not retained: {error:#}"
            );
        }
        if body.contains("probe.pid") {
            assert!(
                candidate.join("probe.pid").is_file(),
                "probe did not execute"
            );
        }
        if publication {
            assert!(!directory.path().join("22.0.0").exists());
            assert!(!staging.path().join(".omg-install-complete").exists());
        }
        assert_eq!(manager.current_version(), Some("20.0.0".to_owned()));
        assert_eq!(fs::read(previous.join("bin/node"))?, original);
        assert_eq!(fs::read(candidate.join("bin/node"))?, candidate_bytes);
        assert_probe_dead(&candidate, body.contains("(/bin/sleep 30)"))?;
        if publication {
            drop(staging);
            assert!(!candidate.exists());
            assert!(!directory.path().join("22.0.0").exists());
            assert_eq!(manager.current_version(), Some("20.0.0".to_owned()));
        }
        Ok(())
    }

    #[cfg(unix)]
    macro_rules! node_refusal_tests {
        ($publish:ident, $activate:ident, $body:expr, $executable:expr, $error:expr) => {
            #[test]
            fn $publish() -> Result<()> {
                assert_node_candidate_refused(&$body, $executable, true, $error)
            }
            #[test]
            fn $activate() -> Result<()> {
                assert_node_candidate_refused(&$body, $executable, false, $error)
            }
        };
    }

    #[cfg(unix)]
    node_refusal_tests!(
        node_publication_rejects_loader_failure,
        node_activation_rejects_loader_failure,
        "printf 'libatomic.so.1: cannot open shared object file\\n' >&2; exit 127",
        true,
        "libatomic.so.1"
    );
    #[cfg(unix)]
    node_refusal_tests!(
        node_publication_rejects_version_mismatch,
        node_activation_rejects_version_mismatch,
        "printf 'v21.0.0\\n'",
        true,
        "does not match requested"
    );
    #[cfg(unix)]
    node_refusal_tests!(
        node_publication_rejects_nonexecutable,
        node_activation_rejects_nonexecutable,
        "printf 'v22.0.0\\n'",
        false,
        "Failed to execute"
    );
    #[cfg(unix)]
    node_refusal_tests!(
        node_publication_rejects_timeout,
        node_activation_rejects_timeout,
        "printf '%s\\n' \"$$\" > probe.pid; exec /bin/sleep 30",
        true,
        "timed out"
    );
    #[cfg(unix)]
    node_refusal_tests!(
        node_publication_rejects_oversize,
        node_activation_rejects_oversize,
        format!("printf '%s' '{}'", "x".repeat(5000)),
        true,
        "exceeds 4096"
    );
    #[cfg(unix)]
    node_refusal_tests!(
        node_publication_rejects_pipe_holding_descendant,
        node_activation_rejects_pipe_holding_descendant,
        "printf '%s\\n' \"$$\" > probe-leader.pid; (/bin/sleep 30) & printf '%s\\n' \"$!\" > probe.pid; printf 'v22.0.0\\n'",
        true,
        "timed out"
    );

    #[cfg(target_os = "linux")]
    fn run_node_descendant_test_in_child() -> Result<bool> {
        let test = std::thread::current()
            .name()
            .context("Node descendant fixture requires its exact test name")?
            .to_owned();
        if std::env::var_os("OMG_NODE_DESCENDANT_CHILD").as_deref()
            == Some(std::ffi::OsStr::new(&test))
        {
            nix::sys::prctl::set_child_subreaper(true)?;
            return Ok(false);
        }
        // This supervisor bounds the direct harness child. The controlled probe
        // descendant is cleaned up by its adopted-PID guard inside that child.
        let output = crate::cli::tea::run_blocking_future(async move {
            use tokio::io::AsyncReadExt as _;
            let mut child = tokio::process::Command::new(std::env::current_exe()?)
                .args(["--exact", &test, "--nocapture"])
                .env("OMG_NODE_DESCENDANT_CHILD", &test)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true)
                .spawn()?;
            let mut stdout = child.stdout.take().context("Missing fixture stdout")?;
            let mut stderr = child.stderr.take().context("Missing fixture stderr")?;
            let mut out = Vec::new();
            let mut err = Vec::new();
            let result = tokio::time::timeout(std::time::Duration::from_secs(20), async {
                tokio::try_join!(
                    child.wait(),
                    stdout.read_to_end(&mut out),
                    stderr.read_to_end(&mut err)
                )
            })
            .await;
            match result {
                Ok(Ok((status, _, _))) => Ok((status, out, err)),
                failure => {
                    let kill = child.start_kill();
                    let wait = child.wait().await;
                    kill.context("Failed to terminate descendant fixture")?;
                    wait.context("Failed to reap descendant fixture")?;
                    anyhow::bail!("Node descendant fixture failed its bound: {failure:?}")
                }
            }
        })??;
        println!("{}", String::from_utf8_lossy(&output.1));
        eprintln!("{}", String::from_utf8_lossy(&output.2));
        anyhow::ensure!(output.0.success(), "Owned Node descendant fixture failed");
        let stdout = String::from_utf8_lossy(&output.1);
        anyhow::ensure!(
            stdout.contains("NODE_DESCENDANT_OWNED_REAP_ESRCH")
                && stdout.contains("NODE_LEADER_REAP_ESRCH")
                && stdout.contains("test result: ok. 1 passed;"),
            "Owned Node descendant inner test did not execute its proof"
        );
        Ok(true)
    }

    // The child harness alone adopts this fixture orphan. Its cleanup is armed
    // only after PPID, process identity, group and wait ownership are proven.
    #[cfg(target_os = "linux")]
    fn reap_owned_node_descendant(pid: nix::unistd::Pid, leader: nix::unistd::Pid) -> Result<()> {
        use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
        use std::time::{Duration, Instant};
        let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
        println!("NODE_DESCENDANT_BEFORE_REAP {stat}");
        let fields = stat
            .rsplit_once(')')
            .context("Malformed descendant stat")?
            .1
            .split_whitespace()
            .collect::<Vec<_>>();
        anyhow::ensure!(fields.len() > 19, "Incomplete descendant stat");
        anyhow::ensure!(
            fields[1].parse::<u32>()? == std::process::id(),
            "Descendant is not adopted by this fixture"
        );
        anyhow::ensure!(
            fields[2].parse::<i32>()? == leader.as_raw(),
            "Descendant left the expected probe group"
        );
        let starttime = fields[19].to_owned();
        rustix::process::waitid(
            rustix::process::WaitId::Pid(
                rustix::process::Pid::from_raw(pid.as_raw()).context("Invalid descendant PID")?,
            ),
            rustix::process::WaitIdOptions::EXITED
                | rustix::process::WaitIdOptions::NOHANG
                | rustix::process::WaitIdOptions::NOWAIT,
        )
        .context("Descendant is not waitable by this fixture")?;
        let reaped = std::cell::Cell::new(false);
        let _cleanup = scopeguard::guard(pid, |pid| {
            if !reaped.get() {
                let owned = fs::read_to_string(format!("/proc/{pid}/stat"))
                    .ok()
                    .and_then(|stat| {
                        let fields = stat
                            .rsplit_once(')')?
                            .1
                            .split_whitespace()
                            .collect::<Vec<_>>();
                        Some(
                            fields.len() > 19
                                && fields[1] == std::process::id().to_string()
                                && fields[19] == starttime,
                        )
                    })
                    .unwrap_or(false);
                if !owned {
                    eprintln!("NODE_DESCENDANT_FAILED_PROOF_CLEANUP_REFUSED_UNOWNED {pid}");
                    return;
                }
                let kill = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL);
                println!("NODE_DESCENDANT_FAILED_PROOF_CLEANUP kill={kill:?}");
                let deadline = Instant::now() + Duration::from_secs(2);
                loop {
                    let result = waitpid(pid, Some(WaitPidFlag::WNOHANG));
                    println!("NODE_DESCENDANT_FAILED_PROOF_REAP {result:?}");
                    if result != Ok(WaitStatus::StillAlive) || Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let status = waitpid(pid, Some(WaitPidFlag::WNOHANG))?;
            match status {
                WaitStatus::StillAlive => {
                    anyhow::ensure!(
                        Instant::now() < deadline,
                        "Node descendant remained alive before fixture cleanup"
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
                terminal @ (WaitStatus::Exited(_, _) | WaitStatus::Signaled(_, _, _)) => {
                    reaped.set(true);
                    println!("NODE_DESCENDANT_PRODUCTION_STATUS {terminal:?}");
                    assert_eq!(
                        terminal,
                        WaitStatus::Signaled(pid, nix::sys::signal::Signal::SIGKILL, false)
                    );
                    assert_eq!(
                        nix::sys::signal::kill(pid, None),
                        Err(nix::errno::Errno::ESRCH)
                    );
                    println!("NODE_DESCENDANT_OWNED_REAP_ESRCH {pid}");
                    return Ok(());
                }
                unexpected => anyhow::bail!("Unexpected owned descendant state: {unexpected:?}"),
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn cleanup_owned_node_reap_control(mut child: std::process::Child) {
        let pid = nix::unistd::Pid::from_raw(
            i32::try_from(child.id()).expect("owned cleanup PID must fit i32"),
        );
        match child.try_wait() {
            Ok(Some(_)) => {}
            Err(error) => assert_eq!(error.raw_os_error(), Some(nix::libc::ECHILD)),
            Ok(None) => {
                child.kill().expect("terminate owned live reap control");
                reap_owned_node_descendant(pid, pid)
                    .expect("reap owned live control after SIGKILL");
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn node_owned_reap_deadline_cleans_up_live_child() -> Result<()> {
        if run_node_descendant_test_in_child()? {
            return Ok(());
        }
        use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
        use std::os::unix::process::CommandExt as _;
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        let child = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()?;
        let child = scopeguard::guard(child, cleanup_owned_node_reap_control);
        assert!(
            child.stdin.is_some(),
            "control must retain its stdin writer"
        );
        let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id())?);
        assert_eq!(
            waitpid(pid, Some(WaitPidFlag::WNOHANG)),
            Ok(WaitStatus::StillAlive)
        );
        let began = Instant::now();
        let error = reap_owned_node_descendant(pid, pid).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Node descendant remained alive before fixture cleanup"
        );
        assert!(
            began.elapsed() >= Duration::from_secs(2),
            "reaper refused before its deadline"
        );
        assert_eq!(
            nix::sys::signal::kill(pid, None),
            Err(nix::errno::Errno::ESRCH)
        );
        assert_eq!(
            waitpid(pid, Some(WaitPidFlag::WNOHANG)),
            Err(nix::errno::Errno::ECHILD)
        );
        // External reaping selects the cleanup helper's real ECHILD outcome.
        drop(child);
        println!("NODE_DESCENDANT_OWNED_REAP_ESRCH {pid}");
        println!("NODE_LEADER_REAP_ESRCH {pid}");
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn node_owned_reap_control_drop_kills_and_reaps_live_child() -> Result<()> {
        if run_node_descendant_test_in_child()? {
            return Ok(());
        }
        use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
        use std::os::unix::process::CommandExt as _;
        use std::process::{Command, Stdio};

        let child = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()?;
        let child = scopeguard::guard(child, cleanup_owned_node_reap_control);
        assert!(
            child.stdin.is_some(),
            "control must retain its stdin writer"
        );
        let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id())?);
        assert_eq!(
            waitpid(pid, Some(WaitPidFlag::WNOHANG)),
            Ok(WaitStatus::StillAlive)
        );
        // No EOF, signal or reap occurs before this guard invokes the real
        // live-child cleanup path.
        drop(child);
        assert_eq!(
            nix::sys::signal::kill(pid, None),
            Err(nix::errno::Errno::ESRCH)
        );
        assert_eq!(
            waitpid(pid, Some(WaitPidFlag::WNOHANG)),
            Err(nix::errno::Errno::ECHILD)
        );
        println!("NODE_DESCENDANT_OWNED_REAP_ESRCH {pid}");
        println!("NODE_LEADER_REAP_ESRCH {pid}");
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn node_owned_reap_control_drop_accepts_cached_terminal_child() -> Result<()> {
        if run_node_descendant_test_in_child()? {
            return Ok(());
        }
        use nix::sys::wait::{WaitPidFlag, waitpid};
        use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
        use std::process::{Command, Stdio};

        let child = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()?;
        let mut child = scopeguard::guard(child, cleanup_owned_node_reap_control);
        assert!(
            child.stdin.is_some(),
            "control must retain its stdin writer"
        );
        let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id())?);
        child.kill()?;
        // The existing exact-test supervisor owns a 20-second wall deadline
        // around this genuine wait, captures streams and reaps its harness.
        assert_eq!(child.wait()?.signal(), Some(9));
        drop(child);
        assert_eq!(
            nix::sys::signal::kill(pid, None),
            Err(nix::errno::Errno::ESRCH)
        );
        assert_eq!(
            waitpid(pid, Some(WaitPidFlag::WNOHANG)),
            Err(nix::errno::Errno::ECHILD)
        );
        println!("NODE_DESCENDANT_OWNED_REAP_ESRCH {pid}");
        println!("NODE_LEADER_REAP_ESRCH {pid}");
        Ok(())
    }

    #[cfg(unix)]
    fn assert_probe_dead(directory: &Path, descendant: bool) -> Result<()> {
        if directory.join("probe.pid").try_exists()? {
            let pid = fs::read_to_string(directory.join("probe.pid"))?;
            let pid = nix::unistd::Pid::from_raw(pid.trim().parse()?);
            #[cfg(target_os = "linux")]
            if descendant {
                let leader = fs::read_to_string(directory.join("probe-leader.pid"))?;
                let leader = nix::unistd::Pid::from_raw(leader.trim().parse()?);
                assert_eq!(
                    nix::sys::signal::kill(leader, None),
                    Err(nix::errno::Errno::ESRCH)
                );
                println!("NODE_LEADER_REAP_ESRCH {leader}");
                return reap_owned_node_descendant(pid, leader);
            }
            #[cfg(target_os = "macos")]
            if descendant {
                let observation = (|| -> Result<_> {
                    let leader = fs::read_to_string(directory.join("probe-leader.pid"))?;
                    let leader: i32 = leader.trim().parse()?;
                    Ok((
                        leader,
                        terminal_group::macos::diagnostic_member(pid.as_raw(), leader),
                    ))
                })();
                eprintln!("NODE_MAC_DESCENDANT_ASSERT pid={pid} observation={observation:?}");
            }
            #[cfg(not(target_os = "linux"))]
            let _ = descendant;
            assert_eq!(
                nix::sys::signal::kill(pid, None),
                Err(nix::errno::Errno::ESRCH),
                "probe survived refusal"
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn node_activation_holds_the_mutation_lease_during_execution_validation() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let manager = NodeManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: directory.path().to_path_buf(),
            client: download_client(),
        };
        let previous = directory.path().join("20.0.0");
        write_node_probe(&previous, "printf 'v20.0.0\\n'", true)?;
        crate::runtimes::security::fixture_bind_candidate(
            "node",
            "20.0.0",
            &manager.versions_dir.join("20.0.0"),
            &manager.versions_dir.join("20.0.0"),
        )
        .context("Bind previous Node lease-control runtime")?;
        manager.use_version("20.0.0")?;
        let candidate = directory.path().join("22.0.0");
        let control = tempfile::tempdir()?;
        write_node_probe(
            &candidate,
            &format!(
                "printf ready > '{}/ready'; while [ ! -f '{}/release' ]; do /bin/sleep 0.01; done; printf 'v22.0.0\\n'",
                control.path().display(),
                control.path().display()
            ),
            true,
        )?;
        crate::runtimes::security::fixture_bind_candidate("node", "22.0.0", &candidate, &candidate)
            .context("Bind Node lease-control candidate")?;
        let worker = std::thread::spawn(move || manager.use_version("22.0.0"));
        let start = std::time::Instant::now();
        while !control.path().join("ready").try_exists()?
            && start.elapsed() < std::time::Duration::from_secs(2)
        {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let ready = control.path().join("ready").is_file();
        let refusal = super::super::common::uninstall_version(directory.path(), "22.0.0");
        fs::write(control.path().join("release"), "continue")?;
        let activation = worker.join().expect("activation worker panicked");
        assert!(ready, "candidate execution never reached held probe");
        assert!(format!("{:#}", refusal.unwrap_err()).contains("Another runtime mutation"));
        activation?;
        assert_eq!(
            super::super::common::get_current_version(directory.path()),
            Some("22.0.0".to_owned())
        );
        assert!(candidate.join("bin/node").is_file());
        assert!(previous.join("bin/node").is_file());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn node_activation_rejects_unsafe_version_before_executing_and_preserves_selection()
    -> Result<()> {
        let directory = tempfile::tempdir()?;
        let manager = NodeManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: directory.path().to_path_buf(),
            client: download_client(),
        };
        write_node_probe(
            &directory.path().join("20.0.0"),
            "printf 'v20.0.0\\n'",
            true,
        )?;
        crate::runtimes::security::fixture_bind_candidate(
            "node",
            "20.0.0",
            &manager.versions_dir.join("20.0.0"),
            &manager.versions_dir.join("20.0.0"),
        )
        .context("Bind previous Node unsafe-path control runtime")?;
        manager.use_version("20.0.0")?;
        let outside = tempfile::tempdir()?;
        write_node_probe(
            outside.path(),
            "printf 'executed' > invoked; printf 'v22.0.0\\n'",
            true,
        )?;
        std::os::unix::fs::symlink(outside.path(), directory.path().join("22.0.0"))?;
        for version in ["22.0.0", "../22.0.0", "bad;version", "missing"] {
            assert!(manager.use_version(version).is_err());
            assert_eq!(manager.current_version(), Some("20.0.0".to_owned()));
            assert!(!outside.path().join("invoked").exists());
        }
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn node_sync_activation_works_inside_current_thread_runtime() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let manager = NodeManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: directory.path().to_path_buf(),
            client: download_client(),
        };
        let staging = begin_staged_install(directory.path())?;
        write_node_probe(staging.path(), "printf 'v22.0.0\\n'", true)?;
        crate::runtimes::security::fixture_bind_candidate(
            "node",
            "22.0.0",
            staging.path(),
            &manager.versions_dir.join("22.0.0"),
        )
        .context("Bind Node staging fixture before current-thread publication")?;
        manager.publish_install(&staging, "22.0.0").await?;
        crate::runtimes::security::fixture_bind_candidate(
            "node",
            "22.0.0",
            &manager.versions_dir.join("22.0.0"),
            &manager.versions_dir.join("22.0.0"),
        )
        .context("Bind published Node fixture before current-thread activation")?;
        manager.use_version("22.0.0")?;
        assert_eq!(manager.current_version(), Some("22.0.0".to_owned()));
        Ok(())
    }

    #[test]
    fn test_node_manager_new() -> Result<()> {
        #[cfg(not(debug_assertions))]
        if crate::core::is_root() {
            let mgr = NodeManager::new();
            assert_eq!(
                mgr.versions_dir,
                std::path::PathBuf::from("/var/lib/omg/versions/node")
            );
            return Ok(());
        }

        super::super::common::assert_constructor_inventory(
            "node",
            "runtimes::node::tests::test_node_manager_new",
            || {
                let mgr = NodeManager::new();
                assert!(mgr.versions_dir.ends_with("node"));
                Ok((mgr.list_installed()?, mgr.current_version()))
            },
        )
    }

    #[test]
    fn test_get_lts_name() {
        let lts_version = NodeVersion {
            version: "v20.0.0".to_string(),
            lts: LtsStatus::Lts("Iron".to_string()),
        };
        assert_eq!(get_lts_name(&lts_version), Some("Iron"));

        let non_lts = NodeVersion {
            version: "v21.0.0".to_string(),
            lts: LtsStatus::NotLts,
        };
        assert_eq!(get_lts_name(&non_lts), None);
    }

    #[test]
    fn lts_codename_alias_resolves_case_insensitively() {
        let versions = vec![
            NodeVersion {
                version: "v21.0.0".to_string(),
                lts: LtsStatus::NotLts,
            },
            NodeVersion {
                version: "v20.1.0".to_string(),
                lts: LtsStatus::Lts("Iron".to_string()),
            },
            NodeVersion {
                version: "v20.0.0".to_string(),
                lts: LtsStatus::Lts("Iron".to_string()),
            },
            NodeVersion {
                version: "v18.19.0".to_string(),
                lts: LtsStatus::Lts("Hydrogen".to_string()),
            },
        ];

        // Newest matching release wins; matching is case-insensitive.
        assert_eq!(find_lts_codename(&versions, "iron"), Some("20.1.0"));
        assert_eq!(find_lts_codename(&versions, "IRON"), Some("20.1.0"));
        assert_eq!(find_lts_codename(&versions, "hydrogen"), Some("18.19.0"));
        assert_eq!(find_lts_codename(&versions, "unknown"), None);
    }

    #[test]
    fn lts_field_parses_vendor_json_shapes() {
        #[derive(Deserialize)]
        struct Wire {
            lts: LtsStatus,
        }

        let named: Wire = serde_json::from_str(r#"{ "lts": "Iron" }"#).unwrap();
        assert_eq!(named.lts.codename(), Some("Iron"));

        let not_lts: Wire = serde_json::from_str(r#"{ "lts": false }"#).unwrap();
        assert_eq!(not_lts.lts.codename(), None);

        let blank: Wire = serde_json::from_str(r#"{ "lts": " " }"#).unwrap();
        assert_eq!(blank.lts.codename(), None);

        // Anything else is rejected at the boundary instead of leaking through.
        assert!(serde_json::from_str::<Wire>(r#"{ "lts": 42 }"#).is_err());
    }

    #[tokio::test]
    async fn https_alias_resolution_requires_the_exact_release_identity() -> Result<()> {
        let body = br#"[
            {"version":"vv22.0.0","lts":"Iron"},
            {"version":"v22.0.0-rc.1","lts":false},
            {"version":"v21.0.0","lts":""},
            {"version":"V20.10.0","lts":"Iron"},
            {"version":"v18.19.0","lts":"Hydrogen"}
        ]"#;
        let fixture = super::super::test_https::HttpsFixture::new(
            "nodejs.org",
            (0..6)
                .map(|_| ("/dist/index.json".into(), body.to_vec()))
                .collect(),
        )
        .await?;
        let versions = tempfile::TempDir::new()?;
        let manager = NodeManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: versions.path().to_path_buf(),
            client: Box::leak(Box::new(fixture.client(true)?)),
        };
        assert_eq!(manager.resolve_alias("latest").await?, "21.0.0");
        assert_eq!(manager.resolve_alias("lts").await?, "20.10.0");
        assert_eq!(manager.resolve_alias("lts/iron").await?, "20.10.0");
        assert!(manager.resolve_alias("lts/missing").await.is_err());
        assert_eq!(manager.resolve_alias("v20.10.0").await?, "20.10.0");
        assert_eq!(manager.resolve_requested_version("20").await?, "20.10.0");
        assert_eq!(manager.resolve_requested_version("20.10").await?, "20.10.0");
        assert_eq!(
            fixture.finish().await?,
            vec!["GET /dist/index.json HTTP/1.1"; 6]
        );
        assert_eq!(std::fs::read_dir(versions.path())?.count(), 0);
        Ok(())
    }

    fn fixture_versions() -> Vec<NodeVersion> {
        vec![
            NodeVersion {
                version: "v21.0.0".to_string(),
                lts: LtsStatus::NotLts,
            },
            NodeVersion {
                version: "v20.10.0".to_string(),
                lts: LtsStatus::Lts("Iron".to_string()),
            },
            NodeVersion {
                version: "v20.1.0".to_string(),
                lts: LtsStatus::Lts("Iron".to_string()),
            },
            NodeVersion {
                version: "v18.19.0".to_string(),
                lts: LtsStatus::Lts("Hydrogen".to_string()),
            },
        ]
    }

    #[test]
    fn partial_major_resolves_to_the_newest_matching_fixture() {
        let names = available_version_names(&fixture_versions());
        assert_eq!(
            crate::runtimes::common::resolve_partial_version(&names, "20").as_deref(),
            Some("20.10.0")
        );
    }

    #[test]
    fn partial_request_preserves_request_for_repeated_prefix_manifests() {
        for manifest in [
            r#"[{"version":"vv20.99.0","lts":false}]"#,
            r#"[{"version":"VV20.99.0","lts":false}]"#,
            r#"[{"version":"vV20.99.0","lts":false}]"#,
            r#"[{"version":"Vv20.99.0","lts":false}]"#,
        ] {
            let versions: Vec<NodeVersion> = serde_json::from_str(manifest).unwrap();
            let names = available_version_names(&versions);
            assert_eq!(
                crate::runtimes::resolve_version_request(&names, "20"),
                "20",
                "malformed manifest {manifest:?} must not resolve the request"
            );
        }
    }

    #[test]
    fn partial_request_selects_valid_release_from_mixed_prefix_manifest() {
        let versions: Vec<NodeVersion> = serde_json::from_str(
            r#"[{"version":"vv20.99.0","lts":false},{"version":"VV20.98.0","lts":false},{"version":"vV20.97.0","lts":false},{"version":"Vv20.96.0","lts":false},{"version":"v20.10.0","lts":"Iron"},{"version":"V20.11.0","lts":"Iron"}]"#,
        )
        .unwrap();
        let names = available_version_names(&versions);
        assert_eq!(
            crate::runtimes::resolve_version_request(&names, "20"),
            "20.11.0"
        );
    }

    #[test]
    fn partial_request_accepts_single_lowercase_and_uppercase_manifest_prefixes() {
        for manifest in [
            r#"[{"version":"v20.10.0","lts":false}]"#,
            r#"[{"version":"V20.10.0","lts":false}]"#,
        ] {
            let versions: Vec<NodeVersion> = serde_json::from_str(manifest).unwrap();
            let names = available_version_names(&versions);
            assert_eq!(
                crate::runtimes::resolve_version_request(&names, "20"),
                "20.10.0"
            );
        }
    }

    #[test]
    fn partial_minor_resolves_within_the_fixture_family() {
        let names = available_version_names(&fixture_versions());
        assert_eq!(
            crate::runtimes::common::resolve_partial_version(&names, "20.1").as_deref(),
            Some("20.1.0")
        );
    }

    #[test]
    fn exact_fixture_version_passes_through() {
        let names = available_version_names(&fixture_versions());
        assert_eq!(
            crate::runtimes::common::resolve_partial_version(&names, "20.10.0").as_deref(),
            Some("20.10.0")
        );
    }

    #[test]
    fn unknown_partial_has_no_resolution_and_falls_back_to_the_request() {
        let names = available_version_names(&fixture_versions());
        assert_eq!(
            crate::runtimes::common::resolve_partial_version(&names, "22"),
            None
        );
        assert_eq!(crate::runtimes::resolve_version_request(&names, "22"), "22");
        // Garbage never reaches the vendor list: it is not partial, so the
        // manager passes it through to the existing not-found UX.
        assert!(!crate::runtimes::common::is_partial_version("garbage"));
        assert_eq!(
            crate::runtimes::resolve_version_request(&names, "garbage"),
            "garbage"
        );
    }

    #[test]
    fn node_platform_uses_host_os_and_arch() {
        const EXPECTED: Option<&str> = if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            Some("linux-x64")
        } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
            Some("linux-arm64")
        } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
            Some("darwin-x64")
        } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            Some("darwin-arm64")
        } else {
            None
        };
        let platform = node_platform().expect("host platform should be supported");
        let expected = EXPECTED.expect("unsupported test host");
        assert_eq!(platform, expected);
        assert!(platform.contains('-'));
        assert!(!platform.starts_with("linux-") || std::env::consts::OS == "linux");
    }

    #[cfg(target_os = "macos")]
    mod native_zombie_cause {
        use anyhow::{Context, Result, ensure};
        use nix::{
            errno::Errno,
            libc,
            sys::signal::{Signal, killpg},
            unistd::Pid,
        };
        use std::{
            mem::{MaybeUninit, size_of},
            os::unix::process::CommandExt,
            process::{Child, Command, Stdio},
            time::{Duration, Instant},
        };

        #[derive(Debug, PartialEq, Eq)]
        struct Identity {
            pid: u32,
            pgid: u32,
            ppid: u32,
            status: u32,
            uid: u32,
            ruid: u32,
            start_sec: u64,
            start_usec: u64,
        }

        // Direct child ownership is armed immediately. This helper never signals a
        // process group after releasing the leader's waitid(NOWAIT) identity pin.
        struct OwnedLeader(Option<Child>);
        impl Drop for OwnedLeader {
            fn drop(&mut self) {
                if self.0.is_some() {
                    eprintln!("MAC_CAUSE_FIXTURE_FAILURE_CLEANUP fallback=true");
                    if let Err(error) = self.cleanup(true) {
                        // Drop cannot return an error. Explicit cleanup is mandatory
                        // before a normal test return; this fallback accompanies an
                        // existing proof failure/unwind, never a successful result.
                        eprintln!("MAC_CAUSE_INCONCLUSIVE_CLEANUP {error:#}");
                    }
                }
            }
        }
        impl OwnedLeader {
            fn cleanup(&mut self, terminate: bool) -> Result<()> {
                let child = self.0.as_mut().context("missing owned leader")?;
                let end = Instant::now() + Duration::from_secs(2);
                if terminate {
                    // Exact still-owned direct Child only. No released process group
                    // is signaled by this cleanup path. A kill error still permits
                    // bounded try_wait to determine that it has already exited.
                    let killed = child.kill();
                    eprintln!(
                        "MAC_CAUSE_EXACT_CHILD_KILL pid={} result={killed:?}",
                        child.id()
                    );
                }
                loop {
                    match child
                        .try_wait()
                        .context("MAC_CAUSE_INCONCLUSIVE_CLEANUP owned causal leader try_wait")?
                    {
                        Some(status) => {
                            self.0.take();
                            eprintln!(
                                "MAC_CAUSE_OWNED_LEADER_REAP {status:?} terminate={terminate}"
                            );
                            ensure!(
                                terminate || status.success(),
                                "MAC_CAUSE_INCONCLUSIVE_CLEANUP causal leader exited abnormally"
                            );
                            return Ok(());
                        }
                        None => {
                            ensure!(
                                Instant::now() < end,
                                "MAC_CAUSE_INCONCLUSIVE_CLEANUP owned-child reap deadline exceeded"
                            );
                            std::thread::sleep(Duration::from_millis(2));
                        }
                    }
                }
            }
        }

        fn snapshot(pgid: i32) -> Result<Vec<Identity>> {
            // Controlled fixture has ONE direct child and no descendants. A small
            // 16-PID bound is below the pinned kernel's nprocs+20 internal bound;
            // count < caller capacity alone is insufficient for arbitrarily large
            // buffers if the kernel independently caps its allocation.
            let mut pids = [0_i32; 16];
            let bytes = i32::try_from(size_of::<[i32; 16]>())?;
            // SAFETY: valid initialized writable array; capacity parameter is BYTES.
            let count = unsafe { libc::proc_listpgrppids(pgid, pids.as_mut_ptr().cast(), bytes) };
            eprintln!(
                "MAC_CAUSE_GROUP_COUNT pgid={pgid} pid_count={count} capacity=16 bytes={bytes}"
            );
            ensure!(
                count > 0 && count < 16,
                "empty/error/truncated group enumeration"
            );
            let ids = &mut pids[..usize::try_from(count)?];
            ids.sort_unstable();
            ensure!(ids.iter().all(|pid| *pid > 0), "invalid group PID");
            ensure!(
                ids.windows(2).all(|pair| pair[0] != pair[1]),
                "duplicate PID"
            );
            let mut rows = Vec::new();
            for pid in ids.iter().copied() {
                let mut info = MaybeUninit::<libc::proc_bsdinfo>::zeroed();
                let size = i32::try_from(size_of::<libc::proc_bsdinfo>())?;
                // SAFETY: locked libc's typed buffer, exact capacity. arg=1 requests
                // zombie lookup; never assume_init after an error/partial response.
                let got = unsafe {
                    libc::proc_pidinfo(
                        pid,
                        libc::PROC_PIDTBSDINFO,
                        1,
                        info.as_mut_ptr().cast(),
                        size,
                    )
                };
                ensure!(
                    got == size,
                    "BSDINFO incomplete: pid={pid} got={got} required={size}"
                );
                // SAFETY: the preceding exact-size response initialized this buffer.
                let info = unsafe { info.assume_init() };
                let row = Identity {
                    pid: info.pbi_pid,
                    pgid: info.pbi_pgid,
                    ppid: info.pbi_ppid,
                    status: info.pbi_status,
                    uid: info.pbi_uid,
                    ruid: info.pbi_ruid,
                    start_sec: info.pbi_start_tvsec,
                    start_usec: info.pbi_start_tvusec,
                };
                ensure!(
                    row.pid == u32::try_from(pid)? && row.pgid == u32::try_from(pgid)?,
                    "PID/group identity changed"
                );
                eprintln!("MAC_CAUSE_MEMBER {row:?}");
                rows.push(row);
            }
            Ok(rows)
        }

        pub(super) fn emit_harness_identity() -> Result<()> {
            use sha2::Digest as _;
            use std::io::Read as _;
            let exe =
                std::env::current_exe().context("MAC_CAUSE_INCONCLUSIVE_HARNESS current_exe")?;
            let mut file = std::fs::File::open(&exe)
                .context("MAC_CAUSE_INCONCLUSIVE_HARNESS open current executable")?;
            ensure!(
                file.metadata()?.is_file(),
                "MAC_CAUSE_INCONCLUSIVE_HARNESS nonregular executable"
            );
            let mut hash = sha2::Sha256::new();
            let mut buffer = [0_u8; 64 * 1024];
            let mut observed_bytes = 0_u64;
            loop {
                let count = file
                    .read(&mut buffer)
                    .context("MAC_CAUSE_INCONCLUSIVE_HARNESS read current executable")?;
                if count == 0 {
                    break;
                }
                hash.update(&buffer[..count]);
                observed_bytes = observed_bytes
                    .checked_add(u64::try_from(count)?)
                    .context("MAC_CAUSE_INCONCLUSIVE_HARNESS byte count overflow")?;
            }
            ensure!(
                observed_bytes == file.metadata()?.len(),
                "MAC_CAUSE_INCONCLUSIVE_HARNESS executable length changed"
            );
            eprintln!(
                "MAC_CAUSE_HARNESS_IDENTITY sha256={:x} bytes={observed_bytes} os={} arch={} path={exe:?}",
                hash.finalize(),
                std::env::consts::OS,
                std::env::consts::ARCH
            );
            Ok(())
        }

        pub(super) fn prove_owned_native_cause() -> Result<()> {
            let child = Command::new("/bin/sh")
                .args(["-c", "exit 0"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0)
                .spawn()
                .context("spawn owned causal fixture")?;
            let mut owner = OwnedLeader(Some(child));
            let pgid = i32::try_from(owner.0.as_ref().context("missing leader")?.id())?;
            let proof = (|| -> Result<()> {
                use rustix::process::{Pid as WaitPid, WaitId, WaitIdOptions, waitid};
                let pid = WaitPid::from_raw(pgid).context("invalid owned leader PID")?;
                let end = Instant::now() + Duration::from_secs(2);
                loop {
                    if waitid(
                        WaitId::Pid(pid),
                        WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
                    )?
                    .is_some()
                    {
                        break;
                    }
                    ensure!(
                        Instant::now() < end,
                        "fixture exit observation exceeded deadline"
                    );
                    std::thread::sleep(Duration::from_millis(2));
                }
                // SAFETY: getuid/geteuid have no pointer or ownership requirements.
                let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
                let caller = std::process::id();
                eprintln!(
                    "MAC_CAUSE_ACTOR uid={uid} euid={euid} ppid={caller} pgid={pgid} waitid_nowait=true"
                );
                ensure!(uid != 0 && uid == euid, "ordinary caller required");
                let before = snapshot(pgid)?;
                ensure!(before.len() == 1, "controlled one-member group changed");
                for row in &before {
                    ensure!(
                        row.pid == u32::try_from(pgid)?
                            && row.ppid == caller
                            && row.status == libc::SZOMB
                            && row.uid == euid
                            && row.ruid == uid
                            && row.start_sec > 0,
                        "owned zombie leader proof failed"
                    );
                }
                let raw = killpg(Pid::from_raw(pgid), Signal::SIGKILL);
                eprintln!("MAC_CAUSE_RAW_GROUP_SIGKILL pgid={pgid} result={raw:?}");
                let after = snapshot(pgid)?;
                ensure!(
                    before == after,
                    "group identity/state changed across raw syscall"
                );
                eprintln!("MAC_CAUSE_GROUP_STABLE before_equals_after=true leader_pin_held=true");
                ensure!(
                    raw == Err(Errno::EPERM),
                    "native zombie-only EPERM precondition absent"
                );
                Ok(())
            })();
            // Proof errors use the guard's exact owned-child cleanup; successful
            // proof performs ordinary wait only after every group observation.
            let cleaned = owner.cleanup(proof.is_err());
            cleaned?;
            proof?;
            Ok(())
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn node_accepts_valid_candidate_after_native_zombie_group_cause_proof() -> Result<()> {
        native_zombie_cause::emit_harness_identity()?;
        native_zombie_cause::prove_owned_native_cause()?;
        let directory = tempfile::tempdir()?;
        write_node_probe(directory.path(), "printf 'v22.0.0\\n'", true)?;
        let actual = probe_node(
            directory.path(),
            "22.0.0",
            std::time::Duration::from_secs(5),
        )
        .await;
        eprintln!("MAC_CAUSE_ACTUAL_NODE_PROBE {actual:?}");
        if let Err(error) = &actual {
            let exact_context = error.chain().any(|cause| {
                cause.to_string() == "Failed to terminate Node.js probe process group"
            });
            let typed_eperm = error.chain().any(|cause| {
                cause.downcast_ref::<nix::errno::Errno>() == Some(&nix::errno::Errno::EPERM)
            });
            if !exact_context || !typed_eperm {
                anyhow::bail!(
                    "MAC_CAUSE_INCONCLUSIVE_PRODUCTION_ERROR unexpected probe failure: {error:#}"
                );
            }
            eprintln!("MAC_CAUSE_ACTUAL_PROBE_CLASSIFICATION EXPECTED_BASELINE_EPERM {error:#}");
        } else {
            eprintln!("MAC_CAUSE_ACTUAL_PROBE_CLASSIFICATION VALID_PROBE_ACCEPTED");
        }
        assert!(
            actual.is_ok(),
            "valid candidate refused after paired native cause proof: {actual:?}"
        );
        Ok(())
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[derive(Clone, Copy)]
    enum NodeCleanupCase {
        Live,
        AlreadyTerminal,
        ExitRaceEsrch,
        ExitRaceEio,
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn cleanup_probe_exit_ready(pid: i32) -> Result<bool> {
        use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
        let pid = Pid::from_raw(pid).context("invalid fixture PID")?;
        waitid(
            WaitId::Pid(pid),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
        )
        .map(|status| status.is_some())
        .context("observe cleanup fixture exit")
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn release_cleanup_probe(root: &Path, pid: i32) -> Result<()> {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let end = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut release = loop {
            match std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(nix::libc::O_NONBLOCK)
                .open(root.join("probe.release"))
            {
                Ok(file) => break file,
                Err(error) if error.raw_os_error() != Some(nix::libc::ENXIO) => {
                    return Err(error).context("FIFO open failed");
                }
                Err(_) => {
                    anyhow::ensure!(
                        std::time::Instant::now() < end,
                        "FIFO reader did not arrive"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
            }
        };
        release.write_all(b"release\n")?;
        drop(release);
        while !cleanup_probe_exit_ready(pid)? {
            anyhow::ensure!(
                std::time::Instant::now() < end,
                "fixture did not exit after release"
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn counted_signal<'a>(
        calls: &'a mut usize,
        delegate: impl FnOnce(&mut tokio::process::Child) -> std::io::Result<()> + 'a,
    ) -> impl FnOnce(&mut tokio::process::Child) -> std::io::Result<()> + 'a {
        move |child| {
            *calls += 1;
            delegate(child)
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    async fn assert_node_cleanup_boundary(case: NodeCleanupCase) -> Result<()> {
        let directory = tempfile::tempdir()?;
        nix::unistd::mkfifo(
            directory.path().join("probe.release").as_path(),
            nix::sys::stat::Mode::from_bits_truncate(0o600),
        )
        .context("create fixture FIFO")?;
        write_node_probe(
            directory.path(),
            &format!(
                r#"trap '' PIPE; printf '%s\n' "$$" > probe.pid; printf READY > probe.ready; printf '%s' '{}'; IFS= read -r release < probe.release"#,
                "x".repeat(5000)
            ),
            true,
        )
        .context("write oversized cleanup fixture")?;
        let mut group_precondition = Ok(());
        let mut leader_precondition = Ok(());
        let mut groups = Vec::new();
        let mut leader_calls = 0_usize;
        let result = probe_node_with_signals(
            directory.path(),
            "22.0.0",
            std::time::Duration::from_secs(5),
            |group| {
                groups.push(group.as_raw());
                group_precondition = if matches!(case, NodeCleanupCase::AlreadyTerminal) {
                    release_cleanup_probe(directory.path(), group.as_raw())
                } else {
                    cleanup_probe_exit_ready(group.as_raw()).and_then(|ready| {
                        anyhow::ensure!(!ready, "leader exited before injected group EPERM");
                        Ok(())
                    })
                };
                Err(nix::errno::Errno::EPERM)
            },
            counted_signal(&mut leader_calls, |child| {
                leader_precondition = match case {
                    NodeCleanupCase::ExitRaceEsrch | NodeCleanupCase::ExitRaceEio => child
                        .id()
                        .context("fixture child identity absent")
                        .and_then(|pid| {
                            release_cleanup_probe(directory.path(), i32::try_from(pid)?)
                        }),
                    NodeCleanupCase::Live | NodeCleanupCase::AlreadyTerminal => Ok(()),
                };
                match case {
                    NodeCleanupCase::Live => child.start_kill(),
                    NodeCleanupCase::ExitRaceEsrch => {
                        Err(std::io::Error::from_raw_os_error(nix::libc::ESRCH))
                    }
                    NodeCleanupCase::AlreadyTerminal | NodeCleanupCase::ExitRaceEio => {
                        Err(std::io::Error::from_raw_os_error(nix::libc::EIO))
                    }
                }
            }),
        )
        .await;
        group_precondition.context("HARNESS group boundary precondition failed after cleanup")?;
        leader_precondition.context("HARNESS leader boundary precondition failed after cleanup")?;
        let error = result.expect_err("oversized probe must never be accepted");
        let message = format!("{error:#}");
        #[cfg(target_os = "macos")]
        {
            let expected = if matches!(case, NodeCleanupCase::ExitRaceEio) {
                "Failed to terminate Node.js probe leader"
            } else {
                "exceeds 4096"
            };
            assert!(message.contains(expected), "wrong refusal: {message}");
        }
        #[cfg(target_os = "linux")]
        {
            assert!(
                message.contains("Node.js version probe output exceeds 4096 bytes"),
                "capture refusal was lost: {message}"
            );
            assert!(
                message.contains("Failed to terminate Node.js probe process group"),
                "group refusal was lost: {message}"
            );
            assert_eq!(
                error.downcast_ref::<nix::errno::Errno>(),
                Some(&nix::errno::Errno::EPERM)
            );
        }
        assert_eq!(
            leader_calls,
            usize::from(!matches!(case, NodeCleanupCase::AlreadyTerminal))
        );
        assert_eq!(
            fs::read_to_string(directory.path().join("probe.ready"))?,
            "READY"
        );
        let pid: i32 = fs::read_to_string(directory.path().join("probe.pid"))?
            .trim()
            .parse()?;
        assert_eq!(groups, [pid]);
        assert_eq!(
            nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None),
            Err(nix::errno::Errno::ESRCH)
        );
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn node_cleanup_live_overflow_injected_group_eperm() -> Result<()> {
        assert_node_cleanup_boundary(NodeCleanupCase::Live).await
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn node_cleanup_already_terminal_skips_direct_signal() -> Result<()> {
        assert_node_cleanup_boundary(NodeCleanupCase::AlreadyTerminal).await
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn node_cleanup_racing_exit_esrch_retains_overflow() -> Result<()> {
        assert_node_cleanup_boundary(NodeCleanupCase::ExitRaceEsrch).await
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn node_cleanup_racing_exit_eio_remains_failure() -> Result<()> {
        assert_node_cleanup_boundary(NodeCleanupCase::ExitRaceEio).await
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn node_linux_cleanup_live_overflow_injected_group_eperm() -> Result<()> {
        assert_node_cleanup_boundary(NodeCleanupCase::Live).await
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn node_linux_cleanup_already_terminal_skips_direct_signal() -> Result<()> {
        assert_node_cleanup_boundary(NodeCleanupCase::AlreadyTerminal).await
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn node_linux_cleanup_racing_exit_esrch_retains_overflow() -> Result<()> {
        assert_node_cleanup_boundary(NodeCleanupCase::ExitRaceEsrch).await
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn node_linux_cleanup_racing_exit_eio_retains_group_failure() -> Result<()> {
        assert_node_cleanup_boundary(NodeCleanupCase::ExitRaceEio).await
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn node_linux_cleanup_valid_output_retains_group_failure() -> Result<()> {
        let directory = tempfile::tempdir()?;
        write_node_probe(
            directory.path(),
            r#"printf '%s\n' "$$" > probe.pid; printf READY > probe.ready; printf 'v22.0.0\n'"#,
            true,
        )
        .context("write valid-output cleanup fixture")?;
        let mut group_precondition = Ok(());
        let mut groups = Vec::new();
        let mut leader_calls = 0_usize;
        let result = probe_node_with_signals(
            directory.path(),
            "22.0.0",
            std::time::Duration::from_secs(5),
            |group| {
                groups.push(group.as_raw());
                group_precondition = cleanup_probe_exit_ready(group.as_raw()).and_then(|ready| {
                    anyhow::ensure!(
                        ready,
                        "valid-output leader was not terminal at group cleanup"
                    );
                    Ok(())
                });
                Err(nix::errno::Errno::EPERM)
            },
            counted_signal(&mut leader_calls, tokio::process::Child::start_kill),
        )
        .await;
        group_precondition.context("HARNESS valid-output precondition failed after cleanup")?;
        let error = result.expect_err("valid output must not hide failed group cleanup");
        assert_eq!(
            error.to_string(),
            "Failed to terminate Node.js probe process group"
        );
        assert_eq!(
            error.downcast_ref::<nix::errno::Errno>(),
            Some(&nix::errno::Errno::EPERM)
        );
        assert_eq!(leader_calls, 0);
        assert_eq!(
            fs::read_to_string(directory.path().join("probe.ready"))?,
            "READY"
        );
        let pid: i32 = fs::read_to_string(directory.path().join("probe.pid"))?
            .trim()
            .parse()?;
        assert_eq!(groups, [pid]);
        assert_eq!(
            nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None),
            Err(nix::errno::Errno::ESRCH)
        );
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn node_cleanup_release_missing_fifo_reports_enoent() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let error =
            release_cleanup_probe(directory.path(), 1).expect_err("missing release FIFO must fail");
        assert_eq!(error.to_string(), "FIFO open failed");
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::raw_os_error),
            Some(nix::libc::ENOENT)
        );
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn node_cleanup_release_fifo_without_reader_reports_timeout() -> Result<()> {
        let directory = tempfile::tempdir()?;
        nix::unistd::mkfifo(
            directory.path().join("probe.release").as_path(),
            nix::sys::stat::Mode::from_bits_truncate(0o600),
        )
        .context("create readerless cleanup FIFO")?;
        let started = std::time::Instant::now();
        let error = release_cleanup_probe(directory.path(), 1)
            .expect_err("release FIFO without a reader must fail within its bound");
        assert_eq!(error.to_string(), "FIFO reader did not arrive");
        let elapsed = started.elapsed();
        assert!(elapsed >= std::time::Duration::from_secs(2));
        assert!(elapsed < std::time::Duration::from_secs(10));
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn node_cleanup_release_live_reader_reports_exit_timeout() -> Result<()> {
        use std::process::Stdio;
        let directory = tempfile::tempdir()?;
        for name in ["probe.release", "probe.hold"] {
            nix::unistd::mkfifo(
                directory.path().join(name).as_path(),
                nix::sys::stat::Mode::from_bits_truncate(0o600),
            )
            .context("create held-reader cleanup FIFO")?;
        }
        let mut child = tokio::process::Command::new("/bin/sh")
            .args([
                "-c",
                "IFS= read -r release < probe.release; printf '%s' \"$release\" > probe.observed; printf HELD > probe.held; IFS= read -r hold < probe.hold",
            ])
            .current_dir(directory.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .context("spawn held cleanup reader")?;
        let pid = child.id().and_then(|pid| i32::try_from(pid).ok());
        let result = pid
            .context("held reader PID unavailable")
            .and_then(|pid| release_cleanup_probe(directory.path(), pid));
        let killed = child.start_kill();
        let reaped = tokio::time::timeout(std::time::Duration::from_secs(2), child.wait()).await;
        let status = reaped
            .context("held cleanup reader reap timed out")?
            .context("reap held cleanup reader")?;
        killed.context("terminate held cleanup reader")?;
        let pid = pid.context("held reader PID unavailable after cleanup")?;
        let error = result.expect_err("a released live reader must reach the exit deadline");
        assert_eq!(error.to_string(), "fixture did not exit after release");
        assert_eq!(
            fs::read_to_string(directory.path().join("probe.observed"))?,
            "release"
        );
        assert_eq!(
            fs::read_to_string(directory.path().join("probe.held"))?,
            "HELD"
        );
        assert!(!status.success());
        assert_eq!(
            nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None),
            Err(nix::errno::Errno::ESRCH)
        );
        Ok(())
    }

    #[tokio::test]
    async fn resolve_version_returns_upstream_error_when_no_local_match_exists() -> Result<()> {
        let dir = tempfile::TempDir::new()?;
        let dead_client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(std::time::Duration::from_millis(50))
            .timeout(std::time::Duration::from_millis(100))
            .resolve(
                "nodejs.org",
                std::net::SocketAddr::from(([127, 0, 0, 1], 1)),
            )
            .build()?;
        let manager = NodeManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: dir.path().to_path_buf(),
            client: Box::leak(Box::new(dead_client)),
        };
        assert!(manager.resolve_requested_version("22").await.is_err());
        let file_dir = dir.path().join("not-a-dir");
        fs::write(&file_dir, b"x")?;
        let bad_dir_manager = NodeManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: file_dir,
            client: manager.client,
        };
        assert!(
            bad_dir_manager
                .resolve_requested_version("22")
                .await
                .is_err()
        );
        Ok(())
    }
}

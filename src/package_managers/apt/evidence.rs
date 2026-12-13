//! Collect resolved package identities, source versions and repository evidence
//! for both the read-only APT review and the locked transaction.

use anyhow::{Context, Result};
use rust_apt::Cache;

use crate::package_managers::types::{SecurityOrigin, SecurityPackage};

type AptTransactionEvidence = (Vec<SecurityPackage>, Vec<serde_json::Value>, Vec<String>);

#[derive(Debug, Clone, serde::Serialize)]
struct AptRepositoryEvidence {
    origin: Option<String>,
    site: Option<String>,
    archive: Option<String>,
    index_path: Option<String>,
    label: Option<String>,
    downloadable: bool,
    native_trusted: Option<bool>,
    archive_uri: Option<String>,
    sha256: Option<String>,
}

fn apt_repository_matches_vendor(expected: &str, record: &AptRepositoryEvidence) -> bool {
    // IsTrusted also permits configured trusted=yes. The publisher transport
    // must be established independently; other mirrors need signer evidence.
    if !record.downloadable
        || record.native_trusted != Some(true)
        || record.origin.as_deref() != Some(expected)
    {
        return false;
    }
    let Some(uri) = record
        .archive_uri
        .as_deref()
        .and_then(|uri| reqwest::Url::parse(uri).ok())
    else {
        return false;
    };
    if uri.scheme() != "https"
        || !uri.username().is_empty()
        || uri.password().is_some()
        || uri.port_or_known_default() != Some(443)
        || uri.query().is_some()
        || uri.fragment().is_some()
        || record.site.as_deref() != uri.host_str()
    {
        return false;
    }
    let path = uri.path();
    let normalized = path.to_ascii_lowercase();
    if normalized.contains("%2f")
        || normalized.contains("%5c")
        || normalized.contains("%2e")
        || std::path::Path::new(path).extension() != Some(std::ffi::OsStr::new("deb"))
    {
        return false;
    }
    match (expected, uri.host_str()) {
        ("Debian", Some("deb.debian.org")) => {
            path.starts_with("/debian/pool/") || path.starts_with("/debian-security/pool/")
        }
        ("Debian", Some("security.debian.org")) => path.starts_with("/debian-security/pool/"),
        ("Ubuntu", Some("archive.ubuntu.com" | "security.ubuntu.com")) => {
            path.starts_with("/ubuntu/pool/")
        }
        ("Ubuntu", Some("ports.ubuntu.com")) => path.starts_with("/ubuntu-ports/pool/"),
        _ => false,
    }
}

pub(super) fn apt_transaction_evidence(cache: &Cache) -> Result<AptTransactionEvidence> {
    let mut actions = Vec::new();
    let (inventory, gaps) = collect_evidence(cache, Some(&mut actions))?;
    Ok((inventory, actions, gaps))
}

pub(super) fn review_inventory(cache: &Cache) -> Result<(Vec<SecurityPackage>, Vec<String>)> {
    collect_evidence(cache, None)
}

// Only the locked review needs a serialized action list for the commit context.
fn collect_evidence(
    cache: &Cache,
    mut actions: Option<&mut Vec<serde_json::Value>>,
) -> Result<(Vec<SecurityPackage>, Vec<String>)> {
    let mut inventory = Vec::new();
    let mut missing_hashes = 0_usize;
    let mut unknown_publishers = 0_usize;
    let expected_origin = match crate::core::env::distro::detect_distro() {
        crate::core::env::distro::Distro::Debian => Some("Debian"),
        crate::core::env::distro::Distro::Ubuntu => Some("Ubuntu"),
        _ => None,
    };
    for package in cache.get_changes(true) {
        if package.marked_delete() {
            if let Some(out) = &mut actions {
                out.push(serde_json::json!({
                    "remove": package.fullname(true),
                    "version": package.installed().map(|version| version.version().to_owned()),
                }));
            }
            continue;
        }
        let version = package
            .install_version()
            .context("APT change lacks resolved installation version")?;
        let origins = version
            .version_files()
            .map(|record| {
                let file = record.package_file();
                let downloadable = file.is_downloadable();
                let fields = record.lookup();
                AptRepositoryEvidence {
                    origin: file.origin().map(str::to_owned),
                    site: file.site().map(str::to_owned),
                    archive: file.archive().map(str::to_owned),
                    index_path: file.filename().map(str::to_owned),
                    label: file.label().map(str::to_owned),
                    downloadable,
                    native_trusted: downloadable.then(|| file.index_file().is_trusted()),
                    archive_uri: downloadable
                        .then(|| file.index_file().archive_uri(&fields.filename())),
                    sha256: fields.hash_find("sha256".into()),
                }
            })
            .collect::<Vec<_>>();
        let native_origin = expected_origin.is_some_and(|expected| {
            let mut downloadable = origins
                .iter()
                .filter(|record| record.downloadable)
                .peekable();
            downloadable.peek().is_some()
                && downloadable.all(|record| apt_repository_matches_vendor(expected, record))
        });
        // rust-apt Version::sha256 reads the first version file.
        let digest = origins.first().and_then(|record| record.sha256.as_deref());
        if digest.is_none_or(|value| {
            value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
        }) {
            missing_hashes += 1;
        }
        if !native_origin {
            unknown_publishers += 1;
        }
        let identity = SecurityPackage {
            origin: if native_origin {
                SecurityOrigin::DistributionPackage
            } else {
                SecurityOrigin::OtherRepository {
                    repository: "APT configured repositories".into(),
                }
            },
            name: package.name().to_owned(),
            version: version.version().to_owned(),
            advisory_source: Some((
                version.source_name().to_owned(),
                version.source_version().to_owned(),
            )),
            architecture: Some(version.arch().to_owned()),
            description: version.summary().unwrap_or_default(),
            licenses: Vec::new(),
        };
        if let Some(out) = &mut actions {
            out.push(serde_json::json!({
                "install": identity.name,
                "version": identity.version,
                "source": identity.advisory_source,
                "architecture": identity.architecture,
                "sha256": digest,
                "uris": origins.iter().filter_map(|record| record.archive_uri.as_ref()).collect::<Vec<_>>(),
                "repositories": origins,
            }));
        }
        inventory.push(identity);
    }
    // Review treats any gap as incomplete coverage for the whole transaction.
    // Keep every subject and its repository/hash evidence above, but report
    // each cause once so large upgrades do not exceed the gap-count limit.
    let mut gaps = Vec::new();
    if missing_hashes > 0 {
        gaps.push(format!(
            "APT could not establish SHA256 archive identity for {missing_hashes} of {} resolved packages.",
            inventory.len()
        ));
    }
    if unknown_publishers > 0 {
        gaps.push(format!(
            "APT publisher identity is unestablished for {unknown_publishers} of {} resolved packages. Release Origin and configured trust alone do not identify the signer. Coverage requires matching vendor HTTPS archive/site and native index trust. Other mirrors remain Unknown.",
            inventory.len()
        ));
    }
    Ok((inventory, gaps))
}

#[cfg(all(test, unix))]
mod tests {
    #[test]
    fn spoofed_release_origin_or_configured_trust_never_establish_vendor_mapping() {
        let official = super::AptRepositoryEvidence {
            origin: Some("Debian".into()),
            site: Some("deb.debian.org".into()),
            archive: Some("stable".into()),
            index_path: Some("/var/lib/apt/lists/controlled_Packages".into()),
            label: Some("Debian".into()),
            downloadable: true,
            native_trusted: Some(true),
            archive_uri: Some(
                "https://deb.debian.org/debian/pool/main/f/fixture/fixture_1-1_amd64.deb".into(),
            ),
            sha256: Some("0".repeat(64)),
        };
        assert!(super::apt_repository_matches_vendor("Debian", &official));
        assert!(!super::apt_repository_matches_vendor("Ubuntu", &official));
        for (site, uri, trusted) in [
            (
                "attacker.invalid",
                "https://attacker.invalid/debian/pool/fixture_1.deb",
                true,
            ),
            (
                "deb.debian.org.attacker.invalid",
                "https://deb.debian.org.attacker.invalid/debian/pool/fixture_1.deb",
                true,
            ),
            (
                "deb.debian.org",
                "https://attacker.invalid/debian/pool/fixture_1.deb",
                true,
            ),
            (
                "deb.debian.org",
                "http://deb.debian.org/debian/pool/fixture_1.deb",
                true,
            ),
            (
                "deb.debian.org",
                "https://deb.debian.org/unestablished/fixture_1.deb",
                true,
            ),
            (
                "deb.debian.org",
                "https://deb.debian.org/debian/pool/fixture_1.deb?source=other",
                true,
            ),
            (
                "deb.debian.org",
                "https://deb.debian.org/debian/pool/fixture_1.deb",
                false,
            ),
            (
                "mirror.invalid",
                "https://mirror.invalid/debian/pool/fixture_1.deb",
                true,
            ),
        ] {
            let record = super::AptRepositoryEvidence {
                site: Some(site.into()),
                archive_uri: Some(uri.into()),
                native_trusted: Some(trusted),
                ..official.clone()
            };
            assert!(
                !super::apt_repository_matches_vendor("Debian", &record),
                "Origin spoof mapped: {record:?}"
            );
        }
    }
}

use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::core::security::artifact;

const PREFIX: &str = "/__omg_install/";
const MAX_ITEMS: usize = 4096;
const MAX_DESCRIPTOR_BYTES: u64 = 1024 * 1024;
pub const ELEVATED_INSTALL: &str = "install-plan";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum InstallIntent {
    Requested,
    Automatic,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OfficialTarget {
    pub repository: String,
    pub name: String,
    pub relations: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub enum InstallTarget {
    Named(String),
    Resolved(OfficialTarget),
    Archive(String),
    LocalArchive(String),
}

impl InstallTarget {
    pub(crate) fn argument(&self) -> String {
        match self {
            Self::Named(name) => name.clone(),
            Self::Resolved(target) => format!("{}/{}", target.repository, target.name),
            Self::Archive(handoff) | Self::LocalArchive(handoff) => handoff.clone(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstallItem {
    pub target: InstallTarget,
    pub intent: InstallIntent,
}

#[derive(Debug)]
pub struct InstallRequest {
    items: Vec<InstallItem>,
}

impl InstallRequest {
    pub fn new(items: Vec<InstallItem>) -> Result<Self> {
        anyhow::ensure!(
            !items.is_empty() && items.len() <= MAX_ITEMS,
            "Invalid installation item count"
        );
        let aur_archives = matches!(items[0].target, InstallTarget::Archive(_));
        let mut identities = HashSet::with_capacity(items.len());
        for item in &items {
            anyhow::ensure!(
                matches!(item.target, InstallTarget::Archive(_)) == aur_archives,
                "Repository targets and built archives require separate installation requests"
            );
            let identity = match &item.target {
                InstallTarget::Named(name) => {
                    crate::core::security::validate_package_name(name)?;
                    name.rsplit_once('/')
                        .map_or(name.as_str(), |(_, name)| name)
                }
                InstallTarget::Resolved(target) => {
                    crate::core::security::validate_package_name(&target.repository)?;
                    crate::core::security::validate_package_name(&target.name)?;
                    anyhow::ensure!(
                        !target.repository.contains('/') && !target.name.contains('/'),
                        "Resolved repository and package names must be unqualified"
                    );
                    anyhow::ensure!(
                        !target.relations.is_empty(),
                        "Resolved installation target requires its original relations"
                    );
                    for relation in &target.relations {
                        anyhow::ensure!(
                            !relation.is_empty() && relation.len() <= 16 * 1024,
                            "Invalid installation relation length"
                        );
                        relation
                            .parse::<alpm_types::PackageRelation>()
                            .with_context(|| {
                                format!("Invalid installation relation '{relation}'")
                            })?;
                    }
                    target.name.as_str()
                }
                InstallTarget::Archive(handoff) | InstallTarget::LocalArchive(handoff) => {
                    anyhow::ensure!(
                        handoff.len() <= 16 * 1024,
                        "Installation target is too long"
                    );
                    artifact::ArchiveSnapshot::from_handoff(handoff)?
                        .context("Package archive requires a sealed archive handoff")?;
                    handoff.as_str()
                }
            };
            anyhow::ensure!(identities.insert(identity), "Duplicate installation target");
        }
        let request = Self { items };
        anyhow::ensure!(
            request.encode()?.len() as u64 <= MAX_DESCRIPTOR_BYTES,
            "Installation descriptor exceeds size limit"
        );
        Ok(request)
    }

    pub(crate) fn items(&self) -> &[InstallItem] {
        &self.items
    }

    pub(crate) fn kind(&self) -> super::TransactionKind {
        if matches!(self.items[0].target, InstallTarget::Archive(_)) {
            super::TransactionKind::InstallAurArtifact
        } else if self
            .items
            .iter()
            .any(|item| matches!(item.target, InstallTarget::LocalArchive(_)))
        {
            super::TransactionKind::InstallLocalArchive
        } else {
            super::TransactionKind::Install
        }
    }

    fn encode(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&WireRequest {
            version: 1,
            items: &self.items,
        })?)
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        anyhow::ensure!(
            bytes.len() as u64 <= MAX_DESCRIPTOR_BYTES,
            "Installation descriptor exceeds size limit"
        );
        let wire: OwnedWireRequest = serde_json::from_slice(bytes)?;
        anyhow::ensure!(
            wire.version == 1,
            "Unsupported installation descriptor version"
        );
        Self::new(wire.items)
    }

    pub(crate) fn seal(&self) -> Result<SealedInstallRequest> {
        use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};
        let bytes = self.encode()?;
        let mut file = File::from(memfd_create(
            "omg-install",
            MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
        )?);
        file.write_all(&bytes)?;
        file.flush()?;
        fcntl_add_seals(
            &file,
            SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
        )?;
        Ok(SealedInstallRequest {
            file,
            digest: hex::encode(Sha256::digest(&bytes)),
        })
    }
}

#[derive(Serialize)]
struct WireRequest<'a> {
    version: u8,
    items: &'a [InstallItem],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnedWireRequest {
    version: u8,
    items: Vec<InstallItem>,
}

pub(crate) struct SealedInstallRequest {
    file: File,
    digest: String,
}

impl SealedInstallRequest {
    pub(crate) fn handoff(&self) -> String {
        format!(
            "{PREFIX}{}/{}/{}",
            std::process::id(),
            self.file.as_raw_fd(),
            self.digest
        )
    }
}

fn read_handoff(handoff: &str) -> Result<InstallRequest> {
    use rustix::fs::{SealFlags, fcntl_get_seals};
    let rest = handoff
        .strip_prefix(PREFIX)
        .context("Invalid installation descriptor")?;
    let (pid_str, after_pid) = rest
        .split_once('/')
        .context("Malformed installation descriptor")?;
    let (fd_str, hash) = after_pid
        .split_once('/')
        .context("Malformed installation descriptor")?;
    anyhow::ensure!(!hash.contains('/'), "Malformed installation descriptor");
    let pid: u32 = pid_str.parse()?;
    let fd: u32 = fd_str.parse()?;
    let mut expected_digest = [0_u8; 32];
    hex::decode_to_slice(hash, &mut expected_digest)
        .map_err(|_| anyhow::anyhow!("Invalid installation digest"))?;
    // A FIFO must not stall the privileged child before the regular-file check.
    let file = File::options()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_NOCTTY)
        .open(format!("/proc/{pid}/fd/{fd}"))?;
    let metadata = file.metadata()?;
    anyhow::ensure!(
        metadata.is_file() && metadata.len() <= MAX_DESCRIPTOR_BYTES,
        "Installation descriptor must be a bounded regular file"
    );
    anyhow::ensure!(
        fcntl_get_seals(&file)?
            .contains(SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL),
        "Installation descriptor is not immutable"
    );
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_DESCRIPTOR_BYTES + 1)
        .read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_DESCRIPTOR_BYTES,
        "Installation descriptor exceeds size limit"
    );
    anyhow::ensure!(
        Sha256::digest(&bytes).as_slice() == expected_digest,
        "Installation descriptor digest mismatch"
    );
    InstallRequest::decode(&bytes)
}

/// Private root re-exec entrypoint. This descriptor carries intent, never policy authority.
#[doc(hidden)]
pub fn execute_handoff(handoff: &str) -> Result<()> {
    anyhow::ensure!(crate::core::is_root(), "Installation handoff requires root");
    super::alpm_ops::execute_install_request(&read_handoff(handoff)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> InstallRequest {
        InstallRequest::new(vec![
            InstallItem {
                target: InstallTarget::Named("requested".to_owned()),
                intent: InstallIntent::Requested,
            },
            InstallItem {
                target: InstallTarget::Named("helper".to_owned()),
                intent: InstallIntent::Automatic,
            },
        ])
        .unwrap()
    }

    #[test]
    fn sealed_request_preserves_each_installation_intent() {
        let sealed = request().seal().unwrap();
        let decoded = read_handoff(&sealed.handoff()).unwrap();
        assert_eq!(
            decoded.items()[0].target,
            InstallTarget::Named("requested".to_owned())
        );
        assert_eq!(decoded.items()[0].intent, InstallIntent::Requested);
        assert_eq!(decoded.items()[0].target.argument(), "requested");
        assert_eq!(decoded.kind(), super::super::TransactionKind::Install);
        assert_eq!(
            decoded.items()[1].target,
            InstallTarget::Named("helper".to_owned())
        );
        assert_eq!(decoded.items()[1].intent, InstallIntent::Automatic);
    }

    #[test]
    fn selected_repository_and_all_relations_survive_sealed_handoff() {
        let target = OfficialTarget {
            repository: "low".to_owned(),
            name: "helper".to_owned(),
            relations: vec!["helper>=2".to_owned(), "virtual-helper<3".to_owned()],
        };
        let request = InstallRequest::new(vec![InstallItem {
            target: InstallTarget::Resolved(target.clone()),
            intent: InstallIntent::Automatic,
        }])
        .unwrap();
        let sealed = request.seal().unwrap();
        let decoded = read_handoff(&sealed.handoff()).unwrap();
        assert_eq!(decoded.items()[0].target, InstallTarget::Resolved(target));
        assert_eq!(decoded.items()[0].target.argument(), "low/helper");
        assert_eq!(decoded.items()[0].intent, InstallIntent::Automatic);
    }

    #[test]
    fn resolved_requests_validate_relations_and_concrete_identity() {
        let valid = serde_json::json!({"version": 1, "items": [{
            "target": {"Resolved": {"repository": "low", "name": "helper", "relations": ["helper>=2"]}},
            "intent": "Automatic"
        }]});
        assert!(InstallRequest::decode(&serde_json::to_vec(&valid).unwrap()).is_ok());
        for (field, value) in [
            ("repository", serde_json::json!("../low")),
            ("name", serde_json::json!("--helper")),
            ("name", serde_json::json!("other/helper")),
            ("repository", serde_json::json!("other/low")),
            ("relations", serde_json::json!([])),
            ("relations", serde_json::json!([""])),
            ("relations", serde_json::json!(["helper>==2"])),
            ("relations", serde_json::json!(["helper>=2", "helper>="])),
            ("unknown", serde_json::json!(true)),
        ] {
            let mut invalid = valid.clone();
            invalid["items"][0]["target"]["Resolved"][field] = value;
            assert!(
                InstallRequest::decode(&serde_json::to_vec(&invalid).unwrap()).is_err(),
                "{invalid}"
            );
        }
        let mut duplicate = valid.clone();
        let mut other_repo = duplicate["items"][0].clone();
        other_repo["target"]["Resolved"]["repository"] = serde_json::json!("high");
        duplicate["items"].as_array_mut().unwrap().push(other_repo);
        assert!(InstallRequest::decode(&serde_json::to_vec(&duplicate).unwrap()).is_err());
        let mut named_duplicate = valid.clone();
        named_duplicate["items"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "target": {"Named": "low/helper"}, "intent": "Requested"
            }));
        assert!(InstallRequest::decode(&serde_json::to_vec(&named_duplicate).unwrap()).is_err());
        let mut mixed = valid;
        mixed["items"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "target": {"Archive": "/__omg_artifact/not-a-handoff"}, "intent": "Requested"
            }));
        assert!(
            InstallRequest::decode(&serde_json::to_vec(&mixed).unwrap())
                .unwrap_err()
                .to_string()
                .contains("separate installation requests")
        );
    }

    #[test]
    fn fifo_handoff_is_rejected_without_waiting_for_a_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("descriptor");
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRWXU).unwrap();
        let reader = File::options()
            .read(true)
            .custom_flags(nix::libc::O_NONBLOCK)
            .open(&path)
            .unwrap();
        let handoff = format!(
            "{PREFIX}{}/{}/{}",
            std::process::id(),
            reader.as_raw_fd(),
            "0".repeat(64)
        );
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || tx.send(read_handoff(&handoff)).unwrap());
        let result = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("descriptor validation did not finish without a writer");
        worker.join().unwrap();
        let error = result.unwrap_err();
        assert!(error.to_string().contains("bounded regular file"));
    }

    #[test]
    fn malformed_or_unsealed_requests_are_rejected() {
        for bytes in [
            br#"{"version":2,"items":[{"target":{"Named":"helper"},"intent":"Automatic"}]}"#.as_slice(),
            br#"{"version":1,"items":[]}"#.as_slice(),
            br#"{"version":1,"items":[{"target":{"Named":"--overwrite"},"intent":"Requested"}]}"#.as_slice(),
            br#"{"version":1,"items":[{"target":{"Named":"helper"},"intent":"Other"}]}"#.as_slice(),
            br#"{"version":1,"items":[{"target":{"Named":"helper"},"intent":"Automatic","ignored":true}]}"#.as_slice(),
            br#"{"version":1,"items":[{"target":{"Named":"helper"},"intent":"Automatic"}],"ignored":true}"#.as_slice(),
            br#"{"version":1,"items":[{"target":{"Named":"helper"},"intent":"Automatic"},{"target":{"Named":"helper"},"intent":"Requested"}]}"#.as_slice(),
        ] { assert!(InstallRequest::decode(bytes).is_err(), "{bytes:?}"); }
        let file = tempfile::tempfile().unwrap();
        let bytes = request().encode().unwrap();
        (&file).write_all(&bytes).unwrap();
        let handoff = format!(
            "{PREFIX}{}/{}/{}",
            std::process::id(),
            file.as_raw_fd(),
            hex::encode(Sha256::digest(&bytes))
        );
        assert!(read_handoff(&handoff).is_err());
        let sealed = request().seal().unwrap();
        let wrong_digest = format!(
            "{PREFIX}{}/{}/{}",
            std::process::id(),
            sealed.file.as_raw_fd(),
            "0".repeat(64)
        );
        assert!(read_handoff(&wrong_digest).is_err());
        let uppercase_handoff = format!(
            "{PREFIX}{}/{}/{}",
            std::process::id(),
            sealed.file.as_raw_fd(),
            sealed.digest.to_ascii_uppercase()
        );
        assert!(read_handoff(&uppercase_handoff).is_ok());
        let extra_slash = format!("{}/extra", sealed.handoff());
        assert!(
            read_handoff(&extra_slash)
                .unwrap_err()
                .to_string()
                .contains("Malformed installation descriptor")
        );
    }

    #[test]
    fn local_and_aur_archive_requests_preserve_distinct_transaction_kinds() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .expect("private archive dir");
        let make_snapshot = |filename: &str| {
            let path = dir.path().join(filename);
            let mut file = File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .expect("create archive fixture");
            file.write_all(b"archive-bytes").expect("write archive");
            artifact::ArchiveSnapshot::capture(&path).expect("capture sealed snapshot")
        };
        let local_snap = make_snapshot("local-1.0-1-any.pkg.tar.zst");
        let aur_snap = make_snapshot("aur-1.0-1-any.pkg.tar.zst");

        let local_req = InstallRequest::new(vec![InstallItem {
            target: InstallTarget::LocalArchive(local_snap.handoff()),
            intent: InstallIntent::Requested,
        }])
        .expect("local archive request");
        let local_decoded = read_handoff(&local_req.seal().expect("seal local").handoff())
            .expect("decode local handoff");
        assert_eq!(
            local_decoded.items()[0].target,
            InstallTarget::LocalArchive(local_snap.handoff())
        );
        assert_eq!(
            local_decoded.items()[0].target.argument(),
            local_snap.handoff()
        );
        assert_eq!(
            local_decoded.kind(),
            super::super::TransactionKind::InstallLocalArchive
        );

        let aur_req = InstallRequest::new(vec![InstallItem {
            target: InstallTarget::Archive(aur_snap.handoff()),
            intent: InstallIntent::Requested,
        }])
        .expect("aur archive request");
        let aur_decoded =
            read_handoff(&aur_req.seal().expect("seal aur").handoff()).expect("decode aur handoff");
        assert_eq!(
            aur_decoded.items()[0].target,
            InstallTarget::Archive(aur_snap.handoff())
        );
        assert_eq!(aur_decoded.items()[0].target.argument(), aur_snap.handoff());
        assert_eq!(
            aur_decoded.kind(),
            super::super::TransactionKind::InstallAurArtifact
        );

        let mixed_named_local = InstallRequest::new(vec![
            InstallItem {
                target: InstallTarget::Named("ripgrep".to_owned()),
                intent: InstallIntent::Requested,
            },
            InstallItem {
                target: InstallTarget::LocalArchive(local_snap.handoff()),
                intent: InstallIntent::Requested,
            },
        ])
        .expect("named and local archive may share one local transaction");
        assert_eq!(
            mixed_named_local.kind(),
            super::super::TransactionKind::InstallLocalArchive
        );

        for mixed in [
            vec![
                InstallItem {
                    target: InstallTarget::Archive(aur_snap.handoff()),
                    intent: InstallIntent::Requested,
                },
                InstallItem {
                    target: InstallTarget::LocalArchive(local_snap.handoff()),
                    intent: InstallIntent::Requested,
                },
            ],
            vec![
                InstallItem {
                    target: InstallTarget::LocalArchive(local_snap.handoff()),
                    intent: InstallIntent::Requested,
                },
                InstallItem {
                    target: InstallTarget::Archive(aur_snap.handoff()),
                    intent: InstallIntent::Requested,
                },
            ],
        ] {
            let err = InstallRequest::new(mixed)
                .expect_err("AUR and direct local archives must not share a request");
            assert!(err.to_string().contains("separate installation requests"));
        }

        let unsealed_err = InstallRequest::new(vec![InstallItem {
            target: InstallTarget::LocalArchive("/tmp/unsealed-1.0-1-any.pkg.tar.zst".to_owned()),
            intent: InstallIntent::Requested,
        }])
        .expect_err("unsealed local archive must be rejected");
        assert!(unsealed_err.to_string().contains("sealed archive handoff"));

        let overlong_err = InstallRequest::new(vec![InstallItem {
            target: InstallTarget::LocalArchive("a".repeat(16 * 1024 + 1)),
            intent: InstallIntent::Requested,
        }])
        .expect_err("overlong archive target must be rejected");
        assert!(overlong_err.to_string().contains("too long"));
    }
}

#[cfg(test)]
mod native_tests;

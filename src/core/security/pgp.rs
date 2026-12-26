//! PGP signature verification using Sequoia-OpenPGP
//!
//! Verifies detached and inline PGP signatures for package integrity,
//! supports keyring management, and validates against trusted keys.

use std::io::{self, Cursor};
use std::path::Path;

use openpgp::Cert;
use openpgp::Packet;
use openpgp::cert::CertParser;
use openpgp::crypto::hash::Context;
use openpgp::parse::Parse;
use openpgp::parse::{PacketParser, PacketParserResult};
use openpgp::policy::{HashAlgoSecurity, Policy, StandardPolicy};
use openpgp::types::RevocationStatus;
use sequoia_openpgp as openpgp;
use thiserror::Error;

/// Private bridge for upstream errors that Sequoia reports as
/// `anyhow::Error`. Keeps the public [`PgpError`]/[`SignatureFileError`]
/// variants fully typed while preserving the source error's `Display` and
/// `source()` chain.
#[derive(Debug, Error)]
#[error(transparent)]
#[doc(hidden)]
pub struct SequoiaSource(#[from] pub(super) anyhow::Error);

#[derive(Debug, Error)]
pub enum SignatureFileError {
    #[error("Package file missing for '{package_name}': {path}")]
    PackageMissing { package_name: String, path: String },
    #[error("PGP signature missing for '{package_name}': {path}")]
    SignatureMissing { package_name: String, path: String },
}

/// Failures loading a keyring or verifying a detached signature.
#[derive(Debug, Error)]
pub enum PgpError {
    #[error("System keyring not found at {path}")]
    KeyringMissing { path: String },
    #[error("Failed to open keyring '{path}'")]
    KeyringOpen {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("Keyring '{path}' contains no certificates")]
    KeyringEmpty { path: String },
    #[error("Keyring '{path}' contains none of the allowed signing fingerprints")]
    KeyringNoAllowedFingerprint { path: String },
    #[error("Failed to parse keyring '{path}'")]
    KeyringParse {
        path: String,
        #[source]
        source: SequoiaSource,
    },
    #[error("Failed to open signature '{path}'")]
    SignatureOpen {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("Failed to parse signature '{path}'")]
    SignatureParse {
        path: String,
        #[source]
        source: SequoiaSource,
    },
    #[error("Failed to parse signature bytes")]
    SignatureBytesParse {
        #[source]
        source: SequoiaSource,
    },
    #[error("Failed to open package '{path}'")]
    PackageOpen {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("Failed to read package '{path}'")]
    PackageRead {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("Failed to initialize signature hash")]
    HashContext {
        #[source]
        source: SequoiaSource,
    },
    #[error("No valid signature found")]
    NoValidSignature,
    #[error("Expected a cleartext-signed OpenPGP message")]
    CleartextFormat,
    #[error("Cleartext {kind} exceeds the {limit}-byte limit")]
    CleartextLimit { kind: &'static str, limit: usize },
    #[error("Cleartext signature authentication failed")]
    CleartextVerification {
        #[source]
        source: SequoiaSource,
    },
    #[error("Failed to parse the embedded public certificate bundle")]
    PublicKeyBundleParse {
        #[source]
        source: SequoiaSource,
    },
    #[error("The public certificate bundle contains secret material or no allowed certificates")]
    PublicKeyBundleRejected,
}

/// PGP verification engine using Sequoia
pub struct PgpVerifier {
    policy: StandardPolicy<'static>,
    certs: Vec<Cert>,
}

const MAX_DETACHED_SIG_BYTES: usize = 256 * 1024;
const MAX_DETACHED_SIG_PACKETS: usize = 16;

fn system_keyring_path() -> Option<&'static str> {
    match crate::core::env::distro::detect_distro() {
        crate::core::env::distro::Distro::Debian | crate::core::env::distro::Distro::Ubuntu => {
            Some("/usr/share/keyrings/debian-archive-keyring.gpg")
        }
        crate::core::env::distro::Distro::Fedora => Some("/etc/pki/rpm-gpg/RPM-GPG-KEY-fedora"),
        crate::core::env::distro::Distro::Arch => Some("/usr/share/pacman/keyrings/archlinux.gpg"),
        // Fail closed on unknown distros instead of trusting another distro's keyring (CWE-295).
        crate::core::env::distro::Distro::MacOS | crate::core::env::distro::Distro::Unknown => None,
    }
}

fn visit_detached_signatures<F>(
    sig_bytes: &[u8],
    map_parse_err: impl Fn(anyhow::Error) -> PgpError,
    mut on_sig: F,
) -> Result<bool, PgpError>
where
    F: FnMut(openpgp::packet::Signature) -> bool,
{
    let mut ppr = PacketParser::from_reader(Cursor::new(sig_bytes)).map_err(&map_parse_err)?;
    let mut sig_packets_seen = 0usize;

    while let PacketParserResult::Some(pp) = ppr {
        let (packet, next) = pp.next().map_err(&map_parse_err)?;
        ppr = next;
        if let Packet::Signature(sig) = packet {
            sig_packets_seen += 1;
            if sig_packets_seen > MAX_DETACHED_SIG_PACKETS {
                return Err(map_parse_err(anyhow::anyhow!(
                    "Detached signature exceeds {MAX_DETACHED_SIG_PACKETS}-packet limit"
                )));
            }
            if on_sig(sig) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

impl PgpVerifier {
    /// Load the distro keyring. Platforms without a default keyring get an
    /// empty trusted set; verify then fails with [`PgpError::NoValidSignature`].
    pub fn new() -> Result<Self, PgpError> {
        match system_keyring_path() {
            None => Ok(Self::empty()),
            Some(path) => Self::from_keyring(path),
        }
    }

    /// Empty trusted set. Every verify fails closed until certs are loaded.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            policy: StandardPolicy::new(),
            certs: Vec::new(),
        }
    }

    fn read_bounded_keyring_bytes<R: io::Read>(
        mut reader: R,
        path_str: &str,
    ) -> Result<Vec<u8>, PgpError> {
        const MAX_KEYRING_BYTES: u64 = 16 * 1024 * 1024;
        let mut keyring_bytes = Vec::new();
        io::Read::read_to_end(
            &mut io::Read::take(&mut reader, MAX_KEYRING_BYTES + 1),
            &mut keyring_bytes,
        )
        .map_err(|source| PgpError::KeyringOpen {
            path: path_str.to_string(),
            source,
        })?;
        if keyring_bytes.len() as u64 > MAX_KEYRING_BYTES {
            return Err(PgpError::KeyringOpen {
                path: path_str.to_string(),
                source: io::Error::new(
                    io::ErrorKind::InvalidData,
                    "OpenPGP keyring exceeds 16 MiB size bound",
                ),
            });
        }
        Ok(keyring_bytes)
    }

    /// Load certificates from a keyring file. Missing, empty, unreadable,
    /// symlinked, or secret-key-bearing keyrings are rejected (RFC 9580 / CWE-295).
    pub fn from_keyring(path: impl AsRef<Path>) -> Result<Self, PgpError> {
        let path = path.as_ref();
        let path_str = path.display().to_string();
        let file = super::npm::open_regular_nofollow(path).map_err(|source| {
            if source.kind() == io::ErrorKind::NotFound {
                PgpError::KeyringMissing {
                    path: path_str.clone(),
                }
            } else {
                PgpError::KeyringOpen {
                    path: path_str.clone(),
                    source,
                }
            }
        })?;
        let keyring_bytes = Self::read_bounded_keyring_bytes(file, &path_str)?;
        let parser =
            CertParser::from_bytes(&keyring_bytes).map_err(|source| PgpError::KeyringParse {
                path: path_str.clone(),
                source: source.into(),
            })?;
        let certs =
            parser
                .collect::<Result<Vec<_>, _>>()
                .map_err(|source| PgpError::KeyringParse {
                    path: path_str.clone(),
                    source: source.into(),
                })?;
        if certs.is_empty() {
            return Err(PgpError::KeyringEmpty { path: path_str });
        }
        if certs.iter().any(Cert::is_tsk) {
            return Err(PgpError::PublicKeyBundleRejected);
        }

        Ok(Self {
            policy: StandardPolicy::new(),
            certs,
        })
    }

    /// Load only certificates whose primary fingerprint is explicitly allowed.
    /// This turns a remotely refreshed key bundle into a pinned trust root.
    pub fn from_keyring_with_allowed_fingerprints(
        path: impl AsRef<Path>,
        allowed: &[&str],
    ) -> Result<Self, PgpError> {
        let path = path.as_ref();
        let path_text = path.display().to_string();
        let mut verifier = Self::from_keyring(path)?;
        verifier.retain_allowed_fingerprints(allowed);
        if verifier.certs.is_empty() {
            return Err(PgpError::KeyringNoAllowedFingerprint { path: path_text });
        }
        Ok(verifier)
    }

    pub(crate) fn from_public_key_bytes(bytes: &[u8], allowed: &[&str]) -> Result<Self, PgpError> {
        let parser =
            CertParser::from_bytes(bytes).map_err(|source| PgpError::PublicKeyBundleParse {
                source: source.into(),
            })?;
        let certs = parser.collect::<Result<Vec<_>, _>>().map_err(|source| {
            PgpError::PublicKeyBundleParse {
                source: source.into(),
            }
        })?;
        if certs.iter().any(Cert::is_tsk) {
            return Err(PgpError::PublicKeyBundleRejected);
        }
        let mut verifier = Self {
            policy: StandardPolicy::new(),
            certs,
        };
        verifier.retain_allowed_fingerprints(allowed);
        if verifier.certs.is_empty() {
            return Err(PgpError::PublicKeyBundleRejected);
        }
        Ok(verifier)
    }

    fn retain_allowed_fingerprints(&mut self, allowed: &[&str]) {
        let normalized: std::collections::HashSet<String> = allowed
            .iter()
            .map(|entry| {
                entry
                    .chars()
                    .filter(|character| !character.is_ascii_whitespace())
                    .collect::<String>()
                    .to_ascii_uppercase()
            })
            .collect();
        self.certs
            .retain(|cert| normalized.contains(&cert.fingerprint().to_hex().to_ascii_uppercase()));
    }

    /// Authenticate a bounded cleartext signature before returning its plaintext.
    pub fn verify_cleartext_memory(
        &self,
        signed: &[u8],
        max_plaintext: usize,
    ) -> Result<Vec<u8>, PgpError> {
        const LIMIT: usize = 1024 * 1024;
        if signed.len() > LIMIT {
            return Err(PgpError::CleartextLimit {
                kind: "signed input",
                limit: LIMIT,
            });
        }
        if !signed.starts_with(b"-----BEGIN PGP SIGNED MESSAGE-----") {
            return Err(PgpError::CleartextFormat);
        }
        self.verify_cleartext_message(signed, max_plaintext)
    }

    fn verify_cleartext_message(
        &self,
        signed: &[u8],
        max_plaintext: usize,
    ) -> Result<Vec<u8>, PgpError> {
        use openpgp::parse::stream::{
            MessageLayer, MessageStructure, VerificationHelper, VerifierBuilder,
        };

        struct Helper<'a>(&'a PgpVerifier);
        impl VerificationHelper for Helper<'_> {
            fn get_certs(&mut self, ids: &[openpgp::KeyHandle]) -> openpgp::Result<Vec<Cert>> {
                Ok(self.0.matching_cleartext_certs(ids))
            }

            fn check(&mut self, structure: MessageStructure<'_>) -> openpgp::Result<()> {
                let trusted =
                    structure.iter().any(|layer| {
                        let MessageLayer::SignatureGroup { results } = layer else {
                            return false;
                        };
                        results.iter().any(|result| {
                            let Ok(good) = result else {
                                return false;
                            };
                            if good
                                .sig
                                .signature_alive(None, Some(std::time::Duration::ZERO))
                                .is_err()
                                || self
                                    .0
                                    .policy
                                    .signature(good.sig, HashAlgoSecurity::CollisionResistance)
                                    .is_err()
                            {
                                return false;
                            }
                            self.0.certs.iter().any(|cert| {
                                if cert.fingerprint() != good.ka.cert().fingerprint() {
                                    return false;
                                }
                                let Ok(current) = cert.with_policy(&self.0.policy, None) else {
                                    return false;
                                };
                                current.alive().is_ok()
                                    && !matches!(
                                        current.revocation_status(),
                                        RevocationStatus::Revoked(_)
                                    )
                                    && current.keys().alive().revoked(false).for_signing().any(
                                        |key| {
                                            key.key().fingerprint() == good.ka.key().fingerprint()
                                        },
                                    )
                            })
                        })
                    });
                anyhow::ensure!(trusted, "No currently valid trusted cleartext signature");
                Ok(())
            }
        }
        let mut verifier = VerifierBuilder::from_bytes(signed)
            .and_then(|builder| builder.with_policy(&self.policy, None, Helper(self)))
            .map_err(|source| PgpError::CleartextVerification {
                source: source.into(),
            })?;
        let plaintext = Self::read_cleartext_plaintext(&mut verifier, max_plaintext)?;
        if verifier.processing_csf_message() != Some(true) {
            return Err(PgpError::CleartextFormat);
        }
        Ok(plaintext)
    }

    fn matching_cleartext_certs(&self, ids: &[openpgp::KeyHandle]) -> Vec<Cert> {
        if ids.is_empty() {
            return self.certs.clone();
        }
        self.certs
            .iter()
            .filter(|cert| {
                ids.iter()
                    .any(|id| cert.keys().any(|k| k.key().key_handle().aliases(id)))
            })
            .cloned()
            .collect()
    }

    fn read_cleartext_plaintext(
        reader: &mut impl std::io::Read,
        max_plaintext: usize,
    ) -> Result<Vec<u8>, PgpError> {
        use std::io::Read as _;
        let limit = max_plaintext.min(1024 * 1024);
        let mut plaintext = Vec::new();
        reader
            .by_ref()
            .take((limit + 1) as u64)
            .read_to_end(&mut plaintext)
            .map_err(|source| PgpError::CleartextVerification {
                source: SequoiaSource(source.into()),
            })?;
        if plaintext.len() > limit {
            return Err(PgpError::CleartextLimit {
                kind: "plaintext",
                limit,
            });
        }
        Ok(plaintext)
    }

    fn read_bounded_sig_bytes(
        reader: impl std::io::Read,
        sig_path: &Path,
    ) -> Result<Vec<u8>, PgpError> {
        use std::io::Read as _;
        let mut bounded_sig = reader.take(MAX_DETACHED_SIG_BYTES as u64 + 1);
        let mut sig_bytes = Vec::new();
        bounded_sig
            .read_to_end(&mut sig_bytes)
            .map_err(|source| PgpError::SignatureOpen {
                path: sig_path.display().to_string(),
                source,
            })?;
        if sig_bytes.len() > MAX_DETACHED_SIG_BYTES {
            return Err(PgpError::SignatureOpen {
                path: sig_path.display().to_string(),
                source: io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Detached signature exceeds 256 KiB limit",
                ),
            });
        }
        Ok(sig_bytes)
    }

    fn hash_package_stream(
        mut reader: impl io::Read,
        path: &str,
        prepared: &mut [(openpgp::packet::Signature, Context, Vec<usize>)],
    ) -> Result<(), PgpError> {
        let mut buf = vec![0u8; 64 * 1024].into_boxed_slice();
        loop {
            let read = reader
                .read(&mut buf)
                .map_err(|source| PgpError::PackageRead {
                    path: path.to_owned(),
                    source,
                })?;
            if read == 0 {
                return Ok(());
            }
            for (_, hasher, _) in prepared.iter_mut() {
                hasher.update(&buf[..read]);
            }
        }
    }

    /// Verify a file against a detached signature using the loaded keyring.
    ///
    /// Bounds detached signature size and packet count and streams `file_path`
    /// in a single pass across all candidate signature hashers so a crafted
    /// multi-packet `.sig` file cannot trigger O(N * file_size) re-hash DoS
    /// (CWE-400).
    pub fn verify_detached(&self, file_path: &Path, sig_path: &Path) -> Result<(), PgpError> {
        let path = file_path.display().to_string();
        let mut data_file = super::npm::open_regular_nofollow(file_path).map_err(|source| {
            PgpError::PackageOpen {
                path: path.clone(),
                source,
            }
        })?;
        let sig_file = super::npm::open_regular_nofollow(sig_path).map_err(|source| {
            PgpError::SignatureOpen {
                path: sig_path.display().to_string(),
                source,
            }
        })?;
        let sig_bytes = Self::read_bounded_sig_bytes(sig_file, sig_path)?;

        let mut hash_error: Option<PgpError> = None;
        let mut prepared = Vec::new();
        let sig_path_str = sig_path.display().to_string();
        visit_detached_signatures(
            &sig_bytes,
            |source| PgpError::SignatureParse {
                path: sig_path_str.clone(),
                source: source.into(),
            },
            |sig| {
                match self.prepare_signature(&sig) {
                    Ok(Some((hasher, candidate_certs))) => {
                        prepared.push((sig, hasher, candidate_certs));
                    }
                    Ok(None) => {}
                    Err(error) => {
                        hash_error.get_or_insert(error);
                    }
                }
                false
            },
        )?;

        if prepared.is_empty() {
            return Err(hash_error.unwrap_or(PgpError::NoValidSignature));
        }

        Self::hash_package_stream(&mut data_file, &path, &mut prepared)?;

        for (sig, hasher, candidate_certs) in &prepared {
            if self.verify_signature_hash(sig, hasher, candidate_certs) {
                return Ok(());
            }
        }

        Err(hash_error.unwrap_or(PgpError::NoValidSignature))
    }

    /// Verify data against a detached signature (memory-based)
    pub fn verify_memory(&self, data: &[u8], signature: &[u8]) -> Result<(), PgpError> {
        if signature.len() > MAX_DETACHED_SIG_BYTES {
            return Err(PgpError::SignatureBytesParse {
                source: anyhow::anyhow!("Detached signature exceeds 256 KiB limit").into(),
            });
        }
        let mut hash_error: Option<PgpError> = None;
        let verified = visit_detached_signatures(
            signature,
            |source| PgpError::SignatureBytesParse {
                source: source.into(),
            },
            |sig| match self.prepare_signature(&sig) {
                Ok(Some((mut hasher, candidate_certs))) => {
                    hasher.update(data);
                    self.verify_signature_hash(&sig, &hasher, &candidate_certs)
                }
                Ok(None) => false,
                Err(error) => {
                    hash_error.get_or_insert(error);
                    false
                }
            },
        )?;
        if verified {
            return Ok(());
        }

        Err(hash_error.unwrap_or(PgpError::NoValidSignature))
    }

    /// Build the hash context for one signature packet.
    ///
    /// # Errors
    /// Returns [`PgpError::HashContext`] when the signature's hash algorithm
    /// has no usable context (unsupported or disabled algorithm).
    fn signature_hasher(sig: &openpgp::packet::Signature) -> Result<Context, PgpError> {
        let mut hasher = sig
            .hash_algo()
            .context()
            .map_err(|source| PgpError::HashContext {
                source: SequoiaSource(source),
            })?
            .for_signature(sig.version());
        if let Some(salt) = sig.salt() {
            hasher.update(salt);
        }
        Ok(hasher)
    }

    /// Pre-filter signature liveness, trusted issuer handles, hash context, and
    /// OpenPGP policy BEFORE hashing the package file, eliminating full-file
    /// re-hash DoS from bogus signature packets (RFC 9580 / CWE-400).
    fn prepare_signature(
        &self,
        sig: &openpgp::packet::Signature,
    ) -> Result<Option<(Context, Vec<usize>)>, PgpError> {
        if sig
            .signature_alive(None, Some(std::time::Duration::ZERO))
            .is_err()
        {
            return Ok(None);
        }
        let candidate_certs = self.matching_trusted_certs(sig);
        if candidate_certs.is_empty() {
            return Ok(None);
        }
        let hasher = Self::signature_hasher(sig)?;
        if self
            .policy
            .signature(sig, HashAlgoSecurity::CollisionResistance)
            .is_err()
        {
            return Ok(None);
        }
        Ok(Some((hasher, candidate_certs)))
    }

    /// Return indices of alive, non-revoked trusted certificates with at least
    /// one signing-capable key that plausibly issued `sig`.
    fn matching_trusted_certs(&self, sig: &openpgp::packet::Signature) -> Vec<usize> {
        let issuers = sig.get_issuers();
        self.certs
            .iter()
            .enumerate()
            .filter_map(|(index, cert)| {
                let relevant_cert = issuers.is_empty()
                    || issuers
                        .iter()
                        .any(|issuer| cert.keys().any(|k| k.key().key_handle().aliases(issuer)));
                if !relevant_cert {
                    return None;
                }
                // A signing subkey can outlive its issuing certificate.
                let current = cert.with_policy(&self.policy, None).ok()?;
                if current.alive().is_err()
                    || matches!(current.revocation_status(), RevocationStatus::Revoked(_))
                {
                    return None;
                }
                current
                    .keys()
                    .alive()
                    .revoked(false)
                    .for_signing()
                    .next()
                    .map(|_| index)
            })
            .collect()
    }

    /// Verify `sig` over the computed `hasher` against pre-filtered trusted certs.
    fn verify_signature_hash(
        &self,
        sig: &openpgp::packet::Signature,
        hasher: &Context,
        candidate_certs: &[usize],
    ) -> bool {
        for &index in candidate_certs {
            let Ok(current) = self.certs[index].with_policy(&self.policy, None) else {
                continue;
            };
            for key in current.keys().alive().revoked(false).for_signing() {
                if sig.verify_hash(key.key(), hasher.clone()).is_ok() {
                    return true;
                }
            }
        }
        false
    }
}

/// Fail closed when a package blob or its detached `.sig` is missing,
/// a symlink, or not a regular file. Skipping unsigned packages is not verification.
pub fn require_detached_signature_files(
    package_name: &str,
    package_path: &Path,
    signature_path: &Path,
) -> Result<(), SignatureFileError> {
    if super::npm::open_regular_nofollow(package_path).is_err() {
        return Err(SignatureFileError::PackageMissing {
            package_name: package_name.to_string(),
            path: package_path.display().to_string(),
        });
    }
    if super::npm::open_regular_nofollow(signature_path).is_err() {
        return Err(SignatureFileError::SignatureMissing {
            package_name: package_name.to_string(),
            path: signature_path.display().to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_verify_detached_missing_signature() {
        let verifier = PgpVerifier::empty();
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.sig");

        let mut data_file = NamedTempFile::new().unwrap();
        writeln!(data_file, "test data").unwrap();
        data_file.flush().unwrap();

        let err = verifier
            .verify_detached(data_file.path(), &missing)
            .expect_err("missing signature must fail");
        assert!(
            matches!(
                &err,
                PgpError::SignatureOpen { path, source }
                    if path == &missing.display().to_string()
                        && source.kind() == std::io::ErrorKind::NotFound
            ),
            "got: {err}"
        );
    }

    #[test]
    fn test_verify_detached_missing_data_file() {
        let verifier = PgpVerifier::empty();
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.data");

        let mut sig_file = NamedTempFile::new().unwrap();
        writeln!(sig_file, "fake signature").unwrap();
        sig_file.flush().unwrap();

        let err = verifier
            .verify_detached(&missing, sig_file.path())
            .expect_err("missing package blob must fail");
        assert!(
            matches!(
                &err,
                PgpError::PackageOpen { path, source }
                    if path == &missing.display().to_string()
                        && source.kind() == std::io::ErrorKind::NotFound
            ),
            "got: {err}"
        );
    }

    fn signed_fixture(hash: openpgp::types::HashAlgorithm) -> (PgpVerifier, Vec<u8>) {
        let (verifier, signature, _) = signed_fixture_at(
            hash,
            std::time::SystemTime::now(),
            std::time::Duration::from_hours(1),
            openpgp::cert::CipherSuite::Cv25519,
            openpgp::Profile::RFC4880,
        );
        (verifier, signature)
    }

    fn signed_fixture_at(
        hash: openpgp::types::HashAlgorithm,
        created: std::time::SystemTime,
        validity: std::time::Duration,
        suite: openpgp::cert::CipherSuite,
        profile: openpgp::Profile,
    ) -> (PgpVerifier, Vec<u8>, openpgp::packet::Signature) {
        use openpgp::cert::prelude::CertBuilder;
        use openpgp::packet::signature::SignatureBuilder;
        use openpgp::serialize::Serialize as _;
        use openpgp::types::SignatureType;

        let (cert, revocation) = CertBuilder::general_purpose(Some("omg-test@example.invalid"))
            .set_cipher_suite(suite)
            .set_profile(profile)
            .expect("certificate profile")
            .set_creation_time(std::time::SystemTime::now() - std::time::Duration::from_hours(24))
            .generate()
            .expect("generate test certificate");
        let policy = StandardPolicy::new();
        let mut signer = cert
            .keys()
            .secret()
            .with_policy(&policy, None)
            .for_signing()
            .next()
            .expect("test signing key")
            .key()
            .clone()
            .into_keypair()
            .expect("test keypair");
        let signature = SignatureBuilder::new(SignatureType::Binary)
            .set_hash_algo(hash)
            .set_signature_creation_time(created)
            .expect("signature creation time")
            .set_signature_validity_period(validity)
            .expect("signature validity")
            .sign_message(&mut signer, b"test data")
            .expect("sign test data");
        let mut serialized = Vec::new();
        Packet::from(signature)
            .serialize(&mut serialized)
            .expect("serialize signature");
        (
            PgpVerifier {
                policy: StandardPolicy::new(),
                certs: vec![cert.strip_secret_key_material()],
            },
            serialized,
            revocation,
        )
    }

    #[test]
    fn detached_signature_rejected_after_issuer_revocation() {
        let (mut verifier, signature, revocation) = signed_fixture_at(
            openpgp::types::HashAlgorithm::SHA256,
            std::time::SystemTime::now(),
            std::time::Duration::from_hours(1),
            openpgp::cert::CipherSuite::Cv25519,
            openpgp::Profile::RFC4880,
        );
        verifier.verify_memory(b"test data", &signature).unwrap();
        let cert = verifier.certs.pop().unwrap();
        verifier
            .certs
            .push(cert.insert_packets([revocation]).unwrap().0);
        assert!(matches!(
            verifier.verify_memory(b"test data", &signature),
            Err(PgpError::NoValidSignature)
        ));
    }

    #[test]
    fn valid_sha256_signature_is_accepted() {
        let (verifier, signature) = signed_fixture(openpgp::types::HashAlgorithm::SHA256);
        verifier
            .verify_memory(b"test data", &signature)
            .expect("valid trusted SHA-256 signature");
        assert!(matches!(
            verifier.verify_memory(b"altered data", &signature),
            Err(PgpError::NoValidSignature)
        ));

        let mut data_file = NamedTempFile::new().unwrap();
        data_file.write_all(b"test data").unwrap();
        data_file.flush().unwrap();
        let mut sig_file = NamedTempFile::new().unwrap();
        sig_file.write_all(&signature).unwrap();
        sig_file.flush().unwrap();

        verifier
            .verify_detached(data_file.path(), sig_file.path())
            .expect("valid trusted SHA-256 detached signature");
        std::fs::write(data_file.path(), b"altered data").unwrap();
        assert!(matches!(
            verifier.verify_detached(data_file.path(), sig_file.path()),
            Err(PgpError::NoValidSignature)
        ));
    }

    pub(crate) fn cleartext_fixture(
        data: &[u8],
        hash: openpgp::types::HashAlgorithm,
        created: std::time::SystemTime,
        signature_validity: std::time::Duration,
        certificate_validity: std::time::Duration,
        revoked: bool,
    ) -> (PgpVerifier, Vec<u8>) {
        use openpgp::cert::prelude::CertBuilder;
        use openpgp::packet::signature::SignatureBuilder;
        use openpgp::serialize::stream::{Message, Signer};
        use openpgp::types::SignatureType;

        let (cert, revocation) = CertBuilder::general_purpose(Some("cleartext@example.invalid"))
            .set_cipher_suite(openpgp::cert::CipherSuite::Cv25519)
            .set_profile(openpgp::Profile::RFC4880)
            .expect("certificate profile")
            .set_creation_time(std::time::SystemTime::now() - std::time::Duration::from_hours(24))
            .set_validity_period(certificate_validity)
            .generate()
            .expect("cleartext certificate");
        let signer = cert
            .keys()
            .secret()
            .with_policy(&StandardPolicy::new(), created)
            .for_signing()
            .next()
            .expect("cleartext signing key")
            .key()
            .clone()
            .into_keypair()
            .expect("cleartext keypair");
        let template = SignatureBuilder::new(SignatureType::Text)
            .set_hash_algo(hash)
            .set_signature_creation_time(created)
            .expect("cleartext creation time")
            .set_signature_validity_period(signature_validity)
            .expect("cleartext validity");
        let mut signed = Vec::new();
        let mut writer = Signer::with_template(Message::new(&mut signed), signer, template)
            .expect("cleartext signer")
            .hash_algo(hash)
            .expect("cleartext hash")
            .creation_time(created)
            .cleartext()
            .build()
            .expect("cleartext writer");
        writer.write_all(data).expect("cleartext write");
        writer.finalize().expect("cleartext finalization");
        let cert = if revoked {
            cert.insert_packets([revocation])
                .expect("revoke certificate")
                .0
        } else {
            cert
        };
        (
            PgpVerifier {
                policy: StandardPolicy::new(),
                certs: vec![cert.strip_secret_key_material()],
            },
            signed,
        )
    }

    #[test]
    fn cleartext_authenticates_lines_and_enforces_plaintext_bounds() {
        for data in [
            b"first\n- dash escaped\nlast\n".as_slice(),
            b"first\r\n- dash escaped\r\nlast\r\n",
        ] {
            let (verifier, signed) = cleartext_fixture(
                data,
                openpgp::types::HashAlgorithm::SHA256,
                std::time::SystemTime::now(),
                std::time::Duration::from_hours(1),
                std::time::Duration::from_hours(48),
                false,
            );
            let plaintext = verifier
                .verify_cleartext_memory(&signed, 1024)
                .expect("valid cleartext");
            assert_eq!(
                std::str::from_utf8(&plaintext)
                    .unwrap()
                    .lines()
                    .collect::<Vec<_>>(),
                ["first", "- dash escaped", "last"]
            );
            assert_eq!(
                verifier
                    .verify_cleartext_memory(&signed, plaintext.len())
                    .unwrap(),
                plaintext
            );
            assert!(
                verifier
                    .verify_cleartext_memory(&signed, plaintext.len() - 1)
                    .is_err()
            );
        }
    }

    #[test]
    fn cleartext_refuses_tampering_foreign_trust_unsigned_truncated_and_excessive_input() {
        let fixture = || {
            cleartext_fixture(
                b"authenticated manifest\n",
                openpgp::types::HashAlgorithm::SHA256,
                std::time::SystemTime::now(),
                std::time::Duration::from_hours(1),
                std::time::Duration::from_hours(48),
                false,
            )
        };
        let (verifier, signed) = fixture();
        assert!(verifier.verify_cleartext_memory(&signed, 1024).is_ok());
        let (foreign, _) = fixture();
        assert!(foreign.verify_cleartext_memory(&signed, 1024).is_err());
        assert!(
            PgpVerifier::empty()
                .verify_cleartext_memory(&signed, 1024)
                .is_err()
        );
        let tampered = String::from_utf8(signed.clone())
            .unwrap()
            .replace("authenticated manifest", "altered manifest");
        for invalid in [
            tampered.into_bytes(),
            signed[..signed.len() / 2].to_vec(),
            b"unsigned manifest\n".to_vec(),
            vec![b'x'; 1024 * 1024 + 1],
        ] {
            assert!(verifier.verify_cleartext_memory(&invalid, 1024).is_err());
        }
    }

    #[test]
    fn cleartext_refuses_weak_expired_and_future_signatures() {
        let now = std::time::SystemTime::now();
        for (hash, created) in [
            (openpgp::types::HashAlgorithm::SHA1, now),
            (
                openpgp::types::HashAlgorithm::SHA256,
                now - std::time::Duration::from_hours(2),
            ),
            (
                openpgp::types::HashAlgorithm::SHA256,
                now + std::time::Duration::from_hours(1),
            ),
        ] {
            let (verifier, signed) = cleartext_fixture(
                b"manifest\n",
                hash,
                created,
                std::time::Duration::from_hours(1),
                std::time::Duration::from_hours(48),
                false,
            );
            assert!(
                verifier.verify_cleartext_memory(&signed, 1024).is_err(),
                "{hash:?} {created:?}"
            );
        }
    }

    #[test]
    fn cleartext_requires_current_alive_nonrevoked_authorities() {
        for (revoked, certificate_validity) in [
            (true, std::time::Duration::from_hours(48)),
            (false, std::time::Duration::from_hours(23)),
        ] {
            let (verifier, signed) = cleartext_fixture(
                b"manifest\n",
                openpgp::types::HashAlgorithm::SHA256,
                std::time::SystemTime::now() - std::time::Duration::from_hours(2),
                std::time::Duration::from_hours(4),
                certificate_validity,
                revoked,
            );
            assert!(verifier.verify_cleartext_memory(&signed, 1024).is_err());
        }
    }

    #[test]
    fn cleartext_bounds_even_a_valid_signed_input() {
        let mut data = vec![b'x'; 1024 * 1024 - 100];
        data.push(b'\n');
        let (verifier, signed) = cleartext_fixture(
            &data,
            openpgp::types::HashAlgorithm::SHA256,
            std::time::SystemTime::now(),
            std::time::Duration::from_hours(1),
            std::time::Duration::from_hours(48),
            false,
        );
        assert!(data.len() < 1024 * 1024 && signed.len() > 1024 * 1024);
        assert!(matches!(
            verifier.verify_cleartext_memory(&signed, 1024 * 1024),
            Err(PgpError::CleartextLimit {
                kind: "signed input",
                limit: 1_048_576
            })
        ));
    }

    #[test]
    fn cleartext_inner_authentication_refuses_real_attached_messages_and_compression_containers() {
        use openpgp::cert::prelude::CertBuilder;
        use openpgp::serialize::stream::{Armorer, Compressor, LiteralWriter, Message, Signer};
        let (certificate, _) =
            CertBuilder::general_purpose(Some("format-boundary@example.invalid"))
                .set_cipher_suite(openpgp::cert::CipherSuite::Cv25519)
                .generate()
                .expect("controlled signing certificate");
        let verifier = PgpVerifier {
            policy: StandardPolicy::new(),
            certs: vec![certificate.clone().strip_secret_key_material()],
        };
        for compressed in [false, true] {
            let signing_key = certificate
                .keys()
                .secret()
                .with_policy(&verifier.policy, None)
                .for_signing()
                .next()
                .expect("controlled valid signing authority")
                .key()
                .clone()
                .into_keypair()
                .expect("controlled private signing key");
            let mut encoded = Vec::new();
            let message = Armorer::new(Message::new(&mut encoded))
                .kind(openpgp::armor::Kind::Message)
                .build()
                .expect("actual attached-message armor");
            // Algorithm 0 is a real OpenPGP compression container without an optional codec.
            let message = if compressed {
                Compressor::new(message)
                    .algo(openpgp::types::CompressionAlgorithm::Uncompressed)
                    .build()
                    .expect("actual OpenPGP compression container")
            } else {
                message
            };
            let message = Signer::new(message, signing_key)
                .expect("actual message signer")
                .hash_algo(openpgp::types::HashAlgorithm::SHA256)
                .expect("strong message digest")
                .build()
                .expect("actual signed message");
            let mut writer = LiteralWriter::new(message)
                .build()
                .expect("actual literal payload");
            writer
                .write_all(b"authenticated but not cleartext framed\n")
                .expect("controlled signed payload");
            writer.finalize().expect("complete attached signature");
            assert!(matches!(
                verifier.verify_cleartext_memory(&encoded, 1024),
                Err(PgpError::CleartextFormat)
            ));
            let error = verifier
                .verify_cleartext_message(&encoded, 1024)
                .expect_err("a valid signature cannot replace the inner cleartext format boundary");
            assert!(matches!(error, PgpError::CleartextFormat));
        }
    }

    #[test]
    fn bounded_cleartext_reader_keeps_real_io_failure_typed_and_never_returns_plaintext() {
        let file = NamedTempFile::new().expect("owned plaintext source");
        let mut write_only = std::fs::OpenOptions::new()
            .write(true)
            .open(file.path())
            .expect("real write-only source descriptor");
        let error = PgpVerifier::read_cleartext_plaintext(&mut write_only, 1024)
            .expect_err("reading an invalid source descriptor must refuse plaintext");
        assert!(matches!(&error, PgpError::CleartextVerification { .. }));
        let source = std::error::Error::source(&error)
            .expect("typed cleartext refusal must expose its public error source")
            .downcast_ref::<SequoiaSource>()
            .expect("public error source must retain the typed Sequoia bridge");
        assert!(
            source.0.downcast_ref::<std::io::Error>().is_some(),
            "the underlying OS read failure must remain inspectable"
        );
    }

    #[test]
    fn bounded_cleartext_reader_discards_plaintext_before_a_later_os_read_failure() {
        use std::io::Read as _;
        let file = NamedTempFile::new().expect("owned failing plaintext source");
        let write_only = std::fs::OpenOptions::new()
            .write(true)
            .open(file.path())
            .expect("real write-only descriptor for the later read");
        let prefix = b"plaintext read before the OS failure\n";
        let mut reader = Cursor::new(prefix.as_slice()).chain(write_only);
        let error = PgpVerifier::read_cleartext_plaintext(&mut reader, 1024)
            .expect_err("partial plaintext must not escape after a later source read fails");
        assert_eq!(
            reader.get_ref().0.position(),
            u64::try_from(prefix.len()).expect("bounded fixture prefix length"),
            "the failure must follow a successful plaintext read"
        );
        assert!(matches!(&error, PgpError::CleartextVerification { .. }));
        let source = std::error::Error::source(&error)
            .expect("partial-read refusal must expose its public error source")
            .downcast_ref::<SequoiaSource>()
            .expect("public source must remain the typed Sequoia bridge");
        let io = source
            .0
            .downcast_ref::<std::io::Error>()
            .expect("the real OS read cause must survive the public error chain");
        assert!(io.raw_os_error().is_some());
    }

    #[test]
    fn embedded_bundle_rejects_a_truncated_certificate_after_a_valid_pinned_one() {
        use openpgp::serialize::Serialize as _;
        let (verifier, _) = signed_fixture(openpgp::types::HashAlgorithm::SHA256);
        let certificate = &verifier.certs[0];
        let mut encoded = Vec::new();
        certificate
            .serialize(&mut encoded)
            .expect("serialize controlled public certificate");
        let fingerprint = certificate.fingerprint().to_hex();
        for end in [encoded.len() / 2, encoded.len() - 1] {
            let mut bundle = encoded.clone();
            bundle.extend_from_slice(&encoded[..end]);
            let error = PgpVerifier::from_public_key_bytes(&bundle, &[&fingerprint])
                .err()
                .expect("a partial trailing certificate must invalidate the complete bundle");
            assert!(
                matches!(error, PgpError::PublicKeyBundleParse { .. }),
                "{error}"
            );
        }
    }

    #[test]
    fn cleartext_refuses_a_future_signature_inside_the_upstream_clock_tolerance() {
        let (verifier, signed) = cleartext_fixture(
            b"exact publisher manifest\n",
            openpgp::types::HashAlgorithm::SHA256,
            std::time::SystemTime::now() + std::time::Duration::from_mins(1),
            std::time::Duration::from_hours(1),
            std::time::Duration::from_hours(48),
            false,
        );
        assert!(matches!(
            verifier.verify_cleartext_memory(&signed, 1024),
            Err(PgpError::CleartextVerification { .. })
        ));
    }

    #[test]
    fn cleartext_uses_a_policy_valid_certificate_among_same_fingerprint_variants() {
        let (mut verifier, signed) = cleartext_fixture(
            b"same primary fingerprint is not a certificate policy decision\n",
            openpgp::types::HashAlgorithm::SHA256,
            std::time::SystemTime::now(),
            std::time::Duration::from_hours(1),
            std::time::Duration::from_hours(48),
            false,
        );
        let bare = Cert::from_packets(verifier.certs[0].clone().into_packets().take(1))
            .expect("parse the real public primary packet without certification bindings");
        assert_eq!(bare.fingerprint(), verifier.certs[0].fingerprint());
        assert!(bare.with_policy(&verifier.policy, None).is_err());
        let unbound = PgpVerifier {
            policy: StandardPolicy::new(),
            certs: vec![bare.clone()],
        };
        assert!(unbound.verify_cleartext_memory(&signed, 1024).is_err());
        verifier.certs.insert(0, bare);
        assert_eq!(
            verifier.verify_cleartext_memory(&signed, 1024).expect(
                "valid authority must remain usable beside an unbound same-fingerprint copy"
            ),
            b"same primary fingerprint is not a certificate policy decision\n"
        );
    }

    #[test]
    fn large_cleartext_payload_authentication_never_returns_tampered_or_truncated_plaintext() {
        let data = b"authenticated manifest row\n".repeat(20_000);
        let (verifier, signed) = cleartext_fixture(
            &data,
            openpgp::types::HashAlgorithm::SHA256,
            std::time::SystemTime::now(),
            std::time::Duration::from_hours(1),
            std::time::Duration::from_hours(48),
            false,
        );
        assert!(signed.len() < 1024 * 1024);
        assert_eq!(
            verifier
                .verify_cleartext_memory(&signed, data.len())
                .expect("complete bounded publisher manifest"),
            data
        );
        let mut tampered = signed.clone();
        let offset = tampered
            .windows(b"authenticated manifest row".len())
            .rposition(|bytes| bytes == b"authenticated manifest row")
            .expect("owned manifest plaintext before its signature");
        tampered[offset] = b'u';
        let signature_start = signed
            .windows(b"-----BEGIN PGP SIGNATURE-----".len())
            .position(|bytes| bytes == b"-----BEGIN PGP SIGNATURE-----")
            .expect("controlled signature framing");
        let truncated_at = signature_start + (signed.len() - signature_start) / 2;
        for invalid in [tampered.as_slice(), &signed[..truncated_at]] {
            assert!(matches!(
                verifier.verify_cleartext_memory(invalid, data.len()),
                Err(PgpError::CleartextVerification { .. })
            ));
        }
    }

    #[test]
    fn embedded_public_key_loading_preserves_the_fingerprint_boundary() {
        use openpgp::serialize::Serialize as _;
        let (verifier, signature) = signed_fixture(openpgp::types::HashAlgorithm::SHA256);
        let fingerprint = verifier.certs[0].fingerprint().to_hex();
        let mut bytes = Vec::new();
        verifier.certs[0].serialize(&mut bytes).unwrap();
        let loaded = PgpVerifier::from_public_key_bytes(&bytes, &[&fingerprint]).unwrap();
        loaded.verify_memory(b"test data", &signature).unwrap();
        assert!(PgpVerifier::from_public_key_bytes(&bytes, &[]).is_err());
        assert!(
            PgpVerifier::from_public_key_bytes(
                &bytes,
                &["0000000000000000000000000000000000000000"]
            )
            .is_err()
        );
        assert!(
            PgpVerifier::from_public_key_bytes(b"invalid certificate", &[&fingerprint]).is_err()
        );
        assert!(PgpVerifier::from_public_key_bytes(b"", &[&fingerprint]).is_err());
        let (secret, _) =
            openpgp::cert::prelude::CertBuilder::general_purpose(Some("ephemeral@example.invalid"))
                .generate()
                .unwrap();
        let mut secret_bytes = Vec::new();
        secret.as_tsk().serialize(&mut secret_bytes).unwrap();
        assert!(matches!(
            PgpVerifier::from_public_key_bytes(&secret_bytes, &[&secret.fingerprint().to_hex()]),
            Err(PgpError::PublicKeyBundleRejected)
        ));
    }

    #[test]
    fn crypto_backend_retains_classical_and_post_quantum_signatures() {
        use openpgp::Profile::{RFC4880, RFC9580};
        use openpgp::cert::CipherSuite;
        use openpgp::types::HashAlgorithm;

        let (unknown_verifier, _) = signed_fixture(HashAlgorithm::SHA512);
        for (suite, profile) in [
            (CipherSuite::Cv25519, RFC4880),
            (CipherSuite::Cv448, RFC4880),
            (CipherSuite::RSA2k, RFC4880),
            (CipherSuite::P256, RFC4880),
            (CipherSuite::P384, RFC4880),
            (CipherSuite::P521, RFC4880),
            (CipherSuite::Cv25519, RFC9580),
            (CipherSuite::MLDSA65_Ed25519, RFC9580),
            (CipherSuite::MLDSA87_Ed448, RFC9580),
        ] {
            let (verifier, signature, _) = signed_fixture_at(
                HashAlgorithm::SHA512,
                std::time::SystemTime::now(),
                std::time::Duration::from_hours(1),
                suite,
                profile,
            );
            assert!(
                verifier.verify_memory(b"test data", &signature).is_ok(),
                "{suite:?} {profile:?} valid memory signature"
            );
            assert!(matches!(
                verifier.verify_memory(b"altered data", &signature),
                Err(PgpError::NoValidSignature)
            ));
            assert!(matches!(
                unknown_verifier.verify_memory(b"test data", &signature),
                Err(PgpError::NoValidSignature)
            ));

            let mut data_file = NamedTempFile::new().unwrap();
            data_file.write_all(b"test data").unwrap();
            data_file.flush().unwrap();
            let mut sig_file = NamedTempFile::new().unwrap();
            sig_file.write_all(&signature).unwrap();
            sig_file.flush().unwrap();
            assert!(
                verifier
                    .verify_detached(data_file.path(), sig_file.path())
                    .is_ok(),
                "{suite:?} {profile:?} valid detached signature"
            );
            assert!(matches!(
                unknown_verifier.verify_detached(data_file.path(), sig_file.path()),
                Err(PgpError::NoValidSignature)
            ));
            std::fs::write(data_file.path(), b"altered data").unwrap();
            assert!(matches!(
                verifier.verify_detached(data_file.path(), sig_file.path()),
                Err(PgpError::NoValidSignature)
            ));
        }
    }

    #[test]
    fn expired_and_future_signatures_are_rejected() {
        let now = std::time::SystemTime::now();
        for created in [
            now - std::time::Duration::from_hours(1),
            now + std::time::Duration::from_hours(1),
        ] {
            let (verifier, signature, _) = signed_fixture_at(
                openpgp::types::HashAlgorithm::SHA256,
                created,
                std::time::Duration::from_mins(1),
                openpgp::cert::CipherSuite::Cv25519,
                openpgp::Profile::RFC4880,
            );
            assert!(matches!(
                verifier.verify_memory(b"test data", &signature),
                Err(PgpError::NoValidSignature)
            ));
            let mut data = NamedTempFile::new().unwrap();
            data.write_all(b"test data").unwrap();
            let mut sig = NamedTempFile::new().unwrap();
            sig.write_all(&signature).unwrap();
            assert!(matches!(
                verifier.verify_detached(data.path(), sig.path()),
                Err(PgpError::NoValidSignature)
            ));
        }
    }

    #[test]
    fn sha1_signature_is_rejected_by_policy() {
        let (verifier, signature) = signed_fixture(openpgp::types::HashAlgorithm::SHA1);
        assert!(matches!(
            verifier.verify_memory(b"test data", &signature),
            Err(PgpError::NoValidSignature)
        ));
    }

    #[test]
    fn test_verify_memory_invalid_signature() {
        let verifier = PgpVerifier::empty();
        let err = verifier
            .verify_memory(b"test data", b"not a real signature")
            .expect_err("garbage signature bytes must fail");
        assert!(
            matches!(err, PgpError::SignatureBytesParse { .. }),
            "got: {err}"
        );
    }

    #[test]
    fn test_verify_memory_empty_signature() {
        let verifier = PgpVerifier::empty();
        let err = verifier
            .verify_memory(b"test data", b"")
            .expect_err("empty signature must fail");
        assert!(matches!(err, PgpError::NoValidSignature), "got: {err}");
    }

    fn expect_pgp_err(result: Result<PgpVerifier, PgpError>, why: &str) -> PgpError {
        match result {
            Err(err) => err,
            Ok(_) => panic!("{why}"),
        }
    }

    #[test]
    fn missing_keyring_is_an_error() {
        let err = expect_pgp_err(
            PgpVerifier::from_keyring("/nonexistent-omg-keyring.gpg"),
            "missing keyring must fail closed",
        );
        assert!(matches!(err, PgpError::KeyringMissing { .. }), "got: {err}");
    }

    #[test]
    fn empty_keyring_file_is_an_error() {
        let empty = NamedTempFile::new().unwrap();
        let err = expect_pgp_err(
            PgpVerifier::from_keyring(empty.path()),
            "empty keyring must not become an empty trusted set",
        );
        assert!(matches!(err, PgpError::KeyringEmpty { .. }), "got: {err}");
    }

    #[test]
    fn corrupt_keyring_is_an_error() {
        let mut keyring = NamedTempFile::new().unwrap();
        writeln!(keyring, "this is not an OpenPGP keyring").unwrap();
        keyring.flush().unwrap();
        let err = expect_pgp_err(
            PgpVerifier::from_keyring(keyring.path()),
            "corrupt keyring must fail closed",
        );
        assert!(matches!(err, PgpError::KeyringParse { .. }), "got: {err}");
    }

    #[test]
    fn fingerprint_allowlist_filters_downloaded_keyrings() {
        use openpgp::cert::prelude::CertBuilder;
        use openpgp::serialize::Serialize as _;

        let (allowed, _) = CertBuilder::general_purpose(Some("allowed@example.invalid"))
            .generate()
            .unwrap();
        let (injected, _) = CertBuilder::general_purpose(Some("injected@example.invalid"))
            .generate()
            .unwrap();
        let allowed_fingerprint = allowed.fingerprint().to_hex();
        let mut keyring = NamedTempFile::new().unwrap();
        allowed.serialize(&mut keyring).unwrap();
        injected.serialize(&mut keyring).unwrap();
        keyring.flush().unwrap();

        let verifier = PgpVerifier::from_keyring_with_allowed_fingerprints(
            keyring.path(),
            &[&allowed_fingerprint],
        )
        .unwrap();
        assert_eq!(verifier.certs.len(), 1);
        assert_eq!(verifier.certs[0].fingerprint(), allowed.fingerprint());
        assert!(matches!(
            PgpVerifier::from_keyring_with_allowed_fingerprints(
                keyring.path(),
                &["0000000000000000000000000000000000000000"],
            ),
            Err(PgpError::KeyringNoAllowedFingerprint { .. })
        ));
    }

    #[test]
    fn empty_verifier_rejects_garbage_package_signature() {
        let verifier = PgpVerifier::empty();

        let mut pkg = NamedTempFile::new().unwrap();
        writeln!(pkg, "package data").unwrap();
        pkg.flush().unwrap();

        let mut sig = NamedTempFile::new().unwrap();
        writeln!(sig, "signature").unwrap();
        sig.flush().unwrap();

        let err = verifier
            .verify_detached(pkg.path(), sig.path())
            .expect_err("garbage signature must fail verification");
        assert!(matches!(err, PgpError::SignatureParse { .. }), "got: {err}");
    }

    #[test]
    fn missing_signature_file_is_not_skipped() {
        let mut pkg = NamedTempFile::new().unwrap();
        writeln!(pkg, "package data").unwrap();
        pkg.flush().unwrap();
        let err = require_detached_signature_files(
            "vim",
            pkg.path(),
            std::path::Path::new("/nonexistent.sig"),
        )
        .expect_err("unsigned packages must not proceed");
        assert!(
            matches!(err, SignatureFileError::SignatureMissing { .. }),
            "got: {err}"
        );
    }

    #[test]
    fn missing_package_file_is_an_error() {
        let mut sig = NamedTempFile::new().unwrap();
        writeln!(sig, "sig").unwrap();
        sig.flush().unwrap();
        let err = require_detached_signature_files(
            "vim",
            std::path::Path::new("/nonexistent.pkg"),
            sig.path(),
        )
        .expect_err("missing package blob must fail");
        assert!(
            matches!(err, SignatureFileError::PackageMissing { .. }),
            "got: {err}"
        );
    }

    #[test]
    fn present_package_and_signature_paths_are_accepted() {
        let mut pkg = NamedTempFile::new().unwrap();
        writeln!(pkg, "package data").unwrap();
        pkg.flush().unwrap();
        let mut sig = NamedTempFile::new().unwrap();
        writeln!(sig, "sig").unwrap();
        sig.flush().unwrap();
        assert!(require_detached_signature_files("vim", pkg.path(), sig.path()).is_ok());
    }

    #[test]
    fn multi_signature_continues_past_unsupported_hash_packet() {
        let (verifier, valid_sig) = signed_fixture(openpgp::types::HashAlgorithm::SHA256);
        // Clone the valid v4 EdDSA SHA-256 signature packet and replace its
        // hash algorithm byte (8 = SHA-256) with Unknown(99).
        let mut bad_packet = valid_sig.clone();
        let header_pos = bad_packet
            .windows(4)
            .position(|window| window == [4, 0, 22, 8])
            .expect("v4 EdDSA SHA-256 signature header");
        bad_packet[header_pos + 3] = 99;

        // Standalone unsupported-hash signature still returns HashContext error.
        assert!(matches!(
            verifier.verify_memory(b"test data", &bad_packet),
            Err(PgpError::HashContext { .. })
        ));

        // Combined with a valid SHA-256 signature, both verify_memory and verify_detached succeed.
        let mut combined = bad_packet.clone();
        combined.extend_from_slice(&valid_sig);
        verifier
            .verify_memory(b"test data", &combined)
            .expect("valid second signature must verify in memory");

        let mut pkg = NamedTempFile::new().unwrap();
        pkg.write_all(b"test data").unwrap();
        pkg.flush().unwrap();
        let mut sig = NamedTempFile::new().unwrap();
        sig.write_all(&combined).unwrap();
        sig.flush().unwrap();
        verifier
            .verify_detached(pkg.path(), sig.path())
            .expect("valid second signature must verify from file");

        // A truncated packet after the unsupported signature surfaces SignatureParse.
        let mut truncated_tail = bad_packet;
        truncated_tail.extend_from_slice(&[0xC2, 0xFF]);
        let mut truncated_sig = NamedTempFile::new().unwrap();
        truncated_sig.write_all(&truncated_tail).unwrap();
        truncated_sig.flush().unwrap();
        assert!(matches!(
            verifier.verify_detached(pkg.path(), truncated_sig.path()),
            Err(PgpError::SignatureParse { .. })
        ));
    }

    #[test]
    fn from_keyring_rejects_secret_key_material() {
        use openpgp::cert::prelude::CertBuilder;
        use openpgp::serialize::Serialize as _;

        let (secret, _) = CertBuilder::general_purpose(Some("tsk@example.invalid"))
            .generate()
            .unwrap();
        let mut keyring = NamedTempFile::new().unwrap();
        secret.as_tsk().serialize(&mut keyring).unwrap();
        keyring.flush().unwrap();
        let err = expect_pgp_err(
            PgpVerifier::from_keyring(keyring.path()),
            "keyring containing secret key material must be rejected",
        );
        assert!(
            matches!(err, PgpError::PublicKeyBundleRejected),
            "got: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn verify_detached_and_from_keyring_reject_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.bin");
        std::fs::write(&target, b"data").unwrap();
        let link = dir.path().join("link.bin");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(matches!(
            PgpVerifier::from_keyring(&link),
            Err(PgpError::KeyringOpen { .. })
        ));
        let verifier = PgpVerifier::empty();
        assert!(matches!(
            verifier.verify_detached(&link, &target),
            Err(PgpError::PackageOpen { .. })
        ));
        assert!(matches!(
            verifier.verify_detached(&target, &link),
            Err(PgpError::SignatureOpen { .. })
        ));
    }

    #[test]
    #[serial_test::serial]
    fn system_keyring_path_and_open_regular_nofollow_cover_distros_and_directories() {
        for (distro, expected) in [
            ("arch", Some("/usr/share/pacman/keyrings/archlinux.gpg")),
            ("macos", None),
            ("unknown", None),
        ] {
            temp_env::with_vars(
                [
                    ("OMG_TEST_MODE", Some("1")),
                    ("OMG_TEST_DISTRO", Some(distro)),
                ],
                || {
                    assert_eq!(system_keyring_path(), expected);
                },
            );
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let err = super::super::npm::open_regular_nofollow(dir.path())
            .expect_err("directory must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(matches!(
            require_detached_signature_files("vim", dir.path(), dir.path()),
            Err(SignatureFileError::PackageMissing { .. })
        ));
        #[cfg(unix)]
        {
            let target = dir.path().join("pkg.bin");
            std::fs::write(&target, b"data").expect("write target");
            let link = dir.path().join("sig.link");
            std::os::unix::fs::symlink(&target, &link).expect("symlink");
            assert!(matches!(
                require_detached_signature_files("vim", &target, &link),
                Err(SignatureFileError::SignatureMissing { .. })
            ));
        }
    }

    #[test]
    fn verify_signature_hash_skips_cert_rejected_by_policy() {
        use openpgp::cert::prelude::CertBuilder;
        use openpgp::packet::signature::SignatureBuilder;
        use openpgp::types::{HashAlgorithm, SignatureType};

        let (cert, _) = CertBuilder::general_purpose(Some("bare@example.invalid"))
            .generate()
            .expect("generate cert");
        let public = cert.clone().strip_secret_key_material();
        let bare = openpgp::Cert::from_packets(std::iter::once(openpgp::Packet::PublicKey(
            public.primary_key().key().clone(),
        )))
        .expect("bare cert without self-signature");
        let mut signer = cert
            .primary_key()
            .key()
            .clone()
            .parts_into_secret()
            .expect("secret key")
            .into_keypair()
            .expect("keypair");
        let sig = SignatureBuilder::new(SignatureType::Binary)
            .set_hash_algo(HashAlgorithm::SHA256)
            .sign_message(&mut signer, b"payload")
            .expect("sign message");
        let hasher = PgpVerifier::signature_hasher(&sig).expect("hasher");
        let verifier = PgpVerifier {
            certs: vec![bare],
            policy: StandardPolicy::new(),
        };
        assert!(!verifier.verify_signature_hash(&sig, &hasher, &[0]));

        // Detached signature amplification bounds: reject >256 KiB and >16 packets.
        let dir = tempfile::tempdir().expect("tempdir");
        let data_path = dir.path().join("pkg.tar");
        std::fs::write(&data_path, b"payload").expect("write data");
        let oversized_sig = dir.path().join("huge.sig");
        std::fs::write(&oversized_sig, vec![0u8; 256 * 1024 + 1]).expect("write huge sig");
        assert!(matches!(
            verifier.verify_detached(&data_path, &oversized_sig),
            Err(PgpError::SignatureOpen { .. })
        ));
        assert!(matches!(
            verifier.verify_memory(b"payload", &vec![0u8; 256 * 1024 + 1]),
            Err(PgpError::SignatureBytesParse { .. })
        ));

        let mut many_sigs = Vec::new();
        use openpgp::serialize::Marshal as _;
        let sig_pkt = openpgp::Packet::Signature(sig);
        for _ in 0..17 {
            sig_pkt.serialize(&mut many_sigs).expect("serialize sig");
        }
        let many_sig_path = dir.path().join("many.sig");
        std::fs::write(&many_sig_path, &many_sigs).expect("write many sigs");
        assert!(matches!(
            verifier.verify_detached(&data_path, &many_sig_path),
            Err(PgpError::SignatureParse { .. })
        ));
        assert!(matches!(
            verifier.verify_memory(b"payload", &many_sigs),
            Err(PgpError::SignatureBytesParse { .. })
        ));

        // Detached sig signed by unknown key hits Ok(None) branch -> NoValidSignature.
        let (other_cert, _) = CertBuilder::general_purpose(Some("other@example.invalid"))
            .generate()
            .expect("generate other cert");
        let mut other_signer = other_cert
            .primary_key()
            .key()
            .clone()
            .parts_into_secret()
            .expect("other secret")
            .into_keypair()
            .expect("other keypair");
        let unknown_sig = SignatureBuilder::new(SignatureType::Binary)
            .set_hash_algo(HashAlgorithm::SHA256)
            .sign_message(&mut other_signer, b"payload")
            .expect("sign unknown");
        let mut unknown_sig_bytes = Vec::new();
        openpgp::Packet::Signature(unknown_sig)
            .serialize(&mut unknown_sig_bytes)
            .expect("serialize unknown sig");
        let unknown_sig_path = dir.path().join("unknown.sig");
        std::fs::write(&unknown_sig_path, &unknown_sig_bytes).expect("write unknown sig");
        assert!(matches!(
            verifier.verify_detached(&data_path, &unknown_sig_path),
            Err(PgpError::NoValidSignature)
        ));

        // Streaming I/O errors map to SignatureOpen and PackageRead.
        struct FailReader;
        impl std::io::Read for FailReader {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("read error"))
            }
        }
        assert!(matches!(
            PgpVerifier::read_bounded_sig_bytes(FailReader, &unknown_sig_path),
            Err(PgpError::SignatureOpen { .. })
        ));
        assert!(matches!(
            PgpVerifier::hash_package_stream(FailReader, "pkg.tar", &mut []),
            Err(PgpError::PackageRead { .. })
        ));
        assert_eq!(verifier.matching_cleartext_certs(&[]).len(), 1);
        let mut marker_bytes = Vec::new();
        openpgp::Packet::Marker(openpgp::packet::Marker::default())
            .serialize(&mut marker_bytes)
            .expect("serialize marker packet");
        assert!(matches!(
            verifier.verify_memory(b"payload", &marker_bytes),
            Err(PgpError::NoValidSignature)
        ));

        // Reject non-regular files (directories) and oversized (>16 MiB) keyrings.
        assert!(matches!(
            PgpVerifier::from_keyring(dir.path()),
            Err(PgpError::KeyringOpen { .. })
        ));
        let oversized = dir.path().join("oversized.gpg");
        let f = std::fs::File::create(&oversized).expect("create oversized keyring");
        f.set_len(16 * 1024 * 1024 + 1)
            .expect("extend oversized keyring");
        drop(f);
        assert!(matches!(
            PgpVerifier::read_bounded_keyring_bytes(FailReader, "keyring.gpg"),
            Err(PgpError::KeyringOpen { .. })
        ));
        assert!(matches!(
            PgpVerifier::from_keyring(&oversized),
            Err(PgpError::KeyringOpen { ref source, .. }) if source.to_string().contains("16 MiB")
        ));
        let _ = PgpVerifier::empty();
        let _ = PgpVerifier::new();
    }
}

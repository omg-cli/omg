//! PGP keyserver integration for automatic key fetching
//!
//! Fetches PGP keys from keyservers (Ubuntu keyserver by default)
//! with timeout handling for signature verification workflows.

use std::io;
use std::path::Path;
use std::time::Duration;

use futures::{StreamExt, stream};
use reqwest::Url;
use sequoia_openpgp::{Cert, KeyHandle, parse::Parse};
use thiserror::Error;

use crate::core::http::shared_client;

use super::pgp::SequoiaSource;

const DEFAULT_KEYSERVER: &str = "hkps://keyserver.ubuntu.com";
const KEYSERVER_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_KEY_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_CONCURRENT_KEY_FETCHES: usize = 8;

/// Failures fetching keys or reading a local keyring.
#[derive(Debug, Error)]
pub enum KeyserverError {
    #[error("Invalid key ID format: {key_id}")]
    InvalidKeyId {
        key_id: String,
        #[source]
        source: SequoiaSource,
    },
    #[error("Invalid keyserver URL: {url}")]
    InvalidUrl {
        url: String,
        #[source]
        source: SequoiaSource,
    },
    #[error("Keyserver URL must use hkps or https: {url}")]
    InsecureTransport { url: String },
    #[error("Keyserver URL must include a host: {url}")]
    MissingHost { url: String },
    #[error("Keyserver URL must not include credentials")]
    CredentialsNotAllowed,
    #[error("Failed to fetch key {key_id} from {keyserver}")]
    Fetch {
        key_id: String,
        keyserver: String,
        #[source]
        source: reqwest::Error,
    },
    #[error("Keyserver returned an error for key {key_id} from {keyserver}")]
    HttpStatus {
        key_id: String,
        keyserver: String,
        #[source]
        source: reqwest::Error,
    },
    #[error("Keyserver response for {key_id} exceeds {max_bytes} bytes")]
    ResponseTooLarge { key_id: String, max_bytes: usize },
    #[error("Failed to read keyserver response for key {key_id}")]
    ReadBody {
        key_id: String,
        #[source]
        source: reqwest::Error,
    },
    #[error("Failed to parse certificate response for {key_id}")]
    ParseResponse {
        key_id: String,
        #[source]
        source: SequoiaSource,
    },
    #[error("No certificates found for {key_id}")]
    NoCertificates { key_id: String },
    #[error("Failed to parse certificate for {key_id}")]
    ParseCertificate {
        key_id: String,
        #[source]
        source: SequoiaSource,
    },
    #[error("Keyserver returned a certificate that does not match {key_id}")]
    KeyMismatch { key_id: String },
    #[error("Keyserver returned secret key material for {key_id}")]
    SecretKeyRejected { key_id: String },
    #[error("Certificate {key_id} failed OpenPGP policy validation")]
    CertificatePolicy {
        key_id: String,
        #[source]
        source: SequoiaSource,
    },
    #[error("Certificate {key_id} is unusable: {reason}")]
    CertificateUnusable {
        key_id: String,
        reason: &'static str,
    },
    #[error("Timeout fetching key {key_id} from {keyserver}")]
    Timeout { key_id: String, keyserver: String },
    #[error("Failed to run GnuPG while {operation}")]
    GnuPgLaunch {
        operation: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("GnuPG failed while {operation} (exit status: {status})")]
    GnuPgFailed {
        operation: &'static str,
        status: std::process::ExitStatus,
    },
    #[error("Failed to serialize certificate")]
    Serialize {
        #[source]
        source: SequoiaSource,
    },
}

/// Fetch a key from the default Ubuntu keyserver.
pub async fn fetch_key(key_id: &str) -> Result<Cert, KeyserverError> {
    fetch_key_from(key_id, DEFAULT_KEYSERVER).await
}

fn sanitize_field(value: &str) -> String {
    crate::cli::style::sanitize_terminal_text(value)
}

/// Reject secret key material (TSK), mismatched key handles, and expired,
/// not-yet-valid, or revoked certificates before returning them (RFC 9580 / CWE-295).
fn validate_fetched_cert(
    cert: &Cert,
    key_handle: &KeyHandle,
    safe_key_id: &str,
) -> Result<(), KeyserverError> {
    use sequoia_openpgp::policy::StandardPolicy;
    use sequoia_openpgp::types::RevocationStatus;

    if cert.is_tsk() {
        return Err(KeyserverError::SecretKeyRejected {
            key_id: safe_key_id.to_string(),
        });
    }
    if !cert
        .keys()
        .any(|key| key.key().key_handle().aliases(key_handle))
    {
        return Err(KeyserverError::KeyMismatch {
            key_id: safe_key_id.to_string(),
        });
    }
    let policy = StandardPolicy::new();
    let valid_cert =
        cert.with_policy(&policy, None)
            .map_err(|source| KeyserverError::CertificatePolicy {
                key_id: safe_key_id.to_string(),
                source: SequoiaSource(source),
            })?;
    if valid_cert.alive().is_err() {
        return Err(KeyserverError::CertificateUnusable {
            key_id: safe_key_id.to_string(),
            reason: "certificate is expired or not yet valid",
        });
    }
    if matches!(valid_cert.revocation_status(), RevocationStatus::Revoked(_)) {
        return Err(KeyserverError::CertificateUnusable {
            key_id: safe_key_id.to_string(),
            reason: "certificate is revoked",
        });
    }
    Ok(())
}

fn parse_lookup_key_handle(key_id: &str) -> Result<(KeyHandle, String), KeyserverError> {
    let safe_key_id = sanitize_field(key_id);
    let trimmed_key_id = key_id.trim();
    let normalized_hex = trimmed_key_id
        .strip_prefix("0x")
        .or_else(|| trimmed_key_id.strip_prefix("0X"))
        .unwrap_or(trimmed_key_id);
    if !normalized_hex.is_empty()
        && normalized_hex.len() < 16
        && normalized_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(KeyserverError::CertificateUnusable {
            key_id: safe_key_id,
            reason: "short 32-bit OpenPGP key IDs are rejected; provide a 64-bit key ID or full fingerprint",
        });
    }
    let key_handle: KeyHandle = key_id
        .parse()
        .map_err(|source| KeyserverError::InvalidKeyId {
            key_id: safe_key_id.clone(),
            source: SequoiaSource(source),
        })?;
    Ok((key_handle, safe_key_id))
}

/// Fetch a key from an explicit keyserver URL (`hkps://` or `https://`).
///
/// The response is bounded in size, matched against the requested key
/// handle, validated against OpenPGP policy/liveness/revocation, and bounded
/// by a hard timeout.
async fn fetch_key_from(key_id: &str, keyserver_url: &str) -> Result<Cert, KeyserverError> {
    let (key_handle, safe_key_id) = parse_lookup_key_handle(key_id)?;
    let (lookup_url, safe_keyserver) = keyserver_lookup_url(keyserver_url, &key_handle)?;
    fetch_key_from_url(
        &key_handle,
        safe_key_id,
        lookup_url,
        safe_keyserver,
        KEYSERVER_TIMEOUT,
    )
    .await
}

fn ensure_no_https_downgrade(
    initial_https: bool,
    final_scheme: &str,
    safe_key_id: &str,
) -> Result<(), KeyserverError> {
    if initial_https && final_scheme != "https" {
        return Err(KeyserverError::CertificateUnusable {
            key_id: safe_key_id.to_string(),
            reason: "keyserver redirected from HTTPS to a non-HTTPS URL",
        });
    }
    Ok(())
}

async fn fetch_key_from_url(
    key_handle: &KeyHandle,
    safe_key_id: String,
    lookup_url: Url,
    safe_keyserver: String,
    fetch_timeout: Duration,
) -> Result<Cert, KeyserverError> {
    let fetch = async {
        let initial_https = lookup_url.scheme() == "https";
        let response = shared_client()
            .get(lookup_url)
            .send()
            .await
            .map_err(|source| KeyserverError::Fetch {
                key_id: safe_key_id.clone(),
                keyserver: safe_keyserver.clone(),
                source,
            })?
            .error_for_status()
            .map_err(|source| KeyserverError::HttpStatus {
                key_id: safe_key_id.clone(),
                keyserver: safe_keyserver.clone(),
                source,
            })?;

        ensure_no_https_downgrade(initial_https, response.url().scheme(), &safe_key_id)?;

        if let Some(content_length) = response.content_length()
            && content_length > MAX_KEY_RESPONSE_BYTES as u64
        {
            return Err(KeyserverError::ResponseTooLarge {
                key_id: safe_key_id.clone(),
                max_bytes: MAX_KEY_RESPONSE_BYTES,
            });
        }

        let mut body = Vec::new();
        let mut chunks = response.bytes_stream();
        while let Some(chunk) = chunks.next().await {
            let chunk = chunk.map_err(|source| KeyserverError::ReadBody {
                key_id: safe_key_id.clone(),
                source,
            })?;
            if body.len().saturating_add(chunk.len()) > MAX_KEY_RESPONSE_BYTES {
                return Err(KeyserverError::ResponseTooLarge {
                    key_id: safe_key_id.clone(),
                    max_bytes: MAX_KEY_RESPONSE_BYTES,
                });
            }
            body.extend_from_slice(&chunk);
        }

        let mut certs = sequoia_openpgp::cert::CertParser::from_bytes(&body).map_err(|source| {
            KeyserverError::ParseResponse {
                key_id: safe_key_id.clone(),
                source: SequoiaSource(source),
            }
        })?;
        let cert = certs.next().ok_or_else(|| KeyserverError::NoCertificates {
            key_id: safe_key_id.clone(),
        })?;
        let cert = cert.map_err(|source| KeyserverError::ParseCertificate {
            key_id: safe_key_id.clone(),
            source: SequoiaSource(source),
        })?;

        validate_fetched_cert(&cert, key_handle, &safe_key_id)?;
        Ok(cert)
    };

    match tokio::time::timeout(fetch_timeout, fetch).await {
        Ok(result) => result,
        Err(_) => Err(KeyserverError::Timeout {
            key_id: safe_key_id,
            keyserver: safe_keyserver,
        }),
    }
}

fn keyserver_lookup_url(
    keyserver_url: &str,
    key_handle: &KeyHandle,
) -> Result<(Url, String), KeyserverError> {
    let normalized = if let Some(authority) = keyserver_url.strip_prefix("hkps://") {
        format!("https://{authority}")
    } else {
        keyserver_url.to_string()
    };
    let safe_keyserver = sanitize_field(&crate::core::http::redact_url(keyserver_url));
    let mut url = Url::parse(&normalized).map_err(|source| KeyserverError::InvalidUrl {
        url: safe_keyserver.clone(),
        source: SequoiaSource(source.into()),
    })?;

    if url.scheme() != "https" {
        return Err(KeyserverError::InsecureTransport {
            url: safe_keyserver,
        });
    }
    if url.host_str().is_none() {
        return Err(KeyserverError::MissingHost {
            url: safe_keyserver,
        });
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(KeyserverError::CredentialsNotAllowed);
    }

    url.set_path("/pks/lookup");
    url.set_query(None);
    url.set_fragment(None);
    url.query_pairs_mut()
        .append_pair("op", "get")
        .append_pair("options", "mr")
        .append_pair("search", &format!("0x{key_handle:X}"));
    Ok((url, safe_keyserver))
}

fn deduplicate_key_ids(key_ids: &[String]) -> Vec<String> {
    let mut seen = std::collections::HashSet::with_capacity(key_ids.len());
    key_ids
        .iter()
        .filter(|key_id| seen.insert(key_id.as_str()))
        .cloned()
        .collect()
}

/// Fetch distinct key IDs concurrently, preserving first-request order.
#[must_use]
pub async fn fetch_keys(key_ids: &[String]) -> Vec<(String, Result<Cert, KeyserverError>)> {
    stream::iter(deduplicate_key_ids(key_ids))
        .map(|key_id| async move {
            let result = fetch_key(&key_id).await;
            (key_id, result)
        })
        .buffered(MAX_CONCURRENT_KEY_FETCHES)
        .collect()
        .await
}

fn gnupg_listing_contains_key(listing: &str, handle: &KeyHandle) -> bool {
    listing.lines().any(|line| {
        let mut fields = line.split(':');
        fields.next() == Some("fpr")
            && fields
                .nth(8)
                .filter(|field| {
                    matches!(field.len(), 40 | 64) && field.bytes().all(|b| b.is_ascii_hexdigit())
                })
                .and_then(|field| field.parse::<sequoia_openpgp::Fingerprint>().ok())
                .is_some_and(|fingerprint| KeyHandle::from(fingerprint).aliases(handle))
    })
}

fn gnupg_command(gnupg_home: &Path) -> Result<std::process::Command, KeyserverError> {
    gnupg_command_with(
        gnupg_home,
        crate::core::privilege::root_controlled_program_path,
    )
}

fn gnupg_command_with(
    gnupg_home: &Path,
    resolve: impl FnOnce(&str) -> anyhow::Result<std::path::PathBuf>,
) -> Result<std::process::Command, KeyserverError> {
    let program = resolve("gpg").map_err(|source| KeyserverError::GnuPgLaunch {
        operation: "resolving the trusted GnuPG executable",
        source: io::Error::new(io::ErrorKind::PermissionDenied, source.to_string()),
    })?;
    let mut command = std::process::Command::new(program);
    command
        .arg("--no-options")
        .arg("--batch")
        .arg("--homedir")
        .arg(gnupg_home);
    Ok(command)
}

/// Query GnuPG's native keybox instead of parsing `pubring.kbx` as OpenPGP packets.
pub fn is_key_in_gnupg(key_id: &str, gnupg_home: &Path) -> Result<bool, KeyserverError> {
    let (handle, _) = parse_lookup_key_handle(key_id)?;
    match validate_gnupg_home(gnupg_home) {
        Ok(()) => {}
        Err(KeyserverError::GnuPgLaunch { source, .. })
            if source.kind() == io::ErrorKind::NotFound =>
        {
            return Ok(false);
        }
        Err(error) => return Err(error),
    }

    let output = gnupg_command(gnupg_home)?
        .arg("--with-colons")
        .arg("--fingerprint")
        .arg("--list-keys")
        .arg(format!("0x{handle:X}"))
        .output()
        .map_err(|source| KeyserverError::GnuPgLaunch {
            operation: "listing keys",
            source,
        })?;
    if output.status.success() {
        return Ok(gnupg_listing_contains_key(
            &String::from_utf8_lossy(&output.stdout),
            &handle,
        ));
    }

    // A selector miss and a corrupt keybox both return non-zero. Validate the
    // keyring separately so corruption still fails closed.
    let status = gnupg_command(gnupg_home)?
        .arg("--list-keys")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|source| KeyserverError::GnuPgLaunch {
            operation: "validating the keyring",
            source,
        })?;
    if status.success() {
        Ok(false)
    } else {
        Err(KeyserverError::GnuPgFailed {
            operation: "validating the keyring",
            status,
        })
    }
}

/// Re-validate a pre-existing GnuPG home: it must be a real directory
/// owned by this user with no group/world access and no symlink.
fn validate_gnupg_home(gnupg_home: &Path) -> Result<(), KeyserverError> {
    let meta =
        std::fs::symlink_metadata(gnupg_home).map_err(|source| KeyserverError::GnuPgLaunch {
            operation: "inspecting the GnuPG home",
            source,
        })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(KeyserverError::GnuPgLaunch {
            operation: "refusing symlinked or non-directory GnuPG home",
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                gnupg_home.display().to_string(),
            ),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.uid() != nix::unistd::getuid().as_raw() || meta.mode() & 0o077 != 0 {
            return Err(KeyserverError::GnuPgLaunch {
                operation: "refusing weakly-permissioned GnuPG home",
                source: std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    gnupg_home.display().to_string(),
                ),
            });
        }
    }
    Ok(())
}

fn ensure_gnupg_home(gnupg_home: &Path) -> Result<(), KeyserverError> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }

    match builder.create(gnupg_home) {
        Ok(()) => Ok(()),
        Err(source) if source.kind() == std::io::ErrorKind::AlreadyExists => {
            validate_gnupg_home(gnupg_home)
        }
        Err(source) => Err(KeyserverError::GnuPgLaunch {
            operation: "creating the GnuPG home",
            source,
        }),
    }
}

fn staging_err(source: io::Error) -> KeyserverError {
    KeyserverError::GnuPgLaunch {
        operation: "staging a certificate",
        source,
    }
}

/// Import a verified certificate through GnuPG so it updates `pubring.kbx`
/// using the keybox format GnuPG owns.
pub fn import_key_into_gnupg(cert: &Cert, gnupg_home: &Path) -> Result<(), KeyserverError> {
    import_key_into_gnupg_with(cert, gnupg_home, gnupg_command)
}

fn import_key_into_gnupg_with(
    cert: &Cert,
    gnupg_home: &Path,
    command_for: impl FnOnce(&Path) -> Result<std::process::Command, KeyserverError>,
) -> Result<(), KeyserverError> {
    use sequoia_openpgp::serialize::Serialize;
    use std::io::Write as _;

    ensure_gnupg_home(gnupg_home)?;

    // Trust-on-first-use: this key has no fingerprint pinning. Log a warning so
    // a silent import never surprises the operator.
    let fingerprint = cert.fingerprint();
    let safe_home = sanitize_field(&gnupg_home.display().to_string());
    tracing::warn!(
        %fingerprint,
        gnupg_home = %safe_home,
        "Trust-on-first-use: importing PGP key into GnuPG keyring"
    );
    // Stage inside the validated 0o700 GnuPG home with 0o600 permissions
    // instead of shared /tmp (CWE-377 / CWE-295).
    let mut builder = tempfile::Builder::new();
    builder.prefix(".omg-import-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        builder.permissions(std::fs::Permissions::from_mode(0o600));
    }
    let mut certificate = builder.tempfile_in(gnupg_home).map_err(staging_err)?;
    cert.serialize(&mut certificate)
        .map_err(|source| KeyserverError::Serialize {
            source: SequoiaSource(source),
        })?;
    certificate
        .flush()
        .and_then(|()| certificate.as_file().sync_all())
        .map_err(staging_err)?;

    let output = command_for(gnupg_home)?
        .arg("--import")
        .arg(certificate.path())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .output()
        .map_err(|source| KeyserverError::GnuPgLaunch {
            operation: "importing a certificate",
            source,
        })?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = sanitize_field(&String::from_utf8_lossy(&output.stderr));
        let trimmed_stderr = stderr.trim();
        if !trimmed_stderr.is_empty() {
            tracing::warn!(
                status = %output.status,
                stderr = %trimmed_stderr,
                "GnuPG certificate import failed"
            );
        }
        Err(KeyserverError::GnuPgFailed {
            operation: "importing a certificate",
            status: output.status,
        })
    }
}

/// Extract display information (fingerprint, user IDs) from a certificate.
#[must_use]
pub fn get_key_info(cert: &Cert) -> KeyInfo {
    let fingerprint = cert.fingerprint().to_hex();
    let user_ids: Vec<String> = cert
        .userids()
        .map(|uid| String::from_utf8_lossy(uid.userid().value()).to_string())
        .collect();

    KeyInfo {
        fingerprint,
        user_ids,
    }
}

/// Display information about an OpenPGP certificate.
#[derive(Debug, Clone)]
pub struct KeyInfo {
    /// Hex-encoded certificate fingerprint.
    pub fingerprint: String,
    /// User IDs attached to the certificate, lossily decoded as UTF-8.
    pub user_ids: Vec<String>,
}

impl std::fmt::Display for KeyInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", sanitize_field(&self.fingerprint))?;
        if !self.user_ids.is_empty() {
            let sanitized: Vec<String> = self
                .user_ids
                .iter()
                .map(|uid| sanitize_field(uid))
                .collect();
            write!(f, " ({})", sanitized.join(", "))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn gnupg_helper_resolves_outside_the_callers_path() {
        let command = gnupg_command_with(Path::new("/tmp/gnupg"), |program| {
            assert_eq!(program, "gpg");
            Ok(std::path::PathBuf::from("/usr/bin/gpg"))
        })
        .expect("trusted GnuPG installation");
        assert_eq!(Path::new(command.get_program()), Path::new("/usr/bin/gpg"));
        assert_eq!(
            command
                .get_args()
                .map(|arg| arg.to_str().unwrap())
                .collect::<Vec<_>>(),
            ["--no-options", "--batch", "--homedir", "/tmp/gnupg"]
        );
    }

    fn test_key_handle() -> KeyHandle {
        KeyHandle::from(sequoia_openpgp::KeyID::from(0x0123_4567_89AB_CDEF))
    }

    #[test]
    fn keyserver_lookup_normalizes_hkps_and_replaces_untrusted_path() {
        let (url, _) = keyserver_lookup_url(
            "hkps://keyserver.ubuntu.com/untrusted?old=value#fragment",
            &test_key_handle(),
        )
        .expect("valid HKPS URL should produce a lookup URL");

        assert_eq!(
            url.as_str(),
            "https://keyserver.ubuntu.com/pks/lookup?op=get&options=mr&search=0x0123456789ABCDEF"
        );
    }

    #[test]
    fn keyserver_lookup_rejects_insecure_transport() {
        let key_handle = test_key_handle();
        for url in [
            "hkp://keyserver.example.com",
            "http://keyserver.example.com",
        ] {
            let error = keyserver_lookup_url(url, &key_handle)
                .expect_err("insecure keyserver transport must be rejected");
            assert!(
                matches!(error, KeyserverError::InsecureTransport { .. }),
                "got: {error}"
            );
        }
    }

    #[test]
    fn keyserver_lookup_rejects_credentials() {
        let error = keyserver_lookup_url(
            "https://user:secret@keyserver.example.com",
            &test_key_handle(),
        )
        .expect_err("keyserver credentials must be rejected");

        assert!(
            matches!(error, KeyserverError::CredentialsNotAllowed),
            "got: {error}"
        );
    }

    #[test]
    fn key_fetches_deduplicate_ids_in_request_order() {
        let ids = vec!["AAAA".to_string(), "BBBB".to_string(), "AAAA".to_string()];
        assert_eq!(deduplicate_key_ids(&ids), ["AAAA", "BBBB"]);
    }

    #[test]
    fn test_key_info_display() {
        let info = KeyInfo {
            fingerprint: "ABCD1234".to_string(),
            user_ids: vec!["Test User <test@example.com>".to_string()],
        };
        assert_eq!(format!("{info}"), "ABCD1234 (Test User <test@example.com>)");
    }

    #[test]
    fn test_key_info_display_no_uid() {
        let info = KeyInfo {
            fingerprint: "ABCD1234".to_string(),
            user_ids: vec![],
        };
        assert_eq!(format!("{info}"), "ABCD1234");
    }

    #[test]
    fn gnupg_import_requires_a_trusted_launcher_before_native_keybox_round_trip() {
        if which::which("gpg").is_err() {
            return;
        }
        let home = tempfile::tempdir().expect("GnuPG home");
        // tempfile dirs inherit umask permissions; a GnuPG home must be
        // 0700 or validation correctly refuses it.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700))
                .expect("secure GnuPG home");
        }
        let (certificate, _) = sequoia_openpgp::cert::prelude::CertBuilder::new()
            .add_userid("keybox-test@example.invalid")
            .generate()
            .expect("test certificate");
        let fingerprint = certificate.fingerprint().to_hex();

        // A PATH-visible GnuPG installation need not meet the hardened launcher
        // policy (for example, a user-owned package-manager installation).
        // Exercise the rejection contract instead of assuming it may execute.
        if crate::core::privilege::root_controlled_program_path("gpg").is_err() {
            let error = import_key_into_gnupg(&certificate, home.path())
                .expect_err("an untrusted GnuPG launcher must never import a key");
            assert!(
                matches!(
                    error,
                    KeyserverError::GnuPgLaunch { ref source, .. }
                        if source.kind() == io::ErrorKind::PermissionDenied
                ),
                "expected a trusted-launcher rejection, got: {error}"
            );
            assert!(!home.path().join("pubring.kbx").exists());
            return;
        }

        import_key_into_gnupg(&certificate, home.path()).expect("GnuPG import");

        assert!(home.path().join("pubring.kbx").is_file());
        assert!(is_key_in_gnupg(&fingerprint, home.path()).expect("GnuPG lookup"));
    }

    #[test]
    fn gnupg_listing_matches_full_fingerprints_and_long_key_ids() {
        let contains = |listing: &str, id: &str| {
            gnupg_listing_contains_key(listing, &id.parse().expect("test key handle"))
        };
        let listing = "pub:-:255:22:1234567890ABCDEF:0:0::::::\n\
                       fpr:::::::::00112233445566778899AABBCCDDEEFF00112233:\n";

        assert!(contains(
            listing,
            "00112233445566778899AABBCCDDEEFF00112233"
        ));
        assert!(contains(listing, "CCDDEEFF00112233"));
        assert!(contains(listing, "0xccddeeff00112233"));
        assert!(!contains(listing, "FFFFFFFFFFFFFFFF"));
        assert!(!contains(
            "fpr:::::::::CCDDEEFF00112233:",
            "CCDDEEFF00112233"
        ));

        let decoys = "uid:::::::::00112233445566778899AABBCCDDEEFF00112233:\n\
                      pub:::::::::00112233445566778899AABBCCDDEEFF00112233:\n\
                      fpr:::::::::AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:\n";
        assert!(!contains(decoys, "CCDDEEFF00112233"));

        // V6 key IDs use the leading eight bytes, unlike V4 key IDs.
        let v6 = "fpr:::::::::00112233445566778899AABBCCDDEEFF102132435465768798A9BACBDCEDFE0F:";
        assert!(contains(v6, "0011223344556677"));
        assert!(!contains(v6, "98A9BACBDCEDFE0F"));
    }

    #[cfg(unix)]
    #[test]
    fn gnupg_lookup_distinguishes_missing_home_from_dangling_symlink() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("gnupg");
        let id = "CCDDEEFF00112233";
        assert!(!is_key_in_gnupg(id, &home).unwrap());
        std::os::unix::fs::symlink(root.path().join("missing"), &home).unwrap();
        assert!(matches!(
            is_key_in_gnupg(id, &home),
            Err(KeyserverError::GnuPgLaunch { source, .. })
                if source.kind() == io::ErrorKind::InvalidInput
        ));
    }

    #[cfg(unix)]
    #[test]
    fn ensure_gnupg_home_creates_private_dir_and_rejects_missing_parent() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::TempDir::new().expect("temp dir");
        let gnupg = root.path().join("gnupg");
        ensure_gnupg_home(&gnupg).expect("create private gnupg home");
        assert_eq!(
            std::fs::symlink_metadata(&gnupg)
                .expect("stat gnupg")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        ensure_gnupg_home(&gnupg).expect("existing private gnupg home validates");
        let missing = root.path().join("no-such-parent/gnupg");
        assert!(matches!(
            ensure_gnupg_home(&missing),
            Err(KeyserverError::GnuPgLaunch { .. })
        ));
    }

    #[test]
    fn validate_fetched_cert_rejects_tsk_expired_and_revoked_certs() {
        use sequoia_openpgp::cert::prelude::CertBuilder;

        let (cert, revocation) = CertBuilder::general_purpose(Some("valid@example.invalid"))
            .set_creation_time(std::time::SystemTime::now() - Duration::from_hours(1))
            .set_validity_period(Duration::from_hours(2))
            .generate()
            .expect("generate valid cert");
        let handle = cert.key_handle();
        let fp = cert.fingerprint().to_hex();

        assert!(matches!(
            validate_fetched_cert(&cert, &handle, &fp),
            Err(KeyserverError::SecretKeyRejected { .. })
        ));

        let public_cert = cert.strip_secret_key_material();
        validate_fetched_cert(&public_cert, &handle, &fp).expect("valid public cert");

        let revoked = public_cert
            .insert_packets([revocation])
            .expect("apply revocation")
            .0;
        assert!(matches!(
            validate_fetched_cert(&revoked, &handle, &fp),
            Err(KeyserverError::CertificateUnusable { .. })
        ));

        let (expired_tsk, _) = CertBuilder::general_purpose(Some("expired@example.invalid"))
            .set_creation_time(std::time::SystemTime::now() - Duration::from_hours(2))
            .set_validity_period(Duration::from_mins(1))
            .generate()
            .expect("generate expired cert");
        let expired = expired_tsk.strip_secret_key_material();
        assert!(matches!(
            validate_fetched_cert(
                &expired,
                &expired.key_handle(),
                &expired.fingerprint().to_hex()
            ),
            Err(KeyserverError::CertificateUnusable { .. })
        ));
    }

    #[test]
    fn key_info_display_and_errors_sanitize_terminal_escapes() {
        let info = KeyInfo {
            fingerprint: "ABCD\x1b[31m1234".to_string(),
            user_ids: vec!["Evil\x1b]0;title\x07User".to_string()],
        };
        let rendered = format!("{info}");
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\x07'));

        let err = keyserver_lookup_url("http://evil\x1b[31m.example", &test_key_handle())
            .expect_err("insecure url");
        assert!(!err.to_string().contains('\x1b'));
    }

    #[tokio::test]
    async fn validate_fetched_cert_rejects_key_mismatch_and_fetch_rejects_bad_inputs() {
        use sequoia_openpgp::cert::prelude::CertBuilder;

        let (cert, _) = CertBuilder::general_purpose(Some("mismatch@example.invalid"))
            .generate()
            .expect("generate cert");
        let public_cert = cert.strip_secret_key_material();
        let other_handle = test_key_handle();
        let fp = public_cert.fingerprint().to_hex();
        let err = validate_fetched_cert(&public_cert, &other_handle, &fp)
            .expect_err("mismatched handle must fail");
        assert!(!err.to_string().is_empty());

        assert!(matches!(
            fetch_key_from("not-a-key-id", "hkps://keys.openpgp.org").await,
            Err(KeyserverError::InvalidKeyId { .. })
        ));
        assert!(fetch_key_from(&fp, "http://127.0.0.1:1").await.is_err());
    }

    #[tokio::test]
    async fn fetch_key_from_url_policy_gnupg_lookup_and_flush_cover_all_error_paths() {
        use sequoia_openpgp::Packet;
        use sequoia_openpgp::cert::prelude::CertBuilder;
        use sequoia_openpgp::packet::Literal;
        use sequoia_openpgp::serialize::Serialize as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (cert, _) = CertBuilder::general_purpose(Some("loopback@example.invalid"))
            .set_creation_time(std::time::SystemTime::now() - Duration::from_hours(1))
            .set_validity_period(Duration::from_hours(2))
            .generate()
            .expect("generate cert");
        let public_cert = cert.clone().strip_secret_key_material();
        let handle = public_cert.key_handle();
        let fp = public_cert.fingerprint().to_hex();

        // 1. Bare cert without self-signature -> CertificatePolicy error
        let bare = Cert::from_packets(std::iter::once(Packet::PublicKey(
            public_cert.primary_key().key().clone(),
        )))
        .expect("bare cert");
        assert!(matches!(
            validate_fetched_cert(&bare, &handle, &fp),
            Err(KeyserverError::CertificatePolicy { .. })
        ));

        // 2. is_key_in_gnupg invalid and short 32-bit key IDs
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(matches!(
            is_key_in_gnupg("not-a-valid-key-id", dir.path()),
            Err(KeyserverError::InvalidKeyId { .. })
        ));
        assert!(matches!(
            is_key_in_gnupg("0xDEADBEEF", dir.path()),
            Err(KeyserverError::CertificateUnusable { .. })
        ));

        // 3. Closed loopback port -> Fetch error
        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind closed port");
        let closed_addr = closed_listener.local_addr().expect("closed addr");
        drop(closed_listener);
        let closed_url = Url::parse(&format!("http://{closed_addr}/key")).expect("url");
        assert!(matches!(
            fetch_key_from_url(
                &handle,
                fp.clone(),
                closed_url,
                "stub".into(),
                Duration::from_secs(2)
            )
            .await,
            Err(KeyserverError::Fetch { .. })
        ));

        // 4. Loopback server serving every HTTP/body/parse/timeout/success case
        let mut valid_bytes = Vec::new();
        public_cert
            .serialize(&mut valid_bytes)
            .expect("serialize cert");

        let mut literal_packet_bytes = Vec::new();
        let mut lit = Literal::new(sequoia_openpgp::types::DataFormat::Binary);
        lit.set_body(b"not a cert".to_vec());
        Packet::from(lit)
            .serialize(&mut literal_packet_bytes)
            .expect("serialize literal");

        let oversized_chunk = vec![b'A'; MAX_KEY_RESPONSE_BYTES + 16];

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub server");
        let addr = listener.local_addr().expect("stub addr");
        let server = tokio::spawn(async move {
            // (a) 404 Not Found
            let (mut s, _) = listener.accept().await.expect("accept 404");
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;

            // (b) Oversized Content-Length header
            let (mut s, _) = listener.accept().await.expect("accept cl");
            let _ = s.read(&mut buf).await;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                MAX_KEY_RESPONSE_BYTES + 1
            );
            let _ = s.write_all(header.as_bytes()).await;

            // (c) Truncated chunked body -> ReadBody error
            let (mut s, _) = listener.accept().await.expect("accept readbody");
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\nabc")
                .await;
            drop(s);

            // (d) Streaming body > MAX_KEY_RESPONSE_BYTES without Content-Length
            let (mut s, _) = listener.accept().await.expect("accept stream too large");
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                .await;
            let _ = s.write_all(&oversized_chunk).await;
            drop(s);

            // (e) Invalid OpenPGP bytes -> ParseResponse error
            let (mut s, _) = listener.accept().await.expect("accept bad pgp");
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nnot-openpgp!")
                .await;

            // (f) Empty 200 OK -> NoCertificates error
            let (mut s, _) = listener.accept().await.expect("accept empty");
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;

            // (g) Literal packet (not a certificate) -> ParseCertificate error
            let (mut s, _) = listener.accept().await.expect("accept literal");
            let _ = s.read(&mut buf).await;
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                literal_packet_bytes.len()
            );
            let _ = s.write_all(hdr.as_bytes()).await;
            let _ = s.write_all(&literal_packet_bytes).await;

            // (h) Valid public cert -> Ok(cert)
            let (mut s, _) = listener.accept().await.expect("accept valid");
            let _ = s.read(&mut buf).await;
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                valid_bytes.len()
            );
            let _ = s.write_all(hdr.as_bytes()).await;
            let _ = s.write_all(&valid_bytes).await;

            // (i) Slow response -> Timeout error
            let (mut s, _) = listener.accept().await.expect("accept slow");
            let _ = s.read(&mut buf).await;
            tokio::time::sleep(Duration::from_millis(300)).await;
            drop(s);
        });

        let url = Url::parse(&format!("http://{addr}/pks/lookup")).expect("stub url");
        assert!(matches!(
            fetch_key_from_url(
                &handle,
                fp.clone(),
                url.clone(),
                "stub".into(),
                Duration::from_secs(2)
            )
            .await,
            Err(KeyserverError::HttpStatus { .. })
        ));
        assert!(matches!(
            fetch_key_from_url(
                &handle,
                fp.clone(),
                url.clone(),
                "stub".into(),
                Duration::from_secs(2)
            )
            .await,
            Err(KeyserverError::ResponseTooLarge { .. })
        ));
        assert!(matches!(
            fetch_key_from_url(
                &handle,
                fp.clone(),
                url.clone(),
                "stub".into(),
                Duration::from_secs(2)
            )
            .await,
            Err(KeyserverError::ReadBody { .. })
        ));
        assert!(matches!(
            fetch_key_from_url(
                &handle,
                fp.clone(),
                url.clone(),
                "stub".into(),
                Duration::from_secs(2)
            )
            .await,
            Err(KeyserverError::ResponseTooLarge { .. })
        ));
        assert!(matches!(
            fetch_key_from_url(
                &handle,
                fp.clone(),
                url.clone(),
                "stub".into(),
                Duration::from_secs(2)
            )
            .await,
            Err(KeyserverError::ParseResponse { .. })
        ));
        assert!(matches!(
            fetch_key_from_url(
                &handle,
                fp.clone(),
                url.clone(),
                "stub".into(),
                Duration::from_secs(2)
            )
            .await,
            Err(KeyserverError::NoCertificates { .. })
        ));
        assert!(matches!(
            fetch_key_from_url(
                &handle,
                fp.clone(),
                url.clone(),
                "stub".into(),
                Duration::from_secs(2)
            )
            .await,
            Err(KeyserverError::ParseCertificate { .. })
        ));
        let fetched = fetch_key_from_url(
            &handle,
            fp.clone(),
            url.clone(),
            "stub".into(),
            Duration::from_secs(2),
        )
        .await
        .expect("valid cert fetch");
        assert_eq!(fetched.fingerprint(), public_cert.fingerprint());
        assert!(matches!(
            fetch_key_from_url(
                &handle,
                fp.clone(),
                url,
                "stub".into(),
                Duration::from_millis(50)
            )
            .await,
            Err(KeyserverError::Timeout { .. })
        ));
        server.await.expect("stub server finished");

        // Reject short 32-bit OpenPGP key IDs and HTTPS->HTTP downgrades.
        assert!(matches!(
            fetch_key_from("0xDEADBEEF", "https://keyserver.invalid").await,
            Err(KeyserverError::CertificateUnusable { .. })
        ));
        let batch = fetch_keys(&["0xDEADBEEF".to_string(), "0xDEADBEEF".to_string()]).await;
        assert_eq!(batch.len(), 1);
        assert!(matches!(
            batch[0].1,
            Err(KeyserverError::CertificateUnusable { .. })
        ));
        assert!(ensure_no_https_downgrade(true, "https", &fp).is_ok());
        assert!(matches!(
            ensure_no_https_downgrade(true, "http", &fp),
            Err(KeyserverError::CertificateUnusable { .. })
        ));
        assert!(matches!(
            validate_fetched_cert(&cert, &handle, &fp),
            Err(KeyserverError::SecretKeyRejected { .. })
        ));

        // Cover fetch_key_from delegation to fetch_key_from_url (RFC 6761 .invalid fails DNS fast).
        assert!(
            fetch_key_from(&fp, "https://keyserver.invalid")
                .await
                .is_err()
        );

        // Cover tempfile_in failure inside import_key_into_gnupg (ENOTDIR).
        let dir = tempfile::tempdir().expect("tempdir");
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"x").expect("write blocker");
        assert!(import_key_into_gnupg(&public_cert, &blocker).is_err());

        assert!(matches!(
            staging_err(io::Error::other("disk full")),
            KeyserverError::GnuPgLaunch {
                operation: "staging a certificate",
                ..
            }
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            let fake_home = dir.path().join("gnupg-home");
            std::fs::create_dir(&fake_home).expect("mkdir fake_home");
            std::fs::set_permissions(&fake_home, std::fs::Permissions::from_mode(0o700))
                .expect("chmod fake_home");

            import_key_into_gnupg_with(&public_cert, &fake_home, |_| {
                let mut cmd = std::process::Command::new("/bin/sh");
                cmd.args(["-c", "exit 0", "--"]);
                Ok(cmd)
            })
            .expect("fake gpg import success");

            assert!(matches!(
                import_key_into_gnupg_with(&public_cert, &fake_home, |_| {
                    let mut cmd = std::process::Command::new("/bin/sh");
                    cmd.args(["-c", "echo 'gpg: import failed' >&2; exit 2", "--"]);
                    Ok(cmd)
                }),
                Err(KeyserverError::GnuPgFailed {
                    operation: "importing a certificate",
                    ..
                })
            ));

            assert!(matches!(
                import_key_into_gnupg_with(&public_cert, &fake_home, |_| {
                    let mut cmd = std::process::Command::new("/bin/sh");
                    cmd.args(["-c", "exit 1", "--"]);
                    Ok(cmd)
                }),
                Err(KeyserverError::GnuPgFailed {
                    operation: "importing a certificate",
                    ..
                })
            ));

            assert!(matches!(
                import_key_into_gnupg_with(&public_cert, &fake_home, |_| {
                    Ok(std::process::Command::new("/nonexistent-omg-gpg-binary"))
                }),
                Err(KeyserverError::GnuPgLaunch {
                    operation: "importing a certificate",
                    ..
                })
            ));
        }
    }
}

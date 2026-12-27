//! SLSA (Supply-chain Levels for Software Artifacts) provenance verification
//!
//! Verifies build provenance evidence and classifies SLSA levels (L0-L3) per
//! SLSA v1.0 specification for supply chain security attestation.

use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::core::http::{BoundedResponseExt, shared_client};

/// Failures when talking to Rekor or parsing a log entry.
#[derive(Debug, Error)]
pub enum RekorError {
    #[error("Rekor HTTP request failed with status {status}")]
    HttpFailed { status: u16 },
    #[error("Rekor entry {uuid} missing required field {field}")]
    EntryMissingField { uuid: String, field: &'static str },
    #[error("Rekor entry {uuid} field {field} is not a u64")]
    EntryInvalidField { uuid: String, field: &'static str },
    #[error("Rekor response missing entry {uuid}")]
    EntryNotFound { uuid: String },
    #[error("Invalid Rekor response: empty entry map")]
    EmptyEntryMap,
    #[error("Rekor entry {uuid} has a malformed SignedEntryTimestamp")]
    EntrySetMalformed { uuid: String },
    #[error(
        "Rekor entry {uuid} SignedEntryTimestamp does not verify against the pinned Rekor public key"
    )]
    EntrySetVerificationFailed { uuid: String },
    #[error("Pinned Rekor public key is malformed (build-time misconfiguration)")]
    RekorPublicKeyMalformed,
    #[error("Rekor entry {uuid} Merkle inclusion proof is invalid: {reason}")]
    InclusionProofInvalid { uuid: String, reason: String },
}

/// Failures hashing artifacts or talking to Rekor.
#[derive(Debug, Error)]
pub enum SlsaError {
    #[error("An exact --certificate-identity is required to establish signer trust")]
    IdentityRequired,
    #[error("An exact --certificate-oidc-issuer is required to establish signer trust")]
    IssuerRequired,
    #[error("Artifact hash must be a 64-character hexadecimal SHA-256 digest")]
    InvalidArtifactHash,
    #[error(transparent)]
    Rekor(#[from] RekorError),
    #[error("Failed to query Rekor")]
    RekorRequest {
        #[source]
        source: reqwest::Error,
    },
    #[error("Invalid Rekor index JSON")]
    RekorIndexJson {
        #[source]
        source: anyhow::Error,
    },
    #[error("Failed to get Rekor entry")]
    RekorEntryRequest {
        #[source]
        source: reqwest::Error,
    },
    #[error("Invalid Rekor entry JSON")]
    RekorEntryJson {
        #[source]
        source: anyhow::Error,
    },
    #[error("Malformed Rekor entry body")]
    RekorBodyDecode {
        #[source]
        source: base64::DecodeError,
    },
    #[error("Rekor entry body is not valid JSON")]
    RekorBodyJson {
        #[source]
        source: serde_json::Error,
    },
    #[error("Rekor entry body missing field '{field}'")]
    RekorBodyMissingField { field: &'static str },
    #[error("Signature bytes are malformed for the given key type")]
    SignatureMalformed,
    #[error("Failed to read '{path}'")]
    Read {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("Invalid local provenance JSON")]
    ProvenanceParse {
        #[source]
        source: serde_json::Error,
    },
    #[error("Invalid Sigstore bundle: {reason}")]
    BundleInvalid { reason: String },
    #[error("Pinned Fulcio trust anchor is malformed (build-time misconfiguration)")]
    FulcioTrustRootMalformed,
}

/// SLSA Level definitions per SLSA v1.0 specification
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SlsaLevel {
    /// No SLSA guarantees
    None = 0,
    /// Build process is documented
    Level1 = 1,
    /// Hosted build platform, signed provenance
    Level2 = 2,
    /// Hardened build platform, non-falsifiable provenance
    Level3 = 3,
}

impl std::fmt::Display for SlsaLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => write!(f, "None"),
            Self::Level1 => write!(f, "SLSA Level 1"),
            Self::Level2 => write!(f, "SLSA Level 2"),
            Self::Level3 => write!(f, "SLSA Level 3"),
        }
    }
}

/// Rekor transparency log entry
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct RekorEntry {
    pub uuid: String,
    pub log_index: u64,
    pub integrated_time: u64,
    pub body: String,
}

/// Validate that local provenance text is a JSON object with the required
/// SLSA provenance shape (`buildType`, `builder.id`, `materials`).
fn validate_local_provenance_json(content: &str) -> Result<(), SlsaError> {
    #[derive(Deserialize)]
    struct BuilderCheck {
        #[serde(rename = "id")]
        _id: String,
    }
    #[derive(Deserialize)]
    struct ProvenanceCheck {
        #[serde(rename = "buildType")]
        _build_type: String,
        #[serde(rename = "builder")]
        _builder: BuilderCheck,
        #[serde(rename = "materials")]
        _materials: Vec<Value>,
    }
    let _: ProvenanceCheck =
        serde_json::from_str(content).map_err(|source| SlsaError::ProvenanceParse { source })?;
    Ok(())
}

/// Verification result with detailed information.
#[derive(Debug, Clone)]
pub struct SlsaVerificationResult {
    /// True only after cryptographic verification succeeded: a Rekor
    /// hashedrekord entry whose embedded signature over the artifact digest
    /// verifies against its embedded public key.
    pub verified: bool,
    /// Classified SLSA build level for the artifact.
    pub slsa_level: SlsaLevel,
    /// Rekor entry UUID when a transparency-log hit was found.
    pub transparency_log_entry: Option<String>,
    /// Builder identity claimed by matched provenance, when present.
    pub builder_id: Option<String>,
    /// Build timestamp from provenance metadata, when present.
    pub build_timestamp: Option<String>,
    /// Human-readable reason the artifact is not verified.
    pub error: Option<String>,
}

/// SLSA verification engine using Sigstore
#[derive(Debug, Clone)]
pub struct SlsaVerifier {
    client: reqwest::Client,
    rekor_url: String,
}

impl Default for SlsaVerifier {
    fn default() -> Self {
        Self::new()
    }
}

/// Evidence available to [`classify_slsa_evidence`]. None of these are a
/// completed in-toto/SLSA verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlsaEvidence {
    None,
    /// Local JSON parsed as provenance, with no signature check.
    UnsignedLocalJson,
    /// Rekor returned an index hit for the artifact hash.
    RekorIndexHit,
}

/// Map raw evidence to a result. A Rekor UUID or unsigned JSON file is not
/// SLSA L1/L2 and must not be reported as verified.
#[must_use]
fn classify_slsa_evidence(evidence: SlsaEvidence) -> SlsaVerificationResult {
    match evidence {
        SlsaEvidence::None => slsa_unverified("No verified SLSA provenance"),
        SlsaEvidence::UnsignedLocalJson => {
            slsa_unverified("Local provenance JSON is not a verified attestation")
        }
        SlsaEvidence::RekorIndexHit => {
            slsa_unverified("Rekor log index hit is not in-toto/SLSA verification")
        }
    }
}

fn slsa_unverified(error: &str) -> SlsaVerificationResult {
    SlsaVerificationResult {
        verified: false,
        slsa_level: SlsaLevel::None,
        transparency_log_entry: None,
        builder_id: None,
        build_timestamp: None,
        error: Some(error.to_string()),
    }
}

fn verified_rekor_entry_result(uuid: String, signer: String) -> SlsaVerificationResult {
    SlsaVerificationResult {
        verified: true,
        // A hashedrekord plus a valid SET proves the artifact signature and
        // signed entry data, but this path does not verify a Merkle inclusion
        // proof or build provenance.
        slsa_level: SlsaLevel::None,
        transparency_log_entry: Some(uuid),
        builder_id: Some(signer),
        build_timestamp: None,
        error: None,
    }
}

fn rekor_index_hit_result(uuid: String) -> SlsaVerificationResult {
    let mut result = classify_slsa_evidence(SlsaEvidence::RekorIndexHit);
    result.transparency_log_entry = Some(uuid);
    result
}

fn rekor_http_must_succeed(status: reqwest::StatusCode) -> Result<(), RekorError> {
    if status.is_success() {
        Ok(())
    } else {
        Err(RekorError::HttpFailed {
            status: status.as_u16(),
        })
    }
}

fn required_u64(value: &Value, uuid: &str, field: &'static str) -> Result<u64, RekorError> {
    match value.get(field) {
        None => Err(RekorError::EntryMissingField {
            uuid: uuid.to_string(),
            field,
        }),
        Some(v) => v.as_u64().ok_or_else(|| RekorError::EntryInvalidField {
            uuid: uuid.to_string(),
            field,
        }),
    }
}

/// Decode and verify a Rekor SignedEntryTimestamp (SET) against `key`.
///
/// The entry's `integrated_time` feeds the Fulcio certificate-validity
/// decision, so it must be authenticated by the log itself, not by the TLS
/// channel alone.
fn verify_rekor_set(
    uuid: &str,
    log_id_hex: &str,
    log_index: u64,
    integrated_time: u64,
    body: &str,
    set_b64: &str,
    key: &p256::ecdsa::VerifyingKey,
) -> Result<(), RekorError> {
    use base64::Engine as _;

    let set_bytes = base64::engine::general_purpose::STANDARD
        .decode(set_b64.trim())
        .map_err(|_| RekorError::EntrySetMalformed {
            uuid: uuid.to_string(),
        })?;
    // Reconstructing the signed bytes interpolates `log_id_hex` and `body` raw
    // into the JSON template, so a value containing `"` or `\` would splice
    // attacker-chosen JSON into the payload the SET is checked against. The
    // canonicalizer refuses such values; treat that as a malformed entry
    // rather than verifying over reconstructed bytes.
    let canonical = canonical_set_payload(log_id_hex, log_index, integrated_time, body)
        .ok_or_else(|| RekorError::EntrySetMalformed {
            uuid: uuid.to_string(),
        })?;
    if !verify_set_signature(canonical.as_bytes(), &set_bytes, key) {
        return Err(RekorError::EntrySetVerificationFailed {
            uuid: uuid.to_string(),
        });
    }
    Ok(())
}

/// Verify an entry's SignedEntryTimestamp (SET) against `key` before its
/// contents (`body`, `integratedTime`) may be trusted.
fn parse_rekor_entry_with_key(
    requested_uuid: &str,
    mut entry_map: HashMap<String, Value>,
    key: &p256::ecdsa::VerifyingKey,
) -> Result<RekorEntry, RekorError> {
    if entry_map.is_empty() {
        return Err(RekorError::EmptyEntryMap);
    }
    let value = entry_map
        .remove(requested_uuid)
        .ok_or_else(|| RekorError::EntryNotFound {
            uuid: requested_uuid.to_string(),
        })?;
    let log_index = required_u64(&value, requested_uuid, "logIndex")?;
    let integrated_time = required_u64(&value, requested_uuid, "integratedTime")?;
    let body = value
        .get("body")
        .and_then(Value::as_str)
        .ok_or_else(|| RekorError::EntryMissingField {
            uuid: requested_uuid.to_string(),
            field: "body",
        })?
        .to_string();
    let log_id = value
        .get("logID")
        .and_then(Value::as_str)
        .ok_or_else(|| RekorError::EntryMissingField {
            uuid: requested_uuid.to_string(),
            field: "logID",
        })?
        .to_string();
    let set_b64 = value
        .pointer("/verification/signedEntryTimestamp")
        .and_then(Value::as_str)
        .ok_or_else(|| RekorError::EntryMissingField {
            uuid: requested_uuid.to_string(),
            field: "verification.signedEntryTimestamp",
        })?;

    verify_rekor_set(
        requested_uuid,
        &log_id,
        log_index,
        integrated_time,
        &body,
        set_b64,
        key,
    )?;

    if let Some(proof) = value
        .pointer("/verification/inclusionProof")
        .filter(|v| !v.is_null())
    {
        verify_rekor_json_inclusion_proof(requested_uuid, &body, log_index, proof, key)?;
    }

    Ok(RekorEntry {
        uuid: requested_uuid.to_string(),
        log_index,
        integrated_time,
        body,
    })
}

/// RFC 6962 §2.1 leaf hash: `SHA-256(0x00 || leaf_bytes)`.
fn merkle_leaf_hash(leaf_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(leaf_bytes);
    hasher.finalize().into()
}

/// RFC 6962 §2.1 interior node hash: `SHA-256(0x01 || left || right)`.
fn merkle_interior_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Verify an RFC 6962 Merkle tree inclusion proof over a base64-encoded Rekor
/// entry body (`0x00` leaf domain separation, `0x01` interior domain separation).
fn verify_merkle_inclusion_proof_for(
    uuid: &str,
    leaf_body_b64: &str,
    log_index: u64,
    tree_size: u64,
    hashes: &[String],
    expected_root_hex: &str,
) -> Result<(), RekorError> {
    use base64::Engine as _;

    let invalid = |reason: &str| RekorError::InclusionProofInvalid {
        uuid: uuid.to_string(),
        reason: reason.to_string(),
    };
    if tree_size == 0 || log_index >= tree_size {
        return Err(invalid(
            "log_index must be strictly less than non-zero tree_size",
        ));
    }
    let expected_root = <[u8; 32] as hex::FromHex>::from_hex(expected_root_hex)
        .map_err(|_| invalid("expected root hash is not a 64-character hex SHA-256 digest"))?;
    let leaf_bytes = base64::engine::general_purpose::STANDARD
        .decode(leaf_body_b64.trim())
        .map_err(|_| invalid("leaf body is not valid base64"))?;

    let mut hash = merkle_leaf_hash(&leaf_bytes);
    let mut index = log_index;
    let mut last = tree_size - 1;
    let mut sibling_iter = hashes.iter();

    while last > 0 {
        let sibling_hex = sibling_iter
            .next()
            .ok_or_else(|| invalid("missing sibling hash in inclusion proof"))?;
        let sibling = <[u8; 32] as hex::FromHex>::from_hex(sibling_hex)
            .map_err(|_| invalid("sibling hash is not a 64-character hex SHA-256 digest"))?;
        if (index & 1) == 1 || index == last {
            hash = merkle_interior_hash(&sibling, &hash);
            while (index & 1) == 0 && index != 0 {
                index >>= 1;
                last >>= 1;
            }
        } else {
            hash = merkle_interior_hash(&hash, &sibling);
        }
        index >>= 1;
        last >>= 1;
    }

    if sibling_iter.next().is_some() {
        return Err(invalid("inclusion proof contains extra unused hashes"));
    }
    if hash != expected_root {
        return Err(invalid(
            "computed Merkle root does not match expected rootHash",
        ));
    }
    Ok(())
}

/// Compute the 4-byte C2SP/Rekor key hint (`SHA-256(SPKI DER)[..4]`).
fn rekor_checkpoint_key_hint(rekor_key: &p256::ecdsa::VerifyingKey) -> Option<[u8; 4]> {
    use p256::pkcs8::EncodePublicKey as _;
    let spki = rekor_key.to_public_key_der().ok()?;
    let digest = Sha256::digest(spki.as_bytes());
    Some([digest[0], digest[1], digest[2], digest[3]])
}

/// Verify a C2SP signed-note checkpoint: tree size and root hash must match
/// the inclusion proof AND at least one C2SP signature line (`— <name> <b64>`)
/// must cryptographically verify over the note body against `rekor_key`.
fn verify_checkpoint_matches_root(
    checkpoint: &str,
    expected_tree_size: u64,
    expected_root_hex: &str,
    rekor_key: &p256::ecdsa::VerifyingKey,
    uuid: &str,
) -> Result<(), RekorError> {
    use base64::Engine as _;

    let invalid = |reason: &str| RekorError::InclusionProofInvalid {
        uuid: uuid.to_string(),
        reason: reason.to_string(),
    };
    let (note_body, sig_section) = checkpoint
        .split_once("\n\n")
        .ok_or_else(|| invalid("checkpoint missing C2SP signature separator"))?;
    let mut lines = note_body.lines();
    let origin = lines.next().unwrap_or_default();
    if origin.trim().is_empty() {
        return Err(invalid("checkpoint missing origin line"));
    }
    let size_line = lines
        .next()
        .ok_or_else(|| invalid("checkpoint missing tree size line"))?;
    let checkpoint_size: u64 = size_line
        .trim()
        .parse()
        .map_err(|_| invalid("checkpoint tree size is not a u64"))?;
    if checkpoint_size != expected_tree_size {
        return Err(invalid(
            "checkpoint tree size does not match inclusionProof.treeSize",
        ));
    }
    let root_b64 = lines
        .next()
        .ok_or_else(|| invalid("checkpoint missing root hash line"))?;
    let root_bytes = base64::engine::general_purpose::STANDARD
        .decode(root_b64.trim())
        .map_err(|_| invalid("checkpoint root hash is not valid base64"))?;
    let expected_root = <[u8; 32] as hex::FromHex>::from_hex(expected_root_hex)
        .map_err(|_| invalid("expected root hash is not a 64-character hex SHA-256 digest"))?;
    if root_bytes.as_slice() != expected_root.as_slice() {
        return Err(invalid(
            "checkpoint root hash does not match inclusionProof.rootHash",
        ));
    }

    let expected_hint =
        rekor_checkpoint_key_hint(rekor_key).ok_or_else(|| invalid("invalid Rekor key SPKI"))?;
    let signed_payload = format!("{note_body}\n");
    let mut verified_sig = false;
    for raw_line in sig_section.lines().filter(|line| !line.trim().is_empty()) {
        let Some(rest) = raw_line.strip_prefix("\u{2014} ") else {
            continue;
        };
        let Some((name, sig_b64)) = rest.rsplit_once(' ') else {
            continue;
        };
        if name.trim().is_empty() {
            continue;
        }
        let Ok(raw_sig) = base64::engine::general_purpose::STANDARD.decode(sig_b64.trim()) else {
            continue;
        };
        if raw_sig.len() > 4
            && raw_sig[..4] == expected_hint
            && verify_set_signature(signed_payload.as_bytes(), &raw_sig[4..], rekor_key)
        {
            verified_sig = true;
            break;
        }
    }
    if !verified_sig {
        return Err(invalid(
            "checkpoint C2SP signature failed verification against pinned Rekor key",
        ));
    }
    Ok(())
}

fn parse_u64_json_or_string(value: &Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|s| s.parse::<u64>().ok()))
}

fn decode_hex_or_b64_32_to_hex(raw: &str) -> Option<String> {
    use base64::Engine as _;
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(trimmed.to_ascii_lowercase());
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .ok()?;
    (bytes.len() == 32).then(|| hex::encode(bytes))
}

fn verify_rekor_json_inclusion_proof(
    uuid: &str,
    leaf_body_b64: &str,
    entry_log_index: u64,
    proof: &Value,
    rekor_key: &p256::ecdsa::VerifyingKey,
) -> Result<(), RekorError> {
    let invalid = |reason: &str| RekorError::InclusionProofInvalid {
        uuid: uuid.to_string(),
        reason: reason.to_string(),
    };
    let proof_log_index = proof
        .get("logIndex")
        .map(|v| {
            parse_u64_json_or_string(v).ok_or_else(|| invalid("invalid inclusionProof.logIndex"))
        })
        .transpose()?
        .unwrap_or(entry_log_index);
    if proof_log_index != entry_log_index {
        return Err(invalid(
            "inclusionProof.logIndex does not match tlogEntry.logIndex",
        ));
    }
    let tree_size = proof
        .get("treeSize")
        .and_then(parse_u64_json_or_string)
        .ok_or_else(|| invalid("missing or invalid inclusionProof.treeSize"))?;
    let root_raw = proof
        .get("rootHash")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("missing inclusionProof.rootHash"))?;
    let root_hex = decode_hex_or_b64_32_to_hex(root_raw)
        .ok_or_else(|| invalid("invalid inclusionProof.rootHash encoding"))?;
    let hashes_val = proof
        .get("hashes")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("missing inclusionProof.hashes array"))?;
    let mut hashes = Vec::with_capacity(hashes_val.len());
    for item in hashes_val {
        let raw = item
            .as_str()
            .ok_or_else(|| invalid("non-string entry in inclusionProof.hashes"))?;
        let hex_hash = decode_hex_or_b64_32_to_hex(raw)
            .ok_or_else(|| invalid("invalid hash encoding in inclusionProof.hashes"))?;
        hashes.push(hex_hash);
    }

    verify_merkle_inclusion_proof_for(
        uuid,
        leaf_body_b64,
        proof_log_index,
        tree_size,
        &hashes,
        &root_hex,
    )?;

    let checkpoint = proof
        .get("checkpoint")
        .and_then(|v| {
            v.as_str()
                .or_else(|| v.get("envelope").and_then(Value::as_str))
        })
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| invalid("inclusionProof missing signed C2SP checkpoint"))?;
    verify_checkpoint_matches_root(checkpoint, tree_size, &root_hex, rekor_key, uuid)?;
    Ok(())
}

/// DSSE v1 Pre-Authentication Encoding (`DSSEv1 <len(type)> <type> <len(body)> <body>`).
fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let header = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    );
    let mut out = Vec::with_capacity(header.len() + payload.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(payload);
    out
}

/// Check whether a base64-encoded (possibly double-encoded) Rekor certificate PEM
/// decodes to the exact Fulcio leaf certificate DER bytes from the Sigstore bundle.
fn rekor_cert_matches_leaf_der(key_b64: &str, leaf_der: &[u8]) -> bool {
    let Ok(pem_bytes) = decode_rekor_b64_maybe_nested(key_b64, true) else {
        return false;
    };
    let Ok(pem) = std::str::from_utf8(&pem_bytes) else {
        return false;
    };
    let trimmed = pem.trim();
    if !trimmed.contains("BEGIN CERTIFICATE") {
        return false;
    }
    decode_pem_body(trimmed, "CERTIFICATE").is_ok_and(|der| der.as_slice() == leaf_der)
}

/// Bind a `dsse`/`intoto` Rekor `canonicalizedBody` to the bundle's verified DSSE
/// payload SHA-256, verified signature bytes, and Fulcio leaf certificate DER.
fn tlog_body_binds_dsse(
    tlog_body: &Value,
    payload_sha256: &str,
    verified_sig: &[u8],
    leaf_der: &[u8],
) -> bool {
    let kind = tlog_body
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let Some(spec) = tlog_body.get("spec") else {
        return false;
    };
    let (hash_ptr, sigs_opt) = match kind {
        "intoto" => (
            "/content/payloadHash",
            spec.pointer("/content/envelope/signatures")
                .and_then(Value::as_array),
        ),
        "dsse" => (
            "/payloadHash",
            spec.get("signatures")
                .and_then(Value::as_array)
                .or_else(|| {
                    spec.pointer("/envelope/signatures")
                        .and_then(Value::as_array)
                }),
        ),
        _ => return false,
    };
    let hash_ok = spec.pointer(hash_ptr).is_some_and(|obj| {
        obj.get("algorithm").and_then(Value::as_str) == Some("sha256")
            && obj
                .get("value")
                .and_then(Value::as_str)
                .is_some_and(|v| v.eq_ignore_ascii_case(payload_sha256))
    });
    if !hash_ok {
        return false;
    }
    let Some(sigs) = sigs_opt else {
        return false;
    };
    sigs.iter().any(|entry| {
        let sig_ok = entry
            .get("sig")
            .or_else(|| entry.get("signature"))
            .and_then(Value::as_str)
            .and_then(|raw| decode_rekor_b64_maybe_nested(raw, false).ok())
            .is_some_and(|bytes| bytes.as_slice() == verified_sig);
        let cert_ok = entry
            .get("publicKey")
            .or_else(|| entry.get("verifier"))
            .and_then(Value::as_str)
            .is_some_and(|raw| rekor_cert_matches_leaf_der(raw, leaf_der));
        sig_ok && cert_ok
    })
}

/// Bind a `hashedrekord` Rekor `canonicalizedBody` to the bundle's artifact
/// SHA-256 digest, verified signature bytes, and Fulcio leaf certificate DER.
fn tlog_body_binds_message_signature(
    tlog_body: &Value,
    artifact_hash: &str,
    verified_sig: &[u8],
    leaf_der: &[u8],
) -> bool {
    use base64::Engine as _;
    if tlog_body.get("kind").and_then(Value::as_str) != Some("hashedrekord") {
        return false;
    }
    let Some(spec) = tlog_body.get("spec") else {
        return false;
    };
    let hash_ok = spec.pointer("/data/hash/algorithm").and_then(Value::as_str) == Some("sha256")
        && spec
            .pointer("/data/hash/value")
            .and_then(Value::as_str)
            .is_some_and(|v| v.eq_ignore_ascii_case(artifact_hash));
    let sig_ok = spec
        .pointer("/signature/content")
        .and_then(Value::as_str)
        .and_then(|raw| {
            base64::engine::general_purpose::STANDARD
                .decode(raw.trim())
                .ok()
        })
        .is_some_and(|bytes| bytes.as_slice() == verified_sig);
    let cert_ok = spec
        .pointer("/signature/publicKey/content")
        .and_then(Value::as_str)
        .is_some_and(|raw| rekor_cert_matches_leaf_der(raw, leaf_der));
    hash_ok && sig_ok && cert_ok
}

/// Return true if an in-toto Statement JSON has at least one `subject` entry
/// whose `digest.sha256` matches `artifact_hash` (case-insensitive).
fn in_toto_subject_matches_sha256(statement: &Value, artifact_hash: &str) -> bool {
    statement
        .get("subject")
        .and_then(Value::as_array)
        .is_some_and(|subjects| {
            subjects.iter().any(|subject| {
                subject
                    .pointer("/digest/sha256")
                    .and_then(Value::as_str)
                    .is_some_and(|digest| digest.eq_ignore_ascii_case(artifact_hash))
            })
        })
}

/// Decode a base64 field that Rekor `intoto v0.0.2` may have base64-encoded once
/// or twice (e.g. `publicKey` PEM or `sig` bytes).
fn decode_rekor_b64_maybe_nested(raw: &str, expect_pem: bool) -> Result<Vec<u8>, SlsaError> {
    use base64::Engine as _;
    let engine = base64::engine::general_purpose::STANDARD;
    let first = engine
        .decode(raw.trim())
        .map_err(|source| SlsaError::RekorBodyDecode { source })?;
    if expect_pem {
        if let Ok(text) = std::str::from_utf8(&first)
            && !text.contains("-----BEGIN ")
            && let Ok(second) = engine.decode(text.trim())
            && std::str::from_utf8(&second).is_ok_and(|s| s.contains("-----BEGIN "))
        {
            return Ok(second);
        }
    } else if let Ok(text) = std::str::from_utf8(&first)
        && text
            .trim()
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        && let Ok(second) = engine.decode(text.trim())
        && !second.is_empty()
    {
        return Ok(second);
    }
    Ok(first)
}

/// Canonical bytes covered by the SignedEntryTimestamp.
///
/// Rekor's server signs (`pkg/api/entries.go`, `signEntry`) the RFC 8785
/// canonicalization of the JSON object `{body, integratedTime, logID,
/// logIndex}`; clients such as sigstore-go (`pkg/tlog/entry.go`,
/// `VerifySET`) reconstruct exactly these four fields, hash them with
/// SHA-256, and verify an ECDSA P-256 signature. For this fixed field set
/// (base64 body, hex log ID, integers in 0..=2^53-1) the RFC 8785 form is
/// the key-sorted, whitespace-free JSON built here. This safe-integer subset
/// avoids rounding signed fields through IEEE-754; larger integers are refused,
/// not silently rounded. This is not a general JCS implementation.
///
/// The strings are interpolated raw, so their alphabets are checked at runtime.
/// Accepted ASCII strings need no JSON escaping, and their signed bytes remain
/// unchanged. These guards refuse malformed reconstruction inputs; they do not
/// establish a bypass of the pinned-key signature check.
fn canonical_set_payload(
    log_id: &str,
    log_index: u64,
    integrated_time: u64,
    body: &str,
) -> Option<String> {
    const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
    if log_index > MAX_SAFE_INTEGER || integrated_time > MAX_SAFE_INTEGER {
        return None;
    }
    if !log_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if !body
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
    {
        return None;
    }
    Some(format!(
        "{{\"body\":\"{body}\",\"integratedTime\":{integrated_time},\"logID\":\"{log_id}\",\"logIndex\":{log_index}}}"
    ))
}

/// Verify the ECDSA P-256 (ASN.1 DER) SET signature over the SHA-256 digest
/// of the canonical entry bytes.
fn verify_set_signature(
    canonical: &[u8],
    set_signature_der: &[u8],
    key: &p256::ecdsa::VerifyingKey,
) -> bool {
    use p256::ecdsa::signature::Verifier as _;
    match p256::ecdsa::Signature::from_der(set_signature_der) {
        Ok(signature) => key.verify(canonical, &signature).is_ok(),
        Err(_) => false,
    }
}

static REKOR_VERIFYING_KEY: LazyLock<Result<p256::ecdsa::VerifyingKey, ()>> = LazyLock::new(|| {
    use p256::pkcs8::DecodePublicKey as _;
    p256::ecdsa::VerifyingKey::from_public_key_pem(REKOR_PUBLIC_KEY_PEM).map_err(|_| ())
});

static FULCIO_ROOT_DER: LazyLock<Result<Vec<u8>, ()>> =
    LazyLock::new(|| decode_pem_body(FULCIO_ROOT_PEM, "CERTIFICATE").map_err(|_| ()));

static FULCIO_INTERMEDIATE_DER: LazyLock<Result<Vec<u8>, ()>> =
    LazyLock::new(|| decode_pem_body(FULCIO_INTERMEDIATE_PEM, "CERTIFICATE").map_err(|_| ()));

static FULCIO_ROOT_CERT: LazyLock<Result<x509_parser::certificate::X509Certificate<'static>, ()>> =
    LazyLock::new(|| {
        use x509_parser::prelude::FromDer as _;
        let der = FULCIO_ROOT_DER.as_ref().ok().ok_or(())?;
        x509_parser::certificate::X509Certificate::from_der(der)
            .map(|(_, cert)| cert)
            .map_err(|_| ())
    });

static FULCIO_INTERMEDIATE_CERT: LazyLock<
    Result<x509_parser::certificate::X509Certificate<'static>, ()>,
> = LazyLock::new(|| {
    use x509_parser::prelude::FromDer as _;
    let der = FULCIO_INTERMEDIATE_DER.as_ref().ok().ok_or(())?;
    x509_parser::certificate::X509Certificate::from_der(der)
        .map(|(_, cert)| cert)
        .map_err(|_| ())
});

fn resolve_pinned_fulcio_cert<'a>(
    cert: &'a Result<x509_parser::certificate::X509Certificate<'static>, ()>,
) -> Result<&'a x509_parser::certificate::X509Certificate<'static>, SlsaError> {
    cert.as_ref()
        .map_err(|()| SlsaError::FulcioTrustRootMalformed)
}

/// Return the cached pinned Fulcio `(root, intermediate)` trust anchors.
fn pinned_fulcio_anchors() -> Result<
    (
        &'static x509_parser::certificate::X509Certificate<'static>,
        &'static x509_parser::certificate::X509Certificate<'static>,
    ),
    SlsaError,
> {
    Ok((
        resolve_pinned_fulcio_cert(&FULCIO_ROOT_CERT)?,
        resolve_pinned_fulcio_cert(&FULCIO_INTERMEDIATE_CERT)?,
    ))
}

/// Return the cached pinned Rekor log public key (ECDSA P-256, SPKI PEM).
fn rekor_verifying_key() -> Result<&'static p256::ecdsa::VerifyingKey, RekorError> {
    REKOR_VERIFYING_KEY
        .as_ref()
        .map_err(|()| RekorError::RekorPublicKeyMalformed)
}

fn is_valid_sha256_hex(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

fn decode_sha256_digest(hash_hex: &str) -> Option<[u8; 32]> {
    <[u8; 32] as hex::FromHex>::from_hex(hash_hex).ok()
}

fn is_valid_rekor_uuid(uuid: &str) -> bool {
    !uuid.is_empty()
        && uuid.len() <= 128
        && uuid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

// ---------------------------------------------------------------------------
// Sigstore Fulcio trust roots.
//
// Source: https://raw.githubusercontent.com/sigstore/root-signing/main/targets/
// (the sigstore TUF repository's targets directory; see
// https://github.com/sigstore/root-signing). Metadata cross-checked:
//   root:        subject/issuer "O=sigstore.dev, CN=sigstore",
//                valid 2021-10-07 .. 2031-10-05, ECDSA P-384
//   intermediate: subject "O=sigstore.dev, CN=sigstore-intermediate",
//                issued by the root, valid 2022-04-13 .. 2031-10-05
// Rotate deliberately when Sigstore publishes new roots via TUF.
// ---------------------------------------------------------------------------

/// Rekor transparency log public key (ECDSA P-256, SPKI PEM).
///
/// Pinned in-binary from the Sigstore TUF root-signing repository target
/// https://raw.githubusercontent.com/sigstore/root-signing/main/targets/rekor.pub
/// (see https://github.com/sigstore/root-signing; the same key is served live
/// by Rekor at https://rekor.sigstore.dev/api/v1/log/publicKey). Used to
/// verify each entry's SignedEntryTimestamp (SET) so Rekor entry contents
/// never rest on the TLS channel alone. Note: entries integrated under an
/// older, rotated log key will fail SET verification and be refused.
const REKOR_PUBLIC_KEY_PEM: &str = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr
kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==
-----END PUBLIC KEY-----";

const FULCIO_ROOT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIB9zCCAXygAwIBAgIUALZNAPFdxHPwjeDloDwyYChAO/4wCgYIKoZIzj0EAwMw
KjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9yZTAeFw0y
MTEwMDcxMzU2NTlaFw0zMTEwMDUxMzU2NThaMCoxFTATBgNVBAoTDHNpZ3N0b3Jl
LmRldjERMA8GA1UEAxMIc2lnc3RvcmUwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAT7
XeFT4rb3PQGwS4IajtLk3/OlnpgangaBclYpsYBr5i+4ynB07ceb3LP0OIOZdxex
X69c5iVuyJRQ+Hz05yi+UF3uBWAlHpiS5sh0+H2GHE7SXrk1EC5m1Tr19L9gg92j
YzBhMA4GA1UdDwEB/wQEAwIBBjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBRY
wB5fkUWlZql6zJChkyLQKsXF+jAfBgNVHSMEGDAWgBRYwB5fkUWlZql6zJChkyLQ
KsXF+jAKBggqhkjOPQQDAwNpADBmAjEAj1nHeXZp+13NWBNa+EDsDP8G1WWg1tCM
WP/WHPqpaVo0jhsweNFZgSs0eE7wYI4qAjEA2WB9ot98sIkoF3vZYdd3/VtWB5b9
TNMea7Ix/stJ5TfcLLeABLE4BNJOsQ4vnBHJ
-----END CERTIFICATE-----";

const FULCIO_INTERMEDIATE_PEM: &str = "-----BEGIN CERTIFICATE-----
MIICGjCCAaGgAwIBAgIUALnViVfnU0brJasmRkHrn/UnfaQwCgYIKoZIzj0EAwMw
KjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9yZTAeFw0y
MjA0MTMyMDA2MTVaFw0zMTEwMDUxMzU2NThaMDcxFTATBgNVBAoTDHNpZ3N0b3Jl
LmRldjEeMBwGA1UEAxMVc2lnc3RvcmUtaW50ZXJtZWRpYXRlMHYwEAYHKoZIzj0C
AQYFK4EEACIDYgAE8RVS/ysH+NOvuDZyPIZtilgUF9NlarYpAd9HP1vBBH1U5CV7
7LSS7s0ZiH4nE7Hv7ptS6LvvR/STk798LVgMzLlJ4HeIfF3tHSaexLcYpSASr1kS
0N/RgBJz/9jWCiXno3sweTAOBgNVHQ8BAf8EBAMCAQYwEwYDVR0lBAwwCgYIKwYB
BQUHAwMwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQU39Ppz1YkEZb5qNjp
KFWixi4YZD8wHwYDVR0jBBgwFoAUWMAeX5FFpWapesyQoZMi0CrFxfowCgYIKoZI
zj0EAwMDZwAwZAIwPCsQK4DYiZYDPIaDi5HFKnfxXx6ASSVmERfsynYBiX2X6SJR
nZU84/9DZdnFvvxmAjBOt6QpBlc4J/0DxvkTCqpclvziL6BCCPnjdlIB3Pu3BxsP
mygUY7Ii2zbdCdliiow=
-----END CERTIFICATE-----";

/// Verify an X.509 certificate signature using the issuer's SPKI public key.
/// Supports the algorithms Sigstore/Fulcio actually issues:
/// RSA PKCS#1 v1.5 SHA-256, ECDSA P-256/SHA-256, ECDSA P-384/SHA-384.
fn verify_x509_signature(
    issuer_spki_der: &[u8],
    tbs: &[u8],
    signature_bits: &[u8],
    algorithm_oid: &str,
) -> bool {
    match algorithm_oid {
        "1.2.840.113549.1.1.11" => {
            use rsa::pkcs8::DecodePublicKey as _;
            use rsa::signature::Verifier as _;
            let Ok(key) = rsa::PublicKey::from_public_key_der(issuer_spki_der) else {
                return false;
            };
            let verifying = rsa::pkcs1v15::VerifyingKey::<rsa::sha2::Sha256>::new(key);
            let Ok(sig) = rsa::pkcs1v15::Signature::try_from(signature_bits) else {
                return false;
            };
            verifying.verify(tbs, &sig).is_ok()
        }
        "1.2.840.10045.4.3.2" => {
            use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
            use p256::pkcs8::DecodePublicKey as _;
            let Ok(key) = p256::PublicKey::from_public_key_der(issuer_spki_der) else {
                return false;
            };
            let verifying = p256::ecdsa::VerifyingKey::from(key);
            let Ok(sig) = p256::ecdsa::Signature::from_der(signature_bits) else {
                return false;
            };
            verifying
                .verify_prehash(&sha2::Sha256::digest(tbs), &sig)
                .is_ok()
        }
        "1.2.840.10045.4.3.3" => {
            use p384::ecdsa::signature::hazmat::PrehashVerifier as _;
            use p384::pkcs8::DecodePublicKey as _;
            let Ok(key) = p384::PublicKey::from_public_key_der(issuer_spki_der) else {
                return false;
            };
            let verifying = p384::ecdsa::VerifyingKey::from(key);
            let Ok(sig) = p384::ecdsa::Signature::from_der(signature_bits) else {
                return false;
            };
            verifying
                .verify_prehash(&sha2::Sha384::digest(tbs), &sig)
                .is_ok()
        }
        _ => false,
    }
}

/// Decode a single strictly framed RFC 7468 PEM block (`-----BEGIN {label}-----`
/// followed by non-empty base64 body lines and `-----END {label}-----`).
/// Rejects missing, reversed, duplicate, or nested boundaries and any non-blank
/// text outside the single PEM block (RFC 7468 §2 / CWE-295).
fn decode_pem_body(pem: &str, label: &str) -> Result<Vec<u8>, SlsaError> {
    use base64::Engine as _;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");

    let mut lines = pem.lines().map(str::trim).filter(|line| !line.is_empty());

    if lines.next() != Some(begin.as_str()) {
        return Err(SlsaError::SignatureMalformed);
    }

    let mut body = String::new();
    let mut found_end = false;
    for line in lines.by_ref() {
        if line == end {
            found_end = true;
            break;
        }
        if line.starts_with("-----BEGIN ") || line.starts_with("-----END ") {
            return Err(SlsaError::SignatureMalformed);
        }
        body.push_str(line);
    }

    if !found_end || body.is_empty() || lines.next().is_some() {
        return Err(SlsaError::SignatureMalformed);
    }

    base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|source| SlsaError::RekorBodyDecode { source })
}

/// Check the extension policy for the existing direct-root or one-intermediate
/// topology. `ca_below` is None for a leaf, Some(0) for an intermediate/direct
/// root, or Some(1) for a root above an intermediate. Absent KeyUsage retains
/// existing behavior; present KeyUsage must permit the certificate's role.
///
/// Critical support is deliberately narrow: BC/KU for issuers, plus codeSigning
/// EKU and identity SAN for leaves. Parser recognition alone is not support.
/// This does not implement general RFC 5280 path construction, revocation,
/// name constraints, policy processing, or self-issued rollover exceptions.
fn fulcio_extensions_permit_role(
    certificate: &x509_parser::certificate::X509Certificate<'_>,
    ca_below: Option<u32>,
) -> bool {
    use x509_parser::extensions::ParsedExtension;

    let mut seen = std::collections::HashSet::new();
    for extension in certificate.extensions() {
        if !seen.insert(&extension.oid) {
            return false;
        }
        let supported = match extension.parsed_extension() {
            ParsedExtension::BasicConstraints(constraints) => {
                if let Some(count) = ca_below {
                    if !constraints.ca
                        || constraints
                            .path_len_constraint
                            .is_some_and(|limit| count > limit)
                    {
                        return false;
                    }
                } else if constraints.ca || constraints.path_len_constraint.is_some() {
                    return false;
                }
                true
            }
            ParsedExtension::KeyUsage(usage) => {
                let permitted = if ca_below.is_some() {
                    usage.key_cert_sign()
                } else {
                    usage.digital_signature()
                };
                if !permitted {
                    return false;
                }
                true
            }
            ParsedExtension::ExtendedKeyUsage(usage) if ca_below.is_none() => {
                if !usage.code_signing {
                    return false;
                }
                true
            }
            ParsedExtension::SubjectAlternativeName(_) if ca_below.is_none() => true,
            ParsedExtension::ParseError { .. } | ParsedExtension::Unparsed => return false,
            _ => false,
        };
        if extension.critical && !supported {
            return false;
        }
    }
    true
}

/// Bind a Fulcio leaf certificate to a signer identity by validating its
/// chain against the embedded Sigstore trust roots.
///
/// Returns `Some((identity, issuer, spki_der))` when: the leaf chains to an
/// embedded root (directly or through the embedded intermediate), every link's
/// signature verifies, every validity window covers `integrated_time`, and the
/// leaf carries an RFC822/URI Subject Alternative Name identifying the signer.
/// The selected chain must also pass the narrow role/critical-extension policy
/// in `fulcio_extensions_permit_role`; this is not full PKI validation.
fn verify_fulcio_chain_certs(
    leaf_der: &[u8],
    integrated_time: u64,
    roots: &[&x509_parser::certificate::X509Certificate<'_>],
    intermediate: Option<&x509_parser::certificate::X509Certificate<'_>>,
) -> Option<(String, Option<String>, Vec<u8>)> {
    use x509_parser::prelude::*;

    let (_, leaf) = X509Certificate::from_der(leaf_der).ok()?;
    if !fulcio_extensions_permit_role(&leaf, None) {
        return None;
    }

    fn certificate_valid_at(certificate: &X509Certificate<'_>, at: i64) -> bool {
        let validity = certificate.validity();
        at >= validity.not_before.timestamp() && at <= validity.not_after.timestamp()
    }

    fn certificate_is_ca(certificate: &X509Certificate<'_>) -> bool {
        certificate.extensions().iter().any(|extension| {
            matches!(
                extension.parsed_extension(),
                ParsedExtension::BasicConstraints(constraints) if constraints.ca
            )
        })
    }

    let at = i64::try_from(integrated_time).unwrap_or(i64::MAX);
    let issued_directly_by_root = roots.iter().any(|root| {
        leaf.issuer() == root.subject()
            && certificate_valid_at(root, at)
            && certificate_is_ca(root)
            && fulcio_extensions_permit_role(root, Some(0))
            && verify_x509_signature(
                root.public_key().raw,
                leaf.tbs_certificate.as_ref(),
                leaf.signature_value.data.as_ref(),
                &leaf.signature_algorithm.algorithm.to_string(),
            )
    });

    if issued_directly_by_root {
        // At least one currently valid trust root verified the leaf. Other
        // roots with the same subject do not invalidate that successful chain.
    } else if let Some(intermediate) = intermediate {
        if leaf.issuer() != intermediate.subject()
            || !certificate_valid_at(intermediate, at)
            || !certificate_is_ca(intermediate)
            || !fulcio_extensions_permit_role(intermediate, Some(0))
        {
            return None;
        }
        if !verify_x509_signature(
            intermediate.public_key().raw,
            leaf.tbs_certificate.as_ref(),
            leaf.signature_value.data.as_ref(),
            &leaf.signature_algorithm.algorithm.to_string(),
        ) {
            return None;
        }
        let chained_to_a_root = roots.iter().any(|root| {
            intermediate.issuer() == root.subject()
                && certificate_valid_at(root, at)
                && certificate_is_ca(root)
                && fulcio_extensions_permit_role(root, Some(1))
                && verify_x509_signature(
                    root.public_key().raw,
                    intermediate.tbs_certificate.as_ref(),
                    intermediate.signature_value.data.as_ref(),
                    &intermediate.signature_algorithm.algorithm.to_string(),
                )
        });
        if !chained_to_a_root {
            return None;
        }
    } else {
        return None;
    }

    // Every certificate in the selected chain must cover the moment Rekor
    // recorded the entry.
    if !certificate_valid_at(&leaf, at) {
        return None;
    }
    // Fulcio profile requires a codeSigning EKU (OID 1.3.6.1.5.5.7.3.3) on leaves;
    // non-CA BasicConstraints is already enforced by `fulcio_extensions_permit_role`.
    let has_code_signing_eku = leaf.extensions().iter().any(|ext| {
        matches!(
            ext.parsed_extension(),
            ParsedExtension::ExtendedKeyUsage(eku) if eku.code_signing
        )
    });
    if !has_code_signing_eku {
        return None;
    }

    let signer = fulcio_signer_identity(&leaf)?;
    let issuer = fulcio_oidc_issuer(&leaf).map(ToOwned::to_owned);
    Some((signer, issuer, leaf.public_key().raw.to_vec()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FulcioLeafFailure {
    ChainInvalid,
    PolicyMismatch,
}

/// Validate a Fulcio leaf certificate chain at `integrated_time`, check the
/// required OIDC identity and issuer on the same parsed `X509Certificate`,
/// and return `(signer_identity, spki_der)` without parsing the DER twice.
fn verify_fulcio_leaf_for_signer(
    leaf_der: &[u8],
    integrated_time: u64,
    roots: &[&x509_parser::certificate::X509Certificate<'_>],
    intermediate: Option<&x509_parser::certificate::X509Certificate<'_>>,
    expected: ExpectedSigner<'_>,
) -> Result<(String, Vec<u8>), FulcioLeafFailure> {
    let (signer, issuer, spki_der) =
        verify_fulcio_chain_certs(leaf_der, integrated_time, roots, intermediate)
            .ok_or(FulcioLeafFailure::ChainInvalid)?;
    if signer != expected.identity || issuer.as_deref() != Some(expected.issuer) {
        return Err(FulcioLeafFailure::PolicyMismatch);
    }
    Ok((signer, spki_der))
}

/// The OIDC identity SAN on a Fulcio leaf.
///
/// Fulcio binds keyless identities as an email (web flow) or a URI (CI
/// workload). A DNS SAN is never the OIDC identity, so it must not win over
/// a later email/URI SAN, and a first-match-return across mixed entries
/// would pick whichever name happens to be ordered first.
fn fulcio_signer_identity(leaf: &x509_parser::certificate::X509Certificate<'_>) -> Option<String> {
    use x509_parser::prelude::*;

    for ext in leaf.extensions() {
        let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() else {
            continue;
        };
        let mut first_uri = None;
        for name in &san.general_names {
            match name {
                GeneralName::RFC822Name(email) => return Some(email.to_string()),
                GeneralName::URI(uri) if first_uri.is_none() => {
                    first_uri = Some(uri.to_string());
                }
                _ => {}
            }
        }
        if let Some(uri) = first_uri {
            return Some(uri);
        }
    }
    None
}

#[derive(Clone, Copy)]
struct ExpectedSigner<'a> {
    identity: &'a str,
    issuer: &'a str,
}

fn fulcio_oidc_issuer<'a>(leaf: &x509_parser::certificate::X509Certificate<'a>) -> Option<&'a str> {
    use x509_parser::{asn1_rs::oid, der_parser::der::parse_der_utf8string};

    // The verified chain has already required unique extensions.
    let mut legacy = None;
    let mut current = None;
    for extension in leaf.extensions() {
        if extension.oid == oid!(1.3.6.1.4.1.57264.1.8) {
            let (rest, value) = parse_der_utf8string(extension.value).ok()?;
            if !rest.is_empty() {
                return None;
            }
            current = Some(value.as_str().ok()?);
        } else if extension.oid == oid!(1.3.6.1.4.1.57264.1.1) {
            legacy = Some(std::str::from_utf8(extension.value).ok()?);
        }
    }
    if let (Some(current), Some(legacy)) = (current, legacy)
        && current != legacy
    {
        return None;
    }
    current
        .or(legacy)
        .filter(|issuer| !issuer.trim().is_empty())
}

impl SlsaVerifier {
    #[must_use]
    pub fn new() -> Self {
        Self {
            client: shared_client().clone(),
            rekor_url: "https://rekor.sigstore.dev".to_string(),
        }
    }

    const REKOR_INDEX_MAX_ENTRIES: usize = 64;
    const REKOR_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

    async fn fetch_rekor_index(&self, artifact_hash: &str) -> Result<Vec<String>, SlsaError> {
        if !is_valid_sha256_hex(artifact_hash) {
            return Err(SlsaError::InvalidArtifactHash);
        }
        let url = format!("{}/api/v1/index/retrieve", self.rekor_url);

        let response = self
            .client
            .post(&url)
            .timeout(Self::REKOR_REQUEST_TIMEOUT)
            .json(&serde_json::json!({
                "hash": format!("sha256:{artifact_hash}")
            }))
            .send()
            .await
            .map_err(|source| SlsaError::RekorRequest { source })?;

        rekor_http_must_succeed(response.status())?;

        let uuids: Vec<String> = response
            .bounded_json()
            .await
            .map_err(|source| SlsaError::RekorIndexJson { source })?;
        Ok(uuids
            .into_iter()
            .take(Self::REKOR_INDEX_MAX_ENTRIES)
            .filter(|uuid| {
                if is_valid_rekor_uuid(uuid) {
                    true
                } else {
                    tracing::warn!("Skipping malformed Rekor entry UUID in index response");
                    false
                }
            })
            .collect())
    }

    /// Query Rekor transparency log for a validated 64-hex SHA-256 artifact hash,
    /// fetching up to 16 entries with bounded concurrency (Sigstore Rekor v1 / CWE-400).
    pub async fn query_rekor(&self, artifact_hash: &str) -> Result<Vec<RekorEntry>, SlsaError> {
        use futures::StreamExt as _;

        let uuids = self.fetch_rekor_index(artifact_hash).await?;
        let mut entries = Vec::new();
        let mut last_error = None;
        let mut fetches = futures::stream::iter(uuids)
            .map(|uuid| async move { self.get_rekor_entry(&uuid).await })
            .buffer_unordered(4);
        while let Some(result) = fetches.next().await {
            match result {
                Ok(entry) => entries.push(entry),
                Err(error) => {
                    tracing::debug!(%error, "Skipping unverifiable Rekor entry");
                    last_error = Some(error);
                }
            }
        }
        if entries.is_empty()
            && let Some(error) = last_error
        {
            return Err(error);
        }

        Ok(entries)
    }

    /// Get a specific Rekor entry by UUID.
    ///
    /// The entry's SignedEntryTimestamp is verified against the pinned Rekor
    /// public key (see [`parse_rekor_entry_with_key`]) before the entry's
    /// contents are returned; entries without a verifiable SET are refused.
    async fn get_rekor_entry(&self, uuid: &str) -> Result<RekorEntry, SlsaError> {
        let key = rekor_verifying_key()?;
        self.get_rekor_entry_with_key(uuid, key).await
    }

    async fn get_rekor_entry_with_key(
        &self,
        uuid: &str,
        key: &p256::ecdsa::VerifyingKey,
    ) -> Result<RekorEntry, SlsaError> {
        if !is_valid_rekor_uuid(uuid) {
            return Err(SlsaError::RekorEntryJson {
                source: anyhow::anyhow!("Rekor entry UUID contains invalid path characters"),
            });
        }
        let url = format!("{}/api/v1/log/entries/{}", self.rekor_url, uuid);

        let response = self
            .client
            .get(&url)
            .timeout(Self::REKOR_REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(|source| SlsaError::RekorEntryRequest { source })?;

        rekor_http_must_succeed(response.status())?;

        let entry_map: HashMap<String, Value> = response
            .bounded_json()
            .await
            .map_err(|source| SlsaError::RekorEntryJson { source })?;
        Ok(parse_rekor_entry_with_key(uuid, entry_map, key)?)
    }

    /// Return the required signer when a Rekor `hashedrekord` matches the
    /// artifact SHA-256 digest, chains to a trusted Fulcio root, matches the
    /// expected identity and issuer, and carries a valid artifact signature
    /// (Sigstore/Rekor / CWE-295).
    fn verify_rekor_entry(
        entry: &RekorEntry,
        artifact_hash: &str,
        fulcio_roots: &[&x509_parser::certificate::X509Certificate<'_>],
        fulcio_intermediate: Option<&x509_parser::certificate::X509Certificate<'_>>,
        expected: ExpectedSigner<'_>,
    ) -> Result<Option<String>, SlsaError> {
        use base64::Engine as _;

        let body_json = base64::engine::general_purpose::STANDARD
            .decode(entry.body.trim())
            .map_err(|source| SlsaError::RekorBodyDecode { source })?;
        let body: serde_json::Value = serde_json::from_slice(&body_json)
            .map_err(|source| SlsaError::RekorBodyJson { source })?;

        let kind = body.get("kind").and_then(serde_json::Value::as_str);
        if matches!(kind, Some("intoto" | "dsse")) {
            return Self::verify_intoto_or_dsse_rekor_entry(
                &body,
                entry.integrated_time,
                artifact_hash,
                fulcio_roots,
                fulcio_intermediate,
                expected,
            );
        }
        if kind != Some("hashedrekord") {
            return Ok(None);
        }

        let spec = body
            .get("spec")
            .ok_or(SlsaError::RekorBodyMissingField { field: "spec" })?;
        let recorded_algorithm = spec
            .pointer("/data/hash/algorithm")
            .and_then(serde_json::Value::as_str)
            .ok_or(SlsaError::RekorBodyMissingField {
                field: "spec.data.hash.algorithm",
            })?;
        if recorded_algorithm != "sha256" {
            return Ok(None);
        }
        let recorded_hash = spec
            .pointer("/data/hash/value")
            .and_then(serde_json::Value::as_str)
            .ok_or(SlsaError::RekorBodyMissingField {
                field: "spec.data.hash.value",
            })?;
        // The log must be attesting THIS artifact, byte-for-byte.
        if !recorded_hash.eq_ignore_ascii_case(artifact_hash) {
            return Ok(None);
        }

        let signature_b64 = spec
            .pointer("/signature/content")
            .and_then(serde_json::Value::as_str)
            .ok_or(SlsaError::RekorBodyMissingField {
                field: "spec.signature.content",
            })?;
        let pem_b64 = spec
            .pointer("/signature/publicKey/content")
            .and_then(serde_json::Value::as_str)
            .ok_or(SlsaError::RekorBodyMissingField {
                field: "spec.signature.publicKey.content",
            })?;

        let base64_engine = base64::engine::general_purpose::STANDARD;
        let signature = base64_engine
            .decode(signature_b64.trim())
            .map_err(|source| SlsaError::RekorBodyDecode { source })?;
        let pem_bytes = base64_engine
            .decode(pem_b64.trim())
            .map_err(|source| SlsaError::RekorBodyDecode { source })?;
        let pem = std::str::from_utf8(&pem_bytes)
            .map_err(|_| SlsaError::SignatureMalformed)?
            .trim();

        // Fulcio certificate path: bind the signature to an OIDC identity by
        // validating the leaf chain against the embedded Sigstore roots.
        if pem.contains("BEGIN CERTIFICATE") {
            let der = decode_pem_body(pem, "CERTIFICATE")?;
            let Ok((signer, spki_der)) = verify_fulcio_leaf_for_signer(
                &der,
                entry.integrated_time,
                fulcio_roots,
                fulcio_intermediate,
                expected,
            ) else {
                return Ok(None);
            };
            return Ok(decode_sha256_digest(artifact_hash)
                .is_some_and(|digest| Self::verify_digest(&spki_der, &digest, &signature))
                .then_some(signer));
        }

        // Plain public-key path: a self-consistent key+signature pair proves
        // nothing about signer identity without an out-of-band pin.
        let integrity_ok = Self::verify_digest_with_spki_from_pem(pem, &signature, artifact_hash)?;
        if integrity_ok {
            tracing::info!(
                "Rekor entry is a plain public-key self-attestation; treated as unverified (no signer identity)"
            );
        }
        Ok(None)
    }

    /// Verify a Rekor `intoto` (`v0.0.1`/`v0.0.2`) or `dsse` (`v0.0.1`) entry
    /// against `artifact_hash`, checking embedded in-toto subject SHA-256,
    /// `payloadHash` consistency, Fulcio certificate chain/identity/issuer, and
    /// DSSE PAE signature.
    fn verify_intoto_or_dsse_rekor_entry(
        body: &serde_json::Value,
        integrated_time: u64,
        artifact_hash: &str,
        fulcio_roots: &[&x509_parser::certificate::X509Certificate<'_>],
        fulcio_intermediate: Option<&x509_parser::certificate::X509Certificate<'_>>,
        expected: ExpectedSigner<'_>,
    ) -> Result<Option<String>, SlsaError> {
        use base64::Engine as _;

        let spec = body
            .get("spec")
            .ok_or(SlsaError::RekorBodyMissingField { field: "spec" })?;
        let kind = body.get("kind").and_then(Value::as_str).unwrap_or_default();

        // Extract DSSE envelope (intoto: spec.content.envelope; dsse: spec.envelope)
        let envelope = if kind == "intoto" {
            spec.pointer("/content/envelope")
        } else {
            spec.get("envelope")
        };
        let Some(envelope) = envelope else {
            return Ok(None);
        };
        let Some(payload_b64) = envelope.get("payload").and_then(Value::as_str) else {
            // Rekor intoto v0.0.2 strips inline payload; offline `--bundle` supplies it.
            return Ok(None);
        };
        let payload_type = envelope.get("payloadType").and_then(Value::as_str).ok_or(
            SlsaError::RekorBodyMissingField {
                field: "envelope.payloadType",
            },
        )?;
        let payload_bytes = base64::engine::general_purpose::STANDARD
            .decode(payload_b64.trim())
            .map_err(|source| SlsaError::RekorBodyDecode { source })?;

        // Cross-check declared payloadHash when present in spec.
        let payload_hash_ptr = if kind == "intoto" {
            "/content/payloadHash"
        } else {
            "/payloadHash"
        };
        if let Some(payload_hash_obj) = spec.pointer(payload_hash_ptr) {
            let alg = payload_hash_obj
                .get("algorithm")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let val = payload_hash_obj
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if alg != "sha256"
                || !hex::encode(Sha256::digest(&payload_bytes)).eq_ignore_ascii_case(val)
            {
                return Ok(None);
            }
        }

        let statement: Value = serde_json::from_slice(&payload_bytes)
            .map_err(|source| SlsaError::RekorBodyJson { source })?;
        if !in_toto_subject_matches_sha256(&statement, artifact_hash) {
            return Ok(None);
        }

        let pae = dsse_pae(payload_type, &payload_bytes);

        // Gather (sig_b64, cert_pem_b64) pairs from intoto or dsse layout.
        let sig_entries = if kind == "intoto" {
            envelope.get("signatures").and_then(Value::as_array)
        } else {
            spec.get("signatures")
                .and_then(Value::as_array)
                .or_else(|| envelope.get("signatures").and_then(Value::as_array))
        };
        let Some(sig_entries) = sig_entries else {
            return Ok(None);
        };

        for sig_obj in sig_entries {
            let Some(sig_b64) = sig_obj
                .get("sig")
                .or_else(|| sig_obj.get("signature"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            let Some(key_b64) = sig_obj
                .get("publicKey")
                .or_else(|| sig_obj.get("verifier"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            let sig_bytes = decode_rekor_b64_maybe_nested(sig_b64, false)?;
            let pem_bytes = decode_rekor_b64_maybe_nested(key_b64, true)?;
            let pem = std::str::from_utf8(&pem_bytes)
                .map_err(|_| SlsaError::SignatureMalformed)?
                .trim();
            if !pem.contains("BEGIN CERTIFICATE") {
                continue;
            }
            let der = decode_pem_body(pem, "CERTIFICATE")?;
            let Ok((signer, spki_der)) = verify_fulcio_leaf_for_signer(
                &der,
                integrated_time,
                fulcio_roots,
                fulcio_intermediate,
                expected,
            ) else {
                continue;
            };
            if Self::verify_message(&spki_der, &pae, &sig_bytes) {
                return Ok(Some(signer));
            }
        }
        Ok(None)
    }

    /// Verify `signature` over the precomputed SHA-256 digest using a
    /// PEM-encoded SPKI PUBLIC KEY.
    fn verify_digest_with_spki_from_pem(
        pem: &str,
        signature: &[u8],
        artifact_hash: &str,
    ) -> Result<bool, SlsaError> {
        let der = decode_pem_body(pem, "PUBLIC KEY")?;
        Ok(decode_sha256_digest(artifact_hash)
            .is_some_and(|digest| Self::verify_digest(&der, &digest, signature)))
    }

    /// Verify `signature` over raw `message` bytes (e.g. DSSE PAE) using the
    /// hash algorithm matching the SPKI key type: SHA-256 for RSA PKCS#1 v1.5
    /// and ECDSA P-256, and SHA-384 for ECDSA P-384.
    fn verify_message(issuer_spki_der: &[u8], message: &[u8], signature: &[u8]) -> bool {
        {
            use p384::ecdsa::signature::hazmat::PrehashVerifier as _;
            use p384::pkcs8::DecodePublicKey as _;
            if let Ok(key) = p384::PublicKey::from_public_key_der(issuer_spki_der) {
                let verifying = p384::ecdsa::VerifyingKey::from(key);
                let Ok(sig) = p384::ecdsa::Signature::from_der(signature) else {
                    return false;
                };
                return verifying
                    .verify_prehash(&sha2::Sha384::digest(message), &sig)
                    .is_ok();
            }
        }
        let digest: [u8; 32] = Sha256::digest(message).into();
        Self::verify_digest(issuer_spki_der, &digest, signature)
    }

    /// Verify `signature` over a precomputed 32-byte SHA-256 `digest` with an
    /// SPKI-DER public key via `PrehashVerifier` for RSA PKCS#1 v1.5, ECDSA
    /// P-256, and ECDSA P-384 (Sigstore Rekor v1 / CWE-400: O(1) memory).
    fn verify_digest(issuer_spki_der: &[u8], digest: &[u8; 32], signature: &[u8]) -> bool {
        {
            use rsa::pkcs8::DecodePublicKey as _;
            if let Ok(key) = rsa::PublicKey::from_public_key_der(issuer_spki_der) {
                use rsa::signature::hazmat::PrehashVerifier as _;
                let verifying = rsa::pkcs1v15::VerifyingKey::<rsa::sha2::Sha256>::new(key);
                let Ok(sig) = rsa::pkcs1v15::Signature::try_from(signature) else {
                    return false;
                };
                return verifying.verify_prehash(digest, &sig).is_ok();
            }
        }

        {
            use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
            use p256::pkcs8::DecodePublicKey as _;
            if let Ok(key) = p256::PublicKey::from_public_key_der(issuer_spki_der) {
                let verifying = p256::ecdsa::VerifyingKey::from(key);
                let Ok(sig) = p256::ecdsa::Signature::from_der(signature) else {
                    return false;
                };
                return verifying.verify_prehash(digest, &sig).is_ok();
            }
        }

        {
            use p384::ecdsa::signature::hazmat::PrehashVerifier as _;
            use p384::pkcs8::DecodePublicKey as _;
            if let Ok(key) = p384::PublicKey::from_public_key_der(issuer_spki_der) {
                let verifying = p384::ecdsa::VerifyingKey::from(key);
                let Ok(sig) = p384::ecdsa::Signature::from_der(signature) else {
                    return false;
                };
                return verifying.verify_prehash(digest, &sig).is_ok();
            }
        }

        false
    }

    async fn read_bounded(path: &Path, max_bytes: u64, label: &str) -> Result<Vec<u8>, SlsaError> {
        use tokio::io::AsyncReadExt as _;

        let read_error = |source| SlsaError::Read {
            path: path.display().to_string(),
            source,
        };
        let mut options = tokio::fs::OpenOptions::new();
        options.read(true);
        // Refuse symlinks and avoid blocking on FIFOs before metadata inspection (CWE-59 / CWE-400).
        #[cfg(unix)]
        options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
        let file = options.open(path).await.map_err(read_error)?;
        let metadata = file.metadata().await.map_err(read_error)?;
        if !metadata.is_file() {
            return Err(read_error(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{label} must be a regular file"),
            )));
        }
        let size = metadata.len();
        let too_large = || {
            read_error(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{label} exceeds {max_bytes}-byte SLSA verification limit"),
            ))
        };
        if size > max_bytes {
            return Err(too_large());
        }
        // File length can change after the metadata check.
        let capacity = usize::try_from(size.saturating_add(1)).unwrap_or_default();
        let mut bytes = Vec::with_capacity(capacity);
        file.take(max_bytes.saturating_add(1))
            .read_to_end(&mut bytes)
            .await
            .map_err(read_error)?;
        if bytes.len() as u64 > max_bytes {
            return Err(too_large());
        }
        Ok(bytes)
    }

    fn unwrap_hash_join(
        path: &Path,
        joined: Result<Result<String, SlsaError>, tokio::task::JoinError>,
    ) -> Result<String, SlsaError> {
        joined.map_err(|err| SlsaError::Read {
            path: path.display().to_string(),
            source: io::Error::other(err),
        })?
    }

    /// Stream-hash a regular file in O(1) memory (64 KiB buffer) without
    /// following symlinks or blocking on FIFOs (CWE-59 / CWE-400).
    async fn calculate_hash_async(path: &Path) -> Result<String, SlsaError> {
        let path_buf = path.to_path_buf();
        let joined = tokio::task::spawn_blocking(move || Self::calculate_hash(path_buf)).await;
        Self::unwrap_hash_join(path, joined)
    }

    async fn read_bounded_string(
        path: &Path,
        max_bytes: u64,
        label: &str,
    ) -> Result<String, SlsaError> {
        let raw = Self::read_bounded(path, max_bytes, label).await?;
        String::from_utf8(raw).map_err(|err| SlsaError::Read {
            path: path.display().to_string(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, err),
        })
    }

    /// Local provenance files contribute descriptive evidence. Callers use
    /// `SlsaVerificationResult::verified` to require a trusted signature.
    pub async fn verify_provenance(
        &self,
        blob_path: impl AsRef<Path>,
        provenance_path: Option<impl AsRef<Path>>,
        required_identity: &str,
        required_issuer: &str,
    ) -> Result<SlsaVerificationResult, SlsaError> {
        let blob_path = blob_path.as_ref().to_path_buf();
        let provenance_path = provenance_path.map(|path| path.as_ref().to_path_buf());
        if required_identity.trim().is_empty() {
            return Err(SlsaError::IdentityRequired);
        }
        if required_issuer.trim().is_empty() {
            return Err(SlsaError::IssuerRequired);
        }
        let expected = ExpectedSigner {
            identity: required_identity,
            issuer: required_issuer,
        };
        let rekor_key = rekor_verifying_key()?;
        let (fulcio_root, fulcio_intermediate) = pinned_fulcio_anchors()?;
        let fulcio_roots = [fulcio_root];
        self.verify_provenance_with_anchors(
            &blob_path,
            provenance_path.as_deref(),
            expected,
            rekor_key,
            &fulcio_roots,
            Some(fulcio_intermediate),
        )
        .await
    }

    async fn verify_provenance_with_anchors(
        &self,
        blob_path: &Path,
        provenance_path: Option<&Path>,
        expected: ExpectedSigner<'_>,
        rekor_key: &p256::ecdsa::VerifyingKey,
        fulcio_roots: &[&x509_parser::certificate::X509Certificate<'_>],
        fulcio_intermediate: Option<&x509_parser::certificate::X509Certificate<'_>>,
    ) -> Result<SlsaVerificationResult, SlsaError> {
        const MAX_SLSA_PROVENANCE_BYTES: u64 = 16 * 1024 * 1024;
        // Single-pass streaming SHA-256: signature verification uses PrehashVerifier
        // directly over the 32-byte digest without buffering the artifact (CWE-400).
        let artifact_hash = Self::calculate_hash_async(blob_path).await?;

        let uuids = self.fetch_rekor_index(&artifact_hash).await?;
        // Fetch Rekor entries with bounded concurrency (4) and stop early on the
        // first cryptographically verified entry (Sigstore Rekor v1 / CWE-400).
        let mut first_entry: Option<RekorEntry> = None;
        let mut last_error: Option<SlsaError> = None;
        {
            use futures::StreamExt as _;
            let mut fetches = futures::stream::iter(uuids)
                .map(|uuid| async move { self.get_rekor_entry_with_key(&uuid, rekor_key).await })
                .buffer_unordered(4);
            while let Some(result) = fetches.next().await {
                match result {
                    Ok(entry) => {
                        if let Ok(Some(signer)) = Self::verify_rekor_entry(
                            &entry,
                            &artifact_hash,
                            fulcio_roots,
                            fulcio_intermediate,
                            expected,
                        ) {
                            return Ok(verified_rekor_entry_result(entry.uuid, signer));
                        }
                        first_entry.get_or_insert(entry);
                    }
                    Err(error) => {
                        tracing::debug!(%error, "Skipping unverifiable Rekor entry");
                        last_error = Some(error);
                    }
                }
            }
        }
        if let Some(entry) = first_entry {
            return Ok(rekor_index_hit_result(entry.uuid));
        }
        if let Some(error) = last_error {
            return Err(error);
        }

        if let Some(prov_path) = provenance_path {
            match Self::read_bounded_string(prov_path, MAX_SLSA_PROVENANCE_BYTES, "provenance file")
                .await
            {
                Ok(content) => {
                    validate_local_provenance_json(&content)?;
                    return Ok(classify_slsa_evidence(SlsaEvidence::UnsignedLocalJson));
                }
                Err(SlsaError::Read { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                }
                Err(err) => return Err(err),
            }
        }

        Ok(classify_slsa_evidence(SlsaEvidence::None))
    }

    /// Verify an artifact completely offline against a local Sigstore bundle
    /// (v0.1 / v0.2 / v0.3 JSON), without contacting Rekor's unauthenticated
    /// `/api/v1/index/retrieve` endpoint.
    ///
    /// Verifies:
    /// 1. Bounded `O_NOFOLLOW` reads of artifact (streaming SHA-256) and bundle.
    /// 2. `tlogEntries` SignedEntryTimestamp (SET) against pinned Rekor key AND
    ///    RFC 6962 Merkle inclusion proof + checkpoint root/size when present.
    /// 3. Fulcio X.509 certificate chain at `integratedTime` plus exact
    ///    `required_identity` and `required_issuer`.
    /// 4. `dsseEnvelope` in-toto statement subject SHA-256 + DSSE PAE signature
    ///    (or `messageSignature` SHA-256 digest + signature).
    pub async fn verify_bundle(
        &self,
        artifact_path: impl AsRef<Path>,
        bundle_path: impl AsRef<Path>,
        required_identity: &str,
        required_issuer: &str,
    ) -> Result<SlsaVerificationResult, SlsaError> {
        if required_identity.trim().is_empty() {
            return Err(SlsaError::IdentityRequired);
        }
        if required_issuer.trim().is_empty() {
            return Err(SlsaError::IssuerRequired);
        }
        const MAX_SLSA_BUNDLE_BYTES: u64 = 16 * 1024 * 1024;
        let artifact_hash = Self::calculate_hash_async(artifact_path.as_ref()).await?;
        let bundle_json = Self::read_bounded_string(
            bundle_path.as_ref(),
            MAX_SLSA_BUNDLE_BYTES,
            "Sigstore bundle",
        )
        .await?;
        let expected = ExpectedSigner {
            identity: required_identity,
            issuer: required_issuer,
        };
        let rekor_key = rekor_verifying_key()?;
        let (fulcio_root, fulcio_intermediate) = pinned_fulcio_anchors()?;
        let fulcio_roots = [fulcio_root];
        Self::verify_bundle_json_with_anchors(
            &artifact_hash,
            &bundle_json,
            expected,
            rekor_key,
            &fulcio_roots,
            Some(fulcio_intermediate),
        )
    }

    fn verify_bundle_json_with_anchors(
        artifact_hash: &str,
        bundle_json: &str,
        expected: ExpectedSigner<'_>,
        rekor_key: &p256::ecdsa::VerifyingKey,
        fulcio_roots: &[&x509_parser::certificate::X509Certificate<'_>],
        fulcio_intermediate: Option<&x509_parser::certificate::X509Certificate<'_>>,
    ) -> Result<SlsaVerificationResult, SlsaError> {
        use base64::Engine as _;

        let bundle_err = |reason: &str| SlsaError::BundleInvalid {
            reason: reason.to_string(),
        };
        let bundle: Value = serde_json::from_str(bundle_json)
            .map_err(|source| SlsaError::ProvenanceParse { source })?;

        let media_type = bundle
            .get("mediaType")
            .and_then(Value::as_str)
            .ok_or_else(|| bundle_err("missing mediaType"))?;
        if !matches!(
            media_type,
            "application/vnd.dev.sigstore.bundle+json;version=0.1"
                | "application/vnd.dev.sigstore.bundle+json;version=0.2"
                | "application/vnd.dev.sigstore.bundle+json;version=0.3"
                | "application/vnd.dev.sigstore.bundle.v0.3+json"
        ) {
            return Err(bundle_err("unsupported Sigstore bundle mediaType"));
        }

        let vm = bundle
            .get("verificationMaterial")
            .ok_or_else(|| bundle_err("missing verificationMaterial"))?;

        // Extract leaf certificate DER (v0.1/v0.2 chain or v0.3 single certificate).
        let leaf_b64 = vm
            .pointer("/certificate/rawBytes")
            .or_else(|| vm.pointer("/x509CertificateChain/certificates/0/rawBytes"))
            .and_then(Value::as_str)
            .ok_or_else(|| bundle_err("missing leaf certificate in verificationMaterial"))?;
        let leaf_der = base64::engine::general_purpose::STANDARD
            .decode(leaf_b64.trim())
            .map_err(|source| SlsaError::RekorBodyDecode { source })?;

        // Authenticate the first tlogEntry (SET + RFC 6962 inclusion proof when present).
        let entry = vm
            .get("tlogEntries")
            .and_then(Value::as_array)
            .and_then(|entries| entries.first())
            .ok_or_else(|| bundle_err("missing verificationMaterial.tlogEntries"))?;

        let log_index = entry
            .get("logIndex")
            .and_then(parse_u64_json_or_string)
            .ok_or_else(|| bundle_err("tlogEntry missing valid logIndex"))?;
        let integrated_time = entry
            .get("integratedTime")
            .and_then(parse_u64_json_or_string)
            .ok_or_else(|| bundle_err("tlogEntry missing valid integratedTime"))?;
        let canonical_body = entry
            .get("canonicalizedBody")
            .and_then(Value::as_str)
            .ok_or_else(|| bundle_err("tlogEntry missing canonicalizedBody"))?;
        let key_id_b64 = entry
            .pointer("/logId/keyId")
            .and_then(Value::as_str)
            .ok_or_else(|| bundle_err("tlogEntry missing logId.keyId"))?;
        let key_id_bytes = base64::engine::general_purpose::STANDARD
            .decode(key_id_b64.trim())
            .map_err(|source| SlsaError::RekorBodyDecode { source })?;
        let log_id_hex = hex::encode(key_id_bytes);
        let entry_label = format!("tlog:{log_index}");

        let set_b64 = entry
            .pointer("/inclusionPromise/signedEntryTimestamp")
            .and_then(Value::as_str)
            .ok_or_else(|| RekorError::EntryMissingField {
                uuid: entry_label.clone(),
                field: "inclusionPromise.signedEntryTimestamp",
            })?;
        verify_rekor_set(
            &entry_label,
            &log_id_hex,
            log_index,
            integrated_time,
            canonical_body,
            set_b64,
            rekor_key,
        )?;

        let has_inclusion_proof =
            if let Some(proof) = entry.get("inclusionProof").filter(|v| !v.is_null()) {
                verify_rekor_json_inclusion_proof(
                    &entry_label,
                    canonical_body,
                    log_index,
                    proof,
                    rekor_key,
                )?;
                true
            } else {
                false
            };

        // Decode canonicalizedBody so we cryptographically bind the transparency log
        // entry to the bundle's Fulcio leaf certificate and verified payload/signature
        // (prevents transplanting an unrelated Rekor entry into an offline bundle).
        let tlog_body_bytes = base64::engine::general_purpose::STANDARD
            .decode(canonical_body.trim())
            .map_err(|source| SlsaError::RekorBodyDecode { source })?;
        let tlog_body: Value = serde_json::from_slice(&tlog_body_bytes)
            .map_err(|source| SlsaError::RekorBodyJson { source })?;

        // Validate Fulcio leaf certificate chain + OIDC identity & issuer.
        let (signer, leaf_spki_der) = match verify_fulcio_leaf_for_signer(
            &leaf_der,
            integrated_time,
            fulcio_roots,
            fulcio_intermediate,
            expected,
        ) {
            Ok(verified) => verified,
            Err(FulcioLeafFailure::ChainInvalid) => {
                return Ok(slsa_unverified(
                    "Bundle Fulcio certificate chain failed validation at integratedTime",
                ));
            }
            Err(FulcioLeafFailure::PolicyMismatch) => {
                return Ok(slsa_unverified(
                    "Bundle signer identity or OIDC issuer does not match required policy",
                ));
            }
        };

        // Verify bundle payload: dsseEnvelope (in-toto/SLSA) or messageSignature.
        if let Some(dsse) = bundle.get("dsseEnvelope").filter(|v| !v.is_null()) {
            let payload_type = dsse
                .get("payloadType")
                .and_then(Value::as_str)
                .ok_or_else(|| bundle_err("dsseEnvelope missing payloadType"))?;
            let payload_b64 = dsse
                .get("payload")
                .and_then(Value::as_str)
                .ok_or_else(|| bundle_err("dsseEnvelope missing payload"))?;
            let payload_bytes = base64::engine::general_purpose::STANDARD
                .decode(payload_b64.trim())
                .map_err(|source| SlsaError::RekorBodyDecode { source })?;
            let statement: Value = serde_json::from_slice(&payload_bytes)
                .map_err(|source| SlsaError::RekorBodyJson { source })?;
            if !in_toto_subject_matches_sha256(&statement, artifact_hash) {
                return Ok(slsa_unverified(
                    "Bundle in-toto statement subject SHA-256 does not match artifact",
                ));
            }
            let pae = dsse_pae(payload_type, &payload_bytes);
            let signatures = dsse
                .get("signatures")
                .and_then(Value::as_array)
                .ok_or_else(|| bundle_err("dsseEnvelope missing signatures"))?;
            let mut matched_sig: Option<Vec<u8>> = None;
            for sig_obj in signatures {
                let Some(sig_b64) = sig_obj.get("sig").and_then(Value::as_str) else {
                    continue;
                };
                let sig_bytes = base64::engine::general_purpose::STANDARD
                    .decode(sig_b64.trim())
                    .map_err(|source| SlsaError::RekorBodyDecode { source })?;
                if Self::verify_message(&leaf_spki_der, &pae, &sig_bytes) {
                    matched_sig = Some(sig_bytes);
                    break;
                }
            }
            let Some(verified_sig) = matched_sig else {
                return Ok(slsa_unverified(
                    "Bundle DSSE signature failed cryptographic verification",
                ));
            };
            let payload_sha256 = hex::encode(Sha256::digest(&payload_bytes));
            if !tlog_body_binds_dsse(&tlog_body, &payload_sha256, &verified_sig, &leaf_der) {
                return Ok(slsa_unverified(
                    "Bundle tlogEntry canonicalizedBody does not bind DSSE payload, signature, and leaf certificate",
                ));
            }
            let is_slsa_predicate = statement
                .get("predicateType")
                .and_then(Value::as_str)
                .is_some_and(|p| p.starts_with("https://slsa.dev/provenance/"));
            let slsa_level = if is_slsa_predicate && has_inclusion_proof {
                SlsaLevel::Level2
            } else {
                SlsaLevel::None
            };
            let build_timestamp = statement
                .pointer("/predicate/metadata/buildFinishedOn")
                .or_else(|| statement.pointer("/predicate/metadata/buildStartedOn"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            return Ok(SlsaVerificationResult {
                verified: true,
                slsa_level,
                transparency_log_entry: Some(format!("logIndex:{log_index}")),
                builder_id: Some(signer),
                build_timestamp,
                error: None,
            });
        }

        if let Some(msg_sig) = bundle.get("messageSignature").filter(|v| !v.is_null()) {
            let alg = msg_sig
                .pointer("/messageDigest/algorithm")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if !matches!(alg, "SHA2_256" | "sha256") {
                return Ok(slsa_unverified(
                    "Bundle messageSignature digest algorithm is not SHA-256",
                ));
            }
            let digest_b64 = msg_sig
                .pointer("/messageDigest/digest")
                .and_then(Value::as_str)
                .ok_or_else(|| bundle_err("messageSignature missing messageDigest.digest"))?;
            let digest_bytes = base64::engine::general_purpose::STANDARD
                .decode(digest_b64.trim())
                .map_err(|source| SlsaError::RekorBodyDecode { source })?;
            let digest: [u8; 32] = match digest_bytes.as_slice().try_into() {
                Ok(digest) if hex::encode(digest).eq_ignore_ascii_case(artifact_hash) => digest,
                _ => {
                    return Ok(slsa_unverified(
                        "Bundle messageSignature digest does not match artifact SHA-256",
                    ));
                }
            };
            let sig_b64 = msg_sig
                .get("signature")
                .and_then(Value::as_str)
                .ok_or_else(|| bundle_err("messageSignature missing signature"))?;
            let sig_bytes = base64::engine::general_purpose::STANDARD
                .decode(sig_b64.trim())
                .map_err(|source| SlsaError::RekorBodyDecode { source })?;
            if !Self::verify_digest(&leaf_spki_der, &digest, &sig_bytes) {
                return Ok(slsa_unverified(
                    "Bundle messageSignature failed cryptographic verification",
                ));
            }
            if !tlog_body_binds_message_signature(&tlog_body, artifact_hash, &sig_bytes, &leaf_der)
            {
                return Ok(slsa_unverified(
                    "Bundle tlogEntry canonicalizedBody does not bind artifact digest, signature, and leaf certificate",
                ));
            }
            return Ok(SlsaVerificationResult {
                verified: true,
                slsa_level: SlsaLevel::None,
                transparency_log_entry: Some(format!("logIndex:{log_index}")),
                builder_id: Some(signer),
                build_timestamp: None,
                error: None,
            });
        }

        Err(bundle_err(
            "bundle must contain either dsseEnvelope or messageSignature",
        ))
    }

    /// Calculate SHA-256 hash of a regular file without following symlinks (CWE-59 / CWE-400).
    fn calculate_hash<P: AsRef<Path>>(path: P) -> Result<String, SlsaError> {
        use std::io::Read as _;

        let read_error = |source| SlsaError::Read {
            path: path.as_ref().display().to_string(),
            source,
        };
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
        }
        let mut file = options.open(&path).map_err(read_error)?;
        if !file.metadata().map_err(read_error)?.is_file() {
            return Err(read_error(io::Error::new(
                io::ErrorKind::InvalidInput,
                "artifact must be a regular file",
            )));
        }
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; 64 * 1024].into_boxed_slice();
        loop {
            let read = file.read(&mut buffer).map_err(read_error)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        Ok(hex::encode(hasher.finalize()))
    }

    /// Verify the SHA-256 hash of a file against an expected hex digest.
    ///
    /// The comparison accepts either hex case so uppercase digests from
    /// external attestations cannot silently mismatch.
    pub fn verify_hash<P: AsRef<Path>>(
        &self,
        path: P,
        expected_hash: &str,
    ) -> Result<bool, SlsaError> {
        let actual_hash = Self::calculate_hash(path)?;
        Ok(actual_hash.eq_ignore_ascii_case(expected_hash))
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use std::collections::HashMap;
    use tempfile::NamedTempFile;

    const EXPECTED_TEST_SIGNER: ExpectedSigner<'static> = ExpectedSigner {
        identity: "signer@example.invalid",
        issuer: "https://issuer.example.invalid",
    };

    fn parse_rekor_entry(
        requested_uuid: &str,
        entry_map: HashMap<String, Value>,
    ) -> Result<RekorEntry, RekorError> {
        let key = rekor_verifying_key()?;
        parse_rekor_entry_with_key(requested_uuid, entry_map, key)
    }

    fn verify_merkle_inclusion_proof(
        leaf_body_b64: &str,
        log_index: u64,
        tree_size: u64,
        hashes: &[String],
        expected_root_hex: &str,
    ) -> Result<(), RekorError> {
        verify_merkle_inclusion_proof_for(
            "<entry>",
            leaf_body_b64,
            log_index,
            tree_size,
            hashes,
            expected_root_hex,
        )
    }

    fn verify_fulcio_chain(
        leaf_der: &[u8],
        integrated_time: u64,
        roots: &[&str],
        intermediate_pem: &str,
    ) -> Option<String> {
        use x509_parser::prelude::FromDer as _;

        let decode_pem_der = |pem: &str| decode_pem_body(pem, "CERTIFICATE").ok();
        let inter_der = decode_pem_der(intermediate_pem).filter(|der| !der.is_empty());
        let roots_owned: Vec<Vec<u8>> =
            roots.iter().filter_map(|pem| decode_pem_der(pem)).collect();
        let parsed_roots: Vec<_> = roots_owned
            .iter()
            .filter_map(|der| {
                x509_parser::certificate::X509Certificate::from_der(der)
                    .ok()
                    .map(|(_, cert)| cert)
            })
            .collect();
        let root_refs: Vec<_> = parsed_roots.iter().collect();
        let parsed_intermediate = inter_der.as_deref().and_then(|der| {
            x509_parser::certificate::X509Certificate::from_der(der)
                .ok()
                .map(|(_, cert)| cert)
        });
        verify_fulcio_chain_certs(
            leaf_der,
            integrated_time,
            &root_refs,
            parsed_intermediate.as_ref(),
        )
        .map(|(signer, _, _)| signer)
    }

    fn classify_rekor_entries(
        entries: &[RekorEntry],
        artifact_hash: &str,
        expected: ExpectedSigner<'_>,
        fulcio_roots: &[&x509_parser::certificate::X509Certificate<'_>],
        fulcio_intermediate: Option<&x509_parser::certificate::X509Certificate<'_>>,
    ) -> Option<SlsaVerificationResult> {
        for entry in entries {
            let Ok(Some(signer)) = SlsaVerifier::verify_rekor_entry(
                entry,
                artifact_hash,
                fulcio_roots,
                fulcio_intermediate,
                expected,
            ) else {
                continue;
            };
            return Some(verified_rekor_entry_result(entry.uuid.clone(), signer));
        }

        entries
            .first()
            .map(|entry| rekor_index_hit_result(entry.uuid.clone()))
    }

    fn verify_test_rekor_entry(
        entry: &RekorEntry,
        artifact_hash: &str,
    ) -> Result<Option<String>, SlsaError> {
        verify_test_rekor_entry_with_roots(entry, artifact_hash, EXPECTED_TEST_SIGNER, &[])
    }

    fn verify_test_rekor_entry_with_roots(
        entry: &RekorEntry,
        artifact_hash: &str,
        expected: ExpectedSigner<'_>,
        fulcio_roots: &[&str],
    ) -> Result<Option<String>, SlsaError> {
        use x509_parser::prelude::FromDer as _;
        let roots_der: Vec<Vec<u8>> = fulcio_roots
            .iter()
            .filter_map(|pem| decode_pem_body(pem, "CERTIFICATE").ok())
            .collect();
        let parsed_roots: Vec<_> = roots_der
            .iter()
            .filter_map(|der| {
                x509_parser::certificate::X509Certificate::from_der(der)
                    .ok()
                    .map(|(_, cert)| cert)
            })
            .collect();
        let root_refs: Vec<_> = parsed_roots.iter().collect();
        SlsaVerifier::verify_rekor_entry(entry, artifact_hash, &root_refs, None, expected)
    }

    struct TestRekorVerifier<'a> {
        fulcio_roots: &'a [&'a str],
    }

    impl TestRekorVerifier<'_> {
        fn verify(
            &self,
            entry: &RekorEntry,
            artifact_hash: &str,
            expected: ExpectedSigner<'_>,
        ) -> Result<Option<String>, SlsaError> {
            verify_test_rekor_entry_with_roots(entry, artifact_hash, expected, self.fulcio_roots)
        }

        fn classify_entries(
            &self,
            entries: &[RekorEntry],
            artifact_hash: &str,
            expected: ExpectedSigner<'_>,
        ) -> Option<SlsaVerificationResult> {
            use x509_parser::prelude::FromDer as _;
            let roots_der: Vec<Vec<u8>> = self
                .fulcio_roots
                .iter()
                .filter_map(|pem| decode_pem_body(pem, "CERTIFICATE").ok())
                .collect();
            let parsed_roots: Vec<_> = roots_der
                .iter()
                .filter_map(|der| {
                    x509_parser::certificate::X509Certificate::from_der(der)
                        .ok()
                        .map(|(_, cert)| cert)
                })
                .collect();
            let root_refs: Vec<_> = parsed_roots.iter().collect();
            classify_rekor_entries(entries, artifact_hash, expected, &root_refs, None)
        }
    }

    #[tokio::test]
    async fn rekor_index_applies_body_limit_before_json_and_accepts_small_results() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("fixture listener");
        let address = listener.local_addr().expect("fixture address");
        fn check_fixture_write(
            result: std::io::Result<()>,
            oversized: bool,
        ) -> std::io::Result<()> {
            match result {
                Err(error)
                    if oversized
                        && matches!(
                            error.kind(),
                            std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                        ) =>
                {
                    Ok(())
                }
                result => result,
            }
        }
        assert!(check_fixture_write(Ok(()), false).is_ok());
        for kind in [
            std::io::ErrorKind::BrokenPipe,
            std::io::ErrorKind::ConnectionReset,
        ] {
            assert!(check_fixture_write(Err(kind.into()), true).is_ok());
            assert_eq!(
                check_fixture_write(Err(kind.into()), false)
                    .unwrap_err()
                    .kind(),
                kind
            );
        }
        assert_eq!(
            check_fixture_write(Err(std::io::ErrorKind::Other.into()), true)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::Other
        );
        let oversized_body = format!("[{}]", " ".repeat(16 * 1024 * 1024 - 1));
        assert_eq!(oversized_body.len(), 16 * 1024 * 1024 + 1);
        let oversized_response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{oversized_body}",
            oversized_body.len()
        );
        let server = tokio::spawn(async move {
            for (response, oversized) in [
                (oversized_response.as_bytes(), true),
                (
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]"
                        .as_slice(),
                    false,
                ),
            ] {
                let (mut stream, _) = listener.accept().await.expect("fixture connection");
                let mut request = [0; 2048];
                let bytes_read = stream.read(&mut request).await.expect("read request");
                assert!(bytes_read > 0, "empty request");
                check_fixture_write(stream.write_all(response).await, oversized)
                    .expect("fixture response write");
            }
        });
        let verifier = SlsaVerifier {
            client: reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("fixture client"),
            rekor_url: format!("http://{address}"),
        };
        let error = verifier
            .query_rekor(&"a".repeat(64))
            .await
            .expect_err("oversized index");
        assert!(matches!(error, SlsaError::RekorIndexJson { .. }));
        assert!(
            verifier
                .query_rekor(&"a".repeat(64))
                .await
                .expect("small index")
                .is_empty()
        );
        server.await.expect("fixture server");
    }

    #[test]
    fn pem_boundaries_never_strip_begin_or_end_from_encoded_data() {
        use base64::Engine as _;
        for label in ["CERTIFICATE", "PUBLIC KEY"] {
            for newline in ["\n", "\r\n"] {
                let encoded = "BEGINAAAENDx";
                let pem = format!(
                    "-----BEGIN {label}-----{newline}{encoded}{newline}-----END {label}-----{newline}"
                );
                let expected = base64::engine::general_purpose::STANDARD
                    .decode(encoded)
                    .unwrap();
                assert_eq!(decode_pem_body(&pem, label).unwrap(), expected);
                assert!(
                    decode_pem_body(encoded, label).is_err(),
                    "unframed base64 must be rejected per RFC 7468"
                );
                assert!(decode_pem_body(&pem.replace("ENDx", "!NDx"), label).is_err());
                assert!(
                    decode_pem_body(
                        &pem.replace(&format!("-----END {label}-----"), "-----END WRONG-----"),
                        label
                    )
                    .is_err()
                );
                // Reversed, duplicate, empty, or trailing-garbage PEM blocks must fail.
                assert!(
                    decode_pem_body(
                        &format!("-----END {label}-----{newline}{encoded}{newline}-----BEGIN {label}-----"),
                        label
                    )
                    .is_err()
                );
                assert!(decode_pem_body(&format!("{pem}{pem}"), label).is_err());
                assert!(
                    decode_pem_body(
                        &format!("-----BEGIN {label}-----{newline}-----END {label}-----"),
                        label
                    )
                    .is_err()
                );
                assert!(decode_pem_body(&format!("preamble{newline}{pem}"), label).is_err());
                assert!(decode_pem_body(&format!("{pem}trailing"), label).is_err());
            }
        }
    }

    #[test]
    fn test_slsa_level_display() {
        assert_eq!(SlsaLevel::None.to_string(), "None");
        assert_eq!(SlsaLevel::Level1.to_string(), "SLSA Level 1");
        assert_eq!(SlsaLevel::Level2.to_string(), "SLSA Level 2");
        assert_eq!(SlsaLevel::Level3.to_string(), "SLSA Level 3");
    }

    #[test]
    fn test_slsa_level_ordering() {
        assert!(SlsaLevel::Level3 > SlsaLevel::Level2);
        assert!(SlsaLevel::Level2 > SlsaLevel::Level1);
        assert!(SlsaLevel::Level1 > SlsaLevel::None);
    }

    #[test]
    fn test_calculate_hash() {
        let mut temp = NamedTempFile::new().unwrap();
        use std::io::Write;
        write!(temp, "test content").unwrap();
        temp.flush().unwrap();

        let hash = SlsaVerifier::calculate_hash(temp.path()).unwrap();

        // Known hash for "test content" (no newline)
        assert_eq!(
            hash,
            "6ae8a75555209fd6c44157c0aed8016e763ff435a19cf186f76863140143ff72"
        );
    }

    #[test]
    fn test_calculate_hash_empty_file() {
        let temp = NamedTempFile::new().unwrap();
        let hash = SlsaVerifier::calculate_hash(temp.path()).unwrap();

        // SHA-256 of empty file
        assert_eq!(
            hash,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn calculate_hash_fails_closed_when_file_is_missing() {
        let err = SlsaVerifier::calculate_hash("/no/such/artifact.bin")
            .expect_err("a missing artifact must not produce a hash");
        assert!(matches!(err, SlsaError::Read { .. }), "got: {err}");
    }

    #[test]
    #[cfg(unix)]
    fn calculate_hash_rejects_devices() {
        assert!(matches!(
            SlsaVerifier::calculate_hash("/dev/null"),
            Err(SlsaError::Read { source, .. }) if source.kind() == io::ErrorKind::InvalidInput
        ));
    }

    #[test]
    fn test_verify_hash_success() {
        let mut temp = NamedTempFile::new().unwrap();
        use std::io::Write;
        write!(temp, "test content").unwrap();
        temp.flush().unwrap();

        let verifier = SlsaVerifier::default();
        let expected = "6ae8a75555209fd6c44157c0aed8016e763ff435a19cf186f76863140143ff72";

        assert!(verifier.verify_hash(temp.path(), expected).unwrap());
        assert!(
            verifier
                .verify_hash(temp.path(), &expected.to_ascii_uppercase())
                .unwrap()
        );
    }

    #[test]
    fn test_verify_hash_mismatch() {
        let mut temp = NamedTempFile::new().unwrap();
        use std::io::Write;
        write!(temp, "test content").unwrap();
        temp.flush().unwrap();

        let verifier = SlsaVerifier::default();
        let wrong_hash = "0000000000000000000000000000000000000000000000000000000000000000";

        assert!(!verifier.verify_hash(temp.path(), wrong_hash).unwrap());
    }

    #[test]
    fn test_slsa_verifier_default() {
        let verifier = SlsaVerifier::default();
        assert_eq!(verifier.rekor_url, "https://rekor.sigstore.dev");
    }

    #[test]
    fn rekor_index_hit_is_not_slsa_level2() {
        let result = classify_slsa_evidence(SlsaEvidence::RekorIndexHit);
        assert!(
            !result.verified,
            "a Rekor UUID is not a verified attestation"
        );
        assert_eq!(result.slsa_level, SlsaLevel::None);
        assert!(
            result
                .error
                .as_deref()
                .is_some_and(|e| e.contains("not in-toto")),
            "got: {:?}",
            result.error
        );
    }

    #[test]
    fn unsigned_local_json_is_not_slsa_level1() {
        let result = classify_slsa_evidence(SlsaEvidence::UnsignedLocalJson);
        assert!(!result.verified, "parsed JSON is not a signature check");
        assert_eq!(result.slsa_level, SlsaLevel::None);
    }

    #[test]
    fn missing_evidence_is_unverified() {
        let result = classify_slsa_evidence(SlsaEvidence::None);
        assert!(!result.verified);
        assert_eq!(result.slsa_level, SlsaLevel::None);
    }

    #[test]
    fn rekor_http_failure_is_an_error() {
        let err = rekor_http_must_succeed(reqwest::StatusCode::INTERNAL_SERVER_ERROR)
            .expect_err("HTTP failure must not look like no entry");
        assert!(
            matches!(err, RekorError::HttpFailed { status: 500 }),
            "got: {err}"
        );
        assert!(rekor_http_must_succeed(reqwest::StatusCode::OK).is_ok());
    }

    #[test]
    fn rekor_entry_missing_fields_is_an_error() {
        let mut incomplete = HashMap::new();
        incomplete.insert(
            "abc".to_string(),
            serde_json::json!({ "logIndex": 1, "body": "x" }),
        );
        let err =
            parse_rekor_entry("abc", incomplete).expect_err("missing integratedTime must fail");
        assert!(
            matches!(
                err,
                RekorError::EntryMissingField {
                    field: "integratedTime",
                    ..
                }
            ),
            "got: {err}"
        );
    }

    #[test]
    fn rekor_entry_non_u64_field_is_an_error() {
        let mut invalid = HashMap::new();
        invalid.insert(
            "abc".to_string(),
            serde_json::json!({ "logIndex": "1", "integratedTime": 2, "body": "x" }),
        );
        let err = parse_rekor_entry("abc", invalid).expect_err("string logIndex must fail");
        assert!(
            matches!(
                err,
                RekorError::EntryInvalidField {
                    field: "logIndex",
                    ..
                }
            ),
            "got: {err}"
        );
    }

    #[test]
    fn rekor_entry_wrong_uuid_is_an_error() {
        let mut other = HashMap::new();
        other.insert(
            "other".to_string(),
            serde_json::json!({ "logIndex": 1, "integratedTime": 2, "body": "x" }),
        );
        let err = parse_rekor_entry("wanted", other).expect_err("wrong uuid must fail");
        assert!(
            matches!(err, RekorError::EntryNotFound { .. }),
            "got: {err}"
        );
    }

    #[test]
    fn empty_rekor_entry_map_is_an_error() {
        let err = parse_rekor_entry("abc", HashMap::new()).expect_err("empty map must fail");
        assert!(matches!(err, RekorError::EmptyEntryMap), "got: {err}");
    }
    #[test]
    fn rekor_entry_verification_roundtrips_rsa_and_p256() {
        const RSA_SHA256: &str = "1.2.840.113549.1.1.11";
        use base64::Engine as _;
        let artifact_bytes = b"omg release artifact bytes (wave-12 fixture)".to_vec();
        let mut fixture_hasher = sha2::Sha256::new();
        sha2::Digest::update(&mut fixture_hasher, artifact_bytes.as_slice());
        let artifact_hash = hex::encode(sha2::Digest::finalize(fixture_hasher));
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);

        let make_body = |pem: &str, sig: &[u8]| {
            let body = serde_json::json!({
                "kind": "hashedrekord",
                "spec": {
                    "data": {"hash": {"algorithm": "sha256", "value": artifact_hash}},
                    "signature": {
                        "content": b64(sig),
                        "publicKey": {"content": b64(pem.as_bytes())}
                    }
                }
            });
            b64(body.to_string().as_bytes())
        };

        // --- RSA roundtrip ---
        use rsa::Generate as _;
        let private = rsa::PrivateKey::generate();
        let public = private.to_public_key();
        let pem = {
            use rsa::pkcs8::EncodePublicKey as _;
            public
                .to_public_key_pem(rsa::pkcs8::LineEnding::LF)
                .expect("spki pem")
        };
        let rsa_spki_der = {
            use rsa::pkcs8::EncodePublicKey as _;
            public.to_public_key_der().expect("rsa spki der")
        };
        let signing = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(private);
        use rsa::signature::SignatureEncoding as _;
        use rsa::signature::hazmat::PrehashSigner as _;
        // Rekor hashedrekord signatures cover the artifact bytes; the
        // prehash is SHA-256(artifact). Wave-12 F2: the old verifier fed the
        // digest through a second hash, so genuine entries never verified.
        let prehash = {
            let mut hasher = sha2::Sha256::new();
            sha2::Digest::update(&mut hasher, artifact_bytes.as_slice());
            sha2::Digest::finalize(hasher)
        };
        let good_sig: rsa::pkcs1v15::Signature = signing.sign_prehash(&prehash).unwrap();
        let bad_sig: rsa::pkcs1v15::Signature = signing.sign_prehash(&[0u8; 32]).unwrap();

        assert!(!verify_x509_signature(
            b"invalid SPKI",
            &artifact_bytes,
            &good_sig.to_bytes(),
            RSA_SHA256
        ));
        assert!(!verify_x509_signature(
            rsa_spki_der.as_bytes(),
            &artifact_bytes,
            &[0; rsa::pkcs1v15::Signature::MAX_LEN + 1],
            RSA_SHA256
        ));
        assert!(verify_x509_signature(
            rsa_spki_der.as_bytes(),
            &artifact_bytes,
            &good_sig.to_bytes(),
            RSA_SHA256
        ));
        assert!(!verify_x509_signature(
            rsa_spki_der.as_bytes(),
            &artifact_bytes,
            &bad_sig.to_bytes(),
            RSA_SHA256
        ));

        for (sig, integrity_expected) in
            [(&good_sig.to_bytes(), true), (&bad_sig.to_bytes(), false)]
        {
            let entry = RekorEntry {
                uuid: "t".into(),
                log_index: 0,
                integrated_time: u64::try_from(jiff::Timestamp::now().as_second()).unwrap(),
                body: make_body(&pem, sig),
            };
            let signer = verify_test_rekor_entry(&entry, &artifact_hash).unwrap();
            assert!(
                signer.is_none(),
                "plain-key entries are self-attestations and never verify"
            );
            let artifact_digest = decode_sha256_digest(&artifact_hash).unwrap();
            assert_eq!(
                SlsaVerifier::verify_digest(rsa_spki_der.as_bytes(), &artifact_digest, sig),
                integrity_expected,
                "RSA verification must distinguish correct and incorrect artifact signatures"
            );
        }

        // Hash mismatch must fail even with a valid signature.
        let entry = RekorEntry {
            uuid: "t".into(),
            log_index: 0,
            integrated_time: u64::try_from(jiff::Timestamp::now().as_second()).unwrap(),
            body: make_body(&pem, &good_sig.to_bytes()),
        };
        let signer = verify_test_rekor_entry(&entry, &"b".repeat(64)).unwrap();
        assert!(signer.is_none(), "recorded-hash mismatch must not verify");

        // --- P-256 roundtrip ---
        let p256_signing = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        use p256::pkcs8::EncodePublicKey as _;
        // SigningKey derefs to its VerifyingKey; SPKI PEM of the public key.
        let p256_pem = p256_signing
            .verifying_key()
            .to_public_key_pem(p256::pkcs8::LineEnding::LF)
            .unwrap();
        let good_ec: p256::ecdsa::Signature = {
            use p256::ecdsa::signature::Signer as _;
            p256_signing.sign(artifact_bytes.as_slice())
        };
        let ec_der: Vec<u8> = p256::ecdsa::Signature::to_der(&good_ec).as_bytes().to_vec();
        let now = u64::try_from(jiff::Timestamp::now().as_second()).unwrap();
        let entry = RekorEntry {
            uuid: "t2".into(),
            log_index: 0,
            integrated_time: now,
            body: make_body(&p256_pem, &ec_der),
        };
        // Entry-level: plain-key is never "verified" (self-attestation).
        let signer = verify_test_rekor_entry(&entry, &artifact_hash).unwrap();
        assert!(signer.is_none());
        let spki_der = {
            use p256::pkcs8::DecodePublicKey as _;
            p256::PublicKey::from_public_key_pem(&p256_pem)
                .expect("spki pem")
                .to_public_key_der()
                .expect("spki der")
                .to_vec()
        };
        // Crypto-level: PrehashVerifier checks the signature over SHA-256(artifact).
        let artifact_digest = decode_sha256_digest(&artifact_hash).unwrap();
        assert!(
            SlsaVerifier::verify_digest(
                &spki_der,
                &artifact_digest,
                p256::ecdsa::Signature::to_der(&good_ec).as_bytes(),
            ),
            "P-256 signature over the artifact digest must verify"
        );
        let other_digest: [u8; 32] = sha2::Sha256::digest([0x9u8; 32]).into();
        assert!(
            !SlsaVerifier::verify_digest(
                &spki_der,
                &other_digest,
                p256::ecdsa::Signature::to_der(&good_ec).as_bytes(),
            ),
            "signature must not verify over a different digest"
        );

        // Non-hashedrekord kinds are honestly unverified.
        let intoto_body = b64(serde_json::json!({"kind": "intoto", "spec": {}})
            .to_string()
            .as_bytes());
        let entry = RekorEntry {
            uuid: "t3".into(),
            log_index: 0,
            integrated_time: u64::try_from(jiff::Timestamp::now().as_second()).unwrap(),
            body: intoto_body,
        };
        let signer = verify_test_rekor_entry(&entry, &artifact_hash).unwrap();
        assert!(
            signer.is_none(),
            "unsupported kinds must not claim verification"
        );
    }
    #[test]
    fn fulcio_chain_rejects_expired_intermediate_at_rekor_time() {
        use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair};

        let root_key = KeyPair::generate().unwrap();
        let mut root_params = CertificateParams::new(vec!["root.example".to_string()]).unwrap();
        root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let root = root_params.self_signed(&root_key).unwrap();

        let intermediate_key = KeyPair::generate().unwrap();
        let mut intermediate_params =
            CertificateParams::new(vec!["intermediate.example".to_string()]).unwrap();
        intermediate_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        intermediate_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        intermediate_params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        let intermediate = intermediate_params
            .signed_by(&intermediate_key, &root, &root_key)
            .unwrap();

        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf_params = CertificateParams::new(Vec::new()).unwrap();
        leaf_params.subject_alt_names = vec![rcgen::SanType::Rfc822Name(
            "signer@example.com".try_into().unwrap(),
        )];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
        let leaf = leaf_params
            .signed_by(&leaf_key, &intermediate, &intermediate_key)
            .unwrap();

        let root_pem = root.pem();
        let roots = [root_pem.as_str()];
        let intermediate_pem = intermediate.pem();
        let before_expiry = 1_590_969_600; // 2020-06-01 UTC
        let after_expiry = 1_622_505_600; // 2021-06-01 UTC

        assert_eq!(
            verify_fulcio_chain(leaf.der(), before_expiry, &roots, &intermediate_pem).as_deref(),
            Some("signer@example.com"),
            "the same chain must bind the signer identity before intermediate expiry"
        );
        assert!(
            verify_fulcio_chain(leaf.der(), after_expiry, &roots, &intermediate_pem).is_none(),
            "an expired intermediate must invalidate the chain"
        );
    }

    #[test]
    fn fulcio_identity_ignores_dns_and_prefers_email_over_uri() {
        use rcgen::{CertificateParams, KeyPair, SanType};
        use x509_parser::prelude::{FromDer, X509Certificate};

        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["ignored.example".to_string()]).unwrap();
        params.subject_alt_names = vec![
            SanType::URI(
                "https://accounts.example.com/users/alice"
                    .try_into()
                    .unwrap(),
            ),
            SanType::DnsName("ignored.example".try_into().unwrap()),
            SanType::Rfc822Name("alice@example.com".try_into().unwrap()),
        ];
        let certificate = params.self_signed(&key).unwrap();
        let (_, parsed) = X509Certificate::from_der(certificate.der()).unwrap();

        assert_eq!(
            fulcio_signer_identity(&parsed).as_deref(),
            Some("alice@example.com")
        );
    }

    #[test]
    fn fulcio_issuer_supports_both_encodings_and_refuses_conflicting_metadata() {
        use rcgen::{CertificateParams, CustomExtension, KeyPair};
        use x509_parser::prelude::{FromDer, X509Certificate};

        const ISSUER: &str = "https://issuer.example.invalid";
        let mut der = vec![0x0c, u8::try_from(ISSUER.len()).unwrap()];
        der.extend_from_slice(ISSUER.as_bytes());
        let mut trailing = der.clone();
        trailing.push(0);

        let cases = [
            (None, None, None),
            (Some(b"".as_slice()), None, None),
            (Some(ISSUER.as_bytes()), None, Some(ISSUER)),
            (None, Some(der.as_slice()), Some(ISSUER)),
            (Some(ISSUER.as_bytes()), Some(der.as_slice()), Some(ISSUER)),
            (
                Some(b"https://other.example.invalid".as_slice()),
                Some(der.as_slice()),
                None,
            ),
            (Some(ISSUER.as_bytes()), Some(b"\x16\x01x".as_slice()), None),
            (Some(ISSUER.as_bytes()), Some(trailing.as_slice()), None),
        ];
        let key = KeyPair::generate().unwrap();
        for (legacy, current, expected) in cases {
            let mut params = CertificateParams::new(Vec::new()).unwrap();
            for (suffix, value) in [(1, legacy), (8, current)] {
                if let Some(value) = value {
                    params
                        .custom_extensions
                        .push(CustomExtension::from_oid_content(
                            &[1, 3, 6, 1, 4, 1, 57264, 1, suffix],
                            value.to_vec(),
                        ));
                }
            }
            let certificate = params.self_signed(&key).unwrap();
            let (_, certificate) = X509Certificate::from_der(certificate.der()).unwrap();
            assert_eq!(fulcio_oidc_issuer(&certificate), expected);
        }
    }

    #[test]
    fn fulcio_certificate_chain_binds_signer_identity() {
        use base64::Engine as _;
        use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair};

        const IDENTITY: &str = "https://accounts.example.com/users/alice";
        const ISSUER: &str = "https://issuer.example.invalid";

        // Test CA standing in for the Sigstore root.
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(vec!["sigstore-test-root".to_string()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        // A valid serial deliberately puts END in a base64 BODY line. PEM
        // boundaries are whole delimiter lines, never arbitrary substrings.
        let ca = (0..3)
            .find_map(|padding| {
                let mut params = ca_params.clone();
                let mut serial = vec![1; padding];
                serial.extend([0x10, 0xd0, 0xf1].repeat(6));
                params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
                let certificate = params.self_signed(&ca_key).unwrap();
                certificate
                    .pem()
                    .lines()
                    .any(|line| !line.starts_with("-----") && line.contains("END"))
                    .then_some(certificate)
            })
            .expect("fixture must contain END in certificate data");

        // Leaf issued to an OIDC identity, valid now. Fulcio records keyless
        // identities as URI SANs, so build the SAN explicitly (rcgen's
        // CertificateParams::new default would encode it as a DNS SAN, which
        // real Fulcio identities never are).
        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf_params = CertificateParams::new(vec![IDENTITY.to_owned()]).unwrap();
        leaf_params.subject_alt_names =
            vec![rcgen::SanType::URI(IDENTITY.try_into().expect("ia5 uri"))];
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "alice");
        // Fulcio profile: non-CA leaf with codeSigning EKU.
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
        leaf_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        let mut issuer_der = vec![0x0c, u8::try_from(ISSUER.len()).unwrap()];
        issuer_der.extend_from_slice(ISSUER.as_bytes());
        leaf_params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 57264, 1, 8],
                issuer_der,
            ));
        leaf_params.serial_number = Some(rcgen::SerialNumber::from_slice(
            &[0x10, 0xd0, 0xf1].repeat(6),
        ));
        let leaf = leaf_params.signed_by(&leaf_key, &ca, &ca_key).unwrap();
        assert!(
            leaf.pem()
                .lines()
                .any(|line| !line.starts_with("-----") && line.contains("END")),
            "leaf fixture must also put END in encoded data"
        );

        let artifact_bytes = b"fulcio test artifact payload".to_vec();
        let artifact_hash = hex::encode(sha2::Sha256::digest(artifact_bytes.as_slice()));
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);

        let make_entry = |cert_pem: &str, sig: &[u8], when: u64| {
            let body = serde_json::json!({
                "kind": "hashedrekord",
                "spec": {
                    "data": {"hash": {"algorithm": "sha256", "value": artifact_hash}},
                    "signature": {
                        "content": b64(sig),
                        "publicKey": {"content": b64(cert_pem.as_bytes())}
                    }
                }
            });
            RekorEntry {
                uuid: "chain".into(),
                log_index: 1,
                integrated_time: when,
                body: b64(body.to_string().as_bytes()),
            }
        };

        // Sign the artifact content with the LEAF key (P-256, DER signature);
        // the verifier hashes the message with SHA-256, matching hashedrekord.
        use p256::ecdsa::signature::Signer as _;
        use p256::pkcs8::DecodePrivateKey as _;
        let signing = p256::ecdsa::SigningKey::from_pkcs8_der(&leaf_key.serialize_der()).unwrap();
        let good_sig: p256::ecdsa::Signature = signing.sign(artifact_bytes.as_slice());
        let bad_sig: p256::ecdsa::Signature = signing.sign(&[9u8; 32]);

        let cert_pem = leaf.pem();
        // The test CA stands in for the Sigstore Fulcio roots.
        let ca_pem = ca.pem();
        let ca_roots: Vec<&str> = vec![ca_pem.as_str()];
        let verifier = TestRekorVerifier {
            fulcio_roots: &ca_roots,
        };
        let now = u64::try_from(jiff::Timestamp::now().as_second()).unwrap();

        assert!(
            verify_fulcio_chain(leaf.der(), now, &ca_roots, "").as_deref() == Some(IDENTITY),
            "generated certificate chain must bind identity"
        );
        let artifact_digest = decode_sha256_digest(&artifact_hash).unwrap();
        assert!(
            SlsaVerifier::verify_digest(
                &leaf_key.public_key_der(),
                &artifact_digest,
                good_sig.to_der().as_bytes(),
            ),
            "generated artifact signature must verify"
        );

        // Valid chain + correct signature -> verified AND identity bound.
        let entry = make_entry(&cert_pem, good_sig.to_der().as_bytes(), now);
        let expected = |issuer| ExpectedSigner {
            identity: IDENTITY,
            issuer,
        };
        for mismatched in [
            expected("https://other-issuer.example.invalid"),
            ExpectedSigner {
                identity: "other@example.invalid",
                issuer: ISSUER,
            },
        ] {
            let signer = verifier.verify(&entry, &artifact_hash, mismatched).unwrap();
            assert!(
                signer.is_none(),
                "both the identity and the issuer must match"
            );
        }
        let signer = verifier
            .verify(&entry, &artifact_hash, expected(ISSUER))
            .unwrap();
        assert!(
            signer.as_deref() == Some(IDENTITY),
            "Fulcio SAN must be reported as the signer identity"
        );

        let rejected_entry = RekorEntry {
            uuid: "rejected".into(),
            ..make_entry(&cert_pem, bad_sig.to_der().as_bytes(), now)
        };
        let accepted_entry = RekorEntry {
            uuid: "accepted".into(),
            ..entry
        };
        let entries = [rejected_entry, accepted_entry];
        let verified = verifier
            .classify_entries(&entries, &artifact_hash, expected(ISSUER))
            .expect("valid trusted entry after a rejected entry");
        assert!(verified.verified);
        assert_eq!(verified.transparency_log_entry.as_deref(), Some("accepted"));
        assert_eq!(verified.builder_id.as_deref(), Some(IDENTITY));
        assert!(
            verifier
                .classify_entries(&[], &artifact_hash, expected(ISSUER))
                .is_none(),
            "an empty Rekor response has no verification result"
        );

        // Wrong signature over the same valid chain -> unverified.
        let entry = make_entry(&cert_pem, bad_sig.to_der().as_bytes(), now);
        let signer = verifier
            .verify(&entry, &artifact_hash, expected(ISSUER))
            .unwrap();
        let verified = signer.is_some();
        assert!(
            !verified,
            "wrong signature must not verify even on a valid chain"
        );

        // Entry recorded before the certificate existed -> unverified.
        let entry = make_entry(&cert_pem, good_sig.to_der().as_bytes(), 0);
        let signer = verifier
            .verify(&entry, &artifact_hash, expected(ISSUER))
            .unwrap();
        let verified = signer.is_some();
        assert!(
            !verified && signer.is_none(),
            "certificate validity window must gate verification"
        );
    }

    // Immutable upstream fixture, copied byte-for-byte from sigstore/sigstore-go
    // 5845298281875c153f40da081466ca716ff1abc6, pkg/testing/data/sigstoreBundle.json.
    // Blob 314f907ce302717882d21faefa5ed4de55018d0b; raw SHA-256
    // b3f8ae41764e44961cc795d585122560dbd77ef8e5652f202f8adeddcb57d132.
    // This proves captured SET acceptance only, not Merkle inclusion/provenance.
    fn captured_rekor_response() -> HashMap<String, Value> {
        use base64::Engine as _;
        let bundle: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/rekor-sigstore-bundle.json"
        ))
        .unwrap();
        let entry = &bundle["verificationMaterial"]["tlogEntries"][0];
        let log_id = hex::encode(
            base64::engine::general_purpose::STANDARD
                .decode(entry["logId"]["keyId"].as_str().unwrap())
                .unwrap(),
        );
        HashMap::from([(
            "captured".to_string(),
            serde_json::json!({
                "body": entry["canonicalizedBody"],
                "integratedTime": entry["integratedTime"].as_str().unwrap().parse::<u64>().unwrap(),
                "logIndex": entry["logIndex"].as_str().unwrap().parse::<u64>().unwrap(),
                "logID": log_id,
                "verification": {"signedEntryTimestamp": entry["inclusionPromise"]["signedEntryTimestamp"]}
            }),
        )])
    }

    #[tokio::test]
    async fn verify_provenance_keeps_a_rekor_index_hit_unverified() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("fixture listener");
        let address = listener.local_addr().expect("fixture address");
        let index_body = "[\"captured\"]".to_string();
        let entry_body = serde_json::to_string(&captured_rekor_response()).unwrap();
        let server = tokio::spawn(async move {
            for body in [index_body, entry_body] {
                let (mut stream, _) = listener.accept().await.expect("fixture connection");
                let mut request = [0; 2048];
                let bytes_read = stream.read(&mut request).await.expect("read request");
                assert!(bytes_read > 0, "empty request");
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream
                    .write_all(response.as_bytes())
                    .await
                    .expect("fixture response");
            }
        });

        let verifier = SlsaVerifier {
            client: reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("fixture client"),
            rekor_url: format!("http://{address}"),
        };
        let mut artifact = NamedTempFile::new().unwrap();
        use std::io::Write;
        write!(
            artifact,
            "artifact not represented by the captured Rekor entry"
        )
        .unwrap();
        artifact.flush().unwrap();

        let result = verifier
            .verify_provenance(
                artifact.path(),
                None::<&Path>,
                "signer@example.invalid",
                "https://issuer.example.invalid",
            )
            .await
            .expect("a Rekor index hit is descriptive evidence");
        assert!(!result.verified, "an index hit does not verify an artifact");
        assert_eq!(result.slsa_level, SlsaLevel::None);
        assert_eq!(result.transparency_log_entry.as_deref(), Some("captured"));
        server.await.expect("fixture server");
    }

    #[test]
    fn captured_rekor_set_verifies_with_production_pin_and_rejects_tampering() {
        let response = captured_rekor_response();
        let verified = parse_rekor_entry("captured", response.clone()).unwrap();
        assert_eq!(verified.log_index, 6_800_908);
        assert_eq!(verified.integrated_time, 1_668_034_836);
        assert_eq!(
            verified.body,
            response["captured"]["body"].as_str().unwrap()
        );
        for (field, replacement) in [
            ("integratedTime", serde_json::json!(1_668_034_837_u64)),
            ("logIndex", serde_json::json!(6_800_909_u64)),
            ("body", serde_json::json!("YWx0ZXJlZA==")),
            (
                "logID",
                serde_json::json!(
                    "d0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d"
                ),
            ),
        ] {
            let mut tampered = response.clone();
            tampered.get_mut("captured").unwrap()[field] = replacement;
            assert!(
                matches!(
                    parse_rekor_entry("captured", tampered),
                    Err(RekorError::EntrySetVerificationFailed { .. })
                ),
                "unchanged pinned SET must refuse tampered {field}"
            );
        }
        for field in ["body", "logID"] {
            for malformed in ["quote\"", "back\\slash", "non-ASCII-é"] {
                let mut response = captured_rekor_response();
                response.get_mut("captured").unwrap()[field] = serde_json::json!(malformed);
                assert!(
                    matches!(
                        parse_rekor_entry("captured", response),
                        Err(RekorError::EntrySetMalformed { .. })
                    ),
                    "malformed {field} must be refused before signature verification"
                );
            }
        }
    }

    #[test]
    fn rekor_safe_integer_boundaries_preserve_bytes_and_refuse_out_of_domain_fields() {
        const MAX: u64 = 9_007_199_254_740_991;
        for (index, time) in [(0, 0), (MAX, 0), (0, MAX), (MAX, MAX)] {
            assert_eq!(
                canonical_set_payload("ab", index, time, "YQ=="),
                Some(format!(
                    "{{\"body\":\"YQ==\",\"integratedTime\":{time},\"logID\":\"ab\",\"logIndex\":{index}}}"
                ))
            );
        }
        for field in ["logIndex", "integratedTime"] {
            for value in [MAX + 1, MAX + 2, u64::MAX] {
                let (index, time) = if field == "logIndex" {
                    (value, 0)
                } else {
                    (0, value)
                };
                assert!(canonical_set_payload("ab", index, time, "YQ==").is_none());
                let mut response = captured_rekor_response();
                response.get_mut("captured").unwrap()[field] = serde_json::json!(value);
                assert!(
                    matches!(
                        parse_rekor_entry("captured", response),
                        Err(RekorError::EntrySetMalformed { .. })
                    ),
                    "out-of-domain {field}={value} must be a typed refusal"
                );
            }
        }
    }

    fn policy_certificate_params(role: &str) -> rcgen::CertificateParams {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
            KeyUsagePurpose, SanType,
        };
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.distinguished_name.push(DnType::CommonName, role);
        if role == "leaf" {
            params.subject_alt_names = vec![SanType::Rfc822Name(
                "signer@example.com".try_into().unwrap(),
            )];
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        } else {
            params.is_ca = IsCa::Ca(BasicConstraints::Constrained(u8::from(role == "root")));
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        }
        params
    }

    fn signed_policy_chain(
        root_params: rcgen::CertificateParams,
        intermediate_params: Option<rcgen::CertificateParams>,
        leaf_params: rcgen::CertificateParams,
    ) -> (rcgen::Certificate, String, String) {
        let root_key = rcgen::KeyPair::generate().unwrap();
        let root = root_params.self_signed(&root_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        if let Some(params) = intermediate_params {
            let intermediate_key = rcgen::KeyPair::generate().unwrap();
            let intermediate = params
                .signed_by(&intermediate_key, &root, &root_key)
                .unwrap();
            let leaf = leaf_params
                .signed_by(&leaf_key, &intermediate, &intermediate_key)
                .unwrap();
            (leaf, root.pem(), intermediate.pem())
        } else {
            let leaf = leaf_params.signed_by(&leaf_key, &root, &root_key).unwrap();
            (leaf, root.pem(), String::new())
        }
    }

    fn assert_policy_chain(chain: &(rcgen::Certificate, String, String), expected: bool) {
        let identity =
            verify_fulcio_chain(chain.0.der(), 1_700_000_000, &[chain.1.as_str()], &chain.2);
        assert_eq!(
            identity.as_deref(),
            expected.then_some("signer@example.com")
        );
    }

    fn policy_extension(oid: &[u64], content: Vec<u8>, critical: bool) -> rcgen::CustomExtension {
        let mut extension = rcgen::CustomExtension::from_oid_content(oid, content);
        extension.set_criticality(critical);
        extension
    }

    #[test]
    fn fulcio_signed_chains_enforce_present_role_key_usage() {
        for role in ["leaf", "intermediate", "root"] {
            for usage in [None, Some(true), Some(false)] {
                let mut root = policy_certificate_params("root");
                let mut intermediate = policy_certificate_params("intermediate");
                let mut leaf = policy_certificate_params("leaf");
                let selected = match role {
                    "root" => &mut root,
                    "intermediate" => &mut intermediate,
                    _ => &mut leaf,
                };
                selected.key_usages = match usage {
                    None => Vec::new(),
                    Some(true) if role == "leaf" => vec![rcgen::KeyUsagePurpose::DigitalSignature],
                    Some(true) => vec![rcgen::KeyUsagePurpose::KeyCertSign],
                    Some(false) => vec![rcgen::KeyUsagePurpose::KeyEncipherment],
                };
                assert_policy_chain(
                    &signed_policy_chain(root, Some(intermediate), leaf),
                    usage != Some(false),
                );
            }
        }
    }

    #[test]
    fn fulcio_signed_chains_refuse_unhandled_critical_extensions_by_selected_role() {
        for role in ["leaf", "intermediate", "root"] {
            for critical in [false, true] {
                for (oid, content) in [
                    (vec![1, 2, 3, 4], vec![0x05, 0x00]),
                    // Valid CertificatePolicies, recognized but not enforced.
                    (
                        vec![2, 5, 29, 32],
                        vec![0x30, 0x07, 0x30, 0x05, 0x06, 0x03, 0x2a, 0x03, 0x04],
                    ),
                ] {
                    let mut root = policy_certificate_params("root");
                    let mut intermediate = policy_certificate_params("intermediate");
                    let mut leaf = policy_certificate_params("leaf");
                    let selected = match role {
                        "root" => &mut root,
                        "intermediate" => &mut intermediate,
                        _ => &mut leaf,
                    };
                    selected
                        .custom_extensions
                        .push(policy_extension(&oid, content, critical));
                    assert_policy_chain(
                        &signed_policy_chain(root, Some(intermediate), leaf),
                        !critical,
                    );
                }
            }
        }
    }

    #[test]
    fn fulcio_signed_chains_refuse_malformed_and_duplicate_extensions() {
        for role in ["leaf", "intermediate", "root"] {
            for duplicate in [false, true] {
                let mut root = policy_certificate_params("root");
                let mut intermediate = policy_certificate_params("intermediate");
                let mut leaf = policy_certificate_params("leaf");
                let selected = match role {
                    "root" => &mut root,
                    "intermediate" => &mut intermediate,
                    _ => &mut leaf,
                };
                let content = if duplicate {
                    vec![0x03, 0x02, 0x00, 0x84]
                } else {
                    vec![0xff]
                };
                if !duplicate {
                    selected.key_usages.clear();
                }
                selected
                    .custom_extensions
                    .push(policy_extension(&[2, 5, 29, 15], content, true));
                assert_policy_chain(&signed_policy_chain(root, Some(intermediate), leaf), false);
            }
        }
    }

    #[test]
    fn fulcio_supported_critical_leaf_extensions_and_unsupported_issuer_eku() {
        let mut leaf = policy_certificate_params("leaf");
        leaf.subject_alt_names.clear();
        leaf.extended_key_usages.clear();
        let email = b"signer@example.com";
        let mut san = vec![
            0x30,
            u8::try_from(email.len() + 2).unwrap(),
            0x81,
            u8::try_from(email.len()).unwrap(),
        ];
        san.extend_from_slice(email);
        let eku = vec![
            0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03,
        ];
        leaf.custom_extensions
            .push(policy_extension(&[2, 5, 29, 17], san, true));
        leaf.custom_extensions
            .push(policy_extension(&[2, 5, 29, 37], eku.clone(), true));
        assert_policy_chain(
            &signed_policy_chain(
                policy_certificate_params("root"),
                Some(policy_certificate_params("intermediate")),
                leaf,
            ),
            true,
        );
        for role in ["root", "intermediate"] {
            for critical in [false, true] {
                let mut root = policy_certificate_params("root");
                let mut intermediate = policy_certificate_params("intermediate");
                let selected = if role == "root" {
                    &mut root
                } else {
                    &mut intermediate
                };
                selected.custom_extensions.push(policy_extension(
                    &[2, 5, 29, 37],
                    eku.clone(),
                    critical,
                ));
                assert_policy_chain(
                    &signed_policy_chain(
                        root,
                        Some(intermediate),
                        policy_certificate_params("leaf"),
                    ),
                    !critical,
                );
            }
        }
    }

    #[test]
    fn fulcio_fixed_topology_path_lengths_roles_and_unselected_roots() {
        let mut root_zero = policy_certificate_params("root");
        root_zero.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        let direct =
            signed_policy_chain(root_zero.clone(), None, policy_certificate_params("leaf"));
        assert_policy_chain(&direct, true);
        assert_policy_chain(
            &signed_policy_chain(
                root_zero,
                Some(policy_certificate_params("intermediate")),
                policy_certificate_params("leaf"),
            ),
            false,
        );
        let valid = signed_policy_chain(
            policy_certificate_params("root"),
            Some(policy_certificate_params("intermediate")),
            policy_certificate_params("leaf"),
        );
        assert_policy_chain(&valid, true);
        for role in ["leaf", "intermediate", "root"] {
            let mut root = policy_certificate_params("root");
            let mut intermediate = policy_certificate_params("intermediate");
            let mut leaf = policy_certificate_params("leaf");
            let selected = match role {
                "root" => &mut root,
                "intermediate" => &mut intermediate,
                _ => &mut leaf,
            };
            selected.is_ca = if role == "leaf" {
                rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained)
            } else {
                rcgen::IsCa::ExplicitNoCa
            };
            assert_policy_chain(&signed_policy_chain(root, Some(intermediate), leaf), false);
        }
        let mut invalid_root = policy_certificate_params("root");
        invalid_root.custom_extensions.push(policy_extension(
            &[1, 2, 3, 4],
            vec![0x05, 0x00],
            true,
        ));
        let invalid_pem = invalid_root
            .self_signed(&rcgen::KeyPair::generate().unwrap())
            .unwrap()
            .pem();
        for roots in [
            [invalid_pem.as_str(), valid.1.as_str()],
            [valid.1.as_str(), invalid_pem.as_str()],
        ] {
            assert_eq!(
                verify_fulcio_chain(valid.0.der(), 1_700_000_000, &roots, &valid.2).as_deref(),
                Some("signer@example.com")
            );
        }
    }

    #[test]
    fn pinned_fulcio_issuer_extensions_fit_the_fixed_topology_policy() {
        use x509_parser::prelude::*;
        for (pem, count) in [(FULCIO_ROOT_PEM, 1), (FULCIO_INTERMEDIATE_PEM, 0)] {
            let der = decode_pem_body(pem, "CERTIFICATE").unwrap();
            let (_, certificate) = X509Certificate::from_der(&der).unwrap();
            assert!(fulcio_extensions_permit_role(&certificate, Some(count)));
        }
    }

    #[test]
    fn pinned_fulcio_p384_certificate_signature_rejects_tampering() {
        use x509_parser::prelude::*;

        let root_der = decode_pem_body(FULCIO_ROOT_PEM, "CERTIFICATE").unwrap();
        let intermediate_der = decode_pem_body(FULCIO_INTERMEDIATE_PEM, "CERTIFICATE").unwrap();
        let (_, root) = X509Certificate::from_der(&root_der).unwrap();
        let (_, intermediate) = X509Certificate::from_der(&intermediate_der).unwrap();
        let tbs = intermediate.tbs_certificate.as_ref();
        let signature = intermediate.signature_value.data.as_ref();
        let algorithm_oid = intermediate.signature_algorithm.algorithm.to_string();
        assert_eq!(algorithm_oid, "1.2.840.10045.4.3.3");
        assert!(verify_x509_signature(
            root.public_key().raw,
            tbs,
            signature,
            &algorithm_oid,
        ));

        let mut tampered_tbs = tbs.to_vec();
        tampered_tbs[0] ^= 1;
        for (spki, message, sig, oid) in [
            (
                root.public_key().raw,
                tampered_tbs.as_slice(),
                signature,
                algorithm_oid.as_str(),
            ),
            (
                intermediate.public_key().raw,
                tbs,
                signature,
                algorithm_oid.as_str(),
            ),
            (&[][..], tbs, signature, algorithm_oid.as_str()),
            (
                root.public_key().raw,
                tbs,
                &signature[..signature.len() - 1],
                algorithm_oid.as_str(),
            ),
            (root.public_key().raw, tbs, signature, "1.2.840.10045.4.3.2"),
            (root.public_key().raw, tbs, signature, "1.2.3.4"),
        ] {
            assert!(!verify_x509_signature(spki, message, sig, oid));
        }
    }

    #[test]
    fn rekor_set_signature_over_canonical_form_roundtrips() {
        use p256::ecdsa::signature::Signer as _;

        let log_id = "c0d23d6ad406973f9559f3ba2d1ca01f";
        let body = "aGVsbG8="; // base64
        let canonical = canonical_set_payload(log_id, 12, 1_700_000_000, body).unwrap();
        // RFC 8785 form: keys sorted, no whitespace.
        assert_eq!(
            canonical,
            "{\"body\":\"aGVsbG8=\",\"integratedTime\":1700000000,\"logID\":\"c0d23d6ad406973f9559f3ba2d1ca01f\",\"logIndex\":12}"
        );

        let signing = p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap();
        let key = signing.verifying_key();
        let signature: p256::ecdsa::Signature = signing.sign(canonical.as_bytes());
        let sig_der = signature.to_der();

        assert!(
            verify_set_signature(canonical.as_bytes(), sig_der.as_bytes(), key),
            "a valid ECDSA P-256 DER signature over the canonical form must verify"
        );
        // Tampered canonical bytes (one body character) must not verify.
        let tampered_body = canonical_set_payload(log_id, 12, 1_700_000_000, "aGVsbG9f").unwrap();
        assert!(
            !verify_set_signature(tampered_body.as_bytes(), sig_der.as_bytes(), key),
            "a tampered body must fail SET verification"
        );
        // Tampered integratedTime must not verify.
        let tampered_time = canonical_set_payload(log_id, 12, 1_700_000_001, body).unwrap();
        assert!(
            !verify_set_signature(tampered_time.as_bytes(), sig_der.as_bytes(), key),
            "a tampered integratedTime must fail SET verification"
        );
        // Tampered logID must not verify.
        let tampered_log = canonical_set_payload("deadbeef", 12, 1_700_000_000, body).unwrap();
        assert!(
            !verify_set_signature(tampered_log.as_bytes(), sig_der.as_bytes(), key),
            "a tampered logID must fail SET verification"
        );
        // Wrong key must not verify.
        let other = p256::ecdsa::SigningKey::from_slice(&[11u8; 32]).unwrap();
        assert!(
            !verify_set_signature(
                canonical.as_bytes(),
                sig_der.as_bytes(),
                other.verifying_key()
            ),
            "a signature from a different key must fail SET verification"
        );
        // Truncated DER signature must not verify.
        let der = sig_der.as_bytes();
        assert!(!verify_set_signature(
            canonical.as_bytes(),
            &der[..der.len() - 1],
            key
        ));
        // Non-DER garbage must not verify.
        assert!(!verify_set_signature(canonical.as_bytes(), &[0u8; 64], key));
    }

    /// Build a single-entry Rekor response map with a SET signed by the
    /// given P-256 signing key over the canonical form of the entry.
    fn rekor_response_with_set(
        uuid: &str,
        log_id: &str,
        log_index: u64,
        integrated_time: u64,
        body: &str,
        signing: &p256::ecdsa::SigningKey,
    ) -> HashMap<String, serde_json::Value> {
        use base64::Engine as _;
        use p256::ecdsa::signature::Signer as _;
        let canonical = canonical_set_payload(log_id, log_index, integrated_time, body).unwrap();
        let set: p256::ecdsa::Signature = signing.sign(canonical.as_bytes());
        HashMap::from([(
            uuid.to_string(),
            serde_json::json!({
                "body": body,
                "integratedTime": integrated_time,
                "logID": log_id,
                "logIndex": log_index,
                "verification": {
                    "signedEntryTimestamp":
                        base64::engine::general_purpose::STANDARD.encode(set.to_der().as_bytes())
                }
            }),
        )])
    }

    #[test]
    fn rekor_entry_without_signed_entry_timestamp_is_refused() {
        let mut no_verification = HashMap::new();
        no_verification.insert(
            "abc".to_string(),
            serde_json::json!({
                "logIndex": 1,
                "integratedTime": 2,
                "logID": "c0d23d6ad406973f9559f3ba2d1ca01f",
                "body": "aGVsbG8="
            }),
        );
        let err =
            parse_rekor_entry("abc", no_verification).expect_err("missing SET must be refused");
        assert!(
            matches!(
                err,
                RekorError::EntryMissingField {
                    field: "verification.signedEntryTimestamp",
                    ..
                }
            ),
            "got: {err}"
        );

        let mut no_set = HashMap::new();
        no_set.insert(
            "abc".to_string(),
            serde_json::json!({
                "logIndex": 1,
                "integratedTime": 2,
                "logID": "c0d23d6ad406973f9559f3ba2d1ca01f",
                "body": "aGVsbG8=",
                "verification": {}
            }),
        );
        let err = parse_rekor_entry("abc", no_set).expect_err("missing SET must be refused");
        assert!(
            matches!(
                err,
                RekorError::EntryMissingField {
                    field: "verification.signedEntryTimestamp",
                    ..
                }
            ),
            "got: {err}"
        );
    }

    #[test]
    fn rekor_entry_with_invalid_set_signature_is_rejected() {
        // A self-made key is NOT the pinned Rekor key, so even a well-formed,
        // self-consistent SET must be rejected by the pinned-key path.
        let signing = p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap();
        let response = rekor_response_with_set(
            "abc",
            "c0d23d6ad406973f9559f3ba2d1ca01f",
            12,
            1_700_000_000,
            "aGVsbG8=",
            &signing,
        );
        let err = parse_rekor_entry("abc", response).expect_err("foreign-key SET must be rejected");
        assert!(
            matches!(err, RekorError::EntrySetVerificationFailed { .. }),
            "got: {err}"
        );
    }

    #[test]
    fn rekor_entry_with_tampered_body_is_rejected() {
        // Sign a valid SET, then tamper with the body: even if the signature
        // came from the pinned key, the tampered canonical bytes must fail.
        let signing = p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap();
        let mut response = rekor_response_with_set(
            "abc",
            "c0d23d6ad406973f9559f3ba2d1ca01f",
            12,
            1_700_000_000,
            "aGVsbG8=",
            &signing,
        );
        response
            .get_mut("abc")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("body".to_string(), serde_json::json!("YWx0ZXJlZA=="));
        // The pinned key rejects first (foreign signature); a foreign-key
        // tampered body can never slip through either way.
        let err = parse_rekor_entry("abc", response)
            .expect_err("tampered body with foreign SET must be rejected");
        assert!(
            matches!(err, RekorError::EntrySetVerificationFailed { .. }),
            "got: {err}"
        );

        // Prove tampering alone is fatal: verify the ORIGINAL canonical bytes
        // against a signature made over TAMPERED canonical bytes.
        let key = signing.verifying_key();
        let original = canonical_set_payload(
            "c0d23d6ad406973f9559f3ba2d1ca01f",
            12,
            1_700_000_000,
            "aGVsbG8=",
        )
        .unwrap();
        let tampered = canonical_set_payload(
            "c0d23d6ad406973f9559f3ba2d1ca01f",
            12,
            1_700_000_000,
            "YWx0ZXJlZA==",
        )
        .unwrap();
        use p256::ecdsa::signature::Signer as _;
        let sig_over_tampered: p256::ecdsa::Signature = signing.sign(tampered.as_bytes());
        assert!(
            !verify_set_signature(
                original.as_bytes(),
                sig_over_tampered.to_der().as_bytes(),
                key
            ),
            "signature over tampered bytes must not verify over the original"
        );
    }

    #[test]
    fn rekor_entry_with_malformed_set_base64_is_refused() {
        let mut bad = HashMap::new();
        bad.insert(
            "abc".to_string(),
            serde_json::json!({
                "logIndex": 1,
                "integratedTime": 2,
                "logID": "c0d23d6ad406973f9559f3ba2d1ca01f",
                "body": "aGVsbG8=",
                "verification": {"signedEntryTimestamp": "!!!not-base64!!!"}
            }),
        );
        let err = parse_rekor_entry("abc", bad).expect_err("malformed SET base64 must be refused");
        assert!(
            matches!(err, RekorError::EntrySetMalformed { .. }),
            "got: {err}"
        );
    }

    /// The canonical bytes are built by raw `format!` interpolation, so a
    /// value that is not hex (logID) / not standard base64 (body) must be
    /// refused at runtime, not only under `debug_assert!` (stripped in
    /// release). Otherwise a body containing `"` splices extra JSON keys into
    /// the payload the SET is checked against.
    #[test]
    fn canonical_set_payload_rejects_non_base64_body_and_non_hex_log_id() {
        let log_id = "c0d23d6ad406973f9559f3ba2d1ca01f";
        // Quote-injecting body would splice duplicate keys into the template.
        // This tests input refusal, not acceptance of a pinned-key signature.
        assert!(
            canonical_set_payload(
                log_id,
                12,
                1_700_000_000,
                "aGVsbG8=\",\"integratedTime\":0,\"x"
            )
            .is_none(),
            "a body containing a double quote must be rejected"
        );
        assert!(
            canonical_set_payload(log_id, 12, 1_700_000_000, "aG\\s=\"b").is_none(),
            "a body containing a backslash must be rejected"
        );
        assert!(
            canonical_set_payload(log_id, 12, 1_700_000_000, "aGVsbG8=?").is_none(),
            "a body containing a non-base64 character must be rejected"
        );
        // Same for the logID slot.
        assert!(
            canonical_set_payload("deadbeef\", \"x\": 1", 12, 1_700_000_000, "aGVsbG8=").is_none(),
            "a non-hex logID must be rejected"
        );
        // Valid inputs are byte-identical to the pre-fix template output.
        let body = "aGVsbG8=";
        assert_eq!(
            canonical_set_payload(log_id, 12, 1_700_000_000, body),
            Some("{\"body\":\"aGVsbG8=\",\"integratedTime\":1700000000,\"logID\":\"c0d23d6ad406973f9559f3ba2d1ca01f\",\"logIndex\":12}".to_string())
        );
        // A padded base64 body with `+`/`/` and an empty body are still accepted.
        assert_eq!(
            canonical_set_payload(log_id, 1, 2, "a+b/c=="),
            Some("{\"body\":\"a+b/c==\",\"integratedTime\":2,\"logID\":\"c0d23d6ad406973f9559f3ba2d1ca01f\",\"logIndex\":1}".to_string())
        );
        assert_eq!(
            canonical_set_payload(log_id, 1, 2, ""),
            Some("{\"body\":\"\",\"integratedTime\":2,\"logID\":\"c0d23d6ad406973f9559f3ba2d1ca01f\",\"logIndex\":1}".to_string())
        );
    }

    /// A quote-injecting body must be refused before signature verification.
    /// AAAA is three zero bytes, not a genuine DER SET signature; this test
    /// checks validation order only.
    #[test]
    fn rekor_entry_with_quote_injecting_body_is_refused() {
        let mut bad = HashMap::new();
        bad.insert(
            "abc".to_string(),
            serde_json::json!({
                "logIndex": 1,
                "integratedTime": 2,
                "logID": "c0d23d6ad406973f9559f3ba2d1ca01f",
                "body": "aGVsbG8=\",\"integratedTime\":1700000000,\"x",
                "verification": {"signedEntryTimestamp": "AAAA"}
            }),
        );
        let err = parse_rekor_entry("abc", bad)
            .expect_err("a body that splices JSON into the canonical form must be refused");
        assert!(
            matches!(err, RekorError::EntrySetMalformed { .. }),
            "got: {err}"
        );
    }

    #[tokio::test]
    async fn rekor_uuid_injection_and_invalid_artifact_hash_are_rejected_before_network() {
        let verifier = SlsaVerifier {
            client: reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("client"),
            rekor_url: "http://127.0.0.1:1".to_string(),
        };
        let oversized = "a".repeat(129);
        for (case_index, untrusted_entry_id) in [
            "",
            "../log/publicKey",
            "abc/../../etc/passwd",
            "abc?query=1",
            "abc#fragment",
            "abc%2fdef",
            oversized.as_str(),
        ]
        .into_iter()
        .enumerate()
        {
            let err = verifier
                .get_rekor_entry(untrusted_entry_id)
                .await
                .expect_err("malformed Rekor entry ID must be rejected before HTTP request");
            assert!(
                matches!(err, SlsaError::RekorEntryJson { .. }),
                "case {case_index} got: {err}"
            );
        }

        let bad_hex = "g".repeat(64);
        let too_long = "a".repeat(65);
        for (case_index, malformed_digest) in ["", "deadbeef", bad_hex.as_str(), too_long.as_str()]
            .into_iter()
            .enumerate()
        {
            let err = verifier
                .query_rekor(malformed_digest)
                .await
                .expect_err("non-64-hex artifact digest must fail before HTTP request");
            assert!(
                matches!(err, SlsaError::InvalidArtifactHash),
                "case {case_index} got: {err}"
            );
        }
    }

    #[test]
    fn rekor_entry_rejects_non_sha256_algorithm_and_non_utf8_public_key() {
        use base64::Engine as _;
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let hash = "a".repeat(64);

        let wrong_alg = serde_json::json!({
            "kind": "hashedrekord",
            "spec": {
                "data": {"hash": {"algorithm": "sha512", "value": hash}},
                "signature": {
                    "content": b64(b"sig"),
                    "publicKey": {"content": b64(b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----")}
                }
            }
        });
        let entry = RekorEntry {
            uuid: "alg".into(),
            log_index: 1,
            integrated_time: 1_700_000_000,
            body: b64(wrong_alg.to_string().as_bytes()),
        };
        assert!(verify_test_rekor_entry(&entry, &hash).unwrap().is_none());

        let bad_utf8_key = serde_json::json!({
            "kind": "hashedrekord",
            "spec": {
                "data": {"hash": {"algorithm": "sha256", "value": hash}},
                "signature": {
                    "content": b64(b"sig"),
                    "publicKey": {"content": b64(&[0xff, 0xfe, 0xfd])}
                }
            }
        });
        let entry = RekorEntry {
            uuid: "utf8".into(),
            log_index: 1,
            integrated_time: 1_700_000_000,
            body: b64(bad_utf8_key.to_string().as_bytes()),
        };
        assert!(matches!(
            verify_test_rekor_entry(&entry, &hash),
            Err(SlsaError::SignatureMalformed)
        ));
    }

    #[test]
    fn verify_digest_supports_p384_prehash_and_rejects_mismatched_digest() {
        use p384::ecdsa::signature::hazmat::PrehashSigner as _;
        use p384::pkcs8::EncodePublicKey as _;

        let signing = p384::ecdsa::SigningKey::from_slice(&[7u8; 48]).unwrap();
        let spki_der = signing
            .verifying_key()
            .to_public_key_der()
            .expect("p384 spki der");
        let digest: [u8; 32] = sha2::Sha256::digest(b"p384 artifact payload").into();
        let sig: p384::ecdsa::Signature = signing.sign_prehash(&digest).unwrap();
        let sig_der = sig.to_der();

        assert!(SlsaVerifier::verify_digest(
            spki_der.as_bytes(),
            &digest,
            sig_der.as_bytes(),
        ));
        let other_digest: [u8; 32] = sha2::Sha256::digest(b"other payload").into();
        assert!(!SlsaVerifier::verify_digest(
            spki_der.as_bytes(),
            &other_digest,
            sig_der.as_bytes(),
        ));
    }

    #[test]
    fn merkle_inclusion_proof_verifies_rfc6962_and_rejects_tampering() {
        use base64::Engine as _;
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);

        // Tree of 5 leaves: d0..d4
        // h01 = H(0x01 || h0 || h1), h23 = H(0x01 || h2 || h3)
        // h03 = H(0x01 || h01 || h23), root = H(0x01 || h03 || h4)
        let leaves = [b"leaf0", b"leaf1", b"leaf2", b"leaf3", b"leaf4"];
        let h: Vec<[u8; 32]> = leaves.iter().map(|l| merkle_leaf_hash(*l)).collect();
        let h01 = merkle_interior_hash(&h[0], &h[1]);
        let h23 = merkle_interior_hash(&h[2], &h[3]);
        let h03 = merkle_interior_hash(&h01, &h23);
        let root5 = merkle_interior_hash(&h03, &h[4]);
        let root5_hex = hex::encode(root5);

        // Single-leaf tree
        verify_merkle_inclusion_proof(&b64(leaves[0]), 0, 1, &[], &hex::encode(h[0]))
            .expect("single-leaf tree proof");

        // Index 2 in 5-leaf tree: siblings [h3, h01, h4]
        let proof_idx2 = vec![hex::encode(h[3]), hex::encode(h01), hex::encode(h[4])];
        verify_merkle_inclusion_proof(&b64(leaves[2]), 2, 5, &proof_idx2, &root5_hex)
            .expect("valid inclusion proof at index 2");

        // Index 4 (rightmost border node) in 5-leaf tree: sibling [h03]
        let proof_idx4 = vec![hex::encode(h03)];
        verify_merkle_inclusion_proof(&b64(leaves[4]), 4, 5, &proof_idx4, &root5_hex)
            .expect("valid inclusion proof at rightmost border index 4");

        // Tampered leaf must fail
        assert!(matches!(
            verify_merkle_inclusion_proof(&b64(b"tampered"), 2, 5, &proof_idx2, &root5_hex),
            Err(RekorError::InclusionProofInvalid { .. })
        ));

        // Tampered sibling must fail
        let mut bad_siblings = proof_idx2.clone();
        bad_siblings[1] = "0".repeat(64);
        assert!(matches!(
            verify_merkle_inclusion_proof(&b64(leaves[2]), 2, 5, &bad_siblings, &root5_hex),
            Err(RekorError::InclusionProofInvalid { .. })
        ));

        // Out-of-bounds index, zero tree_size, extra/missing hashes must fail
        assert!(matches!(
            verify_merkle_inclusion_proof(&b64(leaves[0]), 5, 5, &proof_idx4, &root5_hex),
            Err(RekorError::InclusionProofInvalid { .. })
        ));
        assert!(matches!(
            verify_merkle_inclusion_proof(&b64(leaves[0]), 0, 0, &[], &root5_hex),
            Err(RekorError::InclusionProofInvalid { .. })
        ));
        let mut extra = proof_idx4;
        extra.push(hex::encode(h[0]));
        assert!(matches!(
            verify_merkle_inclusion_proof(&b64(leaves[4]), 4, 5, &extra, &root5_hex),
            Err(RekorError::InclusionProofInvalid { .. })
        ));
        assert!(matches!(
            verify_merkle_inclusion_proof(&b64(leaves[2]), 2, 5, &proof_idx2[..2], &root5_hex),
            Err(RekorError::InclusionProofInvalid { .. })
        ));

        // Helper: sign a C2SP checkpoint note with a test Rekor ECDSA P-256 key.
        let sign_cp =
            |origin: &str, size: u64, root: &[u8; 32], key: &p256::ecdsa::SigningKey| -> String {
                use p256::ecdsa::signature::Signer as _;
                let note = format!("{origin}\n{size}\n{}\n", b64(root));
                let hint = rekor_checkpoint_key_hint(key.verifying_key()).unwrap();
                let sig: p256::ecdsa::Signature = key.sign(note.as_bytes());
                let mut raw = Vec::with_capacity(4 + sig.to_der().as_bytes().len());
                raw.extend_from_slice(&hint);
                raw.extend_from_slice(sig.to_der().as_bytes());
                format!("{note}\n\u{2014} rekor.sigstore.dev {}\n", b64(&raw))
            };
        let cp_key = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let wrong_cp_key = p256::ecdsa::SigningKey::from_slice(&[8u8; 32]).unwrap();

        // Checkpoint cross-check: valid signed note vs mismatched root, unsigned, wrong key
        let good_cp = sign_cp("rekor.sigstore.dev - 123", 5, &root5, &cp_key);
        verify_checkpoint_matches_root(&good_cp, 5, &root5_hex, cp_key.verifying_key(), "u")
            .expect("valid signed checkpoint");
        let bad_root_cp = sign_cp("rekor.sigstore.dev - 123", 5, &[0u8; 32], &cp_key);
        assert!(matches!(
            verify_checkpoint_matches_root(
                &bad_root_cp,
                5,
                &root5_hex,
                cp_key.verifying_key(),
                "u"
            ),
            Err(RekorError::InclusionProofInvalid { .. })
        ));
        let unsigned_cp = format!(
            "rekor.sigstore.dev - 123\n5\n{}\n\n\u{2014} rekor sig\n",
            b64(&root5)
        );
        assert!(matches!(
            verify_checkpoint_matches_root(
                &unsigned_cp,
                5,
                &root5_hex,
                cp_key.verifying_key(),
                "u"
            ),
            Err(RekorError::InclusionProofInvalid { .. })
        ));
        let wrong_key_cp = sign_cp("rekor.sigstore.dev - 123", 5, &root5, &wrong_cp_key);
        assert!(matches!(
            verify_checkpoint_matches_root(
                &wrong_key_cp,
                5,
                &root5_hex,
                cp_key.verifying_key(),
                "u"
            ),
            Err(RekorError::InclusionProofInvalid { .. })
        ));
        let malformed_sig_lines = format!(
            "rekor.sigstore.dev - 123\n5\n{}\n\nnot-a-sig\n\u{2014} nospace\n\u{2014}  bad\n\u{2014} rekor !!!\n",
            b64(&root5)
        );
        assert!(matches!(
            verify_checkpoint_matches_root(
                &malformed_sig_lines,
                5,
                &root5_hex,
                cp_key.verifying_key(),
                "u"
            ),
            Err(RekorError::InclusionProofInvalid { .. })
        ));
    }

    #[test]
    fn intoto_and_dsse_rekor_entries_verify_subject_and_reject_mismatch() {
        use base64::Engine as _;
        use p256::ecdsa::signature::hazmat::PrehashSigner as _;
        use p256::pkcs8::DecodePrivateKey as _;
        use rcgen::{CertificateParams, CustomExtension, ExtendedKeyUsagePurpose, KeyPair};

        const IDENTITY: &str = "builder@example.invalid";
        const ISSUER: &str = "https://token.actions.githubusercontent.com";
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);

        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();

        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf_params = CertificateParams::new(Vec::new()).unwrap();
        leaf_params.subject_alt_names =
            vec![rcgen::SanType::Rfc822Name(IDENTITY.try_into().unwrap())];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
        leaf_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        let mut issuer_der = vec![0x0c, u8::try_from(ISSUER.len()).unwrap()];
        issuer_der.extend_from_slice(ISSUER.as_bytes());
        leaf_params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 57264, 1, 8],
                issuer_der,
            ));
        let leaf = leaf_params.signed_by(&leaf_key, &ca, &ca_key).unwrap();

        let artifact_hash = hex::encode(Sha256::digest(b"intoto artifact bytes"));
        let statement = serde_json::json!({
            "_type": "https://in-toto.io/Statement/v0.1",
            "subject": [{"name": "pkg.tar.zst", "digest": {"sha256": artifact_hash}}],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {}
        });
        let payload_bytes = statement.to_string().into_bytes();
        let payload_type = "application/vnd.in-toto+json";
        let pae = dsse_pae(payload_type, &payload_bytes);
        let pae_digest = Sha256::digest(&pae);
        let signing = p256::ecdsa::SigningKey::from_pkcs8_der(&leaf_key.serialize_der()).unwrap();
        let sig: p256::ecdsa::Signature = signing.sign_prehash(&pae_digest).unwrap();
        let payload_hash = hex::encode(Sha256::digest(&payload_bytes));

        let ca_pem = ca.pem();
        let roots = [ca_pem.as_str()];
        let verifier = TestRekorVerifier {
            fulcio_roots: &roots,
        };
        let expected = ExpectedSigner {
            identity: IDENTITY,
            issuer: ISSUER,
        };
        let now = u64::try_from(jiff::Timestamp::now().as_second()).unwrap();

        // intoto v0.0.2 entry
        let intoto_body = serde_json::json!({
            "kind": "intoto",
            "apiVersion": "0.0.2",
            "spec": {
                "content": {
                    "envelope": {
                        "payloadType": payload_type,
                        "payload": b64(&payload_bytes),
                        "signatures": [{
                            "publicKey": b64(leaf.pem().as_bytes()),
                            "sig": b64(sig.to_der().as_bytes())
                        }]
                    },
                    "payloadHash": {"algorithm": "sha256", "value": payload_hash}
                }
            }
        });
        let intoto_entry = RekorEntry {
            uuid: "intoto-1".into(),
            log_index: 1,
            integrated_time: now,
            body: b64(intoto_body.to_string().as_bytes()),
        };
        assert_eq!(
            verifier
                .verify(&intoto_entry, &artifact_hash, expected)
                .unwrap()
                .as_deref(),
            Some(IDENTITY)
        );
        assert!(
            verifier
                .verify(&intoto_entry, &"0".repeat(64), expected)
                .unwrap()
                .is_none(),
            "intoto subject digest mismatch must not verify"
        );

        // dsse v0.0.1 entry
        let dsse_body = serde_json::json!({
            "kind": "dsse",
            "apiVersion": "0.0.1",
            "spec": {
                "envelope": {
                    "payloadType": payload_type,
                    "payload": b64(&payload_bytes)
                },
                "payloadHash": {"algorithm": "sha256", "value": payload_hash},
                "signatures": [{
                    "verifier": b64(leaf.pem().as_bytes()),
                    "signature": b64(sig.to_der().as_bytes())
                }]
            }
        });
        let dsse_entry = RekorEntry {
            uuid: "dsse-1".into(),
            log_index: 2,
            integrated_time: now,
            body: b64(dsse_body.to_string().as_bytes()),
        };
        assert_eq!(
            verifier
                .verify(&dsse_entry, &artifact_hash, expected)
                .unwrap()
                .as_deref(),
            Some(IDENTITY)
        );
        assert!(
            verifier
                .verify(&dsse_entry, &"f".repeat(64), expected)
                .unwrap()
                .is_none(),
            "dsse subject digest mismatch must not verify"
        );
    }

    #[test]
    fn offline_sigstore_bundle_verifies_and_rejects_mismatch_or_bad_proof() {
        use base64::Engine as _;
        use p256::ecdsa::signature::Signer as _;
        use p256::ecdsa::signature::hazmat::PrehashSigner as _;
        use p256::pkcs8::DecodePrivateKey as _;
        use rcgen::{CertificateParams, CustomExtension, ExtendedKeyUsagePurpose, KeyPair};
        use x509_parser::prelude::FromDer as _;

        const IDENTITY: &str = "release@example.invalid";
        const ISSUER: &str = "https://token.actions.githubusercontent.com";
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);

        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();

        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf_params = CertificateParams::new(Vec::new()).unwrap();
        leaf_params.subject_alt_names =
            vec![rcgen::SanType::Rfc822Name(IDENTITY.try_into().unwrap())];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
        leaf_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        let mut issuer_der = vec![0x0c, u8::try_from(ISSUER.len()).unwrap()];
        issuer_der.extend_from_slice(ISSUER.as_bytes());
        leaf_params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 57264, 1, 8],
                issuer_der,
            ));
        let leaf = leaf_params.signed_by(&leaf_key, &ca, &ca_key).unwrap();

        let artifact_hash = hex::encode(Sha256::digest(b"offline bundle artifact"));
        let statement = serde_json::json!({
            "_type": "https://in-toto.io/Statement/v0.1",
            "subject": [{"name": "artifact.tar.zst", "digest": {"sha256": artifact_hash}}],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {"metadata": {"buildFinishedOn": "2026-01-01T00:00:00Z"}}
        });
        let payload_bytes = statement.to_string().into_bytes();
        let payload_type = "application/vnd.in-toto+json";
        let pae = dsse_pae(payload_type, &payload_bytes);
        let signing = p256::ecdsa::SigningKey::from_pkcs8_der(&leaf_key.serialize_der()).unwrap();
        let dsse_sig: p256::ecdsa::Signature = signing.sign_prehash(&Sha256::digest(&pae)).unwrap();

        let rekor_signing = p256::ecdsa::SigningKey::from_slice(&[5u8; 32]).unwrap();
        let log_id_bytes = [0xABu8; 32];
        let log_id_hex = hex::encode(log_id_bytes);
        let now = u64::try_from(jiff::Timestamp::now().as_second()).unwrap();
        let payload_sha256 = hex::encode(Sha256::digest(&payload_bytes));
        let tlog_body_json = serde_json::json!({
            "kind": "dsse",
            "apiVersion": "0.0.1",
            "spec": {
                "payloadHash": {"algorithm": "sha256", "value": payload_sha256},
                "signatures": [{
                    "signature": b64(dsse_sig.to_der().as_bytes()),
                    "verifier": b64(leaf.pem().as_bytes())
                }]
            }
        })
        .to_string();
        let canonical_body = b64(tlog_body_json.as_bytes());
        let set_payload = canonical_set_payload(&log_id_hex, 0, now, &canonical_body).unwrap();
        let set_sig: p256::ecdsa::Signature = rekor_signing.sign(set_payload.as_bytes());

        // Single-leaf Merkle tree for log_index 0, tree_size 1 with signed C2SP checkpoint
        let root_hash = merkle_leaf_hash(tlog_body_json.as_bytes());
        let cp_note = format!("rekor.sigstore.dev - test\n1\n{}\n", b64(&root_hash));
        let cp_hint = rekor_checkpoint_key_hint(rekor_signing.verifying_key()).unwrap();
        let cp_sig: p256::ecdsa::Signature = rekor_signing.sign(cp_note.as_bytes());
        let mut cp_sig_bytes = Vec::with_capacity(4 + cp_sig.to_der().as_bytes().len());
        cp_sig_bytes.extend_from_slice(&cp_hint);
        cp_sig_bytes.extend_from_slice(cp_sig.to_der().as_bytes());
        let checkpoint = format!(
            "{cp_note}\n\u{2014} rekor.sigstore.dev {}\n",
            b64(&cp_sig_bytes)
        );

        let bundle = serde_json::json!({
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {
                "certificate": {"rawBytes": b64(leaf.der())},
                "tlogEntries": [{
                    "logIndex": "0",
                    "logId": {"keyId": b64(&log_id_bytes)},
                    "integratedTime": now.to_string(),
                    "canonicalizedBody": canonical_body,
                    "inclusionPromise": {"signedEntryTimestamp": b64(set_sig.to_der().as_bytes())},
                    "inclusionProof": {
                        "logIndex": "0",
                        "treeSize": "1",
                        "rootHash": b64(&root_hash),
                        "hashes": [],
                        "checkpoint": {"envelope": checkpoint}
                    }
                }]
            },
            "dsseEnvelope": {
                "payloadType": payload_type,
                "payload": b64(&payload_bytes),
                "signatures": [{"sig": b64(dsse_sig.to_der().as_bytes())}]
            }
        });

        let (_, ca_cert) = x509_parser::certificate::X509Certificate::from_der(ca.der()).unwrap();
        let expected = ExpectedSigner {
            identity: IDENTITY,
            issuer: ISSUER,
        };

        let ok = SlsaVerifier::verify_bundle_json_with_anchors(
            &artifact_hash,
            &bundle.to_string(),
            expected,
            rekor_signing.verifying_key(),
            &[&ca_cert],
            None,
        )
        .expect("valid offline bundle");
        assert!(ok.verified);
        assert_eq!(ok.slsa_level, SlsaLevel::Level2);
        assert_eq!(ok.builder_id.as_deref(), Some(IDENTITY));

        // Artifact digest mismatch -> unverified
        let mismatch = SlsaVerifier::verify_bundle_json_with_anchors(
            &"0".repeat(64),
            &bundle.to_string(),
            expected,
            rekor_signing.verifying_key(),
            &[&ca_cert],
            None,
        )
        .expect("digest mismatch returns unverified result");
        assert!(!mismatch.verified);

        // Tampered inclusion proof rootHash -> typed InclusionProofInvalid error
        let mut bad_bundle = bundle.clone();
        bad_bundle["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["rootHash"] =
            serde_json::json!(b64(&[0xFFu8; 32]));
        let err = SlsaVerifier::verify_bundle_json_with_anchors(
            &artifact_hash,
            &bad_bundle.to_string(),
            expected,
            rekor_signing.verifying_key(),
            &[&ca_cert],
            None,
        )
        .expect_err("tampered inclusion proof must fail");
        assert!(matches!(
            err,
            SlsaError::Rekor(RekorError::InclusionProofInvalid { .. })
        ));

        // Transplanted canonicalizedBody (unrelated Rekor entry) must fail closed.
        let transplanted_body = b64(b"{\"kind\":\"dsse\",\"spec\":{\"payloadHash\":{\"algorithm\":\"sha256\",\"value\":\"0000\"},\"signatures\":[]}}");
        let transplanted_set_payload =
            canonical_set_payload(&log_id_hex, 0, now, &transplanted_body).unwrap();
        let transplanted_set_sig: p256::ecdsa::Signature =
            rekor_signing.sign(transplanted_set_payload.as_bytes());
        let mut transplanted = bundle;
        transplanted["verificationMaterial"]["tlogEntries"][0]["canonicalizedBody"] =
            serde_json::json!(transplanted_body);
        transplanted["verificationMaterial"]["tlogEntries"][0]["inclusionPromise"]["signedEntryTimestamp"] =
            serde_json::json!(b64(transplanted_set_sig.to_der().as_bytes()));
        transplanted["verificationMaterial"]["tlogEntries"][0]
            .as_object_mut()
            .unwrap()
            .remove("inclusionProof");
        let transplanted_res = SlsaVerifier::verify_bundle_json_with_anchors(
            &artifact_hash,
            &transplanted.to_string(),
            expected,
            rekor_signing.verifying_key(),
            &[&ca_cert],
            None,
        )
        .expect("transplanted tlog body returns unverified");
        assert!(!transplanted_res.verified);
    }

    #[tokio::test]
    async fn rekor_index_cap_allows_entries_past_16_up_to_64() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let addr = listener.local_addr().expect("listener addr");
        let uuids: Vec<String> = (0..70).map(|i| format!("uuid-{i}")).collect();
        let body = serde_json::to_string(&uuids).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut req = [0u8; 2048];
            let _ = stream.read(&mut req).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).await.expect("write resp");
        });
        let verifier = SlsaVerifier {
            client: reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("client"),
            rekor_url: format!("http://{addr}"),
        };
        let fetched = verifier
            .fetch_rekor_index(&"a".repeat(64))
            .await
            .expect("fetch index");
        assert_eq!(fetched.len(), 64);
        assert_eq!(fetched[16], "uuid-16");
        assert_eq!(fetched[63], "uuid-63");
        server.await.expect("server");
    }

    #[test]
    fn inclusion_proof_json_hex_checkpoint_and_nested_base64_paths_are_covered() {
        use base64::Engine as _;
        use p256::ecdsa::signature::Signer as _;
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let test_key = p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap();
        let test_vk = test_key.verifying_key();
        let sign_cp = |origin: &str, size: u64, root: &[u8; 32]| -> String {
            let note = format!("{origin}\n{size}\n{}\n", b64(root));
            let hint = rekor_checkpoint_key_hint(test_vk).unwrap();
            let sig: p256::ecdsa::Signature = test_key.sign(note.as_bytes());
            let mut raw = Vec::with_capacity(4 + sig.to_der().as_bytes().len());
            raw.extend_from_slice(&hint);
            raw.extend_from_slice(sig.to_der().as_bytes());
            format!("{note}\n\u{2014} rekor.sigstore.dev {}\n", b64(&raw))
        };

        // parse_rekor_entry_with_key with inclusionProof + matching logIndex + signed checkpoint
        let leaf_bytes = b"{\"kind\":\"hashedrekord\"}";
        let body_b64 = b64(leaf_bytes);
        let leaf_root = merkle_leaf_hash(leaf_bytes);
        let log_id_hex = "ab".repeat(32);
        let set_payload = canonical_set_payload(&log_id_hex, 0, 1_700_000_000, &body_b64).unwrap();
        let set_sig: p256::ecdsa::Signature = test_key.sign(set_payload.as_bytes());
        let mut resp = HashMap::new();
        resp.insert(
            "captured".to_owned(),
            serde_json::json!({
                "body": body_b64,
                "integratedTime": 1_700_000_000u64,
                "logID": log_id_hex,
                "logIndex": 0u64,
                "verification": {
                    "signedEntryTimestamp": b64(set_sig.to_der().as_bytes()),
                    "inclusionProof": {
                        "logIndex": 0,
                        "treeSize": 1,
                        "rootHash": hex::encode(leaf_root),
                        "hashes": [],
                        "checkpoint": sign_cp("rekor.sigstore.dev - test", 1, &leaf_root)
                    }
                }
            }),
        );
        parse_rekor_entry_with_key("captured", resp, test_vk)
            .expect("entry with valid signed inclusion proof");

        // Checkpoint missing separator, missing origin, mismatched tree size
        let root_hex = hex::encode(leaf_root);
        assert!(matches!(
            verify_checkpoint_matches_root("", 1, &root_hex, test_vk, "u"),
            Err(RekorError::InclusionProofInvalid { .. })
        ));
        assert!(matches!(
            verify_checkpoint_matches_root("\n\n\u{2014} r s\n", 1, &root_hex, test_vk, "u"),
            Err(RekorError::InclusionProofInvalid { .. })
        ));
        assert!(matches!(
            verify_checkpoint_matches_root(
                "origin\n2\nAAAA\n\n\u{2014} r s\n",
                1,
                &root_hex,
                test_vk,
                "u"
            ),
            Err(RekorError::InclusionProofInvalid { .. })
        ));

        // 2-leaf hex inclusion proof + mismatched logIndex + missing checkpoint + invalid hash entries
        let h0 = merkle_leaf_hash(b"leaf0");
        let h1 = merkle_leaf_hash(b"leaf1");
        let root2 = merkle_interior_hash(&h0, &h1);
        let root2_hex = hex::encode(root2);
        let proof_hex = serde_json::json!({
            "logIndex": 0,
            "treeSize": 2,
            "rootHash": root2_hex,
            "hashes": [hex::encode(h1)],
            "checkpoint": sign_cp("origin", 2, &root2)
        });
        verify_rekor_json_inclusion_proof("u", &b64(b"leaf0"), 0, &proof_hex, test_vk)
            .expect("2-leaf hex inclusion proof with signed checkpoint");
        // Mismatched logIndex (forged 1-leaf proof for entry at logIndex 42) must fail.
        assert!(matches!(
            verify_rekor_json_inclusion_proof("u", &b64(b"leaf0"), 42, &proof_hex, test_vk),
            Err(RekorError::InclusionProofInvalid { .. })
        ));
        // Missing checkpoint must fail closed.
        assert!(matches!(
            verify_rekor_json_inclusion_proof(
                "u",
                &b64(b"leaf0"),
                0,
                &serde_json::json!({"logIndex": 0, "treeSize": 2, "rootHash": root2_hex, "hashes": [hex::encode(h1)]}),
                test_vk,
            ),
            Err(RekorError::InclusionProofInvalid { .. })
        ));
        assert!(matches!(
            verify_rekor_json_inclusion_proof(
                "u",
                &b64(b"leaf0"),
                0,
                &serde_json::json!({"logIndex": 0, "treeSize": 2, "rootHash": root2_hex, "hashes": [123]}),
                test_vk,
            ),
            Err(RekorError::InclusionProofInvalid { .. })
        ));
        assert!(matches!(
            verify_rekor_json_inclusion_proof(
                "u",
                &b64(b"leaf0"),
                0,
                &serde_json::json!({"logIndex": 0, "treeSize": 2, "rootHash": root2_hex, "hashes": ["bad"]}),
                test_vk,
            ),
            Err(RekorError::InclusionProofInvalid { .. })
        ));

        // Double-base64 PEM and signature decoding
        let inner_pem = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
        let double_pem = b64(b64(inner_pem).as_bytes());
        assert_eq!(
            decode_rekor_b64_maybe_nested(&double_pem, true).unwrap(),
            inner_pem
        );
        let double_sig = b64(b64(b"rawsigbytes").as_bytes());
        assert_eq!(
            decode_rekor_b64_maybe_nested(&double_sig, false).unwrap(),
            b"rawsigbytes"
        );

        // P-384 malformed DER signature branch
        use p384::pkcs8::EncodePublicKey as _;
        let p384_signing = p384::ecdsa::SigningKey::from_slice(&[7u8; 48]).unwrap();
        let p384_spki = p384_signing.verifying_key().to_public_key_der().unwrap();
        let root2_digest = decode_sha256_digest(&root2_hex).unwrap();
        assert!(!SlsaVerifier::verify_digest(
            p384_spki.as_bytes(),
            &root2_digest,
            b"not-a-der-sig"
        ));
    }

    #[test]
    fn intoto_and_dsse_edge_cases_and_bundle_variants_are_covered() {
        use base64::Engine as _;
        use p256::ecdsa::signature::Signer as _;
        use p256::ecdsa::signature::hazmat::PrehashSigner as _;
        use p256::pkcs8::DecodePrivateKey as _;
        use rcgen::{CertificateParams, CustomExtension, ExtendedKeyUsagePurpose, KeyPair};
        use x509_parser::prelude::FromDer as _;

        const IDENTITY: &str = "release@example.invalid";
        const ISSUER: &str = "https://token.actions.githubusercontent.com";
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);

        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.clone().self_signed(&ca_key).unwrap();

        let other_ca_key = KeyPair::generate().unwrap();
        let other_ca = ca_params.self_signed(&other_ca_key).unwrap();

        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf_params = CertificateParams::new(Vec::new()).unwrap();
        leaf_params.subject_alt_names =
            vec![rcgen::SanType::Rfc822Name(IDENTITY.try_into().unwrap())];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
        leaf_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        let mut issuer_der = vec![0x0c, u8::try_from(ISSUER.len()).unwrap()];
        issuer_der.extend_from_slice(ISSUER.as_bytes());
        leaf_params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 57264, 1, 8],
                issuer_der,
            ));
        let leaf = leaf_params
            .clone()
            .signed_by(&leaf_key, &ca, &ca_key)
            .unwrap();
        let untrusted_leaf = leaf_params
            .signed_by(&leaf_key, &other_ca, &other_ca_key)
            .unwrap();

        let artifact_digest = Sha256::digest(b"bundle coverage artifact");
        let artifact_hash = hex::encode(artifact_digest);
        let statement = serde_json::json!({
            "_type": "https://in-toto.io/Statement/v0.1",
            "subject": [{"name": "a.bin", "digest": {"sha256": artifact_hash}}],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {}
        });
        let payload_bytes = statement.to_string().into_bytes();
        let payload_type = "application/vnd.in-toto+json";
        let payload_hash = hex::encode(Sha256::digest(&payload_bytes));
        let pae = dsse_pae(payload_type, &payload_bytes);
        let signing = p256::ecdsa::SigningKey::from_pkcs8_der(&leaf_key.serialize_der()).unwrap();
        let good_dsse_sig: p256::ecdsa::Signature =
            signing.sign_prehash(&Sha256::digest(&pae)).unwrap();
        let bad_sig: p256::ecdsa::Signature = signing.sign_prehash(&[0u8; 32]).unwrap();
        let good_msg_sig: p256::ecdsa::Signature = signing.sign_prehash(&artifact_digest).unwrap();

        let ca_pem = ca.pem();
        let roots = [ca_pem.as_str()];
        let verifier = TestRekorVerifier {
            fulcio_roots: &roots,
        };
        let expected = ExpectedSigner {
            identity: IDENTITY,
            issuer: ISSUER,
        };
        let now = u64::try_from(jiff::Timestamp::now().as_second()).unwrap();

        // Missing envelope.payloadType
        let missing_pt = RekorEntry {
            uuid: "pt".into(),
            log_index: 1,
            integrated_time: now,
            body: b64(serde_json::json!({
                "kind": "dsse",
                "spec": {"envelope": {"payload": b64(&payload_bytes)}}
            })
            .to_string()
            .as_bytes()),
        };
        assert!(matches!(
            verifier.verify(&missing_pt, &artifact_hash, expected),
            Err(SlsaError::RekorBodyMissingField {
                field: "envelope.payloadType"
            })
        ));

        // Mismatched payloadHash
        let bad_ph = RekorEntry {
            uuid: "ph".into(),
            log_index: 1,
            integrated_time: now,
            body: b64(serde_json::json!({
                "kind": "dsse",
                "spec": {
                    "envelope": {"payloadType": payload_type, "payload": b64(&payload_bytes)},
                    "payloadHash": {"algorithm": "sha256", "value": "0".repeat(64)}
                }
            })
            .to_string()
            .as_bytes()),
        };
        assert!(
            verifier
                .verify(&bad_ph, &artifact_hash, expected)
                .unwrap()
                .is_none()
        );

        // Missing signatures array
        let no_sigs = RekorEntry {
            uuid: "ns".into(),
            log_index: 1,
            integrated_time: now,
            body: b64(serde_json::json!({
                "kind": "dsse",
                "spec": {
                    "envelope": {"payloadType": payload_type, "payload": b64(&payload_bytes)},
                    "payloadHash": {"algorithm": "sha256", "value": payload_hash}
                }
            })
            .to_string()
            .as_bytes()),
        };
        assert!(
            verifier
                .verify(&no_sigs, &artifact_hash, expected)
                .unwrap()
                .is_none()
        );

        // Signature skip branches: missing sig, missing key, non-cert PEM, untrusted chain,
        // wrong identity, bad crypto sig -> falls through to Ok(None)
        let skip_sigs = RekorEntry {
            uuid: "sk".into(),
            log_index: 1,
            integrated_time: now,
            body: b64(serde_json::json!({
                "kind": "dsse",
                "spec": {
                    "envelope": {"payloadType": payload_type, "payload": b64(&payload_bytes)},
                    "payloadHash": {"algorithm": "sha256", "value": payload_hash},
                    "signatures": [
                        {},
                        {"signature": b64(good_dsse_sig.to_der().as_bytes())},
                        {
                            "signature": b64(good_dsse_sig.to_der().as_bytes()),
                            "verifier": b64(b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----")
                        },
                        {
                            "signature": b64(good_dsse_sig.to_der().as_bytes()),
                            "verifier": b64(untrusted_leaf.pem().as_bytes())
                        },
                        {
                            "signature": b64(bad_sig.to_der().as_bytes()),
                            "verifier": b64(leaf.pem().as_bytes())
                        }
                    ]
                }
            })
            .to_string()
            .as_bytes()),
        };
        assert!(
            verifier
                .verify(&skip_sigs, &artifact_hash, expected)
                .unwrap()
                .is_none()
        );
        let wrong_id = ExpectedSigner {
            identity: "other@example.invalid",
            issuer: ISSUER,
        };
        let wrong_id_entry = RekorEntry {
            uuid: "wid".into(),
            log_index: 1,
            integrated_time: now,
            body: b64(serde_json::json!({
                "kind": "dsse",
                "spec": {
                    "envelope": {"payloadType": payload_type, "payload": b64(&payload_bytes)},
                    "signatures": [{
                        "signature": b64(good_dsse_sig.to_der().as_bytes()),
                        "verifier": b64(leaf.pem().as_bytes())
                    }]
                }
            })
            .to_string()
            .as_bytes()),
        };
        assert!(
            verifier
                .verify(&wrong_id_entry, &artifact_hash, wrong_id)
                .unwrap()
                .is_none()
        );

        // Bundle branches
        let rekor_signing = p256::ecdsa::SigningKey::from_slice(&[5u8; 32]).unwrap();
        let rekor_vk = rekor_signing.verifying_key();
        let (_, ca_cert) = x509_parser::certificate::X509Certificate::from_der(ca.der()).unwrap();
        let (_, other_ca_cert) =
            x509_parser::certificate::X509Certificate::from_der(other_ca.der()).unwrap();
        let log_id_bytes = [0xABu8; 32];
        let log_id_hex = hex::encode(log_id_bytes);
        let payload_sha256 = hex::encode(Sha256::digest(&payload_bytes));
        let dsse_tlog_body = serde_json::json!({
            "kind": "intoto",
            "apiVersion": "0.0.2",
            "spec": {
                "content": {
                    "payloadHash": {"algorithm": "sha256", "value": payload_sha256},
                    "envelope": {
                        "signatures": [{
                            "sig": b64(good_dsse_sig.to_der().as_bytes()),
                            "publicKey": b64(leaf.pem().as_bytes())
                        }]
                    }
                }
            }
        });
        let canonical_body = b64(dsse_tlog_body.to_string().as_bytes());
        let set_payload = canonical_set_payload(&log_id_hex, 0, now, &canonical_body).unwrap();
        let set_sig: p256::ecdsa::Signature = rekor_signing.sign(set_payload.as_bytes());
        let valid_tlog = serde_json::json!({
            "logIndex": "0",
            "logId": {"keyId": b64(&log_id_bytes)},
            "integratedTime": now.to_string(),
            "canonicalizedBody": canonical_body,
            "inclusionPromise": {"signedEntryTimestamp": b64(set_sig.to_der().as_bytes())}
        });
        let msg_tlog_body = serde_json::json!({
            "kind": "hashedrekord",
            "apiVersion": "0.0.1",
            "spec": {
                "data": {"hash": {"algorithm": "sha256", "value": artifact_hash}},
                "signature": {
                    "content": b64(good_msg_sig.to_der().as_bytes()),
                    "publicKey": {"content": b64(leaf.pem().as_bytes())}
                }
            }
        });
        let msg_canonical_body = b64(msg_tlog_body.to_string().as_bytes());
        let msg_set_payload =
            canonical_set_payload(&log_id_hex, 0, now, &msg_canonical_body).unwrap();
        let msg_set_sig: p256::ecdsa::Signature = rekor_signing.sign(msg_set_payload.as_bytes());
        let valid_msg_tlog = serde_json::json!({
            "logIndex": "0",
            "logId": {"keyId": b64(&log_id_bytes)},
            "integratedTime": now.to_string(),
            "canonicalizedBody": msg_canonical_body,
            "inclusionPromise": {"signedEntryTimestamp": b64(msg_set_sig.to_der().as_bytes())}
        });

        // Unsupported mediaType
        assert!(matches!(
            SlsaVerifier::verify_bundle_json_with_anchors(
                &artifact_hash,
                r#"{"mediaType":"application/json"}"#,
                expected,
                rekor_vk,
                &[&ca_cert],
                None,
            ),
            Err(SlsaError::BundleInvalid { .. })
        ));

        // Missing SET, malformed SET b64, malformed canonical body, bad SET sig
        for bad_tlog in [
            serde_json::json!({
                "logIndex": "0",
                "logId": {"keyId": b64(&log_id_bytes)},
                "integratedTime": now.to_string(),
                "canonicalizedBody": canonical_body,
                "inclusionPromise": {}
            }),
            serde_json::json!({
                "logIndex": "0",
                "logId": {"keyId": b64(&log_id_bytes)},
                "integratedTime": now.to_string(),
                "canonicalizedBody": canonical_body,
                "inclusionPromise": {"signedEntryTimestamp": "!!!"}
            }),
            serde_json::json!({
                "logIndex": "0",
                "logId": {"keyId": b64(&log_id_bytes)},
                "integratedTime": now.to_string(),
                "canonicalizedBody": "bad\"quote",
                "inclusionPromise": {"signedEntryTimestamp": b64(set_sig.to_der().as_bytes())}
            }),
            serde_json::json!({
                "logIndex": "0",
                "logId": {"keyId": b64(&log_id_bytes)},
                "integratedTime": now.to_string(),
                "canonicalizedBody": canonical_body,
                "inclusionPromise": {"signedEntryTimestamp": b64(bad_sig.to_der().as_bytes())}
            }),
        ] {
            let b = serde_json::json!({
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "verificationMaterial": {
                    "certificate": {"rawBytes": b64(leaf.der())},
                    "tlogEntries": [bad_tlog]
                }
            });
            assert!(
                SlsaVerifier::verify_bundle_json_with_anchors(
                    &artifact_hash,
                    &b.to_string(),
                    expected,
                    rekor_vk,
                    &[&ca_cert],
                    None,
                )
                .is_err()
            );
        }

        // Untrusted Fulcio chain and mismatched identity
        let dsse_no_proof = serde_json::json!({
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {
                "certificate": {"rawBytes": b64(leaf.der())},
                "tlogEntries": [valid_tlog]
            },
            "dsseEnvelope": {
                "payloadType": payload_type,
                "payload": b64(&payload_bytes),
                "signatures": [{"sig": b64(good_dsse_sig.to_der().as_bytes())}]
            }
        });
        assert!(
            !SlsaVerifier::verify_bundle_json_with_anchors(
                &artifact_hash,
                &dsse_no_proof.to_string(),
                expected,
                rekor_vk,
                &[&other_ca_cert],
                None,
            )
            .unwrap()
            .verified
        );
        assert!(
            !SlsaVerifier::verify_bundle_json_with_anchors(
                &artifact_hash,
                &dsse_no_proof.to_string(),
                wrong_id,
                rekor_vk,
                &[&ca_cert],
                None,
            )
            .unwrap()
            .verified
        );

        // Valid DSSE without inclusion proof -> verified=true, SlsaLevel::None
        let no_proof_res = SlsaVerifier::verify_bundle_json_with_anchors(
            &artifact_hash,
            &dsse_no_proof.to_string(),
            expected,
            rekor_vk,
            &[&ca_cert],
            None,
        )
        .unwrap();
        assert!(no_proof_res.verified);
        assert_eq!(no_proof_res.slsa_level, SlsaLevel::None);

        // DSSE with missing sig field + bad signature
        let mut dsse_bad_sig = dsse_no_proof;
        dsse_bad_sig["dsseEnvelope"]["signatures"] = serde_json::json!([
            {},
            {"sig": b64(bad_sig.to_der().as_bytes())}
        ]);
        assert!(
            !SlsaVerifier::verify_bundle_json_with_anchors(
                &artifact_hash,
                &dsse_bad_sig.to_string(),
                expected,
                rekor_vk,
                &[&ca_cert],
                None,
            )
            .unwrap()
            .verified
        );

        // messageSignature: valid, transplanted tlog body, wrong alg, wrong digest, wrong sig
        let msg_bundle = serde_json::json!({
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {
                "certificate": {"rawBytes": b64(leaf.der())},
                "tlogEntries": [valid_msg_tlog]
            },
            "messageSignature": {
                "messageDigest": {"algorithm": "SHA2_256", "digest": b64(artifact_digest.as_slice())},
                "signature": b64(good_msg_sig.to_der().as_bytes())
            }
        });
        let msg_ok = SlsaVerifier::verify_bundle_json_with_anchors(
            &artifact_hash,
            &msg_bundle.to_string(),
            expected,
            rekor_vk,
            &[&ca_cert],
            None,
        )
        .unwrap();
        assert!(msg_ok.verified);
        assert_eq!(msg_ok.slsa_level, SlsaLevel::None);

        // messageSignature with mismatched/transplanted DSSE tlog entry must fail closed.
        let mut msg_transplanted = msg_bundle.clone();
        msg_transplanted["verificationMaterial"]["tlogEntries"] = serde_json::json!([valid_tlog]);
        assert!(
            !SlsaVerifier::verify_bundle_json_with_anchors(
                &artifact_hash,
                &msg_transplanted.to_string(),
                expected,
                rekor_vk,
                &[&ca_cert],
                None,
            )
            .unwrap()
            .verified
        );
        // Unit-cover helper edge cases for tlog_body_binds_* and rekor_cert_matches_leaf_der.
        assert!(!rekor_cert_matches_leaf_der("!!!", leaf.der()));
        assert!(!rekor_cert_matches_leaf_der(
            &b64(&[0xff, 0xfe]),
            leaf.der()
        ));
        assert!(!rekor_cert_matches_leaf_der(
            &b64(b"not a cert"),
            leaf.der()
        ));
        assert!(!tlog_body_binds_dsse(
            &serde_json::json!({"kind": "dsse"}),
            &payload_sha256,
            &[],
            leaf.der()
        ));
        assert!(!tlog_body_binds_dsse(
            &serde_json::json!({"kind": "other", "spec": {}}),
            &payload_sha256,
            &[],
            leaf.der()
        ));
        assert!(!tlog_body_binds_dsse(
            &serde_json::json!({"kind": "dsse", "spec": {"payloadHash": {"algorithm": "sha256", "value": payload_sha256}}}),
            &payload_sha256,
            &[],
            leaf.der(),
        ));
        assert!(!tlog_body_binds_message_signature(
            &serde_json::json!({"kind": "hashedrekord"}),
            &artifact_hash,
            &[],
            leaf.der()
        ));

        let mut msg_bad_alg = msg_bundle.clone();
        msg_bad_alg["messageSignature"]["messageDigest"]["algorithm"] =
            serde_json::json!("SHA2_512");
        assert!(
            !SlsaVerifier::verify_bundle_json_with_anchors(
                &artifact_hash,
                &msg_bad_alg.to_string(),
                expected,
                rekor_vk,
                &[&ca_cert],
                None,
            )
            .unwrap()
            .verified
        );

        let mut msg_bad_digest = msg_bundle.clone();
        msg_bad_digest["messageSignature"]["messageDigest"]["digest"] =
            serde_json::json!(b64(&[0u8; 32]));
        assert!(
            !SlsaVerifier::verify_bundle_json_with_anchors(
                &artifact_hash,
                &msg_bad_digest.to_string(),
                expected,
                rekor_vk,
                &[&ca_cert],
                None,
            )
            .unwrap()
            .verified
        );

        let mut msg_bad_sig = msg_bundle.clone();
        msg_bad_sig["messageSignature"]["signature"] =
            serde_json::json!(b64(bad_sig.to_der().as_bytes()));
        assert!(
            !SlsaVerifier::verify_bundle_json_with_anchors(
                &artifact_hash,
                &msg_bad_sig.to_string(),
                expected,
                rekor_vk,
                &[&ca_cert],
                None,
            )
            .unwrap()
            .verified
        );

        // Neither dsseEnvelope nor messageSignature
        let mut neither = msg_bundle;
        neither.as_object_mut().unwrap().remove("messageSignature");
        assert!(matches!(
            SlsaVerifier::verify_bundle_json_with_anchors(
                &artifact_hash,
                &neither.to_string(),
                expected,
                rekor_vk,
                &[&ca_cert],
                None,
            ),
            Err(SlsaError::BundleInvalid { .. })
        ));
    }

    #[tokio::test]
    async fn query_rekor_verify_provenance_and_verify_bundle_async_paths_are_covered() {
        use base64::Engine as _;
        use p256::ecdsa::signature::Signer as _;
        use p256::pkcs8::DecodePrivateKey as _;
        use rcgen::{CertificateParams, CustomExtension, ExtendedKeyUsagePurpose, KeyPair};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use x509_parser::prelude::FromDer as _;

        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);

        // 1. Public verify_bundle validation & production-anchor path
        let dir = tempfile::tempdir().unwrap();
        let artifact = dir.path().join("blob.bin");
        std::fs::write(&artifact, b"offline artifact").unwrap();
        let bundle_path = dir.path().join("bundle.json");
        std::fs::write(
            &bundle_path,
            include_str!("../../../tests/fixtures/rekor-sigstore-bundle.json"),
        )
        .unwrap();
        let default_verifier = SlsaVerifier::default();
        assert!(matches!(
            default_verifier
                .verify_bundle(&artifact, &bundle_path, "", "https://issuer.example")
                .await,
            Err(SlsaError::IdentityRequired)
        ));
        assert!(matches!(
            default_verifier
                .verify_bundle(&artifact, &bundle_path, "id@example", "")
                .await,
            Err(SlsaError::IssuerRequired)
        ));
        let bundle_res = default_verifier
            .verify_bundle(
                &artifact,
                &bundle_path,
                "brian@dehamer.com",
                "https://github.com/login/oauth",
            )
            .await
            .unwrap();
        assert!(!bundle_res.verified);

        // 2. query_rekor: malformed UUID skip, mixed Ok/Err, and all-Err
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured_json = serde_json::to_string(&captured_rekor_response()).unwrap();
        let server = tokio::spawn(async move {
            let mut index_calls = 0usize;
            for _ in 0..5 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut req = [0u8; 2048];
                let n = stream.read(&mut req).await.unwrap();
                let req_text = std::str::from_utf8(&req[..n]).unwrap();
                let (status, body) = if req_text.contains("/entries/captured") {
                    ("200 OK", captured_json.clone())
                } else if req_text.contains("/entries/missing") {
                    ("404 Not Found", "{}".to_string())
                } else {
                    index_calls += 1;
                    let idx =
                        ["[\"../bad\",\"captured\",\"missing\"]", "[\"missing\"]"][index_calls - 1];
                    ("200 OK", idx.to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });
        let verifier = SlsaVerifier {
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
            rekor_url: format!("http://{addr}"),
        };
        let hash = "a".repeat(64);
        let entries = verifier.query_rekor(&hash).await.unwrap();
        assert_eq!(entries.len(), 1);
        assert!(verifier.query_rekor(&hash).await.is_err());
        server.await.unwrap();

        // 3. verify_provenance_with_anchors: verified hit, all-Err, missing prov, read Err
        const IDENTITY: &str = "ci@example.invalid";
        const ISSUER: &str = "https://issuer.example.invalid";
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf_params = CertificateParams::new(Vec::new()).unwrap();
        leaf_params.subject_alt_names =
            vec![rcgen::SanType::Rfc822Name(IDENTITY.try_into().unwrap())];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
        leaf_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        let mut issuer_der = vec![0x0c, u8::try_from(ISSUER.len()).unwrap()];
        issuer_der.extend_from_slice(ISSUER.as_bytes());
        leaf_params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 57264, 1, 8],
                issuer_der,
            ));
        let leaf = leaf_params.signed_by(&leaf_key, &ca, &ca_key).unwrap();
        let artifact_hash = hex::encode(Sha256::digest(b"offline artifact"));
        let leaf_signing =
            p256::ecdsa::SigningKey::from_pkcs8_der(&leaf_key.serialize_der()).unwrap();
        let art_sig: p256::ecdsa::Signature = leaf_signing.sign(b"offline artifact");
        let entry_body_json = serde_json::json!({
            "kind": "hashedrekord",
            "spec": {
                "data": {"hash": {"algorithm": "sha256", "value": artifact_hash}},
                "signature": {
                    "content": b64(art_sig.to_der().as_bytes()),
                    "publicKey": {"content": b64(leaf.pem().as_bytes())}
                }
            }
        });
        let entry_body_b64 = b64(entry_body_json.to_string().as_bytes());
        let rekor_signing = p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap();
        let now = u64::try_from(jiff::Timestamp::now().as_second()).unwrap();
        let verified_resp = rekor_response_with_set(
            "hit1",
            "c0d23d6ad406973f9559f3ba2d1ca01f",
            7,
            now,
            &entry_body_b64,
            &rekor_signing,
        );
        let verified_resp_json = serde_json::to_string(&verified_resp).unwrap();

        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let server2 = tokio::spawn(async move {
            let responses = [
                // Call 1: verified hit
                ("200 OK", "[\"hit1\"]".to_string()),
                ("200 OK", verified_resp_json),
                // Call 2: all-Err
                ("200 OK", "[\"bad1\"]".to_string()),
                ("500 Internal Server Error", "{}".to_string()),
                // Call 3: empty index + missing provenance file
                ("200 OK", "[]".to_string()),
                // Call 4: empty index + read_bounded_string Err (file-as-dir)
                ("200 OK", "[]".to_string()),
            ];
            for (status, body) in responses {
                let (mut stream, _) = listener2.accept().await.unwrap();
                let mut req = [0u8; 2048];
                let _ = stream.read(&mut req).await;
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });
        let verifier2 = SlsaVerifier {
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
            rekor_url: format!("http://{addr2}"),
        };
        let (_, ca_cert) = x509_parser::certificate::X509Certificate::from_der(ca.der()).unwrap();
        let expected = ExpectedSigner {
            identity: IDENTITY,
            issuer: ISSUER,
        };

        let hit = verifier2
            .verify_provenance_with_anchors(
                &artifact,
                None,
                expected,
                rekor_signing.verifying_key(),
                &[&ca_cert],
                None,
            )
            .await
            .unwrap();
        assert!(hit.verified);
        assert_eq!(hit.builder_id.as_deref(), Some(IDENTITY));

        assert!(
            verifier2
                .verify_provenance_with_anchors(
                    &artifact,
                    None,
                    expected,
                    rekor_signing.verifying_key(),
                    &[&ca_cert],
                    None,
                )
                .await
                .is_err()
        );

        let missing_prov = dir.path().join("does-not-exist.intoto.jsonl");
        let none_res = verifier2
            .verify_provenance_with_anchors(
                &artifact,
                Some(&missing_prov),
                expected,
                rekor_signing.verifying_key(),
                &[&ca_cert],
                None,
            )
            .await
            .unwrap();
        assert!(!none_res.verified);

        #[cfg(unix)]
        {
            let invalid_prov = artifact.join("child");
            assert!(matches!(
                verifier2
                    .verify_provenance_with_anchors(
                        &artifact,
                        Some(&invalid_prov),
                        expected,
                        rekor_signing.verifying_key(),
                        &[&ca_cert],
                        None,
                    )
                    .await,
                Err(SlsaError::Read { .. })
            ));
        }
        #[cfg(not(unix))]
        {
            let _ = verifier2
                .verify_provenance_with_anchors(
                    &artifact,
                    None,
                    expected,
                    rekor_signing.verifying_key(),
                    &[&ca_cert],
                    None,
                )
                .await;
        }
        server2.await.unwrap();
    }

    #[tokio::test]
    async fn no_identity_fails_before_file_or_network_access() {
        for identity in ["", "   ", "\t"] {
            let result = SlsaVerifier::default()
                .verify_provenance(
                    "/nonexistent/artifact",
                    None::<&str>,
                    identity,
                    "https://issuer.example.invalid",
                )
                .await;
            assert!(matches!(result, Err(SlsaError::IdentityRequired)));
        }
    }

    #[tokio::test]
    async fn no_issuer_fails_before_file_or_network_access() {
        let verifier = SlsaVerifier::default();
        for issuer in ["", "   "] {
            let error = verifier
                .verify_provenance(
                    "/nonexistent/artifact",
                    None::<&str>,
                    "signer@example.invalid",
                    issuer,
                )
                .await
                .unwrap_err();
            assert!(matches!(error, SlsaError::IssuerRequired));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn read_bounded_rejects_devices() {
        let path = std::path::Path::new("/dev/null");
        let err = SlsaVerifier::read_bounded(path, 4, "artifact")
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SlsaError::Read { source, .. } if source.kind() == std::io::ErrorKind::InvalidInput
        ));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn read_bounded_limits_bytes_even_when_metadata_reports_zero() {
        let path = std::path::Path::new("/proc/self/status");
        assert_eq!(std::fs::metadata(path).unwrap().len(), 0);
        let err = SlsaVerifier::read_bounded(path, 4, "artifact")
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SlsaError::Read { source, .. } if source.kind() == std::io::ErrorKind::InvalidData
        ));
    }

    #[tokio::test]
    async fn read_bounded_enforces_size_limit_and_handles_missing_files() {
        let dir = tempfile::tempdir().expect("temp dir");
        let small = dir.path().join("small.bin");
        std::fs::write(&small, b"hello").expect("write small file");
        let bytes = SlsaVerifier::read_bounded(&small, 5, "artifact")
            .await
            .expect("small file within bound");
        assert_eq!(bytes, b"hello");
        let text = SlsaVerifier::read_bounded_string(&small, 10, "provenance file")
            .await
            .expect("valid utf-8 provenance");
        assert_eq!(text, "hello");

        let bad_utf8 = dir.path().join("bad.bin");
        std::fs::write(&bad_utf8, [0xff, 0xfe]).expect("write invalid utf-8");
        let err = SlsaVerifier::read_bounded_string(&bad_utf8, 10, "provenance file")
            .await
            .expect_err("invalid utf-8 must fail");
        assert!(matches!(err, SlsaError::Read { .. }));

        let err = SlsaVerifier::read_bounded(&small, 4, "artifact")
            .await
            .expect_err("oversized file must fail");
        assert!(matches!(err, SlsaError::Read { .. }));

        let missing = dir.path().join("missing.bin");
        let err = SlsaVerifier::read_bounded(&missing, 10, "artifact")
            .await
            .expect_err("missing file must fail");
        assert!(matches!(err, SlsaError::Read { .. }));

        // Compile-time check that verify_provenance returns a Send future,
        // and runtime check of the local provenance fallback path.
        fn assert_send<F: std::future::Future + Send>(_: F) {}
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local rekor stub");
        let addr = listener.local_addr().expect("stub addr");
        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let (mut stream, _) = listener.accept().await.expect("accept stub connection");
            let mut buf = [0u8; 1024];
            let read = stream.read(&mut buf).await.expect("read stub request");
            assert!(read > 0);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]")
                .await
                .expect("write stub response");
        });
        let prov = dir.path().join("prov.intoto.jsonl");
        std::fs::write(
            &prov,
            r#"{"buildType":"https://example.com/test","builder":{"id":"https://example.com/builder"},"materials":[]}"#,
        )
        .expect("write provenance");
        let verifier = SlsaVerifier {
            client: reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("build local stub client"),
            rekor_url: format!("http://{addr}"),
        };
        assert_send(verifier.verify_provenance(
            &small,
            Some(&prov),
            "signer@example.invalid",
            "https://issuer.example.invalid",
        ));
        let result = verifier
            .verify_provenance(
                &small,
                Some(&prov),
                "signer@example.invalid",
                "https://issuer.example.invalid",
            )
            .await
            .expect("local unsigned provenance should classify without error");
        assert!(!result.verified);
        server.await.expect("local rekor stub 1");

        // Exercise ENOTDIR when provenance path parent is a regular file.
        // Windows reports ERROR_PATH_NOT_FOUND (`ErrorKind::NotFound`), which
        // `verify_provenance_with_anchors` treats as an absent provenance file.
        #[cfg(unix)]
        {
            let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind local rekor stub 2");
            let addr2 = listener2.local_addr().expect("stub addr 2");
            let server2 = tokio::spawn(async move {
                use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                let (mut stream, _) = listener2.accept().await.expect("accept stub 2");
                let mut buf = [0u8; 1024];
                let read = stream.read(&mut buf).await.expect("read stub 2 request");
                assert!(read > 0);
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]")
                    .await
                    .expect("write stub 2 response");
            });
            let verifier2 = SlsaVerifier {
                client: reqwest::Client::builder()
                    .no_proxy()
                    .build()
                    .expect("build local stub client 2"),
                rekor_url: format!("http://{addr2}"),
            };
            let bad_prov = small.join("child.intoto.jsonl");
            let prov_err = verifier2
                .verify_provenance(
                    &small,
                    Some(&bad_prov),
                    "signer@example.invalid",
                    "https://issuer.example.invalid",
                )
                .await
                .expect_err("ENOTDIR on provenance path must return Read error");
            assert!(matches!(prov_err, SlsaError::Read { .. }));
            server2.await.expect("local rekor stub 2");
        }
    }

    #[test]
    fn pinned_fulcio_anchors_parse_and_reject_malformed_config() {
        let (root, intermediate) = pinned_fulcio_anchors().expect("pinned Fulcio anchors");
        assert_eq!(intermediate.issuer(), root.subject());
        assert!(verify_x509_signature(
            root.public_key().raw,
            intermediate.tbs_certificate.as_ref(),
            intermediate.signature_value.data.as_ref(),
            &intermediate.signature_algorithm.algorithm.to_string(),
        ));
        assert!(matches!(
            resolve_pinned_fulcio_cert(&Err(())),
            Err(SlsaError::FulcioTrustRootMalformed)
        ));
    }

    #[test]
    fn verify_message_uses_sha384_for_p384_and_sha256_for_p256() {
        let pae = dsse_pae(
            "application/vnd.in-toto+json",
            br#"{"_type":"https://in-toto.io/Statement/v1","subject":[]}"#,
        );

        // P-384 signs SHA-384(PAE) per Sigstore/DSSE conventions.
        {
            use p384::ecdsa::signature::hazmat::PrehashSigner as _;
            use p384::pkcs8::EncodePublicKey as _;
            let p384_signing = p384::ecdsa::SigningKey::from_slice(&[9u8; 48]).unwrap();
            let p384_spki = p384_signing.verifying_key().to_public_key_der().unwrap();
            let sha384_digest = sha2::Sha384::digest(&pae);
            let p384_sig: p384::ecdsa::Signature =
                p384_signing.sign_prehash(&sha384_digest).unwrap();
            assert!(SlsaVerifier::verify_message(
                p384_spki.as_bytes(),
                &pae,
                p384_sig.to_der().as_bytes(),
            ));
            assert!(!SlsaVerifier::verify_message(
                p384_spki.as_bytes(),
                b"tampered pae",
                p384_sig.to_der().as_bytes(),
            ));
            assert!(!SlsaVerifier::verify_message(
                p384_spki.as_bytes(),
                &pae,
                b"not-der",
            ));
        }

        // P-256 signs SHA-256(PAE).
        {
            use p256::ecdsa::signature::Signer as _;
            use p256::pkcs8::EncodePublicKey as _;
            let p256_signing = p256::ecdsa::SigningKey::from_slice(&[3u8; 32]).unwrap();
            let p256_spki = p256_signing.verifying_key().to_public_key_der().unwrap();
            let p256_sig: p256::ecdsa::Signature = p256_signing.sign(&pae);
            assert!(SlsaVerifier::verify_message(
                p256_spki.as_bytes(),
                &pae,
                p256_sig.to_der().as_bytes(),
            ));
            assert!(!SlsaVerifier::verify_message(
                b"invalid-spki",
                &pae,
                p256_sig.to_der().as_bytes(),
            ));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn verify_provenance_rejects_dangling_and_live_provenance_symlinks() {
        use std::os::unix::fs::symlink;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let dir = tempfile::tempdir().expect("temp dir");
        let artifact = dir.path().join("artifact.bin");
        std::fs::write(&artifact, b"artifact").expect("write artifact");
        let real_prov = dir.path().join("real.intoto.jsonl");
        std::fs::write(
            &real_prov,
            r#"{"buildType":"https://example.com/test","builder":{"id":"https://example.com/builder"},"materials":[]}"#,
        )
        .expect("write provenance");
        let live_link = dir.path().join("live-link.jsonl");
        symlink(&real_prov, &live_link).expect("create live symlink");
        let dangling_link = dir.path().join("dangling-link.jsonl");
        symlink(dir.path().join("missing.jsonl"), &dangling_link).expect("create dangling symlink");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]")
                    .await;
            }
        });
        let verifier = SlsaVerifier {
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
            rekor_url: format!("http://{addr}"),
        };
        for link in [&live_link, &dangling_link] {
            let err = verifier
                .verify_provenance(
                    &artifact,
                    Some(link),
                    "signer@example.invalid",
                    "https://issuer.example.invalid",
                )
                .await
                .expect_err("provenance symlink must fail with O_NOFOLLOW Read error");
            assert!(matches!(err, SlsaError::Read { .. }));
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn unwrap_hash_join_maps_task_join_errors_to_read_error() {
        let joined = tokio::task::spawn_blocking(|| -> Result<String, SlsaError> {
            panic!("simulated hash worker panic");
        })
        .await;
        let err = SlsaVerifier::unwrap_hash_join(Path::new("artifact.bin"), joined)
            .expect_err("panicking hash worker must surface as SlsaError::Read");
        assert!(matches!(err, SlsaError::Read { .. }));
    }
}

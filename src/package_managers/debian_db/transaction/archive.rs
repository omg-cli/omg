//! Read Debian ar members and stream bounded tar payloads to the extractor.

use std::fs::{self, File};
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::{Context, Result};

use super::extract::{
    ExtractedFiles, extract_tar_stream, extract_tar_stream_to_root_at, track_partial_extraction,
};
use super::scripts::run_maintainer_script;
use crate::runtimes::common::{BudgetedReader, BudgetedSink, BudgetedWriter, decode_xz_to};

/// Upper bound for one ar member inside a `.deb` (control.tar/data.tar as
/// stored, before decompression). The decompressed payload has its own
/// streaming budget ([`crate::runtimes::common::MAX_DECOMPRESSED_BYTES`]);
/// this bounds raw buffering of untrusted archive members.
const MAX_DEB_MEMBER_BYTES: u64 = 2 * 1024 * 1024 * 1024;

pub(super) fn with_decompressed_tar<R, T>(
    reader: R,
    member_name: &str,
    temp_dir: &Path,
    consume: impl FnOnce(&mut dyn Read) -> Result<T>,
) -> Result<T>
where
    R: Read,
{
    let budget = BudgetedSink::max_budget();
    if member_name.ends_with(".tar.zst") || member_name.ends_with(".tar.zstd") {
        let decoder = ruzstd::decoding::StreamingDecoder::new(reader)
            .map_err(|error| anyhow::anyhow!("Failed to create zstd decoder: {error}"))?;
        let mut bounded = BudgetedReader::new(decoder, budget);
        return consume(&mut bounded);
    }
    if member_name.ends_with(".tar.gz") {
        let decoder = flate2::read::GzDecoder::new(reader);
        let mut bounded = BudgetedReader::new(decoder, budget);
        return consume(&mut bounded);
    }
    if member_name.ends_with(".tar.xz") {
        // Verify the full XZ stream into an anonymous file under the
        // transaction directory, bounding writes before tar parsing.
        let output = tempfile::tempfile_in(temp_dir).with_context(|| {
            format!(
                "Failed to create temporary XZ output in {}",
                temp_dir.display()
            )
        })?;
        let mut output = BudgetedWriter::new(output, budget);
        decode_xz_to(BufReader::new(reader), &mut output)
            .map_err(|error| anyhow::anyhow!("Failed to decompress XZ payload: {error}"))?;
        let mut output = output.into_inner();
        output.seek(SeekFrom::Start(0))?;
        return consume(&mut output);
    }
    if Path::new(member_name)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("tar"))
    {
        let mut bounded = BudgetedReader::new(reader, budget);
        return consume(&mut bounded);
    }
    anyhow::bail!("Unsupported Debian archive member compression: {member_name}")
}

/// Standalone function to unpack a .deb file (for use in pipelined processing)
///
/// This is separate from the Transaction method to allow concurrent unpacking
/// without holding a mutable borrow on the transaction.
pub(super) fn unpack_deb_standalone(
    deb_path: &Path,
    package_name: &str,
    temp_dir: &Path,
    root: &Path,
) -> Result<ExtractedFiles> {
    tracing::debug!("Unpacking .deb: {} ({})", package_name, deb_path.display());

    let extract_dir = temp_dir.join(package_name);
    // The control archive must start in a fresh directory. Never reuse a
    // previous package's workspace, even when the package name repeats.
    fs::create_dir(&extract_dir)
        .with_context(|| format!("Failed to create extraction directory for {package_name}"))?;

    // Extract the .deb (ar archive)
    let deb_file = File::open(deb_path)
        .with_context(|| format!("Failed to open .deb file: {}", deb_path.display()))?;
    // A later ar header can fail after data.tar has already written files.
    // Keep the manifest until the entire package has been consumed.
    track_partial_extraction(|files| {
        let mut archive = ar::Archive::new(deb_file);

        let mut control_seen = false;
        let mut data_seen = false;

        while let Some(entry) = archive.next_entry() {
            let entry = entry?;
            let name = String::from_utf8_lossy(entry.header().identifier())
                .trim_end_matches('/')
                .to_string();
            anyhow::ensure!(
                entry.header().size() <= MAX_DEB_MEMBER_BYTES,
                "Archive member {name} exceeds the {MAX_DEB_MEMBER_BYTES} byte limit"
            );

            if name.starts_with("control.tar") {
                anyhow::ensure!(
                    !control_seen,
                    "Debian archive contains multiple control members"
                );
                anyhow::ensure!(
                    !data_seen,
                    "Debian archive control member follows data member"
                );
                control_seen = true;

                let control_dir = extract_dir.join("DEBIAN");
                fs::create_dir(&control_dir)?;
                with_decompressed_tar(entry, &name, temp_dir, |reader| {
                    extract_tar_stream(reader, &control_dir)
                })?;

                let preinst = control_dir.join("preinst");
                if preinst.exists() {
                    run_maintainer_script(&preinst, package_name, "install")?;
                }
            } else if name.starts_with("data.tar") {
                anyhow::ensure!(control_seen, "Debian archive is missing its control member");
                anyhow::ensure!(!data_seen, "Debian archive contains multiple data members");
                data_seen = true;
                with_decompressed_tar(entry, &name, temp_dir, |reader| {
                    extract_tar_stream_to_root_at(root, reader, files)
                })?;
            }
        }

        anyhow::ensure!(control_seen, "Debian archive is missing its control member");
        anyhow::ensure!(data_seen, "Debian archive is missing its data member");
        Ok(())
    })
}

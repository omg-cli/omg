//! RPM epoch, version and release comparisons for DNF.

use anyhow::Result;

use super::DnfPackageManager;

pub(in crate::package_managers) mod evr;

const MAX_EVR_BYTES: usize = 64 * 1024;

fn validate_pair(left: &str, right: &str) -> Result<()> {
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
    Ok(())
}

pub(super) async fn compare_update_versions(left: &str, right: &str) -> Result<std::cmp::Ordering> {
    validate_pair(left, right)?;
    if left.len() + right.len() <= 512 {
        return Ok(evr::compare_pair(left, right));
    }
    let (left, right) = (left.to_owned(), right.to_owned());
    Ok(tokio::task::spawn_blocking(move || evr::compare_pair(&left, &right)).await?)
}

impl DnfPackageManager {
    pub(super) async fn compare_native_evrs(pairs: Vec<(String, String)>) -> Result<Vec<i32>> {
        if pairs.is_empty() {
            return Ok(Vec::new());
        }
        for (left, right) in &pairs {
            validate_pair(left, right)?;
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
}

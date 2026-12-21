//! Runtime end-of-life dates and shared lifecycle evaluator for `audit eol` and `doctor --eol`.
//!
//! Official upstream lifecycle sources:
//! - Node.js Release WG: <https://github.com/nodejs/Release/blob/main/schedule.json>
//! - Python PEP 602 / Developer's Guide: <https://devguide.python.org/versions/>
//! - Go Release Policy: <https://go.dev/doc/devel/release>
//! - Ruby Maintenance Branches: <https://www.ruby-lang.org/en/downloads/branches/>
//! - Eclipse Temurin / Adoptium Support: <https://adoptium.net/support/>
//! - PHP Supported Versions: <https://www.php.net/supported-versions.php>
//! - Erlang/OTP Release Policy: <https://www.erlang.org/doc/system/principles.html>
//! - Swift Release Policy: <https://www.swift.org/download/>
//! - Microsoft .NET Lifecycle Policy: <https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core>
//!
//! Rolling-release runtimes without fixed per-branch calendar EOL dates
//! (`rust`, `zig`, `bun`, `deno`) intentionally have no table rows and evaluate
//! to [`EolStatus::Unknown`].

use anyhow::{Context, Result};

/// Managed language runtimes evaluated by [`evaluate_eol_runtimes`].
pub(crate) const EOL_RUNTIMES: &[&str] = &[
    "node", "python", "rust", "go", "ruby", "java", "php", "erlang", "swift", "dotnet", "zig",
    "bun", "deno",
];

/// Lifecycle status for an installed managed runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EolStatus {
    /// Supported and more than six calendar months away from its EOL date.
    Active,
    /// Within six calendar months of its EOL date.
    EndingSoon,
    /// Past its published EOL date.
    Eol,
    /// No fixed calendar EOL date exists for this runtime/version (e.g. rolling releases).
    Unknown,
}

/// Evaluated EOL status for one detected managed runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeEolFinding {
    pub runtime: &'static str,
    pub version: String,
    pub status: EolStatus,
    pub eol_date: Option<&'static str>,
}

/// One EOL entry: match on runtime name + version component prefix.
pub(crate) struct EolEntry {
    pub runtime: &'static str,
    pub version_prefix: &'static [u64],
    pub eol_date: &'static str,
}

/// Canonical upstream EOL dates (UTC `YYYY-MM-DD`).
pub(crate) const EOL_TABLE: &[EolEntry] = &[
    // Node.js (Node.js Release WG schedule.json)
    EolEntry {
        runtime: "node",
        version_prefix: &[16],
        eol_date: "2023-09-11",
    },
    EolEntry {
        runtime: "node",
        version_prefix: &[17],
        eol_date: "2022-06-01",
    },
    EolEntry {
        runtime: "node",
        version_prefix: &[18],
        eol_date: "2025-04-30",
    },
    EolEntry {
        runtime: "node",
        version_prefix: &[19],
        eol_date: "2023-06-01",
    },
    EolEntry {
        runtime: "node",
        version_prefix: &[20],
        eol_date: "2026-04-30",
    },
    EolEntry {
        runtime: "node",
        version_prefix: &[21],
        eol_date: "2024-06-01",
    },
    EolEntry {
        runtime: "node",
        version_prefix: &[22],
        eol_date: "2027-04-30",
    },
    EolEntry {
        runtime: "node",
        version_prefix: &[23],
        eol_date: "2025-06-01",
    },
    EolEntry {
        runtime: "node",
        version_prefix: &[24],
        eol_date: "2028-04-30",
    },
    EolEntry {
        runtime: "node",
        version_prefix: &[25],
        eol_date: "2026-06-01",
    },
    EolEntry {
        runtime: "node",
        version_prefix: &[26],
        eol_date: "2029-04-30",
    },
    // Python (PEP 602 / devguide.python.org)
    EolEntry {
        runtime: "python",
        version_prefix: &[3, 7],
        eol_date: "2023-06-27",
    },
    EolEntry {
        runtime: "python",
        version_prefix: &[3, 8],
        eol_date: "2024-10-31",
    },
    EolEntry {
        runtime: "python",
        version_prefix: &[3, 9],
        eol_date: "2025-10-31",
    },
    EolEntry {
        runtime: "python",
        version_prefix: &[3, 10],
        eol_date: "2026-10-31",
    },
    EolEntry {
        runtime: "python",
        version_prefix: &[3, 11],
        eol_date: "2027-10-31",
    },
    EolEntry {
        runtime: "python",
        version_prefix: &[3, 12],
        eol_date: "2028-10-31",
    },
    EolEntry {
        runtime: "python",
        version_prefix: &[3, 13],
        eol_date: "2029-10-31",
    },
    EolEntry {
        runtime: "python",
        version_prefix: &[3, 14],
        eol_date: "2030-10-31",
    },
    EolEntry {
        runtime: "python",
        version_prefix: &[3, 15],
        eol_date: "2031-10-31",
    },
    // Go (go.dev/doc/devel/release — two newest major releases supported)
    EolEntry {
        runtime: "go",
        version_prefix: &[1, 19],
        eol_date: "2023-09-06",
    },
    EolEntry {
        runtime: "go",
        version_prefix: &[1, 20],
        eol_date: "2024-02-06",
    },
    EolEntry {
        runtime: "go",
        version_prefix: &[1, 21],
        eol_date: "2024-08-13",
    },
    EolEntry {
        runtime: "go",
        version_prefix: &[1, 22],
        eol_date: "2025-02-11",
    },
    EolEntry {
        runtime: "go",
        version_prefix: &[1, 23],
        eol_date: "2025-08-12",
    },
    EolEntry {
        runtime: "go",
        version_prefix: &[1, 24],
        eol_date: "2026-02-10",
    },
    EolEntry {
        runtime: "go",
        version_prefix: &[1, 25],
        eol_date: "2026-08-19",
    },
    EolEntry {
        runtime: "go",
        version_prefix: &[1, 26],
        eol_date: "2027-02-28",
    },
    // Ruby (ruby-lang.org/en/downloads/branches/)
    EolEntry {
        runtime: "ruby",
        version_prefix: &[2, 7],
        eol_date: "2023-03-31",
    },
    EolEntry {
        runtime: "ruby",
        version_prefix: &[3, 0],
        eol_date: "2024-03-31",
    },
    EolEntry {
        runtime: "ruby",
        version_prefix: &[3, 1],
        eol_date: "2025-03-31",
    },
    EolEntry {
        runtime: "ruby",
        version_prefix: &[3, 2],
        eol_date: "2026-03-31",
    },
    EolEntry {
        runtime: "ruby",
        version_prefix: &[3, 3],
        eol_date: "2027-03-31",
    },
    EolEntry {
        runtime: "ruby",
        version_prefix: &[3, 4],
        eol_date: "2028-03-31",
    },
    EolEntry {
        runtime: "ruby",
        version_prefix: &[4, 0],
        eol_date: "2029-03-31",
    },
    // Java / Eclipse Temurin (adoptium.net/support/)
    EolEntry {
        runtime: "java",
        version_prefix: &[8],
        eol_date: "2030-12-31",
    },
    EolEntry {
        runtime: "java",
        version_prefix: &[11],
        eol_date: "2026-09-30",
    },
    EolEntry {
        runtime: "java",
        version_prefix: &[17],
        eol_date: "2029-09-30",
    },
    EolEntry {
        runtime: "java",
        version_prefix: &[18],
        eol_date: "2022-09-20",
    },
    EolEntry {
        runtime: "java",
        version_prefix: &[19],
        eol_date: "2023-03-21",
    },
    EolEntry {
        runtime: "java",
        version_prefix: &[20],
        eol_date: "2023-09-19",
    },
    EolEntry {
        runtime: "java",
        version_prefix: &[21],
        eol_date: "2031-09-30",
    },
    EolEntry {
        runtime: "java",
        version_prefix: &[22],
        eol_date: "2024-09-17",
    },
    EolEntry {
        runtime: "java",
        version_prefix: &[23],
        eol_date: "2025-03-18",
    },
    EolEntry {
        runtime: "java",
        version_prefix: &[24],
        eol_date: "2025-09-16",
    },
    EolEntry {
        runtime: "java",
        version_prefix: &[25],
        eol_date: "2033-09-30",
    },
    EolEntry {
        runtime: "java",
        version_prefix: &[26],
        eol_date: "2026-09-18",
    },
    // PHP (php.net/supported-versions.php)
    EolEntry {
        runtime: "php",
        version_prefix: &[8, 1],
        eol_date: "2025-12-31",
    },
    EolEntry {
        runtime: "php",
        version_prefix: &[8, 2],
        eol_date: "2026-12-31",
    },
    EolEntry {
        runtime: "php",
        version_prefix: &[8, 3],
        eol_date: "2027-12-31",
    },
    EolEntry {
        runtime: "php",
        version_prefix: &[8, 4],
        eol_date: "2028-12-31",
    },
    EolEntry {
        runtime: "php",
        version_prefix: &[8, 5],
        eol_date: "2029-12-31",
    },
    // Erlang/OTP (3 active major releases, ~3 years per major)
    EolEntry {
        runtime: "erlang",
        version_prefix: &[25],
        eol_date: "2025-05-31",
    },
    EolEntry {
        runtime: "erlang",
        version_prefix: &[26],
        eol_date: "2026-05-31",
    },
    EolEntry {
        runtime: "erlang",
        version_prefix: &[27],
        eol_date: "2027-05-31",
    },
    EolEntry {
        runtime: "erlang",
        version_prefix: &[28],
        eol_date: "2028-05-31",
    },
    // Swift (swift.org — ~2 minor releases maintained)
    EolEntry {
        runtime: "swift",
        version_prefix: &[5, 10],
        eol_date: "2025-03-31",
    },
    EolEntry {
        runtime: "swift",
        version_prefix: &[6, 0],
        eol_date: "2025-09-30",
    },
    EolEntry {
        runtime: "swift",
        version_prefix: &[6, 1],
        eol_date: "2026-03-31",
    },
    EolEntry {
        runtime: "swift",
        version_prefix: &[6, 2],
        eol_date: "2026-09-30",
    },
    // .NET (Microsoft .NET Lifecycle Policy: LTS 3y, STS 24m from .NET 9+)
    EolEntry {
        runtime: "dotnet",
        version_prefix: &[6],
        eol_date: "2024-11-12",
    },
    EolEntry {
        runtime: "dotnet",
        version_prefix: &[7],
        eol_date: "2024-05-14",
    },
    EolEntry {
        runtime: "dotnet",
        version_prefix: &[8],
        eol_date: "2026-11-10",
    },
    EolEntry {
        runtime: "dotnet",
        version_prefix: &[9],
        eol_date: "2026-11-10",
    },
    EolEntry {
        runtime: "dotnet",
        version_prefix: &[10],
        eol_date: "2028-11-14",
    },
];

/// Numeric components of a decorated runtime version.
///
/// Parsing stops at the first non-numeric suffix, so distro revisions do not
/// affect runtime lifecycle matching.
#[must_use]
pub(crate) fn version_components(version: &str) -> Vec<u64> {
    let numeric_prefix = version
        .strip_prefix(['v', 'V'])
        .unwrap_or(version)
        .split(|character: char| !character.is_ascii_digit() && character != '.')
        .next()
        .unwrap_or("");
    numeric_prefix
        .split('.')
        .map_while(|part| part.parse::<u64>().ok())
        .collect()
}

/// Find the EOL entry matching a runtime + installed version components.
/// Component-prefix match prevents Python `3.13` from ever matching `3.1`.
pub(crate) fn find_eol_entry(
    runtime: &str,
    version_components: &[u64],
) -> Option<&'static EolEntry> {
    EOL_TABLE
        .iter()
        .find(|e| e.runtime == runtime && version_components.starts_with(e.version_prefix))
}

/// Return the UTC timestamp six calendar months after `now`.
///
/// Calendar arithmetic must run on [`jiff::Zoned`]. `jiff::Timestamp` only
/// supports fixed-duration units and rejects spans containing months.
pub(crate) fn eol_warning_cutoff(now: jiff::Timestamp) -> Result<jiff::Timestamp, jiff::Error> {
    now.to_zoned(jiff::tz::TimeZone::UTC)
        .checked_add(jiff::Span::new().months(6))
        .map(|zoned| zoned.timestamp())
}

/// Parse an ISO-8601 `YYYY-MM-DD` EOL date as a UTC midnight [`jiff::Timestamp`].
pub fn parse_eol_timestamp(eol_date: &str) -> Result<jiff::Timestamp> {
    let date = jiff::civil::Date::strptime("%Y-%m-%d", eol_date)
        .map_err(|error| anyhow::anyhow!("Invalid EOL date '{eol_date}': {error}"))?;
    let zoned = date
        .at(0, 0, 0, 0)
        .to_zoned(jiff::tz::TimeZone::UTC)
        .with_context(|| format!("Failed to convert EOL date '{eol_date}' to UTC"))?;
    Ok(zoned.timestamp())
}

/// Evaluate all detected managed runtimes against [`EOL_TABLE`] at `now`.
///
/// Single source of truth shared by `omg audit eol` and `omg doctor --eol`.
/// A runtime within six calendar months of its EOL date is classified as
/// [`EolStatus::EndingSoon`]; past its EOL date is [`EolStatus::Eol`]; missing
/// from [`EOL_TABLE`] (e.g. rolling releases) is [`EolStatus::Unknown`].
pub fn evaluate_eol_runtimes(
    now: jiff::Timestamp,
    probe: impl Fn(&str) -> Option<String>,
) -> Result<Vec<RuntimeEolFinding>> {
    let warning_ts = eol_warning_cutoff(now).context("Failed to compute EOL warning window")?;
    let mut findings = Vec::new();
    for &runtime in EOL_RUNTIMES {
        let Some(version) = probe(runtime) else {
            continue;
        };
        let components = version_components(&version);
        let Some(entry) = find_eol_entry(runtime, &components) else {
            findings.push(RuntimeEolFinding {
                runtime,
                version,
                status: EolStatus::Unknown,
                eol_date: None,
            });
            continue;
        };
        let eol_ts = parse_eol_timestamp(entry.eol_date)
            .with_context(|| format!("Invalid EOL date {:?} for {runtime}", entry.eol_date))?;
        let status = if now > eol_ts {
            EolStatus::Eol
        } else if warning_ts > eol_ts {
            EolStatus::EndingSoon
        } else {
            EolStatus::Active
        };
        findings.push(RuntimeEolFinding {
            runtime,
            version,
            status,
            eol_date: Some(entry.eol_date),
        });
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_3_13_does_not_match_3_1() {
        assert_eq!(
            find_eol_entry("python", &[3, 13]).map(|entry| entry.version_prefix),
            Some(&[3, 13][..])
        );
    }

    #[test]
    fn node_major_only_matches_full_prefix() {
        assert!(find_eol_entry("node", &[16]).is_some());
        assert!(find_eol_entry("node", &[160]).is_none());
    }

    #[test]
    fn unknown_runtime_has_no_eol_entry() {
        assert!(find_eol_entry("rust", &[1, 75]).is_none());
    }

    #[test]
    fn lifecycle_table_contains_recent_eol_cycles() {
        let expected = [
            ("node", &[17][..], "2022-06-01"),
            ("node", &[23][..], "2025-06-01"),
            ("node", &[25][..], "2026-06-01"),
            ("python", &[3, 14][..], "2030-10-31"),
            ("go", &[1, 23][..], "2025-08-12"),
            ("go", &[1, 24][..], "2026-02-10"),
            ("go", &[1, 25][..], "2026-08-19"),
            ("ruby", &[3, 4][..], "2028-03-31"),
            ("java", &[24][..], "2025-09-16"),
        ];

        for (runtime, version, eol_date) in expected {
            assert_eq!(
                find_eol_entry(runtime, version).map(|entry| entry.eol_date),
                Some(eol_date),
                "missing or stale lifecycle row for {runtime} {version:?}"
            );
        }
    }

    #[test]
    fn warning_cutoff_uses_calendar_months_in_utc() {
        let now = "2026-01-15T12:00:00Z"
            .parse::<jiff::Timestamp>()
            .expect("valid timestamp");
        let expected = "2026-07-15T12:00:00Z"
            .parse::<jiff::Timestamp>()
            .expect("valid timestamp");

        assert_eq!(
            eol_warning_cutoff(now).expect("calendar arithmetic"),
            expected
        );
    }

    #[test]
    fn all_eol_table_dates_parse_as_valid_iso_dates() {
        for entry in EOL_TABLE {
            parse_eol_timestamp(entry.eol_date).unwrap_or_else(|err| {
                panic!(
                    "EOL_TABLE entry {} {:?} has invalid date {}: {err}",
                    entry.runtime, entry.version_prefix, entry.eol_date
                )
            });
        }
    }

    #[test]
    fn expanded_2026_runtimes_have_expected_eol_entries() {
        for (runtime, version, expected) in [
            ("python", &[3, 15][..], "2031-10-31"),
            ("go", &[1, 26][..], "2027-02-28"),
            ("php", &[8, 3][..], "2027-12-31"),
            ("php", &[8, 4][..], "2028-12-31"),
            ("php", &[8, 5][..], "2029-12-31"),
            ("erlang", &[26][..], "2026-05-31"),
            ("erlang", &[27][..], "2027-05-31"),
            ("erlang", &[28][..], "2028-05-31"),
            ("swift", &[6, 0][..], "2025-09-30"),
            ("swift", &[6, 1][..], "2026-03-31"),
            ("swift", &[6, 2][..], "2026-09-30"),
            ("dotnet", &[8][..], "2026-11-10"),
            ("dotnet", &[9][..], "2026-11-10"),
            ("dotnet", &[10][..], "2028-11-14"),
        ] {
            assert_eq!(
                find_eol_entry(runtime, version).map(|entry| entry.eol_date),
                Some(expected),
                "missing or wrong EOL row for {runtime} {version:?}"
            );
        }
    }

    #[test]
    fn evaluate_eol_runtimes_classifies_active_ending_soon_eol_and_unknown() -> Result<()> {
        let now: jiff::Timestamp = "2026-06-15T00:00:00Z".parse()?;
        let findings = evaluate_eol_runtimes(now, |runtime| match runtime {
            "node" => Some("22.12.0".to_owned()),  // Active (2027-04-30)
            "dotnet" => Some("8.0.10".to_owned()), // EndingSoon (2026-11-10)
            "go" => Some("1.24.2".to_owned()),     // Eol (2026-02-10)
            "rust" => Some("1.95.0".to_owned()),   // Unknown (rolling)
            _ => None,
        })?;
        assert_eq!(
            findings,
            vec![
                RuntimeEolFinding {
                    runtime: "node",
                    version: "22.12.0".to_owned(),
                    status: EolStatus::Active,
                    eol_date: Some("2027-04-30"),
                },
                RuntimeEolFinding {
                    runtime: "rust",
                    version: "1.95.0".to_owned(),
                    status: EolStatus::Unknown,
                    eol_date: None,
                },
                RuntimeEolFinding {
                    runtime: "go",
                    version: "1.24.2".to_owned(),
                    status: EolStatus::Eol,
                    eol_date: Some("2026-02-10"),
                },
                RuntimeEolFinding {
                    runtime: "dotnet",
                    version: "8.0.10".to_owned(),
                    status: EolStatus::EndingSoon,
                    eol_date: Some("2026-11-10"),
                },
            ]
        );
        Ok(())
    }

    #[test]
    fn parse_eol_timestamp_rejects_malformed_dates() {
        assert!(parse_eol_timestamp("not-a-date").is_err());
        assert!(parse_eol_timestamp("2026-02-30").is_err());
    }
}

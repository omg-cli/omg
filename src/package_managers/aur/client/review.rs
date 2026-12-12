//! Display a bounded preview of reviewed PKGBUILD inputs and full install hooks.

use std::path::Path;

use anyhow::Result;
use owo_colors::OwoColorize;

use super::MAX_PKGBUILD_REVIEW_BYTES;

pub(super) fn pkgbuild_review_text(bytes: &[u8]) -> Result<String> {
    anyhow::ensure!(
        bytes.len() <= MAX_PKGBUILD_REVIEW_BYTES,
        "PKGBUILD exceeds the {MAX_PKGBUILD_REVIEW_BYTES} byte review limit"
    );
    let text = String::from_utf8_lossy(bytes);
    Ok(text
        .chars()
        .filter(|character| {
            matches!(character, '\n' | '\t')
                || (!character.is_control()
                    && !matches!(
                        character,
                        '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                    ))
        })
        .collect())
}

/// Diagnostic preview: threat-relevant assignments first, then fill. The
/// SHA-256 still covers every byte of every reviewed file.
const MAX_PKGBUILD_PREVIEW_LINES: usize = 8;
const PREVIEW_LINE_CHARS: usize = 96;
const PREVIEW_ASSIGNMENTS: &[&str] = &[
    "source",
    "sha256sums",
    "sha512sums",
    "b2sums",
    "install",
    "url",
    "depends",
    "pkgver",
];

fn pkgbuild_maintainer(text: &str) -> Option<String> {
    text.lines().take(30).find_map(|line| {
        let trimmed = line.trim();
        let rest = trimmed
            .strip_prefix("# Maintainer:")
            .or_else(|| trimmed.strip_prefix("# Contributor:"))?;
        let cleaned = crate::cli::style::sanitize_terminal_text(rest.trim());
        (!cleaned.is_empty()).then_some(cleaned)
    })
}

fn preview_pkgbuild_lines(text: &str) -> Vec<(usize, &str)> {
    let mut priority = Vec::new();
    let mut other = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let numbered = (index + 1, line);
        let name = trimmed.split(['=', '(']).next().unwrap_or_default().trim();
        if PREVIEW_ASSIGNMENTS.contains(&name) {
            priority.push(numbered);
            if priority.len() == MAX_PKGBUILD_PREVIEW_LINES {
                return priority;
            }
        } else if other.len() < MAX_PKGBUILD_PREVIEW_LINES {
            other.push(numbered);
        }
    }
    priority.extend(
        other
            .into_iter()
            .take(MAX_PKGBUILD_PREVIEW_LINES - priority.len()),
    );
    priority
}

fn join_limited(values: &[String], cap: usize) -> String {
    let shown = values
        .iter()
        .take(cap)
        .map(|value| crate::cli::style::sanitize_terminal_text(value))
        .collect::<Vec<_>>()
        .join(", ");
    if values.len() > cap {
        format!("{shown}, +{} more", values.len() - cap)
    } else {
        shown
    }
}

pub(super) struct AurReviewFiles<'a> {
    pub(super) relative: &'a Path,
    pub(super) bytes: usize,
    pub(super) digest: String,
}

/// Keep untrusted source names visible as single-line data, including literal
/// backslashes, controls and invisible Unicode. Filesystem and hash inputs
/// retain their original bytes.
pub(super) fn review_path(path: &Path) -> String {
    path.to_string_lossy().escape_debug().to_string()
}

pub(super) fn pkgbuild_review_panel(
    package: &str,
    digest: &str,
    review: &str,
    pkgbuild_path: &Path,
    extra_files: &[AurReviewFiles<'_>],
    install_hooks: &[(String, String)],
    verbose: bool,
) -> String {
    use crate::cli::chrome;

    let package = crate::cli::style::sanitize_terminal_text(package);
    let trimmed = review.trim_end();
    let total_lines = trimmed.lines().count();
    let meta = crate::package_managers::pkgbuild::PkgBuild::parse_content(trimmed).ok();
    let version = meta.as_ref().map(|pkg| {
        format!(
            "{}-{}",
            crate::cli::style::sanitize_terminal_text(&pkg.version.to_string()),
            crate::cli::style::sanitize_terminal_text(&pkg.release)
        )
    });
    let url = meta.as_ref().and_then(|pkg| {
        let url = crate::cli::style::sanitize_terminal_text(&pkg.url);
        (!url.is_empty()).then_some(url)
    });
    let depends = meta
        .as_ref()
        .filter(|pkg| !pkg.depends.is_empty())
        .map(|pkg| join_limited(&pkg.depends, 5));
    let maintainer = pkgbuild_maintainer(trimmed);

    let mut lines = Vec::new();
    lines.push(String::new());
    if crate::cli::style::colors_enabled() {
        lines.push(format!(
            "  {}  {}  {}",
            chrome::accent_rail(),
            "AUR".bold(),
            package.bold()
        ));
    } else {
        lines.push(format!("  {}  AUR  {package}", chrome::accent_rail()));
    }
    lines.push(chrome::rail_line(""));
    lines.push(chrome::rail_line(&chrome::digest_stripe(digest)));
    lines.push(chrome::rail_line(""));

    let package_value = match version {
        Some(version) => format!("{package}  {version}"),
        None => package,
    };
    lines.push(chrome::kv("package", &package_value));
    if let Some(url) = url {
        lines.push(chrome::kv("url", &chrome::osc8_http(&url, &url)));
    }
    if let Some(depends) = depends {
        lines.push(chrome::kv("depends", &depends));
    }
    if let Some(maintainer) = maintainer {
        lines.push(chrome::kv("maint", &maintainer));
    }

    let mut file_names = vec!["PKGBUILD".to_string()];
    file_names.extend(extra_files.iter().map(|file| review_path(file.relative)));
    lines.push(chrome::kv("files", &file_names.join("  ")));
    lines.push(chrome::kv("sha-256", digest));
    lines.push(chrome::kv(
        "open",
        &chrome::osc8_file(pkgbuild_path, &review_path(pkgbuild_path)),
    ));
    lines.push(chrome::rail_line(""));

    if verbose {
        for (number, line) in trimmed.lines().enumerate() {
            lines.push(chrome::snippet_line(number + 1, line));
        }
        for file in extra_files {
            lines.push(chrome::rail_line(""));
            lines.push(chrome::kv(
                "file",
                &format!(
                    "{}  {} B  {}",
                    review_path(file.relative),
                    file.bytes,
                    file.digest
                ),
            ));
        }
    } else {
        let preview = preview_pkgbuild_lines(trimmed);
        let shown = preview.len();
        for (number, line) in preview {
            lines.push(chrome::snippet_line(
                number,
                &chrome::truncate_chars(line, PREVIEW_LINE_CHARS),
            ));
        }
        lines.push(chrome::rail_line(""));
        lines.push(chrome::rail_line(&format!(
            "{shown} of {total_lines} lines · remaining source hashed, not printed"
        )));
        lines.push(chrome::rail_line("omg -v dumps the full PKGBUILD"));
        lines.push(chrome::rail_line(
            "user-submitted · digest seals every reviewed file",
        ));
    }

    // Pacman executes declared install hooks as root after the unprivileged
    // build, so their contents belong in the approval decision, not just
    // their digests. The archived .INSTALL is later byte-checked against
    // these reviewed bytes before any root installation.
    for (name, contents) in install_hooks {
        lines.push(chrome::rail_line(""));
        lines.push(chrome::kv("hook", &review_path(Path::new(name))));
        for (number, line) in contents.lines().enumerate() {
            lines.push(chrome::snippet_line(number + 1, line));
        }
    }

    lines.join("\n")
}

pub(super) fn pkgbuild_review_prompt(package: &str) -> String {
    let package = crate::cli::style::sanitize_terminal_text(package);
    format!("Build {package} from this PKGBUILD?")
}

#[cfg(test)]
pub(super) fn pkgbuild_review_summary(package: &str, digest: &str, file_count: usize) -> String {
    use crate::cli::chrome;
    let package = crate::cli::style::sanitize_terminal_text(package);
    let short = if digest.len() > 12 {
        format!("{}…", &digest[..12])
    } else {
        digest.to_string()
    };
    let files = if file_count == 1 {
        "1 file".to_string()
    } else {
        format!("{file_count} files")
    };
    if crate::cli::style::colors_enabled() {
        format!(
            "  {}  {}  {package}  {}  {files}",
            chrome::accent_rail(),
            "AUR".bold(),
            short.dimmed()
        )
    } else {
        format!("  |  AUR  {package}  {short}  {files}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkgbuild_review_panel_escapes_repository_filenames() {
        let filename = Path::new("patch\x1b[2J\r\u{202e}.diff");
        let files = [AurReviewFiles {
            relative: filename,
            bytes: 1,
            digest: "abc".to_string(),
        }];
        for verbose in [false, true] {
            let panel = pkgbuild_review_panel(
                "fixture",
                "abc",
                "pkgname=fixture\n",
                Path::new("PKGBUILD"),
                &files,
                &[],
                verbose,
            );
            assert!(!panel.contains("\x1b[2J"));
            assert!(!panel.contains('\r'));
            assert!(!panel.contains('\u{202e}'));
            assert!(panel.contains("patch\\u{1b}[2J\\r\\u{202e}.diff"));
        }
    }

    #[test]
    fn source_filename_review_escapes_controls_without_hiding_identity() {
        let raw = "patch\n\r\u{1b}[2J\u{202e}\u{200b}\u{2028}\\n.diff";
        let file = AurReviewFiles {
            relative: Path::new(raw),
            bytes: 12,
            digest: "a".repeat(64),
        };
        for verbose in [false, true] {
            let panel = pkgbuild_review_panel(
                "demo",
                &"b".repeat(64),
                "pkgname=demo",
                Path::new("/tmp/PKGBUILD"),
                std::slice::from_ref(&file),
                &[],
                verbose,
            );
            assert!(!panel.contains(raw));
            assert!(!panel.contains('\r'));
            for control in ['\u{202e}', '\u{200b}', '\u{2028}'] {
                assert!(!panel.contains(control));
            }
            assert!(panel.contains("patch\\n\\r\\u{1b}[2J\\u{202e}\\u{200b}\\u{2028}\\\\n.diff"));
        }
    }

    #[test]
    fn header_comments_and_blank_lines_count_only_toward_the_source_total() {
        let review = "# shellcheck shell=bash\n\n# Maintainer: Alice\npkgname=demo\npkgver=1";
        let panel = pkgbuild_review_panel(
            "demo",
            "abc",
            review,
            Path::new("PKGBUILD"),
            &[],
            &[],
            false,
        );
        assert!(panel.contains("maint"));
        assert!(panel.contains("Alice"));
        assert!(panel.contains("2 of 5 lines"));
        assert!(!panel.contains("shellcheck"));
    }

    #[test]
    fn preview_prioritizes_assignments_without_losing_source_line_numbers() {
        let review = concat!(
            "pkgname=demo\n",
            "other=unprinted\n",
            "source=a\ndepends=b\nurl=c\ninstall=d\n",
            "pkgver=e\nsha256sums=f\nsha512sums=g\nb2sums=h\n",
        );
        assert_eq!(
            preview_pkgbuild_lines(review),
            [
                (3, "source=a"),
                (4, "depends=b"),
                (5, "url=c"),
                (6, "install=d"),
                (7, "pkgver=e"),
                (8, "sha256sums=f"),
                (9, "sha512sums=g"),
                (10, "b2sums=h")
            ],
        );
        assert_eq!(
            preview_pkgbuild_lines("foo=1\n  pkgver=1\n# ignored\n\n=orphan"),
            [(2, "  pkgver=1"), (1, "foo=1"), (5, "=orphan")],
        );
    }

    #[test]
    fn credit_is_bounded_and_skips_empty_values() {
        assert_eq!(
            pkgbuild_maintainer("# Maintainer: \n# Contributor: Ada").as_deref(),
            Some("Ada"),
        );
        let deep = format!("{}# Maintainer: outside", "# header\n".repeat(30));
        assert_eq!(pkgbuild_maintainer(&deep), None);
    }

    #[test]
    #[serial_test::serial]
    fn colored_review_limits_dependencies_and_renders_unparsed_source() {
        temp_env::with_vars([("NO_COLOR", None), ("OMG_COLORS", Some("always"))], || {
            let path = Path::new("PKGBUILD");
            let panel = pkgbuild_review_panel(
                "demo",
                "abc",
                "depends=('one' 'two' 'three' 'four' 'five' 'six')",
                path,
                &[],
                &[],
                false,
            );
            assert!(panel.contains("one, two, three, four, five, +1 more"));
            assert!(panel.contains("\x1b["));
            let broken = pkgbuild_review_panel("demo", "abc", "depends=(", path, &[], &[], true);
            assert!(broken.contains("demo"));
            assert!(broken.contains("depends"));
            assert!(pkgbuild_review_summary("demo", "abc", 1).contains("1 file"));
        });
    }
}

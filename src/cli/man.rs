//! Man page generation for OMG CLI
//!
//! Generates man pages from clap command definitions using `clap_mangen`.

use anyhow::{Context, Result};
use clap::CommandFactory;
use clap_mangen::Man;
use std::fs;
use std::path::{Path, PathBuf};

use super::args::Cli;
use super::style;

fn resolve_output_path(output_dir: Option<String>, data_dir: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = output_dir {
        expand_tilde(&dir)
    } else {
        // Default to the user's XDG/platform data dir (typically ~/.local/share/man/man1)
        data_dir
            .unwrap_or_else(|| expand_tilde("~/.local/share"))
            .join("man")
            .join("man1")
    }
}

/// Generate man pages for all OMG commands
pub fn generate(output_dir: Option<String>) -> Result<()> {
    let output_path = resolve_output_path(output_dir, dirs::data_dir());

    // Create output directory if it doesn't exist
    fs::create_dir_all(&output_path)
        .with_context(|| format!("Failed to create directory: {}", output_path.display()))?;

    println!(
        "{} Generating man pages to {}",
        style::info("→"),
        style::sanitize_terminal_text(&output_path.display().to_string())
    );

    let cmd = Cli::command();
    let mut generated = 0;

    // Generate main omg man page
    let man = Man::new(cmd.clone());
    let man_path = output_path.join("omg.1");
    let mut buffer = Vec::new();
    man.render(&mut buffer)?;
    fs::write(&man_path, buffer)
        .with_context(|| format!("Failed to write {}", man_path.display()))?;
    println!("  {} omg.1", style::success("✓"));
    generated += 1;

    generated += render_subcommand_pages(&cmd, &output_path, "omg", "omg")?;

    println!();
    println!("{} Generated {} man pages", style::success("✓"), generated);
    println!();
    println!("{} To view: man omg", style::dim("Tip:"));
    println!(
        "{}",
        style::dim("     You may need to run 'mandb' to update the man database.")
    );

    Ok(())
}

fn render_subcommand_pages(
    command: &clap::Command,
    output: &Path,
    file_prefix: &str,
    display_prefix: &str,
) -> Result<usize> {
    let mut generated = 0;
    for subcommand in command.get_subcommands().filter(|cmd| !cmd.is_hide_set()) {
        let file_name = format!("{file_prefix}-{}", subcommand.get_name());
        let display_name = format!("{display_prefix} {}", subcommand.get_name());
        let path = output.join(format!("{file_name}.1"));
        let mut buffer = Vec::new();
        Man::new(subcommand.clone().bin_name(display_name.clone())).render(&mut buffer)?;
        fs::write(&path, buffer).with_context(|| format!("Failed to write {}", path.display()))?;
        println!("  {} {file_name}.1", style::success("✓"));
        generated += 1 + render_subcommand_pages(subcommand, output, &file_name, &display_name)?;
    }
    Ok(generated)
}

/// Expand a leading `~`, `~/`, or `~\` against the platform home directory.
fn expand_tilde(path: &str) -> PathBuf {
    expand_tilde_with(path, dirs::home_dir())
}

fn expand_tilde_with(path: &str, home_dir: Option<PathBuf>) -> PathBuf {
    if let Some(home) = home_dir {
        if path == "~" {
            return home;
        }
        if let Some(rest) = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\")) {
            return home.join(rest);
        }
    }
    PathBuf::from(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_output_path_falls_back_when_data_dir_is_missing() {
        let path = resolve_output_path(None, None);
        assert!(path.ends_with("man/man1"));
        assert_eq!(
            resolve_output_path(Some("/tmp/custom".to_string()), None),
            PathBuf::from("/tmp/custom")
        );
        assert_eq!(
            resolve_output_path(None, Some(PathBuf::from("/var/share"))),
            PathBuf::from("/var/share/man/man1")
        );
    }

    #[test]
    fn expand_tilde_handles_bare_and_cross_platform_separators() {
        let home = PathBuf::from("/home/alice");
        assert_eq!(expand_tilde_with("~", Some(home.clone())), home);
        assert_eq!(
            expand_tilde_with("~/man/man1", Some(home.clone())),
            home.join("man/man1")
        );
        assert_eq!(
            expand_tilde_with("~\\man\\man1", Some(home.clone())),
            home.join("man\\man1")
        );
        assert_eq!(
            expand_tilde_with("~bob/man", Some(home.clone())),
            PathBuf::from("~bob/man")
        );
        assert_eq!(
            expand_tilde_with("/tmp/man", Some(home)),
            PathBuf::from("/tmp/man")
        );
        assert_eq!(expand_tilde_with("~", None), PathBuf::from("~"));
        assert_eq!(expand_tilde_with("~/man", None), PathBuf::from("~/man"));
    }
}

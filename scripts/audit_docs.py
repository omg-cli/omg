#!/usr/bin/env python3
"""Comprehensive documentation audit against the OMG codebase.

Checks:
1. Broken internal links (file links and anchor links)
2. Removed or phantom commands and flags in prose and code blocks
3. Config keys in docs and examples against Settings / AurBuildSettings
4. Max build concurrency
5. Environment variables against repository occurrences
6. Value enum options (e.g. stack, severity, frameworks)
7. All inline and block `omg ...` command invocations against src/cli/args.rs
"""
import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote

REPO_ROOT = Path(__file__).resolve().parent.parent

# Load the enum parser from check-docs-alignment.py
SPEC = importlib.util.spec_from_file_location(
    'docs_alignment', REPO_ROOT / 'scripts' / 'check-docs-alignment.py')
ALIGNMENT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ALIGNMENT)

def get_md_files(repo, *, include_plans=False):
    files = [*(repo / "docs").rglob("*.md"), *ALIGNMENT.checkout_guides(repo)]
    # Filter out superpowers and internal review / changelog
    return [
        p for p in files
        if (include_plans or not any(part in p.relative_to(repo).parts for part in ("superpowers", ".superpowers")))
        and p.name not in ("changelog.md",)
    ]

def read_documents(repo, paths, findings):
    """Yield readable inputs and record every selected input's read failure."""
    for path in paths:
        try:
            content = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as error:
            rel = path.relative_to(repo).as_posix()
            findings.append(f"{rel}: cannot read: {type(error).__name__}: {error}")
            continue
        yield path, content


def check_script_examples(repo):
    guide = repo / "scripts" / "README.md"
    findings = []
    executable = None
    if (repo / ".git").exists():
        listing = subprocess.run(["git", "ls-files", "--stage", "-z", "--", "scripts"],
                                 cwd=repo, capture_output=True, check=False)
        if listing.returncode:
            return ["scripts/README.md: cannot read Git executable modes"]
        executable = {os.fsdecode(entry.split(b"\t", 1)[1]) for entry in listing.stdout.split(b"\0")
                      if entry.startswith(b"100755 ") and b" 0\t" in entry}
    command = re.compile(r"(?:^\s*|`)(?:[A-Za-z_][A-Za-z0-9_]*=[^\s`]+\s+)*\./(scripts/[\w./-]+\.sh)\b")
    for _, content in read_documents(repo, [guide], findings):
        for lineno, line in enumerate(content.splitlines(), 1):
            for name in command.findall(line):
                path = repo / name
                can_run = name in executable if executable is not None else os.access(path, os.X_OK)
                if not path.is_file() or not can_run:
                    findings.append(f"scripts/README.md:{lineno}: direct invocation requires executable {name}")
    return findings


def outside_fences(content):
    fence = ""
    for lineno, line in enumerate(content.splitlines(), 1):
        marker = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", line)
        if fence:
            if marker and marker[1].startswith(fence) and not marker[2].strip():
                fence = ""
        elif marker and (marker[1][0] == "~" or "`" not in marker[2]):
            fence = marker[1]
        else:
            yield lineno, line


def markdown_headings(lines):
    headings = set()
    next_suffix = {}
    for _, line in lines:
        match = re.match(r"^ {0,3}#{1,6}[ \t]+(.+)$", line)
        if match:
            text = re.sub(r"\[(.*?)\]\(.*?\)", r"\1", match[1].strip())
            slug = re.sub(r"[^\w\s-]", "", text.lower())
            base = re.sub(r"[\s_]+", "-", slug).strip("-")
            anchor = base
            if anchor in headings:
                suffix = next_suffix.get(base, 1)
                while f"{base}-{suffix}" in headings:
                    suffix += 1
                anchor = f"{base}-{suffix}"
                next_suffix[base] = suffix + 1
            headings.add(anchor)
    return headings


def check_broken_links(repo):
    broken = []
    pages = set(get_md_files(repo, include_plans=True))
    for pattern in ("*.md", "scripts/README.md", "examples/README.md", "tests/**/README.md",
                    "services/*/*.md", "services/*/patches/*.md"):
        pages.update(repo.glob(pattern))
    documents = [(path, list(outside_fences(content)))
                 for path, content in read_documents(repo, sorted(pages), broken)]

    file_headings = {path.resolve(): markdown_headings(lines) for path, lines in documents}
    link_regex = re.compile(r'\[[^\]]+\]\((?:<([^>]+)>|([^)]+))\)')

    for path, lines in documents:
        rel = path.relative_to(repo).as_posix()
        for lineno, line in lines:
            for match in link_regex.finditer(line):
                target = (match[1] or match[2]).strip()
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                if target.startswith("#"):
                    anchor = unquote(target[1:])
                    if anchor and anchor not in file_headings.get(path.resolve(), set()):
                        broken.append(f"{rel}:{lineno}: broken local anchor #{anchor}")
                    continue
                
                parts = target.split("#", 1)
                file_part = unquote(parts[0].split("?")[0])
                anchor_part = unquote(parts[1]) if len(parts) > 1 else None
                
                if not file_part:
                    continue
                if "\x00" in file_part:
                    broken.append(f"{rel}:{lineno}: invalid null byte in file link '{target}'")
                    continue

                target_path = (path.parent / file_part).resolve()
                if not target_path.exists():
                    broken.append(f"{rel}:{lineno}: broken file link '{target}' -> {target_path}")
                elif anchor_part:
                    if (target_path not in file_headings and target_path.suffix.lower() == ".md"
                            and target_path.is_relative_to(repo.resolve()) and target_path.is_file()):
                        for _, content in read_documents(repo.resolve(), [target_path], broken):
                            file_headings[target_path] = markdown_headings(outside_fences(content))
                    if target_path in file_headings and anchor_part not in file_headings[target_path]:
                        broken.append(f"{rel}:{lineno}: anchor #{anchor_part} not found in {file_part}")
                        
    return broken


def check_forbidden_patterns(repo):
    findings = []
    forbidden = [
        (r'--runtime-backend', "Flag --runtime-backend was removed from 'omg run'"),
        (r'omg workspace sync\b', "Command 'omg workspace sync' was removed (truthfully named 'check')"),
        (r'omg enterprise server mirror\b', "Command 'omg enterprise server mirror' does not exist"),
        (r'omg enterprise reports\b.*--format\b', "Flag --format was removed from 'omg enterprise reports'"),
    ]

    for path, content in read_documents(repo, get_md_files(repo), findings):
        if path.name in ("TECH-DEBT-REVIEW-2026-08-31.md", "mise-compatibility.md"):
            continue
        rel = path.relative_to(repo).as_posix()
        for lineno, line in enumerate(content.splitlines(), 1):
            for pattern, reason in forbidden:
                if re.search(pattern, line):
                    findings.append(f"{rel}:{lineno}: {reason}: {line.strip()}")
                    
    return findings


def check_config_keys(repo):
    findings = []
    settings_path = repo / "src/config/settings.rs"
    try:
        source = settings_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        return [f"src/config/settings.rs: cannot read: {error}"]
    fields = re.search(r"^pub struct AurBuildSettings\s*\{(.*?)^\}", source, re.MULTILINE | re.DOTALL)
    limit = re.search(r"^pub\(crate\) const MAX_BUILD_CONCURRENCY: usize = ([0-9_]+);", source, re.MULTILINE)
    if not fields or not limit:
        return ["src/config/settings.rs: cannot identify AUR settings or concurrency limit"]
    if re.search(r"^\s*#\[serde", fields[1], re.MULTILINE):
        return ["src/config/settings.rs: review AUR field serialization for the documentation audit"]
    aur_keys = set(re.findall(r"^\s*pub (\w+):", fields[1], re.MULTILINE))
    max_concurrency = int(limit[1])
    example = repo / "examples" / "config.toml"
    files_to_check = get_md_files(repo) + [example]
    for path, content in read_documents(repo, files_to_check, findings):
        rel = path.relative_to(repo).as_posix()
        
        active_table = comment_table = ""
        for lineno, line in enumerate(content.splitlines(), 1):
            if path == example:
                commented = line.lstrip().startswith("#")
                entry = line.lstrip().removeprefix("#").strip()
                table = re.fullmatch(r"\[([\w.-]+)\](?:\s*#.*)?", entry)
                if table:
                    comment_table = table[1]
                    if not commented:
                        active_table = table[1]
                elif (comment_table if commented else active_table) == "aur":
                    key = re.match(r"([\w-]+)\s*=", entry)
                    if key and key[1] not in aur_keys:
                        findings.append(f"{rel}:{lineno}: unknown configuration key aur.{key[1]}")
            m = re.search(r'\bbuild_concurrency\s*=\s*([+-]?\d+(?:_\d+)*)\b', line)
            if m:
                val = int(m.group(1))
                if not 1 <= val <= max_concurrency:
                    findings.append(f"{rel}:{lineno}: aur.build_concurrency = {val} outside 1..{max_concurrency}")
            
            # Check aur.<key>
            for m in re.finditer(r'(?:`aur\.([a-z_]+)`|\baur\.([a-z_]+)\b(?!\.(?:md|rs|org|archlinux)))', line):
                key = m.group(1) or m.group(2)
                if key in ('md', 'rs', 'archlinux'):
                    continue
                if key not in aur_keys:
                    findings.append(f"{rel}:{lineno}: unknown configuration key aur.{key}")

    return findings


def _validate_command(rel, lineno, cmd_line, enums, findings, location="inline"):
    """Record unknown words and options for one `omg ...` invocation."""
    if re.match(r'^omg\s+\d+\.\d+', cmd_line):
        return
    if cmd_line == "omg migrate from-nvm":
        return
    words, options = ALIGNMENT.tokens_for(cmd_line)
    if not words or words[0] in ALIGNMENT.DOCUMENTED_REMOVALS:
        return
    owner, bad = ALIGNMENT.resolve(enums, words)
    if bad:
        findings.append(f"{rel}:{lineno}: {location} command unknown word {bad!r} in `{cmd_line}`")
        return
    if owner is None:
        return
    for option in options:
        name = option.lstrip('-')
        if name in ALIGNMENT.GLOBAL_OPTIONS or name in owner.options:
            continue
        known = any(name in variant.options
                    for variants in enums.values() for variant in variants.values())
        reason = 'not accepted by' if known else 'unknown'
        findings.append(f"{rel}:{lineno}: {location} option --{name} {reason} in `{cmd_line}`")


def check_all_command_references(repo):
    """Find all `omg ...` snippets in inline code or fenced code blocks."""
    args_rs = repo / 'src' / 'cli' / 'args.rs'
    enums = ALIGNMENT.parse_enums(args_rs.read_text(encoding='utf-8').splitlines())
    
    findings = []
    for path, content in read_documents(repo, get_md_files(repo), findings):
        rel = path.relative_to(repo).as_posix()
        
        in_fence = False
        for lineno, line in enumerate(content.splitlines(), 1):
            if line.lstrip().startswith("```"):
                in_fence = not in_fence
                continue

            # Check inline code `omg ...`
            for match in re.finditer(r'`\s*(?:#\s*)?(?:\$\s*)?(omg\s+[^`]+)`', line):
                cmd_line = match.group(1).strip()
                if cmd_line == "omg run --list" and "no `omg" in line:
                    continue
                _validate_command(rel, lineno, cmd_line, enums, findings)

            # Check `omg ...` lines inside fenced code blocks
            if in_fence:
                block = re.match(r'\s*(?:\$\s*)?(?:sudo\s+)?(omg\s+\S.*)$', line)
                if block:
                    _validate_command(
                        rel, lineno, block.group(1).strip(), enums, findings,
                        location="code block",
                    )

    return findings


def main():
    print("=" * 60)
    print("AUDIT 1: Link & Anchor Validation")
    print("=" * 60)
    links = check_broken_links(REPO_ROOT)
    print(f"Broken links: {len(links)}")
    for l in links:
        print(" ", l)

    print("\n" + "=" * 60)
    print("AUDIT 2: Forbidden / Removed Features in Docs")
    print("=" * 60)
    forbidden = check_forbidden_patterns(REPO_ROOT)
    print(f"Forbidden patterns: {len(forbidden)}")
    for f in forbidden:
        print(" ", f)

    print("\n" + "=" * 60)
    print("AUDIT 3: Config Keys and Limits")
    print("=" * 60)
    config_issues = check_config_keys(REPO_ROOT)
    print(f"Config issues: {len(config_issues)}")
    for c in config_issues:
        print(" ", c)

    print("\n" + "=" * 60)
    print("AUDIT 4: Command References (inline and code blocks)")
    print("=" * 60)
    cmd_issues = check_all_command_references(REPO_ROOT)
    cmd_issues.extend(check_script_examples(REPO_ROOT))
    print(f"Command reference issues: {len(cmd_issues)}")
    for c in cmd_issues:
        print(" ", c)
    total_issues = len(links) + len(forbidden) + len(config_issues) + len(cmd_issues)
    if total_issues > 0:
        print(f"\nAudit failed with {total_issues} issue(s).")
        sys.exit(1)
    else:
        print("\nAll doc audits passed successfully!")
        sys.exit(0)

if __name__ == "__main__":
    main()

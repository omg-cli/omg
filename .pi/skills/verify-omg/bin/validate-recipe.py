import json
import re
import sys


ROW = re.compile(
    r"(?P<name>\S+)(?: \(\+\d+ language packs\))?\s+\S+\s+"
    r"(?:(?:ℹ|i|⚠|!)\s+)?(?P<source>Official|AUR)(?:\s+.*)?"
)


def check_search(output, query, limit, source):
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if len(lines) < 3 or not lines[0].endswith(" Search") or lines[1] != query:
        raise ValueError(f"missing search results for {query}")
    rows = lines[2:]
    if re.fullmatch(r"\(\+\d+ more packages\.\.\.\)", rows[-1]):
        rows.pop()
    if not 1 <= len(rows) <= limit:
        raise ValueError(f"expected 1 to {limit} displayed packages")
    matched = False
    for row in rows:
        result = ROW.fullmatch(row)
        if not result or (source == "Official" and result["source"] != "Official"):
            raise ValueError("unexpected package row or source")
        if query in result["name"] and source == result["source"]:
            matched = True
    if not matched:
        raise ValueError(f"no matching {source} package row for {query}")


def validate(recipe, output):
    if recipe == "inspect-history":
        if json.loads(output) != []:
            raise ValueError("fresh verification history must be an empty JSON array")
        return
    output = re.sub(r"\x1b\[[0-9;:]*m", "", output)
    if recipe in ("runtime-list-installed", "runtime-list-available"):
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        if not lines or not re.fullmatch(r"(?:\[OMG\]|OMG)\s+node versions", lines[0]):
            raise ValueError("expected the Node versions heading")
        if recipe == "runtime-list-installed":
            empty = "ℹ No installed versions. Run `omg list node --available` to see available versions."
            if lines[1:] != [empty]:
                raise ValueError("expected only the empty Node inventory in the verification sandbox")
            return
        if len(lines) < 2 or lines[1] != "→ Available remote versions:":
            raise ValueError("expected a remote Node version listing")
        rows = lines[2:]
        release = r"•\s+v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?(?:\s+\([^()]+\))?"
        if not 1 <= len(rows) <= 20 or not all(re.fullmatch(release, row) for row in rows):
            raise ValueError("expected 1 to 20 Node release rows")
    elif recipe == "search-empty":
        if output.strip() != "No results found for 'omg-verification-no-such-package-9f67a4'":
            raise ValueError("expected only the no-results message for the fixture query")
    elif recipe in ("search-official", "search-detailed"):
        check_search(output, "zsh", 3, "Official")
    elif recipe == "search-aur":
        check_search(output, "visual-studio-code", 5, "AUR")
    else:
        raise ValueError(f"unknown verification recipe: {recipe}")


if __name__ == "__main__":
    try:
        validate(sys.argv[1], sys.stdin.buffer.read().decode("utf-8"))
    except (ValueError, IndexError) as error:
        sys.exit(str(error))

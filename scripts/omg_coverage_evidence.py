"""Strict LCOV, LLVM 22 and Git evidence readers for the OMG coverage gate."""

from dataclasses import dataclass
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess

COUNTER_LIMIT = 2**63 - 1


def _construct_charge(work, amount):
    work[0] -= amount
    if work[0] < 0:
        raise ValueError('Source construct work bound exceeded')


@dataclass(frozen=True)
class Coverage:
    files: int
    found: int
    hit: int
    mapped: int
    mapped_hit: int
    sha256: str
    sections: dict | None = None


def unsigned(text):
    if not re.fullmatch(r"[0-9]+", text):
        raise ValueError("Invalid LCOV nonnegative integer")
    return int(text)


def read_coverage(path, side=None):
    raw = Path(path).read_bytes()
    seen = set()
    source = None
    counts = {}
    summaries = {}
    sections = {}
    found = hit = mapped = mapped_hit = 0
    for line in raw.decode("utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        if line.startswith("SF:"):
            if source is not None:
                raise ValueError("Unterminated LCOV section")
            source = line[3:]
            if not source or source in seen:
                raise ValueError("Missing or duplicate LCOV source file")
            seen.add(source)
            counts = {}
            summaries = {}
        elif line == "end_of_record":
            if source is None or set(summaries) != {"LF", "LH"}:
                raise ValueError("Missing LCOV file section or line summaries")
            actual_hit = sum(count > 0 for count in counts.values())
            if summaries["LH"] > summaries["LF"]:
                raise ValueError("LCOV covered lines exceed instrumented lines")
            if summaries["LF"] > 0 and not counts:
                raise ValueError("LCOV report is missing mapped line data")
            # LLVM file summaries aggregate function instantiation groups;
            # DA records are the merged file mapping. They can legitimately
            # differ. Enforce both metrics, without dropping either surface.
            # llvm/tools/llvm-cov/{CoverageReport,CoverageExporterLcov}.cpp
            sections[source] = {"counts": counts, **summaries}
            found += summaries["LF"]
            hit += summaries["LH"]
            mapped += len(counts)
            mapped_hit += actual_hit
            source = None
        elif line.startswith("DA:"):
            if source is None:
                raise ValueError("Line data outside LCOV section")
            fields = line[3:].split(",")
            if len(fields) not in (2, 3):
                raise ValueError("Invalid LCOV line record")
            number, count = map(unsigned, fields[:2])
            if number == 0 or number in counts:
                raise ValueError("Invalid or duplicate LCOV line number")
            if count >= COUNTER_LIMIT:
                raise ValueError(f"Invalid LCOV coverage counter ({side or path}) at {source}:{number}: "
                                 f"{count}; wrapped or saturated count")
            counts[number] = count
        elif line.startswith(("LF:", "LH:")):
            key = line[:2]
            if source is None or key in summaries:
                raise ValueError("Misplaced or duplicate LCOV summary")
            summaries[key] = unsigned(line[3:])
        elif line.startswith("TN:"):
            if source is not None:
                raise ValueError("Test name inside LCOV section")
        elif line.startswith(("FN:", "FNDA:", "FNF:", "FNH:", "BRDA:",
                              "BRF:", "BRH:", "VER:")):
            if source is None:
                raise ValueError("Coverage record outside LCOV section")
        else:
            raise ValueError("Unknown LCOV record")
    if source is not None or not seen or found == 0 or mapped == 0:
        raise ValueError("Incomplete or empty LCOV report")
    return Coverage(len(seen), found, hit, mapped, mapped_hit,
                    hashlib.sha256(raw).hexdigest(), sections)


def require_no_regression(base, head):
    for value in (base, head):
        if min(value.found, value.hit, value.mapped, value.mapped_hit) < 0 or value.hit > value.found or value.mapped_hit > value.mapped:
            raise ValueError("Invalid normalized coverage counts")
    if head.hit * base.found < base.hit * head.found:
        raise ValueError(
            f"Line coverage decreased: base {base.hit}/{base.found}, "
            f"head {head.hit}/{head.found}")
    if head.mapped_hit * base.mapped < base.mapped_hit * head.mapped:
        raise ValueError(
            f"Mapped line coverage decreased: base {base.mapped_hit}/{base.mapped}, "
            f"head {head.mapped_hit}/{head.mapped}")


def source_blobs(repo, commit):
    if not re.fullmatch(r"[0-9a-f]{40}", commit or "") or commit == "0" * 40:
        raise ValueError("Exact source commit required")
    listing = subprocess.run(["git", "-C", str(repo), "ls-tree", "-r", "--name-only", "-z", commit],
                             check=True, capture_output=True, timeout=30)
    if not listing.stdout.endswith(b"\0"):
        raise ValueError("Incomplete source path listing")
    paths = [raw.decode("utf-8") for raw in listing.stdout.split(b"\0")[:-1]]
    if any("\n" in name or "\r" in name for name in paths):
        raise ValueError("Unsupported newline in source path")
    names = [name for name in paths if name.endswith(".rs")]
    batch = subprocess.run(["git", "-C", str(repo), "cat-file", "--batch"],
        input="".join(commit + ":" + name + "\n" for name in names).encode(),
        check=True, capture_output=True, timeout=30).stdout
    blobs = {}; offset = 0
    for name in names:
        end = batch.index(b"\n", offset)
        _, kind, size = batch[offset:end].split()
        if kind != b"blob":
            raise ValueError("Exact source blob missing")
        size = int(size); start = end + 1
        blobs[name] = batch[start:start + size]
        if len(blobs[name]) != size or batch[start + size:start + size + 1] != b"\n":
            raise ValueError("Incomplete source blob batch")
        offset = start + size + 1
    if offset != len(batch):
        raise ValueError("Unexpected source blob batch tail")
    return blobs


def canonical_source(filename, sources):
    if not filename.startswith("/") or ".." in filename.split("/") or "\\" in filename:
        raise ValueError("Invalid coverage source path")
    matches = [name for name in sources if filename.endswith("/" + name)]
    if len(matches) != 1:
        raise ValueError("Ambiguous or missing coverage source identity")
    return matches[0]


def _read_region_document(path):
    archive_limit = 32 * 1024 * 1024
    with Path(path).open("rb") as archive:
        raw = archive.read(archive_limit + 1)
    if len(raw) > archive_limit:
        raise ValueError("Region archive exceeds bound")
    with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as stream:
        decoded = stream.read(256 * 1024 * 1024 + 1)
    if len(decoded) > 256 * 1024 * 1024:
        raise ValueError("Region JSON exceeds bound")
    value = json.loads(decoded)
    if value.get("type") != "llvm.coverage.json.export" or value.get("version") != "3.1.0" or len(value.get("data", [])) != 1:
        raise ValueError("Unsupported region schema")
    return value["data"][0]


def region_evidence(path, coverage, sources, side=None):
    data = _read_region_document(path); files = {}; mappings = {}
    for item in data["files"]:
        name = canonical_source(item["filename"], sources)
        if name in files:
            raise ValueError("Duplicate region source")
        files[name] = item["summary"]["lines"]
        mappings[name] = item
    sections = {canonical_source(name, sources): dict(item) for name, item in coverage.sections.items()}
    if len(sections) != len(coverage.sections) or files.keys() != sections.keys():
        raise ValueError("Region/LCOV source set mismatch")
    for name, item in sections.items():
        if (files[name]["count"], files[name]["covered"]) != (item["LF"], item["LH"]):
            raise ValueError("Region/LCOV summary mismatch")
        item["segments"] = mappings[name].get("segments")
        item["expansions"] = mappings[name].get("expansions")
    # LLVM's JSON exporter clamps uint64 counts to INT64_MAX. Saturation
    # cannot establish execution; an unsigned underflow also appears positive.
    # https://github.com/llvm/llvm-project/blob/main/llvm/tools/llvm-cov/CoverageExporterJson.cpp
    for function in data["functions"]:
        for region in function["regions"]:
            if len(region) > 4 and type(region[4]) is int and region[4] >= COUNTER_LIMIT:
                file_id = region[5] if len(region) > 5 else None
                names = function["filenames"]
                filename = names[file_id] if type(file_id) is int and 0 <= file_id < len(names) else "<unknown>"
                raise ValueError(f"Invalid JSON region coverage counter ({side or path}) at {filename}:{region[0]}: "
                                 f"{region[4]}; wrapped or saturated count")
    return data["functions"], sections


@dataclass(frozen=True)
class ObservedOwner:
    name: str
    count: int
    regions: tuple
    rows: tuple


@dataclass(frozen=True)
class ObservedFile:
    filename: str
    source_sha256: str
    inventory_sha256: str
    owners: tuple
    groups: tuple
    segments: tuple
    rows: tuple
    summary: tuple


class _ObserverWork:
    def __init__(self, shared=None):
        self.remaining = 20_000_000
        self.shared = shared

    def spend(self, units=1):
        if self.shared is not None:
            _construct_charge(self.shared, units)
        self.remaining -= units
        if self.remaining < 0:
            raise ValueError('LLVM observer work bound exceeded')


def _llvm22_segments(regions, work):
    ordered = sorted((tuple(r[:2]), tuple(r[2:4]), r[4]) for r in regions)
    ordered.sort(key=lambda r: (r[0], -r[1][0], -r[1][1]))
    combined = []
    for region in ordered:
        work.spend()
        if combined and combined[-1][:2] == region[:2]:
            count = combined[-1][2] + region[2]
            if count >= COUNTER_LIMIT:
                raise ValueError('LLVM observer merged counter is saturated')
            combined[-1] = (region[0], region[1], count)
        else:
            combined.append(region)
    result = []; active = []

    def start(region, location, entry, skip=False):
        count, has_count = (0, False) if skip else (region[2], True)
        if (result and not entry and not skip and result[-1][3] == has_count
                and result[-1][2] == count and not result[-1][4]):
            return
        work.spend()
        result.append((location[0], location[1], count, has_count, entry, False))

    def complete(location, first):
        nonlocal active
        active[first:] = sorted(active[first:], key=lambda r: r[1])
        size = len(active)
        for index in range(first + 1, size):
            work.spend()
            previous, current = active[index - 1], active[index]
            at = previous[1]
            if location is not None and at == location:
                break
            if at == current[1]:
                continue
            for other in range(index + 1, size):
                work.spend()
                if current[1] == active[other][1]:
                    current = active[other]
            start(current, at, False)
        last = active[-1]
        if first and last[1] != location:
            start(active[first - 1], last[1], False)
        elif not first and (location is None or location != last[1]):
            start(last, last[1], False, True)
        active = active[:first]

    for index, region in enumerate(combined):
        work.spend(len(active) + 1)
        kept = [r for r in active if r[1] > region[0]]
        done = [r for r in active if r[1] <= region[0]]
        active = kept + done
        if done:
            complete(region[0], len(kept))
        if region[0] == region[1]:
            skipped = index + 1 == len(combined)
            start(active[-1] if active else region, region[0], True, skipped)
            if skipped and active:
                start(active[-1], region[0], False)
            continue
        if index + 1 == len(combined) or region[0] != combined[index + 1][0]:
            start(region, region[0], True)
        active.append(region)
    if active:
        complete(None, 0)
    return tuple(result)


def _llvm22_rows(segments, work):
    by_line = {}
    for segment in segments:
        by_line.setdefault(segment[0], []).append(segment)
    result = []; wrapped = None
    for line in range(1, max(by_line, default=0) + 1):
        current = by_line.get(line, ())
        work.spend(len(current) + 1)
        entries = [s for s in current if s[3] and s[4] and not s[5]]
        skipped = bool(current and not current[0][3] and current[0][4])
        mapped = ((not skipped and ((wrapped is not None and wrapped[3]) or entries))
                  or any(s[3] and s[4] for s in current))
        if mapped:
            result.append((line, max([wrapped[2] if wrapped else 0] + [s[2] for s in entries])))
        if current:
            wrapped = current[-1]
    return tuple(result)


def observe_llvm22_file(filename, source, functions, record, lcov):
    """Reconcile the bounded LLVM 22 kind-0 observer model, without source credit.

    The model follows rust-lang/llvm-project at
    1cb4e3833c1919c2e6fb579a23ac0e2b22587b7e. Its immutable result preserves
    every compiled copy. It does not establish retention, folding or deletion.
    """
    def require(condition, message):
        if not condition:
            raise ValueError('LLVM observer ' + message)

    require(type(source) is bytes and len(source) <= 1024 * 1024, 'source exceeds byte bound')
    try:
        text = source.decode('utf-8')
    except UnicodeDecodeError as error:
        raise ValueError('LLVM observer source is not UTF-8') from error
    require('\r' not in text, 'source must retain raw LF identity')
    lines = text.split('\n')
    require(len(lines) <= 65_536, 'source exceeds line bound')
    boundaries = []
    for line in lines:
        offset = 1; positions = {1}
        for character in line:
            offset += len(character.encode('utf-8')); positions.add(offset)
        boundaries.append(positions)

    def position(line, column):
        return (type(line) is int and type(column) is int and 1 <= line <= len(lines)
                and column in boundaries[line - 1])

    def counter(value):
        return type(value) is int and 0 <= value < COUNTER_LIMIT

    require(type(filename) is str and filename.startswith('/') and '\\' not in filename
            and '..' not in filename.split('/'), 'raw filename is invalid')
    require(type(record) is dict and record.get('filename') == filename, 'file identity mismatch')
    require(all(record.get(key) == [] for key in ('branches', 'mcdc_records', 'expansions')),
            'unsupported file schema')
    require(type(functions) is list and len(functions) <= 100_000, 'function inventory exceeds bound')
    selected = []; names = set(); region_total = 0
    for owner in functions:
        require(type(owner) is dict and type(owner.get('filenames')) is list
                and owner['filenames'] and all(type(path) is str for path in owner['filenames']),
                'invalid function filename inventory')
        if filename not in owner['filenames']:
            continue
        require(owner['filenames'] == [filename], 'unsupported cross-file owner')
        require(type(owner.get('name')) is str and owner['name'] and owner['name'] not in names,
                'duplicate or missing owner inventory identity')
        names.add(owner['name'])
        require(counter(owner.get('count')), 'invalid owner inventory counter')
        require(owner.get('branches') == [] and owner.get('mcdc_records') == [],
                'unsupported owner schema')
        regions = owner.get('regions')
        require(type(regions) is list and regions, 'empty owner inventory')
        region_total += len(regions)
        require(region_total <= 50_000, 'region inventory exceeds bound')
        for region in regions:
            require(type(region) is list and len(region) == 8
                    and all(type(value) is int for value in region), 'invalid region schema')
            require(position(region[0], region[1]) and position(region[2], region[3]),
                    'region source byte boundary mismatch')
            require(tuple(region[:2]) <= tuple(region[2:4]), 'reversed region geometry')
            require(counter(region[4]), 'invalid or saturated region counter')
            require(region[5:] == [0, 0, 0], 'unsupported region kind or filename relationship')
        selected.append(owner)
    require(selected, 'missing selected owner inventory')
    raw_segments = record.get('segments')
    require(type(raw_segments) is list and len(raw_segments) <= 100_000, 'segment inventory exceeds bound')
    for segment in raw_segments:
        require(type(segment) is list and len(segment) == 6
                and position(segment[0], segment[1]) and counter(segment[2])
                and all(type(flag) is bool for flag in segment[3:]), 'invalid segment schema')
    require(type(lcov) is dict and type(lcov.get('counts')) is dict, 'missing LCOV inventory')
    require(all(type(line) is int and 1 <= line <= len(lines) and counter(count)
                for line, count in lcov['counts'].items()), 'invalid LCOV row inventory')
    work = _ObserverWork(); owners = []; grouped = {}
    for owner in selected:
        rows = _llvm22_rows(_llvm22_segments(owner['regions'], work), work)
        owners.append(ObservedOwner(owner['name'], owner['count'],
                                    tuple(tuple(row) for row in owner['regions']), rows))
        grouped.setdefault(tuple(owner['regions'][0][:2]), []).append(len(owners) - 1)
    groups = tuple((key, tuple(indices)) for key, indices in sorted(grouped.items()))
    summaries = {
        'lines': tuple(sum(max((len(owners[i].rows), sum(count > 0 for _, count in owners[i].rows))[metric]
                                  for i in indices) for _, indices in groups) for metric in (0, 1)),
        'regions': tuple(sum(max((len(owners[i].regions), sum(row[4] > 0 for row in owners[i].regions))[metric]
                                    for i in indices) for _, indices in groups) for metric in (0, 1)),
        'functions': (len(groups), sum(any(owners[i].count > 0 for i in indices) for _, indices in groups)),
        'instantiations': (len(owners), sum(owner.count > 0 for owner in owners)),
    }
    require(type(record.get('summary')) is dict, 'missing summary inventory')
    for kind, expected in summaries.items():
        summary = record['summary'].get(kind, {})
        require(type(summary) is dict, f'invalid {kind} summary inventory')
        pair = (summary.get('count'), summary.get('covered'))
        require(all(counter(value) for value in pair) and pair == expected,
                f'{kind} summary reconciliation failed')
    require(counter(lcov.get('LF')) and counter(lcov.get('LH'))
            and (lcov['LF'], lcov['LH']) == summaries['lines'], 'LCOV summary reconciliation failed')
    segments = _llvm22_segments([row for owner in selected for row in owner['regions']], work)
    require(tuple(tuple(row) for row in raw_segments) == segments, 'complete segment reconciliation failed')
    rows = _llvm22_rows(segments, work)
    require(tuple(sorted(lcov['counts'].items())) == rows, 'every DA count reconciliation failed')
    digest = hashlib.sha256(json.dumps(selected, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return ObservedFile(filename, hashlib.sha256(source).hexdigest(), digest, tuple(owners), groups,
                        segments, rows, summaries['lines'])


@dataclass(frozen=True)
class ObserverProjection:
    removed_groups: tuple
    removed_owners: tuple
    summary: tuple
    rows: tuple


def project_observer_groups(observed, removed_groups, *, _work=None):
    """Reconstruct a whole-group omission; this is not a source deletion proof."""
    if (not isinstance(observed, ObservedFile) or type(removed_groups) not in (tuple, list)
            or any(type(key) is not tuple or len(key) != 2
                   or any(type(value) is not int for value in key) for key in removed_groups)):
        raise ValueError('Projection requires exact whole observer group keys')
    selected = set(removed_groups)
    inventory = {key for key, _ in observed.groups}
    if len(selected) != len(removed_groups) or selected - inventory:
        raise ValueError('Projection requires unique existing whole observer group keys')
    removed = {index for key, indices in observed.groups if key in selected for index in indices}
    kept = [(key, indices) for key, indices in observed.groups if key not in selected]
    summary = tuple(sum(max((len(observed.owners[i].rows),
                             sum(count > 0 for _, count in observed.owners[i].rows))[metric]
                            for i in indices) for _, indices in kept) for metric in (0, 1))
    work = _ObserverWork() if _work is None else _work
    if not isinstance(work, _ObserverWork):
        raise ValueError('Projection requires a bounded observer work owner')
    segments = _llvm22_segments([row for index, owner in enumerate(observed.owners)
                                if index not in removed for row in owner.regions], work)
    return ObserverProjection(tuple(sorted(selected)),
                              tuple(owner.name for index, owner in enumerate(observed.owners)
                                    if index in removed), summary, _llvm22_rows(segments, work))


def _diff_changed_lines(repo, base_sha, head_sha):
    for commit in (base_sha, head_sha):
        if not re.fullmatch(r"[0-9a-f]{40}", commit or "") or commit == "0" * 40:
            raise ValueError("Exact source commit required")
    diff = subprocess.run(
        ["git", "-c", "core.quotepath=false", "-C", str(repo), "diff",
         "--no-renames", "-U0", base_sha, head_sha, "--", "*.rs"],
        check=True, capture_output=True, text=True, timeout=60,
    ).stdout
    changed = {}
    current = None
    hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
    for line in diff.splitlines():
        if line.startswith("+++ "):
            target = line[4:]
            current = target[2:] if target.startswith("b/") else None
            continue
        if current is None:
            continue
        match = hunk_re.match(line)
        if not match:
            continue
        start = int(match.group(1))
        count = 1 if match.group(2) is None else int(match.group(2))
        if count > 0:
            changed.setdefault(current, set()).update(range(start, start + count))
    return changed


def require_diff_coverage(base, head, repo, base_sha, head_sha):
    require_no_regression(base, head)
    changed = _diff_changed_lines(repo, base_sha, head_sha)
    listing = subprocess.run(
        ["git", "-C", str(repo), "ls-tree", "-r", "--name-only", "-z", head_sha],
        check=True, capture_output=True, timeout=30,
    )
    if not listing.stdout.endswith(b"\0"):
        raise ValueError("Incomplete source path listing")
    head_paths = {raw.decode("utf-8") for raw in listing.stdout.split(b"\0")[:-1]
                  if raw.decode("utf-8").endswith(".rs")}
    head_by_rel = {}
    for filename, section in (head.sections or {}).items():
        rel = canonical_source(filename, head_paths)
        if rel in head_by_rel:
            raise ValueError(f"Duplicate canonical coverage source: {rel}")
        head_by_rel[rel] = section["counts"]
    checked_files = 0
    checked_lines = 0
    uncovered = []
    for path in sorted(changed):
        counts = head_by_rel.get(path)
        if counts is None:
            continue
        checked_files += 1
        for line in sorted(changed[path]):
            if line in counts:
                checked_lines += 1
                if counts[line] == 0:
                    uncovered.append(f"{path}:{line}")
    if uncovered:
        sample = ", ".join(uncovered[:25])
        suffix = f" (+{len(uncovered) - 25} more)" if len(uncovered) > 25 else ""
        raise ValueError(f"New uncovered instrumented lines ({len(uncovered)}): {sample}{suffix}")
    return {
        "mode": "diff-coverage",
        "checked_files": checked_files,
        "checked_changed_instrumented_lines": checked_lines,
    }

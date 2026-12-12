"""Index compiled Rust owners and project their regions onto source lines."""

import bisect
from collections import Counter, deque
from dataclasses import dataclass, field
import re

from omg_coverage_evidence import _construct_charge, _llvm22_rows, _llvm22_segments


def source_owner_span(owner, name, files, source):
    if (len(owner["filenames"]) != 1 or files.get(owner["filenames"][0]) != name
            or not owner["regions"]):
        return None
    start = len(source) + 1; endpoint = (0, 0)
    for region in owner['regions']:
        if (len(region) != 8 or any(type(value) is not int for value in region)
                or min(region[:4]) < 1 or region[0] > region[2] or region[2] > len(source)
                or region[1] > len(source[region[0] - 1].encode('utf-8')) + 1
                or region[3] > len(source[region[2] - 1].encode('utf-8')) + 1
                or (region[0] == region[2] and region[1] >= region[3])
                or region[4] < 0 or region[5:] != [0, 0, 0]):
            return None
        start = min(start, region[0]); endpoint = max(endpoint, (region[2], region[3]))
    end, end_column = endpoint
    declaration = source[start - 1]
    function = re.fullmatch(
        r"([ \t]*)(?:(?:pub(?:\([^()]*\))?|async|unsafe|const)\s+)*fn\s+[A-Za-z_]\w*[^{}]*\{\s*",
        declaration)
    header = declaration if function else None
    if not (function and source[end - 1].rstrip() == function[1] + "}"
            and end_column > len(function[1]) + 1):
        declaration = None
    return start, end, declaration, header


def owner_covers_lines(regions, start, end):
    return all(any(region[0] <= line < region[2] or line == region[2] and region[3] > 1
                   for region in regions) for line in range(start, end + 1))


def region_overlaps_observed_lines(region, line_ends):
    start_line, start_column, end_line, end_column = region[:4]
    index = bisect.bisect_left(line_ends, (start_line, 0))
    if index < len(line_ends):
        line, width = line_ends[index]
        if line == start_line and start_column >= width:
            index += 1
    return index < len(line_ends) and (line_ends[index][0], 1) < (end_line, end_column)


def fragment_region_states(owner, first, last, source, work):
    """Clip raw regions to identical source bytes, preserving every region state."""
    low, high = (first, 1), (last, len(source[last - 1].encode()) + 1)
    regions = owner['regions']
    _construct_charge(work, len(regions) * (len(regions).bit_length() + 3))
    pieces = []
    for region in regions:
        start, end = max(tuple(region[:2]), low), min(tuple(region[2:4]), high)
        if start < end:
            pieces.append(((start[0] - first, start[1], end[0] - first, end[1], *region[5:]),
                           int(region[4] > 0)))
    pieces.sort()
    return tuple(shape for shape, _ in pieces), tuple(state for _, state in pieces)


@dataclass(frozen=True)
class CompiledOwnerSourceIndex:
    owners: list
    files: dict
    owner_count: int
    file_count: int
    inventories: dict
    name_counts: Counter
    source_names: frozenset | None
    declaration_ends: dict | None = None
    line_extents: dict = field(default_factory=dict, repr=False, compare=False)
    named_copies: dict = field(default_factory=dict, repr=False, compare=False)


def index_compiled_owner_sources(owners, files, work, source_names=None, *, index_declaration_ends=False):
    """Index the exact canonical-or-literal-suffix predicate once per owner set."""
    _construct_charge(work, len(owners))
    if source_names is not None:
        _construct_charge(work, len(source_names))
        _construct_charge(work, sum(len(name) for name in source_names))
        source_names = frozenset(source_names)
    aliases = {}; inventories = {}; names = Counter()
    declaration_ends = {} if index_declaration_ends else None
    for owner in owners:
        symbol = owner['name']; names[symbol] += 1
        if declaration_ends is not None:
            _construct_charge(work, 1)
            if symbol[3:4] == 'v':
                _construct_charge(work, 3)
                declaration_ends.setdefault(symbol[-2:], []).append(symbol)
        targets = set()
        _construct_charge(work, len(owner['filenames']))
        for path in owner['filenames']:
            if path not in aliases:
                _construct_charge(work, len(path))
                matches = ({files[path]} if path in files
                           and (source_names is None or files[path] in source_names) else set())
                for position, character in enumerate(path):
                    if character == '/':
                        _construct_charge(work, len(path) - position)
                        suffix = path[position + 1:]
                        if source_names is None or suffix in source_names:
                            matches.add(suffix)
                aliases[path] = matches
            _construct_charge(work, len(aliases[path]))
            targets.update(aliases[path])
        _construct_charge(work, len(targets))
        for target in targets:
            inventories.setdefault(target, []).append(owner)
    _construct_charge(work, len(inventories))
    _construct_charge(work, sum(len(rows) for rows in inventories.values()))
    return CompiledOwnerSourceIndex(owners, files, len(owners), len(files),
        {name: tuple(rows) for name, rows in inventories.items()}, names, source_names, declaration_ends)


def index_compiled_copy_substrings(index, name, selectors, work):
    """Find overlapping literal symbol selectors in a single pass over the owners."""
    keys = {key for key in selectors if key and (name, key) not in index.named_copies}
    if not keys:
        return
    transitions = [{}]
    failures = [0]
    outputs = [[]]
    for key in sorted(keys):
        _construct_charge(work, len(key) + 1)
        node = 0
        for character in key:
            next_node = transitions[node].get(character)
            if next_node is None:
                next_node = len(transitions)
                transitions[node][character] = next_node
                transitions.append({})
                failures.append(0)
                outputs.append([])
            node = next_node
        outputs[node].append(key)
    queue = deque(transitions[0].values())
    while queue:
        node = queue.popleft()
        for character, target in transitions[node].items():
            failure = failures[node]
            while failure and character not in transitions[failure]:
                _construct_charge(work, 1)
                failure = failures[failure]
            failures[target] = transitions[failure].get(character, 0)
            inherited = outputs[failures[target]]
            _construct_charge(work, 1 + len(inherited))
            outputs[target].extend(inherited)
            queue.append(target)
    matches = {key: [] for key in keys}
    owners = index.inventories.get(name, ())
    for offset, owner in enumerate(owners):
        symbol = owner['name']
        _construct_charge(work, 2 * len(symbol) + 1)
        found = set()
        node = 0
        for character in symbol:
            while node and character not in transitions[node]:
                node = failures[node]
            node = transitions[node].get(character, 0)
            if outputs[node]:
                _construct_charge(work, len(outputs[node]))
                found.update(outputs[node])
        for key in found:
            matches[key].append(offset)
    index.named_copies.update({(name, key): tuple(rows) for key, rows in matches.items()})


def compiled_owners_in_range(index, name, first, last, work, include_symbol=''):
    """Prefilter raw region scans and keep complete inventories of named copies."""
    owners = index.inventories.get(name, ())
    if name not in index.line_extents:
        _construct_charge(work, sum(2 * len(owner['regions']) + 1 for owner in owners))
        ranges = [
            (min((r[0] for r in owner['regions']), default=0),
             max((r[2] for r in owner['regions']), default=0), offset)
            for offset, owner in enumerate(owners)]
        _construct_charge(work, len(ranges) * (len(ranges).bit_length() + 2))
        ranges.sort()
        starts, furthest_stops = [], []
        for start, stop, _ in ranges:
            starts.append(start)
            furthest_stops.append(max(stop, furthest_stops[-1]) if furthest_stops else stop)
        index.line_extents[name] = starts, furthest_stops, ranges
    starts, furthest_stops, ranges = index.line_extents[name]
    left = bisect.bisect_left(furthest_stops, first)
    right = bisect.bisect_right(starts, last)
    _construct_charge(work, 2 * len(ranges).bit_length() + max(0, right - left))
    matches = {offset for _, stop, offset in ranges[left:right] if stop >= first}
    if include_symbol:
        key = name, include_symbol
        if key not in index.named_copies:
            _construct_charge(work, sum(len(owner['name']) + 1 for owner in owners))
            index.named_copies[key] = tuple(offset for offset, owner in enumerate(owners)
                                            if include_symbol in owner['name'])
        named = index.named_copies[key]
        _construct_charge(work, len(named))
        matches.update(named)
    _construct_charge(work, len(matches) * (len(matches).bit_length() + 1))
    return tuple(owners[offset] for offset in sorted(matches))


def _owner_line_counts(owner, work):
    work.spend(2 * len(owner['regions']))
    first = min(row[0] for row in owner['regions'])
    rows = [[row[0] - first + 1, row[1], row[2] - first + 1, *row[3:]]
            for row in owner['regions']]
    projected = _llvm22_rows(_llvm22_segments(rows, work), work)
    return {line + first - 1: count for line, count in projected}

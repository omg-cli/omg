"""Compare Pacman health, lookup, pattern and upgrade coverage."""

import bisect
import re
from collections import Counter

from omg_coverage_evidence import (
    COUNTER_LIMIT, _ObserverWork, _construct_charge,
)
from omg_coverage_identity import (
    compiled_hit_state_matching, direct_rust_callback_symbol, plain_rust_function_symbol,
    rust_same_crate_backref,
)
from omg_coverage_owners import (
    _owner_line_counts, compiled_owners_in_range,
)
from omg_coverage_runtime_fixtures import compiled_tokio_test_fixture
from omg_coverage_rust import _construct_ancestors


_PACMAN_CHILD_FIXTURE_DIGESTS = {
    'native_check_propagates_failure_and_sanitizes_diagnostic':
        '4ba20387cba17511c8a6f88c448f60b965bead75fb4082e8d9365c7b6bf279fa',
    'native_check_requires_success_and_bounds_elapsed_and_both_streams':
        '6323e36f933545da7d62d7a149d83918ce17a79ebce16c3ae0a77495a626929a',
}


def retained_native_check_symbols(index, work):
    _construct_charge(work, sum(len(symbol) + 1 for symbol in index.name_counts))
    return tuple(symbol for symbol in index.name_counts if 'native_check' in symbol)


def native_health_shell_owner_role(symbol, root, module_depth):
    if symbol == root:
        return ('entry',)
    for depth in (1, 2, 3):
        if direct_rust_callback_symbol(symbol, root, module_depth, depth):
            suffix = symbol[len('_R' + 'NC' * depth + root[2:]):]
            return ('callback', depth, suffix.removesuffix(rust_same_crate_backref(module_depth, depth)))
    for role, prefix, ending in (
        ('entry', '_RINvNCNC', 'EBe_'),
        ('body', '_RNCINvNCNC', 'E0Bg_'),
    ):
        prefix += root[2:] + '0012read_limited'
        if symbol.startswith(prefix) and symbol.endswith(ending):
            stream = re.fullmatch(r'NtNtCs[0-9A-Za-z]{1,32}_5tokio7process11(ChildStdout|ChildStderr)',
                                  symbol[len(prefix):-len(ending)])
            if stream is not None:
                return 'read', stream[1], role
    return None


def retired_pacman_health_shell(name, sides, indexes, head_constructs, head_names, native_symbols, work):
    """Account for the removed subprocess and both readers without reducing either base ratio."""
    digest = '7fd5fc9ad1fab39b3933ce325bd3976c729e3f584a019c980355c5c6bb8cfb09'
    replacement = {
        'check_native_local_db_health': 'bc4b94b93464b2b450ffe1504b50a6e17c3e8516161271efb0447fb8e17b499e',
        'inspect_native_local_database': '7e84678919162927ef1fe949718278fbf9f6dcd522641b109b9a68d6d553a7da',
    }
    if (head_constructs is None or 'bounded_native_check' in head_names
            or any('bounded_native_check' in symbol for symbol in native_symbols)):
        return None
    (before, counts), (after, head_counts) = sides
    if before is None or after is None:
        return None
    _construct_charge(work, len(before[1]) + len(after[1]))
    retired = [row for row in before[1] if row['kind'] == 'fn' and row['digest'] == digest]
    if len(retired) != 1:
        return None
    row, = retired
    if row['body'] in head_constructs[0] or row['digest'] in head_constructs[1]:
        return None
    code = before[0]
    first, last = code.region(row['first'], row['end'])[0::2]
    old, new = indexes
    namespace = ('omg_lib', 'package_managers', 'pacman_db', 'db')
    owners = compiled_owners_in_range(old, name, first, last, work, '20bounded_native_check')
    _construct_charge(work, sum(len(o['name']) + 3 * len(o['regions']) for o in owners))
    roots = [(owner, shape) for owner in owners if (shape := plain_rust_function_symbol(owner['name']))
             is not None and shape.identifiers == (*namespace, 'bounded_native_check')]
    if len(roots) != 2:
        return None
    expected = {('entry',), ('callback', 1, '0'), ('callback', 2, '00'),
                ('callback', 3, '000'), ('callback', 3, '00s_0')}
    expected.update(('read', stream, role) for stream in ('ChildStdout', 'ChildStderr')
                    for role in ('entry', 'body'))
    covered = set(); raw = []; witnesses = []
    for root, shape in roots:
        keys = {}
        for owner in owners:
            symbol = owner['name']
            role = native_health_shell_owner_role(symbol, root['name'], shape.modules)
            if role is None:
                continue
            if (role not in expected or role in keys or id(owner) in covered or old.name_counts[symbol] != 1
                    or len(owner['filenames']) != 1 or old.files.get(owner['filenames'][0]) != name
                    or owner.get('branches') or owner.get('mcdc_records')
                    or not 0 <= owner['count'] <= root['count'] < COUNTER_LIMIT
                    or any(not first <= r[0] <= r[2] <= last or r[5:] != [0, 0, 0]
                           or not 0 <= r[4] < COUNTER_LIMIT for r in owner['regions'])):
                return None
            keys[role] = symbol
            raw.extend(owner['regions'])
            covered.add(id(owner))
        if keys.keys() != expected:
            return None
        witnesses.append(list(keys.values()))
    if covered != {id(o) for o in owners if '20bounded_native_check' in o['name']
                   or any(r[0] <= last and first <= r[2] for r in o['regions'])}:
        return None
    projection = _owner_line_counts({'regions': raw}, _ObserverWork(work))
    if projection != {line: counts[line] for line in range(first, last + 1) if line in counts}:
        return None
    replacement_owners = []
    for declaration, fingerprint in replacement.items():
        scopes = [row for row in after[1] if row['kind'] == 'fn' and row['digest'] == fingerprint]
        if len(scopes) != 1:
            return None
        target, = scopes
        start, stop = after[0].region(target['first'], target['end'])[0::2]
        selected = compiled_owners_in_range(new, name, start, stop, work, declaration)
        active = [owner for owner in selected if (shape := plain_rust_function_symbol(owner['name']))
                  is not None and shape.identifiers == (*namespace, declaration)
                  and new.name_counts[owner['name']] == 1 and owner['count'] > 0
                  and owner['regions'][0][0] == start and head_counts.get(start, 0) > 0]
        if len(active) != 1:
            return None
        replacement_owners.append(active[0]['name'])
    return dict(file=name, kind='retired-pacman-health-shell', base_range=[first, last],
                base_lines=sorted(projection), token_sha256=digest, owners=witnesses,
                replacement_owners=replacement_owners, summary_credit=[0, 0], mapped_credit=[0, 0])


def retired_pacman_child_fixture(name, line, inventory, counts, indexes, head_constructs, head_names, work,
                                 native_check_symbols=None):
    """Retire the removed pacman subprocess tests without subtracting baseline rows."""
    if inventory is None or head_constructs is None or 'bounded_native_check' in head_names:
        return None
    code, rows = inventory[:2]
    _construct_charge(work, len(rows))
    candidates = [row for row in rows if row['kind'] == 'fn'
                  and row['digest'] in _PACMAN_CHILD_FIXTURE_DIGESTS.values()
                  and code.region(row['opening'], row['end'])[0] <= line <= code.region(row['end'], row['end'])[2]]
    if len(candidates) != 1:
        return None
    row, = candidates
    declaration = row['header'][row['header'].index('fn') + 1]
    bodies, statements = head_constructs
    if (_PACMAN_CHILD_FIXTURE_DIGESTS.get(declaration) != row['digest'] or declaration in head_names
            or row['body'] in bodies or row['digest'] in statements):
        return None
    base, head = indexes
    fixture = compiled_tokio_test_fixture(name, inventory, base, declaration, work,
                                         ('package_managers', 'pacman_db', 'db', 'native_health_tests'))
    if fixture is None:
        return None
    function, root, body, _ = fixture
    start, _, stop, _ = code.region(function['first'], function['end'])
    observed = compiled_owners_in_range(base, name, start, stop, work)
    _construct_charge(work, sum(len(owner['regions']) + 1 for owner in observed) + stop - start + 1)
    touching = [owner for owner in observed if any(r[0] <= stop and start <= r[2] for r in owner['regions'])]
    if native_check_symbols is None:
        native_check_symbols = retained_native_check_symbols(head, work)
    _construct_charge(work, sum(len(symbol) + 1 for symbol in native_check_symbols))
    if (len(touching) != 2 or {id(owner) for owner in touching} != {id(root), id(body)}
            or any(declaration in symbol or 'bounded_native_check' in symbol for symbol in native_check_symbols)):
        return None
    regions = root['regions'] + body['regions']
    _construct_charge(work, len(regions))
    if any(len(r) != 8 or not start <= r[0] <= r[2] <= stop or r[5:] != [0, 0, 0] for r in regions):
        return None
    projected = _owner_line_counts({'regions': regions}, _ObserverWork(work))
    expected = {number: counts[number] for number in range(start, stop + 1) if number in counts}
    if projected != expected or line not in expected:
        return None
    return dict(file=name, kind='retired-pacman-child-fixture', declaration=declaration,
                base_range=[start, stop], base_lines=sorted(expected), token_sha256=row['digest'],
                owners=[root['name'], body['name']], summary_credit=[0, 0], mapped_credit=[0, 0])


def retained_cached_upgrade_comparison(name, sides, indexes, work):
    """Verify the same typed upgrade predicate after the catalog selection change."""
    signature = '# [ instrument ] pub fn check_updates_cached ( ) -> Result < Vec < CachedUpdate > >'.split()
    path = 'crate :: package_managers :: types :: compare_versions'.split()
    predicate = [*path, *'( & local_pkg . version , & sync_pkg . version , ) = = std :: cmp :: Ordering :: Less'.split()]
    filter_open = '. filter ( | sync_pkg | {'.split()
    outer_open = '= local_cache . packages . par_iter ( ) . filter_map ( | ( name , local_pkg ) | {'.split()
    tuple_mapping = '. map ( | sync_pkg | ( name , local_pkg , sync_pkg ) )'.split()
    result_mapping = '. map ( | ( name , local_pkg , sync_pkg ) | {'.split()
    record = ('CachedUpdate { name : name . clone ( ) , old_version : local_pkg . version . clone ( ) , '
              'new_version : sync_pkg . version . clone ( ) , repo : sync_pkg . repo . clone ( ) , }').split()
    observations = []
    for (_, inventory, counts), index in zip(sides, indexes, strict=True):
        code, rows = inventory[:2]
        _construct_charge(work, len(rows))
        functions = [row for row in rows if row['kind'] == 'fn' and row['header'] == tuple(signature)
                     and code.parents[row['opening']] is None]
        if len(functions) != 1:
            return None
        function, = functions
        start, end = function['opening'] + 1, function['end']
        _construct_charge(work, end - start)
        matches = [token - len(path) + 1 for token in range(start, end) if code.words[token] == path[-1]
                   and code.words[token - len(path) + 1:token - len(path) + 1 + len(predicate)] == predicate]
        if len(matches) != 1:
            return None
        first, = matches
        last = first + len(predicate) - 1
        ancestors = _construct_ancestors(code, first, work)
        if len(ancestors) != 5:
            return None
        inner, call, outer, outer_call, parent = ancestors
        if (first != inner + 1 or last + 1 != code.pairs[inner] or parent != function['opening']
                or code.words[inner - len(filter_open) + 1:inner + 1] != filter_open
                or code.words[outer - len(outer_open) + 1:outer + 1] != outer_open
                or code.pairs[call] != last + 2 or code.pairs[outer_call] != code.pairs[outer] + 1):
            return None
        tail = code.pairs[call] + 1
        start_map = code.pairs[outer_call] + 1
        mapper = start_map + len(result_mapping) - 1
        record_at = mapper + 1
        record_end = record_at + len(record) - 1
        _construct_charge(work, len(tuple_mapping) + len(result_mapping) + len(record))
        if (code.words[tail:code.pairs[outer]] != tuple_mapping
                or code.words[start_map:mapper + 1] != result_mapping
                or code.words[record_at:record_end + 1] != record
                or code.pairs[mapper] != record_end + 1):
            return None
        mapper_close = record_end + 1
        fields = [record_at + record.index(field) + 2 for field in ('name', 'old_version', 'new_version', 'repo')]
        projections = []
        for first_operand, receiver_parts in zip(fields[:3], (1, 3, 3), strict=True):
            clone = first_operand + receiver_parts + 1
            projections.extend((code.region(first_operand, first_operand + receiver_parts - 1), code.region(clone, clone)))
        output_slots = (code.region(mapper, mapper), code.region(record_at, record_end), *projections,
                        code.region(mapper_close, mapper_close))
        output_lines = [code.region(token, token)[0] for token in fields]
        outer_marker = code.region(outer, outer)
        close = code.pairs[inner]
        slots = (code.region(inner, inner), code.region(first, first + len(path) - 1),
                 code.region(first, last), code.region(close, close))
        low, high = slots[2][0], slots[2][2]
        owners = index.inventories.get(name, ())
        _construct_charge(work, sum(len(owner['name']) + len(owner['regions']) + 1 for owner in owners))
        roots = [(owner, shape) for owner in owners if (shape := plain_rust_function_symbol(owner['name'])) is not None
                 and shape.identifiers == ('omg_lib', 'package_managers', 'pacman_db', 'db', 'check_updates_cached')]
        affected = [owner for owner in owners if any(r[0] <= high and low <= r[2] for r in owner['regions'])]
        _construct_charge(work, sum(len(owner['regions']) + 1 for owner in owners))
        written = [owner for owner in owners if any(r[0] <= output_lines[-1] and output_lines[0] <= r[2]
                                                   for r in owner['regions'])]
        if not 1 <= len(roots) <= 16 or len(affected) != len(roots) or len(written) != len(roots):
            return None
        _construct_charge(work, len(roots) * sum(len(owner['name']) + 1 for owner in owners))
        matched = []; mapped = []; hits = []; output_hits = []; witnesses = []
        for root, shape in roots:
            parents = [owner for owner in owners if direct_rust_callback_symbol(owner['name'], root['name'], shape.modules)
                       and [r[4:] for r in owner['regions'] if tuple(r[:4]) == outer_marker] == [[owner['count'], 0, 0, 0]]]
            children = [owner for owner in affected
                        if direct_rust_callback_symbol(owner['name'], root['name'], shape.modules, depth=2)]
            builders = [owner for owner in written if direct_rust_callback_symbol(owner['name'], root['name'], shape.modules)]
            if len(parents) != 1 or len(children) != 1 or len(builders) != 1:
                return None
            carrier, = parents
            callback, = children
            builder, = builders
            count = callback['count']
            if (not 0 <= count <= carrier['count'] < COUNTER_LIMIT
                    or callback['regions'] != [[*slot, count, 0, 0, 0] for slot in slots]
                    or not 0 <= builder['count'] <= count
                    or builder['regions'] != [[*slot, builder['count'], 0, 0, 0] for slot in output_slots]
                    or any(index.name_counts[owner['name']] != 1 or owner.get('branches') or owner.get('mcdc_records')
                           or len(owner['filenames']) != 1 or index.files.get(owner['filenames'][0]) != name
                           for owner in (root, carrier, callback, builder))):
                return None
            matched.append(id(callback)); hits.append(count)
            mapped.append(id(builder)); output_hits.append(builder['count'])
            witnesses.append([root['name'], carrier['name'], callback['name'], count, builder['name'], builder['count']])
        _construct_charge(work, high - low + 1)
        lines = list(range(low, high + 1))
        total = sum(hits)
        written_total = sum(output_hits)
        if (len(set(matched)) != len(affected) or total <= 0 or any(counts.get(line) != total for line in lines)
                or len(set(mapped)) != len(written) or written_total <= 0
                or any(counts.get(line) != written_total for line in output_lines)):
            return None
        states = [[int(compare > 0), int(build > 0)] for compare, build in zip(hits, output_hits, strict=True)]
        observations.append((lines + output_lines, states, (slots, output_slots), witnesses))
    before, after = observations
    _construct_charge(work, 2 * len(before[1]) * len(after[1]))
    matching = compiled_hit_state_matching(before[1], after[1])
    if matching is None or len(before[0]) != len(after[0]):
        return None
    return dict(file=name, kind='retained-cached-upgrade-comparison',
                pairs=[list(pair) for pair in zip(before[0], after[0], strict=True)],
                regions=[before[2], after[2]], owners=[before[3], after[3]], instance_matching=matching)


def retained_pacman_pattern_inputs(name, sides, indexes, work, *, matcher=False):
    """Observe the same input bindings on the native pacman pattern compiler."""
    observations = []
    for modern, ((source, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
        pattern_type = 'PacmanPatterns' if modern else 'globset::GlobSet'
        if matcher:
            declaration = 'package_is_ignored' if modern else 'sync_package_is_ignored'
            package = ['    name: &str,', '    groups: &[String],'] if modern else ['    package: &SyncDbPackage,']
            signature = [f'fn {declaration}(', *package, f'    ignored_packages: &{pattern_type},',
                         f'    ignored_groups: &{pattern_type},', ') -> bool {']
            predicate = (['    ignored_packages.is_match(name) || groups.iter().any(|group| ignored_groups.is_match(group))']
                         if modern else ['    ignored_packages.is_match(&package.name)', '        || package',
                                         '            .groups', '            .iter()',
                                         '            .any(|group| ignored_groups.is_match(group))'])
        else:
            declaration = 'compile_package_patterns' if modern else 'compile_ignore_patterns'
            signature = [f'pub(crate) fn {declaration}(', '    patterns: &[String],', '    setting: &str,',
                         f') -> Result<{pattern_type}> {{']
        code, rows = inventory[:2]
        _construct_charge(work, len(rows) + len(source))
        functions = [row for row in rows if row['kind'] == 'fn' and declaration in row['header']
                     and code.parents[row['opening']] is None]
        if len(functions) != 1:
            return None
        function, = functions
        entry = code.region(function['first'], function['opening'] - 1)
        line = entry[0]
        if source[line - 1:line - 1 + len(signature)] != signature or entry[2] != line + len(signature) - 1:
            return None
        if matcher and source[entry[2]:code.region(function['end'], function['end'])[2]] != [*predicate, '}']:
            return None
        lines = (entry[2],) if matcher else (line + 1, line + 2)
        owners = index.inventories.get(name, ())
        _construct_charge(work, sum(len(owner['name']) + len(owner['regions']) + 1 for owner in owners))
        witnesses = []
        for owner in owners:
            touching = [r for r in owner['regions'] if r[0] <= lines[-1] and lines[0] <= r[2]]
            symbol = owner['name']
            shape = plain_rust_function_symbol(symbol) if declaration in symbol else None
            qualified = shape is not None and shape.identifiers == (
                'omg_lib', 'package_managers', 'pacman_db', 'db', declaration)
            if not touching and not qualified:
                continue
            hits = owner['count']
            if (not qualified or touching != [[*entry, hits, 0, 0, 0]] or not 0 <= hits < COUNTER_LIMIT
                    or len(owner['filenames']) != 1 or index.files.get(owner['filenames'][0]) != name
                    or index.name_counts[symbol] != 1 or owner.get('branches') or owner.get('mcdc_records')):
                return None
            witnesses.append((symbol, hits))
        total = sum(hits for _, hits in witnesses)
        if not witnesses or not total or any(counts.get(line) != total for line in lines):
            return None
        observations.append((lines, [[int(hits > 0)] for _, hits in witnesses], entry, witnesses))
    before, after = observations
    _construct_charge(work, len(before[1]) * len(after[1]))
    matching = compiled_hit_state_matching(before[1], after[1])
    if matching is None:
        return None
    return dict(file=name, kind='retained-pacman-pattern-matcher' if matcher else 'retained-pacman-pattern-inputs',
                pairs=[list(pair) for pair in zip(before[0], after[0], strict=True)],
                regions=[before[2], after[2]], compiled_entries=[before[3], after[3]], instance_matching=matching)


def retained_pacman_pattern_matcher(name, sides, indexes, work):
    return retained_pacman_pattern_inputs(name, sides, indexes, work, matcher=True)


def retained_pacman_foreign_catalog_reads(name, sides, indexes, work):
    """Observe catalog reads, allocation and return inside the epoch-checked inventory."""
    reads = ['    let sync_dir = paths::pacman_sync_dir_result()?;', '    let local_dir = paths::pacman_local_dir_result()?;',
             '', '    ensure_sync_cache_loaded(&sync_dir)?;', '    ensure_local_cache_loaded(&local_dir)?;', '',
             '    let sync_cache = read_lock(&SYNC_DB_CACHE);', '    let local_cache = read_lock(&LOCAL_DB_CACHE);', '']
    reserve = '    let mut potential = Vec::with_capacity(local_cache.packages.len() / 10);'
    finish = '    Ok(potential)'
    observations = []
    for modern, ((source, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
        declaration = 'get_potential_aur_package_records' if modern else 'get_potential_aur_packages'
        header = (f'pub(crate) fn {declaration}() -> Result<Vec<LocalDbPackage>> {{' if modern
                  else f'pub fn {declaration}() -> Result<Vec<String>> {{')
        guard = ['    let before = AlpmCatalogEpoch::observe()?;'] if modern else []
        code, rows = inventory[:2]
        _construct_charge(work, len(rows) + len(source))
        matches = [row for row in rows if row['kind'] == 'fn' and declaration in row['header']
                   and code.parents[row['opening']] is None]
        if len(matches) != 1:
            return None
        function, = matches
        first = code.region(function['first'], function['first'])[0]
        last = code.region(function['end'], function['end'])[0]
        select = ['    let sync_packages = sync_cache.select(RepoUsage::ALL)?;'] if modern else []
        collect = (['    for package in local_cache.packages.values() {',
                    '        if !sync_packages.contains_key(package.name.as_str()) {',
                    '            potential.push(package.clone());'] if modern else [
                    '    for name in local_cache.packages.keys() {',
                    '        if !sync_cache.packages.contains_key(name) {',
                    '            potential.push(name.clone());'])
        verify = (['    anyhow::ensure!(', '        before == AlpmCatalogEpoch::observe()?,',
                   '        "Package catalogs changed while classifying foreign packages; retry the operation"',
                   '    );'] if modern else [])
        expected = [header, *guard, *reads, *select, reserve, *collect, '        }', '    }', '',
                    *verify, finish, '}']
        if source[first - 1:last] != expected:
            return None
        start = first + len(guard) + 1
        close_if = start + len(reads) + len(select) + len(collect) + 1
        selected = (*(start + i for i, line in enumerate(reads) if line),
                    start + len(reads) + len(select), last - 1)
        positions = {line: offset for offset, line in enumerate(selected)}
        owners = index.inventories.get(name, ())
        _construct_charge(work, sum(len(owner['name']) + 4 * len(owner['regions']) + 1 for owner in owners))
        layouts = set(); states = []; witnesses = []; projection = Counter()
        closing_states = []
        closing_exact = 0
        for owner in owners:
            symbol = owner['name']
            raw = [r for r in owner['regions'] if (at := bisect.bisect_left(selected, r[0])) < len(selected)
                   and selected[at] <= r[2]]
            shape = plain_rust_function_symbol(symbol) if declaration in symbol else None
            qualified = shape is not None and shape.identifiers == (
                'omg_lib', 'package_managers', 'pacman_db', 'db', declaration)
            ending = [r for r in owner['regions'] if r[0] <= close_if <= r[2]]
            if ending and (not qualified or len(ending) != 2 or ending[0][0] != close_if - 2
                           or ending[0][2:4] != [close_if, 10]
                           or ending[1][:4] != [close_if, 9, close_if, 10]
                           or any(r[5:] != [0, 0, 0] or not 0 <= r[4] < COUNTER_LIMIT for r in ending)):
                return None
            if ending:
                closing_states.append(tuple(int(r[4] > 0) for r in ending))
                closing_exact += ending[1][4]
            if not raw and not qualified:
                continue
            if (not qualified or not raw or index.name_counts[symbol] != 1 or owner.get('branches')
                    or owner.get('mcdc_records') or len(owner['filenames']) != 1
                    or index.files.get(owner['filenames'][0]) != name or not 0 <= owner['count'] < COUNTER_LIMIT
                    or any(r[0] != r[2] or r[5:] != [0, 0, 0]
                           or not 0 <= r[4] <= owner['count'] for r in raw)):
                return None
            _construct_charge(work, len(raw))
            layouts.add(tuple((positions[r[0]], r[1], r[3]) for r in raw))
            states.append(tuple(int(r[4] > 0) for r in raw))
            projection.update(_owner_line_counts({'regions': raw}, _ObserverWork(work)))
            witnesses.append(symbol)
        if (len(layouts) != 1 or not any(projection.values())
                or any(n not in counts or counts[n] != projection.get(n) for n in selected)):
            return None
        closing = (close_if, list(zip(states, closing_states, strict=True))) if (
            len(closing_states) == len(states) and closing_exact == counts.get(close_if)
            and closing_exact > 0) else None
        observations.append((selected, next(iter(layouts)), states, witnesses, closing))
    before, after = observations
    if before[1] != after[1]:
        return None
    _construct_charge(work, len(before[2]) * len(after[2]) * len(before[2][0]))
    matching = compiled_hit_state_matching(before[2], after[2])
    if matching is None:
        return None
    pairs = [list(pair) for pair in zip(before[0], after[0], strict=True)]
    if before[4] and after[4]:
        _construct_charge(work, len(before[2]) * len(after[2]) * (len(before[2][0]) + 2))
        closing = compiled_hit_state_matching(
            [left + right for left, right in before[4][1]], [left + right for left, right in after[4][1]])
        if closing is not None:
            pairs.append([before[4][0], after[4][0]])
            matching = closing
    return dict(file=name, kind='retained-pacman-foreign-catalog-reads', pairs=pairs,
                geometry=before[1], owners=[before[3], after[3]], instance_matching=matching)

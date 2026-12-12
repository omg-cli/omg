"""Track retained AUR archive, metadata, dependency and package management behavior."""

import bisect
import re
from collections import Counter

from omg_coverage_entries import _AUR_DEPENDENCY_PLAN_HEADER
from omg_coverage_evidence import (
    COUNTER_LIMIT, _ObserverWork, _construct_charge,
)
from omg_coverage_identity import (
    compiled_hit_state_matching, direct_rust_callback_symbol, nominal_method_path,
    plain_rust_function_symbol,
)
from omg_coverage_owners import (
    _owner_line_counts, compiled_owners_in_range,
)
from omg_coverage_runtime_fixtures import (
    compiled_tokio_test_fixture, retained_fixture_line_pairs,
)
from omg_coverage_rust import (
    _boolean_arguments, _boolean_module, _construct_ancestors,
)


_AUR_METADATA_POLICY = 'if !self.settings.aur.use_metadata_archive {'
_AUR_CLIENT_NAMESPACE = ('type', ('type', ('type', ('crate', 'omg_lib'), ('package_managers', '')),
                                 ('aur', '')), ('client', ''))
_AUR_UPDATE_CONFIG_CALL = (
    'let config = crate::core::pacman_conf::PacmanConfig::parse(paths::pacman_conf_path())'
)
_AUR_HISTORY_SOURCE = 'src/package_managers/aur/history.rs'
_AUR_INSPECTOR_SOURCE = 'src/package_managers/aur/artifact_inspector.rs'
_AUR_DEPS_SOURCE = 'src/package_managers/aur_deps.rs'
_ALPM_RELATION_SOURCE = 'src/package_managers/types.rs'


def retained_aur_archive_capture(name, sides, indexes, work):
    """Observe capture, digest and identity work under the same zipped archive callback."""
    prefix = ['        paths', '            .iter()', '            .zip(outputs)', '            .map(|(path, output)| {',
              '                let snapshot = ArchiveSnapshot::capture(path)?;']
    tail = ['                snapshot.verify_sha256(&inspection.archive_sha256)?;',
            '                let identity = Self::cached_archive_identity(Path::new(&snapshot.handoff()))?',
            '                    .context("Archive lacks package identity")?;']
    observations = []
    for modern, ((source, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
        code, rows = inventory[:2]
        _construct_charge(work, len(rows) + len(source))
        candidates = [line for line, text in enumerate(source) if text == prefix[-1]]
        if len(candidates) != 1:
            return None
        line, = candidates
        inspect = (['                let admission = artifact_inspector::inspect_archive(&snapshot.path())?;',
                    '                let inspection = admission.inspection();'] if modern else
                   ['                let inspection = artifact_inspector::inspect_archive(&snapshot.path())?;'])
        if line < len(prefix) - 1 or source[line - 4:line + 1 + len(inspect) + len(tail)] != [*prefix, *inspect, *tail]:
            return None
        first = bisect.bisect_left(code.starts, code.offsets[line])
        ancestry = _construct_ancestors(code, first, work)
        if len(ancestry) != 4:
            return None
        callback, call, function, parent = ancestry
        declared = [row for row in rows if row['opening'] == function and row['kind'] == 'fn'
                    and row['header'][:3] == ('fn', 'authorize_archives', '(')]
        if (len(declared) != 1 or first != callback + 1 or code.words[call - 1] != 'map'
                or not any(row['opening'] == parent and row['header'] == ('impl', 'AurClient') for row in rows)):
            return None
        entry = code.region(callback, callback)
        end = code.region(code.pairs[callback], code.pairs[callback])
        dispatch = code.region(call - 1, call - 1)
        tail_start = line + 2 + len(inspect)
        lines = (dispatch[0], line + 1, *range(tail_start, end[0]))
        positions = {selected: ordinal for ordinal, selected in enumerate(lines)}
        owners = compiled_owners_in_range(index, name, lines[0], lines[-1], work, '18authorize_archives')
        _construct_charge(work, sum(len(owner['regions']) * (len(lines).bit_length() + 1)
                                   + len(owner['name']) + 1 for owner in owners))
        copies = {}; affected = set()
        for owner in owners:
            name_key = owner['name']
            relevant = [r for r in owner['regions'] if (at := bisect.bisect_left(lines, r[0])) < len(lines)
                        and lines[at] <= r[2]]
            shape = nominal_method_path(name_key) if '18authorize_archives' in name_key else None
            if (shape is None or shape.kind != 'M' or shape.namespace != _AUR_CLIENT_NAMESPACE
                    or shape.self_type != ('type', _AUR_CLIENT_NAMESPACE, ('AurClient', ''))
                    or shape.method != ('authorize_archives', '')
                    or shape.callbacks not in ((), ('s_',), ('s_', ''), ('s_', 's_'))):
                if relevant:
                    return None
                continue
            members = copies.setdefault(shape.copy_identity, {})
            if (shape.callbacks in members or index.name_counts[name_key] != 1 or owner.get('branches')
                    or owner.get('mcdc_records') or len(owner['filenames']) != 1
                    or index.files.get(owner['filenames'][0]) != name):
                return None
            if not shape.callbacks or relevant:
                members[shape.callbacks] = (owner, relevant)
            if relevant:
                affected.add(id(owner))
        if not 1 <= len(copies) <= 16:
            return None
        layouts = set(); states = []; witnesses = []; projections = Counter(); covered = set()
        for members in copies.values():
            if not {(), ('s_',)} <= members.keys():
                return None
            root, parent_regions = members[()]
            body, regions = members[('s_',)]
            markers = [r for r in body['regions'] if tuple(r[:4]) in (entry, end)]
            if (len(parent_regions) != 1 or tuple(parent_regions[0][:4]) != dispatch
                    or parent_regions[0][5:] != [0, 0, 0] or not 0 <= parent_regions[0][4] <= root['count']
                    or not regions or [tuple(r[:4]) for r in markers] != [entry, end]
                    or markers[0][4:] != [body['count'], 0, 0, 0]
                    or not 0 <= markers[1][4] <= body['count'] < COUNTER_LIMIT
                    or markers[1][5:] != [0, 0, 0] or body['count'] and not root['count']):
                return None
            geometry = []
            hits = [parent_regions[0][4] > 0]
            selected_regions = list(parent_regions)
            symbols = [root['name']]
            covered.add(id(root))
            for scope in sorted(members.keys() - {()}):
                owner, raw = members[scope]
                _construct_charge(work, len(raw))
                if (not 0 <= owner['count'] <= body['count']
                        or any(r[0] not in positions or r[2] not in positions or r[5:] != [0, 0, 0]
                               or not 0 <= r[4] <= owner['count'] for r in raw)):
                    return None
                geometry.append((scope, tuple((positions[r[0]], r[1], positions[r[2]], r[3]) for r in raw)))
                hits.extend(int(r[4] > 0) for r in raw)
                selected_regions.extend(raw)
                symbols.append(owner['name'])
                covered.add(id(owner))
            layouts.add(tuple(geometry))
            states.append(tuple(hits))
            projections.update(_owner_line_counts({'regions': selected_regions}, _ObserverWork(work)))
            witnesses.append(symbols)
        _construct_charge(work, len(lines))
        projection = {n: projections[n] for n in lines if n in projections}
        if (covered != affected or len(layouts) != 1 or not any(projections.values())
                or projection != {n: counts[n] for n in lines if n in counts}):
            return None
        observations.append((lines, next(iter(layouts)), states, witnesses,
                             declared[0]['header'], source[tail_start - 1:end[0] - 1],
                             tuple(positions[n] for n in projection)))
    before, after = observations
    if before[1] != after[1] or before[4:] != after[4:]:
        return None
    _construct_charge(work, len(before[2]) * len(after[2]) * len(before[2][0]))
    matching = compiled_hit_state_matching(before[2], after[2])
    if matching is None:
        return None
    return dict(file=name, kind='retained-aur-archive-capture',
                pairs=[[before[0][ordinal], after[0][ordinal]] for ordinal in before[6]],
                geometry=before[1], owners=[before[3], after[3]], instance_matching=matching)


def retained_private_aur_fixture_encoder(name, sides, indexes, work):
    """Bind the fixture's same gzip encoder to its private output descriptor."""
    header = tuple('fn write_tar_gz ( path : & std :: path :: Path , entries : & [ ( & str , & [ u8 ] ) ] )'.split())
    private_file = ('std :: fs :: OpenOptions :: new ( ) . write ( true ) . create ( true ) '
                    '. truncate ( true ) . mode ( 0o600 ) . open ( path )').split()
    encoder = 'let encoder = flate2 :: write :: GzEncoder :: new ('.split()
    compression = 'flate2 :: Compression :: fast ( )'.split()
    witnesses = []
    for modern, ((_, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
        code, rows = inventory[:2]
        _construct_charge(work, len(rows))
        functions = [row for row in rows if row['kind'] == 'fn' and row['header'] == header]
        if len(functions) != 1:
            return None
        function, = functions
        parent = code.parents[function['opening']]
        test_module = tuple('# [ cfg ( test ) ] mod tests'.split())
        test_module_with_expect = tuple('# [ cfg ( test ) ] # [ expect ( clippy :: unwrap_used ) ] mod tests'.split())
        if not any(row['opening'] == parent and row['kind'] == 'mod'
                   and row['header'] in (test_module, test_module_with_expect)
                   and code.parents[row['opening']] is None for row in rows):
            return None
        start = function['opening'] + 1
        opener = ([*private_file, *'. unwrap ( )'.split()] if modern
                  else 'std :: fs :: File :: create ( path ) . unwrap ( )'.split())
        shape = [*encoder, *opener, ',', *compression, ',', ')', ';']
        _construct_charge(work, len(shape))
        if code.words[start:start + len(shape)] != shape:
            return None
        compression_at = start + len(encoder) + len(opener) + 1
        slots = (code.region(start + 1, start + 1), code.region(start + 3, start + 9),
                 code.region(compression_at, compression_at + compression.index('fast')))
        lines = (slots[0][0], slots[-1][0])
        low = code.region(function['first'], function['opening'] - 1)
        high = code.region(function['end'], function['end'])
        owners = index.inventories.get(name, ())
        _construct_charge(work, sum(len(owner['name']) + len(owner['regions']) + 1 for owner in owners))
        touching = [(owner, raw) for owner in owners if (raw := [r for r in owner['regions']
                    if any(r[0] <= line <= r[2] for line in lines)])]
        if len(touching) != 1:
            return None
        (owner, raw), = touching
        symbol = owner['name']
        shape = plain_rust_function_symbol(symbol)
        hits = owner['count']
        if (shape is None or shape.identifiers != ('omg_lib', 'package_managers', 'aur', 'client', 'tests', 'write_tar_gz')
                or index.name_counts[symbol] != 1 or owner.get('branches') or owner.get('mcdc_records')
                or len(owner['filenames']) != 1 or index.files.get(owner['filenames'][0]) != name
                or not 0 < hits < COUNTER_LIMIT or any(counts.get(line) != hits for line in lines)
                or owner['regions'][0] != [*low, hits, 0, 0, 0] or owner['regions'][-1] != [*high, hits, 0, 0, 0]
                or [r[4:] for r in raw if tuple(r[:4]) in slots] != [[hits, 0, 0, 0]] * 3):
            return None
        witnesses.append((lines, symbol, slots))
    return dict(file=name, kind='retained-private-aur-fixture-encoder',
                pairs=[list(pair) for pair in zip(*(row[0] for row in witnesses), strict=True)],
                owners=[row[1] for row in witnesses],
                regions=[row[2] for row in witnesses])


def retained_metadata_publication_success(name, sides, indexes, work):
    """Verify the successful publication return after the metadata manifest migration."""
    previous = ['    std::fs::rename(&staged_index, index_path)',
                '        .with_context(|| format!("Failed to publish AUR index at {}", index_path.display()))?;',
                '    crate::core::safe_ops::sync_parent_directory_sync(index_path)?;', '    Ok(())', '}']
    manifest = ['    let _persisted = generation.keep();', '    File::open(root)?.sync_all()?;',
                '    let manifest = Manifest {', '        generation: name,', '        validators,', '    };',
                '    commit_manifest(root, &manifest).context("Failed to publish AUR metadata generation")?;',
                '    Ok(())', '}']
    commit = ['fn commit_manifest(root: &Path, manifest: &Manifest) -> Result<()> {',
              '    persist_file_atomically(&root.join("manifest.json"), &serde_json::to_vec(manifest)?)', '}']
    observations = []
    for modern, ((source, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
        declaration = 'publish_generation' if modern else 'validate_and_publish_metadata'
        code, rows = inventory[:2]
        _construct_charge(work, len(rows))
        functions = [row for row in rows if row['kind'] == 'fn' and row['header'][:2] == ('fn', declaration)
                     and code.parents[row['opening']] is None]
        if len(functions) != 1:
            return None
        if modern:
            publishers = [code.region(row['first'], row['end']) for row in rows if row['kind'] == 'fn'
                          and row['header'][:2] == ('fn', 'commit_manifest') and code.parents[row['opening']] is None]
            if len(publishers) != 1 or source[publishers[0][0] - 1:publishers[0][2]] != commit:
                return None
        function, = functions
        entry = code.region(function['first'], function['opening'] - 1)
        end = code.region(function['end'], function['end'])
        tail = manifest if modern else previous
        if source[end[0] - len(tail):end[0]] != tail:
            return None
        line = end[0] - 1
        success = code.region(function['end'] - 5, function['end'] - 1)
        owners = index.inventories.get(name, ())
        _construct_charge(work, sum(len(owner['name']) + len(owner['regions']) + 1 for owner in owners))
        witnesses = []
        for owner in owners:
            raw = [r for r in owner['regions'] if r[0] <= line <= r[2]]
            symbol = owner['name']
            shape = plain_rust_function_symbol(symbol) if declaration in symbol else None
            qualified = shape is not None and shape.identifiers == ('omg_lib', 'package_managers', 'aur_metadata', declaration)
            if not raw and not qualified:
                continue
            count = owner['count']
            if (not qualified or len(raw) != 1 or tuple(raw[0][:4]) != success
                    or raw[0][5:] != [0, 0, 0] or not 0 <= raw[0][4] <= count < COUNTER_LIMIT
                    or index.name_counts[symbol] != 1 or len(owner['filenames']) != 1
                    or index.files.get(owner['filenames'][0]) != name or owner.get('branches') or owner.get('mcdc_records')
                    or owner['regions'][0] != [*entry, count, 0, 0, 0] or owner['regions'][-1] != [*end, count, 0, 0, 0]):
                return None
            witnesses.append((symbol, raw[0][4]))
        total = sum(hits for _, hits in witnesses)
        if total <= 0 or total != counts.get(line):
            return None
        observations.append((line, [[int(hits > 0)] for _, hits in witnesses], success, witnesses))
    before, after = observations
    _construct_charge(work, len(before[1]) * len(after[1]))
    matching = compiled_hit_state_matching(before[1], after[1])
    if matching is None:
        return None
    return dict(file=name, kind='retained-metadata-publication-success', pairs=[[before[0], after[0]]],
                regions=[before[2], after[2]], compiled_entries=[before[3], after[3]], instance_matching=matching)


def retained_artifact_reason_matrix(name, sides, indexes, work):
    """Verify every existing case still checks its reason, including overlapping classes."""
    declaration = 'inspector_requires_paired_build_for_system_integration_payloads'
    header = tuple(f'# [ test ] fn {declaration} ( ) -> Result < ( ) >'.split())
    results = []
    for side, ((_, inventory, counts, line), index) in enumerate(zip(sides, indexes, strict=True)):
        code, rows = inventory[:2]
        _construct_charge(work, len(rows) + len(code.starts).bit_length())
        start = bisect.bisect_left(code.starts, code.offsets[line - 1])
        loop = code.parents[start]
        function = code.parents[loop] if loop is not None else None
        loops = [row for row in rows if row['opening'] == loop and row['kind'] == 'for']
        functions = [row for row in rows if row['opening'] == function and row['header'] == header]
        if len(loops) != 1 or len(functions) != 1:
            return None
        iteration, = loops
        owner_scope = _boolean_module(code, {'start': functions[0]['first']})
        if owner_scope is None or owner_scope[:2] != (['tests'], ['tests']):
            return None
        if side:
            setup = 'let cases : & [ ( & str , & [ & str ] ) ] = & ['.split()
            array = function + len(setup)
            if (code.words[function + 1:array + 1] != setup
                    or code.pairs[array] + 2 != iteration['first']
                    or code.words[code.pairs[array] + 1] != ';'
                    or iteration['header'] != tuple('for & ( path , reasons ) in cases'.split())):
                return None
        else:
            setup = 'for ( path , reason ) in ['.split()
            array = iteration['first'] + len(setup) - 1
            if (iteration['first'] != function + 1 or code.words[iteration['first']:array + 1] != setup
                    or code.pairs[array] + 1 != loop):
                return None
        _construct_charge(work, start - function + code.pairs[array] - array + 1)
        cases = _boolean_arguments(code, array)
        if cases is None or not 1 <= len(cases) <= 16:
            return None
        entries = {}
        for begin, end in cases:
            if code.words[begin] != '(' or code.pairs.get(begin) != end - 1:
                return None
            pair = _boolean_arguments(code, begin)
            if pair is None or len(pair) != 2:
                return None
            (path, stop), (value, finish) = pair
            if stop != path + 1 or re.fullmatch(r'"[a-z0-9_./-]{1,120}"', code.words[path]) is None:
                return None
            if side:
                if code.words[value:value + 2] != ['&', '['] or code.pairs.get(value + 1) != finish - 1:
                    return None
                values = _boolean_arguments(code, value + 1)
            else:
                values = [(value, finish)]
            if (not values or len(values) > 8
                    or any(end != begin + 1 or re.fullmatch(r'"[a-z-]{1,80}"', code.words[begin]) is None
                           for begin, end in values)):
                return None
            reasons = {code.words[begin] for begin, _ in values}
            if len(reasons) != len(values) or code.words[path] in entries:
                return None
            entries[code.words[path]] = reasons
        old_prelude = ['let', 'archive', '=', *'fixture_archive ( | builder | append_file ( builder , path ,'.split(),
                       'b"payload"', *', 0o644 ) ) ? ; let inspection = inspect_archive ( archive . path ( ) ) ? ;'.split()]
        new_prelude = [
            *('let mtree = fixture_file_mtree ( & [ ( path , 0o644 , 7 ) ] ) ; '
              'let archive = fixture_archive_with_mtree ( & mtree , | builder | { append_file ( builder , path ,').split(),
            'b"payload"',
            *', 0o644 ) } ) ? ; let inspection = inspect_archive ( archive . path ( ) ) ? . into_inspection ( ) ;'.split(),
        ]
        guards = [
            *'assert ! ( inspection . requires_paired_build ( ) ) ; assert ! ( inspection . requires_exception ( ) ,'.split(),
            '"{path} needs attended approval"',
            *') ; assert ! ( inspection . privileged_files . iter ( ) . any ( | file | file . path = = path ) ) ;'.split(),
        ]
        prelude = new_prelude if side else old_prelude
        if code.words[loop + 1:start] not in (prelude, prelude + guards):
            return None
        lookup = 'inspection . paired_build_reasons . iter ( ) . any ( | item | item = ='.split()
        predicate = [*lookup, *('* reason )'.split() if side else 'reason )'.split())]
        if side:
            condition = [
                *'assert ! ( reasons . iter ( ) . all ( | reason | {'.split(),
                *predicate, '}', ')', ',', '"missing paired build reason for {path}"', ')', ';',
            ]
        else:
            condition = ['assert', '!', '(', *predicate, ')', ';']
        if code.words[start:iteration['end']] != condition:
            return None
        anchor = start + condition.index('inspection')
        search = start + condition.index('any')
        expression = (code.region(anchor, anchor + 6), code.region(search, search))
        equality = start + condition.index('=')
        children = [(code.region(equality - 1, equality - 1), code.region(equality + 2, equality + (3 if side else 2)))]
        if side:
            brace = start + condition.index('{')
            children.insert(0, (code.region(brace, brace), *expression, code.region(code.pairs[brace], code.pairs[brace])))
            expression = (code.region(start + 3, start + 7), code.region(start + 9, start + 9))
        expected = [(code.region(start, start + 1), *expression), *children]
        hits = [len(entries), *([sum(map(len, entries.values()))] if side else [])]
        low, high = code.region(start, iteration['end'] - 1)[:2], code.region(start, iteration['end'] - 1)[2:]
        owners = index.inventories.get(name, ())
        _construct_charge(work, sum(len(owner['name']) + len(owner['regions']) + 1 for owner in owners))
        roots = [(owner, shape) for owner in owners
                 if (shape := plain_rust_function_symbol(owner['name'])) is not None
                 and shape.identifiers == ('omg_lib', 'package_managers', 'aur', 'artifact_inspector', 'tests', declaration)]
        touched = [(owner, raw) for owner in owners if (raw := [
            r for r in owner['regions'] if tuple(r[:2]) < high and low < tuple(r[2:4])])]
        if len(roots) != 1 or len(touched) != len(expected):
            return None
        (root, shape), = roots
        symbols = []
        for depth, slots in enumerate(expected):
            candidates = [(owner, raw) for owner, raw in touched if
                          (direct_rust_callback_symbol(owner['name'], root['name'], shape.modules, depth)
                           if depth else owner is root)]
            if len(candidates) != 1:
                return None
            (owner, raw), = candidates
            expected_count = hits[depth] if depth < len(hits) else owner['count']
            if (index.name_counts[owner['name']] != 1 or owner.get('branches') or owner.get('mcdc_records')
                    or len(owner['filenames']) != 1 or index.files.get(owner['filenames'][0]) != name
                    or not 0 < expected_count < COUNTER_LIMIT
                    or not depth and owner['count'] != 1
                    or depth and owner['count'] != expected_count
                    or depth == len(expected) - 1 and expected_count < hits[-1]
                    or raw != [[*slot, expected_count, 0, 0, 0] for slot in slots]):
                return None
            symbols.append(owner['name'])
        projection = _owner_line_counts({'regions': [r for _, raw in touched for r in raw]}, _ObserverWork(work))
        if projection != {n: counts[n] for n in range(low[0], high[0] + 1) if n in counts}:
            return None
        results.append((line, entries, symbols))
    before, after = results
    if any(not reasons <= after[1].get(path, set()) for path, reasons in before[1].items()):
        return None
    return dict(file=name, kind='retained-artifact-reason-matrix', pairs=[[before[0], after[0]]],
                cases=[len(before[1]), len(after[1])], owners=[before[2], after[2]])


def retained_unversioned_aur_dependency(sides, indexes, work):
    """Observe accepting a valid version with no constraint in both ALPM implementations."""
    observations = []
    for side, ((name, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
        code, rows = inventory[:2]
        declaration = 'dependency_version_satisfies' if side else 'output_version_satisfies'
        visibility = ('# [ cfg ( feature = "arch" ) ] pub ( crate )'.split()) if side else []
        header = (*visibility, *f'fn {declaration} ( dependency : & str , candidate : & str ) -> bool'.split())
        _construct_charge(work, len(rows))
        functions = [row for row in rows if row['kind'] == 'fn' and row['header'] == header
                     and code.parents[row['opening']] is None]
        if len(functions) != 1:
            return None
        function, = functions
        start = function['opening'] + 1
        legacy = ('let dependency = alpm :: Depend :: new ( dependency ) ; '
                  'let Some ( required ) = dependency . version ( ) else { return true ; } ;').split()
        rust = [
            *'use alpm_types :: { PackageRelation , SonameV2 } ;'.split(),
            *('if dependency . as_bytes ( ) . contains ( & 0 ) { return false ; } '
              'let Some ( candidate ) = parse_version ( candidate ) else { return false ; } ; '
              'let Ok ( dependency ) = dependency . parse :: < PackageRelation > ( ) else { '
              'return dependency . parse :: < SonameV2 > ( ) . is_ok ( ) ; } ; '
              'dependency . version_requirement . as_ref ( ) . is_none_or ( | requirement | '
              'matches_version_requirement ( requirement , & candidate ) )').split(),
        ]
        expression = rust if side else legacy
        _construct_charge(work, len(expression))
        if (code.words[start:start + len(expression)] != expression
                or side and start + len(expression) != function['end']):
            return None
        branch = start + expression.index('is_none_or' if side else 'true')
        marker = code.region(branch, branch)
        line = marker[0]
        predicate = ()
        if side:
            callee = start + expression.index('matches_version_requirement')
            predicate = (code.region(callee, callee), code.region(callee + 2, callee + 2),
                         code.region(callee + 4, callee + 5))
        owners = index.inventories.get(name, ())
        _construct_charge(work, sum(len(owner['name']) + len(owner['regions']) + 1 for owner in owners))
        namespace = ('omg_lib', 'package_managers', 'types' if side else 'aur_deps', declaration)
        roots = [(owner, shape) for owner in owners
                 if (shape := plain_rust_function_symbol(owner['name'])) is not None and shape.identifiers == namespace]
        touched = [(owner, regions) for owner in owners if (regions := [
            r for r in owner['regions'] if r[0] <= line <= r[2]])]
        if not 1 <= len(roots) <= 16 or len(touched) != (2 if side else 1) * len(roots):
            return None
        states = []; symbols = []; explained = set()
        for root, shape in roots:
            raw = [rows for owner, rows in touched if owner is root]
            if len(raw) != 1 or [tuple(r[:4]) for r in raw[0]] != [marker]:
                return None
            (mark,), = raw
            if not 0 <= mark[4] <= root['count']:
                return None
            absence = mark[4]
            claimed = [root]
            if side:
                children = [(owner, rows) for owner, rows in touched
                            if direct_rust_callback_symbol(owner['name'], root['name'], shape.modules)]
                if len(children) != 1:
                    return None
                (child, child_rows), = children
                if ([tuple(r[:4]) for r in child_rows] != list(predicate)
                        or any(r[4:] != [child['count'], 0, 0, 0] for r in child_rows)
                        or not 0 <= child['count'] <= mark[4]):
                    return None
                # Option invokes its predicate once for Some, so the difference
                # counts the unversioned requirements that reached None.
                absence -= child['count']
                claimed.append(child)
            if (mark[5:] != [0, 0, 0]
                    or any(index.name_counts[owner['name']] != 1 or owner.get('branches')
                           or owner.get('mcdc_records') or not 0 <= owner['count'] < COUNTER_LIMIT
                           or len(owner['filenames']) != 1 or index.files.get(owner['filenames'][0]) != name
                           for owner in claimed)):
                return None
            explained.update(map(id, claimed))
            states.append((root['count'] > 0, absence > 0))
            symbols.append([owner['name'] for owner in claimed])
        if explained != {id(owner) for owner, _ in touched} or not any(state[1] for state in states):
            return None
        projection = [r for _, rows in touched for r in rows]
        if _owner_line_counts({'regions': projection}, _ObserverWork(work)) != {line: counts.get(line)}:
            return None
        observations.append((line, states, symbols))
    before, after = observations
    _construct_charge(work, 2 * len(before[1]) * len(after[1]))
    matching = compiled_hit_state_matching(before[1], after[1])
    if matching is None:
        return None
    return dict(file=sides[0][0], head_file=sides[1][0], kind='retained-unversioned-aur-dependency',
                base_lines=[before[0]], head_lines=[after[0]], owners=[before[2], after[2]],
                summary_credit=[0, 0], mapped_credit=[0, 0], instance_matching=matching)


def retained_aur_dependency_packages(name, sides, indexes, work):
    """Match the package-name projection after cloning its existing architecture."""
    observations = []
    for side, ((_, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
        code, rows = inventory[:2]
        _construct_charge(work, len(rows))
        functions = [row for row in rows if row['kind'] == 'fn' and row['header'] == _AUR_DEPENDENCY_PLAN_HEADER
                     and code.parents[row['opening']] is None]
        if len(functions) != 1:
            return None
        function, = functions
        first = function['opening'] + 1
        architecture = 'arch . clone ( )' if side else 'arch'
        initializer = [
            *'let arch = super :: aur :: utils :: current_arch ( ) . context ('.split(),
            '"Unsupported host architecture for AUR dependency resolution"',
            *f') ? ; let packages = srcinfo . packages_for_architecture ( {architecture} )'.split(),
            *('. map ( | package | ( package . name . to_string ( ) , package ) ) '
              '. collect :: < BTreeMap < _ , _ > > ( ) ; '
              'let all_outputs = packages . keys ( ) . cloned ( ) . collect :: < BTreeSet < _ > > ( ) ;').split(),
        ]
        _construct_charge(work, len(initializer))
        if code.words[first:first + len(initializer)] != initializer:
            return None
        mapper = first + initializer.index('map')
        selected_output = initializer.index('all_outputs')
        root_tokens = [initializer.index(word) for word in ('packages', 'srcinfo', 'map', 'collect')]
        root_tokens.extend(initializer.index(word, selected_output)
                           for word in ('all_outputs', 'packages', 'keys', 'cloned', 'collect'))
        entries = [code.region(first + token, first + token) for token in root_tokens]
        operands = (code.region(mapper + 6, mapper + 8), code.region(mapper + 10, mapper + 10),
                    code.region(mapper + 14, mapper + 14))
        lines = sorted({slot[0] for slot in entries})
        owners = index.inventories.get(name, ())
        _construct_charge(work, sum(len(owner['name']) + len(owner['regions']) + 1 for owner in owners))
        roots = [(owner, shape) for owner in owners
                 if (shape := plain_rust_function_symbol(owner['name'])) is not None
                 and shape.identifiers == ('omg_lib', 'package_managers', 'aur_deps', 'dependency_plan')]
        affected = [(owner, raw) for owner in owners if (raw := [
            r for r in owner['regions'] if any(r[0] <= n <= r[2] for n in lines)])]
        if (not 1 <= len(roots) <= 16 or len(affected) != 2 * len(roots)
                or any(not counts.get(n, 0) for n in lines)):
            return None
        states = []; symbols = []
        for root, shape in roots:
            parents = [rows for owner, rows in affected if owner is root]
            children = [(owner, raw) for owner, raw in affected
                        if direct_rust_callback_symbol(owner['name'], root['name'], shape.modules)]
            if len(parents) != 1 or len(children) != 1:
                return None
            (child, raw), = children
            if (any(index.name_counts[owner['name']] != 1 or owner.get('branches') or owner.get('mcdc_records')
                    or len(owner['filenames']) != 1 or index.files.get(owner['filenames'][0]) != name
                    or not 0 <= owner['count'] < COUNTER_LIMIT for owner in (root, child))
                    or parents[0] != [[*slot, root['count'], 0, 0, 0] for slot in entries]
                    or raw != [[*slot, child['count'], 0, 0, 0] for slot in operands]
                    or (child['count'] > 0 and root['count'] == 0)):
                return None
            states.append((root['count'] > 0, child['count'] > 0))
            symbols.append([root['name'], child['name']])
        projection = _owner_line_counts({'regions': [r for _, raw in affected for r in raw]}, _ObserverWork(work))
        if projection != {n: counts[n] for n in lines}:
            return None
        observations.append((lines, states, symbols))
    before, after = observations
    _construct_charge(work, 2 * len(before[1]) * len(after[1]))
    matching = compiled_hit_state_matching(before[1], after[1])
    if matching is None:
        return None
    return dict(file=name, kind='retained-aur-dependency-packages',
                pairs=[list(pair) for pair in zip(before[0], after[0], strict=True)],
                owners=[before[2], after[2]], instance_matching=matching)


def retained_aur_update_config(name, sides, indexes, work):
    """Observe the same pacman config read inside the foreign-package worker."""
    observations = []
    for side, ((_, inventory, counts, line), index) in enumerate(zip(sides, indexes, strict=True)):
        code, rows = inventory[:2]
        _construct_charge(work, len(rows) + len(code.starts).bit_length())
        start = bisect.bisect_left(code.starts, code.offsets[line - 1])
        ancestry = _construct_ancestors(code, start, work)
        if len(ancestry) != 4:
            return None
        closure, call, function, implementation = ancestry
        header = ('# [ instrument ( skip ( self ) ) ] pub async fn get_update_list '
                  '( & self ) -> Result < Vec < ( String , Version , Version ) > >').split()
        scopes = {row['opening']: row['header'] for row in rows if row['opening'] in (function, implementation)}
        worker = ('let ( foreign_packages , installed ) = tokio :: task :: spawn_blocking '
                  '( || -> Result < _ > {').split()
        if (scopes != {function: tuple(header), implementation: ('impl', 'AurClient')}
                or code.parents[implementation] is not None
                or code.words[function + 1:closure + 1] != worker or code.words[call] != '('):
            return None
        discovery = ('let packages = pacman_db :: get_potential_aur_package_records ( ) ? ;'
                     if side else 'let mut packages = get_potential_aur_packages ( ) ? ;')
        empty = 'Vec :: new ( )' if side else 'packages'
        prelude = (f'{discovery} if packages . is_empty ( ) {{ return Ok ( ( {empty} , '
                   'Arc :: new ( HashMap :: new ( ) ) ) ) ; }').split()
        config = ['let', 'config', '=', *'crate :: core :: pacman_conf :: PacmanConfig :: parse ( '
                  'paths :: pacman_conf_path ( ) ) . context ('.split(),
                  '"Failed to load AUR update filters from pacman.conf"', ')', '?', ';']
        if (code.words[closure + 1:start] != prelude
                or code.words[start:start + len(config)] != config):
            return None
        slots = (code.region(start + 1, start + 1), code.region(start + 3, start + 11),
                 code.region(start + 13, start + 15), code.region(start + 20, start + 20),
                 code.region(start + 24, start + 24))
        selected = (line, line + 1)
        bounds = (code.region(closure, closure), code.region(code.pairs[closure], code.pairs[closure]))
        owners = index.inventories.get(name, ())
        _construct_charge(work, sum(len(owner['name']) + len(owner['regions']) + 1 for owner in owners))
        constructors = {}
        affected = {}
        for owner in owners:
            raw = [r for r in owner['regions'] if any(r[0] <= n <= r[2] for n in selected)]
            if owner['name'].startswith('_RNvM') or raw:
                shape = nominal_method_path(owner['name'])
                if (shape is None or shape.kind != 'M' or shape.namespace != _AUR_CLIENT_NAMESPACE
                        or shape.self_type != ('type', _AUR_CLIENT_NAMESPACE, ('AurClient', ''))
                        or shape.method != ('get_update_list', '')):
                    if raw:
                        return None
                    continue
                if raw:
                    if shape.callbacks != ('', '', '') or shape.copy_identity in affected:
                        return None
                    affected[shape.copy_identity] = owner, raw
                elif not shape.callbacks and shape.copy_identity not in constructors:
                    constructors[shape.copy_identity] = owner
                else:
                    return None
        if not 1 <= len(affected) <= 16 or affected.keys() != constructors.keys() or not counts.get(line, 0):
            return None
        states = []; regions = []; symbols = []
        for identity, (owner, raw) in affected.items():
            constructor = constructors[identity]
            hits = owner['count']
            if (any(index.name_counts[item['name']] != 1 or item.get('branches') or item.get('mcdc_records')
                    or len(item['filenames']) != 1 or index.files.get(item['filenames'][0]) != name
                    for item in (owner, constructor))
                    or not 0 <= hits < COUNTER_LIMIT
                    or [tuple(r[:4]) for r in (owner['regions'][0], owner['regions'][-1])] != list(bounds)
                    or any(r[4:] != [hits, 0, 0, 0] for r in (owner['regions'][0], owner['regions'][-1]))
                    or tuple(tuple(r[:4]) for r in raw) != slots
                    or any(r[5:] != [0, 0, 0] or not 0 <= r[4] <= hits for r in raw)
                    or len({r[4] for r in raw[:-1]}) != 1 or raw[-1][4] > raw[0][4]):
                return None
            states.append((constructor['count'] > 0, hits > 0, *(r[4] > 0 for r in raw)))
            regions.extend(raw)
            symbols.append([constructor['name'], owner['name']])
        projected = _owner_line_counts({'regions': regions}, _ObserverWork(work))
        if projected != {n: counts[n] for n in selected if n in counts}:
            return None
        observations.append((selected, states, symbols))
    before, after = observations
    _construct_charge(work, len(before[1][0]) * len(before[1]) * len(after[1]))
    matching = compiled_hit_state_matching(before[1], after[1])
    if matching is None:
        return None
    return dict(file=name, kind='retained-aur-update-config',
                pairs=[list(pair) for pair in zip(before[0], after[0], strict=True)],
                instance_states=[before[1], after[1]], owners=[before[2], after[2]],
                instance_matching=matching)


_AUR_MANAGEMENT_TESTS = (
    'dependency_plan_refuses_missing_srcinfo',
    'package_base_file_locks_live_under_the_build_directory',
    'cached_artifacts_requires_all_split_outputs_to_match_the_checkout',
)


def aur_management_test_source(declaration, before, after):
    expected = list(enumerate(before))
    if declaration == _AUR_MANAGEMENT_TESTS[0]:
        start = '        let error = client'
        if before.count(start) != 1:
            return None
        expected[before.index(start):before.index(start)] = [(None, line) for line in [
            '        let source = ReviewedSource {', '            files: std::collections::BTreeMap::new(),',
            '            digest: String::new(),', '            parsed_srcinfo: OnceLock::new(),', '        };']]
        changes = [(['            .aur_dependency_plan(directory.path(), "example", &["example".to_string()])'],
                    ['            .aur_dependency_plan(&source, "example", &["example".to_string()])'])]
    elif declaration == _AUR_MANAGEMENT_TESTS[1]:
        changes = [
            (['        let directory = tempfile::tempdir().unwrap();'],
             ['        let directory = private_fixture_dir().unwrap();']),
            (['            build_dir: directory.path().to_path_buf(),'],
             ['            build_dir: directory.path().join("aur"),']),
            (['        assert!(directory.path().join("_locks/shared-base.lock").is_file());'], [
                '        let lock_path = client.build_dir.join("_locks/shared-base.lock");',
                '        assert!(lock_path.is_file());', '        assert_eq!(',
                '            std::fs::metadata(lock_path).unwrap().permissions().mode() & 0o777,',
                '            0o600,', '            "package-base coordination files must be private at creation"',
                '        );']),
        ]
    elif declaration == _AUR_MANAGEMENT_TESTS[2]:
        writer = '            let pkginfo = format!("arch = any\\n{pkginfo}");'
        if before.count(writer) != 1:
            return None
        start = before.index(writer)
        expected[start:start + 1] = [
            (start, '            let pkginfo = format!('),
            (None, '                "arch = any\\npackager = Fixture Maintainer <fixture@example.invalid>\\n{pkginfo}"'),
            (None, '            );'),
        ]
        changes = []
    else:
        return None
    for old, new in changes:
        starts = [i for i, (_, text) in enumerate(expected) if text == old[0]]
        if len(starts) != 1 or [text for _, text in expected[starts[0]:starts[0] + len(old)]] != old:
            return None
        at = starts[0]
        expected[at:at + len(old)] = [(None, text) for text in new]
    if [text for _, text in expected] != after:
        return None
    return [(previous, current) for current, (previous, _) in enumerate(expected) if previous is not None]


def split_archive_writer(name, inventory, index, root, owners, function, work):
    code = inventory[0]
    header = tuple('let write_split_archive = | path : & Path , pkginfo : & str |'.split())
    _construct_charge(work, function['end'] - function['opening']
                      + sum(len(o['name']) + len(o['regions']) for o in owners))
    openings = [at for at in range(function['opening'] + 1, function['end']) if code.words[at] == '{'
                and code.parents[at] == function['opening']
                and tuple(code.words[at - len(header):at]) == header]
    if len(openings) != 1:
        return None
    opening, = openings
    ending = code.pairs[opening]
    start, stop = code.region(opening, opening), code.region(ending, ending)
    scope = plain_rust_function_symbol(root['name'])
    candidates = [owner for owner in owners
                  if direct_rust_callback_symbol(owner['name'], root['name'], scope.modules)
                  and [r[:4] for r in owner['regions'] if tuple(r[:4]) in (start, stop)]
                  == [list(start), list(stop)]]
    if len(candidates) != 1:
        return None
    writer, = candidates
    if (index.name_counts[writer['name']] != 1 or writer.get('branches') or writer.get('mcdc_records')
            or len(writer['filenames']) != 1 or index.files.get(writer['filenames'][0]) != name
            or not 0 < writer['count'] < COUNTER_LIMIT
            or any(r[0] < start[0] or r[2] > stop[0] or r[5:] != [0, 0, 0]
                   or not 0 <= r[4] <= writer['count'] for r in writer['regions'])):
        return None
    return writer


def retained_aur_management_tests(name, sides, indexes, work):
    """Compare fixture operations between absent checkout files and captured source."""
    witnesses = []
    for declaration in _AUR_MANAGEMENT_TESTS:
        split_archive = declaration == _AUR_MANAGEMENT_TESTS[2]
        observations = []
        for (source, inventory, counts), index in zip(sides, indexes, strict=True):
            fixture = compiled_tokio_test_fixture(name, inventory, index, declaration, work,
                                                 module=('package_managers', 'aur', 'client', 'tests'),
                                                 synchronous=split_archive)
            if fixture is None:
                break
            function, root, body, _ = fixture
            code = inventory[0]
            start, stop = code.region(function['opening'], function['end'])[0::2]
            owners = compiled_owners_in_range(index, name, start, stop, work)
            if split_archive:
                body = split_archive_writer(name, inventory, index, root, owners, function, work)
                if body is None:
                    break
            _construct_charge(work, sum(len(o['regions']) for o in owners))
            if any(r[0] <= stop and start <= r[2] for o in owners if o is not root and o is not body
                   for r in o['regions']):
                break
            projection = _owner_line_counts({'regions': root['regions'] + body['regions']}, _ObserverWork(work))
            if any(projection.get(line) != counts.get(line) for line in range(start + 1, stop)):
                break
            observations.append((source, counts, start + 1, source[start:stop - 1], (root, body)))
        if len(observations) != 2:
            continue
        matching = aur_management_test_source(declaration, observations[0][3], observations[1][3])
        if matching is None:
            continue
        retained = retained_fixture_line_pairs(observations, matching, work)
        if retained:
            witnesses.append(dict(test=declaration, pairs=retained,
                                  owners=[[owner['name'] for owner in row[4]] for row in observations]))
    if not witnesses:
        return None
    return dict(file=name, kind='retained-aur-management-tests', fixtures=witnesses,
                pairs=[pair for row in witnesses for pair in row['pairs']])

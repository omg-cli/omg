"""Match Tokio test fixtures, Node checksum and retry paths, and Python catalog requests."""


from omg_coverage_evidence import (
    COUNTER_LIMIT, _ObserverWork, _construct_charge,
)
from omg_coverage_identity import (
    compiled_hit_state_matching, direct_rust_callback_symbol, nominal_method_path,
    plain_rust_function_symbol,
)
from omg_coverage_owners import (
    _owner_line_counts, compiled_owners_in_range, fragment_region_states,
)
from omg_coverage_rust import (
    _boolean_attributes, _boolean_module,
)


def node_checksum_owner(symbol):
    shape = nominal_method_path(symbol)
    namespace = ('type', ('type', ('crate', 'omg_lib'), ('runtimes', '')), ('node', ''))
    if (shape is not None and shape.kind == 'M' and shape.namespace == namespace
            and shape.self_type == ('type', namespace, ('NodeManager', ''))
            and shape.trait is None and shape.type_argument is None
            and shape.method == ('fetch_checksum', '') and shape.callbacks in ((), ('',))):
        return shape
    return None


def compiled_tokio_test_fixture(name, inventory, index, declaration, work,
                                module=('package_managers', 'aur_sources', 'public_source_tests'),
                                *, feature=None, fallible=False, unix_current_thread=False, synchronous=False):
    """Identify the Rust test entry point and its future body when present."""
    code, rows = inventory[:2]
    guard = f'# [ cfg ( feature = "{feature}" ) ] ' if feature else ''
    output = ' -> Result < ( ) >' if fallible else ''
    attributes = ('# [ cfg ( unix ) ] # [ tokio :: test ( flavor = "current_thread" ) ]'
                  if unix_current_thread else '# [ test ]' if synchronous else '# [ tokio :: test ]')
    qualifier = '' if synchronous else 'async '
    header = tuple(f'{attributes} {guard}{qualifier}fn {declaration} ( ){output}'.split())
    _construct_charge(work, len(rows))
    functions = [row for row in rows if row['kind'] == 'fn' and row['header'] == header]
    if len(functions) != 1:
        return None
    function, = functions
    first, opening, end = (function[field] for field in ('first', 'opening', 'end'))
    scope = _boolean_module(code, {'start': first})
    if scope is None and module == ('package_managers', 'aur', 'client', 'tests'):
        parent = code.parents[opening]
        module_header = tuple('# [ cfg ( test ) ] # [ expect ( clippy :: unwrap_used ) ] mod tests'.split())
        if not any(row['opening'] == parent and row['header'] == module_header
                   and code.parents[row['opening']] is None for row in rows):
            return None
    elif scope is None or scope[:2] != ([module[-1]], [module[-1]]):
        return None
    start, stop = code.region(first, end)[0::2]
    owners = compiled_owners_in_range(index, name, start, stop, work, declaration)
    _construct_charge(work, sum(len(owner['name']) + len(owner['regions']) + 1 for owner in owners))
    roots = [(owner, shape) for owner in owners
             if (shape := plain_rust_function_symbol(owner['name'])) is not None
             and shape.identifiers == ('omg_lib', *module, declaration)]
    if len(roots) != 1:
        return None
    (root, shape), = roots
    markers = (code.region(first + header.index('fn'), opening - 1), code.region(end, end))
    if any([r[4:] for r in root['regions'] if tuple(r[:4]) == slot] != [[root['count'], 0, 0, 0]]
           for slot in markers):
        return None
    if (not 0 < root['count'] < COUNTER_LIMIT or index.name_counts[root['name']] != 1
            or root.get('branches') or root.get('mcdc_records')
            or len(root['filenames']) != 1 or index.files.get(root['filenames'][0]) != name):
        return None
    if synchronous:
        return function, root, None, markers
    entry = code.region(opening, opening)
    children = [owner for owner in owners if direct_rust_callback_symbol(owner['name'], root['name'], shape.modules)
                and [r[4:] for r in owner['regions'] if tuple(r[:4]) == entry] == [[owner['count'], 0, 0, 0]]]
    if len(children) != 1:
        return None
    body, = children
    if (not 0 < body['count'] <= root['count'] or index.name_counts[body['name']] != 1
            or body.get('branches') or body.get('mcdc_records') or body['filenames'] != root['filenames']):
        return None
    return function, root, body, markers


_NODE_RETRY_TESTS = (
    'metadata_retry_recovers_node_checksum_without_skipping_integrity',
    'metadata_retry_does_not_retry_invalid_node_checksum',
    'metadata_retry_recovers_real_connection_interruption',
)
_NODE_ACTIVATION_TEST = 'node_sync_activation_works_inside_current_thread_runtime'
_NODE_ALIAS_TEST = 'https_alias_resolution_requires_the_exact_release_identity'
_NODE_PUBLICATION_TEST = 'incomplete_node_install_is_not_published_and_can_be_retried'
_NODE_MIGRATED_TESTS = (*_NODE_RETRY_TESTS, _NODE_ACTIVATION_TEST, _NODE_ALIAS_TEST, _NODE_PUBLICATION_TEST)


def retained_node_retry_sources(declaration, base, signed):
    """Align retained steps in the Node TLS and activation fixtures."""
    expected = list(enumerate(base))
    manager = '        let manager = NodeManager {'
    if declaration not in _NODE_MIGRATED_TESTS or base.count(manager) != 1:
        return None
    expected.insert(base.index(manager) + 1,
                    (None, '            security: crate::runtimes::security::RuntimeSecurity::fixture(),'))
    for index, (line, text) in enumerate(expected):
        changed = text.replace('24.21.0', '24.22.3') if declaration in _NODE_RETRY_TESTS else text
        if text == '        let path = "/dist/v24.21.0/SHASUMS256.txt";':
            changed = changed.replace('.txt"', '.txt.asc"')
        if text in ('        let digest = "a".repeat(64);', '        let digest = "b".repeat(64);'):
            changed = '        let digest = SIGNED_NODE_ARCHIVE_SHA256;'
        if declaration == _NODE_ALIAS_TEST and text in (
                '            (0..4)', '            vec!["GET /dist/index.json HTTP/1.1"; 4]'):
            changed = text.replace('4', '6')
        if text != changed:
            expected[index] = None, changed
    if declaration == _NODE_RETRY_TESTS[1]:
        invalid_manifest = ['        assert!(', '            checksum_for_filename(',
                            '                "invalid node-v24.22.3-linux-x64.tar.xz\\n",',
                            '                "node-v24.22.3-linux-x64.tar.xz",', '                "fixture"',
                            '            )', '            .is_err()', '        );']
        expected[:0] = [(None, line) for line in invalid_manifest]
    elif declaration in _NODE_RETRY_TESTS:
        inline_digest = ['                (', '                    path.into(),', '                    200,',
                         '                    format!("{digest}  {filename}\\n").into_bytes(),', '                ),']
        start = [i for i, (_, line) in enumerate(expected) if line == inline_digest[3]]
        if len(start) != 1 or start[0] < 3:
            return None
        at = start[0] - 3
        if [line for _, line in expected[at:at + len(inline_digest)]] != inline_digest:
            return None
        expected[at:at + len(inline_digest)] = [(None, '                (path.into(), 200, SIGNED_NODE_MANIFEST.to_vec()),')]
    elif declaration == _NODE_ALIAS_TEST:
        alias_probe = '        assert_eq!(manager.resolve_alias("v20.10.0").await?, "20.10.0");'
        if base.count(alias_probe) != 1:
            return None
        start = expected.index((base.index(alias_probe), alias_probe)) + 1
        expected[start:start] = [(None, f'        assert_eq!(manager.resolve_requested_version("{version}").await?, "20.10.0");')
                                 for version in ('20', '20.10')]
    elif declaration in (_NODE_ACTIVATION_TEST, _NODE_PUBLICATION_TEST):
        target = '            &manager.versions_dir.join("22.0.0"),'
        bindings = (
            ('use_version("22.0.0")', target, 'published Node fixture before current-thread activation'),
            ('publish_install(&staging, "22.0.0")', '            staging.path(),',
             'Node staging fixture before current-thread publication'),
        ) if declaration == _NODE_ACTIVATION_TEST else (
            ('publish_install(&staging, "22.0.0")', '            staging.path(),',
             'complete Node publication retry fixture'),
        )
        for action, candidate, description in bindings:
            marker = f'        manager.{action}?;'
            if base.count(marker) != 1:
                return None
            start = expected.index((base.index(marker), marker))
            expected[start:start] = [(None, line) for line in [
                '        crate::runtimes::security::fixture_bind_candidate(', '            "node",',
                '            "22.0.0",', candidate, target, '        )', f'        .context("Bind {description}")?;']]
    if [line for _, line in expected] != signed:
        return None
    return [(old, new) for new, (old, _) in enumerate(expected) if old is not None]


def retained_node_retry_fixtures(name, sides, indexes, work):
    """Compare unchanged steps in the signed and unsigned local HTTPS fixtures."""
    pairs = []
    witnesses = []
    for declaration in _NODE_MIGRATED_TESTS:
        observations = []
        for modern, ((source, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
            fixture = compiled_tokio_test_fixture(name, inventory, index, declaration, work,
                                                  module=('runtimes', 'node', 'tests'),
                                                  feature='pgp' if modern and declaration in _NODE_RETRY_TESTS else None,
                                                  fallible=True, unix_current_thread=declaration == _NODE_ACTIVATION_TEST,
                                                  synchronous=declaration == _NODE_PUBLICATION_TEST)
            if fixture is None:
                break
            function, root, body, _ = fixture
            code = inventory[0]
            start, stop = code.region(function['opening'], function['end'])[0::2]
            content = source[start:stop - 1]
            _construct_charge(work, sum(len(line) + 1 for line in content))
            owners = compiled_owners_in_range(index, name, start, stop, work)
            _construct_charge(work, sum(len(owner['regions']) for owner in owners))
            touching = [owner for owner in owners if owner is not root and owner is not body
                        and any(r[0] <= stop and start <= r[2] for r in owner['regions'])]
            if touching:
                if declaration != _NODE_ALIAS_TEST or len(touching) != 1:
                    break
                callback, = touching
                module_depth = plain_rust_function_symbol(root['name']).modules
                if (not direct_rust_callback_symbol(callback['name'], root['name'], module_depth, depth=2)
                        or index.name_counts[callback['name']] != 1 or callback['filenames'] != body['filenames']
                        or callback.get('branches') or callback.get('mcdc_records')):
                    break
            members = (root, *([body] if body is not None else []), *touching)
            projection = _owner_line_counts({'regions': [r for owner in members for r in owner['regions']]},
                                            _ObserverWork(work))
            if any(projection.get(line) != counts.get(line) for line in range(start + 1, stop)):
                break
            observations.append((source, counts, start + 1, content, members))
        if len(observations) != 2:
            continue
        matching = retained_node_retry_sources(declaration, observations[0][3], observations[1][3])
        if matching is None:
            continue
        retained = retained_fixture_line_pairs(observations, matching, work)
        if retained:
            pairs.extend(retained)
            witnesses.append(dict(test=declaration, pairs=retained,
                                  owners=[[owner['name'] for owner in side[4]] for side in observations]))
    if not pairs:
        return None
    return dict(file=name, kind='retained-node-retry-fixtures', pairs=pairs, fixtures=witnesses)


def retained_fixture_line_pairs(observations, matching, work):
    """Prove source-aligned fixture lines with the same compiled region geometry."""
    retained = []
    for previous, current in matching:
        line, target = previous + observations[0][2], current + observations[1][2]
        shapes = []
        for number, (source, counts, _, _, owners) in zip((line, target), observations, strict=True):
            if number not in counts:
                break
            shapes.append([fragment_region_states(owner, number, number, source, work) for owner in owners])
        if len(shapes) == 2 and len(shapes[0]) == len(shapes[1]) and all(old_geometry == new_geometry
                                   and all(a <= b for a, b in zip(old_state, new_state, strict=True))
                                   for (old_geometry, old_state), (new_geometry, new_state)
                                   in zip(*shapes, strict=True)):
            retained.append([line, target])
    return retained


def python_catalog_request_source(source, modern, work):
    _construct_charge(work, len(source))
    candidates = [at for at, line in enumerate(source) if line.strip() == 'let server = async {']
    if len(candidates) != 1:
        return None
    start, = candidates
    base = len(source[start]) - len(source[start].lstrip())
    padding = base + (8 if modern else 4)
    response = [' ' * (base + 4) + 'for (status, body) in &responses {'] if modern else []
    request = ['let (mut socket, _) = listener.accept().await?;', 'let mut request = Vec::new();',
               'while !request.ends_with(b"\\r\\n\\r\\n") {',
               '    ensure!(request.len() < 8192, "oversized fixture request");',
               '    request.push(socket.read_u8().await?);', '}']
    expected = [*response, *[' ' * padding + line for line in request]]
    if source[start + 1:start + 1 + len(expected)] != expected:
        return None
    return start + 1, start + len(response) + 4, padding


def retained_python_catalog_request(name, sides, indexes, work):
    """Compare bounded fixture reads after giving each retry its own response."""
    declaration = 'http_fetch_preserves_errors_and_requires_valid_catalog'
    observations = []
    for modern, ((source, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
        fixture = compiled_tokio_test_fixture(name, inventory, index, declaration, work,
                                             module=('runtimes', 'python', 'catalog', 'tests'), fallible=True)
        if fixture is None:
            return None
        function, root, body, _ = fixture
        code = inventory[0]
        first, last = code.region(function['opening'], function['end'])[0::2]
        setup = python_catalog_request_source(source[first:last - 1], modern, work)
        if setup is None:
            return None
        server, loop, indent = setup
        server += first
        loop += first
        selected = (server, loop, loop + 1, loop + 2)
        candidates = compiled_owners_in_range(index, name, selected[0], selected[-1], work)
        _construct_charge(work, sum(len(o['regions']) + len(o['name']) for o in candidates))
        touching = [(owner, raw) for owner in candidates if (raw := [
            r for r in owner['regions'] if any(r[0] <= line <= r[2] for line in selected)])]
        root_raw = [raw for owner, raw in touching if owner is root]
        dispatch = [raw for owner, raw in touching if owner is body]
        remaining = [(owner, raw) for owner, raw in touching if owner is not root and owner is not body]
        if (len(root_raw) != 1 or len(root_raw[0]) != 1 or len(remaining) != 1
                or not root_raw[0][0][0] <= server <= selected[-1] <= root_raw[0][0][2]
                or root_raw[0][0][4:] != [root['count'], 0, 0, 0] or len(dispatch) != 1):
            return None
        (owner, raw), = remaining
        shape = plain_rust_function_symbol(root['name'])
        entry = [server, len(source[server - 1]), server, len(source[server - 1]) + 1]
        if (not direct_rust_callback_symbol(owner['name'], root['name'], shape.modules, depth=2)
                or index.name_counts[owner['name']] != 1 or owner['filenames'] != root['filenames']
                or owner.get('branches') or owner.get('mcdc_records') or not 0 < owner['count'] < COUNTER_LIMIT
                or owner['regions'][0] != [*entry, owner['count'], 0, 0, 0]
                or dispatch[0] != [[server, 17, server, 23, owner['count'], 0, 0, 0]]
                or {r[0] for r in raw} != set(selected)
                or any(r[0] != r[2] or r[5:] != [0, 0, 0] or not 0 <= r[4] < COUNTER_LIMIT for r in raw)):
            return None
        projected = _owner_line_counts({'regions': root_raw[0] + dispatch[0] + raw}, _ObserverWork(work))
        if any(projected.get(line) != counts.get(line) or not counts.get(line, 0) for line in selected):
            return None
        geometry = tuple((r[0] - loop, r[1] - indent, r[3] - indent) for r in raw if r[0] != server)
        observations.append((selected, geometry, tuple(r[4] > 0 for r in raw), [root['name'], owner['name']]))
    before, after = observations
    if before[1] != after[1] or any(b > h for b, h in zip(before[2], after[2], strict=True)):
        return None
    return dict(file=name, kind='retained-python-catalog-request',
                pairs=[list(pair) for pair in zip(before[0], after[0], strict=True)],
                owners=[before[3], after[3]], geometry=before[1])


def retained_node_checksum_wait(name, sides, indexes, work):
    """Bind the original fetch await to the bounded signed-manifest await."""
    observations = []
    signature = 'async fn fetch_checksum ( & self , version : & str , filename : & str ) -> Result < String >'.split()
    for modern, ((_, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
        code, rows = inventory[:2]
        guard = '# [ cfg ( feature = "pgp" ) ]'.split() if modern else []
        _construct_charge(work, 2 * len(rows))
        methods = [row for row in rows if row['kind'] == 'fn' and row['header'] == (*guard, *signature)]
        if len(methods) != 1:
            return None
        method, = methods
        enclosing = [row for row in rows if row['kind'] == 'impl' and row['header'] == ('impl', 'NodeManager')
                     and row['opening'] == code.parents[method['opening']]]
        if (len(enclosing) != 1 or code.parents[enclosing[0]['opening']] is not None
                or _boolean_attributes(code, enclosing[0]['first']) != []):
            return None
        verifier = 'let verifier = node_release_verifier ( ) ? ;'.split() if modern else []
        suffix = '.asc' if modern else ''
        url = [*'let url = format ! ('.split(), f'"{{NODE_DIST_URL}}/v{{version}}/SHASUMS256.txt{suffix}"', ')', ';']
        fetch = ('let signed = crate :: core :: http :: fetch_metadata_text_limited ( self . client , & url , 1024 * 1024 )'
                 if modern else 'let text = crate :: core :: http :: fetch_metadata_text ( self . client , & url )').split()
        context = ['.', 'context', '(', '"Failed to fetch Node.js checksum manifest"', ')', '?', ';']
        expected = [*verifier, *url, *fetch, '.', 'await', *context]
        _construct_charge(work, len(expected))
        opening = method['opening']
        first = opening + 1
        if code.words[first:first + len(expected)] != expected:
            return None
        await_token = first + len(expected) - len(context) - 1
        call_token = first + len(verifier) + len(url) + fetch.index('crate')
        poll = code.region(call_token, await_token)
        line = poll[2]
        diagnostic = code.region(await_token + 2, await_token + 2)
        returned = code.region(await_token + 6, await_token + 6)
        if not all(slot[0] == slot[2] == line + 1 for slot in (diagnostic, returned)):
            return None
        slots = (poll, diagnostic, returned)
        header = code.region(method['first'] + len(guard), opening - 1)
        body_entry = code.region(opening, opening)
        owners = index.inventories.get(name, ())
        _construct_charge(work, sum(len(owner['regions']) + len(owner['name']) for owner in owners))
        copies = {}
        for owner in owners:
            touching = [r for r in owner['regions'] if r[0] <= line + 1 and line <= r[2]]
            shape = node_checksum_owner(owner['name'])
            if shape is None:
                if touching:
                    return None
                continue
            count = owner['count']
            if (not 0 <= count < COUNTER_LIMIT or len(owner['filenames']) != 1
                    or index.files.get(owner['filenames'][0]) != name or index.name_counts[owner['name']] != 1
                    or owner.get('branches') or owner.get('mcdc_records')):
                return None
            phases = copies.setdefault(shape.copy_identity, {})
            if shape.callbacks in phases:
                return None
            if not shape.callbacks:
                if owner['regions'] != [[*header, count, 0, 0, 0]]:
                    return None
                phases[()] = (owner['name'], count, ())
            else:
                if ([r[4:] for r in owner['regions'] if tuple(r[:4]) == body_entry] != [[count, 0, 0, 0]]
                        or [tuple(r[:4]) for r in touching] != list(slots)
                        or any(r[5:] != [0, 0, 0] or not 0 <= r[4] <= count for r in touching)):
                    return None
                phases[('',)] = (owner['name'], count, tuple(r[4] for r in touching))
        if not copies or any(set(phases) != {(), ('',)} or phases[('',)][1] > phases[()][1]
                             for phases in copies.values()):
            return None
        entries = [list(phases.values()) for phases in copies.values()]
        witnesses = [phases[('',)][2] for phases in copies.values()]
        if any(sum(row[phase] for row in witnesses) != counts.get(line + phase) or not counts.get(line + phase)
               for phase in (0, 1)):
            return None
        observations.append((line, [[int(value > 0) for value in row] for row in witnesses], entries, slots))
    before, after = observations
    _construct_charge(work, 3 * len(before[1]) * len(after[1]))
    matching = compiled_hit_state_matching(before[1], after[1])
    if matching is None:
        return None
    return dict(file=name, kind='retained-node-checksum-wait',
                pairs=[[before[0] + offset, after[0] + offset] for offset in (0, 1)],
                compiled_entries=[before[2], after[2]], regions=[before[3], after[3]], instance_matching=matching)

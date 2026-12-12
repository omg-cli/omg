"""Compare retained AUR Git, lifecycle, index, update and rollback work."""

import bisect
import re
from collections import Counter

from omg_coverage_aur_artifacts import _AUR_CLIENT_NAMESPACE
from omg_coverage_evidence import (
    COUNTER_LIMIT, _ObserverWork, _construct_charge,
)
from omg_coverage_identity import (
    compiled_hit_state_matching, direct_rust_callback_symbol, nominal_method_path,
    plain_rust_function_symbol, rust_same_crate_backref,
)
from omg_coverage_owners import (
    _owner_line_counts, compiled_owners_in_range, source_owner_span,
)
from omg_coverage_runtime_fixtures import compiled_tokio_test_fixture
from omg_coverage_rust import _construct_ancestors


def retained_aur_git_cancellation_entry(name, sides, indexes, work):
    """Check that the cancellation fixture still spawns and polls the same child."""
    witnesses = []
    declaration = 'cancelling_host_git_clone_terminates_descendants'
    prefix = [
        *'let temp = tempfile :: tempdir ( ) . expect ('.split(), '"isolated Git staging"',
        *') ; let staging = temp . path ( ) . join ('.split(), '"mirror"',
        *') ; std :: fs :: create_dir ( & staging ) . expect ('.split(), '"staging directory"',
        *') ; let ready = staging . join ('.split(), '"ready"',
        *') ; let survived = staging . join ('.split(), '"survived"',
        *') ; let task_staging = staging . clone ( ) ;'.split(),
    ]
    spawn = 'let worker = tokio :: spawn ( async move {'.split()
    command = [
        *'let mut command = tokio :: process :: Command :: new ('.split(), '"sh"', ')', ';',
        *'command . current_dir ( & task_staging ) . args ( ['.split(), '"-c"', ',',
        '"printf ready > ready; (sleep 1; printf survived > survived) & wait"', ',', ']', ')', ';',
    ]
    for modern, ((_, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
        code = inventory[0]
        fixture = compiled_tokio_test_fixture(name, inventory, index, declaration, work)
        if fixture is None:
            return None
        function, root, body, _ = fixture
        start = function['opening'] + 1
        invoke = ('run_bounded_git ( & mut command , & task_staging , GitLimits { stdout_bytes : 64 , '
                  'stderr_bytes : 64 , staging_bytes : 1024 , staging_entries : 32 , '
                  'poll_interval : Duration :: from_millis ( 10 ) , } , '
                  'tokio :: time :: Instant :: now ( ) + Duration :: from_secs ( 10 ) , ) . await'
                  if modern else 'run_bounded_git_clone ( & mut command , & task_staging , GitCloneLimits { '
                  'output_bytes : 64 , staging_bytes : 1024 , duration : Duration :: from_secs ( 10 ) , '
                  'poll_interval : Duration :: from_millis ( 10 ) , } , ) . await').split()
        expected = [*prefix, *spawn, *command, *invoke]
        _construct_charge(work, len(expected))
        if code.words[start:start + len(expected)] != expected:
            return None
        worker = start + len(prefix)
        opening = worker + len(spawn) - 1
        worker_line = code.region(worker, worker)[0]
        body_slots = (code.region(worker + 1, worker + 1), code.region(worker + 3, worker + 5))
        nested_slots = (code.region(opening, opening), code.region(opening + 2, opening + 3),
                        code.region(opening + 5, opening + 1 + command.index('new')))
        call = opening + 1 + len(command)
        operands = (code.region(call + 2, call + 4), code.region(call + 6, call + 7))
        call_slots = (code.region(call, call + len(invoke) - 1), *operands)
        if modern:
            record = call + invoke.index('GitLimits')
            call_slots += (code.region(record, code.pairs[record + 1]),)
        limits = [code.region(call + invoke.index(field), call + invoke.index(field))[0]
                  for field in ('staging_bytes', 'poll_interval')]
        selected = (*(slot[0] for slot in operands), *limits, call_slots[0][2])
        owners = index.inventories.get(name, ())
        _construct_charge(work, sum(len(owner['regions']) + len(owner['name']) for owner in owners))
        entries = [(owner, raw) for owner in owners if (raw := [r for r in owner['regions']
                   if r[0] <= worker_line <= r[2]])]
        count = body['count']
        spawn_regions = [[*slot, count, 0, 0, 0] for slot in body_slots]
        if (len(entries) != 2 or counts.get(worker_line) != count
                or not any(owner is body and raw == spawn_regions for owner, raw in entries)):
            return None
        nested, raw = next(pair for pair in entries if pair[0] is not body)
        nested_regions = [[*slot, count, 0, 0, 0] for slot in nested_slots]
        constructor_rows = [r for r in nested['regions'] if tuple(r[:4]) in nested_slots]
        if (not direct_rust_callback_symbol(nested['name'], root['name'], 3, depth=2)
                or index.name_counts[nested['name']] != 1 or len(nested['filenames']) != 1
                or index.files.get(nested['filenames'][0]) != name or nested.get('branches')
                or nested.get('mcdc_records') or nested['count'] != count
                or raw != nested_regions[:1] or constructor_rows != nested_regions):
            return None
        _construct_charge(work, sum(len(owner['regions']) + 1 for owner in owners))
        operand_owners = [(owner, raw) for owner in owners if (raw := [r for r in owner['regions']
                          if any(r[0] <= line <= r[2] for line in selected)])]
        call_regions = [[*slot, count, 0, 0, 0] for slot in call_slots]
        if (operand_owners != [(nested, call_regions)]
                or any(counts.get(line) != count for line in selected)):
            return None
        witnesses.append(((worker_line, *selected), [root['name'], body['name'], nested['name']],
                          [spawn_regions, nested_regions, call_regions]))
    return dict(file=name, kind='retained-aur-git-cancellation-entry',
                pairs=[list(pair) for pair in zip(*(row[0] for row in witnesses), strict=True)],
                owners=[row[1] for row in witnesses],
                regions=[row[2] for row in witnesses])


def retained_aur_git_fixture_limits(name, sides, indexes, work):
    """Verify that the staging test still builds the same cap and interval."""
    witnesses = []
    for side, ((_, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
        code = inventory[0]
        fixture = compiled_tokio_test_fixture(name, inventory, index,
                                          'host_git_clone_has_output_duration_and_staging_budgets', work)
        if fixture is None:
            return None
        function, root, body, _ = fixture
        start = function['opening'] + 1
        prelude = [
            *'let temp = tempfile :: tempdir ( ) . expect ('.split(), '"isolated Git staging"',
            *') ; let staging = temp . path ( ) . join ('.split(), '"mirror"',
            *') ; std :: fs :: create_dir ( & staging ) . expect ('.split(), '"staging directory"', ')', ';',
        ]
        record = 'GitLimits' if side else 'GitCloneLimits'
        output = 'stdout_bytes : 64 , stderr_bytes : 64 ,' if side else 'output_bytes : 64 ,'
        extra = 'staging_entries : 32 ,' if side else 'duration : Duration :: from_millis ( 500 ) ,'
        shape = f'let limits = {record} {{ {output} staging_bytes : 64 , {extra} poll_interval : Duration :: from_millis ( 10 ) , }} ;'.split()
        _construct_charge(work, len(prelude) + len(shape))
        first = start + len(prelude)
        end = first + len(shape) - 1
        if code.words[start:end + 1] != [*prelude, *shape]:
            return None
        slots = (code.region(first + 1, first + 1), code.region(first + 3, end - 1))
        start_line, stop_line = slots[0][0], slots[1][2]
        fields = tuple(code.region(first + shape.index(word), first + shape.index(word))[0]
                       for word in ('staging_bytes', 'poll_interval'))
        owners = index.inventories.get(name, ())
        _construct_charge(work, sum(len(owner['regions']) + 1 for owner in owners))
        affected = [(owner, raw) for owner in owners if (raw := [
            r for r in owner['regions'] if r[0] <= stop_line and start_line <= r[2]])]
        expected = [[*slot, body['count'], 0, 0, 0] for slot in slots]
        if (len(affected) != 1 or affected[0][0] is not body or affected[0][1] != expected
                or any(counts.get(line) != body['count'] for line in fields)):
            return None
        witnesses.append((fields, root['name'], body['name'], expected))
    return dict(file=name, kind='retained-aur-git-fixture-limits',
                pairs=[list(pair) for pair in zip(*(row[0] for row in witnesses), strict=True)],
                owners=[list(row[1:3]) for row in witnesses], regions=[row[3] for row in witnesses])


def retained_aur_prefetch_test_wait(name, sides, indexes, work):
    """Observe polling the HTTP-refusal fixture after strengthening its assertion."""
    witnesses = []
    for side, ((_, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
        code = inventory[0]
        fixture = compiled_tokio_test_fixture(name, inventory, index, 'prefetch_refuses_loopback_before_connecting', work)
        if fixture is None:
            return None
        function, root, body, markers = fixture
        opening, end = function['opening'], function['end']
        private = [*'assert ! ( fetch_public_source ('.split(), '"https://127.0.0.1/source"',
                   *') . await . unwrap_err ( ) . to_string ( ) . contains ('.split(),
                   '"non-public"', *') ) ;'.split()]
        host = '127.0.0.1' if side else 'example.org'
        assertion = 'assert_eq' if side else 'assert'
        check = [*f'{assertion} ! ( fetch_public_source ('.split(), f'"http://{host}/source"', ')', '.', 'await']
        expectation = ([*'. unwrap_err ( ) . to_string ( ) ,'.split(),
                        '"AUR sources require HTTPS without URL credentials"']
                       if side else '. is_err ( )'.split())
        _construct_charge(work, end - opening)
        if code.words[opening + 1:end] != [*private, *check, *expectation, ')', ';']:
            return None
        second = opening + 1 + len(private)
        wait = second + len(check) - 1
        call = second + check.index('fetch_public_source')
        line = code.region(wait, wait)[0]
        slots = (code.region(call if side else wait, wait), code.region(second, end - 1))
        hits = body['count']
        owners = index.inventories.get(name, ())
        _construct_charge(work, sum(len(owner['regions']) + 1 for owner in owners))
        touching = {id(owner): raw for owner in owners if (raw := [
            r for r in owner['regions'] if r[0] <= line <= r[2]])}
        raw = [[*slots[0], hits, 0, 0, 0]]
        assertion = [*slots[1], root['count'], 0, 0, 0]
        if (touching != {id(root): [assertion], id(body): raw}
                or root['regions'] != [[*markers[0], root['count'], 0, 0, 0], assertion,
                                       [*markers[1], root['count'], 0, 0, 0]]):
            return None
        mapped = _owner_line_counts({'regions': [*raw, assertion]}, _ObserverWork(work))
        if mapped.get(line) != counts.get(line):
            return None
        witnesses.append((line, root['name'], body['name'], [*raw, assertion]))
    return dict(file=name, kind='retained-aur-prefetch-test-wait', pairs=[[row[0] for row in witnesses]],
                owners=[list(row[1:3]) for row in witnesses], regions=[row[3] for row in witnesses])


def retained_aur_history_diagnostic(sides, indexes, work):
    """Verify the exact rollback message after it moves out of AurClient."""
    declaration = 'historical_version_not_found_message'
    parameters = f'fn {declaration} ( base : & str , version : & str ) -> String'.split()
    previous_body = None
    observations = []
    for side, ((name, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
        code, rows = inventory[:2]
        _construct_charge(work, len(rows))
        header = ('pub ( super )'.split() + parameters) if side else parameters
        functions = [row for row in rows if row['kind'] == 'fn' and row['header'] == tuple(header)]
        if len(functions) != 1:
            return None
        function, = functions
        first, opening, end = (function[field] for field in ('first', 'opening', 'end'))
        ancestry = _construct_ancestors(code, first, work)
        scopes = [row['header'] for row in rows if row['opening'] in ancestry]
        if scopes != ([] if side else [('impl', 'AurClient')]) or len(ancestry) != len(scopes):
            return None
        body = code.words[opening + 1:end]
        if (len(body) != 5 or body[:3] != ['format', '!', '('] or body[4] != ')'
                or not body[3].startswith('"') or previous_body is not None and previous_body != body):
            return None
        previous_body = body
        slots = (code.region(first, opening - 1), code.region(opening + 1, opening + 2), code.region(end, end))
        start, stop = slots[0][0], slots[-1][2]
        projection = []; states = []; symbols = []
        owners = index.inventories.get(name, ())
        _construct_charge(work, sum(len(owner['name']) + len(owner['regions']) + 1 for owner in owners))
        for owner in owners:
            raw = owner['regions']
            if not any(region[0] <= stop and start <= region[2] for region in raw):
                continue
            symbol = owner['name']
            if side:
                shape = plain_rust_function_symbol(symbol)
                qualified = (shape is not None and shape.identifiers ==
                             ('omg_lib', 'package_managers', 'aur', 'history', declaration))
            else:
                shape = nominal_method_path(symbol)
                qualified = (shape is not None and shape.kind == 'M' and not shape.callbacks
                             and shape.namespace == _AUR_CLIENT_NAMESPACE
                             and shape.self_type == ('type', _AUR_CLIENT_NAMESPACE, ('AurClient', ''))
                             and shape.method == (declaration, ''))
            hits = owner['count']
            if (not qualified or index.name_counts[symbol] != 1 or owner.get('branches') or owner.get('mcdc_records')
                    or len(owner['filenames']) != 1 or index.files.get(owner['filenames'][0]) != name
                    or not 0 <= hits < COUNTER_LIMIT or tuple(tuple(r[:4]) for r in raw) != slots
                    or any(r[4:] != [hits, 0, 0, 0] for r in raw)):
                return None
            projection.extend(raw)
            states.append((hits > 0,))
            symbols.append(symbol)
        if not 1 <= len(states) <= 16 or not any(row[0] for row in states):
            return None
        _construct_charge(work, stop - start + 1)
        mapped = _owner_line_counts({'regions': projection}, _ObserverWork(work))
        if mapped != {n: counts[n] for n in range(start, stop + 1) if n in counts}:
            return None
        observations.append((sorted(mapped), states, symbols))
    before, after = observations
    _construct_charge(work, len(before[1]) * len(after[1]))
    matching = compiled_hit_state_matching(before[1], after[1])
    if matching is None:
        return None
    return dict(file=sides[0][0], head_file=sides[1][0], kind='retained-aur-history-diagnostic',
                base_lines=before[0], head_lines=after[0], owners=[before[2], after[2]],
                summary_credit=[0, 0], mapped_credit=[0, 0], instance_matching=matching)


def retained_aur_srcinfo_version(sides, indexes, work):
    """Match the version parser and its closures when moved out of AurClient."""
    declaration = 'srcinfo_version'
    signature = f'fn {declaration} ( content : & str ) -> Option < String >'.split()
    observations = []
    for modern, ((name, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
        code, rows = inventory[:2]
        header = ('pub ( super )'.split() + signature) if modern else signature
        _construct_charge(work, len(rows))
        definitions = [row for row in rows if row['kind'] == 'fn' and row['header'] == tuple(header)]
        if len(definitions) != 1:
            return None
        function, = definitions
        first, opening, end = (function[field] for field in ('first', 'opening', 'end'))
        ancestry = _construct_ancestors(code, first, work)
        scopes = [row['header'] for row in rows if row['opening'] in ancestry]
        if scopes != ([] if modern else [('impl', 'AurClient')]) or len(ancestry) != len(scopes):
            return None
        entry = code.region(first, opening - 1)
        start, indent = entry[:2]
        stop = code.region(end, end)[2]
        whole = code.region(first, end)
        owners = index.inventories.get(name, ())
        _construct_charge(work, sum(len(owner['name']) + len(owner['regions']) + 1 for owner in owners))
        affected = [owner for owner in owners if any(r[0] <= stop and start <= r[2] for r in owner['regions'])]
        roots = []
        for owner in affected:
            if modern:
                shape = plain_rust_function_symbol(owner['name'])
                qualified = shape is not None and shape.identifiers == ('omg_lib', 'package_managers', 'aur', 'history', declaration)
            else:
                shape = nominal_method_path(owner['name'])
                qualified = (shape is not None and shape.kind == 'M' and not shape.callbacks
                             and shape.namespace == _AUR_CLIENT_NAMESPACE
                             and shape.self_type == ('type', _AUR_CLIENT_NAMESPACE, ('AurClient', ''))
                             and shape.method == (declaration, ''))
            if qualified:
                roots.append((owner, shape))
        if not 1 <= len(roots) <= 16:
            return None
        covered = set(); layouts = []; states = []; witnesses = []
        _construct_charge(work, len(roots) * sum(len(owner['name']) + 1 for owner in affected))
        for root, parent in roots:
            copies = {}
            for owner in affected:
                if owner is root:
                    scope = ()
                elif modern:
                    if not direct_rust_callback_symbol(owner['name'], root['name'], parent.modules):
                        continue
                    suffix = owner['name'][len(root['name']) + 2:]
                    role = re.match(r's[0-9A-Za-z]{0,32}_', suffix)
                    scope = (role[0] if role else '',)
                else:
                    child = nominal_method_path(owner['name'])
                    if child is None or child.copy_identity != parent.copy_identity or len(child.callbacks) != 1:
                        continue
                    scope = child.callbacks
                regions = owner['regions']
                if (scope in copies or id(owner) in covered or index.name_counts[owner['name']] != 1
                        or len(owner['filenames']) != 1 or index.files.get(owner['filenames'][0]) != name
                        or owner.get('branches') or owner.get('mcdc_records') or not 0 <= owner['count'] < COUNTER_LIMIT
                        or any(r[5:] != [0, 0, 0] or not whole[:2] <= tuple(r[:2]) < tuple(r[2:4]) <= whole[2:]
                               or not 0 <= r[4] < COUNTER_LIMIT for r in regions)):
                    return None
                if owner is root and regions[0] != [*entry, owner['count'], 0, 0, 0]:
                    return None
                _construct_charge(work, len(regions))
                shape = tuple((0, 0, 0, 0) if tuple(r[:4]) == entry else
                              (r[0] - start, r[1] - indent, r[2] - start, r[3] - indent) for r in regions)
                copies[scope] = (owner['name'], shape, tuple(int(r[4] > 0) for r in regions))
                covered.add(id(owner))
            if () not in copies:
                return None
            ordered = sorted(copies.items())
            layouts.append(tuple((scope, member[1]) for scope, member in ordered))
            states.append(tuple(state for _, member in ordered for state in member[2]))
            witnesses.append([member[0] for _, member in ordered])
        if len(covered) != len(affected) or len(set(layouts)) != 1:
            return None
        projected = _owner_line_counts({'regions': [r for owner in affected for r in owner['regions']]},
                                       _ObserverWork(work))
        _construct_charge(work, stop - start + end - opening + 1)
        expected = {line: counts[line] for line in range(start, stop + 1) if line in counts}
        if projected != expected or not any(projected.values()):
            return None
        observations.append((code.words[opening:end + 1], layouts[0], states, sorted(expected), witnesses))
    before, after = observations
    if before[:2] != after[:2] or not before[2] or not after[2]:
        return None
    _construct_charge(work, len(before[2]) * len(after[2]) * len(before[2][0]))
    matching = compiled_hit_state_matching(before[2], after[2])
    if matching is None or len(before[3]) != len(after[3]):
        return None
    return dict(file=sides[0][0], head_file=sides[1][0], kind='retained-aur-srcinfo-version',
                base_lines=before[3], head_lines=after[3], owners=[before[4], after[4]],
                summary_credit=[0, 0], mapped_credit=[0, 0], instance_matching=matching)


def retained_aur_hook_rendering(name, sides, indexes, work, *, include_map=False):
    """Observe hook text rendering after the same bounded UTF-8 read."""
    function_name = 'declared_install_hook_previews'
    scope = ('omg_lib', 'package_managers', 'aur', 'client', function_name)
    previous_context = None
    evidence = []
    for (source, inventory, counts, line), index in zip(sides, indexes, strict=True):
        code, constructs, _, statements, *_ = inventory
        candidates = [row for row in statements.get(line, ()) if row['supported']
                      and code.region(row['first'], row['end'])[0] == line]
        if len(candidates) != 1:
            return None
        row, = candidates
        start, end = row['first'], row['end']
        rendering = 'let contents = text . chars ( ) . map ( | character | {'.split()
        collect = '} ) . collect :: < String > ( ) ;'.split()
        if (code.words[start:start + len(rendering)] != rendering
                or code.words[end + 1 - len(collect):end + 1] != collect):
            return None
        closure = code.parents[start]
        if closure is None or code.words[closure] != '{':
            return None
        call = code.parents[closure]
        if call is None or call < 7 or code.words[call] != '(':
            return None
        function = code.parents[call]
        if (function is None or code.words[function] != '{'
                or code.words[call - 7:closure + 1] != 'names . into_iter ( ) . map ( | name | {'.split()
                or code.words[end + 1:code.pairs[function]] != 'Ok ( ( name , contents ) ) } ) . collect ( )'.split()):
            return None
        _construct_charge(work, len(constructs) + end - closure + 1)
        root_rows = [node for node in constructs if node['kind'] == 'fn' and node['opening'] == function]
        if (len(root_rows) != 1 or root_rows[0]['header'][:3] != ('fn', function_name, '(')
                or code.parents[function] is not None):
            return None
        prefix = code.words[closure + 1:start]
        diagnostic = 'let display_name = review_path ( Path :: new ( & name ) ) ;'.split()
        label = 'display_name' if prefix[:len(diagnostic)] == diagnostic else 'name'
        setup = [
            *'let bytes = source . files . get ( Path :: new ( & name ) ) . with_context ( || format ! ('.split(),
            f'"Declared install hook is absent: {{{label}}}"',
            *') ) ? ; anyhow :: ensure ! ( bytes . len ( ) < = MAX_PKGBUILD_REVIEW_BYTES ,'.split(),
            f'"Install hook {{{label}}} exceeds the review limit"',
            *') ; let text = std :: str :: from_utf8 ( bytes ) . with_context ( || format ! ('.split(),
            f'"Install hook {{{label}}} is not UTF-8"',
            *') ) ? ;'.split(),
        ]
        if prefix != (setup if label == 'name' else diagnostic + setup):
            return None
        function_end = code.pairs[function]
        finish = code.region(start, function_end)[2]
        context_start = root_rows[0]['first']
        _construct_charge(work, closure - context_start + 1 + sum(len(s) + 1 for s in source[line - 1:finish]))
        context = (tuple(code.words[context_start:closure + 1]), tuple(source[line - 1:finish]))
        if previous_context is not None and previous_context != context:
            return None
        previous_context = context
        opening = start + len(rendering) - 1
        closing = code.pairs[opening]
        if closing != end + 1 - len(collect):
            return None
        outer_slots = [code.region(token, token) for token in
                       (start + 1, start + 3, start + 5, start + 9, end - 7)]
        outer_end = code.pairs[closure]
        outer_slots.extend((code.region(end + 1, code.pairs[end + 2]), code.region(outer_end, outer_end)))
        root_slots = [code.region(token, token) for token in (code.pairs[call] + 2, function_end)]
        inner_bounds = code.region(opening, closing)
        inner_markers = [code.region(token, token) for token in (opening, closing)]
        function_range = code.region(root_rows[0]['first'], function_end)[0::2]
        owners = compiled_owners_in_range(index, name, *function_range, work, function_name)
        _construct_charge(work, sum(len(owner['name']) + len(owner['regions']) + 1 for owner in owners))
        roots = [(owner, shape) for owner in owners
                 if (shape := plain_rust_function_symbol(owner['name'])) is not None
                 and shape.identifiers == scope]
        touching = {owner['name']: (owner, raw) for owner in owners if (raw := [
            region for region in owner['regions'] if region[0] <= finish and line <= region[2]])}
        if (not 1 <= len(roots) <= 16 or len(touching) != 3 * len(roots)
                or not counts.get(line, 0)):
            return None
        entries = []
        projection = []
        map_projection = []
        lookup_projection = []
        if include_map:
            map_slots = (code.region(call - 1, call - 1), code.region(closure, closure))
            map_line = map_slots[0][0]
            read_start = closure + 1 + (len(diagnostic) if label == 'display_name' else 0)
            read_range = code.region(read_start, read_start + setup.index('with_context') - 2)
            lookup = (*range(read_range[0], read_range[2] + 1), *(code.region(read_start + at, read_start + at)[0]
                        for at in (setup.index('anyhow'), setup.index('len'), setup.index('text') - 1)))
            positions = {number: offset for offset, number in enumerate(lookup)}
            _construct_charge(work, sum(len(owner['regions']) * (len(lookup) + 1) + 1 for owner in owners))
            map_owners = {owner['name']: (owner['count'], raw) for owner in owners if (raw := [
                r for r in owner['regions'] if r[0] <= map_line <= r[2]])}
            lookup_owners = {owner['name']: (owner['count'], raw) for owner in owners if (raw := [
                r for r in owner['regions'] if any(r[0] <= n <= r[2] for n in lookup)])}
            if len(map_owners) != 2 * len(roots) or len(lookup_owners) != len(roots):
                return None
        for root, shape in roots:
            span = source_owner_span(root, name, index.files, source)
            if (index.name_counts[root['name']] != 1 or span is None
                    or span[:2] != function_range or len(root['filenames']) != 1
                    or root['name'] not in touching):
                return None
            _, root_raw = touching.pop(root['name'])
            if ([tuple(r[:4]) for r in root_raw] != root_slots
                    or any(r[5:] != [0, 0, 0] or r[4] != root['count'] for r in root_raw)):
                return None
            matched = []
            projection.extend(root_raw)
            for depth in (1, 2):
                _construct_charge(work, sum(len(symbol) + 1 for symbol in touching))
                callbacks = [(symbol, owner, raw) for symbol, (owner, raw) in touching.items()
                             if direct_rust_callback_symbol(symbol, root['name'], shape.modules, depth)]
                if len(callbacks) != 1:
                    return None
                symbol, owner, raw = callbacks[0]
                if (index.name_counts[symbol] != 1 or owner['filenames'] != root['filenames']
                        or owner.get('branches') or owner.get('mcdc_records')
                        or not 0 <= owner['count'] < COUNTER_LIMIT
                        or any(r[5:] != [0, 0, 0] or not 0 <= r[4] <= owner['count'] for r in raw)):
                    return None
                slots = [tuple(r[:4]) for r in raw]
                if depth == 1:
                    if (slots != outer_slots or len({r[4] for r in raw[:-1]}) != 1
                            or raw[-1][4] != owner['count']):
                        return None
                elif (slots[0] != inner_markers[0] or slots[-1] != inner_markers[1]
                      or raw[0][4] != owner['count'] or raw[-1][4] != owner['count']
                      or len(set(slots)) != len(slots)
                      or any(not inner_bounds[:2] <= r[:2] < r[2:] <= inner_bounds[2:] for r in slots)):
                    return None
                prefix_length = len('_R' + 'NC' * depth + root['name'][2:])
                role = symbol[prefix_length:].removesuffix(rust_same_crate_backref(shape.modules, depth))
                if depth == 2 and not role.startswith(matched[0][1][0]):
                    return None
                geometry = (role, tuple((a - line, b, c - line, d) for a, b, c, d in slots))
                matched.append((symbol, geometry, (owner['count'] > 0, *(r[4] > 0 for r in raw))))
                projection.extend(raw)
                del touching[symbol]
            matched.append((root['name'], (), (root['count'] > 0,)))
            entries.append(matched)
            if include_map:
                symbols = (root['name'], matched[0][0])
                for symbol, slot in zip(symbols, map_slots, strict=True):
                    count, raw = map_owners.pop(symbol, (0, ()))
                    if raw != [[*slot, count, 0, 0, 0]]:
                        return None
                    map_projection.extend(raw)
                outer = matched[0][0]
                count, raw = lookup_owners.pop(outer, (0, ()))
                _construct_charge(work, len(raw))
                if (not raw or any(r[0] not in positions or r[2] not in positions or r[5:] != [0, 0, 0]
                                   or not 0 <= r[4] <= count for r in raw)):
                    return None
                layout = tuple((positions[r[0]], r[1], positions[r[2]], r[3]) for r in raw)
                matched.append((outer, ('lookup', layout), tuple(r[4] > 0 for r in raw)))
                lookup_projection.extend(raw)
        observed = _owner_line_counts({'regions': projection}, _ObserverWork(work))
        if touching or observed != {n: counts[n] for n in range(line, finish + 1) if n in counts}:
            return None
        if include_map:
            observed_map = _owner_line_counts({'regions': map_projection}, _ObserverWork(work))
            if map_owners or not counts.get(map_line, 0) or observed_map != {map_line: counts[map_line]}:
                return None
            observed_lookup = _owner_line_counts({'regions': lookup_projection}, _ObserverWork(work))
            if (lookup_owners or any(n not in counts or observed_lookup.get(n) != counts[n] for n in lookup)
                    or observed_lookup.keys() != set(lookup)):
                return None
            observed.update(observed_map)
            observed.update(observed_lookup)
        geometry = [tuple(row[1] for row in members) for members in entries]
        if len(set(geometry)) != 1:
            return None
        evidence.append((list(sorted(observed)), entries, geometry[0]))
    left, right = evidence
    if left[2] != right[2]:
        return None
    states = [[tuple(hit for row in copy for hit in row[2]) for copy in side[1]] for side in evidence]
    _construct_charge(work, len(states[0]) * len(states[1]) * len(states[0][0]))
    if compiled_hit_state_matching(*states) is None:
        return None
    return dict(file=name, kind='retained-aur-hook-rendering',
                pairs=[list(pair) for pair in zip(left[0], right[0], strict=True)],
                copy_states=states, owners=[[list(row[0] for row in members) for members in side[1]]
                                            for side in evidence])


def retained_aur_hook_preview_map(name, sides, indexes, work):
    observed = []
    for source, inventory, counts in sides:
        _construct_charge(work, len(source))
        lines = [line for line, text in enumerate(source, 1) if text == '            let contents = text']
        if len(lines) != 1:
            return None
        observed.append((source, inventory, counts, lines[0]))
    return retained_aur_hook_rendering(name, observed, indexes, work, include_map=True)


def retained_aur_lifecycle_worker(name, sides, indexes, work, *, package_base=False):
    """Compare the blocking worker and join around a changed AUR lock opener."""
    prefix = ['        let client = self.clone();',
              '        tokio::task::spawn_blocking(move || {',
              '            let file = client.open_lifecycle_lock()?;']
    diagnostic = '                .context("Failed to acquire AUR build ownership; cleanup may be active")'
    suffix = ['        })', '        .await', '        .context("AUR lifecycle lock worker failed")?', '    }']
    declaration = 'acquire_build_lifecycle'
    arguments = ''
    if package_base:
        declaration = 'acquire_package_base_file_lock'
        arguments = ', package_base: &str'
        prefix = ['        let lock_dir = self.build_dir.join("_locks");',
                  '        create_dir_as_user(&lock_dir).await?;',
                  '        let lock_path = lock_dir.join(format!("{package_base}.lock"));',
                  '        self.blocking_build_work(move || -> Result<File> {']
        suffix = ['            file.lock().with_context(|| {',
                  '                format!("Failed to acquire AUR build lock {}", lock_path.display())',
                  '            })?;', '            Ok(file)', '        })', '        .await',
                  '        .context("AUR build lock worker failed")', '    }']
    observations = []
    for modern, ((source, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
        code, rows = inventory[:2]
        result = 'BuildLifecycleLease' if modern and not package_base else 'File'
        header = f'async fn {declaration}(&self{arguments}) -> Result<{result}>'
        signature_args = ' , package_base : & str' if package_base else ''
        _construct_charge(work, len(rows))
        methods = [row for row in rows if row['kind'] == 'fn' and row['header'] ==
                   tuple(f'async fn {declaration} ( & self{signature_args} ) -> Result < {result} >'.split())]
        if len(methods) != 1:
            return None
        method, = methods
        parent = code.parents[method['opening']]
        if (parent is None or code.parents[parent] is not None or
                not any(row['opening'] == parent and row['header'] == ('impl', 'AurClient') for row in rows)):
            return None
        start = code.position(code.starts[method['first']])[0]
        stop = code.position(code.ends[method['end']])[0]
        lock = (['            BuildLifecycleLease::try_shared(file)', diagnostic] if modern else
                ['            file.try_lock_shared()', diagnostic + '?;', '            Ok(file)'])
        if package_base:
            lock = (['            let file = super::utils::open_effective_user_lock(&lock_path)?;'] if modern else [
                '            let file = std::fs::OpenOptions::new()', '                .create(true)',
                '                .read(true)', '                .write(true)', '                .truncate(false)',
                '                .open(&lock_path)', '                .with_context(|| {',
                '                    format!("Failed to open AUR build lock {}", lock_path.display())',
                '                })?;'])
        expected = ['    ' + header + ' {', *prefix, *lock, *suffix]
        if source[start - 1:stop] != expected:
            return None
        if package_base:
            future_lines = {*range(start + 1, start + 5), stop - 2, stop - 1}
            worker_lines = {start + 4, stop - 7, *range(stop - 5, stop - 2)}
            diagnostic_lines = {stop - 7, stop - 5}
        else:
            future_lines = {start + 1, start + 2, stop - 2, stop - 1}
            worker_lines = {start + 2, start + 3, stop - 3}
            diagnostic_lines = set()
        lines = sorted(future_lines | worker_lines)
        positions = {line: ordinal for ordinal, line in enumerate(lines)}
        diagnostic_role = ('', '', '' if modern else 's_')
        roles = ((), ('',), ('', ''), diagnostic_role) if package_base else ((), ('',), ('', ''))
        copies = {}
        owners = compiled_owners_in_range(index, name, lines[0], lines[-1], work, declaration)
        _construct_charge(work, sum(len(lines).bit_length() * len(owner['regions']) + len(owner['name'])
                                   for owner in owners))
        for owner in owners:
            symbol = owner['name']
            raw = [r for r in owner['regions'] if (at := bisect.bisect_left(lines, r[0])) < len(lines) and lines[at] <= r[2]]
            shape = nominal_method_path(symbol) if declaration in symbol else None
            if (shape is None or shape.kind != 'M' or shape.namespace != _AUR_CLIENT_NAMESPACE
                    or shape.self_type != ('type', _AUR_CLIENT_NAMESPACE, ('AurClient', ''))
                    or shape.method != (declaration, '') or shape.callbacks not in roles):
                if raw:
                    return None
                continue
            phases = copies.setdefault(shape.copy_identity, {})
            count = owner['count']
            if (shape.callbacks in phases or index.name_counts[symbol] != 1 or owner.get('branches')
                    or owner.get('mcdc_records') or len(owner['filenames']) != 1
                    or index.files.get(owner['filenames'][0]) != name or not 0 <= count < COUNTER_LIMIT
                    or any(row[0] != row[2] or row[5:] != [0, 0, 0] or not 0 <= row[4] <= count
                           for row in raw)):
                return None
            phases[shape.callbacks] = (symbol, count, raw, owner['regions'])
        if not 1 <= len(copies) <= 16:
            return None
        geometry = set()
        projections = Counter()
        states = []
        symbols = []
        for phases in copies.values():
            if set(phases) != set(roles):
                return None
            root, future, worker, *diagnostics = (phases[role] for role in roles)
            if (root[3] != [[start, 5, start, len(expected[0]) - 1, root[1], 0, 0, 0]]
                    or not worker[1] <= future[1] <= root[1]
                    or {row[0] for row in future[2]} != future_lines
                    or {row[0] for row in worker[2]} != worker_lines
                    or any(part[1] > worker[1] or {row[0] for row in part[2]} != diagnostic_lines
                           for part in diagnostics)):
                return None
            selected = (future, worker, *diagnostics)
            geometry.add(tuple(tuple((positions[row[0]], row[1], row[3]) for row in part[2])
                               for part in selected))
            raw = [row for part in selected for row in part[2]]
            states.append(tuple(row[4] > 0 for row in raw))
            projections.update(_owner_line_counts({'regions': raw}, _ObserverWork(work)))
            symbols.append([part[0] for part in (root, *selected)])
        live_lines = set(lines) - ({stop - 5} if package_base else set())
        if (len(geometry) != 1 or set(projections) != set(lines)
                or any(not projections[line] for line in live_lines)
                or projections != {line: counts.get(line) for line in lines}):
            return None
        observations.append((lines, geometry.pop(), states, symbols))
    before, after = observations
    _construct_charge(work, len(before[2]) * len(after[2]) * len(before[2][0]))
    if before[1] != after[1] or compiled_hit_state_matching(before[2], after[2]) is None:
        return None
    return dict(file=name, kind='retained-aur-package-lock-worker' if package_base else 'retained-aur-lifecycle-worker',
                pairs=[list(pair) for pair in zip(before[0], after[0], strict=True)],
                geometry=before[1], owners=[before[3], after[3]], copy_states=[before[2], after[2]])


def retained_aur_package_lock_worker(name, sides, indexes, work):
    return retained_aur_lifecycle_worker(name, sides, indexes, work, package_base=True)


def retained_aur_index_search(name, sides, indexes, work, *, info=False):
    """Compare index workers after moving snapshot acquisition."""
    declaration, argument, result = ('info', 'package', 'Option') if info else ('search', 'query', 'Vec')
    signature = f'pub async fn {declaration} ( & self , {argument} : & str ) -> Result < {result} < Package > >'.split()
    spawn = f'            let result = tokio::task::spawn_blocking(move || -> Result<{result}<Package>> {{'
    observations = []
    for modern, ((source, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
        code, rows = inventory[:2]
        _construct_charge(work, len(rows))
        methods = [row for row in rows if row['kind'] == 'fn' and row['header'] == tuple(signature)]
        if len(methods) != 1:
            return None
        method, = methods
        opening = method['opening']
        parent = code.parents[opening]
        if (parent is None or code.parents[parent] is not None
                or not any(row['opening'] == parent and row['header'] == ('impl', 'AurClient') for row in rows)):
            return None
        start, stop = code.region(method['first'], method['end'])[0::2]
        validator = 'validate_aur_search_query' if modern else 'validate_search_query'
        if info:
            validator = 'crate::core::security::validate_package_name'
        snapshot = ('let Some(index) = self.fresh_metadata_index().await' if modern else
                    'let Some(index_path) = self.fresh_metadata_index_path().await')
        content = source[start:stop - 1]
        _construct_charge(work, len(content))
        if spawn not in content:
            return None
        spawn_offset = content.index(spawn)
        prefix = [line.strip() for line in content[:spawn_offset + 1]
                  if line.strip() and not line.lstrip().startswith('//')]
        if prefix != [f'{validator}({argument})?;', f'if {snapshot} {{',
                      f'let {argument}_owned = {argument}.to_string();', spawn.strip()]:
            return None
        call = start + spawn_offset + 1
        callback = bisect.bisect_left(code.starts, code.offsets[call]) - 1
        if code.words[callback] != '{' or callback not in code.pairs:
            return None
        closing = code.pairs[callback]
        end = code.region(closing, closing)[0]
        if not call < end < stop or source[end - 1:end + 1] != ['            })', '            .await?;']:
            return None
        first = call + 1
        if not modern:
            if source[first - 1] != '                let index = AurIndex::open(&index_path)?;':
                return None
            first += 1
        bodies = source[first - 1:end - 1]
        _construct_charge(work, sum(len(line) + 1 for line in bodies))
        if info:
            if not bodies or bodies[0] != '                if let Some(entry) = index.get(&package_owned)? {':
                return None
            # The version and description callbacks inside the lookup have distinct roles.
            selected = (call, first, end + 1)
        else:
            returns = [offset for offset, line in enumerate(bodies) if line.startswith('                Ok(entries')]
            if len(returns) != 1 or returns[0] == 0:
                return None
            # The filter_map that follows has its own dispatch and macro evidence.
            selected = (call, *range(first, first + returns[0]), end + 1)
        positions = {line: offset for offset, line in enumerate(selected)}
        roles = ((), ('',), ('', '')) if info else ((), ('',), ('', ''), ('', '', ''))
        owner_name = f'9AurClient{len(declaration)}{declaration}'
        owners = compiled_owners_in_range(index, name, selected[0], selected[-1], work, owner_name)
        _construct_charge(work, sum(len(owner['name']) + len(selected).bit_length() * len(owner['regions'])
                                   for owner in owners))
        copies = {}
        for owner in owners:
            symbol = owner['name']
            raw = [r for r in owner['regions'] if (at := bisect.bisect_left(selected, r[0])) < len(selected)
                   and selected[at] <= r[2]]
            shape = nominal_method_path(symbol) if owner_name in symbol else None
            qualified = (shape is not None and shape.kind == 'M' and shape.namespace == _AUR_CLIENT_NAMESPACE
                         and shape.self_type == ('type', _AUR_CLIENT_NAMESPACE, ('AurClient', ''))
                         and shape.method == (declaration, ''))
            if not raw and (not qualified or shape.callbacks):
                continue
            if (not qualified or shape.callbacks not in roles or index.name_counts[symbol] != 1
                    or len(owner['filenames']) != 1 or index.files.get(owner['filenames'][0]) != name
                    or owner.get('branches') or owner.get('mcdc_records')
                    or not 0 <= owner['count'] < COUNTER_LIMIT
                    or any(r[0] not in positions or r[2] not in positions or r[5:] != [0, 0, 0]
                           or not 0 <= r[4] < COUNTER_LIMIT or r[4] and not owner['count'] for r in raw)):
                return None
            phases = copies.setdefault(shape.copy_identity, {})
            if shape.callbacks in phases:
                return None
            phases[shape.callbacks] = (owner, raw)
        if not 1 <= len(copies) <= 16:
            return None
        layouts = set(); states = []; witnesses = []; projection = Counter()
        header = code.region(method['first'], opening - 1)
        for phases in copies.values():
            if set(phases) != set(roles):
                return None
            (root, root_raw), (future, future_raw), (worker, worker_raw), *nested = (
                phases[role] for role in roles)
            if (root_raw or root['regions'] != [[*header, root['count'], 0, 0, 0]]
                    or not worker['count'] <= future['count'] <= root['count']
                    or any(owner['count'] and not worker['count'] for owner, _ in nested)
                    or {r[0] for r in future_raw} != {call, end + 1}
                    or not worker_raw or worker_raw[0][:4] != list(code.region(callback, callback))
                    or worker_raw[0][4] != worker['count']):
                return None
            compiled = (future_raw, worker_raw, *(rows for _, rows in nested))
            layouts.add(tuple(tuple((positions[r[0]], r[1], positions[r[2]], r[3]) for r in phase)
                              for phase in compiled))
            raw = [r for phase in compiled for r in phase]
            states.append(tuple(r[4] > 0 for r in raw))
            projection.update({line: hits for line, hits in _owner_line_counts({'regions': raw}, _ObserverWork(work)).items()
                               if line in positions})
            witnesses.append([owner['name'] for owner in (root, future, worker, *(owner for owner, _ in nested))])
        if (len(layouts) != 1 or (not info or modern) and (not projection[call] or not projection[end + 1])
                or projection != {line: counts[line] for line in selected if line in counts}):
            return None
        observations.append((bodies, tuple(positions[line] for line in sorted(projection)), selected,
                             layouts.pop(), states, witnesses))
    before, after = observations
    _construct_charge(work, len(before[4]) * len(after[4]) * len(before[4][0]))
    if (before[:2] != after[:2] or before[3] != after[3]
            or compiled_hit_state_matching(before[4], after[4]) is None):
        return None
    return dict(file=name, kind=f'retained-aur-index-{declaration}',
                pairs=[[before[2][i], after[2][i]] for i in before[1]],
                geometry=before[3], owners=[before[5], after[5]], copy_states=[before[4], after[4]])


def retained_aur_index_info(name, sides, indexes, work):
    return retained_aur_index_search(name, sides, indexes, work, info=True)


def retained_aur_update_workers(name, sides, indexes, work):
    """Bind the foreign catalog guard and cached-version loop to their workers."""
    signature = tuple(('# [ instrument ( skip ( self ) ) ] pub async fn get_update_list ( & self ) '
                       '-> Result < Vec < ( String , Version , Version ) > >').split())
    call = '        let (foreign_packages, installed) = tokio::task::spawn_blocking(|| -> Result<_> {'
    collection = ['                    let mut local_pkgs = Vec::with_capacity(local_names.len());',
                  '                    for name in local_names {',
                  '                        if let Some(version) = local_installed.get(&name) {',
                  '                            local_pkgs.push((name, version.clone()));',
                  '                        }']
    observations = []
    for modern, ((source, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
        code, rows = inventory[:2]
        _construct_charge(work, len(rows))
        methods = [row for row in rows if row['kind'] == 'fn' and row['header'] == signature]
        if len(methods) != 1:
            return None
        method, = methods
        opening = method['opening']
        parent = code.parents[opening]
        if (parent is None or code.parents[parent] is not None
                or not any(row['opening'] == parent and row['header'] == ('impl', 'AurClient') for row in rows)):
            return None
        first, last = code.region(opening, method['end'])[0::2]
        body = source[first:last - 1]
        _construct_charge(work, len(body))
        head = 0
        while head < len(body) and body[head].lstrip().startswith('//'):
            head += 1
        discovered = ('let packages = pacman_db::get_potential_aur_package_records()?;' if modern else
                      'let mut packages = get_potential_aur_packages()?;')
        empty = 'Vec::new()' if modern else 'packages'
        if body[head:head + 5] != [call, f'            {discovered}', '            if packages.is_empty() {',
                                  f'                return Ok(({empty}, Arc::new(HashMap::new())));', '            }']:
            return None
        spawn = first + head + 1
        callback = bisect.bisect_left(code.starts, code.offsets[spawn]) - 1
        if code.words[callback] != '{' or callback not in code.pairs:
            return None
        worker_end = code.region(code.pairs[callback], code.pairs[callback])[0]
        joined = worker_end - first - 1
        if body[joined:joined + 7] != ['        })', '        .await',
                                       '        .context("AUR foreign-package scan task failed")??;', '',
                                       '        if foreign_packages.is_empty() {', '            return Ok(Vec::new());',
                                       '        }']:
            return None
        snapshot = ('let Some(index) = self.fresh_metadata_index().await' if modern else
                    'let Some(index_path) = self.fresh_metadata_index_path().await')
        result = '(Vec<(String, Version, Version)>, Vec<String>)'
        if not modern:
            result = f'Option<{result}>'
        lookup = [f'        if {snapshot} {{', '            let local_names = foreign_packages.clone();',
                  '            let local_installed = Arc::clone(&installed);',
                  '            let result = tokio::task::spawn_blocking(',
                  f'                move || -> Result<{result}> {{', *collection]
        entries = [at for at, line in enumerate(body) if line == lookup[0]]
        if len(entries) != 1:
            return None
        lookup_at, = entries
        if lookup_at <= joined + 6 or body[lookup_at:lookup_at + len(lookup)] != lookup:
            return None
        loop = first + lookup_at + 7
        selected = (spawn, spawn + 2, *range(loop, loop + len(collection) - 1))
        positions = {line: offset for offset, line in enumerate(selected)}
        roles = ((), ('', '', ''), ('', '', 's_'))
        symbol_hint = '9AurClient15get_update_list'
        owners = compiled_owners_in_range(index, name, selected[0], selected[-1], work, symbol_hint)
        _construct_charge(work, sum(len(owner['name']) + len(selected).bit_length() * len(owner['regions'])
                                   for owner in owners))
        copies = {}
        for owner in owners:
            key = owner['name']
            raw = [r for r in owner['regions'] if (at := bisect.bisect_left(selected, r[0])) < len(selected)
                   and selected[at] <= r[2]]
            shape = nominal_method_path(key) if symbol_hint in key else None
            qualified = (shape is not None and shape.kind == 'M' and shape.namespace == _AUR_CLIENT_NAMESPACE
                         and shape.self_type == ('type', _AUR_CLIENT_NAMESPACE, ('AurClient', ''))
                         and shape.method == ('get_update_list', ''))
            if not raw and (not qualified or shape.callbacks):
                continue
            if (not qualified or shape.callbacks not in roles or index.name_counts[key] != 1
                    or owner.get('branches') or owner.get('mcdc_records') or len(owner['filenames']) != 1
                    or index.files.get(owner['filenames'][0]) != name or not 0 <= owner['count'] < COUNTER_LIMIT
                    or any(r[0] not in positions or r[2] not in positions or r[5:] != [0, 0, 0]
                           or not 0 <= r[4] < COUNTER_LIMIT or r[4] and not owner['count'] for r in raw)):
                return None
            members = copies.setdefault(shape.copy_identity, {})
            if shape.callbacks in members:
                return None
            members[shape.callbacks] = owner, raw
        if not 1 <= len(copies) <= 16:
            return None
        geometry = set(); states = []; names = []; projection = Counter()
        for members in copies.values():
            if set(members) != set(roles):
                return None
            (root, root_raw), (inventory_owner, inventory_raw), (lookup_owner, lookup_raw) = (
                members[role] for role in roles)
            entry = code.region(callback, callback)
            if (root_raw or not lookup_owner['count'] <= inventory_owner['count'] <= root['count']
                    or {r[0] for r in inventory_raw} != {spawn, spawn + 2}
                    or inventory_raw[0] != [*entry, inventory_owner['count'], 0, 0, 0]
                    or not lookup_raw or any(r[0] < loop for r in lookup_raw)):
                return None
            geometry.add(tuple(tuple((positions[r[0]], r[1], positions[r[2]], r[3]) for r in raw)
                               for raw in (inventory_raw, lookup_raw)))
            raw = inventory_raw + lookup_raw
            states.append(tuple(r[4] > 0 for r in raw))
            projection.update({line: hits for line, hits in _owner_line_counts({'regions': raw}, _ObserverWork(work)).items()
                               if line in positions})
            names.append([owner['name'] for owner in (root, inventory_owner, lookup_owner)])
        if (len(geometry) != 1 or not projection[spawn]
                or projection != {line: counts[line] for line in selected if line in counts}):
            return None
        observations.append((tuple(positions[line] for line in sorted(projection)), selected,
                             geometry.pop(), states, names))
    before, after = observations
    _construct_charge(work, len(before[3]) * len(after[3]) * len(before[3][0]))
    if (before[0] != after[0] or before[2] != after[2]
            or compiled_hit_state_matching(before[3], after[3]) is None):
        return None
    return dict(file=name, kind='retained-aur-update-workers',
                pairs=[[before[1][i], after[1][i]] for i in before[0]],
                geometry=before[2], owners=[before[4], after[4]], copy_states=[before[3], after[3]])


def rollback_stage_source(source, inventory, modern, work):
    code, rows = inventory[:2]
    signature = tuple(('pub async fn downgrade_from_history ( & self , package : & str , '
                       'version : & str ) -> Result < ( ) >').split())
    _construct_charge(work, len(rows))
    methods = [row for row in rows if row['kind'] == 'fn' and row['header'] == signature]
    if len(methods) != 1:
        return None
    method, = methods
    parent = code.parents[method['opening']]
    if (parent is None or code.parents[parent] is not None
            or not any(row['opening'] == parent and row['header'] == ('impl', 'AurClient') for row in rows)):
        return None
    first, last = code.region(method['opening'], method['end'])[0::2]
    body = source[first:last - 1]
    _construct_charge(work, len(body))
    argument = ', &reviewed_digest' if modern else ''
    build = ['        reviewed_digest.verify(&pkg_dir)?;', '        let status = self',
             f'            .run_build(&pkg_dir, &env, package{argument})', '            .await',
             '            .with_context(|| format!("Failed to run makepkg for \'{package}\'"))?;']
    package = '                &[package.to_owned()],'
    authorize = ['        let archives = self', '            .authorize_with_paired_build(',
                 '                &[archive],', '                &reviewed_digest,', '                &base,',
                 package, *([package] if modern else []), '                false,', '                &pkg_dir,',
                 '                &env,', '            )', '            .await?;']
    starts = []
    for chunk in (build, authorize):
        candidates = [at for at, line in enumerate(body) if line == chunk[0]]
        if len(candidates) != 1 or body[candidates[0]:candidates[0] + len(chunk)] != chunk:
            return None
        starts.append(first + candidates[0] + 1)
    build_start, authorize_start = starts
    if authorize_start < build_start + len(build):
        return None
    ranges = (range(build_start + 1, build_start + len(build)),
              range(authorize_start, authorize_start + len(authorize)))
    return ranges, authorize_start + 6 if modern else None


def retained_aur_rollback_stages(name, sides, indexes, work):
    """Retain the reviewed build and paired authorization evidence through the new inputs."""
    observations = []
    for modern, ((source, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
        stage = rollback_stage_source(source, inventory, modern, work)
        if stage is None:
            return None
        ranges, new_argument = stage
        lines = tuple(line for interval in ranges for line in interval)
        normalized = tuple(line for line in lines if line != new_argument)
        positions = {line: ordinal for ordinal, line in enumerate(normalized)}
        context_role = ('', '' if modern else 's_')
        roles = ((), ('',), context_role)
        symbol_hint = '9AurClient22downgrade_from_history'
        owners = compiled_owners_in_range(index, name, lines[0], lines[-1], work, symbol_hint)
        _construct_charge(work, sum(len(o['name']) + len(o['regions']) * len(lines).bit_length() for o in owners))
        copies = {}
        for owner in owners:
            symbol = owner['name']
            relevant = [r for r in owner['regions'] if (at := bisect.bisect_left(lines, r[0])) < len(lines)
                        and lines[at] <= r[2]]
            shape = nominal_method_path(symbol) if symbol_hint in symbol else None
            qualified = (shape is not None and shape.kind == 'M' and shape.namespace == _AUR_CLIENT_NAMESPACE
                         and shape.self_type == ('type', _AUR_CLIENT_NAMESPACE, ('AurClient', ''))
                         and shape.method == ('downgrade_from_history', ''))
            if not relevant and (not qualified or shape.callbacks):
                continue
            if (not qualified or shape.callbacks not in roles or index.name_counts[symbol] != 1
                    or owner.get('branches') or owner.get('mcdc_records') or len(owner['filenames']) != 1
                    or index.files.get(owner['filenames'][0]) != name or not 0 <= owner['count'] < COUNTER_LIMIT
                    or any(r[5:] != [0, 0, 0] or not 0 <= r[4] <= owner['count'] for r in relevant)):
                return None
            phases = copies.setdefault(shape.copy_identity, {})
            if shape.callbacks in phases:
                return None
            phases[shape.callbacks] = owner, relevant
        if not 1 <= len(copies) <= 16:
            return None
        layouts = set(); states = []; projection = Counter(); witnesses = []
        for phases in copies.values():
            if set(phases) != set(roles):
                return None
            (root, root_raw), (body, body_raw), (context, context_raw) = (phases[role] for role in roles)
            diagnostic = ranges[0][-1]
            if (root_raw or not context['count'] <= body['count'] <= root['count']
                    or len(context_raw) != 1 or context_raw[0][:4] != [diagnostic, 30, diagnostic, 37]
                    or not body_raw or body_raw[0][0] != lines[0]):
                return None
            included = body_raw
            if modern:
                inserted = [r for r in body_raw if r[0] == new_argument]
                original = [r for r in body_raw if r[0] == new_argument - 1]
                call = ranges[0][1]
                package_start = source[call - 1].index('package') + 1
                package_slot = [call, package_start, call, package_start + len('package')]
                package_regions = [r for r in body_raw if r[:4] == package_slot]
                build_entries = [r for r in body_raw if r[:4] == [call, 14, call, 23]]
                if (len(original) != 1 or len(inserted) != 1 or original[0][1::2] != inserted[0][1::2]
                        or inserted[0][2] != new_argument or original[0][4:] != inserted[0][4:]
                        or len(package_regions) != 1 or len(build_entries) != 1
                        or package_regions[0][4:] != build_entries[0][4:]):
                    return None
                included = [r for r in body_raw if r[0] != new_argument and r[:4] != package_slot]
            raw = included + context_raw
            if any(r[0] not in positions or r[2] not in positions for r in raw):
                return None
            layouts.add(tuple((positions[r[0]], r[1], positions[r[2]], r[3]) for r in raw))
            states.append(tuple(r[4] > 0 for r in raw))
            projection.update({line: hit for line, hit in _owner_line_counts(
                {'regions': body_raw + context_raw}, _ObserverWork(work)).items() if line in lines})
            witnesses.append([o['name'] for o in (root, body, context)])
        if (len(layouts) != 1 or (modern and not all(projection[line] for line in (lines[0], ranges[1][0], new_argument)))
                or projection != {line: counts[line] for line in lines if line in counts}):
            return None
        mapped = {positions[line] for line in projection if line in positions}
        observations.append((source, normalized, mapped, layouts.pop(), states, witnesses))
    before, after = observations
    _construct_charge(work, len(before[4]) * len(after[4]) * len(before[4][0]))
    if (before[2] != after[2] or before[3] != after[3]
            or compiled_hit_state_matching(before[4], after[4]) is None):
        return None
    pairs = []
    for at in sorted(before[2]):
        line, target = before[1][at], after[1][at]
        if before[0][line - 1] == after[0][target - 1]:
            pairs.append([line, target])
    return dict(file=name, kind='retained-aur-rollback-stages', pairs=pairs,
                geometry=before[3], owners=[before[5], after[5]], copy_states=[before[4], after[4]])


def retained_aur_environment_entries(name, sides, indexes, work):
    """Observe activation of retained async AUR fixtures with their isolated environment."""
    observations = []
    for (source, inventory, counts), index in zip(sides, indexes, strict=True):
        code, rows = inventory[:2]
        _construct_charge(work, len(source) + len(rows))
        functions = {row['opening']: row for row in rows if row['kind'] == 'fn'}
        test_modules = {row['opening'] for row in rows if row['kind'] == 'mod'
                        and row['header'] in (
                            tuple('# [ cfg ( test ) ] mod tests'.split()),
                            tuple('# [ cfg ( test ) ] # [ expect ( clippy :: unwrap_used ) ] mod tests'.split()),
                        ) and code.parents[row['opening']] is None}
        entries = {}
        for line, text in enumerate(source, 1):
            if (text != '        fixture.with_environment(async {' or line <= 1
                    or not source[line - 2].startswith('        let fixture = S72Fixture::new(')):
                continue
            start = bisect.bisect_left(code.starts, code.offsets[line - 1])
            function = functions.get(code.parents[start])
            if function is None:
                continue
            header = function['header']
            if header[:5] != ('#', '[', 'test', ']', 'fn') or header[6:] != tuple('( ) -> Result < ( ) >'.split()):
                continue
            declaration = header[5]
            if code.parents[function['opening']] not in test_modules:
                continue
            scope = ('omg_lib', 'package_managers', 'aur', 'client', 'tests', declaration)
            input_source = source[line - 2]
            owners = compiled_owners_in_range(index, name, line, line, work, declaration)
            _construct_charge(work, sum(len(o['name']) + len(o['regions']) for o in owners))
            roots = [(owner, shape) for owner in owners if (shape := plain_rust_function_symbol(owner['name']))
                     is not None and shape.identifiers == scope]
            if len(roots) != 1:
                continue
            (root, shape), = roots
            touching = [(owner, raw) for owner in owners if (raw := [
                r for r in owner['regions'] if r[0] <= line <= r[2]])]
            if len(touching) != 2 or sum(owner is root for owner, _ in touching) != 1:
                continue
            root_raw = next(raw for owner, raw in touching if owner is root)
            child, child_raw = next((owner, raw) for owner, raw in touching if owner is not root)
            hits = child['count']
            if (not direct_rust_callback_symbol(child['name'], root['name'], shape.modules)
                    or not 0 < hits <= root['count'] < COUNTER_LIMIT
                    or any(index.name_counts[owner['name']] != 1 or owner.get('branches')
                           or owner.get('mcdc_records') or len(owner['filenames']) != 1
                           or index.files.get(owner['filenames'][0]) != name for owner in (root, child))
                    or root_raw != [[line, 9, line, 16, hits, 0, 0, 0], [line, 17, line, 33, hits, 0, 0, 0]]
                    or child_raw != [[line, 40, line, 41, hits, 0, 0, 0]]
                    or counts.get(line) != hits):
                continue
            if declaration in entries:
                return None
            entries[declaration] = dict(line=line, input=input_source, owners=[root['name'], child['name']])
        observations.append(entries)
    previous, current = observations
    pairs = []; witnesses = []
    for declaration, before in previous.items():
        after = current.get(declaration)
        if after is None or before['input'] != after['input']:
            continue
        pairs.append([before['line'], after['line']])
        witnesses.append(dict(test=declaration, owners=[before['owners'], after['owners']]))
    return dict(file=name, kind='retained-aur-environment-entries', pairs=pairs, fixtures=witnesses) if pairs else None

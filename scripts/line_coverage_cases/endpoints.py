"""Line coverage checks for endpoints."""

import copy
from unittest.mock import patch

from .support import SourceComparison, coverage


class SourceAwareCoverageTests(SourceComparison):
    def control_endpoint_compare(self, *, cold=False, rewrite=None, extra_head=None):
        old = ('async fn checked(\n    old: bool,\n) {\n'
               '    if old {\n        old_work();\n    }\n    old_tail();\n}\n')
        new = ('async fn checked(\n    new: bool,\n) {\n    new_head();\n'
               '    if new {\n        new_work();\n    } else {\n'
               '        replacement();\n    }\n    new_tail();\n}\n')
        if rewrite:
            old, new = rewrite(old, new)
        sources = [source.splitlines() for source in (old, new)]
        target = next(n for n, text in enumerate(sources[1], 1) if text == '    }')
        counts = [[(n, 2 * int(not (side == 1 and cold and n == target)))
                   for n in range(1, len(source) + 1) if side == 0 or cold or n != target]
                  for side, source in enumerate(sources)]
        def owners(base, head):
            for side, document in enumerate((base, head)):
                source = sources[side]
                document['data'][0]['functions'] = []
                for copy in range(2):
                    constructor = f'_RNvCs{copy + 1}_7example7checked'
                    document['data'][0]['functions'].extend([
                        dict(name=constructor, count=1, filenames=['/src/example.rs'],
                             regions=[[1, 1, 3, 2, 1, 0, 0, 0]]),
                        dict(name='_RNC' + constructor[2:] + '0B3_', count=1,
                             filenames=['/src/example.rs'], regions=[
                                [3, 3, 3, 4, 1, 0, 0, 0],
                                *[[n, 1, n, len(source[n - 1]) + 1, count // 2, 0, 0, 0]
                                  for n, count in counts[side] if n > 3]])])
        head_sources = {'example.rs': new.encode()}
        if extra_head is not None:
            head_sources['elsewhere.rs'] = extra_head
        return self.compare(before=counts[0], after=counts[1], mutate=owners,
            sources=({'example.rs': old.encode()}, head_sources))

    def test_replaced_control_endpoint_keeps_old_counts_without_deletion_credit(self):
        result = self.control_endpoint_compare()
        self.assertEqual([result[key] for key in ('deleted_summary_found', 'deleted_summary_hit',
                         'deleted_mapped', 'deleted_mapped_hit')], [0, 0, 0, 0])
        self.assertTrue(any(row['base_construct'] == row['head_construct'] == 'if'
                            for row in result['source_replacements']))
        self.assertTrue(all(row['summary_credit'] == row['mapped_credit'] == [0, 0]
                            for row in result['source_replacements']))

    def test_replaced_control_endpoint_cannot_retain_a_new_cold_mapping(self):
        with self.assertRaisesRegex(ValueError, r'(Retained covered line lost coverage|Ambiguous unchanged source)'):
            self.control_endpoint_compare(cold=True)

    def test_control_replacement_cannot_hide_retained_work_in_another_file(self):
        with self.assertRaises(ValueError):
            self.control_endpoint_compare(extra_head=b'fn elsewhere() { old_work(); }\n')

    def test_control_replacement_does_not_bypass_an_unchanged_parameter_scope(self):
        def rewrite(old, new):
            return (old.replace('old: bool', 'state: bool').replace('if old', 'if state'),
                    new.replace('new: bool', 'state: bool').replace('if new', 'if !state'))
        with self.assertRaises(ValueError):
            self.control_endpoint_compare(rewrite=rewrite)

    def test_replaced_iterative_and_match_endpoints_keep_old_counts(self):
        for kind in ('while', 'for', 'match'):
            def rewrite(old, new):
                new = new.replace('    } else {\n        replacement();\n    }', '    }')
                if kind == 'for':
                    return (old.replace('old: bool', 'old: Vec<usize>').replace('if old', 'for item in old'),
                            new.replace('new: bool', 'new: Vec<u64>').replace('if new', 'for item in new'))
                if kind == 'match':
                    return (old.replace('if old', 'match old').replace('old_work();', '_ => old_work(),'),
                            new.replace('if new', 'match new').replace('new_work();', '_ => new_work(),'))
                return old.replace('if old', 'while old'), new.replace('if new', 'while new')
            with self.subTest(kind=kind):
                result = self.control_endpoint_compare(rewrite=rewrite)
                self.assertEqual(result['deleted_summary_found'], 0)
                self.assertEqual(result['deleted_mapped'], 0)

    def test_control_replacement_blocks_module_tokens_before_syntax_parser(self):
        for statement in ('mod external;', '#[path = "/do-not-read.rs"] mod external;',
                          'mod nested { fn helper() {} }'):
            def rewrite(old, new):
                return old, new.replace('    new_head();', '    ' + statement + '\n    new_head();')
            with self.subTest(statement=statement), patch.object(
                    coverage.subprocess, 'run', side_effect=AssertionError('module reached syntax parser')):
                with self.assertRaises(ValueError):
                    self.control_endpoint_compare(rewrite=rewrite)

    def test_control_replacement_refuses_retained_work_changed_owners_and_invalid_syntax(self):
        rewrites = {
            'retained_body': lambda old, new: (old, new.replace('new_work();', 'old_work();')),
            'retained_statement': lambda old, new: (old, new.replace('new_work();', 'if nested { old_work(); }')),
            'retained_elsewhere': lambda old, new: (old, new + 'fn elsewhere() { old_work(); }\n'),
            'different_function': lambda old, new: (old, new.replace('fn checked(', 'fn unrelated(')),
            'duplicate_function': lambda old, new: (old, new + 'mod nested { async fn checked() {} }\n'),
            'invalid_signature': lambda old, new: (old, new.replace('new: bool', 'new: @')),
        }
        for label, rewrite in rewrites.items():
            with self.subTest(label=label), self.assertRaises(ValueError):
                self.control_endpoint_compare(rewrite=rewrite)

    def test_alignment_does_not_retain_a_function_endpoint_as_a_struct_endpoint(self):
        old = ['fn obsolete() {', '    old();', '}',
               'fn retained() {', '    same();', '}']
        new = ['struct Manifest {', '    generation: String,', '}',
               'fn retained() {', '    same();', '}']
        rows = list(coverage.source_opcodes(old, new, [(4, 6, 4, 6)], {3: 1, 5: 1, 6: 1}))
        pairs = {line + 1: c + line - a + 1 for tag, a, b, c, d, *_ in rows
                 if tag == 'equal' for line in range(a, b)}
        self.assertNotIn(3, pairs)
        self.assertEqual(pairs[5], 5)
        self.assertFalse(any(tag == 'delete' and a <= 2 < b for tag, a, b, *_ in rows))

    def test_alignment_does_not_retain_a_method_on_a_replaced_receiver(self):
        old = ['fn retained() {', '    let packages = db_paths', '        .par_iter()',
               '        .map(old_parse)', '        .collect();', '}']
        new = ['fn retained() {', '    let packages = config.repos', '        .par_iter()',
               '        .map(new_parse)', '        .collect();', '}']
        rows = list(coverage.source_opcodes(old, new, [(1, 6, 1, 6)],
                                            {line: 1 for line in range(1, 7)}))
        pairs = {line + 1: c + line - a + 1 for tag, a, b, c, d, *_ in rows
                 if tag == 'equal' for line in range(a, b)}
        self.assertNotIn(3, pairs)
        self.assertFalse(any(tag == 'delete' for tag, *_ in rows))

    def test_alignment_replaces_a_changed_tail_receiver_and_record_initializer(self):
        cases = [
            (['fn f() {', '    db_paths', '        .par_iter()', '        .collect()', '}'],
             ['fn f() {', '    config.repos', '        .par_iter()', '        .collect()', '}'], 3),
            (['fn f() {', '    Ok(Self {', '        files,', '        digest: encode(hash),', '    })', '}'],
             ['fn f() {', '    Ok(Self {', '        files,', '        digest: encode(hash),',
              '        parsed: OnceLock::new(),', '    })', '}'], 5),
        ]
        for old, new, endpoint in cases:
            with self.subTest(endpoint=endpoint):
                rows = list(coverage.source_opcodes(old, new, [(1, len(old), 1, len(new))],
                                                    {line: 1 for line in range(1, len(old) + 1)}))
                pairs = {line + 1: c + line - a + 1 for tag, a, b, c, d, *_ in rows
                         if tag == 'equal' for line in range(a, b)}
                self.assertNotIn(endpoint, pairs)

    def test_alignment_replaces_complete_await_receivers_and_map_statements(self):
        cases = [
            (['fn f() {', '    let client = Client {', '        path: directory.path(),', '    };', '}'],
             ['fn f() {', '    let client = Client {', '        path: directory.path().join("aur"),', '    };', '}'], 2),
            (['fn f() {', '    let result = names.map(|name| {', '        cache',
              '            .get(name)', '            .filter(|item| {', '                !old_filter(item)',
              '            })', '            .map(old_convert)', '    }).collect();', '}'],
             ['fn f() {', '    let result = names.map(|name| {', '        packages',
              '            .get(name.as_str())', '            .filter(|item| {', '                !new_filter(item)',
              '            })', '            .map(new_convert)', '    }).collect();', '}'], 5),
            (['fn f() {', '    let error = client', '        .plan(directory.path())',
              '        .await;', '}'],
             ['fn f() {', '    let error = client', '        .plan(&reviewed)',
              '        .await;', '}'], 2),
            (['async fn f() {', '    match spawn_blocking({', '        move || old()',
              '    })', '    .await', '    {', '        Ok(value) => value,', '    }', '}'],
             ['async fn f() {', '    finish(spawn_blocking(move || {', '        new()',
              '    }))', '    .await', '}'], 5),
            (['fn f() {', '    let results = paths', '        .map(|(path, name)| {',
              '            old_parse(path, name)', '        })', '        .collect();', '}'],
             ['fn f() {', '    let results = repos', '        .map(|repo| {',
              '            new_parse(repo)', '        })', '        .collect();', '}'], 5),
        ]
        for old, new, endpoint in cases:
            with self.subTest(endpoint=endpoint, old=old):
                rows = list(coverage.source_opcodes(old, new, [(1, len(old), 1, len(new))],
                                                    {line: 1 for line in range(1, len(old) + 1)}))
                pairs = {line + 1: c + line - a + 1 for tag, a, b, c, d, *_ in rows
                         if tag == 'equal' for line in range(a, b)}
                self.assertNotIn(endpoint, pairs)
                self.assertFalse(any(tag == 'delete' and a <= endpoint - 1 < b
                                     for tag, a, b, *_ in rows))

    def test_replaced_function_and_struct_endpoints_earn_no_subtraction_credit(self):
        old = b'fn obsolete() {\n    old();\n}\nfn retained() {\n    same();\n}\n'
        new = b'struct Manifest {\n    generation: String,\n}\nfn retained() {\n    same();\n}\n'
        def owners(base, head):
            for document, source, spans in ((base, old, [('obsolete', 1, 3), ('retained', 4, 6)]),
                                            (head, new, [('retained', 4, 6)])):
                lines = source.decode().splitlines()
                document['data'][0]['functions'] = [dict(name=name, filenames=['/src/example.rs'],
                    regions=[[line, 1, line, len(lines[line - 1]) + 1, 1, 0, 0, 0]
                             for line in range(first, last + 1)]) for name, first, last in spans]
        receipt = self.compare(before=[(line, 1) for line in range(1, 7)],
            after=[(line, 1) for line in range(4, 7)], mutate=owners,
            sources=({'example.rs': old}, {'example.rs': new}))
        self.assertEqual([receipt[key] for key in ('deleted_summary_found', 'deleted_summary_hit',
                                                 'deleted_mapped', 'deleted_mapped_hit')], [0, 0, 0, 0])
        self.assertEqual(receipt['source_replacements'][0]['base_line'], 3)

    def test_replaced_await_owner_without_an_execution_seed_is_refused(self):
        old = b'async fn obsolete() {\n    match spawn_blocking({\n        move || old()\n    })\n    .await\n    {\n        Ok(value) => value,\n    }\n}\n'
        new = b'async fn replacement() {\n    finish(spawn_blocking(move || {\n        new()\n    }))\n    .await\n}\n'
        def owners(base, head):
            for document, source, name in ((base, old, 'obsolete'), (head, new, 'replacement')):
                lines = source.decode().splitlines()
                document['data'][0]['functions'] = [dict(name=name, filenames=['/src/example.rs'],
                    regions=[[line, 1, line, len(text) + 1, 1, 0, 0, 0]
                             for line, text in enumerate(lines, 1)])]
        with self.assertRaisesRegex(ValueError, r'Unproved retained execution.*example\.rs:\d+ -> \d+; base_count=1 head_count=1'):
            self.compare(before=[(line, 1) for line in range(1, 10)],
                after=[(line, 1) for line in range(1, 7)], mutate=owners,
                sources=({'example.rs': old}, {'example.rs': new}))

    def test_function_completion_keeps_its_compiler_partition_with_multiple_copies(self):
        old = b'fn checked() {\n    old();\n}\nfn retained() {\n    same();\n}\n'
        new = b'fn checked() {\n    new();\n    more();\n}\nfn inserted() {\n    other();\n}\nfn retained() {\n    same();\n}\n'
        lose_copy = [False]
        def owners(base, head):
            for document, source, spans in ((base, old, [('checked', 1, 3), ('retained', 4, 6)]),
                                            (head, new, [('checked', 1, 4), ('retained', 8, 10)])):
                lines = source.decode().splitlines()
                document['data'][0]['functions'] = [dict(name=f'{name}_{instance}',
                    filenames=['/src/example.rs'], regions=[[
                        first, lines[first - 1].index('{') + 1, last, 2,
                        int(lose_copy[0] or instance) if document is base else instance, 0, 0, 0]])
                    for name, first, last in spans for instance in range(2)]
        receipt = self.compare(before=[(3, 1), (5, 1), (6, 1)],
            after=[(4, 1), (9, 1), (10, 1)], mutate=owners,
            sources=({'example.rs': old}, {'example.rs': new}))
        self.assertIn([3, 4], [pair for witness in receipt['retained_function_completions']
                              for pair in witness['pairs']])
        lose_copy[0] = True
        with self.assertRaisesRegex(ValueError, r'Function completion lost compiled-copy coverage.*example\.rs:3 -> 4; base_states=\[\[1\], \[1\]\] head_states=\[\[0\], \[1\]\]'):
            self.compare(before=[(3, 2), (5, 2), (6, 2)],
                after=[(4, 1), (9, 1), (10, 1)], mutate=owners,
                sources=({'example.rs': old}, {'example.rs': new}))

    def test_replacement_cannot_hide_an_unchanged_body_in_another_source_file(self):
        old = b'fn obsolete() {\n    old();\n}\nfn retained() {\n    same();\n}\n'
        new = b'struct Manifest {\n    generation: String,\n}\nfn retained() {\n    same();\n}\n'
        def owners(base, head):
            for document, source, spans in ((base, old, [('obsolete', 1, 3), ('retained', 4, 6)]),
                                            (head, new, [('retained', 4, 6)])):
                lines = source.decode().splitlines()
                document['data'][0]['functions'] = [dict(name=name, filenames=['/src/example.rs'],
                    regions=[[line, 1, line, len(lines[line - 1]) + 1, 1, 0, 0, 0]
                             for line in range(first, last + 1)]) for name, first, last in spans]
        for body in (b'fn renamed() {\n    old();\n}\n',
                     b'fn renamed() {\n    if gate() {\n        old();\n    }\n}\n'):
            with self.subTest(body=body), self.assertRaises(ValueError):
                self.compare(before=[(line, 1) for line in range(1, 7)],
                    after=[(line, 1) for line in range(4, 7)], mutate=owners,
                    sources=({'example.rs': old}, {'example.rs': new, 'elsewhere.rs': body}))

    def test_repeated_signature_verification_keeps_every_hot_compiled_copy(self):
        old = b'fn obsolete(archive: &Archive, keys: &Keys) -> Result<()> {\n    let verified = verify_archive_signature(archive, keys)?;\n    old(verified);\n    Ok(())\n}\nfn retained(archive: &Archive, keys: &Keys) -> Result<()> {\n    let verified = verify_archive_signature(archive, keys)?;\n    same(verified);\n    Ok(())\n}\n'
        new = old.replace(b'fn obsolete(', b'fn replacement(').replace(b'old(verified)', b'new(verified)')
        def owners(base, head):
            for document, source, first in ((base, old, 'obsolete'), (head, new, 'replacement')):
                lines = source.decode().splitlines()
                document['data'][0]['functions'] = [dict(
                    name=f'{name}_{instance}', filenames=['/src/example.rs'],
                    regions=[[line, 1, line, len(lines[line - 1]) + 1,
                              int(not (document is head and name == first and instance == 0)), 0, 0, 0]
                             for line in range(start, end + 1)])
                    for name, start, end in ((first, 1, 5), ('retained', 6, 10))
                    for instance in range(2)]
        with self.assertRaises(ValueError):
            self.compare(before=[(line, 2) for line in range(1, 11)],
                after=[(line, 1 if line < 6 else 2) for line in range(1, 11)],
                mutate=owners, sources=({'example.rs': old}, {'example.rs': new}))

    def test_changed_sibling_does_not_erase_verification_copy_obligation(self):
        bodies = (
            '    let payload = Payload {\n        verified: gate()\n            && verify_archive_signature(archive, keys),\n        other: old(),\n    };\n',
            '    let payload = dispatch(\n        gate()\n            && verify_archive_signature(archive, keys),\n        old(),\n    );\n',
        )
        for body in bodies:
            with self.subTest(body=body.splitlines()[0]):
                old = ('fn obsolete(archive: &Archive, keys: &Keys) -> Payload {\n' + body + '    old_finish(payload)\n}\n').encode()
                new = old.replace(b'fn obsolete(', b'fn replacement(').replace(b'old()', b'new()').replace(b'old_finish(', b'new_finish(')
                def owners(base, head):
                    for document, source in ((base, old), (head, new)):
                        lines = source.decode().splitlines()
                        document['data'][0]['functions'] = [dict(
                            name=f'{"obsolete" if document is base else "replacement"}_{copy}', filenames=['/src/example.rs'],
                            regions=[[line, 1, line, len(lines[line - 1]) + 1,
                                      int(not(document is head and copy == 0 and line == 4)), 0, 0, 0]
                                     for line in range(1, 9)]) for copy in range(2)]
                with self.assertRaises(ValueError):
                    self.compare(
                        before=[(line, 2) for line in range(1, 9)],
                        after=[(line, 1 if line == 4 else 2) for line in range(1, 9)],
                        mutate=owners, sources=({'example.rs': old}, {'example.rs': new}))

    def test_construct_ancestry_is_depth_bounded_and_charged_before_traversal(self):
        source = coverage._boolean_source(['[' * 32 + 'value' + ']' * 32])
        self.assertIsNotNone(source)
        self.assertEqual(len(coverage._construct_ancestors(source, source.words.index('value'), [32])), 32)
        self.assertIsNone(coverage._boolean_source(['[' * 33 + 'value' + ']' * 33]))
        class Unreadable:
            def __getitem__(self, index):
                raise AssertionError('ancestry read before budget admission')
        malformed = coverage._BooleanSource('', ['value'], [0], [5], Unreadable(), {}, [0], ())
        with self.assertRaisesRegex(ValueError, 'work bound exceeded'):
            coverage._construct_ancestors(malformed, 0, [0])
        cyclic = coverage._BooleanSource('', ['value'], [0], [5], [0], {}, [0], ())
        with self.assertRaisesRegex(ValueError, 'ancestr'):
            coverage._construct_ancestors(cyclic, 0, [32])

    def test_binding_contexts_share_one_ordered_lexical_index(self):
        old = ['use std::fmt::Debug;']
        for ordinal in range(20):
            old.extend([f'mod scope{ordinal} {{', '    use std::cmp::Ord;',
                f'    fn retained{ordinal}() {{', '        old();', '        verified();', '    }', '}'])
        new = [line.replace('old();', 'new();') for line in old]
        work = [75_000]
        inventories = [coverage._construct_inventory(source, work) for source in (old, new)]
        owners = []
        for source in (old, new):
            members = []
            for ordinal in range(20):
                start = 4 + 7 * ordinal
                members.append(dict(name=f'retained{ordinal}', filenames=['/src/example.rs'],
                    regions=[[line, 1, line, len(source[line - 1]) + 1, 1, 0, 0, 0]
                             for line in range(start, start + 4)]))
            owners.append(members)
        groups = [coverage._compiled_function_groups('example.rs', members,
            {'/src/example.rs': 'example.rs'}, source, work) for members, source in zip(owners, (old, new))]
        proposals = coverage._construct_replacements(old, new, work, compatible=lambda *args: True,
            inventories=inventories, deferred=True)[0]
        result = coverage.retained_replacement_obligations('example.rs', old, new,
            {line: 1 for line in range(1, len(old) + 1)}, {line: 1 for line in range(1, len(new) + 1)},
            inventories, groups, proposals, work)
        self.assertEqual(len(result[1]), 20)
        self.assertGreater(work[0], 0)

    def test_supplied_construct_groups_do_not_charge_unread_global_owner_arrays(self):
        class UnreadOwners:
            def __len__(self):
                raise AssertionError('precomputed groups must bypass global owner arrays')
        old = ['fn retained() {', '    old();', '}']
        new = ['fn retained() {', '    new();', '}']
        work = [1000]
        inventories = [coverage._construct_inventory(source, work) for source in (old, new)]
        grouped = [((), {}, {}), ((), {}, {})]
        pairs, receipts = coverage.retained_construct_anchors('example.rs', old, new,
            {2: 1}, {2: 1}, UnreadOwners(), UnreadOwners(), {}, {}, work, inventories, grouped)
        self.assertEqual((pairs, receipts), ({}, []))

    def single_bound_phase_fixture(self, *, repeated=False, mutate=None, compare=None):
        sources = [
            ['fn retained() {', '    dispatch(|handle| {', '        verify(handle);',
             *(['        verify(handle);'] if repeated else []), '        old_step();', '    });', '}'],
            ['fn retained() {', '    dispatch(|handle| {', '        verify(handle);',
             '        new_step();', '    });', '}']]
        documents = []; inventories = []; grouped = []; descriptors = []
        work = [2_000_000]
        for source in sources:
            opening = source[1].index('{') + 1; closing = len(source) - 1
            members = []
            for index, state in enumerate((1, 0)):
                parent = f'_RNvCs{index + 1}_7example8retained'
                members.extend([
                    dict(name=parent, count=state, filenames=['/src/example.rs'], regions=[
                        [1, 1, 1, source[0].index('{') + 1, state, 0, 0, 0],
                        [2, 5, 2, 13, state, 0, 0, 0],
                        [len(source), 1, len(source), 2, state, 0, 0, 0]]),
                    dict(name='_RNC' + parent[2:] + '0B3_', count=state,
                         filenames=['/src/example.rs'], regions=[
                             [2, opening, 2, opening + 1, state, 0, 0, 0],
                             *[[line, 9, line, len(source[line - 1]) + 1, state, 0, 0, 0]
                               for line in range(3, closing)],
                             [closing, 5, closing, 6, state, 0, 0, 0]])])
            documents.append(members)
            inventory = coverage._construct_inventory(source, work); inventories.append(inventory)
            compiled = coverage._compiled_function_groups('example.rs', members,
                {'/src/example.rs': 'example.rs'}, source, work); grouped.append(compiled)
            code = inventory[0]; function = next(row for row in inventory[1] if row['kind'] == 'fn')
            statements = {}
            for row in inventory[1]:
                if row['kind'] == 'statement' and function['opening'] < row['first'] <= row['end'] < function['end']:
                    statements.setdefault(row['digest'], []).append(row)
            descriptors.append({'fn retained()': dict(group=compiled[1]['fn retained()'],
                row=function, declaration='retained', signature=function['header'],
                attributes=(), context=((), ()), statements=statements)})
        code = inventories[0][0]
        retained = next(row['digest'] for row in inventories[0][1]
            if row['kind'] == 'statement' and code.position(code.starts[row['first']])[0] == 3)
        replacements = {0: dict(base_line=len(sources[0])-1, head_line=len(sources[1])-1,
            base_range=[2, len(sources[0])-1], head_range=[2, len(sources[1])-1],
            retained_statements={retained})}
        counts = [{line: 1 for line in range(1, len(source)+1)} for source in sources]
        if mutate:
            mutate(replacements, counts)
        compare = compare or coverage.one_bound_phase_obligations
        return compare('example.rs', sources, counts, descriptors,
            inventories, grouped, replacements, work)

    def test_single_bound_phase_retains_complete_hot_and_cold_copies(self):
        pairs, receipts, proved = self.single_bound_phase_fixture()
        self.assertEqual(pairs, {2: 2, 3: 3})
        self.assertEqual(proved, {(1, 6)})
        self.assertEqual(len(receipts), 1)
        self.assertTrue(any(not any(row) for row in receipts[0]['base_instance_states']))
        self.assertTrue(any(any(row) for row in receipts[0]['base_instance_states']))

    def test_single_bound_phase_refuses_cross_scope_and_overlapping_obligations(self):
        def outside_head(replacements, counts):
            record = copy.deepcopy(replacements[0]); record['head_line'] += 10
            record['head_range'] = [line + 10 for line in record['head_range']]
            replacements[1] = record
        def overlapping_old(replacements, counts):
            record = copy.deepcopy(replacements[0]); record['base_line'] = 8
            record['base_range'] = [5, 8]; replacements[1] = record
        for mutate in (outside_head, overlapping_old):
            with self.subTest(mutate=mutate.__name__):
                self.assertEqual(self.single_bound_phase_fixture(mutate=mutate), ({}, [], set()))

    def test_single_bound_phase_refuses_missing_statement_or_construction_da(self):
        for line in (2, 3):
            with self.subTest(line=line):
                def missing(replacements, counts):
                    counts[1].pop(line)
                self.assertEqual(self.single_bound_phase_fixture(mutate=missing), ({}, [], set()))

    def test_single_bound_phase_cannot_credit_repeated_old_calls_to_one_head_call(self):
        self.assertEqual(self.single_bound_phase_fixture(repeated=True), ({}, [], set()))

    def test_callback_entry_reuses_immutable_source_and_owner_indexes(self):
        class CountedRows(list):
            document_scans = 0

            def __iter__(self):
                self.document_scans += 1
                return super().__iter__()

        def compare(name, sources, counts, descriptors, inventories, grouped, replacements, work):
            code, rows, *rest = inventories[0]
            counted = CountedRows(rows)
            inventory = (code, counted, *rest)
            owners, _, names = grouped[0]
            args = (sources[0], descriptors[0]['fn retained()']['group'], owners, names, 2, 2, inventory, work)
            cache = {}
            first = coverage.zero_arg_callback_fragment(*args, single_binding=True, phase_cache=cache)
            self.assertIsNotNone(first)
            source_scans = counted.document_scans
            charged_before = work[0]
            second = coverage.zero_arg_callback_fragment(*args, single_binding=True, phase_cache=cache)
            self.assertEqual(first, second)
            self.assertEqual(counted.document_scans, source_scans)
            self.assertLess(work[0], charged_before)

        self.single_bound_phase_fixture(compare=compare)

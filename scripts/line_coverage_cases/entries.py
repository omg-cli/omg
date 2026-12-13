"""Line coverage checks for entries."""

import copy
import re
from unittest.mock import patch

from .support import SourceComparison, coverage


class SourceAwareCoverageTests(SourceComparison):
    def caller_entry_compare(self, mutation=None, body=False):
        def fixture(operation):
            return (f'#[cfg(unix)]\n#[test]\nfn checked() {{\n'
                    f'    let path = vec![1];\n    caller(&path, || {{\n'
                    f'        {operation}();\n    }});\n}}\n')
        old = (fixture('before') + fixture('unchanged').replace('checked', 'sibling')).splitlines()
        new = (fixture('after') + fixture('unchanged').replace('checked', 'sibling')).splitlines()
        def owners(source):
            result = []
            for name, start in [('checked', 3), ('sibling', 11)]:
                line = start + 2
                call = source[line - 1]
                brace = call.index('{') + 1
                for copy in range(2):
                    parent = f'_RNvCs{copy + 1}_7example{len(name)}{name}'
                    result.extend([
                        dict(name=parent, count=2, filenames=['/src/example.rs'], regions=[
                            [start, 1, start, source[start-1].index('{')+1, 2, 0, 0, 0],
                            [line, 5, line, 11, 1, 0, 0, 0],
                            [line, 12, line, 17, 1, 0, 0, 0],
                            [start+5, 1, start+5, 2, 1, 0, 0, 0]]),
                        dict(name='_RNC'+parent[2:]+'0B3_', count=1,
                             filenames=['/src/example.rs'], regions=[
                                 [line, brace, line, brace+1, 1, 0, 0, 0],
                                 [line+1, 9, line+1, len(source[line])+1, 1, 0, 0, 0],
                                 [line+2, 5, line+2, 6, 1, 0, 0, 0]])])
            return result
        base, head = owners(old), owners(new)
        if mutation:
            mutation(old, new, base, head)
        span = (5, 6) if body else (5, 5)
        prefix = 'fn checked()'
        return coverage.positive_source_fragments(
            'example.rs', old, new, {n: 1 for n in range(1, 17)},
            {n: 1 for n in range(1, 17)}, base, head,
            {'/src/example.rs': 'example.rs'}, {'/src/example.rs': 'example.rs'},
            [(span[0]-1, span[1], span[0]-1, span[1], list(range(span[0], span[1]+1)))],
            callback_functions=(prefix,))

    def test_closed_test_caller_entry_retains_every_parent_and_child_copy(self):
        pairs, receipts = self.caller_entry_compare()
        self.assertEqual(pairs, {5: 5})
        self.assertTrue(any(witness['kind'] == 'zero-arg-callback-call-entry'
                            for receipt in receipts for witness in receipt.get('callback_owners', [])))

    def test_caller_entry_refuses_missing_cold_foreign_or_ambiguous_authority(self):
        def mutate(old, new, base, head, mode):
            if mode == 'cold-child':
                head[1]['count'] = head[1]['regions'][0][4] = 0
            elif mode == 'cold-callee':
                head[0]['regions'][1][4] = 0
            elif mode == 'cold-argument':
                head[0]['regions'][2][4] = 0
            elif mode == 'disagreed-parent-entry':
                head[0]['count'] += 1
            elif mode == 'disagreed-child-entry':
                head[1]['count'] += 1
            elif mode == 'missing-copy':
                del head[2:4]
            elif mode == 'missing-child':
                del head[1]
            elif mode == 'duplicate-symbol':
                head.append(copy.deepcopy(head[1]))
            elif mode == 'foreign-overlap':
                head.append(dict(name='foreign', count=1, filenames=['/src/example.rs'],
                                 regions=[copy.deepcopy(head[1]['regions'][0])]))
            elif mode == 'wrong-parent':
                head[1]['name'] = head[1]['name'].replace('7checked', '7another')
            elif mode == 'foreign-child-file':
                head[1]['filenames'] = ['/src/foreign.rs']
            elif mode == 'wrong-child-end':
                head[1]['regions'][-1][3] += 1
            elif mode == 'broad-parent-row':
                head[0]['regions'][1][2] += 1
            elif mode == 'extra-child-entry-region':
                head[1]['regions'].append([5, 18, 5, 19, 1, 0, 0, 0])
            elif mode in ('stable-wrong-slot', 'stable-wrong-tail', 'stable-child-tail'):
                for members in (base, head):
                    for parent, child in zip(members[::2], members[1::2]):
                        if mode == 'stable-wrong-slot':
                            parent['regions'][1][1] += 1
                        elif mode == 'stable-wrong-tail':
                            parent['regions'][1][5] = 1
                        else:
                            child['regions'][0][7] = 1
            elif mode == 'nested-placement':
                for source in (old, new):
                    source[3] = '    if ready {'
                    source[6] += ' }'
            elif mode == 'duplicate-caller-in-parent':
                for source, members in ((old, base), (new, head)):
                    source[7:7] = ['    caller(&path, || {', '    });']
                    for owner in members:
                        for row in owner['regions']:
                            for column in (0, 2):
                                if row[column] >= 8:
                                    row[column] += 2
            elif mode == 'different-cfg':
                new[0] = '#[cfg(windows)]'
            elif mode == 'not-test':
                new[1] = '#[inline]'
            elif mode == 'changed-callee':
                new[4] = new[4].replace('caller', 'otherf')
            elif mode == 'changed-argument':
                new[4] = new[4].replace('&path', '&else')
            elif mode == 'macro-caller':
                for source in (old, new):
                    source[4] = source[4].replace('caller(', 'caller!(')
            elif mode == 'body-as-caller':
                for source in (old, new):
                    source[4] += ' inline();'
        for mode in ('cold-child', 'cold-callee', 'cold-argument', 'disagreed-parent-entry',
                     'disagreed-child-entry', 'missing-copy', 'missing-child', 'duplicate-symbol',
                     'foreign-overlap', 'wrong-parent', 'foreign-child-file', 'wrong-child-end',
                     'broad-parent-row', 'extra-child-entry-region', 'different-cfg', 'not-test',
                     'changed-callee', 'changed-argument', 'macro-caller', 'body-as-caller',
                     'stable-wrong-slot', 'stable-wrong-tail', 'stable-child-tail',
                     'nested-placement', 'duplicate-caller-in-parent'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.caller_entry_compare(lambda old, new, base, head: mutate(old, new, base, head, mode))

    def test_caller_entry_never_credits_changed_callback_body(self):
        with self.assertRaises(ValueError):
            self.caller_entry_compare(body=True)

    def test_caller_entry_preserves_default_callback_proof_and_shared_work_bound(self):
        original = coverage.zero_arg_callback_fragment
        captured = []
        def record(*args, **kwargs):
            result = original(*args, **kwargs)
            if kwargs.get('caller_entry'):
                captured.append(args)
            else:
                self.assertIsNone(result)
            return result
        with patch.object(coverage, 'zero_arg_callback_fragment', side_effect=record):
            self.caller_entry_compare()
        self.assertTrue(captured)
        args = list(captured[0])
        args[-1] = [0]
        with self.assertRaisesRegex(ValueError, 'work bound exceeded'):
            original(*args, caller_entry=True)
        args = list(captured[0])
        args[5] = 6
        self.assertIsNone(original(*args, caller_entry=True))

    def literal_pair_loop_compare(self, mutation=None, body=False, fragment=None):
        captured = {}
        def nest(old, new, base, head):
            for source, members, suffix in ((old, base, 'before'), (new, head, 'after')):
                operation = source[5].strip()
                source[5:6] = [
                    '        for (manager, expected_error) in [',
                    '            ("npm", "' + ('NPM install' if suffix == 'before' else 'NPM materialization') + '"),',
                    '            ("cargo", "' + suffix + '"),',
                    '        ] {',
                    '            ' + operation,
                    '        }',
                ]
                for owner in members:
                    for row in owner['regions']:
                        for column in (0, 2):
                            if row[column] >= 7:
                                row[column] += 5
                for outer in (members[1], members[3]):
                    outer['regions'] = [row for row in outer['regions'] if row[0] != 6]
                    line = source[5]
                    slots = [(line.index('manager')+1, len('manager')),
                             (line.index('expected_error')+1, len('expected_error'))]
                    outer['regions'].extend([[6, column, 6, column+width, 2, 0, 0, 0]
                                             for column, width in slots])
                    outer['regions'].extend([
                        [6, line.index('[')+1, 9, source[8].index(']')+2, 1, 0, 0, 0],
                        [7, source[6].index('(')+1, 7, source[6].rindex(')')+2, 1, 0, 0, 0],
                        [10, 13, 10, len(source[9])+1, 2, 0, 0, 0],
                        [11, 9, 11, 10, 1, 0, 0, 0],
                    ])
            if mutation:
                mutation(old, new, base, head)
            captured.update(old=old, new=new, base=base, head=head)
        self.caller_entry_compare(mutation=nest)
        first, last = fragment or ((6, 10) if body else (6, 6))
        return coverage.positive_source_fragments(
            'example.rs', captured['old'], captured['new'], {n: 1 for n in range(1, 23)},
            {n: 1 for n in range(1, 23)}, captured['base'], captured['head'],
            {'/src/example.rs': 'example.rs'}, {'/src/example.rs': 'example.rs'},
            [(first-1, last, first-1, last, list(range(first, last+1)))],
            callback_functions=('fn checked()',))

    def test_literal_pair_loop_retains_binding_and_array_roles_with_inert_error_updates(self):
        pairs, receipts = self.literal_pair_loop_compare()
        self.assertEqual(pairs, {6: 6})
        self.assertTrue(any(proof['kind'] == 'literal-pair-loop-header'
            for receipt in receipts for proof in receipt.get('callback_owners', [])))

    def test_literal_pair_loop_binds_retained_tuple_and_array_close_lines(self):
        def unchanged_first_pair(old, new, base, head):
            new[6] = old[6]
            for outer in (head[1], head[3]):
                outer['regions'][5][3] = old[6].rindex(')')+2
        for fragment in ((7, 7), (9, 9)):
            with self.subTest(fragment=fragment):
                pairs, _ = self.literal_pair_loop_compare(unchanged_first_pair, fragment=fragment)
                self.assertEqual(pairs, {fragment[0]: fragment[1]})

    def test_literal_pair_loop_refuses_missing_foreign_cold_or_rebound_roles(self):
        def mutate(old, new, base, head, mode):
            if mode == 'missing-copy':
                del head[2:4]
            elif mode == 'missing-child':
                del head[1]
            elif mode == 'duplicate-owner':
                head.append(copy.deepcopy(head[1]))
            elif mode == 'foreign-overlap':
                head.append(dict(name='foreign', count=1, filenames=['/src/example.rs'],
                    regions=[[6, 14, 6, 21, 1, 0, 0, 0]]))
            elif mode == 'wrong-child-file':
                head[1]['filenames'] = ['/src/foreign.rs']
            elif mode == 'wrong-child-symbol':
                head[1]['name'] = head[1]['name'].replace('7checked', '7another')
            elif mode in ('cold-binding', 'cold-array', 'disagreed-binding', 'disagreed-array'):
                row = head[1]['regions'][2 if mode.endswith('binding') else 4]
                row[4] = 0 if mode.startswith('cold') else row[4]+1
            elif mode == 'missing-tuple-role':
                del head[1]['regions'][5]
            elif mode == 'cold-tuple-role':
                head[1]['regions'][5][4] = 0
            elif mode == 'stable-wrong-tuple-span':
                for members in (base, head):
                    for outer in (members[1], members[3]):
                        outer['regions'][5][3] -= 1
            elif mode == 'cold-complete-header-copy':
                for row in head[1]['regions'][2:6]:
                    row[4] = 0
            elif mode == 'cold-outer':
                head[1]['count'] = head[1]['regions'][0][4] = 0
            elif mode == 'cold-root':
                head[0]['count'] = head[0]['regions'][0][4] = 0
            elif mode in ('stable-wrong-slot', 'stable-extra-role', 'stable-wrong-tail'):
                for members in (base, head):
                    for outer in (members[1], members[3]):
                        if mode == 'stable-wrong-slot':
                            outer['regions'][2][1] += 1
                        elif mode == 'stable-wrong-tail':
                            outer['regions'][2][7] = 1
                        else:
                            outer['regions'].append([7, 1, 7, 2, 1, 0, 0, 0])
            elif mode == 'array-spans-body':
                head[1]['regions'][4][2] = 10
            elif mode == 'changed-first-value':
                new[6] = new[6].replace('npm', 'bun')
            elif mode == 'changed-binding':
                new[5] = new[5].replace('manager', 'carrier')
            elif mode == 'changed-caller':
                new[4] = new[4].replace('caller', 'otherf')
            elif mode == 'conditional-placement':
                for source in (old, new):
                    source[5] = '        if ready { ' + source[5]
                    source[10] += ' }'
            elif mode == 'nonliteral-second':
                for source in (old, new):
                    source[7] = '            ("cargo", compute()),'
            elif mode == 'escaped-second':
                for source in (old, new):
                    source[7] = '            ("cargo", "escaped\\ntext"),'
            elif mode == 'rebound-complete-loop':
                for source in (old, new):
                    source[5] = source[5].replace('(manager, expected_error)', '(manager, manager)')
        for mode in ('missing-copy', 'missing-child', 'duplicate-owner', 'foreign-overlap',
                'wrong-child-file', 'wrong-child-symbol', 'cold-binding', 'cold-array',
                'disagreed-binding', 'disagreed-array', 'missing-tuple-role', 'cold-tuple-role',
                'stable-wrong-tuple-span', 'cold-complete-header-copy', 'cold-outer', 'cold-root',
                'stable-wrong-slot', 'stable-extra-role', 'stable-wrong-tail', 'array-spans-body',
                'changed-first-value', 'changed-binding', 'changed-caller', 'conditional-placement',
                'nonliteral-second', 'escaped-second', 'rebound-complete-loop'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.literal_pair_loop_compare(lambda old, new, base, head: mutate(old, new, base, head, mode))

    def test_literal_pair_loop_normalization_is_explicit_and_work_is_bounded(self):
        original = coverage.literal_pair_loop_fragment
        captured = []
        def record(*args, **kwargs):
            result = original(*args, **kwargs)
            if result is not None:
                captured.append((args, kwargs))
            return result
        with patch.object(coverage, 'literal_pair_loop_fragment', side_effect=record):
            self.literal_pair_loop_compare()
        self.assertTrue(captured)
        args, kwargs = captured[0]
        exhausted = list(args); exhausted[-1] = [0]
        with self.assertRaisesRegex(ValueError, 'work bound exceeded'):
            original(*exhausted, **kwargs)
        def exact(*args, **kwargs):
            return original(*args, **(kwargs | {'normalize_second': False}))
        with patch.object(coverage, 'literal_pair_loop_fragment', side_effect=exact):
            with self.assertRaises(ValueError):
                self.literal_pair_loop_compare()

    def test_literal_pair_loop_never_credits_changed_body(self):
        with self.assertRaises(ValueError):
            self.literal_pair_loop_compare(body=True)

    def literal_loop_async_compare(self, mutation=None, body=False):
        captured = {}
        def nest(old, new, base, head):
            for source, members in ((old, base), (new, head)):
                operation = source[9].strip()
                source[9:10] = ['            runtime.block_on(async {',
                               '                ' + operation, '            });']
                for owner in members:
                    for row in owner['regions']:
                        for column in (0, 2):
                            if row[column] >= 11:
                                row[column] += 2
                line = source[9]; brace = line.index('{')+1
                for root, outer in ((members[0], members[1]), (members[2], members[3])):
                    outer['regions'] = [row for row in outer['regions'] if row[0] != 10]
                    for name in ('runtime', 'block_on'):
                        first = line.index(name)+1
                        outer['regions'].append([10, first, 10, first+len(name), 2, 0, 0, 0])
                    members.append(dict(name='_RNCNC'+root['name'][2:]+'00B5_', count=2,
                        filenames=['/src/example.rs'], regions=[
                            [10, brace, 10, brace+1, 2, 0, 0, 0],
                            [11, 17, 11, len(source[10])+1, 2, 0, 0, 0],
                            [12, 13, 12, 14, 2, 0, 0, 0]]))
            if mutation:
                mutation(old, new, base, head)
            captured.update(old=old, new=new, base=base, head=head)
        self.literal_pair_loop_compare(nest)
        first, last = (10, 11) if body else (10, 10)
        return coverage.positive_source_fragments('example.rs', captured['old'], captured['new'],
            {n: 1 for n in range(1, 25)}, {n: 1 for n in range(1, 25)},
            captured['base'], captured['head'], {'/src/example.rs': 'example.rs'},
            {'/src/example.rs': 'example.rs'},
            [(first-1, last, first-1, last, list(range(first, last+1)))],
            callback_functions=('fn checked()',))

    def test_literal_loop_async_entry_retains_full_loop_and_call_authority(self):
        pairs, receipts = self.literal_loop_async_compare()
        self.assertEqual(pairs, {10: 10})
        self.assertTrue(any(proof['kind'] == 'literal-pair-loop-async-call-entry'
            for receipt in receipts for proof in receipt.get('callback_owners', [])))

    def test_literal_loop_async_entry_refuses_rebound_missing_cold_and_deeper_paths(self):
        def mutate(old, new, base, head, mode):
            if mode == 'missing-async':
                del head[8]
            elif mode == 'duplicate-async':
                head.append(copy.deepcopy(head[8]))
            elif mode == 'foreign-overlap':
                head.append(dict(name='foreign', count=1, filenames=['/src/example.rs'],
                    regions=[copy.deepcopy(head[8]['regions'][0])]))
            elif mode == 'wrong-depth':
                head[8]['name'] = head[8]['name'].replace('_RNCNC', '_RNC')
            elif mode == 'foreign-file':
                head[8]['filenames'] = ['/src/foreign.rs']
            elif mode == 'cold-async':
                head[8]['count'] = head[8]['regions'][0][4] = 0
            elif mode == 'disagreed-entry':
                head[8]['count'] += 1
            elif mode == 'different-loop-count':
                head[8]['count'] = head[8]['regions'][0][4] = 1
                head[1]['regions'][-2][4] = head[1]['regions'][-1][4] = 1
            elif mode == 'cold-receiver':
                head[1]['regions'][-2][4] = 0
            elif mode == 'cold-method':
                head[1]['regions'][-1][4] = 0
            elif mode == 'cold-loop':
                for row in head[1]['regions'][2:6]:
                    row[4] = 0
            elif mode == 'changed-first-literal':
                new[6] = new[6].replace('npm', 'bun')
            elif mode == 'changed-method':
                new[9] = new[9].replace('block_on', 'other_fn')
            elif mode == 'changed-receiver':
                new[9] = new[9].replace('runtime', 'another')
            elif mode == 'conditional-call':
                for source in (old, new):
                    source[9] = '            if ready { ' + source[9]
                    source[11] += ' }'
            elif mode == 'deeper-loop':
                for source in (old, new):
                    source[9] = '            for inner in [1] { ' + source[9]
                    source[11] += ' }'
            elif mode in ('stable-wrong-slot', 'stable-wrong-tail'):
                for members in (base, head):
                    for outer in (members[1], members[3]):
                        outer['regions'][-1][1 if mode == 'stable-wrong-slot' else 7] += 1
            elif mode == 'wrong-span':
                head[8]['regions'][-1][3] += 1
            elif mode == 'async-move':
                for source in (old, new):
                    source[9] = source[9].replace('async {', 'async move {')
        for mode in ('missing-async', 'duplicate-async', 'foreign-overlap', 'wrong-depth',
                'foreign-file', 'cold-async', 'disagreed-entry', 'different-loop-count',
                'cold-receiver', 'cold-method', 'cold-loop', 'changed-first-literal',
                'changed-method', 'changed-receiver', 'conditional-call', 'deeper-loop',
                'stable-wrong-slot', 'stable-wrong-tail', 'wrong-span', 'async-move'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.literal_loop_async_compare(lambda old, new, base, head: mutate(old, new, base, head, mode))

    def test_literal_loop_async_entry_never_credits_body_work(self):
        with self.assertRaises(ValueError):
            self.literal_loop_async_compare(body=True)

    def join_result_compare(self, mutation=None, expansions=([], []), body=False, fragment=None,
                            with_guard=False, with_statements=False, guard_close=False, phase_close=False):
        captured = {}
        def nest(old, new, base, head):
            for source, members, callee, request in ((old, base, 'before', '"fixture-tool"'),
                                                    (new, head, 'after', 'request')):
                source[10:11] = [
                    '                let (outcome, tick_elapsed) = tokio::join!(',
                    '                    biased;',
                    '                    ' + callee + '(manager, ' + request + ', "fixture-tool", &tools, &bin),',
                    '                    async {',
                    '                        tokio::time::sleep(Duration::from_millis(50)).await;',
                    '                        started.elapsed()',
                    '                    },',
                    '                );',
                ]
                for owner in members:
                    for row in owner['regions']:
                        for column in (0, 2):
                            if row[column] >= 12:
                                row[column] += 7
                for root, phase in ((members[0], members[8]), (members[2], members[9])):
                    phase['regions'] = [row for row in phase['regions'] if row[0] != 11]
                    line = source[10]
                    for name in ('outcome', 'tick_elapsed', 'tokio::join!'):
                        start = line.index(name)+1
                        phase['regions'].append([11, start, 11, start+len(name), 2, 0, 0, 0])
                    line = source[12]
                    matched = re.fullmatch(r'\s*(?P<callee>\w+)\((?P<a>manager), (?P<b>"fixture-tool"|request), '
                        r'(?P<c>"fixture-tool"), (?P<d>&tools), (?P<e>&bin)\),', line)
                    for name in ('callee', 'a', 'b', 'c', 'd', 'e'):
                        phase['regions'].append([13, matched.start(name)+1, 13, matched.end(name)+1, 2, 0, 0, 0])
                    brace = source[13].index('{')+1; sleep = source[14].index('tokio')+1
                    started = source[15].index('started')+1; elapsed = source[15].index('elapsed')+1
                    end = source[16].index('}')+1
                    members.append(dict(name='_RNCNCNC'+root['name'][2:]+'000B7_', count=2,
                        filenames=['/src/example.rs'], regions=[
                            [14, brace, 14, brace+1, 2, 0, 0, 0],
                            [15, sleep, 15, sleep+len('tokio::time::sleep'), 2, 0, 0, 0],
                            [15, sleep, 15, source[14].index(';')+1, 2, 0, 0, 0],
                            [16, started, 16, started+len('started'), 2, 0, 0, 0],
                            [16, elapsed, 16, elapsed+len('elapsed'), 2, 0, 0, 0],
                            [17, end, 17, end+1, 2, 0, 0, 0],
                        ]))
                if with_statements:
                    source[18:18] = ['                let error = outcome.expect_err("fixture failure");',
                                     '                assert!(error.is_expected());',
                                     '                fs::remove_file(marker).expect("reset marker");']
                    for owner in members:
                        for row in owner['regions']:
                            for column in (0,2):
                                if row[column]>=19:
                                    row[column] += 3
                    for phase in (members[8], members[9]):
                        for line, word in ((19,'error'),(20,'assert!'),(21,'fs::remove_file')):
                            start = source[line-1].index(word)+1
                            phase['regions'].append([line,start,line,start+len(word),2,0,0,0])
                if with_guard:
                    source[18:18] = ['                if tick_elapsed >= Duration::from_millis(500) {',
                                     '                    starved.push(manager);',
                                     '                }']
                    for owner in members:
                        for row in owner['regions']:
                            for column in (0, 2):
                                if row[column] >= 19:
                                    row[column] += 3
                    for phase in (members[8], members[9]):
                        guard = source[18]; expression = guard.index('tick_elapsed') + 1
                        brace = guard.index('{') + 1; end = source[20].index('}') + 1
                        phase['regions'].extend([
                            [19, expression, 19, brace - 1, 2, 0, 0, 0],
                            [19, brace, 21, end + 1, 0, 0, 0, 0],
                            [20, 21, 20, 33, 0, 0, 0, 0],
                            [21, end, 21, end + 1, 2, 0, 0, 0],
                        ])
            if mutation:
                mutation(old, new, base, head)
            captured.update(old=old, new=new, base=base, head=head)
        self.literal_loop_async_compare(nest)
        first, last = fragment or ((11, 15) if body else (11, 11))
        requested = [(first-1, last, first-1, last, list(range(first,last+1)))]
        if with_guard:
            requested.append((18, 19, 18, 19, [19]))
            if guard_close:
                requested.append((20,21,20,21,[21]))
        if with_statements:
            requested.extend((line-1,line,line-1,line,[line]) for line in range(19,22))
        if phase_close:
            requested.append((18,19,18,19,[19]))
        inventories = tuple(coverage._construct_inventory(captured[side],[100_000]) for side in ('old','new'))
        return coverage.positive_source_fragments('example.rs', captured['old'], captured['new'],
            {n: 1 for n in range(1, 32)}, {n: 1 for n in range(1, 32)},
            captured['base'], captured['head'], {'/src/example.rs': 'example.rs'},
            {'/src/example.rs': 'example.rs'}, requested,
            callback_functions=('fn checked()',), macro_expansions=expansions, construct_inventories=inventories)

    def test_join_result_binds_exact_result_roles_and_unchanged_owned_timer(self):
        pairs, receipts = self.join_result_compare()
        self.assertEqual(pairs, {11: 11})
        proofs = [proof for receipt in receipts for proof in receipt.get('callback_owners', [])
                  if proof['kind'] == 'biased-join-result-binding']
        self.assertEqual(len(proofs), 2)
        self.assertEqual([proof['first_callee_unclaimed'] for proof in proofs], ['before', 'after'])
        self.assertTrue(all(proof['empty_expansion_metadata'] for proof in proofs))

    def test_join_result_projects_only_the_exact_closed_timer_owner(self):
        for first,last in ((14,14),(15,15),(16,16),(17,17),(14,17)):
            with self.subTest(fragment=(first,last)):
                pairs,receipts=self.join_result_compare(fragment=(first,last))
                self.assertEqual(pairs, {line:line for line in range(first,last+1)})
                self.assertTrue(any(proof['kind']=='biased-join-owned-timer-fragment'
                    for receipt in receipts for proof in receipt.get('callback_owners',[])))
        for fragment in ((12,12),(13,13),(11,15),(13,17)):
            with self.subTest(unclaimed=fragment),self.assertRaises(ValueError):
                self.join_result_compare(fragment=fragment)

    def test_join_scope_proves_the_unchanged_direct_conditional_and_preserves_cold_regions(self):
        pairs, receipts = self.join_result_compare(with_guard=True)
        self.assertEqual(pairs, {11:11,19:19})
        proofs = [proof for receipt in receipts for proof in receipt.get('callback_owners', [])
                  if proof['kind']=='joined-async-condition']
        self.assertEqual(len(proofs), 2)
        self.assertTrue(all(proof['condition_span'] == [19,21] for proof in proofs))

    def test_join_scope_proves_the_exact_conditional_completion(self):
        pairs, receipts = self.join_result_compare(with_guard=True, guard_close=True)
        self.assertEqual(pairs, {11:11,19:19,21:21})
        self.assertEqual(sum(proof['kind']=='joined-async-condition-completion' for receipt in receipts
            for proof in receipt.get('callback_owners', [])),2)

    def test_join_scope_proves_its_exact_async_phase_completion(self):
        pairs, receipts = self.join_result_compare(phase_close=True)
        self.assertEqual(pairs, {11:11,19:19})
        self.assertEqual(sum(proof['kind']=='joined-async-phase-completion' for receipt in receipts
            for proof in receipt.get('callback_owners', [])),2)

    def test_join_scope_refuses_changed_conditional_body_and_lost_copy_state(self):
        def change(old, new, base, head, mode):
            if mode == 'different-body':
                new[19] = new[19].replace('push', 'drop')
            elif mode == 'foreign-region':
                head.append(dict(name='foreign', filenames=['/src/example.rs'], count=2,
                    regions=[[19,20,19,24,2,0,0,0]]))
            else:
                next(row for row in head[8]['regions'] if row[0]==19 and row[2]==19)[4] = 0
        for mode in ('different-body','foreign-region','lost-copy'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.join_result_compare(lambda *args: change(*args, mode), with_guard=True)

    def test_join_scope_matches_each_unchanged_post_join_statement(self):
        pairs, receipts = self.join_result_compare(with_statements=True)
        self.assertEqual(pairs, {11:11,19:19,20:20,21:21})
        self.assertEqual(sum(proof['kind']=='joined-async-statement' for receipt in receipts
            for proof in receipt.get('callback_owners',[])),6)

    def test_join_scope_refuses_unbound_or_cold_statement_regions(self):
        def control(old,new,base,head,mode):
            if mode=='foreign':
                head.append(dict(name='foreign',filenames=['/src/example.rs'],count=2,
                                 regions=[[20,17,20,24,2,0,0,0]]))
            elif mode=='lost-state':
                next(row for row in head[8]['regions'] if row[0]==20)[4] = 0
            else:
                new[19] = new[19].replace('is_expected','is_unrelated')
        for mode in ('foreign','lost-state','changed-statement'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.join_result_compare(lambda *args:control(*args,mode),with_statements=True)

    def test_join_prepared_cache_is_scoped_to_exact_immutable_inputs_and_metadata(self):
        original=coverage.biased_join_result_fragment
        captured=[]
        def record(*args,**kwargs):
            value=original(*args,**kwargs)
            if value is not None and first_not_captured(args,captured):
                captured.append((args,kwargs))
            return value
        def first_not_captured(args,captured):
            return all(old[0][0] is not args[0] for old in captured)
        with patch.object(coverage,'biased_join_result_fragment',side_effect=record):
            self.join_result_compare()
        self.assertEqual(len(captured),2)
        cache={}
        for (args,kwargs),callee in zip(captured,('before','after')):
            value=original(*args,**(kwargs|{'cache':cache}))
            self.assertEqual(value.witness['first_callee_unclaimed'],callee)
            for missing in (None,[{}]):
                self.assertIsNone(original(*args,**(kwargs|{'cache':cache,'expansions':missing})))
        args,kwargs=captured[1];changed=list(args);changed[2]=list(args[2]);changed[2].pop()
        self.assertIsNone(original(*changed,**(kwargs|{'cache':cache})))
        exhausted=list(args);exhausted[7]=[0]
        with self.assertRaisesRegex(ValueError,'work bound exceeded'):
            original(*exhausted,**(kwargs|{'cache':cache}))

    def test_join_result_refuses_unavailable_or_nonempty_expansion_metadata(self):
        for expansions in ((None,None), ([],None), (None,[]), ([{}],[]), ([],[{}])):
            with self.subTest(expansions=expansions), self.assertRaises(ValueError):
                self.join_result_compare(expansions=expansions)

    def test_join_result_refuses_cold_foreign_missing_or_changed_macro_control(self):
        def mutate(old,new,base,head,mode):
            if mode == 'missing-timer':
                del head[10]
            elif mode == 'duplicate-timer':
                head.append(copy.deepcopy(head[10]))
            elif mode == 'foreign-overlap':
                head.append(dict(name='foreign',count=1,filenames=['/src/example.rs'],
                    regions=[copy.deepcopy(head[10]['regions'][0])]))
            elif mode == 'wrong-timer-depth':
                head[10]['name'] = head[10]['name'].replace('_RNCNCNC','_RNCNC')
            elif mode == 'timer-foreign-file':
                head[10]['filenames'] = ['/src/foreign.rs']
            elif mode == 'cold-timer':
                head[10]['count'] = head[10]['regions'][0][4] = 0
            elif mode == 'cold-timer-subregion':
                head[10]['regions'][2][4] = 0
            elif mode == 'disagreed-timer-entry':
                head[10]['count'] += 1
            elif mode == 'cold-result':
                head[8]['regions'][2][4] = 0
            elif mode == 'cold-first-call':
                head[8]['regions'][-1][4] = 0
            elif mode == 'changed-timer':
                new[14] = new[14].replace('(50)','(60)')
            elif mode == 'changed-manager':
                new[12] = new[12].replace('(manager,','(another,')
            elif mode == 'no-biased-control':
                for source in (old,new):
                    source[11] = '                    unbiased;'
            elif mode == 'third-branch':
                for source in (old,new):
                    source[16] += ' another(),'
            elif mode == 'expression-escape':
                for source in (old,new):
                    source[12] = source[12].replace('before(','return before(').replace('after(','return after(')
            elif mode == 'wrong-macro':
                for source in (old,new):
                    source[10] = source[10].replace('tokio::join!', 'other::join!')
            elif mode in ('stable-bad-slot','stable-bad-tail'):
                for members in (base,head):
                    for phase in (members[8],members[9]):
                        phase['regions'][2][1 if mode=='stable-bad-slot' else 7] += 1
            elif mode == 'wrong-timer-end':
                head[10]['regions'][-1][3] += 1
        for mode in ('missing-timer','duplicate-timer','foreign-overlap','wrong-timer-depth',
                'timer-foreign-file','cold-timer','cold-timer-subregion','disagreed-timer-entry',
                'cold-result','cold-first-call','changed-timer','changed-manager','no-biased-control',
                'third-branch','expression-escape','wrong-macro','stable-bad-slot','stable-bad-tail','wrong-timer-end'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.join_result_compare(lambda old,new,base,head:mutate(old,new,base,head,mode))

    def test_join_result_never_credits_macro_body_or_first_callee_semantics(self):
        with self.assertRaises(ValueError):
            self.join_result_compare(body=True)

    def nested_async_entry_compare(self, mutation=None, body=False):
        captured = {}
        def nest(old, new, base, head):
            for source, members in ((old, base), (new, head)):
                source.insert(5, '        runtime.block_on(async {')
                source[6] = '    ' + source[6]
                source.insert(7, '        });')
                for owner in members:
                    for row in owner['regions']:
                        for column in (0, 2):
                            number = row[column]
                            row[column] = number + (1 if number == 6 else 2 if number >= 7 else 0)
                for parent, outer in zip(members[:4:2], members[1:4:2]):
                    outer['regions'].extend([
                        [6, 9, 6, 16, 1, 0, 0, 0],
                        [6, 17, 6, 25, 1, 0, 0, 0]])
                    brace = source[5].index('{') + 1
                    members.append(dict(name='_RNCNC'+parent['name'][2:]+'00B5_', count=1,
                        filenames=['/src/example.rs'], regions=[
                            [6, brace, 6, brace+1, 1, 0, 0, 0],
                            [7, 13, 7, len(source[6])+1, 1, 0, 0, 0],
                            [8, 9, 8, 10, 1, 0, 0, 0]]))
            if mutation:
                mutation(old, new, base, head)
            captured.update(old=old, new=new, base=base, head=head)
        self.caller_entry_compare(mutation=nest)
        first, last = (6, 7) if body else (6, 6)
        return coverage.positive_source_fragments(
            'example.rs', captured['old'], captured['new'], {n: 1 for n in range(1, 19)},
            {n: 1 for n in range(1, 19)}, captured['base'], captured['head'],
            {'/src/example.rs': 'example.rs'}, {'/src/example.rs': 'example.rs'},
            [(first-1, last, first-1, last, list(range(first, last+1)))],
            callback_functions=('fn checked()',))

    def test_nested_async_entry_retains_root_outer_and_async_copies(self):
        pairs, receipts = self.nested_async_entry_compare()
        self.assertEqual(pairs, {6: 6})
        self.assertTrue(any(witness['kind'] == 'nested-async-call-entry'
                            for receipt in receipts for witness in receipt.get('callback_owners', [])))

    def test_nested_async_entry_refuses_incomplete_or_rebound_phase_authority(self):
        def mutate(old, new, base, head, mode):
            if mode == 'cold-root':
                head[0]['count'] = head[0]['regions'][0][4] = 0
            elif mode == 'cold-outer':
                head[1]['count'] = head[1]['regions'][0][4] = 0
            elif mode == 'cold-async':
                head[8]['count'] = head[8]['regions'][0][4] = 0
            elif mode == 'cold-receiver':
                head[1]['regions'][-2][4] = 0
            elif mode == 'cold-method':
                head[1]['regions'][-1][4] = 0
            elif mode == 'redistributed-copy-states':
                for members, matrix in ((base, ((1, 0), (0, 1))), (head, ((1, 1), (0, 0)))):
                    for outer, values in zip((members[1], members[3]), matrix):
                        outer['regions'][-2][4], outer['regions'][-1][4] = values
            elif mode == 'stable-root-overlap':
                for members in (base, head):
                    for root in (members[0], members[2]):
                        root['regions'].append([6, 1, 6, 2, 1, 0, 0, 0])
            elif mode == 'duplicate-method-caller':
                for source, members in ((old, base), (new, head)):
                    source[8:8] = ['        runtime.block_on(async {', '        });']
                    for owner in members:
                        for row in owner['regions']:
                            for column in (0, 2):
                                if row[column] >= 9:
                                    row[column] += 2
            elif mode == 'entry-disagrees':
                head[8]['count'] += 1
            elif mode == 'missing-copy':
                del head[9]
            elif mode == 'extra-copy':
                head.append(copy.deepcopy(head[8]))
            elif mode == 'foreign-overlap':
                head.append(dict(name='foreign', count=1, filenames=['/src/example.rs'],
                                 regions=[copy.deepcopy(head[8]['regions'][0])]))
            elif mode == 'foreign-file':
                head[8]['filenames'] = ['/src/foreign.rs']
            elif mode == 'sibling-symbol':
                head[8]['name'] = head[8]['name'].replace('7checked', '7sibling')
            elif mode == 'wrong-depth':
                head[8]['name'] = head[8]['name'].replace('_RNCNC', '_RNC')
            elif mode == 'wrong-span':
                head[8]['regions'][-1][3] += 1
            elif mode in ('stable-wrong-slot', 'stable-parent-tail', 'stable-async-tail'):
                for members in (base, head):
                    for outer in (members[1], members[3]):
                        if mode == 'stable-wrong-slot':
                            outer['regions'][-2][1] += 1
                        elif mode == 'stable-parent-tail':
                            outer['regions'][-2][7] = 1
                    if mode == 'stable-async-tail':
                        for child in members[8:]:
                            child['regions'][0][7] = 1
            elif mode == 'extra-child-overlap':
                head[8]['regions'].append([6, 1, 6, 2, 1, 0, 0, 0])
            elif mode == 'body-spanning-slot':
                head[1]['regions'][-2][2] += 1
            elif mode == 'changed-outer-context':
                new[4] = new[4].replace('caller', 'otherf')
            elif mode == 'changed-method':
                new[5] = new[5].replace('block_on', 'other_fn')
            elif mode == 'changed-receiver':
                new[5] = new[5].replace('runtime', 'another')
            elif mode == 'async-move':
                for source in (old, new):
                    source[5] = source[5].replace('async {', 'async move {')
            elif mode == 'inline-body':
                for source in (old, new):
                    source[5] += ' do_work();'
            elif mode == 'conditional-placement':
                for source in (old, new):
                    source[5] = '        if ready { ' + source[5]
                    source[7] += ' }'
        for mode in ('cold-root', 'cold-outer', 'cold-async', 'cold-receiver', 'cold-method',
                     'entry-disagrees', 'redistributed-copy-states', 'stable-root-overlap', 'duplicate-method-caller', 'missing-copy', 'extra-copy', 'foreign-overlap',
                     'foreign-file', 'sibling-symbol', 'wrong-depth', 'wrong-span',
                     'stable-wrong-slot', 'stable-parent-tail', 'stable-async-tail',
                     'extra-child-overlap', 'body-spanning-slot', 'changed-outer-context',
                     'changed-method', 'changed-receiver', 'async-move', 'inline-body',
                     'conditional-placement'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.nested_async_entry_compare(lambda old, new, base, head: mutate(old, new, base, head, mode))

    def test_nested_async_entry_refuses_body_credit_and_exhausted_work(self):
        with self.assertRaises(ValueError):
            self.nested_async_entry_compare(body=True)
        original = coverage.nested_async_call_entry_fragment
        captured = []
        def record(*args, **kwargs):
            result = original(*args, **kwargs)
            if result is not None:
                captured.append(args)
            return result
        with patch.object(coverage, 'nested_async_call_entry_fragment', side_effect=record):
            self.nested_async_entry_compare()
        self.assertTrue(captured)
        args = list(captured[0]); args[-1] = [0]
        with self.assertRaisesRegex(ValueError, 'work bound exceeded'):
            original(*args)

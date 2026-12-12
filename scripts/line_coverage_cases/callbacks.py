"""Line coverage checks for callbacks."""

import copy
import json
import re
from unittest.mock import patch

from .support import SCRIPT, SourceComparison, coverage


class SourceAwareCoverageTests(SourceComparison):
    def changed_callback_compare(self, mutation=None, context_change=False, joint=False, callback_form='||',
                                 header_end='brace'):
        def function(name, operation, setup='setup'):
            return (f'#[test]\nfn {name}() {{\n    {setup}();\n    isolate("MODE", {callback_form} {{\n'
                    f'        {operation}();\n        verify();\n        finish();\n    }});\n}}\n')
        old = (function('checked', 'old_step') + function('retained', 'old_step')).encode()
        new = (function('checked', 'new_step', 'different_setup' if context_change else 'setup')
               + function('retained', 'old_step')).encode()
        def owners(base, head):
            for document, source in ((base, old), (head, new)):
                lines = source.decode().splitlines(); members = []
                for name, first in (('checked', 2), ('retained', 11)):
                    opening = lines[first - 1].index('{') + 1
                    call = first + 2; body = lines[call - 1].index('{') + 1
                    for number in range(2):
                        parent = f'_RNvCs{number + 1}_7examples_{len(name)}{name}'
                        members.extend([
                            dict(name=parent, count=1, filenames=['/src/example.rs'], regions=[
                                [first, 1, first, opening - int(header_end == 'token'), 1, 0, 0, 0],
                                [first + 1, 5, first + 1, len(lines[first]) + 1, 1, 0, 0, 0],
                                [call, 5, call, 12, 1, 0, 0, 0],
                                [first + 7, 1, first + 7, 2, 1, 0, 0, 0]]),
                            dict(name='_RNC' + parent[2:] + '0B3_', count=1,
                                 filenames=['/src/example.rs'], regions=[
                                     [call, body, call, body + 1, 1, 0, 0, 0],
                                     [call + 1, 9, call + 1, len(lines[call]) + 1, 1, 0, 0, 0],
                                     [call + 2, 9, call + 2, len(lines[call + 1]) + 1, 1, 0, 0, 0],
                                     [call + 3, 9, call + 3, len(lines[call + 2]) + 1, 1, 0, 0, 0],
                                     [call + 4, 5, call + 4, 6, 1, 0, 0, 0]])])
                if joint:
                    for number in (1, 3):
                        for index in (2, 3):
                            members[number]['regions'][index][4] = int(number == 1)
                document['data'][0]['functions'] = members
            if mutation:
                mutation(head['data'][0]['functions'])
        counts = [(line, 2) for line in range(1, 19) if line not in (1, 10)]
        return self.compare(before=counts, after=counts, mutate=owners,
            sources=({'example.rs': old}, {'example.rs': new}))

    def extracted_callback_predicate_compare(self, mutation=None):
        old = b'fn checked(text: &str) -> String {\n    text.chars()\n        .filter(|character| {\n            !character.is_control()\n        })\n        .collect()\n}\n'
        new = (b'fn checked(text: &str) -> String {\n    text.chars()\n        .filter(|character| allowed(*character))\n        .collect()\n}\n'
               b'fn allowed(character: char) -> bool {\n    !character.is_control()\n}\n')
        def owners(base, head):
            for document, source in ((base, old), (head, new)):
                lines = source.decode().splitlines()
                end = 7 if document is base else 5
                members = []
                for number in range(2):
                    parent = f'_RNvCs{number + 1}_7example7checked'
                    members.append(dict(name=parent, count=1, filenames=['/src/example.rs'], regions=[
                        [1, 1, 1, lines[0].index('{') + 1, 1, 0, 0, 0],
                        [2, 5, 2, len(lines[1]) + 1, 1, 0, 0, 0],
                        [3, 10, 3, 16, 1, 0, 0, 0],
                        [end-1, 9, end-1, len(lines[end-2]) + 1, 1, 0, 0, 0],
                        [end, 1, end, 2, 1, 0, 0, 0]]))
                    child_regions = ([[3, 29, 3, 30, 1, 0, 0, 0],
                                      [4, 13, 4, len(lines[3]) + 1, 1, 0, 0, 0],
                                      [5, 9, 5, 10, 1, 0, 0, 0]]
                                     if document is base else [[3, 29, 3, 36, 1, 0, 0, 0],
                                                               [3, 37, 3, 47, 1, 0, 0, 0]])
                    members.append(dict(name='_RNC' + parent[2:] + '0B3_', count=1,
                        filenames=['/src/example.rs'], regions=child_regions))
                    if document is head:
                        members.append(dict(name=f'_RNvCs{number + 1}_7example7allowed', count=1,
                            filenames=['/src/example.rs'], regions=[
                                [6, 1, 6, lines[5].index('{') + 1, 1, 0, 0, 0],
                                [7, 5, 7, len(lines[6]) + 1, 1, 0, 0, 0],
                                [8, 1, 8, 2, 1, 0, 0, 0]]))
                document['data'][0]['functions'] = members
            if mutation:
                mutation(base['data'][0]['functions'], head['data'][0]['functions'])
        before, after = ([(line, 2) for line in range(1, 8)],
                         [(line, 2) for line in range(1, 9)])
        return self.compare(before=before, after=after, mutate=owners,
            sources=({'example.rs': old}, {'example.rs': new}))

    def eager_prefix_compare(self, mutation=None, fixture_name='coverage-eager-prefix.json'):
        fixture = json.loads((SCRIPT.parent / 'fixtures' / fixture_name).read_text(encoding='utf-8'))
        if mutation:
            mutation(fixture['base'], fixture['head'])
        def owners(base, head):
            base['data'][0]['functions'] = fixture['base']['owners']
            head['data'][0]['functions'] = fixture['head']['owners']
        return self.compare(before=fixture['base']['counts'], after=fixture['head']['counts'],
            mutate=owners, sources=tuple({'example.rs': ('\n'.join(fixture[side]['source'])+'\n').encode()}
                                        for side in ('base', 'head')))

    def test_identical_eager_prefix_survives_a_later_call_result_check(self):
        receipt = self.eager_prefix_compare()
        self.assertEqual(receipt['deleted_mapped'], 0)
        witnesses = [row for row in receipt['retained_replacement_obligations'] if 'eager_call_prefix' in row]
        self.assertEqual(len(witnesses), 1)
        self.assertTrue(all(line <= 9 for line, target in witnesses[0]['pairs']))

    def test_native_eager_chain_prefix_survives_a_changed_return_type_and_continuation(self):
        receipt = self.eager_prefix_compare(fixture_name='coverage-eager-chain-prefix.json')
        witnesses = [row for row in receipt['retained_replacement_obligations'] if 'eager_call_prefix' in row]
        self.assertEqual(len(witnesses), 1)
        self.assertEqual(receipt['deleted_mapped'], 0)

    def test_native_eager_chain_refuses_changed_conditions_or_mixed_regions(self):
        for mode in ('condition', 'cold_subregion'):
            def mutate(base, head):
                if mode == 'condition':
                    head['source'][7] = head['source'][7].replace('if parent_records', 'if changed_flag')
                else:
                    for side, line in ((base, 27), (head, 26)):
                        for owner in side['owners']:
                            if owner['regions'][0][0] == 1:
                                state = int(owner['count'] > 0) if side is base else 0
                                owner['regions'].append([line, 13, line, 20, state, 0, 0, 0])
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.eager_prefix_compare(mutate, fixture_name='coverage-eager-chain-prefix.json')

    def test_changed_parameters_or_missing_copies_cannot_receive_an_eager_chain_prefix_witness(self):
        for mode in ('parameter', 'missing_copy'):
            def mutate(base, head):
                if mode == 'parameter':
                    head['source'][1] = head['source'][1].replace('sudo_program:', 'different_program:')
                else:
                    index = next(index for index, owner in enumerate(head['owners']) if owner['regions'][0][0] == 1)
                    del head['owners'][index]
            with self.subTest(mode=mode):
                receipt = self.eager_prefix_compare(mutate, fixture_name='coverage-eager-chain-prefix.json')
                self.assertFalse(any('eager_call_prefix' in row
                    for row in receipt.get('retained_replacement_obligations', [])))

    def test_eager_prefix_refuses_cold_or_changed_raw_parent_regions(self):
        for mode in ('cold', 'geometry', 'missing'):
            def mutate(base, head):
                parent = head['owners'][1]
                if mode == 'cold':
                    parent['regions'][6][4] = 0
                elif mode == 'geometry':
                    parent['regions'][6][1] += 1
                else:
                    del parent['regions'][6]
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.eager_prefix_compare(mutate)

    def test_eager_prefix_witness_refuses_preceding_deferred_control_or_macro_work(self):
        calls = []
        original = coverage.eager_call_prefix_obligations
        def inspect(*args):
            calls.append(args)
            return original(*args)
        with patch.object(coverage, 'eager_call_prefix_obligations', side_effect=inspect):
            self.eager_prefix_compare()
        self.assertEqual(len(calls), 1)
        name, sources, counts, descriptors, inventories, grouped, work = calls[0]
        for expression in ('hidden(|| make_path())', 'resolve!()',
                           'match enabled { true => make_path(), false => fallback() }'):
            changed = [list(source) for source in sources]
            for source in changed:
                source[4] = '        let exe = ' + expression + ';'
            budget = [64_000_000]
            inventory = [coverage._construct_inventory(source, budget) for source in changed]
            descriptor = [dict(previous, row=next(row for row in current[1] if row['kind'] == 'fn'))
                          for previous, current in zip(descriptors, inventory)]
            with self.subTest(expression=expression):
                self.assertIsNone(original(name, changed, counts, descriptor, inventory, grouped, budget))

    def test_eager_prefix_keeps_one_joint_matching_across_complete_copies(self):
        def copies(base, head, split=False):
            for side in (base, head):
                extra = json.loads(json.dumps(side['owners']))
                for owner in extra:
                    owner['name'] = re.sub(r'Cs[^_]+_', 'Cs2_', owner['name'])
                    owner['count'] = 0
                    for region in owner['regions']:
                        region[4] = 0
                side['owners'].extend(extra)
            if split:
                head['owners'][1]['regions'][6][4] = 0
                head['owners'][3]['regions'][6][4] = 1
        receipt = self.eager_prefix_compare(copies)
        proof = next(row for row in receipt['retained_replacement_obligations'] if 'eager_call_prefix' in row)
        self.assertEqual(len(proof['base_instance_states']), 2)
        self.assertEqual(len(proof['instance_matching']), 2)
        with self.assertRaisesRegex(ValueError, 'Eager call prefix lost compiled-copy coverage'):
            self.eager_prefix_compare(lambda base, head: copies(base, head, split=True))

    def test_eager_prefix_refuses_foreign_overlapping_owners_and_changed_bindings(self):
        for mode in ('foreign', 'binding', 'callee'):
            def mutate(base, head):
                if mode == 'foreign':
                    head['owners'].append(dict(name='_RNvCs2_7example7foreign', count=1,
                        filenames=['/src/example.rs'], regions=[[7, 13, 7, 41, 1, 0, 0, 0]]))
                elif mode == 'binding':
                    for side, provider in ((base, 'first'), (head, 'second')):
                        side['source'].insert(0, f'use {provider}::payload_command;')
                        side['counts'] = [[line+1, count] for line, count in side['counts']]
                        for owner in side['owners']:
                            for region in owner['regions']:
                                region[0] += 1; region[2] += 1
                else:
                    head['source'][5] = head['source'][5].replace('payload_command', 'changed_command')
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.eager_prefix_compare(mutate)

    def test_eager_prefix_cannot_paint_a_cold_subregion_under_a_hot_parent(self):
        def mutate(base, head):
            for side in (base, head):
                side['owners'][1]['regions'].append([6, 1, 9, 34, 1, 0, 0, 0])
            head['owners'][1]['regions'][6][4] = 0
        with self.assertRaisesRegex(ValueError, 'Eager call prefix lost compiled-copy coverage'):
            self.eager_prefix_compare(mutate)

    def test_eager_prefix_obeys_the_shared_work_bound(self):
        calls = []
        original = coverage.eager_call_prefix_obligations
        def inspect(*args):
            calls.append(args)
            return original(*args)
        with patch.object(coverage, 'eager_call_prefix_obligations', side_effect=inspect):
            self.eager_prefix_compare()
        self.assertEqual(len(calls), 1)
        budget = [64_000_000]
        result = original(*calls[0][:-1], budget)
        self.assertIsNotNone(result)
        used = 64_000_000 - budget[0]
        self.assertGreater(used, 0)
        with self.assertRaisesRegex(ValueError, 'work'):
            original(*calls[0][:-1], [used - 1])

    def test_extracted_callback_requires_complete_source_ownership_proof(self):
        with self.assertRaisesRegex(ValueError, 'complete callback/phase evidence required'):
            self.extracted_callback_predicate_compare()

    def test_closed_compiled_owner_inventory_cannot_fall_back_after_losing_a_copy_or_layout(self):
        for mode in ('missing_copy', 'changed_geometry'):
            def mutate(base, head):
                if mode == 'missing_copy':
                    del head[3:]
                else:
                    head[3]['regions'][1][1] += 1
            with self.subTest(mode=mode), self.assertRaisesRegex(
                    ValueError, 'complete compiled-copy inventory|closed compiled-owner layout'):
                self.extracted_callback_predicate_compare(mutate)

    def nominal_async_callback_compare(self, mutation=None, context_change=False, inherent=False):
        old = (b'impl Model for StatusModel {\n'
               b'    fn update(&mut self) -> Cmd {\n'
               b'        Cmd::exec(move || {\n'
               b'            bridge(async move {\n'
               b'                timeout(500, async {\n'
               b'                    old_step();\n'
               b'                    verify(first && second, third && fourth);\n'
               b'                }).await\n'
               b'            });\n'
               b'            bridge(async move {\n'
               b'                fallback();\n'
               b'            })\n'
               b'        })\n'
               b'    }\n'
               b'}\n')
        if inherent:
            old = old.replace(b'impl Model for StatusModel', b'impl StatusModel')
        new = old.replace(b'old_step', b'new_step')
        if context_change:
            new = new.replace(b'timeout', b'reroute')
        def owners(base, head):
            for document, source in ((base, old), (head, new)):
                lines = source.decode().splitlines(); members = []
                def region(line, token, count):
                    column = lines[line-1].index(token) + 1
                    return [line, column, line, column+len(token), count, 0, 0, 0]
                for number in (1, 2):
                    scope = f'NtCs{number}_7example5scope'
                    parent = (f'_RNvM{scope}Nt{scope}11StatusModel6update' if inherent
                              else f'_RNvX{scope}Nt{scope}11StatusModelNt{scope}5Model6update')
                    count = int(number == 1)
                    declarations = [
                        (parent, 1, [[2, 5, 2, lines[1].index('{')+1, 1, 0, 0, 0],
                                     region(3, 'Cmd::exec', 1), region(14, '}', 1)]),
                        ('_RNC'+parent[2:]+'0', count,
                         [region(3, '{', count), region(4, 'bridge', count),
                          region(10, 'bridge', count), region(13, '}', count)]),
                        ('_RNCNC'+parent[2:]+'00', count,
                         [region(4, '{', count), region(5, 'reroute' if document is head and context_change else 'timeout', count),
                          region(8, '.await', count), region(9, '}', count)]),
                        ('_RNCNCNC'+parent[2:]+'000', count,
                         [region(5, '{', count), region(6, 'old_step()' if document is base else 'new_step()', count),
                          region(7, 'verify', count), region(7, 'second', count),
                          region(7, 'fourth', count), region(8, '}', count)]),
                        ('_RNCNC'+parent[2:]+'0s_0', count,
                         [region(10, '{', count), region(11, 'fallback()', count), region(12, '}', count)])]
                    members.extend(dict(name=name, count=hits, filenames=['/src/example.rs'], regions=regions)
                                   for name, hits, regions in declarations)
                document['data'][0]['functions'] = members
            if mutation:
                mutation(base['data'][0]['functions'], head['data'][0]['functions'])
        counts = [(line, 2 if line in (2, 3, 14) else 1) for line in range(2, 15)]
        return self.compare(before=counts, after=counts, mutate=owners,
            sources=({'example.rs': old}, {'example.rs': new}))

    def test_nominal_nested_async_fragment_keeps_constructor_and_poll_owners(self):
        for inherent in (False, True):
            with self.subTest(inherent=inherent):
                result = self.nominal_async_callback_compare(inherent=inherent)
                self.assertTrue(any(proof.get('nominal_phase_fragments')
                                    for proof in result['positive_source_fragments']))
                self.assertEqual([result[key] for key in ('deleted_summary_found', 'deleted_summary_hit',
                                                         'deleted_mapped', 'deleted_mapped_hit')], [0, 0, 0, 0])

    def test_nominal_async_phase_refuses_missing_cold_or_foreign_evidence(self):
        def mutate(base, head, mode):
            if mode in ('constructor-only', 'poll-only'):
                owner = head[3 if mode == 'constructor-only' else 2]
                owner['count'] = 0
                for region in owner['regions']: region[4] = 0
            elif mode == 'missing-poll': head.pop(3)
            elif mode == 'missing-sibling': head.pop(4)
            elif mode == 'foreign-copy': head[3]['name'] = head[3]['name'].replace('Cs1_', 'Cs9_')
            elif mode == 'wrong-parent': head[3]['name'] = head[3]['name'][:-3] + '0s_00'
            elif mode == 'duplicate-owner': head.append(copy.deepcopy(head[3]))
            elif mode == 'foreign-file': head[3]['filenames'] = ['/another/example.rs']
            elif mode == 'changed-geometry':
                for index in (2, 7): head[index]['regions'][1][3] -= 1
            elif mode == 'cold-subregion': head[3]['regions'][2][4] = 0
            elif mode == 'disagreed-entry': head[3]['count'] = 0
            elif mode == 'cold-completion': head[3]['regions'][-1][4] = 0
            elif mode == 'missing-entry': head[3]['regions'].pop(0)
            elif mode == 'missing-fragment':
                for index in (3, 8):
                    head[index]['regions'] = [region for region in head[index]['regions'] if region[0] != 7]
            elif mode in ('cold-root', 'cold-sync', 'cold-sibling'):
                owner = head[{'cold-root': 0, 'cold-sync': 1, 'cold-sibling': 4}[mode]]
                owner['count'] = 0
                for region in owner['regions']: region[4] = 0
            elif mode == 'missing-sync': head.pop(1)
            elif mode == 'wide-region': head[3]['regions'][1][2] = 13
            elif mode == 'foreign-overlap':
                head.append(dict(name='foreign', count=1, filenames=['/src/example.rs'],
                                 regions=[copy.deepcopy(head[2]['regions'][1])]))
            elif mode == 'different-type':
                for owner in head: owner['name'] = owner['name'].replace('11StatusModel', '12AnotherModel')
            elif mode == 'swapped-siblings':
                for index in (2, 7):
                    head[index]['name'], head[index+2]['name'] = head[index+2]['name'], head[index]['name']
        for mode in ('constructor-only', 'poll-only', 'missing-poll', 'missing-sibling', 'foreign-copy',
                     'wrong-parent', 'duplicate-owner', 'foreign-file', 'changed-geometry', 'cold-subregion',
                     'disagreed-entry', 'cold-completion', 'missing-entry', 'wide-region', 'foreign-overlap',
                     'different-type', 'swapped-siblings', 'missing-fragment',
                     'cold-root', 'cold-sync', 'cold-sibling', 'missing-sync'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.nominal_async_callback_compare(lambda base, head: mutate(base, head, mode))

    def test_nominal_async_phase_preserves_one_matching_across_all_regions(self):
        def populate(base, head):
            for members in (base, head):
                for owner in members:
                    owner['count'] = 1
                    for region in owner['regions']: region[4] = 1
                members[3]['regions'][3][4] = 0
                members[8]['regions'][4][4] = 0
        self.nominal_async_callback_compare(populate)
        def redistribute(base, head):
            populate(base, head)
            head[3]['regions'][3][4] = 1
            head[8]['regions'][3][4] = 0
        with self.assertRaises(ValueError):
            self.nominal_async_callback_compare(redistribute)

    def test_nominal_async_phase_accepts_newly_executed_complete_copy(self):
        def execute(base, head):
            for owner in head[5:]:
                owner['count'] = 1
                for region in owner['regions']: region[4] = 1
        self.nominal_async_callback_compare(execute)

    def test_nominal_async_phase_cannot_borrow_identical_text_from_a_changed_call_context(self):
        with self.assertRaises(ValueError):
            self.nominal_async_callback_compare(context_change=True)

    def test_nominal_async_phase_obeys_shared_work_exhaustion_with_and_without_prepared_inventory(self):
        original = coverage.nominal_phase_fragment
        captured = []
        def record(*args):
            captured.append(args)
            return original(*args)
        with patch.object(coverage, 'nominal_phase_fragment', side_effect=record):
            self.nominal_async_callback_compare()
        self.assertTrue(captured)
        for cache in ({}, captured[-1][-1]):
            args = list(captured[-1])
            args[-2] = [0]
            args[-1] = cache
            with self.assertRaisesRegex(ValueError, 'work bound exceeded'):
                original(*args)
        self.nominal_async_callback_compare()

    def test_changed_callback_body_keeps_precise_parent_and_child_obligations(self):
        result = self.changed_callback_compare()
        self.assertEqual([result[key] for key in ('deleted_summary_found', 'deleted_summary_hit',
                                                 'deleted_mapped', 'deleted_mapped_hit')], [0, 0, 0, 0])
        proofs = result['positive_source_fragments']
        self.assertTrue(any(row.get('callback_fragments') for row in proofs))

    def test_changed_callback_accepts_move_closure(self):
        self.changed_callback_compare(callback_form='move ||')

    def test_changed_callback_accepts_header_region_ending_at_its_last_token(self):
        self.changed_callback_compare(header_end='token')

    def test_changed_callback_refuses_partial_duplicate_or_changed_header_regions(self):
        def mutate(owners, mode):
            for owner in (owners[0], owners[2]):
                if mode == 'duplicate':
                    owner['regions'].append(copy.deepcopy(owner['regions'][0]))
                else:
                    owner['regions'][0][3] -= 2 if mode == 'partial' else 1
        for mode in ('partial', 'duplicate', 'changed-geometry'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.changed_callback_compare(lambda owners: mutate(owners, mode))

    def test_changed_callback_refuses_boolean_or_and_async_closure(self):
        for form in ('ready ||', 'async ||', 'async move ||'):
            with self.subTest(form=form), self.assertRaises(ValueError):
                self.changed_callback_compare(callback_form=form)

    def test_changed_callback_body_refuses_cold_missing_or_aliased_owners(self):
        def mutate(owners, mode):
            if mode == 'cold-parent':
                owners[0]['count'] = owners[0]['regions'][0][4] = 0
            elif mode == 'cold-child':
                owners[1]['count'] = owners[1]['regions'][0][4] = 0
            elif mode == 'cold-call-prefix': owners[0]['regions'][2][4] = 0
            elif mode == 'cold-parent-setup': owners[0]['regions'][1][4] = 0
            elif mode == 'cold-child-work': owners[1]['regions'][2][4] = 0
            elif mode == 'missing-child': owners.pop(1)
            elif mode == 'duplicate-ordinal':
                extra = copy.deepcopy(owners[1])
                extra['name'] = extra['name'].replace('checked0B3_', 'checkeds_0B3_')
                owners.append(extra)
            elif mode == 'different-item':
                for owner in owners[:4]: owner['name'] = owner['name'].replace('s_7checked', 's0_7checked')
        for mode in ('cold-parent', 'cold-child', 'cold-call-prefix', 'cold-parent-setup', 'cold-child-work',
                     'missing-child', 'duplicate-ordinal', 'different-item'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.changed_callback_compare(lambda owners: mutate(owners, mode))
        with self.assertRaises(ValueError):
            self.changed_callback_compare(context_change=True)

    def test_changed_callback_fragments_require_one_joint_parent_child_matching(self):
        self.changed_callback_compare(joint=True)
        def split(owners):
            owners[1]['regions'][3][4] = 0
            owners[3]['regions'][3][4] = 1
        with self.assertRaises(ValueError):
            self.changed_callback_compare(mutation=split, joint=True)

    def test_rust_function_paths_preserve_identifier_disambiguators(self):
        symbol = '_RNvNtCs1_7example5testss_7checked'
        path = coverage.plain_rust_function_symbol(symbol)
        self.assertIsNotNone(path)
        self.assertEqual(path.identifiers, ('example', 'tests', 'checked'))
        self.assertEqual(path.disambiguators, ('', '', 's_'))
        self.assertEqual(path.identity, (('example', ''), ('tests', ''), ('checked', 's_')))
        other = coverage.plain_rust_function_symbol('_RNvNtCs2_7examples_5testss0_7checked')
        self.assertEqual(other.identifiers, path.identifiers)
        self.assertNotEqual(other.identity, path.identity)

    def test_rust_function_paths_keep_crate_copies_separate_from_item_identity(self):
        paths = [coverage.plain_rust_function_symbol(f'_RNvNtCs{number}_7example5testss_7checked')
                 for number in (1, 2)]
        self.assertTrue(all(path is not None for path in paths))
        self.assertEqual(paths[0].identity, paths[1].identity)

    def test_rust_function_paths_refuse_incomplete_or_instantiated_identifiers(self):
        for symbol in ('_RNvNtCs1_7example5testss7checked',
                       '_RNvNtCs1_7example5testss_7checkedC3foo',
                       '_RNvNtCs1_7example5testss_8checked'):
            with self.subTest(symbol=symbol):
                self.assertIsNone(coverage.plain_rust_function_symbol(symbol))

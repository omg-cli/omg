"""Line coverage checks for async fragments."""

import copy
from unittest import mock
from unittest.mock import patch

from .support import SourceComparison, coverage


class SourceAwareCoverageTests(SourceComparison):
    def test_owner_inventory_index_retains_canonical_suffix_aliases_and_complete_duplicates(self):
        first = dict(name='same', filenames=['/one/example.rs'])
        second = dict(name='same', filenames=['/two/other.rs'])
        owners = [first, second]
        files = {'/one/example.rs': 'canonical.rs', '/two/other.rs': 'other.rs'}
        index = coverage.index_compiled_owner_sources(owners, files, [20_000_000])
        self.assertEqual(index.inventories['example.rs'], (first,))
        self.assertEqual(index.inventories['canonical.rs'], (first,))
        self.assertEqual(index.inventories['one/example.rs'], (first,))
        self.assertEqual(index.name_counts['same'], 2)
        self.assertIs(index.owners, owners)
        self.assertIs(index.files, files)

    def test_cached_positive_inventory_avoids_whole_owner_rescans_with_identical_proof(self):
        original = coverage.positive_source_fragments
        class ObservedOwners(list):
            scans = 0
            def __iter__(self):
                self.scans += 1
                return super().__iter__()
        def compare(*arguments, **keywords):
            expected = original(*arguments, **keywords)
            current = list(arguments)
            current[5:7] = [ObservedOwners(value) for value in current[5:7]]
            groups = tuple(coverage._compiled_function_groups(current[0], current[5 + side],
                current[7 + side], current[1 + side], [20_000_000]) for side in (0, 1))
            indexes = tuple(coverage.index_compiled_owner_sources(current[5 + side], current[7 + side],
                [20_000_000]) for side in (0, 1))
            for owners in current[5:7]:
                owners.scans = 0
            observed = original(*current, **keywords, compiled_groups=groups, owner_indexes=indexes)
            self.assertEqual(observed, expected)
            self.assertEqual([owners.scans for owners in current[5:7]], [0, 0])
            return observed
        with patch.object(coverage, 'positive_source_fragments', side_effect=compare):
            self.async_positive_fragment_compare()

    def test_cached_positive_inventory_preserves_suffix_collisions_and_unrelated_duplicates(self):
        original = coverage.positive_source_fragments
        for mode in ('suffix-collision', 'unrelated-duplicate', 'incomplete-closed-inventory',
                     'different-owners', 'different-files', 'missing-query', 'appended-owner'):
            with self.subTest(mode=mode):
                def compare(*arguments, **keywords):
                    current = copy.deepcopy(list(arguments))
                    groups = [coverage._compiled_function_groups(current[0], current[5 + side],
                        current[7 + side], current[1 + side], [20_000_000]) for side in (0, 1)]
                    if mode in ('suffix-collision', 'unrelated-duplicate'):
                        owner = copy.deepcopy(current[6][0])
                        owner['filenames'] = ['/other/example.rs' if mode == 'suffix-collision'
                                              else '/other/unrelated.rs']
                        if mode == 'suffix-collision':
                            owner['name'] = 'different-owner'
                        current[6].append(owner)
                        current[8][owner['filenames'][0]] = 'different-canonical.rs'
                        with self.assertRaises(ValueError):
                            original(*current, **keywords, compiled_groups=groups)
                    if mode == 'incomplete-closed-inventory':
                        inventory, valid, names = groups[1]
                        groups[1] = (inventory[:-1], valid, names)
                    indexes = [coverage.index_compiled_owner_sources(current[5 + side], current[7 + side],
                        [20_000_000], {'elsewhere.rs'} if mode == 'missing-query' else {'example.rs'})
                        for side in (0, 1)]
                    if mode == 'different-owners':
                        current[6] = list(current[6])
                    elif mode == 'different-files':
                        current[8] = dict(current[8])
                    elif mode == 'appended-owner':
                        current[6].append(copy.deepcopy(current[6][0]))
                    return original(*current, **keywords, compiled_groups=groups, owner_indexes=indexes)
                with patch.object(coverage, 'positive_source_fragments', side_effect=compare):
                    with self.assertRaises(ValueError):
                        self.async_positive_fragment_compare()

    def test_owner_inventory_index_refuses_before_unadmitted_owner_traversal(self):
        class UnadmittedOwners(list):
            def __iter__(self):
                raise AssertionError('owner traversal before work admission')
        with self.assertRaisesRegex(ValueError, 'work bound exceeded'):
            coverage.index_compiled_owner_sources(UnadmittedOwners([{}]), {}, [0])

    def changed_async_arguments_compare(self, mutation=None, base_called=True, base_mutation=None):
        old = (b'async fn checked() {\n    enforce(\n        old_argument(),\n    );\n}\n'
               b'async fn retained() {\n    enforce(\n        old_argument(),\n    );\n}\n')
        new = old.replace(b'old_argument()', b'new_argument()', 1)
        def owners(base, head):
            for document, source in ((base, old), (head, new)):
                lines = source.decode().splitlines()
                document['data'][0]['functions'] = []
                for name, first in (('checked', 1), ('retained', 6)):
                    opening = lines[first - 1].index('{') + 1
                    for number in range(2):
                        parent = f'_RNvCs{number + 1}_7example{len(name)}{name}'
                        document['data'][0]['functions'].extend([
                            dict(name=parent, count=1, filenames=['/src/example.rs'],
                                 regions=[[first, 1, first, opening - 1, 1, 0, 0, 0]]),
                            dict(name='_RNC' + parent[2:] + '0B3_', count=1,
                                 filenames=['/src/example.rs'], regions=[
                                     [first, opening, first, opening + 1, 1, 0, 0, 0],
                                     *[[line, 1, line, len(lines[line - 1]) + 1, 1, 0, 0, 0]
                                       for line in range(first + 1, first + 5)]])])
            if mutation:
                mutation(head['data'][0]['functions'])
            if not base_called:
                for owner in base['data'][0]['functions'][:4]:
                    owner['count'] = 0
                    for region in owner['regions']:
                        region[4] = 0
            if base_mutation:
                base_mutation(base['data'][0]['functions'])
        return self.compare(before=[(line, 2 if base_called or line > 5 else 0) for line in range(1, 11)],
            after=[(line, 2) for line in range(1, 11)], mutate=owners,
            sources=({'example.rs': old}, {'example.rs': new}))

    def test_changed_async_arguments_keep_the_covered_call_obligation(self):
        result = self.changed_async_arguments_compare()
        self.assertEqual([result[key] for key in ('deleted_summary_found', 'deleted_summary_hit',
                                                 'deleted_mapped', 'deleted_mapped_hit')], [0, 0, 0, 0])
        self.assertTrue(result['positive_source_fragments'])

    def test_changed_async_arguments_preserve_previously_unexecuted_copies(self):
        result = self.changed_async_arguments_compare(base_called=False)
        self.assertEqual([result[key] for key in ('deleted_summary_found', 'deleted_summary_hit',
                                                 'deleted_mapped', 'deleted_mapped_hit')], [0, 0, 0, 0])
        self.assertTrue(result['positive_source_fragments'])

    def test_async_call_head_keeps_different_raw_annotations_distinct(self):
        def original(owners):
            for owner in (owners[1], owners[3]):
                owner['regions'].append([2, 5, 2, 12, 1, 0, 0, 0])
        def current(owners):
            for owner in (owners[1], owners[3]):
                owner['regions'][1][1:4] = [5, 2, 12]
        # Equal observed hit counts do not prove that two compiler counters
        # represent the same work. Preserve the refusal until identity is proved.
        with self.assertRaisesRegex(ValueError, r'example\.rs:2-2 -> 2-2'):
            self.changed_async_arguments_compare(current, base_mutation=original)

    def test_async_call_head_refuses_mixed_partial_or_punctuation_only_contributors(self):
        def extra(owners, mode):
            for owner in (owners[1], owners[3]):
                row = {'mixed': [2, 5, 2, 12, 0, 0, 0, 0],
                       'partial': [2, 6, 2, 12, 1, 0, 0, 0],
                       'punctuation': [2, 12, 2, 13, 1, 0, 0, 0]}[mode]
                owner['regions'].append(row)
        def current(owners):
            for owner in (owners[1], owners[3]):
                owner['regions'][1][1:4] = [5, 2, 12]
        for mode in ('mixed', 'partial', 'punctuation'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.changed_async_arguments_compare(current,
                    base_mutation=lambda owners: extra(owners, mode))

    def test_changed_async_arguments_cannot_borrow_phase_or_subexpression_hits(self):
        def mutate(owners, mode):
            if mode == 'cold-constructor': owners[0]['regions'][0][4] = 0
            elif mode == 'cold-call': owners[1]['regions'][1][4] = 0
            elif mode == 'cold-subexpression':
                for owner in (owners[1], owners[3]):
                    owner['regions'].append([2, 5, 2, 8, 0, 0, 0, 0])
            elif mode == 'missing-constructor': owners.pop(0)
            elif mode == 'missing-all-constructors':
                owners.pop(2); owners.pop(0)
            elif mode == 'unsupported-symbols':
                for number, owner in enumerate(owners[:4]):
                    owner['name'] = f'unsupported_owner_{number}'
        for mode in ('cold-constructor', 'cold-call', 'cold-subexpression', 'missing-constructor',
                     'missing-all-constructors', 'unsupported-symbols'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.changed_async_arguments_compare(lambda owners: mutate(owners, mode))

    def async_positive_fragment_compare(self, mutation=None, joint=False, inherent=False):
        old = ['async fn checked(', '    old: bool,', ') {',
               '    verify();', '    finish();', '}']
        new = [line.replace('old:', 'new:') for line in old]
        documents = []
        for side, source in enumerate((old, new)):
            owners = []
            for copy_number in range(2):
                parent = f'_RNvCs{copy_number + 1}_7example7checked'
                owners.extend([
                    dict(name=parent, count=1, filenames=['/src/example.rs'],
                         regions=[[1, 1, 3, 2, 1, 0, 0, 0]]),
                    dict(name='_RNC' + parent[2:] + '0B3_', count=1,
                         filenames=['/src/example.rs'], regions=[
                             [3, 3, 3, 4, 1, 0, 0, 0],
                             [4, 5, 4, 14, int(not joint or copy_number == 0), 0, 0, 0],
                             [5, 5, 5, 14, int(not joint or copy_number == 0), 0, 0, 0],
                             [6, 1, 6, 2, 1, 0, 0, 0]])])
            documents.append(owners)
        fragments = [(3, 4, 3, 4, (4,))]
        if joint:
            fragments.append((4, 5, 4, 5, (5,)))
        before = {4: 1 if joint else 2, 5: 1 if joint else 2}
        if inherent:
            new = old if joint else [line.replace('finish();', 'review();') for line in old]
            old, new = (['impl Manager {', *('    ' + line for line in source), '}']
                        for source in (old, new))
            for owners in documents:
                for owner in owners:
                    child = owner['name'].startswith('_RNC')
                    reference = 'B4_' if child else 'B2_'
                    owner['name'] = owner['name'].replace('NvC', 'NvMC').replace(
                        '7example7checked', f'7exampleNt{reference}7Manager7checked')
                    if child:
                        owner['name'] = owner['name'].removesuffix('B3_') + reference
                    for region in owner['regions']:
                        region[0] += 1; region[2] += 1
                        region[1] += 4; region[3] += 4
            fragments = [(a + 1, b + 1, c + 1, d + 1, tuple(line + 1 for line in lines))
                         for a, b, c, d, lines in fragments]
            before = {line + 1: count for line, count in before.items()}
        if mutation:
            mutation(documents)
        original = copy.deepcopy(documents)
        phase_lines = dict(inherent_async_lines=((5,), (5,))) if inherent else {}
        try:
            return coverage.positive_source_fragments('example.rs', old, new, before, before.copy(), *documents,
                {'/src/example.rs': 'example.rs'}, {'/src/example.rs': 'example.rs'}, fragments, **phase_lines)
        finally:
            self.assertEqual(documents, original, 'phase proof must preserve the raw producer evidence')

    def test_async_positive_fragment_preserves_distinct_constructor_and_body_copies(self):
        pairs, receipts = self.async_positive_fragment_compare()
        self.assertEqual(pairs, {4: 4})
        self.assertEqual(receipts[0]['instances'], 2)
        self.assertEqual(len(receipts[0]['async_copies']['base']), 2)
        self.assertEqual(len(receipts[0]['async_copies']['head']), 2)

    def test_inherent_async_fragment_preserves_both_phases_of_each_compiled_copy(self):
        pairs, receipts = self.async_positive_fragment_compare(inherent=True)
        self.assertEqual(pairs, {5: 5})
        self.assertEqual(receipts[0]['instances'], 2)
        self.assertEqual(len(receipts[0]['async_copies']['head']), 2)

    def test_inherent_async_fragment_refuses_unbound_or_cold_evidence(self):
        def change(owners, mode):
            head = owners[1]
            if mode == 'foreign-type':
                head[1]['name'] = head[1]['name'].replace('Manager', 'Another')
            elif mode == 'foreign-copy':
                head[1]['name'] = head[1]['name'].replace('Cs1_', 'Cs3_')
            elif mode == 'same-copy-different-spelling':
                head[2]['name'] = head[0]['name'].replace('B2_', 'Cs1_7example')
            elif mode == 'cold-constructor':
                head[0]['regions'][0][4] = 0
            elif mode == 'cold-body':
                head[1]['regions'][1][4] = 0
            elif mode == 'missing-body':
                head.pop(1)
            else:
                head.append(copy.deepcopy(head[1]))
        for mode in ('foreign-type', 'foreign-copy', 'same-copy-different-spelling', 'cold-constructor', 'cold-body',
                     'missing-body', 'duplicate-body'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.async_positive_fragment_compare(lambda owners: change(owners, mode), inherent=True)

    def test_inherent_async_retains_execution_within_matching_copy_identities(self):
        def move_hits(owners):
            owners[1][1]['regions'][1][4] = owners[1][1]['regions'][2][4] = 0
            owners[1][3]['regions'][1][4] = owners[1][3]['regions'][2][4] = 1
        pairs, _ = self.async_positive_fragment_compare(joint=True, inherent=True)
        self.assertEqual(pairs, {5: 5, 6: 6})
        with self.assertRaisesRegex(ValueError, 'Ambiguous unchanged'):
            self.async_positive_fragment_compare(move_hits, joint=True, inherent=True)

    def guarded_async_compare(self, mutation=None, modules=('tests',), feature_guard=True,
                              joint=False, exhausted=False):
        original = coverage.positive_source_fragments
        def scoped(name, old, new, before, after, base, head, base_files, head_files, fragments):
            prefix = []
            for depth, module in enumerate(modules):
                if depth == 0:
                    prefix.append('#[cfg(test)]')
                prefix.append('    ' * depth + f'mod {module} {{')
            indent = '    ' * len(modules)
            if feature_guard:
                prefix.append(indent + '#[cfg(feature = "arch")]')
            shift = len(prefix)
            sources = [prefix + [indent + line for line in source]
                       + ['    ' * depth + '}' for depth in reversed(range(len(modules)))]
                       for source in (old, new)]
            documents = copy.deepcopy([base, head])
            for owners in documents:
                for owner in owners:
                    owner['name'] = owner['name'].replace('NvCs', 'Nv' + 'Nt' * len(modules) + 'Cs')
                    owner['name'] = owner['name'].replace('7example7checked', '7example'
                        + ''.join(f'{len(module)}{module}' for module in modules) + '7checked')
                    if owner['name'].endswith('B3_'):
                        owner['name'] = owner['name'][:-3] + 'B' + str(3 + 2 * len(modules)) + '_'
                    for row in owner['regions']:
                        row[0] += shift; row[2] += shift
                        row[1] += len(indent); row[3] += len(indent)
            if mutation:
                mutation(sources, documents)
            mapped = [{line + shift: count for line, count in counts.items()} for counts in (before, after)]
            pending = [(a+shift, b+shift, c+shift, d+shift, [line+shift for line in lines])
                       for a, b, c, d, lines in fragments]
            return original(name, *sources, *mapped, *documents, base_files, head_files, pending,
                            work=[0] if exhausted else None)
        with patch.object(coverage, 'positive_source_fragments', side_effect=scoped):
            return self.async_positive_fragment_compare(joint=joint)

    def test_guarded_async_functions_bind_module_and_feature_context(self):
        for modules, guard in (((), True), (('tests',), True), (('tests',), False),
                               (('outer', 'tests'), True)):
            with self.subTest(modules=modules, feature_guard=guard):
                pairs, receipts = self.guarded_async_compare(modules=modules, feature_guard=guard)
                self.assertEqual(len(pairs), 1)
                self.assertEqual(len(receipts[0]['async_copies']['base']), 2)
                self.assertEqual(len(receipts[0]['async_copies']['head']), 2)
        def test_guard(sources, documents):
            for source in sources:
                source[:] = [line.replace('#[cfg(feature = "arch")]', '#[cfg(test)]') for line in source]
        pairs, _ = self.guarded_async_compare(test_guard, modules=())
        self.assertEqual(len(pairs), 1)

    def test_guarded_async_functions_refuse_changed_guards_and_foreign_modules(self):
        def mutate(sources, documents, mode):
            replacements = {
                'feature': ('#[cfg(feature = "arch")]', '#[cfg(feature = "debian")]'),
                'module-guard': ('#[cfg(test)]', '#[cfg(feature = "arch")]'),
                'duplicate-module-guard': ('#[cfg(test)]', '#[cfg(test)] #[cfg(test)]'),
                'module': ('mod tests {', 'mod other {'),
                'attribute': ('#[cfg(feature = "arch")]', '#[trace]'),
                'cfg-attribute-macro': ('#[cfg(feature = "arch")]', '#[cfg_attr(feature = "arch", trace)]'),
            }
            if mode in replacements:
                old, new = replacements[mode]
                sources[1][:] = [line.replace(old, new) for line in sources[1]]
            else:
                for owner in documents[1]:
                    owner['name'] = owner['name'].replace('5tests', '5other')
        for mode in ('feature', 'module-guard', 'duplicate-module-guard', 'module', 'attribute',
                     'cfg-attribute-macro', 'raw-module'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.guarded_async_compare(lambda sources, documents: mutate(sources, documents, mode))

    def test_guarded_async_functions_keep_every_constructor_and_poll_copy(self):
        def mutate(sources, documents, mode):
            owners = documents[1]
            if mode == 'missing-constructor':
                owners.pop(0)
            elif mode == 'missing-poll':
                owners.pop(1)
            elif mode == 'duplicate-poll':
                owners.append(copy.deepcopy(owners[1]))
            elif mode == 'cold-constructor':
                owners[0]['regions'][0][4] = 0
            else:
                owners[1]['regions'][0][4] = 0
        for mode in ('missing-constructor', 'missing-poll', 'duplicate-poll', 'cold-constructor', 'cold-poll'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.guarded_async_compare(lambda sources, documents: mutate(sources, documents, mode))

    def test_guarded_async_fragments_require_one_joint_copy_matching(self):
        pairs, _ = self.guarded_async_compare(joint=True)
        self.assertEqual(len(pairs), 2)
        def split(sources, documents):
            documents[1][1]['regions'][2][4] = 0
            documents[1][3]['regions'][2][4] = 1
        with self.assertRaises(ValueError):
            self.guarded_async_compare(split, joint=True)

    def test_guarded_async_discovery_obeys_the_shared_work_budget(self):
        with self.assertRaisesRegex(ValueError, 'work bound exceeded'):
            self.guarded_async_compare(exhausted=True)

    def test_async_positive_fragment_refuses_incomplete_or_cold_phase_evidence(self):
        def mutate(owners, mode):
            head = owners[1]
            if mode == 'cold-constructor': head[0]['regions'][0][4] = 0
            elif mode == 'cold-body': head[1]['regions'][1][4] = 0
            elif mode == 'cold-poll-entry-with-hot-enclosing-region':
                head[1]['regions'][0][4] = 0
                for owner in (head[1], head[3]):
                    owner['regions'].append([3, 3, 6, 2, 1, 0, 0, 0])
            elif mode == 'cold-fragment-subexpression':
                for owner in (head[1], head[3]):
                    owner['regions'].append([4, 5, 4, 11, 0, 0, 0, 0])
            elif mode == 'missing-constructor': head.pop(0)
            elif mode == 'missing-body': head.pop(1)
            elif mode == 'foreign-file': head[1]['filenames'] = ['/src/elsewhere.rs']
            elif mode == 'multi-file': head[1]['filenames'].append('/src/elsewhere.rs')
            elif mode == 'unlinked-body': head[1]['name'] += 'x'
            elif mode == 'duplicate-body': head.append(copy.deepcopy(head[1]))
            elif mode == 'different-namespace':
                for owner in head: owner['name'] = owner['name'].replace('7example', '7another')
        for mode in ('cold-constructor', 'cold-body', 'cold-poll-entry-with-hot-enclosing-region',
                     'cold-fragment-subexpression',
                     'missing-constructor', 'missing-body',
                     'foreign-file', 'multi-file', 'unlinked-body', 'duplicate-body', 'different-namespace'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.async_positive_fragment_compare(lambda owners: mutate(owners, mode))

    def test_async_positive_fragments_require_one_joint_copy_matching(self):
        pairs, _ = self.async_positive_fragment_compare(joint=True)
        self.assertEqual(pairs, {4: 4, 5: 5})
        def split_hits(owners):
            owners[1][1]['regions'][2][4] = 0
            owners[1][3]['regions'][2][4] = 1
        with self.assertRaises(ValueError):
            self.async_positive_fragment_compare(split_hits, joint=True)

    def test_async_fragment_failure_identifies_the_fragment_being_checked(self):
        def change_second_fragment(owners):
            for owner in (owners[1][1], owners[1][3]):
                owner['regions'].append([5, 5, 5, 11, 0, 0, 0, 0])
        with self.assertRaisesRegex(ValueError, r'example\.rs:5-5 -> 5-5'):
            self.async_positive_fragment_compare(change_second_fragment, joint=True)

    def async_endpoint_compare(self, alternative_kind='else'):
        old = ['async fn checked(', '    old: bool,', ') {', '    if old {',
               '        verify();', '    }', '    finish();', '}']
        new = ['async fn checked(', '    new: bool,', ') {', '    if new {',
               '        verify();', '    }',
               '    {' if alternative_kind == 'block' else '    if new {', '        finish();',
               '    } else {' if alternative_kind == 'else' else '        // separate block',
               '        finish();', '    }', '}']
        owners = []
        for side, source in enumerate((old, new)):
            rows = []
            for copy_number in range(2):
                parent = f'_RNvCs{copy_number + 1}_7example7checked'
                rows.extend([
                    dict(name=parent, count=1, filenames=['/src/example.rs'],
                         regions=[[1, 1, 3, 2, 1, 0, 0, 0]]),
                    dict(name='_RNC' + parent[2:] + '0B3_', count=1,
                         filenames=['/src/example.rs'], regions=[
                             [3, 3, 3, 4, 1, 0, 0, 0],
                             *[[number, 1, number, len(text) + 1, 1, 0, 0, 0]
                               for number, text in enumerate(source, 1)
                               if number > 3 and not (side == 1 and number == 11)]])])
            owners.append(rows)
        return coverage.positive_source_fragments('example.rs', old, new, {6: 2}, {6: 2},
            *owners, {'/src/example.rs': 'example.rs'}, {'/src/example.rs': 'example.rs'},
            [(5, 6, 5, 6, (6,))])

    def test_async_endpoint_uses_its_lexical_control_owner(self):
        pairs, receipts = self.async_endpoint_compare()
        self.assertEqual(pairs, {6: 6})
        self.assertTrue(receipts[0]['async_endpoint_contexts'])

    def test_async_await_fragments_compare_their_immediate_call(self):
        source = ['async fn checked() {', '    let first = request', '        .send()',
                  '        .await', '        .done();', '    let second = first',
                  '        .decode()', '        .await', '        .done();', '}']
        filename = '/src/example.rs'
        files = {filename: 'example.rs'}
        def owners(crate, second_column):
            parent = f'_RNvCs{crate}_7example7checked'
            opening = source[0].index('{') + 1
            return [dict(name=parent, count=1, filenames=[filename],
                         regions=[[1, 1, 1, opening - 1, 1, 0, 0, 0]]),
                    dict(name='_RNC' + parent[2:] + '0B3_', count=1, filenames=[filename],
                         regions=[[1, opening, 1, opening + 1, 1, 0, 0, 0],
                                  [4, 1, 4, 15, 1, 0, 0, 0],
                                  [8, second_column, 8, 15, 1, 0, 0, 0],
                                  [10, 1, 10, 2, 1, 0, 0, 0]])]
        def compare(head, target, head_owners):
            return coverage.positive_source_fragments('example.rs', source, head,
                {4: 1, 8: 1}, {4: 1, 8: 1}, owners(1, 9), head_owners, files, files,
                [(3, 4, target - 1, target, (4,))])
        pairs, receipts = compare(source, 4, owners(2, 9))
        self.assertEqual(pairs, {4: 4})
        self.assertEqual(receipts[0]['async_await_contexts'][1]['candidates'], [[4, 'send'], [8, 'decode']])
        with self.assertRaisesRegex(ValueError, 'Ambiguous unchanged'):
            compare(source, 8, owners(2, 1))
        with self.assertRaisesRegex(ValueError, 'Ambiguous unchanged'):
            compare([*source[:2], '        .publish()', *source[3:]], 4, owners(2, 9))

    def test_async_endpoint_keeps_unmapped_candidates_of_the_same_control_kind(self):
        with self.assertRaises(ValueError):
            self.async_endpoint_compare(alternative_kind='if')

    def test_async_endpoint_refuses_an_unclassified_alternative_owner(self):
        with self.assertRaises(ValueError):
            self.async_endpoint_compare(alternative_kind='block')

    def test_async_phase_discovery_obeys_the_existing_shared_work_bound(self):
        with self.assertRaisesRegex(ValueError, 'work bound exceeded'):
            coverage.compiled_async_function_groups('example.rs', [], {},
                ['async fn checked() {', '    verify();', '}'], work=[0])

    def test_async_phase_reuses_checked_source_owners_and_their_lexical_signature(self):
        source = ['async fn checked() {', '    verify();', '}']
        file = '/src/example.rs'
        opening = source[0].index('{')+1
        root = dict(name='_RNvCs1_7example7checked',count=1,filenames=[file],regions=[
            [1,1,1,opening-1,1,0,0,0]])
        child = dict(root,name='_RNC'+root['name'][2:]+'0B3_',regions=[
            [1,opening,1,opening+1,1,0,0,0], [2,5,2,11,0,0,0,0], [3,1,3,2,1,0,0,0]])
        owners = [root,child]
        files = {file:'example.rs'}
        expected = coverage.compiled_async_function_groups('example.rs',owners,files,source)
        self.assertEqual(len(expected),1)
        compiled = coverage._compiled_function_groups('example.rs',owners,files,source)
        with (mock.patch.object(coverage,'source_function_prefixes',wraps=coverage.source_function_prefixes) as parse,
              mock.patch.object(coverage,'source_owner_span',wraps=coverage.source_owner_span) as inspect):
            actual = coverage.compiled_async_function_groups('example.rs',compiled[0],files,source,
                compiled_groups=compiled)
        self.assertEqual(actual,expected)
        parse.assert_not_called()
        inspect.assert_not_called()
        self.assertEqual(coverage.compiled_async_function_groups('example.rs',owners,files,source,
            compiled_groups=compiled),{})

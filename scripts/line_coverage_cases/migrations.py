"""Line coverage checks for migrations."""

import copy
from unittest.mock import patch

from .support import SourceComparison, coverage


class SourceAwareCoverageTests(SourceComparison):
    def attribution_obligations(self, old, new, *, excluded=(), painted=(), callbacks=False,
                                parent_states=((1, 1), (1, 1)), child_states=None, mutation=None):
        sources = [source.splitlines() for source in (old, new)]
        counts = [{line: 1 for line in range(1, len(source) + 1) if line not in excluded}
                  for source in sources]
        for values in counts:
            values.update((line, 1) for line in painted)
        owners = []
        for side, source in enumerate(sources):
            members = []
            for copy, state in enumerate(parent_states[side]):
                parent = f'_RNvCs{copy + 1}_7example8retained'
                regions = [[line, 1, line, len(text) + 1, state, 0, 0, 0]
                           for line, text in enumerate(source, 1) if line not in excluded]
                members.append(dict(name=parent, filenames=['/src/example.rs'], regions=regions))
                if callbacks:
                    line = next(index for index, text in enumerate(source, 1) if 'verify_archive_signature' in text)
                    text = source[line - 1]; start = text.index('verify') + 1
                    child = (child_states or parent_states)[side][copy]
                    members.append(dict(name='_RNC' + parent[2:] + '0B3_', filenames=['/src/example.rs'],
                        regions=[[line, start, line, text.rindex(');') + 1, child, 0, 0, 0]]))
            owners.append(members)
        if mutation:
            mutation(owners, sources)
        work = [20_000_000]
        inventories = [coverage._construct_inventory(source, work) for source in sources]
        groups = [coverage._compiled_function_groups('example.rs', members,
            {'/src/example.rs': 'example.rs'}, source, work) for members, source in zip(owners, sources)]
        proposals = coverage._construct_replacements(*sources, work, compatible=lambda *args: True,
            inventories=inventories, deferred=True)[0]
        result = coverage.retained_replacement_obligations('example.rs', *sources, *counts,
            inventories, groups, proposals, work)
        return result

    def macro_literal_obligations(self, *, capture=False, mutate=None, rewrite=None):
        old = ('fn retained(key: &str) {\n'
               '    anyhow::bail!(\n'
               '        "Unknown key. \\\n'
               '         old explanation"\n'
               '    );\n'
               '}\n')
        if capture:
            old = old.replace('Unknown key.', "Unknown '{key}'.")
        new = old.replace('old explanation', 'new explanation')
        if rewrite:
            old, new = rewrite(old, new)
        return self.attribution_obligations(old, new, excluded=(3, 4, 5), painted=(3, 4, 5),
            parent_states=((1, 0), (1, 0)), mutation=mutate)

    def unmapped_record_field_obligations(self, field='enabled: false,', **kwargs):
        old = ('impl Model {\n    fn retained() -> Self {\n        old();\n        Self {\n'
               '            enabled: false,\n            value: checked(),\n        }\n    }\n}\n')
        old = old.replace('enabled: false,', field)
        new = old.replace('old();', 'replacement();')
        return self.attribution_obligations(old, new, excluded=(1, 5, 9), **kwargs)

    def test_unmapped_literal_record_field_preserves_covered_neighbors(self):
        for literal in ('false', 'true', '0', '91'):
            with self.subTest(literal=literal):
                pairs, receipts, _ = self.unmapped_record_field_obligations(f'enabled: {literal},')
                self.assertIn((6, 6), pairs.items())
                self.assertTrue(receipts)
                self.assertNotIn(5, pairs, 'an unmapped literal cannot earn mapped coverage credit')
                self.assertIn([5, 5], receipts[0]['non_executable_rows'])

    def test_unmapped_record_field_requires_a_bare_literal_and_no_mapping(self):
        for field in ('enabled: checked(),', 'enabled: enabled,', 'enabled: None,',
                      'enabled: { false },', 'enabled: false || true,'):
            with self.subTest(field=field):
                self.assertFalse(self.unmapped_record_field_obligations(field)[0])
        self.assertFalse(self.unmapped_record_field_obligations(painted=(5,))[0])

    def test_unmapped_record_field_refuses_foreign_ir_and_lost_neighbor_regions(self):
        def foreign(owners, sources):
            owners[1].append(dict(name='foreign', filenames=['/src/example.rs'],
                regions=[[5, 13, 5, 27, 0, 0, 0, 0]]))
        def missing(owners, sources):
            owners[1][0]['regions'] = [row for row in owners[1][0]['regions'] if row[0] != 6]
        def added(owners, sources):
            owners[1][0]['regions'].append([5, 13, 5, 27, 0, 0, 0, 0])
        for mutation in (foreign, missing, added):
            with self.subTest(mutation=mutation.__name__):
                self.assertFalse(self.unmapped_record_field_obligations(mutation=mutation)[0])
        def cold(owners, sources):
            for row in owners[1][0]['regions']:
                if row[0] == 6:
                    row[4] = 0
        with self.assertRaisesRegex(ValueError, 'lost compiled-copy coverage'):
            self.unmapped_record_field_obligations(mutation=cold)

    def test_qualified_macro_retains_head_and_associated_literal_paint(self):
        for capture in (False, True):
            with self.subTest(capture=capture):
                pairs, receipts, _ = self.macro_literal_obligations(capture=capture)
                self.assertIn((2, 2), pairs.items())
                self.assertIn([3, 3], receipts[0]['non_executable_rows'])

    def test_macro_literal_refuses_binding_fine_geometry_and_copy_changes(self):
        rewrites = (
            lambda old, new: (old, new.replace('key: &str', 'other: &str')),
            lambda old, new: (old, new.replace('key: &str', '(key, other): (&str, &str)')),
            lambda old, new: (old.replace('{\n', '{ let key = original();\n', 1),
                              new.replace('{\n', '{ let key = replacement();\n', 1)),
            lambda old, new: (old.replace('{\n', '{ let (key, _) = original();\n', 1),
                              new.replace('{\n', '{ let (key, _) = replacement();\n', 1)),
            lambda old, new: (old, new.replace('{\n', '{ use replacement as anyhow;\n', 1)),
            lambda old, new: (old, new.replace('{\n', '{ macro_rules! shadow { () => {} }\n', 1)),
            lambda old, new: (old, new.replace("'{key}'", "'{key:?}'")),
        )
        for rewrite in rewrites:
            with self.subTest(rewrite=rewrites.index(rewrite)):
                self.assertEqual(self.macro_literal_obligations(capture=True, rewrite=rewrite)[0], {})
        def foreign(owners, sources):
            owners[1].append(dict(name='foreign', filenames=['/src/example.rs'],
                regions=[[3, 9, 3, 18, 0, 0, 0, 0]]))
        def child(owners, sources):
            owners[1].append(dict(name='_RNCNvCs1_7example8retained0B3_', filenames=['/src/example.rs'],
                regions=[[3, 9, 3, 18, 0, 0, 0, 0]]))
        def added_fine(owners, sources):
            owners[1][0]['regions'].append([3, 9, 3, 18, 0, 0, 0, 0])
        for mutation in (foreign, child, added_fine):
            with self.subTest(mutation=mutation.__name__):
                self.assertEqual(self.macro_literal_obligations(mutate=mutation)[0], {})
        def swap(owners, sources):
            for copy, owner in enumerate(owners[1]):
                for region in owner['regions']:
                    if region[0] == 2:
                        region[4] = copy
        try:
            result = self.macro_literal_obligations(mutate=swap)
        except ValueError:
            pass
        else:
            self.assertEqual(result[0], {})

    def test_macro_literal_preserves_visible_extern_crate_bindings(self):
        body = ('fn retained(key: &str) {\n    anyhow::bail!(\n'
                '        "Unknown key. \\\n         old explanation"\n    );\n}\n')
        def proof(prefix, replacement, suffix=''):
            old = prefix + body + suffix
            new = replacement + body.replace('old explanation', 'new explanation') + suffix
            start = prefix.count('\n') + 1
            paint = tuple(start + offset for offset in (2, 3, 4))
            excluded = tuple(range(1, start)) + paint + tuple(range(start + 6, len(old.splitlines()) + 1))
            return self.attribution_obligations(old, new, excluded=excluded, painted=paint,
                parent_states=((1, 0), (1, 0)))
        declaration = 'extern crate original as anyhow;\n'
        changed = declaration.replace('original', 'replacement')
        with self.subTest(context='visible module binding changed'):
            self.assertEqual(proof(declaration, changed)[0], {})
        with self.subTest(context='visible module binding unchanged'):
            self.assertTrue(proof(declaration, declaration)[1])
        with self.subTest(context='ancestor module binding changed'):
            self.assertEqual(proof('mod scope {\n' + declaration,
                'mod scope {\n' + changed, '}\n')[0], {})
        with self.subTest(context='foreign module binding changed'):
            self.assertTrue(proof('mod foreign { ' + declaration.strip() + ' }\n',
                'mod foreign { ' + changed.strip() + ' }\n')[1])

    def test_macro_literal_cannot_hide_a_cold_runtime_argument(self):
        old = ('fn retained() {\n    anyhow::bail!(\n'
               '        "old message",\n        gate() && verify()\n    );\n}\n')
        new = old.replace('old message', 'new message')
        def cold(owners, sources):
            for side, members in enumerate(owners):
                for copy, owner in enumerate(members):
                    owner['regions'].append([4, 19, 4, 27, int(not(side == 1 and copy == 0)), 0, 0, 0])
        result = self.attribution_obligations(old, new, excluded=(3, 5), painted=(3, 5),
            parent_states=((1, 1), (1, 1)), mutation=cold)
        self.assertEqual(result[0], {})

    def test_replacement_obligations_ignore_only_tokenless_rows_without_any_ir(self):
        old = 'fn retained() {\n    // unchanged security explanation\n    old();\n    verified();\n}\n'
        new = old.replace('old();', 'new();')
        pairs, receipts, _ = self.attribution_obligations(old, new, excluded=(2,))
        self.assertIn((4, 4), pairs.items())
        self.assertTrue(receipts)
        painted = self.attribution_obligations(old, new, excluded=(2,), painted=(2,))
        self.assertIn((2, 2), painted[0].items())
        self.assertIn([2, 2], painted[1][0]['non_executable_rows'])
        def cold_comment_region(owners, sources):
            owners[1][0]['regions'][1][4] = 0
        with self.assertRaises(ValueError):
            self.attribution_obligations(old, new, mutation=cold_comment_region)
        for token in ('let text = r#"// unchanged security explanation"#;', 'real_macro!();'):
            with self.subTest(token=token):
                before = old.replace('// unchanged security explanation', token)
                result = self.attribution_obligations(before, before.replace('old();', 'new();'), excluded=(2,))
                self.assertEqual(result[0], {})

    def test_unmapped_else_separator_preserves_both_branch_obligations(self):
        old = ('fn retained(flag: bool) {\n    old();\n    if flag {\n        first();\n'
               '    } else {\n        second();\n    }\n    finish();\n}\n')
        new = old.replace('old();', 'replacement();')
        pairs, receipts, _ = self.attribution_obligations(old, new, excluded=(5,))
        self.assertIn((4, 4), pairs.items())
        self.assertIn((6, 6), pairs.items())
        self.assertNotIn(5, pairs)
        self.assertIn([5, 5], receipts[0]['non_executable_rows'])
        def cold(owners, sources):
            for row in owners[1][0]['regions']:
                if row[0] == 6:
                    row[4] = 0
        with self.assertRaisesRegex(ValueError, 'lost compiled-copy coverage'):
            self.attribution_obligations(old, new, excluded=(5,), mutation=cold)

    def test_replacement_obligations_attach_unchanged_callbacks_to_each_parent_copy(self):
        old = 'fn retained() {\n    old();\n    consume(|| verify_archive_signature());\n    finish();\n}\n'
        new = old.replace('old();', 'new();')
        pairs, receipts, _ = self.attribution_obligations(old, new, callbacks=True,
            parent_states=((1, 0), (1, 0)), child_states=((1, 0), (1, 0)))
        self.assertIn((3, 3), pairs.items())
        self.assertTrue(receipts)
        cold = self.attribution_obligations(old, new, callbacks=True,
            parent_states=((1, 0), (1, 0)), child_states=((0, 0), (0, 0)))
        self.assertTrue(cold[1])
        self.assertEqual(len(cold[1][0]['callback_capsule_sha256']), 1)
        macro = old.replace('verify_archive_signature()', 'verify_archive_signature(real_macro!())')
        self.assertEqual(self.attribution_obligations(macro, macro.replace('old();', 'new();'), callbacks=True)[0], {})
        outer_macro = old.replace('consume(', 'consume!(')
        self.assertEqual(self.attribution_obligations(outer_macro,
            outer_macro.replace('old();', 'new();'), callbacks=True)[0], {})
        with self.assertRaises(ValueError):
            self.attribution_obligations(old, new, callbacks=True,
                parent_states=((1, 0), (1, 0)), child_states=((1, 0), (0, 1)))
        def duplicate(owners, sources):
            owners[1].append(dict(owners[1][1]))
        def duplicate_ordinal(owners, sources):
            extra = copy.deepcopy(owners[1][1])
            extra['name'] = extra['name'].replace('retained0B3_', 'retaineds_0B3_')
            owners[1].append(extra)
        def wrong_parent(owners, sources):
            owners[1][1]['name'] = '_RNCNvCs9_7example8retained0B3_'
        duplicate_source = old.replace('    consume(|| verify_archive_signature());',
            '    consume(|| verify_archive_signature());\n    consume(|| verify_archive_signature());')
        self.assertEqual(self.attribution_obligations(duplicate_source,
            duplicate_source.replace('old();', 'new();'), callbacks=True)[0], {})
        for mutate in (duplicate, duplicate_ordinal, wrong_parent):
            with self.subTest(mutation=mutate.__name__):
                result = self.attribution_obligations(old, new, callbacks=True, mutation=mutate)
                self.assertEqual(result[0], {})

    def test_callback_capsules_preserve_item_disambiguators_and_namespace(self):
        old = 'fn retained() {\n    old();\n    consume(|| verify_archive_signature());\n    finish();\n}\n'
        new = old.replace('old();', 'new();')
        def identity(owners, sources, mode):
            for side, members in enumerate(owners):
                for owner in members:
                    if mode in ('stable', 'different-function'):
                        discriminator = 's0_' if mode == 'different-function' and side == 1 else 's_'
                        owner['name'] = owner['name'].replace('8retained', discriminator + '8retained')
                    else:
                        discriminator = 's_' if side == 1 else ''
                        owner['name'] = (owner['name'].replace('NvCs', 'NvNtCs')
                            .replace('_7example8retained', '_7example' + discriminator + '5tests8retained')
                            .replace('B3_', 'B5_'))
        pairs, receipts, _ = self.attribution_obligations(old, new, callbacks=True,
            mutation=lambda owners, sources: identity(owners, sources, 'stable'))
        self.assertIn((3, 3), pairs.items())
        self.assertTrue(receipts)
        for mode in ('different-function', 'different-module'):
            with self.subTest(mode=mode):
                result = self.attribution_obligations(old, new, callbacks=True,
                    mutation=lambda owners, sources: identity(owners, sources, mode))
                self.assertEqual(result[0], {})

    def test_repeated_statements_require_unique_ancestor_source_context(self):
        old = ('fn retained() {\n    for value in values {\n        if skip(value) {\n'
               '            continue;\n        }\n        if reject(value) {\n'
               '            continue;\n        }\n        old(value);\n    }\n}\n')
        new = old.replace('old(value)', 'new(value)')
        pairs, receipts, _ = self.attribution_obligations(old, new)
        self.assertIn((4, 4), pairs.items())
        self.assertIn((7, 7), pairs.items())
        self.assertTrue(receipts)
        duplicate = old.replace('reject(value)', 'skip(value)')
        self.assertEqual(self.attribution_obligations(duplicate, duplicate.replace('old(value)', 'new(value)'))[0], {})
        self.assertEqual(self.attribution_obligations(old, new.replace('skip(value)', 'unrelated(value)'))[0], {})
        def swapped_rows(owners, sources):
            for side, members in enumerate(owners):
                for copy, owner in enumerate(members):
                    for region in owner['regions']:
                        if region[0] in (4, 7):
                            states = ((1, 0), (0, 1)) if side == 0 else ((1, 1), (0, 0))
                            region[4] = states[region[0] == 7][copy]
        with self.assertRaises(ValueError):
            self.attribution_obligations(old, new, mutation=swapped_rows)

    def test_renamed_owner_retains_only_its_unique_capsule_and_proved_tail(self):
        receipt = self.renamed_capsule_compare()
        self.assertEqual([receipt[key] for key in ('deleted_summary_found', 'deleted_summary_hit',
                                                 'deleted_mapped', 'deleted_mapped_hit')], [0, 0, 0, 0])
        proofs = receipt['retained_replacement_obligations']
        pairs = [pair for row in proofs for pair in row['pairs']]
        self.assertTrue(all([line, line - 1] in pairs for line in range(4, 10)))
        self.assertIn(0, proofs[0]['base_instance_states'][0])
        self.assertEqual(proofs[0]['base_instance_states'], proofs[0]['head_instance_states'])

    def test_fully_covered_async_test_migration_retains_all_owner_trees(self):
        new = b'#[test]\nfn replacement() -> Result<()> {\n    use support::Value;\n    assert_eq!(\n        restored(),\n        expected()?\n    );\n    Ok(())\n}\n'
        receipt = self.renamed_capsule_compare(new_source=new, async_base=True)
        self.assertEqual([receipt[key] for key in ('deleted_summary_found', 'deleted_summary_hit',
                                                 'deleted_mapped', 'deleted_mapped_hit')], [0, 0, 0, 0])
        self.assertTrue(any(row.get('fully_covered_replacement_owners')
                            for row in receipt['retained_replacement_obligations']))

    def test_fully_covered_test_migration_refuses_missing_future_body(self):
        def missing(base, head):
            base['data'][0]['functions'].pop()
        new = b'#[test]\nfn replacement() -> Result<()> {\n    use support::Value;\n    assert_eq!(\n        restored(),\n        expected()?\n    );\n    Ok(())\n}\n'
        with self.assertRaises(ValueError):
            self.renamed_capsule_compare(new_source=new, async_base=True, mutate=missing)

    def test_fully_covered_test_migration_refuses_cold_or_foreign_copies(self):
        new = b'#[test]\nfn replacement() -> Result<()> {\n    use support::Value;\n    assert_eq!(\n        restored(),\n        expected()?\n    );\n    Ok(())\n}\n'
        def mutate(base, head, mode):
            future = base['data'][0]['functions'][1]
            current = head['data'][0]['functions'][0]
            if mode == 'cold-future-entry':
                future['count'] = 0
            elif mode == 'cold-future-region':
                future['regions'][-1][4] = 0
            elif mode == 'cold-head-entry':
                current['count'] = 0
            elif mode == 'cold-head-region':
                current['regions'][-1][4] = 0
            elif mode == 'foreign-item':
                future['name'] = future['name'].replace('s_8obsolete', 's0_8obsolete')
            elif mode == 'foreign-namespace':
                future['name'] = future['name'].replace('5tests', '5other')
            elif mode == 'foreign-crate-copy':
                future['name'] = future['name'].replace('Cs1_', 'Cs99_')
            elif mode == 'duplicate-future':
                base['data'][0]['functions'].append(copy.deepcopy(future))
        for mode in ('cold-future-entry', 'cold-future-region', 'cold-head-entry', 'cold-head-region',
                     'foreign-item', 'foreign-namespace', 'foreign-crate-copy', 'duplicate-future'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.renamed_capsule_compare(new_source=new, async_base=True,
                    mutate=lambda base, head: mutate(base, head, mode))

    def test_replacement_residuals_cannot_swap_matching_copies_per_row(self):
        with self.assertRaisesRegex(ValueError, 'Replacement residual lost compiled-copy coverage'):
            self.renamed_capsule_compare((((1, 0), (0, 1)), ((0, 0), (1, 1))))

    def test_renamed_capsule_does_not_authorize_a_cold_tail(self):
        def cold_tail(base, head):
            for region in head['data'][0]['functions'][0]['regions']:
                if region[0] == region[2] == 7:
                    region[4] = 0
        with self.assertRaisesRegex(ValueError, 'Replacement residual lost compiled-copy coverage'):
            self.renamed_capsule_compare((((1, 1), (1, 1)), ((1, 1), (1, 1))), mutate=cold_tail)

    def test_renamed_capsule_refuses_missing_copies_foreign_owners_and_changed_attributes(self):
        def partial(base, head):
            head['data'][0]['functions'].pop()
        def foreign(base, head):
            head['data'][0]['functions'].append(dict(name='foreign', filenames=['/src/example.rs'],
                regions=[[4, 9, 4, 19, 1, 0, 0, 0]]))
        def wrong_parent(base, head):
            head['data'][0]['functions'][0]['name'] = '_RNvNtCs1_7example5otherss_11replacement'
        for mutation in (partial, foreign, wrong_parent):
            with self.subTest(mutation=mutation.__name__), self.assertRaises(ValueError):
                self.renamed_capsule_compare((((1, 1), (1, 1)), ((1, 1), (1, 1))), mutate=mutation)
        changed = b'#[cfg(test)]\nfn replacement() -> Result<()> {\n    assert_eq!(\n        restored(),\n        expected()?\n    );\n    Ok(())\n}\n'
        with self.assertRaises(ValueError):
            self.renamed_capsule_compare(new_source=changed)

    def test_renamed_capsule_does_not_choose_one_of_duplicate_sources(self):
        duplicate = b'#[test]\nfn replacement() -> Result<()> {\n    assert_eq!(\n        restored(),\n        expected()?\n    );\n    Ok(())\n}\nfn unrelated() {\n    assert_eq!(\n        restored(),\n        expected()?\n    );\n}\n'
        def covered_foreign(base, head):
            lines = duplicate.decode().splitlines()
            head['data'][0]['functions'].append(dict(name='unrelated', filenames=['/src/example.rs'],
                regions=[[line, 1, line, len(lines[line - 1]) + 1, 1, 0, 0, 0]
                         for line in range(9, len(lines) + 1)]))
        with self.assertRaisesRegex(ValueError, 'Unproved retained execution'):
            self.renamed_capsule_compare(new_source=duplicate, mutate=covered_foreign)

    def test_replacement_witness_refuses_an_exhausted_shared_budget(self):
        original = coverage.retained_replacement_obligations
        def exhausted(*args, **kwargs):
            arguments = list(args)
            arguments[8] = [0]
            return original(*arguments, **kwargs)
        with patch.object(coverage, 'retained_replacement_obligations', side_effect=exhausted):
            with self.assertRaisesRegex(ValueError, 'work bound exceeded'):
                self.renamed_capsule_compare()

    def test_construct_budget_covers_multiline_index_growth(self):
        cases = [
            (['fn f() {'] + ['    let value = {'] * 8 + [''] * 2000
             + ['        one()'] + ['    };'] * 8 + ['}'], 1000),
            (['async fn f() {', '    match operation('] + [''] * 2000
             + ['    ).await {', '        Ok(value) => value,', '    };', '}'], 3000),
        ]
        for source, budget in cases:
            with self.subTest(budget=budget), self.assertRaisesRegex(ValueError, 'work bound exceeded'):
                coverage._construct_inventory(source, [budget])

    def test_removed_attributed_owner_does_not_identify_a_foreign_duplicate_setup(self):
        old = b'#[test]\nfn obsolete() {\n    let directory = prepare();\n    old(directory);\n}\nfn retained() {\n    let directory = prepare();\n    same(directory);\n}\n'
        new = old.replace(b'fn obsolete()', b'fn replacement()').replace(b'old(directory)', b'new(directory)')
        def owners(base, head):
            for document, source, first in ((base, old, 'obsolete'), (head, new, 'replacement')):
                lines = source.decode().splitlines()
                document['data'][0]['functions'] = [dict(name=name, filenames=['/src/example.rs'],
                    regions=[[line, 1, line, len(lines[line - 1]) + 1, 1, 0, 0, 0]
                             for line in range(start, end + 1)])
                    for name, start, end in ((first, 2, 5), ('retained', 6, 9))]
        rows = [(line, 1) for line in range(2, 10)]
        with self.assertRaises(ValueError):
            self.compare(before=rows, after=rows, mutate=owners,
                sources=({'example.rs': old}, {'example.rs': new}))
        ambiguous_sources = old, new
        old = old.replace(b'fn retained() {\n    let directory = prepare();',
                          b'fn retained() {\n    let directory = retained_setup();')
        new = old.replace(b'fn obsolete()', b'fn replacement()').replace(b'old(directory)', b'new(directory)')
        new = new.replace(b'let directory = prepare();', b'let directory = replacement_setup();')
        receipt = self.compare(before=rows, after=rows, mutate=owners,
            sources=({'example.rs': old}, {'example.rs': new}))
        self.assertEqual([receipt[key] for key in ('deleted_summary_found', 'deleted_summary_hit',
                                                 'deleted_mapped', 'deleted_mapped_hit')], [0, 0, 0, 0])
        self.assertIn(5, [row['base_line'] for row in receipt['source_replacements']])
        old, new = ambiguous_sources
        for moved in (b'fn moved() {\n    let directory = prepare();\n    old(directory);\n}\n',
                      b'fn moved() {\n    if guard() {\n        old(directory);\n    }\n}\n'):
            with self.subTest(moved=moved), self.assertRaises(ValueError):
                self.compare(before=rows, after=rows, mutate=owners,
                    sources=({'example.rs': old}, {'example.rs': new, 'moved.rs': moved}))

    def test_removed_owner_keeps_repeated_rich_work_in_its_original_scope(self):
        old = ['#[test]', 'fn obsolete() {', '    let directory = prepare();',
               '    old(directory);', '    old(directory);', '}', 'fn retained() {',
               '    let directory = prepare();', '    same(directory);', '}']
        new = [text.replace('obsolete', 'replacement').replace('old(directory)', 'new(directory)') for text in old]
        moved = ['fn moved() {', '    if guard() {', '        old(directory);', '    }', '}']
        inventories = [coverage._construct_inventory(source, [20_000_000]) for source in (new, moved)]
        def all_head():
            return (set().union(*(inventory[4] for inventory in inventories)),
                    set().union(*(inventory[5] for inventory in inventories)))
        with self.assertRaisesRegex(ValueError, 'Ambiguous unchanged work'):
            coverage._construct_replacements(old, new, [20_000_000], all_head,
                lambda line, target, kind: kind == 'owner' and line < 7 and target < 7)

    def formatting_closure_endpoint_compare(self, mutate=None, only_anchors=False):
        old = ['fn retained(input: &[Value]) -> std::fmt::Result {',
               '    for item in input {', '        if let Some(value) = item.value {',
               '            use_value(value)?;', '        }', '    }', '    Ok(())', '}']
        new = [old[0], '    let formatted = (|| -> std::fmt::Result {',
               '        for item in input {', '            if let Some(value) = item.value {',
               '                use_value(value)?;', '            }', '        }',
               '        Ok(())', '    })();', '    formatted', '}']
        inventory = {}
        for side, source, endpoint in (('base', old, 5), ('head', new, 6)):
            owners = []
            for instance in range(2):
                parent = f'_RNvCs{instance + 1}_7example8retained'
                owners.append(dict(name=parent, filenames=['/src/example.rs'],
                    regions=[[1, source[0].index('{') + 1, len(source), 2, instance, 0, 0, 0]]))
                column = len(source[endpoint - 1])
                row = [endpoint, column, endpoint, column + 1, instance, 0, 0, 0]
                if side == 'base':
                    owners[-1]['regions'].append(row)
                else:
                    owners.append(dict(name='_RNC' + parent[2:] + '0B3_',
                        filenames=['/src/example.rs'], count=instance,
                        regions=[[2, new[1].index('||') + 1, 9, 6, instance, 0, 0, 0],
                                 [2, new[1].index('{') + 1, 2, new[1].index('{') + 2, instance, 0, 0, 0], row]))
            inventory[side] = dict(source=source, owners=owners)
        if mutate:
            mutate(inventory)
        if only_anchors:
            return coverage.retained_construct_anchors('example.rs', inventory['base']['source'],
                inventory['head']['source'], {1: 1, 5: 1, 8: 1},
                {line: 1 for line in range(1, 12) if line != 7},
                inventory['base']['owners'], inventory['head']['owners'],
                {'/src/example.rs': 'example.rs'}, {'/src/example.rs': 'example.rs'})
        def owners(base, head):
            for document, side in ((base, 'base'), (head, 'head')):
                document['data'][0]['functions'] = inventory[side]['owners']
        return self.compare(before=[(1, 1), (5, 1), (8, 1)],
            after=[(line, 1) for line in range(1, 12) if line != 7], mutate=owners,
            sources=tuple({'example.rs': ('\n'.join(inventory[side]['source']) + '\n').encode()}
                          for side in ('base', 'head')))

    def test_formatting_closure_uses_the_identical_inner_construct_endpoint(self):
        receipt = self.formatting_closure_endpoint_compare()
        pairs = [pair for row in receipt['retained_constructs'] for pair in row['pairs']]
        self.assertIn([5, 6], pairs)

    def test_result_cleanup_binds_to_its_own_condition_and_compiled_copies(self):
        old = ['fn install_managed_blocking() -> Result<()> {',
               '    let outcome: Result<()> = run_install();',
               '    if let Err(error) = outcome {',
               '        pb.finish_and_clear();',
               '        let _ = fs::remove_dir_all(&staging_dir);',
               '        return Err(error);', '    }','    Ok(())','}']
        new = old[:2]+['']+old[2:]
        new[0] = 'fn install_managed_blocking(_receipt: &Receipt) -> Result<()> {'
        name = 'src/cli/tool.rs'; file = '/src/cli/tool.rs'; files = {file:name}
        def owner(shift, hits):
            return dict(name=f'_RNvNtNtCs{1+shift}_7omg_lib3cli4tool24install_managed_blocking',
                filenames=[file],count=hits,regions=[[1,1,1,3,hits,0,0,0],
                    *[[line+shift,col,line+shift,end,hits,0,0,0] for line,col,end in (
                        (3,16,21),(4,9,11),(5,17,34),(6,16,26),(7,5,6))],
                    [9+shift,1,9+shift,2,hits,0,0,0]])
        before = {line:1 for line in range(3,8)}; after = {line:1 for line in range(4,9)}
        def compare(source, compiled):
            return coverage.retained_construct_anchors(
                name, old, source, before, after, [owner(0,1)], [compiled], files, files)[0]
        self.assertEqual(compare(new, owner(1,1)), {line:line+1 for line in before})
        rebound = new[:1]+['    let outcome: Result<()> = other_install();']+new[2:]
        self.assertEqual(compare(rebound, owner(1,1)), {})
        foreign = owner(1,1)
        foreign['name'] = foreign['name'].replace('4tool', '4swap')
        self.assertEqual(compare(new, foreign), {})

    def test_formatting_closure_refuses_cold_children_and_foreign_contexts(self):
        def cold_child(value):
            child = value['head']['owners'][3]
            child['count'] = 0
            for row in child['regions']:
                row[4] = 0
        with self.assertRaisesRegex(ValueError, 'Retained construct lost compiled-copy coverage'):
            self.formatting_closure_endpoint_compare(mutate=cold_child, only_anchors=True)
        def duplicate_child(value):
            value['head']['owners'].append(copy.deepcopy(value['head']['owners'][3]))
        def foreign_context(value):
            value['head']['owners'][3]['name'] += 'C3foo'
        def changed_geometry(value):
            value['head']['owners'][3]['regions'][-1][0] -= 1
            value['head']['owners'][3]['regions'][-1][2] -= 1
        def owner_attribute(value):
            value['head']['source'].insert(0, '#[rewrite_capture]')
            for owner in value['head']['owners']:
                for row in owner['regions']:
                    row[0] += 1; row[2] += 1
        for mutate in (duplicate_child, foreign_context, changed_geometry, owner_attribute):
            with self.subTest(mutation=mutate.__name__):
                self.assertEqual(self.formatting_closure_endpoint_compare(
                    mutate=mutate, only_anchors=True), ({}, []))

    def test_moved_constructs_cannot_redistribute_work_between_compiled_copies(self):
        old = ['fn retained() -> std::fmt::Result {', '    if first() {',
               '        work_one();', '    }', '    if second() {', '        work_two();', '    }', '}']
        new = [old[0], '    let formatted = (|| -> std::fmt::Result {',
               *['    ' + text for text in old[1:7]], '        Ok(())', '    })();', '    formatted', '}']
        inventories = []
        for side, source, states in ((0, old, ((1, 0), (0, 1))), (1, new, ((0, 0), (1, 1)))):
            owners = []
            for instance, state in enumerate(states):
                parent = f'_RNvCs{instance + 1}_7example8retained'
                owner = dict(name=parent, filenames=['/src/example.rs'],
                    regions=[[1, source[0].index('{') + 1, len(source), 2, 1, 0, 0, 0]])
                owners.append(owner)
                if side:
                    owner = dict(name='_RNC' + parent[2:] + '0B3_', filenames=['/src/example.rs'], count=1,
                        regions=[[2, new[1].index('||') + 1, 10, 6, 1, 0, 0, 0],
                                 [2, new[1].index('{') + 1, 2, new[1].index('{') + 2, 1, 0, 0, 0]])
                    owners.append(owner)
                for start, count in zip((2 + side, 5 + side), state):
                    column = len(source[start - 1]) - len(source[start - 1].lstrip()) + 1
                    owner['regions'].append([start, column, start + 2, column + 1, count, 0, 0, 0])
            inventories.append(owners)
        with self.assertRaisesRegex(ValueError, 'Retained construct lost compiled-copy coverage'):
            coverage.retained_construct_anchors('example.rs', old, new,
                {line: 1 for line in range(1, len(old) + 1)},
                {line: 2 for line in range(1, len(new) + 1)}, *inventories,
                {'/src/example.rs': 'example.rs'}, {'/src/example.rs': 'example.rs'})

"""Line coverage checks for additions."""

import copy
from collections import Counter
from unittest import mock
from unittest.mock import patch

from .support import SourceComparison, coverage


class SourceAwareCoverageTests(SourceComparison):
    def default_trait_additions_compare(self, change=None):
        old = b'pub trait Backend {\n    fn index(&self) -> usize {\n        self.fetch()\n    }\n}\n'
        new = b'// Additional consumers of the same default.\n' + old
        def owner(role, crate, shift, count):
            name = f'_RNvYNtCs{crate}_3pkg{len(role)}{role}NtB4_7Backend5index'
            return dict(name=name, filenames=['/src/example.rs'], count=count,
                        regions=[[2+shift, 5, 2+shift, 30, count, 0, 0, 0],
                                 [3+shift, 9, 3+shift, 21, count, 0, 0, 0],
                                 [4+shift, 5, 4+shift, 6, count, 0, 0, 0]])
        def bind(base, head):
            base['data'][0]['functions'] = [owner('Alpha', '1', 0, 1), owner('Beta', '1', 0, 0)]
            candidates = [owner('Alpha', '2', 1, 1), owner('Beta', '2', 1, 0), owner('Gamma', '2', 1, 1)]
            if change == 'cold-new':
                candidates[1:] = [owner('Beta', '2', 1, 1), owner('Gamma', '2', 1, 0)]
            elif change == 'cold-retained':
                candidates[:2] = [owner('Alpha', '2', 1, 0), owner('Beta', '2', 1, 1)]
            elif change == 'lost-type':
                candidates[0] = owner('Delta', '2', 1, 1)
            elif change == 'unmapped-new':
                candidates[2]['regions'][1][4] = 0
            elif change == 'unknown-symbol':
                candidates[2]['name'] = 'foreign'
            head['data'][0]['functions'] = candidates
        if change == 'changed-body':
            new = new.replace(b'self.fetch()', b'self.query()')
        return self.compare(before=[(2,1),(3,1),(4,1)], after=[(3,2),(4,2),(5,2)],
                            mutate=bind, sources=({'example.rs': old}, {'example.rs': new}))

    def test_retained_default_trait_method_can_gain_a_fully_observed_type(self):
        receipt = self.default_trait_additions_compare()
        self.assertEqual(receipt['deleted_mapped'], 0)
        self.assertEqual(receipt['additive_trait_copies'][0]['pairs'], [[2,3],[3,4],[4,5]])

    def test_default_trait_additions_require_all_original_types_and_live_new_copies(self):
        for change in ('cold-new', 'cold-retained', 'lost-type', 'unmapped-new', 'unknown-symbol', 'changed-body'):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'complete compiled-copy'):
                self.default_trait_additions_compare(change)

    def path_reference_additions_compare(self, change=None):
        old = (b'impl Fixture {\n    pub fn new_in(distro: &str, dir: impl AsRef<Path>) -> Self {\n'
               b'        Self::build(distro, dir.as_ref().to_path_buf())\n    }\n}\n')
        shift = int(change != 'identical-source')
        new = b'// Another integration test uses this constructor.\n' + old if shift else old
        def owner(crate, instance, shift, count, argument='RNtNtCs7_3std4path4Path'):
            return dict(name=f'_RINvMs_NtCs{crate}_3pkg7exampleNtB5_7Fixture6new_in{argument}E{instance}',
                        filenames=['/src/example.rs'], count=count,
                        regions=[[2+shift, 5, 2+shift, 65, count, 0, 0, 0],
                                 [3+shift, 9, 3+shift, 56, count, 0, 0, 0],
                                 [4+shift, 5, 4+shift, 6, count, 0, 0, 0]])
        def bind(base, head):
            base['data'][0]['functions'] = [owner('1', 'Cs8_5alpha', 0, 1), owner('1', 'B7_', 0, 0, 'p')]
            candidates = [owner('2', 'Cs9_5alpha', shift, 1), owner('2', 'B7_', shift, 0, 'p'),
                          owner('2', 'Csa_4beta', shift, 1)]
            if change == 'lost-consumer':
                candidates[0]['name'] = candidates[0]['name'].replace('5alpha', '5gamma')
            elif change == 'lost-cold-root':
                candidates[1]['name'] = candidates[1]['name'].removesuffix('B7_') + 'Csb_5gamma'
            elif change == 'cold-added':
                candidates[2] = owner('2', 'Csa_4beta', 1, 0)
            elif change == 'changed-type':
                candidates[0]['name'] = candidates[0]['name'].replace('4PathE', '7PathBufE')
            elif change == 'foreign-type':
                candidates[2]['name'] = candidates[2]['name'].replace('3std4path4Path', '3abc4path4Path')
            elif change == 'foreign-impl':
                candidates[2]['name'] = candidates[2]['name'].replace('7Fixture', '7Foreign')
            elif change == 'foreign-std-copy':
                candidates[2]['name'] = candidates[2]['name'].replace('Cs7_3std', 'Cs8_3std')
            elif change == 'unknown-suffix':
                candidates[2]['name'] += '.llvm.1'
            elif change == 'duplicate-copy':
                candidates[2] = candidates[0]
            head['data'][0]['functions'] = candidates
        if change == 'changed-body':
            new = new.replace(b'Self::build', b'Self::apply')
        after = [(line+shift,1 if change=='cold-added' else 2) for line in range(2,5)]
        return self.compare(before=[(2, 1), (3, 1), (4, 1)], after=after,
                            mutate=bind, sources=({'example.rs': old}, {'example.rs': new}))

    def test_retained_path_constructor_can_gain_a_fully_observed_consumer(self):
        receipt = self.path_reference_additions_compare()
        self.assertEqual(receipt['deleted_mapped'], 0)
        self.assertEqual(receipt['additive_path_reference_copies'][0]['pairs'], [[2, 3], [3, 4], [4, 5]])

    def test_same_source_specialization_reuses_the_lexical_inventory(self):
        with patch.object(coverage,'_construct_inventory',wraps=coverage._construct_inventory) as inventory:
            receipt = self.path_reference_additions_compare('identical-source')
        self.assertEqual(receipt['additive_path_reference_copies'][0]['pairs'],[[2,2],[3,3],[4,4]])
        self.assertEqual(inventory.call_count,1)

    def test_path_constructor_addition_requires_every_original_copy_and_known_new_consumer(self):
        for change in ('lost-consumer', 'lost-cold-root', 'cold-added', 'changed-type', 'foreign-type',
                       'foreign-impl', 'foreign-std-copy', 'unknown-suffix', 'duplicate-copy', 'changed-body'):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'complete compiled-copy'):
                self.path_reference_additions_compare(change)

    def test_identical_source_parses_compiled_declarations_once(self):
        source = {'example.rs': b'fn retained() {\n    checked();\n}\n'}
        observed = [(1,1),(2,1),(3,1)]

        def owners(base, head):
            for document in (base,head):
                document['data'][0]['functions'] = [dict(name='retained', filenames=['/src/example.rs'],
                    count=1, regions=[[1,1,3,2,1,0,0,0]])]

        with mock.patch.object(coverage,'source_function_prefixes',wraps=coverage.source_function_prefixes) as parse:
            self.compare(before=observed,after=observed,mutate=owners,sources=(source,source))
        self.assertEqual(parse.call_count,1)

    def callback_prefix_compare(self, fault=None):
        filename = 'src/example.rs'
        old = b'fn query() -> Result<()> {\n    with_handle(|handle| {\n        prepare(handle)?;\n        Ok(collect(handle))\n    })\n}\n'
        new = old.replace(b'Ok(collect(handle))', b'collect(handle)')
        if fault == 'different-call':
            new = new.replace(b'with_handle(', b'other_handle(')

        def bind(base, head):
            for side, (document, source) in enumerate(((base, old), (head, new))):
                lines = source.decode().splitlines()
                document['data'][0]['files'][0]['expansions'] = []
                owners = []
                crates = (('1', '2'), ('3', '4'))[side]
                for instance, crate in enumerate(crates):
                    hits = int(instance == 0 or fault == 'split-execution')
                    root = f'_RNvNtCs{crate}_7omg_lib7example5query'
                    role = 's0_0B5_' if side and fault == 'changed-closure-role' else 's_0B5_'
                    callback = '_RNC' + root[2:] + role
                    start = lines[1].index('{') + 1
                    first, last = (hits, hits)
                    if fault == 'split-execution':
                        first = int(instance == 0)
                        last = int(instance == side)
                    owners.append(dict(name=root, filenames=['/src/' + filename], count=hits,
                        regions=[[1, 1, 1, len(lines[0]) + 1, hits, 0, 0, 0],
                                 [2, 5, 2, lines[1].index('(') + 1, hits, 0, 0, 0],
                                 [6, 1, 6, 2, hits, 0, 0, 0]]))
                    if not (side == 1 and fault == 'missing-copy' and not hits):
                        owners.append(dict(name=callback, filenames=['/src/' + filename], count=hits,
                            regions=[[2, start, 2, start + 1, hits, 0, 0, 0],
                                     [3, 9, 3, 16, first, 0, 0, 0],
                                     [3, 17, 3, 24 if fault == 'short-region' and side else 26, last, 0, 0, 0],
                                     [4, 9, 4, len(lines[3]) + 1, hits, 0, 0, 0],
                                     [5, 5, 5, 6, hits, 0, 0, 0]]))
                if side == 1 and fault == 'foreign-copy':
                    owners.append(dict(name='foreign', filenames=['/src/' + filename], count=0,
                                       regions=[[3, 9, 3, 26, 0, 0, 0, 0]]))
                document['data'][0]['functions'] = owners

        rows = [(line, 2 if fault == 'split-execution' and line != 3 else 1) for line in range(1, 7)]
        return self.compare(before=rows, after=rows, mutate=bind,
                            sources=({filename: old}, {filename: new}), filename=filename)

    def test_retains_the_first_statement_of_the_same_callback(self):
        receipt = self.callback_prefix_compare()
        self.assertEqual(receipt['retained_callback_statements'][0]['pairs'], [[2, 2], [3, 3], [5, 5]])
        self.assertEqual(receipt['deleted_mapped'], 0)

    def test_callback_statement_requires_complete_corresponding_copies(self):
        for fault in ('different-call', 'missing-copy', 'short-region', 'foreign-copy',
                      'changed-closure-role', 'split-execution'):
            with self.subTest(fault=fault), self.assertRaisesRegex(ValueError, 'Ambiguous unchanged work'):
                self.callback_prefix_compare(fault)

    def result_context_observations(self, fault=None):
        old = ['fn query() -> Result<()> {', '    for repo in repos() {',
               '        store.register(repo)', '            .with_context(|| {',
               '                describe(repo)', '            })?;', '    }', '    Ok(())', '}']
        new = old[:2] + ['        let database = store.register(repo)'] + old[3:6] + [
            '        database.set_usage()?;'] + old[6:]
        if fault == 'changed-receiver':
            new[2] = new[2].replace('store', 'other')
        if fault == 'changed-diagnostic':
            new[4] = new[4].replace('describe', 'rephrase')

        observations = []
        for side, source in enumerate((old, new)):
            def region(line, start, end, count=1):
                return [line, start, line, end, count, 0, 0, 0]

            parents, children = [], []
            call = source[2].index('register') + 1
            receiver = source[2].index('store' if fault != 'changed-receiver' or not side else 'other') + 1
            opening = source[3].index('{') + 1
            for copy in range(2):
                symbol = f'_RNvNtCs{side * 2 + copy + 1}_7omg_lib7example5query'
                rows = [region(1, 1, source[0].index('{') + 1), region(2, 5, 13),
                        region(3, receiver, receiver + 5), region(3, call, call + 8),
                        region(4, 14, 26), region(6, 15, 16, copy), region(len(source), 1, 2)]
                if side and fault != 'missing-binding-region':
                    start = source[2].index('database') + 1
                    rows.insert(2, region(3, start, start + 8))
                parent = dict(name=symbol, filenames=['/src/example.rs'], regions=rows, count=1)
                parents.append(parent)
                if side and fault == 'missing-cold-copy' and copy == 0:
                    continue
                children.append(dict(name='_RNC' + symbol[2:] + '0B5_', filenames=parent['filenames'],
                    regions=[region(4, opening, opening + 1, copy), region(5, 17, 31, copy),
                             region(6, 13, 14, copy)], count=copy))
            owners = parents + children
            observations.append(coverage.zero_arg_callback_fragment(
                source, (1, len(source), parents), owners, Counter(owner['name'] for owner in owners),
                4, 4, coverage._construct_inventory(source, [1_000_000]), [1_000_000]))
        return observations

    def test_result_binding_keeps_the_same_context_callback(self):
        previous, current = self.result_context_observations()
        self.assertEqual(current.witness['kind'], 'result-context-callback-fragment')
        self.assertEqual(previous.signature, current.signature)
        self.assertEqual(previous.states, current.states)
        self.assertEqual(current.line_states, ((1,), (1,)))

    def test_result_binding_cannot_substitute_another_callback_or_drop_a_copy(self):
        for fault in ('changed-receiver', 'changed-diagnostic', 'missing-cold-copy', 'missing-binding-region'):
            with self.subTest(fault=fault):
                previous, current = self.result_context_observations(fault)
                self.assertTrue(current is None or previous.signature != current.signature)

    def callback_after_diagnostic_observation(self, diagnostic, *, expansions=()):
        source = [
            'fn verify(path: &Path) -> Result<()> {',
            '    check_cache(path).with_context(|| {',
            '        ' + diagnostic,
            '    })?;',
            '    if let Some(parent) = path.parent() {',
            '        make_directory(parent).with_context(|| {',
            '            format!("Invalid log parent {}", parent.display())',
            '        })?;',
            '    }',
            '    Ok(())',
            '}',
        ]
        opening = source[5].index('{') + 1
        parent = dict(name='_RNvNtCs1_7omg_lib7example6verify', filenames=['/src/example.rs'],
                      count=1, regions=[[1, 1, 1, source[0].index('{') + 1, 1, 0, 0, 0],
                                        [2, 5, 2, 34, 1, 0, 0, 0], [5, 5, 5, 41, 1, 0, 0, 0],
                                        [6, 9, 6, opening, 1, 0, 0, 0], [11, 1, 11, 2, 1, 0, 0, 0]])
        child = dict(name='_RNC' + parent['name'][2:] + 's_0B5_', filenames=parent['filenames'],
                     count=0, regions=[[6, opening, 6, opening + 1, 0, 0, 0, 0],
                                       [7, 13, 7, 72, 0, 0, 0, 0], [8, 9, 8, 10, 0, 0, 0, 0]])
        return coverage.zero_arg_callback_fragment(
            source, (1, len(source), [parent]), [parent, child], Counter([parent['name'], child['name']]),
            6, 6, coverage._construct_inventory(source, [1_000_000]), [1_000_000], expansions=expansions)

    def test_callback_after_format_diagnostic_retains_exact_compiler_state(self):
        proof = self.callback_after_diagnostic_observation('format!("Invalid cache {}", path.display())')
        self.assertEqual(proof.line_states, ((1,),))
        self.assertEqual(proof.witness['owners'][0]['child_entry'], 0)
        edited = self.callback_after_diagnostic_observation('format!("Unusable path {}", path.display())')
        self.assertNotEqual(proof.signature, edited.signature)

    def test_prior_diagnostic_must_be_a_plain_format_callback_without_expansions(self):
        for diagnostic, expansions in [
            ('bail!("Invalid cache")', ()),
            ('format!("{}", other!())', ()),
            ('format!("Invalid cache"); check_more()', ()),
            ('format!("Invalid cache")', ('unexpected expansion',)),
        ]:
            with self.subTest(diagnostic=diagnostic, expansions=expansions):
                self.assertIsNone(self.callback_after_diagnostic_observation(diagnostic, expansions=expansions))

    def guarded_context_observation(self, side, *, optional=False, fault=None):
        prelude = ['    resolve().with_context(|| format!("unavailable"))?;'] if side else []
        guard = 'if let Some(path) = paths.parent()' if optional else 'for path in &paths'
        initializer = 'alternate()?' if fault == 'changed-initializer' else 'configured()?'
        diagnostic = '"changed"' if fault == 'changed-diagnostic' else '"missing"'
        source = [
            'fn verify() -> Result<()> {', *prelude,
            f'    let paths = {initializer};',
            f'    {guard} {{',
            '        fs::create(path).with_context(|| {',
            f'            format!({diagnostic})',
            '        })?;',
            '    }',
            '    Ok(())',
            '}',
        ]
        anchor = len(prelude) + 2
        call = anchor + 2
        opening = source[call - 1].index('{') + 1
        def region(line, start, end, count=1):
            return [line, start, line, end, count, 0, 0, 0]
        parents, children = [], []
        for copy in range(2):
            name = f'_RNvNtCs{side * 2 + copy + 1}_7omg_lib7example6verify'
            parent = dict(name=name, filenames=['/src/example.rs'], count=1, regions=[
                region(1, 1, source[0].index('{') + 1), region(anchor, 9, 14),
                region(anchor + 1, 5, 9, int(fault != 'lost-guard')),
                region(call, 9, opening), region(len(source), 1, 2),
            ])
            parents.append(parent)
            if fault == 'missing-cold-copy' and copy == 0:
                continue
            role = 's_0B5_' if side else '0B5_'
            children.append(dict(name='_RNC' + name[2:] + role, filenames=parent['filenames'],
                count=copy, regions=[region(call, opening, opening + 1, copy),
                    region(call + 1, 13, len(source[call]) + 1, copy),
                    region(call + 2, 9, 10, copy)]))
        owners = parents + children
        if fault == 'foreign-copy':
            owners.append(dict(name='foreign', filenames=['/src/example.rs'], count=1,
                               regions=[region(call, 9, 10)]))
        return coverage.zero_arg_callback_fragment(
            source, (1, len(source), parents), owners, Counter(owner['name'] for owner in owners),
            call, call, coverage._construct_inventory(source, [1_000_000]), [1_000_000],
            expansions=['unsupported'] if fault == 'macro-expansion' else [])

    def test_guarded_context_retains_compiled_execution_after_earlier_validation(self):
        for optional in (False, True):
            with self.subTest(optional=optional):
                old = self.guarded_context_observation(0, optional=optional)
                new = self.guarded_context_observation(1, optional=optional)
                self.assertIsNotNone(new, 'an earlier validation changed the callback ordinal')
                self.assertEqual(old.signature, new.signature)
                self.assertEqual(old.states, new.states)
                for fault in ('changed-initializer', 'changed-diagnostic', 'lost-guard', 'missing-cold-copy',
                              'foreign-copy', 'macro-expansion'):
                    with self.subTest(fault=fault):
                        changed = self.guarded_context_observation(1, optional=optional, fault=fault)
                        self.assertTrue(changed is None or (changed.signature, changed.states)
                                        != (old.signature, old.states))

    def test_added_files_are_covered_and_sorted_with_deletion_credit(self):
        added = {"z.rs": ([(1, 1), (2, 4)], (2, 2), b"a();\nb();\n"),
                 "a.rs": ([(1, 2)], (1, 1), b"a();\n")}
        self.assertEqual(self.compare_additions(additions=added), {
            "deleted_summary_found": 2, "deleted_summary_hit": 2,
            "deleted_mapped": 2, "deleted_mapped_hit": 2,
            "added_files": [{"file": "a.rs", "summary_found": 1, "summary_hit": 1, "mapped": 1, "mapped_hit": 1},
                            {"file": "z.rs", "summary_found": 2, "summary_hit": 2, "mapped": 2, "mapped_hit": 2}]})

    def test_addition_with_unchanged_common_file_uses_fast_path(self):
        rows = [(1, 1), (2, 0)]
        source = b"covered();\nuncovered();\n"
        result = self.compare_additions(before=rows, after=rows,
            old={"example.rs": source}, new={"example.rs": source})
        self.assertEqual(result, {"deleted_summary_found": 0, "deleted_summary_hit": 0,
            "deleted_mapped": 0, "deleted_mapped_hit": 0,
            "added_files": [{"file": "new.rs", "summary_found": 1, "summary_hit": 1,
                             "mapped": 1, "mapped_hit": 1}]})

    def test_empty_common_head_cannot_be_rescued_by_addition(self):
        for after in ([], [(1, 1)]):
            with self.subTest(after=after), self.assertRaisesRegex(ValueError, "No comparable common head"):
                self.compare_additions(after=after, summaries=((6, 4), (0, 0)))

    def test_added_file_requires_complete_independent_surfaces(self):
        for rows, summary, source, message in [
                ([(1, 1)], (2, 1), b"a();\n", "summary"),
                ([(1, 0)], (1, 1), b"a();\n", r"new.rs:1"),
                ([(2, 1)], (1, 1), b"a();\n", "source blob"),
                ([], (0, 0), b"", "Empty")]:
            with self.subTest(rows=rows, summary=summary), self.assertRaisesRegex(ValueError, message):
                self.compare_additions(additions={"new.rs": (rows, summary, source)})

    def test_added_file_must_not_exist_in_base_sources(self):
        old = {"example.rs": self.old_source, "new.rs": b"existing();\n"}
        with self.assertRaisesRegex(ValueError, "base source"):
            self.compare_additions(old=old)

    def test_added_owner_cannot_disguise_deletion(self):
        def reuse(br, hr, old, new, lcov):
            hr["data"][0]["functions"][-1]["name"] = "obsolete"
            return br, hr, old, new, lcov
        with self.assertRaisesRegex(ValueError, "retained or ambiguous"):
            self.compare_additions(mutate=reuse)

    def test_duplicate_added_owners_cannot_disguise_deletion(self):
        def reuse(br, hr, old, new, lcov):
            owner = hr["data"][0]["functions"][-1]
            owner["name"] = "obsolete"
            hr["data"][0]["functions"].append(copy.deepcopy(owner))
            return br, hr, old, new, lcov
        with self.assertRaisesRegex(ValueError, "retained or ambiguous"):
            self.compare_additions(mutate=reuse)

    def test_large_addition_cannot_mask_common_summary_or_mapping_regression(self):
        old = b"fn retained() {\n  obsolete_step();\n  keep();\n  untested();\n}\n"
        new = b"fn retained() {\n  replacement();\n  keep();\n  untested();\n}\n"
        additions = {"new.rs": ([(i, 1) for i in range(1, 101)], (100, 100), b"x();\n" * 100)}
        before = [(1, 1), (2, 1), (3, 1), (4, 0), (5, 0)]
        for summary, after, expected in [
                ((6, 3), before, "Line coverage decreased"),
                ((6, 4), [(1, 1), (3, 1), (4, 0), (5, 0)], "Mapped line coverage decreased")]:
            with self.subTest(summary=summary), self.assertRaisesRegex(ValueError, expected):
                self.compare_additions(before=before, after=after,
                    summaries=((6, 4), summary), additions=additions,
                    old={"example.rs": old}, new={"example.rs": new})

    def test_removed_coverage_file_is_refused_despite_addition(self):
        def remove(br, hr, old, new, lcov):
            hr["data"][0]["files"].pop(0)
            hr["data"][0]["functions"] = hr["data"][0]["functions"][1:]
            return br, hr, old, new, lcov[lcov.index("SF:/src/new.rs"):]
        with self.assertRaisesRegex(ValueError, "[Rr]emoved"):
            self.compare_additions(mutate=remove)

    def test_added_file_does_not_excuse_retained_loss_or_new_zero(self):
        with self.assertRaisesRegex(ValueError, "Retained covered line"):
            self.compare_additions(after=[(1, 0), (2, 1), (3, 1), (4, 1)])
        with self.assertRaisesRegex(ValueError, "New uncovered"):
            self.compare_additions(after=[(1, 1), (2, 1), (3, 1), (4, 1), (5, 0)],
                                   new={"example.rs": self.new_source + b"untested_new();\n"})

    def test_added_evidence_still_validates_metadata_and_counters(self):
        def change(kind):
            def mutate(br, hr, old, new, lcov):
                file = hr["data"][0]["files"][-1]
                if kind == "schema": hr["version"] = "0"
                if kind == "summary": file["summary"]["lines"]["covered"] = 0
                if kind == "missing": del new["new.rs"]
                if kind == "ambiguous": new["src/new.rs"] = b"x();\n"
                if kind == "section": hr["data"][0]["files"].pop()
                if kind == "json saturation": hr["data"][0]["functions"][-1]["regions"][0][4] = coverage.COUNTER_LIMIT
                if kind == "lcov saturation": lcov = lcov.replace("DA:1,1\nLF:1", f"DA:1,{coverage.COUNTER_LIMIT}\nLF:1")
                if kind == "malformed": lcov = lcov.replace("DA:1,1\nLF:1", "DA:1,-1\nLF:1")
                return br, hr, old, new, lcov
            return mutate
        for kind in ("schema", "summary", "missing", "ambiguous", "section", "json saturation", "lcov saturation", "malformed"):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                self.compare_additions(mutate=change(kind))

    def test_proven_covered_helper_deletion_preserves_both_surfaces(self):
        self.assertEqual(self.compare(), {"deleted_summary_found": 2, "deleted_summary_hit": 2,
                                        "deleted_mapped": 2, "deleted_mapped_hit": 2})

    def test_json_saturation_rejects_either_side_before_source_correspondence(self):
        for side in ('base', 'head'):
            for count in (9223372036854775807, 18446744073709551614):
                def saturate(base, head):
                    document = base if side == 'base' else head
                    document['data'][0]['functions'][0]['regions'][0][4] = count
                with self.subTest(side=side, count=count), self.assertRaisesRegex(
                        ValueError, rf'Invalid JSON region coverage counter \({side}\) at /src/example\.rs:'):
                    self.compare(mutate=saturate)

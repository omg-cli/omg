"""Line coverage checks for record forests."""

import copy
from collections import Counter

from .support import SourceComparison, coverage


class SourceAwareCoverageTests(SourceComparison):
    def retained_record_field_compare(self, head_counts=(1, 1), ancestor_counts=None,
                                      refinement_counts=None, base_refinement_counts=None):
        old = b'struct Config { name: String }\nimpl Config {\n    pub fn make(section: &str) -> Self {\n        Self {\n            name: section.to_string(),\n        }\n    }\n}\n'
        new = b'struct Config { name: String, enabled: bool }\nimpl Config {\n    pub fn make(section: &str) -> Self {\n        Self {\n            name: section.to_string(),\n            enabled: true,\n        }\n    }\n}\n'
        def owners(base, head):
            for document, source, last, counts in ((base, old, 7, (1, 1)),
                                                   (head, new, 8, head_counts)):
                lines = source.decode().splitlines()
                document['data'][0]['functions'] = [dict(
                    name=f'make_{instance}', filenames=['/src/example.rs'],
                    regions=[[3, lines[2].index('{') + 1, last, 6, count, 0, 0, 0]])
                    for instance, count in enumerate(counts)]
                if document is base and base_refinement_counts is not None:
                    for instance, function in enumerate(document['data'][0]['functions']):
                        function['regions'].append([5, 19, 5, 26,
                            base_refinement_counts[instance], 0, 0, 0])
                if document is head:
                    for instance, function in enumerate(document['data'][0]['functions']):
                        count = (counts if ancestor_counts is None else ancestor_counts)[instance]
                        function['regions'].append([4, 9, 7, 10, count, 0, 0, 0])
                        if refinement_counts is not None:
                            function['regions'].append([5, 19, 5, 26,
                                refinement_counts[instance], 0, 0, 0])
        return self.compare(before=[(line, 2) for line in range(3, 8)],
            after=[(line, sum(head_counts)) for line in range(3, 9)], mutate=owners,
            sources=({'example.rs': old}, {'example.rs': new}))

    def test_retained_record_field_preserves_execution_in_every_compiled_copy(self):
        receipt = self.retained_record_field_compare()
        self.assertEqual(receipt['deleted_mapped_hit'], 0)

    def test_retained_record_field_cannot_borrow_another_compiled_copy(self):
        with self.assertRaises(ValueError):
            self.retained_record_field_compare((2, 0))

    def test_retained_record_field_cannot_paint_a_cold_nested_region(self):
        with self.assertRaises(ValueError):
            self.retained_record_field_compare(ancestor_counts=(0, 2))

    def test_retained_record_field_permits_uniform_region_refinement(self):
        receipt = self.retained_record_field_compare(refinement_counts=(1, 1))
        self.assertEqual(receipt['deleted_mapped_hit'], 0)

    def test_retained_record_field_refinement_cannot_paint_a_cold_subexpression(self):
        with self.assertRaises(ValueError):
            self.retained_record_field_compare(refinement_counts=(0, 2))

    def test_retained_record_field_keeps_existing_cold_subexpression_obligations(self):
        receipt = self.retained_record_field_compare(refinement_counts=(0, 2),
                                                     base_refinement_counts=(0, 2))
        self.assertEqual(receipt['deleted_mapped_hit'], 0)

    def result_test_record_update_compare(self, fault=None):
        old = ['use other::Unused;', '#[cfg(test)]', 'mod tests {', '    #[test]',
               '    fn handoff() -> anyhow::Result<()> {', '        temp_env::with_var(',
               '            "TEST_ROOT",', '            Some(root()),',
               '            || -> anyhow::Result<()> {', '                let policy = Policy {',
               '                    names: vec!["fixture".into()],', '                };',
               '                assert!(admitted(&policy));', '                Ok(())',
               '            },', '        )', '    }', '}']
        new = old[:11] + ['                    ..Policy::default()'] + old[11:]
        new[0] = 'use other::Separate;' if fault != 'changed-binding' else 'use other::Policy;'
        documents = []
        for side, source in enumerate((old, new)):
            def slot(a, start, b, end, count=1):
                return [a, start, b, end, count, 0, 0, 0]
            root = f'_RNvNtNtCs{side+1}_7omg_lib7example5tests7handoff'
            child = '_RNC' + root[2:] + '0B7_'
            opening = source[8].index('{') + 1
            members = [dict(name=root, count=1, filenames=['/src/example.rs'], regions=[
                slot(5, 5, 5, source[4].index('{')+1), slot(6, 9, 6, 27),
                slot(17+side, 5, 17+side, 6)]),
                dict(name=child, count=1, filenames=['/src/example.rs'], regions=[
                    slot(9, opening, 9, opening+1), slot(10, 30, 12+side, 18),
                    slot(13+side, 17, 13+side, 39), slot(13+side, 40, 13+side, 41,
                        int(not (side and fault == 'lost-region'))),
                    slot(14+side, 17, 15+side, 14)])]
            if side and fault != 'missing-refinement':
                start = source[10].index('"fixture"') + 1
                members[1]['regions'].append(slot(11, start, 11, start+len('"fixture"')))
            documents.append(members)

        def owners(base, head):
            for document, members in zip((base, head), documents):
                document['data'][0]['functions'] = members
                document['data'][0]['files'][0].update(expansions=[], branches=[], mcdc_records=[])
        counts = []
        for members in documents:
            work = coverage._ObserverWork()
            counts.append(list(coverage._llvm22_rows(coverage._llvm22_segments(
                [row for owner in members for row in owner['regions']], work), work)))
        return self.compare(before=counts[0], after=counts[1], mutate=owners,
            sources=({'example.rs': ('\n'.join(old)+'\n').encode()},
                     {'example.rs': ('\n'.join(new)+'\n').encode()}))

    def test_result_test_record_update_preserves_closed_callback_forest(self):
        receipt = self.result_test_record_update_compare()
        proof, = [row for row in receipt['retained_replacement_obligations']
                  if row['kind'] == 'retained-record-update-forest']
        self.assertIn([9, 9], proof['pairs'])
        self.assertEqual(receipt['deleted_mapped_hit'], 0)
        for fault in ('changed-binding', 'missing-refinement', 'lost-region'):
            with self.subTest(fault=fault):
                with self.assertRaises(ValueError):
                    self.result_test_record_update_compare(fault)

    def test_unit_test_record_update_preserves_closed_root(self):
        def compare(fault=None):
            old = ['#[cfg(test)]', 'mod tests {', '    #[test]', '    fn handoff() {',
                   '        let policy = Policy {', '            end: vec!["last".to_string()],',
                   '        };', '        assert!(admitted(&policy));', '    }', '}']
            new = old[:6] + ['            ..Policy::default()'] + old[6:]
            documents = []
            for side, source in enumerate((old, new)):
                def slot(a, start, b, end, count=1):
                    return [a, start, b, end, count, 0, 0, 0]
                root = f'_RNvNtNtCs{side+1}_7omg_lib7example5tests7handoff'
                rows = [slot(4, 5, 4, source[3].index('{')+1), slot(5, 22, 7+side, 10),
                        slot(6, 23, 6, 27), slot(8+side, 9, 8+side, 34),
                        slot(8+side, 35, 8+side, 36, int(not (side and fault == 'lost-retained-hit'))),
                        slot(9+side, 5, 9+side, 6)]
                if side and fault != 'missing-refinement':
                    first = source[5].index('"last"')+1
                    rows.append(slot(6, first, 6, first+6, int(fault != 'unexecuted-refinement')))
                members = [dict(name=root, count=1, filenames=['/src/example.rs'], regions=rows)]
                if side and fault == 'foreign-owner':
                    members.append(dict(name='_RNC'+root[2:]+'0B7_', count=0,
                        filenames=['/src/example.rs'], regions=[slot(6, 23, 6, 27, 0)]))
                documents.append(members)

            def owners(base, head):
                for document, members in zip((base, head), documents):
                    document['data'][0]['functions'] = members
                    document['data'][0]['files'][0].update(expansions=[], branches=[], mcdc_records=[])
            counts = []
            for members in documents:
                work = coverage._ObserverWork()
                counts.append(list(coverage._llvm22_rows(coverage._llvm22_segments(
                    [row for owner in members for row in owner['regions']], work), work)))
            return self.compare(before=counts[0], after=counts[1], mutate=owners,
                sources=({'example.rs': ('\n'.join(old)+'\n').encode()},
                         {'example.rs': ('\n'.join(new)+'\n').encode()}))

        receipt = compare()
        proof, = [row for row in receipt['retained_replacement_obligations']
                  if row.get('kind') == 'retained-record-update-forest']
        self.assertIn([5, 5], proof['pairs'])
        self.assertIn([7, 8], proof['pairs'])
        self.assertEqual(receipt['deleted_mapped_hit'], 0)
        self.assertFalse(any(row.get('kind') == 'retained-record-update-forest'
                             for row in compare('missing-refinement')['retained_replacement_obligations']))
        for fault in ('unexecuted-refinement', 'lost-retained-hit', 'foreign-owner'):
            with self.subTest(fault=fault):
                with self.assertRaises(ValueError):
                    compare(fault)

    def test_result_test_coverage_binds_the_environment_callback_and_assertion_entries(self):
        source = ['#[cfg(test)]', 'mod tests {', '    #[test]',
                  '    fn handoff() -> anyhow::Result<()> {', '        temp_env::with_var(',
                  '            "TEST_ROOT",', '            Some(root()),',
                  '            || -> anyhow::Result<()> {', '                assert!(',
                  '                    admitted()', '                );', '                Ok(())',
                  '            },', '        )', '    }', '}']
        root_name = '_RNvNtNtCs1_7omg_lib7example5tests7handoff'
        file = '/src/example.rs'
        root = dict(name=root_name, count=2, filenames=[file], regions=[
            [4,5,4,source[3].index('{')+1,2,0,0,0], [15,5,15,6,2,0,0,0]])
        opening = source[7].index('{')+1
        child = dict(name='_RNC'+root_name[2:]+'0B7_', count=1, filenames=[file], regions=[
            [8,opening,8,opening+1,1,0,0,0], [9,17,9,24,1,0,0,0], [13,13,13,14,1,0,0,0]])

        def observe(line, texts=source, owner=child):
            return coverage.zero_arg_callback_fragment(texts, (4,15,[root]), [root,owner],
                {root['name']:1,owner['name']:1}, line, line, coverage._construct_inventory(texts,[1_000_000]),
                [1_000_000], environment_test=True)

        for line in (8,9):
            self.assertEqual(observe(line).line_states, ((1,),))
        self.assertIsNone(observe(10))
        wrong_extent = copy.deepcopy(child)
        wrong_extent['regions'][1][3] += 1
        self.assertIsNone(observe(9, owner=wrong_extent))
        foreign_owner = dict(child, name=child['name'].replace('7handoff','7unknown'))
        self.assertIsNone(observe(9, owner=foreign_owner))
        changed = source[:4] + ['        temp_env::different('] + source[5:]
        self.assertIsNone(observe(8, texts=changed))

    def test_initial_async_test_record_requires_its_own_eager_body_counters(self):
        source = ['#[cfg(test)]', 'mod tests {', '    #[tokio::test]',
                  '    async fn verify() -> anyhow::Result<()> {',
                  '        use fixture::Spare;', '        let policy = Policy {',
                  '            grade: Grade::Verified,', '            ..Policy::default()',
                  '        };', '        Ok(())', '    }', '}']
        declaration = source[3]
        opening = declaration.index('{')+1
        root = dict(name='_RNvNtNtCs1_7omg_lib7example5tests6verify',
                    filenames=['/src/example.rs'], count=1, regions=[
                        [4,11,4,opening-1,1,0,0,0], [11,5,11,6,1,0,0,0]])
        child = dict(root, name='_RNC'+root['name'][2:]+'0B7_', regions=[
            [4,opening,4,opening+1,1,0,0,0], [6,13,6,19,1,0,0,0], [6,22,9,10,1,0,0,0]])

        def observe(lines=source, owners=(root,child)):
            return coverage.initial_async_test_record('src/example.rs', lines, dict.fromkeys(range(6,10),1),
                (4,11,[root]), owners, Counter(owner['name'] for owner in owners),
                coverage._construct_inventory(lines,[1_000_000]), 6, 9, [1_000_000])

        self.assertEqual(observe()[1]['regions'], child['regions'][1:])
        rebound = source[:4] + ['        use fixture::Policy;'] + source[5:]
        self.assertIsNone(observe(lines=rebound))
        cold = copy.deepcopy(child)
        cold['regions'][2][4] = 0
        self.assertIsNone(observe(owners=(root,cold)))
        extra = dict(root, name='unexpected', regions=[child['regions'][1]])
        self.assertIsNone(observe(owners=(root,child,extra)))

    def test_async_test_expected_error_claims_only_the_unchanged_result_call(self):
        source = ['#[cfg(test)]', 'mod tests {', '    #[tokio::test]',
                  '    async fn verify() -> anyhow::Result<()> {',
                  '        let error = fixture().await', '            .expect_err("owned fixture refused");',
                  '        Ok(())', '    }', '}']
        opening = source[3].index('{')+1
        root = dict(name='_RNvNtNtCs1_7omg_lib7example5tests6verify',
                    filenames=['/src/example.rs'], count=1, regions=[
                        [4,11,4,opening-1,1,0,0,0], [8,5,8,6,1,0,0,0]])
        literal = '"owned fixture refused"'
        start = source[5].index(literal)+1
        child = dict(root, name='_RNC'+root['name'][2:]+'0B7_', regions=[
            [4,opening,4,opening+1,1,0,0,0], [6,14,6,24,1,0,0,0], [6,start,6,start+len(literal),1,0,0,0]])

        def observe(lines=source, owner=child):
            return coverage.async_test_expected_error('src/example.rs', lines, {6:1},
                (4,8,[root]), (root,owner), Counter((root['name'],owner['name'])),
                coverage._construct_inventory(lines,[1_000_000]), 6, 6, [1_000_000])

        self.assertEqual(observe()[1]['regions'], child['regions'][1:])
        call_changed = source[:4]+['        let error = another_fixture()']+source[5:]
        self.assertEqual(observe(lines=call_changed)[0], observe()[0])
        self.assertIsNone(observe(lines=source[:4]+['        fixture().await']+source[5:]))
        extra = dict(child, regions=child['regions']+[[6,13,6,14,1,0,0,0]])
        self.assertIsNone(observe(owner=extra))
        owners=[root,child]
        files={'/src/example.rs':'src/example.rs'}
        work=[1_000_000]
        inventories=tuple(coverage._construct_inventory(lines,work) for lines in (source,call_changed))
        pairs,receipts=coverage.positive_source_fragments(
            'src/example.rs',source,call_changed,{6:1},{6:1},owners,owners,files,files,
            [(5,6,5,6,[6])],work,construct_inventories=inventories,macro_expansions=([],[]))
        self.assertEqual(pairs,{6:6})
        receipt,=receipts
        self.assertEqual(receipt['kind'],'async-test-expected-error-call')
        self.assertEqual(receipt['async_copies']['base'][0]['body'],child['name'])
        self.assertEqual(receipt['async_fragment_regions'][0]['base_range'],[6,6])

    def test_runtime_record_counts_are_bound_to_the_literal_install_loop(self):
        def observe(insert=False, fault=None):
            source=['#[cfg(test)]','mod tests {','    async fn incremental_updates_fixture() -> Result<()> {',
                    '        for (installed, candidate, compatible) in [',
                    '            (Some("1.0"), "2.0", false),',
                    '            (None, "1.0", true),','        ] {',
                    '            let versions = TempDir::new()?;',
                    '            let manager = RustManager {',
                    '                versions_dir: versions.path().to_path_buf(),',
                    '                client: download_client(),','            };','        }','        Ok(())','    }','}']
            factory='crate::runtimes::security::RuntimeSecurity::fixture'
            if insert:
                source.insert(9,f'                security: {factory}(),')
            shift=int(insert)
            if fault=='different-literal':
                source[4]=source[4].replace('"2.0"','"3.0"')
            if fault=='dynamic':
                source[5]=source[5].replace('None','discover()')
            filename='/src/src/runtimes/rust.rs'
            symbol='_RNvNtNtNtCs1_7omg_lib8runtimes4rust5tests27incremental_updates_fixture'
            def slot(line,value,count):
                start=source[line-1].index(value)+1
                return [line,start,line,start+len(value),count,0,0,0]
            start=source[2].index('{')+1
            root=dict(name=symbol,count=1,filenames=[filename],regions=[[3,5,3,start-1,1,0,0,0]])
            case=source[4].strip().removesuffix(',')
            loop=[slot(4,'installed',2),slot(4,'candidate',1 if fault=='binding-count' else 2),
                  slot(4,'compatible',2),[4,source[3].index('[')+1,7,10,1,0,0,0],slot(5,case,1)]
            record=[slot(9,'manager',2),[9,27,12+shift,14,2,0,0,0],
                    slot(10+shift,'versions.path()',2),slot(11+shift,'download_client',2)]
            if insert:
                record.append(slot(10,factory,int(fault!='cold-field')*2))
            child=dict(root,name='_RNC'+symbol[2:]+'0B9_',regions=[[3,start,3,start+1,1,0,0,0],*loop,*record])
            owners=[root,child]
            if fault=='foreign-overlap':
                owners.append(dict(root,name='unbound',regions=[slot(4,'compatible',0)]))
            work=[2_000_000]
            counts=coverage._owner_line_counts({'regions':record},coverage._ObserverWork(work))
            return coverage.async_runtime_fixture_record(
                'src/runtimes/rust.rs',source,counts,(3,15+shift,[child]),owners,
                Counter(owner['name'] for owner in owners),coverage._construct_inventory(source,work),9,9,work)

        before,after=observe(),observe(True)
        self.assertIsNotNone(before)
        self.assertIsNotNone(after)
        self.assertEqual(before[0],after[0])
        self.assertEqual(after[1]['security_initializer'][0][4],2)
        self.assertNotEqual(observe(True,'different-literal')[0],before[0])
        for fault in ('dynamic','binding-count','foreign-overlap','cold-field'):
            with self.subTest(fault=fault):
                self.assertIsNone(observe(True,fault))

    def test_osv_cache_record_retains_coverage_across_added_arch_endpoint(self):
        def observe(insert=False, fault=None):
            source = [
                '#[cfg(test)]', 'mod tests {', '    #[tokio::test]',
                '    async fn cache_key_includes_the_ecosystem() -> anyhow::Result<()> {',
                '        for (expected_requests, ecosystem) in [(1, "Debian:12"), (2, "Debian:13")] {',
                '            let scanner = VulnerabilityScanner {',
                '                client: shared_client().clone(),',
                '                osv_api_url: endpoint.clone(),',
                '                osv_ecosystem_override: Some(ecosystem.to_string()),',
                '            };', '        }', '        Ok(())', '    }', '}',
            ]
            initializer = 'ARCH_ADVISORY_ENDPOINT.to_owned()'
            if insert:
                source.insert(9, f'                arch_endpoint: {initializer},')
            if fault == 'different-ecosystem':
                source[4] = source[4].replace('Debian:13', 'Debian:14')
            if fault == 'dynamic':
                source[4] = source[4].replace('"Debian:13"', 'discover()')
            shift = int(insert)
            filename = '/src/src/core/security/vulnerability.rs'
            symbol = ('_RNvNtNtNtNtCs1_7omg_lib4core8security13vulnerability5tests'
                      's_32cache_key_includes_the_ecosystem')

            def slot(line, value, count):
                column = source[line - 1].index(value) + 1
                return [line, column, line, column + len(value), count, 0, 0, 0]

            entry = source[3].index('{') + 1
            root = dict(name=symbol, count=1, filenames=[filename],
                        regions=[[4, 11, 4, entry - 1, 1, 0, 0, 0]])
            loop = [slot(5, 'expected_requests', 2), slot(5, 'ecosystem', 2),
                    slot(5, source[4].split(' in ')[1].removesuffix(' {'), 1)]
            if fault == 'cold-binding':
                loop[1][4] = 0
            record = [slot(6, 'scanner', 2), [6, 27, 10 + shift, 14, 2, 0, 0, 0],
                      slot(7, 'shared_client()', 2), slot(7, 'clone', 2),
                      slot(8, 'endpoint', 2), slot(8, 'clone', 2)]
            if insert:
                if fault in ('record-envelope', 'cold-retained-field'):
                    record.append(slot(9, 'Some(ecosystem.to_string())',
                                       0 if fault == 'cold-retained-field' else 2))
                else:
                    record.append(slot(10, initializer, 0 if fault == 'cold-field' else 2))
            body = dict(root, name='_RNC' + symbol[2:] + '0Bb_',
                        regions=[[4, entry, 4, entry + 1, 1, 0, 0, 0], *loop, *record])
            owners = [root, body]
            if fault == 'foreign-owner':
                owners.append(dict(body, name='foreign', regions=[record[0]]))
            work = [2_000_000]
            counts = coverage._owner_line_counts({'regions': record}, coverage._ObserverWork(work))
            return coverage.async_runtime_fixture_record(
                'src/core/security/vulnerability.rs', source, counts, (4, 13 + shift, [root]),
                owners, Counter(owner['name'] for owner in owners),
                coverage._construct_inventory(source, work), 6, 6, work)

        before, after = observe(), observe(True)
        self.assertIsNotNone(before)
        self.assertIsNotNone(after)
        self.assertEqual(before[0], after[0])
        self.assertEqual(after[1]['security_initializer'][0][4], 2)
        self.assertEqual(observe(True, 'record-envelope')[0], before[0])
        cold = observe(True, 'cold-retained-field')
        self.assertTrue(cold is None or cold[0] != before[0])
        self.assertNotEqual(observe(True, 'different-ecosystem')[0], before[0])
        for fault in ('dynamic', 'cold-binding', 'cold-field', 'foreign-owner'):
            with self.subTest(fault=fault):
                self.assertIsNone(observe(True, fault))

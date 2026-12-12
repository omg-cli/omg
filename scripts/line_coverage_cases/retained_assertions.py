"""Line coverage checks for retained assertions."""

import unittest
from collections import Counter

from .support import coverage


class CompiledPlainParentFilesTests(unittest.TestCase):
    def test_batched_copy_index_preserves_overlapping_literal_matches(self):
        path = '/archive/src/example.rs'
        name = 'src/example.rs'
        owners = [dict(name=symbol, filenames=[path], regions=[])
                  for symbol in ('alpha-beta-tail', 'carry-beta', 'alpha-beta', 'foreign')]
        keys = ('alpha-beta', 'beta', 'beta-tail', 'tail', 'missing')
        work = [10000]
        index = coverage.index_compiled_owner_sources(owners, {path: name}, work, {name})
        coverage.index_compiled_copy_substrings(index, name, keys, work)
        for key in keys:
            with self.subTest(key=key):
                self.assertEqual(coverage.compiled_owners_in_range(index, name, 5, 5, work, key),
                                 tuple(owner for owner in owners if key in owner['name']))

    def test_owner_interval_lookup_reuses_named_copy_inventory_across_ranges(self):
        path = '/archive/src/example.rs'
        name = 'src/example.rs'
        owners = [dict(name=f'unrelated_{index:03d}', filenames=[path],
                       regions=[[index, 1, index + 1, 5, 1, 0, 0, 0]])
                  for index in range(1, 100)]
        owners.append(dict(name='requested_method', filenames=[path], regions=[[151, 1, 152, 5, 1, 0, 0, 0]]))
        work = [10000]
        index = coverage.index_compiled_owner_sources(owners, {path: name}, work, {name})
        self.assertEqual(coverage.compiled_owners_in_range(index, name, 5, 5, work, 'requested'),
                         (owners[3], owners[4], owners[-1]))
        previous = work[0]
        self.assertEqual(coverage.compiled_owners_in_range(index, name, 10, 10, work, 'requested'),
                         (owners[8], owners[9], owners[-1]))
        self.assertLess(previous - work[0], len(owners))

    def test_owner_extent_lookup_keeps_overlaps_and_out_of_range_named_copies(self):
        path = '/archive/src/example.rs'
        name = 'src/example.rs'
        owners = [
            dict(name='overlap', filenames=[path], regions=[[1, 1, 10, 5, 1, 0, 0, 0]]),
            dict(name='disjoint', filenames=[path], regions=[[11, 1, 12, 5, 1, 0, 0, 0]]),
            dict(name='requested_method', filenames=[path], regions=[[20, 1, 21, 5, 1, 0, 0, 0]]),
            dict(name='foreign', filenames=['/archive/src/other.rs'], regions=[[1, 1, 50, 5, 1, 0, 0, 0]]),
        ]
        work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
        index = coverage.index_compiled_owner_sources(owners, {path: name}, work, {name})
        selected = coverage.compiled_owners_in_range(index, name, 5, 10, work, 'requested')
        self.assertEqual(selected, (owners[0], owners[2]))
        self.assertEqual(coverage.compiled_owners_in_range(index, name, 11, 12, work), (owners[1],))

    def test_lookup_preserves_literal_scopes_and_conservative_opaque_owners(self):
        scope = '7omg_lib3pkg5tests'
        owners = [dict(name=name, filenames=paths) for name, paths in (
            ('_RNvNtC' + scope + '3one', ['/src/first.rs']),
            ('_RNvNtC' + scope + '3one', ['/src/duplicate.rs']),
            ('_Runsupported_' + scope + '.llvm.1', ['/outside.rs']),
            ('_ZNembedded' + scope + 'E', ['/src/legacy.rs']),
            ('_R7omg_lib3pkg5other', ['/src/nonmatch.rs']),
            ('_Rprefixletters', ['/src/short.rs']),
            ('opaque', ['/src/opaque.rs']))]
        files = {path: path[5:] for owner in owners for path in owner['filenames']
                 if path.startswith('/src/')}
        lookup = coverage.compiled_plain_parent_files(owners, files, [64_000_000])
        for needle in (scope, '3pkg', '5tests', 'letters', '7absent', '', 'R'):
            with self.subTest(needle=needle):
                expected = {files.get(path, '<unattributed source>') for owner in owners
                            if needle in owner['name'] or not owner['name'].startswith(('_R', '_ZN'))
                            for path in owner['filenames']}
                self.assertEqual(lookup(needle), expected)

    def test_index_and_lookup_charge_before_decoding_or_traversal(self):
        owners = [dict(name='_R7omg_lib3pkg5tests', filenames=['/src/test.rs'])]
        with self.assertRaisesRegex(ValueError, 'work bound exceeded'):
            coverage.compiled_plain_parent_files(owners, {}, [len(owners)])
        work = [64_000_000]
        lookup = coverage.compiled_plain_parent_files(owners, {}, work)
        work[0] = 0
        with self.assertRaisesRegex(ValueError, 'work bound exceeded'):
            lookup('5tests')


class RetainedSearchLoopTests(unittest.TestCase):
    def compare(self, fault=None):
        from collections import Counter
        old = [
            'pub fn load(query: &str) -> Result<()> {',
            '    with_handle(|handle| {',
            '        for db in handle.syncdbs() {',
            '            if db.hint().is_some_and(|d| accepted(d, query)) {',
            '                consume(db);',
            '            }',
            '        }',
            '        Ok(())',
            '    })',
            '}',
        ]
        insertion = ['            reject_if_unavailable(db)?;']
        new = old[:3] + insertion + old[3:]
        if fault == 'changed-loop':
            new[2] = new[2].replace('syncdbs', 'readers')
        if fault == 'changed-capture':
            new[4] = new[4].replace('query', 'other')
        filename = '/src/example.rs'
        files = {filename:'example.rs'}
        inventory = []
        descriptors = []
        indexes = []
        counts = []
        work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
        for side, source in enumerate((old,new)):
            owner_set = []
            for copy_number in (1,2):
                count = 0 if copy_number==2 else 2+side
                root = f'_RNvNtCs{copy_number}_7example7example4load'
                # Closed root + outer callback + unbraced method predicate.
                names = [root,'_RNC'+root[2:]+'0B5_','_RNCNC'+root[2:]+'00B7_']
                if side and fault=='bad-child-suffix':
                    names[2]=names[2][:-3]+'B8_'
                body = source[3+side]
                lexemes = ['accepted','d,','query']
                positions = [body.index(word,body.index('|d|')+3)+1 for word in lexemes[:2]]
                positions.append(body.rfind('query' if fault!='changed-capture' or not side else 'other')+1)
                def row(line, start, end, hits=count):
                    return [line,start,line,end,hits,0,0,0]
                def token(line, text, hits=count):
                    start = source[line-1].index(text)+1
                    return row(line,start,start+len(text),hits)
                def owner(name, rows):
                    return dict(name=name,filenames=[filename],count=count,regions=rows,branches=[],mcdc_records=[])
                head = [row(1,1,source[0].index('{')),token(2,'with_handle'),token(10+side,'}')]
                outer = [token(2,'{'),token(3,'db',0 if side and copy_number==1 and fault=='cold-for-binding' else count),
                         token(3,'handle'),token(3,'syncdbs' if not side or fault!='changed-loop' else 'readers'),
                         token(5+side,'consume'),token(8+side,'Ok'),token(9+side,'}')]
                if side:
                    outer.append(token(4,'reject_if_unavailable'))
                if side and fault=='missing-for-slot':
                    outer.pop(3)
                if side and fault=='missing-new-region':
                    outer.pop()
                if side and fault=='cross-insertion':
                    outer.append([3,33,4,38,count,0,0,0])
                nested = [row(4+side,start,start+size) for start,size in zip(positions,(8,1,5))]
                owner_set.extend([owner(names[0],head),owner(names[1],outer),owner(names[2],nested)])
                if side and copy_number==2 and fault=='missing-cold-child':
                    owner_set.pop()
            if side and fault=='opaque-owner':
                owner_set.append(dict(owner_set[1],name='unresolved-origin'))
            if side and fault=='changed-entry-count':
                owner_set[1]['count']+=1
            lexer,rows,*rest=coverage._construct_inventory(source,work)
            inventory.append((lexer,rows,*rest))
            definition,=[r for r in rows if r['kind']=='fn']
            parent=[o for o in owner_set if coverage.plain_rust_function_symbol(o['name'])]
            descriptors.append(dict(group=(1,10+side,parent),row=definition,attributes=['pub'],
                context=((),()),declaration='load',signature=definition['header']))
            indexes.append(coverage.index_compiled_owner_sources(owner_set,files,work,{'example.rs'}))
            observer=coverage._ObserverWork(work)
            counts.append(dict(coverage._llvm22_rows(coverage._llvm22_segments(
                [r for o in owner_set for r in o['regions']],observer),observer)))
        if fault=='mismatched-da':
            counts[1][3]+=1
        return coverage.retained_inline_callback_obligations(
            'example.rs',(old,new),counts,descriptors,inventory,[],indexes,Counter(),work)

    def test_retained_for_loop_insertion_keeps_complete_copies_and_fresh_regions(self):
        result = self.compare()
        self.assertIsNotNone(result)
        pairs, receipt = result
        self.assertEqual(pairs[3],3)
        self.assertEqual(pairs[4],5)
        self.assertNotIn(4,pairs.values())
        self.assertEqual(receipt['inserted_loop_lines'],[4])
        self.assertEqual(receipt['preserved_base_mapped'],[])
        self.assertEqual([len(side) for side in receipt['compiled_forests']],[2,2])

    def test_retained_for_loop_refuses_incomplete_or_rebound_observations(self):
        for fault in ('changed-loop','changed-capture','bad-child-suffix','cold-for-binding',
                      'missing-for-slot','missing-new-region','cross-insertion','missing-cold-child','opaque-owner',
                      'changed-entry-count','mismatched-da'):
            with self.subTest(fault=fault):
                self.assertIsNone(self.compare(fault))


class RetainedTestQueueExpectationTests(unittest.TestCase):
    def compare(self, refusal=None):
        old = [
            '#[cfg(test)]',
            'mod tests {',
            '    #[test]',
            '    fn checked() {',
            '        let (tx, _rx) = request_channel();',
            '        for index in 0..2 {',
            '            let (reply, _response) = oneshot::channel();',
            '            tx.try_send(Request::Info(index.to_string(), reply))',
            '                .expect("each queued response must fit");',
            '        }',
            '        let (reply, _response) = oneshot::channel();',
            '        let _ = reply;',
            '    }',
            '}',
        ]
        new = old.copy()
        new[4] = '        let (tx, mut rx) = request_channel();'
        new[5] = '        for _ in 0..2 {'
        new[7] = '            tx.try_send(reply)'
        if refusal == 'changed-range':
            new[5] = '        for _ in 0..3 {'
        if refusal == 'control-escape':
            new[6] = '            continue;'
        filename = '/artifact/src/example.rs'
        files = {filename: 'src/example.rs'}
        documents = []
        counts = []
        inventories = []
        for side, text in enumerate((old,new)):
            def region(line, word, count):
                column = text[line-1].index(word)+1
                return [line,column,line,column+len(word),count,0,0,0]
            rows = [[4,5,4,17,1,0,0,0],
                    [6,text[5].index('{')+1,10,10,2,0,0,0],
                    region(8,'tx',2),region(8,'try_send',2),
                    region(11,'oneshot::channel()',0 if side and refusal=='cold-successor' else 1),
                    region(13,'}',1)]
            if side and refusal=='missing-send':
                del rows[3]
            root = dict(name=f'_RNvNtNtCs{side+1}_7omg_lib7example5tests7checked',
                        filenames=[filename],regions=rows,count=1,branches=[],mcdc_records=[])
            owners = [root]
            if side and refusal=='foreign-owner':
                owners.append(dict(root,name='opaque',regions=[region(9,'expect',1)]))
            work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
            observer = coverage._ObserverWork(work)
            counts.append(dict(coverage._llvm22_rows(coverage._llvm22_segments(
                [r for owner in owners for r in owner['regions']],observer),observer)))
            documents.append(owners)
            inventories.append(coverage._construct_inventory(text,work))
        return coverage.positive_source_fragments(
            'src/example.rs',old,new,*counts,*documents,files,files,[(8,9,8,9,[9])],
            construct_inventories=inventories,callback_functions=('    fn checked()',),
            macro_expansions=([],[]))

    def test_retained_queue_expectation_binds_the_loop_and_separate_successor(self):
        pairs, receipts = self.compare()
        self.assertEqual(pairs,{9:9})
        witness, = [entry for entry in receipts if entry.get('kind')=='retained-test-queue-expectation']
        self.assertEqual(witness['callback_fragments'][0]['pairs'],[[9,9]])
        self.assertEqual(witness['iterations'],2)

    def test_retained_queue_expectation_refuses_borrowed_loop_paint(self):
        for mode in ('changed-range','control-escape','cold-successor','missing-send','foreign-owner'):
            with self.subTest(mode=mode):
                try:
                    _, receipts = self.compare(mode)
                except ValueError:
                    continue
                self.assertFalse(any(entry.get('kind')=='retained-test-queue-expectation' for entry in receipts))


class RetainedDirectUnitAssertionTests(unittest.TestCase):
    def compare(self, macro, fault=None):
        old_condition,new_condition = {
            'assert':('matches!(tx.try_send(req), Err(channel::SendError::Full(_)))',
                      'matches!(&overflow, channel::SendError::Full(_))'),
            'assert_eq':('normalize(Path::new("./demo")).unwrap()',
                         'normalize(Path::new("demo"), false).unwrap()'),
        }[macro]
        expected='"expected"'
        filename='/artifact/src/example.rs'
        files={filename:'src/example.rs'}
        sources=[]; counts=[]; documents=[]; inventories=[]
        for side,condition in enumerate((old_condition,new_condition)):
            if side and fault=='changed-anchor':
                condition=condition.replace('Full','Closed').replace('normalize','different')
            if side and fault=='changed-qualified-path':
                condition=condition.replace('channel::','elsewhere::')
            message='"wrong"' if side and fault=='changed-anchor' else expected
            source=['#[cfg(test)]','mod tests {','    #[test]','    fn checked() {',
                    f'        {macro}!(',f'            {condition},',f'            {message}','        );']
            if side and fault=='ambiguous-anchor':
                source.extend(source[4:8])
            source.extend(['    }','}'])
            sources.append(source)
            def region(line, text, count=1):
                col=source[line-1].index(text)+1
                return [line,col,line,col+len(text),count,0,0,0]
            regions=[region(4,'fn checked()'),region(5,macro+'!'),region(len(source)-1,'}')]
            if macro=='assert':
                regions.extend([region(6,'matches!',int(bool(side and fault=='changed-marker-state'))),
                                region(6,'overflow' if side else 'try_send')])
            else:
                regions.extend([region(6,condition.split('(')[0]),region(6,'unwrap')])
            if side and fault=='missing-opener':
                del regions[1]
            if side and fault=='cold-argument':
                regions[-1][4]=0
            root=dict(name=f'_RNvNtNtCs{side+1}_7omg_lib7example5tests7checked',
                      filenames=[filename],regions=regions,count=1,branches=[],mcdc_records=[])
            owners=[root]
            if side and fault=='foreign-owner':
                owners.append(dict(root,name='opaque',regions=[region(6,condition.split('(')[0])]))
            work=[coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
            observer=coverage._ObserverWork(work)
            counts.append(dict(coverage._llvm22_rows(coverage._llvm22_segments(
                 [r for owner in owners for r in owner['regions']],observer),observer)))
            documents.append(owners)
            inventories.append(coverage._construct_inventory(source,work))
        return coverage.positive_source_fragments(
            'src/example.rs',*sources,*counts,*documents,files,files,[(4,5,4,5,[5])],
            construct_inventories=inventories,macro_expansions=([],[]))

    def test_assertion_entry_and_stable_operand_slots_are_bound(self):
        for macro,states in (('assert',(False,)),('assert_eq',(True,True))):
            with self.subTest(macro=macro):
                pairs,receipts=self.compare(macro)
                self.assertEqual(pairs,{5:5})
                proof,=[entry for entry in receipts if entry['kind']=='retained-direct-unit-assertion']
                self.assertEqual(proof['states'],states)
                self.assertEqual(proof['callback_fragments'][0]['pairs'],[[5,5]])

    def test_assertion_entry_refuses_lost_or_ambiguous_observations(self):
        for macro in ('assert','assert_eq'):
            faults=['changed-anchor','ambiguous-anchor','missing-opener','cold-argument','foreign-owner']
            if macro=='assert':
                faults.extend(('changed-marker-state','changed-qualified-path'))
            for fault in faults:
                with self.subTest(macro=macro,fault=fault):
                    try:
                        _,receipts=self.compare(macro,fault)
                    except ValueError:
                        continue
                    self.assertFalse(any(entry.get('kind')=='retained-direct-unit-assertion' for entry in receipts))


class AsyncTestExpectedVariantTests(unittest.TestCase):
    def compare(self, fault=None):
        files={'/src/example.rs':'src/example.rs'}
        sources=[]; documents=[]; counts=[]; inventories=[]
        for side in range(2):
            source=['#[cfg(test)]','mod tests {','    #[tokio::test]',
                    '    async fn verify() -> anyhow::Result<()> {',
                    '        let error = fixture().await',
                    '            .expect_err("owned fixture refused");',
                    '        assert!(matches!(',
                    '            error,' if side else '            error.downcast_ref::<Error>(),',
                    '            Error::TooLow {' if side else '            Some(Error::TooLow {',
                    '                grade: Grade::Community,',
                    '                ..',
                    '            }' if side else '            })',
                    '        ));','        Ok(())','    }','}']
            if side and fault=='changed-variant':
                source[8]=source[8].replace('TooLow','Forbidden')
            if side and fault=='changed-field':
                source[9]=source[9].replace('grade:','required:')
            if side and fault=='changed-value':
                source[7]=source[7].replace('error','different')
            if side and fault=='duplicate-label':
                source[13]='        Err(anyhow::anyhow!("owned fixture refused"))'
            opening=source[3].index('{')+1
            def region(line, text, count=1):
                col=source[line-1].index(text)+1
                return [line,col,line,col+len(text),count,0,0,0]
            root=dict(name=f'_RNvNtNtCs{side+1}_7omg_lib7example5tests6verify',
                      filenames=list(files),count=1,regions=[[4,11,4,opening-1,1,0,0,0],region(15,'}')])
            rows=[[4,opening,4,opening+1,1,0,0,0],region(6,'expect_err'),region(6,'"owned fixture refused"'),
                  region(7,'assert!'),region(7,'matches!',int(bool(side and fault=='changed-cold-marker'))),
                  region(8,'different' if side and fault=='changed-value' else 'error')]
            if not side:
                rows.append(region(8,'downcast_ref'))
            if side and fault=='missing-marker':
                del rows[4]
            if side and fault=='extra-pattern-paint':
                rows.append(region(10,'grade'))
            child=dict(root,name='_RNC'+root['name'][2:]+'0B7_',regions=rows)
            owners=[root,child]
            if side and fault=='foreign-owner':
                owners.append(dict(root,name='opaque',regions=[region(8,'error')]))
            work=[coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
            observer=coverage._ObserverWork(work)
            counts.append(dict(coverage._llvm22_rows(coverage._llvm22_segments(
                 [r for owner in owners for r in owner['regions']],observer),observer)))
            inventories.append(coverage._construct_inventory(source,work))
            sources.append(source)
            documents.append(owners)
        return coverage.positive_source_fragments('src/example.rs',*sources,*counts,*documents,files,files,
            [(6,7,6,7,[7])],construct_inventories=inventories,macro_expansions=([],[]))

    def test_observes_opener_and_stable_cold_matches_marker(self):
        pairs,receipts=self.compare()
        self.assertEqual(pairs,{7:7})
        witnesses=[entry for entry in receipts if entry.get('kind')=='async-test-expected-variant-entry']
        self.assertEqual(len(witnesses),1)
        self.assertEqual([[row[4] for row in item['regions']] for item in witnesses[0]['owners']],
                         [[1,1,1,0,1,1],[1,1,1,0,1]])

    def test_refuses_rebound_or_incomplete_evidence(self):
        for fault in ('changed-variant','changed-field','changed-value','duplicate-label',
                      'changed-cold-marker','missing-marker','extra-pattern-paint','foreign-owner'):
            with self.subTest(fault=fault):
                try:
                    _,receipts=self.compare(fault)
                except ValueError:
                    continue
                self.assertFalse(any(entry.get('kind')=='async-test-expected-variant-entry' for entry in receipts))

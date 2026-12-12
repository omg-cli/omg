"""Line coverage checks for runtime records."""

import copy
from collections import Counter

from .support import SourceComparison, coverage, report


class SourceAwareCoverageTests(SourceComparison):
    def parameterized_rust_helper_record(self, insertion=False, fault=None, body_group=True, enum_role=False):
        source = ['#[cfg(test)]', '#[expect(clippy::unwrap_used)]', 'mod tests {',
            '    async fn install_fixture(corrupt: bool, missing_launcher: Option<&str>) -> Result<()> {',
            '        let ready = read_fixture().await?;',
            '        let manager = RustManager {',
            '            versions_dir: fixture.path(),',
            '            client: fixture.client(true)?,',
            '        };', '        Ok(())', '    }', '}']
        field = 'crate::runtimes::security::RuntimeSecurity::fixture'
        shift = int(insertion)
        if insertion: source.insert(6, f'            security: {field}(),')
        if enum_role:
            source[3]='    async fn rust_src_install_fixture(incremental: bool, selection: SourceSelection) -> Result<()> {'
            source[-1:-1]=['    #[derive(Clone, Copy, Debug)]',
                           '    enum SourceSelection { Wildcard, HostPreferred, Unavailable, Missing, }']
            if fault=='enum-payload': source[-2]=source[-2].replace('Wildcard,','Wildcard(u8),')
            elif fault=='enum-no-copy': source[-3]=source[-3].replace('Copy, ','')
            elif fault=='enum-variant': source[-2]=source[-2].replace('Missing','Other')
            elif fault=='enum-public': source[-2]=source[-2].replace('enum ','pub enum ')
            elif fault=='enum-alias': source[-2]='    type SourceSelection = Other;'
            elif fault=='enum-duplicate': source[-1:-1]=source[-3:-1]
            elif fault=='enum-foreign-module': source[-3:-1]=['    mod other {',*source[-3:-1],'    }']
            elif fault=='enum-reference': source[3]=source[3].replace('selection: SourceSelection','selection: &SourceSelection')

        if fault == 'parameter-type': source[3] = source[3].replace('corrupt: bool', 'corrupt: usize')
        elif fault == 'parameter-name': source[3] = source[3].replace('missing_launcher:', 'other:')
        elif fault == 'return-type': source[3] = source[3].replace('Result<()>', 'Option<()>')
        elif fault == 'public-helper': source[3] = source[3].replace('async fn', 'pub async fn')
        elif fault == 'production-module': source[0] = '#[cfg(feature = "fixture")]'
        elif fault == 'wrong-factory' and insertion: source[6] = source[6].replace('::fixture()', '::default()')
        opening = source[3].index('{') + 1
        end = 11 + shift
        root = dict(name='_RNvNtNtNtCs1_7omg_lib8runtimes4rust5tests15install_fixture', count=4,
                    filenames=['/src/runtimes/rust.rs'], regions=[[4,5,4,opening-1,4,0,0,0]])
        if enum_role: root['name']=root['name'].replace('15install_fixture','24rust_src_install_fixture')
        question = source[7+shift].index('?') + 1
        fields = [[6,13,6,20,4,0,0,0],
            [7+shift,source[6+shift].index('fixture')+1,7+shift,len(source[6+shift]),4,0,0,0],
            [8+shift,source[7+shift].index('fixture')+1,8+shift,question,4,0,0,0],
            [8+shift,question,8+shift,question+1,0,0,0,0]]
        if insertion:
            column = source[6].index(field) + 1 if field in source[6] else source[6].index('crate') + 1
            fields.append([7,column,7,column+len(field),4,0,0,0])
        raw = [[4,opening,4,opening+1,4,0,0,0], [5,13,5,18,4,0,0,0], *fields,
               [end,5,end,6,1,0,0,0]]
        child = dict(root, name='_RNC'+root['name'][2:]+'0B9_', regions=raw)
        owners = [root, child]
        if fault == 'missing-constructor': owners.remove(root)
        elif fault == 'duplicate-constructor': owners.append(copy.deepcopy(root))
        elif fault == 'foreign-constructor': root['name']=root['name'].replace('Cs1_','Cs9_')
        elif fault == 'foreign-body': child['name'] = child['name'].replace('15install_fixture','7another')
        elif fault == 'wrong-constructor-start': root['regions'][0][1]=11
        elif fault == 'cold-entry': child['regions'][0][4] = 0
        elif fault == 'body-under-count':
            child['count']=1;child['regions'][0][4]=1
            if insertion: fields[-1][4]=1
        elif fault == 'lost-field': fields[1][4] = 0
        elif fault == 'lost-cold': child['regions'].remove(fields[3])
        elif fault == 'channel': fields[1][7] = 1
        elif fault == 'duplicate-body': owners.append(copy.deepcopy(child))
        elif fault == 'foreign-overlap':
            owners.append(dict(child,name='foreign',regions=[fields[1][:]]))
        counts = coverage._owner_line_counts({'regions':fields},coverage._ObserverWork())
        if fault == 'missing-da': counts.pop(7+shift)
        return coverage.async_runtime_fixture_record('src/runtimes/rust.rs',source,counts,
            (4,end,[child if body_group else root]),owners,Counter(o['name'] for o in owners),
            coverage._construct_inventory(source,[1_000_000]),6,6,[1_000_000])

    def rust_inventory_boundary_fixture(self, fault=None):
        old = ['#[cfg(test)]', '#[expect(clippy::unwrap_used)]', 'mod tests {',
            '    async fn install_fixture(corrupt: bool, missing_launcher: Option<&str>) -> Result<()> {',
            '        let versions = TempDir::new()?;',
            '        if corrupt || missing_launcher.is_some() {',
            '            return Ok(());', '        }',
            '        let names: BTreeSet<_> = fs::read_dir(versions.path())?',
            '            .map(|entry| entry.map(|item| item.file_name()))',
            '            .collect::<std::io::Result<_>>()?;',
            '        assert_eq!(', '            names,', '            BTreeSet::from([',
            '                ".mutation.lock".into(),', '                "current".into(),',
            '                toolchain.name().into()', '            ])', '        );',
            '        Ok(())', '    }', '}']
        inserted = ['                format!(".admission-{}.lock", toolchain.name()).into(),',
                    '                ".security".into(),']
        new = old[:15] + inserted + old[15:]
        sources = [old,new]; documents = []
        for side, source in enumerate(sources):
            shift = 2 * side
            def row(line,start,end,hits=1): return [line,start,line,end,hits,0,0,0]
            def token(line,text,hits=1):
                start=source[line-1].index(text)+1
                return row(line,start,start+len(text),hits)
            root='_RNvNtNtNtCs1_7omg_lib8runtimes4rust5tests15install_fixture'
            def owner(name,count,regions):
                return dict(name=name,count=count,filenames=['/src/src/runtimes/rust.rs'],
                            regions=regions,branches=[],mcdc_records=[])
            opening=source[3].index('{')+1
            future=[row(4,opening,opening+1,4),token(5,'TempDir',4),token(5,'?',0),
                    token(6,'corrupt',4),token(7,'Ok',3),token(8,'}',3),
                    token(9,'fs::read_dir'),token(9,'?',0),token(10,'map'),token(11,'collect'),
                    token(11,'?',0),token(12,'assert_eq!'),token(14,'BTreeSet::from'),
                    [14,28,18+shift,14,1,0,0,0],token(15,'".mutation.lock"'),token(15,'into')]
            if side:
                future.extend([token(16,'format!'),token(16,'toolchain'),token(16,'name'),token(16,'into'),
                               token(17,'".security"'),token(17,'into')])
            future.extend([token(16+shift,'"current"'),token(16+shift,'into'),
                           token(17+shift,'toolchain'),token(20+shift,'Ok'),token(21+shift,'}',4)])
            documents.append([owner(root,4,[row(4,5,opening-1,4)]),owner('_RNC'+root[2:]+'0B9_',4,future)])
        body=documents[1][1]
        if fault == 'changed-receiver': sources[1][8] = sources[1][8].replace('versions.path()', 'other.path()')
        elif fault == 'changed-parameter': sources[1][3] = sources[1][3].replace('corrupt: bool','corrupt: usize')
        elif fault == 'changed-retained-term': sources[1][17] = sources[1][17].replace('current','different')
        elif fault == 'wrong-authority-term': sources[1][15] = sources[1][15].replace('.admission-', '.other-')
        elif fault == 'wrong-security-term': sources[1][16] = sources[1][16].replace('.security', '.otherdir')
        elif fault == 'cold-argument': next(r for r in body['regions'] if r[0]==18)[4]=0
        elif fault == 'missing-new-region': body['regions'].remove(next(r for r in body['regions'] if r[0]==16 and r[1]>24))
        elif fault == 'foreign-copy': body['name']=body['name'].replace('Cs1_', 'Cs9_')
        elif fault == 'duplicate-body': documents[1].append(copy.deepcopy(body))
        elif fault == 'foreign-overlap': documents[1].append(dict(body,name='foreign',regions=[next(r for r in body['regions'] if r[0]==16)]))
        elif fault == 'channel': next(r for r in body['regions'] if r[0]==16)[7]=1
        elif fault == 'cold-header': next(r for r in body['regions'] if r[0]==12)[4]=0
        counts=[]
        for document in documents:
            work=coverage._ObserverWork()
            counts.append(list(coverage._llvm22_rows(coverage._llvm22_segments(
                [r for owner in document for r in owner['regions']],work),work)))
        if fault == 'missing-da': counts[1]=[(n,c) for n,c in counts[1] if n!=16]
        def bind(base,head):
            for document,owners in zip((base,head),documents):
                document['data'][0]['functions']=owners
                document['data'][0]['files'][0].update(expansions=[],branches=[],mcdc_records=[])
        filename='src/runtimes/rust.rs'
        return self.compare(before=counts[0],after=counts[1],mutate=bind,
            sources=({filename:('\n'.join(sources[0])+'\n').encode()},
                     {filename:('\n'.join(sources[1])+'\n').encode()}),filename=filename)

    def test_runtime_inventory_assertion_preserves_boundary_and_counts_new_authority_terms(self):
        receipt=self.rust_inventory_boundary_fixture()
        proof,=[r for r in receipt['positive_source_fragments'] if r['kind']=='async-runtime-inventory-assertion']
        self.assertEqual(proof['pairs'],[(12,12),(14,14),(15,15),(16,18),(17,19),(18,20)])
        self.assertEqual(len(proof['owners'][1]['security_terms']),6)
        self.assertEqual(receipt['deleted_mapped'],0)

    def test_runtime_inventory_assertion_refuses_cold_foreign_and_changed_source_roles(self):
        for fault in ('changed-receiver','changed-parameter','changed-retained-term','wrong-authority-term',
                      'wrong-security-term','cold-argument','missing-new-region','foreign-copy','duplicate-body',
                      'foreign-overlap','channel','cold-header','missing-da'):
            with self.subTest(fault=fault):
                try: receipt=self.rust_inventory_boundary_fixture(fault)
                except ValueError: continue
                self.assertFalse(any(row['kind']=='async-runtime-inventory-assertion'
                    for row in receipt.get('positive_source_fragments',[])))

    def sync_runtime_record_fixture(self, runtime='java', fault=None, observe=False, unit=False):
        manager={'java':'JavaManager','rust':'RustManager'}[runtime]
        declaration={'java':'publication_refuses_a_home_without_java_before_creating_a_version',
                     'rust':'mutation_lock_rejects_symlinks_without_changing_the_target'}[runtime]
        prefix=['#[cfg(test)]']+(['#[expect(clippy::unwrap_used)]'] if runtime=='rust' else [])
        prefix+=['mod tests {','    #[test]']+(['    #[cfg(unix)]'] if runtime=='rust' else [])
        old=prefix+[f'    fn {declaration}() -> Result<()> {{','        let versions = tempfile::tempdir()?;',
            f'        let manager = {manager} {{','            versions_dir: versions.path().to_path_buf(),',
            '            client: download_client(),','        };',
            '        let staging = begin_staged_install(versions.path())?;',
            '        assert!(manager.publish_install(&staging, "21").is_err());',
            '        assert!(!versions.path().join("21").exists());','        Ok(())','    }','}']
        if unit:
            old=[line.replace(' -> Result<()>', '').replace('tempfile::tempdir()?;',
                 'tempfile::tempdir().expect("temp dir");').replace('begin_staged_install(versions.path())?;',
                 'begin_staged_install(versions.path()).expect("staging");').replace('Ok(())','()') for line in old]
        function=next(i+1 for i,line in enumerate(old) if f'fn {declaration}' in line)
        first=function+2
        field='crate::runtimes::security::RuntimeSecurity::fixture'
        new=old[:first]+[f'            security: {field}(),']+old[first:]
        sources=[old,new];documents=[]
        for side,source in enumerate(sources):
            shift=side;opening=source[function-1].index('{')+1;closing=len(source)-1
            def row(line,start,end,hits=1):return [line,start,line,end,hits,0,0,0]
            def token(line,text,hits=1):
                at=source[line-1].index(text)+1
                return row(line,at,at+len(text),hits)
            regions=[row(function,5,opening-1,1),token(function+1,'tempfile::tempdir'),token(function+1,'expect' if unit else '?',1 if unit else 0),
                row(first,13,20),[first,23,first+3+shift,10,1,0,0,0],
                token(first+1+shift,'versions.path()'),token(first+4+shift,'begin_staged_install'),
                token(first+4+shift,'expect' if unit else '?',1 if unit else 0),token(first+5+shift,'assert!'),token(first+6+shift,'assert!'),
                token(first+7+shift,'(' if unit else 'Ok'),row(closing,5,6)]
            if side:
                at=source[first].index(field)+1
                regions.append(row(first+1,at,at+len(field)))
            root=f'_RNvNtNtNtCs1_7omg_lib8runtimes{len(runtime)}{runtime}5testss_{len(declaration)}{declaration}'
            documents.append([dict(name=root,count=1,filenames=[f'/src/src/runtimes/{runtime}.rs'],
                                  regions=regions,branches=[],mcdc_records=[])])
        head=documents[1][0]
        if fault=='parameter':sources[1][function-1]=sources[1][function-1].replace(f'{declaration}()',f'{declaration}(value: bool)')
        elif fault=='return-type':sources[1][function-1]=(sources[1][function-1].replace(f'{declaration}()',f'{declaration}() -> Option<()>') if unit
            else sources[1][function-1].replace('Result<()>','Option<()>'))
        elif fault=='public':sources[1][function-1]=sources[1][function-1].replace(f'fn {declaration}',f'pub fn {declaration}')
        elif fault=='module':sources[1][0]='#[cfg(feature = "production")]'
        elif fault=='factory':sources[1][first]=sources[1][first].replace('::fixture()', '::default()')
        elif fault=='cold-field':next(r for r in head['regions'] if r[0]==first+2)[4]=0
        elif fault=='cold-entry':head['regions'][0][4]=0
        elif fault=='channel':next(r for r in head['regions'] if r[0]==first+2)[7]=1
        elif fault=='foreign-owner':head['name']=head['name'].replace('Cs1_', 'Cs9_').replace(f'{len(declaration)}{declaration}','7another')
        elif fault=='duplicate-owner':documents[1].append(copy.deepcopy(head))
        elif fault=='foreign-overlap':documents[1].append(dict(head,name='foreign',regions=[next(r for r in head['regions'] if r[0]==first+2)]))
        counts=[]
        for document in documents:
            work=coverage._ObserverWork()
            counts.append(list(coverage._llvm22_rows(coverage._llvm22_segments(
                [r for owner in document for r in owner['regions']],work),work)))
        if fault=='missing-da':counts[1]=[(n,c) for n,c in counts[1] if n!=first+2]
        def bind(base,head):
            for document,owners in zip((base,head),documents):
                document['data'][0]['functions']=owners
                document['data'][0]['files'][0].update(expansions=[],branches=[],mcdc_records=[])
        filename=f'src/runtimes/{runtime}.rs'
        if observe:
            observations=[]
            for side,(source,document) in enumerate(zip(sources,documents)):
                mapped=dict(counts[side]);group=(function,len(source)-1,[document[0]])
                observations.append(coverage.async_runtime_fixture_record(filename,source,mapped,
                    group,document,Counter(o['name'] for o in document),
                    coverage._construct_inventory(source,[1_000_000]),first,first,[1_000_000]))
            return observations
        return self.compare(before=counts[0],after=counts[1],mutate=bind,filename=filename,
            sources=({filename:('\n'.join(old)+'\n').encode()},{filename:('\n'.join(new)+'\n').encode()}))

    def test_sync_runtime_result_record_preserves_failure_control_and_field_regions(self):
        for runtime in ('java','rust'):
            with self.subTest(runtime=runtime):
                before,after=self.sync_runtime_record_fixture(runtime,observe=True)
                self.assertIsNotNone(before)
                self.assertIsNotNone(after)
                self.assertEqual(before[0],after[0])
                self.assertTrue(before[1]['synchronous'])
                self.assertNotIn('body',after[1])
                self.assertEqual(len(after[1]['security_initializer']),1)
                receipt=self.sync_runtime_record_fixture(runtime)
                self.assertEqual(receipt['deleted_mapped'],0)

    def test_sync_runtime_result_record_refuses_unbound_source_and_compiled_roles(self):
        for runtime in ('java','rust'):
            for fault in ('parameter','return-type','public','module','factory','cold-field','cold-entry',
                          'channel','foreign-owner','duplicate-owner','foreign-overlap','missing-da'):
                with self.subTest(runtime=runtime,fault=fault):
                    before,after=self.sync_runtime_record_fixture(runtime,fault,observe=True)
                    self.assertTrue(before is None or after is None or before[0]!=after[0])

    def test_unit_runtime_record_retains_qualified_owner_without_claiming_result_rewrite(self):
        for runtime in ('java','rust'):
            with self.subTest(runtime=runtime):
                before,after=self.sync_runtime_record_fixture(runtime,observe=True,unit=True)
                self.assertIsNotNone(before)
                self.assertIsNotNone(after)
                self.assertEqual(before[0],after[0])
                self.assertNotEqual(before[0],self.sync_runtime_record_fixture(runtime,observe=True)[0][0])
                self.assertNotIn('body',after[1])
                self.assertEqual(len(after[1]['security_initializer']),1)
                for fault in ('parameter','return-type','public','module','factory','cold-field','cold-entry',
                              'channel','foreign-owner','duplicate-owner','foreign-overlap','missing-da'):
                    with self.subTest(fault=fault):
                        old,new=self.sync_runtime_record_fixture(runtime,fault,observe=True,unit=True)
                        self.assertTrue(old is None or new is None or old[0]!=new[0])

    def test_owned_source_enum_parameter_reuses_exact_record_and_cold_slot_proof(self):
        old=self.parameterized_rust_helper_record(enum_role=True)
        new=self.parameterized_rust_helper_record(insertion=True,enum_role=True)
        self.assertIsNotNone(old)
        self.assertIsNotNone(new)
        self.assertEqual(old[0],new[0])
        self.assertNotEqual(old[0],self.parameterized_rust_helper_record()[0])
        self.assertFalse(old[1]['security_initializer'])
        self.assertEqual(len(new[1]['security_initializer']),1)
        self.assertIn(False,[row[-1] for row in old[0][2]])

    def test_owned_source_enum_parameter_refuses_unbound_layout_scope_and_cold_state(self):
        for fault in ('enum-payload','enum-no-copy','enum-variant','enum-public','enum-alias',
                      'enum-duplicate','enum-foreign-module','enum-reference','production-module',
                      'wrong-factory','foreign-constructor','missing-constructor','duplicate-body',
                      'foreign-overlap','channel','cold-entry','missing-da'):
            with self.subTest(fault=fault):
                self.assertIsNone(self.parameterized_rust_helper_record(insertion=True,enum_role=True,fault=fault))
        old=self.parameterized_rust_helper_record(enum_role=True)
        for fault in ('lost-field','lost-cold'):
            with self.subTest(fault=fault):
                new=self.parameterized_rust_helper_record(insertion=True,enum_role=True,fault=fault)
                self.assertTrue(new is None or new[0]!=old[0])

    def test_parameterized_runtime_helper_record_retains_cold_field_and_exact_role(self):
        old = self.parameterized_rust_helper_record()
        new = self.parameterized_rust_helper_record(insertion=True)
        self.assertIsNotNone(old)
        self.assertIsNotNone(new)
        self.assertEqual(old[0], new[0])
        self.assertEqual(old[0], self.parameterized_rust_helper_record(body_group=False)[0])
        self.assertEqual(new[0], self.parameterized_rust_helper_record(insertion=True,body_group=False)[0])
        self.assertFalse(old[1]['security_initializer'])
        self.assertEqual(len(new[1]['security_initializer']), 1)
        self.assertIn(False, [row[-1] for row in old[0][2]])

    def test_parameterized_runtime_helper_record_refuses_unbound_parameters_and_owners(self):
        for fault in ('parameter-type','parameter-name','return-type','public-helper','production-module',
                      'wrong-factory','missing-constructor','duplicate-constructor','foreign-constructor',
                      'foreign-body','wrong-constructor-start','cold-entry','body-under-count','channel','duplicate-body',
                      'foreign-overlap','missing-da'):
            with self.subTest(fault=fault):
                self.assertIsNone(self.parameterized_rust_helper_record(insertion=True,fault=fault))
        baseline = self.parameterized_rust_helper_record()
        for fault in ('lost-field','lost-cold'):
            with self.subTest(fault=fault):
                changed = self.parameterized_rust_helper_record(insertion=True,fault=fault)
                self.assertTrue(changed is None or changed[0] != baseline[0])

    def test_async_runtime_fixture_record_keeps_original_regions_and_cold_error_slots(self):
        source = ['#[cfg(test)]', '#[expect(clippy::unwrap_used)]', 'mod tests {', '    #[tokio::test]',
                  '    async fn verify() -> Result<()> {', '        let manager = RustManager {',
                  '            versions_dir: fixture.path(),', '            client: fixture.client()?,',
                  '        };', '        Ok(())', '    }', '}']
        field = 'crate::runtimes::security::RuntimeSecurity::fixture'

        def observe(insertion=False, cold=True, foreign=False):
            texts = source[:]
            shift = int(insertion)
            if insertion:
                texts.insert(6, f'            security: {field}(),')
            if foreign:
                texts[1] = '#[cfg(feature = "private")]'
            opening = source[4].index('{')+1
            root = dict(name='_RNvNtNtNtCs1_7omg_lib8runtimes4rust5tests6verify', count=1,
                        filenames=['/src/runtimes/rust.rs'], regions=[
                            [5,11,5,opening-1,1,0,0,0], [11+shift,5,11+shift,6,1,0,0,0]])
            cold_column = source[7].index('?')+1
            raw = [[6,13,6,20,1,0,0,0], [6,23,9+shift,10,1,0,0,0]]
            if cold:
                raw.append([8+shift,cold_column,8+shift,cold_column+1,0,0,0,0])
            if insertion:
                column = texts[6].index(field)+1
                raw.append([7,column,7,column+len(field),1,0,0,0])
            child = dict(root,name='_RNC'+root['name'][2:]+'0B9_', regions=[
                [5,opening,5,opening+1,1,0,0,0], *raw])
            return coverage.async_runtime_fixture_record('src/runtimes/rust.rs', texts,
                coverage._owner_line_counts({'regions':raw},coverage._ObserverWork()),
                (5,11+shift,[root]), (root,child),Counter((root['name'],child['name'])),
                coverage._construct_inventory(texts,[1_000_000]),6,6,[1_000_000])

        original = observe()
        updated = observe(insertion=True)
        self.assertEqual(original[0],updated[0])
        self.assertFalse(original[1]['security_initializer'])
        self.assertEqual(len(updated[1]['security_initializer']),1)
        self.assertNotEqual(original[0],observe(insertion=True,cold=False)[0])
        self.assertIsNone(observe(insertion=True,foreign=True))

    def test_tail_record_insertion_retains_inherited_and_direct_field_regions(self):
        for direct_first in (False, True):
            with self.subTest(direct_first=direct_first):
                report = self.synchronous_tail_record_compare(direct_first)
                proof, = [row for row in report['retained_replacement_obligations']
                          if row.get('kind') == 'retained-record-field-forest']
                self.assertEqual(proof['pairs'], [[2,2], [3,3], [4,5], [5,6], [6,7], [7,8]])
                self.assertEqual(proof['added_line'], 4)
                self.assertEqual(report['deleted_mapped'], 0)
                self.assertEqual([r['extra_field'][4] for r in proof['forests'][1]],
                                 [4, int(not direct_first)])

    def test_tail_record_matches_the_same_nonzero_impl_disambiguator(self):
        report = self.synchronous_tail_record_compare(impl_scope='s0_')
        proof, = [row for row in report['retained_replacement_obligations']
                  if row.get('kind') == 'retained-record-field-forest']
        self.assertIn([4, 5], proof['pairs'])
        with self.assertRaisesRegex(ValueError, 'Unproved retained execution'):
            self.synchronous_tail_record_compare(fault='foreign-impl', impl_scope='s0_')

    def test_cfg_tail_record_insertion_binds_ordered_typed_shorthand_slots(self):
        report = self.synchronous_tail_record_compare(True, shorthand=True)
        proof, = [row for row in report['retained_replacement_obligations']
                  if row.get('kind') == 'retained-record-field-forest']
        self.assertEqual(proof['pairs'], [[3,3], [4,4], [5,6], [6,7], [7,8], [8,9], [9,10]])
        self.assertEqual([copy['extra_field'][4] for copy in proof['forests'][1]], [4, 0])
        self.assertEqual(proof['added_line'], 5)
        self.assertEqual(proof['typed_parameter_slots'],
                         (('directory', 'PathBuf'), ('keyring', 'PathBuf')))
        self.assertEqual(proof['first_shorthand_spans'], [(5,13,5,22), (6,13,6,22)])
        self.assertEqual(report['deleted_mapped'], 0)

    def test_cfg_tail_record_insertion_refuses_unbound_shorthand_and_incomplete_regions(self):
        for fault in ('wrong-shorthand', 'reordered-shorthand', 'wrong-guard',
                      'pattern-parameter', 'changed-parameter', 'missing-added', 'missing-cold-copy',
                      'mismapped-retained', 'lost-retained-hit', 'missing-direct-slot', 'foreign-owner'):
            with self.subTest(fault=fault):
                try:
                    report = self.synchronous_tail_record_compare(True, fault, shorthand=True)
                except ValueError:
                    continue
                self.assertFalse(any(row.get('kind') == 'retained-record-field-forest'
                    for row in report.get('retained_replacement_obligations', [])))

    def test_tail_record_insertion_refuses_unproved_forests(self):
        for fault in ('missing-added', 'zero-added', 'misplaced-added', 'mismapped-retained',
                      'foreign-owner', 'missing-cold-copy', 'lost-copy-hit', 'lost-retained-hit',
                      'foreign-type', 'wrong-new-field-count', 'changed-retained', 'changed-tail',
                      'new-argument', 'changed-binding', 'new-glob', 'new-alias'):
            with self.subTest(fault=fault):
                try:
                    report = self.synchronous_tail_record_compare(fault != 'lost-copy-hit', fault)
                except ValueError:
                    continue
                self.assertFalse(any(row.get('kind') == 'retained-record-field-forest'
                    for row in report.get('retained_replacement_obligations', [])))

    def test_retained_record_field_preserves_nested_block_forest_and_cold_copy(self):
        receipt = self.closed_record_field_forest_compare()
        self.assertTrue(any(row.get('kind') == 'retained-record-field-forest'
            for row in receipt.get('retained_replacement_obligations', [])))
        self.assertEqual(receipt['deleted_mapped'], 0)

    def test_retained_record_field_preserves_default_trait_expression_mapper(self):
        receipt = self.closed_record_field_forest_compare('trait')
        self.assertTrue(any(row.get('kind') == 'retained-record-field-forest'
            for row in receipt.get('retained_replacement_obligations', [])))
        self.assertEqual(receipt['deleted_summary_found'], 0)

    def test_retained_record_field_refuses_changed_nested_callback_ordinal(self):
        def mutate(sources, documents, counts):
            for owner in documents[1][2::3]:
                owner['name'] = owner['name'].replace('00B5_', '0s_0B5_')
        with self.assertRaises(ValueError):
            self.closed_record_field_forest_compare(mutation=mutate)

    def test_retained_record_field_refuses_incomplete_forests_and_foreign_roles(self):
        def mutate(sources, documents, counts, mode):
            head = documents[1]
            if mode == 'missing-mapper':
                head.pop(2)
            elif mode == 'duplicate-mapper':
                head.append(copy.deepcopy(head[2]))
            elif mode == 'foreign-owner':
                foreign = copy.deepcopy(head[2]); foreign['name'] = 'foreign-owner'; head.append(foreign)
            elif mode == 'wrong-file':
                head[2]['filenames'] = ['/other/example.rs']
            elif mode == 'different-receiver':
                for owner in head:
                    owner['name'] = owner['name'].replace('4Mock', '5Other')
            elif mode == 'unbound-mapper-receiver':
                head[2]['name'] = head[2]['name'].replace('4Mock', '5Other')
            elif mode == 'reassigned-cold-copy':
                for owner in head:
                    owner['count'] = 0 if owner['count'] else 3 if owner is head[5] else 1
                    for row in owner['regions']:
                        row[4] = 0 if row[4] else owner['count']
            else:
                head[2]['regions'][0][5] = 1
        for kind, mode in [('free','missing-mapper'),('free','duplicate-mapper'),('free','foreign-owner'),
                           ('free','wrong-file'),('trait','different-receiver'),('trait','unbound-mapper-receiver'),
                           ('free','reassigned-cold-copy'),('free','region-kind')]:
            with self.subTest(kind=kind, mode=mode), self.assertRaises(ValueError):
                self.closed_record_field_forest_compare(kind, lambda s,d,c: mutate(s,d,c,mode))

    def test_retained_record_field_keeps_each_counter_channel_and_hidden_cold_region(self):
        def mutate(sources, documents, counts, mode):
            head = documents[1]; text = sources[1]
            added = next(i for i,line in enumerate(text,1) if 'origin:' in line)
            for owner in head[2::3]:
                scalar = next(row for row in owner['regions'] if row[0]==row[2]==added)
                if mode == 'wrong-positive-scalar-count':
                    if scalar[4]: scalar[4] = 1
                elif mode == 'borrowed-mapper-count':
                    for row in owner['regions']:
                        if (row[0] == added-1 and row[2] > added or row[0] in (added+1,added+2)) and row[4]:
                            row[4] = 1
                elif mode == 'cold-version-hidden-by-record':
                    for row in owner['regions']:
                        if row[0] == row[2] == added+2:
                            row[4] = 0
                else:
                    owner['count'] += 1
            if mode == 'borrowed-mapper-count':
                work = coverage._ObserverWork()
                counts[1][:] = coverage._llvm22_rows(coverage._llvm22_segments(
                    [row for owner in head for row in owner['regions']], work), work)
        for mode in ('wrong-positive-scalar-count','borrowed-mapper-count',
                     'cold-version-hidden-by-record','entry-counter'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.closed_record_field_forest_compare(mutation=lambda s,d,c: mutate(s,d,c,mode))

    def test_retained_record_field_requires_exact_source_and_da_reconstruction(self):
        def mutate(sources, documents, counts, mode):
            text = sources[1]; added = next(i for i,line in enumerate(text,1) if 'origin:' in line)
            if mode == 'call-initializer':
                text[added-1] = text[added-1].replace('SecurityOrigin::Unknown','make_origin()')
            elif mode == 'changed-old-field':
                text[added+1] = text[added+1].replace('package.version','package.changed')
            elif mode == 'not-first-field':
                text[added-1],text[added] = text[added],text[added-1]
            elif mode == 'missing-old-da':
                counts[1][:] = [(line,count) for line,count in counts[1] if line != added+1]
            else:
                counts[1][:] = [(line,count+1 if line == added+1 else count) for line,count in counts[1]]
        for mode in ('call-initializer','changed-old-field','not-first-field','missing-old-da','wrong-da-count'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.closed_record_field_forest_compare(mutation=lambda s,d,c: mutate(s,d,c,mode))

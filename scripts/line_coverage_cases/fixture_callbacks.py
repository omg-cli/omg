"""Line coverage checks for fixture callbacks."""

import copy
import unittest

from .support import coverage


class IntactFixtureCallbackForestTests(unittest.TestCase):
    def binding_compare(self, fault=None, repeated=False):
        old = ['#[cfg(test)]','mod tests {','    #[test]','    fn trial() {',
               '        let path = std::env::join_paths(paths).expect("fixture PATH");',
               '        with_managed_fixture_environment(&path, || {',
               '            let runtime = fixture_runtime();',
               '            runtime.block_on(async {','                run_fixture();',
               '            });','        });','    }','}']
        if repeated:
            old[6:7] = ['            for (kind, diagnostic) in [',
                        '                ("npm", "before"),', '            ] {',
                        '                let runtime = fixture_runtime(kind);',
                        '            }']
        new = old[:4]+['        prepare_fixture();']+old[4:]
        extra = 4*int(repeated)
        binding_shift = 3*int(repeated)
        new[9+extra] = '                run_changed();'
        if repeated:
            new[8] = new[8].replace('"before"','"update"')
            if fault == 'different-kind':
                new[8] = new[8].replace('"npm"','"pip"')
            if fault == 'reads-diagnostic':
                for source, position in ((old,9),(new,10)):
                    source[position] = source[position].replace('kind','diagnostic')
        if fault == 'binding':
            new[7+binding_shift] = new[7+binding_shift].replace('fixture_runtime', 'prepare_runtime')
        file = '/src/cli/tool.rs'; name = 'src/cli/tool.rs'; files = {file:name}
        reports = []; mapped = []
        for shift, source in enumerate((old, new)):
            root = f'_RNvNtNtNtCs{1+shift}_7omg_lib3cli4tool5testss_5trial'
            outer = source[5+shift].index('{')+1
            inner = source[7+shift+extra].index('{')+1
            bind_line = 7+shift+binding_shift
            indent = 4*int(repeated)
            binding = [bind_line, 17+indent, bind_line, 24+indent, 1, 0, 0, 0]
            value = [bind_line, 27+indent, bind_line, len(source[bind_line-1]), 1, 0, 0, 0]
            if shift and fault == 'geometry':
                binding[1] += 1
            if shift and fault == 'cold':
                binding[4] = 0
            outer_regions = [[6+shift,outer,6+shift,outer+1,1,0,0,0]]
            if repeated:
                line = source[6+shift]
                for token in ('kind','diagnostic'):
                    start = line.index(token)+1
                    outer_regions.append([7+shift,start,7+shift,start+len(token),1,0,0,0])
                outer_regions.append([7+shift,line.index('[')+1,9+shift,14,1,0,0,0])
            outer_regions.extend([binding,value,[11+shift+extra,9,11+shift+extra,10,1,0,0,0]])
            inner_regions = [[8+shift+extra,inner,8+shift+extra,inner+1,1,0,0,0],
                             [9+shift+extra,17,9+shift+extra,30,1,0,0,0],
                             [10+shift+extra,13,10+shift+extra,14,1,0,0,0]]
            call_regions = [[6+shift,9,6+shift,41,1,0,0,0],[6+shift,42,6+shift,47,1,0,0,0]]
            reports.append([dict(name=symbol, count=count, filenames=[file], regions=regions) for symbol,count,regions in (
                (root,2,[[4,5,4,16,2,0,0,0],*call_regions,[12+shift+extra,5,12+shift+extra,6,2,0,0,0]]),
                ('_RNC'+root[2:]+'0B9_',1,outer_regions),('_RNCNC'+root[2:]+'00Bb_',1,inner_regions))])
            mapped.append(coverage._owner_line_counts({'regions':call_regions+outer_regions+inner_regions},
                                                       coverage._ObserverWork([10_000])))
        if fault == 'missing-child':
            reports[1].pop()
        line = 7+binding_shift
        return coverage.positive_source_fragments(name, old, new, *mapped, *reports, files, files,
            [(line-1,line,line,line+1,[line])], callback_functions={'    fn trial()'}, macro_expansions=([],[]))

    def test_retained_binding_before_changed_fixture_work(self):
        pairs, receipts = self.binding_compare()
        self.assertEqual(pairs, {7:8})
        proof, = receipts
        self.assertEqual(proof['kind'], 'retained-fixture-bindings')
        self.assertEqual(proof['pairs'], [[7,8]])

    def test_retained_binding_requires_source_and_every_raw_owner(self):
        for fault in ('binding', 'geometry', 'cold', 'missing-child'):
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                self.binding_compare(fault)

    def test_retained_loop_prefix_uses_unchanged_input_slots(self):
        pairs, _ = self.binding_compare(repeated=True)
        self.assertEqual(pairs, {10:11})
        for fault in ('different-kind', 'reads-diagnostic', 'geometry', 'cold', 'missing-child'):
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                self.binding_compare(fault, repeated=True)

    def async_binding_compare(self, fault=None, footer=False):
        old = ['#[cfg(test)]','mod tests {','    #[test]','    fn trial() {',
               '        let path = std::env::join_paths(paths).expect("fixture PATH");',
               '        with_managed_fixture_environment(&path, || {',
               '            for (kind, diagnostic) in [','                ("npm", "before"),','            ] {',
               '                runtime.block_on(async {','                    let started = Instant::now();',
               '                    run_fixture();','                });','            }','        });','    }','}']
        extra = 0
        if footer:
            old[14:14] = ['            assert!(', '                observed.is_empty(),',
                          '                "fixture completed",', '            );']
            extra = 4
        new = old[:4]+['        prepare_fixture();']+old[4:]
        new[8] = new[8].replace('before','after')
        new[12] = new[12].replace('fixture','changed')
        if fault == 'receiver':
            new[10] = new[10].replace('runtime','another')
        file = '/src/cli/tool.rs'; name = 'src/cli/tool.rs'; files = {file:name}
        reports = []; mapped = []
        for shift, source in enumerate((old,new)):
            root = f'_RNvNtNtNtCs{1+shift}_7omg_lib3cli4tool5testss_5trial'
            def row(line, column, last, end, hits=1):
                return [line+shift,column,last+shift,end,hits,0,0,0]
            def token(line, word, hits=1):
                at = source[line+shift-1].index(word)+1
                return row(line,at,line,at+len(word),hits)
            outer_open = token(6,'{')
            child_open = token(10,'{')
            call_regions = [row(6,9,6,41),row(6,42,6,47)]
            owner_regions = [outer_open,token(7,'kind'),token(7,'diagnostic'),
                row(7,source[6+shift].index('[')+1,9,14),
                token(10,'another' if shift and fault=='receiver' else 'runtime'),token(10,'block_on'),row(15+extra,9,15+extra,10)]
            if footer:
                owner_regions.extend((token(15,'assert!'),token(16,'observed',0 if shift and fault=='cold-footer' else 1),
                                      token(16,'is_empty')))
            child_regions = [child_open,token(11,'started',0 if shift and fault=='cold' else 1),
                token(11,'Instant::now()'),token(12,'run_changed' if shift else 'run_fixture'),row(13,17,13,18)]
            reports.append([dict(name=symbol,count=count,filenames=[file],regions=regions) for symbol,count,regions in (
                (root,2,[[4,5,4,16,2,0,0,0],*call_regions,row(16+extra,5,16+extra,6,2)]),
                ('_RNC'+root[2:]+'0B9_',1,owner_regions),('_RNCNC'+root[2:]+'00Bb_',1,child_regions))])
            mapped.append(coverage._owner_line_counts({'regions':call_regions+owner_regions+child_regions},
                coverage._ObserverWork([10_000])))
        fragments = [(10,11,11,12,[11])]
        if footer:
            fragments.extend(((14,16,15,17,[15,16]),(18,19,19,20,[19])))
        return coverage.positive_source_fragments(name,old,new,*mapped,*reports,files,files,
            fragments,callback_functions={'    fn trial()'},macro_expansions=([],[]))

    def test_retained_nested_binding_requires_proved_async_call_and_raw_entry(self):
        self.assertEqual(self.async_binding_compare()[0],{11:12})
        for fault in ('receiver','cold'):
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                self.async_binding_compare(fault)

    def test_retained_fixture_completion_is_proved_after_the_literal_loop(self):
        pairs, receipts = self.async_binding_compare(footer=True)
        self.assertEqual(pairs,{11:12,15:16,16:17,19:20})
        self.assertEqual(receipts[-1]['kind'],'retained-fixture-loop-completion')
        with self.assertRaises(ValueError):
            self.async_binding_compare('cold-footer',footer=True)

    def compare(self, mutation=None, expansions=([],[])):
        old = ['#[cfg(test)]','mod tests {','    #[test]','    fn trial() {',
               '        let path = std::env::join_paths(paths).expect("fixture PATH");',
               '        with_managed_fixture_environment(&path, || {',
               '            runtime.block_on(async {','                run_fixture();',
               '                cold_fixture();','            });','        });','    }','}']
        new = old[:4]+['        prepare_fixture();']+old[4:]
        file = '/src/cli/tool.rs'; name = 'src/cli/tool.rs'; files = {file:name}
        reports = []; mapped = []
        for shift,source in enumerate((old,new)):
            root = f'_RNvNtNtNtCs{1+shift}_7omg_lib3cli4tool5testss_5trial'
            outer = source[5+shift].index('{')+1
            inner = source[6+shift].index('{')+1
            outer_regions = [[6+shift,outer,6+shift,outer+1,1,0,0,0],[11+shift,9,11+shift,10,1,0,0,0]]
            inner_regions = [[7+shift,inner,7+shift,inner+1,1,0,0,0],
                             [8+shift,17,8+shift,30,1,0,0,0],[9+shift,17,9+shift,31,0,0,0,0],
                             [10+shift,13,10+shift,14,1,0,0,0]]
            call_regions = [[6+shift,9,6+shift,41,1,0,0,0],[6+shift,42,6+shift,47,1,0,0,0]]
            reports.append([dict(name=symbol, count=count, filenames=[file], regions=regions) for symbol,count,regions in (
                (root,2,[[4,5,4,17,2,0,0,0],*call_regions,[12+shift,5,12+shift,6,2,0,0,0]]),
                ('_RNC'+root[2:]+'0B9_',1,outer_regions),('_RNCNC'+root[2:]+'00Bb_',1,inner_regions))])
            mapped.append(coverage._owner_line_counts({'regions':call_regions+outer_regions+inner_regions},
                                                       coverage._ObserverWork([10_000])))
        if mutation:
            mutation(new,reports,mapped)
        return coverage.positive_source_fragments(name,old,new,*mapped,*reports,files,files,
            [(5,6,6,7,[6]),(7,8,8,9,[8]),(8,9,9,10,[9])],
            callback_functions={'    fn trial()'},macro_expansions=expansions)

    def test_whole_closed_fixture_call_preserves_covered_and_cold_rows_together(self):
        pairs, receipts = self.compare()
        self.assertEqual(pairs, {6:7,8:9,9:10})
        proof, = receipts
        self.assertEqual(proof['kind'], 'intact-fixture-callback-forest')
        self.assertEqual([row['path'] for row in proof['owners']['base']], [(),('',),('','')])
        self.assertEqual(len(proof['callback_fragments']), 3)

    def test_refuses_incomplete_changed_or_foreign_call_observations(self):
        def missing(s,o,c): o[1].pop()
        def extra(s,o,c): o[1].append(dict(copy.deepcopy(o[1][-1]),name='opaque'))
        def flags(s,o,c): o[1][-1]['regions'][1][7] = 1
        def unrelated(s,o,c): o[1][-1]['name'] = o[1][-1]['name'].replace('Cs2_','Cs3_')
        def shifted(s,o,c): o[1][-1]['regions'][1][1] += 1
        def changed(s,o,c): s[9] = s[9].replace('cold','warm')
        def loses_hit(s,o,c): o[1][-1]['regions'][1][4] = c[1][9] = 0
        for mutation in (missing,extra,flags,unrelated,shifted,changed,loses_hit):
            with self.subTest(mutation=mutation.__name__), self.assertRaises(ValueError):
                self.compare(mutation)
        with self.assertRaises(ValueError):
            self.compare(expansions=([],[{'expansion':True}]))


class DirectMatchSelectorTests(unittest.TestCase):
    def observe(self, fault=None, default=False):
        old = ['fn accepts(registry: &str) -> bool {',
               '    let valid = match registry {', '        "npm" => parse_old(),',
               '        _ => false,', '    };', '    valid', '}']
        new = old.copy()
        new[2] = '        "npm" => parse_new(),'
        if fault == 'rebound':
            new[1:1] = ['    let registry = another_registry();']
        if fault == 'selector':
            new[1] = '    let valid = match alternate {'
        if fault == 'label':
            new[2] = new[2].replace('"npm"','"pip"')
        file = '/src/example.rs'; name = 'src/example.rs'
        sides = []; indexes = []
        work = [100_000]
        for side, source in enumerate((old,new)):
            shift = len(source)-len(old); line = (4 if default else 2)+shift
            def owner(crate, hits):
                raw = [[line,14,line,19,hits if side else 0,0,0,0]] if default else [
                    [line,9,line,14,hits,0,0,0],[line,23,line,31,hits,0,0,0]]
                return dict(name=f'_RNvNtCs{crate}_7omg_lib7example7accepts', count=hits,
                    filenames=[file], regions=[[1,1,1,35,hits,0,0,0],*raw,
                       [7+shift,1,7+shift,2,hits,0,0,0]])
            roots = [owner(1,0),owner(2,2)] if not side else [owner(3,1),owner(4,3)]
            if side and fault=='lost-copy':
                roots[1] = owner(4,0)
                roots[0] = owner(3,0)
            if side and fault=='moved-region':
                roots[0]['regions'][1][1] += 1
            inventory = list(roots)
            if side and fault=='foreign':
                inventory.append(dict(name='foreign',count=1,filenames=[file],
                                      regions=[[line,9,line,14,1,0,0,0]]))
            counts = {line:sum(o['regions'][1][4] for o in roots)}
            if side and fault=='wrong-lcov':
                counts[line]+=1
            indexes.append(coverage.index_compiled_owner_sources(inventory,{file:name},work))
            sides.append((source,coverage._construct_inventory(source,work),(1,len(source),roots),counts,line))
        return coverage.retained_match_selector(name,sides,indexes,work)

    def test_direct_parameter_selector_keeps_both_compiler_regions_and_copies(self):
        proof = self.observe()
        self.assertEqual(proof['pairs'],[[2,2]])
        self.assertEqual(proof['kind'],'direct-match-selector')
        for fault in ('rebound','selector','lost-copy','moved-region','foreign','wrong-lcov'):
            with self.subTest(fault=fault):
                self.assertIsNone(self.observe(fault))

    def test_unselected_default_remains_bound_to_the_same_literal_routes(self):
        proof = self.observe(default=True)
        self.assertEqual(proof['pairs'],[[4,4]])
        self.assertEqual(proof['kind'],'direct-match-default')
        for fault in ('label','rebound','moved-region','wrong-lcov'):
            with self.subTest(fault=fault):
                self.assertIsNone(self.observe(fault,default=True))


class FixtureScriptWriteTests(unittest.TestCase):
    def observe(self, fault=None):
        old = ['use std::fs;', '#[cfg(test)]','mod tests {','    #[cfg(unix)]','    #[test]',
               '    fn trial() {',
               '        if crate::core::testing::run_isolated_test("cli::tool::tests::trial",) {',
               '            return;', '        }','        let npm = fixture_path();',
               '        fs::write(', '            &npm,', '            br#"old input', '"#,', '        )',
               '        .expect("write fixture");', '    }', '}']
        new = old[:13]+['second input line']+old[13:]
        new[12] = new[12].replace('old','new')
        if fault=='destination':
            new[11] = new[11].replace('npm','bin')
        if fault=='changed-prelude':
            new[9] = new[9].replace('fixture_path','another_path')
        file = '/src/cli/tool.rs'; name = 'src/cli/tool.rs'; work = [100_000]
        sides = []; indexes = []
        for offset,source in enumerate((old,new)):
            symbol = f'_RNvNtNtNtCs{1+offset}_7omg_lib3cli4tool5testss_5trial'
            hit = int(not (offset and fault=='cold'))
            raw = [[11,9,11,18,hit,0,0,0],[12,13,12,17,hit,0,0,0],
                   [16+offset,10,16+offset,16,hit,0,0,0],[16+offset,17,16+offset,32,hit,0,0,0]]
            if offset and fault=='payload-paint':
                raw.append([13,13,13,16,hit,0,0,0])
            owner = dict(name=symbol, count=2, filenames=[file], regions=raw)
            inventory = [owner]
            if offset and fault=='foreign':
                inventory.append(dict(name='foreign',count=1,filenames=[file],regions=[raw[0]]))
            counts = coverage._owner_line_counts(owner,coverage._ObserverWork(work))
            indexes.append(coverage.index_compiled_owner_sources(inventory,{file:name},work))
            sides.append((source,coverage._construct_inventory(source,work),(6,17+offset,[owner]),counts,11))
        return coverage.retained_fixture_script_write(name,sides,indexes,work)

    def test_retained_fixture_write_slots_across_opaque_byte_payload_edit(self):
        proof = self.observe()
        self.assertEqual(proof['pairs'],[[11,11],[12,12],[16,17]])
        self.assertEqual(proof['kind'],'retained-fixture-script-write')
        for fault in ('destination','changed-prelude','cold','payload-paint','foreign'):
            with self.subTest(fault=fault):
                self.assertIsNone(self.observe(fault))

    def observe_loop(self, fault=None):
        old = ['use std::fs;', '#[cfg(test)]','mod tests {','    #[cfg(unix)]','    #[test]',
               '    fn trial() {',
               '        if crate::core::testing::run_isolated_test("cli::tool::tests::trial",) {',
               '            return;', '        }','        let managers = fixture_path();',
               '        for executable in ["npm", "cargo"] {',
               '            let program = managers.join(executable);',
               '            fs::write(', '                &program,', '                b"old input",',
               '            )', '            .expect("write fixture");', '        }','    }','}']
        new = old.copy()
        new[14] = '                format!("new {marker}"),'
        if fault=='loop-values':
            new[10] = new[10].replace('"cargo"','"pip"')
        if fault=='loop-binding':
            new[11] = new[11].replace('managers','alternate')
        file = '/src/cli/tool.rs'; name = 'src/cli/tool.rs'; work = [100_000]
        sides = []; indexes = []
        for offset,source in enumerate((old,new)):
            symbol = f'_RNvNtNtNtCs{1+offset}_7omg_lib3cli4tool5testss_5trial'
            def slot(line, text, hits=2):
                column = source[line-1].index(text)+1
                return [line,column,line,column+len(text),hits,0,0,0]
            array = source[10][source[10].index('['):source[10].index(']')+1]
            envelope = [11,source[10].index('{')+1,18,10,1 if offset and fault=='partial-loop' else 2,0,0,0]
            raw = [slot(11,'executable'),slot(11,array,1),envelope,slot(13,'fs::write'),
                   slot(14,'&program'),slot(17,'expect'),slot(17,'"write fixture"')]
            if offset:
                raw.insert(5,slot(15,'format!',1 if fault=='cold-format' else 2))
            owner = dict(name=symbol,count=2,filenames=[file],regions=raw)
            counts = coverage._owner_line_counts(owner,coverage._ObserverWork(work))
            indexes.append(coverage.index_compiled_owner_sources([owner],{file:name},work))
            sides.append((source,coverage._construct_inventory(source,work),(6,19,[owner]),counts,13))
        return coverage.retained_fixture_script_write(name,sides,indexes,work)

    def test_retained_loop_write_requires_complete_iteration_and_unchanged_destination(self):
        proof = self.observe_loop()
        self.assertEqual(proof['pairs'],[[13,13],[14,14],[16,16],[17,17]])
        for fault in ('loop-values','loop-binding','partial-loop','cold-format'):
            with self.subTest(fault=fault):
                self.assertIsNone(self.observe_loop(fault))


class ConstructorDelimiterTests(unittest.TestCase):
 def constructor_fixture(self,fault=None):
  old=['#[cfg(test)]','mod tests {','    #[tokio::test]','    async fn completion() {',
       '        for score in [None, Some("0"), Some("9.8")] {','            for official in [false, true] {',
       '                assert!(matches!(before(score, official), Err(Error::Risk)));','            }','        }','    }','}']
  new=[*old[:2],'    #[test]','    fn completion() {',old[4],
       '            for origin in [Origin::Community, Origin::Official] {',
       '                assert!(matches!(after(score, origin), Err(Error::Risk)));',*old[7:]]
  sources=[old,new];documents=[]
  for side,source in enumerate(sources):
   root=f'_RNvNtCs{side+1}_7example5tests10completion'
   def row(bounds,count=1):return [*bounds,count,0,0,0]
   entry=(4,source[3].index('fn')+1,4,source[3].index('{'))
   body_start=(4,source[3].index('{')+1)
   channels=[]
   for line,binding,count,parent in [(5,'score',3,1),(6,'official' if side==0 else 'origin',6,3)]:
    text=source[line-1];a=text.index(binding)+1;channels.append(row((line,a,line,a+len(binding)),count))
    channels.append(row((line,text.index('[')+1,line,text.index(']')+2),parent))
   cold=row((7,25,7,33),0);hot=row((7,source[6].index('before' if side==0 else 'after')+1,7,len(source[6])+1),6)
   def owner(name,regions):return dict(name=name,count=1,filenames=['/src/example.rs'],regions=regions,branches=[],mcdc_records=[])
   if side==0:
    documents.append([owner(root,[row(entry),row((5,9,9,10)),row((10,5,10,6))]),
      owner('_RNC'+root[2:]+'0B5_',[row((*body_start,body_start[0],body_start[1]+1)),*channels,hot,cold])])
   else:documents.append([owner(root,[row(entry),*channels,hot,cold,row((10,5,10,6))])])
  if fault=='constructor-count':documents[0][0]['regions'][1][4]=2
  elif fault=='missing-envelope':documents[0][0]['regions'].pop(1)
  elif fault=='foreign-old-delimiter':
   documents[0].append(dict(name='foreign',count=0,filenames=['/src/example.rs'],regions=[[8,13,8,14,0,0,0,0]],branches=[],mcdc_records=[]))
  elif fault=='head-delimiter-paint':
   documents[1].append(dict(name='foreign',count=0,filenames=['/src/example.rs'],regions=[[8,13,8,14,0,0,0,0]],branches=[],mcdc_records=[]))
  elif fault=='lost-iteration-channel':documents[1][0]['regions'][3][4]=3
  elif fault=='changed-outer-values':new[4]=new[4].replace('9.8','9.9')
  elif fault=='different-loop-cardinality':new[5]=new[5].replace(', Origin::Official','')
  elif fault=='foreign-root':documents[1][0]['name']=documents[1][0]['name'].replace('5tests','5other')
  elif fault=='cold-completion':documents[1][0]['regions'][-1][4]=0
  elif fault=='early-transfer':new[6]='                continue;'
  elif fault=='executable-delimiter':old[7]=new[7]='            } after();'
  elif fault=='unknown-attribute':new[2]='    #[other::test]'
  elif fault=='missing-test-gate':new[0]='#[cfg(feature = "special")]'
  elif fault=='foreign-owner-copy':documents[0].append(copy.deepcopy(documents[0][0]))
  counts=[];inventories=[];indexes=[]
  for source,owners in zip(sources,documents):
   work=coverage._ObserverWork();counts.append(dict(coverage._llvm22_rows(coverage._llvm22_segments([r for o in owners for r in o['regions']],work),work)))
   inventories.append(coverage._construct_inventory(source,[64000000]))
   indexes.append(coverage.index_compiled_owner_sources(owners,{'/src/example.rs':'example.rs'},[64000000],{'example.rs'}))
  result=coverage.retired_async_test_constructor_delimiters('example.rs',(7,10,7,10,[8,9,10]),sources,counts,inventories,indexes,[64000000],([],[]))
  return result
 def test_constructor_paint_retirement_retains_iteration_and_completion_channels(self):
  result=self.constructor_fixture()
  self.assertEqual(result['retired_lines'],[8,9])
  self.assertEqual(result['pairs'],[[10,10]])
  self.assertEqual(result['summary_credit'],[0,0]);self.assertEqual(result['mapped_credit'],[0,0])
  self.assertEqual([o['sizes'] for o in result['observations']],[(3,2),(3,2)])
  self.assertEqual([o['owners'][0]['unclaimed_body_cold_regions'] for o in result['observations']],[[[7,25,7,33]],[[7,25,7,33]]])
 def test_constructor_retirement_refuses_changed_or_incomplete_evidence(self):
  for fault in ('constructor-count','missing-envelope','foreign-old-delimiter','head-delimiter-paint',
                'lost-iteration-channel','changed-outer-values','different-loop-cardinality','foreign-root',
                'cold-completion','early-transfer','executable-delimiter','unknown-attribute','missing-test-gate','foreign-owner-copy'):
   with self.subTest(fault=fault):self.assertIsNone(self.constructor_fixture(fault))


class CfgMethodTests(unittest.TestCase):
 def fixture(self,fault=None):
  name='src/runtimes/node.rs';filename='/src/runtimes/node.rs'
  source=['impl NodeManager {','    #[cfg(feature = "pgp")]',
    '    async fn fetch_checksum(&self, version: &str, filename: &str) -> Result<String> {',
    '        first(version)?;','        Ok(filename.into())','    }',
    '    #[cfg(not(feature = "pgp"))]',
    '    fn fetch_checksum(&self, _version: &str, _filename: &str) -> std::future::Ready<Result<String>> {',
    '        std::future::ready(Err(anyhow::anyhow!("PGP required")))','    }','}']
  if fault=='non-complement':source[6]='    #[cfg(not(feature = "other"))]'
  elif fault=='missing-active-cfg':source[1]='    #[cfg(feature = "other")]'
  elif fault=='extra-attribute':source[1]='    #[allow(dead_code)] #[cfg(feature = "pgp")]'
  elif fault=='extra-gated-prefix':source[1:1]=['    #[cfg(', '        feature = "extra"', '    )]']
  elif fault=='extra-inactive-attribute':source[6]='    #[allow(dead_code)] #[cfg(not(feature = "pgp"))]'
  elif fault=='different-impl':source[5:7]=['    }','}','impl OtherManager {','    #[cfg(not(feature = "pgp"))]']
  active=next(n for n,line in enumerate(source,1) if 'async fn fetch_checksum' in line);last=active+3
  owners=[]
  for scope,quantity in [('s1_',1),('s2_',0)]:
   ctor=f'_RNvMs0_NtNtC{scope}7omg_lib8runtimes4nodeNtB5_11NodeManager14fetch_checksum'
   body=f'_RNCNvMs0_NtNtC{scope}7omg_lib8runtimes4nodeNtB7_11NodeManager14fetch_checksum0Bb_'
   opening=source[active-1].find('{')+1;end=len(source[active-1].split('{')[0].rstrip())+1
   def owner(symbol,rows):return dict(name=symbol,count=quantity,filenames=[filename],regions=rows,branches=[],mcdc_records=[])
   owners.extend([owner(ctor,[[active,5,active,end,quantity,0,0,0]]),owner(body,[
      [active,opening,active,opening+1,quantity,0,0,0],
      [active+1,9,active+1,len(source[active])+1,quantity,0,0,0],
      [active+1,len(source[active])-1,active+1,len(source[active]),0,0,0,0],
      [active+2,9,active+2,len(source[active+1])+1,quantity,0,0,0],
      [last,5,last,6,quantity,0,0,0]])])
  if fault=='missing-constructor':owners.pop(0)
  elif fault=='missing-body':owners.pop(1)
  elif fault=='wrong-source':owners[1]['filenames']=['/other.rs']
  elif fault=='wrong-instance':owners[1]['name']=owners[1]['name'].replace('s1_','s3_')
  elif fault=='raw-channel':owners[1]['regions'][0][5]=1
  elif fault=='wrong-entry':owners[1]['regions'][0][1]+=1
  elif fault=='inactive-owner':
   extra=copy.deepcopy(owners[0]);extra['name']=extra['name'].replace('s1_','s9_');extra['regions']=[[8,5,8,6,1,0,0,0],[10,5,10,6,1,0,0,0]];owners.append(extra)
  elif fault=='foreign-envelope':
   extra=copy.deepcopy(owners[0]);extra['name']='foreign';extra['regions']=[[1,1,1,2,1,0,0,0],[7,1,7,2,1,0,0,0]];owners.append(extra)
  elif fault=='extra-nested-child':
   extra=copy.deepcopy(owners[1]);extra['name']=extra['name'].replace('_RNCNv','_RNCNCNv').replace('0Bb_','00Bd_');owners.append(extra)
  result=coverage._compiled_function_groups(name,owners,{filename:name},source,[64000000])
  return source,owners,result
 def test_complementary_pgp_method_has_complete_active_cold_and_hot_copies(self):
  source,owners,result=self.fixture()
  groups=list(result[1].values());self.assertEqual(len(groups),1)
  self.assertEqual(groups[0][:2],(3,6));self.assertEqual({o['name'] for o in groups[0][2]},{owners[1]['name'],owners[3]['name']})
  self.assertEqual(groups[0][2],[owners[1],owners[3]])
  self.assertEqual([o['count'] for o in groups[0][2]],[1,0])
  self.assertEqual(sum(r[4]==0 for o in groups[0][2] for r in o['regions']),6)
 def test_default_function_name_uniqueness_remains_strict(self):
  source,owners,result=self.fixture()
  self.assertEqual(coverage.source_function_prefixes(source,[(3,6)]),{})
  self.assertFalse(coverage._compiled_function_groups('src/runtimes/node.rs',owners,{'/src/runtimes/node.rs':'src/runtimes/node.rs'},source)[1])
  self.assertFalse(coverage._compiled_function_groups('src/runtimes/node.rs',owners,{'/src/runtimes/node.rs':'src/runtimes/node.rs'},source,[64000000],shared_prefixes={})[1])
 def test_complementary_pgp_method_refuses_unsupported_cfg_and_unclosed_owners(self):
  for fault in ('non-complement','missing-active-cfg','extra-attribute','extra-gated-prefix','extra-inactive-attribute','different-impl','missing-constructor','missing-body','wrong-source','wrong-instance','raw-channel','wrong-entry','inactive-owner','foreign-envelope','extra-nested-child'):
   with self.subTest(fault=fault):
    try:source,owners,result=self.fixture(fault)
    except ValueError:continue
    self.assertFalse(result and result[1])

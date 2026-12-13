"""Line coverage checks for retired methods."""

import copy
import unittest
from unittest.mock import patch

from .support import coverage
from .support import SourceComparison as SourceAwareCoverageTests


class ConstructBudgetAndConstructorRegressions(unittest.TestCase):
    def test_unchanged_source_reuses_lexical_work_without_sharing_changed_inputs(self):
        source = b'fn retained() {\n  step(); /*' + b'a' * 100_000 + b'*/\n}\n'
        rows = [(1, 1), (2, 1), (3, 1)]
        def owners(base, head):
            for document in (base, head):
                document['data'][0]['functions'] = [dict(name='retained', filenames=['/src/example.rs'],
                    regions=[[1, 15, 3, 2, 1, 0, 0, 0]])]
        with patch.object(coverage, 'SOURCE_CONSTRUCT_WORK_CAPACITY', 150_000):
            SourceAwareCoverageTests().compare(before=rows, after=rows, mutate=owners,
                sources=({'example.rs': source}, {'example.rs': source}))
            for changed in (source.replace(b'a' * 100_000, b'b' * 100_000),
                            source.replace(b'\n', b'\r\n')):
                with self.subTest(source_sha256=coverage.hashlib.sha256(changed).hexdigest()):
                    with self.assertRaisesRegex(ValueError, 'work bound exceeded'):
                        SourceAwareCoverageTests().compare(before=rows, after=rows, mutate=owners,
                            sources=({'example.rs': source}, {'example.rs': changed}))

    def test_side_effecting_local_Ok_keeps_hot_copy_obligation(self):
        old = b'fn obsolete() -> Result<()> {\n    old();\n    Ok(())\n}\nfn retained() -> Result<()> {\n    same();\n    Ok(())\n}\nfn Ok(value: ()) -> Result<()> {\n    verify();\n    std::result::Result::Ok(value)\n}\n'
        new = old.replace(b'fn obsolete(', b'fn replacement(').replace(b'old();', b'new();')
        def owners(base, head):
            for document, source, first in ((base, old, 'obsolete'), (head, new, 'replacement')):
                lines = source.decode().splitlines()
                document['data'][0]['functions'] = [dict(name=f'{name}_{copy}', filenames=['/src/example.rs'],
                    regions=[[line, 1, line, len(lines[line-1])+1,
                        int(not(document is head and name == first and copy == 0)), 0, 0, 0]
                        for line in range(start, end+1)])
                    for name, start, end in ((first, 1, 4), ('retained', 5, 8), ('Ok', 9, 12))
                    for copy in range(2)]
        with self.assertRaises(ValueError):
            SourceAwareCoverageTests().compare(before=[(i,2) for i in range(1,13)],
                after=[(i,1 if i < 5 else 2) for i in range(1,13)], mutate=owners,
                sources=({'example.rs':old}, {'example.rs':new}))

    def test_function_span_expansion_uses_shared_budget(self):
        old = ['fn outer() {'] + [f'    fn nested{i}() {{' for i in range(8)] + ['']*2000 + ['        old();'] + ['    }']*8 + ['}']
        new = [line.replace('old();', 'new();') for line in old]
        with self.assertRaisesRegex(ValueError, 'work bound exceeded'):
            coverage._construct_replacements(old, new, [2000])

    def test_retained_anchor_materialization_uses_remaining_shared_budget(self):
        old=['fn retained() {','    if gate() {','        work();','    }','}']
        new=['fn retained() {','        if gate() {','            work();','        }','}']
        owners=[]
        for source in (old,new):
            column=len(source[3]); owners.append([dict(name='f', filenames=['/src/example.rs'],
                regions=[[1,source[0].index('{')+1,5,2,1,0,0,0],[4,column,4,column+1,1,0,0,0]])])
        inventories=[coverage._construct_inventory(source,[20_000_000]) for source in (old,new)]
        with self.assertRaisesRegex(ValueError, 'work bound exceeded'):
            coverage.retained_construct_anchors('example.rs',old,new,{4:1},{4:1},*owners,
                {'/src/example.rs':'example.rs'}, {'/src/example.rs':'example.rs'},
                work=[0], inventories=inventories)


class RetiredAsyncMethodTests(unittest.TestCase):
    def fixture(self, file):
        source = '''struct SecurityPolicy;
impl SecurityPolicy {
    pub async fn assign_grade(
        &self,
    ) -> u8 {
        step()
    }
}'''.splitlines()
        scope, crate_backref = (('NtC{crate}7omg_lib7example','9') if file == '/src/example.rs'
                                else ('NtNtNtC{crate}7omg_lib4core8security6policy','d'))
        root = '_RNvMs0_'+scope+'NtB5_14SecurityPolicy12assign_grade'
        body = '_RNCNvMs0_'+scope+'NtB7_14SecurityPolicy12assign_grade0B'+crate_backref+'_'
        owners = []
        for crate, count in (('saJq9CMLDmry_', 1), ('s40j12eeWnis_', 3)):
            for symbol, regions in ((root, [[3,5,5,12,count,0,0,0]]), (body,
                    [[5,13,5,14,count,0,0,0], [6,9,6,15,count,0,0,0], [7,5,7,6,count,0,0,0]])):
                owners.append(dict(name=symbol.format(crate=crate), count=count, filenames=[file], regions=regions))
        return source, owners

    def witness(self, mutation=None):
        file = '/__w/omg/omg/src/core/security/policy.rs'
        source, owners = self.fixture(file)
        work = [1_000_000]
        inventory = coverage._construct_inventory(source, work)
        args = dict(owners=owners, files={file:'src/core/security/policy.rs'}, before={line:4 for line in range(3,8)}, head_names=set(),
                    head_file_owners=[], head_inventory=(set(),set()), head_declarations=set())
        if mutation is not None:
            mutation(args)
        name = args['files'][file]
        indexes = (coverage.index_compiled_owner_sources(owners, args['files'], work, {name}),
                   coverage.index_compiled_owner_sources([{'name':symbol,'filenames':['/other.rs']}
                       for symbol in args['head_names']]+[dict(row,filenames=[file])
                       for row in args['head_file_owners']], args['files'], work, {name}))
        return coverage.retired_async_methods(name, {4}, source, inventory, args['before'], *indexes,
            args['head_inventory'], args['head_declarations'], work)

    def test_exact_retired_owner_receives_no_ratio_adjustment(self):
        receipt, = self.witness()
        self.assertEqual(receipt['base_range'], [3, 7])
        self.assertEqual(len(receipt['owners']), 2)
        self.assertEqual(receipt['summary_credit'], [0, 0])
        self.assertEqual(receipt['mapped_credit'], [0, 0])

    def test_comparator_keeps_new_owner_independent_after_retirement(self):
        file = '/src/example.rs'
        old, baseline = self.fixture(file)
        new = (old[:2] + ['    pub fn replacement(', *old[3:5], '        new_step()', '    }',
                         '    pub fn another(', *old[3:5], '        another_step()', '    }', '}'])
        def compare(cold_head_line=None):
            before = [(line,4) for line in range(3,8)]
            after = [(line,int(line != cold_head_line)) for line in range(3,13)]
            def mutate(base, head):
                base['data'][0]['functions'] = baseline
                head['data'][0]['functions'] = [dict(name=f'head_method_{start}', filenames=[file],
                    regions=[[line,5,line,len(new[line-1])+1,count,0,0,0]
                             for line,count in after if start <= line <= start+4]) for start in (3,8)]
            return SourceAwareCoverageTests().compare(before, after, mutate,
                tuple({'src/example.rs': ('\n'.join(source)+'\n').encode()} for source in (old,new)))
        receipt = compare()
        self.assertEqual(receipt['retired_async_methods'][0]['base_range'], [3,7])
        self.assertEqual({key: value for key,value in receipt.items() if key.startswith('deleted_')},
                         dict(deleted_summary_found=0, deleted_summary_hit=0, deleted_mapped=0, deleted_mapped_hit=0))
        with self.assertRaisesRegex(ValueError, 'New uncovered instrumented line: src/example.rs:4'):
            compare(cold_head_line=4)

    def test_refuses_partial_ambiguous_or_persisting_method_evidence(self):
        def missing_child(a): a['owners'].pop()
        def missing_copy(a): del a['owners'][-2:]
        def opaque_touch(a): a['owners'].append(dict(a['owners'][0], name='opaque'))
        def wrong_scope(a): a['owners'][0]['name'] = a['owners'][0]['name'].replace('8security6policy', '8security6otherx')
        def wrong_geometry(a): a['owners'][1]['regions'][0][1] -= 1
        def wrong_lcov(a): a['before'][4] = 5
        def stale_head(a): a['head_names'].add(a['owners'][0]['name'].replace('saJq9CMLDmry_', 'saaaaaaaaaaa_'))
        def stale_body(a): a['head_names'].add(a['owners'][1]['name'].replace('saJq9CMLDmry_', 'saaaaaaaaaaa_'))
        def opaque_head(a): a['head_file_owners'].append(dict(name='unknown::assign_grade'))
        def keeps_declaration(a): a['head_declarations'].add('assign_grade')
        def relocated_statement(a):
            lines = ['fn other() {','    step()','}']
            a['head_inventory'][1].update(coverage._construct_inventory(lines,[10_000])[5])
        for mutate in (missing_child, missing_copy, opaque_touch, wrong_scope, wrong_geometry, wrong_lcov,
                       stale_head, stale_body, opaque_head, keeps_declaration, relocated_statement):
            with self.subTest(mutate=mutate.__name__):
                self.assertEqual(self.witness(mutate), [])


class RetiredDeclarationParameterTests(unittest.TestCase):
    def test_same_module_trait_and_next_line_brace_preserve_syntax_only(self):
        name = 'src/core/security/vulnerability.rs'
        filename = '/artifact/' + name
        files = {filename:name}
        work = [500_000]

        def fixture(method, crate, split_brace=False, trait='VulnerabilitySource'):
            lines = [f'pub trait {trait} {{}}', 'impl VulnerabilitySource for VulnerabilityScanner {',
                     f"    fn {method}<'a>(", "        &'a self,", '    ) -> usize']
            end = len(lines[-1])+1
            if split_brace:
                lines.append('    {')
            else:
                lines[-1] += ' {'
            lines.extend(['        1', '    }', '}'])
            terminal = len(lines)-1
            raw = [[3,5,5,end,1,0,0,0], [terminal-1,9,terminal-1,10,1,0,0,0],
                   [terminal,5,terminal,6,1,0,0,0]]
            symbol = (f'_RNvXs0_NtNtNtCs{crate}_7omg_lib4core8security13vulnerability'
                      f'NtB5_20VulnerabilityScannerNtB5_19VulnerabilitySource{len(method)}{method}')
            roots = [dict(name=symbol,count=1,filenames=[filename],regions=raw)]
            spans = {id(owner):coverage.source_owner_span(owner,name,files,lines) for owner in roots}
            index = coverage.index_compiled_owner_sources(roots,files,work,{name},index_declaration_ends=True)
            return (lines,coverage._construct_inventory(lines,work),spans,{4:1}), index

        base = fixture('scan_package','aJq9CMLDmry')
        head = fixture('assess_packages','40j12eeWnis',split_brace=True)
        proof, peers = coverage.retired_declaration_parameter(name,4,4,
            (base[0],head[0]),(base[1],head[1]),{'assess_packages'},work)
        self.assertEqual((proof['declaration'],proof['pairs'],proof['mapped_credit']), ('scan_package',[],[0,0]))
        self.assertEqual(peers,{})
        foreign = fixture('assess_packages','40j12eeWnis',split_brace=True,trait='DifferentTrait')
        self.assertIsNone(coverage.retired_declaration_parameter(name,4,4,
            (base[0],foreign[0]),(base[1],foreign[1]),{'assess_packages'},work))

    def compare_signature(self, foreign_return_paint=False):
        old = ['pub(crate) fn previous(', '    ttl: Duration,', ') -> Result<',
               '    OldValue,', '    Error,', '> {', '    check_old(ttl)', '}']
        replacement = ['fn replacement(', '    ttl: Duration,', ') -> Result<',
                       '    NewValue,', '    Error,', '>  {', '    check_new(ttl)', '}']
        new = replacement + [line.replace('replacement','another').replace('check_new','check_another')
                             for line in replacement]
        file = '/src/example.rs'
        def owner(name, source, first, crate, entry_end):
            return dict(name=f'_RNvNtCs{crate}_7omg_lib7example{len(name)}{name}', count=1, filenames=[file],
                regions=[[first,1,first+5,entry_end,1,0,0,0],
                         [first+6,5,first+6,len(source[first+5])+1,1,0,0,0],
                         [first+7,1,first+7,2,1,0,0,0]])
        def mutate(base, head):
            base['data'][0]['functions'] = [owner('previous',old,1,1,2)]
            if foreign_return_paint:
                base['data'][0]['functions'].append(dict(name='opaque', count=1, filenames=[file],
                    regions=[[5,5,5,10,1,0,0,0]]))
            head['data'][0]['functions'] = [owner(name,new,first,2,3)
                                         for name, first in (('replacement',1),('another',9))]
        sources = tuple({'src/example.rs': ('\n'.join(source)+'\n').encode()} for source in (old,new))
        return SourceAwareCoverageTests().compare([(line,1) for line in range(1,len(old)+1)],
            [(line,1) for line in range(1,len(new)+1)], mutate, sources)

    def test_only_closed_signature_rows_share_the_retired_parameter_proof(self):
        proof, = self.compare_signature()['retired_declarations']
        self.assertEqual(proof['pairs'], [])
        self.assertEqual(proof['mapped_credit'], [0,0])
        self.assertEqual([(row['line'],row['head_candidate'],row['role']) for row in proof['other_signature_lines']],
                         [(3,3,'return-type'),(5,5,'return-type')])
        with self.assertRaisesRegex(ValueError, 'Unproved retained execution|Ambiguous unchanged source correspondence'):
            self.compare_signature(foreign_return_paint=True)

    def compare(self, cold_head_line=None, mutate_old=None, mutate_head=None, head_sources=None):
        old = ['pub(crate) fn previous(', '    ttl: Duration,', ') -> u8 {',
               '    check_old(ttl)', '}']
        new = ['fn replacement(', '    ttl: Duration,', ') -> bool {', '    check_new(ttl)', '}',
               'fn another(', '    ttl: Duration,', ') -> bool {', '    another_check(ttl)', '}']
        file = '/src/example.rs'
        old_rows = [dict(name='_RNvNtCs1_7omg_lib7example8previous', count=1, filenames=[file], regions=[
            [1,1,3,8,1,0,0,0],[4,5,4,19,1,0,0,0],[5,1,5,2,1,0,0,0]])]
        if mutate_old:
            mutate_old(old_rows)
        before = [(line,1) for line in range(1,6)]
        after = [(line,int(line != cold_head_line)) for line in range(1,11)]
        def mutate(base, head):
            base['data'][0]['functions'] = old_rows
            head['data'][0]['functions'] = [dict(name=f'_RNvNtCs2_7omg_lib7example{len(name)}{name}',
                count=1, filenames=[file], regions=[[first,1,first+2,10,1,0,0,0],
                [first+3,5,first+3,len(new[first+2])+1,int(first+3 != cold_head_line),0,0,0],
                [first+4,1,first+4,2,1,0,0,0]])
                for first,name in ((1,'replacement'),(6,'another'))]
            if mutate_head:
                mutate_head(head['data'][0]['functions'])
        sources = tuple({'src/example.rs': ('\n'.join(source)+'\n').encode()} for source in (old,new))
        sources[1].update(head_sources or {})
        return SourceAwareCoverageTests().compare(before, after, mutate, sources)

    def test_retires_only_the_old_header_projection(self):
        receipt = self.compare()
        proof, = receipt['retired_declarations']
        self.assertEqual((proof['line'], proof['head_candidate']), (2,2))
        self.assertEqual(proof['pairs'], [])
        self.assertEqual({key: value for key,value in receipt.items() if key.startswith('deleted_')},
            dict(deleted_summary_found=0, deleted_summary_hit=0, deleted_mapped=0, deleted_mapped_hit=0))

    def test_cold_new_executable_line_and_opaque_old_header_are_still_refused(self):
        with self.assertRaisesRegex(ValueError, 'New uncovered instrumented line: src/example.rs:4'):
            self.compare(cold_head_line=4)
        def opaque(owners):
            owners.append(dict(name='opaque', count=1, filenames=['/src/example.rs'],
                               regions=[[2,5,2,18,1,0,0,0]]))
        with self.assertRaises(ValueError):
            self.compare(mutate_old=opaque)

    def test_persisting_head_declaration_or_raw_root_blocks_neutrality(self):
        with self.assertRaisesRegex(ValueError, 'Unproved retained execution in replaced construct'):
            self.compare(head_sources={'src/different.rs': b'fn previous() {}\n'})
        def displaced_owner(owners):
            owners.append(dict(name='_RNvNtCs3_7omg_lib7example8previous', count=1,
                filenames=['/unselected/different.rs'], regions=[[1,1,1,5,1,0,0,0]]))
        with self.assertRaisesRegex(ValueError, 'Unproved retained execution in replaced construct'):
            self.compare(mutate_head=displaced_owner)

"""Line coverage checks for async leaves."""

import copy
import unittest
from collections import Counter

from .support import coverage


class InherentAsyncLeafTests(unittest.TestCase):
    def test_arch_install_preparation_keeps_each_reviewed_branch_in_a_compiled_copy(self):
        source = ['impl PackageManager for ArchPackageManager {','    fn install(&self) {',
                  '        let packages = packages.to_vec();','        Box::pin(async move {',
                  '            if packages.is_empty() {','                return Ok(());','            }',
                  '            crate::core::security::validate_package_names_or_files(&packages)?;',
                  '        })','    }','}']

        def scenario(modern, lose_empty=False):
            roots = []; owners = []
            for index,crate in enumerate(('aJq9CMLDmry','40j12eeWnis')):
                base = f'NvXs0_NtNtCs{crate}_7omg_lib16package_managers4arch'
                calls = (24,2)[index] if modern else (2,0)[index]
                empty = int(index==0 and not lose_empty)
                remaining = calls-empty
                root = dict(name=f'_R{base}NtB5_18ArchPackageManagerNtNtB7_6traits14PackageManager7install',
                            filenames=['/src/package_managers/arch.rs'],count=calls,
                            regions=[[3,13,3,21,calls,0,0,0],[3,24,3,32,calls,0,0,0],
                                     [3,33,3,39,calls,0,0,0],[4,9,4,17,calls,0,0,0]])
                roots.append(root); owners.append(root)
                hits=[calls,calls,calls,empty,remaining,remaining,remaining,int(modern and index==0)]
                positions=[(4,29,4,30),(5,16,5,24),(5,25,5,33),(6,24,6,30),(7,13,7,14),
                           (8,13,8,67),(8,68,8,77),(8,78,8,79)]
                owners.append(dict(root,name=f'_RNC{base}NtB7_18ArchPackageManagerNtNtB9_6traits14PackageManager7install0Bb_',
                                   regions=[[*slot,count,0,0,0] for slot,count in zip(positions,hits,strict=True)]))
            work = [100_000]
            counts = coverage._owner_line_counts({'regions':[r for o in owners for r in o['regions']]},
                                                  coverage._ObserverWork(work))
            return source,counts,(2,10,roots),owners,Counter(o['name'] for o in owners),4

        baseline = scenario(False)
        proof = coverage.retained_arch_install_prelude((baseline,scenario(True)),[100_000])
        self.assertEqual(proof['pairs'],[[line,line] for line in range(3,9)])
        self.assertIsNone(coverage.retained_arch_install_prelude((baseline,scenario(True,True)),[100_000]))

    def test_arch_audit_advisory_await_requires_all_copies_and_rejects_other_providers(self):
        def scenario(modern, fault=None, finish=False):
            scanner = 'crate::core::security::vulnerability::VulnerabilityScanner::new()'
            operation = ['                let operation = '+scanner, '                    .assess_arch_operation(',
                         '                        &before,',
                         '                        crate::core::security::vulnerability::AssessmentUse::Admission,',
                         '                    )'] if modern else [
                             '                let advisories = '+scanner, '                    .fetch_alsa_issues()']
            if fault=='provider':
                operation[1] = '                    .another_operation('
            source = ['impl PackageManager for ArchPackageManager {', '    fn security_audit(&self) {',
                      '        Some(Box::pin(async move {', '            use anyhow::Context;', '            async {',
                      *operation,'                    .await?;']
            line = 6+len(operation)
            if finish:
                if modern:
                    source.append('                operation.validate_now()?;')
                source.extend(['                Ok(result)','            }','            .await',
                               '            .context("Failed to query native security advisories")'])
                line = len(source)-1
            else:
                source.append('            }.await')
            source.extend(['        }))','    }','}'])
            roots = []; owners = []
            for index,crate in enumerate(('aJq9CMLDmry','40j12eeWnis')):
                base = f'NvXs0_NtNtCs{crate}_7omg_lib16package_managers4arch'
                root = dict(name=f'_R{base}NtB5_18ArchPackageManagerNtNtB7_6traits14PackageManager14security_audit',
                            filenames=['/src/package_managers/arch.rs'],count=3,regions=[[3,14,3,22,3,0,0,0]])
                roots.append(root); owners.append(root)
                hits = 2 if modern and index==1 else 0
                if fault!='missing' or index==0:
                    if finish:
                        completion = hits
                        if hits and fault=='pending-await':
                            completion -= 1
                        elif hits and fault=='missing-completion':
                            completion = 0
                        elif hits and fault=='extra-completion':
                            completion += 1
                        owners.append(dict(root,name=f'_RNC{base}NtB7_18ArchPackageManagerNtNtB9_6traits14PackageManager14security_audit0Bb_',
                                           count=hits,regions=[[line,14,line,19,hits,0,0,0],
                                                                [line+1,14,line+1,21,completion,0,0,0]]))
                    else:
                        owners.append(dict(root,name=f'_RNCNC{base}NtB9_18ArchPackageManagerNtNtBb_6traits14PackageManager14security_audit00Bd_',
                                           regions=[[6,operation[0].index(scanner)+1,line,27,hits,0,0,0],
                                                    [line,27,line,28,hits//2,0,0,0]]))
            work = [200_000]
            counts = coverage._owner_line_counts({'regions':[r for o in owners for r in o['regions']]},
                                                  coverage._ObserverWork(work))
            return source,counts,(2,len(source)-1,roots),owners,Counter(o['name'] for o in owners),line

        baseline = scenario(False)
        proof = coverage.retained_arch_advisory_await((baseline,scenario(True)),[200_000])
        self.assertEqual(proof['pairs'],[[8,11]])
        self.assertIsNone(coverage.retained_arch_advisory_await((baseline,scenario(True,'missing')),[200_000]))
        self.assertIsNone(coverage.retained_arch_advisory_await((baseline,scenario(True,'provider')),[200_000]))
        finished = coverage.retained_arch_advisory_await((scenario(False,finish=True),scenario(True,finish=True)),
                                                         [200_000],finish=True)
        self.assertEqual(finished['pairs'],[[11,15],[12,16]])
        previous_finish = scenario(False,finish=True)
        partial = coverage.retained_arch_advisory_await(
            (previous_finish,scenario(True,'pending-await',finish=True)),[200_000],finish=True)
        self.assertEqual(partial['pairs'],finished['pairs'])
        self.assertEqual(sorted(counts for _,counts in partial['compiled_waits'][1]),[[0,0],[2,1]])
        self.assertEqual(partial['mapped_credit'],[0,0])
        for control in ('missing-completion','extra-completion'):
            with self.subTest(control=control):
                self.assertIsNone(coverage.retained_arch_advisory_await(
                    (previous_finish,scenario(True,control,finish=True)),[200_000],finish=True))

    def test_arch_audit_entry_observes_both_box_and_future_in_each_compiled_copy(self):
        source = ['impl PackageManager for ArchPackageManager {', '    fn security_audit(&self) {',
                  '        Some(Box::pin(async move {', '            use anyhow::Context;',
                  '            async {', '                audit().await', '            }.await',
                  '        }))', '    }', '}']
        namespace = '7omg_lib16package_managers4arch'
        work = [200_000]

        def scenario(hits, fault=None):
            owners = []
            roots = []
            for crate in ('aJq9CMLDmry','40j12eeWnis'):
                base = f'NvXs0_NtNtCs{crate}_{namespace}'
                root = dict(name=f'_R{base}NtB5_18ArchPackageManagerNtNtB7_6traits14PackageManager14security_audit',
                            filenames=['/src/package_managers/arch.rs'],count=hits,regions=[[3,14,3,22,hits,0,0,0]])
                roots.append(root)
                owners.append(root)
                if fault != 'missing-future' or len(roots)==1:
                    child_hits = 0 if fault=='cold-future' and len(roots)==2 else hits
                    owners.append(dict(root,name=f'_RNC{base}NtB7_18ArchPackageManagerNtNtB9_6traits14PackageManager14security_audit0Bb_',
                                       count=child_hits,regions=[[3,34,3,35,child_hits,0,0,0]]))
                if fault != 'missing-inner' or len(roots)==1:
                    owners.append(dict(root,name=f'_RNCNC{base}NtB9_18ArchPackageManagerNtNtBb_6traits14PackageManager14security_audit00Bd_',
                                       regions=[[5,19,5,20,hits,0,0,0]]))
            projection = coverage._owner_line_counts({'regions':[r for o in owners for r in o['regions']]},
                                                     coverage._ObserverWork(work))
            return (source,projection,(2,9,roots),owners,Counter(o['name'] for o in owners),
                    coverage._construct_inventory(source,work),3)

        base = scenario(0)
        proof = coverage.retained_arch_audit_entry((base,scenario(1)),work)
        self.assertEqual(proof['pairs'],[[3,3],[5,5]])
        for fault in ('missing-future','cold-future','missing-inner'):
            with self.subTest(fault=fault):
                self.assertIsNone(coverage.retained_arch_audit_entry((base,scenario(1,fault)),work))

    def compare(self, kind, mutation=None):
        if kind == 'assigned':
            old = ['impl Manager {', '    async fn checked() {', '        let refreshed = async {',
                   '            before();', '        }', '        .await;', '    }', '}']
            new = [line.replace('before()', 'after()') for line in old]
            line = 3
        else:
            old = ['impl Manager {', '    async fn checked() {', '        old_source',
                   '            .error_for_status()', '            .with_context(|| format!("fixture"))?',
                   '            .bounded_json();', '    }', '}']
            new = [line.replace('old_source','new_source') for line in old]
            line = 5
        path = '/src/example.rs'
        docs = []
        for side, source in enumerate((old,new)):
            owners = []
            for slot in range(2):
                crate = 1+slot+side*2
                value = int(side and slot == 0)
                anchor = source[1].index('{')+1
                root = [[2,5,2,anchor-1,value,0,0,0]]
                parent = [[2,anchor,2,anchor+1,value,0,0,0],[7,5,7,6,value,0,0,0]]
                if kind == 'assigned':
                    start = source[line-1].index('refreshed')+1
                    opener = source[line-1].index('{')+1
                    parent.append([line,start,line,start+len('refreshed'),value,0,0,0])
                    child = [[line,opener,line,opener+1,value,0,0,0],[5,9,5,10,value,0,0,0]]
                    child_count = value
                else:
                    method = source[line-1].index('with_context')+1
                    question = source[line-1].index('?')+1
                    macro = source[line-1].index('format!')+1
                    parent.extend([[line,method,line,method+len('with_context'),value,0,0,0],
                                   [line,question,line,question+1,0,0,0,0]])
                    child = [[line,macro,line,macro+len('format!'),0,0,0,0]]
                    child_count = 0
                tail = f'MCs{crate}_7exampleNtB{{offset}}_7Manager7checked'
                for symbol, count, regions in ((f'_RNv{tail.format(offset=2)}',value,root),
                        (f'_RNCNv{tail.format(offset=4)}0B4_',value,parent),
                        (f'_RNCNCNv{tail.format(offset=6)}00B6_',child_count,child)):
                    owners.append(dict(name=symbol, count=count, filenames=[path], regions=sorted(regions)))
            docs.append(owners)
        if mutation:
            mutation(docs,line)
        files = {path:'example.rs'}
        return coverage.positive_source_fragments('example.rs',old,new,{line:0},{line:1},*docs,files,files,
                                                  [(line-1,line,line-1,line,[line])],
                                                  inherent_async_lines=((line,),(line,)))

    def test_closed_nested_inherent_phases_preserve_exact_entry_geometry(self):
        for kind,line in (('assigned',3),('context',5)):
            with self.subTest(kind=kind):
                pairs, receipts = self.compare(kind)
                self.assertEqual(pairs, {line:line})
                self.assertEqual(receipts[0]['kind'], 'inherent-async-leaf-entry')
                self.assertEqual(len(receipts[0]['async_copies']['base']), 2)
                self.assertEqual(len(receipts[0]['async_copies']['head']), 2)

    def test_refuses_missing_foreign_and_inconsistent_nested_phase_observations(self):
        def missing(docs,line): docs[1].pop(2)
        def other_copy(docs,line): docs[1][2]['name'] = docs[1][2]['name'].replace('Cs3_', 'Cs5_')
        def foreign(docs,line):
            docs[1].append(dict(copy.deepcopy(docs[1][2]),name='opaque'))
        def shifted(docs,line): docs[1][2]['regions'][0][1] += 1
        def disagree(docs,line): docs[1][1]['regions'][1][4] = 2
        for mutation in (missing, other_copy, foreign, shifted, disagree):
            with self.subTest(mutation=mutation.__name__), self.assertRaises(ValueError):
                self.compare('assigned',mutation)


class RetiredAssertionDelimiterTests(unittest.TestCase):
    def test_policy_grade_metadata_requires_the_executed_assertions_on_both_sides(self):
        name='src/core/security/policy.rs'
        filename='/src/'+name
        expected='SecurityGrade::Verified'
        diagnostic='"package names must not mint a Locked SLSA grade"'
        declaration='official_packages_are_verified_not_locked_by_name'
        def fixture(head,fault):
            expression='SecurityPolicy::source_grade(&package.package.origin)' if head else 'grade'
            lines=['#[cfg(test)]','mod tests {',
                   '    #[test]' if head else '    #[tokio::test]',
                   f'    {"async " if not head else ""}fn {declaration}() {{',
                   '        assert_eq!(',f'            {expression},',
                   f'            {expected},',f'            {diagnostic}','        );','    }','}']
            if head and fault=='different-expectation':
                lines[6]=lines[6].replace('Verified','Community')
            def slot(line,value,count=1):
                start=lines[line-1].index(value)+1
                return [line,start,line,start+len(value),count,0,0,0]
            symbol='_RNvNtNtNtNtCs1_7omg_lib4core8security6policy5tests'
            symbol+=f'{len(declaration)}{declaration}'
            raw=[slot(4,f'fn {declaration}()'),slot(10,'}')]
            regions=[slot(5,'assert_eq!')]
            if head:
                regions.extend([slot(6,'SecurityPolicy::source_grade',int(fault!='cold-comparison')),
                                slot(6,'&package.package.origin')])
                raw.extend(regions)
            else:
                raw.append([5,9,9,11,1,0,0,0])
            root=dict(name=symbol,filenames=[filename],count=1,regions=raw)
            owners=[root]
            if not head:
                owners.append(dict(root,name='_RNC'+symbol[2:]+'0Bb_',regions=regions))
            if fault=='foreign-region':
                owners.append(dict(root,name='foreign',regions=[slot(7,expected)],count=1))
            work=[2_000_000]
            counts=coverage._owner_line_counts({'regions':[r for owner in owners for r in owner['regions']]},
                                              coverage._ObserverWork(work))
            inventory=coverage._construct_inventory(lines,work)
            index=coverage.index_compiled_owner_sources(owners,{filename:name},work,{name})
            return (lines,inventory,counts),index

        def observe(fault=None):
            old,base=fixture(False,fault if fault=='foreign-region' else None)
            current,head=fixture(True,fault if fault!='foreign-region' else None)
            return coverage.retired_policy_grade_metadata(name,(7,7),(old,current),(base,head),[2_000_000])

        proof=observe()
        self.assertEqual(proof['retired_lines'],[[7,7],[8,8],[9,9]])
        self.assertEqual(proof['mapped_credit'],[0,0])
        for fault in ('different-expectation','cold-comparison','foreign-region'):
            with self.subTest(fault=fault):
                self.assertIsNone(observe(fault))

    def proof(self, mutation=None):
        name = 'src/example.rs'; path = '/src/example.rs'
        old = ['fn trial() {', '    for value in input {', '        assert_eq!(',
               '            value,', '            expected,', '        );', '    }', '}']
        new = ['fn trial() {', '    for value in replacement {', '        assert!(',
               '            accepts(value),', '            "fixture"', '        );', '    }', '}']
        before = {6:1}; after = {}
        owners = [[dict(name=f'_RNvNtCs{i}_7omg_lib7example5trial',count=1,filenames=[path],regions=[
            [1,1,1,12,1,0,0,0], *([[2,5,7,6,1,0,0,0]] if i==1 else []), [8,1,8,2,1,0,0,0]])]
            for i in (1,2)]
        expansions = [[],[]]; retained = []
        if mutation:
            mutation(old,new,before,after,owners,expansions,retained)
        work = [1_000_000]; files = {path:name}
        inventories = [coverage._construct_inventory(source,work) for source in (old,new)]
        indexes = [coverage.index_compiled_owner_sources(rows,files,work,{name}) for rows in owners]
        sides = [(source,inv,{id(owner):coverage.source_owner_span(owner,name,files,source)
                 for owner in owners[side]},counts,expansions[side])
                 for side,(source,inv,counts) in enumerate(zip((old,new),inventories,(before,after)))]
        head = set(inventories[1][5])
        for source in retained:
            head.update(coverage._construct_inventory(source,work)[5])
        return coverage.retired_assertion_delimiter(name,6,6,sides,indexes,(set(),head),work)

    def test_enclosing_ordinary_paint_supports_zero_credit_retirement(self):
        proof = self.proof()
        self.assertEqual(proof['base_range'], [3,6])
        self.assertEqual(proof['pairs'], [])
        self.assertEqual(proof['summary_credit'], [0,0])
        self.assertEqual(proof['mapped_credit'], [0,0])

    def test_refuses_nonassertions_real_paint_inconsistent_counts_and_retained_work(self):
        def changed(a,b,*_): b[5] = '        ) ;'
        def nonassertion(a,b,*_): b[2] = '        other!('
        def old_direct(a,b,c,d,owners,*_): owners[0][0]['regions'].append([6,9,6,11,1,0,0,0])
        def foreign_old(a,b,c,d,owners,*_):
            owners[0].append(dict(name='foreign',count=1,filenames=['/src/example.rs'],regions=[[6,9,6,11,1,0,0,0]]))
        def head_direct(a,b,c,d,owners,*_): owners[1][0]['regions'].append([6,9,6,11,0,0,0,0])
        def repeat(a,b,c,d,owners,expansions,retained): retained.append(a[:])
        def wrong_da(a,b,c,*_): c[6] = 2
        def head_da(a,b,c,d,*_): d[6] = 0
        def expand(a,b,c,d,owners,expansions,*_): expansions[1].append({'expanded':True})
        for mutation in (changed,nonassertion,old_direct,foreign_old,head_direct,repeat,wrong_da,head_da,expand):
            with self.subTest(mutation=mutation.__name__):
                self.assertIsNone(self.proof(mutation))

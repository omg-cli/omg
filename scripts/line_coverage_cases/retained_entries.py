"""Line coverage checks for retained entries."""

import copy
import unittest
from collections import Counter

from .support import coverage


class RetainedEnsureEntryTests(unittest.TestCase):
    def compare(self, *, local=False, fault=None, same_condition=False, terminal=False):
        name='src/package_managers/aur/client.rs' if local else 'src/example.rs'
        filename=f'/artifact/{name}'
        files={filename:name}
        sides=[]; indexes=[]
        work=[coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
        for side in range(2):
            source=['pub(crate) fn check(valid: bool) -> anyhow::Result<()> {']
            if local:
                source=['struct ReviewedSource;', 'impl ReviewedSource {',
                        '    fn capture(valid: bool) -> anyhow::Result<()> {',
                        '        fn visit(valid: bool) -> anyhow::Result<()> {',
                        '            if valid {']
            indentation='                ' if local else '    '
            condition='!valid' if side and not same_condition else 'valid'
            message='wrong fixture assertion' if side and fault=='changed-label' else 'owned fixture assertion'
            opener=len(source)+1
            conditions=[f'{condition},']
            slots=[condition]
            if terminal:
                bound='super::source_file::MAX_SOURCE_FILE_BYTES' if side else '16 * 1024 * 1024'
                limit='20_000' if side and fault=='changed-tail' else '10_000'
                operator='||' if side and fault=='different-guard' else '&&'
                slots=['metadata.is_file()',f'metadata.len() <= {bound}',f'files.len() < {limit}']
                conditions=[slots[0],f'    && {slots[1]}',f'    {operator} {slots[2]},']
            source.extend([f'{indentation}anyhow::ensure!(',*[f'{indentation}    {value}' for value in conditions],
                           f'{indentation}    "{message}: {{}}",',f'{indentation}    '+('new_display()' if side else 'old_display()'),
                           f'{indentation});'])
            if side and fault=='duplicate-label':
                source.append(f'{indentation}let _ = "{message}: {{}}";')
            if local:
                source.extend(['            }','            Ok(())','        }','        visit(valid)','    }','}'])
            else:
                source.extend(['    Ok(())','}'])
            first=4 if local else 1
            last=len(source)-3 if local else len(source)
            def row(line, text, count):
                col=source[line-1].index(text)+1
                return [line,col,line,col+len(text),count,0,0,0]
            owners=[]
            for copy in range(2):
                if side and fault=='missing-cold-copy' and copy==0:
                    continue
                counter=4 if copy else 0
                if side and fault=='moved-cold-state':
                    counter=2
                crate=f's{"cf"[side]}{copy}_'
                parent=None
                if local:
                    scope=('s0_' if side else 's_')
                    namespace=f'NtNtNtC{crate}7omg_lib16package_managers3aur6client'
                    parent=f'_RNvM{scope}{namespace}NtB{5 if side else 4}_14ReviewedSource7capture'
                    symbol=f'_RNvNvM{scope}{namespace}NtB{7 if side else 6}_14ReviewedSource7capture5visit'
                else:
                    symbol=f'_RNvNtC{crate}7omg_lib7example5check'
                if side and fault=='trailing-symbol' and copy:
                    symbol+='x'
                regions=[row(first,'fn',counter),row(last,'}',counter),
                         row(opener,'anyhow::ensure!',counter)]
                regions.extend(row(opener+offset,slot,0 if side and
                    (fault=='condition-cold' or fault=='terminal-cold' and offset==3) else counter)
                    for offset,slot in enumerate(slots,1))
                regions.append(row(opener+2+len(slots),'new_display' if side else 'old_display',counter))
                if side and fault=='missing-slot' and not copy:
                    del regions[2]
                owners.append(dict(name=symbol,filenames=[filename],count=counter,regions=regions))
                if parent and not (side and fault=='missing-parent' and copy):
                    owners.append(dict(name=parent,filenames=[filename],count=counter,
                        regions=[row(3,'fn',counter),row(len(source)-1,'}',counter)]))
            if side and fault=='foreign-owner':
                owners.append(dict(name='opaque',filenames=[filename],count=1,regions=[row(opener,'anyhow',1)]))
            counts=coverage._owner_line_counts({'regions':[r for owner in owners for r in owner['regions']]},
                                              coverage._ObserverWork(work))
            spans={id(owner):coverage.source_owner_span(owner,name,files,source) for owner in owners}
            sides.append((source,coverage._construct_inventory(source,work),spans,counts,opener))
            indexes.append(coverage.index_compiled_owner_sources(owners,files,work,{name}))
        return coverage.retained_ensure_entry(name,sides,indexes,work)

    def test_projects_exact_entry_in_plain_and_local_owners(self):
        for local in (False,True):
            with self.subTest(local=local):
                witness=self.compare(local=local)
                self.assertIsNotNone(witness)
                self.assertEqual(witness['instance_states'],[[False,True],[False,True]])
                self.assertEqual(len(witness['pairs']),1)
                self.assertEqual([len(side['parents']) for side in witness['observations']],[2 if local else 0]*2)

    def test_condition_projects_only_exact_source_and_complete_copy_counters(self):
        witness=self.compare(local=True,same_condition=True)
        self.assertEqual(witness['pairs'],[[6,6],[7,7]])
        self.assertEqual(witness['condition_pairs'],[[7,7]])
        for mode in ('changed-source','condition-cold'):
            with self.subTest(mode=mode):
                separate=self.compare(local=True,same_condition=mode!='changed-source',fault=mode)
                self.assertEqual(separate['pairs'],[[6,6]])
                self.assertEqual(separate['condition_pairs'],[])

    def test_terminal_guard_keeps_its_complete_copy_and_counter_obligations(self):
        witness=self.compare(local=True,terminal=True)
        self.assertEqual(witness['condition_pairs'],[[7,7],[9,9]])
        for fault in ('terminal-cold','changed-tail','different-guard'):
            with self.subTest(fault=fault):
                separate=self.compare(local=True,terminal=True,fault=fault)
                self.assertNotIn([9,9],separate['condition_pairs'])

    def test_rejects_foreign_or_incomplete_copy_and_source_evidence(self):
        for local in (False,True):
            faults=['changed-label','duplicate-label','missing-cold-copy','moved-cold-state',
                    'trailing-symbol','missing-slot','foreign-owner']
            if local:
                faults.append('missing-parent')
            for fault in faults:
                with self.subTest(local=local,fault=fault):
                    self.assertIsNone(self.compare(local=local,fault=fault))


class RetainedAlpmRegistrationTests(unittest.TestCase):
    def compare(self, fault=None):
        sides=[]; inventories=[]; all_names=[]; groups=[]
        filename='/artifact/src/package_managers/alpm_ops.rs'
        for side in range(2):
            original='setup_alpm_callbacks'
            declaration=original+'_in' if side else original
            parameters='alpm: &alpm::Alpm, refusals: &Refusals,'
            source=[]
            if side:
                forwarding='Omarchy' if fault=='wrong-forwarder' else 'Standard'
                source=['#[cfg(test)]',f'fn {original}({parameters}) -> ProgressTask {{',
                        f'    {declaration}(alpm, refusals, TransactionPolicy::{forwarding})','}']
            start=len(source)+1
            header=parameters+(' policy: TransactionPolicy,' if side else '')
            callback=('(Arc::clone(refusals), policy), |question, (refusals, policy)| {'
                      if side else 'Arc::clone(refusals), |question, refusals| {')
            source.extend([f'fn {declaration}({header}) -> ProgressTask {{',
                f'    alpm.set_question_cb({callback}',
                '        match question.question() {',
                '            alpm::Question::Replace(q) => {',
                '                let auto_accept = allowed();',
                '                let confirmed = if auto_accept {',
                '                    false' if side and fault=='different-branch' else '                    true',
                '                } else { false };', '            }',
                '            alpm::Question::RemovePkgs(q) => {',
                '                q.packages().iter().map(|package| package.name().to_string());',
                '            }',
                '            alpm::Question::SelectProvider(q) => {',
                '                q.providers().iter().map(|package| package.name().to_string());',
                '            }','        }','    });','    task','}'])
            end=len(source); first=start+5; last=first+1
            def slot(line,text,hits):
                col=source[line-1].index(text)+1
                return [line,col,line,col+len(text),hits,0,0,0]
            rows=[]; roots=[]
            for copy in range(2):
                count=1
                hits=1 if copy else 0
                mangled=(f'NvNtNtCs{side+1}{copy+1}_7omg_lib16package_managers8alpm_ops'
                         f'{len(declaration)}{declaration}')
                root_rows=[slot(start,'fn',count),slot(start+1,'alpm',count),
                           slot(start+1,'set_question_cb',count),slot(end,'}',count)]
                if side and fault=='missing-registration' and copy:
                    del root_rows[2]
                root=dict(name='_R'+mangled,filenames=[filename],regions=root_rows,count=count)
                roots.append(root); rows.append(root)
                condition='false' if side and fault=='different-branch' else 'true'
                condition_hits=0 if side and fault=='lost-accepted-branch' else hits
                child_rows=[slot(start+1,'{',hits),slot(first,'confirmed',hits),
                            slot(first,'auto_accept',hits),slot(last,condition,condition_hits),
                            slot(end-2,'}',hits)]
                rows.append(dict(root,name='_RNC'+mangled+'0B7_',regions=child_rows,count=hits))
                for offset,role in ((10,'00B9_'),(13,'0s_0B9_')):
                    if side and fault=='missing-descendant' and offset==10 and copy:
                        continue
                    leaves=[slot(start+offset,'package.name()',hits),slot(start+offset,'to_string',hits)]
                    if side and fault=='wrong-descendant-layout' and offset==10 and copy:
                        leaves[0][3]-=1
                    rows.append(dict(root,name='_RNCNC'+mangled+role,regions=leaves,count=hits))
            if side and fault=='foreign':
                rows.append(dict(roots[0],name='opaque',regions=[slot(last,'true',1)]))
            work=[coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
            counts=coverage._owner_line_counts({'regions':[r for owner in rows for r in owner['regions']]},
                                              coverage._ObserverWork(work))
            sides.append((source,coverage._construct_inventory(source,work),counts,first,last))
            inventories.append(rows); all_names.append(Counter(r['name'] for r in rows))
            groups.append({declaration:(start,end,roots)})
        return coverage.retained_alpm_replace_branch(sides,inventories,all_names,groups,work)

    def test_scopes_each_replace_branch_to_its_exact_registration_copy(self):
        scopes,owners,states=self.compare()
        self.assertEqual(states,[[(False,False,False),(True,True,True)]]*2)
        self.assertEqual([[len(row['descendants']) for row in side] for side in owners],[[2,2],[2,2]])

    def test_refuses_changed_registration_or_missing_branch_execution(self):
        for fault in ('wrong-forwarder','different-branch','lost-accepted-branch','missing-registration',
                      'missing-descendant','wrong-descendant-layout','foreign'):
            with self.subTest(fault=fault):
                self.assertIsNone(self.compare(fault))


class ColdArchSnapshotReaderTests(unittest.TestCase):
    def observe(self, fault=None):
        filename = 'src/core/security/vulnerability.rs'
        files = {'/artifact/' + filename: filename}
        declaration = '    pub async fn fetch_alsa_issues(&self) -> Result<Vec<AlsaIssue>, VulnerabilityError> {'
        sources = [
            ['        let response = self.client.get(ARCH_UPSTREAM_URL).send().await?;',
             '        Ok(response.json().await?)'],
            ['        let snapshot = self.arch_snapshot(AssessmentUse::Admission).await?;',
             '        Ok(snapshot.issues.clone())'],
        ]
        if fault == 'changed-wrapper':
            sources[1][0] = sources[1][0].replace('Admission', 'Review')
        work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
        sides = []
        indexes = []
        for side, body in enumerate(sources):
            source = ['impl VulnerabilityScanner {', declaration, *body, '    }', '}']
            owners = []
            futures = []
            def add(symbol, hits, geometry):
                owner = dict(name=symbol, count=hits, filenames=list(files),
                             regions=[[*position,hits,0,0,0] for position in geometry])
                owners.append(owner)
                return owner
            for crate, hits in (('saJq9CMLDmry_',0),('s40j12eeWnis_',int(
                    fault=='hot-baseline' if not side else fault!='cold-replacement'))):
                scope = 's2_' if side else 's_'
                namespace = f'M{scope}NtNtNtC{crate}7omg_lib4core8security13vulnerability'
                method = '_20VulnerabilityScanner17fetch_alsa_issues'
                add(f'_RNv{namespace}NtB{5 if side else 4}{method}',hits,
                    [(2,5,2,len(declaration)+1)])
                future_name = f'_RNCNv{namespace}NtB{7 if side else 6}{method}0'
                futures.append(add(future_name+('Bd_' if side else 'Bc_'),hits,[(2,5,5,6)]))
                if side and not hits and crate=='saJq9CMLDmry_':
                    futures.append(add(future_name+'CsiKC45NoN8w3_22real_world_integration',0,[(2,5,5,6)]))
                if not side:
                    nested = f'_RNCNCNv{namespace}NtB8{method}0'
                    suffixes = ('0Be_','s0_0Be_','s1_0Be_','s_0Be_')
                    if fault=='missing-cold-child':
                        suffixes=suffixes[:-1]
                    for suffix in suffixes:
                        add(nested+suffix,0,[(3,9,3,18)])
            observer = coverage._ObserverWork()
            raw = [region for owner in owners for region in owner['regions']]
            counts = dict(coverage._llvm22_rows(coverage._llvm22_segments(raw,observer),observer))
            spans = {id(owner):coverage.source_owner_span(owner,filename,files,source) for owner in futures}
            sides.append((source,spans,counts,futures))
            indexes.append(coverage.index_compiled_owner_sources(owners,files,work,{filename}))
        return coverage.replaced_cold_arch_snapshot_reader(filename,declaration,sides,indexes,work)

    def test_changed_arch_reader_admits_only_a_complete_cold_baseline(self):
        proof = self.observe()
        self.assertEqual(proof['summary_credit'], [0,0])
        self.assertEqual(proof['mapped_credit'], [0,0])
        self.assertEqual(proof['preserved_base_mapped'], [2,3,4,5])
        for fault in ('hot-baseline','missing-cold-child','cold-replacement','changed-wrapper'):
            with self.subTest(fault=fault):
                self.assertIsNone(self.observe(fault))


class RetainedSourceEntryTests(unittest.TestCase):
    def observe(self, name, variants, source_observer, *, fault=None):
        sides=[]; indexes=[]
        work=[coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
        files={'/artifact/'+name:name}
        for side,(source,line,markers,hit_counts,root_counts,scope) in enumerate(variants):
            owners=[]
            nested_test = '5tests' in scope
            for copy,(hits,count) in enumerate(zip(hit_counts,root_counts)):
                if side and fault=='missing-copy' and not copy:
                    continue
                depth = name.removeprefix('src/').count('/') + 1 + nested_test
                prefix = f'_RNv{"Nt" * depth}Cs{side+1}{copy+1}_7omg_lib'
                symbol=prefix+scope
                def region(number,text,value,end_number=None,end_text=None):
                    if isinstance(text, int):
                        return [number,text,end_number,end_text,value,0,0,0]
                    col=source[number-1].rindex(text)+1
                    if end_number is None:
                        end_number, end_column = number, col + len(text)
                    else:
                        end_column = source[end_number - 1].index(end_text) + len(end_text) + 1
                    return [number,col,end_number,end_column,value,0,0,0]
                raw=[region(4 if nested_test else 1,'fn',count),
                     region(len(source) - nested_test,'}',count)]
                raw.extend(region(*marker[:2], hits, *marker[2:]) for marker in markers)
                if side and fault=='missing-slot' and copy:
                    raw.pop()
                if side and fault=='prefix-lost' and copy:
                    raw[3][4]=0
                owner=dict(name=symbol,filenames=list(files),regions=raw,count=count)
                owners.append(owner)
            if side and fault=='foreign':
                owners.append(dict(owners[0],name='opaque',regions=[owners[0]['regions'][2]]))
            counts=coverage._owner_line_counts({'regions':[r for item in owners for r in item['regions']]},
                                              coverage._ObserverWork(work))
            spans={id(item):coverage.source_owner_span(item,name,files,source) for item in owners}
            sides.append((source,coverage._construct_inventory(source,work),spans,counts,line))
            indexes.append(coverage.index_compiled_owner_sources(owners,files,work,{name}))
        return coverage.retained_observed_entry(name,sides,indexes,work,source_observer)

    def test_sbom_duplicate_identity_guard_requires_every_retained_operation(self):
        repository = 'src/core/security/sbom_shared.rs'
        for fault in (None, 'changed-key', 'changed-package', 'changed-loop', 'changed-message',
                      'missing-copy', 'missing-slot', 'foreign', 'lost-hit', 'prefix-lost'):
            with self.subTest(fault=fault):
                variants = []
                for side in range(2):
                    packages = 'other' if side and fault == 'changed-loop' else 'installed'
                    key = 'key.clone()' if side else 'key'
                    if side and fault == 'changed-key':
                        key = 'alt.clone()'
                    package = 'other' if side and fault == 'changed-package' else 'package'
                    message = 'Other duplicate identity' if side and fault == 'changed-message' else 'Duplicate installed SBOM identity'
                    source = [
                        'pub(super) fn compose(installed: &[SecurityPackage], audit: Option<&SecurityAuditResult>, distro: Distro) -> anyhow::Result<Sbom> {',
                        '    let mut identities = std::collections::BTreeMap::new();',
                        f'    for package in {packages} {{',
                        '        let reference = purl(package, distro)?;',
                        f'        let key = ({package}.name.clone(), package.version.clone(), package.architecture.clone(),);',
                        '        anyhow::ensure!(',
                        f'            identities.insert({key}, reference.clone()).is_none(),',
                        f'            "{message}"',
                        '        );',
                        '    }',
                        '}',
                    ]
                    offsets = ([(13, 23), (13, 62), (24, 30), (31, 34), (35, 40), (63, 70)]
                               if side else [(13, 23), (13, 54), (24, 30), (31, 34), (55, 62)])
                    markers = [(6, 'anyhow::ensure!'), *((7, low, 7, high) for low, high in offsets)]
                    hits = (1, 17) if side else (0, 14)
                    if side and fault == 'lost-hit':
                        hits = (0, 0)
                    variants.append((source, 6, markers, hits, (9, 15) if side else (6, 10),
                                     '4core8security11sbom_shared7compose'))
                proof = self.observe(repository, variants, coverage.sbom_identity_guard_entry_source,
                                     fault=fault)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['pairs'], [[6, 6]])
                else:
                    self.assertIsNone(proof)

    def test_aur_dependency_filter_migration_keeps_collection_work(self):
        filename = 'src/package_managers/aur_deps.rs'
        for fault in (None, 'wrong-output', 'wrong-receiver', 'missing-copy', 'missing-slot', 'foreign', 'lost-hit'):
            with self.subTest(fault=fault):
                variants = []
                for side in range(2):
                    names = 'other_outputs' if side and fault == 'wrong-output' else 'selected_outputs'
                    target = 'elsewhere' if side and fault == 'wrong-receiver' else 'dependencies'
                    filter_call = ('internal_dependencies.contains(dependency)' if side
                                   else 'all_outputs.contains(dependency_name(dependency))')
                    source = [
                        'fn dependency_plan(srcinfo: &SourceInfoV1, requested_outputs: &[String],) -> Result<(Vec<String>, Vec<String>)> {',
                        '    let mut dependencies = Vec::new();',
                        f'    for output in &{names} {{',
                        '        let package = &packages[output];',
                        f'        {target}.extend(',
                        '            package',
                        '                .dependencies',
                        '                .iter()',
                        '                .map(ToString::to_string)',
                        f'                .filter(|dependency| !{filter_call}),',
                        '        );',
                        '    }',
                        '    Ok((dependencies, selected_outputs.into_iter().collect()))',
                        '}',
                    ]
                    hits = (0, 5) if side else (0, 3)
                    if side and fault == 'lost-hit':
                        hits = (0, 0)
                    markers = [(5, target), (5, 'extend'), (6, 'package', 8, '    .iter()'),
                               (9, 'map')]
                    variants.append((source, 5, markers, hits, (0, 2),
                                     '16package_managers8aur_deps15dependency_plan'))
                proof = self.observe(filename, variants, coverage.aur_dependency_extension_entry_source, fault=fault)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['pairs'], [[5, 5], [6, 6], [7, 7], [8, 8], [9, 9]])
                else:
                    self.assertIsNone(proof)

    def map_entry(self, fault=None):
        variants=[]
        for side in range(2):
            result='Result<Vec<UpdateInfo>>' if side else 'Vec<UpdateInfo>'
            value='alpm::Package' if side else 'str'
            if side and fault=='changed-map-type':
                value='Other'
            count_method='count' if side and fault=='changed-precondition' else 'len'
            source=[f'pub(crate) fn collect_updates(alpm: &alpm::Alpm) -> {result} {{',
                    '    let localdb = alpm.localdb();','    let syncdbs = alpm.syncdbs();',
                    f'    let local_pkg_count = localdb.pkgs().{count_method}();',
                    f'    let mut sync_map: ahash::AHashMap<&str, (&{value}, &str)> =',
                    '        ahash::AHashMap::with_capacity(local_pkg_count);',
                    '    finish(sync_map)','}']
            hits=(6,7) if side else (0,4)
            if side and fault=='lost-hit':
                hits=(0,0)
            variants.append((source,6,[(6,'ahash::AHashMap::with_capacity'),(6,'local_pkg_count')],
                             hits,hits,'16package_managers8alpm_ops15collect_updates'))
        return self.observe('src/package_managers/alpm_ops.rs',variants,coverage.map_initializer_entry_source,fault=fault)

    def test_retains_initial_map_allocation_after_key_type_changes(self):
        for fault in (None, 'conditional', 'missing-copy', 'missing-slot', 'foreign'):
            with self.subTest(fault=fault):
                variants = []
                for side, key in enumerate(('String', 'CacheArchiveGroup')):
                    prefix = ['    if dry_run { return Ok((0, 0)); }'] if side and fault == 'conditional' else []
                    source = [
                        'fn clean_cache_internal(keep_versions: usize, dry_run: bool) -> Result<(usize, u64)> {',
                        *prefix,
                        f'    let mut packages: ahash::AHashMap<{key}, Vec<(std::path::PathBuf, String)>> =',
                        '        ahash::AHashMap::new();',
                        '    finish(packages)',
                        '}',
                    ]
                    call = 3 + len(prefix)
                    hits = (36, 14) if side else (0, 4)
                    variants.append((source, call, [(call, 'ahash::AHashMap::new')],
                                     hits, hits, '16package_managers8alpm_ops20clean_cache_internal'))
                proof = self.observe('src/package_managers/alpm_ops.rs', variants,
                                     coverage.map_initializer_entry_source, fault=fault)
                if fault is None:
                    self.assertEqual(proof['pairs'], [[3, 3]])
                    self.assertEqual(proof['instance_states'], [[False, True], [True, True]])
                else:
                    self.assertIsNone(proof)

    def test_cache_insert_retains_only_the_observed_chain_lines(self):
        for fault in (None, 'changed-receiver', 'changed-guard', 'missing-copy',
                      'missing-slot', 'foreign', 'lost-hit'):
            with self.subTest(fault=fault):
                variants = []
                for side, key in enumerate(('String', 'CacheArchiveGroup')):
                    mapped = 'CacheArchiveGroup { name: base.to_owned() }' if side else 'base.to_owned()'
                    receiver = 'other' if side and fault == 'changed-receiver' else 'packages'
                    parser = 'different_parser' if side and fault == 'changed-guard' else 'package_cache_info'
                    source = [
                        'fn clean_cache_internal(keep_versions: usize, dry_run: bool) -> Result<(usize, u64)> {',
                        f'    let mut packages: ahash::AHashMap<{key}, Vec<(std::path::PathBuf, String)>> =',
                        '        ahash::AHashMap::new();',
                        f'    if let Some((base, ver)) = {parser}(&filename) {{',
                        f'        {receiver}',
                        f'            .entry({mapped})',
                        '            .or_default()',
                        '            .push((path, ver.to_string()));',
                        '    }',
                        '    finish(packages)',
                        '}',
                    ]
                    hits = (12, 14) if side else (0, 10)
                    if side and fault == 'lost-hit':
                        hits = (0, 0)
                    markers = [(4, '{', 9, '    }'), (5, receiver), (5, receiver, 7, '            .or_default()'),
                               (8, 'push'), (8, 'path')]
                    variants.append((source, 5, markers, hits, (4, 4) if side else (0, 4),
                                     '16package_managers8alpm_ops20clean_cache_internal'))
                proof = self.observe('src/package_managers/alpm_ops.rs', variants,
                                     coverage.alpm_cache_receiver_entry_source, fault=fault)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['pairs'], [[5, 5], [7, 7], [8, 8]])
                    self.assertEqual(proof['instance_states'], [[False, True], [True, True]])
                else:
                    self.assertIsNone(proof)

    def test_tail_diagnostic_keeps_the_observed_call_and_argument_after_wording_changes(self):
        for fault in (None, 'changed-format', 'changed-argument', 'missing-copy', 'missing-slot',
                      'foreign', 'lost-hit'):
            with self.subTest(fault=fault):
                variants = []
                for side in range(2):
                    message = 'Refused package or signing key' if side else 'Refused package'
                    slot = '{reason}' if side and fault == 'changed-format' else '{}'
                    argument = 'other' if side and fault == 'changed-argument' else 'details'
                    source = [
                        'fn question_refusal_error(refusals: &Mutex<AlpmQuestionRefusals>) -> Option<anyhow::Error> {',
                        '    let mut details = Vec::new();',
                        *(['    if refusals.key_import_refused { details.push("key".to_owned()); }'] if side else []),
                        '    Some(anyhow::anyhow!(',
                        f'        "{message}: {slot}",',
                        f'        {argument}.join("; ")',
                        '    ))',
                        '}',
                    ]
                    first = 3 + side
                    markers = [(first, 'Some', first + 3, '    ))'),
                               (first, 'anyhow::anyhow!'), (first + 2, argument)]
                    hits = (5, 4) if side else (0, 3)
                    if side and fault == 'lost-hit':
                        hits = (0, 0)
                    variants.append((source, first, markers, hits, (10, 10),
                                     '16package_managers8alpm_ops22question_refusal_error'))
                proof = self.observe('src/package_managers/alpm_ops.rs', variants,
                                     coverage.alpm_refusal_diagnostic_entry_source, fault=fault)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['pairs'], [[3, 4], [5, 6], [6, 7]])
                else:
                    self.assertIsNone(proof)

    def test_download_user_context_preserves_both_success_and_error_regions(self):
        for fault in (None, 'different-setter', 'missing-copy', 'prefix-lost', 'foreign'):
            with self.subTest(fault=fault):
                variants = []
                for side in range(2):
                    inputs = ['    let download_user = pacman_config.download_user.as_deref();'] if side else []
                    user = 'download_user' if side else 'pacman_config.download_user.as_deref()'
                    setter = 'set_other_user' if side and fault == 'different-setter' else 'set_sandbox_user'
                    source = [
                        'fn configure_transaction_options(alpm: &mut alpm::Alpm, pacman_config: &crate::core::pacman_conf::PacmanConfig) -> Result<()> {',
                        *inputs,
                        f'    alpm.{setter}({user})',
                        '        .context("Failed to configure pacman DownloadUser")?;',
                        '    Ok(())',
                        '}',
                    ]
                    line = 3 + side
                    markers = [(line, 'context'), (line, '?')]
                    variants.append((source, line, markers, (4, 7), (8, 10),
                                     '16package_managers8alpm_ops29configure_transaction_options'))
                proof = self.observe('src/package_managers/alpm_ops.rs', variants,
                                     coverage.alpm_option_context_source, fault=fault)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['pairs'], [[3, 4]])
                else:
                    self.assertIsNone(proof)

    def test_architecture_context_tracks_the_error_exit_after_changing_the_input(self):
        variants = []
        for side, argument in enumerate(('architectures', 'architectures.iter().map(String::as_str)')):
            source = [
                'fn configure_transaction_options(alpm: &mut alpm::Alpm, pacman_config: &crate::core::pacman_conf::PacmanConfig) -> Result<()> {',
                f'    alpm.set_architectures({argument})',
                '        .context("Failed to configure package architecture validation")?;',
                '    Ok(())',
                '}',
            ]
            variants.append((source, 3, [(3, 'context'), (3, '?')], (4, 7), (8, 10),
                             '16package_managers8alpm_ops29configure_transaction_options'))
        result = self.observe('src/package_managers/alpm_ops.rs', variants,
                              coverage.alpm_option_context_source)
        self.assertIsNotNone(result)
        self.assertEqual(result['pairs'], [[3, 3]])

    def test_holdpkg_keeps_the_same_observed_error_check_after_changing_the_fixture(self):
        for fault in (None, 'wrong-callee', 'missing-slot', 'foreign'):
            with self.subTest(fault=fault):
                variants = []
                for side, invalid_pattern in enumerate(('"["', '"held\\0"')):
                    callee = 'other_check' if side and fault == 'wrong-callee' else 'ensure_removals_not_held'
                    source = [
                        '#[cfg(test)]', 'mod tests {', '    #[test]',
                        '    fn invalid_hold_pkg_patterns_fail_closed() {',
                        f'        let error = {callee}(["anything"], &[{invalid_pattern}.to_string()])',
                        '            .expect_err("invalid HoldPkg patterns must not be ignored");',
                        '        assert!(error.to_string().contains("Invalid HoldPkg pattern"));',
                        '    }', '}',
                    ]
                    slots = [(6, 'expect_err'), (6, '"invalid HoldPkg patterns must not be ignored"')]
                    variants.append((source, 6, slots, (1, 1), (1, 1),
                                     '16package_managers8alpm_ops5testss_37invalid_hold_pkg_patterns_fail_closed'))
                proof = self.observe('src/package_managers/alpm_ops.rs', variants,
                                     coverage.alpm_holdpkg_expected_error_source, fault=fault)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['pairs'], [[6, 6]])
                else:
                    self.assertIsNone(proof)

    def alpm_record_entry(self, fault=None):
        variants = []
        for side in range(2):
            result = 'Result<Vec<UpdateInfo>>' if side else 'Vec<UpdateInfo>'
            binding = 'sync_pkg' if side else 'sync_ver_str'
            compare_version = 'sync_pkg.version().as_str()' if side else binding
            guard = ' && !sync_pkg.should_ignore()' if side and fault != 'ignored-package-guard' else ''
            new_version = 'sync_pkg.version()' if side else binding
            receiver = 'other' if side and fault == 'changed-record-receiver' else 'updates'
            source = [
                f'pub(crate) fn collect_updates(alpm: &alpm::Alpm) -> {result} {{',
                '    for pkg in localdb.pkgs() {',
                *(['        if pkg.should_ignore() { continue; }']
                  if side and fault != 'ignored-installed-guard' else []),
                '        let name = pkg.name();',
                '        let local_ver_str = pkg.version().as_str();',
                f'        if let Some(&({binding}, repo)) = sync_map.get(name){guard}',
                f'            && alpm::vercmp({compare_version}, local_ver_str) == std::cmp::Ordering::Greater',
                '        {',
                f'            {receiver}.push(UpdateInfo {{',
                '                name: name.to_string(),',
                '                old_version: local_ver_str.to_string(),',
                f'                new_version: {new_version}.to_string(),',
                '                repo: repo.to_string(),',
                '            });',
                '        }',
                '    }',
                '    Ok(updates)' if side else '    updates',
                '}',
            ]
            line = next(index for index, row in enumerate(source, 1) if 'push(UpdateInfo' in row)
            markers = [
                (line - 1, '{', line + 6, '}'), (line, receiver), (line, 'push'),
                (line + 1, 'name'), (line + 1, 'to_string'),
                (line + 2, 'local_ver_str'), (line + 2, 'to_string'),
                (line + 3, new_version), (line + 3, 'to_string'),
                (line + 6, '}'),
            ]
            hits = (9, 72) if side and fault != 'lost-hit' else (0, 0 if side else 4)
            root_counts = (14, 28) if side else (0, 4)
            variants.append((source, line, markers, hits, root_counts, '16package_managers8alpm_ops15collect_updates'))
        return self.observe('src/package_managers/alpm_ops.rs', variants, coverage.alpm_update_record_entry_source,
                            fault=fault)

    def test_alpm_update_requires_the_guarded_branch_and_bound_record_entry(self):
        proof = self.alpm_record_entry()
        self.assertEqual(proof['pairs'], [[8, 9], [9, 10], [10, 11], [12, 13], [13, 14], [14, 15]])
        self.assertEqual(proof['instance_states'], [[False, True], [True, True]])
        for fault in ('ignored-package-guard', 'ignored-installed-guard', 'changed-record-receiver',
                      'lost-hit', 'missing-copy', 'missing-slot', 'foreign'):
            with self.subTest(fault=fault):
                self.assertIsNone(self.alpm_record_entry(fault))

    def repeated_ensure(self,fault=None):
        variants=[]
        for side in range(2):
            sibling='1' if side and fault=='same-control-role' else '0'
            source=['fn checked() -> anyhow::Result<()> {']
            repeated=not (side and fault=='outside-loop')
            source.append('    for value in [0, 1] {' if repeated else '    let value = 1;')
            source.extend([f'        if value == {sibling} {{',
                           '            anyhow::ensure!(',
                           '                true,',
                           '                "same diagnostic"',
                           '            );',
                           '        }',
                           '        if value == 1 {',
                           '            anyhow::ensure!(',
                           '                true,',
                           '                "same diagnostic"',
                           '            );',
                           '        }'])
            if repeated:
                source.append('    }')
            source.extend(['    Ok(())','}'])
            hits=(0,3) if side else (0,2)
            if side and fault=='cold-entry-count':
                hits=(3,3)
            variants.append((source,10,[(10,'anyhow::ensure!'),(11,'true')],hits,(0,1),'7example7checked'))
        return self.observe('src/example.rs',variants,coverage.ensure_entry_source,fault=fault)

    def leading_ensure(self, fault=None):
        variants=[]
        for side in range(2):
            receiver='other' if side and fault=='changed-receiver' else 'path'
            operand=f'{receiver}.is_file()'
            operator='||' if side and fault=='not-conjunction' else '&&'
            suffix='new_limit()' if side else 'old_limit()'
            source=['fn checked() -> anyhow::Result<()> {',
                    '    anyhow::ensure!(',f'        {operand}',f'            {operator} {suffix},',
                    '        "same diagnostic"','    );','    Ok(())','}']
            markers=[(2,'anyhow::ensure!'),(3,operand),(4,suffix)]
            if side and fault=='foreign-prefix-paint':
                markers.append((3,'    '))
            variants.append((source,2,markers,(0,1),(0,1),'7example7checked'))
        return self.observe('src/example.rs',variants,coverage.ensure_entry_source,fault=fault)

    def test_changed_tail_leaves_only_the_exact_first_conjunct(self):
        proof=self.leading_ensure()
        self.assertEqual(proof['pairs'],[[2,2],[3,3]])
        self.assertEqual(proof['condition_pairs'],[[3,3]])
        for fault in ('changed-receiver','not-conjunction','foreign-prefix-paint','prefix-lost'):
            with self.subTest(fault=fault):
                proof=self.leading_ensure(fault)
                self.assertEqual(proof['pairs'],[[2,2]])
                self.assertEqual(proof['condition_pairs'],[])

    def test_super_visible_duplicate_identity_guard_preserves_its_entry(self):
        variants = []
        for key in ('key', 'key.clone()'):
            condition = f'identities.insert({key}, reference.clone()).is_none()'
            source = [
                'pub(super) fn compose(installed: &[Package]) -> anyhow::Result<()> {',
                '    for package in installed {',
                '        anyhow::ensure!(',
                f'            {condition},',
                '            "Duplicate installed SBOM identity"',
                '        );',
                '    }',
                '    Ok(())',
                '}',
            ]
            variants.append((source,3,[(3,'anyhow::ensure!'),(4,condition)],
                             (0,2),(0,1),'4core8security11sbom_shared7compose'))
        def observe(fault=None):
            return self.observe('src/core/security/sbom_shared.rs',variants,
                                coverage.ensure_entry_source,fault=fault)
        self.assertEqual(observe()['pairs'], [[3, 3]])
        self.assertIsNone(observe('missing-copy'))
        self.assertIsNone(observe('foreign'))


    def test_map_initializer_tracks_both_copies_when_a_cold_copy_executes(self):
        proof=self.map_entry()
        self.assertEqual(proof['pairs'],[[6,6]])
        self.assertEqual(proof['instance_states'],[[False,True],[True,True]])
        self.assertEqual([[copy['entry_count'] for copy in side['owners']] for side in proof['observations']],
                         [[0,4],[6,7]])
        for fault in ('lost-hit','missing-copy','missing-slot','foreign','changed-map-type','changed-precondition'):
            with self.subTest(fault=fault):
                self.assertIsNone(self.map_entry(fault))

    def test_duplicate_labels_and_repeated_hits_require_distinct_loop_control(self):
        proof=self.repeated_ensure()
        self.assertEqual(proof['pairs'],[[10,10],[11,11]])
        self.assertEqual(proof['instance_states'],[[False,True],[False,True]])
        for fault in ('same-control-role','outside-loop','cold-entry-count'):
            with self.subTest(fault=fault):
                self.assertIsNone(self.repeated_ensure(fault))

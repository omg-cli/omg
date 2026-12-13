"""Line coverage checks for policy."""

import copy
import unittest
from collections import Counter

from .support import coverage


class AsyncPolicyUnavailableAssertionTests(unittest.TestCase):
    def observe(self, typed, fault=None):
        lines=['#[cfg(test)]','mod tests {','    #[tokio::test]',
               '    async fn checked() -> anyhow::Result<()> {']
        if typed:
            mode='FreshSnapshot' if fault=='changed-policy' else 'Review'
            lines.extend(['        let service = update_service(',
                '            SecurityPolicy {',
                f'                advisory_requirement: AdvisoryRequirement::{mode},',
                '                ..policy','            },',
                '            std::sync::Arc::new(FailingVulns),','        )',
                '        .expect("construct the fake package-service fixture");',
                '        let error = service','            .update()','            .await',
                '            .expect_err("review must preserve unavailable evidence");'])
        assertion=len(lines)+1
        lines.append('        assert!(')
        if typed:
            reason='different' if fault=='changed-reason' else 'osv unavailable'
            lines.append('            matches!(error.downcast_ref::<VulnerabilityError>(), '
                         f'Some(VulnerabilityError::Unavailable {{ reason }}) if reason == "{reason}")')
        else:
            lines.extend(['            check_prepared_with_source(&policy, package(false), &FailingVulns)',
                          '                .await','                .is_err()'])
        lines.extend(['        );','        Ok(())','    }','}'])
        first,end=4,len(lines)-1
        def marker(line,text,count=1):
            col=lines[line-1].index(text)+1
            return [line,col,line,col+len(text),count,0,0,0]
        opening=lines[3].index('{')+1
        filename='/artifact/src/example.rs'
        root_symbol='_RNvNtNtCs1_7omg_lib7example5tests7checked'
        root=dict(name=root_symbol,filenames=[filename],count=1,
                  regions=[[4,11,4,opening-1,1,0,0,0],marker(end-1,'Ok(())'),marker(end,'}')])
        raw=[marker(4,'{'),marker(assertion,'assert!'),marker(end-1,'Ok(())')]
        if typed:
            raw.extend([marker(10,'std::sync::Arc::new(FailingVulns)'),
                        [13,21,15,19,1,0,0,0],marker(16,'expect_err'),marker(assertion+1,'downcast_ref')])
        else:
            raw.extend([marker(assertion+1,'check_prepared_with_source'),
                        marker(assertion+1,'&FailingVulns'),marker(assertion+2,'await'),
                        marker(assertion+3,'is_err')])
        if fault=='missing-await':
            del raw[4]
        if fault=='missing-tail':
            del root['regions'][1]
        owners=[root,dict(root,name='_RNC'+root_symbol[2:]+'0B7_',regions=raw)]
        if fault=='foreign':
            owners.append(dict(root,name='opaque',regions=[marker(assertion,'assert!')]))
        work=[coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
        counts=coverage._owner_line_counts({'regions':[r for item in owners for r in item['regions']]},
                                          coverage._ObserverWork(work))
        inventory=coverage._construct_inventory(lines,work)
        return coverage.async_policy_unavailable_assertion('src/example.rs',lines,counts,(first,end,[root]),
            owners,Counter(item['name'] for item in owners),inventory,assertion,assertion,work)

    def test_requires_executed_terminal_assertion_and_exact_typed_driver(self):
        old, head=[self.observe(typed) for typed in (False,True)]
        self.assertEqual(old[0],head[0])
        self.assertEqual([item[1]['typed'] for item in (old,head)],[False,True])
        self.assertEqual([item[1]['entry'][1] for item in (old,head)],[9,9])
        for fault in ('changed-policy','changed-reason','missing-await','missing-tail','foreign'):
            with self.subTest(fault=fault):
                self.assertIsNone(self.observe(True,fault))


class PreparedPolicyEnvironmentEntryTests(unittest.TestCase):
    def observe(self, modern, fault=None, *, file_checks=False):
        lines=['#[cfg(test)]','mod tests {','    #[cfg(debug_assertions)]','    #[test]',
               '    fn checked() -> anyhow::Result<()> {','        let directory = tempfile::tempdir()?;']
        if modern:
            lines.append('        let data_dir = directory.path().join("data");')
        call=len(lines)+1
        config='OMG_CACHE_DIR' if fault=='changed-config' else 'OMG_CONFIG_DIR'
        lines.extend(['        temp_env::with_vars(','            [',
                      f'                ("{config}", Some(directory.path().as_os_str())),',
                      '                ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("1"))),',
                      '                ("OMG_DATA_DIR", Some(data_dir.as_os_str())),' if modern else
                      '                ("OMG_TEST_DISTRO", Some(std::ffi::OsStr::new("fedora"))),',
                      '            ],','            || -> anyhow::Result<()> {'])
        opening=len(lines)
        if modern:
            field='other_field' if fault=='lost-legacy-control' else 'advisory_requirement'
            lines.extend([f'                policy.remove("{field}");',
                          '                assert_eq!(loaded.advisory_requirement, AdvisoryRequirement::Review);'])
        else:
            lines.append('                let package = || { 1 };')
        if file_checks:
            path_line=len(lines)+1
            name='other.toml' if fault=='changed-path' else 'policy.toml'
            content='legacy' if modern else 'SecurityPolicy::default()'
            lines.extend([f'                let path = directory.path().join("{name}");',
                          f'                let bytes = toml::to_string(&{content})?;',
                          '                fs::write(&path, &bytes)?;'])
            driver='runtime.block_on(service.update())' if modern else 'check_prepared_packages(package())'
            legacy='legacy ' if modern else ''
            reason=('osv unavailable' if modern else
                    'OSV has no configured ecosystem for the running package backend')
            if fault=='changed-error':
                reason='different source'
            lines.extend([f'                let error = {driver}.expect_err("explicit policy requires available '
                          f'advisory evidence even when all {legacy}fields have their default values");',
                          '                assert!(',
                          '                    matches!(error.downcast_ref::<VulnerabilityError>(), '
                          f'Some(VulnerabilityError::Unavailable {{ reason }}) if reason == "{reason}")',
                          '                );'])
        lines.extend(['                assert_eq!(fs::read_to_string(&path)?, bytes);',
                      '                Ok(())','            },','        )','    }','}'])
        closing=len(lines)-3
        def row(line,text,count=1):
            col=lines[line-1].index(text)+1
            return [line,col,line,col+len(text),count,0,0,0]
        symbol='_RNvNtNtCs1_7omg_lib7example5tests7checked'
        root=dict(name=symbol,filenames=['/artifact/src/example.rs'],count=2,
                  regions=[row(5,'fn checked()',2),row(6,'directory'),row(call,'temp_env::with_vars'),
                           [call+1,13,opening-1,14,1,0,0,0],row(len(lines)-1,'}',2)])
        if fault!='missing-config-region':
            root['regions'].append(row(call+2,lines[call+1].strip().removesuffix(',')))
        if fault!='missing-test-mode-region':
            root['regions'].append(row(call+3,'"OMG_TEST_MODE"',int(fault!='cold-test-mode')))
        child=dict(root,name='_RNC'+symbol[2:]+'0B7_',count=1,
                   regions=[row(opening,'{',0 if fault=='cold-opener' else 1),row(closing,'}')])
        if file_checks:
            write,assertion,readback=path_line+2,path_line+4,closing-2
            check=assertion+1
            binding=row(check,'reason')
            guard=lines[check-1].index('reason',binding[1]+len('reason')-1)+1
            child['regions'].extend([
                row(path_line,'path'),row(path_line,'directory.path()'),row(path_line,'join'),
                row(write,'fs::write'),row(write,'&path'),row(write,'&bytes'),
                row(write,'?',int(fault=='unexpected-write-early-exit')),
                row(assertion,'assert!'),row(check,'matches!'),row(check,'downcast_ref'),binding,
                [check,guard,check,guard+len('reason'),1,0,0,0],
                row(readback,'assert_eq!'),row(readback,'fs::read_to_string'),row(readback,'&path'),
                row(closing-1,'Ok(())')])
            if fault!='missing-cold-readback':
                child['regions'].append(row(readback,'?',0))
            child['regions'].sort()
        owners=[root,child]
        if not modern and fault!='missing-factory':
            owners.append(dict(root,name='_RNCNC'+symbol[2:]+'00B9_',count=1,
                               regions=[row(opening+1,'{ 1 }')]))
        if fault=='foreign':
            owners.append(dict(root,name='opaque',regions=[row(opening,'{')]))
        work=[coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
        counts=coverage._owner_line_counts({'regions':[r for item in owners for r in item['regions']]},
                                          coverage._ObserverWork(work))
        inventory=coverage._construct_inventory(lines,work)
        return coverage.prepared_policy_environment_entry('src/example.rs',lines,counts,(5,len(lines)-1,[root]),
            owners,Counter(item['name'] for item in owners),inventory,opening,work)

    def test_single_config_entry_binds_the_call_argument_and_callback(self):
        def observe(operation, fault=None):
            key = 'OMG_CACHE_DIR' if fault == 'wrong-key' else 'OMG_CONFIG_DIR'
            capture = 'other' if fault == 'wrong-capture' else 'directory'
            lines = ['#[cfg(test)]', 'mod tests {', '    #[test]',
                     '    fn checked() -> anyhow::Result<()> {',
                     '        let directory = tempfile::tempdir()?;',
                     '        temp_env::with_var(', f'            "{key}",',
                     f'            Some({capture}.path()),',
                     '            || -> anyhow::Result<()> {', f'                {operation}()?;',
                     '                Ok(())', '            },', '        )', '    }', '}']
            def slot(line, value, count=1):
                start = lines[line-1].index(value)+1
                return [line,start,line,start+len(value),count,0,0,0]
            symbol = '_RNvNtNtCs1_7omg_lib7example5tests7checked'
            argument = slot(8, f'Some({capture}.path())', int(fault != 'cold-argument'))
            root = dict(name=symbol, count=2, filenames=['/artifact/src/example.rs'], regions=[
                slot(4, 'fn checked() -> anyhow::Result<()>', 2), slot(5, 'directory'),
                slot(6, 'temp_env::with_var'), argument, slot(14, '}', 2)])
            child = dict(root, name='_RNC'+symbol[2:]+'0B7_', count=1, regions=[
                slot(9, '{', int(fault != 'cold-opener')), slot(10, operation), slot(12, '}')])
            owners = [root, child]
            if fault == 'foreign':
                owners.append(dict(root, name='opaque', regions=[slot(8, 'Some', 0)]))
            if fault == 'literal-paint':
                root['regions'].append(slot(7, f'"{key}"'))
            work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
            counts = coverage._owner_line_counts({'regions': [r for owner in owners for r in owner['regions']]},
                                                  coverage._ObserverWork(work))
            return coverage.prepared_policy_environment_entry('src/example.rs', lines, counts, (4,14,[root]),
                owners, Counter(owner['name'] for owner in owners), coverage._construct_inventory(lines, work),
                6, work)

        before, after = observe('old_policy_check'), observe('new_policy_check')
        self.assertIsNotNone(before)
        self.assertEqual(before[0], after[0])
        self.assertEqual(after[1]['observed_lines'], [6,8,9,12])
        for fault in ('wrong-key', 'wrong-capture', 'cold-argument', 'cold-opener', 'foreign', 'literal-paint'):
            with self.subTest(fault=fault):
                self.assertIsNone(observe('new_policy_check', fault))

    def test_distinct_environment_arguments_preserve_only_the_direct_closure_entry(self):
        old,head=[self.observe(modern) for modern in (False,True)]
        self.assertEqual(old[0],head[0])
        self.assertEqual([old[1]['modern'],head[1]['modern']],[False,True])
        self.assertEqual([len(old[1]['nested']),len(head[1]['nested'])],[1,0])
        for modern,fault in ((True,'changed-config'),(True,'lost-legacy-control'),
                             (True,'cold-opener'),(True,'foreign'),(False,'missing-factory')):
            with self.subTest(fault=fault):
                self.assertIsNone(self.observe(modern,fault))

    def test_multi_config_callback_preserves_executed_shared_inputs(self):
        old,new=[self.observe(modern)[1]['environment_entries'] for modern in (False,True)]
        self.assertEqual(set(old),{'call','config-directory','test-mode'})
        self.assertEqual(set(new),set(old))
        for fault,role in (('missing-config-region','config-directory'),('missing-test-mode-region','test-mode'),
                           ('cold-test-mode','test-mode')):
            with self.subTest(fault=fault):
                self.assertNotIn(role,self.observe(True,fault)[1]['environment_entries'])

    def test_file_checks_preserve_typed_assertion_and_cold_file_error_slots(self):
        for modern in (False,True):
            with self.subTest(modern=modern):
                proof=self.observe(modern,file_checks=True)
                self.assertEqual([item['role'] for item in proof[1]['file_steps']],
                                 ['path','write','typed-error','readback','return','close'])
        for fault in ('changed-path','changed-error','unexpected-write-early-exit','missing-cold-readback'):
            with self.subTest(fault=fault):
                proof=self.observe(True,fault,file_checks=True)
                self.assertIsNotNone(proof)
                self.assertIsNone(proof[1]['file_steps'])


class RetainedPolicyDefaultRecordTests(unittest.TestCase):
    def compare(self,fault=None):
        name='src/core/security/policy.rs'
        filename='/artifact/'+name
        files={filename:name}
        sides=[]; indexes=[]
        work=[coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
        for side in range(2):
            source=['impl Default for SecurityPolicy {','    fn default() -> Self {','        Self {',
                    '            minimum_grade: SecurityGrade::Community,','            allow_aur: true,',
                    '            require_pgp: false,','            allowed_licenses: Vec::new(),',
                    '            banned_packages: Vec::new(),']
            if side and fault=='changed-field':
                source[4]='            allow_aur: false,'
            if side:
                source.extend(['            advisory_requirement: AdvisoryRequirement::Optional,',
                               '            arch_advisory_repositories: BTreeSet::new(),'])
            source.extend(['        }','    }','}'])
            last=len(source)-1
            def row(line,text,count):
                col=source[line-1].index(text)+1
                return [line,col,line,col+len(text),count,0,0,0]
            owners=[]
            for copy in range(2):
                if side and fault=='missing-cold-copy' and not copy:
                    continue
                count=copy
                symbol=(f'_RNvXs_NtNtNtCs{side+1}{copy+1}_7omg_lib4core8security6policy'
                        'NtB4_14SecurityPolicyNtNtCs4_4core7default7Default7default')
                if side and fault=='wrong-trait' and copy:
                    symbol=symbol.replace('7default7Default','7unknown7Default')
                raw=[row(2,'fn default() -> Self',count),[3,9,last-1,10,count,0,0,0],
                     row(last,'}',count)]
                if not side or fault!='lost-refinement':
                    raw.append(row(4,'SecurityGrade::Community',count))
                if side:
                    raw.extend([row(7,'Vec::new',count),row(8,'Vec::new',count)])
                owners.append(dict(name=symbol,count=count,filenames=[filename],regions=raw))
            if side and fault=='foreign':
                owners.append(dict(owners[0],name='opaque',regions=[row(5,'true',1)]))
            counts=coverage._owner_line_counts({'regions':[r for item in owners for r in item['regions']]},
                                              coverage._ObserverWork(work))
            if side and fault=='uncovered-new-field':
                counts[9]=0
            spans={id(item):coverage.source_owner_span(item,name,files,source) for item in owners}
            sides.append((source,coverage._construct_inventory(source,work),spans,counts,4))
            indexes.append(coverage.index_compiled_owner_sources(owners,files,work,{name}))
        return coverage.retained_eager_tail_record(name,sides,indexes,work)

    def test_retains_record_fields_and_observes_head_only_fields_across_both_copies(self):
        proof=self.compare()
        self.assertEqual(proof['instance_states'],[[False,True],[False,True]])
        self.assertEqual(proof['direct_field_indices'],[(0,),(0,3,4)])
        self.assertEqual(proof['added_lines'],[9,10])
        self.assertTrue(set(proof['added_lines']).isdisjoint(target for _,target in proof['pairs']))
        for fault in ('missing-cold-copy','wrong-trait','changed-field','lost-refinement',
                      'foreign','uncovered-new-field'):
            with self.subTest(fault=fault):
                self.assertIsNone(self.compare(fault))


class RetainedScannerConstructorTests(unittest.TestCase):
    def compare(self, method, fault=None):
        name = 'src/core/security/vulnerability.rs'
        filename = '/artifact/' + name
        sides, indexes = [], []
        work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
        for side in range(2):
            default = method == 'new'
            declaration = ('pub fn new() -> Self' if default else
                           'pub fn with_osv_endpoint(osv_api_url: String, ecosystem: String) -> Self')
            source = ['impl VulnerabilityScanner {', f'    {declaration} {{', '        Self {',
                      '            client: shared_client().clone(),',
                      ('            osv_api_url: "https://api.osv.dev/v1/query".to_string(),' if default
                       else '            osv_api_url,'),
                      ('            osv_ecosystem_override: None,' if default
                       else '            osv_ecosystem_override: Some(ecosystem),')]
            if side and fault == 'changed-field':
                source[3] = '            client: another_client().clone(),'
            if side:
                source.append('            arch_endpoint: ARCH_ADVISORY_ENDPOINT.to_owned(),')
            source.extend(['        }', '    }', '}'])
            last = len(source) - 1

            def row(line, text, count):
                column = source[line - 1].index(text) + 1
                return [line, column, line, column + len(text), count, 0, 0, 0]

            owners = []
            for copy in range(2):
                if side and fault == 'missing-copy' and copy:
                    continue
                count = int(not (side and fault == 'cold-copy' and copy))
                discriminator, backref = ('s2_', 'B5_') if side else ('s_', 'B4_')
                symbol = (f'_RNvM{discriminator}NtNtNtCs{side + 1}{copy + 1}_7omg_lib4core8security'
                          f'13vulnerabilityNt{backref}20VulnerabilityScanner{len(method)}{method}')
                if side and fault == 'foreign-owner' and copy:
                    symbol = symbol.replace('20VulnerabilityScanner', '12OtherScanner')
                regions = [row(2, declaration, count), [3, 9, last - 1, 10, count, 0, 0, 0],
                           row(4, 'another_client()' if 'another_client' in source[3] else
                               'shared_client()', count),
                           row(4, 'clone', count), row(last, '}', count)]
                if default and (not side or fault != 'lost-refinement'):
                    regions.append(row(5, '"https://api.osv.dev/v1/query"', count))
                if side:
                    regions.append(row(5, 'to_string' if default else 'osv_api_url', count))
                    regions.append(row(6, 'None' if default else 'Some(ecosystem)', count))
                owners.append(dict(name=symbol, count=count, filenames=[filename], regions=regions))
            counts = coverage._owner_line_counts({'regions': [r for o in owners for r in o['regions']]},
                                                coverage._ObserverWork(work))
            files = {filename: name}
            spans = {id(o): coverage.source_owner_span(o, name, files, source) for o in owners}
            sides.append((source, coverage._construct_inventory(source, work), spans, counts, 4))
            indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {name}))
        return coverage.retained_eager_tail_record(name, sides, indexes, work)

    def test_scanner_constructor_retains_the_full_compiled_cohort(self):
        for method in ('new', 'with_osv_endpoint'):
            with self.subTest(method=method):
                proof = self.compare(method)
                self.assertIsNotNone(proof)
                self.assertEqual(proof['instance_states'], [[True, True], [True, True]])
                self.assertEqual(proof['added_lines'], [7])
                self.assertEqual(proof['pairs'], [[2, 2], [3, 3], [4, 4], [5, 5], [6, 6], [7, 8], [8, 9]])
        for fault in ('missing-copy', 'cold-copy', 'foreign-owner', 'changed-field', 'lost-refinement'):
            with self.subTest(fault=fault):
                self.assertIsNone(self.compare('new', fault))


class OsvRequestMigrationTests(unittest.TestCase):
    def test_complete_osv_fixture_keeps_the_nested_future_and_every_counter(self):
        name = 'src/core/security/vulnerability.rs'
        test = 'incomplete_osv_pages_fail_without_caching_partial_findings'
        symbol = f'_RNvNtNtNtNtCs1_7omg_lib4core8security13vulnerability5tests{len(test)}{test}'

        def side(method, missing_future=False, cold=False, endpoint='"Debian:12"'):
            source = ['#[cfg(test)]','mod tests {','    #[tokio::test]',
                      f'    async fn {test}() -> anyhow::Result<()> {{',
                      f'        let scanner = VulnerabilityScanner::with_osv_endpoint(endpoint, {endpoint}.into());',
                      '        let fixture = tokio::spawn(async move {', '            Ok(())', '        });',
                      f'        scanner.{method}(&name, &version).await?;', '        Ok(())','    }','}']
            path = '/artifact/'+name
            root = dict(name=symbol,filenames=[path],count=1,regions=[[4,11,4,len(source[3])-1,1,0,0,0],
                                                                    [5,9,10,15,1,0,0,0]])
            body_name = '_RNC'+symbol[2:]+'0Bb_'
            method_first = source[8].index(method)+1
            body = dict(name=body_name,filenames=[path],count=1,regions=[
                [4,len(source[3]),4,len(source[3])+1,1,0,0,0], [9,method_first,9,method_first+len(method),1,0,0,0],
                [9,len(source[8])-1,9,len(source[8]),int(cold),0,0,0], [11,5,11,6,1,0,0,0]])
            nested = dict(name='_RNCNC'+symbol[2:]+'00Bd_',filenames=[path],count=1,
                          regions=[[6,len(source[5]),8,10,1,0,0,0]])
            owners = [root, body] + ([] if missing_future else [nested])
            work = [100_000]
            counts = coverage._owner_line_counts({'regions':[r for o in owners for r in o['regions']]},
                                                 coverage._ObserverWork(work))
            return source, counts, (4,11,[root]), owners, Counter(o['name'] for o in owners), coverage._construct_inventory(source,work)

        old = side('scan_package')
        proof = coverage.retained_osv_fixture_migration((old,side('scan_osv_package')),[100_000])
        self.assertIsNotNone(proof)
        self.assertIn([9,9],proof['pairs'])
        self.assertEqual(proof['async_copies']['base'][0]['constructor'], symbol)
        self.assertEqual(proof['async_copies']['head'][0]['body'], '_RNC'+symbol[2:]+'0Bb_')
        self.assertEqual(proof['async_fragment_regions'][0]['base_range'], [4, 11])
        for mismatch in ({'missing_future':True},{'cold':True},{'endpoint':'"Alpine:v3"'}):
            with self.subTest(mismatch=mismatch):
                self.assertIsNone(coverage.retained_osv_fixture_migration((old,side('scan_osv_package',**mismatch)),[100_000]))

    def test_report_fixture_binds_renamed_osv_call_and_its_wait_phases(self):
        name = 'src/core/security/vulnerability.rs'
        test = 'test_vulnerability_report_creation'
        symbol = f'_RNvNtNtNtNtCs1_7omg_lib4core8security13vulnerability5tests{len(test)}{test}'

        def observe(method, args='&package, &version', resume=1):
            source = ['#[cfg(test)]','mod tests {','    #[tokio::test]',f'    async fn {test}() {{',
                      '        let scanner = VulnerabilityScanner {',
                      '            osv_ecosystem_override: Some("Debian:12".to_string()),',
                      '        };','        let reports = scanner',f'            .{method}({args})',
                      '            .await','            .expect("actual report");','    }','}']
            brace = len(source[3])
            root = dict(name=symbol,filenames=['/artifact/'+name],count=1,regions=[[4,11,4,brace-1,1,0,0,0]])
            start, end = 14, 14+len(method)
            child = dict(root,name='_RNC'+symbol[2:]+'0Bb_',regions=[
                [4,brace,4,brace+1,1,0,0,0], [8,13,8,20,1,0,0,0], [8,23,8,30,1,0,0,0],
                [8,23,10,19,1,0,0,0], [9,start,9,end,1,0,0,0], [9,end+1,9,end+9,1,0,0,0],
                [11,14,11,20,resume,0,0,0], [11,21,11,36,resume,0,0,0], [12,5,12,6,1,0,0,0]])
            owners = (root,child)
            work = [100_000]
            counts = coverage._owner_line_counts({'regions':child['regions']},coverage._ObserverWork(work))
            return coverage.async_osv_report_call(name,source,counts,(4,12,[root]),owners,
                Counter(o['name'] for o in owners),coverage._construct_inventory(source,work),8,8,work)

        baseline = observe('scan_package')
        head = observe('scan_osv_package')
        self.assertIsNotNone(baseline)
        self.assertEqual(baseline[0],head[0])
        self.assertIsNone(observe('scan_osv_package',args='&other, &version'))
        self.assertIsNone(observe('scan_osv_package',resume=0))

    def test_vector_score_fixture_preserves_the_unexecuted_try_return(self):
        name = 'src/core/security/vulnerability.rs'
        test = 'osv_ingestion_retains_the_highest_numeric_or_vector_score'
        symbol = f'_RNvNtNtNtNtCs1_7omg_lib4core8security13vulnerability5tests{len(test)}{test}'

        def observe(method, try_hits=0):
            source = ['#[cfg(test)]','mod tests {','    #[tokio::test]',
                      f'    async fn {test}() -> anyhow::Result<()> {{',
                      '        let scanner = VulnerabilityScanner::with_osv_endpoint(endpoint, "Debian:12".into());',
                      '        let reports = scanner',f'            .{method}(',
                      '                &format!("vector-test-{}", uuid::Uuid::new_v4()),',
                      '                &crate::package_managers::parse_version_or_zero("1.0"),',
                      '            )','            .await?;','    }','}']
            brace = len(source[3])
            root = dict(name=symbol,filenames=['/artifact/'+name],count=1,regions=[[4,11,4,brace-1,1,0,0,0]])
            child = dict(root,name='_RNC'+symbol[2:]+'0Bb_',regions=[
                [4,brace,4,brace+1,1,0,0,0], [6,13,6,20,1,0,0,0], [6,23,6,30,1,0,0,0],
                [6,23,11,19,1,0,0,0], [7,14,7,14+len(method),1,0,0,0], [8,17,8,65,1,0,0,0],
                [11,19,11,20,try_hits,0,0,0], [12,5,12,6,1,0,0,0]])
            owners = (root,child)
            work = [100_000]
            counts = coverage._owner_line_counts({'regions':child['regions']},coverage._ObserverWork(work))
            return coverage.async_osv_report_call(name,source,counts,(4,12,[root]),owners,
                Counter(o['name'] for o in owners),coverage._construct_inventory(source,work),6,6,work)

        baseline, head = observe('scan_package'), observe('scan_osv_package')
        self.assertIsNotNone(baseline)
        self.assertEqual(baseline[0],head[0])
        self.assertIsNone(observe('scan_osv_package',try_hits=1))

    def test_scanner_fixture_observes_the_expanded_eager_record(self):
        name = 'src/core/security/vulnerability.rs'
        test = 'test_vulnerability_report_creation'
        symbol = f'_RNvNtNtNtNtCs1_7omg_lib4core8security13vulnerability5tests{len(test)}{test}'
        field = 'arch_endpoint: ARCH_ADVISORY_ENDPOINT.to_owned(),'

        def observe(addition=None, shortened=False, extra_region_delta=0):
            source = ['#[cfg(test)]','mod tests {','    #[tokio::test]',f'    async fn {test}() {{',
                      '        let scanner = VulnerabilityScanner {', '            client: Client::builder()',
                      '                .no_proxy()', '                .build()', '                .expect("fixture"),',
                      '            osv_api_url: endpoint,',
                      '            osv_ecosystem_override: Some("Debian:12".to_string()),']
            if addition:
                source.append('            '+addition)
            source.extend(['        };','    }','}'])
            end = len(source)-2
            brace = len(source[3])
            root = dict(name=symbol,filenames=['/artifact/'+name],count=1,regions=[[4,11,4,brace-1,1,0,0,0]])
            child = dict(root,name='_RNC'+symbol[2:]+'0Bb_',regions=[
                [4,brace,4,brace+1,1,0,0,0], [5,13,5,20,1,0,0,0],
                [5,23,end-int(shortened),10,1,0,0,0], [end+1,5,end+1,6,1,0,0,0]])
            if addition:
                start = source[10].index('Some(')+1
                child['regions'].insert(3,[11,start,11,len(source[10])+extra_region_delta,1,0,0,0])
            owners = (root,child)
            work = [500_000]
            counts = coverage._owner_line_counts({'regions':child['regions']},coverage._ObserverWork(work))
            return coverage.async_runtime_fixture_record(name,source,counts,(4,end+1,[root]),owners,
                Counter(o['name'] for o in owners),coverage._construct_inventory(source,work),5,5,work)

        old = observe()
        head = observe(field)
        self.assertIsNotNone(old)
        self.assertEqual(old[0],head[0])
        self.assertNotEqual(old[0],observe(field,extra_region_delta=-1)[0])
        self.assertIsNone(observe(field,shortened=True))
        self.assertIsNone(observe('arch_endpoint: endpoint.clone(),'))

    def test_request_observation_requires_exact_coordinates_and_all_compiled_copies(self):
        def scenario(modern, fault=None):
            name = 'scan_osv_coordinates' if modern else 'scan_package'
            source = [f'async fn {name}() {{', '    let mut request = OsvRequest {',
                      '        package: OsvPackage {', '            name: name.to_string(),',
                      '            ecosystem: ecosystem.to_owned(),' if modern else '            ecosystem,',
                      '        },', '        version: version.to_owned(),' if modern else '        version: version_str,',
                      '        page_token: None,', '    };', '}']
            if fault == 'changed-page':
                source[7] = '        page_token: page,'
            spans = [[2,9,2,20], [2,23,9,6], [3,18,6,10], [4,19,4,23], [4,24,4,33]]
            if modern:
                spans.append([7,18,7,25])
            owners = []
            copies = []
            for role in range(2):
                hits = 0 if fault == 'cold-copy' and role == 1 else 1
                regions = [[*span, hits, 0,0,0] for span in spans]
                if fault == 'missing-operand':
                    regions.pop(3)
                if fault == 'lost-call-region' and role == 1:
                    regions.pop(4)
                parent = dict(name=f'root-{role}', count=1)
                body = dict(name=f'body-{role}', regions=regions, count=1)
                copies.append(coverage.AsyncCompiledCopy(parent, body, ('compiled', str(role))))
                owners.append(body)
            if fault == 'foreign-owner':
                owners.append(dict(owners[0], name='foreign'))
            work = [100_000]
            counts = coverage._owner_line_counts({'regions':[r for o in owners for r in o['regions']]},
                                                  coverage._ObserverWork(work))
            return (source, counts, coverage._construct_inventory(source, work), owners, tuple(copies), 2)

        base = scenario(False)
        proof = coverage.retained_osv_request((base, scenario(True)), [100_000])
        self.assertEqual(proof['pairs'], [[2,2], [3,3], [4,4], [6,6], [8,8], [9,9]])
        for fault in ('changed-page', 'missing-operand', 'lost-call-region', 'cold-copy', 'foreign-owner'):
            with self.subTest(fault=fault):
                self.assertIsNone(coverage.retained_osv_request((base, scenario(True, fault)), [100_000]))


class RetainedFixtureConstructorTests(unittest.TestCase):
    def test_pi_fixture_exit_requires_the_constructor_and_all_record_regions(self):
        filename = 'src/runtimes/pi.rs'
        symbol = '_RNvMNtNtCs1_7omg_lib8runtimes2piNtB2_9PiManager10with_paths'

        def side(modern, cold=False, missing=False):
            parameter = '_unused_ambient_npm' if modern else 'npm'
            declaration = f'    fn with_paths(versions_dir: PathBuf, {parameter}: PathBuf) -> Self {{'
            fields = ['        Self {', '            versions_dir,',
                      '            advisories: Arc::new(TestAdvisories::default()),',
                      '            security: RuntimeSecurity::fixture(),', '        }'] if modern else [
                         '        Self { versions_dir, npm }']
            lines = ['impl PiManager {','    #[cfg(test)]',declaration,*fields,'    }','}']
            end = len(lines)-1
            hits = 11 if modern else 6
            body = [[4,9,end-1,len(fields[-1])+1,hits,0,0,0]]
            if modern and not missing:
                body.append([5,13,5,25,hits,0,0,0])
            raw = [[3,5,3,len(declaration)-1,hits,0,0,0],*body,[end,5,end,6,0 if cold else hits,0,0,0]]
            root = dict(name=symbol,filenames=['/artifact/'+filename],regions=raw,count=hits)
            work = [30_000]
            counts = coverage._owner_line_counts({'regions':raw}, coverage._ObserverWork(work))
            return lines,counts,(3,end,[root]),[root],Counter({symbol:1}),end

        oldest = side(False)
        proof = coverage.retained_pi_fixture_exit((oldest,side(True)),[30_000])
        self.assertEqual(proof['pairs'],[[5,9]])
        self.assertIsNone(coverage.retained_pi_fixture_exit((oldest,side(True,cold=True)),[30_000]))
        self.assertIsNone(coverage.retained_pi_fixture_exit((oldest,side(True,missing=True)),[30_000]))

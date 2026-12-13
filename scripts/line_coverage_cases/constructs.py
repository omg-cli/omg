"""Line coverage checks for constructs."""

import contextlib
import gzip
import io
import json
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from .support import coverage, report
from .support import SourceComparison as SourceAwareCoverageTests


class SbomComponentPushTests(unittest.TestCase):
    def test_audit_fixture_observes_coverage_and_applicability_separately(self):
        name = 'src/core/security/sbom_shared.rs'
        symbol = '_RNvNtNtNtNtCs1_7omg_lib4core8security11sbom_shared5tests7fixture'
        fields = ('coverage: crate::core::security::scan::AuditCoverage::Unreported,',
                  'applicability: crate::core::security::scan::FindingApplicability::Possible,')

        def observe(modern=False, applicability_hits=1):
            source = ['#[cfg(test)]','mod tests {','    #[test]','    fn fixture() {',
                      '        let audit = SecurityAuditResult {','            total_vulnerabilities: 1,',
                      '            high_severity: 0,','            vulnerabilities: vec![(',
                      '                old.name.clone(),','                vec![Vulnerability {',
                      '                    id: "fixture-advisory".into(),',
                      '                    summary: "fixture".into(),','                    score: None,',
                      '                    advisory_severity: None,','                    native_advisory: None,',
                      '                    affected_installed: vec![InstalledIdentity::from(&old)],',
                      '                }],','            )],','        };','    }','}']
            raw = [[4,5,4,17,1,0,0,0],[5,13,5,18,1,0,0,0]]
            if modern:
                for offset, indent, field, count in ((1,12,fields[0],1),(7,20,fields[1],applicability_hits)):
                    text = ' '*indent + field
                    source.insert(4+offset,text)
                    col = text.index(': ')+3
                    raw.append([5+offset,col,5+offset,len(text),count,0,0,0])
            end = len(source)-2
            raw.extend([[5,21,end,10,1,0,0,0],[end+1,5,end+1,6,1,0,0,0]])
            root = dict(name=symbol,filenames=['/artifact/'+name],regions=raw,count=1)
            work = [100_000]
            counts = coverage._owner_line_counts({'regions':raw},coverage._ObserverWork(work))
            return coverage.async_runtime_fixture_record(name,source,counts,(4,end+1,[root]),[root],
                        Counter({symbol:1}),coverage._construct_inventory(source,work),5,5,work)

        old, head = observe(), observe(True)
        self.assertIsNotNone(old)
        self.assertEqual(old[0],head[0])
        self.assertIsNone(observe(True,applicability_hits=0))

    def test_package_identity_fixture_adds_an_observed_unknown_origin(self):
        name = 'src/core/security/sbom_shared.rs'
        symbol = '_RNvNtNtNtNtCs1_7omg_lib4core8security11sbom_shared5tests7fixture'
        origin = 'crate::package_managers::types::SecurityOrigin::Unknown'

        def observe(addition=None, count=1):
            source = ['#[cfg(test)]', 'mod tests {', '    #[test]', '    fn fixture() {',
                      '        let package = SecurityPackage {']
            if addition is not None:
                source.append(f'            origin: {addition},')
            source.extend(['            name: "fixture".into(),', '            version: "1".into(),',
                           '            advisory_source: None,', '            architecture: None,',
                           '            description: String::new(),', '            licenses: vec![],',
                           '        };', '    }', '}'])
            end = len(source)-2
            raw = [[4,5,4,17,1,0,0,0],[5,13,5,20,1,0,0,0],[5,23,end,10,1,0,0,0],
                   [end+1,5,end+1,6,1,0,0,0]]
            if addition is not None:
                raw.append([6,21,6,21+len(addition),count,0,0,0])
            root = dict(name=symbol, filenames=['/artifact/'+name], regions=raw, count=1)
            work = [100_000]
            counts = coverage._owner_line_counts({'regions':raw},coverage._ObserverWork(work))
            return coverage.async_runtime_fixture_record(name,source,counts,(4,end+1,[root]),[root],
                        Counter({symbol:1}),coverage._construct_inventory(source,work),5,5,work)

        old = observe()
        current = observe(origin)
        self.assertIsNotNone(old)
        self.assertEqual(old[0],current[0])
        self.assertIsNone(observe(origin,count=0))
        self.assertIsNone(observe('SecurityOrigin::DistributionPackage'))

    def test_system_component_metadata_requires_its_original_fields_and_regions(self):
        name = '_RNvNtNtNtCs1_7omg_lib4core8security11sbom_shared7compose'

        def scenario(properties, name_field='os_name', hits=1, vendor='None'):
            source = ['fn compose() {', '    Ok(Sbom {', '        bom_format: "CycloneDX".into(),',
                      '        metadata: SbomMetadata {', '            component: Some(SbomComponent {',
                      f'                name: {name_field}.into(),', f'                properties: {properties},',
                      '            }),', f'            manufacture: {vendor},', '        },', '    })', '}']
            raw = [[3,21,3,32,1,0,0,0], [6,23,6,30,hits,0,0,0], [9,26,9,30,1,0,0,0]]
            root = dict(name=name, regions=raw, count=1)
            work = [100_000]
            return (source, {3:1,6:hits,9:1}, (1,len(source),[root]), [root], Counter({name:1}),
                    coverage._construct_inventory(source,work), 3)

        base = scenario('None')
        proof = coverage.retained_sbom_metadata((base,scenario('Some(properties)')), [100_000])
        self.assertEqual(proof['pairs'], [[3,3], [6,6], [9,9]])
        self.assertIsNone(coverage.retained_sbom_metadata(
            (base,scenario('Some(properties)', name_field='new_name')), [100_000]))
        self.assertIsNone(coverage.retained_sbom_metadata(
            (base,scenario('Some(properties)', hits=0)), [100_000]))
        self.assertIsNone(coverage.retained_sbom_metadata(
            (base,scenario('Some(properties)', vendor='Some(vendor)')), [100_000]))

    def test_component_properties_cannot_replace_coverage_of_the_record_or_its_mapper(self):
        name = 'src/core/security/sbom_shared.rs'
        filename = '/artifact/' + name

        def scenario(properties, fault=None, vulnerability=False):
            source = ['fn compose() {', '    for package in installed {',
                      '        components.push(SbomComponent {',
                      '            name: package.name.clone(),',
                      '            licenses: package.licenses.iter().map(|label| label.clone()).collect(),',
                      f'            properties: {properties},', '        });', '    }', '}']
            receiver = 'components'
            if vulnerability:
                receiver = 'vulnerabilities'
                source = ['fn compose() {', '    for finding in findings {',
                          '        vulnerabilities.push(SbomVulnerability {',
                          '            id: finding.id.clone(),',
                          '            advisories: finding.iter().map(|native| {',
                          '                native.iter().map(|reference| reference.id.clone()).collect()',
                          '            }).collect(),', f'            {properties},', '        });', '    }', '}']
            if fault == 'changed-field':
                source[3] = '            name: package.description.clone(),'
            def region(line, value, hits):
                start = source[line - 1].index(value) + 1
                return [line, start, line, start + len(value), hits, 0, 0, 0]
            roots = []
            owners = []
            for role, hits in (('1', 1), ('2', 0)):
                symbol = f'_RNvNtNtNtCs{role}_7omg_lib4core8security11sbom_shared7compose'
                regions = [region(3, receiver, hits), region(3, 'push', hits),
                           region(4, source[3].strip(), hits)]
                if not vulnerability:
                    regions.append(region(6, properties, hits))
                if fault == 'missing-property':
                    regions.pop()
                if fault == 'mixed-root' and role == '1':
                    regions[1][4] = 0
                if fault == 'moved-field-region':
                    regions[2] = region(4, 'package.name', hits)
                root = dict(name=symbol, filenames=[filename], count=1, regions=regions)
                roots.append(root)
                owners.append(root)
                child_hits = 0 if fault == 'cold-mapper' else hits
                expression = 'native.iter()' if vulnerability else 'label.clone()'
                mapper = dict(root, name='_RNC' + symbol[2:] + '0B9_', count=child_hits,
                              regions=[region(6 if vulnerability else 5, expression, child_hits)])
                owners.append(mapper)
                if vulnerability and fault != 'missing-nested':
                    owners.append(dict(mapper, name='_RNCNC' + symbol[2:] + '00Bb_',
                                       regions=[region(6, 'reference.id.clone()', child_hits)]))
            if fault == 'duplicate-mapper':
                owners.append(owners[-1])
            raw = [region for owner in owners for region in owner['regions']]
            work = [100_000]
            counts = coverage._owner_line_counts({'regions': raw}, coverage._ObserverWork(work))
            return (source, counts, (1, len(source), roots), owners, Counter(o['name'] for o in owners),
                    coverage._construct_inventory(source, work), 3)

        base = scenario('None')
        result = coverage.retained_sbom_push((base, scenario('Some(properties)')), [100_000])
        self.assertEqual(result['pairs'], [[3, 3], [4, 4], [5, 5]])
        for fault in ('changed-field', 'missing-property', 'mixed-root', 'moved-field-region',
                      'cold-mapper', 'duplicate-mapper'):
            with self.subTest(fault=fault):
                self.assertIsNone(coverage.retained_sbom_push(
                    (base, scenario('Some(properties)', fault)), [100_000]))
        base = scenario('properties: finding.props', vulnerability=True)
        head = scenario('properties', vulnerability=True)
        result = coverage.retained_sbom_push((base,head), [100_000], vulnerability=True)
        self.assertEqual(result['pairs'], [[3,3], [4,4], [6,6]])
        incomplete = scenario('properties', 'missing-nested', vulnerability=True)
        self.assertIsNone(coverage.retained_sbom_push((base,incomplete), [100_000], vulnerability=True))


class AdvisoryCountAssertionTests(unittest.TestCase):
    def test_daemon_status_assertion_retains_the_known_count_and_requires_no_missing_regions(self):
        name = 'src/daemon/status_policy.rs'
        filename = '/artifact/' + name
        symbol = '_RNvNtNtNtCs1_7omg_lib6daemon13status_policy5tests43successful_scan_replaces_the_previous_count'
        counts = {4: 1, 5: 1, 6: 1, 9: 1}

        def observe(result, prior, expected, fault=None):
            call = 'vulnerability_count_from_scan::<()>'
            source = ['#[cfg(test)]', 'mod tests {', '    #[test]',
                      '    fn successful_scan_replaces_the_previous_count() {',
                      '        assert_eq!(', f'            {call}({result}, {prior}),',
                      f'            {expected}', '        );', '    }', '}']
            def region(line, token):
                start = source[line - 1].index(token) + 1
                return [line, start, line, start + len(token), 1, 0, 0, 0]
            raw = [region(4, source[3].strip()), region(5, 'assert_eq!'),
                   region(6, call), region(6, result), region(6, prior), region(9, '}')]
            if fault == 'missing':
                raw.pop(4)
            if fault == 'cold':
                raw[3][4] = 0
            root = dict(name=symbol, filenames=[filename], regions=raw, count=1)
            owners = [root]
            if fault == 'foreign':
                owners.append(dict(root, name='foreign', regions=[region(6, prior)]))
            work = [100_000]
            return coverage.retained_direct_unit_assertion(name, source, 5, counts,
                (4, 9, [root]), owners, Counter(owner['name'] for owner in owners),
                {filename: name}, coverage._construct_inventory(source, work), work)

        previous = observe('&Ok(3)', 'Some(5)', 'Some(3)')
        current = observe('&Ok((3, 0))', 'Some((5, 0))', 'Some((3, 0))')
        self.assertIsNotNone(previous)
        self.assertEqual(previous[:3], current[:3])
        for fault in ('missing', 'cold', 'foreign'):
            with self.subTest(fault=fault):
                self.assertIsNone(observe('&Ok((3, 0))', 'Some((5, 0))', 'Some((3, 0))', fault))
        self.assertIsNone(observe('&Ok((3, 1))', 'Some((5, 0))', 'Some((3, 0))'))
        self.assertNotEqual(previous[1], observe('&Ok(4)', 'Some(5)', 'Some(4)')[1])


class PolicyLicenseFixtureAssertionTests(unittest.TestCase):
    def observe(self, modern, fault=None):
        name='src/core/security/policy.rs'
        filename='/artifact/'+name
        files={filename:name}
        lines=['#[cfg(test)]','mod tests {','    #[test]','    fn checked() {',
               '        let policy = SecurityPolicy {','            allowed_licenses: vec!["MIT".into()],',
               '            ..SecurityPolicy::default()','        };']
        def region(line,text,hits=1):
            pos=lines[line-1].index(text)+1
            return [line,pos,line,pos+len(text),hits,0,0,0]
        raw=[region(4,'fn checked()')]
        cases=(('licenses','"MIT", "GPL-3.0"','"multi"','is_err'),
               ('alternatives','"MIT OR Apache-2.0", "GPL-3.0"','"multi"','is_err'),
               ('allowed','"MIT"','"single"','is_ok'))
        for index,(variable,values,package,result) in enumerate(cases):
            if modern and fault=='changed-license' and index==1:
                values=values.replace('Apache-2.0','BSD-3-Clause')
            if modern and fault=='wrong-result' and index==2:
                result='is_err'
            origin='&SecurityOrigin::Unknown' if fault=='wrong-origin' else '&SecurityOrigin::DistributionPackage'
            binding=len(lines)+1
            lines.extend([f'        let {variable} = combined_license_expression([{values}]);',
                          '        assert!(','            policy'])
            opener=binding+1
            if modern:
                lines.extend(['                .check_source(',f'                    {package},',
                              f'                    {origin},',f'                    {variable}.as_deref()',
                              '                )'])
                package_line=opener+3
            else:
                lines.append(f'                .check_source({package}, false, {variable}.as_deref())')
                package_line=opener+2
            close=len(lines)
            lines.extend([f'                .{result}()','        );'])
            receiver=region(opener+1,'policy')
            envelope=[opener+1,receiver[1],close,len(lines[close-1])+1,1,0,0,0]
            raw.extend([region(binding,variable),region(binding,'combined_license_expression'),
                        region(binding,f'[{values}]'),region(opener,'assert!'),receiver,envelope,
                        region(opener+2,'check_source'),region(package_line,package)])
            if modern and not (fault=='missing-origin' and index==1):
                raw.append(region(opener+4,origin))
            raw.append(region(close+1,result,0 if fault=='cold-result' and index==2 else 1))
        lines.extend(['        assert!(combined_license_expression(std::iter::empty()).is_none());','    }','}'])
        end=len(lines)-1
        raw.extend([region(end-1,'assert!'),region(end,'}')])
        symbol='_RNvNtNtNtNtCs1_7omg_lib4core8security6policy5tests7checked'
        root=dict(name=symbol,filenames=[filename],count=1,regions=raw)
        owners=[root]
        if fault=='foreign':
            owners.append(dict(root,name='opaque',regions=[region(10,'assert!')]))
        work=[coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
        counts=coverage._owner_line_counts({'regions':[r for item in owners for r in item['regions']]},
                                          coverage._ObserverWork(work))
        inventory=coverage._construct_inventory(lines,work)
        return coverage.policy_license_fixture_assertions(name,lines,counts,(4,end,[root]),owners,
                  Counter(item['name'] for item in owners),files,inventory,10,work)

    def test_all_three_license_cases_keep_exact_source_and_origin_roles(self):
        old,head=[self.observe(modern) for modern in (False,True)]
        self.assertEqual(old[0],head[0])
        self.assertEqual([old[2]['modern'],head[2]['modern']],[False,True])
        self.assertEqual([len(old[1]),len(head[1])],[12,12])
        for fault in ('changed-license','wrong-result','wrong-origin','missing-origin','cold-result','foreign'):
            with self.subTest(fault=fault):
                self.assertIsNone(self.observe(True,fault))


class QualifiedFunctionCompletionTests(unittest.TestCase):
    def compare(self, fault=None):
        misleading = fault is not None and fault.startswith('misleading-')
        if misleading:
            fault = fault[len('misleading-'):]
        before = ['fn scaffold(name: &str) -> Result<()> {', '    write(name)', '}']
        after = ['fn scaffold(root: &Path, name: &str) -> Result<()> {',
                 '    write_at(root, name)', '}']
        if fault == 'different-result':
            after[0] = after[0].replace('Result<()>', 'Result<bool>')
        elif fault == 'same-parameters':
            after[0] = before[0]
        files = {'/src/example.rs': 'example.rs'}
        base, head = [[dict(name=f'_RNvNtCs{crate}_7omg_lib3cli8scaffold', count=1,
                            filenames=['/src/example.rs'], regions=[
                                [1, 1, 1, len(source[0]) + 1, 1, 0, 0, 0],
                                [3, 1, 3, 2, 1, 0, 0, 0]])
                       for crate in crates]
                      for source, crates in ((before, 'ab'), (after, 'cd'))]
        if fault == 'cold-copy':
            head[1]['regions'][-1][4] = 0
        elif fault == 'missing-copy':
            head.pop()
        elif fault == 'wrong-owner':
            head[0]['name'] = head[0]['name'].replace('3cli', '3pkg')
        elif fault == 'duplicate-name':
            head[1]['name'] = head[0]['name']
        elif fault == 'foreign-region':
            head.append(dict(name='foreign', count=1, filenames=['/src/example.rs'],
                             regions=[[3, 1, 3, 2, 1, 0, 0, 0]]))
        target = 3
        if misleading:
            after[:0] = ['enum Entry {', '    Variant,', '}', '']
            for owner in head:
                for row in owner['regions']:
                    row[0] += 4; row[2] += 4
            target = 7
            if fault == 'ambiguous-logical-function':
                after.extend(['', 'fn scaffold(other: &str) -> Result<()> {', '    other()', '}'])
                head.append(dict(name='_RNvNtCse_7omg_lib3cli8scaffold', count=1,
                    filenames=['/src/example.rs'], regions=[
                        [9, 1, 9, len(after[8])+1, 1, 0, 0, 0], [11, 1, 11, 2, 1, 0, 0, 0]]))
            elif fault == 'foreign-proposed-function':
                after[0] = 'fn foreign() {'
                after[1] = '    foreign_work();'
                head.append(dict(name='_RNvNtCse_7omg_lib3cli7foreign', count=1,
                    filenames=['/src/example.rs'], regions=[
                        [1, 1, 1, len(after[0])+1, 1, 0, 0, 0], [3, 1, 3, 2, 1, 0, 0, 0]]))
            elif fault == 'nonbare-proposal':
                after[2] = '    }'
        line = 2 if fault == 'body-line' else 3
        if line == 2:
            after[1] = before[1]
        mapped = {line: 2} if fault == 'missing-target-mapping' else {target: 2}
        return coverage.positive_source_fragments('example.rs', before, after,
            {line: 2}, mapped, base, head, files, files,
            [(line - 1, line, line - 1, line, [line])])

    def test_retains_only_the_exact_closing_regions_under_a_new_parameter_list(self):
        pairs, receipts = self.compare()
        self.assertEqual(pairs, {3: 3})
        receipt, = receipts
        self.assertEqual(receipt['kind'], 'qualified-function-completion')
        self.assertEqual(receipt['pairs'], [[3, 3]])
        self.assertEqual([len(side) for side in receipt['owners']], [2, 2])

    def test_misleading_enum_brace_resolves_the_unique_function_completion(self):
        pairs, receipts = self.compare('misleading-enum-brace')
        self.assertEqual(pairs, {3: 7})
        receipt, = receipts
        self.assertEqual(receipt['pairs'], [[3, 7]])
        self.assertEqual(receipt['head_range'], [5, 7])

    def test_completion_cannot_borrow_the_misleading_proposals_evidence(self):
        for fault in ('cold-copy', 'missing-copy', 'wrong-owner', 'duplicate-name',
                      'foreign-region', 'different-result', 'same-parameters',
                      'ambiguous-logical-function', 'missing-target-mapping', 'nonbare-proposal'):
            with self.subTest(fault=fault), self.assertRaisesRegex(ValueError, 'Ambiguous'):
                self.compare('misleading-' + fault)
        pairs, _ = self.compare('misleading-foreign-proposed-function')
        self.assertEqual(pairs, {3: 7})

    def test_incomplete_or_different_owner_evidence_is_refused(self):
        for fault in ('cold-copy', 'missing-copy', 'wrong-owner', 'duplicate-name',
                      'foreign-region', 'different-result', 'body-line'):
            with self.subTest(fault=fault), self.assertRaisesRegex(ValueError, 'Ambiguous'):
                self.compare(fault)


class SourceConstructCapacityTests(unittest.TestCase):
    @contextlib.contextmanager
    def fixture(self):
        sources = {name: f'fn {name[:-3]}() {{\n    verified();\n}}\n'.encode()
                   for name in ('first.rs', 'second.rs')}
        section = lambda name: f'SF:/src/{name}\nDA:1,1\nDA:2,1\nDA:3,1\nLF:3\nLH:3\nend_of_record\n'
        document = {'type': 'llvm.coverage.json.export', 'version': '3.1.0', 'data': [{
            'files': [{'filename': f'/src/{name}', 'summary': {'lines': {'count': 3, 'covered': 3}}}
                      for name in sources],
            'functions': [dict(name=name[:-3], filenames=[f'/src/{name}'],
                               regions=[[1, 1, 3, 2, 1, 0, 0, 0]]) for name in sources]}]}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); lcov = root / 'coverage.info'; regions = root / 'regions.gz'
            lcov.write_text(''.join(section(name) for name in sources))
            regions.write_bytes(gzip.compress(json.dumps(document).encode()))
            yield lcov, regions, sources

    def compare(self):
        with self.fixture() as (lcov, regions, sources):
            report = coverage.read_coverage(lcov)
            return coverage.require_source_no_regression(report, report, regions, regions, sources, sources)

    def test_identical_file_blobs_skip_the_full_line_diff_and_keep_the_proof(self):
        with patch.object(coverage.difflib, 'SequenceMatcher', side_effect=AssertionError('redundant diff')):
            receipt = self.compare()
        self.assertEqual(receipt['deleted_mapped'], 0)

    def test_main_capacity_admits_work_above_old_limit_without_changing_other_limits(self):
        original = coverage.retained_construct_anchors
        calls = []
        def spend(name, old, new, before, after, base, head, base_files, head_files,
                  work=None, inventories=None, grouped=None):
            if not calls:
                coverage._construct_charge(work, 20_000_001)
            calls.append((name, id(work)))
            return original(name, old, new, before, after, base, head, base_files, head_files,
                            work, inventories, grouped)
        with patch.object(coverage, 'retained_construct_anchors', side_effect=spend):
            receipt = self.compare()
        self.assertEqual(len(calls), 2)
        self.assertEqual(len({identity for name, identity in calls}), 1)
        self.assertEqual(receipt['deleted_mapped'], 0)
        self.assertEqual(coverage.SOURCE_CONSTRUCT_WORK_CAPACITY, 64_000_000)
        self.assertEqual(coverage._ObserverWork().remaining, 20_000_000)

    def test_shared_cross_file_exhaustion_has_no_partial_success(self):
        calls = []
        def spend(name, old, new, before, after, base, head, base_files, head_files,
                  work=None, inventories=None, grouped=None):
            calls.append((name, id(work)))
            coverage._construct_charge(work, 600)
            return {}, []
        output = io.StringIO()
        with self.fixture() as (lcov, regions, sources):
            argv = ['check-line-coverage.py', '--base', str(lcov), '--head', str(lcov),
                    '--base-regions', str(regions), '--head-regions', str(regions),
                    '--source-repo', str(lcov.parent), '--base-sha', 'base', '--head-sha', 'head']
            with patch.object(coverage, 'SOURCE_CONSTRUCT_WORK_CAPACITY', 1000, create=True), \
                 patch.object(coverage, 'retained_construct_anchors', side_effect=spend), \
                 patch.object(coverage, 'source_blobs', return_value=sources), \
                 patch.object(sys, 'argv', argv), contextlib.redirect_stdout(output):
                with self.assertRaisesRegex(ValueError, 'work bound exceeded'):
                    coverage.main()
        self.assertEqual([name for name, identity in calls], ['first.rs', 'second.rs'])
        self.assertEqual(len({identity for name, identity in calls}), 1)
        self.assertNotIn('PASS:', output.getvalue())
        self.assertNotIn('deleted_mapped', output.getvalue())

    def test_capacity_boundary_is_fail_closed_before_following_work(self):
        capacity = getattr(coverage, 'SOURCE_CONSTRUCT_WORK_CAPACITY', 64_000_000)
        remaining = [capacity]
        coverage._construct_charge(remaining, capacity)
        self.assertEqual(remaining, [0])
        with self.assertRaisesRegex(ValueError, 'work bound exceeded'):
            coverage._construct_charge(remaining, 1)
        with self.assertRaisesRegex(ValueError, 'work bound exceeded'):
            coverage._construct_inventory(['fn untouched() {}'], [0])

    def test_near_capacity_expensive_shapes_stop_at_existing_admission_boundaries(self):
        literal = ['fn bounded() {', '    consume("' + 'x' * 16_384 + '");', '}']
        owner = dict(regions=[[1, 1, 1, 2, 1, 0, 0, 0] for _ in range(128)])
        for capacity in (20_000_000, 64_000_000):
            with self.subTest(capacity=capacity):
                remaining = [capacity]
                coverage._construct_charge(remaining, capacity - 15)
                with patch.object(coverage.hashlib, 'sha256', side_effect=AssertionError('hash before admission')):
                    with self.assertRaisesRegex(ValueError, 'work bound exceeded'):
                        coverage._construct_inventory(literal, remaining)
                remaining = [capacity]
                coverage._construct_charge(remaining, capacity - 32)
                with patch('omg_coverage_owners._llvm22_segments', side_effect=AssertionError('projection before admission')):
                    with self.assertRaisesRegex(ValueError, 'work bound exceeded'):
                        coverage._owner_line_counts(owner, coverage._ObserverWork(remaining))
        with patch.object(coverage.subprocess, 'run', side_effect=AssertionError('parser before excerpt admission')):
            with self.assertRaisesRegex(ValueError, '64 KiB'):
                coverage.require_rustfmt_syntax([b' ' * (64 * 1024 + 1)])

    def test_repeated_line_alignment_keeps_the_same_outcome_at_both_capacities(self):
        old = ['fn bounded() {', *['    same();' for _ in range(96)], '    old();', '}']
        new = [line.replace('old();', 'new();') for line in old]
        outcomes = []
        for capacity in (20_000_000, 64_000_000):
            remaining = [capacity]
            coverage._construct_charge(remaining, capacity - 100_000)
            proposals, inventories = coverage._construct_replacements(old, new, remaining, deferred=True)
            outcomes.append(proposals)
            self.assertGreater(remaining[0], 0)
        self.assertEqual(outcomes[0], outcomes[1])

    def test_capacity_changes_admission_without_changing_valid_or_invalid_proof_outcomes(self):
        receipts = []
        failures = []
        for capacity in (20_000_000, 64_000_000):
            with patch.object(coverage, 'SOURCE_CONSTRUCT_WORK_CAPACITY', capacity, create=True):
                receipts.append(SourceAwareCoverageTests().renamed_capsule_compare())
                with self.assertRaises(ValueError) as failure:
                    SourceAwareCoverageTests().renamed_capsule_compare(
                        (((1, 0), (0, 1)), ((0, 0), (1, 1))))
                failures.append(str(failure.exception))
        self.assertEqual(receipts[0], receipts[1])
        self.assertEqual(failures[0], failures[1])

    def test_retained_capsule_statement_sort_fits_its_work_budget(self):
        fixture = SourceAwareCoverageTests()
        expected = fixture.renamed_capsule_compare()
        with patch.object(coverage, 'SOURCE_CONSTRUCT_WORK_CAPACITY', 3655):
            self.assertEqual(fixture.renamed_capsule_compare(), expected)

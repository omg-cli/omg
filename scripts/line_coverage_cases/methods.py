"""Line coverage checks for methods."""

import copy
import re
from unittest.mock import patch

from .support import SourceComparison, coverage


class SourceAwareCoverageTests(SourceComparison):
    def test_lifetime_method_prefixes_bind_the_complete_lexical_body(self):
        source = ["impl Source for Fixture {", "    fn assess<'a>(",
                  "        &'a self, packages: &'a [Package],", ") -> Result<Value> {",
                  "        checked();", "    }", "}"]
        prefixes = coverage.source_function_prefixes(source, [(2, 6)])
        self.assertEqual(prefixes, {(2, 6): "\n".join(source[1:4]).split(" ->")[0]})
        for header in ("    fn assess<T>(", "    fn assess<'a: 'b>("):
            with self.subTest(header=header):
                self.assertEqual(coverage.source_function_prefixes(
                    [source[0], header, *source[2:]], [(2, 6)]), {})

    def test_trait_replacement_parents_preserve_impl_type_trait_and_item_scope(self):
        original = '_RNvXNtNtNtNtNtCs40j12eeWnis_7omg_lib3cli8packages7install4arch5testsNtB2_13FixtureSourceNtNtNtNtBc_4core8security13vulnerability19VulnerabilitySource12scan_package'
        current = original.replace('s40j12eeWnis_', 'sjVdvAHsNP8N_').replace('12scan_package', '15assess_packages')
        parent = coverage.replacement_raw_parent(original, 'scan_package')
        self.assertIsNotNone(parent)
        self.assertEqual(parent, coverage.replacement_raw_parent(current, 'assess_packages'))
        for different in (original.replace('13FixtureSource', '13AnotherSource'),
                          original.replace('19VulnerabilitySource', '19VulnerabilityOther'),
                          original.replace('_RNvX', '_RNvXs_'),
                          original.replace('5tests', 's_5tests')):
            with self.subTest(symbol=different):
                self.assertNotEqual(parent, coverage.replacement_raw_parent(different, 'scan_package'))
        for invalid in (original + 'C3foo', original + '.llvm.1',
                        original.replace('B2_', 'Bz_'), original[:-1],
                        original.replace('NtNtNtNtBc_', 'NtNtNtNtCs123_7omg_lib')):
            with self.subTest(symbol=invalid):
                self.assertIsNone(coverage.replacement_raw_parent(invalid, 'scan_package'))

    def test_trait_closure_paths_rebase_backreferences_and_preserve_crate_copies(self):
        parent = '_RNvXNtNtNtNtNtCs40j12eeWnis_7omg_lib3cli8packages7install4arch5testsNtB2_13FixtureSourceNtNtNtNtBc_4core8security13vulnerability19VulnerabilitySource12scan_package'
        path = coverage.nominal_method_path(parent)
        for prefix, self_ref, trait_ref, suffix, depth in (
                ('_RNC', 'B4_', 'Be_', '0Be_', 1),
                ('_RNCNC', 'B6_', 'Bg_', '00Bg_', 2)):
            raw = prefix + parent[2:].replace('B2_', self_ref).replace('Bc_', trait_ref) + suffix
            child = coverage.nominal_method_path(raw)
            self.assertIsNotNone(child)
            self.assertEqual(child.copy_identity, path.copy_identity)
            self.assertEqual(child.callbacks, ('',) * depth)
            other = coverage.nominal_method_path(raw.replace('s40j12eeWnis_', 's99_'))
            self.assertNotEqual(other.copy_identity, path.copy_identity)
            self.assertIsNone(coverage.nominal_method_parent(raw))
            self.assertIsNone(coverage.nominal_method_path(raw.replace(self_ref, 'B2_')))

    def test_default_trait_methods_preserve_nominal_and_instantiating_crate_identity(self):
        symbols = [
            ('_RNvYNtNtNtCsaJq9CMLDmry_7omg_lib16package_managers4mock18MockPackageManagerNtNtB6_6traits14PackageManager18security_inventoryB8_',
             '_RNCNvYNtNtNtCsaJq9CMLDmry_7omg_lib16package_managers4mock18MockPackageManagerNtNtB8_6traits14PackageManager18security_inventory0Ba_'),
            ('_RNvYNtNtNtCs4c7pFuLdASW_21daemon_security_tests6common5mocks18MockPackageManagerNtNtNtCsaJq9CMLDmry_7omg_lib16package_managers6traits14PackageManager18security_inventoryB8_',
             '_RNCNvYNtNtNtCs4c7pFuLdASW_21daemon_security_tests6common5mocks18MockPackageManagerNtNtNtCsaJq9CMLDmry_7omg_lib16package_managers6traits14PackageManager18security_inventory0Ba_'),
        ]
        for parent, child in symbols:
            with self.subTest(symbol=parent):
                decoded = coverage.nominal_method_path(parent)
                self.assertIsNotNone(decoded, 'valid compiler-emitted default trait method was refused')
                nested = coverage.nominal_method_path(child)
                self.assertIsNotNone(nested)
                self.assertEqual(decoded.method, ('security_inventory', ''))
                self.assertEqual(decoded.callbacks, ())
                self.assertEqual(nested.callbacks, ('',))
                self.assertEqual(nested.copy_identity, decoded.copy_identity)
                self.assertNotEqual(coverage.nominal_method_path(child.replace('CsaJq9CMLDmry_', 'Cs99_')).copy_identity,
                                    decoded.copy_identity)
                self.assertIsNone(coverage.nominal_method_path(parent + '.llvm.1'))
                self.assertIsNone(coverage.nominal_method_path(child.replace('Ba_', 'B2_')))
        foreign = symbols[1][1]
        self.assertIsNotNone(coverage.nominal_method_path(foreign))
        self.assertNotEqual(coverage.nominal_method_path(foreign.replace('Cs4c7pFuLdASW_', 'Cs98_')).copy_identity,
                            coverage.nominal_method_path(foreign).copy_identity)

    def test_inherent_method_callbacks_preserve_impl_and_crate_scope(self):
        parent = '_RNvMs0_NtNtNtCsbXaNnEHeRiG_7omg_lib4core8security4scanNtB5_19SecurityAuditResult15validate_counts'
        child = '_RNCNvMs0_NtNtNtCsbXaNnEHeRiG_7omg_lib4core8security4scanNtB7_19SecurityAuditResult15validate_countss_0Bd_'
        decoded = coverage.nominal_method_path(parent)
        self.assertIsNotNone(decoded, 'valid compiler-emitted inherent method was refused')
        nested = coverage.nominal_method_path(child)
        self.assertIsNotNone(nested)
        self.assertEqual(decoded.copy_identity, nested.copy_identity)
        self.assertEqual(nested.callbacks, ('s_',))
        self.assertNotEqual(coverage.nominal_method_path(child.replace('Ms0_', 'Ms1_')).copy_identity,
                            decoded.copy_identity)

    def migrated_trait_compare(self, mutation=None, callback=False, method_kind='X', receiver_only=False,
                               multiline_header=False, duplicate_seed=False, retained_tail=False,
                               local_duplicate=False, test_scope=True):
        old = b"impl Source for FixtureSource {\n    fn scan_package<'a>(\n        &'a self,\n        name: &'a str,\n    ) -> Result<Value> {\n        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);\n        old_step();\n    }\n}\n"
        if method_kind == 'M':
            old = old.replace(b'impl Source for FixtureSource {', b'impl FixtureSource {')
        elif method_kind == 'Y':
            old = old.replace(b'impl Source for FixtureSource {', b'trait Source {')
        if callback:
            old = old.replace(b'        old_step();', b'        Box::pin(async move {\n            old_step();\n        })')
        if retained_tail:
            old = old.replace(b'            old_step();', b'            old_step();\n            Vec::new()')
        if multiline_header:
            old = old.replace(b') -> Result<Value> {',
                b') -> Pin<\n        Box<\n            Result<Value>,\n        >,\n    > {')
        new = old.replace(b'scan_package', b'assess_packages').replace(
            b"name: &'a str", b"packages: &'a [Package]").replace(b'Result<Value>', b'Result<Assessment>').replace(b'old_step()', b'new_step()')
        if retained_tail:
            new = new.replace(b'            Vec::new()', b'                    Vec::new()')
        if receiver_only:
            old = old.replace(b'impl Source', b'#[cfg(test)] impl Source')
            new = new.replace(b'impl Source', b'#[cfg(test)] impl Source').replace(b'fetch_add', b'fetch_sub')
        elif duplicate_seed and test_scope:
            old = old.replace(b'impl Source', b'#[cfg(test)] impl Source')
            new = new.replace(b'impl Source', b'#[cfg(test)] impl Source')
        original = '_RNvXNtNtNtNtNtCs40j12eeWnis_7omg_lib3cli8packages7install4arch5testsNtB2_13FixtureSourceNtNtNtNtBc_4core8security13vulnerability19VulnerabilitySource12scan_package'
        crate = 'Cs40j12eeWnis_7omg_lib'
        if method_kind == 'M':
            original = '_RNvM' + crate + 'Nt' + crate + '13FixtureSource12scan_package'
        elif method_kind == 'Y':
            original = '_RNvYNt' + crate + '13FixtureSourceNt' + crate + '6Source12scan_package' + crate
        current = original.replace('s40j12eeWnis_', 'sjVdvAHsNP8N_').replace('12scan_package', '15assess_packages')
        def owners(base, head):
            for document, source, symbol in ((base, old, original), (head, new, current)):
                lines = source.decode().splitlines()
                end = len(lines) - 1
                header_end = 9 if multiline_header else 5
                body = header_end + 1
                document['data'][0]['functions'] = [dict(name=symbol, count=1,
                    filenames=['/src/example.rs'], regions=[
                        [2, 5, header_end, len(lines[header_end - 1]), 1, 0, 0, 0],
                        *[[line, 9 if line < end else 5, line, len(lines[line - 1]) + 1, 1, 0, 0, 0]
                          for line in ([body, body + 1, end] if callback else range(body, end + 1))]])]
                if callback:
                    rebased = symbol[2:].replace('B2_', 'B4_').replace('Bc_', 'Be_')
                    child = '_RNC' + rebased + '0Be_'
                    if method_kind == 'M':
                        child = '_RNC' + symbol[2:] + '0'
                    elif method_kind == 'Y':
                        root = crate if symbol == original else crate.replace('s40j12eeWnis_', 'sjVdvAHsNP8N_')
                        child = '_RNC' + symbol[2:-len(root)] + '0' + root
                    document['data'][0]['functions'].append(dict(name=child,
                        count=1, filenames=['/src/example.rs'], regions=[
                            [body + 1, lines[body].index('{') + 1, end - 1, 10, 1, 0, 0, 0],
                            *[[line, len(lines[line - 1]) - len(lines[line - 1].lstrip()) + 1,
                               line, len(lines[line - 1]) + 1, 1, 0, 0, 0]
                              for line in range(body + 2, end - 1)]]))
            if mutation:
                mutation(base, head)
        source_maps = ({'example.rs': old}, {'example.rs': new})
        if duplicate_seed:
            unrelated = (b'impl OtherTransport {\n    fn record(&self) {\n'
                b'        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);\n    }\n}\n')
            for source_map in source_maps:
                if local_duplicate:
                    source_map['example.rs'] += unrelated
                else:
                    source_map['other.rs'] = unrelated
        return self.compare(before=[(line, 1) for line in range(2, len(old.splitlines()))],
            after=[(line, 1) for line in range(2, len(new.splitlines()))], mutate=owners,
            sources=source_maps)

    def test_migrated_trait_retains_seed_and_header_without_deletion_credit(self):
        receipt = self.migrated_trait_compare()
        self.assertEqual([receipt[key] for key in ('deleted_summary_found', 'deleted_summary_hit',
                                                 'deleted_mapped', 'deleted_mapped_hit')], [0, 0, 0, 0])
        self.assertTrue(receipt['retained_replacement_obligations'])

    def test_test_only_migrated_receiver_has_declaration_only_proof_without_body_seed(self):
        observed = []
        original = coverage.test_declaration_header_obligations
        def inspect(*arguments):
            result = original(*arguments)
            observed.append(result)
            return result
        with patch.object(coverage, 'test_declaration_header_obligations', side_effect=inspect):
            with self.assertRaisesRegex(ValueError, r'example.rs:7 -> 7'):
                self.migrated_trait_compare(receiver_only=True, callback=True)
        proof, = [row[1] for row in observed if row is not None]
        self.assertEqual(proof['pairs'], [[3, 3]])
        self.assertEqual(proof['summary_credit'], [0, 0])
        self.assertEqual(proof['mapped_credit'], [0, 0])

    def declaration_receiver_fixture(self, multiline_header=False):
        observed = []
        original = coverage.test_declaration_header_obligations
        def inspect(*arguments):
            observed.append(arguments)
            return original(*arguments)
        with patch.object(coverage, 'test_declaration_header_obligations', side_effect=inspect):
            line = 11 if multiline_header else 7
            with self.assertRaisesRegex(ValueError, f'example.rs:{line} -> {line}'):
                self.migrated_trait_compare(receiver_only=True, callback=True, multiline_header=multiline_header)
        arguments, = observed
        return arguments

    def test_test_declaration_header_proves_only_exact_entry_painted_type_lines(self):
        observed = []
        original = coverage.test_declaration_header_obligations
        def inspect(*arguments):
            result = original(*arguments)
            observed.append(result)
            return result
        with patch.object(coverage, 'test_declaration_header_obligations', side_effect=inspect):
            with self.assertRaisesRegex(ValueError, r'example.rs:11 -> 11'):
                self.migrated_trait_compare(receiver_only=True, callback=True, multiline_header=True)
        proof, = [row[1] for row in observed if row is not None]
        self.assertEqual(proof['pairs'], [[3, 3], [5, 5], [6, 6], [8, 8]])
        self.assertEqual(proof['summary_credit'], [0, 0])
        self.assertEqual(proof['mapped_credit'], [0, 0])

    def test_test_receiver_proof_rejects_wrong_context_or_incomplete_compiler_copy(self):
        original = self.declaration_receiver_fixture()
        for mode in ('non-test', 'context', 'attributes', 'self-type', 'trait', 'impl',
                     'cold-entry', 'cold-region', 'overlapping-cold-region', 'callback-only',
                     'unrelated-paint', 'missing-copy', 'additional-copy', 'typed-receiver',
                     'mixed-line', 'changed-receiver', 'missing-mapping'):
            with self.subTest(mode=mode):
                arguments = copy.deepcopy(list(original))
                arguments[-1] = [20_000_000]
                sources, counts, descriptors, inventories, grouped = arguments[1:6]
                left, right = descriptors
                owner = right['group'][2][0]
                if mode == 'non-test':
                    for descriptor in descriptors:
                        descriptor['context'] = ((), descriptor['context'][1])
                elif mode == 'context':
                    right['context'] = (right['context'][0], ('changed_import',))
                elif mode == 'attributes':
                    right['attributes'] = ['unsafe']
                elif mode in ('self-type', 'trait', 'impl'):
                    old, new = {'self-type': ('13FixtureSource', '13AnotherSource'),
                                'trait': ('19VulnerabilitySource', '19VulnerabilityOther'),
                                'impl': ('_RNvX', '_RNvXs_')}[mode]
                    owner['name'] = owner['name'].replace(old, new)
                elif mode == 'cold-entry':
                    owner['count'] = 0
                elif mode == 'cold-region':
                    owner['regions'][0][4] = 0
                elif mode == 'overlapping-cold-region':
                    owner['regions'].append([3, 9, 3, 17, 0, 0, 0, 0])
                elif mode == 'callback-only':
                    owner['name'] = grouped[1][0][1]['name']
                elif mode == 'unrelated-paint':
                    grouped[1][0].append(dict(name='unrelated', count=1,
                        filenames=['/src/example.rs'], regions=[[3, 9, 3, 17, 1, 0, 0, 0]]))
                elif mode == 'missing-copy':
                    right['group'][2].clear()
                elif mode == 'additional-copy':
                    right['group'][2].append(copy.deepcopy(owner))
                elif mode == 'typed-receiver':
                    right['row']['header'] = tuple('fn changed ( self : Box < Self > , )'.split())
                elif mode in ('mixed-line', 'changed-receiver'):
                    sources[1][2] = ("        &'a self, other: usize," if mode == 'mixed-line'
                                     else "        &'a mut self,")
                elif mode == 'missing-mapping':
                    counts[1].pop(3)
                self.assertIsNone(coverage.test_declaration_header_obligations(*arguments))

    def test_test_receiver_proof_keeps_all_copies_and_refuses_a_cold_second_copy(self):
        arguments = copy.deepcopy(list(self.declaration_receiver_fixture()))
        arguments[-1] = [20_000_000]
        for side, descriptor in enumerate(arguments[3]):
            owner = copy.deepcopy(descriptor['group'][2][0])
            owner['name'] = owner['name'].replace('Cs40j12eeWnis_', 'Cs99_').replace('CsjVdvAHsNP8N_', 'Cs99_')
            descriptor['group'][2].append(owner)
            arguments[5][side][0].append(owner)
        proof = coverage.test_declaration_header_obligations(*arguments)
        self.assertIsNotNone(proof)
        self.assertEqual([len(side) for side in proof[1]['test_declaration_header']['owners']], [2, 2])
        arguments[3][1]['group'][2][1]['regions'][0][4] = 0
        self.assertIsNone(coverage.test_declaration_header_obligations(*arguments))

    def test_test_declaration_header_refuses_expression_grammar_and_changed_type_credit(self):
        original = self.declaration_receiver_fixture(multiline_header=True)
        for replacement in ('TypeMacro!()', 'Array<7>', 'fn()', 'Wrapper<{ cold() }>',
                            'Result<Value> where Self: Trait', 'extern "C" fn()'):
            with self.subTest(replacement=replacement):
                arguments = copy.deepcopy(list(original))
                arguments[-1] = [20_000_000]
                for side in (0, 1):
                    source = arguments[1][side]
                    source[6] = '            ' + replacement + ','
                    inventory = coverage._construct_inventory(source, [20_000_000])
                    arguments[4] = tuple(inventory if index == side else value
                                         for index, value in enumerate(arguments[4]))
                    rows = [row for row in inventory[1] if row['kind'] == 'fn']
                    if len(rows) == 1:
                        arguments[3][side]['row'] = rows[0]
                self.assertIsNone(coverage.test_declaration_header_obligations(*arguments))
        arguments = copy.deepcopy(list(original))
        arguments[-1] = [20_000_000]
        arguments[1][1][5] = '        Arc<'
        inventory = coverage._construct_inventory(arguments[1][1], [20_000_000])
        arguments[4] = (arguments[4][0], inventory)
        arguments[3][1]['row'] = next(row for row in inventory[1] if row['kind'] == 'fn')
        pairs, proof = coverage.test_declaration_header_obligations(*arguments)
        self.assertNotIn(6, pairs, 'Changed type tokens cannot receive retained credit')
        self.assertNotIn(7, pairs, 'Changed result type cannot receive retained credit')
        self.assertNotIn(9, pairs, 'A body-opening line is outside the complete declaration slice')
        self.assertNotIn(11, pairs, 'An async body is outside the declaration slice')
        self.assertEqual(proof['summary_credit'], [0, 0])

    def test_fully_covered_trait_migration_keeps_complete_async_owner_inventory(self):
        receipt = self.migrated_trait_compare(callback=True)
        self.assertEqual([receipt[key] for key in ('deleted_summary_found', 'deleted_summary_hit',
                                                 'deleted_mapped', 'deleted_mapped_hit')], [0, 0, 0, 0])
        proofs = receipt['retained_replacement_obligations']
        self.assertTrue(any(row.get('fully_covered_replacement_owners') for row in proofs))

    def test_qualified_test_seed_requires_full_owner_proof_when_other_type_repeats_statement(self):
        receipt = self.migrated_trait_compare(callback=True, duplicate_seed=True)
        proof, = [row for row in receipt['retained_replacement_obligations']
                  if row.get('qualified_test_statement')]
        self.assertIn([6, 6], proof['pairs'])
        self.assertEqual([len(side) for side in proof['fully_covered_replacement_owners']], [2, 2])
        self.assertEqual(proof['summary_credit'], [0, 0])
        self.assertEqual(proof['mapped_credit'], [0, 0])
        self.assertEqual(receipt['deleted_mapped'], 0)

    def test_qualified_test_seed_explicitly_proves_reindented_short_retained_body_statement(self):
        receipt = self.migrated_trait_compare(callback=True, duplicate_seed=True, retained_tail=True)
        proof, = [row for row in receipt['retained_replacement_obligations']
                  if row.get('qualified_test_statement')]
        statements = proof['qualified_test_statement']['statements']
        self.assertEqual(len(statements), 2)
        self.assertTrue(any(row['pair'] == [9, 9] for row in statements))
        self.assertIn([9, 9], proof['pairs'])
        self.assertTrue(all(row['owners'][0] and row['owners'][1] for row in statements))

    def paused_daemon_source_compare(self, fault=None):
        name='src/daemon/server.rs'
        sources=[];documents=[];counts=[]
        for side,method in enumerate(('scan_package','assess_packages')):
            lines=['#[cfg(test)]','mod tests {',
                   '    impl crate::core::security::vulnerability::VulnerabilitySource for PausedAdvisorySource {',
                   f"        fn {method}<'a>(","            &'a self,",
                   "            packages: &'a [Package]," if side else "            _name: &'a str,",
                   '        ) -> Pin<Box<dyn Future<Output = '+('PackageAssessment' if side else 'VulnerabilityReport')+'>>> {',
                   '            Box::pin(async move {',
                   '                self.started.notify_one();',
                   '                self.resume.notified().await;',
                   '                Ok(packages.iter().map(|package| package.clone()).collect())' if side else '                Ok(vec![])',
                   '            })','        }','    }','}']
            if side and fault=='receiver':
                lines[9]=lines[9].replace('self.resume','self.other')
            if fault=='production-scope':
                lines[0]='#[cfg(feature = "daemon")]'
            def slot(line,text,count=2):
                start=lines[line-1].index(text)+1
                return [line,start,line,start+len(text),count,0,0,0]
            qualified=f'NtNtNtCs{side+1}_7omg_lib6daemon6server5tests'
            def owner(kind,binding,trait,suffix,count,regions):
                return dict(name=f'_R{kind}NvX{qualified}Nt{binding}_20PausedAdvisorySourceNtNtNtNt{trait}_4core8security13vulnerability19VulnerabilitySource{len(method)}{method}{suffix}',
                            count=count,filenames=['/src/'+name],regions=regions)
            members=[owner('','B2','B8','',2,[[4,9,7,len(lines[6]),2,0,0,0],slot(8,'Box::pin'),slot(13,'}')]),
                     owner('NC','B4','Ba','0Ba_',2,[slot(8,'{'),slot(9,'self.started'),slot(9,'notify_one'),
                           slot(10,'self.resume'),slot(10,lines[9].strip().removesuffix(';')),
                           slot(11,'Ok',1),slot(12,'}',1)])]
            if side and fault!='missing-mapper':
                hit=int(fault!='cold-mapper')
                members.append(owner('NCNC','B6','Bc','00Bc_',hit,[slot(11,'package.clone()',hit)]))
            sources.append({name:('\n'.join(lines)+'\n').encode(),
                'other.rs':b'fn notification_fixture() {\n    self.started.notify_one();\n    self.resume.notified().await;\n}\n'})
            documents.append(members)
            work=coverage._ObserverWork()
            counts.append(list(coverage._llvm22_rows(coverage._llvm22_segments(
                [row for item in members for row in item['regions']],work),work)))
        def owners(base,head):
            for document,members in zip((base,head),documents):
                document['data'][0]['functions']=members
        return self.compare(before=counts[0],after=counts[1],mutate=owners,sources=sources,filename=name)

    def test_daemon_advisory_wait_requires_complete_test_only_compiler_owners(self):
        receipt=self.paused_daemon_source_compare()
        proof,=[row for row in receipt['retained_replacement_obligations'] if row.get('qualified_test_statement')]
        self.assertEqual([len(side) for side in proof['fully_covered_replacement_owners']],[2,3])
        self.assertTrue({(9,9),(10,10)}<={tuple(pair) for pair in proof['pairs']})
        self.assertEqual(proof['mapped_credit'],[0,0])
        for fault in ('cold-mapper','missing-mapper','receiver','production-scope'):
            with self.subTest(fault=fault),self.assertRaises(ValueError):
                self.paused_daemon_source_compare(fault)

    def daemon_audit_record_compare(self, fault=None):
        name = 'src/daemon/server.rs'
        old = [
            '#[cfg(test)]', 'mod tests {', '    #[test]',
            '    fn oversized_security_audit_is_not_reported_as_complete() {',
            '        let vulnerability = super::super::protocol::Vulnerability {',
            '            id: "CVE-fixture".into(),',
            '        };',
            '        let response = Response::Success {',
            '            result: ResponseResult::SecurityAudit(SecurityAuditResult {',
            '                vulnerabilities: (0..2)',
            '                    .map(|index| (format!("package-{index}"), vec![vulnerability.clone()]))',
            '                    .collect(),',
            '            }),',
            '        };',
            '        assert!(encode_frame(&response).is_err());',
            '    }', '}',
        ]
        new = old.copy()
        new.insert(5, '            applicability: crate::core::security::scan::FindingApplicability::Possible,')
        new.insert(10, '                coverage: crate::core::security::scan::AuditCoverage::Unreported,')
        if fault == 'variant':
            new[5] = new[5].replace('Possible', 'Applicable')
        documents = []
        counts = []
        for side, source in enumerate((old, new)):
            def line(number):
                return number + side * (int(number >= 6) + int(number >= 10))
            def span(number, text, hits=1):
                start = source[number - 1].index(text) + 1
                return [number, start, number, start + len(text), hits, 0, 0, 0]
            root = f'_RNvNtNtNtCs{side + 1}_7omg_lib6daemon6server5testss_52oversized_security_audit_is_not_reported_as_complete'
            rows = [
                span(4, 'fn oversized_security_audit_is_not_reported_as_complete()'),
                [5, 29, line(7), 10, 1, 0, 0, 0],
                [line(8), 24, line(14), 10, 1, 0, 0, 0],
                span(line(10), '(0..2)'),
                span(line(12), 'collect'),
                span(line(15), 'encode_frame', int(fault != 'cold-retained' or not side)),
                span(line(16), '}'),
            ]
            if side:
                rows += [span(6, source[5].strip().split(': ', 1)[1][:-1]),
                         span(11, 'crate::core::security::scan::AuditCoverage::Unreported')]
                if fault == 'missing-field':
                    rows.pop()
            child = '_RNC' + root[2:] + ('s_0B9_' if side and fault == 'wrong-owner' else '0B9_')
            members = [
                dict(name=root, count=1, regions=rows, filenames=['/src/' + name]),
                dict(name=child, count=2, regions=[span(line(11), 'format!', 2),
                     span(line(11), 'vulnerability.clone()', 2)], filenames=['/src/' + name]),
            ]
            observer = coverage._ObserverWork()
            counts.append(list(coverage._llvm22_rows(coverage._llvm22_segments(
                [row for owner in members for row in owner['regions']], observer), observer)))
            documents.append(members)
        def owners(base, head):
            for document, members in zip((base, head), documents):
                document['data'][0]['functions'] = members
                document['data'][0]['files'][0]['expansions'] = []
        return self.compare(before=counts[0], after=counts[1], mutate=owners, filename=name,
            sources=tuple({name: ('\n'.join(source) + '\n').encode()} for source in (old, new)))

    def test_daemon_audit_fixture_retains_mapper_after_enum_fields_are_added(self):
        result = self.daemon_audit_record_compare()
        receipt, = [row for row in result['retained_replacement_obligations']
                    if row['kind'] == 'retained-daemon-audit-fixture-fields']
        self.assertEqual(receipt['added_lines'], [6, 11])
        self.assertIn([11, 13], receipt['pairs'])
        self.assertEqual(result['deleted_mapped'], 0)
        for fault in ('variant', 'missing-field', 'cold-retained', 'wrong-owner'):
            with self.subTest(fault=fault):
                try:
                    rejected = self.daemon_audit_record_compare(fault)
                except ValueError:
                    continue
                self.assertFalse(any(row['kind'] == 'retained-daemon-audit-fixture-fields'
                                     for row in rejected['retained_replacement_obligations']))

    def test_qualified_test_seed_has_no_partial_fallback_when_full_owner_proof_fails(self):
        with patch.object(coverage, 'fully_covered_replacement', return_value=None):
            with self.assertRaisesRegex(ValueError, r'example.rs:6 -> 6'):
                self.migrated_trait_compare(callback=True, duplicate_seed=True)

    def test_qualified_test_seed_refuses_file_ambiguity_and_production_scope(self):
        for options in ({'local_duplicate': True}, {'test_scope': False}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.migrated_trait_compare(callback=True, duplicate_seed=True, **options)

    def test_qualified_statement_requires_complete_unique_matching_positive_region_evidence(self):
        observed = []
        original = coverage.qualified_test_retained_statements
        def inspect(*arguments):
            observed.append(arguments)
            return original(*arguments)
        with patch.object(coverage, 'qualified_test_retained_statements', side_effect=inspect):
            self.migrated_trait_compare(callback=True, duplicate_seed=True, retained_tail=True)
        arguments, = observed
        digest = arguments[6][0][0]['digest']
        for mode in ('duplicate-row', 'duplicate-file', 'missing-digest', 'unowned-paint',
                     'cold-region', 'changed-geometry', 'changed-source', 'missing-full-owner'):
            with self.subTest(mode=mode):
                current = copy.deepcopy(list(arguments)); current[-1] = [20_000_000]
                if mode == 'duplicate-row':
                    current[1][1]['statements'][digest].append(copy.deepcopy(current[1][1]['statements'][digest][0]))
                elif mode == 'duplicate-file':
                    current[4][1][digest] = 2
                elif mode == 'missing-digest':
                    current[5].append({'retained_statements': ['missing-statement']})
                elif mode == 'unowned-paint':
                    current[3][1][0].append(dict(name='unowned', count=1,
                        regions=[[6, 9, 6, 20, 1, 0, 0, 0]]))
                elif mode in ('cold-region', 'changed-geometry'):
                    parent = next(owner for owner in current[3][1][0] if owner['name'].startswith('_RNv'))
                    region = next(region for region in parent['regions'] if region[0] == 6)
                    if mode == 'cold-region':
                        region[4] = 0
                    else:
                        region[3] -= 1
                elif mode == 'changed-source':
                    current[0][1][5] = current[0][1][5].replace('fetch_add', 'fetch_sub')
                elif mode == 'missing-full-owner':
                    current[7]['fully_covered_replacement_owners'][1].clear()
                self.assertIsNone(original(*current))

    def test_qualified_test_seed_refuses_cold_missing_foreign_or_duplicate_child(self):
        observed = []
        original = coverage.fully_covered_replacement
        def inspect(*arguments):
            observed.append(arguments)
            return original(*arguments)
        with patch.object(coverage, 'fully_covered_replacement', side_effect=inspect):
            self.migrated_trait_compare(callback=True, duplicate_seed=True)
        arguments, = observed
        for mode in ('cold-entry', 'cold-region', 'missing-child', 'foreign-child', 'duplicate-child'):
            with self.subTest(mode=mode):
                current = copy.deepcopy(list(arguments)); current[-1] = [20_000_000]
                owners = current[6][1][0]
                child = next(owner for owner in owners if owner['name'].startswith('_RNC'))
                if mode == 'cold-entry':
                    child['count'] = 0
                elif mode == 'cold-region':
                    child['regions'][-1][4] = 0
                elif mode == 'missing-child':
                    owners.remove(child)
                elif mode == 'foreign-child':
                    child['name'] = child['name'].replace('13FixtureSource', '13AnotherSource')
                    current[6][1][2][child['name']] = 1
                elif mode == 'duplicate-child':
                    owners.append(copy.deepcopy(child))
                    current[6][1][2][child['name']] = 2
                self.assertIsNone(original(*current))

    def test_qualified_statement_admits_union_work_before_traversing_retained_lists(self):
        observed = []
        original = coverage.qualified_test_retained_statements
        def inspect(*arguments):
            observed.append(arguments)
            return original(*arguments)
        with patch.object(coverage, 'qualified_test_retained_statements', side_effect=inspect):
            self.migrated_trait_compare(callback=True, duplicate_seed=True)
        arguments, = observed
        class UnadmittedList(list):
            def __iter__(self):
                raise AssertionError('retained list traversed before work admission')
        current = copy.deepcopy(list(arguments))
        current[5] = [{'retained_statements': UnadmittedList(['digest'] * 100)}]
        current[-1] = [len(current[6]) + len(current[5])]
        with self.assertRaisesRegex(ValueError, 'work bound exceeded'):
            original(*current)

    def test_fully_covered_nominal_method_migrations_preserve_every_owner(self):
        for kind in ('M', 'Y'):
            with self.subTest(kind=kind):
                receipt = self.migrated_trait_compare(callback=True, method_kind=kind)
                self.assertTrue(any(row.get('fully_covered_replacement_owners')
                                    for row in receipt['retained_replacement_obligations']))
                self.assertEqual(receipt['deleted_mapped'], 0)
                self.assertEqual(receipt['deleted_summary_found'], 0)

    def unseeded_nominal_compare(self, mutation=None, callback=False, ambiguous=False):
        body = ('        #[cfg(unix)]\n        return self\n            .status\n'
                '            .as_ref()\n            .and_then(CALL);\n'
                '        #[cfg(not(unix))]\n        None\n    }\n')
        old = ('impl App {\n    pub fn old_count(&self) -> Option<usize> {\n'
               + body.replace('CALL', 'old_value')
               + '    pub fn stable_count(&self) -> Option<usize> {\n'
               + body.replace('CALL', 'stable_value') + '}\n').encode()
        new = old.replace(b'old_count', b'new_summary').replace(
            b'old_value', b'new_value').replace(
            b'new_summary(&self) -> Option<usize>', b'new_summary(&self) -> Option<(usize, usize)>')
        if callback:
            new = new.replace(b'return self', b'return (|| self', 1).replace(
                b'.and_then(new_value);', b'.and_then(new_value))();', 1)
        if ambiguous:
            new = new.replace(b'stable_count', b'other_count')
        def owners(base, head):
            for document, source, method in ((base, old, 'old_count'), (head, new, 'new_summary')):
                lines = source.decode().splitlines()
                document['data'][0]['functions'] = []
                stable = 'other_count' if ambiguous and document is head else 'stable_count'
                for name, first in ((method, 2), (stable, 11)):
                    last = first + 8
                    rows = [[first, 5, first, len(lines[first - 1]) + 1, 1, 0, 0, 0],
                            [first + 2, 16, first + 3, 20, 1, 0, 0, 0],
                            [first + 4, 14, first + 4, 20, 1, 0, 0, 0],
                            [first + 5, 14, first + 5, 22, 1, 0, 0, 0],
                            [last, 5, last, 6, 1, 0, 0, 0]]
                    for instance in (1, 2):
                        crate = f'Cs{instance}_7example'
                        document['data'][0]['functions'].append(dict(
                            name=f'_RNvM{crate}Nt{crate}3App{len(name)}{name}', count=1,
                            filenames=['/src/example.rs'], regions=copy.deepcopy(rows)))
            if mutation:
                mutation(base, head)
        mapped = [line for first in (2, 11) for line in
                  (first, first + 2, first + 3, first + 4, first + 5, first + 8)]
        return self.compare(before=[(line, 2) for line in mapped],
            after=[(line, 2) for line in mapped], mutate=owners,
            sources=({'example.rs': old}, {'example.rs': new}))

    def test_distinct_method_scope_queries_decode_the_complete_inventory_once(self):
        original = coverage.retained_replacement_obligations
        observed = []
        def inspect(*arguments, **keywords):
            lookup = arguments[-1]
            shapes = [coverage.nominal_method_parent(owner['name'], inventory=True)
                      for owner in arguments[6][0][0]]
            parent = next(shape for shape in shapes if shape is not None)
            foreign = (parent[0], parent[1] + ':foreign')
            with patch.object(coverage, 'nominal_method_parent',
                              wraps=coverage.nominal_method_parent) as decode:
                self.assertEqual(lookup(parent), {'example.rs'})
                self.assertEqual(lookup(foreign), set())
                self.assertEqual(lookup(('raw-parent', parent[1])), set())
                self.assertEqual(lookup(parent), {'example.rs'})
            observed.append((decode.call_count, len(arguments[6][0][0])))
            return original(*arguments, **keywords)
        with patch.object(coverage, 'retained_replacement_obligations', side_effect=inspect):
            self.unseeded_nominal_compare()
        self.assertTrue(observed)
        for calls, owners in observed:
            self.assertEqual(calls, owners, 'Each raw owner should be decoded once across method scopes')

    def test_method_migration_refuses_unrecognized_owner_in_unattributed_source(self):
        def unknown(base, head):
            base['data'][0]['functions'].append(dict(name='opaque', count=1,
                filenames=['/external/unknown.rs'], regions=[[100, 1, 100, 2, 1, 0, 0, 0]]))
        with self.assertRaises(ValueError):
            self.unseeded_nominal_compare(unknown)

    def test_fully_covered_public_method_migration_needs_no_unchanged_statement_seed(self):
        receipt = self.unseeded_nominal_compare()
        proof, = receipt['retained_replacement_obligations']
        self.assertEqual([len(side) for side in proof['fully_covered_replacement_owners']], [2, 2])
        self.assertEqual(receipt['deleted_mapped'], 0)
        self.assertEqual(receipt['deleted_summary_found'], 0)
        self.assertTrue(all([line, line] in proof['pairs'] for line in (4, 5, 6, 10)))

    def test_unseeded_method_migration_refuses_incomplete_or_cold_owner_inventory(self):
        def mutate(base, head, mode):
            owners = head['data'][0]['functions']
            owner = owners[0]
            if mode == 'cold-entry':
                owner['count'] = 0
            elif mode == 'cold-base-entry':
                base['data'][0]['functions'][0]['count'] = 0
            elif mode == 'cold-region':
                owner['regions'][2][4] = 0
            elif mode == 'missing-copy':
                owners.pop(0)
            elif mode == 'duplicate-copy':
                owners.append(copy.deepcopy(owner))
            elif mode == 'foreign-owner':
                extra = copy.deepcopy(owner); extra['name'] = 'foreign'
                owners.append(extra)
            elif mode == 'extra-callback':
                extra = copy.deepcopy(owner)
                extra['name'] = extra['name'].replace('_RNvM', '_RNCNvM') + '0'
                extra['regions'] = extra['regions'][1:2]
                owners.append(extra)
            elif mode == 'wrong-implementation':
                for item in owners[:2]:
                    item['name'] = item['name'].replace('_RNvM', '_RNvMs0_')
            elif mode == 'wrong-self-type':
                for item in owners[:2]:
                    item['name'] = item['name'].replace('3App', '5Other')
        for mode in ('cold-entry', 'cold-base-entry', 'cold-region', 'missing-copy', 'duplicate-copy',
                     'foreign-owner', 'extra-callback', 'wrong-implementation', 'wrong-self-type'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.unseeded_nominal_compare(lambda base, head: mutate(base, head, mode))

    def test_unseeded_migration_does_not_infer_a_missing_callback_owner(self):
        with self.assertRaises(ValueError):
            self.unseeded_nominal_compare(callback=True)

    def test_unseeded_migration_does_not_select_between_renamed_siblings(self):
        with self.assertRaises(ValueError):
            self.unseeded_nominal_compare(ambiguous=True)

    def test_unseeded_migration_spends_the_original_shared_work_budget(self):
        original = coverage.fully_covered_replacement
        def exhausted(*args):
            arguments = list(args); arguments[-1] = [0]
            return original(*arguments)
        with patch.object(coverage, 'fully_covered_replacement', side_effect=exhausted), \
                self.assertRaisesRegex(ValueError, 'work bound exceeded'):
            self.unseeded_nominal_compare()

    def test_nominal_method_migration_cannot_borrow_coverage_from_another_copy(self):
        def mutate(base, head, mode):
            child = head['data'][0]['functions'][1]
            if mode == 'cold-entry':
                child['count'] = 0
            elif mode == 'cold-region':
                child['regions'][1][4] = 0
            else:
                child['name'] = child['name'].replace('sjVdvAHsNP8N_', 's99_')
        for kind in ('M', 'Y'):
            for mode in ('cold-entry', 'cold-region', 'foreign-copy'):
                with self.subTest(kind=kind, mode=mode), self.assertRaises(ValueError):
                    self.migrated_trait_compare(callback=True, method_kind=kind,
                        mutation=lambda base, head: mutate(base, head, mode))

    def test_nominal_migration_keeps_multiple_compiled_copy_states_separate(self):
        def copies(base, head, cold):
            for document in (base, head):
                duplicates = copy.deepcopy(document['data'][0]['functions'])
                for owner in duplicates:
                    owner['name'] = re.sub(r'Cs(?:40j12eeWnis|jVdvAHsNP8N)_', 'Cs88_', owner['name'])
                if cold and document is head:
                    duplicates[1]['count'] = 0
                    for region in duplicates[1]['regions']:
                        region[4] = 0
                document['data'][0]['functions'].extend(duplicates)
        for kind in ('M', 'Y'):
            with self.subTest(kind=kind):
                receipt = self.migrated_trait_compare(callback=True, method_kind=kind,
                    mutation=lambda base, head: copies(base, head, False))
                proof = next(row for row in receipt['retained_replacement_obligations']
                             if row.get('fully_covered_replacement_owners'))
                self.assertEqual([len(side) for side in proof['fully_covered_replacement_owners']], [4, 4])
                with self.assertRaises(ValueError):
                    self.migrated_trait_compare(callback=True, method_kind=kind,
                        mutation=lambda base, head: copies(base, head, True))

    def test_nominal_decoder_refuses_unsupported_or_ambiguous_paths(self):
        original = '_RNvYNtNtNtCs4c7pFuLdASW_21daemon_security_tests6common5mocks18MockPackageManagerNtNtNtCsaJq9CMLDmry_7omg_lib16package_managers6traits14PackageManager18security_inventoryB8_'
        for invalid in (original + '.llvm.1', original + 'junk', original[:-1],
                        original.replace('B8_', 'Bz_'), original.replace('B8_', 'B1_'),
                        original.replace('B8_', 'NtB8_6nested'),
                        original.replace('_RNvY', '_RNvI'),
                        original.replace('CsaJq9CMLDmry_7omg_lib', 'Cs99_21daemon_security_tests'),
                        original.replace('Y', 'Y' + 'Nt' * 17, 1)):
            with self.subTest(invalid=invalid):
                self.assertIsNone(coverage.nominal_method_path(invalid))
        first = coverage.nominal_method_path(original)
        self.assertIsNotNone(first)
        other = coverage.nominal_method_path(original[:-3] + 'C5other')
        self.assertIsNotNone(other)
        self.assertNotEqual(first.copy_identity, other.copy_identity)
        self.assertEqual(first.parent_scope, other.parent_scope)

    def test_trait_async_proof_refuses_incomplete_cold_or_foreign_owner_trees(self):
        def mutate(base, head, mode):
            owners = head['data'][0]['functions']
            child = owners[1]
            if mode == 'cold-region':
                child['regions'][1][4] = 0
            elif mode == 'cold-entry':
                child['count'] = 0
            elif mode == 'missing-child':
                owners.pop()
            elif mode == 'duplicate-child':
                owners.append(copy.deepcopy(child))
            elif mode == 'foreign-copy':
                child['name'] = child['name'].replace('sjVdvAHsNP8N_', 's99_')
            elif mode == 'foreign-method':
                child['name'] = child['name'].replace('15assess_packages', '15foreign_methodx')
            elif mode == 'crossing-boundary':
                child['regions'][0][2:4] = [11, 2]
            elif mode == 'unrebased-reference':
                child['name'] = child['name'].replace('B4_', 'B2_')
        for mode in ('cold-region', 'cold-entry', 'missing-child', 'duplicate-child',
                     'foreign-copy', 'foreign-method', 'crossing-boundary', 'unrebased-reference'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.migrated_trait_compare(lambda base, head: mutate(base, head, mode), callback=True)

    def test_migrated_trait_refuses_changed_identity_and_cold_retained_work(self):
        def mutate(base, head, mode):
            owner = head['data'][0]['functions'][0]
            if mode == 'type':
                owner['name'] = owner['name'].replace('13FixtureSource', '13AnotherSource')
            elif mode == 'impl':
                owner['name'] = owner['name'].replace('_RNvX', '_RNvXs_')
            elif mode == 'seed':
                owner['regions'][1][4] = 0
            elif mode == 'header':
                owner['regions'][0][4] = 0
        for mode in ('type', 'impl', 'seed', 'header'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.migrated_trait_compare(lambda base, head: mutate(base, head, mode))

"""Line coverage checks for runtime selection."""

import copy
import unittest

from .support import coverage


class BudgetedReaderCoverageTests(unittest.TestCase):
    def test_new_decoder_copy_preserves_every_existing_read_specialization(self):
        filename = 'src/runtimes/common.rs'
        files = {'/artifact/' + filename: filename}
        file_reader = ('_RNvXs_NtNtCs4HrnUvSITxp_7omg_lib8runtimes6commonINtB4_14BudgetedReader'
                       'NtNtCsjrHSEGnQ3l9_3std2fs4FileENtNtB1a_2io4Read4readB8_')
        bzip_reader = ('_RNvXs_NtNtCs6Qq4ufU3ank_7omg_lib8runtimes6commonINtB4_14BudgetedReader'
                       'INtNtCs9oOJ9EjQ1KU_5bzip24read14MultiBzDecoderNtNtCsjrHSEGnQ3l9_3std2fs4FileEENtNtB1U_2io4Read4readB8_')
        for fault in (None, 'different-body', 'lost-reader', 'cold-new-reader', 'unobserved-new-state', 'missing-line'):
            with self.subTest(fault=fault):
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                sides, indexes, inventories = [], [], []
                for side in range(2):
                    value = 1 if side and fault == 'different-body' else 0
                    source = ['impl<R: Read> Read for BudgetedReader<R> {',
                              '    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {',
                              f'        Ok({value})', '    }', '}']
                    symbols = [] if side and fault == 'lost-reader' else [(file_reader, (1, 1, 1))]
                    if side:
                        rows = (0, 0, 0) if fault == 'cold-new-reader' else (1, 0, 1) if fault == 'unobserved-new-state' else (1, 1, 1)
                        symbols.append((bzip_reader, rows))
                    geometry = [[2, 5, 2, len(source[1]) - 1], [3, 9, 3, 14], [4, 5, 4, 6]]
                    owners = [dict(name=symbol, count=rows[0], filenames=list(files),
                                   regions=[[*slot, hit, 0, 0, 0] for slot, hit in zip(geometry, rows, strict=True)])
                              for symbol, rows in symbols]
                    counts = {line: sum(rows[i] for _, rows in symbols) for i, line in enumerate((2, 3, 4))}
                    if side and fault == 'missing-line':
                        del counts[3]
                    sides.append((source, counts, owners))
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
                    inventories.append(coverage._construct_inventory(source, work))
                proof = coverage.retained_budgeted_reader_copies(filename, sides, indexes, inventories.__getitem__, work)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['pairs'], [[2, 2], [3, 3], [4, 4]])
                else:
                    self.assertIsNone(proof)


class RetainedNodeChecksumWaitTests(unittest.TestCase):
    def test_requires_the_signed_fetch_and_complete_compiled_await_owners(self):
        filename = 'src/runtimes/node.rs'
        files = {'/artifact/' + filename: filename}
        for fault in (None, 'different-url', 'missing-copy', 'cold-await', 'unproved-context', 'wrong-owner'):
            with self.subTest(fault=fault):
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                sides, indexes, waits = [], [], []
                for side in range(2):
                    method = '    async fn fetch_checksum(&self, version: &str, filename: &str) -> Result<String> {'
                    suffix = '.asc' if side and fault != 'different-url' else ''
                    fetch = ('        let signed = crate::core::http::fetch_metadata_text_limited(self.client, &url, 1024 * 1024)'
                             if side else '        let text = crate::core::http::fetch_metadata_text(self.client, &url)')
                    source = ['impl NodeManager {', *(['    #[cfg(feature = "pgp")]'] if side else []),
                              method, *(['        let verifier = node_release_verifier()?;'] if side else []),
                              '        let url = format!("{NODE_DIST_URL}/v{version}/SHASUMS256.txt' + suffix + '");',
                              fetch, '            .await', '            .context("Failed to fetch Node.js checksum manifest")?;',
                              '    }', '}']
                    header = source.index(method) + 1
                    wait = source.index('            .await') + 1
                    waits.append(wait)
                    owners = []
                    for copy in range(2):
                        count = copy + 2
                        path = f'NvMs0_NtNtCs{side + 1}{copy + 1}_7omg_lib8runtimes4nodeNtB7_11NodeManager14fetch_checksum'
                        if side and copy and fault == 'missing-copy':
                            continue
                        if side and copy and fault == 'wrong-owner':
                            path = path.replace('14fetch_checksum', '13fetch_current')
                        decl = [header, 5, header, len(method) - 1, count, 0, 0, 0]
                        entry = [header, len(method), header, len(method) + 1, count, 0, 0, 0]
                        hits = 0 if side and copy and fault == 'cold-await' else count
                        poll = [wait - 1, fetch.index('crate') + 1, wait, 19, hits, 0, 0, 0]
                        context = source[wait]
                        residual = context.index('?') + 1
                        diagnostic = [wait + 1, 14, wait + 1, 21, hits, 0, 0, 0]
                        returned = [wait + 1, residual, wait + 1, residual + 1, count - 1, 0, 0, 0]
                        if side and copy and fault == 'unproved-context':
                            returned[4] = 0
                        for symbol, regions in (('_R' + path.replace('NtB7_', 'NtB5_'), [decl]),
                                                ('_RNC' + path + '0Bb_', [entry, poll, diagnostic, returned])):
                            owners.append(dict(name=symbol, filenames=list(files), count=count, regions=regions))
                    sides.append((source, coverage._construct_inventory(source, work), {wait: 5, wait + 1: 5}))
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
                proof = coverage.retained_node_checksum_wait(filename, sides, indexes, work)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['pairs'], [waits, [line + 1 for line in waits]])
                else:
                    self.assertIsNone(proof)


class NodeChecksumFixtureMigrationTests(unittest.TestCase):
    def test_publication_fixture_keeps_the_failed_stage_before_authorizing_retry(self):
        declaration = 'incomplete_node_install_is_not_published_and_can_be_retried'
        base = ['        let manager = NodeManager {', '            client: download_client(),', '        };',
                '        assert!(manager.publish_install(&staging, "22.0.0").is_err());',
                '        manager.publish_install(&staging, "22.0.0")?;', '        Ok(())']
        head = [base[0], '            security: crate::runtimes::security::RuntimeSecurity::fixture(),',
                *base[1:4], '        crate::runtimes::security::fixture_bind_candidate(', '            "node",',
                '            "22.0.0",', '            staging.path(),', '            &manager.versions_dir.join("22.0.0"),',
                '        )', '        .context("Bind complete Node publication retry fixture")?;', *base[4:]]
        self.assertEqual(coverage.retained_node_retry_sources(declaration, base, head),
                         [(0, 0), (1, 2), (2, 3), (3, 4), (4, 12), (5, 13)])
        switched = [*head[:4], *head[5:12], head[4], *head[12:]]
        self.assertIsNone(coverage.retained_node_retry_sources(declaration, base, switched))

    def test_alias_fixture_requires_the_original_requests_and_exact_new_probes(self):
        declaration = 'https_alias_resolution_requires_the_exact_release_identity'
        base = ['            (0..4)', '        let manager = NodeManager {',
                '        assert_eq!(manager.resolve_alias("v20.10.0").await?, "20.10.0");',
                '        assert_eq!(', '            fixture.finish().await?,',
                '            vec!["GET /dist/index.json HTTP/1.1"; 4]', '        );']
        signed = ['            (0..6)', base[1],
                  '            security: crate::runtimes::security::RuntimeSecurity::fixture()',
                  base[2], '        assert_eq!(manager.resolve_requested_version("20").await?, "20.10.0");',
                  '        assert_eq!(manager.resolve_requested_version("20.10").await?, "20.10.0");',
                  *base[3:5], '            vec!["GET /dist/index.json HTTP/1.1"; 6]', base[6]]
        # The new security field must have the same Rust punctuation as the fixture.
        self.assertIsNone(coverage.retained_node_retry_sources(declaration, base, signed))
        signed[2] += ','
        self.assertEqual(coverage.retained_node_retry_sources(declaration, base, signed),
                         [(1, 1), (2, 3), (3, 6), (4, 7), (6, 9)])
        signed[5] = signed[5].replace('"20.10.0"', '"20.11.0"')
        self.assertIsNone(coverage.retained_node_retry_sources(declaration, base, signed))

    def test_only_unchanged_retry_steps_map_to_the_signed_fixture(self):
        setup = ['        let filename = "node-v24.21.0-linux-x64.tar.xz";',
                 '        let digest = "a".repeat(64);',
                 '        let path = "/dist/v24.21.0/SHASUMS256.txt";']
        fixture = ['        let fixture = super::super::test_https::HttpsFixture::new_with_statuses(',
                   '            "nodejs.org",', '            vec![',
                   '                (path.into(), 503, b"temporarily unavailable".to_vec()),',
                   '                (', '                    path.into(),', '                    200,',
                   '                    format!("{digest}  {filename}\\n").into_bytes(),',
                   '                ),', '            ],', '        )', '        .await?;']
        manager = ['        let directory = tempfile::tempdir()?;', '        let manager = NodeManager {',
                   '            versions_dir: directory.path().to_path_buf(),',
                   '            client: Box::leak(Box::new(fixture.client(true)?)),', '        };']
        end = ['        assert_eq!(manager.fetch_checksum("24.21.0", filename).await?, digest);',
               '        Ok(())']
        base = setup + fixture + manager + end
        signed = ['        let filename = "node-v24.22.3-linux-x64.tar.xz";',
                  '        let digest = SIGNED_NODE_ARCHIVE_SHA256;',
                  '        let path = "/dist/v24.22.3/SHASUMS256.txt.asc";',
                  *fixture[:4], '                (path.into(), 200, SIGNED_NODE_MANIFEST.to_vec()),',
                  *fixture[9:], *manager[:2],
                  '            security: crate::runtimes::security::RuntimeSecurity::fixture(),',
                  *manager[2:], end[0].replace('24.21.0', '24.22.3'), end[1]]
        declaration = 'metadata_retry_recovers_node_checksum_without_skipping_integrity'
        pairs = coverage.retained_node_retry_sources(declaration, base, signed)
        self.assertIsNotNone(pairs)
        self.assertIn((base.index('        .await?;'), signed.index('        .await?;')), pairs)
        self.assertTrue(all(base[old] == signed[new] for old, new in pairs))
        for needle, replacement in (('503', '200'), ('SIGNED_NODE_MANIFEST.to_vec()', 'vec![]'),
                                    ('fixture.client(true)', 'fixture.client(false)')):
            with self.subTest(needle=needle):
                changed = [line.replace(needle, replacement) for line in signed]
                self.assertIsNone(coverage.retained_node_retry_sources(declaration, base, changed))


class RuntimeSelectionCoverageTests(unittest.TestCase):
    def test_serial_test_future_keeps_the_qualified_pi_test_identity(self):
        declaration = 'install_publishes_exact_version_and_activates_it'
        root = (f'_RNvNtNtNtCsA_7omg_lib8runtimes2pi5testss_'
                f'{len(declaration)}{declaration}')
        future = '_RNC' + root[2:] + '0B9_'
        self.assertEqual(coverage.pi_serial_test_root(future, declaration), root)
        self.assertIsNone(coverage.pi_serial_test_root(future.replace('2pi', '2go'), declaration))
        self.assertIsNone(coverage.pi_serial_test_root(future.replace('0B9_', '0Bb_'), declaration))

    def test_pi_selection_requires_same_lease_and_cached_authority_before_activation(self):
        source = ['impl PiManager {', '    pub fn use_version(&self, version: &str) -> Result<()> {',
                  '        crate::core::security::validate_runtime_version(version)?;',
                  '        let lease = common::try_lock_runtime_file(&self.versions_dir, ".mutation.lock")?;',
                  '        self.select_owned(version, &lease)', '    }', '',
                  '    fn select_owned(&self, version: &str, lease: &common::RuntimeLease) -> Result<()> {',
                  '        let prefix = self.versions_dir.join(version);',
                  '        let entrypoint = validate_pi_install(&prefix, version)?;',
                  '        if let Ok((admission, reviewed)) = (|| {',
                  '            let admission = self.security.installed("pi", &prefix, ReviewMode::CachedOnly)?;',
                  '        })() {',
                  '            reviewed.verify(&prefix)?;', '            admission.verify(&prefix)?;',
                  '            common::set_current_version_with_lease(&self.versions_dir, version, lease)?;',
                  '            print_using("Pi", version, &self.versions_dir.join("current/bin"));',
                  '            return Ok(());', '        }', '        wait_for_review(entrypoint)', '    }', '}']
        work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
        proof = coverage.pi_runtime_selection_slots(source, True, work)
        self.assertIsNotNone(proof)
        self.assertEqual([line for line, _ in proof['use_version']], [3, 4, 5])
        self.assertEqual([line for line, _ in proof['select_owned']], [14, 15, 16])
        for old, new in (('".mutation.lock"', '".other.lock"'),
                         ('ReviewMode::CachedOnly', 'ReviewMode::Standard'),
                         ('admission.verify(&prefix)?;', 'admission.verify(&other)?;'),
                         ('version, lease)?;', 'version, &other)?;')):
            with self.subTest(old=old):
                bad = [line.replace(old, new) for line in source]
                self.assertIsNone(coverage.pi_runtime_selection_slots(bad, True, work))


class PythonCatalogCoverageTests(unittest.TestCase):
    def test_each_loopback_response_preserves_the_same_request_bound(self):
        work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
        common = ['let (mut socket, _) = listener.accept().await?;', 'let mut request = Vec::new();',
                  'while !request.ends_with(b"\\r\\n\\r\\n") {',
                  '    ensure!(request.len() < 8192, "oversized fixture request");',
                  '    request.push(socket.read_u8().await?);', '}']
        for modern in (False, True):
            source = ['let server = async {']
            indentation = 8 if modern else 4
            if modern:
                source.append('    for (status, body) in &responses {')
            source.extend(' ' * indentation + line for line in common)
            self.assertEqual(coverage.python_catalog_request_source(source, modern, work),
                             (1, 4 + int(modern), indentation))
            source[-3] = source[-3].replace('8192', '16384')
            self.assertIsNone(coverage.python_catalog_request_source(source, modern, work))

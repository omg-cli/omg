"""Line coverage checks for aur archive."""

import copy
import unittest

from .support import coverage


class MovedAurSrcinfoCoverageTests(unittest.TestCase):
    def test_version_parser_move_preserves_the_whole_body_and_compiled_copies(self):
        names = ('src/package_managers/aur/client.rs', 'src/package_managers/aur/history.rs')
        for fault in (None, 'different-body', 'missing-copy', 'cold-return', 'foreign-region'):
            with self.subTest(fault=fault):
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                sides, indexes = [], []
                for side, filename in enumerate(names):
                    width = 0 if side else 4
                    opening = ('pub(super) ' if side else '    ') + 'fn srcinfo_version(content: &str) -> Option<String> {'
                    body = 'Other' if side and fault == 'different-body' else 'None'
                    source = ([] if side else ['impl AurClient {']) + [opening, ' ' * (width + 4) + body, ' ' * width + '}']
                    if not side:
                        source.append('}')
                    first = 1 if side else 2
                    files = {'/artifact/' + filename: filename}
                    owners = []
                    for copy in range(2):
                        count = 1 if copy else 0
                        crate = f'Cs{side + 1}{copy + 1}_7omg_lib16package_managers3aur'
                        symbol = ('_RNvNtNtNt' + crate + '7history15srcinfo_version' if side
                                  else '_RNvMs2_NtNtNt' + crate + '6clientNtB5_9AurClient15srcinfo_version')
                        if side and copy and fault == 'missing-copy':
                            continue
                        regions = [[first, width + 1, first, len(opening) - 1, count, 0, 0, 0],
                                   [first + 1, width + 5, first + 1, width + 9, count, 0, 0, 0],
                                   [first + 2, width + 1, first + 2, width + 2, count, 0, 0, 0]]
                        if side and copy and fault == 'cold-return':
                            regions[1][4] = 0
                        owners.append(dict(name=symbol, count=count, filenames=list(files), regions=regions))
                    if side and fault == 'foreign-region':
                        owners.append(dict(owners[-1], name='foreign'))
                    sides.append((filename, coverage._construct_inventory(source, work),
                                  {first: 1, first + 1: 1, first + 2: 1}))
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
                proof = coverage.retained_aur_srcinfo_version(sides, indexes, work)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual((proof['base_lines'], proof['head_lines']), ([2, 3, 4], [1, 2, 3]))
                else:
                    self.assertIsNone(proof)


class MetadataPublicationCoverageTests(unittest.TestCase):
    def test_success_requires_the_durable_publication_step_and_all_compiled_copies(self):
        filename = 'src/package_managers/aur_metadata.rs'
        files = {'/artifact/' + filename: filename}
        for fault in (None, 'wrong-manifest', 'skipped-publication', 'missing-copy'):
            with self.subTest(fault=fault):
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                sides, indexes, done = [], [], []
                for side in range(2):
                    declaration = 'publish_generation' if side else 'validate_and_publish_metadata'
                    header = f'fn {declaration}() -> Result<()> {{'
                    source = [header]
                    if side:
                        source.extend(['    let _persisted = generation.keep();', '    File::open(root)?.sync_all()?;',
                                       '    let manifest = Manifest {', '        generation: name,', '        validators,', '    };'])
                        if fault != 'skipped-publication':
                            source.append('    commit_manifest(root, &manifest).context("Failed to publish AUR metadata generation")?;')
                    else:
                        source.extend(['    std::fs::rename(&staged_index, index_path)',
                                       '        .with_context(|| format!("Failed to publish AUR index at {}", index_path.display()))?;',
                                       '    crate::core::safe_ops::sync_parent_directory_sync(index_path)?;'])
                    source.extend(['    Ok(())', '}'])
                    end = len(source)
                    done.append(end - 1)
                    if side:
                        target = 'other.json' if fault == 'wrong-manifest' else 'manifest.json'
                        source.extend(['fn commit_manifest(root: &Path, manifest: &Manifest) -> Result<()> {',
                                       f'    persist_file_atomically(&root.join("{target}"), &serde_json::to_vec(manifest)?)', '}'])
                    owners = []
                    for copy in range(2):
                        if side and copy and fault == 'missing-copy':
                            continue
                        hits = int(copy != 0)
                        symbol = f'_RNvNtNtCs{side + 1}{copy + 1}_7omg_lib16package_managers12aur_metadata{len(declaration)}{declaration}'
                        owners.append(dict(name=symbol, count=hits, filenames=list(files),
                                           regions=[[1, 1, 1, len(header) - 1, hits, 0, 0, 0],
                                                    [end - 1, 5, end - 1, 11, hits, 0, 0, 0],
                                                    [end, 1, end, 2, hits, 0, 0, 0]]))
                    sides.append((source, coverage._construct_inventory(source, work), {end - 1: 1}))
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
                proof = coverage.retained_metadata_publication_success(filename, sides, indexes, work)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['pairs'], [done])
                else:
                    self.assertIsNone(proof)


class AurArchiveCaptureCoverageTests(unittest.TestCase):
    def test_direct_execution_context_distinguishes_blocks_and_callbacks(self):
        ordinary = ['fn process() {', '    if ready {', '        check();', '    }', '}']
        changed = [ordinary[0], '    if !ready {', *ordinary[2:]]
        callback = [ordinary[0], '    visit(|| {', ordinary[2], '    });', '}']
        contexts = []
        for source in (ordinary, changed, callback):
            work = [10000]
            inventory = coverage._construct_inventory(source, work)
            contexts.append(coverage.direct_source_context(inventory, (1, 5), (3,), work, {}))
        self.assertIsNotNone(contexts[0])
        self.assertIsNotNone(contexts[1])
        self.assertNotEqual(contexts[0], contexts[1])
        self.assertIsNone(contexts[2])

    def test_retained_region_geometry_indexes_braces_once_for_the_same_source(self):
        source = ['fn first() {', '    emit();', '}', '',
                  'fn second() {', '    emit();', '}']
        work = [1000]
        structure = coverage._source_structural_map(source)
        self.assertEqual(coverage.source_function_prefixes(source, [(1, 3)], work, structure),
                         {(1, 3): 'fn first()'})
        initial_cost = 1000 - work[0]
        work = [1000]
        self.assertEqual(coverage.source_function_prefixes(source, [(5, 7)], work, structure),
                         {(5, 7): 'fn second()'})
        self.assertLess(1000 - work[0], initial_cost)

    def test_compiler_scope_index_reuses_the_source_token_positions(self):
        source = ['#[cfg(test)] mod tests {', '    // fn fake() {}',
                  '    fn sample() { print!(r#"{fn hidden()}"#); }', '}']
        full = coverage._source_structural_map(source)
        parsed = coverage.source_structure_from_tokens(coverage._boolean_source(source), [1000])
        self.assertEqual((parsed.braces, parsed.names, parsed.modules, parsed.offsets, parsed.function_positions),
                         (full.braces, full.names, full.modules, full.offsets, full.function_positions))

    def test_compiler_scope_index_does_not_rescan_unrelated_tokens(self):
        source = ['fn sample() {', '    let value = (' + '1, ' * 3000 + ');', '}']
        baseline = coverage._source_structural_map(source)
        work = [4000]
        parsed = coverage.source_structure_from_tokens(coverage._boolean_source(source), work)
        self.assertEqual(parsed.braces, baseline.braces)
        self.assertEqual(parsed.function_positions, baseline.function_positions)

    def test_compiler_scope_index_preserves_ambiguous_token_fallback(self):
        for source in (['fn fixture() { let _ = 1fn; }'], ['fn b"fixture";']):
            with self.subTest(source=source):
                self.assertIsNone(coverage.source_structure_from_tokens(coverage._boolean_source(source), [1000]))

    def test_pi_validation_retains_successful_executable_resolution(self):
        name = 'src/runtimes/pi.rs'
        files = {'/coverage/' + name: name}
        old = ['fn validate_pi_install(prefix: &Path, expected_version: &str) -> Result<()> {',
               '    if !launcher_target.starts_with(&canonical_prefix) || !launcher_target.is_file() {',
               '        anyhow::bail!(', '            "Pi launcher escapes its installation prefix: {}",',
               '            launcher.display()', '        );', '    }', '    Ok(())', '}']
        new = ['fn validate_pi_install(prefix: &Path, version: &str) -> Result<PathBuf> {',
               '    ensure!(', '        entrypoint.starts_with(package.canonicalize()?),',
               '        "Pi executable escapes the selected package"', '    );', '    ensure!(',
               '        fs::metadata(&entrypoint)?.is_file(),',
               '        "Pi executable is not a regular file"', '    );', '    Ok(entrypoint',
               '        .strip_prefix(prefix.canonicalize()?)?', '        .to_path_buf())', '}']

        def observe(fault=None):
            work = [100_000]
            sides, indexes = [], []
            for side, source in enumerate((old, new)):
                if side and fault == 'changed-condition':
                    source = [line.replace('.is_file()', '.is_dir()') for line in source]
                owners = []
                for copy in (1, 2):
                    value = 0 if side and copy == 2 and fault == 'cold-copy' else 3
                    regions = ([[12, 10, 12, 21, value, 0, 0, 0]] if side else
                               [[7, 5, 7, 6, value, 0, 0, 0], [8, 5, 8, 11, value, 0, 0, 0]])
                    owners.append(dict(name=f'_RNvNtNtCs{side + 1}{copy}_7omg_lib8runtimes2pi19validate_pi_install',
                                       count=8, filenames=list(files), regions=regions))
                if side and fault == 'foreign-owner':
                    owners.append(dict(owners[0], name='foreign'))
                counts = coverage.Counter()
                for owner in owners:
                    counts.update(coverage._owner_line_counts(owner, coverage._ObserverWork(work)))
                sides.append((source, coverage._construct_inventory(source, work), counts))
                indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {name}))
            return coverage.retained_pi_validation(name, sides, indexes, work)

        self.assertEqual(observe()['pairs'], [[7, 12]])
        for fault in ('changed-condition', 'cold-copy', 'foreign-owner'):
            with self.subTest(fault=fault):
                self.assertIsNone(observe(fault))

    def test_split_archive_fixture_retains_its_writer_and_package_assertions(self):
        begin = '        let write_split_archive = |path: &Path, pkginfo: &str| {'
        old = [begin, '            let pkginfo = format!("arch = any\\n{pkginfo}");',
               '            archive.into_inner().unwrap().finish().unwrap();', '        };',
               '        write_split_archive(&app, meta);']
        new = [begin, '            let pkginfo = format!(',
               '                "arch = any\\npackager = Fixture Maintainer <fixture@example.invalid>\\n{pkginfo}"',
               '            );', *old[2:]]
        declaration = 'cached_artifacts_requires_all_split_outputs_to_match_the_checkout'
        self.assertEqual(coverage.aur_management_test_source(declaration, old, new),
                         [(0, 0), (1, 1), (2, 4), (3, 5), (4, 6)])
        changed = [*new[:-1], '        write_split_archive(&libs, meta);']
        self.assertIsNone(coverage.aur_management_test_source(declaration, old, changed))

    def test_reviewed_source_completion_keeps_digest_inputs_when_adding_cache(self):
        before = ['    fn capture(directory: &Path) -> Result<Self> {', '        Ok(Self {',
                  '            files,', '            digest: hex::encode(hash.finalize()),',
                  '        })', '    }']
        after = [*before[:4], '            parsed_srcinfo: OnceLock::new(),', *before[4:]]
        self.assertEqual(coverage.reviewed_source_completion_window(before, False)[1], [2, 3, 4])
        self.assertEqual(coverage.reviewed_source_completion_window(after, True)[1], [2, 3, 4])
        changed = [*after[:3], '            digest: remembered_digest,', *after[4:]]
        self.assertIsNone(coverage.reviewed_source_completion_window(changed, True))

    def test_local_descriptor_fields_keep_the_required_version_after_catalog_expansion(self):
        core = ['        name,', '        version: require_package_version(&version)?,',
                '        desc,', '        install_date,']
        stored = ['        licenses,', '        explicit,', '        depends,',
                  '        optdepends,', '        provides,']
        old = ['    Ok(LocalDbPackage {', *core, *stored, '    })', '}']
        new = ['    Ok(LocalDbPackage {', *core, '        url,', '        size,', stored[0],
               '        groups,', *stored[1:], '    })', '}']
        self.assertEqual(coverage.pacman_local_descriptor_window(old, False)[1], list(range(2, 11)))
        self.assertEqual(coverage.pacman_local_descriptor_window(new, True)[1], [2, 3, 4, 5, 8, 10, 11, 12, 13])
        new[2] = '        version: Version::default(),'
        self.assertIsNone(coverage.pacman_local_descriptor_window(new, True))

    def test_cache_limit_matches_guard_expressions_with_the_same_cap(self):
        cap = 'MAX_DERIVED_CACHE_BYTES'
        source = [f'const {cap}: u64 = 512 * 1024 * 1024;', 'fn read() {',
                  '    anyhow::ensure!(', f'        before.len() <= {cap},',
                  '        "Package cache exceeds size limit"', '    );',
                  '    anyhow::ensure!(', f'        data.len() as u64 <= {cap},',
                  '        "Package cache exceeds size limit"', '    );', '}']
        self.assertEqual(coverage.pacman_cache_guard_lines(source, 2, 11, modern=True), (3, 7))
        bad_operator = [*source[:3], source[3].replace('<=', '<'), *source[4:]]
        self.assertIsNone(coverage.pacman_cache_guard_lines(bad_operator, 2, 11, modern=True))
        bad_cap = [source[0].replace('512', '1024'), *source[1:]]
        self.assertIsNone(coverage.pacman_cache_guard_lines(bad_cap, 2, 11, modern=True))

    def test_cache_epoch_check_preserves_both_guard_components(self):
        source = ['    ensure_cache_loaded(&LOCAL_DB_CACHE, LOCAL_CACHE_NAME, current_epoch, || {',
                  '        let packages = parse_local_db(local_dir)?;',
                  '        #[cfg(test)]',
                  '        AFTER_LOCAL_PARSE.with(|hook| {',
                  '            if let Some(hook) = hook.borrow_mut().take() {',
                  '                hook();',
                  '            }',
                  '        });',
                  '        anyhow::ensure!(',
                  '            current_epoch == LocalDbEpoch::from_local_dir(local_dir)?,',
                  '            "Local package database changed while loading; retry the operation"',
                  '        );',
                  '        Ok(packages)',
                  '    })?;']
        self.assertEqual(coverage.cache_epoch_guard_window(source, True)[1], [2, 9, 10, 13, 14])
        changed = source.copy()
        changed[9] = changed[9].replace('==', '!=')
        self.assertIsNone(coverage.cache_epoch_guard_window(changed, True))

    def test_missing_srcinfo_fixture_keeps_the_same_refusal_after_source_capture(self):
        before = ['        };', '        let error = client',
                  '            .aur_dependency_plan(directory.path(), "example", &["example".to_string()])',
                  '            .await', '            .expect_err("missing .SRCINFO must fail before PKGBUILD execution");']
        after = [before[0], '        let source = ReviewedSource {',
                 '            files: std::collections::BTreeMap::new(),',
                 '            digest: String::new(),', '            parsed_srcinfo: OnceLock::new(),',
                 '        };', before[1],
                 '            .aur_dependency_plan(&source, "example", &["example".to_string()])', *before[3:]]
        proof = coverage.aur_management_test_source('dependency_plan_refuses_missing_srcinfo', before, after)
        self.assertEqual(proof, [(0, 0), (1, 6), (3, 8), (4, 9)])
        after[7] = after[7].replace('"example"', '"different"', 1)
        self.assertIsNone(coverage.aur_management_test_source('dependency_plan_refuses_missing_srcinfo', before, after))

    def test_environment_fixture_launch_keeps_root_dispatch_and_async_entry(self):
        filename = 'src/package_managers/aur/client.rs'
        files = {'/coverage/' + filename: filename}
        declaration = 'sample_update_policy'
        work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
        sides, indexes, starts = [], [], []
        for side in range(2):
            source = ['#[cfg(test)]', 'mod tests {', '    #[test]',
                      f'    fn {declaration}() -> Result<()> {{',
                      '        let fixture = S72Fixture::new(&["example"])?;',
                      '        fixture.with_environment(async {',
                      *(['            let another_assertion = true;'] if side else []),
                      '            Ok(())', '        })', '    }', '}']
            root = f'NvNtNtNtNtCs{side + 1}_7omg_lib16package_managers3aur6client5tests{len(declaration)}{declaration}'
            owners = [dict(name='_R' + root, count=1, filenames=list(files),
                           regions=[[6, 9, 6, 16, 1, 0, 0, 0], [6, 17, 6, 33, 1, 0, 0, 0]]),
                      dict(name='_RNC' + root + '0Bb_', count=1, filenames=list(files),
                           regions=[[6, 40, 6, 41, 1, 0, 0, 0]])]
            starts.append(6)
            sides.append((source, coverage._construct_inventory(source, work), {6: 1}))
            indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
        proof = coverage.retained_aur_environment_entries(filename, sides, indexes, work)
        self.assertIsNotNone(proof)
        self.assertEqual(proof['pairs'], [starts])
        missing = coverage.index_compiled_owner_sources([owners[0]], files, work, {filename})
        self.assertIsNone(coverage.retained_aur_environment_entries(filename, sides, (indexes[0], missing), work))

    def test_rollback_stages_bind_the_reviewed_digest_and_requested_output(self):
        header = '    pub async fn downgrade_from_history(&self, package: &str, version: &str) -> Result<()> {'
        build = ['        reviewed_digest.verify(&pkg_dir)?;', '        let status = self',
                 '            .run_build(&pkg_dir, &env, package)', '            .await',
                 '            .with_context(|| format!("Failed to run makepkg for \'{package}\'"))?;']
        authorize = ['        let archives = self', '            .authorize_with_paired_build(',
                     '                &[archive],', '                &reviewed_digest,', '                &base,',
                     '                &[package.to_owned()],', '                false,', '                &pkg_dir,',
                     '                &env,', '            )', '            .await?;']
        source = ['impl AurClient {', header, *build, *authorize, '    }', '}']
        modern = list(source)
        modern[4] = modern[4].replace('package)', 'package, &reviewed_digest)')
        modern.insert(13, '                &[package.to_owned()],')
        work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
        proofs = []
        for side, current in enumerate((source, modern)):
            proof = coverage.rollback_stage_source(current, coverage._construct_inventory(current, work), side, work)
            self.assertIsNotNone(proof)
            proofs.append(proof)
        self.assertIsNone(proofs[0][1])
        self.assertEqual(modern[proofs[1][1] - 1], '                &[package.to_owned()],')
        for old, new in (('&reviewed_digest)', '&different_digest)'), ('&[package.to_owned()],', '&[base.to_owned()],')):
            changed = [line.replace(old, new) for line in modern]
            self.assertIsNone(coverage.rollback_stage_source(changed, coverage._construct_inventory(changed, work), True, work))

    def test_foreign_update_workers_keep_empty_guard_and_index_filter(self):
        filename = 'src/package_managers/aur/client.rs'
        files = {'/artifact/' + filename: filename}
        for fault in (None, 'empty-guard', 'foreign-callback', 'cold-lookup'):
            with self.subTest(fault=fault):
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                sides, indexes, probes = [], [], []
                for side in range(2):
                    discovered = ('let packages = pacman_db::get_potential_aur_package_records()?;' if side else
                                  'let mut packages = get_potential_aur_packages()?;')
                    empty = 'Vec::new()' if side else 'packages'
                    guard = 'if !packages.is_empty() {' if side and fault == 'empty-guard' else 'if packages.is_empty() {'
                    snapshot = ('let Some(index) = self.fresh_metadata_index().await' if side else
                                'let Some(index_path) = self.fresh_metadata_index_path().await')
                    result = '(Vec<(String, Version, Version)>, Vec<String>)'
                    if not side:
                        result = f'Option<{result}>'
                    source = ['impl AurClient {', '    #[instrument(skip(self))]',
                              '    pub async fn get_update_list(&self) -> Result<Vec<(String, Version, Version)>> {',
                              '        let (foreign_packages, installed) = tokio::task::spawn_blocking(|| -> Result<_> {',
                              f'            {discovered}', f'            {guard}',
                              f'                return Ok(({empty}, Arc::new(HashMap::new())));',
                              '            }', '            Ok((packages, Arc::new(HashMap::new())))',
                              '        })', '        .await', '        .context("AUR foreign-package scan task failed")??;', '',
                              '        if foreign_packages.is_empty() {', '            return Ok(Vec::new());', '        }', '',
                              f'        if {snapshot} {{', '            let local_names = foreign_packages.clone();',
                              '            let local_installed = Arc::clone(&installed);',
                              '            let result = tokio::task::spawn_blocking(',
                              f'                move || -> Result<{result}> {{',
                              '                    let mut local_pkgs = Vec::with_capacity(local_names.len());',
                              '                    for name in local_names {',
                              '                        if let Some(version) = local_installed.get(&name) {',
                              '                            local_pkgs.push((name, version.clone()));',
                              '                        }', '                    }',
                              '                    Ok(result)', '                },', '            )', '            .await?;',
                              '        }', '        Ok(Vec::new())', '    }', '}']
                    probes.append(25)
                    root = f'NvMs2_NtNtNtCs{side + 1}_7omg_lib16package_managers3aur6clientNtB5_9AurClient15get_update_list'
                    worker = root.replace('NtB5_', 'NtBb_')
                    lookup = worker.replace('15get_update_list', '15unrelated_fetch') if (
                        side and fault == 'foreign-callback') else worker
                    hits = int(not (side and fault == 'cold-lookup'))
                    owners = [dict(name='_R' + root, count=1, filenames=list(files),
                                   regions=[[3, 5, 3, 79, 1, 0, 0, 0]]),
                              dict(name='_RNCNCNC' + worker + '000Bh_', count=1, filenames=list(files),
                                   regions=[[4, 89, 4, 90, 1, 0, 0, 0], [6, 16, 6, 24, 1, 0, 0, 0]]),
                              dict(name='_RNCNCNC' + lookup + '00s_0Bh_', count=hits, filenames=list(files),
                                   regions=[[24, 25, 24, 29, hits, 0, 0, 0], [25, 37, 25, 44, hits, 0, 0, 0],
                                            [25, 75, 27, 26, hits, 0, 0, 0]])]
                    counts = dict.fromkeys((4, 6, 24, 25, 26, 27), 1)
                    sides.append((source, coverage._construct_inventory(source, work), counts))
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
                proof = coverage.retained_aur_update_workers(filename, sides, indexes, work)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertIn(probes, proof['pairs'])
                else:
                    self.assertIsNone(proof)

    def test_index_info_preserves_worker_and_await_when_previously_cold(self):
        filename = 'src/package_managers/aur/client.rs'
        files = {'/artifact/' + filename: filename}
        work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
        sides, indexes, lookups = [], [], []
        for side in range(2):
            header = '    pub async fn info(&self, package: &str) -> Result<Option<Package>> {'
            snapshot = ('let Some(index) = self.fresh_metadata_index().await' if side else
                        'let Some(index_path) = self.fresh_metadata_index_path().await')
            source = ['impl AurClient {', header, '        crate::core::security::validate_package_name(package)?;',
                      f'        if {snapshot} {{', '            let package_owned = package.to_string();',
                      '            let result = tokio::task::spawn_blocking(move || -> Result<Option<Package>> {']
            if not side:
                source.append('                let index = AurIndex::open(&index_path)?;')
            lookup = len(source) + 1
            lookups.append(lookup)
            source.extend(['                if let Some(entry) = index.get(&package_owned)? {',
                           '                    return Ok(Some(entry));', '                }',
                           '                Ok(None)', '            })', '            .await?;',
                           '            return result;', '        }', '        Ok(None)', '    }', '}'])
            root = f'NvMs2_NtNtNtCs{side + 1}_7omg_lib16package_managers3aur6clientNtB5_9AurClient4info'
            future = root.replace('NtB5_', 'NtB7_')
            worker = root.replace('NtB5_', 'NtB9_')
            owners = [dict(name='_R' + root, count=side, filenames=list(files),
                           regions=[[2, 5, 2, len(header) - 1, side, 0, 0, 0]]),
                      dict(name='_RNC' + future + '0Bd_', count=side, filenames=list(files),
                           regions=[[6, 17, 6, 23, side, 0, 0, 0], [lookup + 5, 14, lookup + 5, 19, side, 0, 0, 0]]),
                      dict(name='_RNCNC' + worker + '00Bf_', count=side, filenames=list(files),
                           regions=[[6, 89, 6, 90, side, 0, 0, 0], [lookup, 29, lookup, 34, side, 0, 0, 0]])]
            counts = dict.fromkeys((6, lookup, lookup + 5), side)
            sides.append((source, coverage._construct_inventory(source, work), counts))
            indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
        proof = coverage.retained_aur_index_info(filename, sides, indexes, work)
        self.assertIsNotNone(proof)
        self.assertIn(lookups, proof['pairs'])
        self.assertIsNone(coverage.retained_aur_index_info(filename, sides[::-1], indexes[::-1], work))

    def test_index_search_preserves_worker_loop_after_snapshot_moves_outside_worker(self):
        filename = 'src/package_managers/aur/client.rs'
        files = {'/artifact/' + filename: filename}
        for fault in (None, 'lost-deduplication', 'wrong-snapshot', 'cold-loop'):
            with self.subTest(fault=fault):
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                sides, indexes, loops = [], [], []
                for side in range(2):
                    header = '    pub async fn search(&self, query: &str) -> Result<Vec<Package>> {'
                    validate = 'validate_aur_search_query' if side else 'validate_search_query'
                    snapshot = ('let Some(index) = self.fresh_metadata_index().await' if side else
                                'let Some(index_path) = self.fresh_metadata_index_path().await')
                    if side and fault == 'wrong-snapshot':
                        snapshot = snapshot.replace('fresh_metadata_index', 'stale_metadata_index')
                    source = ['impl AurClient {', header, f'        {validate}(query)?;',
                              f'        if {snapshot} {{', '            let query_owned = query.to_string();',
                              '            let result = tokio::task::spawn_blocking(move || -> Result<Vec<Package>> {']
                    if not side:
                        source.append('                let index = AurIndex::open(&index_path)?;')
                    begin = len(source) + 1
                    loops.append(begin)
                    comparison = '!=' if side and fault == 'lost-deduplication' else '=='
                    source.extend(['                let mut entries = Vec::with_capacity(50);',
                                   '                for entry in index.search(&query_owned, 50)? {',
                                   '                    if !entries.iter().any(|selected| {',
                                   f'                        selected.name.as_str() {comparison} entry.name.as_str()',
                                   '                    }) {', '                        entries.push(entry);',
                                   '                    }', '                }', '                Ok(entries)',
                                   '            })', '            .await?;', '            return result;', '        }',
                                   '        Ok(Vec::new())', '    }', '}'])
                    waited = begin + 10
                    root = f'NvMs2_NtNtNtCs{side + 1}_7omg_lib16package_managers3aur6clientNtB5_9AurClient6search'
                    future = root.replace('NtB5_', 'NtB7_')
                    worker = root.replace('NtB5_', 'NtB9_')
                    predicate = root.replace('NtB5_', 'NtBb_')
                    raw = [[begin, 21, begin, 32, 1, 0, 0, 0],
                           [begin + 1, 21, begin + 1, 26, 4, 0, 0, 0],
                           [begin + 5, 25, begin + 5, 38, int(not (side and fault == 'cold-loop')), 0, 0, 0]]
                    owners = [dict(name='_R' + root, count=1, filenames=list(files),
                                   regions=[[2, 5, 2, len(header) - 1, 1, 0, 0, 0]]),
                              dict(name='_RNC' + future + '0Bd_', count=1, filenames=list(files),
                                   regions=[[6, 17, 6, 23, 1, 0, 0, 0], [waited, 14, waited, 19, 1, 0, 0, 0]]),
                              dict(name='_RNCNC' + worker + '00Bf_', count=1, filenames=list(files),
                                   regions=[[6, 86, 6, 87, 1, 0, 0, 0], *raw]),
                              dict(name='_RNCNCNC' + predicate + '000Bh_', count=4, filenames=list(files),
                                   regions=[[begin + 3, 25, begin + 3, 39, 4, 0, 0, 0]])]
                    counts = {6: 1, waited: 1, begin: 1, begin + 1: 4, begin + 3: 4, begin + 5: 1}
                    sides.append((source, coverage._construct_inventory(source, work), counts))
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
                proof = coverage.retained_aur_index_search(filename, sides, indexes, work)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertIn(loops, proof['pairs'])
                else:
                    self.assertIsNone(proof)

    def test_package_base_lock_keeps_the_worker_and_blocking_lock(self):
        filename = 'src/package_managers/aur/client.rs'
        files = {'/artifact/' + filename: filename}
        for fault in (None, 'unowned-path', 'nonblocking-lock', 'cold-lock'):
            with self.subTest(fault=fault):
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                sides, indexes, locks = [], [], []
                for side in range(2):
                    header = '    async fn acquire_package_base_file_lock(&self, package_base: &str) -> Result<File> {'
                    source = ['impl AurClient {', header, '        let lock_dir = self.build_dir.join("_locks");',
                              '        create_dir_as_user(&lock_dir).await?;',
                              '        let lock_path = lock_dir.join(format!("{package_base}.lock"));',
                              '        self.blocking_build_work(move || -> Result<File> {']
                    if side:
                        source.append('            let file = super::utils::open_effective_user_lock(&lock_path)?;'
                                      if fault != 'unowned-path' else '            let file = File::open(&lock_path)?;')
                    else:
                        source.extend(['            let file = std::fs::OpenOptions::new()', '                .create(true)',
                                       '                .read(true)', '                .write(true)', '                .truncate(false)',
                                       '                .open(&lock_path)', '                .with_context(|| {',
                                       '                    format!("Failed to open AUR build lock {}", lock_path.display())',
                                       '                })?;'])
                    lock = len(source) + 1
                    locks.append(lock)
                    trigger = 'try_lock' if side and fault == 'nonblocking-lock' else 'lock'
                    source.extend([f'            file.{trigger}().with_context(|| {{',
                                   '                format!("Failed to acquire AUR build lock {}", lock_path.display())',
                                   '            })?;', '            Ok(file)', '        })',
                                   '        .await', '        .context("AUR build lock worker failed")', '    }', '}'])
                    root = (f'NvMs2_NtNtNtCs{side + 1}_7omg_lib16package_managers3aur6clientNtB5_'
                            '9AurClient30acquire_package_base_file_lock')
                    future = root.replace('NtB5_', 'NtB7_')
                    worker = root.replace('NtB5_', 'NtB9_')
                    diagnostic = root.replace('NtB5_', 'NtBb_')
                    future_lines = (3, 4, 5, 6, lock + 5, lock + 6)
                    worker_lines = (6, lock, lock + 2, lock + 3, lock + 4)
                    owners = [dict(name='_R' + root, count=1, filenames=list(files),
                                   regions=[[2, 5, 2, len(header) - 1, 1, 0, 0, 0]]),
                              dict(name='_RNC' + future + '0Bd_', count=1, filenames=list(files),
                                   regions=[[line, 10, line, 15, 1, 0, 0, 0] for line in future_lines]),
                              dict(name='_RNCNC' + worker + '00Bf_', count=1, filenames=list(files),
                                   regions=[[line, 14, line, 15, int(not (side and line == lock and fault == 'cold-lock')),
                                             0, 0, 0] for line in worker_lines]),
                              dict(name='_RNCNCNC' + diagnostic + ('000Bh_' if side else '00s_0Bh_'),
                                   count=0, filenames=list(files), regions=[
                                       [lock, 41, lock, 42, 0, 0, 0, 0],
                                       [lock + 1, 17, lock + 1, 24, 0, 0, 0, 0],
                                       [lock + 2, 13, lock + 2, 14, 0, 0, 0, 0]])]
                    counts = dict.fromkeys(future_lines + worker_lines, 1)
                    sides.append((source, coverage._construct_inventory(source, work), counts))
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
                proof = coverage.retained_aur_package_lock_worker(filename, sides, indexes, work)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertIn(locks, proof['pairs'])
                else:
                    self.assertIsNone(proof)

    def test_lifecycle_lease_preserves_the_blocking_worker_and_wait(self):
        filename = 'src/package_managers/aur/client.rs'
        files = {'/artifact/' + filename: filename}
        for fault in (None, 'moved-to-async-worker', 'dropped-await', 'foreign-worker', 'cold-worker'):
            with self.subTest(fault=fault):
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                sides, indexes, awaits = [], [], []
                for side in range(2):
                    output = 'BuildLifecycleLease' if side else 'File'
                    worker = 'spawn' if side and fault == 'moved-to-async-worker' else 'spawn_blocking'
                    source = ['impl AurClient {', f'    async fn acquire_build_lifecycle(&self) -> Result<{output}> {{',
                              '        let client = self.clone();', f'        tokio::task::{worker}(move || {{',
                              '            let file = client.open_lifecycle_lock()?;']
                    if side:
                        source.append('            BuildLifecycleLease::try_shared(file)')
                    else:
                        source.append('            file.try_lock_shared()')
                    source.append('                .context("Failed to acquire AUR build ownership; cleanup may be active")' + ('' if side else '?;'))
                    if not side:
                        source.append('            Ok(file)')
                    source.append('        })')
                    closed = len(source)
                    source.extend(['        .wait' if side and fault == 'dropped-await' else '        .await',
                                   '        .context("AUR lifecycle lock worker failed")?', '    }', '}'])
                    awaits.append(closed + 1)
                    root = f'NvMs2_NtNtNtCs{side + 1}_7omg_lib16package_managers3aur6clientNtB5_9AurClient23acquire_build_lifecycle'
                    future = root.replace('NtB5_', 'NtB7_')
                    bounded = root.replace('NtB5_', 'NtB9_')
                    if side and fault == 'foreign-worker':
                        bounded = bounded.replace('23acquire_build_lifecycle', '15inspect_fixture')
                    start = source[3].index('{') + 1
                    hits = 0 if side and fault == 'cold-worker' else 1
                    owners = [dict(name='_R' + root, count=1, filenames=list(files),
                                   regions=[[2, 5, 2, len(source[1]) - 1, 1, 0, 0, 0]]),
                              dict(name='_RNC' + future + '0Bd_', count=1, filenames=list(files),
                                   regions=[[3, 13, 3, 19, 1, 0, 0, 0], [4, 9, 4, 36, 1, 0, 0, 0],
                                            [closed + 1, 10, closed + 1, 15, 1, 0, 0, 0],
                                            [closed + 2, 10, closed + 2, 17, 1, 0, 0, 0]]),
                              dict(name='_RNCNC' + bounded + '00Bf_', count=hits, filenames=list(files),
                                   regions=[[4, start, 4, start + 1, hits, 0, 0, 0], [5, 17, 5, 21, hits, 0, 0, 0],
                                            [closed, 9, closed, 10, hits, 0, 0, 0]])]
                    counts = dict.fromkeys((3, 4, 5, closed, closed + 1, closed + 2), 1)
                    sides.append((source, coverage._construct_inventory(source, work), counts))
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
                proof = coverage.retained_aur_lifecycle_worker(filename, sides, indexes, work)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertIn(awaits, proof['pairs'])
                else:
                    self.assertIsNone(proof)

    def test_private_fixture_encoder_preserves_the_covered_archive_construction(self):
        filename = 'src/package_managers/aur/client.rs'
        files = {'/artifact/' + filename: filename}
        for fault in (None, 'public-file', 'different-compression', 'unproved-encoder', 'foreign-placement'):
            with self.subTest(fault=fault):
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                sides, indexes, encoder_lines, compression_lines = [], [], [], []
                for side in range(2):
                    mode = '0o644' if side and fault == 'public-file' else '0o600'
                    options = ['std::fs::OpenOptions::new()', '.write(true)', '.create(true)',
                               '.truncate(true)', f'.mode({mode})', '.open(path)']
                    encoder = 'let encoder = flate2::write::GzEncoder::new('
                    opener = [*options, '.unwrap(),'] if side else ['std::fs::File::create(path).unwrap(),']
                    level = 'best' if side and fault == 'different-compression' else 'fast'
                    body = [encoder, *opener, f'flate2::Compression::{level}(),', ');']
                    module = 'foreign' if side and fault == 'foreign-placement' else 'tests'
                    source = ['#[cfg(test)]', f'mod {module} {{',
                              '    fn write_tar_gz(path: &std::path::Path, entries: &[(&str, &[u8])]) {',
                              *['        ' + line for line in body], '    }', '}']
                    line = 4
                    compression = line + len(opener) + 1
                    encoder_lines.append(line)
                    compression_lines.append(compression)
                    last = len(source) - 1
                    symbol = f'_RNvNtNtNtNtCs{side + 1}_7omg_lib16package_managers3aur6client5tests12write_tar_gz'
                    count = 0 if side and fault == 'unproved-encoder' else 1
                    regions = [[3, 5, 3, len(source[2]) - 1, 1, 0, 0, 0],
                               [line, 13, line, 20, count, 0, 0, 0],
                               [line, 23, line, 52, count, 0, 0, 0],
                               [compression, 9, compression, 34, 1, 0, 0, 0],
                               [last, 5, last, 6, 1, 0, 0, 0]]
                    owners = [dict(name=symbol, filenames=list(files), count=1, regions=regions)]
                    sides.append((source, coverage._construct_inventory(source, work), {line: count, compression: 1}))
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
                proof = coverage.retained_private_aur_fixture_encoder(filename, sides, indexes, work)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['pairs'], [encoder_lines, compression_lines])
                else:
                    self.assertIsNone(proof)

    def test_archive_capture_keeps_the_same_zipped_path_and_digest_verification(self):
        filename = 'src/package_managers/aur/client.rs'
        files = {'/artifact/' + filename: filename}
        for fault in (None, 'changed-path', 'changed-hash', 'changed-output', 'foreign-callback', 'lost-callback',
                      'lost-dispatch'):
            with self.subTest(fault=fault):
                sides, indexes = [], []
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                for side in range(2):
                    path = 'other' if side and fault == 'changed-path' else 'path'
                    digest = 'different' if side and fault == 'changed-hash' else 'archive_sha256'
                    output = 'different' if side and fault == 'changed-output' else 'snapshot'
                    source = [
                        'impl AurClient {', '    fn authorize_archives() -> Result<()> {',
                        '        paths', '            .iter()', '            .zip(outputs)',
                        '            .map(|(path, output)| {',
                        f'                let snapshot = ArchiveSnapshot::capture({path})?;',
                        *(['                let admission = artifact_inspector::inspect_archive(&snapshot.path())?;',
                           '                let inspection = admission.inspection();'] if side else [
                           '                let inspection = artifact_inspector::inspect_archive(&snapshot.path())?;']),
                        f'                snapshot.verify_sha256(&inspection.{digest})?;',
                        '                let identity = Self::cached_archive_identity(Path::new(&snapshot.handoff()))?',
                        '                    .context("Archive lacks package identity")?;',
                        f'                Ok({output})', '            })', '            .collect()', '    }', '}',
                    ]
                    start = 9 + side
                    close = len(source) - 3
                    method = f'NvMs2_NtNtNtCs{side + 1}_7omg_lib16package_managers3aur6clientNtB5_9AurClient18authorize_archives'
                    callback = method.replace('NtB5_', 'NtB7_')
                    if side and fault == 'foreign-callback':
                        callback = callback.replace('18authorize_archives', '15inspect_package')
                    raw = [[6, 35, 6, 36, 1, 0, 0, 0],
                           [7, 21, 7, 29, 1, 0, 0, 0], [7, 32, 7, 56, 1, 0, 0, 0],
                           [7, 57, 7, 61, 1, 0, 0, 0], [7, 62, 7, 63, 0, 0, 0, 0],
                           *[[line, 17, line, 25, 1, 0, 0, 0] for line in range(start, start + 4)],
                           [close, 13, close, 14, 1, 0, 0, 0]]
                    owners = [dict(name='_R' + method, count=1, filenames=list(files),
                                   regions=[[2, 5, 2, 40, 1, 0, 0, 0],
                                            [6, 14, 6, 17, int(not (side and fault == 'lost-dispatch')), 0, 0, 0]])]
                    if not (side and fault == 'lost-callback'):
                        owners.append(dict(name='_RNC' + callback + 's_0Bd_', count=1, filenames=list(files), regions=raw))
                    counts = {line: 1 for line in (6, 7, *range(start, start + 4))}
                    sides.append((source, coverage._construct_inventory(source, work), counts))
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
                proof = coverage.retained_aur_archive_capture(filename, sides, indexes, work)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['pairs'], [[6, 6], [7, 7], [9, 10], [10, 11], [11, 12], [12, 13]])
                else:
                    self.assertIsNone(proof)

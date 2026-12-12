"""Line coverage checks for pacman."""

import copy
import unittest
from unittest.mock import patch

from .support import coverage


class PacmanFixtureCoverageTests(unittest.TestCase):
    def test_provider_insertion_preserves_its_direct_regions_and_limits_paint_to_the_old_loop(self):
        name = 'src/package_managers/pacman_db/db.rs'
        files = {'/coverage/' + name: name}

        def observe(fault=None):
            work = [100000]
            sides, indexes = [], []
            for modern in (False, True):
                result = ('Result<std::collections::HashSet<String>>' if modern
                          else 'std::collections::HashSet<String>')
                source = ['fn compute_required_names(', '    packages: &HashMap<String, LocalDbPackage>,',
                          f') -> {result} {{', '    for (name, pkg) in packages {',
                          '        for provide in &pkg.provides {']
                if modern:
                    source.extend(['            let relation = health_relation(provide)?;',
                                   '            anyhow::ensure!(',
                                   '                matches!(relation.operator, "" | "="),',
                                   '                "Unsupported provision {provide} declared by {name}"',
                                   '            );'])
                entry = len(source) + 1
                argument = 'relation.name' if modern else 'dependency_base_name(provide)'
                values = '(name, relation)' if modern else 'name'
                source.extend(['            providers', f'                .entry({argument})',
                               '                .or_default()', f'                .push({values});',
                               '        }', '    }', '}'])
                hits = 0 if modern and fault == 'lost-insertion' else 7
                raw = [[entry, 13, entry, 22, hits, 0, 0, 0],
                       [entry, 13, entry + 2, 30, hits, 0, 0, 0]]
                if not modern:
                    raw.insert(0, [entry - 1, 38, entry + 4, 10, hits, 0, 0, 0])
                if modern and fault == 'unexplained-delimiter':
                    raw.append([entry + 4, 9, entry + 4, 10, hits, 0, 0, 0])
                owner = dict(name=f'_RNvNtNtNtCs{modern + 1}_7omg_lib16package_managers9pacman_db2db22compute_required_names',
                             count=1, filenames=list(files), regions=raw)
                counts = coverage._owner_line_counts(owner, coverage._ObserverWork(work))
                sides.append((source, coverage._construct_inventory(source, work), counts))
                indexes.append(coverage.index_compiled_owner_sources([owner], files, work, {name}))
            return coverage.retained_pacman_provision_insertion(name, sides, indexes, work)

        proof = observe()
        self.assertEqual(proof['pairs'], [[6, 11], [8, 13]])
        self.assertEqual(proof['retired_base_paint'], [10])
        for fault in ('lost-insertion', 'unexplained-delimiter'):
            with self.subTest(fault=fault):
                self.assertIsNone(observe(fault))

    def test_removed_shell_reader_accounts_for_each_typed_stream(self):
        root = '_RNvNtNtNtCsA_7omg_lib16package_managers9pacman_db2db20bounded_native_check'
        suffix = '0012read_limitedNtNtCsT_5tokio7process11ChildStdoutE0Bg_'
        worker = '_RNCINvNCNC' + root[2:] + suffix
        self.assertEqual(coverage.native_health_shell_owner_role(worker, root, 3), ('read', 'ChildStdout', 'body'))
        self.assertEqual(coverage.native_health_shell_owner_role(
            worker.replace('ChildStdout', 'ChildStderr'), root, 3), ('read', 'ChildStderr', 'body'))
        self.assertIsNone(coverage.native_health_shell_owner_role(
            worker.replace('ChildStdout', 'ChildUnseen'), root, 3))
        self.assertIsNone(coverage.native_health_shell_owner_role(worker.replace('CsA_', 'CsB_'), root, 3))

    def test_local_catalog_defaults_preserve_version_and_existing_fields(self):
        before = ['impl Default for LocalDbPackage {', '    fn default() -> Self {', '        Self {',
                  '            name: String::new(),', '            version: super::super::types::zero_version(),',
                  '            desc: String::new(),', '            install_date: String::new(),',
                  '            licenses: Vec::new(),', '            explicit: false,', '            depends: Vec::new(),',
                  '            optdepends: Vec::new(),', '            provides: Vec::new(),', '        }', '    }', '}']
        after = [*before[:7], '            url: None,', '            size: 0,', before[7],
                 '            groups: Vec::new(),', *before[8:]]
        work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
        for source, line in ((before, 8), (after, 10)):
            code, rows = coverage._construct_inventory(source, work)[:2]
            self.assertIsNotNone(coverage.localdb_default_record_shape(code, rows, line, work))
        after[4] = after[4].replace('zero_version()', 'different_version()')
        code, rows = coverage._construct_inventory(after, work)[:2]
        self.assertIsNone(coverage.localdb_default_record_shape(code, rows, 10, work))

    def test_foreign_inventory_reads_both_catalogs_under_the_epoch_guard(self):
        filename = 'src/package_managers/pacman_db/db.rs'
        files = {'/artifact/' + filename: filename}
        for fault in (None, 'missing-guard', 'different-directory', 'cold-copy',
                      'different-reservation', 'unchecked-return'):
            with self.subTest(fault=fault):
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                sides, indexes, starts = [], [], []
                for side in range(2):
                    declaration = 'get_potential_aur_package_records' if side else 'get_potential_aur_packages'
                    header = (f'pub(crate) fn {declaration}() -> Result<Vec<LocalDbPackage>> {{' if side
                              else f'pub fn {declaration}() -> Result<Vec<String>> {{')
                    source = [header]
                    if side and fault != 'missing-guard':
                        source.append('    let before = AlpmCatalogEpoch::observe()?;')
                    start = len(source) + 1
                    starts.append(start)
                    cache_path = 'pacman_cache_dir_result' if side and fault == 'different-directory' else 'pacman_sync_dir_result'
                    source.extend([f'    let sync_dir = paths::{cache_path}()?;', '    let local_dir = paths::pacman_local_dir_result()?;',
                                   '', '    ensure_sync_cache_loaded(&sync_dir)?;', '    ensure_local_cache_loaded(&local_dir)?;',
                                   '', '    let sync_cache = read_lock(&SYNC_DB_CACHE);',
                                   '    let local_cache = read_lock(&LOCAL_DB_CACHE);', ''])
                    if side:
                        source.append('    let sync_packages = sync_cache.select(RepoUsage::ALL)?;')
                    reserve = len(source) + 1
                    fraction = 20 if side and fault == 'different-reservation' else 10
                    source.append(f'    let mut potential = Vec::with_capacity(local_cache.packages.len() / {fraction});')
                    source.extend(['    for package in local_cache.packages.values() {',
                                   '        if !sync_packages.contains_key(package.name.as_str()) {',
                                   '            potential.push(package.clone());'] if side else [
                                   '    for name in local_cache.packages.keys() {',
                                   '        if !sync_cache.packages.contains_key(name) {',
                                   '            potential.push(name.clone());'])
                    source.extend(['        }', '    }', ''])
                    if side and fault != 'unchecked-return':
                        source.extend(['    anyhow::ensure!(', '        before == AlpmCatalogEpoch::observe()?,',
                                       '        "Package catalogs changed while classifying foreign packages; retry the operation"',
                                       '    );'])
                    finished = len(source) + 1
                    source.extend(['    Ok(potential)', '}'])
                    lines = [*[start + offset for offset in (0, 1, 3, 4, 6, 7)], reserve, finished]
                    starts[-1] = lines
                    owners = []
                    for copy in range(2):
                        count = 0 if side and copy and fault == 'cold-copy' else 1
                        symbol = f'_RNvNtNtNtCs{side + 1}{copy + 1}_7omg_lib16package_managers9pacman_db2db{len(declaration)}{declaration}'
                        owners.append(dict(name=symbol, count=count, filenames=list(files),
                                           regions=[[1, 1, 1, len(header) - 1, count, 0, 0, 0],
                                                    *[[line, 9, line, 16, count, 0, 0, 0] for line in lines]]))
                    sides.append((source, coverage._construct_inventory(source, work), dict.fromkeys(lines, 2)))
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
                proof = coverage.retained_pacman_foreign_catalog_reads(filename, sides, indexes, work)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['pairs'], [list(pair) for pair in zip(*starts, strict=True)])
                else:
                    self.assertIsNone(proof)

    def test_ignore_selection_keeps_package_name_and_group_matching(self):
        filename = 'src/package_managers/pacman_db/db.rs'
        files = {'/artifact/' + filename: filename}
        for fault in (None, 'wrong-group-field', 'no-head-hit'):
            with self.subTest(fault=fault):
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                sides, indexes, entries = [], [], []
                for side in range(2):
                    declaration = 'package_is_ignored' if side else 'sync_package_is_ignored'
                    patterns = 'PacmanPatterns' if side else 'globset::GlobSet'
                    source = [f'fn {declaration}(', *(['    name: &str,', '    groups: &[String],'] if side else [
                                  '    package: &SyncDbPackage,']), f'    ignored_packages: &{patterns},',
                              f'    ignored_groups: &{patterns},', ') -> bool {']
                    entry = len(source)
                    entries.append(entry)
                    group_check = 'ignored_packages' if side and fault == 'wrong-group-field' else 'ignored_groups'
                    source.extend([f'    ignored_packages.is_match(name) || groups.iter().any(|group| {group_check}.is_match(group))']
                                  if side else ['    ignored_packages.is_match(&package.name)', '        || package',
                                                '            .groups', '            .iter()',
                                                '            .any(|group| ignored_groups.is_match(group))'])
                    source.append('}')
                    symbol = f'_RNvNtNtNtCs{side + 1}_7omg_lib16package_managers9pacman_db2db{len(declaration)}{declaration}'
                    count = 0 if side and fault == 'no-head-hit' else 1
                    owners = [dict(name=symbol, filenames=list(files), count=count,
                                   regions=[[1, 1, entry, len(source[entry - 1]) - 1, count, 0, 0, 0]])]
                    sides.append((source, coverage._construct_inventory(source, work), {entry: count}))
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
                proof = coverage.retained_pacman_pattern_inputs(filename, sides, indexes, work, matcher=True)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['pairs'], [entries])
                else:
                    self.assertIsNone(proof)

    def test_native_pattern_compiler_keeps_the_original_input_contract(self):
        filename = 'src/package_managers/pacman_db/db.rs'
        files = {'/artifact/' + filename: filename}
        for fault in (None, 'wrong-input', 'cold-copy', 'foreign-region'):
            with self.subTest(fault=fault):
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                sides, indexes = [], []
                for side in range(2):
                    declaration = 'compile_package_patterns' if side else 'compile_ignore_patterns'
                    output = 'PacmanPatterns' if side else 'globset::GlobSet'
                    source = [f'pub(crate) fn {declaration}(', '    patterns: &[String],',
                              '    setting: &str,', f') -> Result<{output}> {{', '    Ok(result)', '}']
                    if side and fault == 'wrong-input':
                        source[1] = '    patterns: &[PathBuf],'
                    owners = []
                    for copy in range(2):
                        count = 0 if side and copy and fault == 'cold-copy' else 1
                        symbol = f'_RNvNtNtNtCs{side + 1}{copy + 1}_7omg_lib16package_managers9pacman_db2db{len(declaration)}{declaration}'
                        owners.append(dict(name=symbol, filenames=list(files), count=count,
                                           regions=[[1, 1, 4, len(source[3]) - 1, count, 0, 0, 0],
                                                    [6, 1, 6, 2, count, 0, 0, 0]]))
                    if side and fault == 'foreign-region':
                        owners.append(dict(owners[-1], name='foreign'))
                    sides.append((source, coverage._construct_inventory(source, work), {2: 2, 3: 2}))
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
                proof = coverage.retained_pacman_pattern_inputs(filename, sides, indexes, work)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['pairs'], [[2, 2], [3, 3]])
                else:
                    self.assertIsNone(proof)

    def test_cached_upgrade_comparison_keeps_the_same_typed_operands(self):
        filename = 'src/package_managers/pacman_db/db.rs'
        files = {'/artifact/' + filename: filename}
        for fault in (None, 'reversed-operands', 'different-ordering', 'wrong-copy', 'unmapped-predicate', 'wrong-repository'):
            with self.subTest(fault=fault):
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                sides, indexes = [], []
                for side in range(2):
                    left, right = ('sync_pkg', 'local_pkg') if side and fault == 'reversed-operands' else ('local_pkg', 'sync_pkg')
                    ordering = 'Greater' if side and fault == 'different-ordering' else 'Less'
                    repository = 'local_pkg' if side and fault == 'wrong-repository' else 'sync_pkg'
                    source = [
                        '#[instrument]', 'pub fn check_updates_cached() -> Result<Vec<CachedUpdate>> {',
                        '    let updates: Vec<_> = local_cache.packages.par_iter().filter_map(|(name, local_pkg)| {',
                        '            sync_packages.get(name).filter(|sync_pkg| {',
                        '                    crate::package_managers::types::compare_versions(',
                        f'                        &{left}.version,', f'                        &{right}.version,',
                        f'                    ) == std::cmp::Ordering::{ordering}',
                        '                }).map(|sync_pkg| (name, local_pkg, sync_pkg))',
                        '    })', '        .map(|(name, local_pkg, sync_pkg)| {',
                        '            CachedUpdate {', '                name: name.clone(),',
                        '                old_version: local_pkg.version.clone(),',
                        '                new_version: sync_pkg.version.clone(),',
                        f'                repo: {repository}.repo.clone(),',
                        '            }', '        })', '        .collect();', '    Ok(updates)', '}',
                    ]
                    root = f'NvNtNtNtCs{side + 1}_7omg_lib16package_managers9pacman_db2db20check_updates_cached'
                    inner = root if not (side and fault == 'wrong-copy') else root.replace('Cs2_', 'Cs3_')
                    count = 2 + side
                    parent_open = source[2].index('{') + 1
                    filter_open = source[3].index('{') + 1
                    owners = [dict(name='_R' + root, filenames=list(files), count=1,
                                   regions=[[2, 1, 2, len(source[1]) - 1, 1, 0, 0, 0]]),
                              dict(name='_RNC' + root + '0B9_', filenames=list(files), count=count,
                                   regions=[[3, parent_open, 3, parent_open + 1, count, 0, 0, 0]]),
                              dict(name='_RNCNC' + inner + '0s_0Bb_', filenames=list(files), count=count,
                                   regions=[[4, filter_open, 4, filter_open + 1, count, 0, 0, 0],
                                            [5, 21, 5, 69, count, 0, 0, 0],
                                            [5, 21, 8, len(source[7]) + 1, count, 0, 0, 0],
                                            [9, 17, 9, 18, count, 0, 0, 0]]),
                              dict(name='_RNC' + root + 's_0B9_', filenames=list(files), count=count,
                                   regions=[[11, 44, 11, 45, count, 0, 0, 0],
                                            [12, 13, 17, 14, count, 0, 0, 0],
                                            [13, 23, 13, 27, count, 0, 0, 0], [13, 28, 13, 33, count, 0, 0, 0],
                                            [14, 30, 14, 47, count, 0, 0, 0], [14, 48, 14, 53, count, 0, 0, 0],
                                            [15, 30, 15, 46, count, 0, 0, 0], [15, 47, 15, 52, count, 0, 0, 0],
                                            [18, 9, 18, 10, count, 0, 0, 0]])]
                    counts = {line: count for line in range(5, 9)}
                    counts.update({line: count for line in range(13, 17)})
                    if side and fault == 'unmapped-predicate':
                        del counts[6]
                    sides.append((source, coverage._construct_inventory(source, work), counts))
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
                proof = coverage.retained_cached_upgrade_comparison(filename, sides, indexes, work)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['pairs'], [[line, line] for line in [*range(5, 9), *range(13, 17)]])
                else:
                    self.assertIsNone(proof)

    def test_retirement_requires_the_whole_fixture_and_no_surviving_child_path(self):
        filename = 'src/package_managers/pacman_db/db.rs'
        files = {'/artifact/' + filename: filename}
        declaration = 'native_check_propagates_failure_and_sanitizes_diagnostic'
        source = ['#[cfg(test)]', 'mod native_health_tests {', '    #[tokio::test]',
                  f'    async fn {declaration}() {{',
                  '        bounded_native_check(command, deadline, limit).await.unwrap_err();',
                  '    }', '}']
        symbol = 'NvNtNtNtNtCs1_7omg_lib16package_managers9pacman_db2db19native_health_testss_56' + declaration
        opening = source[3].index('{') + 1
        close = [6, 5, 6, 6, 1, 0, 0, 0]
        entry = [4, opening, 4, opening + 1, 1, 0, 0, 0]
        awaited = [5, 9, 5, 64, 1, 0, 0, 0]
        owners = [dict(name=name, filenames=list(files), count=1, regions=rows) for name, rows in (
            ('_R' + symbol, [[4, 11, 4, opening - 1, 1, 0, 0, 0], close]),
            ('_RNC' + symbol + '0Bb_', [entry, awaited]))]
        for fault in (None, 'live-helper', 'live-compiled-helper', 'surviving-body',
                      'incomplete-evidence', 'different-fixture'):
            with self.subTest(fault=fault):
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                inventory = coverage._construct_inventory(source, work)
                base = coverage.index_compiled_owner_sources(owners, files, work, {filename})
                head_owners = [dict(owners[0], name='bounded_native_check')] if fault == 'live-compiled-helper' else []
                head = coverage.index_compiled_owner_sources(head_owners, files, work, {filename})
                fixture = next(row for row in inventory[1] if declaration in row['header'])
                declarations = {'bounded_native_check'} if fault == 'live-helper' else set()
                body_hashes = {fixture['body']} if fault == 'surviving-body' else set()
                counts = {4: 1, 6: 1} if fault == 'incomplete-evidence' else {4: 1, 5: 1, 6: 1}
                approved = 'f' * 64 if fault == 'different-fixture' else fixture['digest']
                with patch.dict(coverage._PACMAN_CHILD_FIXTURE_DIGESTS, {declaration: approved}, clear=True):
                    proof = coverage.retired_pacman_child_fixture(filename, 5, inventory, counts,
                                                                  (base, head), (body_hashes, set()),
                                                                  declarations, work)
                    symbols = coverage.retained_native_check_symbols(head, work)
                    cached = coverage.retired_pacman_child_fixture(filename, 5, inventory, counts,
                                                                   (base, head), (body_hashes, set()),
                                                                   declarations, work, symbols)
                self.assertEqual(proof, cached)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['base_lines'], [4, 5, 6])
                    self.assertEqual((proof['summary_credit'], proof['mapped_credit']), ([0, 0], [0, 0]))
                else:
                    self.assertIsNone(proof)

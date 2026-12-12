"""Line coverage checks for aur updates."""

import copy
import unittest

from .support import coverage


class RetainedAurGitLimitTests(unittest.TestCase):
    def test_cancellation_fixture_spawns_and_polls_the_same_command(self):
        filename = 'src/package_managers/aur_sources.rs'
        files = {'/artifact/' + filename: filename}
        for fault in (None, 'different-command', 'different-staging', 'cold-child', 'foreign-owner'):
            with self.subTest(fault=fault):
                sides, indexes = [], []
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                for side in range(2):
                    shell = 'bash' if side and fault == 'different-command' else 'sh'
                    staging = '&other_checkout' if side and fault == 'different-staging' else '&task_staging'
                    supervisor = 'run_bounded_git' if side else 'run_bounded_git_clone'
                    source = [
                        '#[cfg(test)]', 'mod public_source_tests {', '    #[tokio::test]',
                        '    async fn cancelling_host_git_clone_terminates_descendants() {',
                        '        let temp = tempfile::tempdir().expect("isolated Git staging");',
                        '        let staging = temp.path().join("mirror");',
                        '        std::fs::create_dir(&staging).expect("staging directory");',
                        '        let ready = staging.join("ready");',
                        '        let survived = staging.join("survived");',
                        '        let task_staging = staging.clone();',
                        '        let worker = tokio::spawn(async move {',
                        f'            let mut command = tokio::process::Command::new("{shell}");',
                        '            command.current_dir(&task_staging).args([',
                        '                "-c",',
                        '                "printf ready > ready; (sleep 1; printf survived > survived) & wait",',
                        '            ]);',
                        f'            {supervisor}(',
                        '                &mut command,',
                        f'                {staging},',
                        *(['                GitLimits {', '                    stdout_bytes: 64,',
                            '                    stderr_bytes: 64,', '                    staging_bytes: 1024,',
                            '                    staging_entries: 32,', '                    poll_interval: Duration::from_millis(10),',
                            '                },', '                tokio::time::Instant::now() + Duration::from_secs(10),']
                          if side else ['                GitCloneLimits {', '                    output_bytes: 64,',
                                        '                    staging_bytes: 1024,', '                    duration: Duration::from_secs(10),',
                                        '                    poll_interval: Duration::from_millis(10),', '                },']),
                        '            )', '            .await',
                        '        });', '    }', '}',
                    ]
                    base = f'NvNtNtNtCs{side + 1}1_7omg_lib16package_managers11aur_sources19public_source_testss_48cancelling_host_git_clone_terminates_descendants'
                    opening = source[3].index('{') + 1
                    close = len(source) - 1
                    roots = [[4, 11, 4, opening - 1, 1, 0, 0, 0], [close, 5, close, 6, 1, 0, 0, 0]]
                    entry = [[4, opening, 4, opening + 1, 1, 0, 0, 0],
                             [11, 13, 11, 19, 1, 0, 0, 0], [11, 22, 11, 34, 1, 0, 0, 0]]
                    count = 0 if side and fault == 'cold-child' else 1
                    nested = [[11, 46, 11, 47, count, 0, 0, 0],
                              [12, 17, 12, 28, count, 0, 0, 0],
                              [12, 31, 12, 59, count, 0, 0, 0],
                              [17, 13, close - 2, 19, count, 0, 0, 0],
                              [18, 17, 18, 29, count, 0, 0, 0],
                              [19, 17, 19, 30, count, 0, 0, 0]]
                    if side:
                        nested.append([20, 17, 26, 18, count, 0, 0, 0])
                    owners = [dict(name=symbol, filenames=list(files), count=hits, regions=regions)
                              for symbol, hits, regions in (('_R' + base, 1, roots),
                                  ('_RNC' + base + '0B9_', 1, entry),
                                  ('_RNCNC' + base + '00Bb_', count, nested))]
                    if side and fault == 'foreign-owner':
                        owners.append(dict(owners[-1], name='foreign'))
                    fields = (23, 25) if side else (22, 24)
                    counts = {11: 1, 12: count, 18: count, 19: count,
                              fields[0]: count, fields[1]: count, close - 2: count}
                    sides.append((source, coverage._construct_inventory(source, work), counts))
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
                proof = coverage.retained_aur_git_cancellation_entry(filename, sides, indexes, work)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['pairs'], [[11, 11], [18, 18], [19, 19], [22, 23], [24, 25], [27, 29]])
                else:
                    self.assertIsNone(proof)

    def test_staging_fixture_keeps_its_literal_limits_in_the_compiled_future(self):
        filename = 'src/package_managers/aur_sources.rs'
        files = {'/artifact/' + filename: filename}
        for fault in (None, 'different-cap', 'different-interval', 'cold-fixture', 'missing-slot', 'foreign-owner'):
            with self.subTest(fault=fault):
                sides, indexes = [], []
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                for side in range(2):
                    cap = 128 if side and fault == 'different-cap' else 64
                    interval = 20 if side and fault == 'different-interval' else 10
                    record = 'GitLimits' if side else 'GitCloneLimits'
                    source = [
                        '#[cfg(test)]',
                        'mod public_source_tests {',
                        '    #[tokio::test]',
                        '    async fn host_git_clone_has_output_duration_and_staging_budgets() {',
                        '        let temp = tempfile::tempdir().expect("isolated Git staging");',
                        '        let staging = temp.path().join("mirror");',
                        '        std::fs::create_dir(&staging).expect("staging directory");',
                        f'        let limits = {record} {{',
                        *(['            stdout_bytes: 64,', '            stderr_bytes: 64,'] if side else [
                           '            output_bytes: 64,']),
                        f'            staging_bytes: {cap},',
                        '            staging_entries: 32,' if side else '            duration: Duration::from_millis(500),',
                        f'            poll_interval: Duration::from_millis({interval}),',
                        '        };',
                        '    }',
                        '}',
                    ]
                    base = f'NvNtNtNtCs{side + 1}1_7omg_lib16package_managers11aur_sources19public_source_testss_54host_git_clone_has_output_duration_and_staging_budgets'
                    opening = source[3].index('{') + 1
                    closing = len(source) - 1
                    count = 0 if side and fault == 'cold-fixture' else 1
                    roots = [[4, 11, 4, opening - 1, 1, 0, 0, 0], [closing, 5, closing, 6, 1, 0, 0, 0]]
                    field = [8, 22, closing - 1, 10, count, 0, 0, 0]
                    raw = [[4, opening, 4, opening + 1, 1, 0, 0, 0], [8, 13, 8, 19, count, 0, 0, 0]]
                    if not (side and fault == 'missing-slot'):
                        raw.append(field)
                    owners = [dict(name=symbol, filenames=list(files), count=1, regions=regions)
                              for symbol, regions in (('_R' + base, roots), ('_RNC' + base + '0B9_', raw))]
                    if side and fault == 'foreign-owner':
                        owners.append(dict(owners[-1], name='foreign', regions=[field]))
                    counts = coverage._owner_line_counts({'regions': [r for member in owners for r in member['regions']]},
                                                        coverage._ObserverWork(work))
                    sides.append((source, coverage._construct_inventory(source, work), counts))
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
                proof = coverage.retained_aur_git_fixture_limits(filename, sides, indexes, work)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['pairs'], [[10, 11], [12, 13]])
                else:
                    self.assertIsNone(proof)

    def test_git_mirror_keep_staging_bound_after_supervisor_migration(self):
        filename = 'src/package_managers/aur_sources.rs'
        files = {'/artifact/' + filename: filename}
        for fault in (None, 'different-cap', 'shadowed-cap', 'changed-callee',
                      'cold-copy', 'truncated-call', 'foreign-owner'):
            with self.subTest(fault=fault):
                sides, indexes = [], []
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                for side in range(2):
                    value = 3 if side and fault == 'different-cap' else 2
                    method = 'run_bounded_git' if side else 'run_bounded_git_clone'
                    if side and fault == 'changed-callee':
                        method = 'different_git'
                    source = [
                        'use std::time::Duration;',
                        f'const MAX_GIT_MIRROR_BYTES: u64 = {value} * 1024 * 1024 * 1024;',
                        *(['use super::aur::git_process::{GitLimits, run_bounded_git};'] if side else []),
                        'async fn mirror_git_repository(url: &str, destination: &Path) -> Result<()> {',
                        *(['    const MAX_GIT_MIRROR_BYTES: u64 = 4;'] if side and fault == 'shadowed-cap' else []),
                        ('    let output = ' if side else '    let (status, output) = ') + method + '(',
                        '        &mut command,',
                        '        &staging_path,',
                        '        GitLimits {' if side else '        GitCloneLimits {',
                        *(['            stdout_bytes: MAX_GIT_STDERR_BYTES,',
                           '            stderr_bytes: MAX_GIT_STDERR_BYTES,'] if side else [
                           '            output_bytes: MAX_GIT_STDERR_BYTES,']),
                        '            staging_bytes: MAX_GIT_MIRROR_BYTES,',
                        '            staging_entries: MAX_GIT_MIRROR_ENTRIES,' if side else
                            '            duration: MAX_GIT_CLONE_DURATION,',
                        '            poll_interval: Duration::from_millis(250),',
                        '        },',
                        *(['        tokio::time::Instant::now() + MAX_GIT_CLONE_DURATION,'] if side else []),
                        '    )',
                        '    .await?;',
                        '    Ok(())',
                        '}',
                    ]
                    start = 4 if side else 3
                    opening = source[start - 1].index('{') + 1
                    await_line = source.index('    .await?;') + 1
                    call_line = next(i for i, text in enumerate(source, start=1) if text.startswith('    let ') and method in text)
                    body_start = source[call_line - 1].index(method) + 1
                    record = source.index('        GitLimits {') + 1 if side else None
                    owners = []
                    for copy in range(2):
                        nominal = f'NvNtNtCs{side + 1}{copy + 1}_7omg_lib16package_managers11aur_sources21mirror_git_repository'
                        constructor = '_R' + nominal
                        future = '_RNC' + nominal + '0B7_'
                        hit = 0 if side and fault == 'cold-copy' else copy
                        span = [[start, opening, start, opening + 1, hit, 0, 0, 0],
                                [call_line, body_start, await_line, 10 if side and fault == 'truncated-call' else 11,
                                 hit, 0, 0, 0]]
                        if record is not None:
                            span.append([record, 9, record + 6, 10, hit, 0, 0, 0])
                        span.append([len(source), 1, len(source), 2, hit, 0, 0, 0])
                        owners.extend([
                            dict(name=constructor, filenames=list(files), count=hit,
                                 regions=[[start, 1, start, opening - 1, hit, 0, 0, 0]]),
                            dict(name=future, filenames=list(files), count=hit, regions=span),
                        ])
                    if side and fault == 'foreign-owner':
                        owners.append(dict(owners[-1], name='foreign', regions=[owners[-1]['regions'][1]]))
                    counts = coverage._owner_line_counts({'regions': [r for item in owners for r in item['regions']]},
                                                        coverage._ObserverWork(work))
                    sides.append((source, coverage._construct_inventory(source, work), counts))
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
                proof = coverage.retained_aur_git_limits(filename, sides, indexes, work)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['pairs'], [[9, 11], [11, 13]])
                else:
                    self.assertIsNone(proof)


class RetainedAurPrefetchFixtureTests(unittest.TestCase):
    def test_http_refusal_await_survives_the_stronger_error_assertion(self):
        filename = 'src/package_managers/aur_sources.rs'
        files = {'/artifact/' + filename: filename}
        for fault in (None, 'wrong-scheme', 'missing-wait', 'cold-wait', 'wrong-diagnostic', 'foreign-owner'):
            with self.subTest(fault=fault):
                sides, indexes = [], []
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                for side in range(2):
                    host = '127.0.0.1' if side else 'example.org'
                    scheme = 'https' if side and fault == 'wrong-scheme' else 'http'
                    message = ('Different diagnostic' if side and fault == 'wrong-diagnostic'
                               else 'AUR sources require HTTPS without URL credentials')
                    source = [
                        '#[cfg(test)]',
                        'mod public_source_tests {',
                        '    #[tokio::test]',
                        '    async fn prefetch_refuses_loopback_before_connecting() {',
                        '        assert!(',
                        '            fetch_public_source("https://127.0.0.1/source")',
                        '                .await',
                        '                .unwrap_err()',
                        '                .to_string()',
                        '                .contains("non-public")',
                        '        );',
                        '        assert_eq!(' if side else '        assert!(',
                        f'            fetch_public_source("{scheme}://{host}/source")',
                        '                .await',
                        *(['                .unwrap_err()', '                .to_string(),', f'            "{message}"']
                          if side else ['                .is_err()']),
                        '        );',
                        '    }',
                        '}',
                    ]
                    symbol = f'NvNtNtNtCs{side + 1}1_7omg_lib16package_managers11aur_sources19public_source_testss_43prefetch_refuses_loopback_before_connecting'
                    root = '_R' + symbol
                    child = '_RNC' + symbol + '0B9_'
                    opening = source[3].index('{') + 1
                    tail = len(source) - 1
                    hit = 0 if side and fault == 'cold-wait' else 1
                    header = [4, 11, 4, opening - 1, 1, 0, 0, 0]
                    raw = [[4, opening, 4, opening + 1, 1, 0, 0, 0],
                           *([] if side and fault == 'missing-wait' else [
                               [13, 13, 14, 23, hit, 0, 0, 0] if side else [14, 18, 14, 23, hit, 0, 0, 0]
                           ])]
                    root_regions = [header, [12, 9, tail - 1, 11, 1, 0, 0, 0], [tail, 5, tail, 6, 1, 0, 0, 0]]
                    owners = [dict(name=symbol, filenames=list(files), count=1, regions=regions)
                              for symbol, regions in ((root, root_regions), (child, raw))]
                    if side and fault == 'foreign-owner':
                        owners.append(dict(owners[-1], name='foreign', regions=[raw[1]]))
                    counts = coverage._owner_line_counts({'regions': [r for item in owners for r in item['regions']]},
                                                        coverage._ObserverWork(work))
                    sides.append((source, coverage._construct_inventory(source, work), counts))
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
                proof = coverage.retained_aur_prefetch_test_wait(filename, sides, indexes, work)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['pairs'], [[14, 14]])
                else:
                    self.assertIsNone(proof)


class MovedAurHistoryDiagnosticTests(unittest.TestCase):
    def test_exact_history_diagnostic_move_preserves_each_compiled_copy(self):
        filenames = ('src/package_managers/aur/client.rs', 'src/package_managers/aur/history.rs')
        for fault in (None, 'rewritten-message', 'changed-caption', 'lost-hit', 'foreign-owner',
                      'missing-copy', 'missing-index'):
            with self.subTest(fault=fault):
                sides, indexes = [], []
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                for side, filename in enumerate(filenames):
                    files = {'/artifact/' + filename: filename}
                    padding = '    ' if side == 0 else ''
                    visibility = 'pub(super) ' if side else ''
                    constructor = 'format!' if not (side and fault == 'changed-caption') else 'concat!'
                    message = 'Different' if side and fault == 'rewritten-message' else 'Missing {version} in {base}'
                    source = [
                        *([] if side else ['impl AurClient {']),
                        f'{padding}{visibility}fn historical_version_not_found_message(base: &str, version: &str) -> String {{',
                        f'{padding}    {constructor}(',
                        f'{padding}        "{message}"',
                        f'{padding}    )',
                        f'{padding}}}',
                        *([] if side else ['}']),
                    ]
                    first = 1 if side else 2
                    owners = []
                    for copy in range(2):
                        if side and fault == 'missing-copy' and copy == 0:
                            continue
                        nominal = f'NtNtNtCs{side + 1}{copy + 1}_7omg_lib16package_managers3aur'
                        method = '36historical_version_not_found_message'
                        symbol = ('_RNv' + nominal + '7history' + method if side else
                                  '_RNvMs2_' + nominal + '6clientNtB5_9AurClient' + method)
                        hits = 0 if side and fault == 'lost-hit' else copy
                        raw = [[first, len(padding) + 1, first, len(source[first - 1]) - 1, hits, 0, 0, 0],
                               [first + 1, len(padding) + 5, first + 1, len(padding) + 5 + len(constructor), hits, 0, 0, 0],
                               [first + 4, len(padding) + 1, first + 4, len(padding) + 2, hits, 0, 0, 0]]
                        owners.append(dict(name=symbol, filenames=list(files), count=hits, regions=raw))
                    if side and fault == 'foreign-owner':
                        owners.append(dict(owners[-1], name='foreign', regions=[owners[-1]['regions'][1]]))
                    counts = coverage._owner_line_counts({'regions': [r for item in owners for r in item['regions']]},
                                                        coverage._ObserverWork(work))
                    sides.append((filename, coverage._construct_inventory(source, work), counts))
                    selected = set() if side and fault == 'missing-index' else {filename}
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, selected))
                proof = coverage.retained_aur_history_diagnostic(sides, indexes, work)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['base_lines'], [2, 3, 6])
                    self.assertEqual(proof['head_lines'], [1, 2, 5])
                    self.assertEqual(proof['summary_credit'], [0, 0])
                    self.assertEqual(proof['mapped_credit'], [0, 0])
                else:
                    self.assertIsNone(proof)


class RetainedAurUpdateFilterTests(unittest.TestCase):
    def test_shared_pacman_config_read_preserves_the_error_exit_in_each_worker_copy(self):
        filename = 'src/package_managers/aur/client.rs'
        files = {'/artifact/' + filename: filename}
        for fault in (None, 'wrong-config', 'changed-guard', 'lost-exit', 'missing-copy', 'foreign-owner'):
            with self.subTest(fault=fault):
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                sides, indexes = [], []
                for side in range(2):
                    discover = ('let packages = pacman_db::get_potential_aur_package_records()?;' if side
                                else 'let mut packages = get_potential_aur_packages()?;')
                    empty = 'Vec::new()' if side else 'packages'
                    guard = 'is_empty' if not (side and fault == 'changed-guard') else 'is_missing'
                    path = 'pacman_conf_path' if not (side and fault == 'wrong-config') else 'other_conf_path'
                    source = [
                        'impl AurClient {',
                        '    #[instrument(skip(self))]',
                        '    pub async fn get_update_list(&self) -> Result<Vec<(String, Version, Version)>> {',
                        '        let (foreign_packages, installed) = tokio::task::spawn_blocking(|| -> Result<_> {',
                        f'            {discover}',
                        f'            if packages.{guard}() {{',
                        f'                return Ok(({empty}, Arc::new(HashMap::new())));',
                        '            }',
                        f'            let config = crate::core::pacman_conf::PacmanConfig::parse(paths::{path}())',
                        '                .context("Failed to load AUR update filters from pacman.conf")?;',
                        '            Ok((packages, Arc::new(HashMap::new())))',
                        '        })',
                        '        .await?;',
                        '        Ok(Vec::new())',
                        '    }',
                        '}',
                    ]
                    owners = []
                    for copy in range(2):
                        declaration = f'Ms{side + 2}_NtNtNtCs{side + 1}{copy + 1}_7omg_lib16package_managers3aur6client'
                        parent = '_RNv' + declaration + 'NtB5_9AurClient15get_update_list'
                        worker = '_RNCNCNCNv' + declaration + 'NtBb_9AurClient15get_update_list000Bh_'
                        def raw(line, token, hits):
                            col = source[line - 1].index(token) + 1
                            return [line, col, line, col + len(token), hits, 0, 0, 0]
                        condition = (copy + 1) if side else copy
                        exit_hits = 0 if side and fault == 'lost-exit' else copy
                        geometry = [raw(4, '{', 3), raw(9, 'config', condition),
                                    raw(9, 'crate::core::pacman_conf::PacmanConfig::parse', condition),
                                    raw(9, f'paths::{path}', condition), raw(10, 'context', condition),
                                    raw(10, '?', exit_hits), raw(12, '}', 3)]
                        owners.append(dict(name=parent, filenames=list(files), count=3,
                                           regions=[raw(3, 'pub async fn', 3)]))
                        if not (side and fault == 'missing-copy' and copy == 0):
                            owners.append(dict(name=worker, filenames=list(files), count=3, regions=geometry))
                    if side and fault == 'foreign-owner':
                        owners.append(dict(owners[-1], name='foreign', regions=[owners[-1]['regions'][1]]))
                    counts = coverage._owner_line_counts({'regions': [r for item in owners for r in item['regions']]},
                                                        coverage._ObserverWork(work))
                    sides.append((source, coverage._construct_inventory(source, work), counts, 9))
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
                proof = coverage.retained_callback_statement(filename, sides, indexes, work)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['pairs'], [[9, 9], [10, 10]])
                else:
                    self.assertIsNone(proof)


class RetainedAurMetadataPolicyTests(unittest.TestCase):
    def test_metadata_reader_keeps_the_opt_out_and_ttl_across_async_copies(self):
        filename = 'src/package_managers/aur/client.rs'
        files = {'/artifact/' + filename: filename}
        for fault in (None, 'different-guard', 'different-ttl', 'lost-guard',
                      'lost-opt-out', 'different-worker', 'lost-await', 'missing-copy', 'foreign-guard'):
            with self.subTest(fault=fault):
                sides, indexes = [], []
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                lines = []
                opt_out_side = 0 if fault == 'lost-opt-out' else 1
                for side in range(2):
                    method = 'fresh_metadata_index' if side else 'fresh_metadata_index_path'
                    output = 'AurIndex' if side else 'PathBuf'
                    condition = 'enabled' if side and fault == 'different-guard' else 'use_metadata_archive'
                    expiry = 'other_ttl' if side and fault == 'different-ttl' else 'metadata_cache_ttl_secs'
                    read = 'different_index' if side and fault == 'different-worker' else 'open_fresh_metadata_index'
                    source = [
                        'impl AurClient {',
                        f'    async fn {method}(&self) -> Option<{output}> {{',
                        f'        if !self.settings.aur.{condition} {{',
                        '            return None;',
                        '        }',
                        '',
                        *([] if side else ['        let archive_path = metadata_path();',
                                           '        let index_path = index_path();']),
                        f'        let ttl = Duration::from_secs(self.settings.aur.{expiry});',
                        *(['        finish_metadata_read(tokio::task::spawn_blocking(move || {',
                           f'            {read}(ttl)',
                           '        }))'] if side else [
                           '        match tokio::task::spawn_blocking({',
                           '            let index_path = index_path.clone();',
                           '            move || metadata_index_is_fresh(&archive_path, &index_path, ttl)',
                           '        })']),
                        '        .await',
                        *([] if side else ['        { _ => None, }']),
                        '    }',
                        '}',
                    ]
                    ttl = 7 if side else 9
                    awaits = source.index('        .await') + 1
                    lines.append(awaits)
                    owners = []
                    for copy in range(2):
                        if side and fault == 'missing-copy' and copy == 0:
                            continue
                        scope = f'Ms{side + 2}_NtNtNtCs{side + 1}{copy + 1}_7omg_lib16package_managers3aur6client'
                        root = f'_RNv{scope}NtB5_9AurClient{len(method)}{method}'
                        body = f'_RNCNv{scope}NtB7_9AurClient{len(method)}{method}0Bd_'
                        def raw(row, token, hits):
                            col = source[row - 1].index(token) + 1
                            return [row, col, row, col + len(token), hits, 0, 0, 0]
                        entry = copy
                        condition_hits = 0 if side and fault == 'lost-guard' else entry
                        opt_out_hits = entry if side == opt_out_side else 0
                        await_hits = 0 if side and fault == 'lost-await' else entry
                        opening = source[1].index('{') + 1
                        outer = [[2, 5, 2, opening - 1, entry, 0, 0, 0]]
                        inner = [raw(2, '{', entry), raw(3, f'!self.settings.aur.{condition}', condition_hits),
                                 raw(4, 'None', opt_out_hits), raw(5, '}', entry), raw(ttl, 'ttl', entry),
                                 raw(ttl, 'Duration::from_secs', entry),
                                 raw(ttl, f'self.settings.aur.{expiry}', entry),
                                 raw(awaits, 'await', await_hits),
                                 raw(len(source) - 1, '}', entry)]
                        owners.extend([dict(name=symbol, filenames=list(files), regions=regions, count=entry)
                                       for symbol, regions in ((root, outer), (body, inner))])
                    if side and fault == 'foreign-guard':
                        owners.append(dict(owners[-1], name='foreign', regions=[owners[-1]['regions'][1]]))
                    counts = coverage._owner_line_counts({'regions': [r for item in owners for r in item['regions']]},
                                                        coverage._ObserverWork(work))
                    sides.append((source, coverage._construct_inventory(source, work), counts, 3))
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
                proof = coverage.retained_aur_metadata_policy(filename, sides, indexes, work)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['pairs'], [[3, 3], [4, 4], [5, 5], [9, 7], lines])
                else:
                    self.assertIsNone(proof)

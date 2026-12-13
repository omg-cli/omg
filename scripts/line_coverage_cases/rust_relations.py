"""Line coverage checks for rust relations."""

import copy
import unittest

from .support import coverage


class RetainedAurHookRenderingTests(unittest.TestCase):
    def test_hook_rendering_requires_matching_outer_and_inner_callback_evidence(self):
        filename = 'src/package_managers/aur/client.rs'
        files = {'/artifact/' + filename: filename}
        for fault in (None, 'rebound-names', 'rebound-text', 'changed-rendering', 'lost-inner-hit',
                      'missing-inner-copy', 'foreign-owner', 'foreign-root-coverage'):
            with self.subTest(fault=fault):
                sides, indexes = [], []
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                map_lines = []
                lookup_lines = []
                for side in range(2):
                    label = 'display_name' if side else 'name'
                    input_bytes = 'different_bytes' if side and fault == 'rebound-text' else 'bytes'
                    operation = 'escape_default' if side and fault == 'changed-rendering' else 'to_string'
                    source = [
                        'fn declared_install_hook_previews(source: &ReviewedSource) -> Result<Vec<(String, String)>> {',
                        *(['    let names = different_names;'] if side and fault == 'rebound-names' else []),
                        '    names',
                        '        .into_iter()',
                        '        .map(|name| {',
                        *(['            let display_name = review_path(Path::new(&name));'] if side else []),
                        '            let bytes = source.files.get(Path::new(&name))',
                        f'                .with_context(|| format!("Declared install hook is absent: {{{label}}}"))?;',
                        '            anyhow::ensure!(',
                        '                bytes.len() <= MAX_PKGBUILD_REVIEW_BYTES,',
                        f'                "Install hook {{{label}}} exceeds the review limit"',
                        '            );',
                        f'            let text = std::str::from_utf8({input_bytes})',
                        f'                .with_context(|| format!("Install hook {{{label}}} is not UTF-8"))?;',
                        '            let contents = text',
                        '                .chars()',
                        '                .map(|character| {',
                        f'                    character.{operation}()',
                        '                })',
                        '                .collect::<String>();',
                        '            Ok((name, contents))',
                        '        })',
                        '        .collect()',
                        '}',
                    ]
                    map_line = source.index('        .map(|name| {') + 1
                    map_lines.append(map_line)
                    lookup_tokens = ('let bytes = source', 'anyhow::ensure!', 'bytes.len()', 'let text = std')
                    lookup = [next(i for i, text in enumerate(source, 1) if token in text) for token in lookup_tokens]
                    lookup_lines.append(lookup)
                    line = source.index('            let contents = text') + 1
                    owners = []
                    for copy in range(2):
                        root = f'_RNvNtNtNtCs{side + 1}{copy + 1}_7omg_lib16package_managers3aur6client30declared_install_hook_previews'
                        def raw(row, token, hits):
                            col = source[row - 1].index(token) + 1
                            return [row, col, row, col + len(token), hits, 0, 0, 0]
                        def owner(symbol, regions, hits):
                            return dict(name=symbol, filenames=list(files), regions=regions, count=hits)
                        outer = '_RNC' + root[2:] + 's_0B9_'
                        child = '_RNCNC' + root[2:] + 's_0s0_0Bb_'
                        entries = 2 * copy
                        completion = [raw(len(source) - 1, 'collect', 1), raw(len(source), '}', 1)]
                        if side and fault == 'foreign-root-coverage' and copy == 0:
                            owners.append(owner('foreign', completion, 1))
                            completion = []
                        owners.append(owner(root, [raw(1, 'fn', 1), raw(map_line, 'map', 1), *completion], 1))
                        owners.append(owner(outer, [raw(map_line, '{', entries),
                            *[raw(n, token, entries) for n, token in zip(lookup, lookup_tokens, strict=True)],
                            raw(line, 'contents', entries), raw(line, 'text', entries),
                            raw(line + 1, 'chars', entries), raw(line + 2, 'map', entries),
                            raw(line + 5, 'collect', entries), raw(line + 6, 'Ok((name, contents))', entries),
                            raw(line + 7, '}', entries)], entries))
                        if not (side and fault == 'missing-inner-copy' and copy == 0):
                            hit = 0 if side and fault == 'lost-inner-hit' else copy
                            owners.append(owner(child, [raw(line + 2, '{', hit), raw(line + 3, operation, hit),
                                                       raw(line + 4, '}', hit)], hit))
                    if side and fault == 'foreign-owner':
                        owners.append(owner('foreign', [raw(line, 'text', 1)], 1))
                    counts = coverage._owner_line_counts({'regions': [row for item in owners for row in item['regions']]},
                                                        coverage._ObserverWork(work))
                    sides.append((source, coverage._construct_inventory(source, work), counts, line))
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
                proof = coverage.retained_callback_statement(filename, sides, indexes, work)
                entry = coverage.retained_aur_hook_preview_map(filename, [side[:3] for side in sides], indexes, work)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['pairs'], [[line, line + 1] for line in range(13, 23)])
                    self.assertIsNotNone(entry)
                    self.assertIn(map_lines, entry['pairs'])
                    self.assertTrue(all(list(pair) in entry['pairs'] for pair in zip(*lookup_lines, strict=True)))
                else:
                    self.assertIsNone(proof)
                    self.assertIsNone(entry)


class RetainedRustRelationCoverageTests(unittest.TestCase):
    def test_architecture_clone_keeps_the_same_package_mapping(self):
        filename = 'src/package_managers/aur_deps.rs'
        files = {'/artifact/' + filename: filename}
        for fault in (None, 'different-architecture', 'different-name', 'lost-closure', 'missing-slot', 'foreign-owner'):
            with self.subTest(fault=fault):
                sides, indexes = [], []
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                for side in range(2):
                    architecture = 'other.clone()' if side and fault == 'different-architecture' else (
                        'arch.clone()' if side else 'arch')
                    field = 'base' if side and fault == 'different-name' else 'name'
                    source = [
                        'fn dependency_plan(srcinfo: &SourceInfoV1, requested_outputs: &[String],) -> Result<(Vec<String>, Vec<String>)> {',
                        '    let arch = super::aur::utils::current_arch()',
                        '        .context("Unsupported host architecture for AUR dependency resolution")?;',
                        '    let packages = srcinfo',
                        f'        .packages_for_architecture({architecture})',
                        f'        .map(|package| (package.{field}.to_string(), package))',
                        '        .collect::<BTreeMap<_, _>>();',
                        '    let all_outputs = packages.keys().cloned().collect::<BTreeSet<_>>();',
                        '    Ok((Vec::new(), Vec::new()))',
                        '}',
                    ]
                    owners = []
                    for copy in range(2):
                        scope = f'NvNtNtCs{side + 1}{copy + 1}_7omg_lib16package_managers8aur_deps15dependency_plan'
                        def raw(token, hits, line=6):
                            col = source[line - 1].rindex(token) + 1
                            return [line, col, line, col + len(token), hits, 0, 0, 0]
                        mapper = 0 if side and fault == 'lost-closure' else 3 * copy
                        regions = [raw(word, mapper) for word in (f'package.{field}', 'to_string', 'package')]
                        if side and fault == 'missing-slot' and copy:
                            regions.pop()
                        owners.extend([
                            dict(name='_R' + scope, filenames=list(files), count=copy,
                                 regions=[raw('packages', copy, 4), raw('srcinfo', copy, 4), raw('map', copy),
                                          raw('collect', copy, 7), *(raw(token, copy, 8) for token in
                                          ('all_outputs', 'packages', 'keys', 'cloned', 'collect'))]),
                            dict(name='_RNC' + scope + '0B7_', filenames=list(files), count=mapper, regions=regions),
                        ])
                    if side and fault == 'foreign-owner':
                        owners.append(dict(owners[-1], name='foreign'))
                    counts = coverage._owner_line_counts({'regions': [r for member in owners for r in member['regions']]},
                                                        coverage._ObserverWork(work))
                    sides.append((source, coverage._construct_inventory(source, work), counts))
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
                proof = coverage.retained_aur_dependency_packages(filename, sides, indexes, work)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['pairs'], [[4, 4], [6, 6], [7, 7], [8, 8]])
                else:
                    self.assertIsNone(proof)

    def test_unversioned_acceptance_requires_a_covered_rust_option_absence(self):
        filenames = ('src/package_managers/aur_deps.rs', 'src/package_managers/types.rs')
        for fault in (None, 'no-absent-case', 'changed-predicate', 'missing-copy', 'foreign-owner'):
            with self.subTest(fault=fault):
                sides, indexes = [], []
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                for side, filename in enumerate(filenames):
                    files = {'/artifact/' + filename: filename}
                    decision = 'another_check' if side and fault == 'changed-predicate' else 'matches_version_requirement'
                    if side:
                        source = [
                            '#[cfg(feature = "arch")]',
                            'pub(crate) fn dependency_version_satisfies(dependency: &str, candidate: &str) -> bool {',
                            '    use alpm_types::{PackageRelation, SonameV2};',
                            '    if dependency.as_bytes().contains(&0) {',
                            '        return false;',
                            '    }',
                            '    let Some(candidate) = parse_version(candidate) else {',
                            '        return false;',
                            '    };',
                            '    let Ok(dependency) = dependency.parse::<PackageRelation>() else {',
                            '        return dependency.parse::<SonameV2>().is_ok();',
                            '    };',
                            '    dependency',
                            '        .version_requirement',
                            '        .as_ref()',
                            f'        .is_none_or(|requirement| {decision}(requirement, &candidate))',
                            '}',
                        ]
                    else:
                        source = [
                            'fn output_version_satisfies(dependency: &str, candidate: &str) -> bool {',
                            '    let dependency = alpm::Depend::new(dependency);',
                            '    let Some(required) = dependency.version() else {',
                            '        return true;',
                            '    };',
                            '    let comparison = alpm::vercmp(candidate, required.to_string().as_str());',
                            '    match dependency.depmod() {',
                            '        alpm::DepMod::Any => true,',
                            '        alpm::DepMod::Eq => comparison.is_eq(),',
                            '        alpm::DepMod::Ge => !comparison.is_lt(),',
                            '        alpm::DepMod::Le => !comparison.is_gt(),',
                            '        alpm::DepMod::Gt => comparison.is_gt(),',
                            '        alpm::DepMod::Lt => comparison.is_lt(),',
                            '    }',
                            '}',
                        ]
                    owners = []
                    for copy in range(2):
                        if side and fault == 'missing-copy' and copy == 0:
                            continue
                        base = f'NvNtNtCs{side + 1}{copy + 1}_7omg_lib16package_managers'
                        path = '5types28dependency_version_satisfies' if side else '8aur_deps24output_version_satisfies'
                        def raw(line, operand, hits):
                            col = source[line - 1].rindex(operand) + 1
                            return [line, col, line, col + len(operand), hits, 0, 0, 0]
                        value = 4 * copy
                        call = value - copy if side and fault == 'no-absent-case' else value
                        raw_roots = ([raw(16, 'is_none_or', call)] if side else [raw(4, 'true', copy)])
                        owners.append(dict(name='_R' + base + path, filenames=list(files), regions=raw_roots, count=value))
                        if side:
                            rows = [raw(16, word, value - copy) for word in (decision, 'requirement', '&candidate')]
                            owners.append(dict(name='_RNC' + base + path + '0B7_', filenames=list(files),
                                               regions=rows, count=value - copy))
                    if side and fault == 'foreign-owner':
                        owners.append(dict(owners[-1], name='foreign'))
                    counts = coverage._owner_line_counts({'regions': [r for member in owners for r in member['regions']]},
                                                        coverage._ObserverWork(work))
                    sides.append((filename, coverage._construct_inventory(source, work), counts))
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
                proof = coverage.retained_unversioned_aur_dependency(sides, indexes, work)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['base_lines'], [4])
                    self.assertEqual(proof['summary_credit'], [0, 0])
                else:
                    self.assertIsNone(proof)


class RetainedArtifactReasonFixtureTests(unittest.TestCase):
    def test_overlap_fixture_keeps_all_original_reason_checks(self):
        filename = 'src/package_managers/aur/artifact_inspector.rs'
        files = {'/artifact/' + filename: filename}
        for fault in (None, 'removed-case', 'wrong-reason', 'missing-child', 'cold-marker', 'foreign-owner'):
            with self.subTest(fault=fault):
                sides, indexes = [], []
                work = [coverage.SOURCE_CONSTRUCT_WORK_CAPACITY]
                for side in range(2):
                    path = 'etc/different' if side and fault == 'removed-case' else 'etc/main'
                    reason = 'different-reason' if side and fault == 'wrong-reason' else 'system-configuration'
                    source = [
                        '#[cfg(test)]',
                        'mod tests {',
                        '    #[test]',
                        '    fn inspector_requires_paired_build_for_system_integration_payloads() -> Result<()> {',
                        *(['        let cases: &[(&str, &[&str])] = &[',
                           f'            ("{path}", &["{reason}"]),',
                           '            ("etc/systemd/demo", &["system-configuration", "systemd-unit"]),',
                           '        ];',
                           '        for &(path, reasons) in cases {'] if side else [
                           '        for (path, reason) in [',
                           f'            ("{path}", "{reason}"),',
                           '        ] {']),
                        *(['            let mtree = fixture_file_mtree(&[(path, 0o644, 7)]);',
                           '            let archive = fixture_archive_with_mtree(&mtree, |builder| {',
                           '                append_file(builder, path, b"payload", 0o644)',
                           '            })?;',
                           '            let inspection = inspect_archive(archive.path())?.into_inspection();'] if side else [
                           '            let archive = fixture_archive(|builder| append_file(builder, path, b"payload", 0o644))?;',
                           '            let inspection = inspect_archive(archive.path())?;']),
                        '            assert!(',
                        *(['                reasons.iter().all(|reason| {',
                           '                    inspection',
                           '                        .paired_build_reasons',
                           '                        .iter()',
                           '                        .any(|item| item == *reason)',
                           '                }),',
                           '                "missing paired build reason for {path}"'] if side else [
                           '                inspection',
                           '                    .paired_build_reasons',
                           '                    .iter()',
                           '                    .any(|item| item == reason)']),
                        '            );',
                        '        }',
                        '        Ok(())',
                        '    }',
                        '}',
                    ]
                    line = source.index('            assert!(') + 1
                    scope = f'NvNtNtNtNtCs{side + 1}1_7omg_lib16package_managers3aur18artifact_inspector5testss_63inspector_requires_paired_build_for_system_integration_payloads'
                    def region(start, text, hits, end=None, suffix=None):
                        col = source[start - 1].rindex(text) + 1
                        last = source[end - 1].rindex(suffix) + 1 + len(suffix) if end else col + len(text)
                        return [start, col, end or start, last, hits, 0, 0, 0]
                    def owner(symbol, hits, rows):
                        return dict(name=symbol, filenames=list(files), count=hits, regions=rows)
                    count = 2 if side else 1
                    root_marker = 0 if side and fault == 'cold-marker' else count
                    root = [region(4, 'fn', 1), region(line, 'assert!', root_marker),
                            region(len(source) - 1, '}', 1)]
                    if side:
                        root[2:2] = [region(line + 1, 'reasons.iter()', count), region(line + 1, 'all', count)]
                        outer = [region(line + 1, '{', 3), region(line + 2, 'inspection', 3, line + 4, 'iter()'),
                                 region(line + 5, 'any', 3), region(line + 6, '}', 3)]
                        inner = [region(line + 5, 'item', 6), region(line + 5, '*reason', 6)]
                        owners = [owner('_R' + scope, 1, root), owner('_RNC' + scope + 's0_0Bb_', 3, outer)]
                        if fault != 'missing-child':
                            owners.append(owner('_RNCNC' + scope + 's0_00Bd_', 6, inner))
                    else:
                        root[2:2] = [region(line + 1, 'inspection', 1, line + 3, 'iter()'),
                                     region(line + 4, 'any', 1)]
                        inner = [region(line + 4, 'item', 2), region(line + 4, 'reason', 2)]
                        owners = [owner('_R' + scope, 1, root), owner('_RNC' + scope + 's0_0Bb_', 2, inner)]
                    if side and fault == 'foreign-owner':
                        owners.append(owner('foreign', 1, [root[1]]))
                    counts = coverage._owner_line_counts({'regions': [r for member in owners for r in member['regions']]},
                                                        coverage._ObserverWork(work))
                    sides.append((source, coverage._construct_inventory(source, work), counts, line))
                    indexes.append(coverage.index_compiled_owner_sources(owners, files, work, {filename}))
                proof = coverage.retained_artifact_reason_matrix(filename, sides, indexes, work)
                if fault is None:
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof['pairs'], [[sides[0][-1], sides[1][-1]]])
                else:
                    self.assertIsNone(proof)

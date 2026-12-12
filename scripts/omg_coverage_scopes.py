"""Match retained coverage inside bounded compiled source windows."""


from omg_coverage_aur_artifacts import _AUR_CLIENT_NAMESPACE
from omg_coverage_evidence import (
    COUNTER_LIMIT, _ObserverWork, _construct_charge,
)
from omg_coverage_identity import (
    compiled_hit_state_matching, direct_rust_callback_symbol, nominal_method_path,
    plain_rust_function_symbol,
)
from omg_coverage_owners import (
    _owner_line_counts, compiled_owners_in_range, fragment_region_states,
)
from omg_coverage_windows import (
    _PACMAN_REQUIRED_NAMES_SIGNATURES, _PACMAN_SYNC_CATALOG_SIGNATURES,
    _RUNTIME_ARCHIVE_EXTRACT_SIGNATURES, _RUNTIME_COPY_SIGNATURES, aur_archive_selection_window,
    aur_cleanup_lock_window, aur_containment_guard_window, aur_fixture_index_window,
    aur_hook_preview_record_window, aur_hook_review_record_window, aur_pgp_initialization_window,
    aur_rollback_checkout_window, aur_srcinfo_epoch_fixture_window, cache_epoch_guard_window,
    metadata_publication_fixture_window, node_refusal_fixture_window,
    pacman_cache_namespace_fixture_window, pacman_local_descriptor_window,
    pacman_provider_iteration_window, pacman_sync_catalog_window, pacman_upgrade_chain_window,
    pi_constructor_window, retained_source_window, reviewed_source_completion_window,
    reviewed_source_text_window, runtime_archive_extract_window, runtime_copy_completion_window,
    rust_incremental_fixture_window,
)


def retained_compiled_scope_window(name, sides, indexes, work, declaration, select_window, *,
                                   callback_depth=1, inherent_type=None, signatures=None, test_module=False,
                                   modern_declaration=None):
    """Check equal lexical operations and compiled hit states across added setup lines."""
    namespace = ('omg_lib', *name.removeprefix('src/').removesuffix('.rs').split('/'), declaration)
    if test_module:
        namespace = (*namespace[:-1], 'tests', declaration)
    nominal_namespace = ('crate', namespace[0])
    for segment in namespace[1:-1]:
        nominal_namespace = ('type', nominal_namespace, (segment, ''))
    observations = []
    for modern, ((source, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
        expected_declaration = modern_declaration if modern and modern_declaration else declaration
        expected_namespace = (*namespace[:-1], expected_declaration)
        _construct_charge(work, len(source) + len(inventory[1]))
        code, rows = inventory[:2]
        scope = None
        if test_module:
            modules = [row for row in rows if row['kind'] == 'mod'
                       and row['header'] in (
                           tuple('# [ cfg ( test ) ] mod tests'.split()),
                           tuple('# [ cfg ( test ) ] # [ expect ( clippy :: unwrap_used ) ] mod tests'.split()),
                           tuple(('# [ cfg ( test ) ] # [ expect ( clippy :: unwrap_used , '
                                  'clippy :: expect_used ) ] mod tests').split()))
                       and code.parents[row['opening']] is None]
            if len(modules) != 1:
                return None
            scope = modules[0]['opening']
        if inherent_type:
            implementations = [row for row in rows if row['kind'] == 'impl'
                               and row['header'] == ('impl', inherent_type)
                               and code.parents[row['opening']] == scope]
            if len(implementations) != 1:
                return None
            scope = implementations[0]['opening']
        functions = [row for row in rows if row['kind'] == 'fn'
                     and (at := row['header'].index('fn') + 1) < len(row['header'])
                     and row['header'][at] == expected_declaration
                     and code.parents[row['opening']] == scope]
        if len(functions) != 1:
            return None
        function, = functions
        if signatures is not None and function['header'] != signatures[modern]:
            return None
        first, last = code.region(function['opening'], function['end'])[0::2]
        selected = select_window(source[first:last], modern)
        if selected is None:
            return None
        _, offsets = selected
        lines = [first + offset for offset in offsets]
        owners = compiled_owners_in_range(index, name, lines[0], lines[-1], work, expected_declaration)
        _construct_charge(work, sum(len(o['name']) + len(o['regions']) * (len(lines) + 1) for o in owners))
        if inherent_type:
            roots = {o['name']: 0 for o in owners if (shape := nominal_method_path(o['name'])) is not None
                     and shape.namespace == nominal_namespace and shape.kind == 'M'
                     and shape.self_type == ('type', nominal_namespace, (inherent_type, ''))
                     and shape.method == (expected_declaration, '') and not shape.callbacks}
        else:
            roots = {o['name']: shape.modules for o in owners if (shape := plain_rust_function_symbol(o['name']))
                     is not None and shape.identifiers == expected_namespace}
        if not 1 <= len(roots) <= 8:
            return None
        copies = {symbol: {} for symbol in roots}
        raw = []
        for owner in owners:
            regions = [r for r in owner['regions'] if any(r[0] <= line <= r[2] for line in lines)]
            if not regions:
                continue
            symbol = owner['name']
            candidates = [(root, depth) for root, modules in roots.items() for depth in range(callback_depth + 1)
                          if (symbol == root if depth == 0
                              else direct_rust_callback_symbol(symbol, root, modules, depth))]
            if (len(candidates) != 1 or index.name_counts[symbol] != 1 or owner.get('branches')
                    or owner.get('mcdc_records') or len(owner['filenames']) != 1
                    or index.files.get(owner['filenames'][0]) != name
                    or not 0 <= owner['count'] < COUNTER_LIMIT
                    or any(r[5:] != [0, 0, 0] or not 0 <= r[4] <= COUNTER_LIMIT for r in regions)):
                return None
            (root, depth), = candidates
            role = depth, symbol[len(root) + 2 * depth:]
            if role in copies[root]:
                return None
            parts = [fragment_region_states(owner, line, line, source, work) for line in lines]
            clipped = {(offset, *geometry): 0 for offset, (shape, _) in enumerate(parts) for geometry in shape}
            for offset, (shape, states) in enumerate(parts):
                for geometry, hit in zip(shape, states, strict=True):
                    key = (offset, *geometry)
                    clipped[key] = max(clipped[key], hit)
            copies[root][role] = clipped
            raw.extend(regions)
        if not all(copies.values()) or not raw:
            return None
        projection = _owner_line_counts({'regions': raw}, _ObserverWork(work))
        if any(line not in counts or projection.get(line) != counts[line] for line in lines):
            return None
        observations.append((lines, copies, function['header']))
    before, after = observations
    if (signatures is None and before[2] != after[2]) or len(before[1]) != len(after[1]):
        return None
    keys = sorted({(role, region) for copy in before[1].values() for role, regions in copy.items()
                   for region in regions})
    _construct_charge(work, (len(before[1]) * len(after[1]) + 1) * len(keys))
    states = []
    for _, copies, _ in observations:
        states.append([tuple(copy.get(role, {}).get(region, -1) + 1 for role, region in keys)
                       for copy in copies.values()])
    # Missing, cold and hit regions remain distinct when pairing the copies.
    matching = compiled_hit_state_matching(*states)
    if matching is None:
        return None
    return dict(file=name, kind='retained-compiled-scope-window', declaration=declaration,
                pairs=[list(pair) for pair in zip(before[0], after[0], strict=True)],
                roots=[list(before[1]), list(after[1])], instance_matching=matching)


def retained_aur_pgp_initialization(name, sides, indexes, work):
    return retained_compiled_scope_window(name, sides, indexes, work,
                                          'create_scoped_pgp_home', aur_pgp_initialization_window)


def retained_aur_reviewed_source(name, sides, indexes, work):
    return retained_compiled_scope_window(name, sides, indexes, work,
        'capture', reviewed_source_completion_window, callback_depth=0, inherent_type='ReviewedSource')


def retained_aur_reviewed_source_text(name, sides, indexes, work):
    return retained_compiled_scope_window(name, sides, indexes, work,
        'text', reviewed_source_text_window, callback_depth=0, inherent_type='ReviewedSource')


def retained_aur_containment_guard(name, sides, indexes, work):
    return retained_compiled_scope_window(name, sides, indexes, work, 'contained_aur_symlink_target',
                                          aur_containment_guard_window, callback_depth=0)


def retained_aur_rollback_checkout(name, sides, indexes, work):
    return retained_compiled_scope_window(name, sides, indexes, work, 'begin_rollback_worktree',
                                          aur_rollback_checkout_window, callback_depth=0, inherent_type='AurClient')


def retained_aur_hook_preview_record(name, sides, indexes, work):
    return retained_compiled_scope_window(name, sides, indexes, work, 'declared_install_hook_previews_render_every_declared_script',
                                          aur_hook_preview_record_window, callback_depth=0, test_module=True)


def retained_aur_hook_review_record(name, sides, indexes, work):
    return retained_compiled_scope_window(name, sides, indexes, work, 'install_hook_review_fails_closed_and_preserves_long_lines',
                                          aur_hook_review_record_window, callback_depth=0, test_module=True)


def retained_aur_archive_selection(name, sides, indexes, work):
    return retained_compiled_scope_window(name, sides, indexes, work, 'authorize_archives',
                                          aur_archive_selection_window, callback_depth=1, inherent_type='AurClient')


def cold_aur_dispatch_slots(source, declaration, modern):
    primary = declaration == 'install_package_outputs'
    archives = '&archives' if primary else '&dep_packages'
    if modern:
        archives = f'std::slice::from_ref({archives})'
    indent = ' ' * (8 if primary else 12)
    sudo = 'sudoloop.as_ref()' if primary else 'sudoloop'
    callee = 'Self::install_built_packages'
    dispatch = f'{indent}{callee}({archives}, {sudo}).await?;'
    if primary:
        window = [
            '        let archives = self',
            '            .install_authorized_package_outputs(authorized, sudoloop.as_ref())',
            '            .await?;',
            '        crate::cli::modern_ui::print_info(&format!("Installing {output_names}"));',
            dispatch,
            '        crate::cli::modern_ui::print_success(&format!("Installed {output_names}"));',
        ]
    else:
        window = [
            '            let dep_packages = self',
            '                .build_only(&dep, &mut dependency_builds, sudoloop)',
            '                .await?;', dispatch,
            '            crate::cli::modern_ui::print_success(&format!("Installed dependency: {dep}"));',
        ]
    selected = retained_source_window(source, window, [window.index(dispatch)])
    if selected is None:
        return None
    first = len(indent) + 1
    await_error = dispatch.index('?') + 1
    arg_start = first + len(callee) + 1
    arg_stop = arg_start + len(archives)
    cols = [(first, first + len(callee)), (first, await_error), (arg_start, arg_stop)]
    if primary:
        cols.append((arg_stop + 2, arg_stop + 2 + len('sudoloop')))
    cols.append((await_error, await_error + 1))
    return selected[1][0], cols


def retained_cold_aur_dispatch(name, sides, indexes, work):
    """Keep the measured cold AUR install calls after switching their typed input."""
    receipts = []
    for declaration in ('install_package_outputs', 'install_authorized_package_outputs'):
        observations = []
        for modern, ((source, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
            code, rows = inventory[:2]
            _construct_charge(work, len(rows))
            wrapper = tuple(f'pub ( crate ) async fn {declaration} ('.split())
            methods = [row for row in rows if row['kind'] == 'fn'
                       and row['header'][:len(wrapper)] == wrapper]
            if len(methods) != 1:
                break
            method, = methods
            first, last = code.region(method['opening'], method['end'])[0::2]
            selected = cold_aur_dispatch_slots(source[first:last], declaration, modern)
            if selected is None:
                break
            offset, cols = selected
            line = first + offset
            if counts.get(line) != 0:
                break
            owners = compiled_owners_in_range(index, name, line, line, work, declaration)
            _construct_charge(work, sum(len(o['name']) + len(o['regions']) for o in owners))
            marker = code.region(method['opening'], method['opening'])
            candidates = []
            expected = [[line, start, line, end, 0, 0, 0, 0] for start, end in cols]
            for owner in owners:
                raw = [r for r in owner['regions'] if r[0] <= line <= r[2]]
                if not raw:
                    continue
                shape = nominal_method_path(owner['name'])
                if (shape is None or shape.kind != 'M' or shape.namespace != _AUR_CLIENT_NAMESPACE
                        or shape.self_type != ('type', _AUR_CLIENT_NAMESPACE, ('AurClient', ''))
                        or shape.method != (declaration, '') or shape.callbacks != ('',)
                        or index.name_counts[owner['name']] != 1 or owner.get('branches')
                        or owner.get('mcdc_records') or len(owner['filenames']) != 1
                        or index.files.get(owner['filenames'][0]) != name or raw != expected
                        or owner['regions'][0] != [*marker, owner['count'], 0, 0, 0]):
                    break
                candidates.append(owner['name'])
            else:
                if 1 <= len(candidates) <= 8:
                    observations.append((line, candidates))
                continue
            break
        if len(observations) == 2 and len(observations[0][1]) == len(observations[1][1]):
            receipts.append(dict(declaration=declaration,
                pair=[result[0] for result in observations], owners=[result[1] for result in observations]))
    if not receipts:
        return None
    return dict(file=name, kind='retained-cold-aur-dispatch',
                pairs=[proof['pair'] for proof in receipts], dispatches=receipts)


def retained_aur_cleanup_lock(name, sides, indexes, work):
    return retained_compiled_scope_window(name, sides, indexes, work, 'clean_all',
                                          aur_cleanup_lock_window, callback_depth=0, inherent_type='AurClient')


def retained_aur_fixture_index(name, sides, indexes, work):
    return retained_compiled_scope_window(name, sides, indexes, work, 'index',
        aur_fixture_index_window, callback_depth=0, inherent_type='S72Fixture', test_module=True)


def retained_aur_srcinfo_epoch_fixture(name, sides, indexes, work):
    return retained_compiled_scope_window(name, sides, indexes, work, 'srcinfo_version_extracts_pkgver_pkgrel',
        aur_srcinfo_epoch_fixture_window, callback_depth=0, test_module=True)


def retained_pacman_cache_namespace_fixture(name, sides, indexes, work):
    return retained_compiled_scope_window(name, sides, indexes, work, 'sync_identity_cache_uses_versioned_namespace',
        pacman_cache_namespace_fixture_window, callback_depth=0, test_module=True)


def retained_pacman_provider_iteration(name, sides, indexes, work):
    return retained_compiled_scope_window(name, sides, indexes, work, 'compute_required_names',
        pacman_provider_iteration_window, callback_depth=0, signatures=_PACMAN_REQUIRED_NAMES_SIGNATURES)


def retained_pacman_provision_insertion(name, sides, indexes, work):
    """Keep direct provider insertion and identify older loop-delimiter paint."""
    observations = []
    for modern, ((source, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
        code, rows = inventory[:2]
        _construct_charge(work, len(rows))
        functions = [row for row in rows if row['kind'] == 'fn'
                     and row['header'] == _PACMAN_REQUIRED_NAMES_SIGNATURES[modern]
                     and code.parents[row['opening']] is None]
        if len(functions) != 1:
            return None
        function, = functions
        first, last = code.region(function['opening'], function['end'])[0::2]
        validation = [
            '            let relation = health_relation(provide)?;', '            anyhow::ensure!(',
            '                matches!(relation.operator, "" | "="),',
            '                "Unsupported provision {provide} declared by {name}"', '            );',
        ] if modern else []
        argument = 'relation.name' if modern else 'dependency_base_name(provide)'
        values = '(name, relation)' if modern else 'name'
        window = [
            '    for (name, pkg) in packages {', '        for provide in &pkg.provides {', *validation,
            '            providers', f'                .entry({argument})', '                .or_default()',
            f'                .push({values});', '        }', '    }',
        ]
        selected = retained_source_window(source[first:last], window,
                                          [2 + len(validation), 4 + len(validation), 6 + len(validation)])
        if selected is None:
            return None
        entry, default, closing = (line + first for line in selected[1])
        syntax = [(entry, 13, entry, 22), (entry, 13, default, 30)]
        inherited = (entry - 1, 38, closing, 10)
        spans = syntax if modern else [inherited, *syntax]
        owners = compiled_owners_in_range(index, name, entry, closing, work, 'compute_required_names')
        observed = []
        for owner in owners:
            symbol = owner['name']
            _construct_charge(work, len(symbol) + len(owner['regions']))
            raw = [row for row in owner['regions'] if any(row[0] <= line <= row[2]
                   for line in (entry, default, closing))]
            if not raw:
                continue
            shape = plain_rust_function_symbol(symbol)
            if (shape is None or shape.identifiers != (
                    'omg_lib', 'package_managers', 'pacman_db', 'db', 'compute_required_names')
                    or len(owner['filenames']) != 1 or index.files.get(owner['filenames'][0]) != name
                    or index.name_counts[symbol] != 1 or owner.get('branches') or owner.get('mcdc_records')
                    or [tuple(row[:4]) for row in raw] != spans
                    or any(row[5:] != [0, 0, 0] or not 0 <= row[4] < COUNTER_LIMIT for row in raw)
                    or len({row[4] for row in raw}) != 1):
                return None
            observed.append((symbol, raw[0][4]))
        total = sum(hits for _, hits in observed)
        if (not observed or total <= 0 or counts.get(entry) != total or counts.get(default) != total
                or counts.get(closing) != (None if modern else total)):
            return None
        observations.append(((entry, default), closing, observed))
    before, after = observations
    matching = compiled_hit_state_matching(*[[[int(hits > 0)] for _, hits in cohort[2]]
                                            for cohort in observations])
    if matching is None:
        return None
    return dict(file=name, kind='retained-pacman-provision-insertion',
                pairs=[list(pair) for pair in zip(before[0], after[0], strict=True)],
                retired_base_paint=[before[1]], owners=[before[2], after[2]], instance_matching=matching)


def retained_aur_metadata_fixture(name, sides, indexes, work):
    return retained_compiled_scope_window(name, sides, indexes, work, 'published_metadata_generation_is_coherent_and_fresh',
                                          metadata_publication_fixture_window, callback_depth=0, test_module=True)


def retained_pacman_local_descriptor(name, sides, indexes, work):
    return retained_compiled_scope_window(name, sides, indexes, work, 'parse_local_desc_manual',
                                          pacman_local_descriptor_window, callback_depth=0)


def retained_pi_constructor(name, sides, indexes, work):
    return retained_compiled_scope_window(name, sides, indexes, work, 'new', pi_constructor_window,
                                          callback_depth=0, inherent_type='PiManager')


def retained_pi_validation(name, sides, indexes, work):
    """Follow the old launcher check's successful continuation into the returned executable."""
    declaration = 'validate_pi_install'
    windows = (
        ['    if !launcher_target.starts_with(&canonical_prefix) || !launcher_target.is_file() {',
         '        anyhow::bail!(', '            "Pi launcher escapes its installation prefix: {}",',
         '            launcher.display()', '        );', '    }', '    Ok(())', '}'],
        ['    ensure!(', '        entrypoint.starts_with(package.canonicalize()?),',
         '        "Pi executable escapes the selected package"', '    );', '    ensure!(',
         '        fs::metadata(&entrypoint)?.is_file(),', '        "Pi executable is not a regular file"',
         '    );', '    Ok(entrypoint', '        .strip_prefix(prefix.canonicalize()?)?', '        .to_path_buf())', '}'],
    )
    observations = []
    for modern, ((source, inventory, counts), index) in enumerate(zip(sides, indexes, strict=True)):
        code, rows = inventory[:2]
        parameter, output = ('version', 'PathBuf') if modern else ('expected_version', '( )')
        signature = tuple(f'fn {declaration} ( prefix : & Path , {parameter} : & str ) -> Result < {output} >'.split())
        _construct_charge(work, len(rows))
        functions = [row for row in rows if row['kind'] == 'fn' and row['header'] == signature
                     and code.parents[row['opening']] is None]
        if len(functions) != 1:
            return None
        function, = functions
        first, last = code.region(function['opening'], function['end'])[0::2]
        _construct_charge(work, last - first + 1)
        offsets = [10] if modern else [5, 6]
        window = retained_source_window(source[first:last], windows[modern], offsets)
        if window is None or first + window[0] + len(windows[modern]) != last:
            return None
        lines = [first + offset for offset in window[1]]
        spans = ([(lines[0], 10, lines[0], 21)] if modern else
                 [(lines[0], 5, lines[0], 6), (lines[1], 5, lines[1], 11)])
        owners = compiled_owners_in_range(index, name, lines[0], lines[-1], work, declaration)
        observed = []
        for owner in owners:
            symbol = owner['name']
            _construct_charge(work, len(symbol) + len(owner['regions']) * len(lines))
            raw = [row for row in owner['regions'] if any(row[0] <= line <= row[2] for line in lines)]
            shape = plain_rust_function_symbol(symbol)
            root = shape is not None and shape.identifiers == ('omg_lib', 'runtimes', 'pi', declaration)
            if not raw and not root:
                continue
            if (not root or index.name_counts[symbol] != 1 or len(owner['filenames']) != 1
                    or index.files.get(owner['filenames'][0]) != name or owner.get('branches')
                    or owner.get('mcdc_records') or [tuple(row[:4]) for row in raw] != spans
                    or any(row[5:] != [0, 0, 0] or not 0 <= row[4] <= owner['count'] < COUNTER_LIMIT for row in raw)
                    or len({row[4] for row in raw}) != 1):
                return None
            observed.append((symbol, raw[0][4]))
        total = sum(hits for _, hits in observed)
        if not 1 <= len(observed) <= 8 or total <= 0 or any(counts.get(line) != total for line in lines):
            return None
        observations.append((lines[0], observed))
    before, after = observations
    matching = compiled_hit_state_matching(*[[[int(hits > 0)] for _, hits in rows] for _, rows in observations])
    if matching is None:
        return None
    return dict(file=name, kind='retained-pi-validation', pairs=[[before[0], after[0]]],
                owners=[before[1], after[1]], instance_matching=matching)


def retained_runtime_archive_extraction(name, sides, indexes, work):
    forward = [
        'pub(crate) async fn extract_tar_gz(',
        '    archive_path: &Path,', '    dest_dir: &Path,', '    strip_components: usize,',
        ') -> Result<()> {', '    extract_tar_gz_with_budget(',
        '        archive_path,', '        dest_dir,', '        strip_components,',
        '        MAX_DECOMPRESSED_BYTES,', '    )', '    .await', '}',
    ]
    _construct_charge(work, len(sides[1][0]))
    if retained_source_window(sides[1][0], forward, [0]) is None:
        return None
    return retained_compiled_scope_window(name, sides, indexes, work, 'extract_tar_gz',
        runtime_archive_extract_window, callback_depth=3, signatures=_RUNTIME_ARCHIVE_EXTRACT_SIGNATURES,
        modern_declaration='extract_tar_gz_with_budget')


def retained_runtime_copy_completion(name, sides, indexes, work):
    return retained_compiled_scope_window(name, sides, indexes, work, 'copy_regular_tree',
        runtime_copy_completion_window, callback_depth=0, signatures=_RUNTIME_COPY_SIGNATURES)


def retained_rust_incremental_fixture(name, sides, indexes, work):
    return retained_compiled_scope_window(name, sides, indexes, work, 'incremental_updates_fixture',
        rust_incremental_fixture_window, callback_depth=1, test_module=True)


def retained_node_refusal_fixture(name, sides, indexes, work):
    return retained_compiled_scope_window(name, sides, indexes, work, 'assert_node_candidate_refused',
                                          node_refusal_fixture_window, callback_depth=0, test_module=True)


def retained_pacman_sync_catalog_iteration(name, sides, indexes, work):
    return retained_compiled_scope_window(name, sides, indexes, work, 'load_sync_packages',
        pacman_sync_catalog_window, callback_depth=0, signatures=_PACMAN_SYNC_CATALOG_SIGNATURES)


def retained_pacman_cache_epoch(name, sides, indexes, work):
    return retained_compiled_scope_window(name, sides, indexes, work,
                                          'ensure_local_cache_loaded', cache_epoch_guard_window)


def retained_pacman_upgrade_chain(name, sides, indexes, work):
    return retained_compiled_scope_window(name, sides, indexes, work,
                                          'check_updates_cached', pacman_upgrade_chain_window, callback_depth=2)

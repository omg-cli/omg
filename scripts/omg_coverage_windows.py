"""Exact before/after Rust snippets for narrowly defined coverage migrations.

A match only selects candidate lines. The gate separately verifies compiler
ownership and hit states before retaining any line.
"""


def cache_epoch_guard_window(source, modern):
    cache_name = 'LOCAL_CACHE_NAME' if modern else '"local_db_source_v1"'
    diagnostic = 'Local package database' if modern else 'Installed packages'
    hook = ['        #[cfg(test)]', '        AFTER_LOCAL_PARSE.with(|hook| {',
            '            if let Some(hook) = hook.borrow_mut().take() {',
            '                hook();', '            }', '        });'] if modern else []
    window = [f'    ensure_cache_loaded(&LOCAL_DB_CACHE, {cache_name}, current_epoch, || {{',
              '        let packages = parse_local_db(local_dir)?;',
              *hook,
              '        anyhow::ensure!(',
              '            current_epoch == LocalDbEpoch::from_local_dir(local_dir)?,',
              f'            "{diagnostic} changed while loading; retry the operation"',
              '        );', '        Ok(packages)', '    })?;']
    return retained_source_window(source, window, [1, 2 + len(hook), 3 + len(hook), len(window) - 2, len(window) - 1])


def aur_pgp_initialization_window(source, modern):
    permissions = ['        .permissions(std::fs::Permissions::from_mode(0o700))'] if modern else []
    window = ['    std::fs::create_dir_all(cache_dir).with_context(|| {', '        format!(',
              '            "Failed to create AUR cache directory: {}",',
              '            cache_dir.display()', '        )', '    })?;',
              '    let build_keyring = tempfile::Builder::new()', '        .prefix("aur-pgp-")',
              *permissions,
              '        .tempdir_in(cache_dir)',
              '        .context("Failed to create package-scoped AUR PGP keyring")?;']
    return retained_source_window(source, window,
                                  [0, 1, 3, 5, 6, 7, len(window) - 2, len(window) - 1])


def reviewed_source_completion_window(source, modern):
    cache = ['            parsed_srcinfo: OnceLock::new(),'] if modern else []
    return retained_source_window(source,
        ['        Ok(Self {', '            files,', '            digest: hex::encode(hash.finalize()),',
         *cache, '        })', '    }'], [0, 1, 2])


def reviewed_source_text_window(source, modern):
    display = 'review_path(path)' if modern else 'path.display()'
    return retained_source_window(source,
        ['        let bytes = self', '            .files', '            .get(path)',
         f'            .with_context(|| format!("Unreviewed AUR input: {{}}", {display}))?;',
         '        Ok(std::str::from_utf8(bytes)?)', '    }'], [0, 1, 2, 4])


def aur_containment_guard_window(source, modern):
    def diagnostic(indent, message):
        prefix = ' ' * indent
        if modern:
            return [f'{prefix}"AUR source symlink {message}: {{link_display}} -> {{target_display}}"']
        return [f'{prefix}"AUR source symlink {message}: {{}} -> {{}}",',
                prefix + 'link_path.display(),', prefix + 'target.display()']

    window = [
        '            std::path::Component::ParentDir => {',
        '                anyhow::ensure!(',
        '                    resolved.starts_with(root) && resolved != root && resolved.pop(),',
        *diagnostic(20, 'escapes the checkout'), '                );', '            }',
        '            std::path::Component::RootDir | std::path::Component::Prefix(_) => {',
        '                anyhow::bail!(', *diagnostic(20, 'must be relative'), '                );',
        '            }', '        }', '    }', '    anyhow::ensure!(',
        '        resolved.starts_with(root) && resolved != root,',
        *diagnostic(8, 'escapes the checkout'), '    );',
        '    let canonical_root = root.canonicalize()?;',
        '    let canonical_target = link_path', '        .canonicalize()',
        '        .context("AUR source symlink must resolve to a reviewed checkout entry")?;',
        '    anyhow::ensure!(',
        '        canonical_target.starts_with(&canonical_root) && canonical_target != canonical_root,',
        *diagnostic(8, 'escapes the checkout'), '    );', '    Ok(())', '}',
    ]
    selected = [at for at, line in enumerate(window) if line.lstrip().startswith(
        ('anyhow::', 'resolved.starts_with', 'canonical_target.starts_with'))]
    return retained_source_window(source, window, selected)


def aur_rollback_checkout_window(source, modern):
    permissions = ['            .permissions(std::fs::Permissions::from_mode(0o700))'] if modern else []
    window = ['        tempfile::Builder::new()', '            .prefix(&format!("{base}-"))',
              *permissions, '            .tempdir_in(work)',
              '            .context("Failed to create owned AUR rollback checkout")', '    }']
    return retained_source_window(source, window, [0, 1, len(window) - 3, len(window) - 2])


def aur_hook_review_record_window(source, modern, *, complete=False):
    cache = ['            parsed_srcinfo: OnceLock::new(),'] if modern else []
    if complete:
        initializer = ['        let source = ReviewedSource {', '            files,', '            digest: String::new(),']
        return retained_source_window(source, [*initializer, *cache, '        };'], [0, 1, 2])
    initializer = ['        let mut source = ReviewedSource {',
                   '            files: std::collections::BTreeMap::from([(',
                   '                PathBuf::from(".SRCINFO"),',
                   '                b"install = demo.install\\n".to_vec(),',
                   '            )]),', '            digest: String::new(),']
    return retained_source_window(source, [*initializer, *cache, '        };'], [0, 1, 2, 3, 5])


def aur_hook_preview_record_window(source, modern):
    return aur_hook_review_record_window(source, modern, complete=True)


def aur_archive_selection_window(source, modern):
    version = 'srcinfo_version' if modern else 'Self::srcinfo_version'
    window = [
        '        let srcinfo = source.text(Path::new(".SRCINFO"))?;',
        '        let expected_version =',
        f'            {version}(srcinfo).context("Missing reviewed package version")?;',
        '        anyhow::ensure!(',
        '            Self::srcinfo_pkgbase(srcinfo) == Some(base)',
        '                && paths.len() == outputs.len()',
        '                && !paths.is_empty(),',
        '            "AUR output set/base does not match reviewed source"', '        );',
        '        let pkgbuild = source.text(Path::new("PKGBUILD"))?;',
        '        // VCS recipes intentionally calculate pkgver during build. A changed',
        '        // version still cannot change output names/base or approved root hooks.',
        '        let dynamic_version = fresh', '            && pkgbuild.lines().any(|line| {',
        '                line.trim_start().starts_with("pkgver()")',
        '                    || line.trim_start().starts_with("pkgver ()")', '            });',
        '        let architecture_metadata = alpm_srcinfo::SourceInfoV1::from_string(srcinfo);',
        '        paths', '            .iter()', '            .zip(outputs)',
        '            .map(|(path, output)| {',
    ]
    start = retained_source_window(source, window, [1, 18, 19, 20])
    result = retained_source_window(source, ['                Ok(snapshot)', '            })',
                                            '            .collect()', '    }'], [2])
    if start is None or result is None or start[0] >= result[0]:
        return None
    return start[0], [*start[1], *result[1]]


def aur_cleanup_lock_window(source, modern):
    acquisition = (['        let _lifecycle_guard = BuildLifecycleLease::try_exclusive(self.open_lifecycle_lock()?)']
                   if modern else ['        let lifecycle_guard = self.open_lifecycle_lock()?;',
                                   '        lifecycle_guard', '            .try_lock()'])
    return retained_source_window(source,
        [*acquisition,
         '            .context("Cannot clean AUR cache: a build or another cleanup may be active")?;',
         '        if self.build_dir.exists() {'], [len(acquisition)])


def aur_fixture_index_window(source, modern):
    publication = (['            publish_test_metadata(&archive)?;'] if modern else
                   ['            crate::package_managers::aur_index::build_index(&archive, &index_path())?;'])
    freshness = ('open_fresh_metadata_index(Duration::from_hours(1))?.is_some()' if modern else
                 'metadata_index_is_fresh(&archive, &index_path(), Duration::from_hours(1))')
    return retained_source_window(source,
        [*publication, '            anyhow::ensure!(', f'                {freshness},',
         '                "fixture index must actually be fresh and coherent"', '            );', '            Ok(())'],
        [1])


def aur_srcinfo_epoch_fixture_window(source, modern):
    version = 'srcinfo_version' if modern else 'AurClient::srcinfo_version'
    return retained_source_window(source,
        ['        assert_eq!(',
         f'            {version}("pkgver = 1.0~rc1\\npkgrel = 3\\nepoch = 2"),',
         '            Some("2:1.0~rc1-3".to_string())', '        );', '    }'], [0])


def pacman_cache_namespace_fixture_window(source, modern):
    legacy = '        fs::write(directory.path().join("sync_db.bin"), b"legacy cache")?;'
    previous = [
        '        fs::write(',
        '            directory.path().join("sync_db_source_v4.bin"),',
        '            b"older derived cache",',
    ] if modern else []
    cache_name = 'format!("{SYNC_CACHE_NAME}.bin")' if modern else '"sync_db_source_v1.bin"'
    lookup = 'SYNC_CACHE_NAME' if modern else '"sync_db_source_v1"'
    current = ['        fs::write(', f'            directory.path().join({cache_name}),',
               '            bitcode::serialize(&cache)?,', '        )?;',
               f'        let decoded: DbCache = load_cache_from_disk_in(directory.path(), {lookup})?;',
               '        assert_eq!(decoded.last_modified, cache.last_modified);']
    endings = (['        )?;'],
               ['        )', '        .expect("write the previous cache namespace sentinel");']) if modern else ([],)
    for ending in endings:
        start = [legacy, *previous, *ending]
        selected = retained_source_window(source, [*start, *current], [len(start), len(start) + 2])
        if selected is not None:
            return selected
    return None


def pacman_provider_iteration_window(source, modern):
    if modern:
        window = [
            '            if let Some(candidates) = providers.get(relation.name) {',
            '                required.extend(', '                    candidates', '                        .iter()',
            '                        .filter(|(owner, provided)| {',
            '                            *owner != pkg.name && relation.accepts(provided.version)',
            '                        })', '                        .map(|(owner, _)| (*owner).to_owned()),',
            '                );', '            }',
        ]
    else:
        window = [
            '        for depend in &pkg.depends {',
            '            let target = dependency_base_name(depend);',
            '            if target == pkg.name {', '                continue;', '            }',
            '            if packages.contains_key(target) {',
            '                required.insert(target.to_owned());', '            }',
            '            if let Some(provider_names) = providers.get(target) {',
            '                required.extend(', '                    provider_names', '                        .iter()',
            '                        .filter(|provider| **provider != pkg.name)',
            '                        .map(|provider| (*provider).to_owned()),',
            '                );', '            }',
        ]
    selected = window.index('                required.extend(')
    return retained_source_window(source, window, [selected, selected + 2])


_PACMAN_REQUIRED_NAMES_SIGNATURES = (
    tuple('fn compute_required_names ( packages : & HashMap < String , LocalDbPackage > , )'
          ' -> std :: collections :: HashSet < String >'.split()),
    tuple('fn compute_required_names ( packages : & HashMap < String , LocalDbPackage > , )'
          ' -> Result < std :: collections :: HashSet < String > >'.split()),
)


def metadata_publication_fixture_window(source, modern):
    archive = ('read_metadata_archive(File::open(&archive).unwrap())' if modern else
               'read_metadata_archive(&archive)')
    freshness = (['            open_fresh_metadata_index_at(&location, Duration::from_mins(1))',
                  '                .unwrap()', '                .is_some(),'] if modern else
                 ['            metadata_index_is_fresh(&archive, &index, Duration::from_mins(1)),'])
    return retained_source_window(source,
        ['        assert_eq!(std::fs::read(&archive).unwrap(), json);',
         '        assert_eq!(', f'            {archive}.unwrap()[0].name,',
         '            "aur-helper",', '            "the published archive must be the validated bytes"',
         '        );', '        assert!(', *freshness,
         '            "a just-published generation must be coherent and fresh"', '        );'],
        [0, 1, 6])


def pacman_local_descriptor_window(source, modern):
    old_fields = ('name', 'version: require_package_version(&version)?', 'desc', 'install_date',
                  'licenses', 'explicit', 'depends', 'optdepends', 'provides')
    fields = [*old_fields]
    if modern:
        fields[4:5] = ['url', 'size', 'licenses', 'groups']
    window = ['    Ok(LocalDbPackage {', *(f'        {field},' for field in fields), '    })', '}']
    return retained_source_window(source, window, [at + 1 for at, field in enumerate(fields) if field in old_fields])


def pi_constructor_window(source, modern):
    setup = (['            advisories: Arc::new(VulnerabilityScanner::new()),',
              '            security: RuntimeSecurity::default(),'] if modern else
             ['            npm: PathBuf::from("npm"),'])
    return retained_source_window(source,
        ['        Self {', '            versions_dir: super::DATA_DIR.join("versions/pi"),',
         *setup, '        }', '    }'], [1])


def node_refusal_fixture_window(source, modern):
    setup = ['            security: crate::runtimes::security::RuntimeSecurity::fixture(),'] if modern else []
    previous = ['        crate::runtimes::security::fixture_bind_candidate(', '            "node",',
                '            "20.0.0",', '            &manager.versions_dir.join("20.0.0"),',
                '            &manager.versions_dir.join("20.0.0"),', '        )',
                '        .context("Bind previous Node refusal-control runtime")?;'] if modern else []
    window = ['        let directory = tempfile::tempdir()?;', '        let manager = NodeManager {',
              *setup, '            versions_dir: directory.path().to_path_buf(),',
              '            client: download_client(),', '        };',
              '        let previous = directory.path().join("20.0.0");',
              '        write_node_probe(&previous, "printf \'v20.0.0\\\\n\'", true)?;',
              *previous, '        manager.use_version("20.0.0")?;']
    return retained_source_window(source, window,
                                  [1, 2 + len(setup), 3 + len(setup), len(window) - 1])


def pacman_sync_catalog_window(source, modern):
    if modern:
        window = ['    Ok(config', '        .repos', '        .par_iter()', '        .map(|repo| {',
                  '            let path = available', '                .get(&repo.name)', '                .cloned()',
                  '                .unwrap_or_else(|| sync_dir.join(format!("{}.db", repo.name)));',
                  '            RepositoryPackages {', '                name: repo.name.clone(),',
                  '                usage: repo.usage,', '                packages: parse_sync_db(&path, &repo.name)',
                  '                    .map_err(|error| format!("{}: {error:#}", path.display())),', '            }',
                  '        })', '        .collect())']
        return retained_source_window(source, window, [2])
    window = ['    let db_paths = collect_sync_db_paths(sync_dir)?;',
              '    let parsed: Vec<HashMap<String, SyncDbPackage>> = db_paths', '        .par_iter()',
              '        .map(|(path, name)| {', '            parse_sync_db(path, name)',
              '                .with_context(|| format!("Failed to parse database: {} ({})", path.display(), name))',
              '        })', '        .collect::<Result<Vec<_>>>()?;']
    return retained_source_window(source, window, [2])


_PACMAN_SYNC_CATALOG_SIGNATURES = (
    tuple('fn load_sync_packages ( sync_dir : & Path ) -> Result < HashMap < String , SyncDbPackage > >'.split()),
    tuple('fn load_sync_packages ( sync_dir : & Path ) -> Result < Vec < RepositoryPackages > >'.split()),
)


def runtime_archive_extract_window(source, modern):
    extract = (['        let result = extract_component_tar_gz(&archive_path, &dest_dir, max_bytes, &select);']
               if modern else ['        let result =',
                               '            extract_component_tar_gz(&archive_path, &dest_dir, MAX_DECOMPRESSED_BYTES, &select);'])
    window = ['    let archive_path = archive_path.to_path_buf();', '    let dest_dir = dest_dir.to_path_buf();', '',
              '    tokio::task::spawn_blocking(move || {',
              '        let select = |path: &Path| -> Result<Option<PathBuf>> {',
              '            stripped_archive_path(path, strip_components)', '        };',
              '        let task = extract_task(&archive_path);', *extract, '        task.finish(Outcome::Done);',
              '        result', '    })', '    .await?', '}']
    return retained_source_window(source, window, [0, 1, 3, 4, 5, 6, 7])


_RUNTIME_ARCHIVE_EXTRACT_SIGNATURES = (
    tuple('pub ( crate ) async fn extract_tar_gz ( archive_path : & Path , dest_dir : & Path , '
          'strip_components : usize , ) -> Result < ( ) >'.split()),
    tuple('pub ( crate ) async fn extract_tar_gz_with_budget ( archive_path : & Path , dest_dir : & Path , '
          'strip_components : usize , max_bytes : u64 , ) -> Result < ( ) >'.split()),
)


def runtime_copy_completion_window(source, modern):
    preserve = ', preserve_directory_modes' if modern else ''
    window = ['    fs::create_dir_all(dest)',
              '        .with_context(|| format!("Failed to create destination directory: {}", dest.display()))?;',
              f'    copy_regular_tree_contents(src, dest{preserve})', '}']
    return retained_source_window(source, window, [3])


_RUNTIME_COPY_SIGNATURES = (
    tuple('pub ( crate ) fn copy_regular_tree ( src : & Path , dest : & Path ) -> Result < ( ) >'.split()),
    tuple('pub ( crate ) fn copy_regular_tree ( src : & Path , dest : & Path , preserve_directory_modes : bool , '
          ') -> Result < ( ) >'.split()),
)


def rust_incremental_fixture_window(source, modern):
    extra = ', false' if modern else ''
    case = 'installed, candidate, tampered, compatible' if modern else 'installed, candidate, compatible'
    matrix = [
        f'        for ({case}) in [', '            (',
        '                Some("1.95.0-nightly (aaaa 2026-01-01)"),',
        '                "1.95.0-nightly (bbbb 2026-01-02)",',
        *(['                false,'] if modern else []), '                false,', '            ),',
        f'            (Some("1.93.1"), "1.94.0"{extra}, false),',
        f'            (None, "1.93.1"{extra}, false),', f'            (Some(""), ""{extra}, false),',
        f'            (Some("1.93.1"), "1.93.1"{extra}, true),',
        *(['            (Some("1.93.1"), "1.93.1", true, false),'] if modern else []), '        ] {',
    ]
    setup = [
        '            let versions = TempDir::new()?;', '            let manager = RustManager {',
        *(['                security: crate::runtimes::security::RuntimeSecurity::fixture(),'] if modern else []),
        '                versions_dir: versions.path().to_path_buf(),', '                client: download_client(),',
        '            };', '            let toolchain = RustToolchainSpec::parse("nightly")?;',
    ]
    cohort = retained_source_window(source, [*matrix, *setup],
        [len(matrix) + 1, len(matrix) + 2 + int(modern), len(matrix) + 3 + int(modern)])
    contains = (['                        .contains(if tampered {', '                            "reviewed base"',
                 '                        } else {', '                            "release identity"',
                 '                        })'] if modern else ['                        .contains("release identity")'])
    refusal = retained_source_window(source,
        ['            } else {', '                assert!(', '                    result',
         '                        .expect_err("incompatible identity")', '                        .to_string()',
         *contains, '                );'], [1, 2, 3, 4])
    if cohort is None or refusal is None or cohort[0] >= refusal[0]:
        return None
    return cohort[0], [*cohort[1], *refusal[1]]


def pacman_upgrade_chain_window(source, modern):
    local_policy = [
        '            if package_is_ignored(', '                &local_pkg.name,',
        '                &local_pkg.groups,', '                &ignored_packages,',
        '                &ignored_groups,', '            ) {',
        '                return None;', '            }',
    ] if modern else []
    sync_lookup = (['            sync_packages', '                .get(name.as_str())'] if modern else
                   ['            sync_cache', '                .packages', '                .get(name)'])
    sync_policy = [
        '                    !package_is_ignored(', '                        &sync_pkg.name,',
        '                        &sync_pkg.groups,', '                        &ignored_packages,',
        '                        &ignored_groups,', '                    )',
    ] if modern else [
        '                    !sync_package_is_ignored(sync_pkg, &ignored_packages, &ignored_groups)',
    ]
    outer = '        .filter_map(|(name, local_pkg)| {'
    slot = '                .filter(|sync_pkg| {'
    result = '        .map(|(name, local_pkg, sync_pkg)| {'
    tuple_map = '                .map(|sync_pkg| (name, local_pkg, sync_pkg))'
    record = '            CachedUpdate {'
    window = [outer, *local_policy, *sync_lookup, slot, *sync_policy, '                })', slot,
              '                    crate::package_managers::types::compare_versions(',
              '                        &local_pkg.version,', '                        &sync_pkg.version,',
              '                    ) == std::cmp::Ordering::Less', '                })', tuple_map,
              '        })', result, '            // Only clone once at the end', record,
              '                name: name.clone(),', '                old_version: local_pkg.version.clone(),',
              '                new_version: sync_pkg.version.clone(),', '                repo: sync_pkg.repo.clone(),',
              '            }', '        })', '        .collect();']
    selected = [at for at, line in enumerate(window) if line in (outer, slot, tuple_map, result, record)]
    return retained_source_window(source, window, selected)


def retained_source_window(source, window, selected):
    starts = [offset for offset, line in enumerate(source) if line == window[0]
              and source[offset:offset + len(window)] == window]
    if len(starts) != 1:
        return None
    offset, = starts
    return offset, [offset + ordinal + 1 for ordinal in selected]

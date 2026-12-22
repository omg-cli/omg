# Vendored `rust-apt` 0.11.3 FFI Soundness and Catalog-Order Patches

This directory holds the published `rust-apt` 0.11.3 crate, archive SHA-256
`6f3baa272fd784ce1a791ea2ef2f599fca23fbbbced7782a05c6f5007431ec79`
(upstream source revision `045d2a6cddca05e23f969c462ff429d248dd3932`), with
upstream license and files retained.

## Summary of Patches Over Upstream 0.11.3

1. **`apt-pkg-c/util.h` — Bounded version comparison & `_system` / `handle_str` guards**:
   - Copy both Rust version slices into NUL-terminated `std::string` values before
     calling `_system->VS->DoCmpVersion` (libapt-pkg 3.0.3 numeric fragment loops
     can read past the supplied end pointer on non-terminated slices).
   - Guard `_system && _system->VS` in `cmp_versions`, and guard `_system` in
     `apt_lock`, `apt_unlock`, `apt_lock_inner`, `apt_unlock_inner`, and
     `apt_is_locked` (re-initializing via `pkgInitSystem` where fallible).
   - Include `<cstddef>` explicitly and check `if (!str || *str == '\0')` in
     `handle_str` (replacing `strcmp`), plus add `safe_str` for nullable C strings.
2. **`apt-pkg-c/acquire.h` — Callback lifetime, null safety & ownership**:
   - Null-check `callback != nullptr` before every invocation in `AcqTextStatus`
     (`ReleaseInfoChanges`, `IMSHit`, `Fetch`, `Done`, `Fail`, `Start`, `Stop`,
     `Pulse`), null-check `Itm.Owner` in `AssignItemID`/`Fetch`, initialize
     `ID(1)` and `callback(nullptr)`, clear `callback` in `~AcqTextStatus()`, and
     provide `AcqCallbackResetGuard` to clear `callback` on scope exit (normal or
     exception) in `PkgCacheFile::update` and `PackageManager::get_archives`.
   - Null-check `this->ptr` and `ptr->CurrentItem` in `AcqWorker::{status,
     current_size, total_size, item}`, and return
     `std::make_unique<ItemDesc>(ptr->CurrentItem)` directly instead of a stale
     cached `item_desc` pointer.
   - Null-check `ptr` and `ptr->Owner` in `ItemDesc::owner()`.
   - Delete copy constructor and copy assignment on `PkgAcquire` (prevents
     double-free when `del == true`) and use `std::move(list)` in `uris()` and
     `workers()`.
3. **`apt-pkg-c/package.h` & `src/iterators/files.rs` — Iterator null guards & `record_location()`**:
   - Null- and `end()`-guard all 8 infallible `str` methods in `package.h`
     (`PrvIterator::name`, `VerIterator::{version, arch, source_name,
     source_version, multi_arch_type}`, `PkgIterator::{name, arch}`) via
     `safe_str`, returning `""` instead of invoking UB on a null C string.
   - Expose `VerFileIterator::record_offset()` (`apt-pkg-c/package.h`) and
     `VersionFile::record_location()` (`src/iterators/files.rs`) returning
     `(package_file().index(), record_offset())` so OMG can sort bulk record
     reads in file order and avoid backwards compressed-file seeks.
   - Use `std::move(list)` in `DepIterator::all_targets()`.
4. **`apt-pkg-c/cache.h`, `apt-pkg-c/pkgmanager.h`, & `apt-pkg-c/records.h` — Null/lifetime hardening**:
   - Initialize `pkgIndexFile* index = nullptr` and guard `!_system` in
     `PkgCacheFile::find_index`; guard null `ptr` in `IndexFile::{archive_uri,
     describe, is_trusted}` (failing closed with `""` / `false`) and in
     `SourceParser::{as_str, package, version, maintainer, section, end}`.
   - Add `~PackageManager()` (preventing `pkgPackageManager` leak), delete copy
     ctor/assignment, guard `_system != nullptr` in `PackageManager` constructor,
     null-check `pkgmanager` in all methods, guard `callback != nullptr` and
     attach `AcqCallbackResetGuard` in `PkgCacheFile::update` and
     `PackageManager::get_archives`, and fail closed with `std::runtime_error`
     when `acquire.Run(...) != pkgAcquire::Continue` without a queued APT error.
5. **`src/config.rs` & `src/util.rs` — Thread-safe `init_config_system()`**:
   - Serialize `init_config_system()` and `Config::reset()` under a process-wide
     `Mutex` so `Cache::new` still refreshes `_system` after `Dir::State::status`
     overrides without racing, and add `std::sync::Once`-guarded
     `init_config_system_once()` used by `util::cmp_versions` so concurrent
     version comparisons never race inside `pkgInitConfig` / `pkgInitSystem`
     (`free(): invalid pointer`).
6. **`src/progress.rs` — Panic-free `extern "Rust"` cxx callbacks**:
   - Implement `Drop` for `AcquireProgress<'_>` to clear the C++ callback pointer.
   - Guard `item.owner().is_null()` before dereferencing `UniquePtr<Item>`.
   - Replace `print!`, `println!`, `stdout().flush().unwrap()`, and
     `unreachable!()` inside `extern "Rust"` callbacks with fallible
     `let _ = write!/writeln!(stdout(), ...)` so broken pipes (`EPIPE`) cannot
     panic and abort across the `cxx` FFI boundary.
   - Remove the dead `work_string` allocation in `AptAcquireProgress::pulse`
     when `worker.item()` returns `Err`.

## Tracking & Removal Criteria

Tracked in https://github.com/omg-cli/omg/issues/481.

Remove this `[patch.crates-io]` override **only** when ALL of the following hold:
1. An upstream `rust-apt` release incorporates:
   - NUL-terminated version comparison (`cmp_versions`),
   - all C++ null-pointer, `_system`, `PkgAcquire`/`PackageManager` lifetime,
     and `AcqTextStatus` callback-reset guards listed above,
   - thread-safe `std::sync::Once`-guarded `init_config_system()`,
   - panic-free stdout I/O in `src/progress.rs` callbacks, and
   - `VersionFile::record_location()` (or an equivalent public file-index +
     record-offset API used by `src/package_managers/apt.rs`).
2. `tests/apt_version_ordering.rs` and the full Debian native test suite
   (`cargo test --no-default-features --features debian,pgp,license`) pass
   against that upstream release on every supported APT 6 / APT 7 CI baseline
   (do not accept an upgrade based on compilation alone).

//! Pure Rust Pacman Database Parser
//!
//! Direct parsing of `/var/lib/pacman/sync/*.db` and `/var/lib/pacman/local/`
//! without libalpm, backed by in-memory `RwLock` caches with `bitcode`
//! on-disk snapshots validated against directory metadata epochs.

mod db;

pub(crate) use db::{
    NativeLocalDbHealth, check_native_local_db_health, compile_package_patterns,
    get_potential_aur_package_records, parse_local_db, parse_sync_db_package, read_local_package,
    read_local_package_at,
};

#[cfg(test)]
pub(crate) use db::check_local_db_health;

pub use db::{
    AlpmCatalogEpoch, CachedUpdate, LocalDbEpoch, LocalDbPackage, SyncDbEpoch, SyncDbPackage,
    UnsatisfiedDependency, check_updates_cached, get_counts_fast, get_detailed_packages,
    get_explicit_count, get_local_package, get_sync_package, has_local_package, invalidate_caches,
    list_local_cached,
};

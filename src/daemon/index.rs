//! In-memory package index with string interning for the daemon.
//!
//! Provides O(1) package lookups and SIMD-accelerated substring search
//! for the daemon's hot path. Uses a string pool to deduplicate package
//! metadata and reduce memory allocations.

use std::sync::Arc;

use ahash::AHashMap;
use anyhow::Result;

use crate::daemon::protocol::{DetailedPackageInfo, PackageInfo, WirePackageSource};
use crate::package_managers::{PackageManager, SearchNameKind};

struct PackageBloomFilter {
    bits: Vec<u64>,
    num_bits: usize,
}

const MAX_BLOOM_BITS: usize = 64 * 1024 * 1024;

impl PackageBloomFilter {
    fn new(expected_items: usize) -> Self {
        let num_bits = expected_items.saturating_mul(8).clamp(4096, MAX_BLOOM_BITS);
        let num_words = num_bits.div_ceil(64);
        Self {
            bits: vec![0u64; num_words],
            num_bits,
        }
    }

    #[inline]
    fn hash_positions(&self, name: &str) -> [usize; 3] {
        use std::hash::{Hash, Hasher};
        let mut hasher = ahash::AHasher::default();
        name.hash(&mut hasher);
        let h1 = hasher.finish() as usize;
        let h2 = h1.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let h3 = h2.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        [h1 % self.num_bits, h2 % self.num_bits, h3 % self.num_bits]
    }

    fn insert(&mut self, name: &str) {
        for pos in self.hash_positions(name) {
            let word_idx = pos / 64;
            let bit_idx = pos % 64;
            self.bits[word_idx] |= 1u64 << bit_idx;
        }
    }

    #[inline]
    fn might_contain(&self, name: &str) -> bool {
        for pos in self.hash_positions(name) {
            let word_idx = pos / 64;
            let bit_idx = pos % 64;
            if self.bits[word_idx] & (1u64 << bit_idx) == 0 {
                return false;
            }
        }
        true
    }
}

/// String interner sharing each allocation between its pool and dedup map.
///
/// The returned handle indexes a flat vector, giving O(1), allocation-free
/// borrowed lookup.
#[derive(Default)]
struct StringPool {
    strings: Vec<Arc<str>>,
    dedup: AHashMap<Arc<str>, u32>,
}

impl StringPool {
    fn intern(&mut self, s: &str) -> u32 {
        if let Some(&handle) = self.dedup.get(s) {
            return handle;
        }
        let arc: Arc<str> = Arc::from(s);
        let handle = self.strings.len() as u32;
        self.strings.push(Arc::clone(&arc));
        self.dedup.insert(arc, handle);
        handle
    }

    #[inline]
    fn get(&self, handle: u32) -> &str {
        &self.strings[handle as usize]
    }

    #[inline]
    fn get_arc(&self, handle: u32) -> Arc<str> {
        Arc::clone(&self.strings[handle as usize])
    }

    /// Release the build-time deduplication map once the index is immutable.
    fn finish_building(&mut self) {
        self.dedup = AHashMap::new();
    }
}

/// Trigram index mapping 3-byte substrings to package indices.
///
/// At build time, extracts all trigrams from each lowercased package name and
/// description. At search time, intersects the posting lists of query trigrams
/// to produce a small candidate set, turning O(n) linear scan into O(k) where
/// k << n.
struct TrigramIndex {
    postings: AHashMap<[u8; 3], Vec<u32>>,
}

impl TrigramIndex {
    fn new(capacity: usize) -> Self {
        Self {
            postings: AHashMap::with_capacity(capacity),
        }
    }

    fn insert(&mut self, name_lower: &str, idx: u32) {
        for window in name_lower.as_bytes().windows(3) {
            let trigram = [window[0], window[1], window[2]];
            let posting = self.postings.entry(trigram).or_default();
            // Packages arrive in index order, so only the tail can duplicate idx.
            if posting.last() != Some(&idx) {
                posting.push(idx);
            }
        }
    }

    fn candidates(&self, query_lower: &str) -> Option<Vec<u32>> {
        let bytes = query_lower.as_bytes();
        if bytes.len() < 3 {
            return None;
        }
        if bytes.len() == 3 {
            let trigram = [bytes[0], bytes[1], bytes[2]];
            return Some(self.postings.get(&trigram).cloned().unwrap_or_default());
        }

        // Look up posting lists directly without allocating an intermediate
        // trigram vector; any missing trigram short-circuits immediately
        // (Rust Performance Book: Heap Allocations).
        let mut lists: Vec<&[u32]> = Vec::with_capacity(bytes.len() - 2);
        for window in bytes.windows(3) {
            let trigram = [window[0], window[1], window[2]];
            match self.postings.get(&trigram) {
                Some(posting) => lists.push(posting.as_slice()),
                None => return Some(Vec::new()),
            }
        }

        // Start from the shortest posting list and deduplicate repeated
        // trigrams by slice pointer (distinct posting Vecs have distinct buffers).
        lists.sort_unstable_by_key(|list| (list.len(), list.as_ptr()));
        lists.dedup_by_key(|list| list.as_ptr());
        let mut result = lists[0].to_vec();
        for posting in &lists[1..] {
            if result.is_empty() {
                break;
            }
            intersect_sorted_in_place(&mut result, posting);
        }
        Some(result)
    }
}

/// Intersect sorted `acc` in-place with sorted `other` in O(|acc| + |other|)
/// time and zero extra allocations.
fn intersect_sorted_in_place(acc: &mut Vec<u32>, other: &[u32]) {
    let mut i = 0;
    let mut j = 0;
    let mut write = 0;
    while i < acc.len() && j < other.len() {
        match acc[i].cmp(&other[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                acc[write] = acc[i];
                write += 1;
                i += 1;
                j += 1;
            }
        }
    }
    acc.truncate(write);
}

pub struct PackageIndex {
    name_kind: SearchNameKind,
    items: Vec<CompactPackageInfo>,
    /// Shared interned names aligned with `items` so `suggest()` avoids
    /// allocating a full `Vec<&str>` of every package name per query.
    names: Vec<Arc<str>>,
    pool: StringPool,
    name_to_idx: AHashMap<Arc<str>, usize>,
    bloom: PackageBloomFilter,
    trigrams: TrigramIndex,
    rpm_summary_aliases: AHashMap<usize, Vec<u32>>,
}

struct CompactPackageInfo {
    rpm_eligible: bool,
    name_offset: u32,
    name_lower_offset: u32,
    version_offset: u32,
    description_offset: u32,
    description_lower_offset: u32,
    url_offset: u32,
    size: u64,
    download_size: u64,
    repo_offset: u32,
    depends: Vec<String>,
    licenses: Vec<String>,
    source: WirePackageSource,
}

/// Descending scores prefer higher ranks, shorter names, then earlier rows.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct RelevanceScore {
    rank: u8,
    name_len_rev: usize,
    idx_rev: usize,
}

impl RelevanceScore {
    const EXACT_NAME_MATCH: u8 = 4;
    const PREFIX_MATCH: u8 = 3;
    const WORD_BOUNDARY_MATCH: u8 = 2;
    const SUBSTRING_MATCH: u8 = 1;
    const DESCRIPTION_ONLY: u8 = 0;

    fn new(rank: u8, name_len: usize, idx: usize) -> Self {
        Self {
            rank,
            name_len_rev: usize::MAX.saturating_sub(name_len),
            idx_rev: usize::MAX.saturating_sub(idx),
        }
    }
}

impl PackageIndex {
    fn with_capacity(capacity: usize, name_kind: SearchNameKind) -> Self {
        Self {
            name_kind,
            items: Vec::with_capacity(capacity),
            names: Vec::with_capacity(capacity),
            pool: StringPool::default(),
            name_to_idx: AHashMap::with_capacity(capacity),
            bloom: PackageBloomFilter::new(capacity),
            // Enable trigrams for both Literal and RpmIdentity so queries
            // >= 3 bytes prefilter candidates instead of linearly scanning the
            // full catalog (Rust Performance Book: Cache Locality / avoiding O(n) scans).
            trigrams: TrigramIndex::new(capacity),
            rpm_summary_aliases: AHashMap::new(),
        }
    }

    fn push(
        &mut self,
        name: &str,
        version: &str,
        description: &str,
        url: &str,
        size: u64,
        download_size: u64,
        repo: &str,
        depends: &[String],
        licenses: &[String],
    ) {
        let lowercase = |text: &str| {
            if self.name_kind == SearchNameKind::RpmIdentity {
                text.to_lowercase()
            } else {
                text.to_ascii_lowercase()
            }
        };
        let name_lower = lowercase(name);
        let description_lower = lowercase(description);
        let name_offset = self.pool.intern(name);
        let idx = self.items.len();
        self.items.push(CompactPackageInfo {
            rpm_eligible: true,
            name_offset,
            name_lower_offset: self.pool.intern(&name_lower),
            version_offset: self.pool.intern(version),
            description_offset: self.pool.intern(description),
            description_lower_offset: self.pool.intern(&description_lower),
            url_offset: self.pool.intern(url),
            size,
            download_size,
            repo_offset: self.pool.intern(repo),
            depends: depends.to_vec(),
            licenses: licenses.to_vec(),
            source: WirePackageSource::Official,
        });
        self.trigrams.insert(&name_lower, idx as u32);
        self.trigrams.insert(&description_lower, idx as u32);
        let name_arc = self.pool.get_arc(name_offset);
        self.names.push(Arc::clone(&name_arc));
        self.name_to_idx.entry(name_arc).or_insert(idx);
        self.bloom.insert(name);
    }

    fn finish_building(&mut self) {
        self.pool.finish_building();
    }

    /// Create an empty index for isolated handler tests and explicitly empty states.
    ///
    /// Production startup should use [`Self::new`] so a missing or unsynced package
    /// database remains an actionable error outside hermetic test mode.
    pub fn empty() -> Self {
        Self::with_capacity(0, SearchNameKind::Literal)
    }

    /// Build a hermetic index from explicit package records.
    ///
    /// Used by tests that need ranking, suggestion, and lookup behavior without
    /// reading the host package database.
    #[cfg(test)]
    pub(crate) fn from_records(records: &[(&str, &str, &str)]) -> Self {
        Self::from_records_with_kind(records, SearchNameKind::Literal)
    }

    #[cfg(test)]
    fn from_records_with_kind(records: &[(&str, &str, &str)], name_kind: SearchNameKind) -> Self {
        let mut index = Self::with_capacity(records.len(), name_kind);
        for &(name, version, description) in records {
            index.push(name, version, description, "", 0, 0, "extra", &[], &[]);
        }
        index.finish_building();
        index
    }

    #[cfg(test)]
    pub(crate) fn from_rpm_records(records: &[(&str, &str, &str)]) -> Self {
        Self::from_records_with_kind(records, SearchNameKind::RpmIdentity)
    }

    pub(super) fn from_packages(
        mut packages: Vec<crate::core::Package>,
        name_kind: SearchNameKind,
    ) -> Self {
        let mut index = Self::with_capacity(packages.len(), name_kind);
        if name_kind == SearchNameKind::RpmIdentity {
            packages.sort_by(|a, b| {
                a.name.cmp(&b.name).then_with(|| {
                    (a.source != crate::core::PackageSource::Official)
                        .cmp(&(b.source != crate::core::PackageSource::Official))
                })
            });
            let mut deduped: Vec<crate::core::Package> = Vec::with_capacity(packages.len());
            for package in packages {
                if let Some(last) = deduped.last()
                    && last.name == package.name
                    && last.source == crate::core::PackageSource::Official
                    && package.source == crate::core::PackageSource::Official
                {
                    if package.description != last.description {
                        let offset = index.pool.intern(&package.description.to_lowercase());
                        let target_idx = deduped.len() - 1;
                        let aliases = index.rpm_summary_aliases.entry(target_idx).or_default();
                        if !aliases.contains(&offset) {
                            aliases.push(offset);
                        }
                    }
                    continue;
                }
                deduped.push(package);
            }
            packages = deduped;
        }
        for package in packages {
            let idx = index.items.len();
            index.push(
                &package.name,
                &package.version.to_string(),
                &package.description,
                "",
                0,
                0,
                "official",
                &[],
                &[],
            );
            // Keep original source provenance for ranking without changing wire output.
            index.items[idx].rpm_eligible = package.source == crate::core::PackageSource::Official;
            // Index deduplicated RPM summary aliases while `idx` is monotonic so
            // every trigram posting list stays strictly sorted with unique IDs.
            if let Some(aliases) = index.rpm_summary_aliases.get(&idx) {
                for &offset in aliases {
                    index.trigrams.insert(index.pool.get(offset), idx as u32);
                }
            }
        }
        index.finish_building();
        index
    }

    fn uses_manager_inventory(package_manager: &dyn PackageManager) -> bool {
        crate::core::paths::test_mode()
            || matches!(package_manager.name(), "dnf" | "brew" | "homebrew")
    }

    pub fn for_package_manager_blocking(package_manager: Arc<dyn PackageManager>) -> Result<Self> {
        if !Self::uses_manager_inventory(package_manager.as_ref()) {
            return Self::native_index(Some(package_manager.name()));
        }

        run_blocking_init_task("omg-index-init", Self::for_package_manager(package_manager))
    }

    pub async fn for_package_manager(package_manager: Arc<dyn PackageManager>) -> Result<Self> {
        if Self::uses_manager_inventory(package_manager.as_ref()) {
            let name_kind = SearchNameKind::for_manager(
                package_manager.name(),
                crate::core::paths::test_mode(),
            );
            return Ok(Self::from_packages(
                package_manager.package_index().await?,
                name_kind,
            ));
        }

        let manager = package_manager.name();
        tokio::task::spawn_blocking(move || Self::native_index(Some(manager))).await?
    }

    pub fn new() -> Result<Self> {
        Self::native_index(None)
    }

    fn native_index(manager: Option<&str>) -> Result<Self> {
        let backend = crate::package_managers::resolve_backend()?;
        if let Some(name) = manager {
            Self::check_native_manager(backend, name)?;
        }
        match backend {
            #[cfg(feature = "arch")]
            crate::package_managers::Backend::Arch => Self::new_alpm(),
            #[cfg(feature = "debian")]
            crate::package_managers::Backend::Debian => Self::new_apt(),
            backend => anyhow::bail!(
                "The selected {backend:?} backend needs its package manager inventory"
            ),
        }
    }

    fn check_native_manager(backend: crate::package_managers::Backend, name: &str) -> Result<()> {
        use crate::package_managers::Backend;

        // A daemon refresh must never publish another distro's database.
        anyhow::ensure!(
            matches!(
                (backend, name),
                (Backend::Arch, "pacman") | (Backend::Debian, "apt")
            ),
            "Cannot build a {backend:?} package index for {name}"
        );
        Ok(())
    }

    #[cfg(feature = "debian")]
    fn new_apt() -> Result<Self> {
        if !crate::core::paths::test_mode() {
            let packages = crate::package_managers::apt::candidate_index_packages()?;
            let mut index = Self::with_capacity(packages.len(), SearchNameKind::Literal);
            for pkg in packages {
                index.push(
                    &pkg.name,
                    &pkg.version.to_string(),
                    &pkg.description,
                    "",
                    pkg.install_size
                        .and_then(|size| u64::try_from(size).ok())
                        .unwrap_or(0),
                    pkg.download_size.unwrap_or(0),
                    "apt",
                    &pkg.depends,
                    &pkg.licenses,
                );
            }
            index.finish_building();
            return Ok(index);
        }

        use crate::package_managers::debian_db;
        debian_db::ensure_index_loaded()?;

        let db_packages = debian_db::get_detailed_best_candidates()?;
        let mut index = Self::with_capacity(db_packages.len(), SearchNameKind::Literal);
        for pkg in db_packages {
            index.push(
                &pkg.name,
                &pkg.version,
                &pkg.description,
                &pkg.homepage,
                pkg.installed_size,
                pkg.size,
                &pkg.section,
                &pkg.depends,
                &[],
            );
        }
        index.finish_building();
        Ok(index)
    }

    #[cfg(feature = "arch")]
    fn new_alpm() -> Result<Self> {
        let db_packages = crate::package_managers::alpm_ops::validated_search_catalog()?;
        let mut index = Self::with_capacity(db_packages.len(), SearchNameKind::Literal);
        for pkg in db_packages {
            index.push(
                &pkg.name,
                &pkg.version.to_string(),
                &pkg.desc,
                &pkg.url,
                pkg.isize,
                pkg.csize,
                &pkg.repo,
                &pkg.depends,
                &pkg.licenses,
            );
        }
        index.finish_building();
        Ok(index)
    }

    pub fn search(&self, query: &str, limit: usize) -> Vec<PackageInfo> {
        if query.is_empty() || limit == 0 {
            return Vec::new();
        }
        if self.name_kind == SearchNameKind::RpmIdentity {
            return self.search_rpm(query, limit);
        }
        // Avoid allocating when the query is already ASCII lowercase
        // (Rust Performance Book: Heap Allocations).
        let query_lower: std::borrow::Cow<'_, str> =
            if query.bytes().any(|b| b.is_ascii_uppercase()) {
                std::borrow::Cow::Owned(query.to_ascii_lowercase())
            } else {
                std::borrow::Cow::Borrowed(query)
            };
        let query_bytes = query_lower.as_bytes();

        let desc_finder = memchr::memmem::Finder::new(query_bytes);

        let mut scored_matches: Vec<(RelevanceScore, u32)> =
            Vec::with_capacity(limit.saturating_mul(2).min(self.items.len()));

        // Use trigram index for queries >= 3 chars to narrow candidates
        // across both names and descriptions without an O(N) fallback scan.
        let mut name_match_count = 0;
        if let Some(candidates) = self.trigrams.candidates(&query_lower) {
            for &idx in &candidates {
                let idx_usize = idx as usize;
                let item = &self.items[idx_usize];
                let name_lower = self.pool.get(item.name_lower_offset);

                if let Some(score) =
                    Self::score_name_match(&query_lower, &desc_finder, name_lower, idx_usize)
                {
                    scored_matches.push((score, idx));
                    name_match_count += 1;
                } else if name_match_count < limit {
                    let desc_lower = self.pool.get(item.description_lower_offset);
                    if desc_finder.find(desc_lower.as_bytes()).is_some() {
                        scored_matches.push((
                            RelevanceScore::new(
                                RelevanceScore::DESCRIPTION_ONLY,
                                name_lower.len(),
                                idx_usize,
                            ),
                            idx,
                        ));
                    }
                }
            }
        } else {
            // Short queries (< 3 chars): full scan (trigrams need 3+ chars)
            for (idx, item) in self.items.iter().enumerate() {
                let name_lower = self.pool.get(item.name_lower_offset);

                if let Some(score) =
                    Self::score_name_match(&query_lower, &desc_finder, name_lower, idx)
                {
                    scored_matches.push((score, idx as u32));
                    name_match_count += 1;
                } else if name_match_count < limit {
                    let desc_lower = self.pool.get(item.description_lower_offset);
                    if desc_finder.find(desc_lower.as_bytes()).is_some() {
                        scored_matches.push((
                            RelevanceScore::new(
                                RelevanceScore::DESCRIPTION_ONLY,
                                name_lower.len(),
                                idx,
                            ),
                            idx as u32,
                        ));
                    }
                }
            }
        }

        if scored_matches.len() > limit {
            scored_matches.select_nth_unstable_by(limit - 1, |a, b| b.0.cmp(&a.0));
            scored_matches.truncate(limit);
        }
        scored_matches.sort_unstable_by_key(|&(score, _)| std::cmp::Reverse(score));

        scored_matches
            .into_iter()
            .filter_map(|(_, idx)| {
                let item = self.items.get(idx as usize)?;
                Some(PackageInfo {
                    name: self.pool.get(item.name_offset).to_string(),
                    version: self.pool.get(item.version_offset).to_string(),
                    description: self.pool.get(item.description_offset).to_string(),
                    source: item.source,
                })
            })
            .collect()
    }

    fn is_langpack_lower(lower: &str) -> bool {
        lower.contains("-i18n-")
            || lower.ends_with("-i18n")
            || lower.ends_with("-l10n")
            || lower.ends_with("-lang")
            || lower.ends_with("-locale")
    }

    /// Cheap deterministic pre-tier matching `SearchRanker::score()` ordering:
    /// buckets `0..=7` correspond to `(Exact..=WordBoundary) x (non-langpack, langpack)`
    /// and bucket `8` holds `Fuzzy`/`Substring` candidates (which must not be
    /// split by langpack before `nucleo_matcher` distinguishes `Fuzzy` from `Substring`).
    fn rpm_pre_tier_bucket(query_lower: &str, name_lower: &str, kind: SearchNameKind) -> usize {
        let langpack = usize::from(Self::is_langpack_lower(name_lower));
        if name_lower == query_lower {
            return langpack;
        }
        if kind.exact_key(query_lower, name_lower).is_some() {
            return 2 + langpack;
        }
        if name_lower.starts_with(query_lower) {
            return 4 + langpack;
        }
        if name_lower
            .split(['-', '_', ' '])
            .any(|word| word == query_lower)
        {
            return 6 + langpack;
        }
        8
    }

    fn search_rpm(&self, query: &str, limit: usize) -> Vec<PackageInfo> {
        use crate::core::packages::search::{SearchRanker, SearchScore};

        let query_lower: std::borrow::Cow<'_, str> = if query.chars().any(char::is_uppercase) {
            std::borrow::Cow::Owned(query.to_lowercase())
        } else {
            std::borrow::Cow::Borrowed(query)
        };
        let finder = memchr::memmem::Finder::new(query_lower.as_bytes());
        let mut buckets: [Vec<usize>; 9] = std::array::from_fn(|_| Vec::new());

        let mut classify_candidate = |idx: usize| {
            let item = &self.items[idx];
            let name_lower = self.pool.get(item.name_lower_offset);
            if finder.find(name_lower.as_bytes()).is_none()
                && finder
                    .find(self.pool.get(item.description_lower_offset).as_bytes())
                    .is_none()
                && !self.rpm_summary_aliases.get(&idx).is_some_and(|aliases| {
                    aliases
                        .iter()
                        .any(|&offset| finder.find(self.pool.get(offset).as_bytes()).is_some())
                })
            {
                return;
            }
            let kind = if item.rpm_eligible && item.source == WirePackageSource::Official {
                SearchNameKind::RpmIdentity
            } else {
                SearchNameKind::Literal
            };
            let bucket = Self::rpm_pre_tier_bucket(&query_lower, name_lower, kind);
            buckets[bucket].push(idx);
        };

        // Prefilter via `TrigramIndex` for queries >= 3 bytes (`memchr::memmem`
        // still verifies exact substring match on each candidate); fall back to
        // linear scan only for 1-2 byte queries.
        if let Some(candidates) = self.trigrams.candidates(&query_lower) {
            for idx in candidates {
                classify_candidate(idx as usize);
            }
        } else {
            for idx in 0..self.items.len() {
                classify_candidate(idx);
            }
        }

        let compare = |a: &(SearchScore, usize), b: &(SearchScore, usize)| {
            a.0.cmp(&b.0)
                .then_with(|| {
                    self.pool
                        .get(self.items[a.1].name_offset)
                        .cmp(self.pool.get(self.items[b.1].name_offset))
                })
                .then_with(|| a.1.cmp(&b.1))
        };

        // Lazy fuzzy scoring: only invoke `SearchRanker::score()` (`nucleo_matcher`
        // Smith-Waterman DP) on buckets needed to fill `limit`. Because buckets
        // `0..=8` partition `SearchScore` in strict ascending order, skipping
        // lower buckets once `scored.len() >= limit` preserves exact top-`limit`
        // ranking and tie-breaks.
        let mut ranker = SearchRanker::new(query);
        let mut scored: Vec<(SearchScore, usize)> = Vec::with_capacity(limit.min(self.items.len()));
        for bucket in buckets {
            if scored.len() >= limit {
                break;
            }
            if bucket.is_empty() {
                continue;
            }
            let remaining = limit - scored.len();
            let start = scored.len();
            for idx in bucket {
                let item = &self.items[idx];
                let name_lower = self.pool.get(item.name_lower_offset);
                let kind = if item.rpm_eligible && item.source == WirePackageSource::Official {
                    SearchNameKind::RpmIdentity
                } else {
                    SearchNameKind::Literal
                };
                scored.push((ranker.score(name_lower, kind), idx));
            }
            if scored.len() - start > remaining {
                let slice = &mut scored[start..];
                slice.select_nth_unstable_by(remaining - 1, compare);
                scored.truncate(limit);
            }
            scored[start..].sort_unstable_by(compare);
        }

        scored
            .into_iter()
            .map(|(_, idx)| {
                let item = &self.items[idx];
                PackageInfo {
                    name: self.pool.get(item.name_offset).to_string(),
                    version: self.pool.get(item.version_offset).to_string(),
                    description: self.pool.get(item.description_offset).to_string(),
                    source: item.source,
                }
            })
            .collect()
    }

    fn score_name_match(
        query_lower: &str,
        finder: &memchr::memmem::Finder<'_>,
        name_lower: &str,
        idx: usize,
    ) -> Option<RelevanceScore> {
        let first = finder.find(name_lower.as_bytes())?;
        let rank = if name_lower.len() == query_lower.len() {
            RelevanceScore::EXACT_NAME_MATCH
        } else if first == 0 {
            RelevanceScore::PREFIX_MATCH
        } else if name_lower.as_bytes()[first - 1..]
            .windows(query_lower.len() + 1)
            .any(|window| {
                // A later word-boundary match may overlap the first substring.
                (matches!(window[0], b'-' | b'_' | b'.') || window[0].is_ascii_whitespace())
                    && &window[1..] == query_lower.as_bytes()
            })
        {
            RelevanceScore::WORD_BOUNDARY_MATCH
        } else {
            RelevanceScore::SUBSTRING_MATCH
        };
        Some(RelevanceScore::new(rank, name_lower.len(), idx))
    }

    #[inline]
    pub fn get(&self, name: &str) -> Option<DetailedPackageInfo> {
        if !self.bloom.might_contain(name) {
            return None;
        }

        let &idx = self.name_to_idx.get(name)?;
        let item = &self.items[idx];

        Some(DetailedPackageInfo {
            name: self.pool.get(item.name_offset).to_string(),
            version: self.pool.get(item.version_offset).to_string(),
            description: self.pool.get(item.description_offset).to_string(),
            url: self.pool.get(item.url_offset).to_string(),
            size: item.size,
            download_size: item.download_size,
            repo: self.pool.get(item.repo_offset).to_string(),
            depends: item.depends.clone(),
            licenses: item.licenses.clone(),
            source: item.source,
        })
    }

    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Return up to `limit` fuzzy package name suggestions via `nucleo_matcher`
    /// without allocating a per-call `Vec<&str>` over the full catalog
    /// (Rust Performance Book: Heap Allocations / Cache Locality).
    pub fn suggest(&self, query: &str, limit: usize) -> Vec<String> {
        if query.is_empty() || limit == 0 {
            return Vec::new();
        }
        crate::core::completion::CompletionEngine::fuzzy_indices(query, &self.names, limit)
            .into_iter()
            .map(|index| self.names[index].to_string())
            .collect()
    }
}

pub(super) fn run_blocking_init_task<T, F>(thread_name: &str, fut: F) -> Result<T>
where
    T: Send + 'static,
    F: std::future::Future<Output = Result<T>> + Send + 'static,
{
    std::thread::Builder::new()
        .name(thread_name.to_string())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime.block_on(fut)
        })?
        .join()
        .map_err(|_| anyhow::anyhow!("{thread_name} worker panicked"))?
}

#[cfg(test)]
pub(crate) mod search_parity_fixture {
    // Literal rows from the preserved native direct/daemon witness; no score oracle copy.
    pub(crate) const RECORDS: &[(&str, &str, &str)] = &[
        ("tree.x86_64", "2.2.1-4.fc44", "File system tree viewer"),
        (
            "tree-sitter-cli.x86_64",
            "0.26.11-1.fc44",
            "CLI tool for developing, testing, and using Tree-sitter parsers",
        ),
        (
            "tree-sitter-srpm-macros.noarch",
            "0.4.2-2.fc44",
            "RPM macros for Tree-sitter parsers",
        ),
        (
            "treeland-protocols-devel.noarch",
            "0.5.4-1.fc44",
            "Development files for treeland-protocols",
        ),
        (
            "treelayout-demo.noarch",
            "1.0.3-28.fc44",
            "TreeLayout Core Demo",
        ),
        (
            "treelayout-javadoc.noarch",
            "1.0.3-28.fc44",
            "Javadoc for treelayout",
        ),
        (
            "treelayout.noarch",
            "1.0.3-28.fc44",
            "Efficient and customizable Tree Layout Algorithm in Java",
        ),
        (
            "treescan.noarch",
            "4.81-7.fc44",
            "Scan directory trees, list directories/files, stat, sync, grep",
        ),
        (
            "flexmark-java-tree-iteration.noarch",
            "0.64.6-15.fc44",
            "Flexmark library for recursive tree iteration",
        ),
        (
            "golang-github-a8m-tree-devel.noarch",
            "0-0.24.20210725gitce3525c.fc41",
            "Implementation of the Unix tree command written in Go",
        ),
        (
            "perl-Tree-DAG_Node.noarch",
            "1.35-3.fc44",
            "Class for representing nodes in a tree",
        ),
        (
            "perl-Tree-R.noarch",
            "0.072-30.fc44",
            "Perl extension for the R-tree data structure and algorithms",
        ),
        (
            "perl-Tree-Simple-VisitorFactory.noarch",
            "0.16-14.fc44",
            "Factory object for dispensing Visitor objects",
        ),
        (
            "perl-Tree-Simple.noarch",
            "1.34-15.fc44",
            "Tree::Simple Perl module",
        ),
        (
            "perl-Tree-XPathEngine.noarch",
            "0.05-39.fc44",
            "Re-usable XPath engine",
        ),
        (
            "perl-Tree-tests.noarch",
            "1.16-7.fc44",
            "Tests for perl-Tree",
        ),
        (
            "root-tree-dataframe.x86_64",
            "6.40.04-1.fc44",
            "A high level interface to ROOT trees",
        ),
        (
            "root-tree-ml.x86_64",
            "6.40.04-1.fc44",
            "ROOT dataframe python",
        ),
        (
            "root-tree-ntuple-browse.x86_64",
            "6.40.04-1.fc44",
            "N-Tuple browsing library for ROOT",
        ),
        (
            "root-tree-ntuple-utils.x86_64",
            "6.40.04-1.fc44",
            "Ntuple utility library",
        ),
        (
            "perl-HTML-Tree.noarch",
            "1:5.07-30.fc44",
            "HTML tree handling modules for Perl",
        ),
        (
            "perl-Text-Tree.noarch",
            "1.0-50.fc44",
            "Format a simple tree of strings into a textual tree graph",
        ),
        ("perl-Tree.noarch", "1.16-7.fc44", "Tree data structure"),
        (
            "perl-XML-TreePP.noarch",
            "0.43-32.fc44",
            "Pure Perl implementation for parsing/writing XML documents",
        ),
        (
            "root-tree.x86_64",
            "6.40.04-1.fc44",
            "Tree library for ROOT",
        ),
        (
            "rubygem-treetop.noarch",
            "1.6.12-9.fc44",
            "A Ruby-based text parsing and interpretation DSL",
        ),
        (
            "texlive-treesvr.noarch",
            "12:svn71382-6.fc44",
            "Tree macros",
        ),
        ("texlive-treetex.noarch", "12:svn28176-4.fc44", "Draw trees"),
    ];
    pub(crate) const EXPECTED: &[(&str, &str, &str)] = &[
        ("tree.x86_64", "2.2.1-4.fc44", "File system tree viewer"),
        (
            "tree-sitter-cli.x86_64",
            "0.26.11-1.fc44",
            "CLI tool for developing, testing, and using Tree-sitter parsers",
        ),
        (
            "tree-sitter-srpm-macros.noarch",
            "0.4.2-2.fc44",
            "RPM macros for Tree-sitter parsers",
        ),
        (
            "treeland-protocols-devel.noarch",
            "0.5.4-1.fc44",
            "Development files for treeland-protocols",
        ),
        (
            "treelayout-demo.noarch",
            "1.0.3-28.fc44",
            "TreeLayout Core Demo",
        ),
        (
            "treelayout-javadoc.noarch",
            "1.0.3-28.fc44",
            "Javadoc for treelayout",
        ),
        (
            "treelayout.noarch",
            "1.0.3-28.fc44",
            "Efficient and customizable Tree Layout Algorithm in Java",
        ),
        (
            "treescan.noarch",
            "4.81-7.fc44",
            "Scan directory trees, list directories/files, stat, sync, grep",
        ),
        (
            "flexmark-java-tree-iteration.noarch",
            "0.64.6-15.fc44",
            "Flexmark library for recursive tree iteration",
        ),
        (
            "golang-github-a8m-tree-devel.noarch",
            "0-0.24.20210725gitce3525c.fc41",
            "Implementation of the Unix tree command written in Go",
        ),
        (
            "perl-Tree-DAG_Node.noarch",
            "1.35-3.fc44",
            "Class for representing nodes in a tree",
        ),
        (
            "perl-Tree-R.noarch",
            "0.072-30.fc44",
            "Perl extension for the R-tree data structure and algorithms",
        ),
        (
            "perl-Tree-Simple-VisitorFactory.noarch",
            "0.16-14.fc44",
            "Factory object for dispensing Visitor objects",
        ),
        (
            "perl-Tree-Simple.noarch",
            "1.34-15.fc44",
            "Tree::Simple Perl module",
        ),
        (
            "perl-Tree-XPathEngine.noarch",
            "0.05-39.fc44",
            "Re-usable XPath engine",
        ),
        (
            "perl-Tree-tests.noarch",
            "1.16-7.fc44",
            "Tests for perl-Tree",
        ),
        (
            "root-tree-dataframe.x86_64",
            "6.40.04-1.fc44",
            "A high level interface to ROOT trees",
        ),
        (
            "root-tree-ml.x86_64",
            "6.40.04-1.fc44",
            "ROOT dataframe python",
        ),
        (
            "root-tree-ntuple-browse.x86_64",
            "6.40.04-1.fc44",
            "N-Tuple browsing library for ROOT",
        ),
        (
            "root-tree-ntuple-utils.x86_64",
            "6.40.04-1.fc44",
            "Ntuple utility library",
        ),
    ];
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rpm_fixture_index(records: &[(&str, &str, &str)]) -> PackageIndex {
        PackageIndex::from_rpm_records(records)
    }

    #[test]
    fn fedora_search_index_keeps_alternate_summaries_private_to_each_rpm_identity() {
        use crate::core::Package;
        use crate::core::PackageSource::{Aur, Official};
        use crate::package_managers::parse_version_or_zero;

        let candidates = [
            (
                "widget.lib.x86_64",
                "1",
                "Installed summary",
                Official,
                true,
            ),
            (
                "widget.lib.x86_64",
                "2",
                "Installed summary",
                Official,
                false,
            ),
            (
                "widget.lib.x86_64",
                "3",
                "An ÉCLAIR keyword",
                Official,
                false,
            ),
            (
                "widget.lib.x86_64",
                "4",
                "An éclair keyword",
                Official,
                false,
            ),
            (
                "widget.lib.i686",
                "3",
                "Different architecture ÅNGSTRÖM",
                Official,
                false,
            ),
            ("mixed.noarch", "1", "Generic record", Aur, false),
            ("mixed.noarch", "2", "Official record", Official, false),
            ("mixed.noarch", "3", "Other generic record", Aur, false),
        ]
        .map(|(name, version, description, source, installed)| Package {
            name: name.to_owned(),
            version: parse_version_or_zero(version),
            description: description.to_owned(),
            source,
            installed,
        });
        let index = PackageIndex::from_packages(Vec::from(candidates), SearchNameKind::RpmIdentity);

        let hit = index.search("éclair keyword", 20);
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].name, "widget.lib.x86_64");
        assert_eq!(hit[0].version, "1");
        assert_eq!(hit[0].description, "Installed summary");
        assert_eq!(index.search("ångström", 20)[0].name, "widget.lib.i686");
        assert!(index.search("summary an éclair", 20).is_empty());
        assert_eq!(index.search("mixed.noarch", 20).len(), 3);
    }

    #[test]
    fn fedora_search_index_ranks_rpm_basename_before_limit() {
        let index = rpm_fixture_index(&[
            ("tree2.i686", "1", "prefix"),
            ("tree.x86_64", "2:2.2.1-4.fc44", "exact RPM basename"),
        ]);
        assert!("tree2.i686".len() < "tree.x86_64".len());
        let results = index.search("tree", 1);
        assert_eq!(results[0].name, "tree.x86_64");
        assert_eq!(results[0].version, "2:2.2.1-4.fc44");
        assert_eq!(results[0].description, "exact RPM basename");
        assert_eq!(results[0].source, WirePackageSource::Official);
        assert_eq!(index.get("tree.x86_64").unwrap().name, "tree.x86_64");
        assert!(index.get("tree").is_none());
        assert!(index.search("tree", 0).is_empty());
        assert!(index.search("", 1).is_empty());
    }

    #[test]
    fn fedora_search_index_full_identity_precedes_colliding_basename() {
        let index = rpm_fixture_index(&[
            ("tree.x86_64.aarch64", "1", "RPM basename equals query"),
            ("tree.x86_64", "2", "full identity equals query"),
            ("tree.x86_64-extra.i686", "3", "prefix"),
        ]);
        for limit in [1, 10] {
            let results = index.search("tree.x86_64", limit);
            assert_eq!(results[0].name, "tree.x86_64");
            if limit == 10 {
                assert_eq!(results[1].name, "tree.x86_64.aarch64");
            }
        }
    }

    #[test]
    fn fedora_search_index_preserves_dotted_multiarch_and_short_query_order() {
        let python = rpm_fixture_index(&[
            ("python3.13-tools.i686", "1", "prefix"),
            ("python3.13.x86_64", "2", "dotted basename"),
        ]);
        assert_eq!(python.search("python3.13", 1)[0].name, "python3.13.x86_64");
        let index = rpm_fixture_index(&[
            ("tree.noarch", "1", "first equal-length identity"),
            ("tree.x86_64", "2", "second equal-length identity"),
            ("tree.aarch64", "3", "longer identity"),
            ("tree2.i686", "4", "shorter prefix"),
        ]);
        let results = index.search("tree", 10);
        assert_eq!(
            results
                .iter()
                .map(|package| package.name.as_str())
                .collect::<Vec<_>>(),
            ["tree.aarch64", "tree.noarch", "tree.x86_64", "tree2.i686"]
        );
        let short = rpm_fixture_index(&[("go2.x", "1", "prefix"), ("go.x86_64", "2", "exact")]);
        assert_eq!(short.search("go", 1)[0].name, "go.x86_64");
    }

    #[test]
    fn fedora_search_index_generic_records_remain_literal() {
        let records = [
            ("tree2.i686", "1", "shorter prefix"),
            ("tree.x86_64", "2", "dotted literal"),
        ];
        assert_eq!(
            PackageIndex::from_records(&records).search("tree", 1)[0].name,
            "tree2.i686"
        );
        let source_records = [
            ("tree-sitter-cli.x86_64", "3", "CLI witness"),
            ("tree-sitter-srpm-macros.noarch", "4", "macro witness"),
            ("tree.x86_64", "2", "dotted literal"),
        ];
        let mut index = rpm_fixture_index(&source_records);
        assert_eq!(index.search("tree", 1)[0].name, "tree.x86_64");
        index.items[2].source = WirePackageSource::Aur;
        let literal = index.search("tree", 1);
        assert_eq!(literal[0].name, "tree-sitter-cli.x86_64");
        assert_eq!(literal[0].version, "3");
        assert_eq!(literal[0].description, "CLI witness");
        index.items[2].source = WirePackageSource::Official;
        let counterfactual = index.search("tree", 1);
        assert_eq!(counterfactual[0].name, "tree.x86_64");
        assert_eq!(counterfactual[0].version, "2");
        assert_eq!(counterfactual[0].description, "dotted literal");
    }

    struct DnfRankingCatalog(crate::package_managers::mock::MockPackageManager);
    type RankingFuture<'a, T> =
        std::pin::Pin<Box<dyn std::future::Future<Output = Result<T>> + Send + 'a>>;

    impl PackageManager for DnfRankingCatalog {
        fn name(&self) -> &'static str {
            self.0.name()
        }
        fn package_index(&self) -> RankingFuture<'_, Vec<crate::core::Package>> {
            Box::pin(async {
                let mut packages = self.0.package_index().await?;
                let target = packages
                    .iter_mut()
                    .find(|package| package.name == "tree.x86_64")
                    .expect("AUR fixture identity");
                target.source = crate::core::PackageSource::Aur;
                Ok(packages)
            })
        }
        fn search(&self, query: &str) -> RankingFuture<'_, Vec<crate::core::Package>> {
            self.0.search(query)
        }
        fn install(&self, packages: &[String]) -> RankingFuture<'_, ()> {
            self.0.install(packages)
        }
        fn remove(&self, packages: &[String]) -> RankingFuture<'_, ()> {
            self.0.remove(packages)
        }
        fn update(&self) -> RankingFuture<'_, ()> {
            self.0.update()
        }
        fn sync(&self) -> RankingFuture<'_, ()> {
            self.0.sync()
        }
        fn info(&self, package: &str) -> RankingFuture<'_, Option<crate::core::Package>> {
            self.0.info(package)
        }
        fn list_installed(&self) -> RankingFuture<'_, Vec<crate::core::Package>> {
            self.0.list_installed()
        }
        fn get_status(&self, fast: bool) -> RankingFuture<'_, (usize, usize, usize, usize)> {
            self.0.get_status(fast)
        }
        fn list_explicit(&self) -> RankingFuture<'_, Vec<String>> {
            self.0.list_explicit()
        }
        fn list_updates(
            &self,
        ) -> RankingFuture<'_, Vec<crate::package_managers::types::UpdateInfo>> {
            self.0.list_updates()
        }
        fn is_installed(&self, package: &str) -> RankingFuture<'_, bool> {
            self.0.is_installed(package)
        }
    }

    #[test]
    fn fedora_search_manager_construction_respects_explicit_mock_mode() {
        const CHILD: &str = "OMG_RPM_RANK_CONSTRUCTION_CHILD";
        if let Ok(mode) = std::env::var(CHILD) {
            let directory = tempfile::tempdir().expect("private construction catalog");
            let manager = crate::package_managers::mock::MockPackageManager::new_in(
                "fedora",
                directory.path(),
            );
            manager.db.packages.lock().unwrap().clear();
            manager
                .db
                .add_package("tree2.i686", "1", "prefix", "fedora");
            manager
                .db
                .add_package("tree.x86_64", "2", "exact", "fedora");
            manager
                .db
                .add_package("tree-sitter-cli.x86_64", "3", "CLI witness", "fedora");
            manager.db.add_package(
                "tree-sitter-srpm-macros.noarch",
                "4",
                "macro witness",
                "fedora",
            );
            assert_eq!(manager.name(), "dnf");
            let manager: Arc<dyn PackageManager> = if mode == "aur" {
                Arc::new(DnfRankingCatalog(manager))
            } else {
                Arc::new(manager)
            };
            let mut index = PackageIndex::for_package_manager_blocking(manager).unwrap();
            assert_eq!(
                index.get("tree.x86_64").unwrap().source,
                WirePackageSource::Official,
                "preexisting output mapping is retained"
            );
            for (name, version, description) in [
                ("tree2.i686", "1", "prefix"),
                ("tree.x86_64", "2", "exact"),
                ("tree-sitter-cli.x86_64", "3", "CLI witness"),
                ("tree-sitter-srpm-macros.noarch", "4", "macro witness"),
            ] {
                let record = index.get(name).unwrap();
                assert_eq!(record.version, version);
                assert_eq!(record.description, description);
                assert_eq!(record.source, WirePackageSource::Official);
            }
            let target = index
                .items
                .iter()
                .position(|item| index.pool.get(item.name_offset) == "tree.x86_64")
                .unwrap();
            assert_eq!(index.items[target].rpm_eligible, mode != "aur");
            let (expected, version, description) = match mode.as_str() {
                "rpm" => ("tree.x86_64", "2", "exact"),
                "mock" => ("tree2.i686", "1", "prefix"),
                "aur" => ("tree-sitter-cli.x86_64", "3", "CLI witness"),
                _ => panic!("unknown private construction mode"),
            };
            let result = index.search("tree", 1);
            assert_eq!(result[0].name, expected, "{mode}");
            assert_eq!(result[0].version, version);
            assert_eq!(result[0].description, description);
            if mode == "aur" {
                index.items[target].rpm_eligible = true;
                let counterfactual = index.search("tree", 1);
                assert_eq!(counterfactual[0].name, "tree.x86_64");
                assert_eq!(counterfactual[0].version, "2");
                assert_eq!(counterfactual[0].description, "exact");
                println!(
                    "RANK_PROVENANCE_COUNTERFACTUAL restored_eligibility=tree.x86_64 version=2"
                );
            }
            println!(
                "RANK_CONSTRUCTION mode={mode} expected={expected} version={version} description={description}"
            );
            return;
        }
        let mut failures = Vec::new();
        for mode in ["rpm", "mock", "aur"] {
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command.args(["--exact", "daemon::index::tests::fedora_search_manager_construction_respects_explicit_mock_mode", "--nocapture", "--test-threads=1"])
                .env(CHILD, mode).env("RUST_BACKTRACE", "0")
                .stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
            if mode == "mock" {
                command.env("OMG_TEST_MODE", "1");
            } else {
                command.env_remove("OMG_TEST_MODE");
            }
            let mut child = command.spawn().expect("spawn bounded construction child");
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    child
                        .kill()
                        .expect("terminate timed out construction child");
                    child.wait().expect("reap construction child");
                    panic!("construction child timed out: {mode}");
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            let output = child.wait_with_output().unwrap();
            println!("{}", String::from_utf8_lossy(&output.stdout));
            if !output.status.success() {
                failures.push((mode, output));
            }
        }
        assert!(failures.is_empty(), "construction failures: {failures:?}");
    }

    fn portable_manager_cases() -> [(
        crate::package_managers::mock::MockPackageManager,
        &'static str,
    ); 2] {
        [
            (
                crate::package_managers::mock::MockPackageManager::fedora(),
                "vim-enhanced",
            ),
            (
                crate::package_managers::mock::MockPackageManager::macos(),
                "python@3.12",
            ),
        ]
    }

    #[test]
    fn native_index_rejects_a_changed_backend_before_loading() {
        use crate::package_managers::Backend;

        assert!(PackageIndex::check_native_manager(Backend::Arch, "pacman").is_ok());
        assert!(PackageIndex::check_native_manager(Backend::Debian, "apt").is_ok());
        assert!(PackageIndex::check_native_manager(Backend::Arch, "apt").is_err());
        assert!(PackageIndex::check_native_manager(Backend::Debian, "pacman").is_err());
        assert!(PackageIndex::check_native_manager(Backend::Mock, "pacman").is_err());
    }

    #[test]
    fn portable_managers_supply_the_initial_daemon_index() {
        for (manager, expected) in portable_manager_cases() {
            let index = PackageIndex::for_package_manager_blocking(Arc::new(manager)).unwrap();
            assert!(index.get(expected).is_some(), "missing {expected}");
            assert!(index.len() >= 5);
        }
    }

    #[tokio::test]
    async fn portable_managers_supply_the_refreshed_daemon_index() {
        for (manager, expected) in portable_manager_cases() {
            let index = PackageIndex::for_package_manager(Arc::new(manager))
                .await
                .unwrap();
            assert!(index.get(expected).is_some(), "missing {expected}");
            assert!(index.len() >= 5);
        }
    }

    #[test]
    fn empty_index_has_no_observable_packages() {
        let index = PackageIndex::empty();

        assert!(index.is_empty());
        assert_eq!(index.len(), 0);
        assert!(index.search("anything", 10).is_empty());
        assert!(index.search("anything", 0).is_empty());
        assert!(index.search("", 10).is_empty());
        assert!(index.suggest("anything", 10).is_empty());
        assert!(index.get("anything").is_none());
    }

    fn fixture_index() -> PackageIndex {
        PackageIndex::from_records(&[
            (
                "firefox",
                "146.0",
                "Standalone web browser from mozilla.org",
            ),
            (
                "firefox-developer-edition",
                "147.0b1",
                "Developer edition of firefox",
            ),
            ("librewolf", "146.0", "Privacy-focused firefox fork"),
            ("python", "3.13.1", "High-level scripting language"),
            ("git", "2.47.1", "Distributed version control system"),
        ])
    }

    #[test]
    fn repeated_name_trigrams_do_not_duplicate_search_results() {
        let index = PackageIndex::from_records(&[("aaaa", "1.0", "repeated trigram")]);

        let results = index.search("aaa", 10);

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].name, "aaaa");
    }

    #[test]
    fn overlapping_word_boundary_outranks_a_shorter_substring() {
        let index = PackageIndex::from_records(&[("xa-a", "1", ""), ("xa-a-a", "1", "")]);
        assert_eq!(index.search("a-a", 1)[0].name, "xa-a-a");
    }

    #[test]
    fn description_hits_are_ranked_before_limiting() {
        let index = PackageIndex::from_records(&[
            ("first", "1", "needle"),
            ("second", "1", "needle"),
            ("third", "1", "needle"),
            ("fourth", "1", "needle"),
            ("x", "1", "needle"),
        ]);
        assert_eq!(index.search("needle", 1)[0].name, "x");
    }

    #[test]
    fn populated_index_ranks_exact_name_matches_first() {
        let index = fixture_index();
        let results = index.search("firefox", 10);

        assert!(!results.is_empty());
        assert_eq!(results[0].name, "firefox");
        assert!(
            results
                .iter()
                .any(|pkg| pkg.name == "firefox-developer-edition")
        );
        assert!(results.iter().any(|pkg| pkg.name == "librewolf"));
        assert!(!results.iter().any(|pkg| pkg.name == "python"));
    }

    #[test]
    fn populated_index_suggests_prefix_matches_and_looks_up_exact_names() {
        let index = fixture_index();

        let fire = index.suggest("fire", 10);
        assert!(fire.iter().any(|name| name == "firefox"));
        assert!(fire.iter().any(|name| name == "firefox-developer-edition"));
        assert_eq!(fire.first().map(String::as_str), Some("firefox"));
        assert!(
            index
                .suggest("frfox", 10)
                .iter()
                .any(|name| name == "firefox"),
            "suggest must rank fuzzy matches, not prefix-only"
        );
        assert!(index.suggest("zzz", 10).is_empty());
        assert!(index.suggest("", 10).is_empty());

        let firefox = index.get("firefox").expect("exact name must resolve");
        assert_eq!(firefox.version, "146.0");
        assert_eq!(firefox.source, WirePackageSource::Official);
        assert!(index.get("missing").is_none());
    }

    #[test]
    fn duplicate_names_do_not_replace_the_first_bare_lookup() {
        let index = PackageIndex::from_records(&[
            ("libexample", "2.0-amd64", "native"),
            ("libexample", "2.0-i386", "foreign"),
        ]);

        let package = index.get("libexample").expect("bare lookup");
        assert_eq!(package.version, "2.0-amd64");
    }

    #[test]
    fn exact_lookup_preserves_dependency_and_license_metadata() {
        let mut index = PackageIndex::empty();
        let depends = vec!["openssl".to_string()];
        let licenses = vec!["MIT".to_string()];
        index.push(
            "example",
            "1.0.0",
            "example package",
            "https://example.invalid",
            10,
            5,
            "extra",
            &depends,
            &licenses,
        );

        let info = index.get("example").expect("metadata entry");
        assert_eq!(info.depends, depends);
        assert_eq!(info.licenses, licenses);
    }

    #[test]
    fn test_string_pool_interning() {
        let mut pool = StringPool::default();
        let off1 = pool.intern("hello");
        let off2 = pool.intern("world");
        let off3 = pool.intern("hello");

        assert_eq!(off1, off3);
        assert_ne!(off1, off2);
        assert_eq!(pool.get(off1), "hello");
        assert_eq!(pool.get(off2), "world");
    }

    #[test]
    fn test_string_pool_empty_and_special() {
        let mut pool = StringPool::default();
        let off_empty = pool.intern("");
        let off_space = pool.intern(" ");
        let off_unicode = pool.intern("🦀");

        assert_eq!(pool.get(off_empty), "");
        assert_eq!(pool.get(off_space), " ");
        assert_eq!(pool.get(off_unicode), "🦀");
    }

    #[test]
    fn test_string_pool_large() {
        let mut pool = StringPool::default();
        for i in 0..1000 {
            let s = format!("string-{i}");
            let off = pool.intern(&s);
            assert_eq!(pool.get(off), s);
        }
    }

    #[test]
    fn test_relevance_score_ordering() {
        // Test that RelevanceScore sorts correctly
        let idx1 = 0;
        let idx2 = 1;
        let idx3 = 2;

        let exact = RelevanceScore::new(RelevanceScore::EXACT_NAME_MATCH, 5, idx1);
        let prefix = RelevanceScore::new(RelevanceScore::PREFIX_MATCH, 5, idx2);
        let word_boundary = RelevanceScore::new(RelevanceScore::WORD_BOUNDARY_MATCH, 5, idx3);
        let substring = RelevanceScore::new(RelevanceScore::SUBSTRING_MATCH, 5, 0);
        let description = RelevanceScore::new(RelevanceScore::DESCRIPTION_ONLY, 5, 0);

        // Higher ranks should come first (higher value = better)
        assert!(exact > prefix);
        assert!(prefix > word_boundary);
        assert!(word_boundary > substring);
        assert!(substring > description);
    }

    #[test]
    fn test_relevance_score_tiebreaker() {
        // When ranks are equal, shorter names should come first
        let short = RelevanceScore::new(RelevanceScore::PREFIX_MATCH, 5, 0);
        let long = RelevanceScore::new(RelevanceScore::PREFIX_MATCH, 15, 0);

        // Shorter name (len=5) should have higher value than longer name (len=15)
        assert!(short > long);
    }

    #[test]
    fn test_relevance_score_stable_sort() {
        // When rank and length are equal, lower index should come first
        let first = RelevanceScore::new(RelevanceScore::PREFIX_MATCH, 10, 0);
        let second = RelevanceScore::new(RelevanceScore::PREFIX_MATCH, 10, 1);

        // Lower index should have higher value (comes first in results)
        assert!(first > second);
    }

    #[test]
    fn fedora_search_parity_native_rows_survive_ranking_before_limits() {
        use super::search_parity_fixture::{EXPECTED, RECORDS};
        for reverse in [false, true] {
            let mut records = RECORDS.to_vec();
            if reverse {
                records.reverse();
            }
            let index = PackageIndex::from_rpm_records(&records);
            for limit in [1, 20, 1000] {
                let actual = index.search("tree", limit);
                assert_eq!(actual.len(), limit.min(records.len()));
                for (row, &(name, version, description)) in actual.iter().zip(EXPECTED) {
                    assert_eq!(
                        (&*row.name, &*row.version, &*row.description),
                        (name, version, description),
                        "reverse={reverse} limit={limit}"
                    );
                    assert_eq!(row.source, WirePackageSource::Official);
                }
                for row in actual {
                    let expected = records.iter().find(|record| record.0 == row.name).unwrap();
                    assert_eq!((&*row.version, &*row.description), (expected.1, expected.2));
                }
            }
        }
    }

    #[test]
    fn fedora_search_parity_canonical_order_precedes_thousand_candidate_cap() {
        let names: Vec<_> = (0..1200)
            .rev()
            .map(|i| format!("tree-{i:04}.noarch"))
            .collect();
        let mut records: Vec<_> = names
            .iter()
            .map(|name| (name.as_str(), "4:5-6.fc44", "tree name hit"))
            .collect();
        records.push(("tree.x86_64", "2:2.2.1-4.fc44", "last exact basename"));
        let index = PackageIndex::from_rpm_records(&records);
        for limit in [1, 20, 1000] {
            let actual = index.search("tree", limit);
            assert_eq!(actual.len(), limit);
            assert_eq!(actual[0].name, "tree.x86_64");
            for (i, row) in actual.iter().skip(1).enumerate() {
                assert_eq!(row.name, format!("tree-{i:04}.noarch"));
                assert_eq!(
                    (&*row.version, &*row.description),
                    ("4:5-6.fc44", "tree name hit")
                );
            }
        }
        assert!(index.search("tree", 0).is_empty());
        assert!(index.search("", 1000).is_empty());
    }

    #[test]
    fn fedora_search_parity_includes_late_description_hits_and_unicode() {
        let names: Vec<_> = (0..25).map(|i| format!("tree-{i:02}.noarch")).collect();
        let mut records: Vec<_> = names
            .iter()
            .map(|name| (name.as_str(), "1", "name match"))
            .collect();
        records.push(("late.noarch", "2", "a TREE description hit"));
        let index = PackageIndex::from_rpm_records(&records);
        assert_eq!(index.search("tree", 26).len(), 26);
        // Candidate eligibility must not depend on whether name matches filled a prior limit.
        let retained = index.search("tree", 1000);
        assert!(
            retained
                .iter()
                .any(|row| row.name == "late.noarch" && row.version == "2")
        );
        let unicode = PackageIndex::from_rpm_records(&[
            ("Éclair.noarch", "3", "prefix hit"),
            ("late.noarch", "4", "An ÉCLAIR description"),
        ]);
        let actual = unicode.search("é", 20);
        assert_eq!(
            actual
                .iter()
                .map(|row| row.name.as_str())
                .collect::<Vec<_>>(),
            ["Éclair.noarch", "late.noarch"]
        );
        let actual = unicode.search("éclair", 20);
        assert_eq!(actual.len(), 2);
        assert_eq!(actual[0].name, "Éclair.noarch");
        assert_eq!(actual[1].description, "An ÉCLAIR description");
    }

    #[test]
    fn fedora_search_parity_uses_cli_whole_words_not_dot_boundaries() {
        let records = [
            ("x.tree.noarch", "1", "dot substring"),
            ("x-tree-tall.noarch", "2", "whole hyphenated word"),
            ("tree-i18n-aa.noarch", "3", "language pack prefix"),
            ("tree-tool.noarch", "4", "normal prefix"),
        ];
        let actual = PackageIndex::from_rpm_records(&records).search("tree", 20);
        assert_eq!(
            actual
                .iter()
                .map(|row| row.name.as_str())
                .collect::<Vec<_>>(),
            [
                "tree-tool.noarch",
                "tree-i18n-aa.noarch",
                "x-tree-tall.noarch",
                "x.tree.noarch"
            ]
        );
        let witness = PackageIndex::from_rpm_records(&[
            ("perl-HTML-Tree.noarch", "1", "dot-suffixed substring"),
            ("perl-Tree-DAG_Node.noarch", "2", "whole hyphenated word"),
        ])
        .search("tree", 20);
        assert_eq!(
            witness
                .iter()
                .map(|row| row.name.as_str())
                .collect::<Vec<_>>(),
            ["perl-Tree-DAG_Node.noarch", "perl-HTML-Tree.noarch"]
        );
    }

    #[test]
    fn fedora_search_parity_late_description_is_scored_before_cache_cap() {
        let names: Vec<_> = (0..1200)
            .rev()
            .map(|i| format!("zzztree-i18n-aa{i:04}.noarch"))
            .collect();
        let mut records: Vec<_> = names
            .iter()
            .map(|name| (name.as_str(), "1", "name substring"))
            .collect();
        records.push((
            "t-r-e-e.noarch",
            "7:8-9.fc44",
            "tree viewer from description",
        ));
        let index = PackageIndex::from_rpm_records(&records);
        for limit in [1, 20, 1000] {
            let actual = index.search("tree", limit);
            assert_eq!(actual.len(), limit);
            assert_eq!(
                (
                    &*actual[0].name,
                    &*actual[0].version,
                    &*actual[0].description
                ),
                (
                    "t-r-e-e.noarch",
                    "7:8-9.fc44",
                    "tree viewer from description"
                )
            );
            for (i, row) in actual.iter().skip(1).enumerate() {
                assert_eq!(row.name, format!("zzztree-i18n-aa{i:04}.noarch"));
            }
        }
    }

    #[test]
    fn search_with_usize_max_limit_does_not_overflow() {
        let index = PackageIndex::from_records(&[
            ("alpha", "1.0", "alpha tool"),
            ("beta", "1.0", "beta tool"),
        ]);

        let description_hits = index.search("tool", usize::MAX);
        assert_eq!(description_hits.len(), 2);
        assert_eq!(description_hits[0].name, "beta");
        assert_eq!(description_hits[1].name, "alpha");

        let trigram_hits = index.search("alp", usize::MAX);
        assert_eq!(trigram_hits.len(), 1);
        assert_eq!(trigram_hits[0].name, "alpha");

        let short_hits = index.search("al", usize::MAX);
        assert_eq!(short_hits.len(), 1);
        assert_eq!(short_hits[0].name, "alpha");
    }

    #[test]
    fn trigram_sorted_intersection_and_dedup_release() {
        let index = PackageIndex::from_records(&[
            ("firefox", "130.0", "Web browser"),
            ("firefox-developer-edition", "130.0", "Dev browser"),
            ("firejail", "0.9", "Sandbox"),
            ("foxtrot", "1.0", "Dance"),
        ]);
        assert!(
            index.pool.dedup.is_empty(),
            "build-time dedup table must be released after index construction"
        );
        assert!(index.get("firefox").is_some());
        let candidates = index
            .trigrams
            .candidates("firefox")
            .expect("query >= 3 bytes uses trigrams");
        assert_eq!(candidates, vec![0, 1]);
    }

    #[test]
    fn rpm_dedup_merges_non_adjacent_official_entries_around_aur() {
        use crate::core::Package;
        use crate::core::PackageSource::{Aur, Official};
        use crate::package_managers::parse_version_or_zero;

        let packages = [
            ("mixed.x86_64", "1", "Primary summary", Official),
            ("mixed.x86_64", "2", "AUR package", Aur),
            ("mixed.x86_64", "3", "Alternate official summary", Official),
        ]
        .map(|(name, version, description, source)| Package {
            name: name.to_owned(),
            version: parse_version_or_zero(version),
            description: description.to_owned(),
            source,
            installed: false,
        });
        let index = PackageIndex::from_packages(Vec::from(packages), SearchNameKind::RpmIdentity);
        assert_eq!(index.len(), 2);
        let alt_hits = index.search("alternate official", 10);
        assert_eq!(alt_hits.len(), 1);
        assert_eq!(alt_hits[0].name, "mixed.x86_64");
        assert_eq!(alt_hits[0].version, "1");
        assert_eq!(alt_hits[0].description, "Primary summary");
    }

    #[test]
    fn literal_trigrams_index_descriptions_and_respect_name_match_limit() {
        let index = PackageIndex::from_records(&[
            ("alpha-tool", "1", "name hit 1"),
            ("beta-tool", "1", "name hit 2"),
            ("unrelated", "1", "mentions tool in description"),
        ]);
        let candidates = index
            .trigrams
            .candidates("tool")
            .expect("4-byte query uses trigrams");
        assert_eq!(candidates, vec![0, 1, 2]);
        assert_eq!(index.search("tool", 2).len(), 2);
        let all = index.search("tool", 10);
        assert_eq!(all.len(), 3);
        assert_eq!(all[2].name, "unrelated");
    }

    #[test]
    fn run_blocking_init_task_returns_value_and_maps_panics() {
        let value = run_blocking_init_task("test-ok", async { Ok(42usize) })
            .expect("blocking init task succeeds");
        assert_eq!(value, 42);

        let err = run_blocking_init_task::<(), _>("test-panic", async {
            panic!("simulated init panic");
        })
        .expect_err("panicking worker must map to error");
        assert!(err.to_string().contains("test-panic worker panicked"));
    }

    #[test]
    fn rpm_trigram_prefilter_lazy_ranking_parity_and_zero_alloc_suggest() {
        use crate::core::packages::search::SearchRanker;

        let records = [
            ("tree.x86_64", "2.2.1-4.fc44", "File system tree viewer"),
            ("tree-i18n-fr.noarch", "2.2.1-4.fc44", "French locale"),
            ("tree-cli.x86_64", "1.0-1.fc44", "CLI helper"),
            ("my-tree-tool.x86_64", "1.0-1.fc44", "Word boundary hit"),
            ("t-r-e-e.noarch", "1.0-1.fc44", "fuzzy tree description"),
            ("zzztree-i18n-de.noarch", "1.0-1.fc44", "langpack substring"),
            ("unrelated.noarch", "1.0-1.fc44", "no match here"),
            ("desc-only.noarch", "1.0-1.fc44", "contains tree in summary"),
        ];
        let index = PackageIndex::from_rpm_records(&records);

        // Verify TrigramIndex is populated for RPM indices (names + descriptions)
        // and excludes unrelated rows before SearchRanker scoring.
        let candidates = index
            .trigrams
            .candidates("tree")
            .expect("4-byte query must use trigrams");
        assert!(candidates.contains(&0));
        assert!(candidates.contains(&4));
        assert!(candidates.contains(&7));
        assert!(!candidates.contains(&6));

        // Verify exact ranking parity against exhaustive SearchRanker scoring
        // across every limit cutoff (exercising lazy bucket short-circuiting).
        let mut exhaustive_ranker = SearchRanker::new("tree");
        let mut expected: Vec<_> = records
            .iter()
            .enumerate()
            .filter(|(_, (name, _, desc))| {
                name.to_lowercase().contains("tree") || desc.to_lowercase().contains("tree")
            })
            .map(|(idx, (name, _, _))| {
                (
                    exhaustive_ranker.score(&name.to_lowercase(), SearchNameKind::RpmIdentity),
                    *name,
                    idx,
                )
            })
            .collect();
        expected.sort_unstable();
        let expected_names: Vec<&str> = expected.iter().map(|(_, name, _)| *name).collect();

        for limit in [1, 2, 3, 4, 5, 7, 20] {
            let actual = index.search("tree", limit);
            let actual_names: Vec<&str> = actual.iter().map(|p| p.name.as_str()).collect();
            assert_eq!(
                actual_names,
                expected_names[..limit.min(expected_names.len())],
                "RPM lazy bucket ranking diverged at limit={limit}"
            );
        }

        // Verify suggest() uses cached `names` slice and preserves fuzzy ranking.
        assert_eq!(index.names.len(), records.len());
        let suggestions = index.suggest("tree", 3);
        assert_eq!(suggestions.len(), 3);
        assert_eq!(suggestions[0], "tree.x86_64");
        assert!(
            index
                .suggest("trcli", 5)
                .iter()
                .any(|n| n == "tree-cli.x86_64")
        );
        assert!(index.suggest("tree", 0).is_empty());
        assert!(index.suggest("", 5).is_empty());
    }

    #[test]
    fn trigram_intersection_short_circuits_and_handles_uppercase_and_false_positives() {
        let mut acc = vec![0, 5, 9];
        intersect_sorted_in_place(&mut acc, &[3, 5, 10]);
        assert_eq!(acc, vec![5]);

        let disjoint =
            PackageIndex::from_records(&[("abc", "1", ""), ("bcd", "1", ""), ("cde", "1", "")]);
        let candidates = disjoint.trigrams.candidates("abcde").expect("5-byte query");
        assert!(candidates.is_empty());

        let literal = fixture_index();
        assert_eq!(literal.search("FIREFOX", 1)[0].name, "firefox");

        let rpm = PackageIndex::from_rpm_records(&[
            ("tree.x86_64", "1", "viewer"),
            ("abczzzbcd.x86_64", "1", "no match"),
        ]);
        assert_eq!(rpm.search("TREE", 1)[0].name, "tree.x86_64");
        assert!(rpm.search("abcd", 5).is_empty());
    }

    #[serial_test::serial]
    #[test]
    fn native_index_entry_points_validate_manager_and_backend() {
        let dir = tempfile::tempdir().expect("tempdir");
        let apt_mock = Arc::new(crate::package_managers::mock::MockPackageManager::new_in(
            "debian",
            dir.path(),
        ));
        let arch_mock = Arc::new(crate::package_managers::mock::MockPackageManager::new_in(
            "arch",
            dir.path(),
        ));
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", None::<&str>),
                ("OMG_DISTRO", None::<&str>),
            ],
            || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime");
                let native_for_apt = rt.block_on(PackageIndex::for_package_manager(apt_mock));
                let native_for_arch = rt.block_on(PackageIndex::for_package_manager(arch_mock));
                let _native_default = PackageIndex::new();
                // At most one backend matches this host, so at least one manager
                // must fail native backend validation.
                assert!(native_for_apt.is_err() || native_for_arch.is_err());
            },
        );
    }

    #[test]
    fn bloom_filter_clamps_extreme_expected_items_without_overflow() {
        let min_filter = PackageBloomFilter::new(0);
        assert_eq!(min_filter.num_bits, 4096);

        let mut max_filter = PackageBloomFilter::new(usize::MAX);
        assert_eq!(max_filter.num_bits, MAX_BLOOM_BITS);
        max_filter.insert("ripgrep");
        assert!(max_filter.might_contain("ripgrep"));
    }
}

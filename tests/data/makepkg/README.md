Authentic `.PKGINFO` and `.BUILDINFO` metadata extracted from packages built by `makepkg 7.1.0` in the Arch compatibility guest.

Fixtures:
- `split-main.PKGINFO` / `split-main.BUILDINFO`: split package (`pkgbase = omg-split-base`, `pkgname = omg-split-main`), epoch `2:1.4.2-3`, `arch = x86_64`, empty `url = `, default `packager = Unknown Packager`, and `xdata = pkgtype=split`.
- `split-docs.PKGINFO` / `split-docs.BUILDINFO`: companion `arch = any` split package from the same `pkgbase`.
- `any-metadata.PKGINFO` / `any-metadata.BUILDINFO`: `arch = any` package with explicit `url`, `PACKAGER` (`OMG Maintainer <maintainer@example.org>`), multiple `license` / `depend` / `optdepend` / `provides` / `backup` entries.

## Evaluation of `alpm-pkginfo` and `alpm-buildinfo`

Evaluated against the pinned `archlinux/alpm` monorepo revision (`a76c72b44c382e683f9e5556eaf344d4ebc39cdb`):
- `alpm-pkginfo 0.7.0` requires non-empty `url: alpm_types::Url` and `packager: alpm_types::Packager` (`Name <email>`). Authentic `makepkg 7.1.0` output from local AUR builds routinely emits `url = ` (when a PKGBUILD omits `url`) and `packager = Unknown Packager` (when `PACKAGER` is unset in `makepkg.conf`), so `alpm-pkginfo` rejects valid `makepkg` outputs like `split-main.PKGINFO` and `tests/data/mtree/makepkg-links.pkg.tar`.
- `alpm-buildinfo 0.6.0` similarly requires `packager: alpm_types::Packager` and introduces a new unvendored dependency (`serde_more 0.1.4`).
- `src/package_managers/aur/artifact_inspector.rs` therefore retains its strict key-value parser while validating `pkgname`, `pkgbase`, `pkgver`, and `arch`/`pkgarch` directly through the pinned `alpm-types` crate (`Name`, `FullVersion`, `Architecture`). Re-evaluate full crate replacement once upstream `alpm-pkginfo`/`alpm-buildinfo` support empty `url` and `Unknown Packager` parity.

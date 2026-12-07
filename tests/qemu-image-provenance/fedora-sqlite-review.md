# Fedora 44 SQLite baseline supplement

Scoped strictly to the Fedora QEMU CI baseline. Custom SQLite packages are CI fixtures (`2.omgci.walreset3.fc44`), not official signed Fedora updates or a user package-policy change.

## Owning pins and workflows

- Source/patch/key/builder pins: [fedora-sqlite.json](fedora-sqlite.json) (upstream `sqlite-3.51.2-2.fc44.src.rpm`, Fedora 44 key `36F612DCF27F7D1A48A835E4DBFCF71C6D9F90A6`, SQLite WAL backport [fe57e14](https://github.com/sqlite/sqlite/commit/fe57e14b49f9189b56da8233ab3415ce5ff6b1ff))
- Native `rpmbuild -ba` supply workflow (retains full `%check` and 1,024 soft FD limit so `oserror-1.1.3` executes): [.github/workflows/fedora-sqlite.yml](../../.github/workflows/fedora-sqlite.yml)
- Archived full review notes: [Git history](https://github.com/omg-cli/omg/blob/49fccb5b18213d26be503e75f7123d76ef6dc1c5/tests/qemu-image-provenance/fedora-sqlite-review.md)

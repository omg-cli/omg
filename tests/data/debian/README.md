# Debian APT & dpkg Parity Fixtures

This directory contains synthetic, inert Debian control-file and APT repository
metadata fixtures designed to exercise Debian Policy §5.1 (deb822 syntax),
Debian Policy §5.6.12 (version comparison), Debian Policy §7.2 (binary
dependencies), the Debian Multiarch Specification (`Multi-Arch: same`,
`foreign`, `allowed`, `no`, and `Architecture: all`), `dpkg(1)` package states,
and `sources.list(5)` deb822 source stanzas.

None of these files contain executable payloads, private keys, or real user
data.

## Fixture Inventory & SHA-256 Checksums

| File | Size (bytes) | SHA-256 |
| --- | ---: | --- |
| `dpkg-status.fixture` | 5127 | `bc1aee93e52c974be28e9e119071000b9297cac6b2cf1168aad9d3594dafbe02` |
| `apt-packages.fixture` | 4294 | `d25909575fa43f7a3c2110be82ee39a6d54639be351fd1343f0a7a359e8759c2` |
| `debian.sources.fixture` | 763 | `bdd485e0d564cc247486c9c6d1d27da0087c05fbb2b8b244ad4399ef5ace2c62` |

## Coverage Notes

### `dpkg-status.fixture`

Models `/var/lib/dpkg/status` stanzas per Debian Policy §5.1 and `dpkg(1)`:

- **`Multi-Arch: same`**: co-installed `libc6:amd64` and `libc6:i386` (same
  package name, distinct concrete architectures, shared `Source: glibc`), plus
  `libssl3t64:amd64` with explicit versioned `Source: openssl (3.0.14-1~deb12u2)`.
- **`Multi-Arch: foreign`**: `ca-certificates` (`Architecture: all`) and `mawk`
  (`Architecture: amd64`).
- **`Multi-Arch: allowed`**: `python3` (`Architecture: amd64`) with versioned
  virtual package `Provides: python3-supported (= 3.11)`.
- **`Multi-Arch: no`**: `dpkg` (`Architecture: amd64`, `Essential: yes`).
- **Non-installed `dpkg` states**: `nginx-common` (`Status: deinstall ok config-files`)
  and `unattended-upgrades` (`Status: install ok half-configured`, testing
  fail-closed rejection of incomplete dpkg states in security inventories).
- **Folded multi-line fields & virtual packages**: folded `Depends`, `Pre-Depends`,
  `Provides`, `Breaks`, `Replaces`, multi-paragraph `Description` with `.`
  separator, and virtual providers (`awk`, `glibc-2.36-1`, `dpkg-db-backup`).

### `apt-packages.fixture`

Models `/var/lib/apt/lists/*_Packages` deb822 stanzas across components
(`main`, `contrib`, `non-free-firmware`) and architectures (`amd64`, `i386`,
`all`), including epochs, tilde pre-releases (`~deb12u1`), multiarch
co-installable libraries, alternative dependencies (`debconf | debconf-2.0`),
and `:any` architecture qualifiers (`python3:any`).

### `debian.sources.fixture`

Models `/etc/apt/sources.list.d/debian.sources` in APT's deb822 format
(`sources.list(5)`):

- Primary stanza (`bookworm`, `bookworm-updates`) with multi-architecture
  declaration (`amd64 i386`) and an inline multi-line `Signed-By:` ASCII-armored
  OpenPGP block (synthetic non-functional test block with `.` blank-line
  delimiter).
- Security stanza (`bookworm-security`) referencing an external keyring path
  (`Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg`).

## References

- Debian Policy Manual §5.1 (Syntax of control files / deb822):
  <https://www.debian.org/doc/debian-policy/ch-controlfields.html#syntax-of-control-files>
- Debian Policy Manual §5.6.12 (Version):
  <https://www.debian.org/doc/debian-policy/ch-controlfields.html#version>
- Debian Policy Manual §7.2 (Binary Dependencies):
  <https://www.debian.org/doc/debian-policy/ch-relationships.html#binary-dependencies-depends-recommends-suggests-enhances-pre-depends>
- Debian Multiarch Specification:
  <https://wiki.debian.org/Multiarch/HOWTO> and
  <https://wiki.debian.org/Multiarch/Implementation>
- `sources.list(5)` (deb822-style format):
  <https://manpages.debian.org/bookworm/apt/sources.list.5.en.html>

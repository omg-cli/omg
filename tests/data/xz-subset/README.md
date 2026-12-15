# XZ decoder fixtures

These archives exercise single- and multi-block decoding, including streams with SHA-256 block checks. Runtime extraction, AUR inspection and the native package database readers consume the same checked-in inputs. The generator defines the archive layouts. [Generator](generate.sh) · [Runtime extraction tests](../../../src/runtimes/common.rs) · [AUR reader](../../../src/package_managers/aur/artifact_inspector.rs)

To regenerate from the repository root on Linux:

```sh
bash tests/data/xz-subset/generate.sh
```

Review any binary differences alongside the decoder test results. The regeneration test compares all seven outputs with the committed bytes under a restrictive umask and custom tar and XZ settings. [Reproducibility test](../../../scripts/test_xz_fixtures.py)

The original decoder comparison used a specific Node archive and a SHA-256 fixture. Its results did not establish the cause of the intermittent CRC64 failure in [issue #621](https://github.com/omg-cli/omg/issues/621). [Historical inputs and observations](https://github.com/omg-cli/omg/blob/96551830924cabbc65b023ed244963d12c6b6036/tests/data/xz-subset/README.md)

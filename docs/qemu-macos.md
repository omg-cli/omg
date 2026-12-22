---
title: macOS release smoke
sidebar_position: 63
description: Run macOS package smoke tests on a native runner
---

# macOS release smoke

Use a disposable Apple Silicon Mac. The smoke runner installs and removes the Homebrew `tree` package on the host. For the hosted runner, dependencies, digest source and uploaded evidence, see the [native smoke job](../.github/workflows/release-smoke.yml).

## Run a published archive locally

On an Apple Silicon Mac with Homebrew, `gh` authentication, GNU coreutils,
`jq`, and a disposable Homebrew state, resolve the latest published tag. The
pin file must contain the GitHub asset digest for the exact archive.

```bash
TAG="$(gh release view --repo omg-cli/omg --json tagName --jq .tagName)"
gh api "repos/omg-cli/omg/releases/tags/$TAG" \
  --jq '.assets[] | select(.name | endswith("-aarch64-darwin.tar.gz")) | "\(.digest | sub("^sha256:"; ""))  \(.name)"' \
  > smoke-digest-pins.txt
```

Check that the file contains one 64-character SHA-256 digest and the expected archive name. Then run the smoke test:

```bash
HOMEBREW_NO_AUTO_UPDATE=1 OMG_SMOKE_DIGEST_PIN_FILE="$PWD/smoke-digest-pins.txt" \
  ./scripts/release-smoke.sh --release "$TAG" --distro macos --executor native
```

For a staged archive, use `--staged-dir DIR` with an explicit tag and a digest recorded independently of that staged directory. Keep the pin file and `results.json` with the release evidence.

For the individual package contracts and failure cases, see the [smoke runner fixtures](../scripts/test-release-smoke.sh). Use the hosted run's case results and transcript when reporting release acceptance.

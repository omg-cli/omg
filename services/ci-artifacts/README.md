# CI artifact transport

Closed-interface Worker (`omg-ci-artifacts`) serving read-only PR compiler-cache credentials and curated public SQLite dependency bytes. It does not run code, deploy Containers, perform AI work, or list buckets. Transport success is not provenance admission; consumers verify hashes, signatures, and attestations independently.

## Owning code and workflows

- Routes, size/cache limits, and OIDC/token validation: [src/index.ts](src/index.ts), [wrangler.jsonc](wrangler.jsonc)
- Deployment & R2 seed workflow: [../../.github/workflows/cloudflare-artifacts.yml](../../.github/workflows/cloudflare-artifacts.yml), [deploy.mjs](deploy.mjs), [../../scripts/ci-r2-cache.py](../../scripts/ci-r2-cache.py)
- Portable PR cache caller: [../../.github/workflows/ci.yml](../../.github/workflows/ci.yml)

## Verify locally

Reuses dependencies from `services/ci/package.json`:

```sh
bun install --cwd services/ci --frozen-lockfile --ignore-scripts
bun test services/ci-artifacts/test/worker.test.ts
bun run --cwd services/ci tsc --project ../ci-artifacts/tsconfig.json --noEmit
node --test services/ci-artifacts/test/deploy.test.mjs
python3 -B -m unittest discover -s scripts -p test_ci_r2_cache.py -v
node services/ci/node_modules/wrangler/bin/wrangler.js deploy --dry-run \
  --config services/ci-artifacts/wrangler.jsonc --outdir "$RUNNER_TEMP/artifact-worker-dry-run"
```

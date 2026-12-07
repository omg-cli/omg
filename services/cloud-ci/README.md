# OMG Cloudflare portable CI

Portable Rust verification Worker (`omg-cloud-ci`) running trusted image commands against an exact commit mirrored into the `omg-ci/omg` Artifacts repository. GitHub credentials stay in the separate trusted courier/publisher.

See the [November retirement record](../../docs/operations/plain-cloudflare-ci.md#retired-automation) for automation status. Portable receipts do not replace native, coverage, Docker, QEMU, or release gates.

## Owning schemas and runners

- Verification & test-audit contracts: [src/contract.ts](src/contract.ts), [src/test-audit-contract.ts](src/test-audit-contract.ts), [src/verification-schema.ts](src/verification-schema.ts)
- Coding request schema: [../ci-coder/src/request.ts](../ci-coder/src/request.ts)
- Seven-check Rust plan & isolated runner: [runner/plan.mjs](runner/plan.mjs), [runner/run.mjs](runner/run.mjs), [runner/portable-process.mjs](runner/portable-process.mjs)
- Base image & Wrangler pins: [Dockerfile.base](Dockerfile.base), [Dockerfile](Dockerfile), [wrangler.jsonc](wrangler.jsonc)

## Operator rollout checks

1. Pause new courier admissions with the `rollout-lock` task in `.github/workflows/cloud-ci.yml` (`omg-ai-review-global` / `omg-cloud-dependencies`, 30-minute lease) and wait for active backends to finish before deploying.
2. Deploy matching Worker, coder, and courier pins coherently. Never reuse old-image receipts or CodeLoud digests.
3. Verify completed rollout and run the finite operator probe before releasing the lock:

```sh
python3 scripts/check-cloud-ci-rollout.py \
  --image-digest 'sha256:<expected manifest digest>' \
  --evidence-dir '<private evidence directory>'

gh workflow run cloud-ci.yml --repo omg-cli/omg --ref main \
  -f task=runtime-probe \
  -f expected_controller='<accepted-main-sha>' \
  -f rollout_lock_run='<active-hold-run-id>'
```

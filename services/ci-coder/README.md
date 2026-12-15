# OMG coding Worker

Private Worker (`omg-ci-coder`) running OpenCode in a SQLite Durable Object with direct Workers AI inference. GitHub credentials stay in the separate trusted publisher; merging, approval, deployment, and releases remain human-controlled and require existing native/QEMU gates.

All coding, test-audit, diagnosis, and dependency tasks use the 168-byte minimal root selected by the blinded ablation trials ([2026-12-04 Rust repair trial](../../docs/benchmarks/worker-skill-ablation-2026-12-04.md)). The vendored skill registry and `read_skill` tool are retired.

## Verify locally

```sh
bun install --cwd services/ci-coder --frozen-lockfile --ignore-scripts
bun run --cwd services/ci-coder check
bun run --cwd services/ci-coder test
bun run --cwd services/ci-coder build
```

## Owning contracts and secrets

- Instruction policy & runtime identity: [src/instruction-profiles.ts](src/instruction-profiles.ts), [src/runtime.ts](src/runtime.ts), [src/skills.ts](src/skills.ts)
- Request, tool, and dependency admission schemas: [src/request.ts](src/request.ts), [src/tools.ts](src/tools.ts), [src/dependency.ts](src/dependency.ts), [src/test-audit.ts](src/test-audit.ts)
- Secrets (`CODER_API_TOKEN`, `CI_API_TOKEN`): store via Wrangler secret stdin only, never in source or model context. Pin `CI_IMAGE_DIGEST` and `CI_VERIFIER_REVISION` in [wrangler.jsonc](wrangler.jsonc) to match `omg-cloud-ci` and courier policy.
- Live read-only runtime probe (does not publish issues or PRs):

```sh
bun services/ci-coder/test/harness-runtime.mjs <exact-commit> <main> <isolated-probe-id> <attempt>
```

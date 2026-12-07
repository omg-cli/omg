# OMG CI inspector

Owner-only, stateless inspection (`POST /inspect`) and source review (`POST /review`) of caller-supplied CI evidence for `omg-cli/omg`. The Worker has no GitHub credentials, shell access, or publication authority; its output is advisory and never certifies a passing check or valid bug without external verification.

See the [November retirement record](../../docs/operations/plain-cloudflare-ci.md#retired-automation) for automation status. Configure `CI_INSPECTOR_TOKEN` as a Worker secret.

## Owning schemas and limits

- Snapshot inspection & HTTP handler: [src/snapshot.ts](src/snapshot.ts), [wrangler.jsonc](wrangler.jsonc)
- Source review schemas, tool limits, and budgets: [src/review-contract.ts](src/review-contract.ts), [src/review-http.ts](src/review-http.ts), [src/review-tools.ts](src/review-tools.ts), [src/review.ts](src/review.ts)

## Verify locally

From `services/ci-inspector`:

```sh
bun install --frozen-lockfile
bun test
bun run check
bun run build
```

`bun run build` performs a Wrangler dry run; there is deliberately no deploy script.

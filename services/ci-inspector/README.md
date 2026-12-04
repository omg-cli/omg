# OMG CI inspector

The [November retirement record](../../docs/operations/plain-cloudflare-ci.md#retired-automation) covers the inspector, coder and portable CI Workers.

Owner-only, stateless inspection of caller-supplied CI evidence for `omg-cli/omg`. The Worker does not fetch GitHub, execute builds, rerun jobs, change source or store snapshots. The caller collects actual GitHub evidence and chooses what to send to Workers AI. Repository and commit fields describe that submitted evidence and do not independently attest its origin or freshness.

`POST /inspect` requires `Authorization: Bearer <CI_INSPECTOR_TOKEN>` and `Content-Type: application/json`. Configure the bearer token as a Worker secret. No GitHub credential belongs on the Worker.

Use the [snapshot schema](src/snapshot.ts) for job and failed-step fields and limits. The HTTP handler caps the request at 128 KiB. The CLI must disclose any truncation when it collects evidence.

Code Mode exposes only `listJobs` and `readFailedStep`. Tool arguments are parsed again at execution, with a shared 12-call budget. The sandbox has no environment bindings or outbound network access. The executor timeout is 10 seconds. The model loop allows four steps, 800 output tokens per step and no automatic model retries. A 30-second abort signal is supplied to the model SDK. Provider-side cancellation and synchronous sandbox CPU termination need real platform acceptance. The Worker CPU setting is 1,000 ms.

The model is `@cf/deepseek-ai/deepseek-v4.1-flash-1017`, with explicit `reasoning_effort: none` through per-call Workers AI provider options. This uses the direct AI binding. No AI Gateway is configured. Inference and Dynamic Worker usage incur their published platform charges. Grant eligibility and invoice deductions require separate confirmation.

Responses contain the supplied identity plus `summary`, `model`, `usage`, `codeExecutions` and `snapshotToolCalls`. A summary requires at least one completed Code Mode call and one successful snapshot tool call. Summaries are capped at 16,000 characters. The [Worker configuration](wrangler.jsonc) enables invocation logs and traces. The handler does not explicitly log the submitted snapshot. Responses use `Cache-Control: no-store`. This is an advisory explanation. Its output is not a required CI check or proof that a test passed.

From this directory, use Bun 1.4.4 and run `bun install --frozen-lockfile`, `bun test`, `bun run check` and `bun run build`. Build performs a Wrangler dry run. There is deliberately no deploy script. Unit fixtures verify request admission and tool behavior. A deployed acceptance must separately establish the exact model call, actual sandbox tool composition, blocked egress and runtime limits using an isolated snapshot.

The [source](tsconfig.json) and [test](tsconfig.test.json) TypeScript configurations check their runtime types separately.

## Source and PR review

`POST /review` uses the same owner authorization. The [HTTP handler](src/review-http.ts) caps the complete request at 512 KiB. The [source review schema](src/review-contract.ts) accepts up to 256 KiB of UTF-8 content per source file and defines the optional audit paths, runtime evidence and CI failures. The Worker recomputes each Git blob ID. The external verifier must still establish that the blob belongs to the supplied path and commit.

The reviewer must read source and every supplied CI failure through read-only Code Mode tools. A separate step returns the structured result with tools disabled. Neither phase grants shell access or GitHub credentials. See the [source tool limits](src/review-tools.ts) and [review steps and budgets](src/review.ts).

The response is discriminated by `kind`. `no-findings` has a summary. `candidates` has a summary and at most three candidates. Each candidate has `title`, `impact`, exact source `evidence`, nullable `proposedFix` and service-owned `verification: uncorroborated`. Evidence includes `path`, `blobSha`, `lineStart`, `lineEnd` and a verbatim `quote`. Invalid quotes, ranges or identities reject the response. All successful responses include identity, actual model usage for each phase, `codeExecutions`, `sourceToolCalls` and `publication: requires-verifier`. The source and response contracts are exported by `src/review-contract.ts` and `src/review-http.ts`.

Responses also include `suppliedPaths`, `readPaths` and `readDiff`. A path enters `readPaths` only after a successful source read; a nonempty successful diff read sets `readDiff`. Candidate evidence must reference a path actually read. These receipts attest source excerpts and touched diff chunks, not complete file or diff coverage. The trusted collector reports supplied but unread files explicitly and does not claim model review during `--snapshot-only` collection.

A proposed fix contains at most three exact, unique `oldText`/`newText` source replacements and one new regression test. Existing tests and configuration files are not admitted source edit targets. For OMG Rust proposals, the designated test path for candidate N is `tests/ci-review-<first12CommitSha>-N.rs`. The inspector retains the original JavaScript path policy additively, but the OMG coder, verifier and publisher admit the Rust production-source and designated Rust regression policy; inspector schema acceptance alone does not authorize publication. Its record includes `content` and `expectedTestName`. The service can check only the submitted path set; the external verifier must reject a designated path that already exists elsewhere in the complete Git tree. It must also execute the named meaningful assertion against the intact base and patched source, distinguish product failures from setup failures, run affected portable checks, and establish patch/commit identity before any verified regular fix PR publication for human review. A model proposal and matching source quote alone do not establish a bug or passing fix. The service has no publication tools.

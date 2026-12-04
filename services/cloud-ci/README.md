# OMG Cloudflare portable CI

This Worker ports CodeLoud's `@cloudflare/ci` 0.2.0 pipeline with its reviewed Bun patches, Sandbox 0.12.14 runtime and an OMG Rust image. Trusted image commands run against an exact commit mirrored into the `omg-ci/omg` Artifacts repository. GitHub credentials stay in the trusted courier/publisher, outside candidate execution and model tools.

The [coding request schema](../ci-coder/src/request.ts) and [verification request schema](src/contract.ts) define the current interfaces. The [adaptation research](https://github.com/omg-cli/omg/blob/ce6ad19d0d99348099642b92522f4b07e86d15f4/docs/operations/cloudflare-ci-adaptation-research.md), [activation questions](https://github.com/omg-cli/omg/blob/ce6ad19d0d99348099642b92522f4b07e86d15f4/docs/operations/cloudflare-ci-research-open-questions.md) and [October 2026 implementation plan](https://github.com/omg-cli/omg/blob/23f42cddbd5201d7734614a16542a79eef08163f/docs/plans/2026-10-20-opencode-pipeline.md) record the port decisions.

## Deployment and acceptance

As of 2026-10-20, the owner has deployed `omg-cloud-ci`, `omg-ci-coder` and `omg-ci-inspector`. Deployment alone does not establish passing portable checks, a successful OpenCode repair, or a verified fix PR. Complete hosted fix-to-PR acceptance remains pending. Existing OMG native, coverage, Docker, QEMU and release gates remain required; this portable receipt does not replace them.

The actual image digest and verifier revision are pinned in `wrangler.jsonc` and must agree with the coder and trusted courier policy. A copied CodeLoud digest or earlier successful receipt is not evidence for a new OMG image or source revision.

### Renew an existing audit across a controller change

Ordinary campaign admission still requires the parent's controller. A reviewed renewal is a separate, owner-controlled policy delivered through repository variable `OMG_CI_AUDIT_RENEWAL`. The review and recovery configuration writers alone materialize its bounded JSON at `$HOME/ci/test-audit-renewal.json` with mode `0600` and exclusive creation; their existing cleanup removes it. Candidate files, model output and workflow inputs cannot supply this policy. The disabled historical source transition remains unchanged.

While holding both rollout admission groups, fetch the actual latest terminal parent and its publication conclusion. Bind `kind: test-audit-controller-renewal`, repository, branch, enabled/publish flags, exact parent run/attempt, `parentController`, prior `source`, `manifestDigest`, `inventoryDigest`, `priorImageDigest`, publication conclusion, new `targetController`, `imageDigest` and `verifierRevision`. Use the verified runtime and parent receipts for these values. The target controller is the accepted immutable controller SHA supplied after verification, so no source commit must contain its own hash. Set and read back the owner variable and retain its exact JSON and admitted record hash with activation evidence.

The unchanged planner chooses the cursor and resnapshot. Recovery and intake independently validate the policy, actual terminal publication, current main and runtime; the new source inherits no formatting, inventory execution or test-proof credit. Ordinary descendants keep their normal admission path. Once the renewed child has durable provenance and normal continuation ownership, retire the temporary owner variable explicitly. Malformed, oversized or stale policy holds renewal; it does not bypass the original controller gate.

### Admit a completed image rollout

Dispatch the existing `Cloudflare verification` workflow on `main` with task `rollout-lock`. Its workflow group holds `omg-ai-review-global` and its job group holds `omg-cloud-dependencies`, both with `queue: max` and `cancel-in-progress: false`. New AI reviews stay enabled and queue while existing couriers finish. [GitHub supports concurrency at both workflow and job level](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency); each queue holds at most 100 pending entries, so inspect capacity before dispatch.

Admission is locked only after the hold **step** is running, not merely when the workflow is in progress. Verify the dedicated run owns both groups through the [concurrency-group API](https://docs.github.com/en/rest/actions/concurrency-groups), then wait for all remote backends and coder operations to finish. The lock has no credentials, checkout or deployment authority. It expires after 30 minutes; check its live step and remaining lease before every activation mutation. If it fails, is cancelled or expires, stop activation and reacquire a fresh lock before continuing. Do not deploy unless the remaining lease covers deployment, rollout verification and rollback. Inspector-only independent reviews use a separate group and are not paused; this lock does not authorize changing their runtime or policy during the window.

While holding both groups, deploy the matching CI Worker and coder configuration and update their courier/controller policy pins coherently. Release only the dedicated lock run after readiness, authenticated plan preflight and pin readback succeed. Never cancel real reviews to acquire it. Verify the first resumed courier's actual pins rather than assuming queued configuration refreshed.

Pause new courier admissions and wait for active backends to finish before deploying an image. Keep admissions paused until the readiness check succeeds. [Cloudflare deployment success starts a rollout](https://developers.cloudflare.com/containers/configuration/rollouts/); old instances can still serve requests until replacement finishes. Durable Object storage survives that replacement, so saved metadata alone cannot prove a command still has its original filesystem.

After deployment, run this check from the repository root with the expected digest from `wrangler.jsonc`:

```sh
python3 scripts/check-cloud-ci-rollout.py \
  --image-digest 'sha256:<expected manifest digest>' \
  --evidence-dir '<private evidence directory>'
```

The check uses the existing `CLOUDFLARE_API_TOKEN`. A local operator can instead pass `--wrangler-auth-file <existing Wrangler config/default.toml>` to reuse OAuth. It creates no credentials and performs only authenticated reads. Exit code zero requires a completed rollout, the intended image and application version, completed steps, a fully updated fleet, and a second matching readback. No running container slots are required. Missing evidence, an active or superseding rollout, or a changed target holds admission. A deployment with no container change must still match its existing completed target.

After this gate succeeds, run the existing authenticated plan preflight, then resume courier admissions. This is an operator deployment check; the CI Worker and candidate runners receive no new administrative credentials. It does not certify passing tests or replace the final receipt verifier.

Before releasing the rollout hold, run the finite operator probe against the accepted main controller:

```sh
gh workflow run cloud-ci.yml --repo omg-cli/omg --ref main \
  -f task=runtime-probe \
  -f expected_controller='<accepted-main-sha>' \
  -f rollout_lock_run='<active-hold-run-id>'
```

The probe uses the existing protected service credentials to check verifier health, a fresh source-only coder diagnosis and a stateless inspector call. It requires the live hold owners and enough lease time for verification and rollback. Keep its sanitized runtime receipt with provider-side before/after readbacks of the active Worker versions, bindings, policy pins and monitoring. These checks establish model and tool execution; native, coverage, QEMU and product-test acceptance remain separate. The task neither continues an audit campaign nor publishes a repair.

## Rebuild the stable runtime base

`Dockerfile.base` reconstructs the custom toolchain from digest-pinned Sandbox 0.12.14, Node 24.22.1 and Rust 1.95.0 stages. It preserves Python 3.12.15, the candidate account, system prerequisites and the Sandbox entrypoint. Bun 1.4.4 is checked against both its official archive digest and extracted binary digest. Candidate Python uses the updated system certificate bundle.

Build and publish that base in the existing hosted builder first. Replace the final `Dockerfile` FROM digest with the verified private base digest, then run the existing hosted image probe on the committed source. Preserve all frozen-file, manifest, local/remote linkage and Linux smoke checks. The final image installs its frozen runner dependencies and verifies prepared fixture ownership as the unprivileged candidate.

Update the Worker, coder and trusted courier image/verifier pins only after that image passes. A new SDK lockfile or a dry Worker build does not establish that the matching image was built or deployed. Existing image and receipt pins remain authoritative until the coordinated update is accepted. Do not reuse old-image snapshots or receipts as evidence for the replacement runtime.

## Authenticated API and source identity

`POST /runs` accepts `{repository:"omg-cli/omg",sha:"<40 lowercase hex>",ref:"refs/heads/main",runId:"123",attempt:"1"}`. Only `main` is admitted. Mirror the exact Git object before sending the request. Owner application routes require `Authorization: Bearer <CI_API_TOKEN>`; the schema in `src/contract.ts` is authoritative. The Sentry webhook uses its own signature authentication described below.

The response identifies the run and its status/receipt routes. Poll `GET /runs/<id>` for Workflow status. Admit `GET /runs/<id>/receipt` only after checking the complete source identity, trusted image and plan hashes, required checks, and every referenced log/report hash. Missing receipts, incomplete Workflows, failed checks and identity conflicts are not success. Failed attempts remain evidence; do not reuse their identities to manufacture a new passing result.

## Seven-check Rust plan

`runner/plan.mjs` defines the complete required list for `refs/heads/main`:

| Check | Actual trusted recipe |
| --- | --- |
| `frozen-dependencies` | `cargo fetch --locked`, frozen Bun installation and dependency installation for all three required services |
| `source-format` | `cargo fmt --all -- --check`; a failure blocks dependent checks |
| `rust-portable-tests` | `scripts/run-native-contracts.py` under `pgp,license` and `debian-pure`, with platform explicitly recorded as portable |
| `script-contracts` | Shell syntax, Python script unit discovery and the three explicit Python test files in `runner/run.mjs` |
| `cloud-ci-service` | Required service source present; its `check`, `build` dry-run and `test` scripts |
| `ci-coder-service` | Required coding service source present; its `check`, `build` dry-run and `test` scripts |
| `ci-inspector-service` | Required inspector source present; its `check`, `build` dry-run and `test` scripts |

The portable Rust reports are `rust-pgp-license-junit.xml` and `rust-debian-pure-junit.xml`. This is not CodeLoud's renderer/browser/channel or Windows plan. The toolchain includes Rust 1.95.0 and pinned Bun/Node versions; `runner/plan.mjs` is the source of truth.

Verification requests add the fixed `regression-red-green` recipe. It requires one named new Rust regression to fail with an observed assertion on the original source, then pass after the validated repair, with the proposal applied to all required portable runners. Compiler, setup, missing-test and timeout failures are not behavioral RED. Receipts bind both raw regression reports to their summary hashes; coder and publisher fetch/hash those objects before admission. Dependency changes require their own receipts.

## Existing-test verification

The separate `testAudit` request is mutually exclusive with repair `verification`. It binds the exact original Git source and selects one existing root integration test or qualified `omg_lib` test. The [audit contract](src/test-audit-contract.ts) defines two purposes:

- `existing-test-sensitivity` executes only original/intact GREEN and original/fault intended assertion 101. It records sensitivity to the selected fault, with no changed paths or publication authority.
- `existing-test-strengthening` requires old/intact GREEN, old/fault GREEN, stronger/fault intended assertion 101 and stronger/intact GREEN. It preserves all original test bytes and adds one assertion inside the selected function.

The controlled fault remains private and is restored. Normal portable checks receive intact production source and, for strengthening, only the stronger test. Receipts and raw reports use a distinct `-ta-` run identity. Consumers refetch the named reports and validate their actual compiler, catalog, execution and digest joins. A historical name or selected source file earns no current execution credit. Unsupported or native-only cases remain held. See [the queue and interpretation rules](https://github.com/omg-cli/omg/blob/ce6ad19d0d99348099642b92522f4b07e86d15f4/docs/operations/cloudflare-autonomous-repair.md#existing-test-audit).

Audit-only source files allow up to 256 KiB of UTF-8 bytes each, with a 1 MiB request envelope. Full bytes cross the trusted process boundary in at most 88 base64 chunks of 16,000 characters. Normal repair collection remains limited to 24,000-byte sources and 64 KiB CI requests. The coder's audit state cap is 1.5 MiB; private review records have a separate 2 MiB cap. Oversized input fails admission rather than being truncated.

## Execution and storage boundaries

Candidate commands run as UID/GID 10001 with a scrubbed environment, protected tracked source and explicit writable build/cache directories (`runner/portable-process.mjs`). This boundary does not disable network access. JUnit and exit codes are test observations, not independent proof that an arbitrary generated assertion describes a real product defect. Native/QEMU lifecycle and platform acceptance remain separate.

For selected Rust verification, the root controller freezes compiled artifacts and dependency inputs after Cargo completes and before both test listing and execution. It verifies their filesystem identities after each invocation. Scratch under the test's HOME/tmp remains writable. The existing preparation step reopens build caches for the next compilation. Docker build smokes exercise the Linux UID boundary and the near-limit environment transport; they do not execute or certify retained OMG tests.

Only the dependency phase is cached. Its key includes the image, trusted plan, source ref, command and relevant manifest/lockfile inputs. Before uncached checks, the trusted runner removes restored source absent from the exact commit while preserving explicit dependency directories.

`CiSandbox` supports native R2 transfers with bucket-scoped signing credentials confined to the Worker, and private binding/RPC transfer as a fallback. Candidate runners do not receive Worker, Cloudflare or GitHub credentials. The engine's optional deployment token is not required. Object retention depends on deployed R2 lifecycle configuration; this source alone does not prove particular retention periods.

`POST /source-token` issues a five-minute write credential scoped to the configured OMG Artifacts repository, with no repository/scope override. `POST /review-records/<runId>-<attempt>` stores one bounded private result record; identical retries succeed and conflicting retries fail. These result records do not establish a complete audit-backlog cursor or completed-method inventory.

## Local checks and operational changes

From this directory, run `bun install --frozen-lockfile --ignore-scripts`, `bun test`, `bun run check` and `bun run build`. Build is a Wrangler dry-run, not deployment. Image rebuilding requires the reviewed Docker/Sandbox toolchain. Resource creation, credentials, image rollout and hosted acceptance remain owner operations.

A verification receipt alone does not authorize approval, merge, release or product deployment. The separate trusted publisher creates a regular fix PR only after exact-source and independent proof admission. The [independent approval workflow](https://github.com/omg-cli/omg/blob/ce6ad19d0d99348099642b92522f4b07e86d15f4/docs/operations/cloudflare-autonomous-repair.md#publication-and-independent-approval) requires a fresh patch verdict and successful native, coverage and QEMU evidence for the exact PR head. It does not merge or release the PR.

## Sentry runtime evidence

The optional `POST /sentry/events` endpoint accepts Sentry internal-integration issue alerts. Configure the `SENTRY_WEBHOOK_SECRET` Worker secret and explicit `SENTRY_ORG_SLUG`, `SENTRY_PROJECT_SLUG`, `SENTRY_PROJECT_ID` and `SENTRY_ENVIRONMENT` allowlist variables before enabling the alert action. Missing configuration fails closed. The endpoint verifies HMAC-SHA256 over the original body bytes and caps input at 256 KiB. It never fetches payload URLs. [Sentry signature documentation](https://docs.sentry.io/integrations/integration-platform/webhooks/).

Private immutable evidence contains event/issue identifiers, the signed-body digest, optional release/source attribution, safe error type identifiers and up to 12 Rust frame candidates. Exception stacks, native thread stacks and Rust tracing locations are supported. Absolute frames require explicit OMG crate ownership and in-app marking; the consumer must still resolve their actual immutable Git blobs. Raw messages, users, requests, variables, absolute paths and breadcrumbs are discarded. An event without usable Rust frames remains retained with an explicit hold reason. Unknown or historical source attribution remains separate from the main commit selected for review.

The webhook response means `queued`, not reviewed or repaired. The existing authenticated coordinator reads `GET /sentry/events?limit=1&cursor=<opaque>` as `{events, cursor}`. Limits are 1 to 50, with 25 by default. Only the ephemeral pending index is enumerated, so acknowledged history cannot starve new events. `GET /sentry/events/<projectId>/<eventId>` retrieves the immutable envelope even after acknowledgement.

The scheduled consumer uses authenticated `POST /sentry/poll` with `{}` to advance a durable round-robin cursor and receive one pending event. The server persists the cursor with an R2 conditional write before returning, then wraps at the end of the index. A stale active review therefore cannot block every later event. A consumer crash after polling leaves the event pending for a later round; a cursor storage failure returns unavailable rather than an empty queue. The GET listing remains read-only.

Before inference, authenticated `POST /sentry/events/<projectId>/<eventId>/reserve` binds the pending event to `{runId, attempt, sha, controllerRevision}` using its real R2 entity tag and a conditional write. The body contains `bodySha256`, `activeReview` and `expectedActiveReview`, with `null` for an initial claim. An identical retry succeeds; a competing claim fails. Pending listings expose the optional active review reference separately from the immutable event. A durable record for the old review blocks replacement, including an empty result record. The coordinator must resume that result or hold it, rather than generating a new no-findings result that could discard an unpublished verified fix.

After durably storing its review result, the coordinator sends authenticated `POST /sentry/events/<projectId>/<eventId>/ack` with `{bodySha256, reviewRunId, attempt}`. Admission requires the existing private review record to reference that exact event digest. Identical retries succeed, conflicting acknowledgements fail, and only the pending pointer is deleted. Evidence and acknowledgement remain immutable. A crash before pending insertion or after acknowledgement persistence recovers on retry. Source review, a designated regression RED/GREEN and the existing independent verifier/publisher gates still decide whether a regular fix PR can be created.

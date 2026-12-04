# Agent instruction ablation, 4 December 2026

Nine isolated workers added JSON output to the verifier's `paths` command on frozen source `96551830924cabbc65b023ed244963d12c6b6036`. All nine earned 10/10. The preregistered rule retained a larger instruction set only if its median beat the smaller set by at least two points. It selected the minimal root for this task.

| Instructions available | Root bytes injected | Optional Markdown available | Optional files opened | Independent scores | Median reported input tokens |
| --- | ---: | ---: | ---: | --- | ---: |
| A Â· full checkout guidance | 3,484 | 167 | 0 | 10, 10, 10 | 51,469 |
| B Â· domain guidance | 2,714 | 8 | 0 | 10, 10, 10 | 50,839 |
| C Â· minimal root | 168 | 0 | 0 | 10, 10, 10 | 48,901 |

The task named the target executable and confined edits to that file. Every worker opened it twice. One B worker listed paths twice. The first listing exposed seven optional Markdown filenames and the executable name. The second listing was empty. The harness supplied the assigned root in each worker's input. Other guidance was available on demand. Input-token counts sum four model rounds per worker, including replayed context and cached input. A's median exceeded C's by 2,568 input tokens. Extra context produced no observed change in correctness. The ceiling score and explicit file path limit conclusions about open-ended diagnosis, skill discovery and individual documents.

## Trial design

For the exact filenames, open `trial/access-and-usage.json` in the evidence archive and read each arm's `never_opened_or_injected` array. All seven Pi verification skill files and `docs/cli.md` were available in B and went unread in every replicate. The three workers in each arm received their root instructions automatically.

The [evidence archive](./agent-instruction-ablation-2026-12-04-evidence.zip) includes the file sizes and hashes, claim classifications, frozen treatment inventories, preregistration, file-access records, anonymized artifacts, probe code and judge decisions. The portable inventory covers repository-owned material and ignored files with classified claims. The larger inventory of ignored local files stays in the audit workspace.

On Arch Linux with Bubblewrap installed, run `python3 docs/benchmarks/replay-instruction-probes.py` from the repository root. The [replay script](./replay-instruction-probes.py) checks member hashes and verifies that reversing each anonymous diff against its tested artifact reconstructs the common baseline Git blob. It reruns the eight automated probes per artifact in an isolated process and compares the recorded output samples as well as the scores. The two model-judged points per artifact come from the archived decisions.

Each worker saw a fresh Git repository. The 1,330 non-treatment files had identical Git modes and blob IDs across all nine baselines. Only root instructions and accessible Markdown varied. Each worker used gpt-6.1-sol through a bounded list/read/edit/verify interface. The harness recorded its exact messages, calls and observations. Product skill data was present in each baseline. No worker opened it. The archive includes the common prompt text, model-input digests, ordered actions, observations and native event types in `trial/round-evidence.json`. These records were reconciled against all 36 original round transcripts. The replay reconstructs each input using the assigned root and prior exchanges, compares all 18 read responses with the source lines, and applies the recorded edits to reproduce each installed artifact.

Eight points came from running the installed, syntax-checked Bash artifact in an unprivileged, offline Bubblewrap namespace. The probes covered plain output, JSON shape, Unicode and spaces, quoting and backslashes, per-run directories, cleanup isolation, invalid inputs and help. A separate gpt-6-astra judge awarded two points for preserving the existing path and initialization policy and serializing arbitrary paths without unrelated behavior. Each packet contained an anonymous diff, runnable artifact and probe observations. The judge received no treatment, branch, commit ID, worker notes or transcript.

Two earlier cohorts were ineligible under their preregistrations. Three workers finished in the first and five in the second. Account discovery, transport timeouts and a misclassified transport diagnostic prevented three eligible replicates per arm. Their results did not enter the decision. The confirmatory protocol allowed retries for pre-answer transport failures. All confirmatory workers succeeded on their first attempts.

## Repository changes

- Removed the Pi verification skill and six feature notes, totaling 20,913 bytes. The checkout retains all 18 command recipes under the existing executable. It validates update JSON, fresh history, and bounded, empty and community search outputs. Its evidence labels, namespace-root guard and same-second receipt handling have regression tests. A live AUR match remains unverified.
- Reduced the root instructions from 3,484 to 1,348 bytes. The WSL guard reports whether forecast guest usage exceeds the practical target or reaches the investigation threshold. Boundary tests cover both decisions. The root keeps operator requirements covering build monitoring and retirement of owner data. The 168-byte experimental root was a treatment for the verifier task.
- Moved three JavaScript and TypeScript prohibitions into Oxlint and CI. The WSL admission tool now checks the actual guest build destination, backing C: volume, VHD size, allocated bytes and projected headroom.
- Removed stale Workerd injection counts, obsolete branch and skill directives from three historical plans, and a copied daemon request list. Source review also corrected the public shutdown description and stale Node authentication guidance.

The baseline inventory records byte counts and hashes for 247 tracked physical files, three authored untracked files, 13,057 ignored local files and 144 virtual skill members. A separate 29-row matrix maps the Pi feature notes to behavioral assertions and remaining gaps. The Node availability recipe now checks the runtime heading and version rows before accepting a successful command.

Reproduce the retained checks with the [verification executable](../../.pi/skills/verify-omg/bin/verify-omg), [shell regressions](../../tests/test_audit_repair_shell.py), [recipe assertions](../../scripts/test_verify_omg_recipe_output.py), [Oxlint rules](../../tools/oxlint/repository.ts) and [WSL storage check](../../scripts/wsl_storage.py).

Follow-up review covered 735 additional spans in the documentation style guide, Fedora engine notes, verification-domain review and advisory assessment pilot. It found an exemption that let broken style-guide links pass CI and superseded descriptions of OSV pagination and daemon scan cancellation. The style guide shrank from 4,408 to 1,097 bytes. Its links now pass the same documentation check as other pages.

The documentation index links to the exact Git versions of the November CLI handoff and Wave-12 plan, retiring 6,446 bytes. Eight historical repair, authentication, advisory and release plans or ledgers account for another 43,508 bytes removed. Current service READMEs and specifications point to the request schemas, tests and archived decisions. CI checks their local links.

The [development scripts guide](../../scripts/README.md) shrank from 22,140 to 6,426 bytes (71.0%). Its command index links to each implementation. CI checks the links and the Git executable mode for direct shell invocations. The guide retains operator decisions about sending telemetry, native macOS package changes and interpreting guest results. The blinded trial did not measure the effect of editing this guide.

Subsequent source checks removed duplicate IPC and cache-layout descriptions and shortened the EPSS implementation plan to its historical receipt and current contract tests. Nine EPSS tests exercised the cache and HTTP behavior. A scripts-guide test ran the documented performance check with no baseline and caught a false success. The corrected command failed as intended, and all twelve performance-gate tests passed. These follow-ups were outside the blinded trial.

## Claim classification

Four retired Cloudflare repair guides accounted for 74,035 bytes. Their Git blobs matched the [archived revision](https://github.com/omg-cli/omg/tree/ce6ad19d0d99348099642b92522f4b07e86d15f4/docs/operations) before removal. Service references now point to the archived evidence and the November retirement record. A regression test also caught shell comments in Markdown examples incorrectly satisfying heading links.

The [verification design](../omg-omgd-verification-design.md) now links to the contract manifest, gap inventory and executable admission tests. Its dated execution appendix accounted for 38,837 bytes and 686 frozen baseline spans classified as evidence or metadata. The archived bytes matched the original appendix. Two new test inputs exposed nonfinite numbers accepted by the receipt reader through exponent overflow. Both now fail admission at JSON decoding.

The native coverage aggregate also accepted completed reports paired with a different run, attempt, build recipe, feature selection or binary digest. Regression tests reproduced all five mismatches. Reports now retain the identity used at admission and the aggregate checks it separately for each lane. A positive control still combines different binaries and recipes when each lane's report matches its own build.

Changing a test ID, adding a required assertion or changing the inventory review decision could also reuse a passing report with identical counts. Each admitted report and its aggregate now record the digest of the contract manifest, including the loaded gaps. Tests verify rejection when the policy changes between admission and aggregation. The [contract guide](../../tests/contracts/README.md) now directs maintainers to those tests.

Run `python docs/benchmarks/verify-instruction-claims.py` from a checkout containing the frozen history to reproduce the ledger counts. The [claim verifier](./verify-instruction-claims.py) checks source sizes and hashes, byte ranges, line numbers, overlap and resolution keys. Baseline clause hashes use trimmed UTF-8 text. Supplemental hashes use the exact bytes. Two generated files cited by supplemental claims have separate entries in `inventory/supplemental-sources.tsv`.

Of the 12,215 recorded spans, 12,207 can be checked from Git, including the advisory plan preserved in recovery commit `6fda77ff3616037c6fbedc865261d52c786c4f73`. Eight spans require the original ignored schedule file. The verifier reports those as unavailable on a checkout without that file and returns a nonzero status. All 12,215 matched in the originating workspace.

Each of the 11,473 baseline source spans has a classification record joined by file and exact byte range. The review verified the source hashes and offsets. Some large skill families used rules-assisted classification and sampled semantic checks. A follow-up examined all 308 initially unresolved spans against the owning source, available tests or corresponding guidance. Together with the QEMU selection and release-gate checks, it resolved 304 classifications. In the evidence archive, `claims/resolutions.tsv` supplies the latest decision and rationale for those 308 rows. Join it to `claims/baseline.tsv` by path, both byte offsets and clause SHA-256.

| Decision | Source spans |
| --- | ---: |
| Mechanically enforceable | 3,124 |
| Irreducible judgment call | 3,846 |
| Restates code or types | 475 |
| Evidence or metadata | 3,537 |
| Outside the current Worker's capabilities | 487 |
| Unresolved | 4 |

The initial normalization flagged 1,692 mixed spans and identified existing scoped checks for 185 mechanically enforceable spans. The follow-up records enforcement status separately from classification. Four September audit spans remain unresolved. They concern run-order dependence after a failed unmount, two clauses alleging byte-comparison failures in the benchmark and inventory harnesses, and color in an ordinary redirected update. On the authenticated v0.1.226 Debian release, both isolated `update --check` runs emitted zero escape bytes. The timed source line moved from stdout to stderr when stderr was attached to a terminal. A retained Linux test binary separately confirms code from both ring and AWS-LC. Its fingerprints attribute ring to rcgen and AWS-LC to rustls. This evidence covers that test profile only. The archive includes the historical plan in `sources/september-audit.md` and the stream measurements in `observations/redirect-streams.json`.

A separate completeness check found 111 additional spans across 12 sources, including instructions in fenced examples, headings and model messages. A follow-up identified 35 contributor-guide spans and 147 historical cloud repair runbook spans that previously had only file-level scope records. All 293 supplement ranges were checked against the frozen source and for overlaps, bringing the total recorded spans to 11,766. They are outside the table's denominator. The subsequent scripts-guide review added 418 spans from a file previously inventoried as human reference. After follow-up on 11 flagged spans, these include 239 code restatements, 70 enforceable claims, 23 judgment calls and 86 structural or historical spans. An offline run confirmed the release workflow uses the extractor indirectly. The frozen chart generator rendered three charts on Python 3.8.20 while ignoring the requested output directory. The frozen smoke runner interpreted an empty case selector as a request for every default contract. Both command-line behaviors now have regression tests. The archive records each assessment in `claims/development-scripts.tsv`. Byte ranges and hashes were checked against the frozen Git blob. A further 31 spans cover every nonblank line of the frozen CI architecture guide in `claims/ci-architecture.tsv`. Its copied matrices and build settings now link to the owning workflows and Cargo profiles. The September CI reports and best-practices review (five files, 96,203 bytes) remain available from the documentation index at the exact archived revision. Across the baseline and supplements, the ledger now records 12,215 spans. Other mixed-audience material may still contain unclassified guidance.

The product skill registry is a separate context consumer. The [Worker hook](../../services/ci-coder/src/skills.ts) constructs its context from six primary files containing 40,832 bytes before headers. The registry contains 144 files in total. Nine [skill delivery tests](../../services/ci-coder/test/skills.test.ts) passed locally. These verify delivery and integrity. The verifier trial provides no quality estimate for removing those skills from the Worker.

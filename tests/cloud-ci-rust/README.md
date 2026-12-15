# Cloud Rust execution adapter

For a production repair, inspect the designated regression's baseline assertion failure and patched pass. The runner records the compiled artifact and the case that actually ran. [Rust execution and evidence](../../services/cloud-ci/runner/rust-evidence.mjs) · [Proposal verification](../../services/cloud-ci/runner/verification.mjs)

For an existing-test audit, inspect the recorded phase results. A test can already detect the selected fault. A proposed strengthening requires the original and revised test results on both intact and faulted code. [Audit verifier](../../services/cloud-ci/runner/audit-verifier.mjs) · [Audit tests](../../services/cloud-ci/test/test-audit.test.ts)

Run the adapter fixture from the repository root:

```sh
bun test services/cloud-ci/test/rust-evidence.test.mjs
```

The fixture exercises the evidence parser locally. Use the actual run receipt for claims about a hosted build, and the relevant native or guest run for platform acceptance. [Rust evidence tests](../../services/cloud-ci/test/rust-evidence.test.mjs) · [Native contract runner](../../scripts/run-native-contracts.py)

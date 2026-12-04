# Contract evidence

Start with the [contract manifest](./manifest.json) to find the surface, test, assertions and execution lane for a behavior. Check the [gap inventory](./gaps.json) for missing evidence on the same surface. A passing parser test establishes that the CLI accepted the grammar. A transaction needs observations of the resulting state.

## Reading a native CI run

Open the matching platform and feature artifact under `cli-surfaces-*`. The [native runner](../../scripts/run-native-contracts.py) produces these records.

| Question | Artifact |
| --- | --- |
| Which interfaces did this build expose? | `omg.json` and `omgd.json` |
| Which tests were selected, skipped or retried? | `execution/list.json`, `execution/selection.json` and `execution/junit.xml` |
| Which tools, binaries and arguments produced the result? | `execution/recipe.json` and the lane's `provenance.json` |
| What earned coverage credit? | Compare the lane's `required.json`, `receipts.json` and `coverage.json`. Parser evidence is in `execution/`, CLI fixture evidence in `execution/behavior/`, and daemon fixture evidence in `execution/daemon/`. |
| Why did admission fail? | Inspect `execution/admission-error.json` when present, the job verdict and the first failing attempt. |
| How much of the reviewed native inventory passed? | Read `execution/aggregate.json`. Compare `selected_tests.explained_skips` with the [platform exceptions](./native-skip-exceptions.json). |

The [selection tests](../../scripts/test_test_selection.py) cover missing JUnit rows, skips and retries. The [admission tests](../../scripts/test_contract_coverage.py) define how behavioral gaps, partial results and inventory review affect coverage credit. Review what the fixture observed before assigning a new contract. Mock package transactions and injected daemon state have different evidence requirements from native installations and standalone daemon startup.

## Native release reuse

For the source, build and executable identities required to reuse a release pair in QEMU, see the [artifact verifier](../../scripts/native-build-artifact.py) and its [admission tests](../../scripts/test_native_build_artifact.py). Use hosted runner minutes and guest completion times to evaluate the cost of waiting for those artifacts.

The guest checks have separate owners for [command output and runtime behavior](../../scripts/test_qemu_output_contracts.py), [daemon lifecycle](../../scripts/test_qemu_daemon_contract.py) and [Arch AUR fixtures](../../scripts/test_qemu_aur_contract.py). Use the receipt for the specific guest and product version when assessing those behaviors.

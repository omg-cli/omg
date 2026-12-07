# OMG and OMGD verification design

Approved September 20, 2026. This design sets acceptance criteria; consult execution receipts and CI for which criteria a revision currently meets.

## Acceptance principles

- Specify the expected observation for every supported public or hidden interface and maintained feature; specify the expected refusal for unsupported behavior.
- Authoritative assertions inspect the guest's native package database, filesystem, process tree, sockets, and command outputs. Parsing CLI arguments, running `--help`, or checking emulator device models (`qtest`) is not proof of behavioral coverage.
- A `cfg`-disabled or zero-test binary contributes no behavioral coverage on that lane.
- Retain explicit platform ownership: mock backend assertions do not certify native package transactions, and portable checks do not replace native/QEMU gates.

## Owning executable contracts

- Contract ownership & gap inventory: [tests/contracts/manifest.json](../tests/contracts/manifest.json), [tests/contracts/gaps.json](../tests/contracts/gaps.json)
- Receipt admission checker & tests: [scripts/check-contract-coverage.py](../scripts/check-contract-coverage.py), [scripts/test_contract_coverage.py](../scripts/test_contract_coverage.py)
- Production daemon socket & framing contracts: [tests/coverage_18.rs](../tests/coverage_18.rs), [tests/coverage_8.rs](../tests/coverage_8.rs)
- Archived full September 2026 design & execution ledger: [Git history (`b30fea26`)](https://github.com/omg-cli/omg/blob/b30fea266fb21df51f671892000a1b19e37039f3/docs/omg-omgd-verification-design.md)

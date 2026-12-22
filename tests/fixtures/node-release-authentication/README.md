# Node signature interoperability fixture

The signed checksum manifest was captured from Node’s `latest-v24.x` distribution
on 2026-11-16. [provenance.json](provenance.json) identifies the original bytes,
signer inputs and expected archive digest. The capture included no runtime archive.

The [Node authentication tests](../../../src/runtimes/node.rs) use the fixture to
check the signed manifest and select a checksum by filename. If an authority
expires or changes, review the [release key update](../../../src/runtimes/keys/README.md)
and refresh the fixture with current-time verification enabled.

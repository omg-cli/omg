# Ordinary-user vsock capability reporter

Run `python3 -B scripts/probe-qemu-vsock.py` as the existing ordinary host user. This optional diagnostic does not install tools, change permissions or Docker policy, assign a guest CID, start a VM, forward traffic or change the default transport.

Read `status` and `complete` in the JSON. Exit zero means the reporter completed its assessment. Only `available` establishes that this user performed both the device operations and the host socket bind/listen. A root observation or missing compiler leaves ordinary-user capability unproved. The [reporter](../scripts/probe-qemu-vsock.py) defines each status and exit code. The [C probe](../scripts/qemu-vsock-capability.c) performs the syscalls.

Before using a hosted receipt, reconcile its C/reporter hashes with immutable source, its original job/run/attempt, native artifact identity and effective UID/GID. Local availability and compiler success do not establish hosted adoption. A relay still needs a privately owned endpoint, unique guest CID, strict authenticated SSH, bounded lifecycle/reap, genuine cross-distro/no-NIC clone trials and independent confinement/egress controls. The default maintained libslirp path stays in place until those gates pass.

The [optional hosted workflow](../.github/workflows/qemu-vsock-capability.yml) records x64 and ARM observations. Its job metadata and artifact digest identify the hosted run. The [Linux process tests](../scripts/test_qemu_vsock_probe.py) exercise deadlines, output bounds and cleanup.

Primary contracts: [Linux vsock socket ABI](https://man7.org/linux/man-pages/man7/vsock.7.html), [Linux 6.18 vhost-vsock implementation](https://github.com/torvalds/linux/blob/v6.18/drivers/vhost/vsock.c), [Linux vhost UAPI](https://github.com/torvalds/linux/blob/v6.18/include/uapi/linux/vhost.h).

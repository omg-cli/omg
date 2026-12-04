---
title: IPC Protocol
sidebar_position: 34
description: Binary protocol for CLI-daemon communication
---

# IPC

**In plain words:** this page describes how the `omg` command talks to the `omgd`
background helper: where the connection lives, how one message is framed, what can be
asked for, and what happens when the two disagree.

> New to the terminal? Read [Getting started](./getting-started.md) and keep
> [the glossary](./glossary.md) open while you work.

`omg` and `omgd` are separate programs. They talk over a Unix domain socket on the local
machine, so a request never leaves the computer and no port is opened.

## Where the socket lives

Run these commands as the account that will use the daemon:

```bash
omg config get socket
omg daemon-status
```

The first command prints the socket path even when the daemon is stopped. The second reports whether the CLI can connect. For a regular user, `OMG_SOCKET_PATH` can override the session default. Root ignores this override, so running the diagnostic through `sudo` can show a different socket.

When diagnosing a permission error, inspect the reported path and its parent directory. The [path resolver and permission checks](../src/core/paths.rs) define which locations and ownership modes the client and daemon accept.

## How one message is framed

```text
frame := [ length ][ version prefix ][ bitcode payload ]
             │            │                  └─ compact binary encoding of one message
             │            └─ protocol version; a peer that does not know it refuses the frame
             └─ delimiter, so both sides can read one message without guessing at the end
```

A framing failure is reported as an error, never as an empty success. This matters when you
script: "no results" and "the answer never arrived" stay distinguishable, so a broken daemon
cannot look like a successful search with zero matches.

## What can be asked for

The [protocol types](../src/daemon/protocol.rs) define the supported requests, their fields and their response types. The [daemon integration tests](../tests/coverage_18.rs) exercise requests over a socket, including cache invalidation and status queries.

## When the daemon is not running

For direct-backend fallbacks and commands that require a live connection, see [Which commands need the daemon](./daemon.md#which-commands-need-it). The [cache guide](./cache.md) describes how prompt counters use saved status.

## Limits

- **Local only.** The socket is not a network API: there is no listening TCP port, no
  transport encryption, and no authentication beyond filesystem ownership. Anything that
  can act as your user on this machine can talk to it.
- **Version-bounded.** A frame from a different protocol version is rejected with both
  versions reported (`VersionMismatch`). Keep `omg` and `omgd` from the same release, which
  is why they ship as a pair; see [installation](./installation.md).
- **Bounded work.** The server limits an incoming request to 1 MiB, an encoded response to
  8 MiB, and concurrent client connections to 128. Requests have a 30-second timeout.
  These are resource limits, not a promise that every query finishes in that time.
- **Derived state only.** Everything the daemon caches can be rebuilt from the native
  package databases, so stopping or killing it never corrupts a package transaction.

The protocol is an implementation detail and may change between releases. Script against
the CLI, not against the socket.

## Where to go next

- [Under the hood](./under-the-hood.md) for the cache tiers and freshness rules behind these responses.
- [Daemon](./daemon.md) for startup, singleton enforcement, and shutdown behaviour.
- [Architecture](./architecture.md) for the component view.

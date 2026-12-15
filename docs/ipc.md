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

`omg` and `omgd` exchange messages over a Unix domain socket on the same machine.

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

A malformed frame fails the IPC request. Commands with a direct backend fallback can still complete the user’s query. For example, package search can return matches from the package manager after a daemon error.

## What can be asked for

The [protocol types](../src/daemon/protocol.rs) define the supported requests, their fields and their response types. The [daemon integration tests](../tests/coverage_18.rs) exercise requests over a socket, including cache invalidation and status queries.

## When the daemon is not running

For direct-backend fallbacks and commands that require a live connection, see [Which commands need the daemon](./daemon.md#which-commands-need-it). The [cache guide](./cache.md) describes how prompt counters use saved status.

## Limits

If a client reports `VersionMismatch`, it received a frame with a different protocol version. Update `omg` and `omgd` together before retrying. [Installation](./installation.md)

Large requests, slow handlers, and saturated connections can fail. The [server](../src/daemon/server.rs) sets separate limits for incoming frames, encoded responses, concurrent connections, and time spent handling a request. The [protocol types](../src/daemon/protocol.rs) define the version and wire format. Use the CLI for scripts that need to work across releases.

## Where to go next

- [Under the hood](./under-the-hood.md) for the cache tiers and freshness rules behind these responses.
- [Daemon](./daemon.md) for startup, singleton enforcement, and shutdown behaviour.
- [Architecture](./architecture.md) for the component view.

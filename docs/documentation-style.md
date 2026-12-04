---
title: Documentation style
sidebar_position: 97
description: How to write OMG documentation that a first-time computer user can follow
---

# Documentation style

Write for someone following the instructions on their first computer. Open with what they can do on this page. Explain unfamiliar terms where they first appear and link to the [glossary](./glossary.md).

List prerequisites before the first command. Number steps that depend on each other, put commands in copyable blocks, and tell the reader what success looks like. Place warnings before the step that changes their system. The [getting started guide](./getting-started.md) shows this sequence.

Check commands against the relevant build's help. Check paths, settings and defaults against the implementation. Preserve qualifications about platform support, side effects and what a report proves. If a claim is still open, identify the uncertainty.

Use an existing page as the frontmatter example. Finish with a next step or a way to get help. Run `make audit-docs` to check links, command references and configuration examples.

# Working in OMG

Use the existing checkout. Create another worktree only on explicit request. Preserve unfinished changes in Git and push them before retiring a checkout.

Fix tests encountered during development. A repository-wide test audit needs a request. Preserve assertions when fixing a failure. Choose the narrowest check that exercises the changed behavior.

## Native WSL work

Before a build, run `python scripts/wsl_storage.py DISTRO --target /absolute/guest/build/path --growth-gib N` on Windows with a realistic growth forecast. Monitor growth and stop if the forecast or reserve is exceeded. Aim for 70 GB used per distro. Investigate the guard's usage warning before expanding an oversized distro.

Assign temporary output an owner, budget and retirement condition. Record profile overrides. Coverage and release criteria require explicit changes.

Retire generated output only after confirming its exact owner, inactivity and superseding main proof. Keep compact verification receipts with retired hashes. Preserve dirty or unmerged sources, owner data, working QEMU setups, active jobs, unresolved failure evidence and referenced split-debug files at their original paths.

Trim and compact only an idle distro after approved cleanup. Remeasure host allocation and restore any services stopped for the operation. Routine cleanup must preserve distro registration and other running distros.

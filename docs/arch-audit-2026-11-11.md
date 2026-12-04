# Arch audit findings, November 2026

The audit recorded native ALPM and Omarchy package transactions, refusal controls, guest results and coverage evidence. The final checkpoint at `80cebb8c` still had open release, VM and performance acceptance, independent security review and private CVE archive completeness. [Full dated report](https://github.com/omg-cli/omg/blob/b30fea266fb21df51f671892000a1b19e37039f3/docs/arch-audit-2026-11-11.md)

On unchanged Arch WSL catalogs, eight alternating optimized pairs compared `80cebb8c` with `f2413f80`. Median `info firefox` rose from 148.765 to 234.453 ms, adding 85.689 ms against a 50 ms allowance. Official-only search added 0.726 ms and fast JSON status added 14.481 ms. The two runs returned matching JSON after excluding the status timing field. These measurements apply to that host and those revisions. [Release latency measurements](https://github.com/omg-cli/omg/blob/b30fea266fb21df51f671892000a1b19e37039f3/docs/arch-audit-2026-11-11.md#L2488-L2509)

Coverage also remained open. A diagnostic on `7b6d8f4b` exhausted its original work budget after examining 148 of 174 common files. That left 26 unexamined. [Coverage checkpoint](https://github.com/omg-cli/omg/blob/b30fea266fb21df51f671892000a1b19e37039f3/docs/arch-audit-2026-11-11.md#L2511-L2531)

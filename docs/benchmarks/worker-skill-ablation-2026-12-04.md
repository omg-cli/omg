# Worker skill guidance on a historical Rust repair

Nine independent workers repaired the same UTF-8 truncation bug. Every artifact passed all eight automated checks and earned both independent review points. The preregistered rule selected the minimal root, C. With every score at the ceiling, this task gives no estimate of how much longer guidance might help on harder problems. [Replay evidence](worker-skill-ablation-2026-12-04-evidence.zip)

| System guidance | Treatment bytes | Scores | Median | Worker rounds | Reported input tokens |
| --- | ---: | --- | ---: | ---: | ---: |
| A · full Worker injection | 41,506 | 10, 10, 10 | 10 | 12 | 244,525 |
| B · primary Rust skill | 4,405 | 10, 10, 10 | 10 | 9 | 104,654 |
| C · minimal root | 168 | 10, 10, 10 | 10 | 9 | 95,378 |

Token totals include the common harness, replayed exchanges and provider-reported cached inputs. Workers received equal round limits. Their actual round counts differed.

## Task and controls

The baseline was `src/core/format.rs` at `68793a225b1f4d39629edbd244adf1234ceeaaf1`. The historical implementation could return three dots for budgets of zero, one or two bytes. An existing assertion encoded the incorrect two-byte result. The parent scored 4/8 on the functional rubric and the historical fix at `958f6aed94deb2a57b89cadc7f9edfabcead8248` scored 8/8.

Six probe groups covered fitting strings, budgets below three, normal ASCII truncation and UTF-8 cut points. A seventh compared mixed-width strings and budgets against a character-based oracle. The eighth exercised the untouched size formatter and each artifact's submitted unit tests. The separate judge awarded one point for focused assertions on at least two tiny budgets and one for a scoped repair preserving prior coverage except the contradictory result.

Each fresh Git repository contained only the pinned Rust module and the assigned system guidance. Its file mode and Rust blob were identical across all nine replicates. A reproduced the production injector at `96551830924cabbc65b023ed244963d12c6b6036`, including its preamble, all six pinned bodies, separators and order. B contained the primary Rust skill from that registry. C contained the earlier verifier trial's four-sentence minimal root. All three received the same neutral tool contract at the same system priority.

Workers used gpt-6.1-sol and independent judges used gpt-6-astra, both on the existing subscription. Each opaque judge packet contained the base, source artifact, normalized diff and probe bits. Judges had no treatment, mapping, transcript, worker identity or revision. All nine workers explicitly read the module. The 30 worker turns produced no native tool actions. Blinding covers the mapping, oracle and judge inputs. Workers necessarily saw their assigned guidance.

The rubric required a median improvement of at least two points to select a larger arm. Selection applies to this synchronous, standard-library repair in a bounded CLI harness. The experiment did not exercise the production model provider, optional tools, dependency repair, async Rust, or a live Worker.

## Replay

Use the repository checkout containing the two historical commits and the frozen skill commit. The Linux entry point requires Python 3, Git, Bubblewrap, GCC, and a standalone Linux Rust 1.95.0 sysroot. From the checkout, extract the archive to a temporary directory and invoke:

```sh
python3 "$trial/linux_replay.py" \
  docs/benchmarks/worker-skill-ablation-2026-12-04-evidence.zip \
  "$rust_sysroot"
```

The replay checks file hashes, frozen inputs, each Git tree and mode, reconstructed worker prompts and edits, the judge's exact input digest, and each anonymous diff against its artifact. It reruns public test observations, both historical controls and all nine artifacts under offline Bubblewrap. The sole code redaction replaces the development machine's Windows VHD locator with an environment variable. The archive records both controller hashes. The Linux runner uses its explicit sysroot.

Evidence archive SHA-256 is `69a6ddfdf8d5f76fae138d0ff61b6f3aab4217907984b0ddb43623167f415603`.

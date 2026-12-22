import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "bun:test";

const oxlint = fileURLToPath(new URL("../../node_modules/oxlint/bin/oxlint", import.meta.url));

test("project lint rejects any assertions, ignore directives and empty catches", () => {
  const directory = mkdtempSync(join(tmpdir(), "omg-lint-"));
  const ts = join(directory, "sample.ts");
  const js = join(directory, "sample.mjs");

  try {
    writeFileSync(ts, [
      "declare const value: unknown;",
      "export const a = value as any;",
      "export const b = value as (any);",
      "// @ts-ignore: fixture",
      "unknownFunction();",
      "try { unknownFunction(); } catch { /* comment only */ }",
      "try { unknownFunction(); } catch (error) { throw error; }",
      "export const string = 'as any, // @ts-ignore, catch {}';",
      "// @ts-expect-error: fixture",
      "unknownFunction();",
      "export type Permitted = any;",
      "// eslint-disable-next-line no-console",
      "// @ts-nocheck",
      "test.skip('skipped', () => {});",
      "it.todo('todo');",
      "test.skipIf(false)('conditional', () => {});",
      "/* @ts-nocheck */",
      "describe.skipIf(true)('disabled', () => {});",
      "test.if(false)('disabled', () => {});",
      "it['skip']('disabled', () => {});",
      "test.skipIf(process.platform === 'win32')('platform', () => {});",
      "test[skip]('dynamic method', () => {});",
    ].join("\n"));

    writeFileSync(js, [
      "/// @ts-ignore",
      "unknownFunction();",
      "/*",
      " * @ts-ignore */",
      "unknownFunction();",
      "// An explanation of @ts-ignore is not a directive.",
      "export const text = '@ts-ignore';",
    ].join("\n"));

    for (const config of [".oxlintrc.json", "tools/oxlint/repository.json"]) {
      const result = spawnSync(process.execPath, [
        oxlint, "--config", config, "--format", "json", ts, js,
      ], { encoding: "utf8" });

      assert.equal(result.status, 1, result.stderr || result.stdout);

      const diagnostics = [];

      for (const { code, filename, labels } of JSON.parse(result.stdout).diagnostics) {
        if (code.startsWith("omg(")) {
          diagnostics.push(`${basename(filename)}:${labels[0].span.line} ${code}`);
        }
      }

      assert.deepEqual(diagnostics.sort(), [
        "sample.mjs:1 omg(no-ts-ignore)",
        "sample.mjs:3 omg(no-ts-ignore)",
        "sample.ts:12 omg(no-lint-disable)",
        "sample.ts:13 omg(no-lint-disable)",
        "sample.ts:14 omg(no-skipped-tests)",
        "sample.ts:15 omg(no-skipped-tests)",
        "sample.ts:17 omg(no-lint-disable)",
        "sample.ts:18 omg(no-skipped-tests)",
        "sample.ts:19 omg(no-skipped-tests)",
        "sample.ts:2 omg(no-as-any)",
        "sample.ts:20 omg(no-skipped-tests)",
        "sample.ts:3 omg(no-as-any)",
        "sample.ts:4 omg(no-ts-ignore)",
        "sample.ts:6 omg(no-empty-catch)",
      ]);
    }
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

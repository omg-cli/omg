import { definePlugin, defineRule } from "@oxlint/plugins";

export default definePlugin({
  meta: { name: "omg" },
  rules: {
    "no-as-any": defineRule({
      meta: {
        type: "problem",
        messages: { assertion: "Narrow the value instead of asserting it as any." },
      },
      createOnce(context) {
        return {
          TSAsExpression(node) {
            let type = node.typeAnnotation;

            while (type.type === "TSParenthesizedType") {
              type = type.typeAnnotation;
            }

            if (type.type === "TSAnyKeyword") {
              context.report({ node, messageId: "assertion" });
            }
          },
        };
      },
    }),
    "no-empty-catch": defineRule({
      meta: {
        type: "problem",
        messages: { empty: "Handle the error or let it propagate." },
      },
      createOnce(context) {
        return {
          CatchClause(node) {
            if (!node.body.body.length) {
              context.report({ node, messageId: "empty" });
            }
          },
        };
      },
    }),
    "no-ts-ignore": defineRule({
      meta: {
        type: "problem",
        messages: { ignore: "Resolve the type error instead of suppressing it with @ts-ignore." },
      },
      createOnce(context) {
        return {
          Program() {
            for (const comment of context.sourceCode.getAllComments()) {
              const raw = context.sourceCode.getText(comment);

              // TypeScript looks for block directives on the closing line only.
              const directive = comment.type === "Line"
                ? /^\/\/\/?\s*@ts-ignore/.test(raw)
                : /^(?:\/|\*)*\s*@ts-ignore/.test(raw.split(/[\r\n\u2028\u2029]/).at(-1)?.trimStart() ?? "");

              if (directive) {
                context.report({ node: comment, messageId: "ignore" });
              }
            }
          },
        };
      },
    }),
    "no-lint-disable": defineRule({
      meta: {
        type: "problem",
        messages: {
          disable: "Fix the lint or type issue instead of adding eslint-disable, oxlint-disable, or @ts-nocheck.",
        },
      },
      createOnce(context) {
        return {
          Program() {
            if (context.filename.endsWith(".d.ts")) return;

            for (const comment of context.sourceCode.getAllComments()) {
              const raw = context.sourceCode.getText(comment);

              const directive = comment.type === "Line"
                ? /^\/\/\/?\s*(?:(?:eslint|oxlint)-disable(?:-next-line|-line)?\b|@ts-nocheck\b)/.test(raw)
                : /^\/\*[\s*]*(?:(?:eslint|oxlint)-disable(?:-next-line|-line)?\b|@ts-nocheck\b)/.test(raw);

              if (directive) {
                context.report({ node: comment, messageId: "disable" });
              }
            }
          },
        };
      },
    }),
    "no-skipped-tests": defineRule({
      meta: {
        type: "problem",
        messages: {
          skip: "Do not unconditionally skip or todo tests; fix the test or use an explicit platform guard like test.skipIf.",
        },
      },
      createOnce(context) {
        return {
          CallExpression(node) {
            const callee = node.callee;

            if (
              callee.type === "MemberExpression" &&
              callee.object.type === "Identifier" &&
              (callee.object.name === "test" || callee.object.name === "it" || callee.object.name === "describe")
            ) {
              const { property } = callee;

              const method = callee.computed && property.type === "Literal"
                ? property.value
                : !callee.computed && property.type === "Identifier" ? property.name : undefined;

              const condition = node.arguments[0];

              if (
                method === "skip" ||
                method === "todo" ||
                (condition?.type === "Literal" && (
                  (method === "skipIf" && condition.value === true) ||
                  (method === "if" && condition.value === false)
                ))
              ) {
                context.report({ node: callee, messageId: "skip" });
              }
            }
          },
        };
      },
    }),
  },
});

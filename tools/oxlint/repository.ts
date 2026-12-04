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
  },
});

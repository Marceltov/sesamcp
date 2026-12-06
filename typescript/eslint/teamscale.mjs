// Two Teamscale checks no published ESLint rule matches, written out so ESLint finds what Teamscale finds.

const isFunction = (node) => /Function/.test(node.type);
const isStatement = (node) => /Statement$|Declaration$/.test(node.type) && node.type !== "VariableDeclarator";

/** The statement a node belongs to: the nearest statement or declaration around it. */
function statementOf(node) {
  let n = node.parent;
  while (n && !isStatement(n)) n = n.parent;
  return n;
}

/**
 * cqse-dont-use-ternary-operator, with "Allow non-nested simple ternary operators" and "Allow single-line non-nested ternary
 * expressions": a ternary is fine on its own in a statement on one line. A ternary inside another one, or in a statement over several
 * lines, is flagged.
 */
const ternary = {
  meta: {
    type: "suggestion",
    docs: { description: "Allow a ternary only alone and non-nested in a statement on one line (Teamscale cqse-dont-use-ternary-operator)" },
    schema: [],
    messages: {
      nested: "Avoid nested ternary operators: use if/else or a lookup.",
      multiline: "Avoid a ternary operator in a statement over several lines: use if/else, or compute the value on a line of its own.",
    },
  },
  create(context) {
    return {
      ConditionalExpression(node) {
        for (let n = node.parent; n && !isFunction(n); n = n.parent) {
          if (n.type === "ConditionalExpression") return context.report({ node, messageId: "nested" });
        }
        const statement = statementOf(node);
        if (statement && statement.loc.start.line !== statement.loc.end.line) context.report({ node, messageId: "multiline" });
      },
    };
  },
};

/** cqse-nested-comment: a block comment that holds the start of another comment (a URL's scheme separator aside). */
const nestedComment = {
  meta: {
    type: "suggestion",
    docs: { description: "Disallow `//` and `/*` inside block comments (Teamscale cqse-nested-comment)" },
    schema: [],
    messages: { nested: "Comments should not contain nested comments (`{{what}}`)." },
  },
  create(context) {
    return {
      Program() {
        for (const comment of context.sourceCode.getAllComments()) {
          if (comment.type !== "Block") continue;
          const found = /(?<!:)\/\/|\/\*/.exec(comment.value);
          if (found) context.report({ loc: comment.loc, messageId: "nested", data: { what: found[0] } });
        }
      },
    };
  },
};

export default { meta: { name: "teamscale" }, rules: { ternary, "nested-comment": nestedComment } };

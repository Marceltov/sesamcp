// Two Teamscale checks no published ESLint rule matches, written out so ESLint finds what Teamscale finds.

const isFunction = node => /Function/.test(node.type);

/**
 * cqse-dont-use-ternary-operator, with "Allow non-nested simple ternary operators" and "Allow single-line non-nested ternary
 * expressions": a ternary inside another one is flagged, and so is one over several lines or one that shares its line with another.
 */
const ternary = {
  meta: {
    type: "suggestion",
    docs: { description: "Allow a ternary only non-nested, on one line and alone there (Teamscale cqse-dont-use-ternary-operator)" },
    schema: [],
    messages: {
      nested: "Avoid nested ternary operators: use if/else or a lookup.",
      multiline: "Avoid a ternary operator over several lines: use if/else.",
      crowded: "Avoid two ternary operators on one line: compute one of them on a line of its own.",
    },
  },
  create(context) {
    const byLine = new Map();
    return {
      ConditionalExpression(node) {
        for (let n = node.parent; n && !isFunction(n); n = n.parent) {
          if (n.type === "ConditionalExpression") {
            context.report({ node, messageId: "nested" });
            return;
          }
        }
        if (node.loc.start.line !== node.loc.end.line) {
          context.report({ node, messageId: "multiline" });
          return;
        }
        const line = node.loc.start.line;
        if (byLine.has(line)) {
          context.report({ node, messageId: "crowded" });
        }
        byLine.set(line, node);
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
          if (comment.type !== "Block") {
            continue;
          }
          const found = /(?<!:)\/\/|\/\*/.exec(comment.value);
          if (found) {
            context.report({ loc: comment.loc, messageId: "nested", data: { what: found[0] } });
          }
        }
      },
    };
  },
};

const CONSTANT = /^[A-Z][_A-Z0-9]*$/;
const FUNCTION = /^[a-z][.a-zA-Z0-9]*$/;

/** The names a declaration's pattern binds: one for an identifier, every one inside a destructuring. */
function names(pattern) {
  switch (pattern.type) {
    case "Identifier":
      return [pattern];
    case "ObjectPattern":
      return pattern.properties.flatMap(p => names(p.type === "RestElement" ? p.argument : p.value));
    case "ArrayPattern":
      return pattern.elements.filter(Boolean).flatMap(names);
    case "AssignmentPattern":
      return names(pattern.left);
    case "RestElement":
      return names(pattern.argument);
    default:
      return [];
  }
}

/**
 * JavaScript/TypeScript naming conventions, as Teamscale tells them apart: a const at module level is a function when its value is
 * a function expression (named like one), and a constant otherwise (in capitals).
 */
const moduleConst = {
  meta: {
    type: "suggestion",
    docs: { description: "Name module-level constants in capitals and module-level function values like functions (Teamscale naming)" },
    schema: [],
    messages: {
      constant: "Constant `{{name}}` violates naming convention. Should match `[A-Z][_A-Z0-9]*`.",
      function: "Function `{{name}}` violates naming convention. Should match `[a-z][.a-zA-Z0-9]*`.",
    },
  },
  create(context) {
    return {
      VariableDeclaration(node) {
        const parent = node.parent.type === "ExportNamedDeclaration" ? node.parent.parent : node.parent;
        if (node.kind !== "const" || parent.type !== "Program") {
          return;
        }
        for (const declarator of node.declarations) {
          const isFunction = /^(ArrowFunctionExpression|FunctionExpression)$/.test(declarator.init?.type ?? "");
          for (const id of names(declarator.id)) {
            if (!(isFunction ? FUNCTION : CONSTANT).test(id.name)) {
              context.report({ node: id, messageId: isFunction ? "function" : "constant", data: { name: id.name } });
            }
          }
        }
      },
    };
  },
};

export default { meta: { name: "teamscale" }, rules: { ternary, "nested-comment": nestedComment, "module-const": moduleConst } };

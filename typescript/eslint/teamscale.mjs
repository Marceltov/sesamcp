// Two Teamscale checks no published ESLint rule matches, written out so ESLint finds what Teamscale finds.

const isFunction = node => /Function/.test(node.type);

/** The statement a ternary belongs to, as Teamscale counts them: the nearest statement, or the expression body of an arrow function. */
function statementOf(node) {
  for (let n = node; n.parent; n = n.parent) {
    if (n.parent.type === "ArrowFunctionExpression" && n.parent.body === n) {
      return n;
    }
    if (/Statement$|^VariableDeclaration$|^PropertyDefinition$/.test(n.parent.type)) {
      return n.parent;
    }
  }
  return node;
}

/**
 * cqse-dont-use-ternary-operator, with "Allow non-nested simple ternary operators" and "Allow single-line non-nested ternary
 * expressions": a ternary inside another one is flagged, and so is one over several lines, one that shares its statement with another,
 * and one in an arrow function's expression body over several lines.
 */
const TERNARY = {
  meta: {
    type: "suggestion",
    docs: { description: "Allow a ternary only non-nested, on one line and alone in its statement (Teamscale cqse-dont-use-ternary-operator)" },
    schema: [],
    messages: {
      nested: "Avoid nested ternary operators: use if/else or a lookup.",
      multiline: "Avoid a ternary operator over several lines: use if/else.",
      crowded: "Avoid two ternary operators in one statement: compute one of them in a statement of its own.",
      body: "Avoid a ternary operator in an arrow function's body over several lines: give the function a block, or compute it before.",
    },
  },
  create(context) {
    const seen = new Set();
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
        const statement = statementOf(node);
        if (seen.has(statement)) {
          context.report({ node, messageId: "crowded" });
        } else if (statement.parent?.type === "ArrowFunctionExpression" && statement.loc.start.line !== statement.loc.end.line) {
          context.report({ node, messageId: "body" });
        }
        seen.add(statement);
      },
    };
  },
};

/** cqse-nested-comment: a block comment that holds the start of another comment (a URL's scheme separator aside). */
const NESTED_COMMENT = {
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
const MODULE_CONST = {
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
          const pattern = isFunction ? FUNCTION : CONSTANT;
          for (const id of names(declarator.id).filter(n => !pattern.test(n.name))) {
            context.report({ node: id, messageId: isFunction ? "function" : "constant", data: { name: id.name } });
          }
        }
      },
    };
  },
};

/** The function a node sits in at the outermost: a function at module level, or a class's method, with every callback inside. */
/** A function that is defined, not passed: a declaration, a method, or one given a name (`const f = () => …`, `{ f: () => … }`). */
const isDefinition = node =>
  isFunction(node) &&
  (node.type === "FunctionDeclaration" || ["MethodDefinition", "PropertyDefinition", "Property", "VariableDeclarator"].includes(node.parent?.type));

/** The outermost function defined around `node`; null when the outermost one is a callback (`describe(…, () => {…})`), whose body nests. */
function outermostDefinition(node) {
  let found = null;
  for (let n = node.parent; n; n = n.parent) {
    if (isFunction(n)) {
      found = isDefinition(n) ? n : null;
    }
  }
  return found;
}

/**
 * Deep Nesting, as Teamscale measures it: the blocks around a statement within the outermost function defined, callbacks' bodies
 * included, and an arrow function's expression body as one more level. A callback at the top of a file (a test's `describe`) is no
 * definition: its body counts too. The option is the deepest allowed; what reaches one level deeper is reported once.
 */
const NESTING = {
  meta: {
    type: "suggestion",
    docs: { description: "Limit how deeply blocks nest within a function, callbacks included (Teamscale Deep Nesting)" },
    schema: [{ type: "integer", minimum: 1 }],
    messages: { deep: "Violation of nesting depth threshold of {{max}}: {{depth}}." },
  },
  create(context) {
    const max = context.options[0] ?? 3;
    const isLevel = n =>
      n.type === "BlockStatement" ||
      n.type === "SwitchStatement" ||
      (n.parent?.type === "ArrowFunctionExpression" && n.parent.body === n && n.type !== "BlockStatement");
    const check = node => {
      const top = outermostDefinition(node);
      if (top && node === top.body) {
        return;
      }
      let depth = 0;
      for (let n = node; n && n !== top?.body; n = n.parent) {
        if (isLevel(n)) {
          depth += 1;
        }
      }
      if (depth === max + 1) {
        context.report({ node, messageId: "deep", data: { max, depth } });
      }
    };
    return { "BlockStatement, SwitchStatement": check, "ArrowFunctionExpression > :not(BlockStatement).body": check };
  },
};

/**
 * Long Method, as Teamscale measures it: the source lines inside a function's body (not blank, not only a comment). The methods of
 * an object or class inside it count for themselves; callbacks count for the function they sit in.
 */
const METHOD_LENGTH = {
  meta: {
    type: "suggestion",
    docs: { description: "Limit a function's source lines, nested functions not counted (Teamscale Long Method)" },
    schema: [{ type: "integer", minimum: 1 }],
    messages: { long: "Violation of method length threshold (source lines of code) of {{max}}: {{lines}}." },
  },
  create(context) {
    const max = context.options[0] ?? 50;
    const code = context.sourceCode;
    const codeLines = new Set();
    for (const token of code.ast.tokens) {
      for (let line = token.loc.start.line; line <= token.loc.end.line; line += 1) {
        codeLines.add(line);
      }
    }
    const stack = [];
    const inside = body => {
      const lines = new Set();
      for (let line = body.loc.start.line + 1; line < body.loc.end.line; line += 1) {
        if (codeLines.has(line)) {
          lines.add(line);
        }
      }
      return lines;
    };
    const enter = node => {
      stack.push({ node, lines: node.body.type === "BlockStatement" ? inside(node.body) : null });
    };
    const exit = node => {
      const { lines } = stack.pop();
      const outer = stack.findLast(f => f.lines);
      if (!lines) {
        return;
      }
      const isMethod = node.parent.type === "MethodDefinition" || node.parent.type === "Property";
      if (outer && isMethod) {
        for (let line = node.body.loc.start.line + 1; line < node.body.loc.end.line; line += 1) {
          outer.lines.delete(line);
        }
      }
      if (lines.size > max) {
        context.report({ node, loc: code.getFirstToken(node).loc, messageId: "long", data: { max, lines: lines.size } });
      }
    };
    return {
      ":function": enter,
      ":function:exit": exit,
    };
  },
};

const isStatement = node => /Statement$|Declaration$/.test(node.type);

/**
 * cqse-multiple-statements-per-line, where Prettier leaves it anything to find: Teamscale counts an arrow function in an object literal as a
 * statement of its own, so a one-line statement with one is two statements on a line.
 */
const STATEMENTS_PER_LINE = {
  meta: {
    type: "suggestion",
    docs: { description: "Put a function inside an object literal on a line of its own (Teamscale cqse-multiple-statements-per-line)" },
    schema: [],
    messages: { many: "Multiple statements in single line: put the object over several lines." },
  },
  create(context) {
    return {
      "Property > ArrowFunctionExpression[expression=true]"(node) {
        let statement = node.parent;
        while (statement && !isStatement(statement)) {
          statement = statement.parent;
        }
        if (statement && statement.loc.start.line === statement.loc.end.line) {
          context.report({ node, messageId: "many" });
        }
      },
    };
  },
};

export default {
  meta: { name: "teamscale" },
  rules: {
    ternary: TERNARY,
    "nested-comment": NESTED_COMMENT,
    "module-const": MODULE_CONST,
    nesting: NESTING,
    "method-length": METHOD_LENGTH,
    "statements-per-line": STATEMENTS_PER_LINE,
  },
};

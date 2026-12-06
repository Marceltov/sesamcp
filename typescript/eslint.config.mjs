import js from "@eslint/js";
import prettier from "eslint-config-prettier/flat";
import jsdoc from "eslint-plugin-jsdoc";
import sonarjs from "eslint-plugin-sonarjs";
import { defineConfig, globalIgnores } from "eslint/config";
import tseslint from "typescript-eslint";
import teamscale from "./eslint/teamscale.mjs";

// Teamscale is the authority (engineering conventions: code/code-quality): ESLint checks what the shared Teamscale profiles
// "Conventions JavaScript/TypeScript" (product code) and "Conventions JavaScript/TypeScript Tests" (test code) check, with their
// parameters, so a finding shows up here before it shows up there. Checks that are off in the profiles stay off here.

const TESTS = ["**/*.test.ts", "src/signin/testing.ts", "vitest.config.ts"];

// The Sonar rules the profiles turn on (YELLOW or RED), by their eslint-plugin-sonarjs names. Sonar rules that SonarJS takes
// from ESLint itself or typescript-eslint are further down, under the core and typescript-eslint rules.
const SONAR = {
  "sonarjs/no-redundant-parentheses": "error", // S1110
  "sonarjs/no-labels": "error", // S1119
  "sonarjs/no-duplicate-string": ["error", { threshold: 3, ignoreStrings: "application/json" }], // S1192
  "sonarjs/prefer-while": "error", // S1264
  "sonarjs/prefer-immediate-return": "error", // S1488
  "sonarjs/no-wildcard-import": "error", // S2208
  "sonarjs/block-scoped-var": "error", // S2392
  "sonarjs/arguments-usage": "error", // S3513
  "sonarjs/no-inconsistent-returns": "error", // S3801
  "sonarjs/test-check-exception": "error", // S5958
  "sonarjs/unused-import": "error", // S1128
  "sonarjs/no-unused-function-argument": "error", // S1172
  "sonarjs/no-parameter-reassignment": "error", // S1226
  "sonarjs/constructor-for-side-effects": "error", // S1848
  "sonarjs/no-dead-store": "error", // S1854
  "sonarjs/no-function-declaration-in-block": "error", // S1530
  "sonarjs/no-skipped-tests": "error", // S1607
  "sonarjs/assertions-in-tests": "error", // S2699
  "sonarjs/deprecation": "error", // S1874
  "sonarjs/no-nested-assignment": "error", // S1121
  "sonarjs/label-position": "error", // S1439
  "sonarjs/no-variable-usage-before-declaration": "error", // S1526
  "sonarjs/bitwise-operators": "error", // S1529
  "sonarjs/arguments-order": "error", // S2234
  "sonarjs/no-built-in-override": "error", // S2424
  "sonarjs/no-gratuitous-expressions": "error", // S2589
  "sonarjs/no-array-delete": "error", // S2870
  "sonarjs/no-alphabetical-sort": "error", // S2871
  "sonarjs/new-operator-misuse": ["error", { considerJSDoc: false }], // S2999
  "sonarjs/strings-comparison": "error", // S3003
  "sonarjs/no-invariant-returns": "error", // S3516
  "sonarjs/generator-without-yield": "error", // S3531
  "sonarjs/no-associative-arrays": "error", // S3579
  "sonarjs/no-use-of-empty-return-value": "error", // S3699
  "sonarjs/void-use": "error", // S3735
  "sonarjs/no-element-overwrite": "error", // S4143
  "sonarjs/no-useless-intersection": "error", // S4335
  "sonarjs/no-duplicate-in-composite": "error", // S4621
  "sonarjs/unicode-aware-regex": "error", // S5867
  "sonarjs/no-code-after-done": "error", // S6079
  "sonarjs/disabled-timeout": "error", // S6080
  "sonarjs/no-control-regex": "error", // S6324
  "sonarjs/existing-groups": "error", // S6328
  "sonarjs/no-exclusive-tests": "error", // S6426
  "sonarjs/reduce-initial-value": "error", // S6959
  "sonarjs/no-async-constructor": "error", // S7059
  "sonarjs/no-equals-in-for-termination": "error", // S888
  "sonarjs/useless-string-operation": "error", // S1154
  "sonarjs/no-fallthrough": "error", // S128
  "sonarjs/for-in": "error", // S1535
  "sonarjs/no-identical-expressions": "error", // S1764
  "sonarjs/no-identical-conditions": "error", // S1862
  "sonarjs/no-duplicated-branches": "error", // S1871
  "sonarjs/misplaced-loop-counter": "error", // S1994
  "sonarjs/no-useless-increment": "error", // S2123
  "sonarjs/no-ignored-return": "error", // S2201
  "sonarjs/for-loop-increment-sign": "error", // S2251
  "sonarjs/no-empty-character-class": "error", // S2639
  "sonarjs/index-of-compare-to-positive-number": "error", // S2692
  "sonarjs/non-existent-operator": "error", // S2757
  "sonarjs/no-all-duplicated-branches": "error", // S3923
  "sonarjs/no-collection-size-mischeck": "error", // S3981
  "sonarjs/no-unthrown-error": "error", // S3984
  "sonarjs/no-try-promise": "error", // S4822
  "sonarjs/no-invalid-regexp": "error", // S5856
  "sonarjs/no-literal-call": "error", // S6958
  "sonarjs/function-inside-loop": "error", // S1515
  "sonarjs/no-incomplete-assertions": "error", // S2970
  "sonarjs/inverted-assertion-arguments": "error", // S3415
  "sonarjs/no-ignored-exceptions": "error", // S2486
  "sonarjs/web-sql-database": "error", // S2817
  "sonarjs/xml-parser-xxe": "error", // S2755
  "sonarjs/post-message": "error", // S2819
  "sonarjs/unverified-certificate": "error", // S4830
  "sonarjs/unverified-hostname": "error", // S5527
  "sonarjs/session-regeneration": "error", // S5876
  "sonarjs/aws-iam-privilege-escalation": "error", // S6317
  "sonarjs/aws-restricted-ip-admin-access": "error", // S6321
  "sonarjs/file-uploads": "error", // S2598
  "sonarjs/weak-ssl": "error", // S4423
  "sonarjs/no-weak-keys": "error", // S4426
  "sonarjs/encryption-secure-mode": "error", // S5542
  "sonarjs/no-weak-cipher": "error", // S5547
  "sonarjs/insecure-jwt-token": "error", // S5659
  "sonarjs/no-nested-switch": "error", // S1821
  // S6439, S6442 and the accessibility rules (S5254 … S6853) are about React and JSX: there is none here.
};

// cqse-unnecessary-arrow-function-braces flags the parentheses around an arrow function's single parameter: Prettier's
// arrowParens "avoid" (.prettierrc.json) leaves them out, and format:check holds it.

// Teamscale's own checks and the Sonar rules SonarJS takes from ESLint, by the closest ESLint rule.
const CORE = {
  curly: ["error", "all"], // cqse-selection-and-iteration-compound-body (re-enabled after Prettier below)
  "teamscale/ternary": "error", // cqse-dont-use-ternary-operator, allowing simple and single-line non-nested ones
  "teamscale/nested-comment": "error", // cqse-nested-comment
  "no-restricted-properties": ["error", { object: "console", property: "log", message: "Teamscale: discouraged method call." }], // cqse-javascript-unwanted-method-calls
  "no-alert": "error", // cqse-javascript-unwanted-method-calls (alert)
  eqeqeq: ["error", "always"], // cqse-do-not-use-eq-eq
  "no-var": "error", // cqse-do-not-use-var-keyword
  "no-empty": ["error", { allowEmptyCatch: false }], // cqse-empty-catch-block
  "no-unsafe-finally": "error", // cqse-return-in-finally, cqse-throw-in-finally, S1143
  "use-isnan": "error", // cqse-test-for-nan-correctly, S2688
  "default-case-last": "error", // cqse-switch-statement-demands-default-label-well-placed
  "no-constant-condition": "error", // cqse-clike-avoid-if-true, cqse-clike-no-if-zero-or-false, cqse-constant-condition
  "no-unreachable": "error", // cqse-unreachable-code-after-exit-statement, S1763
  "no-self-compare": "error", // cqse-avoid-object-reference-comparison-with-self
  "no-self-assign": "error", // cqse-avoid-variable-assignment-to-itself, S1656
  "for-direction": "error", // cqse-avoid-jumbled-for-loop-modifications
  "no-warning-comments": ["error", { terms: ["todo", "fixme", "hack", "xxx"] }], // Task tags, Problem tags
  "id-match": ["error", "^[\\w$]*$", { properties: true, classFields: true, onlyDeclarations: true }], // cqse-invalid-character-in-identifier
  "no-octal": "error", // S1314
  "no-octal-escape": "error", // S1314
  "no-unreachable-loop": "error", // S1751
  "accessor-pairs": ["error", { getWithoutSet: false, setWithoutGet: true }], // S2376
  "new-cap": "error", // S2430
  "no-constant-binary-expression": "error", // S6638
  "no-caller": "error", // S2685
  radix: "error", // S2427
  "no-unsafe-negation": "error", // S3812
  "no-unsafe-optional-chaining": "error", // S6523
  "no-dupe-keys": "error", // S1534
  "no-dupe-class-members": "off", // S1534: TypeScript checks it, and overloads would trip it
  "no-template-curly-in-string": "error", // S3786
  "constructor-super": "error", // S3854
  "no-this-before-super": "error", // S3854
  "no-return-await": "error", // S4326
  // Structure: the profile's yellow thresholds, in source lines (blank lines and comments not counted).
  "max-lines": ["error", { max: 500, skipBlankLines: true, skipComments: true }], // Long File
  "max-lines-per-function": ["error", { max: 50, skipBlankLines: true, skipComments: true }], // Long Method
  "max-depth": ["error", 3], // Deep Nesting
};

// Typed rules: they need the TypeScript program, so they run on .ts files only.
const TYPED = {
  "@typescript-eslint/prefer-string-starts-ends-with": "error", // S6557
  "@typescript-eslint/await-thenable": "error", // S4123
  "@typescript-eslint/only-throw-error": "error", // S3696
};

// JavaScript/TypeScript naming conventions, with the profile's regexes. Teamscale counts a module-level const whose value is not a
// function as a constant; a const inside a function is a local variable. Telling a function value apart takes the types (.ts only).
const FUNCTION_CONST = {
  selector: "variable",
  modifiers: ["global"],
  types: ["function"],
  format: null,
  custom: { regex: "^[a-z][.a-zA-Z0-9]*$", match: true },
};
const NAMES = [
  { selector: "variable", modifiers: ["global", "const"], format: null, custom: { regex: "^[A-Z][_A-Z0-9]*$", match: true } },
  { selector: "variable", modifiers: ["global"], format: null, custom: { regex: "^[a-z][a-zA-Z0-9]*$", match: true } },
  { selector: "variable", format: null, custom: { regex: "^[a-z][a-zA-Z0-9]*$", match: true } },
  { selector: "function", format: null, custom: { regex: "^[a-z][.a-zA-Z0-9]*$", match: true } },
  { selector: "parameter", format: null, custom: { regex: "^_?[a-z][a-zA-Z0-9]*$", match: true } },
  { selector: "class", format: null, custom: { regex: "^[A-Z][a-zA-Z0-9]*$", match: true } },
];

const TYPESCRIPT = {
  "@typescript-eslint/no-misused-new": "error", // S4124
  "@typescript-eslint/prefer-namespace-keyword": "error", // S4156
  "@typescript-eslint/no-unused-private-class-members": "error", // S1068
  "@typescript-eslint/no-unused-expressions": "error", // S905
  "@typescript-eslint/max-params": ["error", { max: 7 }], // S107
  "@typescript-eslint/naming-convention": ["error", ...NAMES],
};

// Interface comment completeness: (public | default | export) & (type | method | attribute) & !subtype(constructor) & !override,
// doc comments only.
const DOCS = {
  "jsdoc/require-jsdoc": [
    "error",
    {
      publicOnly: true,
      require: { FunctionDeclaration: true, ClassDeclaration: true, ArrowFunctionExpression: true, FunctionExpression: true, MethodDefinition: false },
      contexts: [
        "TSInterfaceDeclaration",
        "TSTypeAliasDeclaration",
        "TSEnumDeclaration",
        "ExportNamedDeclaration > VariableDeclaration",
        "MethodDefinition:not([kind='constructor']):not([override=true]):not([accessibility='private']):not([key.type='PrivateIdentifier'])",
      ],
      checkConstructors: false,
      enableFixer: false,
    },
  ],
};

export default defineConfig([
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    plugins: { sonarjs, jsdoc, teamscale },
    linterOptions: { reportUnusedDisableDirectives: "error" },
    rules: { ...SONAR, ...CORE, ...TYPESCRIPT, ...DOCS },
  },
  {
    files: ["**/*.ts"],
    languageOptions: { parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname } },
    rules: { ...TYPED, "@typescript-eslint/naming-convention": ["error", FUNCTION_CONST, ...NAMES] },
  },
  {
    // The Tests profile: structure limits twice those of product code.
    files: TESTS,
    rules: {
      "max-lines": ["error", { max: 1000, skipBlankLines: true, skipComments: true }],
      "max-lines-per-function": ["error", { max: 100, skipBlankLines: true, skipComments: true }],
      "max-depth": ["error", 4],
    },
  },
  // Last, so no ESLint rule argues with Prettier's layout.
  prettier,
  // Except curly: "all" never argues with Prettier (eslint-config-prettier's documented exception), and Teamscale wants it.
  { rules: { curly: ["error", "all"] } },
  globalIgnores(["dist/**", "coverage/**"]),
]);

import js from "@eslint/js";
import prettier from "eslint-config-prettier/flat";
import { defineConfig, globalIgnores } from "eslint/config";
import tseslint from "typescript-eslint";

export default defineConfig([
  js.configs.recommended,
  ...tseslint.configs.recommended,
  // Last, so no ESLint rule argues with Prettier's layout.
  prettier,
  globalIgnores(["dist/**", "coverage/**"]),
]);

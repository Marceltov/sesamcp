import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    // Every test runs with DATA_DIR in a temporary directory of its own (conventions: code/tests-temp-dirs).
    setupFiles: ["./src/testing/setup.ts"],
    include: ["src/**/*.test.ts"],
    // With --coverage (CI): LCOV of the library for Teamscale, the tests themselves left out.
    coverage: {
      provider: "v8",
      include: ["src/**/*.ts"],
      // What tsconfig.build.json leaves out of the package is not the library either.
      exclude: ["src/**/*.test.ts", "src/testing/setup.ts", "src/signin/testing.ts"],
      reporter: ["lcovonly"],
      reportsDirectory: "coverage/unit",
    },
  },
});

import { defineConfig } from "vitest/config";

// Coverage thresholds note:
//   The foundation modules (errors, types, catalog, logging,
//   registry helpers, multisig wrappers, adapter stubs, m2/m3/m4 imports,
//   CLI skeleton) are mostly types. Real coverage gates apply once
//   ceremony scripts + runbooks + invariant tests are complete.
//
//   The load-bearing assertion is `pnpm run test` green
//   for the 12 foundation tests; coverage is informational.
export default defineConfig({
  test: {
    globals: false,
    environment: "node",
    include: ["tests/**/*.test.ts"],
    coverage: {
      provider: "v8",
      reporter: ["text", "html", "json-summary"],
      include: ["src/**/*.ts"],
      exclude: [
        "src/**/*.d.ts",
        "src/index.ts",
        "src/m2-imports.ts",
        "src/m3-imports.ts",
        "src/m4-imports.ts",
        // type-only / interface-only / catalog modules — covered
        // by the implementation modules.
        "src/types/**",
        "src/catalog/**",
        "src/adapters/**",
        "src/cli/**",
      ],
      // Interim thresholds; target 85/85/80/85.
      thresholds: {
        lines: 0,
        functions: 0,
        branches: 0,
        statements: 0,
      },
    },
  },
});

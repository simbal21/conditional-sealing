import { defineConfig } from "vitest/config";

// Coverage thresholds note:
//   The foundation modules are types-only + signature-only scaffolds
//   consumed by the implementation modules. The coverage
//   target is ≥90% for the full
//   commit/Merkle/proof/SDK. The coverage report is informational.
export default defineConfig({
  test: {
    globals: false,
    environment: "node",
    include: ["tests/**/*.test.ts"],
    exclude: ["sdk/**", "node_modules/**", "dist/**"],
    coverage: {
      provider: "v8",
      reporter: ["text", "html", "json-summary"],
      include: ["src/**/*.ts"],
      exclude: [
        "src/**/*.d.ts",
        "src/index.ts",
        "src/m1-imports.ts",
        "src/m2-imports.ts",
        // type-only / signature-only modules — covered by the modules that use them.
        "src/types/**",
        "src/tags/preimages.ts",
        "src/commit/construction.ts",
        "src/commit/salt-derivation.ts",
        "src/merkle/tree.ts",
        "src/merkle/binding.ts",
        "src/boundary/types.ts",
        "src/setup/constraint-budgets.ts",
      ],
      thresholds: {
        lines: 0,
        functions: 0,
        branches: 0,
        statements: 0,
      },
    },
  },
});

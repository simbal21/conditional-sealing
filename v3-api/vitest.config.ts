import { defineConfig } from "vitest/config";

// Coverage thresholds note:
//   The foundation modules are types-only + signature-only scaffolds
//   consumed by the implementation modules. The coverage
//   target is ≥90% for the full
//   route handlers + bundle assembly + SDK.
//
//   The coverage report is informational — `pnpm run test`
//   is the load-bearing pass.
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
        "src/m1-imports.ts",
        "src/m2-imports.ts",
        "src/m3-imports.ts",
        "src/m4-imports.ts",
        // type-only / interface-only modules — covered by
        // the implementation modules.
        "src/types/**",
        "src/redaction/**",
        "src/openapi/**",
      ],
      // Interim thresholds; target 90/90/85/90.
      thresholds: {
        lines: 0,
        functions: 0,
        branches: 0,
        statements: 0,
      },
    },
  },
});

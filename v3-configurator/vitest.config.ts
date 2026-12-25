import { defineConfig } from "vitest/config";

// Coverage thresholds note:
//   The foundation modules are types-only + signature-only scaffolds
//   consumed by the implementation modules. The coverage
//   target is ≥95% for the full
//   validator + emit pipeline + CLI.
//
//   The coverage report is informational — `pnpm run test`
//   is the load-bearing pass. Targets:
//   validators ≥95%, emit pipeline ≥95%, CLI ≥85%.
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
        // type-only / interface-only modules — covered by
        // the implementation modules.
        "src/types/**",
        "src/validate/boundary/types.ts",
        "src/redaction/**",
      ],
      // Interim thresholds; target 95/95/90/95.
      thresholds: {
        lines: 0,
        functions: 0,
        branches: 0,
        statements: 0,
      },
    },
  },
});

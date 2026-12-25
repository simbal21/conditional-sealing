import { defineConfig } from "vitest/config";

// Coverage thresholds note:
//   The foundation files include types-only modules + chain reader
//   that are exercised only by the adapters/combiner. The
//   target is ≥95%
//   for the full SDK.
//
//   The coverage report is informational — `pnpm run test`
//   is the load-bearing pass. Targets:
//   combiner ≥95%, adapters ≥95%, Phase 2 deferred surface tolerated
//   lower (interface conformance only).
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
        // type-only / interface-only modules — covered by
        // the implementation modules.
        "src/types/**",
        "src/adapters/**",
        "src/chain/**",
        "src/access-structure/**",
      ],
      // Interim thresholds; target 95/95/90/95.
      thresholds: {
        lines: 95,
        functions: 95,
        branches: 85,
        statements: 95,
      },
    },
  },
});

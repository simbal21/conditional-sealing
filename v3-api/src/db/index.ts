// @cealis/v3-api db barrel.
//
// Schema (table names + relations) only.
// Schema extensions: column types + migrations.
// Connection helper + Drizzle migration runner.
// Real getDb() + runMigrations() + the runtime-storage
//   schema extension (vault_blobs + dek_share_records).

export * from "./schema.js";

// Real Postgres connection + migration runner.
export * from "./connection.js";
export * from "./migrate.js";

// Runtime-storage tables (vault ciphertext + wrapped DEK shares).
// Re-exported here so the composition root + repositories import from the db
// barrel. NOT added to the locked API catalog (`V3_API_TABLE_NAMES`).
export * from "./schema-extensions/vault-blobs.js";

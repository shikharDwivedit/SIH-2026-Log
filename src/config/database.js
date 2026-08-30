import Database from "better-sqlite3";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { config } from "./env.js";

export function createDatabaseConnection(customPath) {
  const dbPath = customPath || config.databasePath;
  mkdirSync(dirname(dbPath), { recursive: true });
  return new Database(dbPath);
}

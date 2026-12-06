// Approval records.
//
// - MemoryStore: in memory, optionally saved to a JSON file (APPROVALS_STORE). One replica only.
// - Enterprise edition: PgStore in Postgres (APPROVALS_DATABASE_URL), any number of replicas;
//   see src/ee/pgstore.ts.

import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { requireEnterprise } from "./edition.ts";
import type { ApprovalRecord, Status } from "./types.ts";

export interface Store {
  readonly backend: "memory" | "file" | "postgres";
  get(id: string): Promise<ApprovalRecord | undefined>;
  list(status?: string): Promise<ApprovalRecord[]>;
  /** Insert a pending record, unless one is already pending for the same fingerprint (returned). */
  openPending(r: ApprovalRecord): Promise<{ record: ApprovalRecord; created: boolean }>;
  /** Replace a record only if its status is still `from`; undefined when it changed meanwhile. */
  transition(id: string, from: Status, next: ApprovalRecord): Promise<ApprovalRecord | undefined>;
  close?(): Promise<void>;
}

export class MemoryStore implements Store {
  private records = new Map<string, ApprovalRecord>();
  private path: string | null;
  readonly backend: "memory" | "file";

  constructor(path: string | null) {
    this.path = path;
    this.backend = path ? "file" : "memory";
    if (path && existsSync(path)) {
      for (const r of JSON.parse(readFileSync(path, "utf8")) as ApprovalRecord[]) this.records.set(r.id, r);
    }
  }

  async get(id: string): Promise<ApprovalRecord | undefined> {
    return this.records.get(id);
  }

  async list(status?: string): Promise<ApprovalRecord[]> {
    return [...this.records.values()]
      .filter((r) => !status || r.status === status)
      .sort((a, b) => b.created_at.localeCompare(a.created_at));
  }

  async openPending(r: ApprovalRecord): Promise<{ record: ApprovalRecord; created: boolean }> {
    const existing = [...this.records.values()].find((x) => x.fingerprint === r.fingerprint && x.status === "pending");
    if (existing) return { record: existing, created: false };
    this.save(r);
    return { record: r, created: true };
  }

  async transition(id: string, from: Status, next: ApprovalRecord): Promise<ApprovalRecord | undefined> {
    if (this.records.get(id)?.status !== from) return undefined;
    this.save(next);
    return next;
  }

  private save(r: ApprovalRecord): void {
    this.records.set(r.id, r);
    if (this.path) {
      const tmp = `${this.path}.tmp`;
      writeFileSync(tmp, JSON.stringify([...this.records.values()], null, 2));
      renameSync(tmp, this.path);
    }
  }
}

export async function storeFromEnv(env: NodeJS.ProcessEnv = process.env): Promise<Store> {
  if (env.APPROVALS_DATABASE_URL) {
    const ee = await requireEnterprise("APPROVALS_DATABASE_URL (approvals in Postgres)");
    return ee.pgStoreFromEnv(env);
  }
  return new MemoryStore(env.APPROVALS_STORE ?? null);
}

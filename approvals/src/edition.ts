// Community and Enterprise editions of the approvals service.
//
// The Community edition (Apache 2.0) is everything outside src/ee/. The Enterprise edition adds
// src/ee/: company sign-in for approvers (OpenID Connect), approvals in Postgres for several
// replicas (plus the migration tool), and mutual TLS with SPIFFE for connectors. Settings that
// need it make the Community build refuse to start, so a hardened configuration never silently
// runs without its protection.

import type { IncomingMessage, Server, ServerResponse } from "node:http";
import type { AppConfig } from "./app.ts";
import type { Store } from "./store.ts";

export interface TlsFiles {
  cert: string;
  key: string;
  bundle: string;
}

/** What src/ee/index.ts provides (checked there with `satisfies`). */
export interface Enterprise {
  oidcFromEnv(publicUrl: string): (NonNullable<AppConfig["auth"]> & { sessionApprover: NonNullable<AppConfig["sessionApprover"]> }) | null;
  pgStoreFromEnv(env?: NodeJS.ProcessEnv): Promise<Store>;
  mtlsServer(files: TlsFiles, handler: (req: IncomingMessage, res: ServerResponse) => void | Promise<void>, reloadMs?: number): Server;
  waitForFiles(files: TlsFiles, seconds: number): Promise<void>;
}

let loaded: Enterprise | null | undefined;

/** The Enterprise module, or null in the Community edition. */
export async function enterprise(): Promise<Enterprise | null> {
  if (loaded !== undefined) return loaded;
  try {
    // A variable specifier keeps the Community build's type check free of src/ee/.
    const path = "./ee/index.ts";
    loaded = (await import(path)) as Enterprise;
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "ERR_MODULE_NOT_FOUND") throw e;
    loaded = null;
  }
  return loaded;
}

export async function edition(): Promise<"community" | "enterprise"> {
  return (await enterprise()) ? "enterprise" : "community";
}

/** The Enterprise module, or exit with a clear message naming the setting that needs it. */
export async function requireEnterprise(what: string): Promise<Enterprise> {
  const ee = await enterprise();
  if (!ee) throw new Error(`${what} needs the Enterprise edition; unset it to run Community`);
  return ee;
}

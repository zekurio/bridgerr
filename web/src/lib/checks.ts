// Connection checks. The server remembers the last one of each connection, so a page only
// has to keep what is running.
import { createSignal } from "solid-js";
import { api, errorMessage } from "../api/client";
import type { ConnectionCheck, ConnectionList } from "../api/types";
import type { Query } from "./query";

export interface Checks {
  running: (name: string) => boolean;
  /** Why the newest check never reached the connection, e.g. bridgerr was unreachable. */
  notRun: (name: string) => string | undefined;
  /** Check a connection and put the result into the list. Null when no check took place. */
  run: (name: string) => Promise<ConnectionCheck | null>;
}

export function createChecks(connections: Query<ConnectionList>): Checks {
  const [running, setRunning] = createSignal<readonly string[]>([]);
  const [notRun, setNotRun] = createSignal<Record<string, string>>({});
  const inFlight = new Set<string>(); // plain: signal reads lag writes until flush

  const run = async (name: string) => {
    if (inFlight.has(name)) return null;
    inFlight.add(name);
    setRunning([...inFlight]);
    setNotRun(({ [name]: _, ...rest }) => rest);
    try {
      const result = await api.admin.checkConnection(name);
      const last_check = {
        ok: result.ok,
        latency_ms: result.latency_ms,
        error: result.error,
        checked_at: new Date().toISOString(),
      };
      connections.set((list) => ({
        connections: list.connections.map((c) => (c.name === name ? { ...c, last_check } : c)),
      }));
      return result;
    } catch (e) {
      setNotRun((all) => ({ ...all, [name]: errorMessage(e) }));
      return null;
    } finally {
      inFlight.delete(name);
      setRunning([...inFlight]);
    }
  };

  return {
    running: (name) => running().includes(name),
    notRun: (name) => notRun()[name],
    run,
  };
}

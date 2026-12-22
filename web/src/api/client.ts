// The one place that talks HTTP. Components call `api.*`, never fetch().
import type {
  ActionInputValue,
  AdminLinkList,
  AdminLinkOp,
  AdminLinkResult,
  AdminOverview,
  AdminServiceList,
  AdminUser,
  AdminUserFilter,
  AdminUserList,
  AdoptCandidate,
  AdoptRequest,
  AuditPage,
  AuditQuery,
  ConnectionCheck,
  ConnectionList,
  ErrorBody,
  Hello,
  History,
  LinkStatus,
  Me,
  OperationResult,
  PendingSecrets,
  ServiceList,
} from "./types";

/** A failed request. `body` is the contract's ErrorBody when the server sent one. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly auditId: number | undefined;
  readonly body: ErrorBody | null;

  constructor(status: number, body: ErrorBody | null, fallback: string) {
    super(body?.error?.message || fallback);
    this.name = "ApiError";
    this.status = status;
    this.code = body?.error?.code ?? (status === 0 ? "network" : "unknown");
    this.auditId = body?.error?.audit_id;
    this.body = body;
  }
}

let unauthenticatedHandler: (() => void) | null = null;

/** Called once for any 401 so the shell can switch to the signed-out screen. */
export function onUnauthenticated(handler: () => void): void {
  unauthenticatedHandler = handler;
}

function isErrorBody(value: unknown): value is ErrorBody {
  return (
    typeof value === "object" &&
    value !== null &&
    "error" in value &&
    typeof (value as { error: unknown }).error === "object"
  );
}

async function request<T>(method: "GET" | "POST", path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (method !== "GET") headers["X-Requested-With"] = "bridgerr";
  let payload: string | undefined;
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }
  let res: Response;
  try {
    res = await fetch(path, {
      method,
      headers,
      body: payload,
      credentials: "same-origin",
      cache: "no-store",
    });
  } catch {
    throw new ApiError(0, null, "Can't reach bridgerr. Check your connection and try again.");
  }
  let json: unknown = null;
  const text = await res.text();
  if (text) {
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
  }
  if (res.status >= 200 && res.status < 300) return json as T;
  const err = new ApiError(
    res.status,
    isErrorBody(json) ? json : null,
    `Request failed with status ${res.status}.`,
  );
  if (res.status === 401) unauthenticatedHandler?.();
  throw err;
}

function qs(params: Record<string, string | number | undefined | null>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "") continue;
    sp.set(k, String(v));
  }
  const s = sp.toString();
  return s ? `?${s}` : "";
}

const seg = encodeURIComponent;

export const api = {
  hello: () => request<Hello>("GET", "/api/v1/hello"),
  me: () => request<Me>("GET", "/api/v1/me"),
  logout: () => request<null>("POST", "/auth/logout"),

  services: () => request<ServiceList>("GET", "/api/v1/services"),
  activate: (id: string) =>
    request<OperationResult>("POST", `/api/v1/services/${seg(id)}/activate`),
  sync: (id: string) => request<OperationResult>("POST", `/api/v1/services/${seg(id)}/sync`),
  deleteAccount: (id: string) =>
    request<OperationResult>("POST", `/api/v1/services/${seg(id)}/delete`),
  runAction: (id: string, action: string, input: Record<string, ActionInputValue>) =>
    request<OperationResult>("POST", `/api/v1/services/${seg(id)}/actions/${seg(action)}`, {
      input,
    }),
  history: (id: string, limit = 20) =>
    request<History>("GET", `/api/v1/services/${seg(id)}/history${qs({ limit })}`),
  /** Hands them out until somebody confirms them. */
  pendingSecrets: () => request<PendingSecrets>("POST", "/api/v1/pending-secrets"),
  confirmSecrets: (ids: string[]) =>
    request<null>("POST", "/api/v1/pending-secrets/confirm", { ids }),

  admin: {
    overview: () => request<AdminOverview>("GET", "/api/v1/admin/overview"),
    users: (q?: string, filter?: AdminUserFilter) =>
      request<AdminUserList>("GET", `/api/v1/admin/users${qs({ q, filter })}`),
    user: (sub: string) => request<AdminUser>("GET", `/api/v1/admin/users/${seg(sub)}`),
    reconcileUser: (sub: string) =>
      request<AdminUser>("POST", `/api/v1/admin/users/${seg(sub)}/reconcile`),
    links: (params: { status?: LinkStatus[]; service?: string; q?: string }) =>
      request<AdminLinkList>(
        "GET",
        `/api/v1/admin/links${qs({
          status: params.status?.join(","),
          service: params.service,
          q: params.q,
        })}`,
      ),
    linkOp: (sub: string, service: string, op: AdminLinkOp) =>
      request<AdminLinkResult>("POST", `/api/v1/admin/links/${seg(sub)}/${seg(service)}/${op}`),
    adopt: (sub: string, service: string, body: AdoptRequest) =>
      request<AdminLinkResult>(
        "POST",
        `/api/v1/admin/links/${seg(sub)}/${seg(service)}/adopt`,
        body,
      ),
    candidate: (sub: string, service: string) =>
      request<AdoptCandidate>(
        "GET",
        `/api/v1/admin/links/${seg(sub)}/${seg(service)}/candidate`,
      ),
    services: () => request<AdminServiceList>("GET", "/api/v1/admin/services"),
    connections: () => request<ConnectionList>("GET", "/api/v1/admin/connections"),
    checkConnection: (name: string) =>
      request<ConnectionCheck>("POST", `/api/v1/admin/connections/${seg(name)}/check`),
    audit: (query: AuditQuery) =>
      request<AuditPage>(
        "GET",
        `/api/v1/admin/audit${qs({
          limit: query.limit,
          before: query.before,
          service: query.service,
          user: query.user,
          event: query.event,
          outcome: query.outcome,
          actor_type: query.actor_type,
        })}`,
      ),
  },
};

/** Human message for any thrown value, with the audit reference when there is one. */
export function errorMessage(err: unknown): string {
  if (err instanceof ApiError) return err.message;
  if (err instanceof Error) return err.message;
  return "Something went wrong.";
}

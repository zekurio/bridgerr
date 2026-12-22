// Mirrors docs/api.md (bridgerr HTTP API v1). Keep in sync with the contract.

export type LinkStatus = "unlinked" | "active" | "suspended" | "out_of_sync" | "error";

export interface InfoItem {
  label: string;
  value: string;
}

export interface Secret {
  label: string;
  value: string;
  description: string | null;
}

export interface InputField {
  name: string;
  label: string;
  type: "text" | "password" | "email" | "number" | "textarea" | "select" | "checkbox";
  description: string | null;
  placeholder: string | null;
  required: boolean;
  default: string | number | boolean | null;
  options: { value: string; label: string }[] | null; // for "select"
  min_length: number | null;
  max_length: number | null;
  pattern: string | null;
  min: number | null;
  max: number | null;
}

export interface ActionDef {
  id: string;
  label: string;
  description: string | null;
  confirm: string | null; // non-null → ask for confirmation with this text
  dangerous: boolean;
  inputs: InputField[]; // empty → no form
}

export interface ErrorBody {
  error: {
    code: string;
    message: string;
    audit_id?: number;
  };
  // Present on 422 from portal operations: the service as it is now.
  service?: ServiceView;
  // Present on 422 from admin link operations: the link as it is now.
  link?: AdminLink | null;
}

// ---- Portal ---------------------------------------------------------------

export interface Me {
  user: {
    sub: string;
    username: string;
    email: string;
    name: string;
    groups: string[];
  };
  is_admin: boolean;
  version: string;
  idp_name: string;
}

export interface ServiceList {
  services: ServiceView[];
}

export interface ServiceView {
  id: string;
  name: string;
  description: string | null;
  icon: string | null;
  url: string | null;
  provision: "manual" | "auto";
  status: LinkStatus;
  /** False when the adapter did not load: nothing can be done until an admin fixes it. */
  available: boolean;
  has_access: boolean;
  external_id: string | null;
  info: InfoItem[];
  last_synced_at: string | null;
  status_message: string | null;
  /** When the account will be deleted because access ended. Null when it won't be. */
  delete_at: string | null;
  /** Trying again gives the same answer; only an administrator can help. */
  needs_admin: boolean;
  can: {
    activate: boolean;
    sync: boolean;
    delete: boolean;
  };
  actions: ActionDef[];
}

export interface OperationResult {
  service: ServiceView;
  message: string | null;
  secrets: Secret[];
  /** Tells the server which secrets to forget once the person saved them. */
  secrets_id: string | null;
}

export type ActionInputValue = string | number | boolean | null;

export interface ActionRequest {
  input: Record<string, ActionInputValue>;
}

export interface PendingSecrets {
  items: {
    service_id: string;
    service_name: string;
    secrets: Secret[];
    secrets_id: string | null;
  }[];
}

/** What the sign-in page may know before there is a session. */
export interface Hello {
  idp_name: string;
}

export type HistoryBy = "you" | "admin" | "identity" | "sign_in" | "system";

export interface HistoryEntry {
  ts: string;
  event: string;
  outcome: "ok" | "error";
  by: HistoryBy;
}

export interface History {
  entries: HistoryEntry[];
}

// ---- Admin ----------------------------------------------------------------

export interface AdminOverview {
  users: { total: number; active: number };
  links: Record<LinkStatus, number>;
  attention: number;
  services: number;
  scim_enabled: boolean;
  /** Groups come from the sign-in, so bridgerr learns about a change only then. */
  groups_at_sign_in: boolean;
  last_scim_push_at: string | null;
  last_sweep_at: string | null;
  next_sweep_at: string | null;
}

export interface AdminUserList {
  users: AdminUser[];
}

export interface AdminUser {
  sub: string;
  username: string;
  email: string;
  /** Whether the identity provider vouches for the address. */
  email_verified: boolean;
  name: string;
  groups: string[];
  active: boolean;
  deleted: boolean;
  source: "oidc" | "scim";
  last_login_at: string | null;
  created_at: string;
  updated_at: string;
  links: AdminLink[];
  eligible_services: string[];
}

export type AdminUserFilter = "attention" | "inactive";

export interface AdminLinkList {
  links: AdminLink[];
}

export interface OptionsDiffEntry {
  key: string;
  old: unknown;
  new: unknown;
}

/**
 * "unfinished": the setup was cut off, so the app may have an account that bridgerr
 * doesn't know. The other names are the hook that failed; "missing" is what status said.
 */
export type LinkErrorKind = "register" | "unfinished" | "update" | "revoke" | "delete" | "resume" | "missing";

export interface AdminLink {
  user_sub: string;
  username: string;
  email: string;
  user_active: boolean;
  service_id: string;
  service_name: string;
  status: LinkStatus;
  held: boolean;
  has_access: boolean;
  external_id: string;
  info: InfoItem[];
  state: Record<string, unknown>;
  last_options: Record<string, unknown> | null;
  desired_options: Record<string, unknown> | null;
  options_diff: OptionsDiffEntry[];
  last_synced_at: string | null;
  last_error: string;
  /** Which step failed. Also set while a suspended account couldn't be resumed. */
  error_kind: LinkErrorKind | null;
  /** When the account will be deleted because access ended. Null when it won't be. */
  delete_at: string | null;
  /** Set by "Check everything now" when it left the account alone. */
  message: string | null;
  created_at: string;
  updated_at: string;
}

export interface AdminLinkResult {
  link: AdminLink | null;
  message: string | null;
}

export type AdminLinkOp = "retry" | "resolve" | "suspend" | "resume" | "delete" | "unlink";

export interface AdoptRequest {
  external_id: string;
  state?: Record<string, unknown>;
}

/** What the adapter's find(ctx) hook says about a person without a link. */
export interface AdoptCandidate {
  supported: boolean;
  candidate: {
    external_id: string;
    state: Record<string, unknown> | null;
    info: InfoItem[];
  } | null;
  taken_by: { sub: string; username: string } | null;
}

export interface AdminServiceList {
  services: AdminService[];
}

export interface AdminService {
  id: string;
  name: string;
  description: string | null;
  icon: string | null;
  url: string | null;
  script: string;
  provision: "manual" | "auto";
  on_revoke: "suspend" | "delete" | "ignore";
  /** With "delete": how long an account is only suspended before that. 0 is at once. */
  delete_after_ms: number | null;
  access_groups: string[];
  /** What the script calls a connection, and which one it is. */
  connections: { alias: string; connection: string }[];
  hooks: string[];
  actions: ActionDef[];
  load_error: string | null;
  has_find: boolean;
  hook_stats: { runs: number; errors: number; p50_ms: number | null }; // last 7 days
  counts: Record<LinkStatus, number>;
}

export interface ConnectionList {
  connections: ConnectionView[];
}

export interface ConnectionView {
  name: string;
  type: "postgres" | "sqlite" | "http";
  target: string;
  services: string[];
  last_check: LastCheck | null; // null: never checked
}

export interface LastCheck {
  ok: boolean;
  latency_ms: number;
  /** With `ok`, a warning: it answered, but perhaps not to these credentials. */
  error: string | null;
  checked_at: string;
}

export interface ConnectionCheck {
  name: string;
  ok: boolean;
  latency_ms: number;
  error: string | null;
}

export interface AuditPage {
  entries: AuditEntry[];
  next_before: number | null;
}

export type AuditActorType = "user" | "scim" | "admin" | "system";
export type AuditOutcome = "ok" | "error" | "skipped";

export interface AuditEntry {
  id: number;
  ts: string;
  actor_type: AuditActorType;
  actor: string;
  user_sub: string;
  username: string;
  service_id: string;
  event: string;
  outcome: AuditOutcome;
  duration_ms: number;
  message: string;
  logs: { level: "info" | "warn"; msg: string }[];
}

export interface AuditQuery {
  limit?: number;
  before?: number;
  service?: string;
  user?: string;
  event?: string; // a whole name, or the start of one and "*"
  outcome?: AuditOutcome;
  actor_type?: AuditActorType;
}

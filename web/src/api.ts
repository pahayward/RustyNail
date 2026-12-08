// Typed client for the console API (same origin). Every changing request
// carries the session's CSRF token; the session itself is an HttpOnly cookie.

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
    public body: Record<string, unknown> = {},
  ) {
    super(message);
  }
}

let csrf = "";
export function setCsrf(token: string) {
  csrf = token;
}

/** Called when the session has ended (401), so the app can show sign-in. */
let onSignedOut: () => void = () => {};
export function onUnauthorized(f: () => void) {
  onSignedOut = f;
}

export async function api<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers["content-type"] = "application/json";
  if (method !== "GET") headers["x-csrf-token"] = csrf;
  const res = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "same-origin",
  });
  const text = await res.text();
  const data = text ? JSON.parse(text) : {};
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith("/api/auth/login") && !path.startsWith("/api/setup")) {
      onSignedOut();
    }
    throw new ApiError(res.status, (data && data.error) || res.statusText, data);
  }
  return data as T;
}

export const get = <T,>(path: string) => api<T>("GET", path);
export const post = <T,>(path: string, body: unknown = {}) => api<T>("POST", path, body);
export const put = <T,>(path: string, body: unknown) => api<T>("PUT", path, body);
export const patch = <T,>(path: string, body: unknown) => api<T>("PATCH", path, body);
export const del = <T,>(path: string) => api<T>("DELETE", path);

// ---------------------------------------------------------------- types

export interface User {
  id: number;
  username: string;
  role: "admin" | "readonly";
  totp_enabled: boolean;
}

export interface Me {
  user: User;
  csrf_token: string;
}

export interface UserRow extends User {
  disabled: boolean;
  locked_until: string | null;
  created_at: string;
}

export interface Iface {
  name: string;
  addrs: string[];
  zone: string;
}

export interface Node {
  id: string;
  name: string;
  hostname: string;
  group_id: number | null;
  group_name: string | null;
  agent_version: string;
  enrolled_at: string;
  last_seen: string | null;
  revoked: boolean;
  interfaces: Iface[];
  active_version_id: number | null;
  active_hash: string;
  desired_version_id: number | null;
  desired_hash: string | null;
  deploy_state: string;
  deploy_error: string;
  deploy_updated_at: string | null;
  deployment_id: number | null;
  flows_established: number;
  flows_half_open: number;
  capacity_established: number;
  capacity_half_open: number;
  cert_not_after: string | null;
  online: boolean;
  drift: boolean;
}

export interface Group {
  id: number;
  name: string;
  created_at: string;
  nodes: number;
}

export interface JoinToken {
  id: number;
  description: string;
  group_id: number | null;
  created_by: string | null;
  created_at: string;
  expires_at: string;
  used_at: string | null;
  node_id: string | null;
}

export interface PolicyRow {
  id: number;
  name: string;
  draft_updated_at: string;
  draft_updated_by: string | null;
  created_at: string;
  latest_version: number | null;
  latest_version_id: number | null;
}

export interface PolicyDetail {
  policy: PolicyRow;
  draft_toml: string;
  draft_hash: string;
  valid: boolean;
  errors: string[];
}

export interface VersionRow {
  id: number;
  policy_id: number;
  number: number;
  hash: string;
  comment: string;
  created_by: string | null;
  created_at: string;
  nodes_active: number;
}

export interface VersionDetail extends VersionRow {
  toml: string;
}

export interface Deployment {
  id: number;
  version_id: number;
  policy_id: number;
  policy_name: string;
  version_number: number;
  target_kind: string;
  target_id: string | null;
  confirm_timeout_secs: number;
  node_ids: string[];
  created_by: string | null;
  created_at: string;
}

export interface DeploymentNode {
  node_id: string;
  name: string;
  state: string;
  error: string;
  updated_at: string | null;
  online: boolean;
}

export interface Summary {
  range: string;
  counters: Record<string, number>;
  blocked_total: number;
  nodes: { total: number; revoked: number; online: number };
}

export interface Series {
  resolution: string;
  series: Record<string, [string, number][]>;
}

export interface RuleHit {
  rule_id: number;
  name: string | null;
  hits: number;
}

export interface TopBlocked {
  sources: { src: string; count: number }[];
  ports: { proto: string; dport: number; count: number }[];
}

export interface EventRow {
  id: number;
  ts: string;
  node_id: string;
  kind: string;
  reason: string;
  rule_id: number;
  ifname: string;
  proto: string;
  src: string;
  dst: string;
  sport: number;
  dport: number;
}

export interface Alert {
  node_id: string;
  node: string;
  kind: string;
  [k: string]: unknown;
}

export interface AuditRow {
  id: number;
  at: string;
  user_id: number | null;
  username: string | null;
  ip: string | null;
  action: string;
  target: string | null;
  success: boolean;
  detail: Record<string, unknown>;
}

export interface Settings {
  retention_metrics_1m_days: number;
  retention_metrics_1h_days: number;
  retention_events_days: number;
  default_confirm_timeout_secs: number;
  flow_alert_percent: number;
}

export interface SimResult {
  action: string;
  rule_id: number | null;
  rule_name: string | null;
  default: boolean;
}

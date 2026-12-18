// Typed client for the esqa REST API (backend/esqa/api/app.py).

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Category = "quality" | "security" | "architecture" | "memory" | "compliance" | string;
export type TriageState = "open" | "confirmed" | "false_positive" | "accepted_risk" | "wont_fix" | "fixed";

export interface Location {
  file: string | null;
  line: number | null;
  column: number | null;
  end_line?: number | null;
  end_column?: number | null;
  note?: string | null;
}

export interface Finding {
  id?: number;
  fingerprint: string;
  tool: string;
  rule_id: string;
  title: string;
  message: string;
  category: Category;
  kind: string;
  severity: Severity;
  confidence: "high" | "medium" | "low";
  location: Location;
  related: Location[];
  function: string | null;
  cwe: number[];
  standards: Record<string, string[]>;
  recommendation: string | null;
  snippet: string | null;
  third_party: boolean;
  suppressed: boolean;
  suppression_reason: string | null;
  triage: TriageState;
  triage_comment: string | null;
  baseline_state: "new" | "existing" | "fixed" | "uncompared" | null;
  also_reported_by: string[];
  extra: Record<string, unknown>;
}

/** Why a finding matters, how it was found and how to re-run the tool to see it (GET /api/findings/{id}/evidence). */
export interface Evidence {
  why: string;
  method: { title: string; text: string };
  confidence: { level: "high" | "medium" | "low" | null; reasons: string[] };
  reproduce: Array<{ tool: string; label: string; command: string; via: string | null; expect: string }>;
  raw: Array<{ tool: string | null; rule: string | null; message: string }>;
  fix: string;
}

export interface Summary {
  score: number;
  grade: string;
  findings_total: number;
  by_severity: Partial<Record<Severity, number>>;
  by_category: Record<string, number>;
  by_tool: Record<string, number>;
  security_vulnerabilities: number;
  critical_security: number;
  misra_violations: number;
  compiler_warnings: number;
  dead_code: number;
  /** Active dead-code findings per kind (runs before this field was added lack it). */
  dead_code_by_kind?: Record<string, number>;
  duplication_pct: number;
  avg_complexity: number;
  max_complexity: number;
  functions: number;
  files: number;
  loc: number;
  ram_used: number | null;
  ram_total: number | null;
  flash_used: number | null;
  flash_total: number | null;
  max_stack_bytes: number | null;
  compliance_pct: number;
  new_findings: number | null;
  fixed_findings: number | null;
  suppressed: number;
}

export interface GitInfo {
  is_repo: boolean;
  commit: string | null;
  short_commit: string | null;
  branch: string | null;
  author: string | null;
  date: string | null;
  message: string | null;
  dirty: boolean;
  remote: string | null;
}

export interface ToolRun {
  name: string;
  available: boolean;
  version: string | null;
  enabled: boolean;
  ran: boolean;
  duration_s: number;
  findings: number;
  error: string | null;
  notes: string[];
}

export interface GateCondition {
  name: string;
  passed: boolean;
  actual: unknown;
  limit: unknown;
  message: string;
}

export interface Gate {
  enabled: boolean;
  passed: boolean;
  mode: string;
  conditions: GateCondition[];
  blocking_findings: string[];
}

export interface ComplianceCheck {
  id: string;
  title: string;
  clause: string;
  type: "findings" | "metric" | "analyzer" | "manual" | string;
  status: "pass" | "fail" | "warning" | "manual" | "not_evaluated" | "not_applicable";
  evidence: string;
  violations: number;
  findings: string[];
  value?: unknown;
  target?: unknown;
  review?: Review | null;
}

export interface Standard {
  id: string;
  name: string;
  edition: string;
  domain: string;
  scope: string;
  applicability: string;
  automation: string;
  automation_note: string;
  status: string;
  score_pct: number | null;
  counts: Record<string, number>;
  checks: ComplianceCheck[];
}

export interface MisraRule {
  rule: string;
  category: string;
  summary: string;
  status: "compliant" | "violated" | "deviated" | "disapplied" | "manual" | "not_evaluated";
  original_category?: string;
  violations: number;
  deviations: number;
  automated: boolean;
  checked_by: string | null;
  /** project decision for the guideline (esqa.yml -> misra.notes) */
  note?: { note: string; approved_by: string | null; date: string | null } | null;
}

/** One MISRA C:2012 guideline with esqa's Turkish explanation (GET /api/misra/rules). */
export interface MisraReference {
  rule: string;
  directive: boolean;
  category: "Mandatory" | "Required" | "Advisory";
  summary: string;
  checked_by: string | null;
  ozet: string | null;
  neden: string | null;
  kotu: string | null;
  iyi: string | null;
  ipucu: string | null;
}

/** One rule / weakness / requirement of a standard (GET /api/rules). */
export interface RuleItem {
  id: string;
  grup?: string;
  tur?: string | null;
  kategori?: string | null;
  baslik?: string | null;
  resmi_ad?: string | null;
  ozet?: string | null;
  neden?: string | null;
  kanit?: string | null;
  kotu?: string | null;
  iyi?: string | null;
  ipucu?: string | null;
  denetleyen?: string | null;
  top25?: boolean;
  madde?: string | null;
  otomatik?: "tam" | "kismi" | "yok" | null;
  esqa?: string[];
  esqa_not?: string | null;
  dogrula?: boolean;
}

export interface RuleStandard {
  id: string;
  name: string;
  kind: "misra" | "cert" | "cwe" | "process";
  edition: string | null;
  domain: string | null;
  scope: string;
  tanim: string | null;
  groups: Array<{ id: string; baslik: string }>;
  items: RuleItem[];
}

export interface Compliance {
  standards: Standard[];
  misra: {
    rules: MisraRule[];
    counts: Record<string, number>;
    by_category: Record<string, Record<string, number>>;
    automated_rules: number;
    total_rules: number;
    compliance_pct: number;
    mandatory_violations: number;
    required_violations: number;
    advisory_violations: number;
    recategorization?: { rule: string; from: string; to: string }[];
  };
  overall_pct: number;
  manual_pending: number;
  failed_checks: number;
  passed_checks: number;
  disclaimer: string;
}

export interface Score {
  overall: number;
  grade: string;
  quality: number;
  security: number;
  architecture: number;
  memory: number;
  /** null: no standard check could be decided; its weight is spread over the other parts */
  compliance: number | null;
  explanation: string[];
  /** Structured calculation (runs stored before esqa added it have only `explanation`). */
  detail?: ScoreDetail | null;
}

export interface ScorePart {
  key: "security" | "quality" | "memory" | "architecture" | "compliance";
  penalty: number | null;
  density: number | null;
  scale: number | null;
  findings: Record<string, number>;
  factors: string[];
  score: number | null;
  /** normalised weight 0–1; null when the part is left out */
  weight: number | null;
  contribution: number | null;
}

export interface ScoreDetail {
  kloc: number;
  loc: number | null;
  parts: ScorePart[];
  weighted: number;
  cap: number | null;
  critical_security: number;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Metrics = Record<string, any>;

export interface RunResult {
  schema_version: string;
  run_id: string;
  project_id: string;
  project_name: string;
  project_root: string;
  started_at: string;
  finished_at: string | null;
  duration_s: number;
  status: string;
  error: string | null;
  git: GitInfo;
  baseline_run_id: string | null;
  tools: ToolRun[];
  findings?: Finding[];
  metrics: Metrics;
  compliance: Compliance;
  score: Score;
  summary: Summary;
  config_snapshot: Record<string, unknown>;
  log: string[];
  engine_version: string;
  findings_count: number;
  fixed_count: number;
  gate: Gate;
}

export interface RunRow {
  id: string;
  project_id: string;
  status: "queued" | "running" | "completed" | "failed" | "cancelled" | string;
  trigger: string;
  started_at: string | null;
  finished_at: string | null;
  duration_s: number | null;
  git_commit: string | null;
  git_branch: string | null;
  git_message: string | null;
  git_author: string | null;
  baseline_run_id: string | null;
  score: number | null;
  grade: string | null;
  summary: Partial<Summary> | null;
  gate: Gate | null;
  error: string | null;
  progress: number | null;
  stage: string | null;
  engine_version: string | null;
}

export interface Project {
  id: string;
  name: string;
  root_path: string;
  description: string | null;
  repo_url: string | null;
  default_branch: string | null;
  created_at: string;
  updated_at: string;
  webhook_path: string;
  last_run: RunRow | null;
  current_run: RunRow | null;
  run_count: number;
}

export interface TrendPoint extends Partial<Summary> {
  run_id: string;
  started_at: string | null;
  score: number;
  grade: string;
  commit: string | null;
  branch: string | null;
}

export interface FindingPage {
  total: number;
  items: Finding[];
  facets?: Record<string, Record<string, number>>;
}

export interface Review {
  standard_id: string;
  check_id: string;
  status: "pass" | "fail" | "not_applicable";
  reviewer: string;
  comment: string | null;
  evidence: string | null;
  date: string;
}

export interface ToolInfo {
  name: string;
  title: string;
  description: string;
  category: string;
  executable: string | null;
  available: boolean;
  version: string | null;
  error: string | null;
}

export interface SourceFile {
  path: string;
  content: string;
  findings: Finding[];
  stale: boolean;
}

export interface FileEntry {
  file: string;
  findings: Partial<Record<Severity, number>>;
  code: number | null;
  module: string | null;
}

export interface CompareResult {
  base: { id: string; git: GitInfo; started_at: string };
  head: { id: string; git: GitInfo; started_at: string };
  delta: Record<string, { base: number | null; head: number | null; delta: number | null }>;
  by_severity: Record<Severity, { base: number; head: number }>;
  new: Finding[];
  fixed: Finding[];
  new_count: number;
  fixed_count: number;
}

export interface JobStep {
  name: string;
  title: string;
  state: "pending" | "running" | "done" | "failed" | "unavailable" | "skipped" | string;
  findings?: number;
  duration_s?: number;
  error?: string;
  reason?: string;
}

export interface JobMessage {
  t: number;
  stage: string;
  message: string;
}

export interface JobEvent {
  type: "progress" | "log" | "stage" | "done" | "error" | string;
  run_id: string;
  progress?: number;
  stage?: string;
  message?: string;
  status?: string;
  elapsed_s?: number;
  steps?: JobStep[];
  recent?: JobMessage[];
  [k: string]: unknown;
}

// ------------------------------------------------------------------ transport
const TOKEN_KEY = "esqa.token";

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(token: string | null): void {
  if (token) localStorage.setItem(TOKEN_KEY, token);
  else localStorage.removeItem(TOKEN_KEY);
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  if (!res.ok) {
    let msg = res.statusText;
    try {
      const data = await res.json();
      msg = typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail ?? data);
    } catch {
      /* not JSON */
    }
    throw new ApiError(res.status, msg);
  }
  if (res.status === 204) return undefined as T;
  const ct = res.headers.get("content-type") ?? "";
  return (ct.includes("json") ? res.json() : res.text()) as Promise<T>;
}

function qs(params: Record<string, string | number | boolean | undefined | null>): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== "") p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : "";
}

/** URL for a downloadable artefact; carries the token as a query parameter because <a download> cannot set headers. */
export function withToken(url: string): string {
  const t = getToken();
  if (!t) return url;
  return url + (url.includes("?") ? "&" : "?") + "token=" + encodeURIComponent(t);
}

export interface AiStatus { enabled: boolean; available: boolean; model: string; url: string; reason: string | null }
export interface AiProposal {
  file: string; start: number; end: number; original: string; proposed: string; explanation: string; diff: string;
  file_sha: string; model: string; seconds: number;
}
export interface AiVerification {
  ok: boolean; compiled: boolean; compile_errors: number; finding_fixed: boolean;
  new_findings: Array<{ rule_id: string; line: number; title: string; severity: Severity }>;
  problems: string[]; score_after: number | null; active_after: number;
}
type AiFixBody = Pick<AiProposal, "file" | "start" | "end" | "file_sha" | "proposed">;

export const api = {
  aiStatus: () => request<AiStatus>("GET", "/api/ai/status"),
  aiPropose: (fid: number, feedback?: { proposed: string; problems: string[] }) =>
    request<AiProposal>("POST", `/api/findings/${fid}/ai-fix`, feedback),
  aiVerify: (fid: number, body: AiFixBody) => request<AiVerification>("POST", `/api/findings/${fid}/ai-fix/verify`, body),
  aiApply: (fid: number, body: AiFixBody) =>
    request<{ written: string; lines: [number, number]; file_sha: string }>("POST", `/api/findings/${fid}/ai-fix/apply`, body),
  health: () => request<{ status: string; version: string; auth: boolean; active_jobs: unknown[] }>("GET", "/api/health"),
  tools: () => request<ToolInfo[]>("GET", "/api/tools"),
  standards: () => request<Record<string, unknown>>("GET", "/api/standards"),
  misraRules: () => request<MisraReference[]>("GET", "/api/misra/rules"),
  rules: () => request<{ standards: RuleStandard[]; disclaimer: string | null }>("GET", "/api/rules"),

  projects: () => request<Project[]>("GET", "/api/projects"),
  project: (pid: string) => request<Project>("GET", `/api/projects/${pid}`),
  createProject: (body: { id?: string; name?: string; path?: string; repo_url?: string; default_branch?: string; description?: string; defer_clone?: boolean }) =>
    request<Project>("POST", "/api/projects", body),
  updateProject: (pid: string, body: { name?: string; description?: string | null; repo_url?: string | null; default_branch?: string | null }) =>
    request<Project>("PATCH", `/api/projects/${pid}`, body),
  deleteProject: (pid: string) => request<void>("DELETE", `/api/projects/${pid}`),
  config: (pid: string) => request<{ path: string | null; content: string; effective: Record<string, unknown>; pending_clone?: boolean }>("GET", `/api/projects/${pid}/config`),
  saveConfig: (pid: string, content: string) => request<{ path: string; saved: boolean }>("PUT", `/api/projects/${pid}/config`, { content }),
  trend: (pid: string, limit = 30, branch?: string) => request<TrendPoint[]>("GET", `/api/projects/${pid}/trend${qs({ limit, branch })}`),

  runs: (pid: string, limit = 50, offset = 0, branch?: string) =>
    request<{ total: number; items: RunRow[] }>("GET", `/api/projects/${pid}/runs${qs({ limit, offset, branch })}`),
  startRun: (pid: string, body: { baseline?: string; only?: string[]; skip?: string[]; build?: boolean; ref?: string }) =>
    request<{ run_id: string; status: string }>("POST", `/api/projects/${pid}/runs`, body),
  activeRuns: () => request<Array<{ run_id: string; project_id: string; status: string; progress: number; stage: string }>>("GET", "/api/runs/active"),
  run: (rid: string) => request<{ row: RunRow; result: RunResult | null }>("GET", `/api/runs/${rid}`),
  deleteRun: (rid: string) => request<void>("DELETE", `/api/runs/${rid}`),
  cancelRun: (rid: string) => request<{ cancelled: boolean }>("POST", `/api/runs/${rid}/cancel`),

  findings: (rid: string, params: Record<string, string | number | boolean | undefined>) =>
    request<FindingPage>("GET", `/api/runs/${rid}/findings${qs(params)}`),
  fixed: (rid: string) => request<Finding[]>("GET", `/api/runs/${rid}/fixed`),
  finding: (fid: number) => request<Finding>("GET", `/api/findings/${fid}`),
  evidence: (fid: number) => request<Evidence>("GET", `/api/findings/${fid}/evidence`),
  setTriage: (pid: string, body: { fingerprint: string; state: TriageState; comment?: string; author?: string }) =>
    request<unknown>("POST", `/api/projects/${pid}/triage`, body),
  triageHistory: (pid: string, fingerprint?: string) =>
    request<{ current: Record<string, unknown>; history: Array<{ fingerprint: string; old: string | null; new: string; comment: string | null; author: string | null; at: string }> }>(
      "GET", `/api/projects/${pid}/triage${qs({ fingerprint })}`),

  files: (rid: string) => request<FileEntry[]>("GET", `/api/runs/${rid}/files`),
  source: (rid: string, path: string) => request<SourceFile>("GET", `/api/runs/${rid}/source${qs({ path })}`),

  reviews: (pid: string) => request<Record<string, Review>>("GET", `/api/projects/${pid}/reviews`),
  setReview: (pid: string, body: { standard_id: string; check_id: string; status: string; reviewer: string; comment?: string; evidence?: string }) =>
    request<Review>("POST", `/api/projects/${pid}/reviews`, body),
  deleteReview: (pid: string, sid: string, cid: string) =>
    request<{ deleted: boolean }>("DELETE", `/api/projects/${pid}/reviews/${encodeURIComponent(sid)}/${encodeURIComponent(cid)}`),

  compare: (base: string, head: string) => request<CompareResult>("GET", `/api/compare${qs({ base, head })}`),
  reportUrl: (rid: string, fmt: string) => withToken(`/api/runs/${rid}/report.${fmt}`),
};

/** Subscribe to the server-sent progress stream of a run. Returns an unsubscribe function. */
export function subscribeRun(rid: string, onEvent: (ev: JobEvent) => void): () => void {
  const es = new EventSource(withToken(`/api/runs/${rid}/events`));
  es.onmessage = (m) => {
    try {
      const ev = JSON.parse(m.data) as JobEvent;
      onEvent(ev);
      if (ev.type === "done") es.close();
    } catch {
      /* ignore malformed frame */
    }
  };
  es.onerror = () => {
    // The browser reconnects automatically; if the run is already gone, stop.
    if (es.readyState === EventSource.CLOSED) onEvent({ type: "error", run_id: rid, message: "bağlantı kesildi" });
  };
  return () => es.close();
}

import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { Link, NavLink, Outlet, useLocation, useNavigate, useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  BookOpen,
  Activity, BarChart3, Boxes, ChevronDown, Cpu, Download, FileCode2, FileText, FolderGit2, GitBranch, GitCommit,
  History, LayoutDashboard, ListChecks, Loader2, Play, Settings, ShieldAlert, ShieldCheck, Square, X,
} from "lucide-react";
import { api, ApiError } from "../lib/api";
import { useLiveJob, useProject, useProjectId, useRun, useRunLink, type LiveJob } from "../lib/hooks";
import { AnalysisProgress } from "./AnalysisProgress";
import { RUN_STATUS_TR, gradeColor, relative, shortDate } from "../lib/format";

const NAV: Array<{ to: string; label: string; icon: ReactNode }> = [
  { to: "overview", label: "Genel Bakış", icon: <LayoutDashboard size={17} /> },
  { to: "quality", label: "Kod Kalitesi", icon: <BarChart3 size={17} /> },
  { to: "architecture", label: "Mimari", icon: <Boxes size={17} /> },
  { to: "memory", label: "Bellek Analizi", icon: <Cpu size={17} /> },
  { to: "security", label: "Güvenlik", icon: <ShieldAlert size={17} /> },
  { to: "standards", label: "Standartlar", icon: <ShieldCheck size={17} /> },
  { to: "rules", label: "Standart Kuralları", icon: <BookOpen size={17} /> },
  { to: "findings", label: "Bulgular", icon: <ListChecks size={17} /> },
  { to: "source", label: "Kaynak Kod", icon: <FileCode2 size={17} /> },
  { to: "history", label: "Geçmiş", icon: <History size={17} /> },
  { to: "reports", label: "Raporlar", icon: <FileText size={17} /> },
  { to: "settings", label: "Ayarlar", icon: <Settings size={17} /> },
];

export function Logo() {
  return (
    <div className="flex items-center gap-2.5">
      <div className="grid h-8 w-8 place-items-center rounded-lg bg-accent-strong">
        <Activity size={18} className="text-white" />
      </div>
      <div className="leading-tight">
        <div className="text-[14px] font-semibold text-ink">Embedded Code</div>
        <div className="text-[12px] text-muted">Analyzer · ESQA</div>
      </div>
    </div>
  );
}

function Sidebar() {
  const pid = useProjectId();
  const link = useRunLink();
  return (
    <aside className="sticky top-0 flex h-screen w-[230px] shrink-0 flex-col border-r border-line bg-surface">
      <div className="px-4 py-4">
        <Link to="/projects"><Logo /></Link>
      </div>
      <nav className="flex-1 space-y-0.5 overflow-y-auto px-2 py-2">
        {NAV.map((n) => (
          <NavLink key={n.to} to={link(`/p/${pid}/${n.to}`)}
            className={({ isActive }) =>
              `flex items-center gap-3 rounded-lg px-3 py-2 text-[13.5px] font-medium transition-colors ${
                isActive ? "bg-accent-strong/20 text-ink shadow-[inset_2px_0_0_#338ced]" : "text-ink-2 hover:bg-surface-2 hover:text-ink"}`}>
            {n.icon}{n.label}
          </NavLink>
        ))}
      </nav>
      <div className="border-t border-line px-3 py-3">
        <Link to="/projects" className="btn-ghost w-full"><FolderGit2 size={15} /> Tüm projeler</Link>
      </div>
    </aside>
  );
}

function RunSelector() {
  const pid = useProjectId();
  const [sp, setSp] = useSearchParams();
  const { rid } = useRun();
  const runs = useQuery({ queryKey: ["runs", pid, 100], queryFn: () => api.runs(pid, 100), enabled: !!pid, refetchInterval: 20000 });
  const items = runs.data?.items ?? [];
  return (
    <label className="flex items-center gap-2 text-[12px] text-muted">
      <span className="hidden xl:inline">Analiz</span>
      <select className="input max-w-[300px] py-1" value={rid ?? ""} onChange={(e) => {
        const next = new URLSearchParams(sp);
        if (e.target.value && e.target.value !== items.find((r) => r.status === "completed")?.id) next.set("run", e.target.value);
        else next.delete("run");
        setSp(next);
      }}>
        {!rid && <option value="">Henüz analiz yok</option>}
        {items.map((r) => (
          <option key={r.id} value={r.id} disabled={r.status !== "completed"}>
            {shortDate(r.started_at)} · {r.git_commit ? r.git_commit.slice(0, 8) : "commit yok"} · {r.status === "completed" ? `${r.score?.toFixed(1)} (${r.grade})` : RUN_STATUS_TR[r.status] ?? r.status}
          </option>
        ))}
      </select>
    </label>
  );
}

function ReportMenu() {
  const { rid } = useRun();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const h = (e: MouseEvent) => { if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false); };
    document.addEventListener("mousedown", h);
    return () => document.removeEventListener("mousedown", h);
  }, []);
  const fmts = [
    ["pdf", "PDF raporu"], ["html", "HTML raporu"], ["json", "JSON (tam sonuç)"], ["sarif", "SARIF 2.1.0"],
    ["gitlab", "GitLab Code Quality"], ["junit", "JUnit XML"], ["cyclonedx", "CycloneDX SBOM"], ["csv", "CSV (bulgular)"], ["md", "Markdown özet"],
  ];
  return (
    <div className="relative" ref={ref}>
      <button className="btn" disabled={!rid} onClick={() => setOpen(!open)}>
        <Download size={15} /> Rapor Al <ChevronDown size={14} />
      </button>
      {open && rid && (
        <div className="absolute right-0 z-30 mt-1.5 w-56 overflow-hidden rounded-lg border border-line-strong bg-surface-2 py-1 shadow-xl">
          {fmts.map(([f, l]) => (
            <a key={f} href={api.reportUrl(rid, f)} target={f === "html" || f === "md" ? "_blank" : undefined} rel="noreferrer"
              onClick={() => setOpen(false)}
              className="flex items-center justify-between px-3 py-2 text-[13px] text-ink-2 hover:bg-raised hover:text-ink">
              {l}<span className="mono text-[11px] text-muted">.{f === "cyclonedx" ? "cdx.json" : f === "gitlab" ? "json" : f === "junit" ? "xml" : f}</span>
            </a>
          ))}
        </div>
      )}
    </div>
  );
}

/** The analysis followed on this project's pages: started here or already running on the server. */
interface RunJobState {
  job: LiveJob | null;
  startedId: string | null;
  setStartedId: (id: string | null) => void;
  hidden: boolean;
  setHidden: (v: boolean) => void;
}

const RunJobContext = createContext<RunJobState | null>(null);

export function useRunJob(): RunJobState {
  const v = useContext(RunJobContext);
  if (!v) throw new Error("RunJobContext missing");
  return v;
}

function RunJobProvider({ children }: { children: ReactNode }) {
  const pid = useProjectId();
  const project = useProject();
  const activeId = project.data?.current_run?.id ?? null;
  const [startedId, setStarted] = useState<string | null>(null);
  // a run found running on the server (started elsewhere, or before a reload) stays followed after it
  // finishes, so its result is shown until the user closes the panel
  const [followId, setFollowId] = useState<string | null>(null);
  const [hidden, setHidden] = useState(false);
  useEffect(() => { if (activeId) setFollowId(activeId); }, [activeId]);
  useEffect(() => { setStarted(null); setFollowId(null); }, [pid]);
  useEffect(() => { setHidden(false); }, [startedId, followId]);
  const job = useLiveJob(pid, startedId ?? followId);
  const setStartedId = (id: string | null) => {
    setStarted(id);
    if (id === null) setFollowId(null);
  };
  return <RunJobContext.Provider value={{ job, startedId, setStartedId, hidden, setHidden }}>{children}</RunJobContext.Provider>;
}

function RunPanel() {
  const { job, setStartedId, hidden, setHidden } = useRunJob();
  const cancel = useMutation({ mutationFn: (id: string) => api.cancelRun(id) });
  if (!job || hidden) return null;
  return (
    <AnalysisProgress job={job} cancelling={cancel.isPending} onCancel={() => cancel.mutate(job.runId)}
      onClose={() => { setStartedId(null); setHidden(true); }} />
  );
}

function RunButton() {
  const pid = useProjectId();
  const project = useProject();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const location = useLocation();
  const [open, setOpen] = useState(false);
  const [baseline, setBaseline] = useState("auto");
  const [build, setBuild] = useState<boolean | null>(null);
  const [ref, setRef] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const { job, startedId, setStartedId, setHidden } = useRunJob();
  const running = !!job && !job.done;
  // a cloned repository is downloaded code: its build command runs only when asked for (docs/03 §5)
  const buildOn = build ?? !project.data?.repo_url;

  const start = useMutation({
    mutationFn: () => api.startRun(pid, { baseline, build: buildOn, ref: ref || undefined }),
    onSuccess: (j) => {
      setStartedId(j.run_id);
      setOpen(false);
      setErr(null);
      qc.invalidateQueries({ queryKey: ["project", pid] });
    },
    onError: (e) => setErr(e instanceof ApiError ? e.message : String(e)),
  });
  const cancel = useMutation({ mutationFn: (id: string) => api.cancelRun(id) });

  // When the run finishes, jump to it.
  useEffect(() => {
    if (job?.done && job.status === "completed" && startedId === job.runId) {
      const p = new URLSearchParams(location.search);
      p.delete("run");
      navigate({ pathname: location.pathname, search: p.toString() }, { replace: true });
      qc.invalidateQueries();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [job?.done]);

  return (
    <div className="relative flex items-center gap-2">
      {job && (
        <button type="button" className="flex min-w-[220px] max-w-[340px] flex-col gap-1 text-left" title="Ayrıntılı ilerlemeyi göster"
          onClick={() => setHidden(false)}>
          <div className="flex items-center justify-between gap-2 text-[11.5px]">
            <span className="truncate text-ink-2" title={job.message}>
              {job.done ? (job.status === "completed" ? `Tamamlandı · ${job.score?.toFixed(1) ?? ""} ${job.grade ?? ""}` : RUN_STATUS_TR[job.status] ?? job.status) : job.message || job.stage}
            </span>
            <span className="shrink-0 font-semibold text-ink">%{Math.round(job.progress * 100)}</span>
          </div>
          <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#262c38]">
            <div className="h-full rounded-full bg-accent transition-[width] duration-300"
              style={{ width: `${Math.max(2, job.progress * 100)}%`, background: job.done ? (job.status === "completed" ? "#3fb950" : "#dc3c3d") : undefined }} />
          </div>
        </button>
      )}
      {job?.done && <button className="btn-ghost" title="Kapat" onClick={() => { setStartedId(null); setHidden(true); }}><X size={14} /></button>}
      {running ? (
        <button className="btn" onClick={() => cancel.mutate(job!.runId)} disabled={cancel.isPending}>
          <Square size={14} /> Durdur
        </button>
      ) : (
        <div className="flex">
          <button className="btn-primary rounded-r-none" onClick={() => start.mutate()} disabled={start.isPending || !pid}>
            {start.isPending ? <Loader2 size={15} className="animate-spin" /> : <Play size={15} />} Analizi Çalıştır
          </button>
          <button className="btn-primary rounded-l-none border-l border-white/20 px-2" onClick={() => setOpen(!open)} title="Seçenekler">
            <ChevronDown size={15} />
          </button>
        </div>
      )}
      {open && (
        <div className="absolute right-0 top-full z-30 mt-1.5 w-80 space-y-3 rounded-lg border border-line-strong bg-surface-2 p-4 shadow-xl">
          <div>
            <label className="label">Karşılaştırma tabanı (baseline)</label>
            <select className="input" value={baseline} onChange={(e) => setBaseline(e.target.value)}>
              <option value="auto">Otomatik (aynı daldaki önceki analiz)</option>
              <option value="none">Yok (tüm bulgular yeni sayılmaz)</option>
              {project.data?.default_branch && <option value={`branch:${project.data.default_branch}`}>Son "{project.data.default_branch}" analizi (kayıtlı)</option>}
              <option value={`git:origin/${project.data?.default_branch ?? "main"}`}>Git: "{project.data?.default_branch ?? "main"}" ile merge-base (yeniden analiz)</option>
              <option value="git:HEAD~1">Git: bir önceki commit</option>
            </select>
          </div>
          {project.data?.repo_url && (
            <div>
              <label className="label">Dal / commit (boş: varsayılan dal)</label>
              <input className="input mono" value={ref} onChange={(e) => setRef(e.target.value)} placeholder={project.data.default_branch ?? "main"} />
            </div>
          )}
          <label className="flex items-center gap-2 text-[13px] text-ink-2">
            <input type="checkbox" checked={buildOn} onChange={(e) => setBuild(e.target.checked)} />
            Projeyi derle (bellek/yığın analizi için ELF gerekir)
          </label>
          {project.data?.repo_url && (
            <p className="text-[11.5px] text-muted">
              Klonlanan depoda derleme kapalı başlar: derleme komutu depodaki <span className="mono">esqa.yml</span>'den gelir ve sunucuda
              kod çalıştırır. Depoya güveniyorsanız açın.
            </p>
          )}
          {err && <div className="text-[12px] text-bad">{err}</div>}
          <button className="btn-primary w-full justify-center" onClick={() => start.mutate()} disabled={start.isPending}>
            <Play size={15} /> Başlat
          </button>
        </div>
      )}
      {err && !open && <span className="max-w-[240px] truncate text-[12px] text-bad" title={err}>{err}</span>}
    </div>
  );
}

function Topbar() {
  const project = useProject();
  const { result, row } = useRun();
  const git = result?.git;
  return (
    <header className="sticky top-0 z-20 flex flex-wrap items-center justify-between gap-3 border-b border-line bg-page/90 px-6 py-3 backdrop-blur">
      <div className="flex min-w-0 items-center gap-4">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <h1 className="truncate text-[16px] font-semibold text-ink">{project.data?.name ?? "…"}</h1>
            {result && (
              <span className="rounded-md px-1.5 py-0.5 text-[11px] font-bold" style={{ color: gradeColor(result.score.grade), border: `1px solid ${gradeColor(result.score.grade)}66` }}>
                {result.score.grade}
              </span>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[12px] text-muted">
            {(result?.config_snapshot as { target?: { mcu?: string } } | undefined)?.target?.mcu && (
              <span className="flex items-center gap-1"><Cpu size={12} />{(result!.config_snapshot as { target: { mcu: string } }).target.mcu}</span>
            )}
            {git?.branch && <span className="flex items-center gap-1"><GitBranch size={12} />{git.branch}</span>}
            {git?.short_commit && <span className="mono flex items-center gap-1" title={git.message ?? ""}><GitCommit size={12} />{git.short_commit}{git.dirty ? "*" : ""}</span>}
            {row?.started_at && <span title={row.started_at}>Son analiz: {relative(row.started_at)}</span>}
          </div>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <RunSelector />
        <ReportMenu />
        <RunButton />
      </div>
    </header>
  );
}

export function ProjectLayout() {
  return (
    <RunJobProvider>
      <div className="flex min-h-screen">
        <Sidebar />
        <div className="flex min-w-0 flex-1 flex-col">
          <Topbar />
          <main className="mx-auto w-full max-w-[1600px] flex-1 px-6 py-5">
            <RunPanel />
            <Outlet />
          </main>
        </div>
      </div>
    </RunJobProvider>
  );
}

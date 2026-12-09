import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FolderGit2, GitBranch, Loader2, Plus } from "lucide-react";
import { api, ApiError } from "../lib/api";
import { Logo } from "../components/Layout";
import { Card, Empty, ErrorBox, Loading, SeverityBar } from "../components/ui";
import { RUN_STATUS_TR, gradeColor, num, num1, relative, scoreColor } from "../lib/format";

function AddProject({ onDone }: { onDone: () => void }) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [mode, setMode] = useState<"path" | "repo">("path");
  const [path, setPath] = useState("");
  const [repo, setRepo] = useState("");
  const [branch, setBranch] = useState("main");
  const [name, setName] = useState("");
  const m = useMutation({
    mutationFn: () => api.createProject(mode === "path"
      ? { path, name: name || undefined }
      : { repo_url: repo, default_branch: branch || undefined, name: name || undefined }),
    onSuccess: (p) => {
      qc.invalidateQueries({ queryKey: ["projects"] });
      onDone();
      navigate(`/p/${p.id}/overview`);
    },
  });
  return (
    <Card title="Yeni proje">
      <div className="mb-3 flex gap-2">
        <button className={mode === "path" ? "btn-primary" : "btn"} onClick={() => setMode("path")}>Sunucudaki dizin</button>
        <button className={mode === "repo" ? "btn-primary" : "btn"} onClick={() => setMode("repo")}>Git deposu (klonla)</button>
      </div>
      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        {mode === "path" ? (
          <div className="md:col-span-2">
            <label className="label">Proje kök dizini (sunucu üzerinde)</label>
            <input className="input mono" value={path} onChange={(e) => setPath(e.target.value)} placeholder="/home/ci/awdtms-firmware" />
          </div>
        ) : (
          <>
            <div>
              <label className="label">Depo URL'si</label>
              <input className="input mono" value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="https://gitlab.example.com/fw/awdtms.git" />
            </div>
            <div>
              <label className="label">Varsayılan dal</label>
              <input className="input mono" value={branch} onChange={(e) => setBranch(e.target.value)} />
            </div>
          </>
        )}
        <div>
          <label className="label">Görünen ad (isteğe bağlı)</label>
          <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="AWDTMS" />
        </div>
      </div>
      <p className="mt-3 text-[12px] text-muted">
        Dizinde <span className="mono">esqa.yml</span> yoksa varsayılan yapılandırma kullanılır; Ayarlar sayfasından ya da
        <span className="mono"> esqa init</span> komutuyla oluşturabilirsiniz.
      </p>
      {m.isError && <div className="mt-2 text-[12.5px] text-bad">{m.error instanceof ApiError ? m.error.message : String(m.error)}</div>}
      <div className="mt-3 flex gap-2">
        <button className="btn-primary" disabled={m.isPending || (mode === "path" ? !path : !repo)} onClick={() => m.mutate()}>
          {m.isPending ? <Loader2 size={14} className="animate-spin" /> : <Plus size={14} />} Ekle
        </button>
        <button className="btn" onClick={onDone}>Vazgeç</button>
      </div>
    </Card>
  );
}

export default function Projects() {
  const q = useQuery({ queryKey: ["projects"], queryFn: api.projects, refetchInterval: 15000 });
  const [adding, setAdding] = useState(false);
  return (
    <div className="min-h-screen">
      <header className="border-b border-line bg-surface px-6 py-3"><Logo /></header>
      <main className="mx-auto max-w-[1200px] space-y-4 px-6 py-6">
        <div className="flex items-end justify-between">
          <div>
            <h1 className="text-[20px] font-semibold">Projeler</h1>
            <p className="text-[13px] text-muted">Analiz edilen gömülü yazılım projeleri</p>
          </div>
          {!adding && <button className="btn-primary" onClick={() => setAdding(true)}><Plus size={15} />Proje ekle</button>}
        </div>
        {adding && <AddProject onDone={() => setAdding(false)} />}
        {q.isLoading ? <Loading /> : q.error ? <ErrorBox error={q.error} /> : !q.data?.length ? (
          <Empty text="Henüz proje yok." icon={<FolderGit2 size={28} />}>
            <p className="text-[12.5px]">CLI ile: <span className="mono">esqa projects add /yol/proje</span> veya <span className="mono">esqa analyze /yol/proje</span></p>
          </Empty>
        ) : (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
            {q.data.map((p) => {
              const r = p.last_run;
              return (
                <Link key={p.id} to={`/p/${p.id}/overview`} className="card block p-4 transition-colors hover:border-line-strong">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="truncate text-[15px] font-semibold text-ink">{p.name}</div>
                      <div className="mono truncate text-[11.5px] text-muted" title={p.repo_url ?? p.root_path}>{p.repo_url ?? p.root_path}</div>
                    </div>
                    {r && (
                      <div className="text-right">
                        <div className="text-[22px] font-semibold leading-none" style={{ color: scoreColor(r.score) }}>{num1(r.score)}</div>
                        <div className="mt-1 text-[11px] font-bold" style={{ color: gradeColor(r.grade) }}>Not {r.grade}</div>
                      </div>
                    )}
                  </div>
                  {r ? (
                    <div className="mt-3 space-y-2.5">
                      {r.summary?.by_severity && <SeverityBar counts={r.summary.by_severity} legend={false} height={6} />}
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] text-muted">
                        <span>{num(r.summary?.findings_total)} bulgu</span>
                        {r.git_branch && <span className="flex items-center gap-1"><GitBranch size={12} />{r.git_branch}</span>}
                        <span>{relative(r.started_at)}</span>
                        <span>{num(p.run_count)} analiz</span>
                        {r.gate && <span className={r.gate.passed ? "text-ok" : "text-bad"}>{r.gate.passed ? "kapı geçti" : "kapı başarısız"}</span>}
                      </div>
                    </div>
                  ) : (
                    <div className="mt-3 text-[12.5px] text-muted">{p.current_run ? RUN_STATUS_TR[p.current_run.status] : "Henüz analiz yok"}</div>
                  )}
                </Link>
              );
            })}
          </div>
        )}
      </main>
    </div>
  );
}

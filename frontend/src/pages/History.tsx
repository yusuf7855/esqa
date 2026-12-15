import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, GitCompare, Trash2, XCircle } from "lucide-react";
import { api, type Finding } from "../lib/api";
import { useProjectId } from "../lib/hooks";
import { RUN_STATUS_TR, SEVERITIES, SEV_TR, TRIGGER_TR, bytes, date, duration, gradeColor, num, num1, pct } from "../lib/format";
import { Card, Delta, Empty, ErrorBox, Loading, PageHeader, Pager, SeverityBadge } from "../components/ui";
import { FindingDrawer, FindingTable } from "../components/Findings";
import { FindingsTrend, ScoreTrend } from "../components/charts";

const DELTA_ROWS: Array<[string, string, (v: number | null) => string, boolean]> = [
  ["score", "Kalite skoru", num1, false],
  ["findings_total", "Aktif bulgu", num, true],
  ["critical_security", "Kritik güvenlik", num, true],
  ["security_vulnerabilities", "Güvenlik bulgusu", num, true],
  ["misra_violations", "MISRA ihlali", num, true],
  ["compiler_warnings", "Derleyici uyarısı", num, true],
  ["dead_code", "Ölü kod", num, true],
  ["duplication_pct", "Kod tekrarı", (v) => pct(v), true],
  ["avg_complexity", "Ort. karmaşıklık", num1, true],
  ["max_complexity", "Maks. karmaşıklık", num, true],
  ["ram_used", "RAM", bytes, true],
  ["flash_used", "Flash", bytes, true],
  ["max_stack_bytes", "Maks. yığın", bytes, true],
  ["compliance_pct", "Standart uyumu", (v) => pct(v), false],
  ["loc", "Kod satırı", num, true],
];

function Compare({ base, head }: { base: string; head: string }) {
  const [open, setOpen] = useState<Finding | null>(null);
  const [tab, setTab] = useState<"new" | "fixed">("new");
  const q = useQuery({ queryKey: ["compare", base, head], queryFn: () => api.compare(base, head) });
  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorBox error={q.error} />;
  const c = q.data!;
  return (
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-[420px_1fr]">
      <Card title="Metrik farkları" subtitle={`${c.base.git.short_commit ?? c.base.id.slice(-6)} → ${c.head.git.short_commit ?? c.head.id.slice(-6)}`} bodyClass="p-0">
        <table className="tbl">
          <thead><tr><th>Metrik</th><th className="text-right">Önce</th><th className="text-right">Sonra</th><th className="text-right">Fark</th></tr></thead>
          <tbody>
            {DELTA_ROWS.map(([k, label, fmt, goodDown]) => {
              const d = c.delta[k];
              if (!d) return null;
              return (
                <tr key={k}>
                  <td className="text-ink-2">{label}</td>
                  <td className="text-right">{fmt(d.base)}</td>
                  <td className="text-right font-semibold">{fmt(d.head)}</td>
                  <td className="text-right">{d.delta !== null ? <Delta value={d.delta} goodWhenDown={goodDown} format={k === "ram_used" || k === "flash_used" || k === "max_stack_bytes" ? bytes : undefined} /> : "–"}</td>
                </tr>
              );
            })}
            {SEVERITIES.map((s) => (
              <tr key={s}>
                <td className="text-ink-2">{SEV_TR[s]} bulgular</td>
                <td className="text-right">{num(c.by_severity[s].base)}</td>
                <td className="text-right font-semibold">{num(c.by_severity[s].head)}</td>
                <td className="text-right"><Delta value={c.by_severity[s].head - c.by_severity[s].base} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
      <Card bodyClass="p-0" title={
        <div className="flex gap-2">
          <button className={tab === "new" ? "btn-primary" : "btn"} onClick={() => setTab("new")}>Yeni bulgular ({num(c.new_count)})</button>
          <button className={tab === "fixed" ? "btn-primary" : "btn"} onClick={() => setTab("fixed")}>Düzeltilen ({num(c.fixed_count)})</button>
        </div>
      }>
        <FindingTable items={tab === "new" ? c.new : c.fixed} onOpen={setOpen} emptyText={tab === "new" ? "Yeni bulgu yok" : "Düzeltilen bulgu yok"} />
      </Card>
      <FindingDrawer finding={open} onClose={() => setOpen(null)} />
    </div>
  );
}

export default function History() {
  const pid = useProjectId();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [offset, setOffset] = useState(0);
  const [branch, setBranch] = useState("");
  const [sel, setSel] = useState<string[]>([]);
  const [cmp, setCmp] = useState<[string, string] | null>(null);
  const limit = 25;
  const runs = useQuery({ queryKey: ["runs", pid, "page", offset, branch], queryFn: () => api.runs(pid, limit, offset, branch || undefined) });
  const trend = useQuery({ queryKey: ["trend", pid, 60, branch], queryFn: () => api.trend(pid, 60, branch || undefined) });
  const all = useQuery({ queryKey: ["runs", pid, 100], queryFn: () => api.runs(pid, 100) });
  const branches = [...new Set((all.data?.items ?? []).map((r) => r.git_branch).filter(Boolean))] as string[];
  const del = useMutation({ mutationFn: (id: string) => api.deleteRun(id), onSuccess: () => { qc.invalidateQueries({ queryKey: ["runs", pid] }); qc.invalidateQueries({ queryKey: ["trend", pid] }); qc.invalidateQueries({ queryKey: ["project", pid] }); } });
  const toggle = (id: string) => setSel((s) => (s.includes(id) ? s.filter((x) => x !== id) : [...s.slice(-1), id]));
  const startCompare = () => {
    const items = runs.data?.items ?? [];
    const ordered = [...sel].sort((a, b) => (items.find((r) => r.id === a)?.started_at ?? a).localeCompare(items.find((r) => r.id === b)?.started_at ?? b));
    setCmp([ordered[0], ordered[1]]);
  };

  return (
    <div className="space-y-4">
      <PageHeader title="Geçmiş ve Karşılaştırma" subtitle="Her commit / analiz için skor ve bulgu geçmişi; iki analizi seçip karşılaştırın"
        actions={
          <>
            <select className="input w-48" value={branch} onChange={(e) => { setBranch(e.target.value); setOffset(0); }}>
              <option value="">Tüm dallar</option>
              {branches.map((b) => <option key={b} value={b}>{b}</option>)}
            </select>
            <button className="btn-primary" disabled={sel.length !== 2} onClick={startCompare}><GitCompare size={14} />Seçilenleri karşılaştır</button>
          </>
        } />
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Card title="Kalite skoru">{trend.isLoading ? <Loading /> : <ScoreTrend points={trend.data ?? []} onSelect={(id) => navigate(`/p/${pid}/overview?run=${id}`)} />}</Card>
        <Card title="Aktif bulgular">{trend.isLoading ? <Loading /> : <FindingsTrend points={trend.data ?? []} />}</Card>
      </div>
      {cmp && (
        <div>
          <div className="mb-2 flex items-center justify-between">
            <h2 className="text-[15px] font-semibold">Karşılaştırma</h2>
            <button className="btn-ghost" onClick={() => setCmp(null)}>Kapat</button>
          </div>
          <Compare base={cmp[0]} head={cmp[1]} />
        </div>
      )}
      <Card title={`Analizler (${num(runs.data?.total ?? 0)})`} bodyClass="p-0">
        {runs.isLoading ? <Loading /> : runs.error ? <ErrorBox error={runs.error} /> : !runs.data?.items.length ? <Empty text="Analiz yok" /> : (
          <div className="overflow-x-auto">
            <table className="tbl">
              <thead><tr><th className="w-8" /><th>Tarih</th><th>Commit</th><th>Dal</th><th>Tetikleyici</th><th className="text-right">Skor</th><th className="text-right">Bulgu</th><th className="text-right">Yeni / düzeltilen</th><th>Önem</th><th>Kapı</th><th className="text-right">Süre</th><th /></tr></thead>
              <tbody>
                {runs.data.items.map((r) => (
                  <tr key={r.id} className={r.status === "completed" ? "cursor-pointer" : ""} onClick={() => r.status === "completed" && navigate(`/p/${pid}/overview?run=${r.id}`)}>
                    <td onClick={(e) => e.stopPropagation()}>
                      <input type="checkbox" disabled={r.status !== "completed"} checked={sel.includes(r.id)} onChange={() => toggle(r.id)} />
                    </td>
                    <td className="whitespace-nowrap text-ink-2">{date(r.started_at)}</td>
                    <td className="max-w-[280px]">
                      <span className="mono text-[12px] text-ink">{r.git_commit?.slice(0, 8) ?? "–"}</span>
                      {r.git_message && <div className="truncate text-[11.5px] text-muted" title={r.git_message}>{r.git_message}</div>}
                    </td>
                    <td className="text-[12.5px] text-ink-2">{r.git_branch ?? "–"}</td>
                    <td className="text-[12.5px] text-ink-2">{TRIGGER_TR[r.trigger] ?? r.trigger}</td>
                    <td className="text-right">
                      {r.status === "completed" ? <><b>{num1(r.score)}</b> <span className="text-[11px] font-bold" style={{ color: gradeColor(r.grade) }}>{r.grade}</span></> : <span className={r.status === "failed" ? "text-bad" : "text-muted"}>{RUN_STATUS_TR[r.status] ?? r.status}</span>}
                    </td>
                    <td className="text-right">{num(r.summary?.findings_total)}</td>
                    <td className="text-right text-[12.5px]">{r.summary?.new_findings !== null && r.summary?.new_findings !== undefined ? <><span className="text-[#9ecbff]">+{num(r.summary.new_findings)}</span> / <span className="text-ok">−{num(r.summary.fixed_findings ?? 0)}</span></> : "–"}</td>
                    <td className="space-x-1 whitespace-nowrap">
                      {(["critical", "high"] as const).map((s) => (r.summary?.by_severity?.[s] ?? 0) > 0 && <span key={s} className="inline-flex items-center gap-1"><SeverityBadge severity={s} compact />{r.summary!.by_severity![s]}</span>)}
                    </td>
                    <td>{r.gate ? (r.gate.passed ? <CheckCircle2 size={15} className="text-ok" /> : <XCircle size={15} className="text-bad" />) : "–"}</td>
                    <td className="text-right text-[12.5px] text-muted">{duration(r.duration_s)}</td>
                    <td onClick={(e) => e.stopPropagation()}>
                      <button className="btn-ghost" title="Sil" onClick={() => { if (confirm("Bu analiz kaydı silinsin mi?")) del.mutate(r.id); }}><Trash2 size={14} /></button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <Pager total={runs.data.total} limit={limit} offset={offset} onChange={setOffset} />
          </div>
        )}
      </Card>
    </div>
  );
}

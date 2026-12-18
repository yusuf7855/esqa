import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, RefreshCcw } from "lucide-react";
import { api, type Finding } from "../lib/api";
import { useProjectId, useRun, useRunLink } from "../lib/hooks";
import { num, num1 } from "../lib/format";
import { Card, Empty, ErrorBox, Kpi, Loading, Notice, PageHeader, Tabs } from "../components/ui";
import { Graph, type GraphEdge, type GraphNode } from "../components/Graph";
import { FindingDrawer, FindingTable } from "../components/Findings";
import { PartScoreInfo } from "../components/ScoreInfo";

interface Module { name: string; files: string[]; functions: number; afferent: number; efferent: number; instability: number; in_cycle: boolean; globals: number }
interface MEdge { source: string; target: string; refs: number; calls: number; includes: number }
interface CNode { id: string; name: string; file: string; line: number; module: string; static: boolean; fan_in: number; fan_out: number; recursive: boolean; unused: boolean; isr: boolean; address_taken: boolean }
interface CEdge { source: string; target: string; count: number; indirect: boolean }
interface Global { name: string; file: string; line: number; type: string; size: number; static: boolean; volatile: boolean; const: boolean; modules: string[]; functions: string[]; reads: number; writes: number; module: string }

export default function Architecture() {
  const pid = useProjectId();
  const link = useRunLink();
  const navigate = useNavigate();
  const { rid, result: run, isLoading, error } = useRun();
  const [tab, setTab] = useState<"modules" | "calls" | "globals" | "findings">("modules");
  const [sel, setSel] = useState<string | null>(null);
  const [focus, setFocus] = useState("");
  const [depth, setDepth] = useState(2);
  const [open, setOpen] = useState<Finding | null>(null);
  const af = useQuery({
    queryKey: ["findings", rid, "architecture"],
    queryFn: () => api.findings(rid!, { category: "architecture", limit: 200, facets: false }),
    enabled: !!rid,
  });
  const arch = run?.metrics.architecture ?? {};
  const modules: Module[] = arch.modules ?? [];
  const medges: MEdge[] = arch.module_edges ?? [];
  const cycles: Array<{ type: string; nodes: string[] }> = arch.cycles ?? [];
  const cg = arch.call_graph ?? { nodes: [], edges: [] };
  const cnodes: CNode[] = cg.nodes ?? [];
  const cedges: CEdge[] = cg.edges ?? [];
  const globals: Global[] = arch.globals ?? [];

  const modGraph = useMemo(() => {
    const cyc = new Set(cycles.filter((c) => c.type === "module").flatMap((c) => c.nodes));
    const cycEdges = new Set(cycles.filter((c) => c.type === "module").flatMap((c) => c.nodes.slice(0, -1).map((n, i) => `${n}->${c.nodes[i + 1]}`)));
    const used = new Set(medges.flatMap((e) => [e.source, e.target]));
    const nodes: GraphNode[] = modules.filter((m) => used.has(m.name) || m.functions > 0).map((m) => ({
      id: m.name, label: m.name,
      color: m.in_cycle || cyc.has(m.name) ? "#3a1d1f" : m.name.startsWith("3rd:") ? "#1a1f29" : "#1d2a40",
      border: m.in_cycle || cyc.has(m.name) ? "#dc3c3d" : "#3a5a8c",
      size: 24 + Math.min(18, m.functions * 1.5),
      tooltip: `${m.name}\n${m.files.length} dosya · ${m.functions} fonksiyon\nCa=${m.afferent} Ce=${m.efferent} I=${num1(m.instability)}${m.in_cycle ? "\n⚠ döngüsel bağımlılıkta" : ""}`,
    }));
    const edges: GraphEdge[] = medges.map((e) => ({
      source: e.source, target: e.target,
      width: 1 + Math.min(4, Math.log2(1 + e.refs + e.calls)),
      color: cycEdges.has(`${e.source}->${e.target}`) ? "#dc3c3d" : "#4b5568",
      dashed: e.calls === 0 && e.refs === 0,
      label: e.calls ? String(e.calls) : "",
    }));
    return { nodes, edges };
  }, [modules, medges, cycles]);

  const callGraph = useMemo(() => {
    let keep: Set<string>;
    const f = focus.trim();
    if (f) {
      const start = cnodes.filter((n) => n.name === f || n.id === f).map((n) => n.id);
      keep = new Set(start);
      let frontier = [...start];
      for (let d = 0; d < depth; d++) {
        const next: string[] = [];
        for (const e of cedges) {
          if (frontier.includes(e.source) && !keep.has(e.target)) { keep.add(e.target); next.push(e.target); }
          if (frontier.includes(e.target) && !keep.has(e.source)) { keep.add(e.source); next.push(e.source); }
        }
        frontier = next;
      }
    } else keep = new Set(cnodes.map((n) => n.id));
    const nodes: GraphNode[] = cnodes.filter((n) => keep.has(n.id)).map((n) => ({
      id: n.id, label: n.name,
      shape: n.isr ? "diamond" : "round-rectangle",
      color: n.recursive ? "#3a1d1f" : n.isr ? "#3b2a10" : n.unused ? "#1a1f29" : "#1d2a40",
      border: n.recursive ? "#dc3c3d" : n.isr ? "#d28e05" : n.name === f ? "#58a6ff" : "#3a5a8c",
      faded: n.unused,
      tooltip: `${n.name}()\n${n.file}:${n.line}\nfan-in ${n.fan_in} · fan-out ${n.fan_out}${n.isr ? "\nkesme servis rutini" : ""}${n.recursive ? "\n⚠ özyinelemeli" : ""}${n.unused ? "\nhiç çağrılmıyor" : ""}`,
    }));
    const edges: GraphEdge[] = cedges.map((e) => ({ source: e.source, target: e.target, dashed: e.indirect, width: 1 + Math.min(2, e.count / 3) }));
    return { nodes, edges };
  }, [cnodes, cedges, focus, depth]);

  if (isLoading) return <Loading />;
  if (error) return <ErrorBox error={error} />;
  if (!run) return <Empty text="Analiz yok" />;
  const sm = arch.summary ?? {};
  const selModule = modules.find((m) => m.name === sel);
  const selFn = cnodes.find((n) => n.id === sel);
  const src = (file: string, line: number) => navigate(link(`/p/${pid}/source`, { file, line: String(line) }));

  return (
    <div className="space-y-4">
      <PageHeader title="Mimari" subtitle="Modül bağımlılıkları, çağrı grafiği, döngüsel bağımlılıklar ve global değişken kullanımı (libclang tabanlı)" />
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-7">
        <Kpi label="Mimari alt skoru" value={num1(run.score.architecture)} info={<PartScoreInfo score={run.score} part="architecture" />} />
        <Kpi label="Modül" value={num(sm.modules)} sub={`${num(sm.translation_units)} çeviri birimi`} />
        <Kpi label="Fonksiyon" value={num(sm.functions)} sub={`${num(sm.call_edges)} çağrı kenarı`} />
        <Kpi label="Döngüsel bağımlılık" value={<span className={sm.cycles ? "text-bad" : ""}>{num(sm.cycles)}</span>} icon={sm.cycles ? <RefreshCcw size={15} /> : undefined} tone="#dc3c3d" />
        <Kpi label="Global değişken" value={num(sm.globals)} />
        <Kpi label="Maks. fan-out" value={num(sm.max_fan_out)} />
        <Kpi label="Maks. fan-in" value={num(sm.max_fan_in)} />
      </div>

      {cycles.length > 0 && (
        <Notice tone="warn">
          <b>Döngüsel bağımlılıklar:</b>{" "}
          {cycles.map((c, i) => (
            <span key={i} className="mr-3"><span className="text-muted">{c.type === "include" ? "include" : "modül"}:</span> <span className="mono">{c.nodes.join(" → ")}</span></span>
          ))}
        </Notice>
      )}

      <Card bodyClass="p-0">
        <div className="px-4 pt-2">
          <Tabs value={tab} onChange={(t) => { setTab(t); setSel(null); }} tabs={[
            { key: "modules", label: "Modül bağımlılıkları", count: modules.length },
            { key: "calls", label: "Çağrı grafiği", count: cnodes.length },
            { key: "globals", label: "Global değişkenler", count: globals.length },
            { key: "findings", label: "Mimari bulgular", count: af.data?.total },
          ]} />
        </div>

        {tab === "modules" && (
          <div className="grid grid-cols-1 gap-4 p-4 xl:grid-cols-[1fr_380px]">
            <div>
              <Graph nodes={modGraph.nodes} edges={modGraph.edges} height={540} onSelect={setSel} selected={sel} />
              <div className="mt-2 flex flex-wrap gap-4 text-[12px] text-ink-2">
                <span className="flex items-center gap-1.5"><span className="h-3 w-4 rounded border border-[#3a5a8c] bg-[#1d2a40]" />Uygulama modülü</span>
                <span className="flex items-center gap-1.5"><span className="h-3 w-4 rounded border border-bad bg-[#3a1d1f]" />Döngüde</span>
                <span className="flex items-center gap-1.5"><span className="h-0.5 w-5 bg-bad" />Döngü kenarı</span>
                <span className="flex items-center gap-1.5"><span className="h-0 w-5 border-t border-dashed border-[#8b949e]" />Yalnız #include</span>
                <span className="text-muted">Kenar etiketi = fonksiyon çağrısı sayısı, kalınlık = çağrı + sembol referansı</span>
              </div>
            </div>
            <div className="space-y-3">
              {selModule ? (
                <div className="rounded-lg border border-line p-3 text-[12.5px]">
                  <div className="mb-2 text-[14px] font-semibold text-ink">{selModule.name}</div>
                  <div className="grid grid-cols-2 gap-1 text-ink-2">
                    <span>Fonksiyon</span><b className="text-right text-ink">{selModule.functions}</b>
                    <span>Gelen bağımlılık (Ca)</span><b className="text-right text-ink">{selModule.afferent}</b>
                    <span>Giden bağımlılık (Ce)</span><b className="text-right text-ink">{selModule.efferent}</b>
                    <span>Kararsızlık I=Ce/(Ca+Ce)</span><b className="text-right text-ink">{num1(selModule.instability)}</b>
                    <span>Global değişken</span><b className="text-right text-ink">{selModule.globals}</b>
                  </div>
                  <div className="mt-2 text-muted">Dosyalar</div>
                  <ul className="mono text-[11.5px]">{selModule.files.map((f) => <li key={f}><button className="text-accent hover:underline" onClick={() => src(f, 1)}>{f}</button></li>)}</ul>
                  <div className="mt-2 text-muted">Bağımlı olduğu</div>
                  <div className="flex flex-wrap gap-1">{medges.filter((e) => e.source === selModule.name).map((e) => <span key={e.target} className="chip">{e.target} · {e.refs}</span>)}</div>
                </div>
              ) : <p className="text-[12.5px] text-muted">Ayrıntı için bir modüle tıklayın.</p>}
              <div className="max-h-[360px] overflow-auto rounded-lg border border-line">
                <table className="tbl">
                  <thead><tr><th>Modül</th><th className="text-right">Ca</th><th className="text-right">Ce</th><th className="text-right">I</th></tr></thead>
                  <tbody>
                    {[...modules].filter((m) => m.functions > 0 || m.afferent + m.efferent > 0).sort((a, b) => b.efferent + b.afferent - (a.efferent + a.afferent)).map((m) => (
                      <tr key={m.name} className="cursor-pointer" onClick={() => setSel(m.name)}>
                        <td className="text-ink">{m.in_cycle && <AlertTriangle size={12} className="mr-1 inline text-bad" />}{m.name}</td>
                        <td className="text-right">{m.afferent}</td><td className="text-right">{m.efferent}</td><td className="text-right">{num1(m.instability)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {tab === "calls" && (
          <div className="grid grid-cols-1 gap-4 p-4 xl:grid-cols-[1fr_340px]">
            <div>
              <div className="mb-2 flex flex-wrap items-end gap-2">
                <div className="w-64">
                  <label className="label">Odak fonksiyon (boş: tümü)</label>
                  <input className="input mono" list="fn-list" value={focus} onChange={(e) => setFocus(e.target.value)} placeholder="comm_task" />
                  <datalist id="fn-list">{cnodes.map((n) => <option key={n.id} value={n.name} />)}</datalist>
                </div>
                <div className="w-28">
                  <label className="label">Derinlik</label>
                  <select className="input" value={depth} onChange={(e) => setDepth(Number(e.target.value))}>{[1, 2, 3, 4].map((d) => <option key={d}>{d}</option>)}</select>
                </div>
              </div>
              <Graph nodes={callGraph.nodes} edges={callGraph.edges} height={560} layout={focus ? "breadthfirst" : "cose"} onSelect={setSel} selected={sel} />
              <div className="mt-2 flex flex-wrap gap-4 text-[12px] text-ink-2">
                <span className="flex items-center gap-1.5"><span className="h-3 w-3 rotate-45 border border-[#d28e05] bg-[#3b2a10]" />ISR</span>
                <span className="flex items-center gap-1.5"><span className="h-3 w-4 rounded border border-bad bg-[#3a1d1f]" />Özyinelemeli</span>
                <span className="flex items-center gap-1.5"><span className="h-3 w-4 rounded border border-[#3a5a8c] bg-[#1a1f29] opacity-50" />Çağrılmıyor</span>
                <span className="flex items-center gap-1.5"><span className="h-0 w-5 border-t border-dashed border-[#8b949e]" />Dolaylı çağrı (işaretçi)</span>
              </div>
            </div>
            <div className="space-y-3">
              {selFn ? (
                <div className="rounded-lg border border-line p-3 text-[12.5px]">
                  <div className="mono mb-1 text-[14px] font-semibold text-ink">{selFn.name}()</div>
                  <button className="mono text-[12px] text-accent hover:underline" onClick={() => src(selFn.file, selFn.line)}>{selFn.file}:{selFn.line}</button>
                  <div className="mt-2 grid grid-cols-2 gap-1 text-ink-2">
                    <span>Fan-in</span><b className="text-right text-ink">{selFn.fan_in}</b>
                    <span>Fan-out</span><b className="text-right text-ink">{selFn.fan_out}</b>
                    <span>Modül</span><b className="text-right text-ink">{selFn.module}</b>
                  </div>
                  <div className="mt-2 text-muted">Çağırdıkları</div>
                  <div className="flex flex-wrap gap-1">{cedges.filter((e) => e.source === selFn.id || e.source === selFn.name).map((e) => <button key={e.target} className="chip hover:text-ink" onClick={() => setFocus(e.target.split("::").pop()!)}>{e.target.split("::").pop()}</button>)}</div>
                  <div className="mt-2 text-muted">Çağıranlar</div>
                  <div className="flex flex-wrap gap-1">{cedges.filter((e) => e.target === selFn.id).map((e) => <button key={e.source} className="chip hover:text-ink" onClick={() => setFocus(e.source.split("::").pop()!)}>{e.source.split("::").pop()}</button>)}</div>
                </div>
              ) : <p className="text-[12.5px] text-muted">Bir fonksiyona tıklayın; komşuları vurgulanır.</p>}
              <div>
                <h3 className="mb-1.5 text-[12px] font-semibold text-muted">En çok çağrılan harici fonksiyonlar</h3>
                <div className="flex flex-wrap gap-1">
                  {Object.entries((cg.external ?? {}) as Record<string, number>).slice(0, 24).map(([k, v]) => <span key={k} className="chip mono">{k} · {v}</span>)}
                </div>
              </div>
            </div>
          </div>
        )}

        {tab === "globals" && (
          <div className="overflow-x-auto p-4">
            <table className="tbl">
              <thead><tr><th>Değişken</th><th>Tip</th><th className="text-right">Boyut</th><th>Niteleyiciler</th><th>Tanım</th><th className="text-right">Okuma</th><th className="text-right">Yazma</th><th>Erişen modüller</th><th>Erişen fonksiyonlar</th></tr></thead>
              <tbody>
                {[...globals].sort((a, b) => b.functions.length - a.functions.length).map((g) => (
                  <tr key={g.file + g.name}>
                    <td className="mono text-[12px] text-ink">{g.name}</td>
                    <td className="mono text-[12px] text-ink-2">{g.type}</td>
                    <td className="text-right">{num(g.size)}</td>
                    <td className="text-[12px] text-ink-2">{[g.static && "static", g.volatile && "volatile", g.const && "const"].filter(Boolean).join(", ") || "–"}</td>
                    <td><button className="mono text-[12px] text-accent hover:underline" onClick={() => src(g.file, g.line)}>{g.file}:{g.line}</button></td>
                    <td className="text-right">{g.reads}</td>
                    <td className="text-right">{g.writes}</td>
                    <td className={`text-[12px] ${g.modules.length > 1 ? "text-warn" : "text-ink-2"}`}>{g.modules.join(", ")}</td>
                    <td className="mono max-w-[320px] text-[11.5px] text-muted">{g.functions.join(", ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="mt-2 text-[12px] text-muted">Birden çok modülden yazılan globaller kapsüllemeyi bozar (IEC 61508-3 Tablo B.9 "bilgi gizleme"); ISR ile paylaşılanlar Güvenlik → Eşzamanlılık bölümünde değerlendirilir.</p>
          </div>
        )}

        {tab === "findings" && (af.isLoading ? <Loading /> : <FindingTable items={af.data?.items ?? []} onOpen={setOpen} />)}
      </Card>
      <FindingDrawer finding={open} onClose={() => setOpen(null)} />
    </div>
  );
}

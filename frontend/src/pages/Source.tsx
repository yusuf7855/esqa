import { useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, FileCode2, Folder, Search } from "lucide-react";
import { api, type FileEntry, type Finding } from "../lib/api";
import { useRun } from "../lib/hooks";
import { SEVERITIES, SEV_COLOR, num } from "../lib/format";
import { highlightLines } from "../lib/highlight";
import { Card, Empty, ErrorBox, Loading, Notice, SeverityBadge } from "../components/ui";
import { FindingDrawer } from "../components/Findings";

interface TreeNode { name: string; path: string; children: Map<string, TreeNode>; file?: FileEntry; total: number; worst: number }

function buildTree(files: FileEntry[]): TreeNode {
  const root: TreeNode = { name: "", path: "", children: new Map(), total: 0, worst: 9 };
  for (const f of files) {
    const parts = f.file.split("/");
    let node = root;
    const cnt = Object.values(f.findings).reduce((a, b) => a + (b ?? 0), 0);
    const worst = SEVERITIES.findIndex((s) => (f.findings[s] ?? 0) > 0);
    parts.forEach((p, i) => {
      node.total += cnt;
      if (worst >= 0) node.worst = Math.min(node.worst, worst);
      const path = parts.slice(0, i + 1).join("/");
      if (!node.children.has(p)) node.children.set(p, { name: p, path, children: new Map(), total: 0, worst: 9 });
      node = node.children.get(p)!;
    });
    node.file = f;
    node.total += cnt;
    if (worst >= 0) node.worst = Math.min(node.worst, worst);
  }
  return root;
}

function TreeView({ node, depth, selected, onSelect, filter }: { node: TreeNode; depth: number; selected: string; onSelect: (p: string) => void; filter: string }) {
  const [open, setOpen] = useState(depth < 2 || selected.startsWith(node.path + "/"));
  const kids = [...node.children.values()].sort((a, b) => (a.file ? 1 : 0) - (b.file ? 1 : 0) || a.name.localeCompare(b.name));
  const visible = (n: TreeNode): boolean => !filter || n.path.toLowerCase().includes(filter) || [...n.children.values()].some(visible);
  return (
    <ul>
      {kids.filter(visible).map((k) => {
        const isDir = !k.file && k.children.size > 0;
        const dot = k.worst < 9 ? SEV_COLOR[SEVERITIES[k.worst]] : undefined;
        return (
          <li key={k.path}>
            <button type="button" onClick={() => (isDir ? setOpen(!open) : onSelect(k.path))}
              className={`flex w-full items-center gap-1.5 rounded px-1.5 py-[3px] text-left text-[12.5px] ${selected === k.path ? "bg-accent/15 text-ink" : "text-ink-2 hover:bg-surface-2"}`}
              style={{ paddingLeft: depth * 12 + 6 }}>
              {isDir ? (open || filter ? <ChevronDown size={13} /> : <ChevronRight size={13} />) : <span className="w-[13px]" />}
              {isDir ? <Folder size={13} className="shrink-0 text-muted" /> : <FileCode2 size={13} className="shrink-0 text-muted" />}
              <span className="min-w-0 flex-1 truncate">{k.name}</span>
              {k.total > 0 && <span className="flex items-center gap-1 text-[11px] text-muted"><span className="h-1.5 w-1.5 rounded-full" style={{ background: dot }} />{k.total}</span>}
            </button>
            {isDir && (open || filter) && <TreeView node={k} depth={depth + 1} selected={selected} onSelect={onSelect} filter={filter} />}
          </li>
        );
      })}
    </ul>
  );
}

export default function Source() {
  const { rid } = useRun();
  const [sp, setSp] = useSearchParams();
  const file = sp.get("file") ?? "";
  const focusLine = Number(sp.get("line") ?? 0);
  const [filter, setFilter] = useState("");
  const [open, setOpen] = useState<Finding | null>(null);
  const [showInline, setShowInline] = useState(true);
  const files = useQuery({ queryKey: ["files", rid], queryFn: () => api.files(rid!), enabled: !!rid });
  const srcq = useQuery({ queryKey: ["source", rid, file], queryFn: () => api.source(rid!, file), enabled: !!rid && !!file });
  const tree = useMemo(() => buildTree(files.data ?? []), [files.data]);
  const lines = useMemo(() => (srcq.data ? highlightLines(srcq.data.content) : []), [srcq.data]);
  const byLine = useMemo(() => {
    const m = new Map<number, Finding[]>();
    for (const f of srcq.data?.findings ?? []) {
      if (!f.location.line) continue;
      const arr = m.get(f.location.line) ?? [];
      arr.push(f);
      m.set(f.location.line, arr);
    }
    for (const arr of m.values()) arr.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
    return m;
  }, [srcq.data]);
  const codeRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!focusLine || !codeRef.current) return;
    const el = codeRef.current.querySelector(`[data-line="${focusLine}"]`);
    el?.scrollIntoView({ block: "center" });
  }, [focusLine, lines]);

  const select = (p: string, line?: number) => {
    const n = new URLSearchParams(sp);
    n.set("file", p);
    if (line) n.set("line", String(line)); else n.delete("line");
    setSp(n, { replace: true });
  };
  const active = (f: Finding) => !f.suppressed && !f.third_party && !["false_positive", "accepted_risk", "wont_fix"].includes(f.triage);

  return (
    <div className="grid h-[calc(100vh-120px)] grid-cols-1 gap-4 xl:grid-cols-[300px_1fr]">
      <Card title="Dosyalar" bodyClass="p-2 overflow-auto" className="min-h-0">
        <div className="relative mb-2 px-1">
          <Search size={13} className="absolute left-3.5 top-2.5 text-muted" />
          <input className="input pl-7" value={filter} onChange={(e) => setFilter(e.target.value.toLowerCase())} placeholder="Dosya ara…" />
        </div>
        {files.isLoading ? <Loading /> : files.error ? <ErrorBox error={files.error} /> : <TreeView node={tree} depth={0} selected={file} onSelect={(p) => select(p)} filter={filter} />}
      </Card>
      <Card className="min-h-0" bodyClass="p-0 overflow-hidden flex flex-col"
        title={file ? <span className="mono">{file}</span> : "Kaynak kod"}
        subtitle={srcq.data ? `${num(lines.length)} satır · ${num(srcq.data.findings.filter(active).length)} aktif bulgu` : undefined}
        actions={file ? (
          <label className="flex items-center gap-2 text-[12px] text-ink-2">
            <input type="checkbox" checked={showInline} onChange={(e) => setShowInline(e.target.checked)} />Satır içi bulgular
          </label>
        ) : null}>
        {!file ? <Empty text="Soldan bir dosya seçin; bulgular satırların altında gösterilir." icon={<FileCode2 size={26} />} /> :
          srcq.isLoading ? <Loading /> : srcq.error ? <ErrorBox error={srcq.error} /> : (
            <>
              {srcq.data?.stale && <div className="p-3"><Notice tone="warn">Dosya bu analizden sonra değişmiş (çalışma kopyası farklı commit'te); satır numaraları kayabilir.</Notice></div>}
              <div ref={codeRef} className="mono min-h-0 flex-1 overflow-auto bg-page py-2 text-[12.5px] leading-[1.65]">
                {lines.map((toks, i) => {
                  const n = i + 1;
                  const fs = byLine.get(n) ?? [];
                  const act = fs.filter(active);
                  const worst = act[0]?.severity;
                  const cls = worst ? (worst === "critical" || worst === "high" ? "hit" : worst === "medium" ? "hit-medium" : "hit-low") : "";
                  return (
                    <div key={n}>
                      <div data-line={n} className={`code-line flex ${cls} ${n === focusLine ? "focus" : ""}`}>
                        <span className="w-4 shrink-0 text-center">
                          {worst && <span className="mt-[7px] inline-block h-2 w-2 rounded-full" style={{ background: SEV_COLOR[worst] }} />}
                        </span>
                        <button className="w-12 shrink-0 select-none pr-3 text-right text-muted/70 hover:text-ink" onClick={() => select(file, n)}>{n}</button>
                        <span className="whitespace-pre pr-6">
                          {toks.length ? toks.map((t, j) => <span key={j} style={t.c ? { color: t.c } : { color: "#d6dde6" }}>{t.t}</span>) : " "}
                        </span>
                      </div>
                      {showInline && fs.length > 0 && (
                        <div className="my-1 ml-16 mr-4 space-y-1 font-sans">
                          {fs.map((f) => (
                            <button key={f.fingerprint} onClick={() => setOpen(f)}
                              className={`flex w-full items-center gap-2 rounded-md border border-line bg-surface px-2.5 py-1.5 text-left text-[12.5px] hover:border-line-strong ${active(f) ? "" : "opacity-50"}`}
                              style={{ borderLeft: `3px solid ${SEV_COLOR[f.severity]}` }}>
                              <SeverityBadge severity={f.severity} />
                              <span className="min-w-0 flex-1 truncate text-ink">{f.title}</span>
                              <span className="shrink-0 text-[11px] text-muted">{f.tool}{f.also_reported_by?.length ? ` +${f.also_reported_by.length}` : ""} · {f.rule_id}</span>
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </>
          )}
      </Card>
      <FindingDrawer finding={open} onClose={() => setOpen(null)} />
    </div>
  );
}

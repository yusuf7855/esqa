import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Download, Filter, Search, X } from "lucide-react";
import { api, type Finding } from "../lib/api";
import { useRun } from "../lib/hooks";
import { CAT_TR, SEVERITIES, SEV_TR, TRIAGE_TR, kindLabel, num } from "../lib/format";
import { Card, ErrorBox, Loading, PageHeader, Pager, SeverityBar } from "../components/ui";
import { FindingDrawer, FindingTable } from "../components/Findings";

const STATES: Array<[string, string]> = [
  ["active", "Aktif"], ["suppressed", "Bastırılmış"], ["dismissed", "Kapatılmış (triage)"], ["third_party", "3. taraf kod"], ["all", "Tümü"],
];

function MultiChips({ label, options, value, onChange, fmt = (k: string) => k }: {
  label: string; options: Record<string, number>; value: string[]; onChange: (v: string[]) => void; fmt?: (k: string) => string;
}) {
  const keys = Object.keys(options);
  if (!keys.length) return null;
  return (
    <div>
      <div className="label">{label}</div>
      <div className="flex flex-wrap gap-1.5">
        {keys.sort((a, b) => options[b] - options[a]).map((k) => {
          const on = value.includes(k);
          return (
            <button key={k} type="button" onClick={() => onChange(on ? value.filter((x) => x !== k) : [...value, k])}
              className={`chip cursor-pointer ${on ? "border-accent bg-accent/15 text-ink" : "hover:text-ink"}`}>
              {fmt(k)} <span className="text-muted">{num(options[k])}</span>
            </button>
          );
        })}
      </div>
    </div>
  );
}

export default function FindingsPage() {
  const { rid, result } = useRun();
  const [sp, setSp] = useSearchParams();
  const get = (k: string) => (sp.get(k) ? sp.get(k)!.split(",").filter(Boolean) : []);
  const [q, setQ] = useState(sp.get("q") ?? "");
  const [open, setOpen] = useState<Finding | null>(null);
  const limit = 50;
  const offset = Number(sp.get("offset") ?? 0);
  const severity = get("severity"), category = get("category"), tool = get("tool"), kind = get("kind");
  const state = sp.get("state") ?? "active";
  const baseline = sp.get("baseline") ?? "";
  const sort = sp.get("sort") ?? "severity";
  const file = sp.get("file") ?? "";
  const cwe = sp.get("cwe") ?? "";
  const standard = sp.get("standard") ?? "";

  const set = (k: string, v: string | string[] | null) => {
    const n = new URLSearchParams(sp);
    const val = Array.isArray(v) ? v.join(",") : v;
    if (val) n.set(k, val); else n.delete(k);
    if (k !== "offset") n.delete("offset");
    setSp(n, { replace: true });
  };

  useEffect(() => {
    const t = setTimeout(() => { if ((sp.get("q") ?? "") !== q) set("q", q || null); }, 300);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [q]);

  const params = useMemo(() => ({
    severity: severity.join(","), category: category.join(","), tool: tool.join(","), kind: kind.join(","),
    state, baseline, sort, file, q: sp.get("q") ?? "", cwe, standard, limit, offset, facets: true,
  }), [sp]); // eslint-disable-line react-hooks/exhaustive-deps

  const data = useQuery({
    queryKey: ["findings", rid, params],
    queryFn: () => api.findings(rid!, params),
    enabled: !!rid,
    placeholderData: keepPreviousData,
  });
  const facets = data.data?.facets ?? {};
  const anyFilter = severity.length || category.length || tool.length || kind.length || file || cwe || standard || baseline || sp.get("q");

  if (!rid) return <Loading text="Analiz bekleniyor…" />;
  return (
    <div className="space-y-4">
      <PageHeader title="Bulgular" subtitle="Tüm araçlardan birleştirilmiş, tekilleştirilmiş bulgular · satıra tıklayarak ayrıntı ve değerlendirme"
        actions={<a className="btn" href={api.reportUrl(rid, "csv")}><Download size={14} />CSV</a>} />

      {result && (
        <Card>
          <SeverityBar counts={result.summary.by_severity}
            onSelect={(s) => set("severity", severity.includes(s) ? severity.filter((x) => x !== s) : [...severity, s])} />
        </Card>
      )}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[300px_1fr]">
        <Card title={<span className="flex items-center gap-1.5"><Filter size={14} />Filtreler</span>}
          actions={anyFilter ? <button className="btn-ghost" onClick={() => setSp(new URLSearchParams(sp.get("run") ? { run: sp.get("run")! } : {}))}><X size={13} />Temizle</button> : null}
          bodyClass="p-4 space-y-4">
          <div className="relative">
            <Search size={14} className="absolute left-2.5 top-2.5 text-muted" />
            <input className="input pl-8" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Başlık, kural, dosya, fonksiyon…" />
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div>
              <label className="label">Durum</label>
              <select className="input" value={state} onChange={(e) => set("state", e.target.value === "active" ? null : e.target.value)}>
                {STATES.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
              </select>
            </div>
            <div>
              <label className="label">Baseline</label>
              <select className="input" value={baseline} onChange={(e) => set("baseline", e.target.value || null)}>
                <option value="">Hepsi</option>
                <option value="new">Yalnız yeni</option>
                <option value="existing">Mevcut</option>
                <option value="uncompared">Karşılaştırılmadı</option>
              </select>
            </div>
          </div>
          <div>
            <label className="label">Sıralama</label>
            <select className="input" value={sort} onChange={(e) => set("sort", e.target.value === "severity" ? null : e.target.value)}>
              <option value="severity">Önem derecesi</option>
              <option value="file">Dosya / satır</option>
              <option value="tool">Araç</option>
              <option value="rule">Kural</option>
              <option value="category">Kategori</option>
            </select>
          </div>
          {(file || cwe || standard) && (
            <div className="flex flex-wrap gap-1.5">
              {file && <button className="chip border-accent" onClick={() => set("file", null)}>dosya: {file} <X size={11} /></button>}
              {cwe && <button className="chip border-accent" onClick={() => set("cwe", null)}>CWE-{cwe} <X size={11} /></button>}
              {standard && <button className="chip border-accent" onClick={() => set("standard", null)}>{standard} <X size={11} /></button>}
            </div>
          )}
          <MultiChips label="Önem" options={Object.fromEntries(SEVERITIES.filter((s) => facets.severity?.[s]).map((s) => [s, facets.severity![s]]))}
            value={severity} onChange={(v) => set("severity", v)} fmt={(k) => SEV_TR[k] ?? k} />
          <MultiChips label="Kategori" options={facets.category ?? {}} value={category} onChange={(v) => set("category", v)} fmt={(k) => CAT_TR[k] ?? k} />
          <MultiChips label="Araç" options={facets.tool ?? {}} value={tool} onChange={(v) => set("tool", v)} />
          <MultiChips label="Tür" options={facets.kind ?? {}} value={kind} onChange={(v) => set("kind", v)} fmt={kindLabel} />
          {facets.file && (
            <div>
              <label className="label">Dosya</label>
              <select className="input mono text-[12px]" value={file} onChange={(e) => set("file", e.target.value || null)}>
                <option value="">Tüm dosyalar</option>
                {Object.entries(facets.file).map(([f, n]) => <option key={f} value={f}>{f} ({n})</option>)}
              </select>
            </div>
          )}
          <p className="text-[11.5px] leading-snug text-muted">
            Sayılar aktif bulgular içindir. Değerlendirme durumları: {Object.values(TRIAGE_TR).join(", ")}.
          </p>
        </Card>

        <Card title={`${num(data.data?.total ?? 0)} bulgu`} bodyClass="p-0">
          {data.isLoading ? <Loading /> : data.error ? <ErrorBox error={data.error} /> : (
            <>
              <FindingTable items={data.data?.items ?? []} onOpen={setOpen} emptyText="Filtreye uyan bulgu yok" />
              <Pager total={data.data?.total ?? 0} limit={limit} offset={offset} onChange={(o) => set("offset", String(o))} />
            </>
          )}
        </Card>
      </div>
      <FindingDrawer finding={open} onClose={() => setOpen(null)} />
    </div>
  );
}

import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { ClipboardCheck, Loader2, Trash2 } from "lucide-react";
import { api, type ComplianceCheck, type Finding, type Standard } from "../lib/api";
import { useLocalStorage, useProjectId, useRun, useRunLink } from "../lib/hooks";
import { SERIES, STATUS_COLOR, STATUS_TR, date, num, pct } from "../lib/format";
import { Card, Collapsible, Empty, ErrorBox, Kpi, Loading, Meter, Notice, PageHeader, SegmentedBar, StatusBadge, Tabs } from "../components/ui";
import { FindingDrawer, FindingTable } from "../components/Findings";

const AUTOMATION_TR: Record<string, string> = { full: "Tam otomatik", partial: "Kısmen otomatik", evidence: "Kanıt üretimi (süreç standardı)" };
const TYPE_TR: Record<string, string> = { findings: "Bulgu tabanlı", metric: "Metrik", analyzer: "Araç kanıtı", manual: "Manuel inceleme" };

function CheckFindings({ rid, fps, onOpen }: { rid: string; fps: string[]; onOpen: (f: Finding) => void }) {
  const q = useQuery({
    queryKey: ["findings", rid, "fp", fps.slice(0, 100).join(",")],
    queryFn: () => api.findings(rid, { fp: fps.slice(0, 100).join(","), limit: 100, facets: false, state: "all" }),
  });
  if (q.isLoading) return <Loading />;
  return (
    <div className="mt-2 overflow-hidden rounded-lg border border-line">
      <FindingTable items={q.data?.items ?? []} onOpen={onOpen} compact />
      {fps.length > 100 && <div className="px-3 py-2 text-[12px] text-muted">İlk 100 bulgu gösteriliyor ({num(fps.length)} toplam).</div>}
    </div>
  );
}

function ReviewForm({ std, check }: { std: Standard; check: ComplianceCheck }) {
  const pid = useProjectId();
  const qc = useQueryClient();
  const [reviewer, setReviewer] = useLocalStorage("esqa.author", "");
  const [status, setStatus] = useState<string>(check.review?.status ?? "pass");
  const [comment, setComment] = useState(check.review?.comment ?? "");
  const [evidence, setEvidence] = useState(check.review?.evidence ?? "");
  const inval = () => { qc.invalidateQueries({ queryKey: ["run"] }); qc.invalidateQueries({ queryKey: ["reviews", pid] }); };
  const save = useMutation({
    mutationFn: () => api.setReview(pid, { standard_id: std.id, check_id: check.id, status, reviewer, comment: comment || undefined, evidence: evidence || undefined }),
    onSuccess: inval,
  });
  const del = useMutation({ mutationFn: () => api.deleteReview(pid, std.id, check.id), onSuccess: inval });
  return (
    <div className="mt-2 rounded-lg border border-line bg-page/40 p-3">
      {check.review && (
        <div className="mb-2 text-[12px] text-ink-2">
          Kayıtlı inceleme: <b className="text-ink">{STATUS_TR[check.review.status]}</b> · {check.review.reviewer} · {date(check.review.date)}
        </div>
      )}
      <div className="grid grid-cols-1 gap-2 md:grid-cols-3">
        <div>
          <label className="label">Karar</label>
          <select className="input" value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="pass">Karşılanıyor (geçti)</option>
            <option value="fail">Karşılanmıyor</option>
            <option value="not_applicable">Uygulanamaz</option>
          </select>
        </div>
        <div>
          <label className="label">İnceleyen</label>
          <input className="input" value={reviewer} onChange={(e) => setReviewer(e.target.value)} placeholder="Ad Soyad / rol" />
        </div>
        <div>
          <label className="label">Kanıt (belge no / bağlantı)</label>
          <input className="input" value={evidence} onChange={(e) => setEvidence(e.target.value)} placeholder="SDP-004 rev C, §5.2" />
        </div>
      </div>
      <div className="mt-2">
        <label className="label">Açıklama</label>
        <textarea className="input min-h-[60px]" value={comment} onChange={(e) => setComment(e.target.value)} />
      </div>
      <div className="mt-2 flex items-center gap-2">
        <button className="btn-primary" disabled={!reviewer.trim() || save.isPending} onClick={() => save.mutate()}>
          {save.isPending ? <Loader2 size={14} className="animate-spin" /> : <ClipboardCheck size={14} />} İncelemeyi kaydet
        </button>
        {check.review && <button className="btn" onClick={() => del.mutate()} disabled={del.isPending}><Trash2 size={14} />Kaldır</button>}
        {save.isError && <span className="text-[12px] text-bad">{String(save.error)}</span>}
      </div>
    </div>
  );
}

function StandardDetail({ std, rid, onOpen }: { std: Standard; rid: string; onOpen: (f: Finding) => void }) {
  const order = ["fail", "warning", "manual", "pass", "not_evaluated", "not_applicable"];
  const checks = [...std.checks].sort((a, b) => order.indexOf(a.status) - order.indexOf(b.status));
  return (
    <Card title={std.name} subtitle={std.edition} actions={<StatusBadge status={std.status} />} bodyClass="p-0">
      <div className="space-y-3 border-b border-line p-4 text-[12.5px] leading-relaxed">
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
          <div><div className="label">Alan</div><div className="text-ink-2">{std.domain}</div></div>
          <div><div className="label">Otomasyon düzeyi</div><div className="text-ink-2"><b className="text-ink">{AUTOMATION_TR[std.automation] ?? std.automation}</b> – {std.automation_note}</div></div>
          <div><div className="label">Kapsam</div><div className="text-ink-2">{std.scope}</div></div>
          <div><div className="label">Bu projeye uygulanabilirlik</div><div className="text-ink-2">{std.applicability}</div></div>
        </div>
        <SegmentedBar height={8} parts={(["pass", "fail", "warning", "manual", "not_evaluated", "not_applicable"] as const).map((k) => ({
          key: k, label: STATUS_TR[k], value: std.counts[k] ?? 0, color: STATUS_COLOR[k],
        }))} />
      </div>
      <div>
        {checks.map((c) => (
          <Collapsible key={c.id} defaultOpen={c.status === "fail" && c.violations > 0 && c.violations <= 5}
            title={
              <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5">
                <span className="text-[13px] text-ink">{c.title}</span>
                <span className="text-[11.5px] text-muted">{c.clause}</span>
              </div>
            }
            right={
              <div className="flex shrink-0 items-center gap-3">
                <span className="hidden text-[11.5px] text-muted md:inline">{TYPE_TR[c.type] ?? c.type}</span>
                {c.violations > 0 && <span className="chip">{num(c.violations)} bulgu</span>}
                <StatusBadge status={c.status} />
              </div>
            }>
            <div className="text-[12.5px] text-ink-2">{c.evidence}</div>
            {c.findings.length > 0 && <CheckFindings rid={rid} fps={c.findings} onOpen={onOpen} />}
            {c.type === "manual" && <ReviewForm std={std} check={c} />}
          </Collapsible>
        ))}
      </div>
    </Card>
  );
}

function MisraMatrix({ misra }: { misra: NonNullable<ReturnType<typeof useRun>["result"]>["compliance"]["misra"] }) {
  const [cat, setCat] = useState("");
  const [status, setStatus] = useState("");
  const [q, setQ] = useState("");
  const rules = useMemo(() => misra.rules.filter((r) => (!cat || r.category === cat) && (!status || r.status === status)
    && (!q || `${r.rule} ${r.summary}`.toLowerCase().includes(q.toLowerCase()))), [misra, cat, status, q]);
  const statuses = ["compliant", "violated", "deviated", "disapplied", "manual", "not_evaluated"];
  const cats = (["Mandatory", "Required", "Advisory", "Disapplied"] as const).filter((c) => c !== "Disapplied" || misra.by_category[c]);
  const grp = misra.recategorization ?? [];
  const pid = useProjectId();
  const link = useRunLink();
  return (
    <div className="space-y-4 p-4">
      <div className={`grid grid-cols-1 gap-4 ${cats.length > 3 ? "lg:grid-cols-4" : "lg:grid-cols-3"}`}>
        {cats.map((c) => (
          <div key={c} className="rounded-lg border border-line p-3">
            <div className="mb-2 flex items-baseline justify-between text-[13px]"><b className="text-ink">{c}</b>
              <span className="text-[12px] text-muted">{num(Object.values(misra.by_category[c] ?? {}).reduce((a, b) => a + b, 0))} kural</span></div>
            <SegmentedBar height={8} parts={statuses.map((s) => ({ key: s, label: STATUS_TR[s], value: misra.by_category[c]?.[s] ?? 0, color: STATUS_COLOR[s] }))} />
          </div>
        ))}
      </div>
      <div className="flex flex-wrap items-end gap-2">
        <div className="w-56"><label className="label">Ara</label><input className="input" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Rule 21.6, malloc…" /></div>
        <div className="w-40"><label className="label">Kategori</label>
          <select className="input" value={cat} onChange={(e) => setCat(e.target.value)}><option value="">Tümü</option>{cats.map((c) => <option key={c}>{c}</option>)}</select></div>
        <div className="w-44"><label className="label">Durum</label>
          <select className="input" value={status} onChange={(e) => setStatus(e.target.value)}><option value="">Tümü</option>{statuses.map((s) => <option key={s} value={s}>{STATUS_TR[s]}</option>)}</select></div>
        <span className="pb-2 text-[12px] text-muted">{num(rules.length)} kural · otomatik denetlenen {num(misra.automated_rules)} / {num(misra.total_rules)}</span>
      </div>
      <div className="max-h-[560px] overflow-auto rounded-lg border border-line">
        <table className="tbl">
          <thead><tr><th className="w-[100px]">Kural</th><th className="w-[100px]">Kategori</th><th>Özet</th><th className="w-[90px] text-right">İhlal</th><th className="w-[90px] text-right">Sapma</th><th className="w-[120px]">Denetleyen</th><th className="w-[150px]">Durum</th></tr></thead>
          <tbody>{rules.map((r) => (
            <tr key={r.rule}>
              <td className="mono text-[12px]"><Link className="text-accent hover:underline" title="Kural açıklaması ve kararlar"
                to={link(`/p/${pid}/rules`, { std: "MISRA-C:2012", rule: r.rule })}>{r.rule}</Link></td>
              <td className="text-[12px] text-ink-2">{r.original_category && r.original_category !== r.category
                ? <span title="Guideline Re-categorization Plan">{r.original_category} → <b>{r.category}</b></span> : r.category}</td>
              <td className="text-[12.5px] text-ink-2">{r.summary}</td>
              <td className={`text-right ${r.violations ? "font-semibold text-bad" : "text-muted"}`}>{r.violations}</td>
              <td className="text-right text-muted">{r.deviations}</td>
              <td className="text-[12px] text-muted">{r.checked_by ?? "manuel"}</td>
              <td><StatusBadge status={r.status} /></td>
            </tr>
          ))}</tbody>
        </table>
      </div>
      {grp.length > 0 && (
        <p className="text-[12.5px] text-ink-2">
          <b>Guideline Re-categorization Plan (esqa.yml → misra.recategorization):</b>{" "}
          {grp.map((g) => `${g.rule}: ${g.from} → ${g.to}`).join(" · ")}. Disapplied kuralların bulguları denetim izi için
          bastırılmış olarak saklanır ve uygunluk oranına katılmaz.
        </p>
      )}
      <p className="text-[12px] leading-relaxed text-muted">
        MISRA Compliance:2020'ye göre uygunluk beyanı için: Guideline Enforcement Plan (hangi kural hangi araçla), Guideline Re-categorization Plan,
        onaylı sapma kayıtları (esqa-deviation yorumları / triage gerekçeleri) ve Guideline Compliance Summary gerekir. "Manuel" kurallar karar verilemez
        (undecidable) veya Directive niteliğindedir ve kod incelemesiyle değerlendirilmelidir.
      </p>
    </div>
  );
}

export default function Standards() {
  const { rid, result: run, isLoading, error } = useRun();
  const [tab, setTab] = useState<"standards" | "misra">("standards");
  const [sp] = useSearchParams();
  const [sel, setSel] = useState<string | null>(sp.get("std"));
  const [open, setOpen] = useState<Finding | null>(null);
  if (isLoading) return <Loading />;
  if (error) return <ErrorBox error={error} />;
  if (!run) return <Empty text="Analiz yok" />;
  const c = run.compliance;
  const std = c.standards.find((s) => s.id === sel) ?? c.standards[0];
  return (
    <div className="space-y-4">
      <PageHeader title="Standart Uyumu" subtitle="MISRA C, CERT C, CWE, ISO/IEC 12207 & 25010, EN 50716, EN 50126, IEC 61508, AQAP-2210, IEC 62443 – otomatik kontroller ve manuel inceleme kayıtları" />
      <Notice tone="warn">{c.disclaimer}</Notice>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
        <Kpi label="Genel uyum skoru" value={pct(c.overall_pct)} />
        <Kpi label="Geçen kontrol" value={<span className="text-ok">{num(c.passed_checks)}</span>} />
        <Kpi label="Başarısız kontrol" value={<span className={c.failed_checks ? "text-bad" : ""}>{num(c.failed_checks)}</span>} />
        <Kpi label="Manuel inceleme bekleyen" value={num(c.manual_pending)} />
        <Kpi label="MISRA kural uyumu" value={pct(c.misra.compliance_pct)} sub={`M:${c.misra.mandatory_violations} R:${c.misra.required_violations} A:${c.misra.advisory_violations} ihlal`} />
      </div>
      <Card bodyClass="p-0">
        <div className="px-4 pt-2">
          <Tabs value={tab} onChange={setTab} tabs={[
            { key: "standards", label: "Standartlar ve kontroller", count: c.standards.length },
            { key: "misra", label: "MISRA C:2012 kural matrisi", count: c.misra.total_rules },
          ]} />
        </div>
        {tab === "standards" ? (
          <div className="grid grid-cols-1 gap-4 p-4 xl:grid-cols-[320px_1fr]">
            <ul className="space-y-1">
              {c.standards.map((s) => (
                <li key={s.id}>
                  <button onClick={() => setSel(s.id)} className={`w-full rounded-lg border px-3 py-2.5 text-left transition-colors ${std.id === s.id ? "border-accent bg-accent/10" : "border-transparent hover:bg-surface-2"}`}>
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-[13px] font-medium text-ink">{s.name}</span>
                      <StatusBadge status={s.status} />
                    </div>
                    <div className="mt-1.5 flex items-center gap-2">
                      <Meter value={s.score_pct ?? 0} color={SERIES[0]} height={5} />
                      <span className="w-10 shrink-0 text-right text-[11.5px] text-muted">{s.score_pct === null ? "–" : pct(s.score_pct, 0)}</span>
                    </div>
                    <div className="mt-1 text-[11px] text-muted">{AUTOMATION_TR[s.automation] ?? s.automation} · {s.checks.length} kontrol{s.counts.manual ? ` · ${s.counts.manual} manuel` : ""}</div>
                  </button>
                </li>
              ))}
            </ul>
            {std && <StandardDetail std={std} rid={rid!} onOpen={setOpen} />}
          </div>
        ) : <MisraMatrix misra={c.misra} />}
      </Card>
      <FindingDrawer finding={open} onClose={() => setOpen(null)} />
    </div>
  );
}

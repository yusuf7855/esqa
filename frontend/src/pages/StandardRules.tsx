import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { ExternalLink } from "lucide-react";
import { api, type ComplianceCheck, type Finding, type MisraRule, type RuleItem, type RuleStandard } from "../lib/api";
import { useProjectId, useRun, useRunLink } from "../lib/hooks";
import { STATUS_COLOR, STATUS_TR, TRIAGE_TR, cweUrl, date, num } from "../lib/format";
import { Card, Empty, ErrorBox, Loading, Notice, PageHeader, StatusBadge, Tabs } from "../components/ui";
import { FindingDrawer, FindingTable } from "../components/Findings";

const CAT_TR: Record<string, string> = { Mandatory: "Zorunlu", Required: "Gerekli", Advisory: "Tavsiye", Disapplied: "Uygulanmıyor" };
const CAT_HELP: Record<string, string> = {
  Mandatory: "Hiçbir koşulda ihlal edilemez; sapma kaydı da yazılamaz.",
  Required: "Uyulması gerekir; ancak gerekçeli ve onaylı bir sapma (deviation) kaydıyla ihlal edilebilir.",
  Advisory: "Tavsiyedir; uyulmazsa da kayıt tutulması iyi uygulamadır. Proje GRP ile tamamen kapsam dışı bırakabilir.",
  Disapplied: "Projenin GRP'si (Guideline Re-categorization Plan) bu kuralı kapsam dışı bırakmış.",
};
const TUR_TR: Record<string, string> = { kural: "Kural", oneri: "Öneri", yonerge: "Yönerge" };
const OTO_TR: Record<string, string> = { tam: "Otomatik denetlenebilir", kismi: "Kısmen otomatik", yok: "Elle kanıt gerekir" };
const DISMISSED = new Set(["false_positive", "accepted_risk", "wont_fix"]);
const SHORT: Record<string, string> = {
  "MISRA-C:2012": "MISRA C", "CERT-C": "CERT C", CWE: "CWE", "ISO-IEC-12207": "ISO/IEC 12207", "ISO-IEC-25010": "ISO/IEC 25010",
  "EN-50716": "EN 50716", "EN-50126": "EN 50126", "IEC-61508": "IEC 61508", "AQAP-2210": "AQAP-2210", "IEC-62443": "IEC 62443",
};

/** "2026-12-16" -> "16.12.2026" (a calendar date, no time zone shift) */
const day = (iso: string) => (/^\d{4}-\d{2}-\d{2}$/.test(iso) ? iso.split("-").reverse().join(".") : iso);
const itemLabel = (kind: string, id: string) => (kind === "misra" ? (id.startsWith("Dir ") ? id : `Rule ${id}`) : kind === "cwe" ? `CWE-${id}` : id);

/** Does a finding belong to a rule of a code standard? */
function matches(kind: string, id: string, f: Finding): boolean {
  if (kind === "misra") return (f.standards?.["MISRA C:2012"] ?? []).some((r) => r.replace(/^Rule\s+/, "") === id);
  if (kind === "cert") return (f.standards?.["CERT C"] ?? []).some((r) => r.toUpperCase() === id.toUpperCase());
  if (kind === "cwe") return (f.cwe ?? []).includes(Number(id));
  return false;
}
const isDecided = (f: Finding) => f.suppressed || DISMISSED.has(f.triage);

function Badge({ children, tone = "muted", title }: { children: ReactNode; tone?: "bad" | "warn" | "muted" | "accent" | "violet"; title?: string }) {
  const c = { bad: "text-bad border-bad/40", warn: "text-warn border-warn/40", muted: "text-ink-2 border-line-strong",
    accent: "text-accent border-accent/40", violet: "text-[#a371f7] border-[#a371f7]/40" }[tone];
  return <span title={title} className={`inline-flex items-center rounded-md border px-1.5 py-0.5 text-[11px] font-semibold ${c}`}>{children}</span>;
}

function CatBadge({ cat, from }: { cat: string; from?: string }) {
  const tone = ({ Mandatory: "bad", Required: "warn", Advisory: "muted", Disapplied: "muted" } as const)[cat as "Mandatory"] ?? "muted";
  return (
    <Badge tone={tone} title={from && from !== cat ? `GRP ile değişti: ${from} → ${cat}` : CAT_HELP[cat]}>
      {from && from !== cat ? `${CAT_TR[from] ?? from} → ` : ""}{CAT_TR[cat] ?? cat}
    </Badge>
  );
}

function Code({ text, tone }: { text: string; tone: "bad" | "ok" }) {
  return (
    <div className={`overflow-x-auto rounded-lg border ${tone === "bad" ? "border-bad/40" : "border-ok/40"} bg-page`}>
      <div className={`border-b px-3 py-1 text-[11px] font-semibold uppercase tracking-wider ${tone === "bad"
        ? "border-bad/30 text-bad" : "border-ok/30 text-ok"}`}>{tone === "bad" ? "Kurala aykırı / zayıf" : "Kurala uygun / düzeltilmiş"}</div>
      <pre className="mono px-3 py-2 text-[12.5px] leading-relaxed text-ink">{text}</pre>
    </div>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div>
      <h3 className="mb-1.5 text-[12px] font-semibold uppercase tracking-wider text-muted">{title}</h3>
      {children}
    </div>
  );
}

function Kpis({ items }: { items: Array<{ label: string; value: ReactNode; color?: string; title?: string }> }) {
  return (
    <div className={`grid gap-3 ${items.length === 3 ? "grid-cols-3" : "grid-cols-2"}`}>
      {items.map((k) => (
        <div key={k.label} className="rounded-lg border border-line p-3" title={k.title}>
          <div className="text-[12px] text-muted">{k.label}</div>
          <div className="mt-1 text-[15px] font-semibold" style={k.color ? { color: k.color } : undefined}>{k.value}</div>
        </div>
      ))}
    </div>
  );
}

/** Findings of one rule split into "decisions" (suppressed / deviated / dismissed with a reason) and open violations. */
function RuleFindings({ items, statusLabel, statusColor, onOpen }: {
  items: Finding[]; statusLabel?: string; statusColor?: string; onOpen: (f: Finding) => void;
}) {
  const pid = useProjectId();
  const tri = useQuery({ queryKey: ["triage-history", pid], queryFn: () => api.triageHistory(pid) });
  const decided = items.filter(isDecided);
  const active = items.filter((f) => !isDecided(f));
  const current = (tri.data as { current?: Record<string, { comment?: string | null; author?: string | null; updated_at?: string | null }> } | undefined)?.current ?? {};
  return (
    <>
      <Kpis items={[
        ...(statusLabel ? [{ label: "Durum", value: statusLabel, color: statusColor }] : []),
        { label: "Açık ihlal / bulgu", value: num(active.length), color: active.length ? "#f85149" : undefined },
        { label: "Karar verilen bulgu", value: num(decided.length),
          title: "Sapma, bastırma ya da değerlendirmeyle (kabul edilen risk, yanlış pozitif, düzeltilmeyecek) kapatılan bulgular" },
      ]} />
      <Section title={`Bulgu bazında kararlar (${num(decided.length)})`}>
        {decided.length === 0 ? <p className="text-[13px] text-muted">Bastırılmış ya da değerlendirilip kapatılmış bulgu yok.</p> : (
          <div className="overflow-hidden rounded-lg border border-line">
            <table className="tbl">
              <thead><tr><th>Konum</th><th className="w-[150px]">Karar</th><th>Gerekçe</th><th className="w-[150px]">Kim / ne zaman</th></tr></thead>
              <tbody>{decided.map((f) => {
                const t = current[f.fingerprint];
                const kind = f.suppressed ? (f.extra?.deviation ? "Sapma (deviation)" : "Bastırıldı") : TRIAGE_TR[f.triage] ?? f.triage;
                const why = f.suppressed ? f.suppression_reason : (t?.comment ?? f.triage_comment);
                return (
                  <tr key={f.fingerprint} className="cursor-pointer hover:bg-surface-2" onClick={() => onOpen(f)}>
                    <td className="mono text-[12px] text-accent">{f.location.file}{f.location.line ? `:${f.location.line}` : ""}</td>
                    <td className="text-[12.5px] text-ink">{kind}</td>
                    <td className="text-[12.5px] text-ink-2">{why || <span className="text-bad">gerekçe yazılmamış</span>}</td>
                    <td className="text-[12px] text-muted">{f.suppressed ? "kaynak kod / esqa.yml"
                      : [t?.author, t?.updated_at ? date(t.updated_at) : null].filter(Boolean).join(" · ") || "–"}</td>
                  </tr>
                );
              })}</tbody>
            </table>
          </div>
        )}
      </Section>
      <Section title={`Açık ihlaller / bulgular (${num(active.length)})`}>
        {active.length === 0 ? <p className="text-[13px] text-muted">Bu analizde açık bulgu yok.</p> : (
          <div className="overflow-hidden rounded-lg border border-line"><FindingTable items={active} onOpen={onOpen} compact /></div>
        )}
      </Section>
    </>
  );
}

function MisraExtras({ it, row }: { it: RuleItem; row: MisraRule | undefined }) {
  const cat = it.kategori ?? "Required";
  return (
    <>
      <Section title="Kategori ve denetim">
        <ul className="space-y-1 text-[13px] text-ink-2">
          <li><b className="text-ink">{CAT_TR[cat]} ({cat}):</b> {CAT_HELP[cat]}</li>
          {row?.original_category && row.original_category !== row.category && (
            <li><b className="text-ink">Bu projede:</b> GRP ile {CAT_TR[row.original_category]} → <b>{CAT_TR[row.category]}</b> yapılmış (esqa.yml → misra.recategorization).</li>
          )}
          <li><b className="text-ink">Denetleyen:</b> {it.denetleyen ? `${it.denetleyen} (otomatik)`
            : "Otomatik denetlenmiyor; kod incelemesiyle değerlendirilmeli (Standartlar → MISRA matrisinde “Manuel”)."}</li>
        </ul>
      </Section>
      <Section title="Proje kararı (esqa.yml → misra.notes)">
        {row?.note ? (
          <div className="rounded-lg border border-[#a371f7]/40 bg-[#a371f7]/10 p-3">
            <p className="whitespace-pre-line text-[13.5px] leading-relaxed text-ink">{row.note.note}</p>
            {(row.note.approved_by || row.note.date) && (
              <p className="mt-1.5 text-[12px] text-muted">{[row.note.approved_by && `Onaylayan: ${row.note.approved_by}`,
                row.note.date && `Tarih: ${day(row.note.date)}`].filter(Boolean).join(" · ")}</p>
            )}
            {row.violations > 0 && (
              <p className="mt-2 text-[12px] leading-relaxed text-ink-2">
                Not, bulguları kendiliğinden kapatmaz. Bu karar kapsamındaki ihlaller için kaynak koda
                <span className="mono"> /* esqa-deviation({it.id}): gerekçe */</span> yorumu yazın ya da bulguyu açıp
                değerlendirmesini “Kabul edilen risk” yapın; o zaman “Bulgu bazında kararlar” listesine geçer.
              </p>
            )}
          </div>
        ) : (
          <p className="text-[13px] text-muted">
            Bu kural için yazılmış bir proje kararı yok. Eklemek için esqa.yml'ye yazıp yeniden analiz edin:
            <code className="mono mt-1 block whitespace-pre rounded bg-page px-2 py-1 text-[12px] text-ink-2">{`misra:\n  notes:\n    "${it.id}":\n      note: "Kurala nasıl uyulduğu ya da sapmanın gerekçesi"\n      approved_by: "Ad Soyad"\n      date: "${new Date().toISOString().slice(0, 10)}"`}</code>
          </p>
        )}
      </Section>
    </>
  );
}

function ProcessChecks({ std, it, checks }: { std: RuleStandard; it: RuleItem; checks: ComplianceCheck[] | null }) {
  const pid = useProjectId();
  const link = useRunLink();
  const ids = it.esqa ?? [];
  return (
    <Section title="esqa'daki kontroller">
      {ids.length === 0 ? <p className="text-[13px] text-muted">Bu madde için otomatik kontrol yok; kanıtı proje belgeleri ve kayıtlarıyla sunulur.</p> : (
        <div className="space-y-2">
          {ids.map((cid) => {
            const c = checks?.find((x) => x.id === cid);
            return (
              <div key={cid} className="rounded-lg border border-line p-3">
                <div className="flex flex-wrap items-center gap-2">
                  {c ? <StatusBadge status={c.status} /> : <Badge>analiz yok</Badge>}
                  <span className="text-[13px] font-medium text-ink">{c?.title ?? cid}</span>
                </div>
                {c && <p className="mt-1 text-[12px] text-muted">{c.clause !== "-" ? `${c.clause} · ` : ""}{c.evidence}</p>}
                {c?.review && <p className="mt-1 text-[12px] text-ink-2">Kayıtlı inceleme: <b>{STATUS_TR[c.review.status]}</b> · {c.review.reviewer} · {date(c.review.date)}{c.review.comment ? ` – ${c.review.comment}` : ""}</p>}
              </div>
            );
          })}
          <Link className="inline-block text-[12.5px] text-accent hover:underline" to={link(`/p/${pid}/standards`, { std: std.id })}>
            Standartlar sayfasında aç (manuel inceleme kaydı oradan girilir) →
          </Link>
        </div>
      )}
      {it.esqa_not && <p className="mt-2 text-[12.5px] text-ink-2">{it.esqa_not}</p>}
    </Section>
  );
}

function ItemDetail({ std, it, row, findings, checks, hasRun }: {
  std: RuleStandard; it: RuleItem; row: MisraRule | undefined; findings: Finding[] | null; checks: ComplianceCheck[] | null; hasRun: boolean;
}) {
  const [open, setOpen] = useState<Finding | null>(null);
  const k = std.kind;
  const mine = useMemo(() => (findings ?? []).filter((f) => !f.third_party && matches(k, it.id, f)), [findings, k, it.id]);
  const group = std.groups.find((g) => g.id === it.grup)?.baslik;
  return (
    <div className="space-y-5">
      <div>
        <div className="mb-2 flex flex-wrap items-center gap-2">
          {k === "process"
            ? (it.madde && <span className="mono text-[18px] font-semibold text-ink">{it.madde}</span>)
            : <span className="mono text-[20px] font-semibold text-ink">{itemLabel(k, it.id)}</span>}
          {k === "misra" && <CatBadge cat={row?.category ?? it.kategori ?? ""} from={row?.original_category ?? it.kategori ?? undefined} />}
          {it.tur && k !== "misra" && <Badge tone={it.tur === "kural" ? "warn" : "muted"}>{TUR_TR[it.tur] ?? it.tur}</Badge>}
          {it.top25 && <Badge tone="bad" title="CWE Top 25 (2024) en tehlikeli yazılım zayıflıkları listesinde">Top 25</Badge>}
          {it.otomatik && <Badge tone={it.otomatik === "tam" ? "accent" : "muted"}>{OTO_TR[it.otomatik] ?? it.otomatik}</Badge>}
          {it.dogrula && <Badge tone="warn" title="Madde numarası ve ayrıntı resmî belgeyle karşılaştırılmalı">Resmî belgeyle doğrula</Badge>}
          {row && <StatusBadge status={row.status} />}
        </div>
        {it.resmi_ad && <p className="mb-1 text-[12.5px] text-muted">MITRE adı: <span className="text-ink-2">{it.resmi_ad}</span></p>}
        <p className={k === "process" ? "text-[18px] font-semibold leading-snug text-ink" : "text-[15px] leading-relaxed text-ink"}>{it.baslik}</p>
        <p className="mt-1 text-[12px] text-muted">{group}</p>
      </div>

      {it.ozet && <Section title={k === "process" ? "Ne istiyor?" : "Nedir?"}><p className="text-[13.5px] leading-relaxed text-ink-2">{it.ozet}</p></Section>}
      {it.neden && <Section title="Neden var?"><p className="text-[13.5px] leading-relaxed text-ink-2">{it.neden}</p></Section>}
      {it.kanit && <Section title="Nasıl kanıtlanır?"><p className="text-[13.5px] leading-relaxed text-ink-2">{it.kanit}</p></Section>}
      {(it.kotu || it.iyi) && (
        <Section title="Örnek">
          <div className={`grid gap-3 ${it.kotu && it.iyi ? "lg:grid-cols-2" : ""}`}>
            {it.kotu && <Code text={it.kotu} tone="bad" />}
            {it.iyi && <Code text={it.iyi} tone="ok" />}
          </div>
        </Section>
      )}
      {it.ipucu && <Notice tone="info">{it.ipucu}</Notice>}

      {k === "misra" && <MisraExtras it={it} row={row} />}
      {(k === "cert" || k === "cwe") && (
        <Section title="Denetim">
          <p className="text-[13px] text-ink-2">{it.denetleyen
            ? <>esqa bu {k === "cwe" ? "zayıflığa" : "kurala"} bulgu eşleyebilir: <b className="text-ink">{it.denetleyen}</b>.</>
            : <>esqa bu {k === "cwe" ? "zayıflığı" : "kuralı"} doğrudan denetlemiyor; kod incelemesi ya da başka bir araçla değerlendirilmeli.</>}
            {k === "cwe" && <> <a className="inline-flex items-center gap-1 text-accent hover:underline" href={cweUrl(Number(it.id))} target="_blank" rel="noreferrer">MITRE sayfası<ExternalLink size={11} /></a></>}
          </p>
        </Section>
      )}
      {k === "process" && <ProcessChecks std={std} it={it} checks={checks} />}

      {k !== "process" && (hasRun && findings ? (
        <RuleFindings items={mine} onOpen={setOpen}
          statusLabel={row ? STATUS_TR[row.status] ?? row.status : undefined} statusColor={row ? STATUS_COLOR[row.status] : undefined} />
      ) : !hasRun ? <p className="text-[13px] text-muted">Bu projede henüz analiz yok; durum analizden sonra görünür.</p> : <Loading />)}

      <p className="border-t border-line pt-3 text-[11.5px] leading-relaxed text-muted">
        Açıklamalar esqa'nın kendi ifadesidir, standardın resmî metni değildir{k === "cwe" ? " (MITRE adları CWE'nin resmî adlarıdır)" : ""}.
        Resmî metin ve ayrıntı {std.edition ? `${std.edition} belgesinde` : "standardın kendi belgesinde"} aynı numarayla bulunur.
      </p>
      <FindingDrawer finding={open} onClose={() => setOpen(null)} />
    </div>
  );
}

export default function StandardRules() {
  const { rid, result: run, isLoading, error } = useRun();
  const ref = useQuery({ queryKey: ["rules-reference"], queryFn: api.rules, staleTime: Infinity });
  const all = useQuery({
    queryKey: ["findings", rid, "all-for-rules"], enabled: !!rid,
    queryFn: () => api.findings(rid!, { state: "all", limit: 5000, facets: false, sort: "file" }),
  });
  const [sp, setSp] = useSearchParams();
  const [q, setQ] = useState("");
  const [grp, setGrp] = useState("");
  const [flt, setFlt] = useState("");
  const listRef = useRef<HTMLDivElement>(null);
  const stds = ref.data?.standards ?? [];
  const std = stds.find((s) => s.id === sp.get("std")) ?? stds[0];
  const selRule = sp.get("rule");
  const rows = useMemo(() => new Map((run?.compliance?.misra?.rules ?? []).map((r) => [r.rule, r])), [run]);
  const findings = all.data?.items ?? null;
  const counts = useMemo(() => {
    const m = new Map<string, { open: number; decided: number }>();
    if (!std || std.kind === "process" || !findings) return m;
    for (const it of std.items) {
      let o = 0, d = 0;
      for (const f of findings) if (!f.third_party && matches(std.kind, it.id, f)) { if (isDecided(f)) d++; else o++; }
      if (o || d) m.set(it.id, { open: o, decided: d });
    }
    return m;
  }, [std, findings]);
  const checks = useMemo(() => run?.compliance?.standards?.find((s) => s.id === std?.id)?.checks ?? null, [run, std]);
  const list = useMemo(() => (std?.items ?? []).filter((it) => {
    const ql = q.toLowerCase().replace(/^(rule|cwe-?)\s*/, "");
    const c = counts.get(it.id);
    const row = rows.get(it.id);
    const okF = !flt || (flt === "open" ? !!c?.open : flt === "decided" ? !!(c?.decided || row?.note || (row?.original_category && row.original_category !== row.category))
      : flt === "checked" ? !!(it.denetleyen || it.esqa?.length) : flt === "top25" ? !!it.top25 : flt === "dogrula" ? !!it.dogrula : true);
    return (!grp || it.grup === grp) && okF
      && (!ql || `${it.id} ${it.baslik ?? ""} ${it.resmi_ad ?? ""} ${it.ozet ?? ""} ${it.neden ?? ""}`.toLowerCase().includes(ql));
  }), [std, q, grp, flt, counts, rows]);
  useEffect(() => {
    const box = listRef.current;
    const el = box?.querySelector<HTMLElement>(`[data-rule="${CSS.escape(selRule ?? "")}"]`);
    if (box && el) box.scrollTop = el.offsetTop - box.clientHeight / 2;   // scroll the list only, not the page
  }, [selRule, std?.id, ref.data, isLoading]);
  if (isLoading || ref.isLoading) return <Loading />;
  if (error) return <ErrorBox error={error} />;
  if (ref.error) return <ErrorBox error={ref.error} />;
  if (!std) return <Empty text="Standart kataloğu boş" />;
  const sel = std.items.find((r) => r.id === selRule) ?? list[0];
  const setParam = (kv: Record<string, string | null>) => {
    const n = new URLSearchParams(sp);
    for (const [k, v] of Object.entries(kv)) { if (v === null) n.delete(k); else n.set(k, v); }
    setSp(n, { replace: true });
  };
  const k = std.kind;
  let lastG = "";
  return (
    <div className="space-y-4">
      <PageHeader title="Standart Kuralları"
        subtitle="Projenin uyması gereken standartların kural ve maddeleri: Türkçe açıklama, gerekçe, örnek, esqa'nın denetimi ve bu projedeki durum ile alınan kararlar" />
      <Tabs wrap tabs={stds.map((s) => ({ key: s.id, label: SHORT[s.id] ?? s.name, count: s.items.length }))} value={std.id}
        onChange={(id) => { setGrp(""); setFlt(""); setQ(""); setParam({ std: id, rule: null }); }} />
      <div className="rounded-lg border border-line bg-surface p-3 text-[13px] leading-relaxed text-ink-2">
        <b className="text-ink">{std.name}</b>{std.edition ? <span className="text-muted"> · {std.edition}</span> : null}
        <p className="mt-1">{std.tanim || std.scope}</p>
      </div>
      {std.items.length === 0 ? <Empty text="Bu standardın madde açıklamaları henüz eklenmedi." /> : (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-[400px_1fr]">
          <Card bodyClass="p-0">
            <div className="space-y-2 border-b border-line p-3">
              <input className="input" value={q} onChange={(e) => setQ(e.target.value)}
                placeholder={k === "cwe" ? "Ara: 787, taşma, NULL…" : k === "process" ? "Ara: doğrulama, test, SIL…" : "Ara: numara ya da kelime…"} />
              <div className="flex gap-2">
                <select className="input" value={grp} onChange={(e) => setGrp(e.target.value)}>
                  <option value="">Tüm bölümler</option>
                  {std.groups.map((g) => <option key={g.id} value={g.id}>{g.baslik}</option>)}
                </select>
                <select className="input" value={flt} onChange={(e) => setFlt(e.target.value)}>
                  <option value="">Hepsi</option>
                  {k !== "process" && <option value="open" disabled={!run}>Açık bulgusu olanlar</option>}
                  {k !== "process" && <option value="decided" disabled={!run}>Kararı olanlar</option>}
                  <option value="checked">esqa'nın denetledikleri</option>
                  {k === "cwe" && <option value="top25">CWE Top 25</option>}
                  {k === "process" && <option value="dogrula">Resmî belgeyle doğrulanacaklar</option>}
                </select>
              </div>
              <div className="text-[12px] text-muted">{num(list.length)} / {num(std.items.length)} madde</div>
            </div>
            <div ref={listRef} className="relative max-h-[calc(100vh-330px)] overflow-y-auto">
              {list.length === 0 && <Empty small text="Eşleşen madde yok" />}
              {list.map((it) => {
                const c = counts.get(it.id);
                const row = k === "misra" ? rows.get(it.id) : undefined;
                const head = it.grup !== lastG ? (lastG = it.grup ?? "", std.groups.find((g) => g.id === it.grup)?.baslik ?? it.grup) : null;
                const chk = k === "process" && checks ? (it.esqa ?? []).map((id) => checks.find((x) => x.id === id)?.status).filter(Boolean) : [];
                const pstat = chk.includes("fail") ? "fail" : chk.includes("warning") ? "warning" : chk.includes("manual") ? "manual" : chk.length ? "pass" : null;
                const dot = row ? STATUS_COLOR[row.status] : c?.open ? "#f85149" : pstat ? STATUS_COLOR[pstat] : null;
                return (
                  <div key={it.id}>
                    {head && <div className="sticky top-0 z-[1] border-b border-line bg-surface-2 px-3 py-1 text-[11px] font-semibold uppercase tracking-wider text-muted">{head}</div>}
                    <button data-rule={it.id} onClick={() => setParam({ rule: it.id })}
                      className={`flex w-full items-start gap-2 border-b border-line px-3 py-2 text-left hover:bg-surface-2 ${sel?.id === it.id ? "bg-accent-strong/15 shadow-[inset_2px_0_0_#338ced]" : ""}`}>
                      {k !== "process" && <span className="mono w-[70px] shrink-0 pt-0.5 text-[12px] font-semibold text-ink">{k === "cwe" ? `CWE-${it.id}` : it.id}</span>}
                      <span className="min-w-0 flex-1">
                        {k === "process" && it.madde && <span className="mono mr-1.5 text-[11.5px] font-semibold text-ink">{it.madde}</span>}
                        <span className={`line-clamp-2 text-[12.5px] leading-snug ${k === "process" ? "inline text-ink" : "text-ink-2"}`}>{it.baslik}</span>
                        <span className="mt-1 flex flex-wrap items-center gap-1.5">
                          {k === "misra" && <CatBadge cat={row?.category ?? it.kategori ?? ""} from={row?.original_category ?? it.kategori ?? undefined} />}
                          {k === "cert" && it.tur && <Badge tone={it.tur === "kural" ? "warn" : "muted"}>{TUR_TR[it.tur] ?? it.tur}</Badge>}
                          {it.top25 && <Badge tone="bad">Top 25</Badge>}
                          {k === "process" && it.otomatik && <Badge tone={it.otomatik === "tam" ? "accent" : "muted"}>{OTO_TR[it.otomatik]}</Badge>}
                          {c?.open ? <span className="text-[11px] font-semibold text-bad">{num(c.open)} açık</span> : null}
                          {c?.decided ? <span className="text-[11px] text-[#a371f7]">{num(c.decided)} karar</span> : null}
                          {row?.note && <span className="text-[11px] text-[#a371f7]">karar notu</span>}
                        </span>
                      </span>
                      {dot && <span className="mt-1 h-2 w-2 shrink-0 rounded-full" style={{ background: dot }} />}
                    </button>
                  </div>
                );
              })}
            </div>
          </Card>
          <Card>{sel
            ? <ItemDetail key={`${std.id}:${sel.id}`} std={std} it={sel} row={k === "misra" ? rows.get(sel.id) : undefined}
                findings={findings} checks={checks} hasRun={!!rid} />
            : <Empty text="Madde seçin" />}</Card>
        </div>
      )}
      {ref.data?.disclaimer && <p className="text-[12px] leading-relaxed text-muted">{ref.data.disclaimer}</p>}
    </div>
  );
}

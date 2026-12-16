import { useEffect, useMemo, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { api, type Finding, type MisraReference, type MisraRule } from "../lib/api";
import { useProjectId, useRun } from "../lib/hooks";
import { STATUS_COLOR, STATUS_TR, TRIAGE_TR, date, num } from "../lib/format";
import { Card, Empty, ErrorBox, Loading, Notice, PageHeader, StatusBadge } from "../components/ui";
import { FindingDrawer, FindingTable } from "../components/Findings";

const CAT_TR: Record<string, string> = { Mandatory: "Zorunlu", Required: "Gerekli", Advisory: "Tavsiye", Disapplied: "Uygulanmıyor" };
const CAT_HELP: Record<string, string> = {
  Mandatory: "Hiçbir koşulda ihlal edilemez; sapma kaydı da yazılamaz.",
  Required: "Uyulması gerekir; ancak gerekçeli ve onaylı bir sapma (deviation) kaydıyla ihlal edilebilir.",
  Advisory: "Tavsiyedir; uyulmazsa da kayıt tutulması iyi uygulamadır. Proje GRP ile tamamen kapsam dışı bırakabilir.",
  Disapplied: "Projenin GRP'si (Guideline Re-categorization Plan) bu kuralı kapsam dışı bırakmış.",
};
const CHAPTER_TR: Record<string, string> = {
  Dir: "Yönergeler (Directive)", "1": "Standart C ortamı", "2": "Kullanılmayan kod", "3": "Yorumlar", "4": "Karakter kümeleri",
  "5": "Tanımlayıcılar", "6": "Tipler", "7": "Sabitler", "8": "Bildirim ve tanımlar", "9": "Başlatma", "10": "Temel tip modeli",
  "11": "İşaretçi dönüşümleri", "12": "İfadeler", "13": "Yan etkiler", "14": "Döngü ve koşul ifadeleri", "15": "Kontrol akışı",
  "16": "switch", "17": "Fonksiyonlar", "18": "İşaretçiler ve diziler", "19": "Çakışan bellek", "20": "Ön işlemci",
  "21": "Standart kütüphane", "22": "Kaynaklar",
};
const chapter = (rule: string) => (rule.startsWith("Dir ") ? "Dir" : rule.split(".")[0]);
/** "2026-12-16" -> "16.12.2026" (a calendar date, no time zone shift) */
const day = (iso: string) => (/^\d{4}-\d{2}-\d{2}$/.test(iso) ? iso.split("-").reverse().join(".") : iso);
const label = (rule: string) => (rule.startsWith("Dir ") ? rule : `Rule ${rule}`);

function CatBadge({ cat, from }: { cat: string; from?: string }) {
  const color = { Mandatory: "text-bad border-bad/40", Required: "text-warn border-warn/40", Advisory: "text-ink-2 border-line-strong",
    Disapplied: "text-muted border-line" }[cat] ?? "text-ink-2 border-line";
  return (
    <span className={`inline-flex items-center rounded-md border px-1.5 py-0.5 text-[11px] font-semibold ${color}`}
      title={from && from !== cat ? `GRP ile değişti: ${from} → ${cat}` : CAT_HELP[cat]}>
      {from && from !== cat ? `${CAT_TR[from] ?? from} → ` : ""}{CAT_TR[cat] ?? cat}
    </span>
  );
}

function Code({ text, tone }: { text: string; tone: "bad" | "ok" }) {
  return (
    <div className={`overflow-x-auto rounded-lg border ${tone === "bad" ? "border-bad/40" : "border-ok/40"} bg-page`}>
      <div className={`border-b px-3 py-1 text-[11px] font-semibold uppercase tracking-wider ${tone === "bad"
        ? "border-bad/30 text-bad" : "border-ok/30 text-ok"}`}>{tone === "bad" ? "Kurala aykırı" : "Kurala uygun"}</div>
      <pre className="mono px-3 py-2 text-[12.5px] leading-relaxed text-ink">{text}</pre>
    </div>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div>
      <h3 className="mb-1.5 text-[12px] font-semibold uppercase tracking-wider text-muted">{title}</h3>
      {children}
    </div>
  );
}

function RuleFindings({ rid, row, onOpen }: { rid: string; row: MisraRule; onOpen: (f: Finding) => void }) {
  const rule = row.rule;
  const pid = useProjectId();
  const q = useQuery({
    queryKey: ["findings", rid, "misra", rule],
    queryFn: () => api.findings(rid, { misra: rule, state: "all", limit: 1000, facets: false, sort: "file" }),
  });
  const tri = useQuery({ queryKey: ["triage-history", pid], queryFn: () => api.triageHistory(pid) });
  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorBox error={q.error} />;
  const items = (q.data?.items ?? []).filter((f) => !f.third_party);
  const dismissed = new Set(["false_positive", "accepted_risk", "wont_fix"]);
  const decided = items.filter((f) => f.suppressed || dismissed.has(f.triage));
  const active = items.filter((f) => !f.suppressed && !dismissed.has(f.triage));
  const current = (tri.data as { current?: Record<string, { comment?: string | null; author?: string | null; updated_at?: string | null }> } | undefined)?.current ?? {};
  return (
    <>
      <div className="grid grid-cols-3 gap-3">
        <div className="rounded-lg border border-line p-3"><div className="text-[12px] text-muted">Durum</div>
          <div className="mt-1 text-[15px] font-semibold" style={{ color: STATUS_COLOR[row.status] }}>{STATUS_TR[row.status] ?? row.status}</div></div>
        <div className="rounded-lg border border-line p-3"><div className="text-[12px] text-muted">Açık ihlal</div>
          <div className={`mt-1 text-[15px] font-semibold ${active.length ? "text-bad" : "text-ink"}`}>{num(active.length)}</div></div>
        <div className="rounded-lg border border-line p-3" title="Sapma, bastırma ya da değerlendirmeyle (kabul edilen risk, yanlış pozitif, düzeltilmeyecek) kapatılan bulgular">
          <div className="text-[12px] text-muted">Karar verilen bulgu</div>
          <div className="mt-1 text-[15px] font-semibold text-ink">{num(decided.length)}</div></div>
      </div>
      <Section title={`Bulgu bazında kararlar (${num(decided.length)})`}>
        {decided.length === 0 ? <p className="text-[13px] text-muted">Bu kural için bastırılmış ya da değerlendirilip kapatılmış bulgu yok.</p> : (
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
                    <td className="text-[12px] text-muted">{f.suppressed ? "kaynak kod / esqa.yml" : [t?.author, t?.updated_at ? date(t.updated_at) : null].filter(Boolean).join(" · ") || "–"}</td>
                  </tr>
                );
              })}</tbody>
            </table>
          </div>
        )}
      </Section>
      <Section title={`Açık ihlaller (${num(active.length)})`}>
        {active.length === 0 ? <p className="text-[13px] text-muted">Bu analizde bu kurala ait açık ihlal yok.</p> : (
          <div className="overflow-hidden rounded-lg border border-line"><FindingTable items={active} onOpen={onOpen} compact /></div>
        )}
      </Section>
    </>
  );
}

function RuleDetail({ r, row, rid }: { r: MisraReference; row: MisraRule | undefined; rid: string | null }) {
  const [open, setOpen] = useState<Finding | null>(null);
  const cat = row?.category ?? r.category;
  return (
    <div className="space-y-5">
      <div>
        <div className="mb-2 flex flex-wrap items-center gap-2">
          <span className="mono text-[20px] font-semibold text-ink">{label(r.rule)}</span>
          <CatBadge cat={cat} from={row?.original_category ?? r.category} />
          {row && <StatusBadge status={row.status} />}
        </div>
        <p className="text-[15px] leading-relaxed text-ink">{r.ozet}</p>
        <p className="mt-1 text-[12px] text-muted">{CHAPTER_TR[chapter(r.rule)]} · {r.directive ? "Yönerge (Directive): koda ek olarak süreç/belge ister" : "Kural (Rule): koda bakılarak denetlenebilir"}</p>
      </div>

      <Section title="Neden var?"><p className="text-[13.5px] leading-relaxed text-ink-2">{r.neden}</p></Section>

      {(r.kotu || r.iyi) && (
        <Section title="Örnek">
          <div className={`grid gap-3 ${r.kotu && r.iyi ? "lg:grid-cols-2" : ""}`}>
            {r.kotu && <Code text={r.kotu} tone="bad" />}
            {r.iyi && <Code text={r.iyi} tone="ok" />}
          </div>
        </Section>
      )}
      {r.ipucu && <Notice tone="info">{r.ipucu}</Notice>}

      <Section title="Kategori ve denetim">
        <ul className="space-y-1 text-[13px] text-ink-2">
          <li><b className="text-ink">{CAT_TR[r.category]} ({r.category}):</b> {CAT_HELP[r.category]}</li>
          {row?.original_category && row.original_category !== row.category && (
            <li><b className="text-ink">Bu projede:</b> GRP ile {CAT_TR[row.original_category]} → <b>{CAT_TR[row.category]}</b> yapılmış (esqa.yml → misra.recategorization).</li>
          )}
          <li><b className="text-ink">Denetleyen:</b> {r.checked_by
            ? `${r.checked_by} (otomatik)`
            : "Otomatik denetlenmiyor; kod incelemesiyle değerlendirilmeli (Standartlar → MISRA matrisinde “Manuel”)."}</li>
        </ul>
      </Section>

      <Section title="Proje kararı (esqa.yml → misra.notes)">
        {row?.note ? (
          <div className="rounded-lg border border-[#a371f7]/40 bg-[#a371f7]/10 p-3">
            <p className="whitespace-pre-line text-[13.5px] leading-relaxed text-ink">{row.note.note}</p>
            {(row.note.approved_by || row.note.date) && (
              <p className="mt-1.5 text-[12px] text-muted">{[row.note.approved_by && `Onaylayan: ${row.note.approved_by}`, row.note.date && `Tarih: ${day(row.note.date)}`].filter(Boolean).join(" · ")}</p>
            )}
            {row.violations > 0 && (
              <p className="mt-2 text-[12px] leading-relaxed text-ink-2">
                Not, bulguları kendiliğinden kapatmaz. Bu karar kapsamındaki ihlaller için kaynak koda
                <span className="mono"> /* esqa-deviation({r.rule}): gerekçe */</span> yorumu yazın ya da bulguyu açıp
                değerlendirmesini “Kabul edilen risk” yapın; o zaman “Bulgu bazında kararlar” listesine geçer.
              </p>
            )}
          </div>
        ) : (
          <p className="text-[13px] text-muted">
            Bu kural için yazılmış bir proje kararı yok. Eklemek için esqa.yml'ye yazıp yeniden analiz edin:
            <code className="mono mt-1 block whitespace-pre rounded bg-page px-2 py-1 text-[12px] text-ink-2">{`misra:\n  notes:\n    "${r.rule}":\n      note: "Kurala nasıl uyulduğu ya da sapmanın gerekçesi"\n      approved_by: "Ad Soyad"\n      date: "${new Date().toISOString().slice(0, 10)}"`}</code>
          </p>
        )}
      </Section>

      {rid && row ? (
        <>
          <RuleFindings rid={rid} row={row} onOpen={setOpen} />
        </>
      ) : (
        <p className="text-[13px] text-muted">Bu projede henüz analiz yok; kuralın projedeki durumu analizden sonra görünür.</p>
      )}
      <p className="border-t border-line pt-3 text-[11.5px] leading-relaxed text-muted">
        Açıklamalar esqa'nın kendi ifadesidir, MISRA'nın resmî kural metni değildir. Resmî metin ve ayrıntılı gerekçe
        MISRA C:2012 belgesinde aynı numarayla bulunur.
      </p>
      <FindingDrawer finding={open} onClose={() => setOpen(null)} />
    </div>
  );
}

export default function MisraRules() {
  const { rid, result: run, isLoading, error } = useRun();
  const ref = useQuery({ queryKey: ["misra-rules"], queryFn: api.misraRules, staleTime: Infinity });
  const [sp, setSp] = useSearchParams();
  const [q, setQ] = useState("");
  const [cat, setCat] = useState("");
  const [status, setStatus] = useState("");
  const listRef = useRef<HTMLDivElement>(null);
  const selRule = sp.get("rule");
  useEffect(() => {
    const box = listRef.current;
    const el = box?.querySelector<HTMLElement>(`[data-rule="${CSS.escape(selRule ?? "")}"]`);
    if (box && el) box.scrollTop = el.offsetTop - box.clientHeight / 2;   // scroll the list only, not the page
  }, [selRule, ref.data, isLoading]);
  const rows = useMemo(() => new Map((run?.compliance?.misra?.rules ?? []).map((r) => [r.rule, r])), [run]);
  const list = useMemo(() => (ref.data ?? []).filter((r) => {
    const row = rows.get(r.rule);
    const ql = q.toLowerCase().replace(/^rule\s*/, "");
    return (!cat || (row?.category ?? r.category) === cat) && (!status || (status === "decided"
      ? !!(row?.note || row?.deviations || (row?.original_category && row.original_category !== row.category)) : row?.status === status))
      && (!ql || `${r.rule} ${r.ozet ?? ""} ${r.summary} ${r.neden ?? ""}`.toLowerCase().includes(ql));
  }), [ref.data, rows, q, cat, status]);
  if (isLoading || ref.isLoading) return <Loading />;
  if (error) return <ErrorBox error={error} />;
  if (ref.error) return <ErrorBox error={ref.error} />;
  const selId = sp.get("rule");
  const sel = (ref.data ?? []).find((r) => r.rule === selId) ?? list[0];
  const pick = (rule: string) => { const n = new URLSearchParams(sp); n.set("rule", rule); setSp(n, { replace: true }); };
  const statuses = ["violated", "deviated", "compliant", "disapplied", "manual", "not_evaluated"];
  let lastCh = "";
  return (
    <div className="space-y-4">
      <PageHeader title="MISRA C:2012 Kuralları"
        subtitle="Tüm kurallar Türkçe açıklama, gerekçe ve örnekle; seçili analizde her kuralın durumu, ihlalleri ve projede alınan kararlar" />
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[400px_1fr]">
        <Card bodyClass="p-0">
          <div className="space-y-2 border-b border-line p-3">
            <input className="input" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Ara: 8.4, malloc, switch, işaretçi…" />
            <div className="flex gap-2">
              <select className="input" value={cat} onChange={(e) => setCat(e.target.value)}>
                <option value="">Tüm kategoriler</option>
                {["Mandatory", "Required", "Advisory", "Disapplied"].map((c) => <option key={c} value={c}>{CAT_TR[c]} ({c})</option>)}
              </select>
              <select className="input" value={status} onChange={(e) => setStatus(e.target.value)} disabled={!run}>
                <option value="">Tüm durumlar</option>
                <option value="decided">Kararı olanlar</option>
                {statuses.map((s) => <option key={s} value={s}>{STATUS_TR[s] ?? s}</option>)}
              </select>
            </div>
            <div className="text-[12px] text-muted">{num(list.length)} / {num(ref.data?.length ?? 0)} kural</div>
          </div>
          <div ref={listRef} className="relative max-h-[calc(100vh-260px)] overflow-y-auto">
            {list.length === 0 && <Empty small text="Eşleşen kural yok" />}
            {list.map((r) => {
              const row = rows.get(r.rule);
              const ch = chapter(r.rule);
              const head = ch !== lastCh ? (lastCh = ch, CHAPTER_TR[ch]) : null;
              return (
                <div key={r.rule}>
                  {head && <div className="sticky top-0 z-[1] border-b border-line bg-surface-2 px-3 py-1 text-[11px] font-semibold uppercase tracking-wider text-muted">{ch === "Dir" ? head : `${ch}. ${head}`}</div>}
                  <button data-rule={r.rule} onClick={() => pick(r.rule)}
                    className={`flex w-full items-start gap-2 border-b border-line px-3 py-2 text-left hover:bg-surface-2 ${sel?.rule === r.rule ? "bg-accent-strong/15 shadow-[inset_2px_0_0_#338ced]" : ""}`}>
                    <span className="mono w-[62px] shrink-0 pt-0.5 text-[12px] font-semibold text-ink">{r.rule}</span>
                    <span className="min-w-0 flex-1">
                      <span className="line-clamp-2 text-[12.5px] leading-snug text-ink-2">{r.ozet}</span>
                      <span className="mt-1 flex flex-wrap items-center gap-1.5">
                        <CatBadge cat={row?.category ?? r.category} from={row?.original_category ?? r.category} />
                        {row && row.violations > 0 && <span className="text-[11px] font-semibold text-bad">{num(row.violations)} ihlal</span>}
                        {row && row.deviations > 0 && <span className="text-[11px] text-[#a371f7]">{num(row.deviations)} sapma</span>}
                        {row?.note && <span className="text-[11px] text-[#a371f7]">karar notu</span>}
                      </span>
                    </span>
                    {row && <span className="mt-1 h-2 w-2 shrink-0 rounded-full" style={{ background: STATUS_COLOR[row.status] }} title={STATUS_TR[row.status]} />}
                  </button>
                </div>
              );
            })}
          </div>
        </Card>
        <Card>{sel ? <RuleDetail key={sel.rule} r={sel} row={rows.get(sel.rule)} rid={rid} /> : <Empty text="Kural seçin" />}</Card>
      </div>
    </div>
  );
}

import { useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, ExternalLink, FileCode2, GitCompare, Loader2, ShieldCheck, Sparkles, Wrench, X } from "lucide-react";
import { api, type Evidence, type Finding, type TriageState } from "../lib/api";
import { CAT_TR, TRIAGE_TR, basename, cweUrl, date, kindLabel } from "../lib/format";
import { useLocalStorage, useProjectId, useRunLink } from "../lib/hooks";
import { Empty, KeyValue, SeverityBadge } from "./ui";

export function BaselineTag({ state }: { state: Finding["baseline_state"] }) {
  if (state === "new") return <span className="chip border-accent/50 text-[#9ecbff]"><Sparkles size={11} />Yeni</span>;
  if (state === "fixed") return <span className="chip border-ok/50 text-ok">Düzeltildi</span>;
  if (state === "uncompared")
    return (
      <span className="chip border-line-strong text-muted" title="Bu bulguyu üreten analizör baseline analizinde çalışmadı; yeni sayılmadı.">
        Karşılaştırılmadı
      </span>
    );
  return null;
}

export function TriageTag({ state }: { state: TriageState }) {
  if (!state || state === "open") return null;
  const tone = state === "confirmed" ? "border-bad/50 text-[#ffb4b4]" : state === "fixed" ? "border-ok/50 text-ok" : "border-line-strong text-muted";
  return <span className={`chip ${tone}`}>{TRIAGE_TR[state]}</span>;
}

/** Compact table of findings: Tür / Dosya / Satır / Önem / Açıklama. */
export function FindingTable({ items, onOpen, compact = false, emptyText = "Bulgu yok" }: {
  items: Finding[]; onOpen?: (f: Finding) => void; compact?: boolean; emptyText?: string;
}) {
  if (!items.length) return <Empty text={emptyText} small />;
  return (
    <div className="overflow-x-auto">
      <table className="tbl">
        <thead>
          <tr>
            <th>Tür</th>
            <th>Dosya</th>
            <th className="w-[64px] text-right">Satır</th>
            <th className="w-[96px]">Önem</th>
            <th>Açıklama</th>
          </tr>
        </thead>
        <tbody>
          {items.map((f) => (
            <tr key={f.id ?? f.fingerprint} className={onOpen ? "cursor-pointer" : ""} onClick={() => onOpen?.(f)}>
              <td className="text-ink-2">
                <div className="max-w-[150px] truncate" title={kindLabel(f.kind)}>{kindLabel(f.kind)}</div>
                {!compact && <div className="text-[11px] text-muted">{CAT_TR[f.category] ?? f.category}</div>}
              </td>
              <td className="text-[12px] text-ink-2" title={f.location.file ?? ""}>
                {f.location.file ? (
                  <div className={`mono truncate ${compact ? "max-w-[160px]" : "max-w-[190px]"}`} dir="rtl">
                    <span dir="ltr">{compact ? basename(f.location.file) : f.location.file}</span>
                  </div>
                ) : <span className="text-muted">proje</span>}
              </td>
              <td className="mono text-right text-[12px] text-ink-2">{f.location.line ?? "–"}</td>
              <td><SeverityBadge severity={f.severity} /></td>
              <td className="min-w-[260px]">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className={`text-ink ${compact ? "line-clamp-2" : ""}`}>{f.title}</span>
                  <BaselineTag state={f.baseline_state} />
                  <TriageTag state={f.triage} />
                </div>
                {!compact && (
                  <div className="mt-0.5 line-clamp-1 text-[11.5px] text-muted">
                    {f.tool}{f.also_reported_by?.length ? ` +${f.also_reported_by.length}` : ""} · <span className="mono">{f.rule_id}</span>
                    {f.message && !f.message.startsWith(f.title) ? ` · ${f.message}` : ""}
                  </div>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Snippet({ text, start, line }: { text: string; start: number; line: number | null }) {
  const lines = text.replace(/\n$/, "").split("\n");
  return (
    <pre className="mono overflow-x-auto rounded-lg border border-line bg-page py-2 text-[12px] leading-[1.6]">
      {lines.map((l, i) => {
        const n = start + i;
        const hit = n === line;
        return (
          <div key={i} className={`flex ${hit ? "bg-bad/15" : ""}`}>
            <span className={`w-12 shrink-0 select-none pr-3 text-right ${hit ? "text-bad" : "text-muted/70"}`}>{n}</span>
            <span className="whitespace-pre pr-3 text-ink-2">{l || " "}</span>
          </div>
        );
      })}
    </pre>
  );
}

function CopyButton({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <button className="btn-ghost shrink-0 px-1.5 py-1" title="Komutu kopyala" aria-label="Komutu kopyala"
      onClick={() => { void navigator.clipboard?.writeText(text).then(() => { setDone(true); setTimeout(() => setDone(false), 1500); }); }}>
      {done ? <Check size={13} className="text-ok" /> : <Copy size={13} />}
    </button>
  );
}

/** "Kanıt": why the finding matters, how the tool decided, why this confidence, and the command that shows it again. */
function EvidencePanel({ ev, pid, link }: { ev: Evidence; pid: string; link: ReturnType<typeof useRunLink> }) {
  const h = "mb-1 text-[11.5px] font-semibold uppercase tracking-wider text-muted";
  return (
    <div className="space-y-4 rounded-lg border border-accent/30 bg-accent/5 p-4" data-testid="evidence">
      <h3 className="flex items-center gap-1.5 text-[13px] font-semibold text-ink"><ShieldCheck size={14} />Kanıt</h3>
      {ev.why && (
        <div>
          <h4 className={h}>Neden önemli</h4>
          <p className="text-[13px] leading-relaxed text-ink-2">{ev.why}</p>
        </div>
      )}
      {ev.method.text && (
        <div>
          <h4 className={h}>Nasıl bulundu: {ev.method.title}</h4>
          <p className="text-[13px] leading-relaxed text-ink-2">{ev.method.text}</p>
        </div>
      )}
      <div>
        <h4 className={h}>Güven gerekçesi</h4>
        <ul className="list-disc space-y-1 pl-5 text-[13px] leading-relaxed text-ink-2">
          {ev.confidence.reasons.map((r, i) => <li key={i}>{r}</li>)}
        </ul>
      </div>
      <div>
        <h4 className={h}>Kendiniz doğrulayın</h4>
        <p className="mb-2 text-[12px] text-muted">
          Komutu proje kök dizininde çalıştırın; araç aynı bulguyu kendi çıktısında gösterir. Bulgu esqa'nın yorumu
          değil, aracın kendi sonucudur.
        </p>
        <div className="space-y-3">
          {ev.reproduce.map((r, i) => (
            <div key={i}>
              <div className="mb-1 text-[12px] text-ink">{r.label} <span className="text-muted">({r.tool})</span></div>
              {r.via && r.via !== "*" && (
                <div className="mb-1 text-[12px] text-muted">
                  Bulgu bir başlık dosyasında; araç başlığı tek başına değil, onu içeren{" "}
                  <Link className="mono text-accent hover:underline" to={link(`/p/${pid}/source`, { file: r.via, line: "1" })}>{r.via}</Link>{" "}
                  dosyasını analiz ederken bulur.
                </div>
              )}
              {r.via === "*" && (
                <div className="mb-1 text-[12px] text-muted">
                  Bu kural tüm çeviri birimleri birlikte değerlendirilerek denetlenir; komut analizdeki bütün dosyaları içerir.
                </div>
              )}
              <div className="flex items-start gap-1 rounded-md border border-line bg-page">
                <pre className="mono max-h-40 flex-1 overflow-auto whitespace-pre-wrap break-all p-2 text-[11.5px] text-ink-2">{r.command}</pre>
                <CopyButton text={r.command} />
              </div>
              <div className="mt-1 text-[12px] text-ink-2"><span className="text-muted">Beklenen: </span>{r.expect}</div>
            </div>
          ))}
        </div>
      </div>
      <div>
        <h4 className={h}>Aracın özgün mesajı</h4>
        <ul className="space-y-1 text-[12.5px]">
          {ev.raw.map((m, i) => (
            <li key={i} className="text-ink-2">
              <span className="mono text-[11.5px] text-muted">{m.tool} · {m.rule}</span>
              <div className="whitespace-pre-wrap">{m.message}</div>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}

const TRIAGE_OPTIONS: TriageState[] = ["open", "confirmed", "false_positive", "accepted_risk", "wont_fix", "fixed"];

/** Side panel with full details of one finding and the triage workflow. */
export function FindingDrawer({ finding, onClose }: { finding: Finding | null; onClose: () => void }) {
  const pid = useProjectId();
  const link = useRunLink();
  const qc = useQueryClient();
  const [author, setAuthor] = useLocalStorage("esqa.author", "");
  const [state, setState] = useState<TriageState>("open");
  const [comment, setComment] = useState("");
  useEffect(() => {
    setState(finding?.triage ?? "open");
    setComment(finding?.triage_comment ?? "");
  }, [finding]);
  useEffect(() => {
    const h = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [onClose]);
  const history = useQuery({
    queryKey: ["triage-history", pid, finding?.fingerprint],
    queryFn: () => api.triageHistory(pid, finding!.fingerprint),
    enabled: !!finding,
  });
  const evidence = useQuery({
    queryKey: ["evidence", finding?.id],
    queryFn: () => api.evidence(finding!.id!),
    enabled: finding?.id != null,
    staleTime: Infinity,
  });
  const save = useMutation({
    mutationFn: () => api.setTriage(pid, { fingerprint: finding!.fingerprint, state, comment: comment || undefined, author: author || undefined }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["findings"] });
      qc.invalidateQueries({ queryKey: ["run"] });
      qc.invalidateQueries({ queryKey: ["triage-history", pid] });
      qc.invalidateQueries({ queryKey: ["source"] });
    },
  });
  if (!finding) return null;
  const f = finding;
  const start = (f.extra?.snippet_start as number | undefined) ?? (f.location.line ? Math.max(1, f.location.line - 2) : 1);
  const stds = Object.entries(f.standards ?? {}).filter(([k]) => k !== "CWE");
  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-black/40" onClick={onClose}>
      <div className="flex h-full w-full max-w-[720px] flex-col border-l border-line-strong bg-surface shadow-2xl" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-start justify-between gap-3 border-b border-line px-5 py-4">
          <div className="min-w-0">
            <div className="mb-1.5 flex flex-wrap items-center gap-2">
              <SeverityBadge severity={f.severity} />
              <span className="chip">{CAT_TR[f.category] ?? f.category}</span>
              <span className="chip">{kindLabel(f.kind)}</span>
              <BaselineTag state={f.baseline_state} />
              <TriageTag state={f.triage} />
              {f.suppressed && <span className="chip">Bastırıldı</span>}
              {f.third_party && <span className="chip">3. taraf</span>}
              {f.extra?.not_in_build === true && (
                <span className="chip" title="Bu dosya compile_commands.json'da yok: analiz edilen derleme yapılandırması onu derlemiyor (ör. Kconfig'de kapalı sürücü).">
                  Derlemede yok
                </span>
              )}
            </div>
            <h2 className="text-[16px] font-semibold leading-snug text-ink">{f.title}</h2>
          </div>
          <button className="btn-ghost" onClick={onClose} aria-label="Kapat"><X size={18} /></button>
        </div>
        <div className="flex-1 space-y-5 overflow-y-auto px-5 py-4">
          {f.message && f.message !== f.title && <p className="text-[13.5px] leading-relaxed text-ink-2">{f.message}</p>}

          <KeyValue rows={[
            ["Konum", f.location.file ? (
              <Link className="mono inline-flex items-center gap-1 text-accent hover:underline"
                to={link(`/p/${pid}/source`, { file: f.location.file, line: String(f.location.line ?? 1) })}>
                <FileCode2 size={13} />{f.location.file}{f.location.line ? `:${f.location.line}` : ""}
              </Link>
            ) : "Proje geneli"],
            ...(f.function ? [["Fonksiyon", <span className="mono">{f.function}()</span>] as [string, ReactNode]] : []),
            ["Araç / kural", <span><span className="text-ink">{f.tool}</span> · <span className="mono text-[12px] text-ink-2">{f.rule_id}</span></span>],
            ...(f.also_reported_by?.length ? [["Doğrulayan araçlar", f.also_reported_by.join(", ")] as [string, ReactNode]] : []),
            ["Güven", { high: "Yüksek", medium: "Orta", low: "Düşük" }[f.confidence] ?? f.confidence],
            ...(f.cwe?.length ? [["CWE", (
              <span className="flex flex-wrap gap-1.5">
                {f.cwe.map((c) => (
                  <span key={c} className="inline-flex items-center gap-1">
                    <Link className="chip text-accent hover:underline" title="Zayıflığın açıklaması ve projedeki bulguları"
                      to={link(`/p/${pid}/rules`, { std: "CWE", rule: String(c) })}>CWE-{c}</Link>
                    <a href={cweUrl(c)} target="_blank" rel="noreferrer" className="text-muted hover:text-ink" title="MITRE sayfası"><ExternalLink size={11} /></a>
                  </span>
                ))}
              </span>
            )] as [string, ReactNode]] : []),
            ...stds.map(([k, v]) => [k, <span className="flex flex-wrap gap-1.5">{v.map((r) => k === "MISRA C:2012" || k === "CERT C" ? (
              <Link key={r} className="chip text-accent hover:underline" title="Kuralın açıklaması ve projedeki kararlar"
                to={link(`/p/${pid}/rules`, k === "MISRA C:2012" ? { std: "MISRA-C:2012", rule: r.replace(/^Rule\s+/, "") } : { std: "CERT-C", rule: r })}>{r}</Link>
            ) : <span key={r} className="chip">{r}</span>)}</span>] as [string, ReactNode]),
            ["Parmak izi", <span className="mono text-[12px] text-muted">{f.fingerprint}</span>],
          ]} />

          {f.snippet && (
            <div>
              <h3 className="mb-2 text-[12px] font-semibold uppercase tracking-wider text-muted">Kod</h3>
              <Snippet text={f.snippet} start={start} line={f.location.line} />
            </div>
          )}

          {f.related?.length > 0 && (
            <div>
              <h3 className="mb-2 text-[12px] font-semibold uppercase tracking-wider text-muted">Yürütme yolu / ilgili konumlar</h3>
              <ol className="space-y-1 border-l border-line pl-4 text-[12.5px]">
                {f.related.map((r, i) => (
                  <li key={i} className="relative">
                    <span className="absolute -left-[21px] top-1.5 h-2 w-2 rounded-full bg-line-strong" />
                    {r.file && (
                      <Link className="mono mr-2 text-accent hover:underline" to={link(`/p/${pid}/source`, { file: r.file, line: String(r.line ?? 1) })}>
                        {basename(r.file)}:{r.line}
                      </Link>
                    )}
                    <span className="text-ink-2">{r.note}</span>
                  </li>
                ))}
              </ol>
            </div>
          )}

          {evidence.data && <EvidencePanel ev={evidence.data} pid={pid} link={link} />}
          {evidence.isLoading && <div className="flex items-center gap-2 text-[12px] text-muted"><Loader2 size={13} className="animate-spin" />Kanıt yükleniyor</div>}

          {f.recommendation && (
            <div className="rounded-lg border border-ok/30 bg-ok/5 p-3">
              <h3 className="mb-1 flex items-center gap-1.5 text-[12px] font-semibold uppercase tracking-wider text-ok"><Wrench size={13} />Önerilen düzeltme</h3>
              <p className="text-[13px] leading-relaxed text-ink-2">{f.recommendation}</p>
            </div>
          )}

          {f.suppression_reason && (
            <div className="rounded-lg border border-line p-3 text-[12.5px] text-ink-2">
              <span className="font-semibold text-ink">Bastırma gerekçesi: </span>{f.suppression_reason}
            </div>
          )}

          <div className="rounded-lg border border-line p-4">
            <h3 className="mb-3 flex items-center gap-1.5 text-[13px] font-semibold text-ink"><GitCompare size={14} />Değerlendirme (triage)</h3>
            <p className="mb-3 text-[12px] text-muted">
              Karar bulgunun parmak izine bağlanır; sonraki analizlerde satır kaysa bile korunur. "Yanlış pozitif",
              "Kabul edilen risk" ve "Düzeltilmeyecek" bulgular skordan ve kalite kapısından çıkarılır, raporlarda gerekçesiyle listelenir.
            </p>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="label">Durum</label>
                <select className="input" value={state} onChange={(e) => setState(e.target.value as TriageState)}>
                  {TRIAGE_OPTIONS.map((t) => <option key={t} value={t}>{TRIAGE_TR[t]}</option>)}
                </select>
              </div>
              <div>
                <label className="label">Değerlendiren</label>
                <input className="input" value={author} onChange={(e) => setAuthor(e.target.value)} placeholder="Ad Soyad" />
              </div>
            </div>
            <div className="mt-3">
              <label className="label">Gerekçe {state !== "open" && state !== "confirmed" && <span className="text-warn">(zorunlu)</span>}</label>
              <textarea className="input min-h-[70px]" value={comment} onChange={(e) => setComment(e.target.value)}
                placeholder="Örn. register adresi donanım tarafından tanımlı; MISRA 11.4 sapma kaydı DEV-012" />
            </div>
            <div className="mt-3 flex items-center gap-3">
              <button className="btn-primary" onClick={() => save.mutate()}
                disabled={save.isPending || (state !== "open" && state !== "confirmed" && comment.trim().length < 3)}>
                {save.isPending && <Loader2 size={14} className="animate-spin" />} Kaydet
              </button>
              {save.isSuccess && <span className="text-[12px] text-ok">Kaydedildi</span>}
              {save.isError && <span className="text-[12px] text-bad">{String(save.error)}</span>}
            </div>
            {!!history.data?.history?.length && (
              <div className="mt-4 border-t border-line pt-3">
                <h4 className="mb-2 text-[12px] font-semibold text-muted">Geçmiş</h4>
                <ul className="space-y-1.5 text-[12px]">
                  {history.data.history.map((h, i) => (
                    <li key={i} className="text-ink-2">
                      <span className="text-muted">{date(h.at)}</span> · {h.author ?? "?"}: {TRIAGE_TR[h.old ?? "open"] ?? h.old} → <b className="text-ink">{TRIAGE_TR[h.new] ?? h.new}</b>
                      {h.comment && <span className="text-muted"> – {h.comment}</span>}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

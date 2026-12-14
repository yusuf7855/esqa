import { useEffect, useState } from "react";
import { AlertTriangle, Check, CircleDashed, Loader2, MinusCircle, Square, X, XCircle } from "lucide-react";
import type { JobStep } from "../lib/api";
import { ANALYZERS, analyzerTitle } from "../lib/analyzers";
import type { LiveJob } from "../lib/hooks";
import { RUN_STATUS_TR } from "../lib/format";

/** The phases of one analysis, in the order the server runs them (pipeline.Pipeline.run). */
const PHASES: Array<{ key: string; label: string; help: string }> = [
  { key: "prepare", label: "Hazırlık", help: "Kuyruk, depo klonlama/güncelleme, git:… karşılaştırma tabanı ve dosya taraması" },
  { key: "analyzers", label: "Analizörler", help: "Harici araçlar ve esqa'nın kendi analizleri paralel çalışır" },
  { key: "postprocess", label: "Birleştirme", help: "Aynı hatanın tekrarları birleştirilir, bastırmalar ve triage uygulanır, önceki analizle karşılaştırılır" },
  { key: "compliance", label: "Uyumluluk ve skor", help: "Standart denetim listesi değerlendirilir, kalite skoru ve kalite kapısı hesaplanır" },
  { key: "done", label: "Kayıt", help: "Sonuç veritabanına yazılır, sayfalar yeni analizle yenilenir" },
];

function phaseIndex(job: LiveJob): number {
  if (job.done) return PHASES.length;
  const s = job.stage;
  if (!s || ["queued", "init", "checkout", "baseline", "cancel"].includes(s)) {
    return job.steps.some((x) => x.state === "running" || x.state === "done") ? 1 : 0;
  }
  if (s === "postprocess") return 2;
  if (s === "compliance") return 3;
  if (s === "done") return 4;
  return 1;
}

export function duration(sec: number): string {
  if (sec < 10) return `${Math.max(0, sec).toFixed(1).replace(".", ",")} sn`;
  const s = Math.round(sec);
  if (s < 60) return `${s} sn`;
  const m = Math.floor(s / 60);
  return s % 60 ? `${m} dk ${s % 60} sn` : `${m} dk`;
}

function StepIcon({ state }: { state: string }) {
  if (state === "running") return <Loader2 size={14} className="animate-spin text-accent" />;
  if (state === "done") return <Check size={14} className="text-ok" />;
  if (state === "failed") return <XCircle size={14} className="text-bad" />;
  if (state === "unavailable") return <AlertTriangle size={14} className="text-warn" />;
  if (state === "skipped") return <MinusCircle size={14} className="text-muted" />;
  return <CircleDashed size={14} className="text-muted" />;
}

function StepRow({ s }: { s: JobStep }) {
  const info = ANALYZERS[s.name];
  const detail =
    s.state === "done" ? `${s.findings ?? 0} bulgu · ${duration(s.duration_s ?? 0)}`
    : s.state === "running" ? "çalışıyor"
    : s.state === "failed" ? "hata"
    : s.state === "unavailable" ? "araç kurulu değil"
    : s.state === "skipped" ? "bu analizde kapalı"
    : "sırada";
  const tip = [info?.what, info?.why && `Neden: ${info.why}`, s.error && `Hata: ${s.error}`, s.reason && `Neden atlandı: ${s.reason}`]
    .filter(Boolean).join("\n\n");
  return (
    <div className={`flex items-start gap-2 rounded-md px-2 py-1.5 ${s.state === "running" ? "bg-accent-strong/10" : ""}`} title={tip}>
      <span className="mt-0.5 shrink-0"><StepIcon state={s.state} /></span>
      <div className="min-w-0 flex-1">
        <div className="flex items-baseline justify-between gap-2">
          <span className={`truncate text-[12.5px] ${s.state === "skipped" ? "text-muted" : "text-ink"}`}>{analyzerTitle(s.name, s.title)}</span>
          <span className={`shrink-0 text-[11.5px] ${s.state === "failed" ? "text-bad" : s.state === "unavailable" ? "text-warn" : "text-muted"}`}>{detail}</span>
        </div>
        {(s.state === "failed" || s.state === "unavailable") && (s.error || s.reason) && (
          <div className="mono truncate text-[11px] text-muted" title={s.error || s.reason}>{s.error || s.reason}</div>
        )}
      </div>
    </div>
  );
}

/**
 * Live view of a running analysis: overall bar, phases, every analyzer's state and the latest
 * server messages. Fed by the run's server-sent events (GET /api/runs/{id}/events).
 */
export function AnalysisProgress({ job, onCancel, cancelling, onClose }: {
  job: LiveJob;
  onCancel: () => void;
  cancelling: boolean;
  onClose: () => void;
}) {
  const [now, setNow] = useState(Date.now());
  const [showSkipped, setShowSkipped] = useState(false);
  useEffect(() => {
    if (job.done) return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [job.done]);

  const elapsed = job.done ? job.elapsed : job.elapsed + Math.max(0, (now - job.at) / 1000);
  const pct = Math.round(job.progress * 100);
  // remaining time from the rate so far; only once the analyzers have started, earlier phases are not linear
  const eta = !job.done && job.progress > 0.08 && elapsed > 5 ? elapsed / job.progress - elapsed : null;
  const phase = phaseIndex(job);
  const active = job.steps.filter((s) => s.state !== "skipped");
  const skipped = job.steps.filter((s) => s.state === "skipped");
  const doneCount = active.filter((s) => s.state === "done" || s.state === "failed").length;
  const runnable = active.filter((s) => s.state !== "unavailable").length;
  const findings = active.reduce((n, s) => n + (s.findings ?? 0), 0);
  const ok = job.done && job.status === "completed";
  const failed = job.done && !ok;
  const barColor = ok ? "#3fb950" : failed ? "#dc3c3d" : undefined;

  return (
    <section className="card mb-5 overflow-hidden" aria-live="polite">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-4 py-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2 text-[14px] font-semibold text-ink">
            {!job.done && <Loader2 size={15} className="animate-spin text-accent" />}
            {ok && <Check size={15} className="text-ok" />}
            {failed && <XCircle size={15} className="text-bad" />}
            {job.done ? (ok ? "Analiz tamamlandı" : `Analiz ${RUN_STATUS_TR[job.status]?.toLowerCase() ?? job.status}`) : "Analiz sürüyor"}
          </div>
          <div className="mono mt-0.5 text-[11.5px] text-muted">Analiz kimliği {job.runId}</div>
        </div>
        <div className="flex items-center gap-2">
          {!job.done && (
            <button className="btn" onClick={onCancel} disabled={cancelling}>
              {cancelling ? <Loader2 size={14} className="animate-spin" /> : <Square size={14} />} Durdur
            </button>
          )}
          {job.done && <button className="btn" onClick={onClose}><X size={14} /> Kapat</button>}
        </div>
      </div>

      <div className="space-y-4 px-4 py-4">
        <div>
          <div className="mb-1.5 flex flex-wrap items-baseline justify-between gap-2 text-[12.5px]">
            <span className="min-w-0 truncate text-ink-2" title={job.message}>{job.message || job.stage}</span>
            <span className="shrink-0 text-muted">
              <span className="text-[15px] font-semibold text-ink">%{pct}</span>
              <span className="ml-3">geçen {duration(elapsed)}</span>
              {eta !== null && <span className="ml-3">kalan ≈ {duration(eta)}</span>}
            </span>
          </div>
          <div className="relative h-3 w-full overflow-hidden rounded-full bg-[#262c38]" role="progressbar"
            aria-valuemin={0} aria-valuemax={100} aria-valuenow={pct}>
            <div className="h-full rounded-full bg-accent transition-[width] duration-500"
              style={{ width: `${Math.max(2, pct)}%`, background: barColor }} />
            {!job.done && phase === 0 && <div className="progress-indeterminate absolute inset-0" />}
          </div>
          <p className="mt-1.5 text-[11.5px] text-muted">
            Yüzde, tamamlanan analizör sayısına göre ilerler; uzun süren bir analizör (ör. cppcheck MISRA) çalışırken çubuk bir süre
            aynı yerde kalabilir. Kalan süre o ana kadarki hıza göre kabaca hesaplanır.
          </p>
        </div>

        <ol className="grid grid-cols-2 gap-2 md:grid-cols-5">
          {PHASES.map((p, i) => {
            const state = i < phase ? "done" : i === phase && !job.done ? "running" : failed && i === phase ? "failed" : "pending";
            return (
              <li key={p.key} title={p.help}
                className={`rounded-lg border px-3 py-2 text-[12px] ${state === "running" ? "border-accent/60 bg-accent-strong/10"
                  : state === "done" ? "border-ok/40" : state === "failed" ? "border-bad/50" : "border-line"}`}>
                <div className="flex items-center gap-1.5 font-semibold text-ink">
                  <StepIcon state={state} />{i + 1}. {p.label}
                </div>
                <div className="mt-0.5 text-[11px] leading-snug text-muted">{p.help}</div>
              </li>
            );
          })}
        </ol>

        {job.done && (
          <div className={`rounded-lg border px-3 py-2.5 text-[13px] ${ok ? "border-ok/40 bg-ok/5" : "border-bad/40 bg-bad/5"}`}>
            {ok ? (
              <>
                Kalite skoru <b>{job.score?.toFixed(1)} ({job.grade})</b> ·{" "}
                {job.gate === undefined ? "" : job.gate ? <span className="text-ok">kalite kapısı geçti</span> : <span className="text-bad">kalite kapısı başarısız</span>}
                {" "}· {duration(job.elapsed)}. Sayfalar bu analizle yenilendi.
              </>
            ) : (
              <>
                {job.message}
                <div className="mt-1 text-[12px] text-muted">
                  Sık nedenler: depo adresi ya da dal yanlış, derleme komutu hatası, sunucuda bellek yetersizliği. Ayrıntılı günlük
                  Geçmiş sayfasında bu analizin satırında ve <span className="mono">esqa analyze</span> komut çıktısındadır.
                </div>
              </>
            )}
          </div>
        )}

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-[1fr_380px]">
          <div>
            <div className="mb-1.5 flex items-baseline justify-between text-[12px]">
              <span className="font-semibold text-ink">Analizörler</span>
              <span className="text-muted">{doneCount}/{runnable} bitti · {findings} ham bulgu (birleştirmeden önce)</span>
            </div>
            {active.length === 0 ? (
              <div className="text-[12px] text-muted">Analizör listesi hazırlık bitince görünür.</div>
            ) : (
              <div className="grid grid-cols-1 gap-x-3 md:grid-cols-2">
                {active.map((s) => <StepRow key={s.name} s={s} />)}
              </div>
            )}
            {skipped.length > 0 && (
              <div className="mt-1.5">
                <button className="text-[11.5px] text-muted underline-offset-2 hover:underline" onClick={() => setShowSkipped(!showSkipped)}>
                  {skipped.length} analizör bu analizde kapalı {showSkipped ? "(gizle)" : "(göster)"}
                </button>
                {showSkipped && <div className="grid grid-cols-1 gap-x-3 md:grid-cols-2">{skipped.map((s) => <StepRow key={s.name} s={s} />)}</div>}
              </div>
            )}
            <p className="mt-1.5 text-[11px] text-muted">Bir analizörün ne yaptığını ve neden çalıştığını görmek için üzerine gelin.</p>
          </div>
          <div>
            <div className="mb-1.5 text-[12px] font-semibold text-ink">Son mesajlar</div>
            <div className="mono max-h-[220px] space-y-0.5 overflow-y-auto rounded-md border border-line bg-page px-2 py-1.5 text-[11px]">
              {job.recent.length === 0 ? <div className="text-muted">bekleniyor…</div> : job.recent.slice().reverse().map((m, i) => (
                <div key={`${m.t}-${i}`} className="flex gap-2">
                  <span className="shrink-0 text-muted">+{m.t.toFixed(1)}s</span>
                  <span className="break-all text-ink-2">{m.message}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

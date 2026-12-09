import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api, type Finding } from "../lib/api";
import { useProjectId, useRun, useRunLink } from "../lib/hooks";
import { bytes, num, pct, usageColor } from "../lib/format";
import { BarList, Card, Empty, ErrorBox, Kpi, KeyValue, Loading, Meter, Notice, PageHeader, StatusBadge, Tabs } from "../components/ui";
import { FindingDrawer, FindingTable } from "../components/Findings";

interface Region { name: string; origin: string; length: number; used: number; free: number; pct: number; kind: string; attributes: string }
interface Section { name: string; addr: string; lma: string; size: number; region: string; load_region: string | null; type: string }
interface Sym { name: string; size: number; type: string; section: string; addr: string; region: string; kind: string }
interface StackFn { name: string; file: string | null; line: number | null; frame: number; qualifier: string; third_party: boolean; worst_case: number; path: string[]; unbounded: boolean; recursive: boolean; indirect: boolean; unknown_callees: string[]; estimated_callees: string[] }
interface Task { name: string; entry: string; file: string; line: number; stack_expr: string; allocated: number | null; worst_case: number | null; overhead: number; required: number | null; status: string; unbounded: boolean; usage_pct: number | null; path: string[]; priority: number | null; measured_used: number | null; measured_hwm_words: number | null; cpu_pct: number | null; estimated_callees: string[]; allocation?: "static" | "dynamic"; notes?: string[]; fault_path_required?: number | null; fault_path_overflow?: boolean; fault_handlers?: string[] }

const DISMISSED_TRIAGE = new Set(["false_positive", "accepted_risk", "wont_fix"]);

const TASK_STATUS: Record<string, [string, string]> = {
  ok: ["pass", "Yeterli"], "low-margin": ["warning", "Marj düşük"], overflow: ["fail", "Taşma riski"], unknown: ["not_evaluated", "Belirlenemedi"],
  unbounded: ["warning", "Sınırsız (özyineleme/dolaylı)"],
};

export default function Memory() {
  const pid = useProjectId();
  const link = useRunLink();
  const navigate = useNavigate();
  const { rid, result: run, isLoading, error } = useRun();
  const [tab, setTab] = useState<"stack" | "tasks" | "symbols" | "sections" | "findings">("tasks");
  const [open, setOpen] = useState<Finding | null>(null);
  const mf = useQuery({ queryKey: ["findings", rid, "memory"], queryFn: () => api.findings(rid!, { category: "memory", limit: 200, facets: false }), enabled: !!rid });
  // Task overflow findings in every state: a task whose overflow was suppressed with a justification, or triaged as
  // a false positive / accepted risk, is shown as such and not counted as an open overflow.
  const tf = useQuery({ queryKey: ["findings", rid, "freertos-all"], queryFn: () => api.findings(rid!, { tool: "freertos", state: "all", limit: 2000, facets: false }), enabled: !!rid });
  const dismissedOverflow = useMemo(() => {
    const m = new Map<string, string>();
    for (const f of tf.data?.items ?? []) {
      if (f.rule_id !== "esqa:rtos.task-stack-overflow") continue;
      const reason = f.suppressed ? (f.suppression_reason || "bastırıldı (gerekçe yok)")
        : DISMISSED_TRIAGE.has(f.triage) ? `triage (${f.triage})${f.triage_comment ? `: ${f.triage_comment}` : ""}` : null;
      if (reason) m.set(`${f.location.file}:${f.location.line}`, reason);
    }
    return m;
  }, [tf.data]);
  if (isLoading) return <Loading />;
  if (error) return <ErrorBox error={error} />;
  if (!run) return <Empty text="Analiz yok" />;
  const mem = run.metrics.memory ?? {};
  const st = run.metrics.stack ?? {};
  const rt = run.metrics.freertos ?? {};
  const th = (run.config_snapshot as { thresholds?: Record<string, number> }).thresholds ?? {};
  const regions: Region[] = mem.regions ?? [];
  const modules: Array<{ module: string; flash: number; ram: number }> = mem.modules ?? [];
  const tasks: Task[] = rt.tasks ?? [];
  const fns: StackFn[] = (st.functions ?? []).filter((f: StackFn) => !f.third_party);
  const kernel = rt.kernel ?? {};
  const overflowReason = (t: Task) => dismissedOverflow.get(`${t.file}:${t.line}`);
  const dismissedOverflows = tasks.filter((t) => t.status === "overflow" && overflowReason(t)).length;
  const openOverflows = tasks.filter((t) => t.status === "overflow").length - dismissedOverflows;
  const src = (file: string | null, line: number | null) => file && navigate(link(`/p/${pid}/source`, { file, line: String(line ?? 1) }));

  return (
    <div className="space-y-4">
      <PageHeader title="Bellek Analizi" subtitle="ELF/MAP tabanlı RAM-Flash kullanımı, fonksiyon ve görev yığın analizi (GCC -fstack-usage + çağrı grafiği), FreeRTOS yapılandırması" />
      {!mem.available && <Notice tone="warn">ELF/MAP dosyası bulunamadı; RAM/Flash analizi yapılamadı. esqa.yml içinde <span className="mono">build.command</span> veya <span className="mono">build.elf</span> tanımlayın.</Notice>}

      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <Kpi label="RAM" value={mem.ram ? pct(mem.ram.pct) : "–"} sub={mem.ram ? `${bytes(mem.ram.used)} / ${bytes(mem.ram.total)}` : ""} tone={usageColor(mem.ram?.pct, th.ram_warning_pct, th.ram_error_pct)} />
        <Kpi label="Flash" value={mem.flash ? pct(mem.flash.pct) : "–"} sub={mem.flash ? `${bytes(mem.flash.used)} / ${bytes(mem.flash.total)}` : ""} />
        <Kpi label="En kötü fonksiyon yığını" value={bytes(st.max_worst_case)} sub={`maks. çerçeve ${bytes(st.max_frame)}`} />
        <Kpi label="ISR yığın üst sınırı" value={bytes(st.isr?.nested_upper_bound)} sub={`tek ISR maks. ${bytes(st.isr?.max_single)} · MSP ${bytes(mem.heap?.main_stack_reserved)}`} />
        <Kpi label="FreeRTOS heap" value={bytes(kernel.total_heap)} sub={kernel.estimated_heap_demand ? `tahmini görev ihtiyacı ${bytes(kernel.estimated_heap_demand)}${kernel.heap_tasks !== undefined ? ` (${kernel.heap_tasks} görev)` : ""} · ${kernel.heap_scheme ?? ""}` : kernel.heap_scheme} />
        <Kpi label="Görev yığın durumu" value={<span className={openOverflows > 0 ? "text-bad" : ""}>{num(openOverflows)} / {num(tasks.length)}</span>}
          sub={dismissedOverflows ? `açık taşma · ${dismissedOverflows} kapatıldı` : "taşma riski olan görev"} />
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Card title="Bellek bölgeleri" subtitle="Linker MEMORY tanımları · dikey çizgi uyarı eşiği">
          <div className="space-y-4">
            {regions.map((r) => {
              const warn = r.kind === "flash" ? th.flash_warning_pct ?? 85 : th.ram_warning_pct ?? 80;
              const err = r.kind === "flash" ? th.flash_error_pct ?? 95 : th.ram_error_pct ?? 95;
              return (
                <div key={r.name}>
                  <div className="mb-1 flex items-baseline justify-between text-[12.5px]">
                    <span className="text-ink">{r.name} <span className="mono text-[11px] text-muted">{r.origin} · {r.attributes}</span></span>
                    <b className="text-ink">{pct(r.pct)}</b>
                  </div>
                  <Meter value={r.pct} color={usageColor(r.pct, warn, err)} marker={warn} />
                  <div className="mt-1 text-[11.5px] text-muted">{bytes(r.used)} kullanılan · {bytes(r.free)} boş · toplam {bytes(r.length)}</div>
                </div>
              );
            })}
            {!regions.length && <Empty small text="Bölge bilgisi yok" />}
          </div>
          {mem.heap && (
            <div className="mt-4 border-t border-line pt-3">
              <KeyValue rows={[
                ["C heap (_Min_Heap_Size)", bytes(mem.heap.c_heap_reserved)],
                ["Ana yığın (MSP)", bytes(mem.heap.main_stack_reserved)],
                ["FreeRTOS ucHeap", bytes(mem.heap.rtos_heap)],
              ]} />
            </div>
          )}
        </Card>
        <Card title="Modül başına RAM" subtitle=".data + .bss (bayt)">
          <BarList items={[...modules].sort((a, b) => b.ram - a.ram).filter((m) => m.ram > 0).slice(0, 14).map((m) => ({ key: m.module, label: m.module, value: m.ram }))} format={bytes} />
        </Card>
        <Card title="Modül başına Flash" subtitle=".text + .rodata + .data yükleme görüntüsü">
          <BarList color="#00a888" items={[...modules].sort((a, b) => b.flash - a.flash).filter((m) => m.flash > 0).slice(0, 14).map((m) => ({ key: m.module, label: m.module, value: m.flash }))} format={bytes} />
        </Card>
      </div>

      <Card bodyClass="p-0">
        <div className="px-4 pt-2">
          <Tabs value={tab} onChange={setTab} tabs={[
            { key: "tasks", label: "FreeRTOS görevleri", count: tasks.length },
            { key: "stack", label: "Fonksiyon yığınları", count: fns.length },
            { key: "symbols", label: "En büyük semboller" },
            { key: "sections", label: "Bölümler", count: (mem.sections ?? []).length },
            { key: "findings", label: "Bellek bulguları", count: mf.data?.total },
          ]} />
        </div>

        {tab === "tasks" && (
          <div className="space-y-4 p-4">
            {!rt.detected ? <Empty small text="FreeRTOS tespit edilmedi" /> : (
              <>
                <div className="overflow-x-auto">
                  <table className="tbl">
                    <thead><tr><th>Görev</th><th>Giriş fonksiyonu</th><th className="text-right">Öncelik</th><th className="text-right">Ayrılan</th><th className="whitespace-nowrap text-right">Gerekli (en kötü)</th><th className="w-[120px]">Kullanım</th><th>Durum</th><th>En derin çağrı zinciri</th><th className="text-right">CPU</th></tr></thead>
                    <tbody>
                      {tasks.map((t) => {
                        const [stt, lbl] = TASK_STATUS[t.status] ?? ["not_evaluated", t.status];
                        return (
                          <tr key={t.name + t.entry}>
                            <td className="text-ink">{t.name}</td>
                            <td><button className="mono text-[12px] text-accent hover:underline" onClick={() => src(t.file, t.line)}>{t.entry}</button>
                              <div className="mono text-[11px] text-muted">{t.stack_expr || "?"}</div>
                              {(t.notes ?? []).map((n) => <div key={n} className="text-[11px] text-muted">{n}</div>)}</td>
                            <td className="text-right">{t.priority ?? "–"}</td>
                            <td className="text-right">{bytes(t.allocated)}
                              {t.allocation && <div className="text-[11px] text-muted" title={t.allocation === "static" ? "xTaskCreateStatic: stack ve TCB uygulama belleğinden; FreeRTOS heap'ini kullanmaz" : "Stack ve TCB configTOTAL_HEAP_SIZE bütçesinden ayrılır"}>{t.allocation === "static" ? "statik" : "heap"}</div>}</td>
                            <td className="text-right">{bytes(t.required)}<div className="whitespace-nowrap text-[11px] text-muted">yığın {bytes(t.worst_case)}</div><div className="whitespace-nowrap text-[11px] text-muted">+ bağlam {bytes(t.overhead)}</div></td>
                            <td>
                              <Meter value={Math.min(100, t.usage_pct ?? 0)} color={usageColor(t.usage_pct, 100 - (th.task_stack_margin_pct ?? 20), 100)} />
                              <div className="mt-1 text-[11.5px] text-ink-2">{t.usage_pct !== null ? pct(t.usage_pct) : "–"}</div>
                            </td>
                            <td><StatusBadge status={stt} label={lbl} />
                              {t.status === "overflow" && overflowReason(t) && <div className="mt-1 max-w-[220px] text-[11px] text-muted" title={overflowReason(t)}>{overflowReason(t)!.length > 90 ? `${overflowReason(t)!.slice(0, 90)}…` : overflowReason(t)}</div>}
                              {t.fault_path_required ? <div className={"mt-1 text-[11px] " + (t.fault_path_overflow ? "text-warn" : "text-muted")}
                                title={`${(t.fault_handlers ?? []).join(", ")} tetiklenirse gereken stack (hata işleyici dahil)`}>
                                hata yolu {bytes(t.fault_path_required)}{t.fault_path_overflow ? " · aşıyor" : ""}</div> : null}</td>
                            <td className="mono max-w-[320px] text-[11.5px] text-ink-2">{t.path.join(" → ")}
                              {t.estimated_callees.length > 0 && <div className="text-[11px] text-muted">* tahmini: {t.estimated_callees.join(", ")}</div>}</td>
                            <td className="text-right">{t.cpu_pct !== null ? pct(t.cpu_pct) : "–"}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
                <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                  <div className="rounded-lg border border-line p-3">
                    <h3 className="mb-2 text-[12px] font-semibold text-muted">FreeRTOSConfig.h</h3>
                    <KeyValue rows={[
                      ["Kernel sürümü", kernel.version ?? "–"],
                      ["Port", kernel.port ?? "–"],
                      ["Heap şeması / boyutu", <span>{`${kernel.heap_scheme ?? "belirlenemedi"} · ${bytes(kernel.total_heap)}`}{kernel.heap_scheme_source ? <span className="text-muted"> ({kernel.heap_scheme_source})</span> : null}</span>],
                      ["configCHECK_FOR_STACK_OVERFLOW", <span className={kernel.check_stack_overflow ? "" : "text-bad"}>{String(kernel.check_stack_overflow ?? "–")}</span>],
                      ["configUSE_MALLOC_FAILED_HOOK", String(kernel.malloc_failed_hook ?? "–")],
                      ["configASSERT", kernel.assert_defined ? "tanımlı" : <span className="text-bad">tanımsız</span>],
                      ["Tick hızı", kernel.tick_rate_hz ? `${num(kernel.tick_rate_hz)} Hz` : "–"],
                      ["Maks. öncelik", String(kernel.max_priorities ?? "–")],
                      ["Runtime istatistikleri", kernel.run_time_stats ? "açık" : "kapalı"],
                    ]} />
                  </div>
                  <div className="rounded-lg border border-line p-3 text-[12.5px] leading-relaxed text-ink-2">
                    <h3 className="mb-2 text-[12px] font-semibold text-muted">Yöntem ve CPU zamanlaması</h3>
                    <p>Gerekli yığın = giriş fonksiyonundan başlayan çağrı grafiğindeki en derin yol (GCC <span className="mono">-fstack-usage</span> çerçeveleri) + bağlam kaydı ({bytes(rt.context_overhead)}{rt.fpu ? ", FPU dahil" : ""}). Kütüphane fonksiyonları (*) için muhafazakâr tahminler kullanılır.</p>
                    <p className="mt-2">
                      CPU yükü: {rt.cpu_load_pct !== null && rt.cpu_load_pct !== undefined ? <b className="text-ink">{pct(rt.cpu_load_pct)}</b> : "ölçüm yok"}.
                      Hedef kartta <span className="mono">vTaskGetRunTimeStats()</span> / <span className="mono">uxTaskGetStackHighWaterMark()</span> çıktısı esqa.yml
                      <span className="mono"> memory.runtime_stats</span> ile verilirse görev başına CPU yüzdesi ve ölçülen yığın kullanımı bu tabloda gösterilir. Statik analiz WCET garantisi vermez.
                    </p>
                  </div>
                </div>
              </>
            )}
          </div>
        )}

        {tab === "stack" && (
          <div className="p-4">
            <div className="max-h-[520px] overflow-auto rounded-lg border border-line">
              <table className="tbl">
                <thead><tr><th>Fonksiyon</th><th>Konum</th><th className="text-right">Çerçeve</th><th className="text-right">En kötü durum</th><th>Çağrı zinciri</th><th>Uyarılar</th></tr></thead>
                <tbody>
                  {[...fns].sort((a, b) => b.worst_case - a.worst_case).slice(0, 150).map((f) => (
                    <tr key={`${f.file}:${f.name}`}>
                      <td className="mono text-[12px] text-ink">{f.name}</td>
                      <td>{f.file ? <button className="mono text-[11.5px] text-accent hover:underline" onClick={() => src(f.file, f.line)}>{f.file}:{f.line}</button> : <span className="text-muted">–</span>}</td>
                      <td className={`text-right ${f.frame >= (th.function_stack_error ?? 2048) ? "text-bad" : f.frame >= (th.function_stack_warning ?? 512) ? "text-warn" : ""}`}>{bytes(f.frame)}</td>
                      <td className="text-right font-semibold">{bytes(f.worst_case)}</td>
                      <td className="mono max-w-[360px] text-[11.5px] text-ink-2">{f.path.join(" → ")}</td>
                      <td className="text-[11.5px]">
                        {f.recursive && <span className="chip mr-1 text-bad">özyineleme</span>}
                        {f.indirect && <span className="chip mr-1 text-warn">dolaylı çağrı</span>}
                        {f.unbounded && <span className="chip mr-1 text-warn">sınırsız</span>}
                        {f.qualifier.includes("dynamic") && <span className="chip mr-1 text-warn">dinamik (VLA/alloca)</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {st.isr?.handlers && (
              <div className="mt-4">
                <h3 className="mb-2 text-[12px] font-semibold text-muted">Kesme servis rutinleri (MSP üzerinde)</h3>
                <div className="flex flex-wrap gap-1.5">{st.isr.handlers.map((h: { name: string; worst_case: number; definitions?: string[] }) => <span key={h.name} className="chip mono" title={(h.definitions ?? []).join("\n") || undefined}>{h.name} · {bytes(h.worst_case)}{(h.definitions?.length ?? 0) > 1 ? ` (${h.definitions!.length} tanım)` : ""}</span>)}</div>
              </div>
            )}
          </div>
        )}

        {tab === "symbols" && (
          <div className="grid grid-cols-1 gap-4 p-4 lg:grid-cols-2">
            {(["largest_ram_symbols", "largest_flash_symbols"] as const).map((k) => (
              <div key={k}>
                <h3 className="mb-2 text-[12px] font-semibold text-muted">{k === "largest_ram_symbols" ? "RAM" : "Flash"} – en büyük 20 sembol</h3>
                <table className="tbl">
                  <thead><tr><th>Sembol</th><th>Bölüm</th><th>Adres</th><th className="text-right">Boyut</th></tr></thead>
                  <tbody>{((mem[k] ?? []) as Sym[]).slice(0, 20).map((s) => (
                    <tr key={s.name + s.addr}><td className="mono text-[12px]">{s.name}</td><td className="mono text-[12px] text-muted">{s.section}</td><td className="mono text-[11.5px] text-muted">{s.addr}</td><td className="text-right">{bytes(s.size)}</td></tr>
                  ))}</tbody>
                </table>
              </div>
            ))}
          </div>
        )}

        {tab === "sections" && (
          <div className="p-4">
            <table className="tbl">
              <thead><tr><th>Bölüm</th><th>Tür</th><th>VMA</th><th>LMA</th><th>Bölge</th><th className="text-right">Boyut</th></tr></thead>
              <tbody>{((mem.sections ?? []) as Section[]).map((s) => (
                <tr key={s.name}><td className="mono text-[12px]">{s.name}</td><td className="text-ink-2">{s.type}</td><td className="mono text-[12px] text-muted">{s.addr}</td>
                  <td className="mono text-[12px] text-muted">{s.lma}</td><td>{s.region}{s.load_region ? ` (yük: ${s.load_region})` : ""}</td><td className="text-right">{bytes(s.size)}</td></tr>
              ))}</tbody>
            </table>
            <p className="mt-2 text-[12px] text-muted">Kaynak: <span className="mono">{mem.elf}</span>{mem.map ? <> · <span className="mono">{mem.map}</span></> : null}</p>
          </div>
        )}

        {tab === "findings" && (mf.isLoading ? <Loading /> : <FindingTable items={mf.data?.items ?? []} onOpen={setOpen} />)}
      </Card>
      <FindingDrawer finding={open} onClose={() => setOpen(null)} />
    </div>
  );
}

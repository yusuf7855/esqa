import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { AlertOctagon, Bug, CheckCircle2, Cpu, GitCompare, HardDrive, Layers, ShieldAlert, ShieldCheck, XCircle } from "lucide-react";
import { api, type Finding } from "../lib/api";
import { useProject, useProjectId, usePreviousRun, useRun, useRunLink } from "../lib/hooks";
import { CAT_TR, SERIES, bytes, gradeColor, num, num1, pct, scoreColor, usageColor } from "../lib/format";
import { BarList, Card, Empty, ErrorBox, Kpi, Loading, Meter, Notice, SeverityBar, StatusBadge } from "../components/ui";
import { FindingDrawer, FindingTable } from "../components/Findings";
import { FindingsTrend, ScoreTrend } from "../components/charts";
import { ScoreInfo } from "../components/ScoreInfo";

function ScoreDial({ score, grade }: { score: number; grade: string }) {
  // Half-ring gauge: one headline value with its grade.
  const r = 62, c = Math.PI * r;
  const p = Math.max(0, Math.min(100, score)) / 100;
  const col = scoreColor(score);
  return (
    <svg viewBox="0 0 160 96" className="h-[120px] w-[200px]" role="img" aria-label={`Kalite skoru ${num1(score)}, not ${grade}`}>
      <path d="M 18 86 A 62 62 0 0 1 142 86" fill="none" stroke="#262c38" strokeWidth="12" strokeLinecap="round" />
      <path d="M 18 86 A 62 62 0 0 1 142 86" fill="none" stroke={col} strokeWidth="12" strokeLinecap="round"
        strokeDasharray={`${c * p} ${c}`} />
      <text x="80" y="70" textAnchor="middle" fill="#efefef" fontSize="30" fontWeight="600">{num1(score)}</text>
      <text x="80" y="88" textAnchor="middle" fill={gradeColor(grade)} fontSize="12" fontWeight="700">Not {grade} / 100</text>
    </svg>
  );
}

export default function Overview() {
  const pid = useProjectId();
  const project = useProject();
  const link = useRunLink();
  const navigate = useNavigate();
  const { rid, result: run, isLoading, error } = useRun();
  const prev = usePreviousRun();
  const [open, setOpen] = useState<Finding | null>(null);
  const trend = useQuery({ queryKey: ["trend", pid, 30], queryFn: () => api.trend(pid, 30), enabled: !!pid });
  const top = useQuery({
    queryKey: ["findings", rid, "top"],
    queryFn: () => api.findings(rid!, { severity: "critical,high", limit: 12, facets: false }),
    enabled: !!rid,
  });

  if (!rid) {
    return project.isLoading ? <Loading /> : (
      <Empty text="Bu proje için henüz tamamlanmış bir analiz yok." icon={<Layers size={28} />}>
        <p className="max-w-md text-[12.5px]">Sağ üstteki <b className="text-ink">Analizi Çalıştır</b> düğmesiyle ilk analizi başlatın ya da CI hattından <span className="mono">esqa analyze --upload</span> ile sonuç yükleyin.</p>
      </Empty>
    );
  }
  if (isLoading) return <Loading />;
  if (error) return <ErrorBox error={error} />;
  if (!run) return <Loading text="Analiz sürüyor…" />;

  const s = run.summary;
  const ps = prev?.summary ?? null;
  const d = (k: keyof typeof s) => (ps && typeof s[k] === "number" && typeof ps[k] === "number" ? (s[k] as number) - (ps[k] as number) : null);
  const th = (run.config_snapshot as { thresholds?: Record<string, number> }).thresholds ?? {};
  const ramPct = s.ram_total ? (100 * (s.ram_used ?? 0)) / s.ram_total : null;
  const flashPct = s.flash_total ? (100 * (s.flash_used ?? 0)) / s.flash_total : null;
  const gate = run.gate;
  const go = (path: string, extra?: Record<string, string>) => navigate(link(`/p/${pid}/${path}`, extra));

  return (
    <div className="space-y-4">
      {run.status !== "completed" && <Notice tone="bad">Analiz başarısız: {run.error}</Notice>}

      {/* KPI row */}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <Kpi label="Kalite skoru" value={<span style={{ color: scoreColor(s.score) }}>{num1(s.score)}</span>}
          sub={`Not ${s.grade} · ${num(s.loc)} satır kod`} delta={d("score")} deltaGoodWhenDown={false}
          info={<ScoreInfo score={run.score} />} />
        <Kpi label="Aktif bulgu" value={num(s.findings_total)} icon={<Bug size={16} />} tone="#8b949e"
          sub={s.new_findings !== null ? `${num(s.new_findings)} yeni · ${num(s.fixed_findings ?? 0)} düzeltildi` : `${num(s.suppressed)} bastırıldı`}
          delta={d("findings_total")} onClick={() => go("findings")} />
        <Kpi label="Kritik güvenlik açığı" value={<span className={s.critical_security ? "text-bad" : ""}>{num(s.critical_security)}</span>}
          icon={<ShieldAlert size={16} />} tone={s.critical_security ? "#dc3c3d" : "#8b949e"}
          sub={`${num(s.security_vulnerabilities)} güvenlik bulgusu`} delta={d("critical_security")} onClick={() => go("security")} />
        <Kpi label="MISRA ihlali" value={num(s.misra_violations)} icon={<ShieldCheck size={16} />} tone="#8b949e"
          sub={`Standart uyumu ${pct(s.compliance_pct)}`} delta={d("misra_violations")} onClick={() => go("standards")} />
        <Kpi label="RAM kullanımı" value={ramPct !== null ? pct(ramPct) : "–"} icon={<Cpu size={16} />} tone={usageColor(ramPct, th.ram_warning_pct, th.ram_error_pct)}
          sub={s.ram_total ? `${bytes(s.ram_used)} / ${bytes(s.ram_total)}` : "ELF bulunamadı"} delta={s.ram_total ? d("ram_used") : null} deltaFormat={bytes}
          onClick={() => go("memory")} />
        <Kpi label="Flash kullanımı" value={flashPct !== null ? pct(flashPct) : "–"} icon={<HardDrive size={16} />} tone={usageColor(flashPct, th.flash_warning_pct, th.flash_error_pct)}
          sub={s.flash_total ? `${bytes(s.flash_used)} / ${bytes(s.flash_total)}` : "ELF bulunamadı"}
          delta={s.flash_total ? d("flash_used") : null} deltaFormat={bytes} onClick={() => go("memory")} />
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        {/* Score & breakdown */}
        <Card title="Genel kalite" subtitle="Ağırlıklı alt skorlar (0–100)">
          <div className="flex flex-col items-center">
            <ScoreDial score={run.score.overall} grade={run.score.grade} />
          </div>
          <div className="mt-3 space-y-2.5">
            {(["security", "quality", "memory", "architecture", "compliance"] as const).map((k) => {
              const v = run.score[k];
              return (
                <div key={k} className="grid grid-cols-[110px_1fr_44px] items-center gap-3 text-[12.5px]">
                  <span className="text-ink-2">{CAT_TR[k]}</span>
                  {v === null ? (
                    <span className="text-[11.5px] text-muted" title="Ağırlığı diğer bileşenlere dağıtıldı">
                      değerlendirilmedi
                    </span>
                  ) : (
                    <Meter value={v} color={scoreColor(v)} />
                  )}
                  <span className="text-right font-semibold text-ink">{v === null ? "–" : num1(v)}</span>
                </div>
              );
            })}
          </div>
          {run.summary.critical_security > 0 && (
            <p className="mt-3 text-[11.5px] text-muted">Kritik güvenlik bulgusu varken genel skor en fazla 59 olabilir.</p>
          )}
        </Card>

        {/* Trend */}
        <Card title="Kalite trendi" subtitle="Son 30 analiz · noktaya tıklayarak o analizi açın" className="xl:col-span-2"
          actions={<Link to={link(`/p/${pid}/history`)} className="btn-ghost"><GitCompare size={14} />Geçmiş</Link>}>
          {trend.isLoading ? <Loading /> : (
            <ScoreTrend points={trend.data ?? []} height={250}
              minScore={(run.config_snapshot as { quality_gate?: { min_score?: number } }).quality_gate?.min_score}
              onSelect={(id) => navigate(`/p/${pid}/overview?run=${id}`)} />
          )}
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Card title="Önem dağılımı" subtitle={`${num(s.findings_total)} aktif bulgu`}>
          <SeverityBar counts={s.by_severity} onSelect={(sev) => go("findings", { severity: sev })} />
          <div className="mt-5">
            <h3 className="mb-2.5 text-[12px] font-semibold text-muted">Kategoriye göre</h3>
            <BarList items={Object.entries(s.by_category).sort((a, b) => b[1] - a[1])
              .map(([k, v]) => ({ key: k, label: CAT_TR[k] ?? k, value: v }))} onSelect={(k) => go("findings", { category: k })} />
          </div>
        </Card>

        <Card title="Bellek" subtitle="Bölge doluluğu · çizgi uyarı eşiği">
          {run.metrics.memory?.available ? (
            <div className="space-y-4">
              {(run.metrics.memory.regions as Array<{ name: string; used: number; length: number; pct: number; kind: string }>).map((r) => {
                const warn = r.kind === "flash" ? th.flash_warning_pct ?? 85 : th.ram_warning_pct ?? 80;
                const err = r.kind === "flash" ? th.flash_error_pct ?? 95 : th.ram_error_pct ?? 95;
                return (
                  <div key={r.name}>
                    <div className="mb-1.5 flex items-baseline justify-between text-[12.5px]">
                      <span className="text-ink">{r.name} <span className="text-[11px] uppercase text-muted">{r.kind}</span></span>
                      <span className="text-ink-2"><b className="text-ink">{pct(r.pct)}</b> · {bytes(r.used)} / {bytes(r.length)}</span>
                    </div>
                    <Meter value={r.pct} color={usageColor(r.pct, warn, err)} marker={warn} />
                  </div>
                );
              })}
              <div className="grid grid-cols-2 gap-3 border-t border-line pt-3 text-[12.5px]">
                <div><div className="text-muted">En kötü yığın (fonksiyon)</div><div className="font-semibold text-ink">{bytes(s.max_stack_bytes)}</div></div>
                <div><div className="text-muted">FreeRTOS görevleri</div><div className="font-semibold text-ink">
                  {num(run.metrics.freertos?.tasks?.length ?? 0)}
                  {(() => {
                    const n = (run.metrics.freertos?.tasks ?? []).filter((t: { status: string }) => t.status === "overflow").length;
                    return n > 0 && <span className="ml-1 text-[12px] font-medium text-bad">· {num(n)} görevde taşma riski</span>;
                  })()}
                </div></div>
              </div>
            </div>
          ) : <Empty small text="ELF/MAP bulunamadı; derleme komutunu esqa.yml içinde tanımlayın." />}
        </Card>

        <Card title="Standart uyumu" subtitle="Otomatik + manuel kontroller"
          actions={<Link to={link(`/p/${pid}/standards`)} className="btn-ghost">Ayrıntı</Link>}>
          <ul className="space-y-2.5">
            {run.compliance.standards.map((st) => (
              <li key={st.id} className="grid grid-cols-[1fr_auto] items-center gap-x-3 gap-y-1">
                <span className="truncate text-[12.5px] text-ink" title={st.edition}>{st.name}</span>
                <StatusBadge status={st.status} />
                <div className="col-span-2 flex items-center gap-2">
                  <Meter value={st.score_pct ?? 0} color={SERIES[0]} height={5} />
                  <span className="w-10 shrink-0 text-right text-[11.5px] text-muted">{st.score_pct === null ? "–" : pct(st.score_pct, 0)}</span>
                </div>
              </li>
            ))}
          </ul>
          <p className="mt-3 text-[11px] leading-snug text-muted">Otomatik sonuçlar standarda uygunluğu tek başına kanıtlamaz.</p>
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Card title="Kritik ve yüksek önemli bulgular" className="xl:col-span-2" bodyClass="p-0"
          actions={<Link to={link(`/p/${pid}/findings`, { severity: "critical,high" })} className="btn-ghost">Tümü ({num((s.by_severity.critical ?? 0) + (s.by_severity.high ?? 0))})</Link>}>
          {top.isLoading ? <Loading /> : <FindingTable items={top.data?.items ?? []} onOpen={setOpen} compact emptyText="Kritik/yüksek bulgu yok" />}
        </Card>

        <Card title="Kalite kapısı (merge kontrolü)" subtitle={gate.enabled ? (gate.mode === "new" ? "Yalnızca yeni bulgular" : "Tüm bulgular") : "Devre dışı"}>
          <div className={`mb-3 flex items-center gap-2 rounded-lg px-3 py-2.5 text-[14px] font-semibold ${gate.passed ? "bg-ok/10 text-ok" : "bg-bad/10 text-bad"}`}>
            {gate.passed ? <CheckCircle2 size={18} /> : <AlertOctagon size={18} />}
            {gate.passed ? "GEÇTİ – birleştirme engellenmez" : "BAŞARISIZ – birleştirme engellenir"}
          </div>
          <ul className="space-y-2 text-[12.5px]">
            {gate.conditions.map((c) => (
              <li key={c.name} className="flex items-start gap-2">
                {c.passed ? <CheckCircle2 size={14} className="mt-0.5 shrink-0 text-ok" /> : <XCircle size={14} className="mt-0.5 shrink-0 text-bad" />}
                <span className={c.passed ? "text-ink-2" : "text-ink"}>{c.message}</span>
              </li>
            ))}
          </ul>
          {ps && (
            <div className="mt-4 border-t border-line pt-3">
              <h3 className="mb-2 text-[12px] font-semibold text-muted">Önceki analize göre</h3>
              <div className="grid grid-cols-2 gap-2 text-[12.5px]">
                <span className="text-ink-2">Skor</span><span className="text-right text-ink">{num1(ps.score)} → <b>{num1(s.score)}</b></span>
                <span className="text-ink-2">Aktif bulgu</span><span className="text-right text-ink">{num(ps.findings_total)} → <b>{num(s.findings_total)}</b></span>
                <span className="text-ink-2">Yeni / düzeltilen</span><span className="text-right text-ink">{num(s.new_findings ?? 0)} / {num(s.fixed_findings ?? 0)}</span>
              </div>
            </div>
          )}
        </Card>
      </div>

      <Card title="Bulgu trendi" subtitle="Analiz başına aktif bulgular (önem derecesine göre)">
        <FindingsTrend points={trend.data ?? []} height={200} />
      </Card>

      <FindingDrawer finding={open} onClose={() => setOpen(null)} />
    </div>
  );
}

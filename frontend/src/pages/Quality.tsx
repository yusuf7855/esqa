import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api, type Finding } from "../lib/api";
import { useProjectId, useRun, useRunLink } from "../lib/hooks";
import { kindLabel, num, num1, pct } from "../lib/format";
import { BarList, Card, Empty, ErrorBox, Kpi, Loading, PageHeader, Tabs } from "../components/ui";
import { FindingDrawer, FindingTable } from "../components/Findings";
import { Histogram } from "../components/charts";
import { PartScoreInfo } from "../components/ScoreInfo";

interface Fn { file: string; name: string; start_line: number; end_line: number; ccn: number; cognitive: number; nloc: number; params: number; nesting: number; module: string }
interface Clone { a: { file: string; start: number; end: number }; b: { file: string; start: number; end: number }; tokens: number; lines: number; exact: boolean; data?: boolean }

const DEAD_SHORT: Record<string, string> = {
  "unused-function": "fonksiyon", "unused-parameter": "parametre", "unused-variable": "değişken",
  "always-false": "yanlış koşul", "dead-code": "erişilmez kod",
};

export default function Quality() {
  const pid = useProjectId();
  const link = useRunLink();
  const navigate = useNavigate();
  const { rid, result: run, isLoading, error } = useRun();
  const [tab, setTab] = useState<"complexity" | "duplication" | "warnings" | "dead">("complexity");
  const [open, setOpen] = useState<Finding | null>(null);
  const qf = useQuery({
    queryKey: ["findings", rid, "quality"],
    queryFn: () => api.findings(rid!, { category: "quality", limit: 200, facets: false, kind: "" }),
    enabled: !!rid,
  });
  if (isLoading || !run) return isLoading ? <Loading /> : <Empty text="Analiz yok" />;
  if (error) return <ErrorBox error={error} />;
  const m = run.metrics;
  const cx = m.complexity ?? {};
  const th = (run.config_snapshot as { thresholds?: Record<string, number> }).thresholds ?? {};
  const fns: Fn[] = [...(cx.functions ?? [])].sort((a: Fn, b: Fn) => b.ccn - a.ccn);
  const dup = m.duplication ?? {};
  const clones: Clone[] = dup.clones ?? [];
  const gccW: Record<string, number> = m.gcc?.warnings_by_option ?? {};
  const tidy: Record<string, number> = m.clang_tidy?.by_check ?? {};
  const misra: Record<string, number> = m.cppcheck?.misra_by_rule ?? {};
  const arch = m.architecture ?? {};
  const src = (file: string, line: number) => navigate(link(`/p/${pid}/source`, { file, line: String(line) }));
  const hist = Object.entries(cx.ccn_histogram ?? {}).map(([label, value]) => ({ label, value: value as number }));
  const s = run.summary;
  // Every clone block (code + data tables); metrics keep at most 500 of them, largest code clones first.
  const cloneTotal = (dup.clone_count ?? 0) + (dup.data_clone_count ?? 0) || clones.length;
  const deadKinds = Object.entries(s.dead_code_by_kind ?? {}).sort((a, b) => b[1] - a[1]);
  const deadSub = deadKinds.length
    ? deadKinds.map(([k, v]) => `${num(v)} ${DEAD_SHORT[k] ?? kindLabel(k).toLowerCase()}`).join(" · ")
    : undefined;

  return (
    <div className="space-y-4">
      <PageHeader title="Kod Kalitesi" subtitle="MISRA/CERT kuralları, derleyici uyarıları, karmaşıklık, kod tekrarı ve ölü kod" />
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-8">
        <Kpi label="Kalite alt skoru" value={num1(run.score.quality)} info={<PartScoreInfo score={run.score} part="quality" />} />
        <Kpi label="MISRA ihlali" value={num(s.misra_violations)} sub={`${Object.keys(misra).length} farklı kural`} />
        <Kpi label="Derleyici uyarısı" value={num(s.compiler_warnings)} sub="GCC + -fanalyzer" />
        <Kpi label="Ölü kod" value={num(s.dead_code)} sub={deadSub} />
        <Kpi label="Kod tekrarı" value={pct(s.duplication_pct)} sub={`${num(dup.clone_count)} klon bloğu`} />
        <Kpi label="Ort. karmaşıklık" value={num1(s.avg_complexity)} sub={`maks. ${num(s.max_complexity)} (CCN)`} />
        <Kpi label="Fonksiyon" value={num(s.functions)} sub={`${num(s.files)} dosya`} />
        <Kpi label="Kod satırı" value={num(s.loc)} sub={`yorum %${num1((cx.comment_ratio ?? 0) * 100)}`} />
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Card title="MISRA C:2012 ihlalleri (kural bazında)" subtitle="cppcheck MISRA eklentisi"
          actions={<Link className="btn-ghost" to={link(`/p/${pid}/standards`)}>Kural matrisi</Link>}>
          <BarList items={Object.entries(misra).sort((a, b) => b[1] - a[1]).slice(0, 12).map(([k, v]) => ({ key: k, label: `Rule ${k}`, value: v }))}
            onSelect={(k) => navigate(link(`/p/${pid}/findings`, { q: `misra-c2012-${k}` }))} empty="MISRA denetimi kapalı ya da ihlal yok" />
        </Card>
        <Card title="Derleyici uyarıları" subtitle={`${m.gcc?.compiler ?? "gcc"} · -Wall -Wextra + analyzer`}>
          <BarList items={Object.entries(gccW).sort((a, b) => b[1] - a[1]).slice(0, 12).map(([k, v]) => ({ key: k, label: <span className="mono text-[12px]">{k}</span>, value: v }))}
            empty="Uyarı yok" />
        </Card>
        <Card title="clang-tidy denetimleri" subtitle="bugprone · cert · clang-analyzer · misc">
          <BarList items={Object.entries(tidy).sort((a, b) => b[1] - a[1]).slice(0, 12).map(([k, v]) => ({ key: k, label: <span className="mono text-[12px]">{k}</span>, value: v }))}
            empty="Bulgu yok" />
        </Card>
      </div>

      <Card bodyClass="p-0">
        <div className="px-4 pt-2">
          <Tabs value={tab} onChange={setTab} tabs={[
            { key: "complexity", label: "Karmaşıklık", count: cx.over_threshold },
            { key: "duplication", label: "Kod tekrarı", count: cloneTotal },
            { key: "dead", label: "Ölü kod", count: s.dead_code },
            { key: "warnings", label: "Kalite bulguları", count: qf.data?.total },
          ]} />
        </div>
        {tab === "complexity" && (
          <div className="grid grid-cols-1 gap-4 p-4 xl:grid-cols-[360px_1fr]">
            <div>
              <h3 className="mb-2 text-[12px] font-semibold text-muted">Döngüsel karmaşıklık (CCN) dağılımı</h3>
              <Histogram data={hist} xLabel="CCN" />
              <p className="mt-2 text-[12px] text-muted">Eşikler: uyarı &gt; {th.ccn_warning ?? 10}, hata &gt; {th.ccn_error ?? 20}. IEC 61508-3 Tablo B.9 modüler yaklaşım önerir.</p>
            </div>
            <div className="max-h-[460px] overflow-auto rounded-lg border border-line">
              <table className="tbl">
                <thead><tr><th>Fonksiyon</th><th>Dosya</th><th className="text-right">CCN</th><th className="text-right">Bilişsel</th><th className="text-right">NLOC</th><th className="text-right">Parametre</th><th className="text-right">İç içelik</th></tr></thead>
                <tbody>
                  {fns.slice(0, 100).map((f) => (
                    <tr key={`${f.file}:${f.name}:${f.start_line}`} className="cursor-pointer" onClick={() => src(f.file, f.start_line)}>
                      <td className="mono text-[12px] text-ink">{f.name}</td>
                      <td className="mono text-[12px] text-muted">{f.file}:{f.start_line}</td>
                      <td className={`text-right font-semibold ${f.ccn > (th.ccn_error ?? 20) ? "text-bad" : f.ccn > (th.ccn_warning ?? 10) ? "text-warn" : "text-ink"}`}>{f.ccn}</td>
                      <td className="text-right text-ink-2">{f.cognitive}</td>
                      <td className={`text-right ${f.nloc > (th.nloc_warning ?? 80) ? "text-warn" : "text-ink-2"}`}>{f.nloc}</td>
                      <td className={`text-right ${f.params > (th.params_warning ?? 6) ? "text-warn" : "text-ink-2"}`}>{f.params}</td>
                      <td className={`text-right ${f.nesting > (th.nesting_warning ?? 4) ? "text-warn" : "text-ink-2"}`}>{f.nesting}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
        {tab === "duplication" && (
          <div className="p-4">
            <p className="mb-3 text-[12.5px] text-muted">
              Token tabanlı klon tespiti (en az {num(dup.min_tokens)} token{dup.normalized ? ", tanımlayıcılar normalize edilerek" : ""}).
              {" "}{num(dup.duplicated_lines)} / {num(dup.code_lines)} kod satırı tekrarlı ({pct(dup.duplication_pct)}).
              {dup.data_clone_count ? ` Ayrıca ${num(dup.data_clone_count)} veri/yapılandırma tablosu tekrarı (${num(dup.data_table_duplicated_lines)} satır) bilgi amaçlı listelenir; orana dahil edilmez.` : ""}
              {clones.length < cloneTotal ? ` Tabloda ${num(cloneTotal)} bloğun en büyük ${num(clones.length)} tanesi (önce kod klonları) gösteriliyor.` : ""}
            </p>
            {clones.length === 0 ? <Empty small text="Kod tekrarı bulunmadı" /> : (
              <table className="tbl">
                <thead><tr><th>Blok A</th><th>Blok B</th><th className="text-right">Satır</th><th className="text-right">Token</th><th>Tip</th></tr></thead>
                <tbody>
                  {clones.map((c, i) => (
                    <tr key={i}>
                      <td><button className="mono text-[12px] text-accent hover:underline" onClick={() => src(c.a.file, c.a.start)}>{c.a.file}:{c.a.start}–{c.a.end}</button></td>
                      <td><button className="mono text-[12px] text-accent hover:underline" onClick={() => src(c.b.file, c.b.start)}>{c.b.file}:{c.b.start}–{c.b.end}</button></td>
                      <td className="text-right">{c.lines}</td>
                      <td className="text-right">{c.tokens}</td>
                      <td className="text-ink-2">{c.data ? "Veri tablosu (orana dahil değil)" : c.exact ? "Birebir (Tip-1)" : "Yeniden adlandırılmış (Tip-2)"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}
        {tab === "dead" && (
          <div className="space-y-4 p-4">
            {deadKinds.length > 0 && (
              <div className="flex flex-wrap items-center gap-2 text-[12.5px]">
                <span className="text-muted">Aktif ölü kod bulguları ({num(s.dead_code)}):</span>
                {deadKinds.map(([k, v]) => (
                  <Link key={k} className="chip hover:text-ink" to={link(`/p/${pid}/findings`, { kind: k })}>
                    {kindLabel(k)} <span className="text-muted">{num(v)}</span>
                  </Link>
                ))}
              </div>
            )}
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <div>
                <h3 className="mb-2 text-[12px] font-semibold text-muted">Hiç çağrılmayan fonksiyonlar ({num(arch.unused_functions?.length ?? 0)})</h3>
                {(arch.unused_functions ?? []).length === 0 ? <Empty small text="Yok" /> : (
                  <table className="tbl"><thead><tr><th>Fonksiyon</th><th>Konum</th><th>Bağlantı</th></tr></thead>
                    <tbody>{arch.unused_functions.map((u: { name: string; file: string; line: number; static: boolean }) => (
                      <tr key={u.file + u.name} className="cursor-pointer" onClick={() => src(u.file, u.line)}>
                        <td className="mono text-[12px]">{u.name}</td><td className="mono text-[12px] text-muted">{u.file}:{u.line}</td>
                        <td className="text-ink-2">{u.static ? "static" : "extern"}</td></tr>
                    ))}</tbody></table>
                )}
                <p className="mt-2 text-[11.5px] text-muted">Kesme vektör tablosundan çağrılan *_Handler fonksiyonları ve adres alınanlar kullanılmış sayılır.</p>
              </div>
              <div>
                <h3 className="mb-2 text-[12px] font-semibold text-muted">Kullanılmayan #include ({num(arch.unused_includes?.length ?? 0)})</h3>
                <p className="mb-2 text-[11.5px] text-muted">Bilgi amaçlıdır; ölü kod sayısına ve skora dahil edilmez.</p>
                {(arch.unused_includes ?? []).length === 0 ? <Empty small text="Yok" /> : (
                  <table className="tbl"><thead><tr><th>Dosya</th><th>Başlık</th></tr></thead>
                    <tbody>{arch.unused_includes.map((u: { file: string; line: number; header: string }) => (
                      <tr key={u.file + u.header} className="cursor-pointer" onClick={() => src(u.file, u.line)}>
                        <td className="mono text-[12px]">{u.file}:{u.line}</td><td className="mono text-[12px] text-muted">{u.header}</td></tr>
                    ))}</tbody></table>
                )}
              </div>
            </div>
          </div>
        )}
        {tab === "warnings" && (qf.isLoading ? <Loading /> : <FindingTable items={qf.data?.items ?? []} onOpen={setOpen} />)}
      </Card>
      <FindingDrawer finding={open} onClose={() => setOpen(null)} />
    </div>
  );
}

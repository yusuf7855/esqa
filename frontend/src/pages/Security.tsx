import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ExternalLink, KeyRound, Package, ShieldAlert, Zap } from "lucide-react";
import { api, type Finding } from "../lib/api";
import { useProjectId, useRun, useRunLink } from "../lib/hooks";
import { SEV_COLOR, kindLabel, num, num1 } from "../lib/format";
import { BarList, Card, Empty, ErrorBox, Kpi, Loading, Notice, PageHeader, SeverityBadge, SeverityBar, StatusBadge, Tabs } from "../components/ui";
import { FindingDrawer, FindingTable } from "../components/Findings";
import { PartScoreInfo } from "../components/ScoreInfo";

interface Component { key: string; name: string; version: string | null; supplier: string | null; path: string; evidence: string; license: string | null; purl: string | null; cpe: string | null; type: string; source: string }
interface Vuln { component: string; version: string; id: string; cvss: number | null; severity: string; applicable: boolean; summary: string; fixed: string[]; references: string[]; reason?: string }
interface Shared { variable: string; file: string; line: number; volatile: boolean; size: number; isr_contexts: string[]; task_contexts: string[]; issues: string[] }

const CWE_NAMES: Record<number, string> = {
  119: "Bellek tamponu sınırları", 120: "Klasik tampon taşması", 121: "Yığın tabanlı taşma", 125: "Sınır dışı okuma", 787: "Sınır dışı yazma",
  476: "NULL işaretçi", 416: "Serbest bırakılmış bellek", 415: "Çift free", 401: "Bellek sızıntısı", 457: "İlklendirilmemiş değişken",
  190: "Tamsayı taşması", 369: "Sıfıra bölme", 362: "Yarış durumu", 366: "İş parçacığı yarışı", 667: "Hatalı kilitleme",
  134: "Biçim dizgisi", 676: "Tehlikeli fonksiyon", 798: "Gömülü kimlik bilgisi", 321: "Gömülü anahtar", 338: "Zayıf PRNG",
  208: "Zamanlama yan kanalı", 20: "Girdi doğrulama", 129: "Dizi indeksi doğrulama", 789: "Kontrolsüz ayırma boyutu",
  937: "Bilinen zafiyetli bileşen", 1395: "Zafiyetli 3. taraf bileşene bağımlılık", 562: "Yerel adres döndürme", 170: "Sonlandırma hatası",
  762: "Uyumsuz bellek yönetimi", 590: "Heap olmayan belleği free", 1335: "Hatalı bit kaydırma", 467: "İşaretçi üzerinde sizeof",
  561: "Ölü kod", 563: "Kullanılmayan atama", 674: "Kontrolsüz özyineleme", 1341: "Çoklu kapatma", 252: "Kontrol edilmeyen dönüş değeri",
  681: "Sayısal dönüşüm hatası", 197: "Sayısal kırpma", 195: "İşaretli/işaretsiz dönüşüm",
  259: "Gömülü parola", 269: "Ayrıcalık yönetimi", 330: "Yetersiz rastgelelik", 327: "Kırık kriptografik algoritma",
  665: "Hatalı ilklendirme", 704: "Hatalı tip dönüşümü", 758: "Tanımsız davranış", 484: "break eksik", 1164: "Gereksiz kod",
  628: "Hatalı argümanla çağrı", 843: "Tip karışıklığı", 908: "İlklendirilmemiş kaynak", 824: "İlklendirilmemiş işaretçi",
};

export default function Security() {
  const pid = useProjectId();
  const link = useRunLink();
  const navigate = useNavigate();
  const { rid, result: run, isLoading, error } = useRun();
  const [tab, setTab] = useState<"findings" | "concurrency" | "sbom" | "vulns" | "secrets">("findings");
  const [open, setOpen] = useState<Finding | null>(null);
  const sf = useQuery({ queryKey: ["findings", rid, "security"], queryFn: () => api.findings(rid!, { category: "security", limit: 1000, facets: false }), enabled: !!rid });
  const items = useMemo(() => sf.data?.items ?? [], [sf.data]);
  const byCwe = useMemo(() => {
    const m = new Map<number, number>();
    for (const f of items) for (const c of f.cwe.slice(0, 1)) m.set(c, (m.get(c) ?? 0) + 1);
    return [...m.entries()].sort((a, b) => b[1] - a[1]);
  }, [items]);
  const bySev = useMemo(() => items.reduce<Record<string, number>>((a, f) => ({ ...a, [f.severity]: (a[f.severity] ?? 0) + 1 }), {}), [items]);
  const byKind = useMemo(() => {
    const m = new Map<string, number>();
    for (const f of items) m.set(f.kind, (m.get(f.kind) ?? 0) + 1);
    return [...m.entries()].sort((a, b) => b[1] - a[1]);
  }, [items]);

  if (isLoading) return <Loading />;
  if (error) return <ErrorBox error={error} />;
  if (!run) return <Empty text="Analiz yok" />;
  const mt = run.metrics;
  const comps: Component[] = mt.sbom?.components ?? [];
  const vulns: Vuln[] = mt.dependency_vulns?.vulnerabilities ?? [];
  const shared: Shared[] = mt.concurrency?.shared_variables ?? [];
  const secrets = items.filter((f) => f.kind === "hardcoded-credential" || f.kind === "hardcoded-secret" || f.tool === "gitleaks");
  const protocol = items.filter((f) => f.rule_id.includes("protocol") || f.kind === "unchecked-input");
  const insecure: Record<string, number> = mt.insecure_api?.by_function ?? {};
  const iec = run.compliance.standards.find((s) => s.id.startsWith("IEC 62443") || s.id.includes("62443"));
  const src = (file: string, line: number) => navigate(link(`/p/${pid}/source`, { file, line: String(line) }));

  return (
    <div className="space-y-4">
      <PageHeader title="Güvenlik" subtitle="Bellek güvenliği, işaretçi hataları, yarış durumları, güvensiz API, protokol girdi doğrulama, gizli bilgi taraması, SBOM ve bağımlılık zafiyetleri" />
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <Kpi label="Güvenlik alt skoru" value={num1(run.score.security)} info={<PartScoreInfo score={run.score} part="security" />} />
        <Kpi label="Güvenlik bulgusu" value={num(items.length)} icon={<ShieldAlert size={16} />} tone="#8b949e" />
        <Kpi label="Kritik" value={<span className={bySev.critical ? "text-bad" : ""}>{num(bySev.critical ?? 0)}</span>} sub={`${num(bySev.high ?? 0)} yüksek`} />
        <Kpi label="Zafiyetli bağımlılık" value={num(vulns.filter((v) => v.applicable).length)} icon={<Package size={16} />} tone="#8b949e" sub={`${num(comps.length)} bileşen · ${num(mt.dependency_vulns?.database_entries)} kayıtlık DB`} onClick={() => setTab("vulns")} />
        <Kpi label="Gizli bilgi (secret)" value={<span className={secrets.length ? "text-bad" : ""}>{num(secrets.length)}</span>} icon={<KeyRound size={16} />} tone="#8b949e" onClick={() => setTab("secrets")} />
        <Kpi label="Paylaşılan değişken yarışı" value={num(shared.length)} icon={<Zap size={16} />} tone="#8b949e" sub="ISR ↔ görev / görev ↔ görev" onClick={() => setTab("concurrency")} />
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Card title="CWE dağılımı" subtitle="Bulgunun birincil CWE sınıfı · tıklayın: filtrele">
          <BarList items={byCwe.slice(0, 12).map(([c, n]) => ({ key: String(c), label: <span><span className="mono text-[11.5px] text-muted">CWE-{c}</span> {CWE_NAMES[c] ?? ""}</span>, value: n }))}
            onSelect={(k) => navigate(link(`/p/${pid}/findings`, { cwe: k, category: "security" }))} />
        </Card>
        <Card title="Zafiyet türleri" subtitle="Önem dağılımı ve tür bazında sayılar">
          <SeverityBar counts={bySev} />
          <div className="mt-4">
            <BarList items={byKind.slice(0, 10).map(([k, n]) => ({ key: k, label: kindLabel(k), value: n }))}
              onSelect={(k) => navigate(link(`/p/${pid}/findings`, { kind: k }))} />
          </div>
        </Card>
        <Card title="Güvensiz fonksiyon kullanımı" subtitle="CERT C / MISRA 21.x yasaklı API listesi">
          <BarList color="#e76624" items={Object.entries(insecure).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({ key: k, label: <span className="mono">{k}()</span>, value: v }))} empty="Yasaklı API kullanımı yok" />
          <div className="mt-4 border-t border-line pt-3">
            <h3 className="mb-2 text-[12px] font-semibold text-muted">Protokol / dış girdi doğrulama</h3>
            {protocol.length ? (
              <ul className="space-y-1.5 text-[12.5px]">
                {protocol.slice(0, 6).map((f) => (
                  <li key={f.fingerprint} className="flex items-start gap-2">
                    <span className="mt-1 h-2 w-2 shrink-0 rounded-full" style={{ background: SEV_COLOR[f.severity] }} />
                    <button className="text-left text-ink-2 hover:text-ink" onClick={() => setOpen(f)}>{f.title} <span className="mono text-[11px] text-muted">{f.location.file?.split("/").pop()}:{f.location.line}</span></button>
                  </li>
                ))}
              </ul>
            ) : <p className="text-[12.5px] text-muted">Doğrulanmamış girdi bulgusu yok</p>}
          </div>
        </Card>
      </div>

      <Card bodyClass="p-0">
        <div className="px-4 pt-2">
          <Tabs value={tab} onChange={setTab} tabs={[
            { key: "findings", label: "Güvenlik bulguları", count: items.length },
            { key: "concurrency", label: "Eşzamanlılık", count: shared.length },
            { key: "vulns", label: "Bağımlılık zafiyetleri", count: vulns.length },
            { key: "sbom", label: "SBOM", count: comps.length },
            { key: "secrets", label: "Gizli bilgiler", count: secrets.length },
          ]} />
        </div>
        {tab === "findings" && (sf.isLoading ? <Loading /> : <FindingTable items={items} onOpen={setOpen} />)}
        {tab === "concurrency" && (
          <div className="space-y-3 p-4">
            {shared.length === 0 ? <Empty small text="Korumasız paylaşılan değişken bulunmadı" /> : (
              <table className="tbl">
                <thead><tr><th>Değişken</th><th>Tanım</th><th>ISR bağlamı</th><th>Görev bağlamı</th><th>volatile</th><th>Sorunlar</th></tr></thead>
                <tbody>{shared.map((v) => (
                  <tr key={v.file + v.variable}>
                    <td className="mono text-[12px] text-ink">{v.variable}</td>
                    <td><button className="mono text-[12px] text-accent hover:underline" onClick={() => src(v.file, v.line)}>{v.file}:{v.line}</button></td>
                    <td className="mono text-[12px] text-ink-2">{v.isr_contexts.join(", ") || "–"}</td>
                    <td className="mono text-[12px] text-ink-2">{v.task_contexts.join(", ") || "–"}</td>
                    <td>{v.volatile ? <StatusBadge status="pass" label="evet" /> : <StatusBadge status="fail" label="hayır" />}</td>
                    <td className="space-x-1">{v.issues.map((i) => <span key={i} className="chip">{kindLabel(i)}</span>)}</td>
                  </tr>
                ))}</tbody>
              </table>
            )}
            <p className="text-[12px] leading-relaxed text-muted">
              Yöntem: libclang ile her ISR (vektör tablosu *_Handler) ve her FreeRTOS görev giriş fonksiyonundan erişilebilen fonksiyonlar bulunur; aynı globale
              farklı bağlamlardan en az bir yazma ile erişiliyor ve erişim kritik bölge (taskENTER_CRITICAL, __disable_irq, mutex) dışında ise yarış raporlanır.
              Statik analiz zaman davranışını bilmediğinden sonuçlar gözden geçirilmelidir.
            </p>
          </div>
        )}
        {tab === "vulns" && (
          <div className="p-4">
            {vulns.length === 0 ? <Empty small text="Bilinen zafiyet eşleşmedi" /> : (
              <table className="tbl">
                <thead><tr><th>Kimlik</th><th>Bileşen</th><th>Önem</th><th className="text-right">CVSS</th><th>Uygulanabilir</th><th>Özet</th><th>Düzeltilmiş sürüm</th></tr></thead>
                <tbody>{vulns.map((v) => (
                  <tr key={v.id + v.component}>
                    <td><a className="mono inline-flex items-center gap-1 text-[12px] text-accent hover:underline" href={v.references[0] ?? `https://nvd.nist.gov/vuln/detail/${v.id}`} target="_blank" rel="noreferrer">{v.id}<ExternalLink size={11} /></a></td>
                    <td className="text-ink">{v.component} <span className="mono text-[12px] text-muted">{v.version}</span></td>
                    <td><SeverityBadge severity={v.severity} /></td>
                    <td className="text-right">{v.cvss ?? "–"}</td>
                    <td>{v.applicable ? <StatusBadge status="fail" label="Evet" /> : <span title={v.reason}><StatusBadge status="not_applicable" label="Hayır" /></span>}</td>
                    <td className="max-w-[480px] text-[12.5px] text-ink-2">{v.summary}{!v.applicable && v.reason && <div className="text-[11.5px] text-muted">{v.reason}</div>}</td>
                    <td className="mono text-[12px] text-ok">{v.fixed.join(", ") || "–"}</td>
                  </tr>
                ))}</tbody>
              </table>
            )}
            <p className="mt-3 text-[12px] text-muted">Çevrimdışı, kürasyonlu CVE veritabanı (OSV aralık biçimi) kullanılır; port/yapılandırma koşulları değerlendirilerek uygulanamayan zafiyetler bilgi seviyesine indirilir. esqa.yml ile ek veritabanı veya OSV çevrimiçi sorgusu açılabilir.</p>
          </div>
        )}
        {tab === "sbom" && (
          <div className="p-4">
            {comps.length === 0 ? <Empty small text="3. taraf bileşen tespit edilmedi" /> : (
              <table className="tbl">
                <thead><tr><th>Bileşen</th><th>Sürüm</th><th>Tedarikçi</th><th>Lisans</th><th>purl / CPE</th><th>Kanıt</th></tr></thead>
                <tbody>{comps.map((c) => (
                  <tr key={c.key}>
                    <td className="text-ink">{c.name}<div className="text-[11px] text-muted">{c.type} · {c.source === "manual" ? "manuel" : "otomatik tespit"}</div></td>
                    <td className="mono text-[12px]">{c.version ?? <span className="text-warn">bilinmiyor</span>}</td>
                    <td className="text-[12.5px] text-ink-2">{c.supplier ?? "–"}</td>
                    <td className="text-[12.5px]">{c.license ?? "–"}</td>
                    <td className="mono max-w-[300px] break-all text-[11px] text-muted">{c.purl}<br />{c.cpe}</td>
                    <td className="mono text-[11px] text-muted">{c.evidence}</td>
                  </tr>
                ))}</tbody>
              </table>
            )}
            <div className="mt-3 flex items-center gap-3">
              <a className="btn" href={api.reportUrl(rid!, "cyclonedx")}><Package size={14} />CycloneDX 1.5 SBOM indir</a>
              <span className="text-[12px] text-muted">Lisanslar: {(mt.sbom?.licenses ?? []).join(", ") || "–"}</span>
            </div>
          </div>
        )}
        {tab === "secrets" && (
          <div>
            <div className="p-4 pb-0"><Notice tone={secrets.length ? "bad" : "ok"}>
              {secrets.length ? "Kaynak kodda gömülü parola/anahtar bulundu. Değerleri derhal döndürün (rotate) ve güvenli depolamaya (OTP, secure element, provisioning) taşıyın." : "Gömülü gizli bilgi bulunmadı."}
              {" "}Git geçmişi taraması: {mt.gitleaks?.history_scanned ? "açık" : "kapalı (esqa.yml → analyzers.gitleaks.options.scan_history)"}.
            </Notice></div>
            <FindingTable items={secrets} onOpen={setOpen} emptyText="Gizli bilgi bulgusu yok" />
          </div>
        )}
      </Card>

      {iec && (
        <Card title="Güvenli geliştirme süreci (IEC 62443-4-1 / 4-2)" subtitle="Otomatik kanıt + manuel kontrol durumları">
          <div className="grid grid-cols-1 gap-x-6 gap-y-2 md:grid-cols-2">
            {iec.checks.map((c) => (
              <div key={c.id} className="flex items-start justify-between gap-3 border-b border-line/60 py-1.5 text-[12.5px]">
                <span className="text-ink-2">{c.title}</span>
                <StatusBadge status={c.status} />
              </div>
            ))}
          </div>
        </Card>
      )}
      <FindingDrawer finding={open} onClose={() => setOpen(null)} />
    </div>
  );
}

import { useState } from "react";
import { Check, Copy, Download, ExternalLink, FileJson, FileText, FileType2, ShieldCheck } from "lucide-react";
import { api } from "../lib/api";
import { useProject, useRun } from "../lib/hooks";
import { Card, Empty, Loading, PageHeader, Tabs } from "../components/ui";

const FORMATS: Array<{ fmt: string; name: string; ext: string; icon: React.ReactNode; desc: string }> = [
  { fmt: "pdf", name: "PDF raporu", ext: "pdf", icon: <FileText size={18} />, desc: "Denetim/arşiv için tam rapor: yönetici özeti, standart uyumu, MISRA matrisi, mimari, bellek, güvenlik, tüm bulgular ve yöntem." },
  { fmt: "html", name: "HTML raporu", ext: "html", icon: <FileType2 size={18} />, desc: "Tek dosyalık, çevrimdışı açılabilen etkileşimsiz rapor (PDF ile aynı içerik)." },
  { fmt: "json", name: "JSON sonuç", ext: "esqa.json", icon: <FileJson size={18} />, desc: "Tüm metrikler ve bulgular; başka araçlara aktarım ve baseline olarak kullanım (--baseline dosya.json)." },
  { fmt: "sarif", name: "SARIF 2.1.0", ext: "sarif", icon: <FileJson size={18} />, desc: "GitHub Code Scanning / Azure DevOps / IDE eklentileri için standart statik analiz formatı (parmak izleri ve baseline durumu ile)." },
  { fmt: "gitlab", name: "GitLab Code Quality", ext: "json", icon: <FileJson size={18} />, desc: "Merge request diff görünümünde satır içi kalite bulguları (artifacts:reports:codequality)." },
  { fmt: "junit", name: "JUnit XML", ext: "xml", icon: <FileJson size={18} />, desc: "CI test sekmesinde kalite kapısı koşulları ve kritik bulgular test vakası olarak." },
  { fmt: "cyclonedx", name: "CycloneDX SBOM", ext: "cdx.json", icon: <ShieldCheck size={18} />, desc: "Yazılım malzeme listesi (CycloneDX 1.5) + bileşen zafiyetleri (VEX analiz durumu ile)." },
  { fmt: "csv", name: "CSV bulgular", ext: "csv", icon: <FileText size={18} />, desc: "Excel ile açılabilen bulgu listesi (UTF-8 BOM)." },
  { fmt: "md", name: "Markdown özet", ext: "md", icon: <FileText size={18} />, desc: "Merge request / pull request yorumu olarak gönderilebilen kısa özet." },
];

function CodeBlock({ code }: { code: string }) {
  const [ok, setOk] = useState(false);
  return (
    <div className="relative">
      <button className="btn absolute right-2 top-2 px-2 py-1 text-[12px]" onClick={() => { navigator.clipboard.writeText(code); setOk(true); setTimeout(() => setOk(false), 1500); }}>
        {ok ? <Check size={13} /> : <Copy size={13} />}{ok ? "Kopyalandı" : "Kopyala"}
      </button>
      <pre className="mono overflow-x-auto rounded-lg border border-line bg-page p-3 pr-24 text-[12px] leading-relaxed text-ink-2">{code}</pre>
    </div>
  );
}

export default function Reports() {
  const { rid, result: run, isLoading } = useRun();
  const project = useProject();
  const [ci, setCi] = useState<"github" | "gitlab" | "cli" | "hook">("gitlab");
  if (isLoading) return <Loading />;
  const origin = window.location.origin;
  const pid = project.data?.id ?? "proje";
  const hook = project.data ? `${origin}${project.data.webhook_path}` : "";
  const gitlab = `# .gitlab-ci.yml  (tam şablon: ci/gitlab-ci.yml)
include:
  - project: tools/esqa
    ref: v1.0.0
    file: ci/gitlab-ci.yml

variables:
  ESQA_IMAGE: registry.example.com/tools/esqa:1.0.0
  ESQA_URL: ${origin}          # sonuçları bu sunucunun geçmişine yükler
# CI/CD değişkenleri (masked): ESQA_TOKEN, ESQA_GITLAB_TOKEN (MR yorumu için)

# Şablonun yaptığı: esqa ci . --out esqa-reports
#  - MR'da hedef dalın merge-base'i ile karşılaştırma (yalnız yeni bulgular kapıya girer)
#  - Code Quality (MR diff), JUnit (Tests sekmesi), CycloneDX, HTML/SARIF artefaktları
#  - MR'a tek, güncellenen özet yorumu`;
  const github = `# .github/workflows/esqa.yml  (tam şablon: ci/github-actions.yml)
name: esqa
on: { pull_request: {}, push: { branches: [main] } }
permissions: { contents: read, security-events: write, pull-requests: write, issues: write }
jobs:
  esqa:
    runs-on: ubuntu-latest
    container: ghcr.io/your-org/esqa:1.0.0
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0, submodules: recursive }
      - run: git config --global --add safe.directory "$GITHUB_WORKSPACE"
      - run: esqa ci . --out esqa-reports
        env:
          GITHUB_TOKEN: \${{ secrets.GITHUB_TOKEN }}
          ESQA_URL: ${origin}
          ESQA_TOKEN: \${{ secrets.ESQA_TOKEN }}
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with: { sarif_file: esqa-reports/esqa.sarif, category: esqa }
      - uses: actions/upload-artifact@v4
        if: always()
        with: { name: esqa-reports, path: esqa-reports/ }`;
  const cli = `# Yerel analiz (çıkış kodu: 0 = kapı geçti, 1 = kapı başarısız, 2 = hata)
esqa analyze /yol/${pid} --format html,pdf,sarif --out raporlar

# Hedef dalın merge-base'i ile karşılaştırma (geçici git worktree) – yalnız yeni bulgular kapıya girer
esqa analyze . --baseline git:origin/main

# Sunucudaki son "main" analizini baseline alarak (CI'da hızlı yol) ve sonucu yükleyerek
esqa analyze . --baseline branch:main --upload ${origin} --token "$ESQA_TOKEN"

# Kayıtlı analizden yeniden rapor üretme
esqa report ${rid ?? "<run-id>"} --format pdf --out raporlar

# Doğruluk değerlendirmesi (bilinen hatalı örnek proje)
esqa evaluate samples/demo-firmware --out docs/accuracy-report.md`;
  const hookTxt = `# Her commit sonrası arka planda analiz, push öncesi kapı kontrolü
esqa install-hook . --type post-commit   # arka planda, commit'i bekletmez
esqa install-hook . --type pre-push      # kapı başarısızsa push engellenir

# Sunucu tarafı tetikleme (GitHub/GitLab webhook):
#   URL   : ${hook}
#   Olay  : Push + Merge/Pull request
#   GitHub: Content type application/json, Secret = URL'deki belirteç (HMAC-SHA256 doğrulanır)
#   GitLab: Secret token = URL'deki belirteç (X-Gitlab-Token doğrulanır)`;

  return (
    <div className="space-y-4">
      <PageHeader title="Raporlar ve Entegrasyon" subtitle={run ? `Seçili analiz: ${run.git.short_commit ?? run.run_id} · ${run.git.branch ?? ""}` : "Analiz seçilmedi"} />
      {!rid ? <Empty text="Rapor için önce bir analiz çalıştırın." /> : (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
          {FORMATS.map((f) => (
            <div key={f.fmt} className="card flex flex-col gap-2 p-4">
              <div className="flex items-center gap-2 text-ink"><span className="text-accent">{f.icon}</span><b className="text-[14px]">{f.name}</b><span className="mono ml-auto text-[11px] text-muted">.{f.ext}</span></div>
              <p className="flex-1 text-[12.5px] leading-relaxed text-ink-2">{f.desc}</p>
              <div className="flex gap-2">
                <a className="btn" href={api.reportUrl(rid, f.fmt)} download={f.fmt !== "html" && f.fmt !== "md" ? "" : undefined}><Download size={14} />İndir</a>
                {(f.fmt === "html" || f.fmt === "md") && <a className="btn" href={api.reportUrl(rid, f.fmt)} target="_blank" rel="noreferrer"><ExternalLink size={14} />Aç</a>}
              </div>
            </div>
          ))}
        </div>
      )}
      <Card title="CI/CD ve Git entegrasyonu" subtitle="Her commit / merge request için otomatik analiz; kritik yeni bulgularda birleştirme engellenir" bodyClass="p-0">
        <div className="px-4 pt-2">
          <Tabs value={ci} onChange={setCi} tabs={[
            { key: "gitlab", label: "GitLab CI" }, { key: "github", label: "GitHub Actions" }, { key: "hook", label: "Git hook / Webhook" }, { key: "cli", label: "Komut satırı" },
          ]} />
        </div>
        <div className="space-y-3 p-4 text-[12.5px] text-ink-2">
          {ci === "gitlab" && <><CodeBlock code={gitlab} /><p>Merge request ayarlarında <i>Pipelines must succeed</i> açıkken kalite kapısı başarısız olursa (çıkış kodu 1) birleştirme engellenir. Code Quality raporu MR diff'inde satır içi görünür.</p></>}
          {ci === "github" && <><CodeBlock code={github} /><p>Branch protection kuralında <span className="mono">analyze</span> işini "required status check" yapın; SARIF yüklemesi bulguları Security → Code scanning sekmesinde gösterir.</p></>}
          {ci === "hook" && <CodeBlock code={hookTxt} />}
          {ci === "cli" && <CodeBlock code={cli} />}
          <p className="text-muted"><span className="mono">--upload</span> ile CI sonucu bu sunucuya aktarılır ve geçmiş/trend ekranlarında görünür. API belirteci <span className="mono">ESQA_API_TOKEN</span> ortam değişkeniyle tanımlanır.</p>
        </div>
      </Card>
    </div>
  );
}

import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound, Loader2, Save, Trash2 } from "lucide-react";
import { api, ApiError, getToken, setToken } from "../lib/api";
import { useProject, useProjectId } from "../lib/hooks";
import { Card, ErrorBox, KeyValue, Loading, Notice, PageHeader, StatusBadge } from "../components/ui";
import { date } from "../lib/format";

function ConfigEditor() {
  const pid = useProjectId();
  const qc = useQueryClient();
  const cfg = useQuery({ queryKey: ["config", pid], queryFn: () => api.config(pid) });
  const [text, setText] = useState("");
  useEffect(() => { if (cfg.data) setText(cfg.data.content); }, [cfg.data]);
  const save = useMutation({ mutationFn: () => api.saveConfig(pid, text), onSuccess: () => qc.invalidateQueries({ queryKey: ["config", pid] }) });
  if (cfg.isLoading) return <Loading />;
  if (cfg.error) return <ErrorBox error={cfg.error} />;
  const dirty = text !== (cfg.data?.content ?? "");
  return (
    <Card title="Analiz yapılandırması (esqa.yml)" subtitle={cfg.data?.path ?? "Dosya yok – kaydedildiğinde proje kökünde oluşturulur"}
      actions={<button className="btn-primary" disabled={!dirty || save.isPending} onClick={() => save.mutate()}>
        {save.isPending ? <Loader2 size={14} className="animate-spin" /> : <Save size={14} />}Kaydet</button>}>
      <textarea spellCheck={false} className="input mono min-h-[460px] text-[12.5px] leading-relaxed" value={text} onChange={(e) => setText(e.target.value)}
        placeholder={"# esqa init komutuyla şablon üretebilirsiniz\nname: motor-kontrol\ntarget:\n  mcu: STM32F767ZI\n  cpu: cortex-m7\n"} />
      <div className="mt-2 space-y-2">
        {save.isError && <Notice tone="bad">{save.error instanceof ApiError ? save.error.message : String(save.error)}</Notice>}
        {save.isSuccess && !dirty && <Notice tone="ok">Kaydedildi; bir sonraki analizde kullanılacak.</Notice>}
        <p className="text-[12px] text-muted">Kaydetmeden önce şema doğrulanır. Eşikler, analizörler, standart listesi, kalite kapısı ve bastırma kuralları (gerekçe + bitiş tarihi) burada tanımlanır.</p>
      </div>
    </Card>
  );
}

function Tools() {
  const tools = useQuery({ queryKey: ["tools"], queryFn: api.tools, staleTime: 60_000 });
  return (
    <Card title="Analiz araçları" subtitle="Sunucuda bulunan harici araçlar ve dahili analizörler" bodyClass="p-0">
      {tools.isLoading ? <Loading /> : tools.error ? <ErrorBox error={tools.error} /> : (
        <table className="tbl">
          <thead><tr><th>Analizör</th><th>Açıklama</th><th>Çalıştırılabilir</th><th>Sürüm</th><th>Durum</th></tr></thead>
          <tbody>{tools.data!.map((t) => (
            <tr key={t.name}>
              <td className="text-ink">{t.title}<div className="mono text-[11px] text-muted">{t.name}</div></td>
              <td className="max-w-[420px] text-[12.5px] text-ink-2">{t.description}</td>
              <td className="mono text-[12px] text-muted">{t.executable ?? "dahili"}</td>
              <td className="mono text-[12px] text-ink-2">{t.version ?? "–"}</td>
              <td>{t.available ? <StatusBadge status="pass" label="Hazır" /> : <span title={t.error ?? ""}><StatusBadge status="fail" label="Bulunamadı" /></span>}</td>
            </tr>
          ))}</tbody>
        </table>
      )}
    </Card>
  );
}

export default function Settings() {
  const pid = useProjectId();
  const project = useProject();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [form, setForm] = useState({ name: "", description: "", repo_url: "", default_branch: "" });
  const [token, setTok] = useState(getToken() ?? "");
  const health = useQuery({ queryKey: ["health"], queryFn: api.health });
  useEffect(() => {
    if (project.data) setForm({ name: project.data.name, description: project.data.description ?? "", repo_url: project.data.repo_url ?? "", default_branch: project.data.default_branch ?? "" });
  }, [project.data]);
  const save = useMutation({
    mutationFn: () => api.updateProject(pid, { name: form.name, description: form.description || null, repo_url: form.repo_url || null, default_branch: form.default_branch || null }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["project", pid] }); qc.invalidateQueries({ queryKey: ["projects"] }); },
  });
  const del = useMutation({ mutationFn: () => api.deleteProject(pid), onSuccess: () => { qc.invalidateQueries({ queryKey: ["projects"] }); navigate("/projects"); } });
  if (project.isLoading) return <Loading />;
  const p = project.data!;
  return (
    <div className="space-y-4">
      <PageHeader title="Ayarlar" subtitle="Proje bilgileri, analiz yapılandırması, araç durumu ve erişim" />
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Card title="Proje" actions={<button className="btn-primary" onClick={() => save.mutate()} disabled={save.isPending}><Save size={14} />Kaydet</button>}>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div><label className="label">Ad</label><input className="input" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
            <div><label className="label">Varsayılan dal</label><input className="input mono" value={form.default_branch} onChange={(e) => setForm({ ...form, default_branch: e.target.value })} placeholder="main" /></div>
            <div className="md:col-span-2"><label className="label">Depo URL'si</label><input className="input mono" value={form.repo_url} onChange={(e) => setForm({ ...form, repo_url: e.target.value })} /></div>
            <div className="md:col-span-2"><label className="label">Açıklama</label><textarea className="input min-h-[60px]" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} /></div>
          </div>
          <div className="mt-4 border-t border-line pt-3">
            <KeyValue rows={[
              ["Kimlik", <span className="mono">{p.id}</span>],
              ["Kök dizin", <span className="mono text-[12px]">{p.root_path}</span>],
              ["Webhook URL", <span className="mono break-all text-[12px]">{window.location.origin}{p.webhook_path}</span>],
              ["Oluşturulma", date(p.created_at)],
              ["Analiz sayısı", String(p.run_count)],
            ]} />
          </div>
          {save.isError && <div className="mt-2 text-[12px] text-bad">{String(save.error)}</div>}
        </Card>
        <div className="space-y-4">
          <Card title={<span className="flex items-center gap-1.5"><KeyRound size={14} />API erişimi</span>}>
            <p className="mb-2 text-[12.5px] text-ink-2">
              Sunucu {health.data?.auth ? <b className="text-ink">belirteç ile korunuyor</b> : <b className="text-warn">kimlik doğrulamasız çalışıyor</b>} (sürüm {health.data?.version ?? "?"}).
              Belirteç bu tarayıcıda saklanır ve yazma işlemlerinde gönderilir.
            </p>
            <div className="flex gap-2">
              <input className="input mono" type="password" value={token} onChange={(e) => setTok(e.target.value)} placeholder="ESQA_API_TOKEN" />
              <button className="btn" onClick={() => { setToken(token || null); qc.invalidateQueries(); }}>Uygula</button>
            </div>
          </Card>
          <Card title="Tehlikeli bölge">
            <p className="mb-3 text-[12.5px] text-ink-2">Projeyi silmek tüm analiz geçmişini, triage kararlarını ve manuel inceleme kayıtlarını kaldırır. Kaynak koda dokunulmaz.</p>
            <button className="btn border-bad/60 text-bad hover:bg-bad/10" disabled={del.isPending}
              onClick={() => { if (confirm(`"${p.name}" projesi ve tüm geçmişi silinsin mi?`)) del.mutate(); }}>
              <Trash2 size={14} />Projeyi sil
            </button>
          </Card>
        </div>
      </div>
      <ConfigEditor />
      <Tools />
    </div>
  );
}

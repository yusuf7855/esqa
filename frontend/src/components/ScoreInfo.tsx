import type { ReactNode } from "react";
import { AlertCircle } from "lucide-react";
import type { Score, ScorePart } from "../lib/api";
import { CAT_TR, num, num1, scoreColor } from "../lib/format";

const SEV_SHORT: Record<string, string> = { critical: "kritik", high: "yüksek", medium: "orta", low: "düşük" };
const SEV_WEIGHT: Record<string, number> = { critical: 10, high: 5, medium: 2, low: 0.5 };
const GRADE_RANGE: Record<string, string> = { A: "≥ 90", B: "80–89", C: "70–79", D: "60–69", E: "40–59", F: "< 40" };
const dec = (v: number, d = 2) => v.toLocaleString("tr-TR", { minimumFractionDigits: d, maximumFractionDigits: d });

/** "!" icon; hovering or keyboard focus shows `children` in a popover. */
function InfoPopover({ id, children, width = 620 }: { id: string; children: ReactNode; width?: number }) {
  return (
    <span className="group relative shrink-0" onClick={(e) => e.stopPropagation()}>
      <button type="button" aria-label="Skor nasıl hesaplandı?" aria-describedby={id}
        className="flex text-muted hover:text-ink focus:text-ink focus:outline-none">
        <AlertCircle size={16} />
      </button>
      <div id={id} role="tooltip" style={{ width }}
        className="invisible absolute left-0 top-6 z-50 max-w-[calc(100vw-2rem)] rounded-lg border border-line-strong bg-surface p-3.5 text-left text-[12px] font-normal text-ink-2 opacity-0 shadow-2xl transition-opacity group-focus-within:visible group-focus-within:opacity-100 group-hover:visible group-hover:opacity-100">
        <div className="mb-2 text-[13px] font-semibold text-ink">Skor nasıl hesaplandı?</div>
        {children}
      </div>
    </span>
  );
}

function Fallback({ score }: { score: Score }) {
  return <ul className="list-disc space-y-1 pl-4">{score.explanation.map((l) => <li key={l}>{l}</li>)}</ul>;
}

/** Info icon for the overall score card: the whole calculation as a table. */
export function ScoreInfo({ score }: { score: Score }) {
  return <InfoPopover id="score-info">{score.detail ? <Table score={score} /> : <Fallback score={score} />}</InfoPopover>;
}

/** Info icon for one sub-score card (security, quality, architecture, memory). */
export function PartScoreInfo({ score, part }: { score: Score; part: ScorePart["key"] }) {
  const p = score.detail?.parts.find((x) => x.key === part);
  return (
    <InfoPopover id={`score-info-${part}`} width={500}>
      {p && score.detail ? <PartSteps score={score} p={p} /> : <Fallback score={score} />}
    </InfoPopover>
  );
}

function PartSteps({ score, p }: { score: Score; p: ScorePart }) {
  const d = score.detail!;
  const sevs = ["critical", "high", "medium", "low"].filter((k) => p.findings[k]);
  const raw = p.density !== null && p.scale ? 100 * Math.exp(-p.density / p.scale) : null;
  return (
    <div className="space-y-2.5">
      <p>
        <b className="text-ink">1. Kod boyutu:</b> {d.loc !== null ? `${num(d.loc)} satır kod` : "satır sayısı yok"} →{" "}
        <b className="text-ink">{dec(d.kloc)} KLOC</b>
        {d.loc !== null && d.loc < 1000 && " (1000 satırın altı 1 KLOC sayılır)"}
      </p>
      <div>
        <b className="text-ink">2. Cezalı bulgular</b> ({CAT_TR[p.key] ?? p.key} kategorisinde, açık ve birinci taraf):
        {sevs.length ? (
          <table className="mt-1 w-full border-collapse text-[11.5px]">
            <thead>
              <tr className="border-b border-line text-left text-muted">
                <th className="py-1 pr-2 font-medium">Önem</th>
                <th className="py-1 pr-2 text-right font-medium">Bulgu</th>
                <th className="py-1 pr-2 text-right font-medium">Ağırlık</th>
                <th className="py-1 text-right font-medium">En fazla ceza</th>
              </tr>
            </thead>
            <tbody>
              {sevs.map((k) => (
                <tr key={k} className="border-b border-line/60">
                  <td className="py-1 pr-2 text-ink">{SEV_SHORT[k]}</td>
                  <td className="py-1 pr-2 text-right">{num(p.findings[k])}</td>
                  <td className="py-1 pr-2 text-right">{num1(SEV_WEIGHT[k])}</td>
                  <td className="py-1 text-right">{num1(p.findings[k] * SEV_WEIGHT[k])}</td>
                </tr>
              ))}
              <tr>
                <td colSpan={3} className="py-1 pr-2 text-right font-medium text-ink">Toplam ceza (güven çarpanıyla)</td>
                <td className="py-1 text-right font-semibold text-ink">{num1(p.penalty ?? 0)}</td>
              </tr>
            </tbody>
          </table>
        ) : <span> yok, ceza 0.</span>}
        <p className="mt-1 text-muted">
          Ceza = ağırlık × güven çarpanı (yüksek 1, orta 0,8, düşük 0,4). Güveni orta/düşük bulgular tam ağırlığın altında sayılır;
          bilgi düzeyindeki bulguların cezası 0'dır.
        </p>
      </div>
      <p>
        <b className="text-ink">3. Yoğunluk</b> = ceza / KLOC = {num1(p.penalty ?? 0)} / {dec(d.kloc)} ={" "}
        <b className="text-ink">{dec(p.density ?? 0, 1)}</b>
      </p>
      <p>
        <b className="text-ink">4. Alt skor</b> = 100 × e<sup>−yoğunluk / tolerans</sup> = 100 × e
        <sup>−{dec(p.density ?? 0, 1)} / {num(p.scale ?? 0)}</sup> = <b className="text-ink">{raw !== null ? num1(raw) : "–"}</b>
        <span className="text-muted"> (tolerans {num(p.scale ?? 0)}: bu kategorinin kaldırabildiği yoğunluk; güvenlikte en katı)</span>
      </p>
      {p.factors.length > 0 && (
        <p><b className="text-ink">Bellek kullanımı çarpanı:</b> {p.factors.join(" · ")}</p>
      )}
      <p>
        <b className="text-ink">Sonuç:</b>{" "}
        <b style={{ color: p.score !== null ? scoreColor(p.score) : undefined }}>{p.score !== null ? num1(p.score) : "–"}</b>
        {p.weight !== null && p.contribution !== null && (
          <> · genel skora katkısı %{Math.round(p.weight * 100)} × {num1(p.score ?? 0)} = <b className="text-ink">{num1(p.contribution)}</b>{" "}
            puan (genel skor {num1(score.overall)})</>
        )}
      </p>
    </div>
  );
}

function Table({ score }: { score: Score }) {
  const d = score.detail!;
  return (
    <div className="space-y-2.5">
      <p>
        <b className="text-ink">1. Kod boyutu:</b> {d.loc !== null ? `${num(d.loc)} satır kod` : "satır sayısı yok"} →{" "}
        <b className="text-ink">{dec(d.kloc)} KLOC</b>
        {d.loc !== null && d.loc < 1000 && " (1000 satırın altı 1 KLOC sayılır)"}
      </p>
      <p>
        <b className="text-ink">2. Ceza</b> = önem ağırlığı (kritik 10, yüksek 5, orta 2, düşük 0,5) × güven (yüksek 1, orta 0,8,
        düşük 0,4). <b className="text-ink">Yoğunluk</b> = ceza / KLOC. <b className="text-ink">Alt skor</b> = 100 × e
        <sup>−yoğunluk / tolerans</sup>.
      </p>
      <table className="w-full border-collapse text-[11.5px]">
        <thead>
          <tr className="border-b border-line text-left text-muted">
            <th className="py-1 pr-2 font-medium">Bileşen</th>
            <th className="py-1 pr-2 font-medium">Cezalı bulgular</th>
            <th className="py-1 pr-2 text-right font-medium">Ceza</th>
            <th className="py-1 pr-2 text-right font-medium">Yoğunluk</th>
            <th className="py-1 pr-2 text-right font-medium">Tolerans</th>
            <th className="py-1 pr-2 text-right font-medium">Alt skor</th>
            <th className="py-1 pr-2 text-right font-medium">Ağırlık</th>
            <th className="py-1 text-right font-medium">Katkı</th>
          </tr>
        </thead>
        <tbody>
          {d.parts.map((p) => {
            const counts = Object.entries(p.findings).map(([k, v]) => `${v} ${SEV_SHORT[k] ?? k}`).join(", ");
            return (
              <tr key={p.key} className="border-b border-line/60 align-top">
                <td className="py-1 pr-2 text-ink">{CAT_TR[p.key] ?? p.key}</td>
                <td className="py-1 pr-2">
                  {p.key === "compliance" ? "otomatik kontrollerin geçme oranı" : counts || "yok"}
                  {p.factors.map((f) => <div key={f} className="text-warn">{f}</div>)}
                </td>
                <td className="py-1 pr-2 text-right">{p.penalty !== null ? num1(p.penalty) : "–"}</td>
                <td className="py-1 pr-2 text-right">{p.density !== null ? dec(p.density, 1) : "–"}</td>
                <td className="py-1 pr-2 text-right">{p.scale !== null ? num(p.scale) : "–"}</td>
                <td className="py-1 pr-2 text-right font-semibold" style={{ color: p.score !== null ? scoreColor(p.score) : undefined }}>
                  {p.score !== null ? num1(p.score) : "–"}
                </td>
                <td className="py-1 pr-2 text-right">{p.weight !== null ? `%${Math.round(p.weight * 100)}` : "dışarıda"}</td>
                <td className="py-1 text-right text-ink">{p.contribution !== null ? num1(p.contribution) : "–"}</td>
              </tr>
            );
          })}
          <tr>
            <td colSpan={7} className="py-1 pr-2 text-right font-medium text-ink">3. Ağırlıklı ortalama (katkıların toplamı)</td>
            <td className="py-1 text-right font-semibold text-ink">{num1(d.weighted)}</td>
          </tr>
        </tbody>
      </table>
      {d.parts.some((p) => p.key === "compliance" && p.weight === null) && (
        <p>Standart uyumunda karar verilebilen kontrol olmadığı için ağırlığı diğer bileşenlere dağıtıldı.</p>
      )}
      <p>
        <b className="text-ink">4. Kritik güvenlik sınırı:</b>{" "}
        {d.cap !== null
          ? <>{num(d.critical_security)} açık kritik güvenlik bulgusu var → {num1(d.weighted)} yerine en fazla <b className="text-bad">{num(d.cap)}</b>.</>
          : "açık kritik güvenlik bulgusu yok, sınır uygulanmadı."}
      </p>
      <p>
        <b className="text-ink">Sonuç:</b> <b style={{ color: scoreColor(score.overall) }}>{num1(score.overall)}</b> → Not{" "}
        <b className="text-ink">{score.grade}</b> ({GRADE_RANGE[score.grade] ?? ""}). Notlar: A ≥ 90 · B ≥ 80 · C ≥ 70 · D ≥ 60 · E ≥ 40 · F &lt; 40.
      </p>
    </div>
  );
}

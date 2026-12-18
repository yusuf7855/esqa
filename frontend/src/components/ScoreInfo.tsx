import { AlertCircle } from "lucide-react";
import type { Score } from "../lib/api";
import { CAT_TR, num, num1, scoreColor } from "../lib/format";

const SEV_SHORT: Record<string, string> = { critical: "kritik", high: "yüksek", medium: "orta", low: "düşük" };
const GRADE_RANGE: Record<string, string> = { A: "≥ 90", B: "80–89", C: "70–79", D: "60–69", E: "40–59", F: "< 40" };
const dec = (v: number, d = 2) => v.toLocaleString("tr-TR", { minimumFractionDigits: d, maximumFractionDigits: d });

/** "!" icon for the score card; hovering or focusing it shows how the score was calculated. */
export function ScoreInfo({ score }: { score: Score }) {
  return (
    <span className="group relative shrink-0" onClick={(e) => e.stopPropagation()}>
      <button type="button" aria-label="Skor nasıl hesaplandı?" aria-describedby="score-info"
        className="flex text-muted hover:text-ink focus:text-ink focus:outline-none">
        <AlertCircle size={16} />
      </button>
      <div id="score-info" role="tooltip"
        className="invisible absolute left-0 top-6 z-50 w-[620px] max-w-[calc(100vw-2rem)] rounded-lg border border-line-strong bg-surface p-3.5 text-left text-[12px] font-normal text-ink-2 opacity-0 shadow-2xl transition-opacity group-focus-within:visible group-focus-within:opacity-100 group-hover:visible group-hover:opacity-100">
        <div className="mb-2 text-[13px] font-semibold text-ink">Skor nasıl hesaplandı?</div>
        {score.detail ? <Table score={score} /> : (
          <ul className="list-disc space-y-1 pl-4">{score.explanation.map((l) => <li key={l}>{l}</li>)}</ul>
        )}
      </div>
    </span>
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

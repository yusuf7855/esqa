import type { ReactNode } from "react";
import {
  Bar, BarChart, CartesianGrid, Line, LineChart, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import type { TrendPoint } from "../lib/api";
import { SEVERITIES, SEV_COLOR, SEV_TR, num, num1, shortDate } from "../lib/format";

const AXIS = { stroke: "#474747", tick: { fill: "#8b949e", fontSize: 11 }, tickLine: false } as const;

function TipBox({ title, rows }: { title: ReactNode; rows: Array<{ label: string; value: string; color?: string }> }) {
  return (
    <div className="min-w-[170px] rounded-lg border border-line-strong bg-[#1c2230]/95 px-3 py-2 text-[12px] shadow-xl">
      <div className="mb-1.5 font-semibold text-ink">{title}</div>
      {rows.map((r) => (
        <div key={r.label} className="flex items-center justify-between gap-4 py-0.5">
          <span className="flex items-center gap-1.5 text-ink-2">
            {r.color && <span className="inline-block h-2 w-2 rounded-sm" style={{ background: r.color }} />}
            {r.label}
          </span>
          <span className="font-semibold text-ink">{r.value}</span>
        </div>
      ))}
    </div>
  );
}

interface Pt extends TrendPoint { label: string }

function prep(points: TrendPoint[]): Pt[] {
  return [...points]
    .sort((a, b) => (a.started_at ?? "").localeCompare(b.started_at ?? ""))
    .map((p) => ({ ...p, label: shortDate(p.started_at) }));
}

/** Overall score over time: a single line with crosshair tooltip (no legend for one series). */
export function ScoreTrend({ points, height = 220, minScore, onSelect }: {
  points: TrendPoint[]; height?: number; minScore?: number | null; onSelect?: (runId: string) => void;
}) {
  const data = prep(points);
  if (data.length === 0) return <div className="py-10 text-center text-[13px] text-muted">Trend için en az bir analiz gerekir</div>;
  return (
    <ResponsiveContainer width="100%" height={height}>
      <LineChart data={data} margin={{ top: 8, right: 16, bottom: 0, left: -12 }}
        onClick={(e) => {
          const idx = (e as { activeTooltipIndex?: number | string } | null)?.activeTooltipIndex;
          if (onSelect && idx !== undefined && idx !== null) onSelect(data[Number(idx)].run_id);
        }}>
        <CartesianGrid vertical={false} />
        <XAxis dataKey="label" {...AXIS} minTickGap={24} />
        <YAxis domain={[0, 100]} ticks={[0, 25, 50, 75, 100]} {...AXIS} axisLine={false} />
        {minScore ? <ReferenceLine y={minScore} stroke="#8b949e" strokeDasharray="4 4"
          label={{ value: `Kapı eşiği ${minScore}`, fill: "#8b949e", fontSize: 11, position: "insideTopRight" }} /> : null}
        <Tooltip cursor={{ stroke: "#6e7681", strokeWidth: 1 }} content={({ active, payload }) => {
          if (!active || !payload?.length) return null;
          const p = payload[0].payload as Pt;
          return <TipBox title={`${p.label}${p.commit ? ` · ${p.commit.slice(0, 8)}` : ""}`} rows={[
            { label: "Kalite skoru", value: `${num1(p.score)} (${p.grade})`, color: "#338ced" },
            { label: "Aktif bulgu", value: num(p.findings_total) },
            { label: "Kritik güvenlik", value: num(p.critical_security) },
            { label: "Standart uyumu", value: p.compliance_pct !== undefined ? `%${num1(p.compliance_pct)}` : "–" },
          ]} />;
        }} />
        <Line type="monotone" dataKey="score" stroke="#338ced" strokeWidth={2} isAnimationActive={false}
          dot={data.length <= 40 ? { r: 3, fill: "#338ced", stroke: "#161b22", strokeWidth: 2 } : false}
          activeDot={{ r: 5, fill: "#338ced", stroke: "#161b22", strokeWidth: 2 }} />
      </LineChart>
    </ResponsiveContainer>
  );
}

/** Active findings per run, stacked by severity (status colours + legend + tooltip). */
export function FindingsTrend({ points, height = 220 }: { points: TrendPoint[]; height?: number }) {
  const data = prep(points).map((p) => ({ ...p, ...Object.fromEntries(SEVERITIES.map((s) => [s, p.by_severity?.[s] ?? 0])) }));
  if (data.length === 0) return <div className="py-10 text-center text-[13px] text-muted">Veri yok</div>;
  const shown = SEVERITIES.filter((s) => s !== "info");
  return (
    <div>
      <ResponsiveContainer width="100%" height={height}>
        <BarChart data={data} margin={{ top: 8, right: 16, bottom: 0, left: -12 }} barCategoryGap="28%">
          <CartesianGrid vertical={false} />
          <XAxis dataKey="label" {...AXIS} minTickGap={24} />
          <YAxis allowDecimals={false} {...AXIS} axisLine={false} />
          <Tooltip cursor={{ fill: "#ffffff08" }} content={({ active, payload }) => {
            if (!active || !payload?.length) return null;
            const p = payload[0].payload as Pt & Record<string, number>;
            return <TipBox title={p.label} rows={shown.map((s) => ({ label: SEV_TR[s], value: num(p[s]), color: SEV_COLOR[s] }))} />;
          }} />
          {[...shown].reverse().map((s, i) => (
            <Bar key={s} dataKey={s} stackId="a" fill={SEV_COLOR[s]} stroke="#161b22" strokeWidth={1} isAnimationActive={false}
              radius={i === shown.length - 1 ? [3, 3, 0, 0] : 0} />
          ))}
        </BarChart>
      </ResponsiveContainer>
      <div className="mt-1 flex flex-wrap justify-center gap-4 text-[12px] text-ink-2">
        {shown.map((s) => (
          <span key={s} className="flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm" style={{ background: SEV_COLOR[s] }} />{SEV_TR[s]}</span>
        ))}
      </div>
    </div>
  );
}

/** Generic vertical histogram (single hue). */
export function Histogram({ data, height = 180, color = "#338ced", xLabel }: {
  data: Array<{ label: string; value: number }>; height?: number; color?: string; xLabel?: string;
}) {
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={data} margin={{ top: 8, right: 8, bottom: xLabel ? 14 : 0, left: -16 }} barCategoryGap="18%">
        <CartesianGrid vertical={false} />
        <XAxis dataKey="label" {...AXIS} label={xLabel ? { value: xLabel, position: "insideBottom", offset: -8, fill: "#8b949e", fontSize: 11 } : undefined} />
        <YAxis allowDecimals={false} {...AXIS} axisLine={false} />
        <Tooltip cursor={{ fill: "#ffffff08" }} content={({ active, payload }) => {
          if (!active || !payload?.length) return null;
          const p = payload[0].payload as { label: string; value: number };
          return <TipBox title={`${xLabel ? xLabel + " " : ""}${p.label}`} rows={[{ label: "Fonksiyon", value: num(p.value), color }]} />;
        }} />
        <Bar dataKey="value" fill={color} radius={[4, 4, 0, 0]} isAnimationActive={false} />
      </BarChart>
    </ResponsiveContainer>
  );
}

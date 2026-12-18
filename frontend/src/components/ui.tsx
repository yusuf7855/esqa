import { useState, type ReactNode } from "react";
import { AlertTriangle, CheckCircle2, ChevronDown, ChevronRight, CircleDashed, HelpCircle, Info, Loader2, MinusCircle, XCircle } from "lucide-react";
import { SEV_COLOR, SEV_TR, STATUS_COLOR, STATUS_TR, SEVERITIES, num, pct as fmtPct } from "../lib/format";

export function Card({ title, actions, children, className = "", bodyClass = "p-4", subtitle }: {
  title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; bodyClass?: string; subtitle?: ReactNode;
}) {
  return (
    <section className={`card flex min-w-0 flex-col ${className}`}>
      {(title || actions) && (
        <div className="card-h">
          <div className="min-w-0">
            {title && <h2 className="card-t truncate">{title}</h2>}
            {subtitle && <p className="mt-0.5 truncate text-[12px] text-muted">{subtitle}</p>}
          </div>
          {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
        </div>
      )}
      <div className={`min-w-0 flex-1 ${bodyClass}`}>{children}</div>
    </section>
  );
}

/** Stat tile: one headline number with a label and optional context line. */
export function Kpi({ label, value, sub, icon, tone, delta, deltaGoodWhenDown = true, deltaFormat, onClick, info }: {
  label: string; value: ReactNode; sub?: ReactNode; icon?: ReactNode; tone?: string;
  /** Element shown in the top-right corner instead of `icon` (e.g. a hover explanation). */
  info?: ReactNode;
  delta?: number | null; deltaGoodWhenDown?: boolean; deltaFormat?: (v: number) => string; onClick?: () => void;
}) {
  const Tag = onClick ? "button" : "div";
  return (
    <Tag onClick={onClick} className={`card flex min-w-0 flex-col gap-1 px-4 py-3 text-left ${onClick ? "cursor-pointer hover:border-line-strong" : ""}`}>
      <div className={`flex justify-between gap-2 text-[12px] font-medium text-muted ${info ? "items-start" : "items-center"}`}>
        {/* with an info icon the label may wrap so that it is never cut off in narrow cards */}
        <span className={info ? "leading-tight" : "truncate"}>{label}</span>
        {info ?? (icon && <span className="shrink-0" style={{ color: tone }}>{icon}</span>)}
      </div>
      <div className="flex items-baseline gap-2">
        <span className="text-[26px] font-semibold leading-tight text-ink">{value}</span>
        {delta !== undefined && delta !== null && delta !== 0 && <Delta value={delta} goodWhenDown={deltaGoodWhenDown} format={deltaFormat} />}
      </div>
      {sub && <div className="truncate text-[12px] text-muted" title={typeof sub === "string" ? sub : undefined}>{sub}</div>}
    </Tag>
  );
}

/** Change against the previous run. `format` renders the magnitude with its unit (e.g. bytes); without it the
 *  number is rounded and `suffix` appended. */
export function Delta({ value, goodWhenDown = true, suffix = "", format }: {
  value: number; goodWhenDown?: boolean; suffix?: string; format?: (v: number) => string;
}) {
  if (!value) return <span className="text-[12px] text-muted">±0{format ? "" : suffix}</span>;
  const good = goodWhenDown ? value < 0 : value > 0;
  const rounded = Math.abs(value) >= 10 || Number.isInteger(value) ? Math.round(value) : Math.round(value * 10) / 10;
  const text = format ? `${value > 0 ? "+" : "−"}${format(Math.abs(value))}` : `${value > 0 ? "+" : ""}${num(rounded)}${suffix}`;
  return (
    <span className={`text-[12px] font-semibold ${good ? "text-ok" : "text-bad"}`} title="Önceki analize göre değişim">
      {value > 0 ? "▲" : "▼"} {text}
    </span>
  );
}

export function SeverityBadge({ severity, compact = false }: { severity: string; compact?: boolean }) {
  const c = SEV_COLOR[severity] ?? "#8b949e";
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-md px-1.5 py-0.5 text-[11px] font-semibold"
      style={{ color: c, background: `${c}1f`, border: `1px solid ${c}55` }}>
      <span className="inline-block h-1.5 w-1.5 rounded-full" style={{ background: c }} />
      {compact ? SEV_TR[severity]?.slice(0, 1) : SEV_TR[severity] ?? severity}
    </span>
  );
}

const STATUS_ICON: Record<string, ReactNode> = {
  pass: <CheckCircle2 size={14} />, compliant: <CheckCircle2 size={14} />,
  fail: <XCircle size={14} />, violated: <XCircle size={14} />, non_compliant: <XCircle size={14} />,
  warning: <AlertTriangle size={14} />, partially_compliant: <AlertTriangle size={14} />, partial: <AlertTriangle size={14} />,
  manual: <HelpCircle size={14} />, needs_review: <HelpCircle size={14} />,
  deviated: <Info size={14} />, not_evaluated: <CircleDashed size={14} />, not_applicable: <MinusCircle size={14} />,
  disapplied: <MinusCircle size={14} />,
};

export function StatusBadge({ status, label }: { status: string; label?: string }) {
  const c = STATUS_COLOR[status] ?? "#8b949e";
  return (
    <span className="inline-flex items-center gap-1 whitespace-nowrap text-[12px] font-medium" style={{ color: c }}>
      {STATUS_ICON[status] ?? <CircleDashed size={14} />}
      {label ?? STATUS_TR[status] ?? status}
    </span>
  );
}

/** Horizontal meter for a single ratio (RAM, Flash, standard score…). */
export function Meter({ value, max = 100, color = "#338ced", height = 8, marker, title }: {
  value: number | null | undefined; max?: number; color?: string; height?: number; marker?: number; title?: string;
}) {
  const p = value === null || value === undefined || max <= 0 ? 0 : Math.max(0, Math.min(100, (value / max) * 100));
  return (
    <div className="relative w-full overflow-visible rounded-full bg-[#262c38]" style={{ height }} title={title}
      role="meter" aria-valuemin={0} aria-valuemax={max} aria-valuenow={value ?? 0}>
      <div className="h-full rounded-full transition-[width] duration-500" style={{ width: `${p}%`, background: color, minWidth: p > 0 ? 3 : 0 }} />
      {marker !== undefined && (
        <div className="absolute top-[-3px] w-[2px] rounded bg-ink-2" style={{ left: `${Math.min(100, (marker / max) * 100)}%`, height: height + 6 }}
          title={`Eşik: ${fmtPct(marker)}`} />
      )}
    </div>
  );
}

/** Thin segmented bar showing a part-to-whole split with a legend. */
export function SegmentedBar({ parts, height = 10, legend = true, onSelect }: {
  parts: Array<{ key: string; label: string; value: number; color: string }>; height?: number; legend?: boolean;
  onSelect?: (key: string) => void;
}) {
  const total = parts.reduce((a, p) => a + p.value, 0);
  const visible = parts.filter((p) => p.value > 0);
  return (
    <div>
      <div className="flex w-full gap-[2px] overflow-hidden rounded-full bg-[#262c38]" style={{ height }}>
        {total > 0 && visible.map((p) => (
          <div key={p.key} title={`${p.label}: ${num(p.value)} (${fmtPct((p.value / total) * 100)})`}
            onClick={() => onSelect?.(p.key)}
            className={onSelect ? "cursor-pointer hover:opacity-80" : ""}
            style={{ width: `${(p.value / total) * 100}%`, background: p.color, minWidth: 3 }} />
        ))}
      </div>
      {legend && (
        <div className="mt-2.5 flex flex-wrap gap-x-4 gap-y-1.5">
          {parts.map((p) => (
            <button key={p.key} type="button" onClick={() => onSelect?.(p.key)}
              className={`flex items-center gap-1.5 text-[12px] text-ink-2 ${onSelect ? "hover:text-ink" : "cursor-default"}`}>
              <span className="inline-block h-2.5 w-2.5 rounded-sm" style={{ background: p.color }} />
              {p.label}
              <span className="font-semibold text-ink">{num(p.value)}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

export function SeverityBar({ counts, onSelect, legend = true, height = 10 }: {
  counts: Partial<Record<string, number>>; onSelect?: (sev: string) => void; legend?: boolean; height?: number;
}) {
  return (
    <SegmentedBar height={height} legend={legend} onSelect={onSelect}
      parts={SEVERITIES.map((s) => ({ key: s, label: SEV_TR[s], value: counts[s] ?? 0, color: SEV_COLOR[s] }))} />
  );
}

/** Ranked horizontal bars (magnitude comparison, single hue). */
export function BarList({ items, color = "#338ced", format = num, onSelect, max: maxIn, empty = "Veri yok" }: {
  items: Array<{ key: string; label: ReactNode; value: number; hint?: ReactNode; color?: string }>;
  color?: string; format?: (v: number) => string; onSelect?: (key: string) => void; max?: number; empty?: string;
}) {
  if (!items.length) return <Empty text={empty} small />;
  const max = maxIn ?? Math.max(...items.map((i) => i.value), 1);
  return (
    <ul className="space-y-2">
      {items.map((it) => (
        <li key={it.key}>
          <button type="button" onClick={() => onSelect?.(it.key)}
            className={`group block w-full text-left ${onSelect ? "cursor-pointer" : "cursor-default"}`}>
            <div className="mb-1 flex items-center justify-between gap-3 text-[12px]">
              <span className={`min-w-0 truncate text-ink-2 ${onSelect ? "group-hover:text-ink" : ""}`}>{it.label}</span>
              <span className="shrink-0 font-semibold text-ink">{format(it.value)}{it.hint && <span className="ml-1.5 font-normal text-muted">{it.hint}</span>}</span>
            </div>
            <div className="h-1.5 w-full rounded-full bg-[#262c38]">
              <div className="h-full rounded-full" style={{ width: `${Math.max(1.5, (it.value / max) * 100)}%`, background: it.color ?? color }} />
            </div>
          </button>
        </li>
      ))}
    </ul>
  );
}

export function Empty({ text, icon, small = false, children }: { text: ReactNode; icon?: ReactNode; small?: boolean; children?: ReactNode }) {
  return (
    <div className={`flex flex-col items-center justify-center gap-2 text-center text-muted ${small ? "py-6" : "py-16"}`}>
      {icon}
      <div className="text-[13px]">{text}</div>
      {children}
    </div>
  );
}

export function Loading({ text = "Yükleniyor…" }: { text?: string }) {
  return (
    <div className="flex items-center justify-center gap-2 py-16 text-muted">
      <Loader2 className="animate-spin" size={16} /> {text}
    </div>
  );
}

export function ErrorBox({ error }: { error: unknown }) {
  const msg = error instanceof Error ? error.message : String(error);
  return (
    <div className="m-4 flex items-start gap-2 rounded-lg border border-bad/40 bg-bad/10 p-3 text-[13px] text-[#ffb4b4]">
      <XCircle size={16} className="mt-0.5 shrink-0" /> <span>{msg}</span>
    </div>
  );
}

export function Notice({ tone = "info", children }: { tone?: "info" | "warn" | "bad" | "ok"; children: ReactNode }) {
  const map = {
    info: "border-accent/40 bg-accent/10 text-[#b6d7ff]",
    warn: "border-warn/40 bg-warn/10 text-[#ffe3a3]",
    bad: "border-bad/40 bg-bad/10 text-[#ffb4b4]",
    ok: "border-ok/40 bg-ok/10 text-[#b8f0c2]",
  } as const;
  const icon = { info: <Info size={15} />, warn: <AlertTriangle size={15} />, bad: <XCircle size={15} />, ok: <CheckCircle2 size={15} /> }[tone];
  return (
    <div className={`flex items-start gap-2 rounded-lg border px-3 py-2 text-[12.5px] leading-relaxed ${map[tone]}`}>
      <span className="mt-0.5 shrink-0">{icon}</span><div className="min-w-0">{children}</div>
    </div>
  );
}

export function Tabs<T extends string>({ tabs, value, onChange, wrap = false }: {
  tabs: Array<{ key: T; label: ReactNode; count?: number }>; value: T; onChange: (k: T) => void; wrap?: boolean;
}) {
  return (
    <div className={`flex gap-1 border-b border-line ${wrap ? "flex-wrap" : "overflow-x-auto"}`} role="tablist">
      {tabs.map((t) => (
        <button key={t.key} role="tab" aria-selected={value === t.key} onClick={() => onChange(t.key)}
          className={`tab whitespace-nowrap ${value === t.key ? "tab-active" : ""}`}>
          {t.label}
          {t.count !== undefined && <span className="ml-1.5 rounded bg-surface-2 px-1.5 py-0.5 text-[11px] text-muted">{num(t.count)}</span>}
        </button>
      ))}
    </div>
  );
}

export function Collapsible({ title, children, defaultOpen = false, right }: {
  title: ReactNode; children: ReactNode; defaultOpen?: boolean; right?: ReactNode;
}) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div className="border-b border-line last:border-b-0">
      <button type="button" onClick={() => setOpen(!open)} className="flex w-full items-center gap-2 px-4 py-2.5 text-left hover:bg-surface-2/50">
        {open ? <ChevronDown size={15} className="shrink-0 text-muted" /> : <ChevronRight size={15} className="shrink-0 text-muted" />}
        <div className="min-w-0 flex-1">{title}</div>
        {right}
      </button>
      {open && <div className="px-4 pb-4">{children}</div>}
    </div>
  );
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-[20px] font-semibold text-ink">{title}</h1>
        {subtitle && <p className="mt-0.5 text-[13px] text-muted">{subtitle}</p>}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </div>
  );
}

export function KeyValue({ rows }: { rows: Array<[ReactNode, ReactNode]> }) {
  return (
    <dl className="grid grid-cols-[minmax(110px,auto)_1fr] gap-x-4 gap-y-1.5 text-[13px]">
      {rows.map(([k, v], i) => (
        <div key={i} className="contents">
          <dt className="text-muted">{k}</dt>
          <dd className="min-w-0 break-words text-ink">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Pager({ total, limit, offset, onChange }: { total: number; limit: number; offset: number; onChange: (o: number) => void }) {
  if (total <= limit) return null;
  const page = Math.floor(offset / limit) + 1;
  const pages = Math.ceil(total / limit);
  return (
    <div className="flex items-center justify-between gap-2 px-4 py-2.5 text-[12px] text-muted">
      <span>{num(offset + 1)}–{num(Math.min(total, offset + limit))} / {num(total)}</span>
      <div className="flex items-center gap-1">
        <button className="btn" disabled={page <= 1} onClick={() => onChange(Math.max(0, offset - limit))}>Önceki</button>
        <span className="px-2">{page} / {pages}</span>
        <button className="btn" disabled={page >= pages} onClick={() => onChange(offset + limit)}>Sonraki</button>
      </div>
    </div>
  );
}

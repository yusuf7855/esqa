// Turkish labels, colours and number formatting shared by all pages.
import type { Severity } from "./api";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export const SEV_TR: Record<string, string> = {
  critical: "Kritik",
  high: "Yüksek",
  medium: "Orta",
  low: "Düşük",
  info: "Bilgi",
};

// Status palette (reserved; always shown together with a text label).
export const SEV_COLOR: Record<string, string> = {
  critical: "#dc3c3d",
  high: "#f18a59",
  medium: "#fbb315",
  low: "#338ced",
  info: "#8b949e",
};

export const CAT_TR: Record<string, string> = {
  quality: "Kod Kalitesi",
  security: "Güvenlik",
  architecture: "Mimari",
  memory: "Bellek",
  compliance: "Standart Uyumu",
  performance: "Performans",
};

// Categorical palette validated against the dark card surface (#161b22).
export const SERIES = ["#338ced", "#e76624", "#00a888", "#d28e05"];

export const STATUS_TR: Record<string, string> = {
  pass: "Geçti",
  fail: "Başarısız",
  warning: "Uyarı",
  manual: "Manuel inceleme",
  not_evaluated: "Değerlendirilmedi",
  not_applicable: "Uygulanamaz",
  compliant: "Uyumlu",
  non_compliant: "Uyumsuz",
  partially_compliant: "Kısmen uyumlu",
  partial: "Kısmen uyumlu",
  violated: "İhlal",
  deviated: "Sapma",
  disapplied: "Uygulanmıyor (GRP)",
  needs_review: "İnceleme gerekli",
};

export const STATUS_COLOR: Record<string, string> = {
  pass: "#3fb950",
  compliant: "#3fb950",
  fail: "#dc3c3d",
  violated: "#dc3c3d",
  non_compliant: "#dc3c3d",
  warning: "#fbb315",
  partially_compliant: "#fbb315",
  partial: "#fbb315",
  deviated: "#a371f7",
  disapplied: "#6e7681",
  manual: "#58a6ff",
  needs_review: "#58a6ff",
  not_evaluated: "#8b949e",
  not_applicable: "#6e7681",
};

export const TRIAGE_TR: Record<string, string> = {
  open: "Açık",
  confirmed: "Onaylandı",
  false_positive: "Yanlış pozitif",
  accepted_risk: "Kabul edilen risk",
  wont_fix: "Düzeltilmeyecek",
  fixed: "Düzeltildi",
};

export const RUN_STATUS_TR: Record<string, string> = {
  queued: "Kuyrukta",
  running: "Çalışıyor",
  completed: "Tamamlandı",
  failed: "Başarısız",
  cancelled: "İptal edildi",
};

export const TRIGGER_TR: Record<string, string> = {
  manual: "Manuel",
  cli: "CLI",
  ci: "CI",
  webhook: "Webhook",
  hook: "Git hook",
};

export const KIND_TR: Record<string, string> = {
  misra: "MISRA ihlali",
  style: "Stil / okunabilirlik",
  "race-condition": "Yarış durumu",
  duplication: "Kod tekrarı",
  "vulnerable-dependency": "Zafiyetli bağımlılık",
  "always-false": "Her zaman yanlış koşul",
  uninitialized: "İlklendirilmemiş değişken",
  "global-variable": "Global değişken kullanımı",
  "out-of-bounds": "Sınır dışı erişim",
  "insecure-api": "Güvensiz fonksiyon",
  "unchecked-input": "Doğrulanmamış girdi",
  "dead-code": "Ölü kod",
  "memory-leak": "Bellek sızıntısı",
  "compiler-warning": "Derleyici uyarısı",
  "unused-function": "Kullanılmayan fonksiyon",
  "unused-parameter": "Kullanılmayan parametre",
  "unused-variable": "Kullanılmayan değişken",
  coupling: "Yüksek bağlaşım",
  "hardcoded-credential": "Gömülü kimlik bilgisi",
  "hardcoded-secret": "Gömülü gizli bilgi",
  "dangling-pointer": "Sarkan işaretçi",
  "integer-overflow": "Tamsayı taşması",
  "integer-conversion": "Tamsayı dönüşümü",
  "shift-overflow": "Kaydırma taşması",
  "sizeof-pointer": "İşaretçi üzerinde sizeof",
  "circular-dependency": "Döngüsel bağımlılık",
  "missing-volatile": "Eksik volatile",
  recursion: "Özyineleme",
  "assignment-in-condition": "Koşulda atama",
  fallthrough: "case düşmesi",
  vla: "Değişken uzunluklu dizi",
  "use-after-free": "Serbest bırakılmış bellek kullanımı",
  "double-free": "Çift serbest bırakma",
  "mismatched-dealloc": "Uyumsuz ayırma/serbest bırakma",
  "task-stack-overflow": "Görev yığını taşması",
  "excessive-stack": "Aşırı yığın kullanımı",
  "format-string": "Biçim dizgisi zafiyeti",
  "null-dereference": "NULL işaretçi erişimi",
  complexity: "Yüksek karmaşıklık",
  "fan-out": "Yüksek fan-out",
  "division-by-zero": "Sıfıra bölme",
  "weak-random": "Zayıf rastgele sayı",
  "unterminated-string": "Sonlandırılmamış dizgi",
  "timing-attack": "Zamanlama saldırısı",
  "sign-compare": "İşaretli/işaretsiz karşılaştırma",
  "buffer-overflow": "Tampon taşması",
};

const nf = new Intl.NumberFormat("tr-TR");
const nf1 = new Intl.NumberFormat("tr-TR", { maximumFractionDigits: 1, minimumFractionDigits: 1 });

export function num(v: number | null | undefined): string {
  return v === null || v === undefined || Number.isNaN(v) ? "–" : nf.format(v);
}

export function num1(v: number | null | undefined): string {
  return v === null || v === undefined || Number.isNaN(v) ? "–" : nf1.format(v);
}

export function pct(v: number | null | undefined, digits = 1): string {
  if (v === null || v === undefined || Number.isNaN(v)) return "–";
  return "%" + new Intl.NumberFormat("tr-TR", { maximumFractionDigits: digits }).format(v);
}

export function bytes(v: number | null | undefined): string {
  if (v === null || v === undefined) return "–";
  if (Math.abs(v) >= 1024 * 1024) return `${nf1.format(v / (1024 * 1024))} MB`;
  if (Math.abs(v) >= 1024) return `${nf1.format(v / 1024)} KB`;
  return `${nf.format(v)} B`;
}

export function date(v: string | null | undefined, withTime = true): string {
  if (!v) return "–";
  const d = new Date(v.endsWith("Z") || v.includes("+") ? v : v + "Z");
  if (Number.isNaN(d.getTime())) return v;
  return d.toLocaleString("tr-TR", withTime
    ? { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" }
    : { day: "2-digit", month: "short", year: "numeric" });
}

export function shortDate(v: string | null | undefined): string {
  if (!v) return "–";
  const d = new Date(v.endsWith("Z") || v.includes("+") ? v : v + "Z");
  return d.toLocaleString("tr-TR", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
}

export function relative(v: string | null | undefined): string {
  if (!v) return "–";
  const d = new Date(v.endsWith("Z") || v.includes("+") ? v : v + "Z");
  const s = (Date.now() - d.getTime()) / 1000;
  if (s < 60) return "az önce";
  if (s < 3600) return `${Math.floor(s / 60)} dk önce`;
  if (s < 86400) return `${Math.floor(s / 3600)} sa önce`;
  if (s < 86400 * 30) return `${Math.floor(s / 86400)} gün önce`;
  return date(v, false);
}

export function duration(s: number | null | undefined): string {
  if (s === null || s === undefined) return "–";
  if (s < 60) return `${nf1.format(s)} sn`;
  return `${Math.floor(s / 60)} dk ${Math.round(s % 60)} sn`;
}

export function gradeColor(grade: string | null | undefined): string {
  switch (grade) {
    case "A": return "#3fb950";
    case "B": return "#7ee787";
    case "C": return "#fbb315";
    case "D": return "#f18a59";
    case "E": return "#f18a59";
    case "F": return "#dc3c3d";
    default: return "#8b949e";
  }
}

export function scoreColor(score: number | null | undefined): string {
  if (score === null || score === undefined) return "#8b949e";
  if (score >= 80) return "#3fb950";
  if (score >= 60) return "#fbb315";
  if (score >= 40) return "#f18a59";
  return "#dc3c3d";
}

/** Fill colour for a utilisation meter: neutral until a threshold is crossed. */
export function usageColor(pctUsed: number | null | undefined, warn = 80, error = 95): string {
  if (pctUsed === null || pctUsed === undefined) return "#8b949e";
  if (pctUsed >= error) return "#dc3c3d";
  if (pctUsed >= warn) return "#fbb315";
  return "#338ced";
}

export function basename(path: string | null | undefined): string {
  if (!path) return "";
  const i = path.lastIndexOf("/");
  return i >= 0 ? path.slice(i + 1) : path;
}

export function cweUrl(id: number): string {
  return `https://cwe.mitre.org/data/definitions/${id}.html`;
}

export function kindLabel(kind: string): string {
  return KIND_TR[kind] ?? kind.replace(/[-_]/g, " ");
}

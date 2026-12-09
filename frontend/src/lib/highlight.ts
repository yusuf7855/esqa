// Minimal, dependency-free C/C++ syntax highlighter producing token spans per line.
// Handles block comments spanning lines by carrying state between lines.

export type Tok = { t: string; c?: string };

const KW = new Set(("auto break case char const continue default do double else enum extern float for goto if inline int long " +
  "register restrict return short signed sizeof static struct switch typedef union unsigned void volatile while _Bool _Static_assert " +
  "bool true false NULL nullptr class namespace template typename public private protected virtual override new delete this " +
  "uint8_t uint16_t uint32_t uint64_t int8_t int16_t int32_t int64_t size_t uintptr_t intptr_t ptrdiff_t " +
  "BaseType_t UBaseType_t TickType_t TaskHandle_t QueueHandle_t SemaphoreHandle_t StackType_t").split(" "));

const COLORS = {
  kw: "#ff7b72",
  type: "#79c0ff",
  str: "#a5d6ff",
  num: "#79c0ff",
  com: "#8b949e",
  pre: "#d2a8ff",
  fn: "#d2a8ff",
};

export function highlightLines(src: string): Tok[][] {
  const lines = src.replace(/\r\n?/g, "\n").split("\n");
  const out: Tok[][] = [];
  let inComment = false;
  for (const line of lines) {
    const toks: Tok[] = [];
    let i = 0;
    const push = (t: string, c?: string) => { if (t) toks.push({ t, c }); };
    if (!inComment && /^\s*#/.test(line)) {
      // preprocessor line (highlight directive, keep rest plain except comments/strings)
      const m = /^(\s*#\s*\w+)(.*)$/.exec(line);
      if (m) {
        push(m[1], COLORS.pre);
        const rest = m[2];
        const ci = rest.indexOf("//");
        const bi = rest.indexOf("/*");
        if (ci >= 0 && (bi < 0 || ci < bi)) { push(rest.slice(0, ci), COLORS.str); push(rest.slice(ci), COLORS.com); }
        else if (bi >= 0) {
          push(rest.slice(0, bi), COLORS.str);
          const end = rest.indexOf("*/", bi + 2);
          if (end >= 0) { push(rest.slice(bi, end + 2), COLORS.com); push(rest.slice(end + 2)); }
          else { push(rest.slice(bi), COLORS.com); inComment = true; }
        } else push(rest, /["<]/.test(rest) ? COLORS.str : undefined);
        out.push(toks);
        continue;
      }
    }
    while (i < line.length) {
      if (inComment) {
        const end = line.indexOf("*/", i);
        if (end < 0) { push(line.slice(i), COLORS.com); i = line.length; }
        else { push(line.slice(i, end + 2), COLORS.com); i = end + 2; inComment = false; }
        continue;
      }
      const ch = line[i];
      const rest = line.slice(i);
      if (rest.startsWith("//")) { push(rest, COLORS.com); break; }
      if (rest.startsWith("/*")) { inComment = true; push("/*", COLORS.com); i += 2; continue; }
      if (ch === '"' || ch === "'") {
        let j = i + 1;
        while (j < line.length && line[j] !== ch) j += line[j] === "\\" ? 2 : 1;
        push(line.slice(i, j + 1), COLORS.str);
        i = j + 1;
        continue;
      }
      const num = /^(0[xX][0-9a-fA-F]+|\d+\.?\d*(?:[eE][-+]?\d+)?)[uUlLfF]*/.exec(rest);
      if (num && !/[A-Za-z_]/.test(line[i - 1] ?? "")) { push(num[0], COLORS.num); i += num[0].length; continue; }
      const id = /^[A-Za-z_]\w*/.exec(rest);
      if (id) {
        const w = id[0];
        const after = line.slice(i + w.length);
        if (KW.has(w)) push(w, /_t$|^(char|int|long|short|void|float|double|bool|_Bool|unsigned|signed)$/.test(w) ? COLORS.type : COLORS.kw);
        else if (/^\s*\(/.test(after)) push(w, COLORS.fn);
        else if (/^[A-Z][A-Z0-9_]{2,}$/.test(w)) push(w, COLORS.type);
        else push(w);
        i += w.length;
        continue;
      }
      // plain run until something interesting
      const m = /^[^A-Za-z_0-9"'/]+|^\//.exec(rest);
      const t = m ? m[0] : ch;
      push(t);
      i += t.length;
    }
    out.push(toks);
  }
  return out;
}

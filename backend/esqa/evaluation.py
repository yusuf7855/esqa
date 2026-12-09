"""Accuracy evaluation against a ground-truth list of injected defects.

The ground truth (``expected_findings.yaml``) names every injected defect and
how a correct detection looks (CWE, finding kind or rule id). Locations come
from ``DEFECT:<id>`` comments in the sources, so the benchmark survives edits.

Reported numbers:
* recall               detected / expected defects (overall, per category, per requirement)
* per-tool recall      which tool found what (incl. merged duplicates)
* clean-file FPs       medium+ findings in files declared defect free
* unexplained findings high+ findings not near any marker - candidates for false positives
                       or genuine extra problems; they need manual classification

``known_limits`` lists defects that static analysis is not expected to find
(requirement/logic errors, lock-order inversions across tasks, timing budget
violations). They are evaluated with the same matching rules but kept out of
recall; the report explains why each is out of reach and which verification
method finds it.
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

import yaml

from .models import Finding, RunResult, Severity

_MARKER = re.compile(r"DEFECT:((?:[DL]\d+)(?:\s*,\s*[DL]\d+)*)")


def scan_markers(root: Path, exts=(".c", ".h", ".cpp", ".hpp", ".s", ".S", ".ld")) -> dict[str, list[tuple[str, int]]]:
    out: dict[str, list[tuple[str, int]]] = {}
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.suffix not in exts:
            continue
        rel = p.relative_to(root).as_posix()
        if rel.startswith(("build/", ".esqa/")):
            continue
        try:
            text = p.read_text(errors="replace")
        except OSError:
            continue
        if "DEFECT:" not in text:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            for m in _MARKER.finditer(line):
                for did in re.split(r"\s*,\s*", m.group(1)):
                    out.setdefault(did, []).append((rel, i))
    return out


def _rule_ids(f: Finding) -> list[str]:
    return [f.rule_id] + [m.get("rule_id", "") for m in f.extra.get("merged", [])] + f.also_reported_by


def _tools(f: Finding) -> list[str]:
    return [f.tool] + [m.get("tool", "") for m in f.extra.get("merged", [])]


def matches_spec(f: Finding, match: dict) -> bool:
    if match.get("cwe") and set(f.cwe) & set(match["cwe"]):
        return True
    if match.get("kinds") and f.kind in match["kinds"]:
        return True
    for pat in match.get("rules", []) or []:
        if any(re.search(pat, r) for r in _rule_ids(f)):
            return True
    return False


def _match_entries(entries: list[dict], pool: list[Finding], markers: dict[str, list[tuple[str, int]]],
                   tol_default: int, near_marker: set[int]) -> list[dict]:
    """Resolve each ground-truth entry to its marker locations and the findings that detect it."""
    rows = []
    for d in entries:
        did = d["id"]
        tol = int(d.get("tolerance", tol_default))
        locs = list(markers.get(did, []))
        files = d.get("files")
        if files:
            # defects that may legitimately be reported anywhere in a set of files (e.g. dependency cycles)
            locs += [(f, None) for f in files if f not in {a for a, _ in locs} or int(d.get("tolerance", 0)) >= 100]
        hits = []
        for idx, f in enumerate(pool):
            for (file, line) in locs:
                if f.location.file != file:
                    continue
                if line is not None and abs(f.location.line - line) > tol:
                    continue
                near_marker.add(idx)
                if matches_spec(f, d.get("match", {})):
                    hits.append(f)
                break
        tools = sorted({t for f in hits for t in _tools(f)})
        best = max(hits, key=lambda f: f.severity.rank) if hits else None
        rows.append({
            "id": did, "title": d.get("title", ""), "requirement": d.get("requirement", ""),
            "category": d.get("category", ""), "markers": [f"{a}:{b}" if b else a for a, b in locs],
            "detected": bool(hits), "tools": tools, "hits": len(hits),
            "best": None if best is None else {
                "rule_id": best.rule_id, "tool": best.tool, "severity": best.severity.value, "title": best.title,
                "file": best.location.file, "line": best.location.line, "cwe": best.cwe,
                "recommendation": best.recommendation},
            "fix": " ".join(str(d.get("fix") or "").split()) or None,
            "limitation": " ".join(str(d.get("limitation") or "").split()) or None,
            "note": " ".join(str(d.get("note") or "").split()) or None,
        })
    return rows


def evaluate_accuracy(run: RunResult, expected_path: Path, root: Path) -> dict:
    spec = yaml.safe_load(Path(expected_path).read_text(encoding="utf-8"))
    tol_default = int(spec.get("tolerance", 1))
    markers = scan_markers(root)
    # every first-party finding counts, plus findings deliberately reported on vendored components;
    # findings hidden by false-positive rules / suppressions are not credited
    pool = [f for f in run.findings if not f.suppressed]
    near_marker: set[int] = set()
    rows = _match_entries(spec.get("defects", []) or [], pool, markers, tol_default, near_marker)
    limits = _match_entries(spec.get("known_limits", []) or [], pool, markers, tol_default, near_marker)
    for r, d in zip(limits, spec.get("known_limits", []) or []):
        r["detect_with"] = " ".join(str(d.get("detect_with", "")).split())
    expected = len(rows)
    detected = sum(1 for r in rows if r["detected"])

    def group(key: str) -> dict:
        g: dict[str, dict[str, int]] = {}
        for r in rows:
            e = g.setdefault(r[key] or "-", {"expected": 0, "detected": 0})
            e["expected"] += 1
            e["detected"] += int(r["detected"])
        for e in g.values():
            e["recall_pct"] = round(100.0 * e["detected"] / e["expected"], 1) if e["expected"] else 0.0
        return g

    per_tool: dict[str, int] = {}
    unique: dict[str, int] = {}
    for r in rows:
        for t in r["tools"]:
            per_tool[t] = per_tool.get(t, 0) + 1
        if len(r["tools"]) == 1:
            unique[r["tools"][0]] = unique.get(r["tools"][0], 0) + 1
    classified = spec.get("classified", []) or []

    def classify(f: Finding) -> dict | None:
        from .core.utils import glob_match

        for c in classified:
            if c.get("file") and c["file"] != f.location.file:
                continue
            if c.get("line") is not None and abs(int(c["line"]) - f.location.line) > tol_default:
                continue
            if c.get("rule") and not any(glob_match(r, c["rule"]) for r in _rule_ids(f)):
                continue
            return c
        return None

    clean = set(spec.get("clean_files", []))
    clean_fp = [f for f in pool if f.location.file in clean and f.severity.rank >= Severity.MEDIUM.rank
                and not f.third_party]
    unexplained = [f for i, f in enumerate(pool) if i not in near_marker and not f.third_party
                   and f.severity.rank >= Severity.HIGH.rank]
    # verified extra defects are part of the ground truth too: one that is no longer reported is a regression
    lost_true_positives = [
        {"file": c.get("file", ""), "line": c.get("line"), "rule": c.get("rule", ""),
         "reason": " ".join(str(c.get("reason", "")).split())}
        for c in classified if c.get("classification") == "true_positive" and not any(
            (not c.get("file") or c["file"] == f.location.file)
            and (c.get("line") is None or abs(int(c["line"]) - f.location.line) <= tol_default)
            and (not c.get("rule") or any(_glob(r, c["rule"]) for r in _rule_ids(f)))
            for f in pool)
    ]
    return {
        "generated": datetime.now().isoformat(timespec="seconds"),
        "metrics": {
            "expected": expected, "detected": detected,
            "recall_pct": round(100.0 * detected / expected, 1) if expected else 0.0,
            "clean_file_false_positives": len(clean_fp),
            "confirmed_false_positives": sum(1 for f in clean_fp + unexplained
                                             if (classify(f) or {}).get("classification") == "false_positive"),
            "confirmed_extra_true_positives": sum(1 for f in unexplained
                                                  if (classify(f) or {}).get("classification") == "true_positive"),
            "unclassified_high_findings": sum(1 for f in unexplained if classify(f) is None),
            "unexplained_high_findings": len(unexplained),
            "lost_extra_true_positives": len(lost_true_positives),
            "known_limits": len(limits),
            "known_limits_detected": sum(1 for r in limits if r["detected"]),
            "total_active_findings": len(run.active_findings()),
        },
        "defects": rows,
        "missed_ids": [r["id"] for r in rows if not r["detected"]],
        "known_limits": limits,
        "by_category": group("category"),
        "by_requirement": group("requirement"),
        "per_tool": dict(sorted(per_tool.items(), key=lambda kv: -kv[1])),
        "unique_to_tool": unique,
        "clean_file_findings": [_brief(f, classify(f)) for f in clean_fp],
        "unexplained": [_brief(f, classify(f)) for f in unexplained],
        "lost_extra_true_positives": lost_true_positives,
    }


def _glob(text: str, pattern: str) -> bool:
    from .core.utils import glob_match

    return glob_match(text, pattern)


def _brief(f: Finding, cls: dict | None = None) -> dict:
    return {"file": f.location.file, "line": f.location.line, "severity": f.severity.value, "tool": f.tool,
            "rule_id": f.rule_id, "title": f.title, "kind": f.kind,
            "classification": (cls or {}).get("classification", "unclassified"),
            "reason": " ".join(str((cls or {}).get("reason", "")).split())}


_CLS_TR = {"false_positive": "Yanlış pozitif", "true_positive": "Doğru pozitif (ek gerçek hata)",
           "unclassified": "Sınıflandırılmadı"}

# example defect list of the specification (section 4 "Analiz Doğruluğu"), in its order
SPEC_EXAMPLES = ["Buffer overflow", "Integer overflow", "Uninitialized variable", "Hatalı pointer kullanımı",
                 "Dead code", "Circular dependency", "Aşırı stack kullanımı", "Güvensiz veri paylaşımı"]


def _cell(text: str | None, limit: int = 0) -> str:
    t = " ".join(str(text or "").split()).replace("|", "\\|")
    if limit and len(t) > limit:
        t = t[: limit - 1].rstrip() + "…"
    return t or "-"


def render_accuracy_markdown(res: dict, run: RunResult) -> str:
    m = res["metrics"]
    L: list[str] = []
    L.append("# Doğruluk Değerlendirmesi – Kasıtlı Hatalı Örnek Proje")
    L.append("")
    L.append(f"*Oluşturulma: {res['generated']} · esqa {run.engine_version} · analiz `{run.run_id}` · süre {run.duration_s} s*")
    L.append("")
    L.append("Bu belge `esqa evaluate` komutu ile **otomatik** üretilir. Örnek projedeki her kasıtlı hata kaynak kodda "
             "`DEFECT:<id>` yorumu ile işaretlenmiştir; bir hatanın *tespit edildi* sayılması için aynı dosyada, işaretin "
             "±tolerans satırı içinde ve beklenen hata sınıfıyla (CWE / bulgu türü / kural) eşleşen bir bulgu gerekir. "
             "Aynı satırdaki ilgisiz bir bulgu (ör. bir MISRA notu) tespit olarak sayılmaz.")
    L.append("")
    L.append("## Özet")
    L.append("")
    L.append("| Ölçüt | Değer |")
    L.append("|---|---|")
    L.append(f"| Beklenen kasıtlı hata | {m['expected']} |")
    L.append(f"| Tespit edilen | **{m['detected']}** (%{m['recall_pct']}) |")
    L.append(f"| Tespit edilemeyen | {m['expected'] - m['detected']} ({', '.join(res['missed_ids']) or '-'}) |")
    L.append(f"| Temiz referans dosyalarda orta+ bulgu | {m['clean_file_false_positives']} |")
    L.append(f"| İşaretsiz yüksek/kritik bulgu | {m['unexplained_high_findings']} "
             f"({m['confirmed_extra_true_positives']} doğrulanmış ek gerçek hata, {m['unclassified_high_findings']} sınıflandırılmamış) |")
    L.append(f"| Doğrulanmış yanlış pozitif | {m['confirmed_false_positives']} |")
    if m.get("lost_extra_true_positives"):
        L.append(f"| Artık raporlanmayan doğrulanmış ek gerçek hata (gerileme) | **{m['lost_extra_true_positives']}** |")
    L.append(f"| Toplam açık bulgu | {m['total_active_findings']} |")
    if m.get("known_limits"):
        L.append(f"| Statik analiz kapsamı dışındaki bilinen hata (orana dahil değil) | {m['known_limits']} "
                 f"({m['known_limits_detected']} tanesi yine de tespit edildi) |")
    L.append("")
    L.append("### Gereksinim bazında")
    L.append("")
    L.append("Şartnamenin 4. bölümündeki örnek hata listesi ilk sırada, örnek projeye eklenen diğer hata sınıfları "
             "(güvenlik, haberleşme, kodlama standardı vb.) *ek* olarak gösterilmiştir.")
    L.append("")
    L.append("| Gereksinim | Kaynak | Beklenen | Tespit | Oran |")
    L.append("|---|---|---|---|---|")
    req = res["by_requirement"]
    order = [k for k in SPEC_EXAMPLES if k in req] + sorted(k for k in req if k not in SPEC_EXAMPLES)
    for k in order:
        v = req[k]
        src = "şartname örneği" if k in SPEC_EXAMPLES else "ek"
        L.append(f"| {k} | {src} | {v['expected']} | {v['detected']} | %{v['recall_pct']} |")
    missing_examples = [k for k in SPEC_EXAMPLES if k not in req]
    if missing_examples:
        L.append("")
        L.append(f"> Örnek projede karşılığı olmayan şartname örnekleri: {', '.join(missing_examples)}")
    L.append("")
    L.append("### Araç katkısı")
    L.append("")
    L.append("| Araç | Tespit ettiği hata | Yalnız bu aracın bulduğu |")
    L.append("|---|---|---|")
    for t, n in res["per_tool"].items():
        L.append(f"| {t} | {n} | {res['unique_to_tool'].get(t, 0)} |")
    L.append("")
    L.append("Tek bir aracın tüm hataları bulamadığı, araçların birbirini tamamladığı görülmektedir; esqa bu nedenle "
             "birden fazla analizörün sonucunu birleştirip aynı hatayı tek bulgu olarak raporlar.")
    L.append("")
    L.append("## Hata bazında sonuçlar")
    L.append("")
    L.append("| ID | Gereksinim | Hata | Konum | Sonuç | Araç(lar) | Raporlanan bulgu |")
    L.append("|---|---|---|---|---|---|---|")
    for r in res["defects"]:
        loc = ", ".join(r["markers"][:3]) or "-"
        if r["detected"]:
            b = r["best"]
            found = f"`{b['rule_id']}` ({b['severity']}) {b['title'][:90]}".replace("|", "\\|")
            L.append(f"| {r['id']} | {r['requirement']} | {r['title']} | `{loc}` | ✅ | {', '.join(r['tools'])} | {found} |")
        else:
            L.append(f"| {r['id']} | {r['requirement']} | {r['title']} | `{loc}` | ❌ | - | - |")
    L.append("")
    L.append("## Tespit edilen hataların ayrıntıları")
    L.append("")
    L.append("Her tespit için raporlanan bulgunun dosya adı, satır numarası, önem seviyesi, açıklaması ve önerilen "
             "çözüm. *Önerilen çözüm* sütununda örnek projenin doğrulanmış düzeltmesi varsa o, yoksa aracın "
             "önerisi gösterilir.")
    L.append("")
    L.append("| ID | Dosya:Satır | Önem | CWE | Açıklama | Önerilen çözüm |")
    L.append("|---|---|---|---|---|---|")
    for r in res["defects"]:
        if not r["detected"]:
            continue
        b = r["best"]
        cwe = ", ".join(f"CWE-{c}" for c in b.get("cwe") or []) or "-"
        L.append(f"| {r['id']} | `{b['file']}:{b['line']}` | {b['severity']} | {cwe} | {_cell(b['title'], 160)} | "
                 f"{_cell(r.get('fix') or b.get('recommendation'), 260)} |")
    missed = [r for r in res["defects"] if not r["detected"]]
    if missed:
        L.append("")
        L.append("## Tespit edilemeyen hatalar ve nedenleri")
        L.append("")
        for r in missed:
            L.append(f"### {r['id']} – {r['title']}")
            L.append("")
            L.append(r["limitation"] or "Neden analizi yapılmadı (expected_findings.yaml 'limitation' alanı boş).")
            if r.get("fix"):
                L.append("")
                L.append(f"**Önerilen çözüm:** {r['fix']}")
            L.append("")
    limits = res.get("known_limits") or []
    if limits:
        L.append("## Statik analizin kapsamı dışındaki hatalar")
        L.append("")
        L.append("Örnek projeye, statik analizin doğası gereği bulamayacağı hata sınıfları da bilerek eklenmiştir "
                 "(`App/Src/telemetry.c`, `DEFECT:Lxx` işaretleri). Kod dil ve kodlama kuralları açısından "
                 "doğrudur; hata ancak gereksinim, zamanlama bütçesi veya görevler arası kilit protokolü "
                 "bilindiğinde görülür. Bu hatalar tespit oranına **dahil edilmez**; amaç, aracın neyi "
                 "kanıtlayamadığını açıkça göstermek ve hangi doğrulama yöntemiyle tamamlanması gerektiğini "
                 "belirtmektir.")
        L.append("")
        L.append("| ID | Gereksinim | Hata | Konum | Sonuç |")
        L.append("|---|---|---|---|---|")
        for r in limits:
            loc = ", ".join(r["markers"][:3]) or "-"
            outcome = (f"tespit edildi ({', '.join(r['tools'])})" if r["detected"] else "tespit edilmedi (beklenen)")
            L.append(f"| {r['id']} | {r['requirement']} | {_cell(r['title'])} | `{loc}` | {outcome} |")
        L.append("")
        for r in limits:
            L.append(f"### {r['id']} – {r['title']}")
            L.append("")
            L.append(f"- **Neden statik analizle bulunamaz:** {r['limitation'] or '-'}")
            L.append(f"- **Bulan doğrulama yöntemi:** {r.get('detect_with') or '-'}")
            if r.get("fix"):
                L.append(f"- **Önerilen çözüm:** {r['fix']}")
            if r["detected"]:
                b = r["best"]
                L.append(f"- **Not:** beklenenin ötesinde `{b['tool']}` tarafından `{b['rule_id']}` kuralıyla "
                         f"`{b['file']}:{b['line']}` konumunda raporlandı.")
            L.append("")
    lim = [r for r in res["defects"] if r["detected"] and r.get("note")]
    if lim:
        L.append("## Tespit edilen ancak not düşülen hatalar")
        L.append("")
        for r in lim:
            L.append(f"- **{r['id']}**: {r['note']}")
        L.append("")
    L.append("## Yanlış pozitif değerlendirmesi")
    L.append("")
    if res["clean_file_findings"]:
        L.append("Temiz olarak tanımlanan referans dosyalarda raporlanan orta ve üzeri bulgular ve sınıflandırmaları:")
        L.append("")
        L.append("| Dosya:Satır | Kural | Sınıflandırma | Gerekçe |")
        L.append("|---|---|---|---|")
        for f in res["clean_file_findings"]:
            L.append(f"| `{f['file']}:{f['line']}` | `{f['rule_id']}` | {_CLS_TR[f['classification']]} | {f['reason'] or '-'} |")
    else:
        L.append("Temiz olarak tanımlanan referans dosyalarda (ring buffer, CRC16) orta veya üzeri önemde bulgu raporlanmamıştır.")
    L.append("")
    if res["unexplained"]:
        L.append("Hiçbir kasıtlı hata işaretine yakın olmayan yüksek/kritik bulgular aşağıdadır. Bunlar ya kasıtlı hataların "
                 "yan etkileri, ya örnek koddaki gerçek ek sorunlar ya da yanlış pozitiflerdir; triage ekranında "
                 "`false_positive` / `confirmed` olarak sınıflandırılmalıdır:")
        L.append("")
        L.append("| Dosya:Satır | Önem | Araç | Kural | Başlık | Sınıflandırma | Gerekçe |")
        L.append("|---|---|---|---|---|---|---|")
        for f in res["unexplained"]:
            L.append(f"| `{f['file']}:{f['line']}` | {f['severity']} | {f['tool']} | `{f['rule_id']}` | "
                     f"{f['title'][:90].replace('|', '/')} | {_CLS_TR[f['classification']]} | {f['reason'] or '-'} |")
        L.append("")
    if res.get("lost_extra_true_positives"):
        L.append("**Gerileme:** aşağıdaki doğrulanmış ek gerçek hatalar bu analizde hiçbir araç tarafından raporlanmadı:")
        L.append("")
        L.append("| Dosya:Satır | Kural | Gerekçe |")
        L.append("|---|---|---|")
        for c in res["lost_extra_true_positives"]:
            L.append(f"| `{c['file']}:{c['line']}` | `{c['rule']}` | {c['reason'] or '-'} |")
        L.append("")
    L.append("Bilinen yanlış pozitif kalıpları (`backend/esqa/rules/false_positives.yaml`) otomatik olarak bastırılır ve "
             "raporda gerekçesiyle listelenir; projeye özgü yanlış pozitifler satır içi `esqa-suppress` yorumu, "
             "`esqa.yml` bastırma kuralı veya arayüzdeki triage işlemi ile denetim izi korunarak yönetilir.")
    L.append("")
    L.append("> **Not:** Otomatik analiz sonuçları standartlara uygunluğu tek başına kanıtlamaz. Tespit oranı yalnızca bu "
             "örnek projedeki kasıtlı hatalar için geçerlidir; gerçek projelerde araçların kapsamı, derleme "
             "yapılandırmasına ve kodun yapısına bağlıdır.")
    return "\n".join(L) + "\n"

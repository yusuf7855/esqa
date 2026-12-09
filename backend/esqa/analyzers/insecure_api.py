"""Banned / dangerous C library API usage (AST based, call sites only)."""

from __future__ import annotations

from ..core.codemodel import get_code_model
from ..models import Category, Confidence
from .base import Analyzer, AnalyzerOutput, register

# name: (kind, cwe, severity, alternative, cert, misra)
BANNED: dict[str, tuple[str, list[int], str, str, list[str], list[str]]] = {
    "gets": ("insecure-api", [242, 120], "critical", "fgets(buf, sizeof buf, stream)", ["MSC24-C", "STR31-C"], ["21.6"]),
    "strcpy": ("insecure-api", [120, 676], "high", "strncpy + açık sonlandırma veya strlcpy", ["STR31-C"], []),
    "strcat": ("insecure-api", [120, 676], "high", "strncat / strlcat (kalan boyut ile)", ["STR31-C"], []),
    "sprintf": ("insecure-api", [120, 676], "high", "snprintf(buf, sizeof buf, ...)", ["STR31-C", "FIO47-C"], ["21.6"]),
    "vsprintf": ("insecure-api", [120, 676], "high", "vsnprintf", ["STR31-C"], ["21.6"]),
    "scanf": ("insecure-api", [120, 676], "medium", "alan genişliği belirtilmiş scanf veya fgets+strtol", ["STR31-C"], ["21.6"]),
    "sscanf": ("insecure-api", [120, 676], "medium", "alan genişliği belirtilmiş format veya strtol", ["STR31-C"], ["21.6"]),
    "fscanf": ("insecure-api", [120, 676], "medium", "alan genişliği belirtilmiş format", ["STR31-C"], ["21.6"]),
    "strtok": ("insecure-api", [676], "low", "strtok_r", ["CON33-C"], []),
    "atoi": ("insecure-api", [20, 676], "medium", "strtol + hata kontrolü", ["ERR34-C"], ["21.7"]),
    "atol": ("insecure-api", [20, 676], "medium", "strtol + hata kontrolü", ["ERR34-C"], ["21.7"]),
    "atof": ("insecure-api", [20, 676], "medium", "strtod + hata kontrolü", ["ERR34-C"], ["21.7"]),
    "rand": ("weak-random", [338, 330], "medium", "donanım TRNG / CTR-DRBG", ["MSC30-C"], []),
    "srand": ("weak-random", [338, 330], "low", "donanım TRNG / CTR-DRBG", ["MSC32-C"], []),
    "system": ("insecure-api", [78], "high", "kaldırın", ["ENV33-C"], ["21.21"]),
    "alloca": ("vla", [770], "medium", "sabit boyutlu tampon", ["MEM05-C"], ["18.8"]),
    "setjmp": ("insecure-api", [676], "medium", "yapısal hata yönetimi", ["MSC22-C"], ["21.4"]),
    "longjmp": ("insecure-api", [676], "medium", "yapısal hata yönetimi", ["MSC22-C"], ["21.4"]),
    "memcpy": ("info-api", [], "info", "", [], []),
}


# allocator family -> (allocation functions, release functions)
ALLOCATOR_FAMILIES: dict[str, tuple[set[str], set[str]]] = {
    "C library heap (malloc/free)": ({"malloc", "calloc", "realloc", "strdup", "strndup", "aligned_alloc",
                                      "memalign", "reallocarray"}, {"free"}),
    "FreeRTOS heap (pvPortMalloc/vPortFree)": ({"pvPortMalloc", "pvPortCalloc"}, {"vPortFree"}),
    "lwIP heap (mem_malloc/mem_free)": ({"mem_malloc", "mem_calloc"}, {"mem_free"}),
    "lwIP pool (memp_malloc/memp_free)": ({"memp_malloc"}, {"memp_free"}),
    "lwIP pbuf (pbuf_alloc/pbuf_free)": ({"pbuf_alloc"}, {"pbuf_free"}),
    "mbedTLS (mbedtls_calloc/mbedtls_free)": ({"mbedtls_calloc"}, {"mbedtls_free"}),
    "Zephyr heap (k_malloc/k_free)": ({"k_malloc", "k_calloc"}, {"k_free"}),
    "CMSIS-RTOS pool": ({"osPoolAlloc", "osPoolCAlloc"}, {"osPoolFree"}),
    "CMSIS-RTOS2 memory pool": ({"osMemoryPoolAlloc"}, {"osMemoryPoolFree"}),
}
_ALLOC_TO_FAMILY = {fn: fam for fam, (allocs, _) in ALLOCATOR_FAMILIES.items() for fn in allocs}
_FREE_TO_FAMILY = {fn: fam for fam, (_, frees) in ALLOCATOR_FAMILIES.items() for fn in frees}


def _allocator_resolver(model):
    """Return fn(name) -> set of allocator families whose memory the function returns."""
    memo: dict[str, set[str]] = {}

    def families(name: str, depth: int = 0) -> set[str]:
        if name in _ALLOC_TO_FAMILY:
            return {_ALLOC_TO_FAMILY[name]}
        if name in memo:
            return memo[name]
        memo[name] = set()
        if depth > 8:
            return set()
        res: set[str] = set()
        for f in model.by_name(name):
            for r in f.returns:
                kind, _, val = r.partition(":")
                callees = [val] if kind == "call" else f.local_calls.get(val, [])
                for cal in callees:
                    res |= families(cal, depth + 1)
        memo[name] = res
        return res

    return families


@register
class InsecureApiAnalyzer(Analyzer):
    name = "insecure_api"
    title = "Insecure / banned API usage"
    description = "Finds calls to inherently dangerous C library functions (gets, strcpy, sprintf, rand, atoi, system ...)."
    category = Category.SECURITY
    after = ("architecture",)

    def run(self) -> AnalyzerOutput:
        out = AnalyzerOutput()
        model = get_code_model(self.ctx)
        counts: dict[str, int] = {}
        extra = self.options.get("banned", {})
        banned = dict(BANNED)
        for name, alt in extra.items():
            banned[name] = ("insecure-api", [676], "medium", str(alt), [], [])
        for f in model.functions.values():
            if f.third_party:
                continue
            for c in f.calls:
                info = banned.get(c.callee)
                if not info or info[0] == "info-api":
                    continue
                kind, cwe, sev, alt, cert, misra = info
                counts[c.callee] = counts.get(c.callee, 0) + 1
                std = {}
                if cert:
                    std["CERT C"] = cert
                if misra:
                    std["MISRA C:2012"] = [f"Rule {m}" for m in misra]
                std["CWE"] = [f"CWE-{x}" for x in cwe]
                out.findings.append(self.finding(
                    rule_id=f"esqa:api.{c.callee}", title=f"Güvensiz fonksiyon kullanımı: {c.callee}()",
                    message=f"'{c.callee}' {f.name}() içinde çağrılıyor; sınır denetimi yapmayan/güvensiz bir API. Öneri: {alt}.",
                    file=c.file, line=c.line, column=c.column, severity=sev, kind=kind, cwe=cwe, standards=std,
                    recommendation=f"{c.callee} yerine {alt} kullanın.", confidence=Confidence.HIGH, function=f.name,
                ))
        mismatches = self._mismatched_dealloc(model, out)
        out.metrics = {"by_function": dict(sorted(counts.items(), key=lambda kv: -kv[1])), "banned_list": sorted(banned),
                       "mismatched_dealloc": mismatches}
        return out

    def _mismatched_dealloc(self, model, out: AnalyzerOutput) -> int:
        """Memory released with a function of a different allocator family (CWE-762).

        Tracks the allocator through local variables and through functions that
        return freshly allocated memory (e.g. ``p = my_dup(); vPortFree(p);``
        where ``my_dup`` returns ``malloc()`` memory) - inter-procedural, which
        compiler warnings (-Wmismatched-dealloc) only do for attributed APIs.
        """
        families_of = _allocator_resolver(model)
        n = 0
        for f in model.functions.values():
            if f.third_party:
                continue
            for c in f.calls:
                free_fam = _FREE_TO_FAMILY.get(c.callee)
                if not free_fam or not c.arg_texts:
                    continue
                arg = c.arg_texts[0].strip()
                # strip casts like (void *) p
                while arg.startswith("(") and ")" in arg:
                    arg = arg[arg.index(")") + 1:].strip()
                if not arg.isidentifier():
                    continue
                sources = f.local_calls.get(arg, [])
                fams: set[str] = set()
                via = []
                for src in sources:
                    got = families_of(src)
                    if got:
                        fams |= got
                        via.append(src)
                if not fams or free_fam in fams:
                    continue
                n += 1
                alloc_fam = sorted(fams)[0]
                expected = sorted(ALLOCATOR_FAMILIES[alloc_fam][1])[0]
                chain = ", ".join(f"{v}()" for v in via)
                out.findings.append(self.finding(
                    rule_id="esqa:mem.mismatched-dealloc", title=f"Uyumsuz bellek serbest bırakma: {c.callee}()",
                    message=(f"'{arg}' {chain} üzerinden {alloc_fam} ile ayrılmış, ancak {f.name}() içinde "
                             f"{c.callee}() ({free_fam}) ile serbest bırakılıyor. Farklı heap yöneticileri "
                             f"arasında serbest bırakma heap bozulmasına yol açar."),
                    file=c.file, line=c.line, column=c.column, severity="high", kind="mismatched-dealloc",
                    category=Category.SECURITY, cwe=[762, 590],
                    standards={"CERT C": ["MEM31-C", "MEM34-C"], "MISRA C:2012": ["Rule 22.2"],
                               "CWE": ["CWE-762", "CWE-590"]},
                    recommendation=f"Belleği ayıran aileye ait fonksiyonla serbest bırakın: {expected}(). "
                                   f"Projede tek bir heap (ör. yalnızca pvPortMalloc/vPortFree) kullanılması önerilir.",
                    confidence=Confidence.HIGH, function=f.name,
                ))
        return n

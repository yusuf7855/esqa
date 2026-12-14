"""Evidence for a finding: why it matters, how the tool found it, why it has its confidence and how an
engineer re-runs the tool to see it himself.

Two halves:

* :func:`attach_repro` runs at analysis time, before cross-tool merging. It matches every finding of an
  external tool to the command that produced it (recorded by :func:`esqa.core.utils.record_commands`) and
  stores a re-runnable, single-file form of that command in ``finding.extra["repro"]``.
* :func:`explain` builds the explanation from a stored finding on request (API, reports). The texts are
  not stored per finding: a large project has tens of thousands of findings and the texts depend only on
  the tool, the rule and the finding's own fields.
"""

from __future__ import annotations

import os
import re
import shlex
from pathlib import Path
from typing import Any

from ..knowledge import advice_for
from .utils import CommandLog

# finding.tool -> program names (basename of argv[0]) that produce its findings
_PROGRAMS = {
    "cppcheck": ("cppcheck",),
    "cppcheck-misra": ("cppcheck",),
    "clang-tidy": ("clang-tidy",),
    "semgrep": ("semgrep", "pysemgrep", "osemgrep"),
    "gitleaks": ("gitleaks",),
}
_COMPILER_TOOLS = {"gcc", "gcc-analyzer"}
# arguments that only shape machine-readable output or caches: the engineer reads the human form
_DROP_PREFIX = ("-fdiagnostics-format=", "-fdiagnostics-add-output=", "--cppcheck-build-dir=", "--output-file=",
                "--export-fixes=", "--template=", "--sarif-output=", "--json-output=", "--report-path=",
                "--report-format=")
_DROP_EXACT = {"--xml", "--json", "--sarif", "--quiet", "-q", "--no-banner"}
_DROP_WITH_VALUE = {"--report-path", "--report-format", "--output-file", "--json-output", "--sarif-output"}
# so that the re-run prints what it finds instead of only writing a report
_ADD_FLAGS = {"gitleaks": ["--verbose"], "semgrep": ["--emacs"]}
_SOURCE_EXT = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".s", ".S")


def _is_compiler(prog: str) -> bool:
    b = os.path.basename(prog)
    return b.endswith(("gcc", "cc", "g++", "c++")) or "gcc-" in b


def _mentions(item: dict, root: str, rel: str) -> bool:
    absf = f"{root}/{rel}"
    cwd = item.get("cwd") or root
    for a in item["argv"][1:]:
        if a == rel or a == absf or a.endswith("/" + rel):
            return True
        if not a.startswith("/") and os.path.normpath(os.path.join(cwd, a)) == absf:
            return True
    return rel in item.get("listed", ()) or absf in item.get("listed", ())


def _portable(argv: list[str], cwd: str | None, root: str, rel: str | None, files: set[str],
              work: str = "", listed: list[str] | None = None) -> tuple[list[str], str]:
    """Single-file, human-output form of a recorded command, with the project root made relative.

    ``rel=None`` keeps every analysed file (``listed``: the command's ``--file-list``) for rules that are
    decided over the whole program. esqa's own scratch files do not survive the analysis: cppcheck's include overlay (links to the real header
    directories) is mapped back to the real directory and the generated MISRA addon file to cppcheck's
    bundled ``misra`` addon."""
    out: list[str] = []
    pre = root + "/"
    wpre = work.rstrip("/") + "/" if work else None
    target_done = False
    skip_next = False

    def real(a: str) -> str:
        if wpre and wpre in a:
            head, tail = a.split(wpre, 1)
            if tail.startswith("cppcheck/overlay/"):
                return head + "/" + tail[len("cppcheck/overlay/"):]
        return a

    for i, a in enumerate(argv):
        if i == 0:
            out.append(a)
            continue
        if skip_next:
            skip_next = False
            continue
        if a in _DROP_WITH_VALUE:
            skip_next = True
            continue
        if a in _DROP_EXACT or a.startswith(_DROP_PREFIX) or a.startswith("--xml-version=") or re.fullmatch(r"-j\d+", a):
            continue
        if a.startswith("--file-list="):
            if not target_done:
                if rel is None:
                    out.extend(x[len(pre):] if x.startswith(pre) else x for x in listed or [])
                else:
                    out.append(rel)
                target_done = True
            continue
        if a.startswith("--addon=") and wpre and wpre in a:
            out.append("--addon=misra")
            continue
        a = real(a)
        cand = a[len(pre):] if a.startswith(pre) else a
        if cand in files and cand.endswith(_SOURCE_EXT):
            # other project sources given as targets: keep only the finding's file
            if rel is not None and cand != rel:
                continue
            target_done = True
        if a == root:
            a = "."
        out.append(a.replace(pre, ""))
    wd = cwd or root
    wd_rel = "." if wd == root else wd[len(pre):] if wd.startswith(pre) else wd
    return out, wd_rel


_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]', re.M)
# MISRA rules cppcheck's addon decides over all translation units together (misra.py analyse_ctu_info): one
# file alone does not show them, the command keeps every analysed file
_MISRA_PROGRAM_RULES = {"2.3", "2.4", "2.5", "5.6", "5.7", "5.8", "5.9", "8.5", "8.6", "8.7"}
# tools whose one command scans the whole tree: any of their commands reproduces any of their findings
_TREE_TOOLS = {"gitleaks"}


class _Includers:
    """Which project files #include a header (by file name). A header finding of a per-file tool is reproduced
    by analysing a source file that includes it: the tool never ran on the header alone."""

    def __init__(self, root: str, files: set[str]):
        self.root, self.files = root, files
        self._by_name: dict[str, list[str]] | None = None

    def _index(self) -> dict[str, list[str]]:
        if self._by_name is None:
            by: dict[str, list[str]] = {}
            for rel in sorted(self.files):
                if not rel.endswith(_SOURCE_EXT):
                    continue
                try:
                    text = Path(self.root, rel).read_text(errors="replace")
                except OSError:
                    continue
                for inc in set(_INCLUDE_RE.findall(text)):
                    by.setdefault(os.path.basename(inc), []).append(rel)
            self._by_name = by
        return self._by_name

    def sources(self, header: str, limit: int = 6) -> list[str]:
        """Source files (not headers) that include ``header`` directly or through other headers, nearest first."""
        idx = self._index()
        seen, frontier, out = {header}, [header], []
        for _ in range(limit):
            nxt = []
            for h in frontier:
                for inc in idx.get(os.path.basename(h), []):
                    if inc in seen:
                        continue
                    seen.add(inc)
                    (nxt if inc.endswith((".h", ".hh", ".hpp")) else out).append(inc)
            frontier = nxt
        return out


def _tool_items(log: CommandLog, tool: str) -> list[dict]:
    items = []
    for item in log.items:
        argv = item["argv"]
        prog = os.path.basename(argv[0]) if argv else ""
        if not (_is_compiler(prog) if tool in _COMPILER_TOOLS else prog in _PROGRAMS[tool]):
            continue
        if tool == "gcc-analyzer" and not any(a.startswith("-fanalyzer") for a in argv):
            continue
        if tool == "gcc" and any(a in ("-E", "--version", "-dumpversion") for a in argv):
            continue
        if tool == "cppcheck-misra" and not any("misra" in a for a in argv):
            continue
        items.append(item)
    return items


def attach_repro(project: Any, findings: list, log: CommandLog | None) -> list[list[str]]:
    """Link each external-tool finding to the command that produced it. Returns the run's command table.

    The commands are kept once per run (``metrics["evidence"]["commands"]``): a header included by hundreds of
    files and the whole-program MISRA rules would otherwise repeat long command lines in thousands of findings.
    ``finding.extra["repro"] = {"cmd": <index in the table>, "cwd", "via"}``: ``via`` names the source file analysed instead of the finding's own
    file when the finding is in a header, ``"*"`` when the rule needs every file of the analysis. Findings without a command that provably covered their file get
    none: a command that did not analyse the file would not show the finding."""
    table: list[list[str]] = []
    index: dict[tuple[str, ...], int] = {}
    if log is None or not log.items:
        return table
    root = log.root
    files = {sf.rel for sf in project.files}
    includers = _Includers(root, files)
    items_of: dict[str, list[dict]] = {}
    cache: dict[tuple, dict | None] = {}
    for f in findings:
        tool = f.tool
        if tool not in _PROGRAMS and tool not in _COMPILER_TOOLS:
            continue
        rel = f.location.file
        program = tool == "cppcheck-misra" and f.rule_id.rsplit("-", 1)[-1] in _MISRA_PROGRAM_RULES
        key = (tool, rel, program)
        if key not in cache:
            if tool not in items_of:
                items_of[tool] = _tool_items(log, tool)
            items = items_of[tool]
            chosen, target, via = None, rel, None
            if tool in _TREE_TOOLS:
                chosen = items[0] if items else None
            elif rel:
                chosen = next((it for it in items if _mentions(it, root, rel)), None)
                if chosen is not None and program:
                    target, via = None, "*"
                if chosen is None:
                    for src in includers.sources(rel):
                        chosen = next((it for it in items if _mentions(it, root, src)), None)
                        if chosen is not None:
                            target, via = (None, "*") if program else (src, src)
                            break
            if chosen is None:
                cache[key] = None
            else:
                argv, wd = _portable(chosen["argv"], chosen.get("cwd"), root, target, files, log.work,
                                     chosen.get("listed"))
                if tool == "cppcheck":  # the MISRA addon rides along in the same run; a plain finding does not need it
                    argv = [a for a in argv if not a.startswith("--addon=")]
                argv += _ADD_FLAGS.get(tool, [])
                i = index.setdefault(tuple(argv), len(table))
                if i == len(table):
                    table.append(argv)
                cache[key] = {"cmd": i, "cwd": wd, "via": via}
        r = cache[key]
        if r is not None:
            f.extra["repro"] = dict(r)
    return table


# --------------------------------------------------------------------------- explanation texts
KIND_WHY: dict[str, str] = {
    "buffer-overflow": "Tamponun sonundan sonraki belleğe yazılır; komşu değişkenler, dönüş adresi veya donanım "
                       "kayıtları bozulur. Gömülü sistemde sessiz veri bozulması ya da HardFault olarak görülür; "
                       "dış veriyle tetiklenebiliyorsa güvenlik açığıdır.",
    "out-of-bounds": "Dizi sınırı dışında okuma/yazma C'de tanımsız davranıştır: başka bir değişken okunur ya da "
                     "bozulur, derleyici o yolu varsayımlarla eniyileyebilir.",
    "integer-overflow": "İşaretli taşma tanımsız davranıştır; işaretsizde değer sarar. Uzunluk/indeks "
                        "hesaplarında taşma, sonraki bir sınır kontrolünü etkisiz bırakabilir.",
    "integer-conversion": "Daraltan dönüşüm değerin üst bitlerini atar veya işaretini değiştirir; sensör, sayaç "
                          "ve uzunluk değerleri sessizce yanlışlanır.",
    "sign-compare": "İşaretli ile işaretsiz karşılaştırmada negatif değer çok büyük bir sayıya dönüşür; koşul "
                    "beklenenin tersi sonuç verir.",
    "uninitialized": "Başlatılmamış yerel değişken o anda stack'te kalan rastgele değeri taşır; sonuç her "
                     "çalıştırmada değişebilir, hata testte görünmeyip sahada çıkar.",
    "null-dereference": "NULL işaretçi üzerinden erişim Cortex-M'de 0 adresine (çoğunlukla vektör tablosu/flash) "
                        "erişimdir: yazma HardFault verir, okuma yanlış veri döndürür.",
    "use-after-free": "Serbest bırakılmış bellek başka bir ayırmaya verilmiş olabilir; erişim o veriyi bozar.",
    "double-free": "Aynı bloğu iki kez serbest bırakmak heap yönetim yapılarını bozar; sonraki ayırmalar "
                   "çakışan bellek döndürür.",
    "dangling-pointer": "Fonksiyon dönünce yerel değişkenin stack alanı yeniden kullanılır; dışarı verilen adres "
                        "artık başka verinin üzerindedir.",
    "memory-leak": "Ayrılan bellek hiçbir yolda serbest bırakılmıyor; uzun çalışan cihazda heap tükenir ve "
                   "ayırma başarısız olur.",
    "mismatched-dealloc": "Belleği ayıran ile serbest bırakan API farklı; farklı heap'ler/yönetim yapıları "
                          "karışır.",
    "dead-code": "Erişilemeyen kod çoğu zaman yanlış koşul veya eksik dalın belirtisidir; MISRA C 2.1 bunu "
                 "yasaklar.",
    "always-false": "Her zaman aynı sonucu veren koşul, yazanın kastettiği kontrolün yapılmadığını gösterir.",
    "unused-function": "Hiç çağrılmayan fonksiyon bakımı ve kod boyutunu artırır; bazen bağlanması unutulmuş bir "
                       "işlevdir.",
    "unused-variable": "Kullanılmayan değişken eksik bir işlemin ya da yeniden düzenleme artığının izidir.",
    "unused-parameter": "Kullanılmayan parametre arayüzün beklenen veriyi işlemediğini gösterebilir.",
    "duplication": "Kopyalanan kodda bir hata düzeltilince diğer kopyalar unutulur.",
    "complexity": "Karmaşıklık arttıkça test edilmesi gereken yol sayısı katlanır; DO-178C/EN 50128 gibi "
                  "standartlar sınır koyar.",
    "circular-dependency": "Döngüsel bağımlılık modüllerin ayrı test edilmesini ve değiştirilmesini engeller.",
    "coupling": "Yüksek bağımlılık bir değişikliğin çok sayıda modülü etkilemesine yol açar.",
    "global-variable": "Birden çok modülün yazdığı global değişkenin değerini kimin değiştirdiğini izlemek "
                       "zorlaşır; eşzamanlı erişimde yarış oluşur.",
    "fan-out": "Çok sayıda farklı fonksiyon çağıran fonksiyon fazla sorumluluk taşır ve test edilmesi zordur.",
    "stack-usage": "Büyük stack çerçevesi görev stack'ini taşırabilir; taşma komşu belleği sessizce bozar.",
    "excessive-stack": "Büyük stack çerçevesi görev stack'ini taşırabilir; taşma komşu belleği sessizce bozar.",
    "recursion": "Özyinelemenin derinliği statik olarak sınırlandırılamaz; en kötü durumda stack taşar "
                 "(MISRA C 17.2).",
    "vla": "Değişken uzunluklu dizinin boyutu çalışma anında belirlenir; stack tüketimi önceden hesaplanamaz.",
    "task-stack-overflow": "Görevin en derin çağrı zinciri ayrılan stack'ten büyük; taşma TCB'yi veya komşu "
                           "görevin belleğini bozar.",
    "memory-budget": "Bellek bölgesi bütçesi aşılmış ya da sınıra yakın; yeni özellik veya heap büyümesi için "
                     "yer kalmaz.",
    "race-condition": "İki yürütme bağlamı (görev/kesme) aynı veriye korumasız erişiyor; okuma-değiştirme-yazma "
                      "arasında bağlam değişirse güncelleme kaybolur veya tutarsız veri okunur.",
    "missing-volatile": "Kesmede yazılan değişken volatile değilse derleyici görevdeki okumayı döngü dışına "
                        "alabilir; görev değişikliği hiç görmez.",
    "isr-unsafe-call": "Kesme içinden ISR-güvenli olmayan RTOS API'si çağrılırsa çekirdek veri yapıları bozulur "
                       "veya sistem kilitlenir.",
    "insecure-api": "Fonksiyon hedef tamponun boyutunu bilmez; girdi uzunsa taşma kaçınılmazdır.",
    "format-string": "Biçim dizgesi dışarıdan gelirse %n/%s ile bellek okunur veya yazılır.",
    "secret": "Kaynak koddaki anahtar, depoya ve ikili dosyaya erişen herkese açıktır.",
    "hardcoded-credential": "Kaynak koddaki parola tüm cihazlarda aynıdır ve ikili dosyadan okunabilir.",
    "weak-random": "rand() tahmin edilebilir dizi üretir; anahtar, nonce veya oturum kimliği için kullanılamaz.",
    "timing-attack": "Erken çıkan karşılaştırma, eşleşen bayt sayısını süre farkıyla sızdırır.",
    "unchecked-input": "Dışarıdan (UART/CAN/ağ) gelen uzunluk veya indeks doğrulanmadan kullanılıyor; saldırgan "
                       "veya bozuk paket sınır dışı erişim yaptırır.",
    "unchecked-return": "Hata döndürebilen fonksiyonun sonucu kontrol edilmiyor; hata durumunda program yanlış "
                        "veriyle devam eder.",
    "unterminated-string": "strncpy kaynak uzunsa '\\0' yazmaz; sonraki dizgi işlemleri tamponun dışına okur.",
    "sizeof-pointer": "sizeof(işaretçi) tamponun değil işaretçinin boyutunu (4/8 bayt) verir; kopyalama/temizleme "
                      "eksik kalır.",
    "assignment-in-condition": "Koşulda '=' çoğu zaman '==' yerine yazılmıştır; koşul her zaman doğru/yanlış olur.",
    "fallthrough": "break'siz case bir sonraki dalın kodunu da çalıştırır; bilinçli değilse mantık hatasıdır.",
    "shift-overflow": "Tip genişliğine eşit veya büyük kaydırma tanımsız davranıştır; Cortex-M ve derleyici farklı "
                      "sonuç verir.",
    "division-by-zero": "Sıfıra bölme Cortex-M'de (DIV_0_TRP açıksa) UsageFault, değilse 0 sonucu verir; ikisi "
                        "de beklenmeyen davranıştır.",
    "vulnerable-dependency": "Kullanılan bileşen sürümünde yayımlanmış bir güvenlik açığı (CVE) var.",
    "misra": "MISRA C:2012 kuralı, tanımsız/belirsiz davranışa veya hataya açık bir yapıya karşı koyulmuştur; "
             "güvenlik kritik projelerde uyum veya kayıtlı sapma istenir.",
    "compiler-warning": "Derleyici uyarıları çoğunlukla tanımsız davranışa veya mantık hatasına işaret eder.",
    "style": "Kodlama standardı tutarlılığı okunabilirliği ve gözden geçirmeyi kolaylaştırır.",
    "portability": "Davranış derleyiciye/hedef işlemciye göre değişir.",
    "performance": "Gereksiz işlem gömülü sistemde zaman bütçesini tüketir.",
    "heap": "Heap boyutu ayırmalara yetmezse ayırma başarısız olur.",
}

_TOOL_METHOD = {
    "gcc": ("GCC derleyici uyarısı", "Dosya, projenin gerçek derleme bayraklarıyla (compile_commands.json veya "
            "esqa.yml) GCC ile derlenir; uyarı derleyicinin tip ve ifade denetiminden gelir. Derleme olmadan "
            "üretilmez, yani kod tam olarak hedefe derlendiği haliyle denetlenmiştir."),
    "gcc-analyzer": ("GCC -fanalyzer (yol duyarlı statik analiz)", "GCC, fonksiyonları sembolik olarak yürütür: "
                     "her dalda değişkenlerin ve işaretçilerin durumunu izler ve hatanın gerçekleştiği somut bir "
                     "yürütme yolu bulduğunda raporlar. 'Yürütme yolu' adımları bu yoldur; kodda adım adım "
                     "izlenebilir."),
    "cppcheck": ("Cppcheck değer akışı analizi", "Cppcheck, değişkenlerin alabileceği değerleri koşullar ve "
                 "atamalar boyunca izler (value-flow). Bir ifadede tanımsız davranışa yol açan bir değer mümkünse "
                 "raporlar; 'ilgili konumlar' değerin geldiği yerleri gösterir."),
    "cppcheck-misra": ("Cppcheck MISRA C:2012 eklentisi", "Kod, Cppcheck'in ön işlenmiş token akışı üzerinde "
                       "MISRA C:2012 kurallarına göre denetlenir. Kuralın tam metni ve gerekçesi MISRA C:2012 "
                       "belgesindedir (telif nedeniyle burada yer almaz); kural numarası ile belgede bulunur."),
    "clang-tidy": ("clang-tidy", "Dosya, derleme bayraklarıyla Clang ile ayrıştırılır ve sözdizim ağacı (AST) "
                   "üzerinde denetlenir."),
    "semgrep": ("Semgrep desen kuralı", "Kod, esqa ile gelen Semgrep kuralının desenine (veri akışı/taint dahil) "
                "göre taranır. Kural dosyası esqa/rules/semgrep altındadır; kuralın deseni bulgunun neden "
                "eşleştiğini birebir gösterir."),
    "gitleaks": ("Gitleaks gizli bilgi taraması", "Dosyalar, bilinen anahtar/parola biçimleri için düzenli "
                 "ifadeler ve entropi (rastgelelik) ölçümüyle taranır."),
    "insecure_api": ("esqa güvensiz API taraması", "Kaynak, libclang ile ayrıştırılır ve yalnız gerçek çağrı "
                     "noktaları (yorum veya dizgi içindeki adlar değil) yasaklı fonksiyon listesiyle "
                     "karşılaştırılır."),
    "concurrency": ("esqa eşzamanlılık analizi", "Çağrı grafiği libclang ile kurulur; kesme işleyicileri "
                    "(*_IRQHandler) ve RTOS görevleri (xTaskCreate/osThreadNew giriş fonksiyonları) birer yürütme "
                    "bağlamıdır. Her global/static değişkene hangi bağlamın hangi fonksiyondan eriştiği ve bu "
                    "erişimin kritik bölge veya mutex içinde olup olmadığı belirlenir. 'İlgili konumlar' her "
                    "bağlamın erişim noktasıdır."),
    "stack": ("esqa statik stack analizi", "GCC'nin -fstack-usage (.su) çıktısındaki fonksiyon çerçeve boyutları "
              "ve -fcallgraph-info çağrı grafiği birleştirilir; en kötü durum, herhangi bir çağrı zincirindeki "
              "çerçeve toplamlarının en büyüğüdür."),
    "freertos": ("esqa FreeRTOS analizi", "Görevlere ayrılan stack (xTaskCreate argümanı) ile görevin giriş "
                 "fonksiyonundan başlayan en kötü durum stack derinliği karşılaştırılır; FreeRTOSConfig.h "
                 "ayarları da denetlenir."),
    "architecture": ("esqa mimari analizi", "Kaynaklar libclang ile ayrıştırılarak çağrı, sembol kullanımı ve "
                     "#include grafikleri kurulur; döngüler Tarjan algoritmasıyla bulunur."),
    "complexity": ("esqa karmaşıklık ölçümü", "Her fonksiyonun döngüsel karmaşıklığı (karar noktası sayısı + 1), "
                   "bilişsel karmaşıklığı, iç içe derinliği ve uzunluğu ölçülüp esqa.yml'deki eşiklerle "
                   "karşılaştırılır."),
    "duplication": ("esqa kopya kod tespiti", "Kaynaklar token'lara ayrılır (yorumlar atılır, değişken adları "
                    "normalleştirilir); kayan pencere özetiyle eşleşen ardışık token dizileri bulunur."),
    "dependency_vulns": ("esqa bağımlılık açığı taraması", "SBOM analizinin bulduğu bileşen ve sürüm (ör. "
                         "FreeRTOS, mbedTLS sürüm başlığından okunur) esqa'nın çevrimdışı açık veritabanındaki "
                         "etkilenen sürüm aralıklarıyla karşılaştırılır."),
    "memory": ("esqa bellek analizi", "Bağlanmış ELF dosyası ve GNU ld map dosyasındaki bölge (MEMORY) ve bölüm "
               "boyutları okunur."),
    "sarif_import": ("Dış SARIF raporu", "Bulgu, analize verilen dış bir aracın SARIF raporundan alınmıştır."),
}


def _clang_tidy_method(rule_id: str) -> tuple[str, str]:
    check = rule_id.split(":", 1)[-1]
    if check.startswith("clang-analyzer-"):
        return ("Clang Static Analyzer (yol duyarlı)", "Clang Static Analyzer fonksiyonu sembolik olarak "
                "yürütür ve hatanın gerçekleştiği somut bir yolu raporlar; 'Yürütme yolu' adımları bu yoldur.")
    if check.startswith("clang-diagnostic-"):
        return ("Clang derleyici uyarısı", "Uyarı, dosya derleme bayraklarıyla Clang ile derlenirken derleyicinin "
                "kendi denetiminden gelir.")
    return _TOOL_METHOD["clang-tidy"]


def analyzers_for(analyzer: str) -> list[str]:
    """The analyzer and every analyzer whose results it reads (``requires`` and ``after``, transitively):
    ``--only freertos`` alone would run without the stack results the finding is computed from."""
    from ..analyzers.base import registry

    reg = registry()
    keep: list[str] = []
    todo = [analyzer]
    while todo:
        n = todo.pop()
        if n in keep or n not in reg:
            continue
        keep.append(n)
        todo.extend((*reg[n].requires, *reg[n].after))
    return keep or [analyzer]


def _reproduce_internal(analyzer: str) -> str:
    return f"esqa analyze . --only {','.join(analyzers_for(analyzer))} --no-store --no-fail -f md -o /tmp/esqa-kanit"


def explain(f: dict, commands: list[list[str]] | None = None) -> dict:
    """Evidence of a stored finding (``Finding.model_dump`` form); ``commands`` is the run's command table."""
    tool = f.get("tool") or ""
    extra = f.get("extra") or {}
    analyzer = extra.get("analyzer") or tool
    kind = f.get("kind") or ""
    rule = f.get("rule_id") or ""
    if tool == "clang-tidy":
        mtitle, mtext = _clang_tidy_method(rule)
    else:
        mtitle, mtext = _TOOL_METHOD.get(tool) or _TOOL_METHOD.get(analyzer) or (tool, "")
    if tool == "gcc" and extra.get("option"):
        mtext += f" Uyarıyı açan derleyici seçeneği: {extra['option']}."

    reasons: list[str] = []
    merged = extra.get("merged") or []
    if merged:
        names = sorted({m.get("tool") or "?" for m in merged} - {tool})
        if names:
            reasons.append("Aynı satırdaki aynı hatayı bağımsız araçlar da buldu: " + ", ".join(names)
                           + ". Farklı yöntemlerle çalışan araçların uyuşması yanlış alarm olasılığını düşürür.")
        else:
            reasons.append("Aynı aracın ikinci bir çalıştırması (farklı analizör) da aynı bulguyu verdi.")
    related = f.get("related") or []
    path = [r for r in related if r.get("note")]
    if tool in ("gcc-analyzer",) or rule.split(":", 1)[-1].startswith("clang-analyzer-"):
        if path:
            reasons.append(f"Araç, hatanın oluştuğu {len(path)} adımlık somut bir yürütme yolu gösterdi; her adım "
                           "kodda izlenebilir.")
        else:
            reasons.append("Yol duyarlı analiz bir yürütme yolu buldu; ayrıntılı adımlar araç çıktısında yok.")
    if tool == "cppcheck-misra":
        reasons.append("MISRA denetimi sözdizimseldir: kural ihlali kodun biçiminden kesin olarak çıkar, ancak "
                       "projede bu kural için kayıtlı bir sapma (deviation) olup olmadığı ayrıca kontrol "
                       "edilmelidir.")
    if kind == "vulnerable-dependency":
        if extra.get("applicable") is False:
            reasons.append("Açığın koşulu bu derlemede sağlanmıyor (ör. kullanılmayan port veya özellik); bulgu bilgi "
                           "amaçlıdır.")
        else:
            reasons.append("Sürüm dosyadan okunur ve açık kaydının etkilenen sürüm aralığıyla karşılaştırılır; "
                           "açığın kullanılan kod yolunda tetiklenip tetiklenmediği ayrıca incelenmelidir.")
    if tool in ("semgrep", "insecure_api", "gitleaks"):
        reasons.append("Desen tabanlı denetim: eşleşme kesindir; bağlamın (ör. girdinin önceden doğrulanmış olması) "
                       "gerçekten riskli olup olmadığına mühendis karar verir.")
    if tool == "concurrency" and related:
        reasons.append(f"{len(related)} erişim noktası ve her birinin yürütme bağlamı ilgili konumlarda listelendi.")
    conf = f.get("confidence")
    if conf == "low":
        if rule.endswith("conditional-uninitialized"):
            reasons.append("Bu uyarı sezgiseldir: derleyici döngünün en az bir kez döneceğini bilmez; döngü sayısı "
                           "kesin pozitifse uyarı yanlış alarm olabilir.")
        elif not reasons:
            reasons.append("Araç bu tür bulguları düşük güvenle raporlar; kod incelemesiyle doğrulanmalıdır.")
    if extra.get("not_in_build"):
        reasons.append("Dosya derleme yapılandırmasında yok (compile_commands.json): bulgu yalnız bu dosya "
                       "derlenen bir yapılandırmada etkilidir.")
    if f.get("third_party"):
        reasons.append("Dosya üçüncü taraf kodu olarak işaretli; skora katılmaz.")
    if not reasons:
        reasons.append({"high": "Araç bu kural için kesin tespit yapar.",
                        "medium": "Araç bu kural için olası bir hata bildirir; kod incelemesiyle doğrulanmalıdır.",
                        }.get(conf or "", "Kod incelemesiyle doğrulanmalıdır."))

    repro: list[dict] = []

    def add_repro(t: str, r: dict | None, label: str, rule_: str) -> None:
        argv = r.get("argv") if r else None
        if r and argv is None and commands is not None and 0 <= int(r.get("cmd", -1)) < len(commands):
            argv = commands[int(r["cmd"])]
        if not argv:
            return
        cmd = shlex.join(argv)
        if r.get("cwd") and r["cwd"] != ".":
            cmd = f"cd {shlex.quote(r['cwd'])} && {cmd}"
        repro.append({"tool": t, "label": label, "command": cmd, "via": r.get("via"),
                      "expect": _expect(t, rule_, f)})

    add_repro(tool, extra.get("repro"), "Bulguyu üreten komut", rule)
    for m in merged:
        add_repro(m.get("tool") or "?", m.get("repro"), "Doğrulayan aracın komutu", m.get("rule_id") or "")
    loc = f.get("location") or {}
    if kind == "vulnerable-dependency" and loc.get("file"):
        # the version the advisory is matched against is read from this file: show that line
        repro.append({"tool": "grep", "label": "Bileşen sürümünün okunduğu satır",
                      "command": shlex.join(["grep", "-n", "-i", "-E", "version", loc["file"]]), "via": None,
                      "expect": f"Çıktıdaki sürüm numarası bulgudaki sürümle aynıdır ({extra.get('component') or 'bileşen'}). "
                                f"{extra.get('vuln_id') or 'Açık'} kaydındaki etkilenen sürüm aralığı bu sürümü kapsar."})
    if not any(r["tool"] == analyzer or r["tool"] == tool for r in repro):
        repro.append({"tool": analyzer, "label": "esqa analizini yeniden çalıştırın",
                      "command": _reproduce_internal(analyzer), "via": None,
                      "expect": _expect_internal(rule, f)})

    raw = [{"tool": tool, "rule": rule, "message": f.get("message") or ""}]
    for m in merged:
        raw.append({"tool": m.get("tool"), "rule": m.get("rule_id"), "message": m.get("message") or ""})

    return {
        "why": KIND_WHY.get(kind, ""),
        "method": {"title": mtitle, "text": mtext},
        "confidence": {"level": conf, "reasons": reasons},
        "reproduce": repro,
        "raw": raw,
        "fix": f.get("recommendation") or advice_for(kind),
    }


def _where(f: dict) -> str:
    loc = f.get("location") or {}
    return f"{loc.get('file')}:{loc.get('line')}" if loc.get("file") else "proje geneli"


def _expect_internal(rule: str, f: dict) -> str:
    loc = f.get("location") or {}
    where = (f"{loc.get('file')} dosyası, {loc.get('line')}. satır" if loc.get("line") else f"{loc.get('file')} dosyası") \
        if loc.get("file") else "proje geneli"
    return (f"/tmp/esqa-kanit/ altındaki Markdown raporunun bulgu tablosunda {where} için '{f.get('title')}' bulgusu "
            f"yer alır (kural {rule}). Bulgunun dayandığı konumlar 'İlgili konumlar' listesindedir; her biri kaynakta "
            "açılıp kontrol edilebilir.")


def _expect(tool: str, rule_id: str, f: dict) -> str:
    where = _where(f)
    rule = rule_id.split(":", 1)[-1]
    if tool == "cppcheck-misra":
        num = rule.replace("misra-c2012-", "")
        return f"Çıktıda {where} için '[misra-c2012-{num}]' satırı görünür."
    if tool in ("gcc", "gcc-analyzer"):
        return f"Derleyici çıktısında {where} için aynı uyarı ({rule}) görünür."
    return f"Çıktıda {where} için '{rule}' kuralı görünür."

"""Rule knowledge base.

Maps the native rule identifiers of the integrated tools to ESQA's normalized
classification (kind, CWE, severity, standard references, remediation advice).
Keeping this in one place guarantees that the same defect gets the same
classification regardless of which tool reported it - a prerequisite for
de-duplication and for standard-compliance evaluation.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# CWE catalogue (subset relevant for C/C++ embedded software)
# ---------------------------------------------------------------------------
CWE_NAMES: dict[int, str] = {
    20: "Improper Input Validation",
    22: "Path Traversal",
    78: "OS Command Injection",
    119: "Improper Restriction of Operations within the Bounds of a Memory Buffer",
    120: "Buffer Copy without Checking Size of Input (Classic Buffer Overflow)",
    121: "Stack-based Buffer Overflow",
    122: "Heap-based Buffer Overflow",
    125: "Out-of-bounds Read",
    126: "Buffer Over-read",
    128: "Wrap-around Error",
    129: "Improper Validation of Array Index",
    130: "Improper Handling of Length Parameter Inconsistency",
    131: "Incorrect Calculation of Buffer Size",
    134: "Use of Externally-Controlled Format String",
    170: "Improper Null Termination",
    190: "Integer Overflow or Wraparound",
    191: "Integer Underflow",
    193: "Off-by-one Error",
    195: "Signed to Unsigned Conversion Error",
    197: "Numeric Truncation Error",
    208: "Observable Timing Discrepancy",
    242: "Use of Inherently Dangerous Function",
    252: "Unchecked Return Value",
    259: "Use of Hard-coded Password",
    321: "Use of Hard-coded Cryptographic Key",
    327: "Use of a Broken or Risky Cryptographic Algorithm",
    330: "Use of Insufficiently Random Values",
    338: "Use of Cryptographically Weak PRNG",
    362: "Race Condition (Concurrent Execution using Shared Resource)",
    366: "Race Condition within a Thread",
    369: "Divide By Zero",
    398: "Code Quality Indicator",
    400: "Uncontrolled Resource Consumption",
    401: "Missing Release of Memory after Effective Lifetime",
    404: "Improper Resource Shutdown or Release",
    415: "Double Free",
    416: "Use After Free",
    457: "Use of Uninitialized Variable",
    467: "Use of sizeof() on a Pointer Type",
    476: "NULL Pointer Dereference",
    481: "Assigning instead of Comparing",
    482: "Comparing instead of Assigning",
    483: "Incorrect Block Delimitation",
    484: "Omitted Break Statement in Switch",
    561: "Dead Code",
    562: "Return of Stack Variable Address",
    563: "Assignment to Variable without Use",
    570: "Expression is Always False",
    571: "Expression is Always True",
    590: "Free of Memory not on the Heap",
    597: "Use of Wrong Operator in String Comparison",
    628: "Function Call with Incorrectly Specified Arguments",
    664: "Improper Control of a Resource Through its Lifetime",
    665: "Improper Initialization",
    667: "Improper Locking",
    670: "Always-Incorrect Control Flow Implementation",
    674: "Uncontrolled Recursion",
    676: "Use of Potentially Dangerous Function",
    680: "Integer Overflow to Buffer Overflow",
    681: "Incorrect Conversion between Numeric Types",
    682: "Incorrect Calculation",
    685: "Function Call With Incorrect Number of Arguments",
    686: "Function Call With Incorrect Argument Type",
    690: "Unchecked Return Value to NULL Pointer Dereference",
    697: "Incorrect Comparison",
    704: "Incorrect Type Conversion or Cast",
    754: "Improper Check for Unusual or Exceptional Conditions",
    758: "Reliance on Undefined, Unspecified, or Implementation-Defined Behavior",
    762: "Mismatched Memory Management Routines",
    770: "Allocation of Resources Without Limits or Throttling",
    772: "Missing Release of Resource after Effective Lifetime",
    775: "Missing Release of File Descriptor or Handle",
    787: "Out-of-bounds Write",
    788: "Access of Memory Location After End of Buffer",
    789: "Memory Allocation with Excessive Size Value",
    798: "Use of Hard-coded Credentials",
    805: "Buffer Access with Incorrect Length Value",
    820: "Missing Synchronization",
    821: "Incorrect Synchronization",
    825: "Expired Pointer Dereference",
    835: "Loop with Unreachable Exit Condition (Infinite Loop)",
    908: "Use of Uninitialized Resource",
    909: "Missing Initialization of Resource",
    1037: "Processor Optimization Removal or Modification of Security-critical Code",
    1041: "Use of Redundant Code",
    1164: "Irrelevant Code",
    1239: "Improper Zeroization of Hardware Register",
    1284: "Improper Validation of Specified Quantity in Input",
    1335: "Incorrect Bitwise Shift of Integer",
    1047: "Modules with Circular Dependencies",
    1104: "Use of Unmaintained Third Party Components",
    828: "Signal Handler with Functionality that is not Asynchronous-Safe",
    937: "Using Components with Known Vulnerabilities",
    1035: "Using Components with Known Vulnerabilities (OWASP 2017 A9)",
    1357: "Reliance on Insufficiently Trustworthy Component",
    269: "Improper Privilege Management",
    203: "Observable Discrepancy (Side Channel)",
    1395: "Dependency on Vulnerable Third-Party Component",
}

# High level groups used for the "findings by CWE category" chart.
CWE_GROUPS: dict[str, list[int]] = {
    "Bellek Tamponu Hataları (Memory Buffer Errors)": [119, 120, 121, 122, 125, 126, 129, 130, 131, 170, 193, 467, 680, 787, 788, 805],
    "Sayısal Hatalar (Numeric Errors)": [128, 190, 191, 195, 197, 369, 681, 682, 1335],
    "Pointer ve Kaynak Yönetimi (Pointer & Resource Mgmt.)": [401, 404, 415, 416, 476, 562, 590, 664, 690, 762, 772, 775, 825],
    "Başlatma Hataları (Initialization)": [457, 665, 908, 909],
    "Eşzamanlılık (Concurrency)": [362, 366, 667, 820, 821, 1239],
    "Girdi Doğrulama (Input Validation)": [20, 22, 78, 134, 1284, 789, 770],
    "Kimlik ve Kriptografi (Credentials & Crypto)": [208, 259, 321, 327, 330, 338, 798],
    "Güvensiz API (Dangerous Functions)": [242, 676],
    "Hata Yönetimi (Error Handling)": [252, 754],
    "Kontrol Akışı (Control Flow)": [481, 482, 483, 484, 570, 571, 670, 674, 835, 758],
    "Kod Kalitesi (Code Quality)": [398, 561, 563, 1041, 1047, 1164, 697, 704, 628, 685, 686],
    "Tedarik Zinciri (Supply Chain)": [1104, 1395, 937, 1035, 1357, 400],
}

_CWE_TO_GROUP = {c: g for g, cs in CWE_GROUPS.items() for c in cs}


def cwe_name(cwe: int) -> str:
    return CWE_NAMES.get(cwe, f"CWE-{cwe}")


def cwe_group(cwe: int) -> str:
    return _CWE_TO_GROUP.get(cwe, "Diğer (Other)")


# Kinds that represent security relevant defects (category=security).
SECURITY_KINDS = {
    "buffer-overflow", "out-of-bounds", "integer-overflow", "null-dereference", "use-after-free",
    "double-free", "dangling-pointer", "format-string", "secret", "hardcoded-credential",
    "weak-random", "unchecked-input", "race-condition", "missing-volatile", "insecure-api",
    "unterminated-string", "sizeof-pointer", "timing-attack", "mismatched-dealloc",
    "vulnerable-dependency", "weak-crypto", "command-injection", "tainted-data",
}

MEMORY_KINDS = {"stack-usage", "excessive-stack", "recursion", "vla", "task-stack-overflow", "memory-budget", "heap"}
ARCH_KINDS = {"circular-dependency", "coupling", "global-variable", "fan-out", "layering"}


@dataclass
class RuleInfo:
    kind: str
    cwe: list[int] = field(default_factory=list)
    severity: str | None = None
    title: str | None = None
    recommendation: str = ""
    cert: list[str] = field(default_factory=list)
    misra: list[str] = field(default_factory=list)


R = RuleInfo

# ---------------------------------------------------------------------------
# Generic remediation advice per kind (Turkish, shown in the UI and reports)
# ---------------------------------------------------------------------------
KIND_ADVICE: dict[str, str] = {
    "buffer-overflow": "Hedef tamponun boyutunu kontrol edin; strcpy/sprintf yerine boyut sınırlı (strncpy+sonlandırma, snprintf) fonksiyonlar kullanın ve kopyalanan uzunluğu doğrulayın.",
    "out-of-bounds": "Dizi indeksinin 0..N-1 aralığında olduğunu garanti edin; döngü koşullarında '<=' yerine '<' kullanın ve dış kaynaklı indeksleri doğrulayın.",
    "integer-overflow": "İşlemi daha geniş bir tipte yapın veya işlemden önce taşma kontrolü ekleyin (ör. a > MAX / b). Sabit ifadelerin tip sınırlarını aşmadığından emin olun.",
    "integer-conversion": "Daraltan dönüşümleri açık cast ile ve değer aralığı kontrolüyle yapın; MISRA C 10.x essential type kurallarına uyun.",
    "sign-compare": "Karşılaştırılan operandları aynı işaretli tipe dönüştürün; negatif değer olasılığını ayrıca kontrol edin.",
    "uninitialized": "Değişkeni tanımlandığı yerde başlatın veya tüm kod yollarında atama yapıldığından emin olun (MISRA C 9.1).",
    "null-dereference": "Pointer'ı kullanmadan önce NULL kontrolü yapın; NULL döndürebilen fonksiyonların dönüşünü daima kontrol edin.",
    "use-after-free": "free() sonrasında pointer'ı NULL yapın ve serbest bırakılmış belleğe erişmeyin.",
    "double-free": "Belleği yalnızca bir kez serbest bırakın; free() sonrasında pointer'ı NULL'a atayın.",
    "dangling-pointer": "Otomatik (stack) değişkenlerin adresini fonksiyon dışına döndürmeyin; static/çağıran tarafından sağlanan tampon kullanın.",
    "memory-leak": "Tüm çıkış yollarında ayrılan kaynakları serbest bırakın; gömülü sistemlerde dinamik bellek yerine statik havuz tercih edin.",
    "mismatched-dealloc": "Belleği ayıran API'nin eşi ile serbest bırakın (malloc/free, pvPortMalloc/vPortFree).",
    "dead-code": "Erişilemeyen kodu kaldırın veya mantık hatasını düzeltin (MISRA C 2.1/2.2).",
    "always-false": "Koşulu gözden geçirin; her zaman doğru/yanlış olan ifadeler genellikle mantık hatasına işaret eder.",
    "unused-function": "Kullanılmayan fonksiyonu kaldırın veya kullanım amacını belgeleyin.",
    "unused-variable": "Kullanılmayan değişkeni kaldırın.",
    "unused-parameter": "Parametre kullanılmıyorsa (void)param ile açıkça belirtin veya arayüzü sadeleştirin.",
    "duplication": "Tekrarlanan kodu ortak bir fonksiyona taşıyın (DRY); bakım maliyetini ve hata yayılımını azaltır.",
    "complexity": "Fonksiyonu daha küçük, tek sorumluluklu alt fonksiyonlara bölün; durum makineleri için tablo tabanlı yaklaşım kullanın.",
    "circular-dependency": "Modüller arasındaki döngüyü ortak arayüz/başlık dosyası ile veya bağımlılığı tersine çevirerek (callback, olay) kırın.",
    "coupling": "Modül bağımlılıklarını azaltın; katmanlı mimari ve net arayüzler kullanın.",
    "global-variable": "Global değişken yerine modül içi static değişken ve erişim fonksiyonları (getter/setter) kullanın.",
    "fan-out": "Fonksiyonun çok fazla farklı fonksiyon çağırması sorumluluk fazlalığına işaret eder; ayrıştırın.",
    "stack-usage": "Büyük yerel dizileri static/global tampona taşıyın veya boyutunu küçültün.",
    "excessive-stack": "Büyük yerel dizileri static/global tampona taşıyın veya boyutunu küçültün.",
    "recursion": "Özyinelemeyi iteratif çözümle değiştirin (MISRA C 17.2); stack tüketimi statik olarak sınırlandırılamaz.",
    "vla": "Değişken uzunluklu dizi (VLA) yerine sabit boyutlu tampon kullanın ve uzunluğu doğrulayın (MISRA C 18.8).",
    "task-stack-overflow": "Görev stack boyutunu en kötü durum çağrı zinciri + %20 pay olacak şekilde artırın veya stack tüketimini azaltın; configCHECK_FOR_STACK_OVERFLOW=2 kullanın.",
    "memory-budget": "Bellek kullanımını azaltın (büyük tamponlar, heap boyutu) veya bölge bütçesini gözden geçirin.",
    "race-condition": "Paylaşılan veriye erişimi kritik bölge (taskENTER_CRITICAL / mutex) ile koruyun veya atomik işlemler kullanın.",
    "missing-volatile": "ISR ile paylaşılan değişkenleri 'volatile' olarak tanımlayın ve çok baytlı erişimleri kritik bölgeyle koruyun.",
    "insecure-api": "Güvensiz fonksiyonu güvenli alternatifiyle değiştirin (ör. strcpy→strlcpy/strncpy+sonlandırma, sprintf→snprintf, gets→fgets).",
    "format-string": "Biçim dizgesi olarak asla dış kaynaklı veri kullanmayın: printf(\"%s\", msg).",
    "secret": "Gizli bilgileri kaynak koddan kaldırın; güvenli depolama (OTP, secure element, provisioning) kullanın ve sızan anahtarları iptal edin.",
    "hardcoded-credential": "Parola/anahtarları kaynak koddan kaldırın; cihaz bazlı provisioning ve güvenli depolama kullanın.",
    "weak-random": "Güvenlik amaçlı rastgele sayılar için donanım TRNG veya kriptografik DRBG kullanın.",
    "timing-attack": "Gizli verileri sabit zamanlı karşılaştırma fonksiyonu ile karşılaştırın.",
    "unchecked-input": "Dış kaynaklı (UART/CAN/ağ) uzunluk ve indeks alanlarını kullanmadan önce sınır kontrolünden geçirin (MISRA Dir 4.14).",
    "unchecked-return": "Fonksiyon dönüş değerini kontrol edin veya bilinçli olarak (void) ile yok sayın (MISRA C 17.7).",
    "unterminated-string": "strncpy sonrası hedefi açıkça '\\0' ile sonlandırın veya boyut-1 sınırı kullanın.",
    "sizeof-pointer": "sizeof(*ptr) veya sizeof(tip) kullanın; sizeof(ptr) pointer boyutunu verir.",
    "assignment-in-condition": "Koşulda '==' kullanın; atama gerekiyorsa koşuldan ayırın (MISRA C 13.4).",
    "fallthrough": "Her case bloğunu break ile sonlandırın; bilinçli geçişleri açıkça belgeleyin (MISRA C 16.3).",
    "shift-overflow": "Kaydırma miktarının tip genişliğinden küçük olduğunu garanti edin (MISRA C 12.2).",
    "division-by-zero": "Bölmeden önce bölenin sıfır olmadığını kontrol edin.",
    "vulnerable-dependency": "Bağımlılığı zafiyetin giderildiği sürüme güncelleyin; güncellenemiyorsa etkiyi analiz edip telafi edici kontroller uygulayın.",
    "misra": "MISRA C:2012 kuralına uygun olacak şekilde kodu düzenleyin veya resmi bir sapma (deviation) kaydı oluşturun.",
    "compiler-warning": "Derleyici uyarısını giderin; uyarılar genellikle tanımsız davranış veya mantık hatasına işaret eder.",
    "style": "Kodlama standardına uygun hale getirin.",
    "portability": "Platforma bağımlı davranışları kaldırın veya belgeleyin.",
    "performance": "Gereksiz kopyalama/hesaplamayı kaldırın.",
}


def advice_for(kind: str) -> str:
    return KIND_ADVICE.get(kind, "Bulguyu inceleyin ve kodlama standardına uygun şekilde düzeltin.")


# ---------------------------------------------------------------------------
# GCC (-W options, including -fanalyzer)
# ---------------------------------------------------------------------------
GCC_OPTIONS: dict[str, RuleInfo] = {
    "-Wreturn-local-addr": R("dangling-pointer", [562], "high", cert=["DCL30-C"], misra=["18.6"]),
    "-Woverflow": R("integer-overflow", [190], "high", cert=["INT32-C"], misra=["12.4"]),
    "-Wunused-variable": R("unused-variable", [563], "low", misra=["2.2"]),
    "-Wunused-but-set-variable": R("unused-variable", [563], "low", misra=["2.2"]),
    "-Wunused-function": R("unused-function", [561], "low", misra=["2.1"]),
    "-Wunused-parameter": R("unused-parameter", [563], "info", misra=["2.7"]),
    "-Wunused-value": R("dead-code", [561], "low", misra=["2.2"]),
    "-Wunused-label": R("dead-code", [561], "info", misra=["2.6"]),
    "-Wparentheses": R("assignment-in-condition", [481], "medium", cert=["EXP45-C"], misra=["13.4"]),
    "-Wshift-count-overflow": R("shift-overflow", [1335, 758], "high", cert=["INT34-C"], misra=["12.2"]),
    "-Wshift-count-negative": R("shift-overflow", [1335, 758], "high", cert=["INT34-C"], misra=["12.2"]),
    "-Wshift-overflow=": R("shift-overflow", [1335, 190], "medium", cert=["INT34-C"]),
    "-Wimplicit-fallthrough=": R("fallthrough", [484], "medium", misra=["16.3"]),
    "-Wimplicit-fallthrough": R("fallthrough", [484], "medium", misra=["16.3"]),
    "-Wsizeof-pointer-memaccess": R("sizeof-pointer", [467], "high", cert=["ARR38-C"]),
    "-Wsizeof-pointer-div": R("sizeof-pointer", [467], "medium"),
    "-Wstringop-truncation": R("unterminated-string", [170], "medium", cert=["STR32-C"]),
    "-Wstringop-overflow=": R("buffer-overflow", [120, 787], "high", cert=["STR31-C", "ARR38-C"], misra=["21.17"]),
    "-Wstringop-overread": R("out-of-bounds", [125], "high", cert=["ARR38-C"]),
    "-Wuse-after-free=": R("use-after-free", [416], "critical", cert=["MEM30-C"]),
    "-Wuse-after-free": R("use-after-free", [416], "critical", cert=["MEM30-C"]),
    "-Wsign-compare": R("sign-compare", [195, 697], "low", cert=["INT31-C"], misra=["10.4"]),
    "-Wsign-conversion": R("integer-conversion", [195], "low", cert=["INT31-C"], misra=["10.3"]),
    "-Wconversion": R("integer-conversion", [197, 681], "low", cert=["INT31-C"], misra=["10.3"]),
    "-Wfloat-conversion": R("integer-conversion", [681], "low", cert=["FLP34-C"], misra=["10.3"]),
    "-Waggressive-loop-optimizations": R("out-of-bounds", [787, 193], "high", cert=["ARR30-C"], misra=["18.1"]),
    "-Wmaybe-uninitialized": R("uninitialized", [457], "high", cert=["EXP33-C"], misra=["9.1"]),
    "-Wuninitialized": R("uninitialized", [457], "high", cert=["EXP33-C"], misra=["9.1"]),
    "-Wformat-security": R("format-string", [134], "high", cert=["FIO30-C"]),
    "-Wformat-nonliteral": R("format-string", [134], "high", cert=["FIO30-C"]),
    "-Wformat=": R("format-string", [686, 134], "medium", cert=["FIO47-C"]),
    "-Wformat-overflow=": R("buffer-overflow", [120, 787], "high", cert=["STR31-C"]),
    "-Wformat-truncation=": R("buffer-overflow", [120], "medium", cert=["STR31-C"]),
    "-Warray-bounds": R("out-of-bounds", [787, 125], "high", cert=["ARR30-C"], misra=["18.1"]),
    "-Warray-bounds=": R("out-of-bounds", [787, 125], "high", cert=["ARR30-C"], misra=["18.1"]),
    "-Wvla": R("vla", [770], "medium", cert=["ARR32-C"], misra=["18.8"]),
    "-Wvla-larger-than=": R("vla", [770], "medium", misra=["18.8"]),
    "-Wfree-nonheap-object": R("mismatched-dealloc", [590], "high", cert=["MEM34-C"], misra=["22.2"]),
    "-Wmismatched-dealloc": R("mismatched-dealloc", [762], "high", cert=["MEM34-C"]),
    "-Wnull-dereference": R("null-dereference", [476], "high", cert=["EXP34-C"]),
    "-Wnonnull": R("null-dereference", [476], "high", cert=["EXP34-C"]),
    "-Wdiv-by-zero": R("division-by-zero", [369], "high", cert=["INT33-C"]),
    "-Wreturn-type": R("compiler-warning", [758], "high", cert=["MSC37-C"], misra=["17.4"]),
    "-Wimplicit-function-declaration": R("compiler-warning", [628], "high", cert=["DCL31-C"], misra=["17.3"]),
    "-Wincompatible-pointer-types": R("compiler-warning", [704], "medium", misra=["11.3"]),
    "-Wint-conversion": R("compiler-warning", [704], "medium", misra=["11.4"]),
    "-Wcast-align": R("compiler-warning", [704], "medium", cert=["EXP36-C"], misra=["11.3"]),
    "-Wcast-qual": R("compiler-warning", [704], "low", cert=["EXP40-C"], misra=["11.8"]),
    "-Wshadow": R("style", [398], "low", cert=["DCL01-C"], misra=["5.3"]),
    "-Wduplicated-cond": R("always-false", [570], "medium"),
    "-Wduplicated-branches": R("dead-code", [561, 1041], "low"),
    "-Wlogical-op": R("always-false", [570, 571], "medium"),
    "-Wtype-limits": R("always-false", [570, 571], "medium"),
    "-Wtautological-compare": R("always-false", [570, 571], "medium"),
    "-Wmisleading-indentation": R("compiler-warning", [483], "medium", misra=["15.6"]),
    "-Wswitch": R("compiler-warning", [478], "low", misra=["16.4"]),
    "-Wswitch-default": R("compiler-warning", [478], "low", misra=["16.4"]),
    "-Wfloat-equal": R("compiler-warning", [1077], "low", cert=["FLP30-C"]),
    "-Wdouble-promotion": R("portability", [681], "info"),
    "-Wstrict-prototypes": R("style", [628], "low", misra=["8.2"]),
    "-Wmissing-prototypes": R("style", [628], "low", misra=["8.4"]),
    "-Wmissing-declarations": R("style", [628], "low", misra=["8.4"]),
    "-Wold-style-definition": R("style", [628], "low", misra=["8.2"]),
    "-Wredundant-decls": R("style", [398], "info", misra=["8.5"]),
    "-Wundef": R("style", [758], "low", misra=["20.9"]),
    "-Wpointer-arith": R("portability", [758], "low", misra=["18.4"]),
    "-Wbad-function-cast": R("integer-conversion", [704], "low", misra=["10.8"]),
    "-Wwrite-strings": R("style", [704], "low", misra=["7.4"]),
    "-Wjump-misses-init": R("uninitialized", [457], "medium"),
    "-Wstack-usage=": R("stack-usage", [770], "medium", misra=[]),
    "-Wframe-larger-than=": R("stack-usage", [770], "medium"),
    "-Waddress": R("always-false", [570, 571], "medium"),
    "-Wpedantic": R("portability", [758], "info", misra=["1.2"]),
    "-Wempty-body": R("compiler-warning", [483], "medium"),
    "-Wint-in-bool-context": R("compiler-warning", [480], "medium"),
    "-Wstrict-aliasing": R("compiler-warning", [758], "medium", cert=["EXP39-C"]),
    "-Wmissing-field-initializers": R("style", [665], "low", misra=["9.3"]),
    "-Wclobbered": R("compiler-warning", [758], "medium"),
    "-Wcomment": R("style", [398], "low", misra=["3.1"]),
    # clang specific diagnostic names (reported by clang-tidy as clang-diagnostic-*)
    "-Wreturn-stack-address": R("dangling-pointer", [562], "high", cert=["DCL30-C"], misra=["18.6"]),
    "-Winteger-overflow": R("integer-overflow", [190], "high", cert=["INT32-C"], misra=["12.4"]),
    "-Wtautological-overlap-compare": R("always-false", [570, 571], "medium", misra=["14.3"]),
    "-Wtautological-constant-out-of-range-compare": R("always-false", [570, 571], "medium", misra=["14.3"]),
    "-Wtautological-unsigned-zero-compare": R("always-false", [570, 571], "low", misra=["14.3"]),
    "-Wunreachable-code": R("dead-code", [561], "medium", misra=["2.1"]),
    "-Wunreachable-code-return": R("dead-code", [561], "low", misra=["2.1"]),
    "-Wunreachable-code-break": R("dead-code", [561], "low", misra=["2.1"]),
    "-Wsometimes-uninitialized": R("uninitialized", [457], "high", cert=["EXP33-C"], misra=["9.1"]),
    # off by default in clang and path-insensitive: "may be uninitialized" whenever an assignment sits in a loop or
    # branch clang does not count (a for loop with constant bounds that always runs). -Wsometimes-uninitialized
    # names a concrete path and stays high.
    "-Wconditional-uninitialized": R("uninitialized", [457], "medium", cert=["EXP33-C"], misra=["9.1"]),
    "-Wformat-nonliteral-security": R("format-string", [134], "high", cert=["FIO30-C"]),
    "-Wformat-extra-args": R("format-string", [685], "medium", cert=["FIO47-C"]),
    "-Wformat-insufficient-args": R("format-string", [685], "high", cert=["FIO47-C"]),
    "-Wfortify-source": R("buffer-overflow", [120, 787], "high", cert=["STR31-C"]),
    "-Wshift-op-parentheses": R("style", [783], "low", misra=["12.1"]),
    "-Wconstant-conversion": R("integer-conversion", [197], "medium", misra=["10.3"]),
    "-Wimplicit-int-conversion": R("integer-conversion", [197], "low", misra=["10.3"]),
    "-Wshorten-64-to-32": R("integer-conversion", [197], "low", misra=["10.3"]),
    "-Wincompatible-pointer-types-discards-qualifiers": R("compiler-warning", [704], "low", misra=["11.8"]),
    "-Wpointer-bool-conversion": R("always-false", [571], "medium"),
    "-Wself-assign": R("dead-code", [398], "low"),
    "-Wstring-compare": R("always-false", [597], "medium"),
    "-Wsizeof-array-argument": R("sizeof-pointer", [467], "high", misra=["12.5"]),
    "-Wsizeof-array-decay": R("sizeof-pointer", [467], "medium"),
    "-Warray-bounds-pointer-arithmetic": R("out-of-bounds", [787], "high", cert=["ARR30-C"], misra=["18.1"]),
    "-Wvarargs": R("compiler-warning", [758], "medium"),
    "-Wcomma": R("style", [398], "low", misra=["12.3"]),
    # GCC static analyzer (-fanalyzer)
    "-Wanalyzer-double-free": R("double-free", [415], "critical", cert=["MEM30-C"], misra=["22.2"]),
    "-Wanalyzer-use-after-free": R("use-after-free", [416], "critical", cert=["MEM30-C"]),
    "-Wanalyzer-malloc-leak": R("memory-leak", [401], "medium", cert=["MEM31-C"], misra=["22.1"]),
    "-Wanalyzer-null-dereference": R("null-dereference", [476], "high", cert=["EXP34-C"]),
    "-Wanalyzer-possible-null-dereference": R("null-dereference", [690], "high", cert=["EXP34-C"]),
    "-Wanalyzer-null-argument": R("null-dereference", [476], "high", cert=["EXP34-C"]),
    "-Wanalyzer-possible-null-argument": R("null-dereference", [690], "medium", cert=["EXP34-C"]),
    "-Wanalyzer-deref-before-check": R("null-dereference", [476], "medium", cert=["EXP34-C"]),
    "-Wanalyzer-out-of-bounds": R("out-of-bounds", [787, 125], "critical", cert=["ARR30-C"], misra=["18.1"]),
    "-Wanalyzer-use-of-uninitialized-value": R("uninitialized", [457], "high", cert=["EXP33-C"], misra=["9.1"]),
    "-Wanalyzer-tainted-array-index": R("unchecked-input", [129], "high", cert=["ARR30-C"]),
    "-Wanalyzer-tainted-allocation-size": R("unchecked-input", [789], "high", cert=["MEM35-C"]),
    "-Wanalyzer-tainted-size": R("unchecked-input", [129, 130], "high"),
    "-Wanalyzer-tainted-divisor": R("division-by-zero", [369], "high", cert=["INT33-C"]),
    "-Wanalyzer-tainted-offset": R("unchecked-input", [823], "high"),
    "-Wanalyzer-shift-count-overflow": R("shift-overflow", [1335], "high", cert=["INT34-C"], misra=["12.2"]),
    "-Wanalyzer-shift-count-negative": R("shift-overflow", [1335], "high", cert=["INT34-C"], misra=["12.2"]),
    "-Wanalyzer-mismatching-deallocation": R("mismatched-dealloc", [762], "high", cert=["MEM34-C"]),
    "-Wanalyzer-free-of-non-heap": R("mismatched-dealloc", [590], "high", cert=["MEM34-C"], misra=["22.2"]),
    "-Wanalyzer-use-of-pointer-in-stale-stack-frame": R("dangling-pointer", [562], "high", cert=["DCL30-C"], misra=["18.6"]),
    "-Wanalyzer-infinite-recursion": R("recursion", [674], "high", misra=["17.2"]),
    "-Wanalyzer-allocation-size": R("buffer-overflow", [131], "high", cert=["MEM35-C"]),
    "-Wanalyzer-write-to-const": R("compiler-warning", [758], "high"),
    "-Wanalyzer-write-to-string-literal": R("compiler-warning", [758], "high", cert=["STR30-C"]),
    "-Wanalyzer-file-leak": R("memory-leak", [775], "medium", misra=["22.1"]),
    "-Wanalyzer-fd-leak": R("memory-leak", [775], "medium"),
    "-Wanalyzer-jump-through-null": R("null-dereference", [476], "critical"),
    "-Wanalyzer-exposure-through-uninit-copy": R("uninitialized", [200, 908], "high"),
    "-Wanalyzer-infinite-loop": R("dead-code", [835], "medium"),
    "-Wanalyzer-imprecise-fp-arithmetic": R("compiler-warning", [681], "low"),
    "-Wanalyzer-unsafe-call-within-signal-handler": R("race-condition", [479], "high"),
    "-Wanalyzer-va-list-leak": R("memory-leak", [401], "low"),
    "-Wanalyzer-overlapping-buffers": R("buffer-overflow", [628], "high", misra=["19.1"]),
    "-Wanalyzer-undefined-behavior-strtok": R("compiler-warning", [758], "medium"),
}

# Which warning level enables a GCC option (used for the "warning level" view)
WALL = {
    "-Waddress", "-Waggressive-loop-optimizations", "-Wformat=", "-Wformat-overflow=", "-Wformat-truncation=",
    "-Wimplicit-function-declaration", "-Wmaybe-uninitialized", "-Wuninitialized", "-Wmisleading-indentation",
    "-Wparentheses", "-Wreturn-type", "-Wsizeof-pointer-memaccess", "-Wsizeof-pointer-div", "-Wstrict-aliasing",
    "-Wswitch", "-Wunused-function", "-Wunused-variable", "-Wunused-but-set-variable", "-Wunused-value",
    "-Wunused-label", "-Wcomment", "-Wint-in-bool-context", "-Warray-bounds", "-Warray-bounds=", "-Wnonnull",
    "-Wstringop-truncation", "-Wstringop-overflow=", "-Wuse-after-free=", "-Wuse-after-free", "-Wmismatched-dealloc",
    "-Wfree-nonheap-object", "-Wreturn-local-addr", "-Woverflow", "-Wshift-count-overflow", "-Wshift-count-negative",
    "-Wint-conversion", "-Wincompatible-pointer-types", "-Wdiv-by-zero", "-Wtautological-compare",
}
WEXTRA = {
    "-Wsign-compare", "-Wtype-limits", "-Wunused-parameter", "-Wimplicit-fallthrough=", "-Wimplicit-fallthrough",
    "-Wempty-body", "-Wmissing-field-initializers", "-Wclobbered", "-Wshift-overflow=",
}


def gcc_warning_level(option: str) -> str:
    if option.startswith("-Wanalyzer"):
        return "analyzer"
    if option in WALL:
        return "-Wall"
    if option in WEXTRA:
        return "-Wextra"
    return "strict"


# Elevated warning set applied by ESQA ("compiler warning seviyelerinin artırılması")
GCC_STRICT_WARNINGS = [
    "-Wall", "-Wextra", "-Wshadow", "-Wconversion", "-Wcast-align", "-Wcast-qual",
    "-Wformat=2", "-Wformat-security", "-Wformat-overflow=2", "-Wformat-truncation=2",
    "-Wstringop-overflow=4", "-Wnull-dereference", "-Wundef", "-Wvla", "-Wstrict-prototypes",
    "-Wmissing-prototypes", "-Wredundant-decls", "-Wswitch-default", "-Wlogical-op",
    "-Wduplicated-cond", "-Wduplicated-branches", "-Wjump-misses-init", "-Wfloat-equal",
    "-Wwrite-strings", "-Wold-style-definition", "-Wbad-function-cast", "-Wpointer-arith",
    "-Warray-bounds=2", "-Wimplicit-fallthrough=3", "-Wdouble-promotion",
]


def gcc_rule(option: str | None) -> RuleInfo:
    if not option:
        return R("compiler-warning", [], "medium")
    if option in GCC_OPTIONS:
        return GCC_OPTIONS[option]
    base = option.split("=")[0]
    if base + "=" in GCC_OPTIONS:
        return GCC_OPTIONS[base + "="]
    if base in GCC_OPTIONS:
        return GCC_OPTIONS[base]
    if option.startswith("-Wanalyzer"):
        return R("compiler-warning", [], "medium")
    return R("compiler-warning", [], "low")


# ---------------------------------------------------------------------------
# Cppcheck ids
# ---------------------------------------------------------------------------
CPPCHECK_IDS: dict[str, RuleInfo] = {
    "arrayIndexOutOfBounds": R("out-of-bounds", [788], "critical", cert=["ARR30-C"], misra=["18.1"]),
    "arrayIndexOutOfBoundsCond": R("out-of-bounds", [788], "high", cert=["ARR30-C"], misra=["18.1"]),
    "bufferAccessOutOfBounds": R("buffer-overflow", [788], "critical", cert=["ARR38-C"], misra=["21.17"]),
    "outOfBounds": R("out-of-bounds", [788], "critical", cert=["ARR30-C"]),
    "negativeIndex": R("out-of-bounds", [786], "high", cert=["ARR30-C"]),
    "pointerOutOfBounds": R("out-of-bounds", [758], "high", cert=["ARR30-C"]),
    "objectIndex": R("out-of-bounds", [758], "high"),
    "insecureCmdLineArgs": R("buffer-overflow", [119], "high"),
    "terminateStrncpy": R("unterminated-string", [170], "medium", cert=["STR32-C"]),
    "bufferNotZeroTerminated": R("unterminated-string", [170], "medium", cert=["STR32-C"]),
    "sprintfOverlappingData": R("buffer-overflow", [628], "high", misra=["19.1"]),
    "overlappingWriteFunction": R("buffer-overflow", [628], "high", misra=["19.1"]),
    "uninitvar": R("uninitialized", [457], "high", cert=["EXP33-C"], misra=["9.1"]),
    "uninitdata": R("uninitialized", [457], "high", cert=["EXP33-C"]),
    "uninitStructMember": R("uninitialized", [457], "high", cert=["EXP33-C"]),
    "legacyUninitvar": R("uninitialized", [457], "high", cert=["EXP33-C"], misra=["9.1"]),
    "nullPointer": R("null-dereference", [476], "high", cert=["EXP34-C"]),
    "nullPointerRedundantCheck": R("null-dereference", [476], "high", cert=["EXP34-C"]),
    "nullPointerDefaultArg": R("null-dereference", [476], "medium", cert=["EXP34-C"]),
    "nullPointerArithmetic": R("null-dereference", [682], "high", cert=["EXP34-C"]),
    "ctunullpointer": R("null-dereference", [476], "high", cert=["EXP34-C"]),
    "doubleFree": R("double-free", [415], "critical", cert=["MEM30-C"]),
    "deallocuse": R("use-after-free", [416], "critical", cert=["MEM30-C"]),
    "deallocret": R("use-after-free", [672], "critical", cert=["MEM30-C"]),
    "useClosedFile": R("use-after-free", [910], "high"),
    "memleak": R("memory-leak", [401], "medium", cert=["MEM31-C"], misra=["22.1"]),
    "memleakOnRealloc": R("memory-leak", [401], "medium", cert=["MEM31-C"]),
    "leakReturnValNotUsed": R("memory-leak", [771], "medium", cert=["MEM31-C"]),
    "leakNoVarFunctionCall": R("memory-leak", [772], "medium"),
    "resourceLeak": R("memory-leak", [775], "medium", misra=["22.1"]),
    "mismatchAllocDealloc": R("mismatched-dealloc", [762], "high", cert=["MEM34-C"]),
    "autovarInvalidDeallocation": R("mismatched-dealloc", [590], "high", cert=["MEM34-C"], misra=["22.2"]),
    "returnDanglingLifetime": R("dangling-pointer", [562], "high", cert=["DCL30-C"], misra=["18.6"]),
    "returnLocalVariable": R("dangling-pointer", [562], "high", cert=["DCL30-C"]),
    "returnAddressOfAutoVariable": R("dangling-pointer", [562], "high", cert=["DCL30-C"]),
    "autoVariables": R("dangling-pointer", [562], "high", cert=["DCL30-C"], misra=["18.6"]),
    "invalidLifetime": R("dangling-pointer", [664], "high", cert=["DCL30-C"]),
    "danglingLifetime": R("dangling-pointer", [562], "high", cert=["DCL30-C"]),
    "zerodiv": R("division-by-zero", [369], "high", cert=["INT33-C"]),
    "zerodivcond": R("division-by-zero", [369], "high", cert=["INT33-C"]),
    "integerOverflow": R("integer-overflow", [190], "high", cert=["INT32-C"]),
    "integerOverflowCond": R("integer-overflow", [190], "high", cert=["INT32-C"]),
    "shiftTooManyBits": R("shift-overflow", [758], "high", cert=["INT34-C"], misra=["12.2"]),
    "shiftTooManyBitsSigned": R("shift-overflow", [758], "high", cert=["INT34-C"], misra=["12.2"]),
    "shiftNegative": R("shift-overflow", [758], "high", cert=["INT34-C"], misra=["12.2"]),
    "shiftNegativeLHS": R("shift-overflow", [758], "medium", cert=["INT34-C"]),
    "signConversion": R("integer-conversion", [195], "medium", cert=["INT31-C"]),
    "signConversionCond": R("integer-conversion", [195], "medium", cert=["INT31-C"]),
    "truncLongCastAssignment": R("integer-conversion", [197], "low", cert=["INT31-C"]),
    "truncLongCastReturn": R("integer-conversion", [197], "low", cert=["INT31-C"]),
    "knownConditionTrueFalse": R("always-false", [570, 571], "medium", misra=["14.3"]),
    "alwaysTrue": R("always-false", [571], "medium", misra=["14.3"]),
    "alwaysFalse": R("always-false", [570], "medium", misra=["14.3"]),
    "oppositeInnerCondition": R("always-false", [570, 398], "medium", misra=["14.3"]),
    "identicalInnerCondition": R("always-false", [571, 398], "medium"),
    "identicalConditionAfterEarlyExit": R("always-false", [570], "medium"),
    "incorrectLogicOperator": R("always-false", [570, 571], "medium", misra=["14.3"]),
    "comparisonError": R("always-false", [570, 571], "medium"),
    "duplicateCondition": R("always-false", [398], "low"),
    "duplicateExpression": R("always-false", [398], "low"),
    "duplicateBranch": R("duplication", [1041], "low"),
    "duplicateAssignExpression": R("style", [398], "low"),
    "unreachableCode": R("dead-code", [561], "medium", misra=["2.1"]),
    "duplicateBreak": R("dead-code", [561], "low", misra=["2.1"]),
    "unusedVariable": R("unused-variable", [563], "low", misra=["2.2"]),
    "unusedAllocatedMemory": R("unused-variable", [563], "low"),
    "unreadVariable": R("unused-variable", [563], "low", misra=["2.2"]),
    "unusedStructMember": R("unused-variable", [563], "info", misra=["2.3"]),
    "unusedFunction": R("unused-function", [561], "low", misra=["2.1"]),
    "unusedLabel": R("dead-code", [561], "info", misra=["2.6"]),
    "redundantAssignment": R("unused-variable", [563], "low", misra=["2.2"]),
    "redundantInitialization": R("unused-variable", [563], "info"),
    "redundantCondition": R("always-false", [571], "low"),
    "constStatement": R("dead-code", [398], "low", misra=["2.2"]),
    "missingReturn": R("compiler-warning", [758], "high", cert=["MSC37-C"], misra=["17.4"]),
    "assignmentInCondition": R("assignment-in-condition", [481], "medium", cert=["EXP45-C"], misra=["13.4"]),
    "assignBoolToPointer": R("compiler-warning", [587], "high"),
    "comparePointers": R("compiler-warning", [570], "medium", misra=["18.3"]),
    "invalidFunctionArg": R("compiler-warning", [628], "high", misra=["Dir 4.11"]),
    "invalidFunctionArgBool": R("compiler-warning", [628], "medium"),
    "invalidFunctionArgStr": R("compiler-warning", [628], "high"),
    "wrongPrintfScanfArgNum": R("format-string", [685], "high", cert=["FIO47-C"]),
    "invalidPrintfArgType_s": R("format-string", [686], "medium", cert=["FIO47-C"]),
    "invalidPrintfArgType_sint": R("format-string", [686], "low", cert=["FIO47-C"]),
    "invalidPrintfArgType_uint": R("format-string", [686], "low", cert=["FIO47-C"]),
    "invalidScanfArgType_int": R("format-string", [686], "medium", cert=["FIO47-C"]),
    "invalidscanf": R("insecure-api", [119, 676], "high", cert=["STR31-C"]),
    "wrongPrintfScanfParameterPositionError": R("format-string", [685], "medium"),
    "sizeofwithsilentarraypointer": R("sizeof-pointer", [467], "high", cert=["ARR01-C"]),
    "pointerSize": R("sizeof-pointer", [467], "high", cert=["ARR01-C"]),
    "sizeofDivisionMemfunc": R("sizeof-pointer", [682], "medium"),
    "sizeofCalculation": R("style", [682], "low", misra=["13.6"]),
    "memsetClassFloat": R("portability", [758], "low"),
    "memsetValueOutOfRange": R("compiler-warning", [686], "medium"),
    "memsetZeroBytes": R("compiler-warning", [687], "medium"),
    "staticStringCompare": R("always-false", [570], "medium"),
    "stringCompare": R("always-false", [571], "medium"),
    "stlcstr": R("performance", [], "low"),
    "selfAssignment": R("dead-code", [398], "low"),
    "badBitmaskCheck": R("always-false", [571], "medium"),
    "clarifyCalculation": R("style", [783], "low", misra=["12.1"]),
    "clarifyCondition": R("style", [783], "low", misra=["12.1"]),
    "variableScope": R("style", [], "info", misra=["8.9"]),
    "constParameter": R("style", [], "info", misra=["8.13"]),
    "constParameterPointer": R("style", [], "info", misra=["8.13"]),
    "constVariable": R("style", [], "info", misra=["8.13"]),
    "constVariablePointer": R("style", [], "info", misra=["8.13"]),
    "shadowVariable": R("style", [398], "low", misra=["5.3"]),
    "shadowArgument": R("style", [398], "low", misra=["5.3"]),
    "shadowFunction": R("style", [398], "low", misra=["5.3"]),
    "missingInclude": R("portability", [], "info"),
    "missingIncludeSystem": R("portability", [], "info"),
    "preprocessorErrorDirective": R("portability", [], "info"),
    "syntaxError": R("compiler-warning", [], "medium"),
    "unknownMacro": R("portability", [], "info"),
    "internalAstError": R("portability", [], "info"),
    "checkersReport": R("portability", [], "info"),
    "uselessAssignmentPtrArg": R("dead-code", [563], "low"),
    "uselessAssignmentArg": R("dead-code", [563], "low"),
    "unsignedLessThanZero": R("always-false", [570], "medium"),
    "unsignedPositive": R("always-false", [571], "medium"),
    "pointerLessThanZero": R("always-false", [570], "medium"),
    "charArrayIndex": R("portability", [758], "low"),
    "charBitOp": R("portability", [758], "low"),
    "signedCharArrayIndex": R("out-of-bounds", [129], "medium"),
    "floatConversionOverflow": R("integer-overflow", [190], "high", cert=["FLP34-C"]),
    "invalidPointerCast": R("compiler-warning", [704], "medium", misra=["11.3"]),
    "va_list_usedBeforeStarted": R("uninitialized", [457], "high"),
    "wrongmathcall": R("compiler-warning", [682], "medium"),
    "funcArgOrderDifferent": R("compiler-warning", [683], "medium"),
    "argumentSize": R("buffer-overflow", [398], "medium"),
    "nullPointerOutOfMemory": R("null-dereference", [690], "high", cert=["MEM32-C", "EXP34-C"]),
    "nullPointerOutOfResources": R("null-dereference", [690], "high", cert=["EXP34-C"]),
    "ctuuninitvar": R("uninitialized", [457], "high", cert=["EXP33-C"]),
    "ctuArrayIndex": R("out-of-bounds", [788], "high", cert=["ARR30-C"]),
    "ctuPointerArith": R("out-of-bounds", [758], "high"),
    "invalidContainer": R("use-after-free", [664], "high"),
    "unsafeClassCanLeak": R("memory-leak", [398], "low"),
    "allocaCalled": R("vla", [770], "medium", misra=["18.8"]),
    "obsoleteFunctions": R("insecure-api", [477], "medium"),
    "obsoleteFunctionsalloca": R("vla", [770], "medium"),
    "getsCalled": R("insecure-api", [242], "critical", cert=["MSC24-C", "STR31-C"]),
    "prohibitedgetsCalled": R("insecure-api", [242], "critical", cert=["MSC24-C"]),
    "returnStdMoveLocal": R("performance", [], "low"),
}


def cppcheck_rule(cid: str) -> RuleInfo:
    if cid in CPPCHECK_IDS:
        return CPPCHECK_IDS[cid]
    if cid.startswith("misra-"):
        return R("misra", [], None)
    if cid.startswith("cert-"):
        return R("cert", [], None)
    if cid.startswith("prohibited") or cid.startswith("obsolete"):
        return R("insecure-api", [676], "medium")
    return R("general", [], None)


# ---------------------------------------------------------------------------
# clang-tidy checks
# ---------------------------------------------------------------------------
CLANG_TIDY: dict[str, RuleInfo] = {
    "clang-analyzer-core.NullDereference": R("null-dereference", [476], "high", cert=["EXP34-C"]),
    "clang-analyzer-core.CallAndMessage": R("uninitialized", [457], "high", cert=["EXP33-C"]),
    "clang-analyzer-core.DivideZero": R("division-by-zero", [369], "high", cert=["INT33-C"]),
    "clang-analyzer-core.UndefinedBinaryOperatorResult": R("uninitialized", [457], "high", cert=["EXP33-C"], misra=["9.1"]),
    "clang-analyzer-core.uninitialized.Assign": R("uninitialized", [457], "high", cert=["EXP33-C"], misra=["9.1"]),
    "clang-analyzer-core.uninitialized.UndefReturn": R("uninitialized", [457], "high", cert=["EXP33-C"], misra=["9.1"]),
    "clang-analyzer-core.uninitialized.Branch": R("uninitialized", [457], "high", cert=["EXP33-C"], misra=["9.1"]),
    "clang-analyzer-core.uninitialized.ArraySubscript": R("uninitialized", [457], "high", cert=["EXP33-C"]),
    "clang-analyzer-core.uninitialized.CapturedBlockVariable": R("uninitialized", [457], "high"),
    "clang-analyzer-core.StackAddressEscape": R("dangling-pointer", [562], "high", cert=["DCL30-C"], misra=["18.6"]),
    "clang-analyzer-core.NonNullParamChecker": R("null-dereference", [476], "high", cert=["EXP34-C"]),
    "clang-analyzer-core.BitwiseShift": R("shift-overflow", [1335], "high", cert=["INT34-C"], misra=["12.2"]),
    "clang-analyzer-core.VLASize": R("vla", [770, 789], "high", cert=["ARR32-C"], misra=["18.8"]),
    "clang-analyzer-core.NullPointerArithm": R("null-dereference", [476], "high"),
    "clang-analyzer-unix.Malloc": R("memory-leak", [401], "medium", cert=["MEM31-C"]),
    "clang-analyzer-unix.MallocSizeof": R("buffer-overflow", [131], "high", cert=["MEM35-C"]),
    "clang-analyzer-unix.MismatchedDeallocator": R("mismatched-dealloc", [762], "high", cert=["MEM34-C"]),
    "clang-analyzer-unix.cstring.NullArg": R("null-dereference", [476], "high", cert=["EXP34-C"]),
    "clang-analyzer-unix.cstring.BadSizeArg": R("buffer-overflow", [120], "high", cert=["ARR38-C"]),
    "clang-analyzer-unix.API": R("compiler-warning", [628], "medium"),
    "clang-analyzer-alpha.security.ArrayBoundV2": R("out-of-bounds", [787, 125], "high", cert=["ARR30-C"]),
    "clang-analyzer-alpha.unix.cstring.OutOfBounds": R("buffer-overflow", [787], "high", cert=["ARR38-C"]),
    "clang-analyzer-security.ArrayBound": R("out-of-bounds", [787, 125], "high", cert=["ARR30-C"]),
    "clang-analyzer-security.insecureAPI.strcpy": R("insecure-api", [120, 676], "high", cert=["STR31-C"]),
    "clang-analyzer-security.insecureAPI.gets": R("insecure-api", [242], "critical", cert=["MSC24-C"]),
    "clang-analyzer-security.insecureAPI.rand": R("weak-random", [338], "medium", cert=["MSC30-C"]),
    "clang-analyzer-security.insecureAPI.vfork": R("insecure-api", [676], "medium"),
    "clang-analyzer-security.insecureAPI.mktemp": R("insecure-api", [377], "medium"),
    "clang-analyzer-security.insecureAPI.UncheckedReturn": R("unchecked-return", [252], "medium", cert=["ERR33-C"]),
    "clang-analyzer-security.insecureAPI.bcmp": R("insecure-api", [676], "low"),
    "clang-analyzer-security.insecureAPI.bcopy": R("insecure-api", [676], "low"),
    "clang-analyzer-security.insecureAPI.bzero": R("insecure-api", [676], "low"),
    "clang-analyzer-security.FloatLoopCounter": R("style", [], "low", cert=["FLP30-C"], misra=["14.1"]),
    "clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling": R("insecure-api", [676], "low"),
    "clang-analyzer-deadcode.DeadStores": R("unused-variable", [563], "low", misra=["2.2"]),
    "clang-analyzer-optin.portability.UnixAPI": R("portability", [], "low"),
    "clang-analyzer-optin.performance.Padding": R("performance", [], "info"),
    "clang-analyzer-valist.Uninitialized": R("uninitialized", [457], "high"),
    "clang-analyzer-valist.Unterminated": R("memory-leak", [401], "low"),
    "clang-analyzer-unix.BlockInCriticalSection": R("race-condition", [667], "medium"),
    "bugprone-sizeof-expression": R("sizeof-pointer", [467], "high", cert=["ARR01-C"]),
    "bugprone-suspicious-memset-usage": R("sizeof-pointer", [687], "medium"),
    "bugprone-not-null-terminated-result": R("unterminated-string", [170], "high", cert=["STR32-C"]),
    "bugprone-misplaced-widening-cast": R("integer-overflow", [190], "medium", cert=["INT30-C"]),
    "bugprone-implicit-widening-of-multiplication-result": R("integer-overflow", [190, 680], "medium", cert=["INT30-C"]),
    "bugprone-integer-division": R("integer-conversion", [682], "low"),
    "bugprone-narrowing-conversions": R("integer-conversion", [197], "low", cert=["INT31-C"], misra=["10.3"]),
    "cppcoreguidelines-narrowing-conversions": R("integer-conversion", [197], "low", cert=["INT31-C"], misra=["10.3"]),
    "bugprone-signed-char-misuse": R("integer-conversion", [195], "medium", cert=["STR34-C"]),
    "bugprone-too-small-loop-variable": R("integer-overflow", [190, 835], "medium"),
    "bugprone-branch-clone": R("duplication", [1041], "low"),
    "bugprone-infinite-loop": R("dead-code", [835], "high"),
    "bugprone-macro-parentheses": R("style", [783], "low", misra=["20.7"]),
    "bugprone-macro-repeated-side-effects": R("style", [398], "medium", misra=["20.7"]),
    "bugprone-misplaced-operator-in-strlen-in-alloc": R("buffer-overflow", [131], "high"),
    "bugprone-suspicious-string-compare": R("always-false", [697], "medium", misra=["21.14"]),
    "bugprone-suspicious-missing-comma": R("style", [398], "medium"),
    "bugprone-suspicious-semicolon": R("dead-code", [483], "medium"),
    "bugprone-assignment-in-if-condition": R("assignment-in-condition", [481], "medium", cert=["EXP45-C"], misra=["13.4"]),
    "bugprone-switch-missing-default-case": R("style", [478], "low", misra=["16.4"]),
    "bugprone-multi-level-implicit-pointer-conversion": R("compiler-warning", [704], "low"),
    "bugprone-unsafe-functions": R("insecure-api", [676], "medium", cert=["MSC24-C"]),
    "bugprone-unused-return-value": R("unchecked-return", [252], "medium", cert=["ERR33-C"], misra=["17.7"]),
    "bugprone-reserved-identifier": R("style", [], "info", cert=["DCL37-C"], misra=["21.2"]),
    "bugprone-easily-swappable-parameters": R("style", [], "info"),
    "bugprone-terminating-continue": R("dead-code", [670], "medium"),
    "bugprone-redundant-branch-condition": R("always-false", [571], "low"),
    "bugprone-posix-return": R("compiler-warning", [252], "medium"),
    "bugprone-bool-pointer-implicit-conversion": R("compiler-warning", [704], "medium"),
    "bugprone-incorrect-roundings": R("integer-conversion", [682], "low"),
    "bugprone-sizeof-container": R("sizeof-pointer", [467], "low"),
    "cert-err33-c": R("unchecked-return", [252], "low", cert=["ERR33-C"], misra=["17.7"]),
    "cert-err34-c": R("unchecked-return", [252, 20], "medium", cert=["ERR34-C"], misra=["21.7"]),
    "cert-msc30-c": R("weak-random", [338], "medium", cert=["MSC30-C"]),
    "cert-msc50-cpp": R("weak-random", [338], "medium", cert=["MSC30-C"]),
    "cert-msc32-c": R("weak-random", [337], "medium", cert=["MSC32-C"]),
    "cert-str34-c": R("integer-conversion", [195], "medium", cert=["STR34-C"]),
    "cert-env33-c": R("insecure-api", [78], "high", cert=["ENV33-C"], misra=["21.21"]),
    "cert-flp30-c": R("style", [], "low", cert=["FLP30-C"], misra=["14.1"]),
    "cert-dcl03-c": R("style", [], "info", cert=["DCL03-C"]),
    "cert-dcl16-c": R("style", [], "info", cert=["DCL16-C"], misra=["7.3"]),
    "cert-dcl37-c": R("style", [], "info", cert=["DCL37-C"], misra=["21.2"]),
    "cert-fio38-c": R("compiler-warning", [], "medium", cert=["FIO38-C"], misra=["22.5"]),
    "cert-msc24-c": R("insecure-api", [676], "medium", cert=["MSC24-C"]),
    "cert-sig30-c": R("race-condition", [479], "high", cert=["SIG30-C"]),
    "cert-arr39-c": R("sizeof-pointer", [468], "high", cert=["ARR39-C"]),
    "cert-exp42-c": R("compiler-warning", [], "medium", cert=["EXP42-C"]),
    "cert-flp37-c": R("compiler-warning", [], "medium", cert=["FLP37-C"]),
    "cert-int09-c": R("style", [], "low", cert=["INT09-C"], misra=["8.12"]),
    "cert-pos44-c": R("race-condition", [], "medium", cert=["POS44-C"]),
    "cert-pos47-c": R("race-condition", [], "medium", cert=["POS47-C"]),
    "misc-redundant-expression": R("always-false", [570, 571], "medium"),
    "misc-misplaced-const": R("style", [], "low"),
    "misc-no-recursion": R("recursion", [674], "medium", misra=["17.2"]),
    "readability-function-cognitive-complexity": R("complexity", [], "low"),
    "readability-misleading-indentation": R("compiler-warning", [483], "medium", misra=["15.6"]),
    "readability-else-after-return": R("style", [], "info"),
    "readability-braces-around-statements": R("style", [483], "info", misra=["15.6"]),
    "clang-diagnostic-error": R("compiler-warning", [], "info"),
}


def clang_tidy_rule(check: str) -> RuleInfo:
    if check in CLANG_TIDY:
        return CLANG_TIDY[check]
    if check.startswith("clang-diagnostic-"):
        opt = "-W" + check[len("clang-diagnostic-"):]
        return gcc_rule(opt)
    if check.startswith("clang-analyzer-security"):
        return R("insecure-api", [676], "medium")
    if check.startswith("clang-analyzer-"):
        return R("general", [], "medium")
    if check.startswith("cert-"):
        return R("style", [], "low", cert=[check[5:].upper()])
    return R("style", [], "low")


def cert_from_check(check: str) -> list[str]:
    m = re.match(r"cert-([a-z]+)(\d+)-c(pp)?$", check)
    if m:
        return [f"{m.group(1).upper()}{m.group(2)}-C" + ("PP" if m.group(3) else "")]
    return []


# ---------------------------------------------------------------------------
# Kinds -> severity default (when the tool provides none)
# ---------------------------------------------------------------------------
KIND_DEFAULT_SEVERITY: dict[str, str] = {
    "buffer-overflow": "critical", "out-of-bounds": "high", "use-after-free": "critical", "double-free": "critical",
    "null-dereference": "high", "integer-overflow": "high", "uninitialized": "high", "format-string": "high",
    "secret": "critical", "hardcoded-credential": "critical", "race-condition": "high", "missing-volatile": "medium",
    "unchecked-input": "high", "dangling-pointer": "high", "memory-leak": "medium", "mismatched-dealloc": "high",
    "insecure-api": "medium", "weak-random": "medium", "timing-attack": "medium", "dead-code": "low",
    "unused-function": "low", "unused-variable": "low", "duplication": "low", "complexity": "medium",
    "misra": "low", "style": "info", "compiler-warning": "low", "circular-dependency": "medium",
    "vulnerable-dependency": "high", "task-stack-overflow": "critical", "stack-usage": "medium",
    "recursion": "medium", "vla": "medium",
}

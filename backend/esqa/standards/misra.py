"""MISRA C:2012 (incl. Amendments 1-3) and CERT C rule catalogues.

The summaries are short paraphrases written for this tool; they are *not* the
official MISRA/CERT rule headlines. Licensed users can provide the official
texts with ``analyzers.misra.options.rule_texts`` (cppcheck format).

Category: M = Mandatory, R = Required, A = Advisory.
"""

from __future__ import annotations

_MISRA_RAW = """
Dir 1.1|R|Implementation-defined behaviour that the program relies on is documented
Dir 2.1|R|All source files compile without errors
Dir 3.1|R|All code is traceable to documented requirements
Dir 4.1|R|Run-time failures are minimised
Dir 4.2|A|Assembly language is documented
Dir 4.3|R|Assembly language is encapsulated and isolated
Dir 4.4|A|Sections of code are not commented out
Dir 4.5|A|Identifiers in the same name space are typographically unambiguous
Dir 4.6|A|Size/signedness typedefs are used instead of basic numerical types
Dir 4.7|R|Error information returned by a function is tested
Dir 4.8|A|Implementation of never dereferenced structures is hidden
Dir 4.9|A|Functions are preferred to function-like macros
Dir 4.10|R|Header files are protected against multiple inclusion
Dir 4.11|R|Validity of values passed to library functions is checked
Dir 4.12|R|Dynamic memory allocation is not used
Dir 4.13|A|Resource operations are called in the appropriate sequence
Dir 4.14|R|Validity of values received from external sources is checked
1.1|R|No violation of standard C syntax/constraints or translation limits
1.2|A|Language extensions are not used
1.3|R|No undefined or critical unspecified behaviour
1.4|R|Emergent language features are not used
2.1|R|No unreachable code
2.2|R|No dead code
2.3|A|No unused type declarations
2.4|A|No unused tag declarations
2.5|A|No unused macro declarations
2.6|A|No unused label declarations
2.7|A|No unused function parameters
3.1|R|Comment start sequences are not used inside comments
3.2|R|No line-splicing in // comments
4.1|R|Octal and hexadecimal escape sequences are terminated
4.2|A|Trigraphs are not used
5.1|R|External identifiers are distinct
5.2|R|Identifiers in the same scope and name space are distinct
5.3|R|An inner scope identifier does not hide an outer one
5.4|R|Macro identifiers are distinct
5.5|R|Identifiers are distinct from macro names
5.6|R|A typedef name is unique
5.7|R|A tag name is unique
5.8|R|Identifiers with external linkage are unique
5.9|A|Identifiers with internal linkage are unique
6.1|R|Bit-fields use only appropriate types
6.2|R|Single-bit named bit-fields are not signed
7.1|R|Octal constants are not used
7.2|R|Unsigned integer constants carry a 'U' suffix
7.3|R|The lowercase 'l' suffix is not used
7.4|R|String literals are only assigned to const char pointers
8.1|R|Types are explicitly specified
8.2|R|Function types are in prototype form with named parameters
8.3|R|All declarations of an object/function use the same names and qualifiers
8.4|R|A compatible declaration is visible when an external object/function is defined
8.5|R|An external object or function is declared once in one file
8.6|R|An external identifier has exactly one external definition
8.7|A|Objects/functions referenced in one translation unit have internal linkage
8.8|R|The static specifier is used in all declarations with internal linkage
8.9|A|An object used in a single function is defined at block scope
8.10|R|Inline functions are declared static
8.11|A|External arrays have an explicit size
8.12|R|Implicit enumeration constant values are unique
8.13|A|Pointers point to const-qualified types whenever possible
8.14|R|The restrict qualifier is not used
9.1|M|Automatic objects are not read before they are set
9.2|R|Aggregate initialisers are enclosed in braces
9.3|R|Arrays are not partially initialised
9.4|R|An element is not initialised more than once
9.5|R|Arrays initialised with designators have an explicit size
10.1|R|Operands are not of an inappropriate essential type
10.2|R|Essentially character expressions are not misused in arithmetic
10.3|R|No assignment to a narrower or different essential type category
10.4|R|Operands of arithmetic conversions have the same essential type category
10.5|A|No cast to an inappropriate essential type
10.6|R|Composite expressions are not assigned to a wider essential type
10.7|R|Composite operand is not mixed with a wider essential type
10.8|R|Composite expressions are not cast to a different category or wider type
11.1|R|No conversion between function pointers and other types
11.2|R|No conversion between incomplete type pointers and other types
11.3|R|No cast between pointers to different object types
11.4|A|No conversion between object pointers and integers
11.5|A|No conversion from void pointer to object pointer
11.6|R|No cast between void pointer and arithmetic type
11.7|R|No cast between object pointer and non-integer arithmetic type
11.8|R|Casts do not remove const or volatile qualification
11.9|R|NULL is the only integer null pointer constant
12.1|A|Operator precedence is made explicit
12.2|R|Shift amount is within 0 .. width-1
12.3|A|The comma operator is not used
12.4|A|Constant expressions do not wrap around
12.5|M|sizeof is not applied to an array function parameter
13.1|R|Initialiser lists have no persistent side effects
13.2|R|Expression value is independent of evaluation order
13.3|A|++/-- is the only side effect in a full expression
13.4|A|The result of an assignment is not used
13.5|R|Right operand of && / || has no persistent side effects
13.6|R|The operand of sizeof has no side effects
14.1|R|Loop counters are not essentially floating
14.2|R|for loops are well-formed
14.3|R|Controlling expressions are not invariant
14.4|R|Controlling expressions are essentially Boolean
15.1|A|goto is not used
15.2|R|goto jumps forward within the same function
15.3|R|goto labels are in the same or an enclosing block
15.4|A|At most one break/goto terminates a loop
15.5|A|A function has a single point of exit at its end
15.6|R|Loop and selection bodies are compound statements
15.7|R|if ... else if chains end with else
16.1|R|switch statements are well-formed
16.2|R|switch labels appear only at the outermost level of the switch body
16.3|R|Every switch clause ends with an unconditional break
16.4|R|Every switch has a default label
16.5|R|The default label is the first or the last label
16.6|R|Every switch has at least two clauses
16.7|R|switch expressions are not essentially Boolean
17.1|R|<stdarg.h> features are not used
17.2|R|Functions do not call themselves directly or indirectly
17.3|M|Functions are not declared implicitly
17.4|M|Every exit path of a non-void function returns a value
17.5|A|Array arguments have the expected number of elements
17.6|M|No 'static' inside array parameter brackets
17.7|R|Values returned by non-void functions are used
17.8|A|Function parameters are not modified
18.1|R|Pointer arithmetic stays within the same array
18.2|R|Pointer subtraction only between pointers into the same array
18.3|R|Relational operators only compare pointers into the same object
18.4|A|+, -, +=, -= are not applied to pointers
18.5|A|No more than two levels of pointer nesting
18.6|R|The address of an automatic object does not outlive the object
18.7|R|Flexible array members are not declared
18.8|R|Variable-length array types are not used
19.1|M|Objects are not copied to an overlapping object
19.2|A|The union keyword is not used
20.1|A|#include is only preceded by directives or comments
20.2|R|No ', ", \\, /* or // in header file names
20.3|R|#include is followed by <file> or "file"
20.4|R|Macros do not redefine keywords
20.5|A|#undef is not used
20.6|R|No directive-like tokens in macro arguments
20.7|R|Macro parameter expansions are parenthesised
20.8|R|#if / #elif expressions evaluate to 0 or 1
20.9|R|Identifiers in #if expressions are defined
20.10|A|The # and ## operators are not used
20.11|R|A parameter after # is not followed by ##
20.12|R|Parameters used with # or ## are not otherwise macro-replaced
20.13|R|Lines starting with # are valid directives
20.14|R|#else/#elif/#endif are in the same file as their #if
21.1|R|#define/#undef are not used on reserved identifiers
21.2|R|Reserved identifiers are not declared
21.3|R|<stdlib.h> memory allocation functions are not used
21.4|R|<setjmp.h> is not used
21.5|R|<signal.h> is not used
21.6|R|Standard library I/O functions are not used
21.7|R|atof/atoi/atol/atoll are not used
21.8|R|abort/exit/getenv/system are not used
21.9|R|bsearch and qsort are not used
21.10|R|Standard time and date functions are not used
21.11|R|<tgmath.h> is not used
21.12|A|<fenv.h> exception handling is not used
21.13|M|<ctype.h> arguments are representable as unsigned char or EOF
21.14|R|memcmp is not used to compare null terminated strings
21.15|R|memcpy/memmove/memcmp pointer arguments have compatible types
21.16|R|memcmp arguments have appropriate essential types
21.17|M|<string.h> functions do not access beyond object bounds
21.18|M|size_t arguments of <string.h> functions are valid
21.19|M|Pointers from localeconv/getenv/setlocale/strerror are used as const
21.20|M|Pointers from asctime/ctime/... are not used after a subsequent call
21.21|R|system() is not used
22.1|R|Dynamically obtained resources are released
22.2|M|Only dynamically allocated memory is freed
22.3|R|A file is not open for read and write on different streams
22.4|M|Read-only streams are not written
22.5|M|FILE pointers are not dereferenced
22.6|M|FILE pointers are not used after the stream is closed
22.7|R|EOF is only compared with unmodified return values
22.8|R|errno is zeroed before an errno-setting call
22.9|R|errno is tested after an errno-setting call
22.10|R|errno is only tested after an errno-setting call
"""

MISRA_CATEGORY = {"M": "Mandatory", "R": "Required", "A": "Advisory"}


def _parse() -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for line in _MISRA_RAW.strip().splitlines():
        rid, cat, text = line.split("|", 2)
        out[rid] = {"id": rid, "category": MISRA_CATEGORY[cat], "summary": text}
    return out


MISRA_RULES = _parse()


def _load_tr() -> dict[str, dict[str, str]]:
    """Turkish explanations (esqa's own wording, not the official MISRA texts) keyed by rule id."""
    from pathlib import Path

    import yaml

    data = yaml.safe_load((Path(__file__).with_name("misra_tr.yaml")).read_text(encoding="utf-8")) or {}
    return {str(k): {f: str(v).rstrip() for f, v in (e or {}).items()} for k, e in data.items()}


MISRA_TR = _load_tr()

# Rules checked by the cppcheck MISRA add-on (2.13) + core checks + ESQA built-ins
MISRA_ADDON_RULES = set(
    "1.2 1.4 2.2 2.3 2.4 2.5 2.7 3.1 3.2 4.1 4.2 5.1 5.2 5.4 5.5 5.6 5.7 5.8 5.9 6.1 6.2 7.1 7.2 7.3 7.4 "
    "8.1 8.2 8.4 8.5 8.6 8.7 8.8 8.9 8.10 8.11 8.12 8.14 9.2 9.3 9.4 9.5 10.1 10.2 10.3 10.4 10.5 10.6 10.7 "
    "10.8 11.1 11.2 11.3 11.4 11.5 11.6 11.7 11.8 11.9 12.1 12.2 12.3 12.4 13.1 13.3 13.4 13.5 13.6 14.1 14.2 "
    "14.4 15.1 15.2 15.3 15.4 15.5 15.6 15.7 16.1 16.2 16.3 16.4 16.5 16.6 16.7 17.1 17.2 17.3 17.6 17.7 17.8 "
    "18.4 18.5 18.7 18.8 19.2 20.1 20.2 20.3 20.4 20.5 20.7 20.8 20.9 20.10 20.11 20.12 20.13 20.14 21.1 21.2 "
    "21.3 21.4 21.5 21.6 21.7 21.8 21.9 21.10 21.11 21.12 21.14 21.15 21.16 21.19 21.20 21.21 22.5 22.7 22.8 "
    "22.9 22.10".split()
)
MISRA_CORE_RULES = set("1.3 2.1 2.6 9.1 13.2 17.4 17.5 18.1 18.2 18.3 18.6 19.1 20.6 21.13 21.17 21.18 22.1 22.2 22.3 22.4 22.6".split())
MISRA_ESQA_RULES = {"Dir 2.1", "Dir 4.10", "Dir 4.12", "Dir 4.14", "Dir 4.7", "14.3", "17.2"}


def misra_checked_rules() -> set[str]:
    return MISRA_ADDON_RULES | MISRA_CORE_RULES | MISRA_ESQA_RULES


def misra_checked_by(rule: str) -> str | None:
    if rule in MISRA_ADDON_RULES:
        return "cppcheck MISRA add-on"
    if rule in MISRA_CORE_RULES:
        return "cppcheck/gcc/clang-tidy"
    if rule in MISRA_ESQA_RULES:
        return "esqa"
    return None


def misra_rule_reference() -> list[dict]:
    """Every MISRA C:2012 guideline with its category, checker and Turkish explanation (rule reference page)."""
    out = []
    for rid, info in MISRA_RULES.items():
        tr = MISRA_TR.get(rid, {})
        out.append({"rule": rid, "directive": rid.startswith("Dir "), "category": info["category"],
                    "summary": info["summary"], "checked_by": misra_checked_by(rid),
                    "ozet": tr.get("ozet"), "neden": tr.get("neden"), "kotu": tr.get("kotu"),
                    "iyi": tr.get("iyi"), "ipucu": tr.get("ipucu")})
    return out


CATEGORY_SEVERITY = {"Mandatory": "high", "Required": "medium", "Advisory": "low"}

# MISRA Compliance:2020 section 5 (Guideline Re-categorization Plan): a guideline may only be made stricter,
# except that an Advisory guideline may also be "Disapplied" (no longer checked for the project).
GRP_CATEGORIES = ("Mandatory", "Required", "Advisory", "Disapplied")
_GRP_ALLOWED = {
    "Mandatory": {"Mandatory"},
    "Required": {"Mandatory", "Required"},
    "Advisory": {"Mandatory", "Required", "Advisory", "Disapplied"},
}


def misra_severity(rule: str, category: str | None = None) -> str:
    cat = category or (MISRA_RULES.get(rule) or {}).get("category")
    return CATEGORY_SEVERITY.get(cat or "", "low")


def normalize_misra_id(ref: str) -> str:
    """'Rule 15.5' / 'rule15.5' / '15.5' -> '15.5'; 'dir 4.6' / 'Dir4.6' -> 'Dir 4.6'."""
    t = " ".join(str(ref).split())
    low = t.lower()
    if low.startswith("rule"):
        return t[4:].strip()
    if low.startswith("dir"):
        return "Dir " + t[3:].strip()
    return t


def validate_recategorization(plan: dict) -> dict[str, str]:
    """Normalise a Guideline Re-categorization Plan; raise ValueError on an unknown rule or illegal change."""
    out: dict[str, str] = {}
    errors: list[str] = []
    for ref, cat in (plan or {}).items():
        rid = normalize_misra_id(ref)
        info = MISRA_RULES.get(rid)
        if info is None:
            errors.append(f"'{ref}': bilinmeyen MISRA C:2012 kuralı")
            continue
        new = str(cat).strip().capitalize()
        if new not in GRP_CATEGORIES:
            errors.append(f"'{ref}': geçersiz kategori '{cat}' (Mandatory, Required, Advisory veya Disapplied)")
            continue
        if new not in _GRP_ALLOWED[info["category"]]:
            errors.append(f"'{ref}': {info['category']} kural {new} yapılamaz (MISRA Compliance:2020 yalnızca "
                          "sıkılaştırmaya ve Advisory kuralların Disapplied yapılmasına izin verir)")
            continue
        out[rid] = new
    if errors:
        raise ValueError("misra.recategorization: " + "; ".join(errors))
    return out


def effective_category(rule: str, plan: dict[str, str] | None) -> str:
    original = (MISRA_RULES.get(rule) or {}).get("category", "Required")
    return (plan or {}).get(rule, original)


# ---------------------------------------------------------------------------
# SEI CERT C (subset relevant for embedded C; paraphrased titles)
# ---------------------------------------------------------------------------
_CERT_RAW = """
PRE31-C|Avoid side effects in arguments to unsafe macros
DCL30-C|Declare objects with appropriate storage durations
DCL31-C|Declare identifiers before using them
DCL37-C|Do not declare or define a reserved identifier
EXP30-C|Do not depend on the order of evaluation for side effects
EXP33-C|Do not read uninitialized memory
EXP34-C|Do not dereference null pointers
EXP36-C|Do not cast pointers into more strictly aligned pointer types
EXP39-C|Do not access a variable through a pointer of an incompatible type
EXP40-C|Do not modify constant objects
EXP42-C|Do not compare padding data
EXP45-C|Do not perform assignments in selection statements
INT30-C|Ensure that unsigned integer operations do not wrap
INT31-C|Ensure that integer conversions do not result in lost or misinterpreted data
INT32-C|Ensure that operations on signed integers do not result in overflow
INT33-C|Ensure that division and remainder operations do not result in divide-by-zero errors
INT34-C|Do not shift an expression by a negative number of bits or by >= the width of the operand
FLP30-C|Do not use floating-point variables as loop counters
FLP34-C|Ensure that floating-point conversions are within range of the new type
ARR30-C|Do not form or use out-of-bounds pointers or array subscripts
ARR32-C|Ensure size arguments for variable length arrays are in a valid range
ARR38-C|Guarantee that library functions do not form invalid pointers
ARR39-C|Do not add or subtract a scaled integer to a pointer
STR30-C|Do not attempt to modify string literals
STR31-C|Guarantee that storage for strings has sufficient space
STR32-C|Do not pass a non-null-terminated character sequence to a library function that expects a string
STR34-C|Cast characters to unsigned char before converting to larger integer sizes
MEM30-C|Do not access freed memory
MEM31-C|Free dynamically allocated memory when no longer needed
MEM34-C|Only free memory allocated dynamically
MEM35-C|Allocate sufficient memory for an object
FIO30-C|Exclude user input from format strings
FIO47-C|Use valid format strings
ENV33-C|Do not call system()
SIG30-C|Call only asynchronous-safe functions within signal handlers
ERR33-C|Detect and handle standard library errors
ERR34-C|Detect errors when converting a string to a number
CON32-C|Prevent data races when accessing bit-fields from multiple threads
CON43-C|Do not allow data races in multithreaded code
MSC24-C|Do not use deprecated or obsolescent functions
MSC30-C|Do not use the rand() function for generating pseudorandom numbers
MSC32-C|Properly seed pseudorandom number generators
MSC33-C|Do not pass invalid data to the asctime() function
MSC37-C|Ensure that control never reaches the end of a non-void function
MSC41-C|Never hard code sensitive information
"""


def _parse_cert() -> dict[str, dict[str, str]]:
    out = {}
    for line in _CERT_RAW.strip().splitlines():
        rid, text = line.split("|", 1)
        out[rid] = {"id": rid, "summary": text}
    return out


CERT_RULES = _parse_cert()

"""Approximate the autoconf.h a Kconfig build would generate, from Kconfig `default` values only.

Text processing only: reads Kconfig files and an optional defconfig, executes nothing from the tree.
Handles config/menuconfig, bool/tristate/int/hex/string, `default V [if EXPR]`, `depends on`,
`if ... endif` and `menu ... depends on` blocks, `choice` defaults and `select`. `imply` is ignored.
Usage: python3 -I kconfig_defaults.py <tree> [defconfig] > autoconf.h
"""

import re
import sys
from pathlib import Path


def parse(tree: Path):
    syms: dict[str, dict] = {}
    choices: list[dict] = []
    for kf in sorted(tree.rglob("Kconfig*")):
        if "vendor" in kf.parts or not kf.is_file():
            continue
        block_deps: list[str] = []       # stack of if/menu conditions
        block_kinds: list[str] = []
        cur = None
        choice = None
        in_help = False
        help_indent = 0
        for raw in kf.read_text(errors="replace").splitlines():
            line = raw.split("#", 1)[0].rstrip() if not raw.strip().startswith('"') else raw.rstrip()
            stripped = line.strip()
            indent = len(raw) - len(raw.lstrip())
            if in_help:
                if stripped and indent <= help_indent:
                    in_help = False
                else:
                    continue
            if not stripped:
                continue
            kw, _, rest = stripped.partition(" ")
            rest = rest.strip()
            if kw in ("config", "menuconfig"):
                cur = syms.setdefault(rest, {"type": None, "defaults": [], "deps": list(block_deps), "choice": None, "selects": []})
                if choice is not None:
                    cur["choice"] = choice
                    choice["members"].append(rest)
                help_indent = indent
            elif kw == "choice":
                choice = {"default": None, "members": [], "deps": list(block_deps)}
                choices.append(choice)
                cur = None
            elif kw == "endchoice":
                choice = None
                cur = None
            elif kw in ("if", "menu"):
                block_kinds.append(kw)
                block_deps.append(rest if kw == "if" else "y")
                cur = None
            elif kw in ("endif", "endmenu"):
                if block_kinds:
                    block_kinds.pop()
                    block_deps.pop()
                cur = None
            elif kw == "depends" and rest.startswith("on "):
                expr = rest[3:].strip()
                if cur is not None:
                    cur["deps"].append(expr)
                elif block_kinds and block_kinds[-1] == "menu":
                    block_deps[-1] = expr
                elif choice is not None:
                    choice["deps"].append(expr)
            elif kw in ("bool", "tristate", "int", "hex", "string") and cur is not None:
                cur["type"] = kw
            elif kw.startswith("def_") and cur is not None:
                cur["type"] = kw[4:]
                cur["defaults"].append(_split_default(rest))
            elif kw == "select" and cur is not None:
                cur["selects"].append(_split_default(rest))
            elif kw == "default":
                if cur is not None:
                    cur["defaults"].append(_split_default(rest))
                elif choice is not None:
                    choice["default"] = _split_default(rest)
            elif kw in ("help", "---help---"):
                in_help = True
                help_indent = indent
    return syms, choices


def _split_default(rest: str):
    m = re.match(r'("(?:[^"\\]|\\.)*"|\S+)\s*(?:if\s+(.*))?$', rest)
    return (m.group(1), (m.group(2) or "").strip()) if m else (rest, "")


def evaluate(expr: str, values: dict) -> bool:
    if not expr or expr == "y":
        return True
    py = expr.replace("&&", " and ").replace("||", " or ")
    py = re.sub(r"!(?!=)", " not ", py)

    def sym(m):
        name = m.group(0)
        if name in ("and", "or", "not"):
            return name
        v = values.get(name, "n")
        return "True" if v not in ("n", "0", '""', None) else "False"

    py = re.sub(r"\b[A-Za-z_]\w*\b", sym, py)
    py = re.sub(r'"[^"]*"', "False", py).replace("=", "==").replace("!==", "!=").replace("====", "==")
    try:
        return bool(eval(py, {"__builtins__": {}}, {}))  # expression built only from True/False/and/or/not
    except Exception:
        return False


def resolve(syms, choices, fixed: dict) -> dict:
    values: dict[str, str] = dict(fixed)
    selected: set[str] = set()
    for _ in range(6):
        for name, s in syms.items():
            if values.get(name) == "y":
                for target, cond in s["selects"]:
                    if evaluate(cond, values) and target not in fixed:
                        values[target] = "y"
                        selected.add(target)
        for name, s in syms.items():
            if name in fixed or s["choice"] is not None or name in selected:
                continue
            if not all(evaluate(d, values) for d in s["deps"]):
                values[name] = "n"
                continue
            val = "n" if s["type"] in ("bool", "tristate", None) else None
            for v, cond in s["defaults"]:
                if evaluate(cond, values):
                    val = v
                    break
            if val is None:
                values.pop(name, None)
            else:
                values[name] = val
        for c in choices:
            if any(fixed.get(m) == "y" for m in c["members"]):
                for m in c["members"]:
                    values[m] = fixed.get(m, "n")
                continue
            active = all(evaluate(d, values) for d in c["deps"])
            pick = None
            if active and c["default"] and evaluate(c["default"][1], values):
                pick = c["default"][0]
            if active and pick is None:
                pick = next((m for m in c["members"] if all(evaluate(d, values) for d in syms[m]["deps"])), None)
            for m in c["members"]:
                values[m] = "y" if m == pick else "n"
    return values


def main() -> None:
    tree = Path(sys.argv[1])
    fixed: dict[str, str] = {}
    if len(sys.argv) > 2:
        for line in Path(sys.argv[2]).read_text().splitlines():
            m = re.match(r"CONFIG_(\w+)=(.*)", line.strip())
            if m:
                fixed[m.group(1)] = m.group(2)
            m = re.match(r"# CONFIG_(\w+) is not set", line.strip())
            if m:
                fixed[m.group(1)] = "n"
    syms, choices = parse(tree)
    values = resolve(syms, choices, fixed)
    print("/* Approximation of the Kconfig-generated autoconf.h: Kconfig defaults + %s */" % (sys.argv[2] if len(sys.argv) > 2 else "no defconfig"))
    for name in sorted(values):
        v = values[name]
        t = syms.get(name, {}).get("type")
        if v in ("n", None):
            continue
        if v == "y":
            print(f"#define CONFIG_{name} 1")
        elif t == "string" or v.startswith('"'):
            print(f"#define CONFIG_{name} {v if v.startswith(chr(34)) else chr(34) + v + chr(34)}")
        elif re.fullmatch(r"-?(0x[0-9a-fA-F]+|\d+)", v):
            print(f"#define CONFIG_{name} {v}")
        elif v in values and re.fullmatch(r"\w+", v):  # default refers to another symbol
            print(f"#define CONFIG_{name} CONFIG_{v}")


if __name__ == "__main__":
    main()

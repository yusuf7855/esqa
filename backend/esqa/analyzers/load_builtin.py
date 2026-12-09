"""Import every built-in analyzer module so that they self-register."""

import importlib

BUILTIN_MODULES = [
    "build", "architecture", "complexity", "duplication", "cppcheck", "clang_tidy", "gcc",
    "semgrep", "gitleaks", "insecure_api", "concurrency", "memory", "stack", "freertos", "sbom",
    "dependency_vulns", "sarif_import",
]

for _m in BUILTIN_MODULES:
    try:
        importlib.import_module(f"{__package__}.{_m}")
    except ModuleNotFoundError as exc:  # pragma: no cover - partial installs
        if exc.name and exc.name.endswith(_m):
            continue
        raise

"""Project configuration (``esqa.yml``).

The configuration file lives in the analysed project's root directory (it can
be committed together with the firmware so that CI and developers use the same
settings). Every field has a sensible default so that ``esqa analyze <dir>``
works on an unconfigured STM32Cube / FreeRTOS project.
"""

from __future__ import annotations

import hashlib
import json
from datetime import date, datetime
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

CONFIG_FILENAMES = ("esqa.yml", "esqa.yaml", ".esqa.yml", ".esqa.yaml")

DEFAULT_EXCLUDES = [
    "**/build/**", "**/Build/**", "**/Debug/**", "**/Release/**", "**/.git/**",
    "**/cmake-build-*/**", "**/node_modules/**", "**/.esqa/**", "**/out/**",
]

# Directory names that are treated as third-party / vendor code by default.
DEFAULT_THIRD_PARTY = [
    "**/Middlewares/**", "**/Third_Party/**", "**/third_party/**", "**/ThirdParty/**",
    "**/vendor/**", "**/external/**", "**/Drivers/CMSIS/**", "**/Drivers/STM32*_HAL_Driver/**",
    "**/FreeRTOS/Source/**", "**/FreeRTOS-Kernel/**", "**/lwip/**", "**/mbedtls/**",
]


class _ConfigModel(BaseModel):
    # YAML reads "version: 1.0" or "name: 2024" as numbers; configuration text fields accept them.
    model_config = ConfigDict(coerce_numbers_to_str=True)


class TargetConfig(_ConfigModel):
    mcu: str | None = None
    cpu: str | None = None  # e.g. cortex-m7
    toolchain: str = "auto"  # auto | arm-none-eabi | host
    word_size: int = 4


class SourcesConfig(_ConfigModel):
    include: list[str] = Field(default_factory=lambda: ["**"])
    exclude: list[str] = Field(default_factory=list)
    third_party: list[str] = Field(default_factory=list)
    include_dirs: list[str] = Field(default_factory=list)  # auto-detected when empty
    defines: list[str] = Field(default_factory=list)
    extensions: list[str] = Field(
        default_factory=lambda: [".c", ".h", ".cpp", ".hpp", ".cc", ".cxx", ".hh", ".hxx"]
    )
    analyze_third_party: bool = False  # report quality findings for vendor code
    module_depth: int = 0  # 0 = module per file stem (foo.c + foo.h); N = directory depth
    # Headers the real build generates (Kconfig autoconf.h, sdkconfig.h, version.h ...): include name -> contents.
    # Written to .esqa/generated/include and searched after every other include directory.
    generated_headers: dict[str, str] = Field(default_factory=dict)

    @field_validator("generated_headers")
    @classmethod
    def _check_generated_headers(cls, v: dict[str, str]) -> dict[str, str]:
        total = 0
        for name, text in v.items():
            parts = name.replace("\\", "/").split("/")
            if not name or name.startswith(("/", "\\")) or ":" in name or any(x in ("", ".", "..") for x in parts):
                raise ValueError(f"generated_headers: '{name}' göreli ve '..' içermeyen bir include adı olmalı")
            total += len(text.encode("utf-8"))
        if total > 1_000_000:
            raise ValueError("generated_headers: toplam içerik 1 MB'ı aşamaz")
        return v


class BuildConfig(_ConfigModel):
    command: str | None = None  # optional build command executed before memory analysis
    workdir: str = "."
    timeout_s: int = 900
    compile_commands: str | None = None  # path to compile_commands.json
    elf: str | None = None
    map: str | None = None
    stack_usage_dir: str | None = None  # where *.su / *.ci files are produced
    cflags: list[str] = Field(default_factory=list)


class MemoryConfig(_ConfigModel):
    regions: list[dict[str, Any]] = Field(default_factory=list)  # override MEMORY regions
    ram_regions: list[str] = Field(default_factory=lambda: ["RAM", "SRAM", "DTCM", "DTCMRAM", "RAM_D1", "RAM_D2", "RAM_D3", "SRAM1", "SRAM2", "CCMRAM", "ITCMRAM"])
    flash_regions: list[str] = Field(default_factory=lambda: ["FLASH", "ROM", "ITCM_FLASH", "FLASH_ITCM"])
    stack_type_size: int = 4  # sizeof(StackType_t)
    freertos_config: str | None = None
    runtime_stats: str | None = None  # vTaskList / vTaskGetRunTimeStats dump or JSON
    isr_stack_bytes: int | None = None  # main stack (MSP) size, auto from linker symbols


class ThresholdConfig(_ConfigModel):
    ccn_warning: int = 10
    ccn_error: int = 20
    nloc_warning: int = 80
    params_warning: int = 6
    nesting_warning: int = 4
    duplication_min_tokens: int = 100   # same order as SonarQube's CPD defaults for C/C++
    duplication_min_lines: int = 10
    function_stack_warning: int = 512
    function_stack_error: int = 2048
    task_stack_margin_pct: int = 20
    ram_warning_pct: int = 80
    ram_error_pct: int = 95
    flash_warning_pct: int = 85
    flash_error_pct: int = 95
    fan_out_warning: int = 10
    module_fan_out_warning: int = 8
    global_access_warning: int = 5


class AnalyzerToggle(_ConfigModel):
    enabled: bool = True
    options: dict[str, Any] = Field(default_factory=dict)
    timeout_s: int = 900


def _default_analyzers() -> dict[str, AnalyzerToggle]:
    names = [
        "cppcheck", "misra", "clang_tidy", "gcc", "gcc_analyzer", "semgrep", "gitleaks",
        "complexity", "duplication", "architecture", "insecure_api", "concurrency",
        "memory", "stack", "freertos", "sbom", "dependency_vulns", "sarif_import",
    ]
    return {n: AnalyzerToggle() for n in names}


class QualityGateConfig(_ConfigModel):
    enabled: bool = True
    only_new: bool = True  # gate on findings that are new compared to the baseline
    max_new: dict[str, int] = Field(default_factory=lambda: {"critical": 0, "high": 0})
    max_total: dict[str, int] = Field(default_factory=dict)
    min_score: float | None = None
    max_ram_pct: float | None = None
    max_flash_pct: float | None = None
    block_on_secrets: bool = True
    block_on_cycles: bool = False


class SuppressionRule(_ConfigModel):
    rule: str = "*"  # glob on rule_id
    path: str = "**"  # glob on file path
    line: int | None = None
    reason: str = ""
    author: str | None = None
    expires: str | None = None  # ISO date, after which the suppression is ignored

    @field_validator("expires", mode="before")
    @classmethod
    def _date_to_iso(cls, v: object) -> object:
        # YAML turns an unquoted 2027-06-30 into a datetime.date; accept both spellings.
        if isinstance(v, (date, datetime)):
            return v.isoformat()[:10]
        return v


class MisraRuleNote(_ConfigModel):
    """A project decision about one guideline (how it is complied with, or the deviation permit behind it)."""

    note: str
    approved_by: str | None = None
    date: str | None = None

    @field_validator("date", mode="before")
    @classmethod
    def _date_to_iso(cls, v: object) -> object:
        if isinstance(v, (date, datetime)):
            return v.isoformat()[:10]
        return v


def _misra_rule_key(k: Any, field: str) -> str:
    from .standards.misra import MISRA_RULES, normalize_misra_id

    key = str(k)
    if isinstance(k, float) and f"{key}0" in MISRA_RULES:
        # YAML reads an unquoted 20.10 as the float 20.1: the rule number is ambiguous
        raise ValueError(f"misra.{field}: '{key}' belirsiz ({key} mi {key}0 mı?); "
                         "kural numaralarını tırnak içinde yazın, ör. \"20.10\"")
    rid = normalize_misra_id(key)
    if rid not in MISRA_RULES:
        raise ValueError(f"misra.{field}: '{key}': bilinmeyen MISRA C:2012 kuralı")
    return rid


class MisraConfig(_ConfigModel):
    """MISRA Compliance:2020 settings of the project."""

    # Rule-level decisions shown on the MISRA rules page: rule -> note text or {note, approved_by, date}
    notes: dict[str, MisraRuleNote] = Field(default_factory=dict)

    @field_validator("notes", mode="before")
    @classmethod
    def _check_notes(cls, v: Any) -> Any:
        if v is None:
            return {}
        if not isinstance(v, dict):
            raise ValueError("misra.notes bir eşleme olmalıdır (kural: not)")
        return {_misra_rule_key(k, "notes"): ({"note": val} if isinstance(val, str) else val) for k, val in v.items()}

    # Guideline Re-categorization Plan (GRP): rule -> Mandatory | Required | Advisory | Disapplied
    recategorization: dict[str, str] = Field(default_factory=dict)

    @field_validator("recategorization", mode="before")
    @classmethod
    def _check_plan(cls, v: Any) -> Any:
        from .standards.misra import validate_recategorization

        if v is None:
            return {}
        if not isinstance(v, dict):
            raise ValueError("misra.recategorization bir eşleme olmalıdır (kural: kategori)")
        from .standards.misra import MISRA_RULES

        plan: dict[str, str] = {}
        for k, val in v.items():
            key = str(k)
            if isinstance(k, float) and f"{key}0" in MISRA_RULES:
                # YAML reads an unquoted 20.10 as the float 20.1: the rule number is ambiguous
                raise ValueError(f"misra.recategorization: '{key}' belirsiz ({key} mi {key}0 mı?); "
                                 "kural numaralarını tırnak içinde yazın, ör. \"20.10\": disapplied")
            plan[key] = str(val)
        return validate_recategorization(plan)


class ProjectConfig(_ConfigModel):
    name: str | None = None
    description: str | None = None
    version: str | None = None
    target: TargetConfig = Field(default_factory=TargetConfig)
    sources: SourcesConfig = Field(default_factory=SourcesConfig)
    build: BuildConfig = Field(default_factory=BuildConfig)
    memory: MemoryConfig = Field(default_factory=MemoryConfig)
    thresholds: ThresholdConfig = Field(default_factory=ThresholdConfig)
    analyzers: dict[str, AnalyzerToggle] = Field(default_factory=_default_analyzers)
    standards: list[str] = Field(
        default_factory=lambda: [
            "MISRA-C:2012", "CERT-C", "CWE", "ISO-IEC-12207", "ISO-IEC-25010",
            "EN-50716", "EN-50126", "IEC-61508", "AQAP-2210", "IEC-62443",
        ]
    )
    quality_gate: QualityGateConfig = Field(default_factory=QualityGateConfig)
    misra: MisraConfig = Field(default_factory=MisraConfig)
    suppressions: list[SuppressionRule] = Field(default_factory=list)
    components: list[dict[str, Any]] = Field(default_factory=list)  # manual SBOM entries

    @field_validator("analyzers", mode="before")
    @classmethod
    def _merge_analyzers(cls, v: Any) -> Any:
        base = {k: t.model_dump() for k, t in _default_analyzers().items()}
        if isinstance(v, dict):
            for k, val in v.items():
                if isinstance(val, bool):
                    base[k] = {"enabled": val}
                elif isinstance(val, dict):
                    merged = dict(base.get(k, {}))
                    merged.update(val)
                    base[k] = merged
        return base

    def analyzer(self, name: str) -> AnalyzerToggle:
        return self.analyzers.get(name) or AnalyzerToggle()

    def is_enabled(self, name: str) -> bool:
        return self.analyzer(name).enabled

    def fingerprint(self) -> str:
        data = json.dumps(self.model_dump(mode="json"), sort_keys=True)
        return hashlib.sha256(data.encode()).hexdigest()[:16]


def find_config_file(root: Path) -> Path | None:
    for name in CONFIG_FILENAMES:
        p = root / name
        if p.is_file():
            return p
    return None


def load_config(root: Path, explicit: Path | None = None) -> ProjectConfig:
    path = explicit or find_config_file(root)
    if path is None:
        cfg = ProjectConfig()
        # zero-config run: treat vendored code the way 'esqa init' would propose it (git submodules, library
        # directories whose README says they hold external code, well-known packages under lib/ or vendor/)
        from .initconfig import vendored_dirs

        cfg.sources.third_party = [f"{p}/**" for p, _ in vendored_dirs(root)]
    else:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if not isinstance(raw, dict):
            raise ValueError(f"{path}: top level of the configuration must be a mapping")
        # Accept the documented nested 'project:' section as well as flat keys.
        proj = raw.pop("project", None)
        if isinstance(proj, dict):
            for k in ("name", "description", "version", "target"):
                if k in proj and k not in raw:
                    raw[k] = proj[k]
        cfg = ProjectConfig.model_validate(raw)
    if not cfg.name:
        cfg.name = root.resolve().name
    return cfg


def dump_config(cfg: ProjectConfig) -> str:
    return yaml.safe_dump(cfg.model_dump(mode="json", exclude_none=True), sort_keys=False, allow_unicode=True)

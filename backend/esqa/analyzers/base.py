"""Analyzer plug-in interface.

An analyzer is a class deriving from :class:`Analyzer` that is registered with
:func:`register`. The pipeline instantiates every enabled analyzer, orders
them by their ``requires`` declarations and runs independent analyzers in
parallel. Adding a new tool to the platform therefore only needs a new module
in ``esqa/analyzers`` - neither the pipeline nor the UI need changes.
"""

from __future__ import annotations

import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from ..core.project import Project
from ..core.utils import clip_text
from ..models import Category, Confidence, Finding, Location, Severity, ToolStatus


class AnalysisCancelled(Exception):
    pass


@dataclass
class AnalysisContext:
    project: Project
    work_dir: Path
    progress: Callable[[str, float, str], None] = lambda stage, pct, msg: None
    cancel_event: threading.Event = field(default_factory=threading.Event)
    shared: dict[str, Any] = field(default_factory=dict)
    jobs: int = 4
    _log: list[str] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    @property
    def config(self):
        return self.project.config

    def log(self, msg: str) -> None:
        with self._lock:
            self._log.append(f"{time.strftime('%H:%M:%S')} {msg}")

    def check_cancel(self) -> None:
        if self.cancel_event.is_set():
            raise AnalysisCancelled()

    def put(self, key: str, value: Any) -> None:
        with self._lock:
            self.shared[key] = value

    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            return self.shared.get(key, default)


@dataclass
class AnalyzerOutput:
    findings: list[Finding] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    #: version of the tool the run actually used, when it differs from check_available()'s (e.g. the host
    #: compiler instead of arm-none-eabi-gcc); recorded in the run's tool table
    version: str | None = None


class Analyzer(ABC):
    #: unique key, also used in esqa.yml "analyzers:" section
    name: str = ""
    title: str = ""
    description: str = ""
    category: Category = Category.QUALITY
    #: other analyzers whose results this one consumes (ordering only)
    requires: tuple[str, ...] = ()
    #: optional analyzers that should run first when enabled
    after: tuple[str, ...] = ()
    #: executable needed (None for pure python analyzers)
    executable: str | None = None
    #: name of the metrics section this analyzer fills
    metrics_key: str | None = None

    def __init__(self, ctx: AnalysisContext):
        self.ctx = ctx
        self.project = ctx.project
        self.options = ctx.config.analyzer(self.name).options
        self.timeout = ctx.config.analyzer(self.name).timeout_s

    # -- availability -----------------------------------------------------
    @classmethod
    def check_available(cls) -> tuple[bool, str | None, str | None]:
        """Return (available, version, reason_if_not)."""
        if cls.executable is None:
            return True, None, None
        from ..core.utils import tool_version, which

        if which(cls.executable) is None:
            return False, None, f"'{cls.executable}' not found in PATH"
        return True, tool_version(cls.executable), None

    @classmethod
    def not_applicable(cls, project: Project, opts: Any) -> str | None:
        """Reason to leave the analyzer out of this run (shown in the tool table), or None.

        For analyzers that need an input the project may not have, such as a SARIF file."""
        return None

    @abstractmethod
    def run(self) -> AnalyzerOutput:  # pragma: no cover - interface
        ...

    # -- helpers ----------------------------------------------------------
    def finding(
        self,
        *,
        rule_id: str,
        title: str,
        message: str,
        file: str,
        line: int,
        column: int = 0,
        severity: Severity | str = Severity.MEDIUM,
        kind: str = "general",
        category: Category | None = None,
        cwe: list[int] | None = None,
        standards: dict[str, list[str]] | None = None,
        recommendation: str = "",
        confidence: Confidence | str = Confidence.MEDIUM,
        function: str | None = None,
        related: list[Location] | None = None,
        tool: str | None = None,
        end_line: int | None = None,
        extra: dict[str, Any] | None = None,
    ) -> Finding:
        rel = self.project.rel(file) if file else ""
        return Finding(
            tool=tool or self.name,
            rule_id=rule_id,
            title=clip_text(title, 160),
            message=message,
            category=category or self.category,
            kind=kind,
            severity=Severity.parse(severity),
            confidence=Confidence(confidence) if isinstance(confidence, str) else confidence,
            location=Location(file=rel, line=max(0, int(line or 0)), column=max(0, int(column or 0)), end_line=end_line),
            related=related or [],
            function=function,
            cwe=sorted(set(cwe or [])),
            standards=standards or {},
            recommendation=recommendation,
            third_party=self.project.is_third_party(rel) if rel else False,
            extra=extra or {},
        )


_REGISTRY: dict[str, type[Analyzer]] = {}


def register(cls: type[Analyzer]) -> type[Analyzer]:
    if not cls.name:
        raise ValueError("analyzer without name")
    _REGISTRY[cls.name] = cls
    return cls


def registry() -> dict[str, type[Analyzer]]:
    # import side effects register the built-in analyzers
    from . import load_builtin  # noqa: F401

    return dict(_REGISTRY)


def tool_status_for(cls: type[Analyzer], enabled: bool) -> ToolStatus:
    ok, ver, reason = cls.check_available()
    st = ToolStatus(name=cls.name, available=ok, version=ver, enabled=enabled)
    if reason:
        st.error = reason
    return st

"""docs/08's check catalogue is generated from the knowledge base and must stay in step with it."""

from __future__ import annotations

import pytest

from esqa import doccatalog
from esqa.core.evidence import KIND_WHY
from esqa.knowledge import KIND_ADVICE


def test_ui_labels_are_read_from_the_frontend_table() -> None:
    labels = doccatalog.ui_labels('export const KIND_TR: Record<string, string> = {\n  misra: "MISRA ihlali",\n'
                                  '  "race-condition": "Yarış durumu",\n};\n')
    assert labels == {"misra": "MISRA ihlali", "race-condition": "Yarış durumu"}


def test_every_kind_is_in_the_catalogue_once() -> None:
    text = doccatalog.render({})
    for kind in set(KIND_WHY) | set(KIND_ADVICE):
        assert text.count(f"(`{kind}`)") == 1, kind


def test_docs_catalogue_is_current() -> None:
    if not doccatalog.DOC.is_file() or not doccatalog.LABELS.is_file():
        pytest.skip("not a source checkout")
    doc = doccatalog.DOC.read_text(encoding="utf-8")
    labels = doccatalog.ui_labels(doccatalog.LABELS.read_text(encoding="utf-8"))
    assert doccatalog.current(doc) == doccatalog.block(labels), "run: cd backend && python -m esqa.doccatalog"

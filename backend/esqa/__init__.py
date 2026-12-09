"""ESQA - Embedded Software Quality & Security Analyzer.

The analysis engine is a plain Python library (``esqa.core``) with a CLI
(``esqa.cli``) and an optional REST API (``esqa.api``). The user interface is
a separate React application that only talks to the REST API, so new
analyzers and standard checks can be added without touching the UI.
"""

__version__ = "1.0.0"

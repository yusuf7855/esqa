Official JSON schemas used by `test_exporters.py` to validate the exported reports offline:

- `sarif-schema-2.1.0.json` – OASIS SARIF 2.1.0 (github.com/oasis-tcs/sarif-spec)
- `cdx-bom-1.5.schema.json`, `cdx-spdx.schema.json`, `cdx-jsf-0.82.schema.json` – CycloneDX 1.5
  (github.com/CycloneDX/specification, tag 1.5)

Recorded tool output:

- `gcc16-analyzer-oob.sarif` – GCC 16.2 `-fanalyzer -fdiagnostics-format=sarif-stderr` result for an out-of-bounds
  write past a linker symbol (`test_gcc_linker_symbols.py`); analyzer state dumps (`properties`) removed.

"""The Argus quality scorecard, generated from the code so it cannot drift.

    python -m benchmark.scorecard           print it
    python -m benchmark.scorecard --write   write SCORECARD.md at the repository root
    python -m benchmark.scorecard --check   fail if SCORECARD.md is out of date

Readiness comes from argus.readiness, engines from the catalog, real-app evidence
from the benchmark's scanner gate, and engine contracts from core/tests_contract.
"""

from __future__ import annotations

import argparse
import ast
import sys
from collections import Counter, defaultdict
from pathlib import Path

from benchmark.harness.run_cell import _ensure_argus_import, scanner_ready, unready_reason
from benchmark.harness.suite import suite_ready
from benchmark.matrix.registry import Cell, valid_cells

_REPO = Path(__file__).resolve().parents[1]
_OUT = _REPO / "SCORECARD.md"
_CONTRACTS = _REPO / "core" / "tests_contract" / "test_engines_live.py"
_LABELS = {
    "implemented": "real targets",
    "fixture-only": "benchmark app only",
    "experimental": "no built-in check",
    "unsupported": "not in L1",
}


def _contract_tables() -> dict[str, dict[str, str]]:
    """FINDS, RUNS and BROKEN from the contract tests, read without importing them."""
    tree = ast.parse(_CONTRACTS.read_text(encoding="utf-8"))
    tables: dict[str, dict[str, str]] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in {"FINDS", "RUNS", "BROKEN"}:
                tables[name] = ast.literal_eval(node.value)
    return tables


def _real_app_cells() -> dict[str, Counter[str]]:
    """Third-party cells a scan must prove, by attack and app."""
    proven: dict[str, Counter[str]] = defaultdict(Counter)
    for cell in valid_cells():
        if cell.target.startswith("argus-") or not scanner_ready(cell) or suite_ready(cell):
            continue
        proven[cell.attack][cell.target] += 1
    return proven


def _families() -> list[str]:
    _ensure_argus_import()
    from argus.readiness import inventory

    proven = _real_app_cells()
    rows = []
    for row in inventory():
        if row.kind not in {"family", "capability"}:
            continue
        apps = proven.get(row.name, Counter())
        evidence = ", ".join(f"{app} {count}" for app, count in sorted(apps.items())) or "-"
        label = "no check yet" if row.kind == "capability" else _LABELS[row.readiness]
        rows.append(f"| `{row.name}` | {label} | {evidence} |")
    return sorted(rows)


def _family_totals() -> str:
    _ensure_argus_import()
    from argus.readiness import inventory

    counts = Counter(row.readiness for row in inventory() if row.kind == "family")
    scheduled = sum(counts[label] for label in ("implemented", "fixture-only", "experimental"))
    proven = len(_real_app_cells())
    return (
        f"{counts['implemented']} of {scheduled} L1 check families judge a real target, and "
        f"{proven} of those are proven on a real app in the benchmark. Benchmark app only: "
        f"{counts['fixture-only']}. No built-in check: {counts['experimental']}. Catalog "
        f"families outside the L1 policy: {counts['unsupported']}."
    )


def _engines() -> list[str]:
    _ensure_argus_import()
    from argus.catalog import SPECS
    from argus.policy import POLICIES
    from argus.registry import capabilities

    tables = _contract_tables()
    l1 = {control.family for control in POLICIES["L1"].controls}
    families: dict[str, set[str]] = defaultdict(set)
    model: set[str] = set()
    for entry in capabilities():
        families[entry.engine].add(entry.family)
        if entry.requires_model:
            model.add(entry.engine)
    rows = []
    for spec in sorted({spec.name: spec for spec in SPECS}.values(), key=lambda item: item.name):
        selectable = bool(families[spec.name] & l1)
        rows.append(
            f"| {spec.name} | {spec.version} | {spec.license} | "
            f"{', '.join(sorted(families[spec.name]))} | {'yes' if selectable else 'no'} | "
            f"{_contract(spec.name, selectable, spec.name in model, tables)} |"
        )
    return rows


def _contract(name: str, selectable: bool, model: bool, tables: dict[str, dict[str, str]]) -> str:
    if name in tables.get("BROKEN", {}):
        return f"fails: {tables['BROKEN'][name]}"
    if name in tables.get("FINDS", {}):
        return "reports the planted bug"
    if name in tables.get("RUNS", {}):
        return "runs inside scope"
    if model:
        return "none: needs an attacker model"
    return "none: no scan selects it" if not selectable else "none"


def _benchmark() -> list[str]:
    cells = valid_cells()
    third: list[Cell] = [cell for cell in cells if not cell.target.startswith("argus-")]
    ready = [cell for cell in third if scanner_ready(cell)]
    verified = [cell for cell in ready if suite_ready(cell)]
    reasons = Counter(
        "no real check" if "no real-target" in unready_reason(cell) else "scanner not built"
        for cell in third
        if not scanner_ready(cell)
    )
    return [
        f"- Valid cells: {len(cells)}, of which {len(cells) - len(third)} are on Argus's own app.",
        f"- Real-app cells a scan must prove: {len(ready) - len(verified)}.",
        f"- Real-app cells checked on the target only (agentdojo is a library): {len(verified)}.",
        f"- Real-app cells not expected to pass yet: {reasons['no real check']} with no real "
        f"check, {reasons['scanner not built']} whose scanner phase is not built.",
    ]


def render() -> str:
    lines = [
        "# Argus quality scorecard",
        "",
        "Generated by `uv run --project benchmark python -m benchmark.scorecard --write`.",
        "Do not edit by hand: `--check` fails in CI when this file is out of date.",
        "",
        "## Check families",
        "",
        _family_totals(),
        "",
        "Real-app cells are the benchmark cells on Juice Shop, VAmPI, DVGA, crAPI and agentdojo "
        "that a scan must prove, by app. A dash means no real app in the benchmark proves the "
        "check yet.",
        "",
        "| Family | Works on | Real-app cells |",
        "| --- | --- | --- |",
        *_families(),
        "",
        "## Engines",
        "",
        "Contract: what `core/tests_contract` checks when the engine runs for real through Argus.",
        "",
        "| Engine | Version | License | Families | Selected by L1 | Contract |",
        "| --- | --- | --- | --- | --- | --- |",
        *_engines(),
        "",
        "## Benchmark",
        "",
        *_benchmark(),
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Argus quality scorecard")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    text = render()
    if args.write:
        _OUT.write_text(text, encoding="utf-8", newline="\n")
    if args.check:
        current = _OUT.read_text(encoding="utf-8") if _OUT.is_file() else ""
        if current.replace("\r\n", "\n") != text:
            print("SCORECARD.md is out of date; run --write", file=sys.stderr)
            return 1
    if not args.write and not args.check:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

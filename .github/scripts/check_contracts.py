"""Validate the frozen v1 contract examples against their JSON Schemas (D34 merge gate).

Run from the repository root:

    python .github/scripts/check_contracts.py

Every file in ``docs/contracts/examples/`` must be claimed by exactly one entry in
``EXAMPLE_SCHEMAS``. An unclaimed example fails the check, so a new example cannot slip in
unvalidated. Each example is also re-validated with one required field removed; if that still
passes, the schema is not enforcing what the example relies on and the check fails too.
"""

from __future__ import annotations

import copy
import fnmatch
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
CONTRACTS = ROOT / "docs" / "contracts"
EXAMPLES = CONTRACTS / "examples"

# glob pattern (matched against the example's file name) -> schema file in docs/contracts/
EXAMPLE_SCHEMAS: dict[str, str] = {
    "siem_alert_v1*.json": "siem_alert_v1.schema.json",
    "confirmed_threat_*.json": "investigation_result_v1.schema.json",
    "false_positive*.json": "investigation_result_v1.schema.json",
}


def load(path: Path) -> object:
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def validator_for(schema_path: Path) -> Draft202012Validator:
    schema = load(schema_path)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER)


def main() -> int:
    failures: list[str] = []
    validators: dict[str, Draft202012Validator] = {}

    for schema_path in sorted(CONTRACTS.glob("*.schema.json")):
        try:
            validators[schema_path.name] = validator_for(schema_path)
        except Exception as exc:  # noqa: BLE001 - report every broken schema, not just the first
            failures.append(f"{schema_path.relative_to(ROOT).as_posix()}: invalid schema: {exc}")

    for name in sorted(set(EXAMPLE_SCHEMAS.values()) - validators.keys()):
        failures.append(f"EXAMPLE_SCHEMAS points at docs/contracts/{name}, which is missing or invalid")

    examples = sorted(EXAMPLES.glob("*.json"))
    if not examples:
        failures.append(f"no examples found in {EXAMPLES.relative_to(ROOT).as_posix()}")

    for example in examples:
        rel = example.relative_to(ROOT).as_posix()
        claimed = [schema for pattern, schema in EXAMPLE_SCHEMAS.items() if fnmatch.fnmatch(example.name, pattern)]
        if len(claimed) != 1:
            failures.append(
                f"{rel}: matched {len(claimed)} schema patterns; add exactly one entry for it to "
                "EXAMPLE_SCHEMAS in .github/scripts/check_contracts.py"
            )
            continue
        validator = validators.get(claimed[0])
        if validator is None:
            continue

        try:
            document = load(example)
        except json.JSONDecodeError as exc:
            failures.append(f"{rel}: not valid JSON: {exc}")
            continue

        errors = sorted(validator.iter_errors(document), key=lambda e: list(e.absolute_path))
        for error in errors:
            where = "/".join(str(p) for p in error.absolute_path) or "<root>"
            failures.append(f"{rel}: {where}: {error.message}")
        if errors:
            continue

        required = validator.schema.get("required", [])
        if required and isinstance(document, dict):
            broken = copy.deepcopy(document)
            broken.pop(required[0], None)
            if validator.is_valid(broken):
                failures.append(f"{rel}: still valid without required field {required[0]!r}; schema is not enforced")

        print(f"ok  {rel}  ->  docs/contracts/{claimed[0]}")

    if failures:
        print(f"\n{len(failures)} contract problem(s):", file=sys.stderr)
        for failure in failures:
            print(f"  {failure}", file=sys.stderr)
        return 1
    print(f"\n{len(examples)} example(s) valid against {len(validators)} schema(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())

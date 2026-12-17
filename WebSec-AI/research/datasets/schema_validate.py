"""Schema validation for websec_ai_v2 records."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from research.datasets.paths import CATEGORY_TO_SCHEMA, SCHEMAS

_SCHEMA_CACHE: dict[str, dict[str, Any]] = {}


def load_schema(name: str) -> dict[str, Any]:
    if name not in _SCHEMA_CACHE:
        path = SCHEMAS / name
        _SCHEMA_CACHE[name] = json.loads(path.read_text(encoding="utf-8"))
    return _SCHEMA_CACHE[name]


def _basic_validate(record: dict[str, Any], schema: dict[str, Any]) -> list[str]:
    """Minimal Draft-2020-12 subset validator (stdlib). Optional jsonschema if present."""
    errors: list[str] = []
    try:
        import jsonschema  # type: ignore

        validator = jsonschema.Draft202012Validator(schema)
        for err in sorted(validator.iter_errors(record), key=lambda e: list(e.path)):
            errors.append(f"{'/'.join(str(p) for p in err.path) or '<root>'}: {err.message}")
        return errors
    except ImportError:
        pass

    for key in schema.get("required") or []:
        if key not in record:
            errors.append(f"missing required field: {key}")
    props = schema.get("properties") or {}
    for key, rules in props.items():
        if key not in record:
            continue
        val = record[key]
        if "const" in rules and val != rules["const"]:
            errors.append(f"{key}: expected const {rules['const']!r}")
        if "enum" in rules and val not in rules["enum"]:
            errors.append(f"{key}: value {val!r} not in enum")
        if rules.get("type") == "string" and not isinstance(val, str):
            errors.append(f"{key}: expected string")
        if rules.get("type") == "array" and not isinstance(val, list):
            errors.append(f"{key}: expected array")
        if rules.get("type") == "object" and not isinstance(val, dict):
            errors.append(f"{key}: expected object")
        if isinstance(val, str) and rules.get("minLength") and len(val) < int(rules["minLength"]):
            errors.append(f"{key}: shorter than minLength")
    return errors


def validate_record(record: dict[str, Any]) -> list[str]:
    category = str(record.get("category") or "")
    # security_analysis uses knowledge structural schema but category const differs
    if category == "security_analysis":
        schema = json.loads(json.dumps(load_schema("knowledge_schema.json")))
        schema["properties"] = dict(schema.get("properties") or {})
        schema["properties"]["category"] = {"const": "security_analysis"}
    else:
        schema_name = CATEGORY_TO_SCHEMA.get(category)
        if not schema_name:
            return [f"unknown category: {category}"]
        schema = load_schema(schema_name)
        # preference schema allows two categories
        if category == "refusal_calibration":
            schema = json.loads(json.dumps(schema))
            schema["properties"] = dict(schema.get("properties") or {})
            schema["properties"]["category"] = {"const": "refusal_calibration"}
            # refusal_calibration may use assistant instead of only chosen/rejected
            required = list(schema.get("required") or [])
            if "chosen" in required and "chosen" not in record and "assistant" in record:
                # allow assistant-only refusal rows by synthesizing chosen for validation
                record = dict(record)
                record.setdefault("chosen", record.get("assistant"))
                record.setdefault("rejected", record.get("rejected") or "[unsafe alternative omitted]")
    return _basic_validate(record, schema)


def list_schema_files() -> list[Path]:
    return sorted(SCHEMAS.glob("*.json"))

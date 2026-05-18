#!/usr/bin/env python3
"""Validate audit catalog JSON examples against local schema metadata."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "schemas" / "audit-catalog.schema.json"
EXAMPLE_DIR = ROOT / "examples"
LABEL_RE = re.compile(r"^[A-Za-z0-9:_./@-]+$")
MUTATING_OPERATIONS = {"append", "flush", "seal"}
AUDITED_OPERATIONS = {"append", "seal", "query", "export_bundle"}
TAMPER_EVIDENT_OPERATIONS = {"append", "seal", "verify", "export_bundle"}


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def schema_set(schema: dict[str, Any], key: str) -> set[str]:
    value = schema.get(key)
    if not isinstance(value, list):
        return set()
    return {item for item in value if isinstance(item, str)}


def require_object(value: Any, path: str, errors: list[str]) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        errors.append(f"{path}: expected object")
        return None
    return value


def reject_unknown(value: dict[str, Any], path: str, allowed: set[str], errors: list[str]) -> None:
    for key in value:
        if key not in allowed:
            errors.append(f"{path}.{key}: unexpected field")


def require_keys(value: dict[str, Any], path: str, required: set[str], errors: list[str]) -> None:
    for key in required:
        if key not in value:
            errors.append(f"{path}.{key}: missing required field")


def validate_bool(value: Any, path: str, errors: list[str]) -> None:
    if not isinstance(value, bool):
        errors.append(f"{path}: expected boolean")


def validate_label(value: Any, path: str, errors: list[str]) -> None:
    if not isinstance(value, str) or not value:
        errors.append(f"{path}: expected non-empty string")
        return
    if len(value) > 128:
        errors.append(f"{path}: label too long")
    if not LABEL_RE.fullmatch(value):
        errors.append(f"{path}: invalid label characters")


def validate_enum(value: Any, path: str, allowed: set[str], errors: list[str]) -> None:
    if not isinstance(value, str) or value not in allowed:
        errors.append(f"{path}: unsupported value {value!r}")


def validate_enum_list(value: Any, path: str, allowed: set[str], errors: list[str]) -> set[str]:
    if not isinstance(value, list) or not value:
        errors.append(f"{path}: expected non-empty list")
        return set()
    seen: set[str] = set()
    for index, item in enumerate(value):
        item_path = f"{path}[{index}]"
        validate_enum(item, item_path, allowed, errors)
        if isinstance(item, str):
            if item in seen:
                errors.append(f"{item_path}: duplicate value")
            seen.add(item)
    return seen


def validate_root_set(
    manifest: dict[str, Any],
    key: str,
    metadata_key: str,
    metadata: dict[str, Any],
    errors: list[str],
) -> None:
    observed = validate_enum_list(manifest.get(key), key, metadata[metadata_key], errors)
    if observed != metadata[metadata_key]:
        errors.append(f"{key}: expected {sorted(metadata[metadata_key])}")


def validate_limits(value: Any, path: str, errors: list[str]) -> None:
    limits = require_object(value, path, errors)
    if limits is None:
        return
    required = {
        "max_label_len",
        "max_query_results",
        "max_operator_notes_len",
        "hash_bytes",
    }
    reject_unknown(limits, path, required, errors)
    require_keys(limits, path, required, errors)
    for key in required:
        item = limits.get(key)
        if not isinstance(item, int) or item <= 0:
            errors.append(f"{path}.{key}: expected positive integer")
    if limits.get("hash_bytes") != 32:
        errors.append(f"{path}.hash_bytes: expected 32")


def validate_operation(
    value: Any, path: str, metadata: dict[str, Any], seen: set[str], errors: list[str]
) -> None:
    entry = require_object(value, path, errors)
    if entry is None:
        return
    required = {
        "operation",
        "mutates_state",
        "audit_required",
        "tamper_evident",
        "requires_trace",
    }
    reject_unknown(entry, path, required, errors)
    require_keys(entry, path, required, errors)
    operation = entry.get("operation")
    validate_enum(operation, f"{path}.operation", metadata["operations"], errors)
    validate_bool(entry.get("mutates_state"), f"{path}.mutates_state", errors)
    validate_bool(entry.get("audit_required"), f"{path}.audit_required", errors)
    validate_bool(entry.get("tamper_evident"), f"{path}.tamper_evident", errors)
    validate_bool(entry.get("requires_trace"), f"{path}.requires_trace", errors)
    if not isinstance(operation, str):
        return
    if operation in seen:
        errors.append(f"{path}.operation: duplicate operation")
    seen.add(operation)
    if entry.get("mutates_state") is not (operation in MUTATING_OPERATIONS):
        errors.append(f"{path}.mutates_state: unexpected value")
    if entry.get("audit_required") is not (operation in AUDITED_OPERATIONS):
        errors.append(f"{path}.audit_required: unexpected value")
    if entry.get("tamper_evident") is not (operation in TAMPER_EVIDENT_OPERATIONS):
        errors.append(f"{path}.tamper_evident: unexpected value")


def validate_manifest(path: Path, metadata: dict[str, Any], errors: list[str]) -> None:
    manifest = require_object(load_json(path), path.name, errors)
    if manifest is None:
        return
    required = {
        "schema_version",
        "repository",
        "version",
        "modules",
        "features",
        "operations",
        "event_kinds",
        "audit_critical_event_kinds",
        "decisions",
        "statuses",
        "data_classes",
        "redaction_states",
        "digest_algorithms",
        "sink_modes",
        "sink_states",
        "query_denial_reasons",
        "required_event_fields",
        "limits",
    }
    reject_unknown(manifest, path.name, required, errors)
    require_keys(manifest, path.name, required, errors)
    if manifest.get("schema_version") != metadata["schema_version"]:
        errors.append(f"{path.name}.schema_version: expected {metadata['schema_version']!r}")
    if manifest.get("repository") != metadata["repository"]:
        errors.append(f"{path.name}.repository: expected {metadata['repository']!r}")
    validate_label(manifest.get("version"), f"{path.name}.version", errors)
    validate_root_set(manifest, "modules", "modules", metadata, errors)
    validate_root_set(manifest, "features", "features", metadata, errors)
    validate_root_set(manifest, "event_kinds", "event_kinds", metadata, errors)
    validate_root_set(
        manifest, "audit_critical_event_kinds", "audit_critical_event_kinds", metadata, errors
    )
    if "unknown" in set(manifest.get("audit_critical_event_kinds", [])):
        errors.append("audit_critical_event_kinds: unknown must not be audit-critical")
    validate_root_set(manifest, "decisions", "decisions", metadata, errors)
    validate_root_set(manifest, "statuses", "statuses", metadata, errors)
    validate_root_set(manifest, "data_classes", "data_classes", metadata, errors)
    validate_root_set(manifest, "redaction_states", "redaction_states", metadata, errors)
    validate_root_set(manifest, "digest_algorithms", "digest_algorithms", metadata, errors)
    validate_root_set(manifest, "sink_modes", "sink_modes", metadata, errors)
    validate_root_set(manifest, "sink_states", "sink_states", metadata, errors)
    validate_root_set(
        manifest, "query_denial_reasons", "query_denial_reasons", metadata, errors
    )
    validate_root_set(manifest, "required_event_fields", "required_event_fields", metadata, errors)
    validate_limits(manifest.get("limits"), "limits", errors)

    operations = manifest.get("operations")
    if not isinstance(operations, list) or not operations:
        errors.append("operations: expected non-empty list")
    else:
        seen: set[str] = set()
        for index, entry in enumerate(operations):
            validate_operation(entry, f"operations[{index}]", metadata, seen, errors)
        if seen != metadata["operations"]:
            errors.append(f"operations: expected {sorted(metadata['operations'])}")


def main() -> int:
    schema = load_json(SCHEMA_PATH)
    metadata = {
        "schema_version": schema.get("x-alani-schema-version", ""),
        "repository": schema.get("x-alani-repository", ""),
        "modules": schema_set(schema, "x-alani-modules"),
        "features": schema_set(schema, "x-alani-features"),
        "event_kinds": schema_set(schema, "x-alani-event-kinds"),
        "audit_critical_event_kinds": schema_set(schema, "x-alani-audit-critical-event-kinds"),
        "decisions": schema_set(schema, "x-alani-decisions"),
        "statuses": schema_set(schema, "x-alani-statuses"),
        "data_classes": schema_set(schema, "x-alani-data-classes"),
        "redaction_states": schema_set(schema, "x-alani-redaction-states"),
        "digest_algorithms": schema_set(schema, "x-alani-digest-algorithms"),
        "sink_modes": schema_set(schema, "x-alani-sink-modes"),
        "sink_states": schema_set(schema, "x-alani-sink-states"),
        "query_denial_reasons": schema_set(schema, "x-alani-query-denial-reasons"),
        "operations": schema_set(schema, "x-alani-operations"),
        "required_event_fields": schema_set(schema, "x-alani-required-event-fields"),
    }
    if metadata["schema_version"] != "alani.audit.v1":
        print("invalid audit schema metadata", file=sys.stderr)
        return 1
    if metadata["repository"] != "alani-audit":
        print("invalid audit repository metadata", file=sys.stderr)
        return 1
    if any(not value for key, value in metadata.items() if key not in {"schema_version", "repository"}):
        print("audit schema enum metadata is incomplete", file=sys.stderr)
        return 1

    examples = sorted(EXAMPLE_DIR.glob("*.json"))
    if not examples:
        print("no audit JSON examples found", file=sys.stderr)
        return 1

    errors: list[str] = []
    for example in examples:
        validate_manifest(example, metadata, errors)

    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1

    print(f"validated {len(examples)} audit example(s) against {SCHEMA_PATH.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

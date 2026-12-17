"""Authorization record required before any pilot artifact is accepted."""

from __future__ import annotations

from typing import Any

REQUIRED_TEXT = (
    "application_name",
    "owner",
    "testing_start",
    "testing_end",
    "emergency_contact",
    "stop_testing_procedure",
)
ALLOWED_INTENSITY = {"passive", "low"}
CREDENTIAL_FIELDS = {"password", "secret", "token", "api_key", "credential"}


def validate_authorization(record: dict[str, Any] | None) -> list[str]:
    """Return every reason this authorization cannot start a pilot."""
    if not isinstance(record, dict):
        return ["authorization record is missing"]
    errors: list[str] = []
    for key in REQUIRED_TEXT:
        if not str(record.get(key) or "").strip():
            errors.append(f"{key} is required")
    domains = _string_list(record.get("approved_domains"))
    addresses = _string_list(record.get("approved_ips"))
    if domains is None:
        errors.append("approved_domains must be a list")
    if addresses is None:
        errors.append("approved_ips must be a list")
    if domains is not None and addresses is not None and not domains and not addresses:
        errors.append("at least one approved staging domain or IP address is required")
    if _string_list(record.get("approved_methods")) is None or not _string_list(record.get("approved_methods")):
        errors.append("approved_methods must list the HTTP methods in scope")
    if _string_list(record.get("approved_paths")) is None or not _string_list(record.get("approved_paths")):
        errors.append("approved_paths must list the URL paths in scope")
    if _string_list(record.get("excluded_paths")) is None:
        errors.append("excluded_paths must be a list, even when nothing is excluded")
    if _string_list(record.get("excluded_services")) is None:
        errors.append("excluded_services must be a list, even when nothing is excluded")
    errors.extend(_account_errors(record.get("test_accounts")))
    intensity = record.get("scan_intensity")
    if intensity not in ALLOWED_INTENSITY:
        errors.append("scan_intensity must be passive or low")
    rate = record.get("request_rate")
    if not str(rate or "").strip():
        errors.append("request_rate is required")
    budget = record.get("max_requests")
    if not isinstance(budget, int) or isinstance(budget, bool) or budget < 1:
        errors.append("max_requests must be a positive request budget")
    if record.get("shadow_mode") is not True:
        errors.append("shadow_mode must be true; automatic blocking is outside this pilot")
    if record.get("automatic_blocking") or record.get("automatic_remediation"):
        errors.append("automatic blocking and remediation are not permitted")
    return errors


def _account_errors(accounts: Any) -> list[str]:
    if not isinstance(accounts, list) or not accounts:
        return ["test_accounts must list synthetic accounts and their roles"]
    errors: list[str] = []
    for index, account in enumerate(accounts, start=1):
        if not isinstance(account, dict):
            errors.append(f"test account {index} must be an object with name and role")
            continue
        if not str(account.get("name") or "").strip() or not str(account.get("role") or "").strip():
            errors.append(f"test account {index} needs a name and a role")
        leaked = sorted(CREDENTIAL_FIELDS & set(account))
        if leaked:
            errors.append(f"test account {index} must not include {', '.join(leaked)}")
    return errors


def _string_list(value: Any) -> list[str] | None:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        return None
    return [item.strip() for item in value if item.strip()]

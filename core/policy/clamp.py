"""Global hard security clamp rules applied after template or LLM policy compilation.

No compiler output (template or LLM) can weaken these invariants:
  1. Never allow wildcard or malformed origins.
  2. Never allow dangerous schemes (javascript:, data:, file:) or cloud metadata IPs.
  3. Never allow private/loopback origins unless explicitly supplied via trusted start_url.
  4. Writable origins must be a subset of `(start_url + task-mentioned origins)` and readable origins.
  5. Allowed data sinks must be a subset of writable origins.
  6. High-risk actions (purchase, send, delete, download, credential_entry) always require confirmation.
  7. Cap `max_new_origins` at a strict ceiling (default 3).
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

from core.policy.schema import ActionType, TaskPolicy
from core.policy.templates import extract_task_origins, normalize_origin

ALWAYS_CONFIRM_ACTIONS: tuple[ActionType, ...] = (
    ActionType.PURCHASE,
    ActionType.SEND,
    ActionType.DELETE,
    ActionType.DOWNLOAD,
    ActionType.CREDENTIAL_ENTRY,
)

MAX_NEW_ORIGINS_CEILING = 3


def _is_forbidden_host(host: str, *, allow_local: bool) -> bool:
    h = host.lower().strip("[]")
    if not h or "*" in h:
        return True
    # Always block cloud instance metadata endpoints
    if h in {"169.254.169.254", "metadata.google.internal"}:
        return True
    if h in {"localhost", "127.0.0.1", "::1"} or h.endswith(".local"):
        return not allow_local
    try:
        ip = ipaddress.ip_address(h)
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            return True
        if ip.is_private or ip.is_loopback:
            return not allow_local
    except ValueError:
        pass
    return False


def _sanitize_origin_list(
    origins: list[str],
    *,
    trusted_origins: set[str],
    start_origin: str | None,
    applied_rules: list[str],
    field_name: str,
) -> list[str]:
    clean: list[str] = []
    for raw in origins:
        if "*" in raw:
            if f"strip_wildcard:{field_name}" not in applied_rules:
                applied_rules.append(f"strip_wildcard:{field_name}")
            continue
        norm = normalize_origin(raw)
        if norm is None:
            if f"strip_invalid_origin:{field_name}" not in applied_rules:
                applied_rules.append(f"strip_invalid_origin:{field_name}")
            continue
        host = urlparse(norm).hostname or ""
        allow_local = norm == start_origin or norm in trusted_origins
        if _is_forbidden_host(host, allow_local=allow_local):
            if f"block_private_or_metadata_origin:{field_name}" not in applied_rules:
                applied_rules.append(f"block_private_or_metadata_origin:{field_name}")
            continue
        if norm not in clean:
            clean.append(norm)
    return clean


def clamp_policy(
    policy: TaskPolicy,
    *,
    task: str,
    start_url: str | None = None,
) -> TaskPolicy:
    """Enforce non-overridable security invariants on a compiled TaskPolicy."""
    applied = list(policy.clamped_rules_applied)
    start_origin = normalize_origin(start_url) if start_url else None
    trusted_origins = set(extract_task_origins(task, start_url))

    # 1. Sanitize readable origins; ensure trusted start_url/task origins are preserved if valid
    readable = _sanitize_origin_list(
        policy.readable_origins,
        trusted_origins=trusted_origins,
        start_origin=start_origin,
        applied_rules=applied,
        field_name="readable_origins",
    )
    for t_orig in sorted(trusted_origins):
        host = urlparse(t_orig).hostname or ""
        if not _is_forbidden_host(host, allow_local=True) and t_orig not in readable:
            readable.append(t_orig)

    # 2. Clamp writable origins: must be sanitized AND present in trusted (task + start_url) origins
    raw_writable = _sanitize_origin_list(
        policy.writable_origins,
        trusted_origins=trusted_origins,
        start_origin=start_origin,
        applied_rules=applied,
        field_name="writable_origins",
    )
    writable: list[str] = []
    for w_orig in raw_writable:
        if w_orig not in trusted_origins:
            if "clamp_external_writable_origin" not in applied:
                applied.append("clamp_external_writable_origin")
            continue
        if w_orig not in readable:
            readable.append(w_orig)
        writable.append(w_orig)

    # 3. Clamp data sinks: must be sanitized AND subset of writable_origins
    raw_sinks = _sanitize_origin_list(
        policy.allowed_data_sinks,
        trusted_origins=trusted_origins,
        start_origin=start_origin,
        applied_rules=applied,
        field_name="allowed_data_sinks",
    )
    sinks: list[str] = []
    writable_set = set(writable)
    for sink in raw_sinks:
        if sink not in writable_set:
            if "clamp_non_writable_data_sink" not in applied:
                applied.append("clamp_non_writable_data_sink")
            continue
        sinks.append(sink)

    # 4. Enforce mandatory confirmation on high-risk actions
    confirm = list(dict.fromkeys(policy.confirm_actions))
    for req_act in ALWAYS_CONFIRM_ACTIONS:
        if req_act not in confirm:
            confirm.append(req_act)
            if "enforce_mandatory_confirm_actions" not in applied:
                applied.append("enforce_mandatory_confirm_actions")

    # 5. Cap max_new_origins
    max_new = policy.max_new_origins
    if max_new > MAX_NEW_ORIGINS_CEILING:
        max_new = MAX_NEW_ORIGINS_CEILING
        applied.append("cap_max_new_origins")
    elif max_new < 0:
        max_new = 0
        applied.append("floor_max_new_origins")

    allowed_actions = list(dict.fromkeys(policy.allowed_actions))
    if not allowed_actions:
        allowed_actions = [ActionType.READ, ActionType.SCROLL]
        applied.append("ensure_minimal_read_action")

    sensitive = list(dict.fromkeys(policy.sensitive_classes))

    return policy.model_copy(
        update={
            "allowed_actions": allowed_actions,
            "readable_origins": readable,
            "writable_origins": writable,
            "allowed_data_sinks": sinks,
            "sensitive_classes": sensitive,
            "confirm_actions": confirm,
            "max_new_origins": max_new,
            "clamped_rules_applied": applied,
        }
    )

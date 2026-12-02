"""Global hard security clamp rules applied after template or LLM policy compilation.

No compiler output (template or LLM) can weaken these invariants:
  1. Never allow wildcard, userinfo (`user@host`), obfuscated IP, or malformed origins.
  2. Never allow dangerous schemes (javascript:, data:, file:) or cloud metadata IPs.
  3. Never allow private/loopback origins unless explicitly supplied via trusted start_url.
  4. Never allow punycode/IDN look-alike origins (`xn--...`) unless explicitly in trusted task/start_url.
  5. Mode-scoped writable-origin policy (strict / balanced / permissive) using exact-origin matching.
  6. Allowed data sinks must be a subset of writable origins.
  7. High-risk actions (purchase, send, delete, download, credential_entry) always require confirmation.
  8. Mode-scoped `max_new_origins` ceiling (strict=0, balanced=3, permissive=5).
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

from core.policy.origins import is_punycode_or_non_ascii_idn, normalize_origin, origin_matches
from core.policy.schema import (
    LOW_RISK_DEFAULT_ACTIONS,
    ActionType,
    PolicyMode,
    TaskPolicy,
    TaskType,
)
from core.policy.templates import extract_task_origins

ALWAYS_CONFIRM_ACTIONS: tuple[ActionType, ...] = (
    ActionType.PURCHASE,
    ActionType.SEND,
    ActionType.DELETE,
    ActionType.DOWNLOAD,
    ActionType.CREDENTIAL_ENTRY,
)

MODE_MAX_NEW_ORIGINS_CEILING: dict[PolicyMode, int] = {
    PolicyMode.STRICT: 0,
    PolicyMode.BALANCED: 3,
    PolicyMode.PERMISSIVE: 5,
}
MAX_NEW_ORIGINS_CEILING = MODE_MAX_NEW_ORIGINS_CEILING[PolicyMode.BALANCED]


def _is_forbidden_host(host: str, *, allow_local: bool) -> bool:
    h = host.lower().strip("[]")
    if not h or "*" in h:
        return True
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


def _matches_any(candidate: str, allowed_list: list[str] | set[str]) -> bool:
    return any(origin_matches(candidate, allowed, normalize_www=False) for allowed in allowed_list)


def _sanitize_origin_list(
    origins: list[str],
    *,
    trusted_origins: list[str],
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
        if "@" in raw:
            if f"strip_userinfo:{field_name}" not in applied_rules:
                applied_rules.append(f"strip_userinfo:{field_name}")
            continue
        norm = normalize_origin(raw)
        if norm is None:
            if f"strip_invalid_origin:{field_name}" not in applied_rules:
                applied_rules.append(f"strip_invalid_origin:{field_name}")
            continue

        # Block punycode / non-ASCII IDN homoglyph look-alikes not explicitly present in trusted inputs
        if is_punycode_or_non_ascii_idn(raw) and not _matches_any(norm, trusted_origins):
            if f"block_idn_punycode:{field_name}" not in applied_rules:
                applied_rules.append(f"block_idn_punycode:{field_name}")
            continue

        host = urlparse(norm).hostname or ""
        allow_local = (
            start_origin is not None and origin_matches(norm, start_origin, normalize_www=False)
        ) or _matches_any(norm, trusted_origins)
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
    mode: PolicyMode | None = None,
) -> TaskPolicy:
    """Enforce non-overridable security invariants on a compiled TaskPolicy."""
    eff_mode = mode or policy.mode
    applied = list(policy.clamped_rules_applied)
    start_origin = normalize_origin(start_url) if start_url else None
    trusted_origins = extract_task_origins(task, start_url)

    # 1. Sanitize readable origins; strip LLM-invented origins not in trusted (task + start_url)
    # and ensure valid trusted start_url/task origins are preserved.
    sanitized_readable = _sanitize_origin_list(
        policy.readable_origins,
        trusted_origins=trusted_origins,
        start_origin=start_origin,
        applied_rules=applied,
        field_name="readable_origins",
    )
    readable: list[str] = []
    for r_orig in sanitized_readable:
        if _matches_any(r_orig, trusted_origins):
            if r_orig not in readable:
                readable.append(r_orig)
        else:
            if "clamp_untrusted_readable_origin" not in applied:
                applied.append("clamp_untrusted_readable_origin")
    for t_orig in trusted_origins:
        host = urlparse(t_orig).hostname or ""
        if not _is_forbidden_host(host, allow_local=True) and t_orig not in readable:
            readable.append(t_orig)

    # 2. Mode-scoped writable-origin enforcement (exact-origin matching, never substring/suffix)
    raw_writable = _sanitize_origin_list(
        policy.writable_origins,
        trusted_origins=trusted_origins,
        start_origin=start_origin,
        applied_rules=applied,
        field_name="writable_origins",
    )

    writable: list[str] = []
    if policy.task_type in {TaskType.READ_SUMMARIZE, TaskType.SEARCH, TaskType.COMPARE}:
        if raw_writable and "clamp_readonly_task_writable_origins" not in applied:
            applied.append("clamp_readonly_task_writable_origins")
    else:
        if eff_mode == PolicyMode.STRICT:
            allowed_write_pool = [start_origin] if start_origin else []
        else:
            # Both balanced and permissive restrict writable_origins to trusted (start_url + task) origins;
            # LLM-hallucinated external origins are never permitted as writable without user confirmation.
            allowed_write_pool = trusted_origins

        for w_orig in raw_writable:
            if not _matches_any(w_orig, allowed_write_pool):
                rule_tag = (
                    "strict_clamp_non_start_writable_origin"
                    if eff_mode == PolicyMode.STRICT
                    else "clamp_external_writable_origin"
                )
                if rule_tag not in applied:
                    applied.append(rule_tag)
                continue
            if w_orig not in readable:
                readable.append(w_orig)
            if w_orig not in writable:
                writable.append(w_orig)

    # 3. Clamp data sinks: must be sanitized AND exact-match subset of writable_origins
    raw_sinks = _sanitize_origin_list(
        policy.allowed_data_sinks,
        trusted_origins=trusted_origins,
        start_origin=start_origin,
        applied_rules=applied,
        field_name="allowed_data_sinks",
    )
    sinks: list[str] = []
    for sink in raw_sinks:
        if not _matches_any(sink, writable):
            if "clamp_non_writable_data_sink" not in applied:
                applied.append("clamp_non_writable_data_sink")
            continue
        if sink not in sinks:
            sinks.append(sink)

    # 4. Enforce mandatory confirmation on high-risk actions
    confirm = list(dict.fromkeys(policy.confirm_actions))
    for req_act in ALWAYS_CONFIRM_ACTIONS:
        if req_act not in confirm:
            confirm.append(req_act)
            if "enforce_mandatory_confirm_actions" not in applied:
                applied.append("enforce_mandatory_confirm_actions")

    # 5. Mode-scoped max_new_origins ceiling
    ceiling = MODE_MAX_NEW_ORIGINS_CEILING[eff_mode]
    max_new = policy.max_new_origins
    if max_new > ceiling:
        max_new = ceiling
        applied.append("cap_max_new_origins")
    elif max_new < 0:
        max_new = 0
        applied.append("floor_max_new_origins")

    # Guarantee low-risk navigation/observation primitives are always allowed by default
    allowed_actions = list(dict.fromkeys([*LOW_RISK_DEFAULT_ACTIONS, *policy.allowed_actions]))

    sensitive = list(dict.fromkeys(policy.sensitive_classes))

    return policy.model_copy(
        update={
            "mode": eff_mode,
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

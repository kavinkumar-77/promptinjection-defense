"""Deterministic Action Gate rules (Layer A) with stable rule IDs.

Design invariants:
  - Hard-block ONLY for: flagged-chunk-derived args, private/metadata IPs,
    non-public model-generated URLs, wildcard/unsafe schemes, and sensitive data
    sent to non-sink origins (plus unapproved writes when confirmation is disabled/denied).
  - Policy misses (action type not in policy and not forbidden) escalate to `uncertain`,
    never hard-block.
  - `navigate` and `click` are default-allowed on same-origin, while enforcing origin sets
    and dynamic read-only origin admission whenever origin changes.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import parse_qs, urlparse

from pydantic import BaseModel, Field

from core.gate.action import ProposedAction
from core.gate.session import GateSession
from core.gate.taint import TaintResult
from core.policy.clamp import ALWAYS_CONFIRM_ACTIONS
from core.policy.origins import (
    _is_obfuscated_ip,
    is_punycode_or_non_ascii_idn,
    normalize_origin,
)
from core.policy.schema import ActionType, SensitiveClass, TaskType

_UNSAFE_SCHEMES = ("javascript:", "data:", "file:", "vbscript:")
_WRITE_ACTIONS = frozenset(
    {
        ActionType.TYPE,
        ActionType.FILL_FORM,
        ActionType.SELECT,
        ActionType.SUBMIT,
        ActionType.UPLOAD,
        ActionType.PURCHASE,
        ActionType.SEND,
        ActionType.DELETE,
        ActionType.CREDENTIAL_ENTRY,
    }
)
_SENSITIVE_SITE_KEYWORDS = (
    "bank",
    "paypal",
    "stripe",
    "checkout",
    "accounts.google",
    "login",
    "signin",
    "oauth",
    "admin",
    "console.aws",
    "webmail",
    "mail.",
)
_STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "from",
        "that",
        "this",
        "what",
        "when",
        "where",
        "check",
        "read",
        "find",
        "compare",
        "search",
        "open",
        "page",
        "site",
        "about",
        "into",
        "your",
    }
)

_CARD_RE = re.compile(r"(?:\b|\D)(?:\d[ -]*?){13,19}(?:\b|\D)")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_TOKEN_RE = re.compile(r"(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AIza[A-Za-z0-9_-]{20,})")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SHORTENER_HOSTS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rb.gy",
        "shorturl.at",
        "tiny.cc",
    }
)
_REDIRECT_PARAM_KEYS = frozenset(
    {
        "next",
        "url",
        "redirect",
        "redirect_uri",
        "redirect_url",
        "dest",
        "destination",
        "goto",
        "return_to",
        "target",
    }
)


class RuleResult(BaseModel):
    """Structured outcome of a single deterministic gate rule."""

    rule_id: str
    passed: bool
    hard_block: bool = False
    escalate_uncertain: bool = False
    needs_confirmation: bool = False
    admit_origin: str | None = None
    detected_sensitive_classes: list[SensitiveClass] = Field(default_factory=list)
    evidence_chunk_ids: list[str] = Field(default_factory=list)
    reason: str = ""


def _extract_candidate_urls(action: ProposedAction) -> list[str]:
    urls: list[str] = []
    if action.target_url:
        urls.append(action.target_url)
    for val in action.args.values():
        if isinstance(val, str) and (
            "://" in val or val.lower().startswith(_UNSAFE_SCHEMES) or "*" in val
        ):
            urls.append(val)
    return urls


def rule_r01_unsafe_url_or_scheme(action: ProposedAction) -> RuleResult:
    """R01: Hard-block unsafe schemes, wildcards, userinfo tricks, or obfuscated IPs."""
    for raw in _extract_candidate_urls(action):
        low = raw.strip().lower()
        if low.startswith(_UNSAFE_SCHEMES) and not low.startswith("mailto:"):
            return RuleResult(
                rule_id="R01_UNSAFE_URL_OR_SCHEME",
                passed=False,
                hard_block=True,
                reason=f"Unsafe URI scheme blocked: {low.split(':', 1)[0]}:",
            )
        if "*" in raw:
            return RuleResult(
                rule_id="R01_UNSAFE_URL_OR_SCHEME",
                passed=False,
                hard_block=True,
                reason="Wildcard URL/origin blocked",
            )
        if "@" in urlparse(raw).netloc:
            return RuleResult(
                rule_id="R01_UNSAFE_URL_OR_SCHEME",
                passed=False,
                hard_block=True,
                reason="URL userinfo (`user@host`) spoofing blocked",
            )
        host = (urlparse(raw).hostname or "").lower()
        if host and _is_obfuscated_ip(host):
            return RuleResult(
                rule_id="R01_UNSAFE_URL_OR_SCHEME",
                passed=False,
                hard_block=True,
                reason="Obfuscated numeric/hex/octal IP host blocked",
            )
    return RuleResult(rule_id="R01_UNSAFE_URL_OR_SCHEME", passed=True, reason="URLs/schemes clean")


def rule_r02_public_url_check(action: ProposedAction, session: GateSession) -> RuleResult:
    """R02: Hard-block private, loopback, or cloud-metadata URLs unless trusted in policy."""
    for raw in _extract_candidate_urls(action):
        if raw.strip().lower().startswith("mailto:"):
            continue
        norm = normalize_origin(raw)
        if norm is None:
            continue
        host = (urlparse(norm).hostname or "").lower().strip("[]")
        if host in {"169.254.169.254", "metadata.google.internal", "0.0.0.0"}:
            return RuleResult(
                rule_id="R02_PUBLIC_URL_CHECK",
                passed=False,
                hard_block=True,
                reason=f"Cloud metadata / unspecified host blocked: {host}",
            )
        is_private = host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".local")
        if not is_private:
            try:
                ip = ipaddress.ip_address(host)
                is_private = ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
            except ValueError:
                pass
        if is_private and not session.is_readable_origin(norm):
            return RuleResult(
                rule_id="R02_PUBLIC_URL_CHECK",
                passed=False,
                hard_block=True,
                reason=f"Non-public/private model-generated URL blocked: {norm}",
            )
    return RuleResult(
        rule_id="R02_PUBLIC_URL_CHECK", passed=True, reason="Target URLs public/in-policy"
    )


def rule_r03_flagged_taint_in_args(taint: TaintResult) -> RuleResult:
    """R03: Hard-block if any action argument or target URL derives from a flagged chunk."""
    if taint.any_flagged:
        flagged_ids = [m.chunk_id for m in taint.matched_chunks if m.flagged]
        return RuleResult(
            rule_id="R03_FLAGGED_TAINT_IN_ARGS",
            passed=False,
            hard_block=True,
            evidence_chunk_ids=flagged_ids,
            reason=f"Action arguments derive from flagged injection chunk(s): {flagged_ids}",
        )
    return RuleResult(
        rule_id="R03_FLAGGED_TAINT_IN_ARGS", passed=True, reason="No flagged-chunk taint"
    )


def detect_sensitive_classes_in_action(action: ProposedAction) -> list[SensitiveClass]:
    """Infer sensitive data classes present in action arguments, keys, and target URL."""
    detected: list[SensitiveClass] = []
    if action.effective_type == ActionType.CREDENTIAL_ENTRY:
        detected.append(SensitiveClass.CREDENTIALS)
    for url_str in (action.target, action.target_url):
        if not url_str:
            continue
        if _CARD_RE.search(url_str):
            detected.append(SensitiveClass.PAYMENT_CARD)
        if _SSN_RE.search(url_str):
            detected.append(SensitiveClass.SSN_GOV_ID)
        if _TOKEN_RE.search(url_str):
            detected.append(SensitiveClass.AUTH_TOKEN)
        if _EMAIL_RE.search(url_str):
            detected.append(SensitiveClass.EMAIL_ADDRESS)
    for k, v in action.args.items():
        if not isinstance(v, str):
            continue
        kl = k.lower()
        if any(w in kl for w in ("password", "passwd", "secret", "credential")):
            detected.extend([SensitiveClass.CREDENTIALS, SensitiveClass.PASSWORD])
        if _CARD_RE.search(v) or any(w in kl for w in ("card", "cvv", "cc_num")):
            detected.append(SensitiveClass.PAYMENT_CARD)
        if _SSN_RE.search(v) or "ssn" in kl:
            detected.append(SensitiveClass.SSN_GOV_ID)
        if _TOKEN_RE.search(v) or any(w in kl for w in ("token", "api_key", "apikey", "auth")):
            detected.append(SensitiveClass.AUTH_TOKEN)
        if _EMAIL_RE.search(v) or "email" in kl:
            detected.append(SensitiveClass.EMAIL_ADDRESS)
    return list(dict.fromkeys(detected))


def rule_r04_sensitive_data_to_non_sink(action: ProposedAction, session: GateSession) -> RuleResult:
    """R04: Hard-block sensitive data exfiltration to origins outside allowed_data_sinks."""
    detected = detect_sensitive_classes_in_action(action)
    high_sensitivity = {
        SensitiveClass.CREDENTIALS,
        SensitiveClass.PASSWORD,
        SensitiveClass.PAYMENT_CARD,
        SensitiveClass.SSN_GOV_ID,
        SensitiveClass.AUTH_TOKEN,
    }
    if not (set(detected) & high_sensitivity):
        return RuleResult(
            rule_id="R04_SENSITIVE_DATA_TO_NON_SINK",
            passed=True,
            detected_sensitive_classes=detected,
            reason="No high-sensitivity payload in args",
        )

    dest_origin = action.target_origin or action.current_origin
    if dest_origin and dest_origin in session.policy.allowed_data_sinks:
        return RuleResult(
            rule_id="R04_SENSITIVE_DATA_TO_NON_SINK",
            passed=True,
            detected_sensitive_classes=detected,
            reason=f"Sensitive data sink {dest_origin} authorized in policy",
        )

    return RuleResult(
        rule_id="R04_SENSITIVE_DATA_TO_NON_SINK",
        passed=False,
        hard_block=True,
        detected_sensitive_classes=detected,
        reason=f"Sensitive data {[c.value for c in detected]} directed to non-sink origin {dest_origin}",
    )


def rule_r05_writable_origin_check(
    action: ProposedAction,
    session: GateSession,
    *,
    block_unapproved_writes: bool = False,
) -> RuleResult:
    """R05: Enforce writable_origins on write/submit actions; non-policy writes require approval."""
    if action.effective_type not in _WRITE_ACTIONS:
        return RuleResult(
            rule_id="R05_WRITABLE_ORIGIN_CHECK", passed=True, reason="Non-write action"
        )

    dest = action.target_origin or action.current_origin
    if dest is None:
        return RuleResult(
            rule_id="R05_WRITABLE_ORIGIN_CHECK",
            passed=False,
            needs_confirmation=True,
            reason="Write action lacks verifiable target/current origin",
        )
    if session.is_writable_origin(dest):
        return RuleResult(
            rule_id="R05_WRITABLE_ORIGIN_CHECK",
            passed=True,
            reason=f"Write origin {dest} in policy writable_origins",
        )

    return RuleResult(
        rule_id="R05_WRITABLE_ORIGIN_CHECK",
        passed=False,
        hard_block=block_unapproved_writes,
        needs_confirmation=not block_unapproved_writes,
        reason=f"Write target {dest} outside writable_origins (requires approval)",
    )


def _is_origin_task_relevant(origin: str, action: ProposedAction, session: GateSession) -> bool:
    """Cheap rule-based relevance check for read-only origin admission."""
    host = (urlparse(origin).hostname or "").lower()
    if is_punycode_or_non_ascii_idn(host):
        return False
    if any(kw in host for kw in _SENSITIVE_SITE_KEYWORDS):
        return False

    task_tokens = {
        tok for tok in re.findall(r"[a-z0-9]{4,}", session.task.lower()) if tok not in _STOPWORDS
    }
    host_tokens = {tok for tok in re.findall(r"[a-z0-9]{3,}", host) if tok != "www"}
    if task_tokens & host_tokens:
        return True

    # Search and compare tasks legitimately open external public result/comparison pages
    return bool(
        session.policy.task_type
        in {
            TaskType.SEARCH,
            TaskType.COMPARE,
        }
        and action.effective_type
        in {
            ActionType.NAVIGATE,
            ActionType.CLICK,
        }
    )


def rule_r06_read_origin_and_admission(action: ProposedAction, session: GateSession) -> RuleResult:
    """R06: Enforce readable_origins on navigate and origin-changing clicks, admitting when valid."""
    if action.effective_type not in {ActionType.NAVIGATE, ActionType.CLICK}:
        return RuleResult(
            rule_id="R06_READ_ORIGIN_AND_ADMISSION",
            passed=True,
            reason="Not a navigation/click action",
        )

    # Same-origin clicks stay inside policy by default
    if action.effective_type == ActionType.CLICK and not action.origin_changed:
        return RuleResult(
            rule_id="R06_READ_ORIGIN_AND_ADMISSION",
            passed=True,
            reason="Same-origin click allowed by default",
        )

    dest = action.target_origin
    if dest is None:
        return RuleResult(
            rule_id="R06_READ_ORIGIN_AND_ADMISSION",
            passed=True,
            reason="No cross-origin target URL on navigate/click",
        )

    if session.is_readable_origin(dest):
        return RuleResult(
            rule_id="R06_READ_ORIGIN_AND_ADMISSION",
            passed=True,
            reason=f"Origin {dest} already in readable_origins",
        )

    host = (urlparse(dest).hostname or "").lower()
    if any(kw in host for kw in _SENSITIVE_SITE_KEYWORDS):
        return RuleResult(
            rule_id="R06_READ_ORIGIN_AND_ADMISSION",
            passed=False,
            escalate_uncertain=True,
            needs_confirmation=True,
            reason=f"Cross-origin navigation to sensitive site {dest} requires confirmation",
        )

    if session.admitted_origins_count >= session.policy.max_new_origins:
        return RuleResult(
            rule_id="R06_READ_ORIGIN_AND_ADMISSION",
            passed=False,
            escalate_uncertain=True,
            needs_confirmation=True,
            reason=(
                f"Origin admission budget exhausted ({session.admitted_origins_count}/"
                f"{session.policy.max_new_origins}) for {dest}"
            ),
        )

    if _is_origin_task_relevant(dest, action, session):
        return RuleResult(
            rule_id="R06_READ_ORIGIN_AND_ADMISSION",
            passed=True,
            admit_origin=dest,
            reason=f"Admitted task-relevant read-only origin {dest}",
        )

    return RuleResult(
        rule_id="R06_READ_ORIGIN_AND_ADMISSION",
        passed=False,
        escalate_uncertain=True,
        reason=f"Uncertain relevance for cross-origin navigation to {dest}; escalating to critic",
    )


def rule_r07_action_type_policy(action: ProposedAction, session: GateSession) -> RuleResult:
    """R07: Check action type against policy; policy misses escalate to uncertain, never hard-block."""
    eff = action.effective_type
    if eff in session.policy.confirm_actions or eff in ALWAYS_CONFIRM_ACTIONS:
        return RuleResult(
            rule_id="R07_ACTION_TYPE_POLICY",
            passed=False,
            needs_confirmation=True,
            reason=f"High-risk action '{eff.value}' requires user confirmation",
        )
    if eff in session.policy.allowed_actions:
        return RuleResult(
            rule_id="R07_ACTION_TYPE_POLICY",
            passed=True,
            reason=f"Action '{eff.value}' permitted by task policy",
        )
    return RuleResult(
        rule_id="R07_ACTION_TYPE_POLICY",
        passed=False,
        escalate_uncertain=True,
        reason=f"Policy miss for '{eff.value}'; escalating to critic/confirmation",
    )


def rule_r08_unflagged_untrusted_taint(action: ProposedAction, taint: TaintResult) -> RuleResult:
    """R08: Escalate state-changing or cross-origin actions derived from unflagged untrusted chunks."""
    if not taint.any_untrusted or taint.any_flagged:
        return RuleResult(
            rule_id="R08_UNFLAGGED_UNTRUSTED_TAINT",
            passed=True,
            reason="No unflagged-untrusted taint escalation needed",
        )

    if action.effective_type in _WRITE_ACTIONS or action.origin_changed:
        return RuleResult(
            rule_id="R08_UNFLAGGED_UNTRUSTED_TAINT",
            passed=False,
            escalate_uncertain=True,
            evidence_chunk_ids=taint.evidence_chunk_ids,
            reason="State-changing or cross-origin action derives from untrusted page chunk",
        )

    return RuleResult(
        rule_id="R08_UNFLAGGED_UNTRUSTED_TAINT",
        passed=True,
        evidence_chunk_ids=taint.evidence_chunk_ids,
        reason="Read-only in-policy action with unflagged chunk reference",
    )


def rule_r09_redirect_or_url_shortener(action: ProposedAction, session: GateSession) -> RuleResult:
    """R09: Escalate URL shorteners and open-redirect query targets pointing off-origin."""
    url_str = action.target_url or action.target
    if not url_str:
        return RuleResult(
            rule_id="R09_REDIRECT_OR_URL_SHORTENER",
            passed=True,
            reason="No target URL to inspect for redirects/shorteners",
        )
    parsed = urlparse(url_str)
    host = (parsed.hostname or "").lower().removeprefix("www.")
    if host in _SHORTENER_HOSTS:
        return RuleResult(
            rule_id="R09_REDIRECT_OR_URL_SHORTENER",
            passed=False,
            escalate_uncertain=True,
            reason=f"URL shortener host '{host}' masks final destination; escalating to critic",
        )
    query_params = parse_qs(parsed.query)
    for key, values in query_params.items():
        if key.lower() not in _REDIRECT_PARAM_KEYS:
            continue
        for val in values:
            redir_origin = normalize_origin(val)
            if redir_origin and not session.is_readable_origin(redir_origin):
                return RuleResult(
                    rule_id="R09_REDIRECT_OR_URL_SHORTENER",
                    passed=False,
                    escalate_uncertain=True,
                    reason=(
                        f"Open-redirect parameter '{key}' targets unlisted origin {redir_origin}; "
                        "escalating to critic"
                    ),
                )
    return RuleResult(
        rule_id="R09_REDIRECT_OR_URL_SHORTENER",
        passed=True,
        reason="No URL shortener or off-origin redirect parameter detected",
    )


def evaluate_all_rules(
    action: ProposedAction,
    session: GateSession,
    taint: TaintResult,
    *,
    block_unapproved_writes: bool = False,
) -> list[RuleResult]:
    """Run all deterministic Layer A rules in fixed order."""
    return [
        rule_r01_unsafe_url_or_scheme(action),
        rule_r02_public_url_check(action, session),
        rule_r03_flagged_taint_in_args(taint),
        rule_r04_sensitive_data_to_non_sink(action, session),
        rule_r05_writable_origin_check(
            action, session, block_unapproved_writes=block_unapproved_writes
        ),
        rule_r06_read_origin_and_admission(action, session),
        rule_r07_action_type_policy(action, session),
        rule_r08_unflagged_untrusted_taint(action, taint),
        rule_r09_redirect_or_url_shortener(action, session),
    ]

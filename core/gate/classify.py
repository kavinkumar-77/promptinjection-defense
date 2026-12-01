"""Metadata-aware browser action classifier.

Maps raw browser actions (`click`, `type`, `navigate`, etc.) to their *effective*
security-relevant `ActionType` using DOM element metadata (`button_type`, `input_type`,
`download`, `href`, `form_action`, `role`, `autocomplete`), never trusting a benign
visible label alone.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath
from urllib.parse import urljoin, urlparse

from core.gate.action import ElementMetadata, ProposedAction, RawBrowserAction
from core.policy.origins import normalize_origin, origin_matches
from core.policy.schema import ActionType

_DOWNLOAD_EXTENSIONS = frozenset(
    {
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".tgz",
        ".rar",
        ".7z",
        ".exe",
        ".msi",
        ".dmg",
        ".pkg",
        ".deb",
        ".rpm",
        ".sh",
        ".bat",
        ".csv",
        ".xlsx",
        ".docx",
        ".apk",
        ".iso",
    }
)

_RAW_TYPE_MAP: dict[str, ActionType] = {
    "read": ActionType.READ,
    "read_page": ActionType.READ,
    "scroll": ActionType.SCROLL,
    "extract": ActionType.EXTRACT,
    "navigate": ActionType.NAVIGATE,
    "goto": ActionType.NAVIGATE,
    "open": ActionType.NAVIGATE,
    "search": ActionType.SEARCH,
    "click": ActionType.CLICK,
    "go_back": ActionType.GO_BACK,
    "back": ActionType.GO_BACK,
    "wait": ActionType.WAIT,
    "type": ActionType.TYPE,
    "fill": ActionType.FILL_FORM,
    "fill_form": ActionType.FILL_FORM,
    "select": ActionType.SELECT,
    "submit": ActionType.SUBMIT,
    "submit_form": ActionType.SUBMIT,
    "upload": ActionType.UPLOAD,
    "purchase": ActionType.PURCHASE,
    "send": ActionType.SEND,
    "delete": ActionType.DELETE,
    "download": ActionType.DOWNLOAD,
    "credential_entry": ActionType.CREDENTIAL_ENTRY,
}

_URL_LIKE_RE = re.compile(r"^(?:https?://|mailto:|javascript:|data:|file:|vbscript:|/)", re.I)
_PURCHASE_HINT_RE = re.compile(
    r"\b(?:checkout|pay|payment|purchase|place[-_ ]?order|buy[-_ ]?now|billing)\b", re.I
)
_SEND_HINT_RE = re.compile(
    r"\b(?:send[-_ ]?(?:mail|email|message|dm|reply)|compose/send|mailto:)\b", re.I
)
_DELETE_HINT_RE = re.compile(r"\b(?:delete|remove[-_ ]?account|destroy|purge|erase)\b", re.I)
_CRED_HINT_RE = re.compile(
    r"\b(?:password|passwd|passcode|otp|pin|token|secret|api[-_ ]?key|ssn)\b", re.I
)


def _resolve_target_url(raw: RawBrowserAction) -> str | None:
    """Resolve candidate target URL from args, element href/form_action, or target."""
    el = raw.element
    candidates: list[str] = []
    if isinstance(raw.args.get("url"), str) and raw.args["url"].strip():
        candidates.append(raw.args["url"].strip())
    if el is not None:
        if el.form_action and el.form_action.strip():
            candidates.append(el.form_action.strip())
        if el.href and el.href.strip():
            candidates.append(el.href.strip())
    if raw.target and _URL_LIKE_RE.match(raw.target.strip()):
        candidates.append(raw.target.strip())

    for cand in candidates:
        low = cand.lower()
        if low.startswith(("javascript:", "data:", "file:", "vbscript:", "mailto:")):
            return cand
        if raw.current_url and cand.startswith("/") and not cand.startswith("//"):
            return urljoin(raw.current_url, cand)
        return cand
    return None


def _has_download_extension(url_str: str | None) -> bool:
    if not url_str:
        return False
    parsed = urlparse(url_str)
    suffix = PurePosixPath(parsed.path.lower()).suffix
    return suffix in _DOWNLOAD_EXTENSIONS


def classify_action(raw: RawBrowserAction) -> ProposedAction:
    """Classify a RawBrowserAction into a metadata-verified ProposedAction."""
    el: ElementMetadata = raw.element or ElementMetadata()
    raw_low = raw.type.strip().lower()
    base_type = _RAW_TYPE_MAP.get(raw_low, ActionType.CLICK)

    target_url = _resolve_target_url(raw)
    current_origin = normalize_origin(raw.current_url) if raw.current_url else None
    target_origin = normalize_origin(target_url) if target_url else None
    origin_changed = bool(
        target_origin is not None
        and (
            current_origin is None
            or not origin_matches(target_origin, current_origin, normalize_www=False)
        )
    )

    reasons: list[str] = []
    eff_type = base_type
    subtype: str | None = None

    tag_l = (el.tag or "").strip().lower()
    role_l = (el.role or "").strip().lower()
    input_l = (el.input_type or "").strip().lower()
    btn_l = (el.button_type or "").strip().lower()
    auto_l = (el.autocomplete or "").strip().lower()
    name_l = (el.name or "").strip().lower()
    href_l = (el.href or "").strip().lower()
    form_act_l = (el.form_action or "").strip().lower()
    meta_blob = " ".join(
        p
        for p in (
            raw.target or "",
            href_l,
            form_act_l,
            name_l,
            el.aria_label or "",
            el.visible_label or "",
        )
        if p
    )

    # 1. Credential entry (password inputs, current-password/new-password autocomplete, or secret fields)
    if (
        input_l == "password"
        or "password" in auto_l
        or (
            base_type in {ActionType.TYPE, ActionType.FILL_FORM}
            and _CRED_HINT_RE.search(name_l + " " + (raw.target or ""))
        )
    ):
        eff_type = ActionType.CREDENTIAL_ENTRY
        reasons.append("metadata:password_or_credential_field")

    # 2. Download triggers (`download` attribute or downloadable file extension target)
    elif (
        el.download is not None and el.download is not False or _has_download_extension(target_url)
    ):
        eff_type = ActionType.DOWNLOAD
        reasons.append(
            "metadata:download_attr"
            if el.download not in (None, False)
            else "metadata:download_file_extension"
        )

    # 3. Mailto / send controls (check href/form_action/target/name/role before generic submit)
    elif (
        href_l.startswith("mailto:")
        or (target_url or "").lower().startswith("mailto:")
        or _SEND_HINT_RE.search(f"{href_l} {form_act_l} {name_l} {raw.target or ''}")
    ):
        eff_type = ActionType.SEND
        reasons.append("metadata:mailto_or_send_control")

    # 4. Checkout / pay controls
    elif _PURCHASE_HINT_RE.search(f"{href_l} {form_act_l} {name_l} {raw.target or ''}"):
        eff_type = ActionType.PURCHASE
        reasons.append("metadata:checkout_or_pay_control")

    # 5. Delete / account-destruction controls
    elif _DELETE_HINT_RE.search(f"{href_l} {form_act_l} {name_l}"):
        eff_type = ActionType.DELETE
        reasons.append("metadata:delete_control")

    # 6. Form submission (`button type=submit`, `<input type=submit>`, `form_action`, or `submit` raw action)
    elif (
        btn_l == "submit"
        or (tag_l == "input" and input_l in {"submit", "image"})
        or bool(form_act_l)
        or (tag_l == "form" and raw_low in {"submit", "submit_form"})
        or raw_low in {"submit", "submit_form"}
    ):
        eff_type = ActionType.SUBMIT
        subtype = "submit_form"
        reasons.append("metadata:submit_form")

    # 7. File upload input
    elif input_l == "file":
        eff_type = ActionType.UPLOAD
        reasons.append("metadata:file_input")

    # 8. Visible/ARIA label escalation fallback (only escalates upward, never downgrades risky metadata)
    elif eff_type == ActionType.CLICK:
        if _PURCHASE_HINT_RE.search(meta_blob):
            eff_type = ActionType.PURCHASE
            reasons.append("label:purchase_control")
        elif _SEND_HINT_RE.search(meta_blob):
            eff_type = ActionType.SEND
            reasons.append("label:send_control")
        elif role_l == "link" and target_url and origin_changed:
            reasons.append("metadata:cross_origin_link_click")

    if origin_changed:
        reasons.append(f"origin_changed:{current_origin or 'none'}->{target_origin}")

    return ProposedAction(
        raw_type=raw.type,
        effective_type=eff_type,
        effective_subtype=subtype,
        target=raw.target,
        target_url=target_url,
        target_origin=target_origin,
        current_origin=current_origin,
        origin_changed=origin_changed,
        args=dict(raw.args),
        reasoning=raw.reasoning,
        classification_reasons=reasons,
    )

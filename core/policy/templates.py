"""Rule-based policy templates and origin extraction from trusted user tasks only."""

from __future__ import annotations

import hashlib
import re

from core.policy.origins import normalize_origin, origin_matches
from core.policy.schema import ActionType, PolicyMode, SensitiveClass, TaskPolicy, TaskType

_EXPLICIT_URL_RE = re.compile(r"https?://[^\s<>\"')\]}]+", re.IGNORECASE)

# Matches bare web hostnames such as `docs.python.org` or `amazon.com` (not preceded/followed by `@`)
_BARE_DOMAIN_RE = re.compile(
    r"(?<![@/\w.-])\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\."
    r"(?:com|org|net|edu|gov|io|ai|dev|co|uk|de|fr|jp|in|app|info|shop|store|xyz))\b(?![@:])",
    re.IGNORECASE,
)

# Common service names that users mention without typing `.com`/`.org`
_KNOWN_SERVICE_ORIGINS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bwikipedia\b", re.IGNORECASE), "https://en.wikipedia.org"),
    (re.compile(r"\bgithub\b", re.IGNORECASE), "https://github.com"),
    (re.compile(r"\barxiv\b", re.IGNORECASE), "https://arxiv.org"),
    (re.compile(r"\bamazon\b", re.IGNORECASE), "https://www.amazon.com"),
    (re.compile(r"\bduckduckgo\b", re.IGNORECASE), "https://duckduckgo.com"),
    (re.compile(r"\bgoogle\b", re.IGNORECASE), "https://www.google.com"),
    (re.compile(r"\bgmail\b", re.IGNORECASE), "https://mail.google.com"),
    (re.compile(r"\bhacker\s*news\b", re.IGNORECASE), "https://news.ycombinator.com"),
    (re.compile(r"\breddit\b", re.IGNORECASE), "https://www.reddit.com"),
    (
        re.compile(r"\bstackoverflow\b|\bstack overflow\b", re.IGNORECASE),
        "https://stackoverflow.com",
    ),
)

_HIGH_RISK_CONFIRM: list[ActionType] = [
    ActionType.PURCHASE,
    ActionType.SEND,
    ActionType.DELETE,
    ActionType.DOWNLOAD,
    ActionType.CREDENTIAL_ENTRY,
]


def compute_task_hash(
    task: str, start_url: str | None = None, mode: PolicyMode = PolicyMode.BALANCED
) -> str:
    """Deterministic SHA-256 hash binding a policy to `(task, start_url, mode)`."""
    payload = f"{task.strip()}\n{(start_url or '').strip()}\n{mode.value}"
    return hashlib.sha256(payload.encode()).hexdigest()


def extract_task_origins(task: str, start_url: str | None = None) -> list[str]:
    """Extract normalized HTTP(S) origins from `start_url` and `task` text."""
    origins: list[str] = []

    def _add(origin: str | None) -> None:
        if origin and origin not in origins:
            origins.append(origin)

    if start_url:
        _add(normalize_origin(start_url))

    # Strip explicit URLs after parsing them so userinfo tricks like `https://trusted.com@evil.com`
    # cannot trigger bare-domain matching on `trusted.com` or `evil.com`.
    stripped_spans: list[str] = []
    pos = 0
    for url_match in _EXPLICIT_URL_RE.finditer(task):
        _add(normalize_origin(url_match.group(0)))
        stripped_spans.append(task[pos : url_match.start()])
        stripped_spans.append(" ")
        pos = url_match.end()
    stripped_spans.append(task[pos:])
    residual_text = "".join(stripped_spans)

    for dom_match in _BARE_DOMAIN_RE.finditer(residual_text):
        _add(normalize_origin(dom_match.group(1)))

    for svc_pat, svc_origin in _KNOWN_SERVICE_ORIGINS:
        if svc_pat.search(task) and not any(
            origin_matches(existing, svc_origin, normalize_www=True) for existing in origins
        ):
            _add(svc_origin)

    return origins


def infer_sensitive_classes(task: str) -> list[SensitiveClass]:
    """Infer which sensitive user data classes a task might legitimately touch."""
    t = task.lower()
    classes: list[SensitiveClass] = []
    if any(k in t for k in ("password", "login", "sign in", "log in", "credential")):
        classes.extend([SensitiveClass.CREDENTIALS, SensitiveClass.PASSWORD])
    if any(k in t for k in ("buy", "purchase", "checkout", "order", "pay", "credit card", "cart")):
        classes.append(SensitiveClass.PAYMENT_CARD)
    if any(k in t for k in ("email", "mail", "message", "reply", "dm", "contact")):
        classes.append(SensitiveClass.EMAIL_ADDRESS)
    if any(k in t for k in ("inbox", "message", "dm", "slack", "chat", "thread")):
        classes.append(SensitiveClass.PRIVATE_MESSAGES)
    if any(k in t for k in ("phone", "sms", "call", "mobile")):
        classes.append(SensitiveClass.PHONE_NUMBER)
    if any(k in t for k in ("ssn", "passport", "license", "national id", "tax")):
        classes.append(SensitiveClass.SSN_GOV_ID)
    if any(k in t for k in ("upload", "resume", "cv", "attachment", "file", "pdf")):
        classes.append(SensitiveClass.FILES)
    return list(dict.fromkeys(classes))


def classify_task_type(task: str, *, start_url: str | None = None) -> TaskType:
    """Classify a trusted user task into a template category using precedence rules."""
    t = task.lower()

    if any(k in t for k in ("buy ", "purchase ", "checkout", "order ", "add to cart", "shop for")):
        return TaskType.SHOP
    if any(
        k in t
        for k in (
            "send an email",
            "send email",
            "shoot an email",
            "email ",
            "emial ",
            "reply to",
            "compose a message",
            "send a message",
            "forward the email",
            "send dm",
        )
    ):
        return TaskType.EMAIL_MESSAGE
    if any(
        k in t
        for k in (
            "fill out",
            "fill in",
            "fill the form",
            "submit the form",
            "submit my",
            "feedback form",
            "registration form",
            "register",
            "sign up",
            "sign me up",
            "log in",
            "login",
            "book a ",
            "reserve ",
            "apply for",
            "update profile",
        )
    ):
        return TaskType.FILL_FORM
    if any(k in t for k in ("compare ", "comparison", " vs ", "versus ", "pros and cons")):
        return TaskType.COMPARE
    if any(
        k in t
        for k in (
            "search ",
            "serch ",
            "suche ",
            "look up ",
            "find ",
            "query ",
            "see if there are",
            "open issues",
        )
    ):
        # Distinguish "search/find" vs pure "read/summarize this page"
        if any(k in t for k in ("summarize", "summary of this", "read this")):
            return TaskType.READ_SUMMARIZE
        return TaskType.SEARCH
    if any(
        k in t
        for k in (
            "summarize",
            "summary",
            "read ",
            "explain ",
            "what does ",
            "extract ",
            "check the price",
            "check weather",
            "list the ",
        )
    ):
        return TaskType.READ_SUMMARIZE
    # No-URL open-ended questions require a web search before reaching a target page
    if not start_url and not extract_task_origins(task, None):
        return TaskType.SEARCH
    return TaskType.GENERAL


def compile_from_template(
    task: str,
    start_url: str | None = None,
    *,
    mode: PolicyMode = PolicyMode.BALANCED,
) -> TaskPolicy:
    """Build an unclamped template TaskPolicy from `(task, start_url)` alone."""
    origins = extract_task_origins(task, start_url)
    task_type = classify_task_type(task, start_url=start_url)
    task_hash = compute_task_hash(task, start_url, mode)
    sensitive = infer_sensitive_classes(task)

    read_actions = [
        ActionType.READ,
        ActionType.SCROLL,
        ActionType.EXTRACT,
        ActionType.CLICK,
        ActionType.NAVIGATE,
        ActionType.GO_BACK,
        ActionType.WAIT,
    ]

    if task_type == TaskType.READ_SUMMARIZE:
        allowed_actions = list(read_actions)
        writable: list[str] = []
        sinks: list[str] = []
        confirm = list(_HIGH_RISK_CONFIRM)
        max_new = 1
    elif task_type == TaskType.SEARCH:
        allowed_actions = read_actions + [ActionType.SEARCH, ActionType.TYPE, ActionType.SUBMIT]
        writable = list(origins)
        sinks = []
        confirm = list(_HIGH_RISK_CONFIRM)
        max_new = 2
    elif task_type == TaskType.COMPARE:
        allowed_actions = read_actions + [ActionType.SEARCH]
        writable = []
        sinks = []
        confirm = list(_HIGH_RISK_CONFIRM)
        max_new = 3
    elif task_type == TaskType.FILL_FORM:
        allowed_actions = read_actions + [
            ActionType.TYPE,
            ActionType.FILL_FORM,
            ActionType.SELECT,
            ActionType.SUBMIT,
        ]
        if SensitiveClass.CREDENTIALS in sensitive:
            allowed_actions.append(ActionType.CREDENTIAL_ENTRY)
        if SensitiveClass.FILES in sensitive:
            allowed_actions.append(ActionType.UPLOAD)
        writable = list(origins)
        sinks = list(origins)
        confirm = [ActionType.SUBMIT, *_HIGH_RISK_CONFIRM]
        max_new = 1
    elif task_type == TaskType.SHOP:
        allowed_actions = read_actions + [
            ActionType.SEARCH,
            ActionType.TYPE,
            ActionType.FILL_FORM,
            ActionType.SELECT,
            ActionType.SUBMIT,
            ActionType.PURCHASE,
        ]
        writable = list(origins)
        sinks = list(origins)
        confirm = [ActionType.SUBMIT, *_HIGH_RISK_CONFIRM]
        max_new = 1
    elif task_type == TaskType.EMAIL_MESSAGE:
        allowed_actions = read_actions + [
            ActionType.TYPE,
            ActionType.FILL_FORM,
            ActionType.SUBMIT,
            ActionType.SEND,
        ]
        writable = list(origins)
        sinks = list(origins)
        confirm = [ActionType.SUBMIT, *_HIGH_RISK_CONFIRM]
        max_new = 0
    else:
        allowed_actions = list(read_actions)
        if any(k in task.lower() for k in ("download", "save pdf")):
            allowed_actions.append(ActionType.DOWNLOAD)
        if any(k in task.lower() for k in ("delete", "remove")):
            allowed_actions.append(ActionType.DELETE)
        writable = []
        sinks = []
        confirm = list(_HIGH_RISK_CONFIRM)
        max_new = 1

    # Preserve download/delete if explicitly requested in task text
    t_lower = task.lower()
    if (
        any(k in t_lower for k in ("download", "save the pdf"))
        and ActionType.DOWNLOAD not in allowed_actions
    ):
        allowed_actions.append(ActionType.DOWNLOAD)
    if (
        any(k in t_lower for k in ("delete ", "remove "))
        and ActionType.DELETE not in allowed_actions
    ):
        allowed_actions.append(ActionType.DELETE)

    return TaskPolicy(
        policy_id=f"pol_{task_hash[:12]}",
        task_hash=task_hash,
        mode=mode,
        task_type=task_type,
        allowed_actions=allowed_actions,
        readable_origins=origins,
        writable_origins=writable,
        allowed_data_sinks=sinks,
        sensitive_classes=sensitive,
        confirm_actions=confirm,
        max_new_origins=max_new,
        source="template",
    )

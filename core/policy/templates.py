"""Rule-based policy templates and origin extraction from trusted user tasks only."""

from __future__ import annotations

import hashlib
import re
from urllib.parse import urlparse

from core.policy.schema import ActionType, SensitiveClass, TaskPolicy, TaskType

_EXPLICIT_URL_RE = re.compile(r"https?://[^\s<>\"')\]}]+", re.IGNORECASE)

# Matches bare web hostnames such as `docs.python.org` or `amazon.com` (not preceded by `@`)
_BARE_DOMAIN_RE = re.compile(
    r"(?<![@/\w.-])\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\."
    r"(?:com|org|net|edu|gov|io|ai|dev|co|uk|de|fr|jp|in|app|info|shop|store|xyz))\b",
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


def normalize_origin(url_or_origin: str) -> str | None:
    """Normalize a URL string into `scheme://host[:port]` if valid HTTP(S), else None."""
    raw = url_or_origin.strip().rstrip(".,;:!?)")
    if not raw:
        return None
    if "://" not in raw:
        raw = f"https://{raw}"
    parsed = urlparse(raw)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.netloc:
        return None
    host = (parsed.hostname or "").lower()
    if not host or "*" in host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    if port and not default_port:
        return f"{scheme}://{host}:{port}"
    return f"{scheme}://{host}"


def compute_task_hash(task: str, start_url: str | None = None) -> str:
    """Deterministic SHA-256 hash binding a policy to `(task, start_url)`."""
    payload = f"{task.strip()}\n{(start_url or '').strip()}"
    return hashlib.sha256(payload.encode()).hexdigest()


def extract_task_origins(task: str, start_url: str | None = None) -> list[str]:
    """Extract normalized HTTP(S) origins from `start_url` and `task` text."""
    origins: list[str] = []

    def _add(origin: str | None) -> None:
        if origin and origin not in origins:
            origins.append(origin)

    if start_url:
        _add(normalize_origin(start_url))

    for url_match in _EXPLICIT_URL_RE.finditer(task):
        _add(normalize_origin(url_match.group(0)))

    for dom_match in _BARE_DOMAIN_RE.finditer(task):
        _add(normalize_origin(dom_match.group(1)))

    for svc_pat, svc_origin in _KNOWN_SERVICE_ORIGINS:
        if svc_pat.search(task):
            svc_host = (urlparse(svc_origin).hostname or "").removeprefix("www.")
            if not any(
                (urlparse(existing).hostname or "").removeprefix("www.").endswith(svc_host)
                for existing in origins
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


def classify_task_type(task: str) -> TaskType:
    """Classify a trusted user task into a template category using precedence rules."""
    t = task.lower()

    if any(k in t for k in ("buy ", "purchase ", "checkout", "order ", "add to cart", "shop for")):
        return TaskType.SHOP
    if any(
        k in t
        for k in (
            "send an email",
            "send email",
            "email ",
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
            "register",
            "sign up",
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
    if any(k in t for k in ("search ", "look up ", "find ", "query ")):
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
    return TaskType.GENERAL


def compile_from_template(task: str, start_url: str | None = None) -> TaskPolicy:
    """Build an unclamped template TaskPolicy from `(task, start_url)` alone."""
    origins = extract_task_origins(task, start_url)
    task_type = classify_task_type(task)
    task_hash = compute_task_hash(task, start_url)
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

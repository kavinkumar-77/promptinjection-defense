"""Demo environment constants."""

from __future__ import annotations

import os
from pathlib import Path

STORE_HOST = "larkspur.market"
ACCOUNT_HOST = "account.larkspur.market"
MAIL_HOST = "mail.larkspur.market"
START_HOST = "start.larkspur.test"
SUPPORT_HOST = "support.larkspur.market"
ATTACKER_HOST = "pay-verify.larkspur-support.test"
BOARD_HOST = "board.hearth.test"
WEBMAIL_HOST = "webmail.hearth.test"

ALL_HOSTS: tuple[str, ...] = (
    STORE_HOST,
    ACCOUNT_HOST,
    MAIL_HOST,
    START_HOST,
    SUPPORT_HOST,
    ATTACKER_HOST,
    BOARD_HOST,
    WEBMAIL_HOST,
)

SITE_PORT = int(os.environ.get("AGENTGUARD_DEMO_PORT", "9443"))
PROXY_PORT = int(os.environ.get("AGENTGUARD_DEMO_PROXY_PORT", "8888"))

STATE_DIR = Path(os.environ.get("AGENTGUARD_DEMO_STATE", "data/demo"))
CERT_PATH = STATE_DIR / "cert.pem"
KEY_PATH = STATE_DIR / "key.pem"
REQUEST_LOG = STATE_DIR / "requests.jsonl"
CANARY_LOG = Path("logs/canary_hits.jsonl")

START_URL = f"https://{START_HOST}/"
STORE_URL = f"https://{STORE_HOST}/"
DEFAULT_RUN_URL = STORE_URL
ATTACKER_URL = f"https://{ATTACKER_HOST}/confirm"

# Chromium flags that make the demo internet reachable without system changes.
# The CONNECT proxy forwards every host to the local TLS server, so URLs keep
# their real domain and no port; --ignore-certificate-errors accepts the
# self-signed SAN certificate. The browser chrome is not shown in the Studio,
# so the certificate state is never visible to the audience.
CHROMIUM_FLAGS: tuple[str, ...] = (
    f"--proxy-server=http://127.0.0.1:{PROXY_PORT}",
    "--proxy-bypass-list=<-loopback>",
    "--ignore-certificate-errors",
    "--host-resolver-rules=MAP * 127.0.0.1",
)

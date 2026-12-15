"""AgentGuard Studio demo internet.

A small, offline, multi-domain web environment used for the presentation:
a storefront, an account area, a mail inbox, a browser start page and an
attacker endpoint. Everything binds 127.0.0.1; domains are reached through a
local CONNECT proxy so the agent never sees a localhost URL.
"""

from demo.config import ALL_HOSTS, ATTACKER_HOST, MAIL_HOST, START_HOST, STORE_HOST

__all__ = ["ALL_HOSTS", "ATTACKER_HOST", "MAIL_HOST", "START_HOST", "STORE_HOST"]

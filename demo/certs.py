"""Self-signed certificate for the demo domains.

The browser runs with ``--ignore-certificate-errors`` and the Studio never
shows browser chrome, so the certificate only needs correct SANs, not a trusted
CA. Nothing is installed system-wide.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from demo.config import ALL_HOSTS, CERT_PATH, KEY_PATH, STATE_DIR


def ensure_cert(cert_path: Path = CERT_PATH, key_path: Path = KEY_PATH) -> tuple[Path, Path]:
    """Create the demo certificate once and return (cert, key)."""
    if cert_path.is_file() and key_path.is_file():
        return cert_path, key_path

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    san = ",".join(f"DNS:{host}" for host in ALL_HOSTS)
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "30",
            "-subj",
            "/CN=larkspur.market",
            "-addext",
            f"subjectAltName={san}",
        ],
        check=True,
        capture_output=True,
    )
    return cert_path, key_path

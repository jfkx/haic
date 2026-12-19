"""nginx TLS 1.2 ciphers (haic-web setup) and the SSH hardening drop-in (bootstrap)."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_tls12_ciphers_are_aead_with_forward_secrecy():
    src = (ROOT / "server" / "sbin" / "haic-web").read_text()
    m = re.search(r"^ssl_ciphers ([^;]+);$", src, re.M)
    assert m, "haic-web setup must set ssl_ciphers"
    suites = m.group(1).split(":")
    assert suites
    for s in suites:
        assert s.startswith("ECDHE-"), s                       # forward secrecy, no DH params needed
        assert "GCM" in s or "CHACHA20-POLY1305" in s, s        # AEAD only, no CBC


def test_harden_disables_x11_but_keeps_tcp_forwarding():
    src = (ROOT / "server" / "bootstrap.sh").read_text()
    block = src[src.index("10-haic-hardening.conf"):src.index("sshd -t")]
    assert "'X11Forwarding no'" in block
    assert "AllowTcpForwarding" not in block

"""The shared console kit (src/aab/console/kit.js) is pinned by hash.

The same file ships byte for byte in bulletproof-agentxdr (src/agentxdr/console/kit.js), whose test
pins the same hash. The broker holds the source of truth: change kit.js here first, copy it into
AgentXDR unchanged, and update KIT_SHA256 in both repos. A copy edited on one side fails that side.
"""

import hashlib
import re
from pathlib import Path

KIT = Path(__file__).resolve().parent.parent / "src" / "aab" / "console" / "kit.js"
KIT_VERSION = "1"
KIT_SHA256 = "1fa33e7017399f3a8cd278b16c734ac8a1b8b91e01d72496afaea25c3a740e58"


def test_kit_matches_its_pinned_hash() -> None:
    assert hashlib.sha256(KIT.read_bytes()).hexdigest() == KIT_SHA256, (
        "kit.js changed: copy it into bulletproof-agentxdr unchanged and update KIT_SHA256 in both repos"
    )


def test_kit_version_is_the_pinned_version() -> None:
    text = KIT.read_text(encoding="utf-8")
    assert re.search(r'const VERSION = "(\d+)";', text).group(1) == KIT_VERSION
    assert f"Bulletproof console kit, version {KIT_VERSION}." in text


def test_kit_names_no_product() -> None:
    # It must stay generic: the same bytes serve both products.
    text = KIT.read_text(encoding="utf-8")
    assert "/v1/" not in text, "endpoint paths belong to each console, not the kit"

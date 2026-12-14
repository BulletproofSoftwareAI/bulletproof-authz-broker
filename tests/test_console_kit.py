"""The shared console kit (src/aab/console/kit.js) is pinned by hash.

The same file ships byte for byte in bulletproof-agentxdr (src/agentxdr/console/kit.js), whose test
pins the same hash. The broker holds the source of truth: change kit.js here first, copy it into
AgentXDR unchanged, and update KIT_SHA256 in both repos. A copy edited on one side fails that side.
"""

import hashlib
import re
import shutil
import subprocess
from pathlib import Path

import pytest

KIT = Path(__file__).resolve().parent.parent / "src" / "aab" / "console" / "kit.js"
KIT_VERSION = "1"
KIT_SHA256 = "339dfdf55ecbf2653de91abd425e40929f9c791745e1dbb914e2cb5f81fa0dd3"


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


def test_kit_behaviour_under_node() -> None:
    """Idle sign-out, sleep and wake, the 0 and default limits, requests and escaping, run for real.

    tests/js/kit_behaviour.js loads kit.js with a fake window and clock (no browser). Skipped only
    when Node is not installed; GitHub's ubuntu runners have it.
    """
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    harness = Path(__file__).resolve().parent / "js" / "kit_behaviour.js"
    r = subprocess.run([node, str(harness), str(KIT)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr or r.stdout
    assert r.stdout.startswith("ok "), r.stdout

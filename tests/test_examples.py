"""The shipped example policy must load (bundle paths aside)."""

from pathlib import Path

import yaml

from aab.policy import parse_policy

ROOT = Path(__file__).resolve().parents[1]


def test_example_policy_parses():
    doc = yaml.safe_load((ROOT / "examples" / "policy.yaml").read_text())
    p = parse_policy(doc)
    assert set(p.agents) == {"research", "writer", "vendor-billing", "partner-analyst"}
    assert p.email.intents["invoice.pay"].capability == "payments.transfer"
    assert p.federation["peers"]["partner"]["trust"] == 0.8

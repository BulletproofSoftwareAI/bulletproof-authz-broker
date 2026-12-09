"""F0.7 single-source policy: strict validation, one versioned document."""

import pytest

from aab.policy import PolicyError, parse_policy


def ok_doc(**agent):
    a = {"identities": ["did:key:zabc"], "grant": {"capabilities": {"db.read": ["get"]}, "ceiling": "internal"}}
    a.update(agent)
    return {"policy_version": "v1", "agents": {"a": a}}


def test_valid_policy_has_digest_and_defaults():
    p = parse_policy(ok_doc())
    assert p.version == "v1"
    assert p.digest.startswith("sha256:")
    assert p.levels == ("public", "internal", "confidential", "restricted")
    assert p.agents["a"].mode == "observe"  # onboarding default: watch first


def test_digest_changes_with_content():
    assert parse_policy(ok_doc()).digest != parse_policy(ok_doc(mode="enforce")).digest


@pytest.mark.parametrize(
    "mutation, message",
    [
        (lambda d: d.update(surprise=1), "unknown key"),
        (lambda d: d["agents"]["a"]["grant"].update(ceiling="secret"), "classification_levels"),
        (lambda d: d["agents"]["a"]["grant"]["capabilities"].update({"*": ["*"]}), "capability pattern"),
        (lambda d: d["agents"]["a"]["grant"].update(budget={"limit": 1.5, "currency": "USD"}), "quoted string"),
        (lambda d: d["agents"]["a"]["grant"].update(reach=["web:*"]), "reach"),
        (lambda d: d["agents"]["a"].update(mode="audit"), "mode"),
        (lambda d: d["agents"]["a"].update(identities=[]), "identities"),
        (lambda d: d["agents"]["a"]["grant"].update(time={"windows": [{"days": ["mon"], "hours": "18:00-08:00"}]}), "start < end"),
        (lambda d: d["agents"]["a"].update(credentials={"db.read": {"ref": "file:///etc/passwd"}}), "credential ref"),
        (lambda d: d["agents"]["a"].update(versions=["md5:abc"]), "sha256"),
    ],
)
def test_invalid_policies_are_refused(mutation, message):
    doc = ok_doc()
    mutation(doc)
    with pytest.raises(PolicyError, match=message):
        parse_policy(doc)


def test_custom_taxonomy():
    doc = ok_doc()
    doc["classification_levels"] = ["open", "sensitive", "secret"]
    doc["agents"]["a"]["grant"]["ceiling"] = "sensitive"
    p = parse_policy(doc)
    assert p.rank("secret") > p.rank("sensitive")

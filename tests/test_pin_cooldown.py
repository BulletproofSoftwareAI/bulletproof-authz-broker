"""scripts/check_pin_cooldown.py: the 14-day dependency cooldown check CI runs. Offline."""

from __future__ import annotations

import datetime as dt
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("check_pin_cooldown", ROOT / "scripts" / "check_pin_cooldown.py")
cooldown = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cooldown)

NOW = dt.datetime(2026, 12, 10, 12, 0, tzinfo=dt.timezone.utc)
H_OLD = "a" * 64
H_NEW = "b" * 64
H_ADDED_LATE = "c" * 64


def iso(days_ago: float) -> str:
    return (NOW - dt.timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


PYPI = {
    ("oldpkg", "1.0"): [{"digests": {"sha256": H_OLD}, "upload_time_iso_8601": iso(30)}],
    ("newpkg", "2.0"): [{"digests": {"sha256": H_NEW}, "upload_time_iso_8601": iso(3)}],
    # A release whose original wheel is old but which gained a wheel two days ago.
    ("mixed", "3.0"): [{"digests": {"sha256": H_OLD}, "upload_time_iso_8601": iso(60)},
                       {"digests": {"sha256": H_ADDED_LATE}, "upload_time_iso_8601": iso(2)}],
    ("edge", "1.0"): [{"digests": {"sha256": H_OLD}, "upload_time_iso_8601": iso(14)}],
    ("old-pkg", "1.0"): [{"digests": {"sha256": H_OLD}, "upload_time_iso_8601": iso(30)}],
}
calls: list[tuple[str, str]] = []


def fake_fetch(name: str, version: str) -> dict:
    calls.append((name, version))
    if (name, version) not in PYPI:
        raise cooldown.CooldownError(f"{name}=={version}: PyPI lookup failed: 404")
    return {"urls": PYPI[(name, version)]}


def write(tmp_path: Path, text: str, name: str = "requirements.txt") -> str:
    p = tmp_path / name
    p.write_text(text)
    return str(p)


def run(tmp_path, text, *extra):
    return cooldown.main([write(tmp_path, text), "--now", NOW.isoformat(), *extra], fetch=fake_fetch)


def test_old_pin_passes(tmp_path, capsys):
    assert run(tmp_path, f"oldpkg==1.0 \\\n    --hash=sha256:{H_OLD}\n    # via x\n") == 0
    assert "1 pins in" in capsys.readouterr().out


def test_young_pin_fails(tmp_path, capsys):
    rc = run(tmp_path, f"oldpkg==1.0 --hash=sha256:{H_OLD}\nnewpkg==2.0 --hash=sha256:{H_NEW}\n")
    out = capsys.readouterr()
    assert rc == 1
    assert "newpkg==2.0" in out.err and "inside the 14-day cooldown" in out.err
    assert "1 failing" in out.out


def test_only_pinned_hashes_count(tmp_path):
    # Pinning only the old wheel ignores the late one; pinning the late one fails.
    assert run(tmp_path, f"mixed==3.0 --hash=sha256:{H_OLD}\n") == 0
    assert run(tmp_path, f"mixed==3.0 --hash=sha256:{H_OLD} --hash=sha256:{H_ADDED_LATE}\n") == 1


def test_unhashed_pin_uses_every_file(tmp_path):
    assert run(tmp_path, "mixed==3.0\n") == 1


def test_hash_not_on_pypi_fails(tmp_path, capsys):
    assert run(tmp_path, f"oldpkg==1.0 --hash=sha256:{'d' * 64}\n") == 1
    assert "pinned hash not on PyPI" in capsys.readouterr().err


def test_exactly_at_cutoff_passes_and_days_is_configurable(tmp_path):
    assert run(tmp_path, "edge==1.0\n") == 0
    assert run(tmp_path, "edge==1.0\n", "--days", "15") == 1


def test_markers_extras_options_and_name_normalisation(tmp_path):
    calls.clear()
    text = ("-c constraints.txt\n"
            "--index-url https://pypi.org/simple\n"
            f"Old_Pkg[extra]==1.0 ; sys_platform != 'win32' \\\n    --hash=sha256:{H_OLD}\n")
    assert run(tmp_path, text) == 0
    assert calls == [("old-pkg", "1.0")]


def test_range_instead_of_pin_is_an_error(tmp_path, capsys):
    assert run(tmp_path, "oldpkg>=1.0\n") == 2
    assert "not an exact '==' pin" in capsys.readouterr().err


def test_lookup_failure_is_an_error(tmp_path):
    assert run(tmp_path, "missing==9.9\n") == 2


def test_pins_across_files_are_merged(tmp_path, capsys):
    a = write(tmp_path, f"oldpkg==1.0 --hash=sha256:{H_OLD}\n", "requirements.txt")
    b = write(tmp_path, f"oldpkg==1.0 --hash=sha256:{H_OLD}\n", "requirements-dev.txt")
    assert cooldown.main([a, b, "--now", NOW.isoformat()], fetch=fake_fetch) == 0
    assert "1 pins in" in capsys.readouterr().out


def test_repo_lockfiles_parse():
    # Every line of the repo's own lockfiles is understood (no network).
    for name in ("requirements.txt", "requirements-dev.txt"):
        pins = cooldown.parse_pins((ROOT / name).read_text(), name)
        assert pins and all(hashes for hashes in pins.values())

#!/usr/bin/env python3
"""Fail when a pinned PyPI dependency is younger than the dependency cooldown.

Usage:
  check_pin_cooldown.py [REQUIREMENTS.txt ...] [--days 14] [--now ISO-8601]

With no files, checks every requirements*.txt in the current directory. For each
"name==version" pin it reads https://pypi.org/pypi/<name>/<version>/json and
takes the upload time of the files the pin's --hash lines allow (every file of
the release when the pin has no hashes). A pin passes when the newest of those
uploads is on or before the cutoff, now minus --days. The cooldown keeps a
hijacked or broken upstream release out of the build until it has been public
long enough to be noticed.

Prints one line per pin, then a summary line. Exit codes: 0 every pin is past
the cooldown; 1 a pin is inside it, or a pinned hash matches no file on PyPI;
2 usage, parse or network error. Standard library only.
"""

from __future__ import annotations

import argparse
import datetime as dt
import glob
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Iterable

DEFAULT_DAYS = 14
PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([A-Za-z0-9._+!-]+)\s*(?:;.*)?$")
HASH = re.compile(r"--hash=sha256:([0-9a-fA-F]{64})")

Fetch = Callable[[str, str], dict]


class CooldownError(Exception):
    """A usage, parse or network problem (exit 2)."""


def normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_time(text: str) -> dt.datetime:
    t = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def logical_lines(text: str) -> Iterable[str]:
    """Requirement lines with backslash continuations joined and comments dropped."""
    buf = ""
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0] if not raw.lstrip().startswith("#") else ""
        line = line.rstrip()
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        if buf.strip():
            yield buf.strip()
        buf = ""
    if buf.strip():
        yield buf.strip()


def parse_pins(text: str, source: str = "<text>") -> dict[tuple[str, str], set[str]]:
    """{(normalised name, version): pinned sha256 digests} for every "==" pin."""
    pins: dict[tuple[str, str], set[str]] = {}
    for line in logical_lines(text):
        if line.startswith("-"):  # -r, -c, --index-url and similar options
            continue
        hashes = {h.lower() for h in HASH.findall(line)}
        spec = HASH.sub("", line).strip()
        m = PIN.match(spec)
        if not m:
            raise CooldownError(f"{source}: not an exact '==' pin: {spec!r}")
        key = (normalise(m.group(1)), m.group(2))
        pins.setdefault(key, set()).update(hashes)
    return pins


def pypi_fetch(name: str, version: str) -> dict:
    url = (f"https://pypi.org/pypi/{urllib.parse.quote(name)}/"
           f"{urllib.parse.quote(version)}/json")
    req = urllib.request.Request(url, headers={"Accept": "application/json",
                                               "User-Agent": "check-pin-cooldown/1"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.load(resp)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
        raise CooldownError(f"{name}=={version}: PyPI lookup failed: {e}") from e


def check(pins: dict[tuple[str, str], set[str]], now: dt.datetime, days: int,
          fetch: Fetch = pypi_fetch) -> tuple[list[str], list[str]]:
    """(report lines, failure lines)."""
    cutoff = now - dt.timedelta(days=days)
    report: list[str] = []
    failures: list[str] = []
    for (name, version), hashes in sorted(pins.items()):
        files = fetch(name, version).get("urls") or []
        if hashes:
            files = [f for f in files if f.get("digests", {}).get("sha256", "").lower() in hashes]
            if len(files) < len(hashes):
                found = {f["digests"]["sha256"].lower() for f in files}
                missing = sorted(hashes - found)
                failures.append(f"{name}=={version}: pinned hash not on PyPI: {missing[0][:16]}...")
                if not files:
                    continue
        if not files:
            failures.append(f"{name}=={version}: no files on PyPI")
            continue
        newest = max(parse_time(f.get("upload_time_iso_8601") or f["upload_time"]) for f in files)
        age = (now - newest).days
        status = "ok" if newest <= cutoff else "COOLDOWN"
        line = f"{status:8} {name}=={version}  uploaded {newest:%Y-%m-%dT%H:%MZ}  age {age}d"
        report.append(line)
        if newest > cutoff:
            failures.append(f"{name}=={version}: uploaded {newest:%Y-%m-%dT%H:%MZ}, "
                            f"{age}d ago, inside the {days}-day cooldown")
    return report, failures


def main(argv: list[str] | None = None, fetch: Fetch = pypi_fetch) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("files", nargs="*", help="requirements files (default: ./requirements*.txt)")
    ap.add_argument("--days", type=int, default=DEFAULT_DAYS, help="cooldown in days (default 14)")
    ap.add_argument("--now", help="ISO-8601 instant to measure from (default: the current time)")
    args = ap.parse_args(argv)
    try:
        if args.days < 1:
            raise CooldownError("--days must be at least 1")
        now = parse_time(args.now) if args.now else dt.datetime.now(dt.timezone.utc)
        files = args.files or sorted(glob.glob("requirements*.txt"))
        if not files:
            raise CooldownError("no requirements*.txt files found")
        pins: dict[tuple[str, str], set[str]] = {}
        for path in files:
            try:
                with open(path, encoding="utf-8") as fh:
                    text = fh.read()
            except OSError as e:
                raise CooldownError(f"{path}: {e}") from e
            for key, hashes in parse_pins(text, path).items():
                pins.setdefault(key, set()).update(hashes)
        report, failures = check(pins, now, args.days, fetch)
    except CooldownError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    for line in report:
        print(line)
    cutoff = now - dt.timedelta(days=args.days)
    if failures:
        for f in failures:
            print(f"FAIL: {f}", file=sys.stderr)
        print(f"{len(pins)} pins in {', '.join(files)}: {len(failures)} failing "
              f"(cutoff {cutoff:%Y-%m-%dT%H:%MZ}, {args.days}-day cooldown)")
        return 1
    print(f"{len(pins)} pins in {', '.join(files)}, all uploaded <= cutoff "
          f"{cutoff:%Y-%m-%dT%H:%MZ} ({args.days}-day cooldown)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

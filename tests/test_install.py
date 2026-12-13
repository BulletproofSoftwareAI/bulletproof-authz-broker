"""The standalone install: install.sh, compose.yaml, the Dockerfile and the entrypoint agree.

The end-to-end run (install, /v1/decide, re-run, uninstall, reinstall, purge) is
scripts/install_smoke.sh, which CI's install-standalone job runs on a clean runner.
These checks catch drift between the files without Docker.
"""

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from aab import __version__

ROOT = Path(__file__).resolve().parents[1]
INSTALL = ROOT / "install.sh"
COMPOSE = ROOT / "compose.yaml"
DOCKERFILE = ROOT / "Dockerfile"
ENTRYPOINT = ROOT / "docker" / "entrypoint.sh"


def test_install_embeds_exactly_the_repo_compose_file():
    script = INSTALL.read_text()
    embedded = script.split("cat > compose.yaml <<'COMPOSE'\n", 1)[1].split("\nCOMPOSE\n", 1)[0] + "\n"
    assert embedded == COMPOSE.read_text()


def test_install_and_compose_pin_the_package_version():
    assert re.search(r"^VERSION=(\S+)$", INSTALL.read_text(), re.M).group(1) == __version__
    image = f"ghcr.io/bulletproofsoftwareai/bulletproof-authz-broker:{__version__}"
    assert f"${{AAB_IMAGE:-{image}}}" in COMPOSE.read_text()


def test_compose_publishes_on_loopback_by_default_and_drops_privileges():
    compose = COMPOSE.read_text()
    assert '"${AAB_BIND:-127.0.0.1}:${AAB_PORT:-8440}:8440"' in compose
    assert "read_only: true" in compose and "cap_drop: [ALL]" in compose and "no-new-privileges:true" in compose
    # One named volume holds the node key, policy, tokens and ledger.
    assert "- aab-data:/var/lib/aab" in compose and re.search(r"^volumes:\n  aab-data:$", compose, re.M)
    # No credential is ever set in the compose file itself.
    assert "AAB_SIEM_TOKEN: ${AAB_SIEM_TOKEN:-}" in compose
    for line in compose.splitlines():
        if re.match(r"^\s+\w*(TOKEN|SECRET|PASSWORD|KEY)\w*:", line):
            assert re.match(r"^\s+\w+: \$\{\w+:-\}$", line), f"credential set in compose.yaml: {line.strip()}"


def test_image_is_pinned_non_root_and_health_checked():
    dockerfile = DOCKERFILE.read_text()
    assert re.search(r"^ARG BASE=python:\S+-slim\S*@sha256:[0-9a-f]{64}$", dockerfile, re.M)
    assert re.search(r"^USER aab$", dockerfile, re.M)
    assert "--uid 10001" in dockerfile
    assert "--require-hashes" in dockerfile
    assert re.search(r"^HEALTHCHECK .*\n\s+CMD .*http://127\.0\.0\.1:8440/health", dockerfile, re.M)
    assert 'ENTRYPOINT ["/usr/local/bin/aab-entrypoint"]' in dockerfile


def test_image_default_layout_matches_the_entrypoint():
    dockerfile = DOCKERFILE.read_text()
    for var, path in (
        ("AAB_DATA_DIR", "/var/lib/aab"),
        ("AAB_SIGNING_KEY", "/var/lib/aab/node/node.pem"),
        ("AAB_POLICY", "/var/lib/aab/node/policy.yaml"),
        ("AAB_TOKENS_FILE", "/var/lib/aab/node/tokens.yaml"),
        # Unchanged from earlier images, so a deployment relying on it keeps its ledger.
        ("AAB_LEDGER_PATH", "/var/lib/aab/ledger.db"),
    ):
        assert re.search(rf"^\s+{var}={re.escape(path)}( \\)?$", dockerfile, re.M), var
    entry = ENTRYPOINT.read_text()
    assert 'NODE=$DATA/node' in entry and '"$NODE/node.pem"' in entry


def test_scripts_are_posix_sh_and_executable():
    for script in (INSTALL, ENTRYPOINT, ROOT / "scripts" / "install_smoke.sh"):
        assert script.read_text().startswith("#!/bin/sh\n"), script
        assert os.access(script, os.X_OK), f"{script} is not executable"
        assert subprocess.run(["sh", "-n", str(script)]).returncode == 0, script


@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="shellcheck not installed")
def test_scripts_pass_shellcheck():
    scripts = [str(INSTALL), str(ENTRYPOINT), str(ROOT / "scripts" / "install_smoke.sh")]
    result = subprocess.run(["shellcheck", "-s", "sh", *scripts], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout


def _install(*args, env_extra=None, tmp_path=None):
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path)}
    env.update(env_extra or {})
    return subprocess.run(["sh", str(INSTALL), *args], capture_output=True, text=True, env=env, cwd=tmp_path)


@pytest.mark.parametrize(
    "args, message",
    [
        (["--purge"], "--purge only goes with --uninstall"),
        (["--uninstall", "--build"], "--uninstall does not take --build or --tokens-out"),
        (["--bogus"], "unknown option: --bogus"),
        (["--tokens-out"], "--tokens-out needs a file name"),
    ],
)
def test_install_rejects_bad_arguments_before_touching_docker(tmp_path, args, message):
    result = _install(*args, tmp_path=tmp_path)
    assert result.returncode == 1 and message in result.stderr


@pytest.mark.parametrize("args", [["--uninstall", "--purge"], ["--uninstall"], []])
def test_a_different_aab_project_cannot_touch_an_existing_install(tmp_path, args):
    """Regression: an AAB_PROJECT left in the environment must not purge another install.

    The install directory records its project in .env; a run naming another project is
    refused before docker is ever called, and nothing in the directory changes.
    """
    home = tmp_path / "install-a"
    home.mkdir()
    compose = COMPOSE.read_text()
    dotenv = "AAB_IMAGE=example:1\nAAB_PORT=8440\nAAB_BIND=127.0.0.1\nCOMPOSE_PROJECT_NAME=install-a\n"
    (home / "compose.yaml").write_text(compose)
    (home / ".env").write_text(dotenv)
    # A docker that records every call: the refusal must come before the first one.
    bindir = tmp_path / "bin"
    bindir.mkdir()
    calls = tmp_path / "docker-calls.log"
    fake = bindir / "docker"
    fake.write_text(f'#!/bin/sh\necho "$*" >> "{calls}"\nexit 0\n')
    fake.chmod(0o755)
    for tool in ("sed", "tail", "dirname", "head", "grep", "curl"):
        if shutil.which(tool):
            (bindir / tool).symlink_to(shutil.which(tool))
    env = {"PATH": str(bindir), "HOME": str(tmp_path), "AAB_HOME": str(home), "AAB_PROJECT": "install-b"}
    result = subprocess.run([shutil.which("sh"), str(INSTALL), *args], capture_output=True, text=True, env=env, cwd=tmp_path)
    assert result.returncode == 1, result.stdout + result.stderr
    assert "is the install of compose project 'install-a'" in result.stderr
    assert "install-a_aab-data" in result.stderr and "AAB_PROJECT=install-b" in result.stderr
    assert not calls.exists(), calls.read_text()
    assert (home / "compose.yaml").read_text() == compose and (home / ".env").read_text() == dotenv


@pytest.mark.parametrize("args", [["--uninstall", "--purge"], ["--uninstall"]])
@pytest.mark.parametrize("dotenv", [None, "AAB_PORT=8440\n"])
@pytest.mark.parametrize("project", [None, "install-b"])
def test_uninstall_refuses_when_the_install_does_not_record_its_project(tmp_path, args, dotenv, project):
    """Regression: with no saved project, neither AAB_PROJECT nor the default may be purged."""
    home = tmp_path / "install-a"
    home.mkdir()
    (home / "compose.yaml").write_text(COMPOSE.read_text())
    if dotenv is not None:
        (home / ".env").write_text(dotenv)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    calls = tmp_path / "docker-calls.log"
    fake = bindir / "docker"
    fake.write_text(f'#!/bin/sh\necho "$*" >> "{calls}"\nexit 0\n')
    fake.chmod(0o755)
    for tool in ("sed", "tail", "dirname", "head", "grep"):
        (bindir / tool).symlink_to(shutil.which(tool))
    env = {"PATH": str(bindir), "HOME": str(tmp_path), "AAB_HOME": str(home)}
    if project:
        env["AAB_PROJECT"] = project
    result = subprocess.run([shutil.which("sh"), str(INSTALL), *args], capture_output=True, text=True, env=env, cwd=tmp_path)
    assert result.returncode == 1, result.stdout + result.stderr
    assert "does not record which compose project this install is" in result.stderr
    assert not calls.exists(), calls.read_text()
    assert (home / "compose.yaml").exists()


def test_the_saved_aab_project_passes_the_guard(tmp_path):
    """The same project as the one saved (explicit or from .env) goes on to docker."""
    home = tmp_path / "install-a"
    home.mkdir()
    (home / "compose.yaml").write_text(COMPOSE.read_text())
    (home / ".env").write_text("COMPOSE_PROJECT_NAME=install-a\n")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for tool in ("sed", "tail", "dirname"):
        (bindir / tool).symlink_to(shutil.which(tool))
    for extra in ({"AAB_PROJECT": "install-a"}, {}):
        env = {"PATH": str(bindir), "HOME": str(tmp_path), "AAB_HOME": str(home), **extra}
        result = subprocess.run([shutil.which("sh"), str(INSTALL), "--uninstall"], capture_output=True, text=True, env=env, cwd=tmp_path)
        # With no docker on PATH, getting as far as the docker check proves the guard let it pass.
        assert result.returncode == 1 and "docker is not installed" in result.stderr, result.stderr


@pytest.mark.parametrize(
    "env, message",
    [
        ({"AAB_PORT": "84x0"}, "AAB_PORT must be a port number"),
        ({"AAB_PORT": "70000"}, "AAB_PORT must be between 1 and 65535"),
        ({"AAB_BIND": "0.0.0.0; rm"}, "AAB_BIND must be an IPv4 address"),
        ({"AAB_PROJECT": "Bad Name"}, "AAB_PROJECT must start with a lowercase letter or digit"),
        ({"AAB_PROJECT": "bad/name"}, "AAB_PROJECT may hold only"),
    ],
)
def test_install_validates_settings_before_touching_docker(tmp_path, env, message):
    result = _install(env_extra=env, tmp_path=tmp_path)
    assert result.returncode == 1 and message in result.stderr
    assert not (tmp_path / "authz-broker").exists()


def test_install_help_exits_zero(tmp_path):
    result = _install("--help", tmp_path=tmp_path)
    assert result.returncode == 0 and "--uninstall [--purge]" in result.stdout


def test_install_reports_a_missing_docker(tmp_path):
    # A PATH holding only the tools the script itself needs before its docker check.
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for tool in ("sed", "tail", "dirname"):
        (bindir / tool).symlink_to(shutil.which(tool))
    env = {"PATH": str(bindir), "HOME": str(tmp_path)}
    result = subprocess.run([shutil.which("sh"), str(INSTALL)], capture_output=True, text=True, env=env, cwd=tmp_path)
    assert result.returncode == 1 and "docker is not installed" in result.stderr


# --- the release image's signature is checked before it runs ---------------------------

RELEASE_REPO = "ghcr.io/bulletproofsoftwareai/bulletproof-authz-broker"
DIGEST = "sha256:" + "ab" * 32
OTHER_DIGEST = "sha256:" + "cd" * 32


def _world(tmp_path, *, cosign="ok", repo_digests=(f"{RELEASE_REPO}@{DIGEST}",), pull_ok=True):
    """A PATH with recording fakes for docker, cosign and curl; returns (env, calls, home).

    The fake docker answers what install.sh asks: the daemon is up, nothing runs yet, a pull
    succeeds (or not), `image inspect` lists ``repo_digests``, and the first-run-tokens exec
    exits 3 (an existing node), so the run ends without printing tokens. The fake curl says
    the port is free and /health answers. ``cosign`` is "ok", "fail" or None (not installed).
    """
    bindir = tmp_path / "bin"
    bindir.mkdir()
    calls = tmp_path / "calls.log"
    digests = "".join(d + "\\n" for d in repo_digests)
    (bindir / "docker").write_text(f"""#!/bin/sh
echo "docker $*" >> "{calls}"
case "$*" in
  "compose version"|info*) exit 0 ;;
  ps*) exit 0 ;;
  pull*) {"exit 0" if pull_ok else 'echo "manifest unknown" >&2; exit 1'} ;;
  "image inspect --format"*) printf '{digests}' ; exit 0 ;;
  "image inspect"*) exit 1 ;;
  *" exec -T authz-broker aab-entrypoint first-run-tokens") exit 3 ;;
  *) exit 0 ;;
esac
""")
    (bindir / "curl").write_text("""#!/bin/sh
case "$*" in
  */health*) printf '{"service":"aab","node_id":"n1","version":"0.3.0"}'; exit 0 ;;
  *) exit 7 ;;
esac
""")
    if cosign is not None:
        (bindir / "cosign").write_text(f"""#!/bin/sh
echo "cosign $*" >> "{calls}"
{"exit 0" if cosign == "ok" else 'echo "Error: no matching signatures: certificate identity mismatch" >&2; exit 1'}
""")
    for fake in bindir.iterdir():
        fake.chmod(0o755)
    for tool in ("sed", "tail", "dirname", "head", "grep", "sort", "wc", "tr", "mkdir", "cat", "mv", "sleep"):
        if shutil.which(tool):
            (bindir / tool).symlink_to(shutil.which(tool))
    home = tmp_path / "authz-broker"
    env = {"PATH": str(bindir), "HOME": str(tmp_path), "AAB_HOME": str(home)}
    return env, calls, home


def _run(env, tmp_path, *args):
    return subprocess.run([shutil.which("sh"), str(INSTALL), *args], capture_output=True, text=True, env=env, cwd=tmp_path)


def _calls(calls):
    return calls.read_text().splitlines() if calls.exists() else []


def test_a_verified_release_image_runs_by_its_digest(tmp_path):
    env, calls, home = _world(tmp_path)
    result = _run(env, tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    log = _calls(calls)
    verify = [c for c in log if c.startswith("cosign verify")]
    assert verify == [
        f"cosign verify {RELEASE_REPO}@{DIGEST} "
        r"--certificate-identity-regexp ^https://github\.com/BulletproofSoftwareAI/\.github/\.github/workflows/tool-release\.yml@ "
        "--certificate-oidc-issuer https://token.actions.githubusercontent.com "
        "--certificate-github-workflow-repository BulletproofSoftwareAI/bulletproof-authz-broker"
    ]
    # Verified after the pull and before anything starts; compose then runs that exact digest.
    pull = next(i for i, c in enumerate(log) if c.startswith("docker pull"))
    check = next(i for i, c in enumerate(log) if c.startswith("cosign verify"))
    up = next(i for i, c in enumerate(log) if " up -d" in c)
    assert pull < check < up
    assert f"AAB_IMAGE={RELEASE_REPO}:{__version__}@{DIGEST}" in (home / ".env").read_text().splitlines()
    assert "Signature OK" in result.stdout


def test_a_signature_that_does_not_verify_stops_the_install(tmp_path):
    env, calls, home = _world(tmp_path, cosign="fail")
    result = _run(env, tmp_path)
    assert result.returncode == 1
    assert "does not verify as a BulletproofSoftwareAI/bulletproof-authz-broker release" in result.stderr
    assert "no matching signatures" in result.stderr and "nothing was started" in result.stderr
    assert not any(" up -d" in c for c in _calls(calls)) and not home.exists()


def test_without_cosign_the_install_stops_and_names_the_ways_on(tmp_path):
    env, calls, home = _world(tmp_path, cosign=None)
    result = _run(env, tmp_path)
    assert result.returncode == 1
    for way in ("cosign is not installed", "--build", "AAB_SKIP_VERIFY=1", "nothing was started"):
        assert way in result.stderr
    assert not any(" up -d" in c for c in _calls(calls)) and not home.exists()


@pytest.mark.parametrize("repo_digests", [(), ("example.com/other@" + DIGEST,),
                                          (f"{RELEASE_REPO}@{DIGEST}", f"{RELEASE_REPO}@{OTHER_DIGEST}")])
def test_an_image_whose_digest_cannot_be_pinned_stops_the_install(tmp_path, repo_digests):
    env, calls, home = _world(tmp_path, repo_digests=repo_digests)
    result = _run(env, tmp_path)
    assert result.returncode == 1
    assert "nothing was started" in result.stderr or "more than one registry digest" in result.stderr
    assert not any(c.startswith("cosign") for c in _calls(calls)) and not home.exists()


def test_skip_verify_runs_the_tag_unchecked_and_says_so(tmp_path):
    env, calls, home = _world(tmp_path, cosign=None)
    result = _run({**env, "AAB_SKIP_VERIFY": "1"}, tmp_path)
    assert result.returncode == 0, result.stderr
    assert "NOT checking the signature" in result.stdout
    assert f"AAB_IMAGE={RELEASE_REPO}:{__version__}" in (home / ".env").read_text().splitlines()


def test_an_image_named_by_aab_image_is_run_as_given(tmp_path):
    env, calls, home = _world(tmp_path)
    result = _run({**env, "AAB_IMAGE": "example.com/my-broker:dev"}, tmp_path)
    assert result.returncode == 0, result.stderr
    assert "without a signature check" in result.stdout
    assert not any(c.startswith("cosign") for c in _calls(calls))
    assert "AAB_IMAGE=example.com/my-broker:dev" in (home / ".env").read_text().splitlines()


def test_a_build_from_the_checkout_needs_no_signature(tmp_path):
    env, calls, home = _world(tmp_path, cosign=None)
    result = _run(env, tmp_path, "--build")
    assert result.returncode == 0, result.stderr
    assert any(c.startswith("docker build") for c in _calls(calls))
    assert not any(c.startswith("cosign") or c.startswith("docker pull") for c in _calls(calls))

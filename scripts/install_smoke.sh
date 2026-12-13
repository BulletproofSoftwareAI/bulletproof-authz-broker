#!/bin/sh
# End-to-end check of the one-command install, with no other Bulletproof tool present.
# CI runs it on a clean runner (job install-standalone); it runs the same way locally:
#
#   AAB_HOME=/tmp/aab-smoke AAB_PROJECT=aab-smoke AAB_PORT=18440 sh scripts/install_smoke.sh
#
# It builds the image from this checkout, installs, asks /v1/decide, re-runs the install,
# uninstalls (the data volume must survive), reinstalls (the same node must come back)
# and purges (nothing may be left). Tokens are read from a 0600 file and sent from a
# header file: never on a command line, never printed. Needs docker, curl and python3.
# AAB_SMOKE_EXPECT_CLEAN=1 also asserts that no other container exists on the machine.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
: "${AAB_HOME:?set AAB_HOME to a throwaway directory}"
: "${AAB_PROJECT:?set AAB_PROJECT to a throwaway compose project name}"
export AAB_HOME AAB_PROJECT
PORT=${AAB_PORT:-8440}
URL=http://127.0.0.1:$PORT
VOLUME=${AAB_PROJECT}_aab-data
NETWORK=${AAB_PROJECT}_default
WORK=$(mktemp -d)
TOKENS=$WORK/tokens.json
HEADER=$WORK/pep.header
BODY=$WORK/decide.json
OUT=$WORK/response.json
PURGED=0

fail() {
  printf 'FAIL %s\n' "$*" >&2
  exit 1
}
pass() { printf 'ok   %s\n' "$*"; }

cleanup() {
  rc=$?
  if [ "$PURGED" = 0 ] && [ -f "$AAB_HOME/compose.yaml" ]; then
    if [ "$rc" != 0 ]; then
      dcx logs --tail 80 >&2 || true
    fi
    sh "$ROOT/install.sh" --uninstall --purge >/dev/null 2>&1 || true
  fi
  rm -f "$TOKENS" "$HEADER" "$BODY" "$OUT"
  rmdir "$WORK" 2>/dev/null || true
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

project_containers() { docker ps -aq --filter "label=com.docker.compose.project=$AAB_PROJECT"; }
dcx() { docker compose --project-directory "$AAB_HOME" -f "$AAB_HOME/compose.yaml" -p "$AAB_PROJECT" "$@"; }
health_field() {
  curl -fsS "$URL/health" |
    python3 -c 'import functools,json,sys; print(functools.reduce(lambda v, k: v[k], sys.argv[1].split("."), json.load(sys.stdin)))' "$1"
}
decide_status() { curl -sS -o "$OUT" -w '%{http_code}' -X POST "$URL/v1/decide" -H 'Content-Type: application/json' "$@" --data-binary "@$BODY"; }

cat > "$BODY" <<'JSON'
{"principal": {"agent_class": "smoke", "agent_version": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
               "agent_instance": "smoke-1", "identity": {"scheme": "did", "subject": "did:key:z6MkSmokeTest", "proof": "not-a-valid-proof"}},
 "action": {"capability": "a2a.invoke", "verb": "invoke"},
 "resource": {"id": "smoke/1", "classification": "internal"},
 "context": {"reach": "internal"},
 "surface": "a2a"}
JSON

[ ! -e "$AAB_HOME" ] || fail "AAB_HOME $AAB_HOME already exists; use a fresh directory"
[ -z "$(project_containers)" ] || fail "compose project $AAB_PROJECT already has containers"
if [ "${AAB_SMOKE_EXPECT_CLEAN:-0}" = 1 ]; then
  [ -z "$(docker ps -aq)" ] || fail "the machine is not clean: other containers exist"
  pass "clean machine: no containers before the install"
fi

# 0. Refusals that must happen before anything is pulled, built or written.
python3 -m http.server --bind 127.0.0.1 "$PORT" >/dev/null 2>&1 &
squatter=$!
i=0
until curl -s -o /dev/null --max-time 1 "$URL/"; do
  i=$((i + 1))
  [ "$i" -lt 30 ] || fail "could not start the stand-in listener on port $PORT"
  sleep 1
done
set +e
err=$(sh "$ROOT/install.sh" --build 2>&1 >/dev/null)
rc=$?
set -e
kill "$squatter"
wait "$squatter" 2>/dev/null || true
[ "$rc" = 1 ] || fail "install over a busy port exited $rc, want 1"
case $err in *"something else already answers on $URL"*) ;; *) fail "busy port: unexpected message: $err" ;; esac
[ ! -e "$AAB_HOME" ] || fail "install over a busy port wrote $AAB_HOME"
pass "refuses a port something else answers on, before building or writing anything"
set +e
err=$(AAB_IMAGE=bulletproof-authz-broker-smoke-absent:none sh "$ROOT/install.sh" 2>&1 >/dev/null)
rc=$?
set -e
[ "$rc" = 1 ] || fail "install of a missing image exited $rc, want 1"
case $err in *"could not pull bulletproof-authz-broker-smoke-absent:none"*) ;; *) fail "missing image: unexpected message: $err" ;; esac
[ ! -e "$AAB_HOME" ] || fail "install of a missing image wrote $AAB_HOME"
pass "refuses an image it cannot get, before writing anything"
mkdir -p "$AAB_HOME"
printf 'services: {}\n' > "$AAB_HOME/compose.yaml"
set +e
err=$(sh "$ROOT/install.sh" --build 2>&1 >/dev/null)
rc=$?
uerr=$(sh "$ROOT/install.sh" --uninstall --purge 2>&1 >/dev/null)
urc=$?
set -e
if [ "$rc" != 1 ] || [ "$urc" != 1 ]; then
  fail "a foreign compose.yaml was not refused (install $rc, purge $urc)"
fi
case $err$uerr in *"was not written by this installer"*) ;; *) fail "foreign compose.yaml: unexpected message: $err $uerr" ;; esac
[ "$(cat "$AAB_HOME/compose.yaml")" = 'services: {}' ] || fail "the foreign compose.yaml was changed"
rm -f "$AAB_HOME/compose.yaml"
rmdir "$AAB_HOME"
pass "leaves a compose.yaml it did not write alone (install and purge)"

# 1. First install, from this checkout.
sh "$ROOT/install.sh" --build --tokens-out "$TOKENS"
[ -s "$TOKENS" ] || fail "no tokens file"
mode=$(python3 -c 'import os,stat,sys; print(oct(stat.S_IMODE(os.stat(sys.argv[1]).st_mode)))' "$TOKENS")
[ "$mode" = 0o600 ] || fail "tokens file mode is $mode, want 0o600"
pass "install: tokens handed over in a 0600 file"
python3 -c 'import json,sys; t=json.load(open(sys.argv[1]))["tokens"]; assert set(t) == {"pep","operator","approver"} and all(len(v) > 20 for v in t.values())' "$TOKENS" \
  || fail "tokens file lacks the pep, operator and approver tokens"
python3 -c 'import json,sys; print("Authorization: Bearer " + json.load(open(sys.argv[1]))["tokens"]["pep"])' "$TOKENS" > "$HEADER"
chmod 600 "$HEADER"

[ "$(health_field service)" = aab ] || fail "/health does not name the aab service"
node1=$(health_field node_id)
case $node1 in did:key:z*) ;; *) fail "unexpected node id $node1" ;; esac
pass "health: node $node1"
[ "$(project_containers | wc -l | tr -d ' ')" = 1 ] || fail "expected exactly one container in project $AAB_PROJECT"
if [ "${AAB_SMOKE_EXPECT_CLEAN:-0}" = 1 ]; then
  [ "$(docker ps -aq | wc -l | tr -d ' ')" = 1 ] || fail "zero siblings: something besides the broker is running"
  pass "zero siblings: the broker is the only container"
fi
bind=$(docker port "$(project_containers)" 8440/tcp)
[ "$bind" = "127.0.0.1:$PORT" ] || fail "published on $bind, want 127.0.0.1:$PORT only"
pass "published on loopback only ($bind)"
user=$(docker inspect --format '{{.Config.User}}' "$(project_containers)")
[ "$user" = aab ] || fail "container user is '$user', want aab"
ro=$(docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' "$(project_containers)")
[ "$ro" = true ] || fail "root filesystem is not read-only"
pass "runs as $user with a read-only root filesystem"

# 2. /v1/decide answers: unauthenticated callers are refused, a PEP gets a signed decision.
code=$(decide_status)
[ "$code" = 401 ] || fail "/v1/decide without a token answered $code, want 401"
pass "/v1/decide without a token: 401"
code=$(decide_status -H "@$HEADER")
[ "$code" = 200 ] || fail "/v1/decide with the pep token answered $code, want 200"
python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
assert d["decision"] == "deny", d
assert d.get("decision_id") and d.get("signature"), d
print("ok   /v1/decide: %s (%s), %s" % (d["decision"], d.get("reason"), d["decision_id"]))
' "$OUT" || fail "/v1/decide did not return a signed deny for an unenrolled agent"
seq1=$(health_field ledger.seq)
[ "$seq1" -ge 1 ] || fail "the decision was not written to the ledger"
pass "ledger holds $seq1 record(s)"
set +e
dcx exec -T authz-broker aab-entrypoint first-run-tokens >/dev/null 2>&1
rc=$?
set -e
[ "$rc" = 3 ] || fail "first-run tokens are still in the container after the install (exit $rc)"
pass "first-run tokens deleted from the container"

# The next step install.sh prints: enroll an agent class in the container, restart.
policy1=$(health_field policy_version)
agent_did=$(dcx exec -T authz-broker aab-entrypoint keygen /tmp/smoke-agent.pem |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["did"])')
dcx exec -T authz-broker aab-entrypoint enroll smoke --identity "$agent_did" >/dev/null
dcx restart authz-broker
i=0
until health_field policy_version >/dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -lt 60 ] || fail "the broker did not come back after the restart"
  sleep 1
done
policy2=$(health_field policy_version)
[ "$policy2" != "$policy1" ] || fail "enrolling did not change the policy version ($policy1)"
pass "next step works: enrolled 'smoke' in observe mode, policy $policy1 -> $policy2"

# 3. Idempotent: a second run, this time without --build (pull, else the image already
#    here, else a build from this checkout), keeps the node and hands out no new tokens.
out=$(sh "$ROOT/install.sh" --tokens-out "$WORK/second-tokens.json")
printf '%s\n' "$out"
printf '%s\n' "$out" | grep -q 'Existing node' || fail "second run did not report the existing node"
[ ! -e "$WORK/second-tokens.json" ] || fail "second run wrote new tokens"
[ "$(health_field node_id)" = "$node1" ] || fail "second run changed the node id"
pass "re-run: same node, no new tokens"
# When the release image could be pulled, it ran only after its signature verified, by digest.
case $out in
  *"building from this checkout instead"*) pass "re-run: release image not published yet; built from this checkout" ;;
  *)
    printf '%s\n' "$out" | grep -q 'Signature OK' || fail "the pulled release image ran without a signature check"
    grep -q '^AAB_IMAGE=ghcr.io/bulletproofsoftwareai/bulletproof-authz-broker:[^@]*@sha256:[0-9a-f]\{64\}$' "$AAB_HOME/.env" ||
      fail "the verified release image is not pinned by digest in .env"
    pass "re-run: release image signature verified, running it by digest"
    ;;
esac

# 3b. Another project name for this install directory is refused, so a stray AAB_PROJECT
#     cannot purge this install's data or re-point the directory.
for args in "--uninstall --purge" "--uninstall" ""; do
  set +e
  # shellcheck disable=SC2086 # $args is a word list on purpose
  err=$(AAB_PROJECT="$AAB_PROJECT-other" sh "$ROOT/install.sh" $args 2>&1 >/dev/null)
  rc=$?
  set -e
  [ "$rc" = 1 ] || fail "'install.sh $args' with another AAB_PROJECT exited $rc, want 1"
  case $err in *"is the install of compose project '$AAB_PROJECT'"*) ;; *) fail "another AAB_PROJECT: unexpected message: $err" ;; esac
done
[ "$(project_containers | wc -l | tr -d ' ')" = 1 ] || fail "a refused run changed the containers"
docker volume inspect "$VOLUME" >/dev/null 2>&1 || fail "a refused run deleted the data volume"
[ "$(health_field node_id)" = "$node1" ] || fail "a refused run changed the node"
pass "another AAB_PROJECT is refused for this install (purge, uninstall, install); nothing changed"

# 4. Uninstall keeps the data volume.
sh "$ROOT/install.sh" --uninstall
[ -z "$(project_containers)" ] || fail "uninstall left containers"
docker volume inspect "$VOLUME" >/dev/null 2>&1 || fail "uninstall deleted the data volume"
pass "uninstall: containers gone, volume $VOLUME kept"

# 5. Reinstall brings the same node, ledger and tokens back.
sh "$ROOT/install.sh" --build
[ "$(health_field node_id)" = "$node1" ] || fail "reinstall created a different node"
[ "$(health_field ledger.seq)" -ge "$seq1" ] || fail "reinstall lost ledger records"
code=$(decide_status -H "@$HEADER")
[ "$code" = 200 ] || fail "after reinstall the pep token got $code"
pass "reinstall: same node, ledger kept, pep token still valid"

# 6. Purge leaves nothing behind.
image=$(dcx config --images | head -n 1)
sh "$ROOT/install.sh" --uninstall --purge
PURGED=1
[ -z "$(project_containers)" ] || fail "purge left containers"
! docker volume inspect "$VOLUME" >/dev/null 2>&1 || fail "purge kept the data volume"
! docker network inspect "$NETWORK" >/dev/null 2>&1 || fail "purge kept the network"
! docker image inspect "$image" >/dev/null 2>&1 || fail "purge kept the image $image"
[ ! -e "$AAB_HOME" ] || fail "purge left $AAB_HOME"
pass "purge: no container, volume, network, image or files left"
sh "$ROOT/install.sh" --uninstall | grep -q 'Nothing is installed' || fail "uninstall after purge is not a no-op"
pass "uninstall after purge: nothing to do"
printf 'PASS install smoke test\n'

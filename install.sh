#!/bin/sh
# Agent Authorization Broker: one-command install.
#
#   sh install.sh                      install (or upgrade in place), start, wait for health
#   sh install.sh --build              build the image from this checkout instead of pulling it
#   sh install.sh --tokens-out FILE    first install only: write the tokens to FILE (mode 0600)
#                                      instead of printing them
#   sh install.sh --uninstall          stop and remove the broker; KEEP its data volume
#   sh install.sh --uninstall --purge  also delete the data volume (node key, tokens, ledger),
#                                      the image and the files in $AAB_HOME
#
# Settings, from the environment. Each run writes them to $AAB_HOME/.env, so plain
# `docker compose` commands there use the same ones; the next run reads back the port,
# address and project, but picks the image afresh (so a re-run upgrades it):
#   AAB_HOME     directory for compose.yaml and .env     (default: ~/authz-broker)
#   AAB_PORT     host port                               (default: 8440)
#   AAB_BIND     host IPv4 address to publish on         (default: 127.0.0.1)
#   AAB_PROJECT  compose project name                    (default: authz-broker; fixed once
#                installed: a different value for the same AAB_HOME is refused)
#   AAB_IMAGE    image to run, or to build with --build  (default: the release image
#                of this version; from a checkout, built locally if it cannot be pulled).
#                An image named here is run as given: its signature is not checked.
#   AAB_SKIP_VERIFY=1  run the pulled release image without checking its signature
#                (not recommended; the run says so)
#
# The release image is pulled, then its digest is checked with cosign against the
# signature this repository's release workflow made, and the broker runs that exact
# digest. A signature that does not verify stops the install. Without cosign the install
# stops too, naming the three ways on: install cosign, --build, or AAB_SKIP_VERIFY=1.
#
# The node's key, starter policy and tokens are created inside the container on its
# first start; no credential is ever passed on a command line. Re-running keeps the
# node, its tokens and its ledger. Needs Docker with the compose plugin, curl, and cosign
# (https://docs.sigstore.dev/cosign/system_config/installation/) unless --build is used.
set -eu

VERSION=0.3.0
REGISTRY_IMAGE=ghcr.io/bulletproofsoftwareai/bulletproof-authz-broker:$VERSION
LOCAL_IMAGE=bulletproof-authz-broker:$VERSION-local
SERVICE=authz-broker
HEALTH_TIMEOUT_S=90
# Who signs the release image: the organisation's shared release workflow
# (BulletproofSoftwareAI/.github, tool-release.yml), run for THIS repository. That workflow
# signs every Bulletproof tool with the same identity, so the repository check is what
# stops another tool's signed image from passing as this one.
SIGNER_IDENTITY_REGEXP='^https://github\.com/BulletproofSoftwareAI/\.github/\.github/workflows/tool-release\.yml@'
SIGNER_ISSUER=https://token.actions.githubusercontent.com
SIGNER_REPOSITORY=BulletproofSoftwareAI/bulletproof-authz-broker

die() {
  printf 'install.sh: %s\n' "$*" >&2
  exit 1
}
say() { printf '%s\n' "$*"; }

usage() {
  cat <<'USAGE'
Usage: sh install.sh [--build] [--tokens-out FILE]
       sh install.sh --uninstall [--purge]

  --build            build the image from this checkout instead of pulling it
  --tokens-out FILE  on first install, write the first-run tokens to FILE (0600)
  --uninstall        remove the broker's container and network; keep its data volume
  --purge            with --uninstall: also delete the data volume, image and files

Environment: AAB_HOME (~/authz-broker), AAB_PORT (8440), AAB_BIND (127.0.0.1),
             AAB_PROJECT (authz-broker), AAB_IMAGE (the release image),
             AAB_SKIP_VERIFY=1 (do not check the release image's signature).

The release image's signature is checked with cosign before it runs.
USAGE
}

BUILD=0
UNINSTALL=0
PURGE=0
TOKENS_OUT=
while [ $# -gt 0 ]; do
  case $1 in
    --build) BUILD=1 ;;
    --uninstall) UNINSTALL=1 ;;
    --purge) PURGE=1 ;;
    --tokens-out)
      [ $# -ge 2 ] || die "--tokens-out needs a file name"
      TOKENS_OUT=$2
      shift
      ;;
    --tokens-out=*) TOKENS_OUT=${1#*=} ;;
    -h | --help)
      usage
      exit 0
      ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
  shift
done
[ "$PURGE" = 0 ] || [ "$UNINSTALL" = 1 ] || die "--purge only goes with --uninstall"
if [ "$UNINSTALL" = 1 ] && { [ "$BUILD" = 1 ] || [ -n "$TOKENS_OUT" ]; }; then
  die "--uninstall does not take --build or --tokens-out"
fi

# Where install.sh lives: a checkout of this repository can build the image itself.
case $0 in
  */*) SRC_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd) ;;
  *) SRC_DIR=$(pwd) ;;
esac
is_checkout() {
  [ -f "$SRC_DIR/Dockerfile" ] && [ -f "$SRC_DIR/docker/entrypoint.sh" ] && [ -f "$SRC_DIR/src/aab/__init__.py" ]
}

HOME_DIR=${AAB_HOME:-$HOME/authz-broker}
case $HOME_DIR in
  /*) ;;
  *) HOME_DIR=$(pwd)/$HOME_DIR ;;
esac
case $TOKENS_OUT in
  '' | /*) ;;
  *) TOKENS_OUT=$(pwd)/$TOKENS_OUT ;;
esac

# A setting comes from the environment, else from the last run's .env, else its default.
env_get() {
  [ -f "$HOME_DIR/.env" ] || return 0
  sed -n "s/^$1=//p" "$HOME_DIR/.env" | tail -n 1
}
PORT=${AAB_PORT:-$(env_get AAB_PORT)}
PORT=${PORT:-8440}
BIND=${AAB_BIND:-$(env_get AAB_BIND)}
BIND=${BIND:-127.0.0.1}
SAVED_PROJECT=$(env_get COMPOSE_PROJECT_NAME)
PROJECT=${AAB_PROJECT:-$SAVED_PROJECT}
PROJECT=${PROJECT:-authz-broker}

# An install directory belongs to the one compose project recorded in its .env. A
# different AAB_PROJECT (say, left exported from another install) must not make this run
# remove that project's containers or delete its data volume, nor re-point this
# directory at a second project and orphan the first one.
if [ -n "$SAVED_PROJECT" ] && [ "$PROJECT" != "$SAVED_PROJECT" ]; then
  die "$HOME_DIR is the install of compose project '$SAVED_PROJECT' (data volume ${SAVED_PROJECT}_aab-data), but AAB_PROJECT=$PROJECT names a different one; nothing was changed. Unset AAB_PROJECT to act on '$SAVED_PROJECT', or set AAB_HOME to the directory of the '$PROJECT' install."
fi
# Removing needs that record: without it, neither AAB_PROJECT nor the default name can be
# trusted to be this install's project rather than another one's.
if [ "$UNINSTALL" = 1 ] && [ -f "$HOME_DIR/compose.yaml" ] && [ -z "$SAVED_PROJECT" ]; then
  die "$HOME_DIR/.env does not record which compose project this install is (COMPOSE_PROJECT_NAME), so nothing was removed: '$PROJECT' could be another install's. Find this install's project with 'docker volume ls --filter name=_aab-data', add COMPOSE_PROJECT_NAME=<project> to $HOME_DIR/.env, and run again."
fi

case $PORT in
  '' | *[!0-9]*) die "AAB_PORT must be a port number, not '$PORT'" ;;
esac
if [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
  die "AAB_PORT must be between 1 and 65535"
fi
case $BIND in
  '' | *[!0-9.]*) die "AAB_BIND must be an IPv4 address, not '$BIND'" ;;
esac
case $PROJECT in
  [a-z0-9]*) ;;
  *) die "AAB_PROJECT must start with a lowercase letter or digit" ;;
esac
case $PROJECT in
  *[!a-z0-9_-]*) die "AAB_PROJECT may hold only lowercase letters, digits, '-' and '_'" ;;
esac
VOLUME=${PROJECT}_aab-data
case $BIND in
  0.0.0.0) HOST=127.0.0.1 ;;
  *) HOST=$BIND ;;
esac
URL=http://$HOST:$PORT

dc() { docker compose --project-directory "$HOME_DIR" -f "$HOME_DIR/compose.yaml" -p "$PROJECT" "$@"; }

# --- prerequisites ---------------------------------------------------------------
command -v docker >/dev/null 2>&1 || die "docker is not installed (https://docs.docker.com/engine/install/)"
docker compose version >/dev/null 2>&1 || die "the docker compose plugin is not installed"
docker info >/dev/null 2>&1 || die "cannot reach the Docker daemon: is it running, and may this user use it?"

# Never overwrite, run or delete a compose.yaml this script did not write.
if [ -f "$HOME_DIR/compose.yaml" ] &&
  ! head -n 1 "$HOME_DIR/compose.yaml" | grep -q '^# Agent Authorization Broker (PDP), standalone\.'; then
  die "$HOME_DIR/compose.yaml was not written by this installer; set AAB_HOME to another directory"
fi

# --- uninstall -------------------------------------------------------------------
if [ "$UNINSTALL" = 1 ]; then
  if [ ! -f "$HOME_DIR/compose.yaml" ]; then
    say "Nothing is installed in $HOME_DIR."
    exit 0
  fi
  if [ "$PURGE" = 1 ]; then
    image=$(dc config --images 2>/dev/null | head -n 1) || image=
    dc down --remove-orphans --volumes
    if [ -n "$image" ] && docker image inspect "$image" >/dev/null 2>&1; then
      if docker image rm "$image" >/dev/null 2>&1; then
        say "Removed image $image."
      else
        say "Kept image $image: another container still uses it."
      fi
    fi
    rm -f "$HOME_DIR/compose.yaml" "$HOME_DIR/.env"
    rmdir "$HOME_DIR" 2>/dev/null || true
    say "Purged the Agent Authorization Broker: its node key, tokens and ledger are deleted."
  else
    dc down --remove-orphans
    say "Removed the Agent Authorization Broker. Kept its data volume $VOLUME"
    say "(node key, policy, tokens, ledger): 'sh install.sh' brings the same node back,"
    say "'sh install.sh --uninstall --purge' deletes it."
  fi
  exit 0
fi

command -v curl >/dev/null 2>&1 || die "curl is not installed"

# The port must be free, or already ours (a re-run).
running=$(docker ps --quiet --filter "label=com.docker.compose.project=$PROJECT" --filter "label=com.docker.compose.service=$SERVICE")
if [ -z "$running" ] && curl -s -o /dev/null --max-time 2 "$URL/"; then
  die "something else already answers on $URL; choose another port with AAB_PORT=<port>"
fi

# --- image -----------------------------------------------------------------------
build_image() {
  is_checkout || die "building needs a checkout of bulletproof-authz-broker; run install.sh from inside one"
  say "Building $1 from $SRC_DIR ..."
  docker build --tag "$1" "$SRC_DIR" || die "the image build failed"
}

# verify_release_image: the release image as pulled is the one this repository's release
# workflow signed. Sets IMAGE to <release image>@<digest>, so compose runs exactly what
# was verified, or stops the install.
verify_release_image() {
  if [ "${AAB_SKIP_VERIFY:-}" = 1 ]; then
    say "AAB_SKIP_VERIFY=1: NOT checking the signature of $IMAGE."
    return 0
  fi
  if ! command -v cosign >/dev/null 2>&1; then
    die "cosign is not installed, so the signature of $IMAGE cannot be checked; nothing was started. Install cosign (https://docs.sigstore.dev/cosign/system_config/installation/) and run this again, or build from a checkout with --build, or set AAB_SKIP_VERIFY=1 to run it unchecked"
  fi
  digests=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$IMAGE" 2>/dev/null |
    sed -n "s|^${REGISTRY_IMAGE%:*}@\(sha256:[0-9a-f]\{64\}\)\$|\1|p" | sort -u)
  case $digests in
    sha256:*) ;;
    *) die "could not read the registry digest of $IMAGE, so its signature cannot be checked; nothing was started" ;;
  esac
  [ "$(printf '%s\n' "$digests" | wc -l | tr -d ' ')" = 1 ] ||
    die "$IMAGE has more than one registry digest here; remove the stale copy (docker image rm $IMAGE) and run this again"
  pinned=${REGISTRY_IMAGE%:*}@$digests
  say "Checking the signature of $pinned ..."
  if ! verify_err=$(cosign verify "$pinned" \
    --certificate-identity-regexp "$SIGNER_IDENTITY_REGEXP" \
    --certificate-oidc-issuer "$SIGNER_ISSUER" \
    --certificate-github-workflow-repository "$SIGNER_REPOSITORY" 2>&1 >/dev/null); then
    die "the signature of $pinned does not verify as a $SIGNER_REPOSITORY release ($(printf '%s\n' "$verify_err" | tail -n 1)); nothing was started"
  fi
  say "Signature OK: built and signed by the $SIGNER_REPOSITORY release workflow."
  IMAGE=$REGISTRY_IMAGE@$digests
}

if [ "$BUILD" = 1 ]; then
  IMAGE=${AAB_IMAGE:-$LOCAL_IMAGE}
  build_image "$IMAGE"
else
  IMAGE=${AAB_IMAGE:-$REGISTRY_IMAGE}
  [ -z "${AAB_IMAGE:-}" ] || say "AAB_IMAGE is set: running $IMAGE as given, without a signature check."
  say "Pulling $IMAGE ..."
  if ! pull_err=$(docker pull --quiet "$IMAGE" 2>&1 >/dev/null); then
    reason=$(printf '%s\n' "$pull_err" | tail -n 1)
    if docker image inspect "$IMAGE" >/dev/null 2>&1; then
      say "Could not pull ($reason); using the copy of $IMAGE already here."
    elif [ -z "${AAB_IMAGE:-}" ] && is_checkout; then
      say "Could not pull ($reason); building from this checkout instead."
      IMAGE=$LOCAL_IMAGE
      build_image "$IMAGE"
    else
      die "could not pull $IMAGE: $reason"
    fi
  fi
  if [ "$IMAGE" = "$REGISTRY_IMAGE" ] && [ -z "${AAB_IMAGE:-}" ]; then
    verify_release_image
  fi
fi

# --- files -----------------------------------------------------------------------
mkdir -p "$HOME_DIR"
cd "$HOME_DIR"

cat > compose.yaml <<'COMPOSE'
# Agent Authorization Broker (PDP), standalone. `sh install.sh` writes this file and runs it.
# By hand, from the directory holding this file:
#   docker compose up -d     # the first start creates the node (key, policy, tokens) in the container
#   docker compose exec authz-broker aab-entrypoint first-run-tokens          # the tokens: store them
#   docker compose exec authz-broker aab-entrypoint forget-first-run-tokens   # then delete them
# Console: http://127.0.0.1:8440/console/ (sign in with the operator token).
# Optional settings go in a .env file beside this one: AAB_PORT, AAB_BIND, AAB_SIEM_URL /
# AAB_SIEM_TOKEN, AAB_AGENTXDR_URL / AAB_AGENTXDR_TOKEN / AAB_AGENTXDR_TIMEOUT_S,
# AAB_ADMIN_WRITES, AAB_LEDGER_SYNC (see docs/OPERATIONS.md, "Environment").
# The image defaults to this version's release; AAB_IMAGE picks another (install.sh sets it
# when it built the image from a checkout). The broker runs alone: no other Bulletproof tool
# is needed.
name: authz-broker
services:
  authz-broker:
    image: ${AAB_IMAGE:-ghcr.io/bulletproofsoftwareai/bulletproof-authz-broker:0.3.0}
    restart: unless-stopped
    ports:
      - "${AAB_BIND:-127.0.0.1}:${AAB_PORT:-8440}:8440"
    volumes:
      - aab-data:/var/lib/aab
    environment:
      AAB_SIEM_URL: ${AAB_SIEM_URL:-}
      AAB_SIEM_TOKEN: ${AAB_SIEM_TOKEN:-}
      AAB_AGENTXDR_URL: ${AAB_AGENTXDR_URL:-}
      AAB_AGENTXDR_TOKEN: ${AAB_AGENTXDR_TOKEN:-}
      AAB_AGENTXDR_TIMEOUT_S: ${AAB_AGENTXDR_TIMEOUT_S:-2.0}
      AAB_ADMIN_WRITES: ${AAB_ADMIN_WRITES:-}
      AAB_LEDGER_SYNC: ${AAB_LEDGER_SYNC:-FULL}
    read_only: true
    tmpfs:
      - /tmp
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
volumes:
  aab-data:
COMPOSE

# Remember this run's settings in .env, keeping any other lines (e.g. AAB_SIEM_URL).
set_env() {
  (
    umask 077
    { if [ -f .env ]; then grep -v "^$1=" .env || true; fi; printf '%s=%s\n' "$1" "$2"; } > .env.tmp
    mv .env.tmp .env
  )
}
set_env AAB_IMAGE "$IMAGE"
set_env AAB_PORT "$PORT"
set_env AAB_BIND "$BIND"
set_env COMPOSE_PROJECT_NAME "$PROJECT"
export AAB_IMAGE="$IMAGE" AAB_PORT="$PORT" AAB_BIND="$BIND"

# --- start -----------------------------------------------------------------------
health_ok() {
  body=$(curl -fsS --max-time 2 "$URL/health" 2>/dev/null) || return 1
  case $body in *'"service":"aab"'*) return 0 ;; esac
  return 1
}
dc up -d --remove-orphans

i=0
until health_ok; do
  i=$((i + 1))
  if [ "$i" -ge "$HEALTH_TIMEOUT_S" ]; then
    dc logs --tail 50 "$SERVICE" >&2 || true
    die "the broker did not answer $URL/health within $HEALTH_TIMEOUT_S s (its log is above)"
  fi
  sleep 1
done
node_id=$(printf '%s' "$body" | sed -n 's/.*"node_id":"\([^"]*\)".*/\1/p')
version=$(printf '%s' "$body" | sed -n 's/.*"version":"\([^"]*\)".*/\1/p')

# --- first-run tokens (created in the container; handed over once, then deleted) ---
set +e
tokens=$(dc exec -T "$SERVICE" aab-entrypoint first-run-tokens 2>/dev/null)
rc=$?
set -e
if [ "$rc" = 3 ]; then
  say "Existing node: kept its key, policy, tokens and ledger."
elif [ "$rc" != 0 ]; then
  die "could not read the first-run tokens from the container (exit $rc); take them with: cd $HOME_DIR && docker compose exec $SERVICE aab-entrypoint first-run-tokens"
elif [ -n "$TOKENS_OUT" ]; then
  if [ -e "$TOKENS_OUT" ]; then
    die "$TOKENS_OUT already exists; the tokens are still waiting in the container. Re-run with another --tokens-out path."
  fi
  (umask 077 && printf '%s\n' "$tokens" > "$TOKENS_OUT") || die "could not write $TOKENS_OUT; the tokens are still waiting in the container"
  [ -s "$TOKENS_OUT" ] || die "$TOKENS_OUT is empty; the tokens are still waiting in the container"
  dc exec -T "$SERVICE" aab-entrypoint forget-first-run-tokens
  say "New node. Its pep, operator and approver tokens are in $TOKENS_OUT (mode 0600);"
  say "only their hashes are kept on the node."
else
  say ""
  say "New node. These tokens are shown ONCE; only their hashes are kept. Store them now:"
  printf '%s\n' "$tokens"
  dc exec -T "$SERVICE" aab-entrypoint forget-first-run-tokens
fi
tokens=

say ""
say "Agent Authorization Broker $version is running."
say "  URL:      $URL   (console: $URL/console/, sign in with the operator token)"
say "  Node id:  $node_id   (enforcement points pin it as AAB_NODE_ID)"
say "  Files:    $HOME_DIR (compose.yaml; optional settings in .env)"
say "  Data:     docker volume $VOLUME (node key, policy, tokens, ledger)"
say ""
say "Next step: enroll your first agent class. It starts in observe mode: every action is"
say "recorded and nothing is blocked until you review and apply a proposed grant."
say "  cd $HOME_DIR"
say "  docker compose exec $SERVICE aab-entrypoint enroll <class> --identity <did:key:... | spiffe://...>"
say "  docker compose restart $SERVICE"
say "Then point the agent's enforcement point at $URL with AAB_NODE_ID and the pep token"
say "(docs/OPERATIONS.md in https://github.com/BulletproofSoftwareAI/bulletproof-authz-broker)."

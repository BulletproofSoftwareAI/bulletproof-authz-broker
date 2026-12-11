#!/bin/sh
# Container entrypoint for the Agent Authorization Broker image (installed as
# /usr/local/bin/aab-entrypoint).
#
#   aab-entrypoint <aab command> [args]   runs `python -m aab <command> [args]`.
#   aab-entrypoint serve ...              the same, but on the very first start with
#                                         the image's default layout it first creates
#                                         the node inside the container: Ed25519 key,
#                                         starter policy (every agent in observe mode)
#                                         and the pep / operator / approver tokens.
#   aab-entrypoint first-run-tokens       print the first-run tokens (exit 3: none waiting).
#   aab-entrypoint forget-first-run-tokens  delete them once they are stored safely.
#
# Only token hashes are kept in tokens.yaml. The tokens themselves are in clear in
# exactly one place, $AAB_DATA_DIR/first-run-tokens.json (0600, the aab user's),
# until someone takes them; install.sh takes them and deletes the file. They never go
# to the container log or onto a command line.
#
# A node is created only when nothing of one exists: never over an existing ledger,
# never over a partial node, and never when AAB_SIGNING_KEY / AAB_POLICY /
# AAB_TOKENS_FILE point somewhere other than the default layout (an operator who
# mounts their own files owns them). AAB_AUTO_INIT=0 turns creation off.
set -eu

DATA=${AAB_DATA_DIR:-/var/lib/aab}
NODE=$DATA/node
FIRST_RUN=$DATA/first-run-tokens.json

die() {
  printf 'aab-entrypoint: %s\n' "$*" >&2
  exit 2
}

default_layout() {
  [ "${AAB_SIGNING_KEY:-}" = "$NODE/node.pem" ] &&
    [ "${AAB_POLICY:-}" = "$NODE/policy.yaml" ] &&
    [ "${AAB_TOKENS_FILE:-}" = "$NODE/tokens.yaml" ]
}

init_node() {
  [ "${AAB_AUTO_INIT:-1}" = 1 ] || return 0
  default_layout || return 0
  [ -e "$NODE/node.pem" ] && return 0
  if [ -e "$NODE/policy.yaml" ] || [ -e "$NODE/tokens.yaml" ]; then
    die "$NODE holds a partial node (policy or tokens without node.pem); refusing to create a new node over it"
  fi
  if [ -n "${AAB_LEDGER_PATH:-}" ] && [ -e "$AAB_LEDGER_PATH" ]; then
    die "a ledger exists at $AAB_LEDGER_PATH but its node key $NODE/node.pem is missing; restore the key from backup (a new key would be a different node and could not extend this ledger)"
  fi
  umask 077
  tmp=$FIRST_RUN.tmp
  python -m aab init "$NODE" >"$tmp" || {
    rm -f "$tmp"
    die "creating the node failed"
  }
  mv "$tmp" "$FIRST_RUN"
  printf 'aab-entrypoint: created a new node in %s; its first-run tokens are waiting: aab-entrypoint first-run-tokens\n' "$NODE" >&2
}

case "${1:-}" in
  first-run-tokens)
    [ -f "$FIRST_RUN" ] || {
      printf 'aab-entrypoint: no first-run tokens are waiting (already taken, or the node was not created here)\n' >&2
      exit 3
    }
    exec cat "$FIRST_RUN"
    ;;
  forget-first-run-tokens)
    rm -f "$FIRST_RUN"
    exit 0
    ;;
  serve)
    init_node
    ;;
  "")
    die "usage: aab-entrypoint <aab command> [args] | first-run-tokens | forget-first-run-tokens"
    ;;
esac
exec python -m aab "$@"

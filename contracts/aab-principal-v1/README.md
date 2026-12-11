# Contract `aab-principal-v1`: the `X-AAB-Principal` header

The signed caller identity an agent sends to a policy enforcement point (PEP),
such as the A2A gateway, which forwards it to the broker's `POST /v1/decide`.
This directory holds the contract's test vectors. Every implementation of the
header, whether it signs it or verifies it and in whatever language, should
run them instead of copying the broker's code and hoping the copy stays in
step.

| File | What it is |
|---|---|
| `vectors.json` | The vectors. Generated; never edit by hand. |
| `SHA256SUMS` | sha256 of `vectors.json`. Consumers pin this value. |
| `generate.py` | Builds `vectors.json` from the broker's own code (`aab.crypto`, `aab.pep.a2a`, `aab.identity`, `aab.canonical`, `aab.models`). |

`tests/test_contract_aab_principal_v1.py` regenerates the file and fails if it
differs from the committed bytes, then runs every vector through the broker's
verifier, both directly and end to end through `ControlPlane.decide`.

## The header

```
X-AAB-Principal: base64url(JSON principal)        # RFC 4648 §5, no padding
```

```json
{
  "agent_class": "vector-agent",
  "agent_version": "sha256:<64 lower-case hex>",
  "agent_instance": "nhi_vector_1",
  "identity": { "scheme": "did", "subject": "did:key:z6Mk...", "proof": "<compact JWS>" }
}
```

- The JSON key order and whitespace of the principal are **not** part of the
  contract; a verifier decodes the value. The proof's bytes **are** part of it,
  because they are signed.
- `subject` is the agent's Ed25519 `did:key` (multicodec `0xed01` + base58btc).
- `proof` is a compact JWS. Its header is `{"alg":"EdDSA","typ":"JWT"}`, and its
  header and payload are JSON with sorted keys and no whitespace. It is signed
  by the key `subject` names. Claims:
  `iss` = `sub` = the did:key, `aud` = the PDP audience (default `aab`),
  integer `iat` and `exp`, `agent_instance` = the principal's instance, and
  optionally `request_digest` (see below).
- A header longer than `max_header_bytes` (48,000) is refused before decoding.
  No vector covers this rule, because the vector would be 48 KB.

These vectors cover the `did` scheme, which is the one agents sign themselves,
on the a2a surface. A proof carrying `msg` or `intent` claims is a mail-borne
intent, refused on every surface but email. That case is out of scope here.
`spiffe` and `agent-card` identities use the same header and are covered by the
broker's own tests (`tests/test_identity.py`).

## Verification rules the vectors pin

The rules use `now` in whole seconds and the verifier's `audience`,
`proof_max_age_s` (default 300) and `clock_skew_s` (60). They are checked in
this order, and a proof with several defects gets the code of the first rule
it fails:

1. Header present (`missing_header`), base64url of a JSON principal object
   (`malformed_header`).
2. The JWS parses into three base64url segments with a JSON header and
   payload (`malformed_proof`). An empty signature segment counts as
   unparseable, so an unsigned `alg: none` token is `malformed_proof`.
3. In this order: `alg` is a string the verifier allows (`alg_not_allowed`);
   `crit` is absent or falsy, meaning `null`, `false`, `0`, `""`, `[]` or `{}`
   (otherwise `crit_unsupported`); and `kid` is absent, `null` or a string
   (otherwise `malformed_proof`).
4. The signature verifies against the key `subject` names, using an `alg`
   that fits that key (`bad_signature`). An allowed `alg` that does not fit an
   Ed25519 key, such as `ES256`, fails here as `bad_signature`.
5. `iss` and `sub` equal `subject` (`issuer_mismatch`), and `aud` is the
   audience or a list containing it (`audience_mismatch`).
6. `iat` and `exp` are JSON integers (`malformed_claims`). The broker's check
   also lets `true`/`false` through as 1/0, but such a proof always fails a
   later rule.
7. `iat > now + clock_skew_s` means `not_yet_valid`. **`now >= exp` means
   `expired`**: `exp` itself is already expired.
8. `exp - iat > proof_max_age_s` means `lifetime_exceeded`.
9. `agent_instance` in the claims equals the principal's (`instance_mismatch`).
10. If the proof has `request_digest`, it must equal the digest the verifier
   computes for the request it received (`request_mismatch`).

A `valid` vector means only that the **identity** verifies. Whether that
identity is bound to `agent_class`, and what the class may do, is policy, and
the vectors do not cover it.

## `vectors.json`

```
contract, header, generator
test_keys.{agent,other}   seed_hex (Ed25519 private seed), did, warning
verifier                  audience, proof_max_age_s, clock_skew_s, max_header_bytes
error_codes               every code an `expect.error` can take
vectors[]:
  id, description
  header           the header value, or null for "no header sent"
  principal        the decoded header, or null if it does not decode to an object
  now              verifier clock, Unix seconds
  request          {target_agent_id}: the a2a invoke the header arrived with
  request_digest   the digest the verifier computes for `request`, or null when the
                   proof is not request-bound (the broker's digest is of the whole
                   /v1/decide body minus the proof; a verifier that cannot compute it
                   uses this value)
  signer           (optional) inputs from which an honest signer must reproduce
                   `principal.identity.proof` byte for byte:
                   key, agent_class, agent_version, agent_instance, audience, iat,
                   ttl_s (exp = iat + ttl_s), and request_digest if bound
  expect           {valid: true} or {valid: false, error: <code>, broker_detail}
```

`broker_detail` is the broker's own message, for its test. Other implementations
match `error`.

### Test keys

**The two seeds in `test_keys` are public test keys. Anything they sign proves
nothing.** Never put them, or the did:keys they derive, in a policy or a
deployment. The `agent` seed is the bytes `0x01..0x20`; `other` is `0x21..0x40`.

## Using the vectors from another repository

1. Copy `vectors.json` into your tests (for example
   `tests/fixtures/aab-principal-v1/vectors.json`).
2. Pin it: your test asserts the copy's sha256 equals the value in this
   directory's `SHA256SUMS`, so a partial or edited copy fails loudly.
3. Run every vector that applies to you:
   - **Signers.** For each vector with `signer`, build the header from those
     inputs. It must decode to `principal`, with a byte-identical `proof`. A
     signer that refuses inputs the verifier would reject (for example
     `lifetime-exceeded`) should assert that refusal instead.
   - **Verifiers.** For every vector, verify `header` at `now` with
     `request_digest`. Assert `expect.valid`, and when it is false, assert
     `expect.error`.
   - **PEPs that forward the header** (they decode it but leave verification to
     the broker): `missing_header` and `malformed_header` are refused at the PEP,
     and every other vector is forwarded with its principal unchanged.
4. To update, copy the new file and its sha256 in the same change.

Known consumers: `bulletproof-memory` (signer, `packages/mcp-server`),
`bulletproof-a2a-gateway` (forwarding PEP, `src/authz.py`) and AgentDR
(vendored `_core`).

## Regenerating

```
python contracts/aab-principal-v1/generate.py          # rewrites vectors.json and SHA256SUMS
python contracts/aab-principal-v1/generate.py --check  # exit 1 if stale
```

Regenerate only when the contract or the broker's verifier changes on purpose.
A changed outcome changes what every consumer must do, so say so in the
CHANGELOG. A new rejection reason needs an entry in `ERROR_CODES` in
`generate.py`; until it has one, the generator fails.

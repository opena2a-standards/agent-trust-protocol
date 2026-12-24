# ATP clients

Two clients for the [Agent Trust Protocol](../ATP-SPEC.md), one in Python and one in
TypeScript: each fetches a trust proof from an authority and verifies it offline, with the
issuer keys of the authority's discovery document, and against the authority's revocation
response when given it. Neither is published to a package index;
install one from a checkout of this repository.

## Python

The package declares Python 3.10 or later (its tests were run on 3.14) and `cryptography` 48
or later, which pip installs. ML-DSA-65 signatures need a `cryptography` built with OpenSSL 3.5
or later, as its wheels are.

```bash
pip install ./clients/python
```

```python
from atp_client import AtpClient

client = AtpClient("https://authority.example")  # the authority this verifier trusts
proof = client.get_trust_proof("did:opena2a:mcp_server:@modelcontextprotocol/server-filesystem")
result = client.verify(proof)  # no request beyond the discovery document, requested again after 300 seconds
if not result.valid:
    raise SystemExit(f"{result.category}: {result.reason}")
```

`AtpClient` sends four kinds of request, the last two described under
[Revocations and batch requests](#revocations-and-batch-requests): `get_discovery()` reads
`/.well-known/atp` (and
`/.well-known/opena2a` when the first answers 404), and `get_trust_proof(did)` reads
`/api/v1/trust/proof?did=...`, takes the proof from under `proof` when the authority wraps
it, and raises `AtpError` for a proof about another DID. It compares the proof's `did` with
the requested one as exact strings, so it raises `ValueError`, before it sends a request, for
a `did` that holds a `%`: did:opena2a Section 3.1.2 gives the percent-encoded and unescaped
forms of a DID the same subject. The error names the unescaped form when that section gives
the `did` one: the `did` is a did:opena2a DID under Section 3.1, and each `%XX` of its
resource-id decodes, once, to a character a resource-id admits unescaped (for a `did` that
writes the `@` and `/` of `did:opena2a:mcp_server:@scope/name` as `%40` and `%2F`, it
names `did:opena2a:mcp_server:@scope/name`). For any other `did` that holds a `%` and that
UTF-8 can encode, such as one whose resource-id holds `%25`, `%20` or `%C3%A9`, or one with
a `%` in its prefix, resource-type or fragment, the error says the `did` is not a valid
did:opena2a DID and names no form.
Redirects are not followed. The base
URL is an `https` URL, as Section 7.1 requires, or an `http` URL whose host is a loopback
address literal, an IPv4 address in `127.0.0.0/8` or the IPv6 address `::1`; otherwise the
constructor raises `ValueError`, for `http://localhost` too. The constructor also raises
`ValueError` for a base URL that holds a `?` or `#`, even with nothing after it, since the
client appends each request's path to the base URL. A request under an `http` URL is sent
directly, not through a proxy. A request that has not finished within `timeout` seconds (10
when absent) raises `AtpError`, also when the authority keeps sending a byte at a time, and
so does an answer body longer than `MAX_RESPONSE_BYTES`, 1,048,576 bytes.

The client keeps the discovery document it receives and requests it again once its copy is
more than `refresh_after` seconds old: 300 when absent, the Section 8.1 polling interval, and
at most 3600. The age of a copy is the time since the client received it plus the answer's
`Age` header. The client takes the time since it received a copy as the larger of the times
elapsed on `time.monotonic()` and on `time.time()`: on macOS `time.monotonic()` reads
`mach_absolute_time()`, which does not advance while the host is asleep, and `time.time()`
goes back when the system clock is set back. A key the authority removes (Section 8.2) stops
verifying once a copy without it arrives. When the client needs a new copy and cannot get
one, `verify` raises `AtpError` instead of returning a result: the request failed, or the
copy arrived more than 3600 seconds old (`MAX_DISCOVERY_AGE`, the Section 7.1 maximum age) or
with an `Age` that is not a number of seconds. To start from a stored copy, pass it with its
age in seconds: `AtpClient(url, discovery=document, discovery_age=age)` requests no discovery
document until that copy is more than `refresh_after` seconds old.

The verify functions make no request:

| Function | Checks | Section |
|---|---|---|
| `verify_trust_proof(proof, keys, trusted_issuers, now=None, second_authorities=None, revocations=None)` | Steps 1 to 5 in order, without the issuer key set count of step 4: expiry, issuer, key lookup by `keyId`, every signature over the canonical string (Ed25519 and ML-DSA-65), at least one Ed25519 signature by a key of `issuerDid`, then trust level, score, verdict and the 24-hour window; then step 7 when `second_authorities` is given; then revocation of the proof's `did` when `revocations` is given | 4.3, 4.4, 8.1 |
| `verify_discovery(document, trusted_issuers=None)` | The members a verifier reads, each `endpoints` value a path that starts with `/` and holds no `#`, whitespace or control character, and each key's size for its algorithm; a document that carries `issuerKeySet` is refused | 7.1, 7.1.1 |
| `verify_signed_tree_head(sth, keys)` | The Ed25519 signature over the 32 root-hash bytes | 5.6 |
| `verify_inclusion_proof(proof, keys)` | The tree head, then the RFC 9162 Section 2.1.3.2 root | 5.4 |
| `verify_consistency_proof(proof, keys)` | Both tree heads, then the RFC 9162 Section 2.1.4.2 roots | 5.5 |
| `verify_revocation_list(body)` | Required members and RFC 3339 timestamps; an unrecognised `reason` is accepted | 8.1 |

Each returns a `VerifyResult`: `valid`, and for a rejection a `category` (`PARSE_ERROR`,
`EXPIRED`, `UNTRUSTED_ISSUER`, `SIGNATURE_INVALID`, `SEMANTIC_INVALID`, `PROOF_INVALID` or
`REVOKED`) and a `reason` naming the member or step. `canonical_string(proof)` returns the Section 4.3 string.
Text the reason takes from the input, such as a DID, a `keyId` or a `verdict`, is unchanged
when it is printable ASCII without a space, a quote or a backslash, and in JSON string form
otherwise, so a control character in it is escaped. An `endpoints` member name is written
`endpoints.name` when it is an identifier (ASCII letters, digits and `_`, not starting with a
digit) and `endpoints["name"]` otherwise: for `"endpoints": {"x\ny": "z"}` the reason is
`endpoints["x\ny"] does not start with /`.
A `did`, `verdict` or `issuerDid` that holds a lone surrogate, which `json.loads` reads from
an escape such as `\ud800`, has no UTF-8 encoding to sign: `verify_trust_proof` rejects it
with `PARSE_ERROR` and `canonical_string` raises `ValueError`.

Not checked: Sigstore co-signatures (Section 4.3.1), so a proof carrying one is rejected as
step 4 requires of a verifier that does not implement that section; and the issuer key set
count of step 4 (Section 7.1.1). Since the specification forbids ignoring a set,
`verify_discovery` refuses a discovery document that carries `issuerKeySet` with
`SIGNATURE_INVALID`, so `AtpClient.verify` verifies no proof of an authority that declares one.
`verify_trust_proof` receives keys without the set: pass it only the keys of an authority whose
discovery document has no `issuerKeySet`. `verify_inclusion_proof` checks the proof it is
given; tying its `leafHash` to a trust proof (Section 5.2) is the caller's.

### Revocations and batch requests

`get_revocations(since)` reads `/api/v1/trust/revocations?since=...` and returns the Section
8.1 response as the authority sent it: `revocations`, each entry naming its agent in
`agentDid`, and `nextSince`, the cursor of the next request. `since` is an RFC 3339 string,
sent as written, or a timezone-aware `datetime`, sent to the whole second. The client raises
`AtpError` for a response `verify_revocation_list` rejects, so a response without `nextSince`
is refused also when its `revocations` is empty, and none is applied in part.

```python
page = client.get_revocations("2026-03-22T00:00:00Z")
result = client.verify(proof, revocations=page)  # REVOKED when an entry's agentDid is the proof's did
cursor = page["nextSince"]  # the since of the next request
```

`verify` and `verify_trust_proof` take that response as `revocations`. A proof that passes
the Section 4.4 steps is then rejected with `REVOKED` when an entry's `agentDid` is the
proof's `did`, whether or not the entry carries a `transparencyLogIndex` and whatever its
`reason` holds; the reason of the rejection names the entry's `revokedAt` and its Section
8.1.1 code, `unspecified` for any other value. A response the client cannot read rejects the
proof with `PARSE_ERROR`, so it keeps no agent trusted. Without `revocations`, revocation is
not checked. `find_revocation(body, did)` returns the entry that revokes `did`, or `None`. The
two identifiers are compared as exact strings after the decoding of did:opena2a Section
3.1.2, so the percent-encoded and unescaped forms of one DID are one agent; the normalization
of did:opena2a Section 3.3, which ATP Section 3.1 also names, is not applied. The client
keeps no revocations between calls: the caller holds the pages and the cursor.

`get_trust_batch(dids)` sends the Section 7.2 request, `POST /api/v1/trust/batch` with
`{"agents": [{"did": ...}]}`, for 1 to 100 DIDs (`MAX_BATCH_AGENTS`), and returns the JSON
the authority answers with; Section 7.2 defines the request and not the answer, which is a
query result, not a signed proof. It raises `ValueError` before any request for no DID, more
than 100, or a `did` that holds a `%`, and `AtpError` with the HTTP status when the authority
refuses the body.

### Two authorities (conformance Level 3)

Section 4.4 step 7 requires a proof at trust level 3 or 4 to carry an Ed25519 signature by a
second trust authority, one the verifier knows from its own configuration. `verify_trust_proof`
applies it when it is given `second_authorities`, which maps the DID of each such authority to
that authority's `publicKeys` entries:

```python
from atp_client import AtpClient, verify_discovery, verify_trust_proof

issuer = AtpClient("https://authority.example").get_discovery()
cosigner = AtpClient("https://cosigner.example").get_discovery()  # a second authority this verifier knows
for document in (issuer, cosigner):
    checked = verify_discovery(document)
    if not checked.valid:
        raise SystemExit(f"{checked.category}: {checked.reason}")
result = verify_trust_proof(
    proof,
    issuer["publicKeys"],
    issuer["authorityDid"],
    second_authorities={cosigner["authorityDid"]: cosigner["publicKeys"]},
)
```

A signature whose `keyId` names one of those DIDs resolves only among that authority's
entries, so a key the issuer's discovery document lists under that `keyId` does not verify it.
A proof at trust level 3 or 4 is rejected with `SIGNATURE_INVALID` unless an Ed25519 signature
verified under a key of one of those authorities, and that authority shares no public key with
the entries of `keys` whose `keyId` names `issuerDid`. Without `second_authorities`, step 7 is
not checked: the fixtures pin their verdicts for such a verifier, and the baseline fixture, a
proof one authority signs at trust level 3, is pinned ACCEPT and fails step 7.
`AtpClient.verify` checks a proof against one authority's discovery document, so it does not
apply step 7, and it rejects a proof carrying a signature whose key that document does not
list (step 3).

## TypeScript

The package, `@opena2a/atp-client`, declares Node.js 22 or later (its tests were run on
22.23.3, 24.13.1 and 26.12.0) and has no runtime dependencies: it uses the `crypto` module
and `fetch` of Node.js. ML-DSA-65 signatures need a Node.js whose `crypto` module has
ML-DSA-65 keys, as 26.12.0 has.
`npm ci` installs the build's two dev dependencies, `typescript` and `@types/node`, at the
versions `package-lock.json` pins:

```bash
cd clients/typescript
npm ci
npm run build
```

Then, from the project that uses it, run `npm install <path to clients/typescript>`.

```typescript
import { AtpClient } from "@opena2a/atp-client";

const client = new AtpClient("https://authority.example"); // the authority this verifier trusts
const proof = await client.getTrustProof("did:opena2a:mcp_server:@modelcontextprotocol/server-filesystem");
const result = await client.verify(proof); // no request beyond the discovery document, requested again after 300 seconds
if (!result.valid) throw new Error(`${result.category}: ${result.reason}`);
```

It has the Python client's functions, named in camelCase, and sends the same four kinds of
request. `getDiscovery()`, `getTrustProof(did)`, `getRevocations(since)`,
`getTrustBatch(dids)` and `verify(proof, { now, revocations })` return promises;
`getRevocations` takes an RFC 3339 string or a `Date`, `verifyTrustProof` takes the
revocation response as `options.revocations`, and `findRevocation(body, did)` returns the
entry or `null` and throws a `TypeError` where `find_revocation` raises `ValueError`;
`verifyTrustProof(proof, keys, trustedIssuers, { now })`, `verifyDiscovery(document,
trustedIssuers)`, `verifySignedTreeHead(sth, keys)`, `verifyInclusionProof(proof, keys)`,
`verifyConsistencyProof(proof, keys)` and `verifyRevocationList(body)` make the checks of the
table above except the two named below, leave unchecked what the Python client leaves
unchecked and return a `VerifyResult` whose `category` is `null` for a valid input. `now` is
a `Date` or an RFC 3339 string. Where the Python client raises `ValueError`, this one throws
a `TypeError`: the constructor throws one for a base URL that holds a `?` or `#`, even with
nothing after it, and `getTrustProof` throws one for a `did` that holds a lone surrogate or
a `%`, before it sends a request. An `AtpError` carries `status`, `null` when the authority gave no
HTTP status.

The base URL is an `https` URL, or an `http` URL whose host is a loopback address literal,
an IPv4 address in `127.0.0.0/8` written as four decimal numbers or the IPv6 address `::1`;
otherwise the constructor throws a `TypeError`, for `http://localhost` and `http://127.1`
too. An answer body longer than `MAX_RESPONSE_BYTES`, 1,048,576 bytes, rejects with
`AtpError`. The client keeps the discovery document it receives and requests it again once
its copy is more than `refreshAfterMs` milliseconds old: 300000 when absent, the Section 8.1
polling interval, and at most 3600000 (`MAX_DISCOVERY_AGE_MS`). The age of a copy is the
time since the client received it plus the answer's `Age` header. The client takes the time
since it received a copy as the larger of the times elapsed on `performance.now()` and on
`Date.now()`, as the Python client does with its two clocks: on macOS `performance.now()`
follows `mach_absolute_time`, which does not advance while the host is asleep. When the
client needs a new copy and cannot get one, `verify` rejects with `AtpError` instead of
returning a result: the request failed, or the copy arrived more than 3600 seconds old or
with an `Age` that is not a number of seconds. `new AtpClient(url, { discovery,
discoveryAgeMs, refreshAfterMs, timeoutMs })` takes a stored copy, its age (0 when absent),
the age past which the client requests the document again, and a request timeout (10000
when absent), each in milliseconds, where the Python client counts seconds.

Text a reason takes from the input follows the Python client's rule in both clients: it is
unchanged when it is printable ASCII without a space, a quote or a backslash, and otherwise
in JSON string form, with each character outside printable ASCII escaped as `json.dumps`
escapes it. For a proof whose `issuerDid`, `did:example:a`, a line feed and `b`, is not a
trusted issuer, both clients give the reason
`issuerDid "did:example:a\nb" is not a trusted issuer`. `verifyDiscovery` puts no
`endpoints` member name in a reason, so the `endpoints["name"]` form has no counterpart here.

Not checked by this client, though the Python client checks them: Section 4.4 step 7, since
`verifyTrustProof` has no counterpart of `second_authorities` and so never applies it; and
the Section 7.1 form of an `endpoints` value, since `verifyDiscovery` accepts any non-empty
string there, where `verify_discovery` requires a path that starts with `/` and holds no
`#`, whitespace or control character.

## The form the reference authority serves

The reference authority (Appendix A of the specification) serves its discovery document and
its trust proofs in a form Sections 7.1 and 4.2 do not define. `AtpClient.verify`, in both
clients, reads that form: it rewrites the document and the proof in the Section 7.1 and 4.2
forms and then makes the checks it makes of any other, so a proof that authority serves
verifies offline from the discovery document it serves, under its Ed25519 and its ML-DSA-65
key.

| Served | Read as |
|---|---|
| A `publicKeys` entry with `publicKey`, a key in base64, and no `publicKeyHex` | A Section 7.1 entry under the entry's `keyId` and `algorithm`, with the key in lowercase hex as `publicKeyHex` |
| `pqcPublicKey` and `pqcKeyId` in that entry | A second Section 7.1 entry, with `algorithm` `ML-DSA-65`, under `pqcKeyId` |
| `status` `signing` | `status` `active`, in both entries |
| `createdAt` | `validFrom`, in both entries |
| A `signatures` entry of the proof with `keyVersion`, a number, and no `keyId` | An entry whose `keyId` is the one the served document gives the key of that version: `keyId` of the one `publicKeys` entry whose `version` is that number for an Ed25519 signature, and `pqcKeyId` of that entry for an ML-DSA-65 one |
| `algorithm` `ed25519`, in such an entry | `Ed25519` |
| `registryDid` in the discovery document, which is the `issuerDid` of the proofs | A trusted issuer, beside `authorityDid` |

Nothing is added that the served form does not hold. A served entry without a `keyId`, with a
key that is not base64 or not of its algorithm's size, or with a `status` other than
`signing`, `active`, `retired` or `revoked` is refused as before, with `PARSE_ERROR`; the
reason names the entry by its position among the rewritten entries. A signature entry whose
`keyVersion` names no `publicKeys` entry, or more than one, is left without a `keyId`, so the
proof is rejected with `PARSE_ERROR`. A proof whose `issuerDid` is the `authorityDid` is
rejected with `SIGNATURE_INVALID` when the document lists its keys under the `registryDid`:
a `keyId` still has to name a key of `issuerDid`.

`normalize_discovery(discovery)` and `normalize_trust_proof(proof, discovery)`, in TypeScript
`normalizeDiscovery` and `normalizeTrustProof`, make the rewriting alone, and return a
document or a proof that is not in the served form as it is; `discovery` is the document as
the authority served it. The verify functions do not rewrite: `verify_discovery` and
`verify_trust_proof` accept the Section 7.1 and 4.2 forms only.

The served form does not match `schemas/discovery-v1.schema.json` or
`schemas/trust-proof-v1.schema.json`, and the [conformance scripts](../conformance/) fail it:
an authority that serves the Section 7.1 and 4.2 forms needs none of this.

## Tests

[`fixtures/`](fixtures/) holds byte copies of the 14 fixtures of
[atp-conformance](https://github.com/opena2a-standards/atp-conformance) at commit
`24187d4538b4c32263e293d21ae29834792a3888`, with its `MANIFEST.sha256`. The tests of each
client check each copy against that manifest, then check that every fixture gets the verdict
and reject category it pins. The other tests sign proofs, tree heads and trees with keys they
generate, and run the client against a local server on 127.0.0.1. The revocation tests read
the Section 8.1 response from `ATP-SPEC.md`, with its `nextSince` and `agentDid`, apply it to a
proof in the verifier and request it from the local server, with a page without entries and
the Section 7.2 batch body; they are apart from the tests of the client's copy of the
discovery document. One reads the Section 4.4.1
proof and its key table from `ATP-SPEC.md`: the proof verifies with the co-signer's key in
`second_authorities`, and fails step 7 without the co-signer's entry.

[`served-form/reference-authority.json`](served-form/reference-authority.json) holds a
discovery document and a trust proof answer in the form the reference authority serves, under
keys generated for the file, whose private halves were not kept. The tests of each client
serve both from the local server, verify the proof, and check that a changed proof or
document does not verify. `scripts/test_checks.py` verifies the same file with the TypeScript
client, which a Node.js that runs a TypeScript file, as 26.13.1 does, runs from
`src/index.ts` without a build, and with the
Python client where `cryptography` is installed, and checks the rewritten key and signature
entries against the two schemas.

```bash
cd clients/python
pip install .
python -m unittest discover -s tests
```

```bash
cd clients/typescript
npm ci
npm test
```

`npm test` builds `src/` and `test/` into `dist/` and runs `dist/test/atp-client.test.js`
with the Node.js test runner. On a Node.js that cannot generate ML-DSA-65 keys, as 22.23.3
cannot, it skips the one test that generates them and prints why; the fixture tests still
verify the hybrid fixture's ML-DSA-65 signature there.

To take a new fixture set, copy `fixtures/*.json` and `MANIFEST.sha256` from that repository
and update the commit above.

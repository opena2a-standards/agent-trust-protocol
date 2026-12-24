# Reference implementation: recorded response

The [README](../README.md#reference-implementation) gives the request. This page keeps a response the reference trust authority returned to it, and a run of the conformance scripts against the authority, each with the date it was recorded. Signature and key values are shown as `...`.

Verified working request and response (October 2026):

```bash
curl "https://api.oa2a.org/api/v1/trust/proof?did=did:opena2a:mcp_server:@modelcontextprotocol/server-filesystem"
```

Returns a hybrid Ed25519 plus ML-DSA-65 signed trust proof:

```json
{
  "algorithm": "ed25519",
  "proof": {
    "did": "did:opena2a:mcp_server:@modelcontextprotocol/server-filesystem",
    "trustLevel": 2,
    "trustScore": 0.7432,
    "verdict": "listed",
    "issuedAt": "2026-10-12T02:57:21.581346834Z",
    "expiresAt": "2026-10-13T02:57:21.581346834Z",
    "issuerDid": "did:opena2a:registry:opena2a.org",
    "signatures": [
      { "keyVersion": 1, "algorithm": "ed25519", "value": "..." },
      { "keyVersion": 1, "algorithm": "ML-DSA-65", "value": "..." }
    ],
    "signature": "..."
  },
  "publicKey": "..."
}
```

## Conformance run

`conformance/level2.sh`, which runs `conformance/level1.sh` first, run against the reference authority on 2026-12-24 at 16:43 UTC:

```bash
./conformance/level2.sh https://api.oa2a.org
```

```
=== Level 1: Basic Trust ===
PASS: Discovery endpoint returns JSON
PASS: Discovery has authorityDid, version, endpoints
PASS: Conformance level is 1-3
PASS: DID resolution returns document
PASS: DID Document has @context
PASS: DID Document has verificationMethod
FAIL: Trust proof endpoint returns proof (no JSON body)
FAIL: Trust proof has all required fields (no JSON body)
FAIL: Trust proof has an Ed25519 authority signature (no JSON body)
FAIL: Trust proof not expired (no JSON body)
FAIL: Trust level is 0-4 (no JSON body)
FAIL: Trust score is 0.0-1.0 (no JSON body)
FAIL: Verify endpoint accepts proof (no trust proof to send)
FAIL: Verification result is valid=true (no JSON body)

=== Results: 6 passed, 8 failed ===

=== Level 2: Auditable Trust ===
PASS: Transparency log endpoint returns data
PASS: Log entries have structure
FAIL: Revocations endpoint returns data (not met: nextSince, body matches schemas/revocation-list-v1.schema.json)
FAIL: Signed tree head matches its schema (discovery has no endpoints.transparencySth)
FAIL: Inclusion proof matches its schema and the tree head (no signed tree head to ask for a proof against)
FAIL: Consistency proof matches its schema and the tree head (no signed tree head to ask for a proof against)

=== Level 2 Results: 2 passed, 4 failed ===
```

It passed 8 of the 20 tests and exited 12, the number of failed tests. The authority's discovery document declares `conformanceLevel` 1. The answers behind the failures, requested the same day:

- T1.7 to T1.14: the discovery document's `authorityDid` is `did:atp:authority:opena2a.org`, and `GET /api/v1/trust/proof?did=did:atp:authority:opena2a.org` answers HTTP 400 with `{"error":"invalid DID: must start with did:opena2a:"}`, so the script fetches no trust proof, and the tests that check one fail.
- T2.3: `GET /api/v1/trust/revocations?since=2026-01-01T00:00:00Z` answers `{"revocations":[]}`, which has no `nextSince`.
- T2.4: the discovery document lists the tree head as `endpoints.transparencySTH`, not `transparencySth`, the name Section 7.1 gives. The answer at that path, `/api/v1/registry/transparency/merkle/sth`, has no `signedBy`, has an `algorithm` member, and writes `rootHash` without `SHA256:` and `signature` in hexadecimal, so it does not match `schemas/signed-tree-head-v1.schema.json`.
- T2.5: the script has no tree head to ask for a proof against. The answer at `endpoints.transparencyProof`, `/api/v1/registry/transparency/log/{index}/proof`, has `logIndex`, `treeSize`, `rootHash` and `proofHashes`, not the `leafHash`, `auditPath` and `signedTreeHead` of Section 5.4.
- T2.6: as for T2.5. The answer at `endpoints.transparencyConsistency`, `/api/v1/registry/transparency/merkle/proof/consistency`, has `proof` (`size1`, `size2` and `hashes`), `rootHash` and `treeSize`, not the five members of Section 5.5.

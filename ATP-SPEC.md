# Agent Trust Protocol (ATP)

## A Standard for Verifiable Trust Assertions About AI Agents

**Version:** 1.1.0-draft
**Authors:** OpenA2A
**Date:** September 2026

> **Note (2026-04-28).** v1.0.0-rc1 reconciles the DID method prefix from `did:atp:` (used in v1.0.0-draft) to `did:opena2a:` to match the production reference implementation at `api.oa2a.org`. No other normative changes from v1.0.0-draft.

---

## Abstract

The Agent Trust Protocol (ATP) defines a standard for expressing, verifying, and distributing trust assertions about AI agents. It enables any party to answer the question: "Should I trust this agent?" with a cryptographically verifiable and auditable response. Federation (Section 6, conformance Level 3), in which several trust authorities co-sign a proof so that the response is decentralized, is specified and not yet demonstrated: no second authority co-signs proofs yet, and no conformance-suite fixture covers a co-signed proof (Section 2.1). Section 4.4.1 is a two-authority proof signed with RFC 8032 test keys, which a reader can verify.

ATP is designed for a world where millions of AI agents operate across organizational boundaries — MCP servers handling filesystem access, A2A agents delegating tasks to each other, autonomous agents making decisions on behalf of users. Each of these interactions requires a trust decision. ATP provides the infrastructure for making that decision reliably.

This specification defines:

1. **Agent Identifiers** — how agents are named and resolved (Section 3)
2. **Trust Proofs** — how trust assertions are signed and verified (Section 4)
3. **Transparency Log** — how trust changes are recorded and audited (Section 5)
4. **Federation** — how multiple trust authorities reach consensus (Section 6)
5. **Discovery** — how clients find and interact with trust authorities (Section 7)
6. **Revocation** — how trust assertions are invalidated (Section 8)

ATP is designed to complement, not replace, existing standards:

- **Google A2A Protocol** — ATP provides the trust layer that A2A lacks. An A2A agent can include its ATP trust proof in the agent card so that other agents can verify trust before delegating tasks.
- **SLSA (Supply Chain Levels for Software Artifacts)** — ATP trust scoring incorporates SLSA provenance levels. An agent built with SLSA Level 3 provenance receives higher ATP trust.
- **Sigstore** — ATP trust proofs can be co-signed using Sigstore keyless signing (Section 4.3.1), which binds a proof to the co-signer's identity in a public Rekor log the authority does not operate. A co-signature does not count toward the Section 6 co-signing of trust levels 3-4.
- **Certificate Transparency (RFC 6962)** — ATP's transparency log is structurally compatible with CT. Monitors that verify CT logs can be adapted to verify ATP logs with minimal changes.
- **W3C DID Core** — ATP agent identifiers resolve to DID Documents. An identifier whose name holds a character the DID Core `did` syntax does not admit, such as `@` or `/`, has that syntax only in its percent-encoded form, and ATP members and DID Documents carry its unescaped form (Section 3.1).

---

## 1. Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119.

| Term | Definition |
|------|-----------|
| **Agent** | An AI system that performs actions: MCP server, A2A agent, autonomous agent, skill, or AI tool. |
| **Trust Authority** | A server that issues, stores, and verifies ATP trust proofs. |
| **Trust Proof** | A signed assertion about an agent's trust level, issued by a trust authority. |
| **Trust Level** | An integer 0-4 representing the degree of trust. |
| **Transparency Log** | An append-only Merkle tree recording all trust proof issuances and the revocation of every logged trust proof or credential. A revocation of an agent the authority logged nothing for MAY have no log entry (Section 8.1). |
| **Federation** | A network of trust authorities that co-sign trust proofs and sync trust data. |
| **Monitor** | An independent party that audits the transparency log for inconsistencies. |

---

## 2. Conformance Levels

ATP defines three conformance levels. Implementations MUST declare which level they conform to.

### Level 1: Basic Trust (single authority)

An implementation that issues signed trust proofs for agents and resolves agent DIDs. Suitable for a single organization managing its own agents.

Requirements:
- Agent DID resolution (Section 3)
- Trust proof signing and verification (Section 4)
- Discovery endpoint (Section 7)

### Level 2: Auditable Trust (single authority + transparency)

An implementation that additionally logs all trust proof operations in an append-only transparency log. Suitable for a public trust authority that must be auditable.

Requirements:
- All Level 1 requirements
- Transparency log (Section 5)
- Inclusion proof generation and verification
- Revocation infrastructure (Section 8)

### Level 3: Decentralized Trust (federation)

An implementation that participates in a federation of trust authorities, where trust elevation requires multi-authority consensus. Suitable for ecosystem-wide trust infrastructure.

Requirements:
- All Level 2 requirements
- Federation protocol (Section 6)
- Multi-authority co-signing for trust level 3+
- Cross-authority revocation propagation

### 2.1 Conformance testing

Two complementary suites test these levels:

**Byte-stable fixtures** ([`opena2a-standards/atp-conformance`](https://github.com/opena2a-standards/atp-conformance)) — SHA-256-pinned wire artifacts verified by parity-gated Go and Python reference verifiers. An implementation claiming a level MUST produce the pinned verdict on every fixture covering that level's requirements:

| Fixture | Level | Tests | Expected |
|---|---|---|---|
| `trust-proof-baseline.json` | 1 | §4.2 Trust Proof Format, §4.3 Signing | ACCEPT |
| `trust-proof-hybrid.json` | 1 | §4.3 Signing (hybrid ML-DSA-65, FIPS 204) | ACCEPT |
| `trust-proof-expired.json` | 1 | §4.4 Verification step 1 (expiry) | REJECT[EXPIRED] |
| `trust-proof-untrusted-issuer.json` | 1 | §4.4 Verification step 2 (issuer trust) | REJECT[UNTRUSTED_ISSUER] |
| `trust-proof-tampered-signature.json` | 1 | §4.4 Verification step 4 (signature) | REJECT[SIGNATURE_INVALID] |
| `trust-proof-window-exceeds-max.json` | 1 | §4.4 step 5 (validity window, §10.2) | REJECT[SEMANTIC_INVALID] |
| `discovery-valid.json` | 1 | §7.1 Well-Known Endpoint | ACCEPT |
| `transparency-log-sth.json` | 2 | §5.6 Signed Tree Head (RFC 6962 §3.5) | ACCEPT |
| `transparency-inclusion-proof-valid.json` | 2 | §5.4 Inclusion Proof (RFC 6962 §2.1.1 / RFC 9162 §2.1.3.2) | ACCEPT |
| `transparency-inclusion-proof-tampered-path.json` | 2 | §5.4 rule 2 (root recomputation) | REJECT[PROOF_INVALID] |
| `transparency-consistency-proof-valid.json` | 2 | §5.5 Consistency Proof (RFC 6962 §2.1.2 / RFC 9162 §2.1.4.2) | ACCEPT |
| `transparency-consistency-proof-tampered-path.json` | 2 | §5.5 rule 2 (append-only) | REJECT[PROOF_INVALID] |
| `revocation-list-valid.json` | 2 | §8.1 revocation response (structural; its free-text `reason` predates §8.1.1 and is processed as `unspecified`) | ACCEPT |
| `revocation-list-malformed-timestamp.json` | 2 | §8.1 RFC 3339 timestamp rule | REJECT[PARSE_ERROR] |

Not yet covered by fixtures (self-attested against the spec text until fixtures exist; this list is authoritative, and the suite's `notCovered` list can lag it): Section 4.3 signing of a proof served with fractional-second timestamps (1.1); §4.3.1 Sigstore co-signature verification (1.1; this repository's schema checks cover the entry's shape only, and a byte-stable fixture needs a bundle signed through Fulcio and logged in Rekor); §4.4 step 3 rejection of a proof signed by a revoked authority key (Section 8.2); §4.4 step 4 rejection of a proof whose only Ed25519 entry is signed by a key of a DID other than its `issuerDid`; the §4.4 step 4 issuer key set count (Section 7.1.1): a proof signed by `threshold` distinct keys of the set, one signed by fewer, and one whose entries carry the same `keyId` twice (1.1; the Section 4.4.2 proof and its two edits are the three cases, signed under RFC 8032 test keys, and are not suite fixtures); Section 5.2 leaf recomputation from a served entry (1.1); §6 Level 3 federation cosignature (blocked on a second production authority; the Section 4.4.1 proof is co-signed under two RFC 8032 test keys and is not a suite fixture); the Section 7.1 transport rule and the maximum age of a verifier's copy of the discovery document (1.1; client behaviour over the network, which a byte-stable fixture cannot carry); §8.1 response authenticity (the body is unsigned by design — see §8.1); §8.1 entries without a `transparencyLogIndex` (1.1); and §8.1.1 revocation reason codes, a registered code and an unrecognised one processed as `unspecified` (1.1; the `revocation-list-valid` fixture predates them, and the revocation schema refuses its free-text `reason`).

**Live-endpoint scripts** ([`conformance/`](./conformance/) in this repository) — `level1.sh` and `level2.sh` exercise a *running* authority's discovery, resolution, signing, transparency, and revocation endpoints. Fixtures prove wire-format interoperability; the scripts prove an operating deployment. A public authority SHOULD pass both.

---

## 3. Agent Identifiers

### 3.1 DID Format

Every agent in ATP is identified by a Decentralized Identifier (DID) of the did:opena2a method.
Whether an identifier has the W3C DID Core `did` syntax as written depends on its name, as
stated after the examples below.

```
did:opena2a:<agent_type>:<agent_name>
```

Where:
- `agent_type` is a resource type registered in the
  [did:opena2a method specification](https://github.com/opena2a-standards/did-method-opena2a)
  — for agents typically `agent`, `mcp_server`, `skill`, `ai_tool`, or `llm`
  (`a2a_agent` is a deprecated legacy alias of `agent`)
- `agent_name` is the package name in the unescaped form that the
  [did:opena2a method specification](https://github.com/opena2a-standards/did-method-opena2a) Sections 3.1 and 3.1.1
  define for signed artifacts; verifiers compare identifiers as its Section 3.1.1 requires,
  after the decoding of its Section 3.1.2 and the normalization of its Section 3.3, and
  decode or normalize no identifier before verifying a signature over bytes that contain it,
  so the percent-encoded and unescaped forms of one DID compare equal

Examples, in the unescaped form:
```
did:opena2a:mcp_server:@modelcontextprotocol/server-filesystem
did:opena2a:agent:google/weather-agent
did:opena2a:skill:deployment-helper
did:opena2a:ai_tool:langchain
```

Every member that holds an identifier carries this unescaped form: the members that name an
agent (`did`, `agentDid`, and `credentialSubject.id`, which the Verifiable Credential form
of Section 4.6 takes unchanged from `did`), the members that name an authority or a key,
and a DID Document's `id` and each `verificationMethod` `id` (Section 3.2), where
did:opena2a Sections 3.1.1, 3.1.2 and 4.2 require the unescaped form. No member carries
the percent-encoded form.

The W3C DID Core `did` syntax admits in a method-specific identifier only ASCII letters,
digits, `.`, `-`, `_`, `:` and percent-encodings (RFC 3986 Section 2.1). The last two
examples have that syntax as written. The first two do not: the first holds `@` and `/`,
and the second `/`. Such an identifier has the syntax only in its percent-encoded form,
which writes each character of `agent_name` other than an ASCII letter, a digit, `.`, `-`
or `_` as the percent-encoding of its UTF-8 bytes (`%40` for `@`, `%2F` for `/`), and
which compares equal to the unescaped form under the comparison above. Its DID Document,
like the Section 3.2 example, carries the unescaped form, so the document's `id` is outside
the DID Core syntax.

Trust authorities themselves have DIDs:
```
did:opena2a:authority:opena2a.org
did:opena2a:authority:trust.google.com
did:opena2a:authority:security.azure.com
```

### 3.2 DID Document

Resolving a DID MUST return a DID Document conforming to the following structure:

```json
{
  "@context": [
    "https://www.w3.org/ns/did/v1",
    "https://w3id.org/security/suites/ed25519-2020/v1"
  ],
  "id": "did:opena2a:mcp_server:@modelcontextprotocol/server-filesystem",
  "verificationMethod": [{
    "id": "did:opena2a:mcp_server:@modelcontextprotocol/server-filesystem#key-1",
    "type": "Ed25519VerificationKey2020",
    "controller": "did:opena2a:authority:opena2a.org",
    "publicKeyMultibase": "z6Mkf5rGMoatrSj1f..."
  }],
  "service": [
    {
      "id": "#trust-lookup",
      "type": "AgentTrustLookup",
      "serviceEndpoint": "https://api.oa2a.org/api/v1/trust/query?name=..."
    },
    {
      "id": "#trust-proof",
      "type": "AgentTrustProof",
      "serviceEndpoint": "https://api.oa2a.org/api/v1/trust/proof?did=..."
    },
    {
      "id": "#transparency-log",
      "type": "TransparencyLog",
      "serviceEndpoint": "https://api.oa2a.org/api/v1/transparency/trust-proofs"
    }
  ],
  "created": "2026-01-15T10:30:00Z",
  "updated": "2026-03-22T14:00:00Z"
}
```

The `controller` field indicates which trust authority manages this agent's trust assertions. The `verificationMethod` contains the public key used to verify trust proofs for this agent.

### 3.3 DID Resolution

A trust authority MUST provide a DID resolution endpoint:

```
GET /api/v1/did/{did}
```

The `{did}` parameter is the full DID string. Because DIDs contain colons, implementations MUST handle URL-encoded colons or use a wildcard path matcher.

Response: the DID Document as JSON with `Content-Type: application/did+json`.

### 3.4 Integration with A2A Agent Cards

A2A agents that participate in ATP SHOULD include their DID and a current trust proof in their agent card (`/.well-known/agent-card.json`):

```json
{
  "name": "Weather Agent",
  "description": "Provides weather forecasts",
  "url": "https://weather.example.com",
  "capabilities": ["weather_lookup"],
  "atp": {
    "did": "did:opena2a:agent:weather-agent",
    "trustProof": { ... },
    "trustAuthorityDid": "did:opena2a:authority:opena2a.org"
  }
}
```

An A2A client receiving a task delegation SHOULD verify the delegating agent's trust proof before accepting the task.

---

## 4. Trust Proofs

### 4.1 Trust Levels

ATP defines five trust levels. This table is the one home of the level numbers and
names the family uses; other specifications cite it rather than restate it, and
[`registries/trust-levels.json`](./registries/trust-levels.json) is generated from it.

<!-- opena2a-definition: trust-levels -->
| Level | Name | Meaning | Requirements |
|-------|------|---------|-------------|
| 0 | Blocked | Known malicious or critically vulnerable | Active threat or critical unpatched vulnerability |
| 1 | Warning | Significant security concerns | High-severity findings, behavioral violations |
| 2 | Listed | Indexed, not yet evaluated | Exists in a package registry, no security assessment |
| 3 | Scanned | Passed automated security assessment | Static + semantic analysis passed, SLSA L1+ |
| 4 | Verified | Full verification, multi-authority consensus | Publisher verified, 30+ days observed, federation co-signed |

Trust levels 0-2 can be assigned by a single trust authority. Trust levels 3-4 MUST be co-signed by at least one additional authority in Level 3 conforming implementations (Section 6).

<!-- opena2a-definition: trust-score-scale -->
`trustScore` MUST be a number on the 0.0-1.0 scale everywhere in the family. The one
exception is frozen: ATX 1.1 credentials carry `trustScore` on a 0-100 wire scale because
their signatures cover its string encoding; a verifier converts by dividing by 100, and
ATX 2.0 adopts this scale. The block below is machine-readable for the family drift gate.

```json
{
  "scale": {"min": 0.0, "max": 1.0},
  "exceptions": [
    {"repo": "atx-spec", "file": "schemas/atx-credential-v1.1.schema.json",
     "path": "properties.trustScore.maximum", "value": 100,
     "reason": "ATX 1.1 wire encoding is frozen (core.md section 1.3a.2 rule 3)"},
    {"repo": "atx-conformance", "file": "schemas/vendor/atx-spec/atx-credential-v1.1.schema.json",
     "path": "properties.trustScore.maximum", "value": 100,
     "reason": "byte-exact vendored copy of the frozen ATX 1.1 schema"}
  ]
}
```

### 4.2 Trust Proof Format

A trust proof is a signed assertion about an agent's trust level:

```json
{
  "did": "did:opena2a:mcp_server:agent_conformance_test_001",
  "trustLevel": 3,
  "trustScore": 0.825,
  "verdict": "passed",
  "issuedAt": "2026-05-23T12:00:00Z",
  "expiresAt": "2026-05-24T06:00:00Z",
  "issuerDid": "did:opena2a:authority:opena2a.org",
  "signatures": [
    {
      "keyId": "did:opena2a:authority:opena2a.org#key-1",
      "algorithm": "Ed25519",
      "value": "L6Q6Dh+zPLq+BB9NutK9OV+zX2/cxbSd33k23OwZxmhvlJr+I5/eEDdcxEnSHpgqRFFLt/+b19IMb1mNseWtBw=="
    }
  ],
  "transparencyLogIndex": 42
}
```

<!-- opena2a-definition: trust-verdict -->
`verdict` is the proof outcome, an axis distinct from the trust level names of
Section 4.1, and its value set is frozen in the rc1 canonical string (Section 4.3).

The example is the suite's `trust-proof-baseline` fixture bytes — a proof that
verifies against the reference verifiers. Its 18-hour window sits inside the
Section 10.2 maximum that Section 4.4 step 5 enforces. `verdict` is one of `passed`,
`warning`, `blocked`, `listed`, `verified`, `unknown`; `trustScore` is on the
0.0-1.0 scale (formatted `%.6f` inside the §4.3 canonical string). The
ATX v1.1 fields (the Section 4.6 set) are signed only inside the ATX credential's
`JCS(TBS)` (atx-spec core.md Section 1.3a.2), never in the rc1 trust-proof canonical
string, and are omitted here; `slsaLevel` is illustrative and signed nowhere. The machine-readable
shape is [`schemas/trust-proof-v1.schema.json`](./schemas/trust-proof-v1.schema.json).

### 4.3 Signing

Trust proofs MUST be signed using Ed25519 (RFC 8032).

The signature MUST be computed over a canonical byte representation of the proof payload, NOT over a JSON serialization (JSON field ordering is non-deterministic). The canonical representation is:

```
canonical = "{did}|{trustLevel}|{trustScore:.6f}|{verdict}|{issuedAt RFC3339}|{expiresAt RFC3339}|{issuerDid}"
signature = Ed25519.Sign(privateKey, canonical)
```

`issuedAt` and `expiresAt` enter the canonical string as RFC 3339 UTC in whole seconds,
grammar `YYYY-MM-DDTHH:MM:SSZ`: the instant converted to UTC, any fractional seconds
dropped (not rounded), and a `Z` suffix. An authority MUST serve both members in exactly
the form it signed, so the string is computable from the served proof with no second
encoding. A verifier MUST reduce each served timestamp to that form before it builds the
string, so a proof served with fractional seconds still verifies:

| Served | In the canonical string |
|---|---|
| `2026-05-23T12:00:00Z` | `2026-05-23T12:00:00Z` |
| `2026-10-12T02:57:21.581346834Z` | `2026-10-12T02:57:21Z` |
| `2026-10-12T02:57:21.999Z` | `2026-10-12T02:57:21Z` |
| `2026-10-11T20:57:21.5-06:00` | `2026-10-12T02:57:21Z` |

Implementations SHOULD also support hybrid Ed25519 + ML-DSA-65 (FIPS 204) dual signatures for post-quantum readiness. In hybrid mode, both signatures MUST be present and both MUST verify:

```json
"signatures": [
  {
    "keyId": "did:opena2a:authority:opena2a.org#key-v3",
    "algorithm": "Ed25519",
    "value": "base64-ed25519-signature"
  },
  {
    "keyId": "did:opena2a:authority:opena2a.org#pqc-v1",
    "algorithm": "ML-DSA-65",
    "value": "base64-mldsa65-signature"
  }
]
```

#### 4.3.1 Sigstore co-signature

A trust proof MAY carry a co-signature made with Sigstore keyless signing in addition to
the authority's signatures: the co-signer authenticates to an OpenID Connect provider,
receives a short-lived signing certificate from a Fulcio certificate authority, signs the
Section 4.3 canonical string, and records the signature in a Rekor transparency log. The
co-signature binds the proof to that identity in a public log the authority does not
operate. It never replaces an authority signature: the proof still carries the Ed25519
entry Section 4.3 requires, and a Sigstore entry does not count toward Section 4.4 step 7
or the Section 6 co-signing of trust levels 3-4.

A co-signature is one entry of `signatures[]`, with no `value` member:

| Member | Value |
|---|---|
| `algorithm` | `Sigstore` |
| `keyId` | The certificate identity: the Subject Alternative Name (a URI or an email address) of the bundle's signing certificate. |
| `bundle` | A Sigstore bundle with media type `application/vnd.dev.sigstore.bundle.v0.3+json` in its protobuf JSON form. Its `messageSignature` is over the UTF-8 bytes of the Section 4.3 canonical string, `verificationMaterial.certificate` is the signing certificate, and `verificationMaterial.tlogEntries` holds at least one `hashedrekord` entry with its `inclusionProof`. A bundle with a DSSE envelope, a bare public key or a certificate chain in place of these is refused. |

The example below is the Section 4.2 proof with a co-signature added. It shows the shape
only: its signature and bundle values are placeholders, so it does not verify.

```json
{
  "did": "did:opena2a:mcp_server:agent_conformance_test_001",
  "trustLevel": 3,
  "trustScore": 0.825,
  "verdict": "passed",
  "issuedAt": "2026-05-23T12:00:00Z",
  "expiresAt": "2026-05-24T06:00:00Z",
  "issuerDid": "did:opena2a:authority:opena2a.org",
  "signatures": [
    {
      "keyId": "did:opena2a:authority:opena2a.org#key-1",
      "algorithm": "Ed25519",
      "value": "ZWQyNTUxOQ=="
    },
    {
      "keyId": "https://github.com/example-org/authority/.github/workflows/cosign.yml@refs/heads/main",
      "algorithm": "Sigstore",
      "bundle": {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {
          "certificate": { "rawBytes": "Y2VydGlmaWNhdGU=" },
          "tlogEntries": [
            {
              "logIndex": "1847300",
              "logId": { "keyId": "bG9nLWlk" },
              "kindVersion": { "kind": "hashedrekord", "version": "0.0.1" },
              "integratedTime": "1779537660",
              "inclusionPromise": { "signedEntryTimestamp": "c2V0" },
              "inclusionProof": {
                "logIndex": "1847300",
                "rootHash": "cm9vdA==",
                "treeSize": "1847301",
                "hashes": ["aGFzaA=="],
                "checkpoint": { "envelope": "checkpoint placeholder" }
              },
              "canonicalizedBody": "Ym9keQ=="
            }
          ]
        },
        "messageSignature": {
          "messageDigest": { "algorithm": "SHA2_256", "digest": "ZGlnZXN0" },
          "signature": "c2lnbmF0dXJl"
        }
      }
    }
  ],
  "transparencyLogIndex": 42
}
```

A verifier checks a Sigstore entry as part of Section 4.4 step 4, against a Sigstore
trusted root (the Fulcio certificate authorities, the Rekor log keys and any timestamp
authorities) that it obtained out of band, normally from the Sigstore TUF repository.
Every rule below MUST pass; a failure rejects the proof with category `SIGNATURE_INVALID`.

1. **Message.** `messageSignature.messageDigest.digest` equals the digest, under
   `messageDigest.algorithm`, of the canonical string the verifier builds from the proof
   (Section 4.3), and `messageSignature.signature` verifies over those bytes under the
   public key of the signing certificate.
2. **Transparency-log inclusion.** At least one entry of `tlogEntries` is a `hashedrekord`
   entry whose `canonicalizedBody` records the same signature, certificate and digest,
   whose `logId` names a Rekor log in the trusted root, and whose `inclusionProof` verifies
   against a checkpoint signed by that log's key. The signing time is either a verified
   RFC 3161 timestamp in `timestampVerificationData` or the entry's `integratedTime` as
   covered by its `inclusionPromise`.
3. **Certificate.** The signing certificate chains to a Fulcio certificate authority in the
   trusted root, and the signing time falls inside the certificate's validity period.
4. **Identity.** The certificate's Subject Alternative Name equals `keyId`, and that name,
   together with the OpenID Connect issuer the certificate records (Fulcio extension OID
   1.3.6.1.4.1.57264.1.8, or 1.3.6.1.4.1.57264.1.1 in older certificates), matches an
   identity the verifier accepts as a co-signer for `issuerDid`. The verifier takes the
   accepted identities from its own configuration, never from the proof or the bundle: any
   party can obtain a Fulcio certificate, so a valid one proves who signed, not that the
   signer may co-sign.

Section 4.4 step 3 does not apply to a Sigstore entry: the key is the certificate's, and
rules 3 and 4 take the place of the key lookup. A verifier that does not implement this
subsection cannot verify a Sigstore entry, so step 4 rejects a proof that carries one. The
Rekor log is not the Section 5 transparency log: rule 2 proves that the co-signature was
published, and step 6 still governs `transparencyLogIndex`.

### 4.4 Verification

A verifier MUST perform the following checks in order:

1. **Expiry:** `expiresAt` MUST be in the future. Expired proofs MUST be rejected.
2. **Issuer:** `issuerDid` MUST resolve to a known trust authority.
3. **Key lookup:** `signatures[*].keyId` MUST resolve to a valid, non-revoked public key. A Sigstore entry is checked by Section 4.3.1 rules 3 and 4 instead.
4. **Signature:** Every entry in `signatures[]` MUST verify against the canonical payload (a Sigstore entry under the Section 4.3.1 rules), and a proof that declares an ML-DSA-65 entry MUST also carry a verifying Ed25519 entry (the family signature gate, AAP Section 9.4). Every proof MUST carry a verifying Ed25519 entry whose `keyId` resolves to a key of `issuerDid` (Section 4.3). A Sigstore entry never satisfies this, so a proof whose only signatures are Sigstore entries is rejected. When the discovery document of `issuerDid` declares an issuer key set (Section 7.1.1), the proof MUST also meet that set, as the issuer key set count after this list defines.
5. **Semantic validation:**
   - `trustLevel` MUST be 0-4
   - `trustScore` MUST be on the Section 4.1 scale (0.0-1.0)
   - `verdict` MUST be one of: `passed`, `warning`, `blocked`, `listed`, `verified`, `unknown`
   - `issuedAt` MUST be before `expiresAt`
   - `expiresAt` MUST NOT be more than 24 hours after `issuedAt` (the Section 10.2 maximum); a proof declaring a longer window is rejected with category `SEMANTIC_INVALID`, with no skew tolerance.
6. **Transparency log (Level 2+):** If `transparencyLogIndex` is present, the verifier SHOULD verify inclusion against the authority's transparency log.
7. **Multi-signature (Level 3):** For trust levels 3-4, at least two signatures from distinct authorities MUST be present: the Ed25519 entry step 4 requires, under a key of `issuerDid`, and an Ed25519 entry that verifies in step 4 under a key of a second trust authority. The second authority is a known trust authority, as step 2 requires of `issuerDid`: the verifier knows it from its own configuration, never because the proof or the issuer's discovery document names it. Two authorities are distinct only when their DIDs differ and no public key is a key of both, so a key published under two DIDs never counts as a second authority. An ML-DSA-65 entry, the second signature of hybrid mode, is not a second authority, and a Sigstore co-signature (Section 4.3.1) is not an authority signature. A proof that fails this step is rejected with category `SIGNATURE_INVALID`. Section 4.4.1 is a proof that passes this step.

**Issuer key set count.** A proof meets an issuer key set when at least `threshold` distinct
keys of the set signed it. Each entry of `keyIds` counts once when an Ed25519 entry of
`signatures[]` whose `keyId` equals it verifies, however many entries carry that `keyId`; an
entry whose `keyId` is not in `keyIds`, an ML-DSA-65 entry and a Sigstore entry count toward
no key. A proof that does not meet the set is rejected at step 4 with category
`SIGNATURE_INVALID`, and so is every proof of an authority whose set breaks the Section 7.1.1
rules. The keys of a set are one authority's keys, so they never count as the distinct
authorities of step 7. Section 4.4.2 is a proof that meets the set of the Section 7.1.1
example.

Step 3 checks the authority's signing keys against key revocation (Section 8.2). Revocation
of the agent itself is Section 8.1: a verifier that reads the revocation list applies an
entry whose `agentDid` is the proof's `did`, the two compared as Section 3.1 compares
identifiers, whether or not the entry carries a `transparencyLogIndex`, and requires no
inclusion proof for an entry without one (an agent revoked before the authority logged
anything for it).

#### 4.4.1 Two-authority proof (Level 3)

The proof below is the Section 4.2 proof co-signed by a second authority: beside the
issuer's entry from Section 4.2, it carries an Ed25519 entry from
`did:opena2a:authority:cosigner.example` over the same Section 4.3 canonical string. Both
keys are fixture keys. The issuer's is the `#key-1` key of the Section 7.1 example, the
RFC 8032 Section 7.1 TEST 1 key, and the co-signer's is the TEST 2 key. RFC 8032 publishes
the secret key of each, so anyone can sign with them: the proof shows the wire form and the
step 7 rule, not a federation in operation.

| Authority | `keyId` | Ed25519 public key (hex) |
|---|---|---|
| Issuer | `did:opena2a:authority:opena2a.org#key-1` | `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a` |
| Co-signer | `did:opena2a:authority:cosigner.example#key-1` | `3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c` |

```json
{
  "did": "did:opena2a:mcp_server:agent_conformance_test_001",
  "trustLevel": 3,
  "trustScore": 0.825,
  "verdict": "passed",
  "issuedAt": "2026-05-23T12:00:00Z",
  "expiresAt": "2026-05-24T06:00:00Z",
  "issuerDid": "did:opena2a:authority:opena2a.org",
  "signatures": [
    {
      "keyId": "did:opena2a:authority:opena2a.org#key-1",
      "algorithm": "Ed25519",
      "value": "L6Q6Dh+zPLq+BB9NutK9OV+zX2/cxbSd33k23OwZxmhvlJr+I5/eEDdcxEnSHpgqRFFLt/+b19IMb1mNseWtBw=="
    },
    {
      "keyId": "did:opena2a:authority:cosigner.example#key-1",
      "algorithm": "Ed25519",
      "value": "kALLXZaZIunrKWn0ZmcPGUEnhndqWYegrzrCnvSiq2nmKbHBsGTPAdi9rpocLxrxrOLCk6vruTwK8PaKKbDjAg=="
    }
  ],
  "transparencyLogIndex": 42
}
```

Under the keys in the table both entries verify (step 4), and their DIDs and their keys
differ, so the proof passes step 7. Without the co-signer's entry it is the Section 4.2
proof, which carries one authority's signature and so fails step 7.
`scripts/validate_examples.py` in this repository verifies both signatures, and checks that
the proof passes step 7 and fails it without the co-signer's entry. The Python client in
[`clients/`](./clients/README.md) applies step 7 when `verify_trust_proof` is given
`second_authorities`; its tests verify this proof with the co-signer's key there, and reject
it at step 7 without the co-signer's entry.

#### 4.4.2 Issuer key set proof

The proof below is signed over the Section 4.3 canonical string by two keys of the 2-of-3
issuer key set of the Section 7.1.1 example: `#key-1` and `#key-2` of
`did:opena2a:authority:example.org`, the authority its `issuerDid` names. The three keys of
that example are fixture keys: `#key-1` is the RFC 8032 Section 7.1 TEST 2 key, `#key-2` the
TEST 3 key and `#key-3` the TEST SHA(abc) key. RFC 8032 publishes the secret key of each, so
anyone can sign with them: the proof shows the wire form and the count, not a key set in
operation. Its trust level is 2, so step 7 does not apply to it.

```json
{
  "did": "did:opena2a:mcp_server:agent_conformance_test_001",
  "trustLevel": 2,
  "trustScore": 0.7432,
  "verdict": "listed",
  "issuedAt": "2026-10-12T12:00:00Z",
  "expiresAt": "2026-10-13T06:00:00Z",
  "issuerDid": "did:opena2a:authority:example.org",
  "signatures": [
    {
      "keyId": "did:opena2a:authority:example.org#key-1",
      "algorithm": "Ed25519",
      "value": "SklhfFzLGK1jvjFRb7bm40AKkyKBGCAiW5ALtQFSI2ZScvSQODbfU7A2Gi3I9dx6EkiqviQiU3XUmC+q9PA+DA=="
    },
    {
      "keyId": "did:opena2a:authority:example.org#key-2",
      "algorithm": "Ed25519",
      "value": "mCHwLqppDWbFQ8dpks+I5ukxBC5+FCIIC3O3fyKmrNH5Tv2sDwAyRdJkXesf22ZdrdJ+Yl21C1qkiwgTGyu1CQ=="
    }
  ]
}
```

Under the keys of the Section 7.1.1 example both entries verify (step 4), and they carry two
different keys of the set, so the proof meets its `threshold` of 2. Two edits of the proof are
rejected at step 4 with category `SIGNATURE_INVALID`, each because one key of the set signed
it: the proof without the `#key-2` entry, and the proof with the `#key-1` entry in place of
the `#key-2` entry, whose two entries carry the same `keyId` and count as one key. The proof
and its two edits are the three cases Section 2.1 lists for the count.
`scripts/validate_examples.py` in this repository verifies both signatures, and checks that
the proof meets the set and that each edit breaks the count and no other rule of steps 3, 4
and 7.

### 4.5 Proof Retrieval

```
GET /api/v1/trust/proof?did={did}
```

Returns the current trust proof for the given DID. The proof MUST be cached by the authority for its validity period (default: 24 hours). Clients SHOULD cache proofs locally and reuse them within the validity window.

```
POST /api/v1/trust/verify
Content-Type: application/json

{ ...trust proof... }
```

Verifies a trust proof against the authority's public keys and transparency log. Returns verification result.

### 4.6 Agent Trust eXtension (ATX)

The Agent Trust eXtension (ATX) is the credential format defined by ATP for AI agents specifically. ATX builds on the base trust proof in Section 4.2 and adds agent-specific claims that generic credential formats do not encode.

The base trust proof (Section 4.2) is what ships at v1.0.0-rc1 and is what the canonical signing form in Section 4.3 covers. The fields below marked "ATX v1.1" are the agent-specific claims of the ATX 1.1 credential: the reference issuer signs them inside the ATX `JCS(TBS)` exactly as [atx-spec core.md Section 1.3a.2](https://github.com/opena2a-standards/atx-spec/blob/main/core.md) lists them (the registry builds that projection field for field), and they are never part of the Section 4.3 trust-proof canonical string. A trust proof and an ATX credential are two signed artifacts with two canonical forms.

> **Editorial note (2026-09-08).** Earlier revisions marked these fields as proposed v1.1 extensions, a status that described the ATP v1.0.0-rc1 trust proof and was read as "unsigned". The ATX 1.1 format has been final since July 2026 and its issuer signs every field in the table below; the status column now says what is signed and where.

#### Schema

| Field | Status | Description |
|-------|--------|-------------|
| did, trustLevel, trustScore, verdict, issuedAt, expiresAt, issuerDid, signatures | Shipped (Section 4.3 canonical string and its signatures) | Base trust proof. See Section 4.2. |
| version | ATX v1.1 (signed in the ATX TBS, atx-spec Section 1.3a.2) | The agent's own version, as atx-spec core.md Section 1.1 has it (for example `2.1.4`). It describes the subject. The credential's format version is `atcVersion` (Section 10.4), which this table does not list. |
| capabilities | ATX v1.1 (signed in the ATX TBS, atx-spec Section 1.3a.2) | Declared capability set: the operations the agent's build is attested to be able to perform. It is not a grant of permission. Whether the agent may perform an operation is the decision of the relying party's policy, which can take the verified set as one input. |
| buildAttestation | ATX v1.1 (signed in the ATX TBS, atx-spec Section 1.3a.2) | SLSA-compatible build provenance digest. |
| behavioralProfile | ATX v1.1 (signed in the ATX TBS, atx-spec Section 1.3a.2) | Observed behavior baseline. Checksum and observation window. |
| scanSummary | ATX v1.1 (signed in the ATX TBS, atx-spec Section 1.3a.2) | HackMyAgent and equivalent scanner results at issuance time. |
| declaredPurpose | ATX v1.1 (signed in the ATX TBS, atx-spec Section 1.3a.2) | Optional structured declaration of what the agent is *for* (category, taskScopes, capabilityJustification, autonomy, dataScopes, egressScopes). Identity/attestation claim and an offline detection signal only — never an authorization input. When present it is covered by the v1.1 signed payload. See [`atx-spec` core.md §1.5](https://github.com/opena2a-org/atx-spec). |

Note: Section 4.2 shows `transparencyLogIndex` in its example payload; it is not one of the seven fields the Section 4.3 canonical form covers. `scanSummary` is not in that example: it is an ATX v1.1 claim, and ATX signs it inside its v1.1 TBS so that its shape and semantics can be standardized.

#### Reference Example

See `examples/atx-example.json` for an illustrative v1.1-draft proof showing all ATX v1.1 fields. The example is informational and is not a verifiable proof.

#### Verifiable Credential Form

An ATX credential is not a [W3C Verifiable Credentials Data Model 2.0](https://www.w3.org/TR/vc-data-model-2.0/) document as issued: it carries none of the four properties that data model requires (`@context`, `type`, `issuer`, `credentialSubject`). It does carry an issuer, a subject and claims, under other names. The table below is the mapping from an ATX credential to that data model's structure. Each row places one member; a member the table does not name has no place in the mapped form. The table has no row for `atcVersion`, the member that declares a credential's own version inside its signed bytes (Section 10.4), so the mapping is for an ATX credential that does not carry it: the mapped form of a credential that carries it would leave out a member its signatures cover, and reading the table right to left would not recover that credential.

| ATX member | Verifiable Credential property | Value |
|------------|--------------------------------|-------|
| (none) | `@context` | `["https://www.w3.org/ns/credentials/v2", {"@vocab": "https://specs.opena2a.org/ns/atx#"}]` |
| (none) | `type` | `["VerifiableCredential", "AtxCredential"]` |
| `issuerDid` | `issuer` | unchanged |
| `did` | `credentialSubject.id` | unchanged |
| `version` | `credentialSubject.version` | unchanged |
| `issuedAt` | `validFrom` | unchanged |
| `expiresAt` | `validUntil` | unchanged |
| `trustLevel` | `credentialSubject.trustLevel` | unchanged |
| `trustScore` | `credentialSubject.trustScore` | unchanged |
| `verdict` | `credentialSubject.verdict` | unchanged |
| `capabilities` | `credentialSubject.capabilities` | unchanged |
| `buildAttestation` | `credentialSubject.buildAttestation` | unchanged |
| `behavioralProfile` | `credentialSubject.behavioralProfile` | unchanged |
| `scanSummary` | `credentialSubject.scanSummary` | unchanged |
| `declaredPurpose` | `credentialSubject.declaredPurpose` | unchanged |
| `signatures` | `signatures` | unchanged |

The first `@context` item is the base context the data model requires. The second expands `AtxCredential` and the ATX member names in the table to IRIs under `https://specs.opena2a.org/ns/atx#`, so the mapped form needs no context document beyond the base one. `signatures` describes the credential, not its subject, and stays at the top level. `version` is the agent's version, as in [atx-spec core.md Section 1.1](https://github.com/opena2a-standards/atx-spec/blob/main/core.md), so it is a claim about the subject and moves to `credentialSubject.version`.

`validFrom` and `validUntil` take XML Schema `dateTimeStamp` values. An ATX timestamp is one when it is written with an uppercase `T` and either `Z` or a numeric offset, as in `examples/atx-example.json`.

No row changes a value, so reading the table right to left recovers the ATX credential. The mapped form has these limits:

- The mapped form has the structure of a credential in that data model. It is not a conforming verifiable credential, which is secured by a securing mechanism the data model recognizes, such as a Data Integrity proof or a JOSE or COSE envelope. ATP defines no such mechanism for ATX in this revision, and `signatures` is not a `proof`.
- The ATX signatures cover the ATX credential's own canonical form, not the mapped form. A verifier recovers the ATX credential and verifies that; the structure of the mapped form is not evidence of validity.
- The signatures cover nothing the table does not carry. A property the table does not produce (an added claim under `credentialSubject`, a `credentialStatus`) is unsigned unless a Verifiable Credentials securing mechanism covers it.

[`examples/atx-vc-example.json`](./examples/atx-vc-example.json) is `examples/atx-example.json` in this form, and [`schemas/atx-vc-v1.schema.json`](./schemas/atx-vc-v1.schema.json) is the machine-readable shape. `scripts/validate_examples.py` validates the example against the schema and fails when it differs from this table applied to `examples/atx-example.json`; it does not run a JSON-LD processor. Like its source, the example is illustrative: its signature values are placeholders and it does not verify.

#### Why ATX

DIDs answer who an agent is. ATX answers what the agent is attested to be able to do (`capabilities`), what its provenance is (`buildAttestation`), what its observed behavior looks like (`behavioralProfile`), and what scanners have verified it (`scanSummary`). The W3C Verifiable Credentials Data Model 2.0 supports the issuer, subject, and claims pattern. ATX uses that pattern with agent-specific claims tuned for short TTLs, behavioral attestation, and continuous re-verification.

---

## 5. Transparency Log

### 5.1 Structure

The ATP transparency log is an append-only Merkle tree compatible with RFC 6962 (Certificate Transparency).

Each leaf in the tree represents a trust event. A served entry carries the log-assigned
members (`logIndex`, `previousHash`, and any `leafHash` or Merkle member), the `timestamp`,
the entry type as both its registered name (`entryType`) and its registered byte
(`entryTypeByte`), and a `data` object whose members are fixed per type:

```json
{
  "logIndex": 1847293,
  "timestamp": "2026-03-22T14:00:00Z",
  "entryType": "trust_proof_issued",
  "entryTypeByte": 1,
  "data": {
    "agentDid": "did:opena2a:mcp_server:@modelcontextprotocol/server-filesystem",
    "trustLevel": 3,
    "trustScore": 0.82,
    "verdict": "passed",
    "proofHash": "SHA256:abc123...",
    "signingKeyId": "did:opena2a:authority:opena2a.org#key-v3",
    "expiresAt": "2026-03-23T14:00:00Z"
  },
  "previousHash": "SHA256:def456..."
}
```

#### 5.1.1 Entry type registry

This table is the one home of the transparency-log entry types for the OpenA2A
specification family; ATX and the reference implementation cite it, and
[`registries/transparency-entry-types.json`](./registries/transparency-entry-types.json)
is generated from it. Bytes `0x01` to `0x7F` are assigned only by a revision of this
specification; a leaf carrying an unassigned byte in that range is non-conforming. Bytes
`0x80` to `0xFE` are private use: an authority MAY log its own event types there, their
names are unregistered and MUST NOT equal a registered name, and a conforming verifier or
monitor treats a private-use leaf as opaque (inclusion is verified, the content is never
interpreted). `0x00` and `0xFF` are reserved and never assigned. Digest members are the
string `SHA256:` followed by 64 lowercase hexadecimal characters; a `?` marks an OPTIONAL
member; every `data` object is closed (no member outside its row).

<!-- opena2a-definition: transparency-entry-types -->
| Name | Byte | Data members | Since |
|------|------|--------------|-------|
| `trust_proof_issued` | 0x01 | agentDid, trustLevel, trustScore, verdict, proofHash (over the Section 4.3 canonical string bytes), signingKeyId, expiresAt | 1.0.0-rc1 |
| `trust_proof_revoked` | 0x02 | agentDid, reason, revokedByKeyId, proofHash? | 1.0.0-rc1 |
| `trust_level_changed` | 0x03 | agentDid, previousLevel, newLevel, previousScore?, newScore?, reason? | 1.0.0-rc1 |
| `key_rotated` | 0x04 | authorityDid, keyId, action (`added` or `retired`), algorithm | 1.0.0-rc1 |
| `key_revoked` | 0x05 | authorityDid, keyId, reason | 1.0.0-rc1 |
| `authority_joined` | 0x06 | authorityDid, tier (a Section 6.1 tier name) | 1.0.0-rc1 |
| `authority_suspended` | 0x07 | authorityDid, reason, suspendedByDid | 1.0.0-rc1 |
| `atx_issued` | 0x08 | agentDid, atxVersion, credentialDigest (over the signed `JCS(TBS)` bytes), contentHash, trustLevel, trustScore, buildAttestationDigest? | 1.1.0 |
| `atx_revoked` | 0x09 | agentDid, credentialDigest, reason, revokedByKeyId | 1.1.0 |
| `work_attestation` | 0x0A | producerDid, predicateType, payloadDigest (over the DSSE payload bytes as transmitted), subjects[]? (each `{name, digest}`) | 1.1.0 |
| `work_attestation_superseded` | 0x0B | producerDid, supersededDigest, supersedingDigest, reason? | 1.1.0 |
| `work_attestation_refuted` | 0x0C | refuterDid, refutedDigest, reason, evidenceDigest? | 1.1.0 |

`atx_issued` and `atx_revoked` are distinct from the trust-proof events because a trust
proof and an ATX credential are two signed artifacts with two canonical forms (Section 4.6).
The registered name and the registered byte of a served entry MUST agree with this table;
a verifier rejects an entry where they do not. The `reason` of a `trust_proof_revoked` or
`atx_revoked` entry is a Section 8.1.1 code, the same code the Section 8.1 entry anchored
at that log index carries.

### 5.2 Leaf Hash

```
leaf_hash = SHA-256(0x00 || timestamp || entry_type_byte || entry_data)
```

where `timestamp` is the UTF-8 bytes of the served `timestamp` member (RFC 3339 UTC,
grammar `YYYY-MM-DDTHH:MM:SS(.fff)?Z`, so the leaf is computable from the served entry
with no second encoding), `entry_type_byte` is the one octet registered in Section 5.1.1,
and `entry_data` is `JCS(data)` (RFC 8785, the canonicalization the family already pins for
ATX). The concatenation is unambiguous: the timestamp ends in `Z`, the byte is one octet,
and JCS output begins with `{`. `logIndex`, `previousHash` and any `leafHash` or Merkle
member are assigned by the log and are outside the hash.

The `0x00` prefix distinguishes leaf hashes from internal node hashes (RFC 6962 Section 2.1).

**Leaf-format boundary.** A log that was built before this revision publishes
`leafFormatSince` in its discovery document (Section 7.1): the first `logIndex` whose leaf
was hashed as above. Absent, the whole log conforms. Below the boundary a verifier checks
inclusion against the served `leafHash` only and MUST report the result as
inclusion-verified with the entry binding unverifiable; at or above it a verifier MAY
recompute the leaf from the served entry and MUST reject a mismatch, and a monitor flags
every mismatch it finds there.

### 5.3 Merkle Tree Hash

```
MTH({}) = SHA-256()                                    (empty tree)
MTH({d0}) = SHA-256(0x00 || d0)                        (one entry)
MTH(D) = SHA-256(0x01 || MTH(D[0:k]) || MTH(D[k:n]))  (n > 1)
```

Where `k` is the largest power of 2 less than `n`. This matches RFC 6962 Section 2.1.

### 5.4 Inclusion Proof

A client can verify that a specific trust proof was logged:

```
GET /api/v1/transparency/proof/{logIndex}
```

Returns the RFC 6962 Section 2.1.1 audit path from the leaf at `logIndex` to
a signed tree head:

```json
{
  "logIndex": 3,
  "leafHash": "SHA256:84d97aa4077eeac650af60087fd7afacea40531a4a54f8bb65e96d8faf1fa330",
  "auditPath": [
    "SHA256:2ec6c337f1120d96c0637e95752a84fc036530d3ecd1010a0432aa5aaa23515e",
    "SHA256:668630319b60c026a6a07a8780bc7e0e55a1f7e2d53ae3451211612416abeb63",
    "SHA256:d55d7780c96a0827bc35955770876e56c293b53ff4e9e496473617acf84f7699"
  ],
  "signedTreeHead": {
    "treeSize": 8,
    "timestamp": "2026-05-23T00:00:00Z",
    "rootHash": "SHA256:ec38a2f3312fb0ad6b2ee34f2abcc0a3dbf28c82444da038b5f3505ad3eada9e",
    "signedBy": "did:opena2a:authority:opena2a.org#key-1",
    "signature": "6E6qwYGiz+VzpAm3fITM7L93+IS/5UfFKFmCIbWJjXNKGEmF9O+IgeMIf25iczVguIVpne7esoD5E2NY0qX+CA=="
  }
}
```

The example is the suite's `transparency-inclusion-proof-valid` fixture bytes
(entry 3 of the suite's deterministic 8-leaf tree). All four members are
REQUIRED. `leafHash` is the RFC 6962 leaf hash (`SHA-256(0x00 || entry)`) of
the logged entry, `auditPath` lists sibling hashes leaf-to-root, and every
hash is spelled `SHA256:<64 lowercase hex>`. A verifier MUST accept the proof
only if BOTH hold, evaluated in this order:

1. `signedTreeHead` verifies per §5.6 (reject category `SIGNATURE_INVALID`).
2. Recomputing the root from `leafHash` along `auditPath` — the algorithm of
   RFC 9162 Section 2.1.3.2, with `logIndex` and `signedTreeHead.treeSize` as
   the leaf index and tree size — reproduces `signedTreeHead.rootHash`
   exactly (reject category `PROOF_INVALID`).

The machine-readable shape is
[`schemas/inclusion-proof-v1.schema.json`](./schemas/inclusion-proof-v1.schema.json).

### 5.5 Consistency Proof

A monitor can verify that the log is append-only (no entries were deleted or modified):

```
GET /api/v1/transparency/consistency?from={oldSize}&to={newSize}
```

Returns the RFC 6962 Section 2.1.2 consistency proof between two tree states,
together with both signed tree heads:

```json
{
  "fromSize": 4,
  "toSize": 8,
  "consistencyPath": [
    "SHA256:d55d7780c96a0827bc35955770876e56c293b53ff4e9e496473617acf84f7699"
  ],
  "fromSignedTreeHead": {
    "treeSize": 4,
    "timestamp": "2026-05-22T00:00:00Z",
    "rootHash": "SHA256:c129e42e800e0d7b8cc86cfb23048830a56e6e9453797703f874089b7265dbce",
    "signedBy": "did:opena2a:authority:opena2a.org#key-1",
    "signature": "D++h/JN7ZSyCF4xqDOtAUIIoBULBciQicpoW4Y3DNOr3/LPrVa1a1GW7GbCU1OIZ4v8iPKxqTR82BmvDPfybBw=="
  },
  "toSignedTreeHead": {
    "treeSize": 8,
    "timestamp": "2026-05-23T00:00:00Z",
    "rootHash": "SHA256:ec38a2f3312fb0ad6b2ee34f2abcc0a3dbf28c82444da038b5f3505ad3eada9e",
    "signedBy": "did:opena2a:authority:opena2a.org#key-1",
    "signature": "6E6qwYGiz+VzpAm3fITM7L93+IS/5UfFKFmCIbWJjXNKGEmF9O+IgeMIf25iczVguIVpne7esoD5E2NY0qX+CA=="
  }
}
```

The example is the suite's `transparency-consistency-proof-valid` fixture
bytes (the 4-leaf to 8-leaf growth of the same deterministic tree). All five
members are REQUIRED; `fromSize`/`toSize` MUST equal the embedded tree heads'
`treeSize` values, with `fromSize` < `toSize`. A verifier MUST accept the
proof only if both hold, evaluated in this order:

1. Both tree heads verify per §5.6 (reject category `SIGNATURE_INVALID`).
2. The RFC 9162 Section 2.1.4.2 algorithm over `consistencyPath` reproduces
   `fromSignedTreeHead.rootHash` and `toSignedTreeHead.rootHash` exactly
   (reject category `PROOF_INVALID`).

A log that cannot produce a valid consistency path between two roots it
published has broken its append-only claim. The machine-readable shape is
[`schemas/consistency-proof-v1.schema.json`](./schemas/consistency-proof-v1.schema.json).

### 5.6 Signed Tree Head

The trust authority MUST periodically publish a Signed Tree Head (STH):

```json
{
  "treeSize": 1847294,
  "timestamp": "2026-05-23T00:00:00Z",
  "rootHash": "SHA256:111cc6504a7f35183bef35aa9d647cc3c799278325354d4446bb0157079b1602",
  "signedBy": "did:opena2a:authority:opena2a.org#key-1",
  "signature": "egu1YqeoHIW9w7e7fmaFUECdMv6HbOABUDwi6BHQMZn7vkPveBg34g3e3Jptlkw5GqipnytIKmLUs7W4xoCjCQ=="
}
```

The example is the suite's `transparency-log-sth` fixture bytes. `signedBy` is
the fragment-qualified key reference resolving in the authority's discovery
document (§7.1) — first pinned by the conformance suite and ratified here as
normative. The Ed25519 signature is computed over the 32 raw bytes decoded
from `rootHash`. The machine-readable shape is
[`schemas/signed-tree-head-v1.schema.json`](./schemas/signed-tree-head-v1.schema.json).

The STH SHOULD be published at least every hour. Monitors fetch the STH and verify consistency with their last-known state.

### 5.7 External Anchoring

A Level 2+ trust authority SHOULD periodically anchor the tree root to an external timestamping source:

- **RFC 3161 Timestamping Authority** — standard, widely available, low cost
- **Public blockchain** — one transaction per day containing the root hash
- **Certificate Transparency log** — submit the STH as a pre-certificate

This provides temporal binding: proof that "at time T, the transparency log was in state X" from an independent third party.

---

## 6. Federation

### 6.1 Authority Tiers

| Tier | Role | Requirements |
|------|------|-------------|
| **Canonical** | Primary authority, proposes trust changes | Level 2+ conformance, operates transparency log |
| **Verified** | Independent authority, co-signs trust proofs | Level 2+ conformance, independent infrastructure, minimum 30 days operational |
| **Community** | Contributes scan data, lower signing weight | Level 1+ conformance |

### 6.2 Trust Elevation Protocol

For Level 3 conforming implementations, trust level 3+ requires multi-authority consensus:

```
1. Canonical authority scans agent, determines trust level 3
2. Canonical publishes trust_change_proposal to federation

   POST /federation/v1/proposals
   {
     "agentDid": "did:opena2a:mcp_server:example",
     "proposedLevel": 3,
     "evidence": {
       "scanResults": { ... },
       "contentHash": "SHA256:...",
       "slsaLevel": 2
     },
     "proposerDid": "did:opena2a:authority:opena2a.org",
     "expiresAt": "2026-03-23T14:00:00Z"
   }

3. Verified authorities independently evaluate the agent
4. If they agree, they co-sign:

   POST /federation/v1/proposals/{id}/sign
   {
     "signerDid": "did:opena2a:authority:trust.google.com",
     "agrees": true,
     "signature": "base64-signature-over-proposal"
   }

5. When 2+ authorities have co-signed, the trust proof is
   issued with multiple signatures and distributed to all nodes
```

### 6.3 Emergency Block

Any Verified authority MAY unilaterally block an agent (trust level 0):

```
POST /federation/v1/blocks
{
  "agentDid": "did:opena2a:mcp_server:malicious-package",
  "reason": "Active data exfiltration detected",
  "evidence": { ... },
  "blockerDid": "did:opena2a:authority:opena2a.org"
}
```

Blocks propagate to all federation members immediately. Other authorities MAY contest a block within 72 hours. If contested, the agent remains blocked until the dispute is resolved by majority vote.

### 6.4 Sync Protocol

#### 6.4.1 Delta pull

Federation members sync trust data via delta exchange:

```
GET /federation/v1/deltas?since={ISO8601}&limit={n}
Authorization: Bearer {federation-api-key}
```

Returns trust score changes since the given timestamp. Each delta includes the transparency log index for verification.

---

#### 6.4.2 Revocation push

Revocation has two layers built on one object. Section 8.1 is the verifier-facing poll;
this section is the inter-node push that keeps the family's revocation budget. On each
revocation it records, whether as an entry it appends to its log (`trust_proof_revoked`,
`atx_revoked`) or as a Section 8.1 entry without a `transparencyLogIndex`, the issuing
authority MUST `POST /federation/v1/revocations` to every active federation peer. The
request body is the Section 8.1 revocation object (`revocations[]` and `nextSince`),
restricted to the entries that peer has not yet acknowledged. Authenticity rides on the
federation bearer key over TLS, as for the delta pull, and on the `transparencyLogIndex` of
each entry that carries one, anchoring the revocation in the Section 5 log; when the Section
8.1 object is signed, the push is signed by reference.

Budget: the sender SHOULD attempt delivery within 5 seconds of recording the revocation and MUST
complete delivery to every reachable peer within 60 seconds. A peer MUST respond 2xx only
after it has durably recorded the entries; the sender retries with backoff and flags a peer
unreachable after 30 seconds without acknowledgement.

Missed pushes: a receiver persists the last acknowledged `nextSince` per sender. On
startup, after any delivery gap, and whenever 5 minutes pass with no push from a sender, the
receiver MUST pull `GET {sender}/api/v1/trust/revocations?since={cursor}` before serving
that sender's revocations, and the sender SHOULD push an empty batch at least every 5
minutes as the liveness signal. Entries apply idempotently, keyed on `agentDid` and
`transparencyLogIndex`, or on `agentDid` and `revokedAt` for an entry without an index; the
cursor advances to the greatest `nextSince` received.

## 7. Discovery

### 7.1 Well-Known Endpoint

A trust authority MUST serve a discovery document at:

```
GET /.well-known/atp
```

**Legacy path migration.** `/.well-known/atp` is the normative discovery path. The reference implementation predates it and first served the document only at `/.well-known/opena2a`; it now serves the identical document at both paths (Appendix A), and the legacy path is an optional alias. Until ATP v1.1.0-final, consumers SHOULD request `/.well-known/atp` and fall back to `/.well-known/opena2a` on 404. An authority MAY serve both; the two MUST return identical documents.

```json
{
  "authorityDid": "did:opena2a:authority:opena2a.org",
  "version": "1.0",
  "conformanceLevel": 3,
  "endpoints": {
    "didResolve": "/api/v1/did/{did}",
    "trustProof": "/api/v1/trust/proof",
    "trustVerify": "/api/v1/trust/verify",
    "trustBatch": "/api/v1/trust/batch",
    "transparencyLog": "/api/v1/transparency/trust-proofs",
    "transparencyProof": "/api/v1/transparency/proof/{index}",
    "transparencySth": "/api/v1/transparency/sth",
    "revocations": "/api/v1/trust/revocations",
    "federation": "/federation/v1/proposals"
  },
  "publicKeys": [
    {
      "keyId": "did:opena2a:authority:opena2a.org#key-1",
      "algorithm": "Ed25519",
      "publicKeyHex": "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
      "status": "active",
      "validFrom": "2026-01-01T00:00:00Z"
    }
  ],
  "supportedMethods": ["did:opena2a"],
  "capabilities": [
    "trust-proof",
    "transparency-log",
    "federation",
    "revocation",
    "batch-query",
    "sse-events"
  ],
  "federationPeers": [
    "did:opena2a:authority:trust.google.com",
    "did:opena2a:authority:security.azure.com"
  ]
}
```

The wire shapes above are the ones the conformance suite pins and the
reference verifiers require, ratified here as normative: endpoint key
`transparencySth` (not `transparencySTH`), key material as `publicKeyHex`
(raw lowercase hex) with per-key `status` and `validFrom`, fragment-qualified
full-DID `keyId` values, and `supportedMethods` naming the `did:opena2a`
method. The example above is illustrative, not the suite's `discovery-valid`
fixture bytes: the fixture declares `conformanceLevel` 2 and four
`capabilities`, has no `federation` endpoint and no `federationPeers`, and
carries a second key, an ML-DSA-65 entry whose `publicKeyHex` is 3,904 hex
characters (the 1,952-byte FIPS 204 public key). The
machine-readable shape is
[`schemas/discovery-v1.schema.json`](./schemas/discovery-v1.schema.json);
required members are `authorityDid`, `version`, `endpoints`, `publicKeys`.

Each `endpoints` value is a path on the authority, not a URL: it starts with `/`
and holds no `#`, whitespace or control character. A client requests it by
appending it to the authority URL, the URL under which the authority serves
`/.well-known/atp`, and MUST NOT request a value that does not start with `/`:
appended to `https://api.oa2a.org`, `.attacker.example/x` names the host
`api.oa2a.org.attacker.example`, and `@attacker.example/x` names the host
`attacker.example`.

The authority URL is an `https` URL. A trust authority MUST serve the discovery document,
and every endpoint of this specification, over HTTPS, and SHOULD send a
`Strict-Transport-Security` header (RFC 6797). A client MUST NOT send a request of this
specification under an authority URL whose scheme is not `https`, MUST NOT follow a redirect
to a URL whose scheme is not `https`, and MUST verify the authority's certificate as RFC 9110
Section 4.3.4 requires: the discovery document is not signed, and it carries the keys a
verifier resolves at Section 4.4 step 3. The one exception to this paragraph is an `http`
authority URL whose host is a loopback address literal, an IPv4 address in `127.0.0.0/8` or
the IPv6 address `::1`: a request to it does not leave the machine (RFC 8252 Section 8.3),
so an authority MAY answer on one and a client MAY use one, for example to test against a
local authority. The name `localhost` is not a loopback address literal.

A verifier MUST NOT use a copy of the discovery document whose age is more than 3600 seconds
(one hour), the maximum age, to verify a trust proof or another signature of the authority.
The age of a copy is the time since the verifier received it plus the value of the response's
`Age` header (RFC 9111 Section 5.1) when the response carries one, so the time a shared cache
held the copy counts. The maximum age binds every copy obtained from the authority, however
the verifier stores it. A verifier SHOULD obtain the document again at the Section 8.1 polling
interval (RECOMMENDED: every 5 minutes), so that a key the authority revokes (Section 8.2)
stops verifying as soon as a revoked agent does. A verifier that cannot obtain a copy within
the maximum age accepts no trust proof or signature of that authority until it does: such a
proof is unverified, which is not a Section 4.4 rejection of it. An authority SHOULD serve the
document with a `Cache-Control` `max-age` of at most 3600, and SHOULD add a key to
`publicKeys` at least 3600 seconds before it first signs with it, so that a verifier holding a
copy within the maximum age does not reject what the new key signed. Keys an operator
configures out of band (Section 7.1.1) are not a copy of the document; that operator removes a
key the authority revokes (Section 8.2).

The discovery document MAY carry `leafFormatSince` (integer, the first `logIndex` hashed
under Section 5.2 of this revision). A log built before this revision MUST publish it;
absent, every leaf in the log conforms to Section 5.2.

#### 7.1.1 Issuer key set

The discovery document MAY carry `issuerKeySet`, an m-of-n set of the authority's Ed25519
signing keys. When it does, a proof that names the authority in `issuerDid` verifies only
when at least m different keys of the set signed it (Section 4.4 step 4): a party holding the
private keys of fewer than m of them cannot produce a proof that verifies.

| Member | Value |
|---|---|
| `threshold` | m, an integer from 1 to the number of entries of `keyIds`. |
| `keyIds` | The n keys of the set, at least one. Each entry is the `keyId` of an Ed25519 entry of `publicKeys`; no `keyId` is listed twice, and no two entries name keys with the same `publicKeyHex`, so each entry is a different key. |

The example is a discovery document that declares a 2-of-3 set. Like the Section 7.1
example, it is illustrative. Section 4.4.2 is a proof that two of its keys signed.

```json
{
  "authorityDid": "did:opena2a:authority:example.org",
  "version": "1.0",
  "conformanceLevel": 1,
  "endpoints": {
    "trustProof": "/api/v1/trust/proof",
    "trustVerify": "/api/v1/trust/verify"
  },
  "publicKeys": [
    {
      "keyId": "did:opena2a:authority:example.org#key-1",
      "algorithm": "Ed25519",
      "publicKeyHex": "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
      "status": "active",
      "validFrom": "2026-10-01T00:00:00Z"
    },
    {
      "keyId": "did:opena2a:authority:example.org#key-2",
      "algorithm": "Ed25519",
      "publicKeyHex": "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
      "status": "active",
      "validFrom": "2026-10-01T00:00:00Z"
    },
    {
      "keyId": "did:opena2a:authority:example.org#key-3",
      "algorithm": "Ed25519",
      "publicKeyHex": "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
      "status": "active",
      "validFrom": "2026-10-01T00:00:00Z"
    }
  ],
  "issuerKeySet": {
    "threshold": 2,
    "keyIds": [
      "did:opena2a:authority:example.org#key-1",
      "did:opena2a:authority:example.org#key-2",
      "did:opena2a:authority:example.org#key-3"
    ]
  }
}
```

A set that breaks one of these rules is met by no proof: a verifier rejects every proof of the
authority at Section 4.4 step 4 and never ignores the member, which would accept a proof that
one key signed. A verifier counts against the set the document declares when it verifies, so
an authority MUST NOT publish a set, raise its `threshold` or remove a key from `keyIds` until
every proof it served in the previous 24 hours (the Section 10.2 maximum) meets the new set.
The one exception is a key the authority revokes (Section 8.2): it leaves `keyIds` in the
update that removes it from `publicKeys`, since step 3 rejects the proofs it signed whatever
the set holds. The set protects against the compromise of signing keys, not of the discovery
document, whose authenticity rides on the transport Section 7.1 requires: a verifier that configures an
authority's keys out of band configures its key set the same way.

### 7.2 Batch Queries

For efficiency, clients SHOULD use batch queries when verifying multiple agents:

```
POST /api/v1/trust/batch
Content-Type: application/json

{
  "agents": [
    {"did": "did:opena2a:mcp_server:server-a"},
    {"did": "did:opena2a:agent:agent-b"},
    {"did": "did:opena2a:skill:skill-c"}
  ]
}
```

Maximum 100 agents per batch request.

### 7.3 Real-Time Events

Trust authorities SHOULD provide Server-Sent Events (SSE) for real-time trust changes:

```
GET /api/v1/trust/events?types=trust_changed,revocation&agents={did1},{did2}
```

Event types: `trust_changed`, `revocation`, `block`, `key_rotated`.

---

## 8. Revocation

### 8.1 Trust Proof Revocation

A trust authority MUST provide a revocation endpoint:

```
GET /api/v1/trust/revocations?since={ISO8601}
```

Returns all revocations since the given timestamp:

```json
{
  "revocations": [
    {
      "agentDid": "did:opena2a:mcp_server:compromised-package",
      "revokedAt": "2026-03-22T15:00:00Z",
      "reason": "security_incident",
      "transparencyLogIndex": 1847300,
      "revokedByKeyId": "did:opena2a:authority:opena2a.org#key-v3"
    }
  ],
  "nextSince": "2026-03-22T15:00:00Z"
}
```

Clients SHOULD poll this endpoint periodically (RECOMMENDED: every 5 minutes) and compare against locally cached trust proofs. A client subscribed to Section 7.3 `revocation` events SHOULD still poll: the poll is the bound, the subscription is the latency.

The example is the suite's `revocation-list-valid` fixture, with `reason` written as its
Section 8.1.1 code. Both body
members are REQUIRED (`revocations` MAY be empty), and so is every entry member
except `transparencyLogIndex`; `revokedAt` and `nextSince`
are RFC 3339 UTC timestamps and a client MUST treat a malformed timestamp as
a rejection of the whole response, not a skippable entry — silently dropping
an unparseable revocation keeps a revoked agent trusted. The machine-readable
shape is
[`schemas/revocation-list-v1.schema.json`](./schemas/revocation-list-v1.schema.json).
The response body itself is not signed: authenticity rides on the transport Section 7.1 requires
and, for an entry that carries one, on its `transparencyLogIndex` anchoring the
revocation in the §5 log; an entry without one rests on the transport alone.
Signing the revocation response is an open hardening question for a
future revision, like the STH timestamp coverage noted in §5.6.

`transparencyLogIndex` is the log index of the revocation's own `trust_proof_revoked` or
`atx_revoked` entry (Section 5.1.1), and it is OPTIONAL. An authority that logged a trust
proof or credential for the agent MUST log the revocation and carry that index in the entry.
An entry without the member therefore revokes an agent the authority logged nothing for: an
agent registered and revoked before its first proof, or any agent revoked by an authority
that keeps no Section 5 log. An authority that logged nothing for the agent MAY still log the
revocation (a `trust_proof_revoked` entry without `proofHash`) and carry its index. A client
MUST apply an entry without the index exactly as it applies one with it, MUST NOT require an
inclusion proof for it, and MUST NOT reject the entry or the response for its absence:
dropping a revocation because it carries no index keeps a revoked agent trusted, the same
failure as dropping one with a malformed timestamp. An entry that carries the index can be
checked for inclusion against the authority's log (Section 5.4); an entry without it cannot.

`reason` is a Section 8.1.1 code, never free text. The response is read across
organizations without authentication, so whatever an authority puts in `reason` reaches
every subscriber: an authority maps its trigger to a code and keeps any narrative (operator
notes, evidence) in its own records. A client MUST apply a revocation whatever its `reason`
holds: the code tells a client why, so it can branch, never whether the revocation applies.
A client processes a `reason` it does not recognise (a private-use code, a code registered
after the client was built, or free text from a pre-1.1 authority) as `unspecified`, and
never rejects an entry or the response on its `reason`.

#### 8.1.1 Revocation reason registry

This table registers the codes a `reason` carries, in a Section 8.1 entry and in a
`trust_proof_revoked` or `atx_revoked` transparency entry (Section 5.1.1);
[`registries/revocation-reasons.json`](./registries/revocation-reasons.json) is generated
from it. Codes are assigned only by a revision of this specification. A code of the form
`x-` followed by 1 to 32 characters from `a-z`, `0-9` and `_` is private use: an authority
MAY emit one for a trigger no registered code covers, its meaning is unregistered, and a
client that does not recognise it processes the entry as `unspecified`. No other value is a
reason.

<!-- opena2a-definition: revocation-reasons -->
| Reason | Trigger | Since |
|--------|---------|-------|
| `unspecified` | No registered code applies, or the authority does not state a trigger | 1.1.0 |
| `content_hash_violation` | The agent's content no longer matches the content hash its trust proof or credential attested | 1.1.0 |
| `security_incident` | A security incident affecting the agent, such as a compromise of the agent or its supply chain | 1.1.0 |
| `manual` | An operator of the issuing authority revoked outside the automated triggers | 1.1.0 |
| `expiry_reissuance_failed` | The proof or credential expired and its reissuance failed | 1.1.0 |

Each code other than `unspecified` names one revocation trigger of atx-spec core.md Section
3.3: `content_hash_violation` for CONTENT_HASH_VIOLATION, `manual` for manual revocation,
`security_incident` for a security incident, and `expiry_reissuance_failed` for ATX expiry
with failed reissuance. That section names the triggers and spells no codes; this table is
where the codes are spelled. The `reason` of an `atx_revoked` entry is a code from this
table (Section 5.1.1), so a trust-proof revocation and an ATX revocation for the same
trigger carry the same bytes.

### 8.2 Key Revocation

When a signing key is compromised:

1. The authority MUST log a `key_revoked` entry in the transparency log
2. The authority MUST update `/.well-known/atp` to remove the revoked key; a verifier stops using it within the Section 7.1 maximum age of its copy of the document (one hour)
3. The authority MUST notify all federation peers
4. All trust proofs signed exclusively by the revoked key become untrusted
5. Trust proofs with multi-authority signatures remain valid if at least one non-revoked signature exists

### 8.3 Emergency Revocation via Federation

Any Verified federation member MAY request emergency revocation of another authority's key if they have evidence of compromise. This requires agreement from 2+ other Verified members.

---

## 9. Privacy Considerations

### 9.1 Query Privacy

Trust authorities that process individual trust lookups learn which agents each client cares about. This is competitive intelligence.

Implementations SHOULD support one or more privacy mechanisms:

- **Client-side caching:** Trust proofs have a validity period (default 24 hours). Clients cache and reuse without querying.
- **Batch queries:** Reduces per-agent query fingerprinting.
- **k-anonymity:** Client sends a DID prefix; authority returns all matching proofs. Client selects the relevant one locally.
- **Signed proof bundles:** Authority periodically publishes all trust proofs as a signed bundle. Clients download the bundle and query locally.

### 9.2 Transparency Log Privacy

The transparency log is public by design. It records WHICH agents were evaluated and WHAT trust levels they received, but it does NOT record WHO queried them.

---

## 10. Security Considerations

### 10.1 Threat Model

ATP assumes the following threats and provides the corresponding defenses, each defined in
the section it cites:

| Threat | Defense | Conformance Level |
|--------|---------|-------------------|
| Signing key compromise | Key revocation (Section 8.2), which Section 4.4 step 3 enforces within the Section 7.1 maximum age of a verifier's copy of the discovery document (one hour); the 24-hour proof validity maximum (Section 10.2); and, where the authority declares one, an m-of-n issuer key set (Section 7.1.1), which Section 4.4 step 4 counts | Level 1+ |
| Discovery document substitution in transit | HTTPS with certificate verification (Section 7.1) | Level 1+ |
| Silent trust manipulation | Transparency log with Merkle proofs (Section 5) | Level 2+ |
| Single point of failure | Federation consensus (Section 6.2) | Level 3 |
| Revocation failure | Revocation API (Section 8.1) + federation propagation (Section 6.4.2) | Level 2+ |
| Quantum threat | Hybrid Ed25519 + ML-DSA-65 signatures (Section 4.3) | Optional |
| Query surveillance | Privacy mechanisms (Section 9) | RECOMMENDED |

### 10.2 Trust Proof Validity

Trust proofs MUST have a maximum validity period of 24 hours. This limits the window of exposure if a key is compromised or an agent's trust status changes.

Verifiers enforce this maximum as Section 4.4 step 5, whatever their clock.

<!-- opena2a-definition: clock-skew -->
Verifiers MUST tolerate at most 60 seconds of clock skew, symmetrically, when evaluating
`issuedAt` and `expiresAt` here, `iat` and `exp` in AAP tokens, and `issuedAt` and
`expiresAt` in ATX credentials and AIP challenges. The tolerance MUST NOT extend any TTL
or cache window (the ATX five-minute revocation cache, the AIP five-minute challenge
window, the 24-hour validity above). This is the one skew bound in the family; the other
specifications cite this section.

```json
{"maxSkewSeconds": 60}
```

### 10.3 Canonical Serialization

Implementations MUST NOT sign JSON-serialized payloads directly. JSON serialization is non-deterministic (field ordering, floating-point precision). The canonical payload format defined in Section 4.3 MUST be used.

### 10.4 Version and suite agility

ATP defines no version or suite negotiation. An authority declares its protocol version in its discovery document (Section 7.1, `version`); a credential declares its own version (`atcVersion`, inside the signed bytes, ATX core.md §1.3a.2) and its signature suites (`signatures[].algorithm`); a verifier that does not implement a declared version or suite rejects the artifact (ATX core.md §1.3 step 1 and §13; Section 4.4 step 4). Versions and suites change by specification revision (ATX core.md §14), never by an exchange on the verification path: such an exchange would add the network dependency ATX core.md §9 forbids, and would reopen the downgrade the fail-closed rules remove. Version transition is ATX core.md §1.3a.5.

`atcVersion` is defined by ATX core.md §1.3a.2 and is not part of the Section 4.6 tables: neither the schema table nor the Verifiable Credential mapping table has a row for it, and neither `examples/atx-example.json` nor `schemas/atx-vc-v1.schema.json` names it. The Section 4.6 mapping is for a credential that does not carry `atcVersion`.

---

## 11. IANA Considerations

This specification defines:

- **DID Method:** `did:opena2a` — Decentralized Identifier method for catalogued agent-ecosystem resources (registered in the did-method-opena2a specification; `did:atp` was the pre-rc1 name)
- **Well-Known URI:** `/.well-known/atp` — Trust authority discovery
- **Media Type:** none. A trust proof is served and posted as `application/json` (Section
  4.5), the type the reference authority uses; this revision registers no ATP-specific
  media type.

---

## 12. References

- RFC 2119 — Key words for use in RFCs
- RFC 6962 — Certificate Transparency
- RFC 8032 — Edwards-Curve Digital Signature Algorithm (Ed25519)
- RFC 3161 — Internet X.509 PKI Time-Stamp Protocol
- W3C DID Core — Decentralized Identifiers v1.0
- W3C Verifiable Credentials Data Model v2.0
- SLSA — Supply-chain Levels for Software Artifacts
- FIPS 204 — Module-Lattice-Based Digital Signature Standard (ML-DSA)
- Google A2A Protocol — Agent-to-Agent communication specification
- OASB — Open Agent Security Benchmark

---

## Appendix A: Reference Implementation

The OpenA2A Registry is the reference implementation of ATP at Conformance Level 2, with Level 3 federation in development. Its source code is not public. The trust authority it runs at `https://api.oa2a.org` is, and the table maps each component to the public endpoint that demonstrates it, with the status an anonymous request received on 2026-10-11.

| Component | Public endpoint at `https://api.oa2a.org` | Status (2026-10-11) |
|-----------|-------------------------------------------|---------------------|
| DID resolution | `GET /api/v1/did/{did}` (§3.3) | 200: a DID document with an Ed25519 verification method |
| Trust proof signing | `GET /api/v1/trust/proof?did={did}` (§4.3, §4.5) | 200: a trust proof signed with Ed25519, verifiable against `publicKeys` in the discovery document |
| Transparency log | `GET /api/v1/transparency/trust-proofs`, `/api/v1/transparency/sth` and `/api/v1/transparency/proof/{index}` (§5) | 404: not yet served publicly; the log's Signed Tree Head, inclusion proof and consistency proof formats are demonstrated by the [atp-conformance](https://github.com/opena2a-standards/atp-conformance) fixtures |
| Federation domain | `/api/v1/federation/sync`, listed as `endpoints.federation` in the discovery document; the path is the reference authority's own, not one §6.4 defines (`GET /federation/v1/deltas`, `POST /federation/v1/revocations`) | 401 without federation peer credentials |
| Discovery endpoint | `GET /.well-known/atp` (§7.1); the legacy path `/.well-known/opena2a` returns the identical document, as the §7.1 migration rule requires of an authority serving both | 200 at both paths |
| Hybrid PQC signatures | the `signatures` array of the `GET /api/v1/trust/proof?did={did}` response (§4.3) | 200: an `ed25519` and an `ML-DSA-65` signature; the ML-DSA-65 key is `pqcPublicKey` in the discovery document |

## Appendix B: Integration Examples

ATP defines no client library. B.1 and B.2 call the Section 4.5 endpoints of the
authority the verifier is configured to trust, here the reference authority at
`https://api.oa2a.org`, with a plain HTTP client: B.1 needs Python 3.11 or later and
`requests`, B.2 a runtime with `fetch` (Node.js 18 or later). Section 7.1 forbids a
client to follow a redirect to a URL that is not `https`, and `requests` and `fetch`
follow redirects by default, so B.1 passes `allow_redirects=False`, under which a 3xx
answer fails its status check, and B.2 passes `redirect: "error"`, under which `fetch`
rejects a redirect instead of following it. They verify online,
through `POST /api/v1/trust/verify`; a verifier that checks proofs offline performs the
Section 4.4 steps itself, over the Section 4.3 canonical string with an issuer key from
the Section 7.1 discovery document. `reject_task`, `accept_task` and `MCPClient` stand
for the caller's own code. The integration guides in [`examples/`](./examples/) carry
fuller versions.

### B.1 A2A Agent Verifying a Peer

Called as `on_delegated_task("did:opena2a:agent:requester-agent")`:

```python
from datetime import datetime, timezone

import requests

AUTHORITY = "https://api.oa2a.org"  # the authority this verifier trusts


def verified_proof(did: str) -> dict | None:
    """The current trust proof for did, or None unless it is about did, has not
    expired, is accepted by the authority, and carries a trustLevel 0-4."""
    resp = requests.get(
        f"{AUTHORITY}/api/v1/trust/proof",
        params={"did": did},
        timeout=10,
        allow_redirects=False,  # Section 7.1: a redirect's 3xx fails the check below
    )
    if resp.status_code != 200:
        return None
    proof = resp.json().get("proof") or {}  # the response wraps the proof
    try:
        live = datetime.fromisoformat(proof["expiresAt"]) > datetime.now(timezone.utc)
    except (KeyError, TypeError, ValueError):
        live = False
    if proof.get("did") != did or not live:
        return None
    check = requests.post(
        f"{AUTHORITY}/api/v1/trust/verify", json=proof, timeout=10, allow_redirects=False
    )
    if check.status_code != 200 or check.json().get("valid") is not True:
        return None
    level = proof.get("trustLevel")
    return proof if type(level) is int and 0 <= level <= 4 else None


def on_delegated_task(requester_did: str):
    # Before accepting a delegated task from another agent
    proof = verified_proof(requester_did)
    if proof is None:
        return reject_task("Trust proof verification failed")
    if proof["trustLevel"] < 3:
        return reject_task(f"Insufficient trust: level {proof['trustLevel']}, require 3+")
    return accept_task()
```

### B.2 MCP Client Checking Server Trust

Called as `await connectToServer("did:opena2a:mcp_server:@modelcontextprotocol/server-filesystem", serverUrl)`:

```typescript
const AUTHORITY = "https://api.oa2a.org"; // the authority this client trusts

// The current trust proof for did, or null unless it is about did, has not
// expired, is accepted by the authority, and carries a trustLevel 0-4.
async function verifiedProof(did: string): Promise<Record<string, any> | null> {
  // redirect: "error" rejects a redirect instead of following it (Section 7.1)
  const resp = await fetch(
    `${AUTHORITY}/api/v1/trust/proof?did=${encodeURIComponent(did)}`,
    { redirect: "error" }
  );
  if (resp.status !== 200) return null;
  const proof = (await resp.json()).proof ?? {}; // the response wraps the proof
  // Date.parse returns NaN for a missing expiresAt, which also refuses
  if (proof.did !== did || !(Date.parse(proof.expiresAt) > Date.now())) return null;
  const check = await fetch(`${AUTHORITY}/api/v1/trust/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(proof),
    redirect: "error",
  });
  if (check.status !== 200 || (await check.json()).valid !== true) return null;
  const level = proof.trustLevel;
  return Number.isInteger(level) && level >= 0 && level <= 4 ? proof : null;
}

async function connectToServer(did: string, serverUrl: string) {
  // Before connecting to an MCP server
  const proof = await verifiedProof(did);

  if (proof === null) {
    throw new Error("MCP server trust proof invalid");
  }

  if (proof.trustLevel === 0) {
    throw new Error(`BLOCKED: ${proof.verdict}`);
  }

  // Proceed with connection
  return new MCPClient(serverUrl);
}
```

### B.3 CI/CD Pipeline Gate

```yaml
# GitHub Actions
- name: Verify agent trust
  run: |
    npx opena2a-cli trust verify \
      --did "did:opena2a:mcp_server:${{ inputs.mcp-server }}" \
      --min-level 3 \
      --require-federation
```

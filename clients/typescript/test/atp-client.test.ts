/**
 * Tests for @opena2a/atp-client.
 *
 * Every conformance fixture in clients/fixtures must get the verdict and
 * reject category its expected block pins. The other tests sign proofs, tree
 * heads and trees with keys generated here and check each Section 4.4 step,
 * the RFC 9162 proof algorithms and the client's requests against a local
 * server on 127.0.0.1. The Section 8.1 response of ATP-SPEC.md, with its
 * cursor and agentDid, is applied to a proof by the verifier and requested
 * from the local server, as are a page without entries and the Section 7.2
 * batch body; those tests are apart from the ones of the client's copy of the
 * discovery document.
 *
 * Run from clients/typescript, after npm ci: npm test (it builds src/ and
 * test/ into dist/ first).
 */

import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, beforeEach, describe, it } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";

import * as atp from "../src/index.js";

// The compiled tests run from dist/test/, three directories below clients/.
const FIXTURES = new URL("../../../fixtures/", import.meta.url);
const SERVED = new URL("../../../served-form/reference-authority.json", import.meta.url);
const SPEC = new URL("../../../../ATP-SPEC.md", import.meta.url);
const AUTHORITY = "did:opena2a:authority:authority.example";
const AGENT = "did:opena2a:agent:example-agent";
const CLOCK = "2026-05-24T00:00:00Z";
const ACCEPTED: atp.VerifyResult = { valid: true, category: null, reason: "" };

type Algorithm = "Ed25519" | "ML-DSA-65";
type Members = Record<string, unknown>;

interface Fixture {
  readonly fixtureType: string;
  readonly verifierState: {
    readonly clockRfc3339: string;
    readonly trustedIssuers: string[];
    readonly publicKeys: unknown[];
  };
  readonly expected: { readonly verifyResult: string; readonly rejectCategory?: string; readonly reasonContains?: string };
  readonly [member: string]: unknown;
}

function fixture(name: string): Fixture {
  return JSON.parse(readFileSync(new URL(`${name}.json`, FIXTURES), "utf8")) as Fixture;
}

/** The first block of ATP-SPEC.md after heading that starts with open, up to the next line of three backticks. */
function specBlock(heading: string, open: string): Members {
  const text = readFileSync(SPEC, "utf8");
  const section = text.slice(text.indexOf(`\n${heading}\n`));
  const start = section.indexOf(open) + open.length;
  return JSON.parse(section.slice(start, section.indexOf("\n```", start))) as Members;
}

/**
 * The Section 8.1 revocation response of ATP-SPEC.md, as an authority sends
 * it: revocations[], each entry with agentDid, and nextSince.
 */
function specRevocationResponse(): { revocations: Members[]; nextSince: string } {
  return specBlock("### 8.1 Trust Proof Revocation", "```json\n") as { revocations: Members[]; nextSince: string };
}

function fixtureNames(): string[] {
  return readdirSync(FIXTURES)
    .filter((name) => name.endsWith(".json"))
    .sort();
}

function runFixture(document: Fixture): atp.VerifyResult {
  const state = document.verifierState;
  switch (document.fixtureType) {
    case "trustProof":
      return atp.verifyTrustProof(document["trustProof"], state.publicKeys, state.trustedIssuers, {
        now: state.clockRfc3339,
      });
    case "discovery":
      return atp.verifyDiscovery(document["discoveryResponse"], state.trustedIssuers);
    case "sth":
      return atp.verifySignedTreeHead(document["signedTreeHead"], state.publicKeys);
    case "inclusionProof":
      return atp.verifyInclusionProof(document["inclusionProof"], state.publicKeys);
    case "consistencyProof":
      return atp.verifyConsistencyProof(document["consistencyProof"], state.publicKeys);
    case "revocationList":
      return atp.verifyRevocationList(document["revocationList"]);
  }
  throw new Error(`unknown fixtureType ${document.fixtureType}`);
}

// The @types/node release for Node.js 22 lists no "ml-dsa-65" key type.
const generate = generateKeyPairSync as (type: string) => { publicKey: KeyObject; privateKey: KeyObject };

/**
 * Why a test that generates ML-DSA-65 keys is skipped, or false where this
 * Node.js generates them. Node.js 22.23.3 verifies ML-DSA-65 signatures, so
 * the fixture tests run there, but refuses to generate the keys.
 */
const NO_ML_DSA_KEYS = ((): string | false => {
  try {
    generate("ml-dsa-65");
    return false;
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return `Node.js ${process.version} cannot generate ML-DSA-65 keys: ${detail}`;
  }
})();

/** A key generated for one test, with the Section 7.1 entry naming it. */
class Signer {
  readonly keyId: string;
  readonly algorithm: Algorithm;
  readonly publicKeyHex: string;
  readonly #privateKey: KeyObject;

  constructor(keyId = `${AUTHORITY}#key-1`, algorithm: Algorithm = "Ed25519") {
    const pair = generate(algorithm === "Ed25519" ? "ed25519" : "ml-dsa-65");
    const jwk = pair.publicKey.export({ format: "jwk" }) as { x?: unknown; pub?: unknown };
    const encoded = algorithm === "Ed25519" ? jwk.x : jwk.pub;
    assert.equal(typeof encoded, "string");
    this.keyId = keyId;
    this.algorithm = algorithm;
    this.publicKeyHex = Buffer.from(encoded as string, "base64url").toString("hex");
    this.#privateKey = pair.privateKey;
  }

  key(members: Members = {}): Members {
    return { keyId: this.keyId, algorithm: this.algorithm, publicKeyHex: this.publicKeyHex, ...members };
  }

  sign(message: Buffer): string {
    return sign(null, message, this.#privateKey).toString("base64");
  }

  entry(message: Buffer): Members {
    return { keyId: this.keyId, algorithm: this.algorithm, value: this.sign(message) };
  }
}

/**
 * A trust proof about AGENT from AUTHORITY, with members replacing the
 * defaults, signed by signers over its canonical string (or canonical).
 */
function signedProof(signers: Signer[], members: Members = {}, canonical?: string): Members {
  const proof: Members = {
    did: AGENT,
    trustLevel: 3,
    trustScore: 0.5,
    verdict: "passed",
    issuedAt: "2026-05-23T12:00:00Z",
    expiresAt: "2026-05-24T06:00:00Z",
    issuerDid: AUTHORITY,
    signatures: [],
    ...members,
  };
  const message = Buffer.from(canonical ?? atp.canonicalString(proof), "utf8");
  proof["signatures"] = signers.map((signer) => signer.entry(message));
  return proof;
}

function signatures(proof: Members): Members[] {
  return proof["signatures"] as Members[];
}

function flipFirstByte(text: string): string {
  const raw = Buffer.from(text, "base64");
  raw[0] = (raw[0] ?? 0) ^ 0xff;
  return raw.toString("base64");
}

function assertRejected(result: atp.VerifyResult, category: atp.RejectCategory, reason = ""): void {
  assert.equal(result.valid, false, JSON.stringify(result));
  assert.equal(result.category, category, JSON.stringify(result));
  assert.ok(result.reason.includes(reason), `${JSON.stringify(result)} does not name ${reason}`);
}

describe("conformance fixtures", () => {
  it("each fixture's bytes match the suite's manifest", () => {
    const lines = readFileSync(new URL("MANIFEST.sha256", FIXTURES), "ascii").trim().split("\n");
    const pins = new Map(
      lines.map((line) => {
        const [digest, path] = line.split("  fixtures/");
        return [path, digest] as const;
      }),
    );
    assert.equal(pins.size, 14);
    assert.deepEqual([...pins.keys()].sort(), fixtureNames());
    for (const [name, digest] of pins) {
      const actual = createHash("sha256")
        .update(readFileSync(new URL(name ?? "", FIXTURES)))
        .digest("hex");
      assert.equal(actual, digest, name);
    }
  });

  it("each fixture gets its pinned verdict", () => {
    const names = fixtureNames();
    assert.equal(names.length, 14);
    for (const name of names) {
      const document = fixture(name.replace(/\.json$/, ""));
      const expected = document.expected;
      const result = runFixture(document);
      const label = `${name}: ${JSON.stringify(result)}`;
      assert.equal(result.valid, expected.verifyResult === "ACCEPT", label);
      assert.equal(result.category, expected.rejectCategory ?? null, label);
      assert.ok(result.reason.includes(expected.reasonContains ?? ""), label);
    }
  });

  it("the fixture proofs verify under the discovery fixture's keys", async () => {
    const discovery = fixture("discovery-valid")["discoveryResponse"] as Members;
    const client = new atp.AtpClient("https://authority.example", { discovery });
    for (const name of ["trust-proof-baseline", "trust-proof-hybrid"]) {
      const proof = fixture(name)["trustProof"];
      const keys = discovery["publicKeys"] as unknown[];
      const result = atp.verifyTrustProof(proof, keys, discovery["authorityDid"] as string, { now: CLOCK });
      assert.deepEqual(result, ACCEPTED, name);
      assert.deepEqual(await client.verify(proof, { now: CLOCK }), ACCEPTED, name);
    }
  });

  it("a tampered ML-DSA-65 signature on the hybrid fixture is rejected", () => {
    const document = fixture("trust-proof-hybrid");
    const entry = signatures(document["trustProof"] as Members)[1] as Members;
    assert.equal(entry["algorithm"], "ML-DSA-65");
    entry["value"] = flipFirstByte(entry["value"] as string);
    assertRejected(runFixture(document), "SIGNATURE_INVALID", "ML-DSA-65 signature");
  });
});

describe("canonicalString", () => {
  const base = (): Members => fixture("trust-proof-baseline")["trustProof"] as Members;
  const member = (members: Members, index: number): string | undefined =>
    atp.canonicalString({ ...base(), ...members }).split("|")[index];

  it("writes the baseline fixture's string", () => {
    assert.equal(
      atp.canonicalString(base()),
      "did:opena2a:mcp_server:agent_conformance_test_001|3|0.825000|passed" +
        "|2026-05-23T12:00:00Z|2026-05-24T06:00:00Z|did:opena2a:authority:opena2a.org",
    );
  });

  it("reduces served timestamps to whole UTC seconds", () => {
    // The table in Section 4.3, and an instant before 1970 with a fraction.
    const rows: [string, string][] = [
      ["2026-05-23T12:00:00Z", "2026-05-23T12:00:00Z"],
      ["2026-10-12T02:57:21.581346834Z", "2026-10-12T02:57:21Z"],
      ["2026-10-12T02:57:21.999Z", "2026-10-12T02:57:21Z"],
      ["2026-10-11T20:57:21.5-06:00", "2026-10-12T02:57:21Z"],
      ["1969-12-31T23:59:59.5Z", "1969-12-31T23:59:59Z"],
    ];
    for (const [served, signed] of rows) assert.equal(member({ issuedAt: served }, 4), signed, served);
  });

  it("writes trustScore to six places with a tie to even", () => {
    const rows: [number, string][] = [
      [0.0078125, "0.007812"],
      [0.0234375, "0.023438"],
      [1, "1.000000"],
      [0.825, "0.825000"],
    ];
    for (const [score, written] of rows) assert.equal(member({ trustScore: score }, 2), written, String(score));
  });

  it("writes a number from its exact binary value, as %.6f and Python's str(int) do", () => {
    assert.equal(member({ trustScore: -0 }, 2), "-0.000000");
    assert.equal(member({ trustScore: 1e21 }, 2), "1000000000000000000000.000000");
    assert.equal(member({ trustLevel: 1e21 }, 1), "1000000000000000000000");
  });

  it("writes a trustLevel with a zero fraction as an integer", () => {
    assert.equal(member(JSON.parse('{"trustLevel": 4.0}') as Members, 1), "4");
  });

  it("throws for a proof it cannot read", () => {
    assert.throws(() => atp.canonicalString({ did: AGENT }), TypeError);
    assert.throws(() => atp.canonicalString([]), TypeError);
  });
});

describe("verifyTrustProof", () => {
  let signer: Signer;
  let keys: Members[];

  beforeEach(() => {
    signer = new Signer();
    keys = [signer.key({ status: "active" })];
  });

  const verify = (
    proof: unknown,
    options: { keys?: unknown[]; trusted?: string | string[]; now?: Date | string } = {},
  ): atp.VerifyResult => atp.verifyTrustProof(proof, options.keys ?? keys, options.trusted ?? AUTHORITY, { now: options.now ?? CLOCK });

  it("accepts a proof signed by a trusted key", () => {
    assert.deepEqual(verify(signedProof([signer])), ACCEPTED);
  });

  it("step 1: a proof is expired at its expiry instant", () => {
    const proof = signedProof([signer]);
    assertRejected(verify(proof, { now: "2026-05-24T06:00:00Z" }), "EXPIRED", "expired");
    assert.deepEqual(verify(proof, { now: "2026-05-24T05:59:59.999999Z" }), ACCEPTED);
    assert.deepEqual(verify(proof, { now: new Date("2026-05-24T05:59:00Z") }), ACCEPTED);
  });

  it("step 2: an issuer outside the trusted set is rejected", () => {
    const result = verify(signedProof([signer]), { trusted: ["did:opena2a:authority:other.example"] });
    assertRejected(result, "UNTRUSTED_ISSUER", AUTHORITY);
  });

  it("step 3: a keyId that resolves to no usable key is rejected", () => {
    const proof = signedProof([signer]);
    const cases: [string, unknown[]][] = [
      ["unknown keyId", [new Signer(`${AUTHORITY}#key-2`).key()]],
      ["revoked key", [signer.key({ status: "revoked" })]],
      ["key of another algorithm", [signer.key({ algorithm: "ML-DSA-65" })]],
      ["key that is not 32 bytes", [signer.key({ publicKeyHex: "ab".repeat(31) })]],
    ];
    for (const [label, caseKeys] of cases) {
      const result = verify(proof, { keys: caseKeys });
      assert.equal(result.category, "SIGNATURE_INVALID", label);
      assert.ok(result.reason.includes("does not resolve"), label);
    }
  });

  it("step 4: a signature over other bytes is rejected", () => {
    const proof = signedProof([signer]);
    proof["trustLevel"] = 4;
    assertRejected(verify(proof), "SIGNATURE_INVALID", "did not verify");
  });

  it("step 4: needs an Ed25519 signature by a key of the issuer", () => {
    const other = new Signer("did:opena2a:authority:other.example#key-1");
    const result = verify(signedProof([other]), { keys: [other.key()] });
    assertRejected(result, "SIGNATURE_INVALID", `no Ed25519 signature by a key of ${AUTHORITY}`);
  });

  it("step 4: a hybrid proof needs both signatures to verify", { skip: NO_ML_DSA_KEYS }, () => {
    const pqc = new Signer(`${AUTHORITY}#key-1-pqc`, "ML-DSA-65");
    const hybridKeys = [signer.key(), pqc.key()];
    const proof = signedProof([signer, pqc]);
    assert.deepEqual(verify(proof, { keys: hybridKeys }), ACCEPTED);
    const entry = signatures(proof)[1] as Members;
    entry["value"] = flipFirstByte(entry["value"] as string);
    assertRejected(verify(proof, { keys: hybridKeys }), "SIGNATURE_INVALID", "ML-DSA-65 signature");
    assertRejected(verify(signedProof([pqc]), { keys: hybridKeys }), "SIGNATURE_INVALID", "no Ed25519 signature");
  });

  it("step 4: a Sigstore co-signature is rejected", () => {
    const proof = signedProof([signer]);
    signatures(proof).push({ keyId: "https://ci.example/workflow", algorithm: "Sigstore", bundle: {} });
    assertRejected(verify(proof), "SIGNATURE_INVALID", "Sigstore");
  });

  it("step 5: semantic rules", () => {
    const cases: [string, Members][] = [
      ["trustLevel", { trustLevel: 5 }],
      ["trustScore", { trustScore: 1.5 }],
      ["verdict", { verdict: "approved" }],
      ["issuedAt is not before", { issuedAt: "2026-05-24T06:00:00Z" }],
      ["longer than 24 hours", { issuedAt: "2026-05-23T05:59:59Z" }],
    ];
    for (const [reason, members] of cases) {
      assertRejected(verify(signedProof([signer], members)), "SEMANTIC_INVALID", reason);
    }
  });

  it("step 5: the window is compared to the microsecond", () => {
    const exactly = signedProof([signer], { issuedAt: "2026-05-23T06:00:00Z", expiresAt: "2026-05-24T06:00:00Z" });
    assert.deepEqual(verify(exactly), ACCEPTED);
    // The canonical string drops the fraction, so the signature still
    // verifies; the served expiresAt is 24 hours and 1 microsecond after.
    const longer = signedProof([signer], { issuedAt: "2026-05-23T06:00:00Z", expiresAt: "2026-05-24T06:00:00.000001Z" });
    assertRejected(verify(longer), "SEMANTIC_INVALID", "longer than 24 hours");
  });

  it("verifies served fractions and offsets against the whole-second string", () => {
    const canonical = `${AGENT}|3|0.500000|passed|2026-10-12T02:57:21Z|2026-10-12T20:57:21Z|${AUTHORITY}`;
    const proof = signedProof(
      [signer],
      { issuedAt: "2026-10-11T20:57:21.5-06:00", expiresAt: "2026-10-12T20:57:21.581346834Z" },
      canonical,
    );
    assert.deepEqual(verify(proof, { now: "2026-10-12T12:00:00Z" }), ACCEPTED);
  });

  it("rejects members it cannot read as parse errors", () => {
    const cases: [string, Members][] = [
      ["trustLevel as a string", { trustLevel: "3" }],
      ["trustLevel as true", { trustLevel: true }],
      ["trustScore as null", { trustScore: null }],
      ["lower-case t", { issuedAt: "2026-05-23t12:00:00Z" }],
      ["a space for T", { issuedAt: "2026-05-23 12:00:00Z" }],
      ["no zone", { issuedAt: "2026-05-23T12:00:00" }],
      ["February 30", { issuedAt: "2026-02-30T12:00:00Z" }],
      ["second 60", { issuedAt: "2026-05-23T12:00:60Z" }],
      ["hour 24", { expiresAt: "2026-05-24T24:00:00Z" }],
      ["offset hour 24", { expiresAt: "2026-05-24T06:00:00+24:00" }],
      ["year 0", { issuedAt: "0000-05-23T12:00:00Z" }],
      ["negative log index", { transparencyLogIndex: -1 }],
    ];
    for (const [label, members] of cases) {
      assert.equal(verify({ ...signedProof([signer]), ...members }).category, "PARSE_ERROR", label);
    }
    assert.equal(verify({ ...signedProof([signer]), signatures: [] }).category, "PARSE_ERROR");
    assert.equal(verify([]).category, "PARSE_ERROR");
  });

  it("refuses a lone surrogate, which UTF-8 cannot encode", () => {
    // Buffer.from writes a lone surrogate as U+FFFD, so without the check a
    // proof signed for the DID "x�" would verify for the DID "x\uD800".
    const signed = signedProof([signer], { did: "did:opena2a:agent:x�" });
    const served = { ...signed, did: "did:opena2a:agent:x\uD800" };
    assert.deepEqual(Buffer.from(served.did, "utf8"), Buffer.from(signed["did"] as string, "utf8"));
    assert.deepEqual(verify(signed), ACCEPTED);
    assertRejected(verify(served), "PARSE_ERROR", "did holds a lone surrogate");
    const cases: [string, string][] = [
      ["verdict", "passed\uDC00"],
      ["issuerDid", `${AUTHORITY}\uD800`],
    ];
    for (const [name, value] of cases) {
      assertRejected(verify({ ...signed, [name]: value }), "PARSE_ERROR", `${name} holds a lone surrogate`);
    }
  });

  it("throws for a clock it cannot read", () => {
    const proof = signedProof([signer]);
    for (const now of ["yesterday", new Date(Number.NaN), 0 as unknown as string]) {
      assert.throws(() => verify(proof, { now }), TypeError, String(now));
    }
  });
});

/**
 * A log of leaves hashed as RFC 6962 Section 2.1 defines, with PATH and
 * PROOF built from its recursive definitions.
 */
class Tree {
  readonly leaves: Buffer[];

  constructor(size: number) {
    this.leaves = Array.from({ length: size }, (_, index) =>
      createHash("sha256").update(Buffer.from([0])).update(`entry ${index}`).digest(),
    );
  }

  static split(n: number): number {
    let k = 1;
    while (k * 2 < n) k *= 2;
    return k;
  }

  root(leaves: readonly Buffer[] = this.leaves): Buffer {
    if (leaves.length === 1) return leaves[0] as Buffer;
    const k = Tree.split(leaves.length);
    return node(this.root(leaves.slice(0, k)), this.root(leaves.slice(k)));
  }

  path(m: number, leaves: readonly Buffer[] = this.leaves): Buffer[] {
    if (leaves.length === 1) return [];
    const k = Tree.split(leaves.length);
    if (m < k) return [...this.path(m, leaves.slice(0, k)), this.root(leaves.slice(k))];
    return [...this.path(m - k, leaves.slice(k)), this.root(leaves.slice(0, k))];
  }

  proof(m: number, leaves: readonly Buffer[] = this.leaves, whole = true): Buffer[] {
    if (m === leaves.length) return whole ? [] : [this.root(leaves)];
    const k = Tree.split(leaves.length);
    if (m <= k) return [...this.proof(m, leaves.slice(0, k), whole), this.root(leaves.slice(k))];
    return [...this.proof(m - k, leaves.slice(k), false), this.root(leaves.slice(0, k))];
  }
}

function node(left: Buffer, right: Buffer): Buffer {
  return createHash("sha256").update(Buffer.from([1])).update(left).update(right).digest();
}

function wire(digest: Buffer): string {
  return `SHA256:${digest.toString("hex")}`;
}

function altered(wireHash: string): string {
  const raw = Buffer.from(wireHash.slice("SHA256:".length), "hex");
  raw[0] = (raw[0] ?? 0) ^ 0xff;
  return wire(raw);
}

function replaced(path: readonly string[], position: number): string[] {
  return path.map((hash, index) => (index === position ? altered(hash) : hash));
}

describe("transparency log proofs", () => {
  let signer: Signer;
  let keys: Members[];

  beforeEach(() => {
    signer = new Signer();
    keys = [signer.key()];
  });

  const head = (size: number | bigint, root: Buffer): Members => ({
    treeSize: Number(size),
    timestamp: "2026-05-23T00:00:00Z",
    rootHash: wire(root),
    signedBy: signer.keyId,
    signature: signer.sign(root),
  });

  it("verifies an inclusion proof for every leaf of trees up to 17 leaves", () => {
    for (let size = 1; size <= 17; size += 1) {
      const tree = new Tree(size);
      const signedHead = head(size, tree.root());
      for (let index = 0; index < size; index += 1) {
        const path = tree.path(index).map(wire);
        const proof = { logIndex: index, leafHash: wire(tree.leaves[index] as Buffer), auditPath: path, signedTreeHead: signedHead };
        const label = `size ${size}, index ${index}`;
        assert.deepEqual(atp.verifyInclusionProof(proof, keys), ACCEPTED, label);
        for (let position = 0; position < path.length; position += 1) {
          const result = atp.verifyInclusionProof({ ...proof, auditPath: replaced(path, position) }, keys);
          assert.equal(result.category, "PROOF_INVALID", label);
        }
        const extended = { ...proof, auditPath: [...path, wire(Buffer.alloc(32))] };
        assert.equal(atp.verifyInclusionProof(extended, keys).category, "PROOF_INVALID", label);
      }
    }
  });

  it("verifies a consistency proof between every pair of sizes up to 17", () => {
    for (let second = 2; second <= 17; second += 1) {
      const later = new Tree(second);
      for (let first = 1; first < second; first += 1) {
        const earlier = new Tree(first);
        const path = later.proof(first).map(wire);
        const proof = {
          fromSize: first,
          toSize: second,
          consistencyPath: path,
          fromSignedTreeHead: head(first, earlier.root()),
          toSignedTreeHead: head(second, later.root()),
        };
        const label = `from ${first} to ${second}`;
        assert.deepEqual(atp.verifyConsistencyProof(proof, keys), ACCEPTED, label);
        for (let position = 0; position < path.length; position += 1) {
          const result = atp.verifyConsistencyProof({ ...proof, consistencyPath: replaced(path, position) }, keys);
          assert.equal(result.category, "PROOF_INVALID", label);
        }
      }
    }
  });

  it("verifies proofs of a log larger than 2 ** 32 entries", () => {
    // In a tree of 2 ** 33 equal leaves the subtrees of one height share a
    // root, so the audit path of every leaf is that root at each height.
    const levels: Buffer[] = [createHash("sha256").update(Buffer.from([0])).update("entry").digest()];
    for (let height = 1; height <= 33; height += 1) {
      const below = levels[height - 1] as Buffer;
      levels.push(node(below, below));
    }
    const size = 2n ** 33n;
    const proof = {
      logIndex: Number(2n ** 32n + 5n),
      leafHash: wire(levels[0] as Buffer),
      auditPath: levels.slice(0, 33).map(wire),
      signedTreeHead: head(size, levels[33] as Buffer),
    };
    assert.deepEqual(atp.verifyInclusionProof(proof, keys), ACCEPTED);
    assert.equal(atp.verifyInclusionProof({ ...proof, auditPath: levels.slice(0, 32).map(wire) }, keys).category, "PROOF_INVALID");
    const consistency = {
      fromSize: Number(2n ** 32n),
      toSize: Number(size),
      consistencyPath: [wire(levels[32] as Buffer)],
      fromSignedTreeHead: head(2n ** 32n, levels[32] as Buffer),
      toSignedTreeHead: head(size, levels[33] as Buffer),
    };
    assert.deepEqual(atp.verifyConsistencyProof(consistency, keys), ACCEPTED);
    const tampered = { ...consistency, consistencyPath: [altered(wire(levels[32] as Buffer))] };
    assert.equal(atp.verifyConsistencyProof(tampered, keys).category, "PROOF_INVALID");
  });

  it("rejects a tree head the keys do not sign", () => {
    const tree = new Tree(8);
    const signedHead = head(8, tree.root());
    assert.equal(atp.verifySignedTreeHead(signedHead, [new Signer().key()]).category, "SIGNATURE_INVALID");
    const otherKey = { ...signedHead, signedBy: `${AUTHORITY}#key-9` };
    assert.equal(atp.verifySignedTreeHead(otherKey, keys).category, "SIGNATURE_INVALID");
    const otherRoot = { ...signedHead, rootHash: wire(Buffer.alloc(32)) };
    assert.equal(atp.verifySignedTreeHead(otherRoot, keys).category, "SIGNATURE_INVALID");
  });

  it("rejects members outside their form as parse errors", () => {
    const tree = new Tree(4);
    const signedHead = head(4, tree.root());
    const proof = { logIndex: 4, leafHash: wire(tree.leaves[0] as Buffer), auditPath: [], signedTreeHead: signedHead };
    assert.equal(atp.verifyInclusionProof(proof, keys).category, "PARSE_ERROR");
    const upperCase = { ...signedHead, rootHash: (signedHead["rootHash"] as string).toUpperCase() };
    assert.equal(atp.verifySignedTreeHead(upperCase, keys).category, "PARSE_ERROR");
    const consistency = {
      fromSize: 4,
      toSize: 4,
      consistencyPath: [],
      fromSignedTreeHead: signedHead,
      toSignedTreeHead: signedHead,
    };
    assert.equal(atp.verifyConsistencyProof(consistency, keys).category, "PARSE_ERROR");
  });
});

describe("verifyRevocationList", () => {
  const ENTRY: Members = {
    agentDid: "did:opena2a:mcp_server:compromised-package",
    revokedAt: "2026-03-22T15:00:00Z",
    reason: "security_incident",
    revokedByKeyId: `${AUTHORITY}#key-1`,
  };
  const check = (entries: Members[], nextSince = "2026-03-22T15:00:00Z"): atp.VerifyResult =>
    atp.verifyRevocationList({ revocations: entries, nextSince });

  it("accepts the entries Section 8.1 tells a client to apply", () => {
    assert.deepEqual(check([]), ACCEPTED);
    assert.deepEqual(check([ENTRY]), ACCEPTED, "an entry without transparencyLogIndex");
    assert.deepEqual(check([{ ...ENTRY, reason: "x-operator_flag" }]), ACCEPTED);
    assert.deepEqual(check([{ ...ENTRY, reason: "Supply chain compromise detected" }]), ACCEPTED);
    assert.deepEqual(check([{ ...ENTRY, revokedAt: "2026-03-22T09:00:00-06:00" }]), ACCEPTED);
  });

  it("rejects the whole response for one malformed member", () => {
    const { reason: _reason, ...reasonMissing } = ENTRY;
    assert.equal(check([ENTRY, reasonMissing]).category, "PARSE_ERROR");
    assert.equal(check([ENTRY], "2026-03-22").category, "PARSE_ERROR");
    assert.equal(check([{ ...ENTRY, transparencyLogIndex: "7" }]).category, "PARSE_ERROR");
    assert.equal(atp.verifyRevocationList({ nextSince: "2026-03-22T15:00:00Z" }).category, "PARSE_ERROR");
  });
});

describe("wire revocations in verifyTrustProof", () => {
  const signer = new Signer();
  const keys = [signer.key()];
  const response = specRevocationResponse();
  const entry = response.revocations[0] as Members;
  const revoked = entry["agentDid"] as string;
  const verify = (proof: Members, revocations: unknown): atp.VerifyResult =>
    atp.verifyTrustProof(proof, keys, AUTHORITY, { now: CLOCK, revocations });

  it("rejects the proof of the agentDid the Section 8.1 response revokes", () => {
    assert.equal(response.nextSince, "2026-03-22T15:00:00Z");
    assert.equal(revoked, "did:opena2a:mcp_server:compromised-package");
    const proof = signedProof([signer], { did: revoked, trustLevel: 2 });
    assert.deepEqual(atp.verifyTrustProof(proof, keys, AUTHORITY, { now: CLOCK }), ACCEPTED);
    assert.deepEqual(verify(proof, response), {
      valid: false,
      category: "REVOKED",
      reason:
        "did:opena2a:mcp_server:compromised-package was revoked at 2026-03-22T15:00:00Z " +
        "(Section 8.1), reason security_incident",
    });
    assert.ok(atp.CATEGORIES.includes("REVOKED"));
    assert.deepEqual(atp.findRevocation(response, revoked), entry);
  });

  it("keeps the proof of another agent valid", () => {
    const proof = signedProof([signer], { trustLevel: 2 });
    assert.deepEqual(verify(proof, response), ACCEPTED);
    assert.equal(atp.findRevocation(response, AGENT), null);
    // A member named agentId revokes nothing: the wire member is agentDid.
    const other = { ...entry, agentDid: "did:opena2a:agent:another-agent", agentId: AGENT };
    assert.deepEqual(verify(proof, { ...response, revocations: [other] }), ACCEPTED);
  });

  it("applies an entry without an index and whatever its reason holds", () => {
    const proof = signedProof([signer], { did: revoked, trustLevel: 2 });
    const { transparencyLogIndex: _index, ...bare } = entry;
    const cases: [unknown, string][] = [
      ["manual", "manual"],
      ["x-operator_flag", "unspecified"],
      ["Supply chain compromise detected", "unspecified"],
      [7, "unspecified"],
    ];
    for (const [reason, shown] of cases) {
      const result = verify(proof, { ...response, revocations: [{ ...bare, reason }] });
      assertRejected(result, "REVOKED", `reason ${shown}`);
    }
  });

  it("takes the percent-encoded and unescaped forms of one DID as one agent", () => {
    const proof = signedProof([signer], { did: "did:opena2a:mcp_server:@scope/name", trustLevel: 2 });
    const encoded = { ...entry, agentDid: "did:opena2a:mcp_server:%40scope%2Fname" };
    assertRejected(verify(proof, { ...response, revocations: [encoded] }), "REVOKED");
    const other = { ...entry, agentDid: "did:opena2a:mcp_server:%40scope%2Fnames" };
    assert.deepEqual(verify(proof, { ...response, revocations: [other] }), ACCEPTED);
  });

  it("reads a page without entries, which revokes nothing and carries its cursor", () => {
    const proof = signedProof([signer], { did: revoked, trustLevel: 2 });
    const empty = { revocations: [], nextSince: "2026-05-23T00:00:00Z" };
    assert.deepEqual(atp.verifyRevocationList(empty), ACCEPTED);
    assert.deepEqual(verify(proof, empty), ACCEPTED);
    assert.equal(atp.findRevocation(empty, revoked), null);
  });

  it("keeps no agent trusted on a response it cannot read", () => {
    const proof = signedProof([signer], { trustLevel: 2 });
    const cases: [unknown, string][] = [
      [{ revocations: [] }, "revocation response: nextSince is not an RFC 3339 date-time"],
      [{ nextSince: "2026-03-22T15:00:00Z" }, "revocation response: revocations is missing or not an array"],
      [[], "revocation response: the revocation response is not a JSON object"],
      [null, "revocation response: the revocation response is not a JSON object"],
      [
        { ...response, revocations: [{ ...entry, revokedAt: "2026-03-22 15:00:00" }] },
        "revocation response: revocations[0].revokedAt is not an RFC 3339 date-time",
      ],
    ];
    for (const [body, reason] of cases) {
      assert.deepEqual(verify(proof, body), { valid: false, category: "PARSE_ERROR", reason });
      assert.throws(() => atp.findRevocation(body, AGENT), TypeError);
    }
  });

  it("applies the Section 4.4 steps before revocation", () => {
    const expired = signedProof([signer], { did: revoked, trustLevel: 2, expiresAt: "2026-05-23T18:00:00Z" });
    assertRejected(verify(expired, response), "EXPIRED");
    const forged = signedProof([new Signer()], { did: revoked, trustLevel: 2 });
    assertRejected(verify(forged, response), "SIGNATURE_INVALID");
  });
});

describe("verifyDiscovery", () => {
  const document = (): Members => fixture("discovery-valid")["discoveryResponse"] as Members;
  const firstKey = (): Members => (document()["publicKeys"] as Members[])[0] as Members;

  it("names a key without publicKeyHex", () => {
    const { publicKeyHex: _publicKeyHex, ...key } = firstKey();
    const result = atp.verifyDiscovery({ ...document(), publicKeys: [key] });
    assertRejected(result, "PARSE_ERROR", "publicKeys[0].publicKeyHex");
  });

  it("rejects other malformed documents", () => {
    const cases: [string, Members][] = [
      ["version", { version: "2.0" }],
      ["conformanceLevel", { conformanceLevel: 4 }],
      ["endpoints", { endpoints: {} }],
      ["publicKeys", { publicKeys: [] }],
    ];
    for (const [reason, members] of cases) {
      assertRejected(atp.verifyDiscovery({ ...document(), ...members }), "PARSE_ERROR", reason);
    }
  });

  it("rejects an authority outside the trusted set", () => {
    const result = atp.verifyDiscovery(document(), ["did:opena2a:authority:partner.example"]);
    assert.equal(result.category, "UNTRUSTED_ISSUER");
  });

  it("refuses a document that declares an issuer key set", () => {
    // The client does not count an issuer key set (Section 7.1.1), so it
    // refuses one that meets the rules as well as one that breaks them.
    const keyId = firstKey()["keyId"];
    const cases: [string, unknown][] = [
      ["a 1-of-1 set", { threshold: 1, keyIds: [keyId] }],
      ["a threshold above the number of keys", { threshold: 5, keyIds: [keyId] }],
      ["a keyId listed twice", { threshold: 1, keyIds: [keyId, keyId] }],
      ["null", null],
    ];
    for (const [label, keySet] of cases) {
      const result = atp.verifyDiscovery({ ...document(), issuerKeySet: keySet });
      assert.equal(result.category, "SIGNATURE_INVALID", label);
      assert.ok(result.reason.includes("issuerKeySet"), label);
    }
  });
});

/**
 * A reason shows text it takes from the input unchanged when that text is
 * printable ASCII without a space, a quote or a backslash, and in JSON string
 * form otherwise, with each character outside printable ASCII escaped, as the
 * Python client's json.dumps writes it. Each test checks one reason and that
 * it is printable ASCII.
 */
describe("reason text", () => {
  /** A backslash, u and the four lower-case hex digits of a UTF-16 code unit: its JSON escape. */
  const unicodeEscape = (unit: number): string => `\\u${unit.toString(16).padStart(4, "0")}`;
  // A line feed, a carriage return, an escape, DEL, NEL (a C1 control) and the
  // Unicode line separator, and the JSON string form of the six.
  const CONTROLS = "\n\r\x1b\x7f\x85\u{2028}";
  const ESCAPED = String.raw`\n\r` + [0x1b, 0x7f, 0x85, 0x2028].map(unicodeEscape).join("");
  const ISSUER = `did:opena2a:authority:a${CONTROLS}b`;
  const SHOWN_ISSUER = `"did:opena2a:authority:a${ESCAPED}b"`;
  const KEY_ID = `${AUTHORITY}#key-${CONTROLS}`;
  const SHOWN_KEY_ID = `"${AUTHORITY}#key-${ESCAPED}"`;
  const NOT_A_VERDICT = "is not one of passed, warning, blocked, listed, verified, unknown";

  const verify = (proof: unknown, keys: unknown[], trusted: string): atp.VerifyResult =>
    atp.verifyTrustProof(proof, keys, trusted, { now: CLOCK });

  const assertReason = (result: atp.VerifyResult, category: atp.RejectCategory, reason: string): void => {
    assert.equal(result.valid, false, JSON.stringify(result));
    assert.equal(result.category, category, JSON.stringify(result));
    assert.equal(result.reason, reason);
    assert.match(result.reason, /^[\x20-\x7e]+$/, JSON.stringify(result.reason));
  };

  it("an issuerDid outside the trusted set (step 2)", () => {
    // A line feed in issuerDid reached this reason as it was, so the reason took two lines.
    const proof = signedProof([new Signer()], { issuerDid: "did:example:a\nb" });
    const reason = String.raw`issuerDid "did:example:a\nb" is not a trusted issuer`;
    assertReason(verify(proof, [], AUTHORITY), "UNTRUSTED_ISSUER", reason);
    const controls = signedProof([new Signer()], { issuerDid: ISSUER });
    assertReason(verify(controls, [], AUTHORITY), "UNTRUSTED_ISSUER", `issuerDid ${SHOWN_ISSUER} is not a trusted issuer`);
  });

  it("a signature's algorithm (step 3)", () => {
    const proof = signedProof([new Signer()]);
    (signatures(proof)[0] as Members)["algorithm"] = `Ed25519${CONTROLS}`;
    const reason = `signatures[0] has algorithm "Ed25519${ESCAPED}", not Ed25519 or ML-DSA-65`;
    assertReason(verify(proof, [new Signer().key()], AUTHORITY), "SIGNATURE_INVALID", reason);
  });

  it("a keyId that resolves to no key (step 3)", () => {
    const proof = signedProof([new Signer(KEY_ID)]);
    const reason = `signatures[0] keyId ${SHOWN_KEY_ID} does not resolve to a non-revoked Ed25519 key`;
    assertReason(verify(proof, [new Signer().key()], AUTHORITY), "SIGNATURE_INVALID", reason);
  });

  it("the keyId of a signature that does not verify (step 4)", () => {
    const signer = new Signer(KEY_ID);
    const proof = signedProof([signer]);
    const entry = signatures(proof)[0] as Members;
    entry["value"] = flipFirstByte(entry["value"] as string);
    const reason = `the Ed25519 signature of ${SHOWN_KEY_ID} did not verify`;
    assertReason(verify(proof, [signer.key()], AUTHORITY), "SIGNATURE_INVALID", reason);
  });

  it("an issuerDid no key of which signed (step 4)", () => {
    const other = new Signer("did:opena2a:authority:other.example#key-1");
    const proof = signedProof([other], { issuerDid: ISSUER });
    const reason = `no Ed25519 signature by a key of ${SHOWN_ISSUER} verified`;
    assertReason(verify(proof, [other.key()], ISSUER), "SIGNATURE_INVALID", reason);
  });

  it("a verdict outside the list (step 5)", () => {
    const signer = new Signer();
    const cases: [string, string][] = [
      ["approved", `verdict approved ${NOT_A_VERDICT}`],
      [`passed${CONTROLS}`, `verdict "passed${ESCAPED}" ${NOT_A_VERDICT}`],
      ["not passed", `verdict "not passed" ${NOT_A_VERDICT}`],
      ['say "passed"', String.raw`verdict "say \"passed\"" ` + NOT_A_VERDICT],
      // A line feed, and a backslash followed by n, give two reasons.
      ["a\nb", String.raw`verdict "a\nb" ` + NOT_A_VERDICT],
      ["a\\nb", String.raw`verdict "a\\nb" ` + NOT_A_VERDICT],
      // A character above U+007E is escaped, one above U+FFFF as its two surrogates.
      ["pass\xe9", `verdict "pass${unicodeEscape(0xe9)}" ${NOT_A_VERDICT}`],
      ["passed\u{1F600}", `verdict "passed${unicodeEscape(0xd83d)}${unicodeEscape(0xde00)}" ${NOT_A_VERDICT}`],
    ];
    for (const [verdict, reason] of cases) {
      const proof = signedProof([signer], { verdict });
      assertReason(verify(proof, [signer.key()], AUTHORITY), "SEMANTIC_INVALID", reason);
    }
  });

  it("an authorityDid outside the trusted set", () => {
    const document = fixture("discovery-valid")["discoveryResponse"] as Members;
    const result = atp.verifyDiscovery({ ...document, authorityDid: ISSUER }, AUTHORITY);
    assertReason(result, "UNTRUSTED_ISSUER", `authorityDid ${SHOWN_ISSUER} is not a trusted issuer`);
  });

  it("a tree head's signedBy that resolves to no key", () => {
    const head = (signedBy: string): Members => ({
      treeSize: 1,
      timestamp: "2026-05-23T00:00:00Z",
      rootHash: wire(Buffer.alloc(32)),
      signedBy,
      signature: new Signer().sign(Buffer.alloc(32)),
    });
    const cases: [string, string][] = [
      [KEY_ID, SHOWN_KEY_ID],
      // A lone surrogate, which signedBy may hold, is escaped as one.
      [`${AUTHORITY}#key-\u{D800}`, `"${AUTHORITY}#key-${unicodeEscape(0xd800)}"`],
    ];
    for (const [signedBy, written] of cases) {
      const reason = `signedTreeHead.signedBy ${written} does not resolve to a non-revoked Ed25519 key`;
      assertReason(atp.verifySignedTreeHead(head(signedBy), [new Signer().key()]), "SIGNATURE_INVALID", reason);
    }
  });

  it("leaves printable ASCII without a space, a quote or a backslash unchanged", () => {
    const signer = new Signer();
    const proof = signedProof([signer]);
    const expired = atp.verifyTrustProof(proof, [signer.key()], AUTHORITY, { now: "2026-05-24T06:00:00Z" });
    assertReason(expired, "EXPIRED", "the trust proof expired at 2026-05-24T06:00:00Z");
    const other = "did:opena2a:authority:other.example";
    assertReason(verify(proof, [], other), "UNTRUSTED_ISSUER", `issuerDid ${AUTHORITY} is not a trusted issuer`);
    const reason = `signatures[0] keyId ${AUTHORITY}#key-1 does not resolve to a non-revoked Ed25519 key`;
    assertReason(verify(proof, [], AUTHORITY), "SIGNATURE_INVALID", reason);
  });
});

/**
 * An answer of the local authority: a status, a JSON value or raw bytes, and
 * headers; a header given an array of values is sent once for each.
 */
interface Route {
  readonly status: number;
  readonly body?: unknown;
  readonly headers?: Record<string, string | string[]>;
}

/** An HTTP server on 127.0.0.1 that answers each path from its routes and records the requests. */
class Authority {
  readonly requests: string[] = [];
  /** The Content-Type and body of each POST request received. */
  readonly bodies: { type: string | undefined; text: string }[] = [];
  routes = new Map<string, Route>();
  /** When set, answers a POST request from its JSON body instead of from routes. */
  post: ((body: Members) => Route) | undefined;
  readonly #server: Server = createServer((request, response) => {
    if (request.method !== "POST") return this.#answer(request, response);
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", () => {
      const text = Buffer.concat(chunks).toString("utf8");
      this.bodies.push({ type: request.headers["content-type"], text });
      this.#answer(request, response, this.post?.(JSON.parse(text) as Members));
    });
  });

  #answer(request: IncomingMessage, response: ServerResponse, answer?: Route): void {
    const path = request.url ?? "";
    this.requests.push(path);
    const route = answer ??
      this.routes.get(new URL(path, "http://127.0.0.1").pathname) ?? {
        status: 404,
        body: { error: "not found" },
      };
    const body = route.body;
    const payload =
      body === undefined ? Buffer.alloc(0) : Buffer.isBuffer(body) ? body : Buffer.from(JSON.stringify(body));
    response.writeHead(route.status, { ...route.headers, "Content-Length": String(payload.length) });
    response.end(payload);
  }

  start(): Promise<string> {
    return new Promise((resolve) => {
      this.#server.listen(0, "127.0.0.1", () => {
        resolve(`http://127.0.0.1:${(this.#server.address() as AddressInfo).port}/`);
      });
    });
  }

  stop(): Promise<void> {
    this.#server.closeAllConnections();
    return new Promise((resolve) => this.#server.close(() => resolve()));
  }
}

describe("AtpClient", () => {
  let authority: Authority;
  let client: atp.AtpClient;
  let signer: Signer;
  let discovery: Members;

  beforeEach(async () => {
    authority = new Authority();
    client = new atp.AtpClient(await authority.start(), { timeoutMs: 5000 });
    signer = new Signer();
    discovery = {
      authorityDid: AUTHORITY,
      version: "1.0",
      endpoints: { trustProof: "/api/v1/trust/proof" },
      publicKeys: [signer.key({ status: "active", validFrom: "2026-01-01T00:00:00Z" })],
    };
  });

  afterEach(() => authority.stop());

  const count = (path: string): number => authority.requests.filter((sent) => sent === path).length;
  /** The local authority answers /.well-known/atp with route, and every other path with 404. */
  const answerDiscovery = (route: Route): void => {
    authority.routes = new Map<string, Route>([["/.well-known/atp", route]]);
  };

  it("getTrustProof unwraps the proof, and verify checks it offline", async () => {
    const proof = signedProof([signer], { did: "did:opena2a:mcp_server:@scope/server name" });
    authority.routes = new Map<string, Route>([
      ["/.well-known/atp", { status: 200, body: discovery }],
      ["/api/v1/trust/proof", { status: 200, body: { algorithm: "ed25519", proof } }],
    ]);
    assert.deepEqual(await client.getTrustProof(proof["did"] as string), proof);
    const sent = authority.requests.at(-1) ?? "";
    assert.ok(sent.includes("did=did%3Aopena2a%3Amcp_server%3A%40scope%2Fserver%20name"), sent);
    assert.equal(new URL(sent, "http://127.0.0.1").searchParams.get("did"), proof["did"]);
    assert.deepEqual(await client.verify(proof, { now: CLOCK }), ACCEPTED);
    assert.equal(count("/.well-known/atp"), 1);
    assert.deepEqual(await client.verify(proof, { now: CLOCK }), ACCEPTED);
    assert.equal(count("/.well-known/atp"), 1, "the discovery document is kept");
  });

  it("fetches the discovery document once for concurrent calls, and again after a failure", async () => {
    authority.routes = new Map<string, Route>([["/.well-known/atp", { status: 500, body: { error: "unavailable" } }]]);
    await assert.rejects(client.getDiscovery(), atp.AtpError);
    authority.routes = new Map<string, Route>([["/.well-known/atp", { status: 200, body: discovery }]]);
    const proof = signedProof([signer]);
    const results = await Promise.all([client.verify(proof, { now: CLOCK }), client.verify(proof, { now: CLOCK })]);
    assert.deepEqual(results, [ACCEPTED, ACCEPTED]);
    assert.equal(count("/.well-known/atp"), 2, "one failed request, then one for both calls");
  });

  it("getTrustProof reads a proof served at the top level", async () => {
    const proof = signedProof([signer]);
    authority.routes = new Map<string, Route>([["/api/v1/trust/proof", { status: 200, body: proof }]]);
    assert.deepEqual(await client.getTrustProof(AGENT), proof);
  });

  it("throws for a proof about another DID", async () => {
    authority.routes = new Map<string, Route>([["/api/v1/trust/proof", { status: 200, body: { proof: signedProof([signer]) } }]]);
    await assert.rejects(client.getTrustProof("did:opena2a:agent:another-agent"), {
      name: "AtpError",
      message: /did not answer with a trust proof/,
    });
  });

  it("getTrustProof throws a TypeError naming the unescaped form of a percent-encoded did, before any request", async () => {
    // did:opena2a Section 3.1.2: the percent-encoded and unescaped forms
    // denote the same subject, and the authority answers with the unescaped
    // one, which an exact comparison refused with AtpError.
    const unescaped = "did:opena2a:mcp_server:@modelcontextprotocol/server-filesystem";
    authority.routes = new Map<string, Route>([["/api/v1/trust/proof", { status: 200, body: { did: unescaped } }]]);
    const cases: [string, string][] = [
      [
        "did:opena2a:mcp_server:%40modelcontextprotocol%2Fserver-filesystem",
        "did did:opena2a:mcp_server:%40modelcontextprotocol%2Fserver-filesystem is percent-encoded; " +
          `request its unescaped form ${unescaped} (did:opena2a Section 3.1.2)`,
      ],
      [
        "did:opena2a:mcp_server:%40scope%2fname",
        "did did:opena2a:mcp_server:%40scope%2fname is percent-encoded; " +
          "request its unescaped form did:opena2a:mcp_server:@scope/name (did:opena2a Section 3.1.2)",
      ],
      [
        // The resource-id is decoded and the fragment is kept as it is.
        "did:opena2a:agent:agent%5Fconformance%5Ftest%5F001#key-1",
        "did did:opena2a:agent:agent%5Fconformance%5Ftest%5F001#key-1 is percent-encoded; " +
          "request its unescaped form did:opena2a:agent:agent_conformance_test_001#key-1 (did:opena2a Section 3.1.2)",
      ],
      [
        // A resource-id admits a ":" unescaped.
        "did:opena2a:agent:a%3Ab",
        "did did:opena2a:agent:a%3Ab is percent-encoded; " +
          "request its unescaped form did:opena2a:agent:a:b (did:opena2a Section 3.1.2)",
      ],
    ];
    for (const [did, message] of cases) {
      await assert.rejects(client.getTrustProof(did), { name: "TypeError", message });
    }
    assert.deepEqual(authority.requests, []);
    assert.deepEqual(await client.getTrustProof(unescaped), { did: unescaped });
  });

  it("getTrustProof throws a TypeError naming no form for a did that Section 3.1.2 makes invalid, before any request", async () => {
    // did:opena2a Section 3.1.2 decodes the resource-id once and nothing
    // else, and a triplet that decodes to a character the resource-id does
    // not admit unescaped makes the DID invalid, so it has no unescaped form.
    const invalid = [
      "did:opena2a:agent:a%25b", // a %; the result is not decoded again
      "did:opena2a:agent:a%b",
      "did:opena2a:agent:a%2523",
      "did:opena2a:agent:a%23", // a #
      "did:opena2a:agent:a%20b", // a space
      "did:opena2a:agent:caf%C3%A9", // octets above %7F
      "did:opena2a:agent:a%0Ab", // a control character
      "did:opena2a:agent:x#key%41", // a triplet in the fragment
      "did%3Aopena2a:agent:x", // a triplet in the prefix
      "did:opena2a:mcp%5Fserver:x", // a triplet in the resource-type
      "did:opena2a:agent:a%",
      "did:opena2a:agent:a%4",
      "did:opena2a:agent:a%ZZ",
      "did:opena2a:agent:a%FF",
      "did:web:example.com%3A8080", // not a did:opena2a DID
    ];
    for (const did of invalid) {
      await assert.rejects(client.getTrustProof(did), {
        name: "TypeError",
        message:
          `did ${did} holds a % and is not a valid did:opena2a DID ` +
          "(did:opena2a Sections 3.1 and 3.1.2), so it has no unescaped form to request",
      });
    }
    assert.deepEqual(authority.requests, []);
  });

  it("getTrustProof throws a TypeError for a did that UTF-8 cannot encode, before any request", async () => {
    for (const did of [`${AGENT}\uD800`, `${AGENT}\uDC00x`]) {
      await assert.rejects(client.getTrustProof(did), {
        name: "TypeError",
        message: "did holds a lone surrogate, which UTF-8 cannot encode",
      });
    }
    assert.deepEqual(authority.requests, []);
    // A surrogate pair is one character, which UTF-8 encodes, so its request is sent.
    await assert.rejects(
      client.getTrustProof(`${AGENT}\u{1F600}`),
      (error: unknown) => error instanceof atp.AtpError && error.status === 404,
    );
    assert.deepEqual(authority.requests, ["/api/v1/trust/proof?did=did%3Aopena2a%3Aagent%3Aexample-agent%F0%9F%98%80"]);
  });

  it("falls back to the legacy discovery path on 404", async () => {
    authority.routes = new Map<string, Route>([["/.well-known/opena2a", { status: 200, body: discovery }]]);
    assert.deepEqual(await client.getDiscovery(), discovery);
    assert.deepEqual(authority.requests, ["/.well-known/atp", "/.well-known/opena2a"]);
  });

  it("throws for error answers, with their status", async () => {
    authority.routes = new Map<string, Route>([
      ["/.well-known/atp", { status: 500, body: { error: "unavailable" } }],
      ["/api/v1/trust/proof", { status: 200, body: Buffer.from("<html>") }],
    ]);
    await assert.rejects(client.getDiscovery(), (error: unknown) => error instanceof atp.AtpError && error.status === 500);
    await assert.rejects(client.getTrustProof(AGENT), { name: "AtpError", message: /did not answer with JSON/ });
    authority.routes = new Map();
    await assert.rejects(client.getTrustProof(AGENT), (error: unknown) => error instanceof atp.AtpError && error.status === 404);
  });

  it("does not follow a redirect", async () => {
    authority.routes = new Map<string, Route>([
      ["/.well-known/atp", { status: 302, headers: { Location: "/elsewhere" } }],
      ["/elsewhere", { status: 200, body: discovery }],
    ]);
    await assert.rejects(client.getDiscovery(), { name: "AtpError", message: /redirects are not followed/ });
    assert.ok(!authority.requests.includes("/elsewhere"));
  });

  it("verify names a discovery document it cannot use", async () => {
    const key = { keyId: `${AUTHORITY}#key-v1`, version: 1, algorithm: "Ed25519", publicKey: "c2hvcnQ=" };
    authority.routes = new Map<string, Route>([["/.well-known/atp", { status: 200, body: { ...discovery, publicKeys: [key] } }]]);
    const result = await client.verify(signedProof([signer]), { now: CLOCK });
    assertRejected(result, "PARSE_ERROR", "discovery document: publicKeys[0].publicKeyHex");
  });

  it("verify refuses a proof of an authority that declares an issuer key set", async () => {
    const signers = [signer, new Signer(`${AUTHORITY}#key-2`), new Signer(`${AUTHORITY}#key-3`)];
    const keys = signers.map((each) => each.key({ status: "active", validFrom: "2026-01-01T00:00:00Z" }));
    const keyIds = signers.map((each) => each.keyId);
    const cases: [string, Members, Signer[]][] = [
      ["one key of a 2-of-3 set", { threshold: 2, keyIds }, signers.slice(0, 1)],
      ["two keys of a 2-of-3 set", { threshold: 2, keyIds }, signers.slice(0, 2)],
      ["a set that breaks Section 7.1.1", { threshold: 5, keyIds: [signer.keyId] }, signers.slice(0, 1)],
    ];
    for (const [label, keySet, signedBy] of cases) {
      const local = new atp.AtpClient("https://authority.example", {
        discovery: { ...discovery, publicKeys: keys, issuerKeySet: keySet },
      });
      const result = await local.verify(signedProof(signedBy), { now: CLOCK });
      assert.equal(result.category, "SIGNATURE_INVALID", label);
      assert.ok(result.reason.includes("discovery document: issuerKeySet"), label);
    }
  });

  it("throws for a base URL that is not http or https", () => {
    for (const url of ["ftp://authority.example", "authority.example", "https://authority.example/?a=1"]) {
      assert.throws(() => new atp.AtpClient(url), TypeError, url);
    }
  });

  it("throws for a base URL with a query or fragment, even an empty one", async () => {
    // url.search and url.hash are "" for an empty query or fragment, as for an absent one.
    // Each request appends its path to the base URL, so under one that ends in "#" the
    // discovery request went to / and the answer there was taken as the document.
    authority.routes = new Map<string, Route>([["/", { status: 200, body: discovery }]]);
    const refused = { name: "TypeError", message: /without a query or fragment/ };
    for (const suffix of ["?", "#", "/?", "/#", "?#", "/?a=1", "#top"]) {
      await assert.rejects(async () => new atp.AtpClient(client.baseUrl + suffix).getDiscovery(), refused, suffix);
      assert.throws(() => new atp.AtpClient(`https://authority.example${suffix}`), refused, suffix);
    }
    assert.deepEqual(authority.requests, []);
  });

  it("throws for an http base URL whose host is not a loopback address literal", () => {
    // Section 7.1: an https authority URL, or an http one whose host is in 127.0.0.0/8 or is
    // ::1; the name localhost is not an address literal. The URL parser reads 127.1,
    // 0x7f.0.0.1, 2130706433, 127.0.0.01, 127.0.0.1. and %31%32%37.0.0.1 as 127.0.0.1.
    const accepted = [
      "http://127.0.0.1:8080",
      "http://127.255.0.9/",
      "http://[::1]:8080",
      "http://[0:0:0:0:0:0:0:1]",
      "http://[::0.0.0.1]",
      "HTTP://127.0.0.1:80",
      "https://authority.example",
    ];
    for (const url of accepted) assert.equal(new atp.AtpClient(url).baseUrl, url.replace(/\/+$/, ""), url);
    const refused = [
      "http://authority.example",
      "http://localhost",
      "http://localhost:8080",
      "http://0.0.0.0",
      "http://128.0.0.1",
      "http://127.1",
      "http://0x7f.0.0.1",
      "http://2130706433",
      "http://127.0.0.01",
      "http://127.0.0.1.",
      "http://%31%32%37.0.0.1",
      "http://127.0.0.1@authority.example",
      "http://[::2]",
      "http://[::ffff:127.0.0.1]",
    ];
    for (const url of refused) {
      assert.throws(() => new atp.AtpClient(url), { name: "TypeError", message: /Section 7\.1/ }, url);
    }
  });

  it("throws for an answer body longer than MAX_RESPONSE_BYTES", async () => {
    assert.equal(atp.MAX_RESPONSE_BYTES, 1_048_576);
    const document = Buffer.from(JSON.stringify(discovery));
    const padded = Buffer.concat([document, Buffer.alloc(atp.MAX_RESPONSE_BYTES - document.length, " ")]);
    answerDiscovery({ status: 200, body: padded });
    assert.deepEqual(await client.getDiscovery(), discovery);
    const cases: [string, number][] = [
      ["/.well-known/atp", 20 * 1024 * 1024],
      ["/.well-known/atp", atp.MAX_RESPONSE_BYTES + 1],
      ["/api/v1/trust/proof", atp.MAX_RESPONSE_BYTES + 1],
    ];
    for (const [path, size] of cases) {
      const body = Buffer.concat([Buffer.alloc(size - 2, " "), Buffer.from("{}")]);
      authority.routes = new Map<string, Route>([[path, { status: 200, body }]]);
      const local = new atp.AtpClient(client.baseUrl);
      await assert.rejects(
        path === "/.well-known/atp" ? local.getDiscovery() : local.getTrustProof(AGENT),
        { name: "AtpError", message: /^GET \S+ answered with a body longer than 1048576 bytes$/ },
        `${path} ${size}`,
      );
    }
  });

  it("a removed key stops verifying once the copy is more than refreshAfterMs old", async () => {
    // Section 8.2 step 2: the authority removes a revoked key from its discovery
    // document, and the client requests the document again.
    const local = new atp.AtpClient(client.baseUrl, { refreshAfterMs: 50 });
    const proof = signedProof([signer]);
    answerDiscovery({ status: 200, body: discovery });
    assert.deepEqual(await local.verify(proof, { now: CLOCK }), ACCEPTED);
    const other = new Signer(`${AUTHORITY}#key-2`).key({ status: "active", validFrom: "2026-01-01T00:00:00Z" });
    answerDiscovery({ status: 200, body: { ...discovery, publicKeys: [other] } });
    await sleep(100);
    assertRejected(await local.verify(proof, { now: CLOCK }), "SIGNATURE_INVALID", "does not resolve");
    assert.equal(count("/.well-known/atp"), 2);
  });

  it("counts the Age header in the age of a copy", async () => {
    const proof = signedProof([signer]);
    for (const [age, requests] of [["290", 1], ["301", 2]] as const) {
      answerDiscovery({ status: 200, body: discovery, headers: { Age: age } });
      authority.requests.length = 0;
      const local = new atp.AtpClient(client.baseUrl);
      assert.deepEqual(await local.verify(proof, { now: CLOCK }), ACCEPTED, age);
      assert.deepEqual(await local.verify(proof, { now: CLOCK }), ACCEPTED, age);
      assert.equal(count("/.well-known/atp"), requests, age);
    }
  });

  it("verify throws for a copy more than 3600 seconds old when it arrives", async () => {
    const proof = signedProof([signer]);
    answerDiscovery({ status: 200, body: discovery, headers: { Age: "3600" } });
    assert.deepEqual(await new atp.AtpClient(client.baseUrl).verify(proof, { now: CLOCK }), ACCEPTED);
    for (const age of ["3601", "0003601", "9".repeat(5000)]) {
      answerDiscovery({ status: 200, body: discovery, headers: { Age: age } });
      await assert.rejects(
        new atp.AtpClient(client.baseUrl).verify(proof, { now: CLOCK }),
        { name: "AtpError", message: /more than the Section 7\.1 maximum age of 3600 seconds/ },
        age.slice(0, 8),
      );
    }
  });

  it("verify throws for an Age header that is not one number of seconds", async () => {
    const proof = signedProof([signer]);
    for (const age of ["soon", "-1", "1.5", "", ["1", "2"]]) {
      answerDiscovery({ status: 200, body: discovery, headers: { Age: age } });
      await assert.rejects(
        new atp.AtpClient(client.baseUrl).verify(proof, { now: CLOCK }),
        { name: "AtpError", message: /Age header is not one number of seconds/ },
        JSON.stringify(age),
      );
    }
  });

  it("verify throws when it needs a new copy and the request fails", async () => {
    const local = new atp.AtpClient(client.baseUrl, { refreshAfterMs: 50 });
    const proof = signedProof([signer]);
    answerDiscovery({ status: 200, body: discovery });
    assert.deepEqual(await local.verify(proof, { now: CLOCK }), ACCEPTED);
    answerDiscovery({ status: 503, body: { error: "unavailable" } });
    await sleep(100);
    await assert.rejects(
      local.verify(proof, { now: CLOCK }),
      (error: unknown) => error instanceof atp.AtpError && error.status === 503,
    );
    answerDiscovery({ status: 200, body: discovery });
    assert.deepEqual(await local.verify(proof, { now: CLOCK }), ACCEPTED);
  });

  it("uses a stored copy until its age is more than refreshAfterMs", async () => {
    const proof = signedProof([signer]);
    const stored = new atp.AtpClient(client.baseUrl, { discovery, discoveryAgeMs: 290_000 });
    assert.deepEqual(await stored.verify(proof, { now: CLOCK }), ACCEPTED);
    assert.deepEqual(authority.requests, []);
    answerDiscovery({ status: 503, body: { error: "unavailable" } });
    const stale = new atp.AtpClient(client.baseUrl, { discovery, discoveryAgeMs: 3_601_000 });
    await assert.rejects(stale.verify(proof, { now: CLOCK }), atp.AtpError);
    assert.deepEqual(authority.requests, ["/.well-known/atp"]);
  });

  it("counts time the host spent asleep in the age of a copy", async (t) => {
    // On macOS performance.now() follows mach_absolute_time, which does not advance while the
    // host is asleep, and Date.now() goes back when the system clock is set back. The time
    // since a copy's age was 0 is the larger of the times elapsed on the two.
    let monotonic = 0;
    let wall = 0;
    t.mock.method(performance, "now", () => monotonic);
    t.mock.method(Date, "now", () => wall);
    const proof = signedProof([signer]);
    // discoveryAgeMs, milliseconds on performance.now(), milliseconds on Date.now(), requested again
    const cases: [number, number, number, boolean][] = [
      [0, 0, 300_000, false],
      [0, 0, 300_001, true],
      [0, 0, 3_601_000, true],
      [290_000, 0, 11_000, true],
      [0, 300_001, 0, true],
      [0, 300_001, -86_400_000, true],
      [0, 290_000, -86_400_000, false],
    ];
    answerDiscovery({ status: 503, body: { error: "unavailable" } });
    for (const [discoveryAgeMs, elapsed, wallElapsed, requested] of cases) {
      const label = `discoveryAgeMs ${discoveryAgeMs}, ${elapsed} on performance.now(), ${wallElapsed} on Date.now()`;
      monotonic = 1_000_000;
      wall = 1_800_000_000_000;
      authority.requests.length = 0;
      const local = new atp.AtpClient(client.baseUrl, { discovery, discoveryAgeMs });
      monotonic += elapsed;
      wall += wallElapsed;
      if (requested) {
        await assert.rejects(local.verify(proof, { now: CLOCK }), atp.AtpError, label);
      } else {
        assert.deepEqual(await local.verify(proof, { now: CLOCK }), ACCEPTED, label);
      }
      assert.equal(count("/.well-known/atp"), requested ? 1 : 0, label);
    }
  });

  it("a removed key stops verifying once the host slept past refreshAfterMs", async (t) => {
    // As in the test above, for a copy the client fetched: its Age header of 200 seconds and
    // 100001 milliseconds on Date.now() make it 300001 milliseconds old, while
    // performance.now() stands still.
    let wall = 1_800_000_000_000;
    t.mock.method(performance, "now", () => 1_000_000);
    t.mock.method(Date, "now", () => wall);
    const proof = signedProof([signer]);
    answerDiscovery({ status: 200, body: discovery, headers: { Age: "200" } });
    assert.deepEqual(await client.verify(proof, { now: CLOCK }), ACCEPTED);
    const other = new Signer(`${AUTHORITY}#key-2`).key({ status: "active", validFrom: "2026-01-01T00:00:00Z" });
    answerDiscovery({ status: 200, body: { ...discovery, publicKeys: [other] } });
    wall += 100_000;
    assert.deepEqual(await client.verify(proof, { now: CLOCK }), ACCEPTED);
    wall += 1;
    assertRejected(await client.verify(proof, { now: CLOCK }), "SIGNATURE_INVALID", "does not resolve");
    assert.equal(count("/.well-known/atp"), 2);
  });

  it("checks refreshAfterMs and discoveryAgeMs", () => {
    const cases: [string, unknown[]][] = [
      ["refreshAfterMs", [-1, atp.MAX_DISCOVERY_AGE_MS + 1, Number.NaN, "300000"]],
      ["discoveryAgeMs", [-1, Number.POSITIVE_INFINITY, Number.NaN, "0"]],
    ];
    for (const [name, values] of cases) {
      for (const value of values) {
        assert.throws(
          () => new atp.AtpClient("https://authority.example", { [name]: value } as atp.AtpClientOptions),
          { name: "TypeError", message: new RegExp(`^${name} must be`) },
          `${name} ${String(value)}`,
        );
      }
    }
    assert.equal(atp.MAX_DISCOVERY_AGE_MS, 3_600_000);
    assert.equal(new atp.AtpClient("https://authority.example").refreshAfterMs, 300_000);
    const longest = new atp.AtpClient("https://authority.example", { refreshAfterMs: atp.MAX_DISCOVERY_AGE_MS });
    assert.equal(longest.refreshAfterMs, 3_600_000);
  });
});

describe("revocation and batch requests", () => {
  const REVOCATIONS = "/api/v1/trust/revocations";
  const BATCH = "/api/v1/trust/batch";
  const response = specRevocationResponse();
  let authority: Authority;
  let client: atp.AtpClient;

  beforeEach(async () => {
    authority = new Authority();
    client = new atp.AtpClient(await authority.start(), { timeoutMs: 5000 });
  });

  afterEach(() => authority.stop());

  it("reads a page with its cursor, and verify rejects the proof of its agentDid", async () => {
    const signer = new Signer();
    const discovery = {
      authorityDid: AUTHORITY,
      version: "1.0",
      endpoints: { trustProof: "/api/v1/trust/proof" },
      publicKeys: [signer.key({ status: "active", validFrom: "2026-01-01T00:00:00Z" })],
    };
    authority.routes = new Map<string, Route>([
      ["/.well-known/atp", { status: 200, body: discovery }],
      [REVOCATIONS, { status: 200, body: response }],
    ]);
    const page = await client.getRevocations("2026-01-01T00:00:00Z");
    assert.deepEqual(page, response);
    assert.deepEqual(authority.requests, [`${REVOCATIONS}?since=2026-01-01T00:00:00Z`]);
    const revoked = signedProof([signer], { did: response.revocations[0]?.["agentDid"], trustLevel: 2 });
    assert.deepEqual(await client.verify(revoked, { now: CLOCK }), ACCEPTED, "not checked without a page");
    assertRejected(await client.verify(revoked, { now: CLOCK, revocations: page }), "REVOKED");
    const other = signedProof([signer], { trustLevel: 2 });
    assert.deepEqual(await client.verify(other, { now: CLOCK, revocations: page }), ACCEPTED);
    // The next request starts from the cursor of this page.
    authority.routes.set(REVOCATIONS, { status: 200, body: { revocations: [], nextSince: page["nextSince"] } });
    const following = await client.getRevocations(page["nextSince"] as string);
    assert.deepEqual(following, { revocations: [], nextSince: "2026-03-22T15:00:00Z" });
    assert.equal(authority.requests.at(-1), `${REVOCATIONS}?since=2026-03-22T15:00:00Z`);
  });

  it("rejects for a page without its cursor, also when the page has no entries", async () => {
    for (const body of [{ revocations: [] }, { revocations: response.revocations }]) {
      authority.routes = new Map<string, Route>([[REVOCATIONS, { status: 200, body }]]);
      await assert.rejects(client.getRevocations("2026-01-01T00:00:00Z"), {
        name: "AtpError",
        message: /did not answer with a Section 8\.1 revocation response: nextSince is not/,
      });
    }
  });

  it("takes since as an RFC 3339 string or a Date", async () => {
    authority.routes = new Map<string, Route>([[REVOCATIONS, { status: 200, body: response }]]);
    await client.getRevocations(new Date("2026-03-22T09:00:00.250-06:00"));
    await client.getRevocations("2026-03-22T09:00:00.25-06:00");
    const sent = authority.requests.map((path) => new URL(path, "http://127.0.0.1").searchParams.get("since"));
    assert.deepEqual(sent, ["2026-03-22T15:00:00Z", "2026-03-22T09:00:00.25-06:00"]);
    const refused: unknown[] = ["2026-03-22", "2026-03-22 15:00:00", "", new Date(Number.NaN), null, 1774191600];
    for (const since of refused) {
      await assert.rejects(client.getRevocations(since as string), TypeError);
    }
    assert.equal(authority.requests.length, 2, "a since the client refuses sends no request");
  });

  it("names the agents of a batch request as Section 7.2 does", async () => {
    const answer = { results: [{ did: AGENT, trustLevel: 2, verdict: "listed" }], total: 1 };
    authority.routes = new Map<string, Route>([[BATCH, { status: 200, body: answer }]]);
    const dids = ["did:opena2a:mcp_server:server-a", "did:opena2a:agent:agent-b", "did:opena2a:skill:skill-c"];
    assert.deepEqual(await client.getTrustBatch(dids), answer);
    assert.deepEqual(authority.requests, [BATCH]);
    assert.equal(authority.bodies[0]?.type, "application/json");
    const sent: unknown = JSON.parse(authority.bodies[0]?.text ?? "");
    assert.deepEqual(sent, { agents: dids.map((did) => ({ did })) });
    assert.deepEqual(sent, specBlock("### 7.2 Batch Queries", "application/json\n\n"), "the Section 7.2 example");
  });

  it("rejects with the status of a batch endpoint that refuses the agents body", async () => {
    // An endpoint that reads its agents under packages, not under the agents member of Section 7.2.
    authority.post = (body) =>
      Object.hasOwn(body, "packages")
        ? { status: 200, body: { results: [] } }
        : { status: 400, body: { error: "packages array is required" } };
    await assert.rejects(client.getTrustBatch([AGENT]), {
      name: "AtpError",
      message: "POST /api/v1/trust/batch answered HTTP 400",
      status: 400,
    });
  });

  it("names from 1 to 100 agents in a batch request", async () => {
    authority.routes = new Map<string, Route>([[BATCH, { status: 200, body: { results: [], total: 0 } }]]);
    const hundred = Array.from({ length: atp.MAX_BATCH_AGENTS }, (_, number) => `did:opena2a:agent:agent-${number}`);
    await client.getTrustBatch(hundred);
    assert.equal((JSON.parse(authority.bodies[0]?.text ?? "") as { agents: unknown[] }).agents.length, 100);
    const refused: unknown[][] = [
      [],
      [...hundred, AGENT],
      [AGENT, ""],
      [AGENT, null],
      ["did:opena2a:mcp_server:%40scope%2Fname"],
      ["did:opena2a:agent:\ud800"],
    ];
    for (const dids of refused) {
      await assert.rejects(client.getTrustBatch(dids as string[]), TypeError);
    }
    assert.equal(authority.requests.length, 1, "a batch the client refuses sends no request");
  });
});

/**
 * clients/served-form/reference-authority.json: a discovery document and a
 * trust proof answer in the form the reference authority serves, which the
 * Python client's tests read too. The client requests both from a local
 * server and verifies the proof offline.
 */
describe("the form the reference authority serves", () => {
  const served = JSON.parse(readFileSync(SERVED, "utf8")) as {
    now: string;
    canonical: string;
    discovery: Members & { authorityDid: string; publicKeys: Record<string, string>[] };
    response: { proof: Members & { did: string; signatures: Members[] } };
  };
  const entry = served.discovery.publicKeys[0] as Record<string, string>;
  const [ed25519, mlDsa] = served.response.proof.signatures as [Members, Members];
  const hex = (text: string | undefined): string => Buffer.from(text ?? "", "base64").toString("hex");
  let authority: Authority;
  let client: atp.AtpClient;

  beforeEach(async () => {
    authority = new Authority();
    authority.routes = new Map<string, Route>([
      ["/.well-known/atp", { status: 200, body: served.discovery }],
      ["/api/v1/trust/proof", { status: 200, body: served.response }],
    ]);
    client = new atp.AtpClient(await authority.start(), { timeoutMs: 5000 });
  });

  afterEach(() => authority.stop());

  it("verifies the proof the authority serves from the discovery document it serves", async () => {
    const proof = await client.getTrustProof(served.response.proof.did);
    assert.deepEqual(proof, served.response.proof);
    assert.equal(atp.canonicalString(proof), served.canonical);
    assert.deepEqual(await client.verify(proof, { now: served.now }), ACCEPTED);
  });

  it("rewrites the document in the Section 7.1 form", () => {
    const document = atp.normalizeDiscovery(served.discovery) as Members;
    assert.deepEqual(atp.verifyDiscovery(document), ACCEPTED);
    assert.equal(atp.verifyDiscovery(served.discovery).valid, false);
    const common = { status: "active", validFrom: entry["createdAt"] };
    assert.deepEqual(document["publicKeys"], [
      { keyId: entry["keyId"], algorithm: "Ed25519", publicKeyHex: hex(entry["publicKey"]), ...common },
      { keyId: entry["pqcKeyId"], algorithm: "ML-DSA-65", publicKeyHex: hex(entry["pqcPublicKey"]), ...common },
    ]);
    assert.deepEqual({ ...document, publicKeys: served.discovery.publicKeys }, served.discovery);
    assert.equal(atp.normalizeDiscovery(document), document, "a Section 7.1 document is returned as it is");
  });

  it("rewrites the proof in the Section 4.2 form", () => {
    const proof = atp.normalizeTrustProof(served.response.proof, served.discovery) as Members;
    assert.deepEqual(proof["signatures"], [
      { keyId: entry["keyId"], algorithm: "Ed25519", value: ed25519["value"] },
      { keyId: entry["pqcKeyId"], algorithm: "ML-DSA-65", value: mlDsa["value"] },
    ]);
    assert.equal(atp.normalizeTrustProof(proof, served.discovery), proof);
  });

  it("does not verify a changed proof", async () => {
    const cases: [string, Members, atp.RejectCategory][] = [
      ["another score", { trustScore: 0.9 }, "SIGNATURE_INVALID"],
      [
        "an Ed25519 signature that is not the key's",
        { signatures: [{ ...ed25519, value: flipFirstByte(ed25519["value"] as string) }, mlDsa] },
        "SIGNATURE_INVALID",
      ],
      [
        "an ML-DSA-65 signature that is not the key's",
        { signatures: [ed25519, { ...mlDsa, value: flipFirstByte(mlDsa["value"] as string) }] },
        "SIGNATURE_INVALID",
      ],
      ["only the ML-DSA-65 signature", { signatures: [mlDsa] }, "SIGNATURE_INVALID"],
      [
        "a key version the document does not hold",
        { signatures: [{ ...ed25519, keyVersion: 2 }, mlDsa] },
        "PARSE_ERROR",
      ],
      [
        "the authorityDid as issuer, whose keys the document does not list",
        { issuerDid: served.discovery.authorityDid },
        "SIGNATURE_INVALID",
      ],
      ["an issuer the document does not name", { issuerDid: "did:opena2a:registry:another.example" }, "UNTRUSTED_ISSUER"],
    ];
    for (const [label, members, category] of cases) {
      const result = await client.verify({ ...served.response.proof, ...members }, { now: served.now });
      assert.equal(result.valid, false, label);
      assert.equal(result.category, category, `${label}: ${result.reason}`);
    }
  });

  it("verifies no proof from a changed document", async () => {
    const { pqcKeyId: _, ...withoutPqcKeyId } = entry;
    const cases: [string, Members[], atp.RejectCategory][] = [
      ["a revoked key", [{ ...entry, status: "revoked" }], "SIGNATURE_INVALID"],
      ["another Ed25519 key", [{ ...entry, publicKey: Buffer.alloc(32).toString("base64") }], "SIGNATURE_INVALID"],
      ["a key that is not base64", [{ ...entry, publicKey: "not base64" }], "PARSE_ERROR"],
      ["a status the client does not know", [{ ...entry, status: "pending" }], "PARSE_ERROR"],
      ["no keyId for the ML-DSA-65 key", [withoutPqcKeyId], "PARSE_ERROR"],
      ["two entries of one version", [entry, { ...entry, keyId: `${entry["keyId"]}b` }], "PARSE_ERROR"],
    ];
    for (const [label, publicKeys, category] of cases) {
      const stored = new atp.AtpClient("https://authority.example", {
        discovery: { ...served.discovery, publicKeys },
      });
      const result = await stored.verify(served.response.proof, { now: served.now });
      assert.equal(result.valid, false, label);
      assert.equal(result.category, category, `${label}: ${result.reason}`);
    }
  });

  it("does not trust a registryDid that is not the proof's issuer", async () => {
    const stored = new atp.AtpClient("https://authority.example", {
      discovery: { ...served.discovery, registryDid: "did:opena2a:registry:another.example" },
    });
    assertRejected(await stored.verify(served.response.proof, { now: served.now }), "UNTRUSTED_ISSUER");
  });
});

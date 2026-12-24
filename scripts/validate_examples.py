#!/usr/bin/env python3
"""Validate the spec's inline JSON examples against the repo's JSON Schemas.

Reads schemas/examples-map.json, a list of entries:
    { "file": "core.md",
      "heading": "### 1.1 ATX schema",
      "schema": "schemas/atx-credential-v1.1.schema.json" }

For each entry: find the heading line in the file, take the first fenced
```json block after it, parse it, and validate it against the schema. An entry
without a heading maps a whole JSON file; a mapped file that is missing is one
failure.
Also metaschema-checks every schemas/*.schema.json.

Formats (date-time, uuid) are treated as annotations, not assertions, matching
library defaults across implementations; structural keywords (type, enum,
pattern, required) carry the contract.

A rule JSON Schema cannot express runs after a schema-valid example: a trust
proof example must declare a validity window a verifier accepts (Section 4.4
step 5, the Section 10.2 24-hour maximum), and the Verifiable Credential form
of the ATX example must be the Section 4.6 mapping table applied to
examples/atx-example.json, member for member. The table is read from the
specification, so the table, the example and the schema cannot drift apart. An
ATX example that is missing, not UTF-8 or not a JSON object is the ATX check's
failure (below); the form is then reported as not compared, not as a second
failure.

A schema-valid discovery example that declares a Section 7.1.1 issuer key set
lists in `keyIds` only `keyId` values of Ed25519 entries of its `publicKeys`,
none twice and no two whose `publicKeyHex` is the same, and its `threshold` is
at most the number of entries of `keyIds`. A discovery example without the
member declares no set and passes this check.

The revocation schema's `reason` is checked against the Section 8.1.1 registry:
its codes are the table's, and free text is refused. A registry file that is
missing, not UTF-8 or not JSON is one failure of this check.

The revocation schema admits an entry without `transparencyLogIndex` (Section
8.1: an identity revoked before the authority logged anything for it), refuses
an index that is not an integer >= 0, and requires every other entry member.

The trust-proof schema admits the Section 4.3.1 Sigstore co-signature beside
the authority's Ed25519 entry, and a bundle holding log entries of other kinds
beside its hashedrekord entry. It refuses a co-signature entry whose bundle the
Section 4.3.1 rules cannot check or that carries a `value` as well, and a proof
with no Ed25519 entry, whose only signatures are co-signatures or an ML-DSA-65
entry (Section 4.4 step 4). A Section 4.3.1 example that is not JSON, or not an
object with a signatures list, is the examples map's failure; the co-signature
check is then reported as not compared, not as a second failure.

Every defense in the Section 10.1 threat model table cites the section that
defines it, and that section is a numbered heading of ATP-SPEC.md, so the table
cannot list a defense the specification never defines.

Section 7.1 names the transport of every request under the authority URL and
the maximum age of a verifier's copy of the discovery document: before its
first subsection, a prose sentence requires `https` with a MUST, and one with a
MUST bounds the copy with "age is more than N seconds". The discovery document
and the Section 8.1 response are not signed, so a prose sentence of ATP-SPEC.md
saying authenticity rides or rests on the transport cites Section 7.1, not only
one of its subsections.

Section 3.1 restates the identifier comparison rule of did:opena2a Section
3.1.1: identifiers are compared after decoding and normalization, and neither
is applied before signature verification. A prose sentence of ATP-SPEC.md names
decoding at least as many times as it names normalization, and one that names
the proof's `did` and a revocation (revocation, revocations, revoke, revokes,
revoked or revoking) cites Section 3.1, alone or in a list such as "Sections 3.1
and 3.3". The names of ATP-SPEC.md are ATP and Agent Trust Protocol, each alone
or followed by "specification" or "spec", ATP-SPEC.md, ATP-SPEC, and "this" or
"This" followed by "specification", "spec", "document" or "revision". A section
number followed by "of" cites ATP-SPEC.md when a name of it, which a backtick
may open, or a link to it follows "of", with "the" between them or not, and
another document otherwise ("Section 3.1 of RFC 9162"); a name followed by a
letter, a digit, "_" or "-", or by "." and a letter, digit or "_", is part of
the name of another document ("Section 3.1 of ATP-CONFORMANCE.md"). Any other
section number cites the target of a link that comes right before it or before
a "'s", a comma or an opening parenthesis in front of it
("[ATP-SPEC.md](../ATP-SPEC.md) Section 3.1" cites ATP-SPEC.md); else
ATP-SPEC.md when a name of it, alone or followed by a number such as a version
("ATP-SPEC 1.0 Section 3.1"), comes there; else another document when one of
these names, alone or followed by a number ("DID Core 1.0 Section 3.1"), comes
there: a DID method ("did:opena2a (Section 3.1)"), an RFC ("RFC 9162, Section
3.1"), a Markdown file other than ATP-SPEC.md, atx-spec, DID Core, a name
ending in "specification" or "spec" ("the A2A specification Section 3.1"), or
"its"; else another document when an acronym other than ATP that starts a
word, after a space or a mark such as "/" or "-", comes right before it or
before a "'s" in front of it ("AIP Section 3.1", "AIP/AAP Section 3.1"). A
version after a name may be written with "v" or "V" before its digits or after
the word "version" or "Version" ("ATP-SPEC v1.0 Section 3.1", "DID Core version
1.0 Section 3.1"). An acronym before a comma or a parenthesis is not read as a
document, since in the Section 10.1 table "Revocation API (Section 8.1)" names
what Section 8.1 defines. A link whose target is a fragment alone leads to a
heading of the same file, such as its references section, so after "of" or
before a number its text is read in its place: "[RFC 9162](#14-references)
Section 3.1" cites RFC 9162. Where none of these decides, a number in the text
of a link cites the link's target, and a fragment alone there names a heading
of ATP-SPEC.md ("[Section 3.1](#31-did-format)"); any other number cites
ATP-SPEC.md. The links of a sentence are found once, as CommonMark reads an
inline link: its text may hold brackets in pairs, nested to any depth ("[a [b
[c]] d](...)"), and brackets a backslash escapes; its destination may hold
balanced parentheses or be in angle brackets, and a title may follow it
("(https://example.org/a_(b) "Title")"); and a link holds no link, so the
brackets around a link inside the text of another are text.

The Section 4.3 table of served timestamps gives, for each, the form the
canonical string carries (UTC, whole seconds with fractional seconds dropped,
`Z` suffix), and includes a served timestamp with fractional seconds, so the
string a verifier builds from a served proof is the one the authority signed.

Every command in a README.md code block that requests a well-known URI
requests the Section 7.1 normative path `/.well-known/atp`; the legacy
`/.well-known/opena2a` may be named in a comment only.

ATP-SPEC.md, README.md and every examples/*.md place the A2A agent card at
`/.well-known/agent-card.json`, the path the A2A specification names; the
retired `/.well-known/agent.json` fails in prose and in code alike. An
examples/*.md file that is not UTF-8 is one failure of this check.

The README states signing as Section 4.3 does: Ed25519 is required and ML-DSA-65
is the second signature of the optional hybrid mode, so a README sentence that
names ML-DSA-65 also names hybrid mode. A prose sentence may wrap across lines;
the lines of a paragraph are joined before it is split into sentences. Lines of
a ```json block are wire data, such as a sample response's algorithm name, and
are not sentences; lines of other code blocks are checked one by one.

A README line that links ATP-SPEC.md and names a version names the version in
the specification's `**Version:**` header. A link fragment (`#4.3.1-...`) and a
section number (`Section 4.3.1`, `§4.3.1`, `Sections 4.3.1 and 5.1.1`) are not
read as versions.

A relative link from a docs/*.md file to ATP-SPEC.md leads to the ATP-SPEC.md
at the repository root, and its fragment is the anchor of a heading of
ATP-SPEC.md, so a link that cites a section fails once the heading is renamed or
renumbered. A line reference such as `ATP-SPEC.md:265` fails: an edit above the
line moves it, and the reference does not say what it cites. Lines in code
blocks are not read. A docs/*.md file that is not UTF-8, or a link in docs/
whose name ends in .md and whose target is not there, holds no link this check
can read: the check names it as not compared and does not fail on it.

The reference implementation's source is not public, so README.md and ATP-SPEC.md
link to no repository an anonymous reader cannot open, by its web, SSH, wiki, API,
raw-content or github.dev address or a `gh repo` or `gh api` command, and every
Appendix A row maps its component to a public endpoint of the reference authority
(an `/api/` or `/.well-known/` path) instead of a source file. A `gh api` endpoint
is read on the line of its command; one on a continuation line is not read.

A sentence of ATP-SPEC.md saying "Section N shows `field` in its example" names
only members of that section's JSON example, and every media type Section 11
names is the Content-Type of a request or response elsewhere in the spec. The
claim is read within one sentence: a dot followed by whitespace and a capital
letter ends it, and other dots (as in "e.g.", "v1.1" or "etc. and") do not. A
claim written across such a dot, as in "Section 4.2 shows e.g. The `did` in its
example", is not read, and neither is one using a verb other than "shows".

Federation (Section 6) is what makes a trust response decentralized, and no
second authority co-signs proofs yet, so a README.md or ATP-SPEC.md paragraph
that calls ATP or its response decentralized also says federation is not yet
demonstrated. Headings and table rows naming the Level 3 conformance level, and
"Decentralized Identifier", are not claims.

The Section 4.4.1 proof is at trust level 3 or 4 and passes Section 4.4 steps
3, 4 and 7 under the keys of its table: every entry is an Ed25519 entry whose
keyId is a row of the table and whose signature verifies over the Section 4.3
canonical string (RFC 8032 verification in Python integers, so no package
beyond jsonschema is needed), one entry is under a key of issuerDid, and
another is under a key of a second DID that shares no key with issuerDid. The
same proof with the entries of issuerDid alone fails step 7. A table row whose
keyId is not a DID URL with a fragment or repeats one above, or whose key is
not 64 lowercase hex digits, is an error. A Section 4.4.1 example that is not
JSON, or not a trust proof the schema accepts, is the examples map's failure
when the map lists it, and the check is then reported as not compared, not as
a second failure; when the map does not list it, it is this check's failure.

The Section 4.4.2 proof meets the issuer key set of the Section 7.1.1
example: under the keys of that example, which declares a set, the proof
names the example's authorityDid in issuerDid, passes Section 4.4 steps 3, 4
and 7, and carries verifying Ed25519 entries of at least `threshold` distinct
keys of the set, a key counting once however many entries carry its keyId
and no other entry counting. The proof without its last entry, and the proof
with its first entry in place of its last, each break the count and no other
rule. A Section 4.4.2 or Section 7.1.1 example that is missing, not JSON or
not accepted by its schema, and a Section 7.1.1 set that breaks a Section
7.1.1 rule, is the examples map's failure when the map lists the example, and
the check is then reported as not compared; when the map does not list it, it
is this check's failure.

A code block opens on a line of three or more backticks or tildes and closes
only on a line of the same character at least as long, as in CommonMark, so a
fence inside a longer fence does not flip prose and code for the rest of the
README.

A JSON member that holds an identifier (Section 3.1: a member that names an
agent, an authority or a key, the `id` of a `credentialSubject`, the Section
4.6 `issuer` and each entry of a Section 7.1.1 `keyIds` among them, and a DID
Document's `id` and `controller`) carries its unescaped form, so its `did:`
value holds no `%` up to any `?` or `#`, and that part has the W3C DID Core
`did` syntax in the percent-encoded form Section 3.1 states, in every code
block of ATP-SPEC.md, README.md, docs/*.md and examples/*.md and in every
examples/*.json file. did:opena2a Sections 3.1.1, 3.1.2 and 4.2 require the
unescaped form in a DID Document's `id` and each `verificationMethod` `id`. A
file in examples/ that cannot be read is the failure of the check that reports
it (the A2A agent card check, the ATX check or the examples map), and this
check names it as not compared; a file in docs/ that is not UTF-8, or a link
there whose target is not there, is one failure of this check: the links check,
which also reads docs/*.md, names such a file as not compared and does not fail
on it.

The README ATX table lists the fields of the Section 4.6 schema table with the
same status, the example file carries every ATX v1.1 field, the trust-proof
schema describes an ATX v1.1 member as ATX v1.1, and none of the three labels
a v1.1 field "Proposed" (the status Section 4.6 retired).

Capabilities are what the agent's build is attested to be able to perform, not
a grant of permission (Section 4.6), and the relying party's policy makes the
decision. So no prose sentence of ATP-SPEC.md, README.md or docs/*.md says that
an agent "is authorized to" perform or do something: a sentence fails when it
names an agent and "is authorized to perform" or "is authorized to do" follows,
with "are" for "is" and "authorised" for "authorized" read the same way. The
"Agent" of a protocol's name, such as Agent Trust Protocol, is not an agent. A
table row is prose; lines in code blocks are not read. A docs/*.md file this
check cannot read is named as not compared and does not fail it.

Section 2.1 lists the requirements no fixture covers yet and says that list is
authoritative: the suite's `notCovered` list can lag it. The suite's
revocation-list-valid fixture carries a free-text `reason` from before the
Section 8.1.1 codes, which the revocation schema refuses and a client processes
as `unspecified`, so every prose sentence in ATP-SPEC.md or the README, and
every sentence of the revocation schema's description, that cites the fixture
names Section 8.1.1.

Each unusable input is one failure line: a schema file that is not UTF-8 JSON,
is not a JSON object or fails the metaschema check; a missing schema the checks
read by name; an examples map that is missing, is not UTF-8 JSON, is not a list
of entries (string `file` and `schema`, and a string `heading` when it has one)
or lists no entry; and an ATP-SPEC.md or README.md that is missing or not
UTF-8. Each other check reads one or more of these files, so none of them runs
until all of them can be used.
A map entry naming a schema that is not there, a heading in a file that is not
there, a heading that is not in its file, or a heading with no closed ```json
block before the next heading, is one failure, and the other entries are still
validated.

Exit code 0 = all schemas well-formed and all mapped examples valid.
"""

import base64
import binascii
import copy
import hashlib
import json
import pathlib
import posixpath
import re
import sys
from bisect import bisect_right
from datetime import datetime, timedelta, timezone
from typing import NamedTuple

try:
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource
except ImportError:
    print("error: the 'jsonschema' package is required (pip install jsonschema)")
    sys.exit(2)

from gen_registries import table_after_marker

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Section 10.2: a trust proof is valid for at most 24 hours, which a verifier
# enforces as Section 4.4 step 5 with no skew tolerance.
MAX_PROOF_WINDOW = timedelta(hours=24)


def trust_proof_window_errors(proof: dict) -> list[str]:
    """Section 4.4 step 5: issuedAt before expiresAt, and expiresAt no more
    than the Section 10.2 maximum after issuedAt."""
    try:
        issued = datetime.fromisoformat(proof["issuedAt"].replace("Z", "+00:00"))
        expires = datetime.fromisoformat(proof["expiresAt"].replace("Z", "+00:00"))
        window = expires - issued
    except (KeyError, AttributeError, TypeError, ValueError) as exc:
        return [f"issuedAt/expiresAt are not comparable RFC 3339 timestamps: {exc}"]
    if window <= timedelta(0):
        return [f"issuedAt {proof['issuedAt']} is not before expiresAt {proof['expiresAt']}"]
    if window > MAX_PROOF_WINDOW:
        return [
            f"validity window {window} (issuedAt {proof['issuedAt']}, expiresAt "
            f"{proof['expiresAt']}) exceeds the Section 10.2 maximum of 24 hours"
        ]
    return []


# Section 4.6: the heading whose table maps an ATX credential to the Verifiable
# Credential form, the ATX example the mapped example is derived from, and the
# table's cell for a row that sets a constant instead of moving a member.
VC_FORM_HEADING = "#### Verifiable Credential Form"
ATX_EXAMPLE = "examples/atx-example.json"
NO_ATX_MEMBER = "(none)"


class SourceUnusable(Exception):
    """The file or specification example a check reads is missing, not JSON or
    not the shape the check needs. The check that owns that file or example
    fails on it, so the comparison is skipped instead of failing a second time
    for the same cause."""


class ExampleUnusable(SourceUnusable):
    """A SourceUnusable for the ATP-SPEC.md example under `heading`, so a
    check that reads two examples can say which one the examples map
    reports."""

    def __init__(self, heading: str, message: str):
        super().__init__(message)
        self.heading = heading


def atx_example() -> dict:
    """examples/atx-example.json as an object. A file that is missing, not
    UTF-8, not JSON or not an object raises SourceUnusable; atx_status_errors
    reports each of those."""
    path = ROOT / ATX_EXAMPLE
    if not path.is_file():
        raise SourceUnusable(f"{ATX_EXAMPLE} is missing")
    try:
        atx = json.loads(path.read_text(encoding="utf-8"))
    except UnicodeDecodeError:
        raise SourceUnusable(f"{ATX_EXAMPLE} is not UTF-8") from None
    except json.JSONDecodeError:
        raise SourceUnusable(f"{ATX_EXAMPLE} is not JSON") from None
    if not isinstance(atx, dict):
        raise SourceUnusable(f"{ATX_EXAMPLE} is not a JSON object")
    return atx


def vc_form_rows(spec_text: str | None = None) -> list[dict]:
    """The Section 4.6 mapping table, one dict per row, keyed by column."""
    if spec_text is None:
        spec_text = (ROOT / "ATP-SPEC.md").read_text(encoding="utf-8")
    return table_after_marker(spec_text.split("\n"), VC_FORM_HEADING)[1]


def atx_to_vc(atx: dict, rows: list[dict]) -> dict:
    """Section 4.6: place each ATX member at the property its row names. A row
    with no ATX member sets the constant in its Value cell."""
    vc: dict = {}
    for row in rows:
        member = row["ATX member"]
        if member == NO_ATX_MEMBER:
            value = json.loads(row["Value"])
        elif member in atx:
            value = atx[member]
        else:
            continue
        *parents, name = row["Verifiable Credential property"].split(".")
        target = vc
        for parent in parents:
            target = target.setdefault(parent, {})
        target[name] = value
    return vc


def member_differences(expected, actual, path: str = ""):
    """Yield one message per member of `actual` that is missing, added or
    changed against `expected`, descending through objects."""
    if isinstance(expected, dict) and isinstance(actual, dict):
        for key in sorted(expected.keys() | actual.keys()):
            where = f"{path}.{key}" if path else key
            if key not in actual:
                yield f"{where} is missing"
            elif key not in expected:
                yield f"{where} is not produced by the Section 4.6 table"
            else:
                yield from member_differences(expected[key], actual[key], where)
    elif json.dumps(expected, sort_keys=True) != json.dumps(actual, sort_keys=True):
        yield f"{path} is {json.dumps(actual)}; the Section 4.6 table gives {json.dumps(expected)}"


def atx_vc_form_errors(
    vc: dict, atx: dict | None = None, rows: list[dict] | None = None
) -> list[str]:
    """Section 4.6: the Verifiable Credential form is the mapping table applied
    to the ATX credential. Every ATX member has a row, no row changes a value,
    and the form carries nothing the table does not produce. Members whose
    name starts with `$` annotate the example file and are not ATX members.
    Raises SourceUnusable when the ATX example cannot be read as an object."""
    if atx is None:
        atx = atx_example()
    if rows is None:
        rows = vc_form_rows()
    members = {name: value for name, value in atx.items() if not name.startswith("$")}
    mapped = {row["ATX member"] for row in rows}
    errors = [
        f"ATX member {name!r} of {ATX_EXAMPLE} has no row in the Section 4.6 table"
        for name in members
        if name not in mapped
    ]
    errors += [
        f"the Section 4.6 row for {row['ATX member']!r} has Value {row['Value']!r}; "
        "a member is carried unchanged"
        for row in rows
        if row["ATX member"] != NO_ATX_MEMBER and row["Value"] != "unchanged"
    ]
    return errors + list(member_differences(atx_to_vc(members, rows), vc))


def issuer_key_set_errors(discovery: dict) -> list[str]:
    """Section 7.1.1: each entry of `issuerKeySet.keyIds` is the `keyId` of an
    Ed25519 entry of `publicKeys`, no `keyId` is listed twice, no two listed
    keys have the same `publicKeyHex` (so each entry is a different key), and
    `threshold` is at most the number of entries of `keyIds`. A document
    without the member declares no set. Reads a document the discovery schema
    accepts."""
    key_set = discovery.get("issuerKeySet")
    if key_set is None:
        return []
    keys: dict = {}
    for key in discovery["publicKeys"]:
        keys.setdefault(key["keyId"], key)
    errors, listed, holders = [], set(), {}
    for key_id in key_set["keyIds"]:
        key = keys.get(key_id)
        if key_id in listed:
            errors.append(f"issuerKeySet lists {key_id} twice")
        elif key is None:
            errors.append(f"issuerKeySet lists {key_id}, which is not the keyId of a publicKeys entry")
        elif key["algorithm"] != "Ed25519":
            errors.append(
                f"issuerKeySet lists {key_id}, an {key['algorithm']} key; "
                "Section 7.1.1 lists Ed25519 keys"
            )
        elif key["publicKeyHex"] in holders:
            errors.append(
                f"issuerKeySet lists {key_id} and {holders[key['publicKeyHex']]}, "
                "which have the same publicKeyHex"
            )
        else:
            holders[key["publicKeyHex"]] = key_id
        listed.add(key_id)
    count = len(key_set["keyIds"])
    if key_set["threshold"] > count:
        errors.append(
            f"issuerKeySet threshold {key_set['threshold']} is more than the "
            f"{count} key{'' if count == 1 else 's'} it lists"
        )
    return errors


# Checks a schema cannot express, keyed by the schema an example is mapped to.
SEMANTIC_CHECKS = {
    "schemas/trust-proof-v1.schema.json": trust_proof_window_errors,
    "schemas/atx-vc-v1.schema.json": atx_vc_form_errors,
    "schemas/discovery-v1.schema.json": issuer_key_set_errors,
}

# Section 8.1.1: values the revocation schema must refuse as a `reason`: the
# pre-1.1 example's prose, operator text, an unregistered bare code, and
# malformed private-use codes.
NOT_A_REASON = [
    "Supply chain compromise detected",
    "Revoked by J. Smith after a customer call",
    "",
    "supply_chain_compromise",
    "x-",
    "x-with space",
    "X-UPPER",
    "x-" + "a" * 33,
]


REASON_SCHEMA_PATH = ("properties", "revocations", "items", "properties", "reason")


def revocation_reason_errors() -> list[str]:
    """Section 8.1.1: the revocation schema's `reason` admits the registered
    codes and the private-use grammar, and no free text. A schema with no
    object schema for an entry's `reason` is one error that names the schema
    file. A registry file that is missing, not UTF-8, not JSON or not the shape
    gen_registries.py writes (an object whose `rows` is a list of objects, each
    with a string `Reason`) is one error that names it."""
    path = ROOT / "schemas" / "revocation-list-v1.schema.json"
    reason = json.loads(path.read_text(encoding="utf-8"))
    for key in REASON_SCHEMA_PATH:
        reason = reason.get(key) if isinstance(reason, dict) else None
    if not isinstance(reason, dict):
        return [
            f"{path.relative_to(ROOT).as_posix()}: no object schema at "
            f"{'.'.join(REASON_SCHEMA_PATH)}, an entry's reason"
        ]
    validator = Draft202012Validator(reason)
    errors = [
        f"reason {value!r} is accepted; Section 8.1.1 admits no free text"
        for value in NOT_A_REASON
        if validator.is_valid(value)
    ]
    if not validator.is_valid("x-private_use"):
        errors.append("private-use reason 'x-private_use' is refused")
    registry = ROOT / "registries" / "revocation-reasons.json"
    name = registry.relative_to(ROOT).as_posix()
    if not registry.is_file():
        return errors + [f"{name} is missing (run scripts/gen_registries.py)"]
    try:
        generated = json.loads(registry.read_text(encoding="utf-8"))
    except UnicodeDecodeError as exc:
        return errors + [f"{name}: not UTF-8: {exc} (run scripts/gen_registries.py)"]
    except json.JSONDecodeError as exc:
        return errors + [f"{name}: not JSON: {exc} (run scripts/gen_registries.py)"]
    rows = generated.get("rows") if isinstance(generated, dict) else None
    if not isinstance(rows, list) or not all(
        isinstance(row, dict) and isinstance(row.get("Reason"), str) for row in rows
    ):
        return errors + [
            f"{name}: not an object whose rows each have a string Reason "
            "(run scripts/gen_registries.py)"
        ]
    registered = [row["Reason"] for row in rows]
    # A branch may be a boolean schema, and an enum may hold values that are
    # not strings; key=str orders those without equating 1 and "1".
    codes = next(
        (
            branch["enum"]
            for branch in reason.get("anyOf", [])
            if isinstance(branch, dict) and "enum" in branch
        ),
        [],
    )
    if sorted(codes, key=str) != sorted(registered):
        errors.append(
            f"schema codes {sorted(codes, key=str)} differ from the Section 8.1.1 table "
            f"{sorted(registered)}"
        )
    return errors


# Section 8.1: an entry for an agent the authority logged nothing for. It has
# no transparencyLogIndex and is still a revocation every client applies.
UNLOGGED_REVOCATION = {
    "agentDid": "did:opena2a:agent:revoked_before_first_proof",
    "revokedAt": "2026-03-22T15:00:00Z",
    "reason": "security_incident",
    "revokedByKeyId": "did:opena2a:authority:opena2a.org#key-v3",
}


def revocation_index_errors(schema: dict | None = None) -> list[str]:
    """Section 8.1: `transparencyLogIndex` is OPTIONAL per entry. A schema that
    refused an entry without it would have a client drop the revocation and
    keep the agent trusted. When present it is a log index, and the other
    entry members stay required."""
    if schema is None:
        schema = json.loads(
            (ROOT / "schemas" / "revocation-list-v1.schema.json").read_text(encoding="utf-8")
        )
    validator = Draft202012Validator(schema)

    def accepts(entry: dict) -> bool:
        return validator.is_valid({"revocations": [entry], "nextSince": "2026-03-22T15:00:00Z"})

    errors = []
    if not accepts(UNLOGGED_REVOCATION):
        errors.append("an entry without transparencyLogIndex is refused; Section 8.1 makes it OPTIONAL")
    for index in (0, 1847300):
        if not accepts({**UNLOGGED_REVOCATION, "transparencyLogIndex": index}):
            errors.append(f"an entry with transparencyLogIndex {index} is refused")
    # One probe per JSON value that is not an integer >= 0: a negative integer,
    # a number, a string, null, a boolean, an array and an object.
    for index in (-1, 1.5, "1847300", None, True, [], {}):
        if accepts({**UNLOGGED_REVOCATION, "transparencyLogIndex": index}):
            errors.append(f"transparencyLogIndex {index!r} is accepted; it is an integer >= 0")
    for member in UNLOGGED_REVOCATION:
        if accepts({k: v for k, v in UNLOGGED_REVOCATION.items() if k != member}):
            errors.append(f"an entry without {member} is accepted; Section 8.1 requires it")
    return errors


SIGSTORE_HEADING = "#### 4.3.1 Sigstore co-signature"


def sigstore_example() -> dict:
    """The Section 4.3.1 example: the Section 4.2 proof with a Sigstore
    co-signature added to its signatures. A specification without the heading
    or its ```json block, and a block that is not JSON or not an object with a
    signatures list, raises SourceUnusable: the examples map reads the block
    and validates it against the trust-proof schema, which reports each."""
    try:
        proof = json.loads(extract_block(ROOT / "ATP-SPEC.md", SIGSTORE_HEADING))
    except NoExample as exc:
        raise SourceUnusable(f"ATP-SPEC.md: {exc}") from None
    except json.JSONDecodeError:
        raise SourceUnusable(f"the {SIGSTORE_HEADING!r} example is not JSON") from None
    if not isinstance(proof, dict) or not isinstance(proof.get("signatures"), list):
        raise SourceUnusable(f"the {SIGSTORE_HEADING!r} example has no signatures list")
    return proof


def member(path, value=...):
    """An edit of a co-signature entry that sets the member at path (keys and
    list indexes) to value, or removes it when no value is given."""

    def edit(entry):
        parent = entry
        for step in path[:-1]:
            parent = parent[step]
        if value is ...:
            del parent[path[-1]]
        else:
            parent[path[-1]] = copy.deepcopy(value)

    return edit


BUNDLE = ("bundle",)
MATERIAL = BUNDLE + ("verificationMaterial",)
LOG_ENTRY = MATERIAL + ("tlogEntries", 0)
ADDED_LOG_ENTRY = MATERIAL + ("tlogEntries", 1)
DIGEST = BUNDLE + ("messageSignature", "messageDigest")


def log_entry_added(kind):
    """An edit of a co-signature entry that adds a second log entry, a copy of
    the first with kind in place of its kind."""

    def edit(entry):
        entries = entry["bundle"]["verificationMaterial"]["tlogEntries"]
        added = copy.deepcopy(entries[0])
        added["kindVersion"]["kind"] = kind
        entries.append(added)

    return edit


# Section 4.3.1: co-signatures the schema must also admit. A Rekor v2 entry
# carries no integratedTime or inclusion promise and takes its signing time
# from an RFC 3161 timestamp; protobuf JSON omits a zero logIndex.
ALSO_A_COSIGNATURE = [
    ("from a Rekor v2 log, timed by an RFC 3161 timestamp", [
        member(LOG_ENTRY + ("integratedTime",)),
        member(LOG_ENTRY + ("inclusionPromise",)),
        member(LOG_ENTRY + ("kindVersion", "version"), "0.0.2"),
        member(MATERIAL + ("timestampVerificationData",),
               {"rfc3161Timestamps": [{"signedTimestamp": "dGltZXN0YW1w"}]}),
    ]),
    ("whose log entry has no logIndex", [member(LOG_ENTRY + ("logIndex",))]),
    ("with a SHA2_384 message digest", [member(DIGEST + ("algorithm",), "SHA2_384")]),
    # Rule 2 needs one hashedrekord entry with an inclusion proof, not every entry.
    ("with a second log entry of another kind and no inclusionProof", [
        log_entry_added("dsse"),
        member(ADDED_LOG_ENTRY + ("inclusionProof",)),
    ]),
]

# Section 4.3.1: co-signatures the schema must refuse. Each is the example
# entry with members removed or replaced.
NOT_A_COSIGNATURE = [
    ("without a bundle", [member(BUNDLE)]),
    ("with a value in place of its bundle", [member(BUNDLE), member(("value",), "c2lnbmF0dXJl")]),
    ("with a value beside its bundle", [member(("value",), "c2lnbmF0dXJl")]),
    ("with an empty keyId", [member(("keyId",), "")]),
    ("with algorithm Ed25519", [member(("algorithm",), "Ed25519")]),
    ("in a version 0.1 bundle", [
        member(BUNDLE + ("mediaType",), "application/vnd.dev.sigstore.bundle+json;version=0.1"),
    ]),
    ("with a DSSE envelope in place of a message signature", [
        member(BUNDLE + ("messageSignature",)),
        member(BUNDLE + ("dsseEnvelope",), {"payload": "Ym9keQ==", "payloadType": "x", "signatures": []}),
    ]),
    ("with a DSSE envelope beside its message signature", [
        member(BUNDLE + ("dsseEnvelope",), {"payload": "Ym9keQ==", "payloadType": "x", "signatures": []}),
    ]),
    ("without a certificate", [member(MATERIAL + ("certificate",))]),
    ("with a public key in place of a certificate", [
        member(MATERIAL + ("certificate",)),
        member(MATERIAL + ("publicKey",), {"hint": "a2V5"}),
    ]),
    ("with a certificate chain in place of a certificate", [
        member(MATERIAL + ("certificate",)),
        member(MATERIAL + ("x509CertificateChain",), {"certificates": [{"rawBytes": "Y2VydGlmaWNhdGU="}]}),
    ]),
    ("without tlogEntries", [member(MATERIAL + ("tlogEntries",))]),
    ("with no log entry", [member(MATERIAL + ("tlogEntries",), [])]),
    ("whose log entry has no inclusionProof", [member(LOG_ENTRY + ("inclusionProof",))]),
    ("whose log entry is not hashedrekord", [member(LOG_ENTRY + ("kindVersion", "kind"), "dsse")]),
    ("whose hashedrekord entry has no inclusionProof and whose other log entry is another kind", [
        log_entry_added("dsse"),
        member(LOG_ENTRY + ("inclusionProof",)),
    ]),
    ("without a message digest", [member(DIGEST)]),
    ("with an unspecified digest algorithm", [member(DIGEST + ("algorithm",), "HASH_ALGORITHM_UNSPECIFIED")]),
]

# Section 4.3: the second signature of hybrid mode, beside an Ed25519 entry.
ML_DSA_SIGNATURE = {
    "keyId": "did:opena2a:authority:opena2a.org#pqc-v1",
    "algorithm": "ML-DSA-65",
    "value": "bWxkc2E=",
}

# Section 4.4 step 4: every proof carries an Ed25519 entry. The schema must
# refuse a proof whose signatures are the example's Sigstore entry alone, once
# or twice, or an ML-DSA-65 entry alone. Each case receives the example's
# Sigstore entry; the ML-DSA-65 case ignores it.
WITHOUT_ED25519 = [
    ("signature is the Sigstore entry", lambda cosignature: [cosignature]),
    ("signatures are two Sigstore entries", lambda cosignature: [cosignature, cosignature]),
    ("signature is an ML-DSA-65 entry", lambda cosignature: [ML_DSA_SIGNATURE]),
]


def sigstore_cosignature_errors(schema: dict | None = None) -> list[str]:
    """Section 4.3.1: the trust-proof schema admits the example's Sigstore
    co-signature beside the authority's Ed25519 entry, and refuses an entry
    with no bundle, with a bundle the rules cannot check (another bundle
    version, a DSSE envelope, a key or chain in place of the certificate, no
    hashedrekord entry with an inclusion proof) or with a value as well. A
    bundle may hold log entries of other kinds beside that hashedrekord entry.
    Section 4.4 step 4: it refuses a proof with no Ed25519 entry, one whose
    only signatures are co-signatures or an ML-DSA-65 entry. Raises
    SourceUnusable when sigstore_example() does, as for a specification
    without the Section 4.3.1 heading or its ```json block, and when the example's
    Sigstore entry lacks a member the probes edit and the schema refuses the
    example: the examples map reports that example. An entry the schema admits
    that lacks one is an error here, as nothing else reports it."""
    if schema is None:
        schema = json.loads(
            (ROOT / "schemas" / "trust-proof-v1.schema.json").read_text(encoding="utf-8")
        )
    validator = Draft202012Validator(schema)
    proof = sigstore_example()
    signatures = proof["signatures"]
    position = next(
        (
            i
            for i, entry in enumerate(signatures)
            if isinstance(entry, dict) and entry.get("algorithm") == "Sigstore"
        ),
        None,
    )
    if position is None:
        return [f"the {SIGSTORE_HEADING!r} example carries no Sigstore entry"]

    def edited(edits) -> dict:
        cosignature = copy.deepcopy(signatures[position])
        for edit in edits:
            edit(cosignature)
        return {**proof, "signatures": signatures[:position] + [cosignature] + signatures[position + 1:]}

    # The probes walk to and remove members of the entry: a bundle that is not
    # an object, or a log entry with no inclusionProof, leaves one nothing to edit.
    try:
        also = [(label, edited(edits)) for label, edits in ALSO_A_COSIGNATURE]
        refused = [(label, edited(edits)) for label, edits in NOT_A_COSIGNATURE]
    except (KeyError, IndexError, TypeError, AttributeError):
        unusable = (
            f"the {SIGSTORE_HEADING!r} example has a Sigstore entry without the members the probes edit"
        )
        if not validator.is_valid(proof):
            raise SourceUnusable(unusable) from None
        return [unusable]

    errors = []
    if not validator.is_valid(proof):
        errors.append("the Section 4.3.1 co-signature entry is refused")
    for label, probe in also:
        if not validator.is_valid(probe):
            errors.append(f"a co-signature {label} is refused")
    for label, probe in refused:
        if validator.is_valid(probe):
            errors.append(f"a co-signature {label} is accepted")
    for label, without_ed25519 in WITHOUT_ED25519:
        if validator.is_valid({**proof, "signatures": without_ed25519(signatures[position])}):
            errors.append(f"a proof whose only {label} is accepted")
    return errors


WELL_KNOWN = re.compile(r"/\.well-known/([A-Za-z0-9._-]+)")
FENCE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")
SPEC_VERSION = re.compile(r"^\*\*Version:\*\*\s*(\S+)\s*$", re.MULTILINE)
VERSION = re.compile(r"\bv?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)\b")
# A line that starts a new Markdown block, so it never continues the paragraph
# above it: a heading, list item, table row or block quote.
BLOCK_START = re.compile(r"^\s*(#{1,6}\s|[-*+]\s|\d+[.)]\s|\||>)")
SENTENCE_BREAK = re.compile(r"(?<=[.!?])\s+")
# "decentralized" as a claim about ATP; "Decentralized Identifier(s)" names DIDs.
DECENTRALIZED = re.compile(r"\bdecentrali[sz]ed\b(?!\s+identifier)", re.IGNORECASE)
# A heading or table row, where "Decentralized Trust" names conformance Level 3.
LEVEL_NAME_LINE = re.compile(r"^\s*(#{1,6}\s|\|)")
NOT_DEMONSTRATED = "not yet demonstrated"

# Section 4.6: the schema table is the one home of each ATX field's status.
SPEC_ATX_HEADING = "### 4.6 Agent Trust eXtension (ATX)"
README_ATX_HEADING = "## Agent Trust eXtension (ATX)"
ATX_V11_STATUS = "ATX v1.1"
# The second whitespace run only follows a "(", so a run of spaces after
# "proposed" has one way to match, not one per split point (linear time).
RETIRED_STATUS = re.compile(r"\bproposed\s*(?:\(\s*)?v1\.1\b", re.IGNORECASE)

# Section 2.1: the spec's own list of requirements no fixture covers yet.
COVERAGE_LIST = "Not yet covered by fixtures"
COVERAGE_AUTHORITY = "this list is authoritative"
# The suite's Section 8.1 fixture, byte-pinned with a pre-8.1.1 free-text reason.
REVOCATION_FIXTURE = "revocation-list-valid"


def markdown_lines(text: str):
    """Yield (line number, line, kind) for each line, kind being "fence" for a
    code-block delimiter, "code" inside a block and "prose" outside one. A
    block closes only on a fence of its own character at least as long as the
    opening fence, with nothing after it."""
    fence = None
    for number, line in enumerate(text.splitlines(), start=1):
        match = FENCE.match(line)
        if fence is None:
            if match and not (match.group(1)[0] == "`" and "`" in match.group(2)):
                fence = match.group(1)
                yield number, line, "fence"
            else:
                yield number, line, "prose"
        elif (
            match
            and match.group(1)[0] == fence[0]
            and len(match.group(1)) >= len(fence)
            and not match.group(2).strip()
        ):
            fence = None
            yield number, line, "fence"
        else:
            yield number, line, "code"


def discovery_path_errors(text: str) -> list[str]:
    """Section 7.1: consumers SHOULD request `/.well-known/atp`, so a README
    command that a reader copies requests that path. Comment lines in a code
    block may name the legacy alias."""
    errors = []
    for number, line, kind in markdown_lines(text):
        if kind != "code" or line.lstrip().startswith("#"):
            continue
        for name in WELL_KNOWN.findall(line):
            if name != "atp":
                errors.append(
                    f"README.md:{number} requests /.well-known/{name}; "
                    "Section 7.1 makes /.well-known/atp the discovery path"
                )
    return errors


# The A2A specification places the agent card at /.well-known/agent-card.json
# and no longer names /.well-known/agent.json.
A2A_AGENT_CARD = "agent-card.json"
RETIRED_A2A_AGENT_CARD = "agent.json"


def listed_files(directory: pathlib.Path, pattern: str) -> list[pathlib.Path]:
    """The entries of directory whose name matches pattern that are files, and
    the links among them whose target is not there, which the check that reads
    them reports as one line that names them. A directory, or a link to one,
    is not read."""
    return sorted(
        path
        for path in directory.glob(pattern)
        if path.is_file() or (path.is_symlink() and not path.exists())
    )


def agent_card_documents() -> list[pathlib.Path]:
    """The documents a reader copies an A2A agent card path from. A directory
    in examples/ whose name ends in .md is not one of them; a link of that name
    whose target is not there is, so the check reports it."""
    return [ROOT / "ATP-SPEC.md", ROOT / "README.md", *listed_files(ROOT / "examples", "*.md")]


def agent_card_path_errors(name: str, text: str) -> list[str]:
    """Section 3.4: an A2A agent card is at the path the A2A specification
    names. The retired path fails wherever a document names it, in prose as in
    a code block, since a reader copies either."""
    errors = []
    for number, line in enumerate(text.splitlines(), start=1):
        for found in WELL_KNOWN.findall(line):
            # The name pattern takes the full stop of a sentence the path ends.
            if found.rstrip(".") == RETIRED_A2A_AGENT_CARD:
                errors.append(
                    f"{name}:{number} names /.well-known/{RETIRED_A2A_AGENT_CARD}; the A2A "
                    f"specification places the agent card at /.well-known/{A2A_AGENT_CARD}"
                )
    return errors


def readme_units(text: str):
    """Yield each prose paragraph, and each code line on its own, as a list of
    (line number, line). A blank line, a fence or a new block ends a
    paragraph. Lines of a ```json block are wire data, not sentences, and are
    not yielded."""
    paragraph: list[tuple[int, str]] = []
    info = None  # the open code block's info string; None outside a block
    for number, line, kind in markdown_lines(text):
        if kind == "prose" and line.strip() and not (paragraph and BLOCK_START.match(line)):
            paragraph.append((number, line))
            continue
        if paragraph:
            yield paragraph
            paragraph = []
        if kind == "fence":
            info = FENCE.match(line).group(2).strip() if info is None else None
        elif kind == "code" and info.split()[:1] != ["json"]:
            yield [(number, line)]
        elif kind == "prose" and line.strip():
            paragraph.append((number, line))
    if paragraph:
        yield paragraph


def sentences(text: str):
    """Yield (offset, sentence) for each sentence of a joined paragraph."""
    begin = 0
    for match in SENTENCE_BREAK.finditer(text):
        yield begin, text[begin:match.start()]
        begin = match.end()
    yield begin, text[begin:]


def join_unit(unit: list[tuple[int, str]]) -> tuple[str, list[int]]:
    """A unit's lines joined by single spaces, and the offset of each line in
    the joined text, so a match maps back to the line it starts on."""
    starts, parts, offset = [], [], 0
    for _, line in unit:
        starts.append(offset)
        parts.append(line.strip())
        offset += len(parts[-1]) + 1
    return " ".join(parts), starts


def unit_sentences(unit):
    """Yield (line number, sentence) for each sentence of a unit from
    readme_units, the line number being the one the sentence starts on."""
    joined, starts = join_unit(unit)
    for begin, sentence in sentences(joined):
        yield unit[bisect_right(starts, begin) - 1][0], sentence


def readme_signing_errors(text: str) -> list[str]:
    """Section 4.3: Ed25519 MUST, hybrid Ed25519 + ML-DSA-65 SHOULD. A README
    sentence naming ML-DSA-65 without hybrid mode reads as a mandatory second
    signature. Reported at the line the sentence starts on."""
    errors = []
    for unit in readme_units(text):
        for lineno, sentence in unit_sentences(unit):
            if "ML-DSA-65" in sentence and "hybrid" not in sentence.lower():
                errors.append(
                    f"README.md:{lineno}: names ML-DSA-65 without hybrid mode: {sentence.strip()!r}"
                )
    return errors


def status_table(text: str, heading: str) -> dict[str, tuple[int, str]] | None:
    """The first table after `heading` as {field cell: (line number, status
    cell)}, the header and delimiter rows skipped; None when the heading is
    absent."""
    lines = text.splitlines()
    start = next((i for i, line in enumerate(lines) if line.strip() == heading), None)
    if start is None:
        return None
    table: list[tuple[int, list[str]]] = []
    for number, line in enumerate(lines[start + 1:], start=start + 2):
        if line.lstrip().startswith("|"):
            table.append((number, [cell.strip() for cell in line.strip().strip("|").split("|")]))
        elif table:
            break
    return {cells[0]: (number, cells[1] if len(cells) > 1 else "") for number, cells in table[2:]}


def atx_status_errors(
    spec: str, readme: str, example: str | bytes | None, schema: str
) -> list[str]:
    """Section 4.6 is the one home of the ATX field statuses. The README table
    restates its rows with the same status, the example file shows every ATX
    v1.1 field, the trust-proof schema describes an ATX v1.1 member as ATX
    v1.1, and no file labels a v1.1 field with the retired "Proposed" status.
    The example is the file's text, or its bytes as read. An example that is
    missing (None), not UTF-8 or not JSON is one error, not one per field."""
    spec_rows = status_table(spec, SPEC_ATX_HEADING)
    if not spec_rows:
        return [f"ATP-SPEC.md: no schema table under {SPEC_ATX_HEADING!r}"]
    atx_fields = [
        field for field, (_, status) in spec_rows.items() if status.startswith(ATX_V11_STATUS)
    ]
    if not atx_fields:
        return ["ATP-SPEC.md: the Section 4.6 schema table has no ATX v1.1 row"]
    errors = []

    readme_rows = status_table(readme, README_ATX_HEADING)
    if not readme_rows:
        errors.append(f"README.md: no ATX table under {README_ATX_HEADING!r}")
        readme_rows = {}
    for field, (_, status) in spec_rows.items():
        if field not in readme_rows:
            errors.append(f"README.md: the ATX table has no {field} row; Section 4.6 lists it as {status!r}")
        elif readme_rows[field][1] != status:
            number, found = readme_rows[field]
            errors.append(f"README.md:{number}: {field} is {found!r}; Section 4.6 says {status!r}")
    for field, (number, _) in readme_rows.items():
        if field not in spec_rows:
            errors.append(f"README.md:{number}: the ATX table lists {field}, which Section 4.6 does not")

    parsed = False
    if example is None:
        errors.append(
            "examples/atx-example.json: missing; Section 4.6 says the example shows every ATX v1.1 field"
        )
    else:
        try:
            if isinstance(example, bytes):
                example = example.decode("utf-8")
            example_doc = json.loads(example)
            parsed = True
        except UnicodeDecodeError as exc:
            errors.append(f"examples/atx-example.json: not UTF-8: {exc}")
            # No text to read for a "Proposed" label below.
            example = None
        except json.JSONDecodeError as exc:
            errors.append(f"examples/atx-example.json: not JSON: {exc}")
    if parsed:
        if not isinstance(example_doc, dict):
            example_doc = {}
        for field in atx_fields:
            if field not in example_doc:
                errors.append(
                    f"examples/atx-example.json: no {field} member; Section 4.6 says the example shows every ATX v1.1 field"
                )

    properties = json.loads(schema).get("properties", {})
    for field in atx_fields:
        description = properties.get(field, {}).get("description", ATX_V11_STATUS)
        if not description.startswith(ATX_V11_STATUS):
            errors.append(
                f"schemas/trust-proof-v1.schema.json: {field} is described as {description!r}; "
                f"Section 4.6 says {ATX_V11_STATUS}"
            )

    for name, text in (
        ("README.md", readme),
        ("examples/atx-example.json", example or ""),
        ("schemas/trust-proof-v1.schema.json", schema),
    ):
        for number, line in enumerate(text.splitlines(), start=1):
            if RETIRED_STATUS.search(line):
                errors.append(f"{name}:{number}: labels a field \"Proposed\" v1.1, a status Section 4.6 retired")
    return errors


def fixture_coverage_errors(spec: str, readme: str, schema: str) -> list[str]:
    """Section 2.1's list of requirements no fixture covers yet is the spec's
    own, so it says it is authoritative rather than deferring to the suite's
    `notCovered` list, which can lag it. The revocation-list-valid fixture's
    free-text `reason` predates the Section 8.1.1 codes: the revocation schema
    refuses it and a client processes it as `unspecified`. A sentence citing
    the fixture names Section 8.1.1, so it never reads as a body the schema
    accepts. Code blocks are not checked."""
    errors = []
    coverage = [
        unit for unit in readme_units(spec) if unit[0][1].startswith(COVERAGE_LIST)
    ]
    if not coverage:
        errors.append(f"ATP-SPEC.md: no {COVERAGE_LIST!r} list in Section 2.1")
    elif COVERAGE_AUTHORITY not in " ".join(line.strip() for _, line in coverage[0]):
        errors.append(
            f"ATP-SPEC.md:{coverage[0][0][0]}: the {COVERAGE_LIST!r} list does not say "
            f"{COVERAGE_AUTHORITY!r}; the suite's notCovered list can lag the spec"
        )

    for name, text in (("ATP-SPEC.md", spec), ("README.md", readme)):
        code = {number for number, _, kind in markdown_lines(text) if kind != "prose"}
        for unit in readme_units(text):
            if unit[0][0] in code:
                continue
            for lineno, sentence in unit_sentences(unit):
                if REVOCATION_FIXTURE in sentence and "8.1.1" not in sentence:
                    errors.append(
                        f"{name}:{lineno}: cites {REVOCATION_FIXTURE} without Section 8.1.1, "
                        f"whose codes its free-text reason predates: {sentence.strip()!r}"
                    )

    description = json.loads(schema).get("description", "")
    for _, sentence in sentences(description):
        if REVOCATION_FIXTURE in sentence and "8.1.1" not in sentence:
            errors.append(
                "schemas/revocation-list-v1.schema.json: the description cites "
                f"{REVOCATION_FIXTURE} without section 8.1.1: {sentence.strip()!r}"
            )
    return errors


# Repositories an anonymous reader cannot open: GitHub answers 404 for them.
NOT_PUBLIC_REPOSITORIES = ("opena2a-org/opena2a-registry",)
# The name follows an address of the repository: `github.com/`, `github.com:`
# in the SSH form; `api.github.com/repos/`; `raw.githubusercontent.com/`, with
# `wiki/` for the wiki's files; `github.dev/` or `vscode.dev/github/`, the web
# editors; or a `gh repo` command. A port may follow each of these hosts.
# The host starts the line or follows a character that is neither a word
# character nor `-`, so `notgithub.com` is another host. The name may carry
# `.wiki` (the repository's wiki) and `.git` and may end a sentence; any other
# dot followed by a word character continues it into another repository's name.
REPOSITORY_ADDRESS = (
    r"api\.github\.com(?::\d+)?/repos/",
    r"raw\.githubusercontent\.com(?::\d+)?/(?:wiki/)?",
    r"github\.com(?::\d+)?[/:]",
    r"github\.dev(?::\d+)?/",
    r"vscode\.dev(?::\d+)?/github/",
    r"gh\s+repo\s+[a-z-]+\s+",
)
NOT_PUBLIC_NAME = (
    "(" + "|".join(re.escape(repo) for repo in NOT_PUBLIC_REPOSITORIES)
    + r")(?:\.wiki)?(?:\.git)?(?![\w-]|\.\w)"
)
NOT_PUBLIC_LINK = re.compile(
    r"(?<![\w-])(?:" + "|".join(REPOSITORY_ADDRESS) + ")" + NOT_PUBLIC_NAME, re.IGNORECASE
)
# A `gh api` command names the repository in its endpoint, `repos/<name>`,
# which is an argument of its own: it follows whitespace or an opening quote,
# anywhere after the command on its line (flags may come first), and may
# start with a slash. A full URL as the endpoint is an address above.
GH_API = re.compile(r"(?<![\w-])gh\s+api\s", re.IGNORECASE)
GH_API_ENDPOINT = re.compile(r"""(?<=[\s"'])/?repos/""" + NOT_PUBLIC_NAME, re.IGNORECASE)
APPENDIX_A = "## Appendix A: Reference Implementation"


def unpublished_links(line: str):
    """Yield the repository each link on the line names: once per address in
    REPOSITORY_ADDRESS, and once per endpoint of a `gh api` command."""
    for match in NOT_PUBLIC_LINK.finditer(line):
        yield match.group(1)
    command = GH_API.search(line)
    if command:
        # The search starts on the whitespace that ends the command.
        for match in GH_API_ENDPOINT.finditer(line, command.end() - 1):
            yield match.group(1)


def unpublished_link_errors(text: str, name: str) -> list[str]:
    """A link into a repository that is not public is a dead end for a reader;
    the reference implementation is shown through its public endpoints
    (Appendix A) instead."""
    return [
        f"{name}:{number} links to github.com/{repository}, which is not public; "
        "cite the reference authority's public endpoints (ATP-SPEC Appendix A)"
        for number, line in enumerate(text.splitlines(), start=1)
        for repository in unpublished_links(line)
    ]


def reference_endpoint_errors(text: str) -> list[str]:
    """Appendix A maps each reference-implementation component to the public
    endpoint that demonstrates it: every table row's second cell names an
    `/api/` or `/.well-known/` path, never a file in the unpublished source."""
    lines = text.splitlines()
    try:
        start = next(i for i, line in enumerate(lines) if line.strip() == APPENDIX_A)
    except StopIteration:
        return [f"ATP-SPEC.md: heading {APPENDIX_A!r} not found"]
    rows = []
    for number, line in enumerate(lines[start + 1:], start=start + 2):
        if line.startswith("## "):
            break
        if line.lstrip().startswith("|"):
            rows.append((number, [cell.strip() for cell in line.strip().strip("|").split("|")]))
    # The first table line is the header and the second its delimiter row.
    body = rows[2:]
    if not body:
        return ["ATP-SPEC.md: Appendix A has no component table"]
    errors = []
    for number, cells in body:
        target = cells[1] if len(cells) > 1 else ""
        if "/api/" not in target and "/.well-known/" not in target:
            errors.append(
                f"ATP-SPEC.md:{number} Appendix A maps {cells[0]!r} to {target!r}, "
                "which names no public /api/ or /.well-known/ endpoint"
            )
    return errors


# The claim stays inside one sentence: a dot followed by whitespace and a
# capital letter ends it, and other dots ("e.g.", "v1.1", "etc. and") do not.
# Another "Section N.N shows" also ends it, so each part of a line is scanned
# by one claim at most and a line that repeats the opening is scanned once,
# not once per repeat.
CLAIM_OPENING = r"Section (\d+(?:\.\d+)+) shows "
SHOWN_IN_EXAMPLE = re.compile(
    CLAIM_OPENING
    + r"((?:(?!" + CLAIM_OPENING + r")(?:`[^`]*`|[^.`]|\.(?!\s+[A-Z])))+?) in its example"
)
CODE_SPAN = re.compile(r"`([^`]+)`")
# The label after a heading's hashes: "4.2" in "### 4.2 Trust Proof Format".
HEADING_LABEL = re.compile(r"#{2,6} (\S+)\s")


def section_examples(text: str) -> dict:
    """Each heading's example keyed by the heading's label (its section
    number): the first ```json block between the heading and the next
    heading, parsed, or None when there is no such block or it is not JSON.
    A label that heads more than one section keeps its first. One pass over
    the document."""
    examples: dict = {}
    current, block = None, None
    for _, line, kind in markdown_lines(text):
        if kind == "prose" and line.startswith("#"):
            match = HEADING_LABEL.match(line)
            current = match.group(1) if match and match.group(1) not in examples else None
            if current is not None:
                examples[current] = None
            block = None
        elif current is None:
            continue
        elif kind == "fence":
            if block is not None:
                try:
                    examples[current] = json.loads("\n".join(block))
                except json.JSONDecodeError:
                    pass
                current = None  # only the first ```json block counts
            elif line.strip() == "```json":
                block = []
        elif kind == "code" and block is not None:
            block.append(line)
    return examples


def section_example(text: str, section: str):
    """The first ```json block between the heading numbered `section` and the
    next heading, parsed; None when there is no such block or it is not JSON."""
    return section_examples(text).get(section)


def example_claim_errors(text: str) -> list[str]:
    """A sentence saying "Section N shows `field` in its example" names only
    top-level members of that section's JSON example (the Section 4.6 note
    once said Section 4.2 shows `scanSummary`, which its example omits). The
    examples are read in one pass, not once per claim."""
    errors = []
    examples = None
    for unit in readme_units(text):
        joined, starts = join_unit(unit)
        for match in SHOWN_IN_EXAMPLE.finditer(joined):
            lineno = unit[bisect_right(starts, match.start()) - 1][0]
            section = match.group(1)
            if examples is None:
                examples = section_examples(text)
            example = examples.get(section)
            if not isinstance(example, dict):
                errors.append(f"ATP-SPEC.md:{lineno}: Section {section} has no JSON object example")
                continue
            errors.extend(
                f"ATP-SPEC.md:{lineno}: says Section {section} shows `{field}` in its "
                "example, which has no such member"
                for field in CODE_SPAN.findall(match.group(2))
                if field not in example
            )
    return errors


IANA = "## 11. IANA Considerations"
MEDIA_TYPE = re.compile(r"`(application/[A-Za-z0-9.+-]+)`")
CONTENT_TYPE = re.compile(r"Content-Type:\s*(application/[A-Za-z0-9.+-]+)", re.IGNORECASE)


def media_type_errors(text: str) -> list[str]:
    """Section 11 names only media types the spec uses: each one is the
    `Content-Type` of a request or response in another section (it once
    defined `application/atp+json`, which nothing served or sent)."""
    lines = text.splitlines()
    try:
        start = next(i for i, line in enumerate(lines) if line.strip() == IANA)
    except StopIteration:
        return [f"ATP-SPEC.md: heading {IANA!r} not found"]
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
    used = {
        media.lower()
        for line in lines[:start] + lines[end:]
        for media in CONTENT_TYPE.findall(line)
    }
    return [
        f"ATP-SPEC.md:{number} Section 11 names media type {media!r}, which no "
        "Content-Type in the specification carries"
        for number in range(start + 1, end + 1)
        for media in MEDIA_TYPE.findall(lines[number - 1])
        if media.lower() not in used
    ]


# A link fragment names a heading and a section number names a section; either
# can hold digits in the form of a version (#changes-since-1.0.0-rc1, Section
# 4.3.1), and neither names one. A section number is the number after
# "Section" or "Sections" (with a capital or small s) or "§", and each number
# of a list that follows it; a number followed by "-" or by another digit group
# is not one, so a version such as 1.0.0-rc1 after the list is still read. A
# citation starts at the first "§" of a run, so a run with no number after it
# is read once, not once from each of its "§" (linear time).
LINK_FRAGMENT = re.compile(r"(\]\([^)\s#]*|https?://[^\s#)>]*)#[^\s)>]*")
SECTION_NUMBER = r"\d+(?:\.\d+)*(?!\.?\d|-)"
SECTION_NUMBERS = re.compile(
    rf"(?:\b[Ss]ections?\s+|(?<!§)§+\s*){SECTION_NUMBER}"
    rf"(?:(?:\s*,\s*(?:and\s+|or\s+)?|\s+(?:and|or|to)\s+){SECTION_NUMBER})*"
)


def readme_spec_version_errors(text: str, spec: str) -> list[str]:
    """A README line that links ATP-SPEC.md and names a version names the
    version in the specification's `**Version:**` header. Link fragments and
    section numbers are not read as versions."""
    header = SPEC_VERSION.search(spec)
    if header is None:
        return ["ATP-SPEC.md: no **Version:** header line"]
    errors = []
    for number, line, kind in markdown_lines(text):
        if kind != "prose" or "ATP-SPEC.md" not in line:
            continue
        named = SECTION_NUMBERS.sub(" ", LINK_FRAGMENT.sub(r"\1", line))
        for version in VERSION.findall(named):
            if version != header.group(1):
                errors.append(
                    f"README.md:{number}: names the specification v{version}; "
                    f"ATP-SPEC.md is {header.group(1)}"
                )
    return errors


def section_table(text: str, heading: str) -> list[tuple[int, str]]:
    """(line number, line) for each row, header and delimiter included, of the
    first table under the heading line `heading` and before the next heading.
    Lines in code blocks are not rows."""
    rows, state = [], "before"
    for number, line, kind in markdown_lines(text):
        if kind != "prose":
            continue
        if state == "before" and line.strip() == heading:
            state = "section"
        elif state in ("section", "table") and line.lstrip().startswith("|"):
            state = "table"
            rows.append((number, line))
        elif state == "table" or (state == "section" and line.startswith("#")):
            state = "after"
    return rows


SIGNING_HEADING = "### 4.3 Signing"
SERVED_TIME = re.compile(
    r"^([0-9]{4}-[0-9]{2}-[0-9]{2})[Tt]([0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]+)?([Zz]|[+-][0-9]{2}:[0-9]{2})$"
)


def signed_time(served: str) -> str:
    """Section 4.3: the form a served `issuedAt` or `expiresAt` takes in the
    canonical string: the instant in UTC, fractional seconds dropped (not
    rounded), with a `Z` suffix."""
    match = SERVED_TIME.match(served)
    if not match:
        raise ValueError(f"{served!r} is not an RFC 3339 timestamp")
    date, clock, _, zone = match.groups()
    offset = "+00:00" if zone in ("Z", "z") else zone
    when = datetime.fromisoformat(f"{date}T{clock}{offset}")
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def signed_timestamp_errors(text: str) -> list[str]:
    """Section 4.3: each row of the table under the heading pairs a served
    timestamp with the form signed_time() gives it, and one row serves
    fractional seconds, the case a verifier working from the text alone
    otherwise gets wrong. Reported at the line of the row."""
    rows = section_table(text, SIGNING_HEADING)
    if len(rows) < 3:
        return [f"ATP-SPEC.md: no timestamp rows in a table under {SIGNING_HEADING!r}"]
    errors, fractional = [], False
    for number, line in rows[2:]:
        cells = [cell.strip().strip("`") for cell in line.strip().strip("|").split("|")]
        if len(cells) < 2:
            errors.append(f"ATP-SPEC.md:{number}: row has no signed form: {line.strip()!r}")
            continue
        served, signed = cells[0], cells[1]
        try:
            expected = signed_time(served)
        except ValueError as exc:
            errors.append(f"ATP-SPEC.md:{number}: {exc}")
            continue
        if signed != expected:
            errors.append(
                f"ATP-SPEC.md:{number}: served {served!r} is signed as {expected!r}, not {signed!r}"
            )
        fractional = fractional or "." in served
    if not fractional:
        errors.append(
            f"ATP-SPEC.md: no row shows a served timestamp with fractional seconds under "
            f"{SIGNING_HEADING!r}"
        )
    return errors


THREAT_MODEL_HEADING = "### 10.1 Threat Model"
SECTION_HEADING = re.compile(r"^#{2,6} (\d+(?:\.\d+)*)\.? ")
SECTION_CITATION = re.compile(r"\bSection (\d+(?:\.\d+)*)")


def threat_model_errors(text: str) -> list[str]:
    """Section 10.1: every defense in the threat model table cites the section
    that defines it, and every cited section is a numbered heading of the
    specification. A defense the specification never defines has no section
    to cite. Reported at the line of the row."""
    headings = set()
    for _, line, kind in markdown_lines(text):
        match = SECTION_HEADING.match(line) if kind == "prose" else None
        if match:
            headings.add(match.group(1))
    rows = section_table(text, THREAT_MODEL_HEADING)
    if len(rows) < 3:
        return [f"ATP-SPEC.md: no threat rows in a table under {THREAT_MODEL_HEADING!r}"]
    errors = []
    for number, line in rows[2:]:
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) < 2:
            errors.append(f"ATP-SPEC.md:{number}: row has no defense cell: {line.strip()!r}")
            continue
        threat, defense = cells[0], cells[1]
        cited = SECTION_CITATION.findall(defense)
        if not cited:
            errors.append(
                f"ATP-SPEC.md:{number}: the defense for {threat!r}, {defense!r}, cites no section"
            )
        for section in cited:
            if section not in headings:
                errors.append(
                    f"ATP-SPEC.md:{number}: the defense for {threat!r} cites Section {section}, "
                    "which is not a heading of the specification"
                )
    return errors


# Section 7.1: the transport of every request under the authority URL, and the
# maximum age of a verifier's copy of the discovery document.
DISCOVERY_HEADING = "### 7.1 Well-Known Endpoint"
HTTPS_SCHEME = "`https`"
MAXIMUM_AGE = re.compile(r"\bage is more than \d+ seconds\b")
TRANSPORT_CLAIM = re.compile(r"\b(?:rides|rests) on the transport\b", re.IGNORECASE)
# Section 7.1 itself: not 7.1.1, and not 7.10.
CITES_DISCOVERY = re.compile(r"(?:\bSection |§)7\.1(?!\.?\d)")


def discovery_transport_errors(text: str) -> list[str]:
    """Section 7.1 names the transport and the maximum age: before its first
    subsection, a prose sentence requires `https` with a MUST, and a prose
    sentence with a MUST bounds a verifier's copy of the discovery document
    with "age is more than N seconds". The discovery document and the Section
    8.1 response are not signed, so a prose sentence saying authenticity rides
    or rests on the transport cites Section 7.1, the section that names it.
    Code blocks are not checked. A missing rule is reported at the heading, a
    claim at the line its sentence starts on."""
    start = end = None
    code = set()
    for number, line, kind in markdown_lines(text):
        if kind != "prose":
            code.add(number)
        elif start is None and line.strip() == DISCOVERY_HEADING:
            start = number
        elif start is not None and end is None and line.startswith("#"):
            end = number
    if start is None:
        return [f"ATP-SPEC.md: heading {DISCOVERY_HEADING!r} not found"]
    if end is None:
        end = len(text.splitlines()) + 1
    transport = age = False
    claims = []
    for unit in readme_units(text):
        if unit[0][0] in code:
            continue
        for lineno, sentence in unit_sentences(unit):
            if start < lineno < end and "MUST" in sentence:
                transport = transport or HTTPS_SCHEME in sentence
                age = age or bool(MAXIMUM_AGE.search(sentence))
            if TRANSPORT_CLAIM.search(sentence) and not CITES_DISCOVERY.search(sentence):
                claims.append(
                    f"ATP-SPEC.md:{lineno}: rests authenticity on the transport without citing "
                    f"Section 7.1, which names it: {sentence.strip()!r}"
                )
    errors = []
    if not transport:
        errors.append(
            f"ATP-SPEC.md:{start}: Section 7.1 has no sentence that requires {HTTPS_SCHEME} "
            "with a MUST, so it names no transport"
        )
    if not age:
        errors.append(
            f"ATP-SPEC.md:{start}: Section 7.1 has no sentence with a MUST on a copy whose "
            "\"age is more than N seconds\", so it sets no maximum age"
        )
    return errors + claims


def federation_claim_errors(text: str, name: str = "README.md") -> list[str]:
    """Section 6 federation is what makes a trust response decentralized, and
    no second authority co-signs proofs yet (Section 2.1 lists the Level 3
    cosignature as not covered by fixtures). A prose paragraph calling ATP or
    its response decentralized also says federation is not yet demonstrated.
    Headings and table rows that name the Level 3 conformance level, code
    lines, and "Decentralized Identifier" (a DID) are not claims. Reported at
    the line the sentence starts on."""
    code = {number for number, _, kind in markdown_lines(text) if kind != "prose"}
    errors = []
    for unit in readme_units(text):
        if unit[0][0] in code or LEVEL_NAME_LINE.match(unit[0][1]):
            continue
        if NOT_DEMONSTRATED in " ".join(line.strip() for _, line in unit).lower():
            continue
        for lineno, sentence in unit_sentences(unit):
            if DECENTRALIZED.search(sentence):
                errors.append(
                    f"{name}:{lineno}: calls ATP decentralized without saying federation "
                    f"is {NOT_DEMONSTRATED}: {sentence.strip()!r}"
                )
    return errors


# Section 4.6: capabilities are attested reach. An agent, by the word alone and
# not as part of the name of a protocol, and the wording that reads as a grant.
AGENT_WORD = re.compile(r"\b[Aa]gents?\b(?!\s+(?:Trust|Identity|Authorization)\b)")
GRANT_WORDING = re.compile(
    r"\b(?:is|are)\s+authori[sz]ed\s+to\s+(?:perform|do)\b", re.IGNORECASE
)


def capability_wording_errors(name: str, text: str) -> list[str]:
    """Section 4.6: `capabilities` are the operations the agent's build is
    attested to be able to perform, not a grant of permission, and the relying
    party's policy makes the decision. A prose sentence in which "is
    authorized to perform" or "is authorized to do" follows an agent
    (AGENT_WORD, GRANT_WORDING) says the opposite. Code blocks are not
    checked. Reported at the line the sentence starts on."""
    code = {number for number, _, kind in markdown_lines(text) if kind != "prose"}
    errors = []
    for unit in readme_units(text):
        if unit[0][0] in code:
            continue
        for lineno, sentence in unit_sentences(unit):
            agent = AGENT_WORD.search(sentence)
            if agent and GRANT_WORDING.search(sentence, agent.end()):
                errors.append(
                    f"{name}:{lineno}: says an agent is authorized to act; Section 4.6 "
                    "capabilities are what its build is attested to be able to perform, and "
                    f"the relying party's policy decides: {sentence.strip()!r}"
                )
    return errors


# did:opena2a Section 3.1.1: verifiers compare identifiers after the decoding
# of its Section 3.1.2 and the normalization of its Section 3.3, and do neither
# before verifying a signature over bytes that contain the identifier.
NORMALIZES = re.compile(r"\bnormali[sz]", re.IGNORECASE)
DECODES = re.compile(r"\bdecod", re.IGNORECASE)
# A sentence that applies a revocation to the DID a trust proof names: it
# names the proof's `did` and revocation, revocations, revoke, revokes,
# revoked or revoking.
PROOF_DID = "proof's `did`"
REVOCATION_WORD = re.compile(r"\brevo(?:cations?|kes?|ked|king)\b", re.IGNORECASE)
# The section of ATP-SPEC.md that states how identifiers are compared.
DID_FORMAT_SECTION = "3.1"
# "specification" or "spec", with a capital or small s.
SPEC_WORD = r"[Ss]pec(?:ification)?"
# A number after the name of a document, digit groups joined by "." or "-": a
# version ("ATP-SPEC 1.0") or the number of a standard ("FIPS 204"). A version
# may also be written with "v" or "V" right before its digits ("DID Core v1.0")
# or after the word "version" or "Version" and white space ("DID Core version
# 1.0"); the "v" or the word is read as part of the number.
DOCUMENT_NUMBER = r"\s+(?:[Vv]ersion\s+|[Vv])?\d+(?:[.-]\d+)*"
# A name of ATP-SPEC.md: ATP or Agent Trust Protocol, alone or followed by
# SPEC_WORD, ATP-SPEC.md or ATP-SPEC, or "this" followed by SPEC_WORD,
# "document" or "revision", with a capital or small t ("This specification" at
# the start of a sentence). After "of" it may follow "the" ("of the ATP
# specification"), a backtick may open it ("of `ATP-SPEC.md`"), and neither a
# letter, digit, underscore or "-" nor a "." before a letter, digit or
# underscore follows it, since these continue the name of another document
# ("of ATP-CONFORMANCE.md").
ATP_NAME = (
    rf"(?:\b(?:ATP|Agent\s+Trust\s+Protocol)(?:\s+{SPEC_WORD})?|\bATP-SPEC(?:\.md)?"
    rf"|\b[Tt]his\s+(?:{SPEC_WORD}|document|revision))"
)
# A name of ATP-SPEC.md at the end of the text before a citation, alone or
# followed by a number (DOCUMENT_NUMBER). It is read before ACRONYM, which
# would take "SPEC 1.0" in "ATP-SPEC 1.0 Section 3.1", or "V2" in "ATP V2
# Section 3.1", for another document.
ATP_NAME_BEFORE = re.compile(rf"{ATP_NAME}(?:{DOCUMENT_NUMBER})?$")
ATP_NAME_AFTER = re.compile(rf"(?:the\s+)?`?{ATP_NAME}(?![\w-]|\.\w)")
# The name of another document, at the end of the text before a citation: a
# DID method ("did:opena2a"), an RFC ("RFC 9162"), a Markdown file other than
# ATP-SPEC.md ("atx-spec core.md"), atx-spec, DID Core, a name ending in
# SPEC_WORD ("the A2A specification", "the did:opena2a method specification"),
# or "its", with which ATP-SPEC.md cites a section of a document it named
# before; each alone or followed by a number (DOCUMENT_NUMBER), as ACRONYM and
# ATP_NAME_BEFORE read one: a version after a name does not change the
# document it names ("DID Core 1.0", "the A2A specification 0.3"). A name of
# ATP-SPEC.md (ATP_NAME) is read first, so "this specification" and "This
# spec" are not one. An acronym such as AAP is an ACRONYM, below.
OTHER_DOCUMENT = re.compile(
    rf"(?:\bdid:[a-z0-9]+|\bRFC\s*\d+"
    rf"|(?<![\w.-])(?!ATP-SPEC\.md(?:{DOCUMENT_NUMBER})?$)[\w.-]+\.md|\batx-spec"
    rf"|\bDID\s+Core|\b{SPEC_WORD}|\b[Ii]ts)(?:{DOCUMENT_NUMBER})?$"
)
# An acronym other than ATP, a capital letter and one or more capital letters
# or digits, alone or followed by a number ("AIP", "A2A", "FIPS 204"), that
# starts a word: it follows a space or a mark such as "/", "-", "." or ":"
# ("AIP/AAP", "AIP-AAP"), not a letter, digit or underscore. It names another
# document only right before a citation or before "'s": before a comma or a
# parenthesis it can name what the cited section defines, as "Revocation API
# (Section 8.1)" names the endpoint of Section 8.1 in the Section 10.1 table.
ACRONYM =re.compile(rf"\b(?!ATP\b)[A-Z][A-Z0-9]+(?:{DOCUMENT_NUMBER})?$")
POSSESSIVE = re.compile(r"['’]s$")
# "of" after a citation, which the name of the cited document follows, with
# "the" before it or not.
OF = re.compile(r"\s+of\s+")
THE = re.compile(r"(?:the\s+)?")
# Inline links and images, which inline_links finds by the rules CommonMark
# sets for their text, destination and title. A backslash before an ASCII
# punctuation character (PUNCTUATION) escapes it: "\]" neither opens nor closes
# the text of a link, and "\(" is not a parenthesis of its destination. A
# backslash before any other character is text.
PUNCTUATION = r"[!-/:-@\[-`{-~]"
ESCAPE = rf"\\{PUNCTUATION}"
TEXT_BACKSLASH = rf"\\(?!{PUNCTUATION})"
ESCAPED = re.compile(rf"\\({PUNCTUATION})")
# What the scan for the text of links stops at: an escape, the "![" that opens
# the text of an image, "[" and "]".
BRACKET = re.compile(rf"{ESCAPE}|!?\[|\]")
# Spaces and tabs with at most one line ending among them, which may come
# between the "(" after a link's text, its destination, its title and ")".
LINK_SPACE = re.compile(r"[ \t]*(?:\r\n?|\n)?[ \t]*")
# A destination in angle brackets, which may hold spaces and parentheses but
# no line ending and no "<" or ">" that a backslash does not escape.
ANGLE_DESTINATION = re.compile(rf"<((?:{ESCAPE}|{TEXT_BACKSLASH}|[^<>\\\r\n])*)>")
# What the scan of any other destination stops at: an escape, a parenthesis,
# and a space or an ASCII control character, which ends the destination.
DESTINATION_MARK = re.compile(rf"{ESCAPE}|[()\x00-\x20\x7f]")
# How deep the parentheses of a destination nest at most: CommonMark lets a
# reader limit the depth, and 32 is the limit markdown-it sets. A deeper
# destination is not read. A scan that reads past a later "](" counts its "("
# as a level, so at most DESTINATION_DEPTH + 1 scans of destinations read any
# one character, however many "](" come before it.
DESTINATION_DEPTH = 32
# A link title: text in double quotes, in single quotes or in parentheses,
# holding its closing mark, and in parentheses also "(", only escaped.
LINK_TITLE = re.compile(
    rf'"(?:{ESCAPE}|{TEXT_BACKSLASH}|[^"\\])*"'
    rf"|'(?:{ESCAPE}|{TEXT_BACKSLASH}|[^'\\])*'"
    rf"|\((?:{ESCAPE}|{TEXT_BACKSLASH}|[^()\\])*\)"
)


class Link(NamedTuple):
    """An inline link or image of a sentence: the offset of its "[" (start)
    and the one after its ")" (end), the offset after "[" (text_start) and
    the one of the "]" (text_end) around its text, the text, and its target,
    the destination without its angle brackets and with each escaped
    character in place of its escape."""

    start: int
    end: int
    text_start: int
    text_end: int
    text: str
    target: str


def destination_end(text: str, start: int) -> int | None:
    """The offset at which the destination that starts at start ends, when it
    does not start with "<": the first space or ASCII control character, or
    the first ")" that closes no "(" of the destination. None when a "(" of
    it is not closed there or its parentheses nest more than
    DESTINATION_DEPTH deep."""
    depth = 0
    for mark in DESTINATION_MARK.finditer(text, start):
        if mark.group() == "(":
            depth += 1
            if depth > DESTINATION_DEPTH:
                return None
        elif mark.group() == ")" and depth:
            depth -= 1
        elif len(mark.group()) == 1:
            return mark.start() if depth == 0 else None
    return len(text) if depth == 0 else None


def link_tail(text: str, position: int) -> tuple[str, int] | None:
    """The target of the inline link or image whose text closes with the "]"
    before position, and the offset after its ")": "(" at position, then a
    destination in angle brackets (ANGLE_DESTINATION), any other destination
    (destination_end) or none, then a title (LINK_TITLE) when LINK_SPACE that
    is not empty comes before it, or none, then ")", with LINK_SPACE or
    nothing between these parts. None when no such tail starts at
    position."""
    if not text.startswith("(", position):
        return None
    start = LINK_SPACE.match(text, position + 1).end()
    angle = ANGLE_DESTINATION.match(text, start)
    if angle is not None:
        destination, end = angle.group(1), angle.end()
    elif text.startswith("<", start):
        return None
    else:
        end = destination_end(text, start)
        if end is None:
            return None
        destination = text[start:end]
    position = LINK_SPACE.match(text, end).end()
    title = LINK_TITLE.match(text, position) if position > end else None
    if title is not None:
        position = LINK_SPACE.match(text, title.end()).end()
    if not text.startswith(")", position):
        return None
    return ESCAPED.sub(r"\1", destination), position + 1


def inline_links(text: str) -> list[Link]:
    """The inline links and images of text that are not in the text of
    another, in order. A "]" that a backslash does not escape closes the
    nearest "[" or "![" before it that no "]" closed, and makes a link, or an
    image after "!", when a tail (link_tail) follows it; else both are text.
    So the text of a link holds brackets in pairs, nested to any depth, and
    brackets a backslash escapes. A link holds no link, as in CommonMark:
    once one is found, a "[" before it opens none, while a "![" still opens
    an image. An image is read as a link from its "[". Reference links, code
    spans, autolinks and HTML tags are not read, so a bracket in one of them
    is read as a bracket. Each mark (BRACKET) is read once, and a "]" reads
    a tail once."""
    links: list[Link] = []
    # The offset of each "[" that no "]" closed yet, and whether it opens an
    # image; an opener of a link below index closed opens no link.
    openers: list[tuple[int, bool]] = []
    closed = 0
    position = 0
    while (mark := BRACKET.search(text, position)) is not None:
        position = mark.end()
        if mark.group() != "]":
            if mark.group()[0] != "\\":
                openers.append((position - 1, mark.group() == "!["))
            continue
        if not openers:
            continue
        start, image = openers.pop()
        inactive = not image and len(openers) < closed
        closed = min(closed, len(openers))
        tail = None if inactive else link_tail(text, position)
        if tail is None:
            continue
        target, position = tail
        while links and links[-1].start > start:
            links.pop()
        text_end = mark.start()
        links.append(Link(start, position, start + 1, text_end, text[start + 1 : text_end], target))
        if not image:
            closed = len(openers)
    return links


# A link target that is a fragment alone names a heading of the document the
# link is in, not a document: the link's text names the document, as in
# "[RFC 9162](#14-references)", a link to a references section.
HEADING_TARGET = re.compile(r"#\S*")
# A link target that is ATP-SPEC.md: a path whose last segment is ATP-SPEC.md,
# with a query or a fragment or neither.
SPEC_TARGET = re.compile(r"(?:[^?#]*/)?ATP-SPEC\.md(?:[?#]\S*)?")


class SentenceLinks:
    """The inline links of a sentence (inline_links), found once: by the
    offset each starts at (starting) and ends at (ending), and the one whose
    text holds a citation (holding). heading holds the start of each link
    whose target is a fragment alone (HEADING_TARGET), and other the start of
    each link whose target is neither that nor ATP-SPEC.md (SPEC_TARGET), so
    each target is read once, however many citations its link's text holds."""

    def __init__(self, sentence: str):
        self.links = inline_links(sentence)
        self.text_starts = [link.text_start for link in self.links]
        self.starting = {link.start: link for link in self.links}
        self.ending = {link.end: link for link in self.links}
        self.heading = {
            link.start for link in self.links if HEADING_TARGET.fullmatch(link.target)
        }
        self.other = {
            link.start
            for link in self.links
            if link.start not in self.heading and not SPEC_TARGET.fullmatch(link.target)
        }

    def holding(self, citation: re.Match) -> Link | None:
        """The link whose text holds citation, or None."""
        index = bisect_right(self.text_starts, citation.start()) - 1
        if index >= 0 and citation.end() <= self.links[index].text_end:
            return self.links[index]
        return None


def cites_other_document(
    sentence: str, citation: re.Match, links: SentenceLinks, begin: int
) -> bool:
    """True when a section citation, a SECTION_NUMBERS match in sentence,
    cites a section of a document other than ATP-SPEC.md.

    A citation followed by "of" cites the document named after "of":
    ATP-SPEC.md for a name of ATP-SPEC.md (ATP_NAME) or a link to it
    (SPEC_TARGET), another document for any other text ("Section 3.1 of RFC
    9162"). Otherwise the text before the citation is read, with one "'s"
    ("did:opena2a's Section 3.1"), comma ("RFC 9162, Section 3.1") or opening
    parenthesis ("did:opena2a (Section 3.1)") right before it set aside. When
    that text ends in a link, the citation cites the link's target; in a name
    of ATP-SPEC.md, alone or followed by a number (ATP_NAME_BEFORE: "ATP-SPEC
    1.0 Section 3.1", "ATP-SPEC v1.0 Section 3.1"), ATP-SPEC.md; in a name of
    OTHER_DOCUMENT, alone or followed by a number ("DID Core 1.0 Section 3.1",
    "DID Core version 1.0 Section 3.1"), another document; and in an ACRONYM
    ("AIP Section 3.1", "AIP v1.0 Section 3.1"), another document, unless a
    comma or a parenthesis was set aside. A link whose target is a fragment
    alone (HEADING_TARGET), after "of" or at the end of the text before the
    citation, is read as its text instead: "[RFC 9162](#14-references)
    Section 3.1" cites RFC 9162. A citation in the text of a link ("[Section
    3.1](...)") that none of these decides cites the link's target, and a
    fragment alone names a heading of ATP-SPEC.md. Any other citation cites
    ATP-SPEC.md.

    links holds the links of sentence (SentenceLinks), found once for all of
    its citations, and begin is the offset the text before the citation is
    read from: the end of the citation before it (cites_section)."""
    after = OF.match(sentence, citation.end())
    if after:
        link = links.starting.get(THE.match(sentence, after.end()).end())
        if link is None:
            return not ATP_NAME_AFTER.match(sentence, after.end())
        if link.start in links.heading:
            return not ATP_NAME_AFTER.match(sentence, link.text_start, link.text_end)
        return link.start in links.other
    end = begin + len(sentence[begin : citation.start()].rstrip())
    separated = end > begin and sentence[end - 1] in ",("
    if separated:
        end = begin + len(sentence[begin : end - 1].rstrip())
    elif POSSESSIVE.search(sentence, begin, end):
        end -= 2
    link = links.ending.get(end)
    if link is not None:
        if link.start not in links.heading:
            return link.start in links.other
        begin, end = link.text_start, link.text_start + len(link.text.rstrip())
    if ATP_NAME_BEFORE.search(sentence, begin, end):
        return False
    if OTHER_DOCUMENT.search(sentence, begin, end) or (
        not separated and ACRONYM.search(sentence, begin, end)
    ):
        return True
    link = links.holding(citation)
    return link is not None and link.start in links.other


def cites_section(sentence: str, section: str) -> bool:
    """True when sentence cites Section `section` of ATP-SPEC.md: the number
    is one of a citation SECTION_NUMBERS reads ("Section 3.1", "§3.1",
    "Sections 3.1 and 3.3") that cites ATP-SPEC.md, not another document
    (cites_other_document). The links of the sentence are found once, and
    the text before each citation is read from the end of the one before it."""
    links = SentenceLinks(sentence)
    begin = 0
    for citation in SECTION_NUMBERS.finditer(sentence):
        other = cites_other_document(sentence, citation, links, begin)
        begin = citation.end()
        if not other and section in re.findall(SECTION_NUMBER, citation.group(0)):
            return True
    return False


def identifier_comparison_errors(text: str) -> list[str]:
    """did:opena2a Section 3.1.1 makes verifiers compare identifiers after the
    decoding of its Section 3.1.2 and the normalization of its Section 3.3,
    and forbids both before signature verification. A prose sentence naming
    normalization (a word starting "normaliz" or "normalis") N times names
    decoding (a word starting "decod") at least N times, so neither half of a
    restated rule leaves decoding out. A prose sentence naming a revocation
    (REVOCATION_WORD) and the proof's `did` cites Section 3.1 of ATP-SPEC.md,
    which states how they are compared (cites_section: "Sections 3.1 and 3.3"
    cites it, "did:opena2a Section 3.1" does not). Code blocks are not
    checked. Reported at the line the sentence starts on."""
    code = {number for number, _, kind in markdown_lines(text) if kind != "prose"}
    errors = []
    for unit in readme_units(text):
        if unit[0][0] in code:
            continue
        for lineno, sentence in unit_sentences(unit):
            if len(DECODES.findall(sentence)) < len(NORMALIZES.findall(sentence)):
                errors.append(
                    f"ATP-SPEC.md:{lineno}: names normalization without the decoding of "
                    "did:opena2a Section 3.1.2 beside it; did:opena2a Section 3.1.1 compares "
                    "identifiers after both and applies neither before signature "
                    f"verification: {sentence.strip()!r}"
                )
            if (
                PROOF_DID in sentence
                and REVOCATION_WORD.search(sentence)
                and not cites_section(sentence, DID_FORMAT_SECTION)
            ):
                errors.append(
                    f"ATP-SPEC.md:{lineno}: applies a revocation to the proof's `did` without "
                    f"citing Section 3.1, which states how identifiers are compared: "
                    f"{sentence.strip()!r}"
                )
    return errors


# A Markdown heading line with its text, and an inline link in that text.
HEADING = re.compile(r"#{1,6}[ \t]+(.*)")
INLINE_LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")
NOT_IN_ANCHOR = re.compile(r"[^\w\- ]")
# A relative inline link to a file named ATP-SPEC.md: its path, and its
# fragment when it has one. A line reference such as `ATP-SPEC.md:265`.
SPEC_LINK = re.compile(r"\]\(((?:[^()\s#:]*/)?ATP-SPEC\.md)(?:#([^()\s]*))?\)")
LINE_REFERENCE = re.compile(r"\bATP-SPEC\.md:\d+")


def heading_anchors(text: str) -> set[str]:
    """The anchor GitHub gives each heading of text, the fragment of a link to
    the heading: the heading's text with each inline link replaced by its
    text, lowercased, without the characters other than letters, digits,
    underscores, hyphens and spaces, and with each space replaced by a
    hyphen. A closing sequence of #s after a space is not part of the text. A
    heading whose anchor an earlier heading has gets -1, -2 and so on. Lines
    in code blocks are not headings."""
    anchors = set()
    for _, line, kind in markdown_lines(text):
        match = HEADING.fullmatch(line) if kind == "prose" else None
        if match is None:
            continue
        title = match.group(1).rstrip(" \t")
        unclosed = title.rstrip("#")
        if unclosed != title and unclosed[-1:] in (" ", "\t"):
            title = unclosed.rstrip(" \t")
        anchor = NOT_IN_ANCHOR.sub("", INLINE_LINK.sub(r"\1", title).lower()).replace(" ", "-")
        unique, count = anchor, 0
        while unique in anchors:
            count += 1
            unique = f"{anchor}-{count}"
        anchors.add(unique)
    return anchors


def spec_link_documents() -> list[pathlib.Path]:
    """The docs/*.md files, which cite sections of ATP-SPEC.md by link. A
    directory in docs/ whose name ends in .md is not one of them; a link of
    that name whose target is not there is, so the check names it as not
    compared."""
    return listed_files(ROOT / "docs", "*.md")


def spec_link_errors(name: str, text: str, anchors: set[str]) -> list[str]:
    """In the document at path name, relative to the repository root, a
    relative link to a file named ATP-SPEC.md leads to the ATP-SPEC.md at the
    root, and its fragment, when it has one, is one of anchors, the heading
    anchors of ATP-SPEC.md, so a link that cites a section fails once the
    heading is renamed or renumbered. A line reference such as
    `ATP-SPEC.md:265` is an error: an edit above the line moves it, and the
    reference does not say what it cites. Lines in code blocks are not read."""
    folder = posixpath.dirname(name)
    errors = []
    for number, line, kind in markdown_lines(text):
        if kind != "prose":
            continue
        for link in SPEC_LINK.finditer(line):
            path, fragment = link.groups()
            if posixpath.normpath(posixpath.join(folder, path)) != "ATP-SPEC.md":
                errors.append(
                    f"{name}:{number}: links {path}, which is not the ATP-SPEC.md at the "
                    "repository root"
                )
            elif fragment is not None and fragment not in anchors:
                errors.append(
                    f"{name}:{number}: links ATP-SPEC.md#{fragment}, which is the anchor of no "
                    "heading of ATP-SPEC.md"
                )
        for reference in LINE_REFERENCE.findall(line):
            errors.append(
                f"{name}:{number}: cites {reference}, a line number that an edit above the line "
                "moves; cite the section by a link to its heading"
            )
    return errors


# Section 4.4.1: the proof two authorities co-sign. The first table under the
# heading gives the Ed25519 public key each keyId of the proof names.
TWO_AUTHORITY_HEADING = "#### 4.4.1 Two-authority proof (Level 3)"
# A keyId in that table: a DID as the trust-proof schema writes one, with the
# fragment Section 7.1 asks of a keyId.
TABLE_KEY_ID = re.compile(r"did:[a-z0-9]+:[A-Za-z0-9._:@/-]+#[A-Za-z0-9._-]+")
TABLE_KEY = re.compile(r"[0-9a-f]{64}")
# The step 7 error, which the proof gives without its co-signer's entry.
SINGLE_AUTHORITY = (
    "step 7: no entry verifies under a key of a second authority, a DID other than "
    "issuerDid that shares no key with it"
)

# Ed25519 (RFC 8032 Section 5.1) in Python integers: the field prime, the group
# order, the curve constant d and a square root of -1 modulo the prime. A point
# is a tuple (X, Y, Z, T) of extended coordinates: x = X/Z, y = Y/Z, x*y = T/Z.
ED25519_P = 2**255 - 19
ED25519_L = 2**252 + 27742317777372353535851937790883648493
ED25519_D = -121665 * pow(121666, -1, ED25519_P) % ED25519_P
ED25519_SQRT_M1 = pow(2, (ED25519_P - 1) // 4, ED25519_P)
ED25519_IDENTITY = (0, 1, 1, 0)


def ed25519_point(encoded: bytes):
    """RFC 8032 Section 5.1.3: the point a 32-byte string encodes, or None when
    it encodes none: another length, a y that is not below the field prime, a
    y with no x on the curve, or x = 0 with the sign bit set."""
    p = ED25519_P
    if len(encoded) != 32:
        return None
    y = int.from_bytes(encoded, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    if y >= p:
        return None
    u, v = (y * y - 1) % p, (ED25519_D * y * y + 1) % p
    x = u * pow(v, 3, p) * pow(u * pow(v, 7, p), (p - 5) // 8, p) % p
    if (v * x * x - u) % p:
        if (v * x * x + u) % p:
            return None
        x = x * ED25519_SQRT_M1 % p
    if x == 0 and sign:
        return None
    if x & 1 != sign:
        x = p - x
    return (x, y, 1, x * y % p)


def ed25519_add(first, second):
    """RFC 8032 Section 5.1.4: the sum of two points, a point added to itself
    included."""
    p = ED25519_P
    a = (first[1] - first[0]) * (second[1] - second[0]) % p
    b = (first[1] + first[0]) * (second[1] + second[0]) % p
    c = 2 * ED25519_D * first[3] * second[3] % p
    d = 2 * first[2] * second[2] % p
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % p, g * h % p, f * g % p, e * h % p)


def ed25519_multiply(scalar: int, point):
    """[scalar]point, by double and add. It is not constant time, which a
    check of public values does not need."""
    result = ED25519_IDENTITY
    while scalar:
        if scalar & 1:
            result = ed25519_add(result, point)
        point = ed25519_add(point, point)
        scalar >>= 1
    return result


def ed25519_same(first, second) -> bool:
    """Whether two points in extended coordinates are one point."""
    p = ED25519_P
    return (first[0] * second[2] - second[0] * first[2]) % p == 0 and (
        first[1] * second[2] - second[1] * first[2]
    ) % p == 0


# The base point B, decoded from its RFC 8032 encoding: y = 4/5, x even.
ED25519_B = ed25519_point(bytes([0x58]) + bytes([0x66]) * 31)


def ed25519_verifies(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """RFC 8032 Section 5.1.7: whether `signature` is an Ed25519 signature of
    `message` under `public_key`, checked as [S]B = R + [k]A. False when the
    signature is not 64 bytes, its R or the key encodes no point, or its S is
    not below the group order."""
    if len(signature) != 64:
        return False
    key, r = ed25519_point(public_key), ed25519_point(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    if key is None or r is None or s >= ED25519_L:
        return False
    digest = hashlib.sha512(signature[:32] + public_key + message).digest()
    k = int.from_bytes(digest, "little") % ED25519_L
    return ed25519_same(ed25519_multiply(s, ED25519_B), ed25519_add(r, ed25519_multiply(k, key)))


def canonical_string(proof: dict) -> str:
    """Section 4.3: the string every authority signature of a trust proof is
    computed over: did, trustLevel in decimal digits, trustScore with six
    decimal places, verdict, issuedAt and expiresAt as signed_time() gives
    them, and issuerDid, joined by |. Raises ValueError for a timestamp that
    is not RFC 3339."""
    return "|".join(
        (
            proof["did"],
            str(int(proof["trustLevel"])),
            f"{proof['trustScore']:.6f}",
            proof["verdict"],
            signed_time(proof["issuedAt"]),
            signed_time(proof["expiresAt"]),
            proof["issuerDid"],
        )
    )


def key_did(key_id: str) -> str:
    """The DID a keyId names: the part before its #."""
    return key_id.split("#", 1)[0]


def entry_signature(entry: dict) -> bytes:
    """The bytes the base64 `value` of a signatures[] entry encodes; none when
    it is not base64 or not a string, which then verifies under no key."""
    try:
        return base64.b64decode(entry.get("value"), validate=True)
    except (binascii.Error, TypeError, ValueError):
        return b""


def two_authority_errors(proof: dict, keys: dict) -> list[str]:
    """Section 4.4 steps 3, 4 and 7 for a trust proof, with `keys` (each keyId
    mapped to the 32-byte Ed25519 public key it names) as the keys of the
    trust authorities the verifier knows. Every entry is an Ed25519 entry
    whose keyId is in `keys` and whose value verifies over the Section 4.3
    canonical string; one of them is under a key of issuerDid; and at trust
    levels 3 and 4 another is under a key of a second DID, one that shares no
    key with issuerDid. No other algorithm is verified here, and step 7
    counts none."""
    try:
        message = canonical_string(proof).encode("utf-8")
    except ValueError as exc:
        return [f"no Section 4.3 canonical string: {exc}"]
    owned: dict = {}
    for key_id, key in keys.items():
        owned.setdefault(key_did(key_id), set()).add(key)
    errors, signers = [], set()
    for position, entry in enumerate(proof["signatures"]):
        key_id = entry.get("keyId")
        if entry.get("algorithm") != "Ed25519":
            errors.append(
                f"signatures[{position}] is a {entry.get('algorithm')!r} entry; step 7 counts "
                "Ed25519 authority signatures only, and this check verifies no other"
            )
            continue
        if key_id not in keys:
            errors.append(
                f"signatures[{position}]: keyId {key_id!r} names no key the verifier knows (step 3)"
            )
            continue
        if ed25519_verifies(keys[key_id], message, entry_signature(entry)):
            signers.add(key_did(key_id))
        else:
            errors.append(f"signatures[{position}] does not verify under {key_id!r} (step 4)")
    issuer = proof["issuerDid"]
    if issuer not in signers:
        errors.append(f"no entry verifies under a key of issuerDid {issuer!r} (step 4)")
    elif proof["trustLevel"] >= 3 and not any(
        did != issuer and not owned[did] & owned[issuer] for did in signers
    ):
        errors.append(SINGLE_AUTHORITY)
    return errors


def two_authority_keys(text: str) -> tuple[dict, list[str]]:
    """The first table under the Section 4.4.1 heading: the 32-byte key each
    row's `keyId` names, and an error, at the line of the row, for each row
    whose keyId is not a DID URL with a fragment or repeats one above, or
    whose key is not 64 lowercase hex digits."""
    rows = section_table(text, TWO_AUTHORITY_HEADING)
    if len(rows) < 3:
        return {}, [f"ATP-SPEC.md: no key rows in a table under {TWO_AUTHORITY_HEADING!r}"]
    keys, errors = {}, []
    for number, line in rows[2:]:
        cells = [cell.strip().strip("`") for cell in line.strip().strip("|").split("|")]
        key_id, key = (cells + ["", ""])[1:3]
        if not TABLE_KEY_ID.fullmatch(key_id):
            errors.append(f"ATP-SPEC.md:{number}: {key_id!r} is not a DID URL with a fragment")
        elif key_id in keys:
            errors.append(f"ATP-SPEC.md:{number}: {key_id!r} has a row above")
        elif not TABLE_KEY.fullmatch(key):
            errors.append(
                f"ATP-SPEC.md:{number}: the key of {key_id!r} is not 64 lowercase hex digits"
            )
        else:
            keys[key_id] = bytes.fromhex(key)
    return keys, errors


def spec_example(heading: str, schema: str, kind: str) -> dict:
    """The ATP-SPEC.md example under `heading`, one that `schema` (a path from
    the repository root) accepts. A specification without the heading or its
    ```json block, and a block that is not JSON or that the schema refuses,
    raises ExampleUnusable; the message for a refused block names `kind`, as
    in "a trust proof". The examples map reads the block and validates it
    against that schema, which reports each."""
    try:
        example = json.loads(extract_block(ROOT / "ATP-SPEC.md", heading))
    except NoExample as exc:
        raise ExampleUnusable(heading, f"ATP-SPEC.md: {exc}") from None
    except json.JSONDecodeError:
        raise ExampleUnusable(heading, f"the {heading!r} example is not JSON") from None
    validator = Draft202012Validator(json.loads((ROOT / schema).read_text(encoding="utf-8")))
    if not validator.is_valid(example):
        raise ExampleUnusable(heading, f"the {heading!r} example is not {kind} the schema accepts")
    return example


def two_authority_example() -> dict:
    """The Section 4.4.1 example. A specification without the heading or its
    ```json block, and a block that is not JSON or not a trust proof the
    trust-proof schema accepts, raises SourceUnusable: the examples map reads
    the block and validates it against that schema, which reports each."""
    return spec_example(TWO_AUTHORITY_HEADING, "schemas/trust-proof-v1.schema.json", "a trust proof")


def two_authority_check(text: str) -> list[str]:
    """Section 4.4.1 against Section 4.4 steps 3, 4 and 7, with the keys of its
    table as the keys of the authorities the verifier knows: the example is at
    trust level 3 or 4 and passes, and the example with the entries of
    issuerDid alone fails step 7. Raises SourceUnusable when
    two_authority_example() does."""
    proof = two_authority_example()
    keys, errors = two_authority_keys(text)
    if errors:
        return errors
    if proof["trustLevel"] < 3:
        errors.append(
            f"the example's trustLevel {proof['trustLevel']} is below 3, where step 7 does not apply"
        )
    errors += two_authority_errors(proof, keys)
    if not errors:
        alone = [
            entry for entry in proof["signatures"] if key_did(entry["keyId"]) == proof["issuerDid"]
        ]
        if SINGLE_AUTHORITY not in two_authority_errors({**proof, "signatures": alone}, keys):
            errors.append("the example with the entries of issuerDid alone does not fail step 7")
    return errors


# Section 4.4.2: a proof that meets the issuer key set of the Section 7.1.1
# example, verified under the keys that example publishes.
KEY_SET_PROOF_HEADING = "#### 4.4.2 Issuer key set proof"
KEY_SET_HEADING = "#### 7.1.1 Issuer key set"


def discovery_keys(discovery: dict) -> dict:
    """The Ed25519 keys of a discovery document the discovery schema accepts:
    each keyId mapped to the bytes of its publicKeyHex, or to no bytes, which
    verify nothing, when the hex has an odd number of digits. Of two entries
    with one keyId the first is read, as issuer_key_set_errors() reads it."""
    first: dict = {}
    for key in discovery["publicKeys"]:
        first.setdefault(key["keyId"], key)
    keys = {}
    for key_id, key in first.items():
        if key["algorithm"] == "Ed25519":
            try:
                keys[key_id] = bytes.fromhex(key["publicKeyHex"])
            except ValueError:
                keys[key_id] = b""
    return keys


def key_set_count_errors(proof: dict, discovery: dict) -> list[str]:
    """The Section 4.4 issuer key set count for a trust proof of the authority
    whose discovery document, one the discovery schema accepts, is
    `discovery`. A document without `issuerKeySet` declares no set, which
    every proof meets. No proof meets a set that breaks a Section 7.1.1 rule,
    and each rule it breaks is an error. Otherwise a key of the set counts
    once when an Ed25519 entry whose keyId is the key's verifies over the
    Section 4.3 canonical string, however many entries carry that keyId; no
    other entry counts, and fewer than `threshold` keys is an error."""
    key_set = discovery.get("issuerKeySet")
    if key_set is None:
        return []
    broken = issuer_key_set_errors(discovery)
    if broken:
        return [f"step 4: no proof meets an issuer key set that breaks Section 7.1.1: {error}"
                for error in broken]
    try:
        message = canonical_string(proof).encode("utf-8")
    except ValueError as exc:
        return [f"no Section 4.3 canonical string: {exc}"]
    keys, signed = discovery_keys(discovery), set()
    for entry in proof["signatures"]:
        key_id = entry.get("keyId")
        if (
            entry.get("algorithm") == "Ed25519"
            and key_id in key_set["keyIds"]
            and key_id not in signed
            and ed25519_verifies(keys[key_id], message, entry_signature(entry))
        ):
            signed.add(key_id)
    count, threshold = len(signed), key_set["threshold"]
    if count < threshold:
        return [
            f"step 4: {count} key{'' if count == 1 else 's'} of the issuer key set signed the "
            f"proof, fewer than its threshold of {threshold}"
        ]
    return []


def key_set_proof_example() -> dict:
    """The Section 4.4.2 example. Raises ExampleUnusable as spec_example()
    does."""
    return spec_example(KEY_SET_PROOF_HEADING, "schemas/trust-proof-v1.schema.json", "a trust proof")


def key_set_discovery_example() -> dict:
    """The Section 7.1.1 example, whose keys and set the Section 4.4.2 proof
    is verified under. Raises ExampleUnusable as spec_example() does, and
    when the example declares a set that breaks a Section 7.1.1 rule: the
    examples map checks the rules on that example and reports each."""
    discovery = spec_example(KEY_SET_HEADING, "schemas/discovery-v1.schema.json", "a discovery document")
    if issuer_key_set_errors(discovery):
        raise ExampleUnusable(
            KEY_SET_HEADING, f"the {KEY_SET_HEADING!r} example's issuerKeySet breaks a Section 7.1.1 rule"
        )
    return discovery


def key_set_proof_check() -> list[str]:
    """Section 4.4.2 against Section 4.4 steps 3, 4 and 7 and the issuer key
    set count, with the keys and the set of the Section 7.1.1 example as those
    of the one authority the verifier knows: that example declares a set, the
    proof names its authorityDid in issuerDid and passes, and two edits of the
    proof break the count and no other rule: the proof without its last
    entry, and the proof with its first entry in place of its last. Raises
    ExampleUnusable when key_set_proof_example() or
    key_set_discovery_example() does."""
    proof = key_set_proof_example()
    discovery = key_set_discovery_example()
    if "issuerKeySet" not in discovery:
        return [f"the {KEY_SET_HEADING!r} example declares no issuerKeySet"]
    if proof["issuerDid"] != discovery["authorityDid"]:
        return [
            f"the example's issuerDid {proof['issuerDid']!r} is not the authorityDid "
            f"{discovery['authorityDid']!r} of the {KEY_SET_HEADING!r} example"
        ]
    keys = discovery_keys(discovery)
    errors = two_authority_errors(proof, keys) + key_set_count_errors(proof, discovery)
    if not errors:
        signatures = proof["signatures"]
        for label, edited in (
            ("without its last entry", signatures[:-1]),
            ("with its first entry in place of its last", signatures[:-1] + signatures[:1]),
        ):
            edit = {**proof, "signatures": edited}
            if two_authority_errors(edit, keys) or not key_set_count_errors(edit, discovery):
                errors.append(f"the example {label} does not break the count alone")
    return errors


# W3C DID Core Section 3.1, the `did` production: a method name of lowercase
# letters and digits, then method-specific characters (letters, digits, ".",
# "-", "_" and percent-escapes) in colon-separated segments, the last not empty.
DID_SYNTAX = re.compile(
    r"did:[a-z0-9]+:(?:(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})*:)*(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})+"
)
# Section 3.1: the members that hold an identifier, each carrying its unescaped
# form. `issuer` is the Section 4.6 Verifiable Credential form of `issuerDid`,
# and the `id` of a `credentialSubject` is `did`, which Section 4.6 takes
# unchanged; each entry of a Section 7.1.1 `keyIds` is a `keyId`; a DID
# Document's `id` and each `verificationMethod` `id` carry the unescaped form
# as did:opena2a Sections 3.1.1, 3.1.2 and 4.2 require.
DID_MEMBERS = (
    "did", "agentDid", "id", "controller", "issuer", "issuerDid", "trustAuthorityDid",
    "authorityDid", "proposerDid", "signerDid", "blockerDid", "federationPeers", "keyId",
    "keyIds", "signingKeyId", "signedBy", "revokedByKeyId",
)
# Section 3.1: the percent-encoded form writes each character of a did:opena2a
# `agent_name` that this matches as the percent-encoding of its UTF-8 bytes.
NAME_ESCAPED = re.compile(r"[^A-Za-z0-9._-]")
# A JSON string, group 2 being its closing quote (empty when the string runs to
# the end of the block), or a structural character. A match that starts at a
# quote always succeeds, so a block is read in one pass.
JSON_TOKEN = re.compile(r'"((?:[^"\\]|\\[\s\S])*)("?)|[{}\[\],:]')


def did_member_values(block: str):
    """Yield (member, offset, value) for each closed JSON string in block that
    is the value of a member DID_MEMBERS names, or an entry of an array that
    is such a member's value, in one pass over the block."""
    # Each open object or array, and the member whose value it is; an object
    # or array in an array takes the array's member.
    stack: list[tuple[str, str | None]] = []
    name = previous = None
    for token in JSON_TOKEN.finditer(block):
        text = token.group()
        if text == ":":
            name = previous
        elif text in "{[":
            if name is None and stack and stack[-1][0] == "[":
                name = stack[-1][1]
            stack.append((text, name))
            name = None
        elif text in "}],":
            if text != "," and stack:
                stack.pop()
            name = None
        elif token.group(2) and stack:
            member = stack[-1][1] if name is None and stack[-1][0] == "[" else name
            if member in DID_MEMBERS:
                yield member, token.start(), token.group(1)
        previous = token.group(1) if text.startswith('"') else None


def percent_encoded(did: str) -> str:
    """did in the percent-encoded form of Section 3.1: each character of the
    `agent_name` of a did:opena2a:<agent_type>:<agent_name> identifier other
    than an ASCII letter, a digit, ".", "-" or "_" written as the
    percent-encoding of its UTF-8 bytes. A DID of another method, or one
    without an `agent_name`, is returned as it is."""
    parts = did.split(":", 3)
    if len(parts) < 4 or parts[:2] != ["did", "opena2a"]:
        return did
    parts[3] = NAME_ESCAPED.sub(
        lambda match: "".join(
            f"%{byte:02X}" for byte in match.group().encode("utf-8", "surrogatepass")
        ),
        parts[3],
    )
    return ":".join(parts)


def code_blocks(name: str, text: str):
    """Yield (first line number, text) for each code block of a Markdown file,
    and the whole of any other file as one block."""
    if not name.endswith(".md"):
        yield 1, text
        return
    first, lines = 0, []
    for number, line, kind in markdown_lines(text):
        if kind == "code":
            first = first or number
            lines.append(line)
        elif kind == "fence" and lines:
            yield first, "\n".join(lines)
            first, lines = 0, []
    if lines:
        yield first, "\n".join(lines)


def did_syntax_errors(name: str, text: str) -> list[str]:
    """Section 3.1: a `did:` value of a member that holds an identifier, alone
    or in an array, carries the unescaped form, so its part before any `?` or
    `#` holds no `%`; and that part has the W3C DID Core `did` syntax in the
    percent-encoded form. Reported at the line the value is on, once."""
    errors = []
    for first, block in code_blocks(name, text):
        for member, offset, value in did_member_values(block):
            did = re.split(r"[?#]", value, maxsplit=1)[0]
            if not did.startswith("did:"):
                continue
            if "%" in did:
                problem = (
                    "holds a %; Section 3.1 puts the unescaped form of an identifier in "
                    "every member"
                )
            elif not DID_SYNTAX.fullmatch(percent_encoded(did)):
                problem = "is not W3C DID Core syntax in the percent-encoded form of Section 3.1"
            else:
                continue
            lineno = first + block.count("\n", 0, offset)
            errors.append(f"{name}:{lineno}: {member} {value!r} {problem}")
    return errors


def did_documents(entries: list[dict]) -> list[tuple[pathlib.Path, str | None]]:
    """The documents a reader copies a DID-typed member from, each with the
    check that reports it when it cannot be read: None for ATP-SPEC.md and
    README.md, which main() reads before any check, for docs/*.md, which the
    links check also reads but names as not compared rather than failing, and
    for a file in examples/ that no other check reads; the A2A agent card check
    for examples/*.md, the ATX check for the ATX example and the examples map
    for each file it maps whole. A directory, or a link to one, is not read."""
    mapped = {entry["file"] for entry in entries if entry.get("heading") is None}
    documents: list[tuple[pathlib.Path, str | None]] = [
        (ROOT / "ATP-SPEC.md", None),
        (ROOT / "README.md", None),
    ]
    documents += [(path, None) for path in listed_files(ROOT / "docs", "*.md")]
    documents += [
        (path, "A2A agent card check") for path in listed_files(ROOT / "examples", "*.md")
    ]
    for path in listed_files(ROOT / "examples", "*.json"):
        name = path.relative_to(ROOT).as_posix()
        if name == ATX_EXAMPLE:
            documents.append((path, "ATX check"))
        else:
            documents.append((path, "examples map" if name in mapped else None))
    return documents


def repository_did_errors(entries: list[dict]) -> tuple[list[str], list[str]]:
    """The DID check over did_documents(entries): its error lines, and a line
    for each document it did not compare because another check reports that
    the document cannot be read. A document no other check reads that cannot
    be read is one error line."""
    errors: list[str] = []
    not_compared: list[str] = []
    for path, reporter in did_documents(entries):
        name = path.relative_to(ROOT).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            unread = f"not UTF-8: {exc}"
        except OSError as exc:
            # A link whose target is not there: the error, not a path on disk.
            unread = f"cannot be read: {exc.strerror}"
        else:
            errors += did_syntax_errors(name, text)
            continue
        if reporter is None:
            errors.append(f"{name}: {unread}")
        else:
            not_compared.append(f"{name}: not compared, {unread}; the {reporter} reports it")
    return errors, not_compared


def local_registry() -> Registry:
    """Every repo schema, keyed by its $id, so cross-schema $refs (e.g. the
    inclusion/consistency proofs embedding signed-tree-head-v1) resolve
    locally — never over the network. A directory whose name ends in
    .schema.json is not a schema; main() reports a link whose target is not
    there before any check reads this registry."""
    resources = []
    for sf in listed_files(ROOT / "schemas", "*.schema.json"):
        if not sf.is_file():
            continue
        doc = json.loads(sf.read_text(encoding="utf-8"))
        if "$id" in doc:
            resources.append((doc["$id"], Resource.from_contents(doc)))
    return Registry().with_resources(resources)


class NoExample(Exception):
    """The file is missing or not UTF-8, the heading is not in it, or no closed
    ```json block follows the heading before the next heading. The message
    says the file is missing, or names the heading or the decoding error, and
    not the file; the check that reads the heading reports it as one failure
    and names the file as the examples map does, not by its path on disk."""


def extract_block(md_path: pathlib.Path, heading: str) -> str:
    """The text of the first ```json block between the heading and the next
    heading. Raises NoExample when the file is missing (a directory in its
    place is not the file) or not UTF-8, or there is no such heading or
    block."""
    if not md_path.is_file():
        raise NoExample("missing")
    try:
        lines = md_path.read_text(encoding="utf-8").splitlines()
    except UnicodeDecodeError as exc:
        raise NoExample(f"not UTF-8: {exc}") from None
    try:
        start = next(i for i, line in enumerate(lines) if line.strip() == heading)
    except StopIteration:
        raise NoExample(f"heading {heading!r} not found") from None
    in_block = False
    block: list[str] = []
    for line in lines[start + 1:]:
        if not in_block and line.strip() == "```json":
            in_block = True
            continue
        if in_block:
            if line.strip() == "```":
                return "\n".join(block)
            block.append(line)
        elif line.startswith("#") and not block:
            raise NoExample(f"no ```json block between {heading!r} and the next heading")
    if in_block:
        raise NoExample(f"unterminated ```json block after {heading!r}")
    raise NoExample(f"no ```json block after {heading!r}")


# Schemas the checks read by name; the examples map names the others.
SCHEMAS_READ_BY_NAME = (
    "schemas/discovery-v1.schema.json",
    "schemas/revocation-list-v1.schema.json",
    "schemas/trust-proof-v1.schema.json",
)


def is_entry_list(entries) -> bool:
    """The examples map is a list of objects, each with string `file` and
    `schema` members. `heading` may be left out; when present it is a string."""
    return isinstance(entries, list) and all(
        isinstance(entry, dict)
        and all(isinstance(entry.get(key), str) for key in ("file", "schema"))
        and isinstance(entry.get("heading", ""), str)
        for entry in entries
    )


def main() -> int:
    failures = 0

    # A directory whose name ends in .schema.json is not listed; a link whose
    # target is not there is, and is one line here.
    schema_files = listed_files(ROOT / "schemas", "*.schema.json")
    if not schema_files:
        print("error: no schemas/*.schema.json found")
        return 1
    unusable = 0
    schemas = {}
    for sf in schema_files:
        name = sf.relative_to(ROOT).as_posix()
        try:
            schema = json.loads(sf.read_text(encoding="utf-8"))
        except ValueError as exc:
            print(f"schema INVALID {name}: not JSON: {exc}")
            unusable += 1
            continue
        except OSError as exc:
            print(f"schema INVALID {name}: cannot be read: {exc.strerror}")
            unusable += 1
            continue
        if not isinstance(schema, dict):
            print(f"schema INVALID {name}: not a JSON object")
            unusable += 1
            continue
        try:
            Draft202012Validator.check_schema(schema)
        except Exception as exc:  # noqa: BLE001 - report and fail
            # The first line of a SchemaError; the rest repeats the metaschema.
            print(f"schema INVALID {name}: {getattr(exc, 'message', exc)}")
            unusable += 1
            continue
        print(f"schema OK      {name}")
        schemas[name] = schema
    listed = {sf.relative_to(ROOT).as_posix() for sf in schema_files}
    for name in SCHEMAS_READ_BY_NAME:
        # A listed schema has its line above; a directory in its place is not one.
        if name not in listed:
            print(f"schema FAIL    {name}: missing")
            unusable += 1

    # Without the map, or with a map that lists nothing, no example would be
    # validated and the run would still end as a pass.
    map_path = ROOT / "schemas" / "examples-map.json"
    entries = []
    if not map_path.is_file():
        print("map FAIL       schemas/examples-map.json: missing")
        unusable += 1
    else:
        try:
            entries = json.loads(map_path.read_text(encoding="utf-8"))
        except ValueError as exc:
            print(f"map INVALID    schemas/examples-map.json: not JSON: {exc}")
            unusable += 1
        else:
            if not is_entry_list(entries):
                print(
                    "map INVALID    schemas/examples-map.json: not a list of objects "
                    "with string file and schema members and, if present, a string heading"
                )
                unusable += 1
            elif not entries:
                print("map INVALID    schemas/examples-map.json: lists no example")
                unusable += 1

    documents = {}
    for name in ("ATP-SPEC.md", "README.md"):
        if not (ROOT / name).is_file():
            print(f"document FAIL  {name}: missing")
            unusable += 1
            continue
        try:
            documents[name] = (ROOT / name).read_text(encoding="utf-8")
        except ValueError as exc:
            print(f"document FAIL  {name}: not UTF-8: {exc}")
            unusable += 1
    if unusable:
        # Each check below reads the schemas, the map or one of the two documents.
        print(f"\n{unusable} failure(s); the checks that read these files did not run")
        return 1
    spec, readme = documents["ATP-SPEC.md"], documents["README.md"]

    reason_errors = revocation_reason_errors()
    if reason_errors:
        print("reasons FAIL   schemas/revocation-list-v1.schema.json vs Section 8.1.1")
        for err in reason_errors:
            print(f"    {err}")
        failures += 1
    else:
        print("reasons OK     schemas/revocation-list-v1.schema.json vs Section 8.1.1")

    index_errors = revocation_index_errors()
    if index_errors:
        print("index FAIL     schemas/revocation-list-v1.schema.json vs Section 8.1")
        for err in index_errors:
            print(f"    {err}")
        failures += 1
    else:
        print("index OK       schemas/revocation-list-v1.schema.json vs Section 8.1")

    try:
        cosignature_errors = sigstore_cosignature_errors()
    except SourceUnusable as exc:
        cosignature_errors = [str(exc)]
        if any(
            entry["file"] == "ATP-SPEC.md" and entry.get("heading") == SIGSTORE_HEADING
            for entry in entries
        ):
            # The examples map reads and validates the block, so it fails there, once.
            print(
                "cosign SKIP    schemas/trust-proof-v1.schema.json vs Section 4.3.1: "
                f"not compared, {exc}"
            )
            cosignature_errors = None
    if cosignature_errors:
        print("cosign FAIL    schemas/trust-proof-v1.schema.json vs Section 4.3.1")
        for err in cosignature_errors:
            print(f"    {err}")
        failures += 1
    elif cosignature_errors is not None:
        print("cosign OK      schemas/trust-proof-v1.schema.json vs Section 4.3.1")

    try:
        level3_errors = two_authority_check(spec)
    except SourceUnusable as exc:
        level3_errors = [str(exc)]
        if any(
            entry["file"] == "ATP-SPEC.md" and entry.get("heading") == TWO_AUTHORITY_HEADING
            for entry in entries
        ):
            # The examples map reads and validates the block, so it fails there, once.
            print(
                "level3 SKIP    ATP-SPEC.md Section 4.4.1 vs Section 4.4 steps 3, 4 and 7: "
                f"not compared, {exc}"
            )
            level3_errors = None
    if level3_errors:
        print("level3 FAIL    ATP-SPEC.md Section 4.4.1 vs Section 4.4 steps 3, 4 and 7")
        for err in level3_errors:
            print(f"    {err}")
        failures += 1
    elif level3_errors is not None:
        print("level3 OK      ATP-SPEC.md Section 4.4.1 vs Section 4.4 steps 3, 4 and 7")

    try:
        key_set_errors = key_set_proof_check()
    except ExampleUnusable as exc:
        key_set_errors = [str(exc)]
        if any(
            entry["file"] == "ATP-SPEC.md" and entry.get("heading") == exc.heading
            for entry in entries
        ):
            # The examples map reads and checks the block, so it fails there, once.
            print(
                "keyset SKIP    ATP-SPEC.md Section 4.4.2 vs the Section 7.1.1 issuer key set: "
                f"not compared, {exc}"
            )
            key_set_errors = None
    if key_set_errors:
        print("keyset FAIL    ATP-SPEC.md Section 4.4.2 vs the Section 7.1.1 issuer key set")
        for err in key_set_errors:
            print(f"    {err}")
        failures += 1
    elif key_set_errors is not None:
        print("keyset OK      ATP-SPEC.md Section 4.4.2 vs the Section 7.1.1 issuer key set")

    timestamp_errors = signed_timestamp_errors(spec)
    if timestamp_errors:
        print("timestamp FAIL ATP-SPEC.md Section 4.3 served vs signed timestamps")
        for err in timestamp_errors:
            print(f"    {err}")
        failures += 1
    else:
        print("timestamp OK   ATP-SPEC.md Section 4.3 served vs signed timestamps")

    threat_errors = threat_model_errors(spec)
    if threat_errors:
        print("threats FAIL   ATP-SPEC.md Section 10.1 defenses vs the spec's sections")
        for err in threat_errors:
            print(f"    {err}")
        failures += 1
    else:
        print("threats OK     ATP-SPEC.md Section 10.1 defenses vs the spec's sections")

    transport_errors = discovery_transport_errors(spec)
    if transport_errors:
        print("transport FAIL ATP-SPEC.md transport claims vs the Section 7.1 rule and maximum age")
        for err in transport_errors:
            print(f"    {err}")
        failures += 1
    else:
        print("transport OK   ATP-SPEC.md transport claims vs the Section 7.1 rule and maximum age")

    comparison_errors = identifier_comparison_errors(spec)
    if comparison_errors:
        print("compare FAIL   ATP-SPEC.md identifier comparison vs did:opena2a Section 3.1.1")
        for err in comparison_errors:
            print(f"    {err}")
        failures += 1
    else:
        print("compare OK     ATP-SPEC.md identifier comparison vs did:opena2a Section 3.1.1")

    discovery_errors = discovery_path_errors(readme)
    if discovery_errors:
        print("discovery FAIL README.md vs Section 7.1")
        for err in discovery_errors:
            print(f"    {err}")
        failures += 1
    else:
        print("discovery OK   README.md vs Section 7.1")

    signing_errors = readme_signing_errors(readme)
    if signing_errors:
        print("signing FAIL   README.md vs Section 4.3")
        for err in signing_errors:
            print(f"    {err}")
        failures += 1
    else:
        print("signing OK     README.md vs Section 4.3")

    example_path = ROOT / "examples" / "atx-example.json"
    atx_errors = atx_status_errors(
        spec,
        readme,
        example_path.read_bytes() if example_path.is_file() else None,
        (ROOT / "schemas" / "trust-proof-v1.schema.json").read_text(encoding="utf-8"),
    )
    if atx_errors:
        print("atx FAIL       README.md, example and schema vs Section 4.6")
        for err in atx_errors:
            print(f"    {err}")
        failures += 1
    else:
        print("atx OK         README.md, example and schema vs Section 4.6")

    coverage_errors = fixture_coverage_errors(
        spec,
        readme,
        (ROOT / "schemas" / "revocation-list-v1.schema.json").read_text(encoding="utf-8"),
    )
    if coverage_errors:
        print("fixtures FAIL  Section 2.1, README.md and revocation schema vs Section 8.1.1")
        for err in coverage_errors:
            print(f"    {err}")
        failures += 1
    else:
        print("fixtures OK    Section 2.1, README.md and revocation schema vs Section 8.1.1")

    reference_errors = (
        unpublished_link_errors(readme, "README.md")
        + unpublished_link_errors(spec, "ATP-SPEC.md")
        + reference_endpoint_errors(spec)
    )
    if reference_errors:
        print("reference FAIL README.md and ATP-SPEC.md vs Appendix A")
        for err in reference_errors:
            print(f"    {err}")
        failures += 1
    else:
        print("reference OK   README.md and ATP-SPEC.md vs Appendix A")

    claim_errors = example_claim_errors(spec) + media_type_errors(spec)
    if claim_errors:
        print("claims FAIL    ATP-SPEC.md example claims and Section 11 vs the specification")
        for err in claim_errors:
            print(f"    {err}")
        failures += 1
    else:
        print("claims OK      ATP-SPEC.md example claims and Section 11 vs the specification")

    version_errors = readme_spec_version_errors(readme, spec)
    if version_errors:
        print("version FAIL   README.md vs ATP-SPEC.md header")
        for err in version_errors:
            print(f"    {err}")
        failures += 1
    else:
        print("version OK     README.md vs ATP-SPEC.md header")

    # A docs/*.md file that cannot be read holds no link this check can read:
    # it is named as not compared and is not a failure of this check.
    anchors = heading_anchors(spec)
    link_errors = []
    for doc in spec_link_documents():
        name = doc.relative_to(ROOT).as_posix()
        try:
            text = doc.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            print(f"links SKIP     {name}: not compared, not UTF-8: {exc}")
        except OSError as exc:
            # A link whose target is not there: the error, not a path on disk.
            print(f"links SKIP     {name}: not compared, cannot be read: {exc.strerror}")
        else:
            link_errors += spec_link_errors(name, text, anchors)
    if link_errors:
        print("links FAIL     docs/*.md links vs ATP-SPEC.md headings")
        for err in link_errors:
            print(f"    {err}")
        failures += 1
    else:
        print("links OK       docs/*.md links vs ATP-SPEC.md headings")

    wording_errors = capability_wording_errors("ATP-SPEC.md", spec)
    wording_errors += capability_wording_errors("README.md", readme)
    for doc in spec_link_documents():
        name = doc.relative_to(ROOT).as_posix()
        try:
            text = doc.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            print(f"wording SKIP   {name}: not compared, not UTF-8: {exc}")
        except OSError as exc:
            # A link whose target is not there: the error, not a path on disk.
            print(f"wording SKIP   {name}: not compared, cannot be read: {exc.strerror}")
        else:
            wording_errors += capability_wording_errors(name, text)
    if wording_errors:
        print("wording FAIL   ATP-SPEC.md, README.md and docs/*.md vs Section 4.6 capabilities")
        for err in wording_errors:
            print(f"    {err}")
        failures += 1
    else:
        print("wording OK     ATP-SPEC.md, README.md and docs/*.md vs Section 4.6 capabilities")

    for doc in ("README.md", "ATP-SPEC.md"):
        federation_errors = federation_claim_errors(documents[doc], doc)
        if federation_errors:
            print(f"federation FAIL {doc} vs Section 6")
            for err in federation_errors:
                print(f"    {err}")
            failures += 1
        else:
            print(f"federation OK  {doc} vs Section 6")

    card_errors = []
    for doc in agent_card_documents():
        name = doc.relative_to(ROOT).as_posix()
        try:
            card_errors += agent_card_path_errors(name, doc.read_text(encoding="utf-8"))
        except UnicodeDecodeError as exc:
            card_errors.append(f"{name}: not UTF-8: {exc}")
        except OSError as exc:
            # A link whose target is not there: the error, not a path on disk.
            card_errors.append(f"{name}: cannot be read: {exc.strerror}")
    if card_errors:
        print("card FAIL      ATP-SPEC.md, README.md, examples/*.md vs the A2A agent card path")
        for err in card_errors:
            print(f"    {err}")
        failures += 1
    else:
        print("card OK        ATP-SPEC.md, README.md, examples/*.md vs the A2A agent card path")

    # A file in examples/ that another check reports when it cannot be read is
    # that check's failure, once; this check names it as not compared.
    did_errors, not_compared = repository_did_errors(entries)
    for line in not_compared:
        print(f"dids SKIP      {line}")
    if did_errors:
        print("dids FAIL      ATP-SPEC.md, README.md, docs/ and examples/ vs Section 3.1")
        for err in did_errors:
            print(f"    {err}")
        failures += 1
    else:
        print("dids OK        ATP-SPEC.md, README.md, docs/ and examples/ vs Section 3.1")

    # An entry whose schema is not one checked above, or whose heading is in a
    # file that is not there, is one failure and is not validated.
    usable_entries = []
    for entry in entries:
        heading = entry.get("heading")
        if entry["schema"] not in schemas:
            missing = entry["schema"]
        elif heading is not None and not (ROOT / entry["file"]).is_file():
            missing = entry["file"]
        else:
            usable_entries.append(entry)
            continue
        label = entry["file"] if heading is None else f"{entry['file']} @ {heading!r}"
        print(f"example FAIL   {label}: {missing} not found")
        failures += 1
    entries = usable_entries
    for entry in entries:
        source = ROOT / entry["file"]
        schema_path = ROOT / entry["schema"]
        heading = entry.get("heading")
        if heading is None:
            label = entry["file"]
            if not source.is_file():
                print(f"example FAIL   {label} vs {entry['schema']}")
                print(f"    {label}: missing; schemas/examples-map.json maps it to {entry['schema']}")
                failures += 1
                continue
            try:
                raw = source.read_text(encoding="utf-8")
            except UnicodeDecodeError as exc:
                print(f"example FAIL   {label}: not UTF-8: {exc}")
                failures += 1
                continue
        else:
            label = f"{entry['file']} @ {heading!r}"
            try:
                raw = extract_block(source, heading)
            except NoExample as exc:
                print(f"example FAIL   {entry['file']}: {exc}")
                failures += 1
                continue
        try:
            instance = json.loads(raw)
        except json.JSONDecodeError as exc:
            print(f"example INVALID JSON  {label}: {exc}")
            failures += 1
            continue
        validator = Draft202012Validator(
            json.loads(schema_path.read_text(encoding="utf-8")), registry=local_registry()
        )
        errors = [
            f"{err.json_path}: {err.message}"
            for err in sorted(validator.iter_errors(instance), key=lambda e: e.json_path)
        ]
        if not errors and entry["schema"] in SEMANTIC_CHECKS:
            try:
                errors = [f"$: {msg}" for msg in SEMANTIC_CHECKS[entry["schema"]](instance)]
            except SourceUnusable as exc:
                print(f"example SKIP   {label}: not compared, {exc}")
                continue
        if errors:
            print(f"example FAIL   {label} vs {entry['schema']}")
            for err in errors:
                print(f"    {err}")
            failures += 1
        else:
            print(f"example OK     {label}")

    if failures:
        print(f"\n{failures} failure(s)")
        return 1
    print("\nall schemas and mapped examples valid")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Client for the Agent Trust Protocol (ATP-SPEC.md in this repository).

AtpClient fetches a trust authority's discovery document (Section 7.1), its
trust proofs (Section 4.5), a page of its revocations (Section 8.1) and a
batch answer for several agents (Section 7.2). The verify functions make no
network call: they
check a trust proof (Section 4.4 steps 1 to 5, except the issuer key set count
of step 4, and step 7 when given the second authorities the verifier knows), a
discovery document (Section 7.1), a signed tree head (Section 5.6), an
inclusion proof (Section 5.4), a consistency proof (Section 5.5) and a
revocation response (Section 8.1). Each returns a VerifyResult; a rejected
input carries one of CATEGORIES and a reason that names the member or the step
that failed. verify_trust_proof, given a revocation response, also rejects a
proof whose agent an entry of the response revokes, by the entry's agentDid.
The client does not count an issuer key set (Section 7.1.1), so
verify_discovery, and AtpClient.verify with it, refuse a discovery document
that declares one. AtpClient.verify also reads a discovery document and a
proof in the form the reference authority serves, which normalize_discovery
and normalize_trust_proof rewrite in the Section 7.1 and 4.2 forms.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import http.client
import ipaddress
import json
import math
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable, Mapping

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

try:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
except ImportError:  # cryptography releases before 47 have no ML-DSA
    MLDSA65PublicKey = None

__all__ = [
    "CATEGORIES",
    "MAX_BATCH_AGENTS",
    "MAX_DISCOVERY_AGE",
    "MAX_RESPONSE_BYTES",
    "REVOCATION_REASONS",
    "VERDICTS",
    "AtpClient",
    "AtpError",
    "VerifyResult",
    "canonical_string",
    "find_revocation",
    "normalize_discovery",
    "normalize_trust_proof",
    "verify_consistency_proof",
    "verify_discovery",
    "verify_inclusion_proof",
    "verify_revocation_list",
    "verify_signed_tree_head",
    "verify_trust_proof",
]

CATEGORIES = (
    "PARSE_ERROR",
    "EXPIRED",
    "UNTRUSTED_ISSUER",
    "SIGNATURE_INVALID",
    "SEMANTIC_INVALID",
    "PROOF_INVALID",
    "REVOKED",
)
# The Section 8.1.1 codes; an entry with any other reason is processed as "unspecified".
REVOCATION_REASONS = (
    "unspecified",
    "content_hash_violation",
    "security_incident",
    "manual",
    "expiry_reissuance_failed",
)
MAX_BATCH_AGENTS = 100  # Section 7.2
VERDICTS = ("passed", "warning", "blocked", "listed", "verified", "unknown")
KEY_SIZES = {"Ed25519": 32, "ML-DSA-65": 1952}
KEY_STATUSES = ("active", "retired", "revoked")
MAX_VALIDITY_MICROSECONDS = 24 * 3600 * 1_000_000  # Section 10.2
MAX_DISCOVERY_AGE = 3600  # seconds, the maximum age of a copy of the discovery document (Section 7.1)
MAX_RESPONSE_BYTES = 1024 * 1024  # the longest answer body AtpClient reads

_EPOCH = datetime(1970, 1, 1)
_RFC3339 = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]+))?(?:Z|([+-])([0-9]{2}):([0-9]{2}))"
)
_HEX = re.compile(r"(?:[0-9a-fA-F]{2})+")
_BASE64 = re.compile(r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")
_WIRE_HASH = re.compile(r"SHA256:([0-9a-f]{64})")
# What Section 7.1 bars from an endpoints value: "#", whitespace (str.isspace)
# and control characters (Unicode category Cc, U+0000 to U+001F and U+007F to U+009F).
_NOT_IN_ENDPOINT = re.compile(r"[#\s\x00-\x1f\x7f-\x9f]")
# Text a reason shows unchanged: printable ASCII other than a space, a quote and
# a backslash, so it cannot be taken for text in JSON string form, which starts
# with a quote.
_PLAIN = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+")
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# The hosts Section 7.1 allows under an http authority URL.
_LOOPBACK_IPV4 = ipaddress.ip_network("127.0.0.0/8")
_LOOPBACK_IPV6 = ipaddress.ip_address("::1")
_DELTA_SECONDS = re.compile(r"[0-9]+")  # the value of an Age header (RFC 9111 Sections 1.2.2 and 5.1)


@dataclass(frozen=True)
class VerifyResult:
    """valid is True when every check passed. Otherwise category is one of
    CATEGORIES and reason says which member or step failed. Text that reason
    takes from the input, such as a DID, a keyId or a verdict, is unchanged
    when it is printable ASCII without a space, a quote or a backslash, and
    in JSON string form otherwise, so a control character in it is escaped.
    An endpoints member name is written endpoints.name when it is an
    identifier and endpoints["name"] otherwise."""

    valid: bool
    category: str | None = None
    reason: str = ""


class AtpError(Exception):
    """A request to the authority failed, or its answer was not what was asked
    for. status is the HTTP status when the authority answered with one."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class _Reject(Exception):
    def __init__(self, category: str, reason: str) -> None:
        super().__init__(reason)
        self.category = category
        self.reason = reason


def _outcome(check: Callable[[], None]) -> VerifyResult:
    """Runs check, which raises _Reject at the first failure. Any other
    exception (a bad clock, for one) is the caller's error and propagates."""
    try:
        check()
    except _Reject as rejection:
        return VerifyResult(False, rejection.category, rejection.reason)
    return VerifyResult(True)


def _shown(text: str) -> str:
    """text, taken from the input under verification, as a reason shows it:
    unchanged when _PLAIN matches it, otherwise in JSON string form with
    every character outside printable ASCII escaped. Either way the result
    is printable ASCII."""
    return text if _PLAIN.fullmatch(text) else json.dumps(text)


# did:opena2a Section 3.1: a DID as its prefix and resource-type, its
# resource-id, and its fragment with the "#" (empty when there is none). The
# resource-id admits the unreserved characters, ":" and %XX triplets; the
# other parts admit no triplet.
_OPENA2A_DID = re.compile(
    r"(did:opena2a:[a-z][a-z_]*:)((?:[A-Za-z0-9._/@:-]|%[0-9A-Fa-f]{2})+)((?:#[A-Za-z0-9._/@-]+)?)"
)
# The characters a resource-id admits unescaped: the unreserved rule and ":".
_RESOURCE_ID_UNESCAPED = re.compile(r"[A-Za-z0-9._/@:-]+")
_TRIPLET = re.compile(r"%([0-9A-Fa-f]{2})")


def _unescaped_form(did: str) -> str | None:
    """The unescaped form did:opena2a Section 3.1.2 gives did: its resource-id
    with each %XX replaced, once, by the octet it denotes, and the prefix, the
    resource-type and the fragment unchanged. None when did is not a
    did:opena2a DID under Section 3.1, or when a triplet of its resource-id
    decodes to an octet the resource-id does not admit unescaped (a %, a #, a
    space, a control character or an octet above %7F among them), which makes
    the DID invalid."""
    match = _OPENA2A_DID.fullmatch(did)
    if match is None:
        return None
    prefix, resource_id, fragment = match.groups()
    decoded = _TRIPLET.sub(lambda triplet: chr(int(triplet.group(1), 16)), resource_id)
    if not _RESOURCE_ID_UNESCAPED.fullmatch(decoded):
        return None
    return prefix + decoded + fragment


def _refuse_percent_encoded(did: str) -> None:
    """Raise ValueError for a did that holds a %: one that names its
    unescaped form when did:opena2a Section 3.1.2 gives it one
    (_unescaped_form), and one that says the did is not a valid did:opena2a
    DID, and names no form, otherwise. A did that UTF-8 cannot encode is left
    to urllib.parse.quote, which raises UnicodeEncodeError for it."""
    if "%" not in did:
        return
    try:
        did.encode("utf-8")
    except UnicodeEncodeError:
        return
    unescaped = _unescaped_form(did)
    if unescaped is None:
        raise ValueError(
            f"did {_shown(did)} holds a % and is not a valid did:opena2a DID "
            "(did:opena2a Sections 3.1 and 3.1.2), so it has no unescaped form to request"
        )
    raise ValueError(
        f"did {_shown(did)} is percent-encoded; request its unescaped form {_shown(unescaped)} "
        "(did:opena2a Section 3.1.2)"
    )


def _member(parent: str, name: Any) -> str:
    """How a reason names member name of parent: parent.name when name is an
    identifier, otherwise parent["name"] with name in JSON string form."""
    name = name if isinstance(name, str) else str(name)
    return f"{parent}.{name}" if _IDENTIFIER.fullmatch(name) else f"{parent}[{json.dumps(name)}]"


# Wire values


def _instant(value: Any, name: str) -> int:
    """value, an RFC 3339 date-time with an upper-case T and Z, as whole
    microseconds since 1970-01-01T00:00:00Z. Digits of a fraction after the
    sixth are dropped. A date that does not exist, an hour above 23, a second
    of 60 and a UTC time outside the years 1 to 9999 are refused."""
    match = _RFC3339.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise _Reject("PARSE_ERROR", f"{name} is not an RFC 3339 date-time")
    offset = timedelta(0)
    if match.group(8):
        offset_hour, offset_minute = int(match.group(9)), int(match.group(10))
        if offset_hour > 23 or offset_minute > 59:
            raise _Reject("PARSE_ERROR", f"{name} has a UTC offset out of range")
        offset = timedelta(hours=offset_hour, minutes=offset_minute)
        if match.group(8) == "-":
            offset = -offset
    try:
        moment = datetime(*(int(group) for group in match.group(1, 2, 3, 4, 5, 6))) - offset
    except (ValueError, OverflowError):
        raise _Reject("PARSE_ERROR", f"{name} is not a valid date-time in the years 1 to 9999") from None
    fraction = int((match.group(7) or "")[:6].ljust(6, "0"))
    return (moment - _EPOCH) // timedelta(microseconds=1) + fraction


def _canonical_time(instant: int) -> str:
    """Section 4.3: the instant in UTC to the whole second, its fraction
    dropped, written YYYY-MM-DDTHH:MM:SSZ."""
    moment = _EPOCH + timedelta(seconds=instant // 1_000_000)
    return (
        f"{moment.year:04d}-{moment.month:02d}-{moment.day:02d}"
        f"T{moment.hour:02d}:{moment.minute:02d}:{moment.second:02d}Z"
    )


def _clock(now: datetime | str | None) -> int:
    if now is None:
        now = datetime.now(timezone.utc)
    if isinstance(now, str):
        try:
            return _instant(now, "now")
        except _Reject as rejection:
            raise ValueError(rejection.reason) from None
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise ValueError("now must be a timezone-aware datetime or an RFC 3339 string")
    return (now.astimezone(timezone.utc).replace(tzinfo=None) - _EPOCH) // timedelta(microseconds=1)


def _integer(value: Any, name: str, minimum: int | None = None) -> int:
    """A JSON integer. As in JSON Schema, a number with a zero fraction (4.0)
    is the integer it equals; true and false are not integers."""
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if type(value) is not int or (minimum is not None and value < minimum):
        bound = "" if minimum is None else f" of at least {minimum}"
        raise _Reject("PARSE_ERROR", f"{name} is missing or not an integer{bound}")
    return value


def _base64(value: Any, name: str, category: str) -> bytes:
    if not isinstance(value, str) or not value or _BASE64.fullmatch(value) is None:
        raise _Reject(category, f"{name} is not base64")
    return base64.b64decode(value)


def _wire_hash(value: Any, name: str) -> bytes:
    match = _WIRE_HASH.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise _Reject("PARSE_ERROR", f"{name} is not SHA256: and 64 lowercase hex digits")
    return bytes.fromhex(match.group(1))


def _hash_list(value: Any, name: str) -> list[bytes]:
    if not isinstance(value, list):
        raise _Reject("PARSE_ERROR", f"{name} is missing or not an array")
    return [_wire_hash(item, f"{name}[{index}]") for index, item in enumerate(value)]


def _trusted(trusted_issuers: str | Iterable[str]) -> set[str]:
    return {trusted_issuers} if isinstance(trusted_issuers, str) else set(trusted_issuers)


# Keys and signatures


def _key_bytes(keys: list[Any], key_id: str, algorithm: str) -> bytes | None:
    """Section 4.4 step 3: the raw public key keyId resolves to among keys (an
    entry with that keyId and algorithm, a hex key of the algorithm's size and
    a status other than revoked), or None."""
    for entry in keys:
        if (
            isinstance(entry, dict)
            and entry.get("keyId") == key_id
            and entry.get("algorithm") == algorithm
            and entry.get("status") != "revoked"
        ):
            raw = entry.get("publicKeyHex")
            if isinstance(raw, str) and len(raw) == 2 * KEY_SIZES[algorithm] and _HEX.fullmatch(raw):
                return bytes.fromhex(raw)
    return None


def _public_keys(keys: Iterable[Any]) -> set[bytes]:
    """The raw public keys of keys, whatever their algorithm and status, to
    tell whether two authorities share one (Section 4.4 step 7)."""
    found = set()
    for entry in keys:
        raw = entry.get("publicKeyHex") if isinstance(entry, dict) else None
        if isinstance(raw, str) and _HEX.fullmatch(raw):
            found.add(bytes.fromhex(raw))
    return found


def _signature_valid(algorithm: str, public: bytes, signature: bytes, message: bytes) -> bool:
    try:
        if algorithm == "Ed25519":
            Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
        elif MLDSA65PublicKey is None:
            raise UnsupportedAlgorithm("ML-DSA-65")
        else:
            MLDSA65PublicKey.from_public_bytes(public).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    except UnsupportedAlgorithm:
        raise _Reject(
            "SIGNATURE_INVALID",
            "this installation cannot verify ML-DSA-65 signatures: "
            "it needs cryptography 48 or later with OpenSSL 3.5 or later",
        ) from None
    return True


# Trust proofs (Sections 4.3 and 4.4)


@dataclass(frozen=True)
class _Proof:
    """The seven members of a trust proof that the canonical string covers."""

    did: str
    level: int
    score: float
    verdict: str
    issued: int
    expires: int
    issuer: str

    def canonical(self) -> str:
        # %.6f rounds the exact binary value, a tie to even, as Go and C do.
        return "|".join(
            (
                self.did,
                str(self.level),
                f"{self.score:.6f}",
                self.verdict,
                _canonical_time(self.issued),
                _canonical_time(self.expires),
                self.issuer,
            )
        )


def _text(proof: dict[str, Any], name: str) -> str:
    """A string member that enters the canonical string. json.loads reads the
    escape \\ud800 as a lone surrogate, which UTF-8 cannot encode, so a member
    that holds one has no canonical bytes for a signature to cover."""
    value = proof.get(name)
    if not isinstance(value, str):
        raise _Reject("PARSE_ERROR", f"{name} is missing or not a string")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise _Reject("PARSE_ERROR", f"{name} holds a lone surrogate, which UTF-8 cannot encode") from None
    return value


def _parse_proof(proof: Any) -> _Proof:
    if not isinstance(proof, dict):
        raise _Reject("PARSE_ERROR", "the trust proof is not a JSON object")
    did = _text(proof, "did")
    verdict = _text(proof, "verdict")
    issuer = _text(proof, "issuerDid")
    level = _integer(proof.get("trustLevel"), "trustLevel")
    score = proof.get("trustScore")
    if type(score) not in (int, float):
        raise _Reject("PARSE_ERROR", "trustScore is missing or not a number")
    try:
        score = float(score)
    except OverflowError:
        score = math.inf
    if not math.isfinite(score):
        raise _Reject("PARSE_ERROR", "trustScore is not a finite number")
    issued = _instant(proof.get("issuedAt"), "issuedAt")
    expires = _instant(proof.get("expiresAt"), "expiresAt")
    return _Proof(did, level, score, verdict, issued, expires, issuer)


def _signature_entries(proof: dict[str, Any]) -> list[dict[str, Any]]:
    signatures = proof.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        raise _Reject("PARSE_ERROR", "signatures is missing or empty")
    for index, entry in enumerate(signatures):
        if not (
            isinstance(entry, dict)
            and isinstance(entry.get("keyId"), str)
            and isinstance(entry.get("algorithm"), str)
        ):
            raise _Reject("PARSE_ERROR", f"signatures[{index}] has no keyId and algorithm strings")
    return signatures


def canonical_string(proof: dict[str, Any]) -> str:
    """The Section 4.3 canonical string of a trust proof: the bytes, encoded
    as UTF-8, that its signatures cover. Reads did, trustLevel, trustScore,
    verdict, issuedAt, expiresAt and issuerDid, and raises ValueError when one
    of them cannot be read."""
    try:
        return _parse_proof(proof).canonical()
    except _Reject as rejection:
        raise ValueError(rejection.reason) from None


def verify_trust_proof(
    proof: Any,
    keys: Iterable[Any],
    trusted_issuers: str | Iterable[str],
    *,
    now: datetime | str | None = None,
    second_authorities: Mapping[str, Iterable[Any]] | None = None,
    revocations: Any = None,
) -> VerifyResult:
    """Section 4.4 steps 1 to 5, offline, in order: expiry, issuer, key lookup,
    signatures, semantic validation; then step 7 when second_authorities is
    given. keys are Section 7.1 publicKeys entries (keyId, algorithm,
    publicKeyHex, optional status) and trusted_issuers the issuer DIDs the
    verifier trusts; now (default: the current time) is the clock for step 1.
    Step 6, the transparency log, is verify_inclusion_proof.

    second_authorities, for a conformance Level 3 verifier, maps the DID of
    each authority the verifier knows as a second authority to that
    authority's publicKeys entries. A signature whose keyId names one of those
    DIDs, other than issuerDid, resolves only among that authority's entries.
    Step 7 then rejects a proof at trust level 3 or 4 with SIGNATURE_INVALID
    unless an Ed25519 signature verified under a key of one of them that
    shares no public key with the entries of keys whose keyId names
    issuerDid. Without second_authorities, step 7 is not checked.

    revocations is a Section 8.1 revocation response as the authority sent it
    (revocations[] and nextSince), such as AtpClient.get_revocations returns.
    A proof that passes the steps above is then rejected with REVOKED when an
    entry's agentDid is the proof's did (find_revocation), whether or not the
    entry carries a transparencyLogIndex and whatever its reason holds, and
    with PARSE_ERROR when verify_revocation_list rejects the response, so a
    response the verifier cannot read keeps no agent trusted. Without
    revocations, revocation is not checked.

    A Sigstore co-signature (Section 4.3.1) is not verified, so step 4 rejects
    a proof that carries one. The issuer key set count of step 4 (Section
    7.1.1) is not applied: pass only the keys of an authority whose discovery
    document carries no issuerKeySet, which verify_discovery checks. Raises
    ValueError for a now that is not a timezone-aware datetime or an RFC 3339
    string."""
    clock = _clock(now)
    second = None
    if second_authorities is not None:
        second = {did: list(entries) for did, entries in second_authorities.items()}
    key_list, trusted = list(keys), _trusted(trusted_issuers)

    def check() -> None:
        _check_trust_proof(proof, key_list, trusted, clock, second)
        if revocations is not None:
            _check_not_revoked(proof["did"], revocations)

    return _outcome(check)


def _check_trust_proof(
    proof: Any, keys: list[Any], trusted: set[str], clock: int, second: dict[str, list[Any]] | None
) -> None:
    parsed = _parse_proof(proof)
    signatures = _signature_entries(proof)
    if proof.get("transparencyLogIndex") is not None:
        _integer(proof["transparencyLogIndex"], "transparencyLogIndex", minimum=0)

    if parsed.expires <= clock:
        raise _Reject("EXPIRED", f"the trust proof expired at {_shown(proof['expiresAt'])}")

    if parsed.issuer not in trusted:
        raise _Reject("UNTRUSTED_ISSUER", f"issuerDid {_shown(parsed.issuer)} is not a trusted issuer")

    resolved = []
    for index, entry in enumerate(signatures):
        algorithm = entry["algorithm"]
        if algorithm == "Sigstore":
            raise _Reject(
                "SIGNATURE_INVALID",
                f"signatures[{index}] is a Sigstore co-signature (Section 4.3.1), which this client does not verify",
            )
        if algorithm not in KEY_SIZES:
            raise _Reject(
                "SIGNATURE_INVALID", f"signatures[{index}] has algorithm {_shown(algorithm)}, not Ed25519 or ML-DSA-65"
            )
        # A second authority's keys come from the verifier, never from the
        # issuer, so a keyId naming one resolves among its keys alone (step 7).
        key_did = entry["keyId"].partition("#")[0]
        authority = key_did if second is not None and key_did in second and key_did != parsed.issuer else None
        public = _key_bytes(keys if authority is None else second[authority], entry["keyId"], algorithm)
        if public is None:
            raise _Reject(
                "SIGNATURE_INVALID",
                f"signatures[{index}] keyId {_shown(entry['keyId'])} does not resolve to a non-revoked {algorithm} key",
            )
        resolved.append((index, entry, public, authority))

    message = parsed.canonical().encode("utf-8")
    issuer_signed = False
    second_signers = set()
    for index, entry, public, authority in resolved:
        signature = _base64(entry.get("value"), f"signatures[{index}].value", "SIGNATURE_INVALID")
        if not _signature_valid(entry["algorithm"], public, signature, message):
            raise _Reject(
                "SIGNATURE_INVALID", f"the {entry['algorithm']} signature of {_shown(entry['keyId'])} did not verify"
            )
        key_did, _, fragment = entry["keyId"].partition("#")
        if entry["algorithm"] == "Ed25519" and fragment and key_did == parsed.issuer:
            issuer_signed = True
        elif entry["algorithm"] == "Ed25519" and fragment and authority is not None:
            second_signers.add(authority)
    if not issuer_signed:
        raise _Reject("SIGNATURE_INVALID", f"no Ed25519 signature by a key of {_shown(parsed.issuer)} verified")

    if not 0 <= parsed.level <= 4:
        raise _Reject("SEMANTIC_INVALID", f"trustLevel {parsed.level} is outside 0 to 4")
    if not 0.0 <= parsed.score <= 1.0:
        raise _Reject("SEMANTIC_INVALID", f"trustScore {parsed.score} is outside 0.0 to 1.0")
    if parsed.verdict not in VERDICTS:
        raise _Reject("SEMANTIC_INVALID", f"verdict {_shown(parsed.verdict)} is not one of {', '.join(VERDICTS)}")
    if parsed.issued >= parsed.expires:
        raise _Reject("SEMANTIC_INVALID", "issuedAt is not before expiresAt")
    if parsed.expires - parsed.issued > MAX_VALIDITY_MICROSECONDS:
        raise _Reject("SEMANTIC_INVALID", "the validity window from issuedAt to expiresAt is longer than 24 hours")

    if second is None or parsed.level < 3:
        return
    if not second_signers:
        raise _Reject(
            "SIGNATURE_INVALID",
            f"no Ed25519 signature by a second authority verified (step 7): trustLevel {parsed.level} "
            f"needs one by an authority of second_authorities other than {_shown(parsed.issuer)}",
        )
    # Two authorities are distinct only when no public key is a key of both.
    issuer_keys = _public_keys(
        entry
        for entry in keys
        if isinstance(entry, dict)
        and isinstance(entry.get("keyId"), str)
        and entry["keyId"].partition("#")[0] == parsed.issuer
    )
    sharing = sorted(did for did in second_signers if _public_keys(second[did]) & issuer_keys)
    if len(sharing) == len(second_signers):
        issuer = _shown(parsed.issuer)
        detail = "; ".join(f"{_shown(did)} shares a public key with {issuer}" for did in sharing)
        raise _Reject("SIGNATURE_INVALID", f"no second authority distinct from {issuer} signed (step 7): {detail}")


# Discovery (Section 7.1)


def verify_discovery(discovery: Any, trusted_issuers: str | Iterable[str] | None = None) -> VerifyResult:
    """Section 7.1: the members a verifier reads from a discovery document,
    each endpoints value a path that starts with "/" and holds no "#",
    whitespace or control character, and each publicKeys entry a hex key of
    its algorithm's size. With trusted_issuers, authorityDid must be one of
    them. A document that carries issuerKeySet is refused with
    SIGNATURE_INVALID: this client does not count an issuer key set (Section
    7.1.1), which Section 4.4 step 4 requires."""
    trusted = None if trusted_issuers is None else _trusted(trusted_issuers)
    return _outcome(lambda: _check_discovery(discovery, trusted))


def _check_discovery(discovery: Any, trusted: set[str] | None) -> None:
    if not isinstance(discovery, dict):
        raise _Reject("PARSE_ERROR", "the discovery document is not a JSON object")
    authority = discovery.get("authorityDid")
    if not isinstance(authority, str) or not authority.startswith("did:"):
        raise _Reject("PARSE_ERROR", "authorityDid is missing or not a DID")
    if discovery.get("version") != "1.0":
        raise _Reject("PARSE_ERROR", "version is not 1.0")
    if discovery.get("conformanceLevel") is not None:
        if _integer(discovery["conformanceLevel"], "conformanceLevel") not in (1, 2, 3):
            raise _Reject("PARSE_ERROR", "conformanceLevel is not 1, 2 or 3")
    endpoints = discovery.get("endpoints")
    if not isinstance(endpoints, dict) or not endpoints:
        raise _Reject("PARSE_ERROR", "endpoints is missing, empty or not a JSON object")
    for name, path in endpoints.items():
        member = _member("endpoints", name)
        # A client appends the value to the authority URL (Section 7.1).
        if not isinstance(path, str):
            raise _Reject("PARSE_ERROR", f"{member} is not a string")
        if not path.startswith("/"):
            raise _Reject("PARSE_ERROR", f"{member} does not start with /")
        if _NOT_IN_ENDPOINT.search(path):
            raise _Reject("PARSE_ERROR", f"{member} holds #, whitespace or a control character")
    keys = discovery.get("publicKeys")
    if not isinstance(keys, list) or not keys:
        raise _Reject("PARSE_ERROR", "publicKeys is missing or empty")
    for index, key in enumerate(keys):
        name = f"publicKeys[{index}]"
        if not isinstance(key, dict):
            raise _Reject("PARSE_ERROR", f"{name} is not a JSON object")
        key_id = key.get("keyId")
        if not isinstance(key_id, str) or not key_id.startswith("did:") or "#" not in key_id:
            raise _Reject("PARSE_ERROR", f"{name}.keyId is not a DID with a fragment")
        algorithm = key.get("algorithm")
        # A JSON array or object cannot be looked up in KEY_SIZES, a dict.
        if not isinstance(algorithm, str) or algorithm not in KEY_SIZES:
            raise _Reject("PARSE_ERROR", f"{name}.algorithm is not Ed25519 or ML-DSA-65")
        raw = key.get("publicKeyHex")
        if not isinstance(raw, str) or len(raw) != 2 * KEY_SIZES[algorithm] or not _HEX.fullmatch(raw):
            raise _Reject("PARSE_ERROR", f"{name}.publicKeyHex is not a {KEY_SIZES[algorithm]}-byte key in hex")
        if key.get("status") not in KEY_STATUSES:
            raise _Reject("PARSE_ERROR", f"{name}.status is not active, retired or revoked")
        _instant(key.get("validFrom"), f"{name}.validFrom")
    if trusted is not None and authority not in trusted:
        raise _Reject("UNTRUSTED_ISSUER", f"authorityDid {_shown(authority)} is not a trusted issuer")
    # Section 4.4 step 4 requires a proof to meet a declared set, and no proof
    # meets a set that breaks Section 7.1.1; not counting sets, the client
    # refuses every one, whatever it holds.
    if "issuerKeySet" in discovery:
        raise _Reject(
            "SIGNATURE_INVALID",
            "issuerKeySet: this client does not count an issuer key set (Section 7.1.1), "
            "so it verifies no proof of an authority that declares one",
        )


# The form the reference authority serves


_SERVED_ALGORITHMS = {"ed25519": "Ed25519"}
_SERVED_STATUSES = {"signing": "active"}


def _hex_of_base64(value: Any) -> str | None:
    """The lowercase hex of the bytes a base64 string holds, or None."""
    if not isinstance(value, str) or _BASE64.fullmatch(value) is None:
        return None
    return base64.b64decode(value).hex()


def _served_key(entry: Any) -> bool:
    """Whether a publicKeys entry is in the form the reference authority
    serves: key material in publicKey, and no publicKeyHex."""
    return isinstance(entry, dict) and "publicKey" in entry and "publicKeyHex" not in entry


def normalize_discovery(discovery: Any) -> Any:
    """The discovery document with each publicKeys entry that is in the form
    the reference authority serves rewritten in the Section 7.1 form; any other
    document is returned as it is.

    The served entry holds an Ed25519 key in base64 as publicKey, under keyId,
    and may hold an ML-DSA-65 key in base64 as pqcPublicKey, under pqcKeyId,
    with one status and one createdAt for both. It becomes one Section 7.1
    entry per key: publicKeyHex is the key in lowercase hex, status "signing"
    is "active", and validFrom is createdAt. Nothing is added that the entry
    does not hold, so verify_discovery still refuses an entry without a keyId
    or with a key of the wrong size."""
    keys = discovery.get("publicKeys") if isinstance(discovery, dict) else None
    if not isinstance(keys, list) or not any(_served_key(entry) for entry in keys):
        return discovery
    rewritten = []
    for entry in keys:
        if not _served_key(entry):
            rewritten.append(entry)
            continue
        status = entry.get("status")
        common = {
            "status": _SERVED_STATUSES.get(status, status) if isinstance(status, str) else status,
            "validFrom": entry.get("validFrom", entry.get("createdAt")),
        }
        algorithm = entry.get("algorithm")
        if isinstance(algorithm, str):
            algorithm = _SERVED_ALGORITHMS.get(algorithm, algorithm)
        rewritten.append(
            {
                "keyId": entry.get("keyId"),
                "algorithm": algorithm,
                "publicKeyHex": _hex_of_base64(entry["publicKey"]),
                **common,
            }
        )
        if "pqcPublicKey" in entry:
            rewritten.append(
                {
                    "keyId": entry.get("pqcKeyId"),
                    "algorithm": "ML-DSA-65",
                    "publicKeyHex": _hex_of_base64(entry["pqcPublicKey"]),
                    **common,
                }
            )
    return {**discovery, "publicKeys": rewritten}


def _served_key_id(discovery: Any, version: float, algorithm: str) -> str | None:
    """The keyId the served discovery document gives the key of that version
    and algorithm: keyId for Ed25519 and pqcKeyId for ML-DSA-65 of the one
    publicKeys entry whose version it is, or None."""
    keys = discovery.get("publicKeys") if isinstance(discovery, dict) else None
    member = {"Ed25519": "keyId", "ML-DSA-65": "pqcKeyId"}.get(algorithm)
    if not isinstance(keys, list) or member is None:
        return None
    found = [
        entry
        for entry in keys
        if _served_key(entry) and type(entry.get("version")) in (int, float) and entry["version"] == version
    ]
    key_id = found[0].get(member) if len(found) == 1 else None
    return key_id if isinstance(key_id, str) else None


def normalize_trust_proof(proof: Any, discovery: Any) -> Any:
    """The trust proof with each signatures entry that is in the form the
    reference authority serves rewritten in the Section 4.2 form; any other
    proof is returned as it is.

    The served entry names its key by keyVersion, a number, and has no keyId.
    Its keyId becomes the one that discovery, the document as the authority
    served it, gives the key of that version: keyId of the publicKeys entry
    whose version it is for an Ed25519 signature, and pqcKeyId of that entry
    for an ML-DSA-65 one. The algorithm label "ed25519" becomes "Ed25519". An
    entry whose keyVersion names no key, or more than one, is left as it is,
    so verify_trust_proof rejects the proof for an entry without a keyId."""
    signatures = proof.get("signatures") if isinstance(proof, dict) else None
    if not isinstance(signatures, list):
        return proof
    rewritten, changed = [], False
    for entry in signatures:
        key_id = None
        if isinstance(entry, dict) and "keyId" not in entry and type(entry.get("keyVersion")) in (int, float):
            algorithm = entry.get("algorithm")
            if isinstance(algorithm, str):
                algorithm = _SERVED_ALGORITHMS.get(algorithm, algorithm)
                key_id = _served_key_id(discovery, entry["keyVersion"], algorithm)
        if key_id is None:
            rewritten.append(entry)
            continue
        rest = {name: value for name, value in entry.items() if name != "keyVersion"}
        rewritten.append({**rest, "keyId": key_id, "algorithm": algorithm})
        changed = True
    return {**proof, "signatures": rewritten} if changed else proof


def _issuers(discovery: dict[str, Any]) -> set[str]:
    """The DIDs a discovery document names its authority by: authorityDid,
    and the registryDid of the form the reference authority serves, the DID
    that authority issues its proofs as."""
    issuers = {discovery["authorityDid"]}
    registry = discovery.get("registryDid")
    if isinstance(registry, str) and registry.startswith("did:"):
        issuers.add(registry)
    return issuers


# Transparency log (Sections 5.4 to 5.6, RFC 9162 Section 2.1)


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _inclusion_root(index: int, size: int, leaf: bytes, path: list[bytes]) -> bytes | None:
    """RFC 9162 Section 2.1.3.2: the root path leads to from leaf at index in
    a tree of size, or None when the path does not fit that tree."""
    if index >= size:
        return None
    fn, sn, root = index, size - 1, leaf
    for sibling in path:
        if sn == 0:
            return None
        if fn & 1 or fn == sn:
            root = _node(sibling, root)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            root = _node(root, sibling)
        fn >>= 1
        sn >>= 1
    return root if sn == 0 else None


def _consistency_roots(first: int, second: int, path: list[bytes], first_root: bytes) -> tuple[bytes, bytes] | None:
    """RFC 9162 Section 2.1.4.2: the two roots path leads to for trees of first
    and second leaves, 0 < first < second, or None when it fits neither."""
    if not path:
        return None
    if first & (first - 1) == 0:
        path = [first_root, *path]
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    first_hash = second_hash = path[0]
    for node in path[1:]:
        if sn == 0:
            return None
        if fn & 1 or fn == sn:
            first_hash = _node(node, first_hash)
            second_hash = _node(node, second_hash)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            second_hash = _node(second_hash, node)
        fn >>= 1
        sn >>= 1
    return (first_hash, second_hash) if sn == 0 else None


def _tree_head(sth: Any, name: str) -> tuple[int, bytes, str, Any]:
    """The members of a Section 5.6 tree head: (treeSize, root bytes,
    signedBy, signature as served)."""
    if not isinstance(sth, dict):
        raise _Reject("PARSE_ERROR", f"{name} is missing or not a JSON object")
    size = _integer(sth.get("treeSize"), f"{name}.treeSize", minimum=0)
    _instant(sth.get("timestamp"), f"{name}.timestamp")
    root = _wire_hash(sth.get("rootHash"), f"{name}.rootHash")
    signed_by = sth.get("signedBy")
    if not isinstance(signed_by, str):
        raise _Reject("PARSE_ERROR", f"{name}.signedBy is missing or not a string")
    return size, root, signed_by, sth.get("signature")


def _check_tree_head(name: str, root: bytes, signed_by: str, signature: Any, keys: list[Any]) -> None:
    """Section 5.6: an Ed25519 signature over the 32 bytes of rootHash by the
    key signedBy resolves to."""
    public = _key_bytes(keys, signed_by, "Ed25519")
    if public is None:
        raise _Reject(
            "SIGNATURE_INVALID", f"{name}.signedBy {_shown(signed_by)} does not resolve to a non-revoked Ed25519 key"
        )
    if not _signature_valid("Ed25519", public, _base64(signature, f"{name}.signature", "SIGNATURE_INVALID"), root):
        raise _Reject("SIGNATURE_INVALID", f"the {name} signature did not verify")


def verify_signed_tree_head(sth: Any, keys: Iterable[Any]) -> VerifyResult:
    """Section 5.6: the tree head's members and its signature under keys."""
    keys = list(keys)
    return _outcome(lambda: _check_signed_tree_head(sth, keys))


def _check_signed_tree_head(sth: Any, keys: list[Any]) -> None:
    _, root, signed_by, signature = _tree_head(sth, "signedTreeHead")
    _check_tree_head("signedTreeHead", root, signed_by, signature, keys)


def verify_inclusion_proof(proof: Any, keys: Iterable[Any]) -> VerifyResult:
    """Section 5.4: the signed tree head verifies (step 1), then the root
    recomputed from leafHash along auditPath is its rootHash (step 2)."""
    keys = list(keys)
    return _outcome(lambda: _check_inclusion_proof(proof, keys))


def _check_inclusion_proof(proof: Any, keys: list[Any]) -> None:
    if not isinstance(proof, dict):
        raise _Reject("PARSE_ERROR", "the inclusion proof is not a JSON object")
    index = _integer(proof.get("logIndex"), "logIndex", minimum=0)
    leaf = _wire_hash(proof.get("leafHash"), "leafHash")
    path = _hash_list(proof.get("auditPath"), "auditPath")
    size, root, signed_by, signature = _tree_head(proof.get("signedTreeHead"), "signedTreeHead")
    _check_tree_head("signedTreeHead", root, signed_by, signature, keys)
    if index >= size:
        raise _Reject("PARSE_ERROR", f"logIndex {index} is not below signedTreeHead.treeSize {size}")
    if _inclusion_root(index, size, leaf, path) != root:
        raise _Reject(
            "PROOF_INVALID", "the root recomputed from leafHash along auditPath is not signedTreeHead.rootHash"
        )


def verify_consistency_proof(proof: Any, keys: Iterable[Any]) -> VerifyResult:
    """Section 5.5: both signed tree heads verify (step 1), then
    consistencyPath leads to both of their roots (step 2)."""
    keys = list(keys)
    return _outcome(lambda: _check_consistency_proof(proof, keys))


def _check_consistency_proof(proof: Any, keys: list[Any]) -> None:
    if not isinstance(proof, dict):
        raise _Reject("PARSE_ERROR", "the consistency proof is not a JSON object")
    first = _integer(proof.get("fromSize"), "fromSize", minimum=1)
    second = _integer(proof.get("toSize"), "toSize", minimum=1)
    path = _hash_list(proof.get("consistencyPath"), "consistencyPath")
    names = ("fromSignedTreeHead", "toSignedTreeHead")
    heads = [_tree_head(proof.get(name), name) for name in names]
    if (first, second) != (heads[0][0], heads[1][0]):
        raise _Reject("PARSE_ERROR", "fromSize and toSize are not the treeSize of the two tree heads")
    if first >= second:
        raise _Reject("PARSE_ERROR", f"fromSize {first} is not below toSize {second}")
    for name, (_, root, signed_by, signature) in zip(names, heads):
        _check_tree_head(name, root, signed_by, signature, keys)
    if _consistency_roots(first, second, path, heads[0][1]) != (heads[0][1], heads[1][1]):
        raise _Reject(
            "PROOF_INVALID",
            "consistencyPath does not lead to fromSignedTreeHead.rootHash and toSignedTreeHead.rootHash",
        )


# Revocation (Section 8.1)


def verify_revocation_list(body: Any) -> VerifyResult:
    """Section 8.1: the members of a revocation response. A malformed
    timestamp rejects the whole response; an entry without a
    transparencyLogIndex, or with a reason this client does not recognise,
    does not. The response is unsigned, so nothing here is a signature check."""
    return _outcome(lambda: _check_revocation_list(body))


def _check_revocation_list(body: Any) -> None:
    if not isinstance(body, dict):
        raise _Reject("PARSE_ERROR", "the revocation response is not a JSON object")
    revocations = body.get("revocations")
    if not isinstance(revocations, list):
        raise _Reject("PARSE_ERROR", "revocations is missing or not an array")
    _instant(body.get("nextSince"), "nextSince")
    for index, entry in enumerate(revocations):
        name = f"revocations[{index}]"
        if not isinstance(entry, dict):
            raise _Reject("PARSE_ERROR", f"{name} is not a JSON object")
        agent = entry.get("agentDid")
        if not isinstance(agent, str) or not agent.startswith("did:"):
            raise _Reject("PARSE_ERROR", f"{name}.agentDid is missing or not a DID")
        _instant(entry.get("revokedAt"), f"{name}.revokedAt")
        if "reason" not in entry:
            raise _Reject("PARSE_ERROR", f"{name}.reason is missing")
        key_id = entry.get("revokedByKeyId")
        if not isinstance(key_id, str) or "#" not in key_id:
            raise _Reject("PARSE_ERROR", f"{name}.revokedByKeyId is missing or has no fragment")
        if entry.get("transparencyLogIndex") is not None:
            _integer(entry["transparencyLogIndex"], f"{name}.transparencyLogIndex", minimum=0)


def _same_agent(left: str, right: str) -> bool:
    """Whether two agent identifiers name one agent: equal as written, or
    equal once each that did:opena2a Section 3.1.2 gives an unescaped form is
    in that form, so the percent-encoded and unescaped forms of one DID
    compare equal (Section 3.1)."""
    return left == right or (_unescaped_form(left) or left) == (_unescaped_form(right) or right)


def _revocation_of(body: dict[str, Any], did: str) -> dict[str, Any] | None:
    """The first entry of a checked revocation response whose agentDid is did."""
    for entry in body["revocations"]:
        if _same_agent(entry["agentDid"], did):
            return entry
    return None


def find_revocation(body: Any, did: str) -> dict[str, Any] | None:
    """The entry of a Section 8.1 revocation response that revokes the agent
    did, or None when none does: the first entry whose agentDid is did, the
    two compared as exact strings after the decoding of did:opena2a Section
    3.1.2 (the normalization of its Section 3.3 is not applied). An entry
    applies with or without a transparencyLogIndex and whatever its reason
    holds. Raises ValueError, with the reason, for a response that
    verify_revocation_list rejects: a response the client cannot read revokes
    nothing and clears nothing."""
    checked = verify_revocation_list(body)
    if not checked.valid:
        raise ValueError(checked.reason)
    return _revocation_of(body, did)


def _check_not_revoked(did: str, body: Any) -> None:
    try:
        _check_revocation_list(body)
    except _Reject as rejection:
        raise _Reject(rejection.category, f"revocation response: {rejection.reason}") from None
    entry = _revocation_of(body, did)
    if entry is None:
        return
    reason = entry["reason"]
    code = reason if isinstance(reason, str) and reason in REVOCATION_REASONS else "unspecified"
    raise _Reject(
        "REVOKED",
        f"{_shown(did)} was revoked at {_shown(entry['revokedAt'])} (Section 8.1), reason {code}",
    )


# Network


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _no_constant(name: str) -> None:
    raise ValueError(f"{name} is not JSON")


def _loopback_literal(host: str | None) -> bool:
    """Section 7.1: host is an IPv4 address in 127.0.0.0/8 or the IPv6
    address ::1, written as an address. A name, localhost among them, is
    not."""
    try:
        address = ipaddress.ip_address(host or "")
    except ValueError:
        return False
    return address in _LOOPBACK_IPV4 if address.version == 4 else address == _LOOPBACK_IPV6


def _age(headers: Any) -> int:
    """The Age header of an answer (RFC 9111 Section 5.1) in seconds, 0 when
    the answer has none."""
    values = headers.get_all("Age") or []
    if not values:
        return 0
    value = values[0].strip()
    if len(values) > 1 or not _DELTA_SECONDS.fullmatch(value):
        raise AtpError("the discovery document's Age header is not one number of seconds (RFC 9111 Section 5.1)")
    digits = value.lstrip("0")
    # RFC 9111 Section 1.2.2: a value too large to represent counts as 2^31.
    return min(int(digits or "0"), 2**31) if len(digits) <= 10 else 2**31


class _Exchange:
    """One GET, which AtpClient runs on a worker thread so that it can stop
    waiting at the request's deadline. The connection hands its socket over
    once it is connected and takes it back before closing it; abandon()
    shuts that socket down, which ends a read the worker is blocked in."""

    def __init__(self) -> None:
        self.done = threading.Event()
        self.outcome: tuple[int, Any, bytes] | BaseException = RuntimeError("the request has not finished")
        self._lock = threading.Lock()
        self._abandoned = False
        self._socket: socket.socket | None = None

    def run(self, opener: urllib.request.OpenerDirector, request: urllib.request.Request, timeout: float) -> None:
        try:
            self.outcome = self._exchange(opener, request, timeout)
        except BaseException as error:  # raised again in the thread that waits for it
            self.outcome = error
        finally:
            self.done.set()

    def _exchange(
        self, opener: urllib.request.OpenerDirector, request: urllib.request.Request, timeout: float
    ) -> tuple[int, Any, bytes]:
        """(status, headers, body) of the answer. The body is read to one byte
        past MAX_RESPONSE_BYTES at most, so that a longer one is told apart."""
        try:
            response = opener.open(request, timeout=timeout)
        except urllib.error.HTTPError as error:
            self.detach()
            error.close()
            return error.code, error.headers, b""
        try:
            body = bytearray()
            while len(body) <= MAX_RESPONSE_BYTES:
                chunk = response.read(min(1 << 16, MAX_RESPONSE_BYTES + 1 - len(body)))
                if not chunk:
                    break
                body += chunk
            return response.status, response.headers, bytes(body)
        finally:
            self.detach()
            response.close()

    def attach(self, sock: socket.socket) -> None:
        with self._lock:
            if self._abandoned:
                raise ConnectionAbortedError("the request was abandoned at its deadline")
            self._socket = sock

    def detach(self) -> None:
        with self._lock:
            self._socket = None

    def abandon(self) -> None:
        with self._lock:
            self._abandoned = True
            if self._socket is not None:
                try:
                    # socket.socket's own shutdown: SSLSocket's also drops the
                    # TLS state that the worker may be reading with.
                    socket.socket.shutdown(self._socket, socket.SHUT_RDWR)
                except OSError:
                    pass


class _HTTPConnection(http.client.HTTPConnection):
    """Hands its socket to the exchange once connected, and takes it back
    before closing it."""

    def __init__(self, *args: Any, exchange: _Exchange, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._exchange = exchange

    def connect(self) -> None:
        super().connect()
        self._exchange.attach(self.sock)

    def close(self) -> None:
        self._exchange.detach()
        super().close()


class _HTTPSConnection(_HTTPConnection, http.client.HTTPSConnection):
    pass


class _HTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, exchange: _Exchange) -> None:
        super().__init__()
        self._exchange = exchange

    def http_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(functools.partial(_HTTPConnection, exchange=self._exchange), req)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, exchange: _Exchange, context: ssl.SSLContext) -> None:
        super().__init__(context=context)
        self._exchange = exchange
        self._tls = context

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(functools.partial(_HTTPSConnection, exchange=self._exchange), req, context=self._tls)


class AtpClient:
    """A client of one trust authority, named by its base URL: an https URL,
    or an http URL whose host is a loopback address literal (Section 7.1).

    get_trust_proof, get_discovery, get_revocations and get_trust_batch send
    requests; verify checks a proof offline against the authority's discovery
    document, and against a revocation response when given one. A request that has
    not finished within timeout seconds of its start raises AtpError, also
    when the authority keeps sending a byte at a time, and so does an answer
    body longer than MAX_RESPONSE_BYTES. A request under an http URL is sent
    directly, not through a proxy.

    The client keeps the copy of the discovery document it receives and
    requests the document again once that copy is more than refresh_after
    seconds old (300 when absent, the Section 8.1 polling interval; at most
    MAX_DISCOVERY_AGE). The age of a copy is the time since the client
    received it plus the Age header of the answer that carried it; the time
    since receipt is the larger of the times elapsed on time.monotonic() and
    on time.time(), so time the host spends asleep counts. Pass discovery to
    start from a stored copy, and discovery_age for its age in seconds (0
    when absent)."""

    def __init__(
        self,
        base_url: str,
        *,
        discovery: dict[str, Any] | None = None,
        discovery_age: float = 0,
        timeout: float = 10.0,
        refresh_after: float = 300,
    ) -> None:
        parts = urllib.parse.urlsplit(base_url)
        # Each request appends its path to base_url. urlsplit reports an empty query or
        # fragment as "", as it does an absent one, so "?" and "#" are looked for in base_url.
        if parts.scheme not in ("http", "https") or not parts.netloc or "?" in base_url or "#" in base_url:
            raise ValueError("base_url must be an http or https URL without a query or fragment (no ? or #)")
        if parts.scheme == "http" and not _loopback_literal(parts.hostname):
            raise ValueError(
                "base_url must be an https URL (Section 7.1); an http URL is accepted only when its host is a "
                "loopback address literal, an IPv4 address in 127.0.0.0/8 or the IPv6 address ::1, and localhost "
                "is not one"
            )
        for name, value in (("timeout", timeout), ("refresh_after", refresh_after), ("discovery_age", discovery_age)):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"{name} must be a number of seconds")
        if not 0 < timeout <= threading.TIMEOUT_MAX:
            raise ValueError("timeout must be a positive number of seconds")
        if not 0 <= refresh_after <= MAX_DISCOVERY_AGE:
            raise ValueError(
                f"refresh_after must be from 0 to {MAX_DISCOVERY_AGE} seconds, the Section 7.1 maximum age"
            )
        if not 0 <= discovery_age < math.inf:
            raise ValueError("discovery_age must be a finite number of seconds, at least 0")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.refresh_after = refresh_after
        self._direct = parts.scheme == "http"
        self._tls = ssl.create_default_context()
        self._discovery = discovery
        # The readings of time.monotonic() and time.time() at which the copy's age was 0.
        self._received = time.monotonic() - discovery_age, time.time() - discovery_age

    def get_discovery(self) -> dict[str, Any]:
        """The Section 7.1 discovery document from /.well-known/atp, or from
        the legacy /.well-known/opena2a when the first answers 404: the copy
        the client holds while it is at most refresh_after seconds old, and
        otherwise a copy requested again. Raises AtpError when that request
        fails, when the copy that arrives is more than MAX_DISCOVERY_AGE
        seconds old by its Age header, or when its Age header is not a number
        of seconds; the client's earlier copy is then not returned."""
        if self._discovery is None or self._copy_age() > self.refresh_after:
            try:
                document, headers = self._get("/.well-known/atp")
            except AtpError as error:
                if error.status != 404:
                    raise
                document, headers = self._get("/.well-known/opena2a")
            monotonic, wall = time.monotonic(), time.time()
            if not isinstance(document, dict):
                raise AtpError("the discovery document is not a JSON object")
            age = _age(headers)
            if age > MAX_DISCOVERY_AGE:
                raise AtpError(
                    f"the discovery document was {age} seconds old when it arrived (its Age header), "
                    f"more than the Section 7.1 maximum age of {MAX_DISCOVERY_AGE} seconds"
                )
            self._discovery, self._received = document, (monotonic - age, wall - age)
        return self._discovery

    def _copy_age(self) -> float:
        """The age of the client's copy of the discovery document, in seconds:
        the larger of the times elapsed since its age was 0 on time.monotonic()
        and on time.time(). On macOS time.monotonic() reads
        mach_absolute_time(), which does not advance while the host is asleep,
        and time.time() goes back when the system clock is set back, so either
        one alone can give a copy an age smaller than the time since it was
        received."""
        monotonic, wall = self._received
        return max(time.monotonic() - monotonic, time.time() - wall)

    def get_trust_proof(self, did: str) -> dict[str, Any]:
        """The current trust proof for did (Section 4.5). A proof the authority
        wraps under "proof" is unwrapped; a proof about another DID raises.

        A did that holds a % raises ValueError before any request is sent.
        did:opena2a Section 3.1.2 gives the percent-encoded and unescaped
        forms of a DID the same subject, and this client compares the did of
        the answer with the requested one as exact strings, so it accepts only
        the unescaped form. The error names that form when Section 3.1.2 gives
        the did one: the did is a did:opena2a DID under Section 3.1, and its
        resource-id, decoded once, holds only characters a resource-id admits
        unescaped. For any other did that holds a % and that UTF-8 can
        encode, the error says the did is not a valid did:opena2a DID and
        names no form."""
        _refuse_percent_encoded(did)
        body, _ = self._get("/api/v1/trust/proof?did=" + urllib.parse.quote(did, safe=""))
        proof = body.get("proof", body) if isinstance(body, dict) else None
        if not isinstance(proof, dict) or proof.get("did") != did:
            raise AtpError(f"the authority did not answer with a trust proof for {did}")
        return proof

    def get_revocations(self, since: datetime | str) -> dict[str, Any]:
        """The Section 8.1 revocation response for the cursor since: the
        revocations at or after it, and nextSince, the cursor of the next
        request. since is a timezone-aware datetime, sent to the whole second,
        or an RFC 3339 string, sent as written, such as the nextSince of the
        last response. The response is returned as the authority sent it, with
        agentDid in each entry: pass it to verify, or to find_revocation.

        Raises AtpError for a response that verify_revocation_list rejects,
        one without nextSince among them, also when revocations is empty: the
        response is then not applied in part. Raises ValueError, before any
        request is sent, for a since that is neither."""
        if isinstance(since, str):
            try:
                _instant(since, "since")
            except _Reject as rejection:
                raise ValueError(rejection.reason) from None
            cursor = since
        elif isinstance(since, datetime) and since.utcoffset() is not None:
            cursor = _canonical_time(_clock(since))
        else:
            raise ValueError("since must be a timezone-aware datetime or an RFC 3339 string")
        body, _ = self._get("/api/v1/trust/revocations?since=" + urllib.parse.quote(cursor, safe=":"))
        checked = verify_revocation_list(body)
        if not checked.valid:
            raise AtpError(f"the authority did not answer with a Section 8.1 revocation response: {checked.reason}")
        return body

    def get_trust_batch(self, dids: Iterable[str]) -> Any:
        """The authority's answer to the Section 7.2 batch request for dids,
        sent as {"agents": [{"did": ...}, ...]} in the order given. Section
        7.2 defines the request and not the answer, which is returned as the
        JSON the authority sent: it is a query result, not a signed proof.

        Raises ValueError, before any request is sent, for no did or more than
        MAX_BATCH_AGENTS, for a did that is not a non-empty string, and for a
        did that holds a %, as get_trust_proof does. Raises AtpError when the
        authority refuses the request, with its HTTP status."""
        agents = [dids] if isinstance(dids, str) else list(dids)
        if not 1 <= len(agents) <= MAX_BATCH_AGENTS:
            raise ValueError(f"a batch request names from 1 to {MAX_BATCH_AGENTS} agents (Section 7.2)")
        for did in agents:
            if not isinstance(did, str) or not did:
                raise ValueError("each did of a batch request must be a non-empty string")
            _refuse_percent_encoded(did)
        body, _ = self._request("POST", "/api/v1/trust/batch", {"agents": [{"did": did} for did in agents]})
        return body

    def verify(
        self, proof: Any, *, now: datetime | str | None = None, revocations: Any = None
    ) -> VerifyResult:
        """verify_trust_proof against this authority: its discovery document's
        publicKeys, and its authorityDid as the one trusted issuer. A discovery
        document that verify_discovery refuses, one that declares an issuer
        key set among them, rejects the proof with that category. Step 7 is
        not applied, and a signature whose key the document does not list is
        rejected at step 3. With revocations, a Section 8.1 revocation response
        such as get_revocations returns, a proof whose did an entry revokes is
        rejected with REVOKED, as verify_trust_proof describes.

        A discovery document and a proof in the form the reference authority
        serves are first rewritten in the Section 7.1 and 4.2 forms, as
        normalize_discovery and normalize_trust_proof describe, and the
        document's registryDid, when it carries one, is a trusted issuer
        beside its authorityDid. Every check after that is the same.

        When get_discovery raises AtpError, verify raises it instead of
        returning a result: the proof is then unverified, which is not a
        Section 4.4 rejection of it."""
        served = self.get_discovery()
        discovery = normalize_discovery(served)
        checked = verify_discovery(discovery)
        if not checked.valid:
            return VerifyResult(False, checked.category, f"discovery document: {checked.reason}")
        return verify_trust_proof(
            normalize_trust_proof(proof, served),
            discovery["publicKeys"],
            _issuers(discovery),
            now=now,
            revocations=revocations,
        )

    def _get(self, path: str) -> tuple[Any, Any]:
        """The JSON body of the answer to GET path, and the answer's headers."""
        return self._request("GET", path)

    def _request(self, method: str, path: str, body: Any = None) -> tuple[Any, Any]:
        """The JSON body of the answer to a method request for path, and the
        answer's headers. body, when given, is sent as JSON."""
        exchange = _Exchange()
        handlers: list[Any] = [_NoRedirect, _HTTPHandler(exchange), _HTTPSHandler(exchange, self._tls)]
        if self._direct:
            handlers.append(urllib.request.ProxyHandler({}))
        opener = urllib.request.build_opener(*handlers)
        headers = {"Accept": "application/json"}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("ascii")
        request = urllib.request.Request(self.base_url + path, data=data, headers=headers, method=method)
        worker = threading.Thread(target=exchange.run, args=(opener, request, self.timeout), daemon=True)
        worker.start()
        try:
            finished = exchange.done.wait(self.timeout)
        finally:
            if not exchange.done.is_set():
                exchange.abandon()
        if not finished:
            raise AtpError(f"{method} {path} did not finish within the {self.timeout}-second timeout")
        outcome = exchange.outcome
        if isinstance(outcome, (OSError, http.client.HTTPException)):
            raise AtpError(f"{method} {path} failed: {getattr(outcome, 'reason', outcome)}") from None
        if isinstance(outcome, BaseException):
            raise outcome
        status, headers, raw = outcome
        if not 200 <= status < 300:
            note = "; redirects are not followed" if 300 <= status < 400 else ""
            raise AtpError(f"{method} {path} answered HTTP {status}{note}", status)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise AtpError(f"{method} {path} answered with a body longer than {MAX_RESPONSE_BYTES} bytes")
        try:
            return json.loads(raw, parse_constant=_no_constant), headers
        except ValueError:
            raise AtpError(f"{method} {path} did not answer with JSON") from None
        except RecursionError:
            # json.loads raises RecursionError, not ValueError, for a body whose arrays or objects are
            # nested more deeply than it can follow, whether or not the body is JSON.
            raise AtpError(
                f"{method} {path} did not answer with JSON that the client can read: "
                "its arrays or objects are nested too deeply"
            ) from None

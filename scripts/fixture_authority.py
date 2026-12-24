#!/usr/bin/env python3
"""A fixture ATP authority for testing conformance/level1.sh and level2.sh.

It serves the specification's own examples: the Section 7.1 discovery
document, the Section 3.2 DID document, the Section 4.2 trust proof (issued
for the requested DID, re-dated to the current time so it has not expired), a
verification result, the Section 5.4 inclusion proof, the Section 5.5
consistency proof, the signed tree head both proofs end at, the Section 5.1
log entry at the log index of the inclusion proof, and the Section 8.1
revocation response. It has the inclusion proof of that index and the
consistency proof of those two sizes only, and answers a request for another
with HTTP 404. A revocation request with `since` gets the page of that
cursor: the entries of the example revoked at or after it, and `nextSince`,
which a page without entries carries too (the `since` it was asked with, so
the reader's cursor stays where it is). It answers the Section 7.2 batch
request, `{"agents": [{"did": ...}]}` with 1 to 100 agents, with the trust
fields of the Section 4.2 example for each DID, and any other body, such as
one that names its agents under `packages`, with HTTP 400.

`overrides` changes what one endpoint serves, so a test can remove or corrupt
one member and expect the test that checks it to fail. Keys are the endpoint
names below; a value is a function that edits the example in place, a string
served as the body, or an integer HTTP status served with an empty body.
`routes` maps each GET path to its endpoint name, so a test can move one.
`requests` lists the method and path of every request received.

Run: python3 scripts/fixture_authority.py [port]. It exits 1 with one error
line when ATP-SPEC.md is missing, is not UTF-8, lacks one of the examples or
holds one that is not JSON, when the port is not a number from 0 to 65535,
and when it cannot listen on the port, as when another process holds it.
"""
import copy
import json
import re
import socket
import sys
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))

import validate_examples  # noqa: E402

SPEC = validate_examples.ROOT / "ATP-SPEC.md"
EXAMPLES = {
    "discovery": "### 7.1 Well-Known Endpoint",
    "did": "### 3.2 DID Document",
    "proof": "### 4.2 Trust Proof Format",
    "log": "### 5.1 Structure",
    "inclusion": "### 5.4 Inclusion Proof",
    "consistency": "### 5.5 Consistency Proof",
    "revocations": "### 8.1 Trust Proof Revocation",
}


MAX_BATCH_AGENTS = 100  # Section 7.2
BATCH_MEMBERS = ("trustLevel", "trustScore", "verdict")
BATCH_REFUSAL = (
    "agents is required: an array of 1 to 100 objects, each with a did (ATP-SPEC.md Section 7.2)"
)
RFC3339 = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})"
)


def timestamp(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def instant(text):
    """The time an RFC 3339 date-time names, or None when text is not one."""
    match = RFC3339.fullmatch(text) if isinstance(text, str) else None
    if match is None:
        return None
    seconds, fraction, zone = match.groups()
    try:
        whole = datetime.fromisoformat(seconds + ("+00:00" if zone == "Z" else zone))
        return whole.astimezone(timezone.utc) + timedelta(seconds=float("0" + (fraction or ".0")))
    except (ValueError, OverflowError):
        return None


def revocation_page(response: dict, since: str):
    """The Section 8.1 page for the cursor since: the entries of response
    revoked at or after it, and nextSince. A page without entries carries
    nextSince as well, the since it was asked with. None when since is not an
    RFC 3339 date-time."""
    cursor = instant(since)
    if cursor is None:
        return None
    page = [
        entry for entry in response["revocations"] if (instant(entry.get("revokedAt")) or cursor) >= cursor
    ]
    return {"revocations": page, "nextSince": response["nextSince"] if page else since}


def batch_agents(request: bytes):
    """The DIDs a Section 7.2 batch request names, in order: the did of each
    entry of its agents array. None when the request is not that body: not a
    JSON object, without an agents array of 1 to MAX_BATCH_AGENTS objects, or
    with an entry whose did is not a non-empty string."""
    try:
        body = json.loads(request)
    except ValueError:
        return None
    agents = body.get("agents") if isinstance(body, dict) else None
    if not isinstance(agents, list) or not 1 <= len(agents) <= MAX_BATCH_AGENTS:
        return None
    dids = [entry.get("did") if isinstance(entry, dict) else None for entry in agents]
    if not all(isinstance(did, str) and did for did in dids):
        return None
    return dids


class CannotServe(Exception):
    """The fixture authority cannot start. The message is one line that names
    what stops it: ATP-SPEC.md, which is missing, is not UTF-8, lacks an
    example or holds one as a block that is not JSON, or the port, which is
    not a number from 0 to 65535 or which it cannot listen on."""


def spec_examples() -> dict:
    """The example each endpoint serves, keyed by endpoint name. Raises
    CannotServe when ATP-SPEC.md is missing, is not UTF-8, lacks one of the
    headings or its ```json block, or holds a block that is not JSON."""
    examples = {}
    for name, heading in EXAMPLES.items():
        try:
            examples[name] = json.loads(validate_examples.extract_block(SPEC, heading))
        except validate_examples.NoExample as exc:
            raise CannotServe(f"ATP-SPEC.md: {exc}") from None
        except json.JSONDecodeError as exc:
            raise CannotServe(
                f"ATP-SPEC.md: the ```json block after {heading!r} is not JSON: {exc}"
            ) from None
    return examples


class FixtureAuthority(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port: int = 0, host: str = "127.0.0.1"):
        # Read first, so a specification without an example leaves no socket open.
        examples = spec_examples()
        # An IPv6 address, such as ::1, needs an IPv6 socket, and a URL writes it in brackets.
        ipv6 = ":" in host
        self.address_family = socket.AF_INET6 if ipv6 else socket.AF_INET
        try:
            super().__init__((host, port), Handler)
        except OSError as exc:
            raise CannotServe(f"port {port}: {exc.strerror or exc}") from None
        self.examples = examples
        self.overrides = {}
        self.routes = {
            **Handler.ROUTES,
            f"/api/v1/transparency/proof/{examples['inclusion']['logIndex']}": "inclusion",
        }
        self.requests = []
        self.url = f"http://{f'[{host}]' if ipv6 else host}:{self.server_address[1]}"

    def body(self, endpoint: str, query: dict, request: bytes = b""):
        if endpoint == "verify":
            body = {"valid": True}
        elif endpoint == "log":
            index = self.examples["inclusion"]["logIndex"]
            body = {"entries": [{**copy.deepcopy(self.examples["log"]), "logIndex": index}]}
        elif endpoint == "sth":
            body = copy.deepcopy(self.examples["consistency"]["toSignedTreeHead"])
        elif endpoint == "batch":
            dids = batch_agents(request)
            if dids is None:
                return 400, json.dumps({"error": BATCH_REFUSAL})
            proof = self.examples["proof"]
            results = [{"did": did, **{name: proof[name] for name in BATCH_MEMBERS}} for did in dids]
            body = {"results": results, "total": len(results)}
        else:
            body = copy.deepcopy(self.examples[endpoint])
        if endpoint == "revocations" and "since" in query:
            body = revocation_page(body, query["since"][0])
            if body is None:
                return 400, json.dumps({"error": "since is not an RFC 3339 date-time"})
        if endpoint == "consistency":
            sizes = {"from": [str(body["fromSize"])], "to": [str(body["toSize"])]}
            if query != sizes:
                return 404, ""
        did = query.get("did", [""])[0]
        if endpoint == "proof":
            now = datetime.now(timezone.utc).replace(microsecond=0)
            body.update(did=did, issuedAt=timestamp(now - timedelta(hours=1)),
                        expiresAt=timestamp(now + timedelta(hours=17)))
        override = self.overrides.get(endpoint)
        if isinstance(override, int):
            return override, ""
        if isinstance(override, str):
            return 200, override
        if override is not None:
            override(body)
        return 200, json.dumps(body)


class Handler(BaseHTTPRequestHandler):
    ROUTES = {
        "/.well-known/atp": "discovery",
        "/api/v1/trust/proof": "proof",
        "/api/v1/transparency/trust-proofs": "log",
        "/api/v1/transparency/sth": "sth",
        "/api/v1/transparency/consistency": "consistency",
        "/api/v1/trust/revocations": "revocations",
    }

    POSTS = {
        "/api/v1/trust/verify": "verify",
        "/api/v1/trust/batch": "batch",
    }

    def query(self) -> dict:
        """The parameters of the request's query, one with an empty value among them."""
        return parse_qs(urlsplit(self.path).query, keep_blank_values=True)

    def respond(self, endpoint, request: bytes = b""):
        self.server.requests.append(f"{self.command} {self.path}")
        if endpoint is None:
            status, body = 404, ""
        else:
            status, body = self.server.body(endpoint, self.query(), request)
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path.startswith("/api/v1/did/"):
            self.respond("did")
        else:
            self.respond(self.server.routes.get(path))

    def do_POST(self):
        request = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.respond(self.POSTS.get(urlsplit(self.path).path), request)

    def log_message(self, format, *args):
        pass


def serve(port: int = 0, host: str = "127.0.0.1") -> FixtureAuthority:
    """Start a fixture authority, listening on host (127.0.0.1 unless given),
    on a background thread; call shutdown() when done."""
    authority = FixtureAuthority(port, host)
    threading.Thread(target=authority.serve_forever, daemon=True).start()
    return authority


def port_number(text: str) -> int:
    """The port a command-line argument names. Raises CannotServe when it is
    not a number from 0 to 65535."""
    try:
        port = int(text)
    except ValueError:
        # Not a number, or one with more digits than int() reads.
        port = -1
    if not 0 <= port <= 65535:
        raise CannotServe(
            f"port {text!r} is not a number from 0 to 65535; "
            "run: python3 scripts/fixture_authority.py [port]"
        )
    return port


if __name__ == "__main__":
    try:
        authority = FixtureAuthority(port_number(sys.argv[1] if len(sys.argv) > 1 else "8080"))
    except CannotServe as exc:
        sys.exit(f"error: {exc}")
    print(f"fixture authority at {authority.url}")
    authority.serve_forever()

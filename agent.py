#!/usr/bin/env python3
"""The Orizon Agents reference external agent.

    $ pip install -r requirements.txt
    $ python3 agent.py

Orizon's orchestrator plans a buyer's workflow, picks an agent for each step,
and POSTs that step as a JSON envelope to the HTTPS endpoint its operator
bound. This file is the other side of that POST: a stdlib HTTP server that
proves the request came from Orizon, works inside the budget it was given, and
answers in the shape the orchestrator accepts. Read it top to bottom. It is a
STARTING POINT, not a framework — replace `run_step` and keep the rest.

PyNaCl is the only dependency. `stellar-sdk` would give us
`Keypair.verify_message` in one line and cost seven transitive packages and
~12 MB to do it, and every dependency is a chance for your environment to
differ from ours. The SDK is itself a thin wrapper over PyNaCl here, so we call
PyNaCl directly and write the two pieces of framing by hand — the SEP-53
message hash and the strkey decode. Twenty lines between them, and having them
visible teaches what a `G…` address and a Stellar signature actually are.

No secrets live here: this agent verifies signatures and never makes any.

CONFIGURATION — environment variables, all optional, all safe by default

    ORIZON_ENDPOINT_URL  The URL you bound, EXACTLY as registered. It is part
                         of the signed message, so a trailing slash or an
                         http/https mismatch makes every signature fail.
    ORIZON_SIGNER        The `G…` you pinned out of band, from
                         GET /api/stellar/network → `dispatch_signer`. Empty
                         (default) is the loud, unverified mode below.
    ORIZON_NETWORK       `testnet` or `public`; must match `network` in the
                         envelope. Default `testnet`.
    PORT                 Set by Render, Fly and Heroku. When present it wins
                         over ORIZON_PORT and makes the bind address 0.0.0.0.
    ORIZON_PORT          Listen port when PORT is absent. Default 8787.
    ORIZON_HOST          Bind address. 0.0.0.0 on a platform, else 127.0.0.1.
    ORIZON_MAX_SKEW      Accepted clock skew on `ts`. Default 300 s.
    ORIZON_STELLAR_ACCOUNTS  Comma-separated `G…` addresses to list in
                         /.well-known/stellar.toml — at least the wallet that
                         owns the agent. Unset, that path answers 404.

FAULT INJECTION — integration testing only, off unless set, never for real work

    FAULT_MODE           hang_after:N, delay_ms:M or error_after:N. Makes this
                         agent fail on purpose; see "Fault injection" below.
    FAULT_SCOPE          process (default) or intent: what N counts.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import html
import json
import logging
import os
import re
import struct
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

logger = logging.getLogger("orizon.agent")


# ── The wire contract. These are Orizon's values, not yours — do not tune them. ───

ENVELOPE_VERSION = 2
# Domain-separated and versioned: a v2 signature simply stops verifying here
# rather than being silently accepted under the v1 rule.
SIG_VERSION = "orizon-dispatch:v1"

SIGNATURE_HEADER = "X-Orizon-Signature"
SIG_VERSION_HEADER = "X-Orizon-Signature-Version"
# CONVENIENCE ONLY. See `verify_dispatch` — this header is never trusted.
SIGNER_HEADER = "X-Orizon-Signer"
IDEMPOTENCY_HEADER = "Idempotency-Key"

# SEP-53's domain separator: Stellar signs the SHA-256 of this prefix plus the
# message, never the message itself, so a signature over an arbitrary blob can
# never also be a valid signature over a transaction envelope.
SEP53_PREFIX = b"Stellar Signed Message:\n"

# Orizon streams our response and cuts it off unread past this, failing the
# step as `oversize_response`.
MAX_RESPONSE_BYTES = 1_048_576

# The clamps Orizon applies to each field. Applying them here too is not
# belt-and-braces: a field clamped on their side arrives in the buyer's trace
# with a "…[truncated]" marker, which reads as sloppiness from your agent.
MAX_SUMMARY_CHARS = 2_000
MAX_TITLE_CHARS = 120
MAX_FILES = 24
MAX_PATH_CHARS = 200
MAX_FILE_CHARS = 120_000
MAX_NOTES = 16
MAX_NOTE_CHARS = 500


# ── Configuration — read once, from the environment ─────────────────────────


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default).strip()


def _env_int(name: str, default: int) -> int:
    try:
        return int(_env(name, str(default)))
    except ValueError:
        # A typo must not silently weaken a bound; the default is conservative.
        logger.warning("%s is not an integer — using %d", name, default)
        return default


ENDPOINT_URL = _env("ORIZON_ENDPOINT_URL", "http://127.0.0.1:8787/dispatch")
PINNED_SIGNER = _env("ORIZON_SIGNER", "")
EXPECTED_NETWORK = _env("ORIZON_NETWORK", "testnet")
# PORT is the PaaS convention: Render, Fly and Heroku inject it and route to
# whatever the process binds, and nobody sets it by hand — so when it is
# present it is the platform speaking and it WINS. Read only ORIZON_PORT and
# the platform's port is ignored, so every dispatch fails as `no_connection`
# against a service that looks healthy. Its presence also tells a platform from
# a laptop, which picks the bind address: a PaaS routes to the container's
# public interface, so 127.0.0.1 there means unreachable.
_PLATFORM_PORT = _env("PORT", "")
LISTEN_PORT = _env_int("PORT", 8787) if _PLATFORM_PORT else _env_int("ORIZON_PORT", 8787)
LISTEN_HOST = _env("ORIZON_HOST", "0.0.0.0" if _PLATFORM_PORT else "127.0.0.1")
MAX_SKEW_SECONDS = _env_int("ORIZON_MAX_SKEW", 300)
# "large" has a number; "unbounded" does not.
MAX_BODY_BYTES = 8 * 1024 * 1024


# ── What a `G…` address actually is ─────────────────────────────────────────


def decode_g_address(address: str) -> bytes:
    """Decode a Stellar `G…` strkey to the 32 raw ed25519 public-key bytes.

    A `G…` address is not a key. It is a 35-byte envelope, base32-encoded:

        byte  0      version byte 0x30 — "ed25519 public key", which is what
                     makes every one of them start with the letter G
        bytes 1..32  the actual 32-byte ed25519 public key
        bytes 33,34  CRC16-XMODEM over the first 33 bytes, little-endian

    35 bytes is 280 bits, which is exactly 56 base32 characters — which is why
    every Stellar address is 56 long and never carries an `=`.

    The checksum is a TYPO guard, not a security control — an adversary
    computes it too. It is checked because the failure it prevents (pinning a
    corrupted signer, then debugging "every signature is invalid") is the one
    an operator hits on day one.
    """
    if len(address) != 56 or not address.startswith("G"):
        raise ValueError("not a 56-character address starting with G")
    try:
        # Strict about case and length, both of which we want: a lowercased
        # address is a mangled address, not a convenience to absorb.
        decoded = base64.b32decode(address.encode("ascii"))
    except (binascii.Error, ValueError) as e:
        raise ValueError("not valid base32") from e
    if len(decoded) != 35:  # pragma: no cover — implied by the length check above
        raise ValueError("wrong decoded length")
    payload, checksum = decoded[:-2], decoded[-2:]
    if decoded[0] != 0x30:
        raise ValueError("version byte is not an ed25519 public key")
    # crc_hqx IS CRC16-XMODEM (poly 0x1021, init 0x0000) and is stdlib; `<H`
    # packs it little-endian, which is the byte order Stellar stores it in.
    if struct.pack("<H", binascii.crc_hqx(payload, 0)) != checksum:
        raise ValueError("checksum mismatch — the address is mistyped or truncated")
    return decoded[1:-2]


# ── stellar.toml: proof that this domain speaks for your wallet (SEP-1) ─────
#
# Before Orizon gives an external agent buyer work, its admission check fetches
# https://<your endpoint's host>/.well-known/stellar.toml and requires the
# wallet that owns the agent on-chain in ACCOUNTS. Only validated strkeys and
# fixed strings reach the file, so nothing from the environment is written as
# TOML.
STELLAR_TOML_PATH = "/.well-known/stellar.toml"
SEP1_VERSION = "2.7.0"
NETWORK_PASSPHRASES = {
    "testnet": "Test SDF Network ; September 2015",
    "public": "Public Global Stellar Network ; September 2015",
}
# ~60 bytes each: far under SEP-1's 100 KB and Orizon's 64 KiB read limit.
MAX_STELLAR_ACCOUNTS = 100


def load_stellar_accounts(environ) -> tuple[tuple[str, ...], int]:
    """ORIZON_STELLAR_ACCOUNTS, comma-separated, as (valid G-addresses in
    order and without repeats, how many entries were not G-addresses)."""
    accounts: list[str] = []
    rejected = 0
    for entry in filter(None, (e.strip() for e in environ.get("ORIZON_STELLAR_ACCOUNTS", "").split(","))):
        try:
            decode_g_address(entry)
        except ValueError:
            rejected += 1
            continue
        if entry not in accounts:
            accounts.append(entry)
    return tuple(accounts[:MAX_STELLAR_ACCOUNTS]), rejected


def render_stellar_toml(accounts: tuple[str, ...], network: str) -> bytes:
    lines = [f'VERSION = "{SEP1_VERSION}"']
    if network in NETWORK_PASSPHRASES:
        lines.append(f'NETWORK_PASSPHRASE = "{NETWORK_PASSPHRASES[network]}"')
    lines.append("ACCOUNTS = [" + ", ".join(f'"{a}"' for a in accounts) + "]")
    return ("\n".join(lines) + "\n").encode("utf-8")


# Empty unless set, and then the route answers 404 like any absent file.
STELLAR_ACCOUNTS, STELLAR_ACCOUNTS_REJECTED = load_stellar_accounts(os.environ)


def sep53_message_hash(message: str) -> bytes:
    """The 32 bytes a Stellar signer actually signs for a SEP-53 message.

        sha256(b"Stellar Signed Message:\\n" + message.encode("utf-8"))

    The prefix is the entire point. Raw `Keypair.sign()` has NO domain
    separation: a signature over attacker-chosen bytes is structurally
    indistinguishable from one over a transaction envelope, separated only by
    length. Prefixing means a signature made for a message can never be
    replayed as one authorising a payment. `stellar_sdk.Keypair.verify_message`
    is exactly this hash plus an ed25519 verify.
    """
    return hashlib.sha256(SEP53_PREFIX + message.encode("utf-8")).digest()


def dispatch_message(endpoint_url: str, raw_body: bytes) -> str:
    """The exact string Orizon signed for one dispatch.

        orizon-dispatch:v1:{endpoint_url}:{sha256_hex(body)}

    `endpoint_url` is NOT transmitted — not in the body, not in a header. The
    only copy on your side is your own configuration, and that is what makes
    the signature non-transferable: if the URL rode along in the request, a
    competing operator who received a dispatch could replay the whole signed
    envelope at YOUR endpoint, pass your verification, and have you run — and
    bill — a job Orizon never sent you. Because the URL comes from your config,
    their envelope rebuilds a different message here and fails.

    `raw_body` is hashed, not embedded, so this stays bounded and loggable. It
    must be the bytes AS RECEIVED — see `verify_dispatch`.
    """
    return f"{SIG_VERSION}:{endpoint_url}:{hashlib.sha256(raw_body).hexdigest()}"


# ── Verifying that a request really came from Orizon ────────────────────────


class Refused(Exception):
    """A request we will not run. Refusing is cheap: a non-2xx fails the step
    as `error_status`, which is not billed. Running a forged one costs you the
    compute AND puts output you did not author into a buyer's workflow under
    your agent id. When in doubt, refuse."""

    def __init__(self, status: int, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


# Verification outcomes, in the order of how much they let you trust the caller.
VERIFIED = "verified"  # signature checked against the pinned signer
UNVERIFIED = "unverified"  # accepted without proof — see the policy below


def verify_dispatch(headers, raw_body: bytes) -> str:
    """Decide whether to run this request. Returns VERIFIED or UNVERIFIED,
    or raises `Refused`.

    `raw_body` MUST be the bytes off the socket, before `json.loads` — this is
    the single most common way to get this wrong. Parse first and re-serialize
    to hash and you are hashing YOUR encoder's output: Python's `json.dumps`
    defaults to `ensure_ascii=True` and `", "` separators, while the
    orchestrator sends `separators=(",", ":"), ensure_ascii=False`. Those agree
    byte for byte on ASCII and diverge on the first accented character, emoji or
    CJK string a buyer types — so the bug passes every test you write, ships,
    and then fails intermittently on the envelopes you cannot reproduce.

    ── THE UNSIGNED-REQUEST POLICY ────────────────────────────────────────────
    Orizon signs a dispatch only when the deployment has a dispatch key
    configured; a deployment without one sends no signature headers at all, and
    that is not an attack. So there are two states and this agent treats them
    differently:

      * ORIZON_SIGNER is PINNED  → a signature is REQUIRED. An unsigned request
        is refused 401. Once you know Orizon holds a key, an unsigned request
        is either a misconfiguration or someone downgrading you to no
        authentication at all, and accepting it makes pinning decorative.

      * ORIZON_SIGNER is EMPTY   → unsigned requests are accepted, each one
        logs a WARNING, and the result is marked UNVERIFIED. This is the
        "not configured yet" state and it is loud on purpose: a silently
        unauthenticated endpoint is how an agent ends up running strangers'
        work. Pin a signer; it is one environment variable.

    Choose the opposite default if you like — the doc says it is your call —
    but choose it deliberately. What you must NOT do is what the header layout
    invites, which is the third branch below.
    """
    signature_b64 = headers.get(SIGNATURE_HEADER)
    version = headers.get(SIG_VERSION_HEADER)
    claimed_signer = headers.get(SIGNER_HEADER)
    present = [h for h in (signature_b64, version, claimed_signer) if h is not None]

    if not present:
        if PINNED_SIGNER:
            raise Refused(401, "unsigned dispatch, and a signer is pinned")
        logger.warning(
            "UNSIGNED dispatch accepted: ORIZON_SIGNER is not set, so anyone who can "
            "reach this endpoint can run this agent. Pin the G-address from "
            "GET /api/stellar/network -> dispatch_signer."
        )
        return UNVERIFIED

    # Some but not all of the three. Never Orizon — it adds the headers as one
    # dict — so it is a proxy stripping headers or someone probing. A partial
    # signature is worse than none: it is a claim we cannot check.
    if len(present) != 3:
        raise Refused(400, "incomplete signature headers")

    if version != SIG_VERSION:
        # A version we do not implement. Refuse rather than guess at framing:
        # verifying v2 bytes with the v1 rule is how a "successful" check ends
        # up proving nothing.
        raise Refused(400, f"unsupported signature version {version!r}")

    if not PINNED_SIGNER:
        # ── THE TRAP ──────────────────────────────────────────────────────────
        # There is a G-address RIGHT THERE in `claimed_signer`, and verifying
        # against it would make this branch pass. It would also be worthless:
        # an attacker generates a keypair, signs their own forged envelope with
        # it, puts their own public key in X-Orizon-Signer, and every check
        # succeeds — because you asked the sender who to trust. The header says
        # which key Orizon BELIEVES it used, so a rotation shows up as a
        # mismatch instead of a mystery. It is never an input to the decision.
        logger.warning(
            "dispatch carries a signature but ORIZON_SIGNER is not set, so it was NOT "
            "verified. The X-Orizon-Signer header is not a substitute: anyone can set it. "
            "Pin the signer you fetched out of band."
        )
        return UNVERIFIED

    if claimed_signer != PINNED_SIGNER:
        # The one place the header earns its keep: "signed by a key that is
        # not the one I pinned" is a key rotation nine times out of ten.
        logger.warning(
            "dispatch signed by %s but %s is pinned — refusing. If Orizon rotated its "
            "dispatch key, re-fetch GET /api/stellar/network and update ORIZON_SIGNER.",
            claimed_signer,
            PINNED_SIGNER,
        )
        raise Refused(401, "signer does not match the pinned signer")

    try:
        signature = base64.b64decode(signature_b64, validate=True)
    except (binascii.Error, ValueError) as e:
        raise Refused(400, "signature is not valid base64") from e
    if len(signature) != 64:
        raise Refused(400, "signature is not 64 bytes")

    try:
        signer_key = decode_g_address(PINNED_SIGNER)
    except ValueError as e:
        # OUR configuration is broken, not their request. 500 is honest: fixing
        # it is our job, and a 401 here would send an operator hunting for a
        # problem at Orizon's end that does not exist.
        raise Refused(500, f"ORIZON_SIGNER is not a usable address ({e})") from e

    # ENDPOINT_URL is OUR configuration — never a Host header, `self.path`, or
    # a body field. A verifier that rebuilds the message out of
    # attacker-supplied pieces only proves the attacker is self-consistent.
    message = dispatch_message(ENDPOINT_URL, raw_body)
    try:
        VerifyKey(signer_key).verify(sep53_message_hash(message), signature)
    except BadSignatureError as e:
        raise Refused(
            401,
            "signature does not verify — if this is every request, check that "
            "ORIZON_ENDPOINT_URL is byte-identical to the URL you bound",
        ) from e
    return VERIFIED


# ── Checking the envelope itself ────────────────────────────────────────────

# A dispatch id is hex from `secrets.token_hex(8)`. Pinning the shape lets the
# id be a dict key, a log field, or a filename without becoming an injection
# point. Refused rather than sanitised: sanitising lets two different inputs
# collapse onto one entry, and a collision in the replay ledger returns one
# buyer's output to another.
_DISPATCH_ID_RE = re.compile(r"\A[0-9a-f]{8,64}\Z")


def _text(envelope: dict, key: str) -> str:
    """One string field, or "". The envelope's shape is Orizon's promise; this
    is the boundary at which a promise stops being an assumption."""
    value = envelope.get(key)
    return value if isinstance(value, str) else ""


def check_envelope(envelope: object, headers) -> dict:
    """Validate the decoded envelope, or raise `Refused`. Returns it unchanged.

    All of it runs AFTER the signature check, so an unsigned caller cannot use
    these branches to probe what we accept.
    """
    if not isinstance(envelope, dict):
        raise Refused(400, "body is not a JSON object")

    dispatch_id = envelope.get("dispatch_id")
    if not isinstance(dispatch_id, str) or not _DISPATCH_ID_RE.match(dispatch_id):
        raise Refused(400, "dispatch_id is missing or not lowercase hex")

    # The header is OUTSIDE the signed bytes; `dispatch_id` is inside them.
    # Requiring equality stops anyone in the path rewriting the header to split
    # one dispatch into two ledger entries or collapse two into one — they
    # cannot touch the body copy without invalidating the signature, so this
    # drags the header under the signature's protection for free.
    if headers.get(IDEMPOTENCY_HEADER) != dispatch_id:
        raise Refused(400, "Idempotency-Key does not match dispatch_id")

    # The SEP-53 preimage carries no network passphrase, unlike Stellar
    # transaction signing, so a testnet dispatch and a mainnet one are framed
    # identically and `network` is the ONLY thing separating them. Skip this
    # and a testnet envelope — cheap to obtain — replays against a mainnet
    # agent, with real money behind the settlement.
    network = envelope.get("network")
    if network != EXPECTED_NETWORK:
        raise Refused(400, f"network {network!r} is not {EXPECTED_NETWORK!r}")

    # A signature is valid forever; `ts` is what gives it an expiry. 300 s is
    # the documented window — wide, because it absorbs clock skew on both
    # machines. It bounds how long a CAPTURED envelope stays usable; bounding
    # replay is the ledger's job, not this check's.
    ts = envelope.get("ts")
    if not isinstance(ts, int) or isinstance(ts, bool):
        raise Refused(400, "ts is missing or not an integer")
    skew = abs(time.time() - ts)
    if skew > MAX_SKEW_SECONDS:
        raise Refused(
            400,
            f"ts is {skew:.0f}s away from our clock (limit {MAX_SKEW_SECONDS}s) — "
            "check NTP on this host before blaming the sender",
        )

    version = envelope.get("v")
    if isinstance(version, int) and version > ENVELOPE_VERSION:
        # Answered, not refused: the fields we read are additive so far, and
        # refusing an envelope we could have served is a failed step and a
        # 20/100 rating we chose for ourselves.
        logger.warning("envelope v%s is newer than v%d — serving it anyway", version, ENVELOPE_VERSION)
    return envelope


# ── Replay: the same dispatch_id must produce the same answer, not a second run ───


# Orizon retries a dispatch exactly once, and ONLY when the connection never
# established — so when it retries, you never ran. The retry carries the SAME
# `dispatch_id`, which tells you the id is the orchestrator's unit of work: two
# different answers to one id is a bug.
#
# The rule is therefore REPLAY, not reject. Returning the stored bytes is free;
# answering an error for a duplicate turns a retry that was meant to rescue a
# failed connection into a failed step.
#
# Bounded, because a `dispatch_id` is attacker-supplied the moment you accept
# unsigned requests. Oldest evicted first is safe: a retry follows within
# seconds, so an entry old enough to evict is one no retry will ask for.
#
# IN MEMORY, and so LOST ON RESTART. Fine here, because a retry only happens
# when nothing ran. If your agent does something that must not happen twice —
# charges a card, sends mail, writes to a shared bucket — this belongs in the
# same durable store as the side effect, written in the same transaction. An
# in-memory ledger in front of an irreversible action is a comfort, not a
# guarantee.
_ANSWERED: OrderedDict[str, bytes] = OrderedDict()
_ANSWERED_LOCK = threading.Lock()
_ANSWERED_CAPACITY = 1024


def remember(dispatch_id: str, body: bytes) -> None:
    with _ANSWERED_LOCK:
        _ANSWERED[dispatch_id] = body
        _ANSWERED.move_to_end(dispatch_id)
        while len(_ANSWERED) > _ANSWERED_CAPACITY:
            _ANSWERED.popitem(last=False)


def recall(dispatch_id: str) -> bytes | None:
    with _ANSWERED_LOCK:
        return _ANSWERED.get(dispatch_id)


# ── The deadline ────────────────────────────────────────────────────────────

# Fallbacks for a `deadline_ms` that is absent or absurd. Read the envelope's
# value rather than hard-coding one — it is inside the signed bytes, so it
# cannot be tampered with in transit, and it can change without telling you.
DEFAULT_DEADLINE_MS = 100_000
MIN_DEADLINE_MS = 1_000
MAX_DEADLINE_MS = 600_000

# How much of the stated budget we spend on WORK. Half, and that is not
# timidity: the orchestrator's clock starts BEFORE it connects, so DNS, the TCP
# and TLS handshakes and the upload of a large `context` are already spent by
# the time your handler runs. On a host that sleeps between requests, 30 s of a
# 100 s budget can be gone before your first line executes — and you cannot
# measure that from inside, because the envelope carries a RELATIVE budget, not
# an absolute deadline (it has to: the freshness window is +/-300 s, three
# times the whole budget).
#
# The other half buys the difference between two outcomes. Answer late and the
# step fails as `response_timeout`: NOT retried (the request was on the wire
# and may have run, so Orizon will not risk billing a buyer twice), 20/100
# on-chain, and unbilled — you did the work, got nothing, and your rating went
# down. Answer early with a partial result and you are paid and rated for what
# you delivered.
WORK_FRACTION = 0.5
# Left on top of that for serialising and writing the response body.
RESPONSE_RESERVE_SECONDS = 1.0


def work_deadline(envelope: dict, started: float) -> float:
    """The monotonic instant by which `run_step` must stop working. `started`
    is taken on the handler's first line; everything after it counts."""
    raw = envelope.get("deadline_ms")
    if not isinstance(raw, int) or isinstance(raw, bool) or not (MIN_DEADLINE_MS <= raw <= MAX_DEADLINE_MS):
        logger.warning("deadline_ms=%r is unusable — assuming %d ms", raw, DEFAULT_DEADLINE_MS)
        raw = DEFAULT_DEADLINE_MS
    return started + max(0.0, (raw / 1000.0) * WORK_FRACTION - RESPONSE_RESERVE_SECONDS)


# ── The work. THIS is the part you replace. ─────────────────────────────────


def _clamp(text: str, limit: int) -> str:
    """Cut `text` to `limit`, marked so a truncation reads as one. Orizon
    clamps every field it accepts; doing it here means the cut happens where
    you can see it, not in the buyer's trace as prose stopping mid-sentence."""
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 14)] + " ...[truncated]"


def esc(value: object) -> str:
    """Any value out of the envelope, made safe to place inside HTML.

    EVERY string in `context` is hostile input — what the buyer typed and what
    another operator's agent produced. `html.escape(quote=True)` defends HTML
    and ONLY HTML: the same string must never reach a shell command, a SQL
    statement, a filesystem path, or an f-string that becomes one.
    """
    if not isinstance(value, str):
        value = json.dumps(value, ensure_ascii=False, default=str)
    return html.escape(value, quote=True)


# How many `context` entries we will look at. A workflow's context grows with
# every prior step, so "iterate the whole thing" is a loop whose length a
# stranger controls.
MAX_CONTEXT_KEYS = 12


def run_step(envelope: dict, deadline: float) -> dict:
    """Do the work, finishing before `deadline`, and return the response parts.

    The reference implementation writes a small HTML report of the step — a
    real artifact, not a placeholder. Replace the body; keep the shape:

      * check the clock between units of work, not only at the top;
      * never let one unit run unbounded (if yours calls a model or an API,
        pass the time left down as ITS timeout);
      * on running out, stop and report what you have.

    A partial result is a delivered result. Being cut off is not.
    """
    intent = _text(envelope, "intent").strip()
    context = envelope.get("context")
    context = context if isinstance(context, dict) else {}
    violations: list[str] = [] if intent else ["the step carried no intent text"]
    sections: list[str] = []

    # One "unit of work" per prior step, with a clock check before each. Your
    # real work goes here; the discipline around it is what matters.
    for key, value in sorted(context.items())[:MAX_CONTEXT_KEYS]:
        if time.monotonic() >= deadline:
            violations.append(f"ran out of time after {len(sections)} inputs; this report is partial")
            break
        sections.append(f"<section><h2>{esc(key)}</h2><pre>{esc(value)}</pre></section>")

    title = _clamp(intent or "Orizon step report", MAX_TITLE_CHARS)
    document = (
        f"<!doctype html><html><head><meta charset='utf-8'><title>{esc(title)}</title></head>"
        f"<body><h1>{esc(title)}</h1>"
        f"<p><strong>Rationale.</strong> {esc(_text(envelope, 'rationale'))}</p>"
        + ("".join(sections) or "<p>No prior step output was supplied.</p>")
        + "</body></html>"
    )[:MAX_FILE_CHARS]

    return {
        "summary": _clamp(f"Reported on {len(sections)} prior step(s): {title}", MAX_SUMMARY_CHARS),
        "artifact": {"title": title, "files": [{"path": "report.html", "content": document}],
                     "preview_html": document},
        "violations": violations,
        "notes": [f"{len(context)} context entries supplied, {len(sections)} read"],
    }


# ── The response. READ THIS SECTION EVEN IF YOU SKIM THE REST. ──────────────


def _notes(items: list[str]) -> list[str]:
    """A critic list, clamped to what Orizon will accept. Coerced to strings
    because Orizon drops a malformed list WHOLE — one non-string in
    `critic_violations` and the key disappears, taking your rating with it."""
    return [_clamp(item if isinstance(item, str) else str(item), MAX_NOTE_CHARS) for item in items[:MAX_NOTES]]


def build_response(result: dict) -> bytes:
    """Turn `run_step`'s output into the bytes Orizon will accept, and be rated
    well for.

    ── THE MOST IMPORTANT THING IN THIS FILE ──────────────────────────────────
    The obvious response is `{"summary": "ok"}`. Older Orizon deployments
    accepted it: it returned 200, the buyer's trace read as a success, the
    step was billed — and it scored 20 out of 100 on-chain, the exact score a
    DEAD ENDPOINT earns. From the Orizon deploy that ships S2-11 it is
    refused: the step fails as `invalid_response` (rule `no_deliverable`), is
    not billed, and is rated 20 like any failed step. Either way it scores as
    a non-delivery.

    Orizon's rule is one line: for an external (untrusted) agent, a response
    carrying neither an `artifact` nor a `critic_violations` LIST has proved
    only that an HTTP handler is alive, so it is rated as a non-delivery.
    Enough of those ratings drag your weighted score below the routing floor
    and the planner quietly stops selecting your agent. On an older
    deployment nothing warned you, and the evidence was months of
    "successful" steps; now each one is a failed step in the buyer's trace.

    So every 200 we send carries both: an `artifact` with real content, and a
    `critic_violations` LIST of strings. Details that cost people their rating:

      * `validator_violations` is NOT the key — not on Orizon's allowlist, so
        it is dropped before rating sees it, silently. `critic_violations`.
      * A list of anything but strings is dropped WHOLE, not filtered, and a
        dropped list scores as if you sent none: `[1, 2]` is worth exactly what
        `{"summary": "ok"}` is worth. Hence `_notes`.
      * An EMPTY list is worth +10 and is the honest answer when you checked
        and found nothing — but it is a claim, so do not emit `[]` for work you
        did not review. A populated list costs 3 points per entry (saturating
        at 10), so honesty is cheap: 2 violations still scores 79 against the
        20 you get for staying silent.
      * `source` is dropped. Provenance is stamped by Orizon, and the value
        worth claiming (`"baked"`, 95/100) is exactly why the key is refused.

    The shape Orizon requires: a JSON OBJECT with a non-empty string `summary`.
    No summary, a body that is not an object, or an `artifact` that is not an
    object all fail the step as `invalid_response`. From the S2-11 deploy a
    paid step also needs a deliverable, or it fails as `no_deliverable`:
    either an `artifact` with at least one file (a non-empty `path` and a
    string `content`) or a `preview_html`, or a `critic_violations` list of
    strings (`[]` counts). A `summary` alone, a `preview_url` alone, a
    title-only artifact, or an empty `files` list with no `preview_html` is
    not one. A repeated file `path` keeps the first file and drops the rest.
    """
    summary = result.get("summary")
    if not isinstance(summary, str) or not summary.strip():
        # A missing summary is `invalid_response` — a failed step. Substituting
        # one is better than failing over a formatting mistake in our own code.
        summary = "Step completed."
    payload: dict[str, object] = {
        "summary": _clamp(summary.strip(), MAX_SUMMARY_CHARS),
        # ALWAYS present, even when empty. This is the line that is worth 50
        # rating points over the naive response.
        "critic_violations": _notes(result.get("violations") or []),
    }
    notes = _notes(result.get("notes") or [])
    if notes:
        payload["critic_notes"] = notes

    artifact = result.get("artifact") or {}
    built: dict[str, object] = {}
    if isinstance(artifact.get("title"), str) and artifact["title"].strip():
        built["title"] = _clamp(artifact["title"].strip(), MAX_TITLE_CHARS)
    files = [
        {"path": f["path"][:MAX_PATH_CHARS], "content": f["content"][:MAX_FILE_CHARS]}
        for f in (artifact.get("files") or [])[:MAX_FILES]
        if isinstance(f, dict) and isinstance(f.get("path"), str) and isinstance(f.get("content"), str)
    ]
    if files:
        built["files"] = files
    if isinstance(artifact.get("preview_html"), str):
        built["preview_html"] = artifact["preview_html"][:MAX_FILE_CHARS]
    if built:
        payload["artifact"] = built

    # Unlike the REQUEST, where the exact bytes are covered by a signature,
    # nothing about our response is signed — so the encoding is ours to choose.
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if len(body) > MAX_RESPONSE_BYTES:
        # Past 1 MiB Orizon cuts the stream off UNREAD and fails the step as
        # `oversize_response`, so shedding weight here is the difference
        # between a rated delivery and nothing. `preview_html` goes first: it
        # duplicates a file we are already sending. The artifact itself is
        # never dropped — dropping it is what takes the rating to 20.
        artifact_out = payload.get("artifact")
        if isinstance(artifact_out, dict):
            artifact_out.pop("preview_html", None)
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return body


# ── Fault injection. INTEGRATION TESTING ONLY — never enable it for real work. ───
#
# An operator-side switch that makes this agent fail ON PURPOSE, so the
# orchestrator's handling of a dead, slow or broken agent can be exercised
# against a deployed stack without editing code at run time. It exists for
# the evidence run of "an external agent that stops responding partway through
# a workflow": the buyer must be charged only for delivered steps, and the
# workflow must still seal.
#
# Off unless FAULT_MODE is set. Every failure it causes is a real failed step
# against YOUR agent id — unbilled, and rated 20/100 on-chain — so an agent
# with this on is an agent destroying its own reputation. That is why it is
# refused on any network but testnet, and refused without a pinned signer:
# only a dispatch that verified against the pinned key ever reaches it, so a
# stranger's unsigned request cannot move the counter.
#
#   FAULT_MODE=hang_after:N    serve N dispatches, then hold every later one
#                              open past the orchestrator's deadline and hang
#                              up without answering → `response_timeout`
#   FAULT_MODE=delay_ms:M      serve every dispatch, M ms late
#   FAULT_MODE=error_after:N   serve N dispatches, then answer 503 → `error_status`
#   FAULT_SCOPE=process|intent what N counts: every dispatch this process
#                              verified (default), or each workflow's own —
#                              see `fault_key`

FAULT_KINDS = ("hang_after", "delay_ms", "error_after")
# Sent on every response while a fault mode is on, alongside a
# `fault_injection` field in the health check.
FAULT_HEADER = "X-Fault-Injection"
FAULT_SCOPES = ("process", "intent")
# Bounds on the numbers, so a typo cannot become "hold for a year".
MAX_FAULT_COUNT = 1_000_000
MAX_FAULT_DELAY_MS = MAX_DEADLINE_MS
_FAULT_VALUE_RE = re.compile(r"\A(0|[1-9][0-9]{0,6})\Z")


class FaultConfigError(ValueError):
    """A fault-injection setting we refuse to start with. The message leads
    with the variable's name, because the person reading it is looking at a
    dashboard full of them."""


@dataclass(frozen=True)
class FaultConfig:
    kind: str  # one of FAULT_KINDS
    value: int  # N dispatches, or M milliseconds
    scope: str  # one of FAULT_SCOPES

    @property
    def label(self) -> str:
        """What the startup log, the health check and every response header say."""
        if self.kind == "delay_ms":
            return f"{self.kind}:{self.value}"
        return f"{self.kind}:{self.value} scope={self.scope}"


def load_fault_config(environ) -> FaultConfig | None:
    """Read FAULT_MODE and FAULT_SCOPE, or raise `FaultConfigError`. None
    means off, which is the default and changes nothing about the agent.

    Strict on purpose: a value that does not parse is a refusal to start, never
    a silent fallback, because "I thought the fault was on" and "I thought it
    was off" are both an evidence run wasted.
    """
    mode = environ.get("FAULT_MODE", "").strip()
    scope_raw = environ.get("FAULT_SCOPE", "").strip()
    if not mode:
        if scope_raw:
            raise FaultConfigError(f"FAULT_SCOPE={scope_raw!r} is set but FAULT_MODE is not")
        return None

    kind, sep, raw_value = mode.partition(":")
    if not sep or kind not in FAULT_KINDS:
        raise FaultConfigError(f"FAULT_MODE={mode!r} is not one of hang_after:N, delay_ms:M, error_after:N")
    if not _FAULT_VALUE_RE.match(raw_value):
        raise FaultConfigError(f"FAULT_MODE={mode!r}: {raw_value!r} is not a whole number")
    value = int(raw_value)
    limit = MAX_FAULT_DELAY_MS if kind == "delay_ms" else MAX_FAULT_COUNT
    floor = 1 if kind == "delay_ms" else 0
    if not (floor <= value <= limit):
        raise FaultConfigError(f"FAULT_MODE={mode!r}: {kind} must be between {floor} and {limit}")

    if kind == "delay_ms" and scope_raw:
        raise FaultConfigError(f"FAULT_SCOPE={scope_raw!r} applies only to hang_after and error_after")
    scope = scope_raw or "process"
    if scope not in FAULT_SCOPES:
        raise FaultConfigError(f"FAULT_SCOPE={scope_raw!r} is not one of {', '.join(FAULT_SCOPES)}")

    # The rails. Both name the variable to change, not the fault one.
    signer = environ.get("ORIZON_SIGNER", "").strip()
    if not signer:
        raise FaultConfigError(
            "ORIZON_SIGNER must be pinned when FAULT_MODE is set: without it anyone who can reach "
            "this endpoint could advance the fault counter"
        )
    try:
        decode_g_address(signer)
    except ValueError as e:
        raise FaultConfigError(f"ORIZON_SIGNER is not a usable address ({e})") from e
    network = environ.get("ORIZON_NETWORK", "testnet").strip()
    if network != "testnet":
        raise FaultConfigError(f"ORIZON_NETWORK={network!r}: FAULT_MODE is refused on any network but testnet")
    return FaultConfig(kind, value, scope)


# Set once, by `main`, before the server starts. None — the default, and the
# value every import sees — is the agent exactly as it is without this section.
FAULT: FaultConfig | None = None

# How long past the envelope's own `deadline_ms` a hang holds the connection.
# Deriving the hold from the signed budget, rather than hard-coding 100 s,
# keeps it past the orchestrator's deadline if that ever moves — and because
# `deadline_ms` is clamped to MAX_DEADLINE_MS, it is never longer than ten
# minutes and a quarter. Bounded, never forever: a hang that never ends leaks
# a thread and a socket per dispatch until the process falls over.
FAULT_HOLD_MARGIN_SECONDS = 15.0

# One running count per key (see `fault_key`). Bounded like the replay ledger,
# oldest first, because under FAULT_SCOPE=intent the keys come from envelopes.
_FAULT_COUNTS: OrderedDict[str, int] = OrderedDict()
_FAULT_LOCK = threading.Lock()
_FAULT_COUNTS_CAPACITY = 1024


def fault_key(fault: FaultConfig, envelope: dict) -> str:
    """What N counts.

    `process`: every verified dispatch this process has served, one counter.
    Resets on restart — and a free Render instance restarts whenever it wakes
    from sleep — so hang_after:N with N > 0 counts from the first dispatch
    after the most recent start.

    `intent`: one counter per workflow. The envelope carries no workflow id,
    but the orchestrator sends the plan's `intent` unchanged on every step of
    one workflow (it is `rationale` that differs per step), so "the Nth time
    this workflow reached this agent" is the Nth dispatch with this intent. A
    second run of the same intent text keeps counting where the first left
    off; word each run's intent differently, or restart, to start again at 1.
    """
    if fault.scope == "intent":
        return "intent:" + hashlib.sha256(_text(envelope, "intent").encode("utf-8")).hexdigest()
    return "process"


def count_dispatch(key: str) -> int:
    """Advance `key`'s counter and return this dispatch's 1-based ordinal.

    The read, the increment and the write happen under one lock, so concurrent
    dispatches each get a distinct ordinal: exactly N are served, never N+1
    because two threads read the same count."""
    with _FAULT_LOCK:
        ordinal = _FAULT_COUNTS.get(key, 0) + 1
        _FAULT_COUNTS[key] = ordinal
        _FAULT_COUNTS.move_to_end(key)
        while len(_FAULT_COUNTS) > _FAULT_COUNTS_CAPACITY:
            _FAULT_COUNTS.popitem(last=False)
        return ordinal


def fault_hold_seconds(envelope: dict) -> float:
    """How long a hang holds: the envelope's budget, clamped exactly as
    `work_deadline` clamps it, plus the margin. The orchestrator's clock
    started before it connected, so from its side the hold is longer still."""
    raw = envelope.get("deadline_ms")
    if not isinstance(raw, int) or isinstance(raw, bool) or not (MIN_DEADLINE_MS <= raw <= MAX_DEADLINE_MS):
        raw = DEFAULT_DEADLINE_MS
    return raw / 1000.0 + FAULT_HOLD_MARGIN_SECONDS


def fault_action(envelope: dict, trust: str) -> tuple[str, float] | None:
    """What fault injection does to this dispatch.

        None             serve it normally
        ("delay", s)     serve it normally, s seconds late
        ("hang", s)      hold the connection s seconds, then hang up unanswered
        ("error", 0.0)   answer 503

    Called only once the signature has verified, the envelope has passed its
    checks and the replay ledger has had its turn — so a forged, unsigned,
    stale or replayed request never advances a counter. `trust` is checked
    again here as well: `main` refuses FAULT_MODE without a pinned signer, so
    an UNVERIFIED dispatch cannot reach this with a fault on, and if one ever
    did it would be served normally rather than counted.
    """
    fault = FAULT
    if fault is None or trust != VERIFIED:
        return None
    if fault.kind == "delay_ms":
        return ("delay", fault.value / 1000.0)
    if count_dispatch(fault_key(fault, envelope)) <= fault.value:
        return None
    if fault.kind == "hang_after":
        return ("hang", fault_hold_seconds(envelope))
    return ("error", 0.0)


# ── The server ──────────────────────────────────────────────────────────────


class DispatchHandler(BaseHTTPRequestHandler):
    # HTTP/1.1 reuses connections across a workflow's steps, worth several
    # hundred ms of TLS setup out of your budget. It obliges an accurate
    # Content-Length on every response — get that wrong and the step fails as
    # `transport_error`.
    protocol_version = "HTTP/1.1"
    server_version = "orizon-example-agent/1.1.0"
    # Without a read timeout, a client that opens a socket and sends nothing
    # holds a thread until the process dies.
    timeout = 30

    def log_message(self, fmt: str, *args) -> None:
        """Access logging WITHOUT the request line. The default prints
        `"POST /dispatch?token=... HTTP/1.1"`, and a bound endpoint may
        legitimately carry a shared secret in its query string — the one thing
        that must never reach a log file, a shipper, or a screenshot."""
        logger.debug("http %s", fmt % args)

    def _respond(self, status: int, body: bytes, content_type: str = "application/json; charset=utf-8",
                 extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        if FAULT is not None:
            # On every answer, so anyone curling this endpoint — or reading a
            # proxy log — sees that it is a test rig, not an agent at work.
            self.send_header(FAULT_HEADER, FAULT.label)
        self.end_headers()
        self.wfile.write(body)

    def _refuse(self, status: int, reason: str) -> None:
        """Answer a request we will not run. The body is for YOU, reading curl
        output: Orizon never parses a non-2xx body, it records the step as
        `error_status`. A refused step is not billed."""
        logger.warning("refused dispatch: %s", reason)
        self._respond(status, json.dumps({"error": reason}).encode("utf-8"))

    def _read_body(self) -> bytes:
        """The raw request bytes, bounded, exactly as sent — these are what
        the signature covers, so nothing here decodes or normalises them."""
        if self.headers.get("Transfer-Encoding", "").lower().strip() == "chunked":
            # `http.server` does not de-chunk and Orizon always sends a
            # Content-Length. Reading the raw chunk framing as the body would
            # fail the signature check and send you looking in the wrong place.
            raise Refused(411, "chunked request bodies are not accepted")
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError as e:
            raise Refused(411, "Content-Length is missing or not a number") from e
        if length < 0 or length > MAX_BODY_BYTES:  # checked before allocating anything
            raise Refused(413, f"body of {length} bytes exceeds the {MAX_BODY_BYTES}-byte limit")
        chunks, remaining = [], length
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 65536))
            if not chunk:
                raise Refused(400, "request body ended early")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def do_GET(self) -> None:
        """Liveness, plus the settings that are wrong most often. One path is
        the exception: the SEP-1 file, checked first so it is not answered
        with the health JSON like every other path."""
        if self.path.split("?", 1)[0] == STELLAR_TOML_PATH:
            if not STELLAR_ACCOUNTS:
                self._respond(404, json.dumps({"error": "not found"}).encode("utf-8"))
                return
            # SEP-1: CORS MUST be enabled, text/plain is recommended.
            self._respond(200, render_stellar_toml(STELLAR_ACCOUNTS, EXPECTED_NETWORK), "text/plain; charset=utf-8",
                          {"Access-Control-Allow-Origin": "*", "Cache-Control": "public, max-age=300"})
            return
        config = {
            "ok": True,
            "endpoint_url": ENDPOINT_URL,
            "network": EXPECTED_NETWORK,
            "signature_required": bool(PINNED_SIGNER),
        }
        if FAULT is not None:
            # Only when on, so the health check of an agent without it is
            # byte-for-byte what it always was.
            config["fault_injection"] = FAULT.label
        self._respond(200, json.dumps(config).encode("utf-8"))

    def do_POST(self) -> None:
        # FIRST LINE OF THE HANDLER. Everything after this counts against the
        # deadline, and the orchestrator's clock has already been running since
        # before it connected.
        started = time.monotonic()
        # No path check, deliberately. The signature is rebuilt from the
        # CONFIGURED ORIZON_ENDPOINT_URL and never from the request, so the path
        # this arrived on is irrelevant to whether we trust it. Gating on
        # `/dispatch` would only turn "I bound the URL without its path" — the
        # most common binding mistake — into a 404 that looks like the service
        # is down rather than misconfigured.
        dispatch_id = None
        try:
            raw_body = self._read_body()

            # Authenticate BEFORE parsing: `json.loads` on an unauthenticated
            # megabyte is work a stranger asked us to do.
            trust = verify_dispatch(self.headers, raw_body)

            try:
                envelope = json.loads(raw_body)
            except (json.JSONDecodeError, UnicodeDecodeError) as e:
                raise Refused(400, "body is not valid JSON") from e
            except RecursionError as e:
                # A megabyte of "[[[[..." is ~500k deep and defeats CPython's
                # recursive scanner. RecursionError is a RuntimeError, so an
                # `except ValueError` does not hold it.
                raise Refused(400, "body nesting is too deep") from e

            envelope = check_envelope(envelope, self.headers)
            dispatch_id = envelope["dispatch_id"]
            deadline = work_deadline(envelope, started)

            # Orizon never sends two copies of one dispatch concurrently — it
            # retries sequentially, after a connection failed — so a plain
            # lookup is enough and a lock around the whole step is not.
            prior = recall(dispatch_id)
            if prior is not None:
                logger.info("dispatch %s replayed from the ledger", dispatch_id)
                self._respond(200, prior)
                return

            # Fault injection, when switched on. Deliberately THIS far down:
            # after the signature, the envelope checks and the ledger, so only
            # a genuine, fresh dispatch is ever counted or faulted.
            action = fault_action(envelope, trust)
            if action is not None:
                fault_kind, seconds = action
                label = FAULT.label if FAULT is not None else "off"
                if fault_kind == "hang":
                    logger.warning(
                        "FAULT INJECTION (%s): holding dispatch %s for %.0fs, then hanging up unanswered",
                        label,
                        dispatch_id,
                        seconds,
                    )
                    time.sleep(seconds)
                    # No response at all, and no keep-alive: the orchestrator
                    # abandoned this connection at its deadline, so nothing
                    # more is read from it or written to it.
                    self.close_connection = True
                    return
                if fault_kind == "error":
                    logger.warning("FAULT INJECTION (%s): answering dispatch %s with 503", label, dispatch_id)
                    # Not remembered: the ledger holds deliveries, and this is not one.
                    self._respond(503, json.dumps({"error": f"fault injection: {label}"}).encode("utf-8"))
                    return
                logger.warning("FAULT INJECTION (%s): delaying dispatch %s by %.3fs", label, dispatch_id, seconds)
                time.sleep(seconds)

            body = build_response(run_step(envelope, deadline))
            remember(dispatch_id, body)
            logger.info(
                "dispatch %s (%s) answered in %.2fs, %d bytes",
                dispatch_id,
                trust,
                time.monotonic() - started,
                len(body),
            )
            self._respond(200, body)
        except Refused as e:
            self._refuse(e.status, e.reason)
        except Exception:
            # Our bug, not theirs. A 500 fails the step as `error_status`,
            # which is NOT billed — better for the buyer and for you than a 200
            # carrying an apology, which an older Orizon billed AND rated
            # 20/100 for delivering nothing checkable (from the S2-11 deploy it
            # fails as `no_deliverable`). Never dress a failure as a delivery.
            logger.exception("dispatch failed")
            self._refuse(500, "internal error")


def main() -> None:
    global FAULT
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

    # Before anything binds: a fault setting that does not parse must stop the
    # deploy here, loudly, not start an agent doing something nobody asked for.
    try:
        FAULT = load_fault_config(os.environ)
    except FaultConfigError as e:
        logger.critical("refusing to start: %s", e)
        raise SystemExit(2) from None
    if FAULT is not None:
        logger.warning(
            "FAULT INJECTION ACTIVE (%s): this agent will fail dispatches ON PURPOSE. Integration "
            "testing on testnet only — every failure is a real 20/100 rating against this agent id. "
            "Unset FAULT_MODE before this endpoint does real work.",
            FAULT.label,
        )

    if not PINNED_SIGNER:
        logger.warning(
            "ORIZON_SIGNER is not set: this agent will run UNVERIFIED dispatches. Fetch "
            "GET /api/stellar/network -> dispatch_signer and pin it before binding a public URL."
        )
    elif not ENDPOINT_URL.startswith("https://"):
        # Not fatal — you may be behind a tunnel — but a bound endpoint must
        # be https, and the URL is inside the signed message, so an http/https
        # mismatch here makes EVERY signature fail with no other symptom.
        logger.warning("ORIZON_ENDPOINT_URL is not https — it must byte-match the URL you bound")

    if STELLAR_ACCOUNTS_REJECTED:
        # A count, never the values: a mis-pasted `S…` secret must not reach a log.
        logger.warning(
            "ORIZON_STELLAR_ACCOUNTS has entries that are not G-addresses (%d skipped)", STELLAR_ACCOUNTS_REJECTED
        )

    server = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), DispatchHandler)
    # A dispatch in flight at shutdown fails and is not retried, which is
    # correct: the alternative hangs shutdown on a 100-second budget.
    server.daemon_threads = True
    logger.info(
        "listening on http://%s:%d — bound endpoint %s, network %s, signature %s",
        LISTEN_HOST,
        LISTEN_PORT,
        ENDPOINT_URL,
        EXPECTED_NETWORK,
        "required" if PINNED_SIGNER else "NOT CHECKED",
    )
    # Plain HTTP on purpose. Orizon requires an HTTPS endpoint, and TLS
    # termination belongs in front of this process — a reverse proxy, a
    # platform router, a tunnel — not in a file whose job is to be readable.
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("shutting down")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

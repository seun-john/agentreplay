"""Hash-chained agent traces.

Each event is stored with its position, the hash of the previous event and its own hash, so
editing, reordering, inserting or removing an event breaks the chain from that point on.
This is tamper-evident, not tamper-proof: someone who can rewrite the whole file can
rebuild a valid chain. Keep the root hash somewhere they cannot reach (a ticket, an email,
a signed commit) and pass it to `verify --root-hash`.
"""

from __future__ import annotations

import difflib
import re
from collections.abc import Iterable
from typing import Any

from .core import InputError, canonical, coverage, digest, finding, report, require
from .redact import PLACEHOLDER, Redactor

GENESIS = "0" * 64

# Keys whose value is a secret whatever it looks like: {"password": "hunter2"},
# {"Authorization": "..."}, {"x-api-key": ...}. Hyphens and spaces count as underscores, and
# a prefix such as "client_" or "x_" is allowed, so "max_tokens" or "secret_santa" do not match.
SECRET_KEY = re.compile(
    r"(?:.*_)?(?:password|passwd|pwd|passphrase|secret|token|api_?key|apikey|access_?key|"
    r"authorization|cookies?|credentials?|private_?key|client_?secret|secret_?key)"
)


def _secret_key(key: Any) -> bool:
    return isinstance(key, str) and bool(
        SECRET_KEY.fullmatch(re.sub(r"[\s-]+", "_", key.strip().lower()))
    )


def _strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _strings(key)
            yield from _strings(item)


def _clean(value: Any, redactor: Redactor, secret: bool = False) -> Any:
    """Redact every string value, keeping the shape of the event.

    A value stored under a secret-looking key is replaced whole, whatever its shape, because
    agents pass passwords and tokens as bare values ({"password": "hunter2"}) that no text
    pattern can recognise.
    """
    if secret and value is not None and not isinstance(value, bool) and value != "":
        if isinstance(value, str) and PLACEHOLDER.fullmatch(value):
            return value
        text = value if isinstance(value, str) else canonical(value)
        return redactor.placeholder("SECRET", text)
    if isinstance(value, str):
        return redactor.text(value)
    if isinstance(value, list):
        return [_clean(v, redactor) for v in value]
    if isinstance(value, dict):
        # Keys are redacted too: agents key results by what they looked up, such as an
        # email address. The secret-key test reads the original key.
        return {
            (redactor.text(k) if isinstance(k, str) else k): _clean(v, redactor, _secret_key(k))
            for k, v in value.items()
        }
    return value


def record(data: dict[str, Any], terms: Iterable[str] = ()) -> dict[str, Any]:
    events = require(data, "events", list)
    for index, event in enumerate(events):
        if not isinstance(event, dict):
            raise InputError(f"Event {index} must be an object")
    # One context for the whole trace: a value keeps one placeholder in every event, and
    # placeholders already in the input (text redacted earlier) are never reused.
    redactor = Redactor(terms)
    for text in _strings(events):
        redactor.reserve(text)
    chain: list[dict[str, Any]] = []
    previous = GENESIS
    for index, event in enumerate(events):
        body = {"index": index, "previous": previous, "event": _clean(event, redactor)}
        previous = digest(body)
        chain.append({**body, "hash": previous})
    return report(
        "AgentReplay",
        [
            finding(
                "RECORDED",
                "Events redacted and chained. Store the root hash somewhere separate.",
                events=len(chain),
                root_hash=previous,
            )
        ],
        events=chain,
        root_hash=previous,
        scope="recording and integrity checking only; no model re-runs or automatic capture",
    )


def verify(data: dict[str, Any], root_hash: str | None = None) -> dict[str, Any]:
    events = require(data, "events", list)
    out: list[dict[str, Any]] = []
    previous = GENESIS
    for index, event in enumerate(events):
        problems = []
        if not isinstance(event, dict):
            problems.append("not an object")
        else:
            if event.get("index") != index:
                problems.append(f"index is {event.get('index')!r}, expected {index}")
            if event.get("previous") != previous:
                problems.append("previous hash does not match the preceding event")
            body = {k: v for k, v in event.items() if k != "hash"}
            if event.get("hash") != digest(body):
                problems.append("content does not match its own hash")
        out.append(
            finding(
                "PASS" if not problems else "TAMPERED",
                "Hash-chain check." if not problems else "; ".join(problems),
                index=index,
            )
        )
        previous = event.get("hash", "") if isinstance(event, dict) else ""
    # The anchor must come from outside the file. A hash written inside the trace only shows
    # that the file agrees with itself, so it is ignored and the report says so.
    anchor = root_hash
    embedded = data.get("expected_root_hash")
    ignored = (
        " The expected_root_hash written inside the trace was ignored; only a root hash you "
        "supply with --root-hash counts."
        if embedded is not None
        else ""
    )
    extra = {"ignored_expected_root_hash": embedded} if embedded is not None else {}
    if not events:
        out.append(finding("NEEDS_REVIEW", "The trace is empty."))
    elif anchor:
        match = previous == anchor
        out.append(
            finding(
                "PASS" if match else "TAMPERED",
                "Final hash matches the root hash you supplied."
                if match
                else "Final hash differs from the root hash you supplied; events were changed, "
                "added or removed after it was recorded.",
                root_hash=previous,
                **extra,
            )
        )
    else:
        out.append(
            finding(
                "UNANCHORED",
                "No root hash from an independent source was supplied, so a rewritten whole "
                "chain would not be detected." + ignored,
                root_hash=previous,
                **extra,
            )
        )
    # Without a root hash from outside the file, an event that passes is only consistent with
    # the rest of the chain: someone who rewrote the whole chain would pass too. Such events
    # are undecided. Events that fail are decided either way.
    unanchored = bool(events) and not anchor
    passed = sum(1 for f in out if f["status"] == "PASS" and "index" in f["evidence"])
    undecided = passed if unanchored else 0
    return report(
        "AgentReplay",
        out,
        coverage=coverage(
            "events",
            len(events),
            len(events) - undecided,
            {"unanchored": undecided},
            notes=[
                "no root hash from an independent source was supplied, so passing events show "
                "only that the chain is consistent, not that it is the one recorded"
            ]
            if unanchored
            else [],
        ),
        root_hash=previous,
    )


def compare(data: dict[str, Any]) -> dict[str, Any]:
    first = require(data, "events", list)
    second = require(data, "other_events", list)

    def key(event: Any) -> str:
        # Compare content only, so two traces recorded at different times still match.
        if isinstance(event, dict) and "event" in event:
            return digest(event["event"])
        return digest(event)

    a, b = [key(e) for e in first], [key(e) for e in second]
    # Position by position, kept for existing readers of the report.
    changed_positions = [
        i for i in range(max(len(a), len(b))) if i >= len(a) or i >= len(b) or a[i] != b[i]
    ]
    # Aligned by content, so one inserted event shows as one insertion, not as every later
    # position changing.
    changed: list[dict[str, int]] = []
    inserted: list[int] = []
    removed: list[int] = []
    matcher = difflib.SequenceMatcher(a=a, b=b, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        pairs = min(i2 - i1, j2 - j1)
        changed.extend({"first": i1 + k, "second": j1 + k} for k in range(pairs))
        removed.extend(range(i1 + pairs, i2))
        inserted.extend(range(j1 + pairs, j2))
    differs = bool(changed or inserted or removed)
    return report(
        "AgentReplay",
        coverage=coverage("events", max(len(a), len(b)), max(len(a), len(b))),
        findings=[
            finding(
                "DIFFERENT" if differs else "MATCH",
                f"{len(changed)} event(s) changed, {len(inserted)} inserted in the second "
                f"trace, {len(removed)} removed from the first."
                if differs
                else "Event content is identical.",
                changed=changed,
                inserted=inserted,
                removed=removed,
                changed_indices=changed_positions,
                first_length=len(a),
                second_length=len(b),
            )
        ],
    )

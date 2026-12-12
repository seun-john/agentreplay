from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from agentreplay.cli import main
from agentreplay.core import InputError
from agentreplay.trace import compare, record, verify

EVENTS = [
    {"type": "prompt", "text": "Summarise the file for ada@example.com"},
    {"type": "tool_call", "tool": "read_file", "args": {"path": "a.txt"}},
    {"type": "answer", "text": "Done", "key": "sk-abcdefghijklmnopqrstuv"},
]


def chain() -> dict[str, Any]:
    return record({"events": EVENTS})


def statuses(result: dict[str, Any]) -> list[str]:
    return [f["status"] for f in result["findings"]]


def test_record_redacts_strings_and_keeps_shape() -> None:
    result = chain()
    assert result["events"][0]["event"]["text"] == "Summarise the file for [EMAIL_001]"
    assert result["events"][1]["event"]["args"] == {"path": "a.txt"}
    assert "sk-abc" not in json.dumps(result)
    assert result["events"][2]["event"]["key"] == "[TOKEN_001]"


def test_record_chain_links() -> None:
    events = chain()["events"]
    assert events[0]["previous"] == "0" * 64
    assert events[1]["previous"] == events[0]["hash"]


def test_verify_clean_chain_with_and_without_anchor() -> None:
    result = chain()
    assert statuses(verify({"events": result["events"]})) == ["PASS", "PASS", "PASS", "UNANCHORED"]
    anchored = verify({"events": result["events"]}, result["root_hash"])
    assert statuses(anchored)[-1] == "PASS"


def test_coverage_without_an_anchor_leaves_passing_events_undecided() -> None:
    events = chain()["events"]
    block = verify({"events": events})["coverage"]
    assert (block["unit"], block["items"], block["decided"], block["undecided"]) == (
        "events",
        3,
        0,
        3,
    )
    assert block["reasons"] == {"unanchored": 3}
    assert "no root hash" in block["notes"][0]


def test_coverage_without_an_anchor_still_decides_the_events_that_fail() -> None:
    edited = chain()["events"]
    edited[1]["event"]["args"]["path"] = "secret.txt"
    block = verify({"events": edited})["coverage"]
    assert block["items"] == 3
    # event 1 is TAMPERED (decided); events 0 and 2 pass but are unanchored
    assert (block["decided"], block["undecided"]) == (1, 2)
    assert block["decided"] + block["undecided"] == block["items"]
    assert sum(block["reasons"].values()) == block["undecided"]


def test_coverage_with_an_anchor_decides_every_event() -> None:
    result = chain()
    block = verify({"events": result["events"]}, result["root_hash"])["coverage"]
    assert (block["decided"], block["undecided"], block["reasons"], block["notes"]) == (
        3,
        0,
        {},
        [],
    )


def test_coverage_of_an_empty_trace_and_of_compare_and_record() -> None:
    assert verify({"events": []})["coverage"]["items"] == 0
    both = {"events": chain()["events"], "other_events": chain()["events"][:2]}
    assert compare(both)["coverage"]["items"] == 3
    assert "coverage" not in chain()


def test_cli_min_coverage_needs_an_anchor(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    result = chain()
    src = tmp_path / "trace.json"
    src.write_text(json.dumps({"events": result["events"]}), encoding="utf-8")
    out = str(tmp_path / "r.json")
    assert main(["verify", str(src), "-o", out, "--min-coverage", "100"]) == 3
    assert "coverage: decided 0 of 3 events; 3 could not be checked (unanchored 3)" in (
        capsys.readouterr().err
    )
    anchored = ["--root-hash", result["root_hash"]]
    assert main(["verify", str(src), "-o", out, *anchored, "--min-coverage", "100"]) == 0


def test_edit_is_detected_at_that_event() -> None:
    result = chain()
    edited = copy.deepcopy(result["events"])
    edited[1]["event"]["args"]["path"] = "secret.txt"
    got = statuses(verify({"events": edited}))
    assert got[:3] == ["PASS", "TAMPERED", "PASS"]


def test_removed_event_is_detected() -> None:
    events = chain()["events"]
    del events[1]
    assert "TAMPERED" in statuses(verify({"events": events}))


def test_reordered_events_are_detected() -> None:
    events = chain()["events"]
    events[0], events[1] = events[1], events[0]
    assert statuses(verify({"events": events})).count("TAMPERED") >= 2


def test_whole_chain_rewrite_is_caught_only_with_an_anchor() -> None:
    original = chain()
    forged = record({"events": [*EVENTS[:2], {"type": "answer", "text": "Different"}]})
    assert "TAMPERED" not in statuses(verify({"events": forged["events"]}))
    assert "TAMPERED" in statuses(verify({"events": forged["events"]}, original["root_hash"]))


def test_malformed_event_is_reported_not_raised() -> None:
    result = verify({"events": [1]})
    assert result["findings"][0]["status"] == "TAMPERED"
    assert "not an object" in result["findings"][0]["message"]


def test_empty_trace_needs_review() -> None:
    assert statuses(verify({"events": []})) == ["NEEDS_REVIEW"]


def test_record_rejects_non_object_events() -> None:
    with pytest.raises(InputError):
        record({"events": ["text"]})


def test_compare_ignores_recording_time_and_hash_context() -> None:
    a, b = chain()["events"], chain()["events"]
    assert statuses(compare({"events": a, "other_events": b})) == ["MATCH"]


def test_compare_reports_changed_and_extra_positions() -> None:
    other = [*EVENTS[:2], {"type": "answer", "text": "Changed"}, {"type": "extra"}]
    result = compare({"events": EVENTS, "other_events": other})
    assert result["findings"][0]["evidence"]["changed_indices"] == [2, 3]


def test_cli_round_trip(tmp_path: Path) -> None:
    src = tmp_path / "events.json"
    src.write_text(json.dumps({"events": EVENTS}), encoding="utf-8")
    recorded = tmp_path / "trace.json"
    assert main(["record", str(src), "-o", str(recorded)]) == 0
    root = json.loads(recorded.read_text(encoding="utf-8"))["root_hash"]
    out = tmp_path / "v.json"
    assert main(["verify", str(recorded), "--root-hash", root, "--strict", "-o", str(out)]) == 0
    assert main(["verify", str(recorded), "--root-hash", "0" * 64, "--strict", "-o", str(out)]) == 1


def test_cli_strict_unanchored_is_not_ok(tmp_path: Path) -> None:
    src = tmp_path / "events.json"
    src.write_text(json.dumps({"events": EVENTS}), encoding="utf-8")
    recorded = tmp_path / "trace.json"
    main(["record", str(src), "-o", str(recorded)])
    assert main(["verify", str(recorded), "--strict", "-o", str(tmp_path / "v.json")]) == 1


def test_cli_refuses_to_overwrite_its_input(tmp_path: Path) -> None:
    src = tmp_path / "events.json"
    src.write_text(json.dumps({"events": EVENTS}), encoding="utf-8")
    assert main(["record", str(src), "-o", str(src)]) == 2
    assert json.loads(src.read_text(encoding="utf-8"))["events"] == EVENTS


# --- Review fixes, December 2026 -------------------------------------------------------


def test_secrets_under_secret_keys_are_redacted_whatever_their_shape() -> None:
    events = [
        {
            "type": "tool_call",
            "tool": "login",
            "args": {"username": "john", "password": "hunter2", "api_key": "abc123def456"},
        },
        {
            "type": "tool_call",
            "tool": "http",
            "args": {"headers": {"Authorization": "Bearer abcdefghijklmnopqrstuvwxyz123456"}},
        },
        {"type": "tool_call", "tool": "db", "args": {"client_secret": 12345678, "pin_hint": "x"}},
        {"type": "tool_call", "tool": "web", "args": {"Set-Cookie": ["sid=abc", "uid=def"]}},
    ]
    text = json.dumps(record({"events": events})["events"])
    for secret in ("hunter2", "abc123def456", "abcdefghijklmnopqrstuvwxyz", "12345678", "sid=abc"):
        assert secret not in text
    args = record({"events": events})["events"][0]["event"]["args"]
    assert args["username"] == "john"
    assert args["password"].startswith("[SECRET_")


def test_keys_that_only_look_like_secret_keys_are_left_alone() -> None:
    event = {"type": "llm", "args": {"max_tokens": 512, "token_count": 40, "secret_santa": "Ada"}}
    assert record({"events": [event]})["events"][0]["event"] == event


def test_bearer_paystack_and_flutterwave_tokens_are_redacted_in_text() -> None:
    # Built at run time so that no key-shaped literal sits in the repository (GitHub push
    # protection rightly blocks those, even fake ones).
    tail = "abcdef1234567890abcdef12"
    paystack, public = "sk_" + "live_" + tail, "pk_" + "test_" + tail
    flutterwave = "FLW" + "SECK-" + tail + "-X"
    events = [
        {"type": "tool_call", "tool": "paystack", "args": {"key": paystack}},
        {"type": "note", "text": f"public {public} used"},
        {"type": "note", "text": f"flutterwave {flutterwave} here"},
        {"type": "note", "text": "curl -H 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz1234'"},
        {"type": "tool_call", "tool": "f", "arguments": '{"password":"hunter2","q":"a"}'},
    ]
    text = json.dumps(record({"events": events})["events"])
    for secret in (tail, "abcdefghijklmnopqrstuvwxyz1234", "hunter2"):
        assert secret not in text
    assert text.count("[TOKEN_") == 4


def test_a_root_hash_inside_the_trace_is_not_an_anchor() -> None:
    forged = record({"events": [*EVENTS[:2], {"type": "answer", "text": "Different"}]})
    data = {"events": forged["events"], "expected_root_hash": forged["root_hash"]}
    result = verify(data)
    assert statuses(result)[-1] == "UNANCHORED"
    assert "expected_root_hash" in result["findings"][-1]["message"]
    assert result["coverage"]["decided"] == 0
    # With a real anchor from outside the file the forgery is caught.
    original = chain()["root_hash"]
    assert statuses(verify(data, original))[-1] == "TAMPERED"


def test_one_placeholder_per_value_across_the_whole_trace() -> None:
    events = [
        {"type": "prompt", "text": "Email ada@example.com"},
        {"type": "answer", "text": "Sent to bob@example.com"},
        {"type": "answer", "text": "Copied ada@example.com"},
    ]
    got = [e["event"]["text"] for e in record({"events": events})["events"]]
    assert got == ["Email [EMAIL_001]", "Sent to [EMAIL_002]", "Copied [EMAIL_001]"]


def test_already_redacted_text_can_be_recorded() -> None:
    events = [
        {"text": "Redacted earlier: [EMAIL_001]; new: c@d.com"},
        {"text": "and e@f.com, then c@d.com again"},
    ]
    got = [e["event"]["text"] for e in record({"events": events})["events"]]
    assert got == [
        "Redacted earlier: [EMAIL_001]; new: [EMAIL_002]",
        "and [EMAIL_003], then [EMAIL_002] again",
    ]


def test_compare_aligns_events_and_names_insertions() -> None:
    other = [EVENTS[0], {"type": "note", "text": "inserted"}, *EVENTS[1:]]
    evidence = compare({"events": EVENTS, "other_events": other})["findings"][0]["evidence"]
    assert (evidence["inserted"], evidence["removed"], evidence["changed"]) == ([1], [], [])
    back = compare({"events": other, "other_events": EVENTS})["findings"][0]["evidence"]
    assert (back["inserted"], back["removed"], back["changed"]) == ([], [1], [])
    edited = [*EVENTS[:2], {"type": "answer", "text": "Changed"}]
    ev = compare({"events": EVENTS, "other_events": edited})["findings"][0]["evidence"]
    assert ev["changed"] == [{"first": 2, "second": 2}]


def test_cli_compare_two_files_and_record_jsonl(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    jsonl = tmp_path / "session.jsonl"
    jsonl.write_text("\n".join(json.dumps(e) for e in EVENTS) + "\n\n", encoding="utf-8")
    first, second = tmp_path / "a.json", tmp_path / "b.json"
    assert main(["record", str(jsonl), "-o", str(first)]) == 0
    assert "root hash:" in capsys.readouterr().err
    assert len(json.loads(first.read_text(encoding="utf-8"))["events"]) == 3
    second.write_text(json.dumps(record({"events": EVENTS})), encoding="utf-8")
    out = tmp_path / "c.json"
    assert main(["compare", str(first), "--other", str(second), "-o", str(out), "--strict"]) == 0
    bad = tmp_path / "bad.jsonl"
    bad.write_text('{"a": 1}\n[1]\n', encoding="utf-8")
    assert main(["record", str(bad), "-o", str(out)]) == 2


def test_cli_record_confidential_terms(tmp_path: Path) -> None:
    src = tmp_path / "events.json"
    src.write_text(json.dumps({"events": [{"text": "Patient Ada Obi at UCH"}]}), "utf-8")
    out = tmp_path / "t.json"
    assert main(["record", str(src), "-t", "Ada Obi", "-o", str(out)]) == 0
    text = json.loads(out.read_text(encoding="utf-8"))["events"][0]["event"]["text"]
    assert text == "Patient [CONFIDENTIAL_001] at UCH"


def test_long_dotted_text_is_redacted_in_linear_time() -> None:
    import time

    from agentreplay.redact import redact

    for text in ("a." * 50_000, "a@" + "b." * 50_000):
        start = time.perf_counter()
        redact(text)
        assert time.perf_counter() - start < 2


def test_emails_still_found_after_punctuation() -> None:
    from agentreplay.redact import redact

    text = "mail <ada@example.com>, ..bob@example.org and x_y.z+1@mail.example.ng."
    out, mapping = redact(text)
    assert sorted(mapping.values()) == [
        "ada@example.com",
        "bob@example.org",
        "x_y.z+1@mail.example.ng",
    ]
    assert out == "mail <[EMAIL_001]>, ..[EMAIL_002] and [EMAIL_003]."


# --- Security pass, December 2026 ------------------------------------------------------


def test_personal_data_used_as_an_object_key_is_redacted() -> None:
    # Agents often key results by the thing they looked up: {"ada@example.com": {...}}.
    events = [
        {"type": "tool_result", "rows": {"ada@example.com": {"status": "sent"}}},
        {"type": "note", "text": "Wrote to ada@example.com"},
    ]
    out = record({"events": events})["events"]
    text = json.dumps(out)
    assert "ada@example.com" not in text
    assert list(out[0]["event"]["rows"]) == ["[EMAIL_001]"]
    assert out[1]["event"]["text"] == "Wrote to [EMAIL_001]"

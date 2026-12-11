<p align="center">
  <img src="assets/logo.png" alt="AgentReplay logo" width="420">
</p>

# AgentReplay

A tamper-evident, redacted record of what an AI agent did.

Give AgentReplay the events from an agent run (prompts, tool calls, answers). It redacts secrets it can recognise (see Limits), then chains the events with SHA-256 so that editing, reordering, inserting or removing any event is detectable. It uses only the Python standard library and makes no network requests.

## Install

Requires Python 3.10 or newer.

```bash
pip install git+https://github.com/seun-john/agentreplay.git
```

## Use

```bash
agentreplay record events.json -o trace.json        # redact and chain
agentreplay record session.jsonl -o trace.json      # one event per line (agent session logs)
agentreplay record events.json -t "Ada Obi" -o trace.json   # also redact a confidential term
agentreplay verify trace.json --root-hash <hash>    # check integrity
agentreplay compare a.json --other b.json           # compare two traces by content
agentreplay compare two-runs.json                   # or both in one file
```

`events.json` is `{"events": [{"type": "prompt", "text": "..."}, {"type": "tool_call", "tool": "read_file", "args": {"path": "a.txt"}}]}`. Each event must be an object; keys and structure are preserved. A `.jsonl` file (one JSON object per line, the format Claude Code, Codex and many MCP clients write) is read with each non-blank line as one event.

`record` writes the chained events and a `root_hash`, and prints `root hash: ...` on stderr. **Store that hash somewhere the trace's owner cannot edit**: a ticket, an email to yourself, a signed commit. Only the hash you pass with `--root-hash` counts as an anchor: an `expected_root_hash` written inside the trace file is ignored, and the report says so, because a file cannot vouch for itself. `verify` then reports `PASS` or `TAMPERED` per event, and compares the final hash with the one you kept:

| Finding | Meaning |
| --- | --- |
| `PASS` | The event's index, previous-hash link and own hash are all consistent. |
| `TAMPERED` | The event was edited, moved, or its neighbours changed. The message says which check failed. |
| `UNANCHORED` | The chain is internally consistent but you gave no independent root hash. |
| `NEEDS_REVIEW` | The trace is empty. |

`compare` takes two traces, either as `compare a.json --other b.json` or as one file `{"events": [...], "other_events": [...]}`. It lines the events up by content and reports which events were `changed`, `inserted` (in the second trace) and `removed` (from the first), so one added event shows as one insertion. `changed_indices` still lists the positions that differ position by position. It compares content only, so two recordings of the same run made at different times match.

All commands take `-o report.json`, `--html report.html` and `--strict`. Exit codes: 0 completed, 1 `--strict` and something other than `PASS`, `RECORDED` or `MATCH` was reported (an unanchored verification counts), 2 unusable input, 3 `--min-coverage` was not met.

**Coverage.** `verify` and `compare` add a `coverage` object and print a line on stderr, for example `coverage: decided 0 of 3 events; 3 could not be checked (unanchored 3)`. Without a root hash from outside the file, an event that passes shows only that the chain is consistent: someone who rewrote the whole chain would pass too, so those events are undecided (`unanchored`). Events that fail are decided either way. With a root hash every event is decided. `--min-coverage PCT` exits 3 when fewer than PCT percent of events were decided and nothing else failed. `record` has no coverage block.

## Limits

- **Tamper-evident, not tamper-proof.** Anyone who can rewrite the whole file can rebuild a valid chain. Only an independently stored root hash catches that.
- Redaction is pattern-based. In text it catches emails, phone numbers, cards, national IDs, private keys, well-known token formats (OpenAI, GitHub, AWS, Slack, Google, Paystack and Stripe `sk_live_`/`pk_test_`, Flutterwave `FLWSECK-`, `Bearer` tokens) and labelled secrets such as `password: x` or `"api_key": "x"` inside a JSON string. Any value stored under a key that names a secret (`password`, `token`, `api_key`, `Authorization`, `cookie`, `client_secret`, `x-api-key` and similar) is replaced whole as `[SECRET_nnn]`, whatever it looks like. Names and free-text identifiers are not caught unless you pass them with `-t`. Read a trace before you share it.
- The same value keeps the same placeholder across the whole trace, and different values get different ones. Placeholders already in the input (text redacted earlier, for example by PrivacyGate) are kept and new ones take the next free number.
- Keys are left as they are.
- AgentReplay records what you give it. It does not capture agent activity, re-run a model or track cost.

## Develop

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check . && pytest -q
```

MIT licence.


## Research paper

This tool was evaluated, with and without each tool, in an open preprint: Oluwawalemi, O. J. (2026). Do Verification Tools Improve on an AI Reader? A With-and-Without Evaluation of Fifteen Open-Source Tools for AI-Assisted Research. Zenodo. https://doi.org/10.5281/zenodo.23404947

The test corpora, truth labels, verdicts and scripts are in the same Zenodo record. Independent replication and testing are welcome. Please open an issue to share results.

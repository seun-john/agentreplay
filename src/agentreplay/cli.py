"""Command line for AgentReplay."""

from __future__ import annotations

import argparse
import sys
from typing import Any

from .core import load, require
from .runner import Command, main_wrapper, run
from .trace import compare, record, verify


def _record(args: argparse.Namespace, data: Any) -> dict[str, Any]:
    result = record(data, args.term)
    # A one-line receipt, so the root hash can be copied somewhere separate straight away.
    print(f"root hash: {result['root_hash']} (store it outside the trace)", file=sys.stderr)
    return result


def _verify(args: argparse.Namespace, data: Any) -> dict[str, Any]:
    return verify(data, args.root_hash)


def _compare(args: argparse.Namespace, data: Any) -> dict[str, Any]:
    if args.other:
        # `compare first.json --other second.json`: take the events of each file.
        data = {
            "events": require(data, "events", list),
            "other_events": require(load(args.other), "events", list),
        }
    return compare(data)


COMMANDS = {
    "record": Command(
        _record,
        "Redact and hash-chain a list of events (.json, or .jsonl with one event per line)",
        frozenset({"RECORDED"}),
        options=[
            (
                ("--term", "-t"),
                {
                    "action": "append",
                    "default": [],
                    "help": "confidential term to redact as well (repeatable)",
                },
            )
        ],
    ),
    "verify": Command(
        _verify,
        "Check a recorded trace for tampering",
        frozenset({"PASS"}),
        options=[(("--root-hash",), {"help": "root hash you stored separately when recording"})],
    ),
    "compare": Command(
        _compare,
        "Compare two traces by content",
        frozenset({"MATCH"}),
        options=[
            (
                ("--other",),
                {"help": "second trace file; without it the input needs 'other_events'"},
            )
        ],
        protect=("other",),
    ),
}


def main(argv: list[str] | None = None) -> int:
    return run("agentreplay", "Tamper-evident records of what an agent did.", COMMANDS, argv)


if __name__ == "__main__":
    main_wrapper(main)

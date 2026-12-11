# Changelog

## Unreleased

- Fixed: values under secret-named keys (`password`, `api_key`, `Authorization`, `token`, `cookie`, ...) were kept in clear; they are now replaced whole as `[SECRET_nnn]`. Bearer tokens, Paystack/Stripe (`sk_live_`, `pk_test_`, ...) and Flutterwave (`FLWSECK-`) keys, and `"password":"x"` written inside a JSON string are now caught too.
- Fixed: `verify` no longer accepts an `expected_root_hash` written inside the trace as its anchor, which let a rewritten chain pass. Only `--root-hash` counts; the report notes an ignored embedded hash.
- Fixed: placeholders restarted in every string, so different emails could share `[EMAIL_001]`. One redaction context now covers the whole trace.
- Fixed: `record` refused text that already held a placeholder such as `[EMAIL_001]`; it now keeps it and numbers new ones after it.
- Fixed: the email pattern took quadratic time on long dotted text.
- `compare` aligns events by content and reports `changed`, `inserted` and `removed`; `--other FILE` compares two files.
- `record` reads `.jsonl` (one event per line), takes `-t/--term` confidential terms, and prints the root hash on stderr.
- `verify` and `compare` reports have a `coverage` block, a one-line summary on stderr and in the HTML report. Without a root hash, passing events are undecided (`unanchored`); with one, every event is decided.
- `--min-coverage PCT`: exit 3 when fewer than PCT percent of items were decided and nothing else failed.

## 0.1.0

First release.

- `record`: redact secrets in agent events and chain them with SHA-256 hashes.
- `verify`: detect edited, reordered, inserted or removed events, optionally against a root hash you kept elsewhere.
- `compare`: show which events differ between two traces.

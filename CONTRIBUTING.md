# Contributing

Bug reports and pull requests are welcome.

- Keep `ssh_exec.py` in sync with the rest of the family.
- New adapters go in `ADAPTERS` and must produce safe shell snippets: quote any
  value that came from a plan, and keep `validate` a cheap read-only check.
- Adapters and the script builder are pure functions. Add a fixture under
  `tests/fixtures/` and test the adapter and the generated script (bash -n, and
  where practical, executed against the local shell) rather than over SSH.
- Run `pytest -q` before opening a PR. CI runs on Python 3.9 through 3.12.
- Plain, direct writing in docs and messages.

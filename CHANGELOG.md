# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and this project adheres to
semantic versioning.

## [1.1.0] - 2026-07-31

### Added
- `users` adapter (linux-users.account-plan): one lock action per stale
  candidate, optionally with expiry (`--expire`). The guard re-validates on the
  host that the account still exists and is not currently logged in, so an
  account that came back since discover is skipped. root and UID 0 are dropped
  defensively.
- `firewall` adapter (linux-firewall.rule-plan): per-rule firewalld actions for
  managed hosts, each guarded by a live `firewall-cmd --query` (add only if
  absent, remove only if present), followed by one reload per host. Removal of
  the ssh service or the control SSH port is dropped defensively. nftables and
  unmanaged hosts are skipped.

## [1.0.0] - 2026-07-31

Initial release.

### Added
- Normalized action-plan format (`linux-apply.action-plan`): per host, a list of
  actions, each with an optional `validate` snippet (exit 0 = still needed) and a
  `run` snippet.
- `adapt` mode: convert a tool's plan into an action plan. No SSH.
- `run` mode: execute an action plan over SSH with per-host confirmation. Each
  action is re-validated on the host before it runs, so a stale plan skips
  actions that are no longer needed. Can adapt-and-run a tool plan in one step
  with `--from` / `--tool-plan`.
- First wired adapter: `patch` (linux-patch.update-plan). One dnf-update action
  per host, guarded by a live `dnf check-update` of the same packages, with
  `--security` support.
- Package names from a plan are shell-quoted before use.
- Shared `ssh_exec.py` transport from the linux-audit family. Standard library
  only, no third-party dependencies. Test suite (including a test that executes
  a generated script against the local shell) and CI on Python 3.9-3.12.

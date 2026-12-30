# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and this project adheres to
semantic versioning.

## [1.1.1] - 2026-12-30

### Security
- Action ids are quoted in the generated script.
- Remote output is split on newlines only, so unusual characters in it cannot be
  mistaken for a section header.
- Hosts are matched by their full `user@host:port` label, and a host that is in
  the plan but not in the `-H` list is skipped and reported as `not_in_hosts`.

### Changed
- `validate` has a clear contract: exit 0 means still needed, 1 not needed, and
  anything else means the check failed. A failed check is reported as
  `check_failed` and counted as failed, not as skipped.

### Fixed
- Firewall rules are checked in both the permanent and the runtime config.
- The firewalld reload runs only after a change, and is refused when it would
  close SSH access that is open only in the runtime config.
- The SSH port guard also covers port ranges.
- A timed-out run keeps the output received so far. With password sudo, the
  staged script goes to `/dev/shm` when possible, so a full `/tmp` no longer
  prevents a connection.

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

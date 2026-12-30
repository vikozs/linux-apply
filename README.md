# linux-apply

A shared applier for the [Linux Fleet Toolkit](https://github.com/vikozs). The
family's discover tools each emit a plan describing what should change.
linux-apply is the common executor: it turns such a plan into a normalized
action plan and runs it over SSH, with the same discipline every tool uses. For
each action it re-validates against live state first, runs the action only if it
is still needed, and records the result.

Shares the transport (`ssh_exec.py`) with the rest of the family. Standard
library only, no third-party dependencies.

## The idea

An action plan is deliberately simple. Per host, a list of actions; each action
has a `run` snippet and an optional `validate` one (exit 0 means still needed, 1
not needed, anything else that the check failed):

```json
{
  "schema": "linux-apply.action-plan",
  "hosts": [
    {"host": "web01.hostname.loc", "actions": [
      {"id": "web01.hostname.loc:dnf-update",
       "description": "update 5 package(s) (4 security)",
       "validate": "dnf -q check-update kernel openssl ... >/dev/null 2>&1; case $? in 100) exit 0;; 0) exit 1;; *) exit 2;; esac",
       "run": "dnf -y update kernel openssl ...",
       "kind": "patch.update"}
    ]}
  ]
}
```

Action plans are produced by adapters, not written by hand. An adapter takes a
tool's plan and emits the normalized form, owning the safe construction of the
shell snippets (values from the source plan are shell-quoted, and a package name
that looks like an option is refused). Both snippets run as root, in a subshell,
without input.

## Wired adapters

- **patch**: `linux-patch.update-plan`. One dnf-update action per host, guarded
  by a live `dnf check-update` of the same packages, so a host patched since the
  plan was made is skipped. Honours `--security`.
- **users**: `linux-users.account-plan`. One lock action per stale candidate,
  optionally with expiry (`--expire`). Skipped when the account is gone, is
  logged in, was used since the plan was made, or is locked already. Refused when
  its UID is not the one in the plan, when it is the account you connect as, or
  when the host cannot tell (no `lastlog`, no access to `shadow`). root and UID 0
  are dropped defensively. Without `--expire` only the password is locked, so the
  action says when the account has SSH keys that stay valid.
- **firewall**: `linux-firewall.rule-plan`. Per-rule firewalld actions for
  managed hosts, each guarded by a live `firewall-cmd --query` (add only if
  absent, remove only if present), then one reload per host, only after a change
  and never when it would close SSH. Removal of the ssh
  service or the control SSH port is dropped defensively, and on the host the
  port that this very SSH session uses is never closed; nftables and unmanaged
  hosts are skipped.

Each adapter re-validates against live state, so a stale plan does the right
thing: actions that are no longer needed are skipped, not forced.

## Requirements

- Python 3.9+ on the machine you run it from. No third-party packages.
- `sshpass` on that machine if you use password SSH login.

## Usage

Convert a linux-patch plan into an action plan:

```
linux-apply adapt --from patch --plan patch_plan.json -o action_plan.json
```

Run an action plan, confirming per host:

```
linux-apply run --plan action_plan.json -H hosts.txt -u local.user \
    --ask-ssh-pass --sudo-pass-same-as-ssh
```

Or adapt and run a tool plan in one step:

```
linux-apply run --from patch --tool-plan patch_plan.json --security \
    -H hosts.txt -u local.user --ask-ssh-pass --sudo-pass-same-as-ssh
```

Lock stale accounts from a linux-users plan, and expire them too:

```
linux-apply run --from users --tool-plan users_plan.json --expire \
    -H hosts.txt -u local.user --ask-ssh-pass --sudo-pass-same-as-ssh
```

Reconcile firewalld from a linux-firewall plan:

```
linux-apply run --from firewall --tool-plan firewall_plan.json \
    -H hosts.txt -u local.user --ask-ssh-pass --sudo-pass-same-as-ssh
```

`--security` and `--expire` shape the actions, so they go with `--from` or with
`adapt`, not with a finished action plan.

`run` writes `apply_results.json` after every host, recording each action's
outcome: `applied`, `skipped_not_needed`, `check_failed`, `failed`, or `unknown`
when the connection broke off before the host answered. Plans and results are
readable by you only. Passwords travel via stdin or the
`SSHPASS` env var, never on the command line.

## How run behaves

For each host, linux-apply builds one script that, per action, runs the
`validate` guard and then the `run` command only if the guard passes. A host is
confirmed once before anything executes; the prompt lists the actions with the
exact commands. Nothing runs without the guard agreeing the change is still
needed. Hosts are handled one after another.

| Exit code | Meaning |
|---|---|
| 0 | Done. Skipped actions, declined hosts and hosts outside the `-H` list do not count as errors |
| 2 | Bad command line, or a file that cannot be read or written |
| 3 | A host was unreachable, or an action failed or has no known outcome |
| 130 | Interrupted with Ctrl-C |

## Relationship to the tools' own apply

Each tool still has its own `apply` with tool-specific behaviour (linux-patch's
serialized reboots, linux-users' protection rules, linux-firewall's SSH guard).
linux-apply is the lighter, uniform path for straightforward plans and the place
to compose actions across tools. Use whichever fits the job.

## Development

```
pip install pytest
pytest -q
```

Adapters and the script builder are pure functions. Tests cover the patch
adapter, the generated script (including executing it against the local shell),
and result parsing.

## License

MIT. See [LICENSE](LICENSE).

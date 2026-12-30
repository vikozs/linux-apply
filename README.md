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
has an optional `validate` snippet (exit 0 means still needed) and a `run`
snippet:

```json
{
  "schema": "linux-apply.action-plan",
  "hosts": [
    {"host": "web01.hostname.loc", "actions": [
      {"id": "web01.hostname.loc:dnf-update",
       "description": "update 5 package(s) (4 security)",
       "validate": "dnf -q check-update kernel openssl ...; [ $? -eq 100 ]",
       "run": "dnf -y update kernel openssl ...",
       "kind": "patch.update"}
    ]}
  ]
}
```

Action plans are produced by adapters, not written by hand. An adapter takes a
tool's plan and emits the normalized form, owning the safe construction of the
shell snippets (values from the source plan are shell-quoted).

## Wired adapters

- **patch** — `linux-patch.update-plan`. One dnf-update action per host, guarded
  by a live `dnf check-update` of the same packages, so a host patched since the
  plan was made is skipped. Honours `--security`.
- **users** — `linux-users.account-plan`. One lock action per stale candidate,
  optionally with expiry (`--expire`). Guarded by "the account still exists and
  is not currently logged in", so anyone who came back since discover is
  skipped. root and UID 0 are dropped defensively.
- **firewall** — `linux-firewall.rule-plan`. Per-rule firewalld actions for
  managed hosts, each guarded by a live `firewall-cmd --query` (add only if
  absent, remove only if present), then one reload per host, only after a change
  and never when it would close SSH. Removal of the ssh
  service or the control SSH port is dropped defensively; nftables and unmanaged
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

`run` writes `apply_results.json` recording each action's outcome: applied,
skipped (no longer needed), or failed. Passwords travel via stdin or the
`SSHPASS` env var, never on the command line.

## How run behaves

For each host, linux-apply builds one script that, per action, runs the
`validate` guard and then the `run` command only if the guard passes. A host is
confirmed once (listing its actions) before anything executes. Nothing runs
without the guard agreeing the change is still needed.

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

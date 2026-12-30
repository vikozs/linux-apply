#!/usr/bin/env python3
"""
linux_apply.py: a shared applier for the Linux Fleet Toolkit.

The family's discover tools each emit a plan describing what should change.
This is the common executor that turns such a plan into a normalized action
plan and runs it over SSH, with the same discipline every tool uses: for each
action, re-validate against live state first, then run it only if still needed,
then record the result.

    adapt   convert a tool's plan (e.g. linux-patch.update-plan) into a
            normalized linux-apply.action-plan (JSON). No SSH.

    run     execute an action plan (or adapt-and-run a tool plan directly) over
            SSH, with per-host confirmation and per-action re-validation.

An action plan is deliberately simple: per host, a list of actions, each with an
optional `validate` snippet (exit 0 = still needed, 1 = not needed, anything
else = the check itself failed) and a `run` snippet. Action
plans are produced by adapters, not written by hand; adapters own the safe
construction of the shell snippets.

Wired adapters:
    patch     linux-patch.update-plan   -> dnf update actions, guarded by a live
              `dnf check-update` of the same packages.
    users     linux-users.account-plan  -> lock (and optionally expire) actions,
              guarded by the live state of the account: still there, the same
              UID, not used since the plan was made, not locked already.
    firewall  linux-firewall.rule-plan  -> per-rule firewalld actions, each
              guarded by a live firewall-cmd query, plus a reload.
"""

import argparse
import datetime as _dt
import json
import os
import re
import stat
import sys

from ssh_exec import SSHConfig, host_label, parse_hosts, run_one

__version__ = "1.2.0"
BUILD = "2026-12-30.1.2.0"

ACTION_PLAN_SCHEMA = "linux-apply.action-plan"
RESULT_SCHEMA = "linux-apply.result"
SCHEMA_VERSION = "1.1"

EXIT_OK, EXIT_USAGE, EXIT_INCOMPLETE, EXIT_INTERRUPTED = 0, 2, 3, 130


# ---------------------------------------------------------------------------
# Normalized action plan
# ---------------------------------------------------------------------------

def _now():
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()


def action_plan(source, host_actions):
    """host_actions: list of {"host":..., "actions":[action,...]}."""
    total = sum(len(h["actions"]) for h in host_actions)
    return {
        "schema": ACTION_PLAN_SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "generated": _now(),
        "generator": {"tool": "linux-apply", "version": __version__, "build": BUILD},
        "source": source,
        "summary": {"hosts": len(host_actions), "actions": total},
        "hosts": host_actions,
    }


def make_action(action_id, description, run, validate=None, kind=None):
    return {"id": action_id, "description": description,
            "validate": validate, "run": run, "kind": kind}


def load_action_plan(path):
    plan = _load_json(path)
    if plan.get("schema") != ACTION_PLAN_SCHEMA:
        raise ValueError("not a %s file: %s" % (ACTION_PLAN_SCHEMA, path))
    try:
        ok = all(isinstance(h["host"], str) and h["host"]
                 and isinstance(a["id"], str) and a["id"]
                 and isinstance(a["run"], str) and a["run"].strip()
                 and isinstance(a.get("validate") or "", str)
                 for h in plan["hosts"] for a in h["actions"])
    except (KeyError, TypeError, AttributeError):
        ok = False
    if not ok:
        raise ValueError("%s is not a complete action plan: every host needs actions "
                         "with an id and a run command" % path)
    return plan


def _load_json(path):
    try:
        with open(path) as fh:
            doc = json.load(fh)
    except json.JSONDecodeError as e:
        raise ValueError("%s is not valid JSON: %s" % (path, e))
    if not isinstance(doc, dict):
        raise ValueError("%s is not a plan" % path)
    return doc


def write_json(path, doc):
    """Write for the owner only: plans and results describe weak spots."""
    fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
    try:
        if stat.S_ISREG(os.fstat(fd).st_mode):
            os.fchmod(fd, 0o600)
    finally:
        os.close(fd)
    with open(path, "w") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")


def _shquote(s):
    if re.fullmatch(r"[A-Za-z0-9._+:@%/-]+", s or ""):
        return s
    return "'" + str(s).replace("'", "'\\''") + "'"


# ---------------------------------------------------------------------------
# Adapters: tool plan -> normalized action plan
# ---------------------------------------------------------------------------

def adapt_patch_plan(plan, security_only=False):
    """linux-patch.update-plan -> action plan.

    One action per reachable host with pending updates: install the pending
    packages, guarded by a live `dnf check-update` of those same packages
    (exit 100 means at least one is still pending, so the action is still
    needed).
    """
    if plan.get("schema") != "linux-patch.update-plan":
        raise ValueError("expected a linux-patch.update-plan, got %r"
                         % plan.get("schema"))
    host_actions = []
    for h in plan.get("hosts", []):
        if not h.get("reachable"):
            continue
        updates = h.get("updates", [])
        if security_only:
            updates = [u for u in updates if u.get("security")]
        if not updates:
            continue
        names = [u["name"] for u in updates]
        for n in names:
            # dnf would read a leading "-" as an option, quoted or not
            if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+:~^-]*", str(n)):
                raise ValueError("%s: %r is not a package name" % (h["host"], n))
        nsec = sum(1 for u in updates if u.get("security"))
        pkgs = " ".join(_shquote(n) for n in names)
        sec = "--security " if security_only else ""
        # 100 = still pending, 0 = current. Anything else (repo down, no dnf)
        # means we do not know, which must not look like "not needed".
        validate = ("dnf -q %scheck-update %s >/dev/null 2>&1; "
                    "case $? in 100) exit 0;; 0) exit 1;; *) exit 2;; esac"
                    % (sec, pkgs))
        run = "dnf -y %supdate %s" % (sec, pkgs)
        host_actions.append({
            "host": h["host"],
            "actions": [make_action(
                action_id="%s:dnf-update" % h["host"],
                description="update %d package(s)%s" % (
                    len(names), " (%d security)" % nsec if nsec else ""),
                run=run, validate=validate, kind="patch.update")],
        })
    return action_plan(
        source={"origin_schema": "linux-patch.update-plan",
                "origin_generator": plan.get("generator"),
                "security_only": security_only},
        host_actions=host_actions)


def _lock_guard(user, uid, since, expire):
    """Check on the host that an account may still be locked, and has to be.

    1 (not needed): it is gone, logged in now or since the plan was made, or
    locked already. 2 (refused): another UID than in the plan, UID 0, the account
    this runs through, or a state that cannot be read.
    """
    q = _shquote(user)
    done = '[ -n "$exp" ] && [ "$exp" -le $(( $(date +%s) / 86400 ))' if expire else ""
    return "\n".join([
        "export LC_ALL=C",
        "uid=$(id -u -- %s 2>/dev/null) || exit 1" % q,
        '[ "$uid" = %d ] && [ "$uid" != 0 ] || exit 2' % uid,
        '[ "${login_user:-}" != %s ] || exit 2' % q,
        "on=$(who 2>/dev/null) || exit 2",
        "printf '%%s\\n' \"$on\" | awk '{print $1}' | grep -qxF -- %s && exit 1" % q,
        "last=$(lastlog -u %s 2>/dev/null | tail -n +2)" % q,
        'case "$last" in',
        '"") exit 2 ;;',
        '*"Never logged in"*) ;;',
        "*) last=$(printf '%s' \"$last\" | awk "
        "'{print $(NF-5),$(NF-4),$(NF-3),$(NF-2),$(NF-1),$NF}')",
        '   [ -n "$last" ] && last=$(date -d "$last" +%s 2>/dev/null) || exit 2',
        '   [ "$last" -le %d ] || exit 1 ;;' % since,
        "esac",
        "entry=$(getent shadow %s 2>/dev/null) || exit 2" % q,
        "IFS=: read -r _ pw _ _ _ _ _ exp _ <<< \"$entry\"",
        'case "$pw" in "!"*|"*"*) %s ;; esac'
        % ("if %s ]; then exit 1; fi" % done if expire else "exit 1"),
        "exit 0"])


def _plan_epoch(plan, host):
    """When the plan looked at this host, by the host's own clock if known."""
    try:
        return int((host.get("facts") or {})["now_epoch"])
    except (KeyError, TypeError, ValueError):
        pass
    try:
        when = _dt.datetime.fromisoformat(str(plan["generated"]).replace("Z", "+00:00"))
    except (KeyError, ValueError):
        raise ValueError("the plan does not say when it was made, so later logins "
                         "cannot be told apart")
    if when.tzinfo is None:
        when = when.replace(tzinfo=_dt.timezone.utc)
    return int(when.timestamp())


def adapt_users_plan(plan, expire=False):
    """linux-users.account-plan -> action plan.

    One lock action per stale candidate. The guard re-validates on the host, so
    an account that was used between discover and apply is skipped. Defensively
    skips root / UID 0 even though the plan already excludes protected accounts.

    `usermod -L` locks the password only. A key in authorized_keys keeps working
    unless the account is also expired, so the description says so.
    """
    if plan.get("schema") != "linux-users.account-plan":
        raise ValueError("expected a linux-users.account-plan, got %r"
                         % plan.get("schema"))
    host_actions = []
    for h in plan.get("hosts", []):
        if not h.get("reachable"):
            continue
        actions = []
        since = _plan_epoch(plan, h) if h.get("candidates") else 0
        with_keys = {k.get("user") for k in h.get("keys") or []}
        for c in h.get("candidates", []):
            user = c.get("user", "")
            if (not user or user == "root" or c.get("uid") == 0
                    or user.startswith("-")):
                continue                      # defensive: never lock root/UID 0
            if type(c.get("uid")) is not int:
                raise ValueError("%s: no UID for account %r" % (h["host"], user))
            q = _shquote(user)
            validate = _lock_guard(user, c["uid"], since, expire)
            run = "usermod -L %s" % q
            kind = "account.lock"
            if expire:
                run += " && chage -E 1 %s" % q
                kind = "account.lock_expire"
            keys = not expire and user in with_keys
            actions.append(make_action(
                action_id="%s:lock:%s" % (h["host"], user),
                description="lock%s account %s%s" % (
                    "/expire" if expire else "", user,
                    " (SSH keys stay valid without --expire)" if keys else ""),
                run=run, validate=validate, kind=kind))
        if actions:
            host_actions.append({"host": h["host"], "actions": actions})
    return action_plan(
        source={"origin_schema": "linux-users.account-plan",
                "origin_generator": plan.get("generator"), "expire": expire},
        host_actions=host_actions)


def _split_port(p):
    """"22", "22/tcp" or "20-30/tcp" -> (low, high, proto), None if malformed."""
    m = re.fullmatch(r"(\d+)(?:-(\d+))?(?:/([a-z]+))?", str(p))
    if not m:
        return None
    return int(m.group(1)), int(m.group(2) or m.group(1)), m.group(3) or "tcp"


def _port_covers(p, ssh_port):
    a, b = _split_port(p), _split_port(ssh_port)
    return bool(a and b and a[2] == b[2] and a[0] <= b[0] and b[1] <= a[1])


def _reload_guard(zq, ssh_port):
    """Reload only after a real change, and never if it would drop SSH.

    Checks the port from the plan and the one this very session came in through,
    which the script puts in $ssh_port.

    `firewall-cmd --reload` discards runtime-only rules. If SSH is open only at
    runtime, reloading closes it, so refuse (exit 2) unless the permanent
    config has it too.
    """
    lo, _, proto = _split_port(ssh_port) or (22, 22, "tcp")
    svc = "firewall-cmd %%s--zone=%s --query-service=ssh >/dev/null 2>&1" % zq
    port = ("firewall-cmd %%%%s--zone=%s --list-ports 2>/dev/null | tr ' ' '\\n' | "
            "awk -F/ -v p=%%s -v t=%s '$2==t{n=split($1,r,\"-\"); "
            "if(p>=r[1]+0 && p<=r[n]+0) f=1} END{exit !f}'" % (zq, proto))
    lines = ['[ "$changed" -gt 0 ] || exit 1']
    for check in (svc, port % lo, port % ('"${ssh_port:-%d}"' % lo)):
        lines.append("if %s; then %s || exit 2; fi"
                     % (check % "", check % "--permanent "))
    lines.append("exit 0")
    return "; ".join(lines)


def adapt_firewall_plan(plan):
    """linux-firewall.rule-plan -> action plan.

    Per-rule actions for managed firewalld hosts, each guarded by a live
    firewall-cmd query of both the permanent and the runtime config, followed by
    one reload action per host that runs only after a change and only if it
    keeps SSH open. The SSH lockout guard was already
    applied when the plan was built; this defensively drops any removal of the
    ssh service or the control SSH port that might have slipped in.
    """
    if plan.get("schema") != "linux-firewall.rule-plan":
        raise ValueError("expected a linux-firewall.rule-plan, got %r"
                         % plan.get("schema"))
    ssh_port = plan.get("options", {}).get("ssh_port", "22/tcp")
    host_actions = []
    for h in plan.get("hosts", []):
        if (not h.get("reachable") or h.get("backend") != "firewalld"
                or not h.get("managed")):
            continue
        ch = h.get("changes", {})
        zone = h.get("default_zone", "public")
        zq = _shquote(zone)
        actions = []

        def add(kind_op, name, query_absent):
            q = _shquote(name)
            what = "service" if "service" in kind_op else "port"
            neg = "! " if query_absent else ""
            validate = " || ".join(
                "%sfirewall-cmd %s--zone=%s --query-%s=%s >/dev/null 2>&1"
                % (neg, mode, zq, what, q) for mode in ("--permanent ", ""))
            span = _split_port(name) if kind_op == "remove-port" else None
            if span and span[2] == "tcp":
                # not the port this session came in through, whatever the plan says
                validate = ('if [ "${ssh_port:-0}" -ge %d ] && [ "${ssh_port:-0}" -le %d ]; '
                            "then exit 2; fi; %s" % (span[0], span[1], validate))
            run = "firewall-cmd --permanent --zone=%s --%s=%s" % (zq, kind_op, q)
            actions.append(make_action(
                action_id="%s:%s:%s" % (h["host"], kind_op, name),
                description="%s %s" % (kind_op.replace("-", " "), name),
                run=run, validate=validate, kind="firewall.%s" % kind_op))

        for s in ch.get("add_services", []):
            add("add-service", s, query_absent=True)
        for s in ch.get("remove_services", []):
            if s == "ssh":
                continue                      # defensive SSH guard
            add("remove-service", s, query_absent=False)
        for p in ch.get("add_ports", []):
            add("add-port", p, query_absent=True)
        for p in ch.get("remove_ports", []):
            if _port_covers(p, ssh_port):
                continue                      # defensive SSH guard
            add("remove-port", p, query_absent=False)

        if actions:
            actions.append(make_action(
                action_id="%s:reload" % h["host"],
                description="reload firewalld", run="firewall-cmd --reload",
                validate=_reload_guard(zq, ssh_port), kind="firewall.reload"))
            host_actions.append({"host": h["host"], "actions": actions})
    return action_plan(
        source={"origin_schema": "linux-firewall.rule-plan",
                "origin_generator": plan.get("generator")},
        host_actions=host_actions)


ADAPTERS = {"patch": adapt_patch_plan, "users": adapt_users_plan,
            "firewall": adapt_firewall_plan}


# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------

# For the guards: who this runs through, and the port sshd was reached on. sudo
# drops SSH_CONNECTION, so it is looked up in the parent processes.
SCRIPT_HEAD = r"""set -u
changed=0
login_user=${SUDO_USER:-$(id -un)}
ssh_port=%d
pid=$$
while [ "${pid:-0}" -gt 1 ]; do
  port=$(tr '\0' '\n' 2>/dev/null <"/proc/$pid/environ" | sed -n 's/^SSH_CONNECTION=.* \([0-9][0-9]*\)$/\1/p')
  if [ -n "$port" ]; then ssh_port=$port; break; fi
  pid=$(sed -n 's/^PPid:[^0-9]*//p' "/proc/$pid/status" 2>/dev/null)
done 2>/dev/null"""


def _one_line(ident):
    return re.sub(r"[\x00-\x1f\x7f]", "?", str(ident))


def build_host_script(actions, ssh_port=22):
    """One script per host: for each action, validate then run, fenced.

    validate: 0 = needed, 1 = not needed, else the check itself failed. $changed
    counts successful runs so far on this host. Both snippets run in a subshell,
    with no input and with their output on stderr: the script itself may arrive on
    stdin, and stdout is only for the outcome.
    """
    def snippet(cmd):
        return "( %s\n) </dev/null 1>&2" % cmd

    lines = [SCRIPT_HEAD % ssh_port]
    for a in actions:
        run = [snippet(a["run"]),
               'if [ $? = 0 ]; then echo "run|ok"; changed=$((changed+1)); '
               'else echo "run|fail"; fi']
        lines.append('echo "===ACTION==="')
        # The id carries names from the source plan. Quote it, keep it one line.
        lines.append("printf '%%s\\n' %s" % _shquote("id|" + _one_line(a["id"])))
        if a.get("validate"):
            lines += [snippet(a["validate"]),
                      "case $? in",
                      '0) echo "validate|needed"', *run, ";;",
                      '1) echo "validate|skip" ;;',
                      '*) echo "validate|error" ;;',
                      "esac"]
        else:
            lines += ['echo "validate|needed"', *run]
    lines.append('echo "===END==="')
    return "\n".join(lines) + "\n"


def _outcome(got):
    if got.get("validate") == "skip":
        return "skipped_not_needed"
    if got.get("validate") == "error":
        return "check_failed"
    return {"ok": "applied", "fail": "failed"}.get(got.get("run"), "unknown")


def parse_host_result(res, planned):
    """Match the fenced output with the planned actions.

    Also reads the output of a run that broke off: what was done by then was
    done. An action without an outcome is `unknown`.
    """
    seen, ended = [], False
    for line in res.stdout.split("\n"):
        s = line.strip()
        if s == "===ACTION===":
            seen.append({})
        elif s == "===END===":
            ended = True
        elif seen and "|" in s:
            k, v = s.split("|", 1)
            seen[-1].setdefault(k, v)
    if not res.ok and not seen:
        return {"reachable": False, "error": res.error, "status": "unreachable",
                "actions": []}
    actions = []
    for i, a in enumerate(planned):
        got = seen[i] if i < len(seen) else {}
        if got.get("id") != _one_line(a["id"]).strip():
            got = {}
        actions.append({"id": a["id"], "validate": got.get("validate"),
                        "run": got.get("run"), "outcome": _outcome(got)})
    complete = res.ok and ended
    return {"reachable": True,
            "error": None if complete else res.error or "the output was cut off",
            "status": "done" if complete else "incomplete", "actions": actions}


def printable(msg):
    """Plans and remote errors are not trusted to drive the terminal: anything
    that is not plain text is shown as an escape."""
    return "".join(c if c.isprintable() or c == "\n"
                   else c.encode("unicode_escape").decode() for c in str(msg))


def say(msg):
    print(printable(msg).encode("utf-8", "backslashreplace").decode(),
          file=sys.stderr, flush=True)


def _confirm(prompt, force):
    if force:
        return True
    try:
        return input(printable(prompt) + " [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


def do_run(plan, hosts, cfg, args):
    todo = [h for h in plan["hosts"] if h["actions"]]
    say("linux-apply %s [build %s]: run, %d action(s) across %d host(s)"
        % (__version__, BUILD, sum(len(h["actions"]) for h in todo), len(todo)))
    by_label = {host_label(h): h for h in hosts}
    results = []
    # Written first, so that a path that cannot be written stops the run here, and
    # after every host, so that an interruption loses nothing.
    _write_results(args.results, plan, results)
    try:
        for hp in todo:
            entry = {"host": hp["host"], "reachable": None, "error": None,
                     "status": "interrupted", "actions": []}
            results.append(entry)
            _run_host(entry, hp["actions"], by_label.get(hp["host"]), cfg, args,
                      lambda: _write_results(args.results, plan, results))
            _write_results(args.results, plan, results)
    finally:
        _write_results(args.results, plan, results)
        say("Results: %s" % args.results)
        _summary(results)
    return results


def _run_host(entry, actions, host, cfg, args, save):
    label = entry["host"]
    if host is None:
        # -H is the boundary: never connect to a host only the plan names.
        entry.update(error="not in the -H host list", status="not_in_hosts")
        say("  %-40s skipped: not in the -H host list" % label)
        return
    if not args.force:
        # The commands come from a file, and a description can say anything.
        for a in actions:
            say("  %s: %s" % (label, a.get("description") or a["id"]))
            say("      run:   %s" % a["run"].replace("\n", "\n             "))
            if a.get("validate"):
                say("      check: %s" % a["validate"].replace("\n", "\n             "))
    if not _confirm("  Run %d action(s) on %s?" % (len(actions), label), args.force):
        entry["status"] = "skipped"
        say("  %-40s skipped" % label)
        return
    # Written before the change: if this run dies now, their state is not known.
    entry["actions"] = [{"id": a["id"], "validate": None, "run": None,
                         "outcome": "unknown"} for a in actions]
    save()
    port = str(host.get("port") or getattr(cfg, "port", None) or 22)
    res = run_one(host, build_host_script(actions, int(port) if port.isdigit() else 22),
                  cfg)
    entry.update(parse_host_result(res, actions))
    if not entry["reachable"]:
        say("  %-40s FAILED: %s" % (label, entry["error"]))
        return
    counts = _counts(entry["actions"])
    say("  %-40s applied %d, skipped %d, failed or unknown %d"
        % (label, counts["applied"], counts["skipped_not_needed"], counts["failed"]))
    if entry["error"]:
        say("    ERROR: %s" % entry["error"])
    for a in entry["actions"]:
        if a["outcome"] in FAILED:
            say("    %s: %s" % (a["outcome"], a["id"]))


FAILED = ("failed", "check_failed", "unknown")


def _counts(actions):
    from collections import Counter
    c = Counter(a["outcome"] for a in actions)
    return {"applied": c.get("applied", 0),
            "skipped_not_needed": c.get("skipped_not_needed", 0),
            "failed": sum(c.get(k, 0) for k in FAILED)}


def _incomplete(results):
    return any(r["status"] in ("unreachable", "incomplete", "interrupted")
               or _counts(r["actions"])["failed"] for r in results)


def _summary(results):
    tot = {"applied": 0, "skipped_not_needed": 0, "failed": 0}
    for r in results:
        for k, v in _counts(r.get("actions", [])).items():
            tot[k] += v
    say("\nApplied: %d  skipped (not needed): %d  failed or unknown: %d  "
        "unreachable hosts: %d"
        % (tot["applied"], tot["skipped_not_needed"], tot["failed"],
           sum(1 for r in results if r["status"] == "unreachable")))


def _write_results(path, plan, results):
    doc = {"schema": RESULT_SCHEMA, "schema_version": SCHEMA_VERSION,
           "generated": _now(),
           "generator": {"tool": "linux-apply", "version": __version__, "build": BUILD},
           "source": plan.get("source"), "hosts": results}
    write_json(path, doc)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_cfg(args):
    cfg = SSHConfig(
        user=args.user, port=args.port, identity=args.identity,
        escalate=args.escalate, ask_ssh_pass=args.ask_ssh_pass,
        ssh_pass_env=args.ssh_pass_env, ask_sudo_pass=args.ask_sudo_pass,
        sudo_pass_same_as_ssh=args.sudo_pass_same_as_ssh,
        host_key_checking=args.host_key_checking, ssh_opts=args.ssh_opt,
        connect_timeout=args.connect_timeout, cmd_timeout=args.cmd_timeout)
    cfg.resolve_passwords()
    return cfg


def _add_conn_args(ap):
    ap.add_argument("-H", "--hosts", metavar="FILE", help="host list file")
    ap.add_argument("-u", "--user")
    ap.add_argument("-p", "--port")
    ap.add_argument("-i", "--identity")
    ap.add_argument("--escalate", choices=("none", "sudo"), default="sudo")
    ap.add_argument("--ask-ssh-pass", action="store_true")
    ap.add_argument("--ssh-pass-env", metavar="VAR")
    ap.add_argument("--ask-sudo-pass", action="store_true")
    ap.add_argument("--sudo-pass-same-as-ssh", action="store_true")
    ap.add_argument("--ssh-opt", action="append", default=[], metavar="OPT")
    ap.add_argument("--host-key-checking", default="accept-new")
    ap.add_argument("--connect-timeout", type=int, default=10)
    ap.add_argument("--cmd-timeout", type=int, default=600)


def _adapt(from_tool, plan_path, opts):
    src = _load_json(plan_path)
    if from_tool == "patch":
        return adapt_patch_plan(src, security_only=opts.get("security", False))
    if from_tool == "users":
        return adapt_users_plan(src, expire=opts.get("expire", False))
    if from_tool == "firewall":
        return adapt_firewall_plan(src)
    raise ValueError("unknown adapter %r" % from_tool)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="linux-apply",
        description="Shared applier for the Linux Fleet Toolkit.")
    ap.add_argument("--version", action="version",
                    version="linux-apply %s (build %s)" % (__version__, BUILD))
    sub = ap.add_subparsers(dest="cmd", required=True)

    ad = sub.add_parser("adapt", help="convert a tool plan to an action plan")
    ad.add_argument("--from", dest="from_tool", required=True,
                    choices=sorted(ADAPTERS))
    ad.add_argument("--plan", required=True, help="the tool plan to convert")
    ad.add_argument("--security", action="store_true",
                    help="patch: only security-advisory packages")
    ad.add_argument("--expire", action="store_true",
                    help="users: also set account expiry (chage -E)")
    ad.add_argument("-o", "--output", default="action_plan.json")

    rn = sub.add_parser("run", help="execute an action plan over SSH")
    _add_conn_args(rn)
    grp = rn.add_mutually_exclusive_group(required=True)
    grp.add_argument("--plan", help="a linux-apply.action-plan file")
    grp.add_argument("--from", dest="from_tool", choices=sorted(ADAPTERS),
                     help="adapt a tool plan on the fly (with --tool-plan)")
    rn.add_argument("--tool-plan", help="the tool plan when using --from")
    rn.add_argument("--security", action="store_true",
                    help="patch: only security-advisory packages")
    rn.add_argument("--expire", action="store_true",
                    help="users: also set account expiry")
    rn.add_argument("--results", default="apply_results.json")
    rn.add_argument("-y", "--force", action="store_true",
                    help="skip per-host confirmation")

    args = ap.parse_args(argv)
    for flag, tool in (("security", "patch"), ("expire", "users")):
        # An action plan is final, so a switch that shapes one would do nothing.
        if getattr(args, flag) and args.from_tool != tool:
            ap.error("--%s only works with --from %s" % (flag, tool))
    if args.cmd == "run" and bool(args.from_tool) != bool(args.tool_plan):
        ap.error("--from and --tool-plan go together")

    try:
        opts = {"security": args.security, "expire": args.expire}
        if args.cmd == "adapt" or args.from_tool:
            path = args.plan if args.cmd == "adapt" else args.tool_plan
            try:
                plan = _adapt(args.from_tool, path, opts)
            except (KeyError, TypeError, AttributeError) as e:
                raise ValueError("%s is not a complete plan: %r" % (path, e))
        else:
            plan = load_action_plan(args.plan)
        if args.cmd == "adapt":
            write_json(args.output, plan)
            say("Action plan: %s (%d action(s), %d host(s))"
                % (args.output, plan["summary"]["actions"], plan["summary"]["hosts"]))
            return EXIT_OK

        hosts = parse_hosts(args.hosts) if args.hosts else []
        if not hosts:
            ap.error("no hosts: pass -H/--hosts FILE")
        results = do_run(plan, hosts, build_cfg(args), args)
    except (OSError, RuntimeError, ValueError) as e:
        say("error: %s" % e)
        return EXIT_USAGE
    except KeyboardInterrupt:
        say("\ninterrupted")
        return EXIT_INTERRUPTED
    return EXIT_INCOMPLETE if _incomplete(results) else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())

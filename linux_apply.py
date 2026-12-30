#!/usr/bin/env python3
"""
linux_apply.py — a shared applier for the Linux Fleet Toolkit.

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
              guarded by "account exists and is not currently logged in".
    firewall  linux-firewall.rule-plan  -> per-rule firewalld actions, each
              guarded by a live firewall-cmd query, plus a reload.
"""

import argparse
import datetime as _dt
import json
import re
import sys

from ssh_exec import SSHConfig, host_label, parse_hosts, run_one

__version__ = "1.1.1"
BUILD = "2026-12-30.1.1.1"

ACTION_PLAN_SCHEMA = "linux-apply.action-plan"
RESULT_SCHEMA = "linux-apply.result"
SCHEMA_VERSION = "1.0"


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
    return plan


def _load_json(path):
    try:
        with open(path) as fh:
            return json.load(fh)
    except json.JSONDecodeError as e:
        raise ValueError("%s is not valid JSON: %s" % (path, e))


def write_json(path, doc):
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
        nsec = sum(1 for u in updates if u.get("security"))
        pkgs = " ".join(_shquote(n) for n in names)
        sec = "--security " if security_only else ""
        # 100 = still pending, 0 = current. Anything else (repo down, no dnf)
        # means we do not know, which must not look like "not needed".
        validate = ("dnf -q check-update %s >/dev/null 2>&1; "
                    "case $? in 100) exit 0;; 0) exit 1;; *) exit 2;; esac" % pkgs)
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


def adapt_users_plan(plan, expire=False):
    """linux-users.account-plan -> action plan.

    One lock action per stale candidate. The guard re-validates on the host:
    the account must still exist and must NOT be currently logged in, so an
    account that came back between discover and apply is skipped. Defensively
    skips root / UID 0 even though the plan already excludes protected accounts.
    """
    if plan.get("schema") != "linux-users.account-plan":
        raise ValueError("expected a linux-users.account-plan, got %r"
                         % plan.get("schema"))
    host_actions = []
    for h in plan.get("hosts", []):
        if not h.get("reachable"):
            continue
        actions = []
        for c in h.get("candidates", []):
            user = c.get("user", "")
            if (not user or user == "root" or c.get("uid") == 0
                    or user.startswith("-")):
                continue                      # defensive: never lock root/UID 0
            q = _shquote(user)
            # still needed if the account exists AND no one is logged in as it
            validate = ("id %s >/dev/null 2>&1 && "
                        "! who 2>/dev/null | awk '{print $1}' | grep -qxF -- %s"
                        % (q, q))
            run = "usermod -L %s" % q
            kind = "account.lock"
            if expire:
                run += " && chage -E 1 %s" % q
                kind = "account.lock_expire"
            actions.append(make_action(
                action_id="%s:lock:%s" % (h["host"], user),
                description="lock%s account %s" % ("/expire" if expire else "", user),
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

    `firewall-cmd --reload` discards runtime-only rules. If SSH is open only at
    runtime, reloading closes it, so refuse (exit 2) unless the permanent
    config has it too.
    """
    lo, _, proto = _split_port(ssh_port) or (22, 22, "tcp")
    svc = "firewall-cmd %%s--zone=%s --query-service=ssh >/dev/null 2>&1" % zq
    port = ("firewall-cmd %%s--zone=%s --list-ports 2>/dev/null | tr ' ' '\\n' | "
            "awk -F/ -v p=%d -v t=%s '$2==t{n=split($1,r,\"-\"); "
            "if(p>=r[1]+0 && p<=r[n]+0) f=1} END{exit !f}'" % (zq, lo, proto))
    lines = ['[ "$changed" -gt 0 ] || exit 1']
    for check in (svc, port):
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

def build_host_script(actions):
    """One script per host: for each action, validate then run, fenced.

    validate runs in a subshell: 0 = needed, 1 = not needed, else the check
    itself failed. $changed counts successful runs so far on this host.
    """
    lines = ["set -u", "changed=0"]
    for a in actions:
        # The id carries names from the source plan. Quote it, keep it one line.
        ident = re.sub(r"[\x00-\x1f\x7f]", "?", str(a["id"]))
        run = ('if %s; then echo "run|ok"; changed=$((changed+1)); '
               'else echo "run|fail"; fi' % a["run"])
        lines.append('echo "===ACTION==="')
        lines.append("printf '%%s\\n' %s" % _shquote("id|" + ident))
        if a.get("validate"):
            lines += ["( %s )" % a["validate"],
                      "case $? in",
                      '0) echo "validate|needed"', "  %s ;;" % run,
                      '1) echo "validate|skip" ;;',
                      '*) echo "validate|error" ;;',
                      "esac"]
        else:
            lines += ['echo "validate|needed"', run]
    lines.append('echo "===END==="')
    return "\n".join(lines) + "\n"


def parse_host_result(res):
    """Parse fenced action output into per-action outcomes."""
    if not res.ok:
        return {"reachable": False, "error": res.error, "actions": []}
    actions = []
    cur = None
    for line in res.stdout.split("\n"):
        s = line.strip()
        if s == "===ACTION===":
            cur = {"id": None, "validate": None, "run": None}
            actions.append(cur)
            continue
        if s == "===END===" or cur is None:
            continue
        if "|" not in s:
            continue
        k, v = s.split("|", 1)
        if k == "id":
            cur["id"] = v
        elif k == "validate":
            cur["validate"] = v
        elif k == "run":
            cur["run"] = v
    for a in actions:
        if a["validate"] == "skip":
            a["outcome"] = "skipped_not_needed"
        elif a["validate"] == "error":
            a["outcome"] = "check_failed"
        elif a["run"] == "ok":
            a["outcome"] = "applied"
        elif a["run"] == "fail":
            a["outcome"] = "failed"
        else:
            a["outcome"] = "unknown"
    return {"reachable": True, "error": None, "actions": actions}


def say(msg):
    print(msg, file=sys.stderr, flush=True)


def _confirm(prompt, force):
    if force:
        return True
    try:
        return input(prompt + " [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


def do_run(plan, hosts, cfg, args):
    say("linux-apply %s [build %s] — run, %d action(s) across %d host(s)"
        % (__version__, BUILD, plan["summary"]["actions"], plan["summary"]["hosts"]))
    by_label = {host_label(h): h for h in hosts}
    results = []
    for hp in plan["hosts"]:
        host_target = hp["host"]
        actions = hp["actions"]
        if not actions:
            continue
        host = by_label.get(host_target)
        if host is None:
            # -H is the boundary: never connect to a host only the plan names.
            results.append({"host": host_target, "reachable": None,
                            "error": "not in the -H host list",
                            "status": "not_in_hosts", "actions": []})
            say("  %-40s skipped: not in the -H host list" % host_target)
            continue
        desc = "; ".join(a["description"] for a in actions)
        if not _confirm("  Run on %s [%s]?" % (host_target, desc), args.force):
            results.append({"host": host_target, "reachable": True,
                            "status": "skipped", "actions": []})
            say("  %-40s skipped" % host_target)
            continue
        res = run_one(host, build_host_script(actions), cfg)
        parsed = parse_host_result(res)
        parsed["host"] = host_target
        results.append(parsed)
        if not parsed["reachable"]:
            say("  %-40s FAILED: %s" % (host_target, parsed["error"]))
        else:
            counts = _counts(parsed["actions"])
            say("  %-40s applied %d, skipped %d, failed %d"
                % (host_target, counts["applied"], counts["skipped_not_needed"],
                   counts["failed"]))
    _write_results(args.results, plan, results)
    _summary(results)
    return results


def _counts(actions):
    from collections import Counter
    c = Counter(a["outcome"] for a in actions)
    return {"applied": c.get("applied", 0),
            "skipped_not_needed": c.get("skipped_not_needed", 0),
            "failed": sum(c.get(k, 0) for k in ("failed", "check_failed", "unknown"))}


def _summary(results):
    tot = {"applied": 0, "skipped_not_needed": 0, "failed": 0}
    for r in results:
        for k, v in _counts(r.get("actions", [])).items():
            tot[k] += v
    say("\nApplied: %d  skipped (not needed): %d  failed: %d"
        % (tot["applied"], tot["skipped_not_needed"], tot["failed"]))


def _write_results(path, plan, results):
    doc = {"schema": RESULT_SCHEMA, "schema_version": SCHEMA_VERSION,
           "generated": _now(),
           "generator": {"tool": "linux-apply", "version": __version__, "build": BUILD},
           "source": plan.get("source"), "hosts": results}
    write_json(path, doc)
    say("Results: %s" % path)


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
    ap.add_argument("--workers", type=int, default=8)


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

    if args.cmd == "adapt":
        try:
            plan = _adapt(args.from_tool, args.plan,
                          {"security": args.security, "expire": args.expire})
        except (ValueError, KeyError, OSError) as e:
            say("error: %s" % e)
            return 2
        write_json(args.output, plan)
        say("Action plan: %s (%d action(s), %d host(s))"
            % (args.output, plan["summary"]["actions"], plan["summary"]["hosts"]))
        return 0

    # run
    try:
        if args.from_tool:
            if not args.tool_plan:
                ap.error("--from requires --tool-plan")
            plan = _adapt(args.from_tool, args.tool_plan,
                          {"security": args.security, "expire": args.expire})
        else:
            plan = load_action_plan(args.plan)
    except (ValueError, KeyError, OSError) as e:
        say("error: %s" % e)
        return 2

    hosts = parse_hosts(args.hosts) if args.hosts else []
    if not hosts:
        ap.error("no hosts: pass -H/--hosts FILE")
    cfg = build_cfg(args)
    do_run(plan, hosts, cfg, args)
    return 0


if __name__ == "__main__":
    sys.exit(main())

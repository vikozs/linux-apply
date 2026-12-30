import json
import os
import subprocess

import pytest

import linux_apply as la
from ssh_exec import Result

FIX = os.path.join(os.path.dirname(__file__), "fixtures")


def patch_plan():
    with open(os.path.join(FIX, "patch_plan.json")) as fh:
        return json.load(fh)


# --- adapter ----------------------------------------------------------------

def test_adapt_patch_plan_builds_actions():
    ap = la.adapt_patch_plan(patch_plan())
    assert ap["schema"] == la.ACTION_PLAN_SCHEMA
    # sample plan: web01 has 5 updates, db01 clean, app02 down
    hosts = {h["host"] for h in ap["hosts"]}
    assert "web01.hostname.loc" in hosts
    assert "db01.hostname.loc" not in hosts      # no updates -> no action
    assert "app02.hostname.loc" not in hosts     # unreachable -> skipped
    web = next(h for h in ap["hosts"] if h["host"] == "web01.hostname.loc")
    act = web["actions"][0]
    assert act["kind"] == "patch.update"
    assert "dnf -y update" in act["run"]
    assert "check-update" in act["validate"]


def test_adapt_patch_security_only():
    ap = la.adapt_patch_plan(patch_plan(), security_only=True)
    web = next(h for h in ap["hosts"] if h["host"] == "web01.hostname.loc")
    run = web["actions"][0]["run"]
    assert "--security update" in run
    # vim-minimal is the only non-security update in the sample; must be gone
    assert "vim-minimal" not in run


def test_adapt_rejects_wrong_schema():
    with pytest.raises(ValueError):
        la.adapt_patch_plan({"schema": "something-else"})


def test_adapt_quotes_hostile_package_name():
    plan = {"schema": "linux-patch.update-plan",
            "hosts": [{"host": "h", "reachable": True,
                       "updates": [{"name": "a; rm -rf /", "security": False}]}]}
    ap = la.adapt_patch_plan(plan)
    run = ap["hosts"][0]["actions"][0]["run"]
    assert "'a; rm -rf /'" in run


# --- script builder ---------------------------------------------------------

def test_build_host_script_validate_then_run():
    actions = [la.make_action("h:1", "update", run="dnf -y update bash",
                              validate="dnf -q check-update bash; [ $? -eq 100 ]")]
    s = la.build_host_script(actions)
    assert "===ACTION===" in s and "id|h:1" in s
    assert "validate|needed" in s and "validate|skip" in s
    assert "dnf -y update bash" in s
    r = subprocess.run(["bash", "-n"], input=s, text=True, capture_output=True)
    assert r.returncode == 0, r.stderr


def test_build_host_script_no_validate_always_runs():
    s = la.build_host_script([la.make_action("h:2", "x", run="true")])
    assert "validate|needed" in s
    assert "validate|skip" not in s
    r = subprocess.run(["bash", "-n"], input=s, text=True, capture_output=True)
    assert r.returncode == 0, r.stderr


def test_generated_script_executes_locally():
    # end-to-end against the local shell: one action still needed, one not
    actions = [
        la.make_action("a:needed", "run when validate passes", run="echo ran-a",
                       validate="true"),
        la.make_action("a:skip", "skip when validate fails", run="echo ran-b",
                       validate="false"),
    ]
    s = la.build_host_script(actions)
    out = subprocess.run(["bash"], input=s, text=True, capture_output=True)
    res = la.parse_host_result(Result("local", ok=True, stdout=out.stdout))
    by = {a["id"]: a for a in res["actions"]}
    assert by["a:needed"]["outcome"] == "applied"
    assert by["a:skip"]["outcome"] == "skipped_not_needed"


# --- result parsing ---------------------------------------------------------

def test_parse_host_result_outcomes():
    body = ("===ACTION===\nid|h:1\nvalidate|needed\nrun|ok\n"
            "===ACTION===\nid|h:2\nvalidate|skip\n"
            "===ACTION===\nid|h:3\nvalidate|needed\nrun|fail\n===END===\n")
    res = la.parse_host_result(Result("h", ok=True, stdout=body))
    by = {a["id"]: a["outcome"] for a in res["actions"]}
    assert by["h:1"] == "applied"
    assert by["h:2"] == "skipped_not_needed"
    assert by["h:3"] == "failed"


def test_parse_host_result_unreachable():
    res = la.parse_host_result(Result("dead", ok=False, error="timeout"))
    assert res["reachable"] is False and res["actions"] == []


def test_counts():
    actions = [{"outcome": "applied"}, {"outcome": "applied"},
               {"outcome": "skipped_not_needed"}, {"outcome": "failed"}]
    c = la._counts(actions)
    assert c == {"applied": 2, "skipped_not_needed": 1, "failed": 1}


# --- action plan IO ---------------------------------------------------------

def test_action_plan_roundtrip(tmp_path):
    ap = la.adapt_patch_plan(patch_plan())
    p = tmp_path / "ap.json"
    la.write_json(str(p), ap)
    loaded = la.load_action_plan(str(p))
    assert loaded["summary"]["actions"] == ap["summary"]["actions"]


def test_load_action_plan_rejects_wrong_schema(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text(json.dumps({"schema": "nope"}))
    with pytest.raises(ValueError):
        la.load_action_plan(str(p))


def test_adapt_cli_end_to_end(tmp_path):
    out = tmp_path / "action.json"
    rc = la.main(["adapt", "--from", "patch",
                  "--plan", os.path.join(FIX, "patch_plan.json"),
                  "-o", str(out)])
    assert rc == 0
    plan = la.load_action_plan(str(out))
    assert plan["source"]["origin_schema"] == "linux-patch.update-plan"
    assert plan["summary"]["actions"] >= 1


# --- users adapter ----------------------------------------------------------

def users_plan():
    with open(os.path.join(FIX, "users_plan.json")) as fh:
        return json.load(fh)


def test_adapt_users_builds_lock_actions():
    ap = la.adapt_users_plan(users_plan())
    web = next(h for h in ap["hosts"] if h["host"] == "web01.hostname.loc")
    users = sorted(a["id"].split(":lock:")[1] for a in web["actions"])
    assert users == ["bob", "eve", "olduser"]
    act = web["actions"][0]
    assert act["kind"] == "account.lock"
    assert act["run"].startswith("usermod -L ")
    assert "chage -E" not in act["run"]
    # guard: exists AND not currently logged in
    assert "id " in act["validate"] and "who" in act["validate"]


def test_adapt_users_expire():
    ap = la.adapt_users_plan(users_plan(), expire=True)
    web = next(h for h in ap["hosts"] if h["host"] == "web01.hostname.loc")
    act = web["actions"][0]
    assert "chage -E 1" in act["run"] and act["kind"] == "account.lock_expire"


def test_adapt_users_never_locks_root():
    plan = {"schema": "linux-users.account-plan",
            "hosts": [{"host": "h", "reachable": True,
                       "candidates": [{"user": "root", "uid": 0,
                                       "action": "lock_account"},
                                      {"user": "bob", "uid": 1002,
                                       "action": "lock_account"}]}]}
    ap = la.adapt_users_plan(plan)
    ids = [a["id"] for a in ap["hosts"][0]["actions"]]
    assert any("bob" in i for i in ids)
    assert not any("root" in i for i in ids)


def test_adapt_users_generated_script_valid_bash():
    ap = la.adapt_users_plan(users_plan(), expire=True)
    for h in ap["hosts"]:
        s = la.build_host_script(h["actions"])
        r = subprocess.run(["bash", "-n"], input=s, text=True, capture_output=True)
        assert r.returncode == 0, r.stderr


def test_adapt_users_rejects_wrong_schema():
    with pytest.raises(ValueError):
        la.adapt_users_plan({"schema": "nope"})


# --- firewall adapter -------------------------------------------------------

def firewall_plan():
    with open(os.path.join(FIX, "firewall_plan.json")) as fh:
        return json.load(fh)


def test_adapt_firewall_builds_rule_actions_and_reload():
    ap = la.adapt_firewall_plan(firewall_plan())
    web = next(h for h in ap["hosts"] if h["host"] == "web01.hostname.loc")
    kinds = [a["kind"] for a in web["actions"]]
    assert "firewall.add-service" in kinds
    assert "firewall.remove-service" in kinds
    assert "firewall.add-port" in kinds
    assert "firewall.remove-port" in kinds
    assert kinds[-1] == "firewall.reload"        # reload is last
    add = next(a for a in web["actions"] if a["kind"] == "firewall.add-service")
    assert "--permanent" in add["run"] and "--add-service=https" in add["run"]
    # add is guarded by "not already present"
    assert add["validate"].startswith("! firewall-cmd")


def test_adapt_firewall_skips_unmanaged_and_nftables():
    ap = la.adapt_firewall_plan(firewall_plan())
    hosts = {h["host"] for h in ap["hosts"]}
    assert "nftbox.hostname.loc" not in hosts       # nftables backend
    # guard host has zero changes -> no actions
    assert "guard.hostname.loc" not in hosts


def test_adapt_firewall_defensive_ssh_guard():
    plan = {"schema": "linux-firewall.rule-plan",
            "options": {"ssh_port": "22/tcp"},
            "hosts": [{"host": "h", "reachable": True, "backend": "firewalld",
                       "managed": True, "default_zone": "public",
                       "changes": {"add_services": [], "add_ports": [],
                                   "remove_services": ["ssh", "telnet"],
                                   "remove_ports": ["22/tcp", "23/tcp"],
                                   "blocked": []}}]}
    ap = la.adapt_firewall_plan(plan)
    runs = " ".join(a["run"] for a in ap["hosts"][0]["actions"])
    assert "remove-service=ssh" not in runs        # ssh service never removed
    assert "remove-port=22/tcp" not in runs        # control port never removed
    assert "remove-service=telnet" in runs
    assert "remove-port=23/tcp" in runs


def test_adapt_firewall_generated_script_valid_bash():
    ap = la.adapt_firewall_plan(firewall_plan())
    for h in ap["hosts"]:
        s = la.build_host_script(h["actions"])
        r = subprocess.run(["bash", "-n"], input=s, text=True, capture_output=True)
        assert r.returncode == 0, r.stderr


def test_adapt_firewall_rejects_wrong_schema():
    with pytest.raises(ValueError):
        la.adapt_firewall_plan({"schema": "nope"})


def test_all_adapters_registered():
    assert set(la.ADAPTERS) == {"patch", "users", "firewall"}


# --- apply safety -----------------------------------------------------------

def _run_locally(script, tmp_path=None):
    env = dict(os.environ)
    if tmp_path:
        env["PATH"] = "%s:%s" % (tmp_path, env["PATH"])
    out = subprocess.run(["bash"], input=script, text=True, capture_output=True,
                         env=env, cwd=str(tmp_path) if tmp_path else None)
    return la.parse_host_result(Result("h", ok=True, stdout=out.stdout))


@pytest.mark.parametrize("name", ["$(touch pwned)", "`touch pwned`", 'a";touch pwned;"'])
def test_action_id_is_never_executed(tmp_path, name):
    res = _run_locally(la.build_host_script(
        [la.make_action("h:lock:" + name, "x", run="true", validate="false")]), tmp_path)
    assert not (tmp_path / "pwned").exists()
    assert res["actions"][0]["id"] == "h:lock:" + name


def test_action_id_cannot_inject_lines():
    res = _run_locally(la.build_host_script(
        [la.make_action("a\nrun|ok", "x", run="false")]))
    assert [a["outcome"] for a in res["actions"]] == ["failed"]


@pytest.mark.parametrize("rc,outcome", [(100, "applied"), (0, "skipped_not_needed"),
                                        (1, "check_failed"), (127, "check_failed")])
def test_dnf_check_failure_is_not_reported_as_current(tmp_path, rc, outcome):
    dnf = tmp_path / "dnf"
    dnf.write_text('#!/bin/sh\ncase "$*" in *check-update*) exit %d;; esac\n' % rc)
    dnf.chmod(0o755)
    plan = {"schema": "linux-patch.update-plan",
            "hosts": [{"host": "h", "reachable": True, "updates": [{"name": "bash"}]}]}
    acts = la.adapt_patch_plan(plan)["hosts"][0]["actions"]
    res = _run_locally(la.build_host_script(acts), tmp_path)
    assert res["actions"][0]["outcome"] == outcome
    assert la._counts(res["actions"])["failed"] == (outcome == "check_failed")


FAKE_FW = """#!/bin/bash
# state: files runtime/<service|port>=<name> and permanent/...
cd %s; mode=runtime
for a in "$@"; do case "$a" in
  --permanent) mode=permanent ;;
  --reload) rm -f runtime/*; cp permanent/* runtime/ 2>/dev/null; echo r >> reloads; exit 0 ;;
  --query-*) [ -e "$mode/$(echo "${a#--query-}" | tr / _)" ]; exit ;;
  --list-ports) ls $mode | sed -n 's/^port=//p' | tr _ / | tr '\\n' ' '; exit 0 ;;
  --add-*) touch "$mode/$(echo "${a#--add-}" | tr / _)"; exit 0 ;;
  --remove-*) rm -f "$mode/$(echo "${a#--remove-}" | tr / _)"; exit 0 ;;
esac; done
"""


def _firewall(tmp_path, runtime, permanent, ssh_port="22/tcp", **changes):
    for mode, names in (("runtime", runtime), ("permanent", permanent)):
        (tmp_path / mode).mkdir()
        for n in names:
            (tmp_path / mode / n.replace("/", "_")).touch()
    fw = tmp_path / "firewall-cmd"
    fw.write_text(FAKE_FW % tmp_path)
    fw.chmod(0o755)
    plan = {"schema": "linux-firewall.rule-plan", "options": {"ssh_port": ssh_port},
            "hosts": [{"host": "h", "reachable": True, "backend": "firewalld",
                       "managed": True, "default_zone": "public", "changes": changes}]}
    acts = la.adapt_firewall_plan(plan)["hosts"][0]["actions"]
    res = _run_locally(la.build_host_script(acts), tmp_path)
    after = {p.name.replace("_", "/") for p in (tmp_path / "runtime").iterdir()}
    return [a["outcome"] for a in res["actions"]], after


def test_firewall_add_present_only_at_runtime_survives(tmp_path):
    out, after = _firewall(tmp_path, ["service=ssh", "service=https"],
                           ["service=ssh"], add_services=["https"])
    assert out == ["applied", "applied"]
    assert after == {"service=ssh", "service=https"}


def test_firewall_remove_present_only_in_permanent(tmp_path):
    out, after = _firewall(tmp_path, ["service=ssh"],
                           ["service=ssh", "service=telnet"],
                           remove_services=["telnet"])
    assert out == ["applied", "applied"] and after == {"service=ssh"}


def test_firewall_no_change_no_reload(tmp_path):
    both = ["service=ssh", "service=https"]
    out, _ = _firewall(tmp_path, both + ["service=tmp"], both, add_services=["https"])
    assert out == ["skipped_not_needed"] * 2
    assert not (tmp_path / "reloads").exists()


@pytest.mark.parametrize("ssh,port", [("service=ssh", "22/tcp"),
                                      ("port=2222/tcp", "2222/tcp"),
                                      ("port=2200-2300/tcp", "2222")])
def test_firewall_reload_refused_when_it_would_drop_ssh(tmp_path, ssh, port):
    out, after = _firewall(tmp_path, [ssh], [], ssh_port=port, add_services=["https"])
    assert out == ["applied", "check_failed"]
    assert ssh in after and not (tmp_path / "reloads").exists()


def test_firewall_range_covering_ssh_is_never_removed(tmp_path):
    out, after = _firewall(tmp_path, ["port=20-30/tcp"], ["port=20-30/tcp"],
                           remove_ports=["20-30/tcp"], add_services=["https"])
    assert "port=20-30/tcp" in after


def _run(monkeypatch, tmp_path, label, hosts):
    import argparse
    seen = []

    def fake(host, script, cfg):
        seen.append(host)
        return Result(label, ok=True, stdout="===ACTION===\nid|x\nvalidate|needed\nrun|ok\n")
    monkeypatch.setattr(la, "run_one", fake)
    plan = la.action_plan({}, [{"host": label, "actions": [la.make_action("x", "x", "true")]}])
    args = argparse.Namespace(force=True, results=str(tmp_path / "r.json"))
    return la.do_run(plan, hosts, None, args), seen


def test_run_never_connects_outside_the_host_list(monkeypatch, tmp_path):
    res, seen = _run(monkeypatch, tmp_path, "evil.example",
                     [{"target": "web01", "user": None, "port": None}])
    assert seen == [] and res[0]["status"] == "not_in_hosts"


def test_run_matches_host_written_with_user_and_port(monkeypatch, tmp_path):
    host = {"target": "web01", "user": "admin", "port": "2222"}
    _, seen = _run(monkeypatch, tmp_path, "admin@web01:2222", [host])
    assert seen == [host]

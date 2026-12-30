import json
import os
import stat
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


@pytest.mark.parametrize("name", ["a; rm -rf /", "--nogpgcheck", ""])
def test_adapt_refuses_what_is_not_a_package_name(name):
    plan = {"schema": "linux-patch.update-plan",
            "hosts": [{"host": "h", "reachable": True,
                       "updates": [{"name": name, "security": False}]}]}
    with pytest.raises(ValueError):
        la.adapt_patch_plan(plan)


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
    res = _run_locally(actions)
    by = {a["id"]: a for a in res["actions"]}
    assert by["a:needed"]["outcome"] == "applied"
    assert by["a:skip"]["outcome"] == "skipped_not_needed"


# --- result parsing ---------------------------------------------------------

def planned(*ids):
    return [la.make_action(i, i, "true") for i in ids]


def test_parse_host_result_outcomes():
    body = ("===ACTION===\nid|h:1\nvalidate|needed\nrun|ok\n"
            "===ACTION===\nid|h:2\nvalidate|skip\n"
            "===ACTION===\nid|h:3\nvalidate|needed\nrun|fail\n===END===\n")
    res = la.parse_host_result(Result("h", ok=True, stdout=body), planned("h:1", "h:2", "h:3"))
    by = {a["id"]: a["outcome"] for a in res["actions"]}
    assert by["h:1"] == "applied"
    assert by["h:2"] == "skipped_not_needed"
    assert by["h:3"] == "failed"


def test_parse_host_result_unreachable():
    res = la.parse_host_result(Result("dead", ok=False, error="timeout"), planned("a"))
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
    plan = {"schema": "linux-users.account-plan", "generated": "2026-07-31T17:51:05Z",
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

def _run_locally(actions, tmp_path=None, **env):
    script = la.build_host_script(actions)
    env = dict(os.environ, **env)
    if tmp_path:
        env["PATH"] = "%s:%s" % (tmp_path, env["PATH"])
    out = subprocess.run(["bash"], input=script, text=True, capture_output=True,
                         env=env, cwd=str(tmp_path) if tmp_path else None)
    return la.parse_host_result(Result("h", ok=True, stdout=out.stdout), actions)


@pytest.mark.parametrize("name", ["$(touch pwned)", "`touch pwned`", 'a";touch pwned;"'])
def test_action_id_is_never_executed(tmp_path, name):
    res = _run_locally(
        [la.make_action("h:lock:" + name, "x", run="true", validate="false")], tmp_path)
    assert not (tmp_path / "pwned").exists()
    assert res["actions"][0]["id"] == "h:lock:" + name


def test_action_id_cannot_inject_lines():
    res = _run_locally(
        [la.make_action("a\nrun|ok", "x", run="false")])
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
    res = _run_locally(acts, tmp_path)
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


def _firewall(tmp_path, runtime, permanent, ssh_port="22/tcp", env={}, **changes):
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
    res = _run_locally(acts, tmp_path, **env)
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


def test_firewall_keeps_the_port_the_session_uses(tmp_path):
    both = ["port=2222/tcp", "port=99/tcp"]
    out, after = _firewall(tmp_path, both, both, remove_ports=["2200-2222/tcp", "2222/tcp",
                                                               "99/tcp"],
                           env={"SSH_CONNECTION": "10.0.0.1 5000 10.0.0.2 2222"})
    assert out == ["check_failed", "check_failed", "applied", "applied"]
    assert after == {"port=2222/tcp"}


def test_actions_cannot_read_the_script_or_forge_its_output():
    acts = planned("a", "b", "c")
    acts[0]["run"] = "cat; printf 'run|fail\\n===ACTION===\\nid|b'"
    acts[1]["run"] = "exit 0  # a comment"
    acts[2]["validate"] = "echo '===END==='; false"
    res = _run_locally(acts)
    assert [a["outcome"] for a in res["actions"]] == ["applied", "applied",
                                                      "skipped_not_needed"]
    assert res["status"] == "done"


def test_a_broken_off_run_keeps_what_was_done():
    body = "===ACTION===\nid|a\nvalidate|needed\nrun|ok\n===ACTION===\nid|b\nvalidate|needed\n"
    for r in (Result("h", ok=False, error="timeout", stdout=body),
              Result("h", ok=True, stdout=body)):
        res = la.parse_host_result(r, planned("a", "b", "c"))
        assert res["reachable"] and res["status"] == "incomplete" and res["error"]
        assert [a["outcome"] for a in res["actions"]] == ["applied", "unknown", "unknown"]


def test_an_answer_for_another_action_is_not_trusted():
    body = "===ACTION===\nid|other\nvalidate|needed\nrun|ok\n===END===\n"
    res = la.parse_host_result(Result("h", ok=True, stdout=body), planned("a"))
    assert res["actions"][0]["outcome"] == "unknown"


NOW = 1785500000          # the day the plan was made


def _lock(tmp_path, expire=False, last="Mon Jan  5 10:00:00 +0000 2026", who="",
          shadow="bob:$6$x:1:0:9:7:::", uid="1002", **env):
    stubs = {"who": "echo '%s'" % who if who is not None else "exit 1",
             "lastlog": "echo header; [ -z '%s' ] || echo 'bob pts/0 10.0.0.1 %s'" % (last, last),
             "getent": "echo '%s'" % shadow,
             "id": '[ "$1" = -un ] && echo root || echo %s' % uid if uid else "exit 1",
             "usermod": 'echo "$*" >> "%s/log"' % tmp_path,
             "chage": 'echo "$*" >> "%s/log"' % tmp_path}
    for tool, body in stubs.items():
        (tmp_path / tool).write_text("#!/bin/bash\n%s\n" % body)
        (tmp_path / tool).chmod(0o755)
    plan = {"schema": "linux-users.account-plan",
            "hosts": [{"host": "h", "reachable": True, "facts": {"now_epoch": str(NOW)},
                       "keys": [{"user": "bob"}],
                       "candidates": [{"user": "bob", "uid": 1002}]}]}
    acts = la.adapt_users_plan(plan, expire=expire)["hosts"][0]["actions"]
    return _run_locally(acts, tmp_path, **env)["actions"][0]["outcome"]


def test_lock_guard(tmp_path):
    env = {"SUDO_USER": ""}
    assert _lock(tmp_path, **env) == "applied"
    assert (tmp_path / "log").read_text() == "-L bob\n"
    # used since the plan was made, on now, gone
    assert _lock(tmp_path, last="Mon Dec  7 10:00:00 +0000 2026") == "skipped_not_needed"
    assert _lock(tmp_path, who="bob pts/0") == "skipped_not_needed"
    assert _lock(tmp_path, uid=None) == "skipped_not_needed"
    # cannot tell, or not the account the plan means
    assert _lock(tmp_path, who=None) == "check_failed"
    assert _lock(tmp_path, last="") == "check_failed"
    assert _lock(tmp_path, last="gestern") == "check_failed"
    assert _lock(tmp_path, uid="0") == "check_failed"
    assert _lock(tmp_path, SUDO_USER="bob") == "check_failed"


def test_lock_guard_skips_what_is_already_locked(tmp_path):
    locked, expired = "bob:!$6$x:1:0:9:7:::", "bob:!$6$x:1:0:9:7::1:"
    assert _lock(tmp_path, shadow=locked) == "skipped_not_needed"
    assert _lock(tmp_path, shadow=locked, expire=True) == "applied"
    assert _lock(tmp_path, shadow=expired, expire=True) == "skipped_not_needed"


def test_lock_without_expire_says_that_keys_stay_valid():
    acts = la.adapt_users_plan(users_plan())["hosts"][0]["actions"]
    bob = next(a for a in acts if a["id"].endswith(":bob"))
    assert "SSH keys stay valid" in bob["description"]
    acts = la.adapt_users_plan(users_plan(), expire=True)["hosts"][0]["actions"]
    assert not any("SSH keys" in a["description"] for a in acts)


@pytest.mark.parametrize("change", [{"uid": "0"}, {"uid": None}])
def test_adapt_users_needs_a_uid(change):
    plan = users_plan()
    plan["hosts"][0]["candidates"][0].update(change)
    with pytest.raises(ValueError):
        la.adapt_users_plan(plan)


def test_security_only_is_checked_as_such():
    ap = la.adapt_patch_plan(patch_plan(), security_only=True)
    assert "--security check-update" in ap["hosts"][0]["actions"][0]["validate"]


def _run(monkeypatch, tmp_path, label, hosts, force=True):
    import argparse
    seen = []

    def fake(host, script, cfg):
        seen.append(host)
        return Result(label, ok=True,
                      stdout="===ACTION===\nid|x\nvalidate|needed\nrun|ok\n===END===\n")
    monkeypatch.setattr(la, "run_one", fake)
    plan = la.action_plan({}, [{"host": label, "actions": [
        la.make_action("x", "harmless\x1b[8m", "rm -rf /srv")]}])
    args = argparse.Namespace(force=force, results=str(tmp_path / "r.json"))
    return la.do_run(plan, hosts, None, args), seen


def test_run_never_connects_outside_the_host_list(monkeypatch, tmp_path):
    res, seen = _run(monkeypatch, tmp_path, "evil.example",
                     [{"target": "web01", "user": None, "port": None}])
    assert seen == [] and res[0]["status"] == "not_in_hosts"


def test_run_matches_host_written_with_user_and_port(monkeypatch, tmp_path):
    host = {"target": "web01", "user": "admin", "port": "2222"}
    _, seen = _run(monkeypatch, tmp_path, "admin@web01:2222", [host])
    assert seen == [host]


def test_the_prompt_shows_the_commands(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr("builtins.input", lambda _: "n")
    host = {"target": "web01", "user": None, "port": None}
    res, seen = _run(monkeypatch, tmp_path, "web01", [host], force=False)
    err = capsys.readouterr().err
    assert "rm -rf /srv" in err and "\x1b" not in err
    assert res[0]["status"] == "skipped" and seen == []


def test_an_interrupted_run_keeps_its_results(monkeypatch, tmp_path):
    def stop(_):
        raise KeyboardInterrupt
    monkeypatch.setattr("builtins.input", stop)
    host = {"target": "web01", "user": None, "port": None}
    with pytest.raises(KeyboardInterrupt):
        _run(monkeypatch, tmp_path, "web01", [host], force=False)
    doc = json.loads((tmp_path / "r.json").read_text())
    assert doc["hosts"][0]["status"] == "interrupted"


# --- command line -----------------------------------------------------------

def test_exit_codes(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "hosts").write_text("web01\n")
    la.write_json("p.json", la.action_plan({}, [{"host": "web01", "actions": planned("a")}]))
    assert stat.S_IMODE(os.stat("p.json").st_mode) == 0o600
    run = ["run", "--plan", "p.json", "-H", "hosts", "-y"]
    body = "===ACTION===\nid|a\nvalidate|needed\nrun|%s\n===END===\n"
    for res, rc in ((Result("h", ok=True, stdout=body % "ok"), 0),
                    (Result("h", ok=True, stdout=body % "fail"), 3),
                    (Result("h", ok=False, error="timeout"), 3)):
        monkeypatch.setattr(la, "run_one", lambda *a, r=res: r)
        assert la.main(run) == rc
    assert la.main(["run", "--plan", "p.json", "-H", "missing", "-y"]) == 2
    assert la.main(run + ["--results", "no/such/dir"]) == 2
    (tmp_path / "bad.json").write_text(json.dumps(
        {"schema": la.ACTION_PLAN_SCHEMA, "hosts": [{"host": "h", "actions": [{"id": "a"}]}]}))
    assert la.main(["run", "--plan", "bad.json", "-H", "hosts", "-y"]) == 2
    for extra in ("--security", "--expire"):
        with pytest.raises(SystemExit):        # an action plan is final
            la.main(run + [extra])


# --- shared helpers ----------

def test_host_list_ipv6_and_refused_names(tmp_path):
    import ssh_exec
    p = tmp_path / "h"
    p.write_text("[fd00::1]:2222\nroot@fd00::2\nweb:22 # note\n-oProxyCommand=x\n")
    hosts = ssh_exec.parse_hosts(str(p))
    assert [(h["target"], h["user"], h["port"]) for h in hosts[:3]] == [
        ("fd00::1", None, "2222"), ("fd00::2", "root", None), ("web", None, "22")]
    assert ssh_exec.host_label(hosts[0]) == "[fd00::1]:2222"
    res = ssh_exec.run_one(hosts[3], "true", ssh_exec.SSHConfig(user="u"))
    assert not res.ok and "refused" in res.error


def test_caller_ssh_options_come_first():
    import ssh_exec
    cmd = ssh_exec._base_cmd({"target": "h"}, ssh_exec.SSHConfig(
        ssh_opts=["ConnectTimeout=30"]))
    assert cmd[1:3] == ["-o", "ConnectTimeout=30"]

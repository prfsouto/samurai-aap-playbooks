"""Exercise the playbook's real failure, rescue, summary and recap logic without Windows."""

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
PLAYBOOK = ROOT / "playbooks/windows_update_with_evidence.yml"
EMPTY = {"updates": {}, "found_update_count": 0, "failed_update_count": 0,
         "installed_update_count": 0, "reboot_required": False}
ITEM = {"id": "u", "title": "Cumulative Update", "installed": True}
INSTALLED = dict(EMPTY, updates={"u": ITEM}, found_update_count=1, installed_update_count=1)
OFFER = dict(EMPTY, updates=[dict(ITEM, installed=False)], found_update_count=1)
OTHER = dict(ITEM, id="v", installed=False)
SECOND_OFFER = dict(EMPTY, updates={"v": OTHER}, found_update_count=1)
TWO_OFFERS = dict(EMPTY, updates={"u": dict(ITEM, installed=False), "v": OTHER}, found_update_count=2)
PARTIAL = dict(INSTALLED, updates={"u": ITEM, "v": OTHER}, found_update_count=2, reboot_required=True)
ERROR = dict(EMPTY, failed=True, msg="Windows Update service unavailable")
CHECK = {"status": "complete", "selection": "default", "computer": "testhost", "update_count": 0,
         "updates": [], "reboot_required": False, "host": {"product": "Microsoft Windows Server 2016 Datacenter",
         "version": "10.0.14393", "architecture": "64-bit", "build": "14393", "ubr": 9784, "installation_type": "Server"}}


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    root = tmp_path_factory.mktemp("win_updates")
    # Replace only remote actions. Ansible still handles register, failed_when and rescue.
    actions = root / "action_plugins"
    actions.mkdir()
    (actions / "fixture_result.py").write_text(
        "from ansible.plugins.action import ActionBase\n"
        "class ActionModule(ActionBase):\n"
        "    def run(self, tmp=None, task_vars=None):\n"
        "        return dict(self._task.args['reply'])\n"
    )
    _, update, aggregate, recap = yaml.safe_load(PLAYBOOK.read_text())
    block = update["tasks"][-1]
    start = next(i for i, task in enumerate(block["block"]) if task.get("register") == "wu_search_before")
    end = next(i for i, task in enumerate(block["block"]) if task.get("register") == "failed_services_raw")
    block["block"] = block["block"][start:end]
    block["always"] = block["always"][:3]  # through host_summary
    for task in block["block"]:
        action = next((key for key in task if key.startswith("ansible.windows.")), None)
        if action:
            arguments = task.pop(action)
            for key in ("become", "become_method", "become_user"):
                task.pop(key, None)
            var = task.get("register")
            if var:
                task["fixture_result"] = {"reply": "{{ replies." + var + " }}"}
            else:
                task["ansible.builtin.debug"] = {"msg": arguments["content"]}
    update["tasks"] = [block]
    update["vars"].update(execution_started_at="fixture", reboot_required_before="not_required",
                          ansible_hostname="testhost", ansible_distribution_version="10.0.14393.0",
                          hotfixes_before={"stdout_lines": []}, evidence_dir="fixture")
    update["serial"] = "100%"
    cases = {
        "ok": {},
        "empty": {"wu_search_before": EMPTY, "wu_install": EMPTY},
        "install_error": {"wu_install": ERROR},
        "post_error": {"wu_search_after": ERROR},
        "post_incomplete": {"wu_search_after": {"updates": {}}},
        "bad_count": {"wu_install": dict(INSTALLED, installed_update_count=0)},
        "cancelled": {"wu_install": dict(ERROR, msg="Operation was cancelled (WU_E_CALL_CANCELLED 0x8024000B)")},
        "pending": {"wu_install": dict(INSTALLED, reboot_required=True)},
        "no_progress": {"wu_install": dict(OFFER, reboot_required=True), "wu_search_after": OFFER},
        "reboot_partial": {"wu_search_before": TWO_OFFERS, "wu_install": PARTIAL,
                           "wu_search_after": SECOND_OFFER},
        "reboot_reoffered": {"wu_install": dict(INSTALLED, reboot_required=True), "wu_search_after": OFFER},
        "reboot_new": {"wu_install": dict(INSTALLED, reboot_required=True), "wu_search_after": SECOND_OFFER},
        "missing_id": {"wu_search_before": dict(OFFER, updates=[{"title": "Unknown", "installed": False}])},
        "other_id": {"wu_search_before": SECOND_OFFER},
        "partial": {"wu_install": dict(INSTALLED, failed=True, msg="Install aborted")},
        "final_reboot": {"wu_search_after": dict(EMPTY, reboot_required=True)},
        "reboot_ok": {"wu_install": dict(INSTALLED, reboot_required=True)},
        "reboot_missing": {"wu_install": dict(INSTALLED, reboot_required=True), "reboot_action": {}},
        "reboot_again": {"wu_install": dict(INSTALLED, reboot_required=True),
                         "reboot_after_raw": {"stdout": "status=yes"}},
        "disappeared": {"wu_install": EMPTY},
        "unreachable": {"wu_search_after": {"unreachable": True}},
        "after_unknown": {"reboot_after_raw": {"stdout": ""}},
        "check_empty": {"wu_check_query": {"result": CHECK}},
        "check_incomplete": {"wu_check_query": {"result": dict(CHECK, update_count=1)}},
    }
    hosts = {name: {"ansible_connection": "local", "ACTION": "Check" if name.startswith("check_") else "Apply",
                    "allow_reboot": name.startswith("reboot_"),
                    "replies": {"wu_search_before": OFFER, "wu_install": INSTALLED,
                                "reboot_action": {"rebooted": True}, "hotfixes_after": {"stdout_lines": []},
                                "reboot_after_raw": {"stdout": "status=no"}, "wu_search_after": EMPTY, **case}}
             for name, case in cases.items()}
    summary = root / "summary.json"
    aggregate["tasks"] = aggregate["tasks"][:4] + [
        {"ansible.builtin.copy": {"dest": str(summary), "content": "{{ samurai_shield_result | to_json }}"}}
    ]
    recap["tasks"] = [recap["tasks"][-1]]
    inventory = root / "inventory.yml"
    inventory.write_text(yaml.safe_dump({"samurai_win_update_targets": {"hosts": hosts}}))
    path = root / "local.yml"
    path.write_text(yaml.safe_dump([update, aggregate, recap]))
    env = dict(os.environ, ANSIBLE_NOCOLOR="1", ANSIBLE_FILTER_PLUGINS=str(ROOT / "playbooks/filter_plugins"),
               ANSIBLE_LOCAL_TEMP=str(root / "ansible"))
    result = subprocess.run([sys.executable, "-m", "ansible.cli.playbook", "-i", str(inventory), str(path)],
                            cwd=root, env=env, capture_output=True, text=True, timeout=95)
    assert summary.exists(), result.stdout[-2200:] + result.stderr[-1300:]
    data = json.loads(summary.read_text())
    return {item["host"]: item for item in data["hosts"]}, data["status"], result


@pytest.mark.parametrize("host", ["install_error", "post_error", "post_incomplete", "bad_count", "cancelled",
                                  "after_unknown", "check_incomplete", "partial", "reboot_missing",
                                  "reboot_again", "unreachable", "disappeared", "no_progress", "reboot_partial",
                                  "reboot_reoffered", "other_id", "missing_id"])
def test_inconclusive_operations_do_not_pass(run, host):
    hosts, overall, result = run
    assert hosts[host]["status"] == "failed", hosts[host]
    assert overall == "failed" and result.returncode == 2
    assert any(line.startswith(host + " ") and "failed=1" in line for line in result.stdout.splitlines())


def test_positive_evidence_and_pending_reboot(run):
    hosts, _, _ = run
    assert hosts["ok"]["status"] == "updated"
    assert hosts["empty"]["status"] == "no_updates"
    assert hosts["check_empty"]["status"] == "check_completed"
    assert hosts["pending"]["reboot_required_after"] == "required" and not hosts["pending"]["rebooted"]
    assert hosts["post_error"]["updates_installed_count"] == 1
    assert hosts["post_error"]["updates_remaining_after_count"] is None
    assert hosts["install_error"]["updates_installed_count"] is None
    assert hosts["partial"]["updates_installed"] == ["Cumulative Update"]
    assert hosts["cancelled"]["update_phases"]["install"] == "cancelled"
    assert hosts["post_incomplete"]["update_phases"]["search_after"] == "incomplete"
    assert hosts["post_error"]["update_phases"]["search_after"] == "failed"
    assert hosts["final_reboot"]["reboot_required_after"] == "required"
    assert hosts["reboot_ok"]["rebooted"] and hosts["reboot_ok"]["status"] == "updated"
    assert hosts["unreachable"]["unreachable"]
    assert hosts["unreachable"]["update_phases"]["search_after"] == "unreachable"


def test_reboot_is_not_an_installation_receipt(run):
    hosts, _, _ = run
    pending = hosts["no_progress"]
    assert pending["reboot_required_after"] == "required" and not pending["rebooted"]
    assert pending["update_phases"]["install"] == "incomplete"
    assert pending["updates_remaining_after_count"] == 1
    partial = hosts["reboot_partial"]
    assert partial["rebooted"] and partial["update_phases"]["install"] == "incomplete"
    assert partial["updates_installed"] == ["Cumulative Update"]
    assert partial["updates_remaining_after_count"] == 1
    assert hosts["reboot_reoffered"]["update_phases"]["install"] == "incomplete"
    assert hosts["reboot_new"]["status"] == "updated"
    assert hosts["reboot_new"]["updates_remaining_after_count"] == 1

"""Exercise only the local inventory play, without a Windows host or an AAP job."""

import base64
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest
import yaml

PLAYBOOKS = Path(__file__).resolve().parents[1] / "playbooks"
PINS = {f"win-{n}": "SHA256:" + base64.b64encode(bytes([n]) * 32).decode().rstrip("=") for n in (1, 2)}
BOUND = {
    "WIN_CONNECTION": "samurai_winrm", "WIN_PORT": "5986", "WIN_TRANSPORT": "ntlm",
    "WIN_CERT_VALIDATION": "validate", "target_winrm_fingerprints": PINS,
}


def run_inventory(tmp_path, inputs, *, existing="", assertions=()):
    first = yaml.safe_load((PLAYBOOKS / "windows_update_with_evidence.yml").read_text())[0]
    if assertions:
        first["tasks"].append({"name": "Check actual inventory", "no_log": True,
                               "ansible.builtin.assert": {"that": list(assertions)}})
    local = tmp_path / "inventory.yml"
    local.write_text(yaml.safe_dump([first], sort_keys=False))
    inventory = tmp_path / "hosts.ini"
    inventory.write_text("localhost ansible_connection=local\n" + existing)
    variables = tmp_path / "variables.json"
    variables.write_text(json.dumps({"HOSTNAMES": "win-1, win-2", **inputs}))
    env = dict(os.environ, ANSIBLE_FILTER_PLUGINS=str(PLAYBOOKS / "filter_plugins"),
               ANSIBLE_CONNECTION_PLUGINS=str(PLAYBOOKS / "connection_plugins"),
               ANSIBLE_NOCOLOR="1", ANSIBLE_LOCAL_TEMP=str(tmp_path / "ansible"))
    result = subprocess.run(
        [sys.executable, "-m", "ansible.cli.playbook", "-vvv", "-i", str(inventory),
         str(local), "-e", "@" + str(variables)], env=env, capture_output=True, text=True, timeout=30,
    )
    output = result.stdout + result.stderr
    assert not any(pin in output for pin in PINS.values())
    return result.returncode, output


def test_machine_credential_and_pins_are_bound_to_their_own_hosts(tmp_path):
    code, output = run_inventory(tmp_path, BOUND, assertions=[
        "groups['samurai_win_update_targets'] == ['win-1', 'win-2']",
        *[test for host in PINS for test in (
            f"hostvars['{host}'].ansible_connection == 'samurai_winrm'",
            f"hostvars['{host}'].ansible_samurai_winrm_fingerprint == target_winrm_fingerprints['{host}']",
            f"hostvars['{host}'].ansible_shell_type == 'powershell'",
            f"hostvars['{host}'].ansible_port | int == 5986",
            f"hostvars['{host}'].ansible_winrm_transport == 'ntlm'",
            f"hostvars['{host}'].ansible_winrm_server_cert_validation == 'validate'",
            f"hostvars['{host}'].ansible_user is not defined and hostvars['{host}'].ansible_password is not defined",
        )],
    ])
    assert code == 0 and "Check actual inventory" in output, output[-1300:]


@pytest.mark.parametrize("inputs", [
    {"WIN_CONNECTION": "psrp"}, {},
    {"WIN_CONNECTION": "winrm", "WIN_PORT": "5985", "WIN_TRANSPORT": "kerberos"},
])
def test_unbound_connection_defaults_are_unchanged(tmp_path, inputs):
    code, output = run_inventory(tmp_path, inputs, assertions=[
        f"hostvars['win-1'].ansible_connection == '{inputs.get('WIN_CONNECTION', 'winrm')}'",
        "hostvars['win-1'].ansible_winrm_server_cert_validation == 'ignore'",
        "hostvars['win-1'].ansible_samurai_winrm_fingerprint is not defined",
        "hostvars['win-1'].ansible_shell_type is not defined",
    ])
    assert code == 0, output[-1300:]


@pytest.mark.parametrize("changes", [
    {"WIN_CONNECTION": "psrp"}, {"WIN_PORT": "5985"}, {"WIN_TRANSPORT": "kerberos"},
    {"WIN_CERT_VALIDATION": "ignore"}, {"target_winrm_fingerprints": None},
    {"target_winrm_fingerprints": {"win-1": PINS["win-1"]}},
    {"target_winrm_fingerprints": {"win-1": PINS["win-1"], "win-2": "SHA256:" + "A" * 42 + "B"}},
    {"target_winrm_fingerprints": dict(PINS, rogue=PINS["win-1"])},
    {"target_winrm_fingerprints": {"win-1": "SHA256:bad", "win-2": PINS["win-2"]}},
    {"HOSTNAMES": "win-1 WIN-1 win-2"}, {"samurai_target_hosts": ["win-1"]},
    {"wu_hostnames": "win-1"}, {"wu_action": "Apply"}, {"wu_check_inventory": {"status": "complete"}},
    {"ansible_connection": "local"}, {"ansible_samurai_winrm_fingerprint": PINS["win-1"]},
    {"ansible_winrm_server_cert_validation": "ignore"}, {"ansible_user": "other"},
    {"ansible_become_user": "other"}, {"ansible_host": "win-1"},
    {"ansible_winrm_proxy": "other"}, {"ansible_samurai_winrm_proxy": "other"},
    {"ansible_shell_type": "sh"}, {"ansible_port": 5985}, {"wu_allow_reboot": True},
], ids=lambda case: next(iter(case)))
def test_refuse_incomplete_or_overridden_transport(tmp_path, changes):
    code, output = run_inventory(tmp_path, {**BOUND, **changes})
    assert code != 0 and "Show resolved target hosts" not in output, output[-1300:]


def test_plugin_cannot_run_without_its_map(tmp_path):
    inputs = {key: value for key, value in BOUND.items() if key != "target_winrm_fingerprints"}
    code, output = run_inventory(tmp_path, inputs)
    assert code != 0 and "Show resolved target hosts" not in output, output[-1300:]


def test_refuse_extra_inventory_group_members(tmp_path):
    code, output = run_inventory(tmp_path, BOUND, existing="[samurai_win_update_targets]\nextra\n")
    assert code != 0 and "Show resolved target hosts" not in output, output[-1300:]

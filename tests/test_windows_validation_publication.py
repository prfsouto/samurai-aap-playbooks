"""Exercise the Windows validation facts consumed by the scoped publication."""
from copy import deepcopy
import json
from pathlib import Path
import shutil
import subprocess

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ANSIBLE = ROOT / "ansible" if (ROOT / "ansible").is_dir() else ROOT
PWSH = shutil.which("pwsh")


@pytest.mark.skipif(not PWSH, reason="PowerShell is required to run the Windows health check")
@pytest.mark.parametrize("system_drive,other_free,system_free,expected,build,product_type", [
    ("D:", 88, 3, "insufficient free capacity", "20348", 3),
    ("Z:", 3, 88, 88, "20348", 3),
    ("C:", 3, 20, 20, "20348", 3),
    ("", 88, 88, "system drive", "20348", 3),
    ("ZZ:", 88, 88, "system drive", "20348", 3),
    ("Q:", 88, None, "capacity is unavailable", "20348", 3),
    ("A:", 88, 101, "capacity is unavailable", "20348", 3),
    ("D:", 2, 42, 42, "14393", 3),
    ("D:", 2, 42, 42, "17763", 3),
    ("D:", 2, 42, 42, "26100", 3),
    ("D:", 2, 42, "approved Windows Server generation", "99999", 3),
    ("D:", 2, 42, "approved Windows Server generation", "20348", 2),
    ("D:", 2, 42, "approved Windows Server generation", "20348", 1),
])
def test_windows_health_measures_the_os_drive(system_drive, other_free, system_free, expected, build, product_type, monkeypatch):
    tasks = yaml.safe_load((ANSIBLE / "roles/validation/tasks/windows.yml").read_text())
    health_task = tasks[0]["ansible.windows.win_powershell"]
    script = health_task["script"]
    monkeypatch.setenv("DISK_BUILDS", (ANSIBLE / "playbooks/files/samurai_windows_disk_builds.json").read_text())
    monkeypatch.setenv("SYSTEM_DISK_CASE", json.dumps({
        "drive": system_drive, "other": other_free, "free": system_free, "build": build, "type": product_type,
    }))
    harness = r"""
$ErrorActionPreference = 'Stop'
$case = $env:SYSTEM_DISK_CASE | ConvertFrom-Json
$Ansible = @{}
function Get-CimInstance($ClassName, $Filter) {
    if ($ClassName -eq 'Win32_OperatingSystem') {
        return [pscustomobject]@{ProductType=$case.type; BuildNumber=$case.build; SystemDrive=$case.drive}
    }
    if ($ClassName -ne 'Win32_LogicalDisk') { throw 'Unplanned CIM query' }
    if ($Filter -eq "DeviceID='$($case.drive)'") {
        return [pscustomobject]@{DeviceID=$case.drive; FreeSpace=$case.free; Size=100}
    }
    if ($Filter -eq "DeviceID='C:'") {
        return [pscustomobject]@{DeviceID='C:'; FreeSpace=$case.other; Size=100}
    }
    throw 'Unknown disk'
}
& {
""" + script + """
} -MinimumFreePercent 20 -RequiredServices @() -AllowedBuilds ($env:DISK_BUILDS | ConvertFrom-Json)
if ($Ansible.Changed -ne $false) { throw 'Health check reported a mutation' }
$Ansible.Result | ConvertTo-Json -Depth """ + str(health_task["depth"]) + """
"""
    result = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command", harness],
                            capture_output=True, text=True, timeout=30, check=False)
    if isinstance(expected, str):
        assert result.returncode != 0
        assert expected in result.stderr
        return
    assert result.returncode == 0, result.stderr
    health = json.loads(result.stdout)
    assert health["validation_passed"] is True
    assert health["checks"][0]["build"] == build
    check = next(row for row in health["checks"] if row["name"] == "root_free_pct")
    assert (check["drive"], check["value"]) == (system_drive, expected)


@pytest.mark.parametrize("verdict,checks_count,disks_count,allowed", [
    (True, 2, 1, True), (False, 2, 1, False), (1, 2, 1, False),
    (True, 1, 1, False), (True, 2, 0, False),
])
def test_windows_validation_publishes_only_observed_complete_health(
    tmp_path, verdict, checks_count, disks_count, allowed,
):
    ansible = shutil.which("ansible-playbook")
    if not ansible:
        pytest.skip("Ansible runtime is not installed")
    windows = yaml.safe_load((ANSIBLE / "roles/validation/tasks/windows.yml").read_text())
    guard = next(i for i, task in enumerate(windows) if task["name"] ==
                 "[validation] Refuse an incomplete Windows health observation")
    phase = deepcopy(windows[guard:])
    publication = deepcopy(yaml.safe_load(
        (ANSIBLE / "playbooks/tasks/campaign_publish_member.yml").read_text(),
    )[0])
    publication["register"] = "member_publication"
    checks = [{"name": "server_os", "status": "passed"},
              {"name": "root_free_pct", "status": "passed"}][:checks_count]
    variables = {
        "organization_id": 1, "samurai_campaign_server_execution_id": 49,
        "samurai_execution_id": "attempt-observed", "new_hostname": "win-candidate",
        "replacement": {"instance_id": "i-candidate", "source_instance_id": "i-source"},
        "validation_passed": False,
        "data_sync_windows_health": {"result": {"validation_passed": verdict, "checks": checks}},
        "data_sync_destination_bindings": [{"volume_id": "vol-candidate"}],
        "data_sync_windows_validation_disks": {"result": {"observation": {
            "blockdevices": [{"volume_id": "vol-candidate"}][:disks_count],
        }}},
    }
    assertions = [
        "member_publication.ansible_stats.data.samurai_campaign_execution_49.validation_passed is sameas " + str(allowed).lower(),
        "member_publication.ansible_stats.data.samurai_campaign_execution_49.attempt_id == 'attempt-observed'",
        "member_publication.ansible_stats.data.samurai_campaign_execution_49.organization_id == 1",
        "member_publication.ansible_stats.data.samurai_campaign_execution_49.replacement.instance_id != member_publication.ansible_stats.data.samurai_campaign_execution_49.replacement.source_instance_id",
    ]
    if allowed:
        assertions += ["validation_checks == data_sync_windows_health.result.checks",
                       "validation_refused | default(false) is sameas false"]
    else:
        assertions += ["validation_refused is sameas true"]
    tasks = [{"block": phase, "rescue": [{"ansible.builtin.set_fact": {
        "validation_refused": True,
    }}]}, publication, {"ansible.builtin.assert": {"that": assertions}}]
    playbook = tmp_path / "windows-validation-publication.yml"
    playbook.write_text(yaml.safe_dump([{
        "hosts": "localhost", "gather_facts": False, "vars": variables, "tasks": tasks,
    }]))
    result = subprocess.run([ansible, "-i", "localhost,", "-c", "local", str(playbook)],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr

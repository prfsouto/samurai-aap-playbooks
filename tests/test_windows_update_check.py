"""Read-only WUA fixtures. No network, Windows host, or update installer."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest
import yaml
from ansible.plugins.loader import init_plugin_loader, module_loader

ROOT = Path(__file__).resolve().parents[1] / "playbooks"
sys.path.insert(0, str(ROOT / "filter_plugins"))
from windows_update_check import PARITY_SHA256, check_artifact, check_inventory, search_receipt  # noqa: E402

SCRIPT = ROOT / "files/windows_update_check.ps1"
PLAYBOOK = ROOT / "windows_update_with_evidence.yml"
PWSH = shutil.which("pwsh")
SAMPLE = r"""
$ErrorActionPreference = "Stop"
function Get-CimInstance { @{ CSName='win-lab'; Caption='Microsoft Windows Server 2016 Datacenter';
    Version='10.0.14393'; OSArchitecture='64-bit'; ProductType=3 } }
function Get-ItemProperty { @{ CurrentBuild='14393'; UBR=9784; InstallationType='Server' } }
function New-Object([string]$ComObject) {
    if ($ComObject -eq 'Microsoft.Update.SystemInfo') { return @{RebootRequired=$false} }
    if ($ComObject -ne 'Microsoft.Update.Session') { throw 'Unexpected API' }
    $session = [pscustomobject]@{}
    $session | Add-Member ScriptMethod CreateUpdateSearcher {
        $searcher = [pscustomobject]@{ServerSelection=-1; Online=$false}
        $searcher | Add-Member ScriptMethod Search {
            param($query)
            $global:searches++
            if ($query -ne 'IsInstalled = 0' -or $this.ServerSelection -ne 1 -or !$this.Online) { throw 'invalid query' }
            if ($global:mode -eq 'offline') { throw [System.Runtime.InteropServices.COMException]::new('do not publish https://wsus.invalid', -2147012889) }
            $items = @(foreach ($n in (1..5)) {
                [pscustomobject]@{
                    Identity=@{UpdateID="00000000-1234-4321-ABCD-00000000000$n"; RevisionNumber=17}
                    Type=$(if ($n -eq 4) { 2 } else { 1 })
                    IsHidden=($n -eq 5); IsBeta=$false; BrowseOnly=($n -eq 3)
                    Title=$(if ($n -eq 3) { 'Preview' } else { "Update $n" })
                    KBArticleIDs=@("123456$n")
                    Categories=@(
                        @{Type='Product'; CategoryID='00000000-1234-4321-ABCD-0000000000AA'; Name='Server'},
                        @{Type='UpdateClassification'; CategoryID='00000000-1234-4321-ABCD-0000000000BB';
                          Name=$(if ($n -eq 4) { 'Drivers' } else { 'Security Updates' })})
                }
            })
            if ($global:mode -eq 'empty') { $items = @() }
            @{Updates=$items; Warnings=@(); ResultCode=@{success=2; empty=2; partial=3; cancelled=5}[$global:mode]}
        }
        $searcher
    }
    $session
}
$reports = @{}
$global:searches = 0
foreach ($global:mode in @('success', 'empty', 'partial', 'cancelled', 'offline')) {
    $Ansible = @{ Changed = $true }
    & $env:CHECK_SCRIPT -ServerSelection managed_server -Categories SecurityUpdates -ExcludeKB 'KB1234562','Preview'
    if ($Ansible.Changed) { throw 'Check changed state' }
    $reports[$global:mode] = $Ansible.Result
}
if ($global:searches -ne 5) { throw 'More than one query or missing query' }
$reports | ConvertTo-Json -Depth 9 -Compress
"""


@pytest.fixture(scope="module")
def reports():
    if not PWSH:
        pytest.skip("PowerShell is required for WUA fixtures")
    # The in-process projection needs the same collection loader as ansible-playbook.
    init_plugin_loader()
    result = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command", SAMPLE],
                            env=dict(os.environ, CHECK_SCRIPT=str(SCRIPT)), capture_output=True,
                            text=True, timeout=40)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@pytest.mark.skipif(not PWSH, reason="PowerShell is required for WUA fixtures")
def test_check_exclusions_match_the_installed_win_updates(reports):
    module = Path(module_loader.find_plugin("ansible.windows.win_updates", mod_type=".ps1"))
    content = module.read_bytes()
    if hashlib.sha256(content).hexdigest() != PARITY_SHA256:
        assert _inventory(reports["success"], excludes=["^Update 1$"])["reason"] == "exclusion_semantics_unverified"
        return
    lines = content.decode().splitlines()
    # Only the collection's two pure helpers and its match expression. No WUA call.
    script = SAMPLE.split("$reports =")[0] + "\n".join(lines[1561:1679]) + r"""
$global:mode = 'success'
$searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
$searcher.ServerSelection = 1
$searcher.Online = $true
$updateInfo = Format-UpdateInfo -Update ($searcher.Search('IsInstalled = 0').Updates[0])
""" + lines[1825] + r"""
$outcomes = @(foreach ($pattern in @('^Update 1$', '^KB1234561$', 'KB1234561', '^Update 1KB1234561$')) {
    $Ansible = @{}
    & $env:CHECK_SCRIPT -ServerSelection managed_server -Categories SecurityUpdates -ExcludeKB $pattern
    @{
        pattern = $pattern
        module = !(Test-InList -InputObject $matchList -Match @($pattern))
        check = $Ansible.Result.updates[0].selected
    }
})
$outcomes | ConvertTo-Json -Compress
"""
    result = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command", script],
                            env=dict(os.environ, CHECK_SCRIPT=str(SCRIPT)), capture_output=True,
                            text=True, timeout=40)
    assert result.returncode == 0, result.stderr
    observations = json.loads(result.stdout)
    assert [row["module"] for row in observations] == [True, True, False, False]
    assert all(row["module"] == row["check"] for row in observations), observations


def _inventory(result, count=1, excludes=()):
    return check_inventory({"result": result}, "WIN-LAB", "10.0.14393.0", "managed_server", count, excludes)


def test_unknown_module_cannot_certify_exclusions(monkeypatch, tmp_path, reports):
    plugin = tmp_path / "win_updates.ps1"
    plugin.write_text("different rules")
    monkeypatch.setattr("windows_update_check.module_loader.find_plugin", lambda *args, **kwargs: str(plugin))
    inventory = _inventory(reports["success"], excludes=["^Update 1$"])
    assert inventory["status"] == "incomplete" and inventory["updates"] is None
    assert inventory["reason"] == "exclusion_semantics_unverified"
    assert _inventory(reports["success"])["status"] == "complete"
    assert _inventory(reports["empty"], excludes=["^Update 1$"])["status"] == "complete"


def test_one_native_search_preserves_full_identity_and_previous_selection(reports):
    inv = _inventory(reports["success"])
    assert inv["status"] == "complete" and inv["host"]["version"] == "10.0.14393.9784"
    assert inv["update_count"] == 5
    selected, kb, preview, driver, hidden = inv["updates"]
    assert selected["revision_number"] == 17 and selected["kb_ids"] == ["1234561"]
    assert selected["product_ids"] == ["00000000-1234-4321-abcd-0000000000aa"]
    assert selected["classification_ids"] == ["00000000-1234-4321-abcd-0000000000bb"]
    assert not kb["selected"] and preview["browse_only"] and preview["preview_title_hint"]
    assert driver["is_driver"] and hidden["is_hidden"]
    assert [item["title"] for item in search_receipt(inv)["updates"]] == ["Update 1"]
    assert _inventory(reports["empty"])["updates"] == []
    assert _inventory(reports["offline"])["reason"] == "connection_failed"
    assert _inventory(reports["offline"])["hresult"] == "0x80072EE7"
    assert _inventory(reports["partial"])["status"] == "incomplete"
    assert _inventory(reports["cancelled"])["status"] == "cancelled"
    assert "wsus.invalid" not in json.dumps(reports)


@pytest.mark.parametrize("field,value", [("revision_number", 0), ("update_id", "invalid"),
                                         ("categories", []), ("kb_ids", ["KB12"]), ("is_driver", None)])
def test_unknown_identity_cannot_pass_as_a_complete_search(reports, field, value):
    raw = reports["success"]
    first = {**raw["updates"][0], field: value}
    inventory = _inventory(dict(raw, updates=[first], update_count=1))
    assert inventory["status"] == "incomplete" and inventory["updates"] is None


def test_wrong_host_revision_or_truncation_never_becomes_zero(reports):
    raw = reports["success"]
    for report in [dict(raw, computer="other"), dict(raw, update_count=4), dict(raw, hresult="0x80072EE7"),
                   dict(raw, updates=raw["updates"][:1] * 5), dict(raw, selection="windows_update"),
                   dict(raw, host=dict(raw["host"], build="17763"))]:
        assert _inventory(report)["status"] == "incomplete"
    assert _inventory(raw, count=200)["reason"] == "payload_too_large"


def test_missing_summary_and_unavailable_query_cannot_be_reported_as_complete():
    summary = {"hosts": [{"host": "lab", "server_selection": "default", "errors": ["sensitive"]}],
               "status": "completed", "hosts_without_summary": ["missing"]}
    doc = check_artifact(summary, {"lab": {}})
    assert doc["hosts_without_summary"] == ["missing"] and doc["status"] == "failed"
    assert doc["hosts"][0]["windows_update_inventory"]["status"] == "unavailable"
    assert "sensitive" not in json.dumps(doc)


@pytest.mark.parametrize("mode,pinned", [
    ("success", False), ("empty", False), ("partial", False), ("offline", False),
    ("empty", True), ("partial", True),
])
def test_controller_publishes_one_bound_artifact_with_sanitized_host_results(tmp_path, reports, mode, pinned):
    bootstrap, update, aggregate, _ = yaml.safe_load(PLAYBOOK.read_text())
    block = update["tasks"][-1]
    steps = block["block"]
    native = next(i for i, task in enumerate(steps) if task.get("register") == "wu_check_query")
    assert all(task["when"] == "wu_action == 'Apply'" for task in steps if "ansible.windows.win_updates" in task)
    assert steps[native]["when"] == "wu_action == 'Check'"
    last = next(i for i, task in enumerate(steps) if task["name"] == "Normalize the search result into a list")
    block["block"] = steps[native+1:last+1]
    block["always"] = block["always"][:3]
    update["tasks"] = [block]
    update["vars"].update(ansible_hostname="win-lab", ansible_distribution_version="10.0.14393.0",
                          execution_started_at="fixture", WU_SERVER_SELECTION="managed_server",
                          EXCLUDE_KB="KB1234562,Preview",
                          wu_check_query={"result": reports[mode], "msg": "private details"})
    publish = next(task for task in aggregate["tasks"]
                   if "samurai_windows_update_check" in task.get("ansible.builtin.set_stats", {}).get("data", {}))
    publish["register"] = "published"
    output = tmp_path / "stats.json"
    aggregate["tasks"] = aggregate["tasks"][:4] + [publish, {
        "ansible.builtin.copy": {"dest": str(output), "content": "{{ published.ansible_stats | to_json }}"},
    }]
    path = tmp_path / "local.yml"
    path.write_text(yaml.safe_dump([bootstrap, update, aggregate] if pinned else [update, aggregate]))
    inventory = tmp_path / "inventory"
    extra = []
    pin = "SHA256:" + "A" * 43
    if pinned:
        inventory.write_text("localhost ansible_connection=local\n")
        args = tmp_path / "launch.json"
        args.write_text(json.dumps({
            "HOSTNAMES": "lab-target", "WIN_CONNECTION": "samurai_winrm", "WIN_PORT": "5986",
            "WIN_TRANSPORT": "ntlm", "WIN_CERT_VALIDATION": "validate",
            "target_winrm_fingerprints": {"lab-target": pin},
        }))
        extra = ["-e", "@" + str(args)]
    else:
        inventory.write_text("[samurai_win_update_targets]\nlab-target ansible_connection=local\n")
    env = dict(os.environ, ANSIBLE_FILTER_PLUGINS=str(ROOT / "filter_plugins"),
               ANSIBLE_CONNECTION_PLUGINS=str(ROOT / "connection_plugins"),
               ANSIBLE_LOCAL_TEMP=str(tmp_path / "ansible"))
    result = subprocess.run([sys.executable, "-m", "ansible.cli.playbook", "-i", str(inventory), str(path), *extra],
                            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=45)
    assert result.returncode == 0, result.stdout[-1250:] + result.stderr[-850:]
    stats = json.loads(output.read_text())
    assert not stats["per_host"] and not stats["aggregate"]
    inventory = _inventory(reports[mode], excludes=["KB1234562", "Preview"])
    assert pin not in result.stdout + result.stderr + output.read_text()
    receipt = {"host": "lab-target", "windows_update_inventory": inventory}
    if pinned and inventory["status"] == "complete":
        receipt["winrm_tls_pinned"] = True
    assert stats["data"]["samurai_windows_update_check"] == {
        "schema": "samurai.windows_update_check/v1", "action": "Check",
        "status": "completed" if inventory["status"] == "complete" else "failed",
        "hosts": [receipt], "hosts_without_summary": [],
    }
    assert "private details" not in output.read_text()


def test_check_artifact_only_confirms_completed_reads_through_each_hosts_enrolled_certificate(reports):
    pins = {"win-1": "SHA256:" + "A" * 43, "win-2": "SHA256:" + "B" * 42 + "A"}
    bound = {
        name: {"WIN_CONNECTION": "samurai_winrm", "target_winrm_fingerprints": pins,
               "ansible_connection": "samurai_winrm", "ansible_samurai_winrm_fingerprint": pin,
               "wu_check_inventory": _inventory(reports["empty"])}
        for name, pin in pins.items()
    }
    summary = {"hosts": [{"host": name, "server_selection": "managed_server"} for name in pins],
               "status": "completed", "hosts_without_summary": []}
    doc = check_artifact(summary, bound)
    assert [row["winrm_tls_pinned"] for row in doc["hosts"]] == [True, True]
    assert not any(pin in json.dumps(doc) for pin in pins.values())
    malformed = "SHA256:" + "A" * 42 + "B"
    for overrides in (
        {"target_winrm_fingerprints": {**pins, "win-2": malformed},
         "ansible_samurai_winrm_fingerprint": malformed},
        {"wu_check_inventory": _inventory(reports["offline"])},
        {"wu_check_inventory": _inventory(reports["partial"])},
        {"wu_check_inventory": None},
        {"ansible_connection": "winrm"},
        {"ansible_samurai_winrm_fingerprint": pins["win-1"]},
        {"WIN_CONNECTION": "psrp"},
        {"target_winrm_fingerprints": {}},
    ):
        rows = check_artifact(summary, {**bound, "win-2": {**bound["win-2"], **overrides}})["hosts"]
        assert rows[0]["winrm_tls_pinned"] is True
        assert "winrm_tls_pinned" not in rows[1]

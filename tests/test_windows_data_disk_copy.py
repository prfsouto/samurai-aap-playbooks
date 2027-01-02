"""A cópia do disco de dados do Windows na AWS: B lê a foto de A num volume temporário anexado a ele.

Roda a role real com o Ansible e o PowerShell real que acha o disco. Só a AWS, os discos de B e o motor são simulados.
"""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ANSIBLE = ROOT / "ansible" if (ROOT / "ansible").is_dir() else ROOT
PLAYBOOK = Path(sys.executable).with_name("ansible-playbook")
SIZE, TEMPORARY = 4 * 1024**3, "vol-0c"

pytestmark = pytest.mark.skipif(
    not PLAYBOOK.exists() or not shutil.which("pwsh"), reason="precisa do ansible-playbook e do PowerShell")

MODULES = {
    "amazon/aws": ("ec2_snapshot_info", "ec2_vol", "ec2_vol_info"),
    "ansible/windows": ("win_command", "win_copy", "win_file", "win_powershell", "win_stat"),
}
FAKE = r"""
# WANT_JSON
import json, os, subprocess, sys

args, where = json.load(open(sys.argv[1])), os.environ["LAB"]
lab = json.load(open(where))


def answer(code=0, **result):
    json.dump(lab, open(where, "w"))
    print(json.dumps({"changed": False, "failed": bool(code), **result}))
    sys.exit(code)


def ec2_snapshot_info():
    answer(snapshots=[{"snapshot_id": "snap-a", "state": "completed",
                       "tags": {"managed_by": "samurai-shield", "samurai_organization_id": "1"}}])


def ec2_vol():
    if "snapshot" in args:
        lab["created"] = {key: args[key] for key in ("snapshot", "zone", "encrypted", "kms_key_id", "tags")}
        lab["volumes"]["vol-0c"] = None
        answer(volume_id="vol-0c")
    if args["state"] == "absent":
        if lab["case"] == "stuck":
            answer(1, msg="AWS did not delete the volume")
        del lab["volumes"][args["id"]]
    else:
        lab["volumes"][args["id"]] = None if args["instance"] == "none" else [args["instance"], args["device_name"]]
        lab["attached"] = lab["volumes"][args["id"]] or lab["attached"]
    answer(volume_id=args["id"])


def ec2_vol_info():
    answer(volumes=[{"id": name} for name in lab["volumes"] if name == args["filters"]["volume-id"]])


def win_powershell():
    given = args.get("parameters") or {}
    if "CommandJson" in given:
        lab["disk_actions"].append(json.loads(given["CommandJson"])["action"])
        answer(result={"observation": {
            "organization_id": 1, "cloud": {"provider": "aws", "platform": "windows_server", "instance_id": "i-b"},
            "blockdevices": [{"name": r"\\.\PhysicalDrive1", "serial": "vol0b_00000001.", "type": "disk",
                              "size": 4 * 1024**3, "mountpoints": [], "children": [], "offline": True, "readonly": True}]}})
    if "VolumeId" not in given:
        answer(result={"utc": "2027-01-02T00:00:00.0000000Z"})
    disks = [{"Number": 0, "SerialNumber": "vol0r_00000001.", "IsOffline": False},
             {"Number": 1, "SerialNumber": "vol0b_00000001.", "IsOffline": True}]
    if lab["volumes"].get("vol-0c") and lab["case"] != "missing":
        disks.append({"Number": 2, "SerialNumber": "vol0c_00000001.", "IsOffline": lab["case"] != "online"})
    script = ("$Ansible = @{}; function Update-HostStorageCache {}; function Start-Sleep {}\n"
              "function Get-Disk { $env:DISKS | ConvertFrom-Json | ForEach-Object { $_ } }\n"
              "& {\n" + args["script"] + "\n} -VolumeId $env:VOLUME -TimeoutSeconds 1\n$Ansible.Result | ConvertTo-Json")
    ran = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True,
                         env={**os.environ, "DISKS": json.dumps(disks), "VOLUME": given["VolumeId"]})
    if ran.returncode:
        answer(1, msg=ran.stderr)
    answer(result=json.loads(ran.stdout))


def win_command():
    step, given = args["argv"][1], args["argv"]
    lab["engine"].append([step, given[given.index("--source") + 1], given[given.index("--destination") + 1], "--delta" in given])
    if lab["case"] == step:
        answer(1, msg="the engine failed", rc=1)
    size = 4 * 1024**3
    answer(rc=0, stdout=json.dumps({
        "preflight": {},
        "copy": {"bytes_copied": size, "bytes_skipped_sparse": 0, "sparse_method": "zero_scan", "epochs_total": 1,
                 "epochs_resumed": 0, "manifest_root_blake3": "abc"},
        "verify": {"algorithm": "blake3", "comparable": True, "source_digest": "abc", "destination_digest": "abc",
                   "source_verified_bytes": size, "destination_verified_bytes": size, "destination_device_size": size},
    }[step]))


def win_stat():
    answer(stat={"exists": False})


def win_file():
    answer()


win_copy = win_file
globals()[NAME]()
"""


def _copy(tmp_path, case, stage="seed"):
    """Uma cópia do disco S: como a campanha pede. Devolve se passou, o que ficou na AWS e em B, e o que a role declarou."""
    for collection, names in MODULES.items():
        plugins = tmp_path / "collections/ansible_collections" / collection / "plugins/modules"
        plugins.mkdir(parents=True)
        for name in names:
            (plugins / f"{name}.py").write_text(f"#!/usr/bin/python\nNAME = {name!r}\n{FAKE}", encoding="utf-8")
    role = tmp_path / "roles/data_sync"
    shutil.copytree(ANSIBLE / "roles/data_sync", role)
    windows = role / "tasks/replicate_windows.yml"
    windows.write_text(windows.read_text(encoding="utf-8").replace("poll: 15", "poll: 1"), encoding="utf-8")
    (tmp_path / "files").symlink_to(ANSIBLE / "playbooks/files")
    lab, said = tmp_path / "lab.json", tmp_path / "said.json"
    lab.write_text(json.dumps({
        "case": case, "volumes": {}, "created": None, "attached": None, "disk_actions": [], "engine": []}), encoding="utf-8")
    variables = {
        "organization_id": 1, "samurai_engine_callback_auth": True, "samurai_candidate_windows": True,
        "samurai_destination_provider": "aws", "samurai_campaign_id": 6, "samurai_campaign_server_execution_id": 9,
        "new_hostname": "win-b", "instance_id": "i-b", "replacement": {"instance_id": "i-b"},
        "campaign_destination_environment": {"AWS_ACCESS_KEY_ID": "fixture", "AWS_SECRET_ACCESS_KEY": "fixture"},
        "data_sync_cloud_region": "us-east-1", "data_sync_cloud_zone": "us-east-1c",
        "data_sync_cloud_kms_key_id": "key-of-the-platform", "data_sync_org_tag": "samurai_organization_id",
        "data_sync_destination_bindings": [{
            "source_volume_stable_id": "vol-0a", "destination_volume_stable_id": "vol-0b", "candidate_instance_id": "i-b"}],
        "data_sync_items": [{
            "replication_execution_id": "dc-1", "source_volume_stable_id": "vol-0a", "source_snapshot": "snap-a",
            "source_transport": "cloud-volume", "stage": stage, "mount_point": "S:\\", "size_bytes": SIZE}],
    }
    declared = ("{{ {'resources': campaign_data_sync_tracked_resources | default([]), 'residues': campaign_data_sync_residues "
                "| default([]), 'results': campaign_data_sync_volume_results | default([])} | to_json }}")
    book = tmp_path / "copy.yml"
    book.write_text(yaml.safe_dump([{
        "hosts": "localhost", "connection": "local", "gather_facts": False, "vars": variables,
        "tasks": [{"block": [{"ansible.builtin.include_role": {"name": "data_sync"}}],
                   "always": [{"ansible.builtin.copy": {"dest": str(said), "mode": "0600", "content": declared}}]}],
    }]), encoding="utf-8")
    run = subprocess.run(
        [str(PLAYBOOK), "-i", "localhost,", "-M", str(ANSIBLE / "playbooks/library"), str(book)],
        capture_output=True, text=True, timeout=180,
        env={**os.environ, "LAB": str(lab), "ANSIBLE_NOCOLOR": "1", "ANSIBLE_LOCAL_TEMP": str(tmp_path / "tmp"),
             "ANSIBLE_ASYNC_DIR": str(tmp_path / "async"), "ANSIBLE_ROLES_PATH": str(tmp_path / "roles"),
             "ANSIBLE_COLLECTIONS_PATH": str(tmp_path / "collections"),
             "ANSIBLE_FILTER_PLUGINS": str(ANSIBLE / "playbooks/filter_plugins")})
    assert said.exists(), run.stdout[-3000:] + run.stderr[-1000:]
    return run.returncode == 0, json.loads(lab.read_text()), json.loads(said.read_text()), run.stdout


def _state_of_the_volume(said):
    return {row["kind"]: row["actual_state"] for row in said["resources"] if row["identifier"].startswith(TEMPORARY)}


@pytest.mark.parametrize("stage", ["seed", "final"])
def test_b_reads_the_snapshot_from_a_volume_that_does_not_outlive_the_copy(tmp_path, stage):
    passed, lab, said, output = _copy(tmp_path, "ok", stage)

    assert passed, output[-3000:]
    assert lab["created"] == {
        "snapshot": "snap-a", "zone": "us-east-1c", "encrypted": True, "kms_key_id": "key-of-the-platform",
        "tags": {"Name": "samurai-data-sync-dc-1", "managed_by": "samurai-shield", "samurai_execution_id": "dc-1",
                 "ephemeral": "true", "samurai_organization_id": "1"}}
    assert lab["attached"] == ["i-b", "xvds"]
    source, destination = r"\\.\PhysicalDrive2", r"\\.\PhysicalDrive1"
    assert lab["engine"] == [[step, source, destination, stage == "final"] for step in ("preflight", "copy", "verify")]
    assert lab["volumes"] == {} and said["residues"] == []
    assert _state_of_the_volume(said) == {"ephemeral_source_volume": "absent", "transient_attachment": "absent"}
    assert [row["source_digest"] for row in said["results"]] == ["abc"]
    assert lab["disk_actions"][-1] == "protect"


@pytest.mark.parametrize("case, steps", [
    ("preflight", ["preflight"]), ("copy", ["preflight", "copy"]), ("missing", []), ("online", [])])
def test_a_copy_that_stops_still_deletes_the_volume(tmp_path, case, steps):
    passed, lab, said, output = _copy(tmp_path, case)

    assert not passed
    assert [step for step, *_ in lab["engine"]] == steps, output[-3000:]
    assert lab["volumes"] == {} and said["residues"] == []
    assert _state_of_the_volume(said) == {"ephemeral_source_volume": "absent", "transient_attachment": "absent"}


def test_a_volume_that_aws_keeps_stops_the_replacement(tmp_path):
    passed, lab, said, _ = _copy(tmp_path, "stuck")

    assert not passed
    assert list(lab["volumes"]) == said["residues"] == [TEMPORARY]
    assert _state_of_the_volume(said)["ephemeral_source_volume"] == "present"

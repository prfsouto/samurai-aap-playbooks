#!/usr/bin/python
"""Ask AWS to stop the new server of one replacement, or to detach its data disks: one request, without waiting."""
from __future__ import annotations

from datetime import datetime, timezone

from botocore.exceptions import BotoCoreError, ClientError

SCHEMA = "samurai.aws-candidate-stop/v1"
NOT_THE_CANDIDATE = "NOT_THE_CANDIDATE"


class CandidateStopRefused(RuntimeError):
    """``code`` só existe quando repetir o pedido não resolve; sem ele, o motor pede de novo."""

    def __init__(self, reason, code=None):
        self.code = code
        super().__init__(reason)


def _require(condition, reason, code=None):
    if not condition:
        raise CandidateStopRefused(reason, code)


def _code(exc):
    """Erro do lado da AWS e chamadas demais não são recusa: saem sem código."""
    code = exc.response.get("Error", {}).get("Code") or ""
    status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode") or 0
    return None if status >= 500 or "Throttl" in code else code


def _candidate(ec2, *, manifest, account_id, instance_id):
    """A instância em AWS, só se for a B desta troca. Nada é pedido antes disto."""
    _require(manifest.get("schema") == SCHEMA and manifest.get("candidate_instance_id") == instance_id
             and manifest.get("creation_id"), "The stop request does not name this instance", NOT_THE_CANDIDATE)
    reservations = ec2.describe_instances(InstanceIds=[instance_id]).get("Reservations") or []
    owned = [row for reservation in reservations if reservation.get("OwnerId") == account_id
             for row in reservation.get("Instances") or [] if row.get("InstanceId") == instance_id]
    _require(len(owned) == 1, "The instance is not in the account of this replacement", NOT_THE_CANDIDATE)
    tags = {tag.get("Key"): tag.get("Value") for tag in owned[0].get("Tags") or []}
    _require(tags.get("SamuraiOrganizationId") == str(manifest.get("organization_id"))
             and tags.get("SamuraiExecutionId") == manifest["creation_id"] and tags.get("SamuraiRole") == "replacement",
             "The instance is not the new server of this replacement", NOT_THE_CANDIDATE)
    return owned[0]


def _stop(ec2, instance, *, forced):
    state = instance["State"]["Name"]
    if state in ("stopped", "shutting-down", "terminated") or (state == "stopping" and not forced):
        return False
    ec2.stop_instances(InstanceIds=[instance["InstanceId"]], **({"Force": True} if forced else {}))
    return True


def _detach(ec2, instance, *, volume_ids):
    """Só com B parada, só os discos de dados do plano e nunca o de sistema."""
    _require(instance["State"]["Name"] == "stopped", "The new server is not stopped", "INSTANCE_NOT_STOPPED")
    system = instance.get("RootDeviceName")
    _require(system, "AWS did not name the system disk of the new server", "SYSTEM_DISK_UNKNOWN")
    disks = {row["Ebs"]["VolumeId"]: row for row in instance.get("BlockDeviceMappings") or [] if row.get("Ebs")}
    attached = [disks[volume] for volume in volume_ids if volume in disks and disks[volume]["Ebs"].get("Status") != "detaching"]
    _require(all(row.get("DeviceName") != system for row in attached),
             "The system disk is on the list of data disks", "SYSTEM_DISK_LISTED")
    for row in attached:
        ec2.detach_volume(VolumeId=row["Ebs"]["VolumeId"], InstanceId=instance["InstanceId"])
    return bool(attached)


def request_candidate_stop(ec2, *, manifest, account_id, instance_id, now):
    _require(now < datetime.fromisoformat(manifest["expires_at"]), "The rollback already gave up on this request")
    instance = _candidate(ec2, manifest=manifest, account_id=account_id, instance_id=instance_id)
    operation = manifest["operation"]
    _require(operation in ("stop", "force_stop", "detach"), "The stop operation is unknown", "UNKNOWN_OPERATION")
    if operation == "detach":
        changed = _detach(ec2, instance, volume_ids=manifest["data_volume_ids"])
    else:
        changed = _stop(ec2, instance, forced=operation == "force_stop")
    return {"changed": changed, "cloud_cleanup": {
        "schema": SCHEMA, "accepted": True, "organization_id": manifest["organization_id"],
        "execution_id": manifest["execution_id"], "instance_id": instance_id, "account_id": account_id,
        "operation": operation, "observed_state": instance["State"]["Name"]}}


def main():
    from ansible.module_utils.basic import AnsibleModule
    import boto3

    module = AnsibleModule(argument_spec={
        "manifest": {"type": "dict", "required": True},
        "region": {"type": "str", "required": True},
        "account_id": {"type": "str", "required": True},
        "instance_id": {"type": "str", "required": True},
    })
    args = module.params
    try:
        session = boto3.session.Session(region_name=args["region"])
        _require(session.client("sts").get_caller_identity().get("Account") == args["account_id"],
                 "The cloud credential belongs to another AWS account", NOT_THE_CANDIDATE)
        result = request_candidate_stop(session.client("ec2"), manifest=args["manifest"], account_id=args["account_id"],
                                        instance_id=args["instance_id"], now=datetime.now(timezone.utc))
    except CandidateStopRefused as exc:
        module.fail_json(msg=f"{exc}, so nothing was requested", code=exc.code)
    except ClientError as exc:
        module.fail_json(msg=f"AWS did not accept the request ({exc.response.get('Error', {}).get('Code')})", code=_code(exc))
    except BotoCoreError as exc:
        module.fail_json(msg=f"AWS did not answer ({type(exc).__name__})", code=None)
    module.exit_json(**result)


if __name__ == "__main__":
    main()

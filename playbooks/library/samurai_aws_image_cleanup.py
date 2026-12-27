#!/usr/bin/python
"""Remove one AMI built by the product and the snapshots only it uses, as approved in a frozen manifest."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import BotoCoreError, ClientError

SCHEMA = "samurai.aws-image-cleanup/v1"
_KEYS = {
    "schema", "organization_id", "image_version_id", "account_id", "region",
    "image_id", "build_execution_id", "snapshot_ids", "shared_snapshot_ids",
}
#: The AMI the snapshots were created for, when the build registered the image again with another boot mode.
_CREATED_AS = "created_as_image_id"
_AMI = re.compile(r"ami-[0-9a-f]+")
_SNAPSHOT = re.compile(r"snap-[0-9a-f]+")
_ACCOUNT = re.compile(r"[0-9]{12}")
_ABSENT_IMAGE = {"InvalidAMIID.NotFound", "InvalidAMIID.Unavailable"}
_ABSENT_SNAPSHOT = {"InvalidSnapshot.NotFound"}
_ENDED_INSTANCE_STATES = {"terminated", "shutting-down"}
_ATTEMPTS = 24
_DELAY_SECONDS = 5


class ImageCleanupRefused(RuntimeError):
    """The manifest or the provider state does not allow the removal."""


def _require(condition, reason):
    if not condition:
        raise ImageCleanupRefused(reason)


def _code(exc):
    return exc.response.get("Error", {}).get("Code") if isinstance(exc, ClientError) else type(exc).__name__


def manifest_digest(manifest):
    return hashlib.sha256(
        json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def check_manifest(manifest, *, digest):
    _require(isinstance(manifest, dict) and set(manifest) - {_CREATED_AS} == _KEYS and manifest["schema"] == SCHEMA,
             "Image cleanup manifest is missing or unsupported")
    _require(manifest_digest(manifest) == digest, "Image cleanup manifest differs from the approved one")
    _require(all(type(manifest[key]) is int and manifest[key] > 0
                 for key in ("organization_id", "image_version_id")),
             "Image cleanup identity is incomplete")
    _require(isinstance(manifest["account_id"], str) and _ACCOUNT.fullmatch(manifest["account_id"])
             and isinstance(manifest["region"], str) and manifest["region"]
             and all(isinstance(manifest[key], str) and _AMI.fullmatch(manifest[key])
                     for key in ("image_id", _CREATED_AS) if key in manifest)
             and isinstance(manifest["build_execution_id"], str) and manifest["build_execution_id"],
             "Image cleanup target is invalid")
    exclusive, shared = manifest["snapshot_ids"], manifest["shared_snapshot_ids"]
    _require(isinstance(exclusive, list) and isinstance(shared, list)
             and all(isinstance(item, str) and _SNAPSHOT.fullmatch(item) for item in exclusive + shared)
             and len(set(exclusive + shared)) == len(exclusive + shared),
             "Image cleanup snapshot list is invalid")


def _optional(call, key, absent_codes):
    try:
        rows = call().get(key)
    except ClientError as exc:
        if _code(exc) in absent_codes:
            return None
        raise
    _require(isinstance(rows, list) and len(rows) <= 1, "Provider observation is ambiguous")
    return rows[0] if rows else None


def _image(ec2, image_id):
    row = _optional(
        lambda: ec2.describe_images(ImageIds=[image_id], IncludeDisabled=True), "Images", _ABSENT_IMAGE
    )
    return None if row is None or row.get("State") == "deregistered" else row


def _snapshot(ec2, snapshot_id):
    return _optional(lambda: ec2.describe_snapshots(SnapshotIds=[snapshot_id]), "Snapshots", _ABSENT_SNAPSHOT)


def _pages(call, key, **params):
    rows = []
    while True:
        page = call(**params)
        rows += page.get(key) or []
        if not page.get("NextToken"):
            return rows
        params["NextToken"] = page["NextToken"]


def _other_images(ec2, snapshot_id, image_id):
    rows = _pages(
        ec2.describe_images, "Images", Owners=["self"], IncludeDisabled=True,
        Filters=[{"Name": "block-device-mapping.snapshot-id", "Values": [snapshot_id]}],
    )
    return [row["ImageId"] for row in rows if row.get("ImageId") != image_id]


def _verify_image(ec2, row, manifest):
    image_id = manifest["image_id"]
    _require(row.get("ImageId") == image_id and row.get("OwnerId") == manifest["account_id"],
             "The image belongs to another account")
    tags = {tag.get("Key"): tag.get("Value") for tag in row.get("Tags") or []}
    expected = {
        "ManagedBy": "samurai-image-factory",
        "SamuraiExecutionId": manifest["build_execution_id"],
        "SamuraiOrganizationId": str(manifest["organization_id"]),
        **({"SamuraiCreatedAs": manifest[_CREATED_AS]} if _CREATED_AS in manifest else {}),
    }
    _require(all(tags.get(key) == value for key, value in expected.items()),
             "The image does not carry the origin tags of the approved build")
    permissions = ec2.describe_image_attribute(
        ImageId=image_id, Attribute="launchPermission"
    ).get("LaunchPermissions")
    _require(row.get("Public") is False and permissions == [], "The image is shared outside its account")
    mapped = {
        mapping["Ebs"]["SnapshotId"]
        for mapping in row.get("BlockDeviceMappings") or []
        if (mapping.get("Ebs") or {}).get("SnapshotId")
    }
    _require(mapped == set(manifest["snapshot_ids"] + manifest["shared_snapshot_ids"]),
             "The snapshots of the image differ from the approved list")
    reservations = _pages(
        ec2.describe_instances, "Reservations", Filters=[{"Name": "image-id", "Values": [image_id]}]
    )
    _require(all((instance.get("State") or {}).get("Name") in _ENDED_INSTANCE_STATES
                 for reservation in reservations for instance in reservation.get("Instances") or []),
             "An instance of the account still uses the image")


def _verify_snapshot(ec2, row, snapshot_id, manifest):
    image_id, created_as = manifest["image_id"], manifest.get(_CREATED_AS, manifest["image_id"])
    # The snapshot carries no origin tag; after the image is gone, only this AWS description names it.
    _require(row.get("SnapshotId") == snapshot_id and row.get("OwnerId") == manifest["account_id"]
             and re.fullmatch(rf"Created by CreateImage\(i-[0-9a-f]+\) for {created_as}", row.get("Description") or ""),
             f"Snapshot {snapshot_id} was not created for the approved image")
    _require(not _other_images(ec2, snapshot_id, image_id),
             f"Snapshot {snapshot_id} is now used by another image")
    permissions = ec2.describe_snapshot_attribute(
        SnapshotId=snapshot_id, Attribute="createVolumePermission"
    ).get("CreateVolumePermissions")
    _require(permissions == [], f"Snapshot {snapshot_id} is shared outside its account")


def _gone(observe, sleep):
    for attempt in range(_ATTEMPTS):
        if observe() is None:
            return True
        if attempt + 1 < _ATTEMPTS:
            sleep(_DELAY_SECONDS)
    return False


def _remove(kind, resource_id, delete, observe, absent_codes, sleep):
    """Return the outcome of one resource. Only an observed absence counts as removed."""
    result = {"kind": kind, "id": resource_id}
    try:
        for attempt in range(_ATTEMPTS):
            try:
                delete()
                break
            except ClientError as exc:
                if _code(exc) in absent_codes:
                    break
                # AWS takes a while to release the snapshot of an image that was just deregistered.
                if _code(exc) != "InvalidSnapshot.InUse" or attempt + 1 == _ATTEMPTS:
                    raise
                sleep(_DELAY_SECONDS)
        if _gone(observe, sleep):
            return {**result, "outcome": "removed"}
        return {**result, "outcome": "failed", "code": "ABSENCE_NOT_CONFIRMED"}
    except ImageCleanupRefused:
        return {**result, "outcome": "failed", "code": "OBSERVATION_AMBIGUOUS"}
    except (ClientError, BotoCoreError) as exc:
        return {**result, "outcome": "failed", "code": _code(exc)}


def remove_image(ec2, *, manifest, digest, sleep=time.sleep):
    """Check everything first, then remove by ID and report each resource."""
    check_manifest(manifest, digest=digest)
    image_id = manifest["image_id"]
    image = _image(ec2, image_id)
    if image is not None:
        _verify_image(ec2, image, manifest)
    present = []
    for snapshot_id in manifest["snapshot_ids"]:
        row = _snapshot(ec2, snapshot_id)
        if row is not None:
            _verify_snapshot(ec2, row, snapshot_id, manifest)
            present.append(snapshot_id)

    resources = [{"kind": "image", "id": image_id, "outcome": "absent"}]
    if image is not None:
        resources = [_remove(
            "image", image_id, lambda: ec2.deregister_image(ImageId=image_id),
            lambda: _image(ec2, image_id), _ABSENT_IMAGE, sleep,
        )]
    image_failed = resources[0]["outcome"] == "failed"
    for snapshot_id in manifest["snapshot_ids"]:
        result = {"kind": "snapshot", "id": snapshot_id}
        if snapshot_id not in present:
            result["outcome"] = "absent"
        elif image_failed:
            result.update(outcome="failed", code="IMAGE_STILL_PENDING")
        else:
            result = _remove(
                "snapshot", snapshot_id,
                lambda snapshot_id=snapshot_id: ec2.delete_snapshot(SnapshotId=snapshot_id),
                lambda snapshot_id=snapshot_id: _snapshot(ec2, snapshot_id), _ABSENT_SNAPSHOT, sleep,
            )
        resources.append(result)
    resources += [
        {"kind": "snapshot", "id": snapshot_id, "outcome": "kept_shared"}
        for snapshot_id in manifest["shared_snapshot_ids"]
    ]
    return {
        "changed": any(item["outcome"] == "removed" for item in resources),
        "image_cleanup": {
            "schema": SCHEMA,
            "manifest_digest": digest,
            "ready": all(item["outcome"] != "failed" for item in resources),
            "resources": resources,
        },
    }


def main():
    import boto3
    from ansible.module_utils.basic import AnsibleModule

    module = AnsibleModule(argument_spec={
        "manifest": {"type": "dict", "required": True},
        "manifest_digest": {"type": "str", "required": True},
    })
    manifest, digest = module.params["manifest"], module.params["manifest_digest"]
    try:
        check_manifest(manifest, digest=digest)
        session = boto3.session.Session(region_name=manifest["region"])
        _require(session.client("sts").get_caller_identity().get("Account") == manifest["account_id"],
                 "The AWS credential belongs to another account")
        result = remove_image(session.client("ec2"), manifest=manifest, digest=digest)
    except ImageCleanupRefused as exc:
        module.fail_json(msg=str(exc), code="IMAGE_CLEANUP_REFUSED")
    except (ClientError, BotoCoreError) as exc:
        module.fail_json(msg="AWS call failed before anything was removed", code=_code(exc))
    module.exit_json(**result)


if __name__ == "__main__":
    main()

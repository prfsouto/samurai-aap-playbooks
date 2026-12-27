"""Register the built AMI again, from its own snapshots, with the approved boot mode; the one Packer created leaves.

CreateImage inherits the boot mode of the official AMI, and AWS takes another one only at registration.
"""
import argparse
import json
import subprocess
import sys
import time

CREATED_AS = "SamuraiCreatedAs"
_BOOT_MODES = ("legacy-bios",)
_DISK_KEYS = ("DeleteOnTermination", "Iops", "SnapshotId", "Throughput", "VolumeSize", "VolumeType")
_COPIED = ("Architecture", "Description", "EnaSupport", "ImdsSupport", "RootDeviceName", "SriovNetSupport",
           "VirtualizationType")
_ATTEMPTS, _DELAY_SECONDS, _CLEAR_READS = 20, 6, 3


class BootModeError(RuntimeError):
    """The image could not be registered with the approved boot mode."""


def _aws(cli, region, operation, *arguments):
    try:
        result = subprocess.run(
            [cli, "ec2", operation, "--region", region, "--output", "json", *arguments],
            check=True, capture_output=True, text=True, timeout=120,
        )
    except subprocess.CalledProcessError as exc:
        reason = " ".join((exc.stderr or "").split())[:500]
        raise BootModeError(f"aws ec2 {operation} failed (exit {exc.returncode}): {reason}") from exc
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise BootModeError(f"aws ec2 {operation} did not run: {exc}") from exc
    return json.loads(result.stdout or "{}")


def _available(call, image_id, sleep):
    """A new image takes a while to be visible and available."""
    problem = "it is not available"
    for attempt in range(_ATTEMPTS):
        if attempt:
            sleep(_DELAY_SECONDS)
        try:
            rows = call("describe-images", "--image-ids", image_id).get("Images") or []
        except BootModeError as exc:
            problem = str(exc)
            continue
        if len(rows) == 1 and rows[0].get("ImageId") == image_id and rows[0].get("State") == "available":
            return rows[0]
    raise BootModeError(f"{image_id}: {problem}")


def _remove(call, name, value, sleep):
    """Deregister what the filter finds until AWS stops listing it, even when an answer is lost."""
    clear, problem = 0, "AWS still lists it"
    for attempt in range(_ATTEMPTS):
        if attempt:
            sleep(_DELAY_SECONDS)
        try:
            rows = call("describe-images", "--owners", "self", "--filters", f"Name={name},Values={value}").get("Images")
            clear = 0 if rows else clear + 1
            for row in rows or []:
                call("deregister-image", "--image-id", row["ImageId"])
        except BootModeError as exc:
            clear, problem = 0, str(exc)
        if clear == _CLEAR_READS:
            return
    raise BootModeError(f"remove by hand the image with {name} {value}: {problem}")


def registration(image, boot_mode):
    """The same image, disks and tags, with another boot mode. The tag names the AMI its snapshots were created for."""
    disks = [
        {**mapping, "Ebs": {key: value for key, value in mapping["Ebs"].items() if key in _DISK_KEYS}}
        if "Ebs" in mapping else mapping
        for mapping in image["BlockDeviceMappings"]
    ]
    tags = [tag for tag in image.get("Tags") or [] if not tag["Key"].startswith("aws:")]
    return {
        **{key: image[key] for key in _COPIED if image.get(key)},
        "Name": f"{image['Name']}-{boot_mode}",
        "BootMode": boot_mode,
        "BlockDeviceMappings": disks,
        "TagSpecifications": [
            {"ResourceType": "image", "Tags": [*tags, {"Key": CREATED_AS, "Value": image["ImageId"]}]},
        ],
    }


def register(call, image_id, boot_mode, sleep=time.sleep):
    if boot_mode not in _BOOT_MODES:
        raise BootModeError(f"boot mode {boot_mode!r} is not supported")
    image = _available(call, image_id, sleep)
    if image.get("BootMode") == boot_mode:
        return image_id
    try:
        new_id = call("register-image", "--cli-input-json", json.dumps(registration(image, boot_mode)))["ImageId"]
        new = _available(call, new_id, sleep)
        # Without the usage operation the operating system would run unlicensed.
        if (new.get("BootMode"), new.get("UsageOperation")) != (boot_mode, image.get("UsageOperation")):
            raise BootModeError(f"{new_id} differs from {image_id} in more than the boot mode")
        _remove(call, "image-id", image_id, sleep)
    except BootModeError as exc:
        # The tag goes in the request: it also finds an image whose registration did not answer.
        try:
            _remove(call, f"tag:{CREATED_AS}", image_id, sleep)
        except BootModeError as left:
            raise BootModeError(f"{exc}; {left}") from exc
        raise
    return new_id


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--region", required=True)
    parser.add_argument("--image-id", required=True)
    parser.add_argument("--boot-mode", required=True)
    parser.add_argument("--aws-cli", default="aws")
    args = parser.parse_args()
    try:
        image_id = register(
            lambda operation, *arguments: _aws(args.aws_cli, args.region, operation, *arguments),
            args.image_id, args.boot_mode)
    except BootModeError as exc:
        sys.stderr.write(f"{exc}\n")
        sys.exit(3)
    print(json.dumps({"image_id": image_id}))


if __name__ == "__main__":
    main()

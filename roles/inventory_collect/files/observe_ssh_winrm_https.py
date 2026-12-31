"""Public SSH observation only. The REE must compare any leaf with its retained replacement pin."""
import ipaddress
import json
import re
import runpy
import sys
from datetime import datetime, timezone
from pathlib import Path

CHECKS = runpy.run_path(str(Path(__file__).resolve().parents[3] / "playbooks/files/verify_windows_winrm_https.py"))


def observe_ssh(payload):
    guest, address = payload["guest"], payload["address"]
    if (not isinstance(address, str) or guest.get("private_ip") != address
            or not CHECKS["private"](ipaddress.ip_address(address))
            or not re.fullmatch(r"i-(?:[0-9a-f]{8}|[0-9a-f]{17})", guest.get("instance_id", ""))):
        raise ValueError("Unverified Windows endpoint")
    if guest.get("present") is True:
        return CHECKS["observe"](guest, address)
    if (guest.get("present") is not False or guest.get("schema") != "samurai.windows_winrm_observation/v1"
            or set(guest) != {"schema", "instance_id", "private_ip", "present", "observed_at"}
            or datetime.fromisoformat(guest["observed_at"].replace("Z", "+00:00")).tzinfo != timezone.utc):
        raise ValueError("Incomplete WinRM listener observation")
    return guest


if __name__ == "__main__":
    try:
        print(json.dumps(observe_ssh(json.load(sys.stdin))))
    except Exception:
        sys.exit("Windows HTTPS listener could not be observed")

"""Allow only bounded, host-bound Windows Update observations in AAP artifacts."""

import hashlib
import json
import re
from collections.abc import Mapping
from pathlib import Path
from uuid import UUID

from ansible.errors import AnsibleError, AnsibleFilterError
from ansible.plugins.loader import module_loader

MAX_BYTES = 256 * 1024
SCHEMA = "samurai.windows_update_inventory/v1"
# The same win_updates.ps1 ships in ansible.windows 3.8.0 and 3.9.2.
PARITY_SHA256 = "52e667393ccce8c322e271186470eb1e45059225367c397e9fda10c3ab019591"


def _exclusions_verified():
    try:
        path = module_loader.find_plugin("ansible.windows.win_updates", mod_type=".ps1")
        return bool(path) and hashlib.sha256(Path(path).read_bytes()).hexdigest() == PARITY_SHA256
    except (AnsibleError, OSError, ImportError):
        return False


def _size(value):
    return len(json.dumps(value, ensure_ascii=True))


def _guid(value):
    if not isinstance(value, str) or len(value) != 36:
        raise ValueError("invalid GUID")
    identity = UUID(value)
    if not identity.int or str(identity) != value.lower():
        raise ValueError("invalid GUID")
    return value.lower()


def _integer(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _label(value, limit=512):
    if (not isinstance(value, str) or not value.strip() or len(value) > limit
            or not value.isprintable() or "://" in value):
        raise ValueError("invalid label")
    return value


def _host(data, computer, version):
    src = data["host"]
    host = {key: _label(src[key]) for key in ("product", "architecture", "installation_type", "build")}
    parts = src["version"].split(".")[:3]
    if (not computer or data["computer"].casefold() != computer.casefold()
            or len(parts) != 3 or not all(p.isdecimal() for p in parts)
            or parts != version.split(".")[:3] or parts[2] != host["build"]
            or not _integer(src["ubr"])):
        raise ValueError("invalid build")
    return dict(host, version=".".join(parts + [str(src["ubr"])]), ubr=src["ubr"])


def _offer(row):
    flags = {key: row[key] for key in ("is_driver", "browse_only", "is_beta", "is_hidden", "selected")}
    if (not all(isinstance(value, bool) for value in flags.values())
            or flags["is_hidden"] and flags["selected"]
            or not _integer(row["revision_number"]) or not row["revision_number"]
            or not isinstance(row["kb_ids"], list)
            or not all(isinstance(kb, str) and re.fullmatch(r"[0-9]{1,12}", kb) for kb in row["kb_ids"])):
        raise ValueError("incomplete update")
    categories = [(_guid(c["id"]), _label(c["type"])) for c in row["categories"]]
    products = [key for key, kind in categories if kind == "Product"]
    classes = [key for key, kind in categories if kind == "UpdateClassification"]
    if not products or not classes:
        raise ValueError("product or classification missing")
    title = _label(row["title"], limit=2048)
    return dict(flags, update_id=_guid(row["update_id"]), revision_number=row["revision_number"],
                title=title, kb_ids=row["kb_ids"], product_ids=products, classification_ids=classes,
                category_ids=[key for key, _ in categories],
                preview_title_hint=bool(re.search(r"\b(preview|prévia|pré-visualização)\b", title, re.I)))


def _missing(source, reason, status="incomplete", hresult=None):
    return dict(schema=SCHEMA, status=status, reason=reason, hresult=hresult,
                source={"selection": source, "service_id": None}, host=None,
                reboot_required=None, update_count=None, updates=None)


def check_inventory(task, computer, version, source, host_count, exclude_kb=()):
    if task.get("unreachable") or task.get("failed"):
        return _missing(source, "host_unreachable" if task.get("unreachable") else "query_failed", "unavailable")
    data = task.get("result")
    if not isinstance(data, Mapping) or data.get("selection") != source:
        return _missing(source, "incomplete_response")
    if data.get("status") != "complete":
        reason = data.get("reason")
        status = data.get("status")
        hr = data.get("hresult")
        if status not in ("incomplete", "unavailable", "cancelled") or reason not in (
            "host_unobserved", "search_partial", "search_cancelled", "search_failed",
            "connection_failed", "incomplete_metadata", "payload_too_large",
        ):
            return _missing(source, "incomplete_response")
        return _missing(source, reason, status, hr if isinstance(hr, str) and re.fullmatch("0x[0-9A-F]{8}", hr) else None)
    if data.get("hresult") is not None or data.get("reason") is not None:
        return _missing(source, "incomplete_response")
    try:
        host = _host(data, computer, version)
    except (KeyError, ValueError, AttributeError, TypeError):
        return _missing(source, "host_identity_mismatch")
    try:
        if (not isinstance(data["reboot_required"], bool) or not isinstance(data["updates"], list)
                or not _integer(data["update_count"]) or data["update_count"] != len(data["updates"])):
            return _missing(source, "incomplete_response")
        if data["update_count"] > 512:
            return _missing(source, "payload_too_large")
        if exclude_kb and data["updates"] and not _exclusions_verified():
            return _missing(source, "exclusion_semantics_unverified")
        updates = [_offer(row) for row in data["updates"]]
        if len({row["update_id"] for row in updates}) != len(updates):
            return _missing(source, "duplicate_update")
    except (KeyError, ValueError, AttributeError, TypeError):
        return _missing(source, "incomplete_metadata")
    report = dict(schema=SCHEMA, status="complete", reason=None, hresult=None, host=host,
                  source={"selection": source, "service_id": None}, reboot_required=data["reboot_required"],
                  update_count=len(updates), updates=updates)
    if _size(report) > MAX_BYTES // max(host_count, 1) - 512:
        return _missing(source, "payload_too_large")
    return report


def search_receipt(inventory):
    status = inventory["status"]
    if status != "complete":
        return dict(failed=status == "unavailable", cancelled=status == "cancelled",
                    unreachable=inventory["reason"] == "host_unreachable", msg=inventory["reason"])
    rows = [{"id": row["update_id"], "title": row["title"], "installed": False, "kb": row["kb_ids"]}
            for row in inventory["updates"] if row["selected"]]
    return dict(updates=rows, found_update_count=len(rows), failed_update_count=0,
                installed_update_count=0, reboot_required=inventory["reboot_required"])


def check_artifact(summary, hostvars):
    hosts = []
    for item in summary["hosts"]:
        name = item["host"]
        effective = hostvars[name]
        inventory = effective.get("wu_check_inventory") or _missing(
            item["server_selection"], "not_run", "unavailable"
        )
        row = {"host": name, "windows_update_inventory": inventory}
        if (inventory["status"] == "complete" and effective.get("WIN_CONNECTION") == "samurai_winrm"
                and effective.get("ansible_connection") == "samurai_winrm"):
            pins = effective.get("target_winrm_fingerprints")
            pin = effective.get("ansible_samurai_winrm_fingerprint")
            if (isinstance(pins, Mapping) and isinstance(pin, str)
                    and re.fullmatch(r"SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]", pin) and pins.get(name) == pin):
                row["winrm_tls_pinned"] = True
        hosts.append(row)
    complete = (hosts and summary["status"] == "completed" and not summary["hosts_without_summary"]
                and all(item["windows_update_inventory"]["status"] == "complete" for item in hosts))
    doc = {"schema": "samurai.windows_update_check/v1", "action": "Check",
           "status": "completed" if complete else "failed",
           "hosts": hosts, "hosts_without_summary": summary["hosts_without_summary"]}
    if _size(doc) > MAX_BYTES:
        raise AnsibleFilterError("Windows Update evidence exceeds the job limit. Split the hosts.")
    return doc


class FilterModule:
    def filters(self):
        return {"samurai_wu_check_inventory": check_inventory, "samurai_wu_check_search": search_receipt,
                "samurai_wu_check_artifact": check_artifact}

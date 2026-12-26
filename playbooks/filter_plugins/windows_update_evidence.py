"""Validate win_updates receipts on the controller before reporting a host outcome."""

import re
from collections.abc import Mapping


def _count(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _outcome(result, rows, installing):
    # Windows can return an unsuccessful call with no failed package and all counters at zero.
    if (result.get("cancelled") is True or result.get("canceled") is True
            or re.search(r"\b(?:WU_E_CALL_CANCELLED|0x8024000B)\b", str(result.get("msg", "")), re.I)
            or any(row.get("failure_hresult_code") == 0x8024000B for row in rows)):
        return "cancelled"
    if (result.get("failed") or result.get("failed_update_count")
            or any("failure_hresult_code" in row for row in rows)):
        return "failed"
    if (not all(_count(result.get(key)) for key in ("found_update_count", "installed_update_count", "failed_update_count"))
            or not isinstance(result.get("reboot_required"), bool)
            or not isinstance(result.get("updates"), (Mapping, list))
            or len(rows) != len(result["updates"]) or len(rows) != result["found_update_count"]
            or sum(row.get("installed") is True for row in rows) != result["installed_update_count"]):
        return "incomplete"
    if installing and result["installed_update_count"] != len(rows):
        return "pending_reboot" if result["reboot_required"] else "incomplete"
    return "complete"


def windows_update_receipt(result, installing=False):
    updates = result.get("updates")
    pairs = updates.items() if isinstance(updates, Mapping) else (
        (None, row) for row in (updates if isinstance(updates, list) else [])
    )
    by_id = {}
    for key, row in pairs:
        if (not isinstance(row, Mapping) or not isinstance(row.get("title"), str)
                or not row["title"].strip() or not isinstance(row.get("installed"), bool)):
            continue
        update_id = row.get("id", key)
        if not isinstance(update_id, str) or not update_id.strip():
            continue
        if key is not None and str(key).casefold() != update_id.casefold():
            continue
        by_id[update_id.casefold()] = row
    selected = {key: row for key, row in by_id.items() if not installing or row["installed"]}
    return {
        "status": _outcome(result, by_id.values(), installing),
        "updates": list(selected.values()),
        "ids": list(selected),
    }


class FilterModule:
    def filters(self):
        return {"samurai_windows_update_receipt": windows_update_receipt}

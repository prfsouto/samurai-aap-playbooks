"""Build the configuration receipt from B's read-back. Pure: no file content leaves this function."""
from ansible.errors import AnsibleFilterError

RECEIPT_SCHEMA = "samurai.configuration_receipt/v1"


class ConfigurationError(AnsibleFilterError):
    pass


def _selinux_note(source, target):
    """Usuário ou papel que o restorecon trocou (A → B). Tipo e nível são conferidos no corte, não aqui."""
    a = (source or "").split(":")
    b = (target or "").split(":")
    if len(a) < 3 or len(b) < 3:
        return None
    differs = [name for name, x, y in (("user", a[0], b[0]), ("role", a[1], b[1])) if x != y]
    return " and ".join(differs) if differs else None


def _selinux(stdout):
    value = (stdout or "").strip()
    return value if value and value != "?" else None


def samurai_configuration_receipt(record, reread, selinux, observation, organization_id, execution_id,
                                  candidate_instance_id, active_results):
    """Prove B holds exactly the approved bytes and metadata of A, and that the effective configuration matches."""
    files = record["files"]
    if len(reread) != len(files) or len(selinux) != len(files):
        raise ConfigurationError("configuration read-back is incomplete")
    if sorted(row["item"] for row in active_results) != sorted(record.get("active_units", [])):
        raise ConfigurationError("unit state read-back is incomplete")
    units = [{"unit": row["item"], "state": "active" if row["rc"] == 0 else "inactive"} for row in active_results]
    rows = []
    for item, stat_result, label in zip(files, reread, selinux):
        stat = stat_result.get("stat") or {}
        if not stat.get("exists") or stat.get("checksum") != item["sha256"]:
            raise ConfigurationError("configuration file %s was not verified in the candidate" % item["path"])
        if stat.get("pw_name") != item["owner"] or stat.get("gr_name") != item["group"]:
            raise ConfigurationError("configuration file %s has another owner in the candidate" % item["path"])
        mode = int(stat.get("mode", "0"), 8)
        if mode != item["mode"]:
            raise ConfigurationError("configuration file %s has another mode in the candidate" % item["path"])
        target = _selinux(label.get("stdout"))
        rows.append({"unit": item["unit"], "path": item["path"], "sha256": item["sha256"], "owner": item["owner"],
                     "group": item["group"], "mode": mode, "selinux": target,
                     "selinux_note": _selinux_note(item.get("selinux"), target)})
    return {
        "schema": RECEIPT_SCHEMA,
        "state": "verified",
        "organization_id": organization_id,
        "execution_id": execution_id,
        "candidate_instance_id": candidate_instance_id,
        "files": rows,
        "units": units,
        "observation": observation,
    }


class FilterModule(object):
    def filters(self):
        return {"samurai_configuration_receipt": samurai_configuration_receipt}

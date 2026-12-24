"""Plan and verify the local accounts A carries into the candidate B.

Rules (the same comparison is mirrored in shared/local_accounts_contract.py, tested together):

- An account or group already in B with the same uid/gid is kept; B's own lines are never removed.
- Same name with another uid/gid, or a uid/gid already used by another name, is a conflict.
- A sudoers file compares by its rules (comments and blank lines ignored). Different rules in an
  existing file is a conflict.
- Keys: A's lines missing in B are appended; present lines stay. An unreadable line is a named warning.
- A home under a data volume travels with the volume: no directory change, no key write.
- A home that already exists in B is kept as it is. Otherwise it is created with A's mode.
- A system account (uid below UID_MIN, not carried) with another uid in B owns data on a volume: conflict.
  Nothing is renumbered.
- Any account of B that A does not carry keeps its sudo privilege across the carry: a change of rule lines is
  refused by name, and Defaults are compared by direction (a copied rule can give power to any of them).
- The sudo rules of each carried account must equal A's; its Defaults may be stricter than A's, never wider.
"""
import base64
import hashlib
import re

HOME_LINE = re.compile(r"/[A-Za-z0-9._/-]{1,200}")


class LocalAccountsError(ValueError):
    pass


def _sudoers_rules(content: bytes) -> bytes:
    rules = []
    for raw in content.decode("utf-8", "replace").splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#") and not line.startswith(("#include ", "#includedir ")):
            continue
        rules.append(line)
    return "\n".join(rules).encode("utf-8")


def sudoers_normalized_sha256(content: bytes) -> str:
    return hashlib.sha256(_sudoers_rules(content)).hexdigest()


def _b_users(getent_passwd):
    users = {name: {"uid": int(row[1]), "gid": int(row[2])} for name, row in (getent_passwd or {}).items()}
    uid_owner = {}
    for name, info in users.items():
        uid_owner.setdefault(info["uid"], name)
    return users, uid_owner


def _b_groups(getent_group):
    groups = {name: int(row[1]) for name, row in (getent_group or {}).items()}
    gid_owner = {}
    for name, gid in groups.items():
        gid_owner.setdefault(gid, name)
    return groups, gid_owner


def _by_name(rows):
    """Results of a per-account loop, keyed by the account or file name they were run for."""
    return {(row.get("item") or {}).get("name"): row for row in rows or [] if (row.get("item") or {}).get("name")}


def _b_sudoers(stat_rows, slurp_rows):
    """Return (normalized digests of existing files, names that exist but could not be read)."""
    stats, slurps = _by_name(stat_rows), _by_name(slurp_rows)
    present, unreadable = {}, set()
    for name, row in stats.items():
        if not (row.get("stat") or {}).get("exists"):
            continue
        slurped = slurps.get(name)
        if slurped is None or "content" not in slurped:
            unreadable.add(name)
            continue
        present[name] = sudoers_normalized_sha256(base64.b64decode(slurped["content"]))
    return present, unreadable


def _b_home_exists(home_stat_rows):
    return {name: bool((row.get("stat") or {}).get("exists")) for name, row in _by_name(home_stat_rows).items()}


def _b_key_lines(keys_slurp_rows):
    lines = {}
    for name, row in _by_name(keys_slurp_rows).items():
        text = base64.b64decode(row.get("content", "")).decode("utf-8", "replace")
        lines[name] = {line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")}
    return lines


def _home_action(home, data_mounts, exists_in_b, account_is_new):
    for mount in data_mounts:
        if home == mount or home.startswith(mount.rstrip("/") + "/"):
            return "volume"
    if not account_is_new or exists_in_b:
        return "keep"
    return "create"


def samurai_local_accounts_plan(record, getent_passwd, getent_group, sudoers_stat, sudoers_slurp,
                                home_stat, keys_slurp, data_mounts=None):
    data_mounts = list(data_mounts or [])
    users, uid_owner = _b_users(getent_passwd)
    groups, gid_owner = _b_groups(getent_group)
    conflicts = []
    source_groups = {row["name"]: row["gid"] for row in record["groups"]}
    needed = set()
    for account in record["accounts"]:
        needed.add(account["group"])
        needed.update(account["groups"])

    groups_create, groups_existing = [], []
    for name in sorted(needed):
        gid = source_groups.get(name)
        if gid is None:
            conflicts.append("group %s is missing from the source record" % name)
        elif name in groups:
            if groups[name] == gid:
                groups_existing.append(name)
            else:
                conflicts.append("group %s has gid %d in the candidate and %d in the source" % (name, groups[name], gid))
        elif gid in gid_owner:
            conflicts.append("group %s: gid %d is already used by %s" % (name, gid, gid_owner[gid]))
        else:
            groups_create.append({"name": name, "gid": gid})

    homes_in_b = _b_home_exists(home_stat)
    lines_in_b = _b_key_lines(keys_slurp)
    users_create, users_existing, keys_add, key_rows = [], [], [], []
    for account in record["accounts"]:
        name, uid, gid, home = account["name"], account["uid"], account["gid"], account["home"]
        if not HOME_LINE.fullmatch(home) or ".." in home:
            conflicts.append("account %s: home path is not usable" % name)
            continue
        is_new = False
        if name in users:
            if users[name] == {"uid": uid, "gid": gid}:
                users_existing.append(name)
            else:
                conflicts.append("account %s has uid/gid %d/%d in the candidate and %d/%d in the source"
                                 % (name, users[name]["uid"], users[name]["gid"], uid, gid))
                continue
        elif uid in uid_owner:
            conflicts.append("account %s: uid %d is already used by %s" % (name, uid, uid_owner[uid]))
            continue
        else:
            is_new = True
        if account.get("home_remote"):
            # A home on a network filesystem in A would be hidden by the mount in B. Nothing is created there.
            action = "remote"
        else:
            action = _home_action(home, data_mounts, homes_in_b.get(name, False), is_new)
        if is_new:
            users_create.append({"name": name, "uid": uid, "group": account["group"],
                                 "groups": account["groups"], "shell": account["shell"], "home": home,
                                 "home_action": action,
                                 "home_mode": account["home_mode"] if account["home_mode"] is not None else 0o700})
        wanted = account["authorized_keys"]
        if wanted:
            if action in ("volume", "remote"):
                key_rows.append({"name": name, "lines": len(wanted), "added": 0, "present": 0,
                                 "skipped_volume": True})
                continue
            present = lines_in_b.get(name, set())
            missing = [line for line in wanted if line not in present]
            key_rows.append({"name": name, "lines": len(wanted), "added": len(missing),
                             "present": len(wanted) - len(missing), "skipped_volume": False})
            if missing:
                keys_add.append({"name": name, "home": home, "group": account["group"], "lines": missing})

    present_sudoers, unreadable = _b_sudoers(sudoers_stat, sudoers_slurp)
    sudoers_create, sudoers_existing = [], []
    for item in record["sudoers"]:
        expected = sudoers_normalized_sha256(base64.b64decode(item["content_b64"]))
        if item["name"] in unreadable:
            conflicts.append("sudoers %s exists in the candidate and cannot be compared" % item["name"])
        elif item["name"] in present_sudoers:
            if present_sudoers[item["name"]] == expected:
                sudoers_existing.append(item["name"])
            else:
                conflicts.append("sudoers %s already exists in the candidate with other rules" % item["name"])
        else:
            sudoers_create.append({"name": item["name"], "sha256": item["sha256"], "content_b64": item["content_b64"],
                                   "normalized_sha256": expected})

    conflicts.extend(_system_conflicts(record, users, data_mounts))
    return {
        "applicable": True,
        "conflicts": conflicts,
        "groups_create": groups_create,
        "groups_existing": groups_existing,
        "users_create": users_create,
        "users_existing": users_existing,
        "keys_add": keys_add,
        "key_rows": key_rows,
        "sudoers_create": sudoers_create,
        "sudoers_existing": sudoers_existing,
        "password_to_set_again": sorted(a["name"] for a in record["accounts"] if a["password_to_set_again"]),
        "warnings": list(record.get("warnings", [])),
    }


def _system_conflicts(record, users, data_mounts):
    """A system account with another uid in B that owns data on a volume stops the stage. No renumbering."""
    conflicts = []
    volumes = [v for v in record.get("volumes", []) if not data_mounts or v["mount"] in data_mounts]
    for row in record.get("system_accounts", []):
        seen = users.get(row["name"])
        if seen is None or seen["uid"] == row["uid"]:
            continue
        for volume in volumes:
            if row["uid"] == volume["uid"] or row["uid"] in volume["child_uids"]:
                conflicts.append("system account %s: uid %d in the source owns data on %s but the candidate uses %d"
                                 % (row["name"], row["uid"], volume["mount"], seen["uid"]))
                break
    return conflicts


SUDO_DEFAULTS_KEPT = frozenset(("authenticate", "rootpw", "targetpw", "runaspw", "exempt_group", "env_reset",
                                "setenv", "env_keep", "env_check", "env_delete", "secure_path", "timestamp_timeout",
                                "requiretty", "use_pty", "visiblepw"))
_SUDO_NOT_ALLOWED = re.compile(r"^\s*User \S+ (?:is not allowed to run sudo|may not run sudo)\b", re.MULTILINE)
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_DEFAULTS_ENTRY = re.compile(r'(?:"[^"]*"|[^,"])+')
_DEFAULTS_PARCEL = re.compile(r"(!?)([A-Za-z_][A-Za-z0-9_]*)(\+=|-=|=)?(.*)", re.DOTALL)


def _defaults_parcels(text):
    for raw in _DEFAULTS_ENTRY.findall(text):
        parcel = _DEFAULTS_PARCEL.fullmatch(raw.strip())
        if parcel is None:
            continue
        negated, name, op, value = parcel.groups()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        yield name, negated == "!", op or "", value


def defaults_summary(text):
    """The Defaults that can widen what an account gets, one line each, in a fixed form.

    env_keep and env_check are sets of names: every parcel (=, +=, -=) is applied in order, so the
    several parcels of the same list become one set. env_delete starts from a list built into sudo, so what
    is taken from it is kept apart, as env_delete_removed. secure_path is a set of directories, with the
    escaping of the colons undone (one or two backslashes before each colon, depending on who printed
    it). Flags keep their sign. Anything else (logfile, lecture, ...) is left out.
    """
    names, flags, values = {}, {}, {}
    for name, negated, op, value in _defaults_parcels(text):
        if name not in SUDO_DEFAULTS_KEPT:
            continue
        if name in ("env_keep", "env_check", "env_delete"):
            current = names.setdefault(name, set())
            if op == "-=":
                current.difference_update(value.split())
                if name == "env_delete":
                    names.setdefault("env_delete_removed", set()).update(value.split())
            else:
                current.update(value.split())
        elif name == "secure_path":
            values[name] = set(d for d in re.sub(r"\\+:", ":", value).split(":") if d)
        elif name == "exempt_group":
            values.setdefault(name, set()).add(value)
        elif name == "timestamp_timeout":
            values[name] = value
        else:
            flags[name] = not negated
    out = []
    for name in sorted(names):
        if names[name]:
            out.append("Defaults: %s=%s" % (name, " ".join(sorted(names[name]))))
    for name in sorted(flags):
        out.append("Defaults: %s" % (name if flags[name] else "!" + name))
    for name in sorted(values):
        item = values[name]
        if isinstance(item, set):
            if item:
                joiner = ":" if name == "secure_path" else ","
                out.append("Defaults: %s=%s" % (name, joiner.join(sorted(item))))
        else:
            out.append("Defaults: %s=%s" % (name, item))
    return out


def normalize_sudo_listing(text):
    """The effective sudo rules of one account on this host, comparable with the same account on another host.

    The "User <name> may run ..." header names the host, so it is dropped. The "Matching Defaults" block is
    reduced by defaults_summary. An account that sudo says is "not allowed to run sudo" normalizes to [].
    Same function in the reader, the contract and the applier: change them together.
    """
    text = _ANSI.sub("", text)
    if _SUDO_NOT_ALLOWED.search(text):
        return []
    rules, defaults, in_defaults = [], [], False
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            in_defaults = False
        elif line.startswith("Matching Defaults entries for"):
            in_defaults = True
        elif line.startswith("User "):
            in_defaults = False
        elif in_defaults and raw[:1].isspace():
            defaults.append(line)
        else:
            in_defaults = False
            rules.append(line)
    return sorted(set(rules + defaults_summary(" ".join(defaults))))


def privilege_rules(lines):
    """The rule lines only. A carry reproduces them exactly; Defaults are compared by direction instead."""
    return [line for line in lines if not line.startswith("Defaults: ")]


_HOST_HEADER = re.compile(r" on (\S+?)[:.]$")
_NOT_RULE_PREFIXES = ("#", "Defaults", "User_Alias", "Host_Alias", "Cmnd_Alias", "Runas_Alias")


def _sudo_host(stdout):
    """The host name sudo printed in the listing header, or None. Used only to name a host-restricted refusal."""
    for raw in _ANSI.sub("", stdout).splitlines():
        line = raw.strip()
        if line.startswith(("User ", "Matching Defaults entries for")):
            match = _HOST_HEADER.search(line)
            if match:
                return match.group(1)
    return None


def _host_restricted_rule(account, record, candidate_host):
    """(sudoers file, line) of a carried rule for this account that names a host list without the candidate.

    Such a rule applied on the source host and cannot apply on the candidate. Aliases, ALL and negations are not
    attributed: the refusal then keeps the generic reason.
    """
    if not candidate_host:
        return None
    short = candidate_host.split(".")[0].lower()
    who = {account["name"], "%" + account["group"]} | {"%" + group for group in account["groups"]}
    for item in record["sudoers"]:
        text = base64.b64decode(item["content_b64"]).decode("utf-8", "replace")
        for number, raw in enumerate(text.splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith(_NOT_RULE_PREFIXES) or "=" not in line:
                continue
            head = line.split("=", 1)[0].split()
            if len(head) != 2 or head[0] not in who:
                continue
            hosts = head[1].split(",")
            if any(h.startswith("!") or h.upper() == "ALL" or (h == h.upper() and "." not in h) for h in hosts):
                continue
            if short not in {h.split(".")[0].lower() for h in hosts}:
                return item["name"], number
    return None


def _privilege_digest(lines):
    """Digest of the rule lines only: Defaults are compared by direction, not by digest."""
    return hashlib.sha256("\n".join(privilege_rules(lines)).encode("utf-8")).hexdigest()


def _b_privilege_lines(privilege_results):
    """Normalized sudo lines measured in B per account name. A failed measurement is an error, not an empty answer."""
    measured = {}
    for row in privilege_results or []:
        name = (row.get("item") or {}).get("name")
        if name is None:
            continue
        if row.get("rc", 0) != 0:
            raise LocalAccountsError("sudo privilege of %s could not be measured in the candidate" % name)
        measured[name] = normalize_sudo_listing(row.get("stdout", ""))
    return measured


def _b_privilege(privilege_results):
    return {name: _privilege_digest(lines) for name, lines in _b_privilege_lines(privilege_results).items()}


def samurai_other_accounts(getent_passwd, record):
    """Every account of the candidate that A does not carry, whatever its shell: sudo can be granted to any of them."""
    carried = {account["name"] for account in record["accounts"]}
    return [{"name": name} for name in sorted(getent_passwd or {}) if name not in carried]


def samurai_privilege_targets(record, other_accounts):
    """Accounts whose sudo rules are measured around the carry: the carried ones and the other accounts."""
    return [{"name": account["name"]} for account in record["accounts"]] + list(other_accounts or [])


def _summary_map(lines):
    found = {}
    for line in lines or []:
        if not line.startswith("Defaults: "):
            continue
        body = line[len("Defaults: "):]
        if "=" in body:
            key, value = body.split("=", 1)
            found[key] = value
        else:
            found[body.lstrip("!")] = not body.startswith("!")
    return found


def _words(value):
    return set((value or "").split())


def _dirs(value):
    return set(d for d in (value or "").split(":") if d)


#: What the stock RHEL /etc/sudoers already keeps: a source with a trimmed file does not make the candidate wider.
_STOCK_ENV_KEEP = frozenset((
    "COLORS DISPLAY HOSTNAME HISTSIZE KDEDIR LS_COLORS MAIL PS1 PS2 QTDIR USERNAME LANG LANGUAGE LINGUAS LC_ADDRESS "
    "LC_ALL LC_COLLATE LC_CTYPE LC_IDENTIFICATION LC_MEASUREMENT LC_MESSAGES LC_MONETARY LC_NAME LC_NUMERIC LC_PAPER "
    "LC_TELEPHONE LC_TIME _XKB_CHARSET XAUTHORITY").split())


def _flag_text(found, key, default):
    if key in found:
        return "set" if found[key] else "negated"
    return "set by default" if default else "not set"


def _value_text(found, key):
    return found[key] if key in found else "not set"


def _delete_text(found):
    removed = found.get("env_delete_removed")
    return _value_text(found, "env_delete") + (" (without %s)" % removed if removed else "")


def sudo_protection_warnings(source, candidate):
    """Terminal protections A had and B does not. They grant nothing by themselves: the screen warns, no refusal."""
    a, b = _summary_map(source), _summary_map(candidate)
    return ["sudo_%s_not_in_candidate" % key for key in ("requiretty", "use_pty")
            if a.get(key) is True and b.get(key) is not True]


def sudo_defaults_refusals(source, candidate):
    """Why the candidate's Defaults let an account do more than the source's. Empty when equal or stricter.

    Only the direction counts: a candidate with an extra hardening entry passes; one that drops a protection,
    adds a variable or a directory the source did not allow, or lengthens the password cache, does not.
    """
    a, b = _summary_map(source), _summary_map(candidate)
    reasons = []
    if a.get("env_reset", True) and not b.get("env_reset", True):
        reasons.append("env_reset: source %s, candidate %s"
                       % (_flag_text(a, "env_reset", True), _flag_text(b, "env_reset", True)))
    for key in ("setenv", "visiblepw"):
        if b.get(key, False) and not a.get(key, False):
            reasons.append("%s: source %s, candidate %s"
                           % (key, _flag_text(a, key, False), _flag_text(b, key, False)))
    for key in ("env_keep", "env_check"):
        if _words(b.get(key)) - _words(a.get(key)) - _STOCK_ENV_KEEP:
            reasons.append("%s: source %s, candidate %s"
                           % (key, _value_text(a, key), _value_text(b, key)))
    # env_delete only acts while env_reset is off. The built-in list is the same on both sides.
    if not b.get("env_reset", True) and (_words(a.get("env_delete")) - _words(b.get("env_delete"))
                                         or _words(b.get("env_delete_removed")) - _words(a.get("env_delete_removed"))):
        reasons.append("env_delete: source %s, candidate %s"
                       % (_delete_text(a), _delete_text(b)))
    # Without secure_path sudo uses the caller's PATH: a source that has none is already the widest case.
    if "secure_path" in a and ("secure_path" not in b or _dirs(b["secure_path"]) - _dirs(a["secure_path"])):
        reasons.append("secure_path: source %s, candidate %s"
                       % (_value_text(a, "secure_path"), _value_text(b, "secure_path")))
    for key, default in (("authenticate", True), ("rootpw", False), ("targetpw", False), ("runaspw", False)):
        if a.get(key, default) and not b.get(key, default):
            reasons.append("%s: source %s, candidate %s"
                           % (key, _flag_text(a, key, default), _flag_text(b, key, default)))
    if _words(b.get("exempt_group")) - _words(a.get("exempt_group")):
        reasons.append("exempt_group: source %s, candidate %s"
                       % (_value_text(a, "exempt_group"), _value_text(b, "exempt_group")))
    try:
        source_timeout = int(a.get("timestamp_timeout", "5"))
        candidate_timeout = int(b.get("timestamp_timeout", "5"))
    except ValueError:
        reasons.append("timestamp_timeout: source %s, candidate %s (not a number)"
                       % (_value_text(a, "timestamp_timeout"), _value_text(b, "timestamp_timeout")))
    else:
        if (candidate_timeout < 0 and source_timeout >= 0) or (
                candidate_timeout >= 0 and source_timeout >= 0 and candidate_timeout > source_timeout):
            reasons.append("timestamp_timeout: source %s, candidate %s"
                           % (_value_text(a, "timestamp_timeout"), _value_text(b, "timestamp_timeout")))
    return reasons


def privilege_change_reasons(before, after, record):
    """Accounts A did not carry whose sudo privilege changed during the carry: name -> reasons.

    A change is a change of rule lines, or Defaults that got wider than before. Any login or system account of
    the candidate counts: a copied group rule can reach any of them.
    """
    carried = {account["name"] for account in record["accounts"]}
    before_rows = [row for row in before or [] if (row.get("item") or {}).get("name") not in carried]
    after_rows = [row for row in after or [] if (row.get("item") or {}).get("name") not in carried]
    measured_before, measured_after = _b_privilege_lines(before_rows), _b_privilege_lines(after_rows)
    changes = {}
    for name in sorted(set(measured_before) | set(measured_after)):
        if name not in measured_before or name not in measured_after:
            changes[name] = ["not measured on both sides"]
            continue
        reasons = []
        if privilege_rules(measured_before[name]) != privilege_rules(measured_after[name]):
            reasons.append("sudo rules changed")
        reasons.extend(sudo_defaults_refusals(measured_before[name], measured_after[name]))
        if reasons:
            changes[name] = reasons
    return changes


def samurai_local_accounts_privilege_changes(before, after, record):
    """Names of the accounts whose sudo privilege changed during the carry (see privilege_change_reasons)."""
    return sorted(privilege_change_reasons(before, after, record))


def _privilege_mismatch(account, record, rows_by_name):
    host = _sudo_host((rows_by_name.get(account["name"]) or {}).get("stdout", ""))
    restricted = _host_restricted_rule(account, record, host)
    if restricted is not None:
        reason = ("a sudoers rule in %s (line %d) is restricted to hosts that do not include %s, "
                  "so it does not apply in the candidate" % (restricted[0], restricted[1], host))
    else:
        reason = "its effective sudo rules differ from the source"
    return ("sudo privilege of %s in the candidate differs from the source: %s; the candidate was not released"
            % (account["name"], reason))


def samurai_local_accounts_receipt(record, plan, getent_passwd, getent_group, sudoers_stat, sudoers_slurp,
                                   keys_slurp, privilege_results, candidate_instance_id):
    """Read B back and prove it holds exactly the planned identities, sudoers rules, key lines and the
    same sudo rules per account as the source, with no Defaults that widen what the account gets."""
    if plan.get("conflicts"):
        raise LocalAccountsError("local accounts have conflicts; nothing was applied")
    users, _ = _b_users(getent_passwd)
    groups, _ = _b_groups(getent_group)
    created_users = {row["name"] for row in plan["users_create"]}
    created_groups = {row["name"] for row in plan["groups_create"]}
    created_sudoers = {row["name"] for row in plan["sudoers_create"]}
    present, _unreadable = _b_sudoers(sudoers_stat, sudoers_slurp)
    lines = _b_key_lines(keys_slurp)
    accounts = []
    for account in record["accounts"]:
        if users.get(account["name"]) != {"uid": account["uid"], "gid": account["gid"]}:
            raise LocalAccountsError("account %s was not verified in the candidate" % account["name"])
        state = "created" if account["name"] in created_users else "existing"
        accounts.append({"name": account["name"], "uid": account["uid"], "gid": account["gid"], "state": state})
    group_rows = []
    for group in record["groups"]:
        if group["name"] not in created_groups and group["name"] not in plan["groups_existing"]:
            continue
        if groups.get(group["name"]) != group["gid"]:
            raise LocalAccountsError("group %s was not verified in the candidate" % group["name"])
        group_rows.append({"name": group["name"], "gid": group["gid"],
                           "state": "created" if group["name"] in created_groups else "existing"})
    sudoers_rows = []
    for item in record["sudoers"]:
        expected = sudoers_normalized_sha256(base64.b64decode(item["content_b64"]))
        if present.get(item["name"]) != expected:
            raise LocalAccountsError("sudoers %s was not verified in the candidate" % item["name"])
        sudoers_rows.append({"name": item["name"], "normalized_sha256": expected,
                             "state": "created" if item["name"] in created_sudoers else "existing"})
    key_rows = []
    for row in plan["key_rows"]:
        if row["skipped_volume"]:
            key_rows.append(dict(row))
            continue
        account = next(a for a in record["accounts"] if a["name"] == row["name"])
        after = lines.get(row["name"], set())
        if any(line not in after for line in account["authorized_keys"]):
            raise LocalAccountsError("authorized_keys of %s lost or missed a line in the candidate" % row["name"])
        key_rows.append(dict(row))
    measured = _b_privilege_lines(privilege_results)
    rows_by_name = {(row.get("item") or {}).get("name"): row for row in privilege_results or []}
    privilege_rows = []
    warnings = list(plan.get("warnings", []))
    for account in record["accounts"]:
        name = account["name"]
        source_lines, candidate_lines = account["sudo_privilege"], measured.get(name)
        if candidate_lines is None:
            raise LocalAccountsError("sudo privilege of %s was not measured in the candidate" % name)
        if _privilege_digest(candidate_lines) != _privilege_digest(source_lines):
            # Stops the preparation with the name of the account: B would give it other sudo rules than A.
            raise LocalAccountsError(_privilege_mismatch(account, record, rows_by_name))
        reasons = sudo_defaults_refusals(source_lines, candidate_lines)
        if reasons:
            raise LocalAccountsError("sudo privilege of %s in the candidate is more permissive than the source: %s; "
                                     "the candidate was not released" % (name, "; ".join(reasons)))
        warnings += [{"account": name, "reason": reason, "line": 0}
                     for reason in sudo_protection_warnings(source_lines, candidate_lines)]
        privilege_rows.append({"name": name, "normalized_sha256": _privilege_digest(source_lines)})
    return {
        "schema": "samurai.local_accounts_receipt/v1",
        "privilege": privilege_rows,
        "state": "verified",
        "organization_id": record["organization_id"],
        "execution_id": record["execution_id"],
        "candidate_instance_id": candidate_instance_id,
        "accounts": accounts,
        "groups": group_rows,
        "sudoers": sudoers_rows,
        "authorized_keys": key_rows,
        "password_to_set_again": plan["password_to_set_again"],
        "warnings": warnings,
        "conflicts": [],
    }


def samurai_local_accounts_verify(record, plan, getent_passwd, getent_group, sudoers_stat, sudoers_slurp,
                                  keys_slurp, privilege_before, privilege_after, candidate_instance_id):
    """The playbook's one verdict: {ok, receipt, error}. Refusals come back as text, so the undo can run first."""
    try:
        changes = privilege_change_reasons(privilege_before, privilege_after, record)
        if changes:
            detail = "; ".join("%s (%s)" % (name, ", ".join(reasons)) for name, reasons in sorted(changes.items()))
            return {"ok": False, "receipt": {}, "error": "The carry changed the sudo privilege of accounts it did not "
                    "bring: %s. The candidate was not released." % detail}
        receipt = samurai_local_accounts_receipt(record, plan, getent_passwd, getent_group, sudoers_stat,
                                                 sudoers_slurp, keys_slurp, privilege_after, candidate_instance_id)
    except (LocalAccountsError, ValueError) as exc:
        return {"ok": False, "receipt": {}, "error": str(exc)}
    return {"ok": True, "receipt": receipt, "error": ""}


class FilterModule(object):
    def filters(self):
        return {
            "samurai_local_accounts_plan": samurai_local_accounts_plan,
            "samurai_local_accounts_receipt": samurai_local_accounts_receipt,
            "samurai_local_accounts_verify": samurai_local_accounts_verify,
            "samurai_local_accounts_privilege_changes": samurai_local_accounts_privilege_changes,
            "samurai_other_accounts": samurai_other_accounts,
            "samurai_privilege_targets": samurai_privilege_targets,
        }

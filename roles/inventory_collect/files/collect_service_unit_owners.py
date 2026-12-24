"""Read package ownership for the actual loaded unit files of active services."""
import json
import os
import re
import shutil
import subprocess
import sys


def read_command(argv):
    try:
        result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                universal_newlines=True, timeout=10, env=dict(os.environ, LC_ALL="C"))
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


def collect(services, manager, read=read_command):
    owners = {}
    active = sorted(name for name, row in services.items()
                    if row.get("state") == "running" and row.get("status") in {"enabled", "static", "indirect"}
                    and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@:-]*\.service", name))
    for offset in range(0, len(active), 64):
        names = active[offset:offset + 64]
        units = read(["systemctl", "show", "--property=Id,FragmentPath", "--", *names])
        for record in units.split("\n\n"):
            fields = dict(line.split("=", 1) for line in record.splitlines() if "=" in line)
            name, path = fields.get("Id"), fields.get("FragmentPath", "")
            if name not in names or not os.path.isabs(path):
                continue
            if manager == "rpm":
                owner = read(["rpm", "-qf", "--qf", "%{NAME}\n", "--", path])
            else:
                owner, sep, returned = read(["dpkg-query", "-S", "--", path]).partition(": ")
                if not sep or returned != path:
                    continue
                owner = owner.split(":", 1)[0]
            if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]*", owner):
                owners[name] = owner
    return owners


if __name__ == "__main__":
    manager = sys.argv[1]
    services = json.load(sys.stdin)
    result = collect(services, manager) if manager in {"rpm", "dpkg"} and shutil.which("systemctl") else {}
    print(json.dumps(result, sort_keys=True))

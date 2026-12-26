"""Read package ownership of active services and which of them hold no customer function."""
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


def idle(services, proc="/proc"):
    """sssd só com contas locais: até o RHEL 8.7 ele roda sem configuração; depois, a unidade nem inicia."""
    if services.get("sssd.service", {}).get("state") != "running":
        return {}
    domains = set()
    for pid in filter(str.isdigit, os.listdir(proc)):
        try:
            with open(os.path.join(proc, pid, "cmdline"), "rb") as handle:
                argv = handle.read().split(b"\0")
        except (FileNotFoundError, ProcessLookupError):
            continue
        except OSError:
            return {}  # processo ilegível pode ser o de um domínio: não dá para dizer que está ocioso
        if argv[0].endswith(b"/sssd_be"):
            domains.add(argv[argv.index(b"--domain") + 1] if b"--domain" in argv[:-1] else b"")
    return {"sssd.service": "no_domain_configured"} if domains == {b"implicit_files"} else {}


if __name__ == "__main__":
    manager = sys.argv[1]
    services = json.load(sys.stdin)
    owners = collect(services, manager) if manager in {"rpm", "dpkg"} and shutil.which("systemctl") else {}
    print(json.dumps({"owners": owners, "idle": idle(services)}, sort_keys=True))

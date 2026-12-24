"""Measure, per running systemd unit, which data mount points it holds open for writing.

Read-only: reads /proc metadata (cgroup, fd links, fdinfo flags, maps), the mount table and
the TriggeredBy property of units that write data. It never opens file contents. Without root,
on a stat failure, or when the measurement exceeds its budget, the fact is reported as
unavailable (with the path when there is one), never as an empty success. A process that cannot be
read leaves its own unit unavailable; a process that ended meanwhile is skipped.
"""
import json
import os
import re
import subprocess
import sys
import time

PSEUDO_FILESYSTEMS = frozenset({
    "autofs", "bpf", "cgroup", "cgroup2", "configfs", "debugfs", "devpts", "devtmpfs",
    "fusectl", "hugetlbfs", "mqueue", "proc", "pstore", "securityfs", "sysfs", "tmpfs",
    "tracefs", "overlay", "squashfs",
})
BUDGET_SECONDS = 8.0
SYSTEMCTL = "/usr/bin/systemctl"
SYSFS_BLOCK = "/sys/dev/block"
#: O processo terminou, ou o descritor fechou, entre a listagem e a leitura: esperado, não é falha.
GONE = (FileNotFoundError, ProcessLookupError)
PROCESS_UNREADABLE = "process_unreadable"
UNIT = re.compile(r"/([^/]+\.service)")
OCTAL_ESCAPE = re.compile(r"\\([0-7]{3})")


def decode_mount_field(value):
    """mountinfo escapes space, tab, newline and backslash as \\ooo octal sequences."""
    return OCTAL_ESCAPE.sub(lambda match: chr(int(match.group(1), 8)), value)


def parse_mountinfo(mountinfo_text):
    """(mount point, major:minor, fstype) for each mount, in table order."""
    rows = []
    for line in mountinfo_text.splitlines():
        if " - " not in line:
            continue
        head, tail = line.split(" - ", 1)
        fields = head.split()
        tail_fields = tail.split()
        if len(fields) < 5 or not tail_fields:
            continue
        rows.append((decode_mount_field(fields[4]), fields[2], tail_fields[0]))
    return rows


def physical_disks(device, sysfs=SYSFS_BLOCK):
    """Disks that hold a device (major:minor): LVM, RAID and partitions resolve to what is under them."""
    def below(node):
        slaves = os.path.join(node, "slaves")
        names = os.listdir(slaves) if os.path.isdir(slaves) else []
        if names:
            return set().union(*(below(os.path.realpath(os.path.join(slaves, name))) for name in names))
        return {os.path.dirname(node) if os.path.exists(os.path.join(node, "partition")) else node}
    return below(os.path.realpath(os.path.join(sysfs, device)))


def data_mount_points(mountinfo_text, stat_dev, disks_of=physical_disks):
    """(every mount point, data mount points, the system device)

    A data mount is a real filesystem on a disk other than the ones behind "/". A bind mount of the
    system device and a /var or /home volume carved from the system disk stay on the system side.
    """
    rows = parse_mountinfo(mountinfo_text)
    system = next((device for point, device, _ in rows if point == "/"), None)
    system_disks = disks_of(system) if system else set()
    mounts = [point for point, _, _ in rows]
    data = set()
    for point, device, fstype in rows:
        if point == "/" or fstype in PSEUDO_FILESYSTEMS or device == system or disks_of(device) & system_disks:
            continue
        # Major 0 não é disco (NFS, CIFS, FUSE): tocar num servidor de arquivos preso seguraria a coleta no host.
        if not device.startswith("0:"):
            stat_dev(point)
        data.add(point)
    return mounts, data, system


def owning_mount(path, mounts):
    """Longest mount point that contains the path, so nested mounts win over their parents."""
    best = ""
    for point in mounts:
        if (path == point or path.startswith(point.rstrip("/") + "/")) and len(point) > len(best):
            best = point
    return best


def read_triggered_by(unit):
    """Units that start this one (sockets, timers). systemctl show is a read of unit properties only."""
    result = subprocess.run([SYSTEMCTL, "show", "-p", "TriggeredBy", "--value", unit],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                            timeout=5, env=dict(os.environ, LC_ALL="C"))
    if result.returncode != 0:
        raise OSError(f"systemctl show failed for {unit}")
    return sorted(name for name in result.stdout.split() if name)


def written_paths(process):
    """Paths a process holds open for writing: descriptors and shared writable maps.

    Raises OSError when a read is refused, because the list would be partial.
    """
    writers, fd_dir = set(), os.path.join(process, "fd")
    try:
        descriptors = os.listdir(fd_dir)
    except GONE:
        return writers
    for descriptor in descriptors:
        try:
            target = os.readlink(os.path.join(fd_dir, descriptor))
            with open(os.path.join(process, "fdinfo", descriptor), encoding="utf-8") as handle:
                flags = re.search(r"flags:\s*(\d+)", handle.read())
        except GONE:
            continue
        if flags and int(flags.group(1), 8) & 3:
            writers.add(target)
    try:
        with open(os.path.join(process, "maps"), encoding="utf-8") as handle:
            for line in handle:
                part = line.split(None, 5)
                if len(part) == 6 and part[5].startswith("/") and "w" in part[1] and "s" in part[1]:
                    writers.add(part[5].strip())
    except GONE:
        pass
    return writers


def collect(proc_root="/proc", mountinfo_text=None, geteuid=os.geteuid,
            stat_dev=lambda path: os.stat(path).st_dev, clock=time.monotonic,
            budget=BUDGET_SECONDS, triggered_by=read_triggered_by, disks_of=physical_disks):
    if geteuid() != 0:
        return {"status": "unavailable", "reason": "not_root"}
    started = clock()
    if mountinfo_text is None:
        try:
            with open("/proc/self/mountinfo", encoding="utf-8") as handle:
                mountinfo_text = handle.read()
        except OSError:
            return {"status": "unavailable", "reason": "mountinfo_unreadable"}
    try:
        _, data, system = data_mount_points(mountinfo_text, stat_dev, disks_of)
    except OSError as exc:
        return {"status": "unavailable", "reason": "stat_failed", "path": str(exc.filename or "")}
    mounts = [point for point, _, _ in parse_mountinfo(mountinfo_text)]
    if system is None:
        return {"status": "unavailable", "reason": "system_mount_missing"}
    units, unread = {}, {}
    for pid in filter(str.isdigit, os.listdir(proc_root)):
        if clock() - started > budget:
            return {"status": "unavailable", "reason": "budget_exceeded"}
        process = os.path.join(proc_root, pid)
        try:
            with open(os.path.join(process, "cgroup"), encoding="utf-8") as handle:
                found = UNIT.findall(handle.read())
        except GONE:
            continue
        except OSError:
            # Sem saber de qual unidade é o processo, a dúvida vale para todas.
            return {"status": "unavailable", "reason": PROCESS_UNREADABLE}
        if not found:
            continue
        try:
            writers = written_paths(process)
        except OSError:
            # O link de um descritor também responde EACCES se o processo termina naquele instante.
            if os.path.isdir(process):
                unread[found[-1]] = PROCESS_UNREADABLE
            continue
        for path in writers:
            point = owning_mount(path, mounts)
            if point in data:
                units.setdefault(found[-1], set()).add(point)
    units = {unit: points for unit, points in units.items() if unit not in unread}
    partial = {"units_unavailable": unread} if unread else {}
    if not units:
        return {"status": "observed", "units": {}, "triggered_by": {}, **partial}
    triggers, unreadable = {}, []
    for unit in sorted(units):
        if clock() - started > budget:
            return {"status": "unavailable", "reason": "budget_exceeded"}
        try:
            triggers[unit] = list(triggered_by(unit))
        except (OSError, subprocess.SubprocessError):
            # Só a unidade afetada fica indisponível; as demais do host seguem medidas.
            unreadable.append(unit)
    return {"status": "observed",
            "units": {unit: sorted(points) for unit, points in sorted(units.items())},
            "triggered_by": triggers, "triggers_unavailable": unreadable, **partial}


if __name__ == "__main__":
    print(json.dumps(collect(), sort_keys=True))
    sys.exit(0)

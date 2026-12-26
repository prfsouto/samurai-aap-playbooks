"""Measure what the system disk holds that no RPM package delivers (read-only).

Two views. ``folders``: where applications keep files, which are the known folders, the folders directly under /, /usr and
/var that the base of the distribution does not bring, each folder of /var/lib, and the folders of /var/log, /var/cache and
/var/spool that no package brings. ``system_files``: what is loose in the areas of the system itself, /etc and /usr, by name:
each file, or a whole folder when no package brings it, even when the account cannot open it. What was not measured is said
too: ``pending`` names the areas the time ended in, and past the limit of names one line per area counts the rest.

It reads the rpm database, folder listings and file metadata, and the content of a file only to compare it with its package.
No content leaves the host. The file names of a folder leave it when they are few; in a full folder, only the ``DOCUMENTS``
the campaign copies by file. ``changed`` counts the files that a package names and this server altered or filled in. Data
volumes and network mounts are left out, and so are /boot, /tmp, /var/tmp and the logs, caches and queues that packages keep
under /var. The mount table reader is the one of collect_service_data_mounts.py, which arrives on stdin.

It runs with the account of the collection. What that account cannot open is counted under ``unread``, with the packages that
bring it in ``unread_packages``, and under ``unread_unowned`` when none does. ``closed`` says of each folder that did not open
whether it is empty, from what its parent shows: true, false, or null when that does not tell. Only a folder that is certainly
empty is not ``unread``.
"""
import collections
import hashlib
import json
import os
import stat
import subprocess
import sys
import time
import types

SCHEMA = "samurai.system_disk_data/v1"
BUDGET_SECONDS = 25.0
#: Uma pasta com milhões de arquivos não pode impedir a medida das outras.
FOLDER_SECONDS = 6.0
#: De /etc e /usr, contados depois das pastas: elas não gastam este tempo. A tarefa do Ansible espera 45 s.
SYSTEM_SECONDS = 8.0
MAX_FOLDERS = 128
MAX_ENTRIES = 20
#: Nomes em /etc e /usr, contados os de dentro de cada pasta.
MAX_SYSTEM_ENTRIES = 1000
MAX_UNREAD = 100
MAX_OWNERS = 5
MAX_LINKS = 8
COMPARE_LIMIT = 64 * 1024 * 1024
#: No XFS o tamanho da pasta é a soma dos nomes dela: vazia, só o cabeçalho, com o número da pasta de cima em 4 ou 8 bytes.
XFS_EMPTY = (6, 10)
#: A instalação cria a pasta e põe a data do pacote em seguida. Bem depois disso, foi uma atualização que repôs a data.
INSTALL_SECONDS = 60
STAT_SECONDS = 5.0
KNOWN_FOLDERS = ("/afs", "/home", "/media", "/mnt", "/opt", "/root", "/srv", "/usr/local", "/usr/share/nginx/html", "/var/adm",
                 "/var/db", "/var/empty", "/var/ftp", "/var/games", "/var/gopher", "/var/local", "/var/nis", "/var/opt",
                 "/var/preserve", "/var/spool/at", "/var/spool/cron", "/var/spool/mail", "/var/www", "/var/yp",
                 # Dentro do estado de um programa, o lugar do que o dono do servidor põe.
                 "/var/lib/cloud/scripts", "/var/lib/cloud/seed", "/var/lib/pcp/config/pmie", "/var/lib/pcp/config/pmlogger",
                 "/var/lib/pcp/pmdas", "/var/lib/systemd/linger")
#: O pacote que traz as pastas de "/", "/usr" e "/var" em toda versão.
BASE_PACKAGE = "filesystem"
#: As que só têm arquivo solto a ver, porque as pastas delas já são medidas uma a uma, e as vistas por inteiro. A ordem é a da
#: leitura: /usr fica por último porque é em /etc que o cliente mexe.
LOOSE_ONLY = ("/", "/var", "/var/lib", "/var/spool")
SYSTEM_AREAS = ("/etc", "/usr")
#: Os que a campanha copia por arquivo: nomeados mesmo em pasta cheia, para não contarem como perda.
DOCUMENTS = frozenset(("/var/www/html/index.html", "/var/www/html/index.htm"))
#: Uma linha por arquivo e, no fim de cada pacote, uma com a construção de que ele saiu.
RPM_QUERY = ("[%{=NAME}\t%{FILEFLAGS}\t%{FILEMODES}\t%{LONGFILESIZES}\t%{FILEMTIMES}\t%{FILEDIGESTS}\t%{FILENAMES}\n]"
             "%{NAME}\t%{SOURCERPM}\n")
RPM_GHOST = 64
#: ``%ghost %config``: o pacote só dá o nome do ajuste, e o servidor o preenche.
RPM_SETTING = RPM_GHOST | 1
DIGESTS = {32: "md5", 40: "sha1", 64: "sha256", 96: "sha384", 128: "sha512"}
#: O que a conta deixa na própria pasta ao entrar no servidor, e o que a instalação deixa em /root. A chave autorizada
#: viaja com a conta.
PERSONAL = frozenset((
    ".Xauthority", ".ansible", ".bash_history", ".bash_logout", ".bash_profile", ".bashrc", ".cache", ".cshrc", ".emacs",
    ".kshrc", ".lesshst", ".mariadb_history", ".mkshrc", ".mysql_history", ".profile", ".psql_history", ".python_history",
    ".tcshrc", ".viminfo", ".wget-hsts", ".zshrc", "anaconda-ks.cfg", "original-ks.cfg"))
PERSONAL_KEYS = frozenset(("authorized_keys", "known_hosts", "known_hosts.old"))

#: O que o pacote entrega num caminho.
Packaged = collections.namedtuple("Packaged", "name flags mode size mtime digest path")


class Unmeasured(Exception):
    """The measurement as a whole did not happen; the message is the reason."""


def rpm_lines():
    """Every file of every package. Runs without root: the database is readable by any account."""
    try:
        result = subprocess.run(["rpm", "-qa", "--qf", RPM_QUERY], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env=dict(os.environ, LC_ALL="C"), timeout=BUDGET_SECONDS)
    except (OSError, subprocess.TimeoutExpired):
        raise Unmeasured("rpm_unread")
    if result.returncode != 0:
        raise Unmeasured("rpm_unread")
    return [line for line in result.stdout.decode("utf-8", "surrogateescape").split("\n") if line]


def names_of(path):
    """Account or group names by number, from the local file only: a directory server could hold the collection."""
    try:
        with open(path, encoding="utf-8", errors="surrogateescape") as handle:
            rows = [line.split(":") for line in handle]
    except OSError:
        return {}
    return {row[2]: row[0] for row in rows if len(row) > 2}


class Folder(object):
    """What one folder of the system disk holds outside its packages."""

    def __init__(self, path, packages=(), named=MAX_ENTRIES, named_unread=MAX_UNREAD):
        self.path, self.packages, self.named, self.named_unread = path, sorted(packages), named, named_unread
        self.files, self.bytes, self.changed, self.unread, self.unread_unowned, self.complete = 0, 0, 0, 0, 0, True
        self.owners, self.entries, self.unread_paths, self.linked = collections.Counter(), [], [], set()
        self.closed, self.unread_packages = [], set()

    def miss(self, path, packages=None):
        """What nobody read, with the packages that bring it: none is a file of this server, None is not known."""
        self.unread += 1
        self.unread_unowned += packages is not None and not packages
        self.unread_packages.update(packages or ())
        if len(self.unread_paths) < self.named_unread:
            self.unread_paths.append(path)

    def close(self, path, packages, empty):
        """A folder the account cannot open. The one that is certainly empty has nothing to lose."""
        if len(self.closed) < self.named_unread:
            self.closed.append({"path": path, "empty": empty})
        if not empty:
            self.miss(path, packages)

    def add(self, path, info, owner, changed):
        size = info.st_size if stat.S_ISREG(info.st_mode) else 0
        if info.st_nlink > 1:
            size = 0 if (info.st_dev, info.st_ino) in self.linked else size
            self.linked.add((info.st_dev, info.st_ino))
        self.count(path, 1, size, int(changed))
        self.owners[owner] += 1

    def count(self, path, files, size, changed, unread=0, **more):
        self.files += files
        self.bytes += size
        self.changed += changed
        if len(self.entries) <= self.named or path in DOCUMENTS:
            self.entries.append(dict(more, path=path, files=files, bytes=size, changed=changed, unread=unread))

    def hold(self, inner):
        """A folder no package brings, inside an area of the system: one line, with its names when they are few."""
        for path in inner.unread_paths:
            self.miss(path)
        self.closed += inner.closed[:self.named_unread - len(self.closed)]
        self.complete = self.complete and inner.complete
        if inner.files or inner.unread:
            self.count(inner.path, inner.files, inner.bytes, inner.changed, inner.unread, complete=inner.complete,
                       entries=inner.row()["entries"], closed=inner.closed, unread_unowned=inner.unread_unowned)

    def row(self):
        named = [entry for entry in self.entries if self.files <= self.named or entry["path"] in DOCUMENTS]
        return dict(path=self.path, packages=self.packages, files=self.files, bytes=self.bytes, changed=self.changed,
                    entries=sorted(named, key=lambda row: row["path"]),
                    owners=[owner for owner, _ in self.owners.most_common(MAX_OWNERS)], unread=self.unread,
                    unread_unowned=self.unread_unowned, unread_packages=sorted(self.unread_packages),
                    unread_paths=sorted(self.unread_paths), closed=self.closed, complete=self.complete)


class Collector(object):
    def __init__(self, mounts, root="", rpm=rpm_lines, mountinfo=None, clock=time.monotonic, budget=BUDGET_SECONDS):
        self.mounts, self.root, self.clock = mounts, root, clock
        self.deadline = clock() + budget
        #: The mount table, and one mount point of each file system of the system disk.
        self.table, self.system_mounts = (), {}
        self.elsewhere = self.other_disks(mountinfo)
        self.links = self.folder_links()
        #: A linha do rpm por caminho, os pacotes de cada pasta, e toda pasta que algum pacote traz ou usa.
        self.packaged, self.owned, self.brought = {}, {}, {"/"}
        #: The build each package came from, and the packages that bring a service.
        self.built_from, self.with_service = {}, set()
        for line in rpm():
            fields = line.split("\t", 6)
            if len(fields) == 2:
                self.built_from[fields[0]] = fields[1].rsplit("-", 2)[0] if "-" in fields[1] else fields[0]
                continue
            package = Packaged(*fields)
            path, mode = self.resolved(package.path), int(package.mode)
            self.packaged[path] = line
            if path.startswith("/usr/lib/systemd/system/") and path.endswith(".service"):
                self.with_service.add(package.name)
            if not stat.S_ISREG(mode):
                self.owned.setdefault(path, set()).add(package.name)
            folder = path if stat.S_ISDIR(mode) else os.path.dirname(path)
            while folder not in self.brought:
                self.brought.add(folder)
                folder = os.path.dirname(folder)
        if not self.packaged:
            raise Unmeasured("rpm_unread")
        self.users, self.groups = names_of(root + "/etc/passwd"), names_of(root + "/etc/group")

    def other_disks(self, mountinfo):
        """Mount points that are not on the system disk: a data volume travels by itself, the network is not the host."""
        if mountinfo is None:
            try:
                with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as handle:
                    mountinfo = handle.read()
            except OSError:
                raise Unmeasured("mountinfo_unreadable")
        self.table = self.mounts.parse_mountinfo(mountinfo)
        last = {row[0]: row for row in self.table}
        if "/" not in last:
            raise Unmeasured("system_mount_missing")
        device = last["/"][1]
        system = self.mounts.physical_disks(device)
        others = {point for point, row in last.items() if row[1] != device and (
            row[2] in self.mounts.PSEUDO_FILESYSTEMS or not self.mounts.physical_disks(row[1]) & system)}
        self.system_mounts = {row[1]: point for point, row in last.items() if point not in others}
        return self.swap_files() | others

    def swap_files(self):
        """Swap in use is memory of this server, not a file somebody keeps."""
        try:
            with open(self.root + "/proc/swaps", encoding="utf-8", errors="surrogateescape") as handle:
                return {self.mounts.decode_mount_field(line.split()[0]) for line in handle.read().splitlines()[1:] if line.split()}
        except OSError:
            return set()

    def used(self):
        """What the file systems of the system disk hold, packages included: the ceiling for what the account cannot open."""
        try:
            found = [os.statvfs(self.root + point) for point in self.system_mounts.values()]
        except OSError:
            return None
        return {"bytes": sum((row.f_blocks - row.f_bfree) * row.f_frsize for row in found),
                "files": sum(row.f_files - row.f_ffree for row in found)}

    # ── Names ──

    def target(self, path):
        """Where a link points, as a path of the host."""
        return os.path.normpath(os.path.join(os.path.dirname(path), os.readlink(self.root + path)))

    def folder_links(self):
        """Folders of the system that are links, like /bin and /lib: packages may name their files through them."""
        return {path + "/": self.target(path) + "/" for parent in ("/", "/etc", "/usr", "/var")
                for path in self.children(parent) if os.path.islink(self.root + path)}

    def resolved(self, path):
        if path.startswith(tuple(self.links)):
            link = next(link for link in self.links if path.startswith(link))
            return self.links[link] + path[len(link):]
        return path

    def ends_in_a_package(self, path):
        """Whether a link ends in a file of a package, or nowhere. ``alternatives`` puts another link in the middle."""
        for _ in range(MAX_LINKS):
            path = self.resolved(self.target(path))
            if path == "/dev/null" or path in self.packaged:
                return True
            try:
                if not stat.S_ISLNK(os.lstat(self.root + path).st_mode):
                    return False
            except (FileNotFoundError, NotADirectoryError):
                return True
        return False

    # ── Which folders ──

    def children(self, parent):
        """Folders and links directly under a folder, except what is on another disk."""
        try:
            with os.scandir(self.root + parent) as entries:
                found = [(parent.rstrip("/") + "/" + entry.name, entry) for entry in entries]
        except OSError:
            return []
        return sorted(path for path, entry in found if path not in self.elsewhere and entry.name != "lost+found"
                      and (entry.is_symlink() or entry.is_dir(follow_symlinks=False)))

    def folders(self):
        beside = [path for parent in ("/", "/usr", "/var") for path in self.children(parent)
                  if BASE_PACKAGE not in self.owned.get(path, ())]
        made_here = [path for parent in ("/var/log", "/var/cache", "/var/spool") for path in self.children(parent)
                     if path not in self.brought and not os.path.islink(self.root + path)]
        found = list(KNOWN_FOLDERS) + beside + self.children("/var/lib") + made_here
        return [path for path in dict.fromkeys(found) if path not in self.elsewhere and os.path.lexists(self.root + path)]

    # ── What did not open ──

    def brings(self, path):
        """The packages that bring a path, and the ones of the same build that bring a service: RHEL 9 has httpd in two."""
        package = self.package_of(path)
        names = self.owned.get(path) or ({package.name} if package is not None else set())
        builds = {self.built_from.get(name, name) for name in names}
        return names | {name for name in self.with_service if self.built_from.get(name, name) in builds}

    def born(self, path):
        """When a folder was created, or 0. Python does not tell it."""
        try:
            said = subprocess.run(["stat", "--format=%W", self.root + path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  timeout=STAT_SECONDS).stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            return 0
        return int(said) if said.isdigit() else 0

    def empty(self, path):
        """Whether a folder the account cannot open has nothing in it, or None when there is no way to know.

        XFS tells it by the size. In another file system the date does, when it is still the one of the package: only if the
        package puts nothing in the folder, and if the date is of the installation, because an update sets it again.
        """
        try:
            info = os.lstat(self.root + path)
        except OSError:
            return None
        mount, package, inside = self.mounts.owning_mount(path, self.table), self.package_of(path), path + "/"
        if mount is not None and mount[2] == "xfs":
            return info.st_nlink == 2 and info.st_size in XFS_EMPTY
        if (package is None or info.st_nlink != 2 or int(info.st_mtime) != int(package.mtime)
                or any(name.startswith(inside) for name in self.packaged)):
            return None
        return 0 <= info.st_ctime - self.born(path) <= INSTALL_SECONDS or None

    # ── What each one holds ──

    def same_content(self, path, digest):
        """Whether a file has the digest of its package; None when it cannot be compared."""
        algorithm = DIGESTS.get(len(digest))
        try:
            measured = hashlib.new(algorithm) if algorithm else None
            if measured is None or os.path.getsize(self.root + path) > COMPARE_LIMIT:
                return None
            with open(self.root + path, "rb") as handle:
                for block in iter(lambda: handle.read(1024 * 1024), b""):
                    measured.update(block)
        except (OSError, ValueError):
            return None
        return measured.hexdigest() == digest

    def package_of(self, path):
        line = self.packaged.get(path)
        return Packaged(*line.split("\t", 6)) if line is not None else None

    def delivered(self, path, info, package):
        """True when the package brings this file as it is, False when it does not, None when it cannot be compared."""
        if package is None or int(package.flags) & RPM_GHOST or stat.S_IFMT(int(package.mode)) != stat.S_IFMT(info.st_mode):
            return False
        if not stat.S_ISREG(info.st_mode):
            return True
        if info.st_size != int(package.size):
            return False
        return int(info.st_mtime) == int(package.mtime) or self.same_content(path, package.digest)

    def personal(self, path):
        folder, name = os.path.split(path)
        return path.startswith(("/home/", "/root/")) and (
            name in PERSONAL or (name in PERSONAL_KEYS and os.path.basename(folder) == ".ssh"))

    def look(self, folder, path, system=False):
        """Count one file or link when no package delivers it.

        In the areas of the system, a link that ends in a file of a package turns a service or an alternative on: it is not a
        file somebody put there, unless the package declares the link itself as a setting, like the time zone. What a package
        declares without content is its own index outside /etc, and in /etc it is a setting of this server.
        """
        try:
            info = os.lstat(self.root + path)
            package = self.package_of(path)
            flags = int(package.flags) if package is not None else 0
            if system and (flags & RPM_GHOST and not path.startswith("/etc/") or stat.S_ISLNK(info.st_mode)
                           and flags & RPM_SETTING != RPM_SETTING and self.ends_in_a_package(path)):
                return
        except FileNotFoundError:
            return
        except OSError:
            return folder.miss(path, self.brings(path))
        if not (stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)):
            return
        delivered = self.delivered(path, info, package)
        if delivered is None:
            folder.miss(path, self.brings(path))
        elif not delivered:
            folder.add(path, info, "%s:%s" % (self.users.get(str(info.st_uid), info.st_uid),
                                              self.groups.get(str(info.st_gid), info.st_gid)), changed=package is not None)

    def listing(self, folder, path):
        """What a folder holds on the system disk, with whether each one is a folder."""
        try:
            with os.scandir(self.root + path) as entries:
                found = sorted((path.rstrip("/") + "/" + entry.name, entry.is_dir(follow_symlinks=False)) for entry in entries)
        except (FileNotFoundError, NotADirectoryError):
            return []
        except OSError:
            folder.close(path, self.brings(path), self.empty(path))
            return []
        return [row for row in found if row[0] not in self.elsewhere and not row[0].endswith("/lost+found")]

    def measure(self, path, until=None, system=False):
        folder = Folder(path, self.owned.get(path, ()), named_unread=MAX_SYSTEM_ENTRIES if system else MAX_UNREAD)
        until = min(until or self.deadline, self.clock() + FOLDER_SECONDS)
        if os.path.islink(self.root + path):
            self.look(folder, path, system)
            return folder
        pending = [path]
        while pending:
            if self.clock() > until:
                folder.complete = False
                break
            for child, is_folder in self.listing(folder, pending.pop()):
                if self.clock() > until:
                    folder.complete = False
                    return folder
                if self.personal(child):
                    continue
                if is_folder:
                    pending.append(child)
                else:
                    self.look(folder, child, system)
        return folder

    def area(self, path, measured, until):
        area, pending = Folder(path, named=MAX_SYSTEM_ENTRIES, named_unread=MAX_SYSTEM_ENTRIES), [path]
        while pending:
            if self.clock() > until:
                area.complete = False
                break
            for child, is_folder in self.listing(area, pending.pop()):
                if child in measured or child.endswith((".pyc", "/__pycache__")) or is_folder and path in LOOSE_ONLY:
                    continue
                if not is_folder:
                    self.look(area, child, system=True)
                elif child in self.brought:
                    pending.append(child)
                else:
                    area.hold(self.measure(child, until, system=True))
        return area

    def system_files(self, measured):
        """What /etc and /usr hold, and what is loose in / and /var, that no package delivers as it is."""
        until, entries, room = self.clock() + SYSTEM_SECONDS, [], MAX_SYSTEM_ENTRIES
        areas = [self.area(path, measured, until) for path in LOOSE_ONLY + SYSTEM_AREAS]
        for area in areas:
            left = {"files": area.files, "bytes": area.bytes, "changed": area.changed}
            for row in sorted(area.entries, key=lambda row: row["path"]):
                room -= 1 + len(row.get("entries", ()))
                if room < 0:
                    break
                entries.append(row)
                left = {key: left[key] - row[key] for key in left}
            if left["files"]:
                entries.append(dict(left, path=area.path, unread=0))
        pending = [area.path for area in areas if not area.complete]
        return {"files": sum(area.files for area in areas), "bytes": sum(area.bytes for area in areas),
                "unread": sum(area.unread for area in areas), "entries": entries, "pending": pending, "complete": not pending,
                "unread_paths": sorted(path for area in areas for path in area.unread_paths),
                "closed": [folder for area in areas for folder in area.closed]}

    def result(self):
        folders = self.folders()
        measured = [self.measure(path) for path in folders[:MAX_FOLDERS]]
        beyond = {}
        for path in folders[MAX_FOLDERS:]:
            # Passou do limite: ninguém leu, e quem usa a medida precisa saber.
            parent = os.path.dirname(path)
            beyond.setdefault(parent, Folder(parent)).miss(path)
        measured += beyond.values()
        rows = [folder.row() for folder in measured if folder.files or folder.unread or folder.closed or not folder.complete]
        return {"schema_version": SCHEMA, "status": "observed", "folders": rows, "system_files": self.system_files(set(folders)),
                "swap_files": sorted(self.swap_files()), "used": self.used(),
                "complete": len(folders) <= MAX_FOLDERS and all(folder.complete for folder in measured)}


def collect(request):
    mounts = types.ModuleType("collect_service_data_mounts")
    exec(compile(request["mounts"], mounts.__name__ + ".py", "exec"), mounts.__dict__)
    try:
        return Collector(mounts).result()
    except Unmeasured as error:
        return {"schema_version": SCHEMA, "status": "unavailable", "reason": str(error)}


if __name__ == "__main__":
    document = json.dumps(collect(json.load(sys.stdin)), ensure_ascii=False)
    # Nome de arquivo fora do UTF-8 não pode impedir a gravação do inventário.
    print(json.dumps(json.loads(document.encode("utf-8", "replace").decode("utf-8")), sort_keys=True))

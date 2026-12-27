"""Measure, per known database in use, the configuration files it owns and where it keeps its state.

Read-only, standard library only, Python 3.6+. Receives the data-mount fact on stdin and runs as root within a
time budget. File contents never leave the host: only path, SHA-256, owner, group, mode and SELinux label. What
the database uses and the replacement cannot carry is listed in ``refused`` with its reason. What could not be
measured is reported as unavailable, never as an empty list: a database that starts at boot and is not running has no
place to show, so it is reported too. A unit that writes data volumes and is not a known database is only named.
With ``only_settings`` it measures just where the database keeps its state: that is how the new server is compared
with the source, by the same reader.
"""
import glob
import grp
import hashlib
import ipaddress
import json
import os
import pwd
import re
import shlex
import subprocess
import sys
import time

SCHEMA = "samurai.data_unit_configuration/v1"
BUDGET_SECONDS = 20.0
COMMAND_SECONDS = 8
FILE_LIMIT = 256
BYTES_LIMIT = 1048576
TOTAL_LIMIT = 4194304
INCLUDE_DEPTH = 10
LINK_LIMIT = 40  # o do kernel
#: Com root, comando só das pastas do sistema, qualquer que seja o PATH da conexão.
SYSTEM_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
SYSFS_BLOCK = "/sys/dev/block"
UNIT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@:-]{0,245}\.service")
#: Igual a ``shared/database_units.py``, a lista única: este arquivo roda sozinho no host.
DATABASE_UNIT = re.compile(r"(?:(?P<postgresql>postgresql(?:-\d+)?)|(?P<mariadb>mariadb|mysqld?))(?:@[^/]+)?\.service")
DATABASE_FOLDERS = {"mariadb": ["/etc/my.cnf.d"], "postgresql": ["/etc/sysconfig/pgsql"]}
DIRECTIVE = re.compile(r"[!?]\s*(includedir|include)\s+(\S.*)")
#: Algoritmo do hash gravado no rpmdb (rpm: PGPHASHALGO); pacote antigo não grava a marca e usa MD5.
DIGESTS = {"(none)": "md5", "1": "md5", "2": "sha1", "8": "sha256", "9": "sha384", "10": "sha512", "11": "sha224"}
#: Ordem documentada pelo MariaDB, para quando ``my_print_defaults`` não existe no host.
OPTION_FILES = "/etc/my.cnf /etc/mysql/my.cnf ~/.my.cnf"
DATABASE_HOME = {"mariadb": "/var/lib/mysql", "postgresql": "/var/lib/pgsql/data"}
MARIADB_FOLDERS = ("innodb_log_group_home_dir", "innodb_data_home_dir", "innodb_undo_directory", "aria_log_dir_path",
                   "innodb_doublewrite_dir")
#: Opções que citam arquivo ou pasta que o servidor novo precisa ter; dos logs vale a pasta.
MARIADB_CITED = ("ssl_ca", "ssl_capath", "ssl_cert", "ssl_key", "ssl_crl", "ssl_crlpath", "init_file", "plugin_dir",
                 "file_key_management_filename", "file_key_management_filekey", "secure_file_priv", "tmpdir",
                 "innodb_tmpdir")
MARIADB_LOGS = ("log_error", "general_log_file", "slow_query_log_file")
MARIADB_SQL = "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('{}')".format(
    "', '".join(("datadir", "log_bin", "log_bin_basename") + MARIADB_FOLDERS))
POSTGRESQL_CITED = ("config_file", "hba_file", "ident_file", "ssl_ca_file", "ssl_cert_file", "ssl_key_file",
                    "ssl_crl_file", "krb_server_keyfile", "sourcefile")
POSTGRESQL_SQL = ("SELECT name, setting FROM pg_settings WHERE name IN ('{}') AND setting <> '' UNION "
                  "SELECT 'sourcefile', sourcefile FROM pg_settings WHERE sourcefile IS NOT NULL").format(
    "', '".join(("data_directory", "listen_addresses") + POSTGRESQL_CITED[:-1]))
#: Onde o banco escuta: MariaDB e MySQL no arquivo de opções, PostgreSQL no postgresql.conf, que viaja com o volume.
LISTENS = {"bind_address": "bind-address", "listen_addresses": "listen_addresses"}
#: Opções que dizem, como a pessoa escreveu, onde fica o estado do banco.
CONFIGURED = ("datadir", "data_directory", "log_bin", "log_bin_basename") + MARIADB_FOLDERS
#: Só a recusa de autenticação do próprio banco (mensagens do MariaDB, do MySQL e do PostgreSQL).
ACCESS_REFUSED = ("access denied for user", "authentication failed for user", "no password supplied", "no pg_hba.conf entry")


class Unmeasured(Exception):
    """The measure is not possible; ``reason`` says why."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class Refused(Unmeasured):
    """An own file that cannot be carried; ``reason`` says why."""


def run(argv):
    """(rc, stdout, stderr) of one read-only command. A missing command is rc 127."""
    try:
        done = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=COMMAND_SECONDS,
                              env=dict(os.environ, PATH=SYSTEM_PATH, LC_ALL="C", PGCONNECT_TIMEOUT="5"))
    except FileNotFoundError:
        return 127, "", ""
    except subprocess.TimeoutExpired:
        raise Unmeasured("command_timeout") from None
    return done.returncode, done.stdout.decode("utf-8", "replace"), done.stderr.decode("utf-8", "replace")


def engine_of(unit):
    match = DATABASE_UNIT.fullmatch(unit)
    return match.lastgroup if match else None


def folders_of(unit):
    """First-level folders whose own files travel with the database (an instance also reads its template's)."""
    if engine_of(unit) is None:
        return []
    names = [unit] + ([unit.split("@", 1)[0] + "@.service"] if "@" in unit else [])
    return DATABASE_FOLDERS[engine_of(unit)] + ["/etc/systemd/system/{}.d".format(name) for name in names]


def carries(unit, path):
    return os.path.dirname(path) in folders_of(unit) or (engine_of(unit) == "mariadb" and path == "/etc/my.cnf")


def physical_disks(device, sysfs=SYSFS_BLOCK):
    """Disks that hold a device (major:minor): LVM, RAID and partitions resolve to what is under them."""
    def below(node):
        slaves = os.path.join(node, "slaves")
        names = os.listdir(slaves) if os.path.isdir(slaves) else []
        if names:
            return set().union(*(below(os.path.realpath(os.path.join(slaves, name))) for name in names))
        return below(os.path.dirname(node)) if os.path.exists(os.path.join(node, "partition")) else {node}
    return below(os.path.realpath(os.path.join(sysfs, device)))


def on_system_disk(info, disks_of=physical_disks):
    """The replacement copies the data disks. A volume carved from a disk behind ``/`` stays on the source with it."""
    here, system = ("{}:{}".format(os.major(device), os.minor(device)) for device in (info.st_dev, os.stat("/").st_dev))
    return here == system or bool(disks_of(here) & disks_of(system))


def root_of(pid):
    """The file system as the running database sees it: ``BindPaths=`` gives a folder only to its own service."""
    return "/proc/{}/root".format(pid)


def real_path(path, root):
    """``realpath`` inside that root, where an absolute link starts again from it."""
    current, parts, links = "/", path.split("/")[::-1], 0
    while parts:
        part = parts.pop()
        if part in ("", "."):
            continue
        step = os.path.dirname(current) if part == ".." else os.path.join(current, part)
        if os.path.islink(root + step):
            if links == LINK_LIMIT:
                raise Unmeasured("too_many_links")
            links, target = links + 1, os.readlink(root + step)
            current = "/" if target.startswith("/") else current
            parts += target.split("/")[::-1]
        else:
            current = step
    return current


class Packages:
    """What the RPM database says about a file: its package, and whether the bytes are still the packaged ones."""

    def __init__(self, command=run):
        self.command = command
        self.files = {}

    def owner(self, path):
        rc, out, _ = self.command(["rpm", "-qf", "--qf", "%{NAME}\\n", path])
        if rc == 0 and out.split():
            return out.split()[0]
        if "is not owned by any package" in out:
            return None
        raise Unmeasured("rpm_query_failed")

    def _shipped(self, path):
        """(algorithm, digest, link target) the package recorded for the path; empty when no package owns it."""
        name = self.owner(path)
        if name is None:
            return None, "", ""
        if name not in self.files:
            rc, out, _ = self.command(["rpm", "-q", "--qf", "%{FILEDIGESTALGO}\\n"
                                       "[%{FILENAMES}\\t%{FILEDIGESTS}\\t%{FILELINKTOS}\\n]", name])
            lines = out.splitlines()
            if rc != 0 or not lines or lines[0].strip() not in DIGESTS:
                raise Unmeasured("rpm_query_failed")
            self.files[name] = {row[0]: (DIGESTS[lines[0].strip()], row[1], row[2])
                                for row in (line.split("\t") for line in lines[1:]) if len(row) == 3}
        return self.files[name].get(path, (None, "", ""))

    def pristine(self, path, body):
        """The file is a package default, byte for byte."""
        algorithm, digest, _ = self._shipped(path)
        try:
            return bool(digest) and hashlib.new(algorithm, body).hexdigest() == digest
        except ValueError:
            return False  # FIPS recusa MD5: sem como comparar, o arquivo de A viaja como está

    def ships_link(self, path):
        """The package itself delivers this symbolic link, so the image has it."""
        return bool(self._shipped(path)[2])

    def own_links(self, path):
        """Own symbolic links of the system disk on the way to ``path``: the data volume travels, they do not."""
        links, current = [], "/"
        for part in path.strip("/").split("/"):
            current = os.path.join(current, part)
            if os.path.islink(current):
                if on_system_disk(os.lstat(current)) and not self.ships_link(current):
                    links.append(current)
                current = os.path.realpath(current)
        return links

    def removed(self, places):
        """Option files the server would read there and someone removed: the image would bring them back."""
        return sorted(path for rows in self.files.values() for path, (_, digest, _) in rows.items()
                      if digest and path.endswith(".cnf") and (path in places or os.path.dirname(path) in places)
                      and not os.path.lexists(path))


def read_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        return stream.read(BYTES_LIMIT + 1), os.fstat(fd)


def selinux_label(path):
    """The label of the file; none when SELinux is off, because a label left on disk means nothing there."""
    if not os.path.exists("/sys/fs/selinux/enforce"):
        return None
    try:
        return os.getxattr(path, "security.selinux", follow_symlinks=False).rstrip(b"\x00").decode("ascii")
    except OSError:
        return None


def has_access_list(path):
    try:
        return "system.posix_acl_access" in os.listxattr(path, follow_symlinks=False)
    except OSError:
        return False


def own_file(path, body, info, spent, command=run):
    """The row of one own file. Refuses what the transfer would refuse later, while nothing has stopped yet."""
    spent["files"] += 1
    spent["bytes"] += len(body)
    if len(body) > BYTES_LIMIT or spent["files"] > FILE_LIMIT or spent["bytes"] > TOTAL_LIMIT:
        raise Refused("too_large")
    try:
        body.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused("not_text") from None
    try:
        owner, group = pwd.getpwuid(info.st_uid).pw_name, grp.getgrgid(info.st_gid).gr_name
    except KeyError:
        raise Refused("owner_unknown") from None
    if has_access_list(path):
        raise Refused("access_list")
    label = selinux_label(path)
    # O servidor novo recebe o rótulo da política (restorecon); outro tipo aqui reprovaria o corte lá na frente.
    default = command(["matchpathcon", "-n", path])[1].strip() if label else ""
    if default.count(":") >= 2 and default.split(":")[2] != label.split(":")[2]:
        raise Refused("selinux_label")
    return {"path": path, "sha256": hashlib.sha256(body).hexdigest(), "owner": owner, "group": group,
            "mode": info.st_mode & 0o7777, "selinux": label}


def carried_files(unit, packages, spent):
    """Own or changed files in the unit's folders, and the ones among them that cannot travel."""
    files, refused = [], []
    candidates = ["/etc/my.cnf"] if engine_of(unit) == "mariadb" else []
    for folder in folders_of(unit):
        if os.path.islink(folder):
            refused.append({"subject": folder, "reason": "link"})
        elif os.path.isdir(folder):
            candidates += [os.path.join(folder, name) for name in sorted(os.listdir(folder))]
    if len(candidates) > 4 * FILE_LIMIT:
        raise Unmeasured("too_many_files")
    for path in candidates:
        if os.path.islink(path):
            if not packages.ships_link(path):
                refused.append({"subject": path, "reason": "link"})
            continue
        if not os.path.isfile(path):
            continue
        try:
            body, info = read_file(path)
        except OSError:
            refused.append({"subject": path, "reason": "unreadable"})
            continue
        if packages.pristine(path, body):
            continue
        try:
            files.append(own_file(path, body, info, spent, packages.command))
        except Refused as exc:
            refused.append({"subject": path, "reason": exc.reason})
    return files, refused


def databases_in_use(command=run):
    """(running, down): known databases now up, and the ones that start at boot and are not. An alias is not one more."""
    names = set()
    for listing in ("list-units", "list-unit-files"):
        rc, out, _ = command(["systemctl", listing, "--all", "--plain", "--no-legend", "--no-pager", "--type=service"])
        if rc != 0:
            raise Unmeasured("unit_not_readable")
        names.update(line.split()[0] for line in out.splitlines() if line.strip())
    running, down = set(), set()
    for name in sorted(name for name in names if engine_of(name)):
        rc, out, _ = command(["systemctl", "show", "--no-pager", "--property=Id,ActiveState,UnitFileState", name])
        fields = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
        if rc != 0 or not fields.get("Id") or not fields.get("ActiveState"):
            raise Unmeasured("unit_not_readable")
        if fields["ActiveState"] in ("active", "reloading"):
            running.add(fields["Id"])
        elif fields.get("UnitFileState") in ("enabled", "enabled-runtime"):
            down.add(fields["Id"])
    return running, down


def unit_definition(unit, command=run):
    """Main process, the files systemd reads to start the unit, the programs it executes, and the units that start it."""
    names = ("MainPID", "FragmentPath", "DropInPaths", "EnvironmentFiles", "TriggeredBy",
             "ExecStartPre", "ExecStart", "ExecStartPost")
    rc, out, _ = command(["systemctl", "show", "--no-pager", "--property=" + ",".join(names), unit])
    fields = {name: [] for name in names}
    for line in out.splitlines():
        name, _, value = line.partition("=")
        if name in fields and value:
            fields[name].append(value)
    if rc != 0 or not fields["FragmentPath"]:
        raise Unmeasured("unit_not_readable")
    environment = [path for value in fields["EnvironmentFiles"]
                   for path in glob.glob(re.sub(r" \(ignore_errors=(yes|no)\)$", "", value))]
    programs = [found.group(1) for name in names[5:] for value in fields[name]
                for found in [re.search(r"path=(\S+)", value)] if found]
    pid = (fields["MainPID"] or ["0"])[0]
    return (pid, fields["FragmentPath"] + shlex.split(" ".join(fields["DropInPaths"])) + environment, programs,
            sorted(" ".join(fields["TriggeredBy"]).split()))


def process_facts(pid):
    """Command line and environment of the running server; only paths and addresses are taken from them."""
    try:
        with open("/proc/{}/cmdline".format(pid), "rb") as stream:
            argv = stream.read().decode("utf-8", "replace").split("\0")
        with open("/proc/{}/environ".format(pid), "rb") as stream:
            environ = dict(item.split("=", 1) for item in stream.read().decode("utf-8", "replace").split("\0") if "=" in item)
        return argv, environ
    except OSError:
        raise Unmeasured("process_not_readable") from None


def option_files(argv, environ, command=run):
    """(files, places) the running server reads options from, following ``!include`` and ``!includedir``."""
    flags = dict(item.split("=", 1) for item in argv if item.startswith("--defaults-") and "=" in item)
    if "--no-defaults" in argv:
        roots = []
    elif "--defaults-file" in flags:
        roots = [flags["--defaults-file"]]
    else:
        found = re.search(r"in the given order:\s*\n(.+)", command(["my_print_defaults", "--help"])[1])
        homes = [environ[name] + "/my.cnf" for name in ("MARIADB_HOME", "MYSQL_HOME") if environ.get(name)]
        roots = (found.group(1) if found else OPTION_FILES).split() + homes
        roots += [flags[name] for name in ("--defaults-extra-file",) if name in flags]
    files, places = [], []

    def visit(path, depth):
        path = os.path.normpath(os.path.join("/", path))
        places.append(path)
        if path in files or depth > INCLUDE_DEPTH or not os.path.isfile(path):
            return
        files.append(path)
        with open(path, "rb") as stream:
            lines = stream.read(BYTES_LIMIT).decode("utf-8", "replace").splitlines()
        for kind, target in (match.groups() for match in map(DIRECTIVE.match, map(str.strip, lines)) if match):
            if kind == "include":
                visit(target, depth + 1)
            elif os.path.isdir(target):
                places.append(os.path.normpath(target))
                for name in sorted(os.listdir(target)):
                    if name.endswith(".cnf"):
                        visit(os.path.join(target, name), depth + 1)
    for root in roots:
        visit(root.replace("~", environ.get("HOME", "~"), 1) if root.startswith("~/") else root, 0)
    return files, places


def options(files, argv):
    """(name, value) of the options in effect in each group and in the command line. In memory only: may hold a secret."""
    lines, group, found = [], "", {}
    for path in files:
        with open(path, "rb") as stream:
            lines += stream.read(BYTES_LIMIT).decode("utf-8", "replace").splitlines()
    for line in lines + ["[]"] + [item[2:] for item in argv if item.startswith("--")]:
        if line.strip().startswith("["):
            group = line.strip()
        name, separator, value = line.partition("=")
        if separator:
            name = name.strip().lower().replace("-", "_")
            found[group, name[6:] if name.startswith("loose_") else name] = value.split("#")[0].strip().strip("'\"")
    return [(name, value) for (_, name), value in found.items()]


def cited_paths(found, base):
    """Files and folders the options name: certificates, keys, temporary and log folders."""
    paths = []
    for name, value in found:
        if name in MARIADB_LOGS:
            paths.append(os.path.dirname(value))
        elif value and name in MARIADB_CITED:
            paths += re.sub(r"^FILE:", "", value).split(":")
    return [os.path.normpath(os.path.join(base, path)) for path in paths]


def source_addresses(found):
    """Fixed addresses the database listens on: the new server has others and it would not start there."""
    tied = []
    for name, item in ((name, part.strip()) for name, value in found if name in LISTENS for part in value.split(",")):
        try:
            address = ipaddress.ip_address(item)
        except ValueError:
            continue  # "*" e nome de host: vale no servidor novo, ou o banco diz ao subir
        if not (address.is_unspecified or address.is_loopback):
            tied.append("{}={}".format(LISTENS[name], item))
    return tied


def open_files(pid):
    targets = set()
    for descriptor in os.listdir("/proc/{}/fd".format(pid)):
        try:
            targets.add(os.readlink("/proc/{}/fd/{}".format(pid, descriptor)))
        except OSError:
            continue
    return targets


def local_access(engine, pid):
    """How to reach the running server from this host: its own socket, also for an instance or a moved one."""
    if engine == "mariadb":
        inodes = open_files(pid)
        with open("/proc/{}/net/unix".format(pid), encoding="utf-8", errors="replace") as table:
            rows = [line.split(None, 7) for line in table.read().splitlines()[1:]]
        paths = sorted(row[7] for row in rows if len(row) == 8 and row[7].startswith("/") and int(row[3], 16) & 0x10000
                       and "socket:[{}]".format(row[6]) in inodes and not os.path.basename(row[7]).startswith("mysqlx"))
        return {"socket": paths[0]} if paths else None
    with open("/proc/{}/cwd/postmaster.pid".format(pid), encoding="utf-8", errors="replace") as stream:
        lines = stream.read().splitlines()
    user = pwd.getpwuid(os.stat("/proc/{}".format(pid)).st_uid).pw_name
    return {"host": lines[4], "port": lines[3], "user": user} if len(lines) > 4 and lines[4].startswith("/") else None


def query(engine, access, command=run):
    """Rows (name, value) of the settings, over the local access of the operating system. Never sends a password."""
    if access is None:
        raise Unmeasured("no_local_socket")
    if engine == "mariadb":
        arguments = ["--protocol=socket", "--socket=" + access["socket"], "--connect-timeout=5", "-N", "-B",
                     "-e", MARIADB_SQL]
        rc, out, err = command(["mariadb"] + arguments)
        if rc == 127:
            rc, out, err = command(["mysql"] + arguments)
    else:
        rc, out, err = command(["runuser", "-u", access["user"], "--", "psql", "-X", "-w", "-A", "-t", "-F", "\t",
                                "-h", access["host"], "-p", access["port"], "-d", "postgres", "-v", "ON_ERROR_STOP=1",
                                "-c", POSTGRESQL_SQL])
    if rc != 0:
        refused = any(marker in err.lower() for marker in ACCESS_REFUSED)
        raise Unmeasured("local_access_refused" if refused else "client_missing" if rc == 127 else "query_failed")
    return [tuple(line.split("\t", 1)) for line in out.splitlines() if "\t" in line]


def resolved_settings(engine, rows, realpath=os.path.realpath):
    """Where the database keeps its state, as real paths."""
    found = {name: "" if value == "NULL" else value for name, value in rows}
    if engine == "postgresql":
        return {name: realpath(found[name]) for name in ("data_directory", "config_file")}
    base = found["datadir"]
    values = {"datadir": realpath(base)}
    values.update({name: realpath(os.path.join(base, found[name])) for name in MARIADB_FOLDERS if name in found})
    values["log_bin"] = "off"
    if found.get("log_bin") in ("ON", "1"):
        folder, name = os.path.split(os.path.join(base, found["log_bin_basename"]))
        values["log_bin"] = os.path.join(realpath(folder), name)
    return values


def process_settings(engine, pid):
    """The same places from the files the process holds open, for a database that refuses the local access."""
    home = os.path.realpath("/proc/{}/cwd".format(pid))
    if engine == "postgresql":
        return {"data_directory": home} if os.path.isfile(root_of(pid) + os.path.join(home, "postmaster.pid")) else {}
    values = {}
    for folder, name in map(os.path.split, open_files(pid)):
        if name == "ibdata1":
            values.update(datadir=home, innodb_data_home_dir=folder)
        elif name == "ib_logfile0":
            values["innodb_log_group_home_dir"] = folder
        elif name.startswith("#ib_redo"):
            values["innodb_log_group_home_dir"] = os.path.dirname(folder)
    return values


def database_settings(engine, pid, command=run):
    """(settings, rows): where the database keeps its state and how to reach it; rows only with local access."""
    # O nome do servidor vai junto: sem nome no arquivo, o binlog usa o do servidor, que muda no novo.
    settings, rows = {"status": "observed", "hostname": os.uname().nodename.split(".")[0]}, []
    try:
        settings["access"] = local_access(engine, pid)
        rows = query(engine, settings["access"], command)
        settings["values"] = resolved_settings(engine, rows, lambda path: real_path(path, root_of(pid)))
    except (Unmeasured, OSError, KeyError) as exc:
        settings.update(values=process_settings(engine, pid), reason=getattr(exc, "reason", "settings_not_readable"))
    if not settings["values"]:
        return {"status": "not_measured", "reason": settings["reason"]}, []
    return settings, rows


def configured_places(engine, rows, found, argv, values):
    """The folders of the state as the configuration writes them, before any link is followed."""
    if rows:
        return [value for name, value in rows if name in CONFIGURED and value.startswith("/")]
    if engine == "postgresql":
        return argv[argv.index("-D") + 1:][:1] if "-D" in argv else [DATABASE_HOME[engine]]
    homes = [value for name, value in found if name == "datadir" and os.path.realpath(value) == values.get("datadir")]
    others = [value for name, value in found if name in CONFIGURED and name != "datadir" and value.startswith("/")]
    return (homes[-1:] or [DATABASE_HOME[engine]]) + others


def state_folders(engine, values, root):
    """Every folder with state of the database, also the ones it reaches by a link inside its data folder."""
    def reached(paths):
        return {place for place in (real_path(path, root) for path in paths) if os.path.exists(root + place)}
    if engine == "postgresql":
        base = values["data_directory"]
        spaces = [path[len(root):] for path in glob.glob(root + os.path.join(base, "pg_tblspc", "*"))]
        return {base} | reached([os.path.join(base, "pg_wal"), os.path.join(base, "pg_xlog")] + spaces)
    folders = {value for name, value in values.items() if name != "log_bin"}
    if values.get("log_bin", "off") != "off":
        folders.add(os.path.dirname(values["log_bin"]))
    base = values.get("datadir")
    entries = [os.path.join(base, name) for name in os.listdir(root + base)] if base else []
    return folders | reached(path for path in entries if os.path.islink(root + path))


def database_ties(engine, pid, packages, command=run):
    """(settings, refused, option files, cited paths, places) of a running database: what holds it to this host."""
    settings, rows = database_settings(engine, pid, command)
    values, (argv, environ), found, read, places = settings.get("values", {}), process_facts(pid), [], [], []
    root = root_of(pid)
    if engine == "mariadb":
        read, places = option_files(argv, environ, command)
        found = options(read, argv)
    links = {link for path in configured_places(engine, rows, found, argv, values) for link in packages.own_links(path)}
    state = state_folders(engine, values, root) if values else set()
    if not rows:  # sem acesso ao banco, a pasta do binlog só aparece na opção
        state |= {os.path.dirname(value) for name, value in found if name == "log_bin" and value.startswith("/")}
    refused = [{"subject": link, "reason": "linked_directory"} for link in links]
    refused += [{"subject": item, "reason": "source_address"} for item in source_addresses(found + rows)]
    refused += [{"subject": path, "reason": "system_disk"} for path in state
                if os.path.isdir(root + path) and on_system_disk(os.stat(root + path))]
    if not os.path.isdir(root):
        raise Unmeasured("process_not_readable")  # o banco terminou no meio: pasta não vista não é pasta em volume
    cited = cited_paths(found, values.get("datadir", DATABASE_HOME[engine]))
    return settings, refused, read, cited + [value for name, value in rows if name in POSTGRESQL_CITED], places


def left_behind(path, packages, exact):
    """A path the database needs and nothing brings to the new server: no package and no data volume."""
    if not os.path.exists(path) or not on_system_disk(os.stat(path)) and not packages.own_links(path):
        return False
    if packages.owner(path) is None:
        return True
    return exact and os.path.isfile(path) and not packages.pristine(path, read_file(os.path.realpath(path))[0])


def measure_unit(unit, packages, spent, command=run):
    engine = engine_of(unit)
    pid, definition, programs, triggers = unit_definition(unit, command)
    if pid == "0":
        raise Unmeasured("unit_not_running")
    files, refused = carried_files(unit, packages, spent)
    settings, tied, read, cited, places = database_ties(engine, pid, packages, command)
    refused += tied
    known = {row["subject"] for row in refused}
    for path, whole in [(path, True) for path in definition + read] + [(path, False) for path in programs + cited]:
        if path not in known and not carries(unit, path) and left_behind(path, packages, whole):
            known.add(path)
            refused.append({"subject": path, "reason": "own_folder" if os.path.isdir(path) else "outside_folders"})
    refused += [{"subject": path, "reason": "removed_default"} for path in packages.removed(places)]
    return {"status": "observed", "engine": engine, "files": files, "settings": settings, "triggered_by": triggers,
            "refused": sorted(refused, key=lambda row: (row["subject"], row["reason"]))}


def measure_settings(unit, command=run):
    engine, pid = engine_of(unit), unit_definition(unit, command)[0]
    if pid == "0":
        raise Unmeasured("unit_not_running")
    return {"status": "observed", "engine": engine, "settings": database_settings(engine, pid, command)[0]}


def collect(units, only_settings=False, geteuid=os.geteuid, clock=time.monotonic, budget=BUDGET_SECONDS, command=run):
    if geteuid() != 0:
        return {"schema_version": SCHEMA, "status": "unavailable", "reason": "not_root"}
    started, packages, spent, result = clock(), Packages(command), {"files": 0, "bytes": 0}, {}
    databases = {unit for unit in units if engine_of(unit) is not None}
    try:
        running, down = (set(), set()) if only_settings else databases_in_use(command)
    except Unmeasured as exc:
        return {"schema_version": SCHEMA, "status": "unavailable", "reason": exc.reason}
    result.update((unit, {"status": "unavailable", "reason": "unit_not_running"}) for unit in down)
    for unit in sorted(databases | running):
        if clock() - started > budget:
            result[unit] = {"status": "unavailable", "reason": "budget_exceeded"}
            continue
        if not UNIT.fullmatch(unit) or ".." in unit:  # o nome vira caminho lido com root
            result[unit] = {"status": "unavailable", "reason": "unit_name_invalid"}
            continue
        try:
            result[unit] = measure_settings(unit, command) if only_settings else measure_unit(unit, packages, spent, command)
        except Unmeasured as exc:
            result[unit] = {"status": "unavailable", "reason": exc.reason}
        except OSError:
            result[unit] = {"status": "unavailable", "reason": "read_failed"}
    return {"schema_version": SCHEMA, "status": "observed", "units": result,
            "not_databases": sorted(set(units) - databases)}


if __name__ == "__main__":
    request = json.load(sys.stdin)
    print(json.dumps(collect(request.get("units") or {}, request.get("only_settings", False)), sort_keys=True))

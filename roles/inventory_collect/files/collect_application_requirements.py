"""Record what each application needs from the OS version it runs on (read-only).

Covers every service, timer and running process whose program does not come from a Red Hat package: file type,
interpreter, required libraries and, when a package owns a file, its vendor and version. It reads unit properties,
/proc metadata, file headers and shell scripts; no program of the server is executed. Command lines, environment
values and script text never leave the host. It runs with the account of the collection: what that account cannot read
is listed under ``unread`` with the reason, and ``complete`` is false. The ELF reader is the one of
collect_rhel_package_usage_v2.py, which arrives on stdin.
"""
import collections
import json
import mmap
import os
import posixpath
import re
import stat
import struct
import sys
import time
import types

SCHEMA = "samurai.application_requirements/v1"
BUDGET_SECONDS = 30.0
MAX_APPLICATIONS = 128
MAX_LIBRARIES = 1024
RPM_BATCH = 64
PROC_LIMIT = 2097152
#: O kernel dá ao processo o nome do arquivo que ele executou, cortado aqui.
NAME_LIMIT = 15
RED_HAT = "Red Hat"
#: Existe em todo host e nenhum pacote tem: na resposta do rpm, separa os donos de um arquivo dos do seguinte.
SEPARATOR = "/proc/version"
EXEC_KEYS = ("ExecCondition", "ExecStartPre", "ExecStart", "ExecStartPost", "ExecReload", "ExecStop", "ExecStopPost")
UNIT_KEYS = EXEC_KEYS + ("Id", "LoadState", "FragmentPath", "DropInPaths", "TriggeredBy", "WorkingDirectory",
                         "RootDirectory", "RootImage", "Environment", "EnvironmentFiles")
EXEC = re.compile(r"\{ path=(.+?) ; argv\[\]=(.*) ; ignore_errors=(?:yes|no) ;", re.S)
VARIABLE = re.compile(r"\$\{(\w+)\}|\$(\w+)")
#: Serviços da Red Hat que rodam o que outros agendam. Nos demais, o script solto é do próprio serviço (extensão do waagent).
LAUNCHERS = re.compile(r"(crond|atd|rc-local|user@.*)\.service$")
#: Ler um arquivo destes pode ter efeito (/proc/kmsg entrega a mensagem uma vez só).
KERNEL_FOLDERS = ("/proc/", "/sys/", "/dev/")
#: O processo terminou entre a listagem e a leitura: esperado, não é falha.
GONE = (FileNotFoundError, ProcessLookupError)

#: Onde um programa foi visto: a unidade, se ela é do cliente, o que a dispara, se roda agora, e o que o processo usa.
Place = collections.namedtuple("Place", "unit own triggers running mapped search")
#: Um processo. ``program`` e ``mapped`` vazios: é de outra conta, e só ela ou o root os abre.
Process = collections.namedtuple("Process", "pid name parent unit words program mapped")


class Unmeasured(Exception):
    """The measurement as a whole did not happen; the message is the reason."""


def elf_loader(data):
    """The loader an ELF names (PT_INTERP), or None: a static program or a library names none."""
    wide, end = data[4:5] == b"\x02", "<" if data[5:6] == b"\x01" else ">"
    table = struct.unpack_from(end + ("Q" if wide else "I"), data, 32 if wide else 28)[0]
    size, count = struct.unpack_from(end + "HH", data, 54 if wide else 42)
    number, offset_at, length_at = ("Q", 8, 32) if wide else ("I", 4, 16)
    for index in range(count):
        entry = table + index * size
        if struct.unpack_from(end + "I", data, entry)[0] == 3:
            start = struct.unpack_from(end + number, data, entry + offset_at)[0]
            length = struct.unpack_from(end + number, data, entry + length_at)[0]
            return data[start:start + length].split(b"\0", 1)[0].decode("utf-8")
    return None


def java_files(words):
    """What a java command line loads: the JAR, or the entries of the class path."""
    for option in ("-jar", "-cp", "-classpath", "--class-path"):
        if option in words[:-1]:
            value = words[words.index(option) + 1]
            parts = [value] if option == "-jar" else value.split(":")
            return [part[:-2] if part.endswith("/*") else part for part in parts if part]
    return []


def library_path(environment):
    return [folder for value in environment.get("LD_LIBRARY_PATH", ()) for folder in value.split(":")
            if folder.startswith("/")]


class Collector(object):
    """One collection: the owner of each file, and each application with the places where it was seen."""

    def __init__(self, probe, clock=time.monotonic, budget=BUDGET_SECONDS):
        self.probe, self.fs = probe, probe.HostFiles()
        self.clock, self.deadline = clock, clock() + budget
        self.scan = probe._SuccessorScan(probe.command, self.fs, self.deadline)
        self.scan.owner = lambda path: None  # os donos saem em lote, por load_owners
        self.java = probe.Interpreter("java", None, None, (), (), "", "", "", (), ())
        self.owner, self.packages = {}, {}
        self.applications, self.library_rows = {}, 0
        self.missed, self.folders = {}, {}  # (programa, motivo) -> unidades; pasta -> nomes que ela tem
        self.still_open = {}  # arquivo apagado que um processo ainda usa -> onde o kernel o mantém aberto

    def in_time(self):
        if self.clock() > self.deadline:
            raise Unmeasured("budget_exceeded")

    def miss(self, program, unit, reason):
        """Record what was not read, so that it never passes for something that is not there."""
        self.missed.setdefault((program, reason), set()).update([unit] if unit else [])

    # ── Files and owners ──

    def final(self, path):
        return self.scan.paths.final(path)

    def load_owners(self, paths):
        """Owner package of each file, with its version and vendor, in one rpm query per batch."""
        pending = [path for path in dict.fromkeys(map(self.final, paths)) if path not in self.owner]
        for start in range(0, len(pending), RPM_BATCH):
            self.in_time()
            batch, answers = pending[start:start + RPM_BATCH], [[]]

            def answer(line):
                if line.startswith("\t"):
                    answers[-1].append(line[1:].split("\t"))
                elif line == "file %s is not owned by any package" % SEPARATOR:
                    answers.append([])
            self.probe.stream_lines(
                ["rpm", "-qf", "--qf", "\t%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n", "--"]
                + [name for path in batch for name in (path, SEPARATOR)], answer)
            if len(answers) != len(batch) + 1:
                raise Unmeasured("rpm_unread")
            for path, owners in zip(batch, answers):
                for name, version, vendor in owners:
                    self.packages[name] = {"version": version, "vendor": vendor}
                names = sorted((not vendor.startswith(RED_HAT), name) for name, _, vendor in owners)
                self.owner[path] = names[0][1] if names else None

    def package(self, path):
        self.load_owners([path])
        return self.owner[self.final(path)]

    def red_hat(self, path):
        package = self.package(path)
        return package is not None and self.packages[package]["vendor"].startswith(RED_HAT)

    def denied(self, path):
        """Whether permissions keep this account from reading a file, or from telling that it exists."""
        try:
            return stat.S_ISREG(os.stat(path).st_mode) and not os.access(path, os.R_OK)
        except PermissionError:
            return True
        except (OSError, ValueError):
            return False

    def head(self, path):
        return self.fs.read_bytes(self.still_open.get(path, path), self.probe.SHEBANG_LIMIT)[0]

    def kind(self, path):
        """``elf``, ``script``, ``other``, or None when the file cannot be read."""
        try:
            head = self.head(path)
        except OSError:
            return None
        return "elf" if head[:4] == b"\x7fELF" else "script" if head[:2] == b"#!" else "other"

    def elf(self, path):
        """Dynamic section and loader of an ELF file; ValueError when the header cannot be read whole."""
        with open(self.still_open.get(path, path), "rb") as handle:
            with mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
                try:
                    return dict(self.probe._elf_dynamic(data), loader=elf_loader(data))
                except struct.error as error:
                    raise ValueError("elf_header_unread") from error

    def which(self, word):
        """The file a command word names, or None."""
        if "/" in word:
            return word if word.startswith("/") and self.fs.is_file(word) else None
        return next((folder + "/" + word for folder in self.probe.STANDARD_BIN_DIRS
                     if self.fs.is_file(folder + "/" + word)), None)

    def language(self, word):
        """The interpreter a command word calls (a shell, java or a language of the v2 reader), or None."""
        name = posixpath.basename(word)
        spec = self.java if name == "java" else self.probe._interpreter_named(name)
        return spec if spec is not None and self.which(word) else None

    # ── What runs ──

    def units(self):
        """Properties of every loaded service, by name."""
        lines = []
        receipt = self.probe.stream_lines(["systemctl", "show", "--no-pager", "--property=" + ",".join(UNIT_KEYS),
                                           "--", "*.service"], lines.append)
        if receipt["rc"] != 0 or receipt["truncated"]:
            raise Unmeasured("units_unread")
        units, unit = {}, []
        for line in lines + [""]:
            key, equal, value = line.partition("=")
            if equal and key in UNIT_KEYS:
                unit.append((key, "=", value))
            elif line and unit:
                key, equal, value = unit.pop()
                unit.append((key, equal, value + "\n" + line))  # comando com quebra de linha
            elif "Id" in dict((key, value) for key, _, value in unit):  # o systemd escreve o Id depois dos Exec*
                values = {key: value for key, _, value in unit}
                if values.get("LoadState") == "loaded":
                    units[values["Id"]] = unit
                unit = []
        return units

    def root_mount(self, pid):
        """(device, folder) that a process sees as ``/``."""
        rows = [line.split(None, 5) for line in self.fs.read("/proc/%s/mountinfo" % pid, PROC_LIMIT)[0].splitlines()]
        return next((row[2:4] for row in reversed(rows) if row[4] == "/"), None)

    def processes(self):
        """Every process that shares the root of this host, except the ones of this collection."""
        identity, root = self.fs.identity(), self.root_mount("self")
        restricted = self.probe._proc_restricted(self.fs, identity)
        for pid in filter(str.isdigit, self.fs.listdir("/proc")):
            self.in_time()
            kind, process = self.probe._process_kind(pid, self.fs, identity)[0], None
            try:
                process = self.process(pid, root) if kind == "user" else None
            except GONE:
                continue
            except OSError:
                kind = "unreadable" if self.probe._process_kind(pid, self.fs, identity)[0] == "user" else "exited"
            restricted = restricted or kind == "unreadable"
            if process is not None:
                yield process
        if restricted:
            self.miss("/proc", None, "process_list_restricted")

    def process(self, pid, root):
        """One process, or None for a container, which brings its own libraries, and for a module of this collection."""
        base = "/proc/%s/" % pid
        name, command, state = (self.fs.read(base + entry, PROC_LIMIT)[0] for entry in ("comm", "cmdline", "stat"))
        words = command.split("\0")[:-1]
        if self.root_mount(pid) != root or any(posixpath.basename(word).startswith("AnsiballZ_") for word in words):
            return None
        program, mapped = self.opened(base)
        return Process(pid, name.rstrip("\n"), state.rsplit(")", 1)[1].split()[1],
                       self.probe._process_unit(pid, self.fs), words, program, mapped)

    def opened(self, base):
        """(executable, files mapped to run) of a process; both None when only another account may open it."""
        try:
            link, mapped = os.readlink(base + "exe"), set()
            executable = self.probe._strip_deleted(link)
            if link != executable:
                self.still_open[executable] = base + "exe"
            with open(base + "maps", encoding="utf-8", errors="surrogateescape") as maps:
                for line in maps:
                    parts = line.rstrip("\n").split(None, 5)
                    if len(parts) == 6 and "x" in parts[1] and parts[5].startswith("/"):
                        path = self.probe._strip_deleted(parts[5])
                        if path != parts[5] and path not in self.still_open:
                            self.still_open[path] = "%smap_files/%s" % (
                                base, "-".join("%x" % int(part, 16) for part in parts[0].split("-")))
                        mapped.add(path)
        except PermissionError:
            return None, None
        return executable, mapped

    def told(self, process, parent, above, commands):
        """The program of a process that only another account may open, or None. The command line names it, unless the
        program rewrote that line or was called without a folder: then the name the kernel gave it is looked for."""
        name, first = process.name, (process.words or [""])[0]
        if first.startswith("/") and (self.fs.is_file(first) or self.denied(first)):
            return first
        if parent is not None and (parent.name == name or name.startswith("(")):
            return above  # cópia do pai: sshd, crond, postgres e os filhos do systemd, como (sd-pam)
        for path in commands:
            if name in [posixpath.basename(known)[:NAME_LIMIT] for known in (path, self.final(path))]:
                return path  # o serviço da própria unidade: nginx, php-fpm
        for folders in ([posixpath.dirname(above)] if above else [], self.probe.STANDARD_BIN_DIRS):
            same = {self.final(path): path for path in (folder + "/" + entry for folder in folders
                                                        for entry in self.names(folder) if entry[:NAME_LIMIT] == name)}
            if same:
                return same.popitem()[1] if len(same) == 1 else None  # dois com o mesmo nome: não se sabe qual
        return None

    def names(self, folder):
        if folder not in self.folders:
            try:
                self.folders[folder] = self.fs.listdir(folder)
            except OSError:
                self.folders[folder] = []
        return self.folders[folder]

    def interpreted(self, words, folder):
        """What the first interpreter among the words runs: (its file, kind, files). The kind is ``program``, ``inline``,
        ``none`` or ``unresolved``: a relative path in a folder that is not known."""
        for index, word in enumerate(words):
            spec = self.language(word)
            if spec is None:
                continue
            if spec is self.java:
                files = java_files(words[index + 1:])
                kind = "program" if files else "inline"
            else:
                kind, program, _ = self.probe._argv_scan(spec, words[index:])
                files = [program] if kind == "program" else []
            files = [posixpath.normpath(posixpath.join(folder, name)) for name in files]
            files = [name for name in files if name.startswith("/")]
            return self.which(word), ("inline" if kind == "ambiguous" else "unresolved" if kind == "program" and not files
                                      else kind), files
        return None, "none", []

    def named(self, text, folder, units=(), shell=False):
        """{program: interpreter} outside Red Hat packages that a command or a shell script names literally."""
        found, closed = {}, set()
        for line in text.splitlines():
            words = self.probe.TOKEN_RE.findall(line)
            interpreter, _, files = self.interpreted(words, folder)
            found.update((name, interpreter) for name in files if self.fs.is_file(name) or self.denied(name))
            for path in (path for word in words for path in self.probe._token_paths(word)):
                if path.startswith(KERNEL_FOLDERS):
                    continue
                if shell and self.denied(path) and (not self.fs.is_file(path) or self.fs.mode(path) & 0o111):
                    closed.add(path)  # pasta fechada não diz se é programa; arquivo diz, pelo modo
                elif self.fs.is_file(path):
                    found.setdefault(path, None)
        self.load_owners(list(found) + sorted(closed))
        for path in closed:
            for unit in ([] if path in found or self.red_hat(path) else units or [None]):
                self.miss(path, unit, "file_unread")
        return {path: interpreter for path, interpreter in found.items()
                if not self.red_hat(path) and (interpreter or self.kind(path) in ("elf", "script"))}

    def add(self, path, place, interpreter=None, inline=False):
        """Record one application file, or one more place where it was seen."""
        path = self.final(path)
        if path not in self.applications and len(self.applications) >= MAX_APPLICATIONS:
            return self.miss(path, place.unit, "over_limit")
        entry = self.applications.setdefault(path, {
            "interpreter": None, "inline": inline, "cut": False, "units": set(), "own_units": set(),
            "triggered_by": set(), "running": False, "search": [], "mapped": set(), "closed": False})
        entry["interpreter"] = entry["interpreter"] or interpreter
        entry["units"].update([place.unit] if place.unit else [])
        entry["own_units"].update([place.unit] if place.own else [])
        entry["triggered_by"].update(place.triggers)
        entry["running"] = entry["running"] or place.running
        entry["search"] += [folder for folder in place.search if folder not in entry["search"]]
        entry["mapped"].update(place.mapped or ())
        entry["closed"] = entry["closed"] or place.mapped is None

    def environment(self, name, unit):
        """Variables of a service. A file of them that this account cannot read is recorded, and the others still count."""
        rows = []
        for key, equal, value in unit:
            path = value.strip().split(" (", 1)[0]
            if key == "EnvironmentFiles" and self.denied(path):
                self.miss(path, name, "environment_unread")
            else:
                rows.append((key, equal, value))
        return self.scan.unit_env(rows) or {}

    def working_folder(self, unit):
        return dict((key, value) for key, _, value in unit).get("WorkingDirectory", "").lstrip("!") or "/"

    def from_unit(self, name, unit, own):
        """Record what the commands of a service run. Code on the command line is recorded under the unit file."""
        values = {key: value for key, _, value in unit}
        if values.get("RootDirectory") or values.get("RootImage"):
            return  # outra raiz: leva as próprias bibliotecas, como o contêiner
        environment, folder = self.environment(name, unit), self.working_folder(unit)
        place = Place(name, own, values.get("TriggeredBy", "").split(), False, (), library_path(environment))
        for path, line in self.commands(unit):
            line = VARIABLE.sub(lambda name: "".join(environment.get(name.group(1) or name.group(2), ())), line)
            words = [path] + line.split()[1:]
            interpreter, kind, files = self.interpreted(words, folder)
            for program in files[:1] if kind == "program" else []:
                if not self.red_hat(program):
                    self.add(program, place, interpreter)
            if kind in ("inline", "unresolved"):
                self.add(values["FragmentPath"], place, interpreter, inline=True)
            if not self.red_hat(path) and (kind == "none" or self.which(path) != interpreter):
                self.add(path, place)
            for program, interpreter in self.named(" ".join(words[1:]), folder, [name],
                                                   self.language(path) is self.probe.SHELL).items():
                self.add(program, place, interpreter)

    def from_process(self, process, units, own):
        """Record what a running process executes, or the foreign libraries a Red Hat program loaded."""
        unit, program, mapped = process.unit, process.program, process.mapped
        try:
            folder = os.readlink("/proc/%s/cwd" % process.pid)
            variables = self.fs.read("/proc/%s/environ" % process.pid, PROC_LIMIT)[0].split("\0")
        except OSError:
            folder, variables = "", []
        search = library_path({"LD_LIBRARY_PATH": [item.partition("=")[2] for item in variables
                                                   if item.startswith("LD_LIBRARY_PATH=")]})
        place = Place(unit, unit in own, (), True, mapped, search)
        words = [program] + process.words[1:] if self.language(program) else []
        interpreter, kind, files = self.interpreted(words, folder)
        if kind == "unresolved" and unit in units:  # a pasta do processo é fechada: vale a da unidade, se o arquivo está lá
            known = [name for name in self.interpreted(words, self.working_folder(units[unit]))[2] if self.fs.is_file(name)]
            kind, files = ("program", known) if known else (kind, files)
        shell = interpreter is not None and self.language(interpreter) is self.probe.SHELL
        if unit in own or unit not in units or LAUNCHERS.match(unit):
            script = next((name for name in files if not self.red_hat(name)), None)
            if script is not None:
                return self.add(script, place, interpreter)
            if kind == "inline" and not shell and unit in own:
                definition = next(value for key, _, value in units[unit] if key == "FragmentPath")
                return self.add(definition, place, interpreter, inline=True)
            if kind == "unresolved" or kind == "inline" and not shell:
                return self.miss(process.name, unit, "process_unread")
        if not self.red_hat(program):
            return self.add(program, place)
        if mapped is None and not shell:
            self.miss(self.final(program), unit, "loaded_files_unread")
        for path in sorted(mapped or ()):
            if not self.red_hat(path) and self.kind(path) == "elf":
                self.add(path, place._replace(mapped=()))

    def commands(self, unit):
        """(program, command line) of each command of a service."""
        return [match.groups() for match in (EXEC.match(value) for key, _, value in unit if key in EXEC_KEYS) if match]

    def gather(self):
        """Fill ``applications`` with what services, timers and running processes execute."""
        units, running, programs = self.units(), {process.pid: process for process in self.processes()}, {}

        def program(pid):
            """The program of a process, opened or told, or None."""
            if pid in running and pid not in programs:
                process, programs[pid] = running[pid], None  # pid reaproveitado durante a leitura não vira volta sem fim
                programs[pid] = process.program or self.told(
                    process, running.get(process.parent), program(process.parent),
                    [path for path, _ in self.commands(units.get(process.unit, ()))])
            return programs.get(pid)
        definitions = {name: [path for key, _, value in unit if key in ("FragmentPath", "DropInPaths")
                              for path in value.split()] for name, unit in units.items()}
        self.load_owners([path for paths in definitions.values() for path in paths]
                         + [path for path in map(program, running) if path]
                         + [path for process in running.values() for path in sorted(process.mapped or ())])
        own = {name for name, paths in definitions.items() if paths and not self.red_hat(paths[0])}
        for name in sorted(units):
            self.in_time()
            if not all(map(self.red_hat, definitions[name])):
                self.from_unit(name, units[name], name in own)
        own.update(*(entry["units"] for entry in self.applications.values()))
        for pid, process in running.items():
            self.in_time()
            if program(pid) is None:
                self.miss(process.name, process.unit, "process_unread")
            else:
                self.from_process(process._replace(program=program(pid)), units, own)
        pending = list(self.applications)
        while pending:
            self.in_time()
            known = set(self.applications)
            for path in pending:
                self.follow_script(path, self.applications[path])
            pending = [path for path in self.applications if path not in known]
        for path, reason in [key for key in self.missed if key[0] in self.applications and key[1] == "file_unread"]:
            self.applications[path]["units"].update(self.missed.pop((path, reason)))  # a linha do programa já diz

    def follow_script(self, path, entry):
        """Give a script the interpreter of its first line, and record the programs a shell script names."""
        if entry["interpreter"] is None and self.kind(path) == "script":
            words = self.head(path)[2:].split(b"\n", 1)[0].decode("utf-8", "replace").split()
            if words and posixpath.basename(words[0]) == "env":
                words = [word for word in words[1:] if not word.startswith("-") and "=" not in word]
            entry["interpreter"] = self.which(words[0]) or words[0] if words else None
        if (entry["interpreter"] and not entry["inline"] and self.kind(path)
                and self.language(entry["interpreter"]) is self.probe.SHELL):
            text, entry["cut"] = self.fs.read(self.still_open.get(path, path), self.probe.FILE_LIMIT)
            units = sorted(entry["units"])
            for program, interpreter in self.named(self.probe._script_text(text), "", units, True).items():
                for unit in units or [None]:
                    self.add(program, Place(unit, unit in entry["own_units"], entry["triggered_by"], False, (),
                                            entry["search"]), interpreter)

    # ── What each application needs ──

    def resolve(self, soname, path, elf, entry, opened):
        """The file the loader gives for a library name: the one a running process maps, else the static search."""
        for folder in sorted({posixpath.dirname(name) for name in entry["mapped"]}):
            if self.final(folder + "/" + soname) in entry["mapped"]:
                return {"path": self.final(folder + "/" + soname)}
        hit = self.scan.needed(soname, path, dict(elf, search=entry["search"] + elf["search"]))
        if hit["path"] is None:
            hit = self.scan.needed(soname, path, dict(elf, search=sorted(set(map(posixpath.dirname, opened)))))
        if hit["path"] is None:
            origin = posixpath.dirname(path)
            searched = [part.replace("${ORIGIN}", origin).replace("$ORIGIN", origin) for part in elf["search"]]
            if any(self.denied(posixpath.join(folder, soname))
                   for folder in entry["search"] + searched + (self.scan.loader_dirs() or [])):
                return {"path": None, "reason": "file_unread"}
        return hit

    def libraries(self, level, entry, row):
        """Fill the row with the libraries the files need, in breadth: one that is not from Red Hat is opened too."""
        rows, opened = {}, []
        while level:
            self.in_time()
            reached = []
            for path in level:
                opened.append(path)
                try:
                    elf = self.elf(path)
                except (OSError, ValueError) as error:
                    row["unread"].append({"path": path, "reason": "file_unread" if isinstance(error, OSError)
                                          else str(error)})
                    continue
                row["bits"] = row["bits"] or 32 * elf["class"]
                if path == row["path"] and elf["loader"]:
                    row["interpreter"] = {"path": elf["loader"], "package": self.package(elf["loader"])}
                for soname in elf["needed"]:
                    if soname in rows:
                        continue
                    if self.library_rows >= MAX_LIBRARIES:
                        row["unread"].append({"path": path, "reason": "over_limit"})
                        break
                    self.library_rows += 1
                    hit = self.resolve(soname, path, elf, entry, opened)
                    rows[soname] = {"soname": soname, "path": hit["path"], "needed_by": path}
                    if hit["path"] is None:
                        rows[soname]["reason"] = hit.get("reason", "not_found")
                    else:
                        reached.append(hit["path"])
            self.load_owners(reached)
            level = [path for path in dict.fromkeys(reached) if path not in opened and not self.red_hat(path)]
        row["libraries"] = [dict(rows[soname], package=self.package(rows[soname]["path"])
                                 if rows[soname]["path"] else None) for soname in sorted(rows)]

    def unopened(self, path):
        """The ``unread`` line of a file that could not be opened."""
        return {"path": path, "reason": "file_unread" if self.denied(path) or self.fs.is_file(path) else "file_absent"}

    def describe(self, path, entry):
        """The contract row of one application."""
        kind, interpreter, spec, files = self.kind(path), entry["interpreter"], None, []
        units = sorted(entry["own_units"])
        row = {"name": units[0][:-len(".service")] if units else self.package(path) or posixpath.basename(path),
               "path": path, "kind": kind or "other", "bits": None, "package": self.package(path),
               "units": sorted(entry["units"]), "triggered_by": sorted(entry["triggered_by"]),
               "running": entry["running"], "interpreter": None, "unread": []}
        if kind is None:
            row["unread"].append(self.unopened(path))
        elif entry["cut"]:
            row["unread"].append({"path": path, "reason": "script_over_limit"})
        if interpreter is not None:
            spec, final = self.language(interpreter), self.final(interpreter)
            row["kind"] = "inline" if entry["inline"] else "java" if spec is self.java else "script"
            row["interpreter"] = {"path": final, "package": self.package(final),
                                  "language": spec.language if spec else None}
            files = [final] if not self.red_hat(final) and self.kind(final) == "elf" else []
            row["unread"] += [] if self.kind(final) else [self.unopened(final)]
        elif kind == "elf":
            files = [path]
        files += [name for name in sorted(entry["mapped"])
                  if name not in files and not self.red_hat(name) and self.kind(name) in ("elf", None)]
        self.libraries(files, entry, row)
        if entry["closed"] and row["interpreter"] and spec is not self.probe.SHELL:
            row["unread"].append({"path": path, "reason": "loaded_files_unread"})  # programa estático e shell não carregam
        return row

    def result(self):
        self.gather()
        rows = [self.describe(path, entry) for path, entry in sorted(self.applications.items())]
        used = {row["package"] for row in rows} | {row["interpreter"]["package"] for row in rows if row["interpreter"]}
        used |= {library["package"] for row in rows for library in row["libraries"]}
        unread = [{"program": program, "units": sorted(units), "reason": reason}
                  for (program, reason), units in sorted(self.missed.items())]
        return {"schema_version": SCHEMA, "status": "observed", "applications": rows, "unread": unread[:MAX_APPLICATIONS],
                "complete": not unread and not any(row["unread"] for row in rows),
                "packages": {name: self.packages[name] for name in sorted(used - {None})}}


def collect(request):
    probe = types.ModuleType("collect_rhel_package_usage_v2")
    exec(compile(request["probe"], probe.__name__ + ".py", "exec"), probe.__dict__)
    try:
        return Collector(probe).result()
    except Unmeasured as error:
        return {"schema_version": SCHEMA, "status": "unavailable", "reason": str(error)}


if __name__ == "__main__":
    document = json.dumps(collect(json.load(sys.stdin)), ensure_ascii=False)
    # Nome de arquivo fora do UTF-8 não pode impedir a gravação do inventário.
    print(json.dumps(json.loads(document.encode("utf-8", "replace").decode("utf-8")), sort_keys=True))

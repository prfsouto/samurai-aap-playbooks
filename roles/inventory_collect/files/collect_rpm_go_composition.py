"""Read installed RPM file digests and modern Go ELF build metadata, without running payloads."""

import datetime
import hashlib
import json
import os
import re
import resource
import stat
import struct
import subprocess
import sys

SCHEMA = "samurai.rpm_go_composition_observation/v1"
MAX_PACKAGES = 16
MAX_FILES = 1024
MAX_BYTES = 256 * 1024 * 1024
MAX_QUERY_BYTES = 512 * 1024
MAGIC = b"\xff Go buildinf:"
# A Go release, then whatever the toolchain appended (experiments, distributor build),
# kept as printed: the reader records the literal, it does not interpret the suffix.
GO_VERSION = re.compile(
    rb"go[1-9][0-9]*\.[0-9]+(?:\.[0-9]+|(?:rc|beta)[1-9][0-9]*)?"
    rb"(?:[ -][\x21-\x7e](?:[\x20-\x7e]{0,96}[\x21-\x7e])?)?"
)
# RPMFILE_STATE_NOTINSTALLED, _NETSHARED and _WRONGCOLOR: RPM did not place these bytes.
NOT_PLACED = {"2", "3", "4"}
DIGEST = re.compile(r"[0-9a-f]{64}")
PACKAGE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9+._-]{0,127}")
SIGNER = re.compile(r" Key ID ([0-9a-fA-F]{16})$")
FORMAT = (
    "P\t%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t"
    "%{SHA256HEADER}\t%{RSAHEADER:pgpsig}\t%{FILEDIGESTALGO}\n"
    "[F\t%{FILENAMES}\t%{FILEMODES:octal}\t%{FILEFLAGS}\t%{FILEDIGESTS}\t%{FILESTATES}\n]"
)


class Unmeasured(ValueError):
    pass


def read_at(stream, offset, length):
    stream.seek(offset)
    value = stream.read(length)
    if len(value) != length:
        raise Unmeasured("elf_truncated")
    return value


def go_version(stream, size, ident):
    """Accept named, allocated inline buildinfo; older or stripped headers stay unmeasured."""
    if ident[4:7] != b"\x02\x01\x01":
        raise Unmeasured("elf_format_unsupported")
    header = read_at(stream, 16, 48)
    kind, machine = struct.unpack_from("<HH", header)
    if kind not in (2, 3):
        return None
    if machine != 62:
        raise Unmeasured("elf_architecture_mismatch")
    (table,) = struct.unpack_from("<Q", header, 24)
    width, count, strings = struct.unpack_from("<HHH", header, 42)
    if width != 64 or not 0 < strings < count <= 4096 or table + width * count > size:
        raise Unmeasured("elf_sections_unavailable")
    sections = read_at(stream, table, width * count)
    offset, length = struct.unpack_from("<QQ", sections, strings * width + 24)
    if not 0 < length <= 128 * 1024 or offset + length > size:
        raise Unmeasured("elf_sections_unavailable")
    names = read_at(stream, offset, length)
    go_marker = False
    versions = []
    for pos in range(0, len(sections), width):
        name_at, section_type, flags, address, offset, length = struct.unpack_from(
            "<IIQQQQ", sections, pos
        )
        if name_at >= len(names):
            raise Unmeasured("elf_sections_unavailable")
        if names.startswith(b".note.go.buildid\0", name_at) or names.startswith(
            b".gopclntab\0", name_at
        ):
            go_marker = True
        if not names.startswith(b".go.buildinfo\0", name_at):
            continue
        if (
            section_type != 1
            or not flags & 2
            or address % 16
            or length < 34
            or offset + length > size
        ):
            raise Unmeasured("go_buildinfo_invalid")
        data = read_at(stream, offset, min(length, 33 + 127))
        if not data.startswith(MAGIC) or data[14:16] != b"\x08\x02":
            raise Unmeasured("go_buildinfo_unsupported")
        # A valid Go release string is shorter than one byte of varint length.
        n = data[32]
        version = data[33 : 33 + n]
        if len(version) != n or not GO_VERSION.fullmatch(version):
            raise Unmeasured("go_version_invalid")
        versions.append(version.decode("ascii"))
    if len(versions) > 1 or (go_marker and not versions):
        raise Unmeasured("go_buildinfo_ambiguous_or_absent")
    return versions[0] if versions else None


def open_regular(path):
    parts = path.split("/")
    if not path.startswith("/") or any(part in ("", ".", "..") for part in parts[1:]):
        raise Unmeasured("rpm_file_path_invalid")
    flags = os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
    directory = os.open("/", flags)
    try:
        for part in parts[1:-1]:
            parent = os.open(part, flags, dir_fd=directory)
            os.close(directory)
            directory = parent
        fd = os.open(
            parts[-1], os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory
        )
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise Unmeasured("rpm_file_not_regular")
            # Reopen the pinned inode, not the untrusted pathname after checking its type.
            return os.fdopen(
                os.open(
                    f"/proc/self/fd/{fd}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
                ),
                "rb",
            )
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def absent(path, expected):
    """RPM recorded this file as not placed; its path must hold nothing."""
    try:
        os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return {"path": path, "rpm_file_sha256": expected, "size": 0, "kind": "not_installed"}
    raise Unmeasured("rpm_file_state_conflict")


def inspect(path, expected, budget):
    with open_regular(path) as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise Unmeasured("rpm_file_not_regular")
        if before.st_size > budget:
            raise Unmeasured("rpm_composition_byte_limit")
        ident = stream.read(min(16, before.st_size))
        digest = hashlib.sha256(ident)
        remaining = before.st_size - len(ident)
        while remaining:
            chunk = stream.read(min(remaining, 1024 * 1024))
            if not chunk:
                raise Unmeasured("rpm_file_changed")
            digest.update(chunk)
            remaining -= len(chunk)
        actual = digest.hexdigest()
        if actual != expected:
            raise Unmeasured("rpm_payload_digest_differs")
        is_elf = ident.startswith(b"\x7fELF")
        version = go_version(stream, before.st_size, ident) if is_elf else None
        after = os.fstat(stream.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise Unmeasured("rpm_file_changed")
        row = {
            "path": path,
            "sha256": actual,
            "rpm_file_sha256": expected,
            "size": before.st_size,
            "kind": "go_elf"
            if version
            else "elf_buildinfo_not_observed"
            if is_elf
            else "other",
        }
        if version:
            row["go_version"] = version
        return row


def query(names):
    with subprocess.Popen(
        [
            "/usr/bin/timeout",
            "-k",
            "1",
            "5",
            "/usr/bin/rpm",
            "-q",
            "--qf",
            FORMAT,
            "--",
            *names,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    ) as rpm:
        assert rpm.stdout is not None
        output = rpm.stdout.read(MAX_QUERY_BYTES + 1)
        if len(output) > MAX_QUERY_BYTES:
            rpm.kill()
            raise Unmeasured("rpm_composition_query_limit")
        if rpm.wait() != 0:
            raise Unmeasured("rpm_composition_query_failed")
    return output.decode("utf-8")


def inventory(output):
    packages = {}
    files = None
    for line in output.splitlines():
        kind, *fields = line.split("\t")
        if kind == "P" and len(fields) == 9:
            (
                name,
                epoch,
                version,
                release,
                arch,
                source,
                header_sha,
                signer,
                digest_algorithm,
            ) = fields
            key = (name, f"{epoch}:{version}-{release}", arch)
            match = SIGNER.search(signer)
            if (
                key in packages
                or digest_algorithm != "8"
                or not DIGEST.fullmatch(header_sha)
                or not match
                or not source.endswith(".src.rpm")
            ):
                raise Unmeasured("rpm_header_or_signer_unavailable")
            package = {
                "nevra": list(key),
                "source_rpm": source,
                "header_sha256": header_sha,
                "header_key_id": match[1].lower(),
            }
            files = package["files"] = {}
            packages[key] = package
        elif kind == "F" and len(fields) == 5 and files is not None:
            path, mode, flags, digest, state = fields
            if (
                not stat.S_ISREG(int(mode, 8)) or int(flags) & 64
            ):  # RPMFILE_GHOST has no packaged bytes.
                continue
            if (
                path in files
                or not DIGEST.fullmatch(digest)
                or state not in NOT_PLACED | {"0", "1"}
            ):
                raise Unmeasured("rpm_file_manifest_invalid")
            files[path] = digest, state in NOT_PLACED
        else:
            raise Unmeasured("rpm_file_manifest_invalid")
    return packages


def collect(request):
    rows = request["packages"]
    names = sorted({row[0] for row in rows})
    if not 0 < len(rows) <= MAX_PACKAGES or not all(
        PACKAGE.fullmatch(n) for n in names
    ):
        raise Unmeasured("rpm_composition_scope_invalid")
    packages = inventory(query(names))
    if set(packages) != {tuple(row) for row in rows}:
        raise Unmeasured("rpm_composition_identity_differs")
    if sum(len(package["files"]) for package in packages.values()) > MAX_FILES:
        raise Unmeasured("rpm_composition_file_limit")
    budget = MAX_BYTES
    for package in packages.values():
        manifest = sorted((path, digest) for path, (digest, _) in package["files"].items())
        package["file_count"] = len(manifest)
        package["file_manifest_sha256"] = hashlib.sha256(
            json.dumps(manifest, separators=(",", ":"), ensure_ascii=True).encode()
        ).hexdigest()
        observed = []
        for path, expected in manifest:
            if package["files"][path][1]:
                observed.append(absent(path, expected))
                continue
            row = inspect(path, expected, budget)
            budget -= int(row["size"])
            observed.append(row)
        package["files"] = observed
    return [packages[key] for key in sorted(packages)]


if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_AS, (160 * 1024 * 1024, 160 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CPU, (6, 7))
    request = json.loads(sys.stdin.read(32 * 1024))
    result = {"schema": SCHEMA, "binding": request["binding"]}
    try:
        result.update(state="measured", packages=collect(request))
    except Unmeasured as exc:
        result.update(state="unmeasured", reason=str(exc))
    except (OSError, UnicodeError, ValueError):
        result.update(state="unmeasured", reason="rpm_composition_read_unavailable")
    result["observed_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    print(json.dumps(result, separators=(",", ":"), sort_keys=True))

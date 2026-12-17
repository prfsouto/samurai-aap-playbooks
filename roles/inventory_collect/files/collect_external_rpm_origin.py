"""Read evidence from the installed RPMDB without executing any package content."""

import base64
import hashlib
import json
import os
import re
import resource
import subprocess
import sys

SCHEMA = "samurai.external_rpm_origin/v1"
MAX_QUERY = 512 * 1024
MAX_PACKAGES = 16
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9+._-]{0,127}")
SHA = re.compile(r"[0-9a-f]{64}")
FORMAT = (
    "P\t%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SHA256HEADER}\t"
    "%{HEADERIMMUTABLE:base64}\t%{RSAHEADER:base64}\t%{PAYLOADDIGEST}\t%{PAYLOADDIGESTALGO}\x1e"
    "[Fls\t%{FILENAMES}\x1e]"
    "[Prv\t%{PROVIDENAME}\t%{PROVIDEFLAGS:depflags}\t%{PROVIDEVERSION}\x1e]"
    "[Req\t%{REQUIRENAME}\t%{REQUIREFLAGS:depflags}\t%{REQUIREVERSION}\x1e]"
)


def query(arguments):
    with subprocess.Popen(
        ["/usr/bin/rpm", *arguments],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={**os.environ, "LC_ALL": "C"},
    ) as command:
        assert command.stdout is not None
        data = command.stdout.read(MAX_QUERY + 1)
        if len(data) > MAX_QUERY:
            command.kill()
            raise ValueError("rpm_origin_query_limit")
        if command.wait() != 0:
            raise ValueError("rpm_origin_query_failed")
    return data.decode("utf-8")


def _blob_sha(value):
    blob = base64.b64decode(value.replace("\n", ""), validate=True)
    if not blob:
        raise ValueError("rpm_origin_signature_missing")
    return hashlib.sha256(blob).hexdigest()


def inventory(raw, names):
    packages = {}
    current = None
    for line in raw.removesuffix("\x1e").split("\x1e"):
        kind, *fields = line.split("\t")
        if kind == "P" and len(fields) == 10:
            (
                name,
                epoch,
                version,
                release,
                arch,
                header,
                immutable,
                signature,
                payload,
                algorithm,
            ) = fields
            if (
                name not in names
                or name in packages
                or arch != "x86_64"
                or not epoch.isdecimal()
                or not version
                or not release
                or algorithm != "8"
                or not SHA.fullmatch(header)
                or not SHA.fullmatch(payload)
            ):
                raise ValueError("rpm_origin_header_invalid")
            current = {
                "identity": [
                    name,
                    f"{epoch}:{version}-{release}"
                    if epoch != "0"
                    else f"{version}-{release}",
                    arch,
                ],
                "header_sha256": header,
                "immutable_sha256": _blob_sha(immutable),
                "signature_sha256": _blob_sha(signature),
                "payload_sha256": payload,
                "declarations": [],
            }
            packages[name] = current
        elif (
            current is not None
            and kind == "Fls"
            and len(fields) == 1
            and fields[0].startswith("/")
        ):
            current["declarations"].append((kind, fields[0]))
        elif (
            current is not None
            and kind in {"Req", "Prv"}
            and len(fields) == 3
            and fields[0]
        ):
            name, operator, version = fields
            if operator not in {"", "<", "<=", "=", ">=", ">"} or bool(
                operator
            ) != bool(version):
                raise ValueError("rpm_origin_dependency_invalid")
            current["declarations"].append(
                (kind, f"{name} {operator} {version}" if operator else name)
            )
        else:
            raise ValueError("rpm_origin_query_invalid")
    if set(packages) != set(names):
        raise ValueError("rpm_origin_packages_missing")
    for package in packages.values():
        package["declarations"] = sorted(set(package["declarations"]))
    return [packages[name] for name in sorted(packages)]


def observe(binding):
    names = binding["packages"]
    if (
        not isinstance(names, list)
        or not 1 <= len(names) <= MAX_PACKAGES
        or not all(isinstance(name, str) and NAME.fullmatch(name) for name in names)
        or names != sorted(set(names))
    ):
        raise ValueError("rpm_origin_names_invalid")
    return {
        "schema": SCHEMA,
        "binding": binding,
        "packages": inventory(query(["-q", "--qf", FORMAT, "--", *names]), names),
    }


if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_AS, (160 * 1024 * 1024, 160 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CPU, (6, 7))
    try:
        print(
            json.dumps(
                observe(json.load(sys.stdin)), sort_keys=True, separators=(",", ":")
            )
        )
    except (OSError, ValueError, TypeError, KeyError):
        sys.exit(1)

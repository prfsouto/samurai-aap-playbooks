"""Validate the controller's Windows Update certificate bindings before remote tasks."""

import re
from collections.abc import Mapping

# A SHA-256 digest leaves two zero padding bits in the final base64 character.
_PIN = re.compile(r"SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]")
_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}")
_FORBIDDEN = re.compile(
    r"ansible_(?:become.*|sudo.*|su_.*|ssh_.*|scp_.*|sftp_.*|user|password|pass|private_key_file|"
    r".*interpreter|shell_executable|executable|remote_tmp|remote_user|pipelining|timeout|paramiko_.*|"
    r"libssh_.*|psrp_.*|persistent_.*|connection_.*|httpapi_.*|network_.*|module_compression|async_dir|"
    r"winrm_(?!transport$|server_cert_validation$).*|samurai_winrm_(?!fingerprint$).*)"
    r"|wu_.*|svc_.*|samurai_target_hosts|samurai_shield_result|all_host_summaries|host_summary|execution_status"
)


def valid_targets(names, pins):
    if not isinstance(names, str) or not isinstance(pins, Mapping):
        return False
    hosts = names.replace(",", " ").split()
    return bool(hosts and len(hosts) == len({host.casefold() for host in hosts})
                and set(hosts) == set(pins)
                and all(_HOST.fullmatch(host) and isinstance(pin, str) and _PIN.fullmatch(pin)
                        for host, pin in pins.items()))


def valid_inventory(pins, group, hostvars):
    if set(group) != set(pins):
        return False
    for host, pin in pins.items():
        effective = hostvars[host]
        if (any(_FORBIDDEN.fullmatch(key) for key in effective)
                or effective.get("ansible_facts")
                or effective.get("ansible_host", host) != host
                or effective.get("ansible_connection") != "samurai_winrm"
                or effective.get("ansible_shell_type") != "powershell"
                or str(effective.get("ansible_port")) != "5986"
                or effective.get("ansible_winrm_transport") != "ntlm"
                or effective.get("ansible_winrm_server_cert_validation") != "validate"
                or effective.get("ansible_samurai_winrm_fingerprint") != pin):
            return False
    return True


class FilterModule:
    def filters(self):
        return {"samurai_wu_tls_targets": valid_targets, "samurai_wu_tls_inventory": valid_inventory}

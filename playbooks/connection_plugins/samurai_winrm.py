"""Ansible inventory connection bound to the operator-enrolled WinRM leaf."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
import ssl

import requests
from ansible.errors import AnsibleConnectionFailure
from ansible.plugins.connection.winrm import Connection as WinRMConnection

DOCUMENTATION = """
name: samurai_winrm
short_description: Collect inventory over WinRM HTTPS with a pinned certificate
description: Uses the Windows machine credential only on the enrolled HTTPS endpoint.
options:
  remote_addr:
    description: Inventory target.
    vars: [{name: inventory_hostname}, {name: ansible_host}]
  remote_user:
    description: Account from the Machine credential.
    vars: [{name: ansible_user}]
    keyword: [{name: remote_user}]
  remote_password:
    description: Password supplied by the controller.
    vars: [{name: ansible_password}]
    aliases: [password]
  port:
    description: WinRM HTTPS port.
    type: integer
    vars: [{name: ansible_port}]
    keyword: [{name: port}]
  transport:
    description: WinRM authentication method.
    vars: [{name: ansible_winrm_transport}]
  server_cert_validation:
    description: Required TLS verification mode.
    vars: [{name: ansible_winrm_server_cert_validation}]
  fingerprint:
    description: Enrolled SHA256 fingerprint of the server certificate.
    vars: [{name: ansible_samurai_winrm_fingerprint}]
"""


class _PinnedHTTPS(requests.adapters.HTTPAdapter):
    def __init__(self, endpoint, pem, digest):
        self._endpoint = endpoint
        self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self._context.minimum_version = ssl.TLSVersion.TLSv1_2
        self._context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        self._context.load_verify_locations(cadata=pem)
        self._digest = digest
        super().__init__(max_retries=0)

    def init_poolmanager(self, connections, maxsize, block=False, **kwargs):
        # urllib3 checks the enrolled leaf on every new socket, including NTLM retries.
        super().init_poolmanager(
            connections, maxsize, block=block, ssl_context=self._context,
            assert_fingerprint=self._digest, **kwargs,
        )

    def send(self, request, **kwargs):
        if request.url != self._endpoint or kwargs.get("proxies") or kwargs.get("verify") is not True:
            raise AnsibleConnectionFailure("Unexpected WinRM connection settings")
        response = super().send(request, **kwargs)
        if 300 <= response.status_code < 400:
            response.close()
            raise AnsibleConnectionFailure("WinRM redirect refused")
        return response


def _protocol(endpoint, username, password, pem, digest):
    from requests_ntlm import HttpNtlmAuth
    from winrm.protocol import Protocol
    from winrm.transport import Transport

    class PinnedTransport(Transport):
        def build_session(self):
            if self.session is None:
                session = requests.Session()
                session.trust_env = False
                session.adapters.clear()
                session.mount("https://", _PinnedHTTPS(endpoint, pem, digest))
                session.headers.update(self.default_headers)
                session.auth = HttpNtlmAuth(self.username, self.password, send_cbt=True)
                self.session = session
            return self.session

    options = dict(endpoint=endpoint, username=username, password=password,
                   server_cert_validation="validate", proxy=None, send_cbt=True)
    protocol = Protocol(transport="ntlm", **options)
    protocol.transport = PinnedTransport(
        auth_method="ntlm", read_timeout_sec=protocol.read_timeout_sec, **options,
    )
    return protocol


class Connection(WinRMConnection):
    transport = "samurai_winrm"
    allow_extras = False

    def _build_winrm_kwargs(self):
        self._winrm_host = self.get_option("remote_addr") or ""
        self._winrm_user = self.get_option("remote_user")
        self._winrm_pass = self.get_option("remote_password")
        self._fingerprint = self.get_option("fingerprint") or ""
        if (
            not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}", self._winrm_host)
            or self.get_option("port") != 5986
            or self.get_option("transport") != "ntlm"
            or self.get_option("server_cert_validation") != "validate"
            or not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", self._fingerprint)
            or not self._winrm_user or not self._winrm_pass
        ):
            raise AnsibleConnectionFailure("Invalid WinRM inventory connection")

    def _winrm_connect(self):
        protocol = None
        try:
            host = self._winrm_host
            address = f"[{ipaddress.IPv6Address(host)}]" if ":" in host else host.lower()
            pem = ssl.get_server_certificate((host, 5986), timeout=10)
            digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).digest()
            if "SHA256:" + base64.b64encode(digest).decode().rstrip("=") != self._fingerprint:
                raise AnsibleConnectionFailure("WinRM certificate does not match the registered fingerprint")
            protocol = _protocol(
                f"https://{address}:5986/wsman", self._winrm_user, self._winrm_pass, pem, digest.hex(),
            )
            shell_id = protocol.open_shell(codepage=65001)
            if protocol.transport.session.auth.session_security is None:
                raise AnsibleConnectionFailure("WinRM did not authenticate the Machine credential")
            self.shell_id = shell_id
            return protocol
        except AnsibleConnectionFailure:
            raise
        except Exception:
            # Library errors can contain authentication material or an untrusted server response.
            raise AnsibleConnectionFailure("WinRM TLS or authentication failed") from None
        finally:
            if protocol and not self.shell_id:
                protocol.transport.close_session()

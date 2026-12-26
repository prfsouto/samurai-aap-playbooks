"""The inventory connection must pin the actual HTTPS socket before sending NTLM."""

from __future__ import annotations

import base64
import io
import socket
import ssl
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from tempfile import NamedTemporaryFile

import pytest
import requests
import urllib3
from ansible.errors import AnsibleConnectionFailure
from ansible.playbook.play_context import PlayContext
from ansible.plugins.loader import connection_loader
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

PLUGINS = Path(__file__).resolve().parents[1] / "playbooks/connection_plugins"


@pytest.fixture
def plugin(monkeypatch):
    monkeypatch.setattr(connection_loader, "_extra_dirs", list(connection_loader._extra_dirs))
    connection_loader.add_directory(str(PLUGINS))
    connection = connection_loader.get("samurai_winrm", PlayContext(), io.BytesIO())
    assert connection is not None, "Ansible could not load the inventory connection"
    return connection


def configure(plugin, fingerprint, **overrides):
    options = {
        "ansible_host": "192.0.2.31",
        "ansible_port": 5986,
        "ansible_winrm_transport": "ntlm",
        "ansible_winrm_server_cert_validation": "validate",
        "ansible_samurai_winrm_fingerprint": fingerprint,
    }
    plugin.set_options(
        task_keys={"remote_user": "example", "password": "fixture-only"},
        var_options={**options, **overrides},
    )
    plugin._build_winrm_kwargs()


@pytest.mark.parametrize("overrides", [
    {"ansible_port": 5985},
    {"ansible_winrm_transport": "basic"},
    {"ansible_winrm_server_cert_validation": "ignore"},
    {"ansible_samurai_winrm_fingerprint": "SHA256:invalid"},
    {"ansible_host": "trusted.invalid@other.invalid"},
])
def test_rejects_insecure_launch_before_any_io(plugin, overrides, monkeypatch):
    monkeypatch.setattr(ssl, "get_server_certificate", lambda *a, **k: pytest.fail("unexpected TLS"))
    with pytest.raises(AnsibleConnectionFailure):
        configure(plugin, "SHA256:" + "A" * 43, **overrides)
        plugin._winrm_connect()


def certificate(tmp_path, issuer=None):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "other.invalid" if issuer else "fixture.invalid")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(issuer[0] if issuer else name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(minutes=5))
        .add_extension(x509.BasicConstraints(ca=issuer is None, path_length=None), critical=True)
        .sign(issuer[1] if issuer else key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with NamedTemporaryFile(dir=tmp_path) as bundle:
        bundle.write(pem + key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
        ))
        bundle.flush()
        server.load_cert_chain(bundle.name)
    fingerprint = "SHA256:" + base64.b64encode(cert.fingerprint(hashes.SHA256())).decode().rstrip("=")
    return server, fingerprint, (name, key)


def test_pin_mismatch_refused_before_protocol_initialization(plugin, monkeypatch):
    configure(plugin, "SHA256:" + "A" * 43)
    pem = ssl.DER_cert_to_PEM_cert(b"untrusted")
    monkeypatch.setattr(ssl, "get_server_certificate", lambda *a, **k: pem)
    with pytest.raises(AnsibleConnectionFailure, match="registered fingerprint"):
        plugin._winrm_connect()


@pytest.mark.parametrize("mode", ["valid", "changed", "anonymous", "redirect"])
def test_winrm_tls_and_authentication(plugin, monkeypatch, tmp_path, mode):
    pytest.importorskip("winrm")
    import spnego

    first, fingerprint, issuer = certificate(tmp_path)
    # The replacement passes chain verification, so only the exact leaf pin can stop it.
    other, _, _ = certificate(tmp_path, issuer)
    handshakes, requests_seen, workers = [], [], []
    accounts = tmp_path / "local-fixture"
    accounts.write_text(":example:fixture-only")
    monkeypatch.setenv("NTLM_USER_FILE", str(accounts))
    auth = spnego.server(protocol="ntlm", options=spnego.NegotiateOptions.use_ntlm)

    class WSMan(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            header = self.headers.get("Authorization")
            requests_seen.append((self.path, bool(header)))
            if header:
                token = auth.step(base64.b64decode(header.removeprefix("NTLM ")))
            if mode == "redirect":
                self.send_response_only(307)
                self.send_header("Location", "https://192.0.2.31:5986/other")
                body = b"x"
            elif auth.complete or mode == "anonymous":
                self.send_response_only(200)
                body = b'<Envelope><Selector Name="ShellId">test-shell</Selector></Envelope>'
            else:
                self.send_response_only(401)
                self.send_header("WWW-Authenticate", "NTLM " + base64.b64encode(token).decode() if header else "NTLM")
                if mode == "changed":
                    self.send_header("Connection", "close")
                body = b"x"
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def serve(server, context):
        try:
            with server, context.wrap_socket(server, server_side=True) as stream:
                WSMan(stream, ("local", 0), None)
        except (ssl.SSLError, BrokenPipeError, ConnectionResetError):
            return

    def connect(address, *args, **kwargs):
        assert address == ("192.0.2.31", 5986)
        client, server = socket.socketpair()
        client.settimeout(3)
        server.settimeout(3)
        context = other if mode == "changed" and len(handshakes) >= 2 else first
        handshakes.append(context)
        workers.append(threading.Thread(target=serve, args=(server, context)))
        workers[-1].start()
        return client

    monkeypatch.setattr(socket, "create_connection", connect)
    monkeypatch.setattr(ssl, "create_connection", connect)
    monkeypatch.setattr(urllib3.util.connection, "create_connection", connect)
    configure(plugin, fingerprint)
    if mode == "valid":
        plugin._connect()
        assert auth.complete and plugin.shell_id == "test-shell"
        plugin.protocol.transport.close_session()
    else:
        expected = {"changed": "TLS or authentication failed", "anonymous": "did not authenticate",
                    "redirect": "redirect refused"}
        with pytest.raises(AnsibleConnectionFailure, match=expected[mode]) as caught:
            plugin._connect()
        if mode == "changed":
            assert isinstance(caught.value.__context__, requests.exceptions.SSLError)
            assert "fingerprint" in str(caught.value.__context__).lower()
    for worker in workers:
        worker.join(5)
    assert handshakes == [first, first] + ([other] if mode == "changed" else [])
    assert requests_seen == [("/wsman", False)] + ([("/wsman", True)] * 2 if mode == "valid" else [])

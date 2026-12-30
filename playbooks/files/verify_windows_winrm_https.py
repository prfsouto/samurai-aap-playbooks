"""Validate the controller's scope and compare a guest's public leaf over verified TLS."""
import base64
import hashlib
import http.client
import ipaddress
import json
import re
import socket
import ssl
import sys
from datetime import datetime, timezone

PROFILES = ("Domain", "Private", "Public")


def require(ok):
    if not ok:
        raise ValueError("Windows HTTPS identity or firewall differs")


def private(address):
    return (address.version == 4 and address.is_private and not address.is_loopback
            and not address.is_link_local and not address.is_reserved and not address.is_unspecified
            and not address.is_multicast)


def readers(values):
    require(isinstance(values, list) and values and all(isinstance(v, str) for v in values))
    networks = [ipaddress.ip_network(v, strict=True) for v in values]
    require(all(private(n.network_address) and private(n.broadcast_address) for n in networks))
    return sorted(str(n) for n in ipaddress.collapse_addresses(networks))


def profiles(values):
    require(isinstance(values, list) and values and len(set(values)) == len(values) and set(values) <= set(PROFILES))
    return [value for value in PROFILES if value in values]


def validate(record):
    require(record["schema"] == "samurai.windows_winrm_https/v1" and record["port"] == 5986)
    require(readers(record["readers"]) == record["readers"] and profiles(record["firewall_profiles"]) == record["firewall_profiles"])
    require(private(ipaddress.ip_address(record["candidate_private_ip"])))
    require(re.fullmatch(r"SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]", record["source_fingerprint"]))
    require(datetime.fromisoformat(record["source_certificate_not_after"].replace("Z", "+00:00")) > datetime.now(timezone.utc))


def check_wsman(secured, address):
    request = f"GET /wsman HTTP/1.1\r\nHost: {address}:5986\r\nConnection: close\r\n\r\n"
    secured.sendall(request.encode("ascii"))
    with http.client.HTTPResponse(secured) as response:
        response.begin()
        methods = {item.strip().upper() for item in response.getheader("Allow", "").split(",")}
        require(response.status == 405 and "POST" in methods)
        require(re.fullmatch(r"Microsoft-HTTPAPI/[0-9]+(?:\.[0-9]+)*", response.getheader("Server", "").strip(), re.I))


def certificate_expiry(cert):
    if hasattr(cert, "not_valid_after_utc"):
        return cert.not_valid_after_utc
    return cert.not_valid_after.replace(tzinfo=timezone.utc)


def verify_self_signed(cert):
    require(cert.issuer == cert.subject)
    if hasattr(cert, "verify_directly_issued_by"):
        cert.verify_directly_issued_by(cert)
        return
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.x509.oid import SignatureAlgorithmOID

    public = cert.public_key()
    require(isinstance(public, rsa.RSAPublicKey) and public.key_size >= 2048
            and cert.signature_algorithm_oid == SignatureAlgorithmOID.RSA_WITH_SHA256)
    public.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)


def observe(guest, address):
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID

    require(guest["present"] is True and guest["non_exportable"] is True and guest["port"] == 5986)
    require(guest["private_ip"] == address and private(ipaddress.ip_address(address)))
    der = base64.b64decode(guest["certificate_der"], validate=True)
    cert = x509.load_der_x509_certificate(der)
    verify_self_signed(cert)
    require(ExtendedKeyUsageOID.SERVER_AUTH in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(der))
    context.verify_flags |= getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0)
    with socket.create_connection((address, 5986), timeout=10) as connection:
        with context.wrap_socket(connection, server_hostname=guest["hostname"]) as secured:
            require(secured.getpeercert(binary_form=True) == der)
            check_wsman(secured, address)
    return {
        "schema": "samurai.windows_winrm_observation/v1", "instance_id": guest["instance_id"],
        "private_ip": address, "hostname": guest["hostname"], "port": 5986,
        "fingerprint": "SHA256:" + base64.b64encode(hashlib.sha256(der).digest()).decode().rstrip("="),
        "certificate_not_after": certificate_expiry(cert).isoformat(),
        "readers": readers(guest["readers"]), "firewall_profiles": profiles(guest["firewall_profiles"]),
        "tls_verified": True, "self_signed": True, "non_exportable": True,
        "observed_at": datetime.now(timezone.utc).isoformat(),
    }


def verify(payload):
    record = payload.get("record")
    if record is not None:
        validate(record)
        if "guest" not in payload:
            return {"validated": True}
    guest = payload["guest"]
    if record is None:
        result = observe(guest, payload["address"])
        require(result["fingerprint"] == payload["enrolled_fingerprint"])
        return result
    require(guest["instance_id"] == record["candidate_instance_id"])
    result = observe(guest, record["candidate_private_ip"])
    require(result["fingerprint"] != record["source_fingerprint"])
    require(result["readers"] == record["readers"] and result["firewall_profiles"] == record["firewall_profiles"])
    require(datetime.fromisoformat(result["certificate_not_after"]) <=
            datetime.fromisoformat(record["source_certificate_not_after"].replace("Z", "+00:00")))
    return {**record, **{key: result[key] for key in ("fingerprint", "hostname", "certificate_not_after",
            "tls_verified", "self_signed", "non_exportable", "observed_at")},
            "schema": "samurai.windows_winrm_https_receipt/v1"}


if __name__ == "__main__":
    try:
        print(json.dumps(verify(json.load(sys.stdin))))
    except Exception:
        sys.exit("Windows HTTPS identity or firewall could not be verified")

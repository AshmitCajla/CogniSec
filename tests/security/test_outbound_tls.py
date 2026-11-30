"""CogniSecure's own outgoing HTTPS connections must reject bad certificates."""
import datetime as dt
import http.server
import ipaddress
import ssl
import threading
import urllib.error

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def _cert(name, issuer=None, issuer_key=None, ca=False, days=(-1, 30), host="localhost"):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = dt.datetime.now(dt.timezone.utc)
    sans = [x509.DNSName(host)] + ([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))] if host == "localhost" else [])
    signer = issuer_key or key
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer.subject if issuer else subject)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now + dt.timedelta(days=days[0])).not_valid_after(now + dt.timedelta(days=days[1]))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), critical=False))
    if ca:
        b = b.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
    else:
        b = b.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    return b.sign(signer, hashes.SHA256()), key


class Handler(http.server.BaseHTTPRequestHandler):
    got: list = []

    def do_POST(self):
        self.got.append(self.rfile.read(int(self.headers["Content-Length"])))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *a):
        pass


CASES = {"valid": (dict(), True, None), "expired": (dict(days=(-30, -1)), True, "expired"),
         "wrong_host": (dict(host="other.example"), True, "mismatch"),
         "untrusted": (dict(), False, "self-signed|unable to get local issuer")}


@pytest.mark.parametrize("case", CASES)
def test_siem_forwarder_validates_certificates(tmp_path, monkeypatch, case):
    import re

    from ngfw.integrations.siem import _post
    opts, trusted, reason = CASES[case]
    ca, ca_key = _cert("Test CA", ca=True)
    cert, key = _cert("server", ca, ca_key, **opts)
    other_ca, _ = _cert("Another CA", ca=True)
    pem = serialization.Encoding.PEM
    chain, trust = tmp_path / "server.pem", tmp_path / "trust.pem"
    chain.write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
                      + cert.public_bytes(pem))
    trust.write_bytes((ca if trusted else other_ca).public_bytes(pem))
    monkeypatch.setenv("SSL_CERT_FILE", str(trust))         # what the operator's system would trust
    monkeypatch.setenv("SSL_CERT_DIR", str(tmp_path / "none"))
    # urlopen caches its first TLS context, which would keep trusting an earlier case's authority
    monkeypatch.setattr("urllib.request._opener", None)
    Handler.got = []
    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(chain)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"https://localhost:{srv.server_port}/"
    try:
        if reason is None:
            _post(url, b"event", {})
            assert Handler.got == [b"event"]
        else:
            with pytest.raises(urllib.error.URLError) as e:
                _post(url, b"secret event", {})
            assert re.search(reason, str(e.value), re.I), e.value
            assert Handler.got == []        # nothing was sent
    finally:
        srv.shutdown()
        srv.server_close()

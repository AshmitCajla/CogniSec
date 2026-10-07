"""Mint a federation CA and per-node certificates for mutual TLS.

  python -m ngfw.federated.certs --nodes bank hospital ministry --out artifacts/fl_certs

Each organisation gets a cert signed by the shared federation CA; the FL server requires a
client cert signed by that CA, so only enrolled participants can join the aggregation.
"""
from __future__ import annotations

import argparse
import datetime
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CogniSecure Federation"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _write(path_base: str, key, cert) -> None:
    with open(path_base + ".key", "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                  serialization.NoEncryption()))
    with open(path_base + ".crt", "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def mint(nodes: list[str], out: str, server_cn: str = "localhost") -> None:
    os.makedirs(out, exist_ok=True)
    now = datetime.datetime.utcnow()
    ca_key = _key()
    ca = (x509.CertificateBuilder().subject_name(_name("CogniSecure Federation CA"))
          .issuer_name(_name("CogniSecure Federation CA")).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now)
          .not_valid_after(now + datetime.timedelta(days=825))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .sign(ca_key, hashes.SHA256()))
    _write(os.path.join(out, "ca"), ca_key, ca)

    def issue(cn, server=False):
        k = _key()
        san = x509.SubjectAlternativeName([x509.DNSName(cn if server else f"{cn}.fed.local"),
                                           x509.DNSName("localhost")])
        eku = x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH if server
                                     else x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH])
        cert = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(ca.subject)
                .public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now)
                .not_valid_after(now + datetime.timedelta(days=365)).add_extension(san, False)
                .add_extension(eku, False).sign(ca_key, hashes.SHA256()))
        _write(os.path.join(out, cn), k, cert)

    issue(server_cn, server=True)
    if server_cn != "server":
        # also emit a canonical server.crt/key name for the FL server config
        import shutil
        shutil.copy(os.path.join(out, server_cn + ".crt"), os.path.join(out, "server.crt"))
        shutil.copy(os.path.join(out, server_cn + ".key"), os.path.join(out, "server.key"))
    for n in nodes:
        issue(n)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--nodes", nargs="+", default=["bank", "hospital", "ministry"])
    ap.add_argument("--out", default="artifacts/fl_certs")
    ap.add_argument("--server-cn", default="localhost")
    a = ap.parse_args()
    mint(a.nodes, a.out, a.server_cn)
    print("minted CA + server + nodes:", a.nodes, "in", a.out)


if __name__ == "__main__":
    main()

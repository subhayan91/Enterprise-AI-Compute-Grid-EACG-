"""Certificates, encryption at rest, signed model catalogue and join tokens."""

import base64
import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

PEM = serialization.Encoding.PEM
RAW = serialization.Encoding.Raw


def sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def write_private(path, data) -> None:
    """Write atomically with owner-only permissions."""
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    os.replace(tmp, path)


def make_certificate(host: str):
    """Self-signed certificate. Clients pin its fingerprint, so no CA is needed."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "EACG server")])
    try:
        alt = x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        alt = x509.DNSName(host)
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=825))
        .add_extension(x509.SubjectAlternativeName([alt]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    return cert.public_bytes(PEM), key_pem, cert.fingerprint(hashes.SHA256()).hex()


def make_publisher():
    """Key pair that signs the model catalogue."""
    key = ed25519.Ed25519PrivateKey.generate()
    private = key.private_bytes(PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    public = key.public_key().public_bytes(RAW, serialization.PublicFormat.Raw)
    return private, public.hex()


def _canonical(catalog: dict) -> bytes:
    return json.dumps(catalog, sort_keys=True, separators=(",", ":")).encode()


def sign_catalog(catalog: dict, private_pem: bytes) -> dict:
    key = serialization.load_pem_private_key(private_pem, None)
    return {"catalog": catalog, "signature": key.sign(_canonical(catalog)).hex()}


def verify_catalog(signed: dict, public_hex: str) -> dict:
    key = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))
    try:
        key.verify(bytes.fromhex(signed["signature"]), _canonical(signed["catalog"]))
    except InvalidSignature:
        raise ValueError("model catalogue signature is not valid") from None
    return signed["catalog"]


def pack(kind: str, data: dict) -> str:
    """One copy-paste string. It contains a secret: treat it like a password."""
    raw = json.dumps(data, separators=(",", ":")).encode()
    return f"eacg-{kind}." + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def unpack(kind: str, token: str) -> dict:
    prefix, _, raw = token.strip().partition(".")
    if prefix != f"eacg-{kind}":
        raise ValueError(f"this is not an eacg-{kind} token")
    return json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))

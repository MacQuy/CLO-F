import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def generate_ed25519_keypair():
    priv = Ed25519PrivateKey.generate()
    return priv, priv.public_key()


def private_key_to_pem(private_key):
    return private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


def public_key_to_pem(public_key):
    return public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def public_key_to_b64(public_key):
    return base64.b64encode(public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def public_key_from_b64(s: str):
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(s.encode()))


def load_private_key(pem: str):
    return serialization.load_pem_private_key(pem.encode(), password=None)


def load_public_key(pem: str):
    return serialization.load_pem_public_key(pem.encode())


def save_private_key(path, private_key):
    from pathlib import Path

    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(private_key_to_pem(private_key), encoding="utf-8")


def load_or_create_private_key(path):
    from pathlib import Path

    p = Path(path)
    if p.exists():
        return load_private_key(p.read_text(encoding="utf-8"))
    priv, _ = generate_ed25519_keypair()
    save_private_key(p, priv)
    return priv

#!/usr/bin/env python3
# Signature Ed25519 d'un manifeste OTA (côté OEM).

import hashlib
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

NOM_ALGO = "Ed25519"
SIGNATURE_LEN = 64             # 64 octets = 512 bits (fixé par Ed25519)
PUBLIC_KEY_LEN = 32            # 32 octets = 256 bits (clé publique brute)
PRIVATE_KEY_LEN = 32           # 32 octets = 256 bits (graine privée brute)
DIGEST_LEN = 32                # SHA-256 du manifeste canonique
MANIFEST_FORMAT = "OTA-MANIFEST-1"


def generate_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Génère une paire de clés Ed25519 -> (clé privée, clé publique)."""
    sk = Ed25519PrivateKey.generate()
    return sk, sk.public_key()


def private_key_bytes(sk: Ed25519PrivateKey) -> bytes:
    """Graine privée brute (32 octets), pour la sauvegarde ou le stockage."""
    return sk.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


def public_key_bytes(pk: Ed25519PublicKey) -> bytes:
    """Clé publique brute (32 octets), format compact diffusé avec le manifeste."""
    return pk.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def public_key_pem(pk: Ed25519PublicKey) -> bytes:
    """Clé publique au format PEM SubjectPublicKeyInfo (113 octets pour Ed25519).
    Utile pour les outils qui attendent un fichier PEM plutôt que 32 octets bruts."""
    return pk.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def private_key_pem(sk: Ed25519PrivateKey) -> bytes:
    """Clé privée au format PEM PKCS#8, pour la sauvegarde côté OEM."""
    return sk.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def charger_cle_publique(brut: bytes) -> Ed25519PublicKey:
    """Reconstruit une clé publique Ed25519 à partir de ses 32 octets bruts."""
    if len(brut) != PUBLIC_KEY_LEN:
        raise ValueError(f"une clé publique Ed25519 fait {PUBLIC_KEY_LEN} octets")
    return Ed25519PublicKey.from_public_bytes(brut)


def manifest_bytes(manifest: dict) -> bytes:
    """Sérialisation CANONIQUE du manifeste : clés triées, séparateurs compacts.
    Deux machines qui reçoivent le même manifeste produisent exactement les mêmes
    octets, donc la même empreinte SHA-256 et la même signature."""
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def manifest_digest(manifest: dict) -> bytes:
    """Empreinte SHA-256 (32 octets) du manifeste canonique. C'est elle qui est signée."""
    return hashlib.sha256(manifest_bytes(manifest)).digest()


def sign_digest(sk: Ed25519PrivateKey, digest: bytes) -> bytes:
    """Signe un condensat de 32 octets -> signature de 64 octets."""
    if len(digest) != DIGEST_LEN:
        raise ValueError(f"le condensat à signer doit faire {DIGEST_LEN} octets")
    return sk.sign(digest)


def sign_manifest(sk: Ed25519PrivateKey, manifest: dict) -> bytes:
    """Canonicalise le manifeste, calcule son SHA-256 puis le signe avec Ed25519.
    Renvoie la signature brute de 64 octets."""
    return sign_digest(sk, manifest_digest(manifest))


def manifest_entry(header, index: int, ciphertext: bytes,
                   nonce_fn, aad_fn) -> dict:
    """Une entrée du manifeste = tout ce qu'il faut au TCU pour contrôler un chunk
    avant de le déchiffrer : index, nonce, AAD, taille et empreinte SHA-256."""
    return {
        "index": index,
        "nonce": nonce_fn(header, index).hex(),
        "aad": aad_fn(header, index).hex(),
        "ciphertext_len": len(ciphertext),
        "ciphertext_sha256": hashlib.sha256(ciphertext).hexdigest(),
    }


def build_manifest(header, chunks: list, campaign_id: bytes, version: int,
                   nonce_fn, aad_fn, algo: str = "ChaCha20-Poly1305") -> dict:
    """Construit le manifeste complet à partir de l'en-tête et des chunks chiffrés.

    `nonce_fn(header, i)` et `aad_fn(header, i)` viennent de la brique de
    chiffrement : le manifeste décrit exactement les nonces et AAD utilisés par
    ChaCha20-Poly1305, le TCU peut donc les recalculer et les contrôler."""
    return {
        "format": MANIFEST_FORMAT,
        "campaign_id": campaign_id.hex(),
        "version": version,
        "algo": algo,
        "chunk_size": header.chunk_size,
        "n_chunks": header.n_chunks,
        "total_len": header.total_len,
        "nonce_prefix": header.nonce_prefix.hex(),
        "entries": [manifest_entry(header, i, ct, nonce_fn, aad_fn)
                    for i, ct in enumerate(chunks)],
    }


def manifest_stats(manifest: dict) -> dict:
    """Tailles utiles pour le rapport : manifeste, entrées, empreinte."""
    octets = len(manifest_bytes(manifest))
    n = len(manifest.get("entries", []))
    return {
        "manifest_bytes": octets,
        "n_entries": n,
        "manifest_bytes_per_entry": octets / n if n else 0.0,
        "manifest_digest_bytes": DIGEST_LEN,
        "signature_bytes": SIGNATURE_LEN,
        "public_key_bytes": PUBLIC_KEY_LEN,
        "private_key_bytes": PRIVATE_KEY_LEN,
    }


if __name__ == "__main__":
    import os
    from types import SimpleNamespace

    def _nonce(h, i):
        import struct
        return h.nonce_prefix + struct.pack(">Q", i)

    def _aad(h, i):
        import struct
        return h.campaign_id + struct.pack(">IQQ", h.version, i, h.n_chunks)

    # Un petit manifeste de 3 entrées, sans vrai chiffrement : juste pour la démo.
    h = SimpleNamespace(campaign_id=b"OTA-CAMPAIGN-001", version=1,
                        nonce_prefix=os.urandom(4), chunk_size=65536,
                        n_chunks=3, total_len=3 * 65536)
    chunks = [os.urandom(65536 + 16) for _ in range(3)]
    manifest = build_manifest(h, chunks, h.campaign_id, h.version, _nonce, _aad)

    sk, pk = generate_keypair()
    signature = sign_manifest(sk, manifest)

    print(f"Algorithme      : {NOM_ALGO}")
    print(f"Manifeste       : {len(manifest_bytes(manifest))} octets, "
          f"{len(manifest['entries'])} entrées")
    print(f"Empreinte       : {manifest_digest(manifest).hex()[:32]}...")
    print(f"Signature       : {len(signature)} octets")
    print(f"Clé publique    : {len(public_key_bytes(pk))} octets bruts, "
          f"{len(public_key_pem(pk))} octets PEM")

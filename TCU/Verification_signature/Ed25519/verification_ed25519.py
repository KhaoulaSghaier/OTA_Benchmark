#!/usr/bin/env python3
# Vérification d'un manifeste Ed25519 (côté TCU).

import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

NOM_ALGO = "Ed25519"
SIGNATURE_LEN = 64
PUBLIC_KEY_LEN = 32
DIGEST_LEN = 32


class SignatureError(Exception):
    """Signature absente, mal formée, invalide, ou manifeste modifié."""


class ManifestError(Exception):
    """Le manifeste ne correspond pas aux chunks reçus (taille, index, empreinte)."""


def manifest_bytes(manifest: dict) -> bytes:
    """Mêmes octets que côté OEM : clés triées, séparateurs compacts, UTF-8."""
    import json
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def manifest_digest(manifest: dict) -> bytes:
    """Empreinte SHA-256 du manifeste reçu (recalculée par le TCU)."""
    return hashlib.sha256(manifest_bytes(manifest)).digest()


def verify_digest(pk: Ed25519PublicKey, digest: bytes, signature: bytes) -> bool:
    """Vérifie une signature Ed25519 sur un condensat de 32 octets.
    Lève SignatureError si la signature est invalide ; renvoie True sinon."""
    if len(digest) != DIGEST_LEN:
        raise SignatureError(f"condensat de {len(digest)} octets au lieu de {DIGEST_LEN}")
    if len(signature) != SIGNATURE_LEN:
        raise SignatureError(f"signature de {len(signature)} octets au lieu de {SIGNATURE_LEN}")
    try:
        pk.verify(signature, digest)
    except InvalidSignature:
        raise SignatureError("signature Ed25519 invalide") from None
    return True


def verify_manifest(pk: Ed25519PublicKey, manifest: dict, signature: bytes) -> bool:
    """Recalcule le SHA-256 du manifeste reçu puis vérifie la signature Ed25519.
    Toute modification du manifeste (même un seul octet) fait échouer la vérification."""
    return verify_digest(pk, manifest_digest(manifest), signature)


def verify_entry(chunk: bytes, entry: dict, index: int | None = None) -> bool:
    """Contrôle une entrée : index, taille et empreinte SHA-256 du chunk chiffré.
    Lève ManifestError au premier écart."""
    if index is not None and entry.get("index") != index:
        raise ManifestError(f"entrée {index} : index annoncé {entry.get('index')!r}")
    if entry.get("ciphertext_len") != len(chunk):
        raise ManifestError(f"chunk {entry.get('index')} : taille {len(chunk)} octets "
                            f"au lieu de {entry.get('ciphertext_len')}")
    attendu = entry.get("ciphertext_sha256")
    obtenu = hashlib.sha256(chunk).hexdigest()
    if attendu != obtenu:
        raise ManifestError(f"chunk {entry.get('index')} : empreinte SHA-256 différente")
    return True


def verify_manifest_entries(manifest: dict, chunks: list) -> bool:
    """Vérifie que la liste des chunks reçus correspond exactement au manifeste.
    À appeler APRÈS verify_manifest : sinon les empreintes ne sont pas authentifiées."""
    entries = manifest.get("entries")
    if not isinstance(entries, list):
        raise ManifestError("manifeste sans liste d'entrées")
    if manifest.get("n_chunks") != len(chunks):
        raise ManifestError(f"manifeste : {manifest.get('n_chunks')} chunks annoncés, "
                            f"{len(chunks)} reçus")
    if len(entries) != len(chunks):
        raise ManifestError(f"manifeste : {len(entries)} entrées, {len(chunks)} chunks reçus")
    for i, (entry, chunk) in enumerate(zip(entries, chunks)):
        verify_entry(chunk, entry, i)
    return True


def verify_manifest_total(pk: Ed25519PublicKey, manifest: dict, signature: bytes,
                          chunks: list) -> bool:
    """Contrôle complet effectué par le TCU avant déchiffrement :
       1. signature Ed25519 du manifeste ;
       2. correspondance de chaque entrée avec le chunk reçu.
    Renvoie True si tout est valide."""
    verify_manifest(pk, manifest, signature)
    verify_manifest_entries(manifest, chunks)
    return True


if __name__ == "__main__":
    import os
    import sys
    from pathlib import Path
    from types import SimpleNamespace

    RACINE = Path(__file__).resolve().parents[3]        # OTA_Benchmark/
    sys.path.insert(0, str(RACINE / "OEM" / "Signature" / "Ed25519"))
    from signature_ed25519 import (build_manifest, generate_keypair, public_key_bytes,
                                   sign_manifest, manifest_bytes)

    def _nonce(h, i):
        import struct
        return h.nonce_prefix + struct.pack(">Q", i)

    def _aad(h, i):
        import struct
        return h.campaign_id + struct.pack(">IQQ", h.version, i, h.n_chunks)

    h = SimpleNamespace(campaign_id=b"OTA-CAMPAIGN-001", version=1,
                        nonce_prefix=os.urandom(4), chunk_size=65536,
                        n_chunks=3, total_len=3 * 65536)
    chunks = [os.urandom(65536 + 16) for _ in range(3)]
    manifest = build_manifest(h, chunks, h.campaign_id, h.version, _nonce, _aad)
    sk, pk = generate_keypair()
    signature = sign_manifest(sk, manifest)

    print(f"{NOM_ALGO} — manifeste de {len(manifest['entries'])} entrées, "
          f"{len(manifest_bytes(manifest))} octets, signature de {len(signature)} octets")
    verify_manifest_total(pk, manifest, signature, chunks)
    print("  signature + entrées valides : OK")

    def attaque(nom, m=manifest, s=signature, c=chunks, cle=pk):
        try:
            verify_manifest_total(cle, m, s, c)
            print(f"  {nom:<32} NON détectée !")
        except (SignatureError, ManifestError) as e:
            print(f"  {nom:<32} détectée -> {e}")

    print("Attaques :")
    m1 = dict(manifest); m1["version"] = 2
    attaque("version du manifeste modifiée", m=m1)

    m2 = dict(manifest)
    m2["entries"] = [dict(e) for e in manifest["entries"]]
    m2["entries"][1]["ciphertext_sha256"] = "00" * 32
    attaque("empreinte d'une entrée modifiée", m=m2)

    s2 = bytearray(signature); s2[0] ^= 1
    attaque("signature falsifiée", s=bytes(s2))

    _, autre_pk = generate_keypair()
    attaque("mauvaise clé publique", cle=autre_pk)

    c2 = list(chunks); b = bytearray(c2[1]); b[0] ^= 1; c2[1] = bytes(b)
    attaque("chunk modifié en route", c=c2)

    m3 = dict(manifest); m3["entries"] = manifest["entries"][:-1]
    attaque("manifeste tronqué", m=m3)

#!/usr/bin/env python3
# =============================================================================
#  DÉCHIFFREMENT — ChaCha20-Poly1305 d'un paquet OTA, chunk par chunk   (côté TCU)
# =============================================================================
#
#  Prérequis :  pip install cryptography
#  Lancer   :  python dechiffrement.py      (démo : déchiffrement + 5 attaques)
#
#  Rôle dans le protocole (Phase 5, véhicule) :
#     après la vérification du digest (TCU/Verification_hash/), vérification
#     du tag de chaque chunk puis déchiffrement. Si un seul tag est faux, le
#     paquet est rejeté. Rien n'est rendu avant d'avoir authentifié le chunk.
#
#  Le chiffrement est dans chiffrement.py. Les fonctions _nonce et _aad
#  doivent être IDENTIQUES dans les deux fichiers (c'est le "format" commun).
# =============================================================================

import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

NOM_ALGO = "ChaCha20-Poly1305"
KEY_LEN = 32                   # 256 bits
NONCE_LEN = 12


class IntegrityError(Exception):
    """Le paquet a été modifié, tronqué, rejoué, ou la clé n'est pas la bonne."""


# -----------------------------------------------------------------------------
#  FORMAT COMMUN (identique à chiffrement.py)
#  h = en-tête reçu dans le manifeste : campaign_id, version, nonce_prefix,
#      chunk_size, n_chunks, total_len
# -----------------------------------------------------------------------------
def _nonce(h, i: int) -> bytes:
    """Nonce du chunk i = prefix (4 o) || numéro du chunk (8 o), recalculé par le TCU."""
    return h.nonce_prefix + struct.pack(">Q", i)


def _aad(h, i: int) -> bytes:
    """Données associées du chunk i : doivent être exactement celles du chiffrement,
    sinon le tag ne correspond pas et le chunk est rejeté."""
    return h.campaign_id + struct.pack(">IQQ", h.version, i, h.n_chunks)


# -----------------------------------------------------------------------------
#  DÉCHIFFREMENT
# -----------------------------------------------------------------------------
def chacha20poly1305_dechiffrer(cle: bytes, nonce: bytes, chiffre: bytes, aad: bytes = None) -> bytes:
    """Primitive brute : vérifie le tag puis déchiffre. Lève IntegrityError si le tag est faux.
    Sert à rejouer le vecteur de test officiel de la RFC 8439 (automatisation, étape 1)."""
    if len(cle) != KEY_LEN:
        raise ValueError(f"{NOM_ALGO} attend une clé de {KEY_LEN} octets")
    if len(nonce) != NONCE_LEN:
        raise ValueError(f"le nonce doit faire {NONCE_LEN} octets")
    try:
        return ChaCha20Poly1305(cle).decrypt(nonce, chiffre, aad or None)
    except InvalidTag:
        raise IntegrityError("tag invalide") from None


def decrypt_chunk(aead, h, i: int, chunk: bytes) -> bytes:
    """Vérifie le tag puis déchiffre UN chunk. Le clair n'est rendu que si le tag est bon
    (comparaison en temps constant faite par la bibliothèque)."""
    try:
        return aead.decrypt(_nonce(h, i), chunk, _aad(h, i))
    except InvalidTag:
        raise IntegrityError(f"chunk {i} rejeté : tag invalide") from None


def decrypt_chunks(cek: bytes, h, chunks: list) -> list:
    """Vérifie et déchiffre tous les chunks (crypto pure) -> liste des chunks en clair."""
    if len(chunks) != h.n_chunks:
        raise IntegrityError("nombre de chunks incorrect (troncature ?)")
    aead = ChaCha20Poly1305(cek)                          # préparation de la clé faite UNE seule fois
    return [decrypt_chunk(aead, h, i, c) for i, c in enumerate(chunks)]


def decrypt_package(cek: bytes, h, chunks: list) -> bytes:
    """Déchiffre puis recolle les chunks pour reconstituer le firmware complet."""
    data = b"".join(decrypt_chunks(cek, h, chunks))
    if len(data) != h.total_len:
        raise IntegrityError("taille finale incorrecte")
    return data


# -----------------------------------------------------------------------------
#  DÉMO (utilise chiffrement.py seulement pour fabriquer un paquet de test)
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    import os
    import sys
    from dataclasses import replace
    from pathlib import Path
    RACINE = Path(__file__).resolve().parents[3]        # Projet_OTA/
    sys.path.insert(0, str(RACINE / "OEM" / "Chiffrement" / Path(__file__).resolve().parent.name))
    from chiffrement import generate_cek, encrypt_package

    cek = generate_cek()
    firmware = os.urandom(1024 * 1024)
    h, ct = encrypt_package(cek, firmware, 16 * 1024, b"OTA-CAMPAIGN-001", version=7)

    assert decrypt_package(cek, h, ct) == firmware
    print(f"{NOM_ALGO} — déchiffrement : OK, firmware identique à l'original")

    def attaque(nom, chunks, cle=cek, hdr=h):
        try:
            decrypt_package(cle, hdr, chunks); print(f"  {nom:<20} NON détectée !")
        except IntegrityError as e:
            print(f"  {nom:<20} détectée -> {e}")

    print("Attaques :")
    modif = list(ct); b = bytearray(modif[3]); b[0] ^= 1; modif[3] = bytes(b)
    attaque("1 bit modifié", modif)
    attaque("chunks inversés", [ct[1], ct[0]] + ct[2:])
    attaque("chunk supprimé", ct[:-1])
    attaque("mauvaise clé", ct, cle=generate_cek())
    attaque("rejeu version 6", ct, hdr=replace(h, version=6))

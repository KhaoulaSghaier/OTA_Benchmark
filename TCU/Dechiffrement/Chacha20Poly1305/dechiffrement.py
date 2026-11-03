#!/usr/bin/env python3
# =============================================================================
#  DÉCHIFFREMENT — ChaCha20-Poly1305 d'un paquet OTA, chunk par chunk   (côté TCU)
# =============================================================================
#
#  Prérequis :  pip install cryptography
#  Lancer   :  python dechiffrement.py --paquet 4 --chunk 64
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
    Sert à rejouer le vecteur de test officiel de la RFC 8439 (voir verifier_vecteurs.py)."""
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
#  PROGRAMME : étape TCU lancée seule (lit / écrit les fichiers de donnees/, voir stockage.py)
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))      # TCU/etapes_tcu.py
    from etapes_tcu import main_dechiffrement
    main_dechiffrement("chacha20")

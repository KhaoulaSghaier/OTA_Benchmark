#!/usr/bin/env python3
# =============================================================================
#  VÉRIFICATION DE LA LISTE PLATE DE HACHAGES (SHA-256) — chunk par chunk,
#  dans n'importe quel ordre   (côté TCU / véhicule)
# =============================================================================
#
#  Prérequis :  aucun (hashlib fait partie de Python)
#  Lancer   :  python verification_flat.py --chiffrement aes128 --paquet 4 --chunk 64
#
#  Rôle dans le protocole (Phase 4, véhicule) :
#     le TCU connaît le digest (manifeste signé par l'OEM) et le nombre de chunks.
#     Il reçoit chaque chunk avec son empreinte et procède en deux temps :
#       1. liste authentique ?  SHA-256(0x04 || e_0 || ... || e_{n-1}) == digest signé
#          (une seule fois, quand toutes les empreintes sont arrivées)
#       2. chunk authentique ?  SHA-256(0x03 || chunk_i) == e_i
#          (un seul SHA-256 par chunk, accès direct, ordre libre)
#     -> un chunk modifié est rejeté avant d'être déchiffré par
#        TCU/Dechiffrement/Aes128/, Aes256/ ou Chacha20Poly1305/ (dechiffrement.py).
#
#  La POSITION du chunk est imposée par son index dans la liste : un chunk présenté
#  à une autre place ne correspond pas à l'empreinte attendue.
#
#  Limite : la liste (n x 32 octets) doit être reçue et authentifiée AVANT de vérifier
#  le premier chunk, et gardée en mémoire (la chaîne ne garde que 32 octets).
#
#  La construction est dans construction_flat.py.
#  HASH_LEN, PREFIXE_CHUNK et PREFIXE_LISTE doivent être IDENTIQUES dans les deux fichiers.
# =============================================================================

import hashlib
import hmac

HASH_LEN = 32
PREFIXE_CHUNK = b"\x03"
PREFIXE_LISTE = b"\x04"


class IntegrityError(Exception):
    """Un chunk a été modifié, déplacé, remplacé, ajouté ou supprimé."""


# -----------------------------------------------------------------------------
#  FORMAT COMMUN (identique à construction_flat.py)
# -----------------------------------------------------------------------------
def chunk_hash(chunk) -> bytes:
    h = hashlib.sha256(PREFIXE_CHUNK)
    h.update(chunk)
    return h.digest()


def digest_of(empreintes) -> bytes:
    return hashlib.sha256(PREFIXE_LISTE + b"".join(empreintes)).digest()


# -----------------------------------------------------------------------------
#  VÉRIFICATION
# -----------------------------------------------------------------------------
def verify_liste(empreintes: list, digest: bytes, n_chunks: int) -> bool:
    """La liste reçue est-elle celle que l'OEM a signée ? (taille + digest)
    La comparaison est faite en temps constant (hmac.compare_digest)."""
    if len(empreintes) != n_chunks or len(digest) != HASH_LEN:
        return False
    if any(len(e) != HASH_LEN for e in empreintes):
        return False
    return hmac.compare_digest(digest_of(empreintes), digest)


def verify_chunk(chunk, index: int, empreintes: list) -> bool:
    """Vérifie UN chunk à la position `index` : un seul SHA-256 + une comparaison
    en temps constant. `empreintes` doit avoir été authentifiée (verify_liste)."""
    if not 0 <= index < len(empreintes):
        return False
    return hmac.compare_digest(chunk_hash(chunk), empreintes[index])


def verify_chain(chunks, empreintes, digest: bytes) -> bool:
    """True si tout le paquet est valide (version booléenne de verify_package).
    Même nom que la brique chaîne, pour que les briques de digest s'appellent de la même façon."""
    try:
        verify_package(chunks, empreintes, digest, len(chunks))
        return True
    except IntegrityError:
        return False


def verify_package(chunks: list, empreintes: list, digest: bytes, n_chunks: int) -> None:
    """Vérifie tout le paquet reçu : la liste d'abord, puis chaque chunk.
    Lève IntegrityError au PREMIER problème."""
    if len(chunks) != n_chunks or len(empreintes) != n_chunks:
        raise IntegrityError(f"{len(chunks)} chunks et {len(empreintes)} empreintes reçus "
                             f"au lieu de {n_chunks} (ajout/suppression ?)")
    if len(digest) != HASH_LEN:
        raise IntegrityError(f"digest de {len(digest)} octets au lieu de {HASH_LEN}")
    if not verify_liste(empreintes, digest, n_chunks):
        raise IntegrityError("liste d'empreintes rejetée : ne correspond pas au digest signé")
    for i, c in enumerate(chunks):
        if not verify_chunk(c, i, empreintes):
            raise IntegrityError(f"chunk {i} rejeté : ne correspond pas à l'empreinte de la liste signée")


# -----------------------------------------------------------------------------
#  PROGRAMME : étape TCU lancée seule (lit / écrit les fichiers de donnees/, voir stockage.py)
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))      # TCU/etapes_tcu.py
    from etapes_tcu import main_verification_digest
    main_verification_digest("flat")

#!/usr/bin/env python3
# =============================================================================
#  VÉRIFICATION DE LA CHAÎNE DE HACHAGE (SHA-256) — chunk par chunk, dans l'ordre
#  (côté TCU / véhicule)
# =============================================================================
#
#  Prérequis :  aucun (hashlib fait partie de Python)
#  Lancer   :  python verification_chaine.py --chiffrement aes128 --paquet 4 --chunk 64
#
#  Rôle dans le protocole (Phase 4, véhicule) :
#     le TCU connaît le digest L_0 (manifeste signé par l'OEM) et le nombre de chunks.
#     Il reçoit chunk_i avec le maillon L_{i+1} et vérifie :
#         SHA-256(0x02 || chunk_i || L_{i+1}) == valeur attendue (L_0 au départ)
#     Si c'est bon, le chunk est accepté et L_{i+1} devient la valeur attendue
#     pour le chunk suivant. Au dernier chunk, le maillon reçu doit être FIN.
#     -> un chunk modifié est rejeté DÈS SON ARRIVÉE, avant d'être déchiffré par
#        TCU/Dechiffrement/Aes128/, Aes256/ ou Chacha20Poly1305/ (dechiffrement.py).
#
#  Mémoire constante : le TCU ne garde qu'une seule valeur de 32 octets.
#  Limite : l'ordre est imposé (un chunk perdu bloque la suite tant qu'il n'est
#  pas renvoyé), contrairement au Merkle tree.
#
#  La construction est dans construction_chaine.py.
#  HASH_LEN, PREFIXE et FIN doivent être IDENTIQUES dans les deux fichiers.
# =============================================================================

import hashlib
import hmac

HASH_LEN = 32
PREFIXE = b"\x02"
FIN = hashlib.sha256(b"Projet_OTA:chaine-hachage:fin").digest()


class IntegrityError(Exception):
    """Un chunk a été modifié, déplacé, remplacé, ajouté ou supprimé."""


# -----------------------------------------------------------------------------
#  FORMAT COMMUN (identique à construction_chaine.py)
# -----------------------------------------------------------------------------
def link_hash(chunk, suivant: bytes) -> bytes:
    h = hashlib.sha256(PREFIXE)
    h.update(chunk)
    h.update(suivant)
    return h.digest()


# -----------------------------------------------------------------------------
#  VÉRIFICATION D'UN CHUNK
# -----------------------------------------------------------------------------
def verify_chunk(chunk, maillon_suivant: bytes, attendu: bytes) -> bool:
    """True si le chunk et son maillon correspondent à la valeur attendue
    (comparaison en temps constant)."""
    return len(maillon_suivant) == HASH_LEN and \
        hmac.compare_digest(link_hash(chunk, maillon_suivant), attendu)


class VerificateurChaine:
    """Vérification EN FLUX, telle qu'elle se passe dans le véhicule :
    on appelle recevoir() pour chaque chunk, dans l'ordre de diffusion."""

    def __init__(self, digest: bytes, n_chunks: int):
        if len(digest) != HASH_LEN:
            raise IntegrityError(f"digest de {len(digest)} octets au lieu de {HASH_LEN}")
        self.attendu, self.n, self.i = digest, n_chunks, 0

    def recevoir(self, chunk, maillon_suivant: bytes) -> None:
        if self.i >= self.n:
            raise IntegrityError(f"chunk en trop (le manifeste annonce {self.n} chunks)")
        if not verify_chunk(chunk, maillon_suivant, self.attendu):
            raise IntegrityError(f"chunk {self.i} rejeté : ne correspond pas à la chaîne signée")
        self.attendu, self.i = maillon_suivant, self.i + 1

    def terminer(self) -> None:
        if self.i != self.n:
            raise IntegrityError(f"{self.i} chunks reçus au lieu de {self.n} (troncature ?)")
        if not hmac.compare_digest(self.attendu, FIN):
            raise IntegrityError("le dernier maillon n'est pas la fin de chaîne (troncature ?)")


def verify_chain(chunks, maillons, digest: bytes) -> bool:
    """True si tout le paquet est valide (version booléenne de verify_package)."""
    try:
        verify_package(chunks, maillons, digest, len(chunks))
        return True
    except IntegrityError:
        return False


def verify_package(chunks: list, maillons: list, digest: bytes, n_chunks: int) -> None:
    """Vérifie tout le paquet reçu, chunk par chunk dans l'ordre.
    Lève IntegrityError au PREMIER chunk invalide."""
    if len(chunks) != n_chunks or len(maillons) != n_chunks:
        raise IntegrityError(f"{len(chunks)} chunks reçus au lieu de {n_chunks} (ajout/suppression ?)")
    v = VerificateurChaine(digest, n_chunks)
    for c, m in zip(chunks, maillons):
        v.recevoir(c, m)
    v.terminer()


# -----------------------------------------------------------------------------
#  PROGRAMME : étape TCU lancée seule (lit / écrit les fichiers de donnees/, voir stockage.py)
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))      # TCU/etapes_tcu.py
    from etapes_tcu import main_verification_digest
    main_verification_digest("chaine")

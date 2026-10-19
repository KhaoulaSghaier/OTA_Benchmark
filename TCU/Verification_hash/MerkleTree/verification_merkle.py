#!/usr/bin/env python3
# =============================================================================
#  VÉRIFICATION MERKLE (SHA-256) — intégrité des chunks reçus   (côté TCU / véhicule)
# =============================================================================
#
#  Prérequis :  aucun (hashlib fait partie de Python)
#  Lancer   :  python verification_merkle.py      (démo : vérification + attaques)
#
#  Rôle dans le protocole (Phase 4, véhicule) :
#     le TCU connaît la racine (manifeste signé par l'OEM) et le nombre de chunks.
#     Pour chaque chunk reçu, avec sa preuve, il recalcule le chemin jusqu'à la racine :
#     racine identique -> chunk authentique ; sinon -> chunk rejeté (et redemandé).
#     Ensuite seulement, le chunk est déchiffré par TCU/Dechiffrement/Aes128/ ou Aes256/.
#
#  La POSITION du chunk est imposée par son index (et non par la preuve) :
#  un chunk présenté à une autre place ne retombe pas sur la racine.
#
#  La construction est dans construction_merkle.py.
#  leaf_hash et node_hash doivent être IDENTIQUES dans les deux fichiers.
# =============================================================================

import hashlib
import hmac

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


class IntegrityError(Exception):
    """Un chunk a été modifié, déplacé, remplacé, ajouté ou supprimé."""


# -----------------------------------------------------------------------------
#  FORMAT COMMUN (identique à construction_merkle.py)
# -----------------------------------------------------------------------------
def leaf_hash(chunk) -> bytes:
    h = hashlib.sha256(LEAF_PREFIX)
    h.update(chunk)
    return h.digest()


def node_hash(gauche: bytes, droite: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + gauche + droite).digest()


# -----------------------------------------------------------------------------
#  VÉRIFICATION
# -----------------------------------------------------------------------------
def verify_chunk(chunk, index: int, n_chunks: int, preuve: list, racine: bytes) -> bool:
    """Vérifie UN chunk à la position `index` dans un paquet de `n_chunks` chunks.
    À chaque étage, l'index dit si le voisin est à gauche ou à droite."""
    if not 0 <= index < n_chunks:
        return False
    h = leaf_hash(chunk)
    taille, k = n_chunks, 0                              # taille de l'étage courant, position dans la preuve
    while taille > 1:
        if index % 2 == 1:                               # on est à droite -> voisin à gauche
            if k >= len(preuve): return False
            h = node_hash(preuve[k], h); k += 1
        elif index + 1 < taille:                         # on est à gauche -> voisin à droite
            if k >= len(preuve): return False
            h = node_hash(h, preuve[k]); k += 1
        # sinon : dernier d'un étage impair, il remonte tel quel (pas de voisin)
        index //= 2
        taille = (taille + 1) // 2
    return k == len(preuve) and hmac.compare_digest(h, racine)   # comparaison en temps constant


def verify_package(chunks: list, preuves: list, racine: bytes, n_chunks: int) -> None:
    """Vérifie tous les chunks d'un paquet. Lève IntegrityError au premier problème."""
    if len(chunks) != n_chunks or len(preuves) != n_chunks:
        raise IntegrityError(f"{len(chunks)} chunks reçus au lieu de {n_chunks} (ajout/suppression ?)")
    for i, (c, p) in enumerate(zip(chunks, preuves)):
        if not verify_chunk(c, i, n_chunks, p, racine):
            raise IntegrityError(f"chunk {i} rejeté : ne correspond pas à la racine signée")


# -----------------------------------------------------------------------------
#  DÉMO (utilise construction_merkle.py seulement pour fabriquer un paquet de test)
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    import os
    import sys
    from pathlib import Path
    RACINE = Path(__file__).resolve().parents[3]        # Projet_OTA/
    sys.path.insert(0, str(RACINE / "OEM" / "Hash" / Path(__file__).resolve().parent.name))
    from construction_merkle import split_chunks, build_tree, root_of, all_proofs

    paquet = os.urandom(1024 * 1024)
    chunks = [bytes(c) for c in split_chunks(paquet, 64 * 1024)]
    levels = build_tree(chunks)
    racine, preuves, n = root_of(levels), all_proofs(levels), len(chunks)

    verify_package(chunks, preuves, racine, n)
    print(f"Vérification : OK, les {n} chunks correspondent à la racine signée")

    def attaque(nom, ch, pr=preuves, rac=racine, nn=n):
        try:
            verify_package(ch, pr, rac, nn); print(f"  {nom:<28} NON détectée !")
        except IntegrityError as e:
            print(f"  {nom:<28} détectée -> {e}")

    print("Attaques :")
    modif = list(chunks); b = bytearray(modif[3]); b[0] ^= 1; modif[3] = bytes(b)
    attaque("1 bit modifié", modif)
    attaque("chunks inversés", [chunks[1], chunks[0]] + chunks[2:])
    autre = [bytes(c) for c in split_chunks(os.urandom(len(paquet)), 64 * 1024)]
    attaque("chunk d'un autre paquet", chunks[:7] + [autre[7]] + chunks[8:])
    attaque("chunk supprimé", chunks[:-1], preuves[:-1])
    attaque("chunk ajouté", chunks + [autre[0]], preuves + [preuves[0]], nn=n)
    attaque("fausse racine", chunks, rac=os.urandom(32))

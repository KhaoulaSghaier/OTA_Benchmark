#!/usr/bin/env python3
# =============================================================================
#  VÉRIFICATION MERKLE (SHA-256) — intégrité des chunks reçus   (côté TCU / véhicule)
# =============================================================================
#
#  Prérequis :  aucun (hashlib fait partie de Python)
#  Lancer   :  python verification_merkle.py --chiffrement aes128 --paquet 4 --chunk 64
#
#  Rôle dans le protocole (Phase 4, véhicule) :
#     le TCU connaît la racine (manifeste signé par l'OEM) et le nombre de chunks.
#     Ensuite seulement, les chunks sont déchiffrés par TCU/Dechiffrement/<Algo>/.
#
#  DEUX MODES DE VÉRIFICATION (variable d'environnement OTA_MERKLE_MODE) :
#
#     "racine"  (DÉFAUT) — root only
#         Le TCU recalcule la racine à partir de TOUS les chunks reçus
#         (n feuilles + n-1 noeuds) et la compare à la racine signée.
#         -> le plus rapide (chaque noeud de l'arbre n'est calculé qu'une fois),
#            aucune preuve n'est nécessaire (seulement la racine de 32 octets) ;
#         -> mais il faut avoir reçu TOUT le paquet, et en cas d'échec on sait
#            que le paquet est invalide sans savoir QUEL chunk est mauvais.
#
#     "preuves" — separate proofs (ancien comportement)
#         Chaque chunk est vérifié seul avec sa preuve (~log2(n) voisins) :
#         n x log2(n) calculs de noeuds, mais chaque chunk peut être vérifié
#         dès sa réception, dans n'importe quel ordre, et un chunk faux est
#         identifié (et peut être redemandé seul).
#
#     Exemple :  OTA_MERKLE_MODE=preuves python verification_merkle.py ...
#
#  La POSITION des chunks est imposée par leur ordre (mode racine) ou par leur
#  index (mode preuves) : un chunk déplacé ne retombe pas sur la racine.
#
#  La construction est dans construction_merkle.py.
#  leaf_hash, node_hash et la forme de l'arbre doivent être IDENTIQUES dans les deux fichiers.
# =============================================================================

import hashlib
import hmac
import os

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"

MODES = ("racine", "preuves")
MODE = os.environ.get("OTA_MERKLE_MODE", "racine").strip().lower()
if MODE not in MODES:
    raise ValueError(f"OTA_MERKLE_MODE={MODE!r} inconnu (valeurs possibles : {', '.join(MODES)})")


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
#  MODE "racine" (root only) : recalcul de la racine à partir de tous les chunks
# -----------------------------------------------------------------------------
def compute_root(chunks) -> bytes:
    """Recalcule la racine en un seul passage, avec une pile d'au plus ~log2(n) empreintes.
    Même forme d'arbre que construction_merkle.build_tree (le dernier élément d'un
    étage impair remonte tel quel) : chaque noeud n'est calculé qu'une seule fois."""
    pile = []                                            # éléments (hauteur, empreinte)
    for c in chunks:
        hauteur, h = 0, leaf_hash(c)
        while pile and pile[-1][0] == hauteur:           # deux sous-arbres de même taille -> fusion
            h = node_hash(pile.pop()[1], h)
            hauteur += 1
        pile.append((hauteur, h))
    if not pile:
        raise IntegrityError("aucun chunk reçu")
    h = pile.pop()[1]
    while pile:                                          # fusion des sous-arbres restants (droite -> gauche)
        h = node_hash(pile.pop()[1], h)
    return h


def verify_root(chunks: list, racine: bytes, n_chunks: int) -> None:
    """Vérifie tout le paquet d'un coup : racine recalculée == racine signée.
    Lève IntegrityError si le paquet est invalide (sans pouvoir dire quel chunk)."""
    if len(chunks) != n_chunks:
        raise IntegrityError(f"{len(chunks)} chunks reçus au lieu de {n_chunks} (ajout/suppression ?)")
    if not hmac.compare_digest(compute_root(chunks), racine):   # comparaison en temps constant
        raise IntegrityError("paquet rejeté : la racine recalculée ne correspond pas à la racine signée")


# -----------------------------------------------------------------------------
#  MODE "preuves" (separate proofs) : vérification chunk par chunk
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


def verify_proofs(chunks: list, preuves: list, racine: bytes, n_chunks: int) -> None:
    """Vérifie chaque chunk avec sa preuve. Lève IntegrityError au premier chunk faux."""
    if len(chunks) != n_chunks or len(preuves) != n_chunks:
        raise IntegrityError(f"{len(chunks)} chunks reçus au lieu de {n_chunks} (ajout/suppression ?)")
    for i, (c, p) in enumerate(zip(chunks, preuves)):
        if not verify_chunk(c, i, n_chunks, p, racine):
            raise IntegrityError(f"chunk {i} rejeté : ne correspond pas à la racine signée")


# -----------------------------------------------------------------------------
#  POINT D'ENTRÉE utilisé par TCU/etapes_tcu.py (même signature qu'avant)
# -----------------------------------------------------------------------------
def verify_package(chunks: list, preuves: list, racine: bytes, n_chunks: int) -> None:
    """Vérifie tout le paquet selon OTA_MERKLE_MODE. En mode "racine", `preuves` est ignoré."""
    if MODE == "racine":
        verify_root(chunks, racine, n_chunks)
    else:
        verify_proofs(chunks, preuves, racine, n_chunks)


# -----------------------------------------------------------------------------
#  PROGRAMME : étape TCU lancée seule (lit / écrit les fichiers de donnees/, voir stockage.py)
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))      # TCU/etapes_tcu.py
    from etapes_tcu import main_verification_digest
    print(f"Mode de vérification Merkle : {MODE}  (OTA_MERKLE_MODE)")
    main_verification_digest("merkle")
